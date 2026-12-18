use crate::{
    core::BoxIo,
    server::TargetPolicy,
    wire::{self, Frame, Packet, WireVersion},
    MutexExt as _,
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV6},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::Mutex,
    task::JoinHandle,
    time::{self, Instant as TokioInstant},
};

const FRAGMENT_DATA: usize = 1000;
const MAX_PACKET: usize = 70 * 1024;
const MAX_REASSEMBLY: usize = 4 * 1024 * 1024;
const MAX_MESSAGES: usize = 256;
const DEFAULT_IDLE: Duration = Duration::from_secs(120);
/// Upper bound on distinct endpoints one association may have contacted.
/// Replies from any other source are dropped, so a spoofed-source packet
/// cannot reach the client application through the forwarding socket.
const MAX_CONTACTED_ENDPOINTS: usize = 1024;
/// How long a contacted endpoint stays eligible to reply without further
/// outbound traffic. Matches the association idle timeout: an endpoint
/// silent for longer than the association itself would live is forgotten.
const CONTACTED_ENDPOINT_TTL: Duration = Duration::from_secs(120);
/// Validated target resolutions are cached per association so repeat packets
/// to the same target do not each pay a DNS lookup (and cannot be used to
/// flood the resolver). Cached addresses were already ACL-validated for this
/// association's immutable policy, so reuse cannot widen what is reachable.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_DNS_CACHE_ENTRIES: usize = 256;
/// Per-association, per-direction token-bucket limits (burst = one second of
/// budget). Generous for DNS, gaming and media, but they bound how much
/// traffic one authenticated association can push at targets or pull back.
const MAX_PACKETS_PER_SECOND: u64 = 5_000;
const MAX_BYTES_PER_SECOND: u64 = 32 * 1024 * 1024;

/// Canonical form for endpoint comparison: IPv4-mapped IPv6 addresses compare
/// equal to the plain IPv4 address, and IPv6 flow-info/scope (which a DNS
/// answer never carries but a received packet may) are ignored.
fn normalize_endpoint(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(_) => address,
        SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
            Some(ipv4) => SocketAddr::from((ipv4, address.port())),
            None => SocketAddr::V6(SocketAddrV6::new(*address.ip(), address.port(), 0, 0)),
        },
    }
}

/// Endpoints this association has sent to and may therefore accept replies
/// from, each with the last time traffic flowed in either direction.
#[derive(Default)]
struct ContactedEndpoints {
    entries: HashMap<SocketAddr, Instant>,
}

impl ContactedEndpoints {
    fn record(&mut self, address: SocketAddr, now: Instant) {
        let address = normalize_endpoint(address);
        if !self.entries.contains_key(&address) && self.entries.len() >= MAX_CONTACTED_ENDPOINTS {
            self.entries
                .retain(|_, at| now.saturating_duration_since(*at) <= CONTACTED_ENDPOINT_TTL);
            if self.entries.len() >= MAX_CONTACTED_ENDPOINTS {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(address, _)| *address)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(address, now);
    }

    /// True only for a previously contacted endpoint that has not expired.
    /// An accepted reply refreshes the endpoint, so long-lived flows stay
    /// eligible without needing outbound packets to keep them alive.
    fn accepts(&mut self, address: SocketAddr, now: Instant) -> bool {
        let address = normalize_endpoint(address);
        match self.entries.get_mut(&address) {
            Some(at) if now.saturating_duration_since(*at) <= CONTACTED_ENDPOINT_TTL => {
                *at = now;
                true
            }
            Some(_) => {
                self.entries.remove(&address);
                false
            }
            None => false,
        }
    }
}

struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: u64, now: Instant) -> Self {
        Self {
            capacity: rate_per_sec as f64,
            refill_per_sec: rate_per_sec as f64,
            tokens: rate_per_sec as f64,
            last: now,
        }
    }

    fn available(&mut self, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last = now;
        }
        self.tokens
    }
}

/// Packet + byte token buckets for one direction of one association.
struct AssociationRateLimiter {
    packets: TokenBucket,
    bytes: TokenBucket,
}

impl AssociationRateLimiter {
    fn new(now: Instant) -> Self {
        Self::with_limits(MAX_PACKETS_PER_SECOND, MAX_BYTES_PER_SECOND, now)
    }

    fn with_limits(packets_per_sec: u64, bytes_per_sec: u64, now: Instant) -> Self {
        Self {
            packets: TokenBucket::new(packets_per_sec, now),
            bytes: TokenBucket::new(bytes_per_sec, now),
        }
    }

    /// Consumes one packet token plus `payload_len` byte tokens, or nothing
    /// at all when either budget is exhausted.
    fn try_acquire(&mut self, payload_len: usize, now: Instant) -> bool {
        if self.packets.available(now) < 1.0 || self.bytes.available(now) < payload_len as f64 {
            return false;
        }
        self.packets.tokens -= 1.0;
        self.bytes.tokens -= payload_len as f64;
        true
    }
}

/// State shared between an association's forwarding loop and its reply
/// reader tasks.
struct UdpAssociationState {
    contacted: StdMutex<ContactedEndpoints>,
    inbound: StdMutex<AssociationRateLimiter>,
}

impl UdpAssociationState {
    fn new() -> Arc<Self> {
        Self::with_limits(MAX_PACKETS_PER_SECOND, MAX_BYTES_PER_SECOND)
    }

    fn with_limits(packets_per_sec: u64, bytes_per_sec: u64) -> Arc<Self> {
        Arc::new(Self {
            contacted: StdMutex::new(ContactedEndpoints::default()),
            inbound: StdMutex::new(AssociationRateLimiter::with_limits(
                packets_per_sec,
                bytes_per_sec,
                Instant::now(),
            )),
        })
    }

    /// Remember an endpoint just before sending to it, so a fast reply
    /// cannot race ahead of the record and be dropped as unsolicited.
    fn record_contact(&self, address: SocketAddr) {
        self.contacted
            .lock()
            .unwrap()
            .record(address, Instant::now());
    }

    /// A reply is forwarded only if it comes from a contacted endpoint and
    /// fits the inbound rate budget. The source check runs first so
    /// unsolicited traffic cannot burn the budget of legitimate replies.
    fn accept_reply(&self, source: SocketAddr, payload_len: usize) -> bool {
        let now = Instant::now();
        if !self.contacted.lock_unpoisoned().accepts(source, now) {
            return false;
        }
        self.inbound.lock_unpoisoned().try_acquire(payload_len, now)
    }
}

/// Outbound side of an association: rate budget plus the validated-target
/// cache. Owned by the forwarding loop, so it needs no locking.
struct UdpForwarder {
    outbound: AssociationRateLimiter,
    cache: HashMap<String, (Vec<SocketAddr>, Instant)>,
}

impl UdpForwarder {
    fn new() -> Self {
        Self {
            outbound: AssociationRateLimiter::new(Instant::now()),
            cache: HashMap::new(),
        }
    }

    async fn resolve(&mut self, target: &str, policy: &TargetPolicy) -> Option<Vec<SocketAddr>> {
        let now = Instant::now();
        if let Some((addresses, at)) = self.cache.get(target) {
            if now.saturating_duration_since(*at) <= DNS_CACHE_TTL {
                return Some(addresses.clone());
            }
        }
        let addresses = policy.validate_target(target).await.ok()?;
        self.store(target.to_owned(), addresses.clone(), Instant::now());
        Some(addresses)
    }

    fn store(&mut self, target: String, addresses: Vec<SocketAddr>, now: Instant) {
        if !self.cache.contains_key(&target) && self.cache.len() >= MAX_DNS_CACHE_ENTRIES {
            self.cache
                .retain(|_, (_, at)| now.saturating_duration_since(*at) <= DNS_CACHE_TTL);
            if self.cache.len() >= MAX_DNS_CACHE_ENTRIES {
                if let Some(oldest) = self
                    .cache
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(target, _)| target.clone())
                {
                    self.cache.remove(&oldest);
                }
            }
        }
        self.cache.insert(target, (addresses, now));
    }
}

#[derive(Default)]
struct Reassembly {
    entries: HashMap<u32, Entry>,
    bytes: usize,
}

struct Entry {
    count: u16,
    parts: Vec<Option<Vec<u8>>>,
    size: usize,
    at: Instant,
}

impl Reassembly {
    fn push(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if data.len() < 8 {
            return Ok(None);
        }
        let id = u32::from_be_bytes(data[..4].try_into()?);
        let index = u16::from_be_bytes(data[4..6].try_into()?);
        let count = u16::from_be_bytes(data[6..8].try_into()?);
        if count == 0 || count > 128 || index >= count || data.len() > 1200 {
            self.remove(id);
            return Ok(None);
        }
        self.expire();
        if !self.entries.contains_key(&id) {
            if self.entries.len() >= MAX_MESSAGES {
                return Ok(None);
            }
            self.entries.insert(
                id,
                Entry {
                    count,
                    parts: vec![None; count as usize],
                    size: 0,
                    at: Instant::now(),
                },
            );
        }
        let payload = &data[8..];
        let Some(entry) = self.entries.get_mut(&id) else {
            return Ok(None);
        };
        if entry.count != count {
            self.remove(id);
            return Ok(None);
        }
        let slot = &mut entry.parts[index as usize];
        if let Some(old) = slot {
            if old.as_slice() != payload {
                self.remove(id);
            }
            return Ok(None);
        }
        if self.bytes.saturating_add(payload.len()) > MAX_REASSEMBLY
            || entry.size.saturating_add(payload.len()) > MAX_PACKET
        {
            self.remove(id);
            return Ok(None);
        }
        *slot = Some(payload.to_vec());
        entry.size += payload.len();
        entry.at = Instant::now();
        self.bytes += payload.len();
        if entry.parts.iter().all(Option::is_some) {
            let entry = self.entries.remove(&id).unwrap();
            self.bytes = self.bytes.saturating_sub(entry.size);
            let mut out = Vec::with_capacity(entry.size);
            for part in entry.parts {
                out.extend(part.unwrap());
            }
            if out.len() > MAX_PACKET {
                return Ok(None);
            }
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    fn expire(&mut self) {
        self.expire_after(Duration::from_secs(5));
    }

    fn expire_after(&mut self, ttl: Duration) {
        let old: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| (entry.at.elapsed() > ttl).then_some(*id))
            .collect();
        for id in old {
            self.remove(id);
        }
    }

    fn remove(&mut self, id: u32) {
        if let Some(entry) = self.entries.remove(&id) {
            self.bytes = self.bytes.saturating_sub(entry.size);
        }
    }
}

pub async fn send_packet(conn: &quinn::Connection, id: &AtomicU32, packet: &Packet) -> Result<()> {
    send_packet_versioned(conn, id, packet, WireVersion::V3).await
}

/// Send one standalone `Packet`. Datagrams carry no version marker;
/// `version` is the one pinned by the association's Hello.
pub async fn send_packet_versioned(
    conn: &quinn::Connection,
    id: &AtomicU32,
    packet: &Packet,
    version: WireVersion,
) -> Result<()> {
    ensure!(
        packet.payload.len() <= wire::MAX_UDP_PAYLOAD,
        "UDP payload too large"
    );
    let bytes = wire::encode_packet(version, packet)?;
    ensure!(bytes.len() <= MAX_PACKET, "UDP packet too large");
    let mtu = conn
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("QUIC DATAGRAM is not available"))?;
    let chunk = FRAGMENT_DATA.min(mtu.saturating_sub(8));
    ensure!(chunk > 0, "QUIC datagram MTU too small");
    let count = bytes.len().max(1).div_ceil(chunk);
    ensure!(count <= 128, "too many UDP fragments");
    let message_id = id.fetch_add(1, Ordering::Relaxed);
    for (index, part) in bytes.chunks(chunk).enumerate() {
        let mut datagram = Vec::with_capacity(8 + part.len());
        datagram.extend_from_slice(&message_id.to_be_bytes());
        datagram.extend_from_slice(&(index as u16).to_be_bytes());
        datagram.extend_from_slice(&(count as u16).to_be_bytes());
        datagram.extend_from_slice(part);
        conn.send_datagram(Bytes::from(datagram))?;
    }
    Ok(())
}

pub async fn run_server(conn: quinn::Connection) -> Result<()> {
    run_server_with_idle(conn, DEFAULT_IDLE).await
}

pub async fn run_server_with_idle(conn: quinn::Connection, idle: Duration) -> Result<()> {
    run_server_with_policy(conn, idle, TargetPolicy::allow_private()).await
}

pub async fn run_server_with_policy(
    conn: quinn::Connection,
    idle: Duration,
    policy: TargetPolicy,
) -> Result<()> {
    run_server_with_policy_versioned(conn, idle, policy, WireVersion::V3).await
}

pub async fn run_server_with_policy_versioned(
    conn: quinn::Connection,
    idle: Duration,
    policy: TargetPolicy,
    version: WireVersion,
) -> Result<()> {
    let ipv4 = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let ipv6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let state = UdpAssociationState::new();
    let (responses, mut rx) = tokio::sync::mpsc::channel::<Packet>(256);
    let mut readers = vec![spawn_udp_reader(
        ipv4.clone(),
        responses.clone(),
        state.clone(),
    )];
    if let Some(socket) = ipv6.as_ref() {
        readers.push(spawn_udp_reader(socket.clone(), responses, state.clone()));
    }

    let result = async {
        let mut forwarder = UdpForwarder::new();
        let ids = AtomicU32::new(rand::random());
        let mut reassembly = Reassembly::default();
        let mut deadline = TokioInstant::now() + idle;
        loop {
            let forwarded = tokio::select! {
                _ = time::sleep_until(deadline) => break,
                incoming = conn.read_datagram() => {
                    let bytes = incoming?;
                    if let Some(bytes) = reassembly.push(&bytes)? {
                        if let Ok(packet) = wire::decode_packet(version, &bytes) {
                            if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                                forward_packet(
                                    &ipv4,
                                    ipv6.as_deref(),
                                    &packet,
                                    &policy,
                                    &state,
                                    &mut forwarder,
                                )
                                .await
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                packet = rx.recv() => {
                    let Some(packet) = packet else { break };
                    if send_packet_versioned(&conn, &ids, &packet, version).await.is_ok() {
                        true
                    } else {
                        break
                    }
                }
            };
            if forwarded {
                deadline = TokioInstant::now() + idle;
            }
        }
        Ok(())
    }
    .await;

    for reader in readers {
        reader.abort();
    }
    result
}

/// UDP-over-TCP fallback. Datagram boundaries are preserved, while the carrier
/// inherits TCP retransmission and head-of-line behavior.
pub async fn run_stream_server(io: BoxIo) -> Result<()> {
    run_stream_server_with_idle(io, DEFAULT_IDLE).await
}

pub async fn run_stream_server_with_idle(io: BoxIo, idle: Duration) -> Result<()> {
    run_stream_server_with_policy(io, idle, TargetPolicy::allow_private()).await
}

pub async fn run_stream_server_with_policy(
    io: BoxIo,
    idle: Duration,
    policy: TargetPolicy,
) -> Result<()> {
    run_stream_server_with_policy_versioned(io, idle, policy, WireVersion::V3).await
}

pub async fn run_stream_server_with_policy_versioned(
    io: BoxIo,
    idle: Duration,
    policy: TargetPolicy,
    version: WireVersion,
) -> Result<()> {
    let ipv4 = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let ipv6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let state = UdpAssociationState::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Packet>(128);
    let mut readers = vec![spawn_udp_reader(ipv4.clone(), tx.clone(), state.clone())];
    if let Some(socket) = ipv6.as_ref() {
        readers.push(spawn_udp_reader(socket.clone(), tx, state.clone()));
    }
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::new(version);

    let result = async {
        let mut forwarder = UdpForwarder::new();
        let mut deadline = TokioInstant::now() + idle;
        loop {
            let forwarded = tokio::select! {
                _ = time::sleep_until(deadline) => break,
                incoming = frame_reader.read(&mut rd) => match incoming? {
                    Some(Frame::Datagram(packet)) => {
                        if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            forward_packet(
                                &ipv4,
                                ipv6.as_deref(),
                                &packet,
                                &policy,
                                &state,
                                &mut forwarder,
                            )
                            .await
                        } else {
                            false
                        }
                    }
                    Some(Frame::Padding(_)) => continue,
                    Some(Frame::Close) | None => break,
                    Some(_) => anyhow::bail!("unexpected frame on UDP-over-TCP association"),
                },
                packet = rx.recv() => {
                    let Some(packet) = packet else { break };
                    if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                        wire::write_versioned(&mut wr, &Frame::Datagram(packet), version).await?;
                        true
                    } else {
                        false
                    }
                }
            };
            if forwarded {
                deadline = TokioInstant::now() + idle;
            }
        }
        Ok(())
    }
    .await;

    for reader in readers {
        reader.abort();
    }
    if result.is_ok() {
        let _ = time::timeout(
            Duration::from_millis(100),
            wire::write_versioned(&mut wr, &Frame::Close, version),
        )
        .await;
    }
    result
}

fn spawn_udp_reader(
    socket: Arc<UdpSocket>,
    tx: tokio::sync::mpsc::Sender<Packet>,
    state: Arc<UdpAssociationState>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0; wire::MAX_UDP_PAYLOAD];
        while let Ok((n, source)) = socket.recv_from(&mut buffer).await {
            if n > wire::MAX_UDP_PAYLOAD {
                continue;
            }
            // Drop unsolicited packets: only endpoints this association has
            // contacted may reply, within the inbound rate budget.
            if !state.accept_reply(source, n) {
                continue;
            }
            let packet = Packet {
                target: source.to_string(),
                payload: buffer[..n].to_vec(),
            };
            if tx.send(packet).await.is_err() {
                break;
            }
        }
    })
}

async fn forward_packet(
    ipv4: &UdpSocket,
    ipv6: Option<&UdpSocket>,
    packet: &Packet,
    policy: &TargetPolicy,
    state: &UdpAssociationState,
    forwarder: &mut UdpForwarder,
) -> bool {
    if packet.payload.len() > wire::MAX_UDP_PAYLOAD {
        return false;
    }
    // Rate-check before resolving so a packet flood cannot turn into a DNS
    // flood; excess packets are dropped, as UDP senders already tolerate.
    if !forwarder
        .outbound
        .try_acquire(packet.payload.len(), Instant::now())
    {
        return false;
    }
    let Some(addresses) = forwarder.resolve(&packet.target, policy).await else {
        return false;
    };
    for address in addresses {
        let socket = match address {
            SocketAddr::V4(_) => ipv4,
            SocketAddr::V6(_) => match ipv6 {
                Some(socket) => socket,
                None => continue,
            },
        };
        state.record_contact(address);
        if socket.send_to(&packet.payload, address).await.is_ok() {
            return true;
        }
    }
    false
}

async fn resolve_target(target: &str) -> Result<SocketAddr> {
    if let Ok(address) = target.parse::<SocketAddr>() {
        return Ok(address);
    }
    tokio::net::lookup_host(target)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address found for {target}"))
}

pub async fn client_loop(
    conn: quinn::Connection,
    udp: UdpSocket,
    control: TcpStream,
) -> Result<()> {
    client_loop_versioned(conn, udp, control, WireVersion::V3).await
}

pub async fn client_loop_versioned(
    conn: quinn::Connection,
    udp: UdpSocket,
    mut control: TcpStream,
    version: WireVersion,
) -> Result<()> {
    let udp = Arc::new(udp);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let ids = AtomicU32::new(rand::random());
    let mut reassembly = Reassembly::default();
    let mut appbuf = vec![0; wire::MAX_UDP_PAYLOAD + 256];
    let mut ctrl_buf = [0; 1];
    loop {
        tokio::select! {
            incoming = udp.recv_from(&mut appbuf) => {
                let (n, addr) = incoming?;
                let existing = *peer.lock().await;
                match existing {
                    Some(existing) if existing != addr => continue,
                    Some(_) => {}
                    None => *peer.lock().await = Some(addr),
                }
                if let Some((target, payload)) = parse_socks_udp(&appbuf[..n]) {
                    let packet = Packet { target, payload };
                    if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                        let _ = send_packet_versioned(&conn, &ids, &packet, version).await;
                    }
                }
            }
            incoming = conn.read_datagram() => {
                let bytes = incoming?;
                if let Some(bytes) = reassembly.push(&bytes)? {
                    if let Ok(packet) = wire::decode_packet(version, &bytes) {
                        if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            if let Ok(source) = resolve_target(&packet.target).await {
                                let mut response = Vec::with_capacity(packet.payload.len() + 22);
                                encode_socks_udp(source, &mut response);
                                response.extend_from_slice(&packet.payload);
                                if let Some(addr) = *peer.lock().await {
                                    let _ = udp.send_to(&response, addr).await;
                                }
                            }
                        }
                    }
                }
            }
            read = control.read(&mut ctrl_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(())
}

pub async fn client_stream_loop(io: BoxIo, udp: UdpSocket, control: TcpStream) -> Result<()> {
    client_stream_loop_versioned(io, udp, control, WireVersion::V3).await
}

pub async fn client_stream_loop_versioned(
    io: BoxIo,
    udp: UdpSocket,
    mut control: TcpStream,
    version: WireVersion,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::new(version);
    let udp = Arc::new(udp);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let mut buffer = vec![0; wire::MAX_UDP_PAYLOAD + 256];
    let mut ctrl_buf = [0; 1];
    loop {
        tokio::select! {
            incoming = udp.recv_from(&mut buffer) => {
                let (n, addr) = incoming?;
                let existing = *peer.lock().await;
                match existing {
                    Some(old) if old != addr => continue,
                    Some(_) => {}
                    None => *peer.lock().await = Some(addr),
                }
                if let Some((target, payload)) = parse_socks_udp(&buffer[..n]) {
                    if payload.len() <= wire::MAX_UDP_PAYLOAD {
                        wire::write_versioned(&mut wr, &Frame::Datagram(Packet { target, payload }), version).await?;
                    }
                }
            }
            incoming = frame_reader.read(&mut rd) => match incoming? {
                Some(Frame::Datagram(packet)) => {
                    if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                        if let Ok(source) = resolve_target(&packet.target).await {
                            let mut response = Vec::with_capacity(packet.payload.len() + 22);
                            encode_socks_udp(source, &mut response);
                            response.extend_from_slice(&packet.payload);
                            if let Some(addr) = *peer.lock().await {
                                let _ = udp.send_to(&response, addr).await;
                            }
                        }
                    }
                }
                Some(Frame::Padding(_)) => continue,
                Some(Frame::Close) | None => break,
                Some(_) => anyhow::bail!("unexpected response on UDP-over-TCP association"),
            },
            read = control.read(&mut ctrl_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    let _ = time::timeout(
        Duration::from_millis(100),
        wire::write_versioned(&mut wr, &Frame::Close, version),
    )
    .await;
    Ok(())
}

fn parse_socks_udp(data: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let mut i = 4;
    let host = match data[3] {
        1 => {
            if data.len() < i + 4 {
                return None;
            }
            let address = std::net::Ipv4Addr::new(data[i], data[i + 1], data[i + 2], data[i + 3]);
            i += 4;
            address.to_string()
        }
        4 => {
            if data.len() < i + 16 {
                return None;
            }
            let address = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&data[i..i + 16]).ok()?);
            i += 16;
            format!("[{address}]")
        }
        3 => {
            if data.len() <= i {
                return None;
            }
            let length = data[i] as usize;
            i += 1;
            if length == 0 || data.len() < i + length {
                return None;
            }
            let host = std::str::from_utf8(&data[i..i + length]).ok()?.to_owned();
            i += length;
            host
        }
        _ => return None,
    };
    if data.len() < i + 2 {
        return None;
    }
    let port = u16::from_be_bytes([data[i], data[i + 1]]);
    i += 2;
    if port == 0 || data.len() - i > wire::MAX_UDP_PAYLOAD {
        return None;
    }
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Some((target, data[i..].to_vec()))
}

fn encode_socks_udp(source: SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0]);
    match source {
        SocketAddr::V4(address) => {
            out.push(1);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            out.push(4);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    fn fragment(id: u32, index: u16, count: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&index.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    fn socks_udp_v4(address: [u8; 4], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0, 0, 1];
        data.extend_from_slice(&address);
        data.extend_from_slice(&port.to_be_bytes());
        data.extend_from_slice(payload);
        data
    }

    fn socks_udp_v6(address: [u8; 16], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0, 0, 4];
        data.extend_from_slice(&address);
        data.extend_from_slice(&port.to_be_bytes());
        data.extend_from_slice(payload);
        data
    }

    async fn tcp_pair(address: &str) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connect = TcpStream::connect(address);
        let accept = listener.accept();
        let (client, server) = tokio::join!(connect, accept);
        (client.unwrap(), server.unwrap().0)
    }

    #[test]
    fn parse_socks_udp_accepts_ipv4_ipv6_and_domain() {
        assert_eq!(
            parse_socks_udp(&socks_udp_v4([127, 0, 0, 1], 53, &[1, 2])).unwrap(),
            ("127.0.0.1:53".into(), vec![1, 2])
        );
        let ipv6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        assert_eq!(
            parse_socks_udp(&socks_udp_v6(ipv6, 5353, &[3])).unwrap(),
            ("[2001:db8::1]:5353".into(), vec![3])
        );
        let mut domain = vec![0, 0, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&53u16.to_be_bytes());
        domain.extend_from_slice(&[4, 5]);
        assert_eq!(
            parse_socks_udp(&domain).unwrap(),
            ("example.com:53".into(), vec![4, 5])
        );
    }

    #[test]
    fn parse_socks_udp_brackets_ipv6_literals_in_domain_addresses() {
        for host in ["::1", "2001:db8::1", "::ffff:127.0.0.1", "[::1]"] {
            let mut packet = vec![0, 0, 0, 3, host.len() as u8];
            packet.extend_from_slice(host.as_bytes());
            packet.extend_from_slice(&5353u16.to_be_bytes());
            packet.extend_from_slice(b"ipv6 payload");
            let (target, payload) = parse_socks_udp(&packet).unwrap();
            let address: SocketAddr = target.parse().expect("IPv6 target must be bracketed");
            assert_eq!(
                address.ip(),
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .unwrap()
            );
            assert_eq!(address.port(), 5353);
            assert_eq!(payload, b"ipv6 payload");
        }
    }

    #[test]
    fn parse_socks_udp_rejects_invalid_headers_domains_ports_and_payloads() {
        assert!(parse_socks_udp(&[0, 0, 0]).is_none());
        assert!(parse_socks_udp(&[1, 0, 0, 1, 127, 0, 0, 1, 0, 53]).is_none());
        assert!(parse_socks_udp(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_none());

        let mut empty_domain = vec![0, 0, 0, 3, 0];
        empty_domain.extend_from_slice(&53u16.to_be_bytes());
        assert!(parse_socks_udp(&empty_domain).is_none());

        assert!(parse_socks_udp(&socks_udp_v4([127, 0, 0, 1], 0, &[])).is_none());
        assert!(parse_socks_udp(&[0, 0, 0, 9]).is_none());
        assert!(parse_socks_udp(&socks_udp_v4(
            [127, 0, 0, 1],
            53,
            &vec![0; wire::MAX_UDP_PAYLOAD + 1]
        ))
        .is_none());
    }

    #[test]
    fn reassembles_fragments_out_of_order() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.push(&fragment(1, 1, 2, &[2, 3])).unwrap(), None);
        assert_eq!(
            reassembly.push(&fragment(1, 0, 2, &[1])).unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(reassembly.bytes, 0);
    }

    #[test]
    fn reassembly_rejects_malformed_and_oversized_fragments() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.push(&[0, 1, 2]).unwrap(), None);
        assert_eq!(reassembly.push(&fragment(2, 0, 0, &[])).unwrap(), None);
        assert_eq!(reassembly.push(&fragment(3, 0, 129, &[])).unwrap(), None);
        assert_eq!(reassembly.push(&fragment(4, 2, 2, &[])).unwrap(), None);
        assert_eq!(
            reassembly.push(&fragment(5, 0, 1, &vec![0; 1193])).unwrap(),
            None
        );

        assert_eq!(reassembly.push(&fragment(6, 0, 2, &[1])).unwrap(), None);
        assert_eq!(reassembly.push(&fragment(6, 1, 3, &[2])).unwrap(), None);
        assert!(!reassembly.entries.contains_key(&6));

        assert_eq!(reassembly.push(&fragment(7, 0, 2, &[1])).unwrap(), None);
        assert_eq!(reassembly.push(&fragment(7, 0, 2, &[9])).unwrap(), None);
        assert!(!reassembly.entries.contains_key(&7));

        let mut oversized = Reassembly::default();
        for index in 0..128 {
            assert_eq!(
                oversized
                    .push(&fragment(8, index, 128, &vec![0; 1192]))
                    .unwrap(),
                None
            );
            if !oversized.entries.contains_key(&8) && index > 0 {
                break;
            }
        }
        assert!(!oversized.entries.contains_key(&8));
        assert_eq!(oversized.bytes, 0);
    }

    #[test]
    fn reassembly_expiration_is_deterministic() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.push(&fragment(9, 0, 2, &[1, 2])).unwrap(), None);
        reassembly.entries.get_mut(&9).unwrap().at = Instant::now() - Duration::from_secs(2);
        reassembly.expire_after(Duration::from_secs(1));
        assert!(reassembly.entries.is_empty());
        assert_eq!(reassembly.bytes, 0);
    }

    #[tokio::test]
    async fn resolves_socket_addresses_without_dns_and_resolves_hostnames() {
        let direct = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
        assert_eq!(resolve_target(&direct.to_string()).await.unwrap(), direct);
        assert!(resolve_target("localhost:0").await.is_ok());
    }

    #[tokio::test]
    async fn forwards_to_allowed_ipv4_address_without_an_ipv6_socket() {
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = Packet {
            target: format!("localhost:{}", target.local_addr().unwrap().port()),
            payload: b"IPv4 fallback".to_vec(),
        };
        let policy = TargetPolicy {
            allowed_targets: vec!["127.0.0.1".into(), "::1".into()],
            ..TargetPolicy::default()
        };
        let state = UdpAssociationState::new();
        let mut forwarder = UdpForwarder::new();
        assert!(forward_packet(&ipv4, None, &packet, &policy, &state, &mut forwarder).await);
        let mut buffer = [0; 64];
        let (n, source) = timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], &packet.payload);
        assert_eq!(source, ipv4.local_addr().unwrap());
    }

    async fn assert_stream_policy_forwarding(
        policy: TargetPolicy,
        target: &UdpSocket,
        host: &str,
        permitted: bool,
    ) {
        let (mut client_io, server_io) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(run_stream_server_with_policy(
            Box::new(server_io),
            Duration::from_secs(10),
            policy,
        ));
        let packet = Packet {
            target: format!("{host}:{}", target.local_addr().unwrap().port()),
            payload: b"target policy probe".to_vec(),
        };
        wire::write(&mut client_io, &Frame::Datagram(packet.clone()))
            .await
            .unwrap();
        let mut buffer = [0; 128];
        if permitted {
            let (n, source) = timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
                .await
                .expect("permitted UDP packet did not reach target")
                .unwrap();
            assert_eq!(&buffer[..n], &packet.payload);
            target.send_to(&buffer[..n], source).await.unwrap();
            let reply = timeout(Duration::from_secs(2), wire::read(&mut client_io))
                .await
                .expect("permitted UDP packet did not receive a reply")
                .unwrap();
            let Some(Frame::Datagram(reply)) = reply else {
                panic!("expected a UDP reply");
            };
            assert_eq!(reply.target, target.local_addr().unwrap().to_string());
            assert_eq!(reply.payload, packet.payload);
        } else {
            let (received, reply) = tokio::join!(
                timeout(Duration::from_millis(100), target.recv_from(&mut buffer)),
                timeout(Duration::from_millis(100), wire::read(&mut client_io)),
            );
            assert!(
                received.is_err(),
                "blocked packet reached target: {}",
                packet.target
            );
            assert!(
                reply.is_err(),
                "blocked packet received a reply: {}",
                packet.target
            );
        }
        wire::write(&mut client_io, &Frame::Close).await.unwrap();
        timeout(Duration::from_secs(2), server_task)
            .await
            .expect("UDP association did not close")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stream_server_policy_blocks_loopback_private_and_reserved_targets() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for host in [
            "127.0.0.1",
            "localhost",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[fc00::1]",
        ] {
            assert_stream_policy_forwarding(TargetPolicy::default(), &target, host, false).await;
        }
    }

    #[tokio::test]
    async fn stream_server_policy_allows_overrides_except_on_blocked_ports() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        for (host, rule) in [
            ("127.0.0.1", "127.0.0.1".to_owned()),
            ("127.0.0.1", format!("127.0.0.1:{port}")),
            ("127.0.0.1", "127.0.0.0/8".to_owned()),
            ("localhost", "127.0.0.1".to_owned()),
        ] {
            let policy = TargetPolicy {
                allowed_targets: vec![rule],
                ..TargetPolicy::default()
            };
            assert_stream_policy_forwarding(policy.clone(), &target, host, true).await;
            assert_stream_policy_forwarding(
                TargetPolicy {
                    blocked_ports: vec![port],
                    ..policy
                },
                &target,
                host,
                false,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn stream_server_policy_blocks_ports_even_when_private_targets_are_allowed() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_stream_policy_forwarding(
            TargetPolicy {
                blocked_ports: vec![target.local_addr().unwrap().port()],
                ..TargetPolicy::allow_private()
            },
            &target,
            "127.0.0.1",
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn stream_client_and_server_roundtrip_and_control_bytes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_udp_addr = client_udp.local_addr().unwrap();
        let socks_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0; 2048];
            loop {
                let (n, source) = echo.recv_from(&mut buffer).await.unwrap();
                echo.send_to(&buffer[..n], source).await.unwrap();
            }
        });
        let (control_client, mut control_server) = tcp_pair("127.0.0.1:0").await;
        let client_task = tokio::spawn(client_stream_loop(
            Box::new(client_io),
            client_udp,
            control_client,
        ));
        let server_task = tokio::spawn(run_stream_server_with_idle(
            Box::new(server_io),
            Duration::from_secs(10),
        ));

        for (control_byte, payload) in [(0, b"first".as_slice()), (1, b"second".as_slice())] {
            control_server.write_all(&[control_byte]).await.unwrap();
            let mut request = Vec::new();
            encode_socks_udp(echo_addr, &mut request);
            request.extend_from_slice(payload);
            assert!(parse_socks_udp(&request).is_some());
            socks_peer.send_to(&request, client_udp_addr).await.unwrap();

            let mut response = [0; 2048];
            let (n, _) = timeout(Duration::from_secs(2), socks_peer.recv_from(&mut response))
                .await
                .expect("UDP response timed out")
                .unwrap();
            assert_eq!(parse_socks_udp(&response[..n]).unwrap().1, payload);
        }

        drop(control_server);
        let joined = timeout(Duration::from_secs(2), async {
            tokio::join!(client_task, server_task)
        })
        .await
        .expect("association did not close after control EOF");
        assert!(joined.0.unwrap().is_ok());
        assert!(joined.1.unwrap().is_ok());
        echo_task.abort();
    }

    #[tokio::test]
    async fn stream_server_exits_on_idle_timeout() {
        let (mut peer, server_io) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(run_stream_server_with_idle(
            Box::new(server_io),
            Duration::from_millis(40),
        ));
        assert!(matches!(
            timeout(Duration::from_secs(1), wire::read(&mut peer))
                .await
                .expect("idle timeout did not send Close")
                .unwrap(),
            Some(Frame::Close)
        ));
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn client_stream_sends_close_when_control_eof_arrives() {
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (control_client, control_server) = tcp_pair("127.0.0.1:0").await;
        let client_task =
            tokio::spawn(client_stream_loop(Box::new(client_io), udp, control_client));
        drop(control_server);
        assert!(matches!(
            timeout(Duration::from_secs(1), wire::read(&mut server_io))
                .await
                .unwrap()
                .unwrap(),
            Some(Frame::Close)
        ));
        timeout(Duration::from_secs(1), client_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_stream_server_rejects_oversized_payloads() {
        let (mut client_io, server_io) = tokio::io::duplex(128 * 1024);
        let server_task = tokio::spawn(run_stream_server_with_idle(
            Box::new(server_io),
            Duration::from_millis(100),
        ));
        let oversized = Packet {
            target: "127.0.0.1:9".into(),
            payload: vec![0; wire::MAX_UDP_PAYLOAD + 1],
        };
        wire::write(&mut client_io, &Frame::Datagram(oversized))
            .await
            .unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(1), wire::read(&mut client_io))
                .await
                .unwrap()
                .unwrap(),
            Some(Frame::Close)
        ));
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_reader_handles_ipv4_datagrams() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Only contacted endpoints may reply: record the sender first, as
        // forward_packet does before sending.
        let state = UdpAssociationState::new();
        state.record_contact(sender.local_addr().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let reader = spawn_udp_reader(socket, tx, state);
        sender.send_to(b"ping", address).await.unwrap();
        let packet = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.payload, b"ping");
        assert_eq!(packet.target, sender.local_addr().unwrap().to_string());
        reader.abort();
    }

    #[tokio::test]
    async fn stream_udp_ignores_padding_frames() {
        let (mut peer, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(run_stream_server_with_idle(
            Box::new(server_io),
            Duration::from_secs(2),
        ));
        wire::write(&mut peer, &Frame::Padding(vec![0u8; 32]))
            .await
            .unwrap();
        wire::write(&mut peer, &Frame::Close).await.unwrap();
        timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    fn endpoint(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn contacted_endpoints_accept_only_recorded_sources() {
        let now = Instant::now();
        let mut contacted = ContactedEndpoints::default();
        assert!(!contacted.accepts(endpoint("203.0.113.7:53"), now));

        contacted.record(endpoint("203.0.113.7:53"), now);
        assert!(contacted.accepts(endpoint("203.0.113.7:53"), now));
        // Same host, different port or different host entirely: unsolicited.
        assert!(!contacted.accepts(endpoint("203.0.113.7:5353"), now));
        assert!(!contacted.accepts(endpoint("203.0.113.8:53"), now));
        assert!(!contacted.accepts(endpoint("[2001:db8::7]:53"), now));
    }

    #[test]
    fn contacted_endpoints_expire_and_accepted_replies_refresh_them() {
        let start = Instant::now();
        let mut contacted = ContactedEndpoints::default();
        contacted.record(endpoint("203.0.113.7:53"), start);

        // A reply just before expiry refreshes the endpoint...
        let near_expiry = start + CONTACTED_ENDPOINT_TTL - Duration::from_secs(1);
        assert!(contacted.accepts(endpoint("203.0.113.7:53"), near_expiry));
        // ...so it is still eligible a full TTL after the original send.
        assert!(contacted.accepts(
            endpoint("203.0.113.7:53"),
            start + CONTACTED_ENDPOINT_TTL + Duration::from_secs(1)
        ));

        // Without traffic for longer than the TTL it is forgotten.
        let mut contacted = ContactedEndpoints::default();
        contacted.record(endpoint("203.0.113.7:53"), start);
        assert!(!contacted.accepts(
            endpoint("203.0.113.7:53"),
            start + CONTACTED_ENDPOINT_TTL + Duration::from_secs(1)
        ));
        assert!(contacted.entries.is_empty());
    }

    #[test]
    fn contacted_endpoints_normalize_mapped_ipv4_and_ipv6_scope() {
        let now = Instant::now();
        let mut contacted = ContactedEndpoints::default();
        contacted.record(endpoint("[::ffff:203.0.113.7]:53"), now);
        assert!(contacted.accepts(endpoint("203.0.113.7:53"), now));

        let mut contacted = ContactedEndpoints::default();
        contacted.record(endpoint("203.0.113.7:53"), now);
        assert!(contacted.accepts(endpoint("[::ffff:203.0.113.7]:53"), now));

        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 7));
        let mut contacted = ContactedEndpoints::default();
        contacted.record(endpoint("[fe80::1]:53"), now);
        assert!(contacted.accepts(scoped, now));
    }

    #[test]
    fn contacted_endpoints_cap_evicts_the_oldest_entry() {
        let start = Instant::now();
        let mut contacted = ContactedEndpoints::default();
        for index in 0..MAX_CONTACTED_ENDPOINTS {
            contacted.record(
                endpoint(&format!("203.0.113.7:{}", 10_000 + index)),
                start + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(contacted.entries.len(), MAX_CONTACTED_ENDPOINTS);
        contacted.record(endpoint("198.51.100.9:53"), start + Duration::from_secs(2));
        assert_eq!(contacted.entries.len(), MAX_CONTACTED_ENDPOINTS);
        assert!(!contacted
            .entries
            .contains_key(&endpoint("203.0.113.7:10000")));
        assert!(contacted.entries.contains_key(&endpoint("198.51.100.9:53")));
    }

    #[test]
    fn rate_limiter_enforces_packet_and_byte_budgets_and_refills() {
        let start = Instant::now();
        let mut limiter = AssociationRateLimiter::with_limits(2, 100, start);
        assert!(limiter.try_acquire(10, start));
        assert!(limiter.try_acquire(10, start));
        // Packet budget exhausted even though byte budget remains.
        assert!(!limiter.try_acquire(10, start));
        // One second later both budgets have refilled.
        assert!(limiter.try_acquire(100, start + Duration::from_secs(1)));
        // Byte budget now exhausted.
        assert!(!limiter.try_acquire(1, start + Duration::from_secs(1)));

        // A byte-budget rejection must not consume the packet token.
        let mut limiter = AssociationRateLimiter::with_limits(1, 10, start);
        assert!(!limiter.try_acquire(11, start));
        assert!(limiter.try_acquire(10, start));
    }

    #[test]
    fn accept_reply_filters_sources_before_spending_rate_budget() {
        // One packet per second inbound: if the unsolicited packet below
        // burned the budget, the legitimate reply would be dropped.
        let state = UdpAssociationState::with_limits(1, 1024);
        assert!(!state.accept_reply(endpoint("203.0.113.7:53"), 10));
        state.record_contact(endpoint("203.0.113.7:53"));
        assert!(state.accept_reply(endpoint("203.0.113.7:53"), 10));
        // Budget spent: the next reply is rate-limited, not forwarded.
        assert!(!state.accept_reply(endpoint("203.0.113.7:53"), 10));
    }

    #[tokio::test]
    async fn dns_cache_hit_skips_revalidation_and_expired_entries_resolve_again() {
        let policy = TargetPolicy::allow_private();
        let mut forwarder = UdpForwarder::new();
        // Seed a sentinel answer no real resolution of this target would
        // return; getting it back proves the cache served the lookup.
        let sentinel = vec![endpoint("198.51.100.9:53")];
        forwarder.store("127.0.0.1:53".into(), sentinel.clone(), Instant::now());
        assert_eq!(
            forwarder.resolve("127.0.0.1:53", &policy).await.unwrap(),
            sentinel
        );

        // An expired entry is revalidated instead of served.
        forwarder.store(
            "127.0.0.1:53".into(),
            sentinel,
            Instant::now() - DNS_CACHE_TTL - Duration::from_secs(1),
        );
        assert_eq!(
            forwarder.resolve("127.0.0.1:53", &policy).await.unwrap(),
            vec![endpoint("127.0.0.1:53")]
        );
    }

    #[test]
    fn dns_cache_cap_evicts_the_oldest_entry() {
        let start = Instant::now();
        let mut forwarder = UdpForwarder::new();
        for index in 0..MAX_DNS_CACHE_ENTRIES {
            forwarder.store(
                format!("host-{index}.example:53"),
                vec![endpoint("203.0.113.7:53")],
                start + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(forwarder.cache.len(), MAX_DNS_CACHE_ENTRIES);
        forwarder.store(
            "fresh.example:53".into(),
            vec![endpoint("198.51.100.9:53")],
            start + Duration::from_secs(2),
        );
        assert_eq!(forwarder.cache.len(), MAX_DNS_CACHE_ENTRIES);
        assert!(!forwarder.cache.contains_key("host-0.example:53"));
        assert!(forwarder.cache.contains_key("fresh.example:53"));
    }
}
