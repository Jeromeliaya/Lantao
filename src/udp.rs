use crate::{
    core::BoxIo,
    server::TargetPolicy,
    wire::{self, Frame, Packet},
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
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
    ensure!(
        packet.payload.len() <= wire::MAX_UDP_PAYLOAD,
        "UDP payload too large"
    );
    let bytes = wire::encode(packet)?;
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
    let ipv4 = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let ipv6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let (responses, mut rx) = tokio::sync::mpsc::channel::<Packet>(256);
    let mut readers = vec![spawn_udp_reader(ipv4.clone(), responses.clone())];
    if let Some(socket) = ipv6.as_ref() {
        readers.push(spawn_udp_reader(socket.clone(), responses));
    }

    let result = async {
        let ids = AtomicU32::new(rand::random());
        let mut reassembly = Reassembly::default();
        let mut deadline = TokioInstant::now() + idle;
        loop {
            let forwarded = tokio::select! {
                _ = time::sleep_until(deadline) => break,
                incoming = conn.read_datagram() => {
                    let bytes = incoming?;
                    if let Some(bytes) = reassembly.push(&bytes)? {
                        if let Ok(packet) = wire::decode::<Packet>(&bytes) {
                            if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                                forward_packet(&ipv4, ipv6.as_deref(), &packet, &policy).await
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
                    if send_packet(&conn, &ids, &packet).await.is_ok() {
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
    let ipv4 = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let ipv6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Packet>(128);
    let mut readers = vec![spawn_udp_reader(ipv4.clone(), tx.clone())];
    if let Some(socket) = ipv6.as_ref() {
        readers.push(spawn_udp_reader(socket.clone(), tx));
    }
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::default();

    let result = async {
        let mut deadline = TokioInstant::now() + idle;
        loop {
            let forwarded = tokio::select! {
                _ = time::sleep_until(deadline) => break,
                incoming = frame_reader.read(&mut rd) => match incoming? {
                    Some(Frame::Datagram(packet)) => {
                        if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            forward_packet(&ipv4, ipv6.as_deref(), &packet, &policy).await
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
                        wire::write(&mut wr, &Frame::Datagram(packet)).await?;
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
            wire::write(&mut wr, &Frame::Close),
        )
        .await;
    }
    result
}

fn spawn_udp_reader(
    socket: Arc<UdpSocket>,
    tx: tokio::sync::mpsc::Sender<Packet>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0; wire::MAX_UDP_PAYLOAD];
        while let Ok((n, source)) = socket.recv_from(&mut buffer).await {
            if n > wire::MAX_UDP_PAYLOAD {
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
) -> bool {
    if packet.payload.len() > wire::MAX_UDP_PAYLOAD {
        return false;
    }
    let Ok(addresses) = policy.validate_target(&packet.target).await else {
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
    mut control: TcpStream,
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
                        let _ = send_packet(&conn, &ids, &packet).await;
                    }
                }
            }
            incoming = conn.read_datagram() => {
                let bytes = incoming?;
                if let Some(bytes) = reassembly.push(&bytes)? {
                    if let Ok(packet) = wire::decode::<Packet>(&bytes) {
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

pub async fn client_stream_loop(io: BoxIo, udp: UdpSocket, mut control: TcpStream) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::default();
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
                        wire::write(&mut wr, &Frame::Datagram(Packet { target, payload })).await?;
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
        wire::write(&mut wr, &Frame::Close),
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
        assert!(forward_packet(&ipv4, None, &packet, &policy).await);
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
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let reader = spawn_udp_reader(socket, tx);
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
}
