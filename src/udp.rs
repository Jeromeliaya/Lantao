use crate::{
    core::BoxIo,
    server::TargetPolicy,
    wire::{self, Frame, Packet, WireVersion},
    MutexExt as _,
};
use anyhow::{ensure, Result};
use bytes::{Bytes, BytesMut};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    net::{SocketAddr, SocketAddrV6},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::{self, Instant as TokioInstant},
};

/// Payload bytes per QUIC datagram fragment. With the 8-byte fragment header
/// this stays inside the 1200-byte datagram size receivers accept, matching
/// the typical QUIC path MTU while cutting fragment counts by about 13%
/// compared with the previous 1000-byte chunk.
const FRAGMENT_DATA: usize = 1150;
const FRAGMENT_HEADER: usize = 8;
const MAX_FRAGMENTS: usize = 128;
/// Batches for UDP-over-TCP fallback writes.
const STREAM_WRITE_BATCH_FRAMES: usize = 32;
const STREAM_WRITE_BATCH_BYTES: usize = 64 * 1024;
const MAX_PACKET: usize = 70 * 1024;
const MAX_REASSEMBLY: usize = 4 * 1024 * 1024;
const MAX_MESSAGES: usize = 256;
/// QUIC DATAGRAM is unreliable, so losing one fragment of a multi-fragment
/// message would discard the whole message. Receivers ask for the missing
/// fragments with a bounded NACK control datagram instead.
///
/// Control datagram layout (all big-endian):
/// `[NACK_MAGIC u32][0u16][0u16][message_id u32][missing bitmap 16 bytes]`.
/// The zero index/count pair keeps peers that predate NACK parsing safe: they
/// see `count == 0`, treat the datagram as malformed, and drop it without
/// touching any reassembly state.
const NACK_MAGIC: u32 = 0x4c54_4e4b;
const NACK_BITMAP_BYTES: usize = MAX_FRAGMENTS / 8;
const NACK_LEN: usize = FRAGMENT_HEADER + 4 + NACK_BITMAP_BYTES;
/// Grace period for reordering before the first NACK for a message.
const NACK_INITIAL_DELAY: Duration = Duration::from_millis(20);
/// Upper bound for the RTT-scaled initial grace period, so long-RTT paths
/// still recover promptly rather than waiting for stale fragments.
const NACK_INITIAL_DELAY_MAX: Duration = Duration::from_millis(100);
/// Minimum delay before repeating a NACK when fragments are still missing.
const NACK_RETRY_DELAY: Duration = Duration::from_millis(40);
/// Upper bound for the RTT-scaled retry delay. Keeping it below the sender's
/// cache TTL ensures the second NACK can still be answered.
const NACK_RETRY_DELAY_MAX: Duration = Duration::from_millis(2500);

/// How long to wait before sending the first NACK. On high-RTT paths a burst
/// of fragments can still be in flight after 20 ms, so spending the first
/// NACK that early would request fragments that are not lost and consume one
/// of the two repair budgets. Scale with RTT while keeping the 20 ms floor.
fn nack_initial_delay(rtt: Duration) -> Duration {
    NACK_INITIAL_DELAY.max((rtt / 4).min(NACK_INITIAL_DELAY_MAX))
}

/// How long to wait before repeating a NACK. On high-RTT paths the first
/// retransmission cannot arrive within a fixed 40 ms, so retrying that early
/// would consume both the NACK and resend budgets before the repair has a
/// chance to land. Scale the retry with the connection RTT, keeping the
/// 40 ms floor for low-latency paths and a cap below the cache lifetime.
fn nack_retry_delay(rtt: Duration) -> Duration {
    NACK_RETRY_DELAY
        .max(rtt + rtt / 2)
        .min(NACK_RETRY_DELAY_MAX)
}
/// Stop requesting after this many NACKs for one message.
const MAX_NACKS_PER_MESSAGE: u8 = 2;
/// How many times one cached message may be resent in response to NACKs.
const MAX_RESENDS_PER_MESSAGE: u8 = 2;
/// Recently sent multi-fragment messages retained for NACK retransmission.
const FRAGMENT_CACHE_MESSAGES: usize = 128;
const FRAGMENT_CACHE_BYTES: usize = 2 * 1024 * 1024;
/// Minimum lifetime for incomplete reassemblies and cached sent fragments.
/// On high-RTT paths the second NACK or its retransmission can still be in
/// flight after 5 s, so the window scales with the connection RTT up to
/// [`FRAGMENT_CACHE_TTL_MAX`]; memory stays bounded by the message and byte
/// limits regardless of TTL.
const FRAGMENT_CACHE_TTL: Duration = Duration::from_secs(5);
const FRAGMENT_CACHE_TTL_MAX: Duration = Duration::from_secs(15);
// Remember only IDs, not payloads. The fixed lease covers the sender's maximum
// repair-cache lifetime; duplicates cannot extend it or grow memory unboundedly.
const COMPLETED_MESSAGE_LIMIT: usize = 1024;
const COMPLETED_MESSAGE_TTL: Duration = FRAGMENT_CACHE_TTL_MAX;

fn fragment_ttl(rtt: Duration) -> Duration {
    FRAGMENT_CACHE_TTL
        .max(rtt.saturating_mul(3))
        .min(FRAGMENT_CACHE_TTL_MAX)
}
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
/// Failed resolutions are cached briefly as well, so a repeated request to an
/// unreachable or rejected name fails fast instead of paying the DNS timeout
/// again on every packet.
const DNS_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);
/// UDP resolutions run off the association loop; one stuck lookup must not
/// stall replies, NACK timers or other datagrams, so it gets a shorter
/// deadline than the generic 10-second TCP target lookup.
const UDP_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bound the work spawned by unique-target floods: one task per pending
/// target, and only the newest few packets held while it resolves.
const MAX_PENDING_RESOLUTIONS: usize = 64;
const MAX_QUEUED_PACKETS_PER_TARGET: usize = 8;
/// `(target, validated addresses)` sent from a resolver task back to the
/// association loop; `None` means validation or resolution failed.
type ResolutionResult = (Arc<str>, Option<Arc<[SocketAddr]>>);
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
/// `order` indexes the same entries by time so eviction at capacity is O(log n)
/// instead of a linear scan of every live endpoint.
#[derive(Default)]
struct ContactedEndpoints {
    entries: HashMap<SocketAddr, Instant>,
    order: BTreeSet<(Instant, SocketAddr)>,
}

impl ContactedEndpoints {
    fn record(&mut self, address: SocketAddr, now: Instant) {
        let address = normalize_endpoint(address);
        if let Some(old) = self.entries.insert(address, now) {
            self.order.remove(&(old, address));
        }
        self.order.insert((now, address));
        while self.entries.len() > MAX_CONTACTED_ENDPOINTS {
            let Some(&(at, oldest)) = self.order.first() else {
                break;
            };
            self.order.pop_first();
            if self.entries.get(&oldest) == Some(&at) {
                self.entries.remove(&oldest);
            }
        }
    }

    /// True only for a previously contacted endpoint that has not expired.
    /// An accepted reply refreshes the endpoint, so long-lived flows stay
    /// eligible without needing outbound packets to keep them alive.
    fn accepts(&mut self, address: SocketAddr, now: Instant) -> bool {
        let address = normalize_endpoint(address);
        let Some(at) = self.entries.get(&address).copied() else {
            return false;
        };
        if now.saturating_duration_since(at) <= CONTACTED_ENDPOINT_TTL {
            self.entries.insert(address, now);
            self.order.remove(&(at, address));
            self.order.insert((now, address));
            true
        } else {
            self.entries.remove(&address);
            self.order.remove(&(at, address));
            false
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
            .lock_unpoisoned()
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

/// A cached resolution outcome. Failures are cached too (for a shorter
/// time) so a slow or unreachable name cannot make every packet to it pay a
/// fresh DNS timeout.
#[derive(Clone)]
enum CachedResolution {
    Resolved(Arc<[SocketAddr]>),
    Failed,
}

impl CachedResolution {
    fn ttl(&self) -> Duration {
        match self {
            Self::Resolved(_) => DNS_CACHE_TTL,
            Self::Failed => DNS_NEGATIVE_CACHE_TTL,
        }
    }
}

/// Outbound side of an association: rate budget, the validated-target cache
/// and packets waiting on in-flight resolutions. Owned by the forwarding loop,
/// so it needs no locking.
struct UdpForwarder {
    outbound: AssociationRateLimiter,
    cache: HashMap<Arc<str>, (CachedResolution, Instant)>,
    expiry: BTreeSet<(Instant, Arc<str>)>,
    /// Targets currently being resolved off the association loop, each with the
    /// most recent outbound packets held for them until the answer arrives.
    pending: HashMap<Arc<str>, VecDeque<Packet>>,
}

impl UdpForwarder {
    fn new() -> Self {
        Self {
            outbound: AssociationRateLimiter::new(Instant::now()),
            cache: HashMap::new(),
            expiry: BTreeSet::new(),
            pending: HashMap::new(),
        }
    }

    /// Cached outcome for `target`, if still within its validity window.
    /// Hits share the answer without extending its validation lifetime.
    fn lookup(&self, target: &str, now: Instant) -> Option<CachedResolution> {
        let (resolution, at) = self.cache.get(target)?;
        (now.saturating_duration_since(*at) <= resolution.ttl()).then(|| resolution.clone())
    }

    /// Queue `packet` behind an in-flight resolution for its target, starting
    /// one when none is running. Both the number of pending targets and the
    /// packets queued per target are bounded; excess packets are dropped, as
    /// UDP senders already tolerate.
    fn queue_or_resolve(
        &mut self,
        packet: Packet,
        policy: &TargetPolicy,
        resolve_tx: &tokio::sync::mpsc::Sender<ResolutionResult>,
    ) -> bool {
        if let Some(queue) = self.pending.get_mut(packet.target.as_str()) {
            if queue.len() < MAX_QUEUED_PACKETS_PER_TARGET {
                queue.push_back(packet);
            }
            return false;
        }
        if self.pending.len() >= MAX_PENDING_RESOLUTIONS {
            return false;
        }
        let target: Arc<str> = Arc::from(packet.target.as_str());
        let mut queue = VecDeque::with_capacity(1);
        queue.push_back(packet);
        self.pending.insert(target.clone(), queue);
        let tx = resolve_tx.clone();
        let policy = policy.clone();
        tokio::spawn(async move {
            let result = tokio::time::timeout(UDP_RESOLVE_TIMEOUT, policy.validate_target(&target))
                .await
                .ok()
                .and_then(|validated| validated.ok())
                .map(Arc::<[SocketAddr]>::from);
            let _ = tx.send((target, result)).await;
        });
        false
    }

    fn store(&mut self, target: Arc<str>, resolution: CachedResolution, now: Instant) {
        if let Some((key, (_, at))) = self.cache.remove_entry(&target) {
            self.expiry.remove(&(at, key));
        }
        // Evict in validation order, without scanning unrelated live entries.
        while let Some((at, key)) = self.expiry.first() {
            let fresh = self.cache.get(key).is_some_and(|(resolution, _)| {
                now.saturating_duration_since(*at) <= resolution.ttl()
            });
            if self.cache.len() < MAX_DNS_CACHE_ENTRIES && fresh {
                break;
            }
            let (_, oldest) = self.expiry.pop_first().unwrap();
            self.cache.remove(&oldest);
        }
        self.expiry.insert((now, target.clone()));
        self.cache.insert(target, (resolution, now));
    }

    /// Record a finished resolution and flush the packets that were queued
    /// for it. Returns true when at least one queued packet was sent.
    async fn finish_resolution(
        &mut self,
        ipv4: &UdpSocket,
        ipv6: Option<&UdpSocket>,
        target: Arc<str>,
        result: Option<Arc<[SocketAddr]>>,
        state: &UdpAssociationState,
    ) -> bool {
        let now = Instant::now();
        let queued = self.pending.remove(&target).unwrap_or_default();
        match result {
            Some(addresses) => {
                self.store(target, CachedResolution::Resolved(addresses.clone()), now);
                let mut forwarded = false;
                for packet in queued {
                    if send_to_addresses(ipv4, ipv6, &addresses, &packet.payload, state).await {
                        forwarded = true;
                    }
                }
                forwarded
            }
            None => {
                self.store(target, CachedResolution::Failed, now);
                false
            }
        }
    }
}

/// Point-in-time view of UDP-over-QUIC datagram recovery activity for one
/// association, exposed through the client status snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RecoverySnapshot {
    /// NACK control datagrams the receiver scheduled for missing fragments.
    pub nacks_sent: u64,
    /// NACK control datagrams accepted from the peer.
    pub nacks_received: u64,
    /// Fragments retransmitted in response to accepted NACKs.
    pub fragments_resent: u64,
    /// Multi-fragment messages delivered after at least one NACK was sent.
    pub messages_recovered: u64,
    /// Incomplete messages dropped after NACKs failed to recover them.
    pub messages_abandoned: u64,
    /// Accepted NACKs the sender could not answer (expired, evicted, or the
    /// resend budget was already spent).
    pub resend_misses: u64,
    /// Messages whose complete fragment list was accepted by Quinn locally.
    /// This is not proof of delivery to the peer or target.
    pub messages_sent: u64,
    /// Messages that could not be built or completely accepted locally.
    /// Some prefix fragments may still be recoverable by the peer.
    pub messages_dropped: u64,
    /// Identical in-progress duplicates and fragments for remembered completed IDs.
    pub duplicate_fragments_dropped: u64,
}

impl std::ops::AddAssign for RecoverySnapshot {
    fn add_assign(&mut self, rhs: Self) {
        self.nacks_sent = self.nacks_sent.saturating_add(rhs.nacks_sent);
        self.nacks_received = self.nacks_received.saturating_add(rhs.nacks_received);
        self.fragments_resent = self.fragments_resent.saturating_add(rhs.fragments_resent);
        self.messages_recovered = self
            .messages_recovered
            .saturating_add(rhs.messages_recovered);
        self.messages_abandoned = self
            .messages_abandoned
            .saturating_add(rhs.messages_abandoned);
        self.resend_misses = self.resend_misses.saturating_add(rhs.resend_misses);
        self.messages_sent = self.messages_sent.saturating_add(rhs.messages_sent);
        self.messages_dropped = self.messages_dropped.saturating_add(rhs.messages_dropped);
        self.duplicate_fragments_dropped = self
            .duplicate_fragments_dropped
            .saturating_add(rhs.duplicate_fragments_dropped);
    }
}

/// Shared counters filled by the receiver (`Reassembly`) and the sender
/// (`FragmentSender`) of one UDP-over-QUIC association.
#[derive(Default)]
pub struct RecoveryCounters {
    nacks_sent: AtomicU64,
    nacks_received: AtomicU64,
    fragments_resent: AtomicU64,
    messages_recovered: AtomicU64,
    messages_abandoned: AtomicU64,
    resend_misses: AtomicU64,
    messages_sent: AtomicU64,
    messages_dropped: AtomicU64,
    duplicate_fragments_dropped: AtomicU64,
}

impl RecoveryCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> RecoverySnapshot {
        RecoverySnapshot {
            nacks_sent: self.nacks_sent.load(Ordering::Relaxed),
            nacks_received: self.nacks_received.load(Ordering::Relaxed),
            fragments_resent: self.fragments_resent.load(Ordering::Relaxed),
            messages_recovered: self.messages_recovered.load(Ordering::Relaxed),
            messages_abandoned: self.messages_abandoned.load(Ordering::Relaxed),
            resend_misses: self.resend_misses.load(Ordering::Relaxed),
            messages_sent: self.messages_sent.load(Ordering::Relaxed),
            messages_dropped: self.messages_dropped.load(Ordering::Relaxed),
            duplicate_fragments_dropped: self.duplicate_fragments_dropped.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_send(&self, outcome: SendOutcome) {
        let counter = match outcome {
            SendOutcome::Sent => &self.messages_sent,
            SendOutcome::Dropped => &self.messages_dropped,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct CompletedMessages {
    ids: HashSet<u32>,
    order: VecDeque<(Instant, u32)>,
}

impl CompletedMessages {
    fn expire(&mut self, now: Instant) {
        while let Some(&(at, id)) = self.order.front() {
            if now.saturating_duration_since(at) <= COMPLETED_MESSAGE_TTL {
                break;
            }
            self.order.pop_front();
            self.ids.remove(&id);
        }
    }

    fn remember(&mut self, id: u32, now: Instant) {
        self.expire(now);
        if self.ids.contains(&id) {
            return;
        }
        if self.order.len() >= COMPLETED_MESSAGE_LIMIT {
            let (_, old_id) = self.order.pop_front().expect("full completion cache");
            self.ids.remove(&old_id);
        }
        self.ids.insert(id);
        self.order.push_back((now, id));
    }
}

struct Reassembly {
    entries: HashMap<u32, Entry>,
    completed: CompletedMessages,
    // One key per live message per index; never retain stale timers on ID reuse.
    activity: BTreeSet<(Instant, u32)>,
    nacks: BTreeSet<(Instant, u32)>,
    bytes: usize,
    initial_delay: Duration,
    retry_delay: Duration,
    ttl: Duration,
    counters: Arc<RecoveryCounters>,
}

impl Default for Reassembly {
    fn default() -> Self {
        Self::with_counters(RecoveryCounters::new())
    }
}

struct Entry {
    count: u16,
    parts: Vec<Option<Bytes>>,
    remaining: u16,
    size: usize,
    at: Instant,
    /// When to send the next NACK for missing fragments, if any.
    nack_due: Option<Instant>,
    nacks_sent: u8,
}

impl Reassembly {
    fn with_counters(counters: Arc<RecoveryCounters>) -> Self {
        Self {
            entries: HashMap::new(),
            completed: CompletedMessages::default(),
            activity: BTreeSet::new(),
            nacks: BTreeSet::new(),
            bytes: 0,
            initial_delay: NACK_INITIAL_DELAY,
            retry_delay: NACK_RETRY_DELAY,
            ttl: FRAGMENT_CACHE_TTL,
            counters,
        }
    }

    /// Accept an owned datagram. Single-fragment messages are returned as a
    /// zero-copy slice of `data`; multi-fragment messages keep each fragment
    /// as a slice and are concatenated once when complete.
    fn push(&mut self, data: Bytes) -> Result<Option<Bytes>> {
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
        if count > 1 && self.completed.ids.contains(&id) {
            self.counters
                .duplicate_fragments_dropped
                .fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        if !self.entries.contains_key(&id) {
            if self.entries.len() >= MAX_MESSAGES {
                return Ok(None);
            }
            let payload = data.slice(8..);
            if count == 1 {
                return Ok((self.bytes.saturating_add(payload.len()) <= MAX_REASSEMBLY
                    && payload.len() <= MAX_PACKET)
                    .then_some(payload));
            }
            let now = Instant::now();
            let due = now + self.initial_delay;
            self.nacks.insert((due, id));
            self.entries.insert(
                id,
                Entry {
                    count,
                    remaining: count,
                    parts: vec![None; count as usize],
                    size: 0,
                    at: now,
                    nack_due: Some(due),
                    nacks_sent: 0,
                },
            );
        }
        let payload = data.slice(8..);
        let payload_len = payload.len();
        let Some(entry) = self.entries.get_mut(&id) else {
            return Ok(None);
        };
        if entry.count != count {
            self.remove(id);
            return Ok(None);
        }
        let slot = &mut entry.parts[index as usize];
        if let Some(old) = slot {
            if old[..] != payload[..] {
                self.remove(id);
            } else {
                self.counters
                    .duplicate_fragments_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(None);
        }
        if self.bytes.saturating_add(payload_len) > MAX_REASSEMBLY
            || entry.size.saturating_add(payload_len) > MAX_PACKET
        {
            self.remove(id);
            return Ok(None);
        }
        *slot = Some(payload);
        entry.size += payload_len;
        if entry.remaining != entry.count {
            self.activity.remove(&(entry.at, id));
        }
        entry.remaining -= 1;
        self.bytes += payload_len;
        if entry.remaining == 0 {
            let entry = self.remove(id).unwrap();
            let recovered = entry.nacks_sent > 0;
            let mut out = BytesMut::with_capacity(entry.size);
            for part in entry.parts {
                out.extend_from_slice(&part.unwrap());
            }
            if out.len() > MAX_PACKET {
                return Ok(None);
            }
            self.completed.remember(id, Instant::now());
            if recovered {
                self.counters
                    .messages_recovered
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(Some(out.freeze()))
        } else {
            entry.at = Instant::now();
            self.activity.insert((entry.at, id));
            Ok(None)
        }
    }

    /// Earliest time a NACK is due for any incomplete message.
    fn next_nack_deadline(&self) -> Option<Instant> {
        self.nacks.first().map(|&(due, _)| due)
    }

    /// Adapt the initial reordering grace period, the retry interval and the
    /// incomplete-message lifetime to the current connection RTT.
    fn set_rtt(&mut self, rtt: Duration) {
        self.initial_delay = nack_initial_delay(rtt);
        self.retry_delay = nack_retry_delay(rtt);
        self.ttl = fragment_ttl(rtt);
    }

    /// Build and consume all NACK datagrams that are due at `now`. Each
    /// message is asked for at most `MAX_NACKS_PER_MESSAGE` times.
    fn take_due_nacks(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let retry_delay = self.retry_delay;
        let due_count = self.nacks.range(..=(now, u32::MAX)).count();
        let mut out = Vec::with_capacity(due_count);
        while let Some(&(due, id)) = self.nacks.first() {
            if due > now {
                break;
            }
            self.nacks.pop_first();
            let entry = self.entries.get_mut(&id).expect("indexed NACK");
            let mut bitmap = [0u8; NACK_BITMAP_BYTES];
            let mut missing = false;
            for (index, part) in entry.parts.iter().enumerate() {
                if part.is_none() {
                    bitmap[index / 8] |= 1 << (index % 8);
                    missing = true;
                }
            }
            if !missing {
                entry.nack_due = None;
                continue;
            }
            let mut nack = Vec::with_capacity(NACK_LEN);
            nack.extend_from_slice(&NACK_MAGIC.to_be_bytes());
            nack.extend_from_slice(&0u16.to_be_bytes());
            nack.extend_from_slice(&0u16.to_be_bytes());
            nack.extend_from_slice(&id.to_be_bytes());
            nack.extend_from_slice(&bitmap);
            out.push(nack);
            entry.nacks_sent = entry.nacks_sent.saturating_add(1);
            entry.nack_due = (entry.nacks_sent < MAX_NACKS_PER_MESSAGE).then(|| now + retry_delay);
            if let Some(next) = entry.nack_due {
                self.nacks.insert((next, id));
            }
        }
        if !out.is_empty() {
            self.counters
                .nacks_sent
                .fetch_add(out.len() as u64, Ordering::Relaxed);
        }
        out
    }

    fn expire(&mut self) {
        self.expire_at(Instant::now());
    }
    fn expire_at(&mut self, now: Instant) {
        self.completed.expire(now);
        while let Some(&(at, id)) = self.activity.first() {
            if now.saturating_duration_since(at) <= self.ttl {
                break;
            }
            self.remove(id);
        }
    }
    fn remove(&mut self, id: u32) -> Option<Entry> {
        let entry = self.entries.remove(&id)?;
        self.activity.remove(&(entry.at, id));
        if let Some(due) = entry.nack_due {
            self.nacks.remove(&(due, id));
        }
        self.bytes -= entry.size;
        if entry.remaining > 0 && entry.nacks_sent > 0 {
            self.counters
                .messages_abandoned
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(entry)
    }
}

/// Decode a NACK control datagram into `(message_id, missing bitmap)`.
/// Anything that is not exactly a well-formed NACK is ignored so ordinary
/// data fragments (and future control types) fall through to reassembly.
fn parse_nack(data: &[u8]) -> Option<(u32, [u8; NACK_BITMAP_BYTES])> {
    if data.len() != NACK_LEN {
        return None;
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let index = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let count = u16::from_be_bytes(data[6..8].try_into().ok()?);
    if magic != NACK_MAGIC || index != 0 || count != 0 {
        return None;
    }
    let message_id = u32::from_be_bytes(data[8..12].try_into().ok()?);
    let bitmap: [u8; NACK_BITMAP_BYTES] = data[12..NACK_LEN].try_into().ok()?;
    Some((message_id, bitmap))
}

struct CachedFragments {
    id: u32,
    parts: Vec<Bytes>,
    bytes: usize,
    at: Instant,
    resends: u8,
}

/// Bounded, insertion-ordered cache of recently sent multi-fragment messages
/// so NACKs can be answered without retaining the whole association history.
struct FragmentCache {
    messages: VecDeque<CachedFragments>,
    bytes: usize,
    /// Current entry lifetime, refreshed from the connection RTT by the sender
    /// before each operation.
    ttl: Duration,
}

impl Default for FragmentCache {
    fn default() -> Self {
        Self {
            messages: VecDeque::new(),
            bytes: 0,
            ttl: FRAGMENT_CACHE_TTL,
        }
    }
}

impl FragmentCache {
    fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
    }

    fn remember(&mut self, id: u32, parts: Vec<Bytes>, now: Instant) {
        let bytes: usize = parts.iter().map(Bytes::len).sum();
        if bytes > FRAGMENT_CACHE_BYTES {
            return;
        }
        self.expire(now);
        while self.messages.len() >= FRAGMENT_CACHE_MESSAGES
            || self.bytes + bytes > FRAGMENT_CACHE_BYTES
        {
            let Some(old) = self.messages.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }
        self.messages.push_back(CachedFragments {
            id,
            parts,
            bytes,
            at: now,
            resends: 0,
        });
        self.bytes += bytes;
    }

    fn expire(&mut self, now: Instant) {
        while let Some(front) = self.messages.front() {
            if now.saturating_duration_since(front.at) <= self.ttl {
                break;
            }
            let old = self.messages.pop_front().expect("front exists");
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }
    }

    /// Select the cached fragments set in `bitmap` for retransmission.
    /// Unknown or expired messages, empty bitmaps and messages already resent
    /// `MAX_RESENDS_PER_MESSAGE` times yield `None`. A message that is actively
    /// being repaired gets a fresh eviction lease so newer traffic cannot push
    /// it out before the next NACK arrives; the lease is bounded by the resend
    /// limit and the cache TTL.
    fn plan_resend(
        &mut self,
        id: u32,
        bitmap: &[u8; NACK_BITMAP_BYTES],
        now: Instant,
    ) -> Option<Vec<Bytes>> {
        self.expire(now);
        let pos = self.messages.iter().position(|message| message.id == id)?;
        if self.messages[pos].resends >= MAX_RESENDS_PER_MESSAGE {
            return None;
        }
        let requested = bitmap
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum::<usize>();
        let mut out = Vec::with_capacity(requested.min(self.messages[pos].parts.len()));
        for (index, part) in self.messages[pos].parts.iter().enumerate() {
            if bitmap[index / 8] & (1 << (index % 8)) != 0 {
                out.push(part.clone());
            }
        }
        if out.is_empty() {
            return None;
        }
        let mut entry = self.messages.remove(pos).expect("position is valid");
        entry.at = now;
        self.messages.push_back(entry);
        Some(out)
    }

    fn record_resend(&mut self, id: u32) {
        if let Some(message) = self.messages.iter_mut().find(|message| message.id == id) {
            message.resends = message.resends.saturating_add(1);
        }
    }
}

/// Result of trying to put one UDP message on the wire as QUIC datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Every fragment was accepted by the connection.
    Sent,
    /// The message was dropped for a reason specific to it (too large for
    /// the path MTU or framing limit, or datagram support unavailable). The
    /// connection stays usable for other messages.
    Dropped,
}

/// Per-direction sender state for one UDP-over-QUIC association: message ids
/// plus the retransmission cache used to answer peer NACKs.
pub struct FragmentSender {
    ids: AtomicU32,
    cache: StdMutex<FragmentCache>,
    counters: Arc<RecoveryCounters>,
}

impl Default for FragmentSender {
    fn default() -> Self {
        Self::new()
    }
}

impl FragmentSender {
    pub fn new() -> Self {
        Self::with_counters(RecoveryCounters::new())
    }

    fn with_counters(counters: Arc<RecoveryCounters>) -> Self {
        Self {
            ids: AtomicU32::new(rand::random()),
            cache: StdMutex::new(FragmentCache::default()),
            counters,
        }
    }

    pub async fn send_packet(
        &self,
        conn: &quinn::Connection,
        packet: &Packet,
        version: WireVersion,
    ) -> Result<SendOutcome> {
        self.send_datagram_parts(conn, &packet.target, &packet.payload, version)
    }

    /// Encode and send one packet from borrowed target and payload slices.
    /// Avoids materialising an owned `Packet` and copying the payload into an
    /// intermediate `Bytes`; the fragments still share one allocation.
    ///
    /// Errors are reserved for a lost connection. Per-message failures such
    /// as an oversized payload or datagram size are reported as
    /// [`SendOutcome::Dropped`] so one bad message cannot tear down the
    /// association.
    pub fn send_datagram_parts(
        &self,
        conn: &quinn::Connection,
        target: &str,
        payload: &[u8],
        version: WireVersion,
    ) -> Result<SendOutcome> {
        let message_id = self.ids.fetch_add(1, Ordering::Relaxed);
        let parts = match build_fragments_parts(message_id, target, payload, conn, version) {
            Ok(parts) => parts,
            Err(err) => {
                tracing::debug!(%err, "dropping UDP datagram that cannot be fragmented");
                self.counters.record_send(SendOutcome::Dropped);
                return Ok(SendOutcome::Dropped);
            }
        };
        // Cache before sending: once any subset of the fragments reaches the
        // receiver it may NACK the missing indices while this send loop is
        // still blocked or after a later fragment is dropped.
        if parts.len() > 1 {
            let mut cache = self.cache.lock_unpoisoned();
            cache.set_ttl(fragment_ttl(conn.rtt()));
            cache.remember(message_id, parts.clone(), Instant::now());
        }
        match send_fragments(conn, &parts) {
            Ok(outcome) => {
                self.counters.record_send(outcome);
                Ok(outcome)
            }
            Err(error) => {
                self.counters.record_send(SendOutcome::Dropped);
                Err(error)
            }
        }
    }

    /// Handle a NACK control datagram from the peer, resending the requested
    /// fragments of a cached message. Returns `true` when `data` was a NACK
    /// (whether or not any fragment could still be resent).
    pub fn handle_nack(&self, conn: &quinn::Connection, data: &[u8]) -> bool {
        let Some((message_id, bitmap)) = parse_nack(data) else {
            return false;
        };
        self.counters.nacks_received.fetch_add(1, Ordering::Relaxed);
        let resend = {
            let mut cache = self.cache.lock_unpoisoned();
            cache.set_ttl(fragment_ttl(conn.rtt()));
            cache.plan_resend(message_id, &bitmap, Instant::now())
        };
        match resend {
            Some(parts) => {
                let mut sent_any = false;
                for part in parts {
                    match conn.send_datagram(part) {
                        Ok(()) => {
                            sent_any = true;
                            self.counters
                                .fragments_resent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                            self.counters.resend_misses.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(err) => {
                            tracing::debug!(%err, "UDP NACK fragment resend deferred or dropped");
                        }
                    }
                }
                if sent_any {
                    self.cache.lock_unpoisoned().record_resend(message_id);
                }
            }
            None => {
                self.counters.resend_misses.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }
}

fn build_fragments(
    message_id: u32,
    packet: &Packet,
    conn: &quinn::Connection,
    version: WireVersion,
) -> Result<Vec<Bytes>> {
    build_fragments_parts(message_id, &packet.target, &packet.payload, conn, version)
}

fn build_fragments_parts(
    message_id: u32,
    target: &str,
    payload: &[u8],
    conn: &quinn::Connection,
    version: WireVersion,
) -> Result<Vec<Bytes>> {
    ensure!(
        payload.len() <= wire::MAX_UDP_PAYLOAD,
        "UDP payload too large"
    );
    let encoded_len = wire::packet_encoded_len_for(version, target.len(), payload.len())?;
    ensure!(encoded_len <= MAX_PACKET, "UDP packet too large");
    let mtu = conn
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("QUIC DATAGRAM is not available"))?;
    let chunk = FRAGMENT_DATA.min(mtu.saturating_sub(FRAGMENT_HEADER));
    ensure!(chunk > 0, "QUIC datagram MTU too small");
    let count = encoded_len.max(1).div_ceil(chunk);
    ensure!(count <= MAX_FRAGMENTS, "too many UDP fragments");
    // Pack all fragments into one allocation; each returned `Bytes` is a
    // zero-copy slice of it. Fragment headers are written inline while the
    // packet is encoded straight into the final buffer.
    let mut buffer = BytesMut::with_capacity(encoded_len + count * FRAGMENT_HEADER);
    let mut index = 0usize;
    let mut filled = 0usize;
    wire::visit_packet_parts_encoded(version, target.as_bytes(), payload, |piece| {
        let mut rest = piece;
        while !rest.is_empty() {
            if filled == 0 {
                buffer.extend_from_slice(&message_id.to_be_bytes());
                buffer.extend_from_slice(&(index as u16).to_be_bytes());
                buffer.extend_from_slice(&(count as u16).to_be_bytes());
            }
            let take = (chunk - filled).min(rest.len());
            buffer.extend_from_slice(&rest[..take]);
            filled += take;
            rest = &rest[take..];
            if filled == chunk {
                index += 1;
                filled = 0;
            }
        }
        Ok(())
    })?;
    let bytes = buffer.freeze();
    let mut parts = Vec::with_capacity(count);
    let mut start = 0usize;
    for part_index in 0..count {
        let remaining = encoded_len.saturating_sub(part_index * chunk);
        let data_len = remaining.min(chunk);
        let end = start + FRAGMENT_HEADER + data_len;
        parts.push(bytes.slice(start..end));
        start = end;
    }
    Ok(parts)
}

/// Send every fragment of one message. Only a lost connection is an error;
/// datagram-size and support errors drop this message and leave the
/// connection usable for the rest of the association.
fn send_fragments(conn: &quinn::Connection, parts: &[Bytes]) -> Result<SendOutcome> {
    for part in parts {
        match conn.send_datagram(part.clone()) {
            Ok(()) => {}
            Err(quinn::SendDatagramError::ConnectionLost(err)) => return Err(err.into()),
            Err(err) => {
                tracing::debug!(%err, "dropping UDP datagram fragment");
                return Ok(SendOutcome::Dropped);
            }
        }
    }
    Ok(SendOutcome::Sent)
}

/// Deadline for a reusable pinned NACK timer. When no NACK is scheduled the
/// sleep is parked in the far future and its `select!` branch is disabled, so
/// ordinary datagrams do not create or re-register a timer.
fn nack_deadline_or_far(deadline: Option<Instant>) -> TokioInstant {
    match deadline {
        Some(at) => TokioInstant::from_std(at),
        None => TokioInstant::now() + Duration::from_secs(3600),
    }
}

/// Sleep until the earliest pending NACK deadline, or forever when none is
/// scheduled so the `select!` branch stays disabled.
#[cfg(test)]
async fn sleep_until_nack(deadline: Option<Instant>) {
    match deadline {
        Some(at) => time::sleep_until(TokioInstant::from_std(at)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Send every NACK that is due now. Delivery is best effort: a peer that has
/// already gone away or a closing connection simply leaves the message
/// unrecovered, which is the same outcome as before recovery existed.
fn send_due_nacks(conn: &quinn::Connection, reassembly: &mut Reassembly) {
    reassembly.set_rtt(conn.rtt());
    for nack in reassembly.take_due_nacks(Instant::now()) {
        let _ = conn.send_datagram(Bytes::from(nack));
    }
}

pub async fn send_packet(conn: &quinn::Connection, id: &AtomicU32, packet: &Packet) -> Result<()> {
    send_packet_versioned(conn, id, packet, WireVersion::V3).await
}

/// Send one standalone `Packet` without retaining it for NACK retransmission.
/// Datagrams carry no version marker; `version` is the one pinned by the
/// association's Hello. Associations use [`FragmentSender`] instead so
/// fragmented messages can be recovered.
pub async fn send_packet_versioned(
    conn: &quinn::Connection,
    id: &AtomicU32,
    packet: &Packet,
    version: WireVersion,
) -> Result<()> {
    let parts = build_fragments(id.fetch_add(1, Ordering::Relaxed), packet, conn, version)?;
    send_fragments(conn, &parts).map(|_| ())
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
        let sender = FragmentSender::new();
        let mut reassembly = Reassembly::default();
        let (resolve_tx, mut resolve_rx) =
            tokio::sync::mpsc::channel::<ResolutionResult>(MAX_PENDING_RESOLUTIONS);
        let mut deadline = TokioInstant::now() + idle;
        let mut idle_sleep = Box::pin(time::sleep_until(deadline));
        let mut nack_at = reassembly.next_nack_deadline();
        let mut nack_armed = nack_at.is_some();
        let mut nack_sleep = Box::pin(time::sleep_until(nack_deadline_or_far(nack_at)));
        loop {
            reassembly.set_rtt(conn.rtt());
            let (forwarded, nack_changed) = tokio::select! {
                _ = &mut idle_sleep => break,
                _ = &mut nack_sleep, if nack_armed => {
                    send_due_nacks(&conn, &mut reassembly);
                    (false, true)
                }
                incoming = conn.read_datagram() => {
                    let bytes = incoming?;
                    if sender.handle_nack(&conn, &bytes) {
                        (false, false)
                    } else if let Some(bytes) = reassembly.push(bytes)? {
                        let forwarded = if let Ok(packet) = wire::decode_packet_shared(version, bytes) {
                            if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                                forward_packet(
                                    &ipv4,
                                    ipv6.as_deref(),
                                    packet,
                                    &policy,
                                    &state,
                                    &mut forwarder,
                                    &resolve_tx,
                                )
                                .await
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        (forwarded, true)
                    } else {
                        (false, true)
                    }
                }
                resolution = resolve_rx.recv() => {
                    let Some((target, result)) = resolution else { break };
                    let forwarded = forwarder
                        .finish_resolution(&ipv4, ipv6.as_deref(), target, result, &state)
                        .await;
                    (forwarded, false)
                }
                packet = rx.recv() => {
                    let Some(packet) = packet else { break };
                    match sender.send_packet(&conn, &packet, version).await {
                        Ok(SendOutcome::Sent) => (true, false),
                        // A response that cannot be sent (for example a UDP
                        // payload larger than the datagram MTU) is dropped
                        // without ending the association.
                        Ok(SendOutcome::Dropped) => (false, false),
                        Err(_) => break,
                    }
                }
            };
            if nack_changed {
                nack_at = reassembly.next_nack_deadline();
                nack_armed = nack_at.is_some();
                if let Some(at) = nack_at {
                    nack_sleep.as_mut().reset(TokioInstant::from_std(at));
                }
            }
            if forwarded {
                deadline = TokioInstant::now() + idle;
                idle_sleep.as_mut().reset(deadline);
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
        let (resolve_tx, mut resolve_rx) =
            tokio::sync::mpsc::channel::<ResolutionResult>(MAX_PENDING_RESOLUTIONS);
        let mut deadline = TokioInstant::now() + idle;
        let mut idle_sleep = Box::pin(time::sleep_until(deadline));
        let mut write_buf = Vec::with_capacity(STREAM_WRITE_BATCH_BYTES);
        loop {
            let forwarded = tokio::select! {
                _ = &mut idle_sleep => break,
                incoming = frame_reader.read(&mut rd) => match incoming? {
                    Some(Frame::Datagram(packet)) => {
                        if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            forward_packet(
                                &ipv4,
                                ipv6.as_deref(),
                                packet,
                                &policy,
                                &state,
                                &mut forwarder,
                                &resolve_tx,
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
                resolution = resolve_rx.recv() => {
                    let Some((target, result)) = resolution else { break };
                    forwarder
                        .finish_resolution(&ipv4, ipv6.as_deref(), target, result, &state)
                        .await
                }
                packet = rx.recv() => {
                    let Some(mut packet) = packet else { break };
                    write_buf.clear();
                    let mut frames = 0usize;
                    loop {
                        if packet.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            wire::append_frame_versioned(
                                &mut write_buf,
                                &Frame::Datagram(packet),
                                0,
                                version,
                            )?;
                            frames += 1;
                        }
                        if frames >= STREAM_WRITE_BATCH_FRAMES
                            || write_buf.len() >= STREAM_WRITE_BATCH_BYTES
                        {
                            break;
                        }
                        match rx.try_recv() {
                            Ok(next) => packet = next,
                            Err(_) => break,
                        }
                    }
                    if frames > 0 {
                        wr.write_all(&write_buf).await?;
                        wr.flush().await?;
                    }
                    frames > 0
                }
            };
            if forwarded {
                deadline = TokioInstant::now() + idle;
                idle_sleep.as_mut().reset(deadline);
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
                payload: Bytes::copy_from_slice(&buffer[..n]),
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
    packet: Packet,
    policy: &TargetPolicy,
    state: &UdpAssociationState,
    forwarder: &mut UdpForwarder,
    resolve_tx: &tokio::sync::mpsc::Sender<ResolutionResult>,
) -> bool {
    if packet.payload.len() > wire::MAX_UDP_PAYLOAD {
        return false;
    }
    // Rate-check before resolving so a packet flood cannot turn into a DNS
    // flood; excess packets are dropped, as UDP senders already tolerate.
    let now = Instant::now();
    if !forwarder.outbound.try_acquire(packet.payload.len(), now) {
        return false;
    }
    match forwarder.lookup(&packet.target, now) {
        Some(CachedResolution::Resolved(addresses)) => {
            send_to_addresses(ipv4, ipv6, &addresses, &packet.payload, state).await
        }
        Some(CachedResolution::Failed) => false,
        None => forwarder.queue_or_resolve(packet, policy, resolve_tx),
    }
}

async fn send_to_addresses(
    ipv4: &UdpSocket,
    ipv6: Option<&UdpSocket>,
    addresses: &[SocketAddr],
    payload: &[u8],
    state: &UdpAssociationState,
) -> bool {
    for &address in addresses {
        let socket = match address {
            SocketAddr::V4(_) => ipv4,
            SocketAddr::V6(_) => match ipv6 {
                Some(socket) => socket,
                None => continue,
            },
        };
        state.record_contact(address);
        if socket.send_to(payload, address).await.is_ok() {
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

const CLIENT_RESOLVE_TTL: Duration = Duration::from_secs(30);
const CLIENT_RESOLVE_MAX_CACHE: usize = 128;
const CLIENT_RESOLVE_MAX_INFLIGHT: usize = 32;
const CLIENT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

enum TargetLookup {
    Resolved(SocketAddr),
    Failed,
    /// Already resolving or too many lookups in flight; drop this reply and
    /// let a later one reuse the cache.
    Pending,
    /// The caller should spawn a lookup task and then call `finish`.
    Start,
}

#[derive(Clone, Default)]
struct ClientTargetResolver {
    state: Arc<StdMutex<ClientTargetState>>,
}

#[derive(Default)]
struct ClientTargetState {
    cache: HashMap<String, (Option<SocketAddr>, Instant)>,
    inflight: HashSet<String>,
}

impl ClientTargetResolver {
    fn begin(&self, target: &str) -> TargetLookup {
        if let Ok(address) = target.parse::<SocketAddr>() {
            return TargetLookup::Resolved(address);
        }
        let now = Instant::now();
        let mut state = self.state.lock_unpoisoned();
        if let Some((address, expires)) = state.cache.get(target) {
            if *expires > now {
                return match address {
                    Some(address) => TargetLookup::Resolved(*address),
                    None => TargetLookup::Failed,
                };
            }
        }
        state.cache.remove(target);
        if state.inflight.contains(target) || state.inflight.len() >= CLIENT_RESOLVE_MAX_INFLIGHT {
            return TargetLookup::Pending;
        }
        state.inflight.insert(target.to_owned());
        TargetLookup::Start
    }

    fn finish(&self, target: &str, address: Option<SocketAddr>) {
        let mut state = self.state.lock_unpoisoned();
        state.inflight.remove(target);
        let now = Instant::now();
        if state.cache.len() >= CLIENT_RESOLVE_MAX_CACHE {
            state.cache.retain(|_, (_, expires)| *expires > now);
            if state.cache.len() >= CLIENT_RESOLVE_MAX_CACHE {
                if let Some(oldest) = state
                    .cache
                    .iter()
                    .min_by_key(|(_, (_, expires))| *expires)
                    .map(|(target, _)| target.clone())
                {
                    state.cache.remove(&oldest);
                }
            }
        }
        state
            .cache
            .insert(target.to_owned(), (address, now + CLIENT_RESOLVE_TTL));
    }
}

/// Local SOCKS UDP peer for an association. A synchronous mutex is enough:
/// the critical section is one copy, so no packet handler awaits a lock or
/// holds it across a socket send.
type ClientPeer = StdMutex<Option<SocketAddr>>;

fn peer_address(peer: &ClientPeer) -> Option<SocketAddr> {
    *peer.lock_unpoisoned()
}

/// Send a server reply back to the local SOCKS UDP client. Numeric targets and
/// cached resolutions complete inline; hostnames are resolved on a helper task
/// so a slow lookup cannot stall the association loop.
async fn route_client_response(
    resolver: &ClientTargetResolver,
    packet: Packet,
    udp: &Arc<UdpSocket>,
    peer: &Arc<ClientPeer>,
    response: &mut Vec<u8>,
) {
    if packet.payload.len() > wire::MAX_UDP_PAYLOAD {
        return;
    }
    match resolver.begin(&packet.target) {
        TargetLookup::Resolved(source) => {
            encode_socks_udp_response(source, &packet.payload, response);
            let address = peer_address(peer);
            if let Some(address) = address {
                let _ = udp.send_to(response, address).await;
            }
        }
        TargetLookup::Failed | TargetLookup::Pending => {}
        TargetLookup::Start => {
            let resolver = resolver.clone();
            let target = packet.target;
            let payload = packet.payload;
            let udp = udp.clone();
            let peer = peer.clone();
            tokio::spawn(async move {
                let resolved = time::timeout(CLIENT_RESOLVE_TIMEOUT, resolve_target(&target))
                    .await
                    .ok()
                    .and_then(|result| result.ok());
                if resolved.is_none() {
                    tracing::debug!(target = %target, "UDP reply target did not resolve; dropping reply");
                }
                resolver.finish(&target, resolved);
                if let Some(source) = resolved {
                    let mut response = Vec::new();
                    encode_socks_udp_response(source, &payload, &mut response);
                    let address = peer_address(&peer);
                    if let Some(address) = address {
                        let _ = udp.send_to(&response, address).await;
                    }
                }
            });
        }
    }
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
    control: TcpStream,
    version: WireVersion,
) -> Result<()> {
    client_loop_versioned_with_counters(conn, udp, control, version, RecoveryCounters::new()).await
}

/// Same as [`client_loop_versioned`] but fills `counters` with this
/// association's recovery activity so the caller can expose it in status.
pub async fn client_loop_versioned_with_counters(
    conn: quinn::Connection,
    udp: UdpSocket,
    mut control: TcpStream,
    version: WireVersion,
    counters: Arc<RecoveryCounters>,
) -> Result<()> {
    let udp = Arc::new(udp);
    let peer = Arc::new(StdMutex::new(None::<SocketAddr>));
    let sender = FragmentSender::with_counters(counters.clone());
    let mut reassembly = Reassembly::with_counters(counters);
    let mut appbuf = vec![0; wire::MAX_UDP_PAYLOAD + 256];
    let mut ctrl_buf = [0; 1];
    let mut response = Vec::new();
    let mut target_buf = String::new();
    let resolver = ClientTargetResolver::default();
    let mut nack_at = reassembly.next_nack_deadline();
    let mut nack_armed = nack_at.is_some();
    let mut nack_sleep = Box::pin(time::sleep_until(nack_deadline_or_far(nack_at)));
    loop {
        reassembly.set_rtt(conn.rtt());
        tokio::select! {
            _ = &mut nack_sleep, if nack_armed => {
                send_due_nacks(&conn, &mut reassembly);
                nack_at = reassembly.next_nack_deadline();
                nack_armed = nack_at.is_some();
                if let Some(at) = nack_at {
                    nack_sleep.as_mut().reset(TokioInstant::from_std(at));
                }
            }
            incoming = udp.recv_from(&mut appbuf) => {
                let (n, addr) = incoming?;
                {
                    let mut peer_guard = peer.lock_unpoisoned();
                    match *peer_guard {
                        Some(existing) if existing != addr => continue,
                        Some(_) => {}
                        None => *peer_guard = Some(addr),
                    }
                }
                if let Some(parsed) = parse_socks_udp(&appbuf[..n]) {
                    if parsed.payload.len() <= wire::MAX_UDP_PAYLOAD {
                        target_buf.clear();
                        parsed.write_target(&mut target_buf);
                        let _ = sender.send_datagram_parts(
                            &conn,
                            &target_buf,
                            parsed.payload,
                            version,
                        );
                    }
                }
            }
            incoming = conn.read_datagram() => {
                let bytes = incoming?;
                if sender.handle_nack(&conn, &bytes) {
                    continue;
                }
                let completed = reassembly.push(bytes)?;
                nack_at = reassembly.next_nack_deadline();
                nack_armed = nack_at.is_some();
                if let Some(at) = nack_at {
                    nack_sleep.as_mut().reset(TokioInstant::from_std(at));
                }
                if let Some(bytes) = completed {
                    if let Ok(packet) = wire::decode_packet_shared(version, bytes) {
                        route_client_response(&resolver, packet, &udp, &peer, &mut response).await;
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
    let peer = Arc::new(StdMutex::new(None::<SocketAddr>));
    let mut buffer = vec![0; wire::MAX_UDP_PAYLOAD + 256];
    let mut ctrl_buf = [0; 1];
    let mut response = Vec::new();
    let mut target_buf = String::new();
    let mut write_buf = Vec::with_capacity(STREAM_WRITE_BATCH_BYTES);
    let resolver = ClientTargetResolver::default();
    loop {
        tokio::select! {
            incoming = udp.recv_from(&mut buffer) => {
                let (n, addr) = incoming?;
                write_buf.clear();
                let mut frames = 0usize;
                let mut next = Some((n, addr));
                while let Some((n, addr)) = next.take() {
                    {
                        let mut peer_guard = peer.lock_unpoisoned();
                        match *peer_guard {
                            Some(old) if old != addr => continue,
                            Some(_) => {}
                            None => *peer_guard = Some(addr),
                        }
                    }
                    if let Some(parsed) = parse_socks_udp(&buffer[..n]) {
                        if parsed.payload.len() <= wire::MAX_UDP_PAYLOAD {
                            target_buf.clear();
                            parsed.write_target(&mut target_buf);
                            wire::append_datagram_record(
                                &mut write_buf,
                                &target_buf,
                                parsed.payload,
                                0,
                                version,
                            )?;
                            frames += 1;
                        }
                    }
                    if frames >= STREAM_WRITE_BATCH_FRAMES
                        || write_buf.len() >= STREAM_WRITE_BATCH_BYTES
                    {
                        break;
                    }
                    match udp.try_recv_from(&mut buffer) {
                        Ok(pair) => next = Some(pair),
                        Err(_) => break,
                    }
                }
                if frames > 0 {
                    wr.write_all(&write_buf).await?;
                    wr.flush().await?;
                }
            }
            incoming = frame_reader.read(&mut rd) => match incoming? {
                Some(Frame::Datagram(packet)) => {
                    route_client_response(&resolver, packet, &udp, &peer, &mut response).await;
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

/// Borrowed view of a SOCKS5 UDP request header and payload. Parsing does not
/// allocate: the caller formats the target once into a reusable buffer and
/// passes the payload slice straight to the encoder.
struct SocksUdp<'a> {
    host: SocksHost<'a>,
    port: u16,
    payload: &'a [u8],
}

enum SocksHost<'a> {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(&'a str),
}

impl SocksUdp<'_> {
    /// Format `host:port` into `out`, bracketing IPv6 literals and any domain
    /// that contains a colon (matching the previous string-based formatting).
    fn write_target(&self, out: &mut String) {
        use std::fmt::Write as _;
        match &self.host {
            SocksHost::V4(octets) => {
                let _ = write!(
                    out,
                    "{}.{}.{}.{}:{}",
                    octets[0], octets[1], octets[2], octets[3], self.port
                );
            }
            SocksHost::V6(octets) => {
                let _ = write!(out, "[{}]:{}", std::net::Ipv6Addr::from(*octets), self.port);
            }
            SocksHost::Domain(host) => {
                if host.contains(':') && !host.starts_with('[') {
                    let _ = write!(out, "[{host}]:{}", self.port);
                } else {
                    out.push_str(host);
                    out.push(':');
                    let _ = write!(out, "{}", self.port);
                }
            }
        }
    }

    #[cfg(test)]
    fn target(&self) -> String {
        let capacity = match &self.host {
            SocksHost::V4(_) => 21,
            SocksHost::V6(_) => 47,
            SocksHost::Domain(host) => host.len() + 10,
        };
        let mut out = String::with_capacity(capacity);
        self.write_target(&mut out);
        out
    }
}

fn parse_socks_udp(data: &[u8]) -> Option<SocksUdp<'_>> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let mut i = 4;
    let host = match data[3] {
        1 => {
            if data.len() < i + 4 {
                return None;
            }
            let octets = [data[i], data[i + 1], data[i + 2], data[i + 3]];
            i += 4;
            SocksHost::V4(octets)
        }
        4 => {
            if data.len() < i + 16 {
                return None;
            }
            let octets = <[u8; 16]>::try_from(&data[i..i + 16]).ok()?;
            i += 16;
            SocksHost::V6(octets)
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
            let host = std::str::from_utf8(&data[i..i + length]).ok()?;
            i += length;
            SocksHost::Domain(host)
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
    Some(SocksUdp {
        host,
        port,
        payload: &data[i..],
    })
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

fn encode_socks_udp_response(source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    encode_socks_udp(source, out);
    out.extend_from_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    fn fragment(id: u32, index: u16, count: u16, payload: &[u8]) -> Bytes {
        let mut bytes = BytesMut::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&index.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes.freeze()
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
    fn socks_udp_reply_buffer_reuses_capacity_and_clears_previous_payload() {
        let source = "[2001:db8::1]:5353".parse().unwrap();
        let mut response = Vec::new();
        let large_payload = vec![0x5a; 1024];

        encode_socks_udp_response(source, &large_payload, &mut response);
        let retained_capacity = response.capacity();
        let mut expected = Vec::new();
        encode_socks_udp(source, &mut expected);
        expected.extend_from_slice(&large_payload);
        assert_eq!(response, expected);

        let small_payload = [1, 2];
        let source = "127.0.0.1:53".parse().unwrap();
        encode_socks_udp_response(source, &small_payload, &mut response);
        expected.clear();
        encode_socks_udp(source, &mut expected);
        expected.extend_from_slice(&small_payload);
        assert_eq!(response, expected);
        assert_eq!(response.capacity(), retained_capacity);
    }

    #[test]
    fn parse_socks_udp_accepts_ipv4_ipv6_and_domain() {
        let v4 = socks_udp_v4([127, 0, 0, 1], 53, &[1, 2]);
        let parsed = parse_socks_udp(&v4).unwrap();
        assert_eq!(parsed.target(), "127.0.0.1:53");
        assert_eq!(parsed.payload, [1, 2]);
        let ipv6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let v6 = socks_udp_v6(ipv6, 5353, &[3]);
        let parsed = parse_socks_udp(&v6).unwrap();
        assert_eq!(parsed.target(), "[2001:db8::1]:5353");
        assert_eq!(parsed.payload, [3]);
        let mut domain = vec![0, 0, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&53u16.to_be_bytes());
        domain.extend_from_slice(&[4, 5]);
        let parsed = parse_socks_udp(&domain).unwrap();
        assert_eq!(parsed.target(), "example.com:53");
        assert_eq!(parsed.payload, [4, 5]);
    }

    #[test]
    fn parse_socks_udp_borrows_payload_and_formats_target_into_a_reusable_buffer() {
        let packet = socks_udp_v4([10, 0, 0, 7], 443, b"payload-bytes");
        let parsed = parse_socks_udp(&packet).unwrap();
        let payload_start = packet.len() - b"payload-bytes".len();
        assert_eq!(parsed.payload.as_ptr(), packet[payload_start..].as_ptr());

        let mut target = String::from("stale");
        target.clear();
        parsed.write_target(&mut target);
        assert_eq!(target, parsed.target());
        assert_eq!(target, "10.0.0.7:443");

        let ipv6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let packet = socks_udp_v6(ipv6, 5353, &[3]);
        let parsed = parse_socks_udp(&packet).unwrap();
        target.clear();
        parsed.write_target(&mut target);
        assert_eq!(target, parsed.target());
        assert_eq!(target, "[2001:db8::1]:5353");
    }

    #[test]
    fn parse_socks_udp_brackets_ipv6_literals_in_domain_addresses() {
        for host in ["::1", "2001:db8::1", "::ffff:127.0.0.1", "[::1]"] {
            let mut packet = vec![0, 0, 0, 3, host.len() as u8];
            packet.extend_from_slice(host.as_bytes());
            packet.extend_from_slice(&5353u16.to_be_bytes());
            packet.extend_from_slice(b"ipv6 payload");
            let parsed = parse_socks_udp(&packet).unwrap();
            let target = parsed.target();
            let address: SocketAddr = target.parse().expect("IPv6 target must be bracketed");
            assert_eq!(
                address.ip(),
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .unwrap()
            );
            assert_eq!(address.port(), 5353);
            assert_eq!(parsed.payload, b"ipv6 payload");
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
    fn borrowed_datagram_record_matches_packet_frame_encoding() {
        for version in [WireVersion::V3, WireVersion::V4] {
            let packet = Packet {
                target: "[2001:db8::1]:5353".into(),
                payload: Bytes::from_static(b"payload"),
            };
            let mut expected = Vec::new();
            wire::append_frame_versioned(
                &mut expected,
                &Frame::Datagram(packet.clone()),
                0,
                version,
            )
            .unwrap();
            let mut actual = Vec::new();
            wire::append_datagram_record(&mut actual, &packet.target, &packet.payload, 0, version)
                .unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn recovery_snapshot_aggregation_saturates_instead_of_wrapping() {
        let mut total = RecoverySnapshot {
            messages_sent: u64::MAX,
            messages_dropped: u64::MAX - 1,
            ..RecoverySnapshot::default()
        };
        total += RecoverySnapshot {
            messages_sent: 1,
            messages_dropped: 2,
            duplicate_fragments_dropped: 3,
            ..RecoverySnapshot::default()
        };
        assert_eq!(total.messages_sent, u64::MAX);
        assert_eq!(total.messages_dropped, u64::MAX);
        assert_eq!(total.duplicate_fragments_dropped, 3);
    }

    #[test]
    fn recovery_counters_track_nacks_recovery_and_abandonment() {
        let counters = RecoveryCounters::new();
        let mut reassembly = Reassembly::with_counters(counters.clone());
        let now = Instant::now();
        assert_eq!(reassembly.push(fragment(1, 0, 2, &[1])).unwrap(), None);
        assert_eq!(
            reassembly
                .take_due_nacks(now + Duration::from_secs(1))
                .len(),
            1
        );
        assert_eq!(counters.snapshot().nacks_sent, 1);
        assert_eq!(counters.snapshot().messages_recovered, 0);

        assert!(reassembly.push(fragment(1, 1, 2, &[2])).unwrap().is_some());
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.messages_recovered, 1);
        assert_eq!(snapshot.messages_abandoned, 0);

        // A message that sends a NACK and then expires incomplete is abandoned.
        assert_eq!(reassembly.push(fragment(2, 0, 2, &[3])).unwrap(), None);
        assert_eq!(
            reassembly
                .take_due_nacks(now + Duration::from_secs(2))
                .len(),
            1
        );
        reassembly.expire_at(now + Duration::from_secs(30));
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.nacks_sent, 2);
        assert_eq!(snapshot.messages_recovered, 1);
        assert_eq!(snapshot.messages_abandoned, 1);

        // A message recovered before any NACK was sent is not counted as recovered.
        let mut early = Reassembly::with_counters(counters.clone());
        assert_eq!(early.push(fragment(3, 0, 2, &[4])).unwrap(), None);
        assert!(early.push(fragment(3, 1, 2, &[5])).unwrap().is_some());
        assert_eq!(counters.snapshot().messages_recovered, 1);
    }

    #[test]
    fn late_retransmission_cannot_restart_a_completed_message() {
        let counters = RecoveryCounters::new();
        let mut r = Reassembly::with_counters(counters.clone());
        r.push(fragment(42, 0, 2, &[1])).unwrap();
        let due = r.next_nack_deadline().unwrap();
        assert_eq!(r.take_due_nacks(due).len(), 1);
        // The original missing fragment arrives before its requested resend.
        assert_eq!(
            r.push(fragment(42, 1, 2, &[2])).unwrap(),
            Some(Bytes::from_static(&[1, 2]))
        );
        assert_eq!(r.push(fragment(42, 1, 2, &[2])).unwrap(), None);
        assert!(
            r.entries.is_empty(),
            "late resend recreated an incomplete message"
        );
        assert!(
            r.next_nack_deadline().is_none(),
            "late resend spent another repair budget"
        );
        assert_eq!(r.push(fragment(42, 0, 2, &[1])).unwrap(), None);
        assert_eq!(counters.snapshot().messages_recovered, 1);
        assert_eq!(counters.snapshot().duplicate_fragments_dropped, 2);
    }

    #[test]
    fn burst_loss_with_reordering_and_duplicate_resends_delivers_once() {
        let counters = RecoveryCounters::new();
        let mut r = Reassembly::with_counters(counters.clone());
        for index in [0, 4, 3, 3] {
            assert_eq!(
                r.push(fragment(99, index, 5, &[index as u8])).unwrap(),
                None
            );
        }
        let due = r.next_nack_deadline().unwrap();
        let nacks = r.take_due_nacks(due);
        assert_eq!(nacks.len(), 1);
        assert_eq!(parse_nack(&nacks[0]), Some((99, nack_bitmap(&[1, 2]))));
        assert_eq!(r.push(fragment(99, 2, 5, &[2])).unwrap(), None);
        assert_eq!(r.push(fragment(99, 2, 5, &[2])).unwrap(), None);
        assert_eq!(
            r.push(fragment(99, 1, 5, &[1])).unwrap(),
            Some(Bytes::from_static(&[0, 1, 2, 3, 4]))
        );
        for index in [1, 2, 0, 3, 4] {
            assert_eq!(
                r.push(fragment(99, index, 5, &[index as u8])).unwrap(),
                None
            );
        }
        assert!(r.entries.is_empty());
        assert!(r.nacks.is_empty());
        assert_eq!(r.bytes, 0);
        assert_eq!(counters.snapshot().duplicate_fragments_dropped, 7);
    }

    #[test]
    fn completion_cache_bounds_ids_without_refreshing_duplicate_leases() {
        let mut cache = CompletedMessages::default();
        let now = Instant::now();
        for id in 0..COMPLETED_MESSAGE_LIMIT as u32 {
            cache.remember(id, now);
        }
        cache.remember(0, now + Duration::from_secs(1));
        assert_eq!(cache.order.len(), COMPLETED_MESSAGE_LIMIT);
        assert_eq!(cache.order.front(), Some(&(now, 0)));
        cache.remember(COMPLETED_MESSAGE_LIMIT as u32, now + Duration::from_secs(1));
        assert!(!cache.ids.contains(&0));
        assert_eq!(cache.ids.len(), COMPLETED_MESSAGE_LIMIT);
        cache.expire(now + COMPLETED_MESSAGE_TTL);
        assert_eq!(cache.ids.len(), COMPLETED_MESSAGE_LIMIT);
        cache.expire(now + COMPLETED_MESSAGE_TTL + Duration::from_nanos(1));
        assert_eq!(cache.ids.len(), 1);
        cache.expire(now + COMPLETED_MESSAGE_TTL + Duration::from_secs(2));
        assert!(cache.ids.is_empty() && cache.order.is_empty());
    }

    #[test]
    fn completed_message_id_can_be_reused_after_lease_expires() {
        let mut r = Reassembly::default();
        r.push(fragment(17, 0, 2, &[1])).unwrap();
        assert!(r.push(fragment(17, 1, 2, &[2])).unwrap().is_some());
        // Different fragment counts are still blocked while this ID is leased.
        assert_eq!(r.push(fragment(17, 0, 3, &[3])).unwrap(), None);
        assert!(r.entries.is_empty());
        let at = r.completed.order.front().unwrap().0;
        r.expire_at(at + COMPLETED_MESSAGE_TTL + Duration::from_nanos(1));
        r.push(fragment(17, 0, 2, &[3])).unwrap();
        assert_eq!(
            r.push(fragment(17, 1, 2, &[4])).unwrap(),
            Some(Bytes::from_static(&[3, 4]))
        );
    }

    #[test]
    fn single_fragment_duplicates_keep_plain_unreliable_udp_semantics() {
        let mut r = Reassembly::default();
        for _ in 0..2 {
            assert_eq!(
                r.push(fragment(7, 0, 1, &[1])).unwrap(),
                Some(Bytes::from_static(&[1]))
            );
        }
        assert!(r.completed.ids.is_empty());
    }

    #[test]
    fn reassembles_fragments_out_of_order() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.push(fragment(1, 1, 2, &[2, 3])).unwrap(), None);
        assert_eq!(
            reassembly.push(fragment(1, 0, 2, &[1])).unwrap(),
            Some(Bytes::from(vec![1, 2, 3]))
        );
        assert_eq!(reassembly.bytes, 0);
    }

    #[test]
    fn reassembly_rejects_malformed_and_oversized_fragments() {
        let mut reassembly = Reassembly::default();
        assert_eq!(
            reassembly.push(Bytes::from_static(&[0, 1, 2])).unwrap(),
            None
        );
        assert_eq!(reassembly.push(fragment(2, 0, 0, &[])).unwrap(), None);
        assert_eq!(reassembly.push(fragment(3, 0, 129, &[])).unwrap(), None);
        assert_eq!(reassembly.push(fragment(4, 2, 2, &[])).unwrap(), None);
        assert_eq!(
            reassembly.push(fragment(5, 0, 1, &vec![0; 1193])).unwrap(),
            None
        );

        assert_eq!(reassembly.push(fragment(6, 0, 2, &[1])).unwrap(), None);
        assert_eq!(reassembly.push(fragment(6, 1, 3, &[2])).unwrap(), None);
        assert!(!reassembly.entries.contains_key(&6));

        assert_eq!(reassembly.push(fragment(7, 0, 2, &[1])).unwrap(), None);
        assert_eq!(reassembly.push(fragment(7, 0, 2, &[9])).unwrap(), None);
        assert!(!reassembly.entries.contains_key(&7));

        let mut oversized = Reassembly::default();
        for index in 0..128 {
            assert_eq!(
                oversized
                    .push(fragment(8, index, 128, &vec![0; 1192]))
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
        assert_eq!(reassembly.push(fragment(9, 0, 2, &[1, 2])).unwrap(), None);
        let at = reassembly.entries[&9].at;
        reassembly.expire_at(at + Duration::from_secs(5));
        assert_eq!(reassembly.entries.len(), 1);
        reassembly.expire_at(at + Duration::from_secs(6));
        assert!(reassembly.activity.is_empty() && reassembly.nacks.is_empty());
        assert!(reassembly.entries.is_empty());
        assert_eq!(reassembly.bytes, 0);
    }

    #[test]
    fn timers_follow_progress_conflict_and_id_reuse() {
        let mut r = Reassembly::default();
        for id in 0..3 {
            r.push(fragment(id, 0, 3, &[1])).unwrap();
        }
        let due = r.nacks.last().unwrap().0;
        assert_eq!(r.take_due_nacks(due).len(), 3);
        assert_eq!(r.nacks.len(), 3);
        r.push(fragment(0, 2, 3, &[3])).unwrap();
        assert_eq!(r.activity.len(), 3);
        assert_eq!(
            r.push(fragment(0, 1, 3, &[2])).unwrap(),
            Some(Bytes::from(vec![1, 2, 3]))
        );
        r.push(fragment(1, 0, 3, &[9])).unwrap();
        assert_eq!(r.nacks.len(), 1);
        assert_eq!(r.activity.len(), 1);
        assert_eq!(
            r.push(fragment(0, 0, 1, &[8])).unwrap(),
            Some(Bytes::from(vec![8]))
        );
        assert_eq!(r.take_due_nacks(due + NACK_RETRY_DELAY).len(), 1);
        assert!(r.nacks.is_empty());
        assert_eq!(r.bytes, 1);
    }

    fn nack_bitmap(indices: &[usize]) -> [u8; NACK_BITMAP_BYTES] {
        let mut bitmap = [0u8; NACK_BITMAP_BYTES];
        for &index in indices {
            bitmap[index / 8] |= 1 << (index % 8);
        }
        bitmap
    }

    #[test]
    fn nack_retry_delay_follows_rtt_with_a_floor() {
        assert_eq!(nack_retry_delay(Duration::from_millis(5)), NACK_RETRY_DELAY);
        assert_eq!(
            nack_retry_delay(Duration::from_millis(20)),
            NACK_RETRY_DELAY
        );
        assert_eq!(
            nack_retry_delay(Duration::from_millis(100)),
            Duration::from_millis(150)
        );
        assert_eq!(
            nack_retry_delay(Duration::from_millis(300)),
            Duration::from_millis(450)
        );
    }

    #[test]
    fn nack_initial_delay_scales_with_rtt_and_retry_stays_below_cache_ttl() {
        assert_eq!(
            nack_initial_delay(Duration::from_millis(5)),
            NACK_INITIAL_DELAY
        );
        assert_eq!(
            nack_initial_delay(Duration::from_millis(80)),
            NACK_INITIAL_DELAY
        );
        assert_eq!(
            nack_initial_delay(Duration::from_millis(200)),
            Duration::from_millis(50)
        );
        assert_eq!(
            nack_initial_delay(Duration::from_millis(400)),
            NACK_INITIAL_DELAY_MAX
        );
        assert_eq!(
            nack_initial_delay(Duration::from_secs(5)),
            NACK_INITIAL_DELAY_MAX
        );
        assert_eq!(
            nack_retry_delay(Duration::from_secs(2)),
            NACK_RETRY_DELAY_MAX
        );
        assert!(NACK_RETRY_DELAY_MAX < FRAGMENT_CACHE_TTL);
        assert_eq!(fragment_ttl(Duration::from_millis(50)), FRAGMENT_CACHE_TTL);
        assert_eq!(fragment_ttl(Duration::from_secs(1)), FRAGMENT_CACHE_TTL);
        assert_eq!(fragment_ttl(Duration::from_secs(2)), Duration::from_secs(6));
        assert_eq!(
            fragment_ttl(Duration::from_secs(30)),
            FRAGMENT_CACHE_TTL_MAX
        );
        // Even at the retry cap, both NACKs land inside the shortest cache
        // window implied by the same RTT.
        assert!(
            NACK_INITIAL_DELAY_MAX + NACK_RETRY_DELAY_MAX < fragment_ttl(Duration::from_secs(30))
        );
    }

    #[test]
    fn reassembly_ttl_extends_with_rtt_within_bounds() {
        let mut reassembly = Reassembly::default();
        reassembly.set_rtt(Duration::from_secs(2));
        assert_eq!(reassembly.ttl, Duration::from_secs(6));
        assert_eq!(reassembly.push(fragment(1, 0, 2, &[1])).unwrap(), None);
        let at = reassembly.entries[&1].at;
        // Past the 5 s default window but inside the 6 s RTT-scaled window.
        reassembly.expire_at(at + Duration::from_secs(5) + Duration::from_millis(500));
        assert!(reassembly.entries.contains_key(&1));
        reassembly.expire_at(at + Duration::from_secs(6) + Duration::from_millis(1));
        assert!(reassembly.entries.is_empty());
        assert!(reassembly.activity.is_empty() && reassembly.nacks.is_empty());

        let mut reassembly = Reassembly::default();
        reassembly.set_rtt(Duration::from_secs(30));
        assert_eq!(reassembly.ttl, FRAGMENT_CACHE_TTL_MAX);
        assert_eq!(reassembly.push(fragment(2, 0, 2, &[1])).unwrap(), None);
        let at = reassembly.entries[&2].at;
        reassembly.expire_at(at + FRAGMENT_CACHE_TTL_MAX);
        assert!(reassembly.entries.contains_key(&2));
        reassembly.expire_at(at + FRAGMENT_CACHE_TTL_MAX + Duration::from_millis(1));
        assert!(reassembly.entries.is_empty());
    }

    #[test]
    fn rtt_adaptive_initial_delay_delays_the_first_nack() {
        let mut reassembly = Reassembly::default();
        reassembly.set_rtt(Duration::from_millis(400));
        let before = Instant::now();
        reassembly.push(fragment(31, 0, 2, &[1])).unwrap();
        let due = reassembly.next_nack_deadline().unwrap();
        assert!(due >= before + NACK_INITIAL_DELAY_MAX);
        assert!(due <= Instant::now() + NACK_INITIAL_DELAY_MAX);
        assert!(reassembly
            .take_due_nacks(due - Duration::from_millis(1))
            .is_empty());
        assert_eq!(reassembly.take_due_nacks(due).len(), 1);
        let retry = reassembly.next_nack_deadline().unwrap();
        assert_eq!(retry, due + Duration::from_millis(600));
    }

    #[test]
    fn nack_retry_waits_for_the_configured_delay() {
        let mut reassembly = Reassembly::default();
        reassembly.set_rtt(Duration::from_millis(120));
        reassembly.push(fragment(21, 0, 2, &[1])).unwrap();
        let first = reassembly.next_nack_deadline().unwrap();
        assert_eq!(reassembly.take_due_nacks(first).len(), 1);
        let second = reassembly.next_nack_deadline().unwrap();
        assert_eq!(second, first + Duration::from_millis(180));
        assert!(reassembly
            .take_due_nacks(first + Duration::from_millis(179))
            .is_empty());
        assert_eq!(reassembly.take_due_nacks(second).len(), 1);
        assert!(reassembly.next_nack_deadline().is_none());
    }

    #[test]
    fn reassembly_nacks_only_missing_fragments_with_bounded_retries() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.push(fragment(1, 0, 3, &[1])).unwrap(), None);
        assert_eq!(reassembly.push(fragment(1, 2, 3, &[3])).unwrap(), None);
        let first = reassembly
            .next_nack_deadline()
            .expect("multi-fragment message schedules a NACK");
        assert!(reassembly
            .take_due_nacks(first - Duration::from_millis(1))
            .is_empty());

        let due = reassembly.take_due_nacks(first);
        assert_eq!(due.len(), 1);
        let (id, bitmap) = parse_nack(&due[0]).unwrap();
        assert_eq!(id, 1);
        assert_eq!(bitmap, nack_bitmap(&[1]));

        let second = reassembly
            .next_nack_deadline()
            .expect("a retry is scheduled");
        assert_eq!(second, first + NACK_RETRY_DELAY);
        let due = reassembly.take_due_nacks(second);
        assert_eq!(due.len(), 1);
        assert_eq!(parse_nack(&due[0]).unwrap().0, 1);
        assert!(reassembly.next_nack_deadline().is_none());
        assert!(reassembly
            .take_due_nacks(second + Duration::from_secs(1))
            .is_empty());

        // A late fragment still completes the message after NACKs were sent.
        assert_eq!(
            reassembly.push(fragment(1, 1, 3, &[2])).unwrap(),
            Some(Bytes::from(vec![1, 2, 3]))
        );
        assert!(reassembly.entries.is_empty());
    }

    #[test]
    fn single_fragment_message_shares_the_input_buffer() {
        let mut reassembly = Reassembly::default();
        let mut data = BytesMut::with_capacity(16);
        data.extend_from_slice(&12u32.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&[1, 2, 3]);
        let base = data.as_ptr();
        let out = reassembly.push(data.freeze()).unwrap().unwrap();
        assert_eq!(&out[..], &[1, 2, 3]);
        assert_eq!(out.as_ptr(), base.wrapping_add(8));
    }

    #[test]
    fn single_fragment_messages_never_schedule_nacks() {
        let mut reassembly = Reassembly::default();
        assert_eq!(
            reassembly.push(fragment(2, 0, 1, &[7])).unwrap(),
            Some(Bytes::from(vec![7]))
        );
        assert!(reassembly.entries.is_empty());
        assert!(reassembly.next_nack_deadline().is_none());
    }

    #[test]
    fn nack_datagrams_are_inert_for_legacy_reassembly() {
        let mut modern = Reassembly::default();
        modern.push(fragment(3, 0, 2, &[1])).unwrap();
        let due = modern.next_nack_deadline().unwrap();
        let nack = modern.take_due_nacks(due).remove(0);

        // A peer without NACK support feeds the control datagram to
        // Reassembly::push: index 0 / count 0 fails validation and only
        // removes the unrelated message id carried in the header, so real
        // in-flight messages are unaffected.
        let mut legacy = Reassembly::default();
        legacy.push(fragment(4, 0, 2, &[9])).unwrap();
        assert_eq!(legacy.push(Bytes::from(nack)).unwrap(), None);
        assert!(legacy.entries.contains_key(&4));
        assert_eq!(
            legacy.push(fragment(4, 1, 2, &[10])).unwrap(),
            Some(Bytes::from(vec![9, 10]))
        );
    }

    #[test]
    fn parse_nack_accepts_only_well_formed_control_datagrams() {
        let mut nack = Vec::new();
        nack.extend_from_slice(&NACK_MAGIC.to_be_bytes());
        nack.extend_from_slice(&0u16.to_be_bytes());
        nack.extend_from_slice(&0u16.to_be_bytes());
        nack.extend_from_slice(&77u32.to_be_bytes());
        nack.extend_from_slice(&nack_bitmap(&[0, 5, 127]));
        assert_eq!(nack.len(), NACK_LEN);
        assert_eq!(parse_nack(&nack), Some((77, nack_bitmap(&[0, 5, 127]))));

        assert!(parse_nack(&nack[..NACK_LEN - 1]).is_none());
        let mut trailing = nack.clone();
        trailing.push(0);
        assert!(parse_nack(&trailing).is_none());

        let mut bad_magic = nack.clone();
        bad_magic[3] ^= 1;
        assert!(parse_nack(&bad_magic).is_none());

        let mut bad_count = nack.clone();
        bad_count[7] = 1;
        assert!(parse_nack(&bad_count).is_none());

        let mut bad_index = nack.clone();
        bad_index[5] = 1;
        assert!(parse_nack(&bad_index).is_none());

        // A data fragment that happens to carry the magic bytes is still a
        // fragment because its count is non-zero.
        let mut fragment_like = Vec::new();
        fragment_like.extend_from_slice(&NACK_MAGIC.to_be_bytes());
        fragment_like.extend_from_slice(&0u16.to_be_bytes());
        fragment_like.extend_from_slice(&1u16.to_be_bytes());
        fragment_like.resize(NACK_LEN, 0);
        assert!(parse_nack(&fragment_like).is_none());
    }

    #[test]
    fn fragment_cache_answers_nacks_within_limits() {
        let now = Instant::now();
        let mut cache = FragmentCache::default();
        let parts = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
        cache.remember(10, parts.clone(), now);

        assert!(cache.plan_resend(11, &nack_bitmap(&[0]), now).is_none());
        assert!(cache.plan_resend(10, &nack_bitmap(&[]), now).is_none());
        assert_eq!(
            cache.plan_resend(10, &nack_bitmap(&[1]), now),
            Some(vec![Bytes::from_static(b"second")])
        );
        cache.record_resend(10);
        assert_eq!(
            cache.plan_resend(10, &nack_bitmap(&[0, 1]), now),
            Some(parts.clone())
        );
        cache.record_resend(10);
        // A third NACK for the same message is ignored: resends are bounded.
        assert!(cache.plan_resend(10, &nack_bitmap(&[0]), now).is_none());

        cache.remember(12, parts.clone(), now);
        assert!(cache
            .plan_resend(
                12,
                &nack_bitmap(&[0]),
                now + FRAGMENT_CACHE_TTL + Duration::from_millis(1),
            )
            .is_none());
        assert!(cache.messages.is_empty());
        assert_eq!(cache.bytes, 0);
    }

    #[test]
    fn fragment_cache_evicts_oldest_by_message_count_and_bytes() {
        let now = Instant::now();
        let small = vec![Bytes::from_static(b"x")];
        let mut cache = FragmentCache::default();
        for id in 0..FRAGMENT_CACHE_MESSAGES as u32 + 1 {
            cache.remember(id, small.clone(), now);
        }
        assert_eq!(cache.messages.len(), FRAGMENT_CACHE_MESSAGES);
        assert!(cache.plan_resend(0, &nack_bitmap(&[0]), now).is_none());
        assert!(cache.plan_resend(1, &nack_bitmap(&[0]), now).is_some());

        let mut cache = FragmentCache::default();
        let big = vec![Bytes::from(vec![0u8; FRAGMENT_CACHE_BYTES / 2])];
        for id in 0..3 {
            cache.remember(id, big.clone(), now);
        }
        assert_eq!(cache.bytes, FRAGMENT_CACHE_BYTES);
        assert!(cache.plan_resend(0, &nack_bitmap(&[0]), now).is_none());
        assert!(cache.plan_resend(2, &nack_bitmap(&[0]), now).is_some());

        let mut cache = FragmentCache::default();
        let huge = vec![Bytes::from(vec![0u8; FRAGMENT_CACHE_BYTES + 1])];
        cache.remember(99, huge.clone(), now);
        assert!(cache.messages.is_empty());
        assert_eq!(cache.bytes, 0);
        assert!(cache.plan_resend(99, &nack_bitmap(&[0]), now).is_none());
    }

    #[test]
    fn fragment_cache_keeps_nacked_messages_ahead_of_newer_traffic() {
        let now = Instant::now();
        let parts = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
        let mut cache = FragmentCache::default();
        for id in 0..FRAGMENT_CACHE_MESSAGES as u32 {
            cache.remember(id, parts.clone(), now);
        }
        assert_eq!(cache.messages.front().unwrap().id, 0);
        assert!(cache.plan_resend(0, &nack_bitmap(&[0]), now).is_some());
        cache.record_resend(0);
        assert_eq!(cache.messages.back().unwrap().id, 0);
        assert_eq!(cache.messages.back().unwrap().at, now);

        let later = now + Duration::from_millis(5);
        cache.remember(FRAGMENT_CACHE_MESSAGES as u32, parts.clone(), later);
        assert!(!cache.messages.iter().any(|message| message.id == 1));
        assert!(cache.messages.iter().any(|message| message.id == 0));
        assert!(cache.plan_resend(0, &nack_bitmap(&[1]), later).is_some());
        cache.record_resend(0);
        assert!(cache.plan_resend(0, &nack_bitmap(&[0]), later).is_none());
    }

    #[test]
    fn fragment_cache_ttl_scales_with_rtt() {
        let now = Instant::now();
        let parts = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
        let mut cache = FragmentCache::default();
        cache.set_ttl(fragment_ttl(Duration::from_secs(2)));
        assert_eq!(cache.ttl, Duration::from_secs(6));
        cache.remember(5, parts, now);
        // Still alive past the old 5 s window, inside the RTT-scaled 6 s one.
        assert!(cache
            .plan_resend(
                5,
                &nack_bitmap(&[0]),
                now + Duration::from_secs(5) + Duration::from_millis(500)
            )
            .is_some());
        // The hit refreshed the lease to 6 s after the resend.
        assert!(cache
            .plan_resend(5, &nack_bitmap(&[1]), now + Duration::from_secs(12))
            .is_none());
    }

    async fn quic_datagram_pair() -> (quinn::Connection, quinn::Connection) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        let mut transport = quinn::TransportConfig::default();
        transport
            .datagram_receive_buffer_size(Some(1024 * 1024))
            .datagram_send_buffer_size(1024 * 1024);
        let transport = Arc::new(transport);
        let mut server_cfg =
            quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der).unwrap();
        server_cfg.transport_config(transport.clone());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        client_cfg.transport_config(transport);
        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);
        let accept = async {
            let incoming = server_ep.accept().await.unwrap();
            incoming.await.unwrap()
        };
        let connect = async {
            client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap()
        };
        let (client, server) = tokio::join!(connect, accept);
        (client, server)
    }

    #[tokio::test]
    async fn quic_nack_recovers_a_lost_fragment() {
        let (client, server) = quic_datagram_pair().await;
        let packet = Packet {
            target: "127.0.0.1:53".into(),
            payload: (0..4096).map(|index| index as u8).collect(),
        };
        let expected = wire::encode_packet(WireVersion::V3, &packet).unwrap();
        let sender = Arc::new(FragmentSender::new());
        let parts = build_fragments(7, &packet, &client, WireVersion::V3).unwrap();
        assert!(parts.len() >= 3, "payload must span several fragments");
        sender
            .cache
            .lock_unpoisoned()
            .remember(7, parts.clone(), Instant::now());

        let sending = tokio::spawn(async move {
            // Drop the middle fragment to emulate loss on the first pass.
            for (index, part) in parts.iter().enumerate() {
                if index != 1 {
                    client.send_datagram(part.clone()).unwrap();
                }
            }
            loop {
                let datagram = client.read_datagram().await.unwrap();
                assert!(sender.handle_nack(&client, &datagram));
            }
        });
        let receiving = async {
            let mut reassembly = Reassembly::default();
            loop {
                let nack_at = reassembly.next_nack_deadline();
                tokio::select! {
                    incoming = server.read_datagram() => {
                        let bytes = incoming.unwrap();
                        if let Some(message) = reassembly.push(bytes).unwrap() {
                            return message;
                        }
                    }
                    _ = sleep_until_nack(nack_at) => {
                        send_due_nacks(&server, &mut reassembly);
                    }
                }
            }
        };
        let received = timeout(Duration::from_secs(5), receiving)
            .await
            .expect("fragmented datagram was not recovered");
        sending.abort();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn fragments_match_packet_encoding_in_one_allocation() {
        let (client, _server) = quic_datagram_pair().await;
        for version in [WireVersion::V3, WireVersion::V4] {
            for payload_len in [0usize, 1, 500, 990, 991, 1000, 1993, 4096] {
                let packet = Packet {
                    target: "127.0.0.1:5353".into(),
                    payload: vec![0x5a; payload_len].into(),
                };
                let expected = wire::encode_packet(version, &packet).unwrap();
                let parts = build_fragments(9, &packet, &client, version).unwrap();
                let mut joined = Vec::new();
                for (index, part) in parts.iter().enumerate() {
                    assert_eq!(&part[..4], &9u32.to_be_bytes());
                    assert_eq!(u16::from_be_bytes([part[4], part[5]]) as usize, index);
                    assert_eq!(u16::from_be_bytes([part[6], part[7]]) as usize, parts.len());
                    joined.extend_from_slice(&part[FRAGMENT_HEADER..]);
                }
                assert_eq!(joined, expected);
                for pair in parts.windows(2) {
                    assert_eq!(
                        pair[1].as_ptr(),
                        pair[0].as_ptr().wrapping_add(pair[0].len()),
                        "fragments must be slices of one allocation"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn borrowed_fragment_parts_match_packet_encoding() {
        let (client, _server) = quic_datagram_pair().await;
        for version in [WireVersion::V3, WireVersion::V4] {
            for target in ["127.0.0.1:5353", "[2001:db8::1]:5353", "example.com:53"] {
                let packet = Packet {
                    target: target.into(),
                    payload: vec![0x3c; 2500].into(),
                };
                let expected = build_fragments(5, &packet, &client, version).unwrap();
                let actual =
                    build_fragments_parts(5, &packet.target, &packet.payload, &client, version)
                        .unwrap();
                assert_eq!(actual, expected);
            }
        }
    }

    #[tokio::test]
    async fn fragment_sender_counts_nacks_resends_and_misses() {
        let (client, _server) = quic_datagram_pair().await;
        let counters = RecoveryCounters::new();
        let sender = FragmentSender::with_counters(counters.clone());
        let packet = Packet {
            target: "127.0.0.1:53".into(),
            payload: vec![7u8; 4096].into(),
        };
        let parts = build_fragments(11, &packet, &client, WireVersion::V3).unwrap();
        assert!(parts.len() >= 3, "payload must span several fragments");
        sender
            .cache
            .lock_unpoisoned()
            .remember(11, parts.clone(), Instant::now());

        let nack = |id: u32, bitmap: [u8; NACK_BITMAP_BYTES]| {
            let mut nack = Vec::with_capacity(NACK_LEN);
            nack.extend_from_slice(&NACK_MAGIC.to_be_bytes());
            nack.extend_from_slice(&0u16.to_be_bytes());
            nack.extend_from_slice(&0u16.to_be_bytes());
            nack.extend_from_slice(&id.to_be_bytes());
            nack.extend_from_slice(&bitmap);
            nack
        };
        let mut bitmap = [0u8; NACK_BITMAP_BYTES];
        bitmap[0] = 1 << 1;
        assert!(sender.handle_nack(&client, &nack(11, bitmap)));
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.nacks_received, 1);
        assert_eq!(snapshot.fragments_resent, 1);
        assert_eq!(snapshot.resend_misses, 0);

        // Unknown message id: accepted NACK that cannot be answered.
        assert!(sender.handle_nack(&client, &nack(99, bitmap)));
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.nacks_received, 2);
        assert_eq!(snapshot.fragments_resent, 1);
        assert_eq!(snapshot.resend_misses, 1);

        // Ordinary data fragments are not NACKs and leave counters untouched.
        assert!(!sender.handle_nack(&client, &parts[0]));
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.nacks_received, 2);
        assert_eq!(snapshot.fragments_resent, 1);
        assert_eq!(snapshot.resend_misses, 1);
    }

    #[tokio::test]
    async fn fragments_fit_1150_byte_chunks_inside_the_receiver_limit() {
        let (client, _server) = quic_datagram_pair().await;
        let mtu = client.max_datagram_size().unwrap();
        assert!(
            mtu >= FRAGMENT_HEADER + FRAGMENT_DATA,
            "test requires at least the default QUIC datagram MTU, got {mtu}"
        );
        let packet = Packet {
            target: "127.0.0.1:53".into(),
            payload: vec![0x5a; 2000].into(),
        };
        // 2027 encoded bytes span two 1150-byte chunks; the previous
        // 1000-byte chunks needed three fragments for the same message.
        let parts = build_fragments(21, &packet, &client, WireVersion::V3).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].len(), FRAGMENT_HEADER + FRAGMENT_DATA);
        assert!(parts.iter().all(|part| part.len() <= 1200));
    }

    #[tokio::test]
    async fn oversized_datagram_drops_only_the_message_and_keeps_the_connection() {
        let (client, _server) = quic_datagram_pair().await;
        let outcome = send_fragments(&client, &[Bytes::from(vec![0u8; 65_536])]).unwrap();
        assert_eq!(outcome, SendOutcome::Dropped);
        assert_eq!(
            send_fragments(&client, &[Bytes::from_static(b"small")]).unwrap(),
            SendOutcome::Sent
        );

        let sender = FragmentSender::new();
        let oversized = Packet {
            target: "127.0.0.1:53".into(),
            payload: vec![0u8; wire::MAX_UDP_PAYLOAD + 1].into(),
        };
        assert_eq!(
            sender
                .send_packet(&client, &oversized, WireVersion::V3)
                .await
                .unwrap(),
            SendOutcome::Dropped
        );
        assert_eq!(sender.counters.snapshot().messages_dropped, 1);
        let small = Packet {
            target: "127.0.0.1:53".into(),
            payload: Bytes::from_static(b"small"),
        };
        assert_eq!(
            sender
                .send_packet(&client, &small, WireVersion::V3)
                .await
                .unwrap(),
            SendOutcome::Sent
        );
        assert_eq!(sender.counters.snapshot().messages_sent, 1);
        assert_eq!(sender.counters.snapshot().messages_dropped, 1);
    }

    #[test]
    fn client_resolver_caches_and_coalesces_hostname_lookups() {
        let resolver = ClientTargetResolver::default();
        assert!(matches!(
            resolver.begin("127.0.0.1:53"),
            TargetLookup::Resolved(address) if address == "127.0.0.1:53".parse::<SocketAddr>().unwrap()
        ));
        assert!(matches!(
            resolver.begin("example.invalid:53"),
            TargetLookup::Start
        ));
        // A second reply for the same host does not spawn another lookup.
        assert!(matches!(
            resolver.begin("example.invalid:53"),
            TargetLookup::Pending
        ));
        let address: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        resolver.finish("example.invalid:53", Some(address));
        assert!(matches!(
            resolver.begin("example.invalid:53"),
            TargetLookup::Resolved(found) if found == address
        ));

        assert!(matches!(
            resolver.begin("missing.invalid:53"),
            TargetLookup::Start
        ));
        resolver.finish("missing.invalid:53", None);
        assert!(matches!(
            resolver.begin("missing.invalid:53"),
            TargetLookup::Failed
        ));

        for index in 0..CLIENT_RESOLVE_MAX_INFLIGHT {
            assert!(matches!(
                resolver.begin(&format!("host{index}.invalid:53")),
                TargetLookup::Start
            ));
        }
        assert!(matches!(
            resolver.begin("overflow.invalid:53"),
            TargetLookup::Pending
        ));
    }

    #[test]
    fn client_resolver_evicts_the_earliest_expiring_cache_entry() {
        let resolver = ClientTargetResolver::default();
        let address: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        for index in 0..CLIENT_RESOLVE_MAX_CACHE {
            let target = format!("host{index}.invalid:53");
            assert!(matches!(resolver.begin(&target), TargetLookup::Start));
            resolver.finish(&target, Some(address));
        }
        {
            let mut state = resolver.state.lock_unpoisoned();
            state.cache.get_mut("host0.invalid:53").unwrap().1 =
                Instant::now() + Duration::from_secs(5);
        }
        let new_target = "overflow.invalid:53";
        assert!(matches!(resolver.begin(new_target), TargetLookup::Start));
        resolver.finish(new_target, Some(address));
        {
            let state = resolver.state.lock_unpoisoned();
            assert_eq!(state.cache.len(), CLIENT_RESOLVE_MAX_CACHE);
            assert!(!state.cache.contains_key("host0.invalid:53"));
            assert!(state.cache.contains_key(new_target));
        }
        assert!(matches!(
            resolver.begin("host0.invalid:53"),
            TargetLookup::Start
        ));
        assert!(matches!(
            resolver.begin("host1.invalid:53"),
            TargetLookup::Resolved(found) if found == address
        ));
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
        let target_address = target.local_addr().unwrap();
        let packet = Packet {
            target: format!("localhost:{}", target_address.port()),
            payload: b"IPv4 fallback".to_vec().into(),
        };
        let policy = TargetPolicy {
            allowed_targets: vec!["127.0.0.1".into(), "::1".into()],
            ..TargetPolicy::default()
        };
        let state = UdpAssociationState::new();
        let mut forwarder = UdpForwarder::new();
        forwarder.store(
            packet.target.as_str().into(),
            CachedResolution::Resolved(Arc::from([target_address])),
            Instant::now(),
        );
        let (resolve_tx, _resolve_rx) = tokio::sync::mpsc::channel(4);
        let payload = packet.payload.clone();
        assert!(
            forward_packet(
                &ipv4,
                None,
                packet,
                &policy,
                &state,
                &mut forwarder,
                &resolve_tx
            )
            .await
        );
        let mut buffer = [0; 64];
        let (n, source) = timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], &payload[..]);
        assert_eq!(source, ipv4.local_addr().unwrap());
    }

    #[tokio::test]
    async fn resolve_runs_off_loop_and_flushes_queued_packets() {
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let host = format!("localhost:{}", target_address.port());
        let payload = b"queued until resolved".to_vec();
        let packet = Packet {
            target: host.clone(),
            payload: payload.clone().into(),
        };
        let policy = TargetPolicy {
            allowed_targets: vec!["127.0.0.1".into(), "::1".into()],
            ..TargetPolicy::default()
        };
        let state = UdpAssociationState::new();
        let mut forwarder = UdpForwarder::new();
        let (resolve_tx, mut resolve_rx) = tokio::sync::mpsc::channel(4);
        // The miss returns immediately instead of waiting on the lookup, and
        // holds the packet until the resolver task reports back.
        assert!(
            !forward_packet(
                &ipv4,
                None,
                packet,
                &policy,
                &state,
                &mut forwarder,
                &resolve_tx
            )
            .await
        );
        assert!(forwarder.pending.contains_key(host.as_str()));
        let (resolved_target, result) = timeout(Duration::from_secs(5), resolve_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*resolved_target, host.as_str());
        assert!(result.is_some());
        assert!(
            forwarder
                .finish_resolution(&ipv4, None, resolved_target, result, &state)
                .await
        );
        assert!(forwarder.pending.is_empty());
        let mut buffer = [0; 64];
        let (n, _) = timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], &payload[..]);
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
            payload: b"target policy probe".to_vec().into(),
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
            assert_eq!(parse_socks_udp(&response[..n]).unwrap().payload, payload);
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
            payload: vec![0; wire::MAX_UDP_PAYLOAD + 1].into(),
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
        assert_eq!(&packet.payload[..], b"ping");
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
        wire::write(&mut peer, &Frame::Padding(vec![0u8; 32].into()))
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
        let target = "127.0.0.1:53";
        let mut forwarder = UdpForwarder::new();
        // Seed a sentinel answer no real resolution of this target would
        // return; getting it back proves the cache served the lookup.
        let sentinel: Arc<[SocketAddr]> = Arc::from([endpoint("198.51.100.9:53")]);
        let inserted = Instant::now() - Duration::from_secs(1);
        forwarder.store(
            target.into(),
            CachedResolution::Resolved(sentinel.clone()),
            inserted,
        );
        let Some(CachedResolution::Resolved(hit)) = forwarder.lookup(target, Instant::now()) else {
            panic!("fresh cache entry must be served");
        };
        assert!(Arc::ptr_eq(&hit, &sentinel));
        assert_eq!(
            forwarder.cache[target].1, inserted,
            "cache hits must not extend TTL"
        );
        assert_eq!(forwarder.expiry.first().unwrap().0, inserted);

        // An expired entry is not served; resolving again replaces it.
        forwarder.store(
            target.into(),
            CachedResolution::Resolved(sentinel),
            Instant::now() - DNS_CACHE_TTL - Duration::from_secs(1),
        );
        assert!(forwarder.lookup(target, Instant::now()).is_none());
        forwarder.store(
            target.into(),
            CachedResolution::Resolved(Arc::from([endpoint(target)])),
            Instant::now(),
        );
        let Some(CachedResolution::Resolved(fresh)) = forwarder.lookup(target, Instant::now())
        else {
            panic!("replacement entry must be served");
        };
        assert_eq!(&*fresh, &[endpoint(target)]);
        assert_eq!(forwarder.expiry.len(), 1);
        assert_eq!(
            forwarder.expiry.first().unwrap().0,
            forwarder.cache[target].1
        );
    }

    #[test]
    fn failed_resolutions_are_cached_briefly_then_retried() {
        let target = "unreachable.example:53";
        let now = Instant::now();
        let mut forwarder = UdpForwarder::new();
        forwarder.store(target.into(), CachedResolution::Failed, now);
        assert!(matches!(
            forwarder.lookup(target, now + DNS_NEGATIVE_CACHE_TTL / 2),
            Some(CachedResolution::Failed)
        ));
        assert!(forwarder
            .lookup(
                target,
                now + DNS_NEGATIVE_CACHE_TTL + Duration::from_millis(1)
            )
            .is_none());
    }

    #[test]
    fn dns_cache_cap_evicts_the_oldest_entry() {
        let start = Instant::now();
        let mut forwarder = UdpForwarder::new();
        for index in 0..MAX_DNS_CACHE_ENTRIES {
            forwarder.store(
                format!("host-{index}.example:53").into(),
                CachedResolution::Resolved(Arc::from([endpoint("203.0.113.7:53")])),
                start + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(forwarder.cache.len(), MAX_DNS_CACHE_ENTRIES);
        forwarder.store(
            "fresh.example:53".into(),
            CachedResolution::Resolved(Arc::from([endpoint("198.51.100.9:53")])),
            start + Duration::from_secs(2),
        );
        assert_eq!(forwarder.cache.len(), MAX_DNS_CACHE_ENTRIES);
        assert!(!forwarder.cache.contains_key("host-0.example:53"));
        assert!(forwarder.cache.contains_key("fresh.example:53"));
        assert_eq!(forwarder.expiry.len(), MAX_DNS_CACHE_ENTRIES);
        for (at, key) in &forwarder.expiry {
            assert_eq!(forwarder.cache[key].1, *at);
        }
    }
}
