use crate::{
    config::ServerConfig,
    core::{self, CoreConfig, Peer},
    mux::{self, MuxConfig},
    transport::{self, ServerTransport},
    wire::{self, Frame, Hello, InitialPreface, Kind, Mode, MuxOpen, PrefixedIo, WireVersion},
    MutexExt as _,
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{interval, timeout},
};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};

const MAX_REPLAY_ENTRIES: usize = 65_536;
/// Per-(token, source) sub-cap inside the replay cache. The global cap alone
/// lets one authenticated source fill all 65,536 slots inside the window and
/// lock out every other client (fail-closed); a bucket cap keeps that source
/// from consuming more than 1/8 of the cache, so filling it takes at least
/// eight distinct (token, source) buckets. 8,192 entries per replay window
/// (default 120 s) is ~68 handshakes/s sustained from one source, far above
/// legitimate session churn.
const MAX_REPLAY_ENTRIES_PER_BUCKET: usize = MAX_REPLAY_ENTRIES / 8;
/// Concurrent unauthenticated fallback splices. Fallback is a web-camouflage
/// path, not a session: it gets its own small permit pool so long-lived
/// splices can neither starve pending handshakes nor grow without bound.
const MAX_FALLBACK_CONNECTIONS: usize = 64;
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FALLBACK_MAX_DURATION: Duration = Duration::from_secs(600);
const FALLBACK_MAX_BYTES: u64 = 32 * 1024 * 1024;
const FALLBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall deadline for connecting to a validated target, covering every
/// address attempt, so a black-holed address cannot hold a session permit
/// and memory reservation for 10 seconds per address.
const TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Head start given to an earlier address before the next attempt starts in
/// parallel, so an unreachable address costs at most this much before the
/// next one is tried.
const TARGET_CONNECT_STAGGER: Duration = Duration::from_millis(250);
/// Validated TCP/Direct target resolutions are cached briefly, matching the
/// UDP forwarder: positive answers for 30 s, failures for 5 s.
const TARGET_RESOLUTION_TTL: Duration = Duration::from_secs(30);
const TARGET_RESOLUTION_NEGATIVE_TTL: Duration = Duration::from_secs(5);
/// Avoid accepting substantially future-dated authenticated handshakes: such
/// entries otherwise remain in the replay cache for nearly two full windows.
const REPLAY_FUTURE_SKEW_SECS: u64 = 30;
const MAX_TARGET_RESOLUTIONS: usize = 256;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const HTTP_NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Replay entries are bucketed by (token index, source address) so one
/// authenticated source cannot fill the whole cache and deny everyone else.
/// IPv6 sources are bucketed by /64: a single host typically controls its
/// whole /64, so per-address buckets would be trivially rotated around.
/// `None` is for carriers without a known peer address (tests, mux streams
/// inherit the outer connection's address instead).
type ReplayBucket = (usize, Option<IpAddr>);

fn replay_bucket(token_index: usize, peer: Option<IpAddr>) -> ReplayBucket {
    let peer = peer.map(|ip| match ip {
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (!0u128 << 64);
            IpAddr::V6(Ipv6Addr::from(masked))
        }
        v4 => v4,
    });
    (token_index, peer)
}

struct ReplayCache {
    window_secs: u64,
    // Order by authenticated timestamp, not arrival: a future-dated entry must
    // not keep older, expired entries from being reclaimed. The value is the
    // bucket charged for the entry, so expiry can refund the bucket count.
    // The key stays (timestamp, nonce) alone: a replayed handshake must be
    // rejected no matter which source or token presents it.
    entries: BTreeMap<(u64, [u8; 16]), ReplayBucket>,
    bucket_counts: HashMap<ReplayBucket, usize>,
}

impl ReplayCache {
    fn new(window_secs: u64) -> Self {
        Self {
            window_secs,
            entries: BTreeMap::new(),
            bucket_counts: HashMap::new(),
        }
    }

    fn check_and_insert(
        &mut self,
        timestamp: u64,
        nonce: [u8; 16],
        bucket: ReplayBucket,
        now: u64,
    ) -> bool {
        if timestamp.abs_diff(now) > self.window_secs
            || timestamp > now.saturating_add(REPLAY_FUTURE_SKEW_SECS)
        {
            return false;
        }
        while self
            .entries
            .first_key_value()
            .is_some_and(|(&(ts, _), _)| ts.saturating_add(self.window_secs) < now)
        {
            if let Some((_, expired_bucket)) = self.entries.pop_first() {
                if let Some(count) = self.bucket_counts.get_mut(&expired_bucket) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.bucket_counts.remove(&expired_bucket);
                    }
                }
            }
        }
        if self.entries.contains_key(&(timestamp, nonce)) {
            return false;
        }
        // Fail closed at capacity. Evicting a still-valid entry would allow
        // its authenticated handshake to be replayed inside the time window.
        // The per-bucket cap is checked the same way: a source at its sub-cap
        // is rejected without touching other buckets' headroom.
        if self.entries.len() >= MAX_REPLAY_ENTRIES {
            return false;
        }
        if self.bucket_counts.get(&bucket).copied().unwrap_or(0) >= MAX_REPLAY_ENTRIES_PER_BUCKET {
            return false;
        }
        self.entries.insert((timestamp, nonce), bucket);
        *self.bucket_counts.entry(bucket).or_insert(0) += 1;
        true
    }
}

/// Target ACL shared by TCP connections and UDP packets.
#[derive(Debug, Clone, Default)]
pub struct TargetPolicy {
    pub allow_private_targets: bool,
    pub allowed_targets: Vec<String>,
    pub blocked_ports: Vec<u16>,
}

impl From<&ServerConfig> for TargetPolicy {
    fn from(cfg: &ServerConfig) -> Self {
        Self {
            allow_private_targets: cfg.allow_private_targets,
            allowed_targets: cfg.allowed_targets.clone(),
            blocked_ports: cfg.blocked_ports.clone(),
        }
    }
}

struct Session {
    resume_key: [u8; 32],
    peer: Arc<Peer>,
    permit: Mutex<Option<OwnedSemaphorePermit>>,
}

impl Session {
    fn cancel(&self) {
        self.peer.cancel.cancel();
        // Other carriers may still hold this Session while unwinding.
        self.permit.lock_unpoisoned().take();
    }
}

type SharedTargetResolution = Arc<Result<Arc<[SocketAddr]>, Arc<str>>>;

/// Bounded cache of validated target resolutions plus in-flight lookups, so
/// concurrent sessions for the same hostname share one DNS lookup.
#[derive(Default)]
struct TargetResolver {
    entries: HashMap<Arc<str>, (SharedTargetResolution, Instant)>,
    expiry: BTreeSet<(Instant, Arc<str>)>,
    inflight: HashMap<Arc<str>, watch::Receiver<Option<SharedTargetResolution>>>,
}

impl TargetResolver {
    fn lookup(&mut self, target: &str, now: Instant) -> Option<SharedTargetResolution> {
        let (result, at) = self.entries.get(target)?;
        let ttl = if result.is_ok() {
            TARGET_RESOLUTION_TTL
        } else {
            TARGET_RESOLUTION_NEGATIVE_TTL
        };
        let at = *at;
        let result = result.clone();
        if now.saturating_duration_since(at) <= ttl {
            return Some(result);
        }
        let (key, _) = self.entries.remove_entry(target)?;
        self.expiry.remove(&(at, key));
        None
    }

    fn store(&mut self, target: Arc<str>, result: SharedTargetResolution, now: Instant) {
        if let Some((_, at)) = self.entries.remove(&target) {
            self.expiry.remove(&(at, target.clone()));
        }
        while let Some((at, _)) = self.expiry.first() {
            if self.entries.len() < MAX_TARGET_RESOLUTIONS
                && now.saturating_duration_since(*at) <= TARGET_RESOLUTION_TTL
            {
                break;
            }
            let (_, oldest) = self.expiry.pop_first().unwrap();
            self.entries.remove(&oldest);
        }
        self.expiry.insert((now, target.clone()));
        self.entries.insert(target, (result, now));
    }
}

fn shared_resolution(shared: SharedTargetResolution) -> Result<Arc<[SocketAddr]>> {
    match &*shared {
        Ok(addresses) => Ok(addresses.clone()),
        Err(message) => Err(anyhow::anyhow!("{message}")),
    }
}

/// Removes the in-flight entry when a leader is dropped before finishing, so
/// waiters observe the cancelled lookup and the map never leaks entries.
struct InflightGuard<'a> {
    state: &'a State,
    target: Arc<str>,
    armed: bool,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state
                .targets
                .lock_unpoisoned()
                .inflight
                .remove(&self.target);
        }
    }
}

/// Removes an in-flight fallback DNS lookup when its leader is cancelled.
struct FallbackInflightGuard<'a> {
    state: &'a State,
    target: Arc<str>,
    armed: bool,
}

impl Drop for FallbackInflightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state
                .fallback_resolution
                .lock_unpoisoned()
                .inflight
                .remove(&self.target);
        }
    }
}

struct State {
    cfg: ServerConfig,
    policy: TargetPolicy,
    targets: Mutex<TargetResolver>,
    fallback_resolution: Mutex<TargetResolver>,
    sessions: Mutex<HashMap<[u8; 16], Arc<Session>>>,
    permits: Arc<Semaphore>,
    handshake_permits: Arc<Semaphore>,
    fallback_permits: Arc<Semaphore>,
    replay: Mutex<ReplayCache>,
    budget: Arc<crate::resources::MemoryBudget>,
    cleanup_running: AtomicBool,
}

impl State {
    fn new(cfg: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(cfg.max_sessions)),
            handshake_permits: Arc::new(Semaphore::new(cfg.max_pending_handshakes)),
            fallback_permits: Arc::new(Semaphore::new(
                cfg.max_pending_handshakes
                    .clamp(1, MAX_FALLBACK_CONNECTIONS),
            )),
            replay: Mutex::new(ReplayCache::new(cfg.replay_window_secs)),
            budget: crate::resources::MemoryBudget::new(cfg.session_buffer_budget_bytes),
            sessions: Mutex::new(HashMap::new()),
            cleanup_running: AtomicBool::new(false),
            policy: TargetPolicy::from(&cfg),
            targets: Mutex::new(TargetResolver::default()),
            fallback_resolution: Mutex::new(TargetResolver::default()),
            cfg,
        })
    }

    /// Resolve the configured plain-HTTP fallback upstream. Probe connections
    /// are unauthenticated, so repeated probes must not each trigger DNS.
    async fn resolve_fallback(&self, addr: &str) -> Result<Arc<[SocketAddr]>> {
        if let Ok(parsed) = addr.parse::<SocketAddr>() {
            return Ok(Arc::from([parsed]));
        }
        enum Lookup {
            Cached(SharedTargetResolution),
            Wait(watch::Receiver<Option<SharedTargetResolution>>),
            Lead(Arc<str>, watch::Sender<Option<SharedTargetResolution>>),
        }
        let lookup = {
            let mut cache = self.fallback_resolution.lock_unpoisoned();
            if let Some(result) = cache.lookup(addr, Instant::now()) {
                Lookup::Cached(result)
            } else if let Some(receiver) = cache.inflight.get(addr) {
                Lookup::Wait(receiver.clone())
            } else {
                let key: Arc<str> = addr.into();
                let (sender, receiver) = watch::channel(None);
                cache.inflight.insert(key.clone(), receiver);
                Lookup::Lead(key, sender)
            }
        };
        match lookup {
            Lookup::Cached(result) => shared_resolution(result),
            Lookup::Wait(mut receiver) => {
                let shared = match receiver.wait_for(|value| value.is_some()).await {
                    Ok(value) => (*value).clone().expect("wait_for returned a value"),
                    Err(_) => anyhow::bail!("fallback resolution cancelled"),
                };
                shared_resolution(shared)
            }
            Lookup::Lead(key, sender) => {
                let mut guard = FallbackInflightGuard {
                    state: self,
                    target: key.clone(),
                    armed: true,
                };
                let result = transport::resolve_all(addr)
                    .await
                    .map(Arc::<[SocketAddr]>::from);
                let shared: SharedTargetResolution = Arc::new(match &result {
                    Ok(addresses) => Ok(addresses.clone()),
                    Err(error) => Err(Arc::from(format!("{error:#}"))),
                });
                {
                    let mut cache = self.fallback_resolution.lock_unpoisoned();
                    cache.store(key.clone(), shared.clone(), Instant::now());
                    cache.inflight.remove(&key);
                    let _ = sender.send(Some(shared));
                }
                guard.armed = false;
                result
            }
        }
    }

    /// Resolve `target` through the target ACL, caching validated answers and
    /// coalescing concurrent lookups for the same target into one DNS query.
    async fn resolve_target(&self, target: &str) -> Result<Arc<[SocketAddr]>> {
        enum Lookup {
            Cached(SharedTargetResolution),
            Wait(watch::Receiver<Option<SharedTargetResolution>>),
            Lead(Arc<str>, watch::Sender<Option<SharedTargetResolution>>),
        }
        let lookup = {
            let mut cache = self.targets.lock_unpoisoned();
            if let Some(result) = cache.lookup(target, Instant::now()) {
                Lookup::Cached(result)
            } else if let Some(receiver) = cache.inflight.get(target) {
                Lookup::Wait(receiver.clone())
            } else {
                let key: Arc<str> = target.into();
                let (sender, receiver) = watch::channel(None);
                cache.inflight.insert(key.clone(), receiver);
                Lookup::Lead(key, sender)
            }
        };
        match lookup {
            Lookup::Cached(result) => shared_resolution(result),
            Lookup::Wait(mut receiver) => {
                let shared = match receiver.wait_for(|value| value.is_some()).await {
                    Ok(value) => (*value).clone().expect("wait_for returned a value"),
                    Err(_) => anyhow::bail!("target resolution cancelled"),
                };
                shared_resolution(shared)
            }
            Lookup::Lead(key, sender) => {
                let mut guard = InflightGuard {
                    state: self,
                    target: key.clone(),
                    armed: true,
                };
                let result = self
                    .policy
                    .validate_target(target)
                    .await
                    .map(Arc::<[SocketAddr]>::from);
                let shared: SharedTargetResolution = Arc::new(match &result {
                    Ok(addresses) => Ok(addresses.clone()),
                    Err(error) => Err(Arc::from(format!("{error:#}"))),
                });
                {
                    let mut cache = self.targets.lock_unpoisoned();
                    cache.store(key.clone(), shared.clone(), Instant::now());
                    cache.inflight.remove(&key);
                    let _ = sender.send(Some(shared));
                }
                guard.armed = false;
                result
            }
        }
    }

    fn verify_and_record_hello(&self, hello: &Hello, peer: Option<IpAddr>) -> bool {
        let now = unix_timestamp_secs();
        if hello.timestamp.abs_diff(now) > self.cfg.replay_window_secs {
            return false;
        }
        // Evaluate every token (no short-circuit) and remember the first
        // match: its index buckets the replay entry for the per-source cap.
        let token_index =
            self.cfg
                .token_iter()
                .enumerate()
                .fold(None, |matched, (index, token)| {
                    let ok = wire::verify_hello_auth(token, hello);
                    if ok && matched.is_none() {
                        Some(index)
                    } else {
                        matched
                    }
                });
        let Some(token_index) = token_index else {
            return false;
        };
        self.replay.lock_unpoisoned().check_and_insert(
            hello.timestamp,
            hello.nonce,
            replay_bucket(token_index, peer),
            now,
        )
    }

    fn verify_and_record_mux(&self, mux_open: &MuxOpen, peer: Option<IpAddr>) -> bool {
        let now = unix_timestamp_secs();
        if mux_open.timestamp.abs_diff(now) > self.cfg.replay_window_secs {
            return false;
        }
        let token_index =
            self.cfg
                .token_iter()
                .enumerate()
                .fold(None, |matched, (index, token)| {
                    let ok = wire::verify_mux_auth(token, mux_open);
                    if ok && matched.is_none() {
                        Some(index)
                    } else {
                        matched
                    }
                });
        let Some(token_index) = token_index else {
            return false;
        };
        self.replay.lock_unpoisoned().check_and_insert(
            mux_open.timestamp,
            mux_open.nonce,
            replay_bucket(token_index, peer),
            now,
        )
    }

    fn remove_session(&self, id: &[u8; 16], expected: &Arc<Session>) {
        let removed = {
            let mut sessions = self.sessions.lock_unpoisoned();
            if sessions
                .get(id)
                .is_some_and(|session| Arc::ptr_eq(session, expected))
            {
                sessions.remove(id)
            } else {
                None
            }
        };
        if let Some(session) = removed {
            session.cancel();
        }
    }

    fn watch_session(self: &Arc<Self>, id: [u8; 16], session: &Arc<Session>) {
        // Local failures can happen while every carrier is absent. Observe final
        // cancellation without waiting for the idle-session sweep to free credit.
        let cancel = session.peer.cancel.clone();
        let state = Arc::downgrade(self);
        let session = Arc::downgrade(session);
        tokio::spawn(async move {
            cancel.cancelled().await;
            if let (Some(state), Some(session)) = (state.upgrade(), session.upgrade()) {
                state.remove_session(&id, &session);
            }
        });
    }

    /// Run an idle-session sweep on a detached task so a slow sweep (many
    /// sessions, contended peer locks) never delays accept handling. Skips the
    /// tick when the previous sweep is still running.
    fn spawn_cleanup(self: &Arc<Self>) {
        if self.cleanup_running.swap(true, Ordering::AcqRel) {
            return;
        }
        struct Reset(Arc<State>);
        impl Drop for Reset {
            fn drop(&mut self) {
                self.0.cleanup_running.store(false, Ordering::Release);
            }
        }
        let state = self.clone();
        tokio::spawn(async move {
            let _reset = Reset(state.clone());
            state.cleanup().await;
        });
    }

    async fn cleanup(&self) {
        let sessions: Vec<_> = self
            .sessions
            .lock_unpoisoned()
            .iter()
            .map(|(&id, session)| (id, session.clone()))
            .collect();
        for (id, session) in sessions {
            if session.peer.cancel.is_cancelled()
                || session.peer.is_finished().await
                || session.peer.failed_without_carrier().await
                || (session.peer.carrier_count.load(Ordering::Acquire) == 0
                    && session.peer.last_seen.lock().await.elapsed()
                        >= Duration::from_secs(self.cfg.session_idle_secs))
            {
                self.remove_session(&id, &session);
            }
        }
    }
}

struct Shutdown {
    state: Arc<State>,
    endpoint: Option<quinn::Endpoint>,
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        for (_, session) in self.state.sessions.lock_unpoisoned().drain() {
            session.cancel();
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"server shutdown");
        }
    }
}

fn core_config(cfg: &ServerConfig, wire_version: WireVersion) -> CoreConfig {
    CoreConfig {
        window_bytes: cfg.window_bytes,
        heartbeat: Duration::from_secs(cfg.heartbeat_secs),
        path_timeout: Duration::from_secs(cfg.path_timeout_secs),
        padding_max_bytes: cfg.padding_max_bytes,
        wire_version,
        ..CoreConfig::default()
    }
}

async fn accept_tcp_opt(tcp: Option<&TcpListener>) -> Result<(TcpStream, SocketAddr)> {
    match tcp {
        Some(listener) => listener.accept().await.context("TCP accept failed"),
        None => std::future::pending().await,
    }
}

async fn accept_quic_opt(quic: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match quic {
        Some(endpoint) => endpoint.accept().await,
        None => std::future::pending().await,
    }
}

/// Decide how long to wait after a TCP accept error, and the next backoff.
/// `ConnectionAborted` just means a queued connection was reset before we
/// accepted it: retry immediately without growing the backoff. Everything
/// else (EMFILE/ENFILE under a connection flood, ENOBUFS, ...) backs off
/// exponentially up to a cap instead of terminating the server, so a flood
/// degrades to slow accepts rather than a dead process.
fn accept_error_backoff(current: Duration, kind: std::io::ErrorKind) -> (Duration, Duration) {
    if kind == std::io::ErrorKind::ConnectionAborted {
        return (Duration::ZERO, current);
    }
    (current, current.saturating_mul(2).min(ACCEPT_BACKOFF_MAX))
}

pub async fn run(cfg: ServerConfig) -> Result<()> {
    cfg.validate()?;
    crate::init_crypto();
    crate::init_logging();
    let transport = ServerTransport::new(&cfg)?;
    let tcp = if cfg.enable_tcp {
        Some(
            TcpListener::bind(&cfg.listen_tcp)
                .await
                .with_context(|| format!("bind TCP/TLS {}", cfg.listen_tcp))?,
        )
    } else {
        None
    };
    let state = State::new(cfg.clone());
    let mut tasks = JoinSet::new();
    let _shutdown = Shutdown {
        state: state.clone(),
        endpoint: transport.quic.clone(),
    };
    let mut sweep = interval(Duration::from_secs(cfg.session_idle_secs.min(30)));
    info!(
        tcp = if cfg.enable_tcp {
            cfg.listen_tcp.as_str()
        } else {
            "disabled"
        },
        quic = if cfg.enable_quic {
            cfg.listen_quic.as_str()
        } else {
            "disabled"
        },
        "lantao server listening"
    );
    let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
    loop {
        tokio::select! {
            accepted = accept_tcp_opt(tcp.as_ref()) => {
                let (socket, addr) = match accepted {
                    Ok(pair) => {
                        accept_backoff = ACCEPT_BACKOFF_INITIAL;
                        pair
                    }
                    Err(error) => {
                        // A transient accept failure must not exit the
                        // process: under a connection flood EMFILE would
                        // otherwise turn resource pressure into downtime.
                        // Back off and keep serving; the sleep briefly
                        // delays the sweep/QUIC branches (<= 1 s), which is
                        // preferable to a busy accept-error spin.
                        let kind = error
                            .downcast_ref::<std::io::Error>()
                            .map(|io_error| io_error.kind())
                            .unwrap_or(std::io::ErrorKind::Other);
                        let (delay, next) = accept_error_backoff(accept_backoff, kind);
                        accept_backoff = next;
                        warn!(%error, ?delay, "TCP accept failed; backing off");
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                };
                let _ = socket.set_nodelay(true);
                let Ok(hs_permit) = state.handshake_permits.clone().try_acquire_owned() else {
                    debug!(%addr, "dropping TCP connection: pending handshake limit reached");
                    drop(socket);
                    continue;
                };
                let state = state.clone();
                let Some(acceptor) = transport.tcp.clone() else {
                    // Config invariant (TCP enabled => acceptor built); drop
                    // the connection instead of exiting if it ever breaks.
                    warn!(%addr, "dropping TCP connection: TCP acceptor missing");
                    drop(socket);
                    continue;
                };
                tasks.spawn(async move {
                    let result = async {
                        let tls = timeout(Duration::from_secs(10), acceptor.accept(socket))
                            .await
                            .context("TLS handshake timeout")??;
                        let alpn_ok = tls
                            .get_ref()
                            .1
                            .alpn_protocol()
                            .is_some_and(|proto| {
                                state.cfg.tcp_alpn.iter().any(|allowed| allowed.as_bytes() == proto)
                            });
                        let io: core::BoxIo = Box::new(tls);
                        handle_with_alpn(state, io, Kind::Tcp, None, alpn_ok, Some(hs_permit), Some(addr.ip())).await
                    }.await;
                    if let Err(error) = result {
                        debug!(%addr, %error, "TCP carrier closed");
                    }
                });
            }
            incoming = accept_quic_opt(transport.quic.as_ref()) => {
                let Some(incoming) = incoming else { break; };
                let Ok(hs_permit) = state.handshake_permits.clone().try_acquire_owned() else {
                    debug!("dropping QUIC connection: pending handshake limit reached");
                    drop(incoming);
                    continue;
                };
                let state = state.clone();
                tasks.spawn(async move {
                    let accepted = transport::accept_quic_connection(incoming).await;
                    match accepted {
                        // Hold the QUIC handshake permit through the first stream's
                        // preface read + auth validation (mirroring the TCP path, which
                        // keeps its permit until `handle_with_alpn` validates the preface).
                        // Releasing it at `accept_quic_connection` would let a single
                        // QUIC connection open unbounded concurrent streams past the
                        // `max_pending_handshakes` limit and bypass the handshake cap.
                        Ok(conn) => serve_quic(state, conn, Some(hs_permit)).await,
                        Err(error) => {
                            drop(hs_permit);
                            debug!(%error, "QUIC handshake failed");
                        }
                    }
                });
            }
            _ = sweep.tick() => state.spawn_cleanup(),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    warn!(%error, "server connection task stopped");
                }
            }
        }
    }
    Ok(())
}

fn quic_alpn_ok(conn: &quinn::Connection, allowed: &[String]) -> bool {
    conn.handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.protocol)
        .is_some_and(|proto| {
            allowed
                .iter()
                .any(|item| item.as_bytes() == proto.as_slice())
        })
}

async fn serve_quic(
    state: Arc<State>,
    conn: quinn::Connection,
    mut hs_permit: Option<OwnedSemaphorePermit>,
) {
    let remote = conn.remote_address();
    let mut streams = JoinSet::new();
    let mut first = true;
    loop {
        tokio::select! {
            accepted = transport::accept_quic_bi_raw(&conn) => match accepted {
                Ok(Some((mut send, mut recv))) => {
                    let state = state.clone();
                    let conn = conn.clone();
                    // Every stream must hold a handshake permit until its preface
                    // is read + authenticated. The connection's first stream
                    // reuses the permit acquired before the QUIC handshake (which
                    // also bounds idle, stream-less connections); each later
                    // stream acquires its own. Without this, one connection
                    // could spawn up to the transport's per-connection stream
                    // limit in unauthenticated tasks, bypassing
                    // `max_pending_handshakes`.
                    let permit = if first {
                        first = false;
                        hs_permit.take()
                    } else {
                        match state.handshake_permits.clone().try_acquire_owned() {
                            Ok(permit) => Some(permit),
                            Err(_) => {
                                debug!(%remote, "resetting QUIC stream: pending handshake limit reached");
                                let _ = send.reset(0u32.into());
                                let _ = recv.stop(0u32.into());
                                continue;
                            }
                        }
                    };
                    streams.spawn(async move {
                        if let Err(error) =
                            handle_quic_stream(state, send, recv, conn, permit).await
                        {
                            debug!(%remote, %error, "QUIC carrier closed");
                        }
                    });
                }
                Ok(None) => break,
                Err(error) => {
                    warn!(%remote, %error, "QUIC connection closed");
                    break;
                }
            },
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    warn!(%remote, %error, "QUIC stream task stopped");
                }
            }
        }
    }
    // Let carrier exits reclaim finished sessions before dropping the connection.
    while streams.join_next().await.is_some() {}
    // If the connection closed before ever opening a stream, release the permit here so
    // it is not leaked for the connection's lifetime.
    let _ = hs_permit;
}

async fn handle_quic_stream(
    state: Arc<State>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    hs_permit: Option<OwnedSemaphorePermit>,
) -> Result<()> {
    let alpn_ok = quic_alpn_ok(&conn, &state.cfg.quic_alpn);
    let preface = match timeout(
        Duration::from_secs(10),
        wire::read_initial_preface(&mut recv),
    )
    .await
    {
        Ok(Ok(preface)) => preface,
        Ok(Err(error)) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            drop(hs_permit);
            return Err(error);
        }
        Err(_) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            drop(hs_permit);
            anyhow::bail!("proxy preface timeout");
        }
    };
    match preface {
        InitialPreface::Hello(hello, version) => {
            if !alpn_ok
                || hello.version != version.number()
                || !state.verify_and_record_hello(&hello, Some(conn.remote_address().ip()))
            {
                drop(hs_permit);
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                anyhow::bail!("rejected unauthenticated or invalid hello preface");
            }
            // Authenticated: release the handshake permit so the cap reflects
            // pending *handshakes*, not long-lived stream sessions (bounded by
            // `max_sessions` via the per-session permits). Mirrors the TCP path.
            drop(hs_permit);
            info!(wire_version = version.number(), kind = ?Kind::Quic, mode = ?hello.mode, "accepted preface");
            if hello.mode == Mode::Direct {
                return handle_direct_quic(state, send, recv, hello).await;
            }
            let io = transport::wrap_quic_io(send, recv);
            handle_authenticated_hello(state, io, Kind::Quic, Some(conn), hello, version).await
        }
        InitialPreface::Mux(..)
        | InitialPreface::NonOtter(_)
        | InitialPreface::InvalidV4Preface => {
            drop(hs_permit);
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            anyhow::bail!("rejected non-otter QUIC preface");
        }
    }
}

async fn connect_direct_target(
    state: &State,
    hello: &Hello,
) -> Result<(
    OwnedSemaphorePermit,
    crate::resources::Reservation,
    TcpStream,
)> {
    ensure!(hello.create, "direct mode requires create=true");
    let target = hello
        .target
        .as_deref()
        .context("direct session has no target")?;
    let permit = state
        .permits
        .clone()
        .try_acquire_owned()
        .context("server session limit reached")?;
    let reservation = state
        .budget
        .acquire(crate::resources::DIRECT_SESSION_CHARGE)?;
    let addresses = state.resolve_target(target).await?;
    let mut socket = connect_target(&addresses).await?;
    socket.set_nodelay(true)?;
    if !hello.initial_data.is_empty() {
        socket.write_all(&hello.initial_data).await?;
    }
    Ok((permit, reservation, socket))
}

async fn handle_direct_quic(
    state: Arc<State>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    hello: Hello,
) -> Result<()> {
    let (_permit, _reservation, socket) = match connect_direct_target(&state, &hello).await {
        Ok(ok) => ok,
        Err(error) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return Err(error);
        }
    };
    core::relay_direct_quic(socket, send, recv, None, None).await
}

async fn handle_direct_stream(state: Arc<State>, mut io: core::BoxIo, hello: Hello) -> Result<()> {
    let (_permit, _reservation, socket) = match connect_direct_target(&state, &hello).await {
        Ok(ok) => ok,
        Err(error) => {
            let _ = io.shutdown().await;
            return Err(error);
        }
    };
    core::relay_direct_streams(socket, io, None, None).await
}

enum Prepared {
    Udp(OwnedSemaphorePermit, crate::resources::Reservation),
    Tcp { hello: Hello, session: Arc<Session> },
}

#[cfg(test)]
async fn handle(
    state: Arc<State>,
    io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
) -> Result<()> {
    let alpn_ok = match (kind, quic.as_ref()) {
        (Kind::Quic, Some(conn)) => quic_alpn_ok(conn, &state.cfg.quic_alpn),
        (Kind::Quic, None) => false,
        _ => true,
    };
    handle_with_alpn(state, io, kind, quic, alpn_ok, None, None).await
}

async fn handle_with_alpn(
    state: Arc<State>,
    mut io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
    alpn_ok: bool,
    hs_permit: Option<OwnedSemaphorePermit>,
    peer: Option<IpAddr>,
) -> Result<()> {
    let preface = match timeout(Duration::from_secs(10), wire::read_initial_preface(&mut io)).await
    {
        Ok(Ok(preface)) => preface,
        Ok(Err(error)) => {
            drop(hs_permit);
            let _ = io.shutdown().await;
            return Err(error);
        }
        Err(_) => {
            drop(hs_permit);
            let _ = io.shutdown().await;
            anyhow::bail!("proxy preface timeout");
        }
    };
    match preface {
        InitialPreface::Mux(mux_open, version) => {
            if !alpn_ok
                || kind != Kind::Tcp
                || mux_open.version != version.number()
                || !state.verify_and_record_mux(&mux_open, peer)
            {
                drop(hs_permit);
                let _ = io.shutdown().await;
                anyhow::bail!("rejected unauthenticated or invalid mux preface");
            }
            drop(hs_permit);
            info!(wire_version = version.number(), kind = ?kind, "accepted mux preface");
            serve_mux_connection(state, io, peer, version).await
        }
        InitialPreface::Hello(hello, version) => {
            if !alpn_ok
                || hello.version != version.number()
                || !state.verify_and_record_hello(&hello, peer)
            {
                drop(hs_permit);
                let _ = io.shutdown().await;
                anyhow::bail!("rejected unauthenticated or invalid hello preface");
            }
            drop(hs_permit);
            info!(wire_version = version.number(), kind = ?kind, mode = ?hello.mode, "accepted preface");
            handle_authenticated_hello(state, io, kind, quic, hello, version).await
        }
        InitialPreface::InvalidV4Preface => {
            // Recognised v4 shape, invalid body: close, never fall back.
            drop(hs_permit);
            let _ = io.shutdown().await;
            anyhow::bail!("rejected invalid v4 preface");
        }
        InitialPreface::NonOtter(prefix) => {
            drop(hs_permit);
            if kind == Kind::Tcp {
                handle_non_otter_fallback(&state, prefix, io).await
            } else {
                let _ = io.shutdown().await;
                anyhow::bail!("rejected non-otter QUIC preface");
            }
        }
    }
}

/// Stream handlers may finish in-flight work after the mux carrier closes,
/// but a stuck target must not retain the connection's tasks indefinitely.
const MUX_DRAIN_GRACE: Duration = Duration::from_secs(10);

async fn serve_mux_connection(
    state: Arc<State>,
    io: core::BoxIo,
    peer: Option<IpAddr>,
    version: WireVersion,
) -> Result<()> {
    let mut streams = JoinSet::new();
    let result = dispatch_mux_streams(state, io, peer, version, &mut streams).await;
    drain_mux_streams(&mut streams, MUX_DRAIN_GRACE).await;
    result
}

/// Let handlers finish after the carrier closes, then abort whatever remains
/// once the grace period elapses and reap those tasks.
async fn drain_mux_streams(streams: &mut JoinSet<()>, grace: Duration) {
    let drain = async {
        while let Some(result) = streams.join_next().await {
            if let Err(error) = result {
                warn!(%error, "mux stream task stopped");
            }
        }
    };
    if timeout(grace, drain).await.is_err() {
        let remaining = streams.len();
        if remaining > 0 {
            warn!(
                remaining,
                "mux stream drain grace elapsed; aborting handlers"
            );
        }
        streams.abort_all();
        while streams.join_next().await.is_some() {}
    }
}

async fn dispatch_mux_streams(
    state: Arc<State>,
    io: core::BoxIo,
    peer: Option<IpAddr>,
    version: WireVersion,
    streams: &mut JoinSet<()>,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<core::BoxIo>(64);
    let mux_cfg = MuxConfig {
        padding_max_bytes: state.cfg.padding_max_bytes,
        wire_version: version,
        ..MuxConfig::default()
    };
    // Cancelling this connection must also stop the independently polled carrier.
    let mut mux_task = AbortOnDropHandle::new(tokio::spawn(mux::serve_mux(io, mux_cfg, tx)));
    loop {
        tokio::select! {
            result = &mut mux_task => {
                return result.context("mux server task panicked")?;
            }
            // A pooled carrier can serve many more streams over its lifetime
            // than its concurrency limit. Reap finished tasks while it is live.
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    warn!(%error, "mux stream task stopped");
                }
            }
            incoming = rx.recv() => match incoming {
                Some(stream) => {
                    let state = state.clone();
                    streams.spawn(async move {
                        if let Err(error) = handle_mux_stream(state, stream, peer, version).await {
                            debug!(%error, "mux stream closed");
                        }
                    });
                }
                None => {
                    return mux_task.await.context("mux server task panicked")?;
                }
            }
        }
    }
}

async fn handle_mux_stream(
    state: Arc<State>,
    mut io: core::BoxIo,
    peer: Option<IpAddr>,
    carrier_version: WireVersion,
) -> Result<()> {
    let preface = match timeout(Duration::from_secs(10), wire::read_initial_preface(&mut io)).await
    {
        Ok(Ok(preface)) => preface,
        Ok(Err(error)) => {
            let _ = io.shutdown().await;
            return Err(error);
        }
        Err(_) => {
            let _ = io.shutdown().await;
            anyhow::bail!("mux stream hello timeout");
        }
    };
    let InitialPreface::Hello(hello, version) = preface else {
        let _ = io.shutdown().await;
        anyhow::bail!("mux stream did not start with HELLO");
    };
    // Mux inner Hellos use the carrier's pinned version; a mismatch is
    // a negotiation failure, not a reason to switch versions.
    if version != carrier_version
        || hello.version != version.number()
        || !state.verify_and_record_hello(&hello, peer)
    {
        let _ = io.shutdown().await;
        anyhow::bail!("rejected unauthenticated mux stream hello");
    }
    info!(wire_version = version.number(), kind = ?Kind::Tcp, mode = ?hello.mode, "accepted mux stream preface");
    handle_authenticated_hello(state, io, Kind::Tcp, None, hello, version).await
}

fn looks_like_http(prefix: &[u8]) -> bool {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| prefix.starts_with(m))
}

async fn handle_non_otter_fallback(
    state: &State,
    prefix: Vec<u8>,
    mut io: core::BoxIo,
) -> Result<()> {
    if prefix.is_empty() {
        let _ = io.shutdown().await;
        return Ok(());
    }
    if let Some(addr) = state.cfg.fallback_addr.as_deref() {
        // Unauthenticated splices hold a fallback permit for their whole
        // lifetime (not the handshake permit, which was released with the
        // preface) and are bounded in idle time, total duration, and bytes
        // by `relay_fallback`. At capacity the connection is closed cleanly,
        // matching the zero-oracle treatment of other rejected probes.
        let Ok(_permit) = state.fallback_permits.clone().try_acquire_owned() else {
            debug!("dropping fallback connection: fallback limit reached");
            let _ = io.shutdown().await;
            return Ok(());
        };
        let upstream = match timeout(FALLBACK_CONNECT_TIMEOUT, async {
            let addresses = state.resolve_fallback(addr).await?;
            connect_target(&addresses).await
        })
        .await
        {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(error)) => {
                debug!(%addr, %error, "fallback upstream connect failed");
                let _ = io.shutdown().await;
                return Ok(());
            }
            Err(_) => {
                debug!(%addr, "fallback upstream connect timed out");
                let _ = io.shutdown().await;
                return Ok(());
            }
        };
        let _ = upstream.set_nodelay(true);
        let prefixed = PrefixedIo::new(prefix, io);
        match relay_fallback(
            prefixed,
            upstream,
            FALLBACK_IDLE_TIMEOUT,
            FALLBACK_MAX_DURATION,
            FALLBACK_MAX_BYTES,
        )
        .await
        {
            Ok(bytes) => debug!(%addr, bytes, "fallback relay finished"),
            Err(error) => debug!(%addr, %error, "fallback relay failed"),
        }
        return Ok(());
    }
    if looks_like_http(&prefix) {
        let mut drain = [0u8; 512];
        let _ = timeout(Duration::from_millis(50), io.read(&mut drain)).await;
        let _ = timeout(Duration::from_millis(500), async {
            io.write_all(HTTP_NOT_FOUND).await?;
            io.flush().await?;
            io.shutdown().await
        })
        .await;
    } else {
        let _ = io.shutdown().await;
    }
    Ok(())
}

/// Bidirectional splice for the unauthenticated fallback path, bounded so a
/// probe cannot turn the server into an unlimited relay to `fallback_addr`:
/// the splice ends when either side has been idle for `idle_timeout`, when
/// `max_duration` elapses, or once `max_bytes` total (both directions) have
/// been forwarded, whichever comes first. Half-closes are propagated: EOF
/// from one side shuts down the other's write half while the reverse
/// direction keeps flowing until its own EOF or a bound hits.
async fn relay_fallback<A, B>(
    a: A,
    b: B,
    idle_timeout: Duration,
    max_duration: Duration,
    max_bytes: u64,
) -> std::io::Result<u64>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let start = tokio::time::Instant::now();
    let mut last_activity = start;
    let mut total: u64 = 0;
    let mut a_open = true;
    let mut b_open = true;
    // A failed write to one side stops only that direction: an upstream that
    // answers early and closes without reading the request must still have
    // its response drained to the client.
    let mut a_writable = true;
    let mut b_writable = true;
    let mut a_buf = [0u8; 16 * 1024];
    let mut b_buf = [0u8; 16 * 1024];
    'relay: while a_open || b_open {
        let deadline = (last_activity + idle_timeout).min(start + max_duration);
        tokio::select! {
            read = a_read.read(&mut a_buf), if a_open => match read {
                Ok(0) => {
                    a_open = false;
                    if b_writable {
                        let _ = timeout(idle_timeout, b_write.shutdown()).await;
                        b_writable = false;
                    }
                }
                Ok(n) => {
                    let allowed = max_bytes.saturating_sub(total).min(n as u64) as usize;
                    if allowed > 0 {
                        match timeout(idle_timeout, b_write.write_all(&a_buf[..allowed])).await {
                            Ok(Ok(())) => {}
                            // Upstream stopped reading (for example it replied
                            // early and closed): stop forwarding requests, but
                            // keep draining its response to the client.
                            _ => {
                                a_open = false;
                                b_writable = false;
                                let _ = timeout(idle_timeout, b_write.shutdown()).await;
                                continue 'relay;
                            }
                        }
                        total += allowed as u64;
                        last_activity = tokio::time::Instant::now();
                    }
                    if allowed < n {
                        break 'relay;
                    }
                }
                Err(_) => {
                    // Client read failure: client is gone, but drain anything
                    // the upstream already sent before ending the splice.
                    a_open = false;
                    b_writable = false;
                    let _ = timeout(idle_timeout, b_write.shutdown()).await;
                }
            },
            read = b_read.read(&mut b_buf), if b_open => match read {
                Ok(0) => {
                    b_open = false;
                    if a_writable {
                        let _ = timeout(idle_timeout, a_write.shutdown()).await;
                        a_writable = false;
                    }
                }
                Ok(n) => {
                    let allowed = max_bytes.saturating_sub(total).min(n as u64) as usize;
                    if allowed > 0 {
                        match timeout(idle_timeout, a_write.write_all(&b_buf[..allowed])).await {
                            Ok(Ok(())) => {}
                            _ => {
                                a_writable = false;
                                b_open = false;
                                let _ = timeout(idle_timeout, a_write.shutdown()).await;
                                continue 'relay;
                            }
                        }
                        total += allowed as u64;
                        last_activity = tokio::time::Instant::now();
                    }
                    if allowed < n {
                        break 'relay;
                    }
                }
                Err(_) => {
                    // Upstream reset after (possibly) sending a response:
                    // treat as EOF so already-read bytes are not lost.
                    b_open = false;
                    if a_writable {
                        let _ = timeout(idle_timeout, a_write.shutdown()).await;
                        a_writable = false;
                    }
                }
            },
            _ = tokio::time::sleep_until(deadline) => break 'relay,
        }
    }
    let _ = a_write.shutdown().await;
    let _ = b_write.shutdown().await;
    Ok(total)
}

async fn handle_authenticated_hello(
    state: Arc<State>,
    mut io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
    hello: Hello,
    version: WireVersion,
) -> Result<()> {
    if hello.mode == Mode::Direct {
        return handle_direct_stream(state, io, hello).await;
    }
    let prepared = match prepare(&state, hello, kind, quic.is_some()).await {
        Ok(prepared) => prepared,
        Err(error) => {
            // Internal validation/connect errors can contain DNS names, target
            // addresses and policy details. Keep diagnostics server-side.
            send_error(&mut io, "request rejected", version).await;
            return Err(error);
        }
    };
    match prepared {
        Prepared::Udp(_permit, _reservation) => {
            wire::write_padded_versioned(
                &mut io,
                &Frame::Ready(wire::Ack::default()),
                state.cfg.padding_max_bytes,
                version,
            )
            .await?;
            let idle = Duration::from_secs(state.cfg.udp_idle_secs);
            let policy = state.policy.clone();
            match kind {
                Kind::Quic => {
                    io.shutdown().await?;
                    // Keep the receive half alive until the association ends; dropping
                    // it now can STOP_SENDING the client's still-finishing HELLO.
                    let result = crate::udp::run_server_with_policy_versioned(
                        quic.context("UDP mode requires QUIC")?,
                        idle,
                        policy,
                        version,
                    )
                    .await;
                    drop(io);
                    result
                }
                Kind::Tcp => {
                    crate::udp::run_stream_server_with_policy_versioned(io, idle, policy, version)
                        .await
                }
            }
        }
        Prepared::Tcp { hello, session } => {
            let ready = wire::write_padded_versioned(
                &mut io,
                &Frame::Ready(session.peer.received_ack().await),
                state.cfg.padding_max_bytes,
                version,
            )
            .await;
            if let Err(error) = ready {
                if hello.create {
                    state.remove_session(&hello.session, &session);
                }
                return Err(error);
            }
            let (_tx, rx) = tokio::sync::mpsc::channel(8);
            let result = core::run_carrier_with_config(
                io,
                session.peer.clone(),
                hello.path_id,
                rx,
                core_config(&state.cfg, version),
            )
            .await;
            if session.peer.cancel.is_cancelled() || session.peer.is_finished().await {
                state.remove_session(&hello.session, &session);
            }
            result
        }
    }
}

async fn send_error(io: &mut core::BoxIo, message: &str, version: WireVersion) {
    let _ = timeout(Duration::from_millis(250), async {
        wire::write_versioned(io, &Frame::Error(message.to_owned()), version).await?;
        io.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await;
}

async fn prepare(
    state: &Arc<State>,
    mut hello: Hello,
    kind: Kind,
    has_quic: bool,
) -> Result<Prepared> {
    ensure!(hello.mode != Mode::Direct, "direct mode must use fast path");
    ensure!(hello.path_id != 0, "path id must be nonzero");
    if hello.mode == Mode::Udp {
        ensure!(
            hello.initial_data.is_empty(),
            "UDP associations must not carry initial_data"
        );
        ensure!(
            hello.create && hello.target.is_none(),
            "UDP associations require a fresh path"
        );
        match kind {
            Kind::Quic => ensure!(has_quic, "UDP mode requires QUIC"),
            Kind::Tcp => ensure!(
                state.cfg.allow_udp_tcp_fallback,
                "UDP-over-TCP fallback is disabled"
            ),
        }
        let permit = state
            .permits
            .clone()
            .try_acquire_owned()
            .context("server session limit reached")?;
        let reservation = state.budget.acquire(crate::resources::UDP_SESSION_CHARGE)?;
        return Ok(Prepared::Udp(permit, reservation));
    }
    let session = if hello.create {
        let target = hello
            .target
            .as_deref()
            .context("new session has no target")?;
        ensure!(
            !state
                .sessions
                .lock_unpoisoned()
                .contains_key(&hello.session),
            "session id already exists"
        );
        let permit = state
            .permits
            .clone()
            .try_acquire_owned()
            .context("server session limit reached")?;
        let reservation = state
            .budget
            .acquire(crate::resources::session_charge(state.cfg.window_bytes))?;
        let addresses = state.resolve_target(target).await?;
        let socket = connect_target(&addresses).await?;
        socket.set_nodelay(true)?;
        let session = {
            let mut sessions = state.sessions.lock_unpoisoned();
            ensure!(
                !sessions.contains_key(&hello.session),
                "session id already exists"
            );
            let session = Arc::new(Session {
                resume_key: hello.resume_key,
                peer: Peer::start_with_config_and_reservation(
                    socket,
                    core_config(
                        &state.cfg,
                        WireVersion::from_number(hello.version).unwrap_or_default(),
                    ),
                    Arc::new(reservation),
                ),
                permit: Mutex::new(Some(permit)),
            });
            sessions.insert(hello.session, session.clone());
            session
        };
        state.watch_session(hello.session, &session);
        if !hello.initial_data.is_empty() {
            let initial = std::mem::take(&mut hello.initial_data);
            let initial_len = initial.len() as u64;
            if let Err(err) = session.peer.deliver(0, initial, false).await {
                state.remove_session(&hello.session, &session);
                return Err(err);
            }
            let _ = timeout(Duration::from_millis(25), async {
                loop {
                    let notified = session.peer.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if session.peer.received_ack().await.next >= initial_len
                        || session.peer.cancel.is_cancelled()
                    {
                        break;
                    }
                    notified.await;
                }
            })
            .await;
        }
        session
    } else {
        ensure!(
            hello.target.is_none(),
            "resume HELLO must not contain target"
        );
        ensure!(
            hello.initial_data.is_empty(),
            "resume HELLO must not carry initial_data"
        );
        let entry = state
            .sessions
            .lock_unpoisoned()
            .get(&hello.session)
            .cloned()
            .context("session expired or unknown")?;
        ensure!(
            same_secret(&entry.resume_key, &hello.resume_key),
            "resume key mismatch"
        );
        if entry.peer.cancel.is_cancelled() || entry.peer.is_finished().await {
            state.remove_session(&hello.session, &entry);
            anyhow::bail!("session expired or finished");
        }
        ensure!(!entry.peer.has_failed(), "session failed");
        entry.peer.apply_ack(hello.received).await?;
        entry
    };
    if hello.activate {
        session.peer.active.store(hello.path_id, Ordering::Release);
        session.peer.notify.notify_waiters();
    }
    *session.peer.last_seen.lock().await = Instant::now();
    Ok(Prepared::Tcp { hello, session })
}

async fn connect_target(addresses: &[SocketAddr]) -> Result<TcpStream> {
    if addresses.is_empty() {
        anyhow::bail!("no allowed target addresses");
    }
    // Start the next address if the current one has not connected after
    // TARGET_CONNECT_STAGGER, and stop everything at TARGET_CONNECT_TIMEOUT.
    // The first attempt that succeeds wins; dropping the JoinSet aborts the
    // remaining connects.
    let deadline = tokio::time::Instant::now() + TARGET_CONNECT_TIMEOUT;
    let mut stagger_at = tokio::time::Instant::now();
    let mut attempts: JoinSet<std::io::Result<TcpStream>> = JoinSet::new();
    let mut next = 0usize;
    let mut last_error = None;
    loop {
        // Start a due attempt without registering a zero-delay timer. On
        // Windows an otherwise idle timer wheel can defer sleep_until(now)
        // until the next system timer tick (~15 ms), delaying even the first
        // target connection of every request.
        if next < addresses.len() && tokio::time::Instant::now() >= stagger_at {
            let address = addresses[next];
            next += 1;
            attempts.spawn(async move { TcpStream::connect(address).await });
            stagger_at = tokio::time::Instant::now() + TARGET_CONNECT_STAGGER;
            continue;
        }
        tokio::select! {
            biased;
            joined = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Some(Ok(Ok(socket))) => return Ok(socket),
                    Some(Ok(Err(error))) => {
                        last_error = Some(anyhow::Error::new(error).context("target connect failed"));
                    }
                    Some(Err(error)) => {
                        last_error = Some(anyhow::anyhow!("target connect task failed: {error}"));
                    }
                    None => {}
                }
                if attempts.is_empty() {
                    if next >= addresses.len() {
                        return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("target connect failed")));
                    }
                    // Nothing pending: try the next address immediately.
                    stagger_at = tokio::time::Instant::now();
                }
            }
            _ = tokio::time::sleep_until(stagger_at), if next < addresses.len() => {
                let address = addresses[next];
                next += 1;
                attempts.spawn(async move { TcpStream::connect(address).await });
                stagger_at = tokio::time::Instant::now() + TARGET_CONNECT_STAGGER;
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(last_error
                    .map(|error| error.context("target connect timed out"))
                    .unwrap_or_else(|| anyhow::anyhow!("target connect timeout")));
            }
        }
    }
}

fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn host_port(target: &str) -> Result<(&str, u16)> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .context("invalid bracketed target address")?;
        host.parse::<std::net::Ipv6Addr>()
            .context("invalid IPv6 target")?;
        (host, port)
    } else {
        let (host, port) = target
            .rsplit_once(':')
            .context("target must include host and port")?;
        ensure!(!host.contains(':'), "IPv6 target must be bracketed");
        (host, port)
    };
    ensure!(
        !host.is_empty() && !host.chars().any(char::is_whitespace),
        "invalid target host"
    );
    ensure!(
        !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid target port"
    );
    Ok((host, port.parse().context("invalid target port")?))
}

#[cfg(test)]
async fn validate_target(cfg: &ServerConfig, target: &str) -> Result<Vec<SocketAddr>> {
    TargetPolicy::from(cfg).validate_target(target).await
}

impl TargetPolicy {
    /// Preserve the permissive behavior of the standalone UDP server helpers.
    pub fn allow_private() -> Self {
        Self {
            allow_private_targets: true,
            ..Self::default()
        }
    }

    /// Resolve once and return only addresses permitted by the target ACL.
    pub async fn validate_target(&self, target: &str) -> Result<Vec<SocketAddr>> {
        ensure!(
            target.len() <= 1024 && !target.contains(['\0', '\n', '\r']),
            "invalid target address"
        );
        let (host, port) = host_port(target)?;
        ensure!(port != 0, "target port must be nonzero");
        ensure!(
            !self.blocked_ports.contains(&port),
            "target port {port} is blocked"
        );
        let addresses = timeout(Duration::from_secs(10), transport::resolve_all(target))
            .await
            .context("target DNS lookup timeout")??;
        let allowed = self.filter_targets(host, port, addresses);
        ensure!(
            !allowed.is_empty(),
            "target is blocked by server ACL (no allowed addresses)"
        );
        Ok(allowed)
    }

    fn filter_targets(&self, host: &str, port: u16, addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
        addresses
            .into_iter()
            .filter(|address| {
                self.allow_private_targets
                    || !disallowed_ip(address.ip())
                    || self
                        .allowed_targets
                        .iter()
                        .any(|rule| target_matches(rule, host, port, address.ip()))
            })
            .collect()
    }
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn target_matches(rule: &str, host: &str, port: u16, ip: IpAddr) -> bool {
    if rule.contains('/') {
        return in_cidr(ip, rule)
            || mapped_ipv4(ip).is_some_and(|ip| in_cidr(IpAddr::V4(ip), rule));
    }
    if same_host(rule, host) {
        return true;
    }
    if let Ok(allowed) = rule.parse::<IpAddr>() {
        return allowed == ip || mapped_ipv4(ip).is_some_and(|ip| allowed == IpAddr::V4(ip));
    }
    if let Ok((allowed_host, allowed_port)) = host_port(rule) {
        return allowed_port == port
            && (same_host(allowed_host, host)
                || allowed_host
                    .parse::<IpAddr>()
                    .is_ok_and(|allowed| allowed == ip));
    }
    false
}

fn mapped_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(_) => None,
        IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    }
}

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<IpAddr>(), prefix.parse::<u32>()) else {
        return false;
    };
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            u32::from(ip) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            u128::from(ip) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

fn disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return disallowed_ip(IpAddr::V4(ip));
            }
            let segments = ip.segments();
            // IPv4-compatible ::/96 and the well-known NAT64 prefix embed an
            // IPv4 destination. Apply the IPv4 policy before allowing it.
            if segments[..6].iter().all(|segment| *segment == 0)
                || (segments[0] == 0x0064
                    && segments[1] == 0xff9b
                    && segments[2..6].iter().all(|segment| *segment == 0))
            {
                return disallowed_ip(IpAddr::V4(Ipv4Addr::from(
                    (u32::from(segments[6]) << 16) | u32::from(segments[7]),
                )));
            }
            // 6to4 embeds IPv4 in bits 16..48; Teredo embeds its complemented
            // client IPv4 in the low 32 bits. Both must obey the IPv4 ACL.
            if segments[0] == 0x2002 {
                return disallowed_ip(IpAddr::V4(Ipv4Addr::from(
                    (u32::from(segments[1]) << 16) | u32::from(segments[2]),
                )));
            }
            if segments[0] == 0x2001 && segments[1] == 0 {
                let embedded = (u32::from(segments[6]) << 16) | u32::from(segments[7]);
                return disallowed_ip(IpAddr::V4(Ipv4Addr::from(!embedded)));
            }
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || segments[0] & 0xfe00 == 0xfc00
                || segments[0] & 0xffc0 == 0xfe80
                || segments[0] & 0xffc0 == 0xfec0
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Ack;

    fn config() -> ServerConfig {
        toml::from_str(
            r#"
            listen_tcp = "127.0.0.1:0"
            listen_quic = "127.0.0.1:0"
            token = "server-secret"
            cert_file = "server.crt"
            key_file = "server.key"
        "#,
        )
        .unwrap()
    }

    fn state(cfg: ServerConfig) -> Arc<State> {
        State::new(cfg)
    }

    fn sign_hello(token: &str, mut hello: Hello) -> Hello {
        hello.auth_tag = wire::compute_hello_auth(token, &hello);
        hello
    }

    fn hello() -> Hello {
        sign_hello(
            "server-secret",
            Hello {
                version: wire::VERSION,
                timestamp: unix_timestamp_secs(),
                nonce: rand::random(),
                auth_tag: [0; 32],
                session: [1; 16],
                path_id: 1,
                mode: Mode::Tcp,
                resume_key: [2; 32],
                create: true,
                target: Some("127.0.0.1:80".into()),
                received: Ack::default(),
                activate: true,
                initial_data: Vec::new(),
                padding: Vec::new(),
            },
        )
    }

    fn sign_mux(token: &str, mut mux_open: MuxOpen) -> MuxOpen {
        mux_open.auth_tag = wire::compute_mux_auth(token, &mux_open);
        mux_open
    }

    #[tokio::test]
    async fn rejects_private_local_reserved_documentation_and_mapped_targets() {
        let cfg = config();
        for target in [
            "127.0.0.1:80",
            "127.255.255.255:80",
            "10.0.0.1:80",
            "172.16.0.1:80",
            "172.31.255.255:80",
            "192.168.1.1:80",
            "169.254.169.254:80",
            "100.64.0.1:80",
            "100.127.255.255:80",
            "0.0.0.0:80",
            "0.1.2.3:80",
            "192.0.0.1:80",
            "192.0.2.1:80",
            "198.18.0.1:80",
            "198.19.255.255:80",
            "198.51.100.1:80",
            "203.0.113.1:80",
            "224.0.0.1:80",
            "239.255.255.255:80",
            "240.0.0.1:80",
            "255.255.255.255:80",
            "[::]:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:10.0.0.1]:80",
            "[::ffff:192.0.2.1]:80",
            "[fe80::1]:80",
            "[febf::1]:80",
            "[fc00::1]:80",
            "[fdff::1]:80",
            "[ff02::1]:80",
            "[2001:db8::1]:80",
        ] {
            let error = validate_target(&cfg, target).await.unwrap_err();
            assert!(
                error.to_string().contains("blocked by server ACL"),
                "{target}: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn permits_public_ipv4_ipv6_and_public_mapped_addresses() {
        for target in [
            "8.8.8.8:443",
            "1.1.1.1:80",
            "[2606:4700:4700::1111]:443",
            "[::ffff:8.8.8.8]:80",
        ] {
            assert_eq!(
                validate_target(&config(), target).await.unwrap(),
                vec![target.parse::<SocketAddr>().unwrap()]
            );
        }
    }

    #[tokio::test]
    async fn validates_syntax_length_and_ports_before_dns() {
        for target in [
            "",
            "missing-port",
            ":80",
            "localhost:0",
            "8.8.8.8:65536",
            "localhost:-1",
            "localhost:+80",
            "localhost:",
            "localhost:abc",
            "localhost:80\n",
            "localhost:80\r",
            "local\0host:80",
            "[::1]",
            "::1:80",
            "[invalid]:80",
            "local host:80",
        ] {
            assert!(
                validate_target(&config(), target).await.is_err(),
                "accepted {target:?}"
            );
        }
        let target = format!("{}:80", "x".repeat(1022));
        assert_eq!(
            validate_target(&config(), &target)
                .await
                .unwrap_err()
                .to_string(),
            "invalid target address"
        );
    }

    #[tokio::test]
    async fn blocked_ports_take_precedence_over_every_override() {
        let mut cfg = config();
        cfg.blocked_ports = vec![80, 443];
        cfg.allowed_targets = vec!["localhost".into(), "0.0.0.0/0".into(), "::/0".into()];
        for allow_private in [false, true] {
            cfg.allow_private_targets = allow_private;
            for target in ["127.0.0.1:80", "8.8.8.8:443", "[::1]:80", "localhost:80"] {
                assert!(validate_target(&cfg, target)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("is blocked"));
            }
            assert!(validate_target(&cfg, "8.8.8.8:0").await.is_err());
        }
    }

    #[tokio::test]
    async fn exact_ip_host_port_hostname_and_cidr_rules_override_private_acl() {
        for (rule, target) in [
            ("127.0.0.1", "127.0.0.1:80"),
            ("127.0.0.1:80", "127.0.0.1:80"),
            ("::1", "[::1]:80"),
            ("[::1]:80", "[::1]:80"),
            ("127.0.0.0/8", "127.0.0.1:80"),
            ("10.0.0.0/8", "10.255.0.1:80"),
            ("fc00::/7", "[fd00::1]:80"),
            ("::1/128", "[::1]:80"),
            ("127.0.0.0/8", "[::ffff:127.0.0.1]:80"),
            ("127.0.0.1", "[::ffff:127.0.0.1]:80"),
            ("LOCALHOST", "localhost:80"),
            ("localhost:80", "localhost:80"),
        ] {
            let mut cfg = config();
            cfg.allowed_targets = vec![rule.into()];
            assert!(!validate_target(&cfg, target)
                .await
                .unwrap_or_else(|error| panic!("{rule} -> {target}: {error:#}"))
                .is_empty());
        }
    }

    #[tokio::test]
    async fn allow_rules_do_not_match_other_ports_hosts_or_outside_cidrs() {
        for (rule, target) in [
            ("127.0.0.1:81", "127.0.0.1:80"),
            ("127.0.0.2", "127.0.0.1:80"),
            ("127.0.0.0/24", "127.0.1.1:80"),
            ("10.0.0.0/8", "11.0.0.1:80"),
            ("fc00::/8", "[fd00::1]:80"),
            ("::2/128", "[::1]:80"),
            ("127.0.0.1/33", "127.0.0.1:80"),
            ("::1/129", "[::1]:80"),
            ("localhost:81", "localhost:80"),
            ("local", "localhost:80"),
        ] {
            let mut cfg = config();
            cfg.allowed_targets = vec![rule.into()];
            // 11.0.0.1 is public, so exercise that CIDR boundary against the matcher directly.
            if target == "11.0.0.1:80" {
                assert!(!target_matches(
                    rule,
                    "11.0.0.1",
                    80,
                    "11.0.0.1".parse().unwrap()
                ));
            } else {
                assert!(
                    validate_target(&cfg, target).await.is_err(),
                    "{rule} permitted {target}"
                );
            }
        }
    }

    #[tokio::test]
    async fn allow_private_targets_permits_private_addresses_but_never_blocked_ports() {
        let mut cfg = config();
        cfg.allow_private_targets = true;
        for target in [
            "127.0.0.1:80",
            "10.0.0.1:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[fc00::1]:80",
        ] {
            assert!(validate_target(&cfg, target).await.is_ok(), "{target}");
        }
        cfg.blocked_ports = vec![80];
        assert!(validate_target(&cfg, "127.0.0.1:80").await.is_err());
    }

    #[test]
    fn filters_mixed_dns_answers_and_applies_ip_rules_per_address() {
        let mut cfg = config();
        let addresses: Vec<SocketAddr> = ["127.0.0.1:80", "10.0.0.1:80", "8.8.8.8:80", "[::1]:80"]
            .into_iter()
            .map(|address| address.parse().unwrap())
            .collect();
        assert_eq!(
            TargetPolicy::from(&cfg).filter_targets("example.test", 80, addresses.clone()),
            vec![addresses[2]]
        );
        cfg.allowed_targets = vec!["127.0.0.1".into()];
        assert_eq!(
            TargetPolicy::from(&cfg).filter_targets("example.test", 80, addresses.clone()),
            vec![addresses[0], addresses[2]]
        );
        cfg.allowed_targets = vec!["example.test:80".into()];
        assert_eq!(
            TargetPolicy::from(&cfg).filter_targets("example.test", 80, addresses.clone()),
            addresses
        );
        assert!(in_cidr("127.0.0.1".parse().unwrap(), "0.0.0.0/0"));
        assert!(in_cidr("::1".parse().unwrap(), "::/0"));
        assert!(!in_cidr("::1".parse().unwrap(), "127.0.0.0/8"));
        assert!(!in_cidr("127.0.0.1".parse().unwrap(), "invalid/8"));
    }

    async fn insert_session(
        state: &State,
        id: [u8; 16],
    ) -> (Arc<Session>, tokio::io::DuplexStream) {
        let (local, remote) = tokio::io::duplex(1024);
        let session = Arc::new(Session {
            resume_key: [2; 32],
            peer: Peer::start_with_config(local, core_config(&state.cfg, WireVersion::V3)),
            permit: Mutex::new(Some(state.permits.clone().acquire_owned().await.unwrap())),
        });
        state.sessions.lock().unwrap().insert(id, session.clone());
        (session, remote)
    }

    #[tokio::test]
    async fn sweep_reclaims_finished_cancelled_and_idle_sessions_with_configured_timeout() {
        let mut cfg = config();
        cfg.max_sessions = 4;
        cfg.session_idle_secs = 1;
        let state = state(cfg);
        let (finished, _remote1) = insert_session(&state, [1; 16]).await;
        let (cancelled, _remote2) = insert_session(&state, [2; 16]).await;
        let (idle, _remote3) = insert_session(&state, [3; 16]).await;
        let (active, _remote4) = insert_session(&state, [4; 16]).await;
        finished.peer.send.lock().await.ack.fin = true;
        finished.peer.recv.lock().await.delivered.fin = true;
        cancelled.peer.cancel.cancel();
        *idle.peer.last_seen.lock().await = Instant::now() - Duration::from_secs(2);
        active.peer.carrier_count.store(1, Ordering::Release);
        *active.peer.last_seen.lock().await = Instant::now() - Duration::from_secs(2);
        state.cleanup().await;
        assert_eq!(state.sessions.lock().unwrap().len(), 1);
        assert_eq!(state.permits.available_permits(), 3);
        assert!(finished.peer.cancel.is_cancelled());
        assert!(idle.peer.cancel.is_cancelled());
        assert!(!active.peer.cancel.is_cancelled());
        state.remove_session(&[4; 16], &active);
    }

    #[tokio::test]
    async fn local_failure_without_carrier_reclaims_session_without_idle_sweep() {
        let mut cfg = config();
        cfg.session_idle_secs = 300;
        cfg.heartbeat_secs = 1;
        cfg.path_timeout_secs = 2;
        let state = state(cfg);
        let budget = crate::resources::MemoryBudget::new(10);
        let (local, remote) = tokio::io::duplex(16);
        let session = Arc::new(Session {
            resume_key: [2; 32],
            peer: Peer::start_with_config_and_reservation(
                local,
                core_config(&state.cfg, WireVersion::V3),
                Arc::new(budget.acquire(10).unwrap()),
            ),
            permit: Mutex::new(Some(state.permits.clone().acquire_owned().await.unwrap())),
        });
        let id = [9; 16];
        state.sessions.lock().unwrap().insert(id, session.clone());
        state.watch_session(id, &session);
        drop(remote);
        session.peer.deliver(0, vec![1], false).await.unwrap();
        drop(session);
        timeout(Duration::from_secs(3), async {
            while !state.sessions.lock().unwrap().is_empty()
                || budget.snapshot().reserved_bytes != 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("local failure waited for the idle sweep");
        assert_eq!(state.permits.available_permits(), state.cfg.max_sessions);
    }

    #[tokio::test]
    async fn reclaim_uses_arc_identity_and_releases_permit_with_other_holders() {
        let mut cfg = config();
        cfg.max_sessions = 2;
        let state = state(cfg);
        let (old, _remote1) = insert_session(&state, [1; 16]).await;
        let (replacement, _remote2) = insert_session(&state, [1; 16]).await;
        state.remove_session(&[1; 16], &old);
        assert!(Arc::ptr_eq(
            &state.sessions.lock().unwrap()[&[1; 16]],
            &replacement
        ));
        assert!(!replacement.peer.cancel.is_cancelled());
        old.cancel();
        let extra_holder = replacement.clone();
        state.remove_session(&[1; 16], &replacement);
        assert_eq!(state.permits.available_permits(), 2);
        assert!(extra_holder.peer.cancel.is_cancelled());
    }

    async fn assert_silent_close(state: Arc<State>, frame: Frame, alpn_ok: bool, expect_err: bool) {
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle_with_alpn(
            state,
            Box::new(server),
            Kind::Tcp,
            None,
            alpn_ok,
            None,
            None,
        ));
        wire::write(&mut client, &frame).await.unwrap();
        let response = timeout(Duration::from_secs(2), wire::read(&mut client))
            .await
            .unwrap();
        assert!(
            matches!(response, Ok(None) | Err(_)),
            "expected zero-oracle close without Frame::Error"
        );
        let res = task.await.unwrap();
        assert_eq!(res.is_err(), expect_err, "unexpected task result: {res:?}");
    }

    async fn assert_rejection(state: Arc<State>, frame: Frame) {
        let server_secret = state.cfg.token.clone();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle(state, Box::new(server), Kind::Tcp, None));
        wire::write(&mut client, &frame).await.unwrap();
        // A rejected target connect (e.g. a closed loopback port) reports its
        // error only after the OS gives up on the connection. Linux returns
        // RST immediately, while Windows retries SYNs for about two seconds
        // before failing, so keep this budget above that.
        let response = timeout(Duration::from_secs(10), wire::expect(&mut client))
            .await
            .unwrap()
            .unwrap();
        match response {
            Frame::Error(message) => {
                assert_eq!(message, "request rejected");
                assert!(!message.contains(&server_secret));
            }
            _ => panic!("server did not send an error frame"),
        }
        assert!(task.await.unwrap().is_err());
        assert!(wire::read(&mut client).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn zero_oracle_closes_unauthenticated_invalid_and_replayed_prefaces_without_error_frame()
    {
        assert_silent_close(state(config()), Frame::Ping(1), true, false).await;

        let mut bad_ver = hello();
        bad_ver.version += 1;
        bad_ver = sign_hello("server-secret", bad_ver);
        assert_silent_close(state(config()), Frame::Hello(bad_ver), true, true).await;

        let bad_hmac = sign_hello("wrong-secret", hello());
        assert_silent_close(state(config()), Frame::Hello(bad_hmac), true, true).await;

        let bad_alpn = hello();
        assert_silent_close(state(config()), Frame::Hello(bad_alpn), false, true).await;

        let mut stale = hello();
        stale.timestamp = stale.timestamp.saturating_sub(1000);
        stale = sign_hello("server-secret", stale);
        assert_silent_close(state(config()), Frame::Hello(stale), true, true).await;

        let replay_state = state(config());
        let valid = hello();
        assert!(replay_state.verify_and_record_hello(&valid, None));
        assert_silent_close(replay_state, Frame::Hello(valid), true, true).await;
    }

    #[tokio::test]
    async fn authenticated_acl_and_session_limit_errors_send_error_frames() {
        let mut invalid = hello();
        invalid.path_id = 0;
        invalid = sign_hello("server-secret", invalid);
        assert_rejection(state(config()), Frame::Hello(invalid)).await;

        assert_rejection(state(config()), Frame::Hello(hello())).await;

        let mut cfg = config();
        cfg.max_sessions = 1;
        let limited = state(cfg);
        let _permit = limited.permits.clone().acquire_owned().await.unwrap();
        assert_rejection(limited, Frame::Hello(hello())).await;

        let mut invalid = hello();
        invalid.create = false;
        invalid.target = None;
        invalid = sign_hello("server-secret", invalid);
        assert_rejection(state(config()), Frame::Hello(invalid)).await;
    }

    #[tokio::test]
    async fn udp_tcp_fallback_requires_permission_and_a_fresh_association() {
        let mut udp = hello();
        udp.mode = Mode::Udp;
        udp.target = None;
        udp = sign_hello("server-secret", udp);
        let mut cfg = config();
        cfg.allow_udp_tcp_fallback = false;
        assert_rejection(state(cfg), Frame::Hello(udp.clone())).await;
        udp.create = false;
        udp = sign_hello("server-secret", udp);
        assert_rejection(state(config()), Frame::Hello(udp)).await;
    }

    #[tokio::test]
    async fn connect_tries_allowed_addresses_in_order_and_reports_failures() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused = closed.local_addr().unwrap();
        drop(closed);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = connect_target(&[refused, listener.local_addr().unwrap()])
            .await
            .unwrap();
        assert_eq!(socket.peer_addr().unwrap(), listener.local_addr().unwrap());
        let mut cfg = config();
        cfg.allow_private_targets = true;
        let mut request = hello();
        request.target = Some(refused.to_string());
        request = sign_hello("server-secret", request);
        assert_rejection(state(cfg), Frame::Hello(request)).await;
    }

    #[tokio::test]
    async fn carrier_exit_reclaims_finished_session_and_releases_permit_immediately() {
        let mut cfg = config();
        cfg.max_sessions = 1;
        let state = state(cfg);
        let (session, _remote) = insert_session(&state, [1; 16]).await;
        let (mut client, server) = tokio::io::duplex(4096);
        let mut request = hello();
        request.create = false;
        request.target = None;
        request = sign_hello("server-secret", request);
        let task = tokio::spawn(handle(state.clone(), Box::new(server), Kind::Tcp, None));
        wire::write(&mut client, &Frame::Hello(request))
            .await
            .unwrap();
        assert!(matches!(
            wire::expect(&mut client).await.unwrap(),
            Frame::Ready(_)
        ));
        session.peer.send.lock().await.ack.fin = true;
        session.peer.recv.lock().await.delivered.fin = true;
        wire::write(&mut client, &Frame::Close).await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(state.sessions.lock().unwrap().is_empty());
        assert_eq!(state.permits.available_permits(), 1);
        assert!(session.peer.cancel.is_cancelled());
    }

    #[test]
    fn replay_cache_checks_both_time_boundaries_and_duplicates() {
        let mut cache = ReplayCache::new(60);
        let now = 1_000;
        for (timestamp, nonce) in [(940, [1; 16]), (1_000, [2; 16]), (1_030, [3; 16])] {
            assert!(cache.check_and_insert(timestamp, nonce, (0, None), now));
            assert!(!cache.check_and_insert(timestamp, nonce, (0, None), now));
        }
        assert!(!cache.check_and_insert(939, [4; 16], (0, None), now));
        assert!(!cache.check_and_insert(1_031, [5; 16], (0, None), now));
        assert_eq!(cache.entries.len(), 3);
    }

    #[test]
    fn disallowed_ip_covers_embedded_ipv4_and_special_ipv6_prefixes() {
        for address in [
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "2001:0:0:0:0:0:80ff:fffe",
            "fec0::1",
            "192.88.99.1",
        ] {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(disallowed_ip(ip), "{address} must be rejected");
        }
        for address in [
            "64:ff9b::808:808",
            "2002:0808:0808::1",
            "2001:0:0:0:0:0:77f8:f7f7",
            "2001:4860:4860::8888",
        ] {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(!disallowed_ip(ip), "{address} must remain allowed");
        }
    }

    #[test]
    fn replay_cache_rejects_far_future_timestamp_even_inside_large_window() {
        let mut cache = ReplayCache::new(600);
        assert!(cache.check_and_insert(1_030, [1; 16], (0, None), 1_000));
        assert!(!cache.check_and_insert(1_031, [2; 16], (0, None), 1_000));
        assert_eq!(cache.entries.len(), 1);
    }

    #[test]
    fn poisoned_replay_cache_lock_recovers_and_still_rejects_replays() {
        // A task panicking while holding the replay-cache lock must not
        // cascade: later handshakes recover the guard, entries recorded
        // before the panic still reject replays, and new ones still insert.
        let cache = Arc::new(Mutex::new(ReplayCache::new(60)));
        assert!(cache
            .lock_unpoisoned()
            .check_and_insert(1_000, [7; 16], (0, None), 1_000));
        let holder = Arc::clone(&cache);
        let panicked = std::thread::spawn(move || {
            let _guard = holder.lock().unwrap();
            panic!("simulated failure while holding the replay lock");
        })
        .join();
        assert!(panicked.is_err());
        assert!(cache.lock().is_err(), "mutex must actually be poisoned");
        assert!(!cache
            .lock_unpoisoned()
            .check_and_insert(1_000, [7; 16], (0, None), 1_000));
        assert!(cache
            .lock_unpoisoned()
            .check_and_insert(1_000, [8; 16], (0, None), 1_000));
    }

    #[test]
    fn replay_cache_preserves_live_entries_at_capacity_and_recovers_after_expiry() {
        let mut cache = ReplayCache::new(60);
        let now = 1_000;
        // Spread entries across buckets: this test exercises the global
        // cap, not the per-bucket sub-cap.
        for i in 0..MAX_REPLAY_ENTRIES {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let bucket = (0, Some(IpAddr::V4(Ipv4Addr::from(i as u32))));
            assert!(cache.check_and_insert(now, nonce, bucket, now));
        }
        assert_eq!(cache.entries.len(), MAX_REPLAY_ENTRIES);
        assert!(!cache.check_and_insert(now, [0xff; 16], (0, None), now));
        assert!(cache.entries.contains_key(&(now, [0; 16])));
        assert!(!cache.check_and_insert(now, [0; 16], (0, None), now));

        // The original timestamp remains valid at the inclusive boundary.
        assert!(!cache.check_and_insert(now + 30, [0xff; 16], (0, None), now));
        assert!(!cache.check_and_insert(now, [0; 16], (0, None), now + 60));
        assert_eq!(cache.entries.len(), MAX_REPLAY_ENTRIES);

        // A fresh handshake can enter only once the protected entries expire.
        assert!(cache.check_and_insert(now + 61, [0xff; 16], (0, None), now + 61));
        assert_eq!(cache.entries.len(), 1);
        assert!(!cache.check_and_insert(now, [0; 16], (0, None), now + 61));
    }

    #[test]
    fn replay_cache_expires_out_of_order_timestamps_without_forgetting_future_entries() {
        let mut cache = ReplayCache::new(60);
        assert!(cache.check_and_insert(1_030, [1; 16], (0, None), 1_000));
        assert!(cache.check_and_insert(940, [2; 16], (0, None), 1_000));
        assert!(cache.check_and_insert(1_001, [3; 16], (0, None), 1_001));
        assert!(!cache.entries.contains_key(&(940, [2; 16])));
        assert!(cache.entries.contains_key(&(1_030, [1; 16])));
        assert_eq!(cache.entries.len(), 2);
        assert!(!cache.check_and_insert(1_030, [1; 16], (0, None), 1_090));
        assert!(cache.check_and_insert(1_121, [4; 16], (0, None), 1_121));
        assert_eq!(cache.entries.len(), 1);
    }

    #[test]
    fn replay_cache_handles_zero_window_and_timestamp_overflow_boundaries() {
        let mut zero = ReplayCache::new(0);
        assert!(zero.check_and_insert(0, [1; 16], (0, None), 0));
        assert!(!zero.check_and_insert(0, [1; 16], (0, None), 0));
        assert!(!zero.check_and_insert(1, [2; 16], (0, None), 0));
        assert!(zero.check_and_insert(1, [2; 16], (0, None), 1));
        assert_eq!(zero.entries.len(), 1);

        let mut cache = ReplayCache::new(60);
        assert!(cache.check_and_insert(u64::MAX, [1; 16], (0, None), u64::MAX - 30));
        assert!(!cache.check_and_insert(u64::MAX, [1; 16], (0, None), u64::MAX));
        assert!(cache.check_and_insert(u64::MAX - 60, [2; 16], (0, None), u64::MAX));
        assert!(!cache.check_and_insert(u64::MAX - 61, [3; 16], (0, None), u64::MAX));
        assert!(!cache.check_and_insert(0, [4; 16], (0, None), u64::MAX));
    }

    #[tokio::test]
    async fn mux_reaps_short_streams_while_carrier_is_live() {
        timeout(Duration::from_secs(5), async {
            let (local, remote) = tokio::io::duplex(64 * 1024);
            let cfg = MuxConfig::default();
            let client = mux::MuxClient::start(Box::new(local), cfg);
            let mut streams = JoinSet::new();
            tokio::select! {
                result = dispatch_mux_streams(
                    state(config()), Box::new(remote), None, cfg.wire_version, &mut streams,
                ) => panic!("carrier exited early: {result:?}"),
                () = async {
                    // End each stream before HELLO. Waiting for the peer FIN
                    // ensures its handler ran without needing a target socket.
                    for _ in 0..2 * cfg.max_streams {
                        let mut stream = client.open_stream().await.unwrap();
                        stream.shutdown().await.unwrap();
                        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                        assert!(!client.is_closed());
                    }
                } => {}
            }
            // The final handler may have sent FIN just before its next join.
            assert!(streams.len() <= 1, "{} retained handlers", streams.len());
        })
        .await
        .expect("short mux streams stopped making progress");
    }

    #[tokio::test]
    async fn cancelling_mux_connection_closes_the_idle_carrier() {
        timeout(Duration::from_secs(3), async {
            let (mut local, remote) = tokio::io::duplex(4096);
            let version = WireVersion::V4;
            let mut cfg = config();
            // The next read after Pong should see EOF, not optional padding.
            cfg.padding_max_bytes = 0;
            let task = tokio::spawn(serve_mux_connection(
                state(cfg),
                Box::new(remote),
                None,
                version,
            ));
            // Wait for a full ping round trip before cancelling the owner.
            let mut ping = Vec::new();
            wire::append_mux_record(&mut ping, version, &wire::MuxFrame::Ping(1)).unwrap();
            local.write_all(&ping).await.unwrap();
            let mut pong = Vec::new();
            wire::append_mux_record(&mut pong, version, &wire::MuxFrame::Pong(1)).unwrap();
            let mut reply = vec![0; pong.len()];
            local.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, pong);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("cancelled mux owner left its carrier running");
    }

    #[tokio::test]
    async fn multi_token_zero_rtt_initial_data_and_mux_dispatch_work() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 11];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"GET / HTTP/");
            sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });

        let mut cfg = config();
        cfg.allow_private_targets = true;
        cfg.tokens = vec!["secondary-token".into()];
        let state = state(cfg);

        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(handle(state.clone(), Box::new(server_io), Kind::Tcp, None));

        let mux_open = sign_mux(
            "secondary-token",
            MuxOpen {
                version: wire::VERSION,
                timestamp: unix_timestamp_secs(),
                nonce: rand::random(),
                auth_tag: [0; 32],
                padding: Vec::new(),
            },
        );
        wire::write(&mut client_io, &Frame::MuxOpen(mux_open))
            .await
            .unwrap();
        let mux = mux::MuxClient::start(Box::new(client_io), MuxConfig::default());
        let mut stream = mux.open_stream().await.unwrap();

        let mut req = hello();
        req.target = Some(target_addr.to_string());
        req.initial_data = b"GET / HTTP/".to_vec();
        req = sign_hello("secondary-token", req);
        wire::write(&mut stream, &Frame::Hello(req)).await.unwrap();
        let Frame::Ready(ack) = wire::expect(&mut stream).await.unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(ack.next, 11);

        let next_frame = loop {
            match wire::expect(&mut stream).await.unwrap() {
                Frame::Padding(_) | Frame::Ack(_) => continue,
                other => break other,
            }
        };
        let Frame::Data { payload, .. } = next_frame else {
            panic!("expected target response Data");
        };
        assert_eq!(&payload[..], b"HTTP/1.1 200 OK\r\n\r\n");
        wire::write(&mut stream, &Frame::Close).await.unwrap();
        drop(stream);
        drop(mux);
        let _ = timeout(Duration::from_secs(2), server_task).await;
        timeout(Duration::from_secs(2), echo_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn non_otter_preface_splices_to_fallback_or_returns_http_404() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut req = [0u8; 18];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET / HTTP/1.1\r\n\r\n");
            sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });

        let mut cfg = config();
        cfg.fallback_addr = Some(backend_addr.to_string());
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle(state(cfg), Box::new(server), Kind::Tcp, None));
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n");
        task.await.unwrap().unwrap();
        backend_task.await.unwrap();

        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle(state(config()), Box::new(server), Kind::Tcp, None));
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
        task.await.unwrap().unwrap();
    }

    #[test]
    fn replay_cache_bucket_cap_isolates_one_source_from_others() {
        let mut cache = ReplayCache::new(60);
        let now = 1_000;
        let attacker = replay_bucket(0, Some("203.0.113.7".parse().unwrap()));
        for i in 0..MAX_REPLAY_ENTRIES_PER_BUCKET {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(cache.check_and_insert(now, nonce, attacker, now));
        }
        // The attacker's bucket is full even though the global cache is not.
        assert!(cache.entries.len() < MAX_REPLAY_ENTRIES);
        assert!(!cache.check_and_insert(now, [0xff; 16], attacker, now));
        // Other sources, and other tokens from the same source, still enter.
        let other_source = replay_bucket(0, Some("198.51.100.9".parse().unwrap()));
        assert!(cache.check_and_insert(now, [0xff; 16], other_source, now));
        let other_token = replay_bucket(1, Some("203.0.113.7".parse().unwrap()));
        assert!(cache.check_and_insert(now, [0xfe; 16], other_token, now));
        // But a replayed (timestamp, nonce) is rejected from any bucket.
        assert!(!cache.check_and_insert(now, [0; 16], other_source, now));
        // After the window passes, expiry refunds the bucket.
        assert!(cache.check_and_insert(now + 61, [0xfd; 16], attacker, now + 61));
        assert_eq!(cache.bucket_counts.get(&attacker), Some(&1));
    }

    #[test]
    fn replay_bucket_masks_ipv6_to_slash64() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::99".parse().unwrap();
        let other_net: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(replay_bucket(0, Some(a)), replay_bucket(0, Some(b)));
        assert_ne!(replay_bucket(0, Some(a)), replay_bucket(0, Some(other_net)));
        assert_ne!(replay_bucket(0, Some(a)), replay_bucket(1, Some(a)));
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(replay_bucket(0, Some(v4)), (0, Some(v4)));
    }

    #[test]
    fn accept_error_backoff_retries_aborted_immediately_and_caps_growth() {
        use std::io::ErrorKind;
        // ECONNABORTED: no delay, backoff unchanged.
        assert_eq!(
            accept_error_backoff(Duration::from_millis(40), ErrorKind::ConnectionAborted),
            (Duration::ZERO, Duration::from_millis(40))
        );
        // Resource errors double from the initial delay up to the cap.
        let mut current = ACCEPT_BACKOFF_INITIAL;
        let mut delays = Vec::new();
        for _ in 0..10 {
            let (delay, next) = accept_error_backoff(current, ErrorKind::Other);
            delays.push(delay);
            current = next;
        }
        assert_eq!(delays[0], ACCEPT_BACKOFF_INITIAL);
        assert!(delays.windows(2).all(|pair| pair[1] >= pair[0]));
        assert_eq!(*delays.last().unwrap(), ACCEPT_BACKOFF_MAX);
        assert_eq!(current, ACCEPT_BACKOFF_MAX);
    }

    #[tokio::test]
    async fn relay_fallback_closes_on_idle_and_on_max_duration() {
        // Idle bound: silent splice is torn down.
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, _backend) = tokio::io::duplex(4096);
        let relay = tokio::spawn(relay_fallback(
            a,
            b,
            Duration::from_millis(50),
            Duration::from_secs(10),
            1024 * 1024,
        ));
        let total = timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(total, 0);
        let mut buf = [0u8; 1];
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);

        // Duration bound: even with a generous idle timeout.
        let (_client, a) = tokio::io::duplex(4096);
        let (b, _backend) = tokio::io::duplex(4096);
        let total = timeout(
            Duration::from_secs(2),
            relay_fallback(
                a,
                b,
                Duration::from_secs(10),
                Duration::from_millis(50),
                1024 * 1024,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(total, 0);
    }

    #[tokio::test]
    async fn relay_fallback_truncates_at_byte_cap_and_closes() {
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, mut backend) = tokio::io::duplex(4096);
        client.write_all(&[7u8; 100]).await.unwrap();
        let relay = tokio::spawn(relay_fallback(
            a,
            b,
            Duration::from_secs(10),
            Duration::from_secs(10),
            10,
        ));
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), backend.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, vec![7u8; 10]);
        let total = timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(total, 10);
    }

    #[tokio::test]
    async fn relay_fallback_delivers_early_reply_after_upstream_stops_reading() {
        // Relay's upstream side reads responses from `resp_rx` and writes
        // requests to `req_tx`. The backend keeps the opposite ends, so it
        // can stop reading requests while keeping the response path open.
        let (req_tx, req_rx) = tokio::io::duplex(4096);
        let (mut resp_tx, resp_rx) = tokio::io::duplex(4096);
        let upstream = tokio::io::join(resp_rx, req_tx);
        let (mut client, a) = tokio::io::duplex(4096);

        let relay = tokio::spawn(relay_fallback(
            a,
            upstream,
            Duration::from_secs(2),
            Duration::from_secs(10),
            1024 * 1024,
        ));

        // Upstream answers early and stops reading the request (for example
        // an HTTP reply followed by a close). The reply must still reach the
        // client instead of being dropped when the request write fails.
        drop(req_rx);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        // Let the relay observe the failed request write before the early
        // response is produced. The old implementation ended the splice here
        // and lost the response.
        tokio::time::sleep(Duration::from_millis(50)).await;
        resp_tx
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nearly")
            .await
            .unwrap();
        drop(resp_tx);

        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\n\r\nearly");
        let total = timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(total, response.len() as u64);
    }

    #[tokio::test]
    async fn fallback_permit_pool_bounds_concurrent_splices() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (established_tx, established_rx) = tokio::sync::oneshot::channel();
        let backend_task = tokio::spawn(async move {
            let (mut first, _) = backend.accept().await.unwrap();
            let mut req = [0u8; 18];
            first.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET / HTTP/1.1\r\n\r\n");
            let _ = established_tx.send(());
            // Hold the first splice open; a second splice must not arrive
            // while the single fallback permit is taken.
            assert!(
                timeout(Duration::from_millis(500), backend.accept())
                    .await
                    .is_err(),
                "second fallback splice reached the backend past the permit pool"
            );
            first.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });

        let mut cfg = config();
        cfg.fallback_addr = Some(backend_addr.to_string());
        // Fallback pool size derives from max_pending_handshakes (capped).
        cfg.max_pending_handshakes = 1;
        let state = state(cfg);
        assert_eq!(state.fallback_permits.available_permits(), 1);

        let (mut client1, server1) = tokio::io::duplex(4096);
        let task1 = tokio::spawn(handle(state.clone(), Box::new(server1), Kind::Tcp, None));
        client1.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        timeout(Duration::from_secs(2), established_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.fallback_permits.available_permits(), 0);

        // Second probe is closed cleanly without reaching the backend.
        let (mut client2, server2) = tokio::io::duplex(4096);
        let task2 = tokio::spawn(handle(state.clone(), Box::new(server2), Kind::Tcp, None));
        client2.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut resp2 = Vec::new();
        timeout(Duration::from_secs(2), client2.read_to_end(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert!(resp2.is_empty());
        task2.await.unwrap().unwrap();

        // First splice still completes normally and frees its permit.
        client1.shutdown().await.unwrap();
        let mut resp1 = Vec::new();
        timeout(Duration::from_secs(2), client1.read_to_end(&mut resp1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp1, b"HTTP/1.1 200 OK\r\n\r\n");
        task1.await.unwrap().unwrap();
        backend_task.await.unwrap();
        assert_eq!(state.fallback_permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn direct_mode_enforces_acl_silently_without_error_frame() {
        let mut req = hello();
        req.mode = Mode::Direct;
        req.target = Some("127.0.0.1:80".into());
        req = sign_hello("server-secret", req);
        // ACL rejection on Mode::Direct closes cleanly without sending Frame::Error.
        assert_silent_close(state(config()), Frame::Hello(req), true, true).await;
    }

    #[tokio::test]
    async fn target_resolution_is_cached_shared_and_negative_cached() {
        let mut cfg = config();
        cfg.allow_private_targets = true;
        let server = state(cfg);
        let target = "127.0.0.1:80";
        let first = server.resolve_target(target).await.unwrap();
        let second = server.resolve_target(target).await.unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "second call must hit the cache"
        );
        // Concurrent callers share one in-flight lookup and its Arc.
        let (a, b) = tokio::join!(
            server.resolve_target("localhost:80"),
            server.resolve_target("localhost:80")
        );
        assert!(Arc::ptr_eq(&a.unwrap(), &b.unwrap()));
        assert_eq!(server.targets.lock_unpoisoned().entries.len(), 2);

        let mut cfg = config();
        cfg.blocked_ports = vec![443];
        let server = state(cfg);
        let error = server.resolve_target("8.8.8.8:443").await.unwrap_err();
        assert!(error.to_string().contains("is blocked"));
        // The failure is cached (no second DNS lookup) and reported again.
        let error = server.resolve_target("8.8.8.8:443").await.unwrap_err();
        assert!(error.to_string().contains("is blocked"));
        assert_eq!(server.targets.lock_unpoisoned().entries.len(), 1);
    }

    #[test]
    fn target_resolver_expires_entries_and_evicts_the_oldest() {
        let start = Instant::now();
        let mut cache = TargetResolver::default();
        let resolved: SharedTargetResolution =
            Arc::new(Ok(Arc::from([SocketAddr::from(([127, 0, 0, 1], 80))])));
        cache.store("ok.example:80".into(), resolved.clone(), start);
        assert!(cache
            .lookup("ok.example:80", start + TARGET_RESOLUTION_TTL)
            .is_some());
        assert!(cache
            .lookup(
                "ok.example:80",
                start + TARGET_RESOLUTION_TTL + Duration::from_millis(1)
            )
            .is_none());
        assert!(cache.entries.is_empty());
        assert!(cache.expiry.is_empty());

        let failed: SharedTargetResolution = Arc::new(Err(Arc::from("blocked")));
        cache.store("fail.example:80".into(), failed.clone(), start);
        assert!(cache
            .lookup("fail.example:80", start + TARGET_RESOLUTION_NEGATIVE_TTL)
            .is_some());
        assert!(cache
            .lookup(
                "fail.example:80",
                start + TARGET_RESOLUTION_NEGATIVE_TTL + Duration::from_millis(1)
            )
            .is_none());

        for index in 0..MAX_TARGET_RESOLUTIONS {
            cache.store(
                format!("host-{index}.example:80").into(),
                resolved.clone(),
                start + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(cache.entries.len(), MAX_TARGET_RESOLUTIONS);
        cache.store(
            "fresh.example:80".into(),
            resolved,
            start + Duration::from_secs(2),
        );
        assert_eq!(cache.entries.len(), MAX_TARGET_RESOLUTIONS);
        assert!(!cache.entries.contains_key("host-0.example:80"));
        assert!(cache.entries.contains_key("fresh.example:80"));
        assert_eq!(cache.expiry.len(), MAX_TARGET_RESOLUTIONS);
    }

    #[tokio::test]
    async fn mux_drain_waits_for_quick_handlers_and_aborts_stuck_ones_after_grace() {
        let mut streams = JoinSet::new();
        let finished = Arc::new(AtomicBool::new(false));
        let flag = finished.clone();
        streams.spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            flag.store(true, Ordering::SeqCst);
        });
        drain_mux_streams(&mut streams, Duration::from_secs(5)).await;
        assert!(finished.load(Ordering::SeqCst));
        assert!(streams.is_empty());

        let mut streams = JoinSet::new();
        streams.spawn(std::future::pending::<()>());
        let began = Instant::now();
        drain_mux_streams(&mut streams, Duration::from_millis(50)).await;
        assert!(began.elapsed() < Duration::from_secs(2));
        assert!(streams.is_empty());
    }
}
