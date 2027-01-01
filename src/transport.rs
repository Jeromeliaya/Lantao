use crate::{
    config::{load_cert, ClientConfig, ServerConfig},
    core::{AsyncIo, BoxIo},
    mux::{MuxClient, MuxConfig},
    resources::MuxReceiveExhausted,
    wire::{self, Frame, Kind, MuxOpen},
    MutexExt as _,
};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    RootCertStore,
};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::task::AbortOnDropHandle;

mod addresses;
use addresses::AddressCache;

struct PooledMux {
    server: String,
    server_name: String,
    client: MuxClient,
    activity: Arc<PoolActivity>,
}

struct PooledQuic {
    server: String,
    server_name: String,
    conn: quinn::Connection,
    active_streams: Arc<AtomicUsize>,
    activity: Arc<PoolActivity>,
}

// Publish the last release and the zero count together. A pool lookup may
// lock the activity, but dropping a request never locks the containing pool.
#[derive(Debug)]
struct PoolActivity(Mutex<ActivityState>);

#[derive(Debug)]
struct ActivityState {
    active: usize,
    idle_since: Instant,
}

impl PoolActivity {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(ActivityState {
            active: 0,
            idle_since: Instant::now(),
        })))
    }

    fn active(&self) -> usize {
        self.0.lock_unpoisoned().active
    }

    fn remaining(&self, max_idle: Duration) -> Duration {
        let state = self.0.lock_unpoisoned();
        if state.active > 0 {
            max_idle
        } else {
            max_idle.saturating_sub(state.idle_since.elapsed())
        }
    }
}

// A carrier can send keepalives long after the last application request.
// Recheck under the same locks as a checkout, including on the timer path.
// Pool eviction only releases the pool's handle, so draining streams survive.
async fn reap_idle_pools(
    mux: Arc<Mutex<Vec<PooledMux>>>,
    quic: Arc<Mutex<Vec<PooledQuic>>>,
    max_idle: Duration,
    counters: Arc<TransportCounters>,
) {
    let mut next = max_idle;
    loop {
        tokio::time::sleep(next).await;
        next = max_idle;
        let mut keep = |activity: &PoolActivity| {
            let remaining = activity.remaining(max_idle);
            if remaining.is_zero() {
                return false;
            }
            next = next.min(remaining);
            true
        };
        {
            let mut pool = mux.lock_unpoisoned();
            let before = pool.len();
            pool.retain(|entry| !entry.client.is_closed() && keep(&entry.activity));
            counters
                .mux_pool_evicted
                .fetch_add((before - pool.len()) as u64, Ordering::Relaxed);
        }
        {
            let mut pool = quic.lock_unpoisoned();
            let before = pool.len();
            pool.retain(|entry| entry.conn.close_reason().is_none() && keep(&entry.activity));
            counters
                .quic_pool_evicted
                .fetch_add((before - pool.len()) as u64, Ordering::Relaxed);
        }
    }
}

// Soft pool load is distinct from physical streams/permits: a completed carrier
// may still own its transport during bounded terminal drain. This guard never
// releases physical capacity or treats a write-half shutdown as completion.
#[derive(Debug, Default)]
pub(crate) struct PoolLoadGuard {
    activity: Option<Arc<PoolActivity>>,
}

impl PoolLoadGuard {
    fn new(activity: Arc<PoolActivity>) -> Self {
        activity.0.lock_unpoisoned().active += 1;
        Self {
            activity: Some(activity),
        }
    }

    fn wrap(self, io: BoxIo) -> BoxIo {
        if self.activity.is_none() {
            io
        } else {
            Box::new(PoolLoadedIo { io, _load: self })
        }
    }
}

impl Drop for PoolLoadGuard {
    fn drop(&mut self) {
        if let Some(activity) = &self.activity {
            let mut state = activity.0.lock_unpoisoned();
            state.active -= 1;
            if state.active == 0 {
                state.idle_since = Instant::now();
            }
        }
    }
}

struct PoolLoadedIo {
    io: BoxIo,
    _load: PoolLoadGuard,
}

impl AsyncRead for PoolLoadedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PoolLoadedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct QuicStreamPermit {
    active_streams: Option<Arc<AtomicUsize>>,
    pool_load: PoolLoadGuard,
}

impl QuicStreamPermit {
    pub fn detached() -> Self {
        Self {
            active_streams: None,
            pool_load: PoolLoadGuard::default(),
        }
    }

    fn new(active_streams: Arc<AtomicUsize>, pool_load: PoolLoadGuard) -> Self {
        Self {
            active_streams: Some(active_streams),
            pool_load,
        }
    }
}

impl Drop for QuicStreamPermit {
    fn drop(&mut self) {
        if let Some(active) = &self.active_streams {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub type SocketProtector = Arc<dyn Fn(i32) -> bool + Send + Sync>;

struct ClientQuicEndpoints {
    v4: quinn::Endpoint,
    v6: Option<quinn::Endpoint>,
}

/// Cumulative transport diagnostics for the client status command. These are
/// process-local counters since startup and never alter transport behaviour.
#[derive(Default)]
pub(crate) struct TransportCounters {
    dns_lookups: AtomicU64,
    dns_cache_hits: AtomicU64,
    dns_refresh_after_failure: AtomicU64,
    pub(crate) race: crate::connect::RaceCounters,
    mux_pool_reused: AtomicU64,
    mux_pool_scale_ups: AtomicU64,
    mux_pool_fresh: AtomicU64,
    mux_pool_evicted: AtomicU64,
    quic_pool_reused: AtomicU64,
    quic_pool_scale_ups: AtomicU64,
    quic_pool_fresh: AtomicU64,
    quic_pool_evicted: AtomicU64,
    carrier_switches: AtomicU64,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TransportStats {
    pub dns_lookups: u64,
    pub dns_cache_hits: u64,
    pub dns_refresh_after_failure: u64,
    pub connect_races: u64,
    pub connect_races_timed_out: u64,
    pub connect_attempts: u64,
    pub connect_attempt_timeouts: u64,
    pub connect_attempts_evicted: u64,
    pub mux_pool_reused: u64,
    pub mux_pool_scale_ups: u64,
    pub mux_pool_fresh: u64,
    pub mux_pool_evicted: u64,
    pub quic_pool_reused: u64,
    pub quic_pool_scale_ups: u64,
    pub quic_pool_fresh: u64,
    pub quic_pool_evicted: u64,
    pub carrier_switches: u64,
}

impl TransportCounters {
    pub(crate) fn snapshot(&self) -> TransportStats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        TransportStats {
            dns_lookups: load(&self.dns_lookups),
            dns_cache_hits: load(&self.dns_cache_hits),
            dns_refresh_after_failure: load(&self.dns_refresh_after_failure),
            connect_races: load(&self.race.races),
            connect_races_timed_out: load(&self.race.races_timed_out),
            connect_attempts: load(&self.race.attempts),
            connect_attempt_timeouts: load(&self.race.attempt_timeouts),
            connect_attempts_evicted: load(&self.race.attempts_evicted),
            mux_pool_reused: load(&self.mux_pool_reused),
            mux_pool_scale_ups: load(&self.mux_pool_scale_ups),
            mux_pool_fresh: load(&self.mux_pool_fresh),
            mux_pool_evicted: load(&self.mux_pool_evicted),
            quic_pool_reused: load(&self.quic_pool_reused),
            quic_pool_scale_ups: load(&self.quic_pool_scale_ups),
            quic_pool_fresh: load(&self.quic_pool_fresh),
            quic_pool_evicted: load(&self.quic_pool_evicted),
            carrier_switches: load(&self.carrier_switches),
        }
    }
}

pub struct ClientTransport {
    cfg: Arc<ClientConfig>,
    connector: TlsConnector,
    quic: Option<ClientQuicEndpoints>,
    protector: Option<SocketProtector>,
    counters: Arc<TransportCounters>,
    mux_pool: Arc<Mutex<Vec<PooledMux>>>,
    mux_connect_slots: Semaphore,
    quic_pool: Arc<Mutex<Vec<PooledQuic>>>,
    pool_reaper: Option<AbortOnDropHandle<()>>,
    quic_connect_slots: Semaphore,
    udp_connect_slots: Semaphore,
    quic_cooldown_until: Mutex<Option<Instant>>,
    selection: Mutex<CarrierSelection>,
    server_addrs: AddressCache,
    budget: Arc<crate::resources::MemoryBudget>,
}

// Scores expire and probing is limited to one new session per 30 seconds.
struct CarrierSelection {
    samples: [u32; 2],
    latency_ms: [f64; 2],
    last: [Option<Instant>; 2],
    preferred: Kind,
    changed: Instant,
    probed: Instant,
}
impl CarrierSelection {
    fn new(prefer_quic: bool) -> Self {
        Self {
            samples: [0; 2],
            latency_ms: [0.0; 2],
            last: [None; 2],
            preferred: if prefer_quic { Kind::Quic } else { Kind::Tcp },
            changed: Instant::now(),
            probed: Instant::now(),
        }
    }
    fn index(kind: Kind) -> usize {
        if kind == Kind::Tcp {
            0
        } else {
            1
        }
    }
    fn record(&mut self, kind: Kind, elapsed: Duration, success: bool) {
        let i = Self::index(kind);
        let now = Instant::now();
        if self.last[i].is_none_or(|last| now.duration_since(last) > Duration::from_secs(120)) {
            self.samples[i] = 0;
        }
        let sample = if success {
            elapsed.as_secs_f64() * 1000.0
        } else {
            4000.0
        };
        self.latency_ms[i] = if self.samples[i] == 0 {
            sample
        } else {
            self.latency_ms[i] * 0.75 + sample * 0.25
        };
        self.samples[i] = self.samples[i].saturating_add(1);
        self.last[i] = Some(now);
    }
    fn choose(&mut self, now: Instant) -> Kind {
        let current = Self::index(self.preferred);
        let alternate = 1 - current;
        let other = if self.preferred == Kind::Tcp {
            Kind::Quic
        } else {
            Kind::Tcp
        };
        let fresh = self.last.iter().all(|last| {
            last.is_some_and(|last| now.duration_since(last) <= Duration::from_secs(120))
        });
        if fresh
            && self.samples.iter().all(|n| *n >= 3)
            && now.duration_since(self.changed) >= Duration::from_secs(30)
            && self.latency_ms[alternate] + 5.0 < self.latency_ms[current] * 0.75
        {
            self.preferred = other;
            self.changed = now;
            // The switch already sends this session to the alternate carrier.
            self.probed = now;
        } else if now.duration_since(self.probed) >= Duration::from_secs(30) {
            self.probed = now;
            return other;
        }
        self.preferred
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn alpn_bytes(list: &[String]) -> Vec<Vec<u8>> {
    list.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn alpn_matches(selected: Option<&[u8]>, allowed: &[String]) -> bool {
    let Some(proto) = selected else {
        return false;
    };
    allowed.iter().any(|item| item.as_bytes() == proto)
}

#[derive(Debug)]
struct QuicCooldown;

impl std::fmt::Display for QuicCooldown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QUIC transport is in cooldown")
    }
}

impl std::error::Error for QuicCooldown {}

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_POOLED_MUX: usize = 4;
const MUX_SCALE_UP_STREAMS: usize = 8;
const MAX_POOLED_QUIC: usize = 4;
const QUIC_SCALE_UP_STREAMS: usize = 8;
const QUIC_BBR_INITIAL_WINDOW: u64 = 512 * 1024;
const UDP_SOCKET_BUFFER_TARGETS: &[usize] = &[
    8 * 1024 * 1024,
    6 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
];

fn tune_udp_socket_buffers(socket: &socket2::Socket) {
    let current_recv = socket.recv_buffer_size().unwrap_or(0);
    for &target in UDP_SOCKET_BUFFER_TARGETS {
        if current_recv >= target {
            break;
        }
        if socket.set_recv_buffer_size(target).is_ok() {
            break;
        }
    }
    let current_send = socket.send_buffer_size().unwrap_or(0);
    for &target in UDP_SOCKET_BUFFER_TARGETS {
        if current_send >= target {
            break;
        }
        if socket.set_send_buffer_size(target).is_ok() {
            break;
        }
    }
}

#[cfg(unix)]
fn protect_raw_fd(
    fd: std::os::unix::io::RawFd,
    protector: Option<&SocketProtector>,
    kind: &str,
) -> Result<()> {
    if let Some(protect) = protector {
        ensure!(
            protect(fd),
            "VpnService protect rejected outbound {kind} socket fd {fd}"
        );
    }
    Ok(())
}

fn bind_tuned_udp_socket(
    addr: SocketAddr,
    only_v6: bool,
    protector: Option<&SocketProtector>,
) -> Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .with_context(|| format!("create UDP socket for {addr}"))?;
    if addr.is_ipv6() && only_v6 {
        let _ = socket.set_only_v6(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        protect_raw_fd(socket.as_raw_fd(), protector, "UDP")?;
    }
    #[cfg(not(unix))]
    {
        let _ = protector;
    }
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind UDP socket on {addr}"))?;
    socket
        .set_nonblocking(true)
        .context("set UDP socket nonblocking")?;
    tune_udp_socket_buffers(&socket);
    Ok(socket.into())
}

impl ClientQuicEndpoints {
    fn new(
        cfg: &ClientConfig,
        roots: RootCertStore,
        protector: Option<&SocketProtector>,
    ) -> Result<Self> {
        let mut qtls =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        qtls.alpn_protocols = alpn_bytes(&cfg.quic_alpn);
        let qtls = quinn::crypto::rustls::QuicClientConfig::try_from(qtls)?;
        let mut qcfg = quinn::ClientConfig::new(Arc::new(qtls));
        qcfg.transport_config(build_quic_transport_config(
            cfg.quic_idle_timeout_secs,
            cfg.quic_keepalive_secs,
            cfg.quic_datagram_buffer_bytes,
            cfg.quic_stream_receive_window_bytes,
            cfg.quic_receive_window_bytes,
            cfg.quic_send_window_bytes,
        )?);

        let runtime =
            quinn::default_runtime().context("no async runtime available for QUIC endpoint")?;
        let udp_v4 = bind_tuned_udp_socket("0.0.0.0:0".parse()?, false, protector)?;
        let mut v4 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            udp_v4,
            runtime.clone(),
        )?;
        let mut v6 = bind_tuned_udp_socket("[::]:0".parse()?, true, protector)
            .ok()
            .and_then(|udp_v6| {
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, udp_v6, runtime).ok()
            });
        v4.set_default_client_config(qcfg.clone());
        if let Some(endpoint) = &mut v6 {
            endpoint.set_default_client_config(qcfg);
        }
        Ok(Self { v4, v6 })
    }
}

impl ClientTransport {
    pub fn new(cfg: impl Into<Arc<ClientConfig>>) -> Result<Self> {
        Self::new_with_protector(cfg, None)
    }

    pub fn new_with_protector(
        cfg: impl Into<Arc<ClientConfig>>,
        protector: Option<SocketProtector>,
    ) -> Result<Self> {
        let cfg = cfg.into();
        let mut roots = RootCertStore::empty();
        let der = match &cfg.cert_der {
            Some(der) => der.clone(),
            None => load_cert(&cfg.cert_file)?,
        };
        roots
            .add(CertificateDer::from(der))
            .context("add pinned server certificate")?;
        let quic = if cfg.enable_quic {
            Some(ClientQuicEndpoints::new(
                &cfg,
                roots.clone(),
                protector.as_ref(),
            )?)
        } else {
            None
        };
        let tls_builder = if cfg.tls13_only {
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            rustls::ClientConfig::builder()
        };
        let mut tls = tls_builder
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = alpn_bytes(&cfg.tcp_alpn);
        let connector = TlsConnector::from(Arc::new(tls));

        let counters = Arc::new(TransportCounters::default());
        let mux_pool = Arc::new(Mutex::new(Vec::new()));
        let quic_pool = Arc::new(Mutex::new(Vec::new()));
        let has_pool = (cfg.enable_tcp && cfg.enable_mux) || cfg.enable_quic;
        let pool_reaper = if has_pool && cfg.pool_max_idle_secs > 0 {
            let runtime = tokio::runtime::Handle::try_current()
                .context("no async runtime available for connection pool cleanup")?;
            Some(AbortOnDropHandle::new(runtime.spawn(reap_idle_pools(
                mux_pool.clone(),
                quic_pool.clone(),
                Duration::from_secs(cfg.pool_max_idle_secs),
                counters.clone(),
            ))))
        } else {
            None
        };
        Ok(Self {
            budget: crate::resources::MemoryBudget::new(cfg.session_buffer_budget_bytes),
            selection: Mutex::new(CarrierSelection::new(cfg.prefer_quic)),
            counters: counters.clone(),
            // Only pooled dials need a single leader and a second lookup.
            mux_connect_slots: Semaphore::new(if cfg.pool_max_idle_secs == 0 {
                MAX_POOLED_MUX
            } else {
                1
            }),
            quic_connect_slots: Semaphore::new(if cfg.pool_max_idle_secs == 0 {
                MAX_POOLED_QUIC
            } else {
                1
            }),
            udp_connect_slots: Semaphore::new(MAX_POOLED_QUIC),
            cfg,
            connector,
            quic,
            protector,
            mux_pool,
            quic_pool,
            pool_reaper,
            quic_cooldown_until: Mutex::new(None),
            server_addrs: AddressCache::new(counters),
        })
    }

    pub(crate) fn counters(&self) -> Arc<TransportCounters> {
        self.counters.clone()
    }

    pub fn is_quic_in_cooldown(&self) -> bool {
        let mut guard = self.quic_cooldown_until.lock_unpoisoned();
        match *guard {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    pub fn record_quic_failure(&self) {
        if self.cfg.quic_cooldown_secs > 0 {
            let until = Instant::now() + Duration::from_secs(self.cfg.quic_cooldown_secs);
            *self.quic_cooldown_until.lock_unpoisoned() = Some(until);
        }
    }

    pub fn session_budget(&self) -> Arc<crate::resources::MemoryBudget> {
        self.budget.clone()
    }

    pub fn reserve_session(&self) -> Result<crate::resources::Reservation> {
        self.budget.acquire(if self.cfg.fast_path {
            crate::resources::DIRECT_SESSION_CHARGE
        } else {
            crate::resources::session_charge(self.cfg.window_bytes)
        })
    }

    pub fn reserve_udp(&self) -> Result<crate::resources::Reservation> {
        self.budget.acquire(crate::resources::UDP_SESSION_CHARGE)
    }

    /// Uses local carrier-open latency, not target latency or throughput.
    pub fn preferred_kind(&self) -> Kind {
        if !self.cfg.enable_quic {
            return Kind::Tcp;
        }
        if !self.cfg.enable_tcp {
            return Kind::Quic;
        }
        if self.is_quic_in_cooldown() {
            return Kind::Tcp;
        }
        if !self.cfg.adaptive_carrier {
            return if self.cfg.prefer_quic {
                Kind::Quic
            } else {
                Kind::Tcp
            };
        }
        let mut selection = self.selection.lock_unpoisoned();
        let before = selection.preferred;
        let chosen = selection.choose(Instant::now());
        if selection.preferred != before {
            self.counters
                .carrier_switches
                .fetch_add(1, Ordering::Relaxed);
        }
        chosen
    }

    // Completed opens record their own sample. Only a deadline (not a dropped
    // session or HELLO timeout) needs to account for a cancelled open here.
    pub(crate) async fn time_open<T>(
        &self,
        kind: Kind,
        limit: Duration,
        open: impl std::future::Future<Output = Result<T>>,
    ) -> Result<Result<T>, tokio::time::error::Elapsed> {
        let result = tokio::time::timeout(limit, open).await;
        if result.is_err() {
            if kind == Kind::Quic {
                self.record_quic_failure();
            }
            self.selection.lock_unpoisoned().record(kind, limit, false);
        }
        result
    }

    pub async fn open(&self, kind: Kind) -> Result<BoxIo> {
        let (io, load) = self.open_carrier(kind).await?;
        Ok(load.wrap(io))
    }

    // The caller keeps the logical load through HELLO/READY and carrier execution,
    // then releases it when core returns. Terminal transport drain keeps only IO.
    pub(crate) async fn open_carrier(&self, kind: Kind) -> Result<(BoxIo, PoolLoadGuard)> {
        let start = Instant::now();
        let result = self.open_inner(kind).await;
        if kind == Kind::Tcp && !matches!(&result, Err(err) if err.is::<MuxReceiveExhausted>()) {
            self.selection
                .lock_unpoisoned()
                .record(kind, start.elapsed(), result.is_ok());
        }
        result
    }

    async fn open_inner(&self, kind: Kind) -> Result<(BoxIo, PoolLoadGuard)> {
        match kind {
            Kind::Tcp => {
                if self.cfg.enable_mux {
                    self.open_mux_stream().await
                } else {
                    Ok((self.open_raw_tcp().await?, PoolLoadGuard::default()))
                }
            }
            Kind::Quic => {
                let (send, recv, mut permit) = self.open_quic_bi_guarded().await?;
                let load = std::mem::take(&mut permit.pool_load);
                Ok((wrap_quic_io_with_permit(send, recv, Some(permit)), load))
            }
        }
    }

    pub async fn open_quic_bi_guarded(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, QuicStreamPermit)> {
        self.quic_endpoints()?;
        let start = Instant::now();
        let result = self.open_quic_bi_guarded_inner().await;
        // A rejected attempt (including one queued behind a failed dial) never
        // tested the path. Only the failed dial contributes a penalty.
        if !matches!(&result, Err(err) if err.is::<QuicCooldown>()) {
            self.selection
                .lock_unpoisoned()
                .record(Kind::Quic, start.elapsed(), result.is_ok());
        }
        result
    }

    async fn open_quic_bi_guarded_inner(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, QuicStreamPermit)> {
        let (conn, permit, from_pool) = self.acquire_quic_connection(true).await?;
        match self.open_quic_bi_raw(&conn).await {
            Ok((send, recv)) => Ok((send, recv, permit)),
            Err(first_err) => {
                drop(permit);
                let evicted = self.evict_quic_connection(&conn);
                if !evicted && !from_pool {
                    self.record_quic_failure();
                    return Err(first_err);
                }
                let (fresh, fresh_permit, _) = self.acquire_quic_connection(true).await?;
                match self.open_quic_bi_raw(&fresh).await {
                    Ok((send, recv)) => Ok((send, recv, fresh_permit)),
                    Err(err) => {
                        drop(fresh_permit);
                        self.evict_quic_connection(&fresh);
                        self.record_quic_failure();
                        Err(err)
                    }
                }
            }
        }
    }

    pub async fn open_quic_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        let (send, recv, _permit) = self.open_quic_bi_guarded().await?;
        Ok((send, recv))
    }

    pub async fn open_raw(&self, kind: Kind) -> Result<BoxIo> {
        match kind {
            Kind::Tcp => self.open_raw_tcp().await,
            Kind::Quic => {
                let conn = self
                    .connect_fresh_quic_connection(self.quic_endpoints()?)
                    .await?;
                self.open_quic_stream(&conn).await
            }
        }
    }

    async fn connect_tcp_socket(&self, addr: SocketAddr) -> Result<TcpStream> {
        let socket = match addr {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
        }
        .with_context(|| format!("create TCP socket for {addr}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            protect_raw_fd(socket.as_raw_fd(), self.protector.as_ref(), "TCP")?;
        }
        #[cfg(not(unix))]
        {
            let _ = &self.protector;
        }
        socket
            .connect(addr)
            .await
            .with_context(|| format!("connect TCP to {} at {addr}", self.cfg.server))
    }

    async fn open_raw_tcp(&self) -> Result<BoxIo> {
        // Only a fully authenticated TLS connection may win. A quick TCP accept
        // with a stalled/invalid TLS handshake must not hide a healthy address.
        self.server_addrs
            .connect(&self.cfg.server, |addr| self.connect_tls_addr(addr))
            .await
    }

    async fn connect_tls_addr(&self, addr: SocketAddr) -> Result<BoxIo> {
        let socket = self.connect_tcp_socket(addr).await?;
        socket.set_nodelay(true)?;
        let server_name = crate::config::normalize_server_name(&self.cfg.server_name);
        let name =
            ServerName::try_from(server_name.to_owned()).context("invalid TLS server name")?;
        let tls = self.connector.connect(name, socket).await?;
        ensure!(
            alpn_matches(tls.get_ref().1.alpn_protocol(), &self.cfg.tcp_alpn),
            "server selected wrong TLS ALPN"
        );
        Ok(Box::new(tls))
    }

    fn take_pooled_mux(&self) -> Option<(MuxClient, PoolLoadGuard)> {
        if self.cfg.pool_max_idle_secs == 0 {
            return None;
        }
        let max_idle = Duration::from_secs(self.cfg.pool_max_idle_secs);
        let mut pool = self.mux_pool.lock_unpoisoned();
        let before = pool.len();
        pool.retain(|entry| {
            !entry.client.is_closed() && !entry.activity.remaining(max_idle).is_zero()
        });
        self.counters
            .mux_pool_evicted
            .fetch_add((before - pool.len()) as u64, Ordering::Relaxed);
        let mut matching = 0usize;
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, entry) in pool.iter().enumerate().rev() {
            if entry.server == self.cfg.server && entry.server_name == self.cfg.server_name {
                matching += 1;
                let active = entry.activity.active();
                if active < best_active {
                    best_active = active;
                    best_idx = Some(idx);
                }
            }
        }
        let idx = best_idx?;
        let physical = pool[idx].client.active_streams();
        if best_active >= MUX_SCALE_UP_STREAMS && matching < MAX_POOLED_MUX {
            tracing::debug!(
                carrier = "tcp",
                active_streams = physical,
                active_requests = best_active,
                matching,
                "pool scale-up selected"
            );
            self.counters
                .mux_pool_scale_ups
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        tracing::debug!(
            carrier = "tcp",
            active_streams = physical,
            active_requests = best_active,
            matching,
            pool_index = idx,
            "pooled connection selected"
        );
        let entry = &pool[idx];
        let load = PoolLoadGuard::new(entry.activity.clone());
        let client = entry.client.clone();
        self.counters
            .mux_pool_reused
            .fetch_add(1, Ordering::Relaxed);
        Some((client, load))
    }

    fn evict_mux(&self, target: &MuxClient) {
        let mut pool = self.mux_pool.lock_unpoisoned();
        let before = pool.len();
        pool.retain(|entry| !entry.client.ptr_eq(target) && !entry.client.is_closed());
        self.counters
            .mux_pool_evicted
            .fetch_add((before - pool.len()) as u64, Ordering::Relaxed);
    }

    async fn try_pooled_mux_stream(&self) -> Result<Option<(BoxIo, PoolLoadGuard)>> {
        let Some((client, load)) = self.take_pooled_mux() else {
            return Ok(None);
        };
        match client.open_stream().await {
            Ok(stream) => Ok(Some((stream, load))),
            // A fresh carrier would draw from the same process-wide budget.
            Err(err) if err.is::<MuxReceiveExhausted>() => Err(err),
            Err(_) => {
                self.evict_mux(&client);
                Ok(None)
            }
        }
    }

    async fn open_mux_stream(&self) -> Result<(BoxIo, PoolLoadGuard)> {
        if let Some(opened) = self.try_pooled_mux_stream().await? {
            return Ok(opened);
        }

        let began = Instant::now();
        let _guard = self.mux_connect_slots.acquire().await?;
        let lock_wait_us = began.elapsed().as_micros() as u64;
        if let Some(opened) = self.try_pooled_mux_stream().await? {
            tracing::debug!(
                carrier = "tcp",
                lock_wait_us,
                source = "reuse_after_lock",
                "pooled connection open completed"
            );
            return Ok(opened);
        }

        let fresh_began = Instant::now();
        let mut tls = self.open_raw_tcp().await?;
        tracing::debug!(
            carrier = "tcp",
            lock_wait_us,
            fresh_us = fresh_began.elapsed().as_micros() as u64,
            "fresh pooled connection opened"
        );
        let mut mux_open = MuxOpen {
            version: self.cfg.wire_version,
            timestamp: unix_timestamp_secs(),
            nonce: rand::random(),
            auth_tag: [0u8; 32],
            padding: wire::random_padding(self.cfg.padding_max_bytes),
        };
        mux_open.auth_tag = wire::compute_mux_auth(&self.cfg.token, &mux_open);
        wire::write_versioned(
            &mut tls,
            &Frame::MuxOpen(mux_open),
            self.cfg.selected_wire_version(),
        )
        .await?;

        let mux_cfg = MuxConfig {
            padding_max_bytes: self.cfg.padding_max_bytes,
            wire_version: self.cfg.selected_wire_version(),
            ..MuxConfig::default()
        };
        let client = MuxClient::start(tls, mux_cfg);
        let stream = client.open_stream().await?;
        self.counters.mux_pool_fresh.fetch_add(1, Ordering::Relaxed);
        let load = if self.cfg.pool_max_idle_secs > 0 {
            let activity = PoolActivity::new();
            let load = PoolLoadGuard::new(activity.clone());
            self.mux_pool.lock_unpoisoned().push(PooledMux {
                server: self.cfg.server.clone(),
                server_name: self.cfg.server_name.clone(),
                client,
                activity,
            });
            load
        } else {
            PoolLoadGuard::default()
        };
        Ok((stream, load))
    }

    pub fn config(&self) -> &ClientConfig {
        self.cfg.as_ref()
    }

    fn take_pooled_quic_entry(
        &self,
        acquire_permit: bool,
    ) -> Option<(quinn::Connection, QuicStreamPermit)> {
        if self.cfg.pool_max_idle_secs == 0 {
            return None;
        }
        let max_idle = Duration::from_secs(self.cfg.pool_max_idle_secs);
        let mut pool = self.quic_pool.lock_unpoisoned();
        let before = pool.len();
        pool.retain(|entry| {
            entry.conn.close_reason().is_none() && !entry.activity.remaining(max_idle).is_zero()
        });
        self.counters
            .quic_pool_evicted
            .fetch_add((before - pool.len()) as u64, Ordering::Relaxed);
        let mut matching = 0usize;
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, entry) in pool.iter().enumerate().rev() {
            if entry.server == self.cfg.server && entry.server_name == self.cfg.server_name {
                matching += 1;
                let active = entry.activity.active();
                if active < best_active {
                    best_active = active;
                    best_idx = Some(idx);
                }
            }
        }
        let idx = best_idx?;
        let physical = pool[idx].active_streams.load(Ordering::Acquire);
        if best_active >= QUIC_SCALE_UP_STREAMS && matching < MAX_POOLED_QUIC {
            tracing::debug!(
                carrier = "quic",
                active_streams = physical,
                active_requests = best_active,
                matching,
                "pool scale-up selected"
            );
            self.counters
                .quic_pool_scale_ups
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        tracing::debug!(
            carrier = "quic",
            active_streams = physical,
            active_requests = best_active,
            matching,
            pool_index = idx,
            "pooled connection selected"
        );
        let entry = &pool[idx];
        let permit = if acquire_permit {
            entry.active_streams.fetch_add(1, Ordering::AcqRel);
            QuicStreamPermit::new(
                entry.active_streams.clone(),
                PoolLoadGuard::new(entry.activity.clone()),
            )
        } else {
            // Raw connection lookups have no stream owner to release later.
            entry.activity.0.lock_unpoisoned().idle_since = Instant::now();
            QuicStreamPermit::detached()
        };
        let conn = entry.conn.clone();
        self.counters
            .quic_pool_reused
            .fetch_add(1, Ordering::Relaxed);
        Some((conn, permit))
    }

    fn evict_quic_connection(&self, conn: &quinn::Connection) -> bool {
        let mut pool = self.quic_pool.lock_unpoisoned();
        let before = pool.len();
        pool.retain(|entry| {
            entry.conn.stable_id() != conn.stable_id() && entry.conn.close_reason().is_none()
        });
        let removed = before - pool.len();
        self.counters
            .quic_pool_evicted
            .fetch_add(removed as u64, Ordering::Relaxed);
        removed > 0
    }

    fn quic_endpoints(&self) -> Result<&ClientQuicEndpoints> {
        self.quic.as_ref().context("QUIC transport disabled")
    }

    async fn connect_fresh_quic_connection(
        &self,
        quic: &ClientQuicEndpoints,
    ) -> Result<quinn::Connection> {
        self.server_addrs
            .connect(&self.cfg.server, |addr| self.connect_quic_addr(quic, addr))
            .await
    }

    async fn connect_quic_addr(
        &self,
        quic: &ClientQuicEndpoints,
        addr: SocketAddr,
    ) -> Result<quinn::Connection> {
        let endpoint = match addr {
            SocketAddr::V4(_) => &quic.v4,
            SocketAddr::V6(_) => match &quic.v6 {
                Some(endpoint) => endpoint,
                None => {
                    anyhow::bail!("no IPv6 QUIC endpoint available for {addr}");
                }
            },
        };
        let server_name = crate::config::normalize_server_name(&self.cfg.server_name);
        let handshake_timeout =
            Duration::from_secs(self.cfg.quic_idle_timeout_secs.max(1)).min(QUIC_HANDSHAKE_TIMEOUT);
        let result = match endpoint.connect(addr, server_name) {
            Ok(connecting) => match tokio::time::timeout(handshake_timeout, connecting).await {
                Ok(res) => res.context("QUIC handshake"),
                Err(_) => Err(anyhow::anyhow!("QUIC handshake timeout")),
            },
            Err(err) => Err(err).context("start QUIC handshake"),
        };
        result.with_context(|| format!("connect QUIC to {} at {addr}", self.cfg.server))
    }

    async fn acquire_quic_connection(
        &self,
        acquire_permit: bool,
    ) -> Result<(quinn::Connection, QuicStreamPermit, bool)> {
        let quic = self.quic_endpoints()?;
        ensure!(!self.is_quic_in_cooldown(), QuicCooldown);
        if let Some((conn, permit)) = self.take_pooled_quic_entry(acquire_permit) {
            return Ok((conn, permit, true));
        }

        let began = Instant::now();
        let _guard = self.quic_connect_slots.acquire().await?;
        let lock_wait_us = began.elapsed().as_micros() as u64;
        ensure!(!self.is_quic_in_cooldown(), QuicCooldown);
        if let Some((conn, permit)) = self.take_pooled_quic_entry(acquire_permit) {
            tracing::debug!(
                carrier = "quic",
                lock_wait_us,
                source = "reuse_after_lock",
                conn_id = conn.stable_id(),
                "pooled connection open completed"
            );
            return Ok((conn, permit, true));
        }

        let fresh_began = Instant::now();
        match self.connect_fresh_quic_connection(quic).await {
            Ok(conn) => {
                tracing::debug!(
                    carrier = "quic",
                    lock_wait_us,
                    fresh_us = fresh_began.elapsed().as_micros() as u64,
                    conn_id = conn.stable_id(),
                    "fresh pooled connection opened"
                );
                self.counters
                    .quic_pool_fresh
                    .fetch_add(1, Ordering::Relaxed);
                // Admission already cleared expired cooldowns. A concurrent
                // failure may have started a new one during this handshake.
                let permit = if self.cfg.pool_max_idle_secs > 0 {
                    let active_streams = Arc::new(AtomicUsize::new(usize::from(acquire_permit)));
                    let activity = PoolActivity::new();
                    let pool_load = if acquire_permit {
                        PoolLoadGuard::new(activity.clone())
                    } else {
                        PoolLoadGuard::default()
                    };
                    self.quic_pool.lock_unpoisoned().push(PooledQuic {
                        server: self.cfg.server.clone(),
                        server_name: self.cfg.server_name.clone(),
                        conn: conn.clone(),
                        active_streams: active_streams.clone(),
                        activity,
                    });
                    if acquire_permit {
                        QuicStreamPermit::new(active_streams, pool_load)
                    } else {
                        QuicStreamPermit::detached()
                    }
                } else {
                    QuicStreamPermit::detached()
                };
                Ok((conn, permit, false))
            }
            Err(err) => {
                self.record_quic_failure();
                Err(err)
            }
        }
    }

    pub async fn open_quic_connection(&self) -> Result<quinn::Connection> {
        let (conn, _, _) = self.acquire_quic_connection(false).await?;
        Ok(conn)
    }

    // DATAGRAMs belong to a connection, not to the stream carrying the UDP
    // handshake. A single association owns this connection until control EOF.
    pub(crate) async fn open_udp_connection(&self) -> Result<quinn::Connection> {
        let quic = self.quic_endpoints()?;
        ensure!(!self.is_quic_in_cooldown(), QuicCooldown);
        let _slot = self.udp_connect_slots.acquire().await?;
        ensure!(!self.is_quic_in_cooldown(), QuicCooldown);
        self.connect_fresh_quic_connection(quic)
            .await
            .inspect_err(|_| {
                self.record_quic_failure();
            })
    }

    pub async fn open_quic_bi_raw(
        &self,
        conn: &quinn::Connection,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        Ok(conn.open_bi().await?)
    }

    pub async fn open_quic_stream(&self, conn: &quinn::Connection) -> Result<BoxIo> {
        let (send, recv) = self.open_quic_bi_raw(conn).await?;
        Ok(wrap_quic_io(send, recv))
    }

    pub fn close(&self) {
        if let Some(reaper) = &self.pool_reaper {
            reaper.abort();
        }
        self.mux_pool.lock_unpoisoned().clear();
        self.quic_pool.lock_unpoisoned().clear();
        if let Some(quic) = &self.quic {
            quic.v4.close(0u32.into(), b"client shutdown");
            if let Some(endpoint) = &quic.v6 {
                endpoint.close(0u32.into(), b"client shutdown");
            }
        }
    }
}

pub struct ServerTransport {
    pub tcp: Option<TlsAcceptor>,
    pub quic: Option<quinn::Endpoint>,
}
impl ServerTransport {
    pub fn new(cfg: &ServerConfig) -> Result<Self> {
        ensure!(
            cfg.enable_tcp || cfg.enable_quic,
            "at least one transport must be enabled"
        );
        let cert = load_cert(&cfg.cert_file)?;
        let key = load_cert(&cfg.key_file)?;
        let certs = vec![CertificateDer::from(cert)];
        let key_bytes = key;

        let tcp = if cfg.enable_tcp {
            let tls_builder = if cfg.tls13_only {
                rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            } else {
                rustls::ServerConfig::builder()
            };
            let mut tls = tls_builder
                .with_no_client_auth()
                .with_single_cert(
                    certs.clone(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.clone())),
                )
                .context("load TLS certificate and private key")?;
            tls.alpn_protocols = alpn_bytes(&cfg.tcp_alpn);
            Some(TlsAcceptor::from(Arc::new(tls)))
        } else {
            None
        };

        let quic = if cfg.enable_quic {
            let mut qtls_tls =
                rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .with_no_client_auth()
                    .with_single_cert(
                        certs,
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
                    )
                    .context("load QUIC TLS certificate and private key")?;
            qtls_tls.alpn_protocols = alpn_bytes(&cfg.quic_alpn);
            let qtls = quinn::crypto::rustls::QuicServerConfig::try_from(qtls_tls)?;
            let mut qcfg = quinn::ServerConfig::with_crypto(Arc::new(qtls));
            qcfg.transport_config(build_quic_transport_config(
                cfg.quic_idle_timeout_secs,
                cfg.quic_keepalive_secs,
                cfg.quic_datagram_buffer_bytes,
                cfg.quic_stream_receive_window_bytes,
                cfg.quic_receive_window_bytes,
                cfg.quic_send_window_bytes,
            )?);
            let qaddr = resolve_one(&cfg.listen_quic)?;
            let runtime =
                quinn::default_runtime().context("no async runtime available for QUIC endpoint")?;
            let udp = bind_tuned_udp_socket(qaddr, false, None)?;
            Some(quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(qcfg),
                udp,
                runtime,
            )?)
        } else {
            None
        };

        Ok(Self { tcp, quic })
    }
}

fn build_quic_transport_config(
    idle_timeout_secs: u64,
    keepalive_secs: u64,
    datagram_buffer_bytes: usize,
    stream_receive_window_bytes: u32,
    receive_window_bytes: u32,
    send_window_bytes: u64,
) -> Result<Arc<quinn::TransportConfig>> {
    let mut bbr = quinn::congestion::BbrConfig::default();
    bbr.initial_window(QUIC_BBR_INITIAL_WINDOW.min(send_window_bytes));

    let mut config = quinn::TransportConfig::default();
    config
        .congestion_controller_factory(Arc::new(bbr))
        .stream_receive_window(stream_receive_window_bytes.into())
        .receive_window(receive_window_bytes.into())
        .send_window(send_window_bytes)
        .initial_rtt(Duration::from_millis(100))
        .max_concurrent_bidi_streams(1024_u32.into())
        .max_concurrent_uni_streams(1024_u32.into())
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(idle_timeout_secs))
                .context("invalid QUIC idle timeout")?,
        ))
        .keep_alive_interval((keepalive_secs > 0).then(|| Duration::from_secs(keepalive_secs)))
        .datagram_receive_buffer_size(Some(datagram_buffer_bytes))
        .datagram_send_buffer_size(datagram_buffer_bytes);
    Ok(Arc::new(config))
}

pub async fn resolve_all(host: &str) -> Result<Vec<SocketAddr>> {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let addrs: Vec<_> = tokio::net::lookup_host(host)
        .await
        .with_context(|| format!("resolve {host}"))?
        .collect();
    ensure!(!addrs.is_empty(), "no address found for {host}");
    Ok(addrs)
}

pub async fn resolve_async(host: &str) -> Result<SocketAddr> {
    resolve_all(host)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address found for {host}"))
}

/// Temporary synchronous compatibility wrapper for untouched callers until they migrate to async DNS.
pub fn resolve_one(host: &str) -> Result<SocketAddr> {
    let mut addrs = host
        .to_socket_addrs()
        .with_context(|| format!("resolve {host}"))?;
    addrs
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address found for {host}"))
}
pub async fn accept_quic_connection(incoming: quinn::Incoming) -> Result<quinn::Connection> {
    incoming.await.context("accept QUIC handshake")
}
pub async fn accept_quic_bi_raw(
    conn: &quinn::Connection,
) -> Result<Option<(quinn::SendStream, quinn::RecvStream)>> {
    match conn.accept_bi().await {
        Ok(pair) => Ok(Some(pair)),
        Err(
            quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_),
        ) => Ok(None),
        Err(err) => Err(err).context("accept QUIC bi-directional stream"),
    }
}
pub async fn accept_quic_bi(conn: &quinn::Connection) -> Result<Option<BoxIo>> {
    Ok(accept_quic_bi_raw(conn)
        .await?
        .map(|(send, recv)| wrap_quic_io(send, recv)))
}

pub fn wrap_quic_io(send: quinn::SendStream, recv: quinn::RecvStream) -> BoxIo {
    wrap_quic_io_with_permit(send, recv, None)
}

pub fn wrap_quic_io_with_permit(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    permit: Option<QuicStreamPermit>,
) -> BoxIo {
    Box::new(quic_io(send, recv, permit))
}

type StoppedFuture = Pin<
    Box<
        dyn std::future::Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>
            + Send
            + 'static,
    >,
>;

fn duplicate_error(error: &Arc<io::Error>) -> io::Error {
    io::Error::new(error.kind(), error.clone())
}

fn write_error_to_io(error: quinn::WriteError) -> io::Error {
    match error {
        quinn::WriteError::Stopped(code) => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("QUIC send stream stopped: {code:?}"),
        ),
        other => io::Error::from(other),
    }
}

fn stopped_failure(
    result: Result<Option<quinn::VarInt>, quinn::StoppedError>,
) -> Option<io::Error> {
    match result {
        // Finished and acknowledged by the peer: a clean close, not a failure.
        Ok(None) => None,
        Ok(Some(code)) => Some(io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("QUIC send stream stopped: {code:?}"),
        )),
        Err(error) => Some(io::Error::from(error)),
    }
}

/// Adapts a QUIC bidirectional stream directly to tokio's async IO traits.
///
/// quinn's `SendStream` / `RecvStream` already implement `AsyncWrite` /
/// `AsyncRead`, so no intermediate duplex buffer or copy pumps are needed.
/// A lazily polled `stopped()` future keeps the old bridge's semantics: when
/// the peer stops our send half, blocked reads wake up and report the same
/// connection-reset error as writes and shutdown.
struct QuicIo {
    send: Option<quinn::SendStream>,
    recv: quinn::RecvStream,
    read_error: Option<Arc<io::Error>>,
    write_error: Option<Arc<io::Error>>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    stopped: Option<StoppedFuture>,
    stopped_done: bool,
    finished: bool,
    shutdown_complete: bool,
    _permit: Option<QuicStreamPermit>,
}

impl QuicIo {
    fn fail(&mut self, error: io::Error, writing: bool) {
        let error = Arc::new(error);
        if writing {
            self.write_error.get_or_insert(error);
        } else {
            self.read_error.get_or_insert(error);
        }
        // A failed send half must also wake a reader blocked on the receive
        // half so it observes the stop; a receive failure leaves the write
        // half alone, preserving half-close.
        let read_waker = self.read_waker.take();
        let write_waker = if writing {
            self.write_waker.take()
        } else {
            None
        };
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }

    fn read_failure(&self) -> Option<io::Error> {
        self.read_error
            .as_ref()
            .or(self.write_error.as_ref())
            .map(duplicate_error)
    }

    fn write_failure(&self) -> Option<io::Error> {
        self.write_error.as_ref().map(duplicate_error)
    }

    /// Drive the peer-stop monitor once; records a write error if the peer
    /// stopped our send half or the connection was lost.
    fn poll_stopped(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.stopped_done {
            return Poll::Ready(());
        }
        let poll = match self.stopped.as_mut() {
            Some(stopped) => stopped.as_mut().poll(cx),
            None => Poll::Ready(Ok(None)),
        };
        match poll {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.stopped_done = true;
                self.stopped = None;
                if let Some(error) = stopped_failure(result) {
                    self.fail(error, true);
                    if let Some(send) = self.send.as_mut() {
                        let _ = send.reset(0u32.into());
                    }
                }
                Poll::Ready(())
            }
        }
    }
}

impl AsyncRead for QuicIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = &this.read_error {
            return Poll::Ready(Err(duplicate_error(error)));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.recv).poll_read(cx, buf);
        // Data already received from quinn drains even when the send half has
        // failed; errors surface once no more bytes can be produced.
        if buf.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        match result {
            Poll::Ready(Ok(())) => {
                let _ = this.poll_stopped(cx);
                if let Some(error) = this.read_failure() {
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                this.fail(error, false);
                let _ = this.recv.stop(0u32.into());
                Poll::Ready(Err(this.read_failure().expect("read error recorded")))
            }
            Poll::Pending => {
                let _ = this.poll_stopped(cx);
                if let Some(error) = this.read_failure() {
                    return Poll::Ready(Err(error));
                }
                this.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for QuicIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.write_failure() {
            return Poll::Ready(Err(error));
        }
        let _ = this.poll_stopped(cx);
        if let Some(error) = this.write_failure() {
            return Poll::Ready(Err(error));
        }
        let send = this.send.as_mut().expect("send stream present until drop");
        match Pin::new(send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(error)) => {
                this.fail(write_error_to_io(error), true);
                if let Some(send) = this.send.as_mut() {
                    let _ = send.reset(0u32.into());
                }
                Poll::Ready(Err(this.write_failure().expect("write error recorded")))
            }
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.poll_stopped(cx);
        if let Some(error) = this.write_failure() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.poll_stopped(cx);
        if let Some(error) = this.write_failure() {
            return Poll::Ready(Err(error));
        }
        if !this.finished {
            // Send the FIN over the already-buffered stream. quinn keeps the
            // data and FIN queued on the connection, so no pump task is needed.
            if let Some(send) = this.send.as_mut() {
                let _ = send.finish();
            }
            this.finished = true;
            this.shutdown_complete = true;
        }
        let _ = this.poll_stopped(cx);
        if let Some(error) = this.write_failure() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for QuicIo {
    fn drop(&mut self) {
        let Some(mut send) = self.send.take() else {
            return;
        };
        let _ = self.recv.stop(0u32.into());
        if !self.shutdown_complete {
            let _ = send.reset(0u32.into());
            return;
        }
        if self.stopped_done {
            return;
        }
        // A graceful close must keep the send stream alive until the peer
        // acknowledges the buffered data and FIN. If this stream owns the
        // connection's last live handle, dropping it now would close the
        // connection before the data is delivered. This replaces the old
        // bridge's send pump with a single await, with no data copying.
        let stopped = self.stopped.take();
        tokio::spawn(async move {
            if let Some(stopped) = stopped {
                let _ = stopped.await;
            }
            drop(send);
        });
    }
}

fn quic_io(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    permit: Option<QuicStreamPermit>,
) -> impl AsyncIo {
    let stopped = Some(Box::pin(send.stopped()) as StoppedFuture);
    QuicIo {
        send: Some(send),
        recv,
        read_error: None,
        write_error: None,
        read_waker: None,
        write_waker: None,
        stopped,
        stopped_done: false,
        finished: false,
        shutdown_complete: false,
        _permit: permit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, path::PathBuf};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    struct Fixture {
        dir: PathBuf,
        server: ServerConfig,
        client: ClientConfig,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            crate::init_crypto();
            let dir = std::env::temp_dir().join(format!(
                "otter-transport-test-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            crate::config::setup_server(&dir, "localhost", "127.0.0.1:0")?;
            let client_path = dir.join("client.toml");
            crate::config::import_invitation(&dir.join("invitation.json"), &client_path)?;
            let mut server = crate::config::load_server(&dir.join("server.toml"))?;
            server.listen_tcp = "127.0.0.1:0".into();
            server.listen_quic = "127.0.0.1:0".into();
            let client = crate::config::load_client(&client_path)?;
            Ok(Self {
                dir,
                server,
                client,
            })
        }

        fn client(&self, addr: SocketAddr) -> Result<ClientTransport> {
            let mut cfg = self.client.clone();
            cfg.server = addr.to_string();
            ClientTransport::new(cfg)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn bounded<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
        timeout(Duration::from_secs(10), future)
            .await
            .context("transport test timed out")?
    }

    async fn connect_quic(
        client: &ClientTransport,
        server: &ServerTransport,
    ) -> Result<(quinn::Connection, quinn::Connection)> {
        let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
        let accept = async {
            let incoming = endpoint.accept().await.context("QUIC endpoint closed")?;
            accept_quic_connection(incoming).await
        };
        tokio::try_join!(client.open_quic_connection(), accept)
    }

    async fn echo(mut stream: BoxIo) -> Result<()> {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        stream.write_all(&bytes).await?;
        stream.shutdown().await?;
        Ok(())
    }

    async fn roundtrip(mut stream: BoxIo) -> Result<()> {
        // Exceed the bridge capacity to exercise backpressure and draining on shutdown.
        let bytes: Vec<_> = (0..600_000).map(|i| (i % 251) as u8).collect();
        stream.write_all(&bytes).await?;
        stream.shutdown().await?;
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, bytes);
        Ok(())
    }

    async fn raw_peer_stream(
        client: &ClientTransport,
        client_conn: &quinn::Connection,
        server_conn: &quinn::Connection,
    ) -> Result<(BoxIo, quinn::SendStream, quinn::RecvStream)> {
        let mut stream = client.open_quic_stream(client_conn).await?;
        // QUIC does not announce an opened stream until data is sent.
        stream.write_all(b"hello").await?;
        let (send, mut recv) = server_conn.accept_bi().await?;
        let mut hello = [0; 5];
        recv.read_exact(&mut hello).await?;
        assert_eq!(&hello, b"hello");
        Ok((stream, send, recv))
    }

    // Both terminal records reach the real remote before this gate permits the
    // second flush to finish. The CLOSE branch starts its 250 ms deadline only
    // afterwards, so a current-thread test can join both carriers and inspect
    // the pools without racing that deadline or substituting a fake transport.
    struct CloseFlushBarrierIo {
        inner: Option<BoxIo>,
        flushes: usize,
        release: Pin<Box<dyn Future<Output = ()> + Send>>,
        dropped: CancellationToken,
    }

    impl CloseFlushBarrierIo {
        fn wrap(inner: BoxIo, release: CancellationToken) -> (BoxIo, CancellationToken) {
            let dropped = CancellationToken::new();
            (
                Box::new(Self {
                    inner: Some(inner),
                    flushes: 0,
                    release: Box::pin(release.cancelled_owned()),
                    dropped: dropped.clone(),
                }),
                dropped,
            )
        }
    }

    impl AsyncRead for CloseFlushBarrierIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(self.inner.as_mut().unwrap()).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CloseFlushBarrierIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(self.inner.as_mut().unwrap()).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            match Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            self.flushes = (self.flushes + 1).min(2);
            if self.flushes == 2 && self.release.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(self.inner.as_mut().unwrap()).poll_shutdown(cx)
        }
    }

    impl Drop for CloseFlushBarrierIo {
        fn drop(&mut self) {
            // Publish only after the actual MuxStream/QuicIo releases its count.
            drop(self.inner.take());
            self.dropped.cancel();
        }
    }

    async fn finished_close_peer(cfg: crate::core::CoreConfig) -> Result<Arc<crate::core::Peer>> {
        let (local, mut app) = io::duplex(16);
        let peer = crate::core::Peer::start_with_config(local, cfg);
        app.shutdown().await?;
        peer.deliver(0, b"done".to_vec(), true).await?;
        let mut response = Vec::new();
        app.read_to_end(&mut response).await?;
        assert_eq!(response, b"done");
        loop {
            let changed = peer.notify.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if peer.send.lock().await.fin && peer.received_ack().await.fin {
                break;
            }
            changed.await;
        }
        peer.apply_ack(wire::Ack { next: 0, fin: true }).await?;
        assert!(peer.is_finished().await);
        assert!(!peer.has_failed());
        assert!(!peer.cancel.is_cancelled());
        Ok(peer)
    }

    async fn expect_close_ack<R: AsyncRead + Unpin>(remote: &mut R) -> Result<()> {
        assert!(matches!(
            wire::expect(remote).await?,
            Frame::Ack(wire::Ack { next: 4, fin: true })
        ));
        assert!(matches!(wire::expect(remote).await?, Frame::Close));
        Ok(())
    }

    async fn finish_two_carriers_without_remote_eof<R0, R1>(
        carriers: [(BoxIo, PoolLoadGuard); 2],
        remote0: &mut R0,
        remote1: &mut R1,
    ) -> Result<[CancellationToken; 2]>
    where
        R0: AsyncRead + Unpin,
        R1: AsyncRead + Unpin,
    {
        let cfg = crate::core::CoreConfig {
            heartbeat_jitter_pct: 0,
            ..crate::core::CoreConfig::default()
        };
        let peer0 = finished_close_peer(cfg).await?;
        let peer1 = finished_close_peer(cfg).await?;
        let release = CancellationToken::new();
        let [(carrier0, load0), (carrier1, load1)] = carriers;
        let (carrier0, dropped0) = CloseFlushBarrierIo::wrap(carrier0, release.clone());
        let (carrier1, dropped1) = CloseFlushBarrierIo::wrap(carrier1, release.clone());
        let (commands0, commands_rx0) = tokio::sync::mpsc::channel(1);
        let (commands1, commands_rx1) = tokio::sync::mpsc::channel(1);
        commands0.send(Frame::Close).await?;
        commands1.send(Frame::Close).await?;
        let close_both = async {
            // Poll both real core futures together: after the flush gate opens,
            // neither has another suspension before returning and spawning drain.
            let (result0, result1) = tokio::join!(
                crate::core::run_carrier_with_config(
                    carrier0,
                    peer0.clone(),
                    39,
                    commands_rx0,
                    cfg,
                ),
                crate::core::run_carrier_with_config(
                    carrier1,
                    peer1.clone(),
                    40,
                    commands_rx1,
                    cfg,
                ),
            );
            result0?;
            result1?;
            drop((load0, load1));
            Ok::<_, anyhow::Error>(())
        };
        let observe_both = async {
            tokio::try_join!(expect_close_ack(remote0), expect_close_ack(remote1))?;
            release.cancel();
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(close_both, observe_both)?;
        assert_eq!(peer0.carrier_count.load(Ordering::Acquire), 0);
        assert_eq!(peer1.carrier_count.load(Ordering::Acquire), 0);
        assert!(!dropped0.is_cancelled());
        assert!(!dropped1.is_cancelled());
        // The successful carriers already returned; only their transport drains
        // remain. Stop each finished Peer's otherwise dormant failure watchdog.
        peer0.cancel.cancel();
        peer1.cancel.cancel();
        Ok([dropped0, dropped1])
    }

    async fn assert_ordinary_open_half_close_owns_logical_load(
        stream: BoxIo,
        mut remote: BoxIo,
        logical: Arc<PoolActivity>,
    ) -> Result<()> {
        assert_eq!(logical.active(), 1);
        let (mut reader, mut writer) = io::split(stream);
        writer.write_all(b"half-close request").await?;
        writer.shutdown().await?;
        assert_eq!(logical.active(), 1, "shutdown is only half-close");
        drop(writer);
        assert_eq!(logical.active(), 1, "the read half still owns IO");

        // Exceed MUX's duplex capacity to require the surviving read half to
        // consume the complete real transport response after write-half drop.
        let response: Vec<_> = (0..600_123).map(|i| (i % 251) as u8).collect();
        let serve = async {
            let mut request = Vec::new();
            remote.read_to_end(&mut request).await?;
            assert_eq!(request, b"half-close request");
            remote.write_all(&response).await?;
            remote.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let receive = async {
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await?;
            assert_eq!(received, response);
            assert_eq!(logical.active(), 1, "EOF does not drop IO");
            drop(reader);
            assert_eq!(logical.active(), 0);
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(serve, receive)?;
        Ok(())
    }

    #[tokio::test]
    async fn ordinary_mux_open_keeps_logical_load_until_both_split_halves_drop() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut cfg = fixture.client.clone();
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let mux_cfg = MuxConfig::default();
            let (client_io, server_io) = io::duplex(64 * 1024);
            let mux = MuxClient::start(Box::new(client_io), mux_cfg);
            let logical = PoolActivity::new();
            client.mux_pool.lock().unwrap().push(PooledMux {
                server: client.cfg.server.clone(),
                server_name: client.cfg.server_name.clone(),
                client: mux.clone(),
                activity: logical.clone(),
            });
            let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::channel(1);
            let server_task = tokio::spawn(crate::mux::MuxServer::serve(
                Box::new(server_io),
                mux_cfg,
                incoming_tx,
            ));
            let stream = client.open(Kind::Tcp).await?;
            let remote = incoming_rx
                .recv()
                .await
                .context("missing MUX counterpart")?;
            assert_eq!(mux.active_streams(), 1);
            assert_ordinary_open_half_close_owns_logical_load(stream, remote, logical.clone())
                .await?;
            assert_eq!(logical.active(), 0);
            assert_eq!(mux.active_streams(), 0);
            assert_eq!(client.mux_pool.lock().unwrap().len(), 1);
            client.close();
            server_task.abort();
            assert!(server_task.await.unwrap_err().is_cancelled());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn ordinary_quic_open_keeps_logical_load_until_both_split_halves_drop() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
            let mut cfg = fixture.client.clone();
            cfg.server = endpoint.local_addr()?.to_string();
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            let mut stream = client.open(Kind::Quic).await?;
            // Announce the real QUIC stream before taking its remote counterpart.
            stream.write_all(b"s").await?;
            let (send, mut recv) = server_conn.accept_bi().await?;
            let mut marker = [0; 1];
            recv.read_exact(&mut marker).await?;
            assert_eq!(&marker, b"s");
            let (physical, logical) = {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), 1);
                assert_eq!(pool[0].conn.stable_id(), client_conn.stable_id());
                (pool[0].active_streams.clone(), pool[0].activity.clone())
            };
            assert_eq!(physical.load(Ordering::Acquire), 1);
            assert_ordinary_open_half_close_owns_logical_load(
                stream,
                wrap_quic_io(send, recv),
                logical.clone(),
            )
            .await?;
            assert_eq!(logical.active(), 0);
            assert_eq!(physical.load(Ordering::Acquire), 0);
            assert_eq!(client.quic_pool.lock().unwrap().len(), 1);
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn idle_pools_expire_without_new_opens_and_keep_active_requests() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let mut cfg = fixture.client.clone();
            cfg.server = server.quic.as_ref().unwrap().local_addr()?.to_string();
            cfg.pool_max_idle_secs = 1;
            let client = ClientTransport::new(cfg)?;
            let (conn, _remote) = connect_quic(&client, &server).await?;
            let (io, _peer) = io::duplex(1024);
            let activity = PoolActivity::new();
            let held = PoolLoadGuard::new(activity.clone());
            client.mux_pool.lock().unwrap().push(PooledMux {
                server: client.cfg.server.clone(),
                server_name: client.cfg.server_name.clone(),
                client: MuxClient::start(Box::new(io), MuxConfig::default()),
                activity,
            });
            // No call to a take_pooled_* function may be required for eviction.
            while !client.quic_pool.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(conn.close_reason().is_none(), "raw owner was interrupted");
            assert_eq!(client.mux_pool.lock().unwrap().len(), 1);
            let released = Instant::now();
            drop(held);
            while !client.mux_pool.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(released.elapsed() >= Duration::from_secs(1));
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn receive_credit_exhaustion_preserves_the_pooled_carrier() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut cfg = fixture.client.clone();
            cfg.server = "localhost:443".into();
            let client = ClientTransport::new(cfg)?;
            let (io, _peer) = io::duplex(1024);
            let budget = crate::resources::MuxReceiveBudget::new(256 * 1024);
            let mux = MuxClient::start_with_receive_budget(
                Box::new(io),
                MuxConfig::default(),
                budget.clone(),
            );
            client.mux_pool.lock().unwrap().push(PooledMux {
                server: client.cfg.server.clone(),
                server_name: client.cfg.server_name.clone(),
                client: mux.clone(),
                activity: PoolActivity::new(),
            });
            let held = client.open(Kind::Tcp).await?;
            let error = client
                .open(Kind::Tcp)
                .await
                .err()
                .context("expected no receive credit")?;
            assert!(error.is::<MuxReceiveExhausted>());
            assert_eq!(budget.snapshot().rejected_streams, 1);
            assert_eq!(client.selection.lock().unwrap().samples[0], 1);
            assert!(client.server_addrs.is_empty());
            drop(held);
            let reopened = client.open(Kind::Tcp).await?;
            assert_eq!(mux.active_streams(), 1);
            drop(reopened);
            assert_eq!(budget.snapshot().reserved_window_bytes, 0);
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn failed_mux_open_releases_logical_reservation_and_preserves_hard_cap() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let mut cfg = fixture.client.clone();
            cfg.server = listener.local_addr()?.to_string();
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let (client_io, _peer_io) = io::duplex(1024);
            let mux = MuxClient::start(
                Box::new(client_io),
                MuxConfig {
                    max_streams: 1,
                    ..MuxConfig::default()
                },
            );
            // A full physical connection with no logical requests models terminal
            // drain. A zero logical load must not admit a second physical stream.
            let held = mux.open_stream().await?;
            let logical = PoolActivity::new();
            client.mux_pool.lock().unwrap().push(PooledMux {
                server: client.cfg.server.clone(),
                server_name: client.cfg.server_name.clone(),
                client: mux.clone(),
                activity: logical.clone(),
            });
            let hard_cap = mux
                .open_stream()
                .await
                .err()
                .context("physical cap was bypassed")?;
            assert!(hard_cap.to_string().contains("max mux streams reached"));
            assert_eq!(mux.active_streams(), 1);
            assert_eq!(logical.active(), 0);

            let connects = Arc::new(AtomicUsize::new(0));
            let accepted = connects.clone();
            let rejecting = tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::AcqRel);
                    drop(socket); // Fail the one pre-existing fresh TLS fallback.
                }
            });
            // Exercise ClientTransport's real failed-open/eviction scope rather
            // than manually dropping a synthetic guard in this test.
            assert!(client.open(Kind::Tcp).await.is_err());
            assert_eq!(logical.active(), 0, "failed selection leaked load");
            assert_eq!(
                mux.active_streams(),
                1,
                "the held physical owner must survive"
            );
            assert!(!mux.is_closed());
            assert!(client.mux_pool.lock().unwrap().is_empty());
            assert_eq!(connects.load(Ordering::Acquire), 1, "no additional retry");
            drop(held);
            assert_eq!(mux.active_streams(), 0);
            rejecting.abort();
            assert!(rejecting.await.unwrap_err().is_cancelled());
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn async_dns_resolves_all_localhost_forms() -> Result<()> {
        bounded(async {
            for host in ["127.0.0.1:0", "[::1]:0", "localhost:0"] {
                let addrs = resolve_all(host).await?;
                assert!(!addrs.is_empty());
                assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
                assert!(addrs.iter().all(|addr| addr.port() == 0));
                assert_eq!(resolve_async(host).await?, addrs[0]);
                if host != "localhost:0" {
                    assert_eq!(addrs, vec![host.parse::<SocketAddr>()?]);
                    assert_eq!(resolve_one(host)?, addrs[0]);
                }
            }
            assert!(resolve_all("missing-port").await.is_err());
            assert!(resolve_async("missing-port").await.is_err());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn client_construction_defers_dns_until_open() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut cfg = fixture.client.clone();
            cfg.server = "missing-port".into();
            let client = ClientTransport::new(cfg)?;
            assert_eq!(client.config().server, "missing-port");
            assert!(client.open(Kind::Tcp).await.is_err());
            assert!(client.open(Kind::Quic).await.is_err());
            assert!(client.open_quic_connection().await.is_err());
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn tcp_only_skips_quic_setup_and_rejects_dials_without_side_effects() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut cfg = fixture.client.clone();
            cfg.enable_quic = false;
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 60;
            cfg.server = "missing-port".into();
            let deny: SocketProtector = Arc::new(|_| panic!("unexpected socket on startup"));
            let client = ClientTransport::new_with_protector(cfg, Some(deny))?;
            assert!(client.quic.is_none());
            assert!(client.pool_reaper.is_some());
            assert_eq!(client.preferred_kind(), Kind::Tcp);

            // Disabled opens must fail before queuing, resolving or recording a failure.
            let _quic = client.quic_connect_slots.acquire().await?;
            let _udp = client
                .udp_connect_slots
                .acquire_many(MAX_POOLED_QUIC as u32)
                .await?;
            for error in [
                client.open(Kind::Quic).await.err(),
                client.open_raw(Kind::Quic).await.err(),
                client.open_quic_connection().await.err(),
                client.open_udp_connection().await.err(),
            ] {
                assert_eq!(
                    error.context("expected disabled QUIC")?.to_string(),
                    "QUIC transport disabled"
                );
            }
            assert!(!client.is_quic_in_cooldown());
            assert!(client.server_addrs.is_empty());
            assert_eq!(client.selection.lock().unwrap().samples, [0, 0]);
            client.close();
            Ok(())
        })
        .await
    }

    #[test]
    fn tcp_only_requires_a_runtime_only_for_pool_cleanup() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut cfg = fixture.client.clone();
        cfg.enable_quic = false;
        cfg.enable_mux = true;
        cfg.pool_max_idle_secs = 60;
        let error = ClientTransport::new(cfg.clone())
            .err()
            .context("expected runtime error")?;
        assert!(error.to_string().contains("connection pool cleanup"));
        cfg.enable_mux = false;
        let client = ClientTransport::new(cfg)?;
        assert!(client.pool_reaper.is_none());
        client.close();
        Ok(())
    }

    #[tokio::test]
    async fn tls_localhost_echo_and_address_fallback() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let tcp_acceptor = server.tcp.as_ref().context("TCP server disabled")?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let mut cfg = fixture.client.clone();
            cfg.enable_mux = false;
            cfg.enable_quic = false;
            cfg.server = format!("localhost:{}", listener.local_addr()?.port());
            let client = ClientTransport::new(cfg)?;
            let accept = async {
                let (socket, _) = listener.accept().await?;
                let tls = tcp_acceptor.accept(socket).await?;
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(wire::ALPN));
                echo(Box::new(tls)).await
            };
            let open = async { roundtrip(client.open(Kind::Tcp).await?).await };
            tokio::try_join!(open, accept)?;
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn tls_race_skips_a_tcp_listener_that_never_completes_tls() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let acceptor = server.tcp.as_ref().context("TCP disabled")?;
            let stalled = TcpListener::bind("127.0.0.1:0").await?;
            let healthy = TcpListener::bind("127.0.0.1:0").await?;
            let mut cfg = fixture.client.clone();
            cfg.enable_mux = false;
            cfg.server = healthy.local_addr()?.to_string();
            let client = ClientTransport::new(cfg)?;
            let addresses = [stalled.local_addr()?, healthy.local_addr()?];
            let blackhole = async {
                let (mut socket, _) = stalled.accept().await?;
                let mut hello = Vec::new();
                // Never respond to the TLS ClientHello. The losing socket must
                // reach EOF when a healthy, fully verified TLS attempt wins.
                socket.read_to_end(&mut hello).await?;
                ensure!(!hello.is_empty(), "no TLS handshake attempted");
                Ok::<_, anyhow::Error>(())
            };
            let serve = async {
                let (socket, _) = healthy.accept().await?;
                echo(Box::new(acceptor.accept(socket).await?)).await
            };
            let open = async {
                let tls =
                    crate::connect::race(&addresses, |addr| client.connect_tls_addr(addr)).await?;
                roundtrip(Box::new(tls)).await
            };
            timeout(Duration::from_secs(2), async {
                tokio::try_join!(blackhole, serve, open)
            })
            .await
            .context("TLS blackhole prevented the healthy address from winning")??;
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_open_echo_and_clean_close() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
            let client = fixture.client(endpoint.local_addr()?)?;
            assert!(client.quic_endpoints()?.v4.local_addr()?.is_ipv4());
            let accept = async {
                let incoming = endpoint.accept().await.context("QUIC endpoint closed")?;
                let conn = accept_quic_connection(incoming).await?;
                let stream = accept_quic_bi(&conn).await?.context("QUIC stream closed")?;
                echo(stream).await
            };
            let open = async { roundtrip(client.open(Kind::Quic).await?).await };
            tokio::try_join!(open, accept)?;
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_explicit_streams_and_datagrams_roundtrip() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
            let client = fixture.client(endpoint.local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            for _ in 0..2 {
                let accept = async {
                    let stream = accept_quic_bi(&server_conn)
                        .await?
                        .context("QUIC stream closed")?;
                    echo(stream).await
                };
                let open = async { roundtrip(client.open_quic_stream(&client_conn).await?).await };
                tokio::try_join!(open, accept)?;
            }
            client_conn.send_datagram(bytes::Bytes::from_static(b"ping"))?;
            assert_eq!(server_conn.read_datagram().await?.as_ref(), b"ping");
            server_conn.send_datagram(bytes::Bytes::from_static(b"pong"))?;
            assert_eq!(client_conn.read_datagram().await?.as_ref(), b"pong");
            client.close();
            assert!(matches!(
                client_conn.closed().await,
                quinn::ConnectionError::LocallyClosed
            ));
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_ipv6_dynamic_resolution_and_close_both_endpoints() -> Result<()> {
        bounded(async {
            // IPv6 is optional on hosts without an IPv6 loopback interface.
            if std::net::UdpSocket::bind("[::1]:0").is_err() {
                return Ok(());
            }
            let fixture = Fixture::new()?;
            let server_v4 = ServerTransport::new(&fixture.server)?;
            let mut server_cfg = fixture.server.clone();
            server_cfg.listen_quic = "[::1]:0".into();
            let server_v6 = ServerTransport::new(&server_cfg)?;
            let v4_addr = server_v4.quic.as_ref().context("v4 quic")?.local_addr()?;
            let v6_addr = server_v6.quic.as_ref().context("v6 quic")?.local_addr()?;
            let mut client = fixture.client(v4_addr)?;
            assert!(client
                .quic_endpoints()?
                .v6
                .as_ref()
                .context("IPv6 endpoint")?
                .local_addr()?
                .is_ipv6());
            let (conn_v4, _server_conn_v4) = connect_quic(&client, &server_v4).await?;
            Arc::make_mut(&mut client.cfg).server = v6_addr.to_string();
            let (conn_v6, server_conn) = connect_quic(&client, &server_v6).await?;
            assert!(conn_v6.remote_address().is_ipv6());
            let accept = async {
                echo(
                    accept_quic_bi(&server_conn)
                        .await?
                        .context("QUIC stream closed")?,
                )
                .await
            };
            let open = async { roundtrip(client.open_quic_stream(&conn_v6).await?).await };
            tokio::try_join!(open, accept)?;
            client.close();
            for conn in [conn_v4, conn_v6] {
                assert!(matches!(
                    conn.closed().await,
                    quinn::ConnectionError::LocallyClosed
                ));
            }
            client.quic_endpoints()?.v4.wait_idle().await;
            client
                .quic_endpoints()?
                .v6
                .as_ref()
                .context("IPv6 endpoint")?
                .wait_idle()
                .await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_missing_ipv6_endpoint_reports_clear_error() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut client = fixture.client("[::1]:1".parse()?)?;
            client.quic.as_mut().unwrap().v6 = None;
            let error = client.open_quic_connection().await.unwrap_err();
            assert!(error
                .to_string()
                .contains("no IPv6 QUIC endpoint available"));
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn accept_quic_bi_returns_none_for_graceful_close() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            server_conn.close(0u32.into(), b"done");
            assert!(accept_quic_bi(&server_conn).await?.is_none());
            assert!(matches!(
                client_conn.closed().await,
                quinn::ConnectionError::ApplicationClosed(_)
            ));
            assert!(accept_quic_bi(&client_conn).await?.is_none());
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_idle_timeout_is_configured_and_accept_reports_errors() -> Result<()> {
        bounded(async {
            let mut fixture = Fixture::new()?;
            fixture.server.quic_idle_timeout_secs = 1;
            fixture.server.quic_keepalive_secs = 0;
            fixture.client.quic_idle_timeout_secs = 1;
            fixture.client.quic_keepalive_secs = 0;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (_client_conn, server_conn) = connect_quic(&client, &server).await?;
            assert!(matches!(
                server_conn.closed().await,
                quinn::ConnectionError::TimedOut
            ));
            let error = accept_quic_bi(&server_conn)
                .await
                .err()
                .context("expected timeout")?;
            assert_eq!(error.to_string(), "accept QUIC bi-directional stream");
            assert!(matches!(
                error.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::TimedOut)
            ));
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_recv_reset_propagates_to_reader() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            let (mut stream, mut send, _recv) =
                raw_peer_stream(&client, &client_conn, &server_conn).await?;
            send.write_all(b"before reset").await?;
            let mut bytes = [0; 12];
            stream.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"before reset");
            send.reset(42u32.into())?;
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_send_stop_wakes_reader_and_fails_writes() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            let (mut stream, _send, mut recv) =
                raw_peer_stream(&client, &client_conn, &server_conn).await?;
            recv.stop(42u32.into())?;
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            assert!(stream.write_all(b"after stop").await.is_err());
            assert!(stream.flush().await.is_err());
            assert!(stream.shutdown().await.is_err());
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_unexpected_drop_resets_instead_of_finishing() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            let (stream, send, mut recv) =
                raw_peer_stream(&client, &client_conn, &server_conn).await?;
            drop(stream);
            assert!(matches!(
                recv.read(&mut [0; 1]).await,
                Err(quinn::ReadError::Reset(code)) if code == 0u32.into()
            ));
            assert_eq!(send.stopped().await?, Some(0u32.into()));
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_remote_fin_preserves_local_write_half() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let client = fixture.client(server.quic.as_ref().unwrap().local_addr()?)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            let (mut stream, mut send, mut recv) =
                raw_peer_stream(&client, &client_conn, &server_conn).await?;
            send.finish()?;
            assert_eq!(stream.read(&mut [0; 1]).await?, 0);
            stream.write_all(b"after remote FIN").await?;
            stream.shutdown().await?;
            drop(stream);
            assert_eq!(recv.read_to_end(1024).await?, b"after remote FIN");
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn invalid_quic_idle_timeout_is_rejected() -> Result<()> {
        let mut fixture = Fixture::new()?;
        assert!(build_quic_transport_config(30, 0, 4096, 8 << 20, 32 << 20, 16 << 20).is_ok());
        assert!(
            build_quic_transport_config(u64::MAX, 0, 4096, 8 << 20, 32 << 20, 16 << 20).is_err()
        );
        fixture.client.quic_idle_timeout_secs = u64::MAX;
        fixture.server.quic_idle_timeout_secs = u64::MAX;
        assert!(ClientTransport::new(fixture.client.clone()).is_err());
        assert!(ServerTransport::new(&fixture.server).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn server_transport_respects_enable_tcp_and_enable_quic_toggles() -> Result<()> {
        let mut fixture = Fixture::new()?;
        fixture.server.enable_quic = false;
        let tcp_only = ServerTransport::new(&fixture.server)?;
        assert!(tcp_only.tcp.is_some());
        assert!(tcp_only.quic.is_none());

        fixture.server.enable_quic = true;
        fixture.server.enable_tcp = false;
        let quic_only = ServerTransport::new(&fixture.server)?;
        assert!(quic_only.tcp.is_none());
        assert!(quic_only.quic.is_some());

        fixture.server.enable_quic = false;
        assert!(ServerTransport::new(&fixture.server).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn tcp_mux_pool_reuses_authenticated_connection_and_evicts_idle() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let acceptor = server.tcp.as_ref().unwrap().clone();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let token = fixture.server.token.clone();

            let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count_clone = accept_count.clone();
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        break;
                    };
                    count_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let acceptor = acceptor.clone();
                    let token = token.clone();
                    tokio::spawn(async move {
                        let tls = acceptor.accept(sock).await.unwrap();
                        let mut io: BoxIo = Box::new(tls);
                        let preface = wire::read_initial_preface(&mut io).await.unwrap();
                        let wire::InitialPreface::Mux(mux_open, version) = preface else {
                            panic!("expected MuxOpen");
                        };
                        assert!(wire::verify_mux_auth(&token, &mux_open));
                        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
                        let mux_cfg = MuxConfig {
                            wire_version: version,
                            ..MuxConfig::default()
                        };
                        let mux_task = tokio::spawn(crate::mux::serve_mux(io, mux_cfg, tx));
                        while let Some(stream) = rx.recv().await {
                            tokio::spawn(echo(stream));
                        }
                        let _ = mux_task.await;
                    });
                }
            });

            let mut cfg = fixture.client.clone();
            cfg.server = addr.to_string();
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;

            let s1 = client.open(Kind::Tcp).await?;
            let activity = client.mux_pool.lock().unwrap()[0].activity.clone();
            // Age the entry without a sleep while the first request owns it.
            activity.0.lock().unwrap().idle_since = Instant::now() - Duration::from_secs(120);
            let s2 = client.open(Kind::Tcp).await?;
            let before_release = Instant::now();
            tokio::try_join!(roundtrip(s1), roundtrip(s2))?;
            assert_eq!(accept_count.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(client.selection.lock().unwrap().samples[0], 2);
            assert!(activity.0.lock().unwrap().idle_since >= before_release);
            activity.0.lock().unwrap().idle_since = Instant::now() - Duration::from_secs(120);
            let s3 = client.open(Kind::Tcp).await?;
            roundtrip(s3).await?;
            assert_eq!(accept_count.load(std::sync::atomic::Ordering::Relaxed), 2);

            client.close();
            server_task.abort();
            Ok(())
        })
        .await
    }

    // Hold each handshake at the server until the next one arrives. The first
    // four must not depend on any earlier handshake completing.
    async fn unpooled_handshakes(kind: Kind) -> Result<()> {
        let fixture = Fixture::new()?;
        let server = ServerTransport::new(&fixture.server)?;
        let endpoint = server.quic.as_ref().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut cfg = fixture.client.clone();
        cfg.enable_mux = true;
        cfg.pool_max_idle_secs = 0;
        cfg.server = match kind {
            Kind::Tcp => listener.local_addr()?,
            Kind::Quic => endpoint.local_addr()?,
        }
        .to_string();
        let client = Arc::new(ClientTransport::new(cfg)?);
        let mut tcp = Vec::new();
        let mut quic = Vec::new();
        let mut accept = async || {
            match kind {
                Kind::Tcp => tcp.push(listener.accept().await?.0),
                Kind::Quic => quic.push(endpoint.accept().await.context("endpoint closed")?),
            }
            Ok::<_, anyhow::Error>(())
        };
        let dial = || {
            let client = client.clone();
            tokio::spawn(async move { client.open(kind).await })
        };
        let mut pending = Vec::new();
        for _ in 0..4 {
            pending.push(dial());
            timeout(Duration::from_secs(2), accept())
                .await
                .context("serialized handshake")??;
        }
        let queued = dial();
        assert!(timeout(Duration::from_millis(100), accept()).await.is_err());
        pending.pop().unwrap().abort();
        timeout(Duration::from_secs(2), accept())
            .await
            .context("leaked handshake slot")??;
        pending.push(queued);
        for task in pending {
            task.abort();
            assert!(task.await.err().is_some_and(|err| err.is_cancelled()));
        }
        assert!(!client.is_quic_in_cooldown());
        client.close();
        Ok(())
    }

    #[tokio::test]
    async fn unpooled_tcp_handshakes_are_bounded_and_cancel_safe() -> Result<()> {
        bounded(unpooled_handshakes(Kind::Tcp)).await
    }

    #[tokio::test]
    async fn unpooled_quic_handshakes_are_bounded_and_cancel_safe() -> Result<()> {
        bounded(unpooled_handshakes(Kind::Quic)).await
    }

    #[tokio::test]
    async fn unpooled_mux_keeps_response_after_request_half_close() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let acceptor = server.tcp.as_ref().unwrap().clone();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let token = fixture.server.token.clone();
            let accept_task = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(sock).await.unwrap();
                let mut io: BoxIo = Box::new(tls);
                let preface = wire::read_initial_preface(&mut io).await.unwrap();
                let wire::InitialPreface::Mux(mux_open, version) = preface else {
                    panic!("expected MuxOpen");
                };
                assert!(wire::verify_mux_auth(&token, &mux_open));
                let (tx, mut rx) = tokio::sync::mpsc::channel(4);
                let mux_cfg = MuxConfig {
                    wire_version: version,
                    ..MuxConfig::default()
                };
                let mux_task = tokio::spawn(crate::mux::serve_mux(io, mux_cfg, tx));
                while let Some(stream) = rx.recv().await {
                    tokio::spawn(echo(stream));
                }
                let _ = mux_task.await;
            });

            let mut cfg = fixture.client.clone();
            cfg.server = addr.to_string();
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 0;
            let client = ClientTransport::new(cfg)?;
            // pool_max_idle_secs=0 keeps no pooled MuxClient, so the returned
            // stream is the only owner the caller holds.
            let mut stream = client.open(Kind::Tcp).await?;
            stream.write_all(b"unpooled-request").await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            assert_eq!(response, b"unpooled-request");
            drop(stream);
            accept_task.await?;
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn quic_pool_reuses_connection_and_cooldown_blocks_immediate_retry() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().unwrap().clone();
            let conn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let conn_clone = conn_count.clone();
            let server_task = tokio::spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    conn_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::spawn(async move {
                        let conn = accept_quic_connection(incoming).await.unwrap();
                        while let Ok(Some(stream)) = accept_quic_bi(&conn).await {
                            tokio::spawn(echo(stream));
                        }
                    });
                }
            });

            let mut cfg = fixture.client.clone();
            cfg.server = server.quic.as_ref().unwrap().local_addr()?.to_string();
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let s1 = client.open(Kind::Quic).await?;
            let activity = client.quic_pool.lock().unwrap()[0].activity.clone();
            // Age the entry without a sleep while the first request owns it.
            activity.0.lock().unwrap().idle_since = Instant::now() - Duration::from_secs(120);
            let s2 = client.open(Kind::Quic).await?;
            let before_release = Instant::now();
            tokio::try_join!(roundtrip(s1), roundtrip(s2))?;
            assert_eq!(conn_count.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(client.selection.lock().unwrap().samples[1], 2);
            assert!(activity.0.lock().unwrap().idle_since >= before_release);
            assert!(client.take_pooled_quic_entry(true).is_some());
            activity.0.lock().unwrap().idle_since = Instant::now() - Duration::from_secs(120);
            assert!(client.take_pooled_quic_entry(true).is_none());
            client.close();
            server_task.abort();

            let mut v6_cfg = fixture.client.clone();
            v6_cfg.server = "[::1]:1".into();
            v6_cfg.quic_cooldown_secs = 30;
            let mut v6_client = ClientTransport::new(v6_cfg)?;
            v6_client.quic.as_mut().unwrap().v6 = None;
            assert!(v6_client.open_quic_connection().await.is_err());
            assert!(v6_client.is_quic_in_cooldown());
            let cooldown_err = v6_client.open_quic_connection().await.unwrap_err();
            assert!(cooldown_err.to_string().contains("cooldown"));
            v6_client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn tls_rejects_alpn_mismatch() -> Result<()> {
        bounded(async {
            let mut fixture = Fixture::new()?;
            fixture.server.tcp_alpn = vec!["http/1.1".into()];
            let server = ServerTransport::new(&fixture.server)?;
            let acceptor = server.tcp.as_ref().unwrap().clone();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;

            let accept_task = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let _ = acceptor.accept(sock).await;
            });

            let mut client_cfg = fixture.client.clone();
            client_cfg.server = addr.to_string();
            client_cfg.enable_mux = false;
            client_cfg.tcp_alpn = vec!["h2".into()];
            let client = ClientTransport::new(client_cfg)?;
            let err = client
                .open(Kind::Tcp)
                .await
                .err()
                .context("expected ALPN mismatch")?;
            assert!(
                err.to_string().contains("ALPN") || err.to_string().contains("alert"),
                "{err:#}"
            );
            client.close();
            let _ = accept_task.await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn evict_mux_removes_non_closed_client_when_open_stream_fails() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let client = ClientTransport::new(fixture.client.clone())?;

            let (c1, _s1) = io::duplex(1024);
            let (c2, _s2) = io::duplex(1024);
            let mux_cfg_full = MuxConfig {
                max_streams: 1,
                ..MuxConfig::default()
            };
            let mux_cfg_spare = MuxConfig {
                max_streams: 2,
                ..MuxConfig::default()
            };
            let mux1 = MuxClient::start(Box::new(c1), mux_cfg_full);
            let mux2 = MuxClient::start(Box::new(c2), mux_cfg_spare);
            let _held_stream1 = mux1.open_stream().await?;
            let _held_stream2 = mux2.open_stream().await?;

            {
                let mut pool = client.mux_pool.lock().unwrap();
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: mux2.clone(),
                    activity: PoolActivity::new(),
                });
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: mux1.clone(),
                    activity: PoolActivity::new(),
                });
            }

            let (taken, load) = client.take_pooled_mux().context("expected pooled mux")?;
            assert!(taken.ptr_eq(&mux1));
            assert!(!taken.is_closed());
            assert!(taken.open_stream().await.is_err());
            assert!(!taken.is_closed());

            client.evict_mux(&taken);
            drop(load);
            {
                let pool = client.mux_pool.lock().unwrap();
                assert_eq!(pool.len(), 1);
                assert!(pool[0].client.ptr_eq(&mux2));
            }
            let (next, _load) = client.take_pooled_mux().context("expected remaining mux")?;
            assert!(next.ptr_eq(&mux2));

            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn mux_pool_picks_least_loaded_and_scales_up_at_threshold() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let client = ClientTransport::new(fixture.client.clone())?;

            let mut clients = Vec::new();
            let mut requests = Vec::new();
            let mut held_streams = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..MAX_POOLED_MUX {
                let (c, s) = io::duplex(64 * 1024);
                peers.push(s);
                clients.push(MuxClient::start(Box::new(c), MuxConfig::default()));
                requests.push(PoolActivity::new());
            }

            // Single pooled mux stays reused below MUX_SCALE_UP_STREAMS active streams.
            {
                let mut pool = client.mux_pool.lock().unwrap();
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: clients[0].clone(),
                    activity: requests[0].clone(),
                });
            }
            for _ in 0..(MUX_SCALE_UP_STREAMS - 1) {
                let (taken, load) = client.take_pooled_mux().context("expected reuse")?;
                assert!(taken.ptr_eq(&clients[0]));
                held_streams.push(load.wrap(taken.open_stream().await?));
            }
            // One more stream hits the threshold (8 active); next call signals scale-up (None).
            let (taken, load) = client
                .take_pooled_mux()
                .context("expected 8th stream reuse")?;
            held_streams.push(load.wrap(taken.open_stream().await?));
            assert!(client.take_pooled_mux().is_none());

            // Adding a second idle connection causes least-loaded selection to pick it.
            {
                let mut pool = client.mux_pool.lock().unwrap();
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: clients[1].clone(),
                    activity: requests[1].clone(),
                });
            }
            let (picked, load) = client
                .take_pooled_mux()
                .context("expected least-loaded mux")?;
            assert!(picked.ptr_eq(&clients[1]));
            drop(load);

            // At MAX_POOLED_MUX all at >= threshold, pool stops scaling and reuses least-loaded.
            for (idx, pooled_client) in clients.iter().enumerate().take(MAX_POOLED_MUX).skip(1) {
                if idx >= 2 {
                    client.mux_pool.lock().unwrap().push(PooledMux {
                        server: fixture.client.server.clone(),
                        server_name: fixture.client.server_name.clone(),
                        client: pooled_client.clone(),
                        activity: requests[idx].clone(),
                    });
                }
                for _ in 0..MUX_SCALE_UP_STREAMS {
                    let load = PoolLoadGuard::new(requests[idx].clone());
                    held_streams.push(load.wrap(pooled_client.open_stream().await?));
                }
            }
            assert!(client.take_pooled_mux().is_some());

            drop(held_streams);
            drop(peers);
            client.close();
            Ok(())
        })
        .await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mux_pool_reuses_after_logical_close_while_transport_drains() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let mut cfg = fixture.client.clone();
            cfg.enable_mux = true;
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let mux_cfg = MuxConfig::default();
            assert_eq!(mux_cfg.max_streams, 256);
            assert_eq!(MAX_POOLED_MUX, 4);
            assert_eq!(MUX_SCALE_UP_STREAMS, 8);
            let (client_io, server_io) = io::duplex(64 * 1024);
            let mux = MuxClient::start(Box::new(client_io), mux_cfg);
            let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::channel(8);
            let server_task = tokio::spawn(crate::mux::MuxServer::serve(
                Box::new(server_io),
                mux_cfg,
                incoming_tx,
            ));
            let logical = PoolActivity::new();
            client.mux_pool.lock().unwrap().push(PooledMux {
                server: client.cfg.server.clone(),
                server_name: client.cfg.server_name.clone(),
                client: mux.clone(),
                activity: logical.clone(),
            });

            // Prebuild all eight real counterparts before starting either CLOSE.
            // Six stay open throughout; no handshakes consume the shutdown grace.
            let mut held = Vec::new();
            let mut remotes = Vec::new();
            for _ in 0..8 {
                held.push(client.open_carrier(Kind::Tcp).await?);
                remotes.push(
                    incoming_rx
                        .recv()
                        .await
                        .context("missing mux counterpart")?,
                );
            }
            assert_eq!(mux.active_streams(), 8);
            assert_eq!(logical.active(), 8);
            assert_eq!(client.mux_pool.lock().unwrap().len(), 1);
            assert!(client.take_pooled_mux().is_none());
            let carrier1 = held.pop().unwrap();
            let carrier0 = held.pop().unwrap();
            let remote1 = remotes.pop().unwrap();
            let remote0 = remotes.pop().unwrap();
            let (mut remote_read0, mut held_remote_write0) = io::split(remote0);
            let (mut remote_read1, mut held_remote_write1) = io::split(remote1);
            let dropped = finish_two_carriers_without_remote_eof(
                [carrier0, carrier1],
                &mut remote_read0,
                &mut remote_read1,
            )
            .await?;

            // No await between carrier completion and this snapshot: the remote
            // writers are still held, and spawned drains cannot expire first.
            assert_eq!(held.len(), 6);
            assert_eq!(
                mux.active_streams(),
                8,
                "physical streams must remain counted"
            );
            assert_eq!(client.mux_pool.lock().unwrap().len(), 1);
            assert_eq!(logical.active(), 6);
            let reuse_while_draining = client.take_pooled_mux().map(|(mux, load)| {
                drop(load);
                mux
            });

            // Ownership control: real remote EOF releases the transport owners,
            // and only then must physical count fall to six and selection reuse.
            held_remote_write0.shutdown().await?;
            held_remote_write1.shutdown().await?;
            tokio::join!(dropped[0].cancelled(), dropped[1].cancelled());
            assert_eq!(mux.active_streams(), 6);
            assert_eq!(logical.active(), 6);
            let (reuse_after_eof, load) =
                client.take_pooled_mux().context("reuse after drain EOF")?;
            assert!(reuse_after_eof.ptr_eq(&mux));
            drop(load);
            drop((held, remotes, remote_read0, remote_read1));
            client.close();
            server_task.abort();
            assert!(server_task.await.unwrap_err().is_cancelled());

            // The same connection serves six live requests while the two completed
            // carriers retain their physical owners only for terminal IO drain.
            assert!(
                reuse_while_draining.is_some(),
                "two logically finished CLOSE carriers still force mux pool scale-up: \
                 six live requests, eight physical streams, one pooled connection"
            );
            Ok(())
        })
        .await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn quic_pool_reuses_after_logical_close_while_transport_drains() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
            let mut cfg = fixture.client.clone();
            cfg.server = endpoint.local_addr()?.to_string();
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg)?;
            let (client_conn, server_conn) = connect_quic(&client, &server).await?;
            assert_eq!(MAX_POOLED_QUIC, 4);
            assert_eq!(QUIC_SCALE_UP_STREAMS, 8);

            let mut held = Vec::new();
            let mut remotes = Vec::new();
            for _ in 0..8 {
                let (mut stream, load) = client.open_carrier(Kind::Quic).await?;
                // A real byte announces each QUIC stream; consume it before core.
                stream.write_all(b"s").await?;
                let (send, mut recv) = server_conn.accept_bi().await?;
                let mut marker = [0];
                recv.read_exact(&mut marker).await?;
                assert_eq!(&marker, b"s");
                held.push((stream, load));
                remotes.push((send, recv));
            }
            let (physical, logical) = {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), 1);
                assert_eq!(pool[0].conn.stable_id(), client_conn.stable_id());
                (pool[0].active_streams.clone(), pool[0].activity.clone())
            };
            assert_eq!(physical.load(Ordering::Acquire), 8);
            assert_eq!(logical.active(), 8);
            assert!(client.take_pooled_quic_entry(false).is_none());
            let carrier1 = held.pop().unwrap();
            let carrier0 = held.pop().unwrap();
            let (mut held_remote_write1, mut remote_read1) = remotes.pop().unwrap();
            let (mut held_remote_write0, mut remote_read0) = remotes.pop().unwrap();
            let dropped = finish_two_carriers_without_remote_eof(
                [carrier0, carrier1],
                &mut remote_read0,
                &mut remote_read1,
            )
            .await?;

            assert_eq!(held.len(), 6);
            assert_eq!(
                physical.load(Ordering::Acquire),
                8,
                "physical QUIC permits must remain counted during transport drain"
            );
            assert_eq!(client.quic_pool.lock().unwrap().len(), 1);
            assert_eq!(logical.active(), 6);
            let reuse_while_draining = client.take_pooled_quic_entry(false);
            assert_eq!(physical.load(Ordering::Acquire), 8);

            // A raw SendStream is deliberately retained without finish()/drop()
            // until after the snapshot; reading ACK/CLOSE cannot manufacture EOF.
            held_remote_write0.finish()?;
            held_remote_write1.finish()?;
            tokio::join!(dropped[0].cancelled(), dropped[1].cancelled());
            assert_eq!(physical.load(Ordering::Acquire), 6);
            assert_eq!(logical.active(), 6);
            let (reused, permit) = client
                .take_pooled_quic_entry(false)
                .context("reuse after QUIC drain EOF")?;
            assert_eq!(reused.stable_id(), client_conn.stable_id());
            drop(permit);
            assert_eq!(physical.load(Ordering::Acquire), 6);
            drop((held, remotes, remote_read0, remote_read1));
            client.close();

            assert!(
                reuse_while_draining.is_some(),
                "two logically finished CLOSE carriers still force QUIC pool scale-up: \
                 six live requests, eight physical permits, one pooled connection"
            );
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn bare_ip_server_name_supports_tls_and_quic_with_pinned_cert() -> Result<()> {
        bounded(async {
            crate::init_crypto();
            let dir = std::env::temp_dir().join(format!(
                "otter-bare-ip-test-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            crate::config::setup_server(&dir, "127.0.0.1", "127.0.0.1:0")?;
            let client_path = dir.join("client.toml");
            crate::config::import_invitation(&dir.join("invitation.json"), &client_path)?;
            let mut server_cfg = crate::config::load_server(&dir.join("server.toml"))?;
            server_cfg.listen_tcp = "127.0.0.1:0".into();
            server_cfg.listen_quic = "127.0.0.1:0".into();
            let server = ServerTransport::new(&server_cfg)?;
            let tcp_acceptor = server.tcp.as_ref().unwrap().clone();
            let quic_endpoint = server.quic.as_ref().unwrap().clone();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let tcp_addr = listener.local_addr()?;
            let quic_addr = quic_endpoint.local_addr()?;

            let mut tcp_cfg = crate::config::load_client(&client_path)?;
            assert_eq!(tcp_cfg.server_name, "127.0.0.1");
            tcp_cfg.server = tcp_addr.to_string();
            tcp_cfg.enable_mux = false;
            let tcp_client = ClientTransport::new(tcp_cfg)?;
            let tcp_accept = async {
                let (sock, _) = listener.accept().await?;
                let tls = tcp_acceptor.accept(sock).await?;
                echo(Box::new(tls)).await
            };
            tokio::try_join!(
                async { roundtrip(tcp_client.open(Kind::Tcp).await?).await },
                tcp_accept
            )?;
            tcp_client.close();

            let mut quic_cfg = crate::config::load_client(&client_path)?;
            quic_cfg.server = quic_addr.to_string();
            let quic_client = ClientTransport::new(quic_cfg)?;
            let quic_accept = async {
                let incoming = quic_endpoint
                    .accept()
                    .await
                    .context("QUIC endpoint closed")?;
                let conn = accept_quic_connection(incoming).await?;
                let stream = accept_quic_bi(&conn).await?.context("QUIC stream closed")?;
                echo(stream).await
            };
            tokio::try_join!(
                async { roundtrip(quic_client.open(Kind::Quic).await?).await },
                quic_accept
            )?;
            quic_client.close();
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn open_deadlines_count_once_and_cooldown_skips_do_not_count() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut cfg = fixture.client.clone();
        cfg.enable_tcp = true;
        cfg.enable_quic = true;
        cfg.prefer_quic = true;
        cfg.enable_mux = true;
        cfg.pool_max_idle_secs = 60;
        cfg.quic_cooldown_secs = 30;
        let client = ClientTransport::new(cfg)?;
        assert_eq!(client.preferred_kind(), Kind::Quic);
        // Force each open to wait for a slot without touching the network.
        let _tcp = client.mux_connect_slots.acquire().await?;
        let quic = client.quic_connect_slots.acquire().await?;
        for kind in [Kind::Tcp, Kind::Quic] {
            assert!(client
                .time_open(kind, Duration::ZERO, client.open(kind))
                .await
                .is_err());
        }
        drop(quic);
        assert_eq!(client.preferred_kind(), Kind::Tcp);
        let skipped = client
            .time_open(Kind::Quic, Duration::from_secs(1), client.open(Kind::Quic))
            .await?;
        assert!(matches!(skipped, Err(err) if err.is::<QuicCooldown>()));
        let scores = client.selection.lock().unwrap();
        assert_eq!(scores.samples, [1, 1]);
        assert_eq!(scores.latency_ms, [4000.0, 4000.0]);
        Ok(())
    }

    #[tokio::test]
    async fn silent_udp_blackhole_times_out_quickly_and_trips_quic_cooldown() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let addr = blackhole.local_addr()?;
            let mut cfg = fixture.client.clone();
            cfg.server = addr.to_string();
            cfg.quic_idle_timeout_secs = 2;
            cfg.quic_keepalive_secs = 1;
            cfg.quic_cooldown_secs = 30;
            let client = ClientTransport::new(cfg)?;
            let started = Instant::now();
            let err = client.open_quic_connection().await.unwrap_err();
            assert!(
                err.to_string().contains("timeout") || err.to_string().contains("QUIC"),
                "{err:#}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "blackhole timeout took too long: {:?}",
                started.elapsed()
            );
            assert!(client.is_quic_in_cooldown());
            drop(blackhole);
            client.close();
            Ok(())
        })
        .await
    }

    #[test]
    fn bind_tuned_udp_socket_enlarges_buffers_for_ipv4_and_ipv6() -> Result<()> {
        use socket2::SockRef;

        let baseline_v4 = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let base_v4_ref = SockRef::from(&baseline_v4);
        let base_recv = base_v4_ref.recv_buffer_size()?;
        let base_send = base_v4_ref.send_buffer_size()?;

        let tuned_v4 = bind_tuned_udp_socket("127.0.0.1:0".parse()?, false, None)?;
        let tuned_v4_ref = SockRef::from(&tuned_v4);
        let tuned_recv = tuned_v4_ref.recv_buffer_size()?;
        let tuned_send = tuned_v4_ref.send_buffer_size()?;
        assert!(tuned_v4.local_addr()?.is_ipv4());
        assert!(
            tuned_recv >= base_recv,
            "tuned IPv4 recv buffer {tuned_recv} smaller than default {base_recv}"
        );
        assert!(
            tuned_send >= base_send,
            "tuned IPv4 send buffer {tuned_send} smaller than default {base_send}"
        );
        if base_v4_ref.set_recv_buffer_size(1024 * 1024).is_ok() {
            let probe_recv = base_v4_ref.recv_buffer_size()?;
            assert!(
                tuned_recv >= probe_recv.min(512 * 1024).max(base_recv),
                "tuned IPv4 recv buffer {tuned_recv} below probed target {probe_recv}"
            );
        }
        if base_v4_ref.set_send_buffer_size(1024 * 1024).is_ok() {
            let probe_send = base_v4_ref.send_buffer_size()?;
            assert!(
                tuned_send >= probe_send.min(512 * 1024).max(base_send),
                "tuned IPv4 send buffer {tuned_send} below probed target {probe_send}"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                tuned_recv >= 512 * 1024 && tuned_send >= 512 * 1024,
                "expected >= 512 KiB UDP buffers on macOS, got recv={tuned_recv}, send={tuned_send}"
            );
        }

        if let Ok(baseline_v6) = std::net::UdpSocket::bind("[::1]:0") {
            let base_v6_ref = SockRef::from(&baseline_v6);
            let base_v6_recv = base_v6_ref.recv_buffer_size()?;
            let base_v6_send = base_v6_ref.send_buffer_size()?;

            let tuned_v6 = bind_tuned_udp_socket("[::1]:0".parse()?, true, None)?;
            let tuned_v6_ref = SockRef::from(&tuned_v6);
            assert!(tuned_v6.local_addr()?.is_ipv6());
            assert!(tuned_v6_ref.only_v6()?);
            assert!(tuned_v6_ref.recv_buffer_size()? >= base_v6_recv);
            assert!(tuned_v6_ref.send_buffer_size()? >= base_v6_send);

            let dual_v6 = bind_tuned_udp_socket("[::1]:0".parse()?, false, None)?;
            assert!(dual_v6.local_addr()?.is_ipv6());
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quic_pool_scales_balances_caps_and_tracks_permits() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server
                .quic
                .as_ref()
                .context("QUIC server disabled")?
                .clone();
            let server_addr = endpoint.local_addr()?;

            let conn_count = Arc::new(AtomicUsize::new(0));
            let conn_clone = conn_count.clone();
            let server_task = tokio::spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    conn_clone.fetch_add(1, Ordering::AcqRel);
                    tokio::spawn(async move {
                        if let Ok(conn) = accept_quic_connection(incoming).await {
                            while let Ok(Some(stream)) = accept_quic_bi(&conn).await {
                                tokio::spawn(echo(stream));
                            }
                        }
                    });
                }
            });

            let mut cfg = fixture.client.clone();
            cfg.server = server_addr.to_string();
            cfg.pool_max_idle_secs = 60;
            let client = ClientTransport::new(cfg.clone())?;

            // Reuses a single connection below QUIC_SCALE_UP_STREAMS.
            let mut group_a = Vec::new();
            for expected in 1..=QUIC_SCALE_UP_STREAMS {
                group_a.push(client.open_quic_bi_guarded().await?);
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), 1);
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), expected);
            }
            assert_eq!(conn_count.load(Ordering::Acquire), 1);

            // Scales out to a 2nd connection once conn 0 reaches QUIC_SCALE_UP_STREAMS.
            let fifth = client.open_quic_bi_guarded().await?;
            assert_eq!(conn_count.load(Ordering::Acquire), 2);
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), 2);
                assert_eq!(
                    pool[0].active_streams.load(Ordering::Acquire),
                    QUIC_SCALE_UP_STREAMS
                );
                assert_eq!(pool[1].active_streams.load(Ordering::Acquire), 1);
            }

            // Dropping permits decrements active_streams and least-loaded selection balances across entries.
            group_a.truncate(2);
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), 2);
                assert_eq!(pool[1].active_streams.load(Ordering::Acquire), 1);
            }
            let sixth = client.open_quic_bi_guarded().await?;
            assert_eq!(conn_count.load(Ordering::Acquire), 2);
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), 2);
                assert_eq!(pool[1].active_streams.load(Ordering::Acquire), 2);
            }
            drop(group_a);
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), 0);
                assert_eq!(pool[1].active_streams.load(Ordering::Acquire), 2);
            }
            let seventh = client.open_quic_bi_guarded().await?;
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), 1);
                assert_eq!(pool[1].active_streams.load(Ordering::Acquire), 2);
            }
            drop((fifth, sixth, seventh));
            {
                let pool = client.quic_pool.lock().unwrap();
                assert!(pool
                    .iter()
                    .all(|entry| entry.active_streams.load(Ordering::Acquire) == 0));
            }

            // Caps at MAX_POOLED_QUIC and spreads extra load evenly.
            let total_held = MAX_POOLED_QUIC * (QUIC_SCALE_UP_STREAMS + 1);
            let mut all_held = Vec::with_capacity(total_held);
            for _ in 0..total_held {
                all_held.push(client.open_quic_bi_guarded().await?);
            }
            assert_eq!(conn_count.load(Ordering::Acquire), MAX_POOLED_QUIC);
            {
                let pool = client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), MAX_POOLED_QUIC);
                for entry in pool.iter() {
                    assert_eq!(
                        entry.active_streams.load(Ordering::Acquire),
                        QUIC_SCALE_UP_STREAMS + 1
                    );
                }
            }
            drop(all_held);
            {
                let pool = client.quic_pool.lock().unwrap();
                for entry in pool.iter() {
                    assert_eq!(entry.active_streams.load(Ordering::Acquire), 0);
                }
            }
            client.close();

            // Concurrent ClientTransport::open(Kind::Quic) balances across 2 connections without races
            // and tracks permit lifetimes through QuicIo.
            conn_count.store(0, Ordering::Release);
            let concurrent_client = Arc::new(ClientTransport::new(cfg)?);
            let target_streams = QUIC_SCALE_UP_STREAMS * 2;
            let mut tasks = Vec::with_capacity(target_streams);
            for _ in 0..target_streams {
                let c = concurrent_client.clone();
                tasks.push(tokio::spawn(async move { c.open(Kind::Quic).await }));
            }
            let mut io_streams = Vec::with_capacity(target_streams);
            for task in tasks {
                io_streams.push(task.await??);
            }
            assert_eq!(conn_count.load(Ordering::Acquire), 2);
            {
                let pool = concurrent_client.quic_pool.lock().unwrap();
                assert_eq!(pool.len(), 2);
                let counts: Vec<_> = pool
                    .iter()
                    .map(|entry| entry.active_streams.load(Ordering::Acquire))
                    .collect();
                assert_eq!(counts, vec![QUIC_SCALE_UP_STREAMS, QUIC_SCALE_UP_STREAMS]);
            }

            drop(io_streams);
            {
                let pool = concurrent_client.quic_pool.lock().unwrap();
                assert!(pool
                    .iter()
                    .all(|entry| entry.active_streams.load(Ordering::Acquire) == 0));
            }

            // open_quic_connection() reuses pooled connection without leaking active_streams.
            let _conn = concurrent_client.open_quic_connection().await?;
            assert_eq!(conn_count.load(Ordering::Acquire), 2);
            {
                let pool = concurrent_client.quic_pool.lock().unwrap();
                assert!(pool
                    .iter()
                    .all(|entry| entry.active_streams.load(Ordering::Acquire) == 0));
            }

            concurrent_client.close();
            server_task.abort();
            Ok(())
        })
        .await
    }

    #[test]
    fn quic_window_constants_stay_below_assembler_gap_limits() {
        // At the minimum 1200 B QUIC MTU (~1150 B STREAM payload), both profiles
        // fit below the patched assembler bounds even with 50% alternating loss.
        const MIN_FULL_STREAM_PAYLOAD: u32 = 1150;
        const PATCHED_QUINN_COMPACT_THRESHOLD: u32 = 16384;
        const PATCHED_QUINN_MAX_CHUNKS: u32 = 8192;

        for profile in [
            crate::config::QuicWindowProfile::Default,
            crate::config::QuicWindowProfile::High,
        ] {
            let (stream, receive, send) = profile.windows();
            assert!(stream / MIN_FULL_STREAM_PAYLOAD < PATCHED_QUINN_COMPACT_THRESHOLD);
            assert!(stream / (2 * MIN_FULL_STREAM_PAYLOAD) < PATCHED_QUINN_MAX_CHUNKS);
            assert!(receive >= stream * 4);
            assert!(send >= u64::from(stream));
            assert!(QUIC_BBR_INITIAL_WINDOW <= u64::from(stream));
        }
    }

    #[test]
    fn quic_window_profiles_build_client_and_server_transport_configs() -> Result<()> {
        let mut fixture = Fixture::new()?;
        for (stream, receive, send) in [
            (8 << 20, 32 << 20, 16 << 20),
            (16 << 20, 64 << 20, 32 << 20),
            // A send window below the usual BBR initial window exercises the clamp.
            (256 << 10, 1 << 20, 256 << 10),
        ] {
            fixture.client.quic_stream_receive_window_bytes = stream;
            fixture.client.quic_receive_window_bytes = receive;
            fixture.client.quic_send_window_bytes = send;
            fixture.server.quic_stream_receive_window_bytes = stream;
            fixture.server.quic_receive_window_bytes = receive;
            fixture.server.quic_send_window_bytes = send;
            fixture.client.validate()?;
            fixture.server.validate()?;
            let client_transport = build_quic_transport_config(
                fixture.client.quic_idle_timeout_secs,
                fixture.client.quic_keepalive_secs,
                fixture.client.quic_datagram_buffer_bytes,
                fixture.client.quic_stream_receive_window_bytes,
                fixture.client.quic_receive_window_bytes,
                fixture.client.quic_send_window_bytes,
            )?;
            let server_transport = build_quic_transport_config(
                fixture.server.quic_idle_timeout_secs,
                fixture.server.quic_keepalive_secs,
                fixture.server.quic_datagram_buffer_bytes,
                fixture.server.quic_stream_receive_window_bytes,
                fixture.server.quic_receive_window_bytes,
                fixture.server.quic_send_window_bytes,
            )?;
            // Quinn exposes these settings through Debug rather than public getters.
            for transport in [client_transport, server_transport] {
                let settings = format!("{transport:?}");
                assert!(settings.contains(&format!("stream_receive_window: {stream}")));
                assert!(settings.contains(&format!("receive_window: {receive}")));
                assert!(settings.contains(&format!("send_window: {send}")));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolve_all_fast_paths_bare_ip_v4_and_v6() -> Result<()> {
        for raw in [
            "127.0.0.1:443",
            "203.0.113.10:8443",
            "[::1]:443",
            "[2001:db8::1]:9443",
        ] {
            let expected: SocketAddr = raw.parse()?;
            assert_eq!(resolve_all(raw).await?, vec![expected]);
            assert_eq!(resolve_async(raw).await?, expected);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn protect_raw_fd_invokes_callback_and_rejects_false() -> Result<()> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_ok = seen.clone();
        let allow: SocketProtector = Arc::new(move |fd| {
            seen_ok.lock().unwrap().push(fd);
            true
        });
        protect_raw_fd(17, None, "UDP")?;
        protect_raw_fd(17, Some(&allow), "UDP")?;
        assert_eq!(*seen.lock().unwrap(), vec![17]);

        let deny: SocketProtector = Arc::new(|_| false);
        let err = protect_raw_fd(23, Some(&deny), "TCP").unwrap_err();
        assert!(
            err.to_string()
                .contains("VpnService protect rejected outbound TCP socket fd 23"),
            "{err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn client_transport_loads_in_memory_cert_der_without_cert_file() -> Result<()> {
        bounded(async {
            crate::init_crypto();
            let key = rcgen::KeyPair::generate()?;
            let cert =
                rcgen::CertificateParams::new(vec!["127.0.0.1".into()])?.self_signed(&key)?;
            let inv = crate::config::Invitation {
                name: None,
                server: "127.0.0.1:443".into(),
                server_name: "127.0.0.1".into(),
                token: "in-memory-token-012345".into(),
                certificate: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD_NO_PAD,
                    cert.der().as_ref(),
                ),
                enable_quic: true,
                wire_version: None,
            };
            let cfg = ClientConfig::from_invitation(inv)?;
            assert!(cfg.cert_file.as_os_str().is_empty());
            assert!(cfg.cert_der.is_some());
            let transport = ClientTransport::new(cfg)?;
            transport.close();
            Ok(())
        })
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_protector_invoked_on_quic_udp_and_rejects_when_false() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;

            // Accepting protector records all protected UDP socket fds (>= 0).
            let protected = Arc::new(Mutex::new(Vec::new()));
            let protected_clone = protected.clone();
            let allow: SocketProtector = Arc::new(move |fd| {
                protected_clone.lock().unwrap().push(fd);
                true
            });
            let transport =
                ClientTransport::new_with_protector(fixture.client.clone(), Some(allow))?;
            {
                let fds = protected.lock().unwrap();
                assert!(
                    !fds.is_empty(),
                    "expected UDP socket protector to be called"
                );
                assert!(fds.iter().all(|&fd| fd >= 0));
            }
            transport.close();

            // Rejecting protector fails UDP endpoint creation immediately.
            let deny: SocketProtector = Arc::new(|_| false);
            let err = match ClientTransport::new_with_protector(fixture.client.clone(), Some(deny))
            {
                Ok(_) => anyhow::bail!("expected UDP protector rejection"),
                Err(err) => err,
            };
            assert!(
                err.to_string()
                    .contains("VpnService protect rejected outbound UDP socket fd"),
                "{err:#}"
            );

            // Rejecting only the IPv6 socket leaves IPv4 available.
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_clone = calls.clone();
            let v4_only: SocketProtector =
                Arc::new(move |_| calls_clone.fetch_add(1, Ordering::AcqRel) == 0);
            let transport =
                ClientTransport::new_with_protector(fixture.client.clone(), Some(v4_only))?;
            assert!(transport.quic_endpoints()?.v6.is_none());
            assert!(calls.load(Ordering::Acquire) >= 1);
            transport.close();
            Ok(())
        })
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_protector_blocks_outbound_tcp_before_connect() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;

            let allow_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let protected_fds = Arc::new(Mutex::new(Vec::new()));
            let flag_clone = allow_flag.clone();
            let fds_clone = protected_fds.clone();
            let protector: SocketProtector = Arc::new(move |fd| {
                fds_clone.lock().unwrap().push(fd);
                flag_clone.load(Ordering::Acquire)
            });

            let mut cfg = fixture.client.clone();
            cfg.server = addr.to_string();
            cfg.enable_mux = false;
            let client = ClientTransport::new_with_protector(cfg, Some(protector))?;
            let udp_calls = protected_fds.lock().unwrap().len();
            assert!(udp_calls >= 1);

            // Reject outbound TCP socket before connect(): listener must never see a connection.
            allow_flag.store(false, Ordering::Release);
            let err = match client.open(Kind::Tcp).await {
                Ok(_) => anyhow::bail!("expected TCP protector rejection"),
                Err(err) => err,
            };
            assert!(
                err.to_string()
                    .contains("VpnService protect rejected outbound TCP socket fd"),
                "{err:#}"
            );
            assert!(
                protected_fds.lock().unwrap().len() > udp_calls,
                "expected protector to be invoked on outbound TCP socket"
            );
            assert!(
                timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err(),
                "outbound TCP connect occurred despite protector returning false"
            );
            client.close();
            Ok(())
        })
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_protector_invoked_on_outbound_tcp_connect_and_tls() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let tcp_acceptor = server.tcp.as_ref().context("TCP server disabled")?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;

            let protected_fds = Arc::new(Mutex::new(Vec::new()));
            let fds_clone = protected_fds.clone();
            let protector: SocketProtector = Arc::new(move |fd| {
                fds_clone.lock().unwrap().push(fd);
                true
            });

            let mut cfg = fixture.client.clone();
            cfg.server = addr.to_string();
            cfg.enable_mux = false;
            let client = ClientTransport::new_with_protector(cfg, Some(protector))?;
            let before_tcp = protected_fds.lock().unwrap().len();
            assert!(before_tcp >= 1);

            let accept = async {
                let (socket, _) = listener.accept().await?;
                let tls = tcp_acceptor.accept(socket).await?;
                echo(Box::new(tls)).await
            };
            let open = async { roundtrip(client.open(Kind::Tcp).await?).await };
            tokio::try_join!(open, accept)?;
            assert!(
                protected_fds.lock().unwrap().len() > before_tcp,
                "expected protector to be invoked on successful TCP connect"
            );
            client.close();
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod carrier_selection_tests {
    use super::*;
    #[test]
    fn switch_wins_when_the_probe_is_due_in_the_same_round() {
        for prefer_quic in [true, false] {
            let mut selection = CarrierSelection::new(prefer_quic);
            let old = selection.preferred;
            let new = if prefer_quic { Kind::Tcp } else { Kind::Quic };
            for _ in 0..3 {
                selection.record(old, Duration::from_millis(100), true);
                selection.record(new, Duration::from_millis(10), true);
            }
            let start = Instant::now();
            selection.changed = start;
            selection.probed = start;
            let due = start + Duration::from_secs(30);
            assert_eq!(selection.choose(due - Duration::from_nanos(1)), old);
            assert_eq!(selection.choose(due), new);
            assert_eq!(selection.choose(due), new);
            assert_eq!(selection.choose(due + Duration::from_secs(30)), old);
            assert_eq!(selection.choose(due + Duration::from_secs(30)), new);
        }
    }

    #[test]
    fn measured_advantage_requires_samples_dwell_and_hysteresis() {
        let mut selection = CarrierSelection::new(true);
        for _ in 0..3 {
            selection.record(Kind::Tcp, Duration::from_millis(10), true);
            selection.record(Kind::Quic, Duration::from_millis(100), true);
        }
        let now = Instant::now();
        assert_eq!(selection.choose(now), Kind::Quic);
        selection.changed = now - Duration::from_secs(31);
        assert_eq!(selection.choose(now), Kind::Tcp);
        // A small advantage must not reverse preference after dwell.
        selection.latency_ms = [100.0, 80.0];
        selection.changed = now - Duration::from_secs(31);
        assert_eq!(selection.choose(now), Kind::Tcp);
    }
    #[test]
    fn probes_are_rate_limited_and_stale_evidence_does_not_switch() {
        let mut selection = CarrierSelection::new(true);
        let now = Instant::now();
        selection.probed = now - Duration::from_secs(31);
        assert_eq!(selection.choose(now), Kind::Tcp);
        assert_eq!(selection.choose(now), Kind::Quic);
        selection.samples = [10, 10];
        selection.latency_ms = [1.0, 1000.0];
        selection.last = [Some(now - Duration::from_secs(121)); 2];
        selection.changed = now - Duration::from_secs(31);
        assert_eq!(selection.choose(now), Kind::Quic);
        selection.record(Kind::Tcp, Duration::from_millis(2), true);
        assert_eq!(selection.samples[0], 1);
    }

    #[test]
    fn transport_counter_snapshot_reports_each_counter_independently() {
        let counters = TransportCounters::default();
        counters.dns_lookups.fetch_add(2, Ordering::Relaxed);
        counters.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
        counters.mux_pool_reused.fetch_add(3, Ordering::Relaxed);
        counters.race.attempts.fetch_add(5, Ordering::Relaxed);
        let stats = counters.snapshot();
        assert_eq!(stats.dns_lookups, 2);
        assert_eq!(stats.dns_cache_hits, 1);
        assert_eq!(stats.mux_pool_reused, 3);
        assert_eq!(stats.connect_attempts, 5);
        assert_eq!(stats.quic_pool_fresh, 0);
        let json = serde_json::to_value(&stats).unwrap();
        assert_eq!(json["connect_attempts"], 5);
        assert_eq!(json["carrier_switches"], 0);
    }
}
