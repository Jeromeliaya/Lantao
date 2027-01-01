use crate::{
    config::ClientConfig,
    core::{self, CoreConfig, Peer},
    transport::{ClientTransport, QuicStreamPermit},
    wire::{self, Ack, Frame, Hello, Kind, Mode, WireVersion},
    MutexExt as _,
};
use anyhow::{ensure, Context, Result};
use rand::{Rng, RngExt};
use serde::Serialize;
use std::{
    collections::{hash_map::Entry, HashMap},
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{sleep_until, timeout, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn, Instrument};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const COMMAND_TIMEOUT: Duration = Duration::from_millis(250);
// One deadline covers DNS/connect, request write, half-close, and response EOF.
const ADMIN_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADMIN_RESPONSE_BYTES: usize = 1024 * 1024;
/// Bounds on concurrently handled local connections. Admitted sessions are
/// already capped by the memory budget; these caps also bound handshake /
/// slow-drip tasks that have not been admitted yet. Excess connections are
/// dropped immediately instead of queueing unbounded tasks.
const MAX_LOCAL_PROXY_CONNECTIONS: usize = 1024;
const MAX_LOCAL_ADMIN_CONNECTIONS: usize = 64;
const ACCEPT_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(1);

fn next_accept_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(ACCEPT_ERROR_BACKOFF_MAX)
}

fn try_acquire_inbound(limit: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    limit.clone().try_acquire_owned().ok()
}

#[derive(Clone, Default)]
pub struct Hub {
    registry: Arc<Registry>,
    budget: Option<Arc<crate::resources::MemoryBudget>>,
    transport: Option<Arc<crate::transport::TransportCounters>>,
    pub(crate) http_pool: Arc<crate::http_proxy::UpstreamPool>,
}

#[derive(Default)]
struct Registry {
    next_id: AtomicU64,
    sessions: Mutex<HashMap<u64, SessionEntry>>,
    udp: Mutex<HashMap<u64, UdpEntry>>,
    // One fixed-size aggregate, not retained association histories. Access it
    // while holding `udp` so status cannot miss or double-count a retirement.
    udp_finished: Mutex<crate::udp::RecoverySnapshot>,
}

struct UdpEntry {
    degraded: bool,
    recovery: Arc<crate::udp::RecoveryCounters>,
}

#[derive(Clone)]
enum SessionEntry {
    Resumable {
        kind: Kind,
        peer: Arc<Peer>,
        commands: watch::Sender<Kind>,
    },
    Direct {
        kind: Kind,
        sent: Arc<AtomicU64>,
        delivered: Arc<AtomicU64>,
        cancel: CancellationToken,
    },
}

impl SessionEntry {
    fn set_kind(&mut self, new_kind: Kind) {
        match self {
            SessionEntry::Resumable { kind, .. } | SessionEntry::Direct { kind, .. } => {
                *kind = new_kind;
            }
        }
    }

    fn cancel(&self) {
        match self {
            SessionEntry::Resumable { peer, .. } => peer.cancel.cancel(),
            SessionEntry::Direct { cancel, .. } => cancel.cancel(),
        }
    }
}

struct SessionGuard {
    hub: Hub,
    id: u64,
}

impl SessionGuard {
    fn set_kind(&self, kind: Kind) {
        if let Some(entry) = self
            .hub
            .registry
            .sessions
            .lock_unpoisoned()
            .get_mut(&self.id)
        {
            entry.set_kind(kind);
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(entry) = self
            .hub
            .registry
            .sessions
            .lock_unpoisoned()
            .remove(&self.id)
        {
            entry.cancel();
        }
    }
}

struct UdpGuard {
    hub: Hub,
    id: u64,
    recovery: Arc<crate::udp::RecoveryCounters>,
}

impl UdpGuard {
    /// Shared recovery counters for this association, readable while it runs.
    fn recovery(&self) -> Arc<crate::udp::RecoveryCounters> {
        self.recovery.clone()
    }
}

impl Drop for UdpGuard {
    fn drop(&mut self) {
        let mut udp = self.hub.registry.udp.lock_unpoisoned();
        if let Some(entry) = udp.remove(&self.id) {
            *self.hub.registry.udp_finished.lock_unpoisoned() += entry.recovery.snapshot();
        }
    }
}

#[derive(Serialize)]
struct Status {
    active_tcp_sessions: usize,
    sessions: Vec<SessionStatus>,
    udp_active: usize,
    udp_degraded: usize,
    udp_recovery: crate::udp::RecoverySnapshot,
    udp_recovery_total: crate::udp::RecoverySnapshot,
    session_budget: Option<crate::resources::BudgetStatus>,
    transport: Option<crate::transport::TransportStats>,
}

#[derive(Serialize)]
struct SessionStatus {
    id: u64,
    kind: Kind,
    carriers: u64,
    sent: u64,
    acked: u64,
    delivered: u64,
}

impl Hub {
    fn new() -> Self {
        Self::default()
    }

    fn register(&self, commands: watch::Sender<Kind>, kind: Kind, peer: Arc<Peer>) -> SessionGuard {
        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        self.registry.sessions.lock_unpoisoned().insert(
            id,
            SessionEntry::Resumable {
                kind,
                peer,
                commands,
            },
        );
        SessionGuard {
            hub: self.clone(),
            id,
        }
    }

    fn register_direct(
        &self,
        kind: Kind,
        sent: Arc<AtomicU64>,
        delivered: Arc<AtomicU64>,
        cancel: CancellationToken,
    ) -> SessionGuard {
        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        self.registry.sessions.lock_unpoisoned().insert(
            id,
            SessionEntry::Direct {
                kind,
                sent,
                delivered,
                cancel,
            },
        );
        SessionGuard {
            hub: self.clone(),
            id,
        }
    }

    fn register_udp(&self, degraded: bool) -> UdpGuard {
        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        let recovery = crate::udp::RecoveryCounters::new();
        self.registry.udp.lock_unpoisoned().insert(
            id,
            UdpEntry {
                degraded,
                recovery: recovery.clone(),
            },
        );
        UdpGuard {
            hub: self.clone(),
            id,
            recovery,
        }
    }

    fn prune(&self) {
        self.registry
            .sessions
            .lock_unpoisoned()
            .retain(|_, entry| match entry {
                SessionEntry::Resumable { peer, commands, .. } => {
                    if commands.is_closed() || peer.cancel.is_cancelled() {
                        peer.cancel.cancel();
                        false
                    } else {
                        true
                    }
                }
                SessionEntry::Direct { cancel, .. } => !cancel.is_cancelled(),
            });
    }

    async fn status(&self) -> Status {
        self.prune();
        // Snapshot the registry before awaiting any of the peer's async locks.
        let entries: Vec<_> = self
            .registry
            .sessions
            .lock_unpoisoned()
            .iter()
            .map(|(&id, entry)| (id, entry.clone()))
            .collect();
        let mut sessions = Vec::with_capacity(entries.len());
        for (id, entry) in entries {
            match entry {
                SessionEntry::Resumable { kind, peer, .. } => {
                    let (sent, acked) = {
                        let send = peer.send.lock().await;
                        (send.end, send.ack.next)
                    };
                    let delivered = peer.recv.lock().await.delivered.next;
                    sessions.push(SessionStatus {
                        id,
                        kind,
                        carriers: peer.carrier_count.load(Ordering::Acquire),
                        sent,
                        acked,
                        delivered,
                    });
                }
                SessionEntry::Direct {
                    kind,
                    sent,
                    delivered,
                    ..
                } => {
                    let sent = sent.load(Ordering::Relaxed);
                    let delivered = delivered.load(Ordering::Relaxed);
                    sessions.push(SessionStatus {
                        id,
                        kind,
                        carriers: 1,
                        sent,
                        acked: sent,
                        delivered,
                    });
                }
            }
        }
        sessions.sort_unstable_by_key(|entry| entry.id);
        let udp = self.registry.udp.lock_unpoisoned();
        let mut udp_recovery = crate::udp::RecoverySnapshot::default();
        for entry in udp.values() {
            udp_recovery += entry.recovery.snapshot();
        }
        let mut udp_recovery_total = *self.registry.udp_finished.lock_unpoisoned();
        udp_recovery_total += udp_recovery;
        Status {
            session_budget: self.budget.as_ref().map(|budget| budget.snapshot()),
            transport: self.transport.as_ref().map(|counters| counters.snapshot()),
            active_tcp_sessions: sessions.len(),
            sessions,
            udp_active: udp.len(),
            udp_degraded: udp.values().filter(|entry| entry.degraded).count(),
            udp_recovery,
            udp_recovery_total,
        }
    }

    pub async fn status_json(&self) -> String {
        serde_json::to_string(&self.status().await).unwrap_or_else(|_| "{}".into())
    }

    async fn command(&self, command: &str) -> String {
        match command.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["status"] => {
                let status = self.status().await;
                let mut out = format!("active TCP sessions: {}\n", status.active_tcp_sessions);
                for session in status.sessions {
                    out.push_str(&format!(
                        "session {}: kind={} carriers={} sent={} acked={} delivered={}\n",
                        session.id,
                        kind_name(session.kind),
                        session.carriers,
                        session.sent,
                        session.acked,
                        session.delivered,
                    ));
                }
                out.push_str(&format!(
                    "UDP associations: active={} degraded={}\n",
                    status.udp_active, status.udp_degraded,
                ));
                let recovery = status.udp_recovery;
                out.push_str(&format!(
                    "UDP recovery: nacks_sent={} nacks_received={} fragments_resent={} recovered={} abandoned={} resend_misses={} messages_sent={} messages_dropped={} duplicate_fragments_dropped={}\n",
                    recovery.nacks_sent,
                    recovery.nacks_received,
                    recovery.fragments_resent,
                    recovery.messages_recovered,
                    recovery.messages_abandoned,
                    recovery.resend_misses,
                    recovery.messages_sent,
                    recovery.messages_dropped,
                    recovery.duplicate_fragments_dropped,
                ));
                let total = status.udp_recovery_total;
                out.push_str(&format!(
                    "UDP recovery total: nacks_sent={} nacks_received={} fragments_resent={} recovered={} abandoned={} resend_misses={} messages_sent={} messages_dropped={} duplicate_fragments_dropped={}\n",
                    total.nacks_sent, total.nacks_received, total.fragments_resent,
                    total.messages_recovered, total.messages_abandoned, total.resend_misses,
                    total.messages_sent, total.messages_dropped, total.duplicate_fragments_dropped,
                ));
                if let Some(transport) = status.transport {
                    out.push_str(&format!(
                        "transport: dns_lookups={} dns_cache_hits={} dns_refresh_after_failure={} connect_races={} connect_races_timed_out={} connect_attempts={} connect_attempt_timeouts={} connect_attempts_evicted={} mux_pool_reused={} mux_pool_scale_ups={} mux_pool_fresh={} mux_pool_evicted={} quic_pool_reused={} quic_pool_scale_ups={} quic_pool_fresh={} quic_pool_evicted={} carrier_switches={}\n",
                        transport.dns_lookups,
                        transport.dns_cache_hits,
                        transport.dns_refresh_after_failure,
                        transport.connect_races,
                        transport.connect_races_timed_out,
                        transport.connect_attempts,
                        transport.connect_attempt_timeouts,
                        transport.connect_attempts_evicted,
                        transport.mux_pool_reused,
                        transport.mux_pool_scale_ups,
                        transport.mux_pool_fresh,
                        transport.mux_pool_evicted,
                        transport.quic_pool_reused,
                        transport.quic_pool_scale_ups,
                        transport.quic_pool_fresh,
                        transport.quic_pool_evicted,
                        transport.carrier_switches,
                    ));
                }
                out
            }
            ["status", "--json" | "json"] => format!("{}\n", self.status_json().await),
            ["migrate", "tcp"] => self.migrate(Kind::Tcp),
            ["migrate", "quic"] => self.migrate(Kind::Quic),
            _ => "commands: status [--json] | migrate tcp | migrate quic\n".into(),
        }
    }

    fn migrate(&self, kind: Kind) -> String {
        self.prune();
        let count = self
            .registry
            .sessions
            .lock_unpoisoned()
            .values()
            .filter(|entry| match entry {
                SessionEntry::Resumable { commands, .. } => commands.send(kind).is_ok(),
                SessionEntry::Direct { .. } => false,
            })
            .count();
        format!("requested {kind:?} path for {count} session(s)\n")
    }
}

pub fn core_config(cfg: &ClientConfig) -> CoreConfig {
    CoreConfig {
        window_bytes: cfg.window_bytes,
        heartbeat: Duration::from_secs(cfg.heartbeat_secs),
        path_timeout: Duration::from_secs(cfg.path_timeout_secs),
        padding_max_bytes: cfg.padding_max_bytes,
        wire_version: cfg.selected_wire_version(),
        ..CoreConfig::default()
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Copy)]
struct PathEvent {
    kind: Kind,
    path: u64,
}

struct PathHandle {
    kind: Kind,
    path: u64,
    commands: mpsc::Sender<Frame>,
    finished: oneshot::Receiver<()>,
}

impl PathHandle {
    async fn retire(self) {
        info!(kind=?self.kind, path=self.path, "retiring carrier");
        // Enqueueing CLOSE alone does not flush the final ACK. Wait for the
        // carrier to finish before the controller cancels the shared Peer.
        let _ = timeout(COMMAND_TIMEOUT, async {
            let _ = self.commands.send(Frame::Close).await;
            let _ = self.finished.await;
        })
        .await;
    }
}

struct Shutdown {
    hub: Hub,
    transport: Arc<ClientTransport>,
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        for entry in self.hub.registry.sessions.lock_unpoisoned().values() {
            entry.cancel();
        }
        self.transport.close();
    }
}

#[derive(Clone, Default)]
pub struct RunOptions {
    pub protector: Option<crate::transport::SocketProtector>,
    pub shutdown: CancellationToken,
}

pub struct StartedClient {
    pub socks_addr: std::net::SocketAddr,
    pub admin_addr: Option<std::net::SocketAddr>,
    pub hub: Hub,
}

async fn accept_optional_listener(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

pub async fn run(cfg: ClientConfig) -> Result<()> {
    run_with_options(cfg, RunOptions::default(), None).await
}

pub async fn run_with_options(
    cfg: ClientConfig,
    options: RunOptions,
    ready: Option<tokio::sync::oneshot::Sender<StartedClient>>,
) -> Result<()> {
    cfg.validate()?;
    let cfg = Arc::new(cfg);
    crate::init_crypto();
    crate::init_logging();
    let socks = TcpListener::bind(&cfg.socks_listen)
        .await
        .with_context(|| format!("bind SOCKS5 {}", cfg.socks_listen))?;
    let socks_addr = socks
        .local_addr()
        .context("read bound SOCKS5 local address")?;
    let (admin, admin_addr) = if cfg.enable_admin {
        let listener = TcpListener::bind(&cfg.admin_listen)
            .await
            .with_context(|| format!("bind local control {}", cfg.admin_listen))?;
        let addr = listener
            .local_addr()
            .context("read bound local control address")?;
        (Some(listener), Some(addr))
    } else {
        (None, None)
    };
    let transport = Arc::new(ClientTransport::new_with_protector(
        cfg.clone(),
        options.protector,
    )?);
    let hub = Hub {
        budget: Some(transport.session_budget()),
        transport: Some(transport.counters()),
        ..Hub::new()
    };
    let proxy_connections = Arc::new(Semaphore::new(MAX_LOCAL_PROXY_CONNECTIONS));
    let admin_connections = Arc::new(Semaphore::new(MAX_LOCAL_ADMIN_CONNECTIONS));
    let mut socks_accept_backoff = ACCEPT_ERROR_BACKOFF_INITIAL;
    let mut admin_accept_backoff = ACCEPT_ERROR_BACKOFF_INITIAL;
    let mut tasks = JoinSet::new();
    let shutdown_guard = Shutdown {
        hub: hub.clone(),
        transport: transport.clone(),
    };
    if let Some(ready) = ready {
        let _ = ready.send(StartedClient {
            socks_addr,
            admin_addr,
            hub: hub.clone(),
        });
    }
    if let Some(admin_addr) = admin_addr {
        info!(listen = %socks_addr, admin = %admin_addr, "SOCKS5 client listening");
    } else {
        info!(listen = %socks_addr, "SOCKS5 client listening (admin disabled)");
    }
    loop {
        if options.shutdown.is_cancelled() {
            break;
        }
        tokio::select! {
            _ = options.shutdown.cancelled() => break,
            accepted = accept_optional_listener(admin.as_ref()), if admin.is_some() => {
                // Transient accept errors (e.g. EMFILE under a connection
                // flood) must not terminate the client: back off and retry.
                let (mut socket, _) = match accepted {
                    Ok(pair) => {
                        admin_accept_backoff = ACCEPT_ERROR_BACKOFF_INITIAL;
                        pair
                    }
                    Err(error) => {
                        warn!(%error, backoff = ?admin_accept_backoff, "control accept failed; retrying after backoff");
                        tokio::time::sleep(admin_accept_backoff).await;
                        admin_accept_backoff = next_accept_backoff(admin_accept_backoff);
                        continue;
                    }
                };
                let Some(permit) = try_acquire_inbound(&admin_connections) else {
                    warn!("local control connection limit reached; dropping connection");
                    continue;
                };
                let _ = socket.set_nodelay(true);
                let hub = hub.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let response = match timeout(Duration::from_secs(5), read_command(&mut socket)).await {
                        Ok(Ok(command)) => hub.command(&command).await,
                        Ok(Err(error)) => format!("{error}\n"),
                        Err(_) => "control command timeout\n".into(),
                    };
                    let _ = timeout(COMMAND_TIMEOUT, socket.write_all(response.as_bytes())).await;
                });
            }
            accepted = socks.accept() => {
                let (socket, _) = match accepted {
                    Ok(pair) => {
                        socks_accept_backoff = ACCEPT_ERROR_BACKOFF_INITIAL;
                        pair
                    }
                    Err(error) => {
                        warn!(%error, backoff = ?socks_accept_backoff, "SOCKS5 accept failed; retrying after backoff");
                        tokio::time::sleep(socks_accept_backoff).await;
                        socks_accept_backoff = next_accept_backoff(socks_accept_backoff);
                        continue;
                    }
                };
                let Some(permit) = try_acquire_inbound(&proxy_connections) else {
                    warn!("local proxy connection limit reached; dropping connection");
                    continue;
                };
                let _ = socket.set_nodelay(true);
                let peer_port = socket.peer_addr().map_or(0, |addr| addr.port());
                let (transport, cfg, hub) = (transport.clone(), cfg.clone(), hub.clone());
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = crate::socks::handle(socket, transport, cfg, hub).await {
                        if is_benign_close_error(&error) {
                            debug!(error = %format!("{error:#}"), "local proxy connection closed");
                        } else {
                            warn!(error = %format!("{error:#}"), "local proxy connection closed");
                        }
                    }
                }.instrument(tracing::debug_span!("local_connection", peer_port)));
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    warn!(%error, "client connection task stopped");
                }
            }
        }
    }
    drop(socks);
    drop(admin);
    drop(shutdown_guard);
    tasks.shutdown().await;
    Ok(())
}

async fn read_command(reader: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    let mut bytes = Vec::with_capacity(256);
    loop {
        let mut byte = [0];
        if reader.read(&mut byte).await? == 0 || byte[0] == b'\n' {
            break;
        }
        ensure!(bytes.len() < 256, "control command exceeds 256 bytes");
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).context("control command is not UTF-8")
}

#[derive(Clone)]
struct Connector {
    peer: Arc<Peer>,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    events: mpsc::Sender<PathEvent>,
    session: [u8; 16],
    resume_key: [u8; 32],
}

struct Backoff {
    initial: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    fn new(cfg: &ClientConfig) -> Self {
        let initial = Duration::from_millis(cfg.reconnect_initial_ms);
        Self {
            initial,
            max: Duration::from_millis(cfg.reconnect_max_ms),
            next: initial,
        }
    }

    fn failed(&mut self) -> Duration {
        let base_ms = self.next.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        let max_ms = self.max.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        let min_ms = (base_ms.saturating_mul(75) / 100).max(1);
        let hi_ms = (base_ms.saturating_mul(125) / 100).min(max_ms).max(min_ms);
        let jittered_ms = if min_ms >= hi_ms {
            min_ms
        } else {
            rand::rng().random_range(min_ms..=hi_ms)
        };
        self.next = self.next.saturating_mul(2).min(self.max);
        Duration::from_millis(jittered_ms)
    }

    fn reset(&mut self) {
        self.next = self.initial;
    }
}

fn is_benign_close_error(error: &anyhow::Error) -> bool {
    for cause in error.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if let Some(read_err) = io_err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<quinn::ReadError>())
            {
                return matches!(
                    read_err,
                    quinn::ReadError::Reset(_) | quinn::ReadError::ClosedStream
                );
            }
            if let Some(write_err) = io_err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<quinn::WriteError>())
            {
                return matches!(
                    write_err,
                    quinn::WriteError::Stopped(_) | quinn::WriteError::ClosedStream
                );
            }
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ) {
                return true;
            }
        }
        if let Some(read_err) = cause.downcast_ref::<quinn::ReadError>() {
            return matches!(
                read_err,
                quinn::ReadError::Reset(_) | quinn::ReadError::ClosedStream
            );
        }
        if let Some(write_err) = cause.downcast_ref::<quinn::WriteError>() {
            return matches!(
                write_err,
                quinn::WriteError::Stopped(_) | quinn::WriteError::ClosedStream
            );
        }
    }
    false
}

enum DirectRemote {
    Quic(quinn::SendStream, quinn::RecvStream, QuicStreamPermit),
    Stream(core::BoxIo),
}

pub async fn start_direct_session<S>(
    local: S,
    target: String,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let reservation = transport.reserve_session()?;
    start_direct_session_reserved(local, target, transport, cfg, hub, reservation).await
}

/// The caller already admitted this session before acknowledging its local request.
pub(crate) async fn start_direct_session_reserved<S>(
    local: S,
    target: String,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
    _reservation: crate::resources::Reservation,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let desired = transport.preferred_kind();
    let mut session = [0u8; 16];
    let mut resume_key = [0u8; 32];
    rand::rng().fill_bytes(&mut session);
    rand::rng().fill_bytes(&mut resume_key);

    let build_hello = |target: String| {
        let mut hello = Hello {
            version: cfg.wire_version,
            timestamp: unix_timestamp_secs(),
            nonce: rand::random(),
            auth_tag: [0; 32],
            session,
            path_id: rand::random::<u64>().max(1),
            mode: Mode::Direct,
            resume_key,
            create: true,
            target: Some(target),
            received: Ack::default(),
            activate: true,
            initial_data: Vec::new(),
            padding: wire::random_padding(cfg.padding_max_bytes),
        };
        hello.auth_tag = wire::compute_hello_auth(&cfg.token, &hello);
        hello
    };

    let mut opened: Option<(Kind, DirectRemote)> = None;
    for kind in [desired, other(desired)] {
        if !enabled(&cfg, kind) {
            continue;
        }
        match kind {
            Kind::Quic => {
                if transport.is_quic_in_cooldown() {
                    debug!(?kind, "skipping direct QUIC while in cooldown");
                    continue;
                }
                let (mut send, recv, permit) = match transport
                    .time_open(
                        Kind::Quic,
                        CONNECT_TIMEOUT,
                        transport.open_quic_bi_guarded(),
                    )
                    .await
                {
                    Ok(Ok(triple)) => triple,
                    Ok(Err(error)) => {
                        warn!(?kind, %error, "direct QUIC open failed");
                        continue;
                    }
                    Err(_) => {
                        warn!(?kind, "direct QUIC connect timeout");
                        continue;
                    }
                };
                let hello = build_hello(target.clone());
                match timeout(
                    CONNECT_TIMEOUT,
                    wire::write_versioned(
                        &mut send,
                        &Frame::Hello(hello),
                        cfg.selected_wire_version(),
                    ),
                )
                .await
                {
                    Ok(Ok(())) => {
                        opened = Some((Kind::Quic, DirectRemote::Quic(send, recv, permit)));
                        break;
                    }
                    Ok(Err(error)) => {
                        let _ = send.reset(0u32.into());
                        warn!(?kind, %error, "direct QUIC HELLO write failed");
                    }
                    Err(_) => {
                        transport.record_quic_failure();
                        let _ = send.reset(0u32.into());
                        warn!(?kind, "direct QUIC HELLO write timeout");
                    }
                }
            }
            Kind::Tcp => {
                let mut io = match transport
                    .time_open(Kind::Tcp, CONNECT_TIMEOUT, transport.open(Kind::Tcp))
                    .await
                {
                    Ok(Ok(io)) => io,
                    Ok(Err(error)) => {
                        warn!(?kind, %error, "direct TCP open failed");
                        continue;
                    }
                    Err(_) => {
                        warn!(?kind, "direct TCP connect timeout");
                        continue;
                    }
                };
                let hello = build_hello(target.clone());
                match timeout(
                    CONNECT_TIMEOUT,
                    wire::write_versioned(
                        &mut io,
                        &Frame::Hello(hello),
                        cfg.selected_wire_version(),
                    ),
                )
                .await
                {
                    Ok(Ok(())) => {
                        opened = Some((Kind::Tcp, DirectRemote::Stream(io)));
                        break;
                    }
                    Ok(Err(error)) => {
                        warn!(?kind, %error, "direct TCP HELLO write failed");
                    }
                    Err(_) => {
                        warn!(?kind, "direct TCP HELLO write timeout");
                    }
                }
            }
        }
    }

    let (kind, remote) =
        opened.context("open proxy direct session: cannot establish any configured transport")?;
    let sent = Arc::new(AtomicU64::new(0));
    let delivered = Arc::new(AtomicU64::new(0));
    let cancel = CancellationToken::new();
    let _registration = hub.register_direct(kind, sent.clone(), delivered.clone(), cancel.clone());
    match remote {
        DirectRemote::Quic(send, recv, _permit) => {
            core::relay_direct_quic(local, send, recv, Some((sent, delivered)), Some(cancel)).await
        }
        DirectRemote::Stream(io) => {
            core::relay_direct_streams(local, io, Some((sent, delivered)), Some(cancel)).await
        }
    }
}

pub async fn start_tcp_session(
    peer: Arc<Peer>,
    target: String,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()> {
    let desired = transport.preferred_kind();
    let (events, event_rx) = mpsc::channel(16);
    let mut connector = Connector {
        peer,
        transport,
        cfg,
        events,
        session: [0; 16],
        resume_key: [0; 32],
    };
    rand::rng().fill_bytes(&mut connector.session);
    rand::rng().fill_bytes(&mut connector.resume_key);
    let (tx, rx) = watch::channel(desired);
    let registration = hub.register(tx, desired, connector.peer.clone());
    let mut primary = None;
    for kind in [desired, other(desired)] {
        if !enabled(&connector.cfg, kind) {
            continue;
        }
        match attach(&connector, kind, true, Some(target.clone()), true).await {
            Ok(path) => {
                primary = Some(path);
                break;
            }
            Err(error) => warn!(?kind, %error, "carrier attach failed"),
        }
    }
    let primary = primary.context("cannot establish any configured transport")?;
    let current = primary.kind;
    connector.peer.active.store(primary.path, Ordering::Release);
    connector.peer.notify.notify_waiters();
    registration.set_kind(current);
    tokio::spawn(control_session(
        connector,
        primary,
        registration,
        rx,
        event_rx,
    ));
    Ok(())
}

async fn control_session(
    connector: Connector,
    primary: PathHandle,
    registration: SessionGuard,
    mut requests: watch::Receiver<Kind>,
    mut events: mpsc::Receiver<PathEvent>,
) {
    let peer = &connector.peer;
    let cfg = &connector.cfg;
    let mut current = primary.kind;
    let mut paths = HashMap::from([(current, primary)]);
    let mut backoff = Backoff::new(cfg);
    let mut reconnect_at = Instant::now();
    let (standby_tx, mut standby_rx) = mpsc::channel(1);
    if cfg.prewarm_standby && cfg.enable_tcp && cfg.enable_quic {
        let connector = connector.clone();
        tokio::spawn(async move {
            let kind = other(current);
            match attach(&connector, kind, false, None, false).await {
                Ok(path) => {
                    if let Err(closed) = standby_tx.send(path).await {
                        closed.0.retire().await;
                    }
                }
                Err(error) => warn!(?kind, %error, "standby prewarm failed"),
            }
        });
    } else {
        drop(standby_tx);
    }
    loop {
        // Register before checking completion so a final ACK cannot be missed.
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if peer.cancel.is_cancelled()
            || peer.is_finished().await
            || peer.failed_without_carrier().await
        {
            break;
        }
        tokio::select! {
            _ = peer.cancel.cancelled() => break,
            _ = &mut notified => {},
            Some(path) = standby_rx.recv() => {
                if path.commands.is_closed() || paths.contains_key(&path.kind) {
                    path.retire().await;
                } else {
                    paths.insert(path.kind, path);
                }
            }
            changed = requests.changed() => {
                if changed.is_err() { break; }
                let kind = *requests.borrow_and_update();
                if peer.has_failed() { continue; }
                if !enabled(cfg, kind) {
                    warn!(?kind, "requested transport is disabled");
                    continue;
                }
                if let Err(error) = activate_kind(&connector, &mut paths, &registration, kind).await {
                    warn!(?kind, %error, "migration path unavailable; retaining current path");
                    continue;
                }
                current = kind;
                backoff.reset();
                if !cfg.prewarm_standby {
                    if let Some(replaced) = paths.remove(&other(kind)) {
                        replaced.retire().await;
                    }
                }
            }
            Some(event) = events.recv() => {
                if paths.get(&event.kind).is_some_and(|path| path.path == event.path) {
                    paths.remove(&event.kind);
                }
                if peer.active.load(Ordering::Acquire) == event.path {
                    peer.active.store(0, Ordering::Release);
                    if peer.has_failed() { continue; }
                    warn!(kind=?event.kind, "active carrier lost");
                    if let Some(standby) = paths.get(&other(event.kind)) {
                        if activate(standby, peer, &registration).await.is_ok() {
                            current = standby.kind;
                            backoff.reset();
                        }
                    }
                    reconnect_at = Instant::now();
                }
            }
            _ = sleep_until(reconnect_at), if peer.active.load(Ordering::Acquire) == 0 && !peer.has_failed() => {
                let mut connected = false;
                for kind in [current, other(current)] {
                    if !enabled(cfg, kind) { continue; }
                    match activate_kind(&connector, &mut paths, &registration, kind).await {
                        Ok(()) => {
                            current = kind;
                            connected = true;
                            backoff.reset();
                            break;
                        }
                        Err(error) => warn!(?kind, %error, "carrier reconnect failed"),
                    }
                }
                if !connected {
                    reconnect_at = Instant::now() + backoff.failed();
                }
            }
        }
    }
    standby_rx.close();
    while let Ok(path) = standby_rx.try_recv() {
        path.retire().await;
    }
    for (_, path) in paths {
        path.retire().await;
    }
    peer.cancel.cancel();
}

async fn activate_kind(
    connector: &Connector,
    paths: &mut HashMap<Kind, PathHandle>,
    registration: &SessionGuard,
    kind: Kind,
) -> Result<()> {
    ensure!(!connector.peer.has_failed(), "session failed");
    if paths
        .get(&kind)
        .is_some_and(|path| path.commands.is_closed())
    {
        paths.remove(&kind);
    }
    if let Entry::Vacant(entry) = paths.entry(kind) {
        entry.insert(attach(connector, kind, false, None, false).await?);
    }
    if let Err(error) = activate(&paths[&kind], &connector.peer, registration).await {
        paths.remove(&kind);
        return Err(error);
    }
    Ok(())
}

async fn activate(path: &PathHandle, peer: &Peer, registration: &SessionGuard) -> Result<()> {
    while_running(peer, async {
        timeout(
            COMMAND_TIMEOUT,
            path.commands.send(Frame::Activate { path_id: path.path }),
        )
        .await
        .context("carrier activation timeout")?
        .context("carrier closed before activation")?;
        ensure!(!peer.has_failed(), "session failed");
        peer.active.store(path.path, Ordering::Release);
        registration.set_kind(path.kind);
        peer.notify.notify_waiters();
        info!(kind=?path.kind, path=path.path, "activated carrier");
        Ok(())
    })
    .await
}

fn enabled(cfg: &ClientConfig, kind: Kind) -> bool {
    match kind {
        Kind::Tcp => cfg.enable_tcp,
        Kind::Quic => cfg.enable_quic,
    }
}

fn other(kind: Kind) -> Kind {
    match kind {
        Kind::Tcp => Kind::Quic,
        Kind::Quic => Kind::Tcp,
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Tcp => "tcp",
        Kind::Quic => "quic",
    }
}

async fn wait_finished(peer: &Peer) {
    loop {
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if peer.is_finished().await {
            peer.cancel.cancel();
            return;
        }
        notified.await;
    }
}

async fn while_running<T>(peer: &Peer, future: impl Future<Output = Result<T>>) -> Result<T> {
    ensure!(!peer.has_failed(), "session failed");
    if peer.is_finished().await {
        peer.cancel.cancel();
    }
    tokio::select! {
        biased;
        _ = peer.cancel.cancelled() => anyhow::bail!("session ended"),
        _ = peer.failure_started() => anyhow::bail!("session failed"),
        result = future => result,
        _ = wait_finished(peer) => anyhow::bail!("session ended"),
    }
}

const INITIAL_DATA_MAX_BYTES: usize = 32 * 1024;

async fn snapshot_initial_data(peer: &Peer) -> Vec<u8> {
    let has_data = { peer.send.lock().await.end > 0 };
    if !has_data {
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if peer.send.lock().await.end == 0 {
            let _ = timeout(Duration::from_millis(2), notified).await;
        }
    }
    let send = peer.send.lock().await;
    let mut out = Vec::new();
    let mut cursor = 0u64;
    while out.len() < INITIAL_DATA_MAX_BYTES {
        match send.frame_at(cursor, false) {
            Some(Frame::Data {
                offset,
                payload,
                fin: false,
            }) if offset == cursor && !payload.is_empty() => {
                let remaining = INITIAL_DATA_MAX_BYTES - out.len();
                let take = remaining.min(payload.len());
                out.extend_from_slice(&payload[..take]);
                cursor += take as u64;
                if take < payload.len() {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

async fn read_handshake_reply(io: &mut core::BoxIo, version: WireVersion) -> Result<Frame> {
    loop {
        match wire::expect_versioned(io, version).await? {
            Frame::Padding(_) => continue,
            frame => return Ok(frame),
        }
    }
}

static NEXT_ATTACH_ID: AtomicU64 = AtomicU64::new(1);

#[tracing::instrument(level = "debug", skip_all, fields(?kind, create, attach_id = NEXT_ATTACH_ID.fetch_add(1, Ordering::Relaxed)))]
async fn attach(
    connector: &Connector,
    kind: Kind,
    create: bool,
    target: Option<String>,
    activate: bool,
) -> Result<PathHandle> {
    let peer = &connector.peer;
    let cfg = &connector.cfg;
    let (io, path_id, pool_load) = while_running(peer, async {
        let began = Instant::now();
        let (mut io, pool_load) = match connector
            .transport
            .time_open(
                kind,
                CONNECT_TIMEOUT,
                connector.transport.open_carrier(kind),
            )
            .await
        {
            Ok(res) => res?,
            Err(_) => {
                anyhow::bail!("carrier connect timeout");
            }
        };
        let opened = Instant::now();
        let initial_data = if create {
            snapshot_initial_data(peer).await
        } else {
            Vec::new()
        };
        let snapshotted = Instant::now();
        let initial_data_len = initial_data.len();
        let mut hello = Hello {
            version: cfg.wire_version,
            timestamp: unix_timestamp_secs(),
            nonce: rand::random(),
            auth_tag: [0; 32],
            session: connector.session,
            path_id: rand::random::<u64>().max(1),
            mode: Mode::Tcp,
            resume_key: connector.resume_key,
            create,
            target,
            received: peer.received_ack().await,
            activate,
            initial_data,
            padding: Vec::new(),
        };
        hello.auth_tag = wire::compute_hello_auth(&cfg.token, &hello);
        let path_id = hello.path_id;
        timeout(CONNECT_TIMEOUT, async {
            wire::write_padded_versioned(
                &mut io,
                &Frame::Hello(hello),
                cfg.padding_max_bytes,
                cfg.selected_wire_version(),
            )
            .await?;
            match read_handshake_reply(&mut io, cfg.selected_wire_version()).await? {
                Frame::Ready(ack) => {
                    peer.apply_ack(ack).await?;
                }
                Frame::Error(error) => anyhow::bail!("server rejected session: {error}"),
                _ => anyhow::bail!("unexpected server handshake frame"),
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("proxy READY timeout")??;
        debug!(
            path_id,
            wire_version = cfg.wire_version,
            initial_data_len,
            open_us = opened.duration_since(began).as_micros() as u64,
            snapshot_us = snapshotted.duration_since(opened).as_micros() as u64,
            ready_us = snapshotted.elapsed().as_micros() as u64,
            "carrier handshake completed"
        );
        Ok((io, path_id, pool_load))
    })
    .await?;
    let (tx, rx) = mpsc::channel(8);
    let (finished_tx, finished) = oneshot::channel();
    let p = peer.clone();
    let config = core_config(cfg);
    let events = connector.events.clone();
    tokio::spawn(async move {
        let result = core::run_carrier_with_config(io, p, path_id, rx, config).await;
        drop(pool_load);
        if let Err(error) = result {
            warn!(%error, "carrier task stopped");
        }
        let _ = finished_tx.send(());
        let _ = events
            .send(PathEvent {
                kind,
                path: path_id,
            })
            .await;
    });
    Ok(PathHandle {
        kind,
        path: path_id,
        commands: tx,
        finished,
    })
}

/// Send one local control command with a shared 5-second deadline and a 1 MiB response limit.
pub async fn run_admin_command(config: &ClientConfig, command: &str) -> Result<String> {
    ensure!(
        config.enable_admin,
        "local control listener is disabled in client config"
    );
    timeout(ADMIN_COMMAND_TIMEOUT, async {
        let mut socket = TcpStream::connect(&config.admin_listen)
            .await
            .context("connect to local control listener")?;
        socket
            .write_all(command.as_bytes())
            .await
            .context("write local control command")?;
        socket
            .shutdown()
            .await
            .context("finish local control command")?;
        // Read one byte beyond the limit to distinguish an exact-size response
        // followed by EOF from an oversized response, without waiting for its EOF.
        let mut out = Vec::new();
        socket
            .take(MAX_ADMIN_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .await
            .context("read local control response")?;
        ensure!(
            out.len() <= MAX_ADMIN_RESPONSE_BYTES,
            "local control response exceeds {MAX_ADMIN_RESPONSE_BYTES} bytes"
        );
        String::from_utf8(out).context("local control response is not UTF-8")
    })
    .await
    .context("local control command timed out after 5 seconds")?
}

async fn udp_handshake(io: &mut core::BoxIo, cfg: &ClientConfig) -> Result<()> {
    let mut session = [0; 16];
    let mut resume_key = [0; 32];
    rand::rng().fill_bytes(&mut session);
    rand::rng().fill_bytes(&mut resume_key);
    let mut hello = Hello {
        version: cfg.wire_version,
        timestamp: unix_timestamp_secs(),
        nonce: rand::random(),
        auth_tag: [0; 32],
        session,
        path_id: rand::random::<u64>().max(1),
        mode: Mode::Udp,
        resume_key,
        create: true,
        target: None,
        received: Ack::default(),
        activate: true,
        initial_data: Vec::new(),
        padding: Vec::new(),
    };
    hello.auth_tag = wire::compute_hello_auth(&cfg.token, &hello);
    timeout(CONNECT_TIMEOUT, async {
        wire::write_padded_versioned(
            io,
            &Frame::Hello(hello),
            cfg.padding_max_bytes,
            cfg.selected_wire_version(),
        )
        .await?;
        match read_handshake_reply(io, cfg.selected_wire_version()).await? {
            Frame::Ready(_) => Ok(()),
            Frame::Error(error) => anyhow::bail!("server rejected UDP association: {error}"),
            _ => anyhow::bail!("unexpected UDP handshake frame"),
        }
    })
    .await
    .context("UDP association READY timeout")?
}

async fn udp_reply(control: &mut TcpStream, udp: &UdpSocket) -> Result<()> {
    udp_reply_status(control, udp, 0).await
}

async fn udp_reply_status(control: &mut TcpStream, udp: &UdpSocket, status: u8) -> Result<()> {
    let addr = udp.local_addr()?;
    let mut reply = vec![5, status, 0];
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            reply.push(1);
            reply.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            reply.push(4);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&addr.port().to_be_bytes());
    control.write_all(&reply).await?;
    Ok(())
}

pub async fn run_udp_association(
    mut control: TcpStream,
    udp: UdpSocket,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()> {
    // Local admission failure gets an explicit SOCKS failure reply, matching
    // the v0.0.5 explicit-admission behavior for SOCKS CONNECT / HTTP,
    // instead of silently dropping the control connection.
    let _reservation = match transport.reserve_udp() {
        Ok(reservation) => reservation,
        Err(error) => {
            let _ = timeout(
                Duration::from_millis(250),
                udp_reply_status(&mut control, &udp, 1),
            )
            .await;
            return Err(error);
        }
    };
    if cfg.enable_quic && (cfg.prefer_quic || !cfg.enable_tcp || !cfg.allow_udp_tcp_fallback) {
        let quic = async {
            let conn = match timeout(CONNECT_TIMEOUT, transport.open_udp_connection()).await {
                Ok(res) => res?,
                Err(_) => {
                    transport.record_quic_failure();
                    anyhow::bail!("UDP QUIC connect timeout");
                }
            };
            let mut io = timeout(CONNECT_TIMEOUT, transport.open_quic_stream(&conn))
                .await
                .context("UDP QUIC stream timeout")??;
            udp_handshake(&mut io, &cfg).await?;
            Ok::<_, anyhow::Error>((conn, io))
        }
        .await;
        match quic {
            Ok((conn, mut io)) => {
                let registration = hub.register_udp(false);
                io.shutdown().await?;
                udp_reply(&mut control, &udp).await?;
                drop(io);
                // No pool owns this connection. Returning or cancelling the
                // loop drops Quinn's last handle and closes the association.
                return crate::udp::client_loop_versioned_with_counters(
                    conn,
                    udp,
                    control,
                    cfg.selected_wire_version(),
                    registration.recovery(),
                )
                .await;
            }
            Err(error) => {
                if !cfg.enable_tcp || !cfg.allow_udp_tcp_fallback {
                    return Err(error);
                }
                warn!(%error, "QUIC UDP unavailable; using TCP fallback");
            }
        }
    }
    ensure!(
        cfg.enable_tcp && cfg.allow_udp_tcp_fallback,
        "no enabled transport for UDP association"
    );
    let mut io = transport
        .time_open(Kind::Tcp, CONNECT_TIMEOUT, transport.open(Kind::Tcp))
        .await
        .context("UDP TCP connect timeout")??;
    udp_handshake(&mut io, &cfg).await?;
    let _registration = hub.register_udp(true);
    udp_reply(&mut control, &udp).await?;
    crate::udp::client_stream_loop_versioned(io, udp, control, cfg.selected_wire_version()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{path::PathBuf, sync::atomic::AtomicBool};
    use tokio::io::DuplexStream;

    fn config() -> ClientConfig {
        toml::from_str(
            r#"
            server = "127.0.0.1:443"
            server_name = "localhost"
            token = "test-token-0123456789"
            cert_file = "server.crt"
        "#,
        )
        .unwrap()
    }

    fn peer() -> (Arc<Peer>, DuplexStream) {
        let (local, remote) = tokio::io::duplex(1024);
        (Peer::start(local), remote)
    }

    #[test]
    fn converts_core_settings_and_bounds_exponential_backoff() {
        let mut cfg = config();
        cfg.window_bytes = wire::MIN_WINDOW;
        cfg.heartbeat_secs = 3;
        cfg.path_timeout_secs = 9;
        cfg.padding_max_bytes = 512;
        let core = core_config(&cfg);
        assert_eq!(core.window_bytes, wire::MIN_WINDOW);
        assert_eq!(core.heartbeat, Duration::from_secs(3));
        assert_eq!(core.path_timeout, Duration::from_secs(9));
        assert_eq!(core.padding_max_bytes, 512);
        cfg.reconnect_initial_ms = 10;
        cfg.reconnect_max_ms = 35;
        let mut backoff = Backoff::new(&cfg);
        for (min_ms, max_ms) in [(7, 12), (15, 25), (26, 35), (26, 35)] {
            let d = backoff.failed();
            assert!(
                d >= Duration::from_millis(min_ms) && d <= Duration::from_millis(max_ms),
                "unexpected jittered backoff {d:?} not in [{min_ms}, {max_ms}]"
            );
        }
        backoff.reset();
        let d = backoff.failed();
        assert!(d >= Duration::from_millis(7) && d <= Duration::from_millis(12));
    }

    #[tokio::test]
    async fn handshake_reply_must_match_selected_wire_version() {
        // A v3-encoded Ready answering a v4 Hello is a negotiation
        // failure: it errors instead of being accepted as a downgrade.
        let (client, mut server) = tokio::io::duplex(4096);
        let mut client: core::BoxIo = Box::new(client);
        wire::write(&mut server, &Frame::Ready(Ack::default()))
            .await
            .unwrap();
        assert!(read_handshake_reply(&mut client, WireVersion::V4)
            .await
            .is_err());

        let (client, mut server) = tokio::io::duplex(4096);
        let mut client: core::BoxIo = Box::new(client);
        wire::write_versioned(&mut server, &Frame::Ready(Ack::default()), WireVersion::V4)
            .await
            .unwrap();
        assert!(matches!(
            read_handshake_reply(&mut client, WireVersion::V4)
                .await
                .unwrap(),
            Frame::Ready(_)
        ));
    }

    #[tokio::test]
    async fn snapshot_initial_data_collects_buffered_client_bytes_for_zero_rtt() {
        let (peer, mut local) = peer();
        local
            .write_all(b"GET /hello HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let data = snapshot_initial_data(&peer).await;
        assert_eq!(data, b"GET /hello HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn guards_remove_sessions_and_udp_synchronously_without_leaks() {
        let hub = Hub::new();
        for _ in 0..100 {
            let (peer, _remote) = peer();
            let weak = Arc::downgrade(&peer);
            let (tx, _rx) = watch::channel(Kind::Tcp);
            let session = hub.register(tx, Kind::Tcp, peer.clone());
            let udp = hub.register_udp(false);
            let degraded = hub.register_udp(true);
            assert_eq!(hub.registry.sessions.lock().unwrap().len(), 1);
            assert_eq!(hub.registry.udp.lock().unwrap().len(), 2);
            drop((session, udp, degraded));
            assert!(hub.registry.sessions.lock().unwrap().is_empty());
            assert!(hub.registry.udp.lock().unwrap().is_empty());
            assert!(peer.cancel.is_cancelled());
            drop(peer);
            timeout(Duration::from_secs(1), async {
                while weak.upgrade().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn task_abort_drops_session_and_udp_guards() {
        let hub = Hub::new();
        let (peer, _remote) = peer();
        let (tx, rx) = watch::channel(Kind::Tcp);
        let session = hub.register(tx, Kind::Tcp, peer.clone());
        let udp = hub.register_udp(true);
        let task = tokio::spawn(async move {
            let _guards = (session, udp, rx);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(hub.registry.sessions.lock().unwrap().is_empty());
        assert!(hub.registry.udp.lock().unwrap().is_empty());
        assert!(peer.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn status_reports_bytes_carriers_active_kind_and_udp_counts_in_text_and_json() {
        let hub = Hub::new();
        let (peer, _remote) = peer();
        peer.send.lock().await.append(b"abcdef").unwrap();
        peer.apply_ack(Ack {
            next: 4,
            fin: false,
        })
        .await
        .unwrap();
        {
            let mut recv = peer.recv.lock().await;
            recv.insert(0, b"xyz".to_vec(), false).unwrap();
            recv.written(Ack {
                next: 3,
                fin: false,
            })
            .unwrap();
        }
        peer.carrier_count.store(2, Ordering::Release);
        let (tx, _rx) = watch::channel(Kind::Tcp);
        let session = hub.register(tx, Kind::Tcp, peer);
        session.set_kind(Kind::Quic);
        let udp = hub.register_udp(false);
        let degraded = hub.register_udp(true);
        let text = hub.command("status\n").await;
        assert!(text.contains("active TCP sessions: 1"));
        assert!(text.contains("kind=quic carriers=2 sent=6 acked=4 delivered=3"));
        assert!(text.contains("UDP associations: active=2 degraded=1"));
        for command in ["status --json", "status json"] {
            let json: Value = serde_json::from_str(&hub.command(command).await).unwrap();
            assert_eq!(json["active_tcp_sessions"], 1);
            assert_eq!(json["sessions"][0]["kind"], "quic");
            assert_eq!(json["sessions"][0]["carriers"], 2);
            assert_eq!(json["sessions"][0]["sent"], 6);
            assert_eq!(json["sessions"][0]["acked"], 4);
            assert_eq!(json["sessions"][0]["delivered"], 3);
            assert_eq!(json["udp_active"], 2);
            assert_eq!(json["udp_degraded"], 1);
        }
        drop((session, udp, degraded));
        let json: Value = serde_json::from_str(&hub.command("status --json").await).unwrap();
        assert_eq!(json["active_tcp_sessions"], 0);
        assert_eq!(json["sessions"], serde_json::json!([]));
        assert_eq!(json["udp_active"], 0);
        assert_eq!(json["udp_degraded"], 0);
    }

    #[tokio::test]
    async fn status_includes_transport_diagnostics_only_when_attached() {
        let hub = Hub {
            transport: Some(Arc::new(crate::transport::TransportCounters::default())),
            ..Hub::new()
        };
        let json: Value = serde_json::from_str(&hub.command("status --json").await).unwrap();
        assert_eq!(json["transport"]["dns_lookups"], 0);
        assert_eq!(json["transport"]["mux_pool_reused"], 0);
        assert_eq!(json["transport"]["carrier_switches"], 0);
        let text = hub.command("status").await;
        assert!(text.contains("transport: dns_lookups=0"));

        let plain: Value =
            serde_json::from_str(&Hub::new().command("status --json").await).unwrap();
        assert!(plain["transport"].is_null());
        assert!(!Hub::new().command("status").await.contains("transport:"));
    }

    #[tokio::test]
    async fn migrate_dispatches_to_all_live_sessions_and_prunes_closed_receivers() {
        let hub = Hub::new();
        let (first, _first_remote) = peer();
        let (second, _second_remote) = peer();
        let (closed, _closed_remote) = peer();
        let (tx1, mut rx1) = watch::channel(Kind::Tcp);
        let (tx2, mut rx2) = watch::channel(Kind::Quic);
        let (tx3, rx3) = watch::channel(Kind::Tcp);
        let _guards = (
            hub.register(tx1, Kind::Tcp, first),
            hub.register(tx2, Kind::Quic, second),
            hub.register(tx3, Kind::Tcp, closed.clone()),
        );
        drop(rx3);
        for (command, expected) in [("migrate quic", Kind::Quic), ("migrate tcp", Kind::Tcp)] {
            assert!(hub.command(command).await.contains("2 session(s)"));
            rx1.changed().await.unwrap();
            rx2.changed().await.unwrap();
            assert_eq!(*rx1.borrow_and_update(), expected);
            assert_eq!(*rx2.borrow_and_update(), expected);
        }
        assert!(closed.cancel.is_cancelled());
        assert_eq!(hub.status().await.active_tcp_sessions, 2);
        assert!(hub
            .command("migrate invalid")
            .await
            .starts_with("commands:"));
        assert!(!rx1.has_changed().unwrap());
    }

    #[tokio::test]
    async fn status_prunes_cancelled_sessions() {
        let hub = Hub::new();
        let (peer, _remote) = peer();
        let (tx, _rx) = watch::channel(Kind::Tcp);
        let _guard = hub.register(tx, Kind::Tcp, peer.clone());
        peer.cancel.cancel();
        assert_eq!(hub.status().await.active_tcp_sessions, 0);
        assert!(hub.registry.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn direct_session_status_tracks_counters_and_cleans_up_on_drop() {
        let hub = Hub::new();
        let sent = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();
        let guard =
            hub.register_direct(Kind::Quic, sent.clone(), delivered.clone(), cancel.clone());
        sent.fetch_add(1234, Ordering::Relaxed);
        delivered.fetch_add(5678, Ordering::Relaxed);

        let json: Value = serde_json::from_str(&hub.command("status --json").await).unwrap();
        assert_eq!(json["active_tcp_sessions"], 1);
        assert_eq!(json["sessions"][0]["kind"], "quic");
        assert_eq!(json["sessions"][0]["carriers"], 1);
        assert_eq!(json["sessions"][0]["sent"], 1234);
        assert_eq!(json["sessions"][0]["acked"], 1234);
        assert_eq!(json["sessions"][0]["delivered"], 5678);

        // Migrate ignores direct sessions.
        assert!(hub.command("migrate tcp").await.contains("0 session(s)"));

        drop(guard);
        assert!(cancel.is_cancelled());
        assert_eq!(hub.status().await.active_tcp_sessions, 0);
    }

    #[tokio::test]
    async fn reads_fragmented_commands_through_newline_or_eof_and_enforces_bounds() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { read_command(&mut reader).await });
        writer.write_all(b"status ").await.unwrap();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        writer.write_all(b"--json\nignored").await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), "status --json");
        assert_eq!(read_command(&mut &b"status"[..]).await.unwrap(), "status");
        assert_eq!(
            read_command(&mut &vec![b'x'; 256][..]).await.unwrap().len(),
            256
        );
        assert!(read_command(&mut &vec![b'x'; 257][..]).await.is_err());
        assert!(read_command(&mut &[255u8][..]).await.is_err());
    }

    #[tokio::test]
    async fn admin_command_reads_fragmented_utf8_response_after_request_half_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config();
        cfg.admin_listen = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"status"); // EOF, rather than a newline, terminates the request.
            for fragment in [
                &b"status: \xe6"[..],
                &b"\xb5"[..],
                &b"\x8b\xe8\xaf\x95\n"[..],
            ] {
                socket.write_all(fragment).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let response = run_admin_command(&cfg, "status").await.unwrap();
        assert_eq!(response, "status: 测试\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn admin_command_accepts_empty_and_exact_limit_responses() {
        for size in [0, MAX_ADMIN_RESPONSE_BYTES] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = config();
            cfg.admin_listen = listener.local_addr().unwrap().to_string();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert_eq!(read_command(&mut socket).await.unwrap(), "status");
                socket.write_all(&vec![b'x'; size]).await.unwrap();
            });
            let response = run_admin_command(&cfg, "status").await.unwrap();
            assert_eq!(response.as_bytes(), vec![b'x'; size]);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn admin_command_rejects_one_byte_over_limit_without_waiting_for_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config();
        cfg.admin_listen = listener.local_addr().unwrap().to_string();
        let release = CancellationToken::new();
        let held = release.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(read_command(&mut socket).await.unwrap(), "status");
            socket
                .write_all(&vec![b'x'; MAX_ADMIN_RESPONSE_BYTES + 1])
                .await
                .unwrap();
            // An oversized response must be rejected even if the listener never closes it.
            held.cancelled().await;
        });
        let result = timeout(Duration::from_secs(2), run_admin_command(&cfg, "status")).await;
        release.cancel();
        server.await.unwrap();
        let error = result
            .expect("oversized response waited for EOF")
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("local control response exceeds {MAX_ADMIN_RESPONSE_BYTES} bytes")
        );
    }

    #[tokio::test]
    async fn admin_command_rejects_invalid_utf8_and_disabled_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config();
        cfg.admin_listen = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(read_command(&mut socket).await.unwrap(), "status");
            socket.write_all(&[0xff]).await.unwrap();
        });
        let error = run_admin_command(&cfg, "status").await.unwrap_err();
        assert_eq!(error.to_string(), "local control response is not UTF-8");
        server.await.unwrap();

        cfg.enable_admin = false;
        cfg.admin_listen = "invalid address".into();
        assert_eq!(
            run_admin_command(&cfg, "status")
                .await
                .unwrap_err()
                .to_string(),
            "local control listener is disabled in client config"
        );
    }

    #[tokio::test]
    async fn admin_command_total_deadline_bounds_stalled_and_slow_drip_responses() {
        async fn check(drip: bool) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = config();
            cfg.admin_listen = listener.local_addr().unwrap().to_string();
            let release = CancellationToken::new();
            let held = release.clone();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert_eq!(read_command(&mut socket).await.unwrap(), "status");
                let mut ticks = tokio::time::interval(Duration::from_millis(50));
                loop {
                    tokio::select! {
                        _ = held.cancelled() => break,
                        _ = ticks.tick(), if drip => {
                            if socket.write_all(b"x").await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let result = timeout(
                ADMIN_COMMAND_TIMEOUT + Duration::from_secs(2),
                run_admin_command(&cfg, "status"),
            )
            .await;
            release.cancel();
            server.await.unwrap();
            let error = result
                .expect("local control deadline was reset by progress")
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "local control command timed out after 5 seconds"
            );
            assert!(error
                .downcast_ref::<tokio::time::error::Elapsed>()
                .is_some());
        }
        tokio::join!(check(false), check(true));
    }

    #[tokio::test]
    async fn completion_or_cancellation_interrupts_inflight_attach_work() {
        for finish in [true, false] {
            let (peer, _remote) = peer();
            let waiting = peer.clone();
            let task = tokio::spawn(async move {
                while_running(&waiting, std::future::pending::<Result<()>>()).await
            });
            tokio::task::yield_now().await;
            if finish {
                peer.send.lock().await.ack.fin = true;
                peer.recv.lock().await.delivered.fin = true;
                peer.notify.notify_waiters();
            } else {
                peer.cancel.cancel();
            }
            assert!(timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err());
            assert!(peer.cancel.is_cancelled());
        }
    }

    #[tokio::test]
    async fn local_failure_interrupts_inflight_attach_without_cancelling_active_drain() {
        let (local, app) = tokio::io::duplex(16);
        let peer = Peer::start(local);
        // Keep the active drain alive while the local writer observes a failure.
        peer.carrier_count.store(1, Ordering::Release);
        peer.active.store(7, Ordering::Release);
        let waiting = peer.clone();
        let task = tokio::spawn(async move {
            while_running(&waiting, std::future::pending::<Result<()>>()).await
        });
        drop(app);
        peer.deliver(0, vec![1], false).await.unwrap();
        assert!(timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert!(peer.has_failed());
        assert!(
            !peer.cancel.is_cancelled(),
            "attach failure cancelled the response drain"
        );
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn while_running_does_not_deadlock_when_future_contends_on_peer_lock() {
        let (peer, _remote) = peer();
        let entered = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let entered_task = entered.clone();
        let proceed_task = proceed.clone();
        let waiting = peer.clone();
        let task = tokio::spawn(async move {
            while_running(&waiting, async {
                entered_task.notify_one();
                proceed_task.notified().await;
                let _send = waiting.send.lock().await;
                Ok::<_, anyhow::Error>(42usize)
            })
            .await
        });
        entered.notified().await;
        let guard = peer.send.lock().await;
        proceed.notify_one();
        // Let the inner future park first in `peer.send`'s FIFO waiter queue.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // Wake `while_running`'s completion monitor while `peer.send` is still held.
        peer.notify.notify_waiters();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        drop(guard);

        let value = timeout(Duration::from_secs(1), task)
            .await
            .expect("while_running deadlocked on peer.send contention")
            .unwrap()
            .unwrap();
        assert_eq!(value, 42);
    }

    struct TestServer {
        dir: PathBuf,
        cfg: ClientConfig,
        transport: Arc<ClientTransport>,
        tasks: JoinSet<()>,
        tcp_blocked: Arc<AtomicBool>,
        tcp_lost: CancellationToken,
    }

    impl TestServer {
        async fn new(reject_quic_udp: bool) -> Self {
            crate::init_crypto();
            let dir = std::env::temp_dir()
                .join(format!("otter-session-test-{:016x}", rand::random::<u64>()));
            crate::config::setup_server(&dir, "localhost", "127.0.0.1:0").unwrap();
            let client_path = dir.join("client.toml");
            crate::config::import_invitation(&dir.join("invitation.json"), &client_path).unwrap();
            let mut server = crate::config::load_server(&dir.join("server.toml")).unwrap();
            server.allow_private_targets = true;
            // The frontend TCP proxy and the server QUIC endpoint share one
            // advertised port. Let UDP select it: Windows has rejected UDP
            // binds (os error 10013) on TCP-selected ports in its excluded
            // ranges. After a failure, sample the dynamic range instead of
            // walking a contiguous exclusion range. Hold the successful
            // reservation until the server binds.
            let mut rejected = Vec::new();
            let mut attempts = 0;
            let (frontend, mut udp_reservation) = loop {
                attempts += 1;
                let port = if attempts == 1 {
                    0
                } else {
                    49152 + rand::random::<u16>() % 16384
                };
                let udp = match UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).await {
                    Ok(socket) => socket,
                    Err(error) if attempts == 256 => {
                        panic!("could not reserve a UDP test port: {error}")
                    }
                    Err(_) => continue,
                };
                let addr = udp.local_addr().unwrap();
                match TcpListener::bind(addr).await {
                    Ok(tcp) => break (tcp, Some(udp)),
                    Err(error) if attempts == 256 => {
                        panic!("could not reserve a loopback TCP/UDP port pair: {error}")
                    }
                    Err(_) => rejected.push(udp),
                }
            };
            let address = frontend.local_addr().unwrap();
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            server.listen_tcp = backend_addr.to_string();
            server.listen_quic = address.to_string();
            let mut tasks = JoinSet::new();
            if reject_quic_udp {
                drop(udp_reservation.take());
                let rejecting = crate::transport::ServerTransport::new(&server)
                    .unwrap()
                    .quic
                    .unwrap();
                tasks.spawn(async move {
                    let mut handlers = JoinSet::new();
                    while let Some(incoming) = rejecting.accept().await {
                        handlers.spawn(async move {
                            let conn = crate::transport::accept_quic_connection(incoming)
                                .await
                                .unwrap();
                            let mut io = crate::transport::accept_quic_bi(&conn)
                                .await
                                .unwrap()
                                .unwrap();
                            assert!(matches!(
                                wire::expect(&mut io).await.unwrap(),
                                Frame::Hello(_)
                            ));
                            wire::write(&mut io, &Frame::Error("UDP QUIC unavailable".into()))
                                .await
                                .unwrap();
                            io.shutdown().await.unwrap();
                            conn.closed().await;
                        });
                    }
                });
                server.listen_quic = "127.0.0.1:0".into();
            }
            drop((backend, udp_reservation.take()));
            tasks.spawn(async move {
                crate::server::run(server).await.unwrap();
            });
            timeout(Duration::from_secs(2), async {
                loop {
                    if TcpStream::connect(backend_addr).await.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let tcp_blocked = Arc::new(AtomicBool::new(false));
            let tcp_lost = CancellationToken::new();
            let blocked = tcp_blocked.clone();
            let lost = tcp_lost.clone();
            tasks.spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = frontend.accept() => {
                            let (mut socket, _) = accepted.unwrap();
                            if blocked.load(Ordering::Acquire) { continue; }
                            let lost = lost.clone();
                            connections.spawn(async move {
                                let mut backend = TcpStream::connect(backend_addr).await.unwrap();
                                tokio::select! {
                                    _ = lost.cancelled() => {},
                                    _ = tokio::io::copy_bidirectional(&mut socket, &mut backend) => {},
                                }
                            });
                        }
                        Some(result) = connections.join_next(), if !connections.is_empty() => { result.unwrap(); }
                    }
                }
            });
            let mut cfg = crate::config::load_client(&client_path).unwrap();
            cfg.server = address.to_string();
            cfg.prefer_quic = false;
            cfg.reconnect_initial_ms = 10;
            cfg.reconnect_max_ms = 40;
            let transport = Arc::new(ClientTransport::new(cfg.clone()).unwrap());
            Self {
                dir,
                cfg,
                transport,
                tasks,
                tcp_blocked,
                tcp_lost,
            }
        }

        fn lose_tcp(&self) {
            self.tcp_blocked.store(true, Ordering::Release);
            self.tcp_lost.cancel();
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.transport.close();
            self.tasks.abort_all();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn wait_status(hub: &Hub, kind: Kind, carriers: u64) {
        timeout(Duration::from_secs(4), async {
            loop {
                let status = hub.status().await;
                if status
                    .sessions
                    .first()
                    .is_some_and(|session| session.kind == kind && session.carriers == carriers)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session did not reach expected kind/carrier count");
    }

    async fn roundtrip(stream: &mut DuplexStream, bytes: &[u8]) {
        stream.write_all(bytes).await.unwrap();
        let mut received = vec![0; bytes.len()];
        timeout(Duration::from_secs(3), stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, bytes);
    }

    #[tokio::test]
    async fn real_transports_prewarm_migrate_and_retire_without_replacing_target() {
        for prewarm in [false, true] {
            let mut server = TestServer::new(false).await;
            server.cfg.prewarm_standby = prewarm;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let (socket, _) = target.accept().await.unwrap();
                let (mut reader, mut writer) = socket.into_split();
                tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                assert!(
                    timeout(Duration::from_millis(40), target.accept())
                        .await
                        .is_err(),
                    "migration opened another target socket"
                );
            });
            let hub = Hub::new();
            let (peer, mut local) = peer();
            start_tcp_session(
                peer.clone(),
                target_addr.to_string(),
                server.transport.clone(),
                Arc::new(server.cfg.clone()),
                hub.clone(),
            )
            .await
            .unwrap();
            wait_status(&hub, Kind::Tcp, if prewarm { 2 } else { 1 }).await;
            roundtrip(&mut local, b"before migration").await;
            for (command, kind) in [("migrate quic", Kind::Quic), ("migrate tcp", Kind::Tcp)] {
                assert!(hub.command(command).await.contains("1 session(s)"));
                wait_status(&hub, kind, if prewarm { 2 } else { 1 }).await;
                roundtrip(&mut local, command.as_bytes()).await;
            }
            local.shutdown().await.unwrap();
            let mut rest = Vec::new();
            timeout(Duration::from_secs(3), local.read_to_end(&mut rest))
                .await
                .unwrap()
                .unwrap();
            timeout(Duration::from_secs(2), async {
                while !peer.cancel.is_cancelled()
                    || !hub.registry.sessions.lock().unwrap().is_empty()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            timeout(Duration::from_secs(2), echo)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn real_path_loss_promotes_standby_or_falls_back_after_tcp_reconnect_failure() {
        for prewarm in [true, false] {
            let mut server = TestServer::new(false).await;
            server.cfg.prewarm_standby = prewarm;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let (socket, _) = target.accept().await.unwrap();
                let (mut reader, mut writer) = socket.into_split();
                tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                assert!(timeout(Duration::from_millis(40), target.accept())
                    .await
                    .is_err());
            });
            let hub = Hub::new();
            let (peer, mut local) = peer();
            start_tcp_session(
                peer.clone(),
                target_addr.to_string(),
                server.transport.clone(),
                Arc::new(server.cfg.clone()),
                hub.clone(),
            )
            .await
            .unwrap();
            wait_status(&hub, Kind::Tcp, if prewarm { 2 } else { 1 }).await;
            roundtrip(&mut local, b"before path loss").await;
            server.lose_tcp();
            wait_status(&hub, Kind::Quic, 1).await;
            roundtrip(&mut local, b"after path loss").await;
            local.shutdown().await.unwrap();
            timeout(Duration::from_secs(3), local.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
            timeout(Duration::from_secs(2), echo)
                .await
                .unwrap()
                .unwrap();
        }
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn real_udp_associations_use_quic_preference_tcp_fallback_and_cleanup() {
        for (quic, prefer, fallback, reject, degraded) in [
            (true, true, true, false, false),
            (true, false, true, false, true),
            (false, true, true, false, true),
            (true, false, false, false, false),
            (true, true, true, true, true),
        ] {
            let mut server = TestServer::new(reject).await;
            server.cfg.enable_quic = quic;
            server.cfg.prefer_quic = prefer;
            server.cfg.allow_udp_tcp_fallback = fallback;
            if !quic {
                // Exercise fallback with a transport that has no QUIC endpoints.
                server.transport = Arc::new(ClientTransport::new(server.cfg.clone()).unwrap());
            }
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let bound = udp.local_addr().unwrap();
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = echo.local_addr().unwrap();
            let echo_task = tokio::spawn(async move {
                let mut bytes = [0; 1024];
                let (n, source) = echo.recv_from(&mut bytes).await.unwrap();
                echo.send_to(&bytes[..n], source).await.unwrap();
            });
            let hub = Hub::new();
            let (mut socks_control, control) = tcp_pair().await;
            let task = tokio::spawn(run_udp_association(
                control,
                udp,
                server.transport.clone(),
                Arc::new(server.cfg.clone()),
                hub.clone(),
            ));
            let mut reply = [0; 10];
            timeout(Duration::from_secs(4), socks_control.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
            assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), bound.port());
            let status = hub.status().await;
            assert_eq!(status.udp_active, 1);
            assert_eq!(status.udp_degraded, usize::from(degraded));
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
            packet.extend_from_slice(&target.port().to_be_bytes());
            packet.extend_from_slice(b"UDP roundtrip");
            sender.send_to(&packet, bound).await.unwrap();
            let mut response = [0; 1024];
            let (n, _) = timeout(Duration::from_secs(3), sender.recv_from(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&response[10..n], b"UDP roundtrip");
            drop(socks_control);
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(hub.status().await.udp_active, 0);
            assert_eq!(hub.status().await.udp_degraded, 0);
            echo_task.await.unwrap();
        }
    }

    #[test]
    fn classifies_benign_close_vs_genuine_proxy_errors() {
        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionAborted,
        ] {
            let err = anyhow::Error::from(std::io::Error::new(kind, "benign io close"));
            assert!(is_benign_close_error(&err), "{kind:?} should be benign");
            let wrapped = err.context("relay stream");
            assert!(
                is_benign_close_error(&wrapped),
                "wrapped {kind:?} should be benign"
            );
        }

        for err in [
            anyhow::Error::from(std::io::Error::from(quinn::ReadError::Reset(0u32.into()))),
            anyhow::Error::from(std::io::Error::from(quinn::ReadError::ClosedStream)),
            anyhow::Error::from(quinn::ReadError::Reset(7u32.into())),
            anyhow::Error::from(quinn::ReadError::ClosedStream),
            anyhow::Error::from(quinn::WriteError::Stopped(3u32.into())),
            anyhow::Error::from(quinn::WriteError::ClosedStream),
            anyhow::Error::from(std::io::Error::from(quinn::WriteError::Stopped(
                0u32.into(),
            ))),
            anyhow::Error::from(std::io::Error::from(quinn::WriteError::ClosedStream)),
        ] {
            assert!(
                is_benign_close_error(&err),
                "QUIC stream teardown `{err:#}` should be benign"
            );
        }

        for err in [
            anyhow::anyhow!("open proxy direct session: cannot establish any configured transport"),
            anyhow::Error::from(quinn::ReadError::ConnectionLost(
                quinn::ConnectionError::TimedOut,
            )),
            anyhow::Error::from(std::io::Error::from(quinn::ReadError::ConnectionLost(
                quinn::ConnectionError::LocallyClosed,
            ))),
            anyhow::Error::from(quinn::WriteError::ConnectionLost(
                quinn::ConnectionError::TimedOut,
            )),
            anyhow::Error::from(std::io::Error::from(quinn::ReadError::ZeroRttRejected)),
            anyhow::Error::from(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            )),
            anyhow::Error::from(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection refused",
            )),
            anyhow::anyhow!("unsupported inbound protocol byte: 0x16"),
            anyhow::anyhow!("malformed HTTP request line"),
        ] {
            assert!(
                !is_benign_close_error(&err),
                "genuine error `{err:#}` must not be classified as benign"
            );
        }
    }

    #[tokio::test]
    async fn direct_session_skips_quic_during_cooldown_and_reports_open_failure() {
        let server = TestServer::new(false).await;
        server.transport.record_quic_failure();
        assert!(server.transport.is_quic_in_cooldown());

        // When only QUIC is enabled and in cooldown, direct open skips QUIC and returns open context.
        let mut quic_only = server.cfg.clone();
        quic_only.enable_quic = true;
        quic_only.prefer_quic = true;
        quic_only.enable_tcp = false;
        let (_peer, local) = tokio::io::duplex(1024);
        let err = start_direct_session(
            local,
            "127.0.0.1:80".into(),
            server.transport.clone(),
            Arc::new(quic_only),
            Hub::new(),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}")
                .contains("open proxy direct session: cannot establish any configured transport"),
            "unexpected error: {err:#}"
        );
        assert!(!is_benign_close_error(&err));

        // When TCP is also enabled, QUIC cooldown falls straight back to TCP and relays normally.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (socket, _) = target.accept().await.unwrap();
            let (mut reader, mut writer) = socket.into_split();
            tokio::io::copy(&mut reader, &mut writer).await.unwrap();
        });
        let mut fallback_cfg = server.cfg.clone();
        fallback_cfg.enable_quic = true;
        fallback_cfg.prefer_quic = true;
        fallback_cfg.enable_tcp = true;
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let hub = Hub::new();
        let relay = tokio::spawn(start_direct_session(
            server_io,
            target_addr.to_string(),
            server.transport.clone(),
            Arc::new(fallback_cfg),
            hub.clone(),
        ));
        roundtrip(&mut client_io, b"direct tcp during quic cooldown").await;
        client_io.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), echo)
            .await
            .unwrap()
            .unwrap();
    }

    fn in_memory_client_config() -> ClientConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let inv = crate::config::Invitation {
            name: None,
            server: "127.0.0.1:443".into(),
            server_name: "127.0.0.1".into(),
            token: "test-token-0123456789".into(),
            certificate: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD_NO_PAD,
                cert.der().as_ref(),
            ),
            enable_quic: true,
            wire_version: None,
        };
        let mut cfg = ClientConfig::from_invitation(inv).unwrap();
        cfg.socks_listen = "127.0.0.1:0".into();
        cfg.admin_listen.clear();
        cfg.enable_admin = false;
        cfg
    }

    #[tokio::test]
    async fn hub_status_json_returns_valid_json_snapshot() {
        let hub = Hub::new();
        let empty = hub.status_json().await;
        assert!(!empty.ends_with('\n'));
        let parsed: Value = serde_json::from_str(&empty).unwrap();
        assert_eq!(parsed["active_tcp_sessions"], 0);
        assert_eq!(parsed["sessions"], serde_json::json!([]));
        assert_eq!(parsed["udp_active"], 0);
        assert_eq!(parsed["udp_degraded"], 0);
        assert_eq!(parsed["udp_recovery"]["nacks_sent"], 0);
        assert_eq!(parsed["udp_recovery"]["nacks_received"], 0);
        assert_eq!(parsed["udp_recovery"]["fragments_resent"], 0);
        assert_eq!(parsed["udp_recovery"]["messages_recovered"], 0);
        assert_eq!(parsed["udp_recovery"]["messages_abandoned"], 0);
        assert_eq!(parsed["udp_recovery"]["resend_misses"], 0);

        let sent = Arc::new(AtomicU64::new(42));
        let delivered = Arc::new(AtomicU64::new(84));
        let cancel = CancellationToken::new();
        let _guard = hub.register_direct(Kind::Tcp, sent, delivered, cancel);
        let _udp = hub.register_udp(true);
        let parsed: Value = serde_json::from_str(&hub.status_json().await).unwrap();
        assert_eq!(parsed["active_tcp_sessions"], 1);
        assert_eq!(parsed["sessions"][0]["kind"], "tcp");
        assert_eq!(parsed["sessions"][0]["sent"], 42);
        assert_eq!(parsed["sessions"][0]["delivered"], 84);
        assert_eq!(parsed["udp_active"], 1);
        assert_eq!(parsed["udp_degraded"], 1);
        assert_eq!(parsed["udp_recovery"]["nacks_received"], 0);
    }

    #[tokio::test]
    async fn udp_total_counters_survive_retirement_without_double_counting() {
        use crate::udp::SendOutcome;
        let hub = Hub::new();
        let first = hub.register_udp(false);
        first.recovery().record_send(SendOutcome::Sent);
        first.recovery().record_send(SendOutcome::Sent);
        first.recovery().record_send(SendOutcome::Dropped);
        let fallback = hub.register_udp(true);
        let before = hub.status().await;
        assert_eq!(before.udp_recovery.messages_sent, 2);
        assert_eq!(before.udp_recovery_total.messages_sent, 2);
        drop(first);
        let after = hub.status().await;
        assert_eq!(after.udp_recovery.messages_sent, 0);
        assert_eq!(after.udp_recovery_total.messages_sent, 2);
        assert_eq!(after.udp_recovery_total.messages_dropped, 1);
        let next = hub.register_udp(false);
        next.recovery().record_send(SendOutcome::Sent);
        let active = hub.status().await;
        assert_eq!(active.udp_recovery.messages_sent, 1);
        assert_eq!(active.udp_recovery_total.messages_sent, 3);
        drop((next, fallback));
        for _ in 0..3 {
            let snapshot = hub.status().await;
            assert_eq!(snapshot.udp_active, 0);
            assert_eq!(
                snapshot.udp_recovery,
                crate::udp::RecoverySnapshot::default()
            );
            assert_eq!(snapshot.udp_recovery_total.messages_sent, 3);
            assert_eq!(snapshot.udp_recovery_total.messages_dropped, 1);
        }
        let json: Value = serde_json::from_str(&hub.status_json().await).unwrap();
        assert_eq!(json["udp_recovery_total"]["messages_sent"], 3);
        assert!(hub.command("status").await.contains("UDP recovery total:"));
    }

    #[tokio::test]
    async fn run_with_options_binds_ephemeral_port_disables_admin_and_shuts_down_cleanly() {
        let cfg = in_memory_client_config();
        let shutdown = CancellationToken::new();
        let protected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let protected_clone = protected.clone();
        let protector: crate::transport::SocketProtector = Arc::new(move |fd| {
            assert!(fd >= 0);
            protected_clone.fetch_add(1, Ordering::AcqRel);
            true
        });
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_with_options(
            cfg,
            RunOptions {
                protector: Some(protector),
                shutdown: shutdown.clone(),
            },
            Some(ready_tx),
        ));

        let started = timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready signal timed out")
            .expect("client exited before ready");
        assert_ne!(started.socks_addr.port(), 0);
        assert!(started.admin_addr.is_none());
        #[cfg(unix)]
        assert!(
            protected.load(Ordering::Acquire) >= 1,
            "expected initial QUIC UDP socket to invoke protector"
        );
        let status: Value = serde_json::from_str(&started.hub.status_json().await).unwrap();
        assert_eq!(status["active_tcp_sessions"], 0);

        shutdown.cancel();
        timeout(Duration::from_secs(3), task)
            .await
            .expect("client did not exit after shutdown.cancel()")
            .unwrap()
            .unwrap();

        // Listener socket is dropped and port released before run_with_options returns.
        let rebound = TcpListener::bind(started.socks_addr)
            .await
            .expect("SOCKS5 port should be released after shutdown");
        drop(rebound);
    }

    #[tokio::test]
    async fn run_with_options_binds_admin_and_tears_down_active_connections_on_shutdown() {
        let mut cfg = in_memory_client_config();
        cfg.enable_admin = true;
        cfg.admin_listen = "127.0.0.1:0".into();
        let shutdown = CancellationToken::new();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_with_options(
            cfg,
            RunOptions {
                protector: None,
                shutdown: shutdown.clone(),
            },
            Some(ready_tx),
        ));

        let started = timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready signal timed out")
            .expect("client exited before ready");
        let admin_addr = started.admin_addr.expect("expected bound admin address");
        assert_ne!(admin_addr.port(), 0);

        let mut admin_cfg = in_memory_client_config();
        admin_cfg.enable_admin = true;
        admin_cfg.admin_listen = admin_addr.to_string();
        let resp = run_admin_command(&admin_cfg, "status --json\n")
            .await
            .unwrap();
        let parsed: Value = serde_json::from_str(resp.trim()).unwrap();
        assert_eq!(parsed["active_tcp_sessions"], 0);

        // Hold an accepted SOCKS5 connection open while cancelling shutdown to verify clean teardown.
        let held_conn = TcpStream::connect(started.socks_addr).await.unwrap();
        tokio::task::yield_now().await;
        shutdown.cancel();
        timeout(Duration::from_secs(3), task)
            .await
            .expect("client did not exit after shutdown.cancel()")
            .unwrap()
            .unwrap();
        drop(held_conn);
        assert!(TcpStream::connect(started.socks_addr).await.is_err());
        assert!(TcpStream::connect(admin_addr).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_with_options_propagates_protector_rejection_without_sending_ready() {
        let cfg = in_memory_client_config();
        let deny: crate::transport::SocketProtector = Arc::new(|_| false);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let err = run_with_options(
            cfg,
            RunOptions {
                protector: Some(deny),
                shutdown: CancellationToken::new(),
            },
            Some(ready_tx),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("VpnService protect rejected outbound UDP socket fd"),
            "{err:#}"
        );
        assert!(ready_rx.await.is_err());
    }

    #[test]
    fn accept_error_backoff_doubles_and_caps() {
        let mut backoff = ACCEPT_ERROR_BACKOFF_INITIAL;
        let mut seen = Vec::new();
        for _ in 0..10 {
            seen.push(backoff);
            backoff = next_accept_backoff(backoff);
        }
        assert_eq!(
            seen[..4],
            [
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(40),
                Duration::from_millis(80),
            ]
        );
        assert_eq!(*seen.last().unwrap(), ACCEPT_ERROR_BACKOFF_MAX);
        assert_eq!(
            next_accept_backoff(ACCEPT_ERROR_BACKOFF_MAX),
            ACCEPT_ERROR_BACKOFF_MAX
        );
    }

    #[test]
    fn inbound_connection_semaphore_rejects_beyond_limit_and_recovers() {
        let limit = Arc::new(Semaphore::new(2));
        let first = try_acquire_inbound(&limit).expect("first permit");
        let second = try_acquire_inbound(&limit).expect("second permit");
        assert!(try_acquire_inbound(&limit).is_none());
        drop(first);
        let third = try_acquire_inbound(&limit).expect("permit after release");
        drop((second, third));
        assert_eq!(limit.available_permits(), 2);
    }

    #[tokio::test]
    async fn udp_associate_admission_failure_sends_explicit_socks_failure_reply() {
        crate::init_crypto();
        // A budget that admits one direct session but not a UDP association
        // makes reserve_udp fail deterministically before any remote dial.
        let mut cfg = in_memory_client_config();
        cfg.session_buffer_budget_bytes = crate::resources::DIRECT_SESSION_CHARGE;
        let transport = Arc::new(ClientTransport::new(cfg.clone()).unwrap());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = udp.local_addr().unwrap();
        let (mut socks_control, control) = tcp_pair().await;
        let task = tokio::spawn(run_udp_association(
            control,
            udp,
            transport.clone(),
            Arc::new(cfg),
            Hub::new(),
        ));
        let mut reply = [0; 10];
        timeout(Duration::from_secs(3), socks_control.read_exact(&mut reply))
            .await
            .expect("no explicit SOCKS failure reply")
            .unwrap();
        assert_eq!(&reply[..4], &[5, 1, 0, 1]);
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), bound.port());
        assert!(timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        transport.close();
    }
}
