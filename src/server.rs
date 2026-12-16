use crate::{
    config::ServerConfig,
    core::{self, CoreConfig, Peer},
    mux::{self, MuxConfig},
    transport::{self, ServerTransport},
    wire::{self, Frame, Hello, InitialPreface, Kind, Mode, MuxOpen, PrefixedIo, VERSION},
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{interval, timeout},
};
use tracing::{debug, info, warn};

const MAX_REPLAY_ENTRIES: usize = 65_536;
const HTTP_NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct ReplayCache {
    window_secs: u64,
    // Order by authenticated timestamp, not arrival: a future-dated entry must
    // not keep older, expired entries from being reclaimed.
    entries: BTreeSet<(u64, [u8; 16])>,
}

impl ReplayCache {
    fn new(window_secs: u64) -> Self {
        Self {
            window_secs,
            entries: BTreeSet::new(),
        }
    }

    fn check_and_insert(&mut self, timestamp: u64, nonce: [u8; 16], now: u64) -> bool {
        if timestamp.abs_diff(now) > self.window_secs {
            return false;
        }
        while self
            .entries
            .first()
            .is_some_and(|&(ts, _)| ts.saturating_add(self.window_secs) < now)
        {
            self.entries.pop_first();
        }
        // Fail closed at capacity. Evicting a still-valid entry would allow
        // its authenticated handshake to be replayed inside the time window.
        if self.entries.len() >= MAX_REPLAY_ENTRIES {
            return false;
        }
        self.entries.insert((timestamp, nonce))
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
        self.permit.lock().unwrap().take();
    }
}

struct State {
    cfg: ServerConfig,
    sessions: Mutex<HashMap<[u8; 16], Arc<Session>>>,
    permits: Arc<Semaphore>,
    handshake_permits: Arc<Semaphore>,
    replay: Mutex<ReplayCache>,
    budget: Arc<crate::resources::MemoryBudget>,
}

impl State {
    fn new(cfg: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(cfg.max_sessions)),
            handshake_permits: Arc::new(Semaphore::new(cfg.max_pending_handshakes)),
            replay: Mutex::new(ReplayCache::new(cfg.replay_window_secs)),
            budget: crate::resources::MemoryBudget::new(cfg.session_buffer_budget_bytes),
            sessions: Mutex::new(HashMap::new()),
            cfg,
        })
    }

    fn verify_and_record_hello(&self, hello: &Hello) -> bool {
        let now = unix_timestamp_secs();
        if hello.timestamp.abs_diff(now) > self.cfg.replay_window_secs {
            return false;
        }
        let tokens = self.cfg.all_tokens();
        let auth_ok = !tokens.is_empty()
            && tokens
                .iter()
                .fold(false, |acc, t| acc | wire::verify_hello_auth(t, hello));
        if !auth_ok {
            return false;
        }
        self.replay
            .lock()
            .unwrap()
            .check_and_insert(hello.timestamp, hello.nonce, now)
    }

    fn verify_and_record_mux(&self, mux_open: &MuxOpen) -> bool {
        let now = unix_timestamp_secs();
        if mux_open.timestamp.abs_diff(now) > self.cfg.replay_window_secs {
            return false;
        }
        let tokens = self.cfg.all_tokens();
        let auth_ok = !tokens.is_empty()
            && tokens
                .iter()
                .fold(false, |acc, t| acc | wire::verify_mux_auth(t, mux_open));
        if !auth_ok {
            return false;
        }
        self.replay
            .lock()
            .unwrap()
            .check_and_insert(mux_open.timestamp, mux_open.nonce, now)
    }

    fn remove_session(&self, id: &[u8; 16], expected: &Arc<Session>) {
        let removed = {
            let mut sessions = self.sessions.lock().unwrap();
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

    async fn cleanup(&self) {
        let sessions: Vec<_> = self
            .sessions
            .lock()
            .unwrap()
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
        for (_, session) in self.state.sessions.lock().unwrap().drain() {
            session.cancel();
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"server shutdown");
        }
    }
}

fn core_config(cfg: &ServerConfig) -> CoreConfig {
    CoreConfig {
        window_bytes: cfg.window_bytes,
        heartbeat: Duration::from_secs(cfg.heartbeat_secs),
        path_timeout: Duration::from_secs(cfg.path_timeout_secs),
        padding_max_bytes: cfg.padding_max_bytes,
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
    loop {
        tokio::select! {
            accepted = accept_tcp_opt(tcp.as_ref()) => {
                let (socket, addr) = accepted?;
                let _ = socket.set_nodelay(true);
                let Ok(hs_permit) = state.handshake_permits.clone().try_acquire_owned() else {
                    debug!(%addr, "dropping TCP connection: pending handshake limit reached");
                    drop(socket);
                    continue;
                };
                let state = state.clone();
                let acceptor = transport.tcp.clone().context("TCP acceptor missing")?;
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
                        handle_with_alpn(state, io, Kind::Tcp, None, alpn_ok, Some(hs_permit)).await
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
            _ = sweep.tick() => state.cleanup().await,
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
        InitialPreface::Hello(hello) => {
            if !alpn_ok || hello.version != VERSION || !state.verify_and_record_hello(&hello) {
                drop(hs_permit);
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                anyhow::bail!("rejected unauthenticated or invalid hello preface");
            }
            // Authenticated: release the handshake permit so the cap reflects
            // pending *handshakes*, not long-lived stream sessions (bounded by
            // `max_sessions` via the per-session permits). Mirrors the TCP path.
            drop(hs_permit);
            if hello.mode == Mode::Direct {
                return handle_direct_quic(state, send, recv, hello).await;
            }
            let io = transport::wrap_quic_io(send, recv);
            handle_authenticated_hello(state, io, Kind::Quic, Some(conn), hello).await
        }
        InitialPreface::Mux(_) | InitialPreface::NonOtter(_) => {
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
    let addresses = validate_target(&state.cfg, target).await?;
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
    handle_with_alpn(state, io, kind, quic, alpn_ok, None).await
}

async fn handle_with_alpn(
    state: Arc<State>,
    mut io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
    alpn_ok: bool,
    hs_permit: Option<OwnedSemaphorePermit>,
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
        InitialPreface::Mux(mux_open) => {
            if !alpn_ok
                || kind != Kind::Tcp
                || mux_open.version != VERSION
                || !state.verify_and_record_mux(&mux_open)
            {
                drop(hs_permit);
                let _ = io.shutdown().await;
                anyhow::bail!("rejected unauthenticated or invalid mux preface");
            }
            drop(hs_permit);
            serve_mux_connection(state, io).await
        }
        InitialPreface::Hello(hello) => {
            if !alpn_ok || hello.version != VERSION || !state.verify_and_record_hello(&hello) {
                drop(hs_permit);
                let _ = io.shutdown().await;
                anyhow::bail!("rejected unauthenticated or invalid hello preface");
            }
            drop(hs_permit);
            handle_authenticated_hello(state, io, kind, quic, hello).await
        }
        InitialPreface::NonOtter(prefix) => {
            drop(hs_permit);
            if kind == Kind::Tcp {
                handle_non_otter_fallback(&state.cfg, prefix, io).await
            } else {
                let _ = io.shutdown().await;
                anyhow::bail!("rejected non-otter QUIC preface");
            }
        }
    }
}

async fn serve_mux_connection(state: Arc<State>, io: core::BoxIo) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<core::BoxIo>(64);
    let mux_cfg = MuxConfig {
        padding_max_bytes: state.cfg.padding_max_bytes,
        ..MuxConfig::default()
    };
    let mut mux_task = tokio::spawn(mux::serve_mux(io, mux_cfg, tx));
    let mut streams = JoinSet::new();
    let mux_result = loop {
        tokio::select! {
            result = &mut mux_task => {
                break result.context("mux server task panicked")?;
            }
            incoming = rx.recv() => match incoming {
                Some(stream) => {
                    let state = state.clone();
                    streams.spawn(async move {
                        if let Err(error) = handle_mux_stream(state, stream).await {
                            debug!(%error, "mux stream closed");
                        }
                    });
                }
                None => {
                    break mux_task.await.context("mux server task panicked")?;
                }
            }
        }
    };
    while let Some(result) = streams.join_next().await {
        if let Err(error) = result {
            warn!(%error, "mux stream task stopped");
        }
    }
    mux_result
}

async fn handle_mux_stream(state: Arc<State>, mut io: core::BoxIo) -> Result<()> {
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
    let InitialPreface::Hello(hello) = preface else {
        let _ = io.shutdown().await;
        anyhow::bail!("mux stream did not start with HELLO");
    };
    if hello.version != VERSION || !state.verify_and_record_hello(&hello) {
        let _ = io.shutdown().await;
        anyhow::bail!("rejected unauthenticated mux stream hello");
    }
    handle_authenticated_hello(state, io, Kind::Tcp, None, hello).await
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
    cfg: &ServerConfig,
    prefix: Vec<u8>,
    mut io: core::BoxIo,
) -> Result<()> {
    if prefix.is_empty() {
        let _ = io.shutdown().await;
        return Ok(());
    }
    if let Some(addr) = cfg.fallback_addr.as_deref() {
        let addresses = transport::resolve_all(addr).await?;
        let mut upstream = connect_target(&addresses).await?;
        let _ = upstream.set_nodelay(true);
        let mut prefixed = PrefixedIo::new(prefix, io);
        let _ = tokio::io::copy_bidirectional(&mut prefixed, &mut upstream).await;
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

async fn handle_authenticated_hello(
    state: Arc<State>,
    mut io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
    hello: Hello,
) -> Result<()> {
    if hello.mode == Mode::Direct {
        return handle_direct_stream(state, io, hello).await;
    }
    let prepared = match prepare(&state, hello, kind, quic.is_some()).await {
        Ok(prepared) => prepared,
        Err(error) => {
            send_error(&mut io, &error.to_string()).await;
            return Err(error);
        }
    };
    match prepared {
        Prepared::Udp(_permit, _reservation) => {
            wire::write_padded(
                &mut io,
                &Frame::Ready(wire::Ack::default()),
                state.cfg.padding_max_bytes,
            )
            .await?;
            let idle = Duration::from_secs(state.cfg.udp_idle_secs);
            let policy = TargetPolicy::from(&state.cfg);
            match kind {
                Kind::Quic => {
                    io.shutdown().await?;
                    // Keep the receive half alive until the association ends; dropping
                    // it now can STOP_SENDING the client's still-finishing HELLO.
                    let result = crate::udp::run_server_with_policy(
                        quic.context("UDP mode requires QUIC")?,
                        idle,
                        policy,
                    )
                    .await;
                    drop(io);
                    result
                }
                Kind::Tcp => crate::udp::run_stream_server_with_policy(io, idle, policy).await,
            }
        }
        Prepared::Tcp { hello, session } => {
            let ready = wire::write_padded(
                &mut io,
                &Frame::Ready(session.peer.received_ack().await),
                state.cfg.padding_max_bytes,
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
                core_config(&state.cfg),
            )
            .await;
            if session.peer.cancel.is_cancelled() || session.peer.is_finished().await {
                state.remove_session(&hello.session, &session);
            }
            result
        }
    }
}

async fn send_error(io: &mut core::BoxIo, message: &str) {
    let _ = timeout(Duration::from_millis(250), async {
        wire::write(io, &Frame::Error(message.to_owned())).await?;
        io.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await;
}

async fn prepare(state: &Arc<State>, hello: Hello, kind: Kind, has_quic: bool) -> Result<Prepared> {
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
            !state.sessions.lock().unwrap().contains_key(&hello.session),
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
        let addresses = validate_target(&state.cfg, target).await?;
        let socket = connect_target(&addresses).await?;
        socket.set_nodelay(true)?;
        let session = {
            let mut sessions = state.sessions.lock().unwrap();
            ensure!(
                !sessions.contains_key(&hello.session),
                "session id already exists"
            );
            let session = Arc::new(Session {
                resume_key: hello.resume_key,
                peer: Peer::start_with_config_and_reservation(
                    socket,
                    core_config(&state.cfg),
                    Arc::new(reservation),
                ),
                permit: Mutex::new(Some(permit)),
            });
            sessions.insert(hello.session, session.clone());
            session
        };
        state.watch_session(hello.session, &session);
        if !hello.initial_data.is_empty() {
            let initial_len = hello.initial_data.len() as u64;
            if let Err(err) = session
                .peer
                .deliver(0, hello.initial_data.clone(), false)
                .await
            {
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
            .lock()
            .unwrap()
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
    let mut last_error = None;
    for &address in addresses {
        match timeout(Duration::from_secs(10), TcpStream::connect(address)).await {
            Ok(Ok(socket)) => return Ok(socket),
            Ok(Err(error)) => {
                last_error = Some(anyhow::Error::new(error).context("target connect failed"))
            }
            Err(_) => last_error = Some(anyhow::anyhow!("target connect timeout")),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no allowed target addresses")))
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
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return disallowed_ip(IpAddr::V4(ip));
            }
            let segments = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || segments[0] & 0xfe00 == 0xfc00
                || segments[0] & 0xffc0 == 0xfe80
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
                version: VERSION,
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
            peer: Peer::start_with_config(local, core_config(&state.cfg)),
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
                core_config(&state.cfg),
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

    async fn assert_rejection(state: Arc<State>, frame: Frame, expected: &str) {
        let server_secret = state.cfg.token.clone();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle(state, Box::new(server), Kind::Tcp, None));
        wire::write(&mut client, &frame).await.unwrap();
        let response = timeout(Duration::from_secs(2), wire::expect(&mut client))
            .await
            .unwrap()
            .unwrap();
        match response {
            Frame::Error(message) => {
                assert!(message.contains(expected), "{message}");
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
        assert!(replay_state.verify_and_record_hello(&valid));
        assert_silent_close(replay_state, Frame::Hello(valid), true, true).await;
    }

    #[tokio::test]
    async fn authenticated_acl_and_session_limit_errors_send_error_frames() {
        let mut invalid = hello();
        invalid.path_id = 0;
        invalid = sign_hello("server-secret", invalid);
        assert_rejection(state(config()), Frame::Hello(invalid), "nonzero").await;

        assert_rejection(state(config()), Frame::Hello(hello()), "server ACL").await;

        let mut cfg = config();
        cfg.max_sessions = 1;
        let limited = state(cfg);
        let _permit = limited.permits.clone().acquire_owned().await.unwrap();
        assert_rejection(limited, Frame::Hello(hello()), "session limit").await;

        let mut invalid = hello();
        invalid.create = false;
        invalid.target = None;
        invalid = sign_hello("server-secret", invalid);
        assert_rejection(state(config()), Frame::Hello(invalid), "unknown").await;
    }

    #[tokio::test]
    async fn udp_tcp_fallback_requires_permission_and_a_fresh_association() {
        let mut udp = hello();
        udp.mode = Mode::Udp;
        udp.target = None;
        udp = sign_hello("server-secret", udp);
        let mut cfg = config();
        cfg.allow_udp_tcp_fallback = false;
        assert_rejection(
            state(cfg),
            Frame::Hello(udp.clone()),
            "fallback is disabled",
        )
        .await;
        udp.create = false;
        udp = sign_hello("server-secret", udp);
        assert_rejection(state(config()), Frame::Hello(udp), "fresh path").await;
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
        assert_rejection(state(cfg), Frame::Hello(request), "target connect").await;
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
        for (timestamp, nonce) in [(940, [1; 16]), (1_000, [2; 16]), (1_060, [3; 16])] {
            assert!(cache.check_and_insert(timestamp, nonce, now));
            assert!(!cache.check_and_insert(timestamp, nonce, now));
        }
        assert!(!cache.check_and_insert(939, [4; 16], now));
        assert!(!cache.check_and_insert(1_061, [5; 16], now));
        assert_eq!(cache.entries.len(), 3);
    }

    #[test]
    fn replay_cache_preserves_live_entries_at_capacity_and_recovers_after_expiry() {
        let mut cache = ReplayCache::new(60);
        let now = 1_000;
        for i in 0..MAX_REPLAY_ENTRIES {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(cache.check_and_insert(now, nonce, now));
        }
        assert_eq!(cache.entries.len(), MAX_REPLAY_ENTRIES);
        assert!(!cache.check_and_insert(now, [0xff; 16], now));
        assert!(cache.entries.contains(&(now, [0; 16])));
        assert!(!cache.check_and_insert(now, [0; 16], now));

        // The original timestamp remains valid at the inclusive boundary.
        assert!(!cache.check_and_insert(now + 60, [0xff; 16], now + 60));
        assert!(!cache.check_and_insert(now, [0; 16], now + 60));
        assert_eq!(cache.entries.len(), MAX_REPLAY_ENTRIES);

        // A fresh handshake can enter only once the protected entries expire.
        assert!(cache.check_and_insert(now + 61, [0xff; 16], now + 61));
        assert_eq!(cache.entries.len(), 1);
        assert!(!cache.check_and_insert(now, [0; 16], now + 61));
    }

    #[test]
    fn replay_cache_expires_out_of_order_timestamps_without_forgetting_future_entries() {
        let mut cache = ReplayCache::new(60);
        assert!(cache.check_and_insert(1_060, [1; 16], 1_000));
        assert!(cache.check_and_insert(940, [2; 16], 1_000));
        assert!(cache.check_and_insert(1_001, [3; 16], 1_001));
        assert!(!cache.entries.contains(&(940, [2; 16])));
        assert!(cache.entries.contains(&(1_060, [1; 16])));
        assert_eq!(cache.entries.len(), 2);
        assert!(!cache.check_and_insert(1_060, [1; 16], 1_120));
        assert!(cache.check_and_insert(1_121, [4; 16], 1_121));
        assert_eq!(cache.entries.len(), 1);
    }

    #[test]
    fn replay_cache_handles_zero_window_and_timestamp_overflow_boundaries() {
        let mut zero = ReplayCache::new(0);
        assert!(zero.check_and_insert(0, [1; 16], 0));
        assert!(!zero.check_and_insert(0, [1; 16], 0));
        assert!(!zero.check_and_insert(1, [2; 16], 0));
        assert!(zero.check_and_insert(1, [2; 16], 1));
        assert_eq!(zero.entries.len(), 1);

        let mut cache = ReplayCache::new(60);
        assert!(cache.check_and_insert(u64::MAX, [1; 16], u64::MAX - 60));
        assert!(!cache.check_and_insert(u64::MAX, [1; 16], u64::MAX));
        assert!(cache.check_and_insert(u64::MAX - 60, [2; 16], u64::MAX));
        assert!(!cache.check_and_insert(u64::MAX - 61, [3; 16], u64::MAX));
        assert!(!cache.check_and_insert(0, [4; 16], u64::MAX));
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
                version: VERSION,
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
        assert_eq!(payload, b"HTTP/1.1 200 OK\r\n\r\n");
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

    #[tokio::test]
    async fn direct_mode_enforces_acl_silently_without_error_frame() {
        let mut req = hello();
        req.mode = Mode::Direct;
        req.target = Some("127.0.0.1:80".into());
        req = sign_hello("server-secret", req);
        // ACL rejection on Mode::Direct closes cleanly without sending Frame::Error.
        assert_silent_close(state(config()), Frame::Hello(req), true, true).await;
    }
}
