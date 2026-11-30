use crate::{
    config::{load_cert, ClientConfig, ServerConfig},
    core::{AsyncIo, BoxIo},
    mux::{MuxClient, MuxConfig},
    wire::{self, Frame, Kind, MuxOpen, VERSION},
};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    RootCertStore,
};
use std::{
    any::Any,
    net::{SocketAddr, ToSocketAddrs},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::Mutex as AsyncMutex,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

struct PooledMux {
    server: String,
    server_name: String,
    client: MuxClient,
    last_used: Instant,
}

struct PooledQuic {
    server: String,
    server_name: String,
    conn: quinn::Connection,
    active_streams: Arc<AtomicUsize>,
    last_used: Instant,
}

#[derive(Debug)]
pub struct QuicStreamPermit {
    active_streams: Option<Arc<AtomicUsize>>,
}

impl QuicStreamPermit {
    pub fn detached() -> Self {
        Self {
            active_streams: None,
        }
    }

    fn new(active_streams: Arc<AtomicUsize>) -> Self {
        Self {
            active_streams: Some(active_streams),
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

pub struct ClientTransport {
    cfg: ClientConfig,
    connector: TlsConnector,
    endpoint_v4: quinn::Endpoint,
    endpoint_v6: Option<quinn::Endpoint>,
    mux_pool: Mutex<Vec<PooledMux>>,
    mux_connect_lock: AsyncMutex<()>,
    quic_pool: Mutex<Vec<PooledQuic>>,
    quic_connect_lock: AsyncMutex<()>,
    quic_cooldown_until: Mutex<Option<Instant>>,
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

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_POOLED_MUX: usize = 4;
const MUX_SCALE_UP_STREAMS: usize = 8;
const MAX_POOLED_QUIC: usize = 4;
const QUIC_SCALE_UP_STREAMS: usize = 8;
// Keep per-stream receive window at 2 MiB so a single stream cannot accumulate
// enough out-of-order packets/gaps to trip quinn-proto's MAX_CHUNKS (1024)
// assembler limit ("too many gaps in stream buffer") under cross-border UDP
// loss or media-player read backpressure, while still sustaining ~150+ Mbps
// per stream at 100 ms RTT and scaling across streams via QUIC_RECEIVE_WINDOW.
const QUIC_STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
const QUIC_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
const QUIC_SEND_WINDOW: u64 = 8 * 1024 * 1024;
const QUIC_BBR_INITIAL_WINDOW: u64 = 256 * 1024;
const BBR_LOSS_SAMPLE_MIN_BYTES: u64 = 128 * 1024;
const BBR_LOSS_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
const BBR_LOSS_ENGAGE_PCT: u64 = 15;
const BBR_LOSS_RELAX_PCT: u64 = 8;
const BBR_LOSS_MIN_CAP_BYTES: u64 = 32 * 1024;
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

fn bind_tuned_udp_socket(addr: SocketAddr, only_v6: bool) -> Result<std::net::UdpSocket> {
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
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind UDP socket on {addr}"))?;
    socket
        .set_nonblocking(true)
        .context("set UDP socket nonblocking")?;
    tune_udp_socket_buffers(&socket);
    Ok(socket.into())
}

impl ClientTransport {
    pub fn new(cfg: ClientConfig) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let der = load_cert(&cfg.cert_file)?;
        roots
            .add(CertificateDer::from(der.clone()))
            .context("add pinned server certificate")?;
        let tls_builder = if cfg.tls13_only {
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            rustls::ClientConfig::builder()
        };
        let mut tls = tls_builder
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = alpn_bytes(&cfg.tcp_alpn);
        let connector = TlsConnector::from(Arc::new(tls));

        let runtime =
            quinn::default_runtime().context("no async runtime available for QUIC endpoint")?;
        let udp_v4 = bind_tuned_udp_socket("0.0.0.0:0".parse()?, false)?;
        let mut endpoint_v4 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            udp_v4,
            runtime.clone(),
        )?;
        let mut endpoint_v6 = bind_tuned_udp_socket("[::]:0".parse()?, true)
            .ok()
            .and_then(|udp_v6| {
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, udp_v6, runtime).ok()
            });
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
        )?);
        endpoint_v4.set_default_client_config(qcfg.clone());
        if let Some(endpoint) = &mut endpoint_v6 {
            endpoint.set_default_client_config(qcfg);
        }
        Ok(Self {
            cfg,
            connector,
            endpoint_v4,
            endpoint_v6,
            mux_pool: Mutex::new(Vec::new()),
            mux_connect_lock: AsyncMutex::new(()),
            quic_pool: Mutex::new(Vec::new()),
            quic_connect_lock: AsyncMutex::new(()),
            quic_cooldown_until: Mutex::new(None),
        })
    }

    pub fn is_quic_in_cooldown(&self) -> bool {
        let mut guard = self.quic_cooldown_until.lock().unwrap();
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
            *self.quic_cooldown_until.lock().unwrap() = Some(until);
        }
    }

    fn clear_quic_cooldown(&self) {
        *self.quic_cooldown_until.lock().unwrap() = None;
    }

    pub async fn open(&self, kind: Kind) -> Result<BoxIo> {
        match kind {
            Kind::Tcp => {
                if self.cfg.enable_mux {
                    self.open_mux_stream().await
                } else {
                    self.open_raw_tcp().await
                }
            }
            Kind::Quic => {
                let (send, recv, permit) = self.open_quic_bi_guarded().await?;
                Ok(wrap_quic_io_with_permit(send, recv, Some(permit)))
            }
        }
    }

    pub async fn open_quic_bi_guarded(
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
                let conn = self.connect_fresh_quic_connection().await?;
                self.open_quic_stream(&conn).await
            }
        }
    }

    async fn open_raw_tcp(&self) -> Result<BoxIo> {
        let addrs = resolve_all(&self.cfg.server).await?;
        let mut last_error = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(socket) => {
                    connected = Some(socket);
                    break;
                }
                Err(err) => {
                    last_error = Some(
                        anyhow::Error::new(err)
                            .context(format!("connect TCP to {} at {addr}", self.cfg.server)),
                    );
                }
            }
        }
        let socket = connected.ok_or_else(|| {
            last_error.unwrap_or_else(|| anyhow::anyhow!("no TCP addresses available"))
        })?;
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

    fn take_pooled_mux(&self) -> Option<MuxClient> {
        let max_idle = Duration::from_secs(self.cfg.pool_max_idle_secs);
        let mut pool = self.mux_pool.lock().unwrap();
        pool.retain(|entry| {
            !entry.client.is_closed() && !max_idle.is_zero() && entry.last_used.elapsed() < max_idle
        });
        let mut matching = 0usize;
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, entry) in pool.iter().enumerate().rev() {
            if entry.server == self.cfg.server && entry.server_name == self.cfg.server_name {
                matching += 1;
                let active = entry.client.active_streams();
                if active < best_active {
                    best_active = active;
                    best_idx = Some(idx);
                }
            }
        }
        let idx = best_idx?;
        if best_active >= MUX_SCALE_UP_STREAMS && matching < MAX_POOLED_MUX {
            return None;
        }
        let entry = &mut pool[idx];
        entry.last_used = Instant::now();
        Some(entry.client.clone())
    }

    fn evict_mux(&self, target: &MuxClient) {
        let mut pool = self.mux_pool.lock().unwrap();
        pool.retain(|entry| !entry.client.ptr_eq(target) && !entry.client.is_closed());
    }

    async fn open_mux_stream(&self) -> Result<BoxIo> {
        if let Some(client) = self.take_pooled_mux() {
            if let Ok(stream) = client.open_stream().await {
                return Ok(stream);
            }
            self.evict_mux(&client);
        }

        let _guard = self.mux_connect_lock.lock().await;
        if let Some(client) = self.take_pooled_mux() {
            if let Ok(stream) = client.open_stream().await {
                return Ok(stream);
            }
            self.evict_mux(&client);
        }

        let mut tls = self.open_raw_tcp().await?;
        let mut mux_open = MuxOpen {
            version: VERSION,
            timestamp: unix_timestamp_secs(),
            nonce: rand::random(),
            auth_tag: [0u8; 32],
            padding: wire::random_padding(self.cfg.padding_max_bytes),
        };
        mux_open.auth_tag = wire::compute_mux_auth(&self.cfg.token, &mux_open);
        wire::write(&mut tls, &Frame::MuxOpen(mux_open)).await?;

        let mux_cfg = MuxConfig {
            padding_max_bytes: self.cfg.padding_max_bytes,
            ..MuxConfig::default()
        };
        let client = MuxClient::start(tls, mux_cfg);
        let stream = client.open_stream().await?;
        if self.cfg.pool_max_idle_secs > 0 {
            self.mux_pool.lock().unwrap().push(PooledMux {
                server: self.cfg.server.clone(),
                server_name: self.cfg.server_name.clone(),
                client,
                last_used: Instant::now(),
            });
        }
        Ok(stream)
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    fn take_pooled_quic_entry(
        &self,
        acquire_permit: bool,
    ) -> Option<(quinn::Connection, QuicStreamPermit)> {
        let max_idle = Duration::from_secs(self.cfg.pool_max_idle_secs);
        let mut pool = self.quic_pool.lock().unwrap();
        pool.retain(|entry| {
            entry.conn.close_reason().is_none()
                && !max_idle.is_zero()
                && entry.last_used.elapsed() < max_idle
        });
        let mut matching = 0usize;
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, entry) in pool.iter().enumerate().rev() {
            if entry.server == self.cfg.server && entry.server_name == self.cfg.server_name {
                matching += 1;
                let active = entry.active_streams.load(Ordering::Acquire);
                if active < best_active {
                    best_active = active;
                    best_idx = Some(idx);
                }
            }
        }
        let idx = best_idx?;
        if best_active >= QUIC_SCALE_UP_STREAMS && matching < MAX_POOLED_QUIC {
            return None;
        }
        let entry = &mut pool[idx];
        entry.last_used = Instant::now();
        let permit = if acquire_permit {
            entry.active_streams.fetch_add(1, Ordering::AcqRel);
            QuicStreamPermit::new(entry.active_streams.clone())
        } else {
            QuicStreamPermit::detached()
        };
        Some((entry.conn.clone(), permit))
    }

    fn evict_quic_connection(&self, conn: &quinn::Connection) -> bool {
        let mut pool = self.quic_pool.lock().unwrap();
        let before = pool.len();
        pool.retain(|entry| {
            entry.conn.stable_id() != conn.stable_id() && entry.conn.close_reason().is_none()
        });
        pool.len() < before
    }

    async fn connect_fresh_quic_connection(&self) -> Result<quinn::Connection> {
        let addrs = resolve_all(&self.cfg.server).await?;
        let mut last_error = None;
        for addr in addrs {
            let endpoint = match addr {
                SocketAddr::V4(_) => &self.endpoint_v4,
                SocketAddr::V6(_) => match &self.endpoint_v6 {
                    Some(endpoint) => endpoint,
                    None => {
                        last_error = Some(anyhow::anyhow!(
                            "no IPv6 QUIC endpoint available for {addr}"
                        ));
                        continue;
                    }
                },
            };
            let server_name = crate::config::normalize_server_name(&self.cfg.server_name);
            let handshake_timeout = Duration::from_secs(self.cfg.quic_idle_timeout_secs.max(1))
                .min(QUIC_HANDSHAKE_TIMEOUT);
            let result = match endpoint.connect(addr, server_name) {
                Ok(connecting) => match tokio::time::timeout(handshake_timeout, connecting).await {
                    Ok(res) => res.context("QUIC handshake"),
                    Err(_) => Err(anyhow::anyhow!("QUIC handshake timeout")),
                },
                Err(err) => Err(err).context("start QUIC handshake"),
            };
            match result {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    last_error =
                        Some(err.context(format!("connect QUIC to {} at {addr}", self.cfg.server)));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no QUIC addresses available")))
    }

    async fn acquire_quic_connection(
        &self,
        acquire_permit: bool,
    ) -> Result<(quinn::Connection, QuicStreamPermit, bool)> {
        ensure!(!self.is_quic_in_cooldown(), "QUIC transport is in cooldown");
        if let Some((conn, permit)) = self.take_pooled_quic_entry(acquire_permit) {
            return Ok((conn, permit, true));
        }

        let _guard = self.quic_connect_lock.lock().await;
        ensure!(!self.is_quic_in_cooldown(), "QUIC transport is in cooldown");
        if let Some((conn, permit)) = self.take_pooled_quic_entry(acquire_permit) {
            return Ok((conn, permit, true));
        }

        match self.connect_fresh_quic_connection().await {
            Ok(conn) => {
                self.clear_quic_cooldown();
                let permit = if self.cfg.pool_max_idle_secs > 0 {
                    let active_streams = Arc::new(AtomicUsize::new(usize::from(acquire_permit)));
                    self.quic_pool.lock().unwrap().push(PooledQuic {
                        server: self.cfg.server.clone(),
                        server_name: self.cfg.server_name.clone(),
                        conn: conn.clone(),
                        active_streams: active_streams.clone(),
                        last_used: Instant::now(),
                    });
                    if acquire_permit {
                        QuicStreamPermit::new(active_streams)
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
        self.mux_pool.lock().unwrap().clear();
        self.quic_pool.lock().unwrap().clear();
        self.endpoint_v4.close(0u32.into(), b"client shutdown");
        if let Some(endpoint) = &self.endpoint_v6 {
            endpoint.close(0u32.into(), b"client shutdown");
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
            )?);
            let qaddr = resolve_one(&cfg.listen_quic)?;
            let runtime =
                quinn::default_runtime().context("no async runtime available for QUIC endpoint")?;
            let udp = bind_tuned_udp_socket(qaddr, false)?;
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

struct LossGuardedBbrConfig {
    bbr: Arc<quinn::congestion::BbrConfig>,
}

impl LossGuardedBbrConfig {
    fn new(initial_window: u64) -> Self {
        let mut bbr = quinn::congestion::BbrConfig::default();
        bbr.initial_window(initial_window);
        Self { bbr: Arc::new(bbr) }
    }
}

impl quinn::congestion::ControllerFactory for LossGuardedBbrConfig {
    fn build(
        self: Arc<Self>,
        now: Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        let inner = Arc::clone(&self.bbr).build(now, current_mtu);
        Box::new(LossGuardedBbr::new(inner, now, current_mtu))
    }
}

/// Wraps Quinn's BBRv1 controller with a loss-rate safety cap.
///
/// Pure BBRv1 ignores `is_persistent_congestion` and sustained high packet loss
/// from ISP UDP policers, which can cause persistent retransmission storms and
/// out-of-order stream buffer fragmentation. This wrapper stays transparent on
/// normal cross-border random loss (< 15%) and only throttles `window()` when
/// sustained loss reaches >= 15% over a meaningful sample or persistent
/// congestion occurs, then relaxes smoothly once loss falls below 8%.
struct LossGuardedBbr {
    inner: Box<dyn quinn::congestion::Controller>,
    current_mtu: u64,
    last_normal_window: u64,
    loss_cap: Option<u64>,
    sample_started: Instant,
    sample_acked: u64,
    sample_lost: u64,
}

impl LossGuardedBbr {
    fn new(
        inner: Box<dyn quinn::congestion::Controller>,
        now: Instant,
        current_mtu: u16,
    ) -> Self {
        let current_mtu = u64::from(current_mtu).max(1);
        let initial_window = inner.window().max(4 * current_mtu);
        Self {
            inner,
            current_mtu,
            last_normal_window: initial_window,
            loss_cap: None,
            sample_started: now,
            sample_acked: 0,
            sample_lost: 0,
        }
    }

    fn min_cap(&self) -> u64 {
        BBR_LOSS_MIN_CAP_BYTES.max(4 * self.current_mtu)
    }

    fn record_sample_start(&mut self, now: Instant) {
        if self.sample_acked == 0 && self.sample_lost == 0 {
            self.sample_started = now;
        }
    }

    fn record_ack(&mut self, now: Instant, bytes: u64) {
        if bytes > 0 {
            self.record_sample_start(now);
            self.sample_acked = self.sample_acked.saturating_add(bytes);
        }
    }

    fn reset_sample(&mut self, now: Instant) {
        self.sample_started = now;
        self.sample_acked = 0;
        self.sample_lost = 0;
    }

    fn reference_window(&mut self) -> u64 {
        let inner_window = self.inner.window();
        if inner_window > 4 * self.current_mtu {
            self.last_normal_window = inner_window;
            inner_window
        } else {
            self.last_normal_window
        }
    }

    fn evaluate_sample(&mut self, now: Instant) {
        let total = self.sample_acked.saturating_add(self.sample_lost);
        if total < BBR_LOSS_SAMPLE_MIN_BYTES
            || now.saturating_duration_since(self.sample_started) < BBR_LOSS_SAMPLE_INTERVAL
        {
            return;
        }

        let ref_window = self.reference_window();
        let current_effective = self.loss_cap.map_or(ref_window, |cap| cap.min(ref_window));
        let lost_scaled = u128::from(self.sample_lost) * 100;
        let total_u128 = u128::from(total);

        if lost_scaled >= total_u128 * u128::from(BBR_LOSS_ENGAGE_PCT) {
            let next_cap = (current_effective.saturating_mul(3) / 4).max(self.min_cap());
            self.loss_cap = Some(next_cap);
        } else if lost_scaled < total_u128 * u128::from(BBR_LOSS_RELAX_PCT) {
            if let Some(cap) = self.loss_cap {
                let next_cap = cap.saturating_add((cap / 4).max(self.current_mtu));
                if next_cap >= ref_window {
                    self.loss_cap = None;
                } else {
                    self.loss_cap = Some(next_cap);
                }
            }
        }

        self.reset_sample(now);
    }
}

impl quinn::congestion::Controller for LossGuardedBbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
        self.record_ack(now, bytes);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        self.reference_window();
        self.evaluate_sample(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        if is_persistent_congestion {
            let ref_window = self.reference_window();
            let current_effective = self.loss_cap.map_or(ref_window, |cap| cap.min(ref_window));
            self.loss_cap = Some((current_effective / 2).max(self.min_cap()));
            self.reset_sample(now);
            return;
        }
        if lost_bytes > 0 {
            self.record_sample_start(now);
            self.sample_lost = self.sample_lost.saturating_add(lost_bytes);
            self.evaluate_sample(now);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
        self.current_mtu = u64::from(new_mtu).max(1);
        self.last_normal_window = self.last_normal_window.max(4 * self.current_mtu);
        if let Some(cap) = self.loss_cap {
            self.loss_cap = Some(cap.max(self.min_cap()));
        }
    }

    fn window(&self) -> u64 {
        let inner = self.inner.window();
        match self.loss_cap {
            Some(cap) => inner.min(cap),
            None => inner,
        }
    }

    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        let mut metrics = self.inner.metrics();
        metrics.congestion_window = self.window();
        metrics
    }

    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            current_mtu: self.current_mtu,
            last_normal_window: self.last_normal_window,
            loss_cap: self.loss_cap,
            sample_started: self.sample_started,
            sample_acked: self.sample_acked,
            sample_lost: self.sample_lost,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn build_quic_transport_config(
    idle_timeout_secs: u64,
    keepalive_secs: u64,
    datagram_buffer_bytes: usize,
) -> Result<Arc<quinn::TransportConfig>> {
    let mut config = quinn::TransportConfig::default();
    config
        .congestion_controller_factory(Arc::new(LossGuardedBbrConfig::new(
            QUIC_BBR_INITIAL_WINDOW,
        )))
        .stream_receive_window(QUIC_STREAM_RECEIVE_WINDOW.into())
        .receive_window(QUIC_RECEIVE_WINDOW.into())
        .send_window(QUIC_SEND_WINDOW)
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

#[derive(Default)]
struct QuicIoStatus {
    read_error: Option<Arc<io::Error>>,
    write_error: Option<Arc<io::Error>>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    shutdown_complete: bool,
}

#[derive(Default)]
struct QuicIoState {
    status: Mutex<QuicIoStatus>,
    dropped: CancellationToken,
    aborted: CancellationToken,
}

impl QuicIoState {
    fn fail(&self, error: io::Error, writing: bool) {
        let (read_waker, write_waker) = {
            let mut status = self.status.lock().unwrap();
            let slot = if writing {
                &mut status.write_error
            } else {
                &mut status.read_error
            };
            slot.get_or_insert_with(|| Arc::new(error));
            (
                status.read_waker.take(),
                if writing {
                    status.write_waker.take()
                } else {
                    None
                },
            )
        };
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }
}

struct QuicIo {
    local: io::DuplexStream,
    state: Arc<QuicIoState>,
    _permit: Option<QuicStreamPermit>,
}

impl AsyncRead for QuicIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut status = this.state.status.lock().unwrap();
        let filled = buf.filled().len();
        let empty = buf.remaining() == 0;
        let result = Pin::new(&mut this.local).poll_read(cx, buf);
        // Drain buffered bytes before surfacing a pump failure, including at EOF.
        if !empty && buf.filled().len() == filled {
            if let Some(error) = status.read_error.as_ref().or(status.write_error.as_ref()) {
                return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
            }
            if result.is_pending() {
                status.read_waker = Some(cx.waker().clone());
            }
        }
        result
    }
}

impl AsyncWrite for QuicIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut status = this.state.status.lock().unwrap();
        if let Some(error) = &status.write_error {
            return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
        }
        let result = Pin::new(&mut this.local).poll_write(cx, buf);
        if result.is_pending() {
            status.write_waker = Some(cx.waker().clone());
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let status = this.state.status.lock().unwrap();
        if let Some(error) = &status.write_error {
            return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
        }
        Pin::new(&mut this.local).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut status = this.state.status.lock().unwrap();
        if let Some(error) = &status.write_error {
            return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
        }
        let result = Pin::new(&mut this.local).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            // Publish this while holding the same lock used by the EOF handler.
            status.shutdown_complete = true;
        }
        result
    }
}

impl Drop for QuicIo {
    fn drop(&mut self) {
        if !self.state.status.lock().unwrap().shutdown_complete {
            self.state.aborted.cancel();
        }
        self.state.dropped.cancel();
    }
}

fn quic_io(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    permit: Option<QuicStreamPermit>,
) -> impl AsyncIo {
    let (local, bridge) = io::duplex(2 * 1024 * 1024);
    let (mut bridge_read, mut bridge_write) = io::split(bridge);
    let state = Arc::new(QuicIoState::default());
    let send_state = state.clone();
    tokio::spawn(async move {
        let mut send = send;
        let stopped = send.stopped();
        let result = tokio::select! {
            result = io::copy(&mut bridge_read, &mut send) => result.map(|_| ()),
            _ = send_state.aborted.cancelled() => {
                let _ = send.reset(0u32.into());
                return;
            }
            result = stopped => Err(match result {
                Ok(code) => io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("QUIC send stream stopped: {code:?}"),
                ),
                Err(err) => err.into(),
            }),
        };
        match result {
            Ok(()) if send_state.status.lock().unwrap().shutdown_complete => {
                let _ = send.finish();
                // Keep the connection alive until the peer acknowledges the FIN and
                // buffered bytes, even if this stream owns its last live handle.
                match send.stopped().await {
                    Ok(None) => {}
                    result => {
                        let error = match result {
                            Ok(code) => io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("QUIC send stream stopped: {code:?}"),
                            ),
                            Err(err) => err.into(),
                        };
                        send_state.fail(error, true);
                        let _ = send.reset(0u32.into());
                    }
                }
            }
            result => {
                if let Err(err) = result {
                    send_state.fail(err, true);
                }
                let _ = send.reset(0u32.into());
            }
        }
    });
    let recv_state = state.clone();
    tokio::spawn(async move {
        let mut recv = recv;
        let result = tokio::select! {
            result = io::copy(&mut recv, &mut bridge_write) => result,
            _ = recv_state.dropped.cancelled() => {
                let _ = recv.stop(0u32.into());
                return;
            }
        };
        match result {
            Ok(_) => {
                let _ = bridge_write.shutdown().await;
            }
            Err(err) => {
                recv_state.fail(err, false);
                let _ = recv.stop(0u32.into());
            }
        }
    });
    QuicIo {
        local,
        state,
        _permit: permit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, path::PathBuf};
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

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
    async fn tls_localhost_echo_and_address_fallback() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let tcp_acceptor = server.tcp.as_ref().context("TCP server disabled")?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let mut cfg = fixture.client.clone();
            cfg.enable_mux = false;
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
    async fn quic_open_echo_and_clean_close() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?;
            let client = fixture.client(endpoint.local_addr()?)?;
            assert!(client.endpoint_v4.local_addr()?.is_ipv4());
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
                .endpoint_v6
                .as_ref()
                .context("IPv6 endpoint")?
                .local_addr()?
                .is_ipv6());
            let (conn_v4, _server_conn_v4) = connect_quic(&client, &server_v4).await?;
            client.cfg.server = v6_addr.to_string();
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
            client.endpoint_v4.wait_idle().await;
            client
                .endpoint_v6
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
            client.endpoint_v6 = None;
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
    async fn bridge_drains_buffered_bytes_before_reporting_errors() -> Result<()> {
        bounded(async {
            for writing in [false, true] {
                let (local, mut bridge) = io::duplex(64);
                let state = Arc::new(QuicIoState::default());
                let mut stream = QuicIo {
                    local,
                    state: state.clone(),
                    _permit: None,
                };
                bridge.write_all(b"buffered").await?;
                state.fail(
                    io::Error::new(io::ErrorKind::ConnectionReset, "pump failed"),
                    writing,
                );
                let mut bytes = [0; 8];
                stream.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, b"buffered");
                let error = stream.read(&mut [0; 1]).await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                assert_eq!(error.to_string(), "pump failed");
            }
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn invalid_quic_idle_timeout_is_rejected() -> Result<()> {
        let mut fixture = Fixture::new()?;
        assert!(build_quic_transport_config(30, 0, 4096).is_ok());
        assert!(build_quic_transport_config(u64::MAX, 0, 4096).is_err());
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
                        let wire::InitialPreface::Mux(mux_open) = preface else {
                            panic!("expected MuxOpen");
                        };
                        assert!(wire::verify_mux_auth(&token, &mux_open));
                        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
                        let mux_task =
                            tokio::spawn(crate::mux::serve_mux(io, MuxConfig::default(), tx));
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
            let s2 = client.open(Kind::Tcp).await?;
            tokio::try_join!(roundtrip(s1), roundtrip(s2))?;
            assert_eq!(accept_count.load(std::sync::atomic::Ordering::Relaxed), 1);

            // Force idle eviction
            {
                let mut pool = client.mux_pool.lock().unwrap();
                for entry in pool.iter_mut() {
                    entry.last_used = Instant::now() - Duration::from_secs(120);
                }
            }
            let s3 = client.open(Kind::Tcp).await?;
            roundtrip(s3).await?;
            assert_eq!(accept_count.load(std::sync::atomic::Ordering::Relaxed), 2);

            client.close();
            server_task.abort();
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
            let s2 = client.open(Kind::Quic).await?;
            tokio::try_join!(roundtrip(s1), roundtrip(s2))?;
            assert_eq!(conn_count.load(std::sync::atomic::Ordering::Relaxed), 1);
            client.close();
            server_task.abort();

            let mut v6_cfg = fixture.client.clone();
            v6_cfg.server = "[::1]:1".into();
            v6_cfg.quic_cooldown_secs = 30;
            let mut v6_client = ClientTransport::new(v6_cfg)?;
            v6_client.endpoint_v6 = None;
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
                    last_used: Instant::now(),
                });
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: mux1.clone(),
                    last_used: Instant::now(),
                });
            }

            let taken = client.take_pooled_mux().context("expected pooled mux")?;
            assert!(taken.ptr_eq(&mux1));
            assert!(!taken.is_closed());
            assert!(taken.open_stream().await.is_err());
            assert!(!taken.is_closed());

            client.evict_mux(&taken);
            {
                let pool = client.mux_pool.lock().unwrap();
                assert_eq!(pool.len(), 1);
                assert!(pool[0].client.ptr_eq(&mux2));
            }
            let next = client.take_pooled_mux().context("expected remaining mux")?;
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
            let mut held_streams = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..MAX_POOLED_MUX {
                let (c, s) = io::duplex(64 * 1024);
                peers.push(s);
                clients.push(MuxClient::start(Box::new(c), MuxConfig::default()));
            }

            // Single pooled mux stays reused below MUX_SCALE_UP_STREAMS active streams.
            {
                let mut pool = client.mux_pool.lock().unwrap();
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: clients[0].clone(),
                    last_used: Instant::now(),
                });
            }
            for _ in 0..(MUX_SCALE_UP_STREAMS - 1) {
                let taken = client.take_pooled_mux().context("expected reuse")?;
                assert!(taken.ptr_eq(&clients[0]));
                held_streams.push(taken.open_stream().await?);
            }
            // One more stream hits the threshold (8 active); next call signals scale-up (None).
            let taken = client
                .take_pooled_mux()
                .context("expected 8th stream reuse")?;
            held_streams.push(taken.open_stream().await?);
            assert!(client.take_pooled_mux().is_none());

            // Adding a second idle connection causes least-loaded selection to pick it.
            {
                let mut pool = client.mux_pool.lock().unwrap();
                pool.push(PooledMux {
                    server: fixture.client.server.clone(),
                    server_name: fixture.client.server_name.clone(),
                    client: clients[1].clone(),
                    last_used: Instant::now(),
                });
            }
            let picked = client
                .take_pooled_mux()
                .context("expected least-loaded mux")?;
            assert!(picked.ptr_eq(&clients[1]));

            // At MAX_POOLED_MUX all at >= threshold, pool stops scaling and reuses least-loaded.
            for idx in 1..MAX_POOLED_MUX {
                if idx >= 2 {
                    client.mux_pool.lock().unwrap().push(PooledMux {
                        server: fixture.client.server.clone(),
                        server_name: fixture.client.server_name.clone(),
                        client: clients[idx].clone(),
                        last_used: Instant::now(),
                    });
                }
                for _ in 0..MUX_SCALE_UP_STREAMS {
                    held_streams.push(clients[idx].open_stream().await?);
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

        let tuned_v4 = bind_tuned_udp_socket("127.0.0.1:0".parse()?, false)?;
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

            let tuned_v6 = bind_tuned_udp_socket("[::1]:0".parse()?, true)?;
            let tuned_v6_ref = SockRef::from(&tuned_v6);
            assert!(tuned_v6.local_addr()?.is_ipv6());
            assert!(tuned_v6_ref.only_v6()?);
            assert!(tuned_v6_ref.recv_buffer_size()? >= base_v6_recv);
            assert!(tuned_v6_ref.send_buffer_size()? >= base_v6_send);

            let dual_v6 = bind_tuned_udp_socket("[::1]:0".parse()?, false)?;
            assert!(dual_v6.local_addr()?.is_ipv6());
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quic_pool_scales_balances_caps_and_tracks_permits() -> Result<()> {
        bounded(async {
            let fixture = Fixture::new()?;
            let server = ServerTransport::new(&fixture.server)?;
            let endpoint = server.quic.as_ref().context("QUIC server disabled")?.clone();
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
                assert_eq!(pool[0].active_streams.load(Ordering::Acquire), QUIC_SCALE_UP_STREAMS);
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
        // quinn-proto 0.11.19 enforces COMPACT_THRESHOLD = 2048 and MAX_CHUNKS = 1024
        // in its stream Assembler. Even at minimum 1200 B QUIC MTU (~1150 B STREAM payload),
        // a 2 MiB per-stream receive window keeps full-packet counts below COMPACT_THRESHOLD
        // and worst-case 50% alternating gaps strictly below MAX_CHUNKS.
        const MIN_FULL_STREAM_PAYLOAD: u32 = 1150;
        const QUINN_COMPACT_THRESHOLD: u32 = 2048;
        const QUINN_MAX_CHUNKS: u32 = 1024;

        let max_full_packets = QUIC_STREAM_RECEIVE_WINDOW / MIN_FULL_STREAM_PAYLOAD;
        let max_alternating_gaps = QUIC_STREAM_RECEIVE_WINDOW / (2 * MIN_FULL_STREAM_PAYLOAD);
        assert!(max_full_packets < QUINN_COMPACT_THRESHOLD);
        assert!(max_alternating_gaps < QUINN_MAX_CHUNKS);
        assert!(QUIC_RECEIVE_WINDOW >= QUIC_STREAM_RECEIVE_WINDOW * QUIC_SCALE_UP_STREAMS as u32);
        assert!(QUIC_SEND_WINDOW >= u64::from(QUIC_STREAM_RECEIVE_WINDOW));
        assert!(QUIC_BBR_INITIAL_WINDOW <= u64::from(QUIC_STREAM_RECEIVE_WINDOW));
    }

    #[test]
    fn loss_guarded_bbr_handles_moderate_severe_probe_rtt_and_persistent_loss() {
        use quinn::congestion::{Controller, ControllerFactory};
        use std::sync::atomic::AtomicU64;

        #[derive(Clone)]
        struct StubController {
            window: Arc<AtomicU64>,
            initial: u64,
        }

        impl Controller for StubController {
            fn on_congestion_event(
                &mut self,
                _now: Instant,
                _sent: Instant,
                _is_persistent_congestion: bool,
                _lost_bytes: u64,
            ) {
            }

            fn on_mtu_update(&mut self, _new_mtu: u16) {}

            fn window(&self) -> u64 {
                self.window.load(Ordering::Acquire)
            }

            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(self.clone())
            }

            fn initial_window(&self) -> u64 {
                self.initial
            }

            fn into_any(self: Box<Self>) -> Box<dyn Any> {
                self
            }
        }

        let t0 = Instant::now();
        let inner_window = Arc::new(AtomicU64::new(1024 * 1024));
        let mut ctrl = LossGuardedBbr::new(
            Box::new(StubController {
                window: inner_window.clone(),
                initial: QUIC_BBR_INITIAL_WINDOW,
            }),
            t0,
            1200,
        );
        assert_eq!(ctrl.initial_window(), QUIC_BBR_INITIAL_WINDOW);
        assert_eq!(ctrl.window(), 1024 * 1024);

        // 1. Moderate ~10% random cross-border loss: stays completely transparent (pure BBR).
        ctrl.record_ack(t0, 180 * 1024);
        ctrl.on_congestion_event(t0 + Duration::from_millis(120), t0, false, 20 * 1024);
        ctrl.on_end_acks(t0 + Duration::from_millis(120), 0, false, Some(10));
        assert_eq!(ctrl.loss_cap, None);
        assert_eq!(ctrl.window(), 1024 * 1024);

        // 2. Microburst within < BBR_LOSS_SAMPLE_INTERVAL: does not prematurely clamp.
        let t1 = t0 + Duration::from_millis(200);
        ctrl.record_ack(t1, 80 * 1024);
        ctrl.on_congestion_event(t1 + Duration::from_millis(10), t1, false, 80 * 1024);
        assert_eq!(ctrl.loss_cap, None);
        assert_eq!(ctrl.window(), 1024 * 1024);

        // 3. Sustained severe loss (>= 15% over >= 100 ms & >= 128 KiB): steps down 25%.
        let t2 = t1 + Duration::from_millis(120);
        ctrl.on_end_acks(t2, 0, false, Some(20));
        assert_eq!(ctrl.loss_cap, Some(768 * 1024));
        assert_eq!(ctrl.window(), 768 * 1024);
        assert_eq!(ctrl.metrics().congestion_window, 768 * 1024);

        // 4. Hysteresis deadband (~10% loss while capped): holds cap steady without oscillating.
        let t3 = t2 + Duration::from_millis(10);
        ctrl.record_ack(t3, 180 * 1024);
        ctrl.on_congestion_event(t3 + Duration::from_millis(120), t3, false, 20 * 1024);
        ctrl.on_end_acks(t3 + Duration::from_millis(120), 0, false, Some(30));
        assert_eq!(ctrl.loss_cap, Some(768 * 1024));

        // 5. ProbeRtt dip (inner.window() == 4 * mtu): exposes ProbeRtt's smaller window
        //    and does NOT falsely clear loss_cap on a clean sample during ProbeRtt.
        inner_window.store(4 * 1200, Ordering::Release);
        assert_eq!(ctrl.window(), 4 * 1200);
        let t4 = t3 + Duration::from_millis(200);
        ctrl.record_ack(t4, 200 * 1024);
        ctrl.on_end_acks(t4 + Duration::from_millis(120), 0, false, Some(40));
        // 768 KiB * 1.25 = 960 KiB < last_normal_window (1024 KiB) -> still capped!
        assert_eq!(ctrl.loss_cap, Some(960 * 1024));
        assert_eq!(ctrl.window(), 4 * 1200);

        // 6. Exits ProbeRtt, clean sample (< 8% loss) relaxes cap above inner window -> releases.
        inner_window.store(1024 * 1024, Ordering::Release);
        assert_eq!(ctrl.window(), 960 * 1024);
        let t5 = t4 + Duration::from_millis(200);
        ctrl.record_ack(t5, 200 * 1024);
        ctrl.on_end_acks(t5 + Duration::from_millis(120), 0, false, Some(50));
        assert_eq!(ctrl.loss_cap, None);
        assert_eq!(ctrl.window(), 1024 * 1024);

        // 7. Persistent congestion immediately halves effective window down to min_cap floor.
        let t6 = t5 + Duration::from_millis(200);
        ctrl.on_congestion_event(t6, t6, true, 1200);
        assert_eq!(ctrl.loss_cap, Some(512 * 1024));
        assert_eq!(ctrl.window(), 512 * 1024);
        for _ in 0..8 {
            ctrl.on_congestion_event(t6, t6, true, 1200);
        }
        assert_eq!(ctrl.loss_cap, Some(BBR_LOSS_MIN_CAP_BYTES));
        assert_eq!(ctrl.window(), BBR_LOSS_MIN_CAP_BYTES);

        // 8. Factory constructs real Bbr-backed controller and preserves state across clone_box.
        let factory = Arc::new(LossGuardedBbrConfig::new(QUIC_BBR_INITIAL_WINDOW));
        let mut real_ctrl = factory.build(t0, 1200);
        assert_eq!(real_ctrl.initial_window(), QUIC_BBR_INITIAL_WINDOW);
        assert_eq!(real_ctrl.window(), QUIC_BBR_INITIAL_WINDOW);
        real_ctrl.on_congestion_event(t0, t0, true, 1200);
        assert_eq!(real_ctrl.window(), QUIC_BBR_INITIAL_WINDOW / 2);
        let cloned = real_ctrl.clone_box();
        assert_eq!(cloned.window(), QUIC_BBR_INITIAL_WINDOW / 2);
    }
}
