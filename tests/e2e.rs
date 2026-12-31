//! Real loopback SOCKS5 -> otter client -> authenticated carrier -> target tests.
//! No transport, proxy session, or local admin endpoint is mocked.

use anyhow::{bail, ensure, Context, Result};
use lantao_proxy::{client, config, init_crypto, server, wire};
use serde_json::Value;
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{sleep, sleep_until, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_millis(10);
const STREAM_BYTES: usize = 2 * 1024 * 1024 + 137;

#[path = "support/http_persistence.rs"]
mod http_persistence;

async fn bounded(future: impl Future<Output = Result<()>>) -> Result<()> {
    timeout(Duration::from_secs(25), future)
        .await
        .context("E2E test exceeded its deadline")?
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "otter-e2e-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct Options {
    tcp: bool,
    quic: bool,
    server_quic: bool,
    prefer_quic: bool,
    prewarm: bool,
    enable_mux: bool,
    fast_path: bool,
    private_targets: bool,
    invalid_token: bool,
    forward_tcp: bool,
    fallback_addr: Option<String>,
    extra_tokens: Vec<String>,
    client_token: Option<String>,
    quic_cooldown_secs: u64,
    quic_idle_timeout_secs: u64,
    quic_keepalive_secs: u64,
    client_budget: Option<usize>,
    server_budget: Option<usize>,
    wire_version: u16,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            tcp: true,
            quic: true,
            server_quic: true,
            prefer_quic: true,
            prewarm: true,
            enable_mux: true,
            fast_path: true,
            private_targets: true,
            invalid_token: false,
            forward_tcp: false,
            fallback_addr: None,
            extra_tokens: Vec::new(),
            client_token: None,
            quic_cooldown_secs: 60,
            quic_idle_timeout_secs: 30,
            quic_keepalive_secs: 5,
            client_budget: None,
            server_budget: None,
            // Pin v3 by default so the existing suite keeps covering
            // v3 compatibility; v4 tests opt in explicitly. (Imported
            // invitations now announce v4, hence the explicit pin.)
            wire_version: 3,
        }
    }
}

impl Options {
    fn only(quic: bool) -> Self {
        Self {
            tcp: !quic,
            quic,
            prefer_quic: quic,
            ..Self::default()
        }
    }
}

#[derive(Clone)]
struct TcpFault {
    blocked: Arc<AtomicBool>,
    lost: CancellationToken,
}

impl TcpFault {
    fn cut(&self) {
        self.blocked.store(true, Ordering::Release);
        self.lost.cancel();
    }
}

struct Fixture {
    tasks: JoinSet<Result<()>>,
    cfg: config::ClientConfig,
    fault: Option<TcpFault>,
    tcp_accepts: Arc<AtomicUsize>,
    _dir: TempDir,
}

// Hold reservations until just before run() binds. Reserving TCP and UDP together
// avoids collisions between concurrently running fixtures using the same port.
async fn reserve_carriers() -> Result<(TcpListener, UdpSocket)> {
    const ATTEMPTS: usize = 256;
    // After the OS-selected UDP port fails TCP reservation, sample the dynamic
    // port range instead of walking a long, contiguous Windows exclusion range.
    let mut rejected = Vec::new();
    for attempt in 1..=ATTEMPTS {
        let port = if attempt == 1 {
            0
        } else {
            49152 + rand::random::<u16>() % 16384
        };
        let udp = match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(socket) => socket,
            Err(error) if attempt == ATTEMPTS => {
                return Err(error).context("could not reserve UDP test port")
            }
            Err(_) => continue,
        };
        let addr = udp.local_addr()?;
        match TcpListener::bind(addr).await {
            Ok(tcp) => return Ok((tcp, udp)),
            Err(error) if attempt == ATTEMPTS => {
                return Err(error).with_context(|| {
                    format!("could not reserve a loopback TCP/UDP port pair after {ATTEMPTS} attempts (last TCP address: {addr})")
                });
            }
            Err(_) => rejected.push(udp),
        }
    }
    unreachable!("the final bind attempt always returns")
}

#[tokio::test]
async fn carrier_reservations_hold_distinct_matching_ports() -> Result<()> {
    let (tcp, udp) = reserve_carriers().await?;
    let (other_tcp, other_udp) = reserve_carriers().await?;
    assert_eq!(tcp.local_addr()?, udp.local_addr()?);
    assert_eq!(other_tcp.local_addr()?, other_udp.local_addr()?);
    assert_ne!(tcp.local_addr()?, other_tcp.local_addr()?);
    Ok(())
}

async fn stop_tasks(tasks: &mut JoinSet<Result<()>>) -> Result<()> {
    tasks.abort_all();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(result) => result?,
            Err(error) if error.is_cancelled() => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl Fixture {
    async fn start(options: Options) -> Result<Self> {
        init_crypto();
        let dir = TempDir::new()?;
        config::setup_server(&dir.0, "localhost", "127.0.0.1:0")?;
        let client_file = dir.0.join("client.toml");
        config::import_invitation(&dir.0.join("invitation.json"), &client_file)?;
        let mut server_cfg = config::load_server(&dir.0.join("server.toml"))?;
        let mut cfg = config::load_client(&client_file)?;
        let (frontend, udp_reservation) = reserve_carriers().await?;
        let advertised = frontend.local_addr()?;
        let backend = if options.forward_tcp {
            Some(TcpListener::bind("127.0.0.1:0").await?)
        } else {
            None
        };
        let tcp_addr = match &backend {
            Some(listener) => listener.local_addr()?,
            None => advertised,
        };
        server_cfg.listen_tcp = tcp_addr.to_string();
        server_cfg.enable_quic = options.server_quic;
        server_cfg.listen_quic = if options.server_quic {
            advertised.to_string()
        } else {
            String::new()
        };
        server_cfg.fallback_addr = options.fallback_addr;
        server_cfg.tokens = options.extra_tokens;
        server_cfg.allow_private_targets = options.private_targets;
        server_cfg.window_bytes = 256 * 1024;
        server_cfg.heartbeat_secs = 1;
        server_cfg.path_timeout_secs = 4;
        server_cfg.session_idle_secs = 10;
        server_cfg.udp_idle_secs = 10;
        cfg.server = advertised.to_string();
        cfg.enable_tcp = options.tcp;
        cfg.enable_quic = options.quic;
        cfg.prefer_quic = options.prefer_quic;
        cfg.prewarm_standby = options.prewarm;
        cfg.enable_mux = options.enable_mux;
        cfg.fast_path = options.fast_path;
        cfg.quic_cooldown_secs = options.quic_cooldown_secs;
        cfg.quic_idle_timeout_secs = options.quic_idle_timeout_secs;
        cfg.quic_keepalive_secs = options.quic_keepalive_secs;
        cfg.window_bytes = server_cfg.window_bytes;
        cfg.heartbeat_secs = server_cfg.heartbeat_secs;
        cfg.path_timeout_secs = server_cfg.path_timeout_secs;
        cfg.reconnect_initial_ms = 10;
        cfg.reconnect_max_ms = 40;
        cfg.allow_udp_tcp_fallback = true;
        cfg.wire_version = options.wire_version;
        if let Some(limit) = options.client_budget {
            cfg.session_buffer_budget_bytes = limit;
        }
        if let Some(limit) = options.server_budget {
            server_cfg.session_buffer_budget_bytes = limit;
        }
        if let Some(token) = options.client_token {
            cfg.token = token;
        }
        if options.invalid_token {
            cfg.token.push_str("-invalid");
        }
        let socks_reservation = TcpListener::bind("127.0.0.1:0").await?;
        let admin_reservation = TcpListener::bind("127.0.0.1:0").await?;
        cfg.socks_listen = socks_reservation.local_addr()?.to_string();
        cfg.admin_listen = admin_reservation.local_addr()?.to_string();
        server_cfg.validate()?;
        cfg.validate()?;

        let mut tasks = JoinSet::new();
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let fault = if options.forward_tcp {
            let fault = TcpFault {
                blocked: Arc::new(AtomicBool::new(false)),
                lost: CancellationToken::new(),
            };
            let control = fault.clone();
            let accepts = tcp_accepts.clone();
            tasks.spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = frontend.accept() => {
                            let (mut local, _) = accepted?;
                            accepts.fetch_add(1, Ordering::AcqRel);
                            if control.blocked.load(Ordering::Acquire) {
                                continue;
                            }
                            let lost = control.lost.clone();
                            connections.spawn(async move {
                                let mut remote = TcpStream::connect(tcp_addr).await?;
                                tokio::select! {
                                    _ = lost.cancelled() => Ok::<_, anyhow::Error>(()),
                                    result = tokio::io::copy_bidirectional(&mut local, &mut remote) => {
                                        result?;
                                        Ok(())
                                    }
                                }
                            });
                        }
                        Some(result) = connections.join_next(), if !connections.is_empty() => {
                            result??;
                        }
                    }
                }
            });
            Some(fault)
        } else {
            drop(frontend);
            None
        };
        drop((backend, udp_reservation));
        tasks.spawn(server::run(server_cfg));
        // The server binds its QUIC endpoint before its TCP listener. Reaching
        // this listener therefore establishes readiness for both carriers.
        timeout(WAIT, async {
            loop {
                if TcpStream::connect(tcp_addr).await.is_ok() {
                    return;
                }
                sleep(POLL).await;
            }
        })
        .await
        .context("server did not start")?;
        drop((socks_reservation, admin_reservation));
        tasks.spawn(client::run(cfg.clone()));
        let fixture = Self {
            tasks,
            cfg,
            fault,
            tcp_accepts,
            _dir: dir,
        };
        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        Ok(fixture)
    }

    async fn status(&self) -> Result<Value> {
        let text = timeout(WAIT, client::run_admin_command(&self.cfg, "status --json"))
            .await
            .context("admin status timed out")??;
        serde_json::from_str(&text).context("admin returned invalid status JSON")
    }

    async fn wait_status(&self, predicate: impl Fn(&Value) -> bool) -> Result<Value> {
        let mut last = None;
        timeout(WAIT, async {
            loop {
                if let Ok(status) = self.status().await {
                    if predicate(&status) {
                        return status;
                    }
                    last = Some(status);
                }
                sleep(POLL).await;
            }
        })
        .await
        .with_context(|| format!("expected status was not reached; last status: {last:?}"))
    }

    async fn path(&self, kind: &str, carriers: u64) -> Result<Value> {
        self.wait_status(|status| {
            status["active_tcp_sessions"] == 1
                && status["sessions"][0]["kind"] == kind
                && status["sessions"][0]["carriers"] == carriers
        })
        .await
    }

    async fn stop(&mut self) -> Result<()> {
        stop_tasks(&mut self.tasks).await
    }
}

#[derive(Clone)]
enum TargetMode {
    Echo,
    EchoWithTail { tail: Vec<u8> },
    AfterEof { prefix: Vec<u8>, tail: Vec<u8> },
}

struct TcpTarget {
    tasks: JoinSet<Result<()>>,
    address: SocketAddr,
    accepts: Arc<AtomicUsize>,
    progress: Arc<AtomicUsize>,
    finished: mpsc::UnboundedReceiver<Result<Vec<u8>>>,
}

impl TcpTarget {
    async fn start(mode: TargetMode) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let accepts = Arc::new(AtomicUsize::new(0));
        let progress = Arc::new(AtomicUsize::new(0));
        let accepted = accepts.clone();
        let received = progress.clone();
        let (tx, finished) = mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    socket = listener.accept() => {
                        let (mut socket, _) = socket?;
                        socket.set_nodelay(true)?;
                        accepted.fetch_add(1, Ordering::AcqRel);
                        let mode = mode.clone();
                        let progress = received.clone();
                        workers.spawn(async move {
                            let mut all = Vec::new();
                            match mode {
                                TargetMode::Echo | TargetMode::EchoWithTail { .. } => {
                                    let mut buffer = [0; 16 * 1024];
                                    loop {
                                        let n = socket.read(&mut buffer).await?;
                                        if n == 0 { break; }
                                        all.extend_from_slice(&buffer[..n]);
                                        progress.fetch_add(n, Ordering::AcqRel);
                                        socket.write_all(&buffer[..n]).await?;
                                    }
                                    if let TargetMode::EchoWithTail { tail } = mode {
                                        socket.write_all(&tail).await?;
                                    }
                                }
                                TargetMode::AfterEof { prefix, tail } => {
                                    socket.write_all(&prefix).await?;
                                    socket.read_to_end(&mut all).await?;
                                    progress.store(all.len(), Ordering::Release);
                                    // The response tail is deliberately produced only after EOF.
                                    sleep(Duration::from_millis(20)).await;
                                    socket.write_all(&tail).await?;
                                }
                            }
                            socket.shutdown().await?;
                            Ok::<_, anyhow::Error>(all)
                        });
                    }
                    Some(result) = workers.join_next(), if !workers.is_empty() => {
                        tx.send(result.context("target task panicked")?)
                            .map_err(|_| anyhow::anyhow!("target result receiver closed"))?;
                    }
                }
            }
        });
        Ok(Self {
            tasks,
            address,
            accepts,
            progress,
            finished,
        })
    }

    async fn wait_progress(&self, bytes: usize) -> Result<()> {
        timeout(WAIT, async {
            while self.progress.load(Ordering::Acquire) < bytes {
                sleep(POLL).await;
            }
        })
        .await
        .context("target did not receive enough data")
    }

    async fn received(&mut self) -> Result<Vec<u8>> {
        timeout(WAIT, self.finished.recv())
            .await
            .context("target did not finish")?
            .context("target stopped without a result")?
    }

    async fn stop(&mut self) -> Result<()> {
        stop_tasks(&mut self.tasks).await?;
        ensure!(
            self.accepts.load(Ordering::Acquire) == 1,
            "target reconnected"
        );
        Ok(())
    }
}

async fn socks_request(fixture: &Fixture, command: u8, target: SocketAddr) -> Result<TcpStream> {
    let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
    socket.set_nodelay(true)?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    ensure!(method == [5, 0], "SOCKS no-auth negotiation failed");
    let SocketAddr::V4(target) = target else {
        bail!("these loopback tests use IPv4 targets")
    };
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).await?;
    Ok(socket)
}

async fn socks_reply(socket: &mut TcpStream) -> Result<SocketAddr> {
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    ensure!(reply[..4] == [5, 0, 0, 1], "SOCKS failure: {reply:?}");
    Ok(SocketAddrV4::new(
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    )
    .into())
}

async fn socks_connect(fixture: &Fixture, address: SocketAddr) -> Result<TcpStream> {
    let mut socket = socks_request(fixture, 1, address).await?;
    socks_reply(&mut socket).await?;
    Ok(socket)
}

// Every eight-byte word depends on its absolute position, so offset mistakes and
// duplicate chunks cannot hide behind a short repeating payload.
fn payload(bytes: usize) -> Vec<u8> {
    (0..bytes)
        .map(|i| {
            let word = (i as u64 / 8)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(17);
            word.to_le_bytes()[i % 8]
        })
        .collect()
}

async fn roundtrip(quic: bool) -> Result<()> {
    let mut fixture = Fixture::start(Options::only(quic)).await?;
    let mut target = TcpTarget::start(TargetMode::Echo).await?;
    let mut socket = socks_connect(&fixture, target.address).await?;
    fixture.path(if quic { "quic" } else { "tcp" }, 1).await?;
    let expected = payload(384 * 1024 + 23);
    socket.write_all(&expected).await?;
    socket.shutdown().await?;
    let mut received = Vec::new();
    socket.read_to_end(&mut received).await?;
    ensure!(received == expected, "SOCKS roundtrip changed bytes");
    ensure!(target.received().await? == expected, "target bytes differ");
    fixture
        .wait_status(|status| status["active_tcp_sessions"] == 0)
        .await?;
    fixture.stop().await?;
    target.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_tcp_connect_over_quic() -> Result<()> {
    bounded(roundtrip(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_tcp_connect_over_tls() -> Result<()> {
    bounded(roundtrip(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_v4_tcp_mux_direct_and_resumable() -> Result<()> {
    bounded(async {
        for fast_path in [true, false] {
            let mut fixture = Fixture::start(Options {
                fast_path,
                wire_version: 4,
                ..Options::only(false)
            })
            .await?;
            ensure!(fixture.cfg.wire_version == 4);
            let mut target = TcpTarget::start(TargetMode::Echo).await?;
            let mut socket = socks_connect(&fixture, target.address).await?;
            fixture.path("tcp", 1).await?;
            let expected = payload(256 * 1024 + 17);
            socket.write_all(&expected).await?;
            socket.shutdown().await?;
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await?;
            ensure!(received == expected, "v4 SOCKS roundtrip changed bytes");
            ensure!(target.received().await? == expected);
            fixture
                .wait_status(|status| status["active_tcp_sessions"] == 0)
                .await?;
            fixture.stop().await?;
            target.stop().await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_v4_udp_over_tcp_fallback_and_quic_datagrams() -> Result<()> {
    bounded(udp_forwarding_versioned(false, true, 4)).await?;
    bounded(udp_forwarding_versioned(true, true, 4)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_v4_preface_never_reaches_tcp_fallback() -> Result<()> {
    bounded(async {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin_listener.local_addr()?;
        let accepts = Arc::new(AtomicUsize::new(0));
        let origin_accepts = accepts.clone();
        let mut origin_tasks = JoinSet::new();
        origin_tasks.spawn(async move {
            loop {
                let (mut socket, _) = origin_listener.accept().await?;
                origin_accepts.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = socket.read(&mut buf).await?;
                        if n == 0 {
                            return Ok::<_, anyhow::Error>(());
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\n\r\nfallback").await;
                    let _ = socket.shutdown().await;
                    Ok(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });
        let mut fixture = Fixture::start(Options {
            tcp: true,
            quic: false,
            server_quic: false,
            prefer_quic: false,
            prewarm: false,
            fallback_addr: Some(origin_addr.to_string()),
            ..Options::default()
        })
        .await?;

        // Recognised v4 Hello shape, malformed body: closed silently,
        // and the fallback origin is never contacted.
        let mut probe = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        probe
            .write_all(&[0, 0, 0, 5, 0x00, 0x00, 0x04, 0xff, 0xff])
            .await?;
        probe.flush().await?;
        let mut resp = Vec::new();
        let read_res = timeout(WAIT, probe.read_to_end(&mut resp)).await?;
        ensure!(
            matches!(read_res, Ok(0) | Err(_)) && resp.is_empty(),
            "invalid v4 preface received fallback/oracle bytes: {resp:?}"
        );
        sleep(Duration::from_millis(200)).await;
        ensure!(
            accepts.load(Ordering::Acquire) == 0,
            "invalid v4 preface was spliced to fallback"
        );

        // Genuinely unrecognised bytes still reach the fallback.
        let mut probe = connect_tls(&fixture.cfg, &[b"http/1.1"]).await?;
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        probe.flush().await?;
        let mut resp = Vec::new();
        probe.read_to_end(&mut resp).await?;
        ensure!(
            resp.starts_with(b"HTTP/1.1 200 OK"),
            "ordinary probe no longer reaches fallback: {resp:?}"
        );
        ensure!(accepts.load(Ordering::Acquire) == 1);
        fixture.stop().await?;
        stop_tasks(&mut origin_tasks).await
    })
    .await
}

async fn budget_refusal_and_recovery(client_limited: bool) -> Result<()> {
    for quic in [false, true] {
        for fast_path in [true, false] {
            let charge = if fast_path {
                lantao_proxy::resources::DIRECT_SESSION_CHARGE
            } else {
                lantao_proxy::resources::session_charge(256 * 1024)
            };
            let mut fixture = Fixture::start(Options {
                fast_path,
                prewarm: false,
                client_budget: client_limited.then_some(charge),
                server_budget: (!client_limited).then_some(charge),
                ..Options::only(quic)
            })
            .await?;
            let mut target = TcpTarget::start(TargetMode::Echo).await?;
            let mut first = socks_connect(&fixture, target.address).await?;
            first.write_all(b"first").await?;
            let mut echoed = [0; 5];
            first.read_exact(&mut echoed).await?;
            ensure!(&echoed == b"first", "first session failed");
            fixture
                .wait_status(|s| s["session_budget"]["reserved_bytes"] == charge)
                .await?;

            let mut byte = [0];
            if client_limited {
                // Local admission is known before the success response.
                let mut refused = socks_request(&fixture, 1, target.address).await?;
                let mut response = [0; 10];
                timeout(WAIT, refused.read_exact(&mut response)).await??;
                ensure!(
                    response[..4] == [5, 1, 0, 1],
                    "expected local SOCKS refusal: {response:?}"
                );
            } else {
                // Remote admission is still reported after local acknowledgement.
                let mut refused = socks_connect(&fixture, target.address).await?;
                ensure!(
                    matches!(
                        timeout(WAIT, refused.read(&mut byte)).await?,
                        Ok(0) | Err(_)
                    ),
                    "budget refusal delivered unexpected bytes"
                );
            }
            if client_limited {
                fixture
                    .wait_status(|s| s["session_budget"]["rejected"].as_u64().unwrap_or(0) > 0)
                    .await?;
            }
            ensure!(
                target.accepts.load(Ordering::Acquire) == 1,
                "refused session reached target"
            );
            first.write_all(b"alive").await?;
            first.read_exact(&mut echoed).await?;
            ensure!(&echoed == b"alive", "refusal disrupted admitted session");
            first.shutdown().await?;
            ensure!(first.read(&mut byte).await? == 0, "expected EOF");
            ensure!(
                target.received().await? == b"firstalive",
                "admitted data changed"
            );
            fixture
                .wait_status(|s| s["session_budget"]["reserved_bytes"] == 0)
                .await?;
            // Server-side ACK/carrier teardown may finish just after client cleanup.
            let mut recovered = timeout(WAIT, async {
                loop {
                    let mut socket = socks_connect(&fixture, target.address).await?;
                    if socket.write_all(b"again").await.is_ok()
                        && socket.read_exact(&mut echoed).await.is_ok()
                    {
                        return Ok::<_, anyhow::Error>(socket);
                    }
                    sleep(POLL).await;
                }
            })
            .await??;
            ensure!(&echoed == b"again", "recovered session corrupted bytes");
            recovered.shutdown().await?;
            ensure!(
                recovered.read(&mut byte).await? == 0,
                "expected recovered EOF"
            );
            ensure!(
                target.received().await? == b"again",
                "recovered target data differs"
            );
            fixture
                .wait_status(|s| s["session_budget"]["reserved_bytes"] == 0)
                .await?;
            ensure!(
                target.accepts.load(Ordering::Acquire) == 2,
                "unexpected target connections"
            );
            fixture.stop().await?;
            stop_tasks(&mut target.tasks).await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_budget_refuses_then_recovers_over_forced_carriers() -> Result<()> {
    bounded(budget_refusal_and_recovery(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_budget_refuses_then_recovers_over_forced_carriers() -> Result<()> {
    bounded(budget_refusal_and_recovery(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_resumable_session_churn_releases_server_budget() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            let mut fixture = Fixture::start(Options {
                fast_path: false,
                prewarm: false,
                server_budget: Some(8 * lantao_proxy::resources::session_charge(256 * 1024)),
                ..Options::only(quic)
            })
            .await?;
            let mut target = TcpTarget::start(TargetMode::Echo).await?;
            for index in 0..96u32 {
                let mut socket = socks_connect(&fixture, target.address).await?;
                let expected = index.to_le_bytes();
                socket.write_all(&expected).await?;
                let mut echoed = [0; 4];
                socket.read_exact(&mut echoed).await?;
                ensure!(echoed == expected, "churn data changed at {index}");
                socket.shutdown().await?;
                ensure!(socket.read(&mut [0]).await? == 0, "churn did not finish");
                ensure!(
                    target.received().await? == expected,
                    "churn target data changed"
                );
                fixture
                    .wait_status(|s| s["session_budget"]["reserved_bytes"] == 0)
                    .await?;
            }
            fixture.stop().await?;
            stop_tasks(&mut target.tasks).await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborted_resumable_session_churn_releases_budget() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            let charge = lantao_proxy::resources::session_charge(256 * 1024);
            let mut fixture = Fixture::start(Options {
                fast_path: false,
                prewarm: false,
                client_budget: Some(8 * charge),
                server_budget: Some(8 * charge),
                ..Options::only(quic)
            })
            .await?;
            let mut target = TcpTarget::start(TargetMode::AfterEof {
                prefix: b"ready".to_vec(),
                tail: vec![7; 64 * 1024],
            })
            .await?;
            for index in 0..24u32 {
                let mut socket = socks_connect(&fixture, target.address).await?;
                let mut prefix = [0; 5];
                socket.read_exact(&mut prefix).await?;
                ensure!(&prefix == b"ready", "aborted session did not attach");
                socket.write_all(&index.to_le_bytes()).await?;
                // Reset an established local connection with a response still pending.
                // A terminal local/peer error must not be retried as carrier loss.
                socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
                drop(socket);
                fixture
                    .wait_status(|s| s["session_budget"]["reserved_bytes"] == 0)
                    .await?;
            }
            // No retries: the 24th fresh target connection proves server credits
            // were also reclaimed under the eight-session limit.
            ensure!(
                target.accepts.load(Ordering::Acquire) == 24,
                "aborted sessions retained server credits"
            );
            fixture.stop().await?;
            stop_tasks(&mut target.tasks).await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_close_resumable_churn_releases_budget_without_drain_barrier() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            let charge = lantao_proxy::resources::session_charge(256 * 1024);
            let mut fixture = Fixture::start(Options {
                fast_path: false,
                prewarm: false,
                client_budget: Some(16 * charge),
                server_budget: Some(16 * charge),
                ..Options::only(quic)
            })
            .await?;
            let mut target = TcpTarget::start(TargetMode::EchoWithTail {
                tail: b"lantao-response-after-request-eof".to_vec(),
            })
            .await?;
            let worker = |number: u32| {
                let fixture = &fixture;
                let address = target.address;
                async move {
                    for index in 0..20u32 {
                        let mut socket = socks_connect(fixture, address).await?;
                        let expected = ((u64::from(number) << 32) | u64::from(index)).to_le_bytes();
                        socket.write_all(&expected).await?;
                        let mut echoed = [0; 8];
                        socket.read_exact(&mut echoed).await?;
                        ensure!(
                            echoed == expected,
                            "echo-close data changed at {number}/{index}"
                        );
                        // Ordinary close, without reading the post-EOF response tail.
                        // Start the next request immediately; no retries or budget barrier.
                        drop(socket);
                    }
                    Ok::<_, anyhow::Error>(())
                }
            };
            tokio::try_join!(worker(0), worker(1), worker(2), worker(3))?;
            fixture
                .wait_status(|status| {
                    status["session_budget"]["reserved_bytes"] == 0
                        && status["session_budget"]["rejected"] == 0
                })
                .await?;
            ensure!(
                target.accepts.load(Ordering::Acquire) == 80,
                "echo-close churn lost a fresh target connection"
            );
            fixture.stop().await?;
            stop_tasks(&mut target.tasks).await?;
        }
        Ok(())
    })
    .await
}

async fn streaming_transition(initial_quic: bool, drop_tcp: bool, prewarm: bool) -> Result<()> {
    let mut fixture = Fixture::start(Options {
        prefer_quic: initial_quic,
        prewarm,
        fast_path: false,
        forward_tcp: drop_tcp,
        ..Options::default()
    })
    .await?;
    let mut target = TcpTarget::start(TargetMode::Echo).await?;
    let socket = socks_connect(&fixture, target.address).await?;
    let before = fixture
        .path(
            if initial_quic { "quic" } else { "tcp" },
            if prewarm { 2 } else { 1 },
        )
        .await?;
    let (mut reader, mut writer) = socket.into_split();
    let expected = payload(STREAM_BYTES);
    // Keep both directions in flight while the admin command or carrier loss
    // happens. A small window also exercises replay under backpressure.
    let mut io_tasks = JoinSet::new();
    let (finish_tx, finish_rx) = oneshot::channel();
    let send = expected.clone();
    io_tasks.spawn(async move {
        for chunk in send.chunks(4096) {
            writer.write_all(chunk).await?;
            sleep(Duration::from_millis(2)).await;
        }
        finish_rx
            .await
            .context("transfer completion check stopped")?;
        writer.shutdown().await?;
        Ok::<_, anyhow::Error>(None)
    });
    io_tasks.spawn(async move {
        let mut received = Vec::new();
        reader.read_to_end(&mut received).await?;
        Ok(Some(received))
    });
    target.wait_progress(64 * 1024).await?;
    ensure!(
        target.progress.load(Ordering::Acquire) < STREAM_BYTES,
        "transfer finished before the transition"
    );
    let next = if initial_quic { "tcp" } else { "quic" };
    if drop_tcp {
        fixture
            .fault
            .as_ref()
            .context("missing TCP forwarder")?
            .cut();
    } else {
        let response = client::run_admin_command(&fixture.cfg, &format!("migrate {next}")).await?;
        ensure!(response.contains("1 session(s)"), "{response}");
    }
    let after = fixture
        .path(next, if prewarm && !drop_tcp { 2 } else { 1 })
        .await?;
    ensure!(
        before["sessions"][0]["id"] == after["sessions"][0]["id"],
        "migration replaced the client session"
    );
    // Confirm application bytes continue over the selected path before EOF.
    let progress = target.progress.load(Ordering::Acquire);
    target
        .wait_progress((progress + 64 * 1024).min(STREAM_BYTES))
        .await?;
    target.wait_progress(STREAM_BYTES).await?;
    let completed = fixture.status().await?;
    ensure!(
        completed["sessions"][0]["kind"] == next,
        "selected carrier changed during the transfer: {completed}"
    );
    finish_tx
        .send(())
        .map_err(|_| anyhow::anyhow!("stream writer stopped before half-close"))?;
    let mut echoed = None;
    while let Some(result) = io_tasks.join_next().await {
        if let Some(bytes) = result?? {
            echoed = Some(bytes);
        }
    }
    ensure!(
        echoed.as_ref() == Some(&expected),
        "echo lost, changed, or duplicated bytes"
    );
    ensure!(
        target.received().await? == expected,
        "target lost, changed, or duplicated bytes"
    );
    fixture
        .wait_status(|status| status["active_tcp_sessions"] == 0)
        .await?;
    fixture.stop().await?;
    target.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_migration_quic_to_tcp_preserves_one_target_connection() -> Result<()> {
    bounded(streaming_transition(true, false, true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_migration_tcp_to_quic_preserves_one_target_connection() -> Result<()> {
    bounded(streaming_transition(false, false, false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_tcp_carrier_drop_promotes_quic_standby() -> Result<()> {
    bounded(streaming_transition(false, true, true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_tcp_carrier_drop_connects_quic_without_standby() -> Result<()> {
    bounded(streaming_transition(false, true, false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_close_delivers_response_after_eof_and_cleans_up() -> Result<()> {
    bounded(async {
        for quic in [true, false] {
            let mut fixture = Fixture::start(Options::only(quic)).await?;
            let prefix = b"response starts before request EOF".to_vec();
            let tail = payload(384 * 1024 + 17);
            let mut target = TcpTarget::start(TargetMode::AfterEof {
                prefix: prefix.clone(),
                tail: tail.clone(),
            })
            .await?;
            let mut socket = socks_connect(&fixture, target.address).await?;
            let request = payload(48 * 1024 + 7);
            socket.write_all(&request).await?;
            let mut initial = vec![0; prefix.len()];
            socket.read_exact(&mut initial).await?;
            ensure!(initial == prefix, "response prefix differs");
            ensure!(
                target.progress.load(Ordering::Acquire) == 0,
                "premature EOF"
            );
            socket.shutdown().await?;
            let mut remaining = Vec::new();
            socket.read_to_end(&mut remaining).await?;
            ensure!(
                remaining == tail,
                "half-close truncated or duplicated response"
            );
            ensure!(target.received().await? == request, "request changed");
            fixture
                .wait_status(|status| status["active_tcp_sessions"] == 0)
                .await?;
            fixture.stop().await?;
            target.stop().await?;
        }
        Ok(())
    })
    .await
}

/// How often a UDP probe is retransmitted while waiting for its echo. UDP
/// itself, the loopback sockets at both ends, and QUIC DATAGRAM carriage are
/// all unreliable: a datagram (or one fragment of a fragmented packet) can
/// be dropped under load and nothing retransmits it. A single-shot probe
/// therefore flakes on loss even when the forwarding path is healthy, which
/// is what failed the v0.0.6 release run. Retransmitting the probe verifies
/// the path, not single-packet delivery; the overall deadline is unchanged,
/// so a systematically broken path still fails within `WAIT`.
const UDP_PROBE_INTERVAL: Duration = Duration::from_millis(250);

/// Send one SOCKS UDP packet and drive the echo target until the matching
/// reply returns, retransmitting the probe on `UDP_PROBE_INTERVAL` until
/// `WAIT` elapses. Late duplicates from an earlier probe size are ignored
/// (they differ in length); a same-length packet with changed bytes is a
/// hard failure, not loss.
async fn udp_probe_roundtrip(
    echo: &UdpSocket,
    udp: &UdpSocket,
    packet: &[u8],
    expected: &[u8],
) -> Result<()> {
    let deadline = Instant::now() + WAIT;
    let mut next_probe = Instant::now() + UDP_PROBE_INTERVAL;
    let mut attempts = 1usize;
    let mut reached_target = false;
    let mut received = [0; 8192];
    let mut response = [0; 8192];
    udp.send(packet).await?;
    loop {
        ensure!(
            Instant::now() < deadline,
            "{} within {WAIT:?} despite {attempts} probe(s)",
            if reached_target {
                "SOCKS UDP reply did not return"
            } else {
                "permitted SOCKS UDP packet did not reach target"
            }
        );
        tokio::select! {
            result = echo.recv_from(&mut received) => {
                let (n, source) = result?;
                if n == expected.len() {
                    ensure!(received[..n] == *expected, "target UDP payload changed");
                    reached_target = true;
                    echo.send_to(&received[..n], source).await?;
                }
            }
            result = udp.recv(&mut response) => {
                let n = result?;
                if n == packet.len() {
                    ensure!(response[..10] == packet[..10], "UDP source address changed");
                    ensure!(response[10..n] == *expected, "UDP payload changed");
                    return Ok(());
                }
            }
            _ = sleep_until(next_probe) => {
                next_probe = Instant::now() + UDP_PROBE_INTERVAL;
                attempts += 1;
                udp.send(packet).await?;
            }
        }
    }
}

/// Negative counterpart: keep probing for a bounded window and fail if the
/// blocked packet reaches the target or any reply comes back. Repeated
/// probes give a wrongly-forwarding path several chances to incriminate
/// itself instead of one packet that merely has to be delayed past a short
/// fixed window to hide the bug.
async fn udp_probe_blocked(echo: &UdpSocket, udp: &UdpSocket, packet: &[u8]) -> Result<()> {
    const WINDOW: Duration = Duration::from_millis(750);
    const INTERVAL: Duration = Duration::from_millis(150);
    let deadline = Instant::now() + WINDOW;
    let mut next_probe = Instant::now() + INTERVAL;
    let mut received = [0; 8192];
    let mut response = [0; 8192];
    udp.send(packet).await?;
    loop {
        tokio::select! {
            result = echo.recv_from(&mut received) => {
                result?;
                bail!("blocked UDP packet reached loopback target");
            }
            result = udp.recv(&mut response) => {
                result?;
                bail!("blocked SOCKS UDP packet received a reply");
            }
            _ = sleep_until(next_probe) => {
                if Instant::now() >= deadline {
                    return Ok(());
                }
                next_probe = Instant::now() + INTERVAL;
                udp.send(packet).await?;
            }
        }
    }
}

async fn udp_forwarding(quic: bool, private_targets: bool) -> Result<()> {
    udp_forwarding_versioned(quic, private_targets, 3).await
}

async fn udp_forwarding_versioned(
    quic: bool,
    private_targets: bool,
    wire_version: u16,
) -> Result<()> {
    let mut fixture = Fixture::start(Options {
        private_targets,
        wire_version,
        ..Options::only(quic)
    })
    .await?;
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let target = echo.local_addr()?;
    let mut control = socks_request(&fixture, 3, "127.0.0.1:0".parse()?).await?;
    let relay = socks_reply(&mut control).await?;
    ensure!(relay.ip() == Ipv4Addr::LOCALHOST && relay.port() != 0);
    fixture
        .wait_status(|status| {
            status["udp_active"] == 1 && status["udp_degraded"] == usize::from(!quic)
        })
        .await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(relay).await?;
    for size in [37, 3500] {
        let expected = payload(size);
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(&expected);
        if private_targets {
            udp_probe_roundtrip(&echo, &udp, &packet, &expected).await?;
        } else {
            udp_probe_blocked(&echo, &udp, &packet).await?;
        }
    }
    let status = fixture.status().await?;
    ensure!(status["udp_active"] == 1);
    ensure!(status["udp_degraded"] == usize::from(!quic));
    drop(control);
    fixture
        .wait_status(|status| status["udp_active"] == 0 && status["udp_degraded"] == 0)
        .await?;
    fixture.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_udp_associations_release_server_credit_independently() -> Result<()> {
    async fn associate(fixture: &Fixture) -> Result<(TcpStream, UdpSocket)> {
        let mut control = socks_request(fixture, 3, "127.0.0.1:0".parse()?).await?;
        let relay = socks_reply(&mut control).await?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        udp.connect(relay).await?;
        Ok((control, udp))
    }

    async fn roundtrip(udp: &UdpSocket, marker: u8) -> Result<()> {
        let echo = UdpSocket::bind("127.0.0.1:0").await?;
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&echo.local_addr()?.port().to_be_bytes());
        packet.resize(3510, marker);
        udp_probe_roundtrip(&echo, udp, &packet, &packet[10..]).await
    }

    bounded(async {
        for wire_version in [3, 4] {
            let mut fixture = Fixture::start(Options {
                wire_version,
                server_budget: Some(2 * lantao_proxy::resources::UDP_SESSION_CHARGE),
                ..Options::only(true)
            })
            .await?;
            let first = associate(&fixture).await?;
            let second = associate(&fixture).await?;
            tokio::try_join!(roundtrip(&first.1, 1), roundtrip(&second.1, 2))?;
            drop(first);
            fixture.wait_status(|s| s["udp_active"] == 1).await?;
            // The fixture's server idle timeout is 10 s. Allow the QUIC
            // connection close to arrive, but never wait for idle eviction.
            let replacement = timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(association) = associate(&fixture).await {
                        break association;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .context("UDP credit not released after control EOF")?;
            tokio::try_join!(roundtrip(&second.1, 3), roundtrip(&replacement.1, 4))?;
            drop((second, replacement));
            fixture
                .wait_status(|s| s["udp_active"] == 0 && s["session_budget"]["reserved_bytes"] == 0)
                .await?;
            fixture.stop().await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_udp_quic_datagrams_fragment_and_cleanup() -> Result<()> {
    bounded(udp_forwarding(true, true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_udp_tcp_fallback_reports_degraded_and_cleans_up() -> Result<()> {
    bounded(udp_forwarding(false, true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_private_udp_targets_rejected_over_quic() -> Result<()> {
    bounded(udp_forwarding(true, false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_private_udp_targets_rejected_over_tcp_fallback() -> Result<()> {
    bounded(udp_forwarding(false, false)).await
}

async fn assert_rejected(
    fixture: &Fixture,
    target: SocketAddr,
    listener: &TcpListener,
) -> Result<()> {
    timeout(Duration::from_secs(3), async {
        let mut socket = socks_request(fixture, 1, target).await?;
        // CONNECT returns success before start_tcp_session authenticates and
        // checks the server ACL. Rejection must therefore close the stream.
        socks_reply(&mut socket).await?;
        let mut byte = [0];
        match socket.read(&mut byte).await {
            Ok(0) | Err(_) => Ok::<_, anyhow::Error>(()),
            Ok(_) => bail!("rejected SOCKS stream delivered application data"),
        }
    })
    .await
    .context("rejection was not fast (a target connect may have been attempted)")??;
    ensure!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "rejected request reached the local target listener"
    );
    fixture
        .wait_status(|status| status["active_tcp_sessions"] == 0)
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_token_rejects_both_carriers_without_connecting_target() -> Result<()> {
    bounded(async {
        for quic in [true, false] {
            let mut fixture = Fixture::start(Options {
                invalid_token: true,
                ..Options::only(quic)
            })
            .await?;
            let target = TcpListener::bind("127.0.0.1:0").await?;
            assert_rejected(&fixture, target.local_addr()?, &target).await?;
            fixture.stop().await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_private_targets_rejected_fast_over_both_carriers() -> Result<()> {
    bounded(async {
        for quic in [true, false] {
            let mut fixture = Fixture::start(Options {
                private_targets: false,
                ..Options::only(quic)
            })
            .await?;
            let target = TcpListener::bind("127.0.0.1:0").await?;
            for ip in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 0, 0, 1)] {
                let address = SocketAddrV4::new(ip, target.local_addr()?.port()).into();
                assert_rejected(&fixture, address, &target).await?;
            }
            fixture.stop().await?;
        }
        Ok(())
    })
    .await
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn connect_tls(
    cfg: &config::ClientConfig,
    alpns: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    let der = config::load_cert(&cfg.cert_file)?;
    roots.add(rustls::pki_types::CertificateDer::from(der))?;
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let stream = TcpStream::connect(&cfg.server).await?;
    stream.set_nodelay(true)?;
    let name = rustls::pki_types::ServerName::try_from(cfg.server_name.clone())?;
    Ok(connector.connect(name, stream).await?)
}

async fn read_non_padding_frame<R: tokio::io::AsyncRead + Unpin>(
    io: &mut R,
) -> Result<Option<wire::Frame>> {
    loop {
        match wire::read(io).await? {
            Some(wire::Frame::Padding(_)) => continue,
            other => return Ok(other),
        }
    }
}

fn encode_frame_bytes(frame: &wire::Frame) -> Result<Vec<u8>> {
    let payload = wire::encode_frame(wire::WireVersion::V3, frame)?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn signed_hello_bytes(token: &str, target: String, initial_data: Vec<u8>) -> Result<Vec<u8>> {
    let mut hello = wire::Hello {
        version: wire::VERSION,
        timestamp: unix_now(),
        nonce: rand::random(),
        auth_tag: [0; 32],
        session: rand::random(),
        path_id: rand::random::<u64>().max(1),
        mode: wire::Mode::Tcp,
        resume_key: rand::random(),
        create: true,
        target: Some(target),
        received: wire::Ack::default(),
        activate: true,
        initial_data,
        padding: Vec::new(),
    };
    hello.auth_tag = wire::compute_hello_auth(token, &hello);
    encode_frame_bytes(&wire::Frame::Hello(hello))
}

fn signed_mux_open_bytes(token: &str) -> Result<Vec<u8>> {
    let mut mux = wire::MuxOpen {
        version: wire::VERSION,
        timestamp: unix_now(),
        nonce: rand::random(),
        auth_tag: [0; 32],
        padding: Vec::new(),
    };
    mux.auth_tag = wire::compute_mux_auth(token, &mux);
    encode_frame_bytes(&wire::Frame::MuxOpen(mux))
}

async fn http_connect(proxy_addr: &str, target: SocketAddr, pipelined: &[u8]) -> Result<TcpStream> {
    let mut socket = TcpStream::connect(proxy_addr).await?;
    socket.set_nodelay(true)?;
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let mut buf = Vec::with_capacity(req.len() + pipelined.len());
    buf.extend_from_slice(req.as_bytes());
    buf.extend_from_slice(pipelined);
    socket.write_all(&buf).await?;
    socket.flush().await?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = socket.read(&mut byte).await?;
        ensure!(n > 0, "HTTP CONNECT closed before response headers");
        head.push(byte[0]);
        ensure!(head.len() <= 4096, "HTTP CONNECT response too large");
    }
    ensure!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "unexpected HTTP CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );
    Ok(socket)
}

async fn start_multi_echo_target() -> Result<(SocketAddr, JoinSet<Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted?;
                    socket.set_nodelay(true)?;
                    workers.spawn(async move {
                        let mut buf = [0u8; 16 * 1024];
                        loop {
                            let n = socket.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            socket.write_all(&buf[..n]).await?;
                        }
                        socket.shutdown().await?;
                        Ok::<_, anyhow::Error>(())
                    });
                }
                Some(res) = workers.join_next(), if !workers.is_empty() => {
                    res??;
                }
            }
        }
    });
    Ok((addr, tasks))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_and_plain_http_over_mux_and_zero_rtt() -> Result<()> {
    bounded(async {
        let mut fixture = Fixture::start(Options {
            tcp: true,
            quic: false,
            prefer_quic: false,
            prewarm: false,
            enable_mux: true,
            ..Options::default()
        })
        .await?;

        // 1. HTTP CONNECT with pipelined trailing bytes (0-RTT initial_data) + streaming echo.
        let mut echo_target = TcpTarget::start(TargetMode::Echo).await?;
        let pipelined = payload(4096);
        let tail = payload(96 * 1024 + 19);
        let mut expected = pipelined.clone();
        expected.extend_from_slice(&tail);
        let mut conn = http_connect(&fixture.cfg.socks_listen, echo_target.address, &pipelined).await?;
        conn.write_all(&tail).await?;
        conn.shutdown().await?;
        let mut echoed = Vec::new();
        conn.read_to_end(&mut echoed).await?;
        ensure!(echoed == expected, "HTTP CONNECT echo mismatch");
        ensure!(
            echo_target.received().await? == expected,
            "HTTP CONNECT target bytes differ"
        );
        echo_target.stop().await?;

        // 2. Plain HTTP proxy request: absolute-form rewrite, Proxy-Connection stripped, 0-RTT initial_data.
        let http_listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_addr = http_listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = http_listener.accept().await?;
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut buf).await?;
                ensure!(n > 0, "HTTP target hit premature EOF");
                req.extend_from_slice(&buf[..n]);
            }
            let req_text = String::from_utf8(req)?;
            ensure!(
                req_text.starts_with("GET /hello?a=1 HTTP/1.1\r\n"),
                "unexpected rewritten request line: {req_text}"
            );
            ensure!(
                req_text.to_ascii_lowercase().contains("x-otter-test: ok\r\n"),
                "missing custom header: {req_text}"
            );
            ensure!(
                !req_text.to_ascii_lowercase().contains("proxy-connection"),
                "Proxy-Connection header was not stripped: {req_text}"
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhttp-ok!")
                .await?;
            socket.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut plain = TcpStream::connect(&fixture.cfg.socks_listen).await?;
        plain.set_nodelay(true)?;
        let raw_req = format!(
            "GET http://{http_addr}/hello?a=1 HTTP/1.1\r\nHost: {http_addr}\r\nProxy-Connection: keep-alive\r\nX-Otter-Test: ok\r\n\r\n"
        );
        plain.write_all(raw_req.as_bytes()).await?;
        plain.shutdown().await?;
        let mut http_resp = Vec::new();
        plain.read_to_end(&mut http_resp).await?;
        ensure!(
            http_resp.starts_with(b"HTTP/1.1 200 OK\r\n")
                && http_resp.ends_with(b"\r\n\r\nhttp-ok!")
                && String::from_utf8_lossy(&http_resp).to_ascii_lowercase().contains("content-length: 8\r\n"),
            "unexpected plain HTTP proxy response: {}",
            String::from_utf8_lossy(&http_resp)
        );
        server_task.await??;

        // 3. Direct wire-level 0-RTT initial_data on Hello over TLS.
        let mut z_target = TcpTarget::start(TargetMode::Echo).await?;
        let mut tls = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        let hello_bytes =
            signed_hello_bytes(&fixture.cfg.token, z_target.address.to_string(), b"zero-rtt-data".to_vec())?;
        tls.write_all(&hello_bytes).await?;
        tls.flush().await?;
        match read_non_padding_frame(&mut tls).await? {
            Some(wire::Frame::Ready(ack)) => {
                ensure!(
                    ack.next == b"zero-rtt-data".len() as u64,
                    "Ready ack.next did not confirm 0-RTT initial_data: {}",
                    ack.next
                );
            }
            _ => bail!("expected Frame::Ready for 0-RTT Hello"),
        }
        let mut echoed_z = Vec::new();
        while echoed_z.len() < b"zero-rtt-data".len() {
            match read_non_padding_frame(&mut tls).await? {
                Some(wire::Frame::Data { payload, .. }) => echoed_z.extend_from_slice(&payload),
                Some(wire::Frame::Ack(_)) => continue,
                other => bail!(
                    "unexpected frame while reading 0-RTT echo: {}",
                    other.map_or("EOF", |_| "non-data frame")
                ),
            }
        }
        ensure!(echoed_z == b"zero-rtt-data", "0-RTT echo payload differs");
        wire::write(
            &mut tls,
            &wire::Frame::Data {
                offset: b"zero-rtt-data".len() as u64,
                payload: Vec::new().into(),
                fin: true,
            },
        )
        .await?;
        while let Some(frame) = read_non_padding_frame(&mut tls).await? {
            if matches!(frame, wire::Frame::Ack(ack) if ack.fin) {
                break;
            }
        }
        wire::write(&mut tls, &wire::Frame::Close).await?;
        drop(tls);
        ensure!(z_target.received().await? == b"zero-rtt-data");
        z_target.stop().await?;

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_reuses_single_tcp_tls_carrier_across_sequential_and_concurrent_streams() -> Result<()>
{
    bounded(async {
        let mut fixture = Fixture::start(Options {
            tcp: true,
            quic: false,
            prefer_quic: false,
            prewarm: false,
            enable_mux: true,
            forward_tcp: true,
            ..Options::default()
        })
        .await?;
        let (target_addr, mut target_tasks) = start_multi_echo_target().await?;

        // Three sequential streams (SOCKS5, HTTP CONNECT, SOCKS5).
        for idx in 0..3usize {
            let expected = payload(24 * 1024 + idx * 17 + 1);
            let mut stream = if idx % 2 == 0 {
                socks_connect(&fixture, target_addr).await?
            } else {
                http_connect(&fixture.cfg.socks_listen, target_addr, &[]).await?
            };
            stream.write_all(&expected).await?;
            stream.shutdown().await?;
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await?;
            ensure!(got == expected, "sequential mux stream {idx} echo mismatch");
        }

        // Three concurrent streams over the same pooled mux carrier.
        let mut concurrent = JoinSet::new();
        for idx in 0..3usize {
            let socks_listen = fixture.cfg.socks_listen.clone();
            let cfg = fixture.cfg.clone();
            concurrent.spawn(async move {
                let expected = payload(32 * 1024 + idx * 31 + 5);
                let mut stream = if idx % 2 == 0 {
                    http_connect(&socks_listen, target_addr, &[]).await?
                } else {
                    let mut s = TcpStream::connect(&cfg.socks_listen).await?;
                    s.set_nodelay(true)?;
                    s.write_all(&[5, 1, 0]).await?;
                    let mut m = [0; 2];
                    s.read_exact(&mut m).await?;
                    let SocketAddr::V4(v4) = target_addr else {
                        bail!("expected IPv4");
                    };
                    let mut req = vec![5, 1, 0, 1];
                    req.extend_from_slice(&v4.ip().octets());
                    req.extend_from_slice(&v4.port().to_be_bytes());
                    s.write_all(&req).await?;
                    socks_reply(&mut s).await?;
                    s
                };
                stream.write_all(&expected).await?;
                stream.shutdown().await?;
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await?;
                ensure!(got == expected, "concurrent mux stream {idx} echo mismatch");
                Ok::<_, anyhow::Error>(())
            });
        }
        while let Some(res) = concurrent.join_next().await {
            res??;
        }

        ensure!(
            fixture.tcp_accepts.load(Ordering::Acquire) == 1,
            "expected mux pool to reuse 1 TCP/TLS carrier, got {}",
            fixture.tcp_accepts.load(Ordering::Acquire)
        );
        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await?;
        stop_tasks(&mut target_tasks).await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_oracle_web_fallback_and_probe_resistance() -> Result<()> {
    bounded(async {
        // Part A: configured fallback_addr splices ordinary HTTP/TLS probes cleanly.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin_listener.local_addr()?;
        let mut origin_tasks = JoinSet::new();
        origin_tasks.spawn(async move {
            loop {
                let (mut socket, _) = origin_listener.accept().await?;
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = socket.read(&mut buf).await?;
                        if n == 0 {
                            return Ok::<_, anyhow::Error>(());
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhello-stealth",
                        )
                        .await?;
                    socket.shutdown().await?;
                    Ok(())
                });
            }
        });

        let mut with_fallback = Fixture::start(Options {
            tcp: true,
            quic: false,
            server_quic: false,
            prefer_quic: false,
            prewarm: false,
            fallback_addr: Some(origin_addr.to_string()),
            ..Options::default()
        })
        .await?;

        let mut probe = connect_tls(&with_fallback.cfg, &[b"http/1.1"]).await?;
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        probe.flush().await?;
        let mut body = Vec::new();
        probe.read_to_end(&mut body).await?;
        ensure!(
            body == b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhello-stealth",
            "fallback response mismatch: {}",
            String::from_utf8_lossy(&body)
        );

        // Mismatched ALPN fails TLS handshake cleanly; missing ALPN with even a signed Hello closes silently (no Frame::Error oracle).
        ensure!(
            connect_tls(&with_fallback.cfg, &[b"wrong-alpn"]).await.is_err(),
            "mismatched ALPN unexpectedly succeeded TLS handshake"
        );
        let mut no_alpn = connect_tls(&with_fallback.cfg, &[]).await?;
        let hello =
            signed_hello_bytes(&with_fallback.cfg.token, "127.0.0.1:80".into(), Vec::new())?;
        no_alpn.write_all(&hello).await?;
        no_alpn.flush().await?;
        let mut oracle_check = Vec::new();
        let read_res = timeout(WAIT, no_alpn.read_to_end(&mut oracle_check)).await?;
        ensure!(
            matches!(read_res, Ok(0) | Err(_)) && oracle_check.is_empty(),
            "missing-ALPN Hello leaked oracle bytes: {oracle_check:?}"
        );
        with_fallback.stop().await?;
        stop_tasks(&mut origin_tasks).await?;

        // Part B: without fallback_addr, HTTP probes get 404 and non-HTTP probes close silently.
        let mut without_fallback = Fixture::start(Options {
            tcp: true,
            quic: false,
            server_quic: false,
            prefer_quic: false,
            prewarm: false,
            fallback_addr: None,
            ..Options::default()
        })
        .await?;

        let mut http_probe = connect_tls(&without_fallback.cfg, &[b"http/1.1"]).await?;
        http_probe
            .write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        http_probe.flush().await?;
        let mut http_404 = Vec::new();
        http_probe.read_to_end(&mut http_404).await?;
        ensure!(
            http_404.starts_with(b"HTTP/1.1 404 Not Found\r\n"),
            "expected HTTP 404 fallback without fallback_addr, got: {}",
            String::from_utf8_lossy(&http_404)
        );

        let mut garbage_probe = connect_tls(&without_fallback.cfg, &[b"h2"]).await?;
        garbage_probe.write_all(b"\x00\x00\x00\x05PROBE").await?;
        garbage_probe.flush().await?;
        let mut garbage_resp = Vec::new();
        let read_res = timeout(WAIT, garbage_probe.read_to_end(&mut garbage_resp)).await?;
        ensure!(
            matches!(read_res, Ok(0) | Err(_)) && garbage_resp.is_empty(),
            "non-HTTP probe received unexpected oracle bytes: {garbage_resp:?}"
        );
        without_fallback.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_token_auth_and_replay_protection() -> Result<()> {
    bounded(async {
        let secondary = "secondary-token-v3";
        let mut fixture = Fixture::start(Options {
            tcp: true,
            quic: true,
            prefer_quic: true,
            prewarm: false,
            extra_tokens: vec![secondary.to_owned()],
            client_token: Some(secondary.to_owned()),
            ..Options::default()
        })
        .await?;

        // Secondary token works for SOCKS5 over QUIC and HTTP CONNECT over inbound.
        let mut target = TcpTarget::start(TargetMode::Echo).await?;
        let mut sock = socks_connect(&fixture, target.address).await?;
        let expected = payload(16 * 1024 + 5);
        sock.write_all(&expected).await?;
        sock.shutdown().await?;
        let mut got = Vec::new();
        sock.read_to_end(&mut got).await?;
        ensure!(got == expected, "multi-token SOCKS5 roundtrip failed");
        ensure!(target.received().await? == expected);
        target.stop().await?;

        // Capture a signed Hello frame and verify replaying the exact bytes fails silently.
        let mut replay_target = TcpTarget::start(TargetMode::Echo).await?;
        let hello_bytes = signed_hello_bytes(
            secondary,
            replay_target.address.to_string(),
            b"once".to_vec(),
        )?;
        let mut first_tls = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        first_tls.write_all(&hello_bytes).await?;
        first_tls.flush().await?;
        match read_non_padding_frame(&mut first_tls).await? {
            Some(wire::Frame::Ready(ack)) => ensure!(ack.next == 4),
            _ => bail!("expected Frame::Ready on initial Hello"),
        }
        wire::write(
            &mut first_tls,
            &wire::Frame::Data {
                offset: 4,
                payload: Vec::new().into(),
                fin: true,
            },
        )
        .await?;
        while let Some(frame) = read_non_padding_frame(&mut first_tls).await? {
            if matches!(frame, wire::Frame::Ack(ack) if ack.fin) {
                break;
            }
        }
        wire::write(&mut first_tls, &wire::Frame::Close).await?;
        drop(first_tls);
        ensure!(replay_target.received().await? == b"once");

        let mut replay_tls = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        replay_tls.write_all(&hello_bytes).await?;
        replay_tls.flush().await?;
        let mut replay_resp = Vec::new();
        let res = timeout(WAIT, replay_tls.read_to_end(&mut replay_resp)).await?;
        ensure!(
            matches!(res, Ok(0) | Err(_)) && replay_resp.is_empty(),
            "replayed Hello was not silently closed: {replay_resp:?}"
        );
        replay_target.stop().await?;

        // Capture a signed MuxOpen frame and verify replaying it fails silently.
        let mux_bytes = signed_mux_open_bytes(secondary)?;
        let mut mux_tls_1 = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        mux_tls_1.write_all(&mux_bytes).await?;
        mux_tls_1.flush().await?;
        let _ = mux_tls_1.shutdown().await;

        let mut mux_tls_2 = connect_tls(&fixture.cfg, &[b"h2"]).await?;
        mux_tls_2.write_all(&mux_bytes).await?;
        mux_tls_2.flush().await?;
        let mut mux_replay_resp = Vec::new();
        let res = timeout(WAIT, mux_tls_2.read_to_end(&mut mux_replay_resp)).await?;
        ensure!(
            matches!(res, Ok(0) | Err(_)) && mux_replay_resp.is_empty(),
            "replayed MuxOpen was not silently closed: {mux_replay_resp:?}"
        );

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_disabled_and_cooldown_falls_back_to_tcp() -> Result<()> {
    bounded(async {
        let dir = TempDir::new()?;
        config::setup_server_configured(config::ServerSetupOptions {
            dir: &dir.0,
            server_name: "localhost",
            advertised: "127.0.0.1:443",
            port: Some(443),
            allow_private_targets: true,
            fallback_addr: None,
            enable_quic: false,
            force: false,
            quic_window_profile: config::QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })?;
        let disabled_cfg = config::load_server(&dir.0.join("server.toml"))?;
        ensure!(!disabled_cfg.enable_quic && disabled_cfg.listen_quic.is_empty());

        let mut fixture = Fixture::start(Options {
            tcp: true,
            quic: true,
            server_quic: false,
            prefer_quic: true,
            prewarm: false,
            quic_cooldown_secs: 60,
            quic_idle_timeout_secs: 2,
            quic_keepalive_secs: 1,
            ..Options::default()
        })
        .await?;

        for round in 0..2usize {
            let started = std::time::Instant::now();
            let mut target = TcpTarget::start(TargetMode::Echo).await?;
            let mut sock = socks_connect(&fixture, target.address).await?;
            fixture.path("tcp", 1).await?;
            let expected = payload(32 * 1024 + round * 13);
            sock.write_all(&expected).await?;
            sock.shutdown().await?;
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await?;
            ensure!(got == expected, "TCP fallback round {round} echo mismatch");
            ensure!(target.received().await? == expected);
            target.stop().await?;
            if round == 1 {
                ensure!(
                    started.elapsed() < Duration::from_secs(1),
                    "second round did not use QUIC cooldown fast-path ({:?})",
                    started.elapsed()
                );
            }
        }

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bare_ip_node_link_direct_connect_over_quic_and_tcp() -> Result<()> {
    bounded(async {
        init_crypto();
        let dir = TempDir::new()?;
        let (tcp_res, udp_res) = reserve_carriers().await?;
        let addr = tcp_res.local_addr()?;

        config::setup_server_configured(config::ServerSetupOptions {
            dir: &dir.0,
            server_name: "127.0.0.1",
            advertised: &addr.to_string(),
            port: Some(addr.port()),
            allow_private_targets: true,
            fallback_addr: None,
            enable_quic: true,
            force: false,
            quic_window_profile: config::QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })?;
        let link = config::export_node_link(&dir.0.join("invitation.json"))?;
        let client_path = dir.0.join("client.toml");
        config::import_source(&link, &client_path)?;

        let mut server_cfg = config::load_server(&dir.0.join("server.toml"))?;
        server_cfg.listen_tcp = addr.to_string();
        server_cfg.listen_quic = addr.to_string();
        let mut client_cfg = config::load_client(&client_path)?;
        assert_eq!(client_cfg.server, addr.to_string());
        assert_eq!(client_cfg.server_name, "127.0.0.1");
        assert!(client_cfg.enable_quic && client_cfg.prefer_quic);
        client_cfg.fast_path = false;

        let socks_res = TcpListener::bind("127.0.0.1:0").await?;
        let admin_res = TcpListener::bind("127.0.0.1:0").await?;
        client_cfg.socks_listen = socks_res.local_addr()?.to_string();
        client_cfg.admin_listen = admin_res.local_addr()?.to_string();

        let mut tasks = JoinSet::new();
        drop((tcp_res, udp_res));
        tasks.spawn(server::run(server_cfg));
        timeout(WAIT, async {
            loop {
                if TcpStream::connect(addr).await.is_ok() {
                    return;
                }
                sleep(POLL).await;
            }
        })
        .await
        .context("bare-IP server did not start")?;
        drop((socks_res, admin_res));
        tasks.spawn(client::run(client_cfg.clone()));

        let mut fixture = Fixture {
            tasks,
            cfg: client_cfg,
            fault: None,
            tcp_accepts: Arc::new(AtomicUsize::new(0)),
            _dir: dir,
        };
        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;

        // 1. Direct bare-IP SOCKS5 over QUIC
        let mut target = TcpTarget::start(TargetMode::Echo).await?;
        let mut sock = socks_connect(&fixture, target.address).await?;
        fixture.path("quic", 1).await?;
        let msg1 = payload(16 * 1024 + 7);
        sock.write_all(&msg1).await?;
        // Migrate live bare-IP session to TCP/TLS + Mux and finish transfer
        let migrated = client::run_admin_command(&fixture.cfg, "migrate tcp").await?;
        ensure!(
            migrated.contains("migrated") || migrated.contains("ok") || !migrated.is_empty(),
            "unexpected migrate response: {migrated:?}"
        );
        fixture.path("tcp", 1).await?;
        let msg2 = payload(16 * 1024 + 19);
        sock.write_all(&msg2).await?;
        sock.shutdown().await?;
        let mut got = Vec::new();
        sock.read_to_end(&mut got).await?;
        let mut expected = msg1;
        expected.extend_from_slice(&msg2);
        ensure!(got == expected, "bare-IP QUIC->TCP echo mismatch");
        ensure!(target.received().await? == expected);
        target.stop().await?;

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disable_quic_node_link_connects_instantly_over_tcp() -> Result<()> {
    bounded(async {
        init_crypto();
        let dir = TempDir::new()?;
        let tcp_res = TcpListener::bind("127.0.0.1:0").await?;
        let addr = tcp_res.local_addr()?;

        config::setup_server_configured(config::ServerSetupOptions {
            dir: &dir.0,
            server_name: "127.0.0.1",
            advertised: &addr.to_string(),
            port: Some(addr.port()),
            allow_private_targets: true,
            fallback_addr: None,
            enable_quic: false,
            force: false,
            quic_window_profile: config::QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })?;
        let link = config::export_node_link(&dir.0.join("invitation.json"))?;
        let client_path = dir.0.join("client.toml");
        config::import_source(&link, &client_path)?;

        let mut server_cfg = config::load_server(&dir.0.join("server.toml"))?;
        server_cfg.listen_tcp = addr.to_string();
        let mut client_cfg = config::load_client(&client_path)?;
        ensure!(!client_cfg.enable_quic && !client_cfg.prefer_quic);

        let socks_res = TcpListener::bind("127.0.0.1:0").await?;
        let admin_res = TcpListener::bind("127.0.0.1:0").await?;
        client_cfg.socks_listen = socks_res.local_addr()?.to_string();
        client_cfg.admin_listen = admin_res.local_addr()?.to_string();

        let mut tasks = JoinSet::new();
        drop(tcp_res);
        tasks.spawn(server::run(server_cfg));
        timeout(WAIT, async {
            loop {
                if TcpStream::connect(addr).await.is_ok() {
                    return;
                }
                sleep(POLL).await;
            }
        })
        .await
        .context("TCP-only bare-IP server did not start")?;
        drop((socks_res, admin_res));
        tasks.spawn(client::run(client_cfg.clone()));

        let mut fixture = Fixture {
            tasks,
            cfg: client_cfg,
            fault: None,
            tcp_accepts: Arc::new(AtomicUsize::new(0)),
            _dir: dir,
        };
        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;

        let started = std::time::Instant::now();
        let mut target = TcpTarget::start(TargetMode::Echo).await?;
        let mut sock = socks_connect(&fixture, target.address).await?;
        fixture.path("tcp", 1).await?;
        let expected = b"instant bare-ip tcp mux without quic delay";
        sock.write_all(expected).await?;
        sock.shutdown().await?;
        let mut got = Vec::new();
        sock.read_to_end(&mut got).await?;
        ensure!(got == expected);
        ensure!(
            started.elapsed() < Duration::from_secs(2),
            "TCP-only node link took too long: {:?}",
            started.elapsed()
        );
        target.stop().await?;

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_fast_path_high_throughput_over_quic_mux_and_raw_tcp() -> Result<()> {
    timeout(Duration::from_secs(45), async {
        const DIRECT_BYTES: usize = 4 * 1024 * 1024 + 317;
        let expected = payload(DIRECT_BYTES);

        let cases = [
            (
                "quic-direct",
                "quic",
                Options {
                    tcp: false,
                    quic: true,
                    server_quic: true,
                    prefer_quic: true,
                    prewarm: false,
                    enable_mux: false,
                    fast_path: true,
                    ..Options::default()
                },
            ),
            (
                "tcp-mux-direct",
                "tcp",
                Options {
                    tcp: true,
                    quic: false,
                    server_quic: false,
                    prefer_quic: false,
                    prewarm: false,
                    enable_mux: true,
                    fast_path: true,
                    ..Options::default()
                },
            ),
            (
                "tcp-raw-direct",
                "tcp",
                Options {
                    tcp: true,
                    quic: false,
                    server_quic: false,
                    prefer_quic: false,
                    prewarm: false,
                    enable_mux: false,
                    fast_path: true,
                    ..Options::default()
                },
            ),
        ];

        for (label, expected_kind, options) in cases {
            let mut fixture = Fixture::start(options).await?;
            let mut target = TcpTarget::start(TargetMode::Echo).await?;
            let socket = socks_connect(&fixture, target.address).await?;
            fixture.path(expected_kind, 1).await?;

            let (mut reader, mut writer) = socket.into_split();
            let to_send = expected.clone();
            let send_task = tokio::spawn(async move {
                writer.write_all(&to_send).await?;
                writer.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut received = Vec::with_capacity(DIRECT_BYTES);
            reader.read_to_end(&mut received).await?;
            send_task.await??;

            ensure!(
                received == expected,
                "{label}: echoed payload mismatch ({} vs {} bytes)",
                received.len(),
                expected.len()
            );
            ensure!(
                target.received().await? == expected,
                "{label}: target received payload mismatch"
            );
            fixture
                .wait_status(|status| status["active_tcp_sessions"] == 0)
                .await?;
            fixture.stop().await?;
            target.stop().await?;
        }
        Ok(())
    })
    .await
    .context("direct fast path throughput E2E test exceeded deadline")?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_fast_path_concurrent_quic_streams_and_empty_preconnect_close() -> Result<()> {
    bounded(async {
        const CONCURRENT: usize = 6;
        let mut fixture = Fixture::start(Options {
            tcp: false,
            quic: true,
            server_quic: true,
            prefer_quic: true,
            prewarm: false,
            enable_mux: false,
            fast_path: true,
            ..Options::default()
        })
        .await?;

        // Simulate browser speculative preconnects that close immediately without sending a request.
        for _ in 0..4 {
            let mut empty = TcpStream::connect(&fixture.cfg.socks_listen).await?;
            empty.shutdown().await?;
            drop(empty);
        }
        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;

        let (target_addr, mut target_tasks) = start_multi_echo_target().await?;
        let mut sockets = Vec::with_capacity(CONCURRENT);
        for _ in 0..CONCURRENT {
            sockets.push(socks_connect(&fixture, target_addr).await?);
        }
        let status = fixture
            .wait_status(|status| status["active_tcp_sessions"] == CONCURRENT)
            .await?;
        let sessions = status["sessions"]
            .as_array()
            .context("sessions must be an array")?;
        ensure!(sessions.len() == CONCURRENT);
        for session in sessions {
            ensure!(
                session["kind"] == "quic",
                "expected direct quic session, got {session:?}"
            );
        }

        let mut relays = JoinSet::new();
        for (idx, socket) in sockets.into_iter().enumerate() {
            let expected = payload(64 * 1024 + idx * 97);
            relays.spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let to_send = expected.clone();
                let writer_task = tokio::spawn(async move {
                    writer.write_all(&to_send).await?;
                    writer.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                });
                let mut got = Vec::with_capacity(expected.len());
                reader.read_to_end(&mut got).await?;
                writer_task.await??;
                ensure!(
                    got == expected,
                    "concurrent direct QUIC stream {idx} mismatch"
                );
                Ok::<_, anyhow::Error>(())
            });
        }
        while let Some(res) = relays.join_next().await {
            res??;
        }

        fixture
            .wait_status(|status| status["active_tcp_sessions"] == 0)
            .await?;
        fixture.stop().await?;
        stop_tasks(&mut target_tasks).await
    })
    .await
}
