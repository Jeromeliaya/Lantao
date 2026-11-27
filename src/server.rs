use crate::{
    config::ServerConfig,
    core::{self, Peer},
    transport::{self, ServerTransport},
    wire::{self, Frame, Kind, Mode, VERSION},
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::{interval, timeout},
};
use tracing::{info, warn};

struct Session {
    resume_key: [u8; 32],
    peer: Arc<Peer>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
struct State {
    cfg: ServerConfig,
    sessions: Mutex<HashMap<[u8; 16], Arc<Session>>>,
    permits: Arc<Semaphore>,
}

pub async fn run(cfg: ServerConfig) -> Result<()> {
    crate::init_crypto();
    crate::init_logging();
    let transport = ServerTransport::new(&cfg)?;
    let tcp = TcpListener::bind(&cfg.listen_tcp)
        .await
        .with_context(|| format!("bind TCP/TLS {}", cfg.listen_tcp))?;
    let state = Arc::new(State {
        permits: Arc::new(Semaphore::new(cfg.max_sessions.max(1))),
        sessions: Mutex::new(HashMap::new()),
        cfg: cfg.clone(),
    });
    info!(tcp=%cfg.listen_tcp,quic=%cfg.listen_quic,"hybrid server listening");
    let tcp_state = state.clone();
    let acceptor = transport.tcp.clone();
    tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((socket, addr)) => {
                    let state = tcp_state.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Err(e) = async {
                            let tls = timeout(Duration::from_secs(10), acceptor.accept(socket))
                                .await
                                .context("TLS handshake timeout")??;
                            ensure!(
                                tls.get_ref().1.alpn_protocol() == Some(wire::ALPN),
                                "unsupported TLS ALPN"
                            );
                            handle(state, Box::new(tls), Kind::Tcp, None).await
                        }
                        .await
                        {
                            warn!(%addr,error=%e,"TCP carrier closed");
                        }
                    });
                }
                Err(e) => warn!(error=%e,"TCP accept failed"),
            }
        }
    });
    let cleanup = state.clone();
    tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let mut sessions = cleanup.sessions.lock().await;
            let mut expired = Vec::new();
            for (id, s) in sessions.iter() {
                if s.peer
                    .carrier_count
                    .load(std::sync::atomic::Ordering::Acquire)
                    == 0
                    && s.peer.last_seen.lock().await.elapsed() > Duration::from_secs(300)
                {
                    expired.push(*id);
                }
            }
            for id in expired {
                if let Some(s) = sessions.remove(&id) {
                    s.peer.cancel.cancel();
                }
            }
        }
    });
    let endpoint = transport.quic;
    loop {
        let Some(incoming) = endpoint.accept().await else {
            break;
        };
        let state = state.clone();
        tokio::spawn(async move {
            match transport::accept_quic_connection(incoming).await {
                Ok(conn) => {
                    let remote = conn.remote_address();
                    while let Ok(Some(io)) = transport::accept_quic_bi(&conn).await {
                        let s = state.clone();
                        let quic_conn = conn.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle(s, io, Kind::Quic, Some(quic_conn)).await {
                                warn!(%remote,error=%e,"QUIC carrier closed");
                            }
                        });
                    }
                }
                Err(e) => warn!(error=%e,"QUIC handshake failed"),
            }
        });
    }
    Ok(())
}

async fn handle(
    state: Arc<State>,
    mut io: core::BoxIo,
    kind: Kind,
    quic: Option<quinn::Connection>,
) -> Result<()> {
    let first = timeout(Duration::from_secs(10), wire::expect(&mut io))
        .await
        .context("proxy hello timeout")??;
    let Frame::Hello(hello) = first else {
        anyhow::bail!("first frame is not HELLO")
    };
    ensure!(hello.version == VERSION, "unsupported protocol version");
    ensure!(
        same_secret(hello.token.as_bytes(), state.cfg.token.as_bytes()),
        "authentication failed"
    );
    ensure!(hello.path_id != 0, "path id must be nonzero");
    if hello.mode == Mode::Udp {
        ensure!(
            hello.create && hello.target.is_none(),
            "UDP associations require a fresh path"
        );
        let _permit = state.permits.clone().try_acquire_owned().context("server session limit reached")?;
        wire::write(&mut io, &Frame::Ready(wire::Ack::default())).await?;
        return match kind {
            Kind::Quic => { drop(io); crate::udp::run_server(quic.context("UDP mode requires QUIC")?).await },
            Kind::Tcp => crate::udp::run_stream_server(io).await,
        };
    }
    ensure!(hello.mode == Mode::Tcp, "unsupported proxy mode");
    let session = if hello.create {
        ensure!(hello.target.is_some(), "new session has no target");
        let permit = state
            .permits
            .clone()
            .try_acquire_owned()
            .context("server session limit reached")?;
        let target = hello.target.as_deref().unwrap();
        let target_addr = validate_target(target)?;
        let socket = timeout(Duration::from_secs(10), TcpStream::connect(target_addr))
            .await
            .context("target connect timeout")?
            .with_context(|| format!("connect target {target_addr}"))?;
        socket.set_nodelay(true)?;
        let peer = Peer::start(socket);
        if hello.activate {
            peer.active
                .store(hello.path_id, std::sync::atomic::Ordering::Release);
        }
        let entry = Arc::new(Session {
            resume_key: hello.resume_key,
            peer,
            _permit: permit,
        });
        let mut sessions = state.sessions.lock().await;
        ensure!(
            !sessions.contains_key(&hello.session),
            "session id already exists"
        );
        sessions.insert(hello.session, entry.clone());
        entry
    } else {
        ensure!(
            hello.target.is_none(),
            "resume HELLO must not contain target"
        );
        let entry = state
            .sessions
            .lock()
            .await
            .get(&hello.session)
            .cloned()
            .context("session expired or unknown")?;
        ensure!(
            same_secret(&entry.resume_key, &hello.resume_key),
            "resume key mismatch"
        );
        entry.peer.apply_ack(hello.received).await?;
        entry
    };
    if !hello.create && hello.activate {
        session
            .peer
            .active
            .store(hello.path_id, std::sync::atomic::Ordering::Release);
    }
    *session.peer.last_seen.lock().await = Instant::now();
    wire::write(&mut io, &Frame::Ready(session.peer.received_ack().await)).await?;
    let (_tx, rx) = tokio::sync::mpsc::channel(8);
    core::run_carrier(io, session.peer.clone(), hello.path_id, rx).await
}

fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
fn validate_target(target: &str) -> Result<SocketAddr> {
    ensure!(
        target.len() <= 1024
            && !target.contains('\0')
            && !target.contains('\n')
            && !target.contains('\r'),
        "invalid target address"
    );
    transport::resolve_one(target).with_context(|| format!("resolve target {target}"))
}
