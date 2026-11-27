use crate::{
    config::ClientConfig,
    core::{self, Peer},
    transport::ClientTransport,
    wire::{self, Ack, Frame, Hello, Kind, Mode, VERSION},
};
use anyhow::{ensure, Context, Result};
use rand::RngCore;
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex},
    time::{interval, timeout},
};
use tracing::{info, warn};

#[derive(Clone)]
pub struct Hub {
    sessions: Arc<Mutex<Vec<watch::Sender<Kind>>>>,
}
impl Hub {
    fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(Vec::new())),
        }
    }
    async fn register(&self, tx: watch::Sender<Kind>) {
        self.sessions.lock().await.push(tx);
    }
    async fn command(&self, command: &str) -> String {
        match command.trim() {
            "status" => format!("active sessions: {}\n", self.sessions.lock().await.len()),
            "migrate tcp" => self.migrate(Kind::Tcp).await,
            "migrate quic" => self.migrate(Kind::Quic).await,
            _ => "commands: status | migrate tcp | migrate quic\n".into(),
        }
    }
    async fn migrate(&self, kind: Kind) -> String {
        let sessions = self.sessions.lock().await;
        let mut count = 0;
        for tx in sessions.iter() {
            if tx.send(kind).is_ok() {
                count += 1;
            }
        }
        format!("requested {kind:?} path for {count} session(s)\n")
    }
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
}

pub async fn run(cfg: ClientConfig) -> Result<()> {
    crate::init_crypto();
    crate::init_logging();
    ensure!(
        cfg.enable_tcp || cfg.enable_quic,
        "at least one transport must be enabled"
    );
    let socks = TcpListener::bind(&cfg.socks_listen)
        .await
        .with_context(|| format!("bind SOCKS5 {}", cfg.socks_listen))?;
    let admin = TcpListener::bind(&cfg.admin_listen)
        .await
        .with_context(|| format!("bind local control {}", cfg.admin_listen))?;
    let transport = Arc::new(ClientTransport::new(cfg.clone())?);
    let hub = Hub::new();
    let ah = hub.clone();
    tokio::spawn(async move {
        loop {
            match admin.accept().await {
                Ok((mut s, _)) => {
                    let h = ah.clone();
                    tokio::spawn(async move {
                        let mut line = vec![0; 128];
                        let n = s.read(&mut line).await.unwrap_or(0);
                        let cmd = String::from_utf8_lossy(&line[..n]);
                        let response = h.command(&cmd).await;
                        let _ = s.write_all(response.as_bytes()).await;
                    });
                }
                Err(e) => warn!(error=%e,"control listener failed"),
            }
        }
    });
    info!(listen=%cfg.socks_listen,admin=%cfg.admin_listen,"SOCKS5 client listening");
    loop {
        let (socket, _) = socks.accept().await?;
        let t = transport.clone();
        let h = hub.clone();
        let c = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::socks::handle(socket, t, c, h).await {
                warn!(error=%e,"local SOCKS connection closed");
            }
        });
    }
}

pub async fn start_tcp_session(
    peer: Arc<Peer>,
    target: String,
    transport: Arc<ClientTransport>,
    cfg: ClientConfig,
    hub: Hub,
) -> Result<()> {
    let mut session = [0u8; 16];
    let mut resume_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut session);
    rand::thread_rng().fill_bytes(&mut resume_key);
    let desired = if cfg.prefer_quic && cfg.enable_quic {
        Kind::Quic
    } else {
        Kind::Tcp
    };
    let (mut rx, handles, events, mut event_rx) = {
        let (tx, rx) = watch::channel(desired);
        hub.register(tx).await;
        let (events, evrx) = mpsc::channel(16);
        (rx, HashMap::new(), events, evrx)
    };
    let mut paths = handles;
    let mut candidate = vec![desired, other(desired)];
    candidate.retain(|k| enabled(&cfg, *k));
    let mut started = false;
    for kind in candidate {
        let create = !started;
        match attach(
            kind,
            create,
            create.then_some(target.clone()),
            peer.clone(),
            transport.clone(),
            &cfg,
            events.clone(),
            session,
            resume_key,
        )
        .await
        {
            Ok(path) => {
                peer.active.store(path.path, Ordering::Release);
                paths.insert(kind, path);
                started = true;
                break;
            }
            Err(e) => warn!(?kind,error=%e,"carrier attach failed"),
        }
    }
    ensure!(started, "cannot establish any configured transport");
    tokio::spawn(async move {
        let mut retry = interval(Duration::from_millis(500));
        let mut current = desired;
        loop {
            if peer.cancel.is_cancelled() {
                break;
            }
            tokio::select! {
             changed=rx.changed()=>{if changed.is_ok(){current=*rx.borrow_and_update();if !enabled(&cfg,current){warn!(?current,"requested transport is disabled");continue;}if let Some(path)=paths.get(&current){peer.active.store(path.path,Ordering::Release);let _=path.commands.send(Frame::Activate{path_id:path.path}).await;peer.notify.notify_waiters();}else{match attach(current,false,None,peer.clone(),transport.clone(),&cfg,events.clone(),session,resume_key).await{Ok(path)=>{peer.active.store(path.path,Ordering::Release);let _=path.commands.send(Frame::Activate{path_id:path.path}).await;paths.insert(current,path);},Err(e)=>warn!(?current,error=%e,"migration path unavailable; retaining current path")}}}},
             Some(event)=event_rx.recv()=>{if paths.get(&event.kind).is_some_and(|p|p.path==event.path){paths.remove(&event.kind);if peer.active.load(Ordering::Acquire)==event.path{warn!(?event.kind,"active carrier lost; reconnecting same session");}}},
             _=retry.tick()=>{if peer.send.lock().await.ack.fin&&peer.recv.lock().await.delivered.fin{peer.cancel.cancel();break;}if !paths.contains_key(&current)&&enabled(&cfg,current){match attach(current,false,None,peer.clone(),transport.clone(),&cfg,events.clone(),session,resume_key).await{Ok(path)=>{peer.active.store(path.path,Ordering::Release);let _=path.commands.send(Frame::Activate{path_id:path.path}).await;paths.insert(current,path);},Err(e)=>warn!(?current,error=%e,"carrier reconnect failed")}}}
            }
        }
    });
    Ok(())
}

fn enabled(cfg: &ClientConfig, k: Kind) -> bool {
    match k {
        Kind::Tcp => cfg.enable_tcp,
        Kind::Quic => cfg.enable_quic,
    }
}
fn other(k: Kind) -> Kind {
    match k {
        Kind::Tcp => Kind::Quic,
        Kind::Quic => Kind::Tcp,
    }
}

async fn attach(
    kind: Kind,
    create: bool,
    target: Option<String>,
    peer: Arc<Peer>,
    transport: Arc<ClientTransport>,
    cfg: &ClientConfig,
    events: mpsc::Sender<PathEvent>,
    session: [u8; 16],
    resume_key: [u8; 32],
) -> Result<PathHandle> {
    let mut io = timeout(Duration::from_secs(12), transport.open(kind))
        .await
        .context("carrier connect timeout")??;
    let mut path = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut path);
    let path_id = u64::from_be_bytes(path).max(1);
    let hello = Hello {
        version: VERSION,
        token: cfg.token.clone(),
        session,
        path_id,
        mode: Mode::Tcp,
        resume_key,
        create,
        target,
        received: peer.received_ack().await,
        activate: create,
    };
    wire::write(&mut io, &Frame::Hello(hello)).await?;
    match timeout(Duration::from_secs(12), wire::expect(&mut io))
        .await
        .context("proxy READY timeout")??
    {
        Frame::Ready(ack) => peer.apply_ack(ack).await?,
        Frame::Error(e) => anyhow::bail!("server rejected session: {e}"),
        _ => anyhow::bail!("unexpected server handshake frame"),
    };
    let (tx, rx) = mpsc::channel(8);
    let p = peer.clone();
    tokio::spawn(async move {
        let result = core::run_carrier(io, p, path_id, rx).await;
        if let Err(e) = result {
            warn!(error=%e,"carrier task stopped");
        }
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
    })
}

#[allow(dead_code)]
async fn control_command(config: &ClientConfig, command: &str) -> Result<String> {
    let mut s = TcpStream::connect(&config.admin_listen).await?;
    s.write_all(command.as_bytes()).await?;
    s.shutdown().await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;
    Ok(out)
}

pub async fn run_admin_command(config: &ClientConfig, command: &str) -> Result<String> {
    control_command(config, command).await
}

pub async fn run_udp_association(
    mut control: TcpStream,
    udp: tokio::net::UdpSocket,
    transport: Arc<ClientTransport>,
    cfg: ClientConfig,
) -> Result<()> {
    let conn = transport.open_quic_connection().await?;
    let mut io = transport.open_quic_stream(&conn).await?;
    let mut session = [0u8; 16];
    let mut resume_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut session);
    rand::thread_rng().fill_bytes(&mut resume_key);
    let mut path = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut path);
    let path_id = u64::from_be_bytes(path).max(1);
    wire::write(
        &mut io,
        &Frame::Hello(Hello {
            version: VERSION,
            token: cfg.token,
            session,
            path_id,
            mode: Mode::Udp,
            resume_key,
            create: true,
            target: None,
            received: Ack::default(),
            activate: true,
        }),
    )
    .await?;
    match timeout(Duration::from_secs(12), wire::expect(&mut io))
        .await
        .context("UDP association READY timeout")??
    {
        Frame::Ready(_) => {}
        Frame::Error(e) => anyhow::bail!("server rejected UDP association: {e}"),
        _ => anyhow::bail!("unexpected UDP handshake frame"),
    }
    let addr = udp.local_addr()?;
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[5, 0, 0]);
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
    drop(io);
    crate::udp::client_loop(conn, udp, control).await
}
