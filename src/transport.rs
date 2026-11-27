use crate::{
    config::{load_cert, ClientConfig, ServerConfig},
    core::{AsyncIo, BoxIo},
    wire::{self, Kind},
};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    RootCertStore,
};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
};
use tokio::{
    io::{self, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub struct ClientTransport {
    cfg: ClientConfig,
    connector: TlsConnector,
    endpoint: quinn::Endpoint,
    server_addr: SocketAddr,
}
impl ClientTransport {
    pub fn new(cfg: ClientConfig) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let der = load_cert(&cfg.cert_file)?;
        roots
            .add(CertificateDer::from(der.clone()))
            .context("add pinned server certificate")?;
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![wire::ALPN.to_vec()];
        let connector = TlsConnector::from(Arc::new(tls));
        let bind = "0.0.0.0:0".parse()?;
        let mut endpoint = quinn::Endpoint::client(bind)?;
        let mut qtls = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        qtls.alpn_protocols = vec![wire::ALPN.to_vec()];
        let qtls = quinn::crypto::rustls::QuicClientConfig::try_from(qtls)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(qtls)));
        let server_addr = resolve_one(&cfg.server)?;
        Ok(Self {
            cfg,
            connector,
            endpoint,
            server_addr,
        })
    }
    pub async fn open(&self, kind: Kind) -> Result<BoxIo> {
        match kind {
            Kind::Tcp => {
                let socket = TcpStream::connect(self.server_addr).await?;
                socket.set_nodelay(true)?;
                let name = ServerName::try_from(self.cfg.server_name.clone())
                    .context("invalid TLS server name")?;
                let tls = self.connector.connect(name, socket).await?;
                ensure!(
                    tls.get_ref().1.alpn_protocol() == Some(wire::ALPN),
                    "server selected wrong TLS ALPN"
                );
                Ok(Box::new(tls))
            }
            Kind::Quic => {
                let connecting = self
                    .endpoint
                    .connect(self.server_addr, &self.cfg.server_name)?;
                let conn = connecting.await.context("QUIC handshake")?;
                let (send, recv) = conn.open_bi().await?;
                Ok(Box::new(quic_io(send, recv)))
            }
        }
    }
    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }
    pub async fn open_quic_connection(&self) -> Result<quinn::Connection> {
        Ok(self
            .endpoint
            .connect(self.server_addr, &self.cfg.server_name)?
            .await
            .context("QUIC handshake")?)
    }
    pub async fn open_quic_stream(&self, conn: &quinn::Connection) -> Result<BoxIo> {
        let (send, recv) = conn.open_bi().await?;
        Ok(Box::new(quic_io(send, recv)))
    }
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"client shutdown");
    }
}

pub struct ServerTransport {
    pub tcp: TlsAcceptor,
    pub quic: quinn::Endpoint,
}
impl ServerTransport {
    pub fn new(cfg: &ServerConfig) -> Result<Self> {
        let cert = load_cert(&cfg.cert_file)?;
        let key = load_cert(&cfg.key_file)?;
        let certs = vec![CertificateDer::from(cert)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("load TLS certificate and private key")?;
        tls.alpn_protocols = vec![wire::ALPN.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls.clone()));
        let qtls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
        let qcfg = quinn::ServerConfig::with_crypto(Arc::new(qtls));
        let qaddr = resolve_one(&cfg.listen_quic)?;
        let endpoint = quinn::Endpoint::server(qcfg, qaddr)?;
        Ok(Self {
            tcp: acceptor,
            quic: endpoint,
        })
    }
}

pub fn resolve_one(host: &str) -> Result<SocketAddr> {
    let mut addrs = host
        .to_socket_addrs()
        .with_context(|| format!("resolve {host}"))?;
    addrs
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address found for {host}"))
}
pub async fn accept_quic_connection(incoming: quinn::Incoming) -> Result<quinn::Connection> {
    Ok(incoming.await.context("accept QUIC handshake")?)
}
pub async fn accept_quic_bi(conn: &quinn::Connection) -> Result<Option<BoxIo>> {
    match conn.accept_bi().await {
        Ok((send, recv)) => Ok(Some(Box::new(quic_io(send, recv)))),
        Err(_) => Ok(None),
    }
}
fn quic_io(send: quinn::SendStream, recv: quinn::RecvStream) -> impl AsyncIo {
    let (local, bridge) = io::duplex(256 * 1024);
    let (mut bridge_read, mut bridge_write) = io::split(bridge);
    tokio::spawn(async move {
        let mut send = send;
        let _ = io::copy(&mut bridge_read, &mut send).await;
        let _ = send.finish();
    });
    tokio::spawn(async move {
        let mut recv = recv;
        let _ = io::copy(&mut recv, &mut bridge_write).await;
        let _ = bridge_write.shutdown().await;
    });
    local
}
