use crate::{
    client::{self, Hub},
    config::ClientConfig,
    core::Peer,
    transport::ClientTransport,
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub async fn handle(
    mut socket: TcpStream,
    transport: Arc<ClientTransport>,
    cfg: ClientConfig,
    hub: Hub,
) -> Result<()> {
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    ensure!(head[0] == 5, "unsupported SOCKS version");
    let n = head[1] as usize;
    ensure!(n > 0, "empty SOCKS method list");
    let mut methods = vec![0; n];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        socket.write_all(&[5, 0xff]).await?;
        anyhow::bail!("SOCKS no-auth method was not offered");
    }
    socket.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    socket.read_exact(&mut request).await?;
    ensure!(request[0] == 5, "invalid SOCKS request version");
    ensure!(request[2] == 0, "invalid SOCKS reserved field");
    match request[1] {
        1 => {
            let host = read_host(&mut socket, request[3]).await?;
            let mut port = [0; 2];
            socket.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            if port == 0 {
                reply(&mut socket, 1).await?;
                anyhow::bail!("SOCKS target port is zero");
            }
            let target = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            reply(&mut socket, 0).await?;
            let peer = Peer::start(socket);
            if let Err(e) =
                client::start_tcp_session(peer.clone(), target, transport, cfg, hub).await
            {
                peer.cancel.cancel();
                return Err(e).context("open proxy TCP session");
            }
            Ok(())
        }
        3 => {
            discard_address(&mut socket, request[3]).await?;
            let mut port = [0; 2];
            socket.read_exact(&mut port).await?;
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            client::run_udp_association(socket, udp, transport, cfg).await
        }
        _ => {
            reply(&mut socket, 7).await?;
            anyhow::bail!("unsupported SOCKS command")
        }
    }
}

async fn read_host(socket: &mut TcpStream, atyp: u8) -> Result<String> {
    Ok(match atyp {
        1 => {
            let mut a = [0; 4];
            socket.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0; 16];
            socket.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0];
            socket.read_exact(&mut n).await?;
            ensure!(n[0] > 0, "empty domain name");
            let mut b = vec![0; n[0] as usize];
            socket.read_exact(&mut b).await?;
            String::from_utf8(b).context("SOCKS domain is not UTF-8")?
        }
        _ => anyhow::bail!("unsupported SOCKS address type"),
    })
}
async fn reply(socket: &mut TcpStream, status: u8) -> Result<()> {
    socket
        .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}
async fn discard_address(socket: &mut TcpStream, atyp: u8) -> Result<()> {
    let n = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0];
            socket.read_exact(&mut n).await?;
            n[0] as usize
        }
        _ => anyhow::bail!("unsupported SOCKS address type"),
    };
    let mut address = vec![0; n];
    socket.read_exact(&mut address).await?;
    Ok(())
}
