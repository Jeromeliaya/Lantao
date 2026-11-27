use crate::{
    core::BoxIo,
    transport,
    wire::{self, Packet},
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::Mutex,
};

const FRAGMENT_DATA: usize = 1000;
const MAX_PACKET: usize = 70 * 1024;
const MAX_REASSEMBLY: usize = 4 * 1024 * 1024;
const MAX_MESSAGES: usize = 256;

#[derive(Default)]
struct Reassembly {
    entries: HashMap<u32, Entry>,
    bytes: usize,
}
struct Entry {
    count: u16,
    parts: Vec<Option<Vec<u8>>>,
    size: usize,
    at: Instant,
}
impl Reassembly {
    fn push(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if data.len() < 8 {
            return Ok(None);
        }
        let id = u32::from_be_bytes(data[..4].try_into()?);
        let index = u16::from_be_bytes(data[4..6].try_into()?);
        let count = u16::from_be_bytes(data[6..8].try_into()?);
        if count == 0 || count > 128 || index >= count || data.len() > 1200 {
            return Ok(None);
        }
        self.expire();
        if !self.entries.contains_key(&id) {
            if self.entries.len() >= MAX_MESSAGES {
                return Ok(None);
            }
            self.entries.insert(
                id,
                Entry {
                    count,
                    parts: vec![None; count as usize],
                    size: 0,
                    at: Instant::now(),
                },
            );
        }
        let payload = &data[8..];
        let Some(entry) = self.entries.get_mut(&id) else {
            return Ok(None);
        };
        if entry.count != count {
            return Ok(None);
        }
        let slot = &mut entry.parts[index as usize];
        if let Some(old) = slot {
            if old.as_slice() != payload {
                return Ok(None);
            }
            return Ok(None);
        }
        if self.bytes.saturating_add(payload.len()) > MAX_REASSEMBLY {
            return Ok(None);
        }
        *slot = Some(payload.to_vec());
        entry.size += payload.len();
        entry.at = Instant::now();
        self.bytes += payload.len();
        if entry.parts.iter().all(Option::is_some) {
            let entry = self.entries.remove(&id).unwrap();
            self.bytes = self.bytes.saturating_sub(entry.size);
            let mut out = Vec::with_capacity(entry.size);
            for p in entry.parts {
                out.extend(p.unwrap());
            }
            if out.len() > MAX_PACKET {
                return Ok(None);
            }
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }
    fn expire(&mut self) {
        let old: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, e)| {
                (e.at.elapsed() > std::time::Duration::from_secs(5)).then_some(*id)
            })
            .collect();
        for id in old {
            if let Some(e) = self.entries.remove(&id) {
                self.bytes = self.bytes.saturating_sub(e.size);
            }
        }
    }
}

pub async fn send_packet(conn: &quinn::Connection, id: &AtomicU32, packet: &Packet) -> Result<()> {
    let bytes = wire::encode(packet)?;
    ensure!(bytes.len() <= MAX_PACKET, "UDP packet too large");
    let mtu = conn
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("QUIC DATAGRAM is not available"))?;
    let chunk = FRAGMENT_DATA.min(mtu.saturating_sub(8));
    ensure!(chunk > 0, "QUIC datagram MTU too small");
    let count = bytes.len().max(1).div_ceil(chunk);
    ensure!(count <= 128, "too many UDP fragments");
    let message_id = id.fetch_add(1, Ordering::Relaxed);
    for (index, part) in bytes.chunks(chunk).enumerate() {
        let mut datagram = Vec::with_capacity(8 + part.len());
        datagram.extend_from_slice(&message_id.to_be_bytes());
        datagram.extend_from_slice(&(index as u16).to_be_bytes());
        datagram.extend_from_slice(&(count as u16).to_be_bytes());
        datagram.extend_from_slice(part);
        conn.send_datagram(Bytes::from(datagram))?;
    }
    Ok(())
}

pub async fn run_server(conn: quinn::Connection) -> Result<()> {
    let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let request_socket = socket.clone();
    let (responses, mut rx) = tokio::sync::mpsc::channel::<Packet>(256);
    let reader_socket = socket.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; MAX_PACKET];
        while let Ok((n, src)) = reader_socket.recv_from(&mut buf).await {
            let packet = Packet {
                target: src.to_string(),
                payload: buf[..n].to_vec(),
            };
            if responses.send(packet).await.is_err() {
                break;
            }
        }
    });
    let ids = AtomicU32::new(rand::random());
    let mut reassembly = Reassembly::default();
    loop {
        tokio::select! {
         result=conn.read_datagram()=>{let bytes=result?;if let Some(bytes)=reassembly.push(&bytes)?{if let Ok(packet)=wire::decode::<Packet>(&bytes){if packet.payload.len()<=MAX_PACKET{if let Ok(addr)=transport::resolve_one(&packet.target){let _=request_socket.send_to(&packet.payload,addr).await;}}}}},
         packet=rx.recv()=>{let Some(packet)=packet else{break};if send_packet(&conn,&ids,&packet).await.is_err(){break;}},
        }
    }
    Ok(())
}

/// UDP-over-TCP fallback. Datagram boundaries are preserved, while the carrier
/// inherits TCP retransmission and head-of-line behavior.
pub async fn run_stream_server(io: BoxIo) -> Result<()> {
    let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let request_socket = socket.clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Packet>(128);
    let reader = socket.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; MAX_PACKET];
        while let Ok((n, src)) = reader.recv_from(&mut buf).await {
            if tx.send(Packet { target: src.to_string(), payload: buf[..n].to_vec() }).await.is_err() { break; }
        }
    });
    let (mut rd, mut wr) = tokio::io::split(io);
    loop {
        tokio::select! {
            incoming = wire::read(&mut rd) => match incoming? {
                Some(Frame::Datagram(packet)) => { if packet.payload.len() <= 65_507 { if let Ok(addr) = transport::resolve_one(&packet.target) { let _ = request_socket.send_to(&packet.payload, addr).await; } } },
                Some(Frame::Close) | None => break,
                Some(_) => anyhow::bail!("unexpected frame on UDP-over-TCP association"),
            },
            packet = rx.recv() => { let Some(packet) = packet else { break }; wire::write(&mut wr, &Frame::Datagram(packet)).await?; }
        }
    }
    Ok(())
}

pub async fn client_loop(
    conn: quinn::Connection,
    udp: UdpSocket,
    mut control: TcpStream,
) -> Result<()> {
    let udp = Arc::new(udp);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let ids = AtomicU32::new(rand::random());
    let mut reassembly = Reassembly::default();
    let mut appbuf = vec![0; MAX_PACKET + 256];
    loop {
        tokio::select! {
         incoming=udp.recv_from(&mut appbuf)=>{let(n,addr)=incoming?;if let Some(existing)=*peer.lock().await{if existing!=addr{continue;}}else{*peer.lock().await=Some(addr);}if let Some((target,payload))=parse_socks_udp(&appbuf[..n]){let packet=Packet{target,payload};let _=send_packet(&conn,&ids,&packet).await;}},
         incoming=conn.read_datagram()=>{let bytes=incoming?;if let Some(bytes)=reassembly.push(&bytes)?{if let Ok(packet)=wire::decode::<Packet>(&bytes){if let Ok(source)=transport::resolve_one(&packet.target){let mut response=Vec::with_capacity(packet.payload.len()+32);encode_socks_udp(source,&mut response);response.extend_from_slice(&packet.payload);if let Some(addr)=*peer.lock().await{let _=udp.send_to(&response,addr).await;}}}}},
         read=control.read_u8()=>{if read.is_err()||read?==0{break;}},
        }
    }
    Ok(())
}

pub async fn client_stream_loop(io: BoxIo, udp: UdpSocket, mut control: TcpStream) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let udp = Arc::new(udp);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let mut buffer = vec![0; MAX_PACKET + 256];
    loop {
        tokio::select! {
            incoming = udp.recv_from(&mut buffer) => {
                let (n, addr) = incoming?;
                if let Some(old) = *peer.lock().await { if old != addr { continue; } } else { *peer.lock().await = Some(addr); }
                if let Some((target, payload)) = parse_socks_udp(&buffer[..n]) { wire::write(&mut wr, &Frame::Datagram(Packet { target, payload })).await?; }
            },
            incoming = wire::read(&mut rd) => match incoming? {
                Some(Frame::Datagram(packet)) => { if let Ok(source) = transport::resolve_one(&packet.target) { let mut response=Vec::new(); encode_socks_udp(source,&mut response); response.extend_from_slice(&packet.payload); if let Some(addr)=*peer.lock().await { let _=udp.send_to(&response,addr).await; } } },
                Some(Frame::Close) | None => break,
                Some(_) => anyhow::bail!("unexpected response on UDP-over-TCP association"),
            },
            read = control.read_u8() => { if read.is_err() || read? == 0 { break; } }
        }
    }
    Ok(())
}

fn parse_socks_udp(data: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let mut i = 4;
    let host = match data[3] {
        1 => {
            if data.len() < i + 4 {
                return None;
            }
            let a = std::net::Ipv4Addr::new(data[i], data[i + 1], data[i + 2], data[i + 3]);
            i += 4;
            a.to_string()
        }
        4 => {
            if data.len() < i + 16 {
                return None;
            }
            let a = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&data[i..i + 16]).ok()?);
            i += 16;
            format!("[{a}]")
        }
        3 => {
            if data.len() <= i {
                return None;
            }
            let n = data[i] as usize;
            i += 1;
            if data.len() < i + n {
                return None;
            }
            let h = std::str::from_utf8(&data[i..i + n]).ok()?.to_owned();
            i += n;
            h
        }
        _ => return None,
    };
    if data.len() < i + 2 {
        return None;
    }
    let port = u16::from_be_bytes([data[i], data[i + 1]]);
    i += 2;
    if port == 0 {
        return None;
    }
    Some((format!("{host}:{port}"), data[i..].to_vec()))
}
fn encode_socks_udp(source: SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0]);
    match source {
        SocketAddr::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_domain_and_ip_socks_datagrams() {
        let b = [
            0, 0, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0,
            53, 1, 2,
        ];
        assert_eq!(
            parse_socks_udp(&b).unwrap(),
            ("example.com:53".into(), vec![1, 2])
        );
        let b = [0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 9];
        assert_eq!(
            parse_socks_udp(&b).unwrap(),
            ("127.0.0.1:53".into(), vec![9])
        );
    }
    #[test]
    fn reassembles_fragments_out_of_order() {
        let mut r = Reassembly::default();
        assert_eq!(r.push(&[0, 0, 0, 1, 0, 1, 0, 2, 2, 3]).unwrap(), None);
        assert_eq!(
            r.push(&[0, 0, 0, 1, 0, 0, 0, 2, 1]).unwrap(),
            Some(vec![1, 2, 3])
        );
    }
}
