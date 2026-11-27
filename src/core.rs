use crate::wire::{self, Ack, Frame, CHUNK, WINDOW};
use anyhow::{ensure, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, Mutex, Notify},
    time::interval,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct Segment {
    pub offset: u64,
    pub data: Vec<u8>,
}
#[derive(Default)]
pub struct SendLog {
    pub end: u64,
    pub ack: Ack,
    pub fin: bool,
    segments: VecDeque<Segment>,
}
impl SendLog {
    pub fn room(&self) -> usize {
        WINDOW.saturating_sub(self.end.saturating_sub(self.ack.next) as usize)
    }
    pub fn append(&mut self, data: &[u8]) -> Result<()> {
        ensure!(
            !self.fin && data.len() <= self.room(),
            "send window exceeded or stream closed"
        );
        let end = self
            .end
            .checked_add(data.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("offset overflow"))?;
        if !data.is_empty() {
            self.segments.push_back(Segment {
                offset: self.end,
                data: data.to_vec(),
            });
        }
        self.end = end;
        Ok(())
    }
    pub fn finish(&mut self) {
        self.fin = true;
    }
    pub fn acknowledge(&mut self, ack: Ack) -> Result<()> {
        ensure!(ack.next <= self.end, "ACK exceeds sent bytes");
        ensure!(
            !ack.fin || (self.fin && ack.next == self.end),
            "invalid FIN acknowledgement"
        );
        if ack.next < self.ack.next {
            return Ok(());
        }
        self.ack.next = ack.next;
        self.ack.fin |= ack.fin;
        while self
            .segments
            .front()
            .is_some_and(|s| s.offset + s.data.len() as u64 <= ack.next)
        {
            self.segments.pop_front();
        }
        if let Some(s) = self.segments.front_mut() {
            if s.offset < ack.next {
                s.data.drain(..(ack.next - s.offset) as usize);
                s.offset = ack.next;
            }
        }
        Ok(())
    }
    pub fn frame_at(&self, cursor: u64, fin_sent: bool) -> Option<Frame> {
        let cursor = cursor.max(self.ack.next);
        for s in &self.segments {
            let end = s.offset + s.data.len() as u64;
            if cursor >= s.offset && cursor < end {
                let start = (cursor - s.offset) as usize;
                let len = CHUNK.min(s.data.len() - start);
                return Some(Frame::Data {
                    offset: cursor,
                    payload: s.data[start..start + len].to_vec(),
                    fin: false,
                });
            }
        }
        if self.fin && !self.ack.fin && !fin_sent && cursor == self.end {
            Some(Frame::Data {
                offset: self.end,
                payload: vec![],
                fin: true,
            })
        } else {
            None
        }
    }
}
pub struct WriteChunk {
    pub end: u64,
    pub data: Vec<u8>,
    pub fin: bool,
}
#[derive(Default)]
pub struct Receiver {
    pub accepted: u64,
    pub delivered: Ack,
    fin: Option<u64>,
    fin_queued: bool,
    pending: BTreeMap<u64, Vec<u8>>,
}
impl Receiver {
    pub fn insert(&mut self, offset: u64, bytes: Vec<u8>, fin: bool) -> Result<Vec<WriteChunk>> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("offset overflow"))?;
        ensure!(
            end <= self.delivered.next.saturating_add(WINDOW as u64),
            "receive window exceeded"
        );
        if let Some(f) = self.fin {
            ensure!(
                end <= f && (!fin || end == f),
                "data past FIN or conflicting FIN"
            );
        }
        if fin {
            ensure!(end >= self.accepted, "FIN precedes accepted bytes");
            ensure!(
                self.pending.iter().all(|(&s, b)| s + b.len() as u64 <= end),
                "FIN precedes pending bytes"
            );
            self.fin = Some(end);
        }
        if end > self.accepted {
            let skip = self.accepted.saturating_sub(offset) as usize;
            let start = offset + skip as u64;
            let mut gaps = vec![(start, bytes[skip..].to_vec())];
            for (&s, b) in &self.pending {
                let e = s + b.len() as u64;
                let mut next = Vec::new();
                for (a, v) in gaps {
                    let z = a + v.len() as u64;
                    if z <= s || a >= e {
                        next.push((a, v));
                        continue;
                    }
                    let lo = a.max(s);
                    let hi = z.min(e);
                    ensure!(
                        v[(lo - a) as usize..(hi - a) as usize]
                            == b[(lo - s) as usize..(hi - s) as usize],
                        "conflicting retransmission"
                    );
                    if a < s {
                        next.push((a, v[..(s - a) as usize].to_vec()));
                    }
                    if z > e {
                        next.push((e, v[(e - a) as usize..].to_vec()));
                    }
                }
                gaps = next;
            }
            for (s, b) in gaps {
                if !b.is_empty() {
                    self.pending.insert(s, b);
                }
            }
            ensure!(
                self.pending.len() <= 8192,
                "too many out-of-order fragments"
            );
        }
        let mut ready = Vec::new();
        while let Some(data) = self.pending.remove(&self.accepted) {
            self.accepted += data.len() as u64;
            ready.push(WriteChunk {
                end: self.accepted,
                data,
                fin: false,
            });
        }
        if self.fin == Some(self.accepted) && !self.fin_queued {
            self.fin_queued = true;
            ready.push(WriteChunk {
                end: self.accepted,
                data: vec![],
                fin: true,
            });
        }
        Ok(ready)
    }
    pub fn written(&mut self, ack: Ack) -> Result<()> {
        ensure!(
            ack.next >= self.delivered.next && ack.next <= self.accepted,
            "invalid local completion"
        );
        ensure!(!ack.fin || self.fin == Some(ack.next), "invalid local FIN");
        self.delivered = ack;
        Ok(())
    }
}

pub struct Peer {
    pub send: Mutex<SendLog>,
    pub recv: Mutex<Receiver>,
    pub notify: Notify,
    pub active: AtomicU64,
    pub carrier_count: AtomicU64,
    pub last_seen: Mutex<Instant>,
    pub cancel: CancellationToken,
    inbound: mpsc::Sender<WriteChunk>,
}
impl Peer {
    pub fn start<T>(local: T) -> Arc<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(local);
        let (tx, mut rx) = mpsc::channel::<WriteChunk>(64);
        let peer = Arc::new(Self {
            send: Mutex::new(SendLog::default()),
            recv: Mutex::new(Receiver::default()),
            notify: Notify::new(),
            active: AtomicU64::new(0),
            carrier_count: AtomicU64::new(0),
            last_seen: Mutex::new(Instant::now()),
            cancel: CancellationToken::new(),
            inbound: tx,
        });
        let p = peer.clone();
        tokio::spawn(async move {
            let mut writer = writer;
            loop {
                let item = tokio::select! {_=p.cancel.cancelled()=>break,item=rx.recv()=>item};
                let Some(chunk) = item else { break };
                if !chunk.data.is_empty() {
                    if writer.write_all(&chunk.data).await.is_err() {
                        break;
                    }
                }
                if chunk.fin {
                    let _ = writer.shutdown().await;
                }
                let ack = Ack {
                    next: chunk.end,
                    fin: chunk.fin,
                };
                if p.recv.lock().await.written(ack).is_err() {
                    break;
                }
                p.notify.notify_waiters();
                if chunk.fin {
                    break;
                }
            }
        });
        let p = peer.clone();
        tokio::spawn(async move {
            let mut reader = reader;
            let mut buf = vec![0; CHUNK];
            loop {
                if p.cancel.is_cancelled() {
                    break;
                }
                let room = { p.send.lock().await.room() };
                if room == 0 {
                    tokio::select! {_=p.cancel.cancelled()=>break,_=p.notify.notified()=>continue,}
                }
                let amount = room.min(buf.len());
                let read = tokio::select! {_=p.cancel.cancelled()=>break,result=reader.read(&mut buf[..amount])=>result};
                match read {
                    Ok(0) => {
                        p.send.lock().await.finish();
                        p.notify.notify_waiters();
                        break;
                    }
                    Ok(n) => {
                        if p.send.lock().await.append(&buf[..n]).is_err() {
                            break;
                        }
                        p.notify.notify_waiters();
                    }
                    Err(_) => {
                        p.send.lock().await.finish();
                        p.notify.notify_waiters();
                        break;
                    }
                }
            }
        });
        peer
    }
    pub async fn deliver(&self, offset: u64, payload: Vec<u8>, fin: bool) -> Result<()> {
        let chunks = self.recv.lock().await.insert(offset, payload, fin)?;
        for c in chunks {
            self.inbound
                .send(c)
                .await
                .map_err(|_| anyhow::anyhow!("local socket writer stopped"))?;
        }
        Ok(())
    }
    pub async fn received_ack(&self) -> Ack {
        self.recv.lock().await.delivered
    }
    pub async fn apply_ack(&self, ack: Ack) -> Result<()> {
        self.send.lock().await.acknowledge(ack)?;
        self.notify.notify_waiters();
        Ok(())
    }
}

pub type BoxIo = Box<dyn AsyncIo>;
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

pub async fn run_carrier(
    io: BoxIo,
    peer: Arc<Peer>,
    path_id: u64,
    mut commands: mpsc::Receiver<Frame>,
) -> Result<()> {
    peer.carrier_count.fetch_add(1, Ordering::AcqRel);
    let _guard = CarrierGuard(peer.clone());
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut cursor = peer.send.lock().await.ack.next;
    let mut fin_sent = false;
    let mut last_ack = Ack::default();
    let mut heartbeat = interval(std::time::Duration::from_secs(1));
    loop {
        if peer.active.load(Ordering::Acquire) == path_id {
            let next = { peer.send.lock().await.frame_at(cursor, fin_sent) };
            if let Some(frame) = next {
                if let Frame::Data {
                    offset,
                    payload,
                    fin,
                } = &frame
                {
                    cursor = offset + payload.len() as u64;
                    if *fin {
                        fin_sent = true;
                    }
                }
                wire::write(&mut wr, &frame).await?;
                continue;
            }
            let ack = peer.received_ack().await;
            if ack.next != last_ack.next || ack.fin != last_ack.fin {
                wire::write(&mut wr, &Frame::Ack(ack)).await?;
                last_ack = ack;
                continue;
            }
        }
        tokio::select! {
         _=peer.cancel.cancelled()=>return Ok(()),
         _=heartbeat.tick()=>{*peer.last_seen.lock().await=Instant::now();if peer.active.load(Ordering::Acquire)==path_id{cursor=peer.send.lock().await.ack.next;fin_sent=false;wire::write(&mut wr,&Frame::Ping(path_id)).await?;}},
         frame=wire::read(&mut rd)=>match frame?{Some(Frame::Data{offset,payload,fin})=>peer.deliver(offset,payload,fin).await?,Some(Frame::Ack(ack))=>{peer.apply_ack(ack).await?;if ack.next>cursor{cursor=ack.next;fin_sent=false;}},Some(Frame::Activate{path_id:id})if id==path_id=>{peer.active.store(id,Ordering::Release);peer.notify.notify_waiters();},Some(Frame::Ping(n))=>wire::write(&mut wr,&Frame::Pong(n)).await?,Some(Frame::Pong(_))|Some(Frame::Ready(_))=>{},Some(Frame::Close)|None=>return Ok(()),Some(Frame::Error(e))=>anyhow::bail!("peer error: {e}"),Some(other)=>anyhow::bail!("unexpected carrier frame: {}",frame_name(&other))},
         command=commands.recv()=>match command{Some(Frame::Activate{path_id:id})=>wire::write(&mut wr,&Frame::Activate{path_id:id}).await?,Some(f)=>wire::write(&mut wr,&f).await?,None=>return Ok(())},
         _=peer.notify.notified()=>{}
        }
    }
}
struct CarrierGuard(Arc<Peer>);
impl Drop for CarrierGuard {
    fn drop(&mut self) {
        self.0.carrier_count.fetch_sub(1, Ordering::AcqRel);
    }
}
fn frame_name(f: &crate::wire::Frame) -> &'static str {
    use crate::wire::Frame::*;
    match f {
        Hello(_) => "HELLO",
        Ready(_) => "READY",
        Error(_) => "ERROR",
        Data { .. } => "DATA",
        Ack(_) => "ACK",
        Activate { .. } => "ACTIVATE",
        Ping(_) => "PING",
        Pong(_) => "PONG",
        Datagram(_) => "DATAGRAM",
        Close => "CLOSE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receiver_reassembles_and_delivers_once() {
        let mut r = Receiver::default();
        assert!(r.insert(3, b"def".to_vec(), true).unwrap().is_empty());
        let x = r.insert(0, b"abcd".to_vec(), false).unwrap();
        assert_eq!(
            x.iter().flat_map(|c| c.data.clone()).collect::<Vec<_>>(),
            b"abcdef"
        );
        assert_eq!(x.iter().filter(|c| c.fin).count(), 1);
        assert!(r.insert(6, vec![], true).unwrap().is_empty());
        assert!(r.insert(6, b"x".to_vec(), false).is_err());
    }
    #[test]
    fn rejects_conflicting_overlap_and_window_abuse() {
        let mut r = Receiver::default();
        r.insert(2, b"abc".to_vec(), false).unwrap();
        assert!(r.insert(3, b"zz".to_vec(), false).is_err());
        assert!(r.insert(u64::MAX, vec![1], false).is_err());
        assert!(r.insert(WINDOW as u64, vec![1], false).is_err());
    }
    #[test]
    fn sender_replays_unacked_partial_segment() {
        let mut s = SendLog::default();
        s.append(b"abcdef").unwrap();
        s.acknowledge(Ack {
            next: 3,
            fin: false,
        })
        .unwrap();
        assert!(
            matches!(s.frame_at(0,false),Some(Frame::Data{offset:3,ref payload,..})if payload==b"def")
        );
    }
}
