use crate::wire::{self, Ack, Frame, CHUNK, WINDOW};
use anyhow::{ensure, Result};
use rand::Rng;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, Mutex, Notify},
    time::{sleep, timeout, Instant as TokioInstant},
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy)]
pub struct CoreConfig {
    pub window_bytes: usize,
    pub heartbeat: Duration,
    pub path_timeout: Duration,
    pub write_timeout: Duration,
    pub heartbeat_jitter_pct: u8,
    pub padding_max_bytes: usize,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            window_bytes: WINDOW,
            heartbeat: Duration::from_secs(2),
            path_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(5),
            heartbeat_jitter_pct: 20,
            padding_max_bytes: 0,
        }
    }
}

#[derive(Clone)]
pub struct Segment {
    pub offset: u64,
    pub data: Vec<u8>,
}
pub struct SendLog {
    pub end: u64,
    pub ack: Ack,
    pub fin: bool,
    window_bytes: usize,
    segments: VecDeque<Segment>,
}

impl Default for SendLog {
    fn default() -> Self {
        Self {
            end: 0,
            ack: Ack::default(),
            fin: false,
            window_bytes: WINDOW,
            segments: VecDeque::new(),
        }
    }
}

impl SendLog {
    pub fn room(&self) -> usize {
        self.window_bytes
            .saturating_sub(self.end.saturating_sub(self.ack.next) as usize)
    }

    pub fn new(window_bytes: usize) -> Result<Self> {
        Ok(Self {
            window_bytes: wire::validate_window(window_bytes)?,
            ..Self::default()
        })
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
pub struct Receiver {
    pub accepted: u64,
    pub delivered: Ack,
    window_bytes: usize,
    fin: Option<u64>,
    fin_queued: bool,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl Default for Receiver {
    fn default() -> Self {
        Self {
            accepted: 0,
            delivered: Ack::default(),
            window_bytes: WINDOW,
            fin: None,
            fin_queued: false,
            pending: BTreeMap::new(),
        }
    }
}

impl Receiver {
    pub fn new(window_bytes: usize) -> Result<Self> {
        Ok(Self {
            window_bytes: wire::validate_window(window_bytes)?,
            ..Self::default()
        })
    }

    pub fn insert(&mut self, offset: u64, bytes: Vec<u8>, fin: bool) -> Result<Vec<WriteChunk>> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("offset overflow"))?;
        ensure!(
            end <= self.delivered.next.saturating_add(self.window_bytes as u64),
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
    pub local_error: Mutex<Option<String>>,
    pub cancel: CancellationToken,
    inbound: mpsc::Sender<WriteChunk>,
}
impl Peer {
    pub fn start<T>(local: T) -> Arc<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start_with_config(local, CoreConfig::default())
    }

    pub fn start_with_config<T>(local: T, cfg: CoreConfig) -> Arc<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(local);
        let (tx, mut rx) = mpsc::channel::<WriteChunk>(256);
        let peer = Arc::new(Self {
            send: Mutex::new(
                SendLog::new(cfg.window_bytes).expect("CoreConfig window_bytes must be valid"),
            ),
            recv: Mutex::new(
                Receiver::new(cfg.window_bytes).expect("CoreConfig window_bytes must be valid"),
            ),
            notify: Notify::new(),
            active: AtomicU64::new(0),
            carrier_count: AtomicU64::new(0),
            last_seen: Mutex::new(Instant::now()),
            local_error: Mutex::new(None),
            cancel: CancellationToken::new(),
            inbound: tx,
        });
        let p = peer.clone();
        tokio::spawn(async move {
            let mut writer = writer;
            loop {
                let item = tokio::select! {_=p.cancel.cancelled()=>break,item=rx.recv()=>item};
                let Some(chunk) = item else { break };
                if !chunk.data.is_empty() && writer.write_all(&chunk.data).await.is_err() {
                    break;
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
                let room = loop {
                    let notified = p.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if p.cancel.is_cancelled() {
                        return;
                    }
                    let room = p.send.lock().await.room();
                    if room > 0 {
                        break room;
                    }
                    tokio::select! {
                        _ = p.cancel.cancelled() => return,
                        _ = &mut notified => {}
                    }
                };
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
                    Err(e) => {
                        *p.local_error.lock().await = Some(e.to_string());
                        p.notify.notify_waiters();
                        break;
                    }
                }
            }
        });
        peer
    }

    pub async fn is_finished(&self) -> bool {
        self.send.lock().await.ack.fin && self.recv.lock().await.delivered.fin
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
    commands: mpsc::Receiver<Frame>,
) -> Result<()> {
    run_carrier_with_config(io, peer, path_id, commands, CoreConfig::default()).await
}

async fn write_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    frame: &Frame,
    cfg: CoreConfig,
) -> Result<()> {
    let write = async {
        if cfg.padding_max_bytes > 0 {
            wire::write_padded(wr, frame, cfg.padding_max_bytes).await
        } else {
            wire::write(wr, frame).await
        }
    };
    if cfg.write_timeout.is_zero() {
        write.await
    } else {
        timeout(cfg.write_timeout, write)
            .await
            .map_err(|_| anyhow::anyhow!("carrier write timeout"))?
    }
}

fn next_heartbeat_delay(cfg: CoreConfig) -> Duration {
    let base_ns = cfg.heartbeat.as_nanos().max(1);
    let delta_ns = base_ns.saturating_mul(u128::from(cfg.heartbeat_jitter_pct)) / 100;
    let mut min_ns = base_ns.saturating_sub(delta_ns).max(1);
    let mut max_ns = base_ns
        .saturating_add(delta_ns)
        .min(Duration::MAX.as_nanos());
    if cfg.path_timeout > cfg.heartbeat {
        let cap_ns = cfg.path_timeout.as_nanos().saturating_sub(1).max(1);
        max_ns = max_ns.min(cap_ns);
        min_ns = min_ns.min(max_ns);
    }
    let delay_ns = if min_ns >= max_ns {
        min_ns
    } else {
        rand::thread_rng().gen_range(min_ns..=max_ns)
    };
    Duration::new(
        (delay_ns / 1_000_000_000) as u64,
        (delay_ns % 1_000_000_000) as u32,
    )
}

pub async fn run_carrier_with_config(
    io: BoxIo,
    peer: Arc<Peer>,
    path_id: u64,
    mut commands: mpsc::Receiver<Frame>,
    cfg: CoreConfig,
) -> Result<()> {
    ensure!(!cfg.heartbeat.is_zero(), "heartbeat must be nonzero");
    ensure!(
        cfg.path_timeout > cfg.heartbeat,
        "path_timeout must exceed heartbeat"
    );

    peer.carrier_count.fetch_add(1, Ordering::AcqRel);
    let _guard = CarrierGuard(peer.clone());
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::default();
    let mut ack = peer.send.lock().await.ack;
    let mut cursor = ack.next;
    let mut fin_sent = false;
    let mut last_ack = Ack::default();
    let mut last_ack_progress = Instant::now();
    let mut last_ack_next = ack.next;
    let mut was_active = peer.active.load(Ordering::Acquire) == path_id;
    let mut path_last_recv = Instant::now();
    let heartbeat = sleep(next_heartbeat_delay(cfg));
    tokio::pin!(heartbeat);

    loop {
        // Register before inspecting peer state so send/ack/activation updates
        // arriving before `select!` cannot lose their wakeup until heartbeat.
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let is_active = peer.active.load(Ordering::Acquire) == path_id;
        if is_active && !was_active {
            ack = peer.send.lock().await.ack;
            cursor = ack.next;
            fin_sent = false;
            last_ack_progress = Instant::now();
        }
        was_active = is_active;

        let send_fin = peer.send.lock().await.fin;
        if cursor == ack.next && !(fin_sent && send_fin && !ack.fin) {
            last_ack_progress = Instant::now();
        }

        if is_active {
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
                write_frame(&mut wr, &frame, cfg).await?;
                continue;
            }

            if let Some(err) = peer.local_error.lock().await.clone() {
                write_frame(&mut wr, &Frame::Error(err.clone()), cfg).await?;
                peer.cancel.cancel();
                anyhow::bail!("{err}");
            }

            let ack = peer.received_ack().await;
            if ack.next != last_ack.next || ack.fin != last_ack.fin {
                write_frame(&mut wr, &Frame::Ack(ack), cfg).await?;
                last_ack = ack;
                continue;
            }
        }
        tokio::select! {
         _ = peer.cancel.cancelled() => return Ok(()),
         _ = &mut heartbeat => {
             heartbeat
                 .as_mut()
                 .reset(TokioInstant::now() + next_heartbeat_delay(cfg));
             if path_last_recv.elapsed() > cfg.path_timeout {
                 anyhow::bail!("carrier heartbeat timeout");
             }
             let (send_ack, send_fin) = {
                 let send = peer.send.lock().await;
                 (send.ack, send.fin)
             };
             ack = send_ack;
             if is_active
                 && (cursor > ack.next || (fin_sent && send_fin && !ack.fin))
                 && last_ack_progress.elapsed() >= cfg.heartbeat
             {
                 cursor = ack.next;
                 fin_sent = false;
             }
             if path_last_recv.elapsed() >= cfg.heartbeat / 2 {
                 write_frame(&mut wr, &Frame::Ping(path_id), cfg).await?;
             }
         },
         frame = frame_reader.read(&mut rd) => {
             let frame = frame?;
             if frame.is_some() {
                 path_last_recv = Instant::now();
                 *peer.last_seen.lock().await = path_last_recv;
             }
             match frame {
                 Some(Frame::Data { offset, payload, fin }) => peer.deliver(offset, payload, fin).await?,
                 Some(Frame::Ack(received)) => {
                     peer.apply_ack(received).await?;
                     ack = peer.send.lock().await.ack;
                     if ack.next > last_ack_next || ack.fin {
                         last_ack_progress = Instant::now();
                         last_ack_next = ack.next;
                     }
                     if ack.next > cursor {
                         cursor = ack.next;
                         fin_sent = false;
                     }
                 },
                 Some(Frame::Activate { path_id: id }) if id == path_id => {
                     peer.active.store(id, Ordering::Release);
                     ack = peer.send.lock().await.ack;
                     cursor = ack.next;
                     fin_sent = false;
                     last_ack_progress = Instant::now();
                     was_active = true;
                     peer.notify.notify_waiters();
                 },
                 Some(Frame::Ping(n)) => write_frame(&mut wr, &Frame::Pong(n), cfg).await?,
                 Some(Frame::Pong(_)) | Some(Frame::Ready(_)) => {},
                 Some(Frame::Padding(_)) => {},
                 Some(Frame::Close) | None => return Ok(()),
                 Some(Frame::Error(e)) => anyhow::bail!("peer error: {e}"),
                 Some(other) => anyhow::bail!("unexpected carrier frame: {}", frame_name(&other)),
             }
         },
         command = commands.recv() => match command {
             Some(Frame::Close) => {
                 write_frame(&mut wr, &Frame::Close, cfg).await?;
                 return Ok(());
             },
             None => {
                 let _ = write_frame(&mut wr, &Frame::Close, cfg).await;
                 return Ok(());
             },
             Some(Frame::Activate { path_id: id }) => {
                 write_frame(&mut wr, &Frame::Activate { path_id: id }, cfg).await?;
             },
             Some(f) => write_frame(&mut wr, &f, cfg).await?,
         },
         _ = &mut notified => {}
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
        MuxOpen(_) => "MUX_OPEN",
        Padding(_) => "PADDING",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{MAX_WINDOW, MIN_WINDOW};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{DuplexStream, ReadBuf};

    fn config(heartbeat: Duration, path_timeout: Duration) -> CoreConfig {
        CoreConfig {
            heartbeat,
            path_timeout,
            ..CoreConfig::default()
        }
    }

    fn test_peer(cfg: CoreConfig) -> (Arc<Peer>, DuplexStream) {
        let (local, local_remote) = tokio::io::duplex(64 * 1024);
        (Peer::start_with_config(local, cfg), local_remote)
    }

    fn run_test_carrier(
        io: DuplexStream,
        peer: Arc<Peer>,
        path_id: u64,
        commands: mpsc::Receiver<Frame>,
        cfg: CoreConfig,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(run_carrier_with_config(
            Box::new(io),
            peer,
            path_id,
            commands,
            cfg,
        ))
    }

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

    #[test]
    fn custom_windows_validate_and_enforce_capacity() {
        assert!(SendLog::new(MIN_WINDOW - 1).is_err());
        assert!(SendLog::new(MAX_WINDOW + 1).is_err());
        assert!(Receiver::new(MIN_WINDOW - 1).is_err());
        assert!(Receiver::new(MAX_WINDOW + 1).is_err());

        let mut send = SendLog::new(MIN_WINDOW).unwrap();
        assert_eq!(send.room(), MIN_WINDOW);
        send.append(&vec![7; MIN_WINDOW]).unwrap();
        assert_eq!(send.room(), 0);
        assert!(send.append(&[8]).is_err());

        let mut recv = Receiver::new(MIN_WINDOW).unwrap();
        recv.insert(0, vec![7; MIN_WINDOW], false).unwrap();
        assert!(recv.insert(MIN_WINDOW as u64, vec![8], false).is_err());
        assert_eq!(SendLog::default().room(), WINDOW);
        assert!(Receiver::default()
            .insert(WINDOW as u64, vec![1], false)
            .is_err());
    }

    #[tokio::test]
    async fn peer_finished_requires_both_fin_acknowledgements() {
        let (peer, _local_remote) = test_peer(CoreConfig::default());
        assert!(!peer.is_finished().await);

        peer.send.lock().await.ack.fin = true;
        assert!(!peer.is_finished().await);

        peer.recv.lock().await.delivered.fin = true;
        assert!(peer.is_finished().await);
        peer.send.lock().await.ack.fin = false;
        assert!(!peer.is_finished().await);
        peer.cancel.cancel();
    }

    struct ReadErrorIo;

    impl AsyncRead for ReadErrorIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::other("local read failed")))
        }
    }

    impl AsyncWrite for ReadErrorIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn local_read_error_is_reported_without_fin() {
        let peer = Peer::start_with_config(
            ReadErrorIo,
            config(Duration::from_millis(50), Duration::from_millis(300)),
        );
        let path_id = 7;
        peer.active.store(path_id, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(
            carrier,
            peer.clone(),
            path_id,
            commands_rx,
            config(Duration::from_millis(50), Duration::from_millis(300)),
        );

        match tokio::time::timeout(Duration::from_secs(1), wire::read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Frame::Error(message) => assert_eq!(message, "local read failed"),
            Frame::Data { fin: true, .. } => panic!("local read error became a FIN"),
            frame => panic!(
                "unexpected frame after local read error: {}",
                frame_name(&frame)
            ),
        }
        let result = carrier_task.await.unwrap();
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("local read failed"));
        assert!(!peer.is_finished().await);
    }

    #[tokio::test]
    async fn newly_activated_carrier_catches_up_without_waiting_for_heartbeat() {
        let cfg = config(Duration::from_millis(500), Duration::from_secs(2));
        let path_id = 11;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id + 1, Ordering::Release);
        peer.send.lock().await.append(b"resume me").unwrap();
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        wire::write(&mut remote, &Frame::Activate { path_id })
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(200), wire::read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Frame::Data {
                offset: 0, payload, ..
            } => assert_eq!(payload, b"resume me"),
            frame => panic!("expected catch-up data, got {}", frame_name(&frame)),
        }

        peer.cancel.cancel();
        assert!(carrier_task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn unacknowledged_fin_is_replayed_after_heartbeat() {
        let cfg = config(Duration::from_millis(100), Duration::from_secs(1));
        let path_id = 13;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        peer.send.lock().await.finish();
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        let first_fin = tokio::time::timeout(Duration::from_secs(1), wire::read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(first_fin, Frame::Data { fin: true, .. }));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), wire::read(&mut remote))
                .await
                .is_err()
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = tokio::time::timeout(remaining, wire::read(&mut remote))
                .await
                .expect("unacknowledged FIN was not retransmitted")
                .unwrap()
                .expect("carrier closed before retransmitting FIN");
            match frame {
                Frame::Ping(nonce) => wire::write(&mut remote, &Frame::Pong(nonce)).await.unwrap(),
                Frame::Data { fin: true, .. } => break,
                other => panic!("unexpected carrier frame: {}", frame_name(&other)),
            }
        }

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn carrier_rejects_invalid_timing_configuration() {
        let (peer, _local_remote) = test_peer(CoreConfig::default());
        let (io, _remote) = tokio::io::duplex(64);
        let (_commands_tx, commands_rx) = mpsc::channel(1);
        assert!(run_carrier_with_config(
            Box::new(io),
            peer.clone(),
            1,
            commands_rx,
            config(Duration::ZERO, Duration::from_secs(1)),
        )
        .await
        .is_err());
        let (io, _remote) = tokio::io::duplex(64);
        let (_commands_tx, commands_rx) = mpsc::channel(1);
        assert!(run_carrier_with_config(
            Box::new(io),
            peer.clone(),
            1,
            commands_rx,
            config(Duration::from_secs(1), Duration::from_secs(1)),
        )
        .await
        .is_err());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn stalled_ack_replays_only_after_heartbeat_since_progress() {
        let cfg = config(Duration::from_millis(300), Duration::from_secs(2));
        let path_id = 17;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        peer.send.lock().await.append(&vec![3; CHUNK * 2]).unwrap();
        let (carrier, mut remote) = tokio::io::duplex(64 * 1024);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        for expected_offset in [0, CHUNK as u64] {
            match tokio::time::timeout(Duration::from_secs(1), wire::read(&mut remote))
                .await
                .unwrap()
                .unwrap()
                .unwrap()
            {
                Frame::Data { offset, .. } => assert_eq!(offset, expected_offset),
                frame => panic!("expected data, got {}", frame_name(&frame)),
            }
        }

        wire::write(
            &mut remote,
            &Frame::Ack(Ack {
                next: 1,
                fin: false,
            }),
        )
        .await
        .unwrap();
        let ack_progress = Instant::now();
        assert!(
            tokio::time::timeout(Duration::from_millis(180), wire::read(&mut remote))
                .await
                .is_err()
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = tokio::time::timeout(remaining, wire::read(&mut remote))
                .await
                .expect("carrier did not replay after the ACK stalled")
                .unwrap()
                .expect("carrier closed before retransmitting");
            match frame {
                Frame::Ping(n) => wire::write(&mut remote, &Frame::Pong(n)).await.unwrap(),
                Frame::Data { offset, .. } => {
                    assert_eq!(offset, 1);
                    assert!(ack_progress.elapsed() >= cfg.heartbeat);
                    break;
                }
                other => panic!("unexpected carrier frame: {}", frame_name(&other)),
            }
        }

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn ping_pong_keeps_path_alive_and_only_received_frames_refresh_last_seen() {
        let cfg = config(Duration::from_millis(30), Duration::from_millis(100));
        let path_id = 23;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        let initial_seen = *peer.last_seen.lock().await;
        let (carrier, remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        let mut remote = remote;
        let ping = tokio::time::timeout(Duration::from_millis(250), wire::read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let nonce = match ping {
            Frame::Ping(nonce) => nonce,
            frame => panic!("expected ping, got {}", frame_name(&frame)),
        };
        assert_eq!(*peer.last_seen.lock().await, initial_seen);
        wire::write(&mut remote, &Frame::Pong(nonce)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if *peer.last_seen.lock().await > initial_seen {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let echo_task = tokio::spawn(async move {
            while let Some(frame) = wire::read(&mut remote).await? {
                match frame {
                    Frame::Ping(nonce) => {
                        if wire::write(&mut remote, &Frame::Pong(nonce)).await.is_err() {
                            return Ok::<_, anyhow::Error>(());
                        }
                    }
                    Frame::Close => return Ok::<_, anyhow::Error>(()),
                    other => anyhow::bail!("unexpected frame: {}", frame_name(&other)),
                }
            }
            Ok(())
        });

        tokio::time::sleep(cfg.path_timeout * 3).await;
        assert!(
            !carrier_task.is_finished(),
            "Pong responses should keep the path alive"
        );
        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        echo_task.await.unwrap().unwrap();
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn missing_pong_times_out_carrier() {
        let cfg = config(Duration::from_millis(25), Duration::from_millis(80));
        let (peer, _local_remote) = test_peer(cfg);
        let (carrier, _remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), 31, commands_rx, cfg);
        let result = tokio::time::timeout(Duration::from_secs(1), carrier_task)
            .await
            .expect("carrier did not time out")
            .unwrap();
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("carrier heartbeat timeout"));
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn close_command_is_forwarded_and_exits_cleanly() {
        let cfg = CoreConfig::default();
        let (peer, _local_remote) = test_peer(cfg);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), 37, commands_rx, cfg);
        commands_tx.send(Frame::Close).await.unwrap();
        assert!(matches!(
            wire::read(&mut remote).await.unwrap(),
            Some(Frame::Close)
        ));
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    struct StalledWriterIo;

    impl AsyncRead for StalledWriterIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StalledWriterIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn padding_frame_is_noop_and_refreshes_last_seen() {
        let cfg = config(Duration::from_millis(200), Duration::from_secs(2));
        let path_id = 41;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        let initial_seen = *peer.last_seen.lock().await;
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        tokio::time::sleep(Duration::from_millis(10)).await;
        wire::write(&mut remote, &Frame::Padding(vec![0xab; 32]))
            .await
            .unwrap();
        wire::write(&mut remote, &Frame::Padding(Vec::new()))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if *peer.last_seen.lock().await > initial_seen {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Padding frame did not refresh last_seen");

        assert!(!carrier_task.is_finished());
        assert_eq!(peer.recv.lock().await.accepted, 0);

        // Carrier remains healthy and continues processing subsequent frames.
        wire::write(&mut remote, &Frame::Ping(99)).await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), wire::read(&mut remote))
                .await
                .unwrap()
                .unwrap(),
            Some(Frame::Pong(99))
        ));

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();

        assert_eq!(frame_name(&Frame::Padding(Vec::new())), "PADDING");
        assert_eq!(
            frame_name(&Frame::MuxOpen(wire::MuxOpen {
                version: wire::VERSION,
                timestamp: 0,
                nonce: [0; 16],
                auth_tag: [0; 32],
                padding: Vec::new(),
            })),
            "MUX_OPEN"
        );
    }

    #[tokio::test]
    async fn write_timeout_triggers_promptly_on_stalled_writer() {
        let cfg = CoreConfig {
            heartbeat: Duration::from_secs(5),
            path_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_millis(60),
            ..CoreConfig::default()
        };
        let path_id = 43;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        peer.send.lock().await.append(b"stalled payload").unwrap();
        let (_commands_tx, commands_rx) = mpsc::channel(4);

        let started = Instant::now();
        let carrier_task = tokio::spawn(run_carrier_with_config(
            Box::new(StalledWriterIo),
            peer.clone(),
            path_id,
            commands_rx,
            cfg,
        ));

        let result = tokio::time::timeout(Duration::from_secs(1), carrier_task)
            .await
            .expect("carrier write did not time out promptly")
            .unwrap();
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("write timeout"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "write timeout waited too long: {:?}",
            started.elapsed()
        );
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn padded_carrier_writes_append_padding_frames() {
        let cfg = CoreConfig {
            heartbeat: Duration::from_secs(2),
            path_timeout: Duration::from_secs(10),
            padding_max_bytes: 32,
            ..CoreConfig::default()
        };
        let path_id = 47;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        peer.send.lock().await.append(b"padded").unwrap();
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        let mut reader = wire::FrameReader::default();
        match tokio::time::timeout(Duration::from_secs(1), reader.read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Frame::Data {
                offset: 0, payload, ..
            } => assert_eq!(payload, b"padded"),
            other => panic!("expected Data frame, got {}", frame_name(&other)),
        }
        match tokio::time::timeout(Duration::from_secs(1), reader.read(&mut remote))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Frame::Padding(pad) => assert!(pad.len() <= 32),
            other => panic!(
                "expected trailing Padding frame, got {}",
                frame_name(&other)
            ),
        }

        peer.cancel.cancel();
        assert!(carrier_task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn idle_aware_heartbeat_clamps_jitter_and_skips_pings_while_active() {
        for (heartbeat, path_timeout, jitter_pct) in [
            (Duration::from_millis(100), Duration::from_millis(500), 0),
            (Duration::from_millis(100), Duration::from_millis(500), 20),
            (Duration::from_millis(100), Duration::from_millis(105), 50),
            (Duration::from_millis(100), Duration::from_millis(200), 255),
            (Duration::from_nanos(1), Duration::from_nanos(2), 100),
        ] {
            let cfg = CoreConfig {
                heartbeat,
                path_timeout,
                heartbeat_jitter_pct: jitter_pct,
                ..CoreConfig::default()
            };
            for _ in 0..64 {
                let delay = next_heartbeat_delay(cfg);
                assert!(!delay.is_zero(), "jitter produced zero delay");
                assert!(
                    delay < path_timeout,
                    "delay {delay:?} not below path_timeout {path_timeout:?}"
                );
                if jitter_pct == 0 {
                    assert_eq!(delay, heartbeat);
                }
            }
        }

        let cfg = CoreConfig {
            heartbeat: Duration::from_millis(120),
            path_timeout: Duration::from_secs(2),
            heartbeat_jitter_pct: 0,
            ..CoreConfig::default()
        };
        let path_id = 53;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        // Continuously feed Padding frames faster than heartbeat / 2 across >2 heartbeat intervals.
        for _ in 0..14 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            wire::write(&mut remote, &Frame::Padding(vec![1]))
                .await
                .unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), wire::read(&mut remote))
                .await
                .is_err(),
            "carrier should not emit Ping while frames are actively arriving"
        );

        // Once traffic stops, idle heartbeat resumes sending Ping.
        let ping = tokio::time::timeout(Duration::from_secs(1), wire::read(&mut remote))
            .await
            .expect("carrier did not send Ping after becoming idle")
            .unwrap()
            .unwrap();
        assert!(matches!(ping, Frame::Ping(id) if id == path_id));

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn carrier_does_not_lose_notify_between_state_check_and_select() {
        let cfg = config(Duration::from_secs(5), Duration::from_secs(10));
        let path_id = 59;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);

        // Hold `peer.recv` so the carrier checks `peer.send` (empty) and then
        // pauses at `peer.received_ack()` before entering `select!`.
        let recv_guard = peer.recv.lock().await;
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Append data and signal `peer.notify` while the carrier is between its
        // `peer.send` check and `select!`.
        peer.send.lock().await.append(b"no-lost-wakeup").unwrap();
        peer.notify.notify_waiters();
        drop(recv_guard);

        // Data must be forwarded immediately rather than stalling for the 5s heartbeat.
        let frame = tokio::time::timeout(Duration::from_millis(500), wire::read(&mut remote))
            .await
            .expect("carrier lost wakeup and stalled until heartbeat")
            .unwrap()
            .unwrap();
        assert!(matches!(
            frame,
            Frame::Data {
                offset: 0,
                ref payload,
                fin: false
            } if payload == b"no-lost-wakeup"
        ));

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }
}
