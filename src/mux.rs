use crate::{core::BoxIo, wire};
use anyhow::{bail, ensure, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{mpsc, Notify},
    time::{sleep, timeout, Instant as TokioInstant},
};
use tokio_util::sync::CancellationToken;

const DUPLEX_BUF: usize = 64 * 1024;
const STREAM_WINDOW: usize = 256 * 1024;
const STREAM_QUEUE: usize = 64;
const OUTBOUND_QUEUE: usize = 256;

#[derive(Debug, Clone, Copy)]
pub struct MuxConfig {
    pub idle_timeout: Duration,
    pub keepalive_min: Duration,
    pub keepalive_max: Duration,
    pub padding_max_bytes: usize,
    pub max_streams: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(60),
            keepalive_min: Duration::from_secs(15),
            keepalive_max: Duration::from_secs(45),
            padding_max_bytes: 0,
            max_streams: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum MuxFrame {
    Open { stream_id: u32 },
    Data { stream_id: u32, payload: Vec<u8> },
    Fin { stream_id: u32 },
    Reset { stream_id: u32 },
    WindowUpdate { stream_id: u32, bytes: u32 },
    Ping(u64),
    Pong(u64),
    Padding(Vec<u8>),
    GoAway,
}

enum StreamMsg {
    Data(Vec<u8>),
    Fin,
}

async fn read_frame<R: AsyncRead + Unpin>(
    io: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<MuxFrame>> {
    loop {
        if buf.len() >= 4 {
            let len = u32::from_be_bytes(buf[..4].try_into()?) as usize;
            ensure!(
                len > 0 && len <= wire::MAX_FRAME,
                "invalid mux frame length"
            );
            if buf.len() >= 4 + len {
                let frame = wire::decode(&buf[4..4 + len])?;
                buf.drain(..4 + len);
                return Ok(Some(frame));
            }
        }
        if io.read_buf(buf).await? == 0 {
            ensure!(buf.is_empty(), "truncated mux frame at EOF");
            return Ok(None);
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &MuxFrame,
    padding_max_bytes: usize,
) -> Result<()> {
    let encoded = wire::encode(frame)?;
    let pad = if padding_max_bytes > 0 && !matches!(frame, MuxFrame::Padding(_)) {
        let overhead = wire::encode(&MuxFrame::Padding(Vec::new()))?.len();
        let capped = padding_max_bytes.min(wire::MAX_FRAME.saturating_sub(overhead));
        Some(wire::encode(&MuxFrame::Padding(wire::random_padding(
            capped,
        )))?)
    } else {
        None
    };
    let mut buf = Vec::with_capacity(4 + encoded.len() + pad.as_ref().map_or(0, |p| 4 + p.len()));
    buf.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    buf.extend_from_slice(&encoded);
    if let Some(p) = pad {
        buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
        buf.extend_from_slice(&p);
    }
    io.write_all(&buf).await?;
    io.flush().await?;
    Ok(())
}

fn next_keepalive(cfg: MuxConfig) -> Option<Duration> {
    if cfg.keepalive_max.is_zero() {
        return None;
    }
    let lo = cfg
        .keepalive_min
        .min(cfg.keepalive_max)
        .max(Duration::from_nanos(1))
        .as_nanos();
    let hi = cfg.keepalive_max.as_nanos().max(lo);
    let ns = if lo >= hi {
        lo
    } else {
        rand::thread_rng().gen_range(lo..=hi)
    };
    Some(Duration::new(
        (ns / 1_000_000_000) as u64,
        (ns % 1_000_000_000) as u32,
    ))
}

struct Defer<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Defer<F> {
    fn new(f: F) -> Self {
        Self(Some(f))
    }
    fn run(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        self.run();
    }
}

struct StreamSlot {
    id: u32,
    mux: Arc<MuxState>,
    credit: AtomicUsize,
    notify: Notify,
    abort: CancellationToken,
    stop: CancellationToken,
    local_drop: CancellationToken,
    counted: AtomicBool,
    halves: AtomicU8,
}

impl StreamSlot {
    fn new(id: u32, mux: Arc<MuxState>) -> Arc<Self> {
        let stop = mux.cancel.child_token();
        Arc::new(Self {
            id,
            mux,
            credit: AtomicUsize::new(STREAM_WINDOW),
            notify: Notify::new(),
            abort: CancellationToken::new(),
            stop,
            local_drop: CancellationToken::new(),
            counted: AtomicBool::new(true),
            halves: AtomicU8::new(2),
        })
    }

    fn release(&self) {
        if self.counted.swap(false, Ordering::AcqRel) {
            self.mux.active_streams.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn cancel_all(&self) {
        self.abort.cancel();
        self.stop.cancel();
        self.release();
    }

    fn finish_half(self: &Arc<Self>) {
        if self.halves.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.mux.remove_if_same(self.id, self);
            self.release();
        }
    }
}

struct StreamHandle {
    to_writer: mpsc::Sender<StreamMsg>,
    slot: Arc<StreamSlot>,
    recv_fin: bool,
}

struct MuxStream {
    inner: Option<DuplexStream>,
    slot: Arc<StreamSlot>,
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().unwrap()).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut().unwrap()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().unwrap()).poll_shutdown(cx)
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        drop(self.inner.take());
        self.slot.release();
        self.slot.local_drop.cancel();
    }
}

struct MuxState {
    cfg: MuxConfig,
    closed: AtomicBool,
    active_streams: Arc<AtomicUsize>,
    next_stream_id: AtomicU32,
    streams: Mutex<HashMap<u32, StreamHandle>>,
    ctrl_tx: mpsc::Sender<MuxFrame>,
    cancel: CancellationToken,
    start: Instant,
    last_activity_ns: AtomicU64,
}

impl MuxState {
    fn init(
        cfg: MuxConfig,
    ) -> (
        Arc<Self>,
        mpsc::Sender<MuxFrame>,
        mpsc::Receiver<MuxFrame>,
        mpsc::Receiver<MuxFrame>,
    ) {
        let (ctrl_tx, ctrl_rx) = mpsc::channel(cfg.max_streams.saturating_mul(2).max(256));
        let (out_tx, out_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let state = Arc::new(Self {
            cfg,
            closed: AtomicBool::new(false),
            active_streams: Arc::new(AtomicUsize::new(0)),
            next_stream_id: AtomicU32::new(1),
            streams: Mutex::new(HashMap::new()),
            ctrl_tx,
            cancel: CancellationToken::new(),
            start: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
        });
        (state, out_tx, out_rx, ctrl_rx)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    fn send_reset(&self, stream_id: u32) {
        let _ = self.ctrl_tx.try_send(MuxFrame::Reset { stream_id });
    }
    fn now_ns(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
    fn touch(&self) {
        self.last_activity_ns
            .store(self.now_ns(), Ordering::Relaxed);
    }
    fn idle_elapsed(&self) -> Duration {
        Duration::from_nanos(
            self.now_ns()
                .saturating_sub(self.last_activity_ns.load(Ordering::Relaxed)),
        )
    }

    fn can_accept(&self, id: u32) -> bool {
        id != 0
            && !self.is_closed()
            && self.active_streams.load(Ordering::Acquire) < self.cfg.max_streams
            && !self.streams.lock().unwrap().contains_key(&id)
    }

    fn insert_stream(
        self: &Arc<Self>,
        explicit_id: Option<u32>,
    ) -> Result<(
        Arc<StreamSlot>,
        DuplexStream,
        DuplexStream,
        mpsc::Receiver<StreamMsg>,
    )> {
        let mut streams = self.streams.lock().unwrap();
        ensure!(!self.is_closed(), "mux closed");
        let id = match explicit_id {
            Some(id) if id != 0 && !streams.contains_key(&id) => id,
            Some(_) => bail!("invalid or duplicate stream id"),
            None => loop {
                let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
                if id != 0 && !streams.contains_key(&id) {
                    break id;
                }
            },
        };
        let ok = self
            .active_streams
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < self.cfg.max_streams).then_some(c + 1)
            })
            .is_ok();
        ensure!(ok, "max mux streams reached");
        let (app_io, mux_io) = tokio::io::duplex(DUPLEX_BUF);
        let (to_writer, rx) = mpsc::channel(STREAM_QUEUE);
        let slot = StreamSlot::new(id, self.clone());
        streams.insert(
            id,
            StreamHandle {
                to_writer,
                slot: slot.clone(),
                recv_fin: false,
            },
        );
        Ok((slot, app_io, mux_io, rx))
    }

    fn remove_if_same(&self, id: u32, slot: &Arc<StreamSlot>) {
        let mut streams = self.streams.lock().unwrap();
        if streams.get(&id).is_some_and(|h| Arc::ptr_eq(&h.slot, slot)) {
            streams.remove(&id);
        }
    }

    fn abort_stream(&self, slot: &Arc<StreamSlot>) {
        self.remove_if_same(slot.id, slot);
        slot.cancel_all();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let drained: Vec<_> = self.streams.lock().unwrap().drain().collect();
        for (_, h) in drained {
            h.slot.release();
        }
    }
}

#[derive(Clone)]
pub struct MuxClient {
    state: Arc<MuxState>,
    out_tx: mpsc::Sender<MuxFrame>,
}

impl MuxClient {
    pub fn start(io: BoxIo, cfg: MuxConfig) -> Self {
        let (state, out_tx, out_rx, ctrl_rx) = MuxState::init(cfg);
        let bg = state.clone();
        tokio::spawn(async move {
            let _ = run_mux(io, bg, None, out_rx, ctrl_rx).await;
        });
        Self { state, out_tx }
    }

    pub async fn open_stream(&self) -> Result<BoxIo> {
        let (slot, app_io, mux_io, rx) = self.state.insert_stream(None)?;
        let (st, sl) = (self.state.clone(), slot.clone());
        let mut guard = Defer::new(move || {
            st.remove_if_same(sl.id, &sl);
            sl.release();
        });
        tokio::select! {
            res = self.out_tx.send(MuxFrame::Open { stream_id: slot.id }) => ensure!(res.is_ok(), "mux closed"),
            _ = self.state.cancel.cancelled() => bail!("mux closed"),
        }
        guard.disarm();
        spawn_stream_tasks(
            self.state.clone(),
            self.out_tx.clone(),
            mux_io,
            rx,
            slot.clone(),
        );
        Ok(Box::new(MuxStream {
            inner: Some(app_io),
            slot,
        }))
    }

    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }
    pub fn active_streams(&self) -> usize {
        self.state.active_streams.load(Ordering::Acquire)
    }
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}

pub struct MuxServer;
impl MuxServer {
    pub async fn serve(io: BoxIo, cfg: MuxConfig, incoming_tx: mpsc::Sender<BoxIo>) -> Result<()> {
        serve_mux(io, cfg, incoming_tx).await
    }
}

pub async fn serve_mux(io: BoxIo, cfg: MuxConfig, incoming_tx: mpsc::Sender<BoxIo>) -> Result<()> {
    let (state, out_tx, out_rx, ctrl_rx) = MuxState::init(cfg);
    run_mux(io, state, Some((incoming_tx, out_tx)), out_rx, ctrl_rx).await
}

fn spawn_stream_tasks(
    state: Arc<MuxState>,
    out_tx: mpsc::Sender<MuxFrame>,
    mux_io: DuplexStream,
    mut rx: mpsc::Receiver<StreamMsg>,
    slot: Arc<StreamSlot>,
) {
    let (mut rd, mut wr) = tokio::io::split(mux_io);
    let stream_id = slot.id;
    let (ws, wslot) = (state.clone(), slot.clone());

    tokio::spawn(async move {
        let mut done = Defer::new({
            let s = wslot.clone();
            move || s.finish_half()
        });
        loop {
            let msg = tokio::select! {
                biased;
                _ = wslot.abort.cancelled() => break,
                m = rx.recv() => m,
                _ = wslot.local_drop.cancelled() => break,
            };
            match msg {
                None => break,
                Some(StreamMsg::Data(p)) if p.is_empty() => continue,
                Some(StreamMsg::Data(p)) => {
                    let bytes = p.len() as u32;
                    let ok = tokio::select! {
                        r = wr.write_all(&p) => r.is_ok(),
                        _ = wslot.abort.cancelled() => break,
                    };
                    if !ok {
                        drop(rx);
                        ws.abort_stream(&wslot);
                        ws.send_reset(stream_id);
                        break;
                    }
                    if !ws.is_closed() {
                        tokio::select! {
                            _ = ws.ctrl_tx.send(MuxFrame::WindowUpdate { stream_id, bytes }) => {}
                            _ = wslot.abort.cancelled() => break,
                            _ = ws.cancel.cancelled() => {}
                        }
                    }
                }
                Some(StreamMsg::Fin) => {
                    done.run();
                    if wr.shutdown().await.is_err() {
                        drop(rx);
                        ws.abort_stream(&wslot);
                        ws.send_reset(stream_id);
                    }
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let _done = Defer::new({
            let s = slot.clone();
            move || s.finish_half()
        });
        let mut buf = vec![0u8; wire::CHUNK];
        loop {
            let avail = loop {
                let notified = slot.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if slot.stop.is_cancelled() {
                    return;
                }
                let cur = slot.credit.load(Ordering::Acquire);
                if cur > 0 {
                    break cur;
                }
                tokio::select! {
                    _ = &mut notified => {}
                    _ = slot.stop.cancelled() => return,
                }
            };
            let read = tokio::select! {
                r = rd.read(&mut buf[..avail.min(wire::CHUNK)]) => r,
                _ = slot.stop.cancelled() => return,
            };
            match read {
                Ok(0) => {
                    tokio::select! {
                        _ = out_tx.send(MuxFrame::Fin { stream_id }) => {}
                        _ = slot.stop.cancelled() => {}
                    }
                    return;
                }
                Ok(n) => {
                    slot.credit.fetch_sub(n, Ordering::AcqRel);
                    let frame = MuxFrame::Data {
                        stream_id,
                        payload: buf[..n].to_vec(),
                    };
                    let ok = tokio::select! {
                        r = out_tx.send(frame) => r.is_ok(),
                        _ = slot.stop.cancelled() => false,
                    };
                    if !ok {
                        return;
                    }
                }
                Err(_) => {
                    state.abort_stream(&slot);
                    state.send_reset(stream_id);
                    return;
                }
            }
        }
    });
}

async fn run_mux(
    io: BoxIo,
    state: Arc<MuxState>,
    incoming: Option<(mpsc::Sender<BoxIo>, mpsc::Sender<MuxFrame>)>,
    out_rx: mpsc::Receiver<MuxFrame>,
    ctrl_rx: mpsc::Receiver<MuxFrame>,
) -> Result<()> {
    let _close = Defer::new({
        let s = state.clone();
        move || s.close()
    });
    let (rd, wr) = tokio::io::split(io);
    let read_fut = read_loop(rd, state.clone(), incoming);
    let write_fut = write_loop(wr, state, out_rx, ctrl_rx);
    tokio::pin!(read_fut);
    tokio::pin!(write_fut);
    tokio::select! {
        res = &mut read_fut => res,
        res = &mut write_fut => match res {
            Ok(()) => Ok(()),
            Err(err) => match timeout(Duration::from_millis(50), &mut read_fut).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(rd_err)) => Err(rd_err),
                Err(_) => Err(err),
            },
        },
    }
}

async fn read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    state: Arc<MuxState>,
    incoming: Option<(mpsc::Sender<BoxIo>, mpsc::Sender<MuxFrame>)>,
) -> Result<()> {
    let mut buf = Vec::new();
    let idle_on = !state.cfg.idle_timeout.is_zero();
    let idle_sleep = sleep(if idle_on {
        state.cfg.idle_timeout
    } else {
        Duration::from_secs(3600)
    });
    tokio::pin!(idle_sleep);
    loop {
        let frame = tokio::select! {
            _ = state.cancel.cancelled() => return Ok(()),
            _ = &mut idle_sleep, if idle_on => bail!("mux idle timeout"),
            res = read_frame(&mut rd, &mut buf) => res?,
        };
        let Some(frame) = frame else { return Ok(()) };
        state.touch();
        if idle_on {
            idle_sleep
                .as_mut()
                .reset(TokioInstant::now() + state.cfg.idle_timeout);
        }
        match frame {
            MuxFrame::Open { stream_id } => {
                let Some((incoming_tx, out_tx)) = &incoming else {
                    state.send_reset(stream_id);
                    continue;
                };
                if !state.can_accept(stream_id) {
                    state.send_reset(stream_id);
                    continue;
                }
                let permit = tokio::select! {
                    _ = state.cancel.cancelled() => return Ok(()),
                    res = incoming_tx.reserve() => match res {
                        Ok(p) => p,
                        Err(_) => { state.send_reset(stream_id); continue; }
                    },
                };
                let Ok((slot, app_io, mux_io, rx)) = state.insert_stream(Some(stream_id)) else {
                    state.send_reset(stream_id);
                    continue;
                };
                spawn_stream_tasks(state.clone(), out_tx.clone(), mux_io, rx, slot.clone());
                permit.send(Box::new(MuxStream {
                    inner: Some(app_io),
                    slot,
                }));
            }
            MuxFrame::Data { stream_id, payload } => {
                let mut streams = state.streams.lock().unwrap();
                if !streams.get(&stream_id).is_some_and(|h| {
                    !h.recv_fin && h.to_writer.try_send(StreamMsg::Data(payload)).is_ok()
                }) {
                    if let Some(r) = streams.remove(&stream_id) {
                        r.slot.cancel_all();
                    }
                    drop(streams);
                    state.send_reset(stream_id);
                }
            }
            MuxFrame::Fin { stream_id } => {
                let mut streams = state.streams.lock().unwrap();
                if let Some(h) = streams.get_mut(&stream_id).filter(|h| !h.recv_fin) {
                    h.recv_fin = true;
                    if matches!(
                        h.to_writer.try_send(StreamMsg::Fin),
                        Err(mpsc::error::TrySendError::Full(_))
                    ) {
                        if let Some(r) = streams.remove(&stream_id) {
                            r.slot.cancel_all();
                        }
                        drop(streams);
                        state.send_reset(stream_id);
                    }
                }
            }
            MuxFrame::Reset { stream_id } => {
                if let Some(r) = state.streams.lock().unwrap().remove(&stream_id) {
                    r.slot.cancel_all();
                }
            }
            MuxFrame::WindowUpdate { stream_id, bytes } if bytes > 0 => {
                if let Some(slot) = state
                    .streams
                    .lock()
                    .unwrap()
                    .get(&stream_id)
                    .map(|h| h.slot.clone())
                {
                    let _ = slot
                        .credit
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                            Some(c.saturating_add(bytes as usize))
                        });
                    slot.notify.notify_waiters();
                }
            }
            MuxFrame::Ping(n) => {
                let _ = state.ctrl_tx.try_send(MuxFrame::Pong(n));
            }
            MuxFrame::WindowUpdate { .. } | MuxFrame::Pong(_) | MuxFrame::Padding(_) => {}
            MuxFrame::GoAway => return Ok(()),
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    state: Arc<MuxState>,
    mut out_rx: mpsc::Receiver<MuxFrame>,
    mut ctrl_rx: mpsc::Receiver<MuxFrame>,
) -> Result<()> {
    let mut ka_target = next_keepalive(state.cfg);
    let ka_sleep = sleep(ka_target.unwrap_or(Duration::from_secs(3600)));
    tokio::pin!(ka_sleep);
    let mut ping_seq: u64 = 0;
    loop {
        let frame = tokio::select! {
            biased;
            _ = state.cancel.cancelled() => return Ok(()),
            ctrl = ctrl_rx.recv() => match ctrl { Some(f) => f, None => return Ok(()) },
            out = out_rx.recv() => match out {
                Some(f) => f,
                None => {
                    state.closed.store(true, Ordering::Release);
                    let _ = write_frame(&mut wr, &MuxFrame::GoAway, state.cfg.padding_max_bytes).await;
                    let _ = wr.shutdown().await;
                    tokio::select! {
                        _ = state.cancel.cancelled() => {}
                        _ = sleep(Duration::from_millis(200)) => {}
                    }
                    return Ok(());
                }
            },
            _ = &mut ka_sleep, if ka_target.is_some() => {
                let target = ka_target.unwrap();
                let idle = state.idle_elapsed();
                if idle >= target {
                    ping_seq = ping_seq.wrapping_add(1);
                    let next = next_keepalive(state.cfg).unwrap();
                    ka_target = Some(next);
                    ka_sleep.as_mut().reset(TokioInstant::now() + next);
                    MuxFrame::Ping(ping_seq)
                } else {
                    ka_sleep.as_mut().reset(TokioInstant::now() + target.saturating_sub(idle));
                    continue;
                }
            }
        };
        write_frame(&mut wr, &frame, state.cfg.padding_max_bytes).await?;
        state.touch();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    const T: Duration = Duration::from_secs(5);
    async fn timed<F: Future>(f: F) -> F::Output {
        timeout(T, f).await.expect("mux test timed out")
    }

    fn test_cfg(max_streams: usize) -> MuxConfig {
        MuxConfig {
            idle_timeout: Duration::ZERO,
            keepalive_min: Duration::ZERO,
            keepalive_max: Duration::ZERO,
            padding_max_bytes: 0,
            max_streams,
        }
    }

    fn start_pair(
        cfg: MuxConfig,
    ) -> (
        MuxClient,
        mpsc::Receiver<BoxIo>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let ((c_io, s_io), (tx, rx)) = (tokio::io::duplex(DUPLEX_BUF), mpsc::channel(32));
        (
            MuxClient::start(Box::new(c_io), cfg),
            rx,
            tokio::spawn(MuxServer::serve(Box::new(s_io), cfg, tx)),
        )
    }

    fn spawn_echo(
        mut rx: mpsc::Receiver<BoxIo>,
        on_done: Option<mpsc::Sender<()>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(s) = rx.recv().await {
                let done = on_done.clone();
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(s);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                    drop((r, w));
                    if let Some(tx) = done {
                        let _ = tx.send(()).await;
                    }
                });
            }
        })
    }

    async fn echo_roundtrip(s: &mut BoxIo, msg: &[u8]) {
        timed(s.write_all(msg)).await.unwrap();
        timed(s.shutdown()).await.unwrap();
        let mut got = Vec::new();
        timed(s.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn default_config_values() {
        let cfg = MuxConfig::default();
        assert_eq!(cfg.idle_timeout, Duration::from_secs(60));
        assert_eq!(cfg.keepalive_min, Duration::from_secs(15));
        assert_eq!(cfg.keepalive_max, Duration::from_secs(45));
        assert_eq!(cfg.padding_max_bytes, 0);
        assert_eq!(cfg.max_streams, 256);
    }

    #[tokio::test]
    async fn concurrent_large_bidirectional_streams() {
        let (client, rx, srv) = start_pair(test_cfg(16));
        let echo = spawn_echo(rx, None);
        let size = STREAM_WINDOW + 128 * 1024;
        let tasks: Vec<_> = (0..6u8)
            .map(|idx| {
                let client = client.clone();
                tokio::spawn(async move {
                    let expected: Vec<u8> = (0..size)
                        .map(|i| ((i + idx as usize) % 251) as u8)
                        .collect();
                    let (mut r, mut w) =
                        tokio::io::split(timed(client.open_stream()).await.unwrap());
                    let ((), got) = tokio::join!(
                        async {
                            timed(w.write_all(&expected)).await.unwrap();
                            timed(w.shutdown()).await.unwrap();
                        },
                        async {
                            let mut g = Vec::with_capacity(size);
                            timed(r.read_to_end(&mut g)).await.unwrap();
                            g
                        },
                    );
                    assert_eq!(got, expected);
                })
            })
            .collect();
        for t in tasks {
            timed(t).await.unwrap();
        }
        drop(client);
        timed(srv).await.unwrap().unwrap();
        timed(echo).await.unwrap();
    }

    #[tokio::test]
    async fn half_close_allows_peer_response() {
        let (client, mut rx, srv) = start_pair(test_cfg(8));
        let (mut c, mut s) = (
            timed(client.open_stream()).await.unwrap(),
            timed(rx.recv()).await.unwrap(),
        );
        timed(c.write_all(b"req-before-fin")).await.unwrap();
        timed(c.shutdown()).await.unwrap();
        let (mut req, mut resp) = (Vec::new(), Vec::new());
        timed(s.read_to_end(&mut req)).await.unwrap();
        assert_eq!(req, b"req-before-fin");
        timed(s.write_all(b"resp-after-fin")).await.unwrap();
        timed(s.shutdown()).await.unwrap();
        timed(c.read_to_end(&mut resp)).await.unwrap();
        assert_eq!(resp, b"resp-after-fin");
        drop((c, s, client));
        timed(srv).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_and_overflow_isolate_single_stream() {
        let (client, mut rx, srv) = start_pair(test_cfg(8));
        let (mut good, mut s_good) = (
            timed(client.open_stream()).await.unwrap(),
            timed(rx.recv()).await.unwrap(),
        );
        let (mut bad, s_bad) = (
            timed(client.open_stream()).await.unwrap(),
            timed(rx.recv()).await.unwrap(),
        );
        drop(s_bad);
        let _ = timed(bad.write_all(b"after-drop")).await;
        assert_eq!(timed(bad.read(&mut [0u8; 8])).await.unwrap(), 0);
        assert!(!client.is_closed());
        let mut buf = [0u8; 8];
        timed(good.write_all(b"still-ok")).await.unwrap();
        timed(s_good.read_exact(&mut buf)).await.unwrap();
        assert_eq!(&buf, b"still-ok");
        timed(s_good.write_all(b"echo-ok!")).await.unwrap();
        timed(good.read_exact(&mut buf)).await.unwrap();
        assert_eq!(&buf, b"echo-ok!");
        drop((good, bad, s_good, client));
        timed(srv).await.unwrap().unwrap();

        // Overflowing stream 2's queue resets only stream 2 while stream 1 stays healthy.
        let ((mut raw, s_io), (tx, mut rx)) = (tokio::io::duplex(DUPLEX_BUF), mpsc::channel(8));
        let srv = tokio::spawn(MuxServer::serve(Box::new(s_io), test_cfg(8), tx));
        for id in [1, 2] {
            timed(write_frame(&mut raw, &MuxFrame::Open { stream_id: id }, 0))
                .await
                .unwrap();
        }
        let (mut s1, _s2) = (
            timed(rx.recv()).await.unwrap(),
            timed(rx.recv()).await.unwrap(),
        );
        for (n, payload) in [(5, vec![0xaa; wire::CHUNK]), (STREAM_QUEUE + 4, vec![0xbb])] {
            for _ in 0..n {
                timed(write_frame(
                    &mut raw,
                    &MuxFrame::Data {
                        stream_id: 2,
                        payload: payload.clone(),
                    },
                    0,
                ))
                .await
                .unwrap();
            }
        }
        let mut rbuf = Vec::new();
        loop {
            match timed(read_frame(&mut raw, &mut rbuf)).await.unwrap() {
                Some(MuxFrame::Reset { stream_id: 2 }) => break,
                Some(MuxFrame::WindowUpdate { stream_id: 2, .. }) => continue,
                other => panic!("unexpected frame waiting for reset: {other:?}"),
            }
        }
        timed(write_frame(
            &mut raw,
            &MuxFrame::Data {
                stream_id: 1,
                payload: b"alive".to_vec(),
            },
            0,
        ))
        .await
        .unwrap();
        let mut s1_buf = [0u8; 5];
        timed(s1.read_exact(&mut s1_buf)).await.unwrap();
        assert_eq!(&s1_buf, b"alive");
        timed(s1.write_all(b"reply")).await.unwrap();
        loop {
            match timed(read_frame(&mut raw, &mut rbuf)).await.unwrap() {
                Some(MuxFrame::Data {
                    stream_id: 1,
                    payload,
                }) => {
                    assert_eq!(payload, b"reply");
                    break;
                }
                Some(MuxFrame::Reset { stream_id: 2 }) | Some(MuxFrame::WindowUpdate { .. }) => {
                    continue
                }
                other => panic!("unexpected frame on healthy stream 1: {other:?}"),
            }
        }
        timed(write_frame(&mut raw, &MuxFrame::GoAway, 0))
            .await
            .unwrap();
        timed(srv).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn max_streams_and_drop_tracking() {
        let (client, rx, srv) = start_pair(test_cfg(3));
        let (done_tx, mut done_rx) = mpsc::channel(8);
        let echo = spawn_echo(rx, Some(done_tx));
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(timed(client.open_stream()).await.unwrap());
        }
        assert_eq!(client.active_streams(), 3);
        assert!(timed(client.open_stream()).await.is_err());

        drop(streams.pop());
        assert_eq!(client.active_streams(), 2);
        timed(done_rx.recv()).await.unwrap();
        let mut s4 = timed(client.open_stream()).await.unwrap();
        assert_eq!(client.active_streams(), 3);
        echo_roundtrip(&mut s4, b"reused").await;

        drop((streams, s4));
        assert_eq!(client.active_streams(), 0);
        drop(client);
        timed(srv).await.unwrap().unwrap();
        timed(echo).await.unwrap();
    }

    #[tokio::test]
    async fn keepalive_idle_timeout_and_goaway_close() {
        let ka_cfg = MuxConfig {
            idle_timeout: Duration::from_millis(150),
            keepalive_min: Duration::from_millis(25),
            keepalive_max: Duration::from_millis(40),
            ..test_cfg(8)
        };
        let (client, rx, srv) = start_pair(ka_cfg);
        let echo = spawn_echo(rx, None);
        sleep(Duration::from_millis(260)).await;
        assert!(!client.is_closed() && !srv.is_finished());
        let mut s = timed(client.open_stream()).await.unwrap();
        echo_roundtrip(&mut s, b"alive").await;
        drop((s, client));
        timed(srv).await.unwrap().unwrap();
        timed(echo).await.unwrap();

        let idle_cfg = MuxConfig {
            idle_timeout: Duration::from_millis(60),
            ..test_cfg(8)
        };
        let ((c_io, _hc), (s_io, _hs), (tx, _rx)) = (
            tokio::io::duplex(4096),
            tokio::io::duplex(4096),
            mpsc::channel(4),
        );
        let idle_client = MuxClient::start(Box::new(c_io), idle_cfg);
        let idle_srv = tokio::spawn(MuxServer::serve(Box::new(s_io), idle_cfg, tx));
        let err = timed(idle_srv).await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("idle timeout"),
            "unexpected error: {err:#}"
        );
        timed(async {
            while !idle_client.is_closed() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(timed(idle_client.open_stream()).await.is_err());

        for send_goaway in [true, false] {
            let (c_io, peer) = tokio::io::duplex(4096);
            let mc = MuxClient::start(Box::new(c_io), test_cfg(8));
            let mut st = timed(mc.open_stream()).await.unwrap();
            let mut peer = Some(peer);
            if send_goaway {
                let (p, mut rbuf) = (peer.as_mut().unwrap(), Vec::new());
                assert!(matches!(
                    timed(read_frame(p, &mut rbuf)).await.unwrap(),
                    Some(MuxFrame::Open { .. })
                ));
                timed(write_frame(p, &MuxFrame::GoAway, 0)).await.unwrap();
            } else {
                peer.take();
            }
            assert_eq!(timed(st.read(&mut [0u8; 8])).await.unwrap(), 0);
            assert!(
                mc.is_closed()
                    && mc.active_streams() == 0
                    && timed(mc.open_stream()).await.is_err()
            );
            drop(peer);
        }
    }

    #[derive(Default)]
    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }
    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(b.to_vec());
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_frame_coalesces_padded_writes() {
        async fn record(frame: &MuxFrame, max_pad: usize) -> Vec<MuxFrame> {
            let mut w = RecordingWriter::default();
            timed(write_frame(&mut w, frame, max_pad)).await.unwrap();
            assert_eq!((w.writes.len(), w.flushes), (1, 1));
            let (mut s, mut buf, mut out) = (w.writes[0].as_slice(), Vec::new(), Vec::new());
            while let Some(f) = timed(read_frame(&mut s, &mut buf)).await.unwrap() {
                out.push(f);
            }
            out
        }
        assert!(matches!(
            record(&MuxFrame::Ping(1), 0).await.as_slice(),
            [MuxFrame::Ping(1)]
        ));
        assert!(
            matches!(record(&MuxFrame::Ping(42), 64).await.as_slice(), [MuxFrame::Ping(42), MuxFrame::Padding(p)] if p.len() <= 64)
        );
        assert!(
            matches!(record(&MuxFrame::Padding(vec![7; 4]), 64).await.as_slice(), [MuxFrame::Padding(p)] if p == &[7; 4])
        );
        assert!(matches!(
            record(&MuxFrame::Ping(9), wire::MAX_FRAME * 2)
                .await
                .as_slice(),
            [MuxFrame::Ping(9), MuxFrame::Padding(_)]
        ));
    }
}
