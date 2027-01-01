use crate::{
    core::BoxIo,
    resources::{self, MuxReceiveBudget, MuxReceiveReservation},
    wire::{self, MuxFrame, WireVersion},
    MutexExt as _,
};
use anyhow::{bail, ensure, Result};
use bytes::{Buf, Bytes, BytesMut};
use rand::RngExt;
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, Notify},
    time::{sleep, timeout, Instant as TokioInstant},
};
use tokio_util::sync::{CancellationToken, PollSender};
const INITIAL_STREAM_WINDOW: usize = 256 * 1024;
const STREAM_WINDOW: usize = 4 * 1024 * 1024;
#[cfg(test)]
const INITIAL_WINDOW_BONUS: u32 = (STREAM_WINDOW - INITIAL_STREAM_WINDOW) as u32;
const WINDOW_UPDATE_THRESHOLD: usize = 512 * 1024;
const OUTBOUND_QUEUE: usize = 256;
const WRITE_BATCH_MAX: usize = 32;
const WRITE_BATCH_BYTES: usize = 256 * 1024;
const FAIR_LOOKAHEAD_BYTES: usize = 1024 * 1024;
/// Empty per-stream queues kept in the fair queue for reuse. Bounds memory for
/// long-lived carriers that cycle through many sequential stream ids.
const FAIR_QUEUE_RETAINED_STREAMS: usize = 256;
/// Data frames at least this large may reuse a pooled write buffer. Smaller
/// frames keep exact allocations so a queued burst of small frames cannot pin
/// 64 KiB buffers while waiting for the carrier writer; pooled frames hold at
/// most twice their payload in buffer capacity.
const WRITE_BUFFER_POOL_MIN_PAYLOAD: usize = wire::CHUNK / 2;
/// Idle write buffers retained per carrier (each `wire::CHUNK` bytes).
const WRITE_BUFFER_POOL_LIMIT: usize = 8;

/// Bounded per-carrier pool of `wire::CHUNK` write buffers. The queued `Bytes`
/// payload owns its buffer and returns it when dropped, either after the
/// writer copies it into a batch or when the carrier is torn down with frames
/// still queued. The pool never crosses carriers.
struct WriteBufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
    allocated: AtomicU64,
    reused: AtomicU64,
}

impl WriteBufferPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::new(Vec::new()),
            allocated: AtomicU64::new(0),
            reused: AtomicU64::new(0),
        })
    }

    fn acquire(self: &Arc<Self>, data: &[u8]) -> Bytes {
        let mut buffers = self.buffers.lock_unpoisoned();
        let mut buf = match buffers.pop() {
            Some(buf) => {
                self.reused.fetch_add(1, Ordering::Relaxed);
                buf
            }
            None => {
                self.allocated.fetch_add(1, Ordering::Relaxed);
                Vec::with_capacity(wire::CHUNK)
            }
        };
        drop(buffers);
        buf.clear();
        buf.extend_from_slice(data);
        Bytes::from_owner(PooledWriteBuffer {
            buf,
            pool: self.clone(),
        })
    }
}

struct PooledWriteBuffer {
    buf: Vec<u8>,
    pool: Arc<WriteBufferPool>,
}

impl AsRef<[u8]> for PooledWriteBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledWriteBuffer {
    fn drop(&mut self) {
        if self.buf.capacity() < wire::CHUNK {
            return;
        }
        let mut buffers = self.pool.buffers.lock_unpoisoned();
        if buffers.len() < WRITE_BUFFER_POOL_LIMIT {
            self.buf.clear();
            buffers.push(std::mem::take(&mut self.buf));
        }
    }
}

// Bounded lookahead makes queued streams compete in round-robin order, while
// preserving Open/Data/Fin order within each stream. Control frames stay separate.
struct FairQueue {
    version: WireVersion,
    streams: HashMap<u32, VecDeque<MuxFrame>>,
    ready: VecDeque<u32>,
    len: usize,
    bytes: usize,
}

impl FairQueue {
    fn new(version: WireVersion) -> Self {
        Self {
            version,
            streams: HashMap::new(),
            ready: VecDeque::new(),
            len: 0,
            bytes: 0,
        }
    }

    fn frame_bytes(&self, frame: &MuxFrame) -> usize {
        4 + wire::mux_frame_encoded_len(self.version, frame)
    }

    fn push(&mut self, frame: MuxFrame) {
        self.bytes += self.frame_bytes(&frame);
        let id = match &frame {
            MuxFrame::Open { stream_id }
            | MuxFrame::Data { stream_id, .. }
            | MuxFrame::Fin { stream_id }
            | MuxFrame::Reset { stream_id }
            | MuxFrame::WindowUpdate { stream_id, .. } => *stream_id,
            _ => 0,
        };
        if !self.streams.contains_key(&id) && self.streams.len() >= FAIR_QUEUE_RETAINED_STREAMS {
            // Reclaim idle queues before growing; queues with pending frames
            // are bounded by the active stream limit.
            self.streams.retain(|_, queue| !queue.is_empty());
        }
        let queue = self.streams.entry(id).or_default();
        if queue.is_empty() {
            self.ready.push_back(id);
        }
        queue.push_back(frame);
        self.len += 1;
    }

    fn fill(&mut self, rx: &mut mpsc::Receiver<MuxFrame>) {
        // Reserve room for a maximum-sized record before receiving: no overrun
        // or unbounded staging when one busy stream fills the channel.
        while self.len < OUTBOUND_QUEUE && self.bytes + 4 + wire::MAX_FRAME <= FAIR_LOOKAHEAD_BYTES
        {
            match rx.try_recv() {
                Ok(frame) => self.push(frame),
                Err(_) => break,
            }
        }
    }

    fn pop(&mut self) -> Option<MuxFrame> {
        let id = self.ready.pop_front()?;
        let queue = self.streams.get_mut(&id).unwrap();
        let frame = queue.pop_front();
        // Keep the now-empty queue so a stream sending one frame per batch
        // reuses its VecDeque and map entry instead of reallocating.
        if !queue.is_empty() {
            self.ready.push_back(id);
        }
        self.len -= 1;
        self.bytes -= self.frame_bytes(frame.as_ref().unwrap());
        frame
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MuxConfig {
    pub idle_timeout: Duration,
    pub keepalive_min: Duration,
    pub keepalive_max: Duration,
    pub padding_max_bytes: usize,
    pub max_streams: usize,
    /// Wire version pinned for this mux carrier at handshake time.
    pub wire_version: WireVersion,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(60),
            keepalive_min: Duration::from_secs(15),
            keepalive_max: Duration::from_secs(45),
            padding_max_bytes: 0,
            max_streams: 256,
            wire_version: WireVersion::V3,
        }
    }
}

async fn read_frame<R: AsyncRead + Unpin>(
    io: &mut R,
    buf: &mut BytesMut,
    version: WireVersion,
) -> Result<Option<MuxFrame>> {
    loop {
        if buf.len() >= 4 {
            let len = u32::from_be_bytes(buf[..4].try_into()?) as usize;
            ensure!(
                len > 0 && len <= wire::MAX_FRAME,
                "invalid mux frame length"
            );
            let needed = 4 + len;
            if buf.len() >= needed {
                let mut body = buf.split_to(needed);
                body.advance(4);
                let frame = wire::decode_mux_frame_shared(version, body.freeze())?;
                return Ok(Some(frame));
            }
            buf.reserve(needed - buf.len());
        } else {
            const MIN_READ_BUF: usize = 64 * 1024;
            if buf.capacity() < MIN_READ_BUF {
                buf.reserve(MIN_READ_BUF - buf.len());
            }
        }
        if io.read_buf(buf).await? == 0 {
            ensure!(buf.is_empty(), "truncated mux frame at EOF");
            return Ok(None);
        }
    }
}

fn should_pad_frame(frame: &MuxFrame) -> bool {
    matches!(
        frame,
        MuxFrame::Open { .. } | MuxFrame::Ping(_) | MuxFrame::Pong(_)
    )
}

fn append_mux_frame(
    buf: &mut Vec<u8>,
    frame: &MuxFrame,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    let start = buf.len();
    wire::append_mux_record(buf, version, frame)?;
    if padding_max_bytes > 0 && should_pad_frame(frame) {
        if let Err(err) = wire::append_mux_padding_record(buf, padding_max_bytes, version) {
            buf.truncate(start);
            return Err(err);
        }
    }
    Ok(())
}

/// Worst-case encoded size of `frame`, including the padding record appended
/// for padded control frames, used to bound one write batch.
fn batched_record_bound(frame: &MuxFrame, cfg: &MuxConfig) -> usize {
    let padding = if cfg.padding_max_bytes > 0 && should_pad_frame(frame) {
        wire::padding_record_bound(cfg.wire_version, cfg.padding_max_bytes)
    } else {
        0
    };
    4 + wire::mux_frame_encoded_len(cfg.wire_version, frame) + padding
}

async fn write_frame<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &MuxFrame,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    let mut buf = Vec::new();
    append_mux_frame(&mut buf, frame, padding_max_bytes, version)?;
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
        rand::rng().random_range(lo..=hi)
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

struct RecvQueue {
    reservation: Option<MuxReceiveReservation>,
    budget: Arc<MuxReceiveBudget>,
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    fin: bool,
    closed: bool,
}

enum ReadOutcome {
    Data {
        n: usize,
        queue_empty: bool,
        fin: bool,
    },
    Eof,
    Empty,
}

impl RecvQueue {
    fn new(reservation: MuxReceiveReservation) -> Self {
        Self {
            budget: reservation.budget(),
            reservation: Some(reservation),
            chunks: VecDeque::new(),
            queued_bytes: 0,
            fin: false,
            closed: false,
        }
    }

    /// Queue a decoded payload without copying it; each chunk is a shared
    /// slice of the carrier's read buffer.
    fn push_data(&mut self, payload: Bytes, max_bytes: usize) -> bool {
        if self.closed || self.fin {
            return false;
        }
        if payload.is_empty() {
            return true;
        }
        let Some(next_bytes) = self.queued_bytes.checked_add(payload.len()) else {
            return false;
        };
        if next_bytes > max_bytes {
            return false;
        }
        self.queued_bytes = next_bytes;
        self.budget.queue(payload.len());
        self.chunks.push_back(payload);
        true
    }

    fn push_fin(&mut self) -> bool {
        if self.closed || self.fin {
            return false;
        }
        self.fin = true;
        true
    }

    /// Copy queued bytes directly into the caller's read buffer.
    fn read_into(&mut self, buf: &mut ReadBuf<'_>) -> ReadOutcome {
        if self.closed {
            return ReadOutcome::Eof;
        }
        if let Some(chunk) = self.chunks.front_mut() {
            let n = chunk.len().min(buf.remaining());
            if n > 0 {
                buf.put_slice(&chunk[..n]);
                chunk.advance(n);
                self.queued_bytes = self.queued_bytes.saturating_sub(n);
                self.budget.dequeue(n);
                if chunk.is_empty() {
                    self.chunks.pop_front();
                }
                return ReadOutcome::Data {
                    n,
                    queue_empty: self.chunks.is_empty(),
                    fin: self.fin,
                };
            }
        }
        if self.fin {
            ReadOutcome::Eof
        } else {
            ReadOutcome::Empty
        }
    }

    fn close(&mut self) {
        self.closed = true;
        self.chunks.clear();
        self.budget.dequeue(self.queued_bytes);
        self.queued_bytes = 0;
        self.reservation.take();
    }
}

impl Drop for RecvQueue {
    fn drop(&mut self) {
        self.close();
    }
}

/// Single-waiter wakeup slot. Each stream has at most one reader and one
/// writer task, so a stored `Waker` replaces a `Notify` + per-wait
/// `Box::pin(OwnedNotified)` allocation on the hot read/write paths.
#[derive(Default)]
struct WakeSlot {
    waker: Mutex<Option<Waker>>,
}

impl WakeSlot {
    /// Store the current task waker. Returns `true` when a waker was
    /// installed or replaced, so the caller re-checks its condition before
    /// parking to avoid a lost wakeup.
    fn register(&self, cx: &Context<'_>) -> bool {
        let mut guard = self.waker.lock_unpoisoned();
        if guard
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            return false;
        }
        *guard = Some(cx.waker().clone());
        true
    }

    fn wake(&self) {
        let waker = self.waker.lock_unpoisoned().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct StreamSlot {
    id: u32,
    recv_window: usize,
    mux: Arc<MuxState>,
    credit: AtomicUsize,
    credit_wake: WakeSlot,
    recv: Mutex<RecvQueue>,
    recv_wake: WakeSlot,
    abort: CancellationToken,
    stop: CancellationToken,
    counted: AtomicBool,
}

impl StreamSlot {
    fn new(id: u32, mux: Arc<MuxState>, reservation: MuxReceiveReservation) -> Arc<Self> {
        let stop = mux.cancel.child_token();
        Arc::new(Self {
            id,
            recv_window: reservation.bytes(),
            mux,
            credit: AtomicUsize::new(INITIAL_STREAM_WINDOW),
            credit_wake: WakeSlot::default(),
            recv: Mutex::new(RecvQueue::new(reservation)),
            recv_wake: WakeSlot::default(),
            abort: CancellationToken::new(),
            stop,
            counted: AtomicBool::new(true),
        })
    }

    fn release(&self) {
        if self.counted.swap(false, Ordering::AcqRel)
            && self.mux.active_streams.fetch_sub(1, Ordering::AcqRel) == 1
        {
            // The writer may outlive the last outbound sender while a stream
            // still owns a live read half; wake it once every stream is gone.
            self.mux.streams_idle.notify_one();
        }
    }

    fn cancel_all(&self) {
        self.recv.lock_unpoisoned().close();
        self.recv_wake.wake();
        self.credit_wake.wake();
        self.abort.cancel();
        self.stop.cancel();
        self.release();
    }

    fn is_cancelled(&self) -> bool {
        self.abort.is_cancelled() || self.stop.is_cancelled()
    }
}

struct StreamHandle {
    slot: Arc<StreamSlot>,
}

struct MuxStream {
    slot: Arc<StreamSlot>,
    out_tx: PollSender<MuxFrame>,
    window_tx: PollSender<MuxFrame>,
    unacked_window: usize,
    window_update_due: bool,
    fin_sent: bool,
}

impl MuxStream {
    fn new(slot: Arc<StreamSlot>, out_tx: mpsc::Sender<MuxFrame>) -> Self {
        let window_tx = PollSender::new(slot.mux.ctrl_tx.clone());
        Self {
            slot,
            out_tx: PollSender::new(out_tx),
            window_tx,
            unacked_window: 0,
            window_update_due: false,
            fin_sent: false,
        }
    }

    /// Push accumulated consumed bytes back to the peer as a window update.
    /// The write is non-blocking; when the control channel has no capacity the
    /// update stays pending and a waker is registered on this poll context.
    fn poll_flush_window_update(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.window_update_due {
            return Poll::Ready(());
        }
        if self.slot.mux.is_closed() {
            self.unacked_window = 0;
            self.window_update_due = false;
            return Poll::Ready(());
        }
        let bytes = self.unacked_window.min(u32::MAX as usize) as u32;
        if bytes == 0 {
            self.unacked_window = 0;
            self.window_update_due = false;
            return Poll::Ready(());
        }
        match self.window_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                self.unacked_window = 0;
                self.window_update_due = false;
                Poll::Ready(())
            }
            Poll::Ready(Ok(())) => {
                let _ = self.window_tx.send_item(MuxFrame::WindowUpdate {
                    stream_id: self.slot.id,
                    bytes,
                });
                self.unacked_window -= bytes as usize;
                if self.unacked_window == 0 {
                    self.window_update_due = false;
                }
                Poll::Ready(())
            }
        }
    }

    fn record_consumed(&mut self, n: usize, queue_empty: bool, fin: bool) {
        if fin || self.slot.mux.is_closed() {
            return;
        }
        self.unacked_window = self.unacked_window.saturating_add(n);
        let threshold = WINDOW_UPDATE_THRESHOLD.min(self.slot.recv_window / 2);
        if self.unacked_window >= threshold || queue_empty {
            self.window_update_due = true;
        }
    }

    /// One non-blocking read attempt. Returns `None` when the caller must wait.
    fn read_once(&mut self, buf: &mut ReadBuf<'_>) -> Option<Poll<io::Result<()>>> {
        if self.slot.is_cancelled() {
            return Some(Poll::Ready(Ok(())));
        }
        let outcome = self.slot.recv.lock_unpoisoned().read_into(buf);
        match outcome {
            ReadOutcome::Data {
                n,
                queue_empty,
                fin,
            } => {
                self.record_consumed(n, queue_empty, fin);
                Some(Poll::Ready(Ok(())))
            }
            ReadOutcome::Eof => Some(Poll::Ready(Ok(()))),
            ReadOutcome::Empty => None,
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let _ = this.poll_flush_window_update(cx);
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(result) = this.read_once(buf) {
                // Send any window update that just became due before yielding.
                let _ = this.poll_flush_window_update(cx);
                return result;
            }
            // Register, then re-check: data or close may arrive between the
            // failed read and the registration.
            if this.slot.recv_wake.register(cx) {
                continue;
            }
            return Poll::Pending;
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let _ = this.poll_flush_window_update(cx);
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.fin_sent || this.slot.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        if this.slot.mux.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux carrier closed",
            )));
        }
        let credit = loop {
            if this.slot.is_cancelled() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream closed",
                )));
            }
            let current = this.slot.credit.load(Ordering::Acquire);
            if current > 0 {
                break current;
            }
            // Register, then re-check credit before parking.
            if this.slot.credit_wake.register(cx) {
                continue;
            }
            return Poll::Pending;
        };
        let n = buf.len().min(credit).min(wire::CHUNK);
        match this.out_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux carrier closed",
                )));
            }
            Poll::Ready(Ok(())) => {}
        }
        if this.slot.is_cancelled() || this.slot.mux.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        let payload = if n >= WRITE_BUFFER_POOL_MIN_PAYLOAD {
            this.slot.mux.write_buffers.acquire(&buf[..n])
        } else {
            Bytes::copy_from_slice(&buf[..n])
        };
        this.slot.credit.fetch_sub(n, Ordering::AcqRel);
        let frame = MuxFrame::Data {
            stream_id: this.slot.id,
            payload,
        };
        this.out_tx
            .send_item(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux carrier closed"))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let _ = this.poll_flush_window_update(cx);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.fin_sent {
            return Poll::Ready(Ok(()));
        }
        if this.slot.is_cancelled() || this.slot.mux.is_closed() {
            this.fin_sent = true;
            return Poll::Ready(Ok(()));
        }
        match this.out_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.fin_sent = true;
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Ok(())) => {}
        }
        let _ = this.out_tx.send_item(MuxFrame::Fin {
            stream_id: this.slot.id,
        });
        this.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        // Dropping an open write half signals EOF to the peer, matching the
        // old duplex-backed stream where dropping the app handle ended the
        // write pump and sent FIN.
        if !self.fin_sent && !self.slot.is_cancelled() && !self.slot.mux.is_closed() {
            let frame = MuxFrame::Fin {
                stream_id: self.slot.id,
            };
            if let Some(tx) = self.out_tx.get_ref().cloned() {
                match tx.try_send(frame) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(frame)) => {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            handle.spawn(async move {
                                let _ = tx.send(frame).await;
                            });
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        self.slot.mux.remove_if_same(self.slot.id, &self.slot);
        // The reader cache may still own this slot. Release both queued bytes
        // and its window reservation as soon as the application drops it.
        self.slot.recv.lock_unpoisoned().close();
        self.slot.release();
    }
}

struct MuxState {
    cfg: MuxConfig,
    receive_budget: Arc<MuxReceiveBudget>,
    closed: AtomicBool,
    active_streams: Arc<AtomicUsize>,
    next_stream_id: AtomicU32,
    streams: Mutex<HashMap<u32, StreamHandle>>,
    // Notified when the last active stream releases, so the writer can keep
    // the carrier open for a still-live read half before announcing GoAway.
    streams_idle: Notify,
    ctrl_tx: mpsc::Sender<MuxFrame>,
    cancel: CancellationToken,
    start: Instant,
    last_activity_ns: AtomicU64,
    write_buffers: Arc<WriteBufferPool>,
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
        Self::init_with_receive_budget(cfg, resources::mux_receive_budget())
    }

    fn init_with_receive_budget(
        cfg: MuxConfig,
        receive_budget: Arc<MuxReceiveBudget>,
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
            receive_budget,
            closed: AtomicBool::new(false),
            active_streams: Arc::new(AtomicUsize::new(0)),
            next_stream_id: AtomicU32::new(1),
            streams: Mutex::new(HashMap::new()),
            streams_idle: Notify::new(),
            ctrl_tx,
            cancel: CancellationToken::new(),
            start: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            write_buffers: WriteBufferPool::new(),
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
            && !self.streams.lock_unpoisoned().contains_key(&id)
    }

    fn insert_stream(self: &Arc<Self>, explicit_id: Option<u32>) -> Result<Arc<StreamSlot>> {
        let mut streams = self.streams.lock_unpoisoned();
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
        let reservation = self
            .receive_budget
            .acquire(STREAM_WINDOW, INITIAL_STREAM_WINDOW)?;
        // Keep the atomic update API available on our Rust 1.88 MSRV.
        #[allow(deprecated)]
        let ok = self
            .active_streams
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < self.cfg.max_streams).then_some(c + 1)
            })
            .is_ok();
        ensure!(ok, "max mux streams reached");
        let slot = StreamSlot::new(id, self.clone(), reservation);
        streams.insert(id, StreamHandle { slot: slot.clone() });
        Ok(slot)
    }

    fn remove_if_same(&self, id: u32, slot: &Arc<StreamSlot>) {
        let mut streams = self.streams.lock_unpoisoned();
        if streams.get(&id).is_some_and(|h| Arc::ptr_eq(&h.slot, slot)) {
            streams.remove(&id);
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let drained: Vec<_> = self.streams.lock_unpoisoned().drain().collect();
        for (_, h) in drained {
            h.slot.cancel_all();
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
        Self::start_with_receive_budget(io, cfg, resources::mux_receive_budget())
    }

    pub(crate) fn start_with_receive_budget(
        io: BoxIo,
        cfg: MuxConfig,
        budget: Arc<MuxReceiveBudget>,
    ) -> Self {
        let (state, out_tx, out_rx, ctrl_rx) = MuxState::init_with_receive_budget(cfg, budget);
        let bg = state.clone();
        tokio::spawn(async move {
            let _ = run_mux(io, bg, None, out_rx, ctrl_rx).await;
        });
        Self { state, out_tx }
    }

    pub async fn open_stream(&self) -> Result<BoxIo> {
        let slot = self.state.insert_stream(None)?;
        let (st, sl) = (self.state.clone(), slot.clone());
        let mut guard = Defer::new(move || {
            st.remove_if_same(sl.id, &sl);
            sl.recv.lock_unpoisoned().close();
            sl.release();
        });
        tokio::select! {
            res = self.out_tx.send(MuxFrame::Open { stream_id: slot.id }) => ensure!(res.is_ok(), "mux closed"),
            _ = self.state.cancel.cancelled() => bail!("mux closed"),
        }
        let bonus = (slot.recv_window - INITIAL_STREAM_WINDOW) as u32;
        if bonus > 0 {
            tokio::select! {
                res = self.out_tx.send(MuxFrame::WindowUpdate {
                    stream_id: slot.id,
                    bytes: bonus,
                }) => ensure!(res.is_ok(), "mux closed"),
                _ = self.state.cancel.cancelled() => bail!("mux closed"),
            }
        }
        guard.disarm();
        Ok(Box::new(MuxStream::new(slot, self.out_tx.clone())))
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

/// Resolve `stream_id` from the one-entry read-loop cache or the shared map.
fn lookup_stream(
    state: &MuxState,
    last: &mut Option<(u32, Arc<StreamSlot>)>,
    stream_id: u32,
) -> Option<Arc<StreamSlot>> {
    if let Some((id, slot)) = last {
        if *id == stream_id {
            return Some(slot.clone());
        }
    }
    let slot = state
        .streams
        .lock_unpoisoned()
        .get(&stream_id)
        .map(|handle| handle.slot.clone())?;
    *last = Some((stream_id, slot.clone()));
    Some(slot)
}

fn forget_stream(last: &mut Option<(u32, Arc<StreamSlot>)>, stream_id: u32) {
    if last.as_ref().is_some_and(|(id, _)| *id == stream_id) {
        *last = None;
    }
}

/// Re-arm delay for the read-side idle timer after it fires.
///
/// The timer is armed once when the read loop starts and is not reset for
/// every received frame. When it fires while traffic is still flowing, it is
/// re-armed for the time left since the last read or write activity, so the
/// carrier still closes exactly `idle_timeout` after the last activity
/// without paying a timer-wheel reset per frame. `None` means the idle
/// period has elapsed and the carrier must close.
fn idle_rearm_delay(idle_timeout: Duration, idle_elapsed: Duration) -> Option<Duration> {
    if idle_elapsed >= idle_timeout {
        None
    } else {
        Some(idle_timeout - idle_elapsed)
    }
}

async fn read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    state: Arc<MuxState>,
    incoming: Option<(mpsc::Sender<BoxIo>, mpsc::Sender<MuxFrame>)>,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(64 * 1024);
    // Consecutive frames usually belong to one stream; cache its slot so
    // bulk transfers skip the shared streams-map lock and hash lookup.
    let mut last_stream: Option<(u32, Arc<StreamSlot>)> = None;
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
            _ = &mut idle_sleep, if idle_on => {
                match idle_rearm_delay(state.cfg.idle_timeout, state.idle_elapsed()) {
                    None => bail!("mux idle timeout"),
                    Some(remaining) => {
                        idle_sleep.as_mut().reset(TokioInstant::now() + remaining);
                        continue;
                    }
                }
            }
            res = read_frame(&mut rd, &mut buf, state.cfg.wire_version) => res?,
        };
        let Some(frame) = frame else { return Ok(()) };
        state.touch();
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
                let Ok(slot) = state.insert_stream(Some(stream_id)) else {
                    state.send_reset(stream_id);
                    continue;
                };
                let bonus = (slot.recv_window - INITIAL_STREAM_WINDOW) as u32;
                if bonus > 0 {
                    let _ = state.ctrl_tx.try_send(MuxFrame::WindowUpdate {
                        stream_id,
                        bytes: bonus,
                    });
                }
                permit.send(Box::new(MuxStream::new(slot, out_tx.clone())));
            }
            MuxFrame::Data { stream_id, payload } => {
                let slot = lookup_stream(&state, &mut last_stream, stream_id);
                let Some(slot) = slot else {
                    state.send_reset(stream_id);
                    continue;
                };
                // Queue outside the shared stream map lock: one busy stream's
                // push must not block control frames for every other stream.
                let accepted = {
                    let mut q = slot.recv.lock_unpoisoned();
                    let pushed = q.push_data(payload, slot.recv_window);
                    if pushed {
                        slot.recv_wake.wake();
                    }
                    pushed
                };
                if !accepted {
                    if let Some(r) = state.streams.lock_unpoisoned().remove(&stream_id) {
                        r.slot.cancel_all();
                    }
                    forget_stream(&mut last_stream, stream_id);
                    state.send_reset(stream_id);
                }
            }
            MuxFrame::Fin { stream_id } => {
                if let Some(slot) = lookup_stream(&state, &mut last_stream, stream_id) {
                    let mut q = slot.recv.lock_unpoisoned();
                    if q.push_fin() {
                        slot.recv_wake.wake();
                    }
                }
            }
            MuxFrame::Reset { stream_id } => {
                if let Some(r) = state.streams.lock_unpoisoned().remove(&stream_id) {
                    r.slot.cancel_all();
                }
                forget_stream(&mut last_stream, stream_id);
            }
            MuxFrame::WindowUpdate { stream_id, bytes } if bytes > 0 => {
                if let Some(slot) = lookup_stream(&state, &mut last_stream, stream_id) {
                    // Keep the atomic update API available on our Rust 1.88 MSRV.
                    #[allow(deprecated)]
                    let _ = slot
                        .credit
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                            Some(c.saturating_add(bytes as usize))
                        });
                    slot.credit_wake.wake();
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
    let mut write_buf = Vec::with_capacity(WRITE_BATCH_BYTES);
    let mut fair = FairQueue::new(state.cfg.wire_version);
    let mut deferred = None;
    let mut out_open = true;
    loop {
        fair.fill(&mut out_rx);
        // Every stream has released and no outbound sender remains. Any
        // deferred control frame here would serve only streams that are gone,
        // so close the carrier now.
        if !out_open && state.active_streams.load(Ordering::Acquire) == 0 {
            state.closed.store(true, Ordering::Release);
            tokio::select! {
                _ = state.cancel.cancelled() => return Ok(()),
                _ = async {
                    let _ = write_frame(&mut wr, &MuxFrame::GoAway, state.cfg.padding_max_bytes, state.cfg.wire_version).await;
                    let _ = wr.shutdown().await;
                } => {}
            }
            tokio::select! {
                _ = state.cancel.cancelled() => {}
                _ = sleep(Duration::from_millis(200)) => {}
            }
            return Ok(());
        }
        // A deferred frame has already won a scheduling turn. Send it first so
        // control traffic cannot overwrite it or reorder later data from its stream.
        let frame = if let Some(frame) = deferred.take() {
            frame
        } else {
            tokio::select! {
                biased;
                _ = state.cancel.cancelled() => return Ok(()),
                ctrl = ctrl_rx.recv() => match ctrl { Some(f) => f, None => return Ok(()) },
                _ = std::future::ready(()), if fair.len > 0 => fair.pop().unwrap(),
                // The last outbound sender can exit after flushing its final
                // frame while another stream still holds a read half (for
                // example a request EOF that expects a response). Keep the
                // main loop alive so flow-control and keepalive frames still
                // reach the peer; announce GoAway once every stream releases.
                out = out_rx.recv(), if out_open => match out {
                    Some(f) => f,
                    None => {
                        out_open = false;
                        continue;
                    }
                },
                _ = state.streams_idle.notified(), if !out_open => continue,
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
            }
        };
        // recv() can wake an idle writer after more records have already arrived.
        // Refill without waiting so they can join this first bounded batch too.
        fair.fill(&mut out_rx);
        write_buf.clear();
        append_mux_frame(
            &mut write_buf,
            &frame,
            state.cfg.padding_max_bytes,
            state.cfg.wire_version,
        )?;
        let mut batched = 1usize;
        while batched < WRITE_BATCH_MAX {
            let next = match ctrl_rx.try_recv() {
                Ok(frame) => Some(frame),
                Err(_) => deferred.take().or_else(|| fair.pop()),
            };
            let Some(next) = next else { break };
            // Record size is version-pinned overhead plus payload; computed
            // without encoding. Padded controls add the exact worst-case
            // padding record bound without drawing padding twice.
            let bound = batched_record_bound(&next, &state.cfg);
            if write_buf.len() + bound > WRITE_BATCH_BYTES {
                deferred = Some(next);
                break;
            }
            append_mux_frame(
                &mut write_buf,
                &next,
                state.cfg.padding_max_bytes,
                state.cfg.wire_version,
            )?;
            batched += 1;
        }
        // Cancellation must also interrupt a blocked carrier, not only queue reads.
        tokio::select! {
            biased;
            _ = state.cancel.cancelled() => return Ok(()),
            result = async { wr.write_all(&write_buf).await?; wr.flush().await } => result?,
        }
        state.touch();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    const T: Duration = Duration::from_secs(5);
    const TEST_CARRIER_BUF: usize = 256 * 1024;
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
            wire_version: WireVersion::V3,
        }
    }

    #[test]
    fn write_buffer_pool_reuses_buffers_and_never_exceeds_its_limit() {
        let pool = WriteBufferPool::new();
        let total = WRITE_BUFFER_POOL_LIMIT * 2;
        let frames: Vec<_> = (0..total)
            .map(|i| {
                let data = vec![i as u8; WRITE_BUFFER_POOL_MIN_PAYLOAD];
                let bytes = pool.acquire(&data);
                assert_eq!(&bytes[..], &data[..]);
                bytes
            })
            .collect();
        assert_eq!(pool.allocated.load(Ordering::Relaxed) as usize, total);
        assert_eq!(pool.buffers.lock_unpoisoned().len(), 0);
        drop(frames);
        assert_eq!(
            pool.buffers.lock_unpoisoned().len(),
            WRITE_BUFFER_POOL_LIMIT
        );
        let reused = pool.acquire(&[9u8; 32]);
        assert_eq!(pool.reused.load(Ordering::Relaxed), 1);
        assert_eq!(pool.allocated.load(Ordering::Relaxed) as usize, total);
        assert_eq!(&reused[..], &[9u8; 32]);
    }

    #[tokio::test]
    async fn large_data_frames_reuse_write_buffers_while_small_frames_do_not() {
        let (state, out_tx, mut out_rx, _ctrl_rx) = MuxState::init(test_cfg(8));
        let slot = state.insert_stream(Some(1)).unwrap();
        let mut stream = MuxStream::new(slot, out_tx);

        let small_data = vec![1u8; WRITE_BUFFER_POOL_MIN_PAYLOAD - 1];
        stream.write_all(&small_data).await.unwrap();
        let small = out_rx.recv().await.unwrap();
        let MuxFrame::Data { payload, .. } = &small else {
            panic!("expected a data frame");
        };
        assert_eq!(&payload[..], &small_data[..]);
        assert_eq!(state.write_buffers.allocated.load(Ordering::Relaxed), 0);
        drop(small);

        let data = vec![2u8; WRITE_BUFFER_POOL_MIN_PAYLOAD];
        stream.write_all(&data).await.unwrap();
        let frame = out_rx.recv().await.unwrap();
        let MuxFrame::Data { payload, .. } = &frame else {
            panic!("expected a data frame");
        };
        assert_eq!(&payload[..], &data[..]);
        assert_eq!(state.write_buffers.allocated.load(Ordering::Relaxed), 1);
        assert_eq!(state.write_buffers.buffers.lock_unpoisoned().len(), 0);
        // Dropping the queued frame returns the buffer to this carrier's pool.
        drop(frame);
        assert_eq!(state.write_buffers.buffers.lock_unpoisoned().len(), 1);

        stream.write_all(&data).await.unwrap();
        let frame = out_rx.recv().await.unwrap();
        assert_eq!(state.write_buffers.allocated.load(Ordering::Relaxed), 1);
        assert_eq!(state.write_buffers.reused.load(Ordering::Relaxed), 1);
        drop((frame, stream));
        state.close();
    }

    #[test]
    fn shared_receive_budget_bounds_queues_and_releases_cached_closed_slots() {
        let budget = MuxReceiveBudget::new(2 * INITIAL_STREAM_WINDOW);
        let (state, out_tx, _, _) = MuxState::init_with_receive_budget(test_cfg(8), budget.clone());
        let a = state.insert_stream(Some(1)).unwrap();
        let b = state.insert_stream(Some(2)).unwrap();
        assert_eq!(a.recv_window, INITIAL_STREAM_WINDOW);
        assert_eq!(b.recv_window, INITIAL_STREAM_WINDOW);
        assert!(state.insert_stream(Some(3)).is_err());
        for slot in [&a, &b] {
            assert!(slot.recv.lock_unpoisoned().push_data(
                Bytes::from(vec![7; INITIAL_STREAM_WINDOW]),
                slot.recv_window
            ));
        }
        let full = budget.snapshot();
        assert_eq!(full.queued_payload_bytes, full.limit_bytes);
        assert_eq!(full.reserved_window_bytes, full.limit_bytes);
        assert_eq!(full.rejected_streams, 1);
        // A cached Arc still owning the closed slot must not retain its payload
        // or consume the reservation needed to accept another stream.
        drop(MuxStream::new(a.clone(), out_tx));
        let c = state.insert_stream(Some(3)).unwrap();
        assert_eq!(c.recv_window, INITIAL_STREAM_WINDOW);
        state.close();
        let after = budget.snapshot();
        assert_eq!(after.queued_payload_bytes, 0);
        assert_eq!(after.reserved_window_bytes, 0);
        assert_eq!(after.peak_queued_payload_bytes, after.limit_bytes);
    }

    #[tokio::test]
    async fn small_receive_windows_continue_past_initial_credit_without_deadlock() {
        timed(async {
            let budget = MuxReceiveBudget::new(4 * INITIAL_STREAM_WINDOW);
            let cfg = test_cfg(8);
            let (client_io, server_io) = tokio::io::duplex(TEST_CARRIER_BUF);
            let (client_state, out_tx, out_rx, ctrl_rx) =
                MuxState::init_with_receive_budget(cfg, budget.clone());
            let bg_state = client_state.clone();
            let client_task = tokio::spawn(run_mux(
                Box::new(client_io),
                bg_state,
                None,
                out_rx,
                ctrl_rx,
            ));
            let client = MuxClient {
                state: client_state,
                out_tx,
            };
            let (state, out_tx, out_rx, ctrl_rx) =
                MuxState::init_with_receive_budget(cfg, budget.clone());
            let (tx, mut rx) = mpsc::channel(8);
            let server_task = tokio::spawn(run_mux(
                Box::new(server_io),
                state,
                Some((tx, out_tx)),
                out_rx,
                ctrl_rx,
            ));
            let stream = client.open_stream().await.unwrap();
            let mut remote = rx.recv().await.unwrap();
            let echo = async move {
                let (mut rd, mut wr) = tokio::io::split(&mut remote);
                tokio::io::copy(&mut rd, &mut wr).await.unwrap();
                wr.shutdown().await.unwrap();
            };
            let bytes = vec![9; INITIAL_STREAM_WINDOW * 5 + 17];
            let (mut rd, mut wr) = tokio::io::split(stream);
            let ((), (), received) = tokio::join!(
                echo,
                async {
                    wr.write_all(&bytes).await.unwrap();
                    wr.shutdown().await.unwrap();
                },
                async {
                    let mut received = Vec::new();
                    rd.read_to_end(&mut received).await.unwrap();
                    received
                },
            );
            assert_eq!(received, bytes);
            drop((rd, wr, client));
            client_task.await.unwrap().unwrap();
            server_task.await.unwrap().unwrap();
            let status = budget.snapshot();
            assert!(status.peak_queued_payload_bytes <= status.limit_bytes);
            assert_eq!(status.reserved_window_bytes, 0);
            assert_eq!(status.queued_payload_bytes, 0);
        })
        .await;
    }

    fn start_pair(
        cfg: MuxConfig,
    ) -> (
        MuxClient,
        mpsc::Receiver<BoxIo>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let ((c_io, s_io), (tx, rx)) = (tokio::io::duplex(TEST_CARRIER_BUF), mpsc::channel(32));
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

    #[test]
    fn idle_rearm_delay_keeps_the_exact_deadline() {
        let idle = Duration::from_secs(60);
        assert_eq!(idle_rearm_delay(idle, Duration::ZERO), Some(idle));
        assert_eq!(
            idle_rearm_delay(idle, Duration::from_millis(59_750)),
            Some(Duration::from_millis(250))
        );
        assert_eq!(idle_rearm_delay(idle, idle), None);
        assert_eq!(
            idle_rearm_delay(idle, idle + Duration::from_millis(1)),
            None
        );
    }

    #[tokio::test]
    async fn idle_timer_rearms_across_active_traffic_then_closes() {
        // Only the server carries the short idle timeout so the test can
        // observe its timeout error deterministically: with equal timeouts
        // either side may close first and the other just sees EOF.
        let server_cfg = MuxConfig {
            idle_timeout: Duration::from_millis(80),
            keepalive_min: Duration::ZERO,
            keepalive_max: Duration::ZERO,
            ..test_cfg(8)
        };
        let client_cfg = MuxConfig {
            idle_timeout: Duration::from_secs(5),
            ..server_cfg
        };
        let ((c_io, s_io), (tx, rx)) = (tokio::io::duplex(TEST_CARRIER_BUF), mpsc::channel(32));
        let client = MuxClient::start(Box::new(c_io), client_cfg);
        let srv = tokio::spawn(MuxServer::serve(Box::new(s_io), server_cfg, tx));
        let echo = spawn_echo(rx, None);
        let mut stream = timed(client.open_stream()).await.unwrap();
        // Keep traffic flowing across several idle periods. The timer fires
        // repeatedly and must re-arm instead of closing an active carrier.
        for _ in 0..12 {
            timed(stream.write_all(b"x")).await.unwrap();
            let mut got = [0u8; 1];
            timed(stream.read_exact(&mut got)).await.unwrap();
            sleep(Duration::from_millis(25)).await;
        }
        assert!(!client.is_closed() && !srv.is_finished());
        // Stop all traffic while keeping the carrier open; the re-armed timer
        // must still close it one idle period after the last activity.
        drop(stream);
        let started = TokioInstant::now();
        let err = timed(srv).await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("idle timeout"),
            "unexpected error: {err:#}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "idle timeout closed late: {elapsed:?}"
        );
        drop(client);
        timed(echo).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_large_bidirectional_streams() {
        // Six streams each exceed the 4 MiB flow-control window. Bound the whole
        // transfer and teardown without imposing a debug-build throughput target.
        timeout(Duration::from_secs(30), async {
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
                        let (mut r, mut w) = tokio::io::split(client.open_stream().await.unwrap());
                        let ((), got) = tokio::join!(
                            async {
                                w.write_all(&expected).await.unwrap();
                                w.shutdown().await.unwrap();
                            },
                            async {
                                let mut g = Vec::with_capacity(size);
                                r.read_to_end(&mut g).await.unwrap();
                                g
                            },
                        );
                        assert_eq!(got, expected);
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
            drop(client);
            srv.await.unwrap().unwrap();
            echo.await.unwrap();
        })
        .await
        .expect("concurrent bulk mux transfer or teardown stalled");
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
    async fn unpooled_last_owner_drain_delivers_bulk_response() {
        // Mirror pool_max_idle_secs=0: the caller keeps no MuxClient after the
        // stream opens, so the writer's outbound channel closes while the
        // response is still in flight. Flow-control frames must keep flowing
        // until the last stream releases.
        timeout(Duration::from_secs(30), async {
            let cfg = MuxConfig {
                // Bound the failing variant to a fast truncation instead of a
                // multi-minute hang; the passing variant never reaches it.
                idle_timeout: Duration::from_secs(2),
                ..test_cfg(8)
            };
            let (client, mut rx, srv) = start_pair(cfg);
            let size = STREAM_WINDOW + 512 * 1024;
            let expected: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let payload = expected.clone();
            let server = tokio::spawn(async move {
                while let Some(mut stream) = rx.recv().await {
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    stream.write_all(&payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            });
            let mut app = timed(client.open_stream()).await.unwrap();
            drop(client);
            timed(app.write_all(b"bulk-req")).await.unwrap();
            timed(app.shutdown()).await.unwrap();
            let mut response = Vec::new();
            timed(app.read_to_end(&mut response)).await.unwrap();
            assert_eq!(response.len(), expected.len(), "truncated bulk response");
            assert_eq!(response, expected);
            drop(app);
            server.await.unwrap();
            timed(srv).await.unwrap().unwrap();
        })
        .await
        .expect("unpooled bulk drain stalled");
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

        // Overflowing stream 2's byte window resets only stream 2 while stream 1 stays healthy.
        let ((mut raw, s_io), (tx, mut rx)) =
            (tokio::io::duplex(TEST_CARRIER_BUF), mpsc::channel(8));
        let srv = tokio::spawn(MuxServer::serve(Box::new(s_io), test_cfg(8), tx));
        for id in [1, 2] {
            timed(write_frame(
                &mut raw,
                &MuxFrame::Open { stream_id: id },
                0,
                WireVersion::V3,
            ))
            .await
            .unwrap();
        }
        let (mut s1, _s2) = (
            timed(rx.recv()).await.unwrap(),
            timed(rx.recv()).await.unwrap(),
        );
        let overflow_chunks = STREAM_WINDOW / wire::CHUNK + 2;
        for _ in 0..overflow_chunks {
            timed(write_frame(
                &mut raw,
                &MuxFrame::Data {
                    stream_id: 2,
                    payload: vec![0xaa; wire::CHUNK].into(),
                },
                0,
                WireVersion::V3,
            ))
            .await
            .unwrap();
        }
        let mut rbuf = BytesMut::new();
        loop {
            match timed(read_frame(&mut raw, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
            {
                Some(MuxFrame::Reset { stream_id: 2 }) => break,
                Some(MuxFrame::WindowUpdate { .. }) => continue,
                other => panic!("unexpected frame waiting for reset: {other:?}"),
            }
        }
        timed(write_frame(
            &mut raw,
            &MuxFrame::Data {
                stream_id: 1,
                payload: b"alive".to_vec().into(),
            },
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();
        let mut s1_buf = [0u8; 5];
        timed(s1.read_exact(&mut s1_buf)).await.unwrap();
        assert_eq!(&s1_buf, b"alive");
        timed(s1.write_all(b"reply")).await.unwrap();
        loop {
            match timed(read_frame(&mut raw, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
            {
                Some(MuxFrame::Data {
                    stream_id: 1,
                    payload,
                }) => {
                    assert_eq!(&payload[..], b"reply");
                    break;
                }
                Some(MuxFrame::Reset { stream_id: 2 }) | Some(MuxFrame::WindowUpdate { .. }) => {
                    continue
                }
                other => panic!("unexpected frame on healthy stream 1: {other:?}"),
            }
        }
        timed(write_frame(&mut raw, &MuxFrame::GoAway, 0, WireVersion::V3))
            .await
            .unwrap();
        timed(srv).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn small_frames_and_fin_within_window_do_not_reset_stream() {
        let ((mut raw, s_io), (tx, mut rx)) =
            (tokio::io::duplex(TEST_CARRIER_BUF), mpsc::channel(8));
        let srv = tokio::spawn(MuxServer::serve(Box::new(s_io), test_cfg(8), tx));
        timed(write_frame(
            &mut raw,
            &MuxFrame::Open { stream_id: 1 },
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();
        let mut s1 = timed(rx.recv()).await.unwrap();

        // Send 512 small frames + FIN (total 102,400 bytes, well inside STREAM_WINDOW,
        // far above the old 64-frame queue limit) while the receiver is paused.
        let frame_count = 512usize;
        let frame_size = 200usize;
        let mut expected = Vec::with_capacity(frame_count * frame_size);
        for idx in 0..frame_count {
            let chunk = vec![(idx % 251) as u8; frame_size];
            expected.extend_from_slice(&chunk);
            timed(write_frame(
                &mut raw,
                &MuxFrame::Data {
                    stream_id: 1,
                    payload: chunk.into(),
                },
                0,
                WireVersion::V3,
            ))
            .await
            .unwrap();
        }
        timed(write_frame(
            &mut raw,
            &MuxFrame::Fin { stream_id: 1 },
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();

        let mut got = Vec::with_capacity(expected.len());
        timed(s1.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, expected);

        drop(s1);
        timed(write_frame(&mut raw, &MuxFrame::GoAway, 0, WireVersion::V3))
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
                let (p, mut rbuf) = (peer.as_mut().unwrap(), BytesMut::new());
                assert!(matches!(
                    timed(read_frame(p, &mut rbuf, WireVersion::V3))
                        .await
                        .unwrap(),
                    Some(MuxFrame::Open { .. })
                ));
                timed(write_frame(p, &MuxFrame::GoAway, 0, WireVersion::V3))
                    .await
                    .unwrap();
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
        control_on_first_flush: Option<mpsc::Sender<MuxFrame>>,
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
            if let Some(tx) = self.control_on_first_flush.take() {
                for _ in 0..4 {
                    tx.try_send(MuxFrame::Padding(vec![0; wire::CHUNK].into()))
                        .unwrap();
                }
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fair_lookahead_has_byte_and_frame_limits() {
        let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE);
        for _ in 0..OUTBOUND_QUEUE {
            tx.send(MuxFrame::Data {
                stream_id: 1,
                payload: vec![0; wire::CHUNK].into(),
            })
            .await
            .unwrap();
        }
        let mut q = FairQueue::new(WireVersion::V3);
        q.fill(&mut rx);
        assert!(q.bytes <= FAIR_LOOKAHEAD_BYTES);
        assert!(q.len < OUTBOUND_QUEUE);
        assert!(!rx.is_empty());
        while q.pop().is_some() {}
        assert_eq!(q.bytes, 0);
        for _ in 0..OUTBOUND_QUEUE {
            q.push(MuxFrame::Fin { stream_id: 1 });
        }
        q.fill(&mut rx);
        assert_eq!(q.len, OUTBOUND_QUEUE);
    }

    #[test]
    fn fair_queue_round_robins_without_reordering_stream_lifecycle() {
        let mut q = FairQueue::new(WireVersion::V3);
        for id in [1, 3] {
            q.push(MuxFrame::Open { stream_id: id });
            q.push(MuxFrame::Data {
                stream_id: id,
                payload: vec![id as u8].into(),
            });
            q.push(MuxFrame::Fin { stream_id: id });
        }
        for id in [1, 3] {
            assert!(matches!(q.pop(), Some(MuxFrame::Open { stream_id }) if stream_id == id));
        }
        for id in [1, 3] {
            assert!(matches!(q.pop(), Some(MuxFrame::Data { stream_id, .. }) if stream_id == id));
        }
        for id in [1, 3] {
            assert!(matches!(q.pop(), Some(MuxFrame::Fin { stream_id }) if stream_id == id));
        }
        assert!(q.pop().is_none());
        assert_eq!(q.len, 0);
        assert_eq!(q.bytes, 0);
        assert!(q.streams.values().all(VecDeque::is_empty));
    }

    #[test]
    fn fair_queue_reuses_idle_queues_without_unbounded_growth() {
        let mut q = FairQueue::new(WireVersion::V3);
        q.push(MuxFrame::Data {
            stream_id: 7,
            payload: vec![1].into(),
        });
        assert!(matches!(q.pop(), Some(MuxFrame::Data { stream_id: 7, .. })));
        // The drained queue stays allocated so the next frame reuses it.
        let capacity = q.streams.get(&7).expect("idle queue retained").capacity();
        q.push(MuxFrame::Data {
            stream_id: 7,
            payload: vec![2].into(),
        });
        assert_eq!(q.streams.get(&7).unwrap().capacity(), capacity);
        assert!(matches!(q.pop(), Some(MuxFrame::Data { stream_id: 7, .. })));

        // Cycling through many sequential ids must reclaim idle queues.
        for id in 100..(100 + FAIR_QUEUE_RETAINED_STREAMS as u32 * 2) {
            q.push(MuxFrame::Data {
                stream_id: id,
                payload: vec![3].into(),
            });
            assert!(q.pop().is_some());
        }
        assert!(q.streams.len() <= FAIR_QUEUE_RETAINED_STREAMS);
        assert_eq!(q.len, 0);
        assert_eq!(q.bytes, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn idle_writer_coalesces_frames_available_after_wakeup() {
        let (state, tx, rx, ctrl) = MuxState::init(test_cfg(8));
        let mut writer = RecordingWriter::default();
        {
            let writing = write_loop(&mut writer, state, rx, ctrl);
            tokio::pin!(writing);
            // Poll the real writer through empty lookahead into recv(Pending).
            // Enqueue the complete stream before its next poll: no scheduler
            // sleep or producer race determines which records are available.
            std::future::poll_fn(|cx| {
                assert!(writing.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            for frame in [
                MuxFrame::Open { stream_id: 1 },
                MuxFrame::WindowUpdate {
                    stream_id: 1,
                    bytes: INITIAL_WINDOW_BONUS,
                },
                MuxFrame::Data {
                    stream_id: 1,
                    payload: b"hello".to_vec().into(),
                },
                MuxFrame::Fin { stream_id: 1 },
            ] {
                tx.try_send(frame).unwrap();
            }
            drop(tx);
            timed(writing).await.unwrap();
        }
        let mut input = writer.writes[0].as_slice();
        let mut buf = BytesMut::new();
        let mut first_write = Vec::new();
        while let Some(frame) = read_frame(&mut input, &mut buf, WireVersion::V3)
            .await
            .unwrap()
        {
            first_write.push(frame);
        }
        assert_eq!(
            first_write.len(),
            4,
            "idle writer flushed the first frame without coalescing already queued stream records"
        );
        assert!(matches!(first_write[0], MuxFrame::Open { stream_id: 1 }));
        assert!(matches!(
            first_write[1],
            MuxFrame::WindowUpdate { stream_id: 1, .. }
        ));
        assert!(matches!(
            &first_write[2],
            MuxFrame::Data { stream_id: 1, payload } if &payload[..] == b"hello"
        ));
        assert!(matches!(first_write[3], MuxFrame::Fin { stream_id: 1 }));
    }

    #[tokio::test]
    async fn writer_bounds_batches_prioritizes_control_and_drains_before_goaway() {
        let (state, tx, rx, ctrl) = MuxState::init(test_cfg(8));
        for id in [1, 3] {
            tx.send(MuxFrame::Open { stream_id: id }).await.unwrap();
            for _ in 0..5 {
                tx.send(MuxFrame::Data {
                    stream_id: id,
                    payload: vec![id as u8; wire::CHUNK].into(),
                })
                .await
                .unwrap();
            }
            tx.send(MuxFrame::Fin { stream_id: id }).await.unwrap();
        }
        state.ctrl_tx.send(MuxFrame::Pong(7)).await.unwrap();
        drop(tx);
        // Controls arriving exactly when a data frame crosses the batch boundary
        // must neither overwrite that deferred frame nor overtake its later FIN.
        let mut writer = RecordingWriter {
            control_on_first_flush: Some(state.ctrl_tx.clone()),
            ..RecordingWriter::default()
        };
        timed(write_loop(&mut writer, state, rx, ctrl))
            .await
            .unwrap();
        assert!(writer.writes.iter().all(|w| w.len() <= WRITE_BATCH_BYTES));
        let bytes = writer.writes.concat();
        let mut input = bytes.as_slice();
        let mut buf = BytesMut::new();
        assert!(matches!(
            read_frame(&mut input, &mut buf, WireVersion::V3)
                .await
                .unwrap(),
            Some(MuxFrame::Pong(7))
        ));
        let mut seen = Vec::new();
        while let Some(frame) = read_frame(&mut input, &mut buf, WireVersion::V3)
            .await
            .unwrap()
        {
            seen.push(frame);
        }
        assert!(matches!(seen.last(), Some(MuxFrame::GoAway)));
        let data_ids: Vec<_> = seen
            .iter()
            .filter_map(|f| match f {
                MuxFrame::Data { stream_id, .. } => Some(*stream_id),
                _ => None,
            })
            .collect();
        assert_eq!(data_ids, [1, 3, 1, 3, 1, 3, 1, 3, 1, 3]);
        for id in [1, 3] {
            let stream: Vec<_> = seen.iter().filter(|f| matches!(f, MuxFrame::Open { stream_id } | MuxFrame::Data { stream_id, .. } | MuxFrame::Fin { stream_id } if *stream_id == id)).collect();
            assert!(matches!(stream.first(), Some(MuxFrame::Open { .. })));
            assert!(matches!(stream.last(), Some(MuxFrame::Fin { .. })));
        }
    }

    #[tokio::test]
    async fn cancellation_interrupts_a_blocked_mux_write() {
        let (state, tx, rx, ctrl) = MuxState::init(test_cfg(8));
        tx.send(MuxFrame::Data {
            stream_id: 1,
            payload: vec![1; wire::CHUNK].into(),
        })
        .await
        .unwrap();
        let (writer, _unread) = tokio::io::duplex(1);
        let task = tokio::spawn(write_loop(writer, state.clone(), rx, ctrl));
        tokio::task::yield_now().await;
        state.cancel.cancel();
        timed(task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn write_frame_coalesces_padded_writes() {
        async fn record(frame: &MuxFrame, max_pad: usize) -> Vec<MuxFrame> {
            let mut w = RecordingWriter::default();
            timed(write_frame(&mut w, frame, max_pad, WireVersion::V3))
                .await
                .unwrap();
            assert_eq!((w.writes.len(), w.flushes), (1, 1));
            let (mut s, mut buf, mut out) = (w.writes[0].as_slice(), BytesMut::new(), Vec::new());
            while let Some(f) = timed(read_frame(&mut s, &mut buf, WireVersion::V3))
                .await
                .unwrap()
            {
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
            matches!(record(&MuxFrame::Padding(vec![7; 4].into()), 64).await.as_slice(), [MuxFrame::Padding(p)] if p[..] == [7; 4])
        );
        assert!(matches!(
            record(&MuxFrame::Ping(9), wire::MAX_FRAME * 2)
                .await
                .as_slice(),
            [MuxFrame::Ping(9), MuxFrame::Padding(_)]
        ));
        // Data and WindowUpdate skip trailing padding for throughput.
        assert!(matches!(
            record(
                &MuxFrame::Data {
                    stream_id: 1,
                    payload: vec![1, 2, 3].into()
                },
                64
            )
            .await
            .as_slice(),
            [MuxFrame::Data { stream_id: 1, .. }]
        ));
        assert!(matches!(
            record(
                &MuxFrame::WindowUpdate {
                    stream_id: 1,
                    bytes: 4096
                },
                64
            )
            .await
            .as_slice(),
            [MuxFrame::WindowUpdate {
                stream_id: 1,
                bytes: 4096
            }]
        ));
    }

    #[test]
    fn padding_record_bound_matches_encoded_record_limits() {
        for version in [WireVersion::V3, WireVersion::V4] {
            let big = wire::padding_record_bound(version, usize::MAX);
            assert_eq!(big, 4 + wire::MAX_FRAME);
            let small = wire::padding_record_bound(version, 256);
            assert_eq!(small, 4 + wire::mux_padding_overhead(version) + 256);
            for limit in [0, 1, 64, 256] {
                let mut out = Vec::new();
                wire::append_mux_padding_record(&mut out, limit, version).unwrap();
                assert!(out.len() <= wire::padding_record_bound(version, limit));
            }
        }
    }

    #[test]
    fn padded_controls_share_a_write_batch_with_data() {
        let cfg = MuxConfig {
            padding_max_bytes: 256,
            wire_version: WireVersion::V3,
            ..MuxConfig::default()
        };
        let ping = batched_record_bound(&MuxFrame::Ping(1), &cfg);
        assert_eq!(
            ping,
            4 + wire::mux_frame_encoded_len(WireVersion::V3, &MuxFrame::Ping(1))
                + wire::padding_record_bound(WireVersion::V3, 256)
        );
        assert!(
            ping < 512,
            "default padding must not be priced at MAX_FRAME"
        );
        let data = batched_record_bound(
            &MuxFrame::Data {
                stream_id: 1,
                payload: vec![0; wire::CHUNK].into(),
            },
            &cfg,
        );
        // A full batch of padded controls alongside data must fit.
        assert!(16 * ping + 2 * data <= WRITE_BATCH_BYTES);
    }

    #[tokio::test]
    async fn direct_stream_honours_credit_and_window_updates() {
        let (c_io, mut peer) = tokio::io::duplex(TEST_CARRIER_BUF);
        let client = MuxClient::start(Box::new(c_io), test_cfg(8));
        let mut app = timed(client.open_stream()).await.unwrap();
        let mut rbuf = BytesMut::new();
        let stream_id = match timed(read_frame(&mut peer, &mut rbuf, WireVersion::V3))
            .await
            .unwrap()
            .unwrap()
        {
            MuxFrame::Open { stream_id } => stream_id,
            other => panic!("expected Open, got {other:?}"),
        };
        // Consume the initial receive-window grant sent by the client.
        assert!(matches!(
            timed(read_frame(&mut peer, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
                .unwrap(),
            MuxFrame::WindowUpdate { .. }
        ));

        let total = INITIAL_STREAM_WINDOW + 44 * 1024;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            app.write_all(&payload).await.unwrap();
            app.shutdown().await.unwrap();
            app
        });

        // Only INITIAL_STREAM_WINDOW bytes may be sent before the peer grants
        // more credit: four full chunks, and no fifth frame yet.
        let mut received = Vec::with_capacity(total);
        let mut chunks = 0usize;
        while chunks < INITIAL_STREAM_WINDOW / wire::CHUNK {
            match timed(read_frame(&mut peer, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
                .unwrap()
            {
                MuxFrame::Data {
                    stream_id: id,
                    payload,
                } => {
                    assert_eq!(id, stream_id);
                    received.extend_from_slice(&payload);
                    chunks += 1;
                }
                MuxFrame::WindowUpdate { .. } => {}
                other => panic!("unexpected frame from client stream: {other:?}"),
            }
        }
        assert!(
            timeout(
                Duration::from_millis(150),
                read_frame(&mut peer, &mut rbuf, WireVersion::V3)
            )
            .await
            .is_err(),
            "stream exceeded its credit before a window update"
        );

        timed(write_frame(
            &mut peer,
            &MuxFrame::WindowUpdate {
                stream_id,
                bytes: 64 * 1024,
            },
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();
        loop {
            match timed(read_frame(&mut peer, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
                .unwrap()
            {
                MuxFrame::Data { payload, .. } => received.extend_from_slice(&payload),
                MuxFrame::Fin { stream_id: id } => {
                    assert_eq!(id, stream_id);
                    break;
                }
                MuxFrame::WindowUpdate { .. } => {}
                other => panic!("unexpected frame after credit grant: {other:?}"),
            }
        }
        assert_eq!(received, expected);
        drop(timed(writer).await.unwrap());
        drop(client);
        timed(write_frame(
            &mut peer,
            &MuxFrame::GoAway,
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_stream_emits_window_updates_after_partial_reads() {
        let (mut raw, s_io) = tokio::io::duplex(TEST_CARRIER_BUF);
        let (tx, mut rx) = mpsc::channel(8);
        let srv = tokio::spawn(MuxServer::serve(Box::new(s_io), test_cfg(8), tx));
        timed(write_frame(
            &mut raw,
            &MuxFrame::Open { stream_id: 1 },
            0,
            WireVersion::V3,
        ))
        .await
        .unwrap();
        let mut s1 = timed(rx.recv()).await.unwrap();
        let mut rbuf = BytesMut::new();
        assert!(matches!(
            timed(read_frame(&mut raw, &mut rbuf, WireVersion::V3))
                .await
                .unwrap()
                .unwrap(),
            MuxFrame::WindowUpdate { stream_id: 1, .. }
        ));

        for chunk in [vec![0x11u8; 100], vec![0x22u8; 100]] {
            timed(write_frame(
                &mut raw,
                &MuxFrame::Data {
                    stream_id: 1,
                    payload: chunk.into(),
                },
                0,
                WireVersion::V3,
            ))
            .await
            .unwrap();
        }
        // Consume the first chunk and part of the second: bytes remain queued,
        // so no window update is due yet.
        let mut got = [0u8; 150];
        timed(s1.read_exact(&mut got)).await.unwrap();
        assert!(got[..100].iter().all(|b| *b == 0x11));
        assert!(got[100..].iter().all(|b| *b == 0x22));
        assert!(
            timeout(
                Duration::from_millis(100),
                read_frame(&mut raw, &mut rbuf, WireVersion::V3)
            )
            .await
            .is_err(),
            "window update sent while received bytes were still queued"
        );
        let mut rest = [0u8; 50];
        timed(s1.read_exact(&mut rest)).await.unwrap();
        assert!(rest.iter().all(|b| *b == 0x22));
        match timed(read_frame(&mut raw, &mut rbuf, WireVersion::V3))
            .await
            .unwrap()
            .unwrap()
        {
            MuxFrame::WindowUpdate {
                stream_id: 1,
                bytes,
            } => assert_eq!(bytes, 200),
            other => panic!("expected window update for consumed bytes, got {other:?}"),
        }
        drop(s1);
        timed(write_frame(&mut raw, &MuxFrame::GoAway, 0, WireVersion::V3))
            .await
            .unwrap();
        timed(srv).await.unwrap().unwrap();
    }
}
