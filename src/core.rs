use crate::{
    wire::{self, Ack, Frame, WireVersion, CHUNK, WINDOW},
    MutexExt as _,
};
use anyhow::{ensure, Result};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngExt;
use std::{
    collections::{BTreeMap, VecDeque},
    future::poll_fn,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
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
    /// Wire version pinned for this carrier at handshake time.
    pub wire_version: WireVersion,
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
            wire_version: WireVersion::V3,
        }
    }
}

#[derive(Clone)]
pub struct Segment {
    pub offset: u64,
    pub data: Vec<u8>,
}
// Internal storage can trim acknowledged prefixes without moving the remaining bytes.
struct StoredSegment {
    offset: u64,
    data: Bytes,
}

pub struct SendLog {
    pub end: u64,
    pub ack: Ack,
    pub fin: bool,
    window_bytes: usize,
    segments: VecDeque<StoredSegment>,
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

struct SendSlice {
    offset: u64,
    payload: Bytes,
    fin: bool,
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
        self.append_bytes(Bytes::copy_from_slice(data))
    }

    /// Append an owned payload without copying it into the send log.
    pub fn append_bytes(&mut self, data: Bytes) -> Result<()> {
        ensure!(
            !self.fin && data.len() <= self.room(),
            "send window exceeded or stream closed"
        );
        let end = self
            .end
            .checked_add(data.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("offset overflow"))?;
        if !data.is_empty() {
            self.segments.push_back(StoredSegment {
                offset: self.end,
                data,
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
                s.data = s.data.slice((ack.next - s.offset) as usize..);
                s.offset = ack.next;
            }
        }
        Ok(())
    }
    fn has_frame_at(&self, cursor: u64, fin_sent: bool) -> bool {
        let cursor = cursor.max(self.ack.next);
        // Appends are contiguous; ACKs only remove a prefix.
        cursor < self.end || (self.fin && !self.ack.fin && !fin_sent && cursor == self.end)
    }

    pub fn frame_at(&self, cursor: u64, fin_sent: bool) -> Option<Frame> {
        // The stored segment is already an immutable shared slice, so the
        // frame shares it instead of copying the payload out.
        self.slice_at(cursor, fin_sent).map(|s| Frame::Data {
            offset: s.offset,
            payload: s.payload,
            fin: s.fin,
        })
    }
    fn slice_at(&self, cursor: u64, fin_sent: bool) -> Option<SendSlice> {
        let cursor = cursor.max(self.ack.next);
        let index = self
            .segments
            .partition_point(|s| s.offset + s.data.len() as u64 <= cursor);
        if let Some(s) = self.segments.get(index) {
            let end = s.offset + s.data.len() as u64;
            if cursor >= s.offset && cursor < end {
                let start = (cursor - s.offset) as usize;
                let len = CHUNK.min(s.data.len() - start);
                return Some(SendSlice {
                    offset: cursor,
                    payload: s.data.slice(start..start + len),
                    fin: false,
                });
            }
        }
        if self.fin && !self.ack.fin && !fin_sent && cursor == self.end {
            Some(SendSlice {
                offset: self.end,
                payload: Bytes::new(),
                fin: true,
            })
        } else {
            None
        }
    }
}
pub struct WriteChunk {
    pub end: u64,
    pub data: Bytes,
    pub fin: bool,
}
/// Cap on disjoint out-of-order fragments held for reassembly. Bounds the
/// per-insert bookkeeping an authenticated peer can force with tiny pieces;
/// the receive window separately bounds total buffered bytes.
const MAX_PENDING_FRAGMENTS: usize = 8192;

pub struct Receiver {
    pub accepted: u64,
    pub delivered: Ack,
    window_bytes: usize,
    fin: Option<u64>,
    fin_queued: bool,
    pending: BTreeMap<u64, Bytes>,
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

    pub fn insert(
        &mut self,
        offset: u64,
        bytes: impl Into<Bytes>,
        fin: bool,
    ) -> Result<Vec<WriteChunk>> {
        let mut out = Vec::new();
        self.insert_into(offset, bytes, fin, &mut out)?;
        Ok(out)
    }

    /// Insert a segment and append ready chunks to `out`. Callers that reuse
    /// `out` (the delivery path) avoid a heap allocation per DATA frame.
    pub fn insert_into(
        &mut self,
        offset: u64,
        bytes: impl Into<Bytes>,
        fin: bool,
        out: &mut Vec<WriteChunk>,
    ) -> Result<()> {
        let bytes = bytes.into();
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
            // Pending fragments are disjoint and sorted, so the last one has
            // the greatest end; no need to scan them all.
            ensure!(
                self.pending
                    .last_key_value()
                    .is_none_or(|(&s, b)| s + b.len() as u64 <= end),
                "FIN precedes pending bytes"
            );
        }
        // Fast path: in-order segment with nothing out of order waiting; no
        // gap bookkeeping or drain simulation needed.
        if offset == self.accepted && self.pending.is_empty() {
            if fin {
                self.fin = Some(end);
            }
            if !bytes.is_empty() {
                self.accepted = end;
                out.push(WriteChunk {
                    end,
                    data: bytes,
                    fin: false,
                });
            }
            if self.fin == Some(self.accepted) && !self.fin_queued {
                self.fin_queued = true;
                out.push(WriteChunk {
                    end: self.accepted,
                    data: Bytes::new(),
                    fin: true,
                });
            }
            return Ok(());
        }
        // Compute the parts of this segment not already pending, checking
        // overlapping retransmissions for conflicts, without mutating any
        // state. Only fragments overlapping [start, end) are examined --
        // located via the ordered map in O(log n + overlaps) -- so a small
        // segment costs the same however many unrelated fragments are
        // pending. (The previous implementation rescanned and re-copied
        // against every pending fragment on each insert: quadratic in the
        // fragment count, which an authenticated peer could drive to the
        // 8192 cap with tiny out-of-order pieces.)
        let mut gaps: Vec<(u64, Bytes)> = Vec::new();
        if end > self.accepted {
            let skip = self.accepted.saturating_sub(offset) as usize;
            let start = offset + skip as u64;
            let mut cursor = start;
            // First fragment that could overlap: the one starting at or
            // before `start`, if any, then those starting before `end`.
            let first = self
                .pending
                .range(..=start)
                .next_back()
                .map_or(start, |(&s, _)| s);
            for (&s, b) in self.pending.range(first..end) {
                let e = s + b.len() as u64;
                if e <= start {
                    continue;
                }
                let lo = start.max(s);
                let hi = end.min(e);
                ensure!(
                    bytes[(lo - offset) as usize..(hi - offset) as usize]
                        == b[(lo - s) as usize..(hi - s) as usize],
                    "conflicting retransmission"
                );
                if cursor < s {
                    gaps.push((
                        cursor,
                        bytes.slice((cursor - offset) as usize..(s - offset) as usize),
                    ));
                }
                cursor = cursor.max(hi);
            }
            if cursor < end {
                // Share the unacknowledged tail of the segment; slicing is
                // O(1) and never copies the payload.
                let tail = if cursor == offset {
                    bytes
                } else {
                    bytes.slice((cursor - offset) as usize..)
                };
                gaps.push((cursor, tail));
            }
        }
        // Fragment cap is checked before inserting, so a rejected segment
        // leaves pending/fin exactly as they were instead of partially
        // applying and relying on the caller to tear the session down. The
        // cap applies to fragments retained after this insert drains: a
        // segment filling the head gap must be accepted even at the cap,
        // or a full receiver could never make progress again. Simulate the
        // drain over the new gaps and the contiguous pending chain.
        let mut drain_cursor = self.accepted;
        let mut drained = 0usize;
        let mut gap_iter = gaps.iter().peekable();
        loop {
            if let Some(&&(s, ref b)) = gap_iter.peek() {
                if s == drain_cursor {
                    drain_cursor += b.len() as u64;
                    drained += 1;
                    gap_iter.next();
                    continue;
                }
            }
            match self.pending.get(&drain_cursor) {
                Some(b) => {
                    drain_cursor += b.len() as u64;
                    drained += 1;
                }
                None => break,
            }
        }
        ensure!(
            self.pending.len() + gaps.len() - drained <= MAX_PENDING_FRAGMENTS,
            "too many out-of-order fragments"
        );
        // All validation passed; only now mutate.
        if fin {
            self.fin = Some(end);
        }
        for (s, b) in gaps {
            self.pending.insert(s, b);
        }
        while let Some(data) = self.pending.remove(&self.accepted) {
            self.accepted += data.len() as u64;
            out.push(WriteChunk {
                end: self.accepted,
                data,
                fin: false,
            });
        }
        if self.fin == Some(self.accepted) && !self.fin_queued {
            self.fin_queued = true;
            out.push(WriteChunk {
                end: self.accepted,
                data: Bytes::new(),
                fin: true,
            });
        }
        Ok(())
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
    // A failure forbids new paths immediately, while existing IO may drain until
    // this shared deadline. Cancellation is the final, destructive phase.
    failure: CancellationToken,
    failure_deadline: std::sync::Mutex<Option<TokioInstant>>,
    failure_timeout: Duration,
    carrier_started: AtomicBool,
    write_failed: AtomicBool,
    local_error_set: AtomicBool,
    remote_error: AtomicBool,
    reader_done: CancellationToken,
    delivery_order: Mutex<Vec<WriteChunk>>,
    inbound: mpsc::Sender<WriteChunk>,
    // Carrier clones must retain admission accounting after local IO tasks exit.
    _reservation: Option<Arc<crate::resources::Reservation>>,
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
        Self::start_inner(local, cfg, None)
    }

    pub fn start_with_config_and_reservation<T>(
        local: T,
        cfg: CoreConfig,
        reservation: Arc<crate::resources::Reservation>,
    ) -> Arc<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start_inner(local, cfg, Some(reservation))
    }

    fn start_inner<T>(
        local: T,
        cfg: CoreConfig,
        reservation: Option<Arc<crate::resources::Reservation>>,
    ) -> Arc<Self>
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
            failure: CancellationToken::new(),
            failure_deadline: std::sync::Mutex::new(None),
            failure_timeout: cfg.path_timeout,
            carrier_started: AtomicBool::new(false),
            write_failed: AtomicBool::new(false),
            local_error_set: AtomicBool::new(false),
            remote_error: AtomicBool::new(false),
            reader_done: CancellationToken::new(),
            delivery_order: Mutex::new(Vec::new()),
            inbound: tx,
            _reservation: reservation,
        });
        // Weak ownership keeps healthy sessions unchanged. Once failed, this
        // watchdog bounds local IO even without a carrier or controller.
        let weak = Arc::downgrade(&peer);
        let failure = peer.failure.clone();
        let cancel = peer.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = failure.cancelled() => {}
            }
            let Some(peer) = weak.upgrade() else { return };
            let deadline = peer.failure_deadline().unwrap();
            loop {
                let notified = peer.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if peer.carrier_started.load(Ordering::Acquire)
                    && peer.carrier_count.load(Ordering::Acquire) == 0
                    && !peer.remote_error.load(Ordering::Acquire)
                {
                    peer.cancel.cancel();
                    return;
                }
                tokio::select! {
                    _ = peer.cancel.cancelled() => return,
                    _ = tokio::time::sleep_until(deadline) => {
                        peer.cancel.cancel();
                        return;
                    }
                    _ = &mut notified => {}
                }
            }
        });
        let p = peer.clone();
        tokio::spawn(async move {
            let mut writer = writer;
            loop {
                let item = tokio::select! {_=p.cancel.cancelled()=>break,item=rx.recv()=>item};
                let Some(chunk) = item else { break };
                if !chunk.data.is_empty() {
                    let written = tokio::select! {
                        biased;
                        _ = p.cancel.cancelled() => break,
                        result = writer.write_all(&chunk.data) => result,
                    };
                    if let Err(error) = written {
                        p.record_local_failure(error.to_string(), true).await;
                        break;
                    }
                }
                if chunk.fin {
                    let shutdown = tokio::select! {
                        biased;
                        _ = p.cancel.cancelled() => break,
                        result = writer.shutdown() => result,
                    };
                    if let Err(error) = shutdown {
                        p.record_local_failure(error.to_string(), true).await;
                        break;
                    }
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
            let _done = p.reader_done.clone().drop_guard();
            let mut reader = reader;
            let mut buf = BytesMut::with_capacity(CHUNK);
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
                let amount = room.min(CHUNK);
                buf.clear();
                buf.reserve(amount);
                let read = {
                    let mut limited = (&mut buf).limit(amount);
                    tokio::select! {
                        _ = p.cancel.cancelled() => break,
                        result = reader.read_buf(&mut limited) => result,
                    }
                };
                match read {
                    Ok(0) => {
                        p.send.lock().await.finish();
                        p.notify.notify_waiters();
                        break;
                    }
                    Ok(n) => {
                        // A full chunk hands its allocation straight to the
                        // send log; short reads copy out so a small payload
                        // does not pin the rest of the 64 KiB scratch buffer.
                        let chunk = if n == CHUNK {
                            buf.split().freeze()
                        } else {
                            Bytes::copy_from_slice(&buf[..n])
                        };
                        if p.send.lock().await.append_bytes(chunk).is_err() {
                            break;
                        }
                        p.notify.notify_waiters();
                    }
                    Err(e) => {
                        p.record_local_failure(e.to_string(), false).await;
                        break;
                    }
                }
            }
        });
        peer
    }

    fn begin_failure(&self) {
        let mut deadline = self.failure_deadline.lock_unpoisoned();
        deadline.get_or_insert_with(|| TokioInstant::now() + self.failure_timeout);
        self.failure.cancel();
        self.notify.notify_waiters();
    }

    async fn record_local_failure(&self, error: String, write_failed: bool) {
        if write_failed {
            self.write_failed.store(true, Ordering::Release);
        }
        self.local_error.lock().await.get_or_insert(error);
        self.local_error_set.store(true, Ordering::Release);
        self.begin_failure();
    }

    fn has_local_error(&self) -> bool {
        self.local_error_set.load(Ordering::Acquire)
    }

    pub fn has_failed(&self) -> bool {
        self.failure.is_cancelled()
    }

    pub async fn failure_started(&self) {
        self.failure.cancelled().await;
    }

    fn failure_deadline(&self) -> Option<TokioInstant> {
        *self.failure_deadline.lock_unpoisoned()
    }

    async fn drain_delivered(&self, target: Ack) {
        // Snapshot the accepted prefix at ERROR: another carrier must not extend
        // this wait. FIN also waits for local shutdown, not just the last byte.
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let delivered = self.received_ack().await;
            if (delivered.next >= target.next && (!target.fin || delivered.fin))
                || self.write_failed.load(Ordering::Acquire)
                || self.inbound.is_closed()
            {
                return;
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = &mut notified => {}
            }
        }
    }

    pub async fn failed_without_carrier(&self) -> bool {
        self.has_failed()
            && self.carrier_started.load(Ordering::Acquire)
            && !self.remote_error.load(Ordering::Acquire)
            && self.carrier_count.load(Ordering::Acquire) == 0
    }

    pub async fn is_finished(&self) -> bool {
        self.send.lock().await.ack.fin && self.recv.lock().await.delivered.fin
    }

    pub async fn deliver(&self, offset: u64, payload: impl Into<Bytes>, fin: bool) -> Result<()> {
        // Keep acceptance and enqueue order identical across carrier replays.
        // The writer needs recv to report progress, so do not hold recv while
        // awaiting queue capacity.
        let mut delivery = self.delivery_order.lock().await;
        let mut chunks = std::mem::take(&mut *delivery);
        chunks.clear();
        let result = async {
            {
                let mut recv = self.recv.lock().await;
                if self.write_failed.load(Ordering::Acquire)
                    || self.remote_error.load(Ordering::Acquire)
                {
                    return Ok(());
                }
                recv.insert_into(offset, payload, fin, &mut chunks)?;
            }
            for c in chunks.drain(..) {
                let sent = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => return Ok(()),
                    sent = self.inbound.send(c) => sent,
                };
                if sent.is_err() {
                    // A failed writer closes its queue. Keep reading carrier ACKs
                    // while the reverse response drains, without acknowledging DATA.
                    if self.write_failed.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    anyhow::bail!("local socket writer stopped");
                }
            }
            Ok(())
        }
        .await;
        chunks.clear();
        *delivery = chunks;
        result
    }
    pub async fn received_ack(&self) -> Ack {
        self.recv.lock().await.delivered
    }
    pub async fn apply_ack(&self, ack: Ack) -> Result<Ack> {
        let updated = {
            let mut send = self.send.lock().await;
            send.acknowledge(ack)?;
            send.ack
        };
        self.notify.notify_waiters();
        Ok(updated)
    }
}

pub type BoxIo = Box<dyn AsyncIo>;
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

const DIRECT_COPY_BUF: usize = 64 * 1024;
/// Direct relays start with a small copy buffer so short request/response
/// sessions do not allocate and zero 64 KiB per direction; the buffer grows
/// to `DIRECT_COPY_BUF` only after a read fills it.
const DIRECT_COPY_BUF_INITIAL: usize = 8 * 1024;
const DIRECT_FLUSH_THRESHOLD: usize = 256 * 1024;
const MAX_DATA_BATCH: usize = 4;
const ACK_COALESCE_BYTES: u64 = 256 * 1024;
const ACK_MAX_DELAY: Duration = Duration::from_millis(50);
const CANCEL_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

/// Grow a direct-relay copy buffer after a read that filled it completely,
/// doubling up to `DIRECT_COPY_BUF`. Short sessions never reach the cap.
fn grow_direct_copy_buf(buf: &mut Vec<u8>, read: usize) {
    if read == buf.len() && buf.len() < DIRECT_COPY_BUF {
        let next = (buf.len() * 2).min(DIRECT_COPY_BUF);
        buf.resize(next, 0);
    }
}

enum CopyReadOutcome {
    Data(usize),
    Eof,
    ReadErr(std::io::Error),
    FlushErr(std::io::Error),
}

async fn read_or_flush_ready<R, W>(
    rd: &mut R,
    wr: &mut W,
    buf: &mut [u8],
    unflushed: &mut usize,
) -> CopyReadOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    debug_assert!(!buf.is_empty());
    poll_fn(|cx| {
        if *unflushed >= DIRECT_FLUSH_THRESHOLD {
            match Pin::new(&mut *wr).poll_flush(cx) {
                Poll::Ready(Ok(())) => *unflushed = 0,
                Poll::Ready(Err(err)) => return Poll::Ready(CopyReadOutcome::FlushErr(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *rd).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    Poll::Ready(CopyReadOutcome::Eof)
                } else {
                    Poll::Ready(CopyReadOutcome::Data(n))
                }
            }
            Poll::Ready(Err(err)) => Poll::Ready(CopyReadOutcome::ReadErr(err)),
            Poll::Pending => {
                if *unflushed > 0 {
                    match Pin::new(&mut *wr).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            *unflushed = 0;
                            Poll::Pending
                        }
                        Poll::Ready(Err(err)) => Poll::Ready(CopyReadOutcome::FlushErr(err)),
                        Poll::Pending => Poll::Pending,
                    }
                } else {
                    Poll::Pending
                }
            }
        }
    })
    .await
}

async fn shutdown_guarded<W: AsyncWrite + Unpin>(wr: &mut W, stop: &CancellationToken) {
    tokio::select! {
        biased;
        _ = stop.cancelled() => {}
        _ = wr.shutdown() => {}
    }
}

pub async fn relay_direct_quic<S>(
    local: S,
    mut quic_send: quinn::SendStream,
    mut quic_recv: quinn::RecvStream,
    counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    cancel: Option<CancellationToken>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let stop = match cancel {
        Some(token) => token.child_token(),
        None => CancellationToken::new(),
    };
    let sent_counter = counters.as_ref().map(|(s, _)| s.clone());
    let delivered_counter = counters.as_ref().map(|(_, d)| d.clone());

    let stop_c2s = stop.clone();
    let c2s = async move {
        let mut buf = vec![0u8; DIRECT_COPY_BUF_INITIAL];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_c2s.cancelled() => {
                    let _ = quic_send.reset(0u32.into());
                    return Ok::<_, anyhow::Error>(());
                }
                res = local_read.read(&mut buf) => match res {
                    Ok(n) => n,
                    Err(err) => {
                        stop_c2s.cancel();
                        let _ = quic_send.reset(0u32.into());
                        return Err(err.into());
                    }
                },
            };
            if n == 0 {
                if quic_send.finish().is_ok() {
                    tokio::select! {
                        biased;
                        _ = stop_c2s.cancelled() => {}
                        _ = quic_send.stopped() => {}
                    }
                }
                return Ok(());
            }
            grow_direct_copy_buf(&mut buf, n);
            tokio::select! {
                biased;
                _ = stop_c2s.cancelled() => {
                    let _ = quic_send.reset(0u32.into());
                    return Ok(());
                }
                res = quic_send.write_all(&buf[..n]) => {
                    match res {
                        Ok(()) => {}
                        // Peer stopped reading this send half (e.g. early HTTP error + close);
                        // leave `stop` uncancelled so the reverse direction drains cleanly.
                        Err(quinn::WriteError::Stopped(_) | quinn::WriteError::ClosedStream) => {
                            return Ok(());
                        }
                        Err(err) => {
                            stop_c2s.cancel();
                            let _ = quic_send.reset(0u32.into());
                            return Err(err.into());
                        }
                    }
                }
            }
            if let Some(counter) = &sent_counter {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    };

    let stop_s2c = stop.clone();
    let s2c = async move {
        let mut buf = vec![0u8; DIRECT_COPY_BUF_INITIAL];
        let mut unflushed = 0usize;
        loop {
            let outcome = tokio::select! {
                biased;
                _ = stop_s2c.cancelled() => {
                    let _ = quic_recv.stop(0u32.into());
                    return Ok::<_, anyhow::Error>(());
                }
                outcome = read_or_flush_ready(
                    &mut quic_recv,
                    &mut local_write,
                    &mut buf,
                    &mut unflushed,
                ) => outcome,
            };
            let n = match outcome {
                CopyReadOutcome::Data(n) => n,
                CopyReadOutcome::Eof => {
                    if unflushed > 0 {
                        tokio::select! {
                            biased;
                            _ = stop_s2c.cancelled() => {
                                let _ = quic_recv.stop(0u32.into());
                                return Ok(());
                            }
                            res = local_write.flush() => {
                                if let Err(err) = res {
                                    let _ = quic_recv.stop(0u32.into());
                                    return Err(err.into());
                                }
                            }
                        }
                    }
                    shutdown_guarded(&mut local_write, &stop_s2c).await;
                    return Ok(());
                }
                CopyReadOutcome::ReadErr(err) => {
                    stop_s2c.cancel();
                    let _ = timeout(CANCEL_SHUTDOWN_TIMEOUT, local_write.shutdown()).await;
                    return Err(err.into());
                }
                CopyReadOutcome::FlushErr(err) => {
                    // Local write half failed (e.g. target closed after sending an early
                    // response): stop only this QUIC receive half so the reverse direction
                    // finishes sending any in-flight response.
                    let _ = quic_recv.stop(0u32.into());
                    return Err(err.into());
                }
            };
            grow_direct_copy_buf(&mut buf, n);
            tokio::select! {
                biased;
                _ = stop_s2c.cancelled() => {
                    let _ = quic_recv.stop(0u32.into());
                    return Ok(());
                }
                res = local_write.write_all(&buf[..n]) => {
                    if let Err(err) = res {
                        // Local write half failed (e.g. target closed after sending an early
                        // response): stop only this QUIC receive half so the reverse direction
                        // finishes sending any in-flight response.
                        let _ = quic_recv.stop(0u32.into());
                        return Err(err.into());
                    }
                }
            }
            unflushed = unflushed.saturating_add(n);
            if let Some(counter) = &delivered_counter {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    };

    let (r1, r2) = tokio::join!(c2s, s2c);
    r1?;
    r2?;
    Ok(())
}

async fn copy_stream_half<R, W>(
    mut rd: R,
    mut wr: W,
    counter: Option<Arc<AtomicU64>>,
    stop: CancellationToken,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; DIRECT_COPY_BUF_INITIAL];
    let mut unflushed = 0usize;
    loop {
        let outcome = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            outcome = read_or_flush_ready(&mut rd, &mut wr, &mut buf, &mut unflushed) => outcome,
        };
        let n = match outcome {
            CopyReadOutcome::Data(n) => n,
            CopyReadOutcome::Eof => {
                if unflushed > 0 {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        res = wr.flush() => {
                            if let Err(err) = res {
                                shutdown_guarded(&mut wr, &stop).await;
                                return Err(err.into());
                            }
                        }
                    }
                }
                shutdown_guarded(&mut wr, &stop).await;
                return Ok(());
            }
            CopyReadOutcome::ReadErr(err) => {
                stop.cancel();
                let _ = timeout(CANCEL_SHUTDOWN_TIMEOUT, wr.shutdown()).await;
                return Err(err.into());
            }
            CopyReadOutcome::FlushErr(err) => {
                // Half-direction write failure: close only this write half without
                // cancelling `stop` so the reverse direction drains cleanly to EOF.
                shutdown_guarded(&mut wr, &stop).await;
                return Err(err.into());
            }
        };
        grow_direct_copy_buf(&mut buf, n);
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = wr.write_all(&buf[..n]) => {
                if let Err(err) = res {
                    // Half-direction write failure: close only this write half without
                    // cancelling `stop` so the reverse direction drains cleanly to EOF.
                    shutdown_guarded(&mut wr, &stop).await;
                    return Err(err.into());
                }
            }
        }
        unflushed = unflushed.saturating_add(n);
        if let Some(counter) = &counter {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

pub async fn relay_direct_streams<A, B>(
    local: A,
    remote: B,
    counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
    cancel: Option<CancellationToken>,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (local_read, local_write) = tokio::io::split(local);
    let (remote_read, remote_write) = tokio::io::split(remote);
    let stop = match cancel {
        Some(token) => token.child_token(),
        None => CancellationToken::new(),
    };
    let sent_counter = counters.as_ref().map(|(s, _)| s.clone());
    let delivered_counter = counters.as_ref().map(|(_, d)| d.clone());

    let c2s = copy_stream_half(local_read, remote_write, sent_counter, stop.clone());
    let s2c = copy_stream_half(remote_read, local_write, delivered_counter, stop);

    let (r1, r2) = tokio::join!(c2s, s2c);
    r1?;
    r2?;
    Ok(())
}

pub async fn run_carrier(
    io: BoxIo,
    peer: Arc<Peer>,
    path_id: u64,
    commands: mpsc::Receiver<Frame>,
) -> Result<()> {
    run_carrier_with_config(io, peer, path_id, commands, CoreConfig::default()).await
}

fn should_pad_frame(frame: &Frame) -> bool {
    match frame {
        Frame::Data { payload, .. } => payload.len() < 512,
        Frame::Ack(_) | Frame::Padding(_) => false,
        _ => true,
    }
}

async fn flush_encoded<W: AsyncWrite + Unpin>(
    wr: &mut W,
    buf: &[u8],
    cfg: CoreConfig,
) -> Result<()> {
    let write = async {
        wr.write_all(buf).await?;
        wr.flush().await?;
        Ok(())
    };
    if cfg.write_timeout.is_zero() {
        write.await
    } else {
        timeout(cfg.write_timeout, write)
            .await
            .map_err(|_| anyhow::anyhow!("carrier write timeout"))?
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    buf: &mut Vec<u8>,
    frame: &Frame,
    cfg: CoreConfig,
) -> Result<()> {
    buf.clear();
    let pad = if should_pad_frame(frame) {
        cfg.padding_max_bytes
    } else {
        0
    };
    wire::append_frame_versioned(buf, frame, pad, cfg.wire_version)?;
    flush_encoded(wr, buf, cfg).await
}

async fn finish_carrier<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rd: &mut R,
    wr: &mut W,
    deadline: TokioInstant,
) {
    // Keep the receive half alive until the remote consumes terminal records.
    // Dropping QUIC receive early sends STOP_SENDING and can interrupt its writer
    // before it reads ERROR. Use the remaining failure deadline so a delayed
    // terminal record has time to be retransmitted before STOP_SENDING.
    let _ = tokio::time::timeout_at(deadline, async {
        wr.shutdown().await?;
        let mut drain = [0; 1024];
        while rd.read(&mut drain).await? != 0 {}
        Ok::<_, std::io::Error>(())
    })
    .await;
}

fn drain_retired_carrier<R, W>(mut rd: R, mut wr: W)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Transport shutdown may wait for a peer's final records. Own no Peer or
    // reservation here so retiring a carrier still releases its logical load.
    let deadline = TokioInstant::now() + CANCEL_SHUTDOWN_TIMEOUT;
    tokio::spawn(async move {
        finish_carrier(&mut rd, &mut wr, deadline).await;
    });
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
        rand::rng().random_range(min_ns..=max_ns)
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
    commands: mpsc::Receiver<Frame>,
    cfg: CoreConfig,
) -> Result<()> {
    ensure!(!cfg.heartbeat.is_zero(), "heartbeat must be nonzero");
    ensure!(
        cfg.path_timeout > cfg.heartbeat,
        "path_timeout must exceed heartbeat"
    );

    peer.carrier_count.fetch_add(1, Ordering::AcqRel);
    peer.carrier_started.store(true, Ordering::Release);
    let _guard = CarrierGuard {
        peer: peer.clone(),
        path_id,
    };
    let running = run_carrier_inner(io, peer.clone(), path_id, commands, cfg);
    tokio::pin!(running);
    tokio::select! {
        biased;
        _ = async {
            peer.failure_started().await;
            tokio::time::sleep_until(peer.failure_deadline().unwrap()).await;
        } => {
            peer.cancel.cancel();
            if let Some(error) = peer.local_error.lock().await.clone() {
                anyhow::bail!("{error}");
            }
            anyhow::bail!("session failure drain timeout");
        }
        result = &mut running => result,
        _ = peer.cancel.cancelled() => {
            // A blocked sibling carrier must release its owner promptly. Give
            // successful terminal writes their existing QUIC shutdown grace.
            let grace = TokioInstant::now() + CANCEL_SHUTDOWN_TIMEOUT;
            let deadline = peer.failure_deadline().map_or(grace, |at| at.min(grace));
            match tokio::time::timeout_at(deadline, &mut running).await {
                Ok(result) => result,
                Err(_) if peer.has_failed() => anyhow::bail!("session failed"),
                Err(_) => Ok(()),
            }
        }
    }
}

async fn run_carrier_inner(
    io: BoxIo,
    peer: Arc<Peer>,
    path_id: u64,
    mut commands: mpsc::Receiver<Frame>,
    cfg: CoreConfig,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut frame_reader = wire::FrameReader::new(cfg.wire_version);
    let mut ack = peer.send.lock().await.ack;
    let mut cursor = ack.next;
    let mut fin_sent = false;
    let mut last_ack = Ack::default();
    let mut unacked_since: Option<Instant> = None;
    let ack_threshold = (cfg.window_bytes as u64 / 4).clamp(1, ACK_COALESCE_BYTES);
    let ack_max_delay = (cfg.heartbeat / 4).min(ACK_MAX_DELAY);
    let mut last_ack_progress = Instant::now();
    let mut last_ack_next = ack.next;
    let mut was_active = peer.active.load(Ordering::Acquire) == path_id;
    let mut path_last_recv = Instant::now();
    // Reused across loop iterations: frame encoding and batch selection run on
    // every turn, so avoid reallocating these buffers per batch.
    let mut write_buf = Vec::new();
    let mut batch = Vec::with_capacity(MAX_DATA_BATCH);
    let heartbeat = sleep(next_heartbeat_delay(cfg));
    tokio::pin!(heartbeat);

    loop {
        // Register before inspecting peer state so send/ack/activation updates
        // arriving before `select!` cannot lose their wakeup until heartbeat.
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if peer.remote_error.load(Ordering::Acquire) {
            tokio::select! {
                _ = peer.cancel.cancelled() => return Ok(()),
                _ = &mut notified => {}
            }
            continue;
        }
        // Reserve part of the same deadline for reporting ERROR. Reader/ACK
        // draining continues in the frame-reading loop below.
        let report_at = peer
            .failure_deadline()
            .map(|deadline| deadline - (peer.failure_timeout / 4).min(CANCEL_SHUTDOWN_TIMEOUT));
        let is_active = peer.active.load(Ordering::Acquire) == path_id;
        let mut has_more_send = false;
        {
            let send = peer.send.lock().await;
            if is_active && !was_active {
                ack = send.ack;
                cursor = ack.next;
                fin_sent = false;
                last_ack_progress = Instant::now();
            }
            // Reset the idle clock before selecting new data or FIN advances the cursor.
            if cursor == ack.next && !(fin_sent && send.fin && !ack.fin) {
                last_ack_progress = Instant::now();
            }
            if is_active {
                batch.clear();
                for _ in 0..MAX_DATA_BATCH {
                    let Some(frame) = send.slice_at(cursor, fin_sent) else {
                        break;
                    };
                    cursor = frame.offset + frame.payload.len() as u64;
                    fin_sent |= frame.fin;
                    batch.push(frame);
                }
                if batch.len() == MAX_DATA_BATCH {
                    has_more_send = send.has_frame_at(cursor, fin_sent);
                }
            }
        }
        was_active = is_active;

        if is_active {
            if peer.has_local_error() {
                let local_error = peer.local_error.lock().await.clone();
                if let Some(err) = local_error {
                    let send_drained = {
                        let send = peer.send.lock().await;
                        peer.reader_done.is_cancelled()
                            && send.ack.next == send.end
                            && (!send.fin || send.ack.fin)
                    };
                    if send_drained || report_at.is_some_and(|at| TokioInstant::now() >= at) {
                        if let Err(error) =
                            write_frame(&mut wr, &mut write_buf, &Frame::Error(err.clone()), cfg)
                                .await
                        {
                            peer.cancel.cancel();
                            return Err(error);
                        }
                        finish_carrier(&mut rd, &mut wr, peer.failure_deadline().unwrap()).await;
                        peer.cancel.cancel();
                        anyhow::bail!("{err}");
                    }
                }
            }

            let recv_ack = peer.received_ack().await;
            let ack_changed = recv_ack.next != last_ack.next || recv_ack.fin != last_ack.fin;
            let ack_overdue = if ack_changed {
                let since = *unacked_since.get_or_insert_with(Instant::now);
                since.elapsed() >= ack_max_delay
            } else {
                unacked_since = None;
                false
            };
            let should_send_ack = ack_changed
                && (recv_ack.fin != last_ack.fin
                    || recv_ack.next.saturating_sub(last_ack.next) >= ack_threshold
                    || ack_overdue
                    || !has_more_send);
            write_buf.clear();
            for frame in batch.drain(..) {
                let pad = if frame.payload.len() < 512 {
                    cfg.padding_max_bytes
                } else {
                    0
                };
                wire::append_data_record(
                    &mut write_buf,
                    frame.offset,
                    &frame.payload,
                    frame.fin,
                    pad,
                    cfg.wire_version,
                )?;
            }
            if should_send_ack {
                wire::append_frame_versioned(
                    &mut write_buf,
                    &Frame::Ack(recv_ack),
                    0,
                    cfg.wire_version,
                )?;
                last_ack = recv_ack;
                unacked_since = None;
            }

            if !write_buf.is_empty() {
                flush_encoded(&mut wr, &write_buf, cfg).await?;
            }
        }
        tokio::select! {
         biased;
         _ = peer.cancel.cancelled() => return Ok(()),
         _ = async {
             if let Some(at) = report_at {
                 tokio::time::sleep_until(at).await;
             } else {
                 std::future::pending::<()>().await;
             }
         }, if is_active => {},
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
                 write_frame(&mut wr, &mut write_buf, &Frame::Ping(path_id), cfg).await?;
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
                     ack = peer.apply_ack(received).await?;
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
                 Some(Frame::Ping(n)) => write_frame(&mut wr, &mut write_buf, &Frame::Pong(n), cfg).await?,
                 Some(Frame::Pong(_)) | Some(Frame::Ready(_)) => {},
                 Some(Frame::Padding(_)) => {},
                 Some(Frame::Close) => {
                     // CLOSE retires this path, not necessarily the resumable
                     // session. Half-close and drain without retaining Peer
                     // state or interpreting subsequent protocol frames.
                     drain_retired_carrier(rd, wr);
                     return Ok(());
                 },
                 None => return Ok(()),
                 Some(Frame::Error(e)) => {
                     let target = {
                         let recv = peer.recv.lock().await;
                         peer.remote_error.store(true, Ordering::Release);
                         Ack { next: recv.accepted, fin: recv.fin_queued }
                     };
                     peer.begin_failure();
                     peer.drain_delivered(target).await;
                     peer.cancel.cancel();
                     anyhow::bail!("peer error: {e}");
                 },
                 Some(other) => anyhow::bail!("unexpected carrier frame: {}", frame_name(&other)),
             }
         },
         command = commands.recv() => match command {
             Some(Frame::Close) => {
                 // The controller can observe delivered FIN before this carrier's
                 // next scheduling turn. Flush its ACK before retiring the path,
                 // otherwise the remote retains a completed session until idle expiry.
                 let final_ack = peer.received_ack().await;
                 if final_ack.next != last_ack.next || final_ack.fin != last_ack.fin {
                     write_frame(&mut wr, &mut write_buf, &Frame::Ack(final_ack), cfg).await?;
                 }
                 write_frame(&mut wr, &mut write_buf, &Frame::Close, cfg).await?;
                 // Preserve the receive half while terminal transport writes
                 // drain, without retaining session state or its reservation.
                 drain_retired_carrier(rd, wr);
                 return Ok(());
             },
             None => {
                 let _ = write_frame(&mut wr, &mut write_buf, &Frame::Close, cfg).await;
                 return Ok(());
             },
             Some(Frame::Activate { path_id: id }) => {
                 write_frame(&mut wr, &mut write_buf, &Frame::Activate { path_id: id }, cfg).await?;
             },
             Some(f) => write_frame(&mut wr, &mut write_buf, &f, cfg).await?,
         },
         _ = tokio::task::yield_now(), if has_more_send => {},
         _ = &mut notified, if !has_more_send => {}
        }
    }
}
struct CarrierGuard {
    peer: Arc<Peer>,
    path_id: u64,
}
impl Drop for CarrierGuard {
    fn drop(&mut self) {
        let remaining = self.peer.carrier_count.fetch_sub(1, Ordering::AcqRel) - 1;
        // Active-path exits during local failure are terminal, including DATA
        // write/flush failures outside the explicit ERROR-reporting branch.
        if self.peer.has_failed()
            && !self.peer.remote_error.load(Ordering::Acquire)
            && (remaining == 0 || self.peer.active.load(Ordering::Acquire) == self.path_id)
        {
            self.peer.cancel.cancel();
        }
        self.peer.notify.notify_waiters();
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
#[test]
fn replay_slice_shares_storage_and_survives_ack() {
    let mut send = SendLog::default();
    send.append(b"abcdef").unwrap();
    let s = send.slice_at(2, false).unwrap();
    assert_eq!(
        s.payload.as_ptr(),
        send.segments[0].data.as_ptr().wrapping_add(2)
    );
    send.acknowledge(Ack {
        next: 6,
        fin: false,
    })
    .unwrap();
    assert_eq!(s.payload.as_ref(), b"cdef");
    for version in [wire::WireVersion::V3, wire::WireVersion::V4] {
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        wire::append_data_record(&mut actual, s.offset, &s.payload, s.fin, 0, version).unwrap();
        wire::append_frame_versioned(
            &mut expected,
            &Frame::Data {
                offset: 2,
                payload: b"cdef".to_vec().into(),
                fin: false,
            },
            0,
            version,
        )
        .unwrap();
        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{MAX_WINDOW, MIN_WINDOW};
    use std::task::Context;
    use tokio::io::DuplexStream;

    fn config(heartbeat: Duration, path_timeout: Duration) -> CoreConfig {
        CoreConfig {
            heartbeat,
            path_timeout,
            ..CoreConfig::default()
        }
    }

    #[test]
    fn direct_copy_buffer_grows_only_after_full_reads_and_caps() {
        let mut buf = vec![0u8; DIRECT_COPY_BUF_INITIAL];
        grow_direct_copy_buf(&mut buf, DIRECT_COPY_BUF_INITIAL - 1);
        assert_eq!(buf.len(), DIRECT_COPY_BUF_INITIAL);
        grow_direct_copy_buf(&mut buf, DIRECT_COPY_BUF_INITIAL);
        assert_eq!(buf.len(), DIRECT_COPY_BUF_INITIAL * 2);
        let full = buf.len();
        grow_direct_copy_buf(&mut buf, full);
        assert_eq!(buf.len(), DIRECT_COPY_BUF / 2);
        grow_direct_copy_buf(&mut buf, DIRECT_COPY_BUF / 2);
        assert_eq!(buf.len(), DIRECT_COPY_BUF);
        grow_direct_copy_buf(&mut buf, DIRECT_COPY_BUF);
        assert_eq!(buf.len(), DIRECT_COPY_BUF);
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

    async fn queued_delivery_peer() -> (Arc<Peer>, DuplexStream) {
        let (local, local_remote) = tokio::io::duplex(64);
        let peer = Peer::start(local);
        // Fill the real queue in one poll before the spawned writer can run.
        tokio::task::coop::unconstrained(async {
            for offset in 0..256 {
                peer.deliver(offset, vec![offset as u8], false)
                    .await
                    .unwrap();
            }
            assert_eq!(peer.inbound.capacity(), 0);
            let recv = peer.recv.try_lock().expect("queue fill must release recv");
            assert_eq!(recv.accepted, 256);
            assert_eq!(recv.delivered.next, 0);
        })
        .await;
        (peer, local_remote)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_delivery_progresses_when_local_queue_is_full() {
        use std::future::Future;

        let (peer, mut local_remote) = queued_delivery_peer().await;
        let mut first = Box::pin(peer.deliver(256, vec![0xa5], false));
        let mut second = Box::pin(peer.deliver(257, vec![0x5a], false));
        tokio::task::coop::unconstrained(async {
            assert!(poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending());
            {
                let recv = peer.recv.try_lock().expect("queue wait must release recv");
                assert_eq!(recv.accepted, 257);
            }
            assert!(poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
                .await
                .is_pending());
            assert_eq!(peer.recv.try_lock().unwrap().accepted, 257);
        })
        .await;
        let mut bytes = vec![0; 258];
        timeout(Duration::from_secs(2), async {
            let (first, second, read) = tokio::join!(
                first.as_mut(),
                second.as_mut(),
                local_remote.read_exact(&mut bytes)
            );
            first.unwrap();
            second.unwrap();
            read.unwrap();
        })
        .await
        .expect("delivery and local writer must progress under backpressure");
        let mut expected: Vec<u8> = (0..256).map(|offset| offset as u8).collect();
        expected.extend_from_slice(&[0xa5, 0x5a]);
        assert_eq!(bytes, expected);
        peer.cancel.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_delivery_cancels_when_local_queue_is_full() {
        use std::future::Future;

        let (peer, _local_remote) = queued_delivery_peer().await;
        let mut first = Box::pin(peer.deliver(256, vec![0xa5], false));
        let mut second = Box::pin(peer.deliver(257, vec![0x5a], false));
        tokio::task::coop::unconstrained(async {
            assert!(poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending());
            assert_eq!(peer.recv.try_lock().unwrap().accepted, 257);
            assert!(poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
                .await
                .is_pending());
            assert_eq!(peer.recv.try_lock().unwrap().accepted, 257);
        })
        .await;
        peer.cancel.cancel();
        timeout(Duration::from_secs(2), async {
            let (first, second) = tokio::join!(first.as_mut(), second.as_mut());
            first.unwrap();
            second.unwrap();
        })
        .await
        .expect("cancellation must release the delivery owner and waiter");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_delivery_preserves_order_across_replayed_prefix() {
        use std::future::Future;
        use tokio::task::coop::{consume_budget, has_budget_remaining, unconstrained};

        let mut exercised_gate = false;
        let mut observations = Vec::new();
        // Adjacent budgets cover the original recv lock and an additional
        // ordering lock without tying the correctness oracle to either layout.
        for consumed in [126, 127] {
            let (local, mut local_remote) = tokio::io::duplex(64);
            let peer = Peer::start(local);
            let driver_peer = peer.clone();
            let driver = tokio::spawn(async move {
                let peer = driver_peer;
                let mut first = Box::pin(peer.deliver(0, b"A".to_vec(), false));
                for _ in 0..consumed {
                    consume_budget().await;
                }
                assert!(
                    has_budget_remaining(),
                    "gate setup exhausted budget too early"
                );
                let first_result = poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx))).await;
                // A Pending acquire can retain a semaphore permit. Inspect only
                // through try_lock; never block the driver on its own future.
                let gated = first_result.is_pending()
                    && peer.recv.try_lock().is_ok_and(|recv| {
                        recv.accepted == 1 && recv.delivered.next == 0 && recv.pending.is_empty()
                    });
                assert!(!peer.cancel.is_cancelled());
                assert!(!peer.failure.is_cancelled());
                assert!(!peer.write_failed.load(Ordering::Acquire));
                assert!(!peer.remote_error.load(Ordering::Acquire));
                assert!(!peer.inbound.is_closed());
                if gated {
                    assert!(
                        !has_budget_remaining(),
                        "gate must be a cooperative suspension"
                    );
                    assert_eq!(peer.inbound.capacity(), 256, "prefix must not be enqueued");
                }

                let competitor_pending = unconstrained(async {
                    if !gated {
                        match first_result {
                            Poll::Ready(result) => result.unwrap(),
                            Poll::Pending => first.as_mut().await.unwrap(),
                        }
                        peer.deliver(0, b"A".to_vec(), false).await.unwrap();
                        peer.deliver(1, b"B".to_vec(), false).await.unwrap();
                        return false;
                    }
                    // Keep both producers pinned. A correct ordering guard can
                    // park this replay; never await it while A remains paused.
                    let mut competitor = Box::pin(async {
                        peer.deliver(0, b"A".to_vec(), false).await?;
                        peer.deliver(1, b"B".to_vec(), false).await
                    });
                    let result = poll_fn(|cx| Poll::Ready(competitor.as_mut().poll(cx))).await;
                    let pending = result.is_pending();
                    first.as_mut().await.unwrap();
                    match result {
                        Poll::Ready(result) => result.unwrap(),
                        Poll::Pending => competitor.as_mut().await.unwrap(),
                    }
                    pending
                })
                .await;
                (gated, competitor_pending)
            });
            let (gated, competitor_pending) = timeout(Duration::from_secs(2), driver)
                .await
                .expect("controlled driver stalled")
                .expect("controlled stage assertion failed");
            let mut bytes = [0u8; 2];
            timeout(Duration::from_secs(2), local_remote.read_exact(&mut bytes))
                .await
                .expect("local writer stalled")
                .expect("local read failed");
            let delivered = peer.received_ack().await;
            peer.cancel.cancel();
            exercised_gate |= gated;
            eprintln!(
                "delivery-order budget={consumed} gated={gated} competitor_pending={competitor_pending} \
                 bytes={bytes:?} delivered_next={}",
                delivered.next
            );
            observations.push((consumed, gated, competitor_pending, bytes, delivered.next));
        }
        assert!(
            exercised_gate,
            "no accepted-before-enqueue boundary was exercised"
        );
        for (consumed, gated, competitor_pending, bytes, delivered) in observations {
            assert_eq!(
                &bytes,
                b"AB",
                "local stream must follow accepted offsets; budget={consumed}, gated={gated}, \
                 competitor_pending={competitor_pending}, actual={bytes:?}, delivered_next={delivered}"
            );
        }
    }

    #[test]
    fn receiver_moves_whole_segments_without_copying() {
        let mut r = Receiver::default();
        let tail = b"def".to_vec();
        let tail_ptr = tail.as_ptr();
        assert!(r.insert(3, tail, true).unwrap().is_empty());
        let mut head = Vec::with_capacity(4096);
        head.extend_from_slice(b"abc");
        let head_ptr = head.as_ptr();
        let ready = r.insert(0, head, false).unwrap();
        assert_eq!(ready.len(), 3);
        assert_eq!(&ready[0].data[..], b"abc");
        // Both the head segment and the buffered tail are handed out as
        // slices of the original allocations, with no copy.
        assert_eq!(ready[0].data.as_ptr(), head_ptr);
        assert_eq!(ready[1].data.as_ptr(), tail_ptr);
        assert_eq!(&ready[1].data[..], b"def");
        assert!(ready[2].fin);
    }

    #[test]
    fn receiver_insert_into_appends_to_reused_delivery_buffer() {
        let mut r = Receiver::default();
        let mut out = Vec::with_capacity(4);
        let capacity = out.capacity();
        r.insert_into(2, b"cd".to_vec(), true, &mut out).unwrap();
        assert!(out.is_empty());
        r.insert_into(0, b"ab".to_vec(), false, &mut out).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(&out[0].data[..], b"ab");
        assert_eq!(&out[1].data[..], b"cd");
        assert!(out[2].fin);
        out.clear();
        let mut next = Receiver::default();
        next.insert_into(0, b"ef".to_vec(), false, &mut out)
            .unwrap();
        assert_eq!(&out[0].data[..], b"ef");
        assert_eq!(out.capacity(), capacity);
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
    fn receiver_rejected_insert_leaves_state_unchanged() {
        // A conflicting retransmission carrying FIN must not record the FIN:
        // data past the would-be FIN is still accepted afterwards.
        let mut r = Receiver::default();
        r.insert(2, b"abc".to_vec(), false).unwrap();
        assert!(r.insert(0, b"zzzzz".to_vec(), true).is_err());
        let ready = r.insert(0, b"ab".to_vec(), false).unwrap();
        assert_eq!(
            ready
                .iter()
                .flat_map(|c| c.data.clone())
                .collect::<Vec<_>>(),
            b"ababc"
        );
        r.insert(5, b"x".to_vec(), false).unwrap();
        let ready = r.insert(6, vec![], true).unwrap();
        assert_eq!(ready.iter().filter(|c| c.fin).count(), 1);
    }

    #[test]
    fn receiver_fragment_cap_rejects_before_inserting() {
        let mut r = Receiver::default();
        // 8192 disjoint one-byte fragments at even offsets 2..=16384.
        for i in 1..=MAX_PENDING_FRAGMENTS as u64 {
            r.insert(i * 2, vec![7], false).unwrap();
        }
        assert_eq!(r.pending.len(), MAX_PENDING_FRAGMENTS);
        // One more disjoint fragment exceeds the cap and is rejected whole.
        assert!(r.insert(16_386, vec![9], false).is_err());
        assert_eq!(r.pending.len(), MAX_PENDING_FRAGMENTS);
        // Drain the head (bytes 0..2 plus the fragment at 2), freeing a slot.
        // The rejected byte must not be lurking in pending: a different byte
        // at the same offset is accepted rather than conflicting.
        r.insert(0, vec![1, 2], false).unwrap();
        assert_eq!(r.accepted, 3);
        r.insert(16_386, vec![8], false).unwrap();
        assert_eq!(r.pending.len(), MAX_PENDING_FRAGMENTS);
    }

    #[test]
    fn receiver_insert_spanning_many_fragments_checks_each_overlap() {
        let mut r = Receiver::default();
        // Pending islands; a later segment spanning all of them must fill
        // only the gaps and verify every overlapped byte.
        r.insert(10, b"ab".to_vec(), false).unwrap();
        r.insert(20, b"cd".to_vec(), false).unwrap();
        r.insert(30, b"ef".to_vec(), false).unwrap();
        let mut full = vec![b'.'; 32];
        full[10..12].copy_from_slice(b"ab");
        full[20..22].copy_from_slice(b"cd");
        full[30..32].copy_from_slice(b"XX"); // conflicts with "ef"
        assert!(r.insert(0, full.clone(), true).is_err());
        // Nothing was applied: the corrected segment still reassembles, and
        // the FIN from the rejected attempt was not recorded early.
        full[30..32].copy_from_slice(b"ef");
        let ready = r.insert(0, full.clone(), true).unwrap();
        assert_eq!(
            ready
                .iter()
                .flat_map(|c| c.data.clone())
                .collect::<Vec<_>>(),
            full
        );
        assert_eq!(ready.iter().filter(|c| c.fin).count(), 1);
        assert_eq!(r.accepted, 32);
    }

    #[tokio::test]
    async fn peer_clones_retain_reservation_after_local_tasks_exit() {
        let budget = crate::resources::MemoryBudget::new(10);
        let (local, _remote) = tokio::io::duplex(16);
        let peer = Peer::start_with_config_and_reservation(
            local,
            CoreConfig::default(),
            Arc::new(budget.acquire(10).unwrap()),
        );
        let carrier_owner = peer.clone();
        // Fill the tiny local writer while its reader remains idle. Cancellation
        // must still terminate the task retaining the budget owner.
        peer.deliver(0, vec![1; 64], false).await.unwrap();
        tokio::task::yield_now().await;
        peer.cancel.cancel();
        drop(peer);
        // Wait for both IO task owners to exit, leaving just the simulated carrier.
        timeout(Duration::from_secs(2), async {
            while Arc::strong_count(&carrier_owner) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(budget.acquire(1).is_err());
        drop(carrier_owner);
        assert!(budget.acquire(10).is_ok());
    }

    #[test]
    fn partial_ack_slices_storage_and_preserves_replay_and_fin() {
        let mut send = SendLog::default();
        send.append(b"abcdef").unwrap();
        let original = send.segments.front().unwrap().data.as_ptr();
        send.acknowledge(Ack {
            next: 2,
            fin: false,
        })
        .unwrap();
        assert_eq!(
            send.segments.front().unwrap().data.as_ptr(),
            original.wrapping_add(2)
        );
        send.acknowledge(Ack {
            next: 3,
            fin: false,
        })
        .unwrap();
        assert_eq!(
            send.segments.front().unwrap().data.as_ptr(),
            original.wrapping_add(3)
        );
        assert!(
            matches!(send.frame_at(0, false), Some(Frame::Data { offset: 3, payload, fin: false }) if &payload[..] == b"def")
        );
        send.finish();
        assert!(send.has_frame_at(6, false));
        assert!(!send.has_frame_at(6, true));
        send.acknowledge(Ack { next: 6, fin: true }).unwrap();
        assert!(send.segments.is_empty());
        assert!(!send.has_frame_at(6, false));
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
            matches!(s.frame_at(0,false),Some(Frame::Data{offset:3,ref payload,..})if &payload[..] == b"def")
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

    struct WriteErrorIo {
        fail_shutdown: bool,
    }

    impl AsyncRead for WriteErrorIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for WriteErrorIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.fail_shutdown {
                Poll::Ready(Ok(buf.len()))
            } else {
                Poll::Ready(Err(std::io::Error::other("local write failed")))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.fail_shutdown {
                Poll::Ready(Err(std::io::Error::other("local shutdown failed")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    async fn local_writer_failure_releases_reservation(fail_shutdown: bool) {
        let budget = crate::resources::MemoryBudget::new(10);
        let cfg = config(Duration::from_millis(50), Duration::from_millis(300));
        let peer = Peer::start_with_config_and_reservation(
            WriteErrorIo { fail_shutdown },
            cfg,
            Arc::new(budget.acquire(10).unwrap()),
        );
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, commands_rx, cfg);
        peer.deliver(0, vec![1], fail_shutdown).await.unwrap();
        let message = timeout(Duration::from_secs(1), async {
            loop {
                match wire::expect(&mut remote).await.unwrap() {
                    Frame::Error(message) => break message,
                    Frame::Ping(n) => wire::write(&mut remote, &Frame::Pong(n)).await.unwrap(),
                    Frame::Ack(ack) => assert!(!ack.fin, "failed local shutdown was acknowledged"),
                    frame => panic!("unexpected frame: {}", frame_name(&frame)),
                }
            }
        })
        .await
        .expect("local writer failure left the carrier alive");
        assert!(message.contains(if fail_shutdown {
            "local shutdown failed"
        } else {
            "local write failed"
        }));
        assert!(task.await.unwrap().is_err());
        assert!(peer.cancel.is_cancelled());
        assert!(!peer.received_ack().await.fin);
        drop(peer);
        timeout(Duration::from_secs(1), async {
            while budget.snapshot().reserved_bytes != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed local IO retained its reservation");
        assert!(budget.acquire(10).is_ok());
    }

    #[tokio::test]
    async fn local_write_error_terminates_session_and_releases_reservation() {
        local_writer_failure_releases_reservation(false).await;
    }

    #[tokio::test]
    async fn local_shutdown_error_is_not_acknowledged_and_releases_reservation() {
        local_writer_failure_releases_reservation(true).await;
    }

    #[tokio::test]
    async fn remote_session_error_is_terminal_without_reconnect() {
        let (peer, _local) = test_peer(CoreConfig::default());
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, commands_rx, CoreConfig::default());
        wire::write(&mut remote, &Frame::Error("target failed".into()))
            .await
            .unwrap();
        assert!(task
            .await
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("target failed"));
        let cancelled = peer.cancel.is_cancelled();
        peer.cancel.cancel();
        assert!(
            cancelled,
            "terminal peer error must not become a carrier reconnect"
        );
    }

    struct WriteFailReadIo(DuplexStream);

    impl AsyncRead for WriteFailReadIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for WriteFailReadIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::other("request write failed")))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn assert_write_failure_drains_response(initial_data: bool) {
        let cfg = config(Duration::from_millis(500), Duration::from_secs(2));
        let (local, mut target) = tokio::io::duplex(1024);
        let peer = Peer::start_with_config(WriteFailReadIo(local), cfg);
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4 * CHUNK);
        let (_tx, rx) = mpsc::channel(4);
        if initial_data {
            // HELLO.initial_data can fail before the first carrier is started.
            // It must not be confused with a failed session losing its last path.
            peer.deliver(0, vec![1], false).await.unwrap();
            timeout(Duration::from_secs(1), peer.failure_started())
                .await
                .unwrap();
            tokio::task::yield_now().await;
            assert!(!peer.cancel.is_cancelled());
        }
        let task = run_test_carrier(carrier, peer.clone(), 7, rx, cfg);
        let expected: Vec<_> = (0..(CHUNK * 2 + 13)).map(|i| (i % 251) as u8).collect();
        timeout(Duration::from_secs(1), async {
            while peer.carrier_count.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
            if !initial_data {
                peer.deliver(0, vec![1], false).await.unwrap();
                peer.failure_started().await;
            }
        })
        .await
        .unwrap();
        assert!(!peer.cancel.is_cancelled());
        let response = expected.clone();
        let producer = tokio::spawn(async move {
            // The response does not exist when the request direction fails.
            target.write_all(&response).await.unwrap();
            target.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        timeout(Duration::from_secs(1), async {
            loop {
                match wire::expect(&mut remote).await.unwrap() {
                    Frame::Data {
                        offset,
                        payload,
                        fin,
                    } => {
                        assert_eq!(offset, received.len() as u64);
                        received.extend_from_slice(&payload);
                        if fin {
                            break;
                        }
                        wire::write(
                            &mut remote,
                            &Frame::Ack(Ack {
                                next: received.len() as u64,
                                fin: false,
                            }),
                        )
                        .await
                        .unwrap();
                        // More request DATA after the writer failed must not kill
                        // the carrier that is carrying this reverse response.
                        wire::write(
                            &mut remote,
                            &Frame::Data {
                                offset: 1,
                                payload: vec![2].into(),
                                fin: false,
                            },
                        )
                        .await
                        .unwrap();
                    }
                    Frame::Ping(n) => wire::write(&mut remote, &Frame::Pong(n)).await.unwrap(),
                    Frame::Ack(_) => {}
                    frame => panic!("response truncated by {}", frame_name(&frame)),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received, expected);
        assert!(
            timeout(Duration::from_millis(25), wire::read(&mut remote))
                .await
                .is_err(),
            "ERROR arrived before the response FIN was acknowledged"
        );
        wire::write(
            &mut remote,
            &Frame::Ack(Ack {
                next: received.len() as u64,
                fin: true,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(1), wire::expect(&mut remote))
                .await
                .unwrap()
                .unwrap(),
            Frame::Error(_)
        ));
        assert!(task.await.unwrap().is_err());
        producer.await.unwrap();
        assert!(peer.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn local_write_failure_drains_later_reverse_response_and_waits_for_fin_ack() {
        assert_write_failure_drains_response(false).await;
    }

    #[tokio::test]
    async fn initial_data_write_failure_preserves_response_before_first_carrier_starts() {
        assert_write_failure_drains_response(true).await;
    }

    #[tokio::test]
    async fn remote_session_error_drains_queued_data_and_fin_before_cancel() {
        let cfg = config(Duration::from_millis(100), Duration::from_secs(1));
        let (local, mut app) = tokio::io::duplex(16);
        let peer = Peer::start_with_config(local, cfg);
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(2 * CHUNK);
        let (_tx, rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, rx, cfg);
        let expected = vec![0x5a; 32 * 1024];
        wire::write(
            &mut remote,
            &Frame::Data {
                offset: 0,
                payload: expected.clone().into(),
                fin: true,
            },
        )
        .await
        .unwrap();
        wire::write(&mut remote, &Frame::Error("request rejected".into()))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), peer.failure_started())
            .await
            .unwrap();
        assert!(!peer.cancel.is_cancelled());
        assert!(!task.is_finished());
        let mut response = Vec::new();
        timeout(Duration::from_secs(1), app.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, expected);
        assert!(task.await.unwrap().is_err());
        assert!(peer.received_ack().await.fin);
        assert!(peer.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn passive_carrier_error_keeps_local_drain_alive_after_active_path_exits() {
        let cfg = config(Duration::from_millis(100), Duration::from_secs(1));
        let (local, mut app) = tokio::io::duplex(16);
        let peer = Peer::start_with_config(local, cfg);
        peer.active.store(7, Ordering::Release);
        let (active, active_remote) = tokio::io::duplex(4096);
        let (passive, mut passive_remote) = tokio::io::duplex(4096);
        let (_active_tx, active_rx) = mpsc::channel(4);
        let (_passive_tx, passive_rx) = mpsc::channel(4);
        let active = run_test_carrier(active, peer.clone(), 7, active_rx, cfg);
        let passive = run_test_carrier(passive, peer.clone(), 8, passive_rx, cfg);
        wire::write(
            &mut passive_remote,
            &Frame::Data {
                offset: 0,
                payload: vec![3; 128].into(),
                fin: true,
            },
        )
        .await
        .unwrap();
        wire::write(&mut passive_remote, &Frame::Error("done".into()))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), peer.failure_started())
            .await
            .unwrap();
        // Retiring the active path must not destroy the passive path's queued
        // response. The session is terminal, so there will be no new attach.
        drop(active_remote);
        active.abort();
        let _ = active.await;
        assert!(!peer.cancel.is_cancelled());
        let mut response = Vec::new();
        timeout(Duration::from_secs(1), app.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, vec![3; 128]);
        assert!(passive.await.unwrap().is_err());
        assert!(peer.received_ack().await.fin);
        assert!(peer.cancel.is_cancelled());
    }

    struct ShutdownGateIo {
        io: DuplexStream,
        release: tokio::sync::oneshot::Receiver<()>,
        entered: CancellationToken,
        released: bool,
    }
    impl AsyncRead for ShutdownGateIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for ShutdownGateIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.entered.cancel();
            if !self.released {
                if std::future::Future::poll(Pin::new(&mut self.release), cx).is_pending() {
                    return Poll::Pending;
                }
                self.released = true;
            }
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn remote_session_error_waits_for_pending_local_fin_shutdown() {
        let cfg = config(Duration::from_millis(100), Duration::from_secs(1));
        let (local, mut app) = tokio::io::duplex(1024);
        let (release, shutdown) = tokio::sync::oneshot::channel();
        let entered = CancellationToken::new();
        let peer = Peer::start_with_config(
            ShutdownGateIo {
                io: local,
                release: shutdown,
                entered: entered.clone(),
                released: false,
            },
            cfg,
        );
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_tx, rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, rx, cfg);
        wire::write(
            &mut remote,
            &Frame::Data {
                offset: 0,
                payload: vec![1].into(),
                fin: true,
            },
        )
        .await
        .unwrap();
        wire::write(&mut remote, &Frame::Error("done".into()))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), async {
            entered.cancelled().await;
            peer.failure_started().await;
        })
        .await
        .unwrap();
        assert_eq!(peer.received_ack().await.next, 1);
        assert!(!peer.received_ack().await.fin);
        assert!(!peer.cancel.is_cancelled());
        assert!(!task.is_finished());
        release.send(()).unwrap();
        let mut received = Vec::new();
        timeout(Duration::from_secs(1), app.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, [1]);
        assert!(task.await.unwrap().is_err());
        assert!(peer.received_ack().await.fin);
    }

    #[tokio::test]
    async fn local_failures_without_carrier_cancel_io_and_release_budget() {
        for write_failed in [false, true] {
            let budget = crate::resources::MemoryBudget::new(10);
            let cfg = config(Duration::from_millis(50), Duration::from_millis(200));
            let io: BoxIo = if write_failed {
                Box::new(WriteErrorIo {
                    fail_shutdown: false,
                })
            } else {
                Box::new(ReadErrorIo)
            };
            let peer = Peer::start_with_config_and_reservation(
                io,
                cfg,
                Arc::new(budget.acquire(10).unwrap()),
            );
            if write_failed {
                peer.deliver(0, vec![1], false).await.unwrap();
            }
            timeout(Duration::from_secs(1), peer.cancel.cancelled())
                .await
                .unwrap();
            assert!(peer.has_failed());
            assert_eq!(peer.carrier_count.load(Ordering::Acquire), 0);
            drop(peer);
            timeout(Duration::from_secs(1), async {
                while budget.snapshot().reserved_bytes != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn terminal_error_report_or_pending_data_write_failure_always_cancels() {
        for (pending_data, stalled_report) in [(false, false), (true, false), (false, true)] {
            let mut cfg = config(Duration::from_millis(50), Duration::from_millis(200));
            if stalled_report {
                cfg.write_timeout = Duration::ZERO;
            }
            let (peer, _app) = test_peer(cfg);
            peer.active.store(7, Ordering::Release);
            let (_tx, rx) = mpsc::channel(4);
            let io: BoxIo = if stalled_report {
                Box::new(StalledWriterIo)
            } else {
                Box::new(WriteErrorIo {
                    fail_shutdown: false,
                })
            };
            let task = tokio::spawn(run_carrier_with_config(io, peer.clone(), 7, rx, cfg));
            timeout(Duration::from_secs(1), async {
                while peer.carrier_count.load(Ordering::Acquire) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            if pending_data {
                peer.send.lock().await.append(b"response").unwrap();
            }
            peer.record_local_failure("terminal local error".into(), true)
                .await;
            assert!(timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err());
            assert!(peer.cancel.is_cancelled());
        }
    }

    #[tokio::test]
    async fn terminal_error_keeps_receive_half_alive_until_delayed_remote_eof() {
        let cfg = config(Duration::from_millis(100), Duration::from_secs(1));
        let peer = Peer::start_with_config(ReadErrorIo, cfg);
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_tx, rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, rx, cfg);
        assert!(matches!(
            timeout(Duration::from_secs(1), wire::expect(&mut remote))
                .await
                .unwrap()
                .unwrap(),
            Frame::Error(_)
        ));
        // A record crossing a lossy path can take longer than the ordinary
        // 250 ms shutdown grace. Preserve the receive half until EOF/deadline.
        sleep(Duration::from_millis(350)).await;
        assert!(
            !task.is_finished(),
            "terminal carrier retired before remote EOF"
        );
        assert!(!peer.cancel.is_cancelled());
        remote.shutdown().await.unwrap();
        assert!(timeout(Duration::from_millis(250), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert!(peer.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn remote_session_error_releases_sibling_blocked_carrier_before_drain_deadline() {
        let mut cfg = config(Duration::from_millis(100), Duration::from_secs(2));
        cfg.write_timeout = Duration::ZERO;
        let (peer, _app) = test_peer(cfg);
        peer.active.store(7, Ordering::Release);
        peer.send.lock().await.append(b"pending upload").unwrap();
        let (_active_tx, active_rx) = mpsc::channel(4);
        let active = tokio::spawn(run_carrier_with_config(
            Box::new(StalledWriterIo),
            peer.clone(),
            7,
            active_rx,
            cfg,
        ));
        let (passive, mut remote) = tokio::io::duplex(4096);
        let (_passive_tx, passive_rx) = mpsc::channel(4);
        let passive = run_test_carrier(passive, peer.clone(), 8, passive_rx, cfg);
        wire::write(&mut remote, &Frame::Error("done".into()))
            .await
            .unwrap();
        assert!(timeout(Duration::from_secs(1), passive)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert!(timeout(Duration::from_secs(1), active)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert_eq!(peer.carrier_count.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn remote_session_error_bounds_blocked_local_writer_and_releases_budget() {
        let budget = crate::resources::MemoryBudget::new(10);
        let cfg = config(Duration::from_millis(30), Duration::from_millis(150));
        let (local, _app) = tokio::io::duplex(16);
        let peer = Peer::start_with_config_and_reservation(
            local,
            cfg,
            Arc::new(budget.acquire(10).unwrap()),
        );
        peer.active.store(7, Ordering::Release);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (_tx, rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 7, rx, cfg);
        wire::write(
            &mut remote,
            &Frame::Data {
                offset: 0,
                payload: vec![1; 128].into(),
                fin: true,
            },
        )
        .await
        .unwrap();
        wire::write(&mut remote, &Frame::Error("failed".into()))
            .await
            .unwrap();
        assert!(timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert!(peer.cancel.is_cancelled());
        assert!(!peer.received_ack().await.fin);
        drop(peer);
        timeout(Duration::from_secs(1), async {
            while budget.snapshot().reserved_bytes != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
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
            } => assert_eq!(&payload[..], b"resume me"),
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
        let (carrier, mut remote) = tokio::io::duplex(4 * CHUNK);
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

    #[tokio::test]
    async fn retiring_carrier_flushes_pending_fin_ack_before_close() {
        let cfg = CoreConfig::default();
        let (peer, mut local_remote) = test_peer(cfg);
        peer.deliver(0, b"done".to_vec(), true).await.unwrap();
        let mut bytes = Vec::new();
        local_remote.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"done");
        timeout(Duration::from_secs(1), async {
            while !peer.received_ack().await.fin {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A retiring/standby carrier has no active-loop turn to send this ACK.
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let task = run_test_carrier(carrier, peer.clone(), 39, commands_rx, cfg);
        commands_tx.send(Frame::Close).await.unwrap();
        assert!(matches!(
            wire::read(&mut remote).await.unwrap(),
            Some(Frame::Ack(Ack { next: 4, fin: true }))
        ));
        assert!(matches!(
            wire::read(&mut remote).await.unwrap(),
            Some(Frame::Close)
        ));
        assert!(task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    struct ObservedDrainIo {
        io: DuplexStream,
        dropped: CancellationToken,
    }

    impl AsyncRead for ObservedDrainIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ObservedDrainIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    impl Drop for ObservedDrainIo {
        fn drop(&mut self) {
            self.dropped.cancel();
        }
    }

    async fn assert_finished_peer_releases_reservation_before_transport_drain(
        remote_eof: bool,
        remote_close: bool,
    ) {
        let cfg = CoreConfig::default();
        let budget = crate::resources::MemoryBudget::new(10);
        let (local, mut app) = tokio::io::duplex(16);
        let peer = Peer::start_with_config_and_reservation(
            local,
            cfg,
            Arc::new(budget.acquire(10).unwrap()),
        );
        app.shutdown().await.unwrap();
        peer.deliver(0, b"done".to_vec(), true).await.unwrap();
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"done");
        timeout(Duration::from_secs(1), peer.reader_done.cancelled())
            .await
            .unwrap();
        peer.apply_ack(Ack { next: 0, fin: true }).await.unwrap();
        assert!(peer.is_finished().await);

        // Keep the remote transport's write half open after logical retirement.
        // Neither local nor received CLOSE may retain completed session windows.
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        if remote_close {
            wire::write(&mut remote, &Frame::Close).await.unwrap();
        } else {
            commands_tx.send(Frame::Close).await.unwrap();
        }
        let weak = Arc::downgrade(&peer);
        let dropped = CancellationToken::new();
        let task = tokio::spawn(run_carrier_with_config(
            Box::new(ObservedDrainIo {
                io: carrier,
                dropped: dropped.clone(),
            }),
            peer,
            39,
            commands_rx,
            cfg,
        ));
        if remote_close {
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_millis(100), remote.read(&mut byte))
                    .await
                    .expect("received CLOSE did not half-close its transport")
                    .unwrap(),
                0
            );
        } else {
            assert!(matches!(
                wire::expect(&mut remote).await.unwrap(),
                Frame::Ack(Ack { next: 4, fin: true })
            ));
            assert!(matches!(
                wire::expect(&mut remote).await.unwrap(),
                Frame::Close
            ));
        }
        timeout(Duration::from_millis(100), async {
            while weak.upgrade().is_some() || budget.snapshot().reserved_bytes != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("terminal transport drain retained finished session reservation");
        assert!(budget.acquire(10).is_ok());
        assert!(task.await.unwrap().is_ok());
        assert!(
            !dropped.is_cancelled(),
            "terminal transport was dropped before its receive drain"
        );
        if remote_eof {
            remote.shutdown().await.unwrap();
        } else {
            assert!(
                timeout(Duration::from_millis(100), dropped.cancelled())
                    .await
                    .is_err(),
                "terminal transport did not retain its existing shutdown grace"
            );
        }
        timeout(Duration::from_millis(500), dropped.cancelled())
            .await
            .expect("terminal transport outlived its bounded shutdown grace");
    }

    #[tokio::test]
    async fn finished_peer_releases_reservation_before_terminal_transport_drain() {
        assert_finished_peer_releases_reservation_before_transport_drain(true, false).await;
    }

    #[tokio::test]
    async fn terminal_transport_drain_remains_bounded_after_finished_peer_drops() {
        assert_finished_peer_releases_reservation_before_transport_drain(false, false).await;
    }

    #[tokio::test]
    async fn received_close_releases_finished_peer_before_transport_eof() {
        assert_finished_peer_releases_reservation_before_transport_drain(true, true).await;
    }

    #[tokio::test]
    async fn received_close_transport_drain_is_bounded_without_peer_eof() {
        assert_finished_peer_releases_reservation_before_transport_drain(false, true).await;
    }

    #[tokio::test]
    async fn received_close_half_closes_tcp_with_unread_terminal_records() {
        let cfg = CoreConfig::default();
        let (peer, _local_remote) = test_peer(cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut remote = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (carrier, _) = listener.accept().await.unwrap();
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        let mut records = Vec::new();
        wire::append_frame(&mut records, &Frame::Close, 0).unwrap();
        // Exceed FrameReader's first 64KiB read so dropping the real socket
        // leaves unread terminal bytes and produces an observable TCP reset.
        for _ in 0..128 {
            wire::append_frame(&mut records, &Frame::Padding(vec![0; 1024].into()), 0).unwrap();
        }
        remote.write_all(&records).await.unwrap();
        let task = tokio::spawn(run_carrier_with_config(
            Box::new(carrier),
            peer.clone(),
            41,
            commands_rx,
            cfg,
        ));
        let mut response = Vec::new();
        let result = timeout(Duration::from_secs(1), remote.read_to_end(&mut response))
            .await
            .expect("received CLOSE did not half-close real TCP");
        assert!(
            result.is_ok(),
            "received CLOSE aborted real TCP: {result:?}"
        );
        assert!(response.is_empty());
        // A remote CLOSE may retire one carrier while its resumable session
        // remains live. Transport shutdown must not mark that Peer finished.
        assert!(!peer.is_finished().await);
        remote.shutdown().await.unwrap();
        assert!(task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    struct ReceivedCloseIo {
        io: DuplexStream,
        block_shutdown: bool,
        shutdown_started: CancellationToken,
        tail_read: CancellationToken,
        dropped: CancellationToken,
    }

    impl ReceivedCloseIo {
        fn new(io: DuplexStream, block_shutdown: bool) -> (Self, [CancellationToken; 3]) {
            let signals = std::array::from_fn(|_| CancellationToken::new());
            (
                Self {
                    io,
                    block_shutdown,
                    shutdown_started: signals[0].clone(),
                    tail_read: signals[1].clone(),
                    dropped: signals[2].clone(),
                },
                signals,
            )
        }
    }

    impl AsyncRead for ReceivedCloseIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let result = Pin::new(&mut self.io).poll_read(cx, buf);
            if self.shutdown_started.is_cancelled() && buf.filled().len() > before {
                self.tail_read.cancel();
            }
            result
        }
    }

    impl AsyncWrite for ReceivedCloseIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.shutdown_started.cancel();
            if self.block_shutdown {
                Poll::Pending
            } else {
                Pin::new(&mut self.io).poll_shutdown(cx)
            }
        }
    }

    impl Drop for ReceivedCloseIo {
        fn drop(&mut self) {
            self.dropped.cancel();
        }
    }

    #[tokio::test]
    async fn received_close_discards_gated_tail_without_ending_resumable_peer() {
        let cfg = CoreConfig::default();
        let (peer, mut app) = test_peer(cfg);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (carrier, [shutdown_started, tail_read, dropped]) =
            ReceivedCloseIo::new(carrier, false);
        let (_commands_tx, commands_rx) = mpsc::channel(4);
        wire::write(&mut remote, &Frame::Close).await.unwrap();
        let task = tokio::spawn(run_carrier_with_config(
            Box::new(carrier),
            peer.clone(),
            43,
            commands_rx,
            cfg,
        ));
        assert!(timeout(Duration::from_millis(100), task)
            .await
            .expect("received CLOSE retained the carrier task")
            .unwrap()
            .is_ok());
        timeout(Duration::from_millis(100), shutdown_started.cancelled())
            .await
            .expect("received CLOSE dropped IO without starting shutdown");
        assert!(!dropped.is_cancelled());
        // Release the tail only after shutdown starts, so FrameReader's earlier
        // read-ahead cannot masquerade as the transport drain consuming it.
        wire::write(
            &mut remote,
            &Frame::Data {
                offset: 0,
                payload: b"must be discarded".to_vec().into(),
                fin: true,
            },
        )
        .await
        .unwrap();
        timeout(Duration::from_millis(100), tail_read.cancelled())
            .await
            .expect("retired transport did not consume the gated tail");
        assert!(!peer.cancel.is_cancelled());
        assert!(!peer.is_finished().await);
        assert_eq!(peer.recv.lock().await.accepted, 0);

        // Another carrier can still deliver to this same live resumable Peer.
        let (next, mut next_remote) = tokio::io::duplex(4096);
        let (_next_commands, next_rx) = mpsc::channel(4);
        let next_task = run_test_carrier(next, peer.clone(), 44, next_rx, cfg);
        wire::write(
            &mut next_remote,
            &Frame::Data {
                offset: 0,
                payload: b"live".to_vec().into(),
                fin: false,
            },
        )
        .await
        .unwrap();
        let mut got = [0; 4];
        timeout(Duration::from_millis(100), app.read_exact(&mut got))
            .await
            .expect("another carrier could not continue the session")
            .unwrap();
        assert_eq!(&got, b"live");
        remote.shutdown().await.unwrap();
        timeout(Duration::from_millis(100), dropped.cancelled())
            .await
            .expect("retired IO did not finish on peer EOF");
        peer.cancel.cancel();
        assert!(timeout(Duration::from_secs(1), next_task)
            .await
            .unwrap()
            .unwrap()
            .is_ok());
    }

    #[tokio::test]
    async fn received_close_bounds_pending_transport_shutdown() {
        let cfg = CoreConfig::default();
        let (peer, _app) = test_peer(cfg);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (carrier, [shutdown_started, _tail_read, dropped]) =
            ReceivedCloseIo::new(carrier, true);
        let (_commands, commands_rx) = mpsc::channel(4);
        wire::write(&mut remote, &Frame::Close).await.unwrap();
        run_carrier_with_config(Box::new(carrier), peer.clone(), 45, commands_rx, cfg)
            .await
            .unwrap();
        timeout(Duration::from_millis(100), shutdown_started.cancelled())
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(100), dropped.cancelled())
            .await
            .is_err());
        timeout(Duration::from_millis(500), dropped.cancelled())
            .await
            .expect("pending shutdown escaped the fixed transport deadline");
        assert!(!peer.cancel.is_cancelled());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn received_close_continuous_tail_does_not_extend_drain_deadline() {
        let cfg = CoreConfig::default();
        let (peer, _app) = test_peer(cfg);
        let (carrier, mut remote) = tokio::io::duplex(4096);
        let (carrier, [shutdown_started, tail_read, dropped]) =
            ReceivedCloseIo::new(carrier, false);
        let (_commands, commands_rx) = mpsc::channel(4);
        wire::write(&mut remote, &Frame::Close).await.unwrap();
        run_carrier_with_config(Box::new(carrier), peer.clone(), 46, commands_rx, cfg)
            .await
            .unwrap();
        timeout(Duration::from_millis(100), shutdown_started.cancelled())
            .await
            .unwrap();
        let producer = tokio::spawn(async move {
            while remote.write_all(&[0; 1024]).await.is_ok() {
                tokio::task::yield_now().await;
            }
        });
        timeout(Duration::from_millis(100), tail_read.cancelled())
            .await
            .unwrap();
        timeout(Duration::from_millis(500), dropped.cancelled())
            .await
            .expect("continuous tail traffic renewed the drain deadline");
        timeout(Duration::from_millis(100), producer)
            .await
            .unwrap()
            .unwrap();
        assert!(!peer.cancel.is_cancelled());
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
        wire::write(&mut remote, &Frame::Padding(vec![0xab; 32].into()))
            .await
            .unwrap();
        wire::write(&mut remote, &Frame::Padding(Vec::new().into()))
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

        assert_eq!(frame_name(&Frame::Padding(Vec::new().into())), "PADDING");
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
            } => assert_eq!(&payload[..], b"padded"),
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

        // Bulk Data (>= 512 bytes) and Ack skip trailing Padding frames.
        assert!(!should_pad_frame(&Frame::Data {
            offset: 0,
            payload: vec![0xaa; 512].into(),
            fin: false,
        }));
        assert!(!should_pad_frame(&Frame::Ack(Ack {
            next: 512,
            fin: false
        })));
        assert!(should_pad_frame(&Frame::Data {
            offset: 0,
            payload: vec![0xaa; 511].into(),
            fin: false,
        }));
        assert!(should_pad_frame(&Frame::Ping(1)));
        assert!(should_pad_frame(&Frame::Pong(1)));
        assert!(should_pad_frame(&Frame::Activate { path_id: 1 }));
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
            wire::write(&mut remote, &Frame::Padding(vec![1].into()))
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
            } if &payload[..] == b"no-lost-wakeup"
        ));

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn relay_direct_streams_copies_bulk_data_propagates_half_close_and_counts_bytes() {
        let (local_app, local_proxy) = tokio::io::duplex(256 * 1024);
        let (remote_proxy, remote_app) = tokio::io::duplex(256 * 1024);
        let sent = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();

        let relay = tokio::spawn(relay_direct_streams(
            local_proxy,
            remote_proxy,
            Some((sent.clone(), delivered.clone())),
            Some(cancel),
        ));

        let req: Vec<u8> = (0..(512 * 1024 + 19)).map(|i| (i % 251) as u8).collect();
        let resp: Vec<u8> = (0..(384 * 1024 + 31))
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();

        let req_expected = req.clone();
        let resp_send = resp.clone();
        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(remote_app);
            let mut got = Vec::with_capacity(req_expected.len());
            r.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, req_expected);
            // Write response strictly after receiving half-close EOF from client.
            w.write_all(&resp_send).await.unwrap();
            w.shutdown().await.unwrap();
        });

        let (mut lr, mut lw) = tokio::io::split(local_app);
        lw.write_all(&req).await.unwrap();
        lw.shutdown().await.unwrap();
        let mut got_resp = Vec::with_capacity(resp.len());
        lr.read_to_end(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, resp);

        server_task.await.unwrap();
        relay.await.unwrap().unwrap();
        assert_eq!(sent.load(Ordering::Relaxed), req.len() as u64);
        assert_eq!(delivered.load(Ordering::Relaxed), resp.len() as u64);
    }

    #[tokio::test]
    async fn carrier_batches_data_without_starving_incoming_ping() {
        let cfg = config(Duration::from_secs(5), Duration::from_secs(10));
        let path_id = 61;
        let (peer, _local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        // Queue 10 chunks (640 KiB) so multiple 4-chunk batches are required.
        let total = CHUNK * 10;
        peer.send.lock().await.append(&vec![0x5a; total]).unwrap();
        let (carrier, mut remote) = tokio::io::duplex(4 * CHUNK);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        // Send a Ping immediately while the carrier is actively streaming bulk data.
        wire::write(&mut remote, &Frame::Ping(777)).await.unwrap();

        let mut reader = wire::FrameReader::default();
        let mut received_bytes = 0usize;
        let mut pong_seen = false;
        while received_bytes < total || !pong_seen {
            let frame = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut remote))
                .await
                .expect("timed out reading batched frames / Pong")
                .unwrap()
                .unwrap();
            match frame {
                Frame::Data { payload, .. } => received_bytes += payload.len(),
                Frame::Pong(777) => pong_seen = true,
                other => panic!("unexpected frame: {}", frame_name(&other)),
            }
        }
        assert_eq!(received_bytes, total);
        assert!(pong_seen);

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();
    }

    #[tokio::test]
    async fn relay_direct_streams_early_response_and_close_delivers_full_response() {
        // Case 1: Remote sends an early HTTP error response + closes its read half while
        // the local client is still uploading a large body. The client must receive the
        // complete response without truncation.
        let (local_app, local_proxy) = tokio::io::duplex(64 * 1024);
        let (remote_proxy, remote_app) = tokio::io::duplex(64 * 1024);
        let relay = tokio::spawn(relay_direct_streams(local_proxy, remote_proxy, None, None));

        let mut expected_resp =
            b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n".to_vec();
        expected_resp.extend((0..(128 * 1024 + 13)).map(|i| ((i * 5 + 1) % 251) as u8));
        let resp_to_send = expected_resp.clone();

        let target_task = tokio::spawn(async move {
            let (mut target_rd, mut target_wr) = tokio::io::split(remote_app);
            // Read only a small request header, then immediately drop read half while writing response.
            let mut hdr = [0u8; 32];
            target_rd.read_exact(&mut hdr).await.unwrap();
            drop(target_rd);
            target_wr.write_all(&resp_to_send).await.unwrap();
            target_wr.shutdown().await.unwrap();
        });

        let (mut client_rd, mut client_wr) = tokio::io::split(local_app);
        let upload_task = tokio::spawn(async move {
            let body = vec![0x42u8; 512 * 1024];
            let _ = client_wr.write_all(&body).await;
            let _ = client_wr.shutdown().await;
        });

        let mut got_resp = Vec::with_capacity(expected_resp.len());
        tokio::time::timeout(Duration::from_secs(2), client_rd.read_to_end(&mut got_resp))
            .await
            .expect("client timed out waiting for early response")
            .unwrap();
        assert_eq!(got_resp, expected_resp);

        target_task.await.unwrap();
        upload_task.await.unwrap();
        // Relay completes cleanly (c2s may surface BrokenPipe after s2c finished draining).
        let _ = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay did not finish after early response")
            .unwrap();

        // Case 2 (reverse symmetry): Local sends early data + drops its read half while
        // remote keeps writing; remote must still receive 100% of local's data to EOF.
        let (local_app, local_proxy) = tokio::io::duplex(64 * 1024);
        let (remote_proxy, remote_app) = tokio::io::duplex(64 * 1024);
        let relay = tokio::spawn(relay_direct_streams(local_proxy, remote_proxy, None, None));

        let expected_up: Vec<u8> = (0..(128 * 1024 + 7)).map(|i| (i % 251) as u8).collect();
        let up_to_send = expected_up.clone();
        let local_task = tokio::spawn(async move {
            let (mut lr, mut lw) = tokio::io::split(local_app);
            let mut first = [0u8; 16];
            lr.read_exact(&mut first).await.unwrap();
            drop(lr);
            lw.write_all(&up_to_send).await.unwrap();
            lw.shutdown().await.unwrap();
        });

        let (mut rr, mut rw) = tokio::io::split(remote_app);
        let remote_write = tokio::spawn(async move {
            let _ = rw.write_all(&vec![0x99u8; 512 * 1024]).await;
            let _ = rw.shutdown().await;
        });

        let mut got_up = Vec::with_capacity(expected_up.len());
        tokio::time::timeout(Duration::from_secs(2), rr.read_to_end(&mut got_up))
            .await
            .expect("remote timed out reading reverse stream")
            .unwrap();
        assert_eq!(got_up, expected_up);

        local_task.await.unwrap();
        remote_write.await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("reverse relay did not finish")
            .unwrap();
    }

    #[tokio::test]
    async fn carrier_acks_small_incoming_request_during_continuous_reverse_bulk_send() {
        // Part A: Small incoming request (< 256 KiB, no FIN) must still be ACKed within
        // `ack_max_delay` (<= 50ms) even while continuous reverse bulk send keeps `has_more_send = true`.
        // Keep heartbeat/retransmission traffic out of this ACK scheduling test.
        // The ACK delay stays capped at 50ms with this longer heartbeat.
        let cfg = config(Duration::from_secs(5), Duration::from_secs(10));
        let path_id = 67;
        let (peer, mut local_remote) = test_peer(cfg);
        peer.active.store(path_id, Ordering::Release);
        let total = CHUNK * 24;
        peer.send.lock().await.append(&vec![0x7c; total]).unwrap();

        let (carrier, mut remote) = tokio::io::duplex(5 * CHUNK);
        let (commands_tx, commands_rx) = mpsc::channel(4);
        let carrier_task = run_test_carrier(carrier, peer.clone(), path_id, commands_rx, cfg);

        let small_req = b"small-req-01";
        let local_drain = tokio::spawn(async move {
            let mut local_got = [0u8; 12];
            local_remote.read_exact(&mut local_got).await.unwrap();
            assert_eq!(&local_got, small_req);
        });
        wire::write(
            &mut remote,
            &Frame::Data {
                offset: 0,
                payload: small_req.to_vec().into(),
                fin: false,
            },
        )
        .await
        .unwrap();

        let mut reader = wire::FrameReader::default();
        let mut data_bytes = 0usize;
        let mut ack_seen_while_streaming = false;
        while data_bytes < total {
            let frame = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut remote))
                .await
                .expect("timed out reading frames during continuous bulk send")
                .unwrap()
                .unwrap();
            match frame {
                Frame::Data { payload, .. } => {
                    data_bytes += payload.len();
                    // Pace reads slightly so bulk streaming spans past the 50ms ACK delay bound.
                    if !ack_seen_while_streaming {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                Frame::Ack(ack) => {
                    assert_eq!(ack.next, small_req.len() as u64);
                    assert!(!ack.fin);
                    if data_bytes < total {
                        ack_seen_while_streaming = true;
                    }
                }
                other => panic!("unexpected frame: {}", frame_name(&other)),
            }
        }
        local_drain.await.unwrap();
        assert!(
            ack_seen_while_streaming,
            "small incoming request was not ACKed while continuous bulk send was active"
        );

        commands_tx.send(Frame::Close).await.unwrap();
        assert!(carrier_task.await.unwrap().is_ok());
        peer.cancel.cancel();

        // Part B: Smaller window_bytes scales ack_threshold down to window_bytes / 4
        // (here 512 KiB -> 128 KiB < 256 KiB), emitting an ACK while `has_more_send = true`.
        let small_window = 512 * 1024;
        let small_cfg = CoreConfig {
            window_bytes: small_window,
            heartbeat: Duration::from_secs(5),
            path_timeout: Duration::from_secs(10),
            ..CoreConfig::default()
        };
        let (peer2, mut local_remote2) = test_peer(small_cfg);
        peer2.active.store(path_id, Ordering::Release);
        peer2
            .send
            .lock()
            .await
            .append(&vec![0x33; small_window])
            .unwrap();
        let (carrier2, mut remote2) = tokio::io::duplex(5 * CHUNK);
        let (commands_tx2, commands_rx2) = mpsc::channel(4);
        let carrier_task2 =
            run_test_carrier(carrier2, peer2.clone(), path_id, commands_rx2, small_cfg);

        let quarter_window = small_window / 4; // 128 KiB (2 * CHUNK)
        let drain2 = tokio::spawn(async move {
            let mut drained = vec![0u8; quarter_window];
            local_remote2.read_exact(&mut drained).await.unwrap();
        });
        for idx in 0..2usize {
            wire::write(
                &mut remote2,
                &Frame::Data {
                    offset: (idx * CHUNK) as u64,
                    payload: vec![0xab; CHUNK].into(),
                    fin: false,
                },
            )
            .await
            .unwrap();
        }

        let mut reader2 = wire::FrameReader::default();
        let mut data_bytes2 = 0usize;
        let mut got_ack = false;
        while !got_ack {
            let frame = tokio::time::timeout(Duration::from_secs(1), reader2.read(&mut remote2))
                .await
                .expect("quarter-window ACK was not emitted promptly")
                .unwrap()
                .unwrap();
            match frame {
                Frame::Ack(ack) if ack.next == quarter_window as u64 => got_ack = true,
                Frame::Ack(_) => {}
                Frame::Data { payload, .. } => data_bytes2 += payload.len(),
                other => panic!("unexpected frame: {}", frame_name(&other)),
            }
        }
        drain2.await.unwrap();
        assert!(data_bytes2 <= small_window);
        commands_tx2.send(Frame::Close).await.unwrap();
        assert!(carrier_task2.await.unwrap().is_ok());
        peer2.cancel.cancel();
    }

    #[derive(Default)]
    struct IoCounts {
        read_chunks: AtomicU64,
        flush_calls: AtomicU64,
    }

    struct CountingIo<T> {
        inner: T,
        counts: Arc<IoCounts>,
    }

    impl<T> CountingIo<T> {
        fn new(inner: T) -> (Self, Arc<IoCounts>) {
            let counts = Arc::new(IoCounts::default());
            (
                Self {
                    inner,
                    counts: counts.clone(),
                },
                counts,
            )
        }
    }

    impl<T: AsyncRead + Unpin> AsyncRead for CountingIo<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                self.counts.read_chunks.fetch_add(1, Ordering::Relaxed);
            }
            poll
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.counts.flush_calls.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn relay_direct_streams_coalesces_flushes_on_bulk_transfer() {
        let total = 1024 * 1024 + 123;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();

        let (local_app, local_proxy) = tokio::io::duplex(2 * 1024 * 1024);
        let (remote_proxy, remote_app) = tokio::io::duplex(2 * 1024 * 1024);
        let (mut local_app_r, mut local_app_w) = tokio::io::split(local_app);
        let (mut remote_app_r, mut remote_app_w) = tokio::io::split(remote_app);

        // Pre-fill the entire 1 MiB+ stream and signal EOF so `c2s` reads chunks continuously
        // without hitting `Poll::Pending` between chunks.
        local_app_w.write_all(&payload).await.unwrap();
        local_app_w.shutdown().await.unwrap();
        remote_app_w.shutdown().await.unwrap();

        let (local_counted, local_counts) = CountingIo::new(local_proxy);
        let (remote_counted, remote_counts) = CountingIo::new(tokio::io::BufWriter::with_capacity(
            512 * 1024,
            remote_proxy,
        ));
        let sent = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));

        let relay = tokio::spawn(relay_direct_streams(
            local_counted,
            remote_counted,
            Some((sent.clone(), delivered.clone())),
            None,
        ));

        let mut got = Vec::with_capacity(total);
        tokio::time::timeout(Duration::from_secs(2), remote_app_r.read_to_end(&mut got))
            .await
            .expect("timed out reading bulk payload")
            .unwrap();
        assert_eq!(got, payload);

        let mut local_eof = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            local_app_r.read_to_end(&mut local_eof),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(local_eof.is_empty());

        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(sent.load(Ordering::Relaxed), total as u64);
        assert_eq!(delivered.load(Ordering::Relaxed), 0);

        let read_chunks = local_counts.read_chunks.load(Ordering::Relaxed);
        let flushes = remote_counts.flush_calls.load(Ordering::Relaxed);
        assert!(
            read_chunks >= 16,
            "expected at least 16 read chunks for 1 MiB+, got {read_chunks}"
        );
        assert!(
            flushes > 0 && flushes < read_chunks / 2,
            "expected threshold-coalesced flushes << read chunks (flushes={flushes}, read_chunks={read_chunks})"
        );
        assert!(
            flushes <= (total / DIRECT_FLUSH_THRESHOLD + 2) as u64,
            "expected at most ~{} flushes, got {flushes}",
            total / DIRECT_FLUSH_THRESHOLD + 2
        );
    }

    #[tokio::test]
    async fn relay_direct_streams_flushes_small_interactive_writes_before_eof() {
        let (local_app, local_proxy) = tokio::io::duplex(64 * 1024);
        let (remote_proxy, remote_app) = tokio::io::duplex(64 * 1024);
        let (mut local_app_r, mut local_app_w) = tokio::io::split(local_app);
        let (mut remote_app_r, mut remote_app_w) = tokio::io::split(remote_app);

        // Wrap both proxies in large `BufWriter`s so small writes never reach the underlying
        // duplex stream unless `poll_flush` is explicitly invoked.
        let (local_counted, local_counts) =
            CountingIo::new(tokio::io::BufWriter::with_capacity(64 * 1024, local_proxy));
        let (remote_counted, remote_counts) =
            CountingIo::new(tokio::io::BufWriter::with_capacity(64 * 1024, remote_proxy));
        let sent = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));

        let relay = tokio::spawn(relay_direct_streams(
            local_counted,
            remote_counted,
            Some((sent.clone(), delivered.clone())),
            None,
        ));

        let req = b"interactive-req!";
        assert_eq!(req.len(), 16);
        local_app_w.write_all(req).await.unwrap();
        // Keep `local_app_w` open (idle reader returns `Poll::Pending`); `c2s` must flush promptly.
        let mut got_req = [0u8; 16];
        tokio::time::timeout(
            Duration::from_millis(500),
            remote_app_r.read_exact(&mut got_req),
        )
        .await
        .expect("small interactive request stalled before EOF")
        .unwrap();
        assert_eq!(&got_req, req);
        assert!(
            remote_counts.flush_calls.load(Ordering::Relaxed) >= 1,
            "expected poll_flush before EOF when reader returned Poll::Pending"
        );

        let resp = b"interactive-rsp!";
        assert_eq!(resp.len(), 16);
        remote_app_w.write_all(resp).await.unwrap();
        // Keep `remote_app_w` open too; `s2c` must flush promptly.
        let mut got_resp = [0u8; 16];
        tokio::time::timeout(
            Duration::from_millis(500),
            local_app_r.read_exact(&mut got_resp),
        )
        .await
        .expect("small interactive response stalled before EOF")
        .unwrap();
        assert_eq!(&got_resp, resp);
        assert!(
            local_counts.flush_calls.load(Ordering::Relaxed) >= 1,
            "expected reverse poll_flush before EOF when reader returned Poll::Pending"
        );

        local_app_w.shutdown().await.unwrap();
        remote_app_w.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(sent.load(Ordering::Relaxed), 16);
        assert_eq!(delivered.load(Ordering::Relaxed), 16);
    }

    struct FlushFailRemote {
        response: Vec<u8>,
        split_at: usize,
        offset: usize,
        flush_failed: bool,
        read_waker: Option<std::task::Waker>,
    }

    impl AsyncRead for FlushFailRemote {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let limit = if self.flush_failed {
                self.response.len()
            } else {
                self.split_at
            };
            if self.offset < limit {
                let n = (limit - self.offset).min(buf.remaining());
                buf.put_slice(&self.response[self.offset..self.offset + n]);
                self.offset += n;
                return Poll::Ready(Ok(()));
            }
            if self.flush_failed && self.offset == self.response.len() {
                return Poll::Ready(Ok(()));
            }
            self.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for FlushFailRemote {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flush_failed = true;
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ShutdownTrackIo {
        shutdown_called: Arc<std::sync::atomic::AtomicBool>,
    }

    impl AsyncRead for ShutdownTrackIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ShutdownTrackIo {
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
            self.shutdown_called.store(true, Ordering::Release);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn relay_direct_streams_flush_error_preserves_reverse_and_read_error_cancels() {
        // Part A: `FlushErr` in `c2s` must NOT cancel `stop`, so `s2c` delivers the full response.
        let expected_resp: Vec<u8> = (0..(128 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
        let remote = FlushFailRemote {
            response: expected_resp.clone(),
            split_at: 64 * 1024,
            offset: 0,
            flush_failed: false,
            read_waker: None,
        };
        let (local_app, local_proxy) = tokio::io::duplex(256 * 1024);
        let (mut local_r, mut local_w) = tokio::io::split(local_app);

        let relay = tokio::spawn(relay_direct_streams(local_proxy, remote, None, None));
        local_w
            .write_all(b"small-request-triggers-flush")
            .await
            .unwrap();

        let mut got_resp = Vec::with_capacity(expected_resp.len());
        tokio::time::timeout(Duration::from_secs(2), local_r.read_to_end(&mut got_resp))
            .await
            .expect("FlushErr wrongly cancelled reverse response delivery")
            .unwrap();
        assert_eq!(got_resp, expected_resp);

        let relay_res = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay did not finish after FlushErr")
            .unwrap();
        assert!(relay_res.is_err(), "expected FlushErr from c2s");

        // Part B: `ReadErr` in `c2s` cancels `stop` (unblocking idle `s2c`) and shuts down peer write.
        let shutdown_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let peer = ShutdownTrackIo {
            shutdown_called: shutdown_called.clone(),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(1),
            relay_direct_streams(ReadErrorIo, peer, None, None),
        )
        .await
        .expect("ReadErr did not cancel reverse stream promptly");
        assert!(res.unwrap_err().to_string().contains("local read failed"));
        assert!(shutdown_called.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn relay_direct_quic_s2c_flushes_interactive_and_coalesces_bulk() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );

        let server_cfg =
            quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));

        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        let accept = async {
            let incoming = server_ep.accept().await.unwrap();
            incoming.await.unwrap()
        };
        let connect = async {
            client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap()
        };
        let (client_conn, server_conn) = tokio::join!(connect, accept);

        let (proxy_send, proxy_recv) = client_conn.open_bi().await.unwrap();
        let (local_app, local_proxy) = tokio::io::duplex(2 * 1024 * 1024);
        let (mut local_app_r, mut local_app_w) = tokio::io::split(local_app);
        let (local_counted, local_counts) =
            CountingIo::new(tokio::io::BufWriter::with_capacity(512 * 1024, local_proxy));
        let sent = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));

        let relay = tokio::spawn(relay_direct_quic(
            local_counted,
            proxy_send,
            proxy_recv,
            Some((sent.clone(), delivered.clone())),
            None,
        ));

        // Send 16 bytes from local -> QUIC so the server accepts the bi-directional stream.
        local_app_w.write_all(b"ping-over-quic!!").await.unwrap();
        let (mut peer_send, mut peer_recv) =
            tokio::time::timeout(Duration::from_secs(2), server_conn.accept_bi())
                .await
                .unwrap()
                .unwrap();
        let mut got_req = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(2), peer_recv.read_exact(&mut got_req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got_req, b"ping-over-quic!!");

        // Interactive s2c write (16 bytes, NO finish/EOF): must flush promptly through BufWriter.
        peer_send.write_all(b"pong-before-eof!").await.unwrap();
        let mut got_interactive = [0u8; 16];
        tokio::time::timeout(
            Duration::from_secs(1),
            local_app_r.read_exact(&mut got_interactive),
        )
        .await
        .expect("interactive QUIC s2c write stalled before EOF")
        .unwrap();
        assert_eq!(&got_interactive, b"pong-before-eof!");
        let interactive_flushes = local_counts.flush_calls.load(Ordering::Relaxed);
        assert!(interactive_flushes >= 1);

        // Bulk s2c transfer (1 MiB + 123 bytes) followed by half-close on both sides.
        let bulk_total = 1024 * 1024 + 123;
        let bulk_payload: Vec<u8> = (0..bulk_total).map(|i| (i % 251) as u8).collect();
        peer_send.write_all(&bulk_payload).await.unwrap();
        peer_send.finish().unwrap();
        local_app_w.shutdown().await.unwrap();

        let mut got_bulk = Vec::with_capacity(bulk_total);
        tokio::time::timeout(
            Duration::from_secs(5),
            local_app_r.read_to_end(&mut got_bulk),
        )
        .await
        .expect("timed out reading bulk QUIC s2c payload")
        .unwrap();
        assert_eq!(got_bulk, bulk_payload);

        let peer_eof = tokio::time::timeout(Duration::from_secs(2), peer_recv.read_to_end(64))
            .await
            .unwrap()
            .unwrap();
        assert!(peer_eof.is_empty());

        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(sent.load(Ordering::Relaxed), 16);
        assert_eq!(delivered.load(Ordering::Relaxed), (16 + bulk_total) as u64);
        let read_chunks = local_counts.read_chunks.load(Ordering::Relaxed);
        let total_flushes = local_counts.flush_calls.load(Ordering::Relaxed);
        assert!(read_chunks >= 1);
        assert!(total_flushes > interactive_flushes);

        client_ep.close(0u32.into(), b"done");
        server_ep.close(0u32.into(), b"done");
    }
}
