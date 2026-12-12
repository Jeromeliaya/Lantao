//! Diagnostic-only passive observations. Copied byte-identically into two pinned source parents.
//! No payload, authentication material, target name, session or resume key is serialized.
use crate::core::BoxIo;
use serde::Serialize;
use std::{
    any::Any,
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, BufWriter, IoSlice, Write},
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const EVENT_CAPACITY: usize = 131_072;
pub const CONNECTION_CAPACITY: usize = 4096;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static TRACE: OnceLock<Trace> = OnceLock::new();

#[derive(Clone, Copy, Default)]
pub struct Meta { pub conn: u64, pub stream: u32 }
impl Meta {
    pub fn new(conn: u64, stream: u32) -> Self { Self { conn, stream } }
}
pub fn id() -> u64 { NEXT_ID.fetch_add(1, Ordering::Relaxed) }

#[derive(Serialize)]
struct Calibration { mono_before_ns: u64, unix_ns: u64, mono_after_ns: u64 }
#[derive(Serialize)]
struct Event {
    event: &'static str, seq: u64, t_ns: u64, conn: u64, stream: u32, path: u64,
    a: u64, b: u64, c: u64, d: u64, e: u64,
}
#[derive(Default)]
struct CipherCounts { tx: AtomicU64, rx: AtomicU64 }
#[derive(Serialize)]
struct Connection {
    conn: u64, kind: &'static str, local_ip: String, local_port: u16,
    peer_ip: String, peer_port: u16,
    #[serde(skip)] counts: Arc<CipherCounts>,
}
#[derive(Serialize)]
struct Records {
    schema: &'static str, role: &'static str, pid: u32,
    event_capacity: usize, connection_capacity: usize,
    overflow_events: u64, overflow_connections: u64, parser_errors: u64,
    complete: bool, start_calibration: Calibration, end_calibration: Calibration,
    connections: Vec<Connection>, events: Vec<Event>,
    #[serde(skip)] next_seq: u64,
    #[serde(skip)] sealed: bool,
}
impl Records {
    fn push(&mut self, mut event: Event) {
        self.next_seq += 1;
        if self.events.len() == EVENT_CAPACITY { self.overflow_events += 1; return; }
        event.seq = self.next_seq;
        self.events.push(event);
    }
}
struct Trace { origin: Instant, output: PathBuf, records: Mutex<Records> }
impl Trace {
    fn ns(&self) -> u64 { self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64 }
    fn calibration(&self) -> Calibration {
        let before = self.ns();
        let unix = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_or(0, |x| x.as_nanos().min(u64::MAX as u128) as u64);
        Calibration { mono_before_ns: before, unix_ns: unix, mono_after_ns: self.ns() }
    }
}
fn lock_records(t: &Trace) -> std::sync::MutexGuard<'_, Records> {
    t.records.lock().unwrap_or_else(|p| p.into_inner())
}
pub fn emit(event: &'static str, m: Meta, path: u64, a: u64, b: u64, c: u64, d: u64, e: u64) {
    let Some(t) = TRACE.get() else { return };
    let mut r = lock_records(t);
    if r.sealed { return; }
    r.push(Event { event, seq: 0, t_ns: t.ns(), conn: m.conn, stream: m.stream, path, a, b, c, d, e });
}
pub fn mark(event: &'static str, m: Meta, path: u64, a: u64, b: u64, c: u64) {
    emit(event, m, path, a, b, c, 0, 0);
}
fn parser_error(m: Meta, offset: u64, code: u64) {
    if let Some(t) = TRACE.get() {
        let mut r = lock_records(t);
        if !r.sealed { r.parser_errors += 1; }
    }
    mark("parser_error", m, 0, offset, code, 0);
}

/// Only explicit `run` commands activate or create files. Setup/version/import stay untouched.
pub struct ProcessGuard { active: bool }
impl ProcessGuard {
    pub fn new(role: &'static str) -> Self {
        if std::env::args().nth(1).as_deref() != Some("run") { return Self { active: false }; }
        let Some(dir) = std::env::var_os("LANTAO_PROTOCOL_TRACE_DIR") else { return Self { active: false }; };
        let origin = Instant::now();
        let zero = || Calibration { mono_before_ns: 0, unix_ns: 0, mono_after_ns: 0 };
        let trace = Trace {
            origin, output: PathBuf::from(dir).join(format!("{role}-{}.json", std::process::id())),
            records: Mutex::new(Records {
                schema: "mux-protocol-v1", role, pid: std::process::id(),
                event_capacity: EVENT_CAPACITY, connection_capacity: CONNECTION_CAPACITY,
                overflow_events: 0, overflow_connections: 0, parser_errors: 0, complete: false,
                start_calibration: zero(), end_calibration: zero(),
                connections: Vec::with_capacity(CONNECTION_CAPACITY), events: Vec::with_capacity(EVENT_CAPACITY),
                next_seq: 0, sealed: false,
            }),
        };
        let active = TRACE.set(trace).is_ok();
        if active {
            let t = TRACE.get().unwrap();
            lock_records(t).start_calibration = t.calibration();
            mark("process_begin", Meta::default(), 0, 0, 0, 0);
        }
        Self { active }
    }
}
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if !self.active { return; }
        mark("process_return", Meta::default(), 0, 0, 0, 0);
        let Some(t) = TRACE.get() else { return };
        let result = (|| -> io::Result<()> {
            if let Some(parent) = t.output.parent() { fs::create_dir_all(parent)?; }
            // create_new deliberately refuses a reused role/PID output path.
            let file = OpenOptions::new().write(true).create_new(true).open(&t.output)?;
            let mut out = BufWriter::new(file);
            let mut r = lock_records(t);
            r.end_calibration = t.calibration();
            // Binary wrappers drop the runtime, tasks and framers before this guard.
            // Complete means sampling ended; partial observations/parser errors remain
            // explicit fail-closed evidence and are never converted into success.
            r.complete = true;
            r.sealed = true;
            serde_json::to_writer(&mut out, &*r).map_err(io::Error::other)?;
            out.write_all(b"\n")?;
            out.flush()
        })();
        if let Err(error) = result { eprintln!("protocol trace persistence failed: {error}"); }
    }
}

pub struct Stage { end: &'static str, m: Meta, path: u64, a: u64 }
impl Stage {
    pub fn new(begin: &'static str, end: &'static str, m: Meta, path: u64, a: u64) -> Self {
        mark(begin, m, path, a, 0, 0); Self { end, m, path, a }
    }
}
impl Drop for Stage { fn drop(&mut self) { mark(self.end, self.m, self.path, self.a, 0, 0); } }

fn register(kind: &'static str, local: SocketAddr, peer: SocketAddr) -> u64 {
    let conn = id();
    if let Some(t) = TRACE.get() {
        let mut r = lock_records(t);
        if r.connections.len() == CONNECTION_CAPACITY { r.overflow_connections += 1; return conn; }
        r.connections.push(Connection { conn, kind, local_ip: local.ip().to_string(), local_port: local.port(),
            peer_ip: peer.ip().to_string(), peer_port: peer.port(), counts: Arc::new(CipherCounts::default()) });
    }
    mark("connection", Meta::new(conn, 0), 0, 0, 0, 0);
    conn
}
pub fn socket(socket: &tokio::net::TcpStream, kind: &'static str) -> u64 {
    match (socket.local_addr(), socket.peer_addr()) {
        (Ok(local), Ok(peer)) => register(kind, local, peer),
        _ => { parser_error(Meta::default(), 0, 10); 0 }
    }
}
pub fn socket_id(socket: &tokio::net::TcpStream, kind: &'static str) -> u64 {
    if let (Some(t), Ok(local), Ok(peer)) = (TRACE.get(), socket.local_addr(), socket.peer_addr()) {
        let r = lock_records(t);
        if let Some(c) = r.connections.iter().rev().find(|c| c.kind == kind && c.local_ip == local.ip().to_string()
            && c.local_port == local.port() && c.peer_ip == peer.ip().to_string() && c.peer_port == peer.port()) {
            return c.conn;
        }
    }
    self::socket(socket, kind)
}
fn counters(conn: u64) -> Arc<CipherCounts> {
    TRACE.get().and_then(|t| lock_records(t).connections.iter().find(|c| c.conn == conn).map(|c| c.counts.clone()))
        .unwrap_or_default()
}
pub fn raw_counts(conn: u64) -> (u64, u64) {
    let c = counters(conn); (c.tx.load(Ordering::Acquire), c.rx.load(Ordering::Acquire))
}
pub fn batch(event: &'static str, conn: u64, batch: u64, bytes: usize, outcome: Option<bool>) {
    let Some(t)=TRACE.get() else {return};
    let mut r=lock_records(t);
    if r.sealed {return;}
    let (tx,rx)=r.connections.iter().find(|x|x.conn==conn).map_or((0,0),|x|
        (x.counts.tx.load(Ordering::Acquire),x.counts.rx.load(Ordering::Acquire)));
    let result=match outcome {None=>0,Some(true)=>1,Some(false)=>2};
    r.push(Event {event,seq:0,t_ns:t.ns(),conn,stream:0,path:0,a:batch,b:bytes as u64,c:tx,d:rx,e:result});
}
fn raw_accepted(counts:&CipherCounts, m:Meta, tx:bool, n:usize) {
    let counter=if tx {&counts.tx} else {&counts.rx};
    let Some(t)=TRACE.get() else {counter.fetch_add(n as u64,Ordering::AcqRel);return};
    let mut r=lock_records(t);
    let start=counter.fetch_add(n as u64,Ordering::AcqRel);
    if r.sealed {return;}
    let event=if tx {"raw_tx"} else if n==0 {"raw_rx_eof"} else {"raw_rx"};
    r.push(Event {event,seq:0,t_ns:t.ns(),conn:m.conn,stream:m.stream,path:0,a:start,b:start+n as u64,c:n as u64,d:0,e:0});
}

/// Carries an identity above TLS or above a MuxStream, without changing forwarding calls.
pub struct TaggedIo { inner: BoxIo, meta: Meta }
pub fn tag<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(inner: T, meta: Meta) -> BoxIo {
    Box::new(TaggedIo { inner: Box::new(inner), meta })
}
pub fn metadata(value: &dyn Any) -> Meta {
    value.downcast_ref::<TaggedIo>().map_or(Meta::default(), |x| x.meta)
}
impl AsyncRead for TaggedIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
impl AsyncWrite for TaggedIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_shutdown(cx) }
    fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, b)
    }
}

/// Inserted below TLS before its handshake; offsets count bytes actually accepted by TCP.
pub struct RawIo<T> { inner: T, meta: Meta, counts: Arc<CipherCounts>, write_pending: bool, read_pending: bool }
impl<T> RawIo<T> {
    pub fn new(inner: T, conn: u64) -> Self {
        Self { inner, meta: Meta::new(conn, 0), counts: counters(conn), write_pending: false, read_pending: false }
    }
    fn wrote(&mut self, result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Pending if !self.write_pending => { self.write_pending = true; mark("raw_tx_pending", self.meta, 0, 0, 0, 0); }
            Poll::Ready(Ok(n)) => {
                if self.write_pending { mark("raw_tx_resume", self.meta, 0, 0, 0, 0); self.write_pending = false; }
                raw_accepted(&self.counts, self.meta, true, *n);
            }
            Poll::Ready(Err(_)) => mark("raw_tx_error", self.meta, 0, 0, 0, 0),
            _ => {}
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for RawIo<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut(); let before = b.filled().len();
        let had_room = b.remaining() > 0;
        let result = Pin::new(&mut this.inner).poll_read(cx, b);
        // A legal zero-capacity poll says nothing about transport EOF or readiness.
        if !had_room { return result; }
        match &result {
            Poll::Pending if !this.read_pending => { this.read_pending = true; mark("raw_rx_pending", this.meta, 0, 0, 0, 0); }
            Poll::Ready(Ok(())) => {
                if this.read_pending { mark("raw_rx_resume", this.meta, 0, 0, 0, 0); this.read_pending = false; }
                let n = b.filled().len() - before;
                raw_accepted(&this.counts, this.meta, false, n);
            }
            Poll::Ready(Err(_)) => mark("raw_rx_error", this.meta, 0, 0, 0, 0),
            _ => {}
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for RawIo<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut(); let result = Pin::new(&mut this.inner).poll_write(cx, b); this.wrote(&result); result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.get_mut().inner).poll_flush(cx) }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.get_mut().inner).poll_shutdown(cx) }
    fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut(); let result = Pin::new(&mut this.inner).poll_write_vectored(cx, b); this.wrote(&result); result
    }
}

/// Fixed-memory parser: only the first 96 body bytes and final byte are retained transiently.
/// Entire payloads and secret fields never enter Events or JSON.
/// HELLO is a bounded structural observation (minimum size/fixed path field), not a full
/// bincode validator. Only the real typed server_hello event proves successful HELLO decode.
struct Framer {
    prefix: [u8; 4], prefix_used: usize, len: usize, seen: usize,
    header: [u8; 96], header_used: usize, last: u8, total: u64, start: u64,
    failed: bool, frames: u64,
}
impl Default for Framer {
    fn default() -> Self { Self { prefix:[0;4],prefix_used:0,len:0,seen:0,header:[0;96],header_used:0,last:0,total:0,start:0,failed:false,frames:0 } }
}
impl Framer {
    fn fail(&mut self, m: Meta, code: u64) { if !self.failed { parser_error(m, self.total, code); } self.failed = true; }
    fn feed(&mut self, mut input: &[u8], m: Meta, path: &mut u64, event: &'static str) {
        if self.failed { self.total += input.len() as u64; return; }
        while !input.is_empty() {
            if self.prefix_used < 4 {
                if self.prefix_used == 0 { self.start = self.total; }
                let n = (4 - self.prefix_used).min(input.len());
                self.prefix[self.prefix_used..self.prefix_used + n].copy_from_slice(&input[..n]);
                self.prefix_used += n; self.total += n as u64; input = &input[n..];
                if self.prefix_used < 4 { continue; }
                self.len = u32::from_be_bytes(self.prefix) as usize;
                if self.len < 4 || self.len > crate::wire::MAX_FRAME { self.fail(m, 1); return; }
            }
            let n = (self.len - self.seen).min(input.len());
            let h = n.min(96usize.saturating_sub(self.header_used));
            self.header[self.header_used..self.header_used + h].copy_from_slice(&input[..h]);
            self.header_used += h;
            if n != 0 { self.last = input[n - 1]; }
            self.seen += n; self.total += n as u64; input = &input[n..];
            if self.seen == self.len {
                let kind = u32::from_le_bytes(self.header[..4].try_into().unwrap());
                let mut detail = 0; let mut fin = 0;
                let valid = match kind {
                    0 if self.len >= 150 => {
                        *path = u64::from_le_bytes(self.header[78..86].try_into().unwrap()); *path != 0
                    }
                    1 | 4 if self.len == 13 => {
                        detail = u64::from_le_bytes(self.header[4..12].try_into().unwrap());
                        fin = self.last as u64; self.last <= 1
                    }
                    3 if self.len >= 21 => {
                        detail = u64::from_le_bytes(self.header[4..12].try_into().unwrap());
                        let payload = u64::from_le_bytes(self.header[12..20].try_into().unwrap());
                        fin = self.last as u64; payload == (self.len - 21) as u64 && self.last <= 1
                    }
                    5 | 6 | 7 if self.len == 12 => { detail=u64::from_le_bytes(self.header[4..12].try_into().unwrap()); true },
                    9 if self.len == 4 => true,
                    2 | 11 if self.len >= 12 => u64::from_le_bytes(self.header[4..12].try_into().unwrap()) == (self.len - 12) as u64,
                    _ => false,
                };
                if !valid { self.fail(m, 2); return; }
                emit(event, m, *path, self.start, self.total, kind as u64, detail, fin);
                self.frames += 1;
                self.prefix_used = 0; self.len = 0; self.seen = 0; self.header_used = 0;
                self.header.fill(0); self.prefix.fill(0);
            }
        }
    }
    fn finish(&mut self, m: Meta) { if self.prefix_used != 0 && !self.failed { self.fail(m, 3); } }
}
pub struct StreamObserver { meta: Meta, path: u64, tx: Framer, rx: Framer, tx_pending: bool, rx_pending: bool, rx_eof: bool }
impl StreamObserver {
    pub fn new(meta: Meta) -> Self { Self { meta, path: 0, tx: Framer::default(), rx: Framer::default(), tx_pending: false, rx_pending: false, rx_eof: false } }
    pub fn wrote(&mut self, input: &[u8], result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Ready(Ok(n)) => {
                if self.tx_pending { mark("duplex_tx_resume", self.meta, self.path, 0, 0, 0); self.tx_pending = false; }
                let start = self.tx.total;
                self.tx.feed(&input[..*n], self.meta, &mut self.path, "core_frame_tx");
                mark("duplex_tx", self.meta, self.path, start, self.tx.total, *n as u64);
            }
            Poll::Pending if !self.tx_pending => { self.tx_pending = true; mark("duplex_tx_pending", self.meta, self.path, self.tx.total, 0, 0); }
            Poll::Ready(Err(_)) => mark("duplex_tx_error", self.meta, self.path, self.tx.total, 0, 0),
            _ => {}
        }
    }
    pub fn read(&mut self, input: &[u8], result: &Poll<io::Result<()>>) {
        match result {
            Poll::Ready(Ok(())) => {
                if self.rx_pending { mark("duplex_rx_resume", self.meta, self.path, 0, 0, 0); self.rx_pending = false; }
                let start = self.rx.total;
                self.rx.feed(input, self.meta, &mut self.path, "core_frame_rx");
                mark("duplex_rx", self.meta, self.path, start, self.rx.total, input.len() as u64);
                if input.is_empty() && !self.rx_eof { self.rx_eof = true; self.rx.finish(self.meta); mark("duplex_rx_eof", self.meta, self.path, self.rx.total, 0, 0); }
            }
            Poll::Pending if !self.rx_pending => { self.rx_pending = true; mark("duplex_rx_pending", self.meta, self.path, self.rx.total, 0, 0); }
            Poll::Ready(Err(_)) => mark("duplex_rx_error", self.meta, self.path, self.rx.total, 0, 0),
            _ => {}
        }
    }
}
impl Drop for StreamObserver { fn drop(&mut self) { self.tx.finish(self.meta); self.rx.finish(self.meta); } }

/// Per-boundary stream offsets are capped, including sequential stream incarnations.
#[derive(Default)]
pub struct Offsets { values: HashMap<u32, u64>, overflowed: bool }
impl Offsets {
    pub fn peek(&self,m:Meta,bytes:u64)->(u64,u64) {
        let start=self.values.get(&m.stream).copied().unwrap_or(0); (start,start.saturating_add(bytes))
    }
    pub fn advance(&mut self, m: Meta, bytes: u64) -> (u64,u64) {
        if m.stream == 0 { return (0,0); }
        if !self.values.contains_key(&m.stream) && self.values.len() == CONNECTION_CAPACITY {
            if !self.overflowed { parser_error(m,0,11); self.overflowed=true; }
            return (0,0);
        }
        let value=self.values.entry(m.stream).or_default(); let start=*value;
        if let Some(end)=start.checked_add(bytes) { *value=end; (start,end) }
        else { parser_error(m,start,12); (start,start) }
    }
}

/// Frame channel wait observations bracket the original future; no reserve/yield is added.
pub struct Wait { meta: Meta, start: &'static str, end: &'static str, a: u64, b: u64, done: bool }
impl Wait {
    pub fn new(start: &'static str, end: &'static str, meta: Meta, a: u64, b: u64) -> Self {
        mark(start, meta, 0, a, b, 0); Self { meta, start, end, a, b, done: false }
    }
    pub fn done(&mut self, ok: bool) { mark(self.end, self.meta, 0, self.a, self.b, ok as u64); self.done = true; }
}
impl Drop for Wait { fn drop(&mut self) { if !self.done { mark("wait_cancelled", self.meta, 0, self.a, self.b, if self.start == "channel_send_begin" { 1 } else { 2 }); } } }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{self, Ack, Frame, Hello, Mode};
    use tokio::io::AsyncWriteExt;
    fn encoded(frame: Frame) -> Vec<u8> { let body = wire::encode(&frame).unwrap(); let mut out = (body.len() as u32).to_be_bytes().to_vec(); out.extend(body); out }
    fn hello() -> Vec<u8> {
        encoded(Frame::Hello(Hello { version: 3, timestamp: 1, nonce: [0xa1;16], auth_tag: [0xb2;32], session:[0xc3;16], path_id:42,
            mode:Mode::Tcp,resume_key:[0xd4;32],create:true,target:Some("DO_NOT_EXPORT_TARGET".into()),received:Ack::default(),activate:true,
            initial_data:b"DO_NOT_EXPORT_PAYLOAD".to_vec(),padding:Vec::new() }))
    }
    #[test]
    fn protocol_framer_handles_every_partial_boundary() {
        let mut bytes = hello(); bytes.extend(encoded(Frame::Data { offset:123, payload:vec![71;65536], fin:false })); bytes.extend(encoded(Frame::Ack(Ack { next:123, fin:true })));
        for split in 1..=96 {
            let mut p = Framer::default(); let mut path=0;
            for chunk in bytes.chunks(split) { p.feed(chunk,Meta::new(7,9),&mut path,"test_frame"); }
            p.finish(Meta::default()); assert!(!p.failed); assert_eq!(path,42); assert_eq!(p.frames,3); assert_eq!(p.total,bytes.len() as u64);
        }
    }
    #[test]
    fn protocol_framer_rejects_corruption_and_partial_eof() {
        for bytes in [vec![0,0,0,0],vec![0,2,0,0],encoded(Frame::MuxOpen(crate::wire::MuxOpen { version:3,timestamp:1,nonce:[0;16],auth_tag:[0;32],padding:vec![] }))] {
            let mut p=Framer::default(); p.feed(&bytes,Meta::default(),&mut 0,"test"); assert!(p.failed);
        }
        let bytes=hello(); let mut p=Framer::default(); p.feed(&bytes[..bytes.len()-1],Meta::default(),&mut 0,"test"); p.finish(Meta::default()); assert!(p.failed);
        let mut bytes=encoded(Frame::Data {offset:0,payload:vec![1,2,3],fin:false}); bytes[4+12]=4;
        let mut p=Framer::default(); p.feed(&bytes,Meta::default(),&mut 0,"test"); assert!(p.failed);
    }
    #[test]
    fn protocol_event_has_only_metadata_fields() {
        let out=serde_json::to_string(&Event {event:"core_frame_tx",seq:1,t_ns:2,conn:3,stream:4,path:42,a:0,b:100,c:0,d:0,e:0}).unwrap();
        for forbidden in ["DO_NOT_EXPORT_TARGET","DO_NOT_EXPORT_PAYLOAD","auth","resume","session","payload"] { assert!(!out.contains(forbidden)); }
        assert!(std::mem::size_of::<Framer>() < 256);
    }
    #[test]
    fn protocol_collector_stops_at_capacity_and_reports_overflow() {
        let zero=||Calibration {mono_before_ns:0,unix_ns:0,mono_after_ns:0};
        let mut r=Records {schema:"mux-protocol-v1",role:"test",pid:1,event_capacity:EVENT_CAPACITY,connection_capacity:CONNECTION_CAPACITY,
            overflow_events:0,overflow_connections:0,parser_errors:0,complete:false,start_calibration:zero(),end_calibration:zero(),
            connections:Vec::new(),events:Vec::with_capacity(EVENT_CAPACITY),next_seq:0,sealed:false};
        for _ in 0..EVENT_CAPACITY+3 { r.push(Event {event:"bounded",seq:0,t_ns:0,conn:0,stream:0,path:0,a:0,b:0,c:0,d:0,e:0}); }
        assert_eq!(r.events.len(),EVENT_CAPACITY); assert_eq!(r.events.capacity(),EVENT_CAPACITY); assert_eq!(r.overflow_events,3);
        assert_eq!(r.events.last().unwrap().seq,EVENT_CAPACITY as u64);
        let mut offsets=Offsets::default();
        for stream in 1..=CONNECTION_CAPACITY as u32 {assert_eq!(offsets.advance(Meta::new(1,stream),7),(0,7));}
        offsets.advance(Meta::new(1,CONNECTION_CAPACITY as u32+1),8);
        assert_eq!(offsets.values.len(),CONNECTION_CAPACITY); assert!(offsets.overflowed);
    }
    #[test]
    fn protocol_stream_observer_uses_only_accepted_bytes_and_eof() {
        let bytes=hello(); let mut o=StreamObserver::new(Meta::new(1,1));
        o.wrote(&bytes,&Poll::Pending); assert_eq!(o.tx.total,0);
        o.wrote(&bytes,&Poll::Ready(Ok(3))); assert_eq!(o.tx.total,3);
        o.wrote(&bytes[3..],&Poll::Ready(Ok(bytes.len()-3)));
        assert_eq!(o.path,42); assert_eq!(o.tx.frames,1); assert!(!o.tx.failed);
        let ready=encoded(Frame::Ready(Ack::default()));
        o.read(&ready[..2],&Poll::Ready(Ok(()))); o.read(&ready[2..],&Poll::Ready(Ok(())));
        o.read(&[],&Poll::Ready(Ok(()))); assert!(o.rx_eof); assert!(!o.rx.failed); assert_eq!(o.rx.frames,1);
        let mut truncated=StreamObserver::new(Meta::default());
        truncated.read(&ready[..2],&Poll::Ready(Ok(()))); truncated.read(&[],&Poll::Ready(Ok(()))); assert!(truncated.rx.failed);
    }
    struct EmptyAwareRead { polls:usize, eof:bool }
    impl AsyncRead for EmptyAwareRead {
        fn poll_read(mut self:Pin<&mut Self>,_:&mut Context<'_>,b:&mut ReadBuf<'_>)->Poll<io::Result<()>> {
            self.polls+=1;
            if b.remaining()==0 || self.eof {Poll::Ready(Ok(()))} else {Poll::Pending}
        }
    }
    #[test]
    fn protocol_raw_zero_capacity_read_does_not_report_eof_or_resume() {
        let mut raw=RawIo::new(EmptyAwareRead {polls:0,eof:false},5678);
        let mut cx=Context::from_waker(std::task::Waker::noop());
        let mut one=[0u8;1]; let mut nonempty=ReadBuf::new(&mut one);
        assert!(Pin::new(&mut raw).poll_read(&mut cx,&mut nonempty).is_pending());
        assert!(raw.read_pending);
        let mut zero=[]; let mut empty=ReadBuf::new(&mut zero);
        assert!(matches!(Pin::new(&mut raw).poll_read(&mut cx,&mut empty),Poll::Ready(Ok(()))));
        assert!(raw.read_pending,"zero-capacity poll must not resolve the prior Pending observation");
        assert_eq!(raw.inner.polls,2); assert_eq!(raw.counts.rx.load(Ordering::Acquire),0);
        raw.inner.eof=true;
        assert!(matches!(Pin::new(&mut raw).poll_read(&mut cx,&mut nonempty),Poll::Ready(Ok(()))));
        assert!(!raw.read_pending,"a nonempty-capacity EOF is a real observation");
        assert_eq!(raw.inner.polls,3);
    }
    struct Partial { bytes:Vec<u8>, pending:bool }
    impl AsyncWrite for Partial {
        fn poll_write(mut self:Pin<&mut Self>,cx:&mut Context<'_>,b:&[u8])->Poll<io::Result<usize>> {
            if !self.pending { self.pending=true; cx.waker().wake_by_ref(); return Poll::Pending; }
            self.pending=false; let n=b.len().min(3); self.bytes.extend_from_slice(&b[..n]); Poll::Ready(Ok(n))
        }
        fn poll_flush(self:Pin<&mut Self>,_:&mut Context<'_>)->Poll<io::Result<()>> {Poll::Ready(Ok(()))}
        fn poll_shutdown(self:Pin<&mut Self>,_:&mut Context<'_>)->Poll<io::Result<()>> {Poll::Ready(Ok(()))}
    }
    #[tokio::test]
    async fn protocol_raw_wrapper_preserves_partial_pending_bytes() {
        let mut raw=RawIo::new(Partial {bytes:Vec::new(),pending:false},1234);
        raw.write_all(b"1234567890").await.unwrap(); raw.flush().await.unwrap();
        assert_eq!(raw.inner.bytes,b"1234567890"); assert_eq!(raw.counts.tx.load(Ordering::Acquire),10);
    }
}
