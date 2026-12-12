#!/usr/bin/env python3
"""Apply metadata-only instrumentation to one of two clean, pinned diagnostic parents.
No subprocess builds, network operations or production trees are accepted.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

BASELINE = 'dcb360757c3d32cc835a443dbf567620430c1d1e'
CANDIDATE = 'a83c0173ba307f6fa1a098be1c3ec268635b3564'
PARENTS = {BASELINE, CANDIDATE}
MODULE = 'src/protocol_diagnostic.rs'
FILES = ('src/lib.rs', 'src/core.rs', 'src/mux.rs', 'src/client.rs', 'src/server.rs',
         'src/transport.rs', 'src/socks.rs', 'src/bin/lantao-client.rs', 'src/bin/lantao-server.rs')
D = 'crate::protocol_diagnostic'

class PatchError(ValueError):
    pass

def once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise PatchError(f'{label}: expected exactly one anchor, found {count}: {old[:100]!r}')
    return text.replace(old, new, 1)

def section(text: str, start: str, end: str, fn, label: str) -> str:
    if text.count(start) != 1 or text.count(end) != 1:
        raise PatchError(f'{label}: nonunique section boundaries')
    a = text.index(start); b = text.index(end, a)
    return text[:a] + fn(text[a:b]) + text[b:]

def transform(inputs: dict[str, str], parent: str) -> dict[str, str]:
    if parent not in PARENTS:
        raise PatchError('unsupported source parent')
    out = dict(inputs)
    def rep(file, old, new, label=None):
        out[file] = once(out[file], old, new, label or file)
    rep('src/lib.rs', 'pub mod mux;\n', 'pub mod mux;\npub mod protocol_diagnostic;\n')
    for role in ('client', 'server'):
        file = f'src/bin/lantao-{role}.rs'
        rep(file, '#[tokio::main]\nasync fn main() -> Result<()> {\n',
            f'fn main() -> Result<()> {{\n'
            f'    let _protocol_trace = lantao_proxy::protocol_diagnostic::ProcessGuard::new("{role}");\n'
            '    let runtime = tokio::runtime::Builder::new_multi_thread()\n'
            '        .enable_all()\n'
            '        .build()\n'
            '        .expect("Failed building the Runtime");\n'
            '    runtime.block_on(protocol_async_main())\n'
            '}\n\n'
            'async fn protocol_async_main() -> Result<()> {\n')
    rep('src/core.rs',
        'pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}\nimpl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}',
        f'pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {{\n    fn diagnostic_meta(&self) -> {D}::Meta;\n}}\n'
        f'impl<T: AsyncRead + AsyncWrite + Unpin + Send + \'static> AsyncIo for T {{\n    fn diagnostic_meta(&self) -> {D}::Meta {{ {D}::metadata(self) }}\n}}')
    rep('src/core.rs', 'pub struct Peer {\n', 'pub struct Peer {\n    pub(crate) diagnostic_id: u64,\n')
    rep('src/core.rs', '        let peer = Arc::new(Self {\n', f'        let peer = Arc::new(Self {{\n            diagnostic_id: {D}::id(),\n')
    rep('src/core.rs', ') -> Result<()> {\n    ensure!(!cfg.heartbeat.is_zero(), "heartbeat must be nonzero");',
        f') -> Result<()> {{\n    let _protocol_carrier = {D}::Stage::new("carrier_begin", "carrier_end", io.as_ref().diagnostic_meta(), path_id, peer.diagnostic_id);\n    ensure!(!cfg.heartbeat.is_zero(), "heartbeat must be nonzero");')

    # Raw observer starts before TLS; a TaggedIo carries the same identity above TLS.
    rep('src/transport.rs', '        let tls = self.connector.connect(name, socket).await?;',
        f'        let diagnostic_conn = {D}::socket(&socket, "transport");\n        let tls = self.connector.connect(name, {D}::RawIo::new(socket, diagnostic_conn)).await?;')
    rep('src/transport.rs', '        Ok(Box::new(tls))\n', f'        Ok({D}::tag(tls, {D}::Meta::new(diagnostic_conn, 0)))\n')
    rep('src/server.rs', '                let (socket, addr) = accepted?;',
        f'                let (socket, addr) = accepted?;\n                let diagnostic_conn = {D}::socket(&socket, "transport");')
    rep('src/server.rs', 'acceptor.accept(socket))', f'acceptor.accept({D}::RawIo::new(socket, diagnostic_conn)))')
    rep('src/server.rs', '                        let io: core::BoxIo = Box::new(tls);',
        f'                        let io: core::BoxIo = {D}::tag(tls, {D}::Meta::new(diagnostic_conn, 0));')
    rep('src/client.rs', '                let (socket, _) = accepted?;',
        f'                let (socket, _) = accepted?;\n                let _ = {D}::socket(&socket, "socks");')
    def socks5(s):
        s = once(s, '    let mut head = [0u8; 2];', f'    let diagnostic_local = {D}::socket_id(&socket, "socks");\n    let mut head = [0u8; 2];', 'socks local identity')
        anchor = '            if let Err(e) =\n'
        if parent == BASELINE:
            # Baseline Peer::start_with_config is intentionally left as-is.
            pass
        s = once(s, anchor, f'            {D}::mark("local_peer", {D}::Meta::new(diagnostic_local, 0), 0, peer.diagnostic_id, 0, 0);\n' + anchor, 'socks peer link')
        return s
    out['src/socks.rs'] = section(out['src/socks.rs'], 'async fn handle_socks5(', '#[derive(Debug, PartialEq, Eq)]', socks5, 'SOCKS5')
    def http(s):
        s = once(s, '    let (target, prepend) = prepare_http_inbound(&mut socket).await?;',
                 f'    let diagnostic_local = {D}::socket_id(&socket, "socks");\n    let (target, prepend) = prepare_http_inbound(&mut socket).await?;', 'HTTP identity')
        s = once(s, '    if let Err(e) = client::start_tcp_session(',
                 f'    {D}::mark("local_peer", {D}::Meta::new(diagnostic_local, 0), 0, peer.diagnostic_id, 0, 0);\n    if let Err(e) = client::start_tcp_session(', 'HTTP peer link')
        return s
    out['src/socks.rs'] = section(out['src/socks.rs'], 'async fn handle_http(', 'async fn prepare_http_inbound', http, 'HTTP')

    def attach(s):
        s = once(s, '    let cfg = &connector.cfg;', f'    let cfg = &connector.cfg;\n    let _protocol_attach = {D}::Stage::new("attach_begin", "attach_end", {D}::Meta::default(), 0, peer.diagnostic_id);', 'attach begin')
        s = once(s, '        let initial_data = if create {',
                 f'        let diagnostic_meta = io.as_ref().diagnostic_meta();\n        {D}::mark("attach_open", diagnostic_meta, 0, peer.diagnostic_id, 0, 0);\n        {D}::mark("snapshot_begin", diagnostic_meta, 0, peer.diagnostic_id, 0, 0);\n        let initial_data = if create {{', 'attach open')
        s = once(s, '            Vec::new()\n        };',
                 f'            Vec::new()\n        }};\n        {D}::mark("snapshot_end", diagnostic_meta, 0, peer.diagnostic_id, initial_data.len() as u64, 0);', 'snapshot end')
        s = once(s, '        let path_id = hello.path_id;',
                 f'        let path_id = hello.path_id;\n        {D}::mark("path_bind", diagnostic_meta, path_id, peer.diagnostic_id, create as u64, 0);', 'path binding')
        s = once(s, '            wire::write_padded(&mut io, &Frame::Hello(hello), cfg.padding_max_bytes).await?;',
                 f'            {D}::mark("client_hello_begin", diagnostic_meta, path_id, 0, 0, 0);\n            wire::write_padded(&mut io, &Frame::Hello(hello), cfg.padding_max_bytes).await?;\n            {D}::mark("client_hello_end", diagnostic_meta, path_id, 0, 0, 0);', 'hello timing')
        s = once(s, '                Frame::Ready(ack) => peer.apply_ack(ack).await?,',
                 f'                Frame::Ready(ack) => {{\n                    {D}::mark("client_ready_read", diagnostic_meta, path_id, ack.next, ack.fin as u64, 0);\n                    peer.apply_ack(ack).await?\n                }},', 'ready timing')
        return s
    out['src/client.rs'] = section(out['src/client.rs'], 'async fn attach(', '/// Send one local control command', attach, 'attach')
    def handle_mux(s):
        return once(s, '    if hello.version != VERSION',
                    f'    {D}::mark("server_hello", io.as_ref().diagnostic_meta(), hello.path_id, hello.create as u64, hello.initial_data.len() as u64, 0);\n    if hello.version != VERSION', 'server HELLO')
    out['src/server.rs'] = section(out['src/server.rs'], 'async fn handle_mux_stream(', 'fn looks_like_http(', handle_mux, 'server HELLO')
    def authenticated(s):
        s = once(s, '    let prepared = match prepare(',
                 f'    let diagnostic_meta = io.as_ref().diagnostic_meta();\n    let diagnostic_path = hello.path_id;\n    let diagnostic_prepare = {D}::Stage::new("server_prepare_begin", "server_prepare_end", diagnostic_meta, diagnostic_path, 0);\n    let prepared = match prepare(', 'server prepare')
        s = once(s, '    match prepared {', '    drop(diagnostic_prepare);\n    match prepared {', 'prepare finish')
        s = once(s, '            let ready = wire::write_padded(',
                 f'            {D}::mark("server_ready_begin", diagnostic_meta, diagnostic_path, 0, 0, 0);\n            let ready = wire::write_padded(', 'READY begin')
        s = once(s, '            if let Err(error) = ready {',
                 f'            {D}::mark("server_ready_end", diagnostic_meta, diagnostic_path, ready.is_ok() as u64, 0, 0);\n            if let Err(error) = ready {{', 'READY end')
        return s
    out['src/server.rs'] = section(out['src/server.rs'], 'async fn handle_authenticated_hello(', 'async fn send_error(', authenticated, 'authenticated HELLO')
    def prepare(s):
        s = once(s, '        let socket = connect_target(&addresses).await?;',
                 f'        let diagnostic_target = {D}::Stage::new("target_connect_begin", "target_connect_end", {D}::Meta::default(), hello.path_id, 0);\n        let socket = connect_target(&addresses).await?;\n        drop(diagnostic_target);\n        let diagnostic_target_conn = {D}::socket(&socket, "target");\n        {D}::mark("target_path", {D}::Meta::new(diagnostic_target_conn, 0), hello.path_id, 0, 0, 0);', 'target connect')
        s = once(s, '        if !hello.initial_data.is_empty() {',
                 f'        if !hello.initial_data.is_empty() {{\n            let _protocol_initial = {D}::Stage::new("initial_deliver_begin", "initial_deliver_end", {D}::Meta::default(), hello.path_id, hello.initial_data.len() as u64);', 'initial delivery')
        return s
    out['src/server.rs'] = section(out['src/server.rs'], 'async fn prepare(', 'async fn connect_target(', prepare, 'server preparation')

    # MUX hooks use only existing branches and original awaited operations.
    rep('src/mux.rs', '        let (slot, app_io, mux_io) = self.state.insert_stream(None)?;',
        f'        let (slot, app_io, mux_io) = self.state.insert_stream(None)?;\n        let diagnostic_open_meta = {D}::Meta::new(self.state.diagnostic_conn.load(Ordering::Acquire), slot.id);\n        let mut diagnostic_open = {D}::Wait::new("open_send_begin", "open_send_end", diagnostic_open_meta, 0, 0);')
    rep('src/mux.rs', 'res = self.out_tx.send(MuxFrame::Open { stream_id: slot.id }) => ensure!(res.is_ok(), "mux closed"),',
        'res = self.out_tx.send(MuxFrame::Open { stream_id: slot.id }) => { diagnostic_open.done(res.is_ok()); ensure!(res.is_ok(), "mux closed"); },')
    rep('src/mux.rs', 'struct MuxStream {\n    inner: Option<DuplexStream>,\n    slot: Arc<StreamSlot>,\n}',
        f'struct MuxStream {{\n    inner: Option<DuplexStream>,\n    slot: Arc<StreamSlot>,\n    diagnostic: {D}::StreamObserver,\n}}')
    out['src/mux.rs'] = section(out['src/mux.rs'], 'impl AsyncRead for MuxStream {', 'impl Drop for MuxStream {', lambda _: f'''impl AsyncRead for MuxStream {{
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {{
        let this = self.get_mut();
        let before = buf.filled().len();
        let had_room = buf.remaining() > 0;
        let result = Pin::new(this.inner.as_mut().unwrap()).poll_read(cx, buf);
        if had_room {{ this.diagnostic.read(&buf.filled()[before..], &result); }}
        result
    }}
}}
impl AsyncWrite for MuxStream {{
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {{
        let this = self.get_mut();
        let result = Pin::new(this.inner.as_mut().unwrap()).poll_write(cx, buf);
        this.diagnostic.wrote(buf, &result);
        result
    }}
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {{ Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx) }}
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {{ Pin::new(self.inner.as_mut().unwrap()).poll_shutdown(cx) }}
}}

''', 'MuxStream forwarding')
    rep('src/mux.rs', 'struct MuxState {\n', 'struct MuxState {\n    diagnostic_conn: AtomicU64,\n')
    rep('src/mux.rs', '        let state = Arc::new(Self {\n', '        let state = Arc::new(Self {\n            diagnostic_conn: AtomicU64::new(0),\n')
    def mux_start(s):
        return once(s, '        let (state, out_tx, out_rx, ctrl_rx) = MuxState::init(cfg);',
                    '        let (state, out_tx, out_rx, ctrl_rx) = MuxState::init(cfg);\n        state.diagnostic_conn.store(io.as_ref().diagnostic_meta().conn, Ordering::Release);', 'client mux conn')
    out['src/mux.rs'] = section(out['src/mux.rs'], '    pub fn start(io: BoxIo, cfg: MuxConfig)', '    pub async fn open_stream(', mux_start, 'MuxClient start')
    rep('src/mux.rs', '    let _close = Defer::new({', '    state.diagnostic_conn.store(io.as_ref().diagnostic_meta().conn, Ordering::Release);\n    let _close = Defer::new({')
    rep('src/mux.rs', '        Ok(Box::new(MuxStream {\n            inner: Some(app_io),\n            slot,\n        }))',
        f'        let diagnostic_meta = {D}::Meta::new(self.state.diagnostic_conn.load(Ordering::Acquire), slot.id);\n        Ok({D}::tag(MuxStream {{\n            inner: Some(app_io),\n            diagnostic: {D}::StreamObserver::new(diagnostic_meta),\n            slot,\n        }}, diagnostic_meta))')
    rep('src/mux.rs', '                permit.send(Box::new(MuxStream {\n                    inner: Some(app_io),\n                    slot,\n                }));',
        f'                let diagnostic_meta = {D}::Meta::new(state.diagnostic_conn.load(Ordering::Acquire), slot.id);\n                permit.send({D}::tag(MuxStream {{\n                    inner: Some(app_io),\n                    diagnostic: {D}::StreamObserver::new(diagnostic_meta),\n                    slot,\n                }}, diagnostic_meta));')
    rep('src/mux.rs', '    let stream_id = slot.id;', f'    let stream_id = slot.id;\n    let diagnostic_meta = {D}::Meta::new(state.diagnostic_conn.load(Ordering::Acquire), stream_id);')
    rep('src/mux.rs', '        let mut unacked_window = 0usize;', '        let mut unacked_window = 0usize;\n        let mut diagnostic_recv_offset = 0u64;')
    rep('src/mux.rs', '                    let ok = tokio::select! {\n                        r = wr.write_all(&p) => r.is_ok(),',
        f'                    {D}::mark("mux_deliver_begin", diagnostic_meta, 0, diagnostic_recv_offset, diagnostic_recv_offset + p.len() as u64, 0);\n                    let ok = tokio::select! {{\n                        r = wr.write_all(&p) => r.is_ok(),')
    rep('src/mux.rs', '                    if !ok {\n                        ws.abort_stream(&wslot);',
        f'                    {D}::mark("mux_deliver_end", diagnostic_meta, 0, diagnostic_recv_offset, diagnostic_recv_offset + p.len() as u64, ok as u64);\n                    diagnostic_recv_offset += p.len() as u64;\n                    if !ok {{\n                        ws.abort_stream(&wslot);')
    rep('src/mux.rs', '        let mut buf = vec![0u8; wire::CHUNK];', '        let mut buf = vec![0u8; wire::CHUNK];\n        let mut diagnostic_read_offset = 0u64;')
    rep('src/mux.rs', '            let avail = loop {', f'            let mut diagnostic_credit_wait: Option<{D}::Wait> = None;\n            let avail = loop {{')
    rep('src/mux.rs', '                if cur > 0 {\n                    break cur;\n                }',
        f'                if cur > 0 {{\n                    if let Some(wait) = diagnostic_credit_wait.as_mut() {{ wait.done(true); }}\n                    break cur;\n                }}\n                if diagnostic_credit_wait.is_none() {{ diagnostic_credit_wait = Some({D}::Wait::new("credit_wait_begin", "credit_wait_end", diagnostic_meta, diagnostic_read_offset, 0)); }}')
    rep('src/mux.rs', '                    slot.credit.fetch_sub(n, Ordering::AcqRel);',
        f'                    let diagnostic_start = diagnostic_read_offset;\n                    diagnostic_read_offset += n as u64;\n                    {D}::mark("mux_read", diagnostic_meta, 0, diagnostic_start, diagnostic_read_offset, avail as u64);\n                    slot.credit.fetch_sub(n, Ordering::AcqRel);\n                    {D}::mark("credit_debit", diagnostic_meta, 0, n as u64, slot.credit.load(Ordering::Acquire) as u64, 0);')
    rep('src/mux.rs', '                    let ok = tokio::select! {\n                        r = out_tx.send(frame) => r.is_ok(),',
        f'                    let mut diagnostic_send = {D}::Wait::new("channel_send_begin", "channel_send_end", diagnostic_meta, diagnostic_start, diagnostic_read_offset);\n                    let ok = tokio::select! {{\n                        r = out_tx.send(frame) => r.is_ok(),')
    rep('src/mux.rs', '                    if !ok {\n                        return;\n                    }',
        '                    diagnostic_send.done(ok);\n                    if !ok {\n                        return;\n                    }')
    rep('src/mux.rs', '            let read = tokio::select! {',
        f'            {D}::mark("mux_read_begin", diagnostic_meta, 0, diagnostic_read_offset, avail as u64, 0);\n            let read = tokio::select! {{')
    # Shared frame metadata function: byte ranges advance only at each observation boundary.
    helper = f'''fn diagnostic_frame(event: &'static str, conn: u64, batch: u64, frame: &MuxFrame, offsets: &mut {D}::Offsets) {{
    let (stream, kind, bytes, value) = match frame {{
        MuxFrame::Open {{ stream_id }} => (*stream_id, 0, 0, 0),
        MuxFrame::Data {{ stream_id, payload }} => (*stream_id, 1, payload.len() as u64, 0),
        MuxFrame::Fin {{ stream_id }} => (*stream_id, 2, 0, 0),
        MuxFrame::Reset {{ stream_id }} => (*stream_id, 3, 0, 0),
        MuxFrame::WindowUpdate {{ stream_id, bytes }} => (*stream_id, 4, 0, *bytes as u64),
        MuxFrame::Ping(n) => (0, 5, 0, *n), MuxFrame::Pong(n) => (0, 6, 0, *n),
        MuxFrame::Padding(p) => (0, 7, 0, p.len() as u64), MuxFrame::GoAway => (0, 8, 0, 0),
    }};
    let m = {D}::Meta::new(conn, stream);
    let (start, end) = if event == "mux_select" || event == "mux_defer" {{ offsets.peek(m, bytes) }} else {{ offsets.advance(m, bytes) }};
    {D}::emit(event, m, 0, batch, start, end, kind, value);
}}

'''
    rep('src/mux.rs', 'async fn read_loop<R: AsyncRead + Unpin>(', helper + 'async fn read_loop<R: AsyncRead + Unpin>(')
    rep('src/mux.rs', '    let mut buf = BytesMut::with_capacity(64 * 1024);', f'    let mut buf = BytesMut::with_capacity(64 * 1024);\n    let mut diagnostic_offsets = {D}::Offsets::default();')
    rep('src/mux.rs', '        let Some(frame) = frame else { return Ok(()) };',
        '        let Some(frame) = frame else { return Ok(()) };\n        diagnostic_frame("mux_decode", state.diagnostic_conn.load(Ordering::Acquire), 0, &frame, &mut diagnostic_offsets);')
    rep('src/mux.rs', '                    slot.notify.notify_waiters();',
        f'                    {D}::mark("credit_update", {D}::Meta::new(state.diagnostic_conn.load(Ordering::Acquire), stream_id), 0, bytes as u64, slot.credit.load(Ordering::Acquire) as u64, 0);\n                    slot.notify.notify_waiters();')
    # Write loop exact parent-specific anchors retain FIFO/fair algorithms unchanged.
    def writer(s):
        s = once(s, '    let mut ping_seq: u64 = 0;', f'    let mut ping_seq: u64 = 0;\n    let diagnostic_conn = state.diagnostic_conn.load(Ordering::Acquire);\n    let mut diagnostic_batch = 0u64;\n    let mut diagnostic_offsets = {D}::Offsets::default();', 'writer counters')
        s = once(s, '        write_buf.clear();',
                 f'        diagnostic_batch += 1;\n        let _protocol_batch = {D}::Stage::new("mux_batch_begin", "mux_batch_end", {D}::Meta::new(diagnostic_conn, 0), 0, diagnostic_batch);\n        diagnostic_frame("mux_select", diagnostic_conn, diagnostic_batch, &frame, &mut diagnostic_offsets);\n        write_buf.clear();', 'batch begin')
        s = once(s, '        append_mux_frame(&mut write_buf, &frame, state.cfg.padding_max_bytes)?;',
                 '        diagnostic_frame("mux_batch_member", diagnostic_conn, diagnostic_batch, &frame, &mut diagnostic_offsets);\n        append_mux_frame(&mut write_buf, &frame, state.cfg.padding_max_bytes)?;', 'first member')
        if parent == BASELINE:
            old = '                append_mux_frame(&mut write_buf, &next, state.cfg.padding_max_bytes)?;'
            if s.count(old) != 2: raise PatchError('baseline two batch append anchors changed')
            s = s.replace(old, '                diagnostic_frame("mux_batch_member", diagnostic_conn, diagnostic_batch, &next, &mut diagnostic_offsets);\n' + old)
            s = once(s, '        wr.write_all(&write_buf).await?;\n        wr.flush().await?;',
                     f'        {D}::batch("tls_write_begin", diagnostic_conn, diagnostic_batch, write_buf.len(), None);\n        let diagnostic_write = wr.write_all(&write_buf).await;\n        {D}::batch("tls_write_end", diagnostic_conn, diagnostic_batch, write_buf.len(), Some(diagnostic_write.is_ok()));\n        diagnostic_write?;\n        {D}::batch("tls_flush_begin", diagnostic_conn, diagnostic_batch, write_buf.len(), None);\n        let diagnostic_flush = wr.flush().await;\n        {D}::batch("tls_flush_end", diagnostic_conn, diagnostic_batch, write_buf.len(), Some(diagnostic_flush.is_ok()));\n        diagnostic_flush?;', 'baseline TLS')
        else:
            s = once(s, '                deferred = Some(next);',
                     f'                diagnostic_frame("mux_defer", diagnostic_conn, diagnostic_batch, &next, &mut diagnostic_offsets);\n                deferred = Some(next);', 'defer')
            s = once(s, '            append_mux_frame(&mut write_buf, &next, state.cfg.padding_max_bytes)?;',
                     '            diagnostic_frame("mux_batch_member", diagnostic_conn, diagnostic_batch, &next, &mut diagnostic_offsets);\n            append_mux_frame(&mut write_buf, &next, state.cfg.padding_max_bytes)?;', 'candidate member')
            s = once(s, 'result = async { wr.write_all(&write_buf).await?; wr.flush().await } => result?,',
                     f'result = async {{\n                {D}::batch("tls_write_begin", diagnostic_conn, diagnostic_batch, write_buf.len(), None);\n                let diagnostic_write = wr.write_all(&write_buf).await;\n                {D}::batch("tls_write_end", diagnostic_conn, diagnostic_batch, write_buf.len(), Some(diagnostic_write.is_ok()));\n                diagnostic_write?;\n                {D}::batch("tls_flush_begin", diagnostic_conn, diagnostic_batch, write_buf.len(), None);\n                let diagnostic_flush = wr.flush().await;\n                {D}::batch("tls_flush_end", diagnostic_conn, diagnostic_batch, write_buf.len(), Some(diagnostic_flush.is_ok()));\n                diagnostic_flush\n            }} => result?,', 'candidate TLS')
        return s
    out['src/mux.rs'] = section(out['src/mux.rs'], 'async fn write_loop<W: AsyncWrite + Unpin>(', '#[cfg(test)]\nmod tests {', writer, 'MUX write loop')
    if parent == CANDIDATE:
        rep('src/mux.rs', 'struct FairQueue {\n', f'struct FairQueue {{\n    diagnostic_conn: u64,\n    diagnostic_offsets: {D}::Offsets,\n')
        rep('src/mux.rs', '    fn push(&mut self, frame: MuxFrame) {', '    fn push(&mut self, frame: MuxFrame) {\n        diagnostic_frame("fair_stage", self.diagnostic_conn, 0, &frame, &mut self.diagnostic_offsets);')
        rep('src/mux.rs', '    let mut fair = FairQueue::default();', '    let mut fair = FairQueue { diagnostic_conn, ..FairQueue::default() };')
    return out

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def git(root: Path, *args: str) -> str:
    result = subprocess.run(['git', '-C', str(root), *args], check=True, text=True, capture_output=True)
    return result.stdout.strip()

def apply(source: Path, parent: str, manifest: Path) -> dict:
    source = source.resolve(strict=True)
    if source == Path('/data/dsh/home/PROXY/otter-core'):
        raise PatchError('refusing production working tree')
    if parent not in PARENTS or git(source, 'rev-parse', 'HEAD') != parent:
        raise PatchError('unsupported or mismatched HEAD')
    if git(source, 'status', '--porcelain', '--untracked-files=all'):
        raise PatchError('source must be clean before diagnostic patch')
    if manifest.exists(): raise PatchError('manifest already exists; refusing overwrite')
    if (source / MODULE).exists(): raise PatchError('diagnostic module already exists')
    before = {}
    for name in FILES:
        path = source / name
        if path.resolve().parent != (source / name).parent.resolve() or not path.resolve().is_relative_to(source):
            raise PatchError(f'unsafe source path: {name}')
        before[name] = path.read_text()
    after = transform(before, parent)
    module_path = Path(__file__).with_name('mux-protocol-diagnostic.rs')
    module = module_path.read_bytes()
    changes = {name: {'before_sha256': sha(before[name].encode()), 'after_sha256': sha(after[name].encode())} for name in FILES}
    changes[MODULE] = {'before_sha256': None, 'after_sha256': sha(module)}
    result = {'schema': 'mux-protocol-patch-v1', 'parent': parent, 'module_sha256': sha(module),
              'patcher_sha256': sha(Path(__file__).read_bytes()), 'files': changes}
    # All anchors/identities are checked before any mutation. Caller owns this fresh checkout.
    for name in FILES: (source / name).write_text(after[name])
    with (source / MODULE).open('xb') as out: out.write(module)
    with manifest.open('x') as out: json.dump(result, out, indent=2); out.write('\n')
    return result

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--parent', choices=sorted(PARENTS), required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = apply(args.source, args.parent, args.manifest)
    except (PatchError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'diagnostic instrumentation rejected: {error}\n')
    print(json.dumps({'parent': result['parent'], 'module_sha256': result['module_sha256'], 'files': len(result['files'])}))

if __name__ == '__main__':
    main()
