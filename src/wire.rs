use anyhow::{bail, ensure, Result};
use bincode::Options;
use bytes::{Buf, BytesMut};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::IoSlice,
    pin::Pin,
    task::{Context, Poll},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const ALPN: &[u8] = b"h2";
pub const TCP_ALPNS: &[&[u8]] = &[b"h2", b"http/1.1"];
pub const QUIC_ALPN: &[u8] = b"h3";
pub const VERSION: u16 = 3;
pub const CHUNK: usize = 64 * 1024;
pub const WINDOW: usize = 4 * 1024 * 1024;
pub const MIN_WINDOW: usize = 64 * 1024;
pub const MAX_WINDOW: usize = 64 * 1024 * 1024;
pub const MAX_UDP_PAYLOAD: usize = 65_535;
pub const MAX_FRAME: usize = 70 * 1024;

pub fn validate_window(bytes: usize) -> Result<usize> {
    ensure!(
        (MIN_WINDOW..=MAX_WINDOW).contains(&bytes),
        "window must be between {MIN_WINDOW} and {MAX_WINDOW} bytes"
    );
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Quic,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Tcp,
    Udp,
    Direct,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Ack {
    pub next: u64,
    pub fin: bool,
}

// Never derive Debug for authentication frames: secrets must not enter logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub auth_tag: [u8; 32],
    pub session: [u8; 16],
    pub path_id: u64,
    pub mode: Mode,
    pub resume_key: [u8; 32],
    pub create: bool,
    pub target: Option<String>,
    pub received: Ack,
    pub activate: bool,
    pub initial_data: Vec<u8>,
    pub padding: Vec<u8>,
}

// Never derive Debug for authentication frames: secrets must not enter logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct MuxOpen {
    pub version: u16,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub auth_tag: [u8; 32],
    pub padding: Vec<u8>,
}

// Never derive Debug for authentication frames: secrets must not enter logs.
#[derive(Clone, Serialize, Deserialize)]
pub enum Frame {
    Hello(Hello),
    Ready(Ack),
    Error(String),
    Data {
        offset: u64,
        payload: Vec<u8>,
        fin: bool,
    },
    Ack(Ack),
    Activate {
        path_id: u64,
    },
    Ping(u64),
    Pong(u64),
    Datagram(Packet),
    Close,
    MuxOpen(MuxOpen),
    Padding(Vec<u8>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub target: String,
    pub payload: Vec<u8>,
}

fn hmac_sha256(key: &[u8], write_msg: impl FnOnce(&mut Sha256)) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    write_msg(&mut inner);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

pub fn compute_hello_auth(token: &str, hello: &Hello) -> [u8; 32] {
    hmac_sha256(token.as_bytes(), |h| {
        h.update(b"otter-hello-v3");
        h.update(hello.version.to_be_bytes());
        h.update(hello.timestamp.to_be_bytes());
        h.update(hello.nonce);
        h.update(hello.session);
        h.update(hello.path_id.to_be_bytes());
        h.update([match hello.mode {
            Mode::Tcp => 0u8,
            Mode::Udp => 1u8,
            Mode::Direct => 2u8,
        }]);
        h.update(hello.resume_key);
        h.update([u8::from(hello.create)]);
        match &hello.target {
            Some(target) => {
                h.update([1u8]);
                h.update((target.len() as u64).to_be_bytes());
                h.update(target.as_bytes());
            }
            None => {
                h.update([0u8]);
            }
        }
        h.update(hello.received.next.to_be_bytes());
        h.update([u8::from(hello.received.fin)]);
        h.update([u8::from(hello.activate)]);
        h.update((hello.initial_data.len() as u64).to_be_bytes());
        h.update(&hello.initial_data);
    })
}

pub fn verify_hello_auth(token: &str, hello: &Hello) -> bool {
    let expected = compute_hello_auth(token, hello);
    bool::from(expected[..].ct_eq(&hello.auth_tag[..]))
}

pub fn compute_mux_auth(token: &str, mux: &MuxOpen) -> [u8; 32] {
    hmac_sha256(token.as_bytes(), |h| {
        h.update(b"otter-mux-v3");
        h.update(mux.version.to_be_bytes());
        h.update(mux.timestamp.to_be_bytes());
        h.update(mux.nonce);
    })
}

pub fn verify_mux_auth(token: &str, mux: &MuxOpen) -> bool {
    let expected = compute_mux_auth(token, mux);
    bool::from(expected[..].ct_eq(&mux.auth_tag[..]))
}

pub fn random_padding(max_bytes: usize) -> Vec<u8> {
    if max_bytes == 0 {
        return Vec::new();
    }
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(0..=max_bytes);
    let mut buf = vec![0u8; len];
    if !buf.is_empty() {
        rng.fill(&mut buf[..]);
    }
    buf
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_FRAME as u64)
        .serialize(value)?;
    ensure!(bytes.len() <= MAX_FRAME, "frame too large");
    Ok(bytes)
}
pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= MAX_FRAME, "frame too large");
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_FRAME as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)?)
}

#[derive(Default)]
pub struct FrameReader {
    buf: BytesMut,
}

impl FrameReader {
    pub async fn read<R: AsyncRead + Unpin>(&mut self, io: &mut R) -> Result<Option<Frame>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_be_bytes(self.buf[..4].try_into()?) as usize;
                ensure!(len > 0 && len <= MAX_FRAME, "invalid frame length");
                let needed = 4 + len;
                if self.buf.len() >= needed {
                    let frame = decode(&self.buf[4..needed])?;
                    self.buf.advance(needed);
                    return Ok(Some(frame));
                }
                self.buf.reserve(needed - self.buf.len());
            } else {
                const MIN_READ_BUF: usize = 64 * 1024;
                if self.buf.capacity() < MIN_READ_BUF {
                    self.buf.reserve(MIN_READ_BUF - self.buf.len());
                }
            }

            let n = io.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("truncated frame at EOF");
            }
        }
    }
}

pub async fn read<R: AsyncRead + Unpin>(io: &mut R) -> Result<Option<Frame>> {
    let mut prefix = [0; 4];
    if io.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    io.read_exact(&mut prefix[1..]).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    ensure!(len > 0 && len <= MAX_FRAME, "invalid frame length");
    let mut buf = vec![0; len];
    io.read_exact(&mut buf).await?;
    Ok(Some(decode(&buf)?))
}

pub fn append_frame(out: &mut Vec<u8>, frame: &Frame, padding_max_bytes: usize) -> Result<()> {
    let encoded = encode(frame)?;
    let pad_encoded = if padding_max_bytes > 0 {
        let overhead = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialized_size(&Frame::Padding(Vec::new()))? as usize;
        let capped_max = padding_max_bytes.min(MAX_FRAME.saturating_sub(overhead));
        let pad = Frame::Padding(random_padding(capped_max));
        Some(encode(&pad)?)
    } else {
        None
    };

    let total_len = 4 + encoded.len() + pad_encoded.as_ref().map_or(0, |p| 4 + p.len());
    out.reserve(total_len);
    out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    out.extend_from_slice(&encoded);
    if let Some(pad) = pad_encoded {
        out.extend_from_slice(&(pad.len() as u32).to_be_bytes());
        out.extend_from_slice(&pad);
    }
    Ok(())
}

pub async fn write<W: AsyncWrite + Unpin>(io: &mut W, frame: &Frame) -> Result<()> {
    write_padded(io, frame, 0).await
}

pub async fn write_padded<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &Frame,
    padding_max_bytes: usize,
) -> Result<()> {
    let mut buf = Vec::new();
    append_frame(&mut buf, frame, padding_max_bytes)?;
    io.write_all(&buf).await?;
    io.flush().await?;
    Ok(())
}

pub async fn expect<R: AsyncRead + Unpin>(io: &mut R) -> Result<Frame> {
    match read(io).await? {
        Some(v) => Ok(v),
        None => bail!("peer closed connection"),
    }
}

pub struct PrefixedIo<T> {
    prefix: Vec<u8>,
    offset: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    pub fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.len() - self.offset;
            let n = remaining.min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// Never derive Debug for authentication frames: secrets must not enter logs.
pub enum InitialPreface {
    Mux(MuxOpen),
    Hello(Hello),
    NonOtter(Vec<u8>),
}

pub async fn read_initial_preface<R: AsyncRead + Unpin>(io: &mut R) -> Result<InitialPreface> {
    let mut consumed = Vec::with_capacity(4);
    let mut header = [0u8; 4];
    while consumed.len() < 4 {
        let start = consumed.len();
        let n = io.read(&mut header[start..4]).await?;
        if n == 0 {
            return Ok(InitialPreface::NonOtter(consumed));
        }
        consumed.extend_from_slice(&header[start..start + n]);
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Ok(InitialPreface::NonOtter(consumed));
    }

    let target_len = 4 + len;
    consumed.resize(target_len, 0);
    let mut filled = 4;
    while filled < target_len {
        let n = io.read(&mut consumed[filled..target_len]).await?;
        if n == 0 {
            consumed.truncate(filled);
            return Ok(InitialPreface::NonOtter(consumed));
        }
        filled += n;
    }

    match decode::<Frame>(&consumed[4..]) {
        Ok(Frame::MuxOpen(mux)) => Ok(InitialPreface::Mux(mux)),
        Ok(Frame::Hello(hello)) => Ok(InitialPreface::Hello(hello)),
        Ok(_) | Err(_) => Ok(InitialPreface::NonOtter(consumed)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    struct StagedReader {
        bytes: Vec<u8>,
        offset: usize,
        polls: usize,
        pending: Option<oneshot::Sender<()>>,
    }

    impl StagedReader {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                offset: 0,
                polls: 0,
                pending: None,
            }
        }

        fn feed(&mut self, bytes: &[u8]) {
            self.bytes.drain(..self.offset);
            self.offset = 0;
            self.bytes.extend_from_slice(bytes);
        }

        fn arm_pending(&mut self) -> oneshot::Receiver<()> {
            let (sender, receiver) = oneshot::channel();
            self.pending = Some(sender);
            receiver
        }
    }

    impl AsyncRead for StagedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.polls += 1;
            let available = self.bytes.len() - self.offset;
            if available == 0 {
                if let Some(pending) = self.pending.take() {
                    let _ = pending.send(());
                }
                return Poll::Pending;
            }

            let n = available.min(buf.remaining());
            let start = self.offset;
            buf.put_slice(&self.bytes[start..start + n]);
            self.offset += n;
            Poll::Ready(Ok(()))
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
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ByteByByteReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl AsyncRead for ByteByByteReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.pos >= self.data.len() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&self.data[self.pos..self.pos + 1]);
            self.pos += 1;
            Poll::Ready(Ok(()))
        }
    }

    async fn cancel_frame_read(reader: &mut FrameReader, io: &mut StagedReader) {
        let pending = io.arm_pending();
        tokio::select! {
            biased;
            _ = reader.read(io) => panic!("partial frame unexpectedly completed"),
            _ = pending => {}
        }
    }

    fn sample_hello(token: &str) -> Hello {
        let mut hello = Hello {
            version: VERSION,
            timestamp: 1_700_000_000,
            nonce: [0x11; 16],
            auth_tag: [0; 32],
            session: [0x22; 16],
            path_id: 7,
            mode: Mode::Tcp,
            resume_key: [0x33; 32],
            create: true,
            target: Some("example.com:443".into()),
            received: Ack {
                next: 128,
                fin: false,
            },
            activate: true,
            initial_data: b"GET / HTTP/1.1\r\n".to_vec(),
            padding: vec![0xaa, 0xbb, 0xcc],
        };
        hello.auth_tag = compute_hello_auth(token, &hello);
        hello
    }

    fn sample_mux_open(token: &str) -> MuxOpen {
        let mut mux = MuxOpen {
            version: VERSION,
            timestamp: 1_700_000_123,
            nonce: [0x44; 16],
            auth_tag: [0; 32],
            padding: vec![1, 2, 3, 4],
        };
        mux.auth_tag = compute_mux_auth(token, &mux);
        mux
    }

    fn assert_same_hello(expected: &Hello, actual: &Hello) {
        assert_eq!(actual.version, expected.version);
        assert_eq!(actual.timestamp, expected.timestamp);
        assert_eq!(actual.nonce, expected.nonce);
        assert_eq!(actual.auth_tag, expected.auth_tag);
        assert_eq!(actual.session, expected.session);
        assert_eq!(actual.path_id, expected.path_id);
        assert_eq!(actual.mode, expected.mode);
        assert_eq!(actual.resume_key, expected.resume_key);
        assert_eq!(actual.create, expected.create);
        assert_eq!(actual.target, expected.target);
        assert_eq!(actual.received.next, expected.received.next);
        assert_eq!(actual.received.fin, expected.received.fin);
        assert_eq!(actual.activate, expected.activate);
        assert_eq!(actual.initial_data, expected.initial_data);
        assert_eq!(actual.padding, expected.padding);
    }

    fn assert_same_mux_open(expected: &MuxOpen, actual: &MuxOpen) {
        assert_eq!(actual.version, expected.version);
        assert_eq!(actual.timestamp, expected.timestamp);
        assert_eq!(actual.nonce, expected.nonce);
        assert_eq!(actual.auth_tag, expected.auth_tag);
        assert_eq!(actual.padding, expected.padding);
    }

    fn roundtrip_frames() -> Vec<Frame> {
        vec![
            Frame::Hello(sample_hello("secret-token")),
            Frame::MuxOpen(sample_mux_open("secret-token")),
            Frame::Padding(vec![0xde, 0xad, 0xbe, 0xef]),
            Frame::Padding(Vec::new()),
            Frame::Datagram(Packet {
                target: "example.test:53".into(),
                payload: vec![0, 1, 127, 128, 255],
            }),
            Frame::Datagram(Packet {
                target: "[::1]:5353".into(),
                payload: Vec::new(),
            }),
            Frame::Datagram(Packet {
                target: "127.0.0.1:53".into(),
                payload: vec![255; MAX_UDP_PAYLOAD],
            }),
            Frame::Activate { path_id: u64::MAX },
            Frame::Ping(0),
            Frame::Pong(u64::MAX),
            Frame::Error("target unavailable: \u{1f6ab}".into()),
            Frame::Error(String::new()),
        ]
    }

    fn assert_same_frame(expected: &Frame, actual: &Frame) {
        match (expected, actual) {
            (Frame::Hello(expected), Frame::Hello(actual)) => assert_same_hello(expected, actual),
            (Frame::MuxOpen(expected), Frame::MuxOpen(actual)) => {
                assert_same_mux_open(expected, actual)
            }
            (Frame::Padding(expected), Frame::Padding(actual)) => assert_eq!(actual, expected),
            (Frame::Datagram(expected), Frame::Datagram(actual)) => {
                assert_eq!(actual.target, expected.target);
                assert_eq!(actual.payload, expected.payload);
            }
            (Frame::Activate { path_id: expected }, Frame::Activate { path_id: actual }) => {
                assert_eq!(actual, expected)
            }
            (Frame::Ping(expected), Frame::Ping(actual))
            | (Frame::Pong(expected), Frame::Pong(actual)) => assert_eq!(actual, expected),
            (Frame::Error(expected), Frame::Error(actual)) => assert_eq!(actual, expected),
            _ => panic!("unexpected frame variant"),
        }
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let mac1 = hmac_sha256(&[0x0bu8; 20], |h| h.update(b"Hi There"));
        assert_eq!(
            mac1,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7,
            ]
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", |h| h.update(b"what do ya want for nothing?"));
        assert_eq!(
            mac2,
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43,
            ]
        );

        // RFC 4231 Test Case 6 (key > 64-byte block size)
        let mac6 = hmac_sha256(&[0xaau8; 131], |h| {
            h.update(b"Test Using Larger Than Block-Size Key - Hash Key First")
        });
        assert_eq!(
            mac6,
            [
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
                0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
                0x0e, 0xe3, 0x7f, 0x54,
            ]
        );
    }

    #[test]
    fn hello_auth_verifies_rejects_tampering_and_ignores_padding() {
        let token = "test-token-hello";
        let hello = sample_hello(token);
        assert!(verify_hello_auth(token, &hello));
        assert!(!verify_hello_auth("wrong-token", &hello));

        // Long token (> 64 bytes) exercises hashed-key HMAC path.
        let long_token = "k".repeat(128);
        let long_hello = sample_hello(&long_token);
        assert!(verify_hello_auth(&long_token, &long_hello));
        assert!(!verify_hello_auth(&"k".repeat(127), &long_hello));

        // Padding invariance.
        let mut padded = hello.clone();
        padded.padding = Vec::new();
        assert_eq!(compute_hello_auth(token, &padded), hello.auth_tag);
        assert!(verify_hello_auth(token, &padded));
        padded.padding = vec![0xff; 512];
        assert_eq!(compute_hello_auth(token, &padded), hello.auth_tag);
        assert!(verify_hello_auth(token, &padded));

        // auth_tag tampering.
        let mut tampered = hello.clone();
        tampered.auth_tag[0] ^= 0x01;
        assert!(!verify_hello_auth(token, &tampered));

        // Field-by-field tampering must fail verification.
        let mutations: Vec<Box<dyn Fn(&mut Hello)>> = vec![
            Box::new(|h| h.version ^= 1),
            Box::new(|h| h.timestamp += 1),
            Box::new(|h| h.nonce[15] ^= 0x80),
            Box::new(|h| h.session[0] ^= 0x01),
            Box::new(|h| h.path_id += 1),
            Box::new(|h| h.mode = Mode::Udp),
            Box::new(|h| h.mode = Mode::Direct),
            Box::new(|h| h.resume_key[31] ^= 0x01),
            Box::new(|h| h.create = !h.create),
            Box::new(|h| h.target = Some("other.com:443".into())),
            Box::new(|h| h.target = None),
            Box::new(|h| h.received.next += 1),
            Box::new(|h| h.received.fin = !h.received.fin),
            Box::new(|h| h.activate = !h.activate),
            Box::new(|h| h.initial_data.push(0)),
        ];
        for mutate in mutations {
            let mut copy = hello.clone();
            mutate(&mut copy);
            assert!(!verify_hello_auth(token, &copy));
        }

        // Target Option::None vs Some("") and target/initial_data boundary must be distinct.
        let mut none_target = sample_hello(token);
        none_target.target = None;
        none_target.initial_data = b"abc".to_vec();
        let mut empty_target = none_target.clone();
        empty_target.target = Some(String::new());
        assert_ne!(
            compute_hello_auth(token, &none_target),
            compute_hello_auth(token, &empty_target)
        );

        let mut split_a = sample_hello(token);
        split_a.target = Some("ab".into());
        split_a.initial_data = b"cd".to_vec();
        let mut split_b = split_a.clone();
        split_b.target = Some("a".into());
        split_b.initial_data = b"bcd".to_vec();
        assert_ne!(
            compute_hello_auth(token, &split_a),
            compute_hello_auth(token, &split_b)
        );
    }

    #[test]
    fn mux_auth_verifies_rejects_tampering_and_ignores_padding() {
        let token = "test-token-mux";
        let mux = sample_mux_open(token);
        assert!(verify_mux_auth(token, &mux));
        assert!(!verify_mux_auth("wrong-token", &mux));

        // Padding invariance.
        let mut padded = mux.clone();
        padded.padding = Vec::new();
        assert_eq!(compute_mux_auth(token, &padded), mux.auth_tag);
        assert!(verify_mux_auth(token, &padded));
        padded.padding = vec![0x55; 256];
        assert_eq!(compute_mux_auth(token, &padded), mux.auth_tag);
        assert!(verify_mux_auth(token, &padded));

        // Tampering any authenticated field or auth_tag must fail.
        let mut bad_tag = mux.clone();
        bad_tag.auth_tag[31] ^= 0x01;
        assert!(!verify_mux_auth(token, &bad_tag));

        let mut bad_ver = mux.clone();
        bad_ver.version += 1;
        assert!(!verify_mux_auth(token, &bad_ver));

        let mut bad_ts = mux.clone();
        bad_ts.timestamp += 1;
        assert!(!verify_mux_auth(token, &bad_ts));

        let mut bad_nonce = mux.clone();
        bad_nonce.nonce[0] ^= 0x01;
        assert!(!verify_mux_auth(token, &bad_nonce));

        // Domain separation between otter-hello-v3 and otter-mux-v3.
        let mut hello = sample_hello(token);
        hello.version = mux.version;
        hello.timestamp = mux.timestamp;
        hello.nonce = mux.nonce;
        assert_ne!(
            compute_hello_auth(token, &hello),
            compute_mux_auth(token, &mux)
        );
    }

    #[test]
    fn random_padding_respects_bounds() {
        assert!(random_padding(0).is_empty());
        for max in [1, 16, 128] {
            for _ in 0..32 {
                assert!(random_padding(max).len() <= max);
            }
        }
    }

    #[test]
    fn frame_codec_roundtrip() {
        for frame in roundtrip_frames() {
            let decoded: Frame = decode(&encode(&frame).unwrap()).unwrap();
            assert_same_frame(&frame, &decoded);
        }
    }

    #[tokio::test]
    async fn frame_async_roundtrip() {
        let frames = roundtrip_frames();
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let send = async {
            for frame in &frames {
                write(&mut writer, frame).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        };
        let receive = async {
            for expected in &frames {
                let actual = read(&mut reader).await.unwrap().expect("missing frame");
                assert_same_frame(expected, &actual);
            }
            assert!(read(&mut reader).await.unwrap().is_none());
        };
        tokio::join!(send, receive);
    }

    #[tokio::test]
    async fn write_coalesces_header_and_payload_into_single_write() {
        let frame = Frame::Ping(0x0102_0304_0506_0708);
        let encoded = encode(&frame).unwrap();
        let mut expected = Vec::with_capacity(4 + encoded.len());
        expected.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        expected.extend_from_slice(&encoded);

        let mut writer = RecordingWriter::default();
        write(&mut writer, &frame).await.unwrap();
        assert_eq!(writer.writes.len(), 1);
        assert_eq!(writer.flushes, 1);
        assert_eq!(writer.writes[0], expected);
    }

    #[tokio::test]
    async fn write_padded_coalesces_and_decodes_with_frame_reader() {
        let primary = Frame::Error("padded payload".into());

        // Zero padding emits only the primary frame in one write.
        let mut writer = RecordingWriter::default();
        write_padded(&mut writer, &primary, 0).await.unwrap();
        assert_eq!(writer.writes.len(), 1);
        assert_eq!(writer.flushes, 1);
        let mut reader = FrameReader::default();
        let mut slice = writer.writes[0].as_slice();
        let first = reader.read(&mut slice).await.unwrap().unwrap();
        assert_same_frame(&primary, &first);
        assert!(reader.read(&mut slice).await.unwrap().is_none());

        // Non-zero padding emits primary + Frame::Padding in ONE coalesced write.
        let mut writer = RecordingWriter::default();
        write_padded(&mut writer, &primary, 64).await.unwrap();
        assert_eq!(writer.writes.len(), 1);
        assert_eq!(writer.flushes, 1);
        let mut reader = FrameReader::default();
        let mut slice = writer.writes[0].as_slice();
        let first = reader.read(&mut slice).await.unwrap().unwrap();
        assert_same_frame(&primary, &first);
        match reader.read(&mut slice).await.unwrap().unwrap() {
            Frame::Padding(pad) => assert!(pad.len() <= 64),
            _ => panic!("expected trailing Padding frame"),
        }
        assert!(reader.read(&mut slice).await.unwrap().is_none());

        // Oversized padding_max_bytes is capped so the Padding frame stays <= MAX_FRAME.
        let mut writer = RecordingWriter::default();
        write_padded(&mut writer, &Frame::Ping(1), MAX_FRAME * 2)
            .await
            .unwrap();
        assert_eq!(writer.writes.len(), 1);
        let mut reader = FrameReader::default();
        let mut slice = writer.writes[0].as_slice();
        assert_same_frame(
            &Frame::Ping(1),
            &reader.read(&mut slice).await.unwrap().unwrap(),
        );
        match reader.read(&mut slice).await.unwrap().unwrap() {
            Frame::Padding(pad) => {
                assert!(encode(&Frame::Padding(pad)).unwrap().len() <= MAX_FRAME)
            }
            _ => panic!("expected capped Padding frame"),
        }
        assert!(reader.read(&mut slice).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_initial_preface_recognizes_hello_and_mux_open() {
        let hello = sample_hello("tok");
        let mut hello_wire = Vec::new();
        let enc = encode(&Frame::Hello(hello.clone())).unwrap();
        hello_wire.extend_from_slice(&(enc.len() as u32).to_be_bytes());
        hello_wire.extend_from_slice(&enc);
        // Append trailing bytes to verify read_initial_preface does not over-read.
        let trailing = b"NEXT_FRAME_BYTES";
        hello_wire.extend_from_slice(trailing);

        let mut reader = ByteByByteReader {
            data: &hello_wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Hello(parsed) => assert_same_hello(&hello, &parsed),
            _ => panic!("expected InitialPreface::Hello"),
        }
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, trailing);

        let mux = sample_mux_open("tok");
        let mut mux_wire = Vec::new();
        let enc = encode(&Frame::MuxOpen(mux.clone())).unwrap();
        mux_wire.extend_from_slice(&(enc.len() as u32).to_be_bytes());
        mux_wire.extend_from_slice(&enc);
        mux_wire.extend_from_slice(trailing);

        let mut reader = ByteByByteReader {
            data: &mux_wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Mux(parsed) => assert_same_mux_open(&mux, &parsed),
            _ => panic!("expected InitialPreface::Mux"),
        }
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, trailing);

        // Mode::Direct Hello also stops at exact 4 + len boundary so raw stream bytes stay intact.
        let mut direct_hello = sample_hello("tok");
        direct_hello.mode = Mode::Direct;
        direct_hello.initial_data.clear();
        direct_hello.padding = random_padding(64);
        direct_hello.auth_tag = compute_hello_auth("tok", &direct_hello);
        assert!(verify_hello_auth("tok", &direct_hello));
        let mut direct_wire = Vec::new();
        append_frame(&mut direct_wire, &Frame::Hello(direct_hello.clone()), 0).unwrap();
        let raw_stream = b"RAW_APPLICATION_BYTES_AFTER_DIRECT_HELLO";
        direct_wire.extend_from_slice(raw_stream);
        let mut reader = ByteByByteReader {
            data: &direct_wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Hello(parsed) => {
                assert_eq!(parsed.mode, Mode::Direct);
                assert_same_hello(&direct_hello, &parsed);
            }
            _ => panic!("expected InitialPreface::Hello for Mode::Direct"),
        }
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, raw_stream);
    }

    #[tokio::test]
    async fn read_initial_preface_detects_http_and_http2_without_blocking() {
        for probe in [
            &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
        ] {
            let (mut client, mut server) = tokio::io::duplex(256);
            client.write_all(probe).await.unwrap();
            client.flush().await.unwrap();
            // Notice `client` stays open (no EOF): read_initial_preface must return immediately
            // after 4 bytes because the length exceeds MAX_FRAME.
            let consumed = match read_initial_preface(&mut server).await.unwrap() {
                InitialPreface::NonOtter(bytes) => bytes,
                _ => panic!("expected NonOtter for HTTP probe"),
            };
            assert_eq!(consumed, &probe[..4]);

            // Replaying through PrefixedIo recovers the full untouched probe.
            let mut prefixed = PrefixedIo::new(consumed, server);
            drop(client);
            let mut full = Vec::new();
            prefixed.read_to_end(&mut full).await.unwrap();
            assert_eq!(full, probe);
        }
    }

    #[tokio::test]
    async fn read_initial_preface_handles_invalid_lengths_truncated_and_bad_payload() {
        // Length 0 returns immediately without reading trailing bytes.
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0, 0, 0, 0, 0xaa, 0xbb]).await.unwrap();
        match read_initial_preface(&mut server).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert_eq!(bytes, vec![0, 0, 0, 0]),
            _ => panic!("expected NonOtter for len=0"),
        }
        let mut rest = [0u8; 2];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest, [0xaa, 0xbb]);

        // Length > MAX_FRAME returns immediately without reading trailing bytes.
        let (mut client, mut server) = tokio::io::duplex(64);
        let too_large = ((MAX_FRAME as u32) + 1).to_be_bytes();
        client.write_all(&too_large).await.unwrap();
        client.write_all(&[0xcc, 0xdd]).await.unwrap();
        match read_initial_preface(&mut server).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert_eq!(bytes, too_large),
            _ => panic!("expected NonOtter for len > MAX_FRAME"),
        }
        let mut rest = [0u8; 2];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest, [0xcc, 0xdd]);

        // Empty EOF.
        let mut empty: &[u8] = &[];
        match read_initial_preface(&mut empty).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert!(bytes.is_empty()),
            _ => panic!("expected NonOtter for empty EOF"),
        }

        // Truncated header (< 4 bytes then EOF).
        let mut short_hdr: &[u8] = &[0x00, 0x05];
        match read_initial_preface(&mut short_hdr).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert_eq!(bytes, vec![0x00, 0x05]),
            _ => panic!("expected NonOtter for truncated header"),
        }

        // Truncated payload (valid length, EOF mid-payload).
        let mut trunc_payload: &[u8] = &[0, 0, 0, 16, 1, 2, 3, 4, 5];
        match read_initial_preface(&mut trunc_payload).await.unwrap() {
            InitialPreface::NonOtter(bytes) => {
                assert_eq!(bytes, vec![0, 0, 0, 16, 1, 2, 3, 4, 5])
            }
            _ => panic!("expected NonOtter for truncated payload"),
        }

        // Valid length, invalid bincode payload.
        let mut bad_payload = Vec::new();
        bad_payload.extend_from_slice(&12u32.to_be_bytes());
        bad_payload.extend_from_slice(&[0xff; 12]);
        let expected_bad = bad_payload.clone();
        let mut slice = bad_payload.as_slice();
        match read_initial_preface(&mut slice).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert_eq!(bytes, expected_bad),
            _ => panic!("expected NonOtter for invalid payload"),
        }

        // Valid length, valid Frame but neither Hello nor MuxOpen.
        let ping_enc = encode(&Frame::Ping(42)).unwrap();
        let mut ping_wire = Vec::new();
        ping_wire.extend_from_slice(&(ping_enc.len() as u32).to_be_bytes());
        ping_wire.extend_from_slice(&ping_enc);
        let expected_ping = ping_wire.clone();
        let mut slice = ping_wire.as_slice();
        match read_initial_preface(&mut slice).await.unwrap() {
            InitialPreface::NonOtter(bytes) => assert_eq!(bytes, expected_ping),
            _ => panic!("expected NonOtter for non-initial Frame variant"),
        }
    }

    #[tokio::test]
    async fn prefixed_io_reads_prefix_then_inner_and_forwards_writes() {
        fn assert_traits<T: AsyncRead + AsyncWrite + Unpin>() {}
        assert_traits::<PrefixedIo<tokio::io::DuplexStream>>();

        let (mut peer, local) = tokio::io::duplex(128);
        peer.write_all(b"world!").await.unwrap();

        let mut io = PrefixedIo::new(b"hello ".to_vec(), local);

        // Read in small chunks across the prefix/inner boundary.
        let mut chunk = [0u8; 4];
        io.read_exact(&mut chunk).await.unwrap();
        assert_eq!(&chunk, b"hell");
        io.read_exact(&mut chunk).await.unwrap();
        assert_eq!(&chunk, b"o wo");
        io.read_exact(&mut chunk).await.unwrap();
        assert_eq!(&chunk, b"rld!");

        // Writes through PrefixedIo reach the peer.
        io.write_all(b"reply-data").await.unwrap();
        io.flush().await.unwrap();
        let mut reply = [0u8; 10];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply-data");

        // into_inner returns the underlying stream intact.
        let mut inner = io.into_inner();
        inner.write_all(b"tail").await.unwrap();
        inner.shutdown().await.unwrap();
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");

        // Empty prefix passes reads directly to inner.
        let (mut peer2, local2) = tokio::io::duplex(64);
        peer2.write_all(b"direct").await.unwrap();
        peer2.shutdown().await.unwrap();
        let mut empty_prefixed = PrefixedIo::new(Vec::new(), local2);
        let mut direct = Vec::new();
        empty_prefixed.read_to_end(&mut direct).await.unwrap();
        assert_eq!(direct, b"direct");
    }

    #[tokio::test]
    async fn frame_reader_retains_partial_bytes_when_select_cancels_read() {
        let first = Frame::Error("resumed after cancellation".into());
        let second = Frame::Ping(42);
        let mut wire_bytes = Vec::new();
        for frame in [&first, &second] {
            let encoded = encode(frame).unwrap();
            wire_bytes.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            wire_bytes.extend_from_slice(&encoded);
        }
        let first_frame_len = 4 + encode(&first).unwrap().len();
        let split = 4 + encode(&first).unwrap().len() / 2;
        let mut reader = FrameReader::default();
        let mut io = StagedReader::new();

        io.feed(&wire_bytes[..2]);
        cancel_frame_read(&mut reader, &mut io).await;
        assert_eq!(reader.buf, wire_bytes[..2]);

        io.feed(&wire_bytes[2..split]);
        cancel_frame_read(&mut reader, &mut io).await;
        assert_eq!(reader.buf, wire_bytes[..split]);

        io.feed(&wire_bytes[split..]);
        assert_same_frame(&first, &reader.read(&mut io).await.unwrap().unwrap());
        assert_eq!(reader.buf, wire_bytes[first_frame_len..]);
        let polls = io.polls;
        assert_same_frame(&second, &reader.read(&mut io).await.unwrap().unwrap());
        assert_eq!(io.polls, polls, "coalesced frame should need no more I/O");
        assert!(reader.buf.is_empty());
    }

    #[test]
    fn window_validation_accepts_bounds_and_default() {
        for bytes in [MIN_WINDOW, WINDOW, MAX_WINDOW] {
            assert_eq!(validate_window(bytes).unwrap(), bytes);
        }
    }

    #[test]
    fn window_validation_rejects_out_of_range_values() {
        for bytes in [0, MIN_WINDOW - 1, MAX_WINDOW + 1, usize::MAX] {
            assert!(validate_window(bytes).is_err(), "accepted window {bytes}");
        }
    }

    #[tokio::test]
    async fn truncated_header_is_an_error() {
        let mut data: &[u8] = &[0, 0];
        assert!(read(&mut data).await.is_err());
        assert!(read(&mut &b""[..]).await.unwrap().is_none());
    }
    #[test]
    fn codec_rejects_trailing_bytes_and_forged_vector_length() {
        let mut b = encode(&Frame::Close).unwrap();
        b.push(0);
        assert!(decode::<Frame>(&b).is_err());
        assert!(decode::<Frame>(&[255; 100]).is_err());
    }
}
