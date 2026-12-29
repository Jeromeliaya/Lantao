use anyhow::{bail, ensure, Result};
use bytes::{Buf, Bytes, BytesMut};
use rand::RngExt;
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
/// Wire v3 version number. Clients default to v4 (see
/// `VERSION_V4`); the server dual-reads v3 and v4 prefaces, and
/// removing v3 is a later phase.
pub const VERSION: u16 = 3;
/// Wire v4 version number, and the client default since the
/// default flip. Pinning `wire_version = 3` remains supported for
/// not-yet-upgraded servers.
pub const VERSION_V4: u16 = 4;

/// Which body encoding a record uses. Pinned per connection, mux
/// carrier, mux inner stream and UDP association at handshake time:
/// the client selects it before connecting (config / invitation
/// capability, default v4), the server sniffs the preface and replies
/// in the same version. No frame after the preface is ever sniffed,
/// and a failed negotiation never retries as the other version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum WireVersion {
    #[default]
    V3,
    V4,
}

impl WireVersion {
    pub fn number(self) -> u16 {
        match self {
            WireVersion::V3 => VERSION,
            WireVersion::V4 => VERSION_V4,
        }
    }

    pub fn from_number(number: u16) -> Option<Self> {
        match number {
            VERSION => Some(WireVersion::V3),
            VERSION_V4 => Some(WireVersion::V4),
            _ => None,
        }
    }
}
pub const CHUNK: usize = 64 * 1024;
pub const WINDOW: usize = 4 * 1024 * 1024;
pub const MIN_WINDOW: usize = 64 * 1024;
pub const MAX_WINDOW: usize = 64 * 1024 * 1024;
pub const MAX_UDP_PAYLOAD: usize = 65_535;
pub const MAX_FRAME: usize = 70 * 1024;
/// Stream payloads at or below this size are copied out when decoded, so a
/// queued small frame does not pin the whole 64 KiB carrier read buffer it
/// was sliced from. Larger payloads stay zero-copy.
const INLINE_PAYLOAD_MAX: usize = 512;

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ack {
    pub next: u64,
    pub fin: bool,
}

// Never derive Debug for authentication frames: secrets must not enter logs.
#[derive(Clone)]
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
#[derive(Clone)]
pub struct MuxOpen {
    pub version: u16,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub auth_tag: [u8; 32],
    pub padding: Vec<u8>,
}

// Never derive Debug for authentication frames: secrets must not enter logs.
#[derive(Clone)]
pub enum Frame {
    Hello(Hello),
    Ready(Ack),
    Error(String),
    Data {
        offset: u64,
        payload: Bytes,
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
    Padding(Bytes),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub target: String,
    pub payload: Bytes,
}

/// Records inside a mux carrier. Tag numbering is its own namespace,
/// distinct from [`Frame`]; the decoder entry point distinguishes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxFrame {
    Open { stream_id: u32 },
    Data { stream_id: u32, payload: Bytes },
    Fin { stream_id: u32 },
    Reset { stream_id: u32 },
    WindowUpdate { stream_id: u32, bytes: u32 },
    Ping(u64),
    Pong(u64),
    Padding(Bytes),
    GoAway,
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

/// HMAC domain per wire version. v4 uses the Lantao name; the domains
/// differ so a captured v3 tag can never verify as v4 or vice versa.
/// Unknown versions fall back to the v3 domain bytes, but callers reject
/// unknown versions before trusting authentication either way, and the
/// version itself is inside the authenticated message.
fn hello_auth_domain(version: u16) -> &'static [u8] {
    if version == VERSION_V4 {
        b"lantao-hello-v4"
    } else {
        b"otter-hello-v3"
    }
}

fn mux_auth_domain(version: u16) -> &'static [u8] {
    if version == VERSION_V4 {
        b"lantao-mux-v4"
    } else {
        b"otter-mux-v3"
    }
}

pub fn compute_hello_auth(token: &str, hello: &Hello) -> [u8; 32] {
    hmac_sha256(token.as_bytes(), |h| {
        h.update(hello_auth_domain(hello.version));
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
        h.update(mux_auth_domain(mux.version));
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
    let mut rng = rand::rng();
    let len = rng.random_range(0..=max_bytes);
    let mut buf = vec![0u8; len];
    if !buf.is_empty() {
        rng.fill(&mut buf[..]);
    }
    buf
}

/// Hand-written body codec for the three wire schemas ([`Frame`],
/// [`MuxFrame`], [`Packet`]), replacing bincode.
///
/// The `V3` arm reproduces the bincode 1.3.3 fixint little-endian bytes
/// exactly (proven by the golden fixtures in `tests/wire_v3.rs`, which
/// predate this codec). The `V4` arm is fixed-width big-endian with `u8`
/// variant tags and `u32` lengths; see `docs/wire-v4.md`. Field order and
/// tag numbering are identical across versions.
///
/// Safety on hostile input (release builds abort on panic): every read is
/// bounds-checked, every length is validated against the remaining body
/// and `MAX_FRAME` before allocating, unknown tags and invalid
/// bool/Option/Mode values are rejected, and trailing bytes are an error.
/// Decoding does not authenticate; version and HMAC checks stay with the
/// caller.
struct Writer<'a> {
    version: WireVersion,
    buf: &'a mut Vec<u8>,
    /// Offset in `buf` where this frame body starts; bytes before it belong to
    /// earlier records and do not count against `MAX_FRAME`.
    start: usize,
}

impl<'a> Writer<'a> {
    fn new(version: WireVersion, buf: &'a mut Vec<u8>) -> Self {
        let start = buf.len();
        Self {
            version,
            buf,
            start,
        }
    }

    fn len(&self) -> usize {
        self.buf.len() - self.start
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.len()
                .checked_add(bytes.len())
                .is_some_and(|total| total <= MAX_FRAME),
            "frame too large"
        );
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn tag(&mut self, tag: u8) -> Result<()> {
        match self.version {
            WireVersion::V3 => self.raw(&(tag as u32).to_le_bytes()),
            WireVersion::V4 => self.raw(&[tag]),
        }
    }

    fn u16(&mut self, value: u16) -> Result<()> {
        match self.version {
            WireVersion::V3 => self.raw(&value.to_le_bytes()),
            WireVersion::V4 => self.raw(&value.to_be_bytes()),
        }
    }

    fn u32(&mut self, value: u32) -> Result<()> {
        match self.version {
            WireVersion::V3 => self.raw(&value.to_le_bytes()),
            WireVersion::V4 => self.raw(&value.to_be_bytes()),
        }
    }

    fn u64(&mut self, value: u64) -> Result<()> {
        match self.version {
            WireVersion::V3 => self.raw(&value.to_le_bytes()),
            WireVersion::V4 => self.raw(&value.to_be_bytes()),
        }
    }

    fn bool(&mut self, value: bool) -> Result<()> {
        self.raw(&[u8::from(value)])
    }

    fn mode(&mut self, mode: Mode) -> Result<()> {
        let value = match mode {
            Mode::Tcp => 0,
            Mode::Udp => 1,
            Mode::Direct => 2,
        };
        match self.version {
            WireVersion::V3 => self.u32(value),
            WireVersion::V4 => self.raw(&[value as u8]),
        }
    }

    fn length(&mut self, len: usize) -> Result<()> {
        match self.version {
            WireVersion::V3 => self.u64(len as u64),
            WireVersion::V4 => {
                let len = u32::try_from(len).map_err(|_| anyhow::anyhow!("frame too large"))?;
                self.u32(len)
            }
        }
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        // Reject before copying a payload that cannot fit the record cap.
        let prefix = match self.version {
            WireVersion::V3 => 8,
            WireVersion::V4 => 4,
        };
        ensure!(
            self.len()
                .checked_add(prefix)
                .and_then(|total| total.checked_add(bytes.len()))
                .is_some_and(|total| total <= MAX_FRAME),
            "frame too large"
        );
        self.length(bytes.len())?;
        self.raw(bytes)
    }

    /// Write a random-length byte string (0..=max_bytes) of random content
    /// directly into the output buffer, without an intermediate allocation.
    fn random_bytes(&mut self, max_bytes: usize) -> Result<()> {
        let len = if max_bytes == 0 {
            0
        } else {
            rand::rng().random_range(0..=max_bytes)
        };
        let prefix = match self.version {
            WireVersion::V3 => 8,
            WireVersion::V4 => 4,
        };
        ensure!(
            self.len()
                .checked_add(prefix)
                .and_then(|total| total.checked_add(len))
                .is_some_and(|total| total <= MAX_FRAME),
            "frame too large"
        );
        self.length(len)?;
        let start = self.buf.len();
        self.buf.resize(start + len, 0);
        if len > 0 {
            rand::rng().fill(&mut self.buf[start..]);
        }
        Ok(())
    }

    fn string(&mut self, value: &str) -> Result<()> {
        self.bytes(value.as_bytes())
    }

    fn option_string(&mut self, value: &Option<String>) -> Result<()> {
        match value {
            None => self.raw(&[0]),
            Some(value) => {
                self.raw(&[1])?;
                self.string(value)
            }
        }
    }

    fn ack(&mut self, ack: &Ack) -> Result<()> {
        self.u64(ack.next)?;
        self.bool(ack.fin)
    }

    fn packet(&mut self, packet: &Packet) -> Result<()> {
        self.string(&packet.target)?;
        self.bytes(&packet.payload)
    }

    fn finish(&self) -> Result<()> {
        ensure!(self.len() <= MAX_FRAME, "frame too large");
        Ok(())
    }
}

struct Reader {
    version: WireVersion,
    buf: Bytes,
    pos: usize,
}

impl Reader {
    fn new(version: WireVersion, buf: Bytes) -> Result<Self> {
        ensure!(buf.len() <= MAX_FRAME, "frame too large");
        Ok(Self {
            version,
            buf,
            pos: 0,
        })
    }

    fn take(&mut self, len: usize) -> Result<&[u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.buf.len())
            .ok_or_else(|| anyhow::anyhow!("truncated frame body"))?;
        let start = self.pos;
        self.pos = end;
        Ok(&self.buf[start..end])
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn tag(&mut self) -> Result<u32> {
        match self.version {
            WireVersion::V3 => self.u32(),
            WireVersion::V4 => Ok(self.u8()? as u32),
        }
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("take(2) yields 2 bytes");
        Ok(match self.version {
            WireVersion::V3 => u16::from_le_bytes(bytes),
            WireVersion::V4 => u16::from_be_bytes(bytes),
        })
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("take(4) yields 4 bytes");
        Ok(match self.version {
            WireVersion::V3 => u32::from_le_bytes(bytes),
            WireVersion::V4 => u32::from_be_bytes(bytes),
        })
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("take(8) yields 8 bytes");
        Ok(match self.version {
            WireVersion::V3 => u64::from_le_bytes(bytes),
            WireVersion::V4 => u64::from_be_bytes(bytes),
        })
    }

    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => bail!("invalid bool byte"),
        }
    }

    fn mode(&mut self) -> Result<Mode> {
        let value = match self.version {
            WireVersion::V3 => self.u32()?,
            WireVersion::V4 => self.u8()? as u32,
        };
        match value {
            0 => Ok(Mode::Tcp),
            1 => Ok(Mode::Udp),
            2 => Ok(Mode::Direct),
            _ => bail!("invalid mode"),
        }
    }

    fn length(&mut self) -> Result<usize> {
        let len = match self.version {
            WireVersion::V3 => usize::try_from(self.u64()?)
                .map_err(|_| anyhow::anyhow!("frame length overflow"))?,
            WireVersion::V4 => self.u32()? as usize,
        };
        // Validate before allocating: a forged length can never make the
        // decoder allocate beyond the already-bounded record body.
        ensure!(
            len <= MAX_FRAME && len <= self.buf.len() - self.pos,
            "frame length exceeds remaining body"
        );
        Ok(len)
    }

    /// Read a length-prefixed byte string as a zero-copy slice of the frame
    /// buffer.
    fn bytes(&mut self) -> Result<Bytes> {
        let len = self.length()?;
        let start = self.pos;
        let end = start + len;
        self.pos = end;
        Ok(self.buf.slice(start..end))
    }

    /// Stream data payload: small payloads are detached from the shared frame
    /// buffer, larger ones are returned as a zero-copy slice.
    fn stream_payload(&mut self) -> Result<Bytes> {
        let bytes = self.bytes()?;
        if bytes.len() <= INLINE_PAYLOAD_MAX {
            Ok(Bytes::copy_from_slice(&bytes))
        } else {
            Ok(bytes)
        }
    }

    /// Copying variant for the few fields stored as `Vec<u8>` (handshake
    /// padding and initial data, which are not on the data plane).
    fn bytes_vec(&mut self) -> Result<Vec<u8>> {
        Ok(self.bytes()?.to_vec())
    }

    fn string(&mut self) -> Result<String> {
        let len = self.length()?;
        let bytes = self.take(len)?;
        Ok(std::str::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("invalid UTF-8 in frame string"))?
            .to_owned())
    }

    fn option_string(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => bail!("invalid option tag"),
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("take(N) yields N bytes"))
    }

    fn ack(&mut self) -> Result<Ack> {
        Ok(Ack {
            next: self.u64()?,
            fin: self.bool()?,
        })
    }

    fn packet(&mut self) -> Result<Packet> {
        Ok(Packet {
            target: self.string()?,
            payload: self.bytes()?,
        })
    }

    fn hello(&mut self) -> Result<Hello> {
        Ok(Hello {
            version: self.u16()?,
            timestamp: self.u64()?,
            nonce: self.array()?,
            auth_tag: self.array()?,
            session: self.array()?,
            path_id: self.u64()?,
            mode: self.mode()?,
            resume_key: self.array()?,
            create: self.bool()?,
            target: self.option_string()?,
            received: self.ack()?,
            activate: self.bool()?,
            initial_data: self.bytes_vec()?,
            padding: self.bytes_vec()?,
        })
    }

    fn mux_open(&mut self) -> Result<MuxOpen> {
        Ok(MuxOpen {
            version: self.u16()?,
            timestamp: self.u64()?,
            nonce: self.array()?,
            auth_tag: self.array()?,
            padding: self.bytes_vec()?,
        })
    }

    fn finish(self) -> Result<()> {
        ensure!(self.pos == self.buf.len(), "trailing bytes in frame body");
        Ok(())
    }
}

fn write_hello(writer: &mut Writer, hello: &Hello) -> Result<()> {
    writer.u16(hello.version)?;
    writer.u64(hello.timestamp)?;
    writer.raw(&hello.nonce)?;
    writer.raw(&hello.auth_tag)?;
    writer.raw(&hello.session)?;
    writer.u64(hello.path_id)?;
    writer.mode(hello.mode)?;
    writer.raw(&hello.resume_key)?;
    writer.bool(hello.create)?;
    writer.option_string(&hello.target)?;
    writer.ack(&hello.received)?;
    writer.bool(hello.activate)?;
    writer.bytes(&hello.initial_data)?;
    writer.bytes(&hello.padding)
}

fn write_mux_open(writer: &mut Writer, mux: &MuxOpen) -> Result<()> {
    writer.u16(mux.version)?;
    writer.u64(mux.timestamp)?;
    writer.raw(&mux.nonce)?;
    writer.raw(&mux.auth_tag)?;
    writer.bytes(&mux.padding)
}

pub fn encode_frame(version: WireVersion, frame: &Frame) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut writer = Writer::new(version, &mut buf);
    write_frame_body(&mut writer, frame)?;
    Ok(buf)
}

/// Append one record envelope (4-byte big-endian body length) followed by the
/// body written by `write_body`. On error `out` is left unchanged.
fn append_record(
    out: &mut Vec<u8>,
    version: WireVersion,
    write_body: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    let body_start = out.len();
    let result = {
        let mut writer = Writer::new(version, out);
        write_body(&mut writer)
    };
    match result {
        Ok(()) => {
            let body_len = u32::try_from(out.len() - body_start)
                .map_err(|_| anyhow::anyhow!("frame too large"))?;
            out[start..body_start].copy_from_slice(&body_len.to_be_bytes());
            Ok(())
        }
        Err(err) => {
            out.truncate(start);
            Err(err)
        }
    }
}

fn write_data_body(writer: &mut Writer, offset: u64, payload: &[u8], fin: bool) -> Result<()> {
    writer.tag(3)?;
    writer.u64(offset)?;
    writer.bytes(payload)?;
    writer.bool(fin)
}

fn write_frame_body(writer: &mut Writer, frame: &Frame) -> Result<()> {
    match frame {
        Frame::Hello(hello) => {
            writer.tag(0)?;
            write_hello(writer, hello)?;
        }
        Frame::Ready(ack) => {
            writer.tag(1)?;
            writer.ack(ack)?;
        }
        Frame::Error(message) => {
            writer.tag(2)?;
            writer.string(message)?;
        }
        Frame::Data {
            offset,
            payload,
            fin,
        } => write_data_body(writer, *offset, payload, *fin)?,
        Frame::Ack(ack) => {
            writer.tag(4)?;
            writer.ack(ack)?;
        }
        Frame::Activate { path_id } => {
            writer.tag(5)?;
            writer.u64(*path_id)?;
        }
        Frame::Ping(value) => {
            writer.tag(6)?;
            writer.u64(*value)?;
        }
        Frame::Pong(value) => {
            writer.tag(7)?;
            writer.u64(*value)?;
        }
        Frame::Datagram(packet) => {
            writer.tag(8)?;
            writer.packet(packet)?;
        }
        Frame::Close => writer.tag(9)?,
        Frame::MuxOpen(mux) => {
            writer.tag(10)?;
            write_mux_open(writer, mux)?;
        }
        Frame::Padding(padding) => {
            writer.tag(11)?;
            writer.bytes(padding)?;
        }
    }
    writer.finish()
}

pub fn decode_frame(version: WireVersion, bytes: &[u8]) -> Result<Frame> {
    decode_frame_shared(version, Bytes::copy_from_slice(bytes))
}

/// Decode a frame from a shared buffer without copying its payload.
pub(crate) fn decode_frame_shared(version: WireVersion, bytes: Bytes) -> Result<Frame> {
    let mut reader = Reader::new(version, bytes)?;
    let frame = match reader.tag()? {
        0 => Frame::Hello(reader.hello()?),
        1 => Frame::Ready(reader.ack()?),
        2 => Frame::Error(reader.string()?),
        3 => Frame::Data {
            offset: reader.u64()?,
            payload: reader.stream_payload()?,
            fin: reader.bool()?,
        },
        4 => Frame::Ack(reader.ack()?),
        5 => Frame::Activate {
            path_id: reader.u64()?,
        },
        6 => Frame::Ping(reader.u64()?),
        7 => Frame::Pong(reader.u64()?),
        8 => Frame::Datagram(reader.packet()?),
        9 => Frame::Close,
        10 => Frame::MuxOpen(reader.mux_open()?),
        11 => Frame::Padding(reader.bytes()?),
        tag => bail!("unknown frame tag {tag}"),
    };
    reader.finish()?;
    Ok(frame)
}

pub fn encode_mux_frame(version: WireVersion, frame: &MuxFrame) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut writer = Writer::new(version, &mut buf);
    write_mux_frame_body(&mut writer, frame)?;
    Ok(buf)
}

/// Append one mux record (4-byte big-endian body length envelope + body) in
/// `version` without padding. On error `out` is left unchanged.
pub fn append_mux_record(out: &mut Vec<u8>, version: WireVersion, frame: &MuxFrame) -> Result<()> {
    append_record(out, version, |writer| write_mux_frame_body(writer, frame))
}

/// Body length `encode_mux_frame` produces for `frame`, computed without
/// encoding so queue accounting and batch bounds do not allocate.
pub fn mux_frame_encoded_len(version: WireVersion, frame: &MuxFrame) -> usize {
    let (tag_len, len_prefix) = match version {
        WireVersion::V3 => (4usize, 8usize),
        WireVersion::V4 => (1, 4),
    };
    match frame {
        MuxFrame::Open { .. } | MuxFrame::Fin { .. } | MuxFrame::Reset { .. } => tag_len + 4,
        MuxFrame::Data { payload, .. } => tag_len + 4 + len_prefix + payload.len(),
        MuxFrame::WindowUpdate { .. } => tag_len + 8,
        MuxFrame::Ping(_) | MuxFrame::Pong(_) => tag_len + 8,
        MuxFrame::Padding(padding) => tag_len + len_prefix + padding.len(),
        MuxFrame::GoAway => tag_len,
    }
}

fn write_mux_frame_body(writer: &mut Writer, frame: &MuxFrame) -> Result<()> {
    match frame {
        MuxFrame::Open { stream_id } => {
            writer.tag(0)?;
            writer.u32(*stream_id)?;
        }
        MuxFrame::Data { stream_id, payload } => {
            writer.tag(1)?;
            writer.u32(*stream_id)?;
            writer.bytes(payload)?;
        }
        MuxFrame::Fin { stream_id } => {
            writer.tag(2)?;
            writer.u32(*stream_id)?;
        }
        MuxFrame::Reset { stream_id } => {
            writer.tag(3)?;
            writer.u32(*stream_id)?;
        }
        MuxFrame::WindowUpdate { stream_id, bytes } => {
            writer.tag(4)?;
            writer.u32(*stream_id)?;
            writer.u32(*bytes)?;
        }
        MuxFrame::Ping(value) => {
            writer.tag(5)?;
            writer.u64(*value)?;
        }
        MuxFrame::Pong(value) => {
            writer.tag(6)?;
            writer.u64(*value)?;
        }
        MuxFrame::Padding(padding) => {
            writer.tag(7)?;
            writer.bytes(padding)?;
        }
        MuxFrame::GoAway => writer.tag(8)?,
    }
    writer.finish()
}

pub fn decode_mux_frame(version: WireVersion, bytes: &[u8]) -> Result<MuxFrame> {
    decode_mux_frame_shared(version, Bytes::copy_from_slice(bytes))
}

/// Decode a mux frame from a shared buffer without copying its payload.
pub(crate) fn decode_mux_frame_shared(version: WireVersion, bytes: Bytes) -> Result<MuxFrame> {
    let mut reader = Reader::new(version, bytes)?;
    let frame = match reader.tag()? {
        0 => MuxFrame::Open {
            stream_id: reader.u32()?,
        },
        1 => MuxFrame::Data {
            stream_id: reader.u32()?,
            payload: reader.stream_payload()?,
        },
        2 => MuxFrame::Fin {
            stream_id: reader.u32()?,
        },
        3 => MuxFrame::Reset {
            stream_id: reader.u32()?,
        },
        4 => MuxFrame::WindowUpdate {
            stream_id: reader.u32()?,
            bytes: reader.u32()?,
        },
        5 => MuxFrame::Ping(reader.u64()?),
        6 => MuxFrame::Pong(reader.u64()?),
        7 => MuxFrame::Padding(reader.bytes()?),
        8 => MuxFrame::GoAway,
        tag => bail!("unknown mux frame tag {tag}"),
    };
    reader.finish()?;
    Ok(frame)
}

pub fn encode_packet(version: WireVersion, packet: &Packet) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut writer = Writer::new(version, &mut buf);
    writer.packet(packet)?;
    writer.finish()?;
    Ok(buf)
}

/// Encoded size of a standalone `Packet`, matching `encode_packet`.
pub fn packet_encoded_len(version: WireVersion, packet: &Packet) -> Result<usize> {
    packet_encoded_len_for(version, packet.target.len(), packet.payload.len())
}

/// Encoded size of a standalone packet built from borrowed target and payload
/// lengths, matching `encode_packet`.
pub fn packet_encoded_len_for(
    version: WireVersion,
    target_len: usize,
    payload_len: usize,
) -> Result<usize> {
    let prefix = match version {
        WireVersion::V3 => 8,
        WireVersion::V4 => 4,
    };
    let total = target_len
        .checked_add(payload_len)
        .and_then(|len| len.checked_add(prefix * 2))
        .ok_or_else(|| anyhow::anyhow!("frame too large"))?;
    ensure!(total <= MAX_FRAME, "frame too large");
    Ok(total)
}

/// Visit the encoded pieces of a standalone `Packet` in order (length prefix,
/// target, length prefix, payload) without materialising an intermediate
/// buffer. Callers that split the result can copy each piece directly into
/// their final storage.
pub fn visit_packet_encoded(
    version: WireVersion,
    packet: &Packet,
    visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    visit_packet_parts_encoded(version, packet.target.as_bytes(), &packet.payload, visit)
}

/// Same as [`visit_packet_encoded`] for borrowed target and payload slices,
/// so callers that already hold the pieces avoid an owned `Packet` and an
/// intermediate payload copy.
pub fn visit_packet_parts_encoded(
    version: WireVersion,
    target: &[u8],
    payload: &[u8],
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    packet_encoded_len_for(version, target.len(), payload.len())?;
    match version {
        WireVersion::V3 => {
            visit(&(target.len() as u64).to_le_bytes())?;
            visit(target)?;
            visit(&(payload.len() as u64).to_le_bytes())?;
            visit(payload)
        }
        WireVersion::V4 => {
            let target_len =
                u32::try_from(target.len()).map_err(|_| anyhow::anyhow!("frame too large"))?;
            let payload_len =
                u32::try_from(payload.len()).map_err(|_| anyhow::anyhow!("frame too large"))?;
            visit(&target_len.to_be_bytes())?;
            visit(target)?;
            visit(&payload_len.to_be_bytes())?;
            visit(payload)
        }
    }
}

pub fn decode_packet(version: WireVersion, bytes: &[u8]) -> Result<Packet> {
    decode_packet_shared(version, Bytes::copy_from_slice(bytes))
}

/// Decode a standalone packet from a shared buffer without copying its
/// payload (used on the UDP datagram path).
pub(crate) fn decode_packet_shared(version: WireVersion, bytes: Bytes) -> Result<Packet> {
    let mut reader = Reader::new(version, bytes)?;
    let packet = reader.packet()?;
    reader.finish()?;
    Ok(packet)
}

/// Body bytes an empty `Frame::Padding` record occupies; the padding
/// payload cap is `MAX_FRAME` minus this.
pub fn frame_padding_overhead(version: WireVersion) -> usize {
    match version {
        WireVersion::V3 => 12,
        WireVersion::V4 => 5,
    }
}

/// Body bytes an empty `MuxFrame::Padding` record occupies.
pub fn mux_padding_overhead(version: WireVersion) -> usize {
    match version {
        WireVersion::V3 => 12,
        WireVersion::V4 => 5,
    }
}

/// Upper bound on the full record size (length prefix + body) that
/// `append_mux_padding_record` can produce for `padding_max_bytes`.
pub fn padding_record_bound(version: WireVersion, padding_max_bytes: usize) -> usize {
    let overhead = mux_padding_overhead(version);
    4 + overhead + padding_max_bytes.min(MAX_FRAME.saturating_sub(overhead))
}

/// Full record size (envelope + body) of a mux `Data` record carrying
/// `payload_len` bytes, for fair-queue accounting.
pub fn mux_data_record_bytes(version: WireVersion, payload_len: usize) -> usize {
    let body_overhead = match version {
        // tag u32 + stream_id u32 + length u64
        WireVersion::V3 => 16,
        // tag u8 + stream_id u32 + length u32
        WireVersion::V4 => 9,
    };
    4 + body_overhead + payload_len
}

pub struct FrameReader {
    version: WireVersion,
    buf: BytesMut,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new(WireVersion::V3)
    }
}

impl FrameReader {
    pub fn new(version: WireVersion) -> Self {
        Self {
            version,
            buf: BytesMut::new(),
        }
    }

    pub fn version(&self) -> WireVersion {
        self.version
    }

    pub async fn read<R: AsyncRead + Unpin>(&mut self, io: &mut R) -> Result<Option<Frame>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_be_bytes(self.buf[..4].try_into()?) as usize;
                ensure!(len > 0 && len <= MAX_FRAME, "invalid frame length");
                let needed = 4 + len;
                if self.buf.len() >= needed {
                    let mut body = self.buf.split_to(needed);
                    body.advance(4);
                    let frame = decode_frame_shared(self.version, body.freeze())?;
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
    read_versioned(io, WireVersion::V3).await
}

pub async fn read_versioned<R: AsyncRead + Unpin>(
    io: &mut R,
    version: WireVersion,
) -> Result<Option<Frame>> {
    let mut prefix = [0; 4];
    if io.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    io.read_exact(&mut prefix[1..]).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    ensure!(len > 0 && len <= MAX_FRAME, "invalid frame length");
    let mut buf = vec![0; len];
    io.read_exact(&mut buf).await?;
    Ok(Some(decode_frame(version, &buf)?))
}

/// Append one record (plus an optional Padding record) in v3.
pub fn append_frame(out: &mut Vec<u8>, frame: &Frame, padding_max_bytes: usize) -> Result<()> {
    append_frame_versioned(out, frame, padding_max_bytes, WireVersion::V3)
}

/// Append one record (plus an optional Padding record) in `version`,
/// the version pinned for this connection at handshake time.
pub fn append_frame_versioned(
    out: &mut Vec<u8>,
    frame: &Frame,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    append_padded_record(out, padding_max_bytes, version, |writer| {
        write_frame_body(writer, frame)
    })
}

pub(crate) fn append_data_record(
    out: &mut Vec<u8>,
    offset: u64,
    payload: &[u8],
    fin: bool,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    append_padded_record(out, padding_max_bytes, version, |writer| {
        write_data_body(writer, offset, payload, fin)
    })
}

/// Append one `Frame::Datagram` record from borrowed target and payload
/// slices, encoding exactly like `Frame::Datagram(Packet { .. })` without an
/// owned `Packet` or an intermediate payload copy.
pub(crate) fn append_datagram_record(
    out: &mut Vec<u8>,
    target: &str,
    payload: &[u8],
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    append_padded_record(out, padding_max_bytes, version, |writer| {
        writer.tag(8)?;
        writer.string(target)?;
        writer.bytes(payload)
    })
}

fn append_padded_record(
    out: &mut Vec<u8>,
    padding_max_bytes: usize,
    version: WireVersion,
    write_body: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    let start = out.len();
    append_record(out, version, write_body)?;
    if padding_max_bytes > 0 {
        if let Err(err) = append_padding_record(out, padding_max_bytes, version) {
            out.truncate(start);
            return Err(err);
        }
    }
    Ok(())
}

/// Append a `Padding` record whose random body is written straight into `out`
/// (at most `padding_max_bytes` bytes), avoiding a temporary `Vec` per record.
fn append_padding_record(
    out: &mut Vec<u8>,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    let overhead = frame_padding_overhead(version);
    let capped_max = padding_max_bytes.min(MAX_FRAME.saturating_sub(overhead));
    let start = out.len();
    let result = append_record(out, version, |writer| {
        writer.tag(11)?;
        writer.random_bytes(capped_max)
    });
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// Append a `MuxFrame::Padding` record with a random body written directly
/// into `out` (at most `padding_max_bytes` bytes).
pub(crate) fn append_mux_padding_record(
    out: &mut Vec<u8>,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    let overhead = mux_padding_overhead(version);
    let capped_max = padding_max_bytes.min(MAX_FRAME.saturating_sub(overhead));
    let start = out.len();
    let result = append_record(out, version, |writer| {
        writer.tag(7)?;
        writer.random_bytes(capped_max)
    });
    if result.is_err() {
        out.truncate(start);
    }
    result
}

pub async fn write<W: AsyncWrite + Unpin>(io: &mut W, frame: &Frame) -> Result<()> {
    write_versioned(io, frame, WireVersion::V3).await
}

pub async fn write_versioned<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &Frame,
    version: WireVersion,
) -> Result<()> {
    write_padded_versioned(io, frame, 0, version).await
}

pub async fn write_padded<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &Frame,
    padding_max_bytes: usize,
) -> Result<()> {
    write_padded_versioned(io, frame, padding_max_bytes, WireVersion::V3).await
}

pub async fn write_padded_versioned<W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &Frame,
    padding_max_bytes: usize,
    version: WireVersion,
) -> Result<()> {
    let mut buf = Vec::new();
    append_frame_versioned(&mut buf, frame, padding_max_bytes, version)?;
    io.write_all(&buf).await?;
    io.flush().await?;
    Ok(())
}

pub async fn expect<R: AsyncRead + Unpin>(io: &mut R) -> Result<Frame> {
    expect_versioned(io, WireVersion::V3).await
}

pub async fn expect_versioned<R: AsyncRead + Unpin>(
    io: &mut R,
    version: WireVersion,
) -> Result<Frame> {
    match read_versioned(io, version).await? {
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
    Mux(MuxOpen, WireVersion),
    Hello(Hello, WireVersion),
    /// Recognised as a v4 Hello/MuxOpen by its tag+version shape, but
    /// the body does not decode. The caller must close the connection:
    /// these bytes must never reach TCP fallback handling, or the
    /// fallback becomes a version oracle.
    InvalidV4Preface,
    NonOtter(Vec<u8>),
}

/// A v4 Hello body starts `00 00 04` and a v4 MuxOpen `0a 00 04`
/// (u8 tag, then `version: u16 BE = 4`). No valid v3 body can start
/// this way: v3 reads the first four bytes as a little-endian u32
/// discriminant, which would be an unknown variant.
fn recognised_v4_preface_shape(body: &[u8]) -> bool {
    body.len() >= 3 && matches!(body[0], 0 | 10) && body[1] == 0 && body[2] == 4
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
            // A truncated record that already shows the v4 preface
            // shape is recognised-but-invalid, not fallback material.
            if recognised_v4_preface_shape(&consumed[4..]) {
                return Ok(InitialPreface::InvalidV4Preface);
            }
            return Ok(InitialPreface::NonOtter(consumed));
        }
        filled += n;
    }

    let body = &consumed[4..];
    if recognised_v4_preface_shape(body) {
        return Ok(match decode_frame(WireVersion::V4, body) {
            Ok(Frame::MuxOpen(mux)) => InitialPreface::Mux(mux, WireVersion::V4),
            Ok(Frame::Hello(hello)) => InitialPreface::Hello(hello, WireVersion::V4),
            Ok(_) | Err(_) => InitialPreface::InvalidV4Preface,
        });
    }
    match decode_frame(WireVersion::V3, body) {
        Ok(Frame::MuxOpen(mux)) => Ok(InitialPreface::Mux(mux, WireVersion::V3)),
        Ok(Frame::Hello(hello)) => Ok(InitialPreface::Hello(hello, WireVersion::V3)),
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
            Frame::Padding(vec![0xde, 0xad, 0xbe, 0xef].into()),
            Frame::Padding(Vec::new().into()),
            Frame::Datagram(Packet {
                target: "example.test:53".into(),
                payload: vec![0, 1, 127, 128, 255].into(),
            }),
            Frame::Datagram(Packet {
                target: "[::1]:5353".into(),
                payload: Vec::new().into(),
            }),
            Frame::Datagram(Packet {
                target: "127.0.0.1:53".into(),
                payload: vec![255; MAX_UDP_PAYLOAD].into(),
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
        let mutations: &[fn(&mut Hello)] = &[
            |h| h.version ^= 1,
            |h| h.timestamp += 1,
            |h| h.nonce[15] ^= 0x80,
            |h| h.session[0] ^= 0x01,
            |h| h.path_id += 1,
            |h| h.mode = Mode::Udp,
            |h| h.mode = Mode::Direct,
            |h| h.resume_key[31] ^= 0x01,
            |h| h.create = !h.create,
            |h| h.target = Some("other.com:443".into()),
            |h| h.target = None,
            |h| h.received.next += 1,
            |h| h.received.fin = !h.received.fin,
            |h| h.activate = !h.activate,
            |h| h.initial_data.push(0),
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
            let decoded = decode_frame(
                WireVersion::V3,
                &encode_frame(WireVersion::V3, &frame).unwrap(),
            )
            .unwrap();
            assert_same_frame(&frame, &decoded);
        }
    }

    #[test]
    fn append_helpers_match_encode_and_mux_len_matches_encoding() {
        let mux_frames = vec![
            MuxFrame::Open { stream_id: 1 },
            MuxFrame::Data {
                stream_id: 7,
                payload: b"payload".to_vec().into(),
            },
            MuxFrame::Data {
                stream_id: 7,
                payload: Vec::new().into(),
            },
            MuxFrame::Fin { stream_id: 7 },
            MuxFrame::Reset { stream_id: 7 },
            MuxFrame::WindowUpdate {
                stream_id: 7,
                bytes: 4096,
            },
            MuxFrame::Ping(0x0102_0304_0506_0708),
            MuxFrame::Pong(u64::MAX),
            MuxFrame::Padding(vec![0xaa; 17].into()),
            MuxFrame::Padding(Vec::new().into()),
            MuxFrame::GoAway,
        ];
        for version in [WireVersion::V3, WireVersion::V4] {
            for frame in &roundtrip_frames() {
                let body = encode_frame(version, frame).unwrap();
                let mut expected = Vec::new();
                expected.extend_from_slice(&(body.len() as u32).to_be_bytes());
                expected.extend_from_slice(&body);
                let mut appended = vec![0xff, 0x00];
                append_frame_versioned(&mut appended, frame, 0, version).unwrap();
                assert_eq!(&appended[..2], &[0xff, 0x00]);
                assert_eq!(&appended[2..], &expected[..]);
            }
            for frame in &mux_frames {
                let body = encode_mux_frame(version, frame).unwrap();
                assert_eq!(mux_frame_encoded_len(version, frame), body.len());
                let mut expected = Vec::new();
                expected.extend_from_slice(&(body.len() as u32).to_be_bytes());
                expected.extend_from_slice(&body);
                let mut appended = Vec::new();
                append_mux_record(&mut appended, version, frame).unwrap();
                assert_eq!(appended, expected);
            }
            // A frame that overflows MAX_FRAME fails without leaving partial bytes.
            let oversized = Frame::Data {
                offset: 0,
                payload: vec![0; MAX_FRAME].into(),
                fin: false,
            };
            let mut out = vec![1, 2, 3];
            assert!(append_frame_versioned(&mut out, &oversized, 0, version).is_err());
            assert_eq!(out, vec![1, 2, 3]);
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
        let encoded = encode_frame(WireVersion::V3, &frame).unwrap();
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
                assert!(
                    encode_frame(WireVersion::V3, &Frame::Padding(pad))
                        .unwrap()
                        .len()
                        <= MAX_FRAME
                )
            }
            _ => panic!("expected capped Padding frame"),
        }
        assert!(reader.read(&mut slice).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_initial_preface_recognizes_hello_and_mux_open() {
        let hello = sample_hello("tok");
        let mut hello_wire = Vec::new();
        let enc = encode_frame(WireVersion::V3, &Frame::Hello(hello.clone())).unwrap();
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
            InitialPreface::Hello(parsed, WireVersion::V3) => assert_same_hello(&hello, &parsed),
            _ => panic!("expected InitialPreface::Hello"),
        }
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, trailing);

        let mux = sample_mux_open("tok");
        let mut mux_wire = Vec::new();
        let enc = encode_frame(WireVersion::V3, &Frame::MuxOpen(mux.clone())).unwrap();
        mux_wire.extend_from_slice(&(enc.len() as u32).to_be_bytes());
        mux_wire.extend_from_slice(&enc);
        mux_wire.extend_from_slice(trailing);

        let mut reader = ByteByByteReader {
            data: &mux_wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Mux(parsed, WireVersion::V3) => assert_same_mux_open(&mux, &parsed),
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
            InitialPreface::Hello(parsed, WireVersion::V3) => {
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
    async fn read_initial_preface_dual_reads_v4_and_rejects_invalid_v4() {
        // Valid v4 Hello/MuxOpen classify with their pinned version.
        let mut hello = sample_hello("tok");
        hello.version = VERSION_V4;
        hello.auth_tag = compute_hello_auth("tok", &hello);
        assert!(verify_hello_auth("tok", &hello));
        let mut wire = Vec::new();
        append_frame_versioned(&mut wire, &Frame::Hello(hello.clone()), 0, WireVersion::V4)
            .unwrap();
        let mut reader = ByteByByteReader {
            data: &wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Hello(parsed, WireVersion::V4) => assert_same_hello(&hello, &parsed),
            _ => panic!("expected v4 InitialPreface::Hello"),
        }

        let mut mux = sample_mux_open("tok");
        mux.version = VERSION_V4;
        mux.auth_tag = compute_mux_auth("tok", &mux);
        assert!(verify_mux_auth("tok", &mux));
        let mut wire = Vec::new();
        append_frame_versioned(&mut wire, &Frame::MuxOpen(mux.clone()), 0, WireVersion::V4)
            .unwrap();
        let mut reader = ByteByByteReader {
            data: &wire,
            pos: 0,
        };
        match read_initial_preface(&mut reader).await.unwrap() {
            InitialPreface::Mux(parsed, WireVersion::V4) => assert_same_mux_open(&mux, &parsed),
            _ => panic!("expected v4 InitialPreface::Mux"),
        }

        // Recognised v4 shape with a malformed body: invalid, never
        // NonOtter (which would reach TCP fallback).
        for body in [
            vec![0x00, 0x00, 0x04, 0xff, 0xff], // v4 Hello shape, truncated fields
            vec![0x0a, 0x00, 0x04, 0x01],       // v4 MuxOpen shape, truncated
            {
                // Valid v4 Hello with one trailing byte.
                let mut body = encode_frame(WireVersion::V4, &Frame::Hello(hello.clone())).unwrap();
                body.push(0);
                body
            },
        ] {
            let mut wire = Vec::new();
            wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
            wire.extend_from_slice(&body);
            let mut reader = ByteByByteReader {
                data: &wire,
                pos: 0,
            };
            assert!(matches!(
                read_initial_preface(&mut reader).await.unwrap(),
                InitialPreface::InvalidV4Preface
            ));
        }

        // Truncated record (EOF mid-body) that already shows the v4
        // shape is likewise recognised-but-invalid.
        let mut wire = Vec::new();
        append_frame_versioned(&mut wire, &Frame::Hello(hello), 0, WireVersion::V4).unwrap();
        wire.truncate(12);
        let mut reader = ByteByByteReader {
            data: &wire,
            pos: 0,
        };
        assert!(matches!(
            read_initial_preface(&mut reader).await.unwrap(),
            InitialPreface::InvalidV4Preface
        ));

        // A v4 non-preface frame is not a preface and keeps the
        // historical NonOtter classification.
        let mut wire = Vec::new();
        append_frame_versioned(&mut wire, &Frame::Ping(7), 0, WireVersion::V4).unwrap();
        let mut reader = ByteByByteReader {
            data: &wire,
            pos: 0,
        };
        assert!(matches!(
            read_initial_preface(&mut reader).await.unwrap(),
            InitialPreface::NonOtter(_)
        ));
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

        // Valid length, invalid frame payload.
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
        let ping_enc = encode_frame(WireVersion::V3, &Frame::Ping(42)).unwrap();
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
            let encoded = encode_frame(WireVersion::V3, frame).unwrap();
            wire_bytes.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            wire_bytes.extend_from_slice(&encoded);
        }
        let first_frame_len = 4 + encode_frame(WireVersion::V3, &first).unwrap().len();
        let split = 4 + encode_frame(WireVersion::V3, &first).unwrap().len() / 2;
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
        let mut b = encode_frame(WireVersion::V3, &Frame::Close).unwrap();
        b.push(0);
        assert!(decode_frame(WireVersion::V3, &b).is_err());
        assert!(decode_frame(WireVersion::V3, &[255; 100]).is_err());
    }

    #[test]
    fn stream_payloads_detach_small_frames_from_the_read_buffer() {
        fn shares_buffer(bytes: &Bytes, base: *const u8, len: usize) -> bool {
            (bytes.as_ptr() as usize) >= (base as usize)
                && (bytes.as_ptr() as usize) < (base as usize) + len
        }
        for size in [32usize, 700] {
            let payload = Bytes::from(vec![9u8; size]);
            let frame = Frame::Data {
                offset: 0,
                payload: payload.clone(),
                fin: false,
            };
            let body = encode_frame(WireVersion::V3, &frame).unwrap();
            let base = body.as_ptr();
            let total = body.len();
            let decoded = decode_frame_shared(WireVersion::V3, Bytes::from(body)).unwrap();
            let Frame::Data {
                payload: decoded, ..
            } = decoded
            else {
                panic!("expected data frame");
            };
            assert_eq!(decoded, payload);
            assert_eq!(
                shares_buffer(&decoded, base, total),
                size > INLINE_PAYLOAD_MAX
            );

            let mux = MuxFrame::Data {
                stream_id: 1,
                payload: payload.clone(),
            };
            let body = encode_mux_frame(WireVersion::V3, &mux).unwrap();
            let base = body.as_ptr();
            let total = body.len();
            let decoded = decode_mux_frame_shared(WireVersion::V3, Bytes::from(body)).unwrap();
            let MuxFrame::Data {
                payload: decoded, ..
            } = decoded
            else {
                panic!("expected mux data frame");
            };
            assert_eq!(decoded, payload);
            assert_eq!(
                shares_buffer(&decoded, base, total),
                size > INLINE_PAYLOAD_MAX
            );
        }
    }
}
