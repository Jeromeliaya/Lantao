use anyhow::{bail, ensure, Result};
use bincode::Options;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"hybrid-proxy/2";
pub const VERSION: u16 = 2;
pub const CHUNK: usize = 16 * 1024;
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
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Ack {
    pub next: u64,
    pub fin: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
    pub token: String,
    pub session: [u8; 16],
    pub path_id: u64,
    pub mode: Mode,
    pub resume_key: [u8; 32],
    pub create: bool,
    pub target: Option<String>,
    pub received: Ack,
    pub activate: bool,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub target: String,
    pub payload: Vec<u8>,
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
pub async fn write<W: AsyncWrite + Unpin>(io: &mut W, frame: &Frame) -> Result<()> {
    let buf = encode(frame)?;
    io.write_all(&(buf.len() as u32).to_be_bytes()).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_frames() -> Vec<Frame> {
        vec![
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
        assert!(decode::<Frame>(&vec![255; 100]).is_err());
    }
}
