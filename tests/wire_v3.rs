//! Independent compatibility fixtures for the 5a0de23 wire-v3 contract.
//! Hex bodies are specified field-by-field, never captured from the encoder.
//! Authentication tags were calculated with Node's crypto.createHmac('sha256', key)
//! over explicitly assembled network-order messages; see docs/wire-v3.md.
use lantao_proxy::wire::{self, Ack, Frame, Hello, Mode, MuxOpen, Packet, WireVersion};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

const TOKEN: &str = "wire-v3-token";
const HELLO_TAG: &str = "64e32f7eb0feb9b6b93066766fb93b818e08233ffbf0a841162755065b066759";
const MUX_TAG: &str = "50a623f0aa7aa923a07f67c5b5c46eb95caecd0906aae49e50d7cf7d01965bf6";
const HELLO_BODY: &str = concat!(
    "0000000003000807060504030201000102030405060708090a0b0c0d0e0f",
    "64e32f7eb0feb9b6b93066766fb93b818e08233ffbf0a841162755065b066759",
    "101112131415161718191a1b1c1d1e1f181716151413121100000000",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "01010400000000000000c3a93a39282726252423222101000300000000000000",
    "0080ff0200000000000000aabb"
);
const MUX_BODY: &str = concat!(
    "0a00000003000807060504030201000102030405060708090a0b0c0d0e0f",
    "50a623f0aa7aa923a07f67c5b5c46eb95caecd0906aae49e50d7cf7d01965bf6",
    "0200000000000000aabb"
);

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

fn hello() -> Hello {
    Hello {
        version: 3,
        timestamp: 0x0102_0304_0506_0708,
        nonce: std::array::from_fn(|i| i as u8),
        auth_tag: hex(HELLO_TAG).try_into().unwrap(),
        session: std::array::from_fn(|i| (i + 16) as u8),
        path_id: 0x1112_1314_1516_1718,
        mode: Mode::Tcp,
        resume_key: std::array::from_fn(|i| (i + 32) as u8),
        create: true,
        target: Some("é:9".into()),
        received: Ack {
            next: 0x2122_2324_2526_2728,
            fin: true,
        },
        activate: false,
        initial_data: vec![0, 0x80, 0xff],
        padding: vec![0xaa, 0xbb],
    }
}

fn mux() -> MuxOpen {
    MuxOpen {
        version: 3,
        timestamp: 0x0102_0304_0506_0708,
        nonce: std::array::from_fn(|i| i as u8),
        auth_tag: hex(MUX_TAG).try_into().unwrap(),
        padding: vec![0xaa, 0xbb],
    }
}

fn fixtures() -> Vec<(Frame, Vec<u8>)> {
    vec![
        (Frame::Hello(hello()), hex(HELLO_BODY)),
        (
            Frame::Ready(Ack {
                next: 0x0102_0304_0506_0708,
                fin: true,
            }),
            hex("01000000080706050403020101"),
        ),
        (
            Frame::Error("é".into()),
            hex("020000000200000000000000c3a9"),
        ),
        (
            Frame::Data {
                offset: 0x0102_0304_0506_0708,
                payload: vec![0, 0xff].into(),
                fin: true,
            },
            hex("030000000807060504030201020000000000000000ff01"),
        ),
        (
            Frame::Ack(Ack {
                next: 0x0102_0304_0506_0708,
                fin: false,
            }),
            hex("04000000080706050403020100"),
        ),
        (
            Frame::Activate {
                path_id: 0x0102_0304_0506_0708,
            },
            hex("050000000807060504030201"),
        ),
        (
            Frame::Ping(0x0102_0304_0506_0708),
            hex("060000000807060504030201"),
        ),
        (
            Frame::Pong(0x0102_0304_0506_0708),
            hex("070000000807060504030201"),
        ),
        (
            Frame::Datagram(Packet {
                target: "a:9".into(),
                payload: vec![0, 0xff].into(),
            }),
            hex("080000000300000000000000613a39020000000000000000ff"),
        ),
        (Frame::Close, hex("09000000")),
        (Frame::MuxOpen(mux()), hex(MUX_BODY)),
        (
            Frame::Padding(vec![0xaa, 0xbb].into()),
            hex("0b0000000200000000000000aabb"),
        ),
    ]
}

// Compare decoded fields directly: re-encoding alone could hide a symmetric
// encoder/decoder change that assigns the same golden bytes to different fields.
fn assert_frame_fields(actual: &Frame, expected: &Frame) {
    match (actual, expected) {
        (Frame::Hello(a), Frame::Hello(b)) => {
            assert_eq!(a.version, b.version);
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!(a.nonce, b.nonce);
            assert_eq!(a.auth_tag, b.auth_tag);
            assert_eq!(a.session, b.session);
            assert_eq!(a.path_id, b.path_id);
            assert_eq!(a.mode, b.mode);
            assert_eq!(a.resume_key, b.resume_key);
            assert_eq!(a.create, b.create);
            assert_eq!(a.target, b.target);
            assert_eq!(a.received.next, b.received.next);
            assert_eq!(a.received.fin, b.received.fin);
            assert_eq!(a.activate, b.activate);
            assert_eq!(a.initial_data, b.initial_data);
            assert_eq!(a.padding, b.padding);
        }
        (Frame::Ready(a), Frame::Ready(b)) | (Frame::Ack(a), Frame::Ack(b)) => {
            assert_eq!(a.next, b.next);
            assert_eq!(a.fin, b.fin);
        }
        (Frame::Error(a), Frame::Error(b)) => assert_eq!(a, b),
        (
            Frame::Data {
                offset: ao,
                payload: ap,
                fin: af,
            },
            Frame::Data {
                offset: bo,
                payload: bp,
                fin: bf,
            },
        ) => {
            assert_eq!(ao, bo);
            assert_eq!(ap, bp);
            assert_eq!(af, bf);
        }
        (Frame::Activate { path_id: a }, Frame::Activate { path_id: b })
        | (Frame::Ping(a), Frame::Ping(b))
        | (Frame::Pong(a), Frame::Pong(b)) => assert_eq!(a, b),
        (Frame::Datagram(a), Frame::Datagram(b)) => {
            assert_eq!(a.target, b.target);
            assert_eq!(a.payload, b.payload);
        }
        (Frame::Close, Frame::Close) => {}
        (Frame::MuxOpen(a), Frame::MuxOpen(b)) => {
            assert_eq!(a.version, b.version);
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!(a.nonce, b.nonce);
            assert_eq!(a.auth_tag, b.auth_tag);
            assert_eq!(a.padding, b.padding);
        }
        (Frame::Padding(a), Frame::Padding(b)) => assert_eq!(a, b),
        _ => panic!("decoded the wrong frame variant"),
    }
}

#[test]
fn all_twelve_variants_match_fixed_v3_bodies_in_both_directions() {
    assert_eq!(wire::VERSION, 3);
    assert_eq!(wire::MAX_FRAME, 71_680);
    for (frame, body) in fixtures() {
        assert_eq!(wire::encode_frame(WireVersion::V3, &frame).unwrap(), body);
        let decoded = wire::decode_frame(WireVersion::V3, &body).unwrap();
        assert_frame_fields(&decoded, &frame);
        assert_eq!(wire::encode_frame(WireVersion::V3, &decoded).unwrap(), body);
    }
    let decoded = wire::decode_frame(WireVersion::V3, &hex(HELLO_BODY)).unwrap();
    let Frame::Hello(parsed) = decoded else {
        panic!("wrong Hello discriminant")
    };
    assert_eq!(parsed.version, 3);
    assert_eq!(parsed.timestamp, 0x0102_0304_0506_0708);
    assert_eq!(parsed.path_id, 0x1112_1314_1516_1718);
    assert_eq!(parsed.mode, Mode::Tcp);
    assert_eq!(parsed.target.as_deref(), Some("é:9"));
    assert_eq!(parsed.received.next, 0x2122_2324_2526_2728);
    assert!(parsed.create && parsed.received.fin && !parsed.activate);
    assert_eq!(parsed.initial_data, [0, 0x80, 0xff]);
    assert_eq!(parsed.padding, [0xaa, 0xbb]);
}

#[test]
fn hello_hmac_matches_independent_vectors_for_all_modes_and_target_options() {
    for (mode, target, token, expected) in [
        (Mode::Tcp, Some("é:9"), TOKEN.to_string(), HELLO_TAG),
        (
            Mode::Udp,
            None,
            TOKEN.to_string(),
            "dbc69180c5a726531b4b3d3fec740d5ee7cb89fed0d7efe1b8ea46ec26921f97",
        ),
        (
            Mode::Direct,
            Some(""),
            "k".repeat(80),
            "bf720fdbc48b7e2b1ee6721ebee16d2a32a06619228822021a42bf98af58ed88",
        ),
    ] {
        let mut frame = hello();
        frame.mode = mode;
        frame.target = target.map(str::to_string);
        frame.auth_tag = hex(expected).try_into().unwrap();
        assert_eq!(
            wire::compute_hello_auth(&token, &frame).as_slice(),
            hex(expected)
        );
        assert!(wire::verify_hello_auth(&token, &frame));
        assert!(!wire::verify_hello_auth("wrong", &frame));
        frame.padding = vec![0xee; 4096];
        assert!(wire::verify_hello_auth(&token, &frame));
        frame.auth_tag[31] ^= 1;
        assert!(!wire::verify_hello_auth(&token, &frame));
    }
    // Serialization mode uses LE u32, whereas authentication uses a single byte.
    for (mode, encoded) in [
        (Mode::Tcp, "00000000"),
        (Mode::Udp, "01000000"),
        (Mode::Direct, "02000000"),
    ] {
        let mut frame = hello();
        frame.mode = mode;
        let body = wire::encode_frame(WireVersion::V3, &Frame::Hello(frame)).unwrap();
        assert_eq!(body[86..90], hex(encoded));
    }
}

#[test]
fn mux_hmac_matches_independent_domain_separated_vector() {
    let mut frame = mux();
    assert_eq!(
        wire::compute_mux_auth(TOKEN, &frame).as_slice(),
        hex(MUX_TAG)
    );
    assert!(wire::verify_mux_auth(TOKEN, &frame));
    frame.padding.clear();
    assert!(wire::verify_mux_auth(TOKEN, &frame));
    frame.timestamp ^= 1;
    assert!(!wire::verify_mux_auth(TOKEN, &frame));
}

struct Fragmented<'a>(&'a [u8]);
impl AsyncRead for Fragmented<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.0.is_empty() && buf.remaining() != 0 {
            buf.put_slice(&self.0[..1]);
            self.0 = &self.0[1..];
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn fixed_records_work_with_writers_and_fragmented_or_coalesced_readers() {
    let mut records = Vec::new();
    for (frame, body) in fixtures() {
        // Prefix is network-order, independently built from the fixed body length.
        let mut expected = (body.len() as u32).to_be_bytes().to_vec();
        expected.extend_from_slice(&body);
        let mut appended = Vec::new();
        wire::append_frame(&mut appended, &frame, 0).unwrap();
        assert_eq!(appended, expected);
        let mut written = Vec::new();
        wire::write(&mut written, &frame).await.unwrap();
        assert_eq!(written, expected);
        let mut input = Fragmented(&expected);
        let decoded = wire::read(&mut input).await.unwrap().unwrap();
        assert_frame_fields(&decoded, &frame);
        assert_eq!(wire::encode_frame(WireVersion::V3, &decoded).unwrap(), body);
        assert!(wire::read(&mut input).await.unwrap().is_none());
        records.extend_from_slice(&expected);
    }
    let mut input = records.as_slice();
    let mut reader = wire::FrameReader::default();
    for (frame, body) in fixtures() {
        let decoded = reader.read(&mut input).await.unwrap().unwrap();
        assert_frame_fields(&decoded, &frame);
        assert_eq!(wire::encode_frame(WireVersion::V3, &decoded).unwrap(), body);
    }
    assert!(reader.read(&mut input).await.unwrap().is_none());
    let mut fragmented = Fragmented(&records);
    let mut reader = wire::FrameReader::default();
    for (frame, body) in fixtures() {
        let decoded = reader.read(&mut fragmented).await.unwrap().unwrap();
        assert_frame_fields(&decoded, &frame);
        assert_eq!(wire::encode_frame(WireVersion::V3, &decoded).unwrap(), body);
    }
    assert!(reader.read(&mut fragmented).await.unwrap().is_none());
}

#[test]
fn rejects_invalid_tags_scalars_lengths_utf8_and_trailing_bytes() {
    for body in [
        "0c000000",                   // unknown frame discriminant
        "01000000000000000000000002", // invalid bool
        "020000000100000000000000ff", // invalid UTF-8
        "0b000000ffffffffffffffff",   // forged vector length
        "0900000000",                 // trailing byte after Close
        "060000000102",               // truncated Ping
    ] {
        assert!(
            wire::decode_frame(WireVersion::V3, &hex(body)).is_err(),
            "accepted {body}"
        );
    }
    let mut bad_mode = hex(HELLO_BODY);
    bad_mode[86..90].copy_from_slice(&3u32.to_le_bytes());
    assert!(wire::decode_frame(WireVersion::V3, &bad_mode).is_err());
    let mut bad_option = hex(HELLO_BODY);
    bad_option[123] = 2;
    assert!(wire::decode_frame(WireVersion::V3, &bad_option).is_err());
    let max = Frame::Padding(vec![0xab; wire::MAX_FRAME - 12].into());
    let body = wire::encode_frame(WireVersion::V3, &max).unwrap();
    assert_eq!(body.len(), wire::MAX_FRAME);
    assert!(wire::decode_frame(WireVersion::V3, &body).is_ok());
    assert!(wire::encode_frame(
        WireVersion::V3,
        &Frame::Padding(vec![0; wire::MAX_FRAME - 11].into())
    )
    .is_err());
    assert!(wire::decode_frame(WireVersion::V3, &vec![0; wire::MAX_FRAME + 1]).is_err());
}

#[tokio::test]
async fn readers_reject_every_truncated_record_and_invalid_outer_length() {
    let record = hex("0000000c060000000807060504030201");
    for end in 1..record.len() {
        let mut input = &record[..end];
        assert!(
            wire::read(&mut input).await.is_err(),
            "accepted prefix {end}"
        );
        let mut input = &record[..end];
        assert!(wire::FrameReader::default().read(&mut input).await.is_err());
    }
    for invalid in [
        hex("00000000"),
        hex("00011801"),
        hex("ffffffff"),
        hex("0c000000"),
    ] {
        let mut input = invalid.as_slice();
        assert!(wire::read(&mut input).await.is_err());
        let mut input = invalid.as_slice();
        assert!(wire::FrameReader::default().read(&mut input).await.is_err());
    }
    assert!(wire::read(&mut &[][..]).await.unwrap().is_none());
    assert!(wire::expect(&mut &[][..]).await.is_err());
}
