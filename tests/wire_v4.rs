//! Independent golden fixtures for the wire v4 body encoding
//! (docs/wire-v4.md), plus cross-version confusion, boundary, seeded
//! round-trip property and arbitrary-bytes robustness tests.
//! Hex bodies are assembled field-by-field from the spec, never captured
//! from the encoder. HMAC tags come from the Node script in
//! docs/wire-v4.md. Nothing here negotiates v4 on a live path yet:
//! Phase 1 is codec-only, live paths still pin v3.
use lantao_proxy::wire::{self, Ack, Frame, Hello, Mode, MuxFrame, MuxOpen, Packet, WireVersion};

const TOKEN: &str = "wire-v4-token";
const HELLO_TAG: &str = "b0f5ab8849dd650138097dd702654a92a9e33997f4838abbac6ba525d4d77b0d";
const MUX_TAG: &str = "a910c0d14b741ebcdf4f29d02c824a7460aef5df58afdc92878b8400b690da51";
const HELLO_BODY: &str = concat!(
    "0000040102030405060708000102030405060708090a0b0c0d0e0f",
    "b0f5ab8849dd650138097dd702654a92a9e33997f4838abbac6ba525d4d77b0d",
    "101112131415161718191a1b1c1d1e1f111213141516171800",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "010100000004c3a93a3921222324252627280100000000030080ff00000002aabb"
);
const MUX_BODY: &str = concat!(
    "0a00040102030405060708000102030405060708090a0b0c0d0e0f",
    "a910c0d14b741ebcdf4f29d02c824a7460aef5df58afdc92878b8400b690da51",
    "00000002aabb"
);

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hello() -> Hello {
    Hello {
        version: 4,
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

fn mux_open() -> MuxOpen {
    MuxOpen {
        version: 4,
        timestamp: 0x0102_0304_0506_0708,
        nonce: std::array::from_fn(|i| i as u8),
        auth_tag: hex(MUX_TAG).try_into().unwrap(),
        padding: vec![0xaa, 0xbb],
    }
}

fn frame_fixtures() -> Vec<(Frame, Vec<u8>)> {
    vec![
        (Frame::Hello(hello()), hex(HELLO_BODY)),
        (
            Frame::Ready(Ack {
                next: 0x0102_0304_0506_0708,
                fin: true,
            }),
            hex("01010203040506070801"),
        ),
        (Frame::Error("é".into()), hex("0200000002c3a9")),
        (
            Frame::Data {
                offset: 0x0102_0304_0506_0708,
                payload: vec![0, 0xff].into(),
                fin: true,
            },
            hex("0301020304050607080000000200ff01"),
        ),
        (
            Frame::Ack(Ack {
                next: 0x0102_0304_0506_0708,
                fin: false,
            }),
            hex("04010203040506070800"),
        ),
        (
            Frame::Activate {
                path_id: 0x0102_0304_0506_0708,
            },
            hex("050102030405060708"),
        ),
        (
            Frame::Ping(0x0102_0304_0506_0708),
            hex("060102030405060708"),
        ),
        (
            Frame::Pong(0x0102_0304_0506_0708),
            hex("070102030405060708"),
        ),
        (
            Frame::Datagram(Packet {
                target: "a:9".into(),
                payload: vec![0, 0xff].into(),
            }),
            hex("0800000003613a390000000200ff"),
        ),
        (Frame::Close, hex("09")),
        (Frame::MuxOpen(mux_open()), hex(MUX_BODY)),
        (
            Frame::Padding(vec![0xaa, 0xbb].into()),
            hex("0b00000002aabb"),
        ),
    ]
}

fn mux_fixtures() -> Vec<(MuxFrame, Vec<u8>)> {
    vec![
        (
            MuxFrame::Open {
                stream_id: 0x0102_0304,
            },
            hex("0001020304"),
        ),
        (
            MuxFrame::Data {
                stream_id: 0x0102_0304,
                payload: vec![0, 0xff].into(),
            },
            hex("01010203040000000200ff"),
        ),
        (
            MuxFrame::Fin {
                stream_id: 0x0102_0304,
            },
            hex("0201020304"),
        ),
        (
            MuxFrame::Reset {
                stream_id: 0x0102_0304,
            },
            hex("0301020304"),
        ),
        (
            MuxFrame::WindowUpdate {
                stream_id: 0x0102_0304,
                bytes: 0x0506_0708,
            },
            hex("040102030405060708"),
        ),
        (
            MuxFrame::Ping(0x0102_0304_0506_0708),
            hex("050102030405060708"),
        ),
        (
            MuxFrame::Pong(0x0102_0304_0506_0708),
            hex("060102030405060708"),
        ),
        (
            MuxFrame::Padding(vec![0xaa, 0xbb].into()),
            hex("0700000002aabb"),
        ),
        (MuxFrame::GoAway, hex("08")),
    ]
}

#[test]
fn all_frame_and_mux_variants_match_fixed_v4_bodies_in_both_directions() {
    assert_eq!(wire::VERSION, 3, "client default remains v3");
    assert_eq!(wire::VERSION_V4, 4);
    assert_eq!(WireVersion::V4.number(), 4);
    for (frame, body) in frame_fixtures() {
        assert_eq!(
            wire::encode_frame(WireVersion::V4, &frame).unwrap(),
            body,
            "encode {body:02x?}"
        );
        let decoded = wire::decode_frame(WireVersion::V4, &body).unwrap();
        assert_eq!(wire::encode_frame(WireVersion::V4, &decoded).unwrap(), body);
    }
    // Field-level spot checks so a symmetric codec bug cannot hide.
    let Frame::Hello(parsed) = wire::decode_frame(WireVersion::V4, &hex(HELLO_BODY)).unwrap()
    else {
        panic!("wrong Hello tag")
    };
    assert_eq!(parsed.version, 4);
    assert_eq!(parsed.timestamp, 0x0102_0304_0506_0708);
    assert_eq!(parsed.path_id, 0x1112_1314_1516_1718);
    assert_eq!(parsed.mode, Mode::Tcp);
    assert_eq!(parsed.target.as_deref(), Some("é:9"));
    assert_eq!(parsed.received.next, 0x2122_2324_2526_2728);
    assert!(parsed.create && parsed.received.fin && !parsed.activate);
    assert_eq!(parsed.initial_data, [0, 0x80, 0xff]);
    assert_eq!(parsed.padding, [0xaa, 0xbb]);
    assert!(wire::verify_hello_auth(TOKEN, &parsed));

    for (frame, body) in mux_fixtures() {
        assert_eq!(
            wire::encode_mux_frame(WireVersion::V4, &frame).unwrap(),
            body
        );
        assert_eq!(
            wire::decode_mux_frame(WireVersion::V4, &body).unwrap(),
            frame
        );
    }
    let packet = Packet {
        target: "a:9".into(),
        payload: vec![0, 0xff].into(),
    };
    let body = hex("00000003613a390000000200ff");
    assert_eq!(wire::encode_packet(WireVersion::V4, &packet).unwrap(), body);
    assert_eq!(wire::decode_packet(WireVersion::V4, &body).unwrap(), packet);
    // Standalone Packet and Datagram-embedded Packet share the encoding.
    let datagram = wire::encode_frame(WireVersion::V4, &Frame::Datagram(packet)).unwrap();
    assert_eq!(&datagram[1..], body.as_slice());
}

#[test]
fn hello_and_mux_hmac_match_independent_v4_domain_vectors() {
    for (mode, target, token, expected) in [
        (Mode::Tcp, Some("é:9"), TOKEN.to_string(), HELLO_TAG),
        (
            Mode::Udp,
            None,
            TOKEN.to_string(),
            "03e5b295aeb5e1117ecf64e1caf35ee85ad8168a606cb82d8b0dd0ab503313c4",
        ),
        (
            Mode::Direct,
            Some(""),
            "k".repeat(80),
            "f29bbc921cb9522e9fd3caf0236d9e583b61411716984e58db858a24267ffee3",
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
        // A v3 tag over the same fields must not verify as v4, and the
        // same tag must not verify once the version flips back to 3.
        let mut v3 = frame.clone();
        v3.version = 3;
        assert!(!wire::verify_hello_auth(&token, &v3));
        frame.padding = vec![0xee; 4096];
        assert!(wire::verify_hello_auth(&token, &frame), "padding excluded");
    }
    let mut mux = mux_open();
    assert_eq!(wire::compute_mux_auth(TOKEN, &mux).as_slice(), hex(MUX_TAG));
    assert!(wire::verify_mux_auth(TOKEN, &mux));
    mux.version = 3;
    assert!(!wire::verify_mux_auth(TOKEN, &mux));
}

#[test]
fn rejects_unknown_tags_invalid_scalars_lengths_utf8_and_trailing_bytes() {
    for body in [
        "0c",                   // unknown frame tag
        "ff",                   // unknown frame tag
        "01010203040506070802", // invalid bool
        "0200000001ff",         // invalid UTF-8
        "0bffffffff",           // forged u32 length
        "0b00000100aabb",       // length larger than remaining body
        "0900",                 // trailing byte after Close
        "060102",               // truncated Ping
        "",                     // empty body
    ] {
        assert!(
            wire::decode_frame(WireVersion::V4, &hex(body)).is_err(),
            "accepted frame {body}"
        );
    }
    for body in ["09", "ff", "0800", "0101020304ffffffff", ""] {
        assert!(
            wire::decode_mux_frame(WireVersion::V4, &hex(body)).is_err(),
            "accepted mux {body}"
        );
    }
    for body in [
        "ffffffff",
        "00000003613a39ffffffff",
        "00000003613a390000000200ff00",
        "",
    ] {
        assert!(
            wire::decode_packet(WireVersion::V4, &hex(body)).is_err(),
            "accepted packet {body}"
        );
    }
    // Invalid Mode byte (Hello mode sits at offset 83 in the v4 body:
    // tag 1 + version 2 + timestamp 8 + nonce 16 + auth_tag 32 +
    // session 16 + path_id 8).
    let mut bad_mode = hex(HELLO_BODY);
    bad_mode[83] = 3;
    assert!(wire::decode_frame(WireVersion::V4, &bad_mode).is_err());
    // Invalid Option tag (mode 83 + resume_key 32 + create 1 = 117).
    let mut bad_option = hex(HELLO_BODY);
    bad_option[117] = 2;
    assert!(wire::decode_frame(WireVersion::V4, &bad_option).is_err());
}

#[test]
fn boundary_sizes_and_overhead_constants() {
    assert_eq!(wire::frame_padding_overhead(WireVersion::V3), 12);
    assert_eq!(wire::frame_padding_overhead(WireVersion::V4), 5);
    assert_eq!(wire::mux_padding_overhead(WireVersion::V3), 12);
    assert_eq!(wire::mux_padding_overhead(WireVersion::V4), 5);
    assert_eq!(wire::mux_data_record_bytes(WireVersion::V3, 100), 120);
    assert_eq!(wire::mux_data_record_bytes(WireVersion::V4, 100), 113);
    for version in [WireVersion::V3, WireVersion::V4] {
        let overhead = wire::frame_padding_overhead(version);
        let max = Frame::Padding(vec![0xab; wire::MAX_FRAME - overhead].into());
        let body = wire::encode_frame(version, &max).unwrap();
        assert_eq!(body.len(), wire::MAX_FRAME);
        assert!(wire::decode_frame(version, &body).is_ok());
        let over = Frame::Padding(vec![0; wire::MAX_FRAME - overhead + 1].into());
        assert!(wire::encode_frame(version, &over).is_err());
        assert!(wire::decode_frame(version, &vec![0; wire::MAX_FRAME + 1]).is_err());

        let mux_overhead = wire::mux_padding_overhead(version);
        let max = MuxFrame::Padding(vec![0xab; wire::MAX_FRAME - mux_overhead].into());
        let body = wire::encode_mux_frame(version, &max).unwrap();
        assert_eq!(body.len(), wire::MAX_FRAME);
        assert!(wire::decode_mux_frame(version, &body).is_ok());
        let over = MuxFrame::Padding(vec![0; wire::MAX_FRAME - mux_overhead + 1].into());
        assert!(wire::encode_mux_frame(version, &over).is_err());
    }
}

#[test]
fn every_truncation_prefix_of_prefaces_and_packet_is_rejected() {
    for body in [hex(HELLO_BODY), hex(MUX_BODY)] {
        for end in 0..body.len() {
            assert!(
                wire::decode_frame(WireVersion::V4, &body[..end]).is_err(),
                "accepted hello/mux prefix {end}"
            );
        }
    }
    let packet = hex("00000003613a390000000200ff");
    for end in 0..packet.len() {
        assert!(
            wire::decode_packet(WireVersion::V4, &packet[..end]).is_err(),
            "accepted packet prefix {end}"
        );
    }
}

#[test]
fn cross_version_bodies_never_parse_as_the_other_version() {
    // Preface sniffing shapes from the plan: v4 Hello starts 00 00 04,
    // v3 Hello starts 00 00 00 00 03 00; MuxOpen 0a 00 04 vs 0a 00 00 00.
    assert_eq!(&hex(HELLO_BODY)[..3], [0x00, 0x00, 0x04]);
    assert_eq!(&hex(MUX_BODY)[..3], [0x0a, 0x00, 0x04]);
    for (frame, _) in frame_fixtures() {
        let v4 = wire::encode_frame(WireVersion::V4, &frame).unwrap();
        let v3 = wire::encode_frame(WireVersion::V3, &frame).unwrap();
        assert!(
            wire::decode_frame(WireVersion::V3, &v4).is_err(),
            "v4 body parsed as v3: {v4:02x?}"
        );
        // A v3 Hello fed to the v4 decoder reads tag 0, version 0 and
        // then misparses; it must error or at least never yield a
        // version-4 Hello that could authenticate.
        match wire::decode_frame(WireVersion::V4, &v3) {
            Err(_) => {}
            Ok(Frame::Hello(parsed)) => {
                assert_ne!(parsed.version, 4);
                assert!(!wire::verify_hello_auth(TOKEN, &parsed));
            }
            Ok(Frame::MuxOpen(parsed)) => {
                assert_ne!(parsed.version, 4);
                assert!(!wire::verify_mux_auth(TOKEN, &parsed));
            }
            Ok(_) => panic!("v3 body parsed as another v4 frame: {v3:02x?}"),
        }
    }
    for (frame, _) in mux_fixtures() {
        let v4 = wire::encode_mux_frame(WireVersion::V4, &frame).unwrap();
        let v3 = wire::encode_mux_frame(WireVersion::V3, &frame).unwrap();
        assert!(wire::decode_mux_frame(WireVersion::V3, &v4).is_err());
        assert!(wire::decode_mux_frame(WireVersion::V4, &v3).is_err());
    }
    let packet = Packet {
        target: "a:9".into(),
        payload: vec![0, 0xff].into(),
    };
    let v4 = wire::encode_packet(WireVersion::V4, &packet).unwrap();
    let v3 = wire::encode_packet(WireVersion::V3, &packet).unwrap();
    assert!(wire::decode_packet(WireVersion::V3, &v4).is_err());
    assert!(wire::decode_packet(WireVersion::V4, &v3).is_err());
}

// Deterministic seeded generator: no new dev-dependency for property tests.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = (self.next() % (max as u64 + 1)) as usize;
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn text(&mut self) -> String {
        match self.next() % 4 {
            0 => String::new(),
            1 => "a:9".into(),
            2 => "éxample.test:443".into(),
            _ => format!("host-{}.test:{}", self.next() % 1000, self.next() % 65536),
        }
    }
    fn frame(&mut self, version: u16) -> Frame {
        match self.next() % 12 {
            0 => Frame::Hello(Hello {
                version,
                timestamp: self.next(),
                nonce: [self.next() as u8; 16],
                auth_tag: [self.next() as u8; 32],
                session: [self.next() as u8; 16],
                path_id: self.next(),
                mode: [Mode::Tcp, Mode::Udp, Mode::Direct][(self.next() % 3) as usize],
                resume_key: [self.next() as u8; 32],
                create: self.next().is_multiple_of(2),
                target: (self.next().is_multiple_of(2)).then(|| self.text()),
                received: Ack {
                    next: self.next(),
                    fin: self.next().is_multiple_of(2),
                },
                activate: self.next().is_multiple_of(2),
                initial_data: self.bytes(512),
                padding: self.bytes(128),
            }),
            1 => Frame::Ready(Ack {
                next: self.next(),
                fin: self.next().is_multiple_of(2),
            }),
            2 => Frame::Error(self.text()),
            3 => Frame::Data {
                offset: self.next(),
                payload: self.bytes(4096).into(),
                fin: self.next().is_multiple_of(2),
            },
            4 => Frame::Ack(Ack {
                next: self.next(),
                fin: self.next().is_multiple_of(2),
            }),
            5 => Frame::Activate {
                path_id: self.next(),
            },
            6 => Frame::Ping(self.next()),
            7 => Frame::Pong(self.next()),
            8 => Frame::Datagram(Packet {
                target: self.text(),
                payload: self.bytes(2048).into(),
            }),
            9 => Frame::Close,
            10 => Frame::MuxOpen(MuxOpen {
                version,
                timestamp: self.next(),
                nonce: [self.next() as u8; 16],
                auth_tag: [self.next() as u8; 32],
                padding: self.bytes(128),
            }),
            _ => Frame::Padding(self.bytes(4096).into()),
        }
    }
    fn mux_frame(&mut self) -> MuxFrame {
        let id = self.next() as u32;
        match self.next() % 9 {
            0 => MuxFrame::Open { stream_id: id },
            1 => MuxFrame::Data {
                stream_id: id,
                payload: self.bytes(4096).into(),
            },
            2 => MuxFrame::Fin { stream_id: id },
            3 => MuxFrame::Reset { stream_id: id },
            4 => MuxFrame::WindowUpdate {
                stream_id: id,
                bytes: self.next() as u32,
            },
            5 => MuxFrame::Ping(self.next()),
            6 => MuxFrame::Pong(self.next()),
            7 => MuxFrame::Padding(self.bytes(1024).into()),
            _ => MuxFrame::GoAway,
        }
    }
}

#[test]
fn seeded_round_trip_property_both_versions_all_schemas() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..4000 {
        for version in [WireVersion::V3, WireVersion::V4] {
            let frame = rng.frame(version.number());
            let body = wire::encode_frame(version, &frame).unwrap();
            let decoded = wire::decode_frame(version, &body).unwrap();
            assert_eq!(wire::encode_frame(version, &decoded).unwrap(), body);

            let mux = rng.mux_frame();
            let body = wire::encode_mux_frame(version, &mux).unwrap();
            assert_eq!(wire::decode_mux_frame(version, &body).unwrap(), mux);
            let decoded = wire::decode_mux_frame(version, &body).unwrap();
            assert_eq!(wire::encode_mux_frame(version, &decoded).unwrap(), body);

            let packet = Packet {
                target: rng.text(),
                payload: rng.bytes(2048).into(),
            };
            let body = wire::encode_packet(version, &packet).unwrap();
            assert_eq!(wire::decode_packet(version, &body).unwrap(), packet);
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic_and_valid_bodies_are_canonical() {
    // Fuzz-style invariant without a fuzz harness dependency: decoders
    // must return (Ok or Err) on any input, and anything they accept
    // must re-encode to exactly the input bytes.
    let mut rng = Rng(0x853c_49e6_748f_ea9b);
    for _ in 0..20_000 {
        let len = (rng.next() % 320) as usize;
        let body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        for version in [WireVersion::V3, WireVersion::V4] {
            if let Ok(frame) = wire::decode_frame(version, &body) {
                assert_eq!(wire::encode_frame(version, &frame).unwrap(), body);
            }
            if let Ok(frame) = wire::decode_mux_frame(version, &body) {
                assert_eq!(wire::encode_mux_frame(version, &frame).unwrap(), body);
            }
            if let Ok(packet) = wire::decode_packet(version, &body) {
                assert_eq!(wire::encode_packet(version, &packet).unwrap(), body);
            }
        }
    }
    // Single-byte mutations of the golden prefaces: never panic, and a
    // mutation that still parses must re-encode canonically.
    for golden in [hex(HELLO_BODY), hex(MUX_BODY)] {
        for pos in 0..golden.len() {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut mutated = golden.clone();
                mutated[pos] ^= mask;
                if let Ok(frame) = wire::decode_frame(WireVersion::V4, &mutated) {
                    assert_eq!(
                        wire::encode_frame(WireVersion::V4, &frame).unwrap(),
                        mutated
                    );
                }
            }
        }
    }
}
