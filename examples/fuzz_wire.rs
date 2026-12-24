//! Mutation fuzz for the hand-written wire codec (v3 + v4), run manually
//! before a release (see `docs/releasing.md`); it is not part of CI.
//!
//! Usage: `cargo run --locked --release --example fuzz_wire -- [iterations] [seed]`
//! (defaults: 2,000,000 iterations, seed `0xc0ffee123456789a`).
//!
//! Invariants: decode never panics on arbitrary bytes; any body that
//! decodes re-encodes to bytes that decode and re-encode identically
//! (canonical form). Seeds are valid encodings of every `Frame`,
//! `MuxFrame` and `Packet` variant in both wire versions, mutated by bit
//! flips, interesting-byte and random-byte replacement, truncation,
//! extension, length-field extremes and splicing, plus pure-random
//! inputs. All six decoder entry points (`decode_frame`,
//! `decode_mux_frame`, `decode_packet` for v3 and v4) are exercised on
//! every input. Exit code 0 with an `OK ...` line is a pass; any panic,
//! invariant failure or non-zero exit is a failure. Note the release
//! profile sets `panic = "abort"`, so a panic there aborts without
//! printing the reproducing input; re-run the same iteration count and
//! seed without `--release` to get it.
use lantao_proxy::wire::*;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let hello = Hello {
        version: 4,
        timestamp: 0x0102_0304_0506_0708,
        nonce: [7; 16],
        auth_tag: [9; 32],
        session: [3; 16],
        path_id: 42,
        mode: Mode::Udp,
        resume_key: [5; 32],
        create: true,
        target: Some("example.com:443".into()),
        received: Ack {
            next: 123,
            fin: true,
        },
        activate: true,
        initial_data: vec![1, 2, 3, 0, 255],
        padding: vec![0; 17],
    };
    let mux_open = MuxOpen {
        version: 4,
        timestamp: 99,
        nonce: [1; 16],
        auth_tag: [2; 32],
        padding: vec![0; 5],
    };
    let frames = vec![
        Frame::Hello(hello),
        Frame::Ready(Ack {
            next: u64::MAX,
            fin: false,
        }),
        Frame::Error("boom é".into()),
        Frame::Data {
            offset: 7,
            payload: vec![0xAB; 300].into(),
            fin: true,
        },
        Frame::Ack(Ack::default()),
        Frame::Activate { path_id: 9 },
        Frame::Ping(1),
        Frame::Pong(u64::MAX),
        Frame::Datagram(Packet {
            target: "8.8.8.8:53".into(),
            payload: vec![0; 64].into(),
        }),
        Frame::Close,
        Frame::MuxOpen(mux_open),
        Frame::Padding(vec![0; 100].into()),
    ];
    let mux = vec![
        MuxFrame::Open { stream_id: 1 },
        MuxFrame::Data {
            stream_id: 3,
            payload: vec![0xCD; 200].into(),
        },
        MuxFrame::Fin { stream_id: 3 },
        MuxFrame::Reset {
            stream_id: u32::MAX,
        },
        MuxFrame::WindowUpdate {
            stream_id: 3,
            bytes: 65535,
        },
        MuxFrame::Ping(5),
        MuxFrame::Pong(6),
        MuxFrame::Padding(vec![0; 33].into()),
        MuxFrame::GoAway,
    ];
    let mut out = Vec::new();
    for v in [WireVersion::V3, WireVersion::V4] {
        for f in &frames {
            out.push(encode_frame(v, f).unwrap());
        }
        for m in &mux {
            out.push(encode_mux_frame(v, m).unwrap());
        }
        out.push(
            encode_packet(
                v,
                &Packet {
                    target: "h:1".into(),
                    payload: vec![9; 40].into(),
                },
            )
            .unwrap(),
        );
    }
    out
}

const INTERESTING: [u8; 16] = [
    0, 1, 2, 3, 4, 0x7f, 0x80, 0xfe, 0xff, 0x10, 0x20, 0x40, 0x0a, 0x0b, 0x0c, 0x1f,
];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    match rng.below(10) {
        0 => {
            // pure random
            let len = rng.below(600);
            (0..len).map(|_| rng.byte()).collect()
        }
        1 => {
            // random with a plausible tag byte
            let len = 1 + rng.below(300);
            let mut b: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            b[0] = rng.below(16) as u8;
            b
        }
        _ => {
            let mut b = seeds[rng.below(seeds.len())].clone();
            let rounds = 1 + rng.below(8);
            for _ in 0..rounds {
                if b.is_empty() {
                    break;
                }
                match rng.below(7) {
                    0 => {
                        let i = rng.below(b.len());
                        b[i] ^= 1 << rng.below(8);
                    }
                    1 => {
                        let i = rng.below(b.len());
                        b[i] = INTERESTING[rng.below(INTERESTING.len())];
                    }
                    2 => {
                        let i = rng.below(b.len());
                        b[i] = rng.byte();
                    }
                    3 => {
                        let n = rng.below(b.len() + 1);
                        b.truncate(n);
                    }
                    4 => {
                        let n = rng.below(64);
                        for _ in 0..n {
                            b.push(rng.byte());
                        }
                    }
                    5 => {
                        // corrupt a 4-byte length-looking field
                        if b.len() >= 4 {
                            let i = rng.below(b.len() - 3);
                            let v =
                                [0u32, 1, 0xffff_ffff, 71680, 71681, u32::MAX - 1][rng.below(6)];
                            b[i..i + 4].copy_from_slice(&v.to_be_bytes());
                        }
                    }
                    _ => {
                        // splice in a chunk of another seed
                        let other = &seeds[rng.below(seeds.len())];
                        if !other.is_empty() {
                            let at = rng.below(b.len());
                            let from = rng.below(other.len());
                            let take = (1 + rng.below(48)).min(other.len() - from);
                            b.splice(at..at, other[from..from + take].iter().copied());
                        }
                    }
                }
            }
            b
        }
    }
}

fn check(bytes: &[u8]) -> Result<(), String> {
    for v in [WireVersion::V3, WireVersion::V4] {
        if let Ok(f) = decode_frame(v, bytes) {
            let re = encode_frame(v, &f)
                .map_err(|e| format!("frame re-encode failed v{}: {e}", v.number()))?;
            let f2 = decode_frame(v, &re)
                .map_err(|e| format!("frame re-decode failed v{}: {e}", v.number()))?;
            let re2 = encode_frame(v, &f2)
                .map_err(|e| format!("frame re-encode2 failed v{}: {e}", v.number()))?;
            if re != re2 {
                return Err(format!("frame non-canonical v{}", v.number()));
            }
            if re != bytes {
                return Err(format!(
                    "frame accepted non-canonical body v{} ({} -> {} bytes)",
                    v.number(),
                    bytes.len(),
                    re.len()
                ));
            }
        }
        if let Ok(m) = decode_mux_frame(v, bytes) {
            let re = encode_mux_frame(v, &m)
                .map_err(|e| format!("mux re-encode failed v{}: {e}", v.number()))?;
            if re != bytes {
                return Err(format!(
                    "mux accepted non-canonical body v{} ({} -> {} bytes)",
                    v.number(),
                    bytes.len(),
                    re.len()
                ));
            }
        }
        if let Ok(p) = decode_packet(v, bytes) {
            let re = encode_packet(v, &p)
                .map_err(|e| format!("packet re-encode failed v{}: {e}", v.number()))?;
            if re != bytes {
                return Err(format!(
                    "packet accepted non-canonical body v{} ({} -> {} bytes)",
                    v.number(),
                    bytes.len(),
                    re.len()
                ));
            }
        }
    }
    Ok(())
}

fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);
    let seed: u64 = std::env::args()
        .nth(2)
        .and_then(|s| match s.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        })
        .unwrap_or(0xC0FF_EE12_3456_789A);
    let seeds = seeds();
    // sanity: every seed passes
    for s in &seeds {
        check(s).expect("seed must pass");
    }
    let mut rng = Rng(seed);
    let mut accepted = 0u64;
    for i in 0..iters {
        let input = mutate(&mut rng, &seeds);
        let result = catch_unwind(AssertUnwindSafe(|| check(&input)));
        match result {
            Err(_) => {
                println!("PANIC at iter {i} seed {seed:#x} input {}", hex(&input));
                std::process::exit(2);
            }
            Ok(Err(msg)) => {
                println!(
                    "INVARIANT FAIL at iter {i} seed {seed:#x}: {msg} input {}",
                    hex(&input)
                );
                std::process::exit(3);
            }
            Ok(Ok(())) => {}
        }
        if decode_frame(WireVersion::V4, &input).is_ok()
            || decode_frame(WireVersion::V3, &input).is_ok()
            || decode_mux_frame(WireVersion::V4, &input).is_ok()
            || decode_packet(WireVersion::V4, &input).is_ok()
        {
            accepted += 1;
        }
    }
    println!("OK {iters} iterations, seed {seed:#x}, {accepted} inputs accepted by some decoder, no panic, canonical round-trip held");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
