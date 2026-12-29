# Lantao / Otter wire v3 compatibility contract

Lantao 0.0.1 retains the Otter wire v3 framing, field order, version and HMAC
inputs byte-for-byte. The application and repository rename does not rename the
`otter-hello-v3` or `otter-mux-v3` authentication domain bytes. Node invitation
URIs are outside this wire envelope: Lantao emits `lantao://` and accepts both
`lantao://` and legacy `otter://` links.

This document specifies the wire codec and authentication input implemented at
baseline `5a0de239638e5458c27da674cdcd8945428c8448`. Hardening replay handling,
management commands, and release checks does not change this contract.
`VERSION = 3` is no longer the client default (clients default to v4;
pin `wire_version = 3` to keep speaking v3); the server dual-reads v3
and v4 prefaces and pins the negotiated version per connection. Older wire
versions are not negotiated. See [wire-v4.md](wire-v4.md) for the v4
contract and selection rules. Authentication
and version acceptance are performed by the caller after decoding, not by the
serializer itself. In particular, successfully decoding a Hello or MuxOpen does
not authenticate it.

## Record envelope and primitive encoding

Each framed record is `length: u32 BE || body[length]`. Length excludes the four
prefix bytes and must be in `1..=71680` (`MAX_FRAME = 70 * 1024`). The same body
encoding is used on TCP/TLS and QUIC streams. Transport identifiers are TCP ALPN
`h2` / `http/1.1` and QUIC ALPN `h3`; these names do not turn Otter records into
HTTP messages.

The body was originally bincode 1.3.3 with `DefaultOptions`; it is now
produced and parsed by the hand-written codec in `src/wire.rs`, which
reproduces those bytes exactly: fixed-width integer encoding, **little-endian**
byte order, a 71680-byte limit, and rejection of trailing bytes. The bincode
dependency itself has been removed (wire v4 Phase 1); the v3 bytes below are
unchanged and remain pinned by the golden fixtures. This is deliberately different from the envelope and the HMAC
input, which use big-endian integers.

| Primitive | Body representation |
| --- | --- |
| `u16`, `u32`, `u64` | Exactly 2, 4, 8 bytes, respectively, little-endian |
| `bool` | One byte: `00` false, `01` true; other values invalid |
| `[u8; N]` | Exactly N bytes, no length prefix |
| `Vec<u8>` | `u64 LE` byte length, then those bytes |
| `String` | `u64 LE` UTF-8 byte length, then valid UTF-8 bytes |
| `Option<String>` | `00` for None; `01` then String for Some; other tags invalid |
| enum | `u32 LE` variant index, then variant fields in declaration order |
| struct | Fields concatenated in declaration order, without names or padding |

Lengths count bytes, including for non-ASCII text. There is no alignment padding.
Unknown variants, malformed scalar values, insufficient bytes, and trailing bytes
are errors. No field is implicitly elided when it has its default value.

## Frame variants and field order

`Ack` is always `next: u64, fin: bool`. `Packet` is always `target: String,
payload: Vec<u8>`. Frame discriminants are fixed by declaration order:

| Index | Variant | Fields after the `u32 LE` discriminant |
| --- | --- | --- |
| 0 | Hello | Hello fields listed below |
| 1 | Ready | Ack |
| 2 | Error | String |
| 3 | Data | `offset: u64, payload: Vec<u8>, fin: bool` |
| 4 | Ack | Ack |
| 5 | Activate | `path_id: u64` |
| 6 | Ping | u64 |
| 7 | Pong | u64 |
| 8 | Datagram | Packet |
| 9 | Close | No fields |
| 10 | MuxOpen | MuxOpen fields listed below |
| 11 | Padding | Vec<u8> |

Hello fields, in exact serialized order:

1. `version: u16`
2. `timestamp: u64` (Unix seconds)
3. `nonce: [u8; 16]`
4. `auth_tag: [u8; 32]`
5. `session: [u8; 16]`
6. `path_id: u64`
7. `mode: Mode` (`Tcp = 0`, `Udp = 1`, `Direct = 2`, encoded as `u32 LE`)
8. `resume_key: [u8; 32]`
9. `create: bool`
10. `target: Option<String>`
11. `received: Ack` (`next` then `fin`)
12. `activate: bool`
13. `initial_data: Vec<u8>`
14. `padding: Vec<u8>`

MuxOpen fields, in exact serialized order:
`version: u16, timestamp: u64, nonce: [u8; 16], auth_tag: [u8; 32],
padding: Vec<u8>`.

For example, Ping(`0x0102030405060708`) is the complete record
`0000000c 06000000 0807060504030201`. Close is `00000004 09000000`.
An empty Padding body has 12 bytes of overhead (4-byte variant + 8-byte length),
so a Padding vector may have at most 71668 bytes. The UDP payload constant is
65535; body decoding itself does not validate application-specific target,
UDP, stream-window, offset, or session-state constraints.

`append_frame` and `write` emit exactly one record when padding is disabled.
`write_padded` with a positive padding maximum emits a normal record followed
by a separate Padding record, whose random vector length may be zero. The
maximum is capped so this second body fits `MAX_FRAME`. Neither record's prefix
includes the other record. Hello/MuxOpen embedded padding is a distinct field.

## Authentication input (not body-encoded)

Authentication is HMAC-SHA-256 with the token's UTF-8 bytes as key. Standard HMAC
key processing applies: keys longer than SHA-256's 64-byte block are SHA-256
hashed first. Output is all 32 bytes, compared in constant time. Integers below
are **big-endian**. There are no separators, null terminators, frame prefixes,
or frame discriminants in either input.

Hello input, in exact concatenation order:

```text
ASCII("otter-hello-v3")
|| version:u16 BE
|| timestamp:u64 BE
|| nonce:16 bytes
|| session:16 bytes
|| path_id:u64 BE
|| mode:one byte (Tcp=00, Udp=01, Direct=02)
|| resume_key:32 bytes
|| create:one byte (00 or 01)
|| target option:
     None    -> 00
     Some(s) -> 01 || UTF8(s).length:u64 BE || UTF8(s)
|| received.next:u64 BE
|| received.fin:one byte (00 or 01)
|| activate:one byte (00 or 01)
|| initial_data.length:u64 BE
|| initial_data
```

MuxOpen input:

```text
ASCII("otter-mux-v3")
|| version:u16 BE
|| timestamp:u64 BE
|| nonce:16 bytes
```

The `auth_tag` and embedded `padding` are excluded. Standalone Padding records
are also excluded. All remaining Hello fields, including mode, target option
presence and initial-data length, are authenticated. `None` and `Some("")` have
different messages. A mode is one byte in HMAC, despite being four bytes in the
body. The distinct ASCII domain prefixes prevent substituting a MuxOpen tag for
a Hello tag.

Replay protection is separate from HMAC verification. The server checks timestamp
freshness using an inclusive configured time window and remembers authenticated
`(timestamp, nonce)` pairs. Its 65536-entry cache rejects new authentications
when full instead of discarding still-valid entries; expired entries can be
reclaimed in timestamp order. Restarting a process loses this in-memory cache.

## Reading and initial-preface classification

Both `read` and `FrameReader::read` accept arbitrary fragmentation and
concatenated records. Clean EOF at a record boundary returns None; EOF within a
prefix or body is an error. `FrameReader` retains partial bytes when its read
future is cancelled and may buffer later records; reuse the same reader across
cancellable operations. Stateless `read` consumes directly from the stream and
has no such retained buffer. `expect` converts clean EOF into an error.

`read_initial_preface` classifies only Hello and MuxOpen as Otter prefaces. It
consumes exactly one potential record, without over-reading into subsequent
records or raw direct-mode application bytes. Invalid outer lengths consume
only the four prefix bytes. EOF before a complete record, invalid bodies, and
valid frames of other variants return `NonOtter` with the bytes consumed, rather
than authenticating or rejecting a connection. `PrefixedIo` can replay those
bytes to fallback handling. This classification does not verify HMAC or version.

## Independent compatibility fixtures

`tests/wire_v3.rs` pins all twelve frame bodies, outer prefixes, both read APIs,
fragmentation, coalescing, all Hello mode numbers, and malformed data boundaries.
These are independently assembled fixed bytes, not snapshots obtained from
Otter's encoder. HMAC tags were generated with Node's standard `crypto` module
over explicitly concatenated messages. The following self-contained script
reproduces all four pinned tags without importing Lantao:

```javascript
const { createHmac } = require('node:crypto');
const cat = (...xs) => Buffer.concat(xs);
const byte = (...xs) => Buffer.from(xs);
const be = (value, size = 8) => {
  const b = Buffer.alloc(size);
  if (size === 2) b.writeUInt16BE(Number(value));
  else b.writeBigUInt64BE(BigInt(value));
  return b;
};
const range = (start, len) => Buffer.from(
  Array.from({ length: len }, (_, i) => start + i));
const timestamp = 0x0102030405060708n;
const nonce = range(0, 16);
const tag = (key, message) => createHmac('sha256', key)
  .update(message).digest('hex');
for (const [mode, target, key] of [
  [0, 'é:9', 'wire-v3-token'],
  [1, null, 'wire-v3-token'],
  [2, '', 'k'.repeat(80)],
]) {
  const targetBytes = target === null ? null : Buffer.from(target, 'utf8');
  const option = targetBytes === null ? byte(0)
    : cat(byte(1), be(targetBytes.length), targetBytes);
  const message = cat(Buffer.from('otter-hello-v3'), be(3, 2),
    be(timestamp), nonce, range(16, 16), be(0x1112131415161718n),
    byte(mode), range(32, 32), byte(1), option,
    be(0x2122232425262728n), byte(1, 0), be(3), byte(0, 128, 255));
  console.log(mode, tag(key, message));
}
console.log('mux', tag('wire-v3-token', cat(Buffer.from('otter-mux-v3'),
  be(3, 2), be(timestamp), nonce)));
```

Expected tags:

| Input | HMAC-SHA-256 (hex) |
| --- | --- |
| Tcp, Some(`é:9`), `wire-v3-token` | `64e32f7eb0feb9b6b93066766fb93b818e08233ffbf0a841162755065b066759` |
| Udp, None, `wire-v3-token` | `dbc69180c5a726531b4b3d3fec740d5ee7cb89fed0d7efe1b8ea46ec26921f97` |
| Direct, Some(empty), 80 ASCII `k` bytes | `bf720fdbc48b7e2b1ee6721ebee16d2a32a06619228822021a42bf98af58ed88` |
| MuxOpen, `wire-v3-token` | `50a623f0aa7aa923a07f67c5b5c46eb95caecd0906aae49e50d7cf7d01965bf6` |

All Hello vectors use create=true, received.fin=true, activate=false,
initial_data=`00 80 ff`. Fixed body fixtures include `aa bb` embedded padding,
which is not part of the HMAC message. Existing unit tests in `src/wire.rs` also
cover RFC 4231 HMAC cases, field-by-field authentication tampering, preface
fallback and exact consumption, padding behavior, and cancellation retention.
These fixtures pin the current v3 contract; they do not constitute an external
implementation interoperability test or fuzz testing. Changing field order,
variant indices, endian choices, or authenticated inputs requires an explicit
protocol version decision, rather than refreshing these fixtures to accept it.
