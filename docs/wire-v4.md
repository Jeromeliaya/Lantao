# Lantao wire v4 body encoding (client default, dual-read)

> **Status: v4 is the client default; the server dual-reads.** Phase 1
> of [wire-v4-plan.md](wire-v4-plan.md) landed the hand-written codec for
> both encodings and removed bincode; Phase 2 added negotiation, and
> the default flip made v4 what a client speaks unless pinned
> otherwise. The server dual-reads v3 and v4 prefaces (since v0.0.7)
> and replies in the pinned version, so upgrade the server first: a
> default-configured client cannot connect to a pre-v0.0.7 server.
> Selection happens before connecting: `wire_version` in
> `client.toml` (absent means 4; pin `wire_version = 3` for a
> not-yet-upgraded server), or an invitation/node link whose
> `wire_version` capability field announces a version (new `setup`
> invitations announce 4; absent now also means the v4 default, and
> older clients ignore the field and keep speaking v3). There is no
> probing and no downgrade retry: a failed v4 handshake fails the
> connection, and recognised-but-invalid v4 prefaces are closed
> without entering TCP fallback. Accepted prefaces log their
> negotiated `wire_version`. Removing v3 is a later phase. This
> document is the frozen byte
> contract, pinned by `tests/wire_v4.rs` the same way
> [wire-v3.md](wire-v3.md) pins v3.

## Record envelope and primitive encoding

The record envelope is unchanged from v3: `length: u32 BE || body[length]`
with `1 <= length <= 71680` (`MAX_FRAME = 70 * 1024`) on TCP/TLS, QUIC
streams and mux carriers. Standalone `Packet` datagrams keep having no
outer prefix and no version marker; their version comes from the UDP
association state, never from sniffing.

The v4 body is fixed-width **big-endian** throughout, matching the
envelope and the HMAC input. Field order and tag numbering are identical
to v3; only the primitive widths and byte order change:

| Primitive | v4 body representation | v3 (for contrast) |
| --- | --- | --- |
| variant tag (`Frame`/`MuxFrame`) | `u8`, same numbering | `u32 LE` |
| `u16`, `u32`, `u64` | 2 / 4 / 8 bytes BE | same widths, LE |
| `bool`, `Option` tag | 1 byte, strict `00`/`01` | same |
| `Mode` | 1 byte (`Tcp=0`, `Udp=1`, `Direct=2`) | `u32 LE` |
| `Vec<u8>`, `String` | `u32 BE` byte length, then bytes | `u64 LE` length |
| `[u8; N]` | N raw bytes, no prefix | same |
| struct | fields in declaration order, no names/padding | same |

Lengths count bytes, including non-ASCII text. There is no alignment
padding. Unknown tags are rejected (no skip-unknown extensibility; a
future field requires v5), as are invalid bool/Option/Mode bytes, invalid
UTF-8, truncated bodies and trailing bytes. Each `u32` length is checked
against the remaining body and `MAX_FRAME` before any allocation, so the
decoder never allocates beyond the already-bounded record body and never
panics on arbitrary input (release builds abort on panic). Decoding does
not authenticate: version, HMAC and replay checks stay with the caller.

Hello/MuxOpen keep `version: u16` as the first field after the tag, with
value 4, so prefaces are unambiguously sniffable during dual-stack
operation (the server's `read_initial_preface` classifies exactly this
shape; a malformed body with this shape is `InvalidV4Preface`, never
fallback material): a v4 Hello body starts `00 00 04 …` and a v4 MuxOpen starts
`0a 00 04 …`, neither of which a v3 decoder can parse (unknown
discriminant), while a v3 Hello (`00 00 00 00 03 00 …`) fed to the v4
decoder reads tag 0, version 0 and cannot authenticate as v4.
`tests/wire_v4.rs` asserts this cross-version confusion matrix for every
variant of all three schemas.

## Schemas

All three schemas move together; that is what let bincode be removed in
Phase 1 while v3 support continues through the byte-identical v3 arm of
the same hand-written codec.

- `Frame` tags 0–11 keep v3 numbering and field order (Hello, Ready,
  Error, Data, Ack, Activate, Ping, Pong, Datagram, Close, MuxOpen,
  Padding) — see the field tables in [wire-v3.md](wire-v3.md).
- `MuxFrame` tags 0–8 in their own namespace: Open `{stream_id: u32}`,
  Data `{stream_id: u32, payload: Vec<u8>}`, Fin/Reset `{stream_id: u32}`,
  WindowUpdate `{stream_id: u32, bytes: u32}`, Ping/Pong `u64`,
  Padding `Vec<u8>`, GoAway.
- `Packet` remains `target: String, payload: Vec<u8>`, encoded identically
  standalone and inside `Frame::Datagram`.

Overheads shrink modestly: Close body 1 byte (v3: 4), Ping/Pong 9 (12),
Data 14 + payload (21), empty Padding 5, so a Padding vector may have at
most 71675 bytes (v3: 71668), mux Data 9 + payload excluding envelope
(16), Packet 8 + target/payload bytes (16). Per-version overhead
constants live in `src/wire.rs` (`frame_padding_overhead`,
`mux_padding_overhead`, `mux_data_record_bytes`) so accounting code never
hardcodes a version's widths.

## Authentication input

Same HMAC-SHA-256 construction and field list as v3 (see wire-v3.md),
with `version = 4` and new domain prefixes `lantao-hello-v4` /
`lantao-mux-v4` in place of `otter-hello-v3` / `otter-mux-v3`. The
domains differ so a captured v3 tag can never verify as v4 or vice versa.
`auth_tag` and embedded `padding` remain excluded; `Ready` remains
unauthenticated beyond the TLS/QUIC channel. If negotiation ever lets a
client offer a version list, the offered list and the server's selection
must be inside the authenticated input, or a middlebox can strip the
offer (downgrade). The config/invitation capability is known before
connecting and is not offered on the wire, so no list exists to strip.

The following self-contained Node script reproduces the pinned v4 tags
without importing Lantao:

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
  [0, 'é:9', 'wire-v4-token'],
  [1, null, 'wire-v4-token'],
  [2, '', 'k'.repeat(80)],
]) {
  const targetBytes = target === null ? null : Buffer.from(target, 'utf8');
  const option = targetBytes === null ? byte(0)
    : cat(byte(1), be(targetBytes.length), targetBytes);
  const message = cat(Buffer.from('lantao-hello-v4'), be(4, 2),
    be(timestamp), nonce, range(16, 16), be(0x1112131415161718n),
    byte(mode), range(32, 32), byte(1), option,
    be(0x2122232425262728n), byte(1, 0), be(3), byte(0, 128, 255));
  console.log(mode, tag(key, message));
}
console.log('mux', tag('wire-v4-token', cat(Buffer.from('lantao-mux-v4'),
  be(4, 2), be(timestamp), nonce)));
```

Expected tags (same field values as the v3 vectors, version 4):

| Input | HMAC-SHA-256 (hex) |
| --- | --- |
| Tcp, Some(`é:9`), `wire-v4-token` | `b0f5ab8849dd650138097dd702654a92a9e33997f4838abbac6ba525d4d77b0d` |
| Udp, None, `wire-v4-token` | `03e5b295aeb5e1117ecf64e1caf35ee85ad8168a606cb82d8b0dd0ab503313c4` |
| Direct, Some(empty), 80 ASCII `k` bytes | `f29bbc921cb9522e9fd3caf0236d9e583b61411716984e58db858a24267ffee3` |
| MuxOpen, `wire-v4-token` | `a910c0d14b741ebcdf4f29d02c824a7460aef5df58afdc92878b8400b690da51` |

## Fixtures and robustness tests

`tests/wire_v4.rs` pins hand-assembled bodies for all 12 `Frame`
variants, all 9 `MuxFrame` variants and standalone `Packet`; Hello in all
three modes with target None / Some("") / Some(non-ASCII) via the HMAC
vectors above; boundary sizes at exactly `MAX_FRAME` and one byte over;
forged and oversized lengths; every truncation prefix of the Hello,
MuxOpen and Packet bodies; trailing bytes; unknown tags; invalid
bool/Option/Mode bytes; invalid UTF-8; and the cross-version confusion
matrix. Seeded deterministic property tests (no new dev-dependency)
assert `decode(encode(x)) == x` and canonical re-encoding for both
versions across all three schemas, and arbitrary-bytes plus single-byte
mutation tests assert the decoders never panic and anything they accept
re-encodes to exactly the input. Beyond CI, `examples/fuzz_wire.rs` is a
mutation fuzz harness seeded with valid encodings of every variant in
both wire versions, run manually before a release (plan decision D9; see
[releasing.md](releasing.md#wire-codec-mutation-fuzz-manual-pre-release)
for the commands and pass criteria). The in-tree tests above run in CI on
every change and cover the same "never panics, never allocates beyond
`MAX_FRAME`" invariant.
