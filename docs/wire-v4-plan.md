# Wire v4 migration plan (hand-written codec, bincode removal)

> **Status: Phases 1 and 2 landed.** The maintainer settled the
> decisions below (see "Decisions settled") and split the original Phase 1
> into two PRs: **Phase 1 (landed)** is the hand-written codec for both
> encodings, the frozen [wire-v4.md](wire-v4.md) specification and golden
> fixtures, and the bincode removal — with every live path still pinned to
> v3, so there is no peer-visible change. **Phase 2 (landed)** is
> negotiation: dual-read server, client v4 behind config/invitation
> capability (default still v3 at that point; new `setup` invitations
> announce v4), negotiation failure fails the connection with no
> downgrade retry, recognised-but-invalid v4 prefaces never enter TCP
> fallback, and negotiated-version logging on accepted prefaces. The
> client default has since flipped to v4 (config/invitation pin to v3
> remains; absent invitation capability now follows the v4 default);
> removing v3 is a later phase, not yet scheduled. The rest of this
> document is the original plan as written against the baseline below;
> where its phase numbering or present-tense bincode statements conflict
> with this status block, this block wins.
>
> Baseline for all statements about current behaviour: `main` at
> `ee51feaf1258d074dd12cb4ad9bd35d61e2a9366` (v0.0.6). Phase 1 was built on
> `main` at `9c8010f7adb592fbbe573c8a5c7dd5f40aa73e80`.
>
> **Decisions settled:** D1 dual-read/staged (session resume across
> versions follows the pinned per-connection version; replay cache shared);
> D2 option A (config + invitation capability, absent = v3); D3 fail the
> connection, no downgrade retry (Direct/mux probing excluded); D4
> fixed-width big-endian, `u8` tags, `u32` lengths; D5 `lantao-hello-v4` /
> `lantao-mux-v4`; D6 Frame + MuxFrame + Packet together, `Packet` stays
> markerless and state-pinned; D7 fixed schema, unknown tags rejected,
> future fields require v5; D9 recognised-but-invalid v4 prefaces are
> closed, never spliced to fallback, and `cargo-fuzz` is a manual
> pre-release step seeded with the golden bodies; D10 bincode removed in
> Phase 1 via the byte-identical hand-written v3 arm. D8 (support window /
> versioning for the default flip and v3 removal) remains open for those
> later phases.

## Why change anything

- bincode 1.3.3 is unmaintained (`RUSTSEC-2025-0141`, ignored in
  `.cargo/audit.toml`; see [supply-chain.md](supply-chain.md)). bincode 2.x
  is a breaking rewrite and equally unmaintained, so upgrading is not a fix.
- The frame schema is small and fixed (12 `Frame` variants, 9 `MuxFrame`
  variants, one `Packet` struct), so a hand-written codec is a few hundred
  lines with no new dependency. That was the conclusion of the 2026-12-16
  dependency evaluation: hand-roll the codec as part of a wire v4.
- v3's encoding has quirks a v4 can clean up while it is breaking bytes
  anyway: body integers are little-endian while the record envelope and the
  HMAC input are big-endian; enum discriminants cost 4 bytes; every
  `Vec<u8>`/`String` length costs 8 bytes even though bodies are capped at
  `MAX_FRAME = 71680`.

Non-goals: changing session/resume semantics, flow control, padding policy,
transport choice (TCP/TLS vs QUIC), ALPN camouflage names, or the
invitation URI scheme. v4 is a codec and negotiation change, not a redesign.

## Current state the plan must respect

Facts at the baseline that constrain the design:

1. **One version, no negotiation.** `VERSION = 3` in `src/wire.rs`. The
   server rejects `hello.version != VERSION` / `mux_open.version != VERSION`
   at every entry point (QUIC stream, TCP preface, mux inner stream). Older
   versions are not negotiated (wire-v3.md).
2. **Three schemas share the generic codec.** `wire::encode`/`decode` are
   generic over serde types and serve `Frame` (carrier records), `MuxFrame`
   (`src/mux.rs`, records inside a mux carrier) and `Packet` (`src/udp.rs`,
   QUIC DATAGRAM payloads after fragment reassembly, with no outer length
   prefix). Removing bincode requires hand codecs for all three, or bincode
   stays. Serde itself stays regardless (config, invitations).
3. **Preface classification with fallback.** `read_initial_preface` decodes
   the first record; anything that is not a valid Hello/MuxOpen is
   `NonOtter`, and on TCP the consumed bytes are replayed into fallback
   handling (`fallback_addr` splice or HTTP drain). On QUIC, `NonOtter` is
   rejected. A v4 Hello sent to a v3-only TCP server therefore does not get
   a clean "version not supported" — it is spliced to the fallback upstream
   if one is configured. This is the single most important negotiation
   constraint.
4. **Two handshakes have no server reply.** TCP/UDP-mode Hello is answered
   with `Ready`/`Error`, but Direct mode relays raw bytes immediately after
   Hello, and `MuxOpen` is never acknowledged — the client starts mux
   framing at once. A client cannot probe-and-retry on those paths: by the
   time failure is detectable, application or mux bytes may already have
   been sent into a fallback splice.
5. **Authentication is domain-separated HMAC.** `otter-hello-v3` /
   `otter-mux-v3` prefixes, big-endian fields, version included, `auth_tag`
   and embedded `padding` excluded. Replay protection is a shared
   `(timestamp, nonce)` cache. Decoding a preface does not authenticate it;
   version and HMAC are checked by the caller.
6. **Hardcoded v3 overheads exist outside `wire.rs`.** `src/mux.rs`
   accounts mux Data records as `20 + payload.len()` (4 prefix + 4
   discriminant + 4 stream id + 8 length) in two places; padding caps are
   computed by encoding an empty Padding frame. Any v4 must parameterise
   these by negotiated version.
7. **Release profile is `panic = "abort"`.** A decoder panic on hostile
   input is a whole-process crash, not a connection error. The hand codec
   must be panic-free on arbitrary bytes (the crate already forbids
   `unsafe`).

## Proposed v4 frame format

The following is the **recommended baseline proposal** for discussion. Field
order and semantics are intentionally unchanged from v3 so the diff a
reviewer must audit is encoding, not protocol logic.

### Envelope and primitives

- Record envelope unchanged: `length: u32 BE || body[length]`,
  `1 <= length <= MAX_FRAME (71680)`, on TCP/TLS, QUIC streams and mux
  carriers. `Packet` datagrams keep having no outer prefix.
- Body primitives, all big-endian (matching the envelope and HMAC input,
  removing the v3 little-endian island):

  | Primitive | v4 body representation | v3 (for contrast) |
  | --- | --- | --- |
  | frame/mux variant tag | `u8`, same numbering as v3 indices | `u32 LE` |
  | `u16` / `u32` / `u64` | 2 / 4 / 8 bytes BE | same widths, LE |
  | `bool`, `Option` tag, `Mode` | 1 byte, strict values as in v3 | bool/option 1 byte, `Mode` `u32 LE` |
  | `Vec<u8>`, `String` | `u32 BE` byte length, then bytes | `u64 LE` length |
  | `[u8; N]` | N raw bytes, no prefix | same |
  | struct | fields in declaration order, no names/padding | same |

- `Frame` tags keep v3 numbering 0–11 (Hello=0 … Padding=11); `MuxFrame`
  tags keep 0–8 in their own namespace (the decoder entry point, not the
  tag, distinguishes the schemas, exactly as the generic type parameter
  does today). `Packet` remains `target: String, payload: Vec<u8>`, encoded
  identically standalone and inside `Frame::Datagram`.
- Hello/MuxOpen keep `version: u16` as the first field after the tag, with
  value 4. This makes prefaces unambiguously sniffable during dual-stack
  operation (see Negotiation): a v4 Hello body starts `00 00 04 …`, which a
  v3 decoder reads as discriminant `>= 0x00040000` (unknown variant), and a
  v3 Hello starts `00 00 00 00 03 00 …`, which a v4 decoder reads as tag 0,
  version 0 (rejected). Same for MuxOpen (`0a 00 04 …` vs `0a 00 00 00 …`).
  Cross-version confusion cannot produce a valid parse, before HMAC is even
  consulted.
- Overhead shrinks modestly; the point is auditability, not bandwidth:

  | Record body | v3 bytes | v4 bytes |
  | --- | --- | --- |
  | Close | 4 | 1 |
  | Ping/Pong | 12 | 9 |
  | Data (excl. payload) | 21 | 14 |
  | empty Padding (max padding payload) | 12 (71668) | 5 (71675) |
  | mux Data (excl. payload, excl. prefix) | 16 | 9 |
  | Packet (excl. target/payload bytes) | 16 | 8 |
  | Hello (fixed part, target present) | — | 18 fewer than v3 |

### Integer encoding: fixint vs varint

Recommendation: **fixed-width big-endian (fixint)**, as tabled above.

- Traffic is payload-dominated: Data records carry up to `CHUNK = 64 KiB`,
  so per-record integer savings are noise. A LEB128 varint Data header
  (tag + offset + length + fin) is ~10 bytes vs 14 fixint once offsets pass
  256 MiB — 4 bytes per 64 KiB, ~0.006%.
- Varint adds failure modes fixint does not have: non-canonical (padded)
  encodings must be rejected or they become a covert channel and a
  golden-fixture ambiguity; overlong/truncated varints and shift overflow
  are classic decoder bugs; field offsets stop being constant, which makes
  preface sniffing and independent fixture assembly harder.
- Fixint BE makes body, envelope and HMAC input one convention, so the
  spec, the fixtures and the code can be checked against each other at a
  glance. It also keeps the v3→v4 field-by-field correspondence exact.
- Lengths become `u32`, not `u16`: `MAX_FRAME` (71680) exceeds 65535, so a
  `u16` length cannot express a maximum-size Padding/Data payload. `u32`
  still halves the v3 `u64` and is validated against the remaining body
  before any allocation.

The alternative worth recording is a **byte-similar v4** (keep LE, `u32`
discriminants and `u64` lengths, change only the version number and HMAC
domain): smallest possible codec diff, but it permanently keeps the quirks
above for no compatibility benefit, since v4 breaks bytes either way. See
decision D4.

### Safety properties: how each v3 guarantee is preserved

| v3 mechanism | v4 equivalent |
| --- | --- |
| Outer length `1..=MAX_FRAME` checked before reading body | Unchanged, shared code path |
| bincode `with_limit(MAX_FRAME)` | Encoder asserts body `<= MAX_FRAME`; decoder input is one already-bounded record body |
| `reject_trailing_bytes()` | Cursor must end exactly at body end; trailing bytes are an error |
| Unknown enum variant rejected | Unknown tag byte rejected; no skip-unknown (see D7) |
| Invalid bool/Option tags rejected | Same strict 0/1 checks, extended to `Mode` |
| Lengths bounded by bincode limit | Each `u32` length checked `<= remaining bytes` **and** `<= MAX_FRAME` before allocating/copying; checked arithmetic throughout |
| Invalid UTF-8 in `String` rejected | `std::str::from_utf8` validation, same as serde |
| Truncated body is an error | Checked cursor `take(n)`; every truncation is an error, never a panic |
| Decode does not authenticate | Unchanged: version + HMAC + replay checks stay with the caller |
| Constant-time tag comparison, no Debug on auth frames | Unchanged |
| Padding record capped to fit `MAX_FRAME` | Same cap, with per-version overhead constants (5 for v4 Frame Padding, 5 for v4 mux Padding) instead of encoding an empty frame to measure |

Implementation shape (sketch, not code): replace the generic
`encode<T: Serialize>` / `decode<T>` with typed functions —
`encode_frame(version, &Frame)`, `decode_frame(version, &[u8])`,
`encode_mux_frame`/`decode_mux_frame`, `encode_packet`/`decode_packet` —
over a small checked `Reader`/`Writer` pair in `src/wire.rs`. A
`WireVersion` enum (`V3`, `V4`) is pinned per connection/stream/association
at handshake time and threaded through `FrameReader`, `append_frame`,
`write_padded`, the mux carrier and the UDP association state; no frame
after the preface is ever sniffed. The v3 arm of the hand codec must
reproduce v3 bytes **exactly** (proven by the existing golden fixtures),
which is what lets bincode be removed before v3 support is (see Phases).

### Authentication input

Proposal: same HMAC-SHA-256 construction and field list as v3, with
`version = 4` and new domain prefixes. Whether the prefixes keep the
`otter-` name or become `lantao-hello-v4` / `lantao-mux-v4` is decision
D5; either way they must differ from the v3 domains so a captured v3 tag can
never verify as v4 or vice versa. If negotiation ever lets a client offer a
version list, the offered list and the server's selection must be inside
the authenticated input, or a middlebox can strip the offer (downgrade).
`Ready` remains unauthenticated beyond the TLS/QUIC channel, as in v3.

## Coexistence and negotiation

### Constraints from the current protocol

- A v4 client speaking first to a v3-only server gets: QUIC — stream reset;
  TCP — `NonOtter` fallback splice (or HTTP drain/close), **not** an error
  frame. Direct-mode and mux clients cannot detect this before sending
  further bytes (Current state, points 3–4).
- A v3 client speaking to a dual-stack server is fine: the server sniffs
  the preface (byte patterns above), pins v3 for that connection, and
  answers in v3.
- `Packet` datagrams carry no version marker in either version; their
  version can only come from the UDP association's Hello. Datagram decoding
  must never sniff.
- Session resume state (`session`, `resume_key`, Ack offsets) is semantic,
  not byte-level, so a session created over v3 could in principle resume
  over v4 during dual-stack operation. Whether to allow mixed-version paths
  for one session is part of D1; the replay cache must stay shared across
  versions regardless.

### Options

| Option | How the client knows | Pros | Cons |
| --- | --- | --- | --- |
| A. Out-of-band capability (config + invitation) | `wire_version` client config; optional field in the node invitation JSON (absent = v3, so old invitations keep working) | No probing, no fallback-splice risk, works for Direct/mux, no wire fingerprint | Operator must upgrade server first and reissue invitations / edit config to enable v4; stale invitations pin v3 |
| B. ALPN negotiation | Client offers a new ALPN token alongside `h2`/`http/1.1` (TCP) or `h3` (QUIC); server selects | Negotiated inside TLS/QUIC before any preface, old servers select the old token, covers Direct/mux | A distinctive ALPN is visible to observers and defeats the current HTTP camouflage; ALPN lists are user-configurable today, so semantics get murky |
| C. Probe v4, retry v3 on failure | Client sends v4 Hello, falls back if no valid `Ready` | Zero operator action | Unsafe for Direct/mux (no `Ready` to wait for; bytes may enter a fallback splice); failure is ambiguous (auth, network, version); an attacker who can reset connections can force downgrade to v3; retry must use a fresh nonce and must not resend `initial_data` blindly |
| D. Server greeting / capability frame | Server speaks first | Explicit | Breaks preface classification and fallback camouflage, gives probers an oracle, changes Direct mode; not recommended |

Recommendation: **A for the dual-stack period** (server dual-reads, client
uses v4 only when config/invitation says the server supports it), then flip
the client default to v4 in a later release once servers in the field are
assumed upgraded, keeping an explicit `wire_version = 3` pin as the escape
hatch. Option C, if wanted at all, should be restricted to Tcp/Udp modes
where `Ready` exists, single retry, fresh nonce, and never after
`initial_data` may have been consumed. This is decision D2/D3 — the plan
does not settle it.

### Dual-stack behaviour (whichever option is chosen)

- **Server** accepts both preface versions (subject to a possible
  `min_wire_version` / `accept_v3` config), verifies HMAC under the
  matching domain, pins the version per connection, mux carrier, mux inner
  stream and UDP association, and replies in the same version. Recognised-
  but-invalid v4 prefaces (right tag/version shape, bad HMAC or malformed
  body) are closed/reset like other rejected prefaces — never spliced to
  fallback, or the fallback becomes a version oracle. Genuinely
  unrecognised bytes keep today's `NonOtter` fallback behaviour.
- **Client** speaks exactly one version per connection attempt, chosen
  before connecting (option A) — no mid-connection switching. Mux inner
  Hellos use the carrier's version. QUIC datagram `Packet`s use the
  association's version.
- **Old client + new server:** works unchanged (v3 pinned).
- **New client + old server:** works only if the client is configured (or
  defaults) to v3 for that server; a v4 attempt fails as described above
  and must surface as a generic handshake failure, not a version oracle.
- **Logging/metrics:** log the negotiated version per accepted preface
  (no secrets, version only) so the maintainer can tell when v3 traffic
  has actually stopped before removing it. There is no telemetry today;
  removal criteria are therefore operational, see D8.

## Migration phases

Each phase is one or more PRs, independently mergeable and releasable, in
the order the maintainer already uses for Lantao iteration (branch, PR, CI
green, merge). Version numbers are suggestions (D8).

| Phase | Change | Release | Exit criteria | Rollback |
| --- | --- | --- | --- | --- |
| 0. Plan | This document; maintainer answers D1–D10 | — | Decisions recorded in this file or its successor spec | n/a |
| 1. Hand codec, dual-read | Typed codec for Frame/MuxFrame/Packet in both v3 (byte-identical) and v4 encodings; server accepts both prefaces; client still sends v3 by default, v4 behind config/invitation; **remove bincode + `RUSTSEC-2025-0141` ignore**; `docs/wire-v4.md` spec + `tests/wire_v4.rs` golden fixtures land with the codec | Next patch (e.g. 0.0.7), notes call out opt-in v4 | v3 golden fixtures pass unchanged against hand codec; v4 fixtures pass; audit clean with no bincode ignore | Revert PR; no peer-visible change for default config, so rollback is safe even after release |
| 2. Default v4 | Client default flips to v4 (config pin to v3 remains); server still dual-reads; docs/README/invitation tooling updated | Following release, after a soak period with negotiated-version logs showing v4 in use | No v4-specific handshake failures in soak; Android client (same crate via FFI) shipped with the new default | Config pin `wire_version = 3` per client, or revert the default flip; servers unaffected |
| 3. Remove v3 | Delete v3 codec arm, v3 HMAC domains, dual-read sniffing; `VERSION = 4` only; v3 golden fixtures retired to git history (spec doc kept, marked historical) | A minor bump (e.g. 0.1.0) to signal the break, at least two releases after Phase 2 | Maintainer confirms no v3 peers remain (logs / known deployments); release notes state the break in both languages | Downgrade to the Phase-2 release; there is no config rollback once v3 code is gone, which is why this phase is last and separately decided |

Notes:

- Phase 1 deliberately removes bincode **before** v3 support ends. The
  alternative — dual-read v3 via bincode until Phase 3 — keeps an
  unmaintained dependency and its audit ignore for the whole dual-stack
  period, and makes the eventual v3 removal also a dependency removal.
  Hand-writing the v3 arm is extra work, but the existing golden fixtures
  make it provably byte-identical. This is decision D10.
- Config/invitation compatibility: new fields must be `#[serde(default)]`
  so old config files and invitations parse unchanged; a Phase-3 binary
  reading a config that pins `wire_version = 3` must fail loudly at startup,
  not silently speak v4.
- Sessions are in-memory only, so no on-disk state migration exists in any
  phase; a server restart already drops sessions and the replay cache.

## Golden, round-trip and fuzz testing

- **`tests/wire_v4.rs`**, mirroring `tests/wire_v3.rs`: independently
  hand-assembled hex bodies (never captured from the encoder) for all 12
  Frame variants, all 9 MuxFrame variants and standalone Packet; Hello in
  all three modes with target None / Some("") / Some(non-ASCII); MuxOpen;
  HMAC tags reproduced by a self-contained Node `crypto` script printed in
  `docs/wire-v4.md`, as wire-v3.md does today.
- **Boundary fixtures:** maximum-size Data/Padding bodies (71680 exactly,
  and one byte over on encode), empty payloads, `u32` length larger than
  remaining body, length `0xFFFFFFFF`, every truncation prefix of a Hello
  body, trailing byte, unknown tag, invalid bool/Option/Mode bytes,
  invalid UTF-8, outer lengths 0 and 71681, fragmented and coalesced
  records through both read APIs.
- **Cross-version confusion tests:** every v3 golden body fed to the v4
  decoder and vice versa must error (or, for prefaces, must not
  authenticate); preface classification matrix for v3 Hello, v4 Hello, v3
  MuxOpen, v4 MuxOpen, malformed variants of each, and non-Lantao bytes,
  asserting fallback is only reached for genuinely unrecognised input.
- **Negotiation matrix tests:** dual-stack server against v3 and v4 fixture
  clients for Tcp/Udp/Direct/mux/QUIC-stream/QUIC-datagram paths;
  mixed-version session resume if D1 allows it; replay cache shared across
  versions (same nonce presented under both domains).
- **Round-trip/property tests:** deterministic pseudo-random frame
  generation in-test (seeded, no new dev-dependency) asserting
  decode(encode(x)) == x and encode(decode(bytes)) == bytes for valid
  bodies, for both versions while both exist. Adding `proptest` instead is
  a supply-chain decision, not a default.
- **Differential test before bincode removal (Phase 1, temporary):** on the
  Phase-1 branch only, compare hand-codec v3 output against bincode output
  over the generated corpus; the comparison harness is deleted in the same
  PR that removes bincode, so the merged tree never carries it.
- **Fuzzing:** `cargo-fuzz` targets for `decode_frame` (both versions),
  `decode_mux_frame`, `decode_packet` and preface classification, seeded
  with the golden bodies; run in CI on a schedule or at least before each
  phase release. The invariant is "never panics, never allocates beyond
  `MAX_FRAME`", which matters because release builds abort on panic.
  Whether fuzz tooling becomes a permanent CI job or a pre-release manual
  step is part of D9.
- **v3 golden retention:** `tests/wire_v3.rs` stays untouched and green
  through Phases 1–2; it is deleted only in Phase 3, in the same PR that
  deletes the v3 codec, so a red v3 fixture always means a real regression
  while v3 is supported.

## Risks and effort

| Risk | Impact | Mitigation in this plan |
| --- | --- | --- |
| Hand decoder bug on unauthenticated preface bytes | Crash (panic=abort) or memory exhaustion before auth | Bounded record size, checked cursor, length-vs-remaining before allocation, fuzz + truncation fixtures, no `unsafe` (already forbidden) |
| v4 client to v3 server enters TCP fallback splice | Confusing failure, bytes delivered to fallback upstream, possible `initial_data` exposure to the wrong service | Capability known before connecting (option A); no probing on Direct/mux; recognised-invalid v4 never falls back on dual-stack servers |
| Downgrade forcing (reset v4 attempt, retry v3) | Migration silently defeated; v3 weaknesses, if any emerge, stay reachable | No automatic retry by default; if retry exists, Tcp/Udp only, once, fresh nonce, logged; authenticated version in HMAC |
| Forgotten v3 overhead constant (mux `20 + payload`, padding caps, `MAX_PACKET`) | Fair-queue accounting drift, oversized records, subtle stalls | Per-version overhead functions in `wire.rs`; grep inventory in Phase 1 PR; boundary fixtures at `MAX_FRAME` |
| Datagram version confusion (Packet has no marker) | Misdecoded UDP payloads after association restart | Version pinned in association state, never sniffed; consider explicit Packet version byte (D6) |
| Dual-stack period never ends | v3 code + spec maintained indefinitely; bincode already gone, so cost is code, not supply chain | Negotiated-version logging from Phase 1; removal criteria decided up front (D8) |
| Android/FFI config plumbing missed | Mobile client pinned to v3 or fails to parse new config | Same crate; config defaults keep old files valid; Phase 2 exit criteria include Android build |

Rough effort, assuming the decisions below are answered first and CI stays
green: Phase 1 is the bulk — codec + spec + golden fixtures 3–5 days,
negotiation/config/invitation plumbing 2–4 days, fuzz harness ~1 day, as
2–3 PRs. Phase 2 is under a day of code plus soak time. Phase 3 is 1–2
days including docs and release notes. These are planning estimates, not
commitments; the negotiation option chosen (D2) is the main variable.

Files expected to change in Phase 1 (inventory for review, from baseline):
`src/wire.rs` (codec, version pinning), `src/mux.rs` (MuxFrame codec,
overhead accounting), `src/udp.rs` (Packet codec, association version),
`src/server.rs` (dual-read preface, version checks at three entry points),
`src/client.rs` + `src/transport.rs` (Hello/MuxOpen construction sites),
`src/config.rs` (wire version config + invitation field), `Cargo.toml` /
`Cargo.lock` / `.cargo/audit.toml` (bincode removal), `docs/wire-v4.md`
(new), `tests/wire_v4.rs` (new), README/IMPLEMENTATION mentions.

## Decisions for the maintainer

Each item needs an explicit answer before the phase that depends on it.
Recommendations are the author's, recorded so they can be overruled.

- **D1. Dual-stack or hard cut?** (a) Dual-read server, staged default
  flip, v3 removal last (recommended; old clients keep working, cost is a
  longer migration). (b) v4-only release: client and server must upgrade
  together (simplest code, no sniffing/config, but every deployment breaks
  until both ends move, and rollback means downgrading both). Sub-question:
  during dual-stack, may one session resume across versions?
- **D2. How does the client know the server speaks v4?** (a) Config +
  invitation capability field (recommended; safe for Direct/mux, no
  fingerprint, but operator action required). (b) ALPN token (automatic,
  but a visible fingerprint against the current `h2`/`h3` camouflage).
  (c) Probe-and-retry (automatic, but see D3). (d) No negotiation because
  D1 chose hard cut.
- **D3. Negotiation-failure behaviour.** If a v4 attempt fails: fail the
  connection (recommended default), or retry once as v3 where a `Ready`
  reply exists (Tcp/Udp only)? Retry is convenient and downgradeable;
  failing is safe and can strand a client whose invitation is stale.
  Direct/mux probing is unsafe either way — confirm it stays excluded.
- **D4. Integer encoding.** (a) Fixed-width big-endian, `u8` tags, `u32`
  lengths (recommended; one endianness everywhere, simplest decoder).
  (b) Varint lengths/integers (saves a few bytes per record, adds
  canonical-form and overflow edge cases). (c) Byte-similar to v3 (LE,
  `u32` discriminants, `u64` lengths; minimal codec diff, quirks kept
  forever).
- **D5. HMAC domain names.** `lantao-hello-v4` / `lantao-mux-v4`
  (matches the rename; domain bytes are not visible on the wire) or keep
  the `otter-` prefix for continuity with v3? Either must differ from v3.
- **D6. Scope of the version bump.** Frame + MuxFrame + Packet together
  (recommended; required to remove bincode in Phase 1), or Frame only
  (bincode stays for mux/UDP until a later bump)? Sub-question: give
  standalone `Packet` an explicit version/tag byte (1 byte per datagram
  packet, self-describing) or keep it markerless and state-pinned as today?
- **D7. Extensibility.** Fixed schema, unknown tags rejected, future
  fields require v5 (recommended; matches v3 philosophy and keeps the
  decoder trivial), or TLV-style fields with skip-unknown for forward
  compatibility (larger format change, more parser surface, padding/
  covert-channel questions)?
- **D8. Support window and versioning.** How long is v3 supported after
  the v4 default flip — a number of releases, a date, or "until logs show
  no v3"? Does Phase 2 or Phase 3 get the 0.1.0 bump, or does everything
  stay in 0.0.x? Who confirms no v3 peers remain before Phase 3?
- **D9. Fallback and fuzz policy.** Confirm recognised-but-invalid v4
  prefaces are closed, never spliced to `fallback_addr`; and whether
  `cargo-fuzz` becomes a scheduled CI job or a manual pre-release step.
- **D10. Remove bincode in Phase 1 via a byte-identical hand-written v3
  codec** (recommended; audit ignore dies early, golden fixtures prove
  equivalence), or keep bincode for the v3 arm until v3 removal in Phase 3
  (less Phase-1 work, unmaintained dependency carried through dual-stack)?
