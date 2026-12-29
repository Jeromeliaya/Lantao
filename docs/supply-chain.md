# Dependency and supply-chain maintenance

This document records how Lantao's dependencies are audited, why one
dependency is vendored with a local patch, and what must happen when any of
these pieces are upgraded. It exists so that upstream security fixes are
never silently dropped by a version bump.

## Automated auditing

Ordinary HTTP/1 forwarding uses `hyper`, `hyper-util` (Tokio adapter only) and
`http-body-util` for request/response framing and streamed bodies. Hyper enables
only its HTTP/1 client/server features; HTTP/2, HTTP/3 and a second TLS stack are
not enabled by this integration. The resolved versions and checksums are pinned
in `Cargo.lock` and remain subject to the same audit policy below.

CI runs `cargo audit --deny warnings` against the committed
`Cargo.lock` on every pull request and push. Any RustSec vulnerability
advisory fails the job, and `--deny warnings` additionally fails on
unmaintained/unsound advisories.

The `audit` job in `.github/workflows/ci.yml` runs it on every pull
request and push (the release workflow calls the same workflow via
`workflow_call`, so releases are covered too).

The only exceptions are the explicitly justified ignores in
`.cargo/audit.toml`. Adding or removing an ignore is a reviewed change with
a written reason, never a silent CI fix. There are currently **no ignores**:
the last one, `RUSTSEC-2025-0141` (unmaintained bincode 1.3.3), was removed
when the hand-written wire codec replaced bincode in wire v4 Phase 1.

`RUSTSEC-2026-0009` (time stack-exhaustion DoS) was previously ignored
because the patched `time >= 0.3.47` requires rustc 1.88, above the old
MSRV 1.87. The MSRV is now 1.88, `time` is bumped past the patched
release, and that ignore has been removed.

Note the audit covers registry dependencies in the lockfile. The vendored
`quinn-proto` is a path dependency via `[patch.crates-io]`, so cargo-audit
cannot vouch for the local patch itself; that is what the sync procedure
below and the assembler regression tests are for.

## GitHub Actions pinning and build caching

Every third-party action in `.github/workflows/` is pinned to a full commit
SHA with the corresponding release tag in a trailing comment (for example
`actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`).
`dtolnay/rust-toolchain` is pinned to the commit each moving toolchain tag
currently points at (`stable`, `1.88.0`). Updating an action means resolving
the new tag to its commit SHA and updating the comment in the same change, so
a retagged upstream release cannot silently change what CI runs.

CI, release and performance jobs use `Swatinem/rust-cache` (also pinned by
SHA) keyed per job and target to avoid rebuilding the full dependency graph
on every run. Cache keys include `Cargo.lock`; the release matrix additionally
keys on `RUSTFLAGS`, `CC` and the musl linker variables so static musl and
native builds never share compiled artifacts. `cargo-audit` is installed from
prebuilt binaries via `taiki-e/install-action` instead of compiling it from
source on each run.

The Android Gradle wrapper pins both the distribution URL and its SHA-256
(`distributionSha256Sum` in
`android/lib/gradle/wrapper/gradle-wrapper.properties`), so a tampered or
truncated Gradle archive fails wrapper verification before any build script
runs. CI also checks documentation with `RUSTDOCFLAGS=-D warnings cargo doc
--no-deps`, runs the library tests in release mode to cover optimized-build
behavior differences, and builds the release AAR (`assembleRelease`) rather
than only compiling Kotlin.

## Vendored quinn-proto patch

`vendor/quinn-proto/` is the crates.io release **quinn-proto 0.11.19**
(the version `quinn` 0.11 resolves to) with a local patch, wired in through
`[patch.crates-io]` in the root `Cargo.toml`. Upstream license files are
kept unchanged in the vendor directory. The patch, confined to
`src/connection/assembler.rs`, does two things:

1. Fixes `Assembler::defragment()` coalescing (quinn#2955 / noq#893 /
   noq#894).
2. Raises `MAX_CHUNKS` to 8192 (`COMPACT_THRESHOLD = 16384`) so 16 MiB
   per-stream receive windows survive worst-case 50% alternating loss at a
   1200 B QUIC MTU (`16_777_216 / (2 * 1150) = 7294 < 8192`), while gap
   floods above `MAX_CHUNKS` are still rejected after compaction
   (CVE-2026-25800 mitigation retained).

### Syncing on a quinn upgrade

Because the patch shadows the registry crate, **upgrading `quinn` does not
automatically upgrade the vendored code** — the patch keeps winning until
someone updates it. When bumping quinn (or when a quinn-proto security
advisory appears), do all of the following in the same change:

1. Identify the quinn-proto version the new quinn release depends on.
2. Download that exact crates.io release and diff it against
   `vendor/quinn-proto/`. Every hunk in the diff must be either the known
   local patch above or an upstream change being adopted; investigate
   anything else before proceeding.
3. Check whether upstream has merged the defragmentation fix or raised
   `MAX_CHUNKS` itself. If the local patch is fully upstream, delete
   `vendor/quinn-proto/` and the `[patch.crates-io]` entry instead of
   re-vendoring.
4. Otherwise replace the vendor tree with the new release and re-apply the
   minimal patch; keep the `Cargo.toml` patch comment's version and
   rationale accurate.
5. Run the vendored assembler regressions
   (`cargo test --locked -p lantao-proxy --test quinn_assembler`) and the
   full workspace test suite. The assembler tests import the actual
   vendored modules, so they fail if the patch is lost in the upgrade.
6. Confirm `cargo audit` is clean for the new lockfile, and update the
   version recorded in this document.

## Unsafe code

The `lantao-proxy` crate (library and both binaries) contains no `unsafe`
code and forbids it via `[lints.rust] unsafe_code = "forbid"` in the root
`Cargo.toml`. Package-level lints apply only to that crate: the Android
FFI crate (`android/lantao-android`) legitimately needs `unsafe` at its
C/JNI boundary, and the vendored quinn-proto is a third-party patch
dependency, not a workspace member. Introducing `unsafe` into the proxy
crate therefore requires deliberately removing the lint in a reviewed
change.

## Dependencies pending major upgrades

These were evaluated on 2026-12-16 and deliberately **not** upgraded in the
same change that added auditing, because each is a breaking upgrade that
deserves its own change and test pass:

- **bincode 1.3.3 — resolved.** The unmaintained bincode dependency was
  removed in wire v4 Phase 1: `src/wire.rs` now hand-writes the codec for
  all three schemas (`Frame`/`MuxFrame`/`Packet`), with the v3 arm
  reproducing the bincode fixint little-endian bytes exactly (proven by the
  unchanged golden fixtures in `tests/wire_v3.rs`) and a v4 arm defined in
  [wire-v4.md](wire-v4.md). The `RUSTSEC-2025-0141` audit ignore was deleted
  in the same change; `cargo audit --deny warnings` is clean with no
  ignores. Live paths still speak v3 until Phase 2 negotiation lands; see
  [wire-v4-plan.md](wire-v4-plan.md).
- **clap — resolved.** The former exact pin (`clap = "=4.5.38"`) was
  relaxed to `clap = "4.6"` (lockfile: 4.6.10) in a change that ran the
  full CI matrix (Stable, MSRV 1.88 and audit). Argument parsing is
  unchanged; the only `--help` difference is clap rendering a single
  visible alias as `[alias: --name]` instead of `[aliases: --name]`. `time` and `rcgen`
  were unpinned when the MSRV rose to 1.88 (`time >= 0.3.47` fixes
  RUSTSEC-2026-0009; rcgen 0.14.8+ needs rustc 1.88). No exact dependency
  pins remain.
