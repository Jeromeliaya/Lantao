# Dependency and supply-chain maintenance

This document records how Lantao's dependencies are audited, why one
dependency is vendored with a local patch, and what must happen when any of
these pieces are upgraded. It exists so that upstream security fixes are
never silently dropped by a version bump.

## Automated auditing

CI should run `cargo audit --deny warnings` against the committed
`Cargo.lock` on every pull request and push. Any RustSec vulnerability
advisory fails the job, and `--deny warnings` additionally fails on
unmaintained/unsound advisories.

> **Pending wiring:** the automation that prepared this change could not
> write under `.github/workflows/` (the GitHub App installation lacks the
> workflows permission; both push and contents APIs return 403). Until a
> maintainer adds the job below to `.github/workflows/ci.yml` (the release
> workflow calls it via `workflow_call`, so releases are covered too) or
> grants that permission, run `cargo audit --deny warnings` manually
> before merging dependency changes.
>
> ```yaml
>   audit:
>     name: Dependency audit (cargo-audit)
>     runs-on: ubuntu-latest
>     timeout-minutes: 20
>     steps:
>       - uses: actions/checkout@v7
>         with:
>           persist-credentials: false
>       - name: Install stable Rust
>         uses: dtolnay/rust-toolchain@stable
>       - name: Install cargo-audit
>         run: cargo install cargo-audit --locked
>       # Failure policy: any vulnerability fails the job, and --deny warnings
>       # also fails on unmaintained/unsound advisories. The only exceptions are
>       # the explicitly justified ignores in .cargo/audit.toml (currently the
>       # unmaintained bincode 1.x, pending a wire-codec migration; see
>       # docs/supply-chain.md). Removing an ignore or adding one is a reviewed
>       # change, never a silent CI fix.
>       - name: Audit locked dependencies against RustSec
>         run: cargo audit --deny warnings
> ```

The only exceptions are the explicitly justified ignores in
`.cargo/audit.toml`. Adding or removing an ignore is a reviewed change with
a written reason, never a silent CI fix. Currently ignored:

- `RUSTSEC-2025-0141` — bincode 1.3.3 is unmaintained (see below).
- `RUSTSEC-2026-0009` — time 0.3.41 stack-exhaustion DoS. Patched
  `>= 0.3.47` requires rustc 1.88, above the project MSRV 1.87, so the pin
  cannot move yet. Lantao's own code does not call the `time` crate; it
  arrives via rcgen certificate generation, which does not parse untrusted
  date/time input. Drop this ignore together with the pin bump when the
  MSRV rises to 1.88 or later.

Note the audit covers registry dependencies in the lockfile. The vendored
`quinn-proto` is a path dependency via `[patch.crates-io]`, so cargo-audit
cannot vouch for the local patch itself; that is what the sync procedure
below and the assembler regression tests are for.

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

- **bincode 1.3.3** — the bincode project is unmaintained; 2.0.1 was the
  last functional release and 3.0.0 is a tombstone that fails to compile.
  bincode is the wire v3 frame codec (`src/wire.rs`, fixint encoding with
  length limits and trailing-byte rejection), so a replacement changes the
  on-the-wire format unless byte compatibility is proven. Migration path:
  pick a maintained codec (or a small hand-rolled codec for the fixed frame
  schema), prove byte-for-byte equivalence against the golden fixtures in
  `docs/wire-v3.md` and `tests/wire_v3.rs`, and only then remove the
  `RUSTSEC-2025-0141` audit ignore. Upgrading to bincode 2.x is not a fix:
  it is a breaking API rewrite and equally unmaintained.
- **rand 0.8** (locked 0.8.8; 0.10.x is current, and rand 0.10.4 already
  appears in the tree transitively) — the 0.9/0.10 API renames
  `thread_rng()`/`gen_range()` and reshuffles traits, touching call sites
  in `src/client.rs`, `src/config.rs`, and `src/wire.rs`. No known
  vulnerability forces the timing; do it as a standalone mechanical change
  with the full test suite.
- **rcgen 0.13** (locked 0.13.2; 0.14.x is current) — used for certificate
  generation in `src/config.rs` (and tests). The 0.14 line changes parts
  of the certificate-building API, so this also wants its own change with
  certificate-generation tests exercised.

Exact pins (`clap = "=4.5.38"`, `time = "=0.3.41"`) add update friction:
RUSTSEC-2026-0009 requires `time >= 0.3.47`, but that release needs
rustc 1.88, so the pin is stuck until the MSRV (1.87) rises — see the
audit ignore above. Relax the pins only in a change that runs the full
CI matrix, since they were presumably chosen to hold known-good versions.
