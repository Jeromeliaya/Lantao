# Releasing Lantao

The maintained project is **Lantao**, with current application release
**0.1.4** and tag **v0.1.4**, at
[Jeromeliaya/Lantao](https://github.com/Jeromeliaya/Lantao).
The owner selected this name for the first release, 0.0.1, and authorized
repository renaming, pushing reviewed commits, tags and Releases. Version 0.0.2
corrects the first Linux release's glibc dependency while preserving v0.0.1.
The earlier 0.2.7 release proposal was superseded.

The selected repository was originally `Jeromeliaya/otter-proxy`. Its main through
`98250f894ecb54639f399000a13a01e06f679ec0` remains in the history, followed by the
local hardening commit `8fd8b8b4c989fad104e4a17407af589b505d7bbc` and the Lantao
transition. No upstream history is discarded. See [NOTICE.md](../NOTICE.md) and
[the migration guide](migrating-to-lantao.md).

In the original local checkout, `origin` still points to
`https://github.com/famintt/otter-proxy.git`. It is a source reference, not the
publication destination. Use a separately named `lantao` remote whose fetch and
push URLs are explicitly `https://github.com/Jeromeliaya/Lantao.git`; do not infer
authority from `origin`. Repository renaming and publication require a GitHub
login with the necessary repository permissions. Local preparation and passing
tests do not establish that a hosted Release exists.

## Pre-release channel

v0.0.6-rc.1 was an opt-in pre-release carrying the security and robustness
fixes merged after v0.0.5, promoted to stable as v0.0.6. v0.0.7 was the
wire v4 dual-read release (server dual-reads v3/v4, client default stays
v3). v0.0.10 collects UDP/mux/core hot-path performance work and a carrier
ACK clock fix on top of v0.0.9, with no protocol or configuration change; it
became that release's latest, with v0.0.9 available as a rollback option.
v0.1.0 advances one minor level after ten patch releases, collecting the
runtime optimizations from #35 and #36 plus the RTT-aware UDP NACK retry
fix from #37, with no protocol or configuration change; it became that
release's latest, with v0.0.10 available as a rollback option.
v0.1.1 is the first release under the PolyForm Noncommercial License 1.0.0
adopted in #39 (releases up to and including v0.1.0 remain MIT), collecting
the third round of runtime optimizations from #40, with no protocol or
configuration change; v0.1.0 remains available as a rollback option.
v0.1.2 collects another round of runtime performance work on top of
v0.1.1 (RTT-adaptive UDP NACK timing, mux waker slots and fair-queue
reuse, 8 KiB-start relay buffers, 30-second client DNS caching), plus
Android JNI export verification, shared deployment-script helpers,
SHA-pinned CI actions and stripped release binaries, with no protocol or
configuration change; v0.1.1 remains available as a rollback option.
v0.1.3 collects the mux idle-timer re-arm, UDP datagram overhead cuts with
`udp_recovery` counters and 1150-byte fragments, CI rustdoc/release-library/
Android AAR checks, and the post-v0.1.2 review hardening (local TCP delivery,
target ACL embedded-address policy, replay future-skew cap, HTTP proxy-header
stripping, UDP multi-fragment resend caching), with no protocol or
configuration change; v0.1.2 remains available as a rollback option.
v0.1.4 flips the client default to wire v4 (#47; servers dual-read since
v0.0.7, upgrade the server first or pin `wire_version = 3`, negotiation
failure never downgrades) and collects #48 (per-request HTTP routing,
IPv4/IPv6 address racing, process-level mux receive-credit budgeting);
v0.1.3 remains available as a rollback option.
A tag name containing a prerelease component is published with `--prerelease` and
`--latest=false`; a hyphen in build metadata alone does not select this channel.
Default installers continue to resolve the latest stable release. Users must pin
`--version v0.0.6-rc.1` (Windows `-Version v0.0.6-rc.1`) to opt in to a
pre-release.
Pre-release notes must disclose unresolved formal performance failures. Passing
functional/build checks does not grant stable performance acceptance.

## Bilingual release notes

Prepare `docs/releases/v<version>.md` alongside the version bump. A `.draft.md`
file is ignored until reviewed and renamed. Follow the [v0.0.3 example](releases/v0.0.3.md).
Start with `## v<previous> → v<version> 更新说明`, then include exactly one
`## What changed since v<previous>` section. Use `###` for subheadings. Include
user-facing changes, upgrade and rollback guidance, and known limitations in
both languages. Include a Markdown link to
`https://github.com/Jeromeliaya/Lantao/compare/v<previous>...v<version>`
in the English section. Verify the previous tag and factual claims manually.

CI and release preflight check the current version's file, headings, nonempty
summaries and comparison URL offline. Publication reads that file from the
validated commit via `gh release create --notes-file`, including when there are
no merged pull requests. Compare the published body with the file afterwards.

## Required local validation

Run from the repository root with stable Rust, Rust 1.88.0, Bash and Python 3.11+
installed:

```sh
python3 scripts/check-release-version.py
python3 scripts/test-release-version.py
python3 scripts/test-linux-artifacts.py
python3 scripts/test-benchmark-runtime.py
bash scripts/test-installer-runtime.sh
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --all-targets
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p lantao-proxy --test quinn_assembler 'assembler::test::'
cargo +1.88.0 check --locked --workspace --all-targets
bash scripts/smoke-test.sh
```

The root Rust package, Android Rust package and Android Gradle version must agree.
The version checker also requires a triggering `v*` tag to equal `v<version>`.
Use the committed lockfile; a package rename must not silently upgrade unrelated
dependencies. Review any lockfile change before running the locked gates.

The smoke test builds the CLI binaries offline from resolved dependencies and
exercises setup, both invitation schemes, import, rename, script menus and
uninstall guards in an isolated temporary directory. `CARGO_TARGET_DIR` is
respected. Test both the newly named commands and the script download defaults.

The Quinn integration test imports the actual vendored assembler and its BTree
range set, including mixed-size coalescing, discarding already-read data,
8/16 MiB receive windows with alternating packet loss, duplicate/overlap floods
and malicious tiny-gap rejection. It does not execute the entire upstream Quinn
test suite. The wire fixtures independently pin the inherited frame bytes and
HMAC inputs; a product rename must not refresh these vectors.

### Wire codec mutation fuzz (manual, pre-release)

Before tagging a release, run the in-tree mutation fuzz harness for the
hand-written wire codec. It seeds valid encodings of every `Frame`,
`MuxFrame` and `Packet` variant in both wire versions (v3 and v4), mutates
them (bit flips, interesting-byte and random-byte replacement, truncation,
extension, length-field extremes, splicing, plus pure-random inputs) and
feeds every input to all six decoder entry points (`decode_frame`,
`decode_mux_frame`, `decode_packet` for v3 and v4):

```sh
cargo run --locked --release --example fuzz_wire -- 2000000
cargo run --locked --release --example fuzz_wire -- 2000000 0x5eed
```

The arguments are the iteration count and the RNG seed, decimal or
`0x`-prefixed hex (defaults: 2,000,000 iterations, seed
`0xc0ffee123456789a`); run at least the two commands above, and more
iterations or seeds when the wire codec changed.
**Pass:** both runs exit 0 and print `OK <iterations> iterations, ... no
panic, canonical round-trip held` — meaning no decoder panicked on any
input and every accepted body re-encoded to exactly the input bytes
(canonical form). **Fail:** any non-zero exit, `PANIC` or `INVARIANT FAIL`
line, or an abort. The release profile sets `panic = "abort"`, so a panic
in a `--release` run aborts without printing the reproducing input;
re-run the same iteration count and seed without `--release` to get the
failing input in hex, fix the codec, and repeat until both runs pass
before tagging.

This harness is a manual pre-release step only and deliberately does not
run in CI; CI still builds it (`--all-targets` check and Clippy), and the
in-tree wire tests cover the same invariants on every change.

## CI and publication gates

[CI](../.github/workflows/ci.yml) runs on branch pushes and pull requests and is
callable with `workflow_call`. It checks version metadata, formatting, workspace
targets, Clippy with warnings denied, workspace tests, Quinn regressions and the
CLI/deployment smoke test. A separate job checks all workspace targets with the
Rust 1.88.0 minimum supported version. Both validation jobs use read-only
repository permissions, no persisted checkout credentials and bounded runtimes.

[Release](../.github/workflows/release.yml) calls CI on the same triggering commit
before building. It retains Linux x86_64/aarch64, macOS x86_64/aarch64, Windows
x86_64 and Android arm64-v8a/x86_64 builds. Publication requires all validations
and builds to succeed; only the publication job receives `contents: write`.
Linux jobs additionally enforce the static ELF and glibc 2.31 runtime gates below.

Branch validation cancels superseded runs. Tag runs are serialized per ref and
are not interrupted during publication. A manual branch run builds artifacts
without publishing; a `v*` tag run can publish after the gates pass. Publishing
an existing Release must fail instead of replacing its assets. Investigate any
partial or failed publication before choosing the owner's explicit recovery
action; never solve it by force-updating an existing tag.

## Linux static build and runtime gates

The v0.0.1 GNU Linux executables required glibc symbols through 2.34, causing
loader errors on older hosts. From v0.0.2, build Linux x86_64 and aarch64 with
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` respectively, on native
Ubuntu runners with `musl-tools`. Keep the platform asset names unchanged.
`ring`'s C/assembly is compiled with the musl C toolchain; linking with a GNU C
toolchain is insufficient. Third-party dependencies and the Rust 1.88 MSRV remain
unchanged.

For a native Linux build (set `ARCH` to `aarch64` on arm64):

```sh
ARCH=x86_64
TARGET="$ARCH-unknown-linux-musl"
rustup target add "$TARGET"
CC=musl-gcc RUSTFLAGS='-C target-feature=+crt-static -C linker=musl-gcc' \
  cargo +stable build --release --locked --target "$TARGET" --bins
python3 scripts/check-linux-artifacts.py --arch "$ARCH" \
  "target/$TARGET/release/lantao-server" "target/$TARGET/release/lantao-client"
python3 scripts/smoke-runtime.py --bin-dir "target/$TARGET/release" --expected-version 0.1.4
```

The ELF gate rejects `PT_INTERP`, `DT_NEEDED`, GLIBC version references, incorrect
architecture and malformed files; static PIE with no shared dependencies is
allowed. Its negative regression tests include GNU and dynamic musl interpreters.
Compilation alone is not a runtime compatibility result.

Each Linux release job then runs the built server and client inside
`python:3.11-slim-bullseye`, verifies glibc **2.31**, and exercises setup, both
invitation schemes, libc name resolution of `localhost` via `/etc/hosts`, forced
TCP/TLS and forced QUIC, a **262144-byte** echo and a response generated after
request EOF with the alternate carrier disabled. The container has no external
network during the smoke, so it does not exercise an external DNS server. This
checks older-glibc userspace on the runner's kernel; it does not validate every old kernel, DNS
configuration or Linux distribution. A normal native GNU build still depends on
its host libc.

Unix installers must probe candidate identity/version successfully before
replacement or setup. Broken installed binaries must trigger recovery instead of
reuse; explicit versions must match. `install.sh --mode both` validates both
candidates before installing either. `latest` in online GitHub mode resolves the stable tag before reuse;
lookup failure stops installation. Explicit tags permit upgrades and downgrades. Remote source fallback for a
pinned version must clone that tag and build `--locked`. Keep the focused
installer regressions in CI. The Windows release build also parses the PowerShell connector and tests its binary selection functions without starting a proxy or touching registry settings.

## Deployment sources and release contents

All current installation defaults, asset downloads, raw script URLs and the
static command generator select `Jeromeliaya/Lantao`. The standalone entry point
is `lantao.sh`; the larger bootstrap and platform scripts are under `scripts/`.
Repository overrides are available through `repo=owner/repo` on `lantao.sh`, or
`--repo owner/repo` / `LANTAO_REPO` on the appropriate scripts.

Desktop archives are named `lantao-proxy-<platform>.tar.gz` or `.zip` and contain
`lantao-client`, `lantao-server` (with `.exe` on Windows), deployment helpers,
English and Chinese READMEs, attribution and documentation. The Android archive is
`lantao-proxy-android-jni.tar.gz` with `liblantao_android.so` for both ABIs,
`LantaoProxy.kt`, consumer rules, attribution and integration/migration docs.
Archives carry the vendored Quinn license notices. `SHA256SUMS` covers each
published archive. Android's native libraries retain 16 KiB page alignment.

## Remote publication procedure

1. Inspect the authenticated account and repository permissions. Rename the
   selected `Jeromeliaya/otter-proxy` repository to `Lantao` only if it still names
   the intended repository and the desired destination is available. Verify the
   returned repository identity; an unauthenticated 404 is not an ownership check.
2. Add or verify the dedicated `lantao` remote and inspect both its URLs. Fetch
   its current main and tags immediately before publication. Require remote main
   to be an ancestor of the reviewed commit. If new target commits exist,
   preserve and reconcile them before publishing.
3. Verify the proposed tag is absent remotely and locally, all version metadata
   matches it, and the release commit contains the reviewed changes, bilingual
   notes and validation record. Preserve all existing tags and Release assets,
   including `v0.0.3`.
   Never force-push, overwrite a tag or replace target history.
4. Push the reviewed main update, then dispatch a manual Release build of that
   commit without publishing. Require all hosted functional validation, installer
   and native Linux runtime gates to pass. Run and review both formal performance
   orders on that commit. Stable tags additionally require performance acceptance;
   an explicitly authorized opt-in RC can disclose unresolved performance risks
   without claiming stable acceptance. Recheck remote ancestry and tag absence,
   then push a new tag
   resolving to the reviewed commit. Preserve the separate hardening commit and
   all upstream commits. Do not push to the old `origin` by accident.
5. Inspect hosted CI and the complete release workflow. Forks can require the
   owner to enable Actions. Confirm runner/action availability and permission for
   the publication job rather than assuming the tag created a Release.
6. Verify the Release tag and source commit, expected archive list and
   `SHA256SUMS`; download and inspect assets. Smoke-test a compatible platform's
   published binaries and verify Android ELF page alignment. Report any platform
   that could not actually be executed.

## Validation history

Before the Lantao rename, the integrated target-main checkout passed stable
formatting, workspace/all-targets check, Clippy (`-D warnings`), workspace tests,
Quinn regression tests, the Rust 1.87.0 workspace check and 35 smoke checks.
That run included 17 Android unit tests, 188 core unit tests, 22 E2E tests,
38 vendored assembler/range-set tests and 6 wire v3 fixtures. Both workflow files
also passed `actionlint`. These results apply to the reviewed hardening commit
`8fd8b8b4c989fad104e4a17407af589b505d7bbc`.

The Lantao 0.0.1 checkout then passed the complete stable formatting, locked
workspace/all-targets check, Clippy (`-D warnings`), workspace tests, focused
Quinn regression command and Rust 1.87.0 workspace/all-targets check. Results:
**18 Android, 189 core, 22 E2E, 38 Quinn assembler/range-set and 6 wire v3 tests**
passed, including both URI schemes. The deployment/CLI smoke script passed
**36 checks**; version/tag checks and `actionlint` passed. The lockfile review
confirmed that every third-party dependency remained unchanged.

### Corrective 0.0.2 local validation

The corrective checkout passed the same **273 Rust tests**, stable formatting,
locked workspace/all-targets check, Clippy and Rust 1.87.0 check, plus **36**
deployment/CLI smoke checks. Both Linux architectures passed static ELF checks and
setup/import, forced TCP/TLS and QUIC echo plus response-after-EOF checks locally
(arm64 native; x86_64 through QEMU). These local builds used an isolated Zig musl
C toolchain; the hosted jobs use native `musl-gcc` and remain required.

The new ELF gate's **6** regression tests pass, and all four v0.0.1 GNU Linux
executables were rejected for `PT_INTERP`. Version consistency, Python/Bash
syntax, documentation links and `actionlint` pass. The isolated installer suite
contains **28** cases. This agent host denied execution of its temporary mocked
`id`/`uname` commands, including an approved retry; do not report a complete local
pass. Require the complete hosted suite and both glibc 2.31 runtime gates before
creating the corrective release tag.

On 2026-12-10 the authenticated owner renamed the GitHub repository to
`Jeromeliaya/Lantao`; its repository ID remained `1487308501`. The main history
was preserved and Actions was enabled. Hosted builds and release artifact
verification are separate publication steps: local Linux results do not establish
that a Release exists or verify historical upstream binaries.

The corrective v0.0.2 release was subsequently published at commit
`dcb360757c3d32cc835a443dbf567620430c1d1e` after successful
[non-publishing preflight](https://github.com/Jeromeliaya/Lantao/actions/runs/48532221459)
and [tag release](https://github.com/Jeromeliaya/Lantao/actions/runs/48533446162).
All six downloaded archives matched SHA256SUMS and Release API digests. Both Linux
architectures passed static ELF checks and forced TCP/QUIC runtime checks (arm64
native, x86_64 through QEMU); installer recovery preserved existing configuration.
These are v0.0.2 records, not evidence for later release commits.

### Performance iteration 0.0.3

The iteration adds admission refusal/recovery coverage for client/server limits,
both forced carriers and direct/resumable modes. Short-session churn exposed a
retirement race: enqueueing CLOSE before cancelling Peer did not guarantee a final
ACK or graceful QUIC shutdown. Carrier retirement now waits within a bounded
deadline; a real loopback regression completes 96 resumable sessions per carrier
under an eight-session server budget. Keep the standalone FIN-ACK ordering test
and churn test when changing lifecycle code.

The manual [performance comparison](../.github/workflows/performance.yml) must run
on the exact reviewed candidate commit before tagging. It compares the official
v0.0.2 musl baseline against the candidate musl build in direct and resumable modes,
with isolated clean/delay/loss scenarios and retained raw measurements. Review
throughput, latency, CPU and sampled RSS together; a successful workflow only
establishes that the workload completed, not that every metric improved. See
[performance methodology and runtime limits](performance.md).

The first integrated candidate (`6743dbb`) passed **289 Rust tests** (18 Android,
202 core, 25 E2E, 38 assembler/range-set and 6 wire v3), stable formatting, Clippy
with warnings denied, Rust 1.87.0 workspace/all-targets and **36** CLI/deployment
smoke checks. Its [non-publishing Release preflight](https://github.com/Jeromeliaya/Lantao/actions/runs/48776996014)
passed the 38-case installer suite, both Windows PowerShell checks and all platform
build/runtime jobs. Its [performance run](https://github.com/Jeromeliaya/Lantao/actions/runs/48777000620)
failed with client admission exhaustion in loss/resumable/TCP. These are historical
candidate results; they do not authorize tagging a later repair commit.

The repair separates graceful EOF completion from early local disconnects and adds
terminal-error lifecycle regressions. Measurement reports retain failure counts and
partial results; the original echo-close workload remains a separate impaired-network
regression. For the final reviewed commit, repeat the complete comparison with
`reverse_order` both false and true, inspect per-run ranges and retained counters,
and rerun the non-publishing Release preflight. Only the exact repaired commit's
successful hosted gates and reviewed results permit its release tag. Local mocked
installer execution remains unavailable on this host and must not be retried.

The terminal-error repair passed **305 Rust tests** (18 Android, 217 core, 26 E2E,
38 assembler/range-set and 6 wire v3), stable formatting, locked workspace/all-targets
check, Clippy with warnings denied and the Rust 1.87.0 workspace/all-targets check.
The CLI/deployment smoke passed **36 checks**, the benchmark evidence/completion
suite passed **10 tests**, and the Linux artifact gate passed **6 tests**. These
local results include bounded early-response draining, no-carrier cleanup and both
normal/aborted resumable churn; they still require exact-commit hosted confirmation.

At `e0bb0f3`, the [non-publishing Release preflight](https://github.com/Jeromeliaya/Lantao/actions/runs/48787839421)
passed all validation and platform jobs. Both the [normal-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48787844625)
and [reverse-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48787849799)
performance runs passed all graceful cases but each failed one extra echo-close case
with client admission exhaustion. A deterministic test then reproduced a completed
Peer retaining its reservation throughout normal carrier shutdown. The follow-up
repair keeps the same bounded terminal transport drain while releasing its session
owners first. It passed **308 Rust tests** (18 Android, 219 core, 27 E2E, 38 assembler/
range-set and 6 wire v3), stable formatting, locked workspace/all-targets, Clippy,
Rust 1.87.0, **36** CLI smoke checks, **10** benchmark and **6** ELF tests. The added
ordinary-close E2E uses four concurrent workers without inter-request credit barriers.
These local results still require new successful hosted gates on that exact repair
commit before tagging.

The later pool-load repair separated logical requests from physical terminal drains.
Its exact-commit hosted jobs completed, but full dual-order metric review still
withheld tagging for a repeated loss/resumable/TCP tail difference. The subsequent
idle-writer coalescing repair passed **314 Rust tests** (18 Android, 225 core,
27 E2E, 38 assembler/range-set and 6 wire v3), stable formatting, locked workspace/
all-targets check, Clippy with warnings denied, Rust 1.87.0, **36** CLI smoke checks,
**14** benchmark and **6** ELF tests. Its deterministic test first reproduced a
single-frame write despite four records already queued after an idle receive,
then passed with the bounded refill. Independent review found no correctness
blocker. These are local correctness results, not proof of improved network
performance; the final repaired commit still needs new non-publishing Release
and complete normal/reverse performance gates with every metric reviewed.

At `9421c3f`, the [non-publishing Release build](https://github.com/Jeromeliaya/Lantao/actions/runs/48816962240)
and both [normal](https://github.com/Jeromeliaya/Lantao/actions/runs/48816966893) /
[reverse](https://github.com/Jeromeliaya/Lantao/actions/runs/48816971930) full formal
comparisons succeeded. Substantive metric review still withheld tagging for
clean/direct/QUIC throughput (-20.8%/-11.6%) and loss/direct/TCP completion P95.
The [fixed-binary direct diagnostic](https://github.com/Jeromeliaya/Lantao/actions/runs/48823814090)
and [target-only Echo NODELAY discriminator](https://github.com/Jeromeliaya/Lantao/actions/runs/48829247757)
retained the full workload and did not grant admission. The latter established
specific target-side Nagle/delayed-ACK holds while also retaining unexplained
input waits and incomplete capture suffixes. See the methodology for its limits.

The benchmark-only fixture correction enables TCP_NODELAY on each accepted target
socket for both builds and labels every report `target-tcp-nodelay-v1`. It leaves
runtime code, shared smoke Echo, request sockets, budgets and sample counts alone.
A real TCP regression first observed the original target option as zero, then
passed after the correction while preserving exact echoes, response-after-EOF and
client defaults. All **16** benchmark tests, version consistency and diff checks
passed; option-setting failure and failed-report fixture identity are covered.
The Rust sources and lockfile are unchanged from the accepted 314-test runtime,
so those local Rust/native checks are retained rather than claimed as rerun.
This new final commit still requires its own three successful hosted gates and
substantive full-matrix metric approval. Preserve both earlier formal orders and
all diagnostic evidence; a changed fixture by itself is not performance admission.

The fixture-corrected `ebb62f6` passed its non-publishing Release build and both
formal performance orders. Substantive review still withheld tagging for
loss/resumable/TCP echo and completion tails. A separately frozen 28-case mux/TLS
diagnostic retained every request, bulk transfer and response-after-EOF trailer.
Its remote run failed in the capture checker, whose assumed 31-byte trailer did
not match the source-defined 33 bytes; the downloaded workloads and the original
failure remain preserved. Offline payload and TCP-lifecycle reconciliation is
separate evidence and does not turn that workflow into a successful release gate.

A follow-up regression reproduced the receive-side carrier CLOSE path dropping
its transport immediately, including a real TCP connection reset when terminal
bytes remained unread. Received CLOSE now starts the same transport-only shutdown
and receive drain used after locally sent CLOSE, with the existing 250 ms total
timeout on the supported cooperative transports. The carrier promptly releases
its Peer and logical pool load; a still-live resumable Peer is not cancelled, and
subsequent transport bytes are discarded without interpreting or delivering more
protocol frames. EOF and ERROR retain their existing handling. This bounds each
drain's retention time, not global concurrent transport memory.

The receive-side repair passed **320 Rust tests** (18 Android, 231 core, 27 E2E,
38 assembler/range-set and 6 wire v3), stable formatting, locked workspace/all-targets
check, Clippy with warnings denied, the focused Quinn command and the Rust 1.87.0
workspace/all-targets check. The three initial incoming-CLOSE regressions failed
before the production fix; all six final regressions passed, including gated
post-shutdown DATA, continued delivery over another carrier, prompt reservation
release, pending shutdown, continuous tail traffic and real TCP half-close.
Independent review found no correctness blocker. These results establish the
lifecycle repair; they neither assign every diagnostic TLS reset to this branch
nor explain the prior formal mux P95 difference. The exact new commit still needs
its own three formal hosted gates and substantive performance approval before tag
creation.

A separate concurrency regression exposed acceptance/enqueue ordering across
retained delivery operations: one carrier can accept prefix A and pause before
queueing it, while another replays A and queues its contiguous suffix B first.
The real local writer then emits BA instead of AB. Source review finds this
boundary in both v0.0.2 and the candidate, with overlapping carrier migration
providing a conditional honest replay path; the deterministic test exercises the
Peer API and local writer rather than a complete two-carrier wire exchange.

A private delivery-order mutex now spans acceptance through enqueue completion.
The receiver mutex is still released before queue waits so that the local writer
can report progress. The identical adjacent-budget regression first failed on the
unchanged delivery method and then passed after serialization. Additional full
queue tests cover actual writer progress, complete byte order and cancellation of
the delivery owner and waiter. The guarantee covers retained operations before
destructive cancellation; it does not claim arbitrary dropped-future safety.
The delivery repair passed **323 Rust tests** (18 Android, 234 core, 27 E2E,
38 assembler/range-set and 6 wire v3), all three focused regressions, stable
formatting, locked workspace/all-targets check, Clippy with warnings denied, the
focused Quinn command and the Rust 1.87.0 workspace/all-targets check. Independent
review found no correctness blocker. This correctness repair does not establish
the cause of the previous TCP echo tails or the separate direct QUIC CPU increase.
A new exact-commit non-publishing Release build and both complete performance
orders still require substantive metric review before tagging.

### Connection management 0.0.4 local validation

The versioned checkout passed 329 Rust tests (18 Android, 240 core, 27 E2E,
38 Quinn and 6 wire v3), 27 Python tests and 36 CLI checks. Formatting, stable
workspace checks, Clippy with warnings denied, the focused Quinn tests, Rust
1.87.0, actionlint and bilingual notes validation passed. The local 0.0.4
binaries passed 262144-byte echo and response-after-EOF checks with TCP and
QUIC forced separately. Only the two workspace versions changed in Cargo.lock.
Installer recovery, both native Linux compatibility checks and both hosted
performance orders against v0.0.3 remain required before tagging.

### Local admission feedback 0.0.5 candidate validation

The versioned checkout passed 335 Rust tests (18 Android, 246 core, 27 E2E,
38 Quinn assembler/range-set and 6 wire v3), 27 Python tests and 36 CLI/deployment
checks. Stable formatting and Clippy with warnings denied, Rust 1.87.0
workspace/all-targets checking, actionlint and bilingual version metadata checks
passed. Native ARM64 development binaries passed forced TCP and QUIC 262144-byte
echo, localhost resolution and response-after-EOF checks. Only the two workspace
package versions changed in Cargo.lock; third-party dependencies are unchanged.
The existing client-budget E2E now requires the explicit SOCKS failure reply;
server-budget refusal still retains its remote-failure assertion.

Before versioning, isolated candidate checks exercised eight single-credit
HTTP/SOCKS scenarios, eight contention scenarios with eight requests each,
HTTP response write/flush errors and cancellation, and plain HTTP rewriting/body
preservation. These local checks do not establish WAN performance or all-platform
runtime compatibility. Exact-commit hosted CI, the non-publishing Release build,
installer recovery, both native Linux portability/runtime gates and both formal
performance orders against v0.0.4 remained required before tagging that candidate. No general
speedup is claimed; the user-facing benefit is an explicit local admission error.

### Opt-in 0.0.5-rc.1 local validation

The RC checkout separately passed the same 335 Rust tests, focused Quinn tests,
stable formatting/check/Clippy, MSRV 1.87.0, 32 Python tests (including four
publication-channel tests), 36 CLI/deployment checks and forced TCP/QUIC native
ARM64 runtime smoke. Version/tag checks and actionlint passed. The runtime and
formal performance drivers are unchanged from candidate commit `0f77d348`.
This local result does not replace same-commit hosted CI, non-publishing release
builds or review of both formal performance orders. The RC is opt-in only;
unresolved performance evidence must remain disclosed and does not satisfy
stable acceptance.
