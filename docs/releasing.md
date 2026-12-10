# Release preparation

The selected GitHub destination is
[`Jeromeliaya/otter-proxy`](https://github.com/Jeromeliaya/otter-proxy.git).
The local `main` includes that repository's main history through
`98250f894ecb54639f399000a13a01e06f679ec0`, preserving its existing commits.
The checkout's `origin` still points to
`https://github.com/famintt/otter-proxy.git`; fetching the selected destination
by URL did not replace it. Keep this distinction until a remote change is
explicitly authorized, and never infer publishing permission from `origin`.

Preparation and commits remain local. The root Rust package, Android Rust package
and Android Gradle metadata currently use `0.2.7`. A read-only remote check on
2026-12-10 found no `v0.2.7` tag at the selected destination; this is an observation,
not a version choice or a tag reservation. Confirm the release version/tag and
explicit permission to push and create a Release before any publication action.
Validation must not push commits or tags, or create a Release.

## Required local validation

Run from the repository root with stable Rust and Rust 1.87.0 installed:

```sh
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --all-targets
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p otter-proxy --test quinn_assembler 'assembler::test::'
cargo +1.87.0 check --locked --workspace --all-targets
bash scripts/smoke-test.sh
```

The smoke test needs Python 3 and Bash, builds the CLI binaries offline from the
resolved dependencies, and exercises setup, import, rename, menus and uninstall
guards under an isolated temporary directory. `CARGO_TARGET_DIR` is respected.

The local Linux checkout, based on the selected destination's main at
`98250f894ecb54639f399000a13a01e06f679ec0` with the local hardening applied,
passed this complete sequence: stable formatting,
workspace check, Clippy with warnings denied, all workspace tests, the explicit
Quinn assembler regression test, the Rust 1.87.0 workspace check and the smoke
test. The test run included 17 Android unit tests, 188 core unit tests, 22 E2E
tests, 38 vendored assembler/range-set tests and 6 wire v3 fixtures; all passed.
The smoke script reported 35 passing checks. `actionlint` also passed for both
workflow files. These are local results, not hosted cross-platform builds or
release artifact validation.

Use the committed lockfile. If validation requires a dependency update, review
and include the resulting lockfile before repeating all affected checks.

The Quinn integration test imports the actual vendored assembler and its
BTree-backed range set. This executes the upstream and local assembler tests,
including mixed-size coalescing, discarding already-read data, 8/16 MiB receive
windows with alternating packet loss, duplicate/overlap floods and rejecting
malicious tiny gaps. The vendored crate is not a workspace member, so
`cargo test -p quinn-proto` cannot run these tests from the root workspace.
This focused test does not execute the entire upstream Quinn test suite.

## CI gates

[CI](../.github/workflows/ci.yml) runs on branch pushes and pull requests and is
also callable with `workflow_call`. Stable validation checks formatting,
workspace targets, Clippy with warnings denied, workspace tests, the explicit
Quinn assembler regressions and the CLI/deployment script smoke test. A separate
job checks all workspace targets on the
Rust 1.87.0 minimum supported version. Both validation jobs have read-only
repository permissions, no persisted checkout credentials and bounded runtimes.

[Release](../.github/workflows/release.yml) calls that local reusable workflow
before building. A relative workflow reference and the default checkouts keep
validation and builds on the same triggering commit, rather than accepting a
successful run on another branch or revision. The existing Linux x86_64/aarch64,
macOS x86_64/aarch64, Windows x86_64 and Android arm64-v8a/x86_64 build matrix is
retained. Release publication requires all validations and builds to succeed;
only the publication job receives `contents: write`.

PR and branch validation cancels superseded runs. Tag/release runs are serialized
per ref and are not interrupted during publication. A manual branch run builds
artifacts without creating a Release; a `v*` tag run (including a manual run on
that tag) can publish once all gates pass. Do not dispatch it against a tag until
publication is authorized.

## Deployment download sources

The selected publication destination does not automatically change deployment
URLs. The target-main additions are preserved: `docs/index.html` still loads
scripts from `goldsonhwy/otter-proxy`, and `otter.sh` defaults its binary download
repository to `virgo699/otter-proxy`. The existing remote bootstrap/server scripts
also retain upstream defaults. To deploy this release after it is published, fetch
the script from the selected destination and explicitly pass
`repo=Jeromeliaya/otter-proxy` to `otter.sh`, or
`--repo Jeromeliaya/otter-proxy` to the scripts under `scripts/` (which also support
`OTTER_REPO`). Review the resulting URLs; the existing static page alone does not
select this release's source or binaries.

## Checklist before any remote action

- Verify the destination remains `Jeromeliaya/otter-proxy` and inspect the remote's
  push URL. Use a separately named remote or the exact confirmed URL; the current
  `origin` is still `famintt/otter-proxy` and must not be changed without explicit
  authorization.
- Choose the release version and `v<version>` tag. Verify the root package,
  Android Rust package, Android version metadata and release notes agree.
- Review the final diff, wire v3 compatibility evidence and local validation
  results, and ensure the intended release commit contains all changes.
- Confirm permission to push that commit and create its tag in the selected
  repository. Ensure Actions can run and the publication job can obtain
  `contents: write`; configure repository branch/tag protections and required CI
  checks according to the owner's policy.
- Confirm the selected GitHub runner labels and action versions are available
  in the destination repository. Linux/Windows/macOS/Android builds still require
  a successful hosted run; local Linux checks alone do not establish these.
- Immediately before publication, fetch the destination's current main and tags
  again. Require its main to be an ancestor of the reviewed commit and require
  the chosen new tag to be absent. If either check fails, stop and reconcile the
  changes; never force-push, replace an existing tag, or overwrite target history.
- After authorization, push only to the confirmed repository and use a tag that
  resolves to the reviewed commit. Inspect the complete release workflow before
  treating artifacts as published and verified.
- Verify archives contain the expected binaries/JNI libraries and docs, check
  `SHA256SUMS`, and smoke-test the selected platform artifacts. Android's build
  retains its existing 16 KiB page alignment requirement.

The current publication script replaces assets with matching names on an
existing Release (`--clobber`). Confirm that updating an existing tag's Release
is intended before rerunning publication. CI enforces source/test prerequisites;
it does not establish repository ownership, authorize a release, validate every
runtime platform, or make a cryptographic provenance claim.
