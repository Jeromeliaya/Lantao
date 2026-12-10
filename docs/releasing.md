# Releasing Lantao

The maintained project is **Lantao**, with its first application release
**0.0.1** and tag **v0.0.1**, at
[Jeromeliaya/Lantao](https://github.com/Jeromeliaya/Lantao).
The owner selected this name/version and authorized repository renaming, pushing
the reviewed commits, creating the tag and publishing the Release. This replaces
the earlier 0.2.7 release proposal.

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

## Required local validation

Run from the repository root with stable Rust, Rust 1.87.0, Bash and Python 3.11+
installed:

```sh
python3 scripts/check-release-version.py
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --all-targets
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p lantao-proxy --test quinn_assembler 'assembler::test::'
cargo +1.87.0 check --locked --workspace --all-targets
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

## CI and publication gates

[CI](../.github/workflows/ci.yml) runs on branch pushes and pull requests and is
callable with `workflow_call`. It checks version metadata, formatting, workspace
targets, Clippy with warnings denied, workspace tests, Quinn regressions and the
CLI/deployment smoke test. A separate job checks all workspace targets with the
Rust 1.87.0 minimum supported version. Both validation jobs use read-only
repository permissions, no persisted checkout credentials and bounded runtimes.

[Release](../.github/workflows/release.yml) calls CI on the same triggering commit
before building. It retains Linux x86_64/aarch64, macOS x86_64/aarch64, Windows
x86_64 and Android arm64-v8a/x86_64 builds. Publication requires all validations
and builds to succeed; only the publication job receives `contents: write`.

Branch validation cancels superseded runs. Tag runs are serialized per ref and
are not interrupted during publication. A manual branch run builds artifacts
without publishing; a `v*` tag run can publish after the gates pass. Publishing
an existing Release must fail instead of replacing its assets. Investigate any
partial or failed publication before choosing the owner's explicit recovery
action; never solve it by force-updating an existing tag.

## Deployment sources and release contents

All current installation defaults, asset downloads, raw script URLs and the
static command generator select `Jeromeliaya/Lantao`. The standalone entry point
is `lantao.sh`; the larger bootstrap and platform scripts are under `scripts/`.
Repository overrides are available through `repo=owner/repo` on `lantao.sh`, or
`--repo owner/repo` / `LANTAO_REPO` on the appropriate scripts.

Desktop archives are named `lantao-proxy-<platform>.tar.gz` or `.zip` and contain
`lantao-client`, `lantao-server` (with `.exe` on Windows), deployment helpers,
README, attribution and documentation. The Android archive is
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
3. Verify `v0.0.1` is absent remotely and locally, all version metadata is 0.0.1,
   and the release commit contains the reviewed changes and validation record.
   Never force-push, overwrite a tag or replace target history.
4. Push the reviewed main update and a new tag resolving to that exact commit.
   Preserve the separate hardening commit and all upstream commits. Do not push
   to the old `origin` by accident.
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

On 2026-12-10 the authenticated owner renamed the GitHub repository to
`Jeromeliaya/Lantao`; its repository ID remained `1487308501`. The main history
was preserved and Actions was enabled. Hosted builds and release artifact
verification are separate publication steps: local Linux results do not establish
that a Release exists or verify historical upstream binaries.
