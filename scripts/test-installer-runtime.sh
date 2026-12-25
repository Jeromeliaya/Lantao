#!/usr/bin/env bash
# Offline installer regressions: no Rust build, network, root writes, or real services.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/lantao-installer-test.XXXXXX")"
case "$TEST_ROOT" in /*/lantao-installer-test.*) ;; *) exit 1 ;; esac
cleanup() {
    local status="$?"
    if [ "$status" -ne 0 ] && [ -n "${CASE:-}" ] && [ -f "$CASE/output" ]; then
        printf 'Installer output for failed case %s:\n' "${CASE##*/}" >&2
        cat "$CASE/output" >&2
    fi
    rm -rf "${TEST_ROOT:?}"
}
trap cleanup EXIT
BASH_BIN="$(command -v bash)"
REAL_MV="$(command -v mv)"
REAL_RM="$(command -v rm)"
TOOLS="$TEST_ROOT/tools"
mkdir -p "$TOOLS" "$TEST_ROOT/fixtures" "$TEST_ROOT/remote/scripts/lib"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
# Restrict PATH so host cargo, service managers, and network tools cannot leak in.
for tool in bash dirname basename awk install find head mktemp chmod cp sha256sum tr sed grep cat mkdir cmp sleep; do
    resolved="$(command -v "$tool")" || fail "missing test dependency: $tool"
    ln -s "$resolved" "$TOOLS/$tool"
done
cp "$SCRIPT_DIR/bootstrap.sh" "$TEST_ROOT/remote/scripts/bootstrap.sh"
cp "$SCRIPT_DIR/install.sh" "$TEST_ROOT/remote/scripts/install.sh"
cp "$SCRIPT_DIR/deploy-server.sh" "$TEST_ROOT/remote/scripts/deploy-server.sh"
cp "$SCRIPT_DIR/lib/server-common.sh" "$TEST_ROOT/remote/scripts/lib/server-common.sh"
cp "$SCRIPT_DIR/lantao-server.service" "$TEST_ROOT/remote/scripts/lantao-server.service"

write_binary() {
    local target="$1" identity="$2" version="$3" mode="${4:-good}"
    {
        printf '#!/usr/bin/env bash\nIDENTITY=%q\nBINARY_VERSION=%q\nBINARY_MODE=%q\n' "$identity" "$version" "$mode"
        cat <<'FIXTURE'
set -eu
printf '%s %s\n' "$0" "$*" >> "$TEST_EVENTS"
if [ "${1:-}" = --version ]; then
    if [ "$BINARY_MODE" = broken ]; then
        printf "error while loading shared libraries: GLIBC_2.39 not found\n" >&2
        exit 127
    fi
    printf '%s %s\n' "$IDENTITY" "$BINARY_VERSION"
    exit 0
fi
case "${1:-}" in
    setup)
        [ "${TEST_SETUP_FAIL:-0}" -eq 0 ] || exit 42
        shift
        directory=""
        while [ "$#" -gt 0 ]; do
            case "$1" in --dir) directory="$2"; shift 2 ;; *) shift ;; esac
        done
        [ -n "$directory" ] || exit 2
        mkdir -p "$directory"
        printf 'listen_tcp = "0.0.0.0:443"\n' > "$directory/server.toml"
        printf '{"server":"203.0.113.10:443"}\n' > "$directory/invitation.json"
        ;;
    import)
        shift
        output=""
        while [ "$#" -gt 0 ]; do
            case "$1" in --output) output="$2"; shift 2 ;; *) shift ;; esac
        done
        mkdir -p "$(dirname "$output")"
        printf 'socks_listen = "127.0.0.1:1080"\n' > "$output"
        ;;
    link) printf 'lantao://fixture\n' ;;
    *) exit 2 ;;
esac
FIXTURE
    } > "$target"
    chmod +x "$target"
}
for kind in good bad-server bad-client wrong-server stale; do
    fixture="$TEST_ROOT/fixtures/$kind"
    mkdir -p "$fixture"
    write_binary "$fixture/lantao-server" lantao-server 0.0.2
    write_binary "$fixture/lantao-client" lantao-client 0.0.2
    case "$kind" in
        bad-server) write_binary "$fixture/lantao-server" lantao-server 0.0.2 broken ;;
        bad-client) write_binary "$fixture/lantao-client" lantao-client 0.0.2 broken ;;
        wrong-server) write_binary "$fixture/lantao-server" lantao-client 0.0.2 ;;
        stale) write_binary "$fixture/lantao-server" lantao-server 0.0.1 ;;
    esac
done

cat > "$TOOLS/uname" <<'FAKE'
#!/usr/bin/env bash
case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 1 ;; esac
FAKE
cat > "$TOOLS/id" <<'FAKE'
#!/usr/bin/env bash
echo 0
FAKE
cat > "$TOOLS/curl" <<'FAKE'
#!/usr/bin/env bash
set -eu
url="" output=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) output="$2"; shift 2 ;;
        --max-time|--connect-timeout) shift 2 ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
printf 'curl %s\n' "$url" >> "$TEST_EVENTS"
case "$url" in
    https://api.ipify.org) printf '203.0.113.10'; exit 0 ;;
    */releases/latest)
        [ "${TEST_LATEST_FAIL:-0}" -eq 0 ] || exit 22
        printf '{"tag_name":"%s"}\n' "${TEST_LATEST_TAG:-v0.0.2}"; exit 0 ;;
    */SHA256SUMS)
        checksum="$(printf 'fixture archive\n' | sha256sum)"
        printf '%s  %s\n' "${checksum%% *}" "$TEST_ASSET" > "$output"
        ;;
    */lantao-proxy-*.tar.gz)
        [ "${TEST_DOWNLOAD_FAIL:-0}" -eq 0 ] || exit 22
        printf 'fixture archive\n' > "$output"
        ;;
    *) printf 'unexpected network request: %s\n' "$url" >&2; exit 90 ;;
esac
FAKE
cat > "$TOOLS/tar" <<'FAKE'
#!/usr/bin/env bash
set -eu
printf 'tar %s\n' "$*" >> "$TEST_EVENTS"
[ "${TEST_TAR_FAIL:-0}" -eq 0 ] || exit 2
destination=""
while [ "$#" -gt 0 ]; do
    case "$1" in -C) destination="$2"; shift 2 ;; *) shift ;; esac
done
[ -n "$destination" ] || exit 2
mkdir -p "$destination/${TEST_ASSET%.tar.gz}"
cp -p "$TEST_FIXTURE/"* "$destination/${TEST_ASSET%.tar.gz}/"
FAKE
cat > "$TOOLS/systemctl" <<'FAKE'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$TEST_EVENTS"
case "${1:-}" in
    cat) printf 'ExecStart=/fixture/lantao-server run --config %s/server.toml\n' "$TEST_CONFIG" ;;
    is-active) echo active ;;
    is-enabled) echo enabled ;;
    list-unit-files) : ;;
    *) exit 0 ;;
esac
FAKE
cat > "$TOOLS/mv" <<'FAKE'
#!/usr/bin/env bash
set -eu
args=("$@")
if [ "${TEST_RENAME_FAIL:-0}" -eq 1 ] && [ "${args[${#args[@]}-1]}" = "$TEST_PREFIX/bin/lantao-client" ]; then
    case "${args[${#args[@]}-2]}" in */old-*) ;; *) exit 73 ;; esac
fi
exec "$TEST_REAL_MV" "$@"
FAKE
cat > "$TOOLS/rm" <<'FAKE'
#!/usr/bin/env bash
set -eu
printf 'rm %s\n' "$*" >> "$TEST_EVENTS"
for argument in "$@"; do
    case "$argument" in
        /etc/systemd/system/lantao-*.service)
            printf 'refusing unexpected default service-unit path: %s\n' "$argument" >&2
            exit 93
            ;;
    esac
done
exec "$TEST_REAL_RM" "$@"
FAKE
cat > "$TOOLS/git" <<'FAKE'
#!/usr/bin/env bash
set -eu
printf 'git %s\n' "$*" >> "$TEST_EVENTS"
[ "${TEST_BUILD:-0}" -eq 1 ] || exit 91
for destination in "$@"; do :; done
mkdir -p "$destination"
printf '[workspace]\n' > "$destination/Cargo.toml"
FAKE
# cargo is deliberately absent by default, so PATH fallback is tested even on CI.
cat > "$TEST_ROOT/fake-cargo" <<'FAKE'
#!/usr/bin/env bash
set -eu
printf 'cargo %s\n' "$*" >> "$TEST_EVENTS"
[ "${TEST_BUILD:-0}" -eq 1 ] || exit 91
mkdir -p target/release
cp -p "$TEST_FIXTURE/"* target/release/
FAKE
for tool in uname id curl tar systemctl mv rm git; do chmod +x "$TOOLS/$tool"; done
chmod +x "$TEST_ROOT/fake-cargo"
export TEST_REAL_MV="$REAL_MV" TEST_REAL_RM="$REAL_RM" TEST_ASSET=lantao-proxy-linux-x86_64.tar.gz
export PATH="$TOOLS" LANTAO_REPO= LANTAO_VERSION=latest LANTAO_RELEASE_URL=
export LANTAO_OFFLINE=1 LANTAO_MENU_TTY=-
unset tgtoken tgchat tgid repo ltv inv withclient purge notune || true

CASE_COUNT=0
new_case() {
    CASE_COUNT=$((CASE_COUNT + 1))
    CASE="$TEST_ROOT/$1"
    mkdir -p "$CASE/tmp" "$CASE/home" "$CASE/prefix/bin"
    export TEST_EVENTS="$CASE/events" TEST_PREFIX="$CASE/prefix" TEST_CONFIG="$CASE/config"
    export TEST_FIXTURE="$TEST_ROOT/fixtures/good" TMPDIR="$CASE/tmp" HOME="$CASE/home"
    export LANTAO_PREFIX="$TEST_PREFIX" LANTAO_CONFIG_DIR="$TEST_CONFIG" LANTAO_SYSTEMD_DIR="$CASE/units"
    export TEST_DOWNLOAD_FAIL=0 TEST_RENAME_FAIL=0 TEST_TAR_FAIL=0 TEST_SETUP_FAIL=0 TEST_BUILD=0 TEST_LATEST_FAIL=0 TEST_LATEST_TAG=v0.0.2
    : > "$TEST_EVENTS"
    rm -f "$TOOLS/cargo" "$TOOLS/lantao-server" "$TOOLS/lantao-client"
}
old_pair() {
    write_binary "$TEST_PREFIX/bin/lantao-server" lantao-server 0.0.1 "${1:-good}"
    write_binary "$TEST_PREFIX/bin/lantao-client" lantao-client 0.0.1
    cp "$TEST_PREFIX/bin/lantao-server" "$CASE/old-server"
    cp "$TEST_PREFIX/bin/lantao-client" "$CASE/old-client"
}
expect_failure() {
    if "$@" > "$CASE/output" 2>&1; then fail "command unexpectedly succeeded: $*"; fi
}
assert_old_pair() {
    cmp -s "$CASE/old-server" "$TEST_PREFIX/bin/lantao-server" || fail 'server was replaced on failure'
    cmp -s "$CASE/old-client" "$TEST_PREFIX/bin/lantao-client" || fail 'client was replaced on failure'
}
assert_no_setup_or_service() {
    if grep -Eq ' (setup|import)( |$)|systemctl (stop|restart|enable|daemon-reload)' "$TEST_EVENTS"; then
        fail 'failed candidate reached setup/import or changed a service'
    fi
    [ ! -e "$TEST_CONFIG" ] || fail 'failed candidate created configuration'
    [ ! -e "$LANTAO_SYSTEMD_DIR" ] || fail 'failed candidate wrote a unit'
}
bootstrap_server() {
    "$BASH_BIN" "$TEST_ROOT/remote/scripts/bootstrap.sh" server --prefix "$TEST_PREFIX" --dir "$TEST_CONFIG" \
        --no-systemd --no-tune --advertise 203.0.113.10 "$@"
}
deploy_server() {
    "$BASH_BIN" "$TEST_ROOT/remote/scripts/deploy-server.sh" --prefix "$TEST_PREFIX" --dir "$TEST_CONFIG" \
        --no-systemd --no-tune --advertise 203.0.113.10 "$@"
}

for script in bootstrap.sh install.sh deploy-server.sh; do "$BASH_BIN" -n "$SCRIPT_DIR/$script"; done
"$BASH_BIN" -n "$REPO_ROOT/lantao.sh"
printf 'PASS: installer shell syntax\n'

for kind in bad-server bad-client wrong-server stale; do
    new_case "both-$kind"
    old_pair
    export TEST_FIXTURE="$TEST_ROOT/fixtures/$kind"
    expect_failure "$BASH_BIN" "$SCRIPT_DIR/install.sh" --mode both --prefix "$TEST_PREFIX" --repo example/lantao --version v0.0.2
    assert_old_pair
    assert_no_setup_or_service
done
new_case both-rename-failure
old_pair
export TEST_RENAME_FAIL=1
expect_failure "$BASH_BIN" "$SCRIPT_DIR/install.sh" --mode both --prefix "$TEST_PREFIX" --repo example/lantao
assert_old_pair
printf 'PASS: install both validates every candidate and rolls back rename failure\n'
new_case both-success
old_pair broken
"$BASH_BIN" "$SCRIPT_DIR/install.sh" --mode both --prefix "$TEST_PREFIX" --repo example/lantao --version v0.0.2 > "$CASE/output" 2>&1
for binary in lantao-server lantao-client; do
    [ "$("$TEST_PREFIX/bin/$binary" --version)" = "$binary 0.0.2" ] || fail 'both install did not replace broken files'
done
assert_no_setup_or_service
printf 'PASS: install both replaces broken files with validated candidates\n'

for wrapper in bootstrap_server deploy_server; do
    new_case "$wrapper-recovery"
    old_pair broken
    "$wrapper" --repo example/lantao > "$CASE/output" 2>&1
    [ "$("$TEST_PREFIX/bin/lantao-server" --version)" = 'lantao-server 0.0.2' ] || fail 'broken old binary was reused'
    [ -f "$TEST_CONFIG/server.toml" ] || fail 'recovered server did not reach setup'
    grep -q 'lantao-.* --version' "$TEST_EVENTS" || fail 'candidate was not tested in a temporary directory'

    new_case "$wrapper-invalid"
    old_pair
    export TEST_FIXTURE="$TEST_ROOT/fixtures/bad-server"
    expect_failure "$wrapper" --repo example/lantao --version v0.0.2
    assert_old_pair
    assert_no_setup_or_service
done
printf 'PASS: both deployment wrappers recover broken old binaries and preserve them on candidate failure\n'

new_case bootstrap-version
old_pair
bootstrap_server --repo example/lantao --version v0.0.2 > "$CASE/output" 2>&1
grep -q '/releases/download/v0.0.2/' "$TEST_EVENTS" || fail 'explicit version did not trigger download'
new_case bootstrap-latest
old_pair
bootstrap_server --repo example/lantao > "$CASE/output" 2>&1
[ "$("$TEST_PREFIX/bin/lantao-server" --version)" = 'lantao-server 0.0.2' ] || fail 'latest reused an old binary'
grep -q '/releases/download/v0.0.2/' "$TEST_EVENTS" || fail 'latest did not pin download URL'
[ "$(grep -c '/releases/latest$' "$TEST_EVENTS")" -eq 1 ] || fail 'latest was queried more than once'
new_case bootstrap-same-version
old_pair
bootstrap_server --repo example/lantao --version v0.0.1 > "$CASE/output" 2>&1
if grep -q '^curl ' "$TEST_EVENTS"; then fail 'matching explicit version was not reused'; fi
new_case bootstrap-latest-current
write_binary "$TEST_PREFIX/bin/lantao-server" lantao-server 0.0.2
bootstrap_server --repo example/lantao > "$CASE/output" 2>&1
if grep -q '/releases/download/' "$TEST_EVENTS"; then fail 'current stable binary was downloaded again'; fi
new_case bootstrap-latest-unavailable
old_pair
export TEST_LATEST_FAIL=1
expect_failure bootstrap_server --repo example/lantao
assert_old_pair
assert_no_setup_or_service
new_case bootstrap-latest-invalid-tag
old_pair
export TEST_LATEST_TAG=not-a-version
expect_failure bootstrap_server --repo example/lantao
assert_old_pair
assert_no_setup_or_service
new_case bootstrap-downgrade
write_binary "$TEST_PREFIX/bin/lantao-server" lantao-server 9.0.0
bootstrap_server --repo example/lantao --version v0.0.2 > "$CASE/output" 2>&1
[ "$("$TEST_PREFIX/bin/lantao-server" --version)" = 'lantao-server 0.0.2' ] || fail 'explicit downgrade failed'
if grep -q '/releases/latest$' "$TEST_EVENTS"; then fail 'explicit downgrade queried latest'; fi
new_case direct-latest
old_pair
bootstrap_server --release-url https://fixture.invalid/release > "$CASE/output" 2>&1
[ "$("$TEST_PREFIX/bin/lantao-server" --version)" = 'lantao-server 0.0.2' ] || fail 'direct latest reused installed binary'
if grep -q '/releases/latest$' "$TEST_EVENTS"; then fail 'direct release URL queried unrelated metadata'; fi
new_case install-default-latest
old_pair
"$BASH_BIN" "$SCRIPT_DIR/install.sh" --mode both --prefix "$TEST_PREFIX" > "$CASE/output" 2>&1
grep -q 'api.github.com/repos/Jeromeliaya/Lantao/releases/latest' "$TEST_EVENTS" || fail 'default install did not resolve stable Release'
new_case install-latest-unavailable
old_pair
export TEST_LATEST_FAIL=1
expect_failure "$BASH_BIN" "$SCRIPT_DIR/install.sh" --mode both --prefix "$TEST_PREFIX"
assert_old_pair
assert_no_setup_or_service
new_case bootstrap-latest-stale-archive
old_pair
export TEST_FIXTURE="$TEST_ROOT/fixtures/stale"
expect_failure bootstrap_server --repo example/lantao
assert_old_pair
assert_no_setup_or_service
new_case direct-latest-download-failure
old_pair
export TEST_DOWNLOAD_FAIL=1
expect_failure bootstrap_server --release-url https://fixture.invalid/release
assert_old_pair
assert_no_setup_or_service
new_case single-explicit-version-option
old_pair
export TEST_FIXTURE="$TEST_ROOT/fixtures/bad-server"
expect_failure "$BASH_BIN" "$REPO_ROOT/lantao.sh" up --version v0.0.2 notune=yes
assert_old_pair
assert_no_setup_or_service
grep -q '/releases/download/v0.0.2/' "$TEST_EVENTS" || fail 'single-file --version did not select requested tag'
if grep -q '/releases/latest$' "$TEST_EVENTS"; then fail 'single-file explicit version queried latest'; fi
printf 'PASS: latest stable resolution, failure safety, direct URL and explicit downgrade\n'

new_case bootstrap-client-recovery
old_pair
write_binary "$TEST_PREFIX/bin/lantao-client" lantao-client 0.0.1 broken
"$BASH_BIN" "$TEST_ROOT/remote/scripts/bootstrap.sh" client --prefix "$TEST_PREFIX" --link lantao://fixture \
    --output "$TEST_CONFIG/client.toml" --import-only > "$CASE/output" 2>&1
[ -f "$TEST_CONFIG/client.toml" ] || fail 'client recovery did not import configuration'
new_case bootstrap-client-failure
old_pair
export TEST_FIXTURE="$TEST_ROOT/fixtures/bad-client"
expect_failure "$BASH_BIN" "$TEST_ROOT/remote/scripts/bootstrap.sh" client --prefix "$TEST_PREFIX" --version v0.0.2 \
    --link lantao://fixture --output "$TEST_CONFIG/client.toml" --import-only
assert_old_pair
assert_no_setup_or_service
printf 'PASS: bootstrap client validates before replacing or importing\n'

for wrapper in bootstrap_server deploy_server; do
    new_case "$wrapper-path"
    write_binary "$TOOLS/lantao-server" unrelated-program 0.0.2
    export TEST_DOWNLOAD_FAIL=1
    if [ "$wrapper" = bootstrap_server ]; then
        expect_failure "$wrapper" --repo example/lantao
    else
        expect_failure "$wrapper" --skip-build --repo example/lantao
    fi
    assert_no_setup_or_service
done
new_case deploy-skip-recovery
old_pair broken
deploy_server --skip-build --repo example/lantao > "$CASE/output" 2>&1
[ -f "$TEST_CONFIG/server.toml" ] || fail 'skip-build did not recover a broken installation'
printf 'PASS: PATH candidates are checked and skip-build recovers a broken installation\n'

new_case bootstrap-source-tag
export TEST_DOWNLOAD_FAIL=1 TEST_BUILD=1
cp "$TEST_ROOT/fake-cargo" "$TOOLS/cargo"
bootstrap_server --repo example/lantao --version v0.0.2 > "$CASE/output" 2>&1
grep -q '^git clone --depth 1 --branch v0.0.2 ' "$TEST_EVENTS" || fail 'source fallback did not clone the requested tag'
grep -q '^cargo build --release --locked --bin lantao-server$' "$TEST_EVENTS" || fail 'source fallback did not use --locked'
printf 'PASS: source fallback pins the requested tag and Cargo.lock\n'

for script in bootstrap.sh deploy-server.sh; do
    new_case "$script-upgrade"
    old_pair
    export TEST_FIXTURE="$TEST_ROOT/fixtures/bad-server"
    if [ "$script" = bootstrap.sh ]; then subcommand=(server); else subcommand=(); fi
    printf '7\nv0.0.2\n0\n' | "$BASH_BIN" "$TEST_ROOT/remote/scripts/$script" "${subcommand[@]}" --menu --offline \
        --prefix "$TEST_PREFIX" --dir "$TEST_CONFIG" --repo example/lantao > "$CASE/output" 2>&1
    assert_old_pair
    assert_no_setup_or_service
done
printf 'PASS: failed menu upgrades leave services untouched\n'

for kind in bad-server bad-client wrong-server; do
    new_case "single-$kind"
    old_pair
    export TEST_FIXTURE="$TEST_ROOT/fixtures/$kind"
    expect_failure "$BASH_BIN" "$REPO_ROOT/lantao.sh" port=443 ltv=v0.0.2 notune=yes
    assert_old_pair
    assert_no_setup_or_service
    if grep -Eq '二进制已安装|部署完成|升级完成' "$CASE/output"; then fail 'single-file installer reported false success'; fi
done
for failure in TEST_TAR_FAIL TEST_RENAME_FAIL; do
    new_case "single-$failure"
    old_pair
    export "$failure=1"
    expect_failure "$BASH_BIN" "$REPO_ROOT/lantao.sh" up ltv=v0.0.2 notune=yes
    assert_old_pair
    assert_no_setup_or_service
done
new_case single-setup-failure
old_pair
export TEST_SETUP_FAIL=1
expect_failure "$BASH_BIN" "$REPO_ROOT/lantao.sh" port=443 ltv=v0.0.2 notune=yes
[ ! -e "$TEST_CONFIG" ] || fail 'failed setup unexpectedly produced config'
if grep -Eq 'systemctl (stop|restart|enable|daemon-reload)' "$TEST_EVENTS"; then fail 'failed setup changed services'; fi
if grep -q '部署完成' "$CASE/output"; then fail 'failed setup reported deployment success'; fi
printf 'PASS: single-file download, validation, rename, and setup failures stop deployment\n'
new_case single-custom-unit-uninstall
old_pair
mkdir -p "$LANTAO_SYSTEMD_DIR"
printf 'server unit\n' > "$LANTAO_SYSTEMD_DIR/lantao-server.service"
printf 'client unit\n' > "$LANTAO_SYSTEMD_DIR/lantao-client.service"
"$BASH_BIN" "$REPO_ROOT/lantao.sh" del notune=yes > "$CASE/output" 2>&1
[ ! -e "$LANTAO_SYSTEMD_DIR/lantao-server.service" ] || fail 'custom server unit was not removed'
[ ! -e "$LANTAO_SYSTEMD_DIR/lantao-client.service" ] || fail 'custom client unit was not removed'
if grep -Fq '/etc/systemd/system/lantao-' "$TEST_EVENTS"; then fail 'uninstall touched the default unit directory'; fi
grep -q '^systemctl stop lantao-server$' "$TEST_EVENTS" || fail 'server service was not stopped'
grep -q '^systemctl disable lantao-client$' "$TEST_EVENTS" || fail 'client service was not disabled'
printf 'PASS: single-file uninstall removes units only from the configured systemd directory\n'
printf 'PASS: all isolated installer runtime regressions (%s cases)\n' "$CASE_COUNT"
