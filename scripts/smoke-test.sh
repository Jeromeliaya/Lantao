#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TMP_DIR="$(mktemp -d "${TMP_BASE:-/tmp}/lantao-proxy-smoke.XXXXXX")"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$REPO_ROOT"

for SCRIPT in "$REPO_ROOT"/scripts/*.sh; do
    bash -n "$SCRIPT"
done
bash -n "$REPO_ROOT/scripts/lib/server-common.sh"
bash -n "$REPO_ROOT/lantao.sh"
echo "PASS: shell syntax check"

DRY_BOTH="$("$REPO_ROOT/scripts/install.sh" --from-source --dry-run --mode both --prefix "$TMP_DIR/prefix")"
echo "$DRY_BOTH" | grep -q "lantao-server"
echo "$DRY_BOTH" | grep -q "lantao-client"
if [ -e "$TMP_DIR/prefix" ]; then
    echo "error: install.sh --dry-run created prefix directory" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode both"

DRY_SERVER="$("$REPO_ROOT/scripts/install.sh" --from-source --dry-run --mode server --prefix "$TMP_DIR/prefix-s")"
echo "$DRY_SERVER" | grep -q "lantao-server"
if echo "$DRY_SERVER" | grep -q "lantao-client"; then
    echo "error: --mode server unexpectedly included lantao-client" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode server"

DRY_CLIENT="$("$REPO_ROOT/scripts/install.sh" --from-source --dry-run --mode client --prefix "$TMP_DIR/prefix-c")"
echo "$DRY_CLIENT" | grep -q "lantao-client"
if echo "$DRY_CLIENT" | grep -q "lantao-server"; then
    echo "error: --mode client unexpectedly included lantao-server" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode client"

DRY_RELEASE="$("$REPO_ROOT/scripts/install.sh" --dry-run --mode server --repo example/lantao-proxy --prefix "$TMP_DIR/prefix-rel")"
printf '%s\n' "$DRY_RELEASE" | grep -Fq 'https://github.com/example/lantao-proxy/releases/latest/download/lantao-proxy-'
echo "PASS: install.sh --dry-run --repo prebuilt download"

DRY_BOOT_SRV="$("$REPO_ROOT/scripts/bootstrap.sh" server --dry-run --node-name "HK Node" --quic-window-profile high --repo example/lantao-proxy --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/boot-srv" --prefix "$TMP_DIR/boot-prefix")"
printf '%s\n' "$DRY_BOOT_SRV" | grep -Fq 'advertise: 203.0.113.10:443'
printf '%s\n' "$DRY_BOOT_SRV" | grep -Fq 'server_name: 203.0.113.10'
DRY_BOOT_CLI="$("$REPO_ROOT/scripts/bootstrap.sh" client --dry-run --quic-window-profile high --repo example/lantao-proxy --link "lantao://test" --daemon --system-proxy --output "$TMP_DIR/boot-cli/client.toml" --prefix "$TMP_DIR/boot-prefix")"
printf '%s\n' "$DRY_BOOT_CLI" | grep -Fq 'install & start background daemon'
printf '%s\n' "$DRY_BOOT_CLI" | grep -Fq 'enable OS system proxy (HTTP/HTTPS/SOCKS5): 127.0.0.1:1080'
printf '%s\n' "$DRY_BOOT_CLI" | grep -Fq -- '--quic-window-profile high'
"$REPO_ROOT/scripts/bootstrap.sh" --help | sed -n '/^Client options/,$p' | grep -Fq -- '--quic-window-profile <default|high>'
DRY_BOOT_STOP="$("$REPO_ROOT/scripts/bootstrap.sh" client --dry-run --stop)"
printf '%s\n' "$DRY_BOOT_STOP" | grep -Fq 'disable OS system proxy (HTTP/HTTPS/SOCKS5)'
if [ -e "$TMP_DIR/boot-srv" ] || [ -e "$TMP_DIR/boot-cli" ] || [ -e "$TMP_DIR/boot-prefix" ]; then
    echo "error: bootstrap.sh --dry-run created files or directories" >&2
    exit 1
fi
echo "PASS: bootstrap.sh --dry-run server and client"

# Remote bootstrap.sh invocation (no local Cargo.toml) defaults REPO to Jeromeliaya/Lantao
mkdir -p "$TMP_DIR/remote-copy"
cp "$REPO_ROOT/scripts/bootstrap.sh" "$TMP_DIR/remote-copy/bootstrap.sh"
chmod +x "$TMP_DIR/remote-copy/bootstrap.sh"
DRY_REMOTE_DEFAULT="$("$TMP_DIR/remote-copy/bootstrap.sh" server --dry-run --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/rem-srv" --prefix "$TMP_DIR/rem-pfx" 2>&1)"
printf '%s\n' "$DRY_REMOTE_DEFAULT" | grep -Fq 'https://github.com/Jeromeliaya/Lantao/releases/latest/download/lantao-proxy-'
DRY_REMOTE_OVERRIDE="$(LANTAO_REPO="custom/lantao-fork" "$TMP_DIR/remote-copy/bootstrap.sh" server --dry-run --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/rem-srv" --prefix "$TMP_DIR/rem-pfx" 2>&1)"
printf '%s\n' "$DRY_REMOTE_OVERRIDE" | grep -Fq 'https://github.com/custom/lantao-fork/releases/latest/download/lantao-proxy-'
if [ -e "$TMP_DIR/rem-srv" ] || [ -e "$TMP_DIR/rem-pfx" ]; then
    echo "error: remote bootstrap.sh --dry-run created files or directories" >&2
    exit 1
fi
DRY_REMOTE_CLIENT="$("$TMP_DIR/remote-copy/bootstrap.sh" client --dry-run --link "lantao://test" --import-only --output "$TMP_DIR/remote-client/client.toml" --prefix "$TMP_DIR/remote-client-prefix" 2>&1)"
printf '%s\n' "$DRY_REMOTE_CLIENT" | grep -Fq 'https://github.com/Jeromeliaya/Lantao/releases/latest/download/lantao-proxy-'
echo "PASS: remote bootstrap.sh server/client default to Jeromeliaya/Lantao and respect LANTAO_REPO"

DRY_DEPLOY="$("$REPO_ROOT/scripts/deploy-server.sh" --dry-run --name "HK Node" --quic-window-profile high --advertise 203.0.113.10:8443 --port 8443 --dir "$TMP_DIR/hp-srv" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'advertise: 203.0.113.10:8443'
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'Node link:'
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'Firewall reminder: allow TCP/UDP 8443'
if [ -e "$TMP_DIR/hp-srv" ] || [ -e "$TMP_DIR/hp-prefix" ]; then
    echo "error: deploy-server.sh --dry-run created files or directories" >&2
    exit 1
fi
for dry_output in "$DRY_BOOT_SRV" "$DRY_DEPLOY"; do
    printf '%s\n' "$dry_output" | grep -Fq -- '--node-name=HK\ Node --quic-window-profile high'
done
echo "PASS: deploy-server.sh --dry-run"

DRY_CONNECT="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --quic-window-profile high --link "lantao://test" --daemon --prefer-tcp --system-proxy --output "$TMP_DIR/hp-cli/client.toml" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'source: lantao://test'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'system_proxy: 1'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'SOCKS5 address: 127.0.0.1:1080'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'HTTP/SOCKS5 mixed proxy: http://127.0.0.1:1080 | socks5h://127.0.0.1:1080'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'lantao-client status --config'
printf '%s\n' "$DRY_CONNECT" | grep -Fq -- '--prefer-tcp'
DRY_CONNECT_NO_SYS="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --link "lantao://test" --no-system-proxy --output "$TMP_DIR/hp-cli/client.toml" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_CONNECT_NO_SYS" | grep -Fq 'system_proxy: 0'
DRY_CONNECT_STOP="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --stop)"
printf '%s\n' "$DRY_CONNECT_STOP" | grep -Fq 'disable OS system proxy (HTTP/HTTPS/SOCKS5)'
printf '%s\n' "$DRY_CONNECT_STOP" | grep -Fq 'stop lantao-client background daemon'
if [ -e "$TMP_DIR/hp-cli" ]; then
    echo "error: connect-client.sh --dry-run created output directory" >&2
    exit 1
fi
printf '%s\n' "$DRY_CONNECT" | grep -Fq -- '--quic-window-profile high'
for script in bootstrap.sh deploy-server.sh connect-client.sh; do
    if [ "$script" = "bootstrap.sh" ]; then
        profile_command=("$REPO_ROOT/scripts/$script" server)
    else
        profile_command=("$REPO_ROOT/scripts/$script")
    fi
    if "${profile_command[@]}" --quic-window-profile invalid --dry-run > /dev/null 2>&1; then
        echo "error: $script accepted invalid QUIC profile" >&2
        exit 1
    fi
done
echo "PASS: connect-client.sh --dry-run and profile validation"

BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
cargo build --quiet --bins --offline --locked --target-dir "$BUILD_TARGET_DIR"
SERVER_BIN="$BUILD_TARGET_DIR/debug/lantao-server"
CLIENT_BIN="$BUILD_TARGET_DIR/debug/lantao-client"

"$SERVER_BIN" setup \
    --dir "$TMP_DIR/server" \
    --server-name "smoke.test" \
    --advertise "127.0.0.1:443" >/dev/null

for file in server.toml server.crt server.key invitation.json; do
    if [ ! -s "$TMP_DIR/server/$file" ]; then
        echo "error: missing or empty $TMP_DIR/server/$file" >&2
        exit 1
    fi
done
echo "PASS: lantao-server setup generated config, keys, and invitation"

# Named high-profile setup, preview, persisted rename/clear, and required arguments.
NAMED_SETUP_OUT="$("$SERVER_BIN" setup --dir "$TMP_DIR/named-server" --advertise 127.0.0.1:8443 --node-name "HK-Node 01" --quic-window-profile high --print-node-link)"
printf '%s\n' "$NAMED_SETUP_OUT" | grep -Eq '^Node link: lantao://.*#HK-Node%2001$'
for setting in 'quic_stream_receive_window_bytes = 16777216' 'quic_receive_window_bytes = 67108864' 'quic_send_window_bytes = 33554432'; do
    grep -Fq "$setting" "$TMP_DIR/named-server/server.toml"
done
cp "$TMP_DIR/named-server/invitation.json" "$TMP_DIR/named-original.json"
cp "$TMP_DIR/named-server/server.toml" "$TMP_DIR/named-original.toml"
cp "$TMP_DIR/named-server/server.key" "$TMP_DIR/named-original.key"
cp "$TMP_DIR/named-server/server.crt" "$TMP_DIR/named-original.crt"
PREVIEW_LINK="$("$SERVER_BIN" link --invitation "$TMP_DIR/named-server/invitation.json" --name '香港-01')"
[[ "$PREVIEW_LINK" == *'#香港-01' ]]
cmp -s "$TMP_DIR/named-original.json" "$TMP_DIR/named-server/invitation.json"
RENAMED_LINK="$("$SERVER_BIN" set-name --invitation "$TMP_DIR/named-server/invitation.json" --name ' 香港-01 ')"
[[ "$RENAMED_LINK" == *'#香港-01' ]]
CLEARED_LINK="$("$SERVER_BIN" set-name --invitation "$TMP_DIR/named-server/invitation.json" --clear)"
[[ "$CLEARED_LINK" == *'#127.0.0.1' ]]
if "$SERVER_BIN" set-name --invitation "$TMP_DIR/named-server/invitation.json" >/dev/null 2>&1; then
    echo 'error: set-name accepted neither --name nor --clear' >&2
    exit 1
fi
if "$SERVER_BIN" set-name --invitation "$TMP_DIR/named-server/invitation.json" --name test --clear >/dev/null 2>&1; then
    echo 'error: set-name accepted both --name and --clear' >&2
    exit 1
fi
python3 - "$TMP_DIR/named-original.json" "$TMP_DIR/named-server/invitation.json" <<'PYNAME'
import json, os, stat, sys
original, updated = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:])
original.pop("name")
assert original == updated
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
PYNAME
for extension in toml key crt; do
    cmp -s "$TMP_DIR/named-original.$extension" "$TMP_DIR/named-server/server.$extension"
done
echo 'PASS: named high-profile setup, preview, set-name/clear, credentials and 0600 permissions'

# Hyphenated values must work as separate CLI arguments, including flag-like names.
for node_name in '-HK-01' '--clear'; do
    "$SERVER_BIN" setup --dir "$TMP_DIR/hyphen-server" --advertise 127.0.0.1:8443 \
        --node-name "$node_name" --force >/dev/null
    HYPHEN_LINK="$("$SERVER_BIN" link --invitation "$TMP_DIR/hyphen-server/invitation.json")"
    [[ "$HYPHEN_LINK" == *"#$node_name" ]]
    HYPHEN_PREVIEW="$("$SERVER_BIN" link --invitation "$TMP_DIR/named-server/invitation.json" --node-name "$node_name")"
    [[ "$HYPHEN_PREVIEW" == *"#$node_name" ]]
    HYPHEN_RENAME="$("$SERVER_BIN" set-name --invitation "$TMP_DIR/hyphen-server/invitation.json" --name "$node_name")"
    [[ "$HYPHEN_RENAME" == *"#$node_name" ]]
    python3 - "$TMP_DIR/hyphen-server/invitation.json" "$node_name" <<'PYNAME'
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["name"] == sys.argv[2]
PYNAME
done
echo 'PASS: real lantao-server setup, link and set-name accept leading-hyphen names'

"$CLIENT_BIN" import "$TMP_DIR/server/invitation.json" \
    --output "$TMP_DIR/client/client.toml" >/dev/null

for file in client.toml client.crt; do
    if [ ! -s "$TMP_DIR/client/$file" ]; then
        echo "error: missing or empty $TMP_DIR/client/$file" >&2
        exit 1
    fi
done

cmp -s "$TMP_DIR/server/server.crt" "$TMP_DIR/client/client.crt"
grep -q 'server = "127.0.0.1:443"' "$TMP_DIR/client/client.toml"
grep -q 'server_name = "smoke.test"' "$TMP_DIR/client/client.toml"
echo "PASS: lantao-client import pinned server certificate and wrote client.toml"

ROUNDTRIP_PREFIX="$TMP_DIR/roundtrip-prefix"
install -d "$ROUNDTRIP_PREFIX/bin"
install -m 0755 "$SERVER_BIN" "$ROUNDTRIP_PREFIX/bin/lantao-server"
install -m 0755 "$CLIENT_BIN" "$ROUNDTRIP_PREFIX/bin/lantao-client"

# Both deploy wrappers must forward each name as a single --node-name=<value> argument.
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        deploy_command=("$REPO_ROOT/scripts/$script" server)
    else
        deploy_command=("$REPO_ROOT/scripts/$script" --skip-build)
    fi
    for node_name in '-HK-01' '--clear'; do
        HYPHEN_DEPLOY="$("${deploy_command[@]}" --node-name "$node_name" --force \
            --advertise 127.0.0.1:8443 --port 8443 --no-systemd --no-tune \
            --dir "$TMP_DIR/hyphen-server" --prefix "$ROUNDTRIP_PREFIX")"
        printf '%s\n' "$HYPHEN_DEPLOY" | grep -Fq -- "#$node_name"
        HYPHEN_DRY="$("${deploy_command[@]}" --node-name "$node_name" --dry-run \
            --advertise 127.0.0.1:8443 --dir "$TMP_DIR/hyphen-dry" --prefix "$ROUNDTRIP_PREFIX")"
        printf '%s\n' "$HYPHEN_DRY" | grep -Fq -- "--node-name=$node_name"
        python3 - "$TMP_DIR/hyphen-server/invitation.json" "$node_name" <<'PYNAME'
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["name"] == sys.argv[2]
PYNAME
    done
done
echo 'PASS: both deploy wrappers and dry-runs preserve leading-hyphen names'

# Execute only the printed link argument in a POSIX shell, using literal shell syntax
# in the node name to catch accidental quote termination, expansion or substitution.
IFS= read -r SHELL_NAME <<'SHNAME'
Node '"$HOME`printf EXPANDED`$(printf EXPANDED)\end
SHNAME
SHELL_LINK="$("$SERVER_BIN" set-name --invitation "$TMP_DIR/hyphen-server/invitation.json" --name="$SHELL_NAME")"
assert_posix_link_hints() {
    python3 - "$1" "$SHELL_LINK" <<'PYHINT'
import subprocess, sys

output, expected = sys.argv[1:]
checked = 0
for line in output.splitlines():
    if line.startswith("Client CLI command: "):
        argument = line.split("lantao-client connect ", 1)[1]
    elif line.startswith("Client one-click") and " --link " in line:
        argument = line.split(" --link ", 1)[1]
    else:
        continue
    result = subprocess.run(
        ["sh", "-c", 'set -- ' + argument + '; [ "$#" -eq 1 ] && printf "%s" "$1"'],
        capture_output=True, text=True, check=True,
    )
    assert result.stdout == expected, (line, result.stdout, expected)
    checked += 1
assert checked >= 2, output
PYHINT
}
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        hint_command=("$REPO_ROOT/scripts/$script" server)
    else
        hint_command=("$REPO_ROOT/scripts/$script" --skip-build)
    fi
    for repo in '' 'example/lantao-proxy'; do
        HINT_OUT="$("${hint_command[@]}" --advertise 127.0.0.1:8443 --port 8443 \
            --repo "$repo" --version "v$("$SERVER_BIN" --version | awk '{print $2}')" \
            --no-systemd --no-tune --dir "$TMP_DIR/hyphen-server" --prefix "$ROUNDTRIP_PREFIX")"
        assert_posix_link_hints "$HINT_OUT"
    done
    MENU_HINT_OUT="$(printf '2\n0\n' | "${hint_command[@]}" --menu --offline \
        --dir "$TMP_DIR/hyphen-server" --prefix "$ROUNDTRIP_PREFIX")"
    assert_posix_link_hints "$MENU_HINT_OUT"
done
echo 'PASS: POSIX copy-paste link hints preserve quotes, dollars, backticks and backslashes'

ROUNDTRIP_DEPLOY="$("$REPO_ROOT/scripts/deploy-server.sh" --skip-build \
    --dir "$TMP_DIR/roundtrip-srv" \
    --prefix "$ROUNDTRIP_PREFIX" \
    --advertise 127.0.0.1:8443 \
    --port 8443 \
    --fallback-addr 127.0.0.1:8080 \
    --server-name "roundtrip.test" --node-name "HK-Node 01" --quic-window-profile high)"
printf '%s\n' "$ROUNDTRIP_DEPLOY" | grep -Fq 'Node link: lantao://'
echo "PASS: deploy-server.sh setup created roundtrip invitation"

LINK="$("$ROUNDTRIP_PREFIX/bin/lantao-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
[[ "$LINK" == lantao://* && "$LINK" != *$'\n'* ]] || {
    echo "error: lantao-server link did not print one lantao:// link" >&2
    exit 1
}
echo "PASS: lantao-server link printed a single node link"

"$REPO_ROOT/scripts/connect-client.sh" --skip-build --import-only \
    --link "$LINK" \
    --output "$TMP_DIR/roundtrip-cli/client.toml" \
    --prefix "$ROUNDTRIP_PREFIX" \
    --socks "127.0.0.1:11080" --quic-window-profile high >/dev/null

for file in client.toml client.crt; do
    if [ ! -s "$TMP_DIR/roundtrip-cli/$file" ]; then
        echo "error: missing or empty $TMP_DIR/roundtrip-cli/$file" >&2
        exit 1
    fi
done
cmp -s "$TMP_DIR/roundtrip-srv/server.crt" "$TMP_DIR/roundtrip-cli/client.crt"
grep -Fq 'server = "127.0.0.1:8443"' "$TMP_DIR/roundtrip-cli/client.toml"
grep -Fq 'server_name = "roundtrip.test"' "$TMP_DIR/roundtrip-cli/client.toml"
grep -Fq 'socks_listen = "127.0.0.1:11080"' "$TMP_DIR/roundtrip-cli/client.toml"
grep -Fq 'quic_stream_receive_window_bytes = 16777216' "$TMP_DIR/roundtrip-cli/client.toml"
grep -Fq 'quic_receive_window_bytes = 67108864' "$TMP_DIR/roundtrip-cli/client.toml"
grep -Fq 'quic_send_window_bytes = 33554432' "$TMP_DIR/roundtrip-cli/client.toml"
echo "PASS: deploy-server.sh and connect-client.sh named high-profile node-link roundtrip"

# Keep legacy invitation links importable through both shell connectors.
LEGACY_LINK="otter://${LINK#lantao://}"
"$REPO_ROOT/scripts/connect-client.sh" --skip-build --import-only \
    --link "$LEGACY_LINK" --output "$TMP_DIR/legacy-client/client.toml" \
    --prefix "$ROUNDTRIP_PREFIX" >/dev/null
"$REPO_ROOT/scripts/bootstrap.sh" client --import-only \
    --link "$LEGACY_LINK" --output "$TMP_DIR/legacy-bootstrap/client.toml" \
    --prefix "$ROUNDTRIP_PREFIX" >/dev/null
for legacy_config in "$TMP_DIR/legacy-client/client.toml" "$TMP_DIR/legacy-bootstrap/client.toml"; do
    grep -Fq 'server = "127.0.0.1:8443"' "$legacy_config"
    grep -Fq 'server_name = "roundtrip.test"' "$legacy_config"
done
cmp -s "$TMP_DIR/roundtrip-srv/server.crt" "$TMP_DIR/legacy-client/client.crt"
cmp -s "$TMP_DIR/roundtrip-srv/server.crt" "$TMP_DIR/legacy-bootstrap/client.crt"
echo "PASS: connect-client.sh and bootstrap.sh import legacy otter:// links"

# Bare-IP setup without --server-name and with --disable-quic encoded into lantao:// link
"$SERVER_BIN" setup \
    --dir "$TMP_DIR/bare-ip-srv" \
    --advertise "203.0.113.10:8443" \
    --disable-quic >/dev/null
BARE_LINK="$("$SERVER_BIN" link --invitation "$TMP_DIR/bare-ip-srv/invitation.json")"
"$REPO_ROOT/scripts/connect-client.sh" --skip-build --import-only \
    --link "$BARE_LINK" \
    --output "$TMP_DIR/bare-ip-cli/client.toml" \
    --prefix "$ROUNDTRIP_PREFIX" >/dev/null
grep -Fq 'server = "203.0.113.10:8443"' "$TMP_DIR/bare-ip-cli/client.toml"
grep -Fq 'server_name = "203.0.113.10"' "$TMP_DIR/bare-ip-cli/client.toml"
grep -Fq 'enable_quic = false' "$TMP_DIR/bare-ip-cli/client.toml"
grep -Fq 'prefer_quic = false' "$TMP_DIR/bare-ip-cli/client.toml"
echo "PASS: bare-IP setup and --disable-quic node-link import"

# --- Status dashboard tests ---
BOOT_STATUS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$BOOT_STATUS" | grep -Fq "$ROUNDTRIP_PREFIX/bin/lantao-server"
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'lantao-server '
printf '%s\n' "$BOOT_STATUS" | grep -Fq '127.0.0.1:8443'
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'roundtrip.test'
printf '%s\n' "$BOOT_STATUS" | grep -Fq '0.0.0.0:8443'
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'TCP/TLS + QUIC'
printf '%s\n' "$BOOT_STATUS" | grep -Fq '127.0.0.1:8080'
printf '%s\n' "$BOOT_STATUS" | grep -Fq "$TMP_DIR/roundtrip-srv"
printf '%s\n' "$BOOT_STATUS" | grep -Fq '网络优化 (Kernel)'

DEPLOY_STATUS="$("$REPO_ROOT/scripts/deploy-server.sh" --status --offline --dir "$TMP_DIR/bare-ip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq "$ROUNDTRIP_PREFIX/bin/lantao-server"
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq '203.0.113.10:8443'
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq 'TCP/TLS only'
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq 'unavailable (offline)'
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq '网络优化 (Kernel)'

if [ "$(uname -s)" = "Linux" ]; then
    printf '%s\n' "$BOOT_STATUS" | grep -Fq 'TCP='
    printf '%s\n' "$BOOT_STATUS" | grep -Fq 'rmem_max='
    printf '%s\n' "$DEPLOY_STATUS" | grep -Fq 'TCP='
    printf '%s\n' "$DEPLOY_STATUS" | grep -Fq 'rmem_max='
else
    printf '%s\n' "$BOOT_STATUS" | grep -Fq 'N/A (non-Linux)'
    printf '%s\n' "$DEPLOY_STATUS" | grep -Fq 'N/A (non-Linux)'
fi

EMPTY_STATUS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$TMP_DIR/nonexistent-srv" --prefix "$TMP_DIR/nonexistent-pfx")"
printf '%s\n' "$EMPTY_STATUS" | grep -Fq 'Not Installed'
printf '%s\n' "$EMPTY_STATUS" | grep -Fq 'not configured'
echo "PASS: bootstrap.sh and deploy-server.sh --status dashboard"

# Lossless management actions through both wrappers; dry-run leaves bytes untouched.
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        rename_command=("$REPO_ROOT/scripts/$script" server)
    else
        rename_command=("$REPO_ROOT/scripts/$script")
    fi
    cp "$TMP_DIR/roundtrip-srv/invitation.json" "$TMP_DIR/before-rename.json"
    DRY_NAME="$("${rename_command[@]}" --set-name 'Preview' --dry-run --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$DRY_NAME" | grep -Fq 'action: set-name -> Preview'
    cmp -s "$TMP_DIR/before-rename.json" "$TMP_DIR/roundtrip-srv/invitation.json"
    for conflict in set-first clear-first equals-first clear-equals-first; do
        case "$conflict" in
            set-first) conflict_args=(--set-name test --clear-name) ;;
            clear-first) conflict_args=(--clear-name --set-name test) ;;
            equals-first) conflict_args=(--set-name= --clear-name) ;;
            clear-equals-first) conflict_args=(--clear-name --set-name=--clear) ;;
        esac
        if "${rename_command[@]}" "${conflict_args[@]}" --dir "$TMP_DIR/roundtrip-srv" \
            --prefix "$ROUNDTRIP_PREFIX" >"$TMP_DIR/name-conflict.out" 2>&1; then
            echo "error: $script accepted --set-name with --clear-name ($conflict)" >&2
            exit 1
        fi
        grep -Fq -- '--set-name and --clear-name cannot be combined' "$TMP_DIR/name-conflict.out"
        cmp -s "$TMP_DIR/before-rename.json" "$TMP_DIR/roundtrip-srv/invitation.json"
    done
    for node_name in '-HK-01' '--clear'; do
        NAME_OUT="$("${rename_command[@]}" --set-name "$node_name" --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
        [[ "$NAME_OUT" == "Node link: lantao://"*"#$node_name" ]]
        python3 - "$TMP_DIR/roundtrip-srv/invitation.json" "$node_name" <<'PYNAME'
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["name"] == sys.argv[2]
PYNAME
    done
    NAME_OUT="$("${rename_command[@]}" --set-name ' 香港-01 ' --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$NAME_OUT" | grep -Eq '^Node link: lantao://.*#香港-01$'
    CLEAR_OUT="$("${rename_command[@]}" --clear-name --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$CLEAR_OUT" | grep -Eq '^Node link: lantao://.*#roundtrip.test$'
    "${rename_command[@]}" --set-name '' --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null
    python3 - "$TMP_DIR/before-rename.json" "$TMP_DIR/roundtrip-srv/invitation.json" <<'PYNAME'
import json, os, stat, sys
original, updated = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:])
original.pop("name", None)
assert original == updated
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
PYNAME
done

# Simulate an older installed binary. Only capability detection may reach this stub.
mkdir -p "$TMP_DIR/old-prefix/bin"
cat > "$TMP_DIR/old-prefix/bin/lantao-server" <<'OLD_SERVER'
#!/usr/bin/env bash
if [ "${1:-}" = set-name ] && [ "${2:-}" = --help ]; then
    exit 2
fi
printf 'error: unexpected old binary invocation\n' >&2
exit 99
OLD_SERVER
chmod +x "$TMP_DIR/old-prefix/bin/lantao-server"
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        rename_command=("$REPO_ROOT/scripts/$script" server)
    else
        rename_command=("$REPO_ROOT/scripts/$script")
    fi
    for node_name in '-HK-01' '--clear'; do
        NAME_OUT="$("${rename_command[@]}" --set-name "$node_name" --dir "$TMP_DIR/named-server" --prefix "$TMP_DIR/old-prefix")"
        [[ "$NAME_OUT" == "Node link: lantao://"*"#$node_name" ]]
        python3 - "$TMP_DIR/named-server/invitation.json" "$node_name" <<'PYNAME'
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["name"] == sys.argv[2]
PYNAME
    done
    NAME_OUT="$("${rename_command[@]}" --set-name ' 香港 "#% 01 ' --dir "$TMP_DIR/named-server" --prefix "$TMP_DIR/old-prefix")"
    printf '%s\n' "$NAME_OUT" | grep -Fq '#香港%20"%23%25%2001'
    FALLBACK_LINK="${NAME_OUT#Node link: }"
    "$CLIENT_BIN" import "$FALLBACK_LINK" --output "$TMP_DIR/fallback-client.toml" >/dev/null
    STATUS_NAME="$("${rename_command[@]}" --status --offline --dir "$TMP_DIR/named-server" --prefix "$TMP_DIR/old-prefix")"
    printf '%s\n' "$STATUS_NAME" | grep -Fq '节点名称 (Node Name) : 香港 "#% 01'
    "${rename_command[@]}" --set-name '' --dir "$TMP_DIR/named-server" --prefix "$TMP_DIR/old-prefix" >/dev/null
    python3 - "$TMP_DIR/named-original.json" "$TMP_DIR/named-server/invitation.json" <<'PYNAME'
import json, os, stat, sys
original, updated = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:])
original.pop("name")
assert original == updated
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
PYNAME
    for extension in toml key crt; do
        cmp -s "$TMP_DIR/named-original.$extension" "$TMP_DIR/named-server/server.$extension"
    done
done
"$SERVER_BIN" set-name --invitation "$TMP_DIR/roundtrip-srv/invitation.json" --name '香港-01' >/dev/null
STATUS_WINDOWS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$STATUS_WINDOWS" | grep -Fq 'QUIC 窗口 (Window)   : 16M / 64M / 32M'
printf '%s\n' "$STATUS_WINDOWS" | grep -Fq '节点名称 (Node Name) : 香港-01'
echo 'PASS: wrapper rename/clear, older-binary fallback, status name and QUIC windows'

# --- Change-port tests (IPv4 + QUIC enabled) ---
ORIG_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$TMP_DIR/roundtrip-srv/server.toml")"
cp "$TMP_DIR/roundtrip-srv/server.crt" "$TMP_DIR/orig-rt.crt"
cp "$TMP_DIR/roundtrip-srv/server.key" "$TMP_DIR/orig-rt.key"
cp "$TMP_DIR/roundtrip-srv/server.toml" "$TMP_DIR/orig-rt.toml"
cp "$TMP_DIR/roundtrip-srv/invitation.json" "$TMP_DIR/orig-rt.json"

# Invalid port rejection
if "$REPO_ROOT/scripts/bootstrap.sh" server --change-port 0 --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null 2>&1; then
    echo "error: --change-port 0 unexpectedly succeeded" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/deploy-server.sh" --change-port 65536 --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null 2>&1; then
    echo "error: --change-port 65536 unexpectedly succeeded" >&2
    exit 1
fi

# Dry-run change-port leaves files untouched
DRY_CP="$("$REPO_ROOT/scripts/bootstrap.sh" server --change-port 9443 --dry-run --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$DRY_CP" | grep -Fq '0.0.0.0:8443 -> 0.0.0.0:9443'
printf '%s\n' "$DRY_CP" | grep -Fq '127.0.0.1:8443 -> 127.0.0.1:9443'
cmp -s "$TMP_DIR/orig-rt.toml" "$TMP_DIR/roundtrip-srv/server.toml"
cmp -s "$TMP_DIR/orig-rt.json" "$TMP_DIR/roundtrip-srv/invitation.json"

# Real change-port via bootstrap.sh -> 9443
CP_BOOT_OUT="$("$REPO_ROOT/scripts/bootstrap.sh" server --change-port 9443 --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$CP_BOOT_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$CP_BOOT_OUT" | grep -Fq 'Firewall reminder: allow TCP/UDP 9443'
grep -Fq 'listen_tcp = "0.0.0.0:9443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq 'listen_quic = "0.0.0.0:9443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq "\"token\" = \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/server.toml" || grep -Fq "token = \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq '"server": "127.0.0.1:9443"' "$TMP_DIR/roundtrip-srv/invitation.json"
grep -Fq '"server_name": "roundtrip.test"' "$TMP_DIR/roundtrip-srv/invitation.json"
grep -Fq "\"token\": \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/invitation.json"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/roundtrip-srv/server.crt"
cmp -s "$TMP_DIR/orig-rt.key" "$TMP_DIR/roundtrip-srv/server.key"

grep -Fq '"name": "香港-01"' "$TMP_DIR/roundtrip-srv/invitation.json"
CP_LINK_9443="$("$ROUNDTRIP_PREFIX/bin/lantao-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
"$CLIENT_BIN" import "$CP_LINK_9443" --output "$TMP_DIR/cp-9443-cli/client.toml" >/dev/null
grep -Fq 'server = "127.0.0.1:9443"' "$TMP_DIR/cp-9443-cli/client.toml"
grep -Fq 'server_name = "roundtrip.test"' "$TMP_DIR/cp-9443-cli/client.toml"
grep -Fq "token = \"$ORIG_TOKEN\"" "$TMP_DIR/cp-9443-cli/client.toml"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/cp-9443-cli/client.crt"
echo "PASS: bootstrap.sh server --change-port 9443 preserved keys and produced valid link"

# Real change-port via deploy-server.sh -> 10443
CP_DEP_OUT="$("$REPO_ROOT/scripts/deploy-server.sh" --change-port 10443 --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$CP_DEP_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$CP_DEP_OUT" | grep -Fq 'Firewall reminder: allow TCP/UDP 10443'
grep -Fq 'listen_tcp = "0.0.0.0:10443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq 'listen_quic = "0.0.0.0:10443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq '"server": "127.0.0.1:10443"' "$TMP_DIR/roundtrip-srv/invitation.json"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/roundtrip-srv/server.crt"
cmp -s "$TMP_DIR/orig-rt.key" "$TMP_DIR/roundtrip-srv/server.key"

grep -Fq '"name": "香港-01"' "$TMP_DIR/roundtrip-srv/invitation.json"
CP_LINK_10443="$("$ROUNDTRIP_PREFIX/bin/lantao-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
"$CLIENT_BIN" import "$CP_LINK_10443" --output "$TMP_DIR/cp-10443-cli/client.toml" >/dev/null
grep -Fq 'server = "127.0.0.1:10443"' "$TMP_DIR/cp-10443-cli/client.toml"
grep -Fq "token = \"$ORIG_TOKEN\"" "$TMP_DIR/cp-10443-cli/client.toml"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/cp-10443-cli/client.crt"
echo "PASS: deploy-server.sh --change-port 10443 preserved keys and produced valid link"

# --- Change-port with bracketed IPv6 address ---
"$SERVER_BIN" setup \
    --dir "$TMP_DIR/ipv6-srv" \
    --advertise "[2001:db8::1]:8443" \
    --port 8443 >/dev/null
IPV6_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$TMP_DIR/ipv6-srv/server.toml")"
cp "$TMP_DIR/ipv6-srv/server.crt" "$TMP_DIR/orig-ipv6.crt"

"$REPO_ROOT/scripts/bootstrap.sh" server --change-port 9443 --dir "$TMP_DIR/ipv6-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null
grep -Fq 'listen_tcp = "0.0.0.0:9443"' "$TMP_DIR/ipv6-srv/server.toml"
grep -Fq 'listen_quic = "0.0.0.0:9443"' "$TMP_DIR/ipv6-srv/server.toml"
grep -Fq '"server": "[2001:db8::1]:9443"' "$TMP_DIR/ipv6-srv/invitation.json"
grep -Fq '"server_name": "2001:db8::1"' "$TMP_DIR/ipv6-srv/invitation.json"
grep -Fq "\"token\": \"$IPV6_TOKEN\"" "$TMP_DIR/ipv6-srv/invitation.json"
cmp -s "$TMP_DIR/orig-ipv6.crt" "$TMP_DIR/ipv6-srv/server.crt"

"$REPO_ROOT/scripts/deploy-server.sh" --change-port 10443 --dir "$TMP_DIR/ipv6-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null
grep -Fq '"server": "[2001:db8::1]:10443"' "$TMP_DIR/ipv6-srv/invitation.json"
IPV6_LINK="$("$ROUNDTRIP_PREFIX/bin/lantao-server" link --invitation "$TMP_DIR/ipv6-srv/invitation.json")"
"$CLIENT_BIN" import "$IPV6_LINK" --output "$TMP_DIR/ipv6-cli/client.toml" >/dev/null
grep -Fq 'server = "[2001:db8::1]:10443"' "$TMP_DIR/ipv6-cli/client.toml"
grep -Fq 'server_name = "2001:db8::1"' "$TMP_DIR/ipv6-cli/client.toml"
cmp -s "$TMP_DIR/orig-ipv6.crt" "$TMP_DIR/ipv6-cli/client.crt"
echo "PASS: --change-port preserved IPv6 brackets and imported cleanly"

# --- Change-port with --disable-quic (listen_quic = "" stays empty) ---
BARE_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$TMP_DIR/bare-ip-srv/server.toml")"
cp "$TMP_DIR/bare-ip-srv/server.crt" "$TMP_DIR/orig-bare.crt"

CP_NOQUIC_OUT="$("$REPO_ROOT/scripts/bootstrap.sh" server --change-port 9443 --dir "$TMP_DIR/bare-ip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$CP_NOQUIC_OUT" | grep -Fq 'Firewall reminder: allow TCP 9443'
if printf '%s\n' "$CP_NOQUIC_OUT" | grep -Fq 'TCP/UDP'; then
    echo "error: --disable-quic server unexpectedly emitted TCP/UDP firewall reminder" >&2
    exit 1
fi
grep -Fq 'listen_tcp = "0.0.0.0:9443"' "$TMP_DIR/bare-ip-srv/server.toml"
grep -Fq 'listen_quic = ""' "$TMP_DIR/bare-ip-srv/server.toml"
grep -Fq 'enable_quic = false' "$TMP_DIR/bare-ip-srv/server.toml"
grep -Fq '"server": "203.0.113.10:9443"' "$TMP_DIR/bare-ip-srv/invitation.json"
grep -Fq "\"token\": \"$BARE_TOKEN\"" "$TMP_DIR/bare-ip-srv/invitation.json"
cmp -s "$TMP_DIR/orig-bare.crt" "$TMP_DIR/bare-ip-srv/server.crt"

BARE_LINK_9443="$("$ROUNDTRIP_PREFIX/bin/lantao-server" link --invitation "$TMP_DIR/bare-ip-srv/invitation.json")"
"$CLIENT_BIN" import "$BARE_LINK_9443" --output "$TMP_DIR/bare-ip-9443-cli/client.toml" >/dev/null
grep -Fq 'server = "203.0.113.10:9443"' "$TMP_DIR/bare-ip-9443-cli/client.toml"
grep -Fq 'enable_quic = false' "$TMP_DIR/bare-ip-9443-cli/client.toml"
grep -Fq 'prefer_quic = false' "$TMP_DIR/bare-ip-9443-cli/client.toml"
echo "PASS: --change-port with --disable-quic kept listen_quic empty"

# --- Uninstall tests (isolated temp prefix & dir only) ---
UNINST_BOOT_PFX="$TMP_DIR/uninst-boot-pfx"
UNINST_BOOT_DIR="$TMP_DIR/uninst-boot-srv"
install -d "$UNINST_BOOT_PFX/bin"
install -m 0755 "$SERVER_BIN" "$UNINST_BOOT_PFX/bin/lantao-server"
"$SERVER_BIN" setup --dir "$UNINST_BOOT_DIR" --advertise "127.0.0.1:8443" >/dev/null

DRY_UNINST_BOOT="$("$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --dry-run --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX")"
printf '%s\n' "$DRY_UNINST_BOOT" | grep -Fq "rm -f $UNINST_BOOT_PFX/bin/lantao-server"
printf '%s\n' "$DRY_UNINST_BOOT" | grep -Fq "rm -rf $UNINST_BOOT_DIR"
[ -x "$UNINST_BOOT_PFX/bin/lantao-server" ] && [ -f "$UNINST_BOOT_DIR/server.toml" ]

# Uninstall without --purge preserves config directory
"$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --yes --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX" >/dev/null
if [ -e "$UNINST_BOOT_PFX/bin/lantao-server" ]; then
    echo "error: bootstrap.sh --uninstall did not remove binary" >&2
    exit 1
fi
[ -f "$UNINST_BOOT_DIR/server.toml" ]

# Reinstall binary and uninstall with --purge
install -m 0755 "$SERVER_BIN" "$UNINST_BOOT_PFX/bin/lantao-server"
"$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX" >/dev/null
if [ -e "$UNINST_BOOT_PFX/bin/lantao-server" ] || [ -e "$UNINST_BOOT_DIR" ]; then
    echo "error: bootstrap.sh --uninstall --purge --yes left binary or config dir behind" >&2
    exit 1
fi
POST_UNINST_STATUS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX")"
printf '%s\n' "$POST_UNINST_STATUS" | grep -Fq 'Not Installed'
echo "PASS: bootstrap.sh server --uninstall --dry-run and --purge --yes"

UNINST_DEP_PFX="$TMP_DIR/uninst-dep-pfx"
UNINST_DEP_DIR="$TMP_DIR/uninst-dep-srv"
install -d "$UNINST_DEP_PFX/bin"
install -m 0755 "$SERVER_BIN" "$UNINST_DEP_PFX/bin/lantao-server"
"$SERVER_BIN" setup --dir "$UNINST_DEP_DIR" --advertise "127.0.0.1:8443" >/dev/null

DRY_UNINST_DEP="$("$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --dry-run --dir "$UNINST_DEP_DIR" --prefix "$UNINST_DEP_PFX")"
printf '%s\n' "$DRY_UNINST_DEP" | grep -Fq "rm -f $UNINST_DEP_PFX/bin/lantao-server"
[ -x "$UNINST_DEP_PFX/bin/lantao-server" ] && [ -f "$UNINST_DEP_DIR/server.toml" ]

"$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --yes --dir "$UNINST_DEP_DIR" --prefix "$UNINST_DEP_PFX" >/dev/null
if [ -e "$UNINST_DEP_PFX/bin/lantao-server" ] || [ -e "$UNINST_DEP_DIR" ]; then
    echo "error: deploy-server.sh --uninstall --purge --yes left binary or config dir behind" >&2
    exit 1
fi
echo "PASS: deploy-server.sh --uninstall --dry-run and --purge --yes"

# --- Interactive menu tests (piped non-TTY input) ---
MENU_SRV="$TMP_DIR/menu-srv"
"$SERVER_BIN" setup --dir "$MENU_SRV" --server-name "menu.test" --advertise "203.0.113.50:8443" --quic-window-profile high >/dev/null

MENU_BOOT_OUT="$(printf '2\n3\n11443\n6\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Lantao 服务端状态'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq '1. 安装 / 部署服务端'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Updated listen port to 11443'
grep -Fq 'listen_tcp = "0.0.0.0:11443"' "$MENU_SRV/server.toml"
grep -Fq '"server": "203.0.113.50:11443"' "$MENU_SRV/invitation.json"

MENU_SUB_OUT="$(printf '2\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_SUB_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$MENU_SUB_OUT" | grep -Fq '203.0.113.50:11443'

# Zero-arg bootstrap.sh launches interactive menu cleanly (non-destructive exit 0)
MENU_NOARG_OUT="$(printf '0\n' | LANTAO_OFFLINE=1 LANTAO_MENU_TTY=/dev/stdin "$REPO_ROOT/scripts/bootstrap.sh")"
printf '%s\n' "$MENU_NOARG_OUT" | grep -Fq 'Lantao 服务端状态'
printf '%s\n' "$MENU_NOARG_OUT" | grep -Fq '0. 退出'

MENU_DEP_OUT="$(printf '2\n3\n12443\n0\n' | "$REPO_ROOT/scripts/deploy-server.sh" --menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Lantao 服务端状态'
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Updated listen port to 12443'
grep -Fq 'listen_tcp = "0.0.0.0:12443"' "$MENU_SRV/server.toml"
grep -Fq '"server": "203.0.113.50:12443"' "$MENU_SRV/invitation.json"

# Menu action 11: live rename, then read-only dry-run through both scripts.
cp "$MENU_SRV/server.key" "$TMP_DIR/menu-name.key"
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        menu_command=("$REPO_ROOT/scripts/$script" server)
    else
        menu_command=("$REPO_ROOT/scripts/$script")
    fi
    MENU_NAME_OUT="$(printf '11\n香港-Menu 01\n0\n' | "${menu_command[@]}" --menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$MENU_NAME_OUT" | grep -Fq '11. 设置/修改节点名称 (Set node name)'
    printf '%s\n' "$MENU_NAME_OUT" | grep -Fq '#香港-Menu%2001'
    grep -Fq '"name": "香港-Menu 01"' "$MENU_SRV/invitation.json"
    cp "$MENU_SRV/invitation.json" "$TMP_DIR/menu-name.json"
    MENU_NAME_DRY="$(printf '11\nDry Name\n0\n' | "${menu_command[@]}" --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$MENU_NAME_DRY" | grep -Fq 'action: set-name -> Dry Name'
    cmp -s "$TMP_DIR/menu-name.json" "$MENU_SRV/invitation.json"
    cmp -s "$TMP_DIR/menu-name.key" "$MENU_SRV/server.key"
done
echo 'PASS: menu action 11 live and dry-run preserve credentials'

# Menu action 8 rotates credentials while keeping address, SNI, custom name and high windows.
"$SERVER_BIN" set-name --invitation "$MENU_SRV/invitation.json" --name='--clear' >/dev/null
for script in bootstrap.sh deploy-server.sh; do
    if [ "$script" = bootstrap.sh ]; then
        menu_command=("$REPO_ROOT/scripts/$script" server)
    else
        menu_command=("$REPO_ROOT/scripts/$script")
    fi
    PRE_RESET_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$MENU_SRV/server.toml")"
    cp "$MENU_SRV/server.crt" "$TMP_DIR/pre-reset.crt"
    cp "$MENU_SRV/server.key" "$TMP_DIR/pre-reset.key"
    MENU_RESET_OUT="$(printf '8\ny\n0\n' | "${menu_command[@]}" --menu --offline --no-systemd --no-tune \
        --node-name 'Ignored CLI name' --quic-window-profile default --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
    printf '%s\n' "$MENU_RESET_OUT" | grep -Eq '^Node link: lantao://.*#--clear$'
    POST_RESET_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$MENU_SRV/server.toml")"
    if [ "$PRE_RESET_TOKEN" = "$POST_RESET_TOKEN" ]; then
        echo "error: $script menu action 8 did not regenerate token" >&2
        exit 1
    fi
    for extension in crt key; do
        if cmp -s "$TMP_DIR/pre-reset.$extension" "$MENU_SRV/server.$extension"; then
            echo "error: $script menu action 8 did not regenerate server.$extension" >&2
            exit 1
        fi
    done
    grep -Fq 'listen_tcp = "0.0.0.0:12443"' "$MENU_SRV/server.toml"
    grep -Fq '"server": "203.0.113.50:12443"' "$MENU_SRV/invitation.json"
    grep -Fq '"server_name": "menu.test"' "$MENU_SRV/invitation.json"
    grep -Fq '"name": "--clear"' "$MENU_SRV/invitation.json"
    for setting in 'quic_stream_receive_window_bytes = 16777216' 'quic_receive_window_bytes = 67108864' 'quic_send_window_bytes = 33554432'; do
        grep -Fq "$setting" "$MENU_SRV/server.toml"
    done
done
echo 'PASS: both menu resets rotate credentials and preserve custom names and high QUIC windows'

# Menu action 1 (interactive install/deploy with custom SNI, QUIC disabled, fallback_addr)
MENU_INST_DIR="$TMP_DIR/menu-install-srv"
MENU_INST_OUT="$(printf '1\n13443\n203.0.113.99\ncustom.sni.test\nMenu-Node 01\n2\nn\n127.0.0.1:8080\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --no-systemd --dir "$MENU_INST_DIR" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_INST_OUT" | grep -Fq 'Node link: lantao://'
printf '%s\n' "$MENU_INST_OUT" | grep -Fq 'Firewall reminder: allow TCP 13443'
grep -Fq 'listen_tcp = "0.0.0.0:13443"' "$MENU_INST_DIR/server.toml"
grep -Fq 'listen_quic = ""' "$MENU_INST_DIR/server.toml"
grep -Fq 'enable_quic = false' "$MENU_INST_DIR/server.toml"
grep -Fq 'fallback_addr = "127.0.0.1:8080"' "$MENU_INST_DIR/server.toml"
grep -Fq '"server": "203.0.113.99:13443"' "$MENU_INST_DIR/invitation.json"
grep -Fq '"server_name": "custom.sni.test"' "$MENU_INST_DIR/invitation.json"

grep -Fq '"name": "Menu-Node 01"' "$MENU_INST_DIR/invitation.json"
grep -Fq 'quic_stream_receive_window_bytes = 16777216' "$MENU_INST_DIR/server.toml"
grep -Fq 'quic_receive_window_bytes = 67108864' "$MENU_INST_DIR/server.toml"
grep -Fq 'quic_send_window_bytes = 33554432' "$MENU_INST_DIR/server.toml"

# Menu action 9 (interactive uninstall + purge against isolated temp prefix & dir)
MENU_UNINST_PFX="$TMP_DIR/menu-uninst-pfx"
MENU_UNINST_DIR="$TMP_DIR/menu-uninst-srv"
install -d "$MENU_UNINST_PFX/bin"
install -m 0755 "$SERVER_BIN" "$MENU_UNINST_PFX/bin/lantao-server"
"$SERVER_BIN" setup --dir "$MENU_UNINST_DIR" --advertise "127.0.0.1:8443" >/dev/null
printf '9\ny\ny\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --dir "$MENU_UNINST_DIR" --prefix "$MENU_UNINST_PFX" >/dev/null
if [ -e "$MENU_UNINST_PFX/bin/lantao-server" ] || [ -e "$MENU_UNINST_DIR" ]; then
    echo "error: menu action 9 did not remove binary and config directory" >&2
    exit 1
fi

# Piped execution (`curl ... | bash -s -- ...` simulation) & fast fallback when offline/sandboxed
PIPED_STATUS="$(cat "$TMP_DIR/remote-copy/bootstrap.sh" | bash -s -- server --status --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$PIPED_STATUS" | grep -Fq 'Lantao 服务端状态'
printf '%s\n' "$PIPED_STATUS" | grep -Fq '203.0.113.50:12443'
echo "PASS: interactive server management menu (actions 1/2/3/6/8/9) and piped execution"

# --- Security & edge-case regressions ---
# 1. Empty --dir / --prefix rejected in bootstrap.sh (cannot delete CWD or target /bin)
VICTIM_DIR="$TMP_DIR/victim-cwd"
SAFE_PFX="$TMP_DIR/safe-pfx"
install -d "$VICTIM_DIR" "$SAFE_PFX/bin"
install -m 0755 "$SERVER_BIN" "$SAFE_PFX/bin/lantao-server"
if (cd "$VICTIM_DIR" && "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "" --prefix "$SAFE_PFX" >/dev/null 2>&1); then
    echo "error: bootstrap.sh accepted empty --dir" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "$VICTIM_DIR" --prefix "" >/dev/null 2>&1; then
    echo "error: bootstrap.sh accepted empty --prefix" >&2
    exit 1
fi
[ -d "$VICTIM_DIR" ] && [ -x "$SAFE_PFX/bin/lantao-server" ]

# 2. Unsafe purge guards: trailing-slash $HOME, traversal (sub/.., .), and pre-removal check on /etc (+ dry-run)
FAKE_HOME="$TMP_DIR/fake-home"
install -d "$FAKE_HOME/sub"
if HOME="$FAKE_HOME/" "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "$FAKE_HOME" --prefix "$SAFE_PFX" >/dev/null 2>&1; then
    echo "error: bootstrap.sh allowed purging trailing-slash HOME" >&2
    exit 1
fi
if HOME="$FAKE_HOME" "$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --yes --dir "$FAKE_HOME/sub/.." --prefix "$SAFE_PFX" >/dev/null 2>&1; then
    echo "error: deploy-server.sh allowed purging HOME via sub/.." >&2
    exit 1
fi
if (cd "$FAKE_HOME" && HOME="$FAKE_HOME" "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "." --prefix "$SAFE_PFX" >/dev/null 2>&1); then
    echo "error: bootstrap.sh allowed purging '.'" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "/etc" --prefix "$SAFE_PFX" >/dev/null 2>&1; then
    echo "error: bootstrap.sh allowed purging /etc" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --dry-run --dir "/" --prefix "$SAFE_PFX" >/dev/null 2>&1; then
    echo "error: deploy-server.sh --dry-run allowed purging /" >&2
    exit 1
fi
# Binary in SAFE_PFX must NOT have been deleted before unsafe-dir rejection!
[ -d "$FAKE_HOME" ] && [ -d "$FAKE_HOME/sub" ] && [ -x "$SAFE_PFX/bin/lantao-server" ]
echo "PASS: --uninstall rejects empty args, trailing-slash HOME, traversal, and system roots before any removal"

# 3. Single-colon hex hostname (e.g. cafe:443) is NOT misclassified as bare IPv6
HEX_HOST_DRY="$("$REPO_ROOT/scripts/bootstrap.sh" server --dry-run --advertise "cafe:443" --port 443 --dir "$TMP_DIR/hex-dry" --prefix "$SAFE_PFX")"
printf '%s\n' "$HEX_HOST_DRY" | grep -Fq 'advertise: cafe:443'
printf '%s\n' "$HEX_HOST_DRY" | grep -Fq 'server_name: cafe'
"$SERVER_BIN" setup --dir "$TMP_DIR/hex-srv" --advertise "cafe:443" --port 443 >/dev/null
"$REPO_ROOT/scripts/bootstrap.sh" server --change-port 8443 --dir "$TMP_DIR/hex-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null
grep -Fq '"server": "cafe:8443"' "$TMP_DIR/hex-srv/invitation.json"
"$REPO_ROOT/scripts/deploy-server.sh" --change-port 9443 --dir "$TMP_DIR/hex-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null
grep -Fq '"server": "cafe:9443"' "$TMP_DIR/hex-srv/invitation.json"
echo "PASS: single-colon hex hostname (cafe:443) handled accurately"

# 4. --change-port fails on server.toml with neither listen_tcp nor listen_quic
mkdir -p "$TMP_DIR/empty-toml-srv"
: > "$TMP_DIR/empty-toml-srv/server.toml"
if "$REPO_ROOT/scripts/bootstrap.sh" server --change-port 8443 --dir "$TMP_DIR/empty-toml-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null 2>&1; then
    echo "error: bootstrap.sh --change-port succeeded on empty server.toml" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/deploy-server.sh" --change-port 8443 --dir "$TMP_DIR/empty-toml-srv" --prefix "$ROUNDTRIP_PREFIX" >/dev/null 2>&1; then
    echo "error: deploy-server.sh --change-port succeeded on empty server.toml" >&2
    exit 1
fi
echo "PASS: --change-port rejects server.toml missing listen_tcp and listen_quic"

# 5. Menu items 4 & 5 respect --dry-run
MENU_DRY_OUT="$(printf '4\n5\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_DRY_OUT" | grep -Fq '[dry-run] systemctl restart lantao-server.service'
printf '%s\n' "$MENU_DRY_OUT" | grep -Fq '[dry-run] systemctl stop lantao-server.service'
MENU_DEP_DRY_OUT="$(printf '4\n5\n0\n' | "$REPO_ROOT/scripts/deploy-server.sh" --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_DEP_DRY_OUT" | grep -Fq '[dry-run] systemctl restart lantao-server.service'
printf '%s\n' "$MENU_DEP_DRY_OUT" | grep -Fq '[dry-run] systemctl stop lantao-server.service'
echo "PASS: menu actions 4 & 5 respect --dry-run"

# 6. Linux kernel network tuning (--tune-network, --no-tune, and menu item 10)
DRY_TUNE_BOOT="$("$REPO_ROOT/scripts/bootstrap.sh" server --tune-network --dry-run)"
for expected in \
    '/etc/sysctl.d/99-lantao-proxy.conf' \
    'net.core.rmem_max = 16777216' \
    'net.core.wmem_max = 16777216' \
    'net.core.rmem_default = 2097152' \
    'net.core.wmem_default = 2097152' \
    'net.core.default_qdisc = fq' \
    'net.ipv4.tcp_congestion_control = bbr' \
    'net.ipv4.tcp_rmem = 4096 87380 16777216' \
    'net.ipv4.tcp_wmem = 4096 65536 16777216' \
    'sysctl -p /etc/sysctl.d/99-lantao-proxy.conf'; do
    printf '%s\n' "$DRY_TUNE_BOOT" | grep -Fq "$expected"
done

DRY_TUNE_DEP="$("$REPO_ROOT/scripts/deploy-server.sh" --tune-network --dry-run)"
for expected in \
    '/etc/sysctl.d/99-lantao-proxy.conf' \
    'net.core.rmem_max = 16777216' \
    'net.core.wmem_max = 16777216' \
    'net.core.rmem_default = 2097152' \
    'net.core.wmem_default = 2097152' \
    'net.core.default_qdisc = fq' \
    'net.ipv4.tcp_congestion_control = bbr' \
    'net.ipv4.tcp_rmem = 4096 87380 16777216' \
    'net.ipv4.tcp_wmem = 4096 65536 16777216' \
    'sysctl -p /etc/sysctl.d/99-lantao-proxy.conf'; do
    printf '%s\n' "$DRY_TUNE_DEP" | grep -Fq "$expected"
done

DRY_NOTUNE_BOOT="$("$REPO_ROOT/scripts/bootstrap.sh" server --no-tune --dry-run --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/notune-boot" --prefix "$TMP_DIR/notune-pfx")"
printf '%s\n' "$DRY_NOTUNE_BOOT" | grep -Fq 'kernel network tuning: skipped (--no-tune)'
DRY_NOTUNE_DEP="$("$REPO_ROOT/scripts/deploy-server.sh" --no-tune --dry-run --advertise 203.0.113.10:443 --port 443 --dir "$TMP_DIR/notune-dep" --prefix "$TMP_DIR/notune-pfx")"
printf '%s\n' "$DRY_NOTUNE_DEP" | grep -Fq 'kernel network tuning: skipped (--no-tune)'
if [ -e "$TMP_DIR/notune-boot" ] || [ -e "$TMP_DIR/notune-dep" ] || [ -e "$TMP_DIR/notune-pfx" ]; then
    echo "error: --no-tune --dry-run created files or directories" >&2
    exit 1
fi

printf '%s\n' "$DRY_BOOT_SRV" | grep -Fq 'kernel network tuning: auto on Linux root'
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'kernel network tuning: auto on Linux root'

if "$REPO_ROOT/scripts/bootstrap.sh" server --tune-network --no-tune --dry-run >/dev/null 2>&1; then
    echo "error: bootstrap.sh accepted conflicting --tune-network and --no-tune" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/deploy-server.sh" --tune-network --no-tune --dry-run >/dev/null 2>&1; then
    echo "error: deploy-server.sh accepted conflicting --tune-network and --no-tune" >&2
    exit 1
fi

MENU_TUNE_BOOT="$(printf '10\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_TUNE_BOOT" | grep -Fq '10. 优化内核网络'
printf '%s\n' "$MENU_TUNE_BOOT" | grep -Fq 'net.ipv4.tcp_congestion_control = bbr'
MENU_TUNE_DEP="$(printf '10\n0\n' | "$REPO_ROOT/scripts/deploy-server.sh" --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_TUNE_DEP" | grep -Fq '10. 优化内核网络'
printf '%s\n' "$MENU_TUNE_DEP" | grep -Fq 'net.ipv4.tcp_congestion_control = bbr'
echo "PASS: --tune-network, --no-tune, and menu action 10 dry-run checks"

echo "Smoke test completed successfully."
