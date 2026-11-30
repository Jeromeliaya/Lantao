#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/otter-proxy-smoke.XXXXXX")"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$REPO_ROOT"

for SCRIPT in "$REPO_ROOT"/scripts/*.sh; do
    bash -n "$SCRIPT"
done
bash -n "$REPO_ROOT/scripts/deploy-server.sh" "$REPO_ROOT/scripts/connect-client.sh"
echo "PASS: shell syntax check"

DRY_BOTH="$("$REPO_ROOT/scripts/install.sh" --dry-run --mode both --prefix "$TMP_DIR/prefix")"
echo "$DRY_BOTH" | grep -q "otter-server"
echo "$DRY_BOTH" | grep -q "otter-client"
if [ -e "$TMP_DIR/prefix" ]; then
    echo "error: install.sh --dry-run created prefix directory" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode both"

DRY_SERVER="$("$REPO_ROOT/scripts/install.sh" --dry-run --mode server --prefix "$TMP_DIR/prefix-s")"
echo "$DRY_SERVER" | grep -q "otter-server"
if echo "$DRY_SERVER" | grep -q "otter-client"; then
    echo "error: --mode server unexpectedly included otter-client" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode server"

DRY_CLIENT="$("$REPO_ROOT/scripts/install.sh" --dry-run --mode client --prefix "$TMP_DIR/prefix-c")"
echo "$DRY_CLIENT" | grep -q "otter-client"
if echo "$DRY_CLIENT" | grep -q "otter-server"; then
    echo "error: --mode client unexpectedly included otter-server" >&2
    exit 1
fi
echo "PASS: install.sh --dry-run --mode client"

DRY_RELEASE="$("$REPO_ROOT/scripts/install.sh" --dry-run --mode server --repo example/otter-proxy --prefix "$TMP_DIR/prefix-rel")"
printf '%s\n' "$DRY_RELEASE" | grep -Fq 'https://github.com/example/otter-proxy/releases/latest/download/otter-proxy-'
echo "PASS: install.sh --dry-run --repo prebuilt download"

DRY_BOOT_SRV="$("$REPO_ROOT/scripts/bootstrap.sh" server --dry-run --repo example/otter-proxy --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/boot-srv" --prefix "$TMP_DIR/boot-prefix")"
printf '%s\n' "$DRY_BOOT_SRV" | grep -Fq 'advertise: 203.0.113.10:443'
printf '%s\n' "$DRY_BOOT_SRV" | grep -Fq 'server_name: 203.0.113.10'
DRY_BOOT_CLI="$("$REPO_ROOT/scripts/bootstrap.sh" client --dry-run --repo example/otter-proxy --link "otter://test" --daemon --system-proxy --output "$TMP_DIR/boot-cli/client.toml" --prefix "$TMP_DIR/boot-prefix")"
printf '%s\n' "$DRY_BOOT_CLI" | grep -Fq 'install & start background daemon'
printf '%s\n' "$DRY_BOOT_CLI" | grep -Fq 'enable OS system proxy (HTTP/HTTPS/SOCKS5): 127.0.0.1:1080'
DRY_BOOT_STOP="$("$REPO_ROOT/scripts/bootstrap.sh" client --dry-run --stop)"
printf '%s\n' "$DRY_BOOT_STOP" | grep -Fq 'disable OS system proxy (HTTP/HTTPS/SOCKS5)'
if [ -e "$TMP_DIR/boot-srv" ] || [ -e "$TMP_DIR/boot-cli" ] || [ -e "$TMP_DIR/boot-prefix" ]; then
    echo "error: bootstrap.sh --dry-run created files or directories" >&2
    exit 1
fi
echo "PASS: bootstrap.sh --dry-run server and client"

DRY_DEPLOY="$("$REPO_ROOT/scripts/deploy-server.sh" --dry-run --advertise 203.0.113.10:8443 --port 8443 --dir "$TMP_DIR/hp-srv" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'advertise: 203.0.113.10:8443'
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'Node link:'
printf '%s\n' "$DRY_DEPLOY" | grep -Fq 'Firewall reminder: allow TCP/UDP 8443'
if [ -e "$TMP_DIR/hp-srv" ] || [ -e "$TMP_DIR/hp-prefix" ]; then
    echo "error: deploy-server.sh --dry-run created files or directories" >&2
    exit 1
fi
echo "PASS: deploy-server.sh --dry-run"

DRY_CONNECT="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --link "otter://test" --daemon --prefer-tcp --system-proxy --output "$TMP_DIR/hp-cli/client.toml" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'source: otter://test'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'system_proxy: 1'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'SOCKS5 address: 127.0.0.1:1080'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'HTTP/SOCKS5 mixed proxy: http://127.0.0.1:1080 | socks5h://127.0.0.1:1080'
printf '%s\n' "$DRY_CONNECT" | grep -Fq 'otter-client status --config'
printf '%s\n' "$DRY_CONNECT" | grep -Fq -- '--prefer-tcp'
DRY_CONNECT_NO_SYS="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --link "otter://test" --no-system-proxy --output "$TMP_DIR/hp-cli/client.toml" --prefix "$TMP_DIR/hp-prefix")"
printf '%s\n' "$DRY_CONNECT_NO_SYS" | grep -Fq 'system_proxy: 0'
DRY_CONNECT_STOP="$("$REPO_ROOT/scripts/connect-client.sh" --dry-run --stop)"
printf '%s\n' "$DRY_CONNECT_STOP" | grep -Fq 'disable OS system proxy (HTTP/HTTPS/SOCKS5)'
printf '%s\n' "$DRY_CONNECT_STOP" | grep -Fq 'stop otter-client background daemon'
if [ -e "$TMP_DIR/hp-cli" ]; then
    echo "error: connect-client.sh --dry-run created output directory" >&2
    exit 1
fi
echo "PASS: connect-client.sh --dry-run"

cargo build --quiet --bins
SERVER_BIN="$REPO_ROOT/target/debug/otter-server"
CLIENT_BIN="$REPO_ROOT/target/debug/otter-client"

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
echo "PASS: otter-server setup generated config, keys, and invitation"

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
echo "PASS: otter-client import pinned server certificate and wrote client.toml"

ROUNDTRIP_PREFIX="$TMP_DIR/roundtrip-prefix"
install -d "$ROUNDTRIP_PREFIX/bin"
install -m 0755 "$SERVER_BIN" "$ROUNDTRIP_PREFIX/bin/otter-server"
install -m 0755 "$CLIENT_BIN" "$ROUNDTRIP_PREFIX/bin/otter-client"

ROUNDTRIP_DEPLOY="$("$REPO_ROOT/scripts/deploy-server.sh" --skip-build \
    --dir "$TMP_DIR/roundtrip-srv" \
    --prefix "$ROUNDTRIP_PREFIX" \
    --advertise 127.0.0.1:8443 \
    --port 8443 \
    --server-name "roundtrip.test")"
printf '%s\n' "$ROUNDTRIP_DEPLOY" | grep -Fq 'Node link: otter://'
echo "PASS: deploy-server.sh setup created roundtrip invitation"

LINK="$("$ROUNDTRIP_PREFIX/bin/otter-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
[[ "$LINK" == otter://* && "$LINK" != *$'\n'* ]] || {
    echo "error: otter-server link did not print one otter:// link" >&2
    exit 1
}
echo "PASS: otter-server link printed a single node link"

"$REPO_ROOT/scripts/connect-client.sh" --skip-build --import-only \
    --link "$LINK" \
    --output "$TMP_DIR/roundtrip-cli/client.toml" \
    --prefix "$ROUNDTRIP_PREFIX" \
    --socks "127.0.0.1:11080" >/dev/null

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
echo "PASS: deploy-server.sh and connect-client.sh node-link roundtrip"

# Bare-IP setup without --server-name and with --disable-quic encoded into otter:// link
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

echo "Smoke test completed successfully."
