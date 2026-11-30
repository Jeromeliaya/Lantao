#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TMP_DIR="$(mktemp -d "${TMP_BASE:-/tmp}/otter-proxy-smoke.XXXXXX")"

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

# Remote bootstrap.sh invocation (no local Cargo.toml) defaults REPO to virgo699/otter-proxy
mkdir -p "$TMP_DIR/remote-copy"
cp "$REPO_ROOT/scripts/bootstrap.sh" "$TMP_DIR/remote-copy/bootstrap.sh"
chmod +x "$TMP_DIR/remote-copy/bootstrap.sh"
DRY_REMOTE_DEFAULT="$("$TMP_DIR/remote-copy/bootstrap.sh" server --dry-run --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/rem-srv" --prefix "$TMP_DIR/rem-pfx" 2>&1)"
printf '%s\n' "$DRY_REMOTE_DEFAULT" | grep -Fq 'https://github.com/virgo699/otter-proxy/releases/latest/download/otter-proxy-'
DRY_REMOTE_OVERRIDE="$(OTTER_REPO="custom/otter-fork" "$TMP_DIR/remote-copy/bootstrap.sh" server --dry-run --advertise 203.0.113.10 --port 443 --dir "$TMP_DIR/rem-srv" --prefix "$TMP_DIR/rem-pfx" 2>&1)"
printf '%s\n' "$DRY_REMOTE_OVERRIDE" | grep -Fq 'https://github.com/custom/otter-fork/releases/latest/download/otter-proxy-'
if [ -e "$TMP_DIR/rem-srv" ] || [ -e "$TMP_DIR/rem-pfx" ]; then
    echo "error: remote bootstrap.sh --dry-run created files or directories" >&2
    exit 1
fi
echo "PASS: remote bootstrap.sh defaults REPO to virgo699/otter-proxy and respects OTTER_REPO"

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
    --fallback-addr 127.0.0.1:8080 \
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

# --- Status dashboard tests ---
BOOT_STATUS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$BOOT_STATUS" | grep -Fq "$ROUNDTRIP_PREFIX/bin/otter-server"
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'otter-server '
printf '%s\n' "$BOOT_STATUS" | grep -Fq '127.0.0.1:8443'
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'roundtrip.test'
printf '%s\n' "$BOOT_STATUS" | grep -Fq '0.0.0.0:8443'
printf '%s\n' "$BOOT_STATUS" | grep -Fq 'TCP/TLS + QUIC'
printf '%s\n' "$BOOT_STATUS" | grep -Fq '127.0.0.1:8080'
printf '%s\n' "$BOOT_STATUS" | grep -Fq "$TMP_DIR/roundtrip-srv"
printf '%s\n' "$BOOT_STATUS" | grep -Fq '网络优化 (Kernel)'

DEPLOY_STATUS="$("$REPO_ROOT/scripts/deploy-server.sh" --status --offline --dir "$TMP_DIR/bare-ip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$DEPLOY_STATUS" | grep -Fq "$ROUNDTRIP_PREFIX/bin/otter-server"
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
printf '%s\n' "$CP_BOOT_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$CP_BOOT_OUT" | grep -Fq 'Firewall reminder: allow TCP/UDP 9443'
grep -Fq 'listen_tcp = "0.0.0.0:9443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq 'listen_quic = "0.0.0.0:9443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq "\"token\" = \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/server.toml" || grep -Fq "token = \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq '"server": "127.0.0.1:9443"' "$TMP_DIR/roundtrip-srv/invitation.json"
grep -Fq '"server_name": "roundtrip.test"' "$TMP_DIR/roundtrip-srv/invitation.json"
grep -Fq "\"token\": \"$ORIG_TOKEN\"" "$TMP_DIR/roundtrip-srv/invitation.json"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/roundtrip-srv/server.crt"
cmp -s "$TMP_DIR/orig-rt.key" "$TMP_DIR/roundtrip-srv/server.key"

CP_LINK_9443="$("$ROUNDTRIP_PREFIX/bin/otter-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
"$CLIENT_BIN" import "$CP_LINK_9443" --output "$TMP_DIR/cp-9443-cli/client.toml" >/dev/null
grep -Fq 'server = "127.0.0.1:9443"' "$TMP_DIR/cp-9443-cli/client.toml"
grep -Fq 'server_name = "roundtrip.test"' "$TMP_DIR/cp-9443-cli/client.toml"
grep -Fq "token = \"$ORIG_TOKEN\"" "$TMP_DIR/cp-9443-cli/client.toml"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/cp-9443-cli/client.crt"
echo "PASS: bootstrap.sh server --change-port 9443 preserved keys and produced valid link"

# Real change-port via deploy-server.sh -> 10443
CP_DEP_OUT="$("$REPO_ROOT/scripts/deploy-server.sh" --change-port 10443 --dir "$TMP_DIR/roundtrip-srv" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$CP_DEP_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$CP_DEP_OUT" | grep -Fq 'Firewall reminder: allow TCP/UDP 10443'
grep -Fq 'listen_tcp = "0.0.0.0:10443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq 'listen_quic = "0.0.0.0:10443"' "$TMP_DIR/roundtrip-srv/server.toml"
grep -Fq '"server": "127.0.0.1:10443"' "$TMP_DIR/roundtrip-srv/invitation.json"
cmp -s "$TMP_DIR/orig-rt.crt" "$TMP_DIR/roundtrip-srv/server.crt"
cmp -s "$TMP_DIR/orig-rt.key" "$TMP_DIR/roundtrip-srv/server.key"

CP_LINK_10443="$("$ROUNDTRIP_PREFIX/bin/otter-server" link --invitation "$TMP_DIR/roundtrip-srv/invitation.json")"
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
IPV6_LINK="$("$ROUNDTRIP_PREFIX/bin/otter-server" link --invitation "$TMP_DIR/ipv6-srv/invitation.json")"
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

BARE_LINK_9443="$("$ROUNDTRIP_PREFIX/bin/otter-server" link --invitation "$TMP_DIR/bare-ip-srv/invitation.json")"
"$CLIENT_BIN" import "$BARE_LINK_9443" --output "$TMP_DIR/bare-ip-9443-cli/client.toml" >/dev/null
grep -Fq 'server = "203.0.113.10:9443"' "$TMP_DIR/bare-ip-9443-cli/client.toml"
grep -Fq 'enable_quic = false' "$TMP_DIR/bare-ip-9443-cli/client.toml"
grep -Fq 'prefer_quic = false' "$TMP_DIR/bare-ip-9443-cli/client.toml"
echo "PASS: --change-port with --disable-quic kept listen_quic empty"

# --- Uninstall tests (isolated temp prefix & dir only) ---
UNINST_BOOT_PFX="$TMP_DIR/uninst-boot-pfx"
UNINST_BOOT_DIR="$TMP_DIR/uninst-boot-srv"
install -d "$UNINST_BOOT_PFX/bin"
install -m 0755 "$SERVER_BIN" "$UNINST_BOOT_PFX/bin/otter-server"
"$SERVER_BIN" setup --dir "$UNINST_BOOT_DIR" --advertise "127.0.0.1:8443" >/dev/null

DRY_UNINST_BOOT="$("$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --dry-run --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX")"
printf '%s\n' "$DRY_UNINST_BOOT" | grep -Fq "rm -f $UNINST_BOOT_PFX/bin/otter-server"
printf '%s\n' "$DRY_UNINST_BOOT" | grep -Fq "rm -rf $UNINST_BOOT_DIR"
[ -x "$UNINST_BOOT_PFX/bin/otter-server" ] && [ -f "$UNINST_BOOT_DIR/server.toml" ]

# Uninstall without --purge preserves config directory
"$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --yes --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX" >/dev/null
if [ -e "$UNINST_BOOT_PFX/bin/otter-server" ]; then
    echo "error: bootstrap.sh --uninstall did not remove binary" >&2
    exit 1
fi
[ -f "$UNINST_BOOT_DIR/server.toml" ]

# Reinstall binary and uninstall with --purge
install -m 0755 "$SERVER_BIN" "$UNINST_BOOT_PFX/bin/otter-server"
"$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX" >/dev/null
if [ -e "$UNINST_BOOT_PFX/bin/otter-server" ] || [ -e "$UNINST_BOOT_DIR" ]; then
    echo "error: bootstrap.sh --uninstall --purge --yes left binary or config dir behind" >&2
    exit 1
fi
POST_UNINST_STATUS="$("$REPO_ROOT/scripts/bootstrap.sh" server --status --offline --dir "$UNINST_BOOT_DIR" --prefix "$UNINST_BOOT_PFX")"
printf '%s\n' "$POST_UNINST_STATUS" | grep -Fq 'Not Installed'
echo "PASS: bootstrap.sh server --uninstall --dry-run and --purge --yes"

UNINST_DEP_PFX="$TMP_DIR/uninst-dep-pfx"
UNINST_DEP_DIR="$TMP_DIR/uninst-dep-srv"
install -d "$UNINST_DEP_PFX/bin"
install -m 0755 "$SERVER_BIN" "$UNINST_DEP_PFX/bin/otter-server"
"$SERVER_BIN" setup --dir "$UNINST_DEP_DIR" --advertise "127.0.0.1:8443" >/dev/null

DRY_UNINST_DEP="$("$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --dry-run --dir "$UNINST_DEP_DIR" --prefix "$UNINST_DEP_PFX")"
printf '%s\n' "$DRY_UNINST_DEP" | grep -Fq "rm -f $UNINST_DEP_PFX/bin/otter-server"
[ -x "$UNINST_DEP_PFX/bin/otter-server" ] && [ -f "$UNINST_DEP_DIR/server.toml" ]

"$REPO_ROOT/scripts/deploy-server.sh" --uninstall --purge --yes --dir "$UNINST_DEP_DIR" --prefix "$UNINST_DEP_PFX" >/dev/null
if [ -e "$UNINST_DEP_PFX/bin/otter-server" ] || [ -e "$UNINST_DEP_DIR" ]; then
    echo "error: deploy-server.sh --uninstall --purge --yes left binary or config dir behind" >&2
    exit 1
fi
echo "PASS: deploy-server.sh --uninstall --dry-run and --purge --yes"

# --- Interactive menu tests (piped non-TTY input) ---
MENU_SRV="$TMP_DIR/menu-srv"
"$SERVER_BIN" setup --dir "$MENU_SRV" --server-name "menu.test" --advertise "203.0.113.50:8443" >/dev/null

MENU_BOOT_OUT="$(printf '2\n3\n11443\n6\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Otter Proxy 服务端状态'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq '1. 安装 / 部署服务端'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$MENU_BOOT_OUT" | grep -Fq 'Updated listen port to 11443'
grep -Fq 'listen_tcp = "0.0.0.0:11443"' "$MENU_SRV/server.toml"
grep -Fq '"server": "203.0.113.50:11443"' "$MENU_SRV/invitation.json"

MENU_SUB_OUT="$(printf '2\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_SUB_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$MENU_SUB_OUT" | grep -Fq '203.0.113.50:11443'

# Zero-arg bootstrap.sh launches interactive menu cleanly (non-destructive exit 0)
MENU_NOARG_OUT="$(printf '0\n' | OTTER_OFFLINE=1 OTTER_MENU_TTY=/dev/stdin "$REPO_ROOT/scripts/bootstrap.sh")"
printf '%s\n' "$MENU_NOARG_OUT" | grep -Fq 'Otter Proxy 服务端状态'
printf '%s\n' "$MENU_NOARG_OUT" | grep -Fq '0. 退出'

MENU_DEP_OUT="$(printf '2\n3\n12443\n0\n' | "$REPO_ROOT/scripts/deploy-server.sh" --menu --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Otter Proxy 服务端状态'
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$MENU_DEP_OUT" | grep -Fq 'Updated listen port to 12443'
grep -Fq 'listen_tcp = "0.0.0.0:12443"' "$MENU_SRV/server.toml"
grep -Fq '"server": "203.0.113.50:12443"' "$MENU_SRV/invitation.json"

# Menu action 8 (reset keys/config) regenerates token & cert while keeping port/advertise/SNI
PRE_RESET_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$MENU_SRV/server.toml")"
cp "$MENU_SRV/server.crt" "$TMP_DIR/pre-reset.crt"
MENU_RESET_OUT="$(printf '8\ny\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --no-systemd --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_RESET_OUT" | grep -Fq 'Node link: otter://'
POST_RESET_TOKEN="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/ { print $2; exit }' "$MENU_SRV/server.toml")"
if [ "$PRE_RESET_TOKEN" = "$POST_RESET_TOKEN" ]; then
    echo "error: menu action 8 did not regenerate token" >&2
    exit 1
fi
if cmp -s "$TMP_DIR/pre-reset.crt" "$MENU_SRV/server.crt"; then
    echo "error: menu action 8 did not regenerate server.crt" >&2
    exit 1
fi
grep -Fq 'listen_tcp = "0.0.0.0:12443"' "$MENU_SRV/server.toml"
grep -Fq '"server": "203.0.113.50:12443"' "$MENU_SRV/invitation.json"
grep -Fq '"server_name": "menu.test"' "$MENU_SRV/invitation.json"

# Menu action 1 (interactive install/deploy with custom SNI, QUIC disabled, fallback_addr)
MENU_INST_DIR="$TMP_DIR/menu-install-srv"
MENU_INST_OUT="$(printf '1\n13443\n203.0.113.99\ncustom.sni.test\nn\n127.0.0.1:8080\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --no-systemd --dir "$MENU_INST_DIR" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_INST_OUT" | grep -Fq 'Node link: otter://'
printf '%s\n' "$MENU_INST_OUT" | grep -Fq 'Firewall reminder: allow TCP 13443'
grep -Fq 'listen_tcp = "0.0.0.0:13443"' "$MENU_INST_DIR/server.toml"
grep -Fq 'listen_quic = ""' "$MENU_INST_DIR/server.toml"
grep -Fq 'enable_quic = false' "$MENU_INST_DIR/server.toml"
grep -Fq 'fallback_addr = "127.0.0.1:8080"' "$MENU_INST_DIR/server.toml"
grep -Fq '"server": "203.0.113.99:13443"' "$MENU_INST_DIR/invitation.json"
grep -Fq '"server_name": "custom.sni.test"' "$MENU_INST_DIR/invitation.json"

# Menu action 9 (interactive uninstall + purge against isolated temp prefix & dir)
MENU_UNINST_PFX="$TMP_DIR/menu-uninst-pfx"
MENU_UNINST_DIR="$TMP_DIR/menu-uninst-srv"
install -d "$MENU_UNINST_PFX/bin"
install -m 0755 "$SERVER_BIN" "$MENU_UNINST_PFX/bin/otter-server"
"$SERVER_BIN" setup --dir "$MENU_UNINST_DIR" --advertise "127.0.0.1:8443" >/dev/null
printf '9\ny\ny\n0\n' | "$REPO_ROOT/scripts/bootstrap.sh" server --menu --offline --dir "$MENU_UNINST_DIR" --prefix "$MENU_UNINST_PFX" >/dev/null
if [ -e "$MENU_UNINST_PFX/bin/otter-server" ] || [ -e "$MENU_UNINST_DIR" ]; then
    echo "error: menu action 9 did not remove binary and config directory" >&2
    exit 1
fi

# Piped execution (`curl ... | bash -s -- ...` simulation) & fast fallback when offline/sandboxed
PIPED_STATUS="$(cat "$TMP_DIR/remote-copy/bootstrap.sh" | bash -s -- server --status --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$PIPED_STATUS" | grep -Fq 'Otter Proxy 服务端状态'
printf '%s\n' "$PIPED_STATUS" | grep -Fq '203.0.113.50:12443'
echo "PASS: interactive server management menu (actions 1/2/3/6/8/9) and piped execution"

# --- Security & edge-case regressions ---
# 1. Empty --dir / --prefix rejected in bootstrap.sh (cannot delete CWD or target /bin)
VICTIM_DIR="$TMP_DIR/victim-cwd"
SAFE_PFX="$TMP_DIR/safe-pfx"
install -d "$VICTIM_DIR" "$SAFE_PFX/bin"
install -m 0755 "$SERVER_BIN" "$SAFE_PFX/bin/otter-server"
if (cd "$VICTIM_DIR" && "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "" --prefix "$SAFE_PFX" >/dev/null 2>&1); then
    echo "error: bootstrap.sh accepted empty --dir" >&2
    exit 1
fi
if "$REPO_ROOT/scripts/bootstrap.sh" server --uninstall --purge --yes --dir "$VICTIM_DIR" --prefix "" >/dev/null 2>&1; then
    echo "error: bootstrap.sh accepted empty --prefix" >&2
    exit 1
fi
[ -d "$VICTIM_DIR" ] && [ -x "$SAFE_PFX/bin/otter-server" ]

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
[ -d "$FAKE_HOME" ] && [ -d "$FAKE_HOME/sub" ] && [ -x "$SAFE_PFX/bin/otter-server" ]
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
printf '%s\n' "$MENU_DRY_OUT" | grep -Fq '[dry-run] systemctl restart otter-server.service'
printf '%s\n' "$MENU_DRY_OUT" | grep -Fq '[dry-run] systemctl stop otter-server.service'
MENU_DEP_DRY_OUT="$(printf '4\n5\n0\n' | "$REPO_ROOT/scripts/deploy-server.sh" --menu --dry-run --offline --dir "$MENU_SRV" --prefix "$ROUNDTRIP_PREFIX")"
printf '%s\n' "$MENU_DEP_DRY_OUT" | grep -Fq '[dry-run] systemctl restart otter-server.service'
printf '%s\n' "$MENU_DEP_DRY_OUT" | grep -Fq '[dry-run] systemctl stop otter-server.service'
echo "PASS: menu actions 4 & 5 respect --dry-run"

# 6. Linux kernel network tuning (--tune-network, --no-tune, and menu item 10)
DRY_TUNE_BOOT="$("$REPO_ROOT/scripts/bootstrap.sh" server --tune-network --dry-run)"
for expected in \
    '/etc/sysctl.d/99-otter-proxy.conf' \
    'net.core.rmem_max = 16777216' \
    'net.core.wmem_max = 16777216' \
    'net.core.rmem_default = 2097152' \
    'net.core.wmem_default = 2097152' \
    'net.core.default_qdisc = fq' \
    'net.ipv4.tcp_congestion_control = bbr' \
    'net.ipv4.tcp_rmem = 4096 87380 16777216' \
    'net.ipv4.tcp_wmem = 4096 65536 16777216' \
    'sysctl -p /etc/sysctl.d/99-otter-proxy.conf'; do
    printf '%s\n' "$DRY_TUNE_BOOT" | grep -Fq "$expected"
done

DRY_TUNE_DEP="$("$REPO_ROOT/scripts/deploy-server.sh" --tune-network --dry-run)"
for expected in \
    '/etc/sysctl.d/99-otter-proxy.conf' \
    'net.core.rmem_max = 16777216' \
    'net.core.wmem_max = 16777216' \
    'net.core.rmem_default = 2097152' \
    'net.core.wmem_default = 2097152' \
    'net.core.default_qdisc = fq' \
    'net.ipv4.tcp_congestion_control = bbr' \
    'net.ipv4.tcp_rmem = 4096 87380 16777216' \
    'net.ipv4.tcp_wmem = 4096 65536 16777216' \
    'sysctl -p /etc/sysctl.d/99-otter-proxy.conf'; do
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
