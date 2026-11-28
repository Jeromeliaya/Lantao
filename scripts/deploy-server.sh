#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
    DEFAULT_DIR="/etc/otter-proxy"
    DEFAULT_PREFIX="/usr/local"
else
    DEFAULT_DIR="./config"
    DEFAULT_PREFIX="${HOME:-}/.local"
fi

DIR="$DEFAULT_DIR"
PREFIX="$DEFAULT_PREFIX"
SERVER_NAME=""
SERVER_NAME_EXPLICIT=0
ADVERTISE=""
PORT="443"
ALLOW_PRIVATE_TARGETS=0
FALLBACK_ADDR=""
DISABLE_QUIC=0
FORCE=0
SYSTEMD=0
RUN_NOW=0
SKIP_BUILD=0
DRY_RUN=0
REPO="${OTTER_REPO:-}"
VERSION="${OTTER_VERSION:-latest}"
RELEASE_URL="${OTTER_RELEASE_URL:-}"

usage() {
    cat <<'EOF'
Usage: scripts/deploy-server.sh [OPTIONS]

Install otter-server, create server configuration and credentials (supports bare-IP
deployment with certificate pinning as well as custom domain SNI), and print a
ready-to-use otter:// client node link.

Options:
  --dir <dir>                 Configuration and credential directory
  --prefix <dir>              Binary installation prefix
  --server-name <name>        TLS certificate name / SNI (defaults to host from --advertise,
                              including bare IP; can be any domain even without DNS)
  --advertise <host[:port]>   Public address; auto-detects public IPv4/IPv6 if omitted
  --port <port>               TCP/TLS and QUIC/UDP listen port (default: 443)
  --allow-private-targets     Permit connections to private target addresses
  --fallback-addr <host:port> Reverse-proxy fallback target for unauthenticated TCP probes
  --disable-quic              Disable the QUIC/UDP listener (also encoded in otter:// link)
  --force                     Overwrite existing server.toml and credentials
  --systemd                   Install, enable, and start the systemd server service (Linux root)
  --run                       Start otter-server immediately in the foreground after setup
  --repo <owner/repo>         Download prebuilt otter-server from GitHub Releases
  --version <tag>             Release tag for --repo (default: latest)
  --release-url <url>         Direct base URL for prebuilt release tarballs
  --skip-build                Use an already installed server binary
  --dry-run                   Print the plan without building or writing files
  -h, --help                  Show this help message
EOF
}

error() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

abs_path() {
    local target="$1"
    if [[ "$target" == /* ]]; then
        printf '%s' "$target"
        return 0
    fi
    local base dir
    base="$(basename "$target")"
    dir="$(dirname "$target")"
    if [ -d "$dir" ]; then
        printf '%s/%s' "$(cd "$dir" && pwd)" "$base"
    else
        printf '%s/%s' "$(pwd)" "${target#./}"
    fi
}

validate_port() {
    local value="$1"
    [[ "$value" =~ ^[0-9]+$ ]] || return 1
    value="${value#"${value%%[!0]*}"}"
    [ -n "$value" ] || value=0
    [ "${#value}" -le 5 ] || return 1
    [ "$value" -ge 1 ] && [ "$value" -le 65535 ] || return 1
    printf '%s' "$value"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)
            [ "$#" -ge 2 ] || error "--dir requires a value"
            DIR="$2"; shift 2 ;;
        --dir=*) DIR="${1#*=}"; shift ;;
        --prefix)
            [ "$#" -ge 2 ] || error "--prefix requires a value"
            PREFIX="$2"; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        --server-name)
            [ "$#" -ge 2 ] || error "--server-name requires a value"
            SERVER_NAME="$2"; SERVER_NAME_EXPLICIT=1; shift 2 ;;
        --server-name=*) SERVER_NAME="${1#*=}"; SERVER_NAME_EXPLICIT=1; shift ;;
        --advertise)
            [ "$#" -ge 2 ] || error "--advertise requires a value"
            ADVERTISE="$2"; shift 2 ;;
        --advertise=*) ADVERTISE="${1#*=}"; shift ;;
        --port)
            [ "$#" -ge 2 ] || error "--port requires a value"
            PORT="$2"; shift 2 ;;
        --port=*) PORT="${1#*=}"; shift ;;
        --allow-private-targets) ALLOW_PRIVATE_TARGETS=1; shift ;;
        --fallback-addr)
            [ "$#" -ge 2 ] || error "--fallback-addr requires a value"
            [ -n "$2" ] || error "--fallback-addr must not be empty"
            FALLBACK_ADDR="$2"; shift 2 ;;
        --fallback-addr=*)
            FALLBACK_ADDR="${1#*=}"
            [ -n "$FALLBACK_ADDR" ] || error "--fallback-addr must not be empty"
            shift ;;
        --disable-quic) DISABLE_QUIC=1; shift ;;
        --force) FORCE=1; shift ;;
        --systemd) SYSTEMD=1; shift ;;
        --run) RUN_NOW=1; shift ;;
        --repo)
            [ "$#" -ge 2 ] || error "--repo requires a value"
            REPO="$2"; shift 2 ;;
        --repo=*) REPO="${1#*=}"; shift ;;
        --version)
            [ "$#" -ge 2 ] || error "--version requires a value"
            VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --release-url)
            [ "$#" -ge 2 ] || error "--release-url requires a value"
            RELEASE_URL="$2"; shift 2 ;;
        --release-url=*) RELEASE_URL="${1#*=}"; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) error "unknown option: $1" ;;
    esac
done

if [ "$SYSTEMD" -eq 1 ] && [ "$RUN_NOW" -eq 1 ]; then
    error "--systemd and --run cannot be combined"
fi
if [ -z "$DIR" ] || [ -z "$PREFIX" ]; then
    error "--dir and --prefix must not be empty"
fi
PORT_NUMBER="$(validate_port "$PORT" || true)"
if [ -z "$PORT_NUMBER" ]; then
    error "--port must be an integer from 1 through 65535"
fi

is_ipv4() {
    local value="$1" octet
    local -a octets
    [[ "$value" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$value"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [ "$((10#$octet))" -le 255 ] || return 1
    done
}

is_ipv6() {
    local value="$1"
    [[ "$value" == *:* && "$value" =~ ^[0-9A-Fa-f:]+$ ]]
}

is_ip_literal() {
    local value="$1"
    if is_ipv4 "$value"; then
        return 0
    fi
    is_ipv6 "$value"
}

detect_public_ip() {
    local candidate url
    if command -v curl >/dev/null 2>&1; then
        for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
            candidate="$(curl -4fsSL --max-time 5 "$url" 2>/dev/null || true)"
            candidate="${candidate//[[:space:]]/}"
            if is_ipv4 "$candidate"; then
                printf '%s' "$candidate"
                return 0
            fi
        done
    fi
    if command -v dig >/dev/null 2>&1; then
        candidate="$(dig +short myip.opendns.com @resolver1.opendns.com 2>/dev/null || true)"
        while IFS= read -r url; do
            url="${url//[[:space:]]/}"
            if is_ipv4 "$url"; then
                printf '%s' "$url"
                return 0
            fi
        done <<< "$candidate"
    fi
    if command -v curl >/dev/null 2>&1; then
        for url in https://api6.ipify.org https://ifconfig.me/ip; do
            candidate="$(curl -6fsSL --max-time 5 "$url" 2>/dev/null || true)"
            candidate="${candidate//[[:space:]]/}"
            if is_ipv6 "$candidate"; then
                printf '[%s]' "$candidate"
                return 0
            fi
        done
    fi
    return 1
}

if [ -z "$ADVERTISE" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        ADVERTISE="<detected-public-ip>:$PORT_NUMBER"
        printf '[dry-run] Public address detection would try curl (IPv4/IPv6) and then dig.\n'
    else
        PUBLIC_IP="$(detect_public_ip || true)"
        if [ -z "$PUBLIC_IP" ]; then
            error "could not detect a public IP address; supply --advertise <host:port>"
        fi
        ADVERTISE="$PUBLIC_IP:$PORT_NUMBER"
    fi
fi

if [[ "$ADVERTISE" == \[* ]]; then
    if [[ "$ADVERTISE" =~ ^(\[[^]]+\]):([0-9]+)$ ]]; then
        ADVERTISE_PORT="${BASH_REMATCH[2]}"
    elif [[ "$ADVERTISE" =~ ^\[[^]]+\]$ ]]; then
        ADVERTISE_PORT=""
        ADVERTISE="${ADVERTISE}:$PORT_NUMBER"
    else
        error "invalid bracketed --advertise value; use [ipv6]:port or [ipv6]"
    fi
    if [ -n "$ADVERTISE_PORT" ]; then
        VALIDATED_ADVERTISE_PORT="$(validate_port "$ADVERTISE_PORT" || true)"
        [ -n "$VALIDATED_ADVERTISE_PORT" ] || error "advertise port must be an integer from 1 through 65535"
    fi
elif is_ipv6 "$ADVERTISE"; then
    ADVERTISE="[$ADVERTISE]:$PORT_NUMBER"
elif [[ "$ADVERTISE" != *:* ]]; then
    ADVERTISE="$ADVERTISE:$PORT_NUMBER"
else
    [[ "$ADVERTISE" != *:*:* ]] || error "IPv6 --advertise addresses must use brackets, for example [2001:db8::1]:443"
    ADVERTISE_PORT="${ADVERTISE##*:}"
    VALIDATED_ADVERTISE_PORT="$(validate_port "$ADVERTISE_PORT" || true)"
    [ -n "$VALIDATED_ADVERTISE_PORT" ] || error "advertise port must be an integer from 1 through 65535"
fi

if [ -z "$SERVER_NAME" ]; then
    if [[ "$ADVERTISE" =~ ^\[([^]]+)\]:[0-9]+$ ]]; then
        SERVER_NAME="${BASH_REMATCH[1]}"
    else
        SERVER_NAME="${ADVERTISE%:*}"
    fi
    [ -n "$SERVER_NAME" ] || SERVER_NAME="otter.local"
    if [ "$SERVER_NAME_EXPLICIT" -eq 0 ] && is_ip_literal "$SERVER_NAME"; then
        printf 'note: bare-IP deployment using --server-name %s (certificate pinning works directly over TLS 1.3 & QUIC without DNS; optionally pass --server-name <domain> for custom TLS SNI)\n' "$SERVER_NAME" >&2
    fi
fi

SERVER_UNIT="$SCRIPT_DIR/otter-server.service"
if [ "$SYSTEMD" -eq 1 ]; then
    [ -f "$SERVER_UNIT" ] || error "systemd unit template not found: $SERVER_UNIT"
    if [ "$DRY_RUN" -eq 0 ]; then
        [ "$IS_ROOT" -eq 1 ] || error "--systemd requires root privileges to install and enable the service"
        command -v systemctl >/dev/null 2>&1 || error "--systemd requires systemctl"
    fi
fi

ABS_DIR="$(abs_path "$DIR")"
ABS_PREFIX="$(abs_path "$PREFIX")"
SERVER_BIN="${PREFIX%/}/bin/otter-server"
if [ -n "$SERVER_BIN" ] && [ "$SERVER_BIN" = "/bin/otter-server" ]; then
    SERVER_BIN="/bin/otter-server"
fi
ABS_SERVER_BIN="${ABS_PREFIX%/}/bin/otter-server"
if [ "$ABS_SERVER_BIN" = "/bin/otter-server" ]; then
    ABS_SERVER_BIN="/bin/otter-server"
fi

INSTALL_EXTRA=()
[ -n "$REPO" ] && INSTALL_EXTRA+=("--repo" "$REPO")
[ -n "$VERSION" ] && [ "$VERSION" != "latest" ] && INSTALL_EXTRA+=("--version" "$VERSION")
[ -n "$RELEASE_URL" ] && INSTALL_EXTRA+=("--release-url" "$RELEASE_URL")

PRESERVE_EXISTING=0
if [ -f "$DIR/server.toml" ] && [ "$FORCE" -eq 0 ]; then
    PRESERVE_EXISTING=1
fi

FIREWALL_PROTO="TCP/UDP"
if [ "$DISABLE_QUIC" -eq 1 ]; then
    FIREWALL_PROTO="TCP"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] directory: %s\n' "$DIR"
    printf '[dry-run] prefix: %s\n' "$PREFIX"
    printf '[dry-run] server name: %s\n' "$SERVER_NAME"
    printf '[dry-run] advertise: %s\n' "$ADVERTISE"
    printf '[dry-run] port: %s\n' "$PORT_NUMBER"
    [ -n "$FALLBACK_ADDR" ] && printf '[dry-run] fallback addr: %s\n' "$FALLBACK_ADDR"
    [ "$DISABLE_QUIC" -eq 1 ] && printf '[dry-run] quic: disabled\n'
    [ "$FORCE" -eq 1 ] && printf '[dry-run] force: enabled\n'
    if [ "$SKIP_BUILD" -eq 0 ]; then
        printf '[dry-run] %q --mode server --prefix %q' "$SCRIPT_DIR/install.sh" "$PREFIX"
        if [ "${#INSTALL_EXTRA[@]}" -gt 0 ]; then
            printf ' %q' "${INSTALL_EXTRA[@]}"
        fi
        printf '\n'
    else
        printf '[dry-run] resolve existing otter-server from %q, %q, then PATH\n' "$SERVER_BIN" "$REPO_ROOT/target/release/otter-server"
    fi
    if [ "$PRESERVE_EXISTING" -eq 1 ]; then
        printf '[dry-run] existing %s found; would preserve existing configuration (pass --force to overwrite)\n' "$DIR/server.toml"
    else
        printf '[dry-run] %q setup --dir %q --server-name %q --advertise %q --port %q' \
            "$SERVER_BIN" "$DIR" "$SERVER_NAME" "$ADVERTISE" "$PORT_NUMBER"
        [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ] && printf ' --allow-private-targets'
        [ -n "$FALLBACK_ADDR" ] && printf ' --fallback-addr %q' "$FALLBACK_ADDR"
        [ "$DISABLE_QUIC" -eq 1 ] && printf ' --disable-quic'
        [ "$FORCE" -eq 1 ] && printf ' --force'
        printf '\n'
    fi
    printf '[dry-run] LINK="$(%q link --invitation %q)"\n' "$SERVER_BIN" "$DIR/invitation.json"
    if [ "$SYSTEMD" -eq 1 ]; then
        if [ "$IS_ROOT" -ne 1 ]; then
            printf '[dry-run] warning: installing /etc/systemd/system requires root permissions.\n'
        fi
        if ! command -v systemctl >/dev/null 2>&1; then
            printf '[dry-run] warning: systemctl is unavailable; service activation cannot be verified.\n'
        fi
        printf '[dry-run] write %s to /etc/systemd/system/otter-server.service (replace template paths with %s and %s)\n' "$SERVER_UNIT" "$ABS_SERVER_BIN" "$ABS_DIR"
        printf '[dry-run] systemctl daemon-reload\n'
        printf '[dry-run] systemctl enable otter-server.service\n'
        printf '[dry-run] systemctl restart otter-server.service\n'
    elif [ "$RUN_NOW" -eq 1 ]; then
        printf '[dry-run] exec %q run --config %q\n' "$SERVER_BIN" "$DIR/server.toml"
    fi
    printf '[dry-run] Node link: <generated by otter-server link after setup>\n'
    printf 'Client one-click command: ./scripts/connect-client.sh --link "<LINK>"\n'
    printf 'Client CLI command: otter-client connect "<LINK>"\n'
    printf 'Firewall reminder: allow %s %s\n' "$FIREWALL_PROTO" "$PORT_NUMBER"
    printf 'Start command: "%s" run --config "%s"\n' "$SERVER_BIN" "$DIR/server.toml"
    exit 0
fi

if [ "$SKIP_BUILD" -eq 0 ]; then
    if [ "${#INSTALL_EXTRA[@]}" -gt 0 ]; then
        "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" "${INSTALL_EXTRA[@]}"
    else
        "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX"
    fi
fi

if [ ! -x "$SERVER_BIN" ]; then
    SERVER_BIN="$REPO_ROOT/target/release/otter-server"
fi
if [ ! -x "$SERVER_BIN" ]; then
    SERVER_BIN="$(command -v otter-server || true)"
fi
if [ -z "$SERVER_BIN" ] || [ ! -x "$SERVER_BIN" ]; then
    error "otter-server was not found; build/install it or rerun without --skip-build"
fi

if [ "$PRESERVE_EXISTING" -eq 1 ]; then
    printf 'Existing configuration found at %s; preserving existing config and credentials (pass --force to overwrite).\n' "$DIR/server.toml"
else
    SETUP_ARGS=("setup" "--dir" "$DIR" "--server-name" "$SERVER_NAME" "--advertise" "$ADVERTISE" "--port" "$PORT_NUMBER")
    if [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ]; then
        SETUP_ARGS+=("--allow-private-targets")
    fi
    if [ -n "$FALLBACK_ADDR" ]; then
        SETUP_ARGS+=("--fallback-addr" "$FALLBACK_ADDR")
    fi
    if [ "$DISABLE_QUIC" -eq 1 ]; then
        SETUP_ARGS+=("--disable-quic")
    fi
    if [ "$FORCE" -eq 1 ]; then
        SETUP_ARGS+=("--force")
    fi
    "$SERVER_BIN" "${SETUP_ARGS[@]}"
fi

LINK=""
if [ -f "$DIR/invitation.json" ]; then
    LINK="$("$SERVER_BIN" link --invitation "$DIR/invitation.json")"
    [[ "$LINK" == otter://* ]] || error "otter-server link returned an invalid node link"
    [[ "$LINK" != *$'\n'* ]] || error "otter-server link returned more than one line"
elif [ "$PRESERVE_EXISTING" -eq 0 ]; then
    error "invitation file was not found: $DIR/invitation.json"
fi

if [ "$SYSTEMD" -eq 1 ]; then
    RESOLVED_BIN="$(abs_path "$SERVER_BIN")"
    RESOLVED_DIR="$(abs_path "$DIR")"
    UNIT_TMP="$(mktemp /etc/systemd/system/otter-server.service.XXXXXX)"
    cleanup_unit_tmp() {
        if [ -n "${UNIT_TMP:-}" ] && [ -e "$UNIT_TMP" ]; then
            rm -f "$UNIT_TMP"
        fi
    }
    trap cleanup_unit_tmp EXIT
    awk -v binary="$RESOLVED_BIN" -v directory="$RESOLVED_DIR" '
        function replace_literal(text, needle, replacement, result, position) {
            result = ""
            while ((position = index(text, needle)) > 0) {
                result = result substr(text, 1, position - 1) replacement
                text = substr(text, position + length(needle))
            }
            return result text
        }
        {
            line = replace_literal($0, "/usr/local/bin/otter-server", binary)
            line = replace_literal(line, "/etc/otter-proxy", directory)
            print line
        }
    ' "$SERVER_UNIT" > "$UNIT_TMP"
    chmod 0644 "$UNIT_TMP"
    mv -f "$UNIT_TMP" /etc/systemd/system/otter-server.service
    UNIT_TMP=""
    systemctl daemon-reload
    systemctl enable otter-server.service
    systemctl restart otter-server.service
fi

if [ -n "$LINK" ]; then
    printf 'Node link: %s\n' "$LINK"
    printf 'Client one-click command: ./scripts/connect-client.sh --link "%s"\n' "$LINK"
    printf 'Client CLI command: otter-client connect "%s"\n' "$LINK"
else
    printf 'Notice: %s was not found; skipping node link output.\n' "$DIR/invitation.json"
fi
printf 'Firewall reminder: allow %s %s\n' "$FIREWALL_PROTO" "$PORT_NUMBER"
printf 'Start command: "%s" run --config "%s"\n' "$SERVER_BIN" "$DIR/server.toml"

if [ "$RUN_NOW" -eq 1 ]; then
    exec "$SERVER_BIN" run --config "$DIR/server.toml"
fi
