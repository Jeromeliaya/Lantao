#!/usr/bin/env bash
set -euo pipefail

# Standalone one-click installer, bare-IP/domain server deployer, and client connector.
# Works both inside a local git checkout and via:
#   curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/scripts/bootstrap.sh | sudo bash -s -- server --repo <owner>/<repo>
#   curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/scripts/bootstrap.sh | bash -s -- client --repo <owner>/<repo> --link 'otter://...'

REPO="${OTTER_REPO:-}"
VERSION="${OTTER_VERSION:-latest}"
RELEASE_URL="${OTTER_RELEASE_URL:-}"
INSTALL_RUST=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage:
  bootstrap.sh server [SERVER OPTIONS]
  bootstrap.sh client [CLIENT OPTIONS] <SOURCE>

One-click install and run otter-proxy (downloads prebuilt release binaries when
--repo / --release-url is given, or builds from local source / cloned repo).

Common options:
  --repo <owner/repo>         GitHub repository for prebuilt releases or source clone
  --version <tag>             Release tag to download (default: latest)
  --release-url <url>         Direct base URL containing otter-proxy-<os>-<arch>.tar.gz
  --prefix <dir>              Binary install prefix (root: /usr/local, user: ~/.local)
  --install-rust              Install Rust via rustup automatically if source build is needed
  --dry-run                   Print planned steps without modifying the system
  -h, --help                  Show this help message

Server options (`bootstrap.sh server ...`):
  --advertise <host[:port]>   Public IP or domain (auto-detects public IPv4/IPv6 if omitted)
  --server-name <name>        TLS cert SAN / SNI (defaults to host from --advertise, bare IP ok)
  --port <port>               TCP/TLS & QUIC/UDP listen port (default: 443)
  --dir <dir>                 Config directory (root: /etc/otter-proxy, user: ./config)
  --fallback-addr <host:port> Reverse-proxy fallback target for unauthenticated TCP probes
  --disable-quic              Disable QUIC/UDP listener (also encoded in otter:// link)
  --allow-private-targets     Permit connections to private target addresses
  --force                     Overwrite existing server.toml and credentials
  --systemd                   Install & start systemd service (auto-enabled for root on Linux)
  --no-systemd                Skip systemd service installation
  --run                       Run otter-server in the foreground after setup

Client options (`bootstrap.sh client ...`):
  --link <source>             otter:// node link or path to invitation.json (or positional)
  -o, --output, --config <p>  Client TOML path (default: $HOME/.config/otter-proxy/client.toml)
  --socks <addr>              Override local mixed SOCKS5/HTTP listen address
  --prefer-tcp                Prefer TCP/TLS+Mux over QUIC as primary carrier
  --disable-quic              Disable QUIC and use TCP/TLS+Mux only
  --daemon                    Install & start background service (macOS launchd / Linux systemd)
  --import-only               Import config and exit without starting otter-client
EOF
}

error() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

[ "$#" -ge 1 ] || { usage >&2; exit 1; }
SUBCOMMAND="$1"
case "$SUBCOMMAND" in
    -h|--help) usage; exit 0 ;;
    server|client) shift ;;
    *) error "first argument must be 'server' or 'client' (got '$SUBCOMMAND')" ;;
esac

IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
fi

HOME_DIR="${HOME:-.}"
if [ "$IS_ROOT" -eq 1 ]; then
    PREFIX="/usr/local"
    DIR="/etc/otter-proxy"
else
    PREFIX="$HOME_DIR/.local"
    DIR="./config"
fi

# Server options
SERVER_NAME=""
SERVER_NAME_EXPLICIT=0
ADVERTISE=""
PORT="443"
FALLBACK_ADDR=""
ALLOW_PRIVATE_TARGETS=0
DISABLE_QUIC=0
FORCE=0
SYSTEMD_MODE="auto"
RUN_NOW=0

# Client options
SOURCE=""
SOURCE_COUNT=0
CONFIG_PATH="$HOME_DIR/.config/otter-proxy/client.toml"
SOCKS_OVERRIDE=""
PREFER_TCP=0
DAEMON=0
IMPORT_ONLY=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --repo) [ "$#" -ge 2 ] || error "--repo requires a value"; REPO="$2"; shift 2 ;;
        --repo=*) REPO="${1#*=}"; shift ;;
        --version) [ "$#" -ge 2 ] || error "--version requires a value"; VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --release-url) [ "$#" -ge 2 ] || error "--release-url requires a value"; RELEASE_URL="$2"; shift 2 ;;
        --release-url=*) RELEASE_URL="${1#*=}"; shift ;;
        --prefix) [ "$#" -ge 2 ] || error "--prefix requires a value"; PREFIX="$2"; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        --install-rust) INSTALL_RUST=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --disable-quic) DISABLE_QUIC=1; shift ;;
        -h|--help) usage; exit 0 ;;
        # Server flags
        --dir)
            [ "$SUBCOMMAND" = "server" ] || error "--dir is only valid for 'server'"
            [ "$#" -ge 2 ] || error "--dir requires a value"
            DIR="$2"; shift 2 ;;
        --dir=*)
            [ "$SUBCOMMAND" = "server" ] || error "--dir is only valid for 'server'"
            DIR="${1#*=}"; shift ;;
        --server-name)
            [ "$SUBCOMMAND" = "server" ] || error "--server-name is only valid for 'server'"
            [ "$#" -ge 2 ] || error "--server-name requires a value"
            SERVER_NAME="$2"; SERVER_NAME_EXPLICIT=1; shift 2 ;;
        --server-name=*)
            [ "$SUBCOMMAND" = "server" ] || error "--server-name is only valid for 'server'"
            SERVER_NAME="${1#*=}"; SERVER_NAME_EXPLICIT=1; shift ;;
        --advertise)
            [ "$SUBCOMMAND" = "server" ] || error "--advertise is only valid for 'server'"
            [ "$#" -ge 2 ] || error "--advertise requires a value"
            ADVERTISE="$2"; shift 2 ;;
        --advertise=*)
            [ "$SUBCOMMAND" = "server" ] || error "--advertise is only valid for 'server'"
            ADVERTISE="${1#*=}"; shift ;;
        --port)
            [ "$SUBCOMMAND" = "server" ] || error "--port is only valid for 'server'"
            [ "$#" -ge 2 ] || error "--port requires a value"
            PORT="$2"; shift 2 ;;
        --port=*)
            [ "$SUBCOMMAND" = "server" ] || error "--port is only valid for 'server'"
            PORT="${1#*=}"; shift ;;
        --fallback-addr)
            [ "$SUBCOMMAND" = "server" ] || error "--fallback-addr is only valid for 'server'"
            [ "$#" -ge 2 ] || error "--fallback-addr requires a value"
            FALLBACK_ADDR="$2"; shift 2 ;;
        --fallback-addr=*)
            [ "$SUBCOMMAND" = "server" ] || error "--fallback-addr is only valid for 'server'"
            FALLBACK_ADDR="${1#*=}"; shift ;;
        --allow-private-targets)
            [ "$SUBCOMMAND" = "server" ] || error "--allow-private-targets is only valid for 'server'"
            ALLOW_PRIVATE_TARGETS=1; shift ;;
        --force)
            [ "$SUBCOMMAND" = "server" ] || error "--force is only valid for 'server'"
            FORCE=1; shift ;;
        --systemd)
            [ "$SUBCOMMAND" = "server" ] || error "--systemd is only valid for 'server'"
            SYSTEMD_MODE="yes"; shift ;;
        --no-systemd)
            [ "$SUBCOMMAND" = "server" ] || error "--no-systemd is only valid for 'server'"
            SYSTEMD_MODE="no"; shift ;;
        --run)
            [ "$SUBCOMMAND" = "server" ] || error "--run is only valid for 'server'"
            RUN_NOW=1; SYSTEMD_MODE="no"; shift ;;
        # Client flags
        --link)
            [ "$SUBCOMMAND" = "client" ] || error "--link is only valid for 'client'"
            [ "$#" -ge 2 ] || error "--link requires a value"
            [ "$SOURCE_COUNT" -eq 0 ] || error "provide exactly one source"
            SOURCE="$2"; SOURCE_COUNT=1; shift 2 ;;
        --link=*)
            [ "$SUBCOMMAND" = "client" ] || error "--link is only valid for 'client'"
            [ "$SOURCE_COUNT" -eq 0 ] || error "provide exactly one source"
            SOURCE="${1#*=}"; SOURCE_COUNT=1; shift ;;
        --output|-o|--config)
            [ "$SUBCOMMAND" = "client" ] || error "$1 is only valid for 'client'"
            [ "$#" -ge 2 ] || error "$1 requires a value"
            CONFIG_PATH="$2"; shift 2 ;;
        --output=*|-o=*|--config=*)
            [ "$SUBCOMMAND" = "client" ] || error "output/config is only valid for 'client'"
            CONFIG_PATH="${1#*=}"; shift ;;
        --socks)
            [ "$SUBCOMMAND" = "client" ] || error "--socks is only valid for 'client'"
            [ "$#" -ge 2 ] || error "--socks requires a value"
            SOCKS_OVERRIDE="$2"; shift 2 ;;
        --socks=*)
            [ "$SUBCOMMAND" = "client" ] || error "--socks is only valid for 'client'"
            SOCKS_OVERRIDE="${1#*=}"; shift ;;
        --prefer-tcp)
            [ "$SUBCOMMAND" = "client" ] || error "--prefer-tcp is only valid for 'client'"
            PREFER_TCP=1; shift ;;
        --daemon)
            [ "$SUBCOMMAND" = "client" ] || error "--daemon is only valid for 'client'"
            DAEMON=1; shift ;;
        --import-only)
            [ "$SUBCOMMAND" = "client" ] || error "--import-only is only valid for 'client'"
            IMPORT_ONLY=1; shift ;;
        --*) error "unknown option: $1" ;;
        *)
            if [ "$SUBCOMMAND" = "client" ]; then
                [ "$SOURCE_COUNT" -eq 0 ] || error "unexpected extra argument: $1"
                SOURCE="$1"; SOURCE_COUNT=1; shift
            else
                error "unexpected positional argument: $1"
            fi ;;
    esac
done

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

xml_escape() {
    local s="$1"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    printf '%s' "$s"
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

detect_platform() {
    local os arch
    case "$(uname -s)" in
        Linux) os="linux" ;;
        Darwin) os="darwin" ;;
        *) error "unsupported OS: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) error "unsupported architecture: $(uname -m)" ;;
    esac
    printf '%s-%s' "$os" "$arch"
}

verify_sha256() {
    local archive="$1" sums_file="$2" asset_name="$3" expected actual
    expected="$(awk -v name="$asset_name" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums_file")"
    [ -n "$expected" ] || return 0
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
    else
        return 0
    fi
    [ "$actual" = "$expected" ] || error "SHA-256 mismatch for $asset_name"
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

LOCAL_REPO_ROOT=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    CANDIDATE_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ -f "$CANDIDATE_SCRIPT_DIR/../Cargo.toml" ]; then
        LOCAL_REPO_ROOT="$(cd "$CANDIDATE_SCRIPT_DIR/.." && pwd)"
    fi
fi

BIN_DIR="${PREFIX%/}/bin"
[ "$BIN_DIR" = "/bin" ] && BIN_DIR="/bin"

ensure_binary() {
    local bin_name="$1"
    local target_bin="$BIN_DIR/$bin_name"
    local platform asset base_url archive_url sums_url

    if [ -x "$target_bin" ]; then
        printf '%s' "$target_bin"
        return 0
    fi

    if [ -n "$RELEASE_URL" ] || [ -n "$REPO" ]; then
        platform="$(detect_platform)"
        asset="otter-proxy-${platform}.tar.gz"
        if [ -n "$RELEASE_URL" ]; then
            base_url="${RELEASE_URL%/}"
        elif [ "$VERSION" = "latest" ]; then
            base_url="https://github.com/${REPO}/releases/latest/download"
        else
            base_url="https://github.com/${REPO}/releases/download/${VERSION}"
        fi
        archive_url="${base_url}/${asset}"
        sums_url="${base_url}/SHA256SUMS"

        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] try prebuilt download: %s -> %s\n' "$archive_url" "$target_bin" >&2
            printf '%s' "$target_bin"
            return 0
        fi

        if command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
            local dl_tmp found
            dl_tmp="$(mktemp -d "${TMPDIR:-/tmp}/otter-dl.XXXXXX")"
            if curl -fsSL --max-time 60 "$archive_url" -o "$dl_tmp/$asset" 2>/dev/null; then
                if curl -fsSL --max-time 15 "$sums_url" -o "$dl_tmp/SHA256SUMS" 2>/dev/null; then
                    verify_sha256 "$dl_tmp/$asset" "$dl_tmp/SHA256SUMS" "$asset"
                fi
                tar -xzf "$dl_tmp/$asset" -C "$dl_tmp"
                found="$(find "$dl_tmp" -maxdepth 3 -type f -name "$bin_name" | head -n 1 || true)"
                if [ -n "$found" ]; then
                    install -d "$BIN_DIR"
                    install -m 0755 "$found" "$target_bin"
                    rm -rf "$dl_tmp"
                    printf 'Installed prebuilt %s to %s\n' "$bin_name" "$target_bin" >&2
                    printf '%s' "$target_bin"
                    return 0
                fi
            fi
            rm -rf "$dl_tmp"
            printf 'note: prebuilt archive unavailable at %s; falling back to source build\n' "$archive_url" >&2
        fi
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ -n "$LOCAL_REPO_ROOT" ]; then
            printf '[dry-run] cargo build --release --bin %s (in %s) -> %s\n' "$bin_name" "$LOCAL_REPO_ROOT" "$target_bin" >&2
        elif [ -n "$REPO" ]; then
            printf '[dry-run] git clone https://github.com/%s.git && cargo build --release --bin %s -> %s\n' "$REPO" "$bin_name" "$target_bin" >&2
        else
            printf '[dry-run] resolve %s from PATH or local checkout\n' "$bin_name" >&2
        fi
        printf '%s' "$target_bin"
        return 0
    fi

    if ! command -v cargo >/dev/null 2>&1; then
        if [ "$INSTALL_RUST" -eq 1 ]; then
            command -v curl >/dev/null 2>&1 || error "curl is required to install Rust via rustup"
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >&2
            export PATH="$HOME_DIR/.cargo/bin:$PATH"
        else
            local existing
            existing="$(command -v "$bin_name" || true)"
            if [ -n "$existing" ] && [ -x "$existing" ]; then
                printf '%s' "$existing"
                return 0
            fi
            error "cargo not found and no prebuilt binary available; rerun with --install-rust or --repo <owner/repo> / --release-url <url>"
        fi
    fi

    local build_dir="" cleanup_build=0
    if [ -n "$LOCAL_REPO_ROOT" ]; then
        build_dir="$LOCAL_REPO_ROOT"
    elif [ -n "$REPO" ]; then
        command -v git >/dev/null 2>&1 || error "git is required to clone https://github.com/${REPO}.git"
        build_dir="$(mktemp -d "${TMPDIR:-/tmp}/otter-src.XXXXXX")"
        cleanup_build=1
        git clone --depth 1 "https://github.com/${REPO}.git" "$build_dir" >&2
    else
        error "no local Cargo.toml and no --repo / --release-url provided"
    fi

    (cd "$build_dir" && cargo build --release --bin "$bin_name") >&2
    install -d "$BIN_DIR"
    install -m 0755 "$build_dir/target/release/$bin_name" "$target_bin"
    if [ "$cleanup_build" -eq 1 ]; then
        rm -rf "$build_dir"
    fi
    printf '%s' "$target_bin"
}

if [ "$SUBCOMMAND" = "server" ]; then
    PORT_NUMBER="$(validate_port "$PORT" || true)"
    [ -n "$PORT_NUMBER" ] || error "--port must be an integer from 1 through 65535"

    if [ -z "$ADVERTISE" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            ADVERTISE="<detected-public-ip>:$PORT_NUMBER"
        else
            PUBLIC_IP="$(detect_public_ip || true)"
            [ -n "$PUBLIC_IP" ] || error "could not detect public IP; pass --advertise <ip-or-domain>[:port]"
            ADVERTISE="$PUBLIC_IP:$PORT_NUMBER"
        fi
    fi

    if [[ "$ADVERTISE" == \[* ]]; then
        if [[ "$ADVERTISE" =~ ^\[[^]]+\]$ ]]; then
            ADVERTISE="${ADVERTISE}:$PORT_NUMBER"
        fi
    elif is_ipv6 "$ADVERTISE"; then
        ADVERTISE="[$ADVERTISE]:$PORT_NUMBER"
    elif [[ "$ADVERTISE" != *:* ]]; then
        ADVERTISE="$ADVERTISE:$PORT_NUMBER"
    fi

    if [ -z "$SERVER_NAME" ]; then
        if [[ "$ADVERTISE" =~ ^\[([^]]+)\]:[0-9]+$ ]]; then
            SERVER_NAME="${BASH_REMATCH[1]}"
        else
            SERVER_NAME="${ADVERTISE%:*}"
        fi
    fi

    USE_SYSTEMD=0
    if [ "$SYSTEMD_MODE" = "yes" ]; then
        USE_SYSTEMD=1
    elif [ "$SYSTEMD_MODE" = "auto" ] && [ "$IS_ROOT" -eq 1 ] && [ "$(uname -s)" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
        USE_SYSTEMD=1
    fi

    SERVER_BIN="$(ensure_binary otter-server)"
    ABS_DIR="$(abs_path "$DIR")"
    ABS_BIN="$(abs_path "$SERVER_BIN")"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] mode: server\n'
        printf '[dry-run] dir: %s\n' "$ABS_DIR"
        printf '[dry-run] advertise: %s\n' "$ADVERTISE"
        printf '[dry-run] server_name: %s\n' "$SERVER_NAME"
        printf '[dry-run] port: %s\n' "$PORT_NUMBER"
        printf '[dry-run] systemd: %s\n' "$USE_SYSTEMD"
        printf '[dry-run] %q setup --dir %q --server-name %q --advertise %q --port %q\n' \
            "$ABS_BIN" "$ABS_DIR" "$SERVER_NAME" "$ADVERTISE" "$PORT_NUMBER"
        printf '[dry-run] Node link: <generated by otter-server link>\n'
        exit 0
    fi

    if [ ! -f "$ABS_DIR/server.toml" ] || [ "$FORCE" -eq 1 ]; then
        SETUP_ARGS=("setup" "--dir" "$ABS_DIR" "--server-name" "$SERVER_NAME" "--advertise" "$ADVERTISE" "--port" "$PORT_NUMBER")
        [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ] && SETUP_ARGS+=("--allow-private-targets")
        [ -n "$FALLBACK_ADDR" ] && SETUP_ARGS+=("--fallback-addr" "$FALLBACK_ADDR")
        [ "$DISABLE_QUIC" -eq 1 ] && SETUP_ARGS+=("--disable-quic")
        [ "$FORCE" -eq 1 ] && SETUP_ARGS+=("--force")
        "$ABS_BIN" "${SETUP_ARGS[@]}"
    else
        printf 'Existing config found at %s/server.toml; preserving credentials (pass --force to replace).\n' "$ABS_DIR"
    fi

    LINK="$("$ABS_BIN" link --invitation "$ABS_DIR/invitation.json")"

    if [ "$USE_SYSTEMD" -eq 1 ]; then
        [ "$IS_ROOT" -eq 1 ] || error "--systemd requires root privileges"
        command -v systemctl >/dev/null 2>&1 || error "--systemd requires systemctl"
        cat > /etc/systemd/system/otter-server.service <<EOF
[Unit]
Description=Otter Proxy Server (TCP/TLS + QUIC)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$ABS_DIR
ExecStart=$ABS_BIN run --config $ABS_DIR/server.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
MemoryMax=512M
TasksMax=4096
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 /etc/systemd/system/otter-server.service
        systemctl daemon-reload
        systemctl enable otter-server.service
        systemctl restart otter-server.service
        printf 'Systemd service started: otter-server.service\n'
    fi

    FIREWALL_PROTO="TCP/UDP"
    [ "$DISABLE_QUIC" -eq 1 ] && FIREWALL_PROTO="TCP"
    printf '\nNode link: %s\n' "$LINK"
    printf 'Firewall reminder: allow %s %s\n' "$FIREWALL_PROTO" "$PORT_NUMBER"
    if [ -n "$REPO" ]; then
        printf 'Client one-click (remote): curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/bootstrap.sh | bash -s -- client --repo %s --link "%s"\n' "$REPO" "$REPO" "$LINK"
    fi
    printf 'Client CLI command: otter-client connect "%s"\n' "$LINK"
    if [ "$USE_SYSTEMD" -eq 0 ] && [ "$RUN_NOW" -eq 0 ]; then
        printf 'Start command: "%s" run --config "%s/server.toml"\n' "$ABS_BIN" "$ABS_DIR"
    fi
    if [ "$RUN_NOW" -eq 1 ]; then
        exec "$ABS_BIN" run --config "$ABS_DIR/server.toml"
    fi
    exit 0
fi

# Client subcommand
[ "$SOURCE_COUNT" -eq 1 ] && [ -n "$SOURCE" ] || error "client mode requires --link <otter://...> or positional <SOURCE>"
if [ "$IMPORT_ONLY" -eq 1 ] && [ "$DAEMON" -eq 1 ]; then
    error "--import-only and --daemon cannot be combined"
fi

CLIENT_BIN="$(ensure_binary otter-client)"
ABS_BIN="$(abs_path "$CLIENT_BIN")"
ABS_CFG="$(abs_path "$CONFIG_PATH")"

IMPORT_ARGS=("import" "$SOURCE" "--output" "$ABS_CFG")
[ -n "$SOCKS_OVERRIDE" ] && IMPORT_ARGS+=("--socks" "$SOCKS_OVERRIDE")
[ "$PREFER_TCP" -eq 1 ] && IMPORT_ARGS+=("--prefer-tcp")
[ "$DISABLE_QUIC" -eq 1 ] && IMPORT_ARGS+=("--disable-quic")

if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] mode: client\n'
    printf '[dry-run] config: %s\n' "$ABS_CFG"
    printf '[dry-run] %q' "$ABS_BIN"
    printf ' %q' "${IMPORT_ARGS[@]}"
    printf '\n'
    [ "$DAEMON" -eq 1 ] && printf '[dry-run] install & start background daemon\n'
    [ "$IMPORT_ONLY" -eq 0 ] && [ "$DAEMON" -eq 0 ] && printf '[dry-run] exec %q run --config %q\n' "$ABS_BIN" "$ABS_CFG"
    exit 0
fi

"$ABS_BIN" "${IMPORT_ARGS[@]}"
SOCKS_ADDR="$(awk -F'"' '/^[[:space:]]*socks_listen[[:space:]]*=/ { print $2; found = 1; exit } END { if (!found) exit 1 }' "$ABS_CFG")"

printf 'SOCKS5 address: %s\n' "$SOCKS_ADDR"
printf 'HTTP/SOCKS5 mixed proxy: http://%s | socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR"
printf 'Quick test: curl -x socks5h://%s https://api.ipify.org\n' "$SOCKS_ADDR"
printf 'Shell env: export http_proxy=http://%s https_proxy=http://%s all_proxy=socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR" "$SOCKS_ADDR"

if [ "$IMPORT_ONLY" -eq 1 ]; then
    exit 0
fi

if [ "$DAEMON" -eq 1 ]; then
    ABS_CFG_DIR="$(dirname "$ABS_CFG")"
    OS_NAME="$(uname -s)"
    if [ "$OS_NAME" = "Darwin" ]; then
        PLIST_PATH="$HOME_DIR/Library/LaunchAgents/com.otter-proxy.client.plist"
        LOG_DIR="$HOME_DIR/Library/Logs/otter-proxy"
        mkdir -p "$(dirname "$PLIST_PATH")" "$LOG_DIR"
        cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.otter-proxy.client</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(xml_escape "$ABS_BIN")</string>
        <string>run</string>
        <string>--config</string>
        <string>$(xml_escape "$ABS_CFG")</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$(xml_escape "$ABS_CFG_DIR")</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>$(xml_escape "$LOG_DIR/client.out.log")</string>
    <key>StandardErrorPath</key>
    <string>$(xml_escape "$LOG_DIR/client.err.log")</string>
</dict>
</plist>
EOF
        UID_NUM="$(id -u)"
        launchctl bootout "gui/$UID_NUM/com.otter-proxy.client" 2>/dev/null || true
        if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST_PATH" 2>/dev/null; then
            launchctl unload "$PLIST_PATH" 2>/dev/null || true
            launchctl load -w "$PLIST_PATH"
        fi
        printf 'Started macOS LaunchAgent: %s\n' "$PLIST_PATH"
        exit 0
    elif [ "$OS_NAME" = "Linux" ]; then
        if [ "$IS_ROOT" -eq 1 ]; then
            UNIT_PATH="/etc/systemd/system/otter-client.service"
            CTL=("systemctl")
            TARGET="multi-user.target"
        else
            UNIT_PATH="$HOME_DIR/.config/systemd/user/otter-client.service"
            CTL=("systemctl" "--user")
            TARGET="default.target"
        fi
        mkdir -p "$(dirname "$UNIT_PATH")"
        cat > "$UNIT_PATH" <<EOF
[Unit]
Description=Otter Proxy Client (Mixed SOCKS5/HTTP + Local Admin)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$ABS_CFG_DIR
ExecStart="$ABS_BIN" run --config "$ABS_CFG"
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=$TARGET
EOF
        "${CTL[@]}" daemon-reload
        "${CTL[@]}" enable otter-client.service
        "${CTL[@]}" restart otter-client.service
        printf 'Started systemd client service: %s\n' "$UNIT_PATH"
        exit 0
    else
        error "--daemon is supported on macOS and Linux, not $OS_NAME"
    fi
fi

exec "$ABS_BIN" run --config "$ABS_CFG"
