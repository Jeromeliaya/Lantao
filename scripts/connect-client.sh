#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HOME_DIR="${HOME:-.}"
DEFAULT_PREFIX="$HOME_DIR/.local"
DEFAULT_CONFIG="${HOME:-.}/.config/otter-proxy/client.toml"
PREFIX="$DEFAULT_PREFIX"
CONFIG_PATH="$DEFAULT_CONFIG"
SOURCE=""
SOURCE_COUNT=0
SOCKS_OVERRIDE=""
PREFER_TCP=0
DISABLE_QUIC=0
IMPORT_ONLY=0
DAEMON=0
SKIP_BUILD=0
DRY_RUN=0
REPO="${OTTER_REPO:-}"
VERSION="${OTTER_VERSION:-latest}"
RELEASE_URL="${OTTER_RELEASE_URL:-}"

usage() {
    cat <<'EOF'
Usage: scripts/connect-client.sh [OPTIONS] <SOURCE>
       scripts/connect-client.sh --link <SOURCE> [OPTIONS]

Install otter-client, import an invitation or otter:// node link, and start a
local mixed SOCKS5 + HTTP proxy.

Options:
  --link <source>               Invitation file path or otter:// node link
  -o, --output, --config <path> Client TOML path (default: $HOME/.config/otter-proxy/client.toml)
  --prefix <dir>                Binary installation prefix (default: $HOME/.local)
  --socks <addr>                Override the local mixed SOCKS5/HTTP listen address
  --prefer-tcp                  Prefer TCP/TLS+Mux over QUIC as primary carrier
  --disable-quic                Disable QUIC and use TCP/TLS+Mux only
  --daemon                      Install & start background service (macOS launchd / Linux systemd)
  --import-only                 Import files and exit without running the client
  --repo <owner/repo>           Download prebuilt otter-client from GitHub Releases
  --version <tag>               Release tag for --repo (default: latest)
  --release-url <url>           Direct base URL for prebuilt release tarballs
  --skip-build                  Use an already installed client binary
  --dry-run                     Print the plan without building or writing files
  -h, --help                    Show this help message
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

xml_escape() {
    local s="$1"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    printf '%s' "$s"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --link)
            [ "$#" -ge 2 ] || error "--link requires a value"
            [ "$SOURCE_COUNT" -eq 0 ] || error "provide exactly one source (positional or --link), not both"
            SOURCE="$2"; SOURCE_COUNT=1; shift 2 ;;
        --link=*)
            [ "$SOURCE_COUNT" -eq 0 ] || error "provide exactly one source (positional or --link), not both"
            SOURCE="${1#*=}"; SOURCE_COUNT=1; shift ;;
        --output|-o|--config)
            [ "$#" -ge 2 ] || error "$1 requires a value"
            CONFIG_PATH="$2"; shift 2 ;;
        --output=*|-o=*|--config=*) CONFIG_PATH="${1#*=}"; shift ;;
        --prefix)
            [ "$#" -ge 2 ] || error "--prefix requires a value"
            PREFIX="$2"; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        --socks)
            [ "$#" -ge 2 ] || error "--socks requires a value"
            SOCKS_OVERRIDE="$2"; shift 2 ;;
        --socks=*) SOCKS_OVERRIDE="${1#*=}"; shift ;;
        --prefer-tcp) PREFER_TCP=1; shift ;;
        --disable-quic) DISABLE_QUIC=1; shift ;;
        --daemon) DAEMON=1; shift ;;
        --import-only) IMPORT_ONLY=1; shift ;;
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
        --*) error "unknown option: $1" ;;
        *)
            [ "$SOURCE_COUNT" -eq 0 ] || error "provide exactly one source; unexpected extra argument: $1"
            SOURCE="$1"; SOURCE_COUNT=1; shift ;;
    esac
done

[ "$SOURCE_COUNT" -eq 1 ] && [ -n "$SOURCE" ] || error "provide exactly one source with --link <SOURCE> or a positional SOURCE"
[ -n "$CONFIG_PATH" ] || error "--output/--config must not be empty"
[ -n "$PREFIX" ] || error "--prefix must not be empty"
if [ "$IMPORT_ONLY" -eq 1 ] && [ "$DAEMON" -eq 1 ]; then
    error "--import-only and --daemon cannot be combined"
fi
if [[ "$SOCKS_OVERRIDE" == *$'\n'* || "$SOCKS_OVERRIDE" == *$'\r'* ]]; then
    error "--socks must be a single-line address"
fi

CLIENT_BIN="${PREFIX%/}/bin/otter-client"
if [ "$CLIENT_BIN" = "/bin/otter-client" ]; then
    CLIENT_BIN="/bin/otter-client"
fi

INSTALL_EXTRA=()
[ -n "$REPO" ] && INSTALL_EXTRA+=("--repo" "$REPO")
[ -n "$VERSION" ] && [ "$VERSION" != "latest" ] && INSTALL_EXTRA+=("--version" "$VERSION")
[ -n "$RELEASE_URL" ] && INSTALL_EXTRA+=("--release-url" "$RELEASE_URL")

IMPORT_ARGS=("import" "$SOURCE" "--output" "$CONFIG_PATH")
[ -n "$SOCKS_OVERRIDE" ] && IMPORT_ARGS+=("--socks" "$SOCKS_OVERRIDE")
[ "$PREFER_TCP" -eq 1 ] && IMPORT_ARGS+=("--prefer-tcp")
[ "$DISABLE_QUIC" -eq 1 ] && IMPORT_ARGS+=("--disable-quic")

if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] prefix: %s\n' "$PREFIX"
    printf '[dry-run] source: %s\n' "$SOURCE"
    printf '[dry-run] config: %s\n' "$CONFIG_PATH"
    if [ "$SKIP_BUILD" -eq 0 ]; then
        printf '[dry-run] %q --mode client --prefix %q' "$SCRIPT_DIR/install.sh" "$PREFIX"
        if [ "${#INSTALL_EXTRA[@]}" -gt 0 ]; then
            printf ' %q' "${INSTALL_EXTRA[@]}"
        fi
        printf '\n'
    fi
    printf '[dry-run] resolve existing otter-client from %q, %q, then PATH\n' "$CLIENT_BIN" "$REPO_ROOT/target/release/otter-client"
    printf '[dry-run] %q' "$CLIENT_BIN"
    printf ' %q' "${IMPORT_ARGS[@]}"
    printf '\n'
    if [ -n "$SOCKS_OVERRIDE" ]; then
        SOCKS_ADDR="$SOCKS_OVERRIDE"
    else
        SOCKS_ADDR="127.0.0.1:1080"
    fi
else
    if [ "$SKIP_BUILD" -eq 0 ]; then
        if [ "${#INSTALL_EXTRA[@]}" -gt 0 ]; then
            "$SCRIPT_DIR/install.sh" --mode client --prefix "$PREFIX" "${INSTALL_EXTRA[@]}"
        else
            "$SCRIPT_DIR/install.sh" --mode client --prefix "$PREFIX"
        fi
    fi

    if [ ! -x "$CLIENT_BIN" ]; then
        CLIENT_BIN="$REPO_ROOT/target/release/otter-client"
    fi
    if [ ! -x "$CLIENT_BIN" ]; then
        CLIENT_BIN="$(command -v otter-client || true)"
    fi
    if [ -z "$CLIENT_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
        error "otter-client was not found; build/install it or rerun without --skip-build"
    fi

    "$CLIENT_BIN" "${IMPORT_ARGS[@]}"

    SOCKS_ADDR="$(awk -F'"' '/^[[:space:]]*socks_listen[[:space:]]*=/ { print $2; found = 1; exit } END { if (!found) exit 1 }' "$CONFIG_PATH")" || error "could not read socks_listen from $CONFIG_PATH"
fi

printf 'SOCKS5 address: %s\n' "$SOCKS_ADDR"
printf 'HTTP/SOCKS5 mixed proxy: http://%s | socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR"
printf 'Quick test: curl -x socks5h://%s https://api.ipify.org\n' "$SOCKS_ADDR"
printf 'Shell env: export http_proxy=http://%s https_proxy=http://%s all_proxy=socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR" "$SOCKS_ADDR"
printf 'Status command: otter-client status --config "%s"\n' "$CONFIG_PATH"
printf 'Migrate TCP command: otter-client migrate tcp --config "%s"\n' "$CONFIG_PATH"
printf 'Migrate QUIC command: otter-client migrate quic --config "%s"\n' "$CONFIG_PATH"

if [ "$IMPORT_ONLY" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] import-only: client run would not be started\n'
    fi
    exit 0
fi

if [ "$DAEMON" -eq 1 ]; then
    ABS_BIN="$(abs_path "$CLIENT_BIN")"
    ABS_CFG="$(abs_path "$CONFIG_PATH")"
    ABS_CFG_DIR="$(dirname "$ABS_CFG")"
    OS_NAME="$(uname -s)"
    if [ "$OS_NAME" = "Darwin" ]; then
        PLIST_PATH="$HOME_DIR/Library/LaunchAgents/com.otter-proxy.client.plist"
        LOG_DIR="$HOME_DIR/Library/Logs/otter-proxy"
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] install launchd agent: %s (bin=%s, config=%s)\n' "$PLIST_PATH" "$ABS_BIN" "$ABS_CFG"
            printf '[dry-run] launchctl bootstrap gui/%s %q\n' "$(id -u)" "$PLIST_PATH"
            exit 0
        fi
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
        printf 'Logs: %s/client.err.log\n' "$LOG_DIR"
        printf 'Stop command: launchctl bootout gui/%s/com.otter-proxy.client\n' "$UID_NUM"
        exit 0
    elif [ "$OS_NAME" = "Linux" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            UNIT_PATH="/etc/systemd/system/otter-client.service"
            CTL=("systemctl")
            TARGET="multi-user.target"
        else
            UNIT_PATH="$HOME_DIR/.config/systemd/user/otter-client.service"
            CTL=("systemctl" "--user")
            TARGET="default.target"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] install systemd unit: %s (bin=%s, config=%s)\n' "$UNIT_PATH" "$ABS_BIN" "$ABS_CFG"
            printf '[dry-run] %s daemon-reload && %s enable --now otter-client.service\n' "${CTL[*]}" "${CTL[*]}"
            exit 0
        fi
        command -v systemctl >/dev/null 2>&1 || error "--daemon on Linux requires systemctl"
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
        printf 'Stop command: %s stop otter-client.service\n' "${CTL[*]}"
        exit 0
    else
        error "--daemon is supported on macOS (launchd) and Linux (systemd), not $OS_NAME"
    fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %q run --config %q\n' "$CLIENT_BIN" "$CONFIG_PATH"
    exit 0
fi

exec "$CLIENT_BIN" run --config "$CONFIG_PATH"
