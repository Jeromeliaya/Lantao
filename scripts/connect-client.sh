#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HOME_DIR="${HOME:-.}"
DEFAULT_PREFIX="$HOME_DIR/.local"
DEFAULT_CONFIG="$HOME_DIR/.config/lantao-proxy/client.toml"
PREFIX="$DEFAULT_PREFIX"
CONFIG_PATH="$DEFAULT_CONFIG"
SOURCE=""
SOURCE_COUNT=0
SOCKS_OVERRIDE=""
PREFER_TCP=0
DISABLE_QUIC=0
QUIC_WINDOW_PROFILE="default"
QUIC_WINDOW_PROFILE_EXPLICIT=0
IMPORT_ONLY=0
DAEMON=0
SYSTEM_PROXY_MODE="auto"
NETWORK_SERVICE=""
STOP_CLIENT=0
UNSET_SYSTEM_PROXY=0
SKIP_BUILD=0
DRY_RUN=0
REPO="${LANTAO_REPO:-}"
VERSION="${LANTAO_VERSION:-latest}"
RELEASE_URL="${LANTAO_RELEASE_URL:-}"

usage() {
    cat <<'EOF'
Usage: scripts/connect-client.sh [OPTIONS] [SOURCE]
       scripts/connect-client.sh --link <SOURCE> [OPTIONS]
       scripts/connect-client.sh --stop
       scripts/connect-client.sh --unset-system-proxy

Install lantao-client, import an invitation or lantao:// node link (or reuse an
existing client.toml), start a local mixed SOCKS5 + HTTP/HTTPS proxy, and
configure OS system proxy (enabled by default on macOS for HTTP, HTTPS, and
SOCKS5 simultaneously).

Options:
  --link <source>               Invitation file path or lantao:// node link (otter:// supported)
  -o, --output, --config <path> Client TOML path (default: $HOME/.config/lantao-proxy/client.toml)
  --prefix <dir>                Binary installation prefix (default: $HOME/.local)
  --socks <addr>                Override the local mixed SOCKS5/HTTP listen address
  --prefer-tcp                  Prefer TCP/TLS+Mux over QUIC as primary carrier
  --quic-window-profile <default|high>  QUIC windows: 8M/32M/16M or 16M/64M/32M
  --disable-quic                Disable QUIC and use TCP/TLS+Mux only
  --daemon                      Install & start background service (macOS launchd / Linux systemd)
  --system-proxy                Enable OS HTTP + HTTPS + SOCKS5 system proxy (default on macOS)
  --no-system-proxy             Do not modify OS system proxy settings
  --network-service <name>      macOS network service name override (e.g. "Wi-Fi")
  --unset-system-proxy          Disable OS HTTP + HTTPS + SOCKS5 system proxy and exit
  --stop                        Disable OS system proxy and stop background client daemon
  --import-only                 Import files and exit without running the client
  --repo <owner/repo>           Download prebuilt lantao-client from GitHub Releases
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

PROXY_HOST="127.0.0.1"
PROXY_PORT="1080"
parse_host_port() {
    local addr="$1"
    if [[ "$addr" =~ ^\[([^]]+)\]:([0-9]+)$ ]]; then
        PROXY_HOST="${BASH_REMATCH[1]}"
        PROXY_PORT="${BASH_REMATCH[2]}"
    else
        PROXY_HOST="${addr%:*}"
        PROXY_PORT="${addr##*:}"
    fi
    case "$PROXY_HOST" in
        0.0.0.0|"") PROXY_HOST="127.0.0.1" ;;
        ::) PROXY_HOST="::1" ;;
    esac
}

detect_macos_services() {
    if [ -n "$NETWORK_SERVICE" ]; then
        printf '%s\n' "$NETWORK_SERVICE"
        return 0
    fi
    command -v networksetup >/dev/null 2>&1 || return 1
    local order default_dev default_svc="" pairs svc dev found=0
    order="$(networksetup -listnetworkserviceorder 2>/dev/null || true)"
    [ -n "$order" ] || return 1

    if command -v route >/dev/null 2>&1; then
        default_dev="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2; exit}' || true)"
        if [ -n "$default_dev" ]; then
            default_svc="$(printf '%s\n' "$order" | awk -v dev="$default_dev" '
                /^\([0-9]+\)/ {
                    svc = $0
                    sub(/^\([0-9]+\) /, "", svc)
                    next
                }
                /\(Hardware Port:.*, Device: / {
                    line = $0
                    sub(/.*Device: /, "", line)
                    sub(/\).*/, "", line)
                    if (line == dev && svc != "") {
                        print svc
                        exit
                    }
                    svc = ""
                }
            ')"
        fi
    fi
    if [ -n "$default_svc" ]; then
        printf '%s\n' "$default_svc"
        return 0
    fi

    pairs="$(printf '%s\n' "$order" | awk '
        /^\([0-9]+\)/ {
            svc = $0
            sub(/^\([0-9]+\) /, "", svc)
            next
        }
        /\(Hardware Port:.*, Device: / {
            line = $0
            sub(/.*Device: /, "", line)
            sub(/\).*/, "", line)
            if (svc != "" && line != "") {
                print svc "\t" line
            }
            svc = ""
        }
    ')"
    if [ -n "$pairs" ]; then
        while IFS=$'\t' read -r svc dev; do
            [ -n "$svc" ] && [ -n "$dev" ] || continue
            case "$dev" in
                en*)
                    if ipconfig getifaddr "$dev" >/dev/null 2>&1 || ifconfig "$dev" 2>/dev/null | grep -q 'status: active'; then
                        printf '%s\n' "$svc"
                        found=1
                    fi
                    ;;
            esac
        done <<< "$pairs"
    fi
    if [ "$found" -eq 1 ]; then
        return 0
    fi

    if printf '%s\n' "$order" | grep -Fq ') Wi-Fi'; then
        printf 'Wi-Fi\n'
        return 0
    fi
    return 1
}

STATE_DIR="$HOME_DIR/.config/lantao-proxy"
STATE_FILE="$STATE_DIR/system-proxy.services"
ENV_FILE="$STATE_DIR/env.sh"

write_env_file() {
    local host="$1" port="$2"
    local url_host="$host"
    if [[ "$url_host" == *:* && "$url_host" != \[* ]]; then
        url_host="[$url_host]"
    fi
    mkdir -p "$STATE_DIR"
    cat > "$ENV_FILE" <<EOF
export http_proxy="http://${url_host}:${port}"
export https_proxy="http://${url_host}:${port}"
export HTTP_PROXY="http://${url_host}:${port}"
export HTTPS_PROXY="http://${url_host}:${port}"
export all_proxy="socks5h://${url_host}:${port}"
export ALL_PROXY="socks5h://${url_host}:${port}"
export no_proxy="localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
export NO_PROXY="\$no_proxy"
EOF
}

enable_system_proxy() {
    local host="$1" port="$2"
    local os_name
    os_name="$(uname -s)"
    if [ "$os_name" = "Darwin" ]; then
        local services svc applied=""
        services="$(detect_macos_services || true)"
        if [ -z "$services" ]; then
            printf 'warning: could not detect active macOS network service; pass --network-service "Wi-Fi"\n' >&2
            return 1
        fi
        mkdir -p "$STATE_DIR"
        while IFS= read -r svc; do
            [ -n "$svc" ] || continue
            if networksetup -setwebproxy "$svc" "$host" "$port" >/dev/null 2>&1 \
                && networksetup -setsecurewebproxy "$svc" "$host" "$port" >/dev/null 2>&1 \
                && networksetup -setsocksfirewallproxy "$svc" "$host" "$port" >/dev/null 2>&1 \
                && networksetup -setproxybypassdomains "$svc" \
                    "127.0.0.1" "localhost" "*.local" "169.254/16" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "::1" >/dev/null 2>&1 \
                && networksetup -setwebproxystate "$svc" on >/dev/null 2>&1 \
                && networksetup -setsecurewebproxystate "$svc" on >/dev/null 2>&1 \
                && networksetup -setsocksfirewallproxystate "$svc" on >/dev/null 2>&1; then
                applied+="${svc}"$'\n'
                printf 'macOS system proxy enabled on "%s" (HTTP + HTTPS + SOCKS5 -> %s:%s)\n' "$svc" "$host" "$port"
            else
                printf 'warning: failed to configure macOS system proxy on "%s"; try rerunning with sudo or configure System Settings -> Network -> Proxies -> %s:%s\n' "$svc" "$host" "$port" >&2
            fi
        done <<< "$services"
        if [ -n "$applied" ]; then
            printf '%s' "$applied" > "$STATE_FILE"
            return 0
        fi
        return 1
    elif [ "$os_name" = "Linux" ]; then
        if command -v gsettings >/dev/null 2>&1; then
            gsettings set org.gnome.system.proxy mode 'manual' 2>/dev/null || true
            gsettings set org.gnome.system.proxy.http host "$host" 2>/dev/null || true
            gsettings set org.gnome.system.proxy.http port "$port" 2>/dev/null || true
            gsettings set org.gnome.system.proxy.https host "$host" 2>/dev/null || true
            gsettings set org.gnome.system.proxy.https port "$port" 2>/dev/null || true
            gsettings set org.gnome.system.proxy.socks host "$host" 2>/dev/null || true
            gsettings set org.gnome.system.proxy.socks port "$port" 2>/dev/null || true
            printf 'GNOME system proxy enabled (HTTP + HTTPS + SOCKS5 -> %s:%s)\n' "$host" "$port"
            return 0
        fi
        printf 'note: gsettings not found on Linux; source %s in your shell for CLI proxy env vars\n' "$ENV_FILE"
        return 0
    fi
    return 0
}

disable_system_proxy() {
    local os_name
    os_name="$(uname -s)"
    if [ "$os_name" = "Darwin" ]; then
        local services="" svc
        if [ -n "$NETWORK_SERVICE" ]; then
            services="$NETWORK_SERVICE"
        elif [ -f "$STATE_FILE" ]; then
            services="$(cat "$STATE_FILE")"
        else
            services="$(detect_macos_services || true)"
        fi
        if [ -n "$services" ]; then
            while IFS= read -r svc; do
                [ -n "$svc" ] || continue
                networksetup -setwebproxystate "$svc" off >/dev/null 2>&1 || true
                networksetup -setsecurewebproxystate "$svc" off >/dev/null 2>&1 || true
                networksetup -setsocksfirewallproxystate "$svc" off >/dev/null 2>&1 || true
                printf 'macOS system proxy disabled on "%s" (HTTP + HTTPS + SOCKS5)\n' "$svc"
            done <<< "$services"
        fi
        rm -f "$STATE_FILE"
    elif [ "$os_name" = "Linux" ]; then
        if command -v gsettings >/dev/null 2>&1; then
            gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true
            printf 'GNOME system proxy disabled\n'
        fi
    fi
}

stop_daemon() {
    local os_name
    os_name="$(uname -s)"
    if [ "$os_name" = "Darwin" ]; then
        local uid_num plist_path
        uid_num="$(id -u)"
        plist_path="$HOME_DIR/Library/LaunchAgents/com.lantao-proxy.client.plist"
        launchctl bootout "gui/$uid_num/com.lantao-proxy.client" 2>/dev/null || true
        if [ -f "$plist_path" ]; then
            launchctl unload "$plist_path" 2>/dev/null || true
        fi
        printf 'Stopped macOS LaunchAgent (com.lantao-proxy.client)\n'
    elif [ "$os_name" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
        if [ "$(id -u)" -eq 0 ]; then
            systemctl stop lantao-client.service 2>/dev/null || true
        else
            systemctl --user stop lantao-client.service 2>/dev/null || true
        fi
        printf 'Stopped systemd lantao-client.service\n'
    fi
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
        --quic-window-profile)
            [ "$#" -ge 2 ] || error "--quic-window-profile requires default or high"
            QUIC_WINDOW_PROFILE="$2"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift 2 ;;
        --quic-window-profile=*) QUIC_WINDOW_PROFILE="${1#*=}"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift ;;
        --disable-quic) DISABLE_QUIC=1; shift ;;
        --daemon) DAEMON=1; shift ;;
        --system-proxy) SYSTEM_PROXY_MODE="yes"; shift ;;
        --no-system-proxy) SYSTEM_PROXY_MODE="no"; shift ;;
        --network-service)
            [ "$#" -ge 2 ] || error "--network-service requires a value"
            NETWORK_SERVICE="$2"; shift 2 ;;
        --network-service=*) NETWORK_SERVICE="${1#*=}"; shift ;;
        --unset-system-proxy|--disable-system-proxy) UNSET_SYSTEM_PROXY=1; shift ;;
        --stop) STOP_CLIENT=1; shift ;;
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

if [ "$STOP_CLIENT" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] disable OS system proxy (HTTP/HTTPS/SOCKS5)\n'
        printf '[dry-run] stop lantao-client background daemon\n'
        exit 0
    fi
    disable_system_proxy
    stop_daemon
    exit 0
fi

if [ "$UNSET_SYSTEM_PROXY" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] disable OS system proxy (HTTP/HTTPS/SOCKS5)\n'
        exit 0
    fi
    disable_system_proxy
    exit 0
fi

[ -n "$CONFIG_PATH" ] || error "--output/--config must not be empty"
[ -n "$PREFIX" ] || error "--prefix must not be empty"
if [ "$SOURCE_COUNT" -eq 0 ]; then
    if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$CONFIG_PATH" ]; then
        error "provide --link <lantao://...> (or pass an existing --config <client.toml>)"
    fi
    if [ "$DRY_RUN" -eq 1 ] && [ ! -f "$CONFIG_PATH" ]; then
        error "provide exactly one source with --link <SOURCE> or a positional SOURCE"
    fi
fi
if [ "$IMPORT_ONLY" -eq 1 ] && [ "$DAEMON" -eq 1 ]; then
    error "--import-only and --daemon cannot be combined"
fi
if [[ "$SOCKS_OVERRIDE" == *$'\n'* || "$SOCKS_OVERRIDE" == *$'\r'* ]]; then
    error "--socks must be a single-line address"
fi

USE_SYSTEM_PROXY=0
if [ "$IMPORT_ONLY" -eq 0 ]; then
    if [ "$SYSTEM_PROXY_MODE" = "yes" ]; then
        USE_SYSTEM_PROXY=1
    elif [ "$SYSTEM_PROXY_MODE" = "auto" ] && [ "$(uname -s)" = "Darwin" ]; then
        USE_SYSTEM_PROXY=1
    fi
fi

CLIENT_BIN="${PREFIX%/}/bin/lantao-client"
if [ "$CLIENT_BIN" = "/bin/lantao-client" ]; then
    CLIENT_BIN="/bin/lantao-client"
fi

case "$QUIC_WINDOW_PROFILE" in
    default|high) ;;
    *) error "--quic-window-profile must be default or high" ;;
esac

INSTALL_EXTRA=()
[ -n "$REPO" ] && INSTALL_EXTRA+=("--repo" "$REPO")
[ -n "$VERSION" ] && [ "$VERSION" != "latest" ] && INSTALL_EXTRA+=("--version" "$VERSION")
[ -n "$RELEASE_URL" ] && INSTALL_EXTRA+=("--release-url" "$RELEASE_URL")

IMPORT_ARGS=()
if [ "$SOURCE_COUNT" -eq 1 ]; then
    IMPORT_ARGS=("import" "$SOURCE" "--output" "$CONFIG_PATH")
    [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || IMPORT_ARGS+=("--quic-window-profile" "$QUIC_WINDOW_PROFILE")
    [ -n "$SOCKS_OVERRIDE" ] && IMPORT_ARGS+=("--socks" "$SOCKS_OVERRIDE")
    [ "$PREFER_TCP" -eq 1 ] && IMPORT_ARGS+=("--prefer-tcp")
    [ "$DISABLE_QUIC" -eq 1 ] && IMPORT_ARGS+=("--disable-quic")
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] prefix: %s\n' "$PREFIX"
    [ "$SOURCE_COUNT" -eq 1 ] && printf '[dry-run] source: %s\n' "$SOURCE"
    printf '[dry-run] config: %s\n' "$CONFIG_PATH"
    printf '[dry-run] system_proxy: %s\n' "$USE_SYSTEM_PROXY"
    if [ "$SKIP_BUILD" -eq 0 ]; then
        printf '[dry-run] %q --mode client --prefix %q' "$SCRIPT_DIR/install.sh" "$PREFIX"
        if [ "${#INSTALL_EXTRA[@]}" -gt 0 ]; then
            printf ' %q' "${INSTALL_EXTRA[@]}"
        fi
        printf '\n'
    fi
    printf '[dry-run] resolve existing lantao-client from %q, %q, then PATH\n' "$CLIENT_BIN" "$REPO_ROOT/target/release/lantao-client"
    if [ "${#IMPORT_ARGS[@]}" -gt 0 ]; then
        printf '[dry-run] %q' "$CLIENT_BIN"
        printf ' %q' "${IMPORT_ARGS[@]}"
        printf '\n'
    fi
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
        CLIENT_BIN="$REPO_ROOT/target/release/lantao-client"
    fi
    if [ ! -x "$CLIENT_BIN" ]; then
        CLIENT_BIN="$(command -v lantao-client || true)"
    fi
    if [ -z "$CLIENT_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
        error "lantao-client was not found; build/install it or rerun without --skip-build"
    fi

    if [ "${#IMPORT_ARGS[@]}" -gt 0 ]; then
        "$CLIENT_BIN" "${IMPORT_ARGS[@]}"
    else
        printf 'Reusing existing client config: %s\n' "$CONFIG_PATH"
    fi

    SOCKS_ADDR="$(awk -F'"' '/^[[:space:]]*socks_listen[[:space:]]*=/ { print $2; found = 1; exit } END { if (!found) exit 1 }' "$CONFIG_PATH")" || error "could not read socks_listen from $CONFIG_PATH"
fi

parse_host_port "$SOCKS_ADDR"

if [ "$DRY_RUN" -eq 0 ] && [ "$IMPORT_ONLY" -eq 0 ]; then
    write_env_file "$PROXY_HOST" "$PROXY_PORT"
fi

printf 'SOCKS5 address: %s\n' "$SOCKS_ADDR"
printf 'HTTP/SOCKS5 mixed proxy: http://%s | socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR"
printf 'Quick test: curl -x socks5h://%s https://api.ipify.org\n' "$SOCKS_ADDR"
printf 'Shell env: export http_proxy=http://%s https_proxy=http://%s all_proxy=socks5h://%s\n' "$SOCKS_ADDR" "$SOCKS_ADDR" "$SOCKS_ADDR"
printf 'Status command: lantao-client status --config "%s"\n' "$CONFIG_PATH"
printf 'Migrate TCP command: lantao-client migrate tcp --config "%s"\n' "$CONFIG_PATH"
printf 'Migrate QUIC command: lantao-client migrate quic --config "%s"\n' "$CONFIG_PATH"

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
        PLIST_PATH="$HOME_DIR/Library/LaunchAgents/com.lantao-proxy.client.plist"
        LOG_DIR="$HOME_DIR/Library/Logs/lantao-proxy"
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] install launchd agent: %s (bin=%s, config=%s)\n' "$PLIST_PATH" "$ABS_BIN" "$ABS_CFG"
            printf '[dry-run] launchctl bootstrap gui/%s %q\n' "$(id -u)" "$PLIST_PATH"
            [ "$USE_SYSTEM_PROXY" -eq 1 ] && printf '[dry-run] enable macOS system proxy (HTTP/HTTPS/SOCKS5): %s:%s\n' "$PROXY_HOST" "$PROXY_PORT"
            exit 0
        fi
        mkdir -p "$(dirname "$PLIST_PATH")" "$LOG_DIR"
        cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.lantao-proxy.client</string>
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
        launchctl bootout "gui/$UID_NUM/com.lantao-proxy.client" 2>/dev/null || true
        if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST_PATH" 2>/dev/null; then
            launchctl unload "$PLIST_PATH" 2>/dev/null || true
            launchctl load -w "$PLIST_PATH"
        fi
        printf 'Started macOS LaunchAgent: %s\n' "$PLIST_PATH"
        if [ "$USE_SYSTEM_PROXY" -eq 1 ]; then
            enable_system_proxy "$PROXY_HOST" "$PROXY_PORT" || true
        fi
        printf 'Terminal proxy helper: source "%s"\n' "$ENV_FILE"
        printf 'Logs: %s/client.err.log\n' "$LOG_DIR"
        printf 'Stop & disable system proxy: bash "%s/connect-client.sh" --stop\n' "$SCRIPT_DIR"
        exit 0
    elif [ "$OS_NAME" = "Linux" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            UNIT_PATH="/etc/systemd/system/lantao-client.service"
            CTL=("systemctl")
            TARGET="multi-user.target"
        else
            UNIT_PATH="$HOME_DIR/.config/systemd/user/lantao-client.service"
            CTL=("systemctl" "--user")
            TARGET="default.target"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] install systemd unit: %s (bin=%s, config=%s)\n' "$UNIT_PATH" "$ABS_BIN" "$ABS_CFG"
            printf '[dry-run] %s daemon-reload && %s enable --now lantao-client.service\n' "${CTL[*]}" "${CTL[*]}"
            [ "$USE_SYSTEM_PROXY" -eq 1 ] && printf '[dry-run] enable Linux desktop system proxy (HTTP/HTTPS/SOCKS5): %s:%s\n' "$PROXY_HOST" "$PROXY_PORT"
            exit 0
        fi
        command -v systemctl >/dev/null 2>&1 || error "--daemon on Linux requires systemctl"
        mkdir -p "$(dirname "$UNIT_PATH")"
        cat > "$UNIT_PATH" <<EOF
[Unit]
Description=Lantao Client (Mixed SOCKS5/HTTP + Local Admin)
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
        "${CTL[@]}" enable lantao-client.service
        "${CTL[@]}" restart lantao-client.service
        printf 'Started systemd client service: %s\n' "$UNIT_PATH"
        if [ "$USE_SYSTEM_PROXY" -eq 1 ]; then
            enable_system_proxy "$PROXY_HOST" "$PROXY_PORT" || true
        fi
        printf 'Terminal proxy helper: source "%s"\n' "$ENV_FILE"
        printf 'Stop & disable system proxy: bash "%s/connect-client.sh" --stop\n' "$SCRIPT_DIR"
        exit 0
    else
        error "--daemon is supported on macOS (launchd) and Linux (systemd), not $OS_NAME"
    fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
    [ "$USE_SYSTEM_PROXY" -eq 1 ] && printf '[dry-run] enable OS system proxy (HTTP/HTTPS/SOCKS5): %s:%s (auto-restored on exit)\n' "$PROXY_HOST" "$PROXY_PORT"
    printf '[dry-run] %q run --config %q\n' "$CLIENT_BIN" "$CONFIG_PATH"
    exit 0
fi

if [ "$USE_SYSTEM_PROXY" -eq 1 ]; then
    CLIENT_PID=""
    PROXY_ENABLED=0
    cleanup_foreground() {
        local exit_code=$?
        trap - INT TERM EXIT
        if [ "$PROXY_ENABLED" -eq 1 ]; then
            disable_system_proxy || true
        fi
        if [ -n "$CLIENT_PID" ] && kill -0 "$CLIENT_PID" 2>/dev/null; then
            kill "$CLIENT_PID" 2>/dev/null || true
            wait "$CLIENT_PID" 2>/dev/null || true
        fi
        exit "$exit_code"
    }
    trap cleanup_foreground INT TERM EXIT

    "$CLIENT_BIN" run --config "$CONFIG_PATH" &
    CLIENT_PID=$!

    sleep 0.4
    if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
        wait "$CLIENT_PID"
        exit $?
    fi

    if enable_system_proxy "$PROXY_HOST" "$PROXY_PORT"; then
        PROXY_ENABLED=1
        printf 'System proxy active (press Ctrl+C to stop client and automatically disable system proxy)\n'
    fi
    printf 'Terminal proxy helper: source "%s"\n' "$ENV_FILE"
    wait "$CLIENT_PID"
    exit $?
fi

exec "$CLIENT_BIN" run --config "$CONFIG_PATH"
