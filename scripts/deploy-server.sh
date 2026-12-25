#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -f "$SCRIPT_DIR/lib/server-common.sh" ]; then
    printf 'error: missing %s (keep the scripts/lib directory next to deploy-server.sh)\n' "$SCRIPT_DIR/lib/server-common.sh" >&2
    exit 1
fi
# shellcheck source=scripts/lib/server-common.sh
. "$SCRIPT_DIR/lib/server-common.sh"

DEFAULT_REPO="Jeromeliaya/Lantao"
IS_ROOT=0
HOME_DIR="${HOME:-.}"
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
    DEFAULT_DIR="/etc/lantao-proxy"
    DEFAULT_PREFIX="/usr/local"
else
    DEFAULT_DIR="./config"
    DEFAULT_PREFIX="$HOME_DIR/.local"
fi

DIR="$DEFAULT_DIR"
PREFIX="$DEFAULT_PREFIX"
DIR_EXPLICIT=0
PREFIX_EXPLICIT=0
SERVER_NAME=""
NODE_NAME=""
SET_NAME=""
SET_NAME_EXPLICIT=0
CLEAR_NAME=0
QUIC_WINDOW_PROFILE="default"
QUIC_WINDOW_PROFILE_EXPLICIT=0
SERVER_NAME_EXPLICIT=0
ADVERTISE=""
PORT="443"
ALLOW_PRIVATE_TARGETS=0
FALLBACK_ADDR=""
DISABLE_QUIC=0
FORCE=0
SYSTEMD=0
NO_SYSTEMD=0
NO_TUNE=0
RUN_NOW=0
SKIP_BUILD=0
DRY_RUN=0
OFFLINE="${LANTAO_OFFLINE:-0}"
REPO="${LANTAO_REPO:-}"
VERSION="${LANTAO_VERSION:-latest}"
RELEASE_URL="${LANTAO_RELEASE_URL:-}"

ACTION=""
CHANGE_PORT=""
PURGE=0
ASSUME_YES=0

CACHED_IP_DONE=0
CACHED_PUBLIC_IPV4=""
CACHED_PUBLIC_IPV6=""

usage() {
    cat <<'EOF'
Usage: scripts/deploy-server.sh [OPTIONS]

Install and manage lantao-server, create server configuration and credentials
(supports bare-IP deployment with certificate pinning as well as custom domain
SNI), and print a ready-to-use lantao:// client node link.

Management actions:
  --menu                      Launch interactive server management menu
  --status                    Show installation, service, IP, port, and transport status
  --set-name <name>           Rename existing node without rotating keys or restarting
  --clear-name                Clear custom node name (same as --set-name "")
  --change-port <port>        Update listen port in server.toml & invitation.json (preserves keys)
  --tune-network              Apply Linux BBR + 16 MiB UDP/TCP kernel tuning (root Linux)
  --uninstall                 Stop/remove systemd service and lantao-server binary
  --purge                     Also delete config directory (--dir) when used with --uninstall
  -y, --yes                   Skip confirmation prompts (e.g. for non-interactive --uninstall)
  --offline                   Skip public IP network lookups in status/menu views

Deploy options:
  --dir <dir>                 Configuration and credential directory
  --prefix <dir>              Binary installation prefix
  --node-name, --name <name>  Custom node display name (defaults to SNI/IP)
  --quic-window-profile <default|high>  QUIC windows: 8M/32M/16M or 16M/64M/32M
  --server-name <name>        TLS certificate name / SNI (defaults to host from --advertise,
                              including bare IP; can be any domain even without DNS)
  --advertise <host[:port]>   Public address; auto-detects public IPv4/IPv6 if omitted
  --port <port>               TCP/TLS and QUIC/UDP listen port (default: 443)
  --allow-private-targets     Permit connections to private target addresses
  --fallback-addr <host:port> Reverse-proxy fallback target for unauthenticated TCP probes
  --disable-quic              Disable the QUIC/UDP listener (also encoded in lantao:// link)
  --force                     Overwrite existing server.toml and credentials
  --systemd                   Install, enable, and start the systemd server service (Linux root)
  --no-systemd                Skip systemd service installation in interactive menu
  --no-tune                   Skip automatic Linux kernel network tuning during deploy
  --run                       Start lantao-server immediately in the foreground after setup
  --repo <owner/repo>         Download prebuilt lantao-server from GitHub Releases
  --version <tag>             Release tag for --repo (default: latest)
  --release-url <url>         Direct base URL for prebuilt release tarballs
  --skip-build                Use an already installed server binary
  --dry-run                   Print the plan without building or writing files
  -h, --help                  Show this help message
EOF
}

# Quote one argument for copy-paste into a POSIX shell.
set_action() {
    local next="$1"
    if [ -n "$ACTION" ] && [ "$ACTION" != "$next" ]; then
        error "cannot combine --$ACTION with --$next"
    fi
    ACTION="$next"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --menu) set_action "menu"; shift ;;
        --status) set_action "status"; shift ;;
        --change-port)
            [ "$#" -ge 2 ] || error "--change-port requires a value"
            set_action "change-port"
            CHANGE_PORT="$2"; shift 2 ;;
        --change-port=*)
            set_action "change-port"
            CHANGE_PORT="${1#*=}"; shift ;;
        --tune-network) set_action "tune-network"; shift ;;
        --uninstall) set_action "uninstall"; shift ;;
        --purge) PURGE=1; shift ;;
        -y|--yes) ASSUME_YES=1; shift ;;
        --offline) OFFLINE=1; shift ;;
        --dir)
            [ "$#" -ge 2 ] || error "--dir requires a value"
            DIR="$2"; DIR_EXPLICIT=1; shift 2 ;;
        --dir=*) DIR="${1#*=}"; DIR_EXPLICIT=1; shift ;;
        --prefix)
            [ "$#" -ge 2 ] || error "--prefix requires a value"
            PREFIX="$2"; PREFIX_EXPLICIT=1; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; PREFIX_EXPLICIT=1; shift ;;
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
        --node-name|--name)
            [ "$#" -ge 2 ] || error "$1 requires a value"
            NODE_NAME="$2"; shift 2 ;;
        --node-name=*|--name=*)
            NODE_NAME="${1#*=}"; shift ;;
        --set-name)
            [ "$#" -ge 2 ] || error "--set-name requires a value (use --clear-name to revert to SNI)"
            set_action "set-name"; SET_NAME="$2"; SET_NAME_EXPLICIT=1; shift 2 ;;
        --set-name=*) set_action "set-name"; SET_NAME="${1#*=}"; SET_NAME_EXPLICIT=1; shift ;;
        --clear-name) set_action "set-name"; SET_NAME=""; CLEAR_NAME=1; shift ;;
        --quic-window-profile)
            [ "$#" -ge 2 ] || error "--quic-window-profile requires default or high"
            QUIC_WINDOW_PROFILE="$2"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift 2 ;;
        --quic-window-profile=*) QUIC_WINDOW_PROFILE="${1#*=}"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift ;;
        --disable-quic) DISABLE_QUIC=1; shift ;;
        --force) FORCE=1; shift ;;
        --systemd) SYSTEMD=1; NO_SYSTEMD=0; shift ;;
        --no-systemd) NO_SYSTEMD=1; SYSTEMD=0; shift ;;
        --no-tune) NO_TUNE=1; shift ;;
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

if [ "$SET_NAME_EXPLICIT" -eq 1 ] && [ "$CLEAR_NAME" -eq 1 ]; then
    error "--set-name and --clear-name cannot be combined"
fi

case "$QUIC_WINDOW_PROFILE" in
    default|high) ;;
    *) error "--quic-window-profile must be default or high" ;;
esac

if [ "$SYSTEMD" -eq 1 ] && [ "$RUN_NOW" -eq 1 ]; then
    error "--systemd and --run cannot be combined"
fi
if [ "$ACTION" = "tune-network" ] && [ "$NO_TUNE" -eq 1 ]; then
    error "--tune-network and --no-tune cannot be combined"
fi
if [ -z "$DIR" ] || [ -z "$PREFIX" ]; then
    error "--dir and --prefix must not be empty"
fi

BIN_DIR="${PREFIX%/}/bin"
[ "$BIN_DIR" = "/bin" ] && BIN_DIR="/bin"
SERVER_UNIT="$SCRIPT_DIR/lantao-server.service"

validate_binary() {
    local candidate="$1" bin_name="$2" requested="${3:-latest}" output reported
    [ -x "$candidate" ] || return 1
    if ! output="$("$candidate" --version 2>&1)"; then
        printf 'error: %s --version failed: %s\n' "$candidate" "$output" >&2
        return 1
    fi
    output="${output%$'\r'}"
    if [[ ! "$output" =~ ^${bin_name}[[:blank:]]+v?([0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?)$ ]]; then
        printf 'error: unexpected %s --version output: %s\n' "$bin_name" "$output" >&2
        return 1
    fi
    reported="${BASH_REMATCH[1]}"
    if [ "$requested" != "latest" ] && [ "${requested#v}" != "$reported" ]; then
        printf 'error: %s reports %s, requested %s\n' "$candidate" "$reported" "$requested" >&2
        return 1
    fi
}

find_any_server_bin() {
    local candidate
    candidate="$(find_installed_server_bin || true)"
    if [ -n "$candidate" ]; then
        printf '%s' "$candidate"
        return 0
    fi
    if [ -x "$REPO_ROOT/target/release/lantao-server" ]; then
        printf '%s' "$REPO_ROOT/target/release/lantao-server"
        return 0
    fi
    if [ -x "$REPO_ROOT/target/debug/lantao-server" ]; then
        printf '%s' "$REPO_ROOT/target/debug/lantao-server"
        return 0
    fi
    candidate="$(command -v lantao-server || true)"
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        printf '%s' "$candidate"
        return 0
    fi
    return 1
}

install_systemd_unit_from_template() {
    local resolved_bin="$1"
    local resolved_dir="$2"
    [ -f "$SERVER_UNIT" ] || { printf 'error: systemd unit template not found: %s\n' "$SERVER_UNIT" >&2; return 1; }
    [ "$IS_ROOT" -eq 1 ] || { printf 'error: --systemd requires root privileges to install and enable the service\n' >&2; return 1; }
    command -v systemctl >/dev/null 2>&1 || { printf 'error: --systemd requires systemctl\n' >&2; return 1; }

    local unit_tmp
    unit_tmp="$(mktemp /etc/systemd/system/lantao-server.service.XXXXXX)"
    if ! awk -v binary="$resolved_bin" -v directory="$resolved_dir" '
        function replace_literal(text, needle, replacement, result, position) {
            result = ""
            while ((position = index(text, needle)) > 0) {
                result = result substr(text, 1, position - 1) replacement
                text = substr(text, position + length(needle))
            }
            return result text
        }
        {
            line = replace_literal($0, "/usr/local/bin/lantao-server", binary)
            line = replace_literal(line, "/etc/lantao-proxy", directory)
            print line
        }
    ' "$SERVER_UNIT" > "$unit_tmp"; then
        rm -f "$unit_tmp"
        return 1
    fi
    chmod 0644 "$unit_tmp"
    mv -f "$unit_tmp" /etc/systemd/system/lantao-server.service
    systemctl daemon-reload
    systemctl enable lantao-server.service
    systemctl restart lantao-server.service
}

print_node_link_and_commands() {
    local abs_dir="$1"
    local server_bin="${2:-}"
    local show_remote="${3:-0}"
    local invitation_json="$abs_dir/invitation.json"
    local server_toml="$abs_dir/server.toml"

    if [ ! -f "$invitation_json" ]; then
        printf 'error: invitation file not found: %s (run install/setup first)\n' "$invitation_json" >&2
        return 1
    fi
    if [ -z "$server_bin" ] || [ ! -x "$server_bin" ]; then
        server_bin="$(find_any_server_bin || true)"
    fi
    if [ -z "$server_bin" ] || [ ! -x "$server_bin" ]; then
        printf 'error: lantao-server binary not found; install it first\n' >&2
        return 1
    fi

    local link quoted_link port fw_proto display_repo listen_tcp inv_server
    link="$("$server_bin" link --invitation "$invitation_json")"
    quoted_link="$(shell_quote "$link")"
    listen_tcp="$(read_toml_string "$server_toml" listen_tcp)"
    inv_server="$(read_json_string "$invitation_json" server)"
    port="$(extract_port_from_addr "$listen_tcp")"
    [ -n "$port" ] || port="$(extract_port_from_addr "$inv_server")"
    [ -n "$port" ] || port="443"
    if [ -f "$server_toml" ]; then
        fw_proto="$(get_firewall_proto "$server_toml")"
    else
        fw_proto="TCP/UDP"
    fi

    printf '\nNode link: %s\n' "$link"
    printf 'Client one-click command: ./scripts/connect-client.sh --link %s\n' "$quoted_link"
    printf 'Client one-click (Windows): .\\scripts\\connect-client.ps1 -Link "%s" -Background\n' "$link"
    display_repo="${REPO:-}"
    if [ -z "$display_repo" ] && [ "$show_remote" -eq 1 ]; then
        display_repo="$DEFAULT_REPO"
    fi
    if [ -n "$display_repo" ]; then
        printf 'Client one-click (remote): curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/bootstrap.sh | bash -s -- client --repo %s --link %s\n' "$display_repo" "$display_repo" "$quoted_link"
        if [ "$display_repo" = "$DEFAULT_REPO" ]; then
            printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Link "%s" -Background\n' "$display_repo" "$link"
        else
            printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Repo "%s" -Link "%s" -Background\n' "$display_repo" "$display_repo" "$link"
        fi
    fi
    printf 'Client CLI command: lantao-client connect %s\n' "$quoted_link"
    printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$port"
}

# Rename only invitation metadata; this action never invokes deployment or systemd.
# Read integer windows without requiring Python/TOML modules (also on Bash 3.2).
is_unsafe_purge_dir() {
    local raw="$1"
    local orig="${2:-}"
    [ -n "$raw" ] || return 0
    if [ -n "$orig" ]; then
        local orig_check="$orig"
        if [[ "$orig_check" == ./* && "${orig_check#./}" != "" ]]; then
            orig_check="${orig_check#./}"
        fi
        case "/$orig_check/" in
            */./*|*/../*) return 0 ;;
        esac
    fi
    case "/$raw/" in
        */./*|*/../*) return 0 ;;
    esac
    if is_known_unsafe_path "$raw"; then
        return 0
    fi
    if [ -d "$raw" ]; then
        local log_p phys_p
        log_p="$(cd "$raw" 2>/dev/null && pwd -L || true)"
        phys_p="$(cd "$raw" 2>/dev/null && pwd -P || true)"
        if [ -z "$log_p" ] || [ -z "$phys_p" ]; then
            return 0
        fi
        if is_known_unsafe_path "$log_p" || is_known_unsafe_path "$phys_p"; then
            return 0
        fi
    fi
    return 1
}

do_upgrade_server() {
    local abs_dir old_bin old_ver new_ver target_bin abs_bin
    local -a install_extra=()
    abs_dir="$(abs_path "$DIR")"
    target_bin="$BIN_DIR/lantao-server"
    old_bin="$(find_installed_server_bin || true)"
    old_ver="未安装"
    if [ -n "$old_bin" ]; then
        old_ver="$("$old_bin" --version 2>/dev/null | head -n 1 || printf 'unknown')"
    fi
    printf '当前版本 (Current): %s\n' "$old_ver"

    [ -n "$REPO" ] && install_extra+=("--repo" "$REPO")
    [ -n "$VERSION" ] && install_extra+=("--version" "$VERSION")
    [ -n "$RELEASE_URL" ] && install_extra+=("--release-url" "$RELEASE_URL")

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "${#install_extra[@]}" -gt 0 ]; then
            "$SCRIPT_DIR/install.sh" --dry-run --mode server --prefix "$PREFIX" "${install_extra[@]}"
        else
            "$SCRIPT_DIR/install.sh" --dry-run --mode server --prefix "$PREFIX"
        fi
        return 0
    fi

    # install.sh stages and validates the candidate before its atomic rename.
    # Keep the running service untouched until that complete installation succeeds.
    if [ "${#install_extra[@]}" -gt 0 ]; then
        "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" "${install_extra[@]}" || return 1
    else
        "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" || return 1
    fi

    new_ver="$("$target_bin" --version 2>/dev/null | head -n 1 || printf 'unknown')"
    printf '更新完成 (Updated): %s -> %s (%s)\n' "$old_ver" "$new_ver" "$target_bin"
    printf '已保留现有配置、证书与密钥 (%s)\n' "$abs_dir"

    abs_bin="$(abs_path "$target_bin")"
    if systemd_available && systemd_unit_matches_instance "$abs_dir" "$abs_bin"; then
        if systemctl is-active --quiet lantao-server.service 2>/dev/null; then
            if [ "$IS_ROOT" -eq 1 ]; then
                systemctl restart lantao-server.service
                printf '已重启服务: lantao-server.service (%s)\n' "$(get_service_status_text)"
            else
                warn "lantao-server.service is active; run 'sudo systemctl restart lantao-server.service'"
            fi
        fi
    fi
}

do_deploy() {
    local port_number advertise server_name advertise_port validated_advertise_port
    local abs_dir abs_prefix server_bin abs_server_bin preserve_existing fw_proto link quoted_link
    local -a install_extra=()

    port_number="$(validate_port "$PORT" || true)"
    if [ -z "$port_number" ]; then
        printf 'error: --port must be an integer from 1 through 65535\n' >&2
        return 1
    fi

    advertise="$ADVERTISE"
    server_name="$SERVER_NAME"

    if [ -z "$advertise" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            advertise="<detected-public-ip>:$port_number"
            printf '[dry-run] Public address detection would try curl (IPv4/IPv6) and then dig.\n'
        else
            local public_ip
            public_ip="$(detect_public_ip || true)"
            if [ -z "$public_ip" ]; then
                printf 'error: could not detect a public IP address; supply --advertise <host:port>\n' >&2
                return 1
            fi
            advertise="$public_ip:$port_number"
        fi
    fi

    if [[ "$advertise" == \[* ]]; then
        if [[ "$advertise" =~ ^(\[[^]]+\]):([0-9]+)$ ]]; then
            advertise_port="${BASH_REMATCH[2]}"
        elif [[ "$advertise" =~ ^\[[^]]+\]$ ]]; then
            advertise_port=""
            advertise="${advertise}:$port_number"
        else
            printf 'error: invalid bracketed --advertise value; use [ipv6]:port or [ipv6]\n' >&2
            return 1
        fi
        if [ -n "$advertise_port" ]; then
            validated_advertise_port="$(validate_port "$advertise_port" || true)"
            if [ -z "$validated_advertise_port" ]; then
                printf 'error: advertise port must be an integer from 1 through 65535\n' >&2
                return 1
            fi
        fi
    elif is_ipv6 "$advertise"; then
        advertise="[$advertise]:$port_number"
    elif [[ "$advertise" != *:* ]]; then
        advertise="$advertise:$port_number"
    else
        if [[ "$advertise" == *:*:* ]]; then
            printf 'error: IPv6 --advertise addresses must use brackets, for example [2001:db8::1]:443\n' >&2
            return 1
        fi
        advertise_port="${advertise##*:}"
        validated_advertise_port="$(validate_port "$advertise_port" || true)"
        if [ -z "$validated_advertise_port" ]; then
            printf 'error: advertise port must be an integer from 1 through 65535\n' >&2
            return 1
        fi
    fi

    if [ -z "$server_name" ]; then
        if [[ "$advertise" =~ ^\[([^]]+)\]:[0-9]+$ ]]; then
            server_name="${BASH_REMATCH[1]}"
        else
            server_name="${advertise%:*}"
        fi
        [ -n "$server_name" ] || server_name="lantao.local"
        if [ "$SERVER_NAME_EXPLICIT" -eq 0 ] && is_ip_literal "$server_name"; then
            printf 'note: bare-IP deployment using --server-name %s (certificate pinning works directly over TLS 1.3 & QUIC without DNS; optionally pass --server-name <domain> for custom TLS SNI)\n' "$server_name" >&2
        fi
    fi

    if [ "$SYSTEMD" -eq 1 ]; then
        if [ ! -f "$SERVER_UNIT" ]; then
            printf 'error: systemd unit template not found: %s\n' "$SERVER_UNIT" >&2
            return 1
        fi
        if [ "$DRY_RUN" -eq 0 ]; then
            if [ "$IS_ROOT" -ne 1 ]; then
                printf 'error: --systemd requires root privileges to install and enable the service\n' >&2
                return 1
            fi
            if ! command -v systemctl >/dev/null 2>&1; then
                printf 'error: --systemd requires systemctl\n' >&2
                return 1
            fi
        fi
    fi

    abs_dir="$(abs_path "$DIR")"
    abs_prefix="$(abs_path "$PREFIX")"
    server_bin="${PREFIX%/}/bin/lantao-server"
    if [ -n "$server_bin" ] && [ "$server_bin" = "/bin/lantao-server" ]; then
        server_bin="/bin/lantao-server"
    fi
    abs_server_bin="${abs_prefix%/}/bin/lantao-server"
    if [ "$abs_server_bin" = "/bin/lantao-server" ]; then
        abs_server_bin="/bin/lantao-server"
    fi

    [ -n "$REPO" ] && install_extra+=("--repo" "$REPO")
    [ -n "$VERSION" ] && install_extra+=("--version" "$VERSION")
    [ -n "$RELEASE_URL" ] && install_extra+=("--release-url" "$RELEASE_URL")

    preserve_existing=0
    if [ -f "$DIR/server.toml" ] && [ "$FORCE" -eq 0 ]; then
        preserve_existing=1
    fi

    fw_proto="TCP/UDP"
    if [ "$DISABLE_QUIC" -eq 1 ]; then
        fw_proto="TCP"
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] directory: %s\n' "$DIR"
        printf '[dry-run] prefix: %s\n' "$PREFIX"
        printf '[dry-run] server name: %s\n' "$server_name"
        printf '[dry-run] advertise: %s\n' "$advertise"
        printf '[dry-run] port: %s\n' "$port_number"
        [ -n "$FALLBACK_ADDR" ] && printf '[dry-run] fallback addr: %s\n' "$FALLBACK_ADDR"
        [ "$DISABLE_QUIC" -eq 1 ] && printf '[dry-run] quic: disabled\n'
        [ "$FORCE" -eq 1 ] && printf '[dry-run] force: enabled\n'
        if [ "$SKIP_BUILD" -eq 0 ]; then
            printf '[dry-run] %q --mode server --prefix %q' "$SCRIPT_DIR/install.sh" "$PREFIX"
            if [ "${#install_extra[@]}" -gt 0 ]; then
                printf ' %q' "${install_extra[@]}"
            fi
            printf '\n'
        else
            printf '[dry-run] resolve existing lantao-server from %q, %q, then PATH\n' "$server_bin" "$REPO_ROOT/target/release/lantao-server"
        fi
        if [ "$preserve_existing" -eq 1 ]; then
            printf '[dry-run] existing %s found; would preserve existing configuration (pass --force to overwrite)\n' "$DIR/server.toml"
        else
            printf '[dry-run] %q setup --dir %q --server-name %q --advertise %q --port %q' \
                "$server_bin" "$DIR" "$server_name" "$advertise" "$port_number"
            [ -n "$NODE_NAME" ] && printf ' --node-name=%q' "$NODE_NAME"
            [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || printf ' --quic-window-profile %q' "$QUIC_WINDOW_PROFILE"
            [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ] && printf ' --allow-private-targets'
            [ -n "$FALLBACK_ADDR" ] && printf ' --fallback-addr %q' "$FALLBACK_ADDR"
            [ "$DISABLE_QUIC" -eq 1 ] && printf ' --disable-quic'
            [ "$FORCE" -eq 1 ] && printf ' --force'
            printf '\n'
        fi
        printf '[dry-run] LINK="$(%q link --invitation %q)"\n' "$server_bin" "$DIR/invitation.json"
        if [ "$NO_TUNE" -eq 1 ]; then
            printf '[dry-run] kernel network tuning: skipped (--no-tune)\n'
        else
            printf '[dry-run] kernel network tuning: auto on Linux root (/etc/sysctl.d/99-lantao-proxy.conf: BBR + 16 MiB UDP/TCP buffers)\n'
        fi
        if [ "$SYSTEMD" -eq 1 ]; then
            if [ "$IS_ROOT" -ne 1 ]; then
                printf '[dry-run] warning: installing /etc/systemd/system requires root permissions.\n'
            fi
            if ! command -v systemctl >/dev/null 2>&1; then
                printf '[dry-run] warning: systemctl is unavailable; service activation cannot be verified.\n'
            fi
            printf '[dry-run] write %s to /etc/systemd/system/lantao-server.service (replace template paths with %s and %s)\n' "$SERVER_UNIT" "$abs_server_bin" "$abs_dir"
            printf '[dry-run] systemctl daemon-reload\n'
            printf '[dry-run] systemctl enable lantao-server.service\n'
            printf '[dry-run] systemctl restart lantao-server.service\n'
        elif [ "$RUN_NOW" -eq 1 ]; then
            printf '[dry-run] exec %q run --config %q\n' "$server_bin" "$DIR/server.toml"
        fi
        printf '[dry-run] Node link: <generated by lantao-server link after setup>\n'
        printf 'Client one-click command: ./scripts/connect-client.sh --link "<LINK>"\n'
        printf 'Client one-click (Windows): .\\scripts\\connect-client.ps1 -Link "<LINK>" -Background\n'
        if [ -n "$REPO" ]; then
            printf 'Client one-click (remote): curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/bootstrap.sh | bash -s -- client --repo %s --link "<LINK>"\n' "$REPO" "$REPO"
            if [ "$REPO" = "$DEFAULT_REPO" ]; then
                printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Link "<LINK>" -Background\n' "$REPO"
            else
                printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Repo "%s" -Link "<LINK>" -Background\n' "$REPO" "$REPO"
            fi
        fi
        printf 'Client CLI command: lantao-client connect "<LINK>"\n'
        printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$port_number"
        printf 'Start command: "%s" run --config "%s"\n' "$server_bin" "$DIR/server.toml"
        return 0
    fi

    if [ "$SKIP_BUILD" -eq 0 ]; then
        if [ "${#install_extra[@]}" -gt 0 ]; then
            "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" "${install_extra[@]}" || return 1
        else
            "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" || return 1
        fi
    fi

    if [ "$SKIP_BUILD" -eq 1 ]; then
        if [ ! -x "$server_bin" ]; then
            local candidate
            server_bin=""
            for candidate in "$REPO_ROOT/target/release/lantao-server" "$(command -v lantao-server || true)"; do
                if [ -n "$candidate" ] && validate_binary "$candidate" lantao-server "$VERSION"; then
                    server_bin="$candidate"
                    break
                fi
            done
        fi
        if [ -z "$server_bin" ] || ! validate_binary "$server_bin" lantao-server "$VERSION"; then
            printf 'note: no working server satisfies the requested version; downloading a replacement\n' >&2
            if [ -z "$REPO" ] && [ -z "$RELEASE_URL" ]; then
                install_extra+=(--repo "$DEFAULT_REPO")
            fi
            "$SCRIPT_DIR/install.sh" --mode server --prefix "$PREFIX" "${install_extra[@]}" || return 1
            server_bin="$BIN_DIR/lantao-server"
        fi
    fi
    validate_binary "$server_bin" lantao-server "$VERSION" || return 1

    if [ "$preserve_existing" -eq 1 ]; then
        printf 'Existing configuration found at %s; preserving existing config and credentials (pass --force to overwrite).\n' "$DIR/server.toml"
    else
        local -a setup_args
        setup_args=("setup" "--dir" "$DIR" "--server-name" "$server_name" "--advertise" "$advertise" "--port" "$port_number")
        [ -n "$NODE_NAME" ] && setup_args+=("--node-name=$NODE_NAME")
        [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || setup_args+=("--quic-window-profile" "$QUIC_WINDOW_PROFILE")
        [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ] && setup_args+=("--allow-private-targets")
        [ -n "$FALLBACK_ADDR" ] && setup_args+=("--fallback-addr" "$FALLBACK_ADDR")
        [ "$DISABLE_QUIC" -eq 1 ] && setup_args+=("--disable-quic")
        [ "$FORCE" -eq 1 ] && setup_args+=("--force")
        "$server_bin" "${setup_args[@]}" || return 1
    fi

    link=""
    if [ -f "$DIR/invitation.json" ]; then
        link="$("$server_bin" link --invitation "$DIR/invitation.json")" || return 1
        if [[ "$link" != lantao://* && "$link" != otter://* ]]; then
            printf 'error: lantao-server link returned an invalid node link\n' >&2
            return 1
        fi
        if [[ "$link" == *$'\n'* ]]; then
            printf 'error: lantao-server link returned more than one line\n' >&2
            return 1
        fi
    elif [ "$preserve_existing" -eq 0 ]; then
        printf 'error: invitation file was not found: %s/invitation.json\n' "$DIR" >&2
        return 1
    fi

    if [ "$NO_TUNE" -eq 0 ]; then
        tune_linux_network 0 || true
    fi

    if [ "$SYSTEMD" -eq 1 ]; then
        local resolved_bin resolved_dir
        resolved_bin="$(abs_path "$server_bin")"
        resolved_dir="$(abs_path "$DIR")"
        install_systemd_unit_from_template "$resolved_bin" "$resolved_dir" || return 1
    fi

    if [ -f "$DIR/server.toml" ]; then
        fw_proto="$(get_firewall_proto "$DIR/server.toml")"
    fi

    if [ -n "$link" ]; then
        quoted_link="$(shell_quote "$link")"
        printf 'Node link: %s\n' "$link"
        printf 'Client one-click command: ./scripts/connect-client.sh --link %s\n' "$quoted_link"
        printf 'Client one-click (Windows): .\\scripts\\connect-client.ps1 -Link "%s" -Background\n' "$link"
        if [ -n "$REPO" ]; then
            printf 'Client one-click (remote): curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/bootstrap.sh | bash -s -- client --repo %s --link %s\n' "$REPO" "$REPO" "$quoted_link"
            if [ "$REPO" = "$DEFAULT_REPO" ]; then
                printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Link "%s" -Background\n' "$REPO" "$link"
            else
                printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Repo "%s" -Link "%s" -Background\n' "$REPO" "$REPO" "$link"
            fi
        fi
        printf 'Client CLI command: lantao-client connect %s\n' "$quoted_link"
    else
        printf 'Notice: %s was not found; skipping node link output.\n' "$DIR/invitation.json"
    fi
    printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$port_number"
    printf 'Start command: "%s" run --config "%s"\n' "$server_bin" "$DIR/server.toml"

    if [ "$RUN_NOW" -eq 1 ]; then
        exec "$server_bin" run --config "$DIR/server.toml"
    fi
}

MENU_FD=0
MENU_FD_OPENED=0

init_menu_input() {
    if [ -n "${LANTAO_MENU_TTY:-}" ]; then
        if [ "$LANTAO_MENU_TTY" = "/dev/stdin" ] || [ "$LANTAO_MENU_TTY" = "-" ]; then
            MENU_FD=0
            return 0
        fi
        if ( : <"$LANTAO_MENU_TTY" ) 2>/dev/null; then
            exec 3<"$LANTAO_MENU_TTY"
            MENU_FD=3
            MENU_FD_OPENED=1
            return 0
        fi
        error "failed to open LANTAO_MENU_TTY=$LANTAO_MENU_TTY"
    fi
    if [ -t 0 ]; then
        MENU_FD=0
        return 0
    fi
    if [ -z "${BASH_SOURCE[0]:-}" ] || [ ! -f "${BASH_SOURCE[0]}" ]; then
        if ( : </dev/tty ) 2>/dev/null; then
            exec 3</dev/tty
            MENU_FD=3
            MENU_FD_OPENED=1
            return 0
        fi
        error "no interactive TTY (/dev/tty) available; run in an interactive terminal or set LANTAO_MENU_TTY=/dev/stdin"
    fi
    MENU_FD=0
    return 0
}

menu_read() {
    local prompt="$1"
    local __var_name="$2"
    local input=""
    printf '%s' "$prompt"
    if ! IFS= read -r -u "$MENU_FD" input; then
        return 1
    fi
    input="${input%$'\r'}"
    printf -v "$__var_name" '%s' "$input"
    return 0
}

menu_action_install() {
    local abs_dir cur_port default_port input_port input_adv input_sni input_quic input_fb input_force
    local detected_hint=""
    abs_dir="$(abs_path "$DIR")"

    default_port="$PORT"
    if [ -f "$abs_dir/server.toml" ]; then
        cur_port="$(extract_port_from_addr "$(read_toml_string "$abs_dir/server.toml" listen_tcp)")"
        [ -n "$cur_port" ] && default_port="$cur_port"
    fi

    printf '\n--- 安装 / 部署 Lantao 服务端 ---\n'
    while true; do
        menu_read "监听端口 [默认 ${default_port}]: " input_port || return 0
        [ -n "$input_port" ] || input_port="$default_port"
        if validate_port "$input_port" >/dev/null; then
            break
        fi
        printf '无效端口，请输入 1-65535 之间的整数。\n'
    done

    local default_adv=""
    if [ -n "$ADVERTISE" ]; then
        if [[ "$ADVERTISE" =~ ^(\[[^]]+\]):[0-9]+$ ]]; then
            default_adv="${BASH_REMATCH[1]}"
        elif [[ "$ADVERTISE" != *:*:* ]] && [[ "$ADVERTISE" =~ ^([^:]+):[0-9]+$ ]]; then
            default_adv="${BASH_REMATCH[1]}"
        else
            default_adv="$ADVERTISE"
        fi
    elif [ -f "$abs_dir/invitation.json" ]; then
        local old_srv
        old_srv="$(read_json_string "$abs_dir/invitation.json" server)"
        if [[ "$old_srv" =~ ^(\[[^]]+\]):[0-9]+$ ]]; then
            default_adv="${BASH_REMATCH[1]}"
        elif [ -n "$old_srv" ]; then
            default_adv="${old_srv%:*}"
        fi
    fi
    if [ -n "$default_adv" ]; then
        detected_hint=" [默认 ${default_adv}]"
    elif [ -n "$CACHED_PUBLIC_IPV4" ]; then
        detected_hint=" [自动检测: ${CACHED_PUBLIC_IPV4}]"
    elif [ -n "$CACHED_PUBLIC_IPV6" ]; then
        detected_hint=" [自动检测: [${CACHED_PUBLIC_IPV6}]]"
    else
        detected_hint=" [直接回车自动检测公网 IP]"
    fi
    menu_read "公网 IP 或域名${detected_hint}: " input_adv || return 0
    [ -n "$input_adv" ] || input_adv="$default_adv"

    menu_read "自定义 TLS SNI / 证书域名 [直接回车使用裸 IP]: " input_sni || return 0
    local input_name input_profile
    menu_read "节点名称 (Node Name，如 香港-01 / US-West，留空默认使用 SNI/IP): " input_name || return 0
    while true; do
        menu_read "QUIC 窗口配置 [1=默认 8M/32M/16M (推荐/通用), 2=高配 16M/64M/32M，直接回车默认]: " input_profile || return 0
        case "$input_profile" in
            ""|1) input_profile="default"; break ;;
            2) input_profile="high"; break ;;
            *) printf '请输入 1 或 2。\n' ;;
        esac
    done
    menu_read "是否启用 QUIC (UDP) 传输? [Y/n]: " input_quic || return 0
    menu_read "可选伪装回落地址 fallback_addr (如 127.0.0.1:8080，留空跳过): " input_fb || return 0

    local use_force="$FORCE"
    if [ -f "$abs_dir/server.toml" ] && [ "$use_force" -eq 0 ]; then
        menu_read "检测到已有配置 ($abs_dir/server.toml)，是否覆盖并重新生成密钥? [y/N]: " input_force || return 0
        case "$input_force" in
            y|Y|yes|YES) use_force=1 ;;
            *) use_force=0 ;;
        esac
    fi

    local saved_port="$PORT" saved_adv="$ADVERTISE" saved_sni="$SERVER_NAME" saved_sni_exp="$SERVER_NAME_EXPLICIT"
    local saved_quic="$DISABLE_QUIC" saved_fb="$FALLBACK_ADDR" saved_force="$FORCE" saved_sys="$SYSTEMD" saved_run="$RUN_NOW"

    local saved_name="$NODE_NAME" saved_profile="$QUIC_WINDOW_PROFILE" saved_profile_explicit="$QUIC_WINDOW_PROFILE_EXPLICIT"
    NODE_NAME="$input_name"
    QUIC_WINDOW_PROFILE="$input_profile"
    QUIC_WINDOW_PROFILE_EXPLICIT=1
    PORT="$input_port"
    ADVERTISE="$input_adv"
    SERVER_NAME="$input_sni"
    if [ -n "$input_sni" ]; then SERVER_NAME_EXPLICIT=1; else SERVER_NAME_EXPLICIT=0; fi
    case "$input_quic" in
        n|N|no|NO) DISABLE_QUIC=1 ;;
        *) DISABLE_QUIC=0 ;;
    esac
    FALLBACK_ADDR="$input_fb"
    FORCE="$use_force"
    RUN_NOW=0
    if [ "$NO_SYSTEMD" -eq 0 ] && [ "$IS_ROOT" -eq 1 ] && systemd_available; then
        SYSTEMD=1
    fi

    local rc=0
    do_deploy || rc=$?

    NODE_NAME="$saved_name"
    QUIC_WINDOW_PROFILE="$saved_profile"
    QUIC_WINDOW_PROFILE_EXPLICIT="$saved_profile_explicit"
    PORT="$saved_port"
    ADVERTISE="$saved_adv"
    SERVER_NAME="$saved_sni"
    SERVER_NAME_EXPLICIT="$saved_sni_exp"
    DISABLE_QUIC="$saved_quic"
    FALLBACK_ADDR="$saved_fb"
    FORCE="$saved_force"
    SYSTEMD="$saved_sys"
    RUN_NOW="$saved_run"
    return "$rc"
}

menu_action_start_restart() {
    local abs_dir abs_bin
    abs_dir="$(abs_path "$DIR")"
    abs_bin="$(find_installed_server_bin || true)"
    printf '\n--- 启动 / 重启服务端 ---\n'
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] systemctl restart lantao-server.service\n'
        return 0
    fi
    if ! systemd_available; then
        printf '当前环境不支持 systemd (例如 macOS 或无 systemd 容器)。\n'
        if [ -n "$abs_bin" ] && [ -f "$abs_dir/server.toml" ]; then
            printf '请手动启动: "%s" run --config "%s/server.toml"\n' "$abs_bin" "$abs_dir"
        fi
        return 0
    fi
    if [ "$IS_ROOT" -ne 1 ]; then
        printf 'error: 管理 systemd 服务需要 root 权限 (请使用 sudo 运行)\n' >&2
        return 1
    fi
    if [ -z "$abs_bin" ] || ! validate_binary "$abs_bin" lantao-server "$VERSION"; then
        printf 'error: no working lantao-server found; install or upgrade it before restarting the service\n' >&2
        return 1
    fi
    if [ ! -f /etc/systemd/system/lantao-server.service ]; then
        if [ -n "$abs_bin" ] && [ -f "$abs_dir/server.toml" ]; then
            install_systemd_unit_from_template "$(abs_path "$abs_bin")" "$abs_dir" || return 1
        else
            printf '未找到 systemd 服务单元且服务端尚未安装配置，请先执行选项 1。\n'
            return 1
        fi
    else
        systemctl restart lantao-server.service || return 1
        printf '已启动/重启 lantao-server.service\n'
    fi
    printf '当前服务状态: %s\n' "$(get_service_status_text)"
}

menu_action_reset() {
    local abs_dir confirm server_toml invitation_json
    abs_dir="$(abs_path "$DIR")"
    server_toml="$abs_dir/server.toml"
    invitation_json="$abs_dir/invitation.json"
    printf '\n--- 重置节点密钥与配置 ---\n'
    printf '警告: 此操作将重新生成 Bearer Token 与 TLS 证书，现有客户端必须使用新链接重新导入！\n'
    menu_read "确认重置节点密钥与配置? [y/N]: " confirm || return 0
    case "$confirm" in
        y|Y|yes|YES) ;;
        *) printf '已取消重置。\n'; return 0 ;;
    esac

    local cur_tcp cur_port cur_inv_srv cur_sni cur_quic cur_fb cur_priv
    cur_tcp="$(read_toml_string "$server_toml" listen_tcp)"
    cur_port="$(extract_port_from_addr "$cur_tcp")"
    cur_inv_srv="$(read_json_string "$invitation_json" server)"
    cur_sni="$(read_json_string "$invitation_json" server_name)"
    cur_quic="$(read_toml_bool "$server_toml" enable_quic true)"
    cur_fb="$(read_toml_string "$server_toml" fallback_addr)"
    cur_priv="$(read_toml_bool "$server_toml" allow_private_targets false)"

    local saved_port="$PORT" saved_adv="$ADVERTISE" saved_sni="$SERVER_NAME" saved_sni_exp="$SERVER_NAME_EXPLICIT"
    local saved_quic="$DISABLE_QUIC" saved_fb="$FALLBACK_ADDR" saved_priv="$ALLOW_PRIVATE_TARGETS"
    local saved_force="$FORCE" saved_skip="$SKIP_BUILD" saved_sys="$SYSTEMD" saved_run="$RUN_NOW"
    local saved_name="$NODE_NAME" saved_profile="$QUIC_WINDOW_PROFILE" saved_profile_explicit="$QUIC_WINDOW_PROFILE_EXPLICIT"

    NODE_NAME="$(read_json_string "$invitation_json" name)"
    QUIC_WINDOW_PROFILE="default"
    if [ "$(quic_windows_text "$server_toml")" = "16M / 64M / 32M" ]; then
        QUIC_WINDOW_PROFILE="high"
    fi
    QUIC_WINDOW_PROFILE_EXPLICIT=1
    [ -n "$cur_port" ] && PORT="$cur_port"
    [ -n "$cur_inv_srv" ] && ADVERTISE="$cur_inv_srv"
    if [ -n "$cur_sni" ]; then
        SERVER_NAME="$cur_sni"
        SERVER_NAME_EXPLICIT=1
    fi
    if [ "$cur_quic" = "false" ]; then DISABLE_QUIC=1; else DISABLE_QUIC=0; fi
    [ -n "$cur_fb" ] && FALLBACK_ADDR="$cur_fb"
    if [ "$cur_priv" = "true" ]; then ALLOW_PRIVATE_TARGETS=1; else ALLOW_PRIVATE_TARGETS=0; fi
    FORCE=1
    SKIP_BUILD=1
    RUN_NOW=0
    if [ "$NO_SYSTEMD" -eq 0 ] && [ "$IS_ROOT" -eq 1 ] && systemd_available && [ -f /etc/systemd/system/lantao-server.service ]; then
        SYSTEMD=1
    fi

    local rc=0
    do_deploy || rc=$?

    PORT="$saved_port"
    ADVERTISE="$saved_adv"
    SERVER_NAME="$saved_sni"
    SERVER_NAME_EXPLICIT="$saved_sni_exp"
    DISABLE_QUIC="$saved_quic"
    FALLBACK_ADDR="$saved_fb"
    ALLOW_PRIVATE_TARGETS="$saved_priv"
    FORCE="$saved_force"
    SKIP_BUILD="$saved_skip"
    SYSTEMD="$saved_sys"
    RUN_NOW="$saved_run"
    NODE_NAME="$saved_name"
    QUIC_WINDOW_PROFILE="$saved_profile"
    QUIC_WINDOW_PROFILE_EXPLICIT="$saved_profile_explicit"
    return "$rc"
}

run_server_menu() {
    init_menu_input
    local choice=""
    local abs_dir
    while true; do
        abs_dir="$(abs_path "$DIR")"
        printf '\n'
        show_server_status 1
        cat <<'EOF'
  1. 安装 / 部署服务端
  2. 查看节点链接与客户端命令
  3. 修改监听端口
  4. 启动 / 重启服务端
  5. 停止服务端
  6. 查看服务状态与日志
  7. 更新服务端版本
  8. 重置节点密钥与配置
  9. 卸载服务端
  10. 优化内核网络 (开启 BBR 与大 UDP 缓冲)
  11. 设置/修改节点名称 (Set node name)
  0. 退出
================================================================
EOF
        if ! menu_read "请选择操作 [0-11]: " choice; then
            printf '\n'
            return 0
        fi
        choice="${choice//[[:space:]]/}"
        [ -n "$choice" ] || continue

        case "$choice" in
            1) menu_action_install || true; menu_pause ;;
            2) print_node_link_and_commands "$abs_dir" "" 1 || true; menu_pause ;;
            3) menu_action_change_port || true; menu_pause ;;
            4) menu_action_start_restart || true; menu_pause ;;
            5) menu_action_stop || true; menu_pause ;;
            6) menu_action_logs || true; menu_pause ;;
            7) menu_action_upgrade || true; menu_pause ;;
            8) menu_action_reset || true; menu_pause ;;
            9) menu_action_uninstall || true; menu_pause ;;
            10) menu_action_tune_network || true; menu_pause ;;
            11) menu_action_set_name || true; menu_pause ;;
            0|q|Q|exit) printf '再见！\n'; return 0 ;;
            *) printf '无效选项 "%s"，请输入 0-11。\n' "$choice" ;;
        esac
    done
}

case "$ACTION" in
    menu)
        run_server_menu
        exit $?
        ;;
    status)
        show_server_status 0
        exit 0
        ;;
    set-name)
        do_set_name "$SET_NAME" || exit 1
        exit 0
        ;;
    change-port)
        do_change_port "$CHANGE_PORT" || exit 1
        exit 0
        ;;
    tune-network)
        tune_linux_network 1 || exit 1
        exit 0
        ;;
    uninstall)
        do_uninstall "$PURGE" "$ASSUME_YES" || exit 1
        exit 0
        ;;
    *)
        do_deploy || exit 1
        exit 0
        ;;
esac
