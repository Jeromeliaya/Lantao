#!/usr/bin/env bash
set -euo pipefail

# Standalone one-click installer, interactive server management menu, bare-IP/domain
# server deployer, and client connector.
# Works both inside a local git checkout and via:
#   curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh | sudo bash -s -- server --port 443
#   curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh | bash -s -- client --repo Jeromeliaya/Lantao --link 'lantao://...'
# Windows PowerShell client one-click:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Link 'lantao://...' -Background

DEFAULT_REPO="Jeromeliaya/Lantao"
REPO="${LANTAO_REPO:-}"
VERSION="${LANTAO_VERSION:-latest}"
RELEASE_URL="${LANTAO_RELEASE_URL:-}"
OFFLINE="${LANTAO_OFFLINE:-0}"
INSTALL_RUST=0
DRY_RUN=0

# >>> BEGIN shared server-common (generated from scripts/lib/server-common.sh by scripts/sync-shared-scripts.py; do not edit) >>>
# Shared server deployment and management helpers for Lantao install scripts.
# Canonical source for scripts/deploy-server.sh and the embedded copy in
# scripts/bootstrap.sh (bootstrap must stay runnable as a standalone script).
# Run scripts/sync-shared-scripts.py --update after editing this file.

error() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'warning: %s\n' "$1" >&2
}

shell_quote() {
    local value="$1" escaped_quote="'\\''"
    value="${value//\'/$escaped_quote}"
    printf "'%s'" "$value"
}

abs_path() {
    local target="$1"
    [ -n "$target" ] || return 1
    if [ -d "$target" ]; then
        (cd "$target" && pwd -L)
        return 0
    fi
    local base dir resolved_dir
    base="$(basename "$target")"
    dir="$(dirname "$target")"
    if [ -d "$dir" ]; then
        resolved_dir="$(cd "$dir" && pwd -L)"
        if [ "$base" = "." ]; then
            printf '%s' "$resolved_dir"
        elif [ "$base" = ".." ]; then
            (cd "$resolved_dir/.." && pwd -L)
        elif [ "$resolved_dir" = "/" ]; then
            printf '/%s' "$base"
        else
            printf '%s/%s' "$resolved_dir" "$base"
        fi
    elif [[ "$target" == /* ]]; then
        printf '%s' "$target"
    else
        printf '%s/%s' "$(pwd -L)" "${target#./}"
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
    [[ "$value" == *:*:* && "$value" =~ ^[0-9A-Fa-f:.]+$ ]]
}

is_ip_literal() {
    local value="$1"
    if is_ipv4 "$value"; then
        return 0
    fi
    is_ipv6 "$value"
}

extract_port_from_addr() {
    local addr="$1"
    if [[ "$addr" =~ ^\[[^]]+\]:([0-9]+)$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    elif [[ "$addr" != *:*:* ]] && [[ "$addr" =~ :([0-9]+)$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

replace_addr_port() {
    local addr="$1" new_port="$2"
    if [[ "$addr" =~ ^(\[[^]]+\]):[0-9]+$ ]]; then
        printf '%s:%s' "${BASH_REMATCH[1]}" "$new_port"
    elif [[ "$addr" =~ ^(\[[^]]+\])$ ]]; then
        printf '%s:%s' "${BASH_REMATCH[1]}" "$new_port"
    elif [[ "$addr" =~ ^([^:]+):[0-9]+$ ]]; then
        printf '%s:%s' "${BASH_REMATCH[1]}" "$new_port"
    elif is_ipv6 "$addr"; then
        printf '[%s]:%s' "$addr" "$new_port"
    else
        printf '%s:%s' "$addr" "$new_port"
    fi
}

read_toml_string() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    awk -v key="$key" -v sq="'" '
        /^[[:space:]]*\[/ { exit }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (index(line, key) == 1) {
                rest = substr(line, length(key) + 1)
                if (rest ~ /^[[:space:]]*=/) {
                    sub(/^[[:space:]]*=[[:space:]]*/, "", rest)
                    q = substr(rest, 1, 1)
                    if (q == "\"" || q == sq) {
                        rest = substr(rest, 2)
                        endq = index(rest, q)
                        if (endq > 0) {
                            print substr(rest, 1, endq - 1)
                            exit
                        }
                    }
                }
            }
        }
    ' "$file"
}

read_toml_bool() {
    local file="$1" key="$2" default_val="${3:-}"
    local val=""
    if [ -f "$file" ]; then
        val="$(awk -v key="$key" '
            /^[[:space:]]*\[/ { exit }
            {
                line = $0
                sub(/^[[:space:]]+/, "", line)
                if (index(line, key) == 1) {
                    rest = substr(line, length(key) + 1)
                    if (rest ~ /^[[:space:]]*=/) {
                        sub(/^[[:space:]]*=[[:space:]]*/, "", rest)
                        sub(/[[:space:]#].*$/, "", rest)
                        if (rest == "true" || rest == "false") {
                            print rest
                            exit
                        }
                    }
                }
            }
        ' "$file")"
    fi
    if [ -n "$val" ]; then
        printf '%s' "$val"
    else
        printf '%s' "$default_val"
    fi
}

read_json_string() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json, sys; value = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2]); print(value if isinstance(value, str) else "")' "$file" "$key" 2>/dev/null || true
        return 0
    fi
    awk -v key="$key" '
        {
            pat = "\"" key "\"[[:space:]]*:[[:space:]]*\"[^\"]*\""
            if (match($0, pat)) {
                matched = substr($0, RSTART, RLENGTH)
                colon = index(matched, ":")
                after = substr(matched, colon + 1)
                q1 = index(after, "\"")
                val = substr(after, q1 + 1)
                sub(/"$/, "", val)
                print val
                exit
            }
        }
    ' "$file"
}

detect_public_ipv4() {
    local fast="${1:-0}"
    local candidate url
    [ "$OFFLINE" -eq 0 ] && [ "$DRY_RUN" -eq 0 ] || return 1
    if command -v curl >/dev/null 2>&1; then
        local -a urls
        if [ "$fast" -eq 1 ]; then
            urls=("https://api.ipify.org" "https://ifconfig.me/ip")
        else
            urls=("https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com")
        fi
        for url in "${urls[@]}"; do
            candidate="$(curl -4fsSL --connect-timeout 2 --max-time 3 "$url" 2>/dev/null || true)"
            candidate="${candidate//[[:space:]]/}"
            if is_ipv4 "$candidate"; then
                printf '%s' "$candidate"
                return 0
            fi
        done
    fi
    if [ "$fast" -eq 0 ] && command -v dig >/dev/null 2>&1; then
        candidate="$(dig +time=2 +tries=1 +short myip.opendns.com @resolver1.opendns.com 2>/dev/null || true)"
        while IFS= read -r url; do
            url="${url//[[:space:]]/}"
            if is_ipv4 "$url"; then
                printf '%s' "$url"
                return 0
            fi
        done <<< "$candidate"
    fi
    return 1
}

detect_public_ipv6() {
    local candidate url
    [ "$OFFLINE" -eq 0 ] && [ "$DRY_RUN" -eq 0 ] || return 1
    if command -v curl >/dev/null 2>&1; then
        for url in https://api6.ipify.org https://ifconfig.me/ip; do
            candidate="$(curl -6fsSL --connect-timeout 2 --max-time 2 "$url" 2>/dev/null || true)"
            candidate="${candidate//[[:space:]]/}"
            if is_ipv6 "$candidate"; then
                printf '%s' "$candidate"
                return 0
            fi
        done
    fi
    return 1
}

detect_public_ip() {
    local ip4 ip6
    ip4="$(detect_public_ipv4 0 || true)"
    if [ -n "$ip4" ]; then
        printf '%s' "$ip4"
        return 0
    fi
    ip6="$(detect_public_ipv6 || true)"
    if [ -n "$ip6" ]; then
        printf '[%s]' "$ip6"
        return 0
    fi
    return 1
}

find_installed_server_bin() {
    local target_bin="$BIN_DIR/lantao-server"
    if [ -x "$target_bin" ]; then
        printf '%s' "$target_bin"
        return 0
    fi
    if [ "$PREFIX_EXPLICIT" -eq 0 ]; then
        local from_path
        from_path="$(command -v lantao-server || true)"
        if [ -n "$from_path" ] && [ -x "$from_path" ]; then
            printf '%s' "$from_path"
            return 0
        fi
    fi
    return 1
}

systemd_available() {
    [ "$(uname -s)" = "Linux" ] && command -v systemctl >/dev/null 2>&1
}

systemd_unit_matches_config() {
    local abs_dir="$1"
    local unit_file="/etc/systemd/system/lantao-server.service"
    [ -f "$unit_file" ] || return 1
    grep -Fq -- "$abs_dir/server.toml" "$unit_file" 2>/dev/null
}

systemd_unit_matches_instance() {
    local abs_dir="$1"
    local abs_bin="$2"
    local unit_file="/etc/systemd/system/lantao-server.service"
    [ -f "$unit_file" ] || return 1
    if grep -Fq -- "$abs_dir/server.toml" "$unit_file" 2>/dev/null; then
        return 0
    fi
    if [ -n "$abs_bin" ] && grep -Fq -- "$abs_bin" "$unit_file" 2>/dev/null; then
        return 0
    fi
    return 1
}

get_service_status_text() {
    local unit_file="/etc/systemd/system/lantao-server.service"
    if ! systemd_available; then
        printf 'unavailable (non-systemd)'
        return 0
    fi
    local state pid
    state="$(systemctl is-active lantao-server.service 2>/dev/null || true)"
    case "$state" in
        active)
            pid="$(systemctl show -p MainPID --value lantao-server.service 2>/dev/null || true)"
            if [ -n "$pid" ] && [ "$pid" != "0" ]; then
                printf 'active (PID: %s)' "$pid"
            else
                printf 'active'
            fi
            ;;
        failed|activating|deactivating|reloading)
            printf '%s' "$state"
            ;;
        inactive)
            if [ -f "$unit_file" ]; then
                printf 'inactive'
            else
                printf 'not installed'
            fi
            ;;
        *)
            if [ -f "$unit_file" ]; then
                printf 'inactive (systemd unavailable)'
            else
                printf 'not installed'
            fi
            ;;
    esac
}

get_firewall_proto() {
    local server_toml="$1"
    local enable_quic listen_quic
    enable_quic="$(read_toml_bool "$server_toml" enable_quic true)"
    listen_quic="$(read_toml_string "$server_toml" listen_quic)"
    if [ "$enable_quic" = "true" ] && [ -n "$listen_quic" ]; then
        printf 'TCP/UDP'
    else
        printf 'TCP'
    fi
}

find_sbin_cmd() {
    local cmd="$1"
    if command -v "$cmd" >/dev/null 2>&1; then
        command -v "$cmd"
        return 0
    fi
    if [ -x "/usr/sbin/$cmd" ]; then
        printf '/usr/sbin/%s' "$cmd"
        return 0
    fi
    if [ -x "/sbin/$cmd" ]; then
        printf '/sbin/%s' "$cmd"
        return 0
    fi
    return 1
}

format_bytes_human() {
    local bytes="$1"
    if ! [[ "$bytes" =~ ^[0-9]+$ ]]; then
        printf '%s' "${bytes:-unknown}"
        return 0
    fi
    if [ "$bytes" -ge 1048576 ]; then
        if [ "$((bytes % 1048576))" -eq 0 ]; then
            printf '%d MiB (%s)' "$((bytes / 1048576))" "$bytes"
        else
            awk -v b="$bytes" 'BEGIN { printf "%.1f MiB (%s)", b / 1048576, b }'
        fi
    elif [ "$bytes" -ge 1024 ]; then
        printf '%d KiB (%s)' "$((bytes / 1024))" "$bytes"
    else
        printf '%s B' "$bytes"
    fi
}

get_kernel_network_status_text() {
    if [ "$(uname -s)" != "Linux" ]; then
        printf 'N/A (non-Linux)'
        return 0
    fi
    local cc="" rmem="" sysctl_bin=""
    sysctl_bin="$(find_sbin_cmd sysctl || true)"
    if [ -r /proc/sys/net/ipv4/tcp_congestion_control ]; then
        cc="$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true)"
    elif [ -n "$sysctl_bin" ]; then
        cc="$("$sysctl_bin" -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
    fi
    cc="${cc//[[:space:]]/}"
    [ -n "$cc" ] || cc="unknown"

    if [ -r /proc/sys/net/core/rmem_max ]; then
        rmem="$(cat /proc/sys/net/core/rmem_max 2>/dev/null || true)"
    elif [ -n "$sysctl_bin" ]; then
        rmem="$("$sysctl_bin" -n net.core.rmem_max 2>/dev/null || true)"
    fi
    rmem="${rmem//[[:space:]]/}"
    if [ -n "$rmem" ]; then
        rmem="$(format_bytes_human "$rmem")"
    else
        rmem="unknown"
    fi
    printf 'TCP=%s | rmem_max=%s' "$cc" "$rmem"
}

tune_linux_network() {
    local explicit="${1:-0}"
    local conf_file="/etc/sysctl.d/99-lantao-proxy.conf"
    local os_name sysctl_bin modprobe_bin
    os_name="$(uname -s)"

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "$os_name" != "Linux" ]; then
            printf '[dry-run] note: kernel network tuning only applies on Linux (current OS: %s)\n' "$os_name"
        elif [ "$IS_ROOT" -ne 1 ]; then
            printf '[dry-run] note: kernel network tuning requires root privileges on Linux\n'
        fi
        printf '[dry-run] write %s:\n' "$conf_file"
        printf '[dry-run]   net.core.rmem_max = 16777216\n'
        printf '[dry-run]   net.core.wmem_max = 16777216\n'
        printf '[dry-run]   net.core.rmem_default = 2097152\n'
        printf '[dry-run]   net.core.wmem_default = 2097152\n'
        printf '[dry-run]   net.core.default_qdisc = fq\n'
        printf '[dry-run]   net.ipv4.tcp_congestion_control = bbr\n'
        printf '[dry-run]   net.ipv4.tcp_rmem = 4096 87380 16777216\n'
        printf '[dry-run]   net.ipv4.tcp_wmem = 4096 65536 16777216\n'
        printf '[dry-run] sysctl -p %s\n' "$conf_file"
        return 0
    fi

    if [ "$os_name" != "Linux" ]; then
        if [ "$explicit" -eq 1 ]; then
            printf '当前系统为 %s，Linux 内核网络优化 (BBR + 16 MiB UDP/TCP 缓冲) 仅适用于 Linux。\n' "$os_name"
        fi
        return 0
    fi

    if [ "$IS_ROOT" -ne 1 ]; then
        if [ "$explicit" -eq 1 ]; then
            warn "Linux kernel network tuning requires root privileges (rerun with sudo)"
        fi
        return 0
    fi

    sysctl_bin="$(find_sbin_cmd sysctl || true)"
    if [ -z "$sysctl_bin" ]; then
        warn "sysctl command not found; skipping Linux kernel network tuning"
        return 0
    fi

    modprobe_bin="$(find_sbin_cmd modprobe || true)"
    if [ -n "$modprobe_bin" ]; then
        "$modprobe_bin" tcp_bbr >/dev/null 2>&1 || true
    fi

    local conf_dir="/etc/sysctl.d"
    if ! mkdir -p "$conf_dir" 2>/dev/null; then
        warn "could not create $conf_dir (read-only filesystem?); skipping kernel network tuning"
        return 0
    fi

    local tmp_conf=""
    tmp_conf="$(mktemp "$conf_dir/.99-lantao-proxy.conf.XXXXXX" 2>/dev/null || true)"
    if [ -z "$tmp_conf" ]; then
        warn "could not write $conf_file (read-only filesystem?); skipping kernel network tuning"
        return 0
    fi

    if ! cat > "$tmp_conf" <<'EOF'
# Lantao high-BDP QUIC/UDP & TCP BBR kernel network tuning
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
EOF
    then
        rm -f "$tmp_conf" 2>/dev/null || true
        warn "failed to populate $conf_file; skipping kernel network tuning"
        return 0
    fi

    chmod 0644 "$tmp_conf" 2>/dev/null || true
    if ! mv -f "$tmp_conf" "$conf_file" 2>/dev/null; then
        rm -f "$tmp_conf" 2>/dev/null || true
        warn "failed to install $conf_file; skipping kernel network tuning"
        return 0
    fi

    local sysctl_out=""
    if sysctl_out="$("$sysctl_bin" -p "$conf_file" 2>&1)"; then
        printf '已应用 Linux 内核网络优化 (%s): %s\n' "$conf_file" "$(get_kernel_network_status_text)"
    else
        # Fallback: try individual keys in case kernel lacks tcp_bbr/fq or /proc/sys is partially read-only.
        "$sysctl_bin" -w "net.core.rmem_max=16777216" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.core.wmem_max=16777216" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.core.rmem_default=2097152" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.core.wmem_default=2097152" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.core.default_qdisc=fq" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.ipv4.tcp_congestion_control=bbr" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.ipv4.tcp_rmem=4096 87380 16777216" >/dev/null 2>&1 || true
        "$sysctl_bin" -w "net.ipv4.tcp_wmem=4096 65536 16777216" >/dev/null 2>&1 || true
        warn "sysctl -p $conf_file reported partial/restricted kernel support (missing tcp_bbr or read-only /proc/sys); continuing safely"
        if [ -n "$sysctl_out" ] && [ "$explicit" -eq 1 ]; then
            printf '%s\n' "$sysctl_out" >&2
        fi
        printf '当前内核网络状态 (Kernel): %s\n' "$(get_kernel_network_status_text)"
    fi

    if [ "$explicit" -eq 1 ] && systemd_available && systemctl is-active --quiet lantao-server.service 2>/dev/null; then
        printf '提示: 检测到 lantao-server.service 正在运行，建议重启服务 (systemctl restart lantao-server.service 或菜单选项 4) 使新的 UDP 缓冲区立即生效。\n'
    fi
    return 0
}

do_set_name() {
    local node_name="$1" abs_dir invitation_json server_bin link
    abs_dir="$(abs_path "$DIR")"
    invitation_json="$abs_dir/invitation.json"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] action: set-name -> %s\n' "${node_name:-<SNI>}"
        printf '[dry-run] update only %s (preserve credentials; no restart)\n' "$invitation_json"
        return 0
    fi
    [ -f "$invitation_json" ] || { printf 'error: invitation file not found: %s\n' "$invitation_json" >&2; return 1; }
    server_bin="$(find_any_server_bin || true)"
    if [ -n "$server_bin" ] && "$server_bin" set-name --help >/dev/null 2>&1; then
        if [ -n "$node_name" ]; then
            link="$("$server_bin" set-name --invitation "$invitation_json" --name="$node_name")" || return 1
        else
            link="$("$server_bin" set-name --invitation "$invitation_json" --clear)" || return 1
        fi
    else
        command -v python3 >/dev/null 2>&1 || { printf 'error: renaming with an older lantao-server requires python3; install python3 or update lantao-server\n' >&2; return 1; }
        link="$(python3 - "$invitation_json" "$node_name" <<'PYNAME'
import base64
import json
import os
import sys
import tempfile

path, name = sys.argv[1], sys.argv[2].strip()
with open(path, encoding="utf-8") as file:
    invitation = json.load(file)
for key in ("server", "server_name", "token", "certificate"):
    if not isinstance(invitation.get(key), str) or not invitation[key].strip():
        raise ValueError("invalid invitation field: " + key)
certificate = invitation["certificate"]
der = base64.b64decode(certificate + "=" * (-len(certificate) % 4), validate=True)
if len(der) < 2 or der[0] != 0x30:
    raise ValueError("invitation certificate must be a DER SEQUENCE")
if "enable_quic" in invitation and not isinstance(invitation["enable_quic"], bool):
    raise ValueError("enable_quic must be a boolean")
if name:
    invitation["name"] = name
else:
    invitation.pop("name", None)
payload = base64.urlsafe_b64encode(json.dumps(invitation, ensure_ascii=False, separators=(",", ":")).encode()).decode().rstrip("=")
fragment = ""
for char in name or invitation["server_name"]:
    if char in "#%" or char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159:
        fragment += "".join("%%%02X" % byte for byte in char.encode())
    else:
        fragment += char
fd, temporary = tempfile.mkstemp(prefix=".invitation-", suffix=".json", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        json.dump(invitation, file, ensure_ascii=False, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
print("lantao://" + payload + "#" + fragment)
PYNAME
)" || return 1
    fi
    printf 'Node link: %s\n' "$link"
}

quic_windows_text() {
    local file="$1"
    [ -r "$file" ] || return 0
    awk '
        BEGIN { stream = 8388608; receive = 33554432; send = 16777216 }
        /^[[:space:]]*\[/ { exit }
        {
            line = $0
            sub(/#.*/, "", line)
            gsub(/[[:space:]]/, "", line)
            split(line, pair, "=")
            gsub(/_/, "", pair[2])
            if (pair[2] !~ /^[0-9]+$/) next
            if (pair[1] == "quic_stream_receive_window_bytes") stream = pair[2]
            if (pair[1] == "quic_receive_window_bytes") receive = pair[2]
            if (pair[1] == "quic_send_window_bytes") send = pair[2]
        }
        END { printf "%gM / %gM / %gM", stream / 1048576, receive / 1048576, send / 1048576 }
    ' "$file"
}

show_server_status() {
    local use_cache="${1:-0}"
    local abs_dir installed_bin install_text bin_ver service_text kernel_net_text
    local pub_ipv4 pub_ipv6 inv_server inv_sni listen_tcp listen_quic
    local enable_tcp enable_quic fallback_addr transport_mode listen_text
    local config_status_note=""

    abs_dir="$(abs_path "$DIR")"
    installed_bin="$(find_installed_server_bin || true)"
    if [ -n "$installed_bin" ]; then
        bin_ver="$("$installed_bin" --version 2>/dev/null | head -n 1 || true)"
        if [ -n "$bin_ver" ]; then
            install_text="已安装 ($installed_bin, $bin_ver)"
        else
            install_text="已安装 ($installed_bin)"
        fi
    else
        install_text="未安装 (Not Installed)"
    fi

    service_text="$(get_service_status_text)"
    kernel_net_text="$(get_kernel_network_status_text)"

    if [ "$DRY_RUN" -eq 1 ]; then
        pub_ipv4="unavailable (dry-run)"
        pub_ipv6="unavailable (dry-run)"
    elif [ "$OFFLINE" -eq 1 ]; then
        pub_ipv4="unavailable (offline)"
        pub_ipv6="unavailable (offline)"
    elif [ "$use_cache" -eq 1 ] && [ "$CACHED_IP_DONE" -eq 1 ]; then
        pub_ipv4="${CACHED_PUBLIC_IPV4:-unavailable}"
        pub_ipv6="${CACHED_PUBLIC_IPV6:-unavailable}"
    else
        CACHED_PUBLIC_IPV4="$(detect_public_ipv4 1 || true)"
        CACHED_PUBLIC_IPV6="$(detect_public_ipv6 || true)"
        CACHED_IP_DONE=1
        pub_ipv4="${CACHED_PUBLIC_IPV4:-unavailable}"
        pub_ipv6="${CACHED_PUBLIC_IPV6:-unavailable}"
    fi

    local server_toml="$abs_dir/server.toml"
    local invitation_json="$abs_dir/invitation.json"
    inv_server="$(read_json_string "$invitation_json" server)"
    inv_sni="$(read_json_string "$invitation_json" server_name)"
    local node_name window_text
    node_name="$(read_json_string "$invitation_json" name)"
    [ -n "$node_name" ] || node_name="同 SNI (${inv_sni:-未配置})"
    window_text="$(quic_windows_text "$server_toml")"

    if [ -f "$server_toml" ]; then
        listen_tcp="$(read_toml_string "$server_toml" listen_tcp)"
        listen_quic="$(read_toml_string "$server_toml" listen_quic)"
        enable_tcp="$(read_toml_bool "$server_toml" enable_tcp true)"
        enable_quic="$(read_toml_bool "$server_toml" enable_quic true)"
        fallback_addr="$(read_toml_string "$server_toml" fallback_addr)"

        if [ "$enable_tcp" = "true" ] && [ "$enable_quic" = "true" ] && [ -n "$listen_quic" ]; then
            transport_mode="TCP/TLS + QUIC"
            listen_text="TCP ${listen_tcp:-none} | QUIC ${listen_quic}"
        elif [ "$enable_tcp" = "true" ]; then
            transport_mode="TCP/TLS only"
            listen_text="TCP ${listen_tcp:-none} | QUIC disabled"
        elif [ "$enable_quic" = "true" ] && [ -n "$listen_quic" ]; then
            transport_mode="QUIC only"
            listen_text="TCP disabled | QUIC ${listen_quic}"
        else
            transport_mode="disabled"
            listen_text="none"
        fi
    else
        config_status_note=" (未配置 / not configured)"
        transport_mode="未配置 (not configured)"
        listen_text="未配置 (not configured)"
        fallback_addr=""
    fi

    printf '================================================================\n'
    printf '  Lantao 服务端状态 / Server Status\n'
    printf '================================================================\n'
    printf '  安装状态 (Install)   : %s\n' "$install_text"
    printf '  服务状态 (Service)   : %s\n' "$service_text"
    printf '  配置目录 (Config)    : %s%s\n' "$abs_dir" "$config_status_note"
    printf '  公网 IPv4 (Public)   : %s\n' "$pub_ipv4"
    printf '  公网 IPv6 (Public)   : %s\n' "$pub_ipv6"
    printf '  节点地址 (Advertise) : %s\n' "${inv_server:-未配置 (not configured)}"
    printf '  TLS SNI (ServerName) : %s\n' "${inv_sni:-未配置 (not configured)}"
    printf '  节点名称 (Node Name) : %s\n' "$node_name"
    [ -z "$window_text" ] || printf '  QUIC 窗口 (Window)   : %s\n' "$window_text"
    printf '  监听端口 (Listen)    : %s\n' "$listen_text"
    printf '  传输模式 (Transport) : %s\n' "$transport_mode"
    printf '  回落地址 (Fallback)  : %s\n' "${fallback_addr:-未设置 (none)}"
    printf '  网络优化 (Kernel)    : %s\n' "$kernel_net_text"
    printf '================================================================\n'
}

do_change_port() {
    local raw_port="$1"
    local new_port
    new_port="$(validate_port "$raw_port" || true)"
    if [ -z "$new_port" ]; then
        printf 'error: port must be an integer from 1 through 65535 (got "%s")\n' "$raw_port" >&2
        return 1
    fi

    local abs_dir server_toml invitation_json
    abs_dir="$(abs_path "$DIR")"
    server_toml="$abs_dir/server.toml"
    invitation_json="$abs_dir/invitation.json"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] action: change-port -> %s\n' "$new_port"
        printf '[dry-run] dir: %s\n' "$abs_dir"
        if [ -f "$server_toml" ]; then
            local cur_tcp cur_quic next_tcp next_quic
            cur_tcp="$(read_toml_string "$server_toml" listen_tcp)"
            cur_quic="$(read_toml_string "$server_toml" listen_quic)"
            if [ -z "$cur_tcp" ] && [ -z "$cur_quic" ]; then
                printf 'error: neither listen_tcp nor listen_quic found in %s\n' "$server_toml" >&2
                return 1
            fi
            [ -n "$cur_tcp" ] && next_tcp="$(replace_addr_port "$cur_tcp" "$new_port")" || next_tcp=""
            [ -n "$cur_quic" ] && next_quic="$(replace_addr_port "$cur_quic" "$new_port")" || next_quic=""
            printf '[dry-run] server.toml listen_tcp: %s -> %s\n' "${cur_tcp:-<empty>}" "${next_tcp:-<unchanged>}"
            if [ -n "$cur_quic" ]; then
                printf '[dry-run] server.toml listen_quic: %s -> %s\n' "$cur_quic" "$next_quic"
            else
                printf '[dry-run] server.toml listen_quic: <empty, kept empty>\n'
            fi
        else
            printf '[dry-run] would update listen_tcp and non-empty listen_quic in %s to port %s\n' "$server_toml" "$new_port"
        fi
        if [ -f "$invitation_json" ]; then
            local cur_srv next_srv
            cur_srv="$(read_json_string "$invitation_json" server)"
            [ -n "$cur_srv" ] && next_srv="$(replace_addr_port "$cur_srv" "$new_port")" || next_srv=""
            printf '[dry-run] invitation.json server: %s -> %s\n' "${cur_srv:-<empty>}" "${next_srv:-<unchanged>}"
        else
            printf '[dry-run] would update server port in %s to %s\n' "$invitation_json" "$new_port"
        fi
        printf '[dry-run] restart lantao-server.service if active for this instance\n'
        return 0
    fi

    if [ ! -f "$server_toml" ]; then
        printf 'error: server.toml not found in %s\n' "$abs_dir" >&2
        return 1
    fi

    local old_tcp old_quic new_tcp="" new_quic=""
    old_tcp="$(read_toml_string "$server_toml" listen_tcp)"
    old_quic="$(read_toml_string "$server_toml" listen_quic)"
    if [ -z "$old_tcp" ] && [ -z "$old_quic" ]; then
        printf 'error: neither listen_tcp nor listen_quic found in %s\n' "$server_toml" >&2
        return 1
    fi
    [ -n "$old_tcp" ] && new_tcp="$(replace_addr_port "$old_tcp" "$new_port")"
    [ -n "$old_quic" ] && new_quic="$(replace_addr_port "$old_quic" "$new_port")"

    local tmp_toml
    tmp_toml="$(mktemp "$abs_dir/.server.toml.XXXXXX")"
    chmod 0600 "$tmp_toml"
    if ! awk -v new_tcp="$new_tcp" -v new_quic="$new_quic" -v sq="'" '
        BEGIN { in_section = 0 }
        function replace_key(line, key, new_val,   trimmed, indent_len, indent, rest, q, after_q, end_q, eq_pos, prefix) {
            trimmed = line
            sub(/^[[:space:]]+/, "", trimmed)
            indent_len = length(line) - length(trimmed)
            indent = substr(line, 1, indent_len)
            if (index(trimmed, key) != 1) return line
            rest = substr(trimmed, length(key) + 1)
            if (rest !~ /^[[:space:]]*=/) return line
            eq_pos = index(rest, "=")
            prefix = indent key substr(rest, 1, eq_pos)
            rest = substr(rest, eq_pos + 1)
            while (substr(rest, 1, 1) == " " || substr(rest, 1, 1) == "\t") {
                prefix = prefix substr(rest, 1, 1)
                rest = substr(rest, 2)
            }
            q = substr(rest, 1, 1)
            if (q != "\"" && q != sq) return line
            after_q = substr(rest, 2)
            end_q = index(after_q, q)
            if (end_q == 0) return line
            return prefix q new_val q substr(after_q, end_q + 1)
        }
        /^[[:space:]]*\[/ { in_section = 1 }
        !in_section && new_tcp != "" { $0 = replace_key($0, "listen_tcp", new_tcp) }
        !in_section && new_quic != "" { $0 = replace_key($0, "listen_quic", new_quic) }
        { print }
    ' "$server_toml" > "$tmp_toml"; then
        rm -f "$tmp_toml"
        printf 'error: failed to update %s\n' "$server_toml" >&2
        return 1
    fi
    mv -f "$tmp_toml" "$server_toml"

    if [ -f "$invitation_json" ]; then
        local old_inv_server new_inv_server tmp_inv
        old_inv_server="$(read_json_string "$invitation_json" server)"
        if [ -n "$old_inv_server" ]; then
            new_inv_server="$(replace_addr_port "$old_inv_server" "$new_port")"
            tmp_inv="$(mktemp "$abs_dir/.invitation.json.XXXXXX")"
            chmod 0600 "$tmp_inv"
            if ! awk -v new_val="$new_inv_server" '
                BEGIN { replaced = 0 }
                {
                    if (!replaced && match($0, /"server"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                        prefix = substr($0, 1, RSTART - 1)
                        matched = substr($0, RSTART, RLENGTH)
                        suffix = substr($0, RSTART + RLENGTH)
                        colon = index(matched, ":")
                        after_colon = substr(matched, colon + 1)
                        qpos = index(after_colon, "\"")
                        key_and_sep = substr(matched, 1, colon + qpos)
                        $0 = prefix key_and_sep new_val "\"" suffix
                        replaced = 1
                    }
                    print
                }
                END { if (!replaced) exit 1 }
            ' "$invitation_json" > "$tmp_inv"; then
                rm -f "$tmp_inv"
                printf 'error: failed to update "server" field in %s\n' "$invitation_json" >&2
                return 1
            fi
            mv -f "$tmp_inv" "$invitation_json"
        fi
    fi

    printf 'Updated listen port to %s (preserved token and TLS certificate/key).\n' "$new_port"
    [ -n "$new_tcp" ] && printf '  listen_tcp  = %s\n' "$new_tcp"
    if [ -n "$new_quic" ]; then
        printf '  listen_quic = %s\n' "$new_quic"
    else
        printf '  listen_quic = "" (disabled)\n'
    fi

    if systemd_available && systemd_unit_matches_config "$abs_dir"; then
        if systemctl is-active --quiet lantao-server.service 2>/dev/null; then
            if [ "$IS_ROOT" -eq 1 ]; then
                systemctl restart lantao-server.service
                printf 'Restarted systemd service: lantao-server.service\n'
            else
                warn "lantao-server.service is active; run 'sudo systemctl restart lantao-server.service' to apply the new port"
            fi
        fi
    fi

    if [ -f "$invitation_json" ]; then
        print_node_link_and_commands "$abs_dir" "" 0 || true
    else
        local fw_proto
        fw_proto="$(get_firewall_proto "$server_toml")"
        printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$new_port"
    fi
}

strip_trailing_slashes() {
    local p="$1"
    while [[ "$p" == */ && "$p" != "/" ]]; do
        p="${p%/}"
    done
    printf '%s' "$p"
}

is_known_unsafe_path() {
    local p home_norm home_phys=""
    p="$(strip_trailing_slashes "$1")"
    home_norm="$(strip_trailing_slashes "$HOME_DIR")"
    if [ -n "$home_norm" ] && [ -d "$home_norm" ]; then
        home_phys="$(cd "$home_norm" 2>/dev/null && pwd -P || true)"
        home_phys="$(strip_trailing_slashes "$home_phys")"
    fi
    case "$p" in
        ""|"/"|"/etc"|"/private/etc"|"/usr"|"/usr/local"|"/bin"|"/sbin"|"/lib"|"/lib64"| \
        "/var"|"/private/var"|"/var/tmp"|"/private/var/tmp"|"/tmp"|"/private/tmp"|"/opt"| \
        "/home"|"/root"|"/Users"|"/System"|"/Library"|"/Applications"|"/Volumes"| \
        "/dev"|"/proc"|"/sys"|"/boot"|"/run"|"/srv"|"/mnt"|"/media"|"/private")
            return 0 ;;
    esac
    if [ -n "$home_norm" ] && [ "$p" = "$home_norm" ]; then
        return 0
    fi
    if [ -n "$home_phys" ] && [ "$p" = "$home_phys" ]; then
        return 0
    fi
    return 1
}

do_uninstall() {
    local purge_flag="${1:-0}"
    local yes_flag="${2:-0}"
    local abs_dir abs_bin target_bin unit_file unit_applies=0

    abs_dir="$(abs_path "$DIR" || true)"
    if [ -z "$abs_dir" ]; then
        printf 'error: invalid config directory path\n' >&2
        return 1
    fi
    if [ "$purge_flag" -eq 1 ] && is_unsafe_purge_dir "$abs_dir" "$DIR"; then
        printf 'error: refusing to purge unsafe directory path: %s\n' "$abs_dir" >&2
        return 1
    fi

    target_bin="$BIN_DIR/lantao-server"
    abs_bin="$(abs_path "$target_bin")"
    unit_file="/etc/systemd/system/lantao-server.service"

    if systemd_available && systemd_unit_matches_instance "$abs_dir" "$abs_bin"; then
        unit_applies=1
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] action: uninstall\n'
        printf '[dry-run] binary: %s\n' "$target_bin"
        printf '[dry-run] config dir: %s (purge=%s)\n' "$abs_dir" "$purge_flag"
        if [ "$unit_applies" -eq 1 ]; then
            printf '[dry-run] systemctl stop lantao-server.service\n'
            printf '[dry-run] systemctl disable lantao-server.service\n'
            printf '[dry-run] rm -f %s\n' "$unit_file"
            printf '[dry-run] systemctl daemon-reload\n'
        else
            printf '[dry-run] systemd: no matching lantao-server.service unit for this instance\n'
        fi
        printf '[dry-run] rm -f %s\n' "$target_bin"
        if [ "$purge_flag" -eq 1 ]; then
            printf '[dry-run] rm -rf %s\n' "$abs_dir"
        else
            printf '[dry-run] preserve config directory: %s (pass --purge to remove)\n' "$abs_dir"
        fi
        return 0
    fi

    if [ "$yes_flag" -ne 1 ]; then
        if [ -t 0 ]; then
            local ans=""
            printf 'Confirm uninstalling lantao-server (%s)? [y/N]: ' "$target_bin"
            read -r ans || return 1
            case "$ans" in
                y|Y|yes|YES) ;;
                *) printf 'Uninstall cancelled.\n'; return 0 ;;
            esac
        else
            printf 'error: non-interactive uninstall requires --yes\n' >&2
            return 1
        fi
    fi

    if [ "$unit_applies" -eq 1 ]; then
        if [ "$IS_ROOT" -eq 1 ]; then
            systemctl stop lantao-server.service 2>/dev/null || true
            systemctl disable lantao-server.service 2>/dev/null || true
            rm -f "$unit_file"
            systemctl daemon-reload 2>/dev/null || true
            printf 'Stopped, disabled, and removed %s\n' "$unit_file"
        else
            warn "root privileges required to remove $unit_file; skipping systemd removal"
        fi
    fi

    if [ -e "$target_bin" ] || [ -L "$target_bin" ]; then
        rm -f "$target_bin"
        printf 'Removed binary: %s\n' "$target_bin"
    else
        printf 'Binary not found at %s (already removed)\n' "$target_bin"
    fi

    if [ "$purge_flag" -eq 1 ]; then
        if [ -d "$abs_dir" ]; then
            rm -rf "$abs_dir"
            printf 'Removed config directory: %s\n' "$abs_dir"
        else
            printf 'Config directory not found at %s (already removed)\n' "$abs_dir"
        fi
    else
        printf 'Preserved config directory: %s (pass --purge to delete)\n' "$abs_dir"
    fi

    if [ -f /etc/sysctl.d/99-lantao-proxy.conf ]; then
        printf 'Note: /etc/sysctl.d/99-lantao-proxy.conf was left intact to avoid affecting other VPS services.\n'
    fi

    printf 'Uninstall complete.\n'
}

menu_pause() {
    if [ -t "$MENU_FD" ]; then
        local _dummy=""
        printf '\n'
        menu_read "按回车键返回菜单... " _dummy || true
    fi
}

menu_action_set_name() {
    local input_name
    menu_read "节点名称 (Node Name，留空恢复 SNI/IP): " input_name || return 0
    do_set_name "$input_name"
}

menu_action_change_port() {
    local abs_dir server_toml cur_tcp cur_quic input_port
    abs_dir="$(abs_path "$DIR")"
    server_toml="$abs_dir/server.toml"
    if [ ! -f "$server_toml" ] && [ "$DRY_RUN" -eq 0 ]; then
        printf '未找到配置文件 %s，请先执行选项 1 安装/部署服务端。\n' "$server_toml"
        return 1
    fi
    cur_tcp="$(read_toml_string "$server_toml" listen_tcp)"
    cur_quic="$(read_toml_string "$server_toml" listen_quic)"
    printf '\n--- 修改监听端口 ---\n'
    [ -n "$cur_tcp" ] && printf '当前 TCP 监听: %s\n' "$cur_tcp"
    if [ -n "$cur_quic" ]; then
        printf '当前 QUIC 监听: %s\n' "$cur_quic"
    elif [ -f "$server_toml" ]; then
        printf '当前 QUIC 监听: 已禁用 (保持禁用)\n'
    fi
    menu_read "请输入新端口 (1-65535，直接回车取消): " input_port || return 0
    [ -n "$input_port" ] || { printf '已取消。\n'; return 0; }
    do_change_port "$input_port"
}

menu_action_stop() {
    printf '\n--- 停止服务端 ---\n'
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] systemctl stop lantao-server.service\n'
        return 0
    fi
    if ! systemd_available; then
        printf '当前环境不支持 systemd (无法通过 systemctl 停止服务)。\n'
        return 0
    fi
    if [ "$IS_ROOT" -ne 1 ]; then
        printf 'error: 停止 systemd 服务需要 root 权限 (请使用 sudo 运行)\n' >&2
        return 1
    fi
    if [ ! -f /etc/systemd/system/lantao-server.service ]; then
        printf '未安装 lantao-server.service。\n'
        return 0
    fi
    systemctl stop lantao-server.service || return 1
    printf '已停止 lantao-server.service\n'
    printf '当前服务状态: %s\n' "$(get_service_status_text)"
}

menu_action_logs() {
    printf '\n--- 服务状态与最近日志 ---\n'
    show_server_status 1
    if ! systemd_available; then
        printf '\n提示: 当前系统未检测到 systemd / journalctl，无法查看 systemd 服务日志。\n'
        return 0
    fi
    printf '\n[systemctl status lantao-server.service]\n'
    systemctl status lantao-server.service --no-pager -l || true
    if command -v journalctl >/dev/null 2>&1; then
        printf '\n[journalctl -u lantao-server -n 50 --no-pager]\n'
        journalctl -u lantao-server -n 50 --no-pager || true
    fi
}

menu_action_upgrade() {
    local input_ver saved_ver="$VERSION"
    printf '\n--- 更新服务端版本 ---\n'
    menu_read "目标版本标签 [当前: ${VERSION}，直接回车保持]: " input_ver || return 0
    [ -n "$input_ver" ] && VERSION="$input_ver"
    local rc=0
    do_upgrade_server || rc=$?
    VERSION="$saved_ver"
    return "$rc"
}

menu_action_uninstall() {
    local abs_dir confirm purge_ans purge_flag=0
    abs_dir="$(abs_path "$DIR")"
    printf '\n--- 卸载服务端 ---\n'
    menu_read "确认卸载 Lantao 服务端? [y/N]: " confirm || return 0
    case "$confirm" in
        y|Y|yes|YES) ;;
        *) printf '已取消卸载。\n'; return 0 ;;
    esac
    menu_read "是否同时删除配置与证书目录 ($abs_dir)? [y/N]: " purge_ans || return 0
    case "$purge_ans" in
        y|Y|yes|YES) purge_flag=1 ;;
        *) purge_flag=0 ;;
    esac
    do_uninstall "$purge_flag" 1
}

menu_action_tune_network() {
    printf '\n--- 优化内核网络 (BBR 与 16 MiB UDP/TCP 缓冲) ---\n'
    tune_linux_network 1
}
# <<< END shared server-common <<<

usage() {
    cat <<'EOF'
Usage:
  bootstrap.sh                           Launch interactive server management menu
  bootstrap.sh menu [SERVER OPTIONS]     Launch interactive server management menu
  bootstrap.sh server [SERVER OPTIONS]   Deploy or manage lantao-server
  bootstrap.sh client [CLIENT OPTIONS] <SOURCE>

One-click install and manage lantao-proxy (downloads prebuilt release binaries when
--repo / --release-url is given or invoked remotely, or builds from local source /
cloned repo).

Common options:
  --repo <owner/repo>         GitHub repository for prebuilt releases or source clone
                              (defaults to Jeromeliaya/Lantao when invoked remotely)
  --version <tag>             Release tag to download (default: latest stable)
  --release-url <url>         Direct base URL containing lantao-proxy-<os>-<arch>.tar.gz
  --prefix <dir>              Binary install prefix (root: /usr/local, user: ~/.local)
  --install-rust              Install Rust via rustup automatically if source build is needed
  --offline                   Skip public IP lookups only; Release downloads still use network
  --dry-run                   Print planned steps without modifying the system
  -h, --help                  Show this help message

Server management actions (`bootstrap.sh server ...`):
  --menu                      Launch interactive server management menu
  --status                    Show installation, service, IP, port, and transport status
  --set-name <name>           Rename existing node without rotating keys or restarting
  --clear-name                Clear custom node name (same as --set-name "")
  --change-port <port>        Update listen port in server.toml & invitation.json (preserves keys)
  --tune-network              Apply Linux BBR + 16 MiB UDP/TCP kernel tuning (root Linux)
  --uninstall                 Stop/remove systemd service and lantao-server binary
  --purge                     Also delete config directory (--dir) when used with --uninstall
  -y, --yes                   Skip confirmation prompts (e.g. for non-interactive --uninstall)

Server deploy options (`bootstrap.sh server ...`):
  --advertise <host[:port]>   Public IP or domain (auto-detects public IPv4/IPv6 if omitted)
  --node-name, --name <name>  Custom node display name (defaults to SNI/IP)
  --quic-window-profile <default|high>  QUIC windows: 8M/32M/16M or 16M/64M/32M
  --server-name <name>        TLS cert SAN / SNI (defaults to host from --advertise, bare IP ok)
  --port <port>               TCP/TLS & QUIC/UDP listen port (default: 443)
  --dir <dir>                 Config directory (root: /etc/lantao-proxy, user: ./config)
  --fallback-addr <host:port> Reverse-proxy fallback target for unauthenticated TCP probes
  --disable-quic              Disable QUIC/UDP listener (also encoded in lantao:// link)
  --allow-private-targets     Permit connections to private target addresses
  --force                     Overwrite existing server.toml and credentials
  --systemd                   Install & start systemd service (auto-enabled for root on Linux)
  --no-systemd                Skip systemd service installation
  --no-tune                   Skip automatic Linux kernel network tuning during deploy
  --run                       Run lantao-server in the foreground after setup

Client options (`bootstrap.sh client ...`):
  --link <source>             lantao:// node link (otter:// supported) or invitation.json
  --quic-window-profile <default|high>  QUIC windows: 8M/32M/16M or 16M/64M/32M
  -o, --output, --config <p>  Client TOML path (default: $HOME/.config/lantao-proxy/client.toml)
  --socks <addr>              Override local mixed SOCKS5/HTTP listen address
  --prefer-tcp                Prefer TCP/TLS+Mux over QUIC as primary carrier
  --disable-quic              Disable QUIC and use TCP/TLS+Mux only
  --daemon                    Install & start background service (macOS launchd / Linux systemd)
  --system-proxy              Enable OS HTTP + HTTPS + SOCKS5 system proxy (default on macOS)
  --no-system-proxy           Do not modify OS system proxy settings
  --network-service <name>    macOS network service name override (e.g. "Wi-Fi")
  --unset-system-proxy        Disable OS HTTP + HTTPS + SOCKS5 system proxy and exit
  --stop                      Disable OS system proxy and stop background client daemon
  --import-only               Import config and exit without starting lantao-client
EOF
}

# Quote one argument for copy-paste into a POSIX shell.
xml_escape() {
    local s="$1"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    printf '%s' "$s"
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
    [ "$actual" = "$expected" ] || {
        printf 'error: SHA-256 mismatch for %s\n' "$asset_name" >&2
        return 1
    }
}

# Execution, program identity, and a pinned version must all be checked before
# reusing or installing a binary (an executable bit does not imply glibc support).
validate_binary() {
    local candidate="$1" bin_name="$2" requested="${3:-latest}" output reported
    [ -x "$candidate" ] || { printf 'error: %s is not executable\n' "$candidate" >&2; return 1; }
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

install_validated_binary() (
    local source_bin="$1" bin_name="$2" stage_dir install_tmp=""
    stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/lantao-check.XXXXXX")" || return 1
    trap 'rm -rf "${stage_dir:?}"; [ -z "$install_tmp" ] || rm -rf "${install_tmp:?}"' EXIT
    install -m 0755 "$source_bin" "$stage_dir/$bin_name" || return 1
    validate_binary "$stage_dir/$bin_name" "$bin_name" "$VERSION" || return 1
    install -d "$BIN_DIR" || return 1
    [ ! -d "$BIN_DIR/$bin_name" ] || { printf 'error: %s is a directory\n' "$BIN_DIR/$bin_name" >&2; return 1; }
    install_tmp="$(mktemp -d "$BIN_DIR/.lantao-install.XXXXXX")" || return 1
    install -m 0755 "$stage_dir/$bin_name" "$install_tmp/$bin_name" || return 1
    mv -f "$install_tmp/$bin_name" "$BIN_DIR/$bin_name" || return 1
)

# Resolve once before examining installed binaries: a healthy old executable is not
# evidence that it is the current stable Release. GitHub /latest excludes drafts
# and prereleases. Direct release URLs intentionally have no GitHub metadata.
resolve_latest_version() {
    [ "$VERSION" = latest ] && [ -n "$REPO" ] && [ -z "$RELEASE_URL" ] || return 0
    [ "$DRY_RUN" -eq 0 ] || return 0
    local metadata tag
    command -v curl >/dev/null 2>&1 || { printf 'error: curl is required to resolve latest; use --version <tag> explicitly\n' >&2; return 1; }
    metadata="$(curl -fsSL --max-time 20 "https://api.github.com/repos/${REPO}/releases/latest")" || {
        printf 'error: cannot resolve latest stable Release; retry or use --version <tag> explicitly\n' >&2; return 1;
    }
    tag="$(printf '%s\n' "$metadata" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    [[ "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || { printf 'error: invalid latest stable Release tag: %s\n' "$tag" >&2; return 1; }
    VERSION="$tag"
    printf 'Resolved latest stable Release: %s\n' "$VERSION" >&2
}

ensure_binary() (
    local bin_name="$1"
    local force_reinstall="${2:-0}"
    local target_bin="$BIN_DIR/$bin_name"
    local platform asset base_url archive_url sums_url dl_tmp="" build_dir="" cleanup_build=0
    if [ "$VERSION" != latest ] && [ -z "$REPO" ] && [ -z "$RELEASE_URL" ]; then
        REPO="$DEFAULT_REPO"
    fi
    cleanup_candidate() {
        [ -z "$dl_tmp" ] || rm -rf "${dl_tmp:?}"
        if [ "$cleanup_build" -eq 1 ]; then rm -rf "${build_dir:?}"; fi
        return 0
    }
    trap cleanup_candidate EXIT

    resolve_latest_version || return 1
    if [ -z "$REPO" ] && [ -z "$RELEASE_URL" ] && [ "$VERSION" = latest ]; then
        printf 'note: local development mode; remote latest is not checked\n' >&2
    fi
    if [ "$force_reinstall" -eq 0 ] && { [ -z "$RELEASE_URL" ] || [ "$VERSION" != latest ]; } && [ -x "$target_bin" ]; then
        if validate_binary "$target_bin" "$bin_name" "$VERSION"; then
            printf '%s' "$target_bin"
            return 0
        fi
        printf 'note: installed %s cannot satisfy this request; recovering a fresh binary\n' "$target_bin" >&2
        if [ -z "$REPO" ] && [ -z "$RELEASE_URL" ]; then
            REPO="$DEFAULT_REPO"
            resolve_latest_version || return 1
        fi
    fi

    if [ -n "$RELEASE_URL" ] || [ -n "$REPO" ]; then
        platform="$(detect_platform)" || return 1
        asset="lantao-proxy-${platform}.tar.gz"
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
            local found
            dl_tmp="$(mktemp -d "${TMPDIR:-/tmp}/lantao-dl.XXXXXX")" || return 1
            if curl -fsSL --max-time 60 "$archive_url" -o "$dl_tmp/$asset" 2>/dev/null; then
                if curl -fsSL --max-time 15 "$sums_url" -o "$dl_tmp/SHA256SUMS" 2>/dev/null; then
                    verify_sha256 "$dl_tmp/$asset" "$dl_tmp/SHA256SUMS" "$asset" || return 1
                fi
                tar -xzf "$dl_tmp/$asset" -C "$dl_tmp" || return 1
                found="$(find "$dl_tmp" -maxdepth 3 -type f -name "$bin_name" | head -n 1 || true)"
                [ -n "$found" ] || { printf 'error: binary %s was not found inside %s\n' "$bin_name" "$asset" >&2; return 1; }
                install_validated_binary "$found" "$bin_name" || return 1
                printf 'Installed prebuilt %s to %s\n' "$bin_name" "$target_bin" >&2
                printf '%s' "$target_bin"
                return 0
            fi
            printf 'note: prebuilt archive unavailable at %s; falling back to source build\n' "$archive_url" >&2
        fi
    fi

    if [ -n "$RELEASE_URL" ] && [ "$VERSION" = latest ] && [ "$DRY_RUN" -eq 0 ]; then
        printf 'error: direct release archive unavailable; cannot infer latest from local source\n' >&2
        return 1
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        if [ -n "$REPO" ] && [ "$VERSION" != "latest" ]; then
            printf '[dry-run] git clone --depth 1 --branch %q https://github.com/%s.git && cargo build --release --locked --bin %s -> %s\n' "$VERSION" "$REPO" "$bin_name" "$target_bin" >&2
        elif [ -n "$LOCAL_REPO_ROOT" ]; then
            printf '[dry-run] cargo build --release --locked --bin %s (in %s) -> %s\n' "$bin_name" "$LOCAL_REPO_ROOT" "$target_bin" >&2
        elif [ -n "$REPO" ]; then
            printf '[dry-run] git clone https://github.com/%s.git && cargo build --release --locked --bin %s -> %s\n' "$REPO" "$bin_name" "$target_bin" >&2
        else
            printf '[dry-run] resolve %s from PATH or local checkout\n' "$bin_name" >&2
        fi
        printf '%s' "$target_bin"
        return 0
    fi

    if ! command -v cargo >/dev/null 2>&1; then
        if [ "$INSTALL_RUST" -eq 1 ]; then
            command -v curl >/dev/null 2>&1 || { printf 'error: curl is required to install Rust via rustup\n' >&2; return 1; }
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >&2 || return 1
            export PATH="$HOME_DIR/.cargo/bin:$PATH"
        else
            if [ "$force_reinstall" -eq 0 ] && { [ -z "$RELEASE_URL" ] || [ "$VERSION" != latest ]; }; then
                local existing
                existing="$(command -v "$bin_name" || true)"
                if [ -n "$existing" ] && [ -x "$existing" ] && validate_binary "$existing" "$bin_name" "$VERSION"; then
                    printf '%s' "$existing"
                    return 0
                fi
            fi
            printf 'error: cargo not found and no prebuilt binary available; rerun with --install-rust or --repo <owner/repo> / --release-url <url>\n' >&2
            return 1
        fi
    fi

    if [ -n "$LOCAL_REPO_ROOT" ] && { [ "$VERSION" = "latest" ] || [ -z "$REPO" ]; }; then
        build_dir="$LOCAL_REPO_ROOT"
    elif [ -n "$REPO" ]; then
        command -v git >/dev/null 2>&1 || { printf 'error: git is required to clone https://github.com/%s.git\n' "$REPO" >&2; return 1; }
        build_dir="$(mktemp -d "${TMPDIR:-/tmp}/lantao-src.XXXXXX")" || return 1
        cleanup_build=1
        local -a clone_args=(--depth 1)
        [ "$VERSION" = "latest" ] || clone_args+=(--branch "$VERSION")
        git clone "${clone_args[@]}" "https://github.com/${REPO}.git" "$build_dir" >&2 || return 1
    else
        printf 'error: no local Cargo.toml and no --repo / --release-url provided\n' >&2
        return 1
    fi

    (cd "$build_dir" && cargo build --release --locked --bin "$bin_name") >&2 || return 1
    install_validated_binary "$build_dir/target/release/$bin_name" "$bin_name" || return 1
    printf '%s' "$target_bin"
)

find_any_server_bin() {
    local candidate
    candidate="$(find_installed_server_bin || true)"
    if [ -n "$candidate" ]; then
        printf '%s' "$candidate"
        return 0
    fi
    if [ -n "$LOCAL_REPO_ROOT" ]; then
        if [ -x "$LOCAL_REPO_ROOT/target/release/lantao-server" ]; then
            printf '%s' "$LOCAL_REPO_ROOT/target/release/lantao-server"
            return 0
        fi
        if [ -x "$LOCAL_REPO_ROOT/target/debug/lantao-server" ]; then
            printf '%s' "$LOCAL_REPO_ROOT/target/debug/lantao-server"
            return 0
        fi
    fi
    candidate="$(command -v lantao-server || true)"
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        printf '%s' "$candidate"
        return 0
    fi
    return 1
}

install_systemd_service() {
    local abs_bin="$1" abs_dir="$2"
    [ "$IS_ROOT" -eq 1 ] || { printf 'error: --systemd requires root privileges\n' >&2; return 1; }
    command -v systemctl >/dev/null 2>&1 || { printf 'error: --systemd requires systemctl\n' >&2; return 1; }
    local unit_tmp
    unit_tmp="$(mktemp /etc/systemd/system/lantao-server.service.XXXXXX)"
    cat > "$unit_tmp" <<EOF
[Unit]
Description=Lantao Server (TCP/TLS + QUIC)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$abs_dir
ExecStart=$abs_bin run --config $abs_dir/server.toml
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
    chmod 0644 "$unit_tmp"
    mv -f "$unit_tmp" /etc/systemd/system/lantao-server.service
    systemctl daemon-reload
    systemctl enable lantao-server.service
    systemctl restart lantao-server.service
    printf 'Systemd service started: lantao-server.service\n'
}

print_node_link_and_commands() {
    local abs_dir="$1"
    local server_bin="${2:-}"
    local show_remote_default="${3:-0}"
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
    printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$port"
    display_repo="$REPO"
    if [ -z "$display_repo" ] && [ "$show_remote_default" -eq 1 ]; then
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
    if [ -n "$LOCAL_REPO_ROOT" ] && [ "$show_remote_default" -eq 1 ]; then
        printf 'Client one-click (local): ./scripts/connect-client.sh --link %s\n' "$quoted_link"
        printf 'Client one-click (Windows local): .\\scripts\\connect-client.ps1 -Link "%s" -Background\n' "$link"
    fi
    printf 'Client CLI command: lantao-client connect %s\n' "$quoted_link"
}

# Rename only invitation metadata; this action never invokes deployment or systemd.
# Read integer windows without requiring Python/TOML modules (also on Bash 3.2).
is_unsafe_purge_dir() {
    local raw="$1"
    local orig="${2:-}"
    [ -n "$raw" ] || return 0
    if [ -n "$orig" ]; then
        local orig_check="$orig"
        # Allow a single leading "./" when followed by a subdirectory name (e.g. "./config")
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

do_server_deploy() {
    local port_number public_ip use_systemd server_bin abs_dir abs_bin link quoted_link fw_proto
    local advertise="$ADVERTISE"
    local server_name="$SERVER_NAME"

    port_number="$(validate_port "$PORT" || true)"
    if [ -z "$port_number" ]; then
        printf 'error: --port must be an integer from 1 through 65535\n' >&2
        return 1
    fi

    if [ -z "$advertise" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            advertise="<detected-public-ip>:$port_number"
        else
            public_ip="$(detect_public_ip || true)"
            if [ -z "$public_ip" ]; then
                printf 'error: could not detect public IP; pass --advertise <ip-or-domain>[:port]\n' >&2
                return 1
            fi
            advertise="$public_ip:$port_number"
        fi
    fi

    if [[ "$advertise" == \[* ]]; then
        if [[ "$advertise" =~ ^\[[^]]+\]$ ]]; then
            advertise="${advertise}:$port_number"
        fi
    elif is_ipv6 "$advertise"; then
        advertise="[$advertise]:$port_number"
    elif [[ "$advertise" != *:* ]]; then
        advertise="$advertise:$port_number"
    fi

    if [ -z "$server_name" ]; then
        if [[ "$advertise" =~ ^\[([^]]+)\]:[0-9]+$ ]]; then
            server_name="${BASH_REMATCH[1]}"
        else
            server_name="${advertise%:*}"
        fi
    fi

    use_systemd=0
    if [ "$SYSTEMD_MODE" = "yes" ]; then
        use_systemd=1
    elif [ "$SYSTEMD_MODE" = "auto" ] && [ "$IS_ROOT" -eq 1 ] && systemd_available; then
        use_systemd=1
    fi

    server_bin="$(ensure_binary lantao-server 0)" || return 1
    abs_dir="$(abs_path "$DIR")"
    abs_bin="$(abs_path "$server_bin")"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] mode: server\n'
        printf '[dry-run] dir: %s\n' "$abs_dir"
        printf '[dry-run] advertise: %s\n' "$advertise"
        printf '[dry-run] server_name: %s\n' "$server_name"
        printf '[dry-run] port: %s\n' "$port_number"
        printf '[dry-run] systemd: %s\n' "$use_systemd"
        if [ "$NO_TUNE" -eq 1 ]; then
            printf '[dry-run] kernel network tuning: skipped (--no-tune)\n'
        else
            printf '[dry-run] kernel network tuning: auto on Linux root (/etc/sysctl.d/99-lantao-proxy.conf: BBR + 16 MiB UDP/TCP buffers)\n'
        fi
        printf '[dry-run] %q setup --dir %q --server-name %q --advertise %q --port %q' \
            "$abs_bin" "$abs_dir" "$server_name" "$advertise" "$port_number"
        [ -n "$NODE_NAME" ] && printf ' --node-name=%q' "$NODE_NAME"
        [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || printf ' --quic-window-profile %q' "$QUIC_WINDOW_PROFILE"
        printf '\n'
        printf '[dry-run] Node link: <generated by lantao-server link>\n'
        return 0
    fi

    if [ ! -f "$abs_dir/server.toml" ] || [ "$FORCE" -eq 1 ]; then
        local -a setup_args
        setup_args=("setup" "--dir" "$abs_dir" "--server-name" "$server_name" "--advertise" "$advertise" "--port" "$port_number")
        [ -n "$NODE_NAME" ] && setup_args+=("--node-name=$NODE_NAME")
        [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || setup_args+=("--quic-window-profile" "$QUIC_WINDOW_PROFILE")
        [ "$ALLOW_PRIVATE_TARGETS" -eq 1 ] && setup_args+=("--allow-private-targets")
        [ -n "$FALLBACK_ADDR" ] && setup_args+=("--fallback-addr" "$FALLBACK_ADDR")
        [ "$DISABLE_QUIC" -eq 1 ] && setup_args+=("--disable-quic")
        [ "$FORCE" -eq 1 ] && setup_args+=("--force")
        "$abs_bin" "${setup_args[@]}" || return 1
    else
        printf 'Existing config found at %s/server.toml; preserving credentials (pass --force to replace).\n' "$abs_dir"
    fi

    link="$("$abs_bin" link --invitation "$abs_dir/invitation.json")" || return 1
    quoted_link="$(shell_quote "$link")"

    if [ "$NO_TUNE" -eq 0 ]; then
        tune_linux_network 0 || true
    fi

    if [ "$use_systemd" -eq 1 ]; then
        install_systemd_service "$abs_bin" "$abs_dir" || return 1
    fi

    if [ -f "$abs_dir/server.toml" ]; then
        fw_proto="$(get_firewall_proto "$abs_dir/server.toml")"
    else
        fw_proto="TCP/UDP"
        [ "$DISABLE_QUIC" -eq 1 ] && fw_proto="TCP"
    fi

    printf '\nNode link: %s\n' "$link"
    printf 'Firewall reminder: allow %s %s\n' "$fw_proto" "$port_number"
    if [ -n "$REPO" ]; then
        printf 'Client one-click (remote): curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/bootstrap.sh | bash -s -- client --repo %s --link %s\n' "$REPO" "$REPO" "$quoted_link"
        if [ "$REPO" = "$DEFAULT_REPO" ]; then
            printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Link "%s" -Background\n' "$REPO" "$link"
        else
            printf 'Client one-click (Windows PowerShell): & ([scriptblock]::Create((irm https://raw.githubusercontent.com/%s/main/scripts/connect-client.ps1))) -Repo "%s" -Link "%s" -Background\n' "$REPO" "$REPO" "$link"
        fi
    elif [ -n "$LOCAL_REPO_ROOT" ]; then
        printf 'Client one-click (local): ./scripts/connect-client.sh --link %s\n' "$quoted_link"
        printf 'Client one-click (Windows local): .\\scripts\\connect-client.ps1 -Link "%s" -Background\n' "$link"
    fi
    printf 'Client CLI command: lantao-client connect %s\n' "$quoted_link"
    if [ "$use_systemd" -eq 0 ] && [ "$RUN_NOW" -eq 0 ]; then
        printf 'Start command: "%s" run --config "%s/server.toml"\n' "$abs_bin" "$abs_dir"
    fi
    if [ "$RUN_NOW" -eq 1 ]; then
        exec "$abs_bin" run --config "$abs_dir/server.toml"
    fi
}

do_upgrade_server() {
    local old_bin old_ver new_bin new_ver abs_dir abs_bin
    abs_dir="$(abs_path "$DIR")"
    old_bin="$(find_installed_server_bin || true)"
    old_ver="未安装"
    if [ -n "$old_bin" ]; then
        old_ver="$("$old_bin" --version 2>/dev/null | head -n 1 || printf 'unknown')"
    fi
    printf '当前版本 (Current): %s\n' "$old_ver"

    new_bin="$(ensure_binary lantao-server 1)" || return 1
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] upgrade complete (config preserved in %s)\n' "$abs_dir"
        return 0
    fi
    new_ver="$("$new_bin" --version 2>/dev/null | head -n 1 || printf 'unknown')"
    printf '更新完成 (Updated): %s -> %s (%s)\n' "$old_ver" "$new_ver" "$new_bin"
    printf '已保留现有配置、证书与密钥 (%s)\n' "$abs_dir"

    abs_bin="$(abs_path "$new_bin")"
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
        error "no interactive TTY (/dev/tty) available; run in an interactive terminal, set LANTAO_MENU_TTY=/dev/stdin, or pass non-interactive flags (e.g. 'server --port 443')"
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
    # Strip trailing CR if any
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
    if [ -z "$input_adv" ]; then
        input_adv="$default_adv"
    fi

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

    local saved_port="$PORT" saved_adv="$ADVERTISE" saved_sni="$SERVER_NAME"
    local saved_quic="$DISABLE_QUIC" saved_fb="$FALLBACK_ADDR" saved_force="$FORCE" saved_run="$RUN_NOW"

    local saved_name="$NODE_NAME" saved_profile="$QUIC_WINDOW_PROFILE" saved_profile_explicit="$QUIC_WINDOW_PROFILE_EXPLICIT"
    NODE_NAME="$input_name"
    QUIC_WINDOW_PROFILE="$input_profile"
    QUIC_WINDOW_PROFILE_EXPLICIT=1
    PORT="$input_port"
    ADVERTISE="$input_adv"
    SERVER_NAME="$input_sni"
    case "$input_quic" in
        n|N|no|NO) DISABLE_QUIC=1 ;;
        *) DISABLE_QUIC=0 ;;
    esac
    FALLBACK_ADDR="$input_fb"
    FORCE="$use_force"
    RUN_NOW=0

    local rc=0
    do_server_deploy || rc=$?

    NODE_NAME="$saved_name"
    QUIC_WINDOW_PROFILE="$saved_profile"
    QUIC_WINDOW_PROFILE_EXPLICIT="$saved_profile_explicit"
    PORT="$saved_port"
    ADVERTISE="$saved_adv"
    SERVER_NAME="$saved_sni"
    DISABLE_QUIC="$saved_quic"
    FALLBACK_ADDR="$saved_fb"
    FORCE="$saved_force"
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
            install_systemd_service "$(abs_path "$abs_bin")" "$abs_dir" || return 1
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

    local saved_port="$PORT" saved_adv="$ADVERTISE" saved_sni="$SERVER_NAME"
    local saved_quic="$DISABLE_QUIC" saved_fb="$FALLBACK_ADDR" saved_priv="$ALLOW_PRIVATE_TARGETS"
    local saved_force="$FORCE" saved_run="$RUN_NOW"
    local saved_name="$NODE_NAME" saved_profile="$QUIC_WINDOW_PROFILE" saved_profile_explicit="$QUIC_WINDOW_PROFILE_EXPLICIT"

    NODE_NAME="$(read_json_string "$invitation_json" name)"
    QUIC_WINDOW_PROFILE="default"
    if [ "$(quic_windows_text "$server_toml")" = "16M / 64M / 32M" ]; then
        QUIC_WINDOW_PROFILE="high"
    fi
    QUIC_WINDOW_PROFILE_EXPLICIT=1
    [ -n "$cur_port" ] && PORT="$cur_port"
    [ -n "$cur_inv_srv" ] && ADVERTISE="$cur_inv_srv"
    [ -n "$cur_sni" ] && SERVER_NAME="$cur_sni"
    if [ "$cur_quic" = "false" ]; then DISABLE_QUIC=1; else DISABLE_QUIC=0; fi
    [ -n "$cur_fb" ] && FALLBACK_ADDR="$cur_fb"
    if [ "$cur_priv" = "true" ]; then ALLOW_PRIVATE_TARGETS=1; else ALLOW_PRIVATE_TARGETS=0; fi
    FORCE=1
    RUN_NOW=0

    local rc=0
    do_server_deploy || rc=$?

    PORT="$saved_port"
    ADVERTISE="$saved_adv"
    SERVER_NAME="$saved_sni"
    DISABLE_QUIC="$saved_quic"
    FALLBACK_ADDR="$saved_fb"
    ALLOW_PRIVATE_TARGETS="$saved_priv"
    FORCE="$saved_force"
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
        # Trim whitespace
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

# Client helper functions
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
        if [ "$IS_ROOT" -eq 1 ]; then
            systemctl stop lantao-client.service 2>/dev/null || true
        else
            systemctl --user stop lantao-client.service 2>/dev/null || true
        fi
        printf 'Stopped systemd lantao-client.service\n'
    fi
}

main() {
    SUBCOMMAND=""
    SERVER_ACTION=""
    CHANGE_PORT=""
    PURGE=0
    ASSUME_YES=0
    CACHED_IP_DONE=0
    CACHED_PUBLIC_IPV4=""
    CACHED_PUBLIC_IPV6=""

    if [ "$#" -eq 0 ]; then
        SUBCOMMAND="server"
        SERVER_ACTION="menu"
    else
        SUBCOMMAND="$1"
        case "$SUBCOMMAND" in
            -h|--help) usage; exit 0 ;;
            menu|--menu) SUBCOMMAND="server"; SERVER_ACTION="menu"; shift ;;
            server|client) shift ;;
            *) error "first argument must be 'server', 'client', or 'menu' (got '$SUBCOMMAND')" ;;
        esac
    fi

    IS_ROOT=0
    if [ "$(id -u)" -eq 0 ]; then
        IS_ROOT=1
    fi

    HOME_DIR="${HOME:-.}"
    if [ "$IS_ROOT" -eq 1 ]; then
        PREFIX="/usr/local"
        DIR="/etc/lantao-proxy"
    else
        PREFIX="$HOME_DIR/.local"
        DIR="./config"
    fi
    PREFIX_EXPLICIT=0
    DIR_EXPLICIT=0

    # Server options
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
    FALLBACK_ADDR=""
    ALLOW_PRIVATE_TARGETS=0
    DISABLE_QUIC=0
    FORCE=0
    SYSTEMD_MODE="auto"
    NO_TUNE=0
    RUN_NOW=0

    # Client options
    SOURCE=""
    SOURCE_COUNT=0
    CONFIG_PATH="$HOME_DIR/.config/lantao-proxy/client.toml"
    SOCKS_OVERRIDE=""
    PREFER_TCP=0
    DAEMON=0
    SYSTEM_PROXY_MODE="auto"
    NETWORK_SERVICE=""
    STOP_CLIENT=0
    UNSET_SYSTEM_PROXY=0
    IMPORT_ONLY=0

    set_server_action() {
        local action="$1"
        [ "$SUBCOMMAND" = "server" ] || error "--$action is only valid for 'server'"
        if [ -n "$SERVER_ACTION" ] && [ "$SERVER_ACTION" != "$action" ]; then
            error "cannot combine --$SERVER_ACTION with --$action"
        fi
        SERVER_ACTION="$action"
    }

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --repo) [ "$#" -ge 2 ] || error "--repo requires a value"; REPO="$2"; shift 2 ;;
            --repo=*) REPO="${1#*=}"; shift ;;
            --version) [ "$#" -ge 2 ] || error "--version requires a value"; VERSION="$2"; shift 2 ;;
            --version=*) VERSION="${1#*=}"; shift ;;
            --release-url) [ "$#" -ge 2 ] || error "--release-url requires a value"; RELEASE_URL="$2"; shift 2 ;;
            --release-url=*) RELEASE_URL="${1#*=}"; shift ;;
            --prefix) [ "$#" -ge 2 ] || error "--prefix requires a value"; PREFIX="$2"; PREFIX_EXPLICIT=1; shift 2 ;;
            --prefix=*) PREFIX="${1#*=}"; PREFIX_EXPLICIT=1; shift ;;
            --install-rust) INSTALL_RUST=1; shift ;;
            --offline) OFFLINE=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --node-name|--name)
                [ "$SUBCOMMAND" = "server" ] || error "$1 is only valid for server"
                [ "$#" -ge 2 ] || error "$1 requires a value"
                NODE_NAME="$2"; shift 2 ;;
            --node-name=*|--name=*)
                [ "$SUBCOMMAND" = "server" ] || error "$1 is only valid for server"
                NODE_NAME="${1#*=}"; shift ;;
            --set-name)
                [ "$#" -ge 2 ] || error "--set-name requires a value (use --clear-name to revert to SNI)"
                set_server_action "set-name"; SET_NAME="$2"; SET_NAME_EXPLICIT=1; shift 2 ;;
            --set-name=*) set_server_action "set-name"; SET_NAME="${1#*=}"; SET_NAME_EXPLICIT=1; shift ;;
            --clear-name) set_server_action "set-name"; SET_NAME=""; CLEAR_NAME=1; shift ;;
            --quic-window-profile)
                [ "$#" -ge 2 ] || error "--quic-window-profile requires default or high"
                QUIC_WINDOW_PROFILE="$2"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift 2 ;;
            --quic-window-profile=*) QUIC_WINDOW_PROFILE="${1#*=}"; QUIC_WINDOW_PROFILE_EXPLICIT=1; shift ;;
            --disable-quic) DISABLE_QUIC=1; shift ;;
            -h|--help) usage; exit 0 ;;
            # Server management flags
            --menu)
                set_server_action "menu"; shift ;;
            --status)
                set_server_action "status"; shift ;;
            --change-port)
                [ "$#" -ge 2 ] || error "--change-port requires a value"
                set_server_action "change-port"
                CHANGE_PORT="$2"; shift 2 ;;
            --change-port=*)
                set_server_action "change-port"
                CHANGE_PORT="${1#*=}"; shift ;;
            --tune-network)
                set_server_action "tune-network"; shift ;;
            --uninstall)
                set_server_action "uninstall"; shift ;;
            --purge)
                [ "$SUBCOMMAND" = "server" ] || error "--purge is only valid for 'server'"
                PURGE=1; shift ;;
            -y|--yes)
                [ "$SUBCOMMAND" = "server" ] || error "$1 is only valid for 'server'"
                ASSUME_YES=1; shift ;;
            # Server flags
            --dir)
                [ "$SUBCOMMAND" = "server" ] || error "--dir is only valid for 'server'"
                [ "$#" -ge 2 ] || error "--dir requires a value"
                DIR="$2"; DIR_EXPLICIT=1; shift 2 ;;
            --dir=*)
                [ "$SUBCOMMAND" = "server" ] || error "--dir is only valid for 'server'"
                DIR="${1#*=}"; DIR_EXPLICIT=1; shift ;;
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
            --no-tune)
                [ "$SUBCOMMAND" = "server" ] || error "--no-tune is only valid for 'server'"
                NO_TUNE=1; shift ;;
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
            --system-proxy)
                [ "$SUBCOMMAND" = "client" ] || error "--system-proxy is only valid for 'client'"
                SYSTEM_PROXY_MODE="yes"; shift ;;
            --no-system-proxy)
                [ "$SUBCOMMAND" = "client" ] || error "--no-system-proxy is only valid for 'client'"
                SYSTEM_PROXY_MODE="no"; shift ;;
            --network-service)
                [ "$SUBCOMMAND" = "client" ] || error "--network-service is only valid for 'client'"
                [ "$#" -ge 2 ] || error "--network-service requires a value"
                NETWORK_SERVICE="$2"; shift 2 ;;
            --network-service=*)
                [ "$SUBCOMMAND" = "client" ] || error "--network-service is only valid for 'client'"
                NETWORK_SERVICE="${1#*=}"; shift ;;
            --unset-system-proxy|--disable-system-proxy)
                [ "$SUBCOMMAND" = "client" ] || error "$1 is only valid for 'client'"
                UNSET_SYSTEM_PROXY=1; shift ;;
            --stop)
                [ "$SUBCOMMAND" = "client" ] || error "--stop is only valid for 'client'"
                STOP_CLIENT=1; shift ;;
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

    if [ "$SET_NAME_EXPLICIT" -eq 1 ] && [ "$CLEAR_NAME" -eq 1 ]; then
        error "--set-name and --clear-name cannot be combined"
    fi

    case "$QUIC_WINDOW_PROFILE" in
        default|high) ;;
        *) error "--quic-window-profile must be default or high" ;;
    esac

    LOCAL_REPO_ROOT=""
    if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
        local candidate_script_dir
        candidate_script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        if [ -f "$candidate_script_dir/../Cargo.toml" ]; then
            LOCAL_REPO_ROOT="$(cd "$candidate_script_dir/.." && pwd)"
        fi
    fi

    if [ -z "$PREFIX" ]; then
        error "--prefix must not be empty"
    fi
    if [ "$SUBCOMMAND" = "server" ] && [ -z "$DIR" ]; then
        error "--dir must not be empty"
    fi
    if [ "$SUBCOMMAND" = "server" ] && [ "$SERVER_ACTION" = "tune-network" ] && [ "$NO_TUNE" -eq 1 ]; then
        error "--tune-network and --no-tune cannot be combined"
    fi

    # Default remote server and client downloads to the Lantao repository.
    if [ -z "$LOCAL_REPO_ROOT" ] && [ -z "$REPO" ] && [ -z "$RELEASE_URL" ]; then
        REPO="$DEFAULT_REPO"
    fi

    BIN_DIR="${PREFIX%/}/bin"
    [ "$BIN_DIR" = "/bin" ] && BIN_DIR="/bin"

    if [ "$SUBCOMMAND" = "server" ]; then
        case "$SERVER_ACTION" in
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
                do_server_deploy || exit 1
                exit 0
                ;;
        esac
    fi

    # Client subcommand
    STATE_DIR="$HOME_DIR/.config/lantao-proxy"
    STATE_FILE="$STATE_DIR/system-proxy.services"
    ENV_FILE="$STATE_DIR/env.sh"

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

    if [ "$SOURCE_COUNT" -eq 0 ]; then
        if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$CONFIG_PATH" ]; then
            error "client mode requires --link <lantao://...> (or an existing --config <client.toml>)"
        fi
        if [ "$DRY_RUN" -eq 1 ] && [ ! -f "$CONFIG_PATH" ]; then
            error "client mode requires --link <lantao://...> or positional <SOURCE>"
        fi
    fi
    if [ "$IMPORT_ONLY" -eq 1 ] && [ "$DAEMON" -eq 1 ]; then
        error "--import-only and --daemon cannot be combined"
    fi

    USE_SYSTEM_PROXY=0
    if [ "$IMPORT_ONLY" -eq 0 ]; then
        if [ "$SYSTEM_PROXY_MODE" = "yes" ]; then
            USE_SYSTEM_PROXY=1
        elif [ "$SYSTEM_PROXY_MODE" = "auto" ] && [ "$(uname -s)" = "Darwin" ]; then
            USE_SYSTEM_PROXY=1
        fi
    fi

    CLIENT_BIN="$(ensure_binary lantao-client 0)" || exit 1
    ABS_BIN="$(abs_path "$CLIENT_BIN")"
    ABS_CFG="$(abs_path "$CONFIG_PATH")"

    IMPORT_ARGS=()
    if [ "$SOURCE_COUNT" -eq 1 ]; then
        IMPORT_ARGS=("import" "$SOURCE" "--output" "$ABS_CFG")
        [ -n "$SOCKS_OVERRIDE" ] && IMPORT_ARGS+=("--socks" "$SOCKS_OVERRIDE")
        [ "$PREFER_TCP" -eq 1 ] && IMPORT_ARGS+=("--prefer-tcp")
        [ "$QUIC_WINDOW_PROFILE_EXPLICIT" -eq 0 ] || IMPORT_ARGS+=("--quic-window-profile" "$QUIC_WINDOW_PROFILE")
        [ "$DISABLE_QUIC" -eq 1 ] && IMPORT_ARGS+=("--disable-quic")
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        SOCKS_ADDR="${SOCKS_OVERRIDE:-127.0.0.1:1080}"
        parse_host_port "$SOCKS_ADDR"
        printf '[dry-run] mode: client\n'
        printf '[dry-run] config: %s\n' "$ABS_CFG"
        printf '[dry-run] system_proxy: %s\n' "$USE_SYSTEM_PROXY"
        if [ "${#IMPORT_ARGS[@]}" -gt 0 ]; then
            printf '[dry-run] %q' "$ABS_BIN"
            printf ' %q' "${IMPORT_ARGS[@]}"
            printf '\n'
        fi
        [ "$DAEMON" -eq 1 ] && printf '[dry-run] install & start background daemon\n'
        [ "$USE_SYSTEM_PROXY" -eq 1 ] && printf '[dry-run] enable OS system proxy (HTTP/HTTPS/SOCKS5): %s:%s\n' "$PROXY_HOST" "$PROXY_PORT"
        [ "$IMPORT_ONLY" -eq 0 ] && [ "$DAEMON" -eq 0 ] && printf '[dry-run] exec %q run --config %q\n' "$ABS_BIN" "$ABS_CFG"
        exit 0
    fi

    if [ "${#IMPORT_ARGS[@]}" -gt 0 ]; then
        "$ABS_BIN" "${IMPORT_ARGS[@]}"
    else
        printf 'Reusing existing client config: %s\n' "$ABS_CFG"
    fi
    SOCKS_ADDR="$(awk -F'"' '/^[[:space:]]*socks_listen[[:space:]]*=/ { print $2; found = 1; exit } END { if (!found) exit 1 }' "$ABS_CFG")"
    parse_host_port "$SOCKS_ADDR"
    [ "$IMPORT_ONLY" -eq 0 ] && write_env_file "$PROXY_HOST" "$PROXY_PORT"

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
            PLIST_PATH="$HOME_DIR/Library/LaunchAgents/com.lantao-proxy.client.plist"
            LOG_DIR="$HOME_DIR/Library/Logs/lantao-proxy"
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
            exit 0
        elif [ "$OS_NAME" = "Linux" ]; then
            if [ "$IS_ROOT" -eq 1 ]; then
                UNIT_PATH="/etc/systemd/system/lantao-client.service"
                CTL=("systemctl")
                TARGET="multi-user.target"
            else
                UNIT_PATH="$HOME_DIR/.config/systemd/user/lantao-client.service"
                CTL=("systemctl" "--user")
                TARGET="default.target"
            fi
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
            exit 0
        else
            error "--daemon is supported on macOS and Linux, not $OS_NAME"
        fi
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

        "$ABS_BIN" run --config "$ABS_CFG" &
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

    exec "$ABS_BIN" run --config "$ABS_CFG"
}

main "$@"
