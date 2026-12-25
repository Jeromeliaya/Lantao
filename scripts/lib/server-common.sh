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
