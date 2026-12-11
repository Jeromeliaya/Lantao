#!/bin/bash
# ============================================================
# lantao.sh — Lantao 一键部署脚本（argosbx 风格单文件）
# 功能：下载 Jeromeliaya/Lantao 预编译 release → 校验 → 安装
#       systemd → 可选内核调优 → 打印完整 lantao:// 节点链接
# 用法（本机或 VPS 上，root）：
#   bash lantao.sh                  # 交互式：问端口
#   bash lantao.sh port=8443        # 指定端口一键部署
#   bash lantao.sh port=8443 tgtoken=123456:ABC tgchat=123456789   # 部署并把节点链接推到 Telegram
#   bash lantao.sh st               # 查看服务状态
#   bash lantao.sh tg tgtoken=123456:ABC tgchat=123456789   # 只把当前节点链接补发到 Telegram
#   bash lantao.sh up               # 升级二进制（保留配置/证书/密钥）
#   bash lantao.sh rep port=9000    # 换端口重部署（保留配置）
#   bash lantao.sh del              # 卸载（保留配置）
#   bash lantao.sh del purge=yes    # 卸载并删配置
# 可组合的环境变量：
#   --version v0.0.2 或 ltv=v0.0.2  固定版本（默认取最新稳定 release）
#   notune=yes      跳过内核 BBR/UDP 调优
#   withclient=yes  同时安装 lantao-client systemd 服务（本机自用代理）
#   repo=owner/repo 换 GitHub 源（默认 Jeromeliaya/Lantao）
#   tgtoken=xxx     Telegram Bot Token（与 tgchat= 同时提供，部署完成后推送节点链接）
#   tgchat=xxx      Telegram 用户/群组 chat_id（也可写作 tgid=）
#   inv=/path/invitation.json   手动指定邀请文件（默认自动查找）
#   LANTAO_PREFIX=/usr/local       程序安装前缀
#   LANTAO_CONFIG_DIR=/etc/lantao-proxy   显式指定时只在此目录查找配置/邀请
#   LANTAO_SYSTEMD_DIR=/etc/systemd/system   服务文件目录
# ============================================================
set -uo pipefail
REPO=${LANTAO_REPO:-${repo:-Jeromeliaya/Lantao}}
VERSION=${LANTAO_VERSION:-${ltv:-''}}
TUNE=${notune:+no}
TUNE=${TUNE:-yes}
WITHCLIENT=${withclient:-no}
PURGE=${purge:-no}
TG_TOKEN=${tgtoken:-}
TG_CHAT=${tgchat:-${tgid:-}}
INV_OVERRIDE=${inv:-}

BIN_D="${LANTAO_PREFIX:-/usr/local}/bin"
CONF_D="${LANTAO_CONFIG_DIR:-/etc/lantao-proxy}"
UNIT_S="${LANTAO_SYSTEMD_DIR:-/etc/systemd/system}/lantao-server.service"
UNIT_C="${LANTAO_SYSTEMD_DIR:-/etc/systemd/system}/lantao-client.service"
say()  { echo -e "\033[32m[✔] $*\033[0m"; }
err()  { echo -e "\033[31m[✘] $*\033[0m"; }
info() { echo -e "\033[36m[i] $*\033[0m"; }

# ---------- 基础检查 ----------
[ "$(id -u)" = 0 ] || { err "必须 root 运行（VPS 上 sudo bash lantao.sh）"; exit 1; }
command -v curl >/dev/null || { err "缺少 curl，无法下载 release"; exit 1; }
command -v systemctl >/dev/null || { err "缺少 systemd，本脚本只支持 systemd 系统"; exit 1; }
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ASSET="lantao-proxy-linux-x86_64.tar.gz" ;;
  aarch64|arm64) ASSET="lantao-proxy-linux-aarch64.tar.gz" ;;
  *) err "不支持的架构：$ARCH（仅 linux x86_64/aarch64）"; exit 1 ;;
esac

# 取本机公网 IPv4（探测失败则报错，不能瞎部署）
PUBIP=$(curl -s --max-time 8 https://api.ipify.org)
[ -n "$PUBIP" ] || { err "探测公网 IP 失败，请检查 VPS 出网（代理/防火墙）"; exit 1; }

# ---------- 定位已有配置 ----------
find_conf() {
  local d unit_conf
  if [ -n "${LANTAO_CONFIG_DIR:-}" ]; then
    printf '%s\n' "$CONF_D"
    return
  fi
  # 优先跟随 systemd 单元实际使用的 --config 路径，避免 /etc 与 /opt 布局混用
  unit_conf=$(systemctl cat lantao-server 2>/dev/null | sed -n 's/.*--config[ =]\([^ ]*server\.toml\).*/\1/p' | head -1)
  if [ -n "$unit_conf" ] && [ -f "$unit_conf" ]; then
    dirname "$unit_conf"
    return
  fi
  # 兼容 /etc/lantao-proxy 和 /opt/lantao-proxy/server 两种布局
  for d in "$CONF_D" /opt/lantao-proxy/server; do
    [ -f "$d/server.toml" ] && { echo "$d"; return; }
  done
  echo "$CONF_D"
}
CONF=$(find_conf)

# 取邀请文件（优先与 server.toml 同目录；兼容旧布局，并可从 systemd 单元推断）
find_inv() {
  local d unit_conf
  if [ -n "${LANTAO_CONFIG_DIR:-}" ]; then
    [ ! -f "$CONF/invitation.json" ] || printf '%s\n' "$CONF/invitation.json"
    return 0
  fi
  for d in "$CONF" /etc/lantao-proxy /opt/lantao-proxy/server /opt/lantao-proxy \
           /usr/local/etc/lantao-proxy /root/.config/lantao-proxy ./config .; do
    [ -f "$d/invitation.json" ] && { echo "$d/invitation.json"; return; }
  done
  unit_conf=$(systemctl cat lantao-server 2>/dev/null | sed -n 's/.*--config[ =]\([^ ]*server\.toml\).*/\1/p' | head -1)
  if [ -n "$unit_conf" ]; then
    d=$(dirname "$unit_conf")
    [ -f "$d/invitation.json" ] && { echo "$d/invitation.json"; return; }
  fi
  unit_conf=$(systemctl cat lantao-server 2>/dev/null | sed -n 's/^WorkingDirectory=//p' | head -1)
  if [ -n "$unit_conf" ] && [ -f "$unit_conf/invitation.json" ]; then
    echo "$unit_conf/invitation.json"; return
  fi
  echo ""
}
INV=$(find_inv)

# ---------- 从 server.toml + 证书重建 invitation.json（不更换 token/证书） ----------
rebuild_invitation() {
  local toml="$CONF/server.toml" cert token port quic ip sni b64 tmp
  [ -f "$toml" ] || return 1
  token=$(sed -n 's/^token[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$toml" | head -1)
  cert=$(sed -n 's/^cert_file[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$toml" | head -1)
  port=$(sed -n 's/^listen_tcp[[:space:]]*=[[:space:]]*"[^:]*:\([0-9]*\)".*/\1/p' "$toml" | head -1)
  [ -n "$token" ] && [ -n "$cert" ] && [ -n "$port" ] || return 1
  case "$cert" in
    /*) ;;
    *) cert="$CONF/$cert" ;;
  esac
  [ -f "$cert" ] || return 1
  quic=$(sed -n 's/^enable_quic[[:space:]]*=[[:space:]]*\(true\|false\).*/\1/p' "$toml" | head -1)
  ip="$PUBIP"
  [ -n "$ip" ] || ip=$(curl -s --max-time 8 https://api.ipify.org)
  [ -n "$ip" ] || return 1
  sni=""
  if command -v openssl >/dev/null 2>&1; then
    sni=$(openssl x509 -inform DER -in "$cert" -noout -ext subjectAltName 2>/dev/null \
      | sed -n 's/.*DNS:\([^,]*\).*/\1/p' | head -1)
    [ -n "$sni" ] || sni=$(openssl x509 -inform DER -in "$cert" -noout -ext subjectAltName 2>/dev/null \
      | sed -n 's/.*IP Address:\([^,]*\).*/\1/p' | head -1)
  fi
  [ -n "$sni" ] || sni="$ip"
  b64=$(base64 -w0 "$cert")
  tmp=$(mktemp)
  {
    printf '{\n'
    printf '  "server": "%s:%s",\n' "$ip" "$port"
    printf '  "server_name": "%s",\n' "$sni"
    printf '  "token": "%s",\n' "$token"
    printf '  "certificate": "%s"' "$b64"
    [ "$quic" = false ] && printf ',\n  "enable_quic": false'
    printf '\n}\n'
  } > "$tmp"
  mv -f "$tmp" "$CONF/invitation.json"
  chmod 600 "$CONF/invitation.json" 2>/dev/null || true
  INV="$CONF/invitation.json"
  say "已从现有 server.toml + 证书重建 invitation.json（token/证书未改变）"
  return 0
}

# ---------- 子命令：状态 ----------
do_status() {
  info "=== Lantao 状态 ==="
  if [ -f "$CONF/server.toml" ]; then
    info "配置文件：$CONF/server.toml"
  fi
  for u in lantao-server lantao-client; do
    if systemctl list-unit-files | grep -q "^${u}\.service"; then
      st=$(systemctl is-active "$u" 2>/dev/null)
      en=$(systemctl is-enabled "$u" 2>/dev/null)
      if [ "$st" = active ]; then say "$u：运行中（开机自启：$en）"; else err "$u：未运行（$st），可 systemctl start $u 启动"; fi
    fi
  done
  ss -tulnp 2>/dev/null | grep -E 'lantao-(server|client)' && true
  if [ -n "$INV" ] || [ -f "$CONF/server.toml" ]; then
    print_link
  else
    info "未找到 invitation.json（先跑一次部署生成）"
  fi
  return 0
}

# ---------- Telegram 推送（可选，失败不影响部署结果） ----------
send_telegram() {
  local text="$1" resp
  [ -n "$TG_TOKEN" ] && [ -n "$TG_CHAT" ] || return 0
  command -v curl >/dev/null || { err "缺少 curl，无法推送 Telegram"; return 1; }
  info "正在推送节点链接到 Telegram（chat_id=$TG_CHAT）…"
  resp=$(curl -sS --max-time 15 -X POST \
    "https://api.telegram.org/bot${TG_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TG_CHAT}" \
    --data-urlencode "text=${text}" 2>&1) || {
      err "Telegram 推送失败（网络错误）：$resp"
      return 1
    }
  if printf '%s' "$resp" | grep -q '"ok"[[:space:]]*:[[:space:]]*true'; then
    say "节点链接已推送到 Telegram（chat_id=$TG_CHAT）"
  else
    err "Telegram 推送失败：$resp"
    return 1
  fi
}

# ---------- 完整节点链接（CLI 的 link 会打省略号，必须自己重建） ----------
print_link() {
  local inv="$INV"
  if [ -z "$inv" ] || [ ! -f "$inv" ]; then
    if rebuild_invitation && [ -f "$INV" ]; then
      inv="$INV"
    else
      err "未找到 invitation.json，且无法从 $CONF/server.toml 重建（可用 inv=/路径/invitation.json 指定）"
      return 1
    fi
  fi
  local srv host b64 link
  srv=$(sed -n 's/.*"server"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$inv" | head -1)
  case "$srv" in
    \[*\]) host=${srv} ;;                    # IPv6 [::1]:443 → 保留中括号
    *) host=${srv%%:*} ;;                    # IPv4/域名:port → 去端口
  esac
  b64=$(base64 -w0 "$inv")
  link="lantao://${b64}#${host}"
  echo
  info "完整节点链接（lantao://，自包含证书+密钥，请通过可信渠道分发）："
  echo "$link"
  info "客户端一键（macOS/Linux）：先下载 lantao-client，再 lantao-client import '<上面链接>' 后运行"
  if [ -n "$TG_TOKEN" ] && [ -n "$TG_CHAT" ]; then
    send_telegram "$link"
  fi
}

# ---------- 下载 + 校验 + 安装 ----------
validate_binary() {
  local candidate="$1" bin_name="$2" requested="${3:-latest}" output reported
  [ -x "$candidate" ] || { err "$candidate 不可执行"; return 1; }
  if ! output=$("$candidate" --version 2>&1); then
    err "$candidate --version 执行失败：$output"
    return 1
  fi
  output="${output%$'\r'}"
  if [[ ! "$output" =~ ^${bin_name}[[:blank:]]+v?([0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?)$ ]]; then
    err "$bin_name --version 输出不符：$output"
    return 1
  fi
  reported="${BASH_REMATCH[1]}"
  [ "$requested" = latest ] || [ "${requested#v}" = "$reported" ] || { err "$candidate 版本为 $reported，预期 $requested"; return 1; }
}

do_download() (
  local tag WORK install_tmp="" bin old_bin expected actual pkg
  local -a committed=()
  if [ -n "$VERSION" ] && [ "$VERSION" != latest ]; then tag=$VERSION; else
    tag=$(curl -fsSL --max-time 15 "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1) \
      || { err "获取最新 release 失败"; return 1; }
    [ -n "$tag" ] || { err "获取最新 release 失败（GitHub API 被墙？可用 ltv=版本 指定）"; return 1; }
  fi
  [[ "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]] || { err "release tag 无效：$tag"; return 1; }
  info "目标版本：$tag（架构 $ARCH）"
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/lantao-install.XXXXXX") || { err "无法创建下载临时目录"; return 1; }
  trap 'rm -rf "${WORK:?}"; [ -z "$install_tmp" ] || rm -rf "${install_tmp:?}"' EXIT
  info "下载 release 与 SHA256SUMS…"
  curl -fsSL -o "$WORK/$ASSET" "https://github.com/$REPO/releases/download/$tag/$ASSET" \
    || { err "下载 $ASSET 失败（网络或该版本无此资产）"; return 1; }
  curl -fsSL -o "$WORK/SHA256SUMS" "https://github.com/$REPO/releases/download/$tag/SHA256SUMS" \
    || { err "下载 SHA256SUMS 失败"; return 1; }
  # CRLF 安全校验（必须用与 SHA256SUMS 完全一致的文件名）
  expected=$(grep -F "$ASSET" "$WORK/SHA256SUMS" | tr -d '\r' | awk '{print $1}' | head -1) \
    || { err "读取 SHA256SUMS 失败"; return 1; }
  actual=$(sha256sum "$WORK/$ASSET" | awk '{print $1}') || { err "计算 SHA256 失败"; return 1; }
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    err "SHA256 校验失败（expected=$expected actual=$actual），已中止安装"
    return 1
  fi
  say "SHA256 校验通过"
  tar xzf "$WORK/$ASSET" -C "$WORK" || { err "解压 release 失败"; return 1; }
  pkg="$WORK/$(basename "$ASSET" .tar.gz)"
  for bin in lantao-server lantao-client; do
    validate_binary "$pkg/$bin" "$bin" "$tag" || return 1
  done
  install -d "$BIN_D" || { err "无法创建安装目录 $BIN_D"; return 1; }
  install_tmp=$(mktemp -d "$BIN_D/.lantao-install.XXXXXX") || { err "无法创建安装临时目录"; return 1; }
  for bin in lantao-server lantao-client; do
    [ ! -d "$BIN_D/$bin" ] || { err "$BIN_D/$bin 是目录"; return 1; }
    install -m 0755 "$pkg/$bin" "$install_tmp/$bin" || { err "准备 $bin 安装失败"; return 1; }
    if [ -e "$BIN_D/$bin" ] || [ -L "$BIN_D/$bin" ]; then
      cp -pP "$BIN_D/$bin" "$install_tmp/old-$bin" || { err "备份 $bin 失败"; return 1; }
    fi
  done
  for bin in lantao-server lantao-client; do
    if ! mv -f "$install_tmp/$bin" "$BIN_D/$bin"; then
      err "安装 $bin 失败，恢复已有二进制"
      for old_bin in "${committed[@]}"; do
        if [ -e "$install_tmp/old-$old_bin" ] || [ -L "$install_tmp/old-$old_bin" ]; then
          mv -f "$install_tmp/old-$old_bin" "$BIN_D/$old_bin" || err "恢复 $old_bin 失败"
        else
          rm -f "$BIN_D/$old_bin"
        fi
      done
      return 1
    fi
    committed+=("$bin")
  done
  say "二进制已安装：$BIN_D/lantao-server、lantao-client（$tag）"
)

# ---------- 生成/保留配置 ----------
do_config() {
  local port="$1"
  if [ -f "$CONF/server.toml" ]; then
    if [ -z "$INV" ] || [ ! -f "$INV" ]; then
      info "检测到 server.toml 但缺少 invitation.json，尝试从现有证书重建（不更换密钥）…"
      rebuild_invitation || { err "无法重建 invitation.json，请检查 $CONF/server.toml 与证书文件"; exit 1; }
    else
      say "检测到已有配置 $CONF（保留 token/证书，老节点链接继续有效）"
      [ -f "$CONF/invitation.json" ] || cp -f "$INV" "$CONF/invitation.json" || { err "复制邀请文件失败"; return 1; }   # 旧布局补齐邀请文件
    fi
  else
    info "首次部署，生成证书 + 随机密钥…"
    "$BIN_D/lantao-server" setup --advertise "$PUBIP:$port" --dir "$CONF" --port "$port" >/dev/null \
      || { err "lantao-server setup 执行失败"; return 1; }
    [ -f "$CONF/server.toml" ] || { err "lantao-server setup 执行失败"; exit 1; }
    [ -f "$CONF/invitation.json" ] || rebuild_invitation || { err "invitation.json 生成失败"; exit 1; }
    say "配置已生成：$CONF（server.toml / 证书 / invitation.json）"
  fi
  # 端口对齐（改端口场景：改 server.toml + invitation.json，保留密钥）
  local curport
  curport=$(sed -n 's/^listen_tcp[[:space:]]*=[[:space:]]*"[^:]*:\([0-9]*\)".*/\1/p' "$CONF/server.toml" | head -1)
  if [ -n "$curport" ] && [ "$curport" != "$port" ]; then
    sed -i "s|^listen_tcp = .*|listen_tcp = \"0.0.0.0:$port\"|; s|^listen_quic = .*|listen_quic = \"0.0.0.0:$port\"|" "$CONF/server.toml" || return 1
    sed -i "s|\"server\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"server\": \"$PUBIP:$port\"|g" "$CONF/invitation.json" || return 1
    say "端口已从 $curport 改为 $port（token/证书保持不变）"
  fi
}

# ---------- systemd ----------
do_systemd() {
  validate_binary "$BIN_D/lantao-server" lantao-server "${VERSION:-latest}" || return 1
  if [ "$WITHCLIENT" = yes ]; then
    validate_binary "$BIN_D/lantao-client" lantao-client "${VERSION:-latest}" || return 1
  fi
  cat > "$UNIT_S" <<EOF
[Unit]
Description=Lantao Server (TCP/TLS + QUIC)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$CONF
ExecStart=$BIN_D/lantao-server run --config $CONF/server.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
MemoryMax=512M
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  [ "$?" -eq 0 ] || { err "写入服务文件失败"; return 1; }
  systemctl daemon-reload || return 1
  systemctl enable -q lantao-server || return 1
  systemctl restart lantao-server || return 1
  sleep 1
  if [ "$(systemctl is-active lantao-server)" = active ]; then
    say "lantao-server 已启动并设为开机自启"
  else
    err "lantao-server 启动失败，journalctl -u lantao-server -n 30 查看原因"
    exit 1
  fi
  if [ "$WITHCLIENT" = yes ]; then
    cat > "$UNIT_C" <<EOF
[Unit]
Description=Lantao Client (SOCKS5 + Local Admin)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_D/lantao-client run --config $CONF/client.toml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    [ "$?" -eq 0 ] || { err "写入客户端服务文件失败"; return 1; }
    systemctl daemon-reload || return 1
    systemctl enable -q lantao-client || return 1
    systemctl restart lantao-client || return 1
    [ "$(systemctl is-active lantao-client)" = active ] && say "lantao-client 已启动（本机 127.0.0.1:1080）" || { err "lantao-client 启动失败（缺 client.toml 可先 lantao-client import 生成）"; return 1; }
  fi
}

# ---------- 内核调优（BBR + 16MiB UDP 缓冲，非致命） ----------
do_tune() {
  [ "$TUNE" = yes ] || { info "跳过内核调优（notune=yes）"; return; }
  local cc
  cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
  if [ "$cc" = bbr ] && sysctl -n net.core.rmem_max 2>/dev/null | grep -q '^16777216$'; then
    say "内核已是 BBR + 16MiB 缓冲，无需调优"
    return
  fi
  info "应用内核调优：BBR 拥塞控制 + 16MiB UDP/TCP 缓冲…"
  cat > /etc/sysctl.d/99-lantao-proxy.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
EOF
  sysctl -p /etc/sysctl.d/99-lantao-proxy.conf >/dev/null 2>&1 \
    && say "内核调优已写入并生效" \
    || err "内核调优未生效（容器/OpenVZ 常见，不影响服务运行，QUIC 仍可用）"
}

# ---------- 部署主流程 ----------
do_deploy() {
  local port="${1:-}"
  if [ -z "$port" ]; then
    read -rp "请输入监听端口（默认 443，VPS 上 443 常被 nginx 占用可填 8443）: " port
    port="${port:-443}"
  fi
  info "=== 开始部署 Lantao（端口 $port）==="
  if [ -n "$TG_TOKEN" ] && [ -n "$TG_CHAT" ]; then
    info "Telegram 推送已启用（chat_id=$TG_CHAT）"
  else
    info "Telegram 推送未启用（未提供 tgtoken/tgchat）"
  fi
  do_download || return 1
  do_config "$port" || return 1
  do_systemd || return 1
  do_tune
  echo
  say "部署完成！服务：systemctl status lantao-server"
  print_link
  info "客户端 Windows 一键（PowerShell）："
  info "  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/$REPO/main/scripts/connect-client.ps1))) -Link '<上面链接>' -Background"
  info "客户端 macOS/Linux 一键："
  info "  curl -fsSL https://raw.githubusercontent.com/$REPO/main/scripts/bootstrap.sh | bash -s -- client --link '<上面链接>'"
}

# ---------- 卸载 ----------
do_uninstall() {
  local unit service
  for unit in "$UNIT_S" "$UNIT_C"; do
    service="${unit##*/}"
    service="${service%.service}"
    systemctl stop "$service" 2>/dev/null; systemctl disable "$service" 2>/dev/null
    rm -f "$unit"
  done
  systemctl daemon-reload
  rm -f "$BIN_D/lantao-server" "$BIN_D/lantao-client"
  say "服务与二进制已移除"
  if [ "$PURGE" = yes ]; then
    rm -rf "$CONF"
    say "配置目录 $CONF 已删除（所有节点链接立即失效）"
  else
    info "配置保留在 $CONF（含密钥，需要时可直接重装服务）"
  fi
}

# ---------- 解析参数（argosbx 风格：键值对 + 位置子命令） ----------
SUB=''
PORT=''
while [ "$#" -gt 0 ]; do
  a="$1"
  shift
  case "$a" in
    st|status|stat) SUB=st ;;
    tg|push) SUB=tg ;;
    up|upgrade) SUB=up ;;
    rep|change) SUB=rep ;;
    del|uninstall|rm) SUB=del ;;
    port=*) PORT=${a#port=} ;;
    purge=yes) PURGE=yes ;;
    notune=yes) TUNE=no ;;
    withclient=yes) WITHCLIENT=yes ;;
    tgtoken=*) TG_TOKEN=${a#tgtoken=} ;;
    tgchat=*) TG_CHAT=${a#tgchat=} ;;
    tgid=*) TG_CHAT=${a#tgid=} ;;
    inv=*) INV_OVERRIDE=${a#inv=} ;;
    --version) [ "$#" -gt 0 ] || { err "--version 需要版本号"; exit 1; }; VERSION="$1"; shift ;;
    --version=*) VERSION=${a#--version=} ;;
    ltv=*) VERSION=${a#ltv=} ;;
    repo=*) REPO=${a#repo=} ;;
    help|-h|--help)
      sed -n '2,24p' "$0"; exit 0 ;;
    *) info "忽略未知参数：$a" ;;
  esac
done

# 手动指定邀请文件时覆盖自动查找结果
if [ -n "$INV_OVERRIDE" ]; then
  if [ ! -f "$INV_OVERRIDE" ]; then
    err "inv= 指定的文件不存在：$INV_OVERRIDE"
    exit 1
  fi
  INV=$INV_OVERRIDE
fi

# Telegram 凭证必须成对出现，避免部署完才发现没推送
if { [ -n "$TG_TOKEN" ] && [ -z "$TG_CHAT" ]; } || { [ -z "$TG_TOKEN" ] && [ -n "$TG_CHAT" ]; }; then
  err "Telegram 推送需同时提供 tgtoken= 和 tgchat=（例：tgtoken=123456:ABC... tgchat=123456789）"
  exit 1
fi

case "$SUB" in
  st)  do_status ;;
  tg)  if [ -z "$TG_TOKEN" ] || [ -z "$TG_CHAT" ]; then
         err "补发链接需提供 tgtoken= 和 tgchat=（例：bash lantao.sh tg tgtoken=123456:ABC tgchat=123456789）"
         exit 1
       fi
       print_link ;;
  up)  info "升级中（保留 $CONF 配置与密钥）…"; do_download || exit 1; do_systemd || exit 1; say "升级完成"; print_link ;;
  del) do_uninstall ;;
  rep) [ -z "$PORT" ] && { err "rep 换端口需带 port=新端口，例：bash lantao.sh rep port=9000"; exit 1; }
      info "换端口重部署（保留配置）…"; do_download || exit 1; do_config "$PORT" || exit 1; do_systemd || exit 1; do_tune; print_link ;;
  '')  do_deploy "$PORT" || exit 1 ;;
esac
exit 0
