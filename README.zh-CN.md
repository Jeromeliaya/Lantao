# Lantao 中文使用指南

[English](README.md) · **简体中文** · [项目仓库](https://github.com/Jeromeliaya/Lantao) · [下载 v0.1.4](https://github.com/Jeromeliaya/Lantao/releases/tag/v0.1.4)

Lantao 是一个使用 Rust 编写的代理程序，客户端在本机提供 SOCKS5 与 HTTP 混合代理端口，通过 **TCP/TLS 或 QUIC** 连接远端服务端。当前应用版本为 **0.1.4**，继承 Otter Proxy 的代码、Git 历史与上游署名，来源见 [NOTICE](NOTICE.md)。

新节点链接使用 `lantao://`，也能导入旧 `otter://`。帧体为手写 codec（v3 字节与原 bincode 完全一致，bincode 依赖已移除）；服务端双读 **wire v3/v4**（v0.0.7 起）；v0.1.4 起客户端默认 wire v4（邀请函缺省也随默认；服务端 v0.0.7 起双读，须先升级服务端，连未升级服务端请 pin `wire_version = 3`），协商失败直接失败不降级重试，见 [docs/wire-v4.md](docs/wire-v4.md)。Lantao 使用自定义认证协议，外层协商 `h2` / `http/1.1` / `h3` 不代表它可以充当标准 HTTP/2、HTTP/3 或 MASQUE 服务端。当前实现尚未经过正式安全审计。

## 目录

- [1. 先了解使用方式](#overview)
- [2. 下载与校验](#download)
- [3. 部署 Linux 服务端](#server)
- [4. 连接桌面客户端](#client)
- [5. 直接使用命令行](#cli)
- [6. 常用配置与运行模式](#configuration)
- [7. 从 Otter 迁移](#migration)
- [8. Android 集成](#android)
- [9. 常见问题](#troubleshooting)
- [10. 源码构建与验证](#development)
- [11. 许可](#license)

<a id="overview"></a>

## 1. 先了解使用方式

使用流程是：**部署远端服务端 → 安全传递节点链接 → 启动本地客户端 → 让应用使用本地代理**。

| 项目 | 默认行为 |
| --- | --- |
| 服务端程序 | `lantao-server` |
| 客户端程序 | `lantao-client` |
| 本地代理入口 | `127.0.0.1:1080`，同一端口支持 SOCKS5、HTTP CONNECT 和普通 HTTP 代理 |
| 桌面本地管理端口 | `127.0.0.1:38881`，供 `status` / `migrate` 使用 |
| 服务端默认端口 | TCP 443 与 UDP 443；部署时可修改 |
| 传输方式 | 默认优先 QUIC，可回退到 TCP/TLS，也可明确禁用 QUIC |
| 节点凭据 | 邀请中包含服务器地址、token 和固定的服务端证书 |

桌面客户端提供代理端口，应用需要显式使用代理或读取系统代理配置。它本身不接管所有系统流量。节点链接包含认证凭据，应像密码一样保管；服务端私钥 `server.key` 不需要交给客户端。

使用预编译程序无需安装 Rust。服务端一键部署面向 Linux VPS，后台服务依赖 systemd；macOS、Linux 和 Windows 均提供客户端脚本。服务器安全组与主机防火墙需要放行选定的 **TCP 端口**，使用 QUIC 时还要放行同号 **UDP 端口**。

<a id="download"></a>

## 2. 下载与校验

**稳定版**：v0.1.4 延续 PolyForm Noncommercial License 1.0.0（#39）——商业用途须事先取得版权持有者的单独许可，v0.1.0 及更早版本仍为 MIT；汇总 v0.1.3 之后的改动：客户端默认翻 wire v4（#47，服务端 v0.0.7 起双读、须先升级服务端，协商失败不降级，连未升级服务端 pin `wire_version = 3`），以及 HTTP 逐请求路由、IPv4/IPv6 地址竞速、mux 接收 credit 进程级预算（#48）。无需新增配置；默认安装现选择 v0.1.4。回滚需显式指定 --version v0.1.3（Windows：-Version v0.1.3）。

从 [Lantao v0.1.4 Release](https://github.com/Jeromeliaya/Lantao/releases/tag/v0.1.4) 下载与平台对应的文件：

| 平台 | 下载文件 |
| --- | --- |
| Linux x86_64 / AMD64 | [lantao-proxy-linux-x86_64.tar.gz](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-linux-x86_64.tar.gz) |
| Linux arm64 / aarch64 | [lantao-proxy-linux-aarch64.tar.gz](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-linux-aarch64.tar.gz) |
| macOS Apple Silicon | [lantao-proxy-darwin-aarch64.tar.gz](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-darwin-aarch64.tar.gz) |
| macOS Intel | [lantao-proxy-darwin-x86_64.tar.gz](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-darwin-x86_64.tar.gz) |
| Windows x86_64 | [lantao-proxy-windows-x86_64.zip](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-windows-x86_64.zip) |
| Android JNI，arm64-v8a 与 x86_64 | [lantao-proxy-android-jni.tar.gz](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/lantao-proxy-android-jni.tar.gz) |
| 全部归档的 SHA256 | [SHA256SUMS](https://github.com/Jeromeliaya/Lantao/releases/download/v0.1.4/SHA256SUMS) |

手动下载后先核对校验值，再解压。Linux 可执行 `sha256sum 文件名`，macOS 用 `shasum -a 256 文件名`，Windows PowerShell 用 `Get-FileHash .\文件名 -Algorithm SHA256`，与同一版本的校验清单中对应行比较。

部分安装入口会在校验清单不可用、清单没有对应条目或缺少校验工具时继续安装；需要确认校验已执行时，请手动完成上述检查。不要把旧 Otter 二进制与 Lantao 脚本混装。

两个 Linux 归档均为 **musl 静态程序**，不需要系统 glibc 或 musl 动态加载器。发布流程检查 ELF 中没有动态加载器、共享库依赖及 GLIBC 版本符号，并在 glibc 2.31 的 Debian bullseye 容器中运行实际 TCP/TLS、QUIC 转发测试。CPU 架构与 Linux 内核仍须满足 Rust 目标要求；这不代表所有旧发行版和内核均已实机验证。

<a id="server"></a>

## 3. 部署 Linux 服务端

以下部署示例默认选择最新稳定版本。在线安装默认先解析最新稳定 Release 标签，再核对已有程序或下载候选；查询失败会停止，不把任意旧程序当作最新版。显式 `--version v0.1.2` 可选择已发布的旧版，Windows 使用 `-Version v0.1.2`（v0.1.0 之前的 Release 已不再发布，不要指定更旧的标签）。候选程序通过身份和版本检查后才替换文件。本地 checkout 未指定发布源时是开发模式，`install.sh --from-source` 明确构建当前源码；Windows `-SkipBuild` 明确复用本地程序。`--offline` 仅跳过公网 IP 探测，Release 查询和下载仍需联网。安装后执行 `lantao-server --version` / `lantao-client --version` 核对实际版本。

默认最新版安装或显式回退：

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/install.sh -o lantao-install.sh
sudo bash ./lantao-install.sh --mode server --prefix /usr/local
# 需要旧版时：
sudo bash ./lantao-install.sh --version v0.1.2 --mode server --prefix /usr/local
```

安装只更新程序，保留配置、证书和 token；完成后重启已有服务。当前稳定版 v0.1.3 汇总 UDP/mux 改动与审查后加固，无协议版本升级、无需新增配置（v0.1.3 客户端默认仍说 wire v3、wire v4 可选；未发布的 main 已默认 v4，升级顺序见 [docs/wire-v4.md](docs/wire-v4.md)）；单分片 UDP 仍不可靠，多分片恢复仍为有界尽力而为；不宣称普遍提速。详见[更新说明](docs/releases/v0.1.3.md)和[性能指南](docs/performance.md)。

需要 Bash、curl、tar，以及安装服务的 root / sudo 权限。节点元数据的部分管理操作还会使用 Python 3。

### 3.1 下载统一入口并打开管理菜单

在 VPS 上执行：

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  -o lantao-bootstrap.sh
sudo bash ./lantao-bootstrap.sh menu --repo Jeromeliaya/Lantao
```

菜单可安装、显示节点链接、修改端口、启停服务、查看日志、升级、卸载和修改节点名称。**菜单 8 会重置证书及 token**，只是查看链接或更改名称时不需要使用它。

### 3.2 非交互部署

```bash
sudo bash ./lantao-bootstrap.sh server \
  --repo Jeromeliaya/Lantao \
  --port 443 --node-name "香港-01" --no-tune
```

脚本下载预编译程序、生成证书与邀请、写入配置，并在 root Linux 上自动安装和启动 systemd 服务，最后输出完整 `lantao://...` 链接。没有指定 `--advertise` 时会尝试探测公网 IP；省略 `--server-name` 时使用公布地址的主机部分，裸 IP 也可配合固定证书使用。

上例用 `--no-tune` 跳过内核调优。去掉该选项后，脚本会尝试写入 Linux BBR 与 UDP/TCP 缓冲参数；容器等环境可能不允许修改。`--no-tune` 只控制调优，不阻止安装程序或写入服务配置。

需要指定公布地址、SNI，或只开启 TCP/TLS 时：

```bash
sudo bash ./lantao-bootstrap.sh server \
  --repo Jeromeliaya/Lantao \
  --advertise 203.0.113.10:8443 --port 8443 \
  --server-name proxy.example.com --disable-quic --no-tune
```

`203.0.113.10` 和 `proxy.example.com` 是示例，执行前换成自己的地址或名称。IPv6 的带端口地址写成 `'[你的IPv6地址]:8443'`。客户端使用 `--advertise` 地址建立连接；`--server-name` 用于证书校验与 SNI，二者含义不同。

### 3.3 查看状态、链接和日志

root 使用默认参数时，配置目录为 `/etc/lantao-proxy`，程序安装在 `/usr/local/bin`，服务为 `lantao-server.service`：

```bash
sudo bash ./lantao-bootstrap.sh server --status
sudo lantao-server link --invitation /etc/lantao-proxy/invitation.json
sudo systemctl status lantao-server
sudo journalctl -u lantao-server -n 50 --no-pager
```

修改节点名称不会重建证书或 token，也不需要重启；修改端口需要同步安全组、防火墙并向客户端分发新链接：

```bash
sudo bash ./lantao-bootstrap.sh server --set-name "东京-01"
sudo bash ./lantao-bootstrap.sh server --change-port 8443
```

如果安装时用了 `--dir` 或 `--prefix`，后续管理继续传入相同的目录参数。不要为保留已有节点而添加 `--force`；该参数会允许覆盖配置和凭据。

### 3.4 升级与卸载

打开管理菜单的第 7 项升级。升级前备份配置目录，并确认新版本迁移说明。菜单默认目标为 `latest`；也可在提示中输入已发布的固定标签，例如 `v0.1.1` 回退。

只卸载程序和服务、保留配置：

```bash
sudo bash ./lantao-bootstrap.sh server --uninstall
```

只有明确需要删除证书、token 与配置时再添加 `--purge`；删除后不能依赖旧邀请恢复原身份。

<a id="client"></a>

## 4. 连接桌面客户端

将下面的 `'lantao://...'` 替换为服务端完整链接，并保留外层单引号。也可用旧 `otter://...` 或邀请 JSON 文件路径。

### 4.1 macOS / Linux

用普通用户执行以下命令，前台运行时便于查看日志：

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  | bash -s -- client --repo Jeromeliaya/Lantao \
      --link 'lantao://...'
```

需要后台运行时在同一命令末尾加 `--daemon`。macOS 使用当前用户的 LaunchAgent；Linux 使用 systemd，普通用户模式需要可用的 user session。没有后台服务环境时先使用前台模式。客户端默认配置写到 `~/.config/lantao-proxy/client.toml`，程序位于 `~/.local/bin`。

代理设置的行为分别是：

- **macOS**：默认尝试设置 HTTP、HTTPS 与 SOCKS 系统代理；不希望修改时加 `--no-system-proxy`。前台启用系统代理后，正常退出或 `Ctrl+C` 会尝试关闭对应代理。`--stop` 会停止后台服务，并关闭记录或自动检测到的网络服务上的 HTTP、HTTPS 与 SOCKS 代理；它不检查代理归属，也不恢复原配置，即使启动时使用过 `--no-system-proxy` 仍会执行关闭操作。
- **Linux**：默认提供本地代理与环境变量文件；需要时在应用中设置 `127.0.0.1:1080`。显式 `--system-proxy` 会尝试配置 GNOME 代理，需要对应桌面环境。在 GNOME 环境中，`--stop` 也会尝试关闭其系统代理，即使本次启动时没有设置代理。
- **终端程序**：不一定读取系统代理。可在当前 shell 执行 `source ~/.config/lantao-proxy/env.sh`，或为单个命令明确指定代理。

UDP 受限时，可在连接命令末尾加 `--disable-quic` 强制使用 TCP/TLS；`--prefer-tcp` 只是改变优先顺序。停止后台客户端：

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  | bash -s -- client --stop
```

### 4.2 Windows

在 PowerShell 5.1 或 PowerShell 7+ 执行：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Repo Jeromeliaya/Lantao -Link 'lantao://...' -Background
```

需要登录自启动时加 `-AutoStart`。不希望修改 Windows 系统代理时加 `-NoSystemProxy`；禁用 QUIC 用 `-DisableQuic`。

默认行为是备份当前用户的 WinINet 代理配置、启用 `127.0.0.1:1080` 代理，再运行后台客户端。它不会设置所有程序都使用代理，也不等同于 WinHTTP 或系统级流量接管。配置默认位于 `%APPDATA%\lantao-proxy`，程序位于 `%LOCALAPPDATA%\lantao-proxy`。

查看状态与停止：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Status
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Stop
```

`-Stop` 会停止脚本管理的后台进程、恢复备份的系统代理并移除脚本创建的自启动项。只恢复系统代理而保留客户端进程时用 `-UnsetSystemProxy`。需要终端环境变量时执行：

```powershell
. "$env:APPDATA\lantao-proxy\env.ps1"
```

停止客户端不会清除已载入当前 shell 的代理环境变量；如终端仍走已关闭的端口，打开新终端或清除对应变量。

### 4.3 验证实际请求

客户端运行后，用 curl 验证 SOCKS5 或 HTTP 代理：

```bash
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
curl --proxy http://127.0.0.1:1080 https://example.com/
```

Windows PowerShell 中用 `curl.exe`，避免旧版 PowerShell 把 `curl` 解释成其他命令。`socks5h://` 表示目标域名由代理侧处理。应同时确认客户端日志和目标响应，进程存在并不等于代理转发成功。

<a id="cli"></a>

## 5. 直接使用命令行

解压对应桌面归档，将其中的 `lantao-server` / `lantao-client` 放到 PATH，或使用程序的绝对路径。下面示例在同一工作目录中执行；在 Windows 上使用 `.exe` 后缀。

服务端生成配置并启动（将示例地址替换成实际地址；监听 443 需要相应权限）：

```bash
lantao-server setup --dir ./config --advertise 203.0.113.10:443 --port 443
lantao-server link --invitation ./config/invitation.json
lantao-server run --config ./config/server.toml
```

客户端先导入、再启动：

```bash
lantao-client import 'lantao://...' --output ./client.toml
lantao-client run --config ./client.toml
```

也可安全复制邀请 JSON 后执行 `lantao-client import ./invitation.json --output ./client.toml`。导入会写出客户端配置与固定证书；`run` 仅启动代理，不会自动修改系统代理。客户端启动后，在另一个终端查询：

```bash
lantao-client status --config ./client.toml
lantao-client status --config ./client.toml --json
```

状态输出保留活跃关联抗丢包计数 `udp_recovery`，新增累计计数 `udp_recovery_total`（包含已关闭关联，客户端重启后清零）。两者均包含 `nacks_sent`、`nacks_received`、`fragments_resent`、`messages_recovered`、`messages_abandoned`、`resend_misses`，以及新增的 `messages_sent`、`messages_dropped`、`duplicate_fragments_dropped`。发送/丢弃计数反映本地 Quinn 是否完整接受消息，并不代表网络丢包率或目标端交付；TCP 回退关联各项为 0。

状态 JSON 另含 `transport` 诊断对象（客户端启动以来的进程内累计值）：`dns_lookups`、`dns_cache_hits`、`dns_refresh_after_failure`、`connect_races`、`connect_races_timed_out`、`connect_attempts`、`connect_attempt_timeouts`、`connect_attempts_evicted`、`mux_pool_reused`、`mux_pool_scale_ups`、`mux_pool_fresh`、`mux_pool_evicted`、`quic_pool_reused`、`quic_pool_scale_ups`、`quic_pool_fresh`、`quic_pool_evicted`、`carrier_switches`。连接池淘汰包含已关闭、空闲过期和复用失败的条目。

`lantao-client connect 'lantao://...' --output ./client.toml` 将导入和前台启动合为一步。完整参数用以下命令查询：

```bash
lantao-server --help
lantao-server setup --help
lantao-client --help
lantao-client import --help
```

<a id="configuration"></a>

## 6. 常用配置与运行模式

先由 `setup` / `import` 生成配置，再按需修改并重启相应进程。以下是配置字段摘要，不是一份可直接启动的完整配置；字段定义见 [英文配置参考](README.md#configuration-reference)。

| 字段 | 默认值或作用 |
| --- | --- |
| 客户端 `socks_listen` | `127.0.0.1:1080`，SOCKS5 / HTTP 混合入口 |
| 客户端 `enable_admin` / `admin_listen` | 桌面默认开启，监听 `127.0.0.1:38881`；Android 默认关闭 |
| `enable_tcp` / `enable_quic` | 至少开启一种双方都支持的传输方式。客户端设为 `enable_quic = false` 时，启动时跳过 QUIC 的 UDP 套接字。双方允许 `allow_udp_tcp_fallback` 时，SOCKS5 的 UDP 请求仍可通过 TCP 转发 |
| 客户端 `pool_max_idle_secs` | 默认 120 秒，从最后一个请求结束时起计算空闲时间。到期自动回收连接，设为 `0` 可禁用连接池 |
| 客户端 `prefer_quic` | 默认 `true`，影响初始优先载体 |
| 客户端 `adaptive_carrier` | 默认 `true`，按新会话载体打开耗时采样选择；可设 `false` 保持配置偏好 |
| `session_buffer_budget_bytes` | 客户端默认 256 MiB、服务端 1 GiB 的准入额度；不是实际内存上限，详见[性能指南](docs/performance.md) |
| 客户端 `fast_path` | 默认 `true`，直通快速路径；`false` 使用可恢复字节流 |
| 客户端 `wire_version` | 默认 `4`（v0.1.3 及更早默认 `3`）；服务端 v0.0.7 起双读，新邀请函宣告 v4、缺省随默认；连未升级服务端 pin `3`；协商失败直接失败，不降级重试 |
| 客户端 `quic_cooldown_secs` | 默认 60 秒，QUIC 失败后的冷却期 |
| 服务端 `allow_private_targets` | 默认 `false`，限制访问内网、回环等目标 |
| 服务端 `blocked_ports` | 默认 `[25, 465, 587]`，优先于目标放行设置 |
| 服务端 `replay_window_secs` | 默认 120 秒，认证时间戳与 nonce 防重放窗口 |

默认的快速路径不提供进行中会话的主动载体迁移。需要研究或使用在线迁移时，先将客户端配置中的 `fast_path = false`，重启客户端，并确保 TCP 和 QUIC 均启用，再执行：

```bash
lantao-client migrate tcp --config ./client.toml
lantao-client migrate quic --config ./client.toml
```

这些命令通过本地 TCP 管理端口通信，不是远端 HTTP API。每次调用有 **5 秒总时限**，响应上限 **1 MiB**，且必须是 UTF-8。超时不代表已经被接收的迁移操作会回滚。

QUIC 默认窗口为每流接收 **8 MiB**、连接接收 **32 MiB**、发送 **16 MiB**。需要更大窗口时，服务端部署与客户端导入可用 `--quic-window-profile high`，Windows 脚本用 `-QuicWindowProfile high`，对应 **16 / 64 / 32 MiB**；应同时配置两端。已存在的配置不会仅因更换命令行参数就自动获得所有新默认值，请检查实际配置内容。

`UDP ASSOCIATE` 走 QUIC `DATAGRAM` 时，分片有效负载上限为 1150 字节（加 8 字节分片头后不超过接收端 1200 字节上限），多分片消息丢失任意一片都会触发接收端选择性重传请求（NACK）：首次等待 `clamp(RTT/4, 20–100 ms)`，重试间隔 `clamp(1.5×RTT, 40 ms–2.5 s)`，每条消息最多请求 2 次，发送端每个缓存消息最多重发 2 次，缓存上限为 128 条 / 2 MiB，TTL 为 `clamp(3×RTT, 5–15 秒)`。单分片消息保持普通不可靠 UDP 语义，不缓存也不重传；NACK 控制报文对旧版本对端无副作用，无需配置开关或升级 wire 版本。详见 [docs/udp-datagram-recovery.md](docs/udp-datagram-recovery.md)。

<a id="migration"></a>

## 7. 从 Otter 迁移

Lantao 沿用 wire v3，但程序名、服务名、配置目录与 Android ABI 名称已经变化。迁移顺序：

1. 备份原有配置、邀请、证书与私钥；保留原 token 和证书可避免要求现有客户端重新信任证书。
2. 用原客户端脚本关闭旧系统代理与后台进程；启动新服务前，停止占用相同 TCP/UDP、1080 或 38881 端口的旧进程。
3. 将配置复制到 Lantao 目录，检查 `cert_file` / `key_file` 的绝对路径或相对工作目录。Unix 私密文件权限应为 `0600`。
4. 使用 `lantao-server run` / `lantao-client run` 或指向该配置目录的脚本启动，验证真实代理请求，再禁用旧服务自启动。
5. 保留旧安装和备份一段时间，便于回退；不要用 `setup --force` 来保留旧身份。

Lantao 能导入旧 `otter://` 链接；旧客户端不一定识别新 `lantao://` 前缀，继续使用原邀请 JSON 或相同载荷的旧前缀链接。脚本不会自动迁走或卸载旧 Otter 安装。细节见 [迁移指南](docs/migrating-to-lantao.md)。

<a id="android"></a>

## 8. Android 集成

当前 Android 发布资产是 **JNI 集成库，不是可直接安装的 APK**。要求 Android 8.0 / API 26 及以上，提供 `arm64-v8a` 与 `x86_64`；原生库的 ELF 加载段按 16 KiB 对齐。

集成时需要一起更新：

- 原生库：`liblantao_android.so`，复制到应用的 `jniLibs/<ABI>`。
- Kotlin 包装：[LantaoProxy.kt](android/lib/src/main/kotlin/io/lantao/android/LantaoProxy.kt)，类名 `io.lantao.android.LantaoProxy`。
- R8 规则：[consumer-rules.pro](android/lib/consumer-rules.pro)，防止 native 方法与回调被改名。
- 出站连接保护：把 `VpnService.protect(fd)` 回调交给库，避免出站连接再次进入 TUN。

库在本机启动 SOCKS5 / HTTP 监听。系统级流量接管还需要 Android 系统服务、TUN 生命周期及 TUN-to-SOCKS 转发组件，单独调用 JNI 只提供本地代理监听。原 Otter 的 Kotlin 类、`.so` 与 C 符号不能与新版本混用；C 接口前缀为 `lantao_android_`。

详细步骤、Kotlin 示例、JSON 字段与 AAR 构建方法见 [Android 集成指南](android/README.md)。

<a id="troubleshooting"></a>

## 9. 常见问题

| 现象 | 优先检查 |
| --- | --- |
| 安装下载 404 | 仓库是否为 `Jeromeliaya/Lantao`、版本是否含 `v`、平台架构是否有对应资产；不要继续使用旧仓库下载地址 |
| `GLIBC_2.32` / `2.33` / `2.34 not found` | 很旧的 Linux 程序依赖 glibc 2.34；按下方命令换成当前稳定版静态程序 |
| 服务启动失败 | 查看 `journalctl -u lantao-server`；检查端口占用、证书/私钥路径和进程权限 |
| 代理端口连接被拒绝 | 客户端是否在运行、配置监听地址是否为预期值、1080 是否被其他程序占用 |
| 本地代理已监听但请求失败 | 核对公布地址、端口、安全组、token、固定证书及客户端日志；确认目标不在服务端访问限制内 |
| QUIC 失败、TCP 正常 | 核对 UDP 放行；先用 `--disable-quic` 或 `-DisableQuic` 验证 TCP 路径，再排查 UDP |
| 更换证书后旧客户端失败 | 固定证书已经变化，需要通过可信渠道重新分发邀请并导入 |
| `status` 无法连接 | 核对配置中的管理地址、`enable_admin`、管理端口冲突；它查询的是当前机器的客户端 |
| 停止后部分应用不能联网 | 检查系统代理是否仍指向关闭的端口；使用 `--stop` / `-Stop`，并检查当前终端的代理环境变量 |
| 访问内网或邮件端口失败 | 检查服务端目标策略；内网默认受限，25/465/587 默认被阻止 |
| 导入链接失败 | 确认复制的是完整链接、外层引号正确、没有聊天软件插入的换行；不要只复制显示名称 |

### 旧版程序的 GLIBC 错误恢复

很旧的 Linux 构建（静态 musl 归档之前）使用 GNU 目标，实际依赖的 GLIBC 符号最高为 2.34。使用原配置换成当前稳定版即可修复（v0.1.0 之前的 Release 已不再发布，不要指定旧标签）：

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/install.sh -o lantao-install.sh
sudo bash ./lantao-install.sh --repo Jeromeliaya/Lantao --mode server --prefix /usr/local
/usr/local/bin/lantao-server --version
```

该命令先验证新程序能启动，再替换服务端二进制，不生成或重置证书、token 和配置。升级前备份配置目录；安装完成后应显示当前稳定版版本号。如果已有 systemd 服务，执行 `sudo systemctl restart lantao-server`；如果上次在首次 setup 前就失败，请重新下载本文的 bootstrap 并正常部署。客户端换用 `--mode client`，两个程序一起修复用 `--mode both`。已有节点不需要使用 `--force`。

认证带有时间戳检查，客户端和服务端都应保持系统时间同步。排障时先验证 TCP，再验证 QUIC，并用明确的 curl 代理请求检查转发，便于区分“客户端没启动”“传输失败”和“应用未使用代理”。

<a id="development"></a>

## 10. 源码构建与验证

桌面源码构建需要 Rust **1.88 或更新版本**及平台本地编译工具链。下面使用 stable，并锁定依赖：

```bash
git clone https://github.com/Jeromeliaya/Lantao.git
cd Lantao
git switch --detach v0.1.4
cargo +stable build --release --locked --bins
```

产物位于 `target/release`，Windows 为 `.exe`。普通本机 Linux 构建仍会使用主机 libc；需要可移植静态程序时安装原生 musl C 工具链，按 [发布清单](docs/releasing.md#linux-static-build-and-runtime-gates) 使用 musl 目标构建并验证。Android 还需 SDK / NDK 等交叉编译环境，按 [Android 指南](android/README.md) 操作。

维护者在仓库根目录执行以下门槛，脚本版本检查需要 Python 3.11+：

```bash
python3 scripts/check-release-version.py
python3 scripts/test-linux-artifacts.py
bash scripts/test-installer-runtime.sh
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --all-targets
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p lantao-proxy --test quinn_assembler 'assembler::test::'
cargo +1.88.0 check --locked --workspace --all-targets
bash scripts/smoke-test.sh
```

每次发布由 CI 构建六个归档并核验 SHA256、平台架构和文件，Android 两 ABI 的 16 KiB 对齐与 JNI/C 导出也在发布门槛内检查；Linux 归档为静态 musl 构建并在旧 glibc 容器中做转发测试。其他平台有托管构建和静态产物检查记录，尚未逐平台实机运行。

进一步阅读：[wire v3 协议契约](docs/wire-v3.md)、[wire v4 编码](docs/wire-v4.md)、[发布清单](docs/releasing.md)、[实现概览](IMPLEMENTATION.md)。

<a id="license"></a>

## 11. 许可

自 v0.1.0 之后起，Lantao 按 [PolyForm Noncommercial License 1.0.0](LICENSE.md) 发布：该许可允许非商业用途（个人学习、研究、实验、教育、慈善、政府等，具体以许可条款为准），**任何商业用途必须事先取得版权持有者的单独许可**。如需商业授权，可通过 <https://github.com/Jeromeliaya> 联系维护者，或在本仓库提交 issue。

v0.1.0 及更早版本曾按 MIT 许可发布，已获得这些版本副本的用户仍可依 MIT 条款使用。第三方组件保留各自许可，详见 [NOTICE.md](NOTICE.md)。
