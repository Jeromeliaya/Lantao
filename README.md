# Lantao

**English** · [简体中文使用指南](README.zh-CN.md)

Lantao is maintained at [Jeromeliaya/Lantao](https://github.com/Jeromeliaya/Lantao); the current stable release is [v0.1.3](https://github.com/Jeromeliaya/Lantao/releases/tag/v0.1.3). It continues the Otter Proxy codebase with its existing Git history and upstream attribution preserved; see [NOTICE.md](NOTICE.md) and the [migration guide](docs/migrating-to-lantao.md).

[Lantao v0.1.3](https://github.com/Jeromeliaya/Lantao/releases/tag/v0.1.3) collects the work after v0.1.2: mux idle-timer re-arming, lower-overhead UDP datagrams with `udp_recovery` counters and 1150-byte fragments, CI rustdoc/release-library/Android AAR checks, and post-review hardening of local TCP delivery, target ACL embedded-address policy, replay timestamps, HTTP proxy headers and UDP resend caching, with no protocol or configuration change. It remains under the PolyForm Noncommercial License 1.0.0 adopted in v0.1.1 (v0.1.0 and earlier remain MIT). In v0.1.3 wire v4 is an opt-in server dual-read feature with clients defaulting to v3; on unreleased `main` the client default has flipped to v4 (servers dual-read since v0.0.7 — upgrade the server first, or pin `wire_version = 3`) — see [docs/wire-v4.md](docs/wire-v4.md). New node links use `lantao://`; clients also import existing `otter://` links.

Lantao is a Rust dual-carrier proxy (`VERSION = 3`) built with Tokio, Rustls, and Quinn. It exposes a single local mixed inbound listener (`SOCKS5` `CONNECT` / `UDP ASSOCIATE`, HTTP `CONNECT`, and plain HTTP) whose TCP proxy sessions run over stealth **TLS 1.3** (`h2` / `http/1.1` ALPN, multiplexed over pooled TCP/TLS carriers) and **QUIC** (`h3` ALPN, **BBR** congestion control) with a TUIC-grade **0-RTT `Mode::Direct` fast path** (default), optional live mid-stream carrier migration (`fast_path = false`), HMAC-SHA256 replay protection, and zero-oracle web fallback.

> **Scope note:** While Lantao accepts standard SOCKS5 and HTTP proxy clients locally and mimics standard TLS 1.3 / ALPN (`h2`, `http/1.1`, `h3`) externally, its carrier framing is a custom authenticated protocol rather than HTTP/2 or MASQUE, and it is an experimental implementation rather than a formally audited release.

## One-Click Deployment, Bare-IP Setup & Client Direct Connect

### Option A: Single-Command Interactive Server Menu & Bootstrap (`scripts/bootstrap.sh`)

After publishing a GitHub Release (`v*` tag via [.github/workflows/release.yml](.github/workflows/release.yml)), blank Linux VPSes as well as macOS, Linux, and Windows clients can deploy, manage, and connect with **zero Rust compilation**:

```bash
# Interactive Server Management Menu (recommended — zero extra flags required):
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh | sudo bash
```

Running `bootstrap.sh` with no arguments (or `bootstrap.sh menu` / `bootstrap.sh server --menu`) displays a live **Status Dashboard** (installed version, systemd service status & PID, public IPv4/IPv6, advertised address, SNI & node name, QUIC windows, listen ports, transport mode, fallback address, and Linux kernel network tuning status showing TCP congestion control & UDP `rmem_max`) and a numbered interactive management menu:

1. **安装 / 部署服务端** — Prompt for port, optional custom SNI (enter for bare IP), node name, QUIC window profile, QUIC enable/disable, optional `fallback_addr`, install binary, automatically tune Linux kernel BBR + 16 MiB UDP/TCP socket buffers (unless `--no-tune`), configure & start systemd, and print `lantao://` node link.
2. **查看节点链接与客户端命令** — Show `lantao://` link and one-click client commands.
3. **修改监听端口** — Update `listen_tcp` and non-empty `listen_quic` in `server.toml` plus `invitation.json` (preserving IPv4/IPv6 brackets, `token`, and TLS cert/key), restart systemd if active, and print the updated `lantao://` link.
4. **启动 / 重启服务端** / 5. **停止服务端** / 6. **查看服务状态与日志** (`systemctl status` + `journalctl -u lantao-server -n 50`).
7. **更新服务端版本** — Upgrade `lantao-server` binary while preserving config/cert/token and restart service.
8. **重置节点密钥与配置** — Regenerate Bearer token & certificate (`--force`) after confirmation.
9. **卸载服务端** — Stop/disable/remove systemd unit, remove binary, and optionally purge config directory.
10. **优化内核网络 (开启 BBR 与大 UDP 缓冲)** — Write `/etc/sysctl.d/99-lantao-proxy.conf` (`fq` qdisc, `bbr`, 16 MiB `rmem_max`/`wmem_max` & TCP buffer ceiling, 2 MiB default buffers) and apply via `sysctl -p` (non-fatal inside restricted containers/OpenVZ).

11. **设置/修改节点名称 (Set node name)** — Rename the node without rotating keys or restarting the server; leave blank to use SNI/IP.

Non-interactive one-click commands are also supported (when invoked remotely without `--repo`, `server`/`menu` mode defaults to `Jeromeliaya/Lantao`, overridable via `--repo` or `LANTAO_REPO`):

```bash
# Non-interactive server deploy (bare IP auto-detected, auto-tunes Linux BBR + 16 MiB UDP buffers & starts systemd):
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  | sudo bash -s -- server --port 443

# Deploy without modifying Linux sysctl settings:
sudo ./scripts/bootstrap.sh server --port 443 --no-tune

# Server management subcommands (non-interactive):
sudo ./scripts/bootstrap.sh server --status
sudo ./scripts/bootstrap.sh server --tune-network
sudo ./scripts/bootstrap.sh server --change-port 8443
sudo ./scripts/bootstrap.sh server --uninstall --purge --yes

# Client (macOS/Linux: installs binary, imports lantao:// link, starts background LaunchAgent/systemd,
# and automatically configures macOS HTTP + HTTPS + SOCKS5 system proxy):
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  | bash -s -- client --repo Jeromeliaya/Lantao --link 'lantao://...' --daemon

# One-click disable system proxy & stop background client (macOS/Linux):
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/bootstrap.sh \
  | bash -s -- client --stop
```

On **Windows (PowerShell 5.1 or PowerShell 7+)**, no repository clone or Rust toolchain is required either—the remote one-click command downloads `lantao-proxy-windows-x86_64.zip` from GitHub Releases (verifying `SHA256SUMS`), imports the `lantao://` link, configures the per-user Windows WinINet system proxy (`127.0.0.1:1080`), and keeps it running:

```powershell
# Windows remote one-click (hidden background process + Windows system proxy):
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Link 'lantao://...' -Background

# Windows remote one-click (add -AutoStart to launch automatically on Windows sign-in via HKCU Run):
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Link 'lantao://...' -Background -AutoStart

# Windows remote one-click (check status, disable system proxy, or stop background client):
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Status
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Stop
```

> If no prebuilt release exists yet, pass `--install-rust` to let `bootstrap.sh` install Rust via `rustup` and build from source automatically.

### Option B: Local Repository Scripts (`deploy-server.sh`, `connect-client.sh`, `connect-client.ps1`)

On the server, `scripts/deploy-server.sh` installs `lantao-server`, generates configuration, certificate, and invitation, automatically applies Linux BBR + 16 MiB UDP/TCP buffer sysctl tuning on root Linux (`/etc/sysctl.d/99-lantao-proxy.conf`, non-fatal in restricted containers; pass `--no-tune` to opt out), and prints a single-line `lantao://...` node link. It also supports the same interactive management menu (`--menu`, including option `10` for one-click kernel tuning) and non-interactive management flags (`--status`, `--tune-network`, `--change-port <port>`, `--uninstall [--purge] [--yes]`). **Bare-IP deployment works out of the box** (omitting `--advertise` auto-detects public IPv4/IPv6; omitting `--server-name` uses the bare IP with pinned certificate over both TLS 1.3 and QUIC, or you can supply any custom `--server-name <domain>` for TLS SNI camouflage without DNS). Pass `--systemd` on Linux root to start it immediately as a service, or `--run` for foreground execution:

```bash
# Interactive server management menu:
sudo ./scripts/deploy-server.sh --menu

# Bare-IP auto-detect + automatic Linux BBR/16 MiB UDP tuning + systemd service:
sudo ./scripts/deploy-server.sh --port 443 --systemd

# Bare-IP + custom SNI + fallback + TCP/TLS-only (disable_quic is encoded in lantao:// link):
sudo ./scripts/deploy-server.sh --advertise 203.0.113.10:443 --server-name cdn.example.test --fallback-addr 127.0.0.1:8080 --disable-quic --systemd

# Check status, apply kernel tuning on existing VPS, change port (preserving token/cert), or uninstall:
sudo ./scripts/deploy-server.sh --status
sudo ./scripts/deploy-server.sh --tune-network
sudo ./scripts/deploy-server.sh --change-port 8443
sudo ./scripts/deploy-server.sh --uninstall --purge --yes
```

Copy the printed `lantao://...` link to the client and run the one-click connector (opens a local mixed **SOCKS5 + HTTP/HTTPS** proxy at `127.0.0.1:1080` and automatically enables macOS HTTP + HTTPS + SOCKS5 system proxy, with automatic restore on `Ctrl+C` in foreground mode):

```bash
./scripts/connect-client.sh --link 'lantao://...'            # foreground (+ auto macOS system proxy, restores on Ctrl+C)
./scripts/connect-client.sh --link 'lantao://...' --daemon   # macOS LaunchAgent / Linux systemd + system proxy
./scripts/connect-client.sh --stop                          # disable system proxy and stop background client
./scripts/connect-client.sh --link 'lantao://...' --no-system-proxy --prefer-tcp --socks 127.0.0.1:1080
```

For terminal tools (`curl`, `git`, `brew`, etc.) that read environment variables instead of macOS System Proxy, `connect-client.sh` also writes `~/.config/lantao-proxy/env.sh` (`source ~/.config/lantao-proxy/env.sh`).

On **Windows**, run `scripts\connect-client.ps1` in PowerShell 5.1 or PowerShell 7+. It backs up your previous per-user WinINet registry settings (`HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings`) to `%APPDATA%\lantao-proxy\system-proxy.backup.json`, enables the Windows HTTP/HTTPS system proxy (`127.0.0.1:1080`) with instant WinINet refresh (`InternetSetOptionW`), and automatically restores your pre-Lantao proxy settings on `Ctrl+C` (foreground), `-Stop`, or `-UnsetSystemProxy`:

```powershell
.\scripts\connect-client.ps1 -Link 'lantao://...'                      # foreground (+ auto WinINet system proxy, restores on Ctrl+C)
.\scripts\connect-client.ps1 -Link 'lantao://...' -Background          # hidden background process + WinINet system proxy
.\scripts\connect-client.ps1 -Link 'lantao://...' -Background -AutoStart
.\scripts\connect-client.ps1 -Status                                  # show client process, WinINet proxy, and AutoStart status
.\scripts\connect-client.ps1 -UnsetSystemProxy                        # restore Windows WinINet proxy only
.\scripts\connect-client.ps1 -Stop                                    # restore WinINet proxy, stop background client, remove AutoStart
.\scripts\connect-client.ps1 -Link 'lantao://...' -NoSystemProxy -PreferTcp -Socks 127.0.0.1:1080
```

For PowerShell / Command Prompt CLI tools (`curl.exe`, `git`, `gh`, `winget`, etc.), `connect-client.ps1` also writes `%APPDATA%\lantao-proxy\env.ps1` (`. "$env:APPDATA\lantao-proxy\env.ps1"`) and `%APPDATA%\lantao-proxy\env.cmd`.

Or directly via the compiled CLIs:

```bash
lantao-server setup --advertise 203.0.113.10:443             # --server-name optional (defaults to bare IP)
lantao-server link --invitation ./config/invitation.json
lantao-client connect 'lantao://...' --output ./client.toml
lantao-client connect 'lantao://...' --prefer-tcp --socks 127.0.0.1:1080
```

Custom node names are stored in the invitation payload and shown in the link fragment: `--node-name "香港-01"` (alias `--name`) works with server setup and both server deployment scripts. Without a custom name, links use the SNI/IP. Renaming preserves the certificate, token, address, and transport settings and needs no server restart:

```bash
lantao-server set-name --invitation ./config/invitation.json --name "HK-Node 01"
lantao-server set-name --invitation ./config/invitation.json --clear
./scripts/bootstrap.sh server --set-name "香港-01" --dir ./config
./scripts/deploy-server.sh --set-name "US-West" --dir ./config
./scripts/deploy-server.sh --clear-name --dir ./config
# Preview only, without changing invitation.json:
lantao-server link --invitation ./config/invitation.json --node-name "US-LA"
```

`--set-name ""` also clears the name. Interactive menu item **11** provides the same rename operation. Older installed server binaries use a Python 3 fallback that atomically updates invitation metadata with `0600` permissions.

QUIC windows default to **8 MiB / 32 MiB / 16 MiB** (stream receive / connection receive / send), including Android and legacy TOML files. Desktop clients and high-spec VPS servers can select **16 MiB / 64 MiB / 32 MiB** with `--quic-window-profile high` on `lantao-server setup`, `lantao-client import` / `connect`, and the one-click scripts (`-QuicWindowProfile high` in PowerShell):

```bash
./scripts/deploy-server.sh --advertise 203.0.113.10 --node-name "香港-01" --quic-window-profile high
./scripts/connect-client.sh --link 'lantao://...' --quic-window-profile high
```

Configure **both client and server together** to avoid single-stream and multi-stream download bottlenecks, especially the server's `quic_send_window_bytes = 33554432` (32 MiB). Existing configurations can be edited directly, then the affected client/server restarted:

```toml
quic_stream_receive_window_bytes = 16777216
quic_receive_window_bytes = 67108864
quic_send_window_bytes = 33554432
```

Custom stream receive windows must be 256 KiB–16 MiB; connection receive windows must be at least the stream window and at most 128 MiB; send windows must be 256 KiB–128 MiB. The vendored Quinn assembler supports 16 MiB windows with `MAX_CHUNKS = 8192` (`COMPACT_THRESHOLD = 16384`): even 50% alternating loss at 1200 B MTU yields `16_777_216 / (2 * 1150) = 7294 < 8192` spans, while larger malicious gap floods are still rejected after compaction.

Both `lantao-client import` and `lantao-client connect` accept either an `lantao://...` link or a path to `invitation.json`. Node links carry `enable_quic: false` automatically when the server was set up with `--disable-quic`, so clients connect over TCP/TLS+Mux with zero QUIC delay. Keep `server.key` private and share node links only over a trusted channel.

## Linux release compatibility and recovery

Both Linux archives use statically linked musl executables for x86_64 and aarch64. They require no system glibc or musl loader. The release gates reject dynamic ELF dependencies and run setup/import, libc name resolution of `localhost` via `/etc/hosts`, TCP/TLS and QUIC forwarding in a Debian bullseye container with glibc 2.31. This does not exercise an external DNS server. The CPU architecture and Linux kernel still need to be supported by the Rust target; this is not a claim that every old distribution or kernel has been tested.

Very old Linux builds predating the static musl archives were built with GNU targets and require glibc through **2.34**. If an installed binary fails with `GLIBC_2.32`, `GLIBC_2.33` or `GLIBC_2.34 not found`, install the current stable release (releases before v0.1.0 are no longer published, so do not pin an old tag):

```bash
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/install.sh -o lantao-install.sh
sudo bash ./lantao-install.sh --repo Jeromeliaya/Lantao --mode server --prefix /usr/local
/usr/local/bin/lantao-server --version
```

This replaces the binary after validating that the candidate can run; it does not regenerate configuration, certificates or tokens. Restart an existing service with `sudo systemctl restart lantao-server`. If the original setup never completed, download the current bootstrap script and deploy normally. Back up existing configuration before upgrading; use `--mode client` for a client-only installation or `--mode both` for both binaries.

The Unix installers probe candidate versions before replacing files or invoking setup. Bootstrap also recovers from an installed executable that cannot run, and an explicit `--version <tag>` replaces a different installed version. Online GitHub installation resolves `latest` to the current stable release tag before reusing or downloading a binary; an explicit `--version <tag>` also permits a downgrade to a published release. A failed latest lookup stops instead of treating an arbitrary installed binary as current. A local checkout without a release source remains development mode; `install.sh --from-source` explicitly builds that checkout. A remote source fallback for an explicit tag checks out that tag and uses the lockfile. A normal native `cargo build` uses the host's libc; see the [release guide](docs/releasing.md) for static build commands.

## Current iteration and version selection

**Stable:** v0.1.3 follows v0.1.2 under the PolyForm Noncommercial
License 1.0.0 adopted in #39 — commercial use requires a separate license
from the copyright holder, while v0.1.0 and earlier releases remain MIT.
It re-arms the mux idle timer on expiry instead of resetting it per frame,
cuts per-packet UDP overhead (borrowed SOCKS5 header/target/payload views,
1150-byte fragment payloads, RTT-scaled reassembly/cache TTL, per-message
drop instead of ending the association on a failed datagram send) and
exposes `udp_recovery` counters in `status`. It also adds CI rustdoc,
release-library test and Android release AAR checks with a pinned Gradle
checksum, and applies the post-v0.1.2 review hardening: local TCP delivery
that a stalled reader cannot pin, target ACL policy for embedded
IPv4-mapped/NAT64/6to4/Teredo addresses, a replay-cache future-skew cap,
HTTP proxy credential and hop-by-hop header stripping, and UDP
multi-fragment sends entering the resend cache before the first fragment. In this release wire v4 is an opt-in server dual-read
feature: clients still speak v3 by default and use v4 only when selected
(`wire_version = 4` or a new invitation announcing it), and a failed v4
handshake never downgrades to v3. On unreleased `main` the client
default has since flipped to v4, with `wire_version = 3` as the pin for
a not-yet-upgraded server. Default installers now select v0.1.3;
pin `--version v0.1.2` (Windows: `-Version v0.1.2`) to roll back.

There is no protocol or configuration change and no new configuration is
required; note the hardening rejects some previously accepted targets
(embedded-address forms now follow IPv4 policy; IPv6 site-local and
192.88.99/24 relay addresses are rejected) and ambiguous plain-HTTP
requests (`Transfer-Encoding` combined with `Content-Length`, unsupported
or stacked transfer codings). Single-fragment
UDP datagrams remain unreliable; multi-fragment NACK recovery is still bounded
best-effort. To enable v4 on v0.1.3, upgrade the server first, then use a new
invitation or `wire_version = 4`; do not use a v4-announcing invitation
against a not-yet-upgraded server. The same upgrade order applies to
the flipped v4 client default on unreleased `main`. Check the [release notes](docs/releases/v0.1.3.md)
before upgrading. This release makes no general speedup claim.

The online installer defaults to the latest stable Release. Pin a published tag to
choose an earlier implementation while keeping configuration, certificates and token:

```sh
curl -fsSL https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/install.sh -o lantao-install.sh
sudo bash ./lantao-install.sh --mode server --prefix /usr/local
# Explicit version, including a downgrade:
sudo bash ./lantao-install.sh --version v0.1.1 --mode server --prefix /usr/local
```

Restart the existing service after installation. Binary installation does not run
setup or reset node identity. Application release tags are distinct from wire versions.

## Architecture

- **Stealth v3 wire framing & replay-protected auth (`src/wire.rs`, `src/core.rs`)**:
  - Bounded length-prefixed frames from the hand-written wire codec (v3 bytes unchanged; server dual-reads v3/v4, client defaults to v4 on unreleased `main` (v3 in v0.1.3) via `wire_version`, see [docs/wire-v4.md](docs/wire-v4.md)) (`CHUNK = 64 KiB`, `MAX_FRAME = 70 KiB`, `VERSION = 3`, `TCP_ALPNS = ["h2", "http/1.1"]`, `QUIC_ALPN = ["h3"]`) with a cancel-safe, O(1) `bytes::BytesMut` `FrameReader` for concurrent `tokio::select!` carrier loops.
  - `Hello` and `MuxOpen` frames carry a Unix timestamp, 16-byte random nonce, and RFC 2104 HMAC-SHA256 tag (`compute_hello_auth` / `compute_mux_auth`) verified in constant time against all configured tokens (`token` + `tokens`) and checked against an in-memory `ReplayCache` (`replay_window_secs`). The cache expires entries in timestamp order and rejects new authentication at its 65,536-entry capacity, retaining all still-valid replay records until they expire. Restarting the server clears this in-memory protection.
  - The exact baseline frame layout and authentication inputs are documented in [Wire v3 compatibility](docs/wire-v3.md) and frozen by independent golden-byte tests.
  - Coalesced single-write framing (`write_padded`) obscures handshake and control frames with randomized padding up to `padding_max_bytes`, while skipping redundant trailing padding on bulk data/ACK frames to preserve wire-speed throughput.
- **TUIC-grade 0-RTT `Mode::Direct` fast path vs. resumable `Mode::Tcp` (`src/client.rs`, `src/server.rs`, `src/socks.rs`)**:
  - **`fast_path = true` (default)**: Sends a single authenticated `Frame::Hello` (`Mode::Direct`, carrying inline `hello.padding` and optional `initial_data`) without waiting for `Frame::Ready` (0-RTT), then immediately runs a 64 KiB buffered bidirectional copy directly over raw QUIC `(SendStream, RecvStream)` (zero duplex bridge) or TCP/Mux with zero per-chunk framing, zero `SendLog`/`Ack` overhead, full half-close propagation, and `lantao-client status` tracking.
  - **`fast_path = false` (resumable migration mode)**: Uses `Mode::Tcp` with per-session `SendLog`/`Receiver`, bounded replay windows (`window_bytes`, default `4 MiB`), batched outbound `Frame::Data` writes (up to 4 chunks / 256 KiB per batch), coalesced `Frame::Ack` frames, jittered `Ping`/`Pong` keepalives, standby prewarming (`prewarm_standby`), jittered exponential-backoff reconnect, and live mid-stream carrier migration (`migrate tcp` / `migrate quic`).
- **QUIC BBR, 4 MiB batched TCP/TLS Mux & pooling (`src/mux.rs`, `src/transport.rs`, `src/client.rs`)**:
  - **QUIC** (`quinn`, `h3` ALPN) uses **BBR** congestion control (`BbrConfig`) with configurable flow-control windows (defaults: `8 MiB` per-stream receive window, `32 MiB` connection receive window, `16 MiB` send window, `100ms` initial RTT, up to `1024` concurrent streams), idle connection pooling (`pool_max_idle_secs`), and a client-side `quic_cooldown_secs` circuit breaker (default `60s`) to fall back cleanly to TCP/TLS when QUIC/UDP is blocked or `enable_quic = false`.
  - **TCP/TLS** (`tokio-rustls`, `tls13_only = true` by default, `TCP_NODELAY` enabled on inbound/outbound sockets) negotiates standard `h2`/`http/1.1` ALPN, verifies the pinned server DER certificate (`cert_file`) and `server_name`, and multiplexes streams over pooled `MuxClient`/`MuxServer` carriers (`enable_mux = true`, `pool_max_idle_secs = 120`, auto-scaling up to 4 pooled connections under heavy concurrency). Mux uses `BytesMut` framing, a **`4 MiB` per-stream `WindowUpdate` flow-control window** (`256 KiB` backward-compatible initial window, `512 KiB` update threshold), and **batched outbound writes** (coalescing up to 32 queued frames into a single `write_all` + `flush`).
  - **0-RTT `initial_data` pipelining**: `Hello` (`create = true`) pipelines already-buffered client payload (such as plain HTTP requests or pipelined `CONNECT` bytes) alongside session creation so the server delivers it immediately.
- **Mixed local inbound & UDP (`src/socks.rs`, `src/udp.rs`)**:
  - `socks_listen` peeks the first byte to dispatch `0x05` to SOCKS5 (`CONNECT` and `UDP ASSOCIATE`) or ASCII `A..=Z` to HTTP (`CONNECT` tunneling and plain `http://` absolute-form rewriting to origin-form while stripping `Proxy-Connection`).
  - `UDP ASSOCIATE` defaults to native QUIC `DATAGRAM` transport (`1150`-byte fragment payload limit, up to `65535`-byte UDP payloads) with optional UDP-over-TCP stream fallback (`allow_udp_tcp_fallback`), tracked in `status` (`udp_active`, `udp_degraded`, `udp_recovery`). Multi-fragment datagrams recover occasional fragment loss through a bounded selective NACK/retransmission layer (RTT-adaptive initial NACK `clamp(RTT/4, 20–100 ms)` and retry `clamp(1.5×RTT, 40 ms–2.5 s)`, at most `2` NACKs per message, `2` resends per cached message, `128` messages / `2 MiB` cache with `clamp(3×RTT, 5–15 s)` TTL); single-fragment datagrams stay plain unreliable UDP, and the control datagram is inert for older peers (see [docs/udp-datagram-recovery.md](docs/udp-datagram-recovery.md)).
- **Zero-oracle server defenses & SSRF controls (`src/server.rs`)**:
  - Pre-TLS `max_pending_handshakes` semaphore bounds concurrent unauthenticated TCP/QUIC handshakes.
  - Unauthenticated, wrong-ALPN, invalid-version, bad-HMAC, or replayed prefaces are closed silently without emitting `Frame::Error` (zero-oracle).
  - Non-Otter TCP/TLS probes (`InitialPreface::NonOtter`) are cleanly spliced via `PrefixedIo` to `fallback_addr` when configured (e.g., an upstream web server), or answered with `HTTP/1.1 404 Not Found` (for HTTP probes) / closed cleanly otherwise.
  - Rejects private, loopback, link-local, multicast, unspecified, CGNAT, documentation, and IPv4-mapped private targets by default (`allow_private_targets = false`), filters mixed DNS responses per IP, enforces `allowed_targets` / `blocked_ports` (default `[25, 465, 587]`), and caps concurrent sessions (`max_sessions`) and idle lifetimes (`session_idle_secs`, `udp_idle_secs`).

## Quick Start

### 1. Server Setup & Run

Generate a self-signed certificate (`server.crt`, `server.key`), random bearer token, `server.toml`, and `invitation.json`. Setup prints the certificate fingerprint and the invitation path, but not the token-bearing node link (pass `--print-node-link`, or run `lantao-server link` afterwards, to print it explicitly):

```bash
cargo run --bin lantao-server -- setup \
  --dir ./config \
  --server-name proxy.example.test \
  --advertise 203.0.113.10:443 \
  --port 443
```

Start the server:

```bash
cargo run --bin lantao-server -- run --config ./config/server.toml
```

### 2. Client Import & Run

Copy `invitation.json` to the client securely, then import it (pins the server certificate into `client.crt` and writes `client.toml`):

```bash
cargo run --bin lantao-client -- import ./config/invitation.json --output ./client.toml
cargo run --bin lantao-client -- run --config ./client.toml
```

### 3. Runtime Inspection & Live Migration

Query active TCP sessions, carrier counts, byte counters (`sent`, `acked`, `delivered`), UDP association status (`udp_active`, `udp_degraded`), and UDP-over-QUIC datagram recovery counters (`udp_recovery`: `nacks_sent`, `nacks_received`, `fragments_resent`, `messages_recovered`, `messages_abandoned`, `resend_misses`):

```bash
lantao-client status --config ./client.toml
lantao-client status --config ./client.toml --json
```

Migrate active resumable TCP proxy sessions between carriers without interrupting open SOCKS5 streams (set `fast_path = false` in `client.toml` to enable mid-stream carrier migration; `fast_path = true` uses the 0-RTT `Mode::Direct` fast path):

```bash
lantao-client migrate tcp --config ./client.toml
lantao-client migrate quic --config ./client.toml
```

These commands use the local TCP control listener (`127.0.0.1:38881` by default). Each CLI call has one **5-second total deadline**, covering address resolution/connection, writing the command, shutting down the write half, and reading through response EOF. Responses must be UTF-8 and at most **1 MiB (1,048,576 bytes)**; larger responses fail instead of returning truncated status or JSON. The listener reads commands through newline or EOF, with its existing 256-byte command limit. A timeout does not roll back a migration already accepted by the listener.

## CLI Reference

### `lantao-server`

- `lantao-server setup --advertise <ADVERTISE> [--server-name <SERVER_NAME>] [--dir <DIR>] [--port <PORT>] [--allow-private-targets] [--fallback-addr <HOST:PORT>] [--disable-quic] [--force] [--print-node-link]`
  - `--dir <DIR>` (default: `./config`): output directory for `server.toml`, `server.crt`, `server.key`, and `invitation.json` (written with `0o600` permissions on Unix).
  - `--advertise <ADVERTISE>` (required): advertised `host:port` (domain, IPv4, or `[IPv6]:port`) written into `invitation.json` for clients.
  - `--server-name <SERVER_NAME>` (optional): TLS/QUIC certificate SAN and client SNI name; defaults to the host part of `--advertise` (bare IP works directly with pinned certs). When `--advertise` is an IP and `--server-name` is a domain, both are included in certificate SANs.
  - `--port <PORT>` (default: `443` or inferred from `--advertise`): TCP/TLS and QUIC/UDP listener port.
  - `--allow-private-targets`: permit the server to connect to private target addresses.
  - `--fallback-addr <HOST:PORT>`: reverse-proxy fallback upstream for unauthenticated/non-Otter TCP/TLS probes.
  - `--disable-quic`: disable the QUIC/UDP listener in `server.toml` (`enable_quic = false`) and encode `enable_quic = false` into `invitation.json` / `lantao://` links.
  - `--force`: overwrite an existing `server.toml` and credentials in `--dir`.
  - `--print-node-link`: also print the `lantao://` node link (contains the token) to stdout; off by default so setup logs do not retain the credential.
- `lantao-server link [--invitation <PATH>]`
  - `--invitation <PATH>` (default: `./config/invitation.json`): invitation used to produce a single-line `lantao://...` node link on stdout.
- `lantao-server run [-c|--config <CONFIG>]`
  - `-c, --config <CONFIG>` (default: `./config/server.toml`): path to server TOML config. Handles `Ctrl+C` and Unix `SIGTERM`.

### `lantao-client`

- `lantao-client import <SOURCE> [-o|--output <OUTPUT>] [--socks <ADDR>] [--allow-non-loopback-listen] [--prefer-tcp] [--disable-quic]`
  - `<SOURCE>`: `lantao://...` node link or path to `invitation.json`.
  - `-o, --output <OUTPUT>` (default: `client.toml`): output client TOML path; writes pinned certificate alongside it with `.crt` extension (`0o600` on Unix).
  - `--socks <ADDR>`: override local mixed SOCKS5/HTTP listen address (loopback only unless `--allow-non-loopback-listen` is given).
  - `--allow-non-loopback-listen`: write `allow_non_loopback_listen = true`, explicitly exposing the unauthenticated local proxy/admin listeners beyond loopback.
  - `--prefer-tcp`: prefer TCP/TLS+Mux over QUIC as primary carrier (`prefer_quic = false`).
  - `--disable-quic`: disable QUIC and use TCP/TLS+Mux only (`enable_quic = false, prefer_quic = false`).
- `lantao-client connect <SOURCE> [-o|--output <OUTPUT>] [--socks <ADDR>] [--allow-non-loopback-listen] [--prefer-tcp] [--disable-quic]`
  - `<SOURCE>`: `lantao://...` node link or path to `invitation.json`; imports it and immediately runs the client.
- `lantao-client run [-c|--config <CONFIG>]`
  - `-c, --config <CONFIG>` (default: `client.toml`): path to client TOML config. Handles `Ctrl+C` and Unix `SIGTERM`.
- `lantao-client status [-c|--config <CONFIG>] [--json]`
  - `-c, --config <CONFIG>` (default: `client.toml`)
  - `--json`: emit structured JSON (`active_tcp_sessions`, `sessions`, `udp_active`, `udp_degraded`, `udp_recovery`).
- `lantao-client migrate <PATH> [-c|--config <CONFIG>]`
  - `<PATH>`: `tcp` or `quic` (case-insensitive).
  - `-c, --config <CONFIG>` (default: `client.toml`)

## Configuration Reference

### `ServerConfig` (`server.toml`)

| Field | Type | Default | Validation / Notes |
|---|---|---|---|
| `listen_tcp` | `String` | `"0.0.0.0:443"` (in `setup`) | Non-empty when `enable_tcp = true` |
| `listen_quic` | `String` | `"0.0.0.0:443"` (in `setup`) | Non-empty when `enable_quic = true` |
| `token` | `String` | Random 32-byte base64 (in `setup`) | Primary authentication secret, at least 16 characters (or omit if `tokens` is non-empty); shorter tokens are rejected at startup |
| `tokens` | `Vec<String>` | `[]` | Additional tokens (each at least 16 characters) for multi-user / zero-downtime rotation |
| `cert_file` | `PathBuf` | `<dir>/server.crt` (in `setup`) | Non-empty path to DER X.509 certificate |
| `key_file` | `PathBuf` | `<dir>/server.key` (in `setup`) | Non-empty path to DER PKCS#8 private key |
| `fallback_addr` | `Option<String>` | `None` | Optional upstream `host:port` for non-Otter TCP/TLS fallback |
| `enable_tcp` | `bool` | `true` | At least one of `enable_tcp` or `enable_quic` must be `true` |
| `enable_quic` | `bool` | `true` | At least one of `enable_tcp` or `enable_quic` must be `true` |
| `tls13_only` | `bool` | `true` | Restricts TCP/TLS acceptor to TLS 1.3 |
| `tcp_alpn` | `Vec<String>` | `["h2", "http/1.1"]` | Non-empty ALPN entries (`<= 255` bytes each) |
| `quic_alpn` | `Vec<String>` | `["h3"]` | Non-empty ALPN entries (`<= 255` bytes each) |
| `max_sessions` | `usize` | `4096` | Must be `> 0` |
| `max_pending_handshakes` | `usize` | `256` | Pre-TLS handshake concurrency limit (`> 0`) |
| `padding_max_bytes` | `usize` | `256` | Max random `Frame::Padding` bytes (`0..=4096`) |
| `replay_window_secs` | `u64` | `120` | Auth timestamp skew & nonce replay cache window (`> 0`) |
| `window_bytes` | `usize` | `4194304` (`4 MiB`) | Must be in `65536..=67108864` (`64 KiB..=64 MiB`) |
| `session_buffer_budget_bytes` | `usize` | `1073741824` (`1 GiB`) | Admission credits per server; 512 KiB–1 GiB, not an RSS ceiling |
| `heartbeat_secs` | `u64` | `2` | Must be `> 0` |
| `path_timeout_secs` | `u64` | `10` | Must be `> heartbeat_secs` |
| `session_idle_secs` | `u64` | `300` | Must be `> 0` |
| `udp_idle_secs` | `u64` | `120` | Must be `> 0` |
| `quic_idle_timeout_secs` | `u64` | `30` | Must be `> 0` |
| `quic_keepalive_secs` | `u64` | `5` | Must be `> 0` and `< quic_idle_timeout_secs` |
| `quic_datagram_buffer_bytes` | `usize` | `2097152` (`2 MiB`) | Must be `> 0` |
| `quic_stream_receive_window_bytes` | `u32` | `8388608` (`8 MiB`) | 256 KiB–16 MiB |
| `quic_receive_window_bytes` | `u32` | `33554432` (`32 MiB`) | At least stream receive window; at most 128 MiB |
| `quic_send_window_bytes` | `u64` | `16777216` (`16 MiB`) | 256 KiB–128 MiB |
| `allow_private_targets` | `bool` | `false` | When `false`, blocks loopback/private/link-local/reserved IPs |
| `allowed_targets` | `Vec<String>` | `[]` | Allowlist overrides (`host`, `host:port`, `ip`, `ip:port`, or `cidr`) |
| `blocked_ports` | `Vec<u16>` | `[25, 465, 587]` | Always blocked, taking precedence over `allow_private_targets` and `allowed_targets` |
| `allow_udp_tcp_fallback` | `bool` | `true` | Permits `Mode::Udp` associations over TCP/TLS when QUIC is unavailable |

### `ClientConfig` (`client.toml`)

| Field | Type | Default | Validation / Notes |
|---|---|---|---|
| `server` | `String` | From invitation | Non-empty `host:port` of proxy server |
| `server_name` | `String` | From invitation | Non-empty TLS/QUIC SNI server name |
| `token` | `String` | From invitation | Shared authentication secret, at least 16 characters; shorter tokens are rejected at startup |
| `cert_file` | `PathBuf` | `<output>.crt` (in `import`) | Non-empty path to pinned server DER certificate |
| `socks_listen` | `String` | `"127.0.0.1:1080"` | Local mixed SOCKS5 + HTTP proxy bind address; must be loopback unless `allow_non_loopback_listen = true` |
| `admin_listen` | `String` | `"127.0.0.1:38881"` | Local admin control TCP bind address; must be loopback (when enabled) unless `allow_non_loopback_listen = true` |
| `allow_non_loopback_listen` | `bool` | `false` | Explicit opt-in to binding the unauthenticated local proxy/admin listeners beyond loopback (e.g. `0.0.0.0`) |
| `enable_tcp` | `bool` | `true` | At least one of `enable_tcp` or `enable_quic` must be `true` |
| `enable_quic` | `bool` | `true` | At least one of `enable_tcp` or `enable_quic` must be `true` |
| `prefer_quic` | `bool` | `true` | Initial preferred carrier when both transports are enabled |
| `adaptive_carrier` | `bool` | `true` | Chooses new-session carrier using measured transport-open time with probing/hysteresis; see [limits](docs/performance.md) |
| `enable_mux` | `bool` | `true` | Multiplexes TCP/TLS proxy sessions over pooled `MuxClient` carriers (4 MiB stream window, batched writes) |
| `fast_path` | `bool` | `true` | Uses TUIC-style 0-RTT `Mode::Direct` fast path (set `false` for resumable `Mode::Tcp` live carrier migration) |
| `wire_version` | `u16` | `4` | Wire version to speak (`3` or `4`); servers dual-read both since v0.0.7, new invitations announce `4`, and an absent invitation field follows this default. Pin `3` for a not-yet-upgraded server. A failed v4 handshake fails the connection — it never retries as v3. (Released v0.1.3 still defaults to `3`.) |
| `tls13_only` | `bool` | `true` | Restricts TCP/TLS connector to TLS 1.3 |
| `tcp_alpn` | `Vec<String>` | `["h2", "http/1.1"]` | Non-empty ALPN entries (`<= 255` bytes each) |
| `quic_alpn` | `Vec<String>` | `["h3"]` | Non-empty ALPN entries (`<= 255` bytes each) |
| `padding_max_bytes` | `usize` | `256` | Max random `Frame::Padding` bytes (`0..=4096`) |
| `quic_cooldown_secs` | `u64` | `60` | Cooldown after QUIC connect/stream failure before retrying QUIC (`0` disables) |
| `pool_max_idle_secs` | `u64` | `120` | Idle lifetime for pooled mux/QUIC carriers (`0` disables pooling) |
| `window_bytes` | `usize` | `4194304` (`4 MiB`) | Must be in `65536..=67108864` (`64 KiB..=64 MiB`) |
| `session_buffer_budget_bytes` | `usize` | `268435456` (`256 MiB`) | Admission credits per client; must admit one selected-mode session, at most 1 GiB; see [charges](docs/performance.md) |
| `heartbeat_secs` | `u64` | `2` | Must be `> 0` |
| `path_timeout_secs` | `u64` | `10` | Must be `> heartbeat_secs` |
| `reconnect_initial_ms` | `u64` | `250` | Must be `> 0` |
| `reconnect_max_ms` | `u64` | `5000` | Must be `>= reconnect_initial_ms` |
| `quic_idle_timeout_secs` | `u64` | `30` | Must be `> 0` |
| `quic_keepalive_secs` | `u64` | `5` | Must be `> 0` and `< quic_idle_timeout_secs` |
| `quic_datagram_buffer_bytes` | `usize` | `2097152` (`2 MiB`) | Must be `> 0` |
| `quic_stream_receive_window_bytes` | `u32` | `8388608` (`8 MiB`) | 256 KiB–16 MiB |
| `quic_receive_window_bytes` | `u32` | `33554432` (`32 MiB`) | At least stream receive window; at most 128 MiB |
| `quic_send_window_bytes` | `u64` | `16777216` (`16 MiB`) | 256 KiB–128 MiB |
| `allow_udp_tcp_fallback` | `bool` | `true` | Allows SOCKS5 `UDP ASSOCIATE` fallback to TCP/TLS (`udp_degraded`) |
| `prewarm_standby` | `bool` | `false` | Pre-attaches the alternate carrier in standby when both TCP and QUIC are enabled |

## Installation & Service Scripts

- **Standalone one-click bootstrap & server menu** ([scripts/bootstrap.sh](scripts/bootstrap.sh)):
  ```bash
  ./scripts/bootstrap.sh                             # interactive server management menu
  ./scripts/bootstrap.sh menu                        # interactive server management menu
  ./scripts/bootstrap.sh server --port 443           # non-interactive server deploy (+ Linux BBR/16 MiB sysctl tuning)
  ./scripts/bootstrap.sh server --port 443 --no-tune # deploy without modifying sysctl
  ./scripts/bootstrap.sh server --status             # status dashboard (includes kernel BBR & rmem_max)
  ./scripts/bootstrap.sh server --tune-network       # apply Linux BBR + 16 MiB UDP/TCP buffer sysctl tuning
  ./scripts/bootstrap.sh server --change-port 8443   # update listen port (preserves keys)
  ./scripts/bootstrap.sh server --uninstall --purge --yes
  ./scripts/bootstrap.sh client --link 'lantao://...' --daemon
  ```
  Works standalone (via `curl | sudo bash`, reading interactive input from `/dev/tty`) or inside a local checkout; defaults to `Jeromeliaya/Lantao` in remote server/menu mode (overridable via `--repo` or `LANTAO_REPO`), downloads prebuilt binaries from GitHub Releases (verifying `SHA256SUMS`), falls back to building from source (optionally installing Rust with `--install-rust`), automatically writes/applies `/etc/sysctl.d/99-lantao-proxy.conf` (BBR + 16 MiB UDP/TCP buffers, non-fatal in containers) and auto-enables systemd on Linux root for `server`, and supports `--daemon` for `client`.
- **GitHub Release CI** ([.github/workflows/release.yml](.github/workflows/release.yml)): builds and publishes `linux-x86_64`, `linux-aarch64`, `darwin-aarch64`, and `darwin-x86_64` tarballs, `windows-x86_64` zip (`lantao-proxy-windows-x86_64.zip`), `lantao-proxy-android-jni.tar.gz` (16KB page-aligned `arm64-v8a` & `x86_64` JNI libraries + `LantaoProxy.kt` + `consumer-rules.pro`), and `SHA256SUMS` on `v*` tag pushes.
- **One-click server deployment & management** ([scripts/deploy-server.sh](scripts/deploy-server.sh)):
  ```bash
  sudo ./scripts/deploy-server.sh --menu
  sudo ./scripts/deploy-server.sh --port 443 --systemd
  sudo ./scripts/deploy-server.sh --port 443 --systemd --no-tune
  sudo ./scripts/deploy-server.sh --status
  sudo ./scripts/deploy-server.sh --tune-network
  sudo ./scripts/deploy-server.sh --change-port 8443
  sudo ./scripts/deploy-server.sh --uninstall --purge --yes
  ./scripts/deploy-server.sh --advertise 203.0.113.10:8443 --port 8443 --fallback-addr 127.0.0.1:8080 --run
  ./scripts/deploy-server.sh --dry-run --advertise 203.0.113.10:8443 --port 8443
  ```
  Supports management actions (`--menu`, `--status`, `--tune-network`, `--change-port <port>`, `--uninstall`, `--purge`, `-y|--yes`, `--offline`) and deployment options (`--dir <dir>`, `--prefix <dir>`, `--server-name <name>`, `--advertise <host[:port]>`, `--port <port>`, `--allow-private-targets`, `--fallback-addr <host:port>`, `--disable-quic`, `--force`, `--systemd`, `--no-systemd`, `--no-tune`, `--run`, `--repo <owner/repo>`, `--version <tag>`, `--release-url <url>`, `--skip-build`, `--dry-run`, and `--help`). Resolves absolute paths for systemd units, automatically applies non-fatal Linux BBR + 16 MiB UDP/TCP sysctl tuning on root Linux unless `--no-tune` is given, preserves existing `server.toml` unless `--force` is passed, and supports bare-IP IPv4/IPv6 auto-detection.
- **One-click client connect (macOS/Linux)** ([scripts/connect-client.sh](scripts/connect-client.sh)):
  ```bash
  ./scripts/connect-client.sh --link 'lantao://...'
  ./scripts/connect-client.sh --link 'lantao://...' --daemon --prefer-tcp
  ./scripts/connect-client.sh 'lantao://...' --output "$HOME/.config/lantao-proxy/client.toml" --socks 127.0.0.1:1080 --import-only
  ```
  Accepts one positional `<SOURCE>` or `--link <SOURCE>` where the source is a node link or invitation file. Supports `-o|--output|--config <path>`, `--prefix <dir>`, `--socks <addr>`, `--prefer-tcp`, `--disable-quic`, `--daemon` (macOS `launchd` / Linux `systemd`), `--import-only`, `--repo <owner/repo>`, `--version <tag>`, `--release-url <url>`, `--skip-build`, `--dry-run`, and `--help`.
- **One-click client connect (Windows)** ([scripts/connect-client.ps1](scripts/connect-client.ps1)):
  ```powershell
  .\scripts\connect-client.ps1 -Link 'lantao://...'
  .\scripts\connect-client.ps1 -Link 'lantao://...' -Background -AutoStart
  .\scripts\connect-client.ps1 -Status
  .\scripts\connect-client.ps1 -Stop
  ```
  Compatible with Windows PowerShell 5.1 and PowerShell 7+ (locally or via `& ([scriptblock]::Create((irm ...)))`). Downloads `lantao-proxy-windows-x86_64.zip` from GitHub Releases (verifying `SHA256SUMS`) or builds via `cargo` in a local checkout, imports `lantao://` links or `invitation.json` to `%APPDATA%\lantao-proxy\client.toml`, backs up and configures the per-user WinINet system proxy (`HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings` with `wininet.dll` refresh) and restores it on `Ctrl+C`, `-Stop`, or `-UnsetSystemProxy`, writes `%APPDATA%\lantao-proxy\env.ps1` and `env.cmd`, and supports `-Background`, `-AutoStart` / `-RemoveAutoStart` (`HKCU:\...\Run`), `-NoSystemProxy`, `-ImportOnly`, `-SkipBuild`, `-ForceDownload`, and `-DryRun`.
- **Release installer** ([scripts/install.sh](scripts/install.sh)):
  ```bash
  ./scripts/install.sh --mode both --prefix /usr/local
  ./scripts/install.sh --mode server --repo <owner/repo> --prefix /usr/local
  ```
  Supports `--mode <server|client|both>`, `--prefix <dir>`, `--repo <owner/repo>`, `--version <tag>`, `--release-url <url>`, `--from-source`, `--dry-run`, and `--help`.
- **Systemd unit templates**:
  - [scripts/lantao-server.service](scripts/lantao-server.service)
  - [scripts/lantao-client.service](scripts/lantao-client.service)
- **macOS launchd template**:
  - [scripts/com.lantao-proxy.client.plist](scripts/com.lantao-proxy.client.plist)
- **Non-destructive smoke test** ([scripts/smoke-test.sh](scripts/smoke-test.sh)) checks shell syntax, dry runs, CLI setup/import, and the helper-script link roundtrip:
  ```bash
  bash scripts/smoke-test.sh
  ```

## Android / Libra Integration

Lantao ships a zero-external-dependency Android JNI shared library (`android/lantao-android` -> `liblantao_android.so`), a Kotlin/Gradle Android Library wrapper (`android/lib` -> `io.lantao.android.LantaoProxy`), and a cross-build script (`scripts/build-android.sh`) tailored for Android `VpnService` apps such as **Libra**:

- **Targets & Compliance**: `arm64-v8a` + `x86_64`, `minSdk = 26`, Android 15+ **16KB ELF page-size alignment** (`-Wl,-z,max-page-size=16384`, verified on every `PT_LOAD` segment).
- **Routing Loop Prevention**: Every outbound TCP/UDP/QUIC socket calls `VpnService.protect(fd)` via `LantaoProxy.ProtectCallback` before binding or connecting, with pure in-memory `lantao://` / JSON configuration, Android Logcat (`LantaoProxy`) logging, and idempotent `stop(handle)` cleanup.
- **Prebuilt Release Asset**: Tagged releases publish `lantao-proxy-android-jni.tar.gz` (`jniLibs/arm64-v8a`, `jniLibs/x86_64`, `LantaoProxy.kt`, `consumer-rules.pro`, and docs).

See [android/README.md](android/README.md) for the full Gradle `.aar` / `jniLibs` integration guide, Kotlin `VpnService` example, `configJson` schema, C-ABI reference, and source build instructions.

## Verification & Testing

Run the locked workspace checks, the vendored Quinn assembler regressions, and the CLI/deployment smoke test from the repository root. Stable Rust runs the full validation; Rust 1.88.0 checks the declared minimum-supported toolchain:

```bash
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --all-targets
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p lantao-proxy --test quinn_assembler 'assembler::test::'
cargo +1.88.0 check --locked --workspace --all-targets
bash scripts/smoke-test.sh
```

The dedicated [wire v3 compatibility fixtures](docs/wire-v3.md) pin frame bytes and authentication inputs independently. They are included in the workspace test command above. The Quinn test imports the exact patched vendored assembler and its BTree range set; it runs those upstream source tests without making `quinn-proto` a workspace member or importing its unrelated development dependencies. The smoke test needs Bash and Python 3 and keeps its generated files under an isolated temporary directory; it respects `CARGO_TARGET_DIR`.

Release workflow details and the checks required before any authorized remote action are in [docs/releasing.md](docs/releasing.md).

## License

Starting after v0.1.0, Lantao is released under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md) — a source-available license
that permits noncommercial use (personal study, research, education, charity,
government and similar purposes as defined in the license) and requires a
separate license from the copyright holder for any commercial use. To request
commercial licensing, contact the maintainer via
<https://github.com/Jeromeliaya> or open an issue in this repository.

Releases up to and including v0.1.0 were published under the MIT license and
remain available under those terms. Third-party components keep their own
licenses; see [NOTICE.md](NOTICE.md).
