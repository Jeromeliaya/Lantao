# Implementation Overview

Lantao supports the inherited Otter wire v3 protocol and the versioned v4 codec. The frame body codec is hand-written (`src/wire.rs`): its v3 arm reproduces the former bincode bytes exactly (bincode dependency removed), and a v4 arm is the client default (server dual-reads v3/v4 since v0.0.7; pin `wire_version = 3` in config or use an invitation announcing 3 for a not-yet-upgraded server) — see [docs/wire-v4.md](docs/wire-v4.md) and [docs/wire-v4-plan.md](docs/wire-v4-plan.md). It is a Snell-inspired dual-carrier proxy with stealth TLS 1.3 + standard ALPN negotiation, replay-protected HMAC-SHA256 authentication, multiplexed TCP/TLS carriers, 0-RTT payload pipelining, zero-oracle web fallback, and mixed HTTP/SOCKS5 local inbound.

## Checklist

- [x] Bounded v3 wire framing (`VERSION = 3`, `h2`/`http/1.1`/`h3` ALPN), cancel-safe `FrameReader`, coalesced `write_padded`, `PrefixedIo`, and `InitialPreface` detection (`src/wire.rs`).
- [x] Multiplexed TCP/TLS carrier streams (`MuxClient`/`MuxServer`, per-stream `WindowUpdate` flow control, `Fin`/`Reset`/`GoAway`, jittered keepalives) (`src/mux.rs`).
- [x] Resumable byte-stream `SendLog`/`Receiver`, delivery-based `Ack`, bounded `write_timeout`, and idle-aware jittered `Ping`/`Pong` (`src/core.rs`).
- [x] Certificate-pinned TLS 1.3 and QUIC transports, `MuxClient`/`quinn::Connection` pooling, and `quic_cooldown_secs` fallback circuit breaker (`src/transport.rs`).
- [x] Pre-TLS handshake concurrency bounds, `ReplayCache`, multi-token constant-time auth, 0-RTT `initial_data`, zero-oracle silent close, and `fallback_addr` splicing (`src/server.rs`).
- [x] Mixed SOCKS5 (`CONNECT`, `UDP ASSOCIATE`) and HTTP (`CONNECT`, plain HTTP rewriting) inbound (`src/socks.rs`), plus QUIC `DATAGRAM` and TCP-fallback UDP (`src/udp.rs`).
- [x] Hardened `0o600` config/credential persistence, multi-token `ServerConfig`, CLI `--fallback-addr` / `--disable-quic` / `--force`, `SIGTERM` shutdown, and deployment scripts (`src/config.rs`, `src/bin/*`, `scripts/*`).
- [x] Real loopback E2E tests covering dual-path migration, UDP, SSRF ACLs, HTTP/SOCKS5 mixed inbound, mux reuse, 0-RTT, web fallback, multi-token/replay protection, and QUIC cooldown fallback (`tests/e2e.rs`).

## Module Architecture

- **`src/wire.rs` (v3 Wire & Preface Framing)**:
  - Sets `VERSION = 3`, `ALPN = b"h2"`, `TCP_ALPNS = &[b"h2", b"http/1.1"]`, `QUIC_ALPN = b"h3"`, `MAX_FRAME = 70 KiB`.
  - Defines `Hello` (including `timestamp`, `nonce`, `auth_tag`, `initial_data`, `padding`) and `MuxOpen` (no `Debug` derived on auth frames) with RFC 2104 HMAC-SHA256 helpers (`compute_hello_auth`, `verify_hello_auth`, `compute_mux_auth`, `verify_mux_auth`).
  - `write_padded` serializes a frame and optional `Frame::Padding` into a single coalesced `write_all` + `flush`.
  - `PrefixedIo<T>` replays already-read prefix bytes before delegating to the inner stream; `read_initial_preface` classifies incoming streams into `InitialPreface::Mux`, `InitialPreface::Hello`, or `InitialPreface::NonOtter(Vec<u8>)`.
- **`src/mux.rs` (TCP/TLS Stream Multiplexer)**:
  - Implements `MuxClient` (`start`, `open_stream`, `is_closed`, `active_streams`) and `MuxServer::serve` / `serve_mux` over direct `MuxStream` adapters with shared `Bytes` receive queues. Receive windows start at 256 KiB and normally expand to 4 MiB, subject to the shared 256 MiB process receive-credit budget in `src/resources.rs`.
  - Supports `Open`, `Data`, `Fin`, `Reset`, `WindowUpdate`, `Ping`/`Pong` (jittered idle-aware keepalive), `Padding`, and `GoAway`.
- **`src/core.rs` (Resumable Session Core)**:
  - `CoreConfig` adds `write_timeout` (5s), `heartbeat_jitter_pct` (20%), and `padding_max_bytes`.
  - `run_carrier_with_config` uses `FrameReader` + `write_frame` (bounded `write_timeout` and `wire::write_padded`), treats `Frame::Padding` as a keepalive refresh, and suppresses redundant `Ping`s when traffic was recently received.
- **`src/transport.rs` (Transports, Pooling & Cooldown)**:
  - Client address attempts use `src/connect.rs` for deduplicated, interleaved IPv4/IPv6 racing with a 250 ms stagger, four-attempt concurrency cap and 10 s total dial deadline.
  - `ClientTransport` and `ServerTransport` enforce `tls13_only` when enabled, configure `tcp_alpn`/`quic_alpn`, and verify the server-selected TCP ALPN.
  - `ClientTransport::open` pools `MuxClient` carriers (`mux_pool`) and `quinn::Connection` carriers (`quic_pool`) up to `pool_max_idle_secs`, provides `open_raw` for unmuxed carriers, and tracks QUIC failures with `quic_cooldown_secs` (`is_quic_in_cooldown`).
- **`src/server.rs` (Server Listener, Replay Defense & Fallback)**:
  - Conditionally starts TCP/TLS (`enable_tcp`) and QUIC (`enable_quic`) listeners and gates accepts with `handshake_permits` (`max_pending_handshakes`).
  - `ReplayCache` (`MAX_REPLAY_ENTRIES = 65_536`, `replay_window_secs`) combined with constant-time verification across `cfg.all_tokens()` (`verify_and_record_hello`, `verify_and_record_mux`) prevents replay and timing oracles.
  - Zero-oracle defense closes unauthenticated, wrong-ALPN, invalid-version, or replayed prefaces cleanly without sending `Frame::Error`.
  - `handle_non_otter_fallback` splices `PrefixedIo` to `cfg.fallback_addr` or returns `HTTP/1.1 404 Not Found` / closes cleanly.
  - On `create = true`, `prepare` delivers `hello.initial_data` at offset 0 before sending `Frame::Ready`.
- **`src/socks.rs` & `src/client.rs` (Mixed Inbound & 0-RTT Client)**:
  - `src/http_proxy.rs` handles ordinary HTTP/1 requests individually through Hyper, including persistent/pipelined requests and streamed Content-Length/chunked bodies. Each request selects and sanitizes its own target stream while reusing the underlying carrier pools. CONNECT retains byte-tunnel behavior.
  - `socks::handle` peeks the first byte (`0x05` -> SOCKS5; `A..=Z` -> HTTP `CONNECT` or plain HTTP) with a 10s handshake timeout and 16 KiB HTTP header cap, using `PrependReadStream` to preserve trailing/rewritten bytes and stripping `Proxy-Connection`.
  - `client::attach` snapshots up to `32 KiB` of buffered `Peer` outbound bytes into `Hello.initial_data` (`snapshot_initial_data`) and applies ±25% jittered `Backoff`.
- **`src/config.rs` (Hardening & Setup)**:
  - Enforces `0o600` permissions via `write_private` for keys, certs, configs, and invitations; adds `tokens`, `fallback_addr`, `enable_tcp`/`enable_quic`, `tls13_only`, ALPN lists, `padding_max_bytes`, `replay_window_secs`, `enable_mux`, `quic_cooldown_secs`, `pool_max_idle_secs`, `blocked_ports` default `[25, 465, 587]`, `prewarm_standby` default `false`, and `setup_server_configured`.

> This is a custom authenticated carrier protocol using standard TLS 1.3 / ALPN externally (`h2`, `http/1.1`, `h3`); it does not claim HTTP/MASQUE wire compatibility. A resume must never create a replacement target TCP socket. This is an experimental implementation, not a formal security audit.
