use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use rand::Rng;
use rcgen::{CertificateParams, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const NODE_LINK_PREFIX: &str = "lantao://";
const LEGACY_NODE_LINK_PREFIX: &str = "otter://";

fn strip_node_link_prefix(link: &str) -> Option<&str> {
    link.strip_prefix(NODE_LINK_PREFIX)
        .or_else(|| link.strip_prefix(LEGACY_NODE_LINK_PREFIX))
}

/// Minimum accepted token length, in characters (after trimming whitespace).
/// `setup` generates a 32-byte random token, well above this floor; the floor
/// only rejects hand-written weak tokens that could be brute-forced offline
/// from a captured HMAC.
pub const MIN_TOKEN_LEN: usize = 16;

fn validate_token_strength(field: &str, token: &str) -> Result<()> {
    ensure!(
        token.trim().chars().count() >= MIN_TOKEN_LEN,
        "{field} is too weak: tokens must be at least {MIN_TOKEN_LEN} characters; \
         generate a strong random token (for example `openssl rand -base64 32`) \
         and update both the server and client configs -- existing configs \
         with a shorter token will no longer start"
    );
    Ok(())
}

/// The local SOCKS/HTTP proxy and admin listeners are unauthenticated, so a
/// non-loopback bind would expose them to the LAN. Reject it unless the user
/// explicitly opted in with `allow_non_loopback_listen = true`.
fn validate_local_listen(field: &str, address: &str, allow_non_loopback: bool) -> Result<()> {
    if allow_non_loopback {
        return Ok(());
    }
    let trimmed = address.trim();
    let is_loopback = match trimmed.parse::<std::net::SocketAddr>() {
        Ok(addr) => addr.ip().is_loopback(),
        Err(_) => extract_host(trimmed).is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.")
        }),
    };
    ensure!(
        is_loopback,
        "{field} = {address:?} is not a loopback address: the local proxy and \
         admin listeners are unauthenticated, so bind 127.0.0.1 or [::1] \
         (or localhost), or set allow_non_loopback_listen = true to \
         explicitly expose them beyond this machine"
    );
    Ok(())
}

pub const DEFAULT_QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;
pub const DEFAULT_QUIC_RECEIVE_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
pub const DEFAULT_QUIC_SEND_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
pub const HIGH_QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
pub const HIGH_QUIC_RECEIVE_WINDOW_BYTES: u32 = 64 * 1024 * 1024;
pub const HIGH_QUIC_SEND_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
pub const MIN_QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;
pub const MAX_QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_QUIC_RECEIVE_WINDOW_BYTES: u32 = 128 * 1024 * 1024;
pub const MIN_QUIC_SEND_WINDOW_BYTES: u64 = 256 * 1024;
pub const MAX_QUIC_SEND_WINDOW_BYTES: u64 = 128 * 1024 * 1024;

/// Flow-control windows in bytes: per-stream receive, connection receive, and send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuicWindowProfile {
    #[default]
    Default,
    High,
}

impl QuicWindowProfile {
    pub fn windows(self) -> (u32, u32, u64) {
        match self {
            Self::Default => (
                DEFAULT_QUIC_STREAM_RECEIVE_WINDOW_BYTES,
                DEFAULT_QUIC_RECEIVE_WINDOW_BYTES,
                DEFAULT_QUIC_SEND_WINDOW_BYTES,
            ),
            Self::High => (
                HIGH_QUIC_STREAM_RECEIVE_WINDOW_BYTES,
                HIGH_QUIC_RECEIVE_WINDOW_BYTES,
                HIGH_QUIC_SEND_WINDOW_BYTES,
            ),
        }
    }
}

impl std::str::FromStr for QuicWindowProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("default") {
            Ok(Self::Default)
        } else if value.eq_ignore_ascii_case("high") {
            Ok(Self::High)
        } else {
            anyhow::bail!("QUIC window profile must be default or high (got {value:?})")
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub listen_tcp: String,
    #[serde(default)]
    pub listen_quic: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub tokens: Vec<String>,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default)]
    pub fallback_addr: Option<String>,
    #[serde(default = "default_true")]
    pub enable_tcp: bool,
    #[serde(default = "default_true")]
    pub enable_quic: bool,
    #[serde(default = "default_true")]
    pub tls13_only: bool,
    #[serde(default = "default_tcp_alpn")]
    pub tcp_alpn: Vec<String>,
    #[serde(default = "default_quic_alpn")]
    pub quic_alpn: Vec<String>,
    #[serde(default = "default_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_max_pending_handshakes")]
    pub max_pending_handshakes: usize,
    #[serde(default = "default_padding_max")]
    pub padding_max_bytes: usize,
    #[serde(default = "default_replay_window")]
    pub replay_window_secs: u64,
    #[serde(default = "default_window")]
    pub window_bytes: usize,
    /// Admission budget for session buffer reservations; excludes shared transports and RSS.
    #[serde(default = "default_server_session_budget")]
    pub session_buffer_budget_bytes: usize,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
    #[serde(default = "default_path_timeout")]
    pub path_timeout_secs: u64,
    #[serde(default = "default_session_idle")]
    pub session_idle_secs: u64,
    #[serde(default = "default_udp_idle")]
    pub udp_idle_secs: u64,
    #[serde(default = "default_quic_idle_timeout")]
    pub quic_idle_timeout_secs: u64,
    #[serde(default = "default_quic_keepalive")]
    pub quic_keepalive_secs: u64,
    #[serde(default = "default_quic_datagram_buffer")]
    pub quic_datagram_buffer_bytes: usize,
    #[serde(default = "default_quic_stream_receive_window")]
    pub quic_stream_receive_window_bytes: u32,
    #[serde(default = "default_quic_receive_window")]
    pub quic_receive_window_bytes: u32,
    #[serde(default = "default_quic_send_window")]
    pub quic_send_window_bytes: u64,
    #[serde(default = "default_false")]
    pub allow_private_targets: bool,
    #[serde(default = "Vec::new")]
    pub allowed_targets: Vec<String>,
    #[serde(default = "default_blocked_ports")]
    pub blocked_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub allow_udp_tcp_fallback: bool,
}
fn default_sessions() -> usize {
    4096
}

impl ServerConfig {
    /// Iterate non-empty configured tokens without allocating, for hot
    /// per-handshake authentication paths.
    pub fn token_iter(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.token.as_str())
            .chain(self.tokens.iter().map(String::as_str))
            .filter(|token| !token.trim().is_empty())
    }

    pub fn all_tokens(&self) -> Vec<&str> {
        self.token_iter().collect()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.session_buffer_budget_bytes >= crate::resources::DIRECT_SESSION_CHARGE
                && self.session_buffer_budget_bytes <= crate::resources::PROCESS_SESSION_BUDGET,
            "session_buffer_budget_bytes must admit one session and be <= process session budget"
        );
        validate_transport(
            self.window_bytes,
            self.heartbeat_secs,
            self.path_timeout_secs,
            self.quic_idle_timeout_secs,
            self.quic_keepalive_secs,
            self.quic_datagram_buffer_bytes,
            self.quic_stream_receive_window_bytes,
            self.quic_receive_window_bytes,
            self.quic_send_window_bytes,
        )?;
        ensure!(self.session_idle_secs > 0, "session_idle_secs must be > 0");
        ensure!(self.udp_idle_secs > 0, "udp_idle_secs must be > 0");
        ensure!(self.max_sessions > 0, "max_sessions must be > 0");
        ensure!(
            self.max_pending_handshakes > 0,
            "max_pending_handshakes must be > 0"
        );
        ensure!(
            self.padding_max_bytes <= 4096,
            "padding_max_bytes must be <= 4096"
        );
        ensure!(
            self.replay_window_secs > 0,
            "replay_window_secs must be > 0"
        );
        ensure!(
            self.enable_tcp || self.enable_quic,
            "at least one transport must be enabled"
        );
        if self.enable_tcp {
            ensure!(
                !self.listen_tcp.trim().is_empty(),
                "listen_tcp must not be empty"
            );
        }
        if self.enable_quic {
            ensure!(
                !self.listen_quic.trim().is_empty(),
                "listen_quic must not be empty"
            );
        }
        ensure!(
            self.token.is_empty() || !self.token.trim().is_empty(),
            "token must not be whitespace-only"
        );
        if !self.token.trim().is_empty() {
            validate_token_strength("token", &self.token)?;
        }
        for token in &self.tokens {
            ensure!(!token.trim().is_empty(), "tokens entries must not be empty");
            validate_token_strength("tokens entry", token)?;
        }
        ensure!(
            !self.all_tokens().is_empty(),
            "token or tokens must include at least one non-empty entry"
        );
        if let Some(fallback) = &self.fallback_addr {
            ensure!(
                !fallback.trim().is_empty(),
                "fallback_addr must not be empty"
            );
        }
        validate_alpn("tcp_alpn", &self.tcp_alpn)?;
        validate_alpn("quic_alpn", &self.quic_alpn)?;
        ensure!(
            !self.cert_file.as_os_str().is_empty(),
            "cert_file must not be empty"
        );
        ensure!(
            !self.key_file.as_os_str().is_empty(),
            "key_file must not be empty"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server: String,
    pub server_name: String,
    pub token: String,
    #[serde(default)]
    pub cert_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_der: Option<Vec<u8>>,
    #[serde(default = "default_socks")]
    pub socks_listen: String,
    #[serde(default = "default_admin")]
    pub admin_listen: String,
    #[serde(default = "default_true")]
    pub enable_admin: bool,
    /// Explicit opt-in to binding the unauthenticated local proxy/admin
    /// listeners beyond loopback (e.g. `0.0.0.0`). Defaults to loopback-only.
    #[serde(default = "default_false")]
    pub allow_non_loopback_listen: bool,
    #[serde(default = "default_true")]
    pub enable_tcp: bool,
    #[serde(default = "default_true")]
    pub enable_quic: bool,
    #[serde(default = "default_true")]
    pub prefer_quic: bool,
    #[serde(default = "default_true")]
    pub adaptive_carrier: bool,
    #[serde(default = "default_true")]
    pub enable_mux: bool,
    #[serde(default = "default_true")]
    pub tls13_only: bool,
    #[serde(default = "default_tcp_alpn")]
    pub tcp_alpn: Vec<String>,
    #[serde(default = "default_quic_alpn")]
    pub quic_alpn: Vec<String>,
    #[serde(default = "default_padding_max")]
    pub padding_max_bytes: usize,
    #[serde(default = "default_quic_cooldown")]
    pub quic_cooldown_secs: u64,
    #[serde(default = "default_pool_idle")]
    pub pool_max_idle_secs: u64,
    #[serde(default = "default_window")]
    pub window_bytes: usize,
    /// Admission budget for session buffer reservations; excludes shared transports and RSS.
    #[serde(default = "default_session_budget")]
    pub session_buffer_budget_bytes: usize,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
    #[serde(default = "default_path_timeout")]
    pub path_timeout_secs: u64,
    #[serde(default = "default_reconnect_initial")]
    pub reconnect_initial_ms: u64,
    #[serde(default = "default_reconnect_max")]
    pub reconnect_max_ms: u64,
    #[serde(default = "default_quic_idle_timeout")]
    pub quic_idle_timeout_secs: u64,
    #[serde(default = "default_quic_keepalive")]
    pub quic_keepalive_secs: u64,
    #[serde(default = "default_quic_datagram_buffer")]
    pub quic_datagram_buffer_bytes: usize,
    #[serde(default = "default_quic_stream_receive_window")]
    pub quic_stream_receive_window_bytes: u32,
    #[serde(default = "default_quic_receive_window")]
    pub quic_receive_window_bytes: u32,
    #[serde(default = "default_quic_send_window")]
    pub quic_send_window_bytes: u64,
    #[serde(default = "default_true")]
    pub allow_udp_tcp_fallback: bool,
    #[serde(default = "default_false")]
    pub prewarm_standby: bool,
    #[serde(default = "default_true")]
    pub fast_path: bool,
    /// Wire version this client speaks: 4 (default) or 3. The server
    /// dual-reads both since v0.0.7; upgrade the server before using
    /// the v4 default, or pin 3 for a not-yet-upgraded server. A
    /// failed v4 handshake fails the connection -- it never retries
    /// as v3.
    #[serde(default = "default_wire_version")]
    pub wire_version: u16,
}

fn default_wire_version() -> u16 {
    crate::wire::VERSION_V4
}

fn validate_wire_version(field: &str, version: u16) -> Result<()> {
    ensure!(
        crate::wire::WireVersion::from_number(version).is_some(),
        "{field} must be 3 or 4 (got {version})"
    );
    Ok(())
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.session_buffer_budget_bytes
                >= if self.fast_path {
                    crate::resources::DIRECT_SESSION_CHARGE
                } else {
                    crate::resources::session_charge(self.window_bytes)
                }
                && self.session_buffer_budget_bytes <= crate::resources::PROCESS_SESSION_BUDGET,
            "session_buffer_budget_bytes must admit one session and be <= process session budget"
        );
        validate_transport(
            self.window_bytes,
            self.heartbeat_secs,
            self.path_timeout_secs,
            self.quic_idle_timeout_secs,
            self.quic_keepalive_secs,
            self.quic_datagram_buffer_bytes,
            self.quic_stream_receive_window_bytes,
            self.quic_receive_window_bytes,
            self.quic_send_window_bytes,
        )?;
        ensure!(
            self.reconnect_initial_ms > 0,
            "reconnect_initial_ms must be > 0"
        );
        ensure!(
            self.reconnect_max_ms >= self.reconnect_initial_ms,
            "reconnect_max_ms must be >= reconnect_initial_ms"
        );
        ensure!(
            self.enable_tcp || self.enable_quic,
            "at least one transport must be enabled"
        );
        ensure!(
            self.padding_max_bytes <= 4096,
            "padding_max_bytes must be <= 4096"
        );
        validate_wire_version("wire_version", self.wire_version)?;
        validate_alpn("tcp_alpn", &self.tcp_alpn)?;
        validate_alpn("quic_alpn", &self.quic_alpn)?;
        validate_required_strings(&[
            ("server", &self.server),
            ("server_name", &self.server_name),
            ("token", &self.token),
            ("socks_listen", &self.socks_listen),
        ])?;
        validate_token_strength("token", &self.token)?;
        validate_local_listen(
            "socks_listen",
            &self.socks_listen,
            self.allow_non_loopback_listen,
        )?;
        if self.enable_admin {
            validate_required_strings(&[("admin_listen", &self.admin_listen)])?;
            validate_local_listen(
                "admin_listen",
                &self.admin_listen,
                self.allow_non_loopback_listen,
            )?;
        }
        if let Some(der) = &self.cert_der {
            ensure!(
                der.len() >= 2 && der[0] == 0x30,
                "cert_der must be a DER SEQUENCE"
            );
        } else {
            ensure!(
                !self.cert_file.as_os_str().is_empty(),
                "cert_file must not be empty"
            );
        }
        Ok(())
    }

    /// The wire version selected for every connection this client
    /// opens. Falls back to the v4 default if the field was never
    /// validated.
    pub fn selected_wire_version(&self) -> crate::wire::WireVersion {
        crate::wire::WireVersion::from_number(self.wire_version)
            .unwrap_or(crate::wire::WireVersion::V4)
    }

    pub fn from_invitation(invitation: Invitation) -> Result<Self> {
        invitation.validate()?;
        let der = invitation.decode_certificate()?;
        let config = Self {
            server: invitation.server,
            server_name: normalize_server_name(&invitation.server_name).to_owned(),
            token: invitation.token,
            cert_file: PathBuf::new(),
            cert_der: Some(der),
            socks_listen: default_socks(),
            admin_listen: default_admin(),
            enable_admin: default_true(),
            allow_non_loopback_listen: default_false(),
            enable_tcp: default_true(),
            enable_quic: invitation.enable_quic,
            prefer_quic: invitation.enable_quic,
            adaptive_carrier: true,
            enable_mux: default_true(),
            tls13_only: default_true(),
            tcp_alpn: default_tcp_alpn(),
            quic_alpn: default_quic_alpn(),
            padding_max_bytes: default_padding_max(),
            quic_cooldown_secs: default_quic_cooldown(),
            pool_max_idle_secs: default_pool_idle(),
            window_bytes: default_window(),
            session_buffer_budget_bytes: default_session_budget(),
            heartbeat_secs: default_heartbeat(),
            path_timeout_secs: default_path_timeout(),
            reconnect_initial_ms: default_reconnect_initial(),
            reconnect_max_ms: default_reconnect_max(),
            quic_idle_timeout_secs: default_quic_idle_timeout(),
            quic_keepalive_secs: default_quic_keepalive(),
            quic_datagram_buffer_bytes: default_quic_datagram_buffer(),
            quic_stream_receive_window_bytes: default_quic_stream_receive_window(),
            quic_receive_window_bytes: default_quic_receive_window(),
            quic_send_window_bytes: default_quic_send_window(),
            allow_udp_tcp_fallback: default_true(),
            prewarm_standby: default_false(),
            fast_path: default_true(),
            wire_version: invitation.wire_version.unwrap_or_else(default_wire_version),
        };
        config.validate()?;
        Ok(config)
    }
}

// Share validation across the client and server's flattened transport settings.
#[allow(clippy::too_many_arguments)]
fn validate_transport(
    window_bytes: usize,
    heartbeat_secs: u64,
    path_timeout_secs: u64,
    quic_idle_timeout_secs: u64,
    quic_keepalive_secs: u64,
    quic_datagram_buffer_bytes: usize,
    quic_stream_receive_window_bytes: u32,
    quic_receive_window_bytes: u32,
    quic_send_window_bytes: u64,
) -> Result<()> {
    ensure!(
        (MIN_QUIC_STREAM_RECEIVE_WINDOW_BYTES..=MAX_QUIC_STREAM_RECEIVE_WINDOW_BYTES)
            .contains(&quic_stream_receive_window_bytes),
        "quic_stream_receive_window_bytes must be in {MIN_QUIC_STREAM_RECEIVE_WINDOW_BYTES}..={MAX_QUIC_STREAM_RECEIVE_WINDOW_BYTES}"
    );
    ensure!(
        quic_receive_window_bytes >= quic_stream_receive_window_bytes
            && quic_receive_window_bytes <= MAX_QUIC_RECEIVE_WINDOW_BYTES,
        "quic_receive_window_bytes must be >= quic_stream_receive_window_bytes and <= {MAX_QUIC_RECEIVE_WINDOW_BYTES}"
    );
    ensure!(
        (MIN_QUIC_SEND_WINDOW_BYTES..=MAX_QUIC_SEND_WINDOW_BYTES).contains(&quic_send_window_bytes),
        "quic_send_window_bytes must be in {MIN_QUIC_SEND_WINDOW_BYTES}..={MAX_QUIC_SEND_WINDOW_BYTES}"
    );
    crate::wire::validate_window(window_bytes).context("invalid window_bytes")?;
    ensure!(heartbeat_secs > 0, "heartbeat_secs must be > 0");
    ensure!(
        path_timeout_secs > heartbeat_secs,
        "path_timeout_secs must be > heartbeat_secs"
    );
    ensure!(
        quic_idle_timeout_secs > 0,
        "quic_idle_timeout_secs must be > 0"
    );
    ensure!(
        quic_keepalive_secs > 0 && quic_keepalive_secs < quic_idle_timeout_secs,
        "quic_keepalive_secs must be > 0 and < quic_idle_timeout_secs"
    );
    ensure!(
        quic_datagram_buffer_bytes > 0,
        "quic_datagram_buffer_bytes must be > 0"
    );
    Ok(())
}

fn validate_required_strings(fields: &[(&str, &str)]) -> Result<()> {
    for (name, value) in fields {
        ensure!(!value.trim().is_empty(), "{name} must not be empty");
    }
    Ok(())
}

fn validate_alpn(name: &str, entries: &[String]) -> Result<()> {
    for entry in entries {
        ensure!(!entry.trim().is_empty(), "{name} entries must not be empty");
        ensure!(entry.len() <= 255, "{name} entry exceeds 255 bytes");
    }
    Ok(())
}

fn default_tcp_alpn() -> Vec<String> {
    vec!["h2".into(), "http/1.1".into()]
}
fn default_quic_alpn() -> Vec<String> {
    vec!["h3".into()]
}
fn default_max_pending_handshakes() -> usize {
    256
}
fn default_padding_max() -> usize {
    256
}
fn default_replay_window() -> u64 {
    120
}
fn default_blocked_ports() -> Vec<u16> {
    vec![25, 465, 587]
}
fn default_quic_cooldown() -> u64 {
    60
}
fn default_pool_idle() -> u64 {
    120
}

fn default_window() -> usize {
    crate::wire::WINDOW
}
fn default_heartbeat() -> u64 {
    2
}
fn default_path_timeout() -> u64 {
    10
}
fn default_session_idle() -> u64 {
    300
}
fn default_udp_idle() -> u64 {
    120
}
fn default_reconnect_initial() -> u64 {
    250
}
fn default_reconnect_max() -> u64 {
    5000
}
fn default_quic_idle_timeout() -> u64 {
    30
}
fn default_quic_keepalive() -> u64 {
    5
}
fn default_quic_stream_receive_window() -> u32 {
    DEFAULT_QUIC_STREAM_RECEIVE_WINDOW_BYTES
}
fn default_quic_receive_window() -> u32 {
    DEFAULT_QUIC_RECEIVE_WINDOW_BYTES
}
fn default_quic_send_window() -> u64 {
    DEFAULT_QUIC_SEND_WINDOW_BYTES
}
fn default_quic_datagram_buffer() -> usize {
    2 * 1024 * 1024
}
fn default_socks() -> String {
    "127.0.0.1:1080".into()
}
fn default_admin() -> String {
    "127.0.0.1:38881".into()
}
fn default_true() -> bool {
    true
}
fn default_false() -> bool {
    false
}
fn is_true(value: &bool) -> bool {
    *value
}

pub fn normalize_server_name(name: &str) -> &str {
    let trimmed = name.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return inner;
        }
    }
    trimmed
}

pub fn extract_host(address: &str) -> Option<&str> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(host);
        }
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Some(trimmed);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty()
            && !host.contains(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(host);
        }
        return None;
    }
    Some(trimmed)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub server: String,
    pub server_name: String,
    pub token: String,
    pub certificate: String,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enable_quic: bool,
    /// Highest wire version the server speaks, announced so importing
    /// clients select it. Absent in older invitations = v3. Older
    /// clients ignore the unknown field and keep speaking v3, which
    /// dual-read servers still accept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_version: Option<u16>,
}

impl Invitation {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("read invitation {}", path.display()))?;
        let invitation: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse invitation {}", path.display()))?;
        invitation.validate()?;
        Ok(invitation)
    }

    pub fn validate(&self) -> Result<()> {
        validate_required_strings(&[
            ("server", &self.server),
            ("server_name", &self.server_name),
            ("token", &self.token),
        ])?;
        if let Some(name) = &self.name {
            ensure!(!name.trim().is_empty(), "node name must not be empty");
        }
        if let Some(version) = self.wire_version {
            validate_wire_version("invitation wire_version", version)?;
        }
        self.decode_certificate()?;
        Ok(())
    }

    pub fn decode_certificate(&self) -> Result<Vec<u8>> {
        let der = STANDARD_NO_PAD
            .decode(&self.certificate)
            .or_else(|_| STANDARD.decode(&self.certificate))
            .context("decode invitation certificate")?;
        ensure!(
            der.len() >= 2 && der[0] == 0x30,
            "invitation certificate must be a DER SEQUENCE"
        );
        Ok(der)
    }

    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.server_name)
    }

    pub fn to_link(&self) -> Result<String> {
        self.validate()?;
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?);
        let mut fragment = String::new();
        for ch in self.display_name().chars() {
            if matches!(ch, '#' | '%') || ch.is_whitespace() || ch.is_control() {
                for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                    fragment.push_str(&format!("%{byte:02X}"));
                }
            } else {
                fragment.push(ch);
            }
        }
        Ok(format!("{NODE_LINK_PREFIX}{payload}#{fragment}"))
    }

    pub fn from_link(link: &str) -> Result<Self> {
        let payload = strip_node_link_prefix(link.trim())
            .context("node link must start with lantao:// or otter://")?;
        let payload = payload
            .split_once('#')
            .map_or(payload, |(data, _)| data)
            .trim();
        ensure!(!payload.is_empty(), "node link payload must not be empty");
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .or_else(|_| URL_SAFE.decode(payload))
            .or_else(|_| STANDARD_NO_PAD.decode(payload))
            .or_else(|_| STANDARD.decode(payload))
            .context("decode node link payload")?;
        let invitation: Self =
            serde_json::from_slice(&bytes).context("parse node link invitation")?;
        invitation.validate()?;
        Ok(invitation)
    }
}

pub fn load_server(path: &Path) -> Result<ServerConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let config: ServerConfig = toml::from_str(&text)?;
    config.validate()?;
    Ok(config)
}
pub fn load_client(path: &Path) -> Result<ClientConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let config: ClientConfig = toml::from_str(&text)?;
    config.validate()?;
    Ok(config)
}
/// Atomically replace a file with private (0600 on Unix) contents.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".lantao-private-{:032x}.tmp",
        rand::random::<u128>()
    ));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("create temporary file for {}", path.display()))?;
    let result = (|| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))?;
        // Persist the rename itself; without syncing the directory a crash
        // could leave the old entry (or none) despite the file data being on
        // disk. Best effort: not every filesystem supports directory fsync.
        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[derive(Debug, Clone)]
pub struct ServerSetupOptions<'a> {
    pub dir: &'a Path,
    pub server_name: &'a str,
    pub advertised: &'a str,
    pub port: Option<u16>,
    pub allow_private_targets: bool,
    pub fallback_addr: Option<String>,
    pub enable_quic: bool,
    pub force: bool,
    pub quic_window_profile: QuicWindowProfile,
    pub node_name: Option<String>,
    /// Print the token-bearing node link to stdout. Off by default so setup
    /// output captured in terminal/CI logs does not retain the credential.
    pub print_node_link: bool,
}

pub fn setup_server(dir: &Path, server_name: &str, advertised: &str) -> Result<()> {
    setup_server_with_options(dir, server_name, advertised, None, false)
}

pub fn setup_server_with_options(
    dir: &Path,
    server_name: &str,
    advertised: &str,
    port: Option<u16>,
    allow_private_targets: bool,
) -> Result<()> {
    setup_server_configured(ServerSetupOptions {
        dir,
        server_name,
        advertised,
        port,
        allow_private_targets,
        fallback_addr: None,
        enable_quic: true,
        force: true,
        quic_window_profile: QuicWindowProfile::Default,
        node_name: None,
        print_node_link: false,
    })
}

pub fn setup_server_configured(opts: ServerSetupOptions<'_>) -> Result<()> {
    let server_name = normalize_server_name(opts.server_name);
    ensure!(!server_name.is_empty(), "server name must not be empty");
    let advertised = opts.advertised.trim();
    ensure!(
        !advertised.is_empty(),
        "advertised address must not be empty"
    );
    if let Some(fallback) = &opts.fallback_addr {
        ensure!(
            !fallback.trim().is_empty(),
            "fallback_addr must not be empty"
        );
    }
    let port = opts.port.unwrap_or_else(|| {
        advertised
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|&port| port > 0)
            .unwrap_or(443)
    });
    ensure!(port > 0, "listen port must be > 0");
    let server_toml = opts.dir.join("server.toml");
    ensure!(
        opts.force || !server_toml.exists(),
        "refusing to overwrite existing {}; pass --force to replace it",
        server_toml.display()
    );
    fs::create_dir_all(opts.dir)?;
    let key = KeyPair::generate()?;
    let mut sans = vec![server_name.to_owned()];
    if let Some(host) = extract_host(advertised) {
        if host.parse::<std::net::IpAddr>().is_ok() && host != server_name {
            sans.push(host.to_owned());
        }
    }
    let cert = CertificateParams::new(sans)?.self_signed(&key)?;
    let cert_der = cert.der().as_ref();
    let key_der = key.serialize_der();
    let cert_path = opts.dir.join("server.crt");
    let key_path = opts.dir.join("server.key");
    write_private(&cert_path, cert_der)?;
    write_private(&key_path, &key_der)?;
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let token = STANDARD_NO_PAD.encode(raw);
    let (stream_receive_window, receive_window, send_window) = opts.quic_window_profile.windows();
    let server = ServerConfig {
        listen_tcp: format!("0.0.0.0:{port}"),
        listen_quic: if opts.enable_quic {
            format!("0.0.0.0:{port}")
        } else {
            String::new()
        },
        token: token.clone(),
        tokens: Vec::new(),
        cert_file: cert_path,
        key_file: key_path,
        fallback_addr: opts.fallback_addr,
        enable_tcp: true,
        enable_quic: opts.enable_quic,
        tls13_only: default_true(),
        tcp_alpn: default_tcp_alpn(),
        quic_alpn: default_quic_alpn(),
        max_sessions: default_sessions(),
        max_pending_handshakes: default_max_pending_handshakes(),
        padding_max_bytes: default_padding_max(),
        replay_window_secs: default_replay_window(),
        window_bytes: default_window(),
        session_buffer_budget_bytes: default_server_session_budget(),
        heartbeat_secs: default_heartbeat(),
        path_timeout_secs: default_path_timeout(),
        session_idle_secs: default_session_idle(),
        udp_idle_secs: default_udp_idle(),
        quic_idle_timeout_secs: default_quic_idle_timeout(),
        quic_keepalive_secs: default_quic_keepalive(),
        quic_datagram_buffer_bytes: default_quic_datagram_buffer(),
        quic_stream_receive_window_bytes: stream_receive_window,
        quic_receive_window_bytes: receive_window,
        quic_send_window_bytes: send_window,
        allow_private_targets: opts.allow_private_targets,
        allowed_targets: Vec::new(),
        blocked_ports: default_blocked_ports(),
        allow_udp_tcp_fallback: default_true(),
    };
    server.validate()?;
    write_private(&server_toml, toml::to_string_pretty(&server)?.as_bytes())?;
    let invitation = Invitation {
        name: normalized_node_name(opts.node_name.as_deref()),
        server: advertised.into(),
        server_name: server_name.into(),
        token,
        certificate: STANDARD_NO_PAD.encode(cert_der),
        enable_quic: opts.enable_quic,
        // This server dual-reads v3/v4; announce v4 so importing
        // clients select it. Older clients ignore the field.
        wire_version: Some(crate::wire::VERSION_V4),
    };
    let invitation_path = opts.dir.join("invitation.json");
    write_private(&invitation_path, &serde_json::to_vec_pretty(&invitation)?)?;
    let fingerprint = Sha256::digest(cert_der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // The node link embeds the token; only materialize/print it on explicit
    // request so default setup output is safe to keep in logs.
    let link = if opts.print_node_link {
        Some(invitation.to_link()?)
    } else {
        None
    };
    for line in setup_output_lines(opts.dir, &invitation_path, &fingerprint, link.as_deref()) {
        println!("{line}");
    }
    Ok(())
}

fn setup_output_lines(
    dir: &Path,
    invitation_path: &Path,
    fingerprint: &str,
    link: Option<&str>,
) -> Vec<String> {
    let mut lines = vec![
        format!("Server files created in {}", dir.display()),
        format!("Certificate SHA-256: {fingerprint}"),
    ];
    match link {
        Some(link) => lines.push(format!("Node link: {link}")),
        None => lines.push(format!(
            "Node link not printed (it contains the token); invitation saved to {}. \
             Print it explicitly with `lantao-server link --invitation {}` \
             or re-run setup with --print-node-link.",
            invitation_path.display(),
            invitation_path.display()
        )),
    }
    lines.push(
        "Copy invitation.json to the client with a secure channel. Keep server.key private.".into(),
    );
    lines
}

#[derive(Debug, Clone, Default)]
pub struct ClientImportOptions<'a> {
    pub socks_listen: Option<&'a str>,
    pub allow_non_loopback_listen: bool,
    pub prefer_tcp: bool,
    pub disable_quic: bool,
    pub quic_window_profile: QuicWindowProfile,
}

pub fn import_invitation(path: &Path, output: &Path) -> Result<()> {
    write_client_config_with_options(
        Invitation::from_file(path)?,
        output,
        ClientImportOptions::default(),
    )
}

fn normalized_node_name(name: Option<&str>) -> Option<String> {
    name.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub fn export_node_link(invitation_path: &Path) -> Result<String> {
    export_node_link_with_name(invitation_path, None)
}

/// Preview a custom display name without changing the invitation on disk.
pub fn export_node_link_with_name(
    invitation_path: &Path,
    node_name: Option<&str>,
) -> Result<String> {
    let mut invitation = Invitation::from_file(invitation_path)?;
    if let Some(name) = normalized_node_name(node_name) {
        invitation.name = Some(name);
    }
    invitation.to_link()
}

/// Change only the display name, retaining credentials and all transport settings.
pub fn set_invitation_node_name(invitation_path: &Path, node_name: Option<&str>) -> Result<String> {
    let mut invitation = Invitation::from_file(invitation_path)?;
    invitation.name = normalized_node_name(node_name);
    let link = invitation.to_link()?;
    write_private(invitation_path, &serde_json::to_vec_pretty(&invitation)?)?;
    Ok(link)
}

pub fn import_source(source: &str, output: &Path) -> Result<()> {
    import_source_with_options(source, output, ClientImportOptions::default())
}

pub fn import_source_with_options(
    source: &str,
    output: &Path,
    opts: ClientImportOptions<'_>,
) -> Result<()> {
    let invitation = if strip_node_link_prefix(source.trim_start()).is_some() {
        Invitation::from_link(source)?
    } else {
        Invitation::from_file(Path::new(source))?
    };
    write_client_config_with_options(invitation, output, opts)
}

fn write_client_config_with_options(
    invitation: Invitation,
    output: &Path,
    opts: ClientImportOptions<'_>,
) -> Result<()> {
    invitation.validate()?;
    let cert = invitation.decode_certificate()?;
    let enable_quic = invitation.enable_quic && !opts.disable_quic;
    let prefer_quic = enable_quic && !opts.prefer_tcp;
    let socks_listen = opts
        .socks_listen
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(default_socks);
    let (stream_receive_window, receive_window, send_window) = opts.quic_window_profile.windows();
    let config = ClientConfig {
        server: invitation.server,
        server_name: normalize_server_name(&invitation.server_name).to_owned(),
        token: invitation.token,
        cert_file: output.with_extension("crt"),
        cert_der: None,
        socks_listen,
        admin_listen: default_admin(),
        enable_admin: default_true(),
        allow_non_loopback_listen: opts.allow_non_loopback_listen,
        enable_tcp: true,
        enable_quic,
        prefer_quic,
        adaptive_carrier: true,
        enable_mux: default_true(),
        tls13_only: default_true(),
        tcp_alpn: default_tcp_alpn(),
        quic_alpn: default_quic_alpn(),
        padding_max_bytes: default_padding_max(),
        quic_cooldown_secs: default_quic_cooldown(),
        pool_max_idle_secs: default_pool_idle(),
        window_bytes: default_window(),
        session_buffer_budget_bytes: default_session_budget(),
        heartbeat_secs: default_heartbeat(),
        path_timeout_secs: default_path_timeout(),
        reconnect_initial_ms: default_reconnect_initial(),
        reconnect_max_ms: default_reconnect_max(),
        quic_idle_timeout_secs: default_quic_idle_timeout(),
        quic_keepalive_secs: default_quic_keepalive(),
        quic_datagram_buffer_bytes: default_quic_datagram_buffer(),
        quic_stream_receive_window_bytes: stream_receive_window,
        quic_receive_window_bytes: receive_window,
        quic_send_window_bytes: send_window,
        allow_udp_tcp_fallback: default_true(),
        prewarm_standby: default_false(),
        fast_path: default_true(),
        wire_version: invitation.wire_version.unwrap_or_else(default_wire_version),
    };
    config.validate()?;
    write_private(&config.cert_file, &cert)?;
    write_private(output, toml::to_string_pretty(&config)?.as_bytes())?;
    println!("Client config written to {}", output.display());
    Ok(())
}
pub fn load_cert(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("read certificate {}", path.display()))
}

fn default_session_budget() -> usize {
    crate::resources::DEFAULT_SESSION_BUDGET
}

fn default_server_session_budget() -> usize {
    crate::resources::PROCESS_SESSION_BUDGET
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_SERVER: &str = r#"
listen_tcp = "0.0.0.0:443"
listen_quic = "0.0.0.0:443"
token = "test-token-0123456789"
cert_file = "server.crt"
key_file = "server.key"
"#;

    const LEGACY_CLIENT: &str = r#"
server = "127.0.0.1:443"
server_name = "example.test"
token = "test-token-0123456789"
cert_file = "server.crt"
"#;

    const INVALID_TRANSPORT_SETTINGS: &[&str] = &[
        "session_buffer_budget_bytes = 0",
        "session_buffer_budget_bytes = 1073741825",
        "window_bytes = 0",
        "window_bytes = 65535",
        "window_bytes = 67108865",
        "heartbeat_secs = 0",
        "path_timeout_secs = 0",
        "path_timeout_secs = 1",
        "path_timeout_secs = 2",
        "quic_idle_timeout_secs = 0",
        "quic_keepalive_secs = 0",
        "quic_keepalive_secs = 30",
        "quic_keepalive_secs = 31",
        "quic_datagram_buffer_bytes = 0",
        "quic_stream_receive_window_bytes = 0",
        "quic_stream_receive_window_bytes = 262143",
        "quic_stream_receive_window_bytes = 16777217",
        "quic_receive_window_bytes = 0",
        "quic_receive_window_bytes = 8388607",
        "quic_receive_window_bytes = 134217729",
        "quic_send_window_bytes = 0",
        "quic_send_window_bytes = 262143",
        "quic_send_window_bytes = 134217729",
    ];

    const INVALID_SERVER_SETTINGS: &[&str] = &[
        "session_idle_secs = 0",
        "udp_idle_secs = 0",
        "max_sessions = 0",
        "max_pending_handshakes = 0",
        "padding_max_bytes = 4097",
        "replay_window_secs = 0",
        "enable_tcp = false\nenable_quic = false",
        "listen_tcp = ''",
        "listen_quic = ' '",
        "token = ''",
        "token = '   '\ntokens = ['valid-token-012345']",
        "tokens = ['']",
        "tokens = ['valid-token-012345', ' ']",
        "fallback_addr = ''",
        "fallback_addr = '  '",
        "tcp_alpn = ['']",
        "quic_alpn = [' ']",
        "cert_file = ''",
        "key_file = ''",
    ];

    const INVALID_CLIENT_SETTINGS: &[&str] = &[
        "reconnect_initial_ms = 0",
        "reconnect_max_ms = 249",
        "enable_tcp = false\nenable_quic = false",
        "padding_max_bytes = 4097",
        "tcp_alpn = ['']",
        "quic_alpn = [' ']",
        "server = ''",
        "server_name = ' '",
        "token = ''",
        "cert_file = ''",
        "socks_listen = ''",
        "admin_listen = ''",
        "wire_version = 2",
        "wire_version = 5",
    ];

    fn with_settings<T: serde::de::DeserializeOwned>(legacy: &str, settings: &str) -> T {
        let mut values: toml::Table = toml::from_str(legacy).unwrap();
        values.extend(toml::from_str::<toml::Table>(settings).unwrap());
        toml::Value::Table(values).try_into().unwrap()
    }

    fn assert_server_defaults(config: &ServerConfig) {
        assert_eq!(
            (
                config.quic_stream_receive_window_bytes,
                config.quic_receive_window_bytes,
                config.quic_send_window_bytes
            ),
            (8 * 1024 * 1024, 32 * 1024 * 1024, 16 * 1024 * 1024)
        );
        assert!(config.tokens.is_empty());
        assert_eq!(config.all_tokens(), vec![config.token.as_str()]);
        assert!(config.fallback_addr.is_none());
        assert!(config.enable_tcp);
        assert!(config.enable_quic);
        assert!(config.tls13_only);
        assert_eq!(config.tcp_alpn, vec!["h2", "http/1.1"]);
        assert_eq!(config.quic_alpn, vec!["h3"]);
        assert_eq!(config.max_sessions, 4096);
        assert_eq!(config.max_pending_handshakes, 256);
        assert_eq!(config.padding_max_bytes, 256);
        assert_eq!(config.replay_window_secs, 120);
        assert_eq!(config.window_bytes, crate::wire::WINDOW);
        assert_eq!(config.heartbeat_secs, 2);
        assert_eq!(config.path_timeout_secs, 10);
        assert_eq!(config.session_idle_secs, 300);
        assert_eq!(config.udp_idle_secs, 120);
        assert_eq!(config.quic_idle_timeout_secs, 30);
        assert_eq!(config.quic_keepalive_secs, 5);
        assert_eq!(config.quic_datagram_buffer_bytes, 2 * 1024 * 1024);
        assert!(!config.allow_private_targets);
        assert!(config.allowed_targets.is_empty());
        assert_eq!(config.blocked_ports, vec![25, 465, 587]);
        assert!(config.allow_udp_tcp_fallback);
        config.validate().unwrap();
    }

    fn assert_client_defaults(config: &ClientConfig) {
        assert_eq!(
            (
                config.quic_stream_receive_window_bytes,
                config.quic_receive_window_bytes,
                config.quic_send_window_bytes
            ),
            (8 * 1024 * 1024, 32 * 1024 * 1024, 16 * 1024 * 1024)
        );
        assert!(config.cert_der.is_none());
        assert_eq!(config.socks_listen, "127.0.0.1:1080");
        assert_eq!(config.admin_listen, "127.0.0.1:38881");
        assert!(config.enable_admin);
        assert!(config.enable_tcp);
        assert!(config.enable_quic);
        assert!(config.prefer_quic);
        assert!(config.enable_mux);
        assert!(config.tls13_only);
        assert_eq!(config.tcp_alpn, vec!["h2", "http/1.1"]);
        assert_eq!(config.quic_alpn, vec!["h3"]);
        assert_eq!(config.padding_max_bytes, 256);
        assert_eq!(config.quic_cooldown_secs, 60);
        assert_eq!(config.pool_max_idle_secs, 120);
        assert_eq!(config.window_bytes, crate::wire::WINDOW);
        assert_eq!(config.heartbeat_secs, 2);
        assert_eq!(config.path_timeout_secs, 10);
        assert_eq!(config.reconnect_initial_ms, 250);
        assert_eq!(config.reconnect_max_ms, 5000);
        assert_eq!(config.quic_idle_timeout_secs, 30);
        assert_eq!(config.quic_keepalive_secs, 5);
        assert_eq!(config.quic_datagram_buffer_bytes, 2 * 1024 * 1024);
        assert!(config.allow_udp_tcp_fallback);
        assert!(!config.allow_non_loopback_listen);
        assert!(!config.prewarm_standby);
        assert!(config.fast_path);
        config.validate().unwrap();
    }

    fn invitation() -> Invitation {
        Invitation {
            name: None,
            server: "example.test:443".into(),
            server_name: "example.test".into(),
            token: "test-token-0123456789".into(),
            certificate: STANDARD_NO_PAD.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
            enable_quic: true,
            wire_version: None,
        }
    }

    #[test]
    fn node_names_roundtrip_in_payload_and_escape_only_fragment() {
        for (name, fragment) in [
            ("香港-01", "香港-01"),
            ("US-LA", "US-LA"),
            ("  HK-Node 01  ", "HK-Node%2001"),
            (
                "a#b% c\n\t\u{2003}\u{7f}d",
                "a%23b%25%20c%0A%09%E2%80%83%7Fd",
            ),
        ] {
            let invitation = Invitation {
                name: Some(name.into()),
                ..invitation()
            };
            let link = invitation.to_link().unwrap();
            assert!(link.ends_with(&format!("#{fragment}")), "{link}");
            assert_eq!(Invitation::from_link(&link).unwrap(), invitation);
            let (payload, _) = link.split_once('#').unwrap();
            assert_eq!(
                Invitation::from_link(&format!("{payload}#arbitrary text")).unwrap(),
                invitation
            );
        }
        let legacy_json = serde_json::to_value(invitation()).unwrap();
        assert!(legacy_json.get("name").is_none());
        let legacy: Invitation = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.name, None);
        assert_eq!(legacy.display_name(), legacy.server_name);
        assert!(legacy.to_link().unwrap().ends_with("#example.test"));
        for name in ["", " \t\n"] {
            let invalid = Invitation {
                name: Some(name.into()),
                ..invitation()
            };
            assert_eq!(invalid.display_name(), invalid.server_name);
            assert!(invalid
                .validate()
                .unwrap_err()
                .to_string()
                .contains("node name must not be empty"));
            assert!(invalid.to_link().is_err());
        }
    }

    #[test]
    fn setting_and_previewing_node_names_preserves_invitation_and_credentials() {
        let dir = std::env::temp_dir().join(format!("otter-node-name-{}", rand::random::<u64>()));
        setup_server(&dir, "example.test", "example.test:443").unwrap();
        let path = dir.join("invitation.json");
        let original = Invitation::from_file(&path).unwrap();
        let credentials = ["server.toml", "server.crt", "server.key"]
            .map(|name| fs::read(dir.join(name)).unwrap());
        for name in [Some("  香港-01  "), Some("HK-Node 01"), Some(" \t"), None] {
            let before = fs::read(&path).unwrap();
            let preview = export_node_link_with_name(&path, name).unwrap();
            assert_eq!(fs::read(&path).unwrap(), before);
            let link = set_invitation_node_name(&path, name).unwrap();
            let updated = Invitation::from_file(&path).unwrap();
            assert_eq!(updated.name, normalized_node_name(name));
            assert_eq!(
                Invitation {
                    name: original.name.clone(),
                    ..updated.clone()
                },
                original
            );
            assert_eq!(Invitation::from_link(&link).unwrap(), updated);
            if normalized_node_name(name).is_some() {
                assert_eq!(preview, link);
            }
            assert_eq!(export_node_link(&path).unwrap(), link);
            // Preview is read-only even when overriding a stored name.
            let stored = fs::read(&path).unwrap();
            export_node_link_with_name(&path, Some("preview")).unwrap();
            assert_eq!(fs::read(&path).unwrap(), stored);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        for (name, bytes) in ["server.toml", "server.crt", "server.key"]
            .into_iter()
            .zip(credentials)
        {
            assert_eq!(fs::read(dir.join(name)).unwrap(), bytes);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn quic_window_profiles_and_custom_bounds_are_valid_for_client_and_server() {
        assert_eq!(
            QuicWindowProfile::default().windows(),
            (8 << 20, 32 << 20, 16 << 20)
        );
        assert_eq!(
            QuicWindowProfile::High.windows(),
            (16 << 20, 64 << 20, 32 << 20)
        );
        for value in ["default", "DEFAULT", "DeFaUlT"] {
            assert_eq!(
                value.parse::<QuicWindowProfile>().unwrap(),
                QuicWindowProfile::Default
            );
        }
        for value in ["high", "HIGH", "HiGh"] {
            assert_eq!(
                value.parse::<QuicWindowProfile>().unwrap(),
                QuicWindowProfile::High
            );
        }
        for value in ["", "medium", " high "] {
            assert!(value.parse::<QuicWindowProfile>().is_err());
        }
        for (stream, receive, send) in [
            QuicWindowProfile::Default.windows(),
            QuicWindowProfile::High.windows(),
            (256 << 10, 256 << 10, 256 << 10),
            (16 << 20, 128 << 20, 128 << 20),
            (3 << 20, 12 << 20, 7 << 20),
        ] {
            let settings = format!("quic_stream_receive_window_bytes = {stream}\nquic_receive_window_bytes = {receive}\nquic_send_window_bytes = {send}");
            let server: ServerConfig = with_settings(LEGACY_SERVER, &settings);
            let client: ClientConfig = with_settings(LEGACY_CLIENT, &settings);
            server.validate().unwrap();
            client.validate().unwrap();
            let server: ServerConfig = toml::from_str(&toml::to_string(&server).unwrap()).unwrap();
            let client: ClientConfig = toml::from_str(&toml::to_string(&client).unwrap()).unwrap();
            assert_eq!(
                (
                    server.quic_stream_receive_window_bytes,
                    server.quic_receive_window_bytes,
                    server.quic_send_window_bytes
                ),
                (stream, receive, send)
            );
            assert_eq!(
                (
                    client.quic_stream_receive_window_bytes,
                    client.quic_receive_window_bytes,
                    client.quic_send_window_bytes
                ),
                (stream, receive, send)
            );
        }
    }

    #[test]
    fn setup_and_import_apply_quic_window_profiles_and_trim_node_names() {
        let dir = std::env::temp_dir().join(format!("otter-profile-{}", rand::random::<u64>()));
        for profile in [QuicWindowProfile::Default, QuicWindowProfile::High] {
            for name in ["  香港-01  ", "  "] {
                setup_server_configured(ServerSetupOptions {
                    dir: &dir,
                    server_name: "example.test",
                    advertised: "example.test:443",
                    port: None,
                    allow_private_targets: false,
                    fallback_addr: None,
                    enable_quic: true,
                    force: true,
                    quic_window_profile: profile,
                    node_name: Some(name.into()),
                    print_node_link: false,
                })
                .unwrap();
                let server = load_server(&dir.join("server.toml")).unwrap();
                assert_eq!(
                    (
                        server.quic_stream_receive_window_bytes,
                        server.quic_receive_window_bytes,
                        server.quic_send_window_bytes
                    ),
                    profile.windows()
                );
                let invitation = Invitation::from_file(&dir.join("invitation.json")).unwrap();
                assert_eq!(invitation.name, normalized_node_name(Some(name)));
                let canonical = ClientConfig::from_invitation(invitation.clone()).unwrap();
                assert_eq!(
                    (
                        canonical.quic_stream_receive_window_bytes,
                        canonical.quic_receive_window_bytes,
                        canonical.quic_send_window_bytes
                    ),
                    QuicWindowProfile::Default.windows()
                );
                let output = dir.join("client.toml");
                import_source_with_options(
                    &invitation.to_link().unwrap(),
                    &output,
                    ClientImportOptions {
                        quic_window_profile: profile,
                        ..ClientImportOptions::default()
                    },
                )
                .unwrap();
                let client = load_client(&output).unwrap();
                assert_eq!(
                    (
                        client.quic_stream_receive_window_bytes,
                        client.quic_receive_window_bytes,
                        client.quic_send_window_bytes
                    ),
                    profile.windows()
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn node_link_roundtrips_with_optional_fragment_and_whitespace() {
        let invitation = invitation();
        let link = invitation.to_link().unwrap();
        assert!(link.starts_with(NODE_LINK_PREFIX));
        assert!(link.ends_with("#example.test"));
        let (without_fragment, _) = link.split_once('#').unwrap();
        let payload = without_fragment.strip_prefix(NODE_LINK_PREFIX).unwrap();
        assert!(!payload.contains('='));
        for link in [
            link.clone(),
            without_fragment.to_owned(),
            format!("{without_fragment}#"),
            format!("{without_fragment}#ignored#fragment"),
            format!(" \n\t{link}\r\n "),
            format!("{NODE_LINK_PREFIX} \t{payload} \n#display name"),
        ] {
            assert_eq!(Invitation::from_link(&link).unwrap(), invitation);
        }
    }

    #[test]
    fn node_link_accepts_legacy_otter_scheme_and_reexports_lantao() {
        let invitation = invitation();
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invitation).unwrap());
        let legacy = format!(" \n{LEGACY_NODE_LINK_PREFIX}{payload}#old-node\t ");
        let imported = Invitation::from_link(&legacy).unwrap();
        assert_eq!(imported, invitation);
        let exported = imported.to_link().unwrap();
        assert!(exported.starts_with("lantao://"));
        assert_eq!(Invitation::from_link(&exported).unwrap(), invitation);
    }

    #[test]
    fn node_link_escapes_fragment_delimiters_whitespace_and_controls() {
        let invitation = Invitation {
            server_name: "\texample.test#north% node\n\u{85}\u{2003}\u{7f}".into(),
            ..invitation()
        };
        let link = invitation.to_link().unwrap();
        assert!(link.ends_with("#%09example.test%23north%25%20node%0A%C2%85%E2%80%83%7F"));
        assert_eq!(link.matches('#').count(), 1);
        assert_eq!(Invitation::from_link(&link).unwrap(), invitation);
    }

    #[test]
    fn node_link_accepts_supported_base64_encodings() {
        for token in [
            "test-token-~~~???🦀",
            "test-token-~~~???🦀x",
            "test-token-~~~???🦀xy",
        ] {
            let invitation = Invitation {
                token: token.into(),
                ..invitation()
            };
            let json = serde_json::to_vec(&invitation).unwrap();
            let standard = STANDARD.encode(&json);
            assert!(standard.contains('+') && standard.contains('/'));
            for engine in [URL_SAFE_NO_PAD, URL_SAFE, STANDARD_NO_PAD, STANDARD] {
                let link = format!("{NODE_LINK_PREFIX}{}", engine.encode(&json));
                assert_eq!(Invitation::from_link(&link).unwrap(), invitation);
            }
        }
        let invitation = Invitation {
            certificate: STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
            ..invitation()
        };
        assert!(invitation.certificate.ends_with('='));
        assert_eq!(
            Invitation::from_link(&invitation.to_link().unwrap()).unwrap(),
            invitation
        );
    }

    #[test]
    fn node_link_rejects_invalid_prefix_payload_and_json() {
        for link in [
            "",
            "https://example.test",
            "LANTAO://e30",
            "OTTER://e30",
            "lantao:/e30",
            "otter:/e30",
        ] {
            assert!(Invitation::from_link(link).is_err(), "accepted {link:?}");
        }
        for prefix in [NODE_LINK_PREFIX, LEGACY_NODE_LINK_PREFIX] {
            for payload in [
                "",
                " \t#fragment",
                "%%%#fragment",
                "a",
                "e30",
                "bnVsbA",
                "bm90IGpzb24",
            ] {
                let link = format!("{prefix}{payload}");
                assert!(Invitation::from_link(&link).is_err(), "accepted {link:?}");
            }
        }
    }

    #[test]
    fn invitation_rejects_empty_missing_and_invalid_fields() {
        let valid = serde_json::to_value(invitation()).unwrap();
        for field in ["server", "server_name", "token", "certificate"] {
            for value in ["", " \t\n"] {
                let mut json = valid.clone();
                json[field] = value.into();
                let invalid: Invitation = serde_json::from_value(json.clone()).unwrap();
                assert!(invalid.validate().is_err(), "accepted {field} = {value:?}");
                assert!(invalid.to_link().is_err(), "exported {field} = {value:?}");
                let link = format!(
                    "{NODE_LINK_PREFIX}{}",
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
                );
                assert!(
                    Invitation::from_link(&link).is_err(),
                    "imported {field} = {value:?}"
                );
            }
            let mut json = valid.clone();
            json.as_object_mut().unwrap().remove(field);
            let link = format!(
                "{NODE_LINK_PREFIX}{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
            );
            assert!(
                Invitation::from_link(&link).is_err(),
                "accepted missing {field}"
            );
        }
        for certificate in ["%%%", "AA===", "not base64"] {
            let invalid = Invitation {
                certificate: certificate.into(),
                ..invitation()
            };
            assert!(invalid.validate().is_err());
            assert!(invalid.to_link().is_err());
            let link = format!(
                "{NODE_LINK_PREFIX}{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invalid).unwrap())
            );
            assert!(Invitation::from_link(&link).is_err());
        }
    }

    #[test]
    fn invitation_files_are_validated_and_errors_include_context() {
        let dir =
            std::env::temp_dir().join(format!("otter-invitation-test-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("invitation.json");
        let missing = Invitation::from_file(&path).unwrap_err();
        assert!(missing.to_string().contains(path.to_str().unwrap()));
        fs::write(&path, b"invalid json").unwrap();
        let malformed = Invitation::from_file(&path).unwrap_err();
        assert!(malformed.to_string().contains(path.to_str().unwrap()));
        let invalid = Invitation {
            token: " \t".into(),
            ..invitation()
        };
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(Invitation::from_file(&path).is_err());
        let output = dir.join("client.toml");
        assert!(import_invitation(&path, &output).is_err());
        assert!(!output.exists());
        assert!(!output.with_extension("crt").exists());
        fs::write(&path, serde_json::to_vec(&invitation()).unwrap()).unwrap();
        assert_eq!(Invitation::from_file(&path).unwrap(), invitation());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn import_source_accepts_node_links_and_invitation_files() {
        let dir = std::env::temp_dir().join(format!("otter-import-test-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let invitation = Invitation {
            certificate: STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
            ..invitation()
        };
        let path = dir.join("invitation.json");
        fs::write(&path, serde_json::to_vec(&invitation).unwrap()).unwrap();
        let sources = [
            (format!(" \t{}\n", invitation.to_link().unwrap()), "link"),
            (
                invitation.to_link().unwrap().replacen(
                    NODE_LINK_PREFIX,
                    LEGACY_NODE_LINK_PREFIX,
                    1,
                ),
                "legacy-link",
            ),
            (path.to_str().unwrap().to_owned(), "file"),
        ];
        for (source, name) in sources {
            let output = dir.join(name).join("client.toml");
            import_source(&source, &output).unwrap();
            let config = load_client(&output).unwrap();
            assert_client_defaults(&config);
            assert_eq!(config.server, invitation.server);
            assert_eq!(config.server_name, invitation.server_name);
            assert_eq!(config.token, invitation.token);
            assert_eq!(config.cert_file, output.with_extension("crt"));
            assert_eq!(
                fs::read(&config.cert_file).unwrap(),
                invitation.decode_certificate().unwrap()
            );
        }
        let output = dir.join("invalid.toml");
        assert!(import_source("otter://%%%", &output).is_err());
        assert!(!output.exists());
        assert!(!output.with_extension("crt").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn setup_options_set_listeners_private_targets_and_export_node_link() {
        let dir = std::env::temp_dir().join(format!("otter-setup-test-{}", rand::random::<u64>()));
        setup_server_with_options(&dir, "example.test", "example.test:9443", Some(8443), true)
            .unwrap();
        let config = load_server(&dir.join("server.toml")).unwrap();
        assert_eq!(config.listen_tcp, "0.0.0.0:8443");
        assert_eq!(config.listen_quic, "0.0.0.0:8443");
        assert!(config.allow_private_targets);
        let path = dir.join("invitation.json");
        let invitation = Invitation::from_file(&path).unwrap();
        assert_eq!(invitation.server, "example.test:9443");
        assert_eq!(invitation.wire_version, Some(4));
        assert_eq!(invitation.token, config.token);
        assert_eq!(
            invitation.decode_certificate().unwrap(),
            load_cert(&config.cert_file).unwrap()
        );
        assert_eq!(
            Invitation::from_link(&export_node_link(&path).unwrap()).unwrap(),
            invitation
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn setup_infers_valid_advertised_ports_and_rejects_explicit_zero() {
        let dir = std::env::temp_dir().join(format!("otter-port-test-{}", rand::random::<u64>()));
        for (advertised, expected) in [
            ("example.test:8443", 8443),
            ("[::1]:9443", 9443),
            ("example.test", 443),
            ("example.test:invalid", 443),
            ("example.test:65536", 443),
            ("127.0.0.1:0", 443),
        ] {
            setup_server(&dir, "example.test", advertised).unwrap();
            let config = load_server(&dir.join("server.toml")).unwrap();
            assert_eq!(config.listen_tcp, format!("0.0.0.0:{expected}"));
            assert_eq!(config.listen_quic, config.listen_tcp);
            assert!(!config.allow_private_targets);
        }
        fs::remove_dir_all(&dir).unwrap();
        assert!(setup_server_with_options(
            &dir,
            "example.test",
            "example.test:8443",
            Some(0),
            false
        )
        .is_err());
        assert!(!dir.exists());
    }

    #[test]
    fn minimal_legacy_server_uses_defaults() {
        let config: ServerConfig = toml::from_str(LEGACY_SERVER).unwrap();
        assert_eq!(config.listen_tcp, "0.0.0.0:443");
        assert_eq!(config.listen_quic, "0.0.0.0:443");
        assert_eq!(config.token, "test-token-0123456789");
        assert_eq!(config.cert_file, Path::new("server.crt"));
        assert_eq!(config.key_file, Path::new("server.key"));
        assert_server_defaults(&config);
    }

    #[test]
    fn minimal_legacy_client_uses_defaults() {
        let config: ClientConfig = toml::from_str(LEGACY_CLIENT).unwrap();
        assert_eq!(config.server, "127.0.0.1:443");
        assert_eq!(config.server_name, "example.test");
        assert_eq!(config.token, "test-token-0123456789");
        assert_eq!(config.cert_file, Path::new("server.crt"));
        assert_eq!(config.wire_version, 4);
        assert_client_defaults(&config);
    }

    #[test]
    fn wire_version_config_and_invitation_capability() {
        // Explicit config selection, including the v3 escape hatch
        // for a not-yet-upgraded server.
        let config: ClientConfig = with_settings(LEGACY_CLIENT, "wire_version = 4");
        config.validate().unwrap();
        assert_eq!(config.selected_wire_version(), crate::wire::WireVersion::V4);
        let config: ClientConfig = with_settings(LEGACY_CLIENT, "wire_version = 3");
        config.validate().unwrap();
        assert_eq!(config.selected_wire_version(), crate::wire::WireVersion::V3);

        // Absent invitation capability (older invitations) follows
        // the client default, now v4.
        let cfg = ClientConfig::from_invitation(invitation()).unwrap();
        assert_eq!(cfg.wire_version, 4);

        // Announced capability selects v4 and survives the node link.
        let mut inv = invitation();
        inv.wire_version = Some(4);
        let cfg = ClientConfig::from_invitation(inv.clone()).unwrap();
        assert_eq!(cfg.wire_version, 4);
        assert_eq!(Invitation::from_link(&inv.to_link().unwrap()).unwrap(), inv);

        // Unknown announced versions are rejected, never guessed.
        let mut inv = invitation();
        inv.wire_version = Some(5);
        assert!(inv.validate().is_err());
        assert!(ClientConfig::from_invitation(inv).is_err());
    }

    #[test]
    fn server_validation_rejects_invalid_settings() {
        for settings in INVALID_TRANSPORT_SETTINGS
            .iter()
            .chain(INVALID_SERVER_SETTINGS)
        {
            let config: ServerConfig = with_settings(LEGACY_SERVER, settings);
            assert!(config.validate().is_err(), "accepted {settings}");
        }
    }

    #[test]
    fn client_validation_rejects_invalid_settings() {
        for settings in INVALID_TRANSPORT_SETTINGS
            .iter()
            .chain(INVALID_CLIENT_SETTINGS)
        {
            let config: ClientConfig = with_settings(LEGACY_CLIENT, settings);
            assert!(config.validate().is_err(), "accepted {settings}");
        }
    }

    #[test]
    fn validation_accepts_window_and_timeout_bounds() {
        for settings in [
            "window_bytes = 65536",
            "window_bytes = 67108864",
            "heartbeat_secs = 1\npath_timeout_secs = 2\nquic_idle_timeout_secs = 2\nquic_keepalive_secs = 1\nquic_datagram_buffer_bytes = 1",
        ] {
            with_settings::<ServerConfig>(LEGACY_SERVER, settings)
                .validate()
                .unwrap();
            with_settings::<ClientConfig>(LEGACY_CLIENT, settings)
                .validate()
                .unwrap();
        }
        for settings in [
            "reconnect_initial_ms = 1\nreconnect_max_ms = 1",
            "enable_tcp = false",
            "enable_quic = false",
        ] {
            with_settings::<ClientConfig>(LEGACY_CLIENT, settings)
                .validate()
                .unwrap();
        }
    }

    #[test]
    fn load_server_enforces_validation() {
        let dir = std::env::temp_dir().join(format!("otter-server-test-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.toml");
        fs::write(&path, LEGACY_SERVER).unwrap();
        assert_server_defaults(&load_server(&path).unwrap());
        for settings in INVALID_TRANSPORT_SETTINGS
            .iter()
            .chain(INVALID_SERVER_SETTINGS)
        {
            let config: ServerConfig = with_settings(LEGACY_SERVER, settings);
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            assert!(load_server(&path).is_err(), "loaded {settings}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_client_enforces_validation() {
        let dir = std::env::temp_dir().join(format!("otter-client-test-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.toml");
        fs::write(&path, LEGACY_CLIENT).unwrap();
        assert_client_defaults(&load_client(&path).unwrap());
        for settings in INVALID_TRANSPORT_SETTINGS
            .iter()
            .chain(INVALID_CLIENT_SETTINGS)
        {
            let config: ClientConfig = with_settings(LEGACY_CLIENT, settings);
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            assert!(load_client(&path).is_err(), "loaded {settings}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn generated_invitation_imports_and_pins_certificate() {
        let d = std::env::temp_dir().join(format!("otter-test-{}", rand::random::<u64>()));
        setup_server(&d, "example.test", "127.0.0.1:443").unwrap();
        assert_server_defaults(&load_server(&d.join("server.toml")).unwrap());
        let out = d.join("client.toml");
        import_invitation(&d.join("invitation.json"), &out).unwrap();
        let c = load_client(&out).unwrap();
        // Setup invitations announce v4, so imports select it.
        assert_eq!(c.wire_version, 4);
        assert_client_defaults(&c);
        assert_eq!(c.server_name, "example.test");
        assert_eq!(
            fs::read(&c.cert_file).unwrap(),
            load_cert(&d.join("server.crt")).unwrap()
        );
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn server_tokens_and_all_tokens_support_multi_token_configs() {
        let multi_only: ServerConfig = toml::from_str(
            r#"
listen_tcp = "0.0.0.0:443"
listen_quic = "0.0.0.0:443"
tokens = ["alpha-token-012345", "beta-token-0123456"]
cert_file = "server.crt"
key_file = "server.key"
"#,
        )
        .unwrap();
        assert!(multi_only.token.is_empty());
        assert_eq!(
            multi_only.all_tokens(),
            vec!["alpha-token-012345", "beta-token-0123456"]
        );
        multi_only.validate().unwrap();

        let combined: ServerConfig = with_settings(
            LEGACY_SERVER,
            "tokens = ['next-token-1-01234', 'next-token-2-01234']",
        );
        assert_eq!(
            combined.all_tokens(),
            vec![
                combined.token.as_str(),
                "next-token-1-01234",
                "next-token-2-01234"
            ]
        );
        combined.validate().unwrap();

        let mut raw = multi_only.clone();
        raw.tokens = vec!["good-token-0123456".into(), "  ".into()];
        assert_eq!(raw.all_tokens(), vec!["good-token-0123456"]);
        assert!(raw.validate().is_err());

        let empty_both: ServerConfig = toml::from_str(
            r#"
listen_tcp = "0.0.0.0:443"
listen_quic = "0.0.0.0:443"
cert_file = "server.crt"
key_file = "server.key"
"#,
        )
        .unwrap();
        assert!(empty_both.all_tokens().is_empty());
        assert!(empty_both.validate().is_err());
    }

    #[test]
    fn server_validation_allows_empty_listen_quic_only_when_quic_disabled() {
        let tcp_only: ServerConfig = toml::from_str(
            r#"
listen_tcp = "0.0.0.0:443"
enable_quic = false
token = "tok-token-0123456789"
cert_file = "server.crt"
key_file = "server.key"
"#,
        )
        .unwrap();
        assert!(tcp_only.listen_quic.is_empty());
        tcp_only.validate().unwrap();

        let mut quic_enabled_empty = tcp_only.clone();
        quic_enabled_empty.enable_quic = true;
        assert!(quic_enabled_empty.validate().is_err());

        let quic_only: ServerConfig = toml::from_str(
            r#"
listen_quic = "0.0.0.0:443"
enable_tcp = false
token = "tok-token-0123456789"
cert_file = "server.crt"
key_file = "server.key"
"#,
        )
        .unwrap();
        assert!(quic_only.listen_tcp.is_empty());
        quic_only.validate().unwrap();
    }

    #[test]
    fn server_and_client_new_policy_fields_validate_bounds() {
        for settings in [
            "fallback_addr = '127.0.0.1:8080'",
            "padding_max_bytes = 0",
            "padding_max_bytes = 4096",
            "max_pending_handshakes = 1",
            "replay_window_secs = 1",
            "tcp_alpn = ['http/1.1']\nquic_alpn = ['h3']",
        ] {
            let cfg: ServerConfig = with_settings(LEGACY_SERVER, settings);
            cfg.validate().unwrap();
        }
        for settings in [
            "padding_max_bytes = 0",
            "padding_max_bytes = 4096",
            "prewarm_standby = true",
            "enable_mux = false",
            "fast_path = false",
            "quic_cooldown_secs = 0",
            "pool_max_idle_secs = 0",
            "tcp_alpn = ['http/1.1']\nquic_alpn = ['h3']",
        ] {
            let cfg: ClientConfig = with_settings(LEGACY_CLIENT, settings);
            cfg.validate().unwrap();
        }
        let prewarm: ClientConfig = with_settings(LEGACY_CLIENT, "prewarm_standby = true");
        assert!(prewarm.prewarm_standby);
        let non_fast: ClientConfig = with_settings(LEGACY_CLIENT, "fast_path = false");
        assert!(!non_fast.fast_path);
    }

    #[test]
    fn invitation_rejects_non_sequence_and_short_der() {
        for bad_der in [
            Vec::new(),
            vec![0x30],
            vec![0x04, 0x01, 0x00],
            vec![0x31, 0x03, 0x02, 0x01, 0x00],
        ] {
            let invalid = Invitation {
                certificate: STANDARD_NO_PAD.encode(&bad_der),
                ..invitation()
            };
            assert!(invalid.validate().is_err(), "accepted DER {bad_der:?}");
        }
        assert!(invitation().validate().is_ok());
    }

    #[test]
    fn setup_server_configured_enforces_force_and_applies_options() {
        let dir =
            std::env::temp_dir().join(format!("otter-setup-configured-{}", rand::random::<u64>()));
        setup_server_configured(ServerSetupOptions {
            dir: &dir,
            server_name: "edge.example.test",
            advertised: "edge.example.test:443",
            port: Some(8443),
            allow_private_targets: false,
            fallback_addr: Some("127.0.0.1:8080".into()),
            enable_quic: false,
            force: false,
            quic_window_profile: QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })
        .unwrap();

        let cfg = load_server(&dir.join("server.toml")).unwrap();
        assert_eq!(cfg.listen_tcp, "0.0.0.0:8443");
        assert!(cfg.listen_quic.is_empty());
        assert!(!cfg.enable_quic);
        assert_eq!(cfg.fallback_addr.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(cfg.blocked_ports, vec![25, 465, 587]);
        let original_toml = fs::read(dir.join("server.toml")).unwrap();
        let original_key = fs::read(dir.join("server.key")).unwrap();

        let err = setup_server_configured(ServerSetupOptions {
            dir: &dir,
            server_name: "other.example.test",
            advertised: "other.example.test:443",
            port: Some(9443),
            allow_private_targets: true,
            fallback_addr: None,
            enable_quic: true,
            force: false,
            quic_window_profile: QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })
        .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err:#}");
        assert_eq!(fs::read(dir.join("server.toml")).unwrap(), original_toml);
        assert_eq!(fs::read(dir.join("server.key")).unwrap(), original_key);

        setup_server_configured(ServerSetupOptions {
            dir: &dir,
            server_name: "other.example.test",
            advertised: "other.example.test:9443",
            port: Some(9443),
            allow_private_targets: true,
            fallback_addr: None,
            enable_quic: true,
            force: true,
            quic_window_profile: QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })
        .unwrap();
        let replaced = load_server(&dir.join("server.toml")).unwrap();
        assert_eq!(replaced.listen_tcp, "0.0.0.0:9443");
        assert_eq!(replaced.listen_quic, "0.0.0.0:9443");
        assert!(replaced.enable_quic);
        assert!(replaced.fallback_addr.is_none());
        assert_ne!(fs::read(dir.join("server.key")).unwrap(), original_key);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_files_are_written_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("otter-perms-test-{}", rand::random::<u64>()));
        setup_server(&dir, "example.test", "127.0.0.1:443").unwrap();
        let client_toml = dir.join("client.toml");
        import_invitation(&dir.join("invitation.json"), &client_toml).unwrap();

        for path in [
            dir.join("server.toml"),
            dir.join("invitation.json"),
            dir.join("server.key"),
            dir.join("server.crt"),
            client_toml.clone(),
            client_toml.with_extension("crt"),
        ] {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} had mode {:o}", path.display(), mode);
        }

        // Verify write_private tightens permissions if the file already existed with wider mode.
        let existing = dir.join("existing.toml");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();
        let mut original_file = fs::File::open(&existing).unwrap();
        write_private(&existing, b"secret").unwrap();
        let mode = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&existing).unwrap(), b"secret");
        // An open reader keeps the complete old contents across the atomic replacement.
        let mut original_contents = Vec::new();
        std::io::Read::read_to_end(&mut original_file, &mut original_contents).unwrap();
        assert_eq!(original_contents, b"old");

        // A failed replacement keeps the destination and removes the temporary file.
        let directory = dir.join("directory");
        fs::create_dir(&directory).unwrap();
        assert!(write_private(&directory, b"cannot replace a directory").is_err());
        assert!(directory.is_dir());
        assert!(!fs::read_dir(&dir).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".otter-private-")));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn extract_host_and_normalize_server_name_handle_ipv4_ipv6_and_domains() {
        assert_eq!(extract_host("203.0.113.10:443"), Some("203.0.113.10"));
        assert_eq!(extract_host("203.0.113.10"), Some("203.0.113.10"));
        assert_eq!(extract_host("[2001:db8::1]:443"), Some("2001:db8::1"));
        assert_eq!(extract_host("[2001:db8::1]"), Some("2001:db8::1"));
        assert_eq!(extract_host("2001:db8::1"), Some("2001:db8::1"));
        assert_eq!(
            extract_host("edge.example.test:8443"),
            Some("edge.example.test")
        );
        assert_eq!(extract_host(""), None);

        assert_eq!(normalize_server_name("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(normalize_server_name("203.0.113.10"), "203.0.113.10");
        assert_eq!(
            normalize_server_name(" edge.example.test "),
            "edge.example.test"
        );
    }

    #[test]
    fn invitation_preserves_enable_quic_flag_and_import_options() {
        let legacy_json = serde_json::json!({
            "server": "203.0.113.10:443",
            "server_name": "203.0.113.10",
            "token": "legacy-tok",
            "certificate": STANDARD_NO_PAD.encode([0x30, 0x03, 0x02, 0x01, 0x00]),
        });
        let parsed: Invitation = serde_json::from_value(legacy_json).unwrap();
        assert!(parsed.enable_quic);

        let dir = std::env::temp_dir().join(format!("otter-quic-inv-{}", rand::random::<u64>()));
        setup_server_configured(ServerSetupOptions {
            dir: &dir,
            server_name: "[2001:db8::1]",
            advertised: "[2001:db8::1]:8443",
            port: Some(8443),
            allow_private_targets: false,
            fallback_addr: None,
            enable_quic: false,
            force: false,
            quic_window_profile: QuicWindowProfile::Default,
            node_name: None,
            print_node_link: false,
        })
        .unwrap();
        let inv = Invitation::from_file(&dir.join("invitation.json")).unwrap();
        assert_eq!(inv.server_name, "2001:db8::1");
        assert!(!inv.enable_quic);
        let link = export_node_link(&dir.join("invitation.json")).unwrap();
        let decoded = Invitation::from_link(&link).unwrap();
        assert!(!decoded.enable_quic);

        let out = dir.join("client.toml");
        import_source(&link, &out).unwrap();
        let client_cfg = load_client(&out).unwrap();
        assert!(!client_cfg.enable_quic);
        assert!(!client_cfg.prefer_quic);

        let out2 = dir.join("client-opts.toml");
        setup_server(&dir.join("s2"), "203.0.113.10", "203.0.113.10:443").unwrap();
        let link2 = export_node_link(&dir.join("s2/invitation.json")).unwrap();
        import_source_with_options(
            &link2,
            &out2,
            ClientImportOptions {
                socks_listen: Some("127.0.0.1:2080"),
                prefer_tcp: true,
                disable_quic: false,
                ..ClientImportOptions::default()
            },
        )
        .unwrap();
        let cfg2 = load_client(&out2).unwrap();
        assert_eq!(cfg2.socks_listen, "127.0.0.1:2080");
        assert!(cfg2.enable_quic);
        assert!(!cfg2.prefer_quic);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_config_from_invitation_uses_in_memory_cert_der_and_defaults() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let inv = Invitation {
            name: None,
            server: "[2001:db8::1]:443".into(),
            server_name: " [2001:db8::1] ".into(),
            token: "mobile-token-012345".into(),
            certificate: STANDARD_NO_PAD.encode(&der),
            enable_quic: true,
            wire_version: None,
        };
        assert_eq!(inv.decode_certificate().unwrap(), der);
        let cfg = ClientConfig::from_invitation(inv.clone()).unwrap();
        assert_eq!(cfg.server, "[2001:db8::1]:443");
        assert_eq!(cfg.server_name, "2001:db8::1");
        assert_eq!(cfg.token, "mobile-token-012345");
        assert!(cfg.cert_file.as_os_str().is_empty());
        assert_eq!(cfg.cert_der.as_deref(), Some(der.as_slice()));
        assert_eq!(cfg.socks_listen, "127.0.0.1:1080");
        assert_eq!(cfg.admin_listen, "127.0.0.1:38881");
        assert!(cfg.enable_admin);
        assert!(cfg.enable_tcp);
        assert!(cfg.enable_quic);
        assert!(cfg.prefer_quic);
        assert!(cfg.fast_path);
        cfg.validate().unwrap();

        let tcp_only_inv = Invitation {
            enable_quic: false,
            ..inv
        };
        let tcp_only = ClientConfig::from_invitation(tcp_only_inv).unwrap();
        assert!(!tcp_only.enable_quic);
        assert!(!tcp_only.prefer_quic);
        assert!(tcp_only.enable_tcp);

        let invalid_inv = Invitation {
            token: "   ".into(),
            ..invitation()
        };
        assert!(ClientConfig::from_invitation(invalid_inv).is_err());
    }

    #[test]
    fn client_validation_supports_in_memory_cert_der_and_disabled_admin() {
        let mut cfg = ClientConfig::from_invitation(invitation()).unwrap();
        cfg.enable_admin = false;
        cfg.admin_listen.clear();
        cfg.validate().unwrap();

        cfg.admin_listen = "   ".into();
        cfg.validate().unwrap();

        cfg.enable_admin = true;
        assert!(cfg.validate().is_err());

        cfg.enable_admin = false;
        for bad_der in [
            Vec::new(),
            vec![0x30],
            vec![0x04, 0x01, 0x00],
            vec![0x31, 0x03, 0x02, 0x01, 0x00],
        ] {
            cfg.cert_der = Some(bad_der);
            let err = cfg.validate().unwrap_err();
            assert!(
                err.to_string().contains("cert_der must be a DER SEQUENCE"),
                "{err:#}"
            );
        }

        cfg.cert_der = None;
        assert!(cfg.cert_file.as_os_str().is_empty());
        assert!(cfg.validate().is_err());

        // JSON config omitting cert_file and admin_listen with in-memory cert_der validates cleanly.
        let json_cfg: ClientConfig = serde_json::from_value(serde_json::json!({
            "server": "203.0.113.10:443",
            "server_name": "203.0.113.10",
            "token": "tok-token-0123456789",
            "cert_der": [0x30, 0x03, 0x02, 0x01, 0x00],
            "enable_admin": false,
            "admin_listen": "",
        }))
        .unwrap();
        assert!(json_cfg.cert_file.as_os_str().is_empty());
        assert!(!json_cfg.enable_admin);
        json_cfg.validate().unwrap();

        // Serializing a file-backed ClientConfig omits cert_der when None.
        let legacy: ClientConfig = toml::from_str(LEGACY_CLIENT).unwrap();
        let serialized = toml::to_string(&legacy).unwrap();
        assert!(!serialized.contains("cert_der"));
    }

    #[test]
    fn weak_tokens_are_rejected_for_server_and_client_with_guidance() {
        for settings in [
            "token = 'a'",
            "token = '123456789012345'",
            "token = ''\ntokens = ['short']",
            "tokens = ['valid-token-012345', 'short']",
        ] {
            let config: ServerConfig = with_settings(LEGACY_SERVER, settings);
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("too weak"), "{settings}: {err}");
            assert!(err.contains("openssl rand -base64 32"), "{err}");
            assert!(err.contains("will no longer start"), "{err}");
        }
        // Exactly 16 characters passes; whitespace padding does not count.
        let ok: ServerConfig = with_settings(LEGACY_SERVER, "token = '1234567890123456'");
        ok.validate().unwrap();
        let padded: ServerConfig = with_settings(LEGACY_SERVER, "token = '  short-token  '");
        assert!(padded.validate().is_err());

        let client: ClientConfig = with_settings(LEGACY_CLIENT, "token = 'a'");
        let err = client.validate().unwrap_err().to_string();
        assert!(err.contains("token is too weak"), "{err}");
        let client_ok: ClientConfig = with_settings(LEGACY_CLIENT, "token = '1234567890123456'");
        client_ok.validate().unwrap();
    }

    #[test]
    fn non_loopback_local_listeners_require_explicit_opt_in() {
        for settings in [
            "socks_listen = '0.0.0.0:1080'",
            "socks_listen = '[::]:1080'",
            "socks_listen = '192.168.1.10:1080'",
            "socks_listen = 'example.test:1080'",
            "admin_listen = '0.0.0.0:38881'",
            "admin_listen = '192.168.1.10:38881'",
        ] {
            let config: ClientConfig = with_settings(LEGACY_CLIENT, settings);
            let err = config.validate().unwrap_err().to_string();
            assert!(
                err.contains("allow_non_loopback_listen = true"),
                "{settings}: {err}"
            );
            let allowed: ClientConfig = with_settings(
                LEGACY_CLIENT,
                &format!("{settings}\nallow_non_loopback_listen = true"),
            );
            allowed.validate().unwrap();
        }
        for settings in [
            "socks_listen = '127.0.0.1:1080'",
            "socks_listen = '127.0.0.2:1080'",
            "socks_listen = '[::1]:1080'",
            "socks_listen = 'localhost:1080'",
            "admin_listen = 'localhost:38881'",
            // A disabled admin listener is not bound, so its address is inert.
            "enable_admin = false\nadmin_listen = '0.0.0.0:38881'",
        ] {
            let config: ClientConfig = with_settings(LEGACY_CLIENT, settings);
            config.validate().unwrap();
        }
    }

    #[test]
    fn setup_output_omits_node_link_unless_explicitly_requested() {
        let dir = Path::new("/tmp/lantao-setup");
        let invitation = dir.join("invitation.json");
        let lines = setup_output_lines(dir, &invitation, "abcd", None);
        let joined = lines.join("\n");
        assert!(joined.contains("Certificate SHA-256: abcd"));
        assert!(joined.contains("invitation.json"));
        assert!(joined.contains("--print-node-link"));
        assert!(!joined.contains("lantao://"), "{joined}");

        let lines = setup_output_lines(dir, &invitation, "abcd", Some("lantao://secret"));
        assert!(lines
            .iter()
            .any(|line| line == "Node link: lantao://secret"));
    }
}
