use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use rand::RngCore;
use rcgen::{CertificateParams, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen_tcp: String,
    pub listen_quic: String,
    pub token: String,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default = "default_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_window")]
    pub window_bytes: usize,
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
    #[serde(default = "default_false")]
    pub allow_private_targets: bool,
    #[serde(default = "Vec::new")]
    pub allowed_targets: Vec<String>,
    #[serde(default = "Vec::new")]
    pub blocked_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub allow_udp_tcp_fallback: bool,
}
fn default_sessions() -> usize {
    4096
}

impl ServerConfig {
    pub fn validate(&self) -> Result<()> {
        validate_transport(
            self.window_bytes,
            self.heartbeat_secs,
            self.path_timeout_secs,
            self.quic_idle_timeout_secs,
            self.quic_keepalive_secs,
            self.quic_datagram_buffer_bytes,
        )?;
        ensure!(self.session_idle_secs > 0, "session_idle_secs must be > 0");
        ensure!(self.udp_idle_secs > 0, "udp_idle_secs must be > 0");
        ensure!(self.max_sessions > 0, "max_sessions must be > 0");
        validate_required_strings(&[
            ("listen_tcp", &self.listen_tcp),
            ("listen_quic", &self.listen_quic),
            ("token", &self.token),
        ])?;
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
    pub cert_file: PathBuf,
    #[serde(default = "default_socks")]
    pub socks_listen: String,
    #[serde(default = "default_admin")]
    pub admin_listen: String,
    #[serde(default = "default_true")]
    pub enable_tcp: bool,
    #[serde(default = "default_true")]
    pub enable_quic: bool,
    #[serde(default = "default_true")]
    pub prefer_quic: bool,
    #[serde(default = "default_window")]
    pub window_bytes: usize,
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
    #[serde(default = "default_true")]
    pub allow_udp_tcp_fallback: bool,
    #[serde(default = "default_true")]
    pub prewarm_standby: bool,
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        validate_transport(
            self.window_bytes,
            self.heartbeat_secs,
            self.path_timeout_secs,
            self.quic_idle_timeout_secs,
            self.quic_keepalive_secs,
            self.quic_datagram_buffer_bytes,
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
        validate_required_strings(&[
            ("server", &self.server),
            ("server_name", &self.server_name),
            ("token", &self.token),
            ("socks_listen", &self.socks_listen),
            ("admin_listen", &self.admin_listen),
        ])?;
        ensure!(
            !self.cert_file.as_os_str().is_empty(),
            "cert_file must not be empty"
        );
        Ok(())
    }
}

fn validate_transport(
    window_bytes: usize,
    heartbeat_secs: u64,
    path_timeout_secs: u64,
    quic_idle_timeout_secs: u64,
    quic_keepalive_secs: u64,
    quic_datagram_buffer_bytes: usize,
) -> Result<()> {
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
#[derive(Serialize, Deserialize)]
pub struct Invitation {
    pub server: String,
    pub server_name: String,
    pub token: String,
    pub certificate: String,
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
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
pub fn setup_server(dir: &Path, server_name: &str, advertised: &str) -> Result<()> {
    ensure!(
        !server_name.trim().is_empty(),
        "server name must not be empty"
    );
    fs::create_dir_all(dir)?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec![server_name.to_owned()])?.self_signed(&key)?;
    let cert_der = cert.der().as_ref();
    let key_der = key.serialize_der();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    write_private(&cert_path, cert_der)?;
    write_private(&key_path, &key_der)?;
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = STANDARD_NO_PAD.encode(raw);
    let server = ServerConfig {
        listen_tcp: "0.0.0.0:443".into(),
        listen_quic: "0.0.0.0:443".into(),
        token: token.clone(),
        cert_file: cert_path,
        key_file: key_path,
        max_sessions: default_sessions(),
        window_bytes: default_window(),
        heartbeat_secs: default_heartbeat(),
        path_timeout_secs: default_path_timeout(),
        session_idle_secs: default_session_idle(),
        udp_idle_secs: default_udp_idle(),
        quic_idle_timeout_secs: default_quic_idle_timeout(),
        quic_keepalive_secs: default_quic_keepalive(),
        quic_datagram_buffer_bytes: default_quic_datagram_buffer(),
        allow_private_targets: default_false(),
        allowed_targets: Vec::new(),
        blocked_ports: Vec::new(),
        allow_udp_tcp_fallback: default_true(),
    };
    server.validate()?;
    fs::write(dir.join("server.toml"), toml::to_string_pretty(&server)?)?;
    let invitation = Invitation {
        server: advertised.into(),
        server_name: server_name.into(),
        token,
        certificate: STANDARD_NO_PAD.encode(cert_der),
    };
    fs::write(
        dir.join("invitation.json"),
        serde_json::to_vec_pretty(&invitation)?,
    )?;
    println!("Server files created in {}", dir.display());
    let fingerprint = Sha256::digest(cert_der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    println!("Certificate SHA-256: {fingerprint}");
    println!("Copy invitation.json to the client with a secure channel. Keep server.key private.");
    Ok(())
}
pub fn import_invitation(path: &Path, output: &Path) -> Result<()> {
    let invitation: Invitation = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        !invitation.server.is_empty()
            && !invitation.server_name.is_empty()
            && !invitation.token.is_empty(),
        "invitation is missing a required field"
    );
    let cert = STANDARD_NO_PAD.decode(&invitation.certificate)?;
    let config = ClientConfig {
        server: invitation.server,
        server_name: invitation.server_name,
        token: invitation.token,
        cert_file: output.with_extension("crt"),
        socks_listen: default_socks(),
        admin_listen: default_admin(),
        enable_tcp: true,
        enable_quic: true,
        prefer_quic: true,
        window_bytes: default_window(),
        heartbeat_secs: default_heartbeat(),
        path_timeout_secs: default_path_timeout(),
        reconnect_initial_ms: default_reconnect_initial(),
        reconnect_max_ms: default_reconnect_max(),
        quic_idle_timeout_secs: default_quic_idle_timeout(),
        quic_keepalive_secs: default_quic_keepalive(),
        quic_datagram_buffer_bytes: default_quic_datagram_buffer(),
        allow_udp_tcp_fallback: default_true(),
        prewarm_standby: default_true(),
    };
    config.validate()?;
    if let Some(p) = output.parent() {
        fs::create_dir_all(p)?;
    }
    write_private(&config.cert_file, &cert)?;
    write_private(output, toml::to_string_pretty(&config)?.as_bytes())?;
    println!("Client config written to {}", output.display());
    Ok(())
}
pub fn load_cert(path: &Path) -> Result<Vec<u8>> {
    Ok(fs::read(path).with_context(|| format!("read certificate {}", path.display()))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_SERVER: &str = r#"
listen_tcp = "0.0.0.0:443"
listen_quic = "0.0.0.0:443"
token = "test-token"
cert_file = "server.crt"
key_file = "server.key"
"#;

    const LEGACY_CLIENT: &str = r#"
server = "127.0.0.1:443"
server_name = "example.test"
token = "test-token"
cert_file = "server.crt"
"#;

    const INVALID_TRANSPORT_SETTINGS: &[&str] = &[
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
    ];

    const INVALID_SERVER_SETTINGS: &[&str] = &[
        "session_idle_secs = 0",
        "udp_idle_secs = 0",
        "max_sessions = 0",
        "listen_tcp = ''",
        "listen_quic = ' '",
        "token = ''",
        "cert_file = ''",
        "key_file = ''",
    ];

    const INVALID_CLIENT_SETTINGS: &[&str] = &[
        "reconnect_initial_ms = 0",
        "reconnect_max_ms = 249",
        "enable_tcp = false\nenable_quic = false",
        "server = ''",
        "server_name = ' '",
        "token = ''",
        "cert_file = ''",
        "socks_listen = ''",
        "admin_listen = ''",
    ];

    fn with_settings<T: serde::de::DeserializeOwned>(legacy: &str, settings: &str) -> T {
        let mut values: toml::Table = toml::from_str(legacy).unwrap();
        values.extend(toml::from_str::<toml::Table>(settings).unwrap());
        toml::Value::Table(values).try_into().unwrap()
    }

    fn assert_server_defaults(config: &ServerConfig) {
        assert_eq!(config.max_sessions, 4096);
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
        assert!(config.blocked_ports.is_empty());
        assert!(config.allow_udp_tcp_fallback);
        config.validate().unwrap();
    }

    fn assert_client_defaults(config: &ClientConfig) {
        assert_eq!(config.socks_listen, "127.0.0.1:1080");
        assert_eq!(config.admin_listen, "127.0.0.1:38881");
        assert!(config.enable_tcp);
        assert!(config.enable_quic);
        assert!(config.prefer_quic);
        assert_eq!(config.window_bytes, crate::wire::WINDOW);
        assert_eq!(config.heartbeat_secs, 2);
        assert_eq!(config.path_timeout_secs, 10);
        assert_eq!(config.reconnect_initial_ms, 250);
        assert_eq!(config.reconnect_max_ms, 5000);
        assert_eq!(config.quic_idle_timeout_secs, 30);
        assert_eq!(config.quic_keepalive_secs, 5);
        assert_eq!(config.quic_datagram_buffer_bytes, 2 * 1024 * 1024);
        assert!(config.allow_udp_tcp_fallback);
        assert!(config.prewarm_standby);
        config.validate().unwrap();
    }

    #[test]
    fn minimal_legacy_server_uses_defaults() {
        let config: ServerConfig = toml::from_str(LEGACY_SERVER).unwrap();
        assert_eq!(config.listen_tcp, "0.0.0.0:443");
        assert_eq!(config.listen_quic, "0.0.0.0:443");
        assert_eq!(config.token, "test-token");
        assert_eq!(config.cert_file, Path::new("server.crt"));
        assert_eq!(config.key_file, Path::new("server.key"));
        assert_server_defaults(&config);
    }

    #[test]
    fn minimal_legacy_client_uses_defaults() {
        let config: ClientConfig = toml::from_str(LEGACY_CLIENT).unwrap();
        assert_eq!(config.server, "127.0.0.1:443");
        assert_eq!(config.server_name, "example.test");
        assert_eq!(config.token, "test-token");
        assert_eq!(config.cert_file, Path::new("server.crt"));
        assert_client_defaults(&config);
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
        let dir =
            std::env::temp_dir().join(format!("hybrid-server-test-{}", rand::random::<u64>()));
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
        let dir =
            std::env::temp_dir().join(format!("hybrid-client-test-{}", rand::random::<u64>()));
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
        let d = std::env::temp_dir().join(format!("hybrid-test-{}", rand::random::<u64>()));
        setup_server(&d, "example.test", "127.0.0.1:443").unwrap();
        assert_server_defaults(&load_server(&d.join("server.toml")).unwrap());
        let out = d.join("client.toml");
        import_invitation(&d.join("invitation.json"), &out).unwrap();
        let c = load_client(&out).unwrap();
        assert_client_defaults(&c);
        assert_eq!(c.server_name, "example.test");
        assert_eq!(
            fs::read(&c.cert_file).unwrap(),
            load_cert(&d.join("server.crt")).unwrap()
        );
        let _ = fs::remove_dir_all(d);
    }
}
