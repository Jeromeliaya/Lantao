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
}
fn default_sessions() -> usize {
    4096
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
#[derive(Serialize, Deserialize)]
pub struct Invitation {
    pub server: String,
    pub server_name: String,
    pub token: String,
    pub certificate: String,
}

pub fn load_server(path: &Path) -> Result<ServerConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(toml::from_str(&text)?)
}
pub fn load_client(path: &Path) -> Result<ClientConfig> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(toml::from_str(&text)?)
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
    };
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
    };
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
    #[test]
    fn generated_invitation_imports_and_pins_certificate() {
        let d = std::env::temp_dir().join(format!("hybrid-test-{}", rand::random::<u64>()));
        setup_server(&d, "example.test", "127.0.0.1:443").unwrap();
        let out = d.join("client.toml");
        import_invitation(&d.join("invitation.json"), &out).unwrap();
        let c = load_client(&out).unwrap();
        assert_eq!(c.server_name, "example.test");
        assert_eq!(
            fs::read(&c.cert_file).unwrap(),
            load_cert(&d.join("server.crt")).unwrap()
        );
        let _ = fs::remove_dir_all(d);
    }
}
