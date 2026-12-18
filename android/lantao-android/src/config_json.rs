//! JSON configuration parser for Android JNI and C-ABI entry points.

use anyhow::{bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use lantao_proxy::config::{extract_host, normalize_server_name, ClientConfig, Invitation};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
struct AndroidStartConfig {
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    cert_der_base64: Option<String>,
    #[serde(default)]
    cert_file: Option<String>,
    #[serde(default)]
    socks_listen: Option<String>,
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    admin_listen: Option<String>,
    #[serde(default)]
    enable_admin: Option<bool>,
    #[serde(default)]
    enable_quic: Option<bool>,
    #[serde(default)]
    prefer_quic: Option<bool>,
    #[serde(default)]
    enable_tcp: Option<bool>,
    #[serde(default)]
    enable_mux: Option<bool>,
    #[serde(default)]
    fast_path: Option<bool>,
    #[serde(default)]
    allow_udp_tcp_fallback: Option<bool>,
    #[serde(default)]
    allow_non_loopback_listen: Option<bool>,
    #[serde(default)]
    tls13_only: Option<bool>,
    #[serde(default)]
    padding_max_bytes: Option<usize>,
    #[serde(default)]
    quic_cooldown_secs: Option<u64>,
    #[serde(default)]
    quic_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    quic_keepalive_secs: Option<u64>,
    #[serde(default)]
    quic_stream_receive_window_bytes: Option<u32>,
    #[serde(default)]
    quic_receive_window_bytes: Option<u32>,
    #[serde(default)]
    quic_send_window_bytes: Option<u64>,
    #[serde(default)]
    wire_version: Option<u16>,
    #[serde(default)]
    log_level: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedAndroidConfig {
    pub client_config: ClientConfig,
    pub log_level: Option<String>,
}

fn non_empty_trimmed(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn decode_cert_der(raw_b64: &str) -> Result<Vec<u8>> {
    let trimmed = raw_b64.trim();
    ensure!(!trimmed.is_empty(), "certificate must not be empty");
    let der = STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .context("decode base64 DER certificate")?;
    ensure!(
        der.len() >= 2 && der[0] == 0x30,
        "certificate must be a DER SEQUENCE"
    );
    Ok(der)
}

/// Parses and validates `configJson` into an in-memory `ClientConfig` suitable for Android.
pub fn parse_android_config_json(config_json: &str) -> Result<ParsedAndroidConfig> {
    let trimmed = config_json.trim();
    ensure!(!trimmed.is_empty(), "configJson must not be empty");

    let raw: AndroidStartConfig = serde_json::from_str(trimmed).context("parse configJson")?;

    let mut cfg = if let Some(link) = non_empty_trimmed(&raw.link) {
        let invitation = Invitation::from_link(link).context("parse lantao:// link")?;
        ClientConfig::from_invitation(invitation).context("build client config from link")?
    } else {
        let server = non_empty_trimmed(&raw.server)
            .context("configJson requires either \"link\" or explicit \"server\"")?
            .to_owned();
        let token = non_empty_trimmed(&raw.token)
            .context("configJson requires \"token\" when \"link\" is omitted")?
            .to_owned();
        let server_name = if let Some(sn) = non_empty_trimmed(&raw.server_name) {
            normalize_server_name(sn).to_owned()
        } else if let Some(host) = extract_host(&server) {
            normalize_server_name(host).to_owned()
        } else {
            bail!("configJson requires \"server_name\" or a valid host:port \"server\"");
        };

        let cert_b64 =
            non_empty_trimmed(&raw.certificate).or_else(|| non_empty_trimmed(&raw.cert_der_base64));
        let cert_file = non_empty_trimmed(&raw.cert_file);

        let (cert_der, cert_path) = if let Some(b64) = cert_b64 {
            let der = decode_cert_der(b64)?;
            (Some(der), PathBuf::new())
        } else if let Some(path) = cert_file {
            (None, PathBuf::from(path))
        } else {
            bail!(
                "configJson requires \"certificate\", \"cert_der_base64\", or \"cert_file\" when \"link\" is omitted"
            );
        };

        // Construct via Invitation so all default ClientConfig transport settings stay
        // canonical with lantao-proxy.
        let placeholder_der = cert_der.as_deref().unwrap_or(&[0x30u8, 0x00u8]);
        let invitation = Invitation {
            name: None,
            server,
            server_name,
            token,
            certificate: STANDARD_NO_PAD.encode(placeholder_der),
            enable_quic: raw.enable_quic.unwrap_or(true),
            wire_version: raw.wire_version,
        };
        let mut built = ClientConfig::from_invitation(invitation)
            .context("build client config from explicit fields")?;
        built.cert_der = cert_der;
        built.cert_file = cert_path;
        built
    };

    // Listen address overrides.
    if let Some(socks) = non_empty_trimmed(&raw.socks_listen) {
        cfg.socks_listen = socks.to_owned();
    } else if let Some(port) = raw.listen_port {
        cfg.socks_listen = format!("127.0.0.1:{port}");
    } else if cfg.socks_listen.trim().is_empty() {
        cfg.socks_listen = "127.0.0.1:1080".to_owned();
    }

    // Disable admin listener by default on Android unless admin_listen is explicitly configured.
    if let Some(admin) = non_empty_trimmed(&raw.admin_listen) {
        cfg.admin_listen = admin.to_owned();
        cfg.enable_admin = raw.enable_admin.unwrap_or(true);
    } else {
        cfg.admin_listen.clear();
        cfg.enable_admin = false;
    }

    // Optional transport and protocol overrides.
    if let Some(enable_quic) = raw.enable_quic {
        cfg.enable_quic = enable_quic;
        if !enable_quic && raw.prefer_quic.is_none() {
            cfg.prefer_quic = false;
        }
    }
    if let Some(prefer_quic) = raw.prefer_quic {
        cfg.prefer_quic = prefer_quic;
    }
    if let Some(enable_tcp) = raw.enable_tcp {
        cfg.enable_tcp = enable_tcp;
    }
    if let Some(enable_mux) = raw.enable_mux {
        cfg.enable_mux = enable_mux;
    }
    if let Some(fast_path) = raw.fast_path {
        cfg.fast_path = fast_path;
    }
    if let Some(wire_version) = raw.wire_version {
        cfg.wire_version = wire_version;
    }
    if let Some(allow_udp_tcp_fallback) = raw.allow_udp_tcp_fallback {
        cfg.allow_udp_tcp_fallback = allow_udp_tcp_fallback;
    }
    if let Some(allow_non_loopback_listen) = raw.allow_non_loopback_listen {
        cfg.allow_non_loopback_listen = allow_non_loopback_listen;
    }
    if let Some(tls13_only) = raw.tls13_only {
        cfg.tls13_only = tls13_only;
    }
    if let Some(padding_max_bytes) = raw.padding_max_bytes {
        cfg.padding_max_bytes = padding_max_bytes;
    }
    if let Some(quic_cooldown_secs) = raw.quic_cooldown_secs {
        cfg.quic_cooldown_secs = quic_cooldown_secs;
    }
    if let Some(quic_idle_timeout_secs) = raw.quic_idle_timeout_secs {
        cfg.quic_idle_timeout_secs = quic_idle_timeout_secs;
    }
    if let Some(quic_keepalive_secs) = raw.quic_keepalive_secs {
        cfg.quic_keepalive_secs = quic_keepalive_secs;
    }

    if let Some(value) = raw.quic_stream_receive_window_bytes {
        cfg.quic_stream_receive_window_bytes = value;
    }
    if let Some(value) = raw.quic_receive_window_bytes {
        cfg.quic_receive_window_bytes = value;
    }
    if let Some(value) = raw.quic_send_window_bytes {
        cfg.quic_send_window_bytes = value;
    }

    cfg.validate().context("validate client config")?;

    Ok(ParsedAndroidConfig {
        client_config: cfg,
        log_level: raw.log_level,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_der() -> Vec<u8> {
        vec![0x30, 0x82, 0x01, 0x0a, 0x02, 0x01, 0x00]
    }

    fn sample_link(enable_quic: bool) -> String {
        let inv = Invitation {
            name: None,
            server: "203.0.113.10:443".into(),
            server_name: "203.0.113.10".into(),
            token: "secret-token-value-0123".into(),
            certificate: STANDARD_NO_PAD.encode(sample_der()),
            enable_quic,
            wire_version: None,
        };
        inv.to_link().expect("build sample link")
    }

    #[test]
    fn quic_windows_keep_android_defaults_and_validate_explicit_overrides() {
        for mut json in [
            serde_json::json!({"link": sample_link(true)}),
            serde_json::json!({"server": "203.0.113.10:443", "token": "test-token-0123456789", "certificate": STANDARD_NO_PAD.encode(sample_der())}),
        ] {
            let windows = |json: &serde_json::Value| {
                let cfg = parse_android_config_json(&json.to_string())
                    .unwrap()
                    .client_config;
                (
                    cfg.quic_stream_receive_window_bytes,
                    cfg.quic_receive_window_bytes,
                    cfg.quic_send_window_bytes,
                )
            };
            assert_eq!(windows(&json), (8 << 20, 32 << 20, 16 << 20));
            json["quic_stream_receive_window_bytes"] = (16_u32 << 20).into();
            json["quic_receive_window_bytes"] = (64_u32 << 20).into();
            json["quic_send_window_bytes"] = (32_u64 << 20).into();
            assert_eq!(windows(&json), (16 << 20, 64 << 20, 32 << 20));
            for (field, value) in [
                ("quic_stream_receive_window_bytes", 262143_u64),
                ("quic_stream_receive_window_bytes", 16777217),
                ("quic_receive_window_bytes", 8388608),
                ("quic_receive_window_bytes", 134217729),
                ("quic_send_window_bytes", 262143),
                ("quic_send_window_bytes", 134217729),
            ] {
                let mut invalid = json.clone();
                invalid[field] = value.into();
                assert!(
                    parse_android_config_json(&invalid.to_string()).is_err(),
                    "accepted {field}={value}"
                );
            }
            json["quic_stream_receive_window_bytes"] = (-1).into();
            assert!(parse_android_config_json(&json.to_string()).is_err());
        }
    }

    #[test]
    fn parses_lantao_link_with_defaults_and_disables_admin() {
        let link = sample_link(true);
        assert!(link.starts_with("lantao://"));
        let json = serde_json::json!({ "link": link }).to_string();
        let parsed = parse_android_config_json(&json).expect("parse link json");
        let cfg = parsed.client_config;

        assert_eq!(cfg.server, "203.0.113.10:443");
        assert_eq!(cfg.server_name, "203.0.113.10");
        assert_eq!(cfg.token, "secret-token-value-0123");
        assert_eq!(cfg.cert_der.as_deref(), Some(sample_der().as_slice()));
        assert!(cfg.cert_file.as_os_str().is_empty());
        assert_eq!(cfg.socks_listen, "127.0.0.1:1080");
        assert!(!cfg.enable_admin);
        assert!(cfg.admin_listen.is_empty());
        assert!(cfg.enable_quic);
        assert!(cfg.prefer_quic);
        assert!(cfg.enable_tcp);
        assert!(cfg.enable_mux);
        assert!(cfg.fast_path);
    }

    #[test]
    fn imports_legacy_otter_link_and_keeps_android_defaults() {
        let link = sample_link(true);
        let payload = link.strip_prefix("lantao://").expect("new link scheme");
        let legacy_link = format!("otter://{payload}");
        let json = serde_json::json!({ "link": legacy_link }).to_string();
        let cfg = parse_android_config_json(&json)
            .expect("import legacy link through Android JSON API")
            .client_config;

        assert_eq!(cfg.server, "203.0.113.10:443");
        assert_eq!(cfg.server_name, "203.0.113.10");
        assert_eq!(cfg.token, "secret-token-value-0123");
        assert_eq!(cfg.cert_der.as_deref(), Some(sample_der().as_slice()));
        assert!(cfg.cert_file.as_os_str().is_empty());
        assert_eq!(cfg.socks_listen, "127.0.0.1:1080");
        assert!(!cfg.enable_admin);
        assert!(cfg.admin_listen.is_empty());
        assert!(cfg.enable_quic);
        assert!(cfg.prefer_quic);
        assert_eq!(cfg.quic_stream_receive_window_bytes, 8 << 20);
        assert_eq!(cfg.quic_receive_window_bytes, 32 << 20);
        assert_eq!(cfg.quic_send_window_bytes, 16 << 20);
    }

    #[test]
    fn parses_lantao_link_with_listen_port_zero_and_overrides() {
        let link = sample_link(true);
        let json = serde_json::json!({
            "link": link,
            "listen_port": 0,
            "enable_quic": false,
            "enable_mux": false,
            "fast_path": false,
            "allow_udp_tcp_fallback": false,
            "tls13_only": false,
            "padding_max_bytes": 64,
            "quic_cooldown_secs": 15,
            "quic_idle_timeout_secs": 45,
            "quic_keepalive_secs": 10,
            "log_level": "debug"
        })
        .to_string();

        let parsed = parse_android_config_json(&json).expect("parse overrides");
        let cfg = parsed.client_config;

        assert_eq!(cfg.socks_listen, "127.0.0.1:0");
        assert!(!cfg.enable_admin);
        assert!(!cfg.enable_quic);
        assert!(!cfg.prefer_quic);
        assert!(!cfg.enable_mux);
        assert!(!cfg.fast_path);
        assert!(!cfg.allow_udp_tcp_fallback);
        assert!(!cfg.tls13_only);
        assert_eq!(cfg.padding_max_bytes, 64);
        assert_eq!(cfg.quic_cooldown_secs, 15);
        assert_eq!(cfg.quic_idle_timeout_secs, 45);
        assert_eq!(cfg.quic_keepalive_secs, 10);
        assert_eq!(parsed.log_level.as_deref(), Some("debug"));
    }

    #[test]
    fn parses_explicit_fields_with_cert_der_base64_and_inferred_server_name() {
        let cert_b64 = URL_SAFE_NO_PAD.encode(sample_der());
        let json = serde_json::json!({
            "server": "[2001:db8::1]:443",
            "token": "tok-123-token-012345",
            "cert_der_base64": cert_b64,
            "socks_listen": "127.0.0.1:10808",
            "admin_listen": "127.0.0.1:38881"
        })
        .to_string();

        let parsed = parse_android_config_json(&json).expect("parse explicit fields");
        let cfg = parsed.client_config;

        assert_eq!(cfg.server, "[2001:db8::1]:443");
        assert_eq!(cfg.server_name, "2001:db8::1");
        assert_eq!(cfg.token, "tok-123-token-012345");
        assert_eq!(cfg.cert_der.as_deref(), Some(sample_der().as_slice()));
        assert_eq!(cfg.socks_listen, "127.0.0.1:10808");
        assert!(cfg.enable_admin);
        assert_eq!(cfg.admin_listen, "127.0.0.1:38881");
    }

    #[test]
    fn parses_explicit_fields_with_cert_file() {
        let json = serde_json::json!({
            "server": "proxy.example.test:443",
            "server_name": "proxy.example.test",
            "token": "tok-456-token-012345",
            "cert_file": "/data/local/tmp/client.crt"
        })
        .to_string();

        let parsed = parse_android_config_json(&json).expect("parse cert_file");
        let cfg = parsed.client_config;

        assert!(cfg.cert_der.is_none());
        assert_eq!(cfg.cert_file, PathBuf::from("/data/local/tmp/client.crt"));
        assert!(!cfg.enable_admin);
    }

    #[test]
    fn rejects_invalid_configs() {
        assert!(parse_android_config_json("").is_err());
        assert!(parse_android_config_json("not json").is_err());
        assert!(parse_android_config_json(r#"{"link":"https://bad"}"#).is_err());
        assert!(parse_android_config_json(r#"{"server":"1.2.3.4:443","token":"t"}"#).is_err());
        // Not a DER SEQUENCE (first byte != 0x30)
        let bad_der = STANDARD.encode([0x04u8, 0x01, 0x00]);
        let bad_cert_json = serde_json::json!({
            "server": "1.2.3.4:443",
            "token": "t",
            "certificate": bad_der
        })
        .to_string();
        assert!(parse_android_config_json(&bad_cert_json).is_err());
        // Both transports disabled
        let link = sample_link(false);
        let no_transport = serde_json::json!({
            "link": link,
            "enable_tcp": false,
            "enable_quic": false
        })
        .to_string();
        assert!(parse_android_config_json(&no_transport).is_err());
    }
}
