//! Lantao: authenticated dual carriers and resumable byte streams.
pub mod client;
pub mod config;
pub mod core;
pub mod mux;
pub mod resources;
pub mod server;
pub mod socks;
pub mod transport;
pub mod udp;
pub mod wire;
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
pub fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "lantao_proxy=info".into()),
        )
        .with_writer(std::io::stderr)
        .try_init();
}
