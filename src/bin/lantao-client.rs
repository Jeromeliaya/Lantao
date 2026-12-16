use anyhow::Result;
use clap::{Parser, Subcommand};
use lantao_proxy::{
    client,
    config::{self, ClientConfig},
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "lantao-client",
    version,
    about = "Lantao TCP/TLS + QUIC proxy client"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
    Import {
        /// Path to invitation.json or a lantao:// node link (legacy otter:// is also accepted).
        source: String,
        #[arg(short, long, default_value = "client.toml")]
        output: PathBuf,
        /// Override local mixed SOCKS5/HTTP listen address.
        #[arg(long)]
        socks: Option<String>,
        /// Allow binding the unauthenticated local listeners beyond loopback.
        #[arg(long)]
        allow_non_loopback_listen: bool,
        /// Prefer TCP/TLS+Mux instead of QUIC as the primary carrier.
        #[arg(long)]
        prefer_tcp: bool,
        /// Disable QUIC carrier and use TCP/TLS only.
        #[arg(long)]
        disable_quic: bool,
        /// QUIC flow-control windows: default (8M/32M/16M) or high (16M/64M/32M).
        #[arg(long, default_value = "default")]
        quic_window_profile: config::QuicWindowProfile,
    },
    Connect {
        /// Path to invitation.json or a lantao:// node link (legacy otter:// is also accepted).
        source: String,
        #[arg(short, long, default_value = "client.toml")]
        output: PathBuf,
        /// Override local mixed SOCKS5/HTTP listen address.
        #[arg(long)]
        socks: Option<String>,
        /// Allow binding the unauthenticated local listeners beyond loopback.
        #[arg(long)]
        allow_non_loopback_listen: bool,
        /// Prefer TCP/TLS+Mux instead of QUIC as the primary carrier.
        #[arg(long)]
        prefer_tcp: bool,
        /// Disable QUIC carrier and use TCP/TLS only.
        #[arg(long)]
        disable_quic: bool,
        /// QUIC flow-control windows: default (8M/32M/16M) or high (16M/64M/32M).
        #[arg(long, default_value = "default")]
        quic_window_profile: config::QuicWindowProfile,
    },
    Status {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Migrate {
        path: String,
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    lantao_proxy::init_crypto();
    match Args::parse().command {
        Command::Run { config: p } => {
            let cfg = config::load_client(&p)?;
            run_client(cfg).await
        }
        Command::Import {
            source,
            output,
            socks,
            allow_non_loopback_listen,
            prefer_tcp,
            disable_quic,
            quic_window_profile,
        } => config::import_source_with_options(
            &source,
            &output,
            config::ClientImportOptions {
                socks_listen: socks.as_deref(),
                allow_non_loopback_listen,
                prefer_tcp,
                disable_quic,
                quic_window_profile,
            },
        ),
        Command::Connect {
            source,
            output,
            socks,
            allow_non_loopback_listen,
            prefer_tcp,
            disable_quic,
            quic_window_profile,
        } => {
            config::import_source_with_options(
                &source,
                &output,
                config::ClientImportOptions {
                    socks_listen: socks.as_deref(),
                    allow_non_loopback_listen,
                    prefer_tcp,
                    disable_quic,
                    quic_window_profile,
                },
            )?;
            let cfg = config::load_client(&output)?;
            run_client(cfg).await
        }
        Command::Status { config: p, json } => {
            let c: ClientConfig = config::load_client(&p)?;
            let command = if json { "status --json" } else { "status" };
            print!("{}", client::run_admin_command(&c, command).await?);
            Ok(())
        }
        Command::Migrate { path, config: p } => {
            let c = config::load_client(&p)?;
            let path = path.to_ascii_lowercase();
            anyhow::ensure!(path == "tcp" || path == "quic", "path must be tcp or quic");
            print!(
                "{}",
                client::run_admin_command(&c, &format!("migrate {path}")).await?
            );
            Ok(())
        }
    }
}

async fn run_client(cfg: ClientConfig) -> Result<()> {
    tokio::select! {
        result = client::run(cfg) => result,
        signal = shutdown_signal() => signal,
    }
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            ctrl_c = tokio::signal::ctrl_c() => {
                ctrl_c?;
            }
            _ = terminate.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
