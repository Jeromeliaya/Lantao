use anyhow::Result;
use clap::{Parser, Subcommand};
use otter_proxy::{config, server};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "otter-server",
    version,
    about = "Otter TCP/TLS + QUIC proxy server"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Setup {
        #[arg(long, default_value = "./config")]
        dir: PathBuf,
        /// TLS certificate name / SNI (defaults to host part of --advertise, including bare IP).
        #[arg(long)]
        server_name: Option<String>,
        #[arg(long)]
        advertise: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        allow_private_targets: bool,
        #[arg(long)]
        fallback_addr: Option<String>,
        #[arg(long)]
        disable_quic: bool,
        #[arg(long)]
        force: bool,
    },
    Link {
        #[arg(long, default_value = "./config/invitation.json")]
        invitation: PathBuf,
    },
    Run {
        #[arg(short, long, default_value = "./config/server.toml")]
        config: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    otter_proxy::init_crypto();
    match Args::parse().command {
        Command::Setup {
            dir,
            server_name,
            advertise,
            port,
            allow_private_targets,
            fallback_addr,
            disable_quic,
            force,
        } => {
            let resolved_name = match server_name {
                Some(name) => name,
                None => config::extract_host(&advertise)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "could not infer --server-name from --advertise '{advertise}'; pass --server-name explicitly"
                        )
                    })?
                    .to_owned(),
            };
            config::setup_server_configured(config::ServerSetupOptions {
                dir: &dir,
                server_name: &resolved_name,
                advertised: &advertise,
                port,
                allow_private_targets,
                fallback_addr,
                enable_quic: !disable_quic,
                force,
            })
        }
        Command::Link { invitation } => {
            let link = config::export_node_link(&invitation)?;
            println!("{link}");
            Ok(())
        }
        Command::Run { config: p } => {
            let cfg = config::load_server(&p)?;
            tokio::select! {
                result = server::run(cfg) => result,
                signal = shutdown_signal() => signal,
            }
        }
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
