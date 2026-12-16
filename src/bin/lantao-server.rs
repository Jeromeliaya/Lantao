use anyhow::Result;
use clap::{Parser, Subcommand};
use lantao_proxy::{config, server};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "lantao-server",
    version,
    about = "Lantao TCP/TLS + QUIC proxy server"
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
        /// QUIC flow-control windows: default (8M/32M/16M) or high (16M/64M/32M).
        #[arg(long, default_value = "default")]
        quic_window_profile: config::QuicWindowProfile,
        /// Custom node display name (defaults to SNI).
        #[arg(long, visible_alias = "name", allow_hyphen_values = true)]
        node_name: Option<String>,
        /// Print the token-bearing node link to stdout (off by default so
        /// setup logs do not retain the credential).
        #[arg(long)]
        print_node_link: bool,
    },
    Link {
        #[arg(long, default_value = "./config/invitation.json")]
        invitation: PathBuf,
        /// Preview a custom node display name without changing invitation.json.
        #[arg(long, visible_alias = "name", allow_hyphen_values = true)]
        node_name: Option<String>,
    },
    SetName {
        #[arg(long, default_value = "./config/invitation.json")]
        invitation: PathBuf,
        /// Custom node display name for the lantao:// link fragment (omit with --clear to revert to SNI).
        #[arg(
            long,
            visible_alias = "node-name",
            required_unless_present = "clear",
            allow_hyphen_values = true
        )]
        name: Option<String>,
        /// Clear custom node name and revert the link fragment to server_name (SNI).
        #[arg(long, conflicts_with = "name")]
        clear: bool,
    },
    Run {
        #[arg(short, long, default_value = "./config/server.toml")]
        config: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    lantao_proxy::init_crypto();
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
            quic_window_profile,
            node_name,
            print_node_link,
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
                quic_window_profile,
                node_name,
                print_node_link,
            })
        }
        Command::Link {
            invitation,
            node_name,
        } => {
            let link = config::export_node_link_with_name(&invitation, node_name.as_deref())?;
            println!("{link}");
            Ok(())
        }
        Command::SetName {
            invitation,
            name,
            clear: _,
        } => {
            println!(
                "{}",
                config::set_invitation_node_name(&invitation, name.as_deref())?
            );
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
