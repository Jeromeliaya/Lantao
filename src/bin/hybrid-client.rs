use anyhow::Result;
use clap::{Parser, Subcommand};
use hybrid_proxy::{
    client,
    config::{self, ClientConfig},
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "hybrid-client",
    version,
    about = "Hybrid TCP/TLS + QUIC proxy client"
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
        invitation: PathBuf,
        #[arg(short, long, default_value = "client.toml")]
        output: PathBuf,
    },
    Status {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
    Migrate {
        path: String,
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    hybrid_proxy::init_crypto();
    match Args::parse().command {
        Command::Run { config: p } => client::run(config::load_client(&p)?).await,
        Command::Import { invitation, output } => config::import_invitation(&invitation, &output),
        Command::Status { config: p } => {
            let c: ClientConfig = config::load_client(&p)?;
            print!("{}", client::run_admin_command(&c, "status").await?);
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
