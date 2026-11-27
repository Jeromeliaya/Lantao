use anyhow::Result;
use clap::{Parser, Subcommand};
use hybrid_proxy::{config, server};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "hybrid-server",
    version,
    about = "Hybrid TCP/TLS + QUIC proxy server"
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
        #[arg(long)]
        server_name: String,
        #[arg(long)]
        advertise: String,
    },
    Run {
        #[arg(short, long, default_value = "./config/server.toml")]
        config: PathBuf,
    },
}
#[tokio::main]
async fn main() -> Result<()> {
    hybrid_proxy::init_crypto();
    match Args::parse().command {
        Command::Setup {
            dir,
            server_name,
            advertise,
        } => config::setup_server(&dir, &server_name, &advertise),
        Command::Run { config: p } => server::run(config::load_server(&p)?).await,
    }
}
