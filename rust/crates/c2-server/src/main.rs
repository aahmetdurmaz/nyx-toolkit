//! `c2-server`: daemon (ws/poll + dns + mail + provisioning gateway).

use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_server::run::ServeArgs,
}

#[tokio::main]
async fn main() {
    c2_server::run::run(Cli::parse().args).await;
}
