//! `c2-agent`: starts with the primary server endpoint only, learns the rest
//! during provisioning, and can swap transports on server command.

use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_agent::AgentArgs,
}

#[tokio::main]
async fn main() {
    c2_agent::run(Cli::parse().args).await;
}
