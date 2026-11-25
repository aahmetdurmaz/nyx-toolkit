//! Single executable: `c2 server ...`, `c2 agent ...`, `c2 admin ...`.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "c2", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon (ws + poll + dns + mail, provisioning gateway).
    Server(c2_server::run::ServeArgs),
    /// Run an agent (provisioned from the gateway, or direct endpoints).
    Agent(c2_agent::AgentArgs),
    /// Connect as an operator over SSH-key auth.
    Admin(c2_admin::AdminArgs),
}

#[tokio::main]
async fn main() {
    match Cli::parse().command {
        Command::Server(args) => c2_server::run::run(args).await,
        Command::Agent(args) => c2_agent::run(args).await,
        Command::Admin(args) => c2_admin::run(args).await,
    }
}
