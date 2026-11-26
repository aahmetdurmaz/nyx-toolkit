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
    // Reflectively loaded, argv belongs to the host process (powershell), so
    // the configuration arrives through the environment instead.
    let args = if std::env::var_os("C2_FILELESS").is_some() {
        use clap::Parser;
        Cli::parse_from(["c2-agent"]).args
    } else {
        use clap::Parser;
        Cli::parse().args
    };
    c2_agent::run(args).await;
}
