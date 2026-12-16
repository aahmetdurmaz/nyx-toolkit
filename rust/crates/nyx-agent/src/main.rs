
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: nyx_agent::AgentArgs,
}

#[tokio::main]
async fn main() {
    let args = if std::env::var_os("NYX_FILELESS").is_some() {
        use clap::Parser;
        Cli::parse_from(["nyx-agent"]).args
    } else {
        use clap::Parser;
        Cli::parse().args
    };
    nyx_agent::run(args).await;
}
