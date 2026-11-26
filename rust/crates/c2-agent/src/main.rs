


use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_agent::AgentArgs,
}

#[tokio::main]
async fn main() {
    
    
    let args = if std::env::var_os("C2_FILELESS").is_some() {
        use clap::Parser;
        Cli::parse_from(["c2-agent"]).args
    } else {
        use clap::Parser;
        Cli::parse().args
    };
    c2_agent::run(args).await;
}
