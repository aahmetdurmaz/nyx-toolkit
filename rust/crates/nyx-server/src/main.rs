
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: nyx_server::run::ServeArgs,
}

#[tokio::main]
async fn main() {
    nyx_server::run::run(Cli::parse().args).await;
}
