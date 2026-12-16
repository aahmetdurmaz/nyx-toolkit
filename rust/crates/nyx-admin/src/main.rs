
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: nyx_admin::AdminArgs,
}

#[tokio::main]
async fn main() {
    nyx_admin::run(Cli::parse().args).await;
}
