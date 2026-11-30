//! `c2-admin`: SSH-key authenticated operator console.

use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_admin::AdminArgs,
}

#[tokio::main]
async fn main() {
    c2_admin::run(Cli::parse().args).await;
}
