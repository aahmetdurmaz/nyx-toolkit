use std::path::PathBuf;
use std::sync::Arc;

use c2_server::admin_auth::AuthorizedKeys;
use c2_server::{app, AppState};
use clap::Parser;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(long)]
    token: Option<String>,
    /// OpenSSH public keys allowed to connect as admin (`authorized_keys`).
    #[arg(long)]
    admin_keys: PathBuf,
    /// Enable the DNS TXT tunnel on this UDP port (0 = ephemeral).
    #[arg(long)]
    dns_port: Option<u16>,
    /// Where downloaded files are reassembled.
    #[arg(long, default_value = "downloads")]
    downloads_dir: PathBuf,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let token = args
        .token
        .or_else(|| std::env::var("C2_TOKEN").ok())
        .filter(|value| !value.is_empty());
    let Some(token) = token else {
        eprintln!("token required: --token <t> or C2_TOKEN");
        std::process::exit(1);
    };

    let admin_keys = match AuthorizedKeys::load(&args.admin_keys) {
        Ok(keys) => Arc::new(keys),
        Err(error) => {
            eprintln!("admin keys: {error}");
            std::process::exit(1);
        }
    };

    let state = Arc::new(AppState::with_downloads(
        token,
        admin_keys,
        args.downloads_dir,
    ));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", args.port))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    println!("listening on {port}");

    if let Some(dns_port) = args.dns_port {
        match c2_server::dns::start(state.clone(), dns_port).await {
            Ok(port) => println!("dns listening on {port}"),
            Err(error) => {
                eprintln!("dns bind: {error}");
                std::process::exit(1);
            }
        }
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let router = app(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let _ = tokio::signal::ctrl_c().await;
    let _ = shutdown_tx.send(());
    let _ = server.await;
}
