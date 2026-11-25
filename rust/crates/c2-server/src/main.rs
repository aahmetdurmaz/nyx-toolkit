use std::path::PathBuf;
use std::sync::Arc;

use c2_server::admin_auth::AuthorizedKeys;
use c2_server::{app, AppState};
use clap::Parser;
use tokio::io::AsyncBufReadExt;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(long)]
    token: Option<String>,
    /// OpenSSH public keys allowed to connect as admin (`authorized_keys`).
    #[arg(long)]
    admin_keys: PathBuf,
    /// DNS TXT tunnel UDP port; on by default (0 = ephemeral).
    #[arg(long, default_value_t = 5353)]
    dns_port: u16,
    /// Where downloaded files are reassembled.
    #[arg(long, default_value = "downloads")]
    downloads_dir: PathBuf,
    /// Mail transport: SMTP endpoint for sending, e.g. 127.0.0.1:25
    #[arg(long)]
    mail_smtp: Option<String>,
    /// Mail transport: imap://host:port or pop://host:port for the inbox
    #[arg(long)]
    mail_read: Option<String>,
    #[arg(long)]
    mail_user: Option<String>,
    #[arg(long)]
    mail_pass: Option<String>,
    /// This server's own mailbox address
    #[arg(long)]
    mail_address: Option<String>,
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

    match c2_server::dns::start(state.clone(), args.dns_port).await {
        Ok(port) => println!("dns listening on {port}"),
        Err(error) => {
            // A port already in use must not take the whole daemon down:
            // ws/http/mail keep working without the DNS path.
            eprintln!("dns bind on {}: {error} (dns disabled)", args.dns_port);
        }
    }

    if let Some(smtp) = args.mail_smtp.clone() {
        let (Some(read), Some(user), Some(pass), Some(address)) = (
            args.mail_read.clone(),
            args.mail_user.clone(),
            args.mail_pass.clone(),
            args.mail_address.clone(),
        ) else {
            eprintln!("mail icin --mail-read, --mail-user, --mail-pass, --mail-address gerekli");
            std::process::exit(1);
        };
        let config = match c2_mail::MailConfig::new(&smtp, &read, &user, &pass) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("mail: {error}");
                std::process::exit(1);
            }
        };
        c2_server::mail::start(state.clone(), config, address).await;
        println!("mail transport enabled");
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

    println!("stop with Ctrl+C or by typing exit");
    let mut stdin_open = true;
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            line = lines.next_line(), if stdin_open => {
                match line {
                    Ok(Some(text)) => {
                        if matches!(text.trim(), "exit" | "quit") {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => stdin_open = false,
                }
            }
        }
    }

    let _ = shutdown_tx.send(());
    // Live websocket agents and long-poll waiters would keep graceful
    // shutdown open; give it a moment, then leave.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
    println!("stopped");
    std::process::exit(0);
}
