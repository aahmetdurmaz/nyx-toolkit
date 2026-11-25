use std::path::PathBuf;
use std::sync::Arc;

use crate::admin_auth::AuthorizedKeys;
use crate::{app, AppState};
use tokio::io::AsyncBufReadExt;

#[derive(clap::Args)]
pub struct ServeArgs {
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
    /// Inbox endpoint handed to mail-imap agents (default: --mail-read when it is imap)
    #[arg(long)]
    mail_agent_imap: Option<String>,
    /// Inbox endpoint handed to mail-pop agents (default: --mail-read when it is pop)
    #[arg(long)]
    mail_agent_pop: Option<String>,
    /// SQLite database with the provisioning records.
    #[arg(long, default_value = "c2.db")]
    db: PathBuf,
    /// Provisioning gateway TCP port (default: --port + 1).
    #[arg(long)]
    gateway_port: Option<u16>,
    /// Transport handed to agents that have no provisioning record yet.
    #[arg(long, default_value = "ws")]
    default_transport: String,
    /// Log every command and frame, not just connections and sessions.
    #[arg(long)]
    debug: bool,
    /// Plain text log file (same events as the terminal output).
    #[arg(long, default_value = "c2-server.log")]
    log_file: PathBuf,
    /// Bearer token for the REST API and the web UI at /ui (unset = disabled).
    #[arg(long)]
    ui_token: Option<String>,
}

pub async fn run(args: ServeArgs) {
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

    let debug_enabled = args.debug || std::env::var("C2_DEBUG").ok().as_deref() == Some("1");
    let _log_guard = crate::logging::init(debug_enabled, &args.log_file);
    tracing::info!(
        db = %args.db.display(),
        downloads = %args.downloads_dir.display(),
        log = %args.log_file.display(),
        debug = debug_enabled,
        "c2-server starting"
    );

    let state = Arc::new(AppState::with_downloads(
        token,
        admin_keys,
        args.downloads_dir,
        args.db,
    ));
    *state.ui_token.lock().expect("ui token") = args.ui_token.clone();
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", args.port))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    println!("listening on {port}");
    tracing::info!(port, "http/websocket listener up");

    let mut dns_bound: Option<u16> = None;
    match crate::dns::start(state.clone(), args.dns_port).await {
        Ok(port) => {
            dns_bound = Some(port);
            println!("dns listening on {port}");
            tracing::info!(port, "dns tunnel listener up");
        }
        Err(error) => {
            // A port already in use must not take the whole daemon down:
            // ws/http/mail keep working without the DNS path.
            eprintln!("dns bind on {}: {error} (dns disabled)", args.dns_port);
        }
    }

    let mut mail_spec: Option<crate::provision::MailSpec> = None;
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
        crate::mail::start(state.clone(), config, address.clone()).await;
        tracing::info!(smtp = %smtp, read = %read, address = %address, "mail transport up");
        let is_imap = read.starts_with("imap://");
        let is_pop = read.starts_with("pop://");
        mail_spec = Some(crate::provision::MailSpec {
            smtp,
            imap: args
                .mail_agent_imap
                .clone()
                .or_else(|| is_imap.then(|| read.clone())),
            pop: args
                .mail_agent_pop
                .clone()
                .or_else(|| is_pop.then(|| read.clone())),
            pass,
            server_address: address,
        });
        println!("mail transport enabled");
    }

    let gateway_port =
        args.gateway_port
            .unwrap_or(if port != 0 { port.saturating_add(1) } else { 0 });
    let gateway_config = crate::gateway::GatewayConfig {
        http_port: port,
        dns_port: dns_bound,
        mail: mail_spec,
        default_transport: args.default_transport.clone(),
    };
    *state.gateway_config.lock().expect("gateway config") = Some(gateway_config.clone());

    let mut gateway_bound = gateway_port;
    match crate::gateway::start(state.clone(), gateway_port, gateway_config).await {
        Ok(bound) => {
            gateway_bound = bound;
            println!("gateway listening on {bound}");
            let default_transport = args.default_transport.clone();
            tracing::info!(
                port = bound,
                default_transport = %default_transport,
                "provisioning gateway up"
            );
        }
        Err(error) => {
            eprintln!("gateway bind on {gateway_port}: {error} (provisioning disabled)");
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

    match &args.ui_token {
        Some(_) => tracing::info!("web ui and rest api enabled at /api/ui"),
        None => tracing::info!("web ui disabled (start with --ui-token to enable)"),
    }
    tracing::info!("ready: ws/poll on {port}, gateway on {gateway_bound}");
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

    tracing::info!("shutting down");
    let _ = shutdown_tx.send(());
    // Live websocket agents and long-poll waiters would keep graceful
    // shutdown open; give it a moment, then leave.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
    println!("stopped");
    std::process::exit(0);
}
