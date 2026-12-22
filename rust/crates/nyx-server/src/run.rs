use std::path::PathBuf;
use std::sync::Arc;

use crate::access::{self, AccessPolicy, Firewall, FirewallMode, PortRule, Rules};
use crate::admin_auth::AuthorizedKeys;
use crate::config::{self, FileConfig};
use crate::{admin_app, api_app, app, AppState};
use tokio::io::AsyncBufReadExt;

#[derive(clap::Args)]
pub struct ServeArgs {
    #[arg(long, default_value = config::DEFAULT_CONFIG)]
    config: PathBuf,
    #[arg(long)]
    bind: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    admin_keys: Option<PathBuf>,
    #[arg(long)]
    admin_bind: Option<String>,
    #[arg(long)]
    admin_port: Option<u16>,
    #[arg(long)]
    no_admin: bool,
    #[arg(long)]
    tcp_port: Option<u16>,
    #[arg(long)]
    tcp_only: bool,
    #[arg(long)]
    dns_port: Option<u16>,
    #[arg(long)]
    dns_bind: Option<String>,
    #[arg(long)]
    downloads_dir: Option<PathBuf>,
    #[arg(long)]
    s3_endpoint: Option<String>,
    #[arg(long)]
    mail_smtp: Option<String>,
    #[arg(long)]
    mail_read: Option<String>,
    #[arg(long)]
    mail_user: Option<String>,
    #[arg(long)]
    mail_pass: Option<String>,
    #[arg(long)]
    mail_address: Option<String>,
    #[arg(long)]
    mail_agent_imap: Option<String>,
    #[arg(long)]
    mail_agent_pop: Option<String>,
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long)]
    session_db: Option<PathBuf>,
    #[arg(long)]
    identity_db: Option<PathBuf>,
    #[arg(long)]
    noise_key: Option<PathBuf>,
    #[arg(long)]
    campaign: Option<String>,
    #[arg(long)]
    public_host: Option<String>,
    #[arg(long)]
    dns_suffix: Option<String>,
    #[arg(long)]
    beacon_port: Option<u16>,
    #[arg(long)]
    agent_binary: Option<PathBuf>,
    #[arg(long)]
    mesh_node: Option<String>,
    #[arg(long)]
    mesh_secret: Option<String>,
    #[arg(long)]
    mesh_port: Option<u16>,
    #[arg(long = "mesh-peer", value_name = "HOST:PORT")]
    mesh_peers: Vec<String>,
    #[arg(long)]
    session_ttl: Option<u64>,
    #[arg(long)]
    enroll_ttl: Option<u64>,
    #[arg(long = "enroll-token", value_name = "TOKEN")]
    enroll_token: Vec<String>,
    #[arg(long)]
    auto_enroll: bool,
    #[arg(long)]
    gateway_port: Option<u16>,
    #[arg(long)]
    gateway_bind: Option<String>,
    #[arg(long)]
    default_transport: Option<String>,
    #[arg(long = "poll-interval")]
    poll_interval: Option<u64>,
    #[arg(long = "poll-sections")]
    poll_sections: Option<u32>,
    #[arg(long = "poll-min-next-ms")]
    poll_min_next_ms: Option<u64>,
    #[arg(long = "poll-drain-ms")]
    poll_drain_ms: Option<u64>,
    #[arg(long = "poll-max-rps")]
    poll_max_rps: Option<u32>,
    #[arg(long = "poll-attach-ttl")]
    poll_attach_ttl: Option<u64>,
    #[arg(long = "poll-attach-max")]
    poll_attach_max: Option<u64>,
    #[arg(long)]
    debug: bool,
    #[arg(long)]
    log_file: Option<PathBuf>,
    #[arg(long)]
    ui_token: Option<String>,
    #[arg(long)]
    ui_bind: Option<String>,
    #[arg(long)]
    ui_port: Option<u16>,
    #[arg(long = "ui-allow", value_name = "IP")]
    ui_allow: Vec<String>,
    #[arg(long)]
    firewall: Option<String>,
    #[arg(long = "allow", value_name = "IP")]
    allow: Vec<String>,
    #[arg(long)]
    firewall_chain: Option<String>,
}

struct Settings {
    http_bind: String,
    http_port: u16,
    admin_bind: String,
    admin_port: u16,
    no_admin: bool,
    tcp_port: Option<u16>,
    tcp_only: bool,
    token: String,
    admin_keys: PathBuf,
    downloads_dir: PathBuf,
    db: PathBuf,
    session_db: PathBuf,
    identity_db: PathBuf,
    noise_key: PathBuf,
    campaign: String,
    public_host: String,
    dns_suffix: String,
    beacon_port: u16,
    agent_binary: Option<PathBuf>,
    mesh_node: String,
    mesh_secret: String,
    mesh_port: u16,
    mesh_peers: Vec<String>,
    session_ttl: u64,
    enroll_ttl: u64,
    enroll_tokens: Vec<String>,
    auto_enroll: bool,
    log_file: PathBuf,
    debug: bool,
    dns_bind: String,
    dns_port: u16,
    gateway_bind: String,
    gateway_port: Option<u16>,
    default_transport: String,
    poll: config::PollSection,
    transfer: config::TransferSection,
    ui_token: Option<String>,
    ui_bind: String,
    ui_port: u16,
    ui_allow: Rules,
    firewall: Firewall,
    firewall_ports: Vec<u16>,
    mail: MailArgs,
}

struct MailArgs {
    smtp: Option<String>,
    read: Option<String>,
    user: Option<String>,
    pass: Option<String>,
    address: Option<String>,
    agent_imap: Option<String>,
    agent_pop: Option<String>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn from_base(base: &std::path::Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn resolve(args: &ServeArgs) -> Result<Settings, String> {
    let loaded = config::load(&args.config)?;
    if loaded.is_none() {
        eprintln!(
            "not: config dosyasi yok ({}), varsayilanlar kullaniliyor",
            args.config.display()
        );
    }
    let file = loaded.unwrap_or_else(FileConfig::default);
    let base = args
        .config
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let token = args
        .token
        .clone()
        .or_else(|| env("NYX_TOKEN"))
        .or_else(|| file.server.token.clone())
        .filter(|value| !value.is_empty())
        .ok_or("token required: --token <t>, NYX_TOKEN or [server] token")?;

    let ui_token = args
        .ui_token
        .clone()
        .or_else(|| env("NYX_UI_TOKEN"))
        .or_else(|| file.ui.token.clone())
        .filter(|value| !value.is_empty());

    let firewall_mode = match &args.firewall {
        Some(mode) => FirewallMode::parse(mode)?,
        None => FirewallMode::parse(&file.firewall.mode)?,
    };
    let allow_list = if args.allow.is_empty() {
        file.firewall.allow.clone()
    } else {
        args.allow.clone()
    };
    let firewall = Firewall {
        mode: firewall_mode,
        allow: Rules::parse(&allow_list)?,
        allow_loopback: file.firewall.allow_loopback,
        ports: Vec::new(),
        chain: args
            .firewall_chain
            .clone()
            .unwrap_or_else(|| file.firewall.chain.clone()),
    };
    let ui_allow = if args.ui_allow.is_empty() {
        Rules::parse(&file.ui.allow)?
    } else {
        Rules::parse(&args.ui_allow)?
    };

    let db = args
        .db
        .clone()
        .unwrap_or_else(|| from_base(&base, &file.server.db));
    let file_stem = db
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_else(|| "nyx".to_string());
    let session_db = args
        .session_db
        .clone()
        .or_else(|| {
            file.server
                .session_db
                .as_deref()
                .map(|value| from_base(&base, value))
        })
        .unwrap_or_else(|| {
            let stem = db
                .file_stem()
                .map(|stem| stem.to_string_lossy().to_string())
                .unwrap_or_else(|| "nyx".to_string());
            db.with_file_name(format!("{stem}-sessions.redb"))
        });
    let identity_db = args
        .identity_db
        .clone()
        .or_else(|| {
            file.server
                .identity_db
                .as_deref()
                .map(|value| from_base(&base, value))
        })
        .unwrap_or_else(|| db.with_file_name(format!("{file_stem}-identities.redb")));
    let noise_key = args
        .noise_key
        .clone()
        .or_else(|| {
            file.server
                .noise_key
                .as_deref()
                .map(|value| from_base(&base, value))
        })
        .unwrap_or_else(|| db.with_file_name(format!("{file_stem}-server.key")));

    Ok(Settings {
        http_bind: args
            .bind
            .clone()
            .unwrap_or_else(|| file.server.bind.clone()),
        http_port: args.port.unwrap_or(file.server.port),
        admin_bind: args
            .admin_bind
            .clone()
            .unwrap_or_else(|| file.server.admin_bind.clone()),
        admin_port: args.admin_port.unwrap_or(file.server.admin_port),
        no_admin: args.no_admin,
        tcp_port: args.tcp_port.or(file.server.tcp_port),
        tcp_only: args.tcp_only || file.server.tcp_only,
        token,
        admin_keys: args
            .admin_keys
            .clone()
            .unwrap_or_else(|| from_base(&base, &file.server.admin_keys)),
        downloads_dir: args
            .downloads_dir
            .clone()
            .unwrap_or_else(|| from_base(&base, &file.server.downloads_dir)),
        db,
        session_db,
        identity_db,
        noise_key,
        campaign: args
            .campaign
            .clone()
            .unwrap_or_else(|| file.server.campaign.clone()),
        public_host: args
            .public_host
            .clone()
            .unwrap_or_else(|| file.server.public_host.clone()),
        dns_suffix: args
            .dns_suffix
            .clone()
            .unwrap_or_else(|| file.server.dns_suffix.clone()),
        beacon_port: args.beacon_port.unwrap_or(file.server.beacon_port),
        agent_binary: args.agent_binary.clone().or_else(|| {
            let configured = file.server.agent_binary.trim();
            if configured.is_empty() {
                None
            } else {
                Some(from_base(&base, configured))
            }
        }),
        mesh_node: args
            .mesh_node
            .clone()
            .unwrap_or_else(|| file.mesh.node.clone()),
        mesh_secret: args
            .mesh_secret
            .clone()
            .unwrap_or_else(|| file.mesh.secret.clone()),
        mesh_port: args.mesh_port.unwrap_or(file.mesh.listen_port),
        mesh_peers: if args.mesh_peers.is_empty() {
            file.mesh.peers.clone()
        } else {
            args.mesh_peers.clone()
        },
        session_ttl: args.session_ttl.unwrap_or(file.server.session_ttl_secs),
        enroll_ttl: args.enroll_ttl.unwrap_or(file.server.enroll_ttl_secs),
        enroll_tokens: if args.enroll_token.is_empty() {
            file.server.enroll_token.clone().into_iter().collect()
        } else {
            args.enroll_token.clone()
        },
        auto_enroll: args.auto_enroll || file.server.auto_enroll,
        log_file: args
            .log_file
            .clone()
            .unwrap_or_else(|| from_base(&base, &file.server.log_file)),
        debug: args.debug || std::env::var("NYX_DEBUG").ok().as_deref() == Some("1"),
        dns_bind: args
            .dns_bind
            .clone()
            .unwrap_or_else(|| file.server.dns_bind.clone()),
        dns_port: args.dns_port.unwrap_or(file.server.dns_port),
        gateway_bind: args
            .gateway_bind
            .clone()
            .unwrap_or_else(|| file.server.gateway_bind.clone()),
        gateway_port: args.gateway_port.or(file.server.gateway_port),
        default_transport: args
            .default_transport
            .clone()
            .unwrap_or_else(|| file.server.default_transport.clone()),
        poll: config::PollSection {
            interval_secs: args.poll_interval.unwrap_or(file.poll.interval_secs),
            sections: args.poll_sections.unwrap_or(file.poll.sections),
            min_next_ms: args.poll_min_next_ms.unwrap_or(file.poll.min_next_ms),
            drain_ms: args.poll_drain_ms.unwrap_or(file.poll.drain_ms),
            max_rps: args.poll_max_rps.unwrap_or(file.poll.max_rps),
            attach_ttl_secs: args.poll_attach_ttl.unwrap_or(file.poll.attach_ttl_secs),
            attach_max_secs: args.poll_attach_max.unwrap_or(file.poll.attach_max_secs),
            ..file.poll.clone()
        },
        transfer: config::TransferSection {
            s3_endpoint: args
                .s3_endpoint
                .clone()
                .or_else(|| file.transfer.s3_endpoint.clone()),
            ..file.transfer.clone()
        },
        ui_token,
        ui_bind: args.ui_bind.clone().unwrap_or_else(|| file.ui.bind.clone()),
        ui_port: args.ui_port.unwrap_or(file.ui.port),
        ui_allow,
        firewall,
        firewall_ports: file.firewall.ports.clone(),
        mail: MailArgs {
            smtp: args.mail_smtp.clone().or_else(|| file.mail.smtp.clone()),
            read: args.mail_read.clone().or_else(|| file.mail.read.clone()),
            user: args.mail_user.clone().or_else(|| file.mail.user.clone()),
            pass: args.mail_pass.clone().or_else(|| file.mail.pass.clone()),
            address: args
                .mail_address
                .clone()
                .or_else(|| file.mail.address.clone()),
            agent_imap: args
                .mail_agent_imap
                .clone()
                .or_else(|| file.mail.agent_imap.clone()),
            agent_pop: args
                .mail_agent_pop
                .clone()
                .or_else(|| file.mail.agent_pop.clone()),
        },
    })
}

fn detected_public_host() -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("8.8.8.8:80")?;
            socket.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn looks_loopback(bind: &str) -> bool {
    let bind = bind.trim();
    if bind.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bind.parse().map(access::is_loopback).unwrap_or(false)
}

async fn bind_admin(
    bind: &str,
    wanted: u16,
    explicit: bool,
    used: &[u16],
) -> std::io::Result<tokio::net::TcpListener> {
    if explicit || wanted != 0 {
        let listener = tokio::net::TcpListener::bind((bind, wanted)).await?;
        if !used.contains(&wanted) {
            return Ok(listener);
        }
        if explicit {
            return Ok(listener);
        }
        drop(listener);
    }
    for _ in 0..64 {
        let listener = tokio::net::TcpListener::bind((bind, 0)).await?;
        let port = listener.local_addr()?.port();
        if !used.contains(&port) {
            return Ok(listener);
        }
    }
    Err(std::io::Error::other("no free admin port"))
}

fn derived(base: u16, offset: u16, requested: u16) -> u16 {
    if requested != 0 {
        requested
    } else if base != 0 {
        base.saturating_add(offset)
    } else {
        0
    }
}

pub async fn run(args: ServeArgs) {
    let settings = match resolve(&args) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };

    let admin_keys = match AuthorizedKeys::load(&settings.admin_keys) {
        Ok(keys) => Arc::new(keys),
        Err(error) => {
            eprintln!("admin keys: {error}");
            std::process::exit(1);
        }
    };

    let _log_guard = crate::logging::init(settings.debug, &settings.log_file);
    tracing::info!(
        db = %settings.db.display(),
        downloads = %settings.downloads_dir.display(),
        log = %settings.log_file.display(),
        debug = settings.debug,
        "nyx-server starting"
    );

    let state = Arc::new(AppState::with_downloads(
        settings.token,
        admin_keys,
        settings.downloads_dir,
        settings.db,
        crate::StorePaths {
            sessions: settings.session_db,
            identities: settings.identity_db,
            noise_key: settings.noise_key,
        },
        &settings.campaign,
    ));
    println!("noise public key: {}", state.noise_keys.public_hex());
    state.load_devices();
    *state.poll.lock().expect("poll settings") = settings.poll.clone();
    *state.transfer.lock().expect("transfer settings") = settings.transfer.clone();
    state
        .registry
        .set_offline_after(settings.poll.offline_after_ms());
    tokio::spawn({
        let state = state.clone();
        async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                tick.tick().await;
                crate::attach::sweep(&state, crate::attach::now_ms());
            }
        }
    });
    *state.agent_binary.lock().expect("agent binary") =
        settings.agent_binary.clone().filter(|path| path.exists());
    if let Ok(mut suffix) = state.dns_suffix.lock() {
        *suffix = settings.dns_suffix.clone();
    }
    for row in state.provision.list() {
        if let Some(config) = &row.config {
            state.register_dns_route(&row.id, config);
        }
    }
    *state.public_host.lock().expect("public host") = if settings.public_host.is_empty() {
        detected_public_host()
    } else {
        settings.public_host.clone()
    };
    state
        .session_ttl
        .store(settings.session_ttl, std::sync::atomic::Ordering::Relaxed);
    state
        .enroll_ttl
        .store(settings.enroll_ttl, std::sync::atomic::Ordering::Relaxed);
    state
        .auto_enroll
        .store(settings.auto_enroll, std::sync::atomic::Ordering::Relaxed);
    if settings.auto_enroll {
        println!("auto-enroll enabled: agent tokens derive from machine-id + hostname + mac (sha256)");
    }
    for token in &settings.enroll_tokens {
        match state.sessions.register_enrollment(
            token,
            std::time::Duration::from_secs(settings.enroll_ttl),
            None,
        ) {
            Ok(()) => {
                println!("enrollment token hazir: {token}");
                tracing::info!(ttl = settings.enroll_ttl, "enrollment token registered");
            }
            Err(error) => {
                eprintln!("enrollment token: {error}");
                std::process::exit(1);
            }
        }
    }
    *state.ui_token.lock().expect("ui token") = settings.ui_token.clone();
    *state.access.lock().expect("access") = AccessPolicy {
        ui: settings.ui_allow.clone(),
        firewall: settings.firewall.clone(),
    };

    let listener = match tokio::net::TcpListener::bind((
        settings.http_bind.as_str(),
        settings.http_port,
    ))
    .await
    {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!(
                "bind {}:{}: {error}",
                settings.http_bind, settings.http_port
            );
            std::process::exit(1);
        }
    };
    let port = listener.local_addr().expect("local addr").port();
    state
        .http_port
        .store(port, std::sync::atomic::Ordering::SeqCst);
    println!("listening on {port}");
    tracing::info!(bind = %settings.http_bind, port, "http/websocket listener up");

    let mut dns_bound: Option<u16> = None;
    if settings.tcp_only {
        println!("tcp-only: dns tunnel disabled");
        tracing::info!("dns tunnel disabled by --tcp-only");
    } else {
        match crate::dns::start(state.clone(), &settings.dns_bind, settings.dns_port).await {
            Ok(port) => {
                dns_bound = Some(port);
                println!("dns listening on {port}");
                tracing::info!(bind = %settings.dns_bind, port, "dns tunnel listener up");
            }
            Err(error) => {
                eprintln!(
                    "dns bind on {}:{}: {error} (dns disabled)",
                    settings.dns_bind, settings.dns_port
                );
            }
        }
    }

    let mut beacon_bound: Option<u16> = None;
    if settings.tcp_only {
        println!("tcp-only: beacon disabled");
        tracing::info!("beacon disabled by --tcp-only");
    } else {
        match crate::beacon::start(state.clone(), &settings.dns_bind, settings.beacon_port).await {
            Ok(port) => {
                beacon_bound = Some(port);
                println!("beacon listening on {port}");
                tracing::info!(bind = %settings.dns_bind, port, "beacon listener up");
            }
            Err(error) => {
                eprintln!(
                    "beacon bind on {}:{}: {error} (beacons disabled)",
                    settings.dns_bind, settings.beacon_port
                );
            }
        }
    }

    let mut tcp_bound: Option<u16> = None;
    if let Some(requested) = settings.tcp_port {
        let bind_port = if requested != 0 {
            requested
        } else if settings.http_port != 0 && port != 0 {
            derived(port, 4, 0)
        } else {
            0
        };
        let explicit = requested != 0;
        match crate::tcp::start(state.clone(), &settings.http_bind, bind_port, explicit).await {
            Ok(bound) => {
                tcp_bound = Some(bound);
                println!("tcp listening on {bound}");
                tracing::info!(bind = %settings.http_bind, port = bound, "raw tcp agent listener up");
            }
            Err(error) => {
                eprintln!(
                    "tcp bind on {}:{bind_port}: {error} (tcp transport disabled)",
                    settings.http_bind
                );
            }
        }
    }

    let mut mail_spec: Option<crate::provision::MailSpec> = None;
    if let Some(smtp) = settings.mail.smtp.clone() {
        let (Some(read), Some(user), Some(pass), Some(address)) = (
            settings.mail.read.clone(),
            settings.mail.user.clone(),
            settings.mail.pass.clone(),
            settings.mail.address.clone(),
        ) else {
            eprintln!("mail icin --mail-read, --mail-user, --mail-pass, --mail-address gerekli");
            std::process::exit(1);
        };
        let config = match nyx_mail::MailConfig::new(&smtp, &read, &user, &pass) {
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
            imap: settings
                .mail
                .agent_imap
                .clone()
                .or_else(|| is_imap.then(|| read.clone())),
            pop: settings
                .mail
                .agent_pop
                .clone()
                .or_else(|| is_pop.then(|| read.clone())),
            pass,
            server_address: address,
        });
        println!("mail transport enabled");
    }

    let gateway_port = match settings.gateway_port {
        Some(gateway) => gateway,
        None if port != 0 => port.saturating_add(1),
        None => 0,
    };
    let gateway_config = crate::gateway::GatewayConfig {
        http_port: port,
        tcp_port: tcp_bound,
        tcp_only: settings.tcp_only,
        dns_port: dns_bound,
        beacon_port: beacon_bound,
        mail: mail_spec,
        default_transport: settings.default_transport.clone(),
        dns_suffix: settings.dns_suffix.clone(),
    };
    *state.gateway_config.lock().expect("gateway config") = Some(gateway_config.clone());

    let mut gateway_bound: Option<u16> = None;
    match crate::gateway::start(
        state.clone(),
        &settings.gateway_bind,
        gateway_port,
        gateway_config,
    )
    .await
    {
        Ok(bound) => {
            gateway_bound = Some(bound);
            state
                .gateway_port
                .store(bound, std::sync::atomic::Ordering::Relaxed);
            println!("gateway listening on {bound}");
            tracing::info!(
                bind = %settings.gateway_bind,
                port = bound,
                default_transport = %settings.default_transport,
                "provisioning gateway up"
            );
        }
        Err(error) => {
            eprintln!(
                "gateway bind on {}:{gateway_port}: {error} (provisioning disabled)",
                settings.gateway_bind
            );
        }
    }

    if !settings.no_admin {
        let admin_port = if settings.admin_port != 0 {
            settings.admin_port
        } else if settings.http_port != 0 && port != 0 {
            derived(port, 3, 0)
        } else {
            0
        };
        let explicit = settings.admin_port != 0;
        let mut used = vec![port, settings.ui_port];
        if let Some(gateway) = gateway_bound {
            used.push(gateway);
        }
        if let Some(tcp) = tcp_bound {
            used.push(tcp);
        }
        if let Some(dns) = dns_bound {
            used.push(dns);
        }
        if let Some(beacon) = beacon_bound {
            used.push(beacon);
        }
        let admin_listener = bind_admin(&settings.admin_bind, admin_port, explicit, &used).await;
        match admin_listener {
            Ok(admin_listener) => {
                let bound = admin_listener.local_addr().expect("admin addr").port();
                println!("admin listening on {bound}");
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = axum::serve(
                        admin_listener,
                        admin_app(state)
                            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
                    )
                    .await;
                });
                if looks_loopback(&settings.admin_bind) {
                    tracing::info!(port = bound, "admin channel up (loopback only)");
                    println!(
                        "admin kanali: ws://127.0.0.1:{bound}/admin (uzaktan: ssh -L {bound}:127.0.0.1:{bound} <kullanici>@<sunucu>)"
                    );
                } else {
                    tracing::warn!(bind = %settings.admin_bind, port = bound, "admin channel exposed on the network");
                    println!(
                        "uyari: admin kanali {}:{} uzerinde acik",
                        settings.admin_bind, bound
                    );
                }
            }
            Err(error) => {
                eprintln!(
                    "admin bind on {}:{admin_port}: {error} (admin channel disabled)",
                    settings.admin_bind
                );
            }
        }
    }

    let mut ui_bound: Option<u16> = None;
    if settings.ui_token.is_some() {
        let ui_port = if settings.ui_port != 0 {
            settings.ui_port
        } else if settings.http_port == 0 {
            0
        } else {
            derived(port, 2, 0)
        };
        match tokio::net::TcpListener::bind((settings.ui_bind.as_str(), ui_port)).await {
            Ok(ui_listener) => {
                let bound = ui_listener.local_addr().expect("ui addr").port();
                ui_bound = Some(bound);
                println!("ui listening on {bound}");
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = axum::serve(
                        ui_listener,
                        api_app(state)
                            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
                    )
                    .await;
                });
                let loopback_only = looks_loopback(&settings.ui_bind);
                if loopback_only {
                    tracing::info!(port = bound, "rest api up (loopback only)");
                    println!("rest api: http://127.0.0.1:{bound}/api/health");
                    println!(
                        "uzaktan erisim: ssh -L {bound}:127.0.0.1:{bound} <kullanici>@<sunucu>"
                    );
                } else {
                    tracing::warn!(
                        bind = %settings.ui_bind,
                        port = bound,
                        "web ui exposed on the network"
                    );
                    println!(
                        "uyari: web ui {}:{} uzerinde acik (sadece ssh ile erisim icin [ui] bind = \"127.0.0.1\")",
                        settings.ui_bind, bound
                    );
                }
            }
            Err(error) => {
                eprintln!(
                    "ui bind on {}:{ui_port}: {error} (web ui disabled)",
                    settings.ui_bind
                );
            }
        }
    } else {
        tracing::info!("web ui disabled (start with --ui-token to enable)");
    }

    if let Some(secret) = crate::mesh::Mesh::secret_from(&settings.mesh_secret) {
        let node = if settings.mesh_node.trim().is_empty() {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "node".to_string())
        } else {
            settings.mesh_node.clone()
        };
        let host = state
            .public_host
            .lock()
            .map(|value| value.clone())
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        let gateway_addr = gateway_bound
            .map(|port| format!("{host}:{port}"))
            .unwrap_or_default();
        let ui_addr = ui_bound
            .map(|port| {
                if looks_loopback(&settings.ui_bind) {
                    format!("127.0.0.1:{port}")
                } else {
                    format!("{host}:{port}")
                }
            })
            .unwrap_or_default();
        let config = crate::mesh::MeshConfig {
            node: node.clone(),
            secret: settings.mesh_secret.clone(),
            listen_port: settings.mesh_port,
            peers: settings.mesh_peers.clone(),
        };
        let mesh = crate::mesh::Mesh::new(
            &config,
            secret,
            gateway_addr,
            ui_addr,
            state.noise_keys.public_hex(),
        );
        *state.mesh.lock().expect("mesh") = Some(mesh.clone());
        match crate::mesh::start_listener(
            mesh.clone(),
            state.clone(),
            &settings.http_bind,
            settings.mesh_port,
        )
        .await
        {
            Ok(port) => {
                println!("mesh listening on {port}");
                tracing::info!(node = %node, port, peers = settings.mesh_peers.len(), "mesh up");
            }
            Err(error) => {
                eprintln!(
                    "mesh bind on {}:{}: {error} (inbound links disabled)",
                    settings.http_bind, settings.mesh_port
                );
            }
        }
        crate::mesh::start_dialer(mesh, state.clone(), settings.mesh_peers.clone());
    }

    let mut firewall = settings.firewall.clone();
    firewall.ports = if settings.firewall_ports.is_empty() {
        let mut ports = vec![PortRule::tcp(port)];
        if let Some(gateway) = gateway_bound {
            ports.push(PortRule::tcp(gateway));
        }
        if let Some(ui) = ui_bound {
            ports.push(PortRule::tcp(ui));
        }
        if let Some(tcp) = tcp_bound {
            ports.push(PortRule::tcp(tcp));
        }
        if let Some(dns) = dns_bound {
            ports.push(PortRule::udp(dns));
        }
        ports
    } else {
        settings
            .firewall_ports
            .iter()
            .copied()
            .map(PortRule::tcp)
            .collect()
    };
    if firewall.mode == FirewallMode::Native
        && firewall.allow.is_empty()
        && !firewall.allow_loopback
    {
        eprintln!("uyari: firewall native ve allow listesi bos - loopback disinda herkes engelli");
    }
    if let Err(error) = access::apply_iptables(&firewall) {
        eprintln!("firewall: {error}");
        std::process::exit(1);
    }
    match firewall.mode {
        FirewallMode::Off => tracing::warn!("firewall kapali"),
        FirewallMode::Native => tracing::info!(
            allow = ?firewall.allow.source_list(),
            loopback = firewall.allow_loopback,
            "firewall native"
        ),
        FirewallMode::Iptables => tracing::info!(
            chain = %firewall.chain,
            allow = ?firewall.allow.source_list(),
            ports = firewall.ports.len(),
            "firewall iptables"
        ),
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let router = app(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    tracing::info!(
        "ready: ws/poll on {port}, gateway on {}, ui on {}",
        gateway_bound
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string()),
        ui_bound
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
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
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
    access::cleanup_iptables(&firewall);
    println!("stopped");
    std::process::exit(0);
}
