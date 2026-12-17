
use std::path::Path;

use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "nyx.toml";

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub server: Server,
    pub ui: Ui,
    pub mail: MailSection,
    pub firewall: FirewallSection,
    pub mesh: MeshSection,
    pub poll: PollSection,
    pub transfer: TransferSection,
}

/// Where `copy` playbook tasks push their file. Both backends can be on at
/// once: `sftp` needs no extra config and covers agentless (device)
/// targets directly over the existing SSH connection; `s3` (any
/// S3-compatible bucket — SeaweedFS, MinIO, AWS S3, ...) is the only one
/// that reaches agent targets too, since the agent then just downloads the
/// file itself with a plain HTTP GET (no new agent code, no SDK on its
/// side). A device prefers `sftp` when both are configured.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransferSection {
    pub sftp: bool,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_region: String,
    pub s3_presign_ttl_secs: u64,
    /// SeaweedFS and most self-hosted S3 gateways want path-style URLs
    /// (`endpoint/bucket/key`) rather than AWS's virtual-hosted style
    /// (`bucket.endpoint/key`).
    pub s3_path_style: bool,
}

impl Default for TransferSection {
    fn default() -> Self {
        Self {
            sftp: true,
            s3_endpoint: None,
            s3_bucket: None,
            s3_access_key: None,
            s3_secret_key: None,
            s3_region: "us-east-1".to_string(),
            s3_presign_ttl_secs: 300,
            s3_path_style: true,
        }
    }
}

impl TransferSection {
    /// `Some` only once every field S3 needs is actually filled in.
    pub fn s3_config(&self) -> Option<S3Config> {
        Some(S3Config {
            endpoint: self.s3_endpoint.clone()?,
            bucket: self.s3_bucket.clone()?,
            access_key: self.s3_access_key.clone()?,
            secret_key: self.s3_secret_key.clone()?,
            region: self.s3_region.clone(),
            presign_ttl_secs: self.s3_presign_ttl_secs.max(30),
            path_style: self.s3_path_style,
        })
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub presign_ttl_secs: u64,
    pub path_style: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PollSection {
    pub interval_secs: u64,
    pub sections: u32,
    pub jitter_ms: u64,
    pub min_next_ms: u64,
    pub drain_ms: u64,
    pub max_rps: u32,
    pub attach_ttl_secs: u64,
    pub attach_max_secs: u64,
}

impl Default for PollSection {
    fn default() -> Self {
        Self {
            interval_secs: 5,
            sections: 5,
            jitter_ms: 250,
            min_next_ms: 200,
            drain_ms: 750,
            max_rps: 5_000,
            attach_ttl_secs: 300,
            attach_max_secs: 7_200,
        }
    }
}

impl PollSection {
    pub fn interval_ms(&self) -> u64 {
        self.interval_secs.max(1) * 1_000
    }

    pub fn offline_after_ms(&self) -> u64 {
        self.interval_ms().saturating_mul(6).max(45_000)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MeshSection {
    pub node: String,
    pub secret: String,
    pub listen_port: u16,
    pub peers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub bind: String,
    pub port: u16,
    pub admin_bind: String,
    pub admin_port: u16,
    pub tcp_port: Option<u16>,
    pub tcp_only: bool,
    pub gateway_bind: String,
    pub gateway_port: Option<u16>,
    pub dns_bind: String,
    pub dns_port: u16,
    pub default_transport: String,
    pub db: String,
    pub downloads_dir: String,
    pub log_file: String,
    pub session_db: Option<String>,
    pub identity_db: Option<String>,
    pub noise_key: Option<String>,
    pub campaign: String,
    pub session_ttl_secs: u64,
    pub enroll_ttl_secs: u64,
    pub public_host: String,
    pub dns_suffix: String,
    pub beacon_port: u16,
    pub agent_binary: String,
    pub token: Option<String>,
    pub admin_keys: String,
    pub enroll_token: Option<String>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".to_string(),
            port: 8080,
            admin_bind: "127.0.0.1".to_string(),
            admin_port: 0,
            tcp_port: None,
            tcp_only: false,
            gateway_bind: "0.0.0.0".to_string(),
            gateway_port: None,
            dns_bind: "0.0.0.0".to_string(),
            dns_port: 5353,
            // tcp (carrying the NYX binary protocol) is the preferred
            // default for a fresh install; `build_config` quietly falls
            // back to poll on its own if tcp_port is never configured, so
            // this is safe even when the admin never sets one.
            default_transport: "tcp".to_string(),
            db: "nyx.db".to_string(),
            downloads_dir: "downloads".to_string(),
            log_file: "nyx-server.log".to_string(),
            session_db: None,
            identity_db: None,
            noise_key: None,
            campaign: "default".to_string(),
            session_ttl_secs: 12 * 60 * 60,
            enroll_ttl_secs: 60 * 60,
            token: None,
            agent_binary: "nyx-agent.exe".to_string(),
            public_host: String::new(),
            dns_suffix: nyx_dns::DEFAULT_SUFFIX.to_string(),
            beacon_port: 0,
            admin_keys: "authorized_keys".to_string(),
            enroll_token: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MailSection {
    pub smtp: Option<String>,
    pub read: Option<String>,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub address: Option<String>,
    pub agent_imap: Option<String>,
    pub agent_pop: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ui {
    pub bind: String,
    pub port: u16,
    pub allow: Vec<String>,
    pub token: Option<String>,
}

impl Default for Ui {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_string(),
            port: 0,
            allow: Vec::new(),
            token: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallSection {
    pub mode: String,
    pub allow: Vec<String>,
    pub allow_loopback: bool,
    pub ports: Vec<u16>,
    pub chain: String,
}

impl Default for FirewallSection {
    fn default() -> Self {
        Self {
            mode: "off".to_string(),
            allow: Vec::new(),
            allow_loopback: true,
            ports: Vec::new(),
            chain: "NYX_SERVER".to_string(),
        }
    }
}

impl FileConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.to_string())
    }
}

pub fn load(path: &Path) -> Result<Option<FileConfig>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => FileConfig::parse(&text)
            .map(Some)
            .map_err(|error| format!("{}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_section_fills_missing_values() {
        let config = FileConfig::parse("[poll]\ninterval_secs = 10\n").expect("parse");
        assert_eq!(config.poll.interval_secs, 10);
        assert_eq!(config.poll.sections, 5);
        assert_eq!(config.poll.interval_ms(), 10_000);
        assert_eq!(config.poll.offline_after_ms(), 60_000);
    }

    #[test]
    fn transfer_defaults_to_sftp_only() {
        let transfer = TransferSection::default();
        assert!(transfer.sftp);
        assert!(transfer.s3_config().is_none());
    }

    #[test]
    fn transfer_s3_config_needs_every_field() {
        let config = FileConfig::parse(
            r#"
            [transfer]
            s3_endpoint = "http://seaweedfs.local:8333"
            s3_bucket = "nyx-transfer"
            s3_access_key = "key"
            "#,
        )
        .expect("parse");
        // secret_key missing: still not configured.
        assert!(config.transfer.s3_config().is_none());
    }

    #[test]
    fn transfer_s3_config_present_once_fully_set() {
        let config = FileConfig::parse(
            r#"
            [transfer]
            s3_endpoint = "http://seaweedfs.local:8333"
            s3_bucket = "nyx-transfer"
            s3_access_key = "key"
            s3_secret_key = "secret"
            "#,
        )
        .expect("parse");
        let s3 = config.transfer.s3_config().expect("s3 configured");
        assert_eq!(s3.region, "us-east-1");
        assert_eq!(s3.presign_ttl_secs, 300);
        assert!(s3.path_style);
    }

    #[test]
    fn offline_threshold_has_a_floor() {
        assert_eq!(PollSection::default().offline_after_ms(), 45_000);
    }

    #[test]
    fn default_transport_is_tcp() {
        assert_eq!(Server::default().default_transport, "tcp");
    }

    #[test]
    fn defaults_keep_the_ui_on_loopback() {
        let config = FileConfig::default();
        assert_eq!(config.ui.bind, "127.0.0.1");
        assert_eq!(config.server.bind, "0.0.0.0");
        assert_eq!(config.firewall.mode, "off");
        assert!(config.firewall.allow_loopback);
    }

    #[test]
    fn parses_a_full_file() {
        let config = FileConfig::parse(
            r#"
            [server]
            bind = "0.0.0.0"
            port = 9000
            gateway_port = 9001

            [ui]
            bind = "127.0.0.1"
            port = 9002
            allow = ["127.0.0.1", "::1"]

            [firewall]
            mode = "native"
            allow = ["10.0.0.0/8", "192.168.10.0/24"]
            allow_loopback = false
            "#,
        )
        .expect("parse");
        assert_eq!(config.server.port, 9000);
        assert_eq!(config.ui.port, 9002);
        assert_eq!(config.firewall.mode, "native");
        assert_eq!(config.firewall.allow.len(), 2);
        assert!(!config.firewall.allow_loopback);
    }

    #[test]
    fn parses_a_mail_section() {
        let config = FileConfig::parse(
            "[mail]
smtp = \"127.0.0.1:25\"
read = \"imap://127.0.0.1:143\"
",
        )
        .expect("parse");
        assert_eq!(config.mail.smtp.as_deref(), Some("127.0.0.1:25"));
        assert_eq!(config.mail.read.as_deref(), Some("imap://127.0.0.1:143"));
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(FileConfig::parse("[ui]\nexpose = true\n").is_err());
    }
}
