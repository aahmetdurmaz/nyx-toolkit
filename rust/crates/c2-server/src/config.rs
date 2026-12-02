//! `c2.toml`: binds, the operator UI and the firewall.
//!
//! Every value here can also be given on the command line; the command line
//! wins. A missing file is not an error — the built-in defaults apply.

use std::path::Path;

use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "c2.toml";

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub server: Server,
    pub ui: Ui,
    pub mail: MailSection,
    pub firewall: FirewallSection,
    pub mesh: MeshSection,
    pub poll: PollSection,
    pub forward: ForwardSection,
}

/// Port forwarding. The listener's bind address is deliberately independent of
/// `[server] bind`: the C2 channel may be pinned to one interface while
/// forwards are opened on the outside. `[firewall]` is the security boundary.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardSection {
    /// Address forwarded listeners bind to (default: all interfaces).
    pub bind: String,
    /// How long a client waits for the agent's ws upgrade, in seconds.
    pub connect_wait_secs: u64,
}

impl Default for ForwardSection {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".to_string(),
            connect_wait_secs: 20,
        }
    }
}

/// Poll transport pacing. The server owns the fleet's rhythm: every poll reply
/// carries `nextMs`, and these values bound how that number is computed.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PollSection {
    /// How often a healthy agent polls.
    pub interval_secs: u64,
    /// Scheduling buckets inside one interval; agents are spread across them.
    pub sections: u32,
    /// Extra spread applied to drain replies so a bulk command is not a burst.
    pub jitter_ms: u64,
    /// Floor for two polls from the same agent.
    pub min_next_ms: u64,
    /// Fast turn while work is being drained.
    pub drain_ms: u64,
    /// Safety valve: above this many polls per second, replies stretch.
    pub max_rps: u32,
    /// How long a live WS attach may sit idle before dropping back to poll.
    pub attach_ttl_secs: u64,
    /// Absolute cap on one assemble session.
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

    /// Pull agents are silent only after several missed polls; the fixed 45 s
    /// floor keeps the old behaviour for tiny intervals.
    pub fn offline_after_ms(&self) -> u64 {
        self.interval_ms().saturating_mul(6).max(45_000)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MeshSection {
    /// This node's name in the mesh (default: hostname).
    pub node: String,
    /// Shared key. Empty disables the mesh.
    pub secret: String,
    /// TCP port for inbound links; 0 = ephemeral.
    pub listen_port: u16,
    /// Other nodes, `host:port`.
    pub peers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// Where agents reach ws/poll and the admin channel.
    pub bind: String,
    pub port: u16,
    /// Where agents reach the provisioning gateway.
    pub gateway_bind: String,
    /// `None` = http port + 1.
    pub gateway_port: Option<u16>,
    /// Where the DNS tunnel listens (UDP).
    pub dns_bind: String,
    pub dns_port: u16,
    pub default_transport: String,
    pub db: String,
    pub downloads_dir: String,
    pub log_file: String,
    /// redb file holding enrollment + session tokens (default: next to `db`).
    pub session_db: Option<String>,
    /// redb file holding `agent_id -> static public key` (default: next to `db`).
    pub identity_db: Option<String>,
    /// Server static Noise private key file (default: next to `db`).
    pub noise_key: Option<String>,
    /// Campaign id mixed into the handshake prologue.
    pub campaign: String,
    /// Lifetime of a session token, refreshed on every check-in.
    pub session_ttl_secs: u64,
    /// Lifetime of a freshly created enrollment token.
    pub enroll_ttl_secs: u64,
    /// Address agents should use to reach this server (default: detected).
    pub public_host: String,
    /// DNS tunnel suffix; change it per campaign so the names are not a
    /// fixed signature.
    pub dns_suffix: String,
    /// UDP port of the offline health beacon (0 = ephemeral).
    pub beacon_port: u16,
    /// Agent binary served from `/stage/<enrollment-token>` for fileless
    /// launches (empty disables staging).
    pub agent_binary: String,
    /// Agent/admin shared secret (`C2_TOKEN` also works).
    pub token: Option<String>,
    /// OpenSSH `authorized_keys` of admins (default `authorized_keys`).
    pub admin_keys: String,
    /// Pre-registered enrollment token, handy for the very first boot.
    pub enroll_token: Option<String>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".to_string(),
            port: 8080,
            gateway_bind: "0.0.0.0".to_string(),
            gateway_port: None,
            dns_bind: "0.0.0.0".to_string(),
            dns_port: 5353,
            default_transport: "poll".to_string(),
            db: "c2.db".to_string(),
            downloads_dir: "downloads".to_string(),
            log_file: "c2-server.log".to_string(),
            session_db: None,
            identity_db: None,
            noise_key: None,
            campaign: "default".to_string(),
            session_ttl_secs: 12 * 60 * 60,
            enroll_ttl_secs: 60 * 60,
            token: None,
            agent_binary: "c2-agent.exe".to_string(),
            public_host: String::new(),
            dns_suffix: c2_dns::DEFAULT_SUFFIX.to_string(),
            beacon_port: 0,
            admin_keys: "authorized_keys".to_string(),
            enroll_token: None,
        }
    }
}

/// Outbound mail transport. Every field also has a `--mail-*` flag.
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
    /// The operator surface. Loopback only unless this is opened on purpose;
    /// remote operators are expected to come through `ssh -L`.
    pub bind: String,
    /// `0` = http port + 2.
    pub port: u16,
    /// Extra peers allowed to reach the UI; empty = whatever the bind allows.
    pub allow: Vec<String>,
    /// Bearer token for the REST API and the web UI (also `--ui-token`).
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
    /// off | native | iptables
    pub mode: String,
    /// Peers allowed in: single addresses or CIDR blocks.
    pub allow: Vec<String>,
    /// Keep loopback reachable even when it is not in `allow`.
    pub allow_loopback: bool,
    /// Ports to protect in iptables mode; empty = every listener.
    pub ports: Vec<u16>,
    /// iptables chain name.
    pub chain: String,
}

impl Default for FirewallSection {
    fn default() -> Self {
        Self {
            mode: "off".to_string(),
            allow: Vec::new(),
            allow_loopback: true,
            ports: Vec::new(),
            chain: "C2_SERVER".to_string(),
        }
    }
}

impl FileConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.to_string())
    }
}

/// Reads the file if it exists; `Ok(None)` when it does not.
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
    fn offline_threshold_has_a_floor() {
        assert_eq!(PollSection::default().offline_after_ms(), 45_000);
    }

    #[test]
    fn default_transport_is_poll() {
        assert_eq!(Server::default().default_transport, "poll");
    }

    #[test]
    fn parses_a_forward_section() {
        let config = FileConfig::parse(
            "[forward]\nbind = \"127.0.0.1\"\nconnect_wait_secs = 5\n",
        )
        .expect("parse");
        assert_eq!(config.forward.bind, "127.0.0.1");
        assert_eq!(config.forward.connect_wait_secs, 5);

        let defaults = FileConfig::default();
        assert_eq!(defaults.forward.bind, "0.0.0.0");
        assert_eq!(defaults.forward.connect_wait_secs, 20);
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
