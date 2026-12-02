//! Who may reach the server, and where the operator surface listens.
//!
//! Two independent layers:
//!
//! * the **operator surface** (`/api`, the web UI) has its own bind address
//!   and its own allow list; it defaults to loopback so the only way in is an
//!   SSH port forward from the machine itself;
//! * the **network firewall** for every listener, configured as a list of
//!   allowed peers and enforced either in-process (`native`) or by inserting
//!   iptables rules when the server starts (`iptables`).

use std::net::{IpAddr, SocketAddr};
use std::process::Command;

/// An IP address or a CIDR block (`10.0.0.0/8`, `127.0.0.1`, `::1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr_text
            .parse()
            .map_err(|_| format!("gecersiz ip: {text}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            Some(prefix) => prefix
                .parse::<u8>()
                .map_err(|_| format!("gecersiz prefix: {text}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("gecersiz prefix: {text}"));
        }
        // `::ffff:127.0.0.1` is just 127.0.0.1 written the long way.
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
                _ => (addr, prefix),
            },
            _ => (addr, prefix),
        };
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(formatter, "{}", self.addr)
        } else {
            write!(formatter, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// `::ffff:127.0.0.1` and `127.0.0.1` are the same peer.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    canonical(ip).is_loopback()
}

/// A parsed allow list. An empty list means "no restriction".
#[derive(Debug, Clone, Default)]
pub struct Rules {
    nets: Vec<IpNet>,
}

impl Rules {
    pub fn parse<S: AsRef<str>>(items: &[S]) -> Result<Self, String> {
        let nets = items
            .iter()
            .map(|item| item.as_ref().trim())
            .filter(|item| !item.is_empty())
            .map(IpNet::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.nets.is_empty() || self.nets.iter().any(|net| net.contains(ip))
    }

    /// Everything this list covers, in the form iptables understands.
    pub fn source_list(&self) -> Vec<String> {
        self.nets.iter().map(IpNet::to_string).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallMode {
    Off,
    /// Enforced by the server itself on every listener.
    Native,
    /// Enforced by iptables rules inserted at startup.
    Iptables,
}

impl FirewallMode {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "native" | "app" | "userspace" => Ok(Self::Native),
            "iptables" | "kernel" => Ok(Self::Iptables),
            other => Err(format!(
                "gecersiz firewall modu: {other} (off, native, iptables)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Native => "native",
            Self::Iptables => "iptables",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRule {
    pub proto: Proto,
    pub port: u16,
}

impl PortRule {
    pub fn tcp(port: u16) -> Self {
        Self {
            proto: Proto::Tcp,
            port,
        }
    }

    pub fn udp(port: u16) -> Self {
        Self {
            proto: Proto::Udp,
            port,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Firewall {
    pub mode: FirewallMode,
    pub allow: Rules,
    pub allow_loopback: bool,
    pub ports: Vec<PortRule>,
    /// iptables chain name.
    pub chain: String,
}

impl Default for Firewall {
    fn default() -> Self {
        Self {
            mode: FirewallMode::Off,
            allow: Rules::default(),
            allow_loopback: true,
            ports: Vec::new(),
            chain: "C2_SERVER".to_string(),
        }
    }
}

impl Firewall {
    /// Applied to a peer address by the in-process listeners.
    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.mode != FirewallMode::Native {
            return true;
        }
        if self.allow_loopback && is_loopback(ip) {
            return true;
        }
        !self.allow.is_empty() && self.allow.allows(ip)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    /// Peers allowed to reach the REST API and the web UI.
    pub ui: Rules,
    pub firewall: Firewall,
}

impl AccessPolicy {
    pub fn ui_allows(&self, ip: IpAddr) -> bool {
        self.firewall.allows(ip) && self.ui.allows(ip)
    }

    pub fn network_allows(&self, ip: IpAddr) -> bool {
        self.firewall.allows(ip)
    }

    pub fn network_allows_addr(&self, addr: SocketAddr) -> bool {
        self.network_allows(addr.ip())
    }
}

/// Programs the kernel firewall. No-op unless the mode is `iptables`.
pub fn apply_iptables(firewall: &Firewall) -> Result<(), String> {
    if firewall.mode != FirewallMode::Iptables {
        return Ok(());
    }
    if firewall.ports.is_empty() {
        return Err("iptables: korunacak port yok".to_string());
    }
    // Create (or reuse) the chain and rebuild it from the config.
    let _ = iptables(&["-N", &firewall.chain]);
    iptables(&["-F", &firewall.chain])?;
    if firewall.allow_loopback {
        iptables(&["-A", &firewall.chain, "-i", "lo", "-j", "ACCEPT"])?;
    }
    for source in firewall.allow.source_list() {
        iptables(&["-A", &firewall.chain, "-s", &source, "-j", "ACCEPT"])?;
    }
    iptables(&["-A", &firewall.chain, "-j", "DROP"])?;
    for rule in &firewall.ports {
        let port = rule.port.to_string();
        let spec = [
            "-p",
            rule.proto.as_str(),
            "--dport",
            &port,
            "-j",
            &firewall.chain,
        ];
        let present = Command::new("iptables")
            .args(["-w", "5", "-C", "INPUT"])
            .args(spec)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if !present {
            let mut args = vec!["-w".to_string(), "-I".to_string(), "INPUT".to_string()];
            args.extend(spec.iter().map(|value| value.to_string()));
            iptables_owned(&args)?;
        }
    }
    Ok(())
}

/// Removes the jump rules and the chain again (best effort).
pub fn cleanup_iptables(firewall: &Firewall) {
    if firewall.mode != FirewallMode::Iptables {
        return;
    }
    for rule in &firewall.ports {
        let port = rule.port.to_string();
        let _ = Command::new("iptables")
            .args(["-w", "5", "-D", "INPUT", "-p", rule.proto.as_str()])
            .args(["--dport", &port, "-j", &firewall.chain])
            .output();
    }
    let _ = iptables(&["-F", &firewall.chain]);
    let _ = iptables(&["-X", &firewall.chain]);
}

/// The `INPUT` jump rule that sends a forwarded port into the firewall chain.
pub fn port_jump_args(proto: Proto, port: u16, chain: &str) -> Vec<String> {
    vec![
        "-p".into(),
        proto.as_str().into(),
        "--dport".into(),
        port.to_string(),
        "-j".into(),
        chain.to_string(),
    ]
}

/// Adds an `INPUT` jump for a forwarded port. Idempotent, and a no-op unless
/// the firewall is in `iptables` mode. The server-wide config `ports` list is
/// left alone: this rule lives only as long as the forward does.
pub fn open_port(firewall: &Firewall, proto: Proto, port: u16) -> Result<(), String> {
    if firewall.mode != FirewallMode::Iptables {
        return Ok(());
    }
    let jump = port_jump_args(proto, port, &firewall.chain);
    let present = Command::new("iptables")
        .args(["-w", "5", "-C", "INPUT"])
        .args(&jump)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if present {
        return Ok(());
    }
    let mut args = vec!["-I".to_string(), "INPUT".to_string()];
    args.extend(jump);
    iptables_owned(&args)
}

/// Removes the `INPUT` jump for a forwarded port (best effort).
pub fn close_port(firewall: &Firewall, proto: Proto, port: u16) {
    if firewall.mode != FirewallMode::Iptables {
        return;
    }
    let mut args = vec!["-D".to_string(), "INPUT".to_string()];
    args.extend(port_jump_args(proto, port, &firewall.chain));
    let _ = iptables_owned(&args);
}

fn iptables(args: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|value| value.to_string()).collect();
    iptables_owned(&owned)
}

fn iptables_owned(args: &[String]) -> Result<(), String> {
    let output = Command::new("iptables")
        .arg("-w")
        .arg("5")
        .args(args)
        .output()
        .map_err(|error| format!("iptables calistirilamadi: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(format!("iptables {}: {reason}", args.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).expect("net")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn cidr_matching() {
        assert!(net("10.0.0.0/8").contains(ip("10.1.2.3")));
        assert!(!net("10.0.0.0/8").contains(ip("11.0.0.0")));
        assert!(net("192.168.10.0/24").contains(ip("192.168.10.105")));
        assert!(!net("192.168.10.0/24").contains(ip("192.168.11.1")));
        assert!(net("127.0.0.1").contains(ip("127.0.0.1")));
        assert!(net("::1").contains(ip("::1")));
        assert!(net("::ffff:127.0.0.1").contains(ip("127.0.0.1")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(!net("0.0.0.0/0").contains(ip("::1")));
        assert!(IpNet::parse("10.0.0.0/33").is_err());
        assert!(IpNet::parse("nope").is_err());
    }

    #[test]
    fn empty_rules_allow_everything() {
        let rules = Rules::parse::<&str>(&[]).expect("rules");
        assert!(rules.is_empty());
        assert!(rules.allows(ip("203.0.113.9")));
    }

    #[test]
    fn firewall_native_blocks_unknown_peers() {
        let firewall = Firewall {
            mode: FirewallMode::Native,
            allow: Rules::parse(&["192.168.10.0/24"]).expect("rules"),
            allow_loopback: true,
            ..Firewall::default()
        };
        assert!(firewall.allows(ip("127.0.0.1")));
        assert!(firewall.allows(ip("192.168.10.105")));
        assert!(!firewall.allows(ip("192.168.11.105")));

        let strict = Firewall {
            allow_loopback: false,
            ..firewall.clone()
        };
        assert!(!strict.allows(ip("127.0.0.1")));
    }

    #[test]
    fn firewall_off_allows_everything() {
        let firewall = Firewall::default();
        assert_eq!(firewall.mode, FirewallMode::Off);
        assert!(firewall.allows(ip("203.0.113.9")));
    }

    #[test]
    fn mode_names() {
        assert_eq!(FirewallMode::parse("NATIVE").unwrap(), FirewallMode::Native);
        assert_eq!(
            FirewallMode::parse("iptables").unwrap(),
            FirewallMode::Iptables
        );
        assert!(FirewallMode::parse("bogus").is_err());
    }

    #[test]
    fn port_jump_args_builds_the_input_rule() {
        assert_eq!(
            port_jump_args(Proto::Tcp, 3389, "C2_SERVER"),
            vec!["-p", "tcp", "--dport", "3389", "-j", "C2_SERVER"]
        );
    }

    #[test]
    fn dynamic_port_rules_are_noops_outside_iptables() {
        for mode in [FirewallMode::Off, FirewallMode::Native] {
            let firewall = Firewall {
                mode,
                ..Firewall::default()
            };
            assert!(open_port(&firewall, Proto::Tcp, 3389).is_ok());
            close_port(&firewall, Proto::Tcp, 3389); // panik yok
        }
    }
}
