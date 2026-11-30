//! Offline health ping.
//!
//! When the agent has no working channel it still has to prove it is alive,
//! and nothing more. Every `interval` (periodic mode) or at a random moment
//! (stealth mode) it sends one tiny UDP datagram: magic, opaque label, one
//! sealed timestamp. No task, no result, no identity in the clear.

use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::Runtime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub server: String,
    pub label: String,
    pub key: [u8; 32],
    pub mode: String,
    pub interval: Duration,
}

impl Settings {
    pub fn stealth(&self) -> bool {
        self.mode.eq_ignore_ascii_case("stealth")
    }

    /// Periodic mode is exact; stealth mode picks uniformly between
    /// `interval` and four times that, so no rhythm is measurable.
    pub fn next_delay(&self) -> Duration {
        let base = self.interval.as_millis().max(1) as u64;
        if self.stealth() {
            let jitter = rand::random::<u64>() % (base * 3).max(1);
            Duration::from_millis(base + jitter)
        } else {
            self.interval
        }
    }
}

pub(crate) async fn run(rt: Arc<Runtime>) {
    loop {
        // Every beacon picks one of the mesh nodes, so no single server sees
        // a rhythm and the traffic is split across the fleet.
        let settings = {
            let guard = rt.beacons.lock().expect("beacon settings");
            if guard.is_empty() {
                None
            } else {
                let index = (rand::random::<u32>() as usize) % guard.len();
                Some(guard[index].clone())
            }
        };
        let Some(settings) = settings else {
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        };
        tokio::time::sleep(settings.next_delay()).await;
        // A live transport is already proof of life; stay quiet then.
        if rt.connected.load(std::sync::atomic::Ordering::SeqCst) {
            continue;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_millis() as u64)
            .unwrap_or(0);
        let packet = crate::beacon::packet(&settings.label, &settings.key, now);
        // A fresh source port every time: no stable 5-tuple to correlate.
        match UdpSocket::bind("0.0.0.0:0").await {
            Ok(socket) => match socket.send_to(&packet, settings.server.as_str()).await {
                Ok(_) => tracing::debug!(
                    server = %settings.server,
                    mode = %settings.mode,
                    bytes = packet.len(),
                    "beacon sent"
                ),
                Err(error) => tracing::debug!(error = %error, "beacon send failed"),
            },
            Err(error) => tracing::debug!(error = %error, "beacon socket failed"),
        }
    }
}

pub use c2_protocol::beacon::packet;

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(mode: &str, secs: u64) -> Settings {
        Settings {
            server: "127.0.0.1:1".to_string(),
            label: "0000000000000000".to_string(),
            key: [1u8; 32],
            mode: mode.to_string(),
            interval: Duration::from_secs(secs),
        }
    }

    #[test]
    fn periodic_is_exact_and_stealth_is_not() {
        let periodic = settings("periodic", 60);
        for _ in 0..20 {
            assert_eq!(periodic.next_delay(), Duration::from_secs(60));
        }
        let stealth = settings("stealth", 60);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..40 {
            let delay = stealth.next_delay();
            assert!(delay >= Duration::from_secs(60));
            assert!(delay <= Duration::from_secs(240));
            seen.insert(delay.as_millis());
        }
        assert!(seen.len() > 1, "stealth must not be periodic");
    }

    #[test]
    fn packet_is_small_and_sealed() {
        let key = [3u8; 32];
        let packet = packet("0123456789abcdef", &key, 42);
        assert!(packet.len() >= c2_protocol::beacon::MIN);
        assert!(packet.len() <= c2_protocol::beacon::MAX);
        assert_eq!(
            c2_protocol::beacon::open(&key, &packet),
            Some(("0123456789abcdef".to_string(), 42))
        );
    }
}
