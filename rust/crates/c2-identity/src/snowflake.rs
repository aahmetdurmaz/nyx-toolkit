//! Time-ordered 64-bit ids.

use std::time::Duration;

use crate::session::now_ms;

/// Time-ordered 64-bit ids: 41 bits of milliseconds, 10 bits of node, 12 bits
/// of sequence. The node is random per process.
pub struct Snowflake {
    node: u64,
    last_ms: u64,
    seq: u64,
}

/// 2024-01-01T00:00:00Z.
const SNOWFLAKE_EPOCH: u64 = 1_704_067_200_000;

impl Snowflake {
    pub fn new() -> Self {
        let mut node_bytes = [0u8; 2];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut node_bytes);
        Self {
            node: u64::from(u16::from_le_bytes(node_bytes)) & 0x3FF,
            last_ms: 0,
            seq: 0,
        }
    }

    pub fn next_id(&mut self) -> u64 {
        let mut now = now_ms().max(SNOWFLAKE_EPOCH);
        if now == self.last_ms {
            self.seq = (self.seq + 1) & 0xFFF;
            if self.seq == 0 {
                while now <= self.last_ms {
                    std::thread::sleep(Duration::from_millis(1));
                    now = now_ms().max(SNOWFLAKE_EPOCH);
                }
            }
        } else {
            self.seq = 0;
        }
        self.last_ms = now;
        ((now - SNOWFLAKE_EPOCH) << 22) | (self.node << 12) | self.seq
    }
}

impl Default for Snowflake {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::compose_agent_id;

    #[test]
    fn ids_are_monotonic_and_sized() {
        let mut snowflake = Snowflake::new();
        let first = snowflake.next_id();
        let second = snowflake.next_id();
        assert!(second > first);
        assert!(first > 0);
        assert!(first < (1u64 << 63), "fits in a signed 64-bit column");
    }

    #[test]
    fn compose_is_id_safe() {
        let id = compose_agent_id("host name", "AB:CD:EF", 0x42);
        assert_eq!(id, "host-name-AB-CD-EF-0000000000000042");
    }
}
