//! How a poll reply's `nextMs` is shaped by the server.

use crate::config::PollSection;

/// Combines the agent's schedule with the server's current load. A reply that
/// carried work drains quickly (still spread by the agent's own jitter), and a
/// server over its rps budget stretches every reply so the fleet backs off.
pub fn reply_next(
    schedule: u64,
    had_work: bool,
    agent_id: &str,
    settings: &PollSection,
    rps: u32,
) -> u64 {
    let mut next = schedule;
    if had_work {
        let jitter = c2_registry::poll::jitter_ms(agent_id, settings.jitter_ms);
        let drain = settings.drain_ms as i64 + jitter;
        next = next.min(drain.max(settings.min_next_ms as i64) as u64);
    }
    if rps > settings.max_rps {
        next = (next * 4).min(settings.interval_ms() * 4);
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PollSection;

    #[test]
    fn work_pending_drains_within_drain_window() {
        let settings = PollSection::default();
        let next = reply_next(4_800, true, "a1", &settings, 10);
        assert!((500..=1_000).contains(&next), "next={next}");
    }

    #[test]
    fn idle_agents_keep_their_schedule() {
        let settings = PollSection::default();
        assert_eq!(reply_next(4_800, false, "a1", &settings, 10), 4_800);
    }

    #[test]
    fn overload_stretches_but_caps_at_four_intervals() {
        let settings = PollSection::default();
        let next = reply_next(4_000, false, "a1", &settings, 9_999);
        assert_eq!(next, 16_000);
    }
}
