//! Deterministic poll scheduling.
//!
//! Every agent owns a fixed phase inside the poll period, derived from its id,
//! so a large fleet spreads evenly across the interval instead of polling in
//! lockstep. The server makes the decision; the agent only follows `nextMs`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub section: u32,
    pub phase_ms: u64,
}

fn fnv1a(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

pub fn plan_for(agent_id: &str, interval_ms: u64, sections: u32) -> Plan {
    let interval_ms = interval_ms.max(1);
    let sections = sections.max(1);
    let width = (interval_ms / sections as u64).max(1);
    let h = fnv1a(agent_id.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let section = (h % sections as u64) as u32;
    let h2 = fnv1a(agent_id.as_bytes(), 0x8422_2325_cbf2_9ce4);
    Plan {
        section,
        phase_ms: section as u64 * width + h2 % width,
    }
}

pub fn next_ms(plan: Plan, now_ms: u64, interval_ms: u64, min_next_ms: u64) -> u64 {
    let interval_ms = interval_ms.max(1);
    let off = now_ms % interval_ms;
    let mut delta = (plan.phase_ms + interval_ms - off) % interval_ms;
    if delta < min_next_ms {
        delta = interval_ms;
    }
    delta.min(interval_ms)
}

pub fn jitter_ms(agent_id: &str, spread_ms: u64) -> i64 {
    if spread_ms == 0 {
        return 0;
    }
    let span = spread_ms * 2 + 1;
    (fnv1a(agent_id.as_bytes(), 0x9ce4_8422_2325_cbf2) % span) as i64 - spread_ms as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_thousand_agents_spread_across_sections() {
        let (interval_ms, sections) = (5_000u64, 5u32);
        let mut counts = [0usize; 5];
        for n in 0..10_000 {
            let plan = plan_for(&format!("agent-{n}"), interval_ms, sections);
            counts[plan.section as usize] += 1;
        }
        let min = *counts.iter().min().unwrap();
        let max = *counts.iter().max().unwrap();
        assert!(max - min <= 500, "uneven sections: {counts:?}");
    }

    #[test]
    fn phase_lands_inside_its_section() {
        let (interval_ms, sections) = (5_000u64, 5u32);
        let width = interval_ms / sections as u64;
        for n in 0..1_000 {
            let plan = plan_for(&format!("n{n}"), interval_ms, sections);
            assert!(plan.phase_ms >= plan.section as u64 * width);
            assert!(plan.phase_ms < (plan.section as u64 + 1) * width);
        }
    }

    #[test]
    fn next_is_in_range_and_wraps() {
        let plan = plan_for("a1", 5_000, 5);
        for now in (0..10_000u64).step_by(37) {
            let next = next_ms(plan, now, 5_000, 200);
            assert!((200..=5_000).contains(&next), "now={now} next={next}");
        }
        assert_eq!(next_ms(plan, plan.phase_ms, 5_000, 200), 5_000);
    }

    #[test]
    fn plan_is_stable_for_the_same_id() {
        assert_eq!(plan_for("a1", 5_000, 5), plan_for("a1", 5_000, 5));
    }

    #[test]
    fn jitter_stays_inside_the_spread() {
        for n in 0..1_000 {
            let j = jitter_ms(&format!("a{n}"), 250);
            assert!((-250..=250).contains(&j));
        }
    }
}
