//! Fleet-scale poll load generator.
//!
//! Simulates `--agents` poll-only agents against a real server using the
//! fleet-wide bearer, follows `nextMs` exactly like the real agent, and prints
//! the per-second request distribution plus latency percentiles. Run it next
//! to a server to check that the scheduler spreads a large fleet instead of
//! bursting every interval.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use serde_json::json;
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(
    name = "c2-loadtool",
    about = "Poll load generator for fleet-scale checks"
)]
struct Args {
    /// Server base URL, e.g. http://127.0.0.1:8080
    #[arg(long)]
    url: String,
    /// Fleet-wide bearer token (`c2-server --token`).
    #[arg(long)]
    token: String,
    /// Number of simulated agents.
    #[arg(long, default_value_t = 2_000)]
    agents: usize,
    /// How long to run.
    #[arg(long, default_value_t = 15)]
    seconds: u64,
    /// `on` sends the hello body on the first poll and follows nextMs;
    /// `off` mimics an older agent: bodyless GETs that ignore nextMs.
    #[arg(long, default_value = "on")]
    hello: String,
    /// Seconds ignored when judging the spread (first-contact registration
    /// and the staggered start make the opening seconds noisy).
    #[arg(long, default_value_t = 10)]
    warmup: u64,
}

struct Samples {
    /// (seconds since start, latency micros)
    events: Vec<(u64, u64)>,
    /// Replies that carried no nextMs.
    without_next: u64,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let hello_on = !matches!(args.hello.as_str(), "off" | "no" | "false" | "0");
    let base = args.url.trim_end_matches('/').to_string();
    let client = reqwest::Client::builder()
        // Real agents hold one keep-alive connection each; without a big idle
        // pool the generator would pay a TCP handshake per poll.
        .pool_max_idle_per_host(args.agents.max(64))
        .pool_idle_timeout(Duration::from_secs(120))
        .build()
        .expect("client");

    let start = Instant::now();
    let seconds = args.seconds.max(1) as usize;
    let per_second: Arc<Vec<AtomicU64>> =
        Arc::new((0..=seconds).map(|_| AtomicU64::new(0)).collect());
    let missing = Arc::new(AtomicU64::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<Samples>();

    // Spread the very first wave; without this every simulated agent would
    // hit the server in the same millisecond before the scheduler has a say.
    let stagger_ms = 5_000 / args.agents.max(1) as u64;
    for n in 0..args.agents {
        let client = client.clone();
        let base = base.clone();
        let token = args.token.clone();
        let id = format!("sim-{n}");
        let per_second = per_second.clone();
        let missing = missing.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(stagger_ms * n as u64)).await;
            let mut events: Vec<(u64, u64)> = Vec::new();
            let mut without_next = 0u64;
            let mut first = hello_on;
            while start.elapsed() < Duration::from_secs(seconds as u64) {
                let url = format!("{base}/poll?agent={id}");
                let request = if first {
                    client
                        .post(url)
                        .json(&json!({ "host": "sim", "user": "sim", "os": "sim", "tags": [] }))
                } else {
                    client.get(url)
                }
                .header("X-C2-Agent", id.as_str())
                .bearer_auth(&token);
                let sent = Instant::now();
                first = false;
                let response = request.send().await;
                let elapsed = start.elapsed().as_secs() as usize;
                let bucket = elapsed.min(seconds);
                per_second[bucket].fetch_add(1, Ordering::Relaxed);
                let next_ms = match response {
                    Ok(response) => match response.json::<serde_json::Value>().await {
                        Ok(value) => {
                            let micros = sent.elapsed().as_micros() as u64;
                            events.push((elapsed as u64, micros));
                            let next = value.get("nextMs").and_then(|v| v.as_u64());
                            if next.is_none() {
                                without_next += 1;
                                missing.fetch_add(1, Ordering::Relaxed);
                            }
                            next
                        }
                        Err(_) => None,
                    },
                    Err(_) => None,
                };
                // `off` mode ignores the hint on purpose: it reproduces the
                // old agent that re-polls immediately and must be held back
                // by the server.
                let delay = match next_ms {
                    Some(next) if hello_on => Duration::from_millis(next.max(50)),
                    _ => Duration::ZERO,
                };
                tokio::time::sleep(delay).await;
            }
            let _ = tx.send(Samples {
                events,
                without_next,
            });
        });
    }
    drop(tx);

    let mut all: Vec<(u64, u64)> = Vec::new();
    let mut without_next = 0u64;
    while let Some(samples) = rx.recv().await {
        all.extend(samples.events);
        without_next += samples.without_next;
        if all.len().is_multiple_of(20_000) {
            eprintln!("collected {} polls...", all.len());
        }
    }

    let counts: Vec<u64> = per_second
        .iter()
        .map(|v| v.load(Ordering::Relaxed))
        .collect();
    println!("\nrequests per second:");
    for (second, count) in counts.iter().enumerate() {
        if second >= seconds {
            break;
        }
        println!("  {second:>3}s  {count:>8}");
    }
    let steady: Vec<u64> = counts
        .iter()
        .enumerate()
        .filter(|(second, count)| {
            (*second as u64) >= args.warmup && *second < seconds && **count > 0
        })
        .map(|(_, count)| *count)
        .collect();
    let total: u64 = counts.iter().sum();
    let expected = (args.agents as f64 * (seconds as f64) / 5.0).round() as u64;
    println!(
        "\ntotal {total} polls in {seconds}s (expected ~{expected} at a 5 s interval), {} without nextMs",
        without_next
    );
    if steady.len() >= 2 {
        let max = *steady.iter().max().unwrap();
        let min = *steady.iter().min().unwrap();
        let ratio = max as f64 / min.max(1) as f64;
        println!(
            "steady seconds (warmup {} s excluded): min {min}, max {max}, max/min {ratio:.2}{}",
            args.warmup,
            if ratio <= 1.5 {
                " (spread OK)"
            } else {
                " (bursty)"
            }
        );
    }
    all.sort_by_key(|(_, micros)| *micros);
    if !all.is_empty() {
        let p50 = all[all.len() / 2].1;
        let p99 = all[(all.len() * 99 / 100).min(all.len() - 1)].1;
        println!(
            "latency: p50 {:.1} ms, p99 {:.1} ms",
            p50 as f64 / 1000.0,
            p99 as f64 / 1000.0
        );
    }
    if !hello_on {
        println!("mode: hello off (nextMs ignored) — the server should have held bursts back");
    }
}
