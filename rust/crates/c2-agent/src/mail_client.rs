//! Mail transport client: sends frames to the server mailbox over SMTP and
//! polls its own mailbox over IMAP or POP3.

use std::sync::Arc;
use std::time::{Duration, Instant};

use c2_mail::MailConfig;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::{hello_value, route_incoming, translate_outbound, Runtime};

const POLL_EVERY: Duration = Duration::from_secs(2);
const HELLO_EVERY: Duration = Duration::from_secs(15);

pub(crate) async fn run(
    rt: Arc<Runtime>,
    config: MailConfig,
    address: String,
    server_address: String,
) {
    rt.connected
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    *rt.out.lock().expect("out mutex") = Some(tx.clone());

    {
        let rt = rt.clone();
        let config = config.clone();
        let address = address.clone();
        let server_address = server_address.clone();
        tokio::spawn(async move {
            let mut pending = Some(hello_value(&rt));
            loop {
                let value = match pending.take() {
                    Some(value) => value,
                    None => match rx.recv().await {
                        Some(value) => value,
                        None => break,
                    },
                };
                let frame = translate_outbound(&rt.agent_id, &value);
                loop {
                    match c2_mail::send(&config, &address, &server_address, &frame).await {
                        Ok(()) => break,
                        Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                    }
                }
            }
        });
    }

    let mut last_hello = Instant::now();
    let mut misses: u32 = 0;
    loop {
        if last_hello.elapsed() >= HELLO_EVERY {
            let _ = tx.send(hello_value(&rt));
            last_hello = Instant::now();
        }
        if let Ok(values) = c2_mail::fetch_all(&config).await {
            misses = 0;
            rt.connected
                .store(true, std::sync::atomic::Ordering::SeqCst);
            for value in values {
                route_incoming(&rt, &value);
            }
        } else {
            misses += 1;
            if misses > 5 {
                rt.connected
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}
