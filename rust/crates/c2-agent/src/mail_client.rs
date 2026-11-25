//! Mail transport client: sends frames to the server mailbox over SMTP and
//! polls its own mailbox over IMAP or POP3.

use std::sync::Arc;
use std::time::{Duration, Instant};

use c2_mail::MailConfig;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::{route_incoming, translate_outbound, Runtime};

const POLL_EVERY: Duration = Duration::from_secs(2);
const HELLO_EVERY: Duration = Duration::from_secs(15);

pub(crate) async fn run(
    rt: Arc<Runtime>,
    config: MailConfig,
    address: String,
    server_address: String,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    *rt.out.lock().expect("out mutex") = Some(tx.clone());

    {
        let rt = rt.clone();
        let config = config.clone();
        let address = address.clone();
        let server_address = server_address.clone();
        tokio::spawn(async move {
            let mut pending = Some(rt.hello.clone());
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
    loop {
        if last_hello.elapsed() >= HELLO_EVERY {
            let _ = tx.send(rt.hello.clone());
            last_hello = Instant::now();
        }
        if let Ok(values) = c2_mail::fetch_all(&config).await {
            for value in values {
                if std::env::var("C2_MAIL_DEBUG").is_ok() {
                    eprintln!(
                        "[agent-mail-in] {}",
                        value.get("type").cloned().unwrap_or_default()
                    );
                }
                route_incoming(&rt, &value);
            }
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}
