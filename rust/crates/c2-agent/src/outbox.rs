//! Ordered, idempotent result reporting with retries.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

pub type SendFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
pub type SendFn = Arc<dyn Fn(String) -> SendFuture + Send + Sync>;

#[derive(Clone)]
pub struct Outbox {
    tx: mpsc::UnboundedSender<String>,
}

impl Outbox {
    pub fn spawn(send: SendFn, retry: Duration) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                loop {
                    match send(item.clone()).await {
                        Ok(()) => break,
                        Err(_) => tokio::time::sleep(retry).await,
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn enqueue(&self, payload: String) {
        let _ = self.tx.send(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
        for _ in 0..400 {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn failed_send_is_retried_until_it_succeeds() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let attempts = Arc::new(AtomicUsize::new(0));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let attempts_in = attempts.clone();
            let sent_in = sent.clone();
            let send: SendFn = Arc::new(move |payload| {
                let attempts = attempts_in.clone();
                let sent = sent_in.clone();
                Box::pin(async move {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt < 2 {
                        return Err("network".to_string());
                    }
                    sent.lock().unwrap().push(payload);
                    Ok(())
                })
            });
            let outbox = Outbox::spawn(send, Duration::from_millis(10));
            outbox.enqueue("{\"task\":1}".to_string());
            assert!(wait_for(|| sent.lock().unwrap().len() == 1));
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn items_keep_their_order_while_transport_is_down() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let down = Arc::new(AtomicUsize::new(1));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let down_in = down.clone();
            let sent_in = sent.clone();
            let send: SendFn = Arc::new(move |payload| {
                let down = down_in.clone();
                let sent = sent_in.clone();
                Box::pin(async move {
                    if down.load(Ordering::SeqCst) == 1 {
                        return Err("transport".to_string());
                    }
                    sent.lock().unwrap().push(payload);
                    Ok(())
                })
            });
            let outbox = Outbox::spawn(send, Duration::from_millis(10));
            outbox.enqueue("1".to_string());
            outbox.enqueue("2".to_string());
            tokio::time::sleep(Duration::from_millis(40)).await;
            down.store(0, Ordering::SeqCst);
            assert!(wait_for(|| sent.lock().unwrap().len() == 2));
            assert_eq!(
                *sent.lock().unwrap(),
                vec!["1".to_string(), "2".to_string()]
            );
        });
    }
}
