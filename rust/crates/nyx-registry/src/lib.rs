
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, Notify};

pub mod poll;

pub const OFFLINE_MS: u64 = 45_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Unknown,
    Ws,
    Tcp,
    Poll,
    Dns,
    Mail,
}

impl Transport {
    pub fn parse(name: &str) -> Transport {
        let lower = name.trim().to_ascii_lowercase();
        if lower.starts_with("mail") || lower == "imap" || lower == "pop" || lower == "pop3" {
            Transport::Mail
        } else {
            match lower.as_str() {
                "ws" | "websocket" => Transport::Ws,
                "tcp" | "raw-tcp" => Transport::Tcp,
                "poll" | "http" | "pull" | "http-poll" => Transport::Poll,
                "dns" | "udp" => Transport::Dns,
                _ => Transport::Unknown,
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Unknown => "unknown",
            Transport::Ws => "ws",
            Transport::Tcp => "tcp",
            Transport::Poll => "poll",
            Transport::Dns => "dns",
            Transport::Mail => "mail",
        }
    }
}

/// Connectivity state of an agentless device, as last checked by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Unknown,
    Connectable,
    Unreachable,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceStatus::Unknown => "unknown",
            DeviceStatus::Connectable => "connectable",
            DeviceStatus::Unreachable => "unreachable",
        }
    }
}

/// A host the server reaches without a nyx-agent installed on it (SSH today).
/// Lives alongside `Agent` in the fleet: the UI and the playbook engine
/// address both kinds by id and tag.
#[derive(Debug, Clone)]
pub struct Device {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub method: String,
    pub tags: Vec<String>,
    pub status: DeviceStatus,
    pub last_error: Option<String>,
    pub last_checked: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Queued,
    Running,
    Done,
    Error,
    Timeout,
    Unknown,
}

impl TaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskState::Queued => "queued",
            TaskState::Running => "running",
            TaskState::Done => "done",
            TaskState::Error => "error",
            TaskState::Timeout => "timeout",
            TaskState::Unknown => "unknown",
        }
    }

    pub fn parse(text: &str) -> Option<TaskState> {
        Some(match text {
            "queued" => TaskState::Queued,
            "running" => TaskState::Running,
            "done" => TaskState::Done,
            "error" => TaskState::Error,
            "timeout" => TaskState::Timeout,
            "unknown" => TaskState::Unknown,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Agent {
    pub id: String,
    pub host: String,
    pub user: String,
    pub os: String,
    pub tags: Vec<String>,
    pub transport: Transport,
    pub last_seen: u64,
    pub last_beacon: u64,
    pub connected: bool,
}

/// One info-level (or louder) log line reported by an agent, kept in a
/// small ring buffer so the UI can show "what is this agent doing".
#[derive(Debug, Clone)]
pub struct LogLine {
    pub ts: u64,
    pub level: String,
    pub message: String,
}

pub const MAX_AGENT_LOG_LINES: usize = 500;

#[derive(Debug, Clone)]
pub struct Task {
    pub id: u64,
    pub agent_id: String,
    pub cmd: String,
    pub batch_id: Option<u64>,
    pub state: TaskState,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub exit_code: Option<i64>,
    pub output: String,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct Batch {
    pub id: u64,
    pub agent_ids: Vec<String>,
    pub task_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
    pub agent_id: String,
    pub state: TaskState,
    pub exit_code: Option<i64>,
    pub output: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Work {
    pub tasks: Vec<u64>,
    pub pty_in: Vec<String>,
    pub control: Vec<String>,
}

impl Work {
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.pty_in.is_empty() && self.control.is_empty()
    }
}

#[derive(Default)]
struct Inner {
    agents: HashMap<String, Agent>,
    order: Vec<String>,
    devices: HashMap<String, Device>,
    device_order: Vec<String>,
    agent_logs: HashMap<String, VecDeque<LogLine>>,
    tasks: HashMap<u64, Task>,
    queues: HashMap<String, VecDeque<u64>>,
    pty_in: HashMap<String, Vec<String>>,
    control: HashMap<String, VecDeque<String>>,
    waiters: HashMap<String, Arc<Notify>>,
    batches: HashMap<u64, Batch>,
    next_task_id: u64,
    next_batch_id: u64,
    poll_last: HashMap<String, u64>,
    offline_after: u64,
}

type Now = Arc<dyn Fn() -> u64 + Send + Sync>;

pub struct Registry {
    inner: Mutex<Inner>,
    now: Now,
    work_tx: broadcast::Sender<String>,
    /// Fires whenever the agent list changes (join/leave/tags/beacon) so admin
    /// views can refresh without polling.
    change_tx: broadcast::Sender<()>,
}

fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Registry {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(system_now))
    }

    pub fn with_clock(now: Now) -> Self {
        let (work_tx, _) = broadcast::channel(1024);
        let (change_tx, _) = broadcast::channel(64);
        Self {
            inner: Mutex::new(Inner {
                offline_after: OFFLINE_MS,
                ..Inner::default()
            }),
            now,
            work_tx,
            change_tx,
        }
    }

    fn now(&self) -> u64 {
        (self.now)()
    }

    pub fn set_offline_after(&self, ms: u64) {
        self.lock().offline_after = ms.max(OFFLINE_MS);
    }

    pub fn claim_poll(&self, agent_id: &str, min_gap_ms: u64) -> u64 {
        let now = self.now();
        let mut inner = self.lock();
        let last = inner.poll_last.get(agent_id).copied().unwrap_or(0);
        let at = now.max(last.saturating_add(min_gap_ms));
        inner.poll_last.insert(agent_id.to_string(), at);
        at - now
    }

    pub fn schedule(
        &self,
        agent_id: &str,
        interval_ms: u64,
        sections: u32,
        min_next_ms: u64,
    ) -> (u64, u32) {
        let plan = poll::plan_for(agent_id, interval_ms, sections);
        (
            poll::next_ms(plan, self.now(), interval_ms, min_next_ms),
            plan.section,
        )
    }

    /// Subscribe to agent-list change notifications (for admin UIs).
    pub fn subscribe_changes(&self) -> broadcast::Receiver<()> {
        self.change_tx.subscribe()
    }

    fn notify_change(&self) {
        let _ = self.change_tx.send(());
    }

    pub fn subscribe_work(&self) -> broadcast::Receiver<String> {
        self.work_tx.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("registry mutex poisoned")
    }

    fn waiter(&self, inner: &mut Inner, agent_id: &str) -> Arc<Notify> {
        inner
            .waiters
            .entry(agent_id.to_string())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }

    pub fn upsert_agent(&self, agent: Agent) -> Agent {
        let mut inner = self.lock();
        let previous = inner.agents.get(&agent.id).cloned();
        let stored = Agent {
            transport: if agent.transport == Transport::Unknown {
                previous
                    .as_ref()
                    .map(|p| p.transport)
                    .unwrap_or(Transport::Unknown)
            } else {
                agent.transport
            },
            connected: previous.as_ref().map(|p| p.connected).unwrap_or(false),
            last_beacon: previous.as_ref().map(|p| p.last_beacon).unwrap_or(0),
            last_seen: self.now(),
            ..agent
        };
        if !inner.agents.contains_key(&stored.id) {
            inner.order.push(stored.id.clone());
        }
        inner.agents.insert(stored.id.clone(), stored.clone());
        drop(inner);
        self.notify_change();
        stored
    }

    pub fn touch_agent(&self, agent_id: &str) -> Option<Agent> {
        let now = self.now();
        let mut inner = self.lock();
        let agent = inner.agents.get_mut(agent_id)?;
        agent.last_seen = now;
        Some(agent.clone())
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<Agent> {
        self.lock().agents.get(agent_id).cloned()
    }

    pub fn list_agents(&self) -> Vec<Agent> {
        let inner = self.lock();
        inner
            .order
            .iter()
            .filter_map(|id| inner.agents.get(id).cloned())
            .collect()
    }

    pub fn set_transport(&self, agent_id: &str, transport: Transport) -> Option<Agent> {
        let cloned = {
            let mut inner = self.lock();
            let agent = inner.agents.get_mut(agent_id)?;
            agent.transport = transport;
            agent.clone()
        };
        self.notify_change();
        Some(cloned)
    }

    pub fn touch_beacon(&self, agent_id: &str) -> Option<Agent> {
        let now = self.now();
        let mut inner = self.lock();
        let agent = inner.agents.get_mut(agent_id)?;
        agent.last_beacon = now;
        agent.last_seen = now;
        Some(agent.clone())
    }

    pub fn beacon_recent(&self, agent_id: &str) -> bool {
        let now = self.now();
        let inner = self.lock();
        inner
            .agents
            .get(agent_id)
            .map(|agent| now.saturating_sub(agent.last_beacon) <= inner.offline_after)
            .unwrap_or(false)
    }

    pub fn set_connected(&self, agent_id: &str, connected: bool) {
        let changed = {
            let mut inner = self.lock();
            match inner.agents.get_mut(agent_id) {
                Some(agent) if agent.connected != connected => {
                    agent.connected = connected;
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.notify_change();
        }
    }

    pub fn remove_agent(&self, agent_id: &str) -> bool {
        let mut inner = self.lock();
        if inner.agents.remove(agent_id).is_none() {
            return false;
        }
        inner.order.retain(|id| id != agent_id);
        inner.queues.remove(agent_id);
        inner.pty_in.remove(agent_id);
        inner.control.remove(agent_id);
        inner.waiters.remove(agent_id);
        drop(inner);
        self.notify_change();
        true
    }

    pub fn set_tags(&self, agent_id: &str, tags: Vec<String>) -> Option<Agent> {
        let cloned = {
            let mut inner = self.lock();
            let agent = inner.agents.get_mut(agent_id)?;
            agent.tags = tags;
            agent.clone()
        };
        self.notify_change();
        Some(cloned)
    }

    pub fn is_agent_offline(&self, agent_id: &str) -> bool {
        let now = self.now();
        let inner = self.lock();
        match inner.agents.get(agent_id) {
            None => true,
            Some(agent) => {
                let threshold = inner.offline_after.max(OFFLINE_MS);
                let stale = now.saturating_sub(agent.last_seen) > threshold;
                match agent.transport {
                    Transport::Ws | Transport::Tcp => {
                        let beaconed = agent.last_beacon > 0
                            && now.saturating_sub(agent.last_beacon) <= threshold;
                        (!agent.connected && !beaconed) || stale
                    }
                    _ => stale,
                }
            }
        }
    }

    // -- Agentless devices ------------------------------------------------

    pub fn upsert_device(&self, device: Device) -> Device {
        let mut inner = self.lock();
        if !inner.devices.contains_key(&device.id) {
            inner.device_order.push(device.id.clone());
        }
        inner.devices.insert(device.id.clone(), device.clone());
        device
    }

    pub fn get_device(&self, id: &str) -> Option<Device> {
        self.lock().devices.get(id).cloned()
    }

    pub fn list_devices(&self) -> Vec<Device> {
        let inner = self.lock();
        inner
            .device_order
            .iter()
            .filter_map(|id| inner.devices.get(id).cloned())
            .collect()
    }

    pub fn set_device_status(
        &self,
        id: &str,
        status: DeviceStatus,
        error: Option<String>,
    ) -> Option<Device> {
        let now = self.now();
        let mut inner = self.lock();
        let device = inner.devices.get_mut(id)?;
        device.status = status;
        device.last_error = error;
        device.last_checked = now;
        Some(device.clone())
    }

    pub fn remove_device(&self, id: &str) -> bool {
        let mut inner = self.lock();
        if inner.devices.remove(id).is_none() {
            return false;
        }
        inner.device_order.retain(|existing| existing != id);
        true
    }

    // -- Agent logs ---------------------------------------------------------

    pub fn push_agent_log(&self, agent_id: &str, level: &str, message: &str) {
        let now = self.now();
        let mut inner = self.lock();
        let lines = inner.agent_logs.entry(agent_id.to_string()).or_default();
        lines.push_back(LogLine {
            ts: now,
            level: level.to_string(),
            message: message.to_string(),
        });
        while lines.len() > MAX_AGENT_LOG_LINES {
            lines.pop_front();
        }
    }

    pub fn agent_logs(&self, agent_id: &str) -> Vec<LogLine> {
        self.lock()
            .agent_logs
            .get(agent_id)
            .map(|lines| lines.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn create_task(
        &self,
        agent_id: &str,
        cmd: &str,
        batch_id: Option<u64>,
        timeout_ms: u64,
    ) -> Task {
        let mut inner = self.lock();
        inner.next_task_id += 1;
        let task = Task {
            id: inner.next_task_id,
            agent_id: agent_id.to_string(),
            cmd: cmd.to_string(),
            batch_id,
            state: TaskState::Queued,
            created_at: self.now(),
            started_at: None,
            finished_at: None,
            exit_code: None,
            output: String::new(),
            timeout_ms,
        };
        inner.tasks.insert(task.id, task.clone());
        task
    }

    pub fn enqueue(&self, agent_id: &str, task_id: u64) {
        let mut inner = self.lock();
        inner
            .queues
            .entry(agent_id.to_string())
            .or_default()
            .push_back(task_id);
    }

    pub fn take(&self, agent_id: &str) -> Option<Task> {
        let now = self.now();
        let mut inner = self.lock();
        let queue = inner.queues.get_mut(agent_id)?;
        let task_id = queue.pop_front()?;
        let task = inner.tasks.get_mut(&task_id)?;
        task.state = TaskState::Running;
        task.started_at = Some(now);
        Some(task.clone())
    }

    pub fn get_task(&self, task_id: u64) -> Option<Task> {
        self.lock().tasks.get(&task_id).cloned()
    }

    pub fn finish_task(
        &self,
        task_id: u64,
        state: TaskState,
        exit_code: Option<i64>,
        output: &str,
    ) -> Option<Task> {
        let now = self.now();
        let mut inner = self.lock();
        let task = inner.tasks.get_mut(&task_id)?;
        task.state = state;
        task.exit_code = exit_code;
        task.output = output.to_string();
        task.finished_at = Some(now);
        Some(task.clone())
    }

    pub fn expire_agent_tasks(&self, agent_id: &str) -> usize {
        let now = self.now();
        let mut inner = self.lock();
        let mut count = 0;
        for task in inner.tasks.values_mut() {
            if task.agent_id == agent_id && task.state == TaskState::Running {
                task.state = TaskState::Unknown;
                task.finished_at = Some(now);
                count += 1;
            }
        }
        count
    }

    pub fn push_pty_in(&self, agent_id: &str, data: String) {
        let notify = {
            let mut inner = self.lock();
            inner
                .pty_in
                .entry(agent_id.to_string())
                .or_default()
                .push(data);
            self.waiter(&mut inner, agent_id)
        };
        notify.notify_one();
    }

    pub fn take_pty_in(&self, agent_id: &str) -> Vec<String> {
        let mut inner = self.lock();
        inner.pty_in.remove(agent_id).unwrap_or_default()
    }

    pub fn wake(&self, agent_id: &str) {
        let notify = {
            let mut inner = self.lock();
            self.waiter(&mut inner, agent_id)
        };
        notify.notify_one();
        let _ = self.work_tx.send(agent_id.to_string());
    }

    pub fn enqueue_control(&self, agent_id: &str, frame: String) {
        let notify = {
            let mut inner = self.lock();
            inner
                .control
                .entry(agent_id.to_string())
                .or_default()
                .push_back(frame);
            self.waiter(&mut inner, agent_id)
        };
        notify.notify_one();
        let _ = self.work_tx.send(agent_id.to_string());
    }

    pub fn take_control(&self, agent_id: &str) -> Vec<String> {
        let mut inner = self.lock();
        inner
            .control
            .remove(agent_id)
            .map(|queue| queue.into_iter().collect())
            .unwrap_or_default()
    }

    pub fn push_task(&self, agent_id: &str, task_id: u64) {
        let notify = {
            let mut inner = self.lock();
            let is_queued_state = inner
                .tasks
                .get(&task_id)
                .map(|t| t.state == TaskState::Queued)
                .unwrap_or(false);
            let queue = inner.queues.entry(agent_id.to_string()).or_default();
            let already_queued = queue.contains(&task_id);
            if is_queued_state && !already_queued {
                queue.push_back(task_id);
            }
            self.waiter(&mut inner, agent_id)
        };
        notify.notify_one();
        let _ = self.work_tx.send(agent_id.to_string());
    }

    pub fn collect_work(&self, agent_id: &str) -> Work {
        let mut tasks = Vec::new();
        while let Some(task) = self.take(agent_id) {
            tasks.push(task.id);
        }
        Work {
            tasks,
            pty_in: self.take_pty_in(agent_id),
            control: self.take_control(agent_id),
        }
    }

    pub async fn wait_for_work(&self, agent_id: &str, timeout: Duration) -> Work {
        let notify = {
            let mut inner = self.lock();
            self.waiter(&mut inner, agent_id)
        };

        let immediate = self.collect_work(agent_id);
        if !immediate.is_empty() {
            return immediate;
        }

        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let after_register = self.collect_work(agent_id);
        if !after_register.is_empty() {
            return after_register;
        }

        let _ = tokio::time::timeout(timeout, notified).await;
        self.collect_work(agent_id)
    }

    pub fn create_batch(&self, agent_ids: &[String], cmd: &str, timeout_ms: u64) -> Batch {
        let mut inner = self.lock();
        inner.next_batch_id += 1;
        let id = inner.next_batch_id;
        drop(inner);

        let mut task_ids = Vec::with_capacity(agent_ids.len());
        for agent_id in agent_ids {
            let task = self.create_task(agent_id, cmd, Some(id), timeout_ms);
            self.enqueue(agent_id, task.id);
            self.push_task(agent_id, task.id);
            task_ids.push(task.id);
        }

        let batch = Batch {
            id,
            agent_ids: agent_ids.to_vec(),
            task_ids,
        };
        self.lock().batches.insert(id, batch.clone());
        batch
    }

    pub fn get_batch(&self, batch_id: u64) -> Option<Batch> {
        self.lock().batches.get(&batch_id).cloned()
    }

    pub fn batch_summary(&self, batch_id: u64) -> Vec<BatchRow> {
        let inner = self.lock();
        let Some(batch) = inner.batches.get(&batch_id) else {
            return Vec::new();
        };
        batch
            .task_ids
            .iter()
            .filter_map(|task_id| inner.tasks.get(task_id))
            .map(|task| BatchRow {
                agent_id: task.agent_id.clone(),
                state: task.state,
                exit_code: task.exit_code,
                output: task.output.clone(),
            })
            .collect()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn agent(id: &str) -> Agent {
        Agent {
            id: id.to_string(),
            host: "h".into(),
            user: "u".into(),
            os: "win32".into(),
            tags: Vec::new(),
            transport: Transport::Unknown,
            last_seen: 0,
            last_beacon: 0,
            connected: false,
        }
    }

    fn manual_clock() -> (Arc<AtomicU64>, Now) {
        let cell = Arc::new(AtomicU64::new(1000));
        let clock = cell.clone();
        (cell, Arc::new(move || clock.load(Ordering::SeqCst)))
    }

    #[test]
    fn agent_offline_threshold() {
        let (clock, now) = manual_clock();
        let registry = Registry::with_clock(now);
        registry.upsert_agent(agent("a1"));
        assert!(!registry.is_agent_offline("a1"));
        clock.store(1000 + OFFLINE_MS + 1, Ordering::SeqCst);
        assert!(registry.is_agent_offline("a1"));
    }

    #[test]
    fn second_poll_is_held_for_the_minimum_gap() {
        let registry = Registry::new();
        assert_eq!(registry.claim_poll("a1", 200), 0);
        let wait = registry.claim_poll("a1", 200);
        assert!((150..=200).contains(&wait), "wait={wait}");
    }

    #[test]
    fn schedule_spreads_agents_and_respects_minimum() {
        let registry = Registry::new();
        let mut sections = std::collections::HashSet::new();
        for n in 0..1_000 {
            let (next, section) = registry.schedule(&format!("a{n}"), 5_000, 5, 200);
            assert!((200..=5_000).contains(&next));
            sections.insert(section);
        }
        assert_eq!(sections.len(), 5);
    }

    #[test]
    fn offline_threshold_follows_the_configured_interval() {
        let (clock, now) = manual_clock();
        let registry = Registry::with_clock(now);
        registry.set_offline_after(90_000);
        registry.upsert_agent(agent("a1"));
        clock.store(1_000 + 60_000, Ordering::SeqCst);
        assert!(!registry.is_agent_offline("a1"));
        clock.store(1_000 + 120_000, Ordering::SeqCst);
        assert!(registry.is_agent_offline("a1"));
    }

    #[test]
    fn take_removes_from_queue() {
        let registry = Registry::new();
        registry.upsert_agent(agent("a1"));
        let task = registry.create_task("a1", "hostname", None, 300_000);
        registry.enqueue("a1", task.id);
        assert_eq!(registry.take("a1").unwrap().state, TaskState::Running);
        assert!(registry.take("a1").is_none());
    }

    #[test]
    fn expire_marks_unknown_and_does_not_requeue() {
        let registry = Registry::new();
        registry.upsert_agent(agent("a1"));
        let task = registry.create_task("a1", "sleep", None, 300_000);
        registry.enqueue("a1", task.id);
        registry.take("a1");
        assert_eq!(registry.expire_agent_tasks("a1"), 1);
        assert_eq!(
            registry.get_task(task.id).unwrap().state,
            TaskState::Unknown
        );
        assert!(registry.take("a1").is_none());
    }

    #[test]
    fn finish_task_stores_result() {
        let registry = Registry::new();
        registry.upsert_agent(agent("a1"));
        let task = registry.create_task("a1", "hostname", None, 300_000);
        registry.enqueue("a1", task.id);
        registry.take("a1");
        registry.finish_task(task.id, TaskState::Done, Some(0), "PC\n");
        assert_eq!(registry.get_task(task.id).unwrap().output, "PC\n");
    }

    #[test]
    fn batch_summary_reports_states_in_order() {
        let registry = Registry::new();
        registry.upsert_agent(agent("a1"));
        registry.upsert_agent(agent("a2"));
        let batch = registry.create_batch(&["a1".into(), "a2".into()], "hostname", 300_000);
        assert_eq!(batch.task_ids.len(), 2);
        registry.take("a1");
        registry.take("a2");
        registry.finish_task(batch.task_ids[0], TaskState::Done, Some(0), "A\n");
        let summary = registry.batch_summary(batch.id);
        assert_eq!(summary[0].state, TaskState::Done);
        assert_eq!(summary[1].state, TaskState::Running);
    }

    #[tokio::test]
    async fn wait_for_work_wakes_on_push() {
        let registry = Arc::new(Registry::new());
        registry.upsert_agent(agent("a1"));
        let task = registry.create_task("a1", "hostname", None, 300_000);
        let waiter = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move { registry.wait_for_work("a1", Duration::from_secs(5)).await })
        };
        registry.push_task("a1", task.id);
        let work = waiter.await.unwrap();
        assert_eq!(work.tasks, vec![task.id]);
    }

    fn device(id: &str) -> Device {
        Device {
            id: id.to_string(),
            host: "10.0.0.9".into(),
            port: 22,
            user: "pi".into(),
            method: "ssh".into(),
            tags: Vec::new(),
            status: DeviceStatus::Unknown,
            last_error: None,
            last_checked: 0,
        }
    }

    #[test]
    fn device_status_round_trips_through_upsert_and_set_status() {
        let registry = Registry::new();
        registry.upsert_device(device("pi-1"));
        assert_eq!(registry.list_devices().len(), 1);
        registry.set_device_status("pi-1", DeviceStatus::Connectable, None);
        let stored = registry.get_device("pi-1").expect("device");
        assert_eq!(stored.status, DeviceStatus::Connectable);
        assert!(stored.last_error.is_none());

        registry.set_device_status("pi-1", DeviceStatus::Unreachable, Some("timeout".into()));
        let stored = registry.get_device("pi-1").expect("device");
        assert_eq!(stored.status, DeviceStatus::Unreachable);
        assert_eq!(stored.last_error.as_deref(), Some("timeout"));
    }

    #[test]
    fn remove_device_drops_it_from_the_list() {
        let registry = Registry::new();
        registry.upsert_device(device("pi-1"));
        assert!(registry.remove_device("pi-1"));
        assert!(registry.list_devices().is_empty());
        assert!(!registry.remove_device("pi-1"));
    }

    #[test]
    fn agent_log_ring_buffer_caps_at_max_lines() {
        let registry = Registry::new();
        for n in 0..(MAX_AGENT_LOG_LINES + 10) {
            registry.push_agent_log("a1", "info", &format!("line {n}"));
        }
        let lines = registry.agent_logs("a1");
        assert_eq!(lines.len(), MAX_AGENT_LOG_LINES);
        assert_eq!(lines.first().unwrap().message, "line 10");
        assert_eq!(lines.last().unwrap().message, format!("line {}", MAX_AGENT_LOG_LINES + 9));
    }

    #[tokio::test]
    async fn wait_for_work_times_out_empty() {
        let registry = Registry::new();
        registry.upsert_agent(agent("a1"));
        let work = registry
            .wait_for_work("a1", Duration::from_millis(20))
            .await;
        assert_eq!(
            work,
            Work {
                tasks: vec![],
                pty_in: vec![],
                control: vec![],
            }
        );
    }
}
