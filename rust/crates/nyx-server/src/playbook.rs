//! Playbook execution engine: resolves a playbook's hosts against the live
//! fleet (agents and agentless devices alike), then runs each task on every
//! targeted host — agents through the existing task queue, devices through
//! `nyx-connect` — tracking live, per-cell status the UI/CLI can poll or
//! subscribe to.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nyx_playbook::{Module, Playbook};
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellState {
    Pending,
    Running,
    Ok,
    Failed,
}

impl CellState {
    fn as_str(self) -> &'static str {
        match self {
            CellState::Pending => "pending",
            CellState::Running => "running",
            CellState::Ok => "ok",
            CellState::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Cell {
    pub task_index: usize,
    pub task_name: String,
    pub host: String,
    pub state: CellState,
    pub output: String,
    pub exit_code: Option<i32>,
}

pub struct RunState {
    pub id: u64,
    pub name: String,
    pub task_names: Vec<String>,
    pub hosts: Vec<String>,
    cells: Mutex<Vec<Cell>>,
    pub done: AtomicBool,
    pub events: broadcast::Sender<Value>,
}

impl RunState {
    pub fn snapshot(&self) -> Value {
        let cells = self.cells.lock().expect("cells");
        json!({
            "id": self.id,
            "name": self.name,
            "taskNames": self.task_names,
            "hosts": self.hosts,
            "done": self.done.load(Ordering::SeqCst),
            "cells": cells.iter().map(|cell| json!({
                "taskIndex": cell.task_index,
                "task": cell.task_name,
                "host": cell.host,
                "state": cell.state.as_str(),
                "output": cell.output,
                "exitCode": cell.exit_code,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.events.subscribe()
    }

    fn mutate(&self, task_index: usize, host: &str, f: impl FnOnce(&mut Cell)) {
        {
            let mut cells = self.cells.lock().expect("cells");
            if let Some(cell) = cells
                .iter_mut()
                .find(|cell| cell.task_index == task_index && cell.host == host)
            {
                f(cell);
            }
        }
        let _ = self.events.send(self.snapshot());
    }

    fn set_state(&self, task_index: usize, host: &str, state: CellState) {
        self.mutate(task_index, host, |cell| cell.state = state);
    }

    fn append_chunk(&self, task_index: usize, host: &str, data: &str) {
        self.mutate(task_index, host, |cell| cell.output.push_str(data));
    }

    fn finish(
        &self,
        task_index: usize,
        host: &str,
        state: CellState,
        extra_output: &str,
        exit_code: Option<i32>,
    ) {
        self.mutate(task_index, host, |cell| {
            cell.state = state;
            if !extra_output.is_empty() {
                cell.output.push_str(extra_output);
            }
            cell.exit_code = exit_code;
        });
    }

    fn mark_done(&self) {
        self.done.store(true, Ordering::SeqCst);
        let _ = self.events.send(self.snapshot());
    }
}

fn resolve_hosts(state: &AppState, wanted: &[String]) -> Vec<String> {
    let mut out = HashSet::new();
    for host in wanted {
        if let Some(tag) = host.strip_prefix("tag:") {
            for agent in state.registry.list_agents() {
                if agent.tags.iter().any(|value| value == tag) {
                    out.insert(agent.id.clone());
                }
            }
            for device in state.registry.list_devices() {
                if device.tags.iter().any(|value| value == tag) {
                    out.insert(device.id.clone());
                }
            }
        } else {
            out.insert(host.clone());
        }
    }
    let mut hosts: Vec<String> = out.into_iter().collect();
    hosts.sort();
    hosts
}

/// Parse `yaml_text`, resolve its hosts, and start running it in the
/// background. Returns the run handle immediately; its cells start out
/// `pending` and fill in as tasks execute.
pub fn start(state: &Arc<AppState>, yaml_text: &str) -> Result<Arc<RunState>, String> {
    let playbook = nyx_playbook::parse(yaml_text)?;
    let hosts = resolve_hosts(state, &playbook.hosts);
    if hosts.is_empty() {
        return Err("no hosts matched (check agent/device ids and tags)".to_string());
    }

    let id = state.next_run_id.fetch_add(1, Ordering::SeqCst) + 1;
    let task_names: Vec<String> = playbook.tasks.iter().map(|task| task.name.clone()).collect();
    let mut cells = Vec::with_capacity(task_names.len() * hosts.len());
    for (task_index, task_name) in task_names.iter().enumerate() {
        for host in &hosts {
            cells.push(Cell {
                task_index,
                task_name: task_name.clone(),
                host: host.clone(),
                state: CellState::Pending,
                output: String::new(),
                exit_code: None,
            });
        }
    }
    let (events, _rx) = broadcast::channel(512);
    let run = Arc::new(RunState {
        id,
        name: playbook.name.clone(),
        task_names,
        hosts: hosts.clone(),
        cells: Mutex::new(cells),
        done: AtomicBool::new(false),
        events,
    });
    state
        .playbook_runs
        .lock()
        .expect("playbook runs")
        .insert(id, run.clone());

    let state = state.clone();
    let run_for_task = run.clone();
    tokio::spawn(async move {
        execute(state, playbook, hosts, run_for_task).await;
    });
    Ok(run)
}

pub fn get(state: &AppState, id: u64) -> Option<Arc<RunState>> {
    state.playbook_runs.lock().expect("playbook runs").get(&id).cloned()
}

async fn execute(state: Arc<AppState>, playbook: Playbook, hosts: Vec<String>, run: Arc<RunState>) {
    for (task_index, task) in playbook.tasks.iter().enumerate() {
        let mut handles = Vec::with_capacity(hosts.len());
        for host in &hosts {
            run.set_state(task_index, host, CellState::Running);
            let state = state.clone();
            let run = run.clone();
            let module = task.module.clone();
            let host = host.clone();
            handles.push(tokio::spawn(async move {
                run_task_on_host(&state, &run, task_index, &host, &module).await;
            }));
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
    run.mark_done();
}

async fn run_task_on_host(
    state: &Arc<AppState>,
    run: &Arc<RunState>,
    task_index: usize,
    host: &str,
    module: &Module,
) {
    if let Module::Copy { src, dest } = module {
        run_copy(state, run, task_index, host, src, dest).await;
        return;
    }
    if let Some(agent) = state.registry.get_agent(host) {
        run_on_agent(state, run, task_index, host, module, &agent).await;
    } else if state.registry.get_device(host).is_some() {
        run_on_device(state, run, task_index, host, module).await;
    } else {
        run.finish(task_index, host, CellState::Failed, "unknown host", None);
    }
}

/// Build the SSH connector for an on-file device, from its stored
/// (encrypted) credentials. Shared by `run_on_device` and the `sftp` copy
/// path below.
fn device_connector(state: &AppState, host: &str) -> Result<Box<dyn nyx_connect::Connector>, String> {
    let stored = state
        .device_store
        .get(host)
        .ok_or_else(|| "device not found".to_string())?;
    let target = stored.target(&state.device_key)?;
    let method = nyx_connect::Method::parse(&stored.method).unwrap_or(nyx_connect::Method::Ssh);
    Ok(nyx_connect::connector(method, target))
}

/// `copy` is the one module that doesn't become a single command: it needs
/// an actual file-transfer channel. A device prefers `sftp`, straight over
/// its existing SSH connection and needing no extra config; everything
/// else (including every agent target, which has no SSH server to speak
/// of) goes through the configured S3-compatible bucket — the file is
/// staged there once, and the target just runs a plain HTTP download
/// against the presigned URL over the command channel it already has.
async fn run_copy(
    state: &Arc<AppState>,
    run: &Arc<RunState>,
    task_index: usize,
    host: &str,
    src: &str,
    dest: &str,
) {
    let is_agent = state.registry.get_agent(host);
    let is_device = state.registry.get_device(host).is_some();
    if is_agent.is_none() && !is_device {
        run.finish(task_index, host, CellState::Failed, "unknown host", None);
        return;
    }

    let transfer = state.transfer.lock().expect("transfer settings").clone();

    if is_device && transfer.sftp {
        let connector = match device_connector(state, host) {
            Ok(connector) => connector,
            Err(error) => {
                run.finish(task_index, host, CellState::Failed, &error, None);
                return;
            }
        };
        let data = match tokio::fs::read(src).await {
            Ok(data) => data,
            Err(error) => {
                run.finish(task_index, host, CellState::Failed, &format!("read {src}: {error}"), None);
                return;
            }
        };
        match connector.upload(&data, dest).await {
            Ok(()) => run.finish(task_index, host, CellState::Ok, "uploaded via sftp", Some(0)),
            Err(error) => run.finish(task_index, host, CellState::Failed, &error, None),
        }
        return;
    }

    let Some(s3) = transfer.s3_config() else {
        run.finish(
            task_index,
            host,
            CellState::Failed,
            "no transfer backend available for this target (enable [transfer] sftp for devices, or s3 for any target)",
            None,
        );
        return;
    };
    let data = match tokio::fs::read(src).await {
        Ok(data) => data,
        Err(error) => {
            run.finish(task_index, host, CellState::Failed, &format!("read {src}: {error}"), None);
            return;
        }
    };
    let url = match crate::transfer::stage(&s3, data).await {
        Ok(url) => url,
        Err(error) => {
            run.finish(task_index, host, CellState::Failed, &error, None);
            return;
        }
    };
    let windows = is_agent
        .as_ref()
        .map(|agent| agent.os.eq_ignore_ascii_case("windows"))
        .unwrap_or(false);
    let download_cmd = if windows {
        nyx_playbook::download_command_windows(&url, dest)
    } else {
        nyx_playbook::download_command_posix(&url, dest)
    };
    let synthetic = if windows {
        Module::Powershell(download_cmd)
    } else {
        Module::Shell(download_cmd)
    };
    if let Some(agent) = is_agent {
        run_on_agent(state, run, task_index, host, &synthetic, &agent).await;
    } else {
        run_on_device(state, run, task_index, host, &synthetic).await;
    }
}

async fn run_on_agent(
    state: &Arc<AppState>,
    run: &Arc<RunState>,
    task_index: usize,
    host: &str,
    module: &Module,
    agent: &nyx_registry::Agent,
) {
    // `copy` never reaches here directly — `run_task_on_host` intercepts it
    // in `run_copy` and, when a command is needed at all, hands this
    // function a synthetic `Shell`/`Powershell` download instead.
    let command = if agent.os.eq_ignore_ascii_case("windows") {
        module.to_windows_command()
    } else {
        module.to_posix_command()
    };
    let command = match command {
        Ok(command) => command,
        Err(error) => {
            run.finish(task_index, host, CellState::Failed, &error, None);
            return;
        }
    };

    let task = state.registry.create_task(host, &command, None, 300_000);
    state.registry.enqueue(host, task.id);
    state.registry.push_task(host, task.id);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(current) = state.registry.get_task(task.id) {
            match current.state {
                nyx_registry::TaskState::Done => {
                    run.finish(
                        task_index,
                        host,
                        CellState::Ok,
                        &current.output,
                        current.exit_code.map(|code| code as i32),
                    );
                    return;
                }
                nyx_registry::TaskState::Error
                | nyx_registry::TaskState::Timeout
                | nyx_registry::TaskState::Unknown => {
                    run.finish(
                        task_index,
                        host,
                        CellState::Failed,
                        &current.output,
                        current.exit_code.map(|code| code as i32),
                    );
                    return;
                }
                _ => {}
            }
        }
        if tokio::time::Instant::now() > deadline {
            run.finish(
                task_index,
                host,
                CellState::Failed,
                "timed out waiting for the agent",
                None,
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn run_on_device(
    state: &Arc<AppState>,
    run: &Arc<RunState>,
    task_index: usize,
    host: &str,
    module: &Module,
) {
    // `copy` never reaches here directly — see the note in `run_on_agent`.
    let command = match module.to_posix_command() {
        Ok(command) => command,
        Err(error) => {
            run.finish(task_index, host, CellState::Failed, &error, None);
            return;
        }
    };
    let connector = match device_connector(state, host) {
        Ok(connector) => connector,
        Err(error) => {
            run.finish(task_index, host, CellState::Failed, &error, None);
            return;
        }
    };

    let run_for_chunks = run.clone();
    let task_index_for_chunks = task_index;
    let host_for_chunks = host.to_string();
    let mut on_chunk = move |chunk: nyx_connect::OutputChunk| {
        run_for_chunks.append_chunk(task_index_for_chunks, &host_for_chunks, &chunk.data);
    };

    match connector.exec(&command, &mut on_chunk).await {
        Ok(result) => {
            let ok = result.exit_code.unwrap_or(1) == 0;
            run.finish(
                task_index,
                host,
                if ok { CellState::Ok } else { CellState::Failed },
                "",
                result.exit_code,
            );
        }
        Err(error) => run.finish(task_index, host, CellState::Failed, &error, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_registry::{Agent, Transport};
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("nyx-playbook-{tag}-{}-{stamp}", std::process::id()))
    }

    fn test_state(tag: &str) -> Arc<AppState> {
        let dir = temp_dir(tag);
        std::fs::create_dir_all(&dir).expect("dir");
        Arc::new(AppState::with_downloads(
            "fleet".to_string(),
            Arc::new(crate::admin_auth::AuthorizedKeys::empty()),
            dir.join("downloads"),
            dir.join("nyx.db"),
            crate::StorePaths {
                sessions: dir.join("sessions.redb"),
                identities: dir.join("identities.redb"),
                noise_key: dir.join("server.key"),
            },
            "test",
        ))
    }

    fn agent(id: &str, tags: &[&str]) -> Agent {
        Agent {
            id: id.to_string(),
            host: "h".into(),
            user: "u".into(),
            os: "linux".into(),
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
            transport: Transport::Poll,
            last_seen: 0,
            last_beacon: 0,
            connected: false,
        }
    }

    #[test]
    fn resolve_hosts_expands_tags_and_dedupes() {
        let state = test_state("resolve");
        state.registry.upsert_agent(agent("a1", &["lab"]));
        state.registry.upsert_agent(agent("a2", &["lab"]));
        state.registry.upsert_agent(agent("a3", &[]));
        let hosts = resolve_hosts(&state, &["tag:lab".to_string(), "a1".to_string(), "a3".to_string()]);
        assert_eq!(hosts, vec!["a1".to_string(), "a2".to_string(), "a3".to_string()]);
    }

    fn device(id: &str) -> nyx_registry::Device {
        nyx_registry::Device {
            id: id.to_string(),
            host: "10.0.0.9".into(),
            port: 22,
            user: "pi".into(),
            method: "ssh".into(),
            tags: Vec::new(),
            status: nyx_registry::DeviceStatus::Unknown,
            last_error: None,
            last_checked: 0,
        }
    }

    #[tokio::test]
    async fn copy_to_an_agent_without_s3_fails_with_a_clear_message() {
        let state = test_state("copy-agent-no-s3");
        state.registry.upsert_agent(agent("a1", &[]));
        let run = Arc::new(RunState {
            id: 1,
            name: "t".into(),
            task_names: vec!["copy".into()],
            hosts: vec!["a1".into()],
            cells: Mutex::new(vec![Cell {
                task_index: 0,
                task_name: "copy".into(),
                host: "a1".into(),
                state: CellState::Pending,
                output: String::new(),
                exit_code: None,
            }]),
            done: AtomicBool::new(false),
            events: broadcast::channel(8).0,
        });
        run_copy(&state, &run, 0, "a1", "C:\\does\\not\\matter.txt", "/tmp/out").await;
        let snapshot = run.snapshot();
        assert_eq!(snapshot["cells"][0]["state"], "failed");
        assert!(snapshot["cells"][0]["output"]
            .as_str()
            .unwrap()
            .contains("no transfer backend"));
    }

    #[tokio::test]
    async fn copy_to_a_device_with_sftp_but_no_stored_credentials_fails() {
        let state = test_state("copy-device-no-creds");
        // Registered in the live registry (e.g. loaded on startup) but never
        // `put` into the device store — device_connector must report that
        // cleanly rather than panic.
        state.registry.upsert_device(device("pi-1"));
        let run = Arc::new(RunState {
            id: 1,
            name: "t".into(),
            task_names: vec!["copy".into()],
            hosts: vec!["pi-1".into()],
            cells: Mutex::new(vec![Cell {
                task_index: 0,
                task_name: "copy".into(),
                host: "pi-1".into(),
                state: CellState::Pending,
                output: String::new(),
                exit_code: None,
            }]),
            done: AtomicBool::new(false),
            events: broadcast::channel(8).0,
        });
        run_copy(&state, &run, 0, "pi-1", "C:\\does\\not\\matter.txt", "/tmp/out").await;
        let snapshot = run.snapshot();
        assert_eq!(snapshot["cells"][0]["state"], "failed");
        assert_eq!(snapshot["cells"][0]["output"], "device not found");
    }

    #[tokio::test]
    async fn copy_to_a_device_falls_back_to_s3_when_sftp_is_disabled() {
        let state = test_state("copy-device-no-sftp-no-s3");
        state.registry.upsert_device(device("pi-1"));
        state.transfer.lock().expect("transfer").sftp = false;
        let run = Arc::new(RunState {
            id: 1,
            name: "t".into(),
            task_names: vec!["copy".into()],
            hosts: vec!["pi-1".into()],
            cells: Mutex::new(vec![Cell {
                task_index: 0,
                task_name: "copy".into(),
                host: "pi-1".into(),
                state: CellState::Pending,
                output: String::new(),
                exit_code: None,
            }]),
            done: AtomicBool::new(false),
            events: broadcast::channel(8).0,
        });
        run_copy(&state, &run, 0, "pi-1", "C:\\does\\not\\matter.txt", "/tmp/out").await;
        let snapshot = run.snapshot();
        assert_eq!(snapshot["cells"][0]["state"], "failed");
        assert!(snapshot["cells"][0]["output"]
            .as_str()
            .unwrap()
            .contains("no transfer backend"));
    }

    #[tokio::test]
    async fn a_shell_task_on_an_agent_completes_once_the_agent_finishes_it() {
        let state = test_state("agent-run");
        state.registry.upsert_agent(agent("a1", &[]));
        let yaml = "hosts: [a1]\ntasks:\n  - shell: \"echo hi\"\n";
        let run = start(&state, yaml).expect("start");

        // Wait for the task to land on the agent's queue, then simulate it
        // finishing, the way `process_result` would on a real report.
        let task_id = loop {
            if let Some(task_id) = state.registry.collect_work("a1").tasks.first().copied() {
                break task_id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        state
            .registry
            .finish_task(task_id, nyx_registry::TaskState::Done, Some(0), "hi\n");

        for _ in 0..100 {
            if run.done.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(run.done.load(Ordering::SeqCst));
        let snapshot = run.snapshot();
        let cells = snapshot["cells"].as_array().expect("cells");
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0]["state"], "ok");
        assert_eq!(cells[0]["output"], "hi\n");
    }

    #[tokio::test]
    async fn an_unknown_host_fails_without_hanging() {
        let state = test_state("unknown-host");
        state.registry.upsert_agent(agent("a1", &[]));
        // resolve_hosts only matches live agents/devices/tags, so a literal
        // host id that matches nothing never reaches run_task_on_host via
        // start(); exercise that path directly instead.
        let run = Arc::new(RunState {
            id: 1,
            name: "t".into(),
            task_names: vec!["noop".into()],
            hosts: vec!["ghost".into()],
            cells: Mutex::new(vec![Cell {
                task_index: 0,
                task_name: "noop".into(),
                host: "ghost".into(),
                state: CellState::Pending,
                output: String::new(),
                exit_code: None,
            }]),
            done: AtomicBool::new(false),
            events: broadcast::channel(8).0,
        });
        run_task_on_host(&state, &run, 0, "ghost", &Module::Shell("echo hi".into())).await;
        let snapshot = run.snapshot();
        assert_eq!(snapshot["cells"][0]["state"], "failed");
        assert_eq!(snapshot["cells"][0]["output"], "unknown host");
    }

    #[test]
    fn start_rejects_a_playbook_whose_tag_matches_nothing() {
        let state = test_state("no-match");
        match start(&state, "hosts: [\"tag:ghost\"]\ntasks:\n  - shell: echo hi\n") {
            Err(error) => assert!(error.contains("no hosts matched")),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[tokio::test]
    async fn starting_with_a_literal_unknown_host_runs_and_fails_that_cell() {
        let state = test_state("literal-unknown");
        let run = start(&state, "hosts: [ghost]\ntasks:\n  - shell: echo hi\n").expect("start");
        for _ in 0..100 {
            if run.done.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snapshot = run.snapshot();
        assert_eq!(snapshot["cells"][0]["state"], "failed");
        assert_eq!(snapshot["cells"][0]["output"], "unknown host");
    }
}
