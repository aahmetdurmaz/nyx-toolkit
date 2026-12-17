//! Parsing and command translation for nyx playbooks: an Ansible-flavored
//! YAML document naming hosts and an ordered list of tasks, where each task
//! runs one module (`shell`, `powershell`, `apt`, `copy`, `service`) on
//! every targeted host. This crate is the pure, server-independent half:
//! parse YAML, resolve a module to the command it actually runs. The
//! execution engine (host resolution against the live fleet, dispatch to an
//! agent or an agentless connector, live status) lives in nyx-server, which
//! depends on this crate.

use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Playbook {
    pub name: String,
    pub hosts: Vec<String>,
    pub tasks: Vec<PlayTask>,
}

#[derive(Debug, Clone)]
pub struct PlayTask {
    pub name: String,
    pub module: Module,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ServiceState {
    Started,
    Stopped,
    Restarted,
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PackageState {
    Present,
    Absent,
    Latest,
}

#[derive(Debug, Clone)]
pub enum Module {
    Shell(String),
    Powershell(String),
    Apt {
        name: Option<String>,
        state: PackageState,
        update: bool,
        upgrade: bool,
    },
    Copy {
        src: String,
        dest: String,
    },
    Service {
        name: String,
        state: ServiceState,
    },
}

impl Module {
    /// True for modules that run via an agentless connector's exec, false
    /// for `copy` which needs a file-transfer channel instead.
    pub fn runs_as_command(&self) -> bool {
        !matches!(self, Module::Copy { .. })
    }

    /// The POSIX shell command this module turns into, for a Linux/Unix
    /// target (nyx-agent on Linux, or any SSH-reached device).
    pub fn to_posix_command(&self) -> Result<String, String> {
        match self {
            Module::Shell(script) => Ok(script.clone()),
            Module::Powershell(script) => Ok(format!(
                "pwsh -NoProfile -NonInteractive -Command {}",
                shell_quote(script)
            )),
            Module::Apt {
                name,
                state,
                update,
                upgrade,
            } => {
                let mut steps = Vec::new();
                if *update {
                    steps.push("apt-get update -y".to_string());
                }
                if *upgrade {
                    steps.push("apt-get upgrade -y".to_string());
                }
                if let Some(name) = name {
                    let step = match state {
                        PackageState::Present => format!("apt-get install -y {name}"),
                        PackageState::Latest => format!("apt-get install -y --only-upgrade {name}"),
                        PackageState::Absent => format!("apt-get remove -y {name}"),
                    };
                    steps.push(step);
                }
                if steps.is_empty() {
                    return Err("apt: nothing to do (set update, upgrade, or name)".to_string());
                }
                Ok(format!(
                    "DEBIAN_FRONTEND=noninteractive {}",
                    steps.join(" && ")
                ))
            }
            Module::Service { name, state } => {
                let verb = match state {
                    ServiceState::Started => "start",
                    ServiceState::Stopped => "stop",
                    ServiceState::Restarted => "restart",
                    ServiceState::Enabled => "enable",
                    ServiceState::Disabled => "disable",
                };
                Ok(format!("systemctl {verb} {name}"))
            }
            Module::Copy { .. } => Err("copy does not run as a command".to_string()),
        }
    }

    /// The command this module turns into on a Windows target (nyx-agent on
    /// Windows). `apt` and `service` have no meaning there.
    pub fn to_windows_command(&self) -> Result<String, String> {
        match self {
            Module::Shell(script) => Ok(script.clone()),
            Module::Powershell(script) => Ok(script.clone()),
            Module::Apt { .. } => Err("apt is Linux-only".to_string()),
            Module::Service { name, state } => {
                let args = match state {
                    ServiceState::Started => format!("Start-Service -Name '{name}'"),
                    ServiceState::Stopped => format!("Stop-Service -Name '{name}'"),
                    ServiceState::Restarted => format!("Restart-Service -Name '{name}'"),
                    ServiceState::Enabled => {
                        format!("Set-Service -Name '{name}' -StartupType Automatic")
                    }
                    ServiceState::Disabled => {
                        format!("Set-Service -Name '{name}' -StartupType Disabled")
                    }
                };
                Ok(args)
            }
            Module::Copy { .. } => Err("copy does not run as a command".to_string()),
        }
    }
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn powershell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// A `curl` command that fetches `url` into `dest`, for a POSIX target.
/// Used by the server's `copy` handling once it has staged the file behind
/// a presigned URL (object-storage backend) — never built directly from a
/// `Module::Copy`.
pub fn download_command_posix(url: &str, dest: &str) -> String {
    format!(
        "curl -fsSL {} -o {}",
        shell_quote(url),
        shell_quote(dest)
    )
}

/// The `Invoke-WebRequest` equivalent for a Windows target.
pub fn download_command_windows(url: &str, dest: &str) -> String {
    format!(
        "Invoke-WebRequest -Uri {} -OutFile {}",
        powershell_quote(url),
        powershell_quote(dest)
    )
}

pub fn parse(yaml_text: &str) -> Result<Playbook, String> {
    let raw: Value = serde_yaml::from_str::<serde_yaml::Value>(yaml_text)
        .map_err(|error| format!("yaml: {error}"))
        .and_then(|value| {
            serde_json::to_value(value).map_err(|error| format!("yaml->json: {error}"))
        })?;
    let object = raw.as_object().ok_or("playbook must be a mapping")?;

    let name = object
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("playbook")
        .to_string();

    let hosts = object
        .get("hosts")
        .ok_or("playbook: missing `hosts`")?
        .as_array()
        .ok_or("playbook: `hosts` must be a list")?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| "playbook: `hosts` entries must be strings".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if hosts.is_empty() {
        return Err("playbook: `hosts` is empty".to_string());
    }

    let task_values = object
        .get("tasks")
        .ok_or("playbook: missing `tasks`")?
        .as_array()
        .ok_or("playbook: `tasks` must be a list")?;
    if task_values.is_empty() {
        return Err("playbook: `tasks` is empty".to_string());
    }

    let tasks = task_values
        .iter()
        .enumerate()
        .map(|(index, value)| parse_task(index, value))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Playbook { name, hosts, tasks })
}

const MODULE_KEYS: [&str; 5] = ["shell", "powershell", "apt", "copy", "service"];

fn parse_task(index: usize, value: &Value) -> Result<PlayTask, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("task {index}: must be a mapping"))?;
    let present: Vec<&str> = MODULE_KEYS
        .iter()
        .copied()
        .filter(|key| object.contains_key(*key))
        .collect();
    let module_key = match present.as_slice() {
        [] => {
            return Err(format!(
                "task {index}: no module given (one of {})",
                MODULE_KEYS.join(", ")
            ))
        }
        [only] => *only,
        many => {
            return Err(format!(
                "task {index}: more than one module given ({})",
                many.join(", ")
            ))
        }
    };
    let module_value = &object[module_key];
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| module_key.to_string());

    let module = match module_key {
        "shell" => Module::Shell(require_string(module_value, "shell")?),
        "powershell" => Module::Powershell(require_string(module_value, "powershell")?),
        "apt" => parse_apt(module_value)?,
        "copy" => parse_copy(module_value)?,
        "service" => parse_service(module_value)?,
        _ => unreachable!(),
    };
    Ok(PlayTask { name, module })
}

fn require_string(value: &Value, module: &str) -> Result<String, String> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{module}: must be a string"))
}

fn parse_apt(value: &Value) -> Result<Module, String> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let state = match value.get("state").and_then(Value::as_str) {
        None | Some("present") => PackageState::Present,
        Some("absent") => PackageState::Absent,
        Some("latest") => PackageState::Latest,
        Some(other) => return Err(format!("apt: unknown state `{other}`")),
    };
    let update = value
        .get("update")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let upgrade = value
        .get("upgrade")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(Module::Apt {
        name,
        state,
        update,
        upgrade,
    })
}

fn parse_copy(value: &Value) -> Result<Module, String> {
    let src = value
        .get("src")
        .and_then(Value::as_str)
        .ok_or("copy: missing `src`")?
        .to_string();
    let dest = value
        .get("dest")
        .and_then(Value::as_str)
        .ok_or("copy: missing `dest`")?
        .to_string();
    Ok(Module::Copy { src, dest })
}

fn parse_service(value: &Value) -> Result<Module, String> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or("service: missing `name`")?
        .to_string();
    let state = match value.get("state").and_then(Value::as_str) {
        Some("started") | None => ServiceState::Started,
        Some("stopped") => ServiceState::Stopped,
        Some("restarted") => ServiceState::Restarted,
        Some("enabled") => ServiceState::Enabled,
        Some("disabled") => ServiceState::Disabled,
        Some(other) => return Err(format!("service: unknown state `{other}`")),
    };
    Ok(Module::Service { name, state })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_small_playbook() {
        let yaml = r#"
name: provision-pi
hosts: [pi-1, "tag:lab"]
tasks:
  - name: update apt cache
    apt: { update: true }
  - apt: { name: nginx, state: present }
  - shell: "echo hi"
  - service: { name: nginx, state: restarted }
"#;
        let playbook = parse(yaml).expect("parse");
        assert_eq!(playbook.name, "provision-pi");
        assert_eq!(playbook.hosts, vec!["pi-1", "tag:lab"]);
        assert_eq!(playbook.tasks.len(), 4);
        assert_eq!(playbook.tasks[0].name, "update apt cache");
        assert_eq!(playbook.tasks[1].name, "apt");
    }

    #[test]
    fn apt_translates_update_install_and_upgrade_in_order() {
        let module = Module::Apt {
            name: Some("nginx".into()),
            state: PackageState::Present,
            update: true,
            upgrade: true,
        };
        let command = module.to_posix_command().expect("command");
        assert!(command.contains("apt-get update -y && apt-get upgrade -y && apt-get install -y nginx"));
    }

    #[test]
    fn service_restart_becomes_systemctl_restart() {
        let module = Module::Service {
            name: "nginx".into(),
            state: ServiceState::Restarted,
        };
        assert_eq!(module.to_posix_command().unwrap(), "systemctl restart nginx");
    }

    #[test]
    fn service_restart_becomes_restart_service_on_windows() {
        let module = Module::Service {
            name: "spooler".into(),
            state: ServiceState::Restarted,
        };
        assert_eq!(
            module.to_windows_command().unwrap(),
            "Restart-Service -Name 'spooler'"
        );
    }

    #[test]
    fn rejects_a_task_with_two_modules() {
        let yaml = "hosts: [a]\ntasks:\n  - shell: echo hi\n    apt: { name: nginx }\n";
        let error = parse(yaml).unwrap_err();
        assert!(error.contains("more than one module"));
    }

    #[test]
    fn download_command_posix_quotes_url_and_dest() {
        let cmd = download_command_posix("https://host/a b.txt", "/tmp/a b.txt");
        assert_eq!(cmd, "curl -fsSL 'https://host/a b.txt' -o '/tmp/a b.txt'");
    }

    #[test]
    fn download_command_windows_quotes_url_and_dest() {
        let cmd = download_command_windows("https://host/it's.txt", "C:\\tmp\\f.txt");
        assert_eq!(
            cmd,
            "Invoke-WebRequest -Uri 'https://host/it''s.txt' -OutFile 'C:\\tmp\\f.txt'"
        );
    }

    #[test]
    fn rejects_a_task_with_no_module() {
        let yaml = "hosts: [a]\ntasks:\n  - name: do nothing\n";
        let error = parse(yaml).unwrap_err();
        assert!(error.contains("no module given"));
    }

    #[test]
    fn rejects_empty_hosts_or_tasks() {
        assert!(parse("hosts: []\ntasks: [{shell: x}]\n").is_err());
        assert!(parse("hosts: [a]\ntasks: []\n").is_err());
    }

    #[test]
    fn copy_does_not_run_as_a_command() {
        let module = Module::Copy {
            src: "a".into(),
            dest: "b".into(),
        };
        assert!(!module.runs_as_command());
        assert!(module.to_posix_command().is_err());
    }
}
