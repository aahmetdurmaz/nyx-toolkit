//! Agentless connectors: run commands on a host without a nyx-agent installed.
//!
//! The server talks to the host directly over a transport such as SSH.
//! `Connector` is the common interface; `ssh` provides the first
//! implementation. Future methods (WinRM, ...) plug in the same way.

pub mod ssh;

use serde::{Deserialize, Serialize};

/// One chunk of live output from a running command, plus which stream it
/// came from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputChunk {
    pub stderr: bool,
    pub data: String,
}

/// Final result of a command that has finished running.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// How to authenticate to an agentless host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Auth {
    Password { password: String },
    PrivateKey { key_pem: String, passphrase: Option<String> },
}

/// Connection parameters for an agentless host, independent of method.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: Auth,
}

/// A connection method pluggable into the agentless fleet (SSH today,
/// WinRM/SMB later). One instance is bound to one target.
#[async_trait::async_trait]
pub trait Connector: Send + Sync {
    /// Try to connect and authenticate. Returns Ok(()) only when the host is
    /// truly reachable and the credentials work — this is what backs the
    /// "connectable" check.
    async fn check(&self) -> Result<(), String>;

    /// Run one command to completion, streaming chunks of output to `on_chunk`
    /// as they arrive and returning the final collected result.
    async fn exec(
        &self,
        command: &str,
        on_chunk: &mut (dyn FnMut(OutputChunk) + Send),
    ) -> Result<ExecResult, String>;

    /// Upload `data` to `remote_path` on the target, where the method
    /// supports a direct file channel (SFTP over SSH). Methods that don't
    /// (none yet) return an error; the caller falls back to staging the
    /// file through object storage and running a download command instead.
    async fn upload(&self, data: &[u8], remote_path: &str) -> Result<(), String> {
        let _ = (data, remote_path);
        Err("this connection method has no direct file transfer".to_string())
    }
}

/// The connection method named on a device record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Ssh,
}

impl Method {
    pub fn parse(name: &str) -> Option<Method> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ssh" => Some(Method::Ssh),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Method::Ssh => "ssh",
        }
    }
}

/// Build the connector for a target's method. The only call site that needs
/// to grow when a new method (WinRM, ...) is added.
pub fn connector(method: Method, target: Target) -> Box<dyn Connector> {
    match method {
        Method::Ssh => Box::new(ssh::SshConnector::new(target)),
    }
}
