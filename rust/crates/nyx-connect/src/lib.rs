pub mod ssh;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputChunk {
    pub stderr: bool,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Auth {
    Password {
        password: String,
    },
    PrivateKey {
        key_pem: String,
        passphrase: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: Auth,
}

#[async_trait::async_trait]
pub trait Connector: Send + Sync {
    async fn check(&self) -> Result<(), String>;

    async fn exec(
        &self,
        command: &str,
        on_chunk: &mut (dyn FnMut(OutputChunk) + Send),
    ) -> Result<ExecResult, String>;

    async fn upload(&self, data: &[u8], remote_path: &str) -> Result<(), String> {
        let _ = (data, remote_path);
        Err("this connection method has no direct file transfer".to_string())
    }
}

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

pub fn connector(method: Method, target: Target) -> Box<dyn Connector> {
    match method {
        Method::Ssh => Box::new(ssh::SshConnector::new(target)),
    }
}
