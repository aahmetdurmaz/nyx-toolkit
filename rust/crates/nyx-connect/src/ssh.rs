//! SSH connector: runs commands on Linux/Unix hosts (Raspberry Pi and
//! friends) that have no nyx-agent installed, using password or private-key
//! auth.

use std::sync::Arc;

use russh::client::{self, Handle};
use russh::{ChannelMsg, Disconnect};

use crate::{Auth, Connector, ExecResult, OutputChunk, Target};

pub struct SshConnector {
    target: Target,
}

impl SshConnector {
    pub fn new(target: Target) -> Self {
        Self { target }
    }

    async fn connect(&self) -> Result<Handle<ClientHandler>, String> {
        let config = Arc::new(client::Config::default());
        let addr = (self.target.host.as_str(), self.target.port);
        let mut session = client::connect(config, addr, ClientHandler)
            .await
            .map_err(|error| format!("connect {}:{}: {error}", self.target.host, self.target.port))?;

        let authenticated = match &self.target.auth {
            Auth::Password { password } => session
                .authenticate_password(&self.target.user, password)
                .await
                .map_err(|error| format!("auth: {error}"))?,
            Auth::PrivateKey { key_pem, passphrase } => {
                let key_pair = russh_keys::decode_secret_key(key_pem, passphrase.as_deref())
                    .map_err(|error| format!("private key: {error}"))?;
                session
                    .authenticate_publickey(&self.target.user, Arc::new(key_pair))
                    .await
                    .map_err(|error| format!("auth: {error}"))?
            }
        };
        if !authenticated {
            return Err("authentication rejected".to_string());
        }
        Ok(session)
    }
}

struct ClientHandler;

#[async_trait::async_trait]
impl client::Handler for ClientHandler {
    type Error = russh::Error;

    // First connection to a device: trust on first use. Host-key pinning is
    // left for a follow-up once there is somewhere to store the fingerprint.
    async fn check_server_key(
        &mut self,
        _server_public_key: &russh_keys::key::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[async_trait::async_trait]
impl Connector for SshConnector {
    async fn check(&self) -> Result<(), String> {
        let session = self.connect().await?;
        let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
        Ok(())
    }

    async fn exec(
        &self,
        command: &str,
        on_chunk: &mut (dyn FnMut(OutputChunk) + Send),
    ) -> Result<ExecResult, String> {
        let session = self.connect().await?;
        let mut channel = session
            .channel_open_session()
            .await
            .map_err(|error| format!("channel: {error}"))?;
        channel
            .exec(true, command)
            .await
            .map_err(|error| format!("exec: {error}"))?;

        let mut result = ExecResult::default();
        loop {
            let Some(message) = channel.wait().await else {
                break;
            };
            match message {
                ChannelMsg::Data { data } => {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    on_chunk(OutputChunk {
                        stderr: false,
                        data: text.clone(),
                    });
                    result.stdout.push_str(&text);
                }
                ChannelMsg::ExtendedData { data, .. } => {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    on_chunk(OutputChunk {
                        stderr: true,
                        data: text.clone(),
                    });
                    result.stderr.push_str(&text);
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    result.exit_code = Some(exit_status as i32);
                }
                // Servers commonly send EOF *before* the exit-status request
                // (data, eof, exit-status, close): breaking on EOF would
                // drop the exit code and read every successful command as
                // failed. Only a real channel close ends the loop.
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
        Ok(result)
    }

    async fn upload(&self, data: &[u8], remote_path: &str) -> Result<(), String> {
        let session = self.connect().await?;
        let channel = session
            .channel_open_session()
            .await
            .map_err(|error| format!("channel: {error}"))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|error| format!("sftp subsystem: {error}"))?;
        let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .map_err(|error| format!("sftp handshake: {error}"))?;
        sftp.write(remote_path, data)
            .await
            .map_err(|error| format!("sftp write {remote_path}: {error}"))?;
        let _ = sftp.close().await;
        let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
        Ok(())
    }
}
