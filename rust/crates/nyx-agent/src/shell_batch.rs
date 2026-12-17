
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchState {
    Done,
    Error,
    Timeout,
}

#[derive(Debug, Clone)]
pub struct BatchResult {
    pub state: BatchState,
    pub exit_code: Option<i64>,
    pub output: String,
    pub truncated: bool,
}

pub struct BatchShell {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    timeout: Duration,
    max_output: usize,
}

impl BatchShell {
    pub fn new() -> Self {
        Self::with_options(Duration::from_secs(300), 8 * 1024 * 1024)
    }

    pub fn with_options(timeout: Duration, max_output: usize) -> Self {
        Self {
            child: None,
            stdin: None,
            rx: None,
            timeout,
            max_output,
        }
    }

    async fn start(&mut self) -> std::io::Result<()> {
        let mut child = shell_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(read_into(stdout, tx.clone()));
        tokio::spawn(read_into(stderr, tx));
        #[cfg(windows)]
        {
            stdin
                .write_all(
                    b"[Console]::OutputEncoding=[Text.Encoding]::UTF8;$OutputEncoding=[Text.Encoding]::UTF8\n",
                )
                .await?;
            stdin.flush().await?;
        }
        self.child = Some(child);
        self.stdin = Some(stdin);
        self.rx = Some(rx);
        Ok(())
    }

    async fn reset(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.stdin = None;
        self.rx = None;
    }

    pub async fn kill(&mut self) {
        self.reset().await;
    }

    pub async fn run(&mut self, cmd: &str, task_id: u64) -> BatchResult {
        if self.child.is_none() && self.start().await.is_err() {
            return BatchResult {
                state: BatchState::Error,
                exit_code: None,
                output: String::new(),
                truncated: false,
            };
        }

        let nonce = format!("{:08x}", rand::random::<u32>());
        let marker = format!("__DONE_{task_id}_{nonce}__");
        let mut rx = self.rx.take().expect("reader");
        while rx.try_recv().is_ok() {}
        {
            let stdin = self.stdin.as_mut().expect("stdin");
            let script = command_script(cmd, &marker);
            if stdin.write_all(script.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                self.reset().await;
                return BatchResult {
                    state: BatchState::Error,
                    exit_code: None,
                    output: String::new(),
                    truncated: false,
                };
            }
        }

        let mut job = Job::new(marker, self.max_output);
        let deadline = tokio::time::sleep(self.timeout);
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                chunk = rx.recv() => {
                    match chunk {
                        Some(bytes) => {
                            if let Some(code) = job.push(&bytes) {
                                self.rx = Some(rx);
                                return job.finish(code);
                            }
                        }
                        None => {
                            drop(rx);
                            self.reset().await;
                            return job.fail();
                        }
                    }
                }
                _ = &mut deadline => {
                    drop(rx);
                    self.reset().await;
                    return job.timeout();
                }
            }
        }
    }
}

impl Default for BatchShell {
    fn default() -> Self {
        Self::new()
    }
}

fn shell_command() -> Command {
    #[cfg(windows)]
    {
        let mut command = Command::new("powershell.exe");
        command.args(["-NoLogo", "-NoProfile", "-Command", "-"]);
        command
    }
    #[cfg(not(windows))]
    {
        let program = std::env::var("NYX_SHELL")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "/bin/sh".to_string());
        Command::new(program)
    }
}

fn command_script(cmd: &str, marker: &str) -> String {
    #[cfg(windows)]
    {
        format!("{cmd}\nWrite-Output \"{marker} $LASTEXITCODE\"\n")
    }
    #[cfg(not(windows))]
    {
        format!("{cmd}\nprintf '{marker} %s\\n' \"$?\"\n")
    }
}

async fn read_into(mut reader: impl AsyncRead + Unpin, tx: mpsc::UnboundedSender<Vec<u8>>) {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                if tx.send(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
        }
    }
}

struct Job {
    marker: String,
    output: Vec<u8>,
    scan: Vec<u8>,
    truncated: bool,
    max_output: usize,
}

impl Job {
    fn new(marker: String, max_output: usize) -> Self {
        Self {
            marker,
            output: Vec::new(),
            scan: Vec::new(),
            truncated: false,
            max_output,
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Option<i64> {
        if self.output.len() < self.max_output {
            let room = self.max_output - self.output.len();
            let take = room.min(chunk.len());
            self.output.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
            }
        } else {
            self.truncated = true;
        }

        self.scan.extend_from_slice(chunk);
        if self.scan.len() > 131_072 {
            let excess = self.scan.len() - 65_536;
            self.scan.drain(..excess);
        }

        let text = String::from_utf8_lossy(&self.scan);
        find_sentinel(&text, &self.marker)
    }

    fn finish(self, exit_code: i64) -> BatchResult {
        let text = String::from_utf8_lossy(&self.output).into_owned();
        BatchResult {
            state: BatchState::Done,
            exit_code: Some(exit_code),
            output: remove_marker_line(&text, &self.marker),
            truncated: self.truncated,
        }
    }

    fn fail(self) -> BatchResult {
        BatchResult {
            state: BatchState::Error,
            exit_code: None,
            output: String::from_utf8_lossy(&self.output).into_owned(),
            truncated: self.truncated,
        }
    }

    fn timeout(self) -> BatchResult {
        BatchResult {
            state: BatchState::Timeout,
            exit_code: None,
            output: String::from_utf8_lossy(&self.output).into_owned(),
            truncated: self.truncated,
        }
    }
}

pub fn find_sentinel(text: &str, marker: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut search = 0usize;
    while let Some(found) = text[search..].find(marker) {
        let index = search + found;
        let boundary = index == 0 || bytes[index - 1] == b'\n';
        if boundary {
            let rest = &bytes[index + marker.len()..];
            let mut cursor = 0usize;
            while cursor < rest.len() && rest[cursor] == b' ' {
                cursor += 1;
            }
            let negative = cursor < rest.len() && rest[cursor] == b'-';
            if negative {
                cursor += 1;
            }
            let mut code = 0i64;
            let mut digits = false;
            while cursor < rest.len() && rest[cursor].is_ascii_digit() {
                digits = true;
                code = code * 10 + i64::from(rest[cursor] - b'0');
                cursor += 1;
            }
            if negative && digits {
                code = -code;
            }
            let tail = &rest[cursor..];
            if tail.starts_with(b"\r\n") || tail.starts_with(b"\n") {
                return Some(code);
            }
        }
        search = index + marker.len();
    }
    None
}

fn remove_marker_line(text: &str, marker: &str) -> String {
    let Some(index) = text.find(marker) else {
        return text.to_string();
    };
    let start = text[..index].rfind('\n').map(|pos| pos + 1).unwrap_or(0);
    let end = text[index..]
        .find('\n')
        .map(|offset| index + offset + 1)
        .unwrap_or(text.len());
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..start]);
    out.push_str(&text[end..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn shell() -> BatchShell {
        BatchShell::new()
    }

    #[tokio::test]
    async fn runs_command_and_reports_exit_code() {
        let mut shell = shell().await;
        let result = shell.run("Write-Output \"hi\"", 1).await;
        assert_eq!(result.state, BatchState::Done);
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.output.trim(), "hi");
        shell.kill().await;
    }

    #[tokio::test]
    async fn keeps_cd_state_between_commands() {
        let mut shell = shell().await;
        shell.run("cd C:\\", 1).await;
        let result = shell.run("(Get-Location).Path", 2).await;
        assert_eq!(result.output.trim(), "C:\\");
        shell.kill().await;
    }

    #[tokio::test]
    async fn carries_native_exit_code() {
        let mut shell = shell().await;
        let result = shell.run("cmd /c exit 3", 1).await;
        assert_eq!(result.exit_code, Some(3));
        shell.kill().await;
    }

    #[tokio::test]
    async fn timeout_restarts_the_shell() {
        let mut shell = BatchShell::with_options(Duration::from_millis(300), 8 * 1024 * 1024);
        let result = shell.run("Start-Sleep -Seconds 10", 1).await;
        assert_eq!(result.state, BatchState::Timeout);
        let next = shell.run("Write-Output \"alive\"", 2).await;
        assert_eq!(next.output.trim(), "alive");
        shell.kill().await;
    }

    #[tokio::test]
    async fn sentinel_like_output_does_not_finish_early() {
        let mut shell = shell().await;
        let result = shell.run("Write-Output \"__DONE_1_dead__ 0\"", 1).await;
        assert_eq!(result.state, BatchState::Done);
        assert_eq!(result.exit_code, Some(0));
        assert!(result.output.contains("__DONE_1_dead__ 0"));
        shell.kill().await;
    }

    #[tokio::test]
    async fn large_output_is_truncated() {
        let mut shell = shell().await;
        let result = shell.run("$s = \"x\" * 9000000; Write-Output $s", 1).await;
        assert!(result.output.len() <= 8 * 1024 * 1024);
        assert!(result.truncated);
        shell.kill().await;
    }

    #[test]
    fn sentinel_parser_requires_a_complete_line() {
        assert_eq!(find_sentinel("__DONE_1_ab__ 0\n", "__DONE_1_ab__"), Some(0));
        assert_eq!(
            find_sentinel("x\n__DONE_1_ab__ 7\r\n", "__DONE_1_ab__"),
            Some(7)
        );
        assert_eq!(find_sentinel("__DONE_1_ab__ 7", "__DONE_1_ab__"), None);
        assert_eq!(find_sentinel("a__DONE_1_ab__ 7\n", "__DONE_1_ab__"), None);
        assert_eq!(find_sentinel("__DONE_1_ab2__ 7\n", "__DONE_1_ab__"), None);
    }
}
