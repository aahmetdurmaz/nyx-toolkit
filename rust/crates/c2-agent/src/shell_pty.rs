//! ConPTY-backed interactive shell (portable-pty), raw bytes in and out.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};

pub type DataCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

pub struct PtyShell {
    master: Box<dyn MasterPty + Send>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Box<dyn Child + Send + Sync>,
    pid: u32,
}

impl PtyShell {
    pub fn spawn(cols: u16, rows: u16, on_data: DataCallback) -> std::io::Result<Self> {
        let system = native_pty_system();
        let pair = system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(to_io)?;

        let mut command = CommandBuilder::new("powershell.exe");
        command.arg("-NoLogo");
        command.arg("-NoProfile");
        let child = pair.slave.spawn_command(command).map_err(to_io)?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(to_io)?;
        let writer: Arc<Mutex<Box<dyn Write + Send>>> =
            Arc::new(Mutex::new(pair.master.take_writer().map_err(to_io)?));
        let reply_writer = writer.clone();

        std::thread::spawn(move || {
            let mut buffer = [0u8; 8192];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        let chunk = &buffer[..count];
                        if chunk.windows(4).any(|window| window == b"\x1b[6n") {
                            // ConPTY asks the terminal for the cursor position;
                            // portable-pty does not answer it for us, and
                            // PSReadLine waits for the reply before drawing.
                            let mut writer = reply_writer.lock().expect("pty writer");
                            let _ = writer.write_all(b"\x1b[1;1R");
                            let _ = writer.flush();
                        }
                        on_data(chunk.to_vec());
                    }
                }
            }
        });

        let pid = child.process_id().unwrap_or(0);
        Ok(Self {
            master: pair.master,
            writer,
            child,
            pid,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn write(&mut self, data: &[u8]) {
        let mut writer = self.writer.lock().expect("pty writer");
        let _ = writer.write_all(data);
        let _ = writer.flush();
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let _ = self.master.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        });
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
    }
}

fn to_io(error: anyhow::Error) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn command_output_reaches_the_callback() {
        let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = buffer.clone();
        let mut shell = PtyShell::spawn(
            120,
            30,
            Arc::new(move |bytes| sink.lock().unwrap().extend_from_slice(&bytes)),
        )
        .expect("pty");

        // Echoed command must not contain the marker; only real output does.
        shell.write(b"Write-Output (\"PTY\" + \"OK\")\r");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if String::from_utf8_lossy(&buffer.lock().unwrap()).contains("PTYOK") {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(String::from_utf8_lossy(&buffer.lock().unwrap()).contains("PTYOK"));
        shell.kill();
    }

    #[test]
    fn resize_and_pid_are_available() {
        let mut shell = PtyShell::spawn(80, 20, Arc::new(|_| {})).expect("pty");
        assert!(shell.pid() > 0);
        shell.resize(100, 40);
        shell.kill();
    }
}
