//! Stable machine identity for the agent id the server composes.

use std::process::Command;

fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// The hardware UUID where it is readable, the OS machine id otherwise.
pub fn machine_id() -> String {
    #[cfg(target_os = "windows")]
    {
        if let Some(uuid) = run(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystemProduct).UUID",
            ],
        ) {
            if !uuid.eq_ignore_ascii_case("ffffffff-ffff-ffff-ffff-ffffffffffff") {
                return uuid;
            }
        }
        if let Some(text) = run(
            "reg",
            &[
                "query",
                "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
                "/v",
                "MachineGuid",
            ],
        ) {
            if let Some(guid) = text.split("REG_SZ").nth(1) {
                return guid.trim().to_string();
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        for path in ["/sys/class/dmi/id/product_uuid", "/etc/machine-id"] {
            if let Ok(text) = std::fs::read_to_string(path) {
                let text = text.trim();
                if !text.is_empty() {
                    return text.to_string();
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(text) = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]) {
            if let Some(line) = text.lines().find(|line| line.contains("IOPlatformUUID")) {
                if let Some(uuid) = line.split('=').nth(1) {
                    return uuid.trim().trim_matches('"').to_string();
                }
            }
        }
    }

    // Last resort: hostname keeps the id stable enough to re-enroll.
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "agent".to_string())
}
