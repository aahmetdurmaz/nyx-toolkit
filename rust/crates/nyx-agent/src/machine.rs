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

    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn mac_address() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            let mut names: Vec<String> = entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect();
            names.sort();
            for name in names {
                if name == "lo" {
                    continue;
                }
                let path = format!("/sys/class/net/{name}/address");
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let mac = text.trim().to_ascii_lowercase();
                    if !mac.is_empty()
                        && mac != "00:00:00:00:00:00"
                        && mac.bytes().any(|b| b != b'0' && b != b':')
                    {
                        return mac;
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(text) = run("getmac", &["/fo", "csv", "/nh"]) {
            for line in text.lines() {
                let candidate = line
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .replace('-', ":")
                    .to_ascii_lowercase();
                if candidate.len() == 17 && candidate.matches(':').count() == 5 {
                    return candidate;
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(text) = run("ifconfig", &["-a"]) {
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("ether ") {
                    return rest.trim().to_ascii_lowercase();
                }
            }
        }
    }

    String::new()
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "agent".to_string())
}
