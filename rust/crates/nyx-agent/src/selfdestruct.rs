
pub fn arm() {
    let Ok(path) = std::env::current_exe() else {
        return;
    };
    let path = path.canonicalize().unwrap_or(path);
    let text = path.to_string_lossy().to_string();
    if text.contains("(deleted)") || text.starts_with("/memfd:") {
        return;
    }

    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = format!(
            "for ($i = 0; $i -lt 3600; $i++) {{ try {{ Remove-Item -LiteralPath '{}' -Force -ErrorAction Stop; break }} catch {{ Start-Sleep -Seconds 2 }} }}",
            text.replace('\'', "''")
        );
        let _ = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}
