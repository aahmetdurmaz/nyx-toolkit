
/// True when `path_text` names something that isn't really a file to
/// remove: an already-deleted inode (Linux appends `(deleted)` to the
/// `/proc/self/exe` link once the backing file is gone) or an in-memory
/// `memfd` image that was never on disk to begin with.
fn should_skip(path_text: &str) -> bool {
    path_text.contains("(deleted)") || path_text.starts_with("/memfd:")
}

pub fn arm() {
    let Ok(path) = std::env::current_exe() else {
        return;
    };
    let path = path.canonicalize().unwrap_or(path);
    let text = path.to_string_lossy().to_string();
    if should_skip(&text) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_an_already_deleted_inode() {
        assert!(should_skip("/usr/bin/nyx-agent (deleted)"));
    }

    #[test]
    fn skips_a_memfd_image() {
        assert!(should_skip("/memfd:nyx (deleted)"));
    }

    #[test]
    fn does_not_skip_a_real_path() {
        assert!(!should_skip("/opt/nyx/nyx-agent"));
        assert!(!should_skip("C:\\nyx\\nyx-agent.exe"));
    }
}
