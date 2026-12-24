use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: nyx_agent::AgentArgs,
}

/// Reads the agent arguments from the process environment (`NYX_SERVER`,
/// `NYX_TOKEN`, `NYX_TRANSPORT`, `NYX_ID`, `NYX_GATEWAY`, ...) and starts the
/// agent on a background thread. Returns immediately.
///
/// A remote `LoadLibrary` call resolves DLL imports before calling the exported
/// function, so an empty parameter list is the most portable entry point.
#[no_mangle]
pub extern "system" fn AgentStart() -> u32 {
    let _ = std::fs::write(
        std::env::temp_dir().join("nyx_agent_started.txt"),
        format!("pid={} args={:?}", std::process::id(), std::env::args().collect::<Vec<_>>()),
    );
    std::thread::spawn(|| {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return,
        };
        let args = Cli::parse_from(["nyx-agent"]).args;
        runtime.block_on(nyx_agent::run(args));
    });
    0
}

/// Same as [`AgentStart`] but takes the target-visible pointer to a
/// NUL-terminated UTF-8 argument line (space-separated agent flags) that a
/// caller can place in the target process before calling it.
///
/// # Safety
/// `args` must be null or point to a NUL-terminated byte string valid for the
/// duration of this call.
#[no_mangle]
pub unsafe extern "system" fn AgentStartArgs(args: *const u8) -> u32 {
    let parsed: Vec<String> = if args.is_null() {
        Vec::new()
    } else {
        let mut len = 0usize;
        while *args.add(len) != 0 {
            len += 1;
        }
        let text = std::slice::from_raw_parts(args, len);
        String::from_utf8_lossy(text)
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return,
        };
        let mut argv = vec!["nyx-agent".to_string()];
        argv.extend(parsed);
        let args = Cli::parse_from(argv).args;
        runtime.block_on(nyx_agent::run(args));
    });
    0
}
