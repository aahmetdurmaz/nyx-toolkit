




use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: c2_agent::AgentArgs,
}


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
