//! Agent logging: silent by default. `--debug` (or `C2_DEBUG=1`) prints
//! events to the agent's own terminal; the agent never writes a log file.

pub fn init(debug: bool) {
    if !debug {
        return;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,c2_agent=debug"));
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .with_writer(std::io::stderr)
        .compact()
        .with_env_filter(filter)
        .init();
}
