//! Server logging: colourised lines in the terminal plus the same events in a
//! plain text file. `--debug` (or `C2_DEBUG=1`) turns on per-command and
//! per-frame tracing.

use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter};

/// Installs the global subscriber. The returned guard must stay alive for the
/// process lifetime so the file writer keeps flushing.
pub fn init(debug: bool, file: &Path) -> Option<WorkerGuard> {
    let level = if debug {
        "info,c2_server=debug,c2_registry=debug,c2_download=debug"
    } else {
        "info,c2_server=info"
    };
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let terminal = fmt::layer().with_target(false).with_level(true).compact();

    let opened = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file);
    match opened {
        Ok(handle) => {
            let (writer, guard) = tracing_appender::non_blocking(handle);
            let to_file = fmt::layer()
                .with_target(true)
                .with_ansi(false)
                .with_writer(writer);
            tracing_subscriber::registry()
                .with(filter)
                .with(terminal)
                .with(to_file)
                .init();
            Some(guard)
        }
        Err(error) => {
            tracing_subscriber::registry()
                .with(filter)
                .with(terminal)
                .init();
            eprintln!("log dosyasi acilamadi ({error}); sadece terminale yazilacak");
            None
        }
    }
}
