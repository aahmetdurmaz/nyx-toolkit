//! Agent-side logging. Local stderr output only happens in debug mode (as
//! before), but every info-level-and-louder event is always captured and
//! made available to [`drain`], so the runtime can ship them to the server
//! for the UI's "what is this agent doing" view.

use std::sync::{Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

static CAPTURED: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();

fn captured() -> &'static Mutex<Vec<(String, String)>> {
    CAPTURED.get_or_init(|| Mutex::new(Vec::new()))
}

/// Take every line captured since the last call, oldest first, as
/// `(level, message)` pairs.
pub fn drain() -> Vec<(String, String)> {
    std::mem::take(&mut *captured().lock().expect("captured log lines"))
}

struct MessageVisitor<'a>(&'a mut String);

impl Visit for MessageVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else if self.0.is_empty() {
            let _ = write!(self.0, "{}={:?}", field.name(), value);
        } else {
            let _ = write!(self.0, " {}={:?}", field.name(), value);
        }
    }
}

struct CaptureLayer;

impl<S> Layer<S> for CaptureLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut message = String::new();
        event.record(&mut MessageVisitor(&mut message));
        let level = event.metadata().level().to_string().to_ascii_lowercase();
        captured().lock().expect("captured log lines").push((level, message));
        const MAX_BUFFERED: usize = 1000;
        let mut lines = captured().lock().expect("captured log lines");
        while lines.len() > MAX_BUFFERED {
            lines.remove(0);
        }
    }
}

pub fn init(debug: bool) {
    let stderr_level = if debug { LevelFilter::DEBUG } else { LevelFilter::OFF };
    tracing_subscriber::registry()
        .with(CaptureLayer.with_filter(LevelFilter::from_level(Level::INFO)))
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_level(true)
                .with_writer(std::io::stderr)
                .compact()
                .with_filter(stderr_level),
        )
        .init();
}
