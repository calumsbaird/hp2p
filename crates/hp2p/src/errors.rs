//! Automatic error reports: when something fails, the client posts a short report to the
//! Worker's telemetry (`POST /errors`), so the operator can see what broke and reproduce it.
//!
//! A report holds an error code, the component and version, the platform, the stage of the
//! connection ladder it failed at, a random id for this run, a short message and the last
//! few lines of the session log. The Worker strips anything that looks like an IP address,
//! a pairing code or a key before storing it, and keeps it for 30 days. Nothing else is
//! sent: no file names or contents, no peer names, no addresses.
//!
//! Turn it off with `HP2P_NO_REPORTS=1` or `HP2P_NO_ERROR_REPORTS=1` (native), `hp2p up
//! --no-reports`, or [`set_enabled`]. That also stops the per-session connection reports.
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use web_time::{Duration, Instant};

const LOG_LINES: usize = 40;
const SEND_LINES: usize = 30;
/// The same error code is sent at most once per this long, per process.
const THROTTLE: Duration = Duration::from_secs(600);

static LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static SENT: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static DISABLED: AtomicBool = AtomicBool::new(false);
static RUN: OnceLock<String> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();

/// Turn automatic error reports on or off for this process.
pub fn set_enabled(on: bool) {
    DISABLED.store(!on, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    #[cfg(not(target_family = "wasm"))]
    for k in ["HP2P_NO_REPORTS", "HP2P_NO_ERROR_REPORTS"] {
        if std::env::var(k)
            .map(|v| !v.is_empty() && v != "0")
            .unwrap_or(false)
        {
            return false;
        }
    }
    !DISABLED.load(Ordering::Relaxed)
}

/// A random id for this run, so the reports from one run can be told apart.
pub fn run_id() -> &'static str {
    RUN.get_or_init(|| {
        let b: [u8; 6] = rand::random();
        data_encoding::HEXLOWER.encode(&b)
    })
}

/// Add a line to the log that goes with error reports. The session's events go here.
pub fn log(line: impl Into<String>) {
    let start = *START.get_or_init(Instant::now);
    let mut line = line.into();
    line.truncate(200);
    let mut l = LOG.lock().unwrap();
    if l.len() == LOG_LINES {
        l.pop_front();
    }
    l.push_back(format!("+{:.1}s {line}", start.elapsed().as_secs_f64()));
}

/// The last lines of the log, oldest first.
pub fn tail() -> Vec<String> {
    let l = LOG.lock().unwrap();
    l.iter()
        .skip(l.len().saturating_sub(SEND_LINES))
        .cloned()
        .collect()
}

fn platform() -> String {
    #[cfg(target_family = "wasm")]
    {
        "wasm".into()
    }
    #[cfg(not(target_family = "wasm"))]
    {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }
}

/// What failed.
#[derive(Debug, Clone)]
pub struct ErrorReport {
    /// Short and stable, like `pair.join` or `session.reconnect`: reports group by it.
    pub code: String,
    /// `daemon`, `cli`, `node` (hp2p-node), `browser` or `page`.
    pub component: String,
    /// Where on the connection ladder it failed: `pairing`, `relay`, `upgrade`, `session`,
    /// `stream` or `local`.
    pub stage: String,
    pub message: String,
}

impl ErrorReport {
    pub fn new(code: &str, component: &str, stage: &str, err: &anyhow::Error) -> Self {
        Self {
            code: code.into(),
            component: component.into(),
            stage: stage.into(),
            message: format!("{err:#}"),
        }
    }
}

fn throttled(code: &str) -> bool {
    let mut sent = SENT.get_or_init(Default::default).lock().unwrap();
    let now = Instant::now();
    match sent.get(code) {
        Some(t) if now.duration_since(*t) < THROTTLE => true,
        _ => {
            sent.insert(code.to_string(), now);
            false
        }
    }
}

/// The JSON body of a report.
pub fn body(r: &ErrorReport) -> serde_json::Value {
    let mut message = r.message.clone();
    message.truncate(400);
    serde_json::json!({
        "code": r.code,
        "component": r.component,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": platform(),
        "stage": r.stage,
        "session": run_id(),
        "message": message,
        "log": tail(),
    })
}

/// Post a report to the Worker at `worker` (its base URL). Does nothing when reports are
/// off, when `worker` is empty, or when the same code was sent in the last ten minutes.
pub async fn report(worker: &str, r: ErrorReport) {
    log(format!("error {}: {}", r.code, r.message));
    let worker = worker.trim_end_matches('/');
    if !enabled() || worker.is_empty() || throttled(&r.code) {
        return;
    }
    let url = format!("{worker}/errors");
    if let Err(e) = crate::platform::http_post_json(&url, &body(&r)).await {
        tracing::debug!("couldn't send the error report: {e:#}");
    }
}

/// Send a report in the background.
pub fn spawn_report(worker: &str, r: ErrorReport) {
    let worker = worker.to_string();
    crate::platform::spawn(async move { report(&worker, r).await });
}

/// Marks the stage of the connection ladder an error came from. It shows in the message
/// as a prefix ("pairing: ...") and [`stage_of`] reads it back.
#[derive(Debug, Clone, Copy)]
pub struct Stage(pub &'static str);

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// The stage an error was marked with, or `fallback`.
pub fn stage_of(err: &anyhow::Error, fallback: &'static str) -> &'static str {
    err.downcast_ref::<Stage>().map(|s| s.0).unwrap_or(fallback)
}
