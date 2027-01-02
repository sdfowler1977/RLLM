//! The Layer 1 persistent workshop: REA as the library and the workshop.
//!
//! A workshop run iterates on workshop outputs — protocol grammars, class
//! models, secret-free blueprints, usage recipes, and white-room Rust
//! harness tool artifacts for the harness — never on REA's own source tree.
//! Every round is audited by five deterministic checks, scored on measured
//! signals, and kept or reverted against a last-known-good snapshot. The
//! run continues until every measured gate passes, a new capture is needed,
//! or the caller stops it; there is no fixed round cap.
//!
//! The hard boundary (G8.2): REA never executes a generated harness tool
//! against a live device. Control predictions stay `NotRun`; the only
//! sockets a run opens are the loopback replay mocks and the configured
//! model endpoints.
//!
//! The six tools are reachable from both the MCP dispatcher (the lane
//! registration in the service root) and the CLI dispatch table
//! (`workshop start|resume|status|ingest-capture|stop|blueprints`), the
//! same engine behind both.

use crate::Json;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "sanitize.rs"]
pub mod sanitize;
#[path = "store.rs"]
pub mod store;
#[path = "routing.rs"]
pub mod routing;
#[path = "llm_client.rs"]
pub mod llm_client;
#[path = "codegen.rs"]
pub mod codegen;
#[path = "mock.rs"]
pub mod mock;
#[path = "audit.rs"]
pub mod audit;
#[path = "scoring.rs"]
pub mod scoring;
#[path = "engine.rs"]
pub mod engine;

#[cfg(test)]
#[path = "tests.rs"]
pub mod tests;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &[
    "workshop_start",
    "workshop_resume",
    "workshop_status",
    "workshop_ingest_capture",
    "workshop_stop",
    "workshop_list_blueprints",
];

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The lane dispatcher. Every tool name the lane publishes is handled
/// here; any other name is refused by name.
pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    match tool {
        "workshop_start" => engine::start(args),
        "workshop_resume" => engine::resume(args),
        "workshop_status" => engine::status(args),
        "workshop_ingest_capture" => engine::ingest_capture(args),
        "workshop_stop" => engine::stop(args),
        "workshop_list_blueprints" => engine::list_blueprints(args),
        other => Err(format!("{other} is not provided by the workshop lane")),
    }
}

// ---------------------------------------------------------------------------
// The data root.
//
// Workshop state lives strictly under <data root>/workshop/. The data root
// resolves through the product's own chain — an explicit REA_DATA_DIR, then
// $XDG_DATA_HOME/rea — and never through a hard-coded home path. Tests
// override it thread-locally so parallel test threads never share a root
// (the exploration journal's harness discipline); the override is invisible
// outside `cfg(test)`.
// ---------------------------------------------------------------------------

thread_local! {
    static TEST_DATA_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Point this thread's workshop data root at `root` (test harness only).
/// `None` clears the override and the chain resolves again.
#[cfg(test)]
pub fn set_test_data_root(root: Option<PathBuf>) {
    TEST_DATA_ROOT.with(|slot| *slot.borrow_mut() = root);
}

/// The data root for this process (or thread, under the test override).
pub fn data_root() -> PathBuf {
    #[cfg(test)]
    {
        let overridden = TEST_DATA_ROOT.with(|slot| slot.borrow().clone());
        if let Some(root) = overridden {
            return root;
        }
    }
    if let Some(value) = std::env::var_os("REA_DATA_DIR") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = std::env::var_os("XDG_DATA_HOME") {
        if !value.is_empty() {
            return PathBuf::from(value).join("rea");
        }
    }
    PathBuf::from("analysis-data")
}

/// The workshop root: every persistent workshop byte lives under it.
pub fn workshop_root() -> PathBuf {
    data_root().join("workshop")
}

static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Mint one run id. The nanosecond clock, the process id and a process-wide
/// counter keep parallel starts, repeated starts and separate processes off
/// each other's runs. No version token appears in the id.
pub fn mint_run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let count = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("wsr-{}-{}-{}", nanos, std::process::id(), count)
}

/// The current moment as milliseconds since the unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// The text of one argument, trimmed. An absent or non-text value is empty.
pub fn text(args: &Json, key: &str) -> String {
    args.get(key)
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or("")
        .trim()
        .to_owned()
}

/// A boolean argument, with the default the caller did not name.
pub fn flag(args: &Json, key: &str, default: bool) -> bool {
    match args.get(key) {
        Ok(Json::Bool(value)) => *value,
        _ => default,
    }
}

/// A numeric argument, with the default the caller did not name.
pub fn number(args: &Json, key: &str, default: u64) -> u64 {
    match args.get(key) {
        Ok(Json::Num(raw)) | Ok(Json::Str(raw)) => raw.parse::<u64>().unwrap_or(default),
        _ => default,
    }
}

/// The strings of one array argument.
pub fn texts(args: &Json, key: &str) -> Vec<String> {
    let Ok(items) = args.get(key).and_then(|value| value.array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.text().ok().map(|value| value.to_owned()))
        .collect()
}

/// One object argument, or an empty object.
pub fn object(args: &Json, key: &str) -> Json {
    match args.get(key) {
        Ok(Json::Obj(fields)) => Json::Obj(fields.clone()),
        _ => Json::Obj(crate::JsonObject::new()),
    }
}

/// Read one path safely: a path that does not resolve reads as absent.
pub fn read_json(path: &Path) -> Option<Json> {
    let bytes = std::fs::read(path).ok()?;
    crate::parse(&String::from_utf8_lossy(&bytes)).ok()
}

/// The class-slug bound: a lowercase slug, hyphens and digits allowed.
/// Slugs name directories, so the bound is the directory-safety bound.
pub fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|item| item.is_ascii_lowercase() || item.is_ascii_digit() || item == '-' || item == '_')
        && value.chars().next().is_some_and(|item| item.is_ascii_lowercase() || item.is_ascii_digit())
}