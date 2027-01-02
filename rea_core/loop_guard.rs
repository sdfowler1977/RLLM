//! Advisory record for repeated tool calls and repeated failures.
//!
//! The record is a severity label, a count, and a reason. It never refuses a
//! call, never prompts, and never changes a result except for a listed
//! read-only tool: inside the time window, a repeat may return the prior body
//! when that body fits the output cap and a freshness token for the named
//! input files still matches. An argument that is blocked - a directory, a
//! missing path, one over the path cap - means the tool runs; arguments that
//! name zero files are certified by the time window alone. The stored token
//! is the one prepare took before dispatch; when a re-read after the call
//! differs from it, the slot stores empty freshness: a file-certified body
//! then runs live again, while a body with no file inputs stays certified by
//! the window. A string argument counts as a named input only when it is a
//! path: one that names a file through a path separator. A bare word that
//! happens to name a file in the working directory is not an input. The
//! window is not extended by a replay, and a replayed body is never stored
//! again. A failure drops the stored read slots; a cancellation drops only
//! the cancelled call's own slot. A live body that differs replaces the
//! stored body. A period-2 alternation of recent signatures is its own
//! advisory. The tool result is still returned.
//!
//! The read-only list is derived from the catalog: every row whose
//! annotations carry readOnlyHint true. A settings document or the
//! environment replaces the derived list when it is applied; the derived
//! baseline is re-established on every bind.
//!
//! A qualified three-part name and a listed forwarder both reduce to the inner
//! tool name. The failure streak is that inner name. A later success clears it.
//! Cancellation is neither a failure nor a success.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

pub const ARGUMENT_VALIDATION: &str =
    "loop guard argument validation kept the default after an invalid value";

#[used]
static ARGUMENT_VALIDATION_ANCHOR: &str = ARGUMENT_VALIDATION;

const LOG_CAP: usize = 1024 * 1024;
const MEMORY_CAP: usize = 256;
const MAP_CAP: usize = 1024;
const NAME_CAP: usize = 256;
const LIST_CAP: usize = 256;
const DEFAULT_REPEAT: u32 = 3;
const DEFAULT_FAILURE: u32 = 3;
const DEFAULT_WINDOW_MS: u32 = 30_000;
const DEFAULT_OUTPUT: usize = 65_536;
const DIGEST_CAP: u64 = 32 * 1024 * 1024;
const PATH_CAP: usize = 4096;
const RECENT_CAP: usize = 32;
const PENDING_CAP: usize = 64;

const CANCELLED: &str = "Request cancelled";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Plain,
    Read,
    Wait,
    Mutate,
}

struct Slot {
    count: u32,
    response: String,
    body: String,
    stored_at: SystemTime,
    freshness: String,
}

struct Advisory {
    severity: &'static str,
    count: u32,
    reason: String,
    tool: String,
    kind: &'static str,
}

struct Guard {
    loaded: bool,
    root: Option<PathBuf>,
    repeat_threshold: u32,
    failure_threshold: u32,
    require_response_match: bool,
    read_window_ms: u32,
    output_bytes: usize,
    read_tools: BTreeSet<String>,
    wait_tools: BTreeSet<String>,
    mutate_tools: BTreeSet<String>,
    forward_tools: BTreeSet<String>,
    repeats: BTreeMap<String, Slot>,
    failures: BTreeMap<String, u32>,
    advisories: VecDeque<String>,
    recent: VecDeque<String>,
    pending: VecDeque<(String, String)>,
    trace_full: bool,
}

/// Per-root guard worlds. A bind to root B must not wipe root A's slots or
/// document-configured tool sets; parallel tests and multi-root sessions each
/// keep their own state. Threads that called `bind_root` prefer that root;
/// worker threads that never bound fall back to the process-wide default root
/// set by the most recent bind (stdio/HTTP workers after `Shared::new`).
struct Store {
    default_root: Option<PathBuf>,
    unbound: Guard,
    roots: BTreeMap<PathBuf, Guard>,
}

thread_local! {
    static BOUND_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

struct GuardView {
    store: std::sync::MutexGuard<'static, Store>,
    key: Option<PathBuf>,
}

impl Deref for GuardView {
    type Target = Guard;
    fn deref(&self) -> &Guard {
        match &self.key {
            Some(root) => self.store.roots.get(root).expect("bound root inserted"),
            None => &self.store.unbound,
        }
    }
}

impl DerefMut for GuardView {
    fn deref_mut(&mut self) -> &mut Guard {
        match &self.key {
            Some(root) => self.store.roots.get_mut(root).expect("bound root inserted"),
            None => &mut self.store.unbound,
        }
    }
}

fn store_lock() -> std::sync::MutexGuard<'static, Store> {
    static SLOT: OnceLock<Mutex<Store>> = OnceLock::new();
    SLOT.get_or_init(|| {
        Mutex::new(Store {
            default_root: None,
            unbound: Guard::fresh(),
            roots: BTreeMap::new(),
        })
    })
    .lock()
    .unwrap_or_else(|poison| poison.into_inner())
}

fn resolve_key(store: &Store) -> Option<PathBuf> {
    BOUND_ROOT
        .with(|slot| slot.borrow().clone())
        .or_else(|| store.default_root.clone())
}

fn lock() -> GuardView {
    let mut store = store_lock();
    let key = resolve_key(&store);
    if let Some(ref root) = key {
        store.roots.entry(root.clone()).or_insert_with(|| {
            let mut guard = Guard::fresh();
            guard.root = Some(root.clone());
            guard
        });
    }
    GuardView { store, key }
}

impl Guard {
    fn fresh() -> Self {
        Self {
            loaded: false,
            root: None,
            repeat_threshold: DEFAULT_REPEAT,
            failure_threshold: DEFAULT_FAILURE,
            require_response_match: true,
            read_window_ms: DEFAULT_WINDOW_MS,
            output_bytes: DEFAULT_OUTPUT,
            read_tools: BTreeSet::new(),
            wait_tools: BTreeSet::new(),
            mutate_tools: BTreeSet::new(),
            forward_tools: BTreeSet::new(),
            repeats: BTreeMap::new(),
            failures: BTreeMap::new(),
            advisories: VecDeque::new(),
            recent: VecDeque::new(),
            pending: VecDeque::new(),
            trace_full: false,
        }
    }
}

pub fn argument_validation_line() -> &'static str {
    ARGUMENT_VALIDATION
}

pub fn bind_root(root: &Path) {
    let root_buf = root.to_path_buf();
    BOUND_ROOT.with(|slot| {
        *slot.borrow_mut() = Some(root_buf.clone());
    });
    {
        let mut store = store_lock();
        store.default_root = Some(root_buf.clone());
        let guard = store.roots.entry(root_buf.clone()).or_insert_with(|| {
            let mut guard = Guard::fresh();
            guard.root = Some(root_buf.clone());
            guard
        });
        guard.root = Some(root_buf);
    }
    // The catalog baseline and the environment are re-established on every
    // bind of this root: the derived read set always reflects the catalog, and
    // an operator who changes an REA_LOOP_GUARD_* variable and re-binds gets
    // the new value. Other roots' slots and settings stay intact. Notices stay
    // once-only per root.
    let first = first_load();
    apply_catalog(first);
    apply_env(first);
}

fn first_load() -> bool {
    let mut state = lock();
    if state.loaded {
        false
    } else {
        state.loaded = true;
        true
    }
}

pub fn trace_file() -> Option<PathBuf> {
    lock().root.as_ref().map(|root| root.join("work-trace").join("loop-guard.jsonl"))
}

pub fn recent_advisories() -> String {
    lock().advisories.iter().cloned().collect::<Vec<_>>().join("\n")
}

/// Clears in-memory counts and truncates the trace file. The next call still runs.
pub fn reset_counts() {
    // A thread that never bound a root (the session-document tests reset the
    // guard before their first exchange) must not wipe the slots of whatever
    // root another thread bound last: that is the process-wide default. Clear
    // only this thread's own bound root, or the never-bound guard.
    let mut store = store_lock();
    let bound = BOUND_ROOT.with(|slot| slot.borrow().clone());
    let state: &mut Guard = match bound {
        Some(root) => store.roots.entry(root.clone()).or_insert_with(|| {
            let mut guard = Guard::fresh();
            guard.root = Some(root);
            guard
        }),
        None => &mut store.unbound,
    };
    state.repeats.clear();
    state.failures.clear();
    state.advisories.clear();
    state.recent.clear();
    state.pending.clear();
    state.trace_full = false;
    if let Some(path) = state.root.as_ref().map(|root| root.join("work-trace").join("loop-guard.jsonl")) {
        if path.exists() {
            let _ = std::fs::write(&path, "");
        }
    }
}

/// Applies one settings object. Invalid fields fall back to the default and
/// are named in the returned notice list. The call that triggered a check is
/// never failed by this function.
#[export_name = "loop_guard_validate"]
pub fn validate(arguments: &str) -> String {
    ensure_loaded();
    apply_document(arguments)
}

/// Looks up a stored read body. `replay` is null unless the tool is listed as
/// read-only, the window is open, the stored body fits the output cap, and the
/// freshness token for the named input files still matches. A blocked input
/// means no replay; arguments that name zero files are certified by the time
/// window alone. This function does not store a body.
#[export_name = "loop_guard_prepare"]
pub fn prepare(tool: &str, parameters: &str) -> String {
    ensure_loaded();
    let (class, window, key, params) = {
        let state = lock();
        let (tool, params) = identity(&state, tool, parameters);
        let class = classify(&state, &tool);
        (class, state.read_window_ms, repeat_key(&tool, &params), params)
    };
    if class != Class::Read || window == 0 {
        return no_replay();
    }
    let Some(token) = freshness_token(&params) else {
        return no_replay();
    };
    let mut state = lock();
    record_pending(&mut state, &key, &token);
    let Some(slot) = state.repeats.get(&key) else {
        return no_replay();
    };
    if slot.body.is_empty() || slot.body.len() > state.output_bytes || slot.freshness != token {
        return no_replay();
    }
    let elapsed = SystemTime::now()
        .duration_since(slot.stored_at)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    if elapsed >= u128::from(state.read_window_ms) {
        return no_replay();
    }
    with_replay(&slot.body)
}

/// Records one finished call. `failed` is the tool's own outcome. A cancellation
/// string is ignored for the counts. The returned text always has `"blocked":false`.
/// A stored read body is written only from the response argument of a live call.
#[export_name = "loop_guard_execute"]
pub fn execute(tool: &str, parameters: &str, response: &str, failed: bool) -> String {
    ensure_loaded();
    let preview = {
        let state = lock();
        let (tool, params) = identity(&state, tool, parameters);
        let class = classify(&state, &tool);
        (tool, params, class)
    };
    let mut token = if !failed && preview.2 == Class::Read {
        freshness_token(&preview.1).unwrap_or_default()
    } else {
        String::new()
    };
    let mut state = lock();
    let (tool, params) = identity(&state, tool, parameters);
    let class = classify(&state, &tool);
    if (tool != preview.0 || params != preview.1 || class != preview.2) && !failed && class == Class::Read {
        token = freshness_token(&params).unwrap_or_default();
    }
    let key = repeat_key(&tool, &params);
    // The pre-dispatch token recorded by prepare names the representation the
    // call's inputs had before the tool ran. When the post-call re-read
    // differs, the produced body describes a representation that token no
    // longer names: store empty freshness so the next call runs live. A
    // blocked input has no pre-dispatch token and the same empty freshness
    // applies, but it never replays. Arguments that name zero files carry the
    // empty token by design, so their body stays certified by the time window.
    let token = match take_pending(&mut state, &key) {
        Some(pre) if pre != token => String::new(),
        Some(pre) => pre,
        None => String::new(),
    };
    if failed && response == CANCELLED {
        let repeat_count = state.repeats.get(&key).map(|slot| slot.count).unwrap_or(0);
        let failure_count = state.failures.get(&tool).copied().unwrap_or(0);
        // D6-S1: a cancellation drops only the cancelled call's own slot;
        // every other tool's read slot survives it.
        state.repeats.remove(&key);
        return finish(&tool, repeat_count, failure_count, None);
    }
    if failed {
        let count = {
            let entry = state.failures.entry(tool.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        trim_failures(&mut state.failures);
        let repeat_count = state.repeats.get(&key).map(|slot| slot.count).unwrap_or(0);
        drop_read_slots(&mut state);
        // D6-S2: a failure removes the failing tool's own alternation
        // evidence; the recent entries of every other tool survive it. The
        // signature's key prefix is the tool name, terminated by the NUL the
        // repeat key uses, and tool names carry no NUL, so the prefix match
        // is exact.
        let prefix = format!("{tool}\u{0}");
        state.recent.retain(|signature| !signature.starts_with(&prefix));
        let advisory = (count >= state.failure_threshold).then(|| Advisory {
            severity: severity(count, state.failure_threshold),
            count,
            reason: format!("repeated failure {tool} reached {count}"),
            tool: tool.clone(),
            kind: "failure",
        });
        return commit(&mut state, &tool, repeat_count, count, advisory);
    }

    state.failures.remove(&tool);
    let must_match = matches!(class, Class::Wait) || state.require_response_match;
    let mark = response_mark(response, state.output_bytes);
    let prior = state.repeats.get(&key).map(|slot| slot.response.clone());
    if let Some(prior_mark) = prior {
        let same = !must_match || prior_mark == mark;
        if same {
            let cap = state.output_bytes;
            if let Some(slot) = state.repeats.get_mut(&key) {
                slot.count = slot.count.saturating_add(1);
                if prior_mark != mark {
                    slot.response = mark.clone();
                    slot.body = stored_body(class, response, cap);
                    slot.stored_at = SystemTime::now();
                    slot.freshness = if class == Class::Read { token.clone() } else { String::new() };
                } else if class == Class::Read && slot.freshness != token {
                    slot.freshness = token;
                }
            }
        } else {
            insert_slot(&mut state, &key, class, response, &mark, token);
        }
    } else {
        insert_slot(&mut state, &key, class, response, &mark, token);
    }
    if class == Class::Mutate {
        drop_wait_slots(&mut state);
    }
    if class != Class::Read {
        drop_read_slots(&mut state);
    }
    trim_repeats(&mut state.repeats);
    let repeat_count = state.repeats.get(&key).map(|slot| slot.count).unwrap_or(0);
    let threshold = state.repeat_threshold;
    let repeat_advisory = (repeat_count >= threshold).then(|| Advisory {
        severity: severity(repeat_count, threshold),
        count: repeat_count,
        reason: if must_match {
            format!("repeated call {tool} reached {repeat_count} with the same arguments and the same response")
        } else {
            format!("repeated call {tool} reached {repeat_count} with the same arguments")
        },
        tool: tool.clone(),
        kind: "repeat",
    });
    let alternation = observe_alternation(&mut state, &tool, &key, &mark);
    if let Some(item) = &repeat_advisory {
        if alternation.is_some() {
            remember(&mut state, &render_advisory(item));
        }
    }
    let failure_count = state.failures.get(&tool).copied().unwrap_or(0);
    let shown = alternation.or(repeat_advisory);
    commit(&mut state, &tool, repeat_count, failure_count, shown)
}

/// Accounts for a replayed body. The body is not written, and `stored_at` is
/// not moved. A slot that was cleared after `prepare` stays cleared.
#[export_name = "loop_guard_record_replay"]
pub fn record_replay(tool: &str, parameters: &str, body: &str) -> String {
    ensure_loaded();
    let mut state = lock();
    let (tool, params) = identity(&state, tool, parameters);
    let key = repeat_key(&tool, &params);
    // A replayed call never reaches execute, so the pre-dispatch token this
    // call's prepare recorded is consumed here.
    take_pending(&mut state, &key);
    let mark = response_mark(body, state.output_bytes);
    let mut bumped = false;
    if let Some(slot) = state.repeats.get_mut(&key) {
        if slot.body == body {
            slot.count = slot.count.saturating_add(1);
            bumped = true;
        }
    }
    let repeat_count = state.repeats.get(&key).map(|slot| slot.count).unwrap_or(0);
    let threshold = state.repeat_threshold;
    let repeat_advisory = (bumped && repeat_count >= threshold).then(|| Advisory {
        severity: severity(repeat_count, threshold),
        count: repeat_count,
        reason: format!("repeated call {tool} reached {repeat_count} with the same arguments and the same response"),
        tool: tool.clone(),
        kind: "repeat",
    });
    let alternation = observe_alternation(&mut state, &tool, &key, &mark);
    if let Some(item) = &repeat_advisory {
        if alternation.is_some() {
            remember(&mut state, &render_advisory(item));
        }
    }
    let failure_count = state.failures.get(&tool).copied().unwrap_or(0);
    let shown = alternation.or(repeat_advisory);
    commit(&mut state, &tool, repeat_count, failure_count, shown)
}

pub fn replay_text(prepared: &str) -> Option<String> {
    let Node::Map(fields) = parse_value(prepared).ok()? else {
        return None;
    };
    match fields.iter().find(|(key, _)| key == "replay").map(|(_, value)| value) {
        Some(Node::Text(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn ensure_loaded() {
    let needs = first_load();
    if needs {
        apply_catalog(true);
        apply_env(true);
    }
}

const CATALOG_JSON: &str = include_str!("mcp_catalog.json");

/// Parses the embedded catalog once and returns the derived read-only names:
/// every row whose annotations carry readOnlyHint true, lowercased and bounded
/// like the configured sets. The derived rule is deliberately minimal: a row
/// without that annotation - or without annotations at all, as figure_out and
/// span_measure have - stays unclassified unless a document or the environment
/// configures it. destructiveHint is not derived because the MCP spec defaults
/// it to true, which would relabel nearly every row as Mutate. An unreadable
/// or malformed catalog yields None and the sets are left as they are.
fn catalog_read_tools() -> Option<BTreeSet<String>> {
    static DERIVED: OnceLock<Option<BTreeSet<String>>> = OnceLock::new();
    DERIVED.get_or_init(|| {
        let Node::Map(fields) = parse_value(CATALOG_JSON).ok()? else {
            return None;
        };
        let tools = match fields.iter().find(|(key, _)| key == "tools").map(|(_, value)| value) {
            Some(Node::List(items)) => items,
            _ => return None,
        };
        let mut names = BTreeSet::new();
        for row in tools {
            let Node::Map(row) = row else { continue };
            let read_only = row
                .iter()
                .find(|(key, _)| key == "annotations")
                .is_some_and(|(_, value)| match value {
                    Node::Map(annotations) => annotations
                        .iter()
                        .any(|(key, value)| key == "readOnlyHint" && matches!(value, Node::Bool(true))),
                    _ => false,
                });
            if !read_only {
                continue;
            }
            let name = match row.iter().find(|(key, _)| key == "name").map(|(_, value)| value) {
                Some(Node::Text(text)) => clean_name(text).to_lowercase(),
                _ => continue,
            };
            if name.is_empty() || name.len() > NAME_CAP || names.len() >= LIST_CAP {
                continue;
            }
            names.insert(name);
        }
        Some(names)
    })
    .clone()
}

/// Seeds the derived classification from the catalog (D1). The catalog is the
/// single source for the baseline and is re-applied on every bind; a document
/// or the environment replaces the derived list when it is applied after. A
/// malformed catalog notes the problem once and leaves the sets as they are.
fn apply_catalog(first: bool) {
    match catalog_read_tools() {
        Some(names) => {
            let mut state = lock();
            state.read_tools = names;
        }
        None => {
            if first {
                let mut state = lock();
                remember(&mut state, &notice_line("loop_guard_catalog"));
            }
        }
    }
}

fn apply_env(notices: bool) {
    let mut notes = Vec::new();
    {
        let mut state = lock();
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_REPEAT_THRESHOLD") {
            match parse_bounded(&raw, 2, 100) {
                Some(value) => state.repeat_threshold = value,
                None => {
                    state.repeat_threshold = DEFAULT_REPEAT;
                    notes.push("loop_guard_repeat_threshold".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_FAILURE_THRESHOLD") {
            match parse_bounded(&raw, 2, 100) {
                Some(value) => state.failure_threshold = value,
                None => {
                    state.failure_threshold = DEFAULT_FAILURE;
                    notes.push("loop_guard_failure_threshold".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_READ_WINDOW_MS") {
            match parse_bounded(&raw, 0, 600_000) {
                Some(value) => state.read_window_ms = value,
                None => {
                    state.read_window_ms = DEFAULT_WINDOW_MS;
                    notes.push("loop_guard_read_window_ms".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_OUTPUT_BYTES") {
            match parse_bounded(&raw, 256, 1_048_576) {
                Some(value) => state.output_bytes = value as usize,
                None => {
                    state.output_bytes = DEFAULT_OUTPUT;
                    notes.push("loop_guard_output_bytes".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_REQUIRE_RESPONSE_MATCH") {
            match parse_flag(&raw) {
                Some(value) => state.require_response_match = value,
                None => {
                    state.require_response_match = true;
                    notes.push("loop_guard_require_response_match".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_READ_TOOLS") {
            match split_names(&raw) {
                Some(names) => state.read_tools = names,
                None => {
                    state.read_tools.clear();
                    notes.push("loop_guard_read_tools".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_WAIT_TOOLS") {
            match split_names(&raw) {
                Some(names) => state.wait_tools = names,
                None => {
                    state.wait_tools.clear();
                    notes.push("loop_guard_wait_tools".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_MUTATE_TOOLS") {
            match split_names(&raw) {
                Some(names) => state.mutate_tools = names,
                None => {
                    state.mutate_tools.clear();
                    notes.push("loop_guard_mutate_tools".to_owned());
                }
            }
        }
        if let Ok(raw) = std::env::var("REA_LOOP_GUARD_FORWARD_TOOLS") {
            match split_names(&raw) {
                Some(names) => state.forward_tools = names,
                None => {
                    state.forward_tools.clear();
                    notes.push("loop_guard_forward_tools".to_owned());
                }
            }
        }
    }
    if notices {
        let mut state = lock();
        for name in notes {
            remember(&mut state, &notice_line(&name));
        }
    }
}

fn apply_document(arguments: &str) -> String {
    let node = match parse_value(arguments) {
        Ok(Node::Map(fields)) => Node::Map(fields),
        Ok(_) => {
            let mut state = lock();
            let line = notice_line("settings");
            remember(&mut state, &line);
            return snapshot(&state, &[line]);
        }
        Err(()) => {
            let mut state = lock();
            let line = notice_line("settings");
            remember(&mut state, &line);
            return snapshot(&state, &[line]);
        }
    };
    let Node::Map(fields) = node else {
        return String::new();
    };
    let mut notes = Vec::new();
    let mut state = lock();
    for (key, value) in fields {
        let applied = match key.as_str() {
            "loop_guard_repeat_threshold" => assign_u32(value, 2, 100, DEFAULT_REPEAT, |state, number| {
                state.repeat_threshold = number;
            }, &mut state),
            "loop_guard_failure_threshold" => assign_u32(value, 2, 100, DEFAULT_FAILURE, |state, number| {
                state.failure_threshold = number;
            }, &mut state),
            "loop_guard_read_window_ms" => assign_u32(value, 0, 600_000, DEFAULT_WINDOW_MS, |state, number| {
                state.read_window_ms = number;
            }, &mut state),
            "loop_guard_output_bytes" => assign_u32(value, 256, 1_048_576, DEFAULT_OUTPUT as u32, |state, number| {
                state.output_bytes = number as usize;
            }, &mut state),
            "loop_guard_require_response_match" => match take_bool(&value) {
                Some(flag) => {
                    state.require_response_match = flag;
                    true
                }
                None => {
                    state.require_response_match = true;
                    false
                }
            },
            "loop_guard_read_tools" => assign_names(&value, &mut state.read_tools),
            "loop_guard_wait_tools" => assign_names(&value, &mut state.wait_tools),
            "loop_guard_mutate_tools" => assign_names(&value, &mut state.mutate_tools),
            "loop_guard_forward_tools" => assign_names(&value, &mut state.forward_tools),
            _ => {
                notes.push(format!("{ARGUMENT_VALIDATION}: {key} was ignored"));
                continue;
            }
        };
        if !applied {
            notes.push(format!("{ARGUMENT_VALIDATION}: {key}"));
        }
    }
    for note in &notes {
        remember(&mut state, &config_line(note));
    }
    snapshot(&state, &notes)
}

fn assign_u32(value: Node, min: u32, max: u32, default: u32, write: impl FnOnce(&mut Guard, u32), state: &mut Guard) -> bool {
    match take_u32(&value, min, max) {
        Some(number) => {
            write(state, number);
            true
        }
        None => {
            write(state, default);
            false
        }
    }
}

fn assign_names(value: &Node, slot: &mut BTreeSet<String>) -> bool {
    match names_from(value) {
        Some(names) => {
            *slot = names;
            true
        }
        None => {
            slot.clear();
            false
        }
    }
}

fn commit(state: &mut Guard, tool: &str, repeat_count: u32, failure_count: u32, advisory: Option<Advisory>) -> String {
    if let Some(item) = &advisory {
        let line = render_advisory(item);
        remember(state, &line);
    }
    finish(tool, repeat_count, failure_count, advisory.as_ref())
}

fn remember(state: &mut Guard, line: &str) {
    state.advisories.push_back(line.to_owned());
    while state.advisories.len() > MEMORY_CAP {
        state.advisories.pop_front();
    }
    append_trace(state, line);
}

fn append_trace(state: &mut Guard, line: &str) {
    if state.trace_full || line.len() > state.output_bytes.max(1024) {
        return;
    }
    let Some(root) = state.root.clone() else {
        return;
    };
    let path = root.join("work-trace").join("loop-guard.jsonl");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() as usize + line.len() + 1 > LOG_CAP {
            state.trace_full = true;
            return;
        }
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(file, "{line}");
    }
}

fn identity(state: &Guard, tool: &str, parameters: &str) -> (String, String) {
    let mut tool = clean_name(tool);
    let mut params = parameters.to_owned();
    if state.forward_tools.contains(&tool.to_lowercase()) {
        if let Some((inner, inner_params)) = unwrap_forward(&tool, parameters) {
            tool = inner;
            params = inner_params;
        }
    }
    if let Some(inner) = qualified_inner(&tool) {
        tool = inner;
    }
    let cap = state.output_bytes;
    (tool, bound_text(&canonical_text(&params), cap))
}

fn unwrap_forward(outer: &str, parameters: &str) -> Option<(String, String)> {
    let Node::Map(fields) = parse_value(parameters).ok()? else {
        return None;
    };
    let name = fields.iter().find(|(key, _)| key == "tool_name")?.1.as_text()?.trim();
    let name = clean_name(name);
    if name.is_empty() || name == outer {
        return None;
    }
    let params = match fields.iter().find(|(key, _)| key == "params") {
        None => "{}".to_owned(),
        Some((_, node @ Node::Map(_))) | Some((_, node @ Node::List(_))) => emit(node),
        Some(_) => return None,
    };
    Some((name, params))
}

fn qualified_inner(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split("__").collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(parts[2].to_owned())
}

fn classify(state: &Guard, tool: &str) -> Class {
    let key = tool.to_lowercase();
    if state.mutate_tools.contains(&key) {
        Class::Mutate
    } else if state.wait_tools.contains(&key) {
        Class::Wait
    } else if state.read_tools.contains(&key) {
        Class::Read
    } else {
        Class::Plain
    }
}

fn clean_name(name: &str) -> String {
    name.trim().chars().filter(|ch| *ch != '\0').take(NAME_CAP).collect()
}

fn repeat_key(tool: &str, params: &str) -> String {
    let mut key = String::with_capacity(tool.len() + 1 + params.len());
    key.push_str(tool);
    key.push('\0');
    key.push_str(params);
    key
}

fn response_mark(response: &str, cap: usize) -> String {
    bound_text(&canonical_text(response), cap)
}

fn canonical_text(text: &str) -> String {
    match parse_value(text) {
        Ok(node) => emit(&node),
        Err(()) => collapse_ws(text),
    }
}

fn bound_text(text: &str, cap: usize) -> String {
    if text.len() > cap {
        digest(text)
    } else {
        text.to_owned()
    }
}

fn digest(text: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    format!("h{:016x}", hasher.finish())
}

fn stored_body(class: Class, response: &str, cap: usize) -> String {
    if class == Class::Read && response.len() <= cap {
        response.to_owned()
    } else {
        String::new()
    }
}

fn insert_slot(state: &mut Guard, key: &str, class: Class, response: &str, mark: &str, token: String) {
    state.repeats.insert(key.to_owned(), Slot {
        count: 1,
        response: mark.to_owned(),
        body: stored_body(class, response, state.output_bytes),
        stored_at: SystemTime::now(),
        freshness: if class == Class::Read { token } else { String::new() },
    });
}

fn record_pending(state: &mut Guard, key: &str, token: &str) {
    state.pending.push_back((key.to_owned(), token.to_owned()));
    while state.pending.len() > PENDING_CAP {
        state.pending.pop_front();
    }
}

fn take_pending(state: &mut Guard, key: &str) -> Option<String> {
    let position = state.pending.iter().rposition(|(entry, _)| entry == key)?;
    Some(state.pending.remove(position)?.1)
}

fn drop_read_slots(state: &mut Guard) {
    let names = state.read_tools.clone();
    state.repeats.retain(|slot_key, _| {
        let name = slot_key.split('\0').next().unwrap_or("").to_lowercase();
        !names.contains(&name)
    });
}

fn drop_wait_slots(state: &mut Guard) {
    let names = state.wait_tools.clone();
    state.repeats.retain(|slot_key, _| {
        let name = slot_key.split('\0').next().unwrap_or("").to_lowercase();
        !names.contains(&name)
    });
}

fn observe_alternation(state: &mut Guard, tool: &str, key: &str, mark: &str) -> Option<Advisory> {
    let signature = call_signature(key, mark);
    state.recent.push_back(signature);
    while state.recent.len() > RECENT_CAP {
        state.recent.pop_front();
    }
    let count = alternation_span(&state.recent)?;
    Some(Advisory {
        severity: severity(count, state.repeat_threshold),
        count,
        reason: format!("alternating calls reached {count} across two signatures"),
        tool: tool.to_owned(),
        kind: "alternation",
    })
}

fn call_signature(key: &str, mark: &str) -> String {
    let mut joined = String::with_capacity(key.len() + mark.len() + 1);
    joined.push_str(key);
    joined.push('\u{1}');
    joined.push_str(mark);
    if joined.len() > 512 {
        digest(&joined)
    } else {
        joined
    }
}

fn alternation_span(recent: &VecDeque<String>) -> Option<u32> {
    let n = recent.len();
    if n < 4 {
        return None;
    }
    let left = recent[n - 1].as_str();
    let right = recent[n - 2].as_str();
    if left == right {
        return None;
    }
    let mut span = 0usize;
    while span + 2 <= n && recent[n - 1 - span].as_str() == left && recent[n - 2 - span].as_str() == right {
        span += 2;
    }
    (span >= 4).then_some(span as u32)
}

enum NamedPath {
    Absent,
    File(String),
    Blocked,
}

fn freshness_token(params: &str) -> Option<String> {
    let node = parse_value(params).ok()?;
    let mut paths = Vec::new();
    if !gather_files(&node, &mut paths) {
        return None;
    }
    if paths.is_empty() {
        // D4: every string argument is absent - the read names zero files.
        // The empty token certifies the body by the time window alone. A
        // blocked input returned None above and still never replays.
        return Some(String::new());
    }
    paths.sort();
    paths.dedup();
    let mut token = String::new();
    for path in &paths {
        let piece = digest_file(Path::new(path))?;
        if !token.is_empty() {
            token.push('\n');
        }
        token.push_str(path);
        token.push('\0');
        token.push_str(&piece);
    }
    Some(token)
}

fn gather_files(node: &Node, paths: &mut Vec<String>) -> bool {
    match node {
        Node::Text(text) => match named_file(text) {
            NamedPath::Absent => true,
            NamedPath::File(path) => {
                paths.push(path);
                true
            }
            NamedPath::Blocked => false,
        },
        Node::List(items) => items.iter().all(|item| gather_files(item, paths)),
        Node::Map(fields) => fields.iter().all(|(_, value)| gather_files(value, paths)),
        _ => true,
    }
}

fn named_file(text: &str) -> NamedPath {
    if text.is_empty() || text.contains('\0') {
        return NamedPath::Absent;
    }
    let looks = text.contains('/');
    if text.len() > PATH_CAP {
        return if looks { NamedPath::Blocked } else { NamedPath::Absent };
    }
    let path = Path::new(text);
    match std::fs::metadata(path) {
        // Only a path argument is an input. A bare word that happens to name
        // a file in the working directory stays absent, so a tool whose real
        // inputs are not files gets no token and runs live.
        Ok(meta) if meta.is_file() && looks => NamedPath::File(text.to_owned()),
        Ok(_) if looks => NamedPath::Blocked,
        Err(_) if looks => NamedPath::Blocked,
        _ => NamedPath::Absent,
    }
}

fn digest_file(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > DIGEST_CAP {
        return None;
    }
    let modified = meta.modified().ok()?;
    let since = modified.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut mix = ContentMix::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > DIGEST_CAP {
            return None;
        }
        mix.absorb(&buf[..n]);
    }
    if total != meta.len() {
        return None;
    }
    Some(format!("{}:{}:{}:{}", meta.len(), since.as_secs(), since.subsec_nanos(), mix.finish(total)))
}

struct ContentMix {
    lo: u64,
    hi: u64,
}

impl ContentMix {
    fn new() -> Self {
        Self { lo: 0x6c62_272e_07bb_0142, hi: 0x517c_c1b7_2722_0a95 }
    }

    fn absorb(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3).wrapping_add(u64::from(byte));
            self.hi = self.hi.wrapping_mul(0x0000_0100_0000_01b3).wrapping_add(u64::from(byte)).rotate_left(13) ^ self.lo;
        }
    }

    fn finish(self, len: u64) -> String {
        let lo = self.lo ^ len.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let hi = self.hi.wrapping_add(len.rotate_left(17));
        format!("{hi:016x}{lo:016x}")
    }
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn severity(count: u32, threshold: u32) -> &'static str {
    if count >= threshold.saturating_mul(2) {
        "caution"
    } else {
        "notice"
    }
}

fn trim_repeats(map: &mut BTreeMap<String, Slot>) {
    while map.len() > MAP_CAP {
        let oldest = map.iter().min_by_key(|(_, slot)| slot.stored_at).map(|(key, _)| key.clone());
        let Some(key) = oldest else { break };
        map.remove(&key);
    }
}

fn trim_failures(map: &mut BTreeMap<String, u32>) {
    while map.len() > MAP_CAP {
        let Some(key) = map.keys().next().cloned() else { break };
        map.remove(&key);
    }
}

fn notice_line(name: &str) -> String {
    config_line(&format!("{ARGUMENT_VALIDATION}: {name}"))
}

fn config_line(reason: &str) -> String {
    format!(
        "{{\"effect\":\"advisory\",\"severity\":\"notice\",\"count\":0,\"reason\":{},\"tool\":\"\",\"kind\":\"config\"}}",
        json_string(reason)
    )
}

fn render_advisory(item: &Advisory) -> String {
    format!(
        "{{\"effect\":\"advisory\",\"severity\":{},\"count\":{},\"reason\":{},\"tool\":{},\"kind\":{}}}",
        json_string(item.severity),
        item.count,
        json_string(&item.reason),
        json_string(&item.tool),
        json_string(item.kind)
    )
}

fn finish(tool: &str, repeat_count: u32, failure_count: u32, advisory: Option<&Advisory>) -> String {
    let advisory_json = match advisory {
        None => "null".to_owned(),
        Some(item) => format!(
            "{{\"severity\":{},\"count\":{},\"reason\":{}}}",
            json_string(item.severity),
            item.count,
            json_string(&item.reason)
        ),
    };
    format!(
        "{{\"effect\":\"advisory\",\"blocked\":false,\"tool\":{},\"repeat_count\":{repeat_count},\"failure_count\":{failure_count},\"advisory\":{advisory_json}}}",
        json_string(tool)
    )
}

fn no_replay() -> String {
    "{\"effect\":\"advisory\",\"blocked\":false,\"replay\":null}".to_owned()
}

fn with_replay(body: &str) -> String {
    format!("{{\"effect\":\"advisory\",\"blocked\":false,\"replay\":{}}}", json_string(body))
}

fn snapshot(state: &Guard, notes: &[String]) -> String {
    let mut listed = String::from("[");
    for (index, note) in notes.iter().enumerate() {
        if index > 0 {
            listed.push(',');
        }
        listed.push_str(&json_string(note));
    }
    listed.push(']');
    format!(
        "{{\"effect\":\"advisory\",\"blocked\":false,\"repeat_threshold\":{},\"failure_threshold\":{},\"require_response_match\":{},\"read_window_ms\":{},\"output_bytes\":{},\"read_tools\":{},\"wait_tools\":{},\"mutate_tools\":{},\"forward_tools\":{},\"notices\":{listed}}}",
        state.repeat_threshold,
        state.failure_threshold,
        if state.require_response_match { "true" } else { "false" },
        state.read_window_ms,
        state.output_bytes,
        json_string(&join_names(&state.read_tools)),
        json_string(&join_names(&state.wait_tools)),
        json_string(&join_names(&state.mutate_tools)),
        json_string(&join_names(&state.forward_tools))
    )
}

fn join_names(names: &BTreeSet<String>) -> String {
    names.iter().cloned().collect::<Vec<_>>().join(",")
}

fn split_names(raw: &str) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for part in raw.split(',') {
        let name = clean_name(part).to_lowercase();
        if name.is_empty() {
            continue;
        }
        if name.len() > NAME_CAP || names.len() >= LIST_CAP {
            return None;
        }
        names.insert(name);
    }
    Some(names)
}

fn names_from(value: &Node) -> Option<BTreeSet<String>> {
    match value {
        Node::Text(text) => split_names(text),
        Node::List(items) => {
            let mut names = BTreeSet::new();
            for item in items {
                let text = item.as_text()?;
                let name = clean_name(text).to_lowercase();
                if name.is_empty() {
                    continue;
                }
                if name.len() > NAME_CAP || names.len() >= LIST_CAP {
                    return None;
                }
                names.insert(name);
            }
            Some(names)
        }
        _ => None,
    }
}

fn take_u32(value: &Node, min: u32, max: u32) -> Option<u32> {
    let text = match value {
        Node::Number(text) | Node::Text(text) => text.as_str(),
        _ => return None,
    };
    parse_bounded(text, min, max)
}

fn take_bool(value: &Node) -> Option<bool> {
    match value {
        Node::Bool(flag) => Some(*flag),
        Node::Text(text) => parse_flag(text),
        Node::Number(text) => parse_flag(text),
        _ => None,
    }
}

fn parse_bounded(text: &str, min: u32, max: u32) -> Option<u32> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let value = text.parse::<u32>().ok()?;
    (min..=max).contains(&value).then_some(value)
}

fn parse_flag(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

enum Node {
    Null,
    Bool(bool),
    Number(String),
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

impl Node {
    fn as_text(&self) -> Option<&str> {
        match self {
            Node::Text(text) => Some(text),
            _ => None,
        }
    }
}

fn parse_value(text: &str) -> Result<Node, ()> {
    let mut scan = Scan { bytes: text.as_bytes(), at: 0 };
    let node = scan.value(0)?;
    scan.skip();
    if scan.at != scan.bytes.len() {
        return Err(());
    }
    Ok(node)
}

struct Scan<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Scan<'a> {
    fn skip(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node, ()> {
        if depth > 64 {
            return Err(());
        }
        self.skip();
        match self.bytes.get(self.at).copied() {
            Some(b'"') => Ok(Node::Text(self.string()?)),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.list(depth),
            Some(b't') => self.literal(b"true").map(|_| Node::Bool(true)),
            Some(b'f') => self.literal(b"false").map(|_| Node::Bool(false)),
            Some(b'n') => self.literal(b"null").map(|_| Node::Null),
            Some(b'-' | b'0'..=b'9') => self.number().map(Node::Number),
            _ => Err(()),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Node, ()> {
        if !self.eat(b'{') {
            return Err(());
        }
        let mut pairs = Vec::new();
        if self.eat(b'}') {
            return Ok(Node::Map(pairs));
        }
        loop {
            self.skip();
            if self.bytes.get(self.at) != Some(&b'"') {
                return Err(());
            }
            let key = self.string()?;
            if !self.eat(b':') {
                return Err(());
            }
            pairs.push((key, self.value(depth + 1)?));
            if self.eat(b'}') {
                break;
            }
            if !self.eat(b',') {
                return Err(());
            }
        }
        pairs.sort_by(|left, right| left.0.cmp(&right.0));
        if pairs.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(());
        }
        Ok(Node::Map(pairs))
    }

    fn list(&mut self, depth: usize) -> Result<Node, ()> {
        if !self.eat(b'[') {
            return Err(());
        }
        let mut items = Vec::new();
        if self.eat(b']') {
            return Ok(Node::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            if self.eat(b']') {
                break;
            }
            if !self.eat(b',') {
                return Err(());
            }
        }
        Ok(Node::List(items))
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), ()> {
        self.skip();
        let end = self.at.checked_add(word.len()).ok_or(())?;
        if self.bytes.get(self.at..end) != Some(word) {
            return Err(());
        }
        self.at = end;
        Ok(())
    }

    fn number(&mut self) -> Result<String, ()> {
        self.skip();
        let start = self.at;
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.bytes.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(()),
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            let mark = self.at;
            while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == mark {
                return Err(());
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            let mark = self.at;
            while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == mark {
                return Err(());
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| ())?;
        Ok(text.to_owned())
    }

    fn string(&mut self) -> Result<String, ()> {
        self.skip();
        if self.bytes.get(self.at) != Some(&b'"') {
            return Err(());
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.at).ok_or(())?;
            self.at += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = *self.bytes.get(self.at).ok_or(())?;
                    self.at += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode()?),
                        _ => return Err(()),
                    }
                }
                byte if byte < 0x20 => return Err(()),
                byte => {
                    self.at -= 1;
                    let rest = &self.bytes[self.at..];
                    let width = utf8_width(byte).ok_or(())?;
                    if rest.len() < width {
                        return Err(());
                    }
                    let text = std::str::from_utf8(&rest[..width]).map_err(|_| ())?;
                    out.push_str(text);
                    self.at += width;
                }
            }
        }
    }

    fn unicode(&mut self) -> Result<char, ()> {
        let unit = self.hex4()?;
        if (0xD800..=0xDBFF).contains(&unit) {
            if self.bytes.get(self.at) != Some(&b'\\') || self.bytes.get(self.at + 1) != Some(&b'u') {
                return Err(());
            }
            self.at += 2;
            let low = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(());
            }
            let point = 0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
            return char::from_u32(point).ok_or(());
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(());
        }
        char::from_u32(u32::from(unit)).ok_or(())
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        let end = self.at.checked_add(4).ok_or(())?;
        let text = std::str::from_utf8(self.bytes.get(self.at..end).ok_or(())?).map_err(|_| ())?;
        let value = u16::from_str_radix(text, 16).map_err(|_| ())?;
        self.at = end;
        Ok(value)
    }
}

fn utf8_width(byte: u8) -> Option<usize> {
    if byte < 0x80 {
        Some(1)
    } else if byte & 0xE0 == 0xC0 {
        Some(2)
    } else if byte & 0xF0 == 0xE0 {
        Some(3)
    } else if byte & 0xF8 == 0xF0 {
        Some(4)
    } else {
        None
    }
}

fn emit(node: &Node) -> String {
    let mut out = String::new();
    emit_into(&mut out, node);
    out
}

fn map_field<'a>(fields: &'a [(String, Node)], key: &str) -> Option<&'a Node> {
    fields.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

/// One tool call carried by a sampling result or by an assistant message
/// inside a sampling request. The call is the `tool_use` content object:
/// `name` plus `input`. Tool declarations on the request are not calls.
fn sampling_tool_calls(payload: &str) -> Result<Vec<(String, String)>, ()> {
    let node = parse_value(payload)?;
    let mut found = Vec::new();
    collect_tool_uses(&node, &mut found)?;
    Ok(found)
}

fn collect_tool_uses(node: &Node, found: &mut Vec<(String, String)>) -> Result<(), ()> {
    match node {
        Node::List(items) => {
            for item in items {
                collect_tool_uses(item, found)?;
            }
            Ok(())
        }
        Node::Map(fields) => {
            if map_field(fields, "type").and_then(Node::as_text) == Some("tool_use") {
                found.push(tool_use_call(fields)?);
                return Ok(());
            }
            for key in ["result", "params", "messages", "content"] {
                if let Some(child) = map_field(fields, key) {
                    collect_tool_uses(child, found)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn tool_use_call(fields: &[(String, Node)]) -> Result<(String, String), ()> {
    let name = match map_field(fields, "name") {
        Some(Node::Text(text)) if !text.is_empty() => text.clone(),
        _ => return Err(()),
    };
    let arguments = match map_field(fields, "input") {
        Some(node @ Node::Map(_)) => emit(node),
        _ => return Err(()),
    };
    Ok((name, arguments))
}

/// Effective-argument key and whether the resolved tool is in the catalog
/// read set. Both call origins use this, so a sampling call is keyed by the
/// same identity and classification as a direct call.
fn keyed_call(tool: &str, parameters: &str) -> (String, bool) {
    ensure_loaded();
    let state = lock();
    let (tool, params) = identity(&state, tool, parameters);
    let covered = classify(&state, &tool) == Class::Read;
    (repeat_key(&tool, &params), covered)
}

fn sampling_keyed_call(payload: &str) -> Option<(String, bool)> {
    let calls = sampling_tool_calls(payload).ok()?;
    if calls.len() != 1 {
        return None;
    }
    Some(keyed_call(&calls[0].0, &calls[0].1))
}

/// Runs one sampling-origin tool call through `prepare`. A payload with
/// several `tool_use` blocks prepares each of them. A payload that is not a
/// single well-formed call does not invent a replay.
#[export_name = "loop_guard_prepare_sampling"]
pub fn prepare_sampling(payload: &str) -> String {
    let Ok(calls) = sampling_tool_calls(payload) else {
        return no_replay();
    };
    if calls.is_empty() {
        return no_replay();
    }
    if calls.len() == 1 {
        return prepare(&calls[0].0, &calls[0].1);
    }
    let mut out = String::from("[");
    for (index, (name, arguments)) in calls.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&prepare(name, arguments));
    }
    out.push(']');
    out
}

/// Records one sampling-origin tool call through `execute`. Several calls in
/// one payload do not share a single response, so this records nothing unless
/// the payload carries exactly one `tool_use`.
#[export_name = "loop_guard_execute_sampling"]
pub fn execute_sampling(payload: &str, response: &str, failed: bool) -> String {
    match sampling_tool_calls(payload) {
        Ok(calls) if calls.len() == 1 => execute(&calls[0].0, &calls[0].1, response, failed),
        _ => finish("", 0, 0, None),
    }
}

#[used]
static SAMPLING_PREPARE_ANCHOR: fn(&str) -> String = prepare_sampling;

#[used]
static SAMPLING_EXECUTE_ANCHOR: fn(&str, &str, bool) -> String = execute_sampling;

fn emit_into(out: &mut String, node: &Node) {
    match node {
        Node::Null => out.push_str("null"),
        Node::Bool(true) => out.push_str("true"),
        Node::Bool(false) => out.push_str("false"),
        Node::Number(text) => out.push_str(text),
        Node::Text(text) => out.push_str(&json_string(text)),
        Node::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                emit_into(out, item);
            }
            out.push(']');
        }
        Node::Map(fields) => {
            out.push('{');
            for (index, (key, value)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(key));
                out.push(':');
                emit_into(out, value);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as TestMutex;

    // These tests drive mcp_server::exchange, whose session host is one
    // process-wide slot keyed by data root, and they bind loop-guard roots and
    // REA_LOOP_GUARD_* settings. A parallel test that exchanges against another
    // root replaces the host session between two calls of one of these tests
    // ("No app is open"), and these tests replace that other test's session.
    // Run each held body in a child copy of the test binary so the process
    // state is private. The gate still serializes held bodies inside a child.
    fn in_child_process() -> bool {
        const CHILD: &str = "REA_LOOP_GUARD_HOLD_CHILD";
        if std::env::var_os(CHILD).is_some() || std::env::var_os("REA_LOOP_GUARD_BARE_WORD_CHILD").is_some() {
            return false;
        }
        let name = std::thread::current()
            .name()
            .expect("libtest names the test thread")
            .to_string();
        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .args(["--exact", &name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("the child test binary ran");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{name} failed in its child process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    fn hold(body: impl FnOnce()) {
        if in_child_process() {
            return;
        }
        static GATE: TestMutex<()> = TestMutex::new(());
        let _guard = GATE.lock().unwrap_or_else(|poison| poison.into_inner());
        body()
    }

    // Process-scoped: the GAP-7.2 parallel bar runs three concurrent suite
    // processes, and the held bodies run in child copies whose GATE mutex
    // only serializes inside one process. Each child creates and uses its
    // own root, so the child pid tags the directory.
    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("analysis-data"));
        let path = base.join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch directory");
        path
    }

    fn restore_defaults() {
        let _ = validate(
            "{\"loop_guard_repeat_threshold\":3,\"loop_guard_failure_threshold\":3,\"loop_guard_require_response_match\":true,\"loop_guard_read_window_ms\":30000,\"loop_guard_output_bytes\":65536,\"loop_guard_read_tools\":\"\",\"loop_guard_wait_tools\":\"\",\"loop_guard_mutate_tools\":\"\",\"loop_guard_forward_tools\":\"\"}",
        );
        reset_counts();
    }

    fn exchange(root: &Path, id: u64, name: &str, arguments: &str) -> String {
        let message = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":{},\"arguments\":{arguments}}}}}",
            json_string(name)
        );
        crate::mcp_server::exchange(root, &message)
    }

    #[test]
    fn advisory_repeat_and_failure_on_dispatch() {
        hold(|| {
            let root = scratch("loop-guard-dispatch");
            bind_root(&root);
            restore_defaults();
            let missing = format!("missing_tool_{}", std::process::id());
            let mut failure_responses = Vec::new();
            for id in 1..=3 {
                failure_responses.push(exchange(&root, id, &missing, "{}"));
            }
            for (index, response) in failure_responses.iter().enumerate() {
                assert!(response.contains("not advertised"), "{response}");
                assert!(!response.contains("\"blocked\":true"), "{response}");
                if index < 2 {
                    assert!(!response.contains("repeated failure"), "{response}");
                } else {
                    // D3: the advisory earned by the third failure rides the
                    // response as _meta.advisory; the tool body is unchanged.
                    assert!(response.contains("repeated failure"), "{response}");
                    assert!(response.contains("\"_meta\""), "{response}");
                    assert!(response.contains("\"advisory\""), "{response}");
                }
            }
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("\"severity\":\"notice\""), "{trace}");
            assert!(trace.contains("\"count\":3"), "{trace}");
            assert!(trace.contains(&format!("repeated failure {missing} reached 3")), "{trace}");
            assert!(trace.contains(&format!("\"tool\":\"{missing}\"")), "{trace}");

            reset_counts();
            let mut reads = Vec::new();
            for id in 1..=3 {
                reads.push(exchange(&root, id, "list_documents", "{}"));
            }
            for (index, response) in reads.iter().enumerate() {
                assert!(response.contains("normalized_result"), "{response}");
                assert!(!response.contains("\"isError\":true"), "{response}");
                if index < 2 {
                    assert!(!response.contains("repeated call"), "{response}");
                } else {
                    // D3: the repeat advisory earned by the third call rides
                    // the response as _meta.advisory.
                    assert!(response.contains("repeated call list_documents reached 3"), "{response}");
                    assert!(response.contains("\"_meta\""), "{response}");
                }
            }
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("\"severity\":\"notice\""), "{trace}");
            assert!(trace.contains("\"count\":3"), "{trace}");
            assert!(
                trace.contains("repeated call list_documents reached 3 with the same arguments and the same response"),
                "{trace}"
            );

            reset_counts();
            let _ = validate(&format!("{{\"loop_guard_forward_tools\":\"{missing}\"}}"));
            reset_counts();
            for id in 1..=3 {
                let response = exchange(
                    &root,
                    id,
                    &missing,
                    "{\"tool_name\":\"inner_probe\",\"params\":{\"k\":1}}",
                );
                assert!(response.contains("not advertised"), "{response}");
                if id < 3 {
                    assert!(!response.contains("repeated failure"), "{response}");
                } else {
                    // D3: the failure advisory for the inner name rides the
                    // third response.
                    assert!(response.contains("repeated failure inner_probe reached 3"), "{response}");
                }
            }
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("\"tool\":\"inner_probe\""), "{trace}");
            assert!(trace.contains("repeated failure inner_probe reached 3"), "{trace}");
            assert!(!trace.contains(&format!("\"tool\":\"{missing}\"")), "{trace}");

            reset_counts();
            let _ = validate("{\"loop_guard_forward_tools\":\"\"}");
            reset_counts();
            for id in 1..=3 {
                let response = exchange(&root, id, "desk__peer__inner_direct", "{}");
                assert!(response.contains("not advertised"), "{response}");
            }
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("\"tool\":\"inner_direct\""), "{trace}");
            assert!(trace.contains("repeated failure inner_direct reached 3"), "{trace}");
            restore_defaults();
        });
    }

    #[test]
    fn same_arguments_count_only_when_the_response_matches() {
        hold(|| {
            bind_root(&scratch("loop-guard-match"));
            restore_defaults();
            execute("probe_match", "{\"b\":1,\"a\":2}", "{\"ok\":true}", false);
            execute("probe_match", "{\"a\":2,\"b\":1}", "{\"ok\":false}", false);
            let third = execute("probe_match", "{\"a\":2,\"b\":1}", "{\"ok\":true}", false);
            assert!(third.contains("\"repeat_count\":1"), "{third}");
            assert!(third.contains("\"advisory\":null"), "{third}");
            execute("probe_match", "{\"a\":2,\"b\":1}", "{\"ok\":true}", false);
            let hit = execute("probe_match", "{\"b\":1,\"a\":2}", "{\"ok\":true}", false);
            assert!(hit.contains("\"repeat_count\":3"), "{hit}");
            assert!(hit.contains("\"blocked\":false"), "{hit}");
            assert!(hit.contains("same arguments and the same response"), "{hit}");
            restore_defaults();
        });
    }

    #[test]
    fn failure_streak_is_per_tool_and_clears_on_success() {
        hold(|| {
            bind_root(&scratch("loop-guard-fail"));
            restore_defaults();
            execute("probe_fail", "{\"a\":1}", "bad", true);
            execute("probe_fail", "{\"a\":2}", "worse", true);
            let third = execute("probe_fail", "{\"a\":3}", "nope", true);
            assert!(third.contains("\"tool\":\"probe_fail\""), "{third}");
            assert!(third.contains("\"failure_count\":3"), "{third}");
            assert!(third.contains("repeated failure probe_fail reached 3"), "{third}");
            let cleared = execute("probe_fail", "{}", "ok", false);
            assert!(cleared.contains("\"failure_count\":0"), "{cleared}");
            let again = execute("probe_fail", "{\"z\":9}", "bad", true);
            assert!(again.contains("\"failure_count\":1"), "{again}");
            let skipped = execute("probe_fail", "{}", "Request cancelled", true);
            assert!(skipped.contains("\"failure_count\":1"), "{skipped}");
            assert!(skipped.contains("\"advisory\":null"), "{skipped}");
            let next = execute("probe_fail", "{\"z\":8}", "bad", true);
            assert!(next.contains("\"failure_count\":2"), "{next}");
            restore_defaults();
        });
    }

    #[test]
    fn read_replay_is_bounded_and_mutate_and_wait_are_not() {
        hold(|| {
            let root = scratch("loop-guard-replay");
            bind_root(&root);
            restore_defaults();
            let sample = root.join("sample.bin");
            std::fs::write(&sample, b"one").expect("sample");
            let args = format!("{{\"path\":{}}}", json_string(&sample.to_string_lossy()));
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_read_window_ms\":60000}");
            let _ = prepare("probe_read", &args);
            execute("probe_read", &args, "{\"ok\":true}", false);
            let prepared = prepare("probe_read", &args);
            assert_eq!(replay_text(&prepared).as_deref(), Some("{\"ok\":true}"));
            assert!(prepared.contains("\"blocked\":false"), "{prepared}");
            let other = prepare("probe_read", "{\"q\":2}");
            assert!(replay_text(&other).is_none(), "{other}");

            let _ = validate("{\"loop_guard_read_window_ms\":0}");
            let closed = prepare("probe_read", "{\"q\":1}");
            assert!(replay_text(&closed).is_none(), "{closed}");

            let _ = validate("{\"loop_guard_read_tools\":\"probe_big\",\"loop_guard_output_bytes\":256,\"loop_guard_read_window_ms\":60000}");
            let big = "x".repeat(300);
            execute("probe_big", "{}", &big, false);
            let oversized = prepare("probe_big", "{}");
            assert!(replay_text(&oversized).is_none(), "{oversized}");

            let _ = validate("{\"loop_guard_read_tools\":\"\",\"loop_guard_mutate_tools\":\"probe_write\",\"loop_guard_output_bytes\":65536}");
            execute("probe_write", "{}", "{\"wrote\":1}", false);
            let write = prepare("probe_write", "{}");
            assert!(replay_text(&write).is_none(), "{write}");

            let _ = validate("{\"loop_guard_mutate_tools\":\"\",\"loop_guard_wait_tools\":\"probe_wait\",\"loop_guard_require_response_match\":false}");
            execute("probe_wait", "{}", "{\"v\":1}", false);
            execute("probe_wait", "{}", "{\"v\":2}", false);
            let changing = execute("probe_wait", "{}", "{\"v\":3}", false);
            assert!(changing.contains("\"repeat_count\":1"), "{changing}");
            execute("probe_wait", "{}", "{\"v\":3}", false);
            let steady = execute("probe_wait", "{}", "{\"v\":3}", false);
            assert!(steady.contains("\"repeat_count\":3"), "{steady}");
            let waited = prepare("probe_wait", "{}");
            assert!(replay_text(&waited).is_none(), "{waited}");
            restore_defaults();
        });
    }

    fn listed_read(root: &Path, name: &str, bytes: &[u8]) -> String {
        let path = root.join(name);
        std::fs::write(&path, bytes).expect("sample");
        format!("{{\"path\":{}}}", json_string(&path.to_string_lossy()))
    }

    #[test]
    fn stale_read_skip_runs_the_live_tool() {
        hold(|| {
            let root = scratch("loop-guard-stale");
            bind_root(&root);
            restore_defaults();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_read_window_ms\":60000}");
            let sample = root.join("sample.bin");
            std::fs::write(&sample, b"alpha").expect("sample");
            let args = format!("{{\"path\":{}}}", json_string(&sample.to_string_lossy()));
            let _ = prepare("probe_read", &args);
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            assert_eq!(replay_text(&prepare("probe_read", &args)).as_deref(), Some("{\"bytes\":\"alpha\"}"));

            let stamp = std::fs::metadata(&sample).expect("meta").modified().expect("mtime");
            std::fs::write(&sample, b"alphb").expect("rewrite");
            let file = std::fs::OpenOptions::new().write(true).open(&sample).expect("open");
            file.set_modified(stamp).expect("restore mtime");
            drop(file);
            let changed = prepare("probe_read", &args);
            assert!(replay_text(&changed).is_none(), "{changed}");
            let live = execute("probe_read", &args, "{\"bytes\":\"alphb\"}", false);
            assert!(live.contains("\"blocked\":false"), "{live}");
            assert_eq!(replay_text(&prepare("probe_read", &args)).as_deref(), Some("{\"bytes\":\"alphb\"}"));

            reset_counts();
            std::fs::write(&sample, b"alpha").expect("sample");
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            let plain = execute("probe_plain", "{}", "ok", false);
            assert!(plain.contains("\"blocked\":false"), "{plain}");
            let after_plain = prepare("probe_read", &args);
            assert!(replay_text(&after_plain).is_none(), "{after_plain}");
            let ran = execute("probe_read", &args, "{\"bytes\":\"live\"}", false);
            assert!(ran.contains("\"blocked\":false"), "{ran}");

            reset_counts();
            std::fs::write(&sample, b"alpha").expect("sample");
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            let _ = validate("{\"loop_guard_mutate_tools\":\"probe_write\"}");
            let failed = execute("probe_write", "{}", "nope", true);
            assert!(failed.contains("\"blocked\":false"), "{failed}");
            let after_fail = prepare("probe_read", &args);
            assert!(replay_text(&after_fail).is_none(), "{after_fail}");
            execute("probe_read", &args, "{\"bytes\":\"after-fail\"}", false);
            assert_eq!(replay_text(&prepare("probe_read", &args)).as_deref(), Some("{\"bytes\":\"after-fail\"}"));

            let bare = execute("probe_read", "{\"q\":1}", "{\"ok\":true}", false);
            assert!(bare.contains("\"blocked\":false"), "{bare}");
            // D4: arguments that name zero files are certified by the time
            // window alone, so this tokenless read replays.
            assert!(replay_text(&prepare("probe_read", "{\"q\":1}")).is_some());
            restore_defaults();
        });
    }

    #[test]
    fn differing_body_replacement_stores_the_later_response() {
        hold(|| {
            let root = scratch("loop-guard-replace");
            bind_root(&root);
            restore_defaults();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_require_response_match\":false,\"loop_guard_read_window_ms\":3000}");
            let args = listed_read(&root, "sample.bin", b"same");
            let _ = prepare("probe_read", &args);
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            std::thread::sleep(std::time::Duration::from_millis(2000));
            let _ = prepare("probe_read", &args);
            let replaced = execute("probe_read", &args, "{\"bytes\":\"beta\"}", false);
            assert!(replaced.contains("\"repeat_count\":2"), "{replaced}");
            assert!(replaced.contains("\"blocked\":false"), "{replaced}");
            assert_eq!(replay_text(&prepare("probe_read", &args)).as_deref(), Some("{\"bytes\":\"beta\"}"));
            std::thread::sleep(std::time::Duration::from_millis(2000));
            assert_eq!(replay_text(&prepare("probe_read", &args)).as_deref(), Some("{\"bytes\":\"beta\"}"));
            restore_defaults();
        });
    }

    #[test]
    fn single_critical_section_does_not_restore_a_replayed_body() {
        hold(|| {
            let root = scratch("loop-guard-section");
            bind_root(&root);
            restore_defaults();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_mutate_tools\":\"probe_write\",\"loop_guard_read_window_ms\":60000}");
            let args = listed_read(&root, "sample.bin", b"alpha");
            let _ = prepare("probe_read", &args);
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            let prepared = prepare("probe_read", &args);
            assert_eq!(replay_text(&prepared).as_deref(), Some("{\"bytes\":\"alpha\"}"));
            let cleared = execute("probe_write", "{}", "nope", true);
            assert!(cleared.contains("\"blocked\":false"), "{cleared}");
            let recorded = record_replay("probe_read", &args, "{\"bytes\":\"alpha\"}");
            assert!(recorded.contains("\"blocked\":false"), "{recorded}");
            assert!(recorded.contains("\"repeat_count\":0"), "{recorded}");
            let again = prepare("probe_read", &args);
            assert!(replay_text(&again).is_none(), "{again}");
            restore_defaults();
        });
    }

    #[test]
    fn alternation_advisory_keeps_the_tool_result() {
        hold(|| {
            let root = scratch("loop-guard-alt");
            bind_root(&root);
            restore_defaults();
            let calls = [
                ("probe_a", "{\"n\":1}", "{\"v\":1}"),
                ("probe_b", "{\"n\":2}", "{\"v\":2}"),
                ("probe_a", "{\"n\":1}", "{\"v\":1}"),
                ("probe_b", "{\"n\":2}", "{\"v\":2}"),
            ];
            let mut returned = Vec::new();
            let mut envelopes = Vec::new();
            for (tool, args, response) in calls {
                let prepared = prepare(tool, args);
                assert!(replay_text(&prepared).is_none(), "{prepared}");
                let envelope = execute(tool, args, response, false);
                assert!(envelope.contains("\"blocked\":false"), "{envelope}");
                assert!(!envelope.contains("\"blocked\":true"), "{envelope}");
                returned.push(response);
                envelopes.push(envelope);
            }
            assert_eq!(returned, ["{\"v\":1}", "{\"v\":2}", "{\"v\":1}", "{\"v\":2}"]);
            assert!(envelopes[0].contains("\"advisory\":null"), "{}", envelopes[0]);
            assert!(envelopes[1].contains("\"advisory\":null"), "{}", envelopes[1]);
            assert!(envelopes[2].contains("\"advisory\":null"), "{}", envelopes[2]);
            assert!(envelopes[3].contains("alternating calls reached 4 across two signatures"), "{}", envelopes[3]);
            assert!(envelopes[3].contains("\"count\":4"), "{}", envelopes[3]);
            assert!(envelopes[3].contains("\"repeat_count\":2"), "{}", envelopes[3]);
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("\"kind\":\"alternation\""), "{trace}");
            assert!(trace.contains("alternating calls reached 4 across two signatures"), "{trace}");
            restore_defaults();
        });
    }

    #[test]
    fn invalid_settings_fall_back_and_do_not_fail() {
        hold(|| {
            bind_root(&scratch("loop-guard-config"));
            restore_defaults();
            let report = validate("{\"loop_guard_repeat_threshold\":1,\"loop_guard_failure_threshold\":\"nope\",\"loop_guard_extra\":true}");
            assert!(report.contains(ARGUMENT_VALIDATION), "{report}");
            assert!(report.contains("\"repeat_threshold\":3"), "{report}");
            assert!(report.contains("\"failure_threshold\":3"), "{report}");
            assert!(report.contains("\"blocked\":false"), "{report}");
            assert_eq!(argument_validation_line(), ARGUMENT_VALIDATION);
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).unwrap_or_default();
            assert!(trace.contains("\"severity\":\"notice\""), "{trace}");
            assert!(trace.contains("\"kind\":\"config\""), "{trace}");
            restore_defaults();
        });
    }

    #[test]
    fn a_rename_between_prepare_and_execute_serves_the_next_call_live() {
        hold(|| {
            let root = scratch("loop-guard-rename");
            bind_root(&root);
            restore_defaults();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_read_window_ms\":60000}");
            let sample = root.join("sample.bin");
            std::fs::write(&sample, b"alpha").expect("sample");
            let args = format!("{{\"path\":{}}}", json_string(&sample.to_string_lossy()));
            // Production order: prepare takes the pre-dispatch token, the tool
            // runs, then execute stores. A rewrite lands between prepare and
            // execute: the body describes alpha while the post-call re-read
            // names alphb. The stored slot must not certify the stale body.
            let prepared = prepare("probe_read", &args);
            assert!(replay_text(&prepared).is_none(), "{prepared}");
            std::fs::write(&sample, b"alphb").expect("rewrite");
            let stored = execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            let after = prepare("probe_read", &args);
            assert!(replay_text(&after).is_none(), "{after}");
            // The next live call stores the fresh body, and it replays.
            let live = prepare("probe_read", &args);
            assert!(replay_text(&live).is_none(), "{live}");
            let ran = execute("probe_read", &args, "{\"bytes\":\"alphb\"}", false);
            assert!(ran.contains("\"blocked\":false"), "{ran}");
            let replayed = prepare("probe_read", &args);
            assert_eq!(replay_text(&replayed).as_deref(), Some("{\"bytes\":\"alphb\"}"), "{replayed}");
            restore_defaults();
        });
    }

    #[test]
    fn a_bare_word_naming_a_file_is_not_an_input() {
        // set_current_dir is process-wide: while this test sits in another
        // directory, every parallel test that reads a relative path
        // (core/..., PARITY.txt) fails. Run the body in a child copy of this
        // test binary so the working-directory change stays inside the child.
        const CHILD: &str = "REA_LOOP_GUARD_BARE_WORD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let exe = std::env::current_exe().expect("test binary path");
            let output = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "loop_guard::tests::a_bare_word_naming_a_file_is_not_an_input",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .expect("the child test binary ran");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "the bare-word check failed in its child process:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        hold(|| {
            let root = scratch("loop-guard-bare").canonicalize().expect("canonical");
            bind_root(&root);
            restore_defaults();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_read_window_ms\":60000}");
            let dir = root.join("cwd");
            std::fs::create_dir_all(&dir).expect("cwd dir");
            std::fs::write(dir.join("query"), b"stable").expect("decoy");
            let previous = std::env::current_dir().expect("cwd");
            std::env::set_current_dir(&dir).expect("enter");
            // A bare word names a file in the working directory, but it is not
            // a path argument: it is not hashed. D4: with zero path inputs the
            // read is certified by the time window alone, so the bare-word call
            // replays inside the window even after the decoy changes - a hashed
            // input would not.
            let prepared = prepare("probe_read", "{\"query\":\"query\"}");
            assert!(replay_text(&prepared).is_none(), "{prepared}");
            let stored = execute("probe_read", "{\"query\":\"query\"}", "{\"docs\":1}", false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            std::fs::write(dir.join("query"), b"changed").expect("decoy rewrite");
            let again = prepare("probe_read", "{\"query\":\"query\"}");
            assert_eq!(replay_text(&again).as_deref(), Some("{\"docs\":1}"), "{again}");
            // Control: the same file named through a path separator is a path
            // argument, is hashed, and replays; a content change breaks its
            // freshness.
            let _ = prepare("probe_read", "{\"query\":\"./query\"}");
            let rooted = execute("probe_read", "{\"query\":\"./query\"}", "{\"docs\":2}", false);
            assert!(rooted.contains("\"blocked\":false"), "{rooted}");
            let control = prepare("probe_read", "{\"query\":\"./query\"}");
            assert!(replay_text(&control).is_some(), "{control}");
            std::fs::write(dir.join("query"), b"changed-again").expect("control rewrite");
            let broken = prepare("probe_read", "{\"query\":\"./query\"}");
            assert!(replay_text(&broken).is_none(), "{broken}");
            std::env::set_current_dir(previous).expect("restore cwd");
            restore_defaults();
        });
    }

    #[test]
    fn catalog_derived_reads_replay_without_configuration() {
        hold(|| {
            let root = scratch("loop-guard-catalog");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            // list_unknowns is readOnlyHint:true in the embedded catalog: no
            // env and no validate() call configured it, yet it is a read tool
            // whose body replays inside the window (D1 + D4 tokenless).
            prepare("list_unknowns", "{}");
            let stored = execute("list_unknowns", "{}", "{\"entries\":[{\"id\":\"d1-catalog\"}]}", false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            let replayed = prepare("list_unknowns", "{}");
            assert_eq!(replay_text(&replayed).as_deref(), Some("{\"entries\":[{\"id\":\"d1-catalog\"}]}"), "{replayed}");
            // list_documents is readOnlyHint false: it stays unclassified and
            // never replays even though it just ran.
            let plain = execute("list_documents", "{}", "{\"docs\":[]}", false);
            assert!(plain.contains("\"blocked\":false"), "{plain}");
            let plain_replay = prepare("list_documents", "{}");
            assert!(replay_text(&plain_replay).is_none(), "{plain_replay}");
            // validate() overrides the derived set: list_unknowns drops out of
            // Read and a configured probe tool becomes the read.
            let _ = validate("{\"loop_guard_read_tools\":\"probe_only\"}");
            let overridden = prepare("list_unknowns", "{}");
            assert!(replay_text(&overridden).is_none(), "{overridden}");
            let probe = execute("probe_only", "{}", "{\"ok\":1}", false);
            assert!(probe.contains("\"blocked\":false"), "{probe}");
            let probe_replay = prepare("probe_only", "{}");
            assert_eq!(replay_text(&probe_replay).as_deref(), Some("{\"ok\":1}"), "{probe_replay}");
            restore_defaults();
        });
    }

    #[test]
    fn the_advisory_rides_the_response_and_the_body_is_unchanged() {
        hold(|| {
            let root = scratch("loop-guard-advisory-wire");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            let missing = format!("missing_advisory_{}", std::process::id());
            let marker = "The requested MCP tool is not advertised by this REA server.";
            let mut responses = Vec::new();
            for id in 1..=3 {
                responses.push(exchange(&root, id, &missing, "{}"));
            }
            // The first two responses carry no advisory.
            assert!(!responses[0].contains("repeated failure"), "{}", responses[0]);
            assert!(!responses[1].contains("repeated failure"), "{}", responses[1]);
            // The third carries the advisory as a sibling _meta.advisory.
            let third = &responses[2];
            assert!(third.contains("\"_meta\""), "{third}");
            assert!(third.contains("\"advisory\""), "{third}");
            assert!(third.contains(&format!("repeated failure {missing} reached 3")), "{third}");
            assert!(third.contains("\"severity\":\"notice\""), "{third}");
            assert!(third.contains("\"count\":3"), "{third}");
            // The tool body is unchanged: the same message the first response carried.
            assert!(responses[0].contains(marker), "{}", responses[0]);
            assert!(third.contains(marker), "{third}");
            assert!(!third.contains("\"blocked\":true"), "{third}");
            restore_defaults();
        });
    }

    #[test]
    fn tokenless_reads_certify_by_time_alone_and_blocked_inputs_never_replay() {
        hold(|| {
            let root = scratch("loop-guard-tokenless");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_tokenless\",\"loop_guard_read_window_ms\":60000}");
            // A read whose arguments name zero path inputs replays inside the
            // window: the empty token certifies by time alone (D4).
            prepare("probe_tokenless", "{}");
            execute("probe_tokenless", "{}", "{\"docs\":0}", false);
            let inside = prepare("probe_tokenless", "{}");
            assert_eq!(replay_text(&inside).as_deref(), Some("{\"docs\":0}"), "{inside}");
            // After the window closes it runs live again.
            let _ = validate("{\"loop_guard_read_window_ms\":0}");
            let expired = prepare("probe_tokenless", "{}");
            assert!(replay_text(&expired).is_none(), "{expired}");
            // A blocked input (a directory) never replays, even inside the window.
            let _ = validate("{\"loop_guard_read_window_ms\":60000}");
            let dir = root.join("adir");
            std::fs::create_dir_all(&dir).expect("dir");
            let blocked_args = format!("{{\"path\":{}}}", json_string(&dir.to_string_lossy()));
            prepare("probe_tokenless", &blocked_args);
            execute("probe_tokenless", &blocked_args, "{\"blocked\":true}", false);
            let blocked_replay = prepare("probe_tokenless", &blocked_args);
            assert!(replay_text(&blocked_replay).is_none(), "{blocked_replay}");
            restore_defaults();
        });
    }

    #[test]
    fn a_replayed_body_bumps_the_repeat_count_and_fires_the_threshold() {
        hold(|| {
            let root = scratch("loop-guard-replay-bump");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            // list_unknowns is a catalog-derived read with no path inputs
            // (D1 + D4): its body stores with the empty token and replays on
            // the window. Store one body, then drive two replays through the
            // production path (exchange).
            prepare("list_unknowns", "{}");
            let stored = execute("list_unknowns", "{}", "{\"entries\":[{\"id\":\"d5-pin\"}]}", false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            let first = exchange(&root, 1, "list_unknowns", "{}");
            assert!(first.contains("d5-pin"), "{first}");
            assert!(!first.contains("reached 3"), "{first}");
            let second = exchange(&root, 2, "list_unknowns", "{}");
            assert!(second.contains("d5-pin"), "{second}");
            // D5: the replay path bumps the count, and the threshold advisory
            // fires from the replay and rides the response (D3).
            assert!(second.contains("repeated call list_unknowns reached 3"), "{second}");
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("reached 3"), "{trace}");
            restore_defaults();
        });
    }

    #[test]
    fn a_live_slot_bumps_only_on_a_matching_body() {
        hold(|| {
            let root = scratch("loop-guard-bump-pin");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_replay\",\"loop_guard_read_window_ms\":60000}");
            let sample = root.join("sample.bin");
            std::fs::write(&sample, b"alpha").expect("sample");
            let args = format!("{{\"path\":{}}}", json_string(&sample.to_string_lossy()));
            let _ = prepare("probe_replay", &args);
            let stored = execute("probe_replay", &args, "{\"v\":1}", false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            // D5: a matching body bumps the live slot's count by exactly one.
            let bumped = record_replay("probe_replay", &args, "{\"v\":1}");
            assert!(bumped.contains("\"repeat_count\":2"), "{bumped}");
            // A differing body does not bump.
            let held = record_replay("probe_replay", &args, "{\"v\":2}");
            assert!(held.contains("\"repeat_count\":2"), "{held}");
            // A matching body bumps again.
            let bumped_again = record_replay("probe_replay", &args, "{\"v\":1}");
            assert!(bumped_again.contains("\"repeat_count\":3"), "{bumped_again}");
            restore_defaults();
        });
    }

    #[test]
    fn a_cancellation_leaves_another_tools_read_slot_alive() {
        hold(|| {
            let root = scratch("loop-guard-cancel");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            let _ = validate("{\"loop_guard_read_tools\":\"probe_read\",\"loop_guard_read_window_ms\":60000}");
            let sample = root.join("sample.bin");
            std::fs::write(&sample, b"alpha").expect("sample");
            let args = format!("{{\"path\":{}}}", json_string(&sample.to_string_lossy()));
            let _ = prepare("probe_read", &args);
            execute("probe_read", &args, "{\"bytes\":\"alpha\"}", false);
            assert!(replay_text(&prepare("probe_read", &args)).is_some());
            // D6-S1: a cancelled call to another tool drops only its own slot;
            // probe_read's read slot survives the cancellation.
            let cancelled = execute("probe_cancel", "{}", "Request cancelled", true);
            assert!(cancelled.contains("\"blocked\":false"), "{cancelled}");
            let after = prepare("probe_read", &args);
            assert_eq!(replay_text(&after).as_deref(), Some("{\"bytes\":\"alpha\"}"), "{after}");
            restore_defaults();
        });
    }

    #[test]
    fn an_unrelated_failure_preserves_other_tools_alternation_evidence() {
        hold(|| {
            let root = scratch("loop-guard-fail-recent");
            restore_defaults();
            bind_root(&root);
            reset_counts();
            // Build period-2 alternation evidence for two plain tools.
            for (tool, args, response) in [
                ("probe_a", "{\"n\":1}", "{\"v\":1}"),
                ("probe_b", "{\"n\":2}", "{\"v\":2}"),
                ("probe_a", "{\"n\":1}", "{\"v\":1}"),
                ("probe_b", "{\"n\":2}", "{\"v\":2}"),
            ] {
                let _ = execute(tool, args, response, false);
            }
            // D6-S2: an unrelated failure of probe_c must not erase the recent
            // evidence of probe_a and probe_b.
            let failed = execute("probe_c", "{}", "nope", true);
            assert!(failed.contains("\"blocked\":false"), "{failed}");
            // Completing the alternation now still detects the longer span,
            // which only survives because the failure kept the other entries.
            for (tool, args, response) in [
                ("probe_a", "{\"n\":1}", "{\"v\":1}"),
                ("probe_b", "{\"n\":2}", "{\"v\":2}"),
            ] {
                let _ = execute(tool, args, response, false);
            }
            let trace = std::fs::read_to_string(trace_file().expect("trace path")).expect("trace");
            assert!(trace.contains("alternating calls reached 6"), "{trace}");
            restore_defaults();
        });
    }

    #[test]
    fn a_second_bind_root_reapplies_a_changed_environment() {
        hold(|| {
            let root = scratch("loop-guard-env-rebind");
            restore_defaults();
            std::env::set_var("REA_LOOP_GUARD_READ_WINDOW_MS", "60000");
            bind_root(&root);
            let report = validate("{}");
            assert!(report.contains("\"read_window_ms\":60000"), "{report}");
            // D6-S3: a second bind_root re-applies the environment after a change.
            std::env::set_var("REA_LOOP_GUARD_READ_WINDOW_MS", "120000");
            bind_root(&root);
            let report = validate("{}");
            assert!(report.contains("\"read_window_ms\":120000"), "{report}");
            std::env::remove_var("REA_LOOP_GUARD_READ_WINDOW_MS");
            restore_defaults();
        });
    }

    #[test]
    fn two_sessions_key_the_guard_on_their_own_documents() {
        hold(|| {
            let root_a = scratch("loop-guard-doc-a").canonicalize().expect("canonical a");
            let root_b = scratch("loop-guard-doc-b").canonicalize().expect("canonical b");
            restore_defaults();
            bind_root(&root_a);
            reset_counts();
            let doc_a = root_a.join("a.bin");
            let doc_b = root_b.join("b.bin");
            std::fs::write(&doc_a, b"alpha probe bytes").expect("doc a");
            std::fs::write(&doc_b, b"beta probe bytes").expect("doc b");
            let open_args = |doc: &Path| {
                format!("{{\"path\":{},\"format\":\"raw-binary\",\"architecture\":\"x86_64\",\"entry_point\":\"0x0\"}}",
                    json_string(&doc.to_string_lossy()))
            };
            // inspect_yara_matches is readOnlyHint:true and carries a document
            // property: dispatch_tool injects the session document, and the
            // guard must key that effective argument (D2).
            let tool = "inspect_yara_matches";
            let rule_file = root_a.join("probe.rule");
            std::fs::write(&rule_file, "rule probe_d2 { strings: $a = \"alpha\" condition: $a }\n").expect("rule file");
            let args = format!("{{\"path\":{},\"rule_paths\":[{}]}}", json_string(&doc_a.to_string_lossy()), json_string(&rule_file.to_string_lossy()));
            // Session A opens doc_a, stores a body and replays it. A's repeat
            // key carries the injected document, so it is distinct from the key
            // the raw arguments alone would produce.
            let opened_a = exchange(&root_a, 1, "open_binary", &open_args(&doc_a));
            assert!(!opened_a.contains("\"isError\":true"), "{opened_a}");
            let a1 = exchange(&root_a, 2, tool, &args);
            assert!(!a1.contains("\"isError\":true"), "{a1}");
            let a2 = exchange(&root_a, 3, tool, &args);
            assert!(!a2.contains("\"isError\":true"), "{a2}");
            // Session B has NOT opened a document, so its effective arguments
            // carry no injected document and its repeat key is the raw one. The
            // defect keyed every session on the raw arguments: B would hit A's
            // slot, be served A's body and ride a repeat advisory. With the fix
            // B keys on its own effective arguments and runs live instead. The
            // discrimination is made here, before any root-switching open, so
            // no non-read tool has dropped A's slot yet.
            let b1 = exchange(&root_b, 4, tool, &args);
            assert!(!b1.contains("\"isError\":true"), "{b1}");
            assert!(!b1.contains("reached 3"), "{b1}");
            // Session B opens its own document. From here it keys on that
            // document and reaches the threshold on its own slot, so the body
            // B is served is B's own, never A's.
            let opened_b = exchange(&root_b, 5, "open_binary", &open_args(&doc_b));
            assert!(!opened_b.contains("\"isError\":true"), "{opened_b}");
            let b2 = exchange(&root_b, 6, tool, &args);
            assert!(!b2.contains("\"isError\":true"), "{b2}");
            let b3 = exchange(&root_b, 7, tool, &args);
            assert!(!b3.contains("\"isError\":true"), "{b3}");
            let b4 = exchange(&root_b, 8, tool, &args);
            assert!(!b4.contains("\"isError\":true"), "{b4}");
            assert!(b4.contains("reached 3"), "{b4}");
            restore_defaults();
        });
    }

    fn catalog_tool_names() -> Vec<String> {
        let text = std::fs::read_to_string("core/mcp_catalog.json")
            .unwrap_or_else(|error| panic!("core/mcp_catalog.json: {error}"));
        let node = parse_value(&text).expect("catalog json");
        let Node::Map(fields) = node else {
            panic!("catalog root");
        };
        let Some(Node::List(tools)) = map_field(&fields, "tools") else {
            panic!("catalog tools");
        };
        let mut names = Vec::new();
        for (index, row) in tools.iter().enumerate() {
            let Node::Map(row) = row else {
                panic!("catalog tool {index} is not an object");
            };
            let Some(Node::Text(name)) = map_field(row, "name") else {
                panic!("catalog tool {index} has no name");
            };
            if name.is_empty() {
                panic!("catalog tool {index} has an empty name");
            }
            names.push(name.clone());
        }
        names
    }

    fn sampling_result_envelope(tool: &str, arguments: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"call-1\",\"name\":{},\"input\":{arguments}}}],\"stopReason\":\"toolUse\"}}}}",
            json_string(tool)
        )
    }

    fn sampling_request_envelope(tool: &str, arguments: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"sampling/createMessage\",\"params\":{{\"messages\":[{{\"role\":\"assistant\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"call-1\",\"name\":{},\"input\":{arguments}}}]}}],\"maxTokens\":16}}}}",
            json_string(tool)
        )
    }

    fn conformance_divergence(tool: &str, arguments: &str, payload: &str) -> Option<String> {
        let Some(sampling) = sampling_keyed_call(payload) else {
            return Some(format!("tool={tool} field=sampling_shape"));
        };
        let direct = keyed_call(tool, arguments);
        let mut line = format!("tool={tool}");
        let mut diverged = false;
        if direct.0 != sampling.0 {
            line.push_str(" field=effective_arg_key");
            diverged = true;
        }
        if direct.1 != sampling.1 {
            line.push_str(" field=read_set");
            diverged = true;
        }
        diverged.then_some(line)
    }

    fn bind_catalog_root(name: &str) -> Option<String> {
        let previous = std::env::var("REA_LOOP_GUARD_READ_TOOLS").ok();
        std::env::remove_var("REA_LOOP_GUARD_READ_TOOLS");
        bind_root(&scratch(name));
        reset_counts();
        previous
    }

    fn release_catalog_root(previous: Option<String>) {
        restore_defaults();
        match previous {
            Some(value) => std::env::set_var("REA_LOOP_GUARD_READ_TOOLS", value),
            None => std::env::remove_var("REA_LOOP_GUARD_READ_TOOLS"),
        }
    }

    #[test]
    fn sampling_and_direct_origins_share_keys_for_every_catalog_tool() {
        hold(|| {
            let previous = bind_catalog_root("loop-guard-sampling-matrix");
            let names = catalog_tool_names();
            assert!(names.len() > 1, "catalog listed {}", names.len());
            let arguments = "{\"zeta\":1,\"alpha\":\"probe\"}";
            let mut covered = 0usize;
            for tool in &names {
                let payload = sampling_result_envelope(tool, arguments);
                if let Some(line) = conformance_divergence(tool, arguments, &payload) {
                    panic!("{line}");
                }
                if keyed_call(tool, arguments).1 {
                    covered += 1;
                }
            }
            assert!(covered > 0, "catalog read set covered none of {}", names.len());
            assert!(covered < names.len(), "catalog read set covered every tool ({covered})");
            release_catalog_root(previous);
        });
    }

    #[test]
    fn a_mutated_sampling_envelope_is_caught_by_the_conformance_matrix() {
        hold(|| {
            let previous = bind_catalog_root("loop-guard-sampling-mutation");
            let tool = "list_unknowns";
            let arguments = "{\"zeta\":1,\"alpha\":\"probe\"}";
            let faithful = sampling_result_envelope(tool, arguments);
            assert!(conformance_divergence(tool, arguments, &faithful).is_none(), "{faithful}");
            let mutated_input = sampling_result_envelope(tool, "{\"zeta\":1,\"alpha\":\"probe\",\"mutated\":true}");
            let caught = conformance_divergence(tool, arguments, &mutated_input)
                .expect("mutated input must fail the matrix");
            assert!(caught.contains("tool=list_unknowns"), "{caught}");
            assert!(caught.contains("field=effective_arg_key"), "{caught}");
            assert!(!caught.contains("field=read_set"), "{caught}");
            let renamed = sampling_result_envelope("list_documents", arguments);
            let caught = conformance_divergence(tool, arguments, &renamed)
                .expect("renamed tool_use must fail the matrix");
            assert!(caught.contains("tool=list_unknowns"), "{caught}");
            assert!(caught.contains("field=effective_arg_key"), "{caught}");
            assert!(caught.contains("field=read_set"), "{caught}");
            release_catalog_root(previous);
        });
    }

    #[test]
    fn a_sampling_tool_use_round_trips_through_the_production_guard() {
        hold(|| {
            let previous = bind_catalog_root("loop-guard-sampling-round-trip");
            let tool = "list_unknowns";
            let arguments = "{\"b\":1,\"a\":2}";
            let body = "{\"entries\":[{\"id\":\"sampling-origin\"}]}";
            let result = sampling_result_envelope(tool, arguments);
            let request = sampling_request_envelope(tool, arguments);
            assert!(conformance_divergence(tool, arguments, &result).is_none(), "{result}");
            assert!(conformance_divergence(tool, arguments, &request).is_none(), "{request}");
            let stored = execute_sampling(&result, body, false);
            assert!(stored.contains("\"blocked\":false"), "{stored}");
            assert!(stored.contains("\"tool\":\"list_unknowns\""), "{stored}");
            let direct = prepare(tool, "{\"a\":2,\"b\":1}");
            assert_eq!(replay_text(&direct).as_deref(), Some(body), "{direct}");
            let again = prepare_sampling(&result);
            assert_eq!(replay_text(&again).as_deref(), Some(body), "{again}");
            let continued = prepare_sampling(&request);
            assert_eq!(replay_text(&continued).as_deref(), Some(body), "{continued}");
            let other = prepare(tool, "{\"a\":3,\"b\":1}");
            assert!(replay_text(&other).is_none(), "{other}");

            reset_counts();
            let plain = "list_documents";
            let plain_result = sampling_result_envelope(plain, arguments);
            assert!(conformance_divergence(plain, arguments, &plain_result).is_none());
            assert!(!keyed_call(plain, arguments).1);
            let ran = execute_sampling(&plain_result, "{\"docs\":[]}", false);
            assert!(ran.contains("\"tool\":\"list_documents\""), "{ran}");
            assert!(ran.contains("\"blocked\":false"), "{ran}");
            let plain_direct = prepare(plain, arguments);
            assert!(replay_text(&plain_direct).is_none(), "{plain_direct}");
            let plain_sampling = prepare_sampling(&plain_result);
            assert!(replay_text(&plain_sampling).is_none(), "{plain_sampling}");
            release_catalog_root(previous);
        });
    }

    // Closed-form coverage only. The catalog text decides read-set membership.
    // Effective-argument keys, repeat detection, and sampling-origin keying are
    // then run through the bound guard. File freshness, opened documents, and
    // settings lists are not scenarios here. The pin below must not replace
    // loop_guard_read_tools: an empty read list would hide a catalog miss.
    const CENSUS_SCENARIOS: [&str; 4] = [
        "read_set",
        "effective_arg_key",
        "repeat_call",
        "origin_conformance",
    ];
    const CENSUS_ARGUMENTS: &str = "{\"zeta\":1,\"alpha\":\"probe\"}";
    const CENSUS_PIN: &str = "{\"loop_guard_repeat_threshold\":3,\"loop_guard_failure_threshold\":3,\"loop_guard_require_response_match\":true,\"loop_guard_read_window_ms\":30000,\"loop_guard_output_bytes\":65536,\"loop_guard_wait_tools\":\"\",\"loop_guard_mutate_tools\":\"\",\"loop_guard_forward_tools\":\"\"}";
    const GUARD_ENV: [&str; 9] = [
        "REA_LOOP_GUARD_REPEAT_THRESHOLD",
        "REA_LOOP_GUARD_FAILURE_THRESHOLD",
        "REA_LOOP_GUARD_READ_WINDOW_MS",
        "REA_LOOP_GUARD_OUTPUT_BYTES",
        "REA_LOOP_GUARD_REQUIRE_RESPONSE_MATCH",
        "REA_LOOP_GUARD_READ_TOOLS",
        "REA_LOOP_GUARD_WAIT_TOOLS",
        "REA_LOOP_GUARD_MUTATE_TOOLS",
        "REA_LOOP_GUARD_FORWARD_TOOLS",
    ];

    struct GuardEnv {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl GuardEnv {
        fn bind(scratch_name: &str) -> Self {
            let saved: Vec<(&'static str, Option<String>)> = GUARD_ENV
                .iter()
                .map(|key| (*key, std::env::var(key).ok()))
                .collect();
            for entry in saved.iter() {
                std::env::remove_var(entry.0);
            }
            bind_root(&scratch(scratch_name));
            let _ = validate(CENSUS_PIN);
            reset_counts();
            Self { saved }
        }
    }

    impl Drop for GuardEnv {
        fn drop(&mut self) {
            restore_defaults();
            for (key, value) in self.saved.drain(..) {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    struct ParsedTool {
        name: String,
        read_only: bool,
    }

    struct ScenarioCoverage {
        tool: String,
        read_only: bool,
        covered: [bool; 4],
    }

    impl ScenarioCoverage {
        fn gap_lines(&self) -> Vec<String> {
            CENSUS_SCENARIOS
                .iter()
                .enumerate()
                .filter_map(|(index, scenario)| {
                    (!self.covered[index]).then(|| format!("tool={} scenario={scenario}", self.tool))
                })
                .collect()
        }
    }

    struct CensusReport {
        rows: Vec<ScenarioCoverage>,
        gaps: Vec<String>,
    }

    fn resolved_guard_name(name: &str) -> String {
        let cleaned = clean_name(name);
        qualified_inner(&cleaned).unwrap_or(cleaned)
    }

    fn classify_catalog_row(index: usize, row: &Node) -> Result<ParsedTool, String> {
        let Node::Map(fields) = row else {
            return Err(format!("row-{index}"));
        };
        let Some(Node::Text(name)) = map_field(fields, "name") else {
            return Err(format!("row-{index}"));
        };
        if clean_name(name).is_empty() {
            return Err(format!("row-{index}"));
        }
        // Same decision as catalog_read_tools: only a boolean true joins the
        // read set. A missing annotation, a false hint, or any other hint
        // stays outside it.
        let read_only = match map_field(fields, "annotations") {
            Some(Node::Map(annotations)) => {
                matches!(map_field(annotations, "readOnlyHint"), Some(Node::Bool(true)))
            }
            _ => false,
        };
        Ok(ParsedTool {
            name: name.clone(),
            read_only,
        })
    }

    fn effective_arg_key_covered(name: &str) -> bool {
        let reordered = "{\"alpha\":\"probe\",\"zeta\":1}";
        let other = "{\"alpha\":\"other\",\"zeta\":1}";
        let (key, bit) = keyed_call(name, CENSUS_ARGUMENTS);
        let (again, again_bit) = keyed_call(name, reordered);
        let (changed, _) = keyed_call(name, other);
        if key != again || bit != again_bit || key == changed || !key.contains('\0') {
            return false;
        }
        let canonical = canonical_text(CENSUS_ARGUMENTS);
        key == repeat_key(&resolved_guard_name(name), &canonical)
    }

    fn repeat_report_reached(report: &str, tool: &str) -> bool {
        let Ok(Node::Map(fields)) = parse_value(report) else {
            return false;
        };
        match map_field(&fields, "blocked") {
            Some(Node::Bool(false)) => {}
            _ => return false,
        }
        match map_field(&fields, "tool") {
            Some(Node::Text(text)) if text == tool => {}
            _ => return false,
        }
        match map_field(&fields, "repeat_count") {
            Some(Node::Number(text)) if text == "3" => {}
            _ => return false,
        }
        let Some(Node::Map(advisory)) = map_field(&fields, "advisory") else {
            return false;
        };
        match map_field(advisory, "reason") {
            Some(Node::Text(reason)) => {
                reason == &format!("repeated call {tool} reached 3 with the same arguments and the same response")
            }
            _ => false,
        }
    }

    fn repeat_call_covered(name: &str) -> bool {
        // A non-read execute drops every read slot. Finish this tool from a
        // clean map so the three calls are its own, then the next tool starts
        // clean as well.
        reset_counts();
        let resolved = resolved_guard_name(name);
        let response = "{\"status\":\"same\"}";
        let mut report = String::new();
        for _ in 0..3 {
            report = execute(name, CENSUS_ARGUMENTS, response, false);
        }
        repeat_report_reached(&report, &resolved)
    }

    fn origin_conformance_covered(name: &str) -> bool {
        let payload = sampling_result_envelope(name, CENSUS_ARGUMENTS);
        conformance_divergence(name, CENSUS_ARGUMENTS, &payload).is_none()
    }

    fn score_catalog_row(parsed: ParsedTool) -> ScenarioCoverage {
        let read_set = keyed_call(&parsed.name, CENSUS_ARGUMENTS).1 == parsed.read_only;
        ScenarioCoverage {
            tool: parsed.name.clone(),
            read_only: parsed.read_only,
            covered: [
                read_set,
                effective_arg_key_covered(&parsed.name),
                repeat_call_covered(&parsed.name),
                origin_conformance_covered(&parsed.name),
            ],
        }
    }

    /// One census over a catalog document. Every tool row is scored. A row the
    /// guard cannot account for, or a scenario the guard misses, is a gap line
    /// `tool=<name> scenario=<id>`. The tool count is the document's own.
    fn census(catalog_json: &str) -> CensusReport {
        let node = match parse_value(catalog_json) {
            Ok(node) => node,
            Err(()) => {
                return CensusReport {
                    rows: Vec::new(),
                    gaps: vec!["tool=row-0 scenario=read_set".to_owned()],
                };
            }
        };
        let Node::Map(fields) = node else {
            return CensusReport {
                rows: Vec::new(),
                gaps: vec!["tool=row-0 scenario=read_set".to_owned()],
            };
        };
        let Some(Node::List(tools)) = map_field(&fields, "tools") else {
            return CensusReport {
                rows: Vec::new(),
                gaps: vec!["tool=row-0 scenario=read_set".to_owned()],
            };
        };
        let mut rows = Vec::new();
        let mut gaps = Vec::new();
        if tools.is_empty() {
            gaps.push("tool=row-0 scenario=read_set".to_owned());
        }
        for (index, row) in tools.iter().enumerate() {
            match classify_catalog_row(index, row) {
                Ok(parsed) => rows.push(score_catalog_row(parsed)),
                Err(label) => gaps.push(format!("tool={label} scenario=read_set")),
            }
        }
        for row in &rows {
            gaps.extend(row.gap_lines());
        }
        CensusReport { rows, gaps }
    }

    fn catalog_with_added_row(catalog_json: &str, row_json: &str) -> String {
        let node = parse_value(catalog_json).expect("catalog json");
        let Node::Map(mut fields) = node else {
            panic!("catalog root");
        };
        let row = parse_value(row_json).expect("added catalog row");
        {
            let Some(tools) = fields.iter_mut().find(|(key, _)| key == "tools") else {
                panic!("catalog tools");
            };
            let Node::List(items) = &mut tools.1 else {
                panic!("catalog tools");
            };
            items.push(row);
        }
        emit(&Node::Map(fields))
    }

    #[test]
    fn every_catalog_tool_is_covered_by_the_guard_census() {
        hold(|| {
            let _guard = GuardEnv::bind("loop-guard-census");
            let text = std::fs::read_to_string("core/mcp_catalog.json").expect("core/mcp_catalog.json");
            let names = catalog_tool_names();
            let report = census(&text);
            assert!(
                report.gaps.is_empty(),
                "census tools={} gaps:\n{}",
                report.rows.len(),
                report.gaps.join("\n")
            );
            let reported: Vec<&str> = report.rows.iter().map(|row| row.tool.as_str()).collect();
            let expected: Vec<&str> = names.iter().map(String::as_str).collect();
            assert_eq!(reported, expected);
            let reads = report.rows.iter().filter(|row| row.read_only).count();
            assert!(reads > 0, "read set covered none of {}", report.rows.len());
            assert!(reads < report.rows.len(), "read set covered every tool ({reads})");
            for row in &report.rows {
                assert_eq!(
                    row.covered.iter().filter(|flag| **flag).count(),
                    CENSUS_SCENARIOS.len(),
                    "tool={}",
                    row.tool
                );
            }
        });
    }

    #[test]
    fn an_excluded_tool_row_is_caught_by_the_guard_census() {
        hold(|| {
            let _guard = GuardEnv::bind("loop-guard-census-mutation");
            // The bound read set is the embedded catalog. This document names a
            // read-only tool that set does not contain, beside a non-read row
            // the same guard can account for.
            let catalog = "{\"tools\":[\
                {\"name\":\"census_excluded_tool\",\"title\":\"Census excluded tool\",\"description\":\"Read-only row absent from the bound guard read set.\",\"inputSchema\":{\"type\":\"object\",\"additionalProperties\":false},\"annotations\":{\"readOnlyHint\":true}},\
                {\"name\":\"census_plain_tool\",\"title\":\"Census plain tool\",\"description\":\"Non-read row classified outside the bound guard read set.\",\"inputSchema\":{\"type\":\"object\",\"additionalProperties\":false},\"annotations\":{\"readOnlyHint\":false}}\
            ]}";
            let report = census(catalog);
            assert_eq!(
                report.gaps,
                vec!["tool=census_excluded_tool scenario=read_set".to_owned()]
            );
            let excluded = report
                .rows
                .iter()
                .find(|row| row.tool == "census_excluded_tool")
                .expect("excluded row");
            assert!(excluded.read_only);
            assert!(!excluded.covered[0]);
            assert!(excluded.covered[1] && excluded.covered[2] && excluded.covered[3]);
            let plain = report
                .rows
                .iter()
                .find(|row| row.tool == "census_plain_tool")
                .expect("plain row");
            assert!(!plain.read_only);
            assert!(plain.covered.iter().all(|flag| *flag));
        });
    }

    #[test]
    fn an_added_catalog_row_stays_covered_by_the_guard_census() {
        hold(|| {
            let _guard = GuardEnv::bind("loop-guard-census-adapt");
            let product_path = PathBuf::from("core/mcp_catalog.json");
            let before = std::fs::read(&product_path).expect("core/mcp_catalog.json");
            let text = String::from_utf8(before.clone()).expect("catalog utf-8");
            let base = catalog_tool_names();
            let added = "{\"name\":\"census_added_tool\",\"title\":\"Census added tool\",\"description\":\"Well-formed catalog row added only in a temporary census copy.\",\"inputSchema\":{\"type\":\"object\",\"additionalProperties\":false},\"annotations\":{\"readOnlyHint\":false}}";
            assert!(base.iter().all(|name| name != "census_added_tool"));
            let augmented = catalog_with_added_row(&text, added);
            let copy_dir = scratch("loop-guard-census-catalog-copy");
            let copy_path = copy_dir.join("mcp_catalog.json");
            std::fs::write(&copy_path, &augmented).expect("temp catalog");
            let reread = std::fs::read_to_string(&copy_path).expect("temp catalog");
            assert_eq!(reread, augmented);
            assert!(reread.contains("\"census_added_tool\""));
            assert!(!before.windows(added.len()).any(|window| window == added.as_bytes()));
            let report = census(&reread);
            assert!(
                report.gaps.is_empty(),
                "census tools={} gaps:\n{}",
                report.rows.len(),
                report.gaps.join("\n")
            );
            assert_eq!(report.rows.len(), base.len() + 1);
            let last = report.rows.last().expect("added row");
            assert_eq!(last.tool, "census_added_tool");
            assert!(!last.read_only);
            assert_eq!(last.covered.iter().filter(|flag| **flag).count(), CENSUS_SCENARIOS.len());
            let after = std::fs::read(&product_path).expect("core/mcp_catalog.json");
            assert_eq!(before, after);
        });
    }
}
