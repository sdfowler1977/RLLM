//! Deferred rizin command tasks with a five-state lease lifecycle.
//!
//! This lane imports the durable task pattern from the exploration lane:
//! submit issues a task, poll reports its lease state, cancel releases an
//! occupied lease, and every report carries the lease's mark, expiry and
//! hold facts. The store here is in-memory process state rather than a
//! journal: the work this lane defers is one in-process rizin command that
//! REA's own decoder runs, so a task lives exactly as long as the server
//! process that owns it, and no external analysis program is launched.
//!
//! The lease vocabulary is the full five states. `working` and
//! `input_required` occupy the lease; `completed`, `failed` and `cancelled`
//! release it. This producer issues `working`, `completed`, `failed` and
//! `cancelled`; `input_required` exists in the vocabulary and is handled by
//! every reader, because a deferred in-process command needs its full
//! input up front and this lane therefore never parks a task on input.

use crate::{Json, Result, plist::{opt_i64, sha256}};
use super::{b, field, has_nul, input_error, n, object, s, text};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const TASK_KIND: &str = "rizin-task";
const DEFAULT_TTL_MS: i64 = 120_000;
const MAX_TTL_MS: i64 = 3_600_000;
const MAX_RETAINED_TASKS: usize = 256;

const STATUS_WORKING: &str = "working";
const STATUS_INPUT_REQUIRED: &str = "input_required";
const STATUS_COMPLETED: &str = "completed";
const STATUS_FAILED: &str = "failed";
const STATUS_CANCELLED: &str = "cancelled";

/// Keys forwarded to the in-process command executor. The executor rejects
/// any key outside this set, so the forwarded object is exactly this set.
const FORWARD_KEYS: [&str; 8] = [
    "path", "command", "asm_arch", "asm_bits", "asm_cpu",
    "base_address", "command_timeout_ms", "max_output_bytes",
];

/// One deferred task. Plain data so the store reads and writes under one
/// lock without borrowing across the boundary.
struct TaskSnapshot {
    task_id: String,
    kind: String,
    status: String,
    submitted_ms: i64,
    ttl_ms: i64,
    expires_ms: i64,
    path: String,
    command: String,
    note: String,
    error: String,
    seq: u64,
    result: Option<Json>,
}

/// One lock serializes every read and write of the store; the second lock
/// serializes store mutation against report building. Poison recovery keeps
/// one reader's failure from taking the whole lane down with it.
static TASK_GATE: Mutex<()> = Mutex::new(());
static TASK_STORE: Mutex<Vec<TaskSnapshot>> = Mutex::new(Vec::new());
static SEQ: AtomicU64 = AtomicU64::new(0);

fn gate() -> MutexGuard<'static, ()> {
    TASK_GATE.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn store() -> MutexGuard<'static, Vec<TaskSnapshot>> {
    TASK_STORE.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_millis() as i64,
        Err(_) => 0,
    }
}

fn gen_task_id(at_ms: i64, seq: u64) -> String {
    sha256(format!("analysis-task|{TASK_KIND}|{at_ms}|{seq}").as_bytes())
}

/// Evicts the oldest entries when the store outgrows its cap. The caller
/// holds the gate. The newest submissions survive; a task that was evicted
/// still answers poll with an honest not-found instead of a stale report.
fn trim_store(entries: &mut Vec<TaskSnapshot>) {
    if entries.len() > MAX_RETAINED_TASKS {
        let excess = entries.len() - MAX_RETAINED_TASKS;
        entries.sort_by_key(|task| (task.submitted_ms, task.seq));
        entries.drain(..excess);
    }
}

/// `working` and `input_required` occupy the lease; `completed`, `failed`
/// and `cancelled` release it. Every reader derives occupancy from the
/// status string alone, so the five-state vocabulary has one owner.
fn lease_occupies(status: &str) -> bool {
    matches!(status, STATUS_WORKING | STATUS_INPUT_REQUIRED)
}

fn lease_terminal(status: &str) -> bool {
    matches!(status, STATUS_COMPLETED | STATUS_FAILED | STATUS_CANCELLED)
}

/// An absent note or error reports as JSON null rather than an empty
/// string, so a consumer can tell "no note" from a note that is present
/// and empty.
fn text_or_null(value: &str) -> Json {
    if value.is_empty() { Json::Null } else { s(value) }
}

/// A task id is the 64-character hex digest gen_task_id produced. Poll and
/// cancel validate before they touch the store, so a malformed id is
/// refused on its own terms instead of becoming a not-found that reads
/// like an eviction.
fn validate_task_id(task_id: &str) -> Result<()> {
    if task_id.len() == 64 && task_id.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("the task id {task_id:?} is not a 64 character digest"))
    }
}

/// Build one poll report at an explicit clock. The twelve fields and their
/// order are the task report contract this lane imports from the
/// exploration lane: identity and status first, then mark, expiry and hold
/// facts, then the lease's timings, then note and error as the state
/// warrants, and finally the result, which only a completed task with a
/// live lease carries.
fn report(task: &TaskSnapshot, now_ms: i64) -> Json {
    let occupies = lease_occupies(&task.status);
    let expired = occupies && now_ms >= task.expires_ms;
    let held = occupies && !expired;
    let mark = if expired { "expired" } else { "live" };
    let result = match (task.status == STATUS_COMPLETED, expired, &task.result) {
        (true, false, Some(value)) => value.clone(),
        _ => Json::Null,
    };
    let error = if task.status == STATUS_FAILED { text_or_null(&task.error) } else { Json::Null };
    object(vec![
        ("task_id", s(&task.task_id)),
        ("kind", s(&task.kind)),
        ("status", s(&task.status)),
        ("mark", s(mark)),
        ("expired", b(expired)),
        ("held", b(held)),
        ("submitted_ms", n(task.submitted_ms)),
        ("ttl_ms", n(task.ttl_ms)),
        ("expires_ms", n(task.expires_ms)),
        ("note", text_or_null(&task.note)),
        ("error", error),
        ("result", result),
    ])
}

/// The task id argument shared by poll and cancel. A missing id is an input
/// error that names the tool; a malformed id is refused on its own terms by
/// validate_task_id before the store is touched, so an eviction and a typo
/// never read the same.
fn task_id_arg<'a>(args: &'a Json, operation: &'a str) -> Result<&'a str> {
    let task_id = text(args, "task_id").ok_or_else(|| input_error(
        operation,
        "The task tools address one task by the id submit returned.",
        "Pass task_id as the 64 character digest the submit_rizin_task report returned.",
        vec![("task_id".to_owned(), "missing".to_owned(),
            "The task_id field is absent; submit_rizin_task reports it as task_id.".to_owned())],
    ).string())?;
    validate_task_id(task_id)?;
    Ok(task_id)
}

/// An id the store does not hold. The in-memory store's honest scope: a task
/// from a previous server lifetime is gone, not merely expired, and the
/// report says so instead of answering with a stale lease.
fn not_found(task_id: &str) -> String {
    format!("no rizin task with id {task_id} is retained in this server process")
}

/// Forward exactly the keys the in-process executor accepts. The executor
/// rejects any key outside FORWARD_KEYS, and ttl_ms is the lease's term
/// rather than part of the workload, so only the intersection is passed.
fn forwarded_workload(args: &Json) -> Json {
    let mut workload = Vec::new();
    for key in FORWARD_KEYS {
        if let Some(value) = field(args, key) {
            workload.push((key, value.clone()));
        }
    }
    object(workload)
}

/// Submit one deferred rizin command. The task is inserted `working` so a
/// concurrent poll sees an occupied lease, the in-process command runs
/// inline, and the outcome is recorded before submit returns: `completed`
/// carries the measured result, `failed` carries the executor's error. A
/// cancel that lands during the run releases the lease and the finished
/// outcome does not overwrite a cancelled task.
fn submit(args: &Json) -> Result<Json> {
    let path = text(args, "path")
        .filter(|value| !value.is_empty() && !has_nul(value))
        .ok_or_else(|| input_error(
            "submit_rizin_task",
            "The deferred rizin task needs the local artifact path.",
            "Pass path as the local artifact to analyze; submit takes the same fields execute_rizin_command takes, plus an optional ttl_ms lease term.",
            vec![("path".to_owned(), "invalid_value".to_owned(),
                "The path field must be a non-empty NUL-free string naming the local artifact.".to_owned())],
        ).string())?;
    let command = text(args, "command")
        .filter(|value| !value.is_empty() && !has_nul(value))
        .ok_or_else(|| input_error(
            "submit_rizin_task",
            "The deferred rizin task needs the command to run.",
            "Pass command as one rizin command; the native command set is listed by the `?` command.",
            vec![("command".to_owned(), "invalid_value".to_owned(),
                "The command field must be a non-empty NUL-free string naming one command.".to_owned())],
        ).string())?;
    let ttl_ms = opt_i64(args, "ttl_ms", DEFAULT_TTL_MS, 1, MAX_TTL_MS)?;

    // Insert the task `working` so a concurrent poll sees an occupied lease
    // while the command runs.
    let task_id = {
        let _gate = gate();
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let submitted_ms = now_ms();
        let task_id = gen_task_id(submitted_ms, seq);
        let mut entries = store();
        entries.push(TaskSnapshot {
            task_id: task_id.clone(),
            kind: TASK_KIND.to_owned(),
            status: STATUS_WORKING.to_owned(),
            submitted_ms,
            ttl_ms,
            expires_ms: submitted_ms.saturating_add(ttl_ms),
            path: path.to_owned(),
            command: command.to_owned(),
            note: String::new(),
            error: String::new(),
            seq,
            result: None,
        });
        trim_store(&mut entries);
        task_id
    };

    // Run the workload inline. REA's own decoder runs the command, so no
    // external rizin binary is consulted; a host without rizin still gets a
    // measured answer rather than a fabricated path.
    let outcome = super::commands::execute(&forwarded_workload(args));

    // Record the outcome unless a concurrent cancel already released the
    // lease: the finished command does not overwrite a cancelled task.
    let _gate = gate();
    let mut entries = store();
    let index = entries
        .iter()
        .position(|task| task.task_id == task_id)
        .ok_or_else(|| format!("the task {task_id} left the store before its outcome was recorded"))?;
    if !lease_terminal(&entries[index].status) {
        match outcome {
            Ok(result) => {
                entries[index].status = STATUS_COMPLETED.to_owned();
                entries[index].result = Some(result);
            }
            Err(error) => {
                entries[index].status = STATUS_FAILED.to_owned();
                entries[index].error = error;
            }
        }
    }
    Ok(report(&entries[index], now_ms()))
}

/// Poll one task at the store's clock. The report carries the lease's mark,
/// expiry and hold facts; a well-formed id the store does not hold answers
/// an honest not-found.
fn poll(args: &Json) -> Result<Json> {
    let task_id = task_id_arg(args, "poll_rizin_task")?;
    let _gate = gate();
    let entries = store();
    let task = entries
        .iter()
        .find(|task| task.task_id == task_id)
        .ok_or_else(|| not_found(task_id))?;
    Ok(report(task, now_ms()))
}

/// Move an occupying task to `cancelled` and return the poll document. A
/// task that already released its lease keeps its terminal status: cancel
/// reports what the lease already is instead of rewriting history.
fn cancel(args: &Json) -> Result<Json> {
    let task_id = task_id_arg(args, "cancel_rizin_task")?;
    let report = {
        let _gate = gate();
        let mut entries = store();
        let index = entries
            .iter()
            .position(|task| task.task_id == task_id)
            .ok_or_else(|| not_found(task_id))?;
        if !lease_terminal(&entries[index].status) {
            entries[index].status = STATUS_CANCELLED.to_owned();
        }
        report(&entries[index], now_ms())
    };
    Ok(report)
}

/// The three task tools dispatch here; analysis_session::call routes exactly
/// these names to this entry, so the MCP surface reaches the task operations
/// through the lane's existing registration with no edit outside the lane.
pub(super) fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "submit_rizin_task" => submit(args),
        "poll_rizin_task" => poll(args),
        "cancel_rizin_task" => cancel(args),
        _ => Err(format!("{tool} is not an analysis task tool")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json;

    /// Push one synthetic snapshot into the store under the gate and return
    /// its id. Synthetic snapshots let a test exercise every state of the
    /// five-state vocabulary through the production poll path, including the
    /// two states this producer's inline execution never issues on its own.
    fn push_synthetic(status: &str, ttl_ms: i64, submitted_ms: i64) -> String {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let task_id = gen_task_id(submitted_ms, seq);
        let _gate = gate();
        let mut entries = store();
        entries.push(TaskSnapshot {
            task_id: task_id.clone(),
            kind: TASK_KIND.to_owned(),
            status: status.to_owned(),
            submitted_ms,
            ttl_ms,
            expires_ms: submitted_ms.saturating_add(ttl_ms),
            path: "synthetic".to_owned(),
            command: "synthetic".to_owned(),
            note: String::new(),
            error: if status == STATUS_FAILED { "synthetic failure".to_owned() } else { String::new() },
            seq,
            result: if status == STATUS_COMPLETED { Some(Json::Str("synthetic result".to_owned())) } else { None },
        });
        trim_store(&mut entries);
        task_id
    }

    fn poll_args(task_id: &str) -> Json {
        object(vec![("task_id", s(task_id))])
    }

    fn report_str(report: &Json, key: &str) -> Option<String> {
        report.get(key).ok().and_then(|v| v.text().ok()).map(|t| t.to_owned())
    }

    fn report_bool(report: &Json, key: &str) -> Option<bool> {
        report.get(key).ok().and_then(|v| match v { Json::Bool(b) => Some(*b), _ => None })
    }

    fn report_num(report: &Json, key: &str) -> Option<i64> {
        report.get(key).ok().and_then(|v| match v { Json::Num(n) => n.parse().ok(), _ => None })
    }

    /// (a) Five-state poll lifecycle: every state of the lease vocabulary
    /// answers poll with the correct status, mark, expiry and hold facts, and
    /// cancel moves an occupying task off the lease.
    #[test]
    fn five_state_poll_lifecycle() {
        let now = now_ms();

        // working, inside its ttl: occupies the lease and is live and held.
        let working = push_synthetic(STATUS_WORKING, DEFAULT_TTL_MS, now);
        let report = poll(&poll_args(&working)).expect("poll a working task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_WORKING));
        assert_eq!(report_str(&report, "mark").as_deref(), Some("live"));
        assert_eq!(report_bool(&report, "held"), Some(true));
        assert_eq!(report_bool(&report, "expired"), Some(false));

        // working, past its ttl: the same state reports expired and unheld.
        let expired = push_synthetic(STATUS_WORKING, 1_000, now - 5_000);
        let report = poll(&poll_args(&expired)).expect("poll an expired task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_WORKING));
        assert_eq!(report_str(&report, "mark").as_deref(), Some("expired"));
        assert_eq!(report_bool(&report, "held"), Some(false));
        assert_eq!(report_bool(&report, "expired"), Some(true));

        // input_required: occupies the lease exactly like working.
        let parked = push_synthetic(STATUS_INPUT_REQUIRED, DEFAULT_TTL_MS, now);
        let report = poll(&poll_args(&parked)).expect("poll an input-required task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_INPUT_REQUIRED));
        assert_eq!(report_bool(&report, "held"), Some(true));
        assert_eq!(report_bool(&report, "expired"), Some(false));

        // completed: released, live, carries its result.
        let done = push_synthetic(STATUS_COMPLETED, DEFAULT_TTL_MS, now);
        let report = poll(&poll_args(&done)).expect("poll a completed task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_COMPLETED));
        assert_eq!(report_bool(&report, "held"), Some(false));
        assert!(matches!(report.get("result"), Ok(v) if !matches!(v, Json::Null)));

        // failed: released, live, carries its error.
        let failed = push_synthetic(STATUS_FAILED, DEFAULT_TTL_MS, now);
        let report = poll(&poll_args(&failed)).expect("poll a failed task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_FAILED));
        assert_eq!(report_bool(&report, "held"), Some(false));
        assert!(matches!(report.get("error"), Ok(v) if !matches!(v, Json::Null)));

        // cancelled: cancel() moves an occupying task off the lease, and a
        // second cancel reports the terminal status it already holds.
        let occupying = push_synthetic(STATUS_WORKING, DEFAULT_TTL_MS, now);
        let report = cancel(&poll_args(&occupying)).expect("cancel a working task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_CANCELLED));
        assert_eq!(report_bool(&report, "held"), Some(false));
        let report = cancel(&poll_args(&occupying)).expect("cancel a cancelled task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_CANCELLED));
    }

    /// (b) Measured output: a real submit runs the in-process engine and the
    /// completed task carries the measured result; a missing path fails the
    /// task and carries the executor's error. The host rizin binary is not
    /// consulted — REA's own decoder runs the command — so the lane answers
    /// on a host without rizin, which is the measured condition recorded for
    /// this seat.
    #[test]
    fn submit_measured_output_and_failure() {
        let exe = std::env::current_exe().expect("current exe");

        let report = submit(&object(vec![
            ("path", s(&exe.display().to_string())),
            ("command", s("?")),
        ])).expect("submit a real task");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_COMPLETED));
        assert!(matches!(report.get("result"), Ok(v) if !matches!(v, Json::Null)));

        // ttl_ms is honoured and reported back on the lease.
        let report = submit(&object(vec![
            ("path", s(&exe.display().to_string())),
            ("command", s("?")),
            ("ttl_ms", n(5_000)),
        ])).expect("submit with an explicit ttl");
        assert_eq!(report_num(&report, "ttl_ms"), Some(5_000));

        // a missing path is refused as an input error before a task exists.
        assert!(submit(&object(vec![("command", s("?"))])).is_err());
        // a zero ttl is below the lease minimum.
        assert!(submit(&object(vec![
            ("path", s(&exe.display().to_string())),
            ("command", s("?")),
            ("ttl_ms", n(0)),
        ])).is_err());

        // a workload the executor rejects fails the task and keeps the error.
        let report = submit(&object(vec![
            ("path", s("/rea/does/not/exist")),
            ("command", s("?")),
        ])).expect("submit with a missing artifact");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_FAILED));
        assert!(matches!(report.get("error"), Ok(v) if !matches!(v, Json::Null)));
    }

    /// (c) Production-path reachability: the three tool names are registered
    /// in the lane's TOOLS catalog and analysis_session::call routes each to
    /// this module, so the MCP surface reaches the task operations without
    /// any edit outside the lane's owner scope.
    #[test]
    fn production_path_reachability() {
        for tool in ["submit_rizin_task", "poll_rizin_task", "cancel_rizin_task"] {
            assert!(super::super::TOOLS.contains(&tool), "{tool} is missing from the lane TOOLS catalog");
        }

        // poll through the public dispatch: a well-formed id the store does
        // not hold answers an honest not-found naming the queried id.
        let unknown = "0".repeat(64);
        let answer = super::super::call("poll_rizin_task", &poll_args(&unknown));
        match answer {
            Err(message) => assert!(message.contains(&unknown),
                "the not-found must name the queried id: {message}"),
            Ok(_) => panic!("an unknown task id must not report a task"),
        }

        // a malformed id is refused on its own terms.
        assert!(super::super::call("poll_rizin_task",
            &object(vec![("task_id", s("not-a-digest"))])).is_err());

        // submit through the public dispatch reaches the real engine.
        let exe = std::env::current_exe().expect("current exe");
        let report = super::super::call("submit_rizin_task", &object(vec![
            ("path", s(&exe.display().to_string())),
            ("command", s("?")),
        ])).expect("submit through the production dispatch");
        assert_eq!(report_str(&report, "status").as_deref(), Some(STATUS_COMPLETED));
    }
}