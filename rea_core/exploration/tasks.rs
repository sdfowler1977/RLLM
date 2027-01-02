//! Deferred explore_brief tasks, and the lease_wait wrapper over the same store.
//!
//! submit records a task id and leaves the brief workload at `working`.
//! advance runs one real step of that workload: a paused or blocked node
//! moves the task to `input_required`, a folded brief moves it to
//! `completed` and stores the brief, and a fold error moves it to `failed`.
//! cancel moves an occupying task to `cancelled`. poll reads the latest
//! row of the append-only task journal and reports one of those five
//! states. When the state is `completed`, poll includes the stored brief.
//! An occupying task whose term has lapsed is marked expired and is not
//! held. The fold of the task journal is the authority.
//!
//! The five states are the lease vocabulary in journal.rs. This module
//! does not keep a second list. A caller reads completion by polling the
//! task id. The server has no tasks status push, so this store does not
//! invent one.

use super::journal::{self};
use super::object;
use crate::Json;
use crate::Json::{Bool, Null};
use crate::plist::{self, n_i64, obj, s};
use crate::Result;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// The default term of one explore_brief task, and the longest term a
/// caller may ask for. The numbers match the lease term: a brief that is
/// still `working` or `input_required` past this term is expired.
const DEFAULT_BRIEF_TTL_MS: i64 = 120_000;
const MAX_BRIEF_TTL_MS: i64 = 3_600_000;

const TASK_KINDS: [&str; 2] = ["explore_brief", "lease_wait"];

static TASK_GATE: Mutex<()> = Mutex::new(());

#[derive(Clone)]
struct TaskSnapshot {
    task_id: String,
    kind: String,
    status: String,
    submitted_ms: i64,
    ttl_ms: i64,
    expires_ms: i64,
    object_id: Option<String>,
    node_id: Option<String>,
    target: Option<String>,
    holder: Option<String>,
    note: Option<String>,
    error: Option<String>,
    result: Option<Json>,
    seq: u64,
}

fn gate() -> std::sync::MutexGuard<'static, ()> {
    TASK_GATE.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn task_journal_path() -> std::path::PathBuf {
    journal::root().join("task-journal.jsonl")
}

fn task_seed() -> String {
    journal::chain_seed("exploration-task-journal", "tasks")
}

fn text_or_null(value: &Option<String>) -> Json {
    match value {
        Some(text) => s(text),
        None => Null,
    }
}

fn issue_task_id(kind: &str, key: &str, at_ms: i64, seq: u64) -> String {
    plist::sha256(format!("exploration-task|{kind}|{key}|{at_ms}|{seq}").as_bytes())
}

fn validate_task_id(task_id: &str) -> Result<()> {
    if task_id.len() == 64 && task_id.chars().all(|character| character.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("the task id {task_id:?} is not a 64 character digest"))
    }
}

fn optional_value(body: &Json, key: &str) -> Result<Option<Json>> {
    match body.get(key) {
        Ok(Null) => Ok(None),
        Ok(value) => Ok(Some(value.clone())),
        Err(_) => Ok(None),
    }
}

fn snapshot_from(body: &Json, seq: u64) -> Result<TaskSnapshot> {
    let task_id = journal::field_text(body, "task_id")?;
    validate_task_id(&task_id)?;
    let kind = journal::field_text(body, "kind")?;
    if !TASK_KINDS.contains(&kind.as_str()) {
        return Err(format!("the task kind {kind:?} is outside the task store"));
    }
    let raw_status = journal::field_text(body, "status")?;
    let status = journal::migrate_persisted_lease_status(&raw_status)?;
    let result = optional_value(body, "result")?;
    Ok(TaskSnapshot {
        task_id,
        kind,
        status,
        submitted_ms: object::number_field(body, "submitted_ms")?,
        ttl_ms: object::number_field(body, "ttl_ms")?,
        expires_ms: object::number_field(body, "expires_ms")?,
        object_id: object::optional_text(body, "object_id")?,
        node_id: object::optional_text(body, "node_id")?,
        target: object::optional_text(body, "target")?,
        holder: object::optional_text(body, "holder")?,
        note: object::optional_text(body, "note")?,
        error: object::optional_text(body, "error")?,
        result,
        seq,
    })
}

/// Fold the task journal. The last chain-valid row for a task id wins.
/// A digest or prev break refuses the fold. A missing file is an empty store.
fn fold_tasks() -> Result<BTreeMap<String, TaskSnapshot>> {
    let path = task_journal_path();
    let scan = journal::scan_journal(&path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the task journal carries a corrupt line at sequence {position}"
        ));
    }
    let mut expected_prev = task_seed();
    let mut tasks: BTreeMap<String, TaskSnapshot> = BTreeMap::new();
    for row in &scan.rows {
        let seq = object::number_field(row, "seq")? as u64;
        let stored = journal::field_text(row, "digest")?;
        let recomputed = journal::row_content_digest(row)?;
        if stored != recomputed || journal::field_text(row, "prev")? != expected_prev {
            return Err(format!("the task journal chain broke at sequence {seq}"));
        }
        expected_prev = stored;
        let op = journal::field_text(row, "op")?;
        if op != "task" {
            return Err(format!(
                "the task journal carries a {op} row at sequence {seq}"
            ));
        }
        let body = row
            .get("body")
            .map_err(|_| "a task row carries no body".to_owned())?;
        let snapshot = snapshot_from(body, seq)?;
        tasks.insert(snapshot.task_id.clone(), snapshot);
    }
    Ok(tasks)
}

fn load_task(task_id: &str) -> Result<TaskSnapshot> {
    let tasks = fold_tasks()?;
    tasks
        .get(task_id)
        .cloned()
        .ok_or_else(|| format!("no exploration task {task_id}"))
}

fn append_snapshot(
    row: &TaskSnapshot,
    status: &str,
    result: Option<Json>,
    error: Option<String>,
    note: Option<String>,
) -> Result<()> {
    journal::vocabulary("lease status", &journal::LEASE_STATUSES, status)?;
    let body = obj(vec![
        ("task_id", s(&row.task_id)),
        ("kind", s(&row.kind)),
        ("status", s(status)),
        ("submitted_ms", n_i64(row.submitted_ms)),
        ("ttl_ms", n_i64(row.ttl_ms)),
        ("expires_ms", n_i64(row.expires_ms)),
        ("object_id", text_or_null(&row.object_id)),
        ("node_id", text_or_null(&row.node_id)),
        ("target", text_or_null(&row.target)),
        ("holder", text_or_null(&row.holder)),
        ("note", text_or_null(&note)),
        ("error", text_or_null(&error)),
        (
            "result",
            match result {
                Some(value) => value,
                None => Null,
            },
        ),
    ]);
    journal::append_row(&task_journal_path(), &task_seed(), "task", &body)?;
    Ok(())
}

fn submit_common(
    kind: &str,
    preimage_key: &str,
    ttl_ms: i64,
    object_id: Option<String>,
    node_id: Option<String>,
    target: Option<String>,
    holder: Option<String>,
) -> Result<String> {
    if !TASK_KINDS.contains(&kind) {
        return Err(format!("the task kind {kind:?} is outside the task store"));
    }
    let _gate = gate();
    let path = task_journal_path();
    let scan = journal::scan_journal(&path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the task journal carries a corrupt line at sequence {position}"
        ));
    }
    let seq = scan.rows.len() as u64 + 1;
    let submitted_ms = journal::now_ms();
    let task_id = issue_task_id(kind, preimage_key, submitted_ms, seq);
    let row = TaskSnapshot {
        task_id: task_id.clone(),
        kind: kind.to_owned(),
        status: "working".to_owned(),
        submitted_ms,
        ttl_ms,
        expires_ms: submitted_ms.saturating_add(ttl_ms),
        object_id,
        node_id,
        target,
        holder,
        note: None,
        error: None,
        result: None,
        seq,
    };
    append_snapshot(&row, "working", None, None, None)?;
    Ok(task_id)
}

/// Record one explore_brief workload and return its task id. The brief
/// is not folded here. advance runs that fold.
pub(super) fn submit_brief(args: &Json) -> Result<String> {
    let object_id = object::required_str(args, "object_id")?;
    let node_id = object::required_str(args, "node_id")?;
    let ttl_ms = plist::opt_i64(args, "ttl_ms", DEFAULT_BRIEF_TTL_MS, 1, MAX_BRIEF_TTL_MS)?;
    let key = format!("{object_id}|{node_id}");
    submit_common(
        "explore_brief",
        &key,
        ttl_ms,
        Some(object_id),
        Some(node_id),
        None,
        None,
    )
}

fn submit_lease(target: &str, holder: &str, args: &Json) -> Result<String> {
    let ttl_ms = plist::opt_i64(
        args,
        "ttl_ms",
        journal::DEFAULT_LEASE_TTL_MS,
        1,
        journal::MAX_LEASE_TTL_MS,
    )?;
    submit_common(
        "lease_wait",
        target,
        ttl_ms,
        None,
        None,
        Some(target.to_owned()),
        Some(holder.to_owned()),
    )
}

fn report(task: &TaskSnapshot, now_ms: i64) -> Json {
    let occupies = journal::lease_occupies(&task.status);
    let expired = occupies && now_ms >= task.expires_ms;
    let held = occupies && !expired;
    let mark = if expired { "expired" } else { "live" };
    let result = if task.status == "completed" && !expired {
        match &task.result {
            Some(value) => value.clone(),
            None => Null,
        }
    } else {
        Null
    };
    let error = if task.status == "failed" {
        text_or_null(&task.error)
    } else {
        Null
    };
    obj(vec![
        ("task_id", s(&task.task_id)),
        ("kind", s(&task.kind)),
        ("status", s(&task.status)),
        ("mark", s(mark)),
        ("expired", Bool(expired)),
        ("held", Bool(held)),
        ("submitted_ms", n_i64(task.submitted_ms)),
        ("ttl_ms", n_i64(task.ttl_ms)),
        ("expires_ms", n_i64(task.expires_ms)),
        ("note", text_or_null(&task.note)),
        ("error", error),
        ("result", result),
    ])
}

fn poll_locked(task_id: &str, now_ms: i64) -> Result<Json> {
    let task = load_task(task_id)?;
    Ok(report(&task, now_ms))
}

/// Poll one task at the clock the store reads.
pub(super) fn poll(task_id: &str) -> Result<Json> {
    poll_at(task_id, journal::now_ms())
}

/// Poll one task at an explicit millisecond clock. Production poll passes
/// `journal::now_ms`. A caller that already holds the task's `expires_ms`
/// can ask what that instant reports.
pub(super) fn poll_at(task_id: &str, now_ms: i64) -> Result<Json> {
    validate_task_id(task_id)?;
    let _gate = gate();
    poll_locked(task_id, now_ms)
}

enum BriefStep {
    Wait(Option<String>),
    Finish(Json),
}

/// Read the folded brief. A paused or blocked task node still needs input.
/// Anything else, including an absent node, is ready to store.
fn classify(rendered: Json) -> Result<BriefStep> {
    let found = match rendered.get("found")? {
        Bool(flag) => *flag,
        _ => return Err("the brief result carries no found flag".to_owned()),
    };
    if !found {
        return Ok(BriefStep::Finish(rendered));
    }
    let task = rendered.get("brief")?.get("task")?;
    let state = task.get("state")?.text()?;
    if matches!(state, "paused" | "blocked") {
        let note = match task.get("note")? {
            Null => None,
            other => Some(other.text()?.to_owned()),
        };
        return Ok(BriefStep::Wait(note));
    }
    Ok(BriefStep::Finish(rendered))
}

fn brief_args(task: &TaskSnapshot) -> Result<Json> {
    let object_id = task
        .object_id
        .clone()
        .ok_or_else(|| format!("task {} carries no object id", task.task_id))?;
    let node_id = task
        .node_id
        .clone()
        .ok_or_else(|| format!("task {} carries no node id", task.task_id))?;
    Ok(obj(vec![
        ("object_id", s(&object_id)),
        ("node_id", s(&node_id)),
    ]))
}

/// Run one step of a real explore_brief workload and return the poll document.
pub(super) fn advance(task_id: &str) -> Result<Json> {
    validate_task_id(task_id)?;
    let current = {
        let _gate = gate();
        load_task(task_id)?
    };
    if journal::lease_terminal(&current.status) {
        return poll(task_id);
    }
    if journal::lease_occupies(&current.status) && journal::now_ms() >= current.expires_ms {
        return poll(task_id);
    }
    if current.kind != "explore_brief" {
        return Err(format!(
            "task {task_id} is a {} workload",
            current.kind
        ));
    }
    let args = brief_args(&current)?;
    let outcome = match object::brief(&args) {
        Err(error) => Err(error),
        Ok(rendered) => classify(rendered),
    };
    {
        let _gate = gate();
        let current = load_task(task_id)?;
        if !journal::lease_terminal(&current.status) {
            match outcome {
                Err(error) => append_snapshot(&current, "failed", None, Some(error), None)?,
                Ok(BriefStep::Wait(note)) => {
                    if current.status != "input_required" {
                        append_snapshot(&current, "input_required", None, None, note)?;
                    }
                }
                Ok(BriefStep::Finish(rendered)) => {
                    append_snapshot(&current, "completed", Some(rendered), None, None)?;
                }
            }
        }
    }
    poll(task_id)
}

/// Move an occupying task to `cancelled` and return the poll document.
pub(super) fn cancel(task_id: &str) -> Result<Json> {
    validate_task_id(task_id)?;
    {
        let _gate = gate();
        let current = load_task(task_id)?;
        if !journal::lease_terminal(&current.status) {
            append_snapshot(&current, "cancelled", None, None, None)?;
        }
    }
    poll(task_id)
}

/// Production explore_brief. Submit the workload, run one step, and return
/// the stored brief when the step completed. The task id is on the returned
/// document. A failed fold returns the fold's error. A brief that still
/// needs input returns the renderer document with the task id attached, and
/// the task stays `input_required` for a later poll.
pub(super) fn dispatch_brief(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let task_id = submit_brief(args)?;
    let view = advance(&task_id)?;
    let status = journal::field_text(&view, "status")?;
    if status == "completed" {
        let mut result = view.get("result")?.clone();
        if let crate::Json::Obj(fields) = &mut result {
            let _ = fields.insert("task_id".to_owned(), s(&task_id));
        }
        return Ok(result);
    }
    if status == "failed" {
        let error = match view.get("error")? {
            Null => "the brief task failed".to_owned(),
            other => other.text()?.to_owned(),
        };
        return Err(error);
    }
    let mut rendered = object::brief(args)?;
    if let crate::Json::Obj(fields) = &mut rendered {
        let _ = fields.insert("task_id".to_owned(), s(&task_id));
        let _ = fields.insert("task_status".to_owned(), s(&status));
    }
    Ok(rendered)
}

/// lease_wait's production body. The grant loop is the workload. The value
/// returned is the report read back from this store, not the loop's local copy.
pub(super) fn lease_wait_sync(args: &Json) -> Result<Json> {
    let target = object::required_str(args, "target")?;
    let holder = object::required_str(args, "holder")?;
    journal::validate_text("lease holder", &holder)?;
    let task_id = submit_lease(&target, &holder, args)?;
    let report = match super::lease::wait_for_grant(args) {
        Ok(report) => report,
        Err(error) => {
            let _gate = gate();
            if let Ok(current) = load_task(&task_id) {
                if !journal::lease_terminal(&current.status) {
                    let _ = append_snapshot(&current, "failed", None, Some(error.clone()), None);
                }
            }
            return Err(error);
        }
    };
    {
        let _gate = gate();
        let current = load_task(&task_id)?;
        if !journal::lease_terminal(&current.status) {
            append_snapshot(&current, "completed", Some(report), None, None)?;
        }
    }
    let view = poll(&task_id)?;
    match view.get("result")? {
        Null => Err(format!("lease task {task_id} completed without a stored result")),
        other => Ok(other.clone()),
    }
}

#[cfg(test)]
pub(super) fn latest_lease_task(target: &str) -> Result<String> {
    let _gate = gate();
    let tasks = fold_tasks()?;
    let mut best: Option<&TaskSnapshot> = None;
    for task in tasks.values() {
        if task.kind == "lease_wait" && task.target.as_deref() == Some(target) {
            if best.map(|row| task.seq >= row.seq).unwrap_or(true) {
                best = Some(task);
            }
        }
    }
    best.map(|task| task.task_id.clone())
        .ok_or_else(|| format!("no lease task for {target}"))
}

#[cfg(test)]
mod tests {
    use super::super::journal;
    use super::{advance, cancel, poll, poll_at, submit_brief, latest_lease_task, DEFAULT_BRIEF_TTL_MS};
    use crate::Json;
    use crate::plist::{obj, s};

    struct TestDataRoot {
        dir: std::path::PathBuf,
    }

    impl Drop for TestDataRoot {
        fn drop(&mut self) {
            journal::set_test_data_root(None);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn root_dir() -> TestDataRoot {
        let dir = crate::root_hygiene::test_fixture_root("rea-exploration-tasks");
        // Thread-local only: avoid process-wide REA_DATA_DIR clobbering lattice.
        journal::set_test_data_root(Some(dir.clone()));
        TestDataRoot { dir }
    }

    fn as_bool(value: &Json) -> bool {
        match value {
            Json::Bool(flag) => *flag,
            other => panic!("expected a boolean, found {other:?}"),
        }
    }

    fn as_num(value: &Json) -> i64 {
        match value {
            Json::Num(raw) => raw.parse::<i64>().expect("a whole number"),
            other => panic!("expected a number, found {other:?}"),
        }
    }

    fn status_of(document: &Json) -> String {
        document.get("status").unwrap().text().unwrap().to_owned()
    }

    fn plant_paused(object_id: &str) {
        journal::set_campaign(
            object_id,
            "map the device surface",
            "persist what is found",
            "open",
            &[],
        )
        .unwrap();
        journal::put_node(
            object_id,
            "task-1",
            "task",
            "paused",
            "none",
            &[],
            Some("waiting on the ruling"),
        )
        .unwrap();
    }

    #[test]
    fn submit_poll_reports_five_state_progression_for_a_real_brief() {
        let _root = root_dir();
        let object_id = "task-progression";
        plant_paused(object_id);
        let args = obj(vec![
            ("object_id", s(object_id)),
            ("node_id", s("task-1")),
        ]);
        let id = submit_brief(&args).unwrap();
        assert_eq!(id.len(), 64, "the task id is the sha256 of the submission");
        assert!(id.chars().all(|character| character.is_ascii_hexdigit()));
        let working = poll(&id).unwrap();
        assert_eq!(status_of(&working), "working");
        assert!(as_bool(working.get("held").unwrap()), "a fresh brief is held");
        assert_eq!(working.get("kind").unwrap().text().unwrap(), "explore_brief");

        let waiting = advance(&id).unwrap();
        assert_eq!(status_of(&waiting), "input_required");
        assert_eq!(
            waiting.get("note").unwrap().text().unwrap(),
            "waiting on the ruling",
            "the pause note is the one folded from the object"
        );

        journal::put_node(
            object_id,
            "task-1",
            "task",
            "active",
            "partial",
            &[],
            Some("the ruling landed"),
        )
        .unwrap();
        let done = advance(&id).unwrap();
        assert_eq!(status_of(&done), "completed");
        let brief = done.get("result").unwrap().get("brief").unwrap();
        assert_eq!(
            brief.get("task").unwrap().get("state").unwrap().text().unwrap(),
            "active",
            "the completed brief is the live fold, not a stand-in"
        );
        assert_eq!(
            brief.get("campaign").unwrap().get("goal").unwrap().text().unwrap(),
            "map the device surface"
        );
        assert!(!as_bool(done.get("held").unwrap()));

        let fail_id_object = "task-fail-object";
        let fail_args = obj(vec![
            ("object_id", s(fail_id_object)),
            ("node_id", s("task-1")),
        ]);
        let fail_id = submit_brief(&fail_args).unwrap();
        assert_ne!(fail_id, id, "each submission issues its own digest");
        let path = journal::journal_path(fail_id_object).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let oversized = "x".repeat(journal::MAX_LINE_BYTES + 1);
        std::fs::write(&path, oversized).unwrap();
        let failed = advance(&fail_id).unwrap();
        assert_eq!(status_of(&failed), "failed");
        let error = failed.get("error").unwrap().text().unwrap();
        assert!(
            error.contains("byte line bound"),
            "the failure is the journal fold's own error: {error}"
        );
        assert!(matches!(failed.get("result").unwrap(), Json::Null));

        let cancel_id = submit_brief(&args).unwrap();
        let cancelled = cancel(&cancel_id).unwrap();
        assert_eq!(status_of(&cancelled), "cancelled");
        assert!(!as_bool(cancelled.get("held").unwrap()));
        let still = advance(&cancel_id).unwrap();
        assert_eq!(
            status_of(&still),
            "cancelled",
            "a cancelled task does not resume"
        );

        let progression = [
            status_of(&working),
            status_of(&waiting),
            status_of(&done),
            status_of(&failed),
            status_of(&cancelled),
        ];
        assert_eq!(
            progression,
            ["working", "input_required", "completed", "failed", "cancelled"]
        );
        for state in progression {
            assert!(
                journal::LEASE_STATUSES.contains(&state.as_str()),
                "{state} is not the lease vocabulary"
            );
        }
    }

    #[test]
    fn lease_wait_returns_the_synchronous_result_of_the_same_store() {
        let _root = root_dir();
        let target = "task-lease-wrap";
        let out = super::super::call(
            "lease_wait",
            &obj(vec![
                ("target", s(target)),
                ("holder", s("lane-a")),
                ("wait_ms", Json::Num("500".to_string())),
            ]),
        )
        .unwrap();
        assert!(as_bool(out.get("granted").unwrap()), "a free target grants");
        let task_id = latest_lease_task(target).unwrap();
        let polled = poll(&task_id).unwrap();
        assert_eq!(polled.get("kind").unwrap().text().unwrap(), "lease_wait");
        assert_eq!(status_of(&polled), "completed");
        assert_eq!(
            polled.get("result").unwrap(),
            &out,
            "lease_wait returns the report stored on the task, not a second copy"
        );
    }

    #[test]
    fn poll_reports_a_stale_brief_expired_rather_than_held() {
        let _root = root_dir();
        let object_id = "task-ttl";
        plant_paused(object_id);
        let args = obj(vec![
            ("object_id", s(object_id)),
            ("node_id", s("task-1")),
        ]);
        let id = submit_brief(&args).unwrap();
        let waiting = advance(&id).unwrap();
        assert_eq!(status_of(&waiting), "input_required");
        assert!(as_bool(waiting.get("held").unwrap()));
        assert!(!as_bool(waiting.get("expired").unwrap()));
        assert_eq!(waiting.get("mark").unwrap().text().unwrap(), "live");
        let submitted = as_num(waiting.get("submitted_ms").unwrap());
        let ttl = as_num(waiting.get("ttl_ms").unwrap());
        let expires = as_num(waiting.get("expires_ms").unwrap());
        assert_eq!(ttl, DEFAULT_BRIEF_TTL_MS);
        assert_eq!(expires, submitted.saturating_add(ttl));

        let still = poll_at(&id, expires - 1).unwrap();
        assert!(as_bool(still.get("held").unwrap()), "the term has not lapsed");
        assert_eq!(still.get("mark").unwrap().text().unwrap(), "live");
        assert_eq!(status_of(&still), "input_required");

        let stale = poll_at(&id, expires).unwrap();
        assert!(as_bool(stale.get("expired").unwrap()));
        assert!(!as_bool(stale.get("held").unwrap()));
        assert_eq!(stale.get("mark").unwrap().text().unwrap(), "expired");
        assert_ne!(status_of(&stale), "held");
        assert!(matches!(stale.get("result").unwrap(), Json::Null));
        assert_eq!(
            status_of(&stale),
            "input_required",
            "expiry is a mark on the occupying state, not a sixth vocabulary token"
        );
    }

    #[test]
    fn explore_brief_production_dispatch_reaches_the_task_store() {
        let _root = root_dir();
        let object_id = "task-wire";
        journal::set_campaign(
            object_id,
            "map the device surface",
            "persist what is found",
            "open",
            &[],
        )
        .unwrap();
        journal::put_node(
            object_id,
            "task-1",
            "task",
            "active",
            "partial",
            &["evidence://wire".to_string()],
            Some("in progress"),
        )
        .unwrap();
        let out = super::super::call(
            "explore_brief",
            &obj(vec![
                ("object_id", s(object_id)),
                ("node_id", s("task-1")),
            ]),
        )
        .unwrap();
        let task_id = out.get("task_id").unwrap().text().unwrap();
        assert_eq!(task_id.len(), 64);
        let polled = poll(task_id).unwrap();
        assert_eq!(polled.get("kind").unwrap().text().unwrap(), "explore_brief");
        assert_eq!(status_of(&polled), "completed");
        assert_eq!(
            out.get("brief").unwrap(),
            polled.get("result").unwrap().get("brief").unwrap(),
            "the production response carries the brief the task store recorded"
        );
        assert_eq!(
            out.get("found").unwrap(),
            polled.get("result").unwrap().get("found").unwrap()
        );
        let stored_task = polled
            .get("result")
            .unwrap()
            .get("brief")
            .unwrap()
            .get("task")
            .unwrap();
        assert_eq!(stored_task.get("node_id").unwrap().text().unwrap(), "task-1");
        assert_eq!(stored_task.get("state").unwrap().text().unwrap(), "active");
        assert_eq!(
            stored_task.get("note").unwrap().text().unwrap(),
            "in progress"
        );
    }
}
