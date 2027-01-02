//! The slice executor: one `run_*_sweep_slice` call advances one job by at
//! most `limit` inventory items, each item executed through the shipped
//! format tool, and every outcome appended to the durable result chain.
//!
//! The executor never invents work and never forgets it:
//!
//! - The chain is scanned first. A corrupt line in the middle of the chain
//!   refuses the slice — only `read_sweep_integrity` can report a break, and
//!   the chain cannot continue past one. A torn tail left by a process that
//!   died mid-append is rewritten away, so the chain continues from the
//!   valid rows alone.
//! - The job record is reconciled to the chain before any item runs: the
//!   chain is the truth, the record a cache of it, so a crash between an
//!   append and the record save heals on the next slice instead of stalling.
//! - The admission is held for the whole slice and released on every exit,
//!   error included. A dead holder's lease expires and is taken over.
//! - The durable cancel flag is checked at the slice entry and at every item
//!   boundary. Cancellation latency is therefore bounded by one item's work:
//!   the shipped tools are single-shot in process and are not preempted
//!   mid-item.
//! - When the caller names `native_command_timeout_ms`, it is forwarded into
//!   every item's arguments — bounding each item exactly as a direct call to
//!   the shipped tool would — and the same value bounds the whole slice
//!   through a locally kept deadline checked at item boundaries.
//! - Items whose inventory row says the unit carries no body (CIL, DEX) or
//!   no code (JVM) are recorded as `no_body` / `no_code` without a tool
//!   call: the shipped tool would refuse them anyway, and the refusal is a
//!   durable fact of the inventory, not of the sweep.
//!
//! A recorded row is a recorded outcome: a `failed` item is not retried by a
//! later slice. The chain is append-only; retrying is a new prepare.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use super::store::{self, Admission};
use crate::Json;
use crate::Json::{Bool, Num, Null, Obj, Str};
use crate::plist::{self, obj, s};
use crate::Result;

/// The default number of inventory items one slice dispatches when the
/// caller names no limit.
///
/// LOW: it bounds the work of one call; the caller may always choose a
/// smaller limit, and the job resumes across calls.
const DEFAULT_SLICE_LIMIT: i64 = 64;

/// The text prefix a capped payload keeps.
const PAYLOAD_PREFIX_BYTES: usize = 16 * 1024;

/// The largest slice deadline the executor honours, matching the shipped
/// tools' own `native_command_timeout_ms` bound.
const MAX_TIMEOUT_MS: i64 = 2_147_483_647;

/// What one item's execution produced.
struct ItemOutcome {
    /// The status the result row carries: complete, failed, no_body, no_code.
    status: &'static str,
    /// The Evidence id the shipped tool retained, when it retained one.
    evidence_id: Option<String>,
    /// The tool's refusal, when the item failed.
    error: Option<String>,
    /// The stored decompilation payload, or Null on failure.
    payload: Json,
    /// Whether the payload was capped at the row bound.
    payload_capped: bool,
    /// The SHA-256 of the full payload text, empty when uncapped.
    payload_sha256: String,
}

/// The counts one slice produced, derived from the outcomes it appended.
#[derive(Default)]
struct Counters {
    completed: usize,
    failed: usize,
    no_body: usize,
    no_code: usize,
}

impl Counters {
    fn total(&self) -> usize {
        self.completed + self.failed + self.no_body + self.no_code
    }

    fn bump(&mut self, status: &str) {
        match status {
            "complete" => self.completed += 1,
            "failed" => self.failed += 1,
            "no_body" => self.no_body += 1,
            "no_code" => self.no_code += 1,
            _ => {}
        }
    }
}

/// Run one slice of one job.
pub(super) fn run_slice(format: &str, args: &Json) -> Result<Json> {
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let mut record = store::load_record(&dir)?;
    store::check_format(&record, format)?;
    let state = store::state_of(&record)?;
    if store::terminal(&state) {
        return Err(format!(
            "the sweep job {job_id} is {state}; a terminal job takes no further work — prepare a new sweep to continue over the artifact"
        ));
    }
    let path = record.get("path")?.text()?.to_owned();
    let limit = plist::opt_i64(args, "limit", DEFAULT_SLICE_LIMIT, 1, store::MAX_SLICE_LIMIT)?;
    let timeout_ms = plist::opt_i64(args, "native_command_timeout_ms", 0, 1, MAX_TIMEOUT_MS)?;
    let timeout_arg = match args.get("native_command_timeout_ms") {
        Ok(value) => Some(value.clone()),
        Err(_) => None,
    };

    // Scan the stored chain once; both exits below need it.
    let mut scan = store::scan_results(&dir)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the sweep job {job_id} result chain carries a corrupt line at sequence {position}; read_sweep_integrity reports the break and the chain cannot continue past it"
        ));
    }
    let mut notes: Vec<String> = Vec::new();
    if scan.torn_tail {
        store::rewrite_results(&dir, &scan.rows)?;
        notes.push(format!(
            "a torn tail left by an earlier process was rewritten away; the chain continues from its {} valid rows",
            scan.rows.len()
        ));
    }

    // Reconcile the record to the chain before any work: the chain is the
    // truth and the record a cache of it.
    let head = scan.head.clone().unwrap_or_else(|| store::chain_seed(&job_id));
    if head != record.get("chain_head").ok().and_then(|value| value.text().ok()).unwrap_or("")
        || scan.rows.len() as i64 != record.get("result_count").ok().and_then(|value| match value {
            Num(text) => text.parse::<i64>().ok(),
            _ => None,
        }).unwrap_or(-1)
    {
        store::put_text(&mut record, "chain_head", &head);
        store::put_count(&mut record, "result_count", scan.rows.len() as i64);
        store::save_record(&dir, &record)?;
        notes.push(
            "the job record was reconciled to the stored result chain before the slice ran; the chain is the truth and the record a cache of it"
                .to_owned(),
        );
    }

    // The inventory: loaded once, never re-derived.
    let inventory = store::load_inventory(&dir)?;
    let inventory_rows: Vec<Json> = inventory.get("rows")?.array()?.clone();

    // A cancel recorded before the slice starts ends the job without work.
    if store::cancel_requested(&dir) {
        store::put_text(&mut record, "state", "cancelled");
        store::save_record(&dir, &record)?;
        let remaining = count_unrecorded(&inventory_rows, &scan.keys);
        notes.push(
            "the cancel request was already recorded when the slice started; the job ends cancelled without running any item"
                .to_owned(),
        );
        return Ok(receipt(
            &job_id,
            format,
            &record,
            &Counters::default(),
            limit,
            true,
            false,
            remaining,
            false,
            notes,
        ));
    }

    let Admission { owner, taken_over } = store::acquire_admission(&dir)?;
    let outcome = drive(
        format,
        &dir,
        &mut record,
        &inventory_rows,
        &mut scan,
        &path,
        limit,
        timeout_ms,
        timeout_arg.as_ref(),
        notes,
    );
    store::release_admission(&dir, &owner);
    let mut receipt = outcome?;
    if let Obj(fields) = &mut receipt {
        fields.insert("admission_taken_over".to_owned(), Bool(taken_over));
    }
    Ok(receipt)
}

/// The slice body: select the unrecorded items, execute each through the
/// shipped tool, append every outcome, and settle the job state.
fn drive(
    format: &str,
    dir: &std::path::Path,
    record: &mut Json,
    inventory_rows: &[Json],
    scan: &mut store::Scan,
    path: &str,
    limit: i64,
    timeout_ms: i64,
    timeout_arg: Option<&Json>,
    mut notes: Vec<String>,
) -> Result<Json> {
    let job_id = record.get("job_id")?.text()?.to_owned();
    let mut recorded = std::mem::take(&mut scan.keys);
    let mut selected: Vec<Json> = Vec::new();
    for row in inventory_rows {
        if selected.len() >= limit as usize {
            break;
        }
        let Some(key) = row_text(row, "key") else {
            continue;
        };
        if recorded.contains(&key) {
            continue;
        }
        selected.push(row.clone());
    }

    store::put_text(record, "state", "running");
    store::save_record(dir, record)?;

    let deadline = (timeout_ms > 0)
        .then(|| Instant::now() + Duration::from_millis(timeout_ms as u64));
    let mut counters = Counters::default();
    let mut cancelled = false;
    let mut deadline_stopped = false;
    let mut prev = scan.head.clone().unwrap_or_else(|| store::chain_seed(&job_id));
    let mut seq = scan.rows.len() as u64 + 1;
    for row in &selected {
        if store::cancel_requested(dir) {
            cancelled = true;
            notes.push(
                "the durable cancel request was observed at an item boundary; the slice stopped and the job ends cancelled"
                    .to_owned(),
            );
            break;
        }
        if let Some(deadline) = &deadline {
            if Instant::now() >= *deadline {
                deadline_stopped = true;
                notes.push(format!(
                    "the slice deadline of {timeout_ms} ms elapsed at an item boundary; the job stays running and the next slice continues it"
                ));
                break;
            }
        }
        let key = row_text(row, "key").unwrap_or_default();
        let outcome = execute_item(format, path, row, timeout_arg);
        let new_result = store::NewResult {
            seq,
            prev: &prev,
            key: &key,
            status: outcome.status,
            evidence_id: outcome.evidence_id.as_deref(),
            error: outcome.error.as_deref(),
            payload: outcome.payload,
            payload_capped: outcome.payload_capped,
            payload_sha256: &outcome.payload_sha256,
        };
        prev = store::append_result(dir, &new_result)?;
        recorded.insert(key.clone());
        counters.bump(outcome.status);
        seq += 1;
        store::put_count(record, "result_count", seq as i64 - 1);
        store::put_text(record, "chain_head", &prev);
        store::save_record(dir, record)?;
    }

    let remaining = count_unrecorded(inventory_rows, &recorded);
    let state = if cancelled {
        "cancelled"
    } else if remaining == 0 {
        "complete"
    } else {
        "running"
    };
    store::put_text(record, "state", state);
    store::save_record(dir, record)?;

    Ok(receipt(
        &job_id,
        format,
        record,
        &counters,
        limit,
        cancelled,
        deadline_stopped,
        remaining,
        false,
        notes,
    ))
}

/// Execute one inventory item through the shipped format tool.
fn execute_item(
    format: &str,
    path: &str,
    row: &Json,
    timeout_arg: Option<&Json>,
) -> ItemOutcome {
    // The pre-filters: the inventory carries what the shipped tool would
    // refuse, so the refusal is recorded without a tool call.
    if matches!(format, "cil" | "dex") && row_flag(row, "has_body") == Some(false) {
        return ItemOutcome {
            status: "no_body",
            evidence_id: None,
            error: None,
            payload: Null,
            payload_capped: false,
            payload_sha256: String::new(),
        };
    }
    if format == "jvm" && row_flag(row, "has_code") == Some(false) {
        return ItemOutcome {
            status: "no_code",
            evidence_id: None,
            error: None,
            payload: Null,
            payload_capped: false,
            payload_sha256: String::new(),
        };
    }

    // The item arguments: the artifact path plus the format's own selector,
    // plus the caller's timeout when it named one.
    let mut fields: Vec<(&str, Json)> = vec![("path", s(path))];
    match format {
        "cil" => match row_text(row, "method_token") {
            Some(token) => fields.push(("method_token", s(&token))),
            None => return failed_item("the inventory row carries no method_token"),
        },
        "dex" => {
            match (row_text(row, "class_name"), row_text(row, "method_name")) {
                (Some(class), Some(method)) => {
                    fields.push(("class_name", s(&class)));
                    fields.push(("method_name", s(&method)));
                }
                _ => return failed_item("the inventory row carries no class or method name"),
            }
            match row.get("overload_index") {
                Ok(value) => fields.push(("overload_index", value.clone())),
                Err(_) => return failed_item("the inventory row carries no overload_index"),
            }
        }
        "jvm" => {
            if let Some(entry) = row_text(row, "entry") {
                if !entry.is_empty() {
                    fields.push(("entry", s(&entry)));
                }
            }
            match row.get("method_index") {
                Ok(value) => fields.push(("method_index", value.clone())),
                Err(_) => return failed_item("the inventory row carries no method_index"),
            }
        }
        "wasm" => match row.get("function_index") {
            Ok(value) => fields.push(("function_index", value.clone())),
            Err(_) => return failed_item("the inventory row carries no function_index"),
        },
        other => return failed_item(&format!("{other} is not a sweep format")),
    }
    if let Some(timeout) = timeout_arg {
        fields.push(("native_command_timeout_ms", timeout.clone()));
    }
    let item_args = obj(fields);

    // The shipped tool call, and the payload it retains.
    let (payload_key, tool): (&str, Result<Json>) = match format {
        "cil" => ("result", crate::cil::call("decompile_cil_method", &item_args)),
        "dex" => ("normalized_result", crate::apk::call("decompile_dex_method", &item_args)),
        "jvm" => ("result", crate::jvm::call("decompile_jvm_method", &item_args)),
        "wasm" => ("result", crate::wasm_body::call("decompile_wasm_function", &item_args)),
        other => ("result", Err(format!("{other} is not a sweep format"))),
    };
    let value = match tool {
        Ok(value) => value,
        Err(error) => return failed_item(&error),
    };
    let evidence_id = match value.get("evidence_id") {
        Ok(id) => match id.text() {
            Ok(id) => id.to_owned(),
            Err(_) => return failed_item("the shipped tool returned a non-text evidence_id"),
        },
        Err(_) => return failed_item("the shipped tool returned no evidence_id"),
    };
    let mut payload = match value.get(payload_key) {
        Ok(payload) => payload.clone(),
        Err(_) => return failed_item("the shipped tool returned no payload"),
    };

    // The CIL sweep stores the control flow through the shipped reader as
    // well: the merge is what answers the dedicated-tool question (RF-1) —
    // the sweep store is the persist mechanism, so no dedicated tool ships.
    if format == "cil" {
        match crate::cil::call("read_cil_control_flow", &item_args) {
            Ok(control_flow) => {
                if let Obj(fields) = &mut payload {
                    fields.insert("control_flow".to_owned(), control_flow);
                }
            }
            Err(error) => {
                if let Obj(fields) = &mut payload {
                    fields.insert(
                        "control_flow_error".to_owned(),
                        s(&format!("the control-flow read failed: {error}")),
                    );
                }
            }
        }
    }

    let (payload, payload_capped, payload_sha256) = cap_payload(payload);
    ItemOutcome {
        status: "complete",
        evidence_id: Some(evidence_id),
        error: None,
        payload,
        payload_capped,
        payload_sha256,
    }
}

/// Cap one payload at the row bound: a larger decompilation is stored as a
/// content-addressed capped record while the Evidence id still re-reads the
/// full decompilation inside the producing process.
fn cap_payload(payload: Json) -> (Json, bool, String) {
    let text = payload.string();
    if text.len() <= store::MAX_RESULT_BYTES {
        return (payload, false, String::new());
    }
    let sha256 = plist::sha256(text.as_bytes());
    let mut end = PAYLOAD_PREFIX_BYTES.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let capped = obj(vec![
        ("schema", s("CappedSweepPayload")),
        ("payload_sha256", s(&sha256)),
        ("full_payload_bytes", Num(text.len().to_string())),
        ("payload_text_prefix", s(&text[..end])),
        (
            "full_payload_re_read",
            s(&format!(
                "the inline payload exceeded the {} byte row bound; the full decompilation remains readable through the recorded evidence_id in the producing process's Evidence store",
                store::MAX_RESULT_BYTES
            )),
        ),
    ]);
    (capped, true, sha256)
}

/// A failed item: the tool's refusal, recorded whole.
fn failed_item(error: &str) -> ItemOutcome {
    ItemOutcome {
        status: "failed",
        evidence_id: None,
        error: Some(error.to_owned()),
        payload: Null,
        payload_capped: false,
        payload_sha256: String::new(),
    }
}

/// The slice receipt: what this call did, derived from the outcomes it
/// appended and the state it settled.
fn receipt(
    job_id: &str,
    format: &str,
    record: &Json,
    counters: &Counters,
    limit: i64,
    cancelled: bool,
    deadline_stopped: bool,
    remaining: usize,
    taken_over: bool,
    notes: Vec<String>,
) -> Json {
    let state = match record.get("state") {
        Ok(value) => value.text().unwrap_or("").to_owned(),
        Err(_) => String::new(),
    };
    let result_count = record
        .get("result_count")
        .ok()
        .and_then(|value| match value {
            Num(text) => Some(text.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "0".to_owned());
    let chain_head = record
        .get("chain_head")
        .and_then(|value| value.text().map(str::to_owned))
        .unwrap_or_default();
    obj(vec![
        ("schema", s("SweepSliceReceipt")),
        ("job_id", s(job_id)),
        ("format", s(format)),
        ("state", s(&state)),
        ("limit", Num(limit.to_string())),
        ("attempted", Num(counters.total().to_string())),
        ("completed", Num(counters.completed.to_string())),
        ("failed", Num(counters.failed.to_string())),
        ("no_body", Num(counters.no_body.to_string())),
        ("no_code", Num(counters.no_code.to_string())),
        ("cancelled", Bool(cancelled)),
        ("deadline_stopped", Bool(deadline_stopped)),
        ("remaining", Num(remaining.to_string())),
        ("result_count", Num(result_count)),
        ("chain_head", s(&chain_head)),
        ("admission_taken_over", Bool(taken_over)),
        ("notes", plist::strings(&notes)),
    ])
}

/// Count the inventory rows no result row has recorded.
fn count_unrecorded(inventory_rows: &[Json], recorded: &BTreeSet<String>) -> usize {
    inventory_rows
        .iter()
        .filter(|row| match row_text(row, "key") {
            Some(key) => !recorded.contains(&key),
            None => true,
        })
        .count()
}

/// The text one inventory row carries under one key.
fn row_text(row: &Json, key: &str) -> Option<String> {
    match row.get(key) {
        Ok(Str(text)) => Some(text.clone()),
        _ => None,
    }
}

/// The boolean one inventory row carries under one key.
fn row_flag(row: &Json, key: &str) -> Option<bool> {
    match row.get(key) {
        Ok(Bool(flag)) => Some(*flag),
        _ => None,
    }
}