//! The durable sweep/job model: one parameterized job per sweep over the
//! shipped bytecode tools, written under the service's data root, so a
//! sweep survives the process that started it.
//!
//! The model is four generic tools over every job — `sweep_progress`,
//! `cancel_sweep`, `sweep_job_status` and `read_sweep_integrity` — plus, per
//! format, a prepare, a slice runner, a result reader and a progress view:
//!
//! - `prepare_{cil,dex,jvm,wasm}_sweep` reads the artifact once, builds the
//!   inventory of the units the shipped format tools can select, and creates
//!   the job. A duplicate prepare over the same artifact digest resumes the
//!   existing non-terminal job instead of duplicating its work.
//! - `run_{cil,dex,jvm,wasm}_sweep_slice` advances the job by at most one
//!   slice: every item is executed through the shipped format tool — the
//!   same tools a direct call reaches — and every outcome, refusal included,
//!   is appended to the durable SHA-256-chained result store.
//! - `read_{cil,dex,jvm,wasm}_sweep` pages the stored result rows;
//!   `read_jvm_sweep_classes` pages the inventory's class members.
//! - `{cil,dex,jvm,wasm}_sweep_progress` derive the work view from the
//!   stored rows; `sweep_progress` is the same view over any job;
//!   `sweep_job_status` is the operational view; `read_sweep_integrity`
//!   re-derives every chain link from the stored bytes.
//!
//! The CIL slice additionally stores each method's control flow through the
//! shipped `read_cil_control_flow` tool, merged into the stored payload.
//! That merge is the answer to the dedicated-tool question (C4G-1 RF-1):
//! the sweep store *is* the persist mechanism for CIL control flow, so no
//! dedicated persist tool ships for it.
//!
//! Cancellation is a durable flag file observed at item boundaries; the
//! admission is a bounded expiring lease a dead holder cannot strand; and
//! progress is derived from the stored rows, never from a heartbeat.

use std::collections::BTreeMap;

#[path = "sweep/store.rs"]
mod store;
#[path = "sweep/inventory.rs"]
mod inventory;
#[path = "sweep/run.rs"]
mod run;
#[cfg(test)]
#[path = "sweep/tests.rs"]
mod tests;

use crate::Json;
use crate::Json::{Arr, Bool, Num, Null};
use crate::plist::{self, obj, s, strings};
use crate::Result;

/// The tools this lane provides.
pub const TOOLS: &[&str] = &[
    "prepare_cil_sweep",
    "prepare_dex_sweep",
    "prepare_jvm_sweep",
    "prepare_wasm_sweep",
    "run_cil_sweep_slice",
    "run_dex_sweep_slice",
    "run_jvm_sweep_slice",
    "run_wasm_sweep_slice",
    "read_cil_sweep",
    "read_dex_sweep",
    "read_jvm_sweep",
    "read_wasm_sweep",
    "read_jvm_sweep_classes",
    "cil_sweep_progress",
    "dex_sweep_progress",
    "jvm_sweep_progress",
    "wasm_sweep_progress",
    "sweep_progress",
    "cancel_sweep",
    "sweep_job_status",
    "read_sweep_integrity",
];

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "prepare_cil_sweep" => prepare("cil", args),
        "prepare_dex_sweep" => prepare("dex", args),
        "prepare_jvm_sweep" => prepare("jvm", args),
        "prepare_wasm_sweep" => prepare("wasm", args),
        "run_cil_sweep_slice" => run::run_slice("cil", args),
        "run_dex_sweep_slice" => run::run_slice("dex", args),
        "run_jvm_sweep_slice" => run::run_slice("jvm", args),
        "run_wasm_sweep_slice" => run::run_slice("wasm", args),
        "read_cil_sweep" => read_page("cil", args),
        "read_dex_sweep" => read_page("dex", args),
        "read_jvm_sweep" => read_page("jvm", args),
        "read_wasm_sweep" => read_page("wasm", args),
        "read_jvm_sweep_classes" => jvm_classes(args),
        "cil_sweep_progress" => progress("cil", args),
        "dex_sweep_progress" => progress("dex", args),
        "jvm_sweep_progress" => progress("jvm", args),
        "wasm_sweep_progress" => progress("wasm", args),
        "sweep_progress" => progress_any(args),
        "cancel_sweep" => cancel(args),
        "sweep_job_status" => job_status(args),
        "read_sweep_integrity" => integrity(args),
        other => Err(format!("{other} is not provided by the sweep job model")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

// ---------------------------------------------------------------------------
// Prepare
// ---------------------------------------------------------------------------

/// Build the inventory of one format over one artifact and create the job.
/// A duplicate prepare over the same artifact digest resumes the existing
/// non-terminal job instead of duplicating its work.
fn prepare(format: &str, args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let path = plist::require_path(args)?;
    let nonterminal = store::count_nonterminal()?;
    if nonterminal >= store::MAX_NONTERMINAL_JOBS {
        return Err(format!(
            "the data root holds {nonterminal} non-terminal sweep jobs, the bound of {}; complete or cancel one before preparing another",
            store::MAX_NONTERMINAL_JOBS
        ));
    }
    let prepared = inventory::build(format, path)?;
    if let Some(existing) = store::find_reusable(format, &prepared.sha256)? {
        let dir = store::job_dir(&existing)?;
        let record = store::load_record(&dir)?;
        return Ok(obj(vec![
            ("schema", s("PrepareSweepReceipt")),
            ("job_id", s(&existing)),
            ("format", s(format)),
            ("path", s(path)),
            ("sha256", s(&prepared.sha256)),
            ("reused", Bool(true)),
            ("state", s(&store::state_of(&record)?)),
            (
                "inventory_total",
                Num(
                    record
                        .get("inventory_total")
                        .ok()
                        .and_then(|value| match value {
                            Num(text) => Some(text.clone()),
                            _ => None,
                        })
                        .unwrap_or_else(|| "0".to_owned()),
                ),
            ),
            (
                "result_count",
                Num(
                    record
                        .get("result_count")
                        .ok()
                        .and_then(|value| match value {
                            Num(text) => Some(text.clone()),
                            _ => None,
                        })
                        .unwrap_or_else(|| "0".to_owned()),
                ),
            ),
            (
                "note",
                s("a non-terminal job for this format and artifact digest already exists; it is reused and the next run slice continues it"),
            ),
        ]));
    }
    let job_id = store::new_job_id(format, path, &prepared.sha256);
    store::create_job(&job_id, format, path, &prepared)?;
    Ok(obj(vec![
        ("schema", s("PrepareSweepReceipt")),
        ("job_id", s(&job_id)),
        ("format", s(format)),
        ("path", s(path)),
        ("sha256", s(&prepared.sha256)),
        ("reused", Bool(false)),
        ("state", s("pending")),
        ("inventory_total", Num(prepared.total.to_string())),
        ("inventory_capped", Bool(prepared.capped)),
        ("notes", strings(&prepared.notes)),
    ]))
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

/// Page the stored result rows of one job's chain.
fn read_page(format: &str, args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    store::check_format(&record, format)?;
    let (offset, limit) = store::paging(args)?;
    let scan = store::scan_results(&dir)?;
    let rows: Vec<Json> = scan
        .rows
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(store::read_entry)
        .collect::<Result<Vec<_>>>()?;
    Ok(obj(vec![
        ("schema", s("SweepReadPage")),
        ("job_id", s(&job_id)),
        ("format", s(format)),
        ("state", s(&store::state_of(&record)?)),
        ("offset", Num(offset.to_string())),
        ("limit", Num(limit.to_string())),
        ("total", Num((scan.rows.len() as i64).to_string())),
        ("returned", Num(rows.len().to_string())),
        ("rows", Arr(rows)),
        (
            "corrupt_line",
            match scan.corrupt_line {
                Some(position) => Num(position.to_string()),
                None => Null,
            },
        ),
        ("torn_tail", Bool(scan.torn_tail)),
    ]))
}

/// Page the class members one JVM job's inventory holds.
fn jvm_classes(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    store::check_format(&record, "jvm")?;
    let inventory = store::load_inventory(&dir)?;
    let rows = inventory.get("rows")?.array()?;
    let mut grouped: BTreeMap<String, (Option<String>, usize)> = BTreeMap::new();
    for row in rows {
        let Ok(label) = row.get("class_label") else {
            continue;
        };
        let Ok(label) = label.text() else {
            continue;
        };
        let entry = match row.get("entry") {
            Ok(Json::Str(name)) => Some(name.clone()),
            _ => None,
        };
        let slot = grouped.entry(label.to_owned()).or_insert((entry, 0));
        slot.1 += 1;
    }
    let (offset, limit) = store::paging(args)?;
    let page: Vec<Json> = grouped
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(label, (entry, count))| {
            obj(vec![
                ("class_label", s(label)),
                (
                    "entry",
                    match entry {
                        Some(name) => s(name),
                        None => Null,
                    },
                ),
                ("method_count", Num(count.to_string())),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("schema", s("JvmSweepClasses")),
        ("job_id", s(&job_id)),
        ("state", s(&store::state_of(&record)?)),
        ("offset", Num(offset.to_string())),
        ("limit", Num(limit.to_string())),
        ("total_classes", Num(grouped.len().to_string())),
        ("returned", Num(page.len().to_string())),
        ("classes", Arr(page)),
    ]))
}

// ---------------------------------------------------------------------------
// Progress, status, cancel, integrity
// ---------------------------------------------------------------------------

/// The work view of one format's job.
fn progress(format: &str, args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    store::check_format(&record, format)?;
    store::progress(&dir, &record)
}

/// The work view of any job.
fn progress_any(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    store::progress(&dir, &record)
}

/// Record the durable cancel request for one job.
fn cancel(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    let state = store::state_of(&record)?;
    let created = store::request_cancel(&dir)?;
    let terminal = store::terminal(&state);
    let note = if terminal {
        format!(
            "the job was already {state}; the cancel flag is recorded but the job takes no further work"
        )
    } else {
        "the durable cancel flag is recorded; a running slice observes it at the next item boundary and ends the job cancelled".to_owned()
    };
    Ok(obj(vec![
        ("schema", s("CancelSweepReceipt")),
        ("job_id", s(&job_id)),
        ("state", s(&state)),
        ("cancel_requested", Bool(true)),
        ("already_requested", Bool(!created)),
        ("terminal", Bool(terminal)),
        ("note", s(&note)),
    ]))
}

/// The operational view of one job.
fn job_status(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    let record = store::load_record(&dir)?;
    store::status_view(&dir, &record)
}

/// The chain walk: re-derive every digest and every link from the stored
/// bytes and compare the job record's chain head with the last row.
fn integrity(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let job_id = store::required_job_id(args)?;
    let dir = store::job_dir(&job_id)?;
    store::load_record(&dir)?;
    let (offset, limit) = store::paging(args)?;
    let verify = store::verify_chain(&dir, &job_id)?;
    let entries: Vec<Json> = verify
        .entries
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .cloned()
        .collect();
    Ok(obj(vec![
        ("schema", s("SweepIntegrityReport")),
        ("job_id", s(&job_id)),
        ("verified", Bool(verify.verified)),
        ("head_ok", Bool(verify.head_ok)),
        ("result_count", Num(verify.result_count.to_string())),
        ("chain_head", s(&verify.chain_head)),
        ("chain_seed", s(&verify.chain_seed)),
        (
            "first_broken",
            match verify.first_broken {
                Some(seq) => Num(seq.to_string()),
                None => Null,
            },
        ),
        ("offset", Num(offset.to_string())),
        ("limit", Num(limit.to_string())),
        ("entries_total", Num(verify.entries.len().to_string())),
        ("entries_returned", Num(entries.len().to_string())),
        ("entries", Arr(entries)),
        (
            "verdict",
            s(if verify.verified {
                "the chain re-derives whole: every row digest recomputed, every prev link matched, and the job record's chain head agrees with the last row"
            } else {
                "the chain is broken: a row digest, a prev link or the record's chain head disagrees; first_broken names where the walk first failed"
            }),
        ),
    ]))
}