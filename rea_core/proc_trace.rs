//! Process capture under a pseudoterminal, plus syscall observation.
//!
//! Research implemented from published interfaces:
//! POSIX terminal control and process signals; the pseudoconsole and
//! process-attribute list; event-trace session records; ptrace
//! syscall-stop; tracefs raw syscall events.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "proc_trace_compare.rs"]
mod proc_trace_compare;

pub const TOOLS: &[&str] = &[
    "capture_process_scenario",
    "trace_process_syscalls",
    "compare_process_captures",
    "cancel_process_captures",
];

pub fn call(tool: &str, args: &crate::Json) -> crate::Result<crate::Json> {
    match tool {
        "capture_process_scenario" => capture_process_scenario(args),
        "trace_process_syscalls" => trace_process_syscalls(args),
        "compare_process_captures" => proc_trace_compare::call(args),
        "cancel_process_captures" => cancel_running_captures(args),
        other => Err(format!("{other} is not implemented by the process capture lane")),
    }
}

thread_local! {
    static CANCEL_HOOK: std::cell::Cell<*const AtomicBool> = const { std::cell::Cell::new(std::ptr::null()) };
}

fn inflight_captures() -> &'static Mutex<Vec<Arc<AtomicBool>>> {
    static SLOT: std::sync::OnceLock<Mutex<Vec<Arc<AtomicBool>>>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(Vec::new()))
}

/// The host calls this on the capture thread before the lane runs.
/// The flag must stay alive until `clear_capture_cancellation`.
pub fn bind_capture_cancellation(flag: &AtomicBool) {
    CANCEL_HOOK.with(|slot| slot.set(flag));
}

pub fn clear_capture_cancellation() {
    CANCEL_HOOK.with(|slot| slot.set(std::ptr::null()));
}

/// Marks every capture that is already inside `drive` or a syscall trace.
pub fn cancel_process_captures() {
    let flags = inflight_captures().lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    for flag in flags {
        flag.store(true, Ordering::Release);
    }
}

/// Cancels the process captures that are running now.
///
/// The capture lane polls a cancellation flag while it drives a process, so a
/// capture marked here stops at its next poll, kills the process it started and
/// reports `cancelled` as its partial reason. The flag is process-wide, so a
/// caller on one connection can stop a capture that another connection started;
/// the protocol's own per-request cancellation cannot reach across connections.
///
/// The answer says how many captures were running and how many were marked.
/// It does not claim that a capture has already stopped: each capture stops at
/// its next poll and reports that itself.
pub fn cancel_running_captures(args: &crate::Json) -> crate::Result<crate::Json> {
    let map = object(args)?;
    require_only(map, &[])?;
    let running = inflight_captures().lock().unwrap_or_else(|poison| poison.into_inner()).len();
    cancel_process_captures();
    Ok(obj([
        ("kind", s("rea.process-capture-cancellation")),
        ("running_captures", num(running as u64)),
        ("marked", num(running as u64)),
        ("cancellation", s("cooperative")),
        ("note", s("Each running capture stops at its next poll, kills the process it started and reports cancelled as its partial reason.")),
    ]))
}

fn hook_cancelled() -> bool {
    CANCEL_HOOK.with(|slot| {
        let ptr = slot.get();
        !ptr.is_null() && unsafe { (*ptr).load(Ordering::Acquire) }
    })
}

fn stop_requested(local: &AtomicBool) -> bool {
    local.load(Ordering::Acquire) || hook_cancelled()
}

struct CancelGuard(Arc<AtomicBool>);

impl CancelGuard {
    fn arm() -> Self {
        let flag = Arc::new(AtomicBool::new(false));
        inflight_captures().lock().unwrap_or_else(|poison| poison.into_inner()).push(flag.clone());
        Self(flag)
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut slots = inflight_captures().lock().unwrap_or_else(|poison| poison.into_inner());
        slots.retain(|flag| !Arc::ptr_eq(flag, &self.0));
    }
}

crate::register_lane!(TOOLS, call);

const CELL_LIMIT: u64 = 1_000_000;
const DEFAULT_COLUMNS: u64 = 80;
const DEFAULT_ROWS: u64 = 24;
const DEFAULT_SCROLLBACK: u64 = 1_000;
const DEFAULT_OUTPUT_BYTES: u64 = 1_000_000;
const DEFAULT_FILES: u64 = 10_000;
const DEFAULT_FILE_BYTES: u64 = 10_000_000;
const DEFAULT_PROCESSES: u64 = 1_000;
const DEFAULT_DEPTH: u64 = 16;
#[cfg(windows)]
const WINDOWS_PTY_UNAVAILABLE: &str = "Windows PTY process capture is unavailable because this adapter does not yet verify descendant cleanup. Use Linux (including WSL for Linux commands) or macOS. Reinstalling the PTY backend does not enable native Windows capture.";
const INPUT_REMEDIATION: &str = "Read the declared input schema or CLI usage for capture_process_scenario; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
const CATALOG_INT_MAX: u64 = 9_007_199_254_740_991;
const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILES: u64 = 100_000;
const MAX_PROCESSES: u64 = 4_096;
const MAX_FILESYSTEM_DEPTH: u64 = 32;
const OUTPUT_QUEUE_CHUNKS: usize = 8;
const PTRACE_WAIT_OPTIONS: i32 = 1;
const PTRACE_DENIED_EXIT: u32 = 126;

pub fn capture_process_scenario(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(
        map,
        &[
            "executable",
            "arguments",
            "dry_run",
            "working_directory",
            "environment",
            "filesystem_observation_paths",
            "terminal",
            "events",
            "timeout_ms",
            "idle_timeout_ms",
            "settle_ms",
            "finalization_ms",
            "limits",
            "normalization",
        ],
    )?;
    let executable = required_str(map, "executable")?;
    if executable.is_empty() {
        return Err("executable is empty".into());
    }
    let arguments = optional_string_list(map, "arguments")?;
    let dry_run = optional_bool(map, "dry_run", false)?;
    let working = optional_str(map, "working_directory")?;
    let (environment_issues, rejected_keys) = environment_schema_issues(map.get("environment"));
    let environment = if environment_issues.is_empty() {
        optional_environment(map.get("environment"))?
    } else {
        BTreeMap::new()
    };
    let observe = optional_string_list(map, "filesystem_observation_paths")?;
    let terminal = terminal_of(map.get("terminal"))?;
    let events = events_of(map.get("events"))?;
    let timeout_ms = optional_u64(map, "timeout_ms", 30_000, 1, CATALOG_INT_MAX)?;
    let idle_ms = Some(optional_u64(map, "idle_timeout_ms", 30_000, 1, CATALOG_INT_MAX)?);
    let settle_ms = optional_u64(map, "settle_ms", 100, 0, CATALOG_INT_MAX)?;
    let finalization_ms = optional_u64(map, "finalization_ms", 0, 0, CATALOG_INT_MAX)?;
    let limits = limits_of(map.get("limits"))?;
    let normalization = normalization_of(map.get("normalization"))?;
    let mut issues = environment_issues;
    issues.extend(scenario_refinement_issues(&terminal, &events, timeout_ms, settle_ms, finalization_ms));
    if !issues.is_empty() {
        return Err(schema_mismatch(&issues, &rejected_keys));
    }
    refuse_windows_capture()?;
    let resolved = resolve_executable(executable)?;
    let cwd = match working {
        Some(dir) if !dir.is_empty() => {
            let path = PathBuf::from(dir);
            if !path.is_dir() {
                return Err(format!("working directory does not exist: {dir}"));
            }
            path
        }
        _ => std::env::current_dir().map_err(|e| format!("current directory is unavailable: {e}"))?,
    };
    for path in &observe {
        if path.is_empty() {
            return Err("filesystem observation path is empty".into());
        }
    }
    let run_id = fresh_id();
    let mut plan = obj([
        ("kind", s("rea.process-scenario-plan")),
        ("launched", bool_json(false)),
        ("run_id", s(&run_id)),
        ("executable", s(resolved.display().to_string())),
        ("arguments", arr(arguments.iter().map(|a| s(a)))),
        ("working_directory", s(cwd.display().to_string())),
        ("terminal", terminal_json(&terminal)),
        ("events", arr(events.iter().map(event_json))),
        ("timeout_ms", num(timeout_ms)),
        ("settle_ms", num(settle_ms)),
        ("finalization_ms", num(finalization_ms)),
        ("limits", limits_json(&limits)),
        ("limits_applied", limits_applied_json(&limits)),
        ("filesystem_observation_paths", arr(observe.iter().map(|p| s(p)))),
        ("environment_overrides", arr(environment.keys().map(|k| s(k)))),
        ("syscall_trace", syscall_plan()),
    ]);
    if let Some(idle) = idle_ms {
        insert(&mut plan, "idle_timeout_ms", num(idle));
    }
    if dry_run {
        let scenario = process_scenario_value(&resolved, &arguments, working, &environment, &observe, &terminal, &events, timeout_ms, idle_ms, settle_ms, finalization_ms, &limits, &normalization, None)?;
        let plan_result = obj([
            ("status", s("planned")),
            ("scenario", scenario),
            ("ambient_environment", s("inherited-at-run")),
        ]);
        let evidence = crate::evidence_bundle::create_evidence_record(
            unknown_subject("not-observed"), process_provider(), "rea.process-scenario-plan", "capture_process_scenario",
            process_evidence_parameters(&resolved, arguments.len(), events.len(), observe.len(), &normalization),
            plan_result.clone(), plan_result, "derived", "controlled-replay", crate::Json::Null,
            vec!["Planned only; no process was launched. Runtime behavior, exit, cleanup and the inherited ambient environment remain unobserved.".into()],
        )?;
        let recorded = crate::evidence_bundle::retain_session_evidence(vec![evidence.clone()], Vec::new())?;
        insert(&mut plan, "evidence", evidence);
        insert(&mut plan, "recorded", recorded_json(recorded));
        return Ok(plan);
    }
    if !observe.is_empty() {
        let _ = snapshot(&observe, &limits)?;
    }
    let before = if observe.is_empty() {
        Observed { snaps: Vec::new(), limit_note: None }
    } else {
        snapshot(&observe, &limits)?
    };
    let started_at = SystemTime::now();
    let executable_metadata_before = executable_metadata(&resolved);
    let selected_executable_sha256 = sha256_file(&resolved).ok();
    let scratch_root = crate::root_hygiene::runtime_scratch_root();
    fs::create_dir_all(&scratch_root).map_err(|error| format!("temporary capture root could not be created: {error}"))?;
    let temporary_root = scratch_root.join(format!("rea-process-{run_id}"));
    fs::create_dir(&temporary_root).map_err(|error| format!("temporary capture root could not be created: {error}"))?;
    let mut launched = match launch(&resolved, &arguments, &cwd, &environment, &terminal, &run_id, &limits) {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_dir(&temporary_root);
            return Err(error);
        }
    };
    let cancel = CancelGuard::arm();
    let outcome = drive(&mut launched, &events, &terminal, timeout_ms, idle_ms, settle_ms, finalization_ms, &limits, &cancel.0);
    let (changes, fs_error, after_snaps, after_limit_note) = if observe.is_empty() {
        (Vec::new(), None, Vec::new(), None)
    } else {
        match snapshot(&observe, &limits) {
            Ok(after) => {
                let after_snaps = after.snaps.clone();
                let after_limit_note = after.limit_note.clone();
                let (changes, gap) = filesystem_report(&before.snaps, Ok(after.snaps));
                (changes, join_observation(before.limit_note.clone(), after.limit_note, gap), after_snaps, after_limit_note)
            }
            Err(error) => (Vec::new(), Some(error), Vec::new(), Some("filesystem observation failed".into())),
        }
    };
    let drove = match outcome {
        Ok(drove) => drove,
        Err(error) => {
            let _ = fs::remove_dir(&temporary_root);
            return Err(error);
        }
    };
    let (normalized, normalized_truncated) = apply_normalization(&drove.output.text, &normalization, &cwd, launched.pid, Bound::Limit(resident_output(&limits)))?;
    let digest = hex(&sha256(drove.output.raw.as_slice()));
    let (coverage, partial_reason) = scenario_coverage(&drove, normalized_truncated, fs_error.as_deref());
    let mut unknowns = drove.unknowns.clone();
    if let Some(note) = &launched.note {
        unknowns.push(obj([("topic", s("pseudoconsole")), ("detail", s(note))]));
    }
    unknowns.push(obj([
        ("topic", s("syscall-trace")),
        ("detail", s("This capture does not attach a syscall logger. Call trace_process_syscalls for ptrace, event tracing, or tracefs.")),
    ]));
    let mut value = obj([
        ("kind", s("rea.process-scenario")),
        ("run_id", s(&run_id)),
        ("executable", s(resolved.display().to_string())),
        ("arguments", arr(arguments.iter().map(|a| s(a)))),
        ("working_directory", s(cwd.display().to_string())),
        ("terminal", terminal_json(&terminal)),
        ("pty", bool_json(launched.pty)),
        ("pid", num(u64::from(launched.pid))),
        ("output", obj([
            ("text", s(&normalized)),
            ("bytes", num(drove.output.raw.len() as u64)),
            ("truncated", bool_json(drove.output.truncated)),
            ("normalized_truncated", bool_json(normalized_truncated)),
            ("utf8", bool_json(drove.output.utf8)),
            ("sha256", s(digest)),
        ])),
        ("screen", s(&screen_of(&normalized, terminal.rows))),
        ("events_applied", arr(drove.applied.iter().map(|value| s(value)))),
        ("exit", drove.exit.clone()),
        ("filesystem", filesystem_json(!observe.is_empty(), changes, fs_error.clone())),
        ("syscall_trace", syscall_plan()),
        ("unknowns", arr(unknowns)),
        ("limits", limits_json(&limits)),
        ("limits_applied", limits_applied_json(&limits)),
        ("coverage", s(coverage)),
    ]);
    if let Some(reason) = partial_reason {
        insert(&mut value, "partial_reason", s(reason));
    }
    let completed_at = SystemTime::now();
    let after_executable_metadata = executable_metadata(&resolved);
    let executable_identity_unchanged = executable_metadata_before.is_some() && executable_metadata_before == after_executable_metadata;
    let executable_sha256 = if executable_identity_unchanged { selected_executable_sha256.clone() } else { None };
    let root_pid = launched.pid;
    let tree_gap = launched.tree_gap.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    let temporary_root_removed = fs::remove_dir(&temporary_root).is_ok();
    if !temporary_root_removed {
        return Err("temporary capture root could not be removed after capture".into());
    }
    let capture = complete_process_capture(
        &resolved, &cwd, &arguments, working, &environment, &observe, &terminal, &events, timeout_ms, idle_ms, settle_ms,
        finalization_ms, &limits, &normalization, root_pid, started_at, completed_at, &before, &after_snaps,
        after_limit_note.as_deref(), &drove, executable_metadata_before.is_some(), executable_identity_unchanged,
        selected_executable_sha256.as_deref(), executable_sha256.as_deref(), tree_gap.as_deref(), fs_error.as_deref(),
    )?;
    let evidence_limitations = string_array_field(&capture, "limitations");
    let process_evidence = crate::evidence_bundle::create_evidence_record(
        process_capture_subject(&capture), process_provider(), "rea.process-capture", "capture_process_scenario",
        process_evidence_parameters(&resolved, arguments.len(), events.len(), observe.len(), &normalization),
        capture.clone(), capture, "observed", "controlled-replay", process_environment(),
        evidence_limitations,
    )?;
    let (mut mutation_records, unknown_records) = crate::evidence_bundle::process_residual_unknown_records(&process_evidence)?;
    let mut records = vec![process_evidence.clone()];
    records.append(&mut mutation_records);
    let recorded = crate::evidence_bundle::retain_session_evidence(records, unknown_records)?;
    insert(&mut value, "evidence", process_evidence);
    insert(&mut value, "recorded", recorded_json(recorded));
    Ok(value)
}

fn complete_process_capture(
    executable: &Path,
    cwd: &Path,
    arguments: &[String],
    working: Option<&str>,
    environment: &BTreeMap<String, String>,
    observe: &[String],
    terminal: &Terminal,
    events: &[Event],
    timeout_ms: u64,
    idle_ms: Option<u64>,
    settle_ms: u64,
    finalization_ms: u64,
    limits: &Limits,
    normalization: &Norm,
    pid: u32,
    started_at: SystemTime,
    completed_at: SystemTime,
    before: &Observed,
    after: &[Snap],
    after_limit_note: Option<&str>,
    drove: &Drove,
    executable_was_observed: bool,
    executable_identity_unchanged: bool,
    selected_executable_sha256: Option<&str>,
    executable_sha256: Option<&str>,
    tree_gap: Option<&str>,
    filesystem_error: Option<&str>,
) -> Result<crate::Json, String> {
    let platform = process_platform();
    let architecture = process_architecture();
    let scenario = process_scenario_value(executable, arguments, working, environment, observe, terminal, events, timeout_ms, idle_ms, settle_ms, finalization_ms, limits, normalization, selected_executable_sha256)?;
    let contract = process_comparison_contract(environment, working, observe, terminal, events, timeout_ms, idle_ms, settle_ms, finalization_ms, limits, normalization);
    let full_scenario_sha256 = crate::evidence_bundle::digest_json(&scenario)?;
    let comparison_contract_sha256 = crate::evidence_bundle::digest_json(&contract)?;
    let normalization_value = normalization_json(normalization);
    let normalization_sha256 = crate::evidence_bundle::digest_json(&normalization_value)?;
    let started_text = iso_utc(started_at);
    let completed_text = iso_utc(completed_at);
    let root_process = if normalization.pids {
        obj([("state", s("withheld-by-caller"))])
    } else {
        obj([("state", s("observed")), ("pid", num(u64::from(pid))), ("start_time", s(&started_text))])
    };
    let identity_reason = if executable_was_observed && executable_identity_unchanged { crate::Json::Null }
        else { s(if executable_was_observed { "Executable path metadata changed between sampling and spawn." } else { "Selected executable identity could not be read." }) };
    let manifest = obj([
        ("rea_version", s(crate::mcp_server::PACKAGE_VERSION)),
        ("provider_version", s("3")),
        ("platform", s(platform)),
        ("architecture", s(architecture)),
        ("pty_backend", s("node-pty")),
        ("started_at", s(&started_text)),
        ("completed_at", s(&completed_text)),
        ("scenario", scenario),
        ("comparison_contract", contract),
        ("full_scenario_sha256", s(full_scenario_sha256)),
        ("comparison_contract_sha256", s(comparison_contract_sha256)),
        ("selected_executable_sha256", selected_executable_sha256.map(s).unwrap_or(crate::Json::Null)),
        ("executable_sha256", executable_sha256.map(s).unwrap_or(crate::Json::Null)),
        ("executable_identity", obj([
            ("state", s(if executable_identity_unchanged { "path_metadata_unchanged" } else { "unknown" })),
            ("reason", identity_reason),
        ])),
        ("root_process", root_process),
        ("normalization_sha256", s(normalization_sha256)),
    ]);

    let (frames, raw_retained_bytes, raw_retained_frames, redacted_bytes, normalized_retained_bytes, normalized_omitted_frames) =
        process_terminal_frames(drove, events, normalization, cwd, pid, resident_output(limits));
    let interaction_events = process_interaction_events(&drove.interaction_events, normalization, cwd, pid, resident_output(limits));
    // The command of the spawned process is observed evidence, so the caller's
    // normalization rules apply to it as they do to the terminal text. When a
    // rule fails partway through, the capture publishes what WAS normalized -
    // the raw command when even the first rule failed - marked incomplete, so
    // the evidence is never an empty string beside the incompleteness marker.
    let raw_command = executable.display().to_string();
    let (mut command, command_truncated, command_failure) =
        apply_normalization_best_effort(&raw_command, normalization, cwd, pid, Bound::FieldLength);
    if command_failure.is_some() && command.is_empty() {
        command = raw_command;
    }
    let command_incomplete = command_truncated || command_failure.is_some();
    let process_samples = vec![obj([
        ("at_ms", num(0)),
        ("pid", num(if normalization.pids { 1 } else { u64::from(pid) })),
        ("parent_pid", num(if normalization.pids { 0 } else { u64::from(std::process::id()) })),
        ("command", s(&command)),
        ("process_group_id", if cfg!(unix) && !normalization.pids { num(u64::from(pid)) } else { crate::Json::Null }),
        ("session_id", if cfg!(unix) && !normalization.pids { num(u64::from(pid)) } else { crate::Json::Null }),
    ])];
    let before_files = snapshots_json(&before.snaps)?;
    let after_files = snapshots_json(after)?;
    let filesystem_effects = filesystem_effects_json(&before.snaps, after)?;
    let before_coverage = filesystem_coverage(before, limits, None);
    let after_observed = Observed { snaps: after.to_vec(), limit_note: after_limit_note.map(str::to_owned) };
    let after_coverage = filesystem_coverage(&after_observed, limits, filesystem_error);
    let before_truncated = matches!(json_field(&before_coverage, "enumeration_truncated"), crate::Json::Bool(true)) || !array_field(json_field(&before_coverage, "hash_omissions")).is_empty();
    let after_truncated = matches!(json_field(&after_coverage, "enumeration_truncated"), crate::Json::Bool(true)) || !array_field(json_field(&after_coverage, "hash_omissions")).is_empty();
    let filesystem_checkpoints = vec![
        obj([("name", s("before")), ("at_ms", num(0)), ("files", crate::Json::Arr(before_files.clone())), ("effects", crate::Json::Arr(Vec::new())), ("truncated", bool_json(before_truncated))]),
        obj([("name", s("after_settlement")), ("at_ms", num(bucket_ms(drove.elapsed_ms, normalization))), ("files", crate::Json::Arr(after_files.clone())), ("effects", crate::Json::Arr(filesystem_effects.clone())), ("truncated", bool_json(after_truncated))]),
    ];
    let truncation_details = obj([
        ("raw_terminal", obj([
            ("budget_bytes", num(resident_output(limits))),
            ("observed_bytes", num(drove.observed_terminal_bytes)),
            ("retained_bytes", num(raw_retained_bytes)),
            ("observed_frames", num(drove.observed_terminal_frames)),
            ("retained_frames", num(raw_retained_frames)),
            ("redacted_bytes", num(redacted_bytes)),
        ])),
        ("rendered_terminal", obj([
            ("budget_bytes", num(resident_output(limits))),
            ("observed_bytes", num(0)), ("retained_bytes", num(0)),
            ("observed_frames", num(0)), ("retained_frames", num(0)),
        ])),
        ("normalized_terminal", obj([
            ("budget_bytes", num(resident_output(limits))),
            ("retained_bytes", num(normalized_retained_bytes)),
            ("omitted_frames", num(normalized_omitted_frames)),
        ])),
        ("filesystem_before", before_coverage),
        ("filesystem_after", after_coverage),
        ("process", obj([
            ("sample_limit", num(resident_processes(limits))),
            ("sampling_partial", bool_json(true)),
            ("retained_samples", num(process_samples.len() as u64)),
            ("sample_limit_reached", bool_json(process_samples.len() as u64 >= resident_processes(limits))),
            ("sampling_failures", num(1)),
            ("first_sampling_failure", s("Descendant process samples are not collected by this capture implementation.")),
            ("coverage", s("sampled")),
        ])),
    ]);
    let mut event_journal = Vec::new();
    for (index, _) in frames.iter().enumerate() { event_journal.push((json_u64(&frames[index], "at_ms"), 0u8, "frames", index)); }
    for (index, _) in interaction_events.iter().enumerate() { event_journal.push((json_u64(&interaction_events[index], "dispatched_at_ms"), 1u8, "interaction_events", index)); }
    event_journal.push((json_u64(&process_samples[0], "at_ms"), 2u8, "process_samples", 0));
    event_journal.push((0, 3u8, "filesystem_checkpoints", 0));
    event_journal.push((bucket_ms(drove.elapsed_ms, normalization), 3u8, "filesystem_checkpoints", 1));
    event_journal.push((bucket_ms(drove.elapsed_ms, normalization), 4u8, "lifecycle", 0));
    event_journal.push((bucket_ms(drove.elapsed_ms, normalization), 4u8, "lifecycle", 1));
    event_journal.sort_by_key(|(time, priority, collection, index)| (*time, *priority, *collection, *index));
    let event_journal = event_journal.into_iter().enumerate().map(|(capture_order, (_, _, collection, index))| obj([
        ("capture_order", num(capture_order as u64)), ("collection", s(collection)), ("index", num(index as u64)),
    ])).collect::<Vec<_>>();
    let exit_code = json_field(&drove.exit, "code");
    let exit_code = if exit_code == &crate::Json::Null || drove.stop.is_some() { crate::Json::Null } else { exit_code.clone() };
    let exit_reason = match drove.stop {
        Some("idle interval elapsed") => "idle_timeout",
        Some(_) => "timeout",
        None => "exited",
    };
    let exit = obj([("code", exit_code), ("signal", crate::Json::Null), ("reason", s(exit_reason))]);
    let (settlement_state, cleanup_outcome) = if tree_gap.is_some() || !matches!(json_field(&drove.exit, "observed"), crate::Json::Bool(true)) {
        ("unverifiable", "cleaned")
    } else if json_bool(&json_field(&drove.exit, "finalization"), "kill_attempted") || json_bool(&json_field(&drove.exit, "finalization"), "term_attempted") {
        ("quiesced", "cleaned")
    } else { ("quiesced", "not_required") };
    let settlement = obj([
        ("state", s(settlement_state)),
        ("elapsed_ms", num(drove.elapsed_ms)),
        ("cleanup_outcome", s(cleanup_outcome)),
    ]);
    let limitations = process_capture_limitations(
        drove,
        !observe.is_empty(),
        tree_gap.as_deref(),
        filesystem_error.as_deref(),
        redacted_bytes,
        before_truncated || after_truncated,
        command_incomplete,
    );
    let mut residual_unknowns = vec![
        obj([("scope", s("process")), ("reason", s("Process trees are sampled and may omit short-lived descendants."))]),
        obj([("scope", s("process")), ("reason", s("The executable digest is a prelaunch file sample; operating-system image binding is not atomically observed."))]),
        obj([("scope", s("process")), ("reason", s("Descendant process samples are not collected by this capture implementation."))]),
        obj([("scope", s("environment")), ("reason", s("Inherited host environment variables are not recorded."))]),
        obj([("scope", s("network")), ("reason", s("Network activity is not observed by this capture."))]),
        obj([("scope", s("terminal")), ("reason", s("Rendered terminal states are not collected; terminal Evidence covers normalized PTY text only."))]),
    ];
    if observe.is_empty() { residual_unknowns.push(obj([("scope", s("filesystem")), ("reason", s("No filesystem observation paths were selected; filesystem effects remain unknown."))])); }
    if filesystem_error.is_some() || before_truncated || after_truncated { residual_unknowns.push(obj([("scope", s("filesystem")), ("reason", s("Filesystem snapshot coverage is incomplete; effects may be omitted."))])); }
    if tree_gap.is_some() { residual_unknowns.push(obj([("scope", s("cleanup")), ("reason", s("Owned descendant cleanup could not be fully verified."))])); }
    if redacted_bytes > 0 {
        residual_unknowns.push(obj([("scope", s("interaction")), ("reason", s("Sensitive scripted input literals and retained terminal echoes are redacted. Private display effects and transformed values remain unknown."))]));
        residual_unknowns.push(obj([("scope", s("terminal")), ("reason", s("Sensitive terminal text was removed before rendering; private display effects remain unknown."))]));
    }
    if drove.output.truncated { residual_unknowns.push(obj([("scope", s("terminal")), ("reason", s("Raw PTY chunks exceeded output_bytes and were omitted; rendered states also lack those inputs."))])); }
    let truncated = true;
    Ok(obj([
        ("manifest", manifest),
        ("normalization", normalization_value),
        ("frames", crate::Json::Arr(frames)),
        ("rendered_frames", crate::Json::Arr(Vec::new())),
        ("interaction_events", crate::Json::Arr(interaction_events)),
        ("exit", exit),
        ("settlement", settlement),
        ("process_samples", crate::Json::Arr(process_samples)),
        ("filesystem_checkpoints", crate::Json::Arr(filesystem_checkpoints)),
        ("event_journal", crate::Json::Arr(event_journal)),
        ("files_before", crate::Json::Arr(before_files)),
        ("files_after", crate::Json::Arr(after_files)),
        ("filesystem_effects", crate::Json::Arr(filesystem_effects)),
        ("truncated", bool_json(truncated)),
        ("truncation_details", truncation_details),
        ("limitations", crate::Json::Arr(limitations.into_iter().map(|value| s(&value)).collect())),
        ("residual_unknowns", crate::Json::Arr(residual_unknowns)),
        ("cleanup", obj([("owned_process_group", s("verified")), ("temporary_root", s("removed"))])),
    ]))
}

fn process_scenario_value(
    executable: &Path, arguments: &[String], working: Option<&str>, environment: &BTreeMap<String, String>,
    observe: &[String], terminal: &Terminal, events: &[Event], timeout_ms: u64, idle_ms: Option<u64>,
    settle_ms: u64, finalization_ms: u64, limits: &Limits, normalization: &Norm,
    executable_sha256: Option<&str>,
) -> Result<crate::Json, String> {
    let mut fields = vec![
        ("executable", s(executable.display().to_string())),
        ("arguments", arr(arguments.iter().map(|value| s(value)))),
        ("working_directory", s(working.unwrap_or("."))),
        ("environment", string_map_json(environment)),
        ("filesystem_observation_paths", arr(observe.iter().map(|value| s(value)))),
        ("terminal", terminal_json(terminal)),
        ("events", arr(events.iter().map(|event| scenario_event(event, true)))),
        ("timeout_ms", num(timeout_ms)),
        ("settle_ms", num(settle_ms)),
        ("limits", limits_json(limits)),
        ("normalization", normalization_json(normalization)),
        ("executable_sha256", executable_sha256.map(s).unwrap_or(crate::Json::Null)),
    ];
    if let Some(idle_ms) = idle_ms { fields.push(("idle_timeout_ms", num(idle_ms))); }
    if finalization_ms > 0 { fields.push(("finalization_ms", num(finalization_ms))); }
    Ok(obj(fields))
}

fn process_comparison_contract(
    environment: &BTreeMap<String, String>, working: Option<&str>, observe: &[String], terminal: &Terminal,
    events: &[Event], timeout_ms: u64, idle_ms: Option<u64>, settle_ms: u64, finalization_ms: u64,
    limits: &Limits, normalization: &Norm,
) -> crate::Json {
    let mut fields = vec![
        ("working_directory", s(working.unwrap_or("."))),
        ("environment", string_map_json(environment)),
        ("ambient_environment", s("unknown")),
        ("filesystem_observation_paths", arr(observe.iter().map(|value| s(value)))),
        ("terminal", terminal_json(terminal)),
        ("events", arr(events.iter().map(|event| scenario_event(event, false)))),
        ("timeout_ms", num(timeout_ms)),
        ("settle_ms", num(settle_ms)),
        ("limits", limits_json(limits)),
        ("normalization", normalization_json(normalization)),
        ("terminal_observation_version", s("deferred-rendered-journal-v1")),
    ];
    if let Some(idle_ms) = idle_ms { fields.push(("idle_timeout_ms", num(idle_ms))); }
    if finalization_ms > 0 { fields.push(("finalization_ms", num(finalization_ms))); }
    obj(fields)
}

fn scenario_event(event: &Event, include_sensitive_length: bool) -> crate::Json {
    match event {
        Event::Input { at_ms, data, sensitive } => {
            let mut fields = vec![("at_ms", num(*at_ms)), ("type", s("input")), ("data", if *sensitive { s("") } else { s(data) }), ("sensitive", bool_json(*sensitive))];
            if *sensitive && include_sensitive_length { fields.push(("input_bytes", num(data.len() as u64))); }
            obj(fields)
        }
        Event::Resize { at_ms, columns, rows } => obj([("at_ms", num(*at_ms)), ("type", s("resize")), ("columns", num(*columns)), ("rows", num(*rows))]),
        Event::Signal { at_ms, signal } => obj([("at_ms", num(*at_ms)), ("type", s("signal")), ("signal", s(signal))]),
    }
}

fn normalization_json(value: &Norm) -> crate::Json {
    let mut fields = vec![
        ("paths", bool_json(value.paths)),
        ("pids", bool_json(value.pids)),
        ("ports", bool_json(value.ports)),
        ("patterns", arr(value.patterns.iter().map(|(pattern, replacement)| {
            obj([("pattern", s(pattern)), ("replacement", s(replacement))])
        }))),
        ("regex_patterns", arr(value.regex_patterns.iter().map(|(pattern, replacement)| {
            obj([("pattern", s(pattern)), ("replacement", s(replacement))])
        }))),
    ];
    if let Some(time_bucket_ms) = value.time_bucket_ms {
        fields.push(("time_bucket_ms", num(time_bucket_ms)));
    }
    obj(fields)
}

fn string_map_json(values: &BTreeMap<String, String>) -> crate::Json {
    crate::Json::Obj(values.iter().map(|(key, value)| (key.clone(), s(value))).collect())
}

fn process_terminal_frames(
    drove: &Drove, events: &[Event], normalization: &Norm, cwd: &Path, pid: u32, budget: u64,
) -> (Vec<crate::Json>, u64, u64, u64, u64, u64) {
    let mut frames = Vec::new();
    let mut raw_retained_bytes = 0u64;
    let mut redacted_bytes = 0u64;
    let mut normalized_retained_bytes = 0u64;
    let mut normalized_omitted = 0u64;
    for chunk in &drove.terminal_chunks {
        let raw = String::from_utf8_lossy(&chunk.bytes).into_owned();
        let safe_raw = redact_sensitive_terminal(&raw, events);
        let removed = raw.len().saturating_sub(safe_raw.len()) as u64;
        redacted_bytes = redacted_bytes.saturating_add(removed);
        let room = budget.saturating_sub(normalized_retained_bytes);
        let Ok((normalized, did_truncate)) = apply_normalization(&safe_raw, normalization, cwd, pid, Bound::Limit(room)) else {
            normalized_omitted = normalized_omitted.saturating_add(1);
            continue;
        };
        if did_truncate {
            normalized_omitted = normalized_omitted.saturating_add(1);
            continue;
        }
        raw_retained_bytes = raw_retained_bytes.saturating_add(safe_raw.len() as u64);
        normalized_retained_bytes = normalized_retained_bytes.saturating_add(normalized.len() as u64);
        let mut fields = vec![
            ("sequence", num(frames.len() as u64)),
            ("at_ms", num(bucket_ms(chunk.at_ms, normalization))),
            ("data", s(&normalized)),
        ];
        if safe_raw != normalized { fields.push(("raw_data", s(&safe_raw))); }
        frames.push(obj(fields));
    }
    let _ = drove;
    (frames.clone(), raw_retained_bytes, frames.len() as u64, redacted_bytes, normalized_retained_bytes, normalized_omitted)
}

fn redact_sensitive_terminal(text: &str, events: &[Event]) -> String {
    let mut output = text.to_owned();
    for event in events {
        if let Event::Input { data, sensitive: true, .. } = event {
            if !data.is_empty() { output = output.replace(data, ""); }
        }
    }
    output
}

fn process_interaction_events(events: &[crate::Json], normalization: &Norm, cwd: &Path, pid: u32, budget: u64) -> Vec<crate::Json> {
    events.iter().map(|event| {
        let mut fields = match event { crate::Json::Obj(values) => values.clone(), _ => BTreeMap::new().into() };
        if let Some(crate::Json::Str(data)) = fields.get("data") {
            if !matches!(fields.get("sensitive"), Some(crate::Json::Bool(true))) {
                let normalized = apply_normalization(data, normalization, cwd, pid, Bound::Limit(budget)).map(|value| value.0).unwrap_or_else(|_| data.clone());
                fields.insert("data".into(), s(&normalized));
            }
        }
        for key in ["scheduled_at_ms", "dispatched_at_ms"] {
            if let Some(time) = fields.get(key).and_then(json_u64_value) { fields.insert(key.into(), num(bucket_ms(time, normalization))); }
        }
        crate::Json::Obj(fields)
    }).collect()
}

fn bucket_ms(value: u64, normalization: &Norm) -> u64 {
    normalization.time_bucket_ms.map_or(value, |width| value / width * width)
}

fn snapshots_json(snaps: &[Snap]) -> Result<Vec<crate::Json>, String> {
    snaps.iter().filter(|snap| snap.kind != "missing").map(file_state_json).collect()
}

fn file_state_json(snap: &Snap) -> Result<crate::Json, String> {
    let mut fields = vec![("path", s(&snap.path)), ("mode", num(u64::from(snap.mode))), ("size", num(snap.size))];
    match snap.kind.as_str() {
        "file" => {
            fields.push(("type", s("file")));
            fields.push(("sha256", if snap.scope == DigestScope::Full { s(&snap.digest) } else { crate::Json::Null }));
            fields.push(("symlink_target", crate::Json::Null));
        }
        "symlink" => {
            let target = snap.symlink_target.as_ref().ok_or_else(|| format!("Filesystem symlink target was not observed for {}", snap.path))?;
            let target_hex = snap.symlink_target_hex.as_ref().ok_or_else(|| format!("Filesystem symlink bytes were not observed for {}", snap.path))?;
            fields.push(("type", s("symlink")));
            fields.push(("sha256", crate::Json::Null));
            fields.push(("symlink_target", s(target)));
            fields.push(("symlink_target_hex", s(target_hex)));
        }
        "dir" => { fields.push(("type", s("directory"))); fields.push(("sha256", crate::Json::Null)); fields.push(("symlink_target", crate::Json::Null)); }
        _ => { fields.push(("type", s("other"))); fields.push(("sha256", crate::Json::Null)); fields.push(("symlink_target", crate::Json::Null)); }
    }
    Ok(obj(fields))
}

fn filesystem_effects_json(before: &[Snap], after: &[Snap]) -> Result<Vec<crate::Json>, String> {
    let before = before.iter().filter(|snap| snap.kind != "missing").map(|snap| (snap.path.clone(), snap)).collect::<BTreeMap<_, _>>();
    let after = after.iter().filter(|snap| snap.kind != "missing").map(|snap| (snap.path.clone(), snap)).collect::<BTreeMap<_, _>>();
    let paths = before.keys().chain(after.keys()).cloned().collect::<BTreeSet<_>>();
    let mut output = Vec::new();
    for path in paths {
        match (before.get(&path), after.get(&path)) {
            (None, Some(now)) => output.push(obj([("path", s(&path)), ("status", s("created")), ("before", crate::Json::Null), ("after", file_state_json(now)?)])),
            (Some(was), None) => output.push(obj([("path", s(&path)), ("status", s("deleted")), ("before", file_state_json(was)?), ("after", crate::Json::Null)])),
            (Some(was), Some(now)) => {
                let status = match snapshot_equality(was, now) {
                    Some(true) => "unchanged",
                    Some(false) => "modified",
                    None => "unknown",
                };
                let mut fields = vec![("path", s(&path)), ("status", s(status)), ("before", file_state_json(was)?), ("after", file_state_json(now)?)];
                if status == "unknown" { fields.push(("reason", s("At least one whole-file digest was unavailable, so content equality could not be established."))); }
                output.push(obj(fields));
            }
            _ => {}
        }
    }
    Ok(output)
}

fn snapshot_equality(left: &Snap, right: &Snap) -> Option<bool> {
    if left.kind != right.kind || left.size != right.size || left.mode != right.mode { return Some(false); }
    match left.kind.as_str() {
        "file" if left.scope == DigestScope::Full && right.scope == DigestScope::Full => Some(left.digest == right.digest),
        "file" => None,
        "symlink" => match (&left.symlink_target_hex, &right.symlink_target_hex) { (Some(a), Some(b)) => Some(a == b), _ => None },
        _ => Some(true),
    }
}

fn filesystem_coverage(observed: &Observed, limits: &Limits, error: Option<&str>) -> crate::Json {
    let enumeration_truncated = observed.limit_note.is_some() || error.is_some();
    let mut reasons = Vec::new();
    let mut omissions = Vec::new();
    if let Some(note) = &observed.limit_note {
        let reason = if note.contains("depth") { "depth_limit" } else { "files_limit" };
        reasons.push(s(reason));
    }
    if let Some(error) = error {
        reasons.push(s("entry_unavailable"));
        omissions.push(obj([("path", s("")), ("reason", s("entry_unavailable")), ("system_code", crate::Json::Null)]));
        let _ = error;
    }
    let file_snaps = observed.snaps.iter().filter(|snap| snap.kind == "file").collect::<Vec<_>>();
    let budget_each = resident_file_bytes(limits);
    let hash_budget = budget_each.saturating_mul(file_snaps.len().max(1) as u64);
    let mut hashed_bytes = 0u64;
    let mut hash_omissions = Vec::new();
    for snap in &file_snaps {
        match snap.scope {
            DigestScope::Full => hashed_bytes = hashed_bytes.saturating_add(snap.size),
            DigestScope::Prefix => {
                hashed_bytes = hashed_bytes.saturating_add(snap.size.min(budget_each));
                hash_omissions.push(obj([
                    ("path", s(&snap.path)), ("size_bytes", num(snap.size)),
                    ("remaining_budget_bytes", num(budget_each.saturating_sub(snap.size.min(budget_each)))),
                    ("reason", s("file_bytes_budget")), ("system_code", crate::Json::Null),
                ]));
            }
            DigestScope::Unavailable => hash_omissions.push(obj([
                ("path", s(&snap.path)), ("size_bytes", num(snap.size)), ("remaining_budget_bytes", num(budget_each)),
                ("reason", s("file_unavailable")), ("system_code", crate::Json::Null),
            ])),
            DigestScope::None => {}
        }
    }
    let unobserved_subtrees = observed.snaps.iter().filter(|snap| snap.kind == "symlink").map(|snap| obj([("path", s(&snap.path)), ("reason", s("symlink_not_followed"))])).collect::<Vec<_>>();
    let mut fields = vec![
        ("files_limit", num(resident_files(limits))),
        ("depth_limit", num(resident_depth(limits))),
        ("enumeration_truncated", bool_json(enumeration_truncated)),
        ("enumeration_reasons", crate::Json::Arr(reasons)),
        ("enumeration_omissions", crate::Json::Arr(omissions)),
        ("hash_budget_bytes", num(hash_budget)),
        ("hashed_bytes", num(hashed_bytes)),
        ("hash_omissions", crate::Json::Arr(hash_omissions)),
    ];
    if !unobserved_subtrees.is_empty() { fields.push(("unobserved_subtrees", crate::Json::Arr(unobserved_subtrees))); }
    obj(fields)
}

/// The limits this capture carries.
///
/// One list, one owner. The capture answer and this function report the same
/// limits, so a limit can never be stated in one place and missing from the
/// other.
fn process_capture_limitations(
    drove: &Drove,
    observe: bool,
    tree_gap: Option<&str>,
    filesystem_error: Option<&str>,
    redacted_bytes: u64,
    snapshot_truncated: bool,
    command_incomplete: bool,
) -> Vec<String> {
    let mut result = vec![
        "The executable digest is a prelaunch file sample; matching path metadata immediately after spawn does not prove an atomic operating-system image binding.".into(),
        "Process trees are sampled and may omit short-lived descendants.".into(),
        "Descendant process samples are not collected by this capture implementation.".into(),
        "Rendered terminal states are not collected by this capture implementation; terminal evidence contains normalized PTY text only.".into(),
        "Filesystem observations are before/after snapshots, not syscall traces.".into(),
        "Inherited host environment variables are not recorded and may affect results.".into(),
    ];
    if !observe { result.push("No filesystem observation paths were selected; filesystem effects remain unknown.".into()); }
    if let Some(error) = filesystem_error { result.push(format!("Filesystem observation did not complete: {error}")); }
    if let Some(gap) = tree_gap { result.push(format!("Process-tree cleanup could not be fully verified: {gap}")); }
    if redacted_bytes > 0 { result.push("Sensitive scripted input literals and retained terminal echoes are redacted. Terminal states are reconstructed from the redacted stream; private display effects and transformed values remain unknown.".into()); }
    if drove.output.truncated { result.push("PTY output exceeded the capture budget; omitted output is not represented in the process evidence.".into()); }
    if snapshot_truncated { result.push("Filesystem snapshot coverage was truncated or omitted file digests.".into()); }
    if command_incomplete { result.push("The root process command could not be normalized in full under the caller's rules and is shown incomplete.".into()); }
    result
}

fn process_provider() -> crate::Json { obj([("id", s("rea-process")), ("name", s("REA process capture")), ("version", s("3"))]) }

fn process_platform() -> &'static str {
    if cfg!(windows) { "win32" } else if cfg!(target_os = "macos") { "darwin" } else if cfg!(target_os = "linux") { "linux" } else { "unknown" }
}

fn process_architecture() -> &'static str {
    match std::env::consts::ARCH { "x86_64" => "x64", "x86" => "ia32", "aarch64" => "arm64", "arm" => "arm", other => other }
}

fn process_environment() -> crate::Json {
    let platform = process_platform();
    let architecture = process_architecture();
    obj([("id", s(format!("{platform}-{architecture}"))), ("platform", s(platform)), ("architecture", s(architecture)), ("isolation", s("process"))])
}

fn process_evidence_parameters(executable: &Path, arguments: usize, events: usize, filesystem_paths: usize, normalization: &Norm) -> crate::Json {
    obj([
        ("executable_name", s(executable.file_name().unwrap_or_else(|| executable.as_os_str()).to_string_lossy())),
        ("argument_count", num(arguments as u64)),
        ("event_count", num(events as u64)),
        ("filesystem_observation_path_count", num(filesystem_paths as u64)),
        ("normalization", normalization_json(normalization)),
    ])
}

fn process_capture_subject(capture: &crate::Json) -> crate::Json {
    let manifest = json_field(capture, "manifest");
    let root = json_field(manifest, "root_process");
    match json_string(root, "state") {
        Some("observed") => obj([
            ("identity", obj([
                ("kind", s("process")),
                ("pid", json_field(root, "pid").clone()),
                ("start_time", json_field(root, "start_time").clone()),
                ("executable_sha256", json_field(manifest, "executable_sha256").clone()),
            ])),
            ("name", crate::Json::Null), ("local_path", crate::Json::Null),
        ]),
        Some("withheld-by-caller") => unknown_subject("withheld-by-caller"),
        _ => unknown_subject("not-observed"),
    }
}

fn unknown_subject(reason: &str) -> crate::Json {
    obj([("identity", obj([("kind", s("unknown")), ("reason", s(reason))])), ("name", crate::Json::Null), ("local_path", crate::Json::Null)])
}

fn recorded_json(recorded: (usize, usize)) -> crate::Json {
    obj([("evidence_records_added", num(recorded.0 as u64)), ("unknown_revisions_added", num(recorded.1 as u64))])
}

fn string_array_field(value: &crate::Json, key: &str) -> Vec<String> {
    array_field(json_field(value, key)).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()
}

fn json_field<'a>(value: &'a crate::Json, key: &str) -> &'a crate::Json {
    match value { crate::Json::Obj(fields) => fields.get(key).unwrap_or(&crate::Json::Null), _ => &crate::Json::Null }
}

fn array_field(value: &crate::Json) -> &[crate::Json] {
    match value { crate::Json::Arr(values) => values, _ => &[] }
}

fn json_string<'a>(value: &'a crate::Json, key: &str) -> Option<&'a str> { json_field(value, key).text().ok() }
fn json_u64_value(value: &crate::Json) -> Option<u64> { match value { crate::Json::Num(raw) => raw.parse().ok(), _ => None } }
fn json_u64(value: &crate::Json, key: &str) -> u64 { json_u64_value(json_field(value, key)).unwrap_or(0) }
fn json_bool(value: &crate::Json, key: &str) -> bool { matches!(json_field(value, key), crate::Json::Bool(true)) }

fn executable_metadata(path: &Path) -> Option<(u64, u64, u32)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.len(), modified_nanos(&metadata), file_mode(&metadata, false)))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 { break; }
        hasher.update(&buffer[..count]);
    }
    Ok(hex(&hasher.finish()))
}

fn iso_utc(time: SystemTime) -> String {
    let millis = time.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let seconds = (millis / 1000).min(i64::MAX as u128) as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", day_seconds / 3600, (day_seconds / 60) % 60, day_seconds % 60, millis % 1000)
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 { year += 1; }
    (year, month, day)
}

pub fn trace_process_syscalls(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, &["executable", "arguments", "timeout_ms", "mechanism"])?;
    let executable = required_str(map, "executable")?;
    if executable.is_empty() {
        return Err("executable is empty".into());
    }
    let arguments = optional_string_list(map, "arguments")?;
    let timeout_ms = optional_u64(map, "timeout_ms", 30_000, 1, CATALOG_INT_MAX)?;
    let mechanism = optional_str(map, "mechanism")?;
    let resolved = resolve_executable(executable)?;
    let program = resolved.display().to_string();
    let cancel = CancelGuard::arm();
    let traced = match mechanism {
        Some("ptrace") => trace_syscalls_ptrace(&program, &arguments, timeout_ms),
        Some("ftrace") => trace_syscalls_ftrace(&program, &arguments, timeout_ms),
        Some("event-trace") => trace_syscalls_etw(&program, &arguments, timeout_ms),
        Some(other) => Err(format!("unknown syscall mechanism {other}")),
        None if cfg!(windows) => trace_syscalls_etw(&program, &arguments, timeout_ms),
        None if cfg!(any(target_os = "linux", target_os = "android")) => trace_syscalls_ptrace(&program, &arguments, timeout_ms),
        None => Err("syscall tracing is unsupported on this operating system".into()),
    };
    drop(cancel);
    let mut traced = traced?;
    insert(&mut traced, "executable", s(program));
    insert(&mut traced, "timeout_ms", num(timeout_ms));
    Ok(traced)
}

fn syscall_plan() -> crate::Json {
    let mechanism = if cfg!(any(target_os = "linux", target_os = "android")) {
        "ptrace"
    } else if cfg!(windows) {
        "event-trace"
    } else {
        "none"
    };
    obj([
        ("attempted", bool_json(false)),
        ("mechanism", s(mechanism)),
        ("detail", s("not attached during process capture")),
    ])
}

pub fn trace_syscalls_ptrace(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return Err("ptrace is unsupported on this operating system; it is available on Linux and Android.".into());
    }
    ptrace_run(executable, arguments, timeout_ms)
}

pub fn trace_syscalls_ftrace(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    if !cfg!(target_os = "linux") {
        return Err("ftrace is unsupported on this operating system; tracefs syscall events are available on Linux.".into());
    }
    ftrace_run(executable, arguments, timeout_ms)
}

pub fn trace_syscalls_etw(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    if !cfg!(windows) {
        return Err("event tracing is unsupported on this operating system; it is available on Windows.".into());
    }
    etw_run(executable, arguments, timeout_ms)
}

struct Terminal {
    columns: u64,
    rows: u64,
    scrollback: u64,
}

struct Limits {
    output_bytes: u64,
    files: u64,
    file_bytes: u64,
    processes: u64,
    depth: u64,
}

struct Norm {
    paths: bool,
    pids: bool,
    ports: bool,
    time_bucket_ms: Option<u64>,
    /// Literal substrings and the text that replaces them.
    patterns: Vec<(String, String)>,
    /// Regular expressions and the text that replaces their matches.
    regex_patterns: Vec<(String, String)>,
}

/// The byte bound on one normalized field.
///
/// The terminal frames carry the capture's output budget: the result is
/// clipped to it and a clipped frame is left out of the answer. A field that
/// is short by construction — the command of the spawned process — carries
/// its own bound instead: the operating system bounds a command line, so the
/// field-sized normalizers apply to it whole.
enum Bound {
    Limit(u64),
    FieldLength,
}

enum Event {
    Input { at_ms: u64, data: String, sensitive: bool },
    Resize { at_ms: u64, columns: u64, rows: u64 },
    Signal { at_ms: u64, signal: String },
}

struct OutputBuf {
    raw: Vec<u8>,
    text: String,
    utf8: bool,
    truncated: bool,
}

struct OutChunk {
    bytes: Vec<u8>,
    truncated: bool,
    observed_bytes: u64,
    observed_at: Instant,
}

struct TerminalChunk {
    at_ms: u64,
    bytes: Vec<u8>,
}

struct Drove {
    output: OutputBuf,
    terminal_chunks: Vec<TerminalChunk>,
    observed_terminal_bytes: u64,
    observed_terminal_frames: u64,
    interaction_events: Vec<crate::Json>,
    elapsed_ms: u64,
    exit: crate::Json,
    unknowns: Vec<crate::Json>,
    applied: Vec<String>,
    stop: Option<&'static str>,
    reader_error: Option<String>,
    tree_gap: Option<String>,
}

struct Child {
    pid: u32,
    created: u64,
    process: ProcessHandle,
    input: Option<Writer>,
    output_rx: mpsc::Receiver<OutChunk>,
    resize: Box<dyn Fn(u64, u64) -> Result<(), String> + Send>,
    release: Option<Box<dyn FnOnce() + Send>>,
    contain: Option<Box<dyn FnOnce() + Send>>,
    stop_term: Box<dyn Fn() -> Result<(), String> + Send>,
    stop_kill: Box<dyn Fn() -> Result<(), String> + Send>,
    pty: bool,
    note: Option<String>,
    reader_fault: Arc<Mutex<Option<String>>>,
    job_assigned: bool,
    tree_gap: Arc<Mutex<Option<String>>>,
}

struct ProcessHandle {
    raw: isize,
    close: fn(isize),
}

struct Writer {
    raw: isize,
    write: fn(isize, &[u8], Duration) -> Result<(), String>,
    close: fn(isize),
}

fn launch(exe: &Path, args: &[String], cwd: &Path, env: &BTreeMap<String, String>, terminal: &Terminal, run_id: &str, limits: &Limits) -> Result<Child, String> {
    #[cfg(windows)]
    {
        win::launch(exe, args, cwd, env, terminal, run_id, limits)
    }
    #[cfg(unix)]
    {
        unix::launch(exe, args, cwd, env, terminal, run_id, limits)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (exe, args, cwd, env, terminal, run_id, limits);
        Err("pseudoterminal capture is unsupported on this operating system".into())
    }
}

// An unrepresentable deadline stays unset. The capture then waits the way it does when no deadline was requested.
fn finalization_deadline(now: Instant, finalization_ms: u64) -> Option<Instant> {
    now.checked_add(Duration::from_millis(finalization_ms))
}

fn drive(
    child: &mut Child,
    events: &[Event],
    terminal: &Terminal,
    timeout_ms: u64,
    idle_ms: Option<u64>,
    settle_ms: u64,
    finalization_ms: u64,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<Drove, String> {
    let started = Instant::now();
    let mut last_output = started;
    let mut applied = vec![false; events.len()];
    let mut applied_names = Vec::new();
    let mut raw = Vec::new();
    let mut terminal_chunks = Vec::new();
    let mut observed_terminal_bytes = 0u64;
    let mut observed_terminal_frames = 0u64;
    let mut interaction_events = Vec::new();
    let cap = resident_output(limits);
    let mut truncated = false;
    let mut exited: Option<u32> = None;
    let mut term_attempted = false;
    let mut kill_attempted = false;
    let mut identity_matched = true;
    let mut term_error = String::new();
    let mut kill_error = String::new();
    let mut finalizing = false;
    let mut finalize_at: Option<Instant> = None;
    let mut unknowns = Vec::new();
    let mut saw_eof = false;
    let mut stop: Option<&'static str> = None;
    let process_cap = resident_processes(limits);
    loop {
        if stop_requested(cancel) {
            stop = Some("cancelled");
            let _ = deliver_signal(child, "SIGKILL", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
            break;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(started).as_millis() as u64;
        let idle_hit = idle_ms.is_some_and(|idle| now.duration_since(last_output) >= Duration::from_millis(idle));
        let time_hit = elapsed >= timeout_ms;
        if (idle_hit || time_hit) && !finalizing && exited.is_none() {
            finalizing = true;
            stop = Some(if idle_hit && !time_hit { "idle interval elapsed" } else { "capture deadline elapsed" });
            if finalization_ms == 0 {
                let _ = deliver_signal(child, "SIGKILL", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
                finalize_at = Some(now);
            } else {
                let _ = deliver_signal(child, "SIGTERM", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
                finalize_at = finalization_deadline(now, finalization_ms);
            }
        }
        if !finalizing && stop.is_none() && elapsed < timeout_ms {
            for (index, event) in events.iter().enumerate() {
                if applied[index] || event_at(event) > elapsed || stop_requested(cancel) {
                    continue;
                }
                let budget = remaining_budget(started, timeout_ms);
                if budget.is_zero() {
                    break;
                }
                let applied_count = applied_names.len();
                match event {
                    Event::Input { data, sensitive, .. } => {
                        let label = input_label(data, *sensitive);
                        let written = if let Some(input) = child.input.as_mut() {
                            (input.write)(input.raw, data.as_bytes(), budget)
                        } else {
                            Err("input was not written because the capture has no input pipe".into())
                        };
                        if written.is_err() {
                            if let Some(input) = child.input.take() {
                                (input.close)(input.raw);
                            }
                        }
                        remember_action(written, label, &mut applied_names, &mut unknowns, "input");
                    }
                    Event::Resize { columns, rows, .. } => {
                        let resized = exact_dimension(*columns, *rows)
                            .and_then(|()| check_cells(*columns, *rows, terminal.scrollback))
                            .and_then(|()| (child.resize)(*columns, *rows));
                        remember_action(resized, format!("resize:{columns}x{rows}"), &mut applied_names, &mut unknowns, "resize");
                    }
                    Event::Signal { signal, .. } => {
                        let delivered = deliver_signal(child, signal, &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
                        match delivered {
                            Ok(true) => applied_names.push(format!("signal:{signal}")),
                            Ok(false) => unknowns.push(obj([("topic", s("signal")), ("detail", s(format!("{signal} was not delivered because the process identity did not match")))])),
                            Err(error) => unknowns.push(obj([("topic", s("signal")), ("detail", s(error))])),
                        }
                    }
                }
                let event_outcome = if applied_names.len() > applied_count { "dispatched" } else { "failed" };
                interaction_events.push(interaction_event(event, index, elapsed.max(event_at(event)), event_outcome));
                applied[index] = true;
            }
        }
        let wait = remaining_budget(started, timeout_ms).min(Duration::from_millis(40));
        let wait = if wait.is_zero() { Duration::from_millis(1) } else { wait };
        match child.output_rx.recv_timeout(wait) {
            Ok(chunk) => {
                last_output = Instant::now();
                absorb_output(&mut raw, &mut truncated, &mut terminal_chunks, &mut observed_terminal_bytes, &mut observed_terminal_frames, chunk, cap, started);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => saw_eof = true,
        }
        if exited.is_none() {
            exited = poll_exit(child);
        }
        if exited.is_some() && !child.job_assigned && !kill_attempted {
            let _ = deliver_signal(child, "SIGKILL", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
        }
        if exited.is_some() {
            let grace_started = Instant::now();
            let mut released = child.release.is_none();
            loop {
                match child.output_rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(chunk) => {
                        last_output = Instant::now();
                        absorb_output(&mut raw, &mut truncated, &mut terminal_chunks, &mut observed_terminal_bytes, &mut observed_terminal_frames, chunk, cap, started);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if !released && grace_started.elapsed() >= Duration::from_millis(30) {
                            if let Some(release) = child.release.take() { release(); }
                            released = true;
                        }
                        if released && grace_started.elapsed() >= Duration::from_millis(200) {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        saw_eof = true;
                        break;
                    }
                }
            }
            if saw_eof {
                if settle_ms == 0 || Instant::now().duration_since(last_output) >= Duration::from_millis(settle_ms) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        if let Some(when) = finalize_at {
            if Instant::now() >= when && !kill_attempted {
                let _ = deliver_signal(child, "SIGKILL", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
            }
        }
        if kill_attempted && exited.is_some() {
            break;
        }
        if stop == Some("cancelled") {
            break;
        }
        if elapsed > timeout_ms.saturating_add(finalization_ms).saturating_add(2_000) {
            stop = stop.or(Some("capture deadline elapsed"));
            break;
        }
        if child_count(child.pid) > process_cap {
            unknowns.push(obj([
                ("topic", s("process-limit")),
                ("detail", s(format!("process count exceeded {process_cap}"))),
            ]));
            let _ = deliver_signal(child, "SIGKILL", &mut term_attempted, &mut kill_attempted, &mut identity_matched, &mut term_error, &mut kill_error);
            stop = Some("process count exceeded the resident budget");
            break;
        }
    }
    if let Some(input) = child.input.take() {
        (input.close)(input.raw);
    }
    if let Some(release) = child.release.take() {
        release();
    }
    if let Some(contain) = child.contain.take() {
        contain();
    }
    (child.process.close)(child.process.raw);
    let reader_error = child.reader_fault.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    if let Some(error) = &reader_error {
        unknowns.push(obj([("topic", s("output")), ("detail", s(error.clone()))]));
    }
    let tree_gap = child.tree_gap.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    if let Some(error) = &tree_gap {
        unknowns.push(obj([("topic", s("process-tree")), ("detail", s(error.clone()))]));
    }
    let utf8 = std::str::from_utf8(&raw).is_ok();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    for (index, event) in events.iter().enumerate() {
        if !applied[index] {
            interaction_events.push(interaction_event(event, index, elapsed_ms.max(event_at(event)), "target_exited"));
        }
    }
    let mut finalization = obj([
        ("term_attempted", bool_json(term_attempted)),
        ("kill_attempted", bool_json(kill_attempted)),
        ("identity_matched", bool_json(identity_matched)),
    ]);
    if !term_error.is_empty() {
        insert(&mut finalization, "term_error", s(term_error));
    }
    if !kill_error.is_empty() {
        insert(&mut finalization, "kill_error", s(kill_error));
    }
    let exit = obj([
        ("code", exited.map(|c| num(u64::from(c))).unwrap_or(crate::Json::Null)),
        ("observed", bool_json(exited.is_some())),
        ("finalization", finalization),
    ]);
    Ok(Drove {
        output: OutputBuf { raw, text, utf8, truncated },
        terminal_chunks,
        observed_terminal_bytes,
        observed_terminal_frames,
        interaction_events,
        elapsed_ms,
        exit,
        unknowns,
        applied: applied_names,
        stop,
        reader_error,
        tree_gap,
    })
}

fn remaining_budget(started: Instant, timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms).saturating_sub(started.elapsed())
}

fn absorb_output(
    raw: &mut Vec<u8>,
    truncated: &mut bool,
    frames: &mut Vec<TerminalChunk>,
    observed_bytes: &mut u64,
    observed_frames: &mut u64,
    chunk: OutChunk,
    cap: u64,
    started: Instant,
) {
    *observed_bytes = observed_bytes.saturating_add(chunk.observed_bytes);
    *observed_frames = observed_frames.saturating_add(1);
    if chunk.truncated {
        *truncated = true;
    }
    let complete = !chunk.truncated && raw.len() as u64 <= cap.saturating_sub(chunk.bytes.len() as u64);
    if complete && !chunk.bytes.is_empty() {
        frames.push(TerminalChunk {
            at_ms: chunk.observed_at.saturating_duration_since(started).as_millis().min(u128::from(u64::MAX)) as u64,
            bytes: chunk.bytes.clone(),
        });
    }
    if raw.len() as u64 >= cap {
        if !chunk.bytes.is_empty() {
            *truncated = true;
        }
        return;
    }
    let room = (cap as usize).saturating_sub(raw.len());
    if chunk.bytes.len() > room {
        raw.extend_from_slice(&chunk.bytes[..room]);
        *truncated = true;
    } else {
        raw.extend_from_slice(&chunk.bytes);
    }
}

fn interaction_event(event: &Event, sequence: usize, dispatched_at_ms: u64, outcome: &str) -> crate::Json {
    match event {
        Event::Input { at_ms, data, sensitive } => {
            let mut fields = vec![
                ("sequence", num(sequence as u64)),
                ("scheduled_at_ms", num(*at_ms)),
                ("dispatched_at_ms", num(dispatched_at_ms)),
                ("type", s("input")),
                ("data", if *sensitive { s("") } else { s(data) }),
                ("outcome", s(outcome)),
            ];
            if *sensitive {
                fields.push(("sensitive", bool_json(true)));
                fields.push(("input_bytes", num(data.len() as u64)));
            }
            obj(fields)
        }
        Event::Resize { at_ms, columns, rows } => obj([
            ("sequence", num(sequence as u64)),
            ("scheduled_at_ms", num(*at_ms)),
            ("dispatched_at_ms", num(dispatched_at_ms)),
            ("type", s("resize")),
            ("data", s(format!("{columns}x{rows}"))),
            ("outcome", s(outcome)),
        ]),
        Event::Signal { at_ms, signal } => obj([
            ("sequence", num(sequence as u64)),
            ("scheduled_at_ms", num(*at_ms)),
            ("dispatched_at_ms", num(dispatched_at_ms)),
            ("type", s("signal")),
            ("data", s(signal)),
            ("outcome", s(outcome)),
        ]),
    }
}

fn input_label(data: &str, sensitive: bool) -> String {
    if sensitive {
        return "input:sensitive".into();
    }
    const MAX_LABEL: usize = 256;
    if data.len() <= MAX_LABEL {
        format!("input:{data}")
    } else {
        format!("input:{} bytes", data.len())
    }
}

fn exact_dimension(columns: u64, rows: u64) -> Result<(), String> {
    let limit = if cfg!(windows) { 32767 } else { u16::MAX as u64 };
    if columns > limit || rows > limit {
        return Err(format!("terminal dimension {columns}x{rows} is not clamped; it does not fit a console coordinate"));
    }
    Ok(())
}

fn remember_action(result: Result<(), String>, label: String, applied: &mut Vec<String>, unknowns: &mut Vec<crate::Json>, topic: &str) {
    match result {
        Ok(()) => applied.push(label),
        Err(error) => unknowns.push(obj([("topic", s(topic)), ("detail", s(error))])),
    }
}

fn scenario_coverage(drove: &Drove, normalized_truncated: bool, filesystem_error: Option<&str>) -> (&'static str, Option<String>) {
    let mut reasons = Vec::new();
    if let Some(stop) = drove.stop {
        reasons.push(stop.to_string());
    }
    if drove.output.truncated {
        reasons.push("output exceeded the capture budget".into());
    }
    if normalized_truncated {
        reasons.push("normalization exceeded the output budget".into());
    }
    if filesystem_error.is_some() {
        reasons.push("filesystem observation was incomplete".into());
    }
    if let Some(error) = &drove.reader_error {
        reasons.push(error.clone());
    }
    if let Some(error) = &drove.tree_gap {
        reasons.push(error.clone());
    }
    if reasons.is_empty() {
        ("complete", None)
    } else {
        ("partial", Some(reasons.join("; ")))
    }
}

#[cfg(windows)]
const SYSCALL_ENTER_TYPE: u8 = 51;
#[cfg(windows)]
const SYSCALL_EXIT_TYPE: u8 = 52;
const EPOCH_SECONDS_MIN: u64 = 1_000_000_000;
const EPOCH_SECONDS_MAX: u64 = 4_102_444_800;

#[cfg(windows)]
struct SyscallRecord {
    kind: &'static str,
    address: Option<u64>,
    nt_status: Option<u32>,
}

#[cfg(windows)]
fn event_class(version_word: u32) -> (u8, u16) {
    ((version_word & 0xff) as u8, (version_word >> 16) as u16)
}

#[cfg(windows)]
fn decode_syscall_payload(event_type: u8, version: u16, payload: &[u8]) -> Option<SyscallRecord> {
    match event_type {
        SYSCALL_ENTER_TYPE => {
            let address = if version == 0 {
                if payload.len() < 4 {
                    return None;
                }
                u64::from(u32::from_le_bytes(payload[..4].try_into().ok()?))
            } else {
                if payload.len() < 8 {
                    return None;
                }
                u64::from_le_bytes(payload[..8].try_into().ok()?)
            };
            Some(SyscallRecord { kind: "enter", address: Some(address), nt_status: None })
        }
        SYSCALL_EXIT_TYPE => {
            if payload.len() < 4 {
                return None;
            }
            let status = u32::from_le_bytes(payload[..4].try_into().ok()?);
            Some(SyscallRecord { kind: "exit", address: None, nt_status: Some(status) })
        }
        _ => None,
    }
}

#[cfg(windows)]
fn syscall_event_row(pid: u32, thread: u32, record: &SyscallRecord) -> crate::Json {
    let mut row = obj([
        ("pid", num(u64::from(pid))),
        ("thread", num(u64::from(thread))),
        ("kind", s(record.kind)),
    ]);
    if let Some(address) = record.address {
        insert(&mut row, "address", num(address));
    }
    if let Some(status) = record.nt_status {
        insert(&mut row, "nt_status", num(u64::from(status)));
    }
    row
}

#[cfg(windows)]
unsafe fn copy_syscall_payload(ptr: *const u8, len: u32, buf: &mut [u8; 8]) -> Option<usize> {
    if ptr.is_null() || !(4..=16).contains(&len) {
        return None;
    }
    let n = (len as usize).min(buf.len());
    std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), n);
    Some(n)
}

fn capture_cancelled() -> bool {
    if hook_cancelled() {
        return true;
    }
    inflight_captures().lock().unwrap_or_else(|poison| poison.into_inner()).iter().any(|flag| flag.load(Ordering::Acquire))
}

#[derive(Debug, PartialEq, Eq)]
enum ReadKind {
    Data,
    Retry,
    Eof,
    Failed,
}

fn classify_read(n: isize, errno: i32) -> ReadKind {
    if n > 0 {
        ReadKind::Data
    } else if n == 0 {
        ReadKind::Eof
    } else if errno == 4 || errno == 11 {
        ReadKind::Retry
    } else {
        ReadKind::Failed
    }
}

#[cfg(windows)]
fn windows_read_kind(ok: i32, got: u32, error: u32) -> ReadKind {
    if ok != 0 {
        if got == 0 { ReadKind::Eof } else { ReadKind::Data }
    } else if error == 109 || error == 38 || error == 232 {
        ReadKind::Eof
    } else {
        ReadKind::Failed
    }
}

fn note_fault(fault: &Mutex<Option<String>>, text: &str) {
    let mut slot = fault.lock().unwrap_or_else(|poison| poison.into_inner());
    if slot.is_none() {
        *slot = Some(text.to_string());
    }
}

struct ArgVectors {
    path: std::ffi::CString,
    owned: Vec<std::ffi::CString>,
    argv: Vec<*const std::ffi::c_char>,
}

struct ExecVectors {
    path: std::ffi::CString,
    argv_owned: Vec<std::ffi::CString>,
    argv: Vec<*const std::ffi::c_char>,
    env_owned: Vec<std::ffi::CString>,
    envp: Vec<*const std::ffi::c_char>,
    cwd: std::ffi::CString,
}

fn c_text(text: &str, what: &str) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(text).map_err(|_| format!("{what} contains a NUL"))
}

fn c_os(text: &std::ffi::OsStr, what: &str) -> Result<std::ffi::CString, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(text.as_bytes()).map_err(|_| format!("{what} contains a NUL"))
    }
    #[cfg(not(unix))]
    {
        c_text(&text.to_string_lossy(), what)
    }
}

fn os_len(text: &std::ffi::OsStr) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        text.as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        text.to_string_lossy().len()
    }
}

fn os_contains_byte(text: &std::ffi::OsStr, byte: u8) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        text.as_bytes().contains(&byte)
    }
    #[cfg(not(unix))]
    {
        text.to_string_lossy().as_bytes().contains(&byte)
    }
}

fn c_env(key: &std::ffi::OsStr, value: &std::ffi::OsStr) -> Result<std::ffi::CString, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = Vec::with_capacity(key.as_bytes().len().saturating_add(value.as_bytes().len()).saturating_add(1));
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(b'=');
        bytes.extend_from_slice(value.as_bytes());
        std::ffi::CString::new(bytes).map_err(|_| "environment contains a NUL".to_string())
    }
    #[cfg(not(unix))]
    {
        c_text(&format!("{}={}", key.to_string_lossy(), value.to_string_lossy()), "environment")
    }
}

fn prepare_argv(executable: &str, arguments: &[String]) -> Result<ArgVectors, String> {
    let path = c_text(executable, "executable")?;
    let mut owned = Vec::new();
    owned.push(path.clone());
    for arg in arguments {
        owned.push(c_text(arg, "argument")?);
    }
    let argv = owned.iter().map(|item| item.as_ptr()).chain(std::iter::once(std::ptr::null::<std::ffi::c_char>())).collect();
    Ok(ArgVectors { path, owned, argv })
}

fn prepare_exec(exe: &Path, args: &[String], cwd: &Path, env: &BTreeMap<String, String>, run_id: &str) -> Result<ExecVectors, String> {
    let path = c_os(exe.as_os_str(), "executable")?;
    let mut argv_owned = Vec::new();
    argv_owned.push(path.clone());
    for arg in args {
        argv_owned.push(c_text(arg, "argument")?);
    }
    let cwd = c_os(cwd.as_os_str(), "working directory")?;
    let mut pairs: Vec<(std::ffi::OsString, std::ffi::OsString)> = Vec::new();
    let mut seen: BTreeSet<std::ffi::OsString> = BTreeSet::new();
    for (key, value) in env {
        let key = std::ffi::OsString::from(key);
        seen.insert(key.clone());
        pairs.push((key, std::ffi::OsString::from(value)));
    }
    let run_key = std::ffi::OsString::from("REA_PROCESS_RUN_ID");
    pairs.push((run_key.clone(), std::ffi::OsString::from(run_id)));
    seen.insert(run_key);
    for (key, value) in std::env::vars_os() {
        if key.is_empty() || seen.contains(&key) || os_contains_byte(&key, b'=') || os_contains_byte(&key, 0) || os_contains_byte(&value, 0) {
            continue;
        }
        pairs.push((key, value));
    }
    let mut total = 0usize;
    let mut env_owned = Vec::new();
    for (key, value) in &pairs {
        total = total.saturating_add(os_len(key)).saturating_add(os_len(value)).saturating_add(1);
        if total > 8 * 1024 * 1024 {
            return Err("environment exceeds the resident budget".into());
        }
        env_owned.push(c_env(key, value)?);
    }
    let argv = argv_owned.iter().map(|item| item.as_ptr()).chain(std::iter::once(std::ptr::null::<std::ffi::c_char>())).collect();
    let envp = env_owned.iter().map(|item| item.as_ptr()).chain(std::iter::once(std::ptr::null::<std::ffi::c_char>())).collect();
    Ok(ExecVectors { path, argv_owned, argv, env_owned, envp, cwd })
}

fn pty_setup_code(open_rc: i32, setsid_rc: i32, ctty_rc: i32, dup_rc: i32, chdir_rc: i32, winsize_rc: i32) -> u8 {
    if open_rc < 0 { 1 }
    else if setsid_rc < 0 { 2 }
    else if ctty_rc < 0 { 3 }
    else if dup_rc < 0 { 4 }
    else if chdir_rc < 0 { 5 }
    else if winsize_rc < 0 { 6 }
    else { 0 }
}

fn pty_setup_error(code: u8) -> String {
    let detail = match code {
        1 => "slave open failed",
        2 => "setsid failed",
        3 => "controlling terminal failed",
        4 => "dup2 failed",
        5 => "working directory failed",
        6 => "window size failed",
        7 => "exec failed",
        _ => "setup status was not recognized",
    };
    format!("pseudoterminal setup failed: {detail}")
}

fn pty_resize_status(rc: i32) -> Result<(), String> {
    if rc < 0 { Err("pseudoterminal resize failed".into()) } else { Ok(()) }
}

fn restart_signal(kind: &WaitKind, attached: bool) -> usize {
    match kind {
        WaitKind::SignalStop(sig) if attached => usize::try_from(*sig).unwrap_or(0),
        _ => 0,
    }
}

#[cfg(windows)]
fn control_trace_stopped(status: u32) -> bool {
    status == 0 || status == 4201
}

#[cfg(windows)]
fn consumer_budget(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.min(2_000).saturating_add(500))
}

#[cfg(windows)]
fn finish_consumer<T: Send + 'static>(worker: thread::JoinHandle<T>, budget: Duration) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(worker.join());
    });
    match rx.recv_timeout(budget) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err("event tracing consumer panicked".into()),
        Err(_) => Err("event tracing consumer did not stop before the deadline".into()),
    }
}

struct TraceStop {
    finished: bool,
    timed_out: bool,
    cancelled: bool,
}

impl TraceStop {
    fn finished() -> Self {
        Self { finished: true, timed_out: false, cancelled: false }
    }
}

fn metadata_observation(kind: std::io::ErrorKind) -> Result<&'static str, String> {
    if kind == std::io::ErrorKind::NotFound {
        Ok("missing")
    } else {
        Err(format!("filesystem observation failed: {kind:?}"))
    }
}

fn deliver_signal(
    child: &mut Child,
    signal: &str,
    term_attempted: &mut bool,
    kill_attempted: &mut bool,
    identity_matched: &mut bool,
    term_error: &mut String,
    kill_error: &mut String,
) -> Result<bool, String> {
    if !same_process(child) {
        *identity_matched = false;
        // The root can exit before timeout or cancellation. A missing job still has to stop descendants.
        if signal == "SIGKILL" && !child.job_assigned {
            *kill_attempted = true;
            if let Err(error) = (child.stop_kill)() {
                *kill_error = error.clone();
                return Err(error);
            }
        }
        return Ok(false);
    }
    if signal == "SIGKILL" {
        *kill_attempted = true;
        if let Err(error) = (child.stop_kill)() {
            *kill_error = error.clone();
            return Err(error);
        }
    } else {
        *term_attempted = true;
        if let Err(error) = (child.stop_term)() {
            *term_error = error.clone();
            return Err(error);
        }
    }
    Ok(true)
}

fn event_at(event: &Event) -> u64 {
    match event {
        Event::Input { at_ms, .. } | Event::Resize { at_ms, .. } | Event::Signal { at_ms, .. } => *at_ms,
    }
}

fn event_json(event: &Event) -> crate::Json {
    match event {
        Event::Input { at_ms, data, sensitive } => obj([
            ("at_ms", num(*at_ms)),
            ("type", s("input")),
            ("data", if *sensitive { s("") } else { s(data) }),
            ("sensitive", bool_json(*sensitive)),
        ]),
        Event::Resize { at_ms, columns, rows } => obj([
            ("at_ms", num(*at_ms)),
            ("type", s("resize")),
            ("columns", num(*columns)),
            ("rows", num(*rows)),
        ]),
        Event::Signal { at_ms, signal } => obj([
            ("at_ms", num(*at_ms)),
            ("type", s("signal")),
            ("signal", s(signal)),
        ]),
    }
}

fn poll_exit(child: &Child) -> Option<u32> {
    #[cfg(windows)]
    {
        win::exit_code(child.process.raw)
    }
    #[cfg(unix)]
    {
        unix::exit_code(child.pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = child;
        None
    }
}

fn same_process(child: &Child) -> bool {
    #[cfg(windows)]
    {
        win::same_identity(child.pid, child.created)
    }
    #[cfg(unix)]
    {
        unix::same_identity(child.pid, child.created)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = child;
        false
    }
}

fn child_count(pid: u32) -> u64 {
    #[cfg(windows)]
    {
        win::descendant_count(pid)
    }
    #[cfg(unix)]
    {
        unix::descendant_count(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        1
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStrExt;

    type Handle = isize;
    type Dword = u32;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut u8,
        inherit: i32,
    }
    #[repr(C)]
    struct Coord {
        x: i16,
        y: i16,
    }
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count: u32,
        y_count: u32,
        fill: u32,
        flags: u32,
        show: u16,
        reserved2: u16,
        reserved3: *mut u8,
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
    }
    #[repr(C)]
    struct StartupInfoExW {
        startup: StartupInfoW,
        attribute_list: *mut u8,
    }
    #[repr(C)]
    struct ProcessInformation {
        process: Handle,
        thread: Handle,
        pid: u32,
        tid: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(read: *mut Handle, write: *mut Handle, attr: *const SecurityAttributes, size: Dword) -> i32;
        fn CreatePseudoConsole(size: u32, input: Handle, output: Handle, flags: Dword, out: *mut Handle) -> i32;
        fn ResizePseudoConsole(console: Handle, size: u32) -> i32;
        fn ClosePseudoConsole(console: Handle);
        fn CloseHandle(handle: Handle) -> i32;
        fn CreateProcessW(app: *const u16, cmd: *mut u16, pa: *mut SecurityAttributes, ta: *mut SecurityAttributes, inherit: i32, flags: Dword, env: *mut u16, cwd: *const u16, startup: *mut StartupInfoExW, info: *mut ProcessInformation) -> i32;
        fn InitializeProcThreadAttributeList(attr: *mut u8, count: Dword, flags: Dword, size: *mut usize) -> i32;
        fn UpdateProcThreadAttribute(attr: *mut u8, flags: Dword, attribute: usize, value: *mut core::ffi::c_void, size: usize, previous: *mut core::ffi::c_void, returned: *mut usize) -> i32;
        fn DeleteProcThreadAttributeList(attr: *mut u8);
        fn ReadFile(handle: Handle, buf: *mut u8, len: Dword, read: *mut Dword, overlapped: *mut u8) -> i32;
        fn WriteFile(handle: Handle, buf: *const u8, len: Dword, written: *mut Dword, overlapped: *mut u8) -> i32;
        fn GetCurrentThreadId() -> Dword;
        fn OpenThread(access: Dword, inherit: i32, thread_id: Dword) -> Handle;
        fn CancelSynchronousIo(thread: Handle) -> i32;
        fn GetExitCodeProcess(handle: Handle, code: *mut Dword) -> i32;
        fn WaitForSingleObject(handle: Handle, millis: Dword) -> Dword;
        fn TerminateProcess(handle: Handle, code: u32) -> i32;
        fn GetProcessTimes(handle: Handle, create: *mut i64, exit: *mut i64, kernel: *mut i64, user: *mut i64) -> i32;
        fn OpenProcess(access: Dword, inherit: i32, pid: Dword) -> Handle;
        fn GenerateConsoleCtrlEvent(event: Dword, group: Dword) -> i32;
        fn GetLastError() -> Dword;
        fn SetHandleInformation(handle: Handle, mask: Dword, flags: Dword) -> i32;
        fn CompareStringOrdinal(a: *const u16, a_len: i32, b: *const u16, b_len: i32, ignore_case: i32) -> i32;
        fn CreateToolhelp32Snapshot(flags: Dword, pid: Dword) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
        fn CreateJobObjectW(attr: *mut SecurityAttributes, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *const u8, len: Dword) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, code: u32) -> i32;
        fn ResumeThread(thread: Handle) -> Dword;
    }

    #[repr(C)]
    struct ProcessEntry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent: u32,
        base: i32,
        flags: u32,
        exe: [u16; 260],
    }

    const STILL_ACTIVE: u32 = 259;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x00000102;
    const SYNCHRONIZE: u32 = 0x00100000;
    const EXTENDED: u32 = 0x00080000;
    const NEW_GROUP: u32 = 0x00000200;
    const UNICODE_ENV: u32 = 0x00000400;
    const CREATE_SUSPENDED: u32 = 0x00000004;
    const PSEUDOCONSOLE: usize = 0x00020016;
    const PROCESS_QUERY: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    const JOB_LIMIT_ACTIVE: u32 = 0x00000008;
    const JOB_LIMIT_KILL_ON_CLOSE: u32 = 0x00002000;
    const JOB_EXTENDED_LIMIT: i32 = 9;

    pub fn launch(exe: &Path, args: &[String], cwd: &Path, env: &BTreeMap<String, String>, terminal: &Terminal, run_id: &str, limits: &Limits) -> Result<Child, String> {
        unsafe {
            let mut input_read: Handle = 0;
            let mut input_write: Handle = 0;
            let mut output_read: Handle = 0;
            let mut output_write: Handle = 0;
            let attr = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: std::ptr::null_mut(), inherit: 0 };
            if CreatePipe(&mut input_read, &mut input_write, &attr, 0) == 0 || CreatePipe(&mut output_read, &mut output_write, &attr, 0) == 0 {
                return Err(os_error("CreatePipe"));
            }
            let mut console: Handle = 0;
            let size = match console_coord(terminal.columns, terminal.rows) {
                Ok(size) => size,
                Err(error) => {
                    CloseHandle(input_read);
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                    CloseHandle(output_write);
                    return Err(error);
                }
            };
            let hr = CreatePseudoConsole(size, input_read, output_write, 0, &mut console);
            CloseHandle(input_read);
            CloseHandle(output_write);
            if hr < 0 {
                CloseHandle(input_write);
                CloseHandle(output_read);
                return Err(format!("pseudoconsole creation failed: status {hr}"));
            }
            let mut bytes = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut bytes);
            let mut list = vec![0u8; bytes.max(1)];
            if InitializeProcThreadAttributeList(list.as_mut_ptr(), 1, 0, &mut bytes) == 0 {
                ClosePseudoConsole(console);
                CloseHandle(input_write);
                CloseHandle(output_read);
                return Err(os_error("InitializeProcThreadAttributeList"));
            }
            let mut console_value = console;
            if UpdateProcThreadAttribute(list.as_mut_ptr(), 0, PSEUDOCONSOLE, &mut console_value as *mut Handle as *mut _, std::mem::size_of::<Handle>(), std::ptr::null_mut(), std::ptr::null_mut()) == 0 {
                DeleteProcThreadAttributeList(list.as_mut_ptr());
                ClosePseudoConsole(console);
                CloseHandle(input_write);
                CloseHandle(output_read);
                return Err(os_error("UpdateProcThreadAttribute"));
            }
            let mut command = wide_mut(&command_line(exe, args));
            let mut environment = environment_block(env, run_id);
            let directory = wide(cwd.as_os_str());
            let mut startup: StartupInfoExW = std::mem::zeroed();
            startup.startup.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            startup.attribute_list = list.as_mut_ptr();
            let mut info = ProcessInformation { process: 0, thread: 0, pid: 0, tid: 0 };
            let ok = CreateProcessW(std::ptr::null(), command.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 0, EXTENDED | NEW_GROUP | UNICODE_ENV | CREATE_SUSPENDED, environment.as_mut_ptr(), directory.as_ptr(), &mut startup, &mut info);
            if ok == 0 {
                let error = os_error("CreateProcessW");
                DeleteProcThreadAttributeList(list.as_mut_ptr());
                ClosePseudoConsole(console);
                CloseHandle(input_write);
                CloseHandle(output_read);
                return Err(error);
            }
            let job = assign_job(info.process, resident_processes(limits));
            let (rx, _read_bytes, reader_fault) = spawn_reader(output_read, resident_output(limits));
            // The read has to be posted before the process runs. The pseudoconsole drops output that was not being read when its client exits.
            thread::sleep(Duration::from_millis(40));
            if let Err(error) = resume_or_error(info.thread) {
                if job != 0 { CloseHandle(job); }
                DeleteProcThreadAttributeList(list.as_mut_ptr());
                CloseHandle(info.process);
                CloseHandle(info.thread);
                CloseHandle(input_write);
                ClosePseudoConsole(console);
                return Err(error);
            }
            let probe = Instant::now();
            let mut early = None;
            while probe.elapsed() < Duration::from_millis(400) {
                if hook_cancelled() {
                    break;
                }
                early = exit_code(info.process);
                if early.is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let fatal = matches!(early, Some(0xC000_013A | 0xC000_0142));
            if fatal {
                let code = early.unwrap_or(0);
                if job != 0 {
                    TerminateJobObject(job, 1);
                    CloseHandle(job);
                }
                DeleteProcThreadAttributeList(list.as_mut_ptr());
                CloseHandle(info.process);
                CloseHandle(info.thread);
                CloseHandle(input_write);
                ClosePseudoConsole(console);
                let mut piped = launch_pipes(exe, args, cwd, env, run_id, limits)?;
                let fallback = pseudoconsole_fallback_note(code);
                piped.note = Some(match piped.note.take() {
                    Some(existing) => format!("{existing} {fallback}"),
                    None => fallback,
                });
                return Ok(piped);
            }
            CloseHandle(info.thread);
            let created = creation_of(info.process).unwrap_or(0);
            let pid = info.pid;
            let process = info.process;
            let group = pid;
            let console_for_resize = console;
            let console_for_release = console;
            let list_for_release = list;
            let job_for_stop = job;
            let job_for_close = job;
            let tree_gap = Arc::new(Mutex::new(None));
            let tree_gap_for_stop = Arc::clone(&tree_gap);
            let tree_gap_for_close = Arc::clone(&tree_gap);
            Ok(Child {
                pid,
                created,
                process: ProcessHandle { raw: process, close: close_process },
                input: Some(Writer { raw: input_write, write: write_input, close: close_process }),
                output_rx: rx,
                resize: Box::new(move |columns, rows| {
                    let size = console_coord(columns, rows)?;
                    let hr = ResizePseudoConsole(console_for_resize, size);
                    if hr < 0 {
                        Err(format!("resize failed: status {hr}"))
                    } else {
                        Ok(())
                    }
                }),
                release: Some(Box::new(move || {
                    release_pseudoconsole(console_for_release, list_for_release.as_ptr() as *mut u8);
                })),
                contain: Some(Box::new(move || {
                    if job_for_close != 0 {
                        close_process(job_for_close);
                    } else {
                        store_tree_gap(&tree_gap_for_close, stop_tracked_descendants(group));
                    }
                })),
                stop_term: Box::new(move || {
                    let byte = [0x03u8];
                    let mut wrote = 0u32;
                    let wrote_break = WriteFile(input_write, byte.as_ptr(), 1, &mut wrote, std::ptr::null_mut());
                    let signaled = signal_console_tree(group);
                    if wrote_break == 0 && signaled == 0 { Err(os_error("console break")) } else { Ok(()) }
                }),
                stop_kill: Box::new(move || {
                    let result = terminate_captured_tree(process, job_for_stop, group);
                    if job_for_stop == 0 {
                        if let Err(error) = &result {
                            if error.contains("could not be tracked") || error.contains("could not be stopped") {
                                store_tree_gap(&tree_gap_for_stop, Some(error.clone()));
                            }
                        }
                    }
                    result
                }),
                pty: true,
                note: if job == 0 { Some("The process could not be placed in a job, so descendant termination uses the process tree observed at the stop.".into()) } else { None },
                reader_fault,
                job_assigned: job != 0,
                tree_gap,
            })
        }
    }

    fn launch_pipes(exe: &Path, args: &[String], cwd: &Path, env: &BTreeMap<String, String>, run_id: &str, limits: &Limits) -> Result<Child, String> {
        unsafe {
            let inherit = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: std::ptr::null_mut(), inherit: 1 };
            let mut stdin_read: Handle = 0;
            let mut stdin_write: Handle = 0;
            let mut stdout_read: Handle = 0;
            let mut stdout_write: Handle = 0;
            if CreatePipe(&mut stdin_read, &mut stdin_write, &inherit, 0) == 0 || CreatePipe(&mut stdout_read, &mut stdout_write, &inherit, 0) == 0 {
                return Err(os_error("CreatePipe"));
            }
            SetHandleInformation(stdin_write, 1, 0);
            SetHandleInformation(stdout_read, 1, 0);
            let mut command = wide_mut(&command_line(exe, args));
            let mut environment = environment_block(env, run_id);
            let directory = wide(cwd.as_os_str());
            let mut startup: StartupInfoExW = std::mem::zeroed();
            startup.startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
            startup.startup.flags = 0x00000100;
            startup.startup.stdin = stdin_read;
            startup.startup.stdout = stdout_write;
            startup.startup.stderr = stdout_write;
            let mut info = ProcessInformation { process: 0, thread: 0, pid: 0, tid: 0 };
            let ok = CreateProcessW(std::ptr::null(), command.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 1, NEW_GROUP | UNICODE_ENV | CREATE_SUSPENDED, environment.as_mut_ptr(), directory.as_ptr(), &mut startup, &mut info);
            CloseHandle(stdin_read);
            CloseHandle(stdout_write);
            if ok == 0 {
                let error = os_error("CreateProcessW");
                CloseHandle(stdin_write);
                CloseHandle(stdout_read);
                return Err(error);
            }
            let job = assign_job(info.process, resident_processes(limits));
            if let Err(error) = resume_or_error(info.thread) {
                if job != 0 { CloseHandle(job); }
                CloseHandle(info.process);
                CloseHandle(info.thread);
                CloseHandle(stdin_write);
                CloseHandle(stdout_read);
                return Err(error);
            }
            CloseHandle(info.thread);
            let created = creation_of(info.process).unwrap_or(0);
            let pid = info.pid;
            let (rx, _read_bytes, reader_fault) = spawn_reader(stdout_read, resident_output(limits));
            let process = info.process;
            let group = pid;
            let job_for_stop = job;
            let job_for_close = job;
            let tree_gap = Arc::new(Mutex::new(None));
            let tree_gap_for_stop = Arc::clone(&tree_gap);
            let tree_gap_for_close = Arc::clone(&tree_gap);
            Ok(Child {
                pid,
                created,
                process: ProcessHandle { raw: process, close: close_process },
                input: Some(Writer { raw: stdin_write, write: write_input, close: close_process }),
                output_rx: rx,
                resize: Box::new(|_, _| Err("resize was not applied because the capture has no pseudoterminal".into())),
                release: None,
                contain: Some(Box::new(move || {
                    if job_for_close != 0 {
                        close_process(job_for_close);
                    } else {
                        store_tree_gap(&tree_gap_for_close, stop_tracked_descendants(group));
                    }
                })),
                stop_term: Box::new(move || {
                    if signal_console_tree(group) == 0 { Err(os_error("GenerateConsoleCtrlEvent")) } else { Ok(()) }
                }),
                stop_kill: Box::new(move || {
                    let result = terminate_captured_tree(process, job_for_stop, group);
                    if job_for_stop == 0 {
                        if let Err(error) = &result {
                            if error.contains("could not be tracked") || error.contains("could not be stopped") {
                                store_tree_gap(&tree_gap_for_stop, Some(error.clone()));
                            }
                        }
                    }
                    result
                }),
                pty: false,
                note: if job == 0 { Some("The process could not be placed in a job, so descendant termination uses the process tree observed at the stop.".into()) } else { None },
                reader_fault,
                job_assigned: job != 0,
                tree_gap,
            })
        }
    }

    fn close_process(handle: isize) {
        unsafe { CloseHandle(handle); }
    }

    const THREAD_TERMINATE: u32 = 0x0001;

    fn console_coord(columns: u64, rows: u64) -> Result<u32, String> {
        if columns > 32767 || rows > 32767 || columns < 2 || rows < 1 {
            return Err(format!("terminal dimension {columns}x{rows} is not clamped; it does not fit a console coordinate"));
        }
        Ok((columns as u32) | ((rows as u32) << 16))
    }

    fn write_input(handle: isize, data: &[u8], budget: Duration) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if budget.is_zero() || hook_cancelled() {
            return Err("input write exceeded the capture deadline".into());
        }
        let bytes = data.to_vec();
        let (id_tx, id_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = id_tx.send(unsafe { GetCurrentThreadId() });
            let result = write_blocking(handle, &bytes);
            let _ = done_tx.send(result);
        });
        let started = Instant::now();
        let thread_id = match id_rx.recv_timeout(budget) {
            Ok(id) => id,
            Err(_) => return Err("input write exceeded the capture deadline".into()),
        };
        loop {
            if hook_cancelled() {
                cancel_thread(thread_id);
                return Err("input write cancelled".into());
            }
            if started.elapsed() >= budget {
                cancel_thread(thread_id);
                return Err("input write exceeded the capture deadline".into());
            }
            let slice = budget.saturating_sub(started.elapsed()).min(Duration::from_millis(20));
            let slice = if slice.is_zero() { Duration::from_millis(1) } else { slice };
            match done_rx.recv_timeout(slice) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("input write ended before completion".into()),
            }
        }
    }

    fn cancel_thread(thread_id: u32) {
        unsafe {
            let thread = OpenThread(THREAD_TERMINATE, 0, thread_id);
            if thread != 0 {
                CancelSynchronousIo(thread);
                CloseHandle(thread);
            }
        }
    }

    fn write_blocking(handle: isize, data: &[u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < data.len() {
            let mut wrote = 0u32;
            let chunk = (data.len() - offset).min(4096) as u32;
            let ok = unsafe { WriteFile(handle, data[offset..].as_ptr(), chunk, &mut wrote, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(os_error("WriteFile"));
            }
            if wrote == 0 {
                return Err("WriteFile made no progress".into());
            }
            offset += wrote as usize;
        }
        Ok(())
    }

    pub fn exit_code(process: isize) -> Option<u32> {
        // Status 259 is also a real exit code. The handle is signaled only after the process exits.
        unsafe {
            if WaitForSingleObject(process, 0) != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 0u32;
            if GetExitCodeProcess(process, &mut code) == 0 {
                None
            } else {
                Some(code)
            }
        }
    }

    pub fn same_identity(pid: u32, created: u64) -> bool {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY, 0, pid);
            if handle == 0 {
                return false;
            }
            let found = creation_of(handle).unwrap_or(0);
            CloseHandle(handle);
            found == created && created != 0
        }
    }

    fn creation_of(handle: Handle) -> Option<u64> {
        let mut create = 0i64;
        let mut exit = 0i64;
        let mut kernel = 0i64;
        let mut user = 0i64;
        let ok = unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) };
        if ok == 0 { None } else { Some(create as u64) }
    }

    pub fn descendant_pids(root: u32) -> Vec<u32> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == -1 || snap == 0 {
                return vec![root];
            }
            let mut entry = ProcessEntry {
                size: std::mem::size_of::<ProcessEntry>() as u32,
                usage: 0,
                pid: 0,
                heap: 0,
                module: 0,
                threads: 0,
                parent: 0,
                base: 0,
                flags: 0,
                exe: [0; 260],
            };
            let mut edges = Vec::new();
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    edges.push((entry.pid, entry.parent));
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            tree_postorder(&edges, root)
        }
    }

    pub fn descendant_count(root: u32) -> u64 {
        descendant_pids(root).len() as u64
    }

    #[repr(C)]
    struct JobBasicLimit {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        _pad0: u32,
        minimum_working_set: usize,
        maximum_working_set: usize,
        active_process_limit: u32,
        _pad1: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }
    #[repr(C)]
    struct IoCounters {
        read_op: u64,
        write_op: u64,
        other_op: u64,
        read_xfer: u64,
        write_xfer: u64,
        other_xfer: u64,
    }
    #[repr(C)]
    struct JobExtendedLimit {
        basic: JobBasicLimit,
        io: IoCounters,
        process_memory: usize,
        job_memory: usize,
        peak_process: usize,
        peak_job: usize,
    }

    fn spawn_reader(reader: Handle, limit: u64) -> (mpsc::Receiver<OutChunk>, Arc<AtomicU64>, Arc<Mutex<Option<String>>>) {
        let (tx, rx) = mpsc::sync_channel(OUTPUT_QUEUE_CHUNKS);
        let read_bytes = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&read_bytes);
        let fault = Arc::new(Mutex::new(None));
        let fault_for_reader = Arc::clone(&fault);
        thread::spawn(move || {
            let _guard = CloseGuard(Some(move || close_process(reader)));
            let mut buf = [0u8; 4096];
            let mut sent = 0u64;
            loop {
                let mut got = 0u32;
                let ok = unsafe { ReadFile(reader, buf.as_mut_ptr(), buf.len() as u32, &mut got, std::ptr::null_mut()) };
                let kind = if ok == 0 {
                    let code = unsafe { GetLastError() };
                    windows_read_kind(0, got, code)
                } else {
                    windows_read_kind(ok, got, 0)
                };
                match kind {
                    ReadKind::Retry => continue,
                    ReadKind::Eof => break,
                    ReadKind::Failed => {
                        let code = unsafe { GetLastError() };
                        note_fault(&fault_for_reader, &format!("process output read failed: operating system error {code}"));
                        break;
                    }
                    ReadKind::Data => {
                        counter.fetch_add(u64::from(got), Ordering::Release);
                        let (chunk, cut) = accept_output(&buf[..got as usize], &mut sent, limit);
                        if cut || chunk.is_empty() {
                            let _ = tx.send(OutChunk { bytes: chunk, truncated: cut, observed_bytes: u64::from(got), observed_at: Instant::now() });
                            break;
                        }
                        if tx.send(OutChunk { bytes: chunk, truncated: false, observed_bytes: u64::from(got), observed_at: Instant::now() }).is_err() { break; }
                    }
                }
            }
        });
        (rx, read_bytes, fault)
    }

    fn assign_job(process: Handle, processes: u64) -> Handle {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job == 0 { return 0; }
            let mut info: JobExtendedLimit = std::mem::zeroed();
            info.basic.limit_flags = JOB_LIMIT_ACTIVE | JOB_LIMIT_KILL_ON_CLOSE;
            info.basic.active_process_limit = processes.min(MAX_PROCESSES).min(u64::from(u32::MAX)) as u32;
            let set = SetInformationJobObject(job, JOB_EXTENDED_LIMIT, &info as *const JobExtendedLimit as *const u8, std::mem::size_of::<JobExtendedLimit>() as u32);
            if set == 0 || AssignProcessToJobObject(job, process) == 0 {
                CloseHandle(job);
                return 0;
            }
            job
        }
    }

    fn resume_or_error(thread: Handle) -> Result<(), String> {
        if unsafe { ResumeThread(thread) } == u32::MAX {
            Err(os_error("ResumeThread"))
        } else {
            Ok(())
        }
    }

    fn release_pseudoconsole(console: Handle, list: *mut u8) {
        unsafe {
            ClosePseudoConsole(console);
            DeleteProcThreadAttributeList(list);
        }
    }

    fn signal_console_tree(root: u32) -> i32 {
        let mut signaled = 0i32;
        for pid in descendant_pids(root) {
            signaled |= unsafe { GenerateConsoleCtrlEvent(1, pid) };
        }
        signaled
    }

    fn store_tree_gap(slot: &Mutex<Option<String>>, gap: Option<String>) {
        let mut guard = slot.lock().unwrap_or_else(|poison| poison.into_inner());
        *guard = gap;
    }

    fn tracked_descendants(root: u32) -> Result<Vec<u32>, String> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == -1 || snap == 0 {
                return Err("descendants could not be tracked because the process snapshot failed".into());
            }
            let mut entry = ProcessEntry {
                size: std::mem::size_of::<ProcessEntry>() as u32,
                usage: 0,
                pid: 0,
                heap: 0,
                module: 0,
                threads: 0,
                parent: 0,
                base: 0,
                flags: 0,
                exe: [0; 260],
            };
            let mut edges = Vec::new();
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    edges.push((entry.pid, entry.parent));
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            Ok(tree_postorder(&edges, root))
        }
    }

    enum QueryState {
        Active,
        Inactive,
        Denied,
    }

    fn query_state(pid: u32) -> QueryState {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY | SYNCHRONIZE, 0, pid);
            if handle == 0 {
                return if GetLastError() == 5 { QueryState::Denied } else { QueryState::Inactive };
            }
            let waited = WaitForSingleObject(handle, 0);
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            if waited == WAIT_OBJECT_0 {
                QueryState::Inactive
            } else if waited == WAIT_TIMEOUT || (ok != 0 && code == STILL_ACTIVE) {
                QueryState::Active
            } else {
                QueryState::Inactive
            }
        }
    }

    pub(super) fn pid_active(pid: u32) -> bool {
        !matches!(query_state(pid), QueryState::Inactive)
    }

    pub(super) fn terminate_pid(pid: u32) -> Result<(), String> {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY, 0, pid);
            if handle == 0 {
                let code = GetLastError();
                if code == 87 {
                    return Ok(());
                }
                return Err(format!("descendant {pid} could not be stopped: operating system error {code}"));
            }
            let mut code = 0u32;
            let queried = GetExitCodeProcess(handle, &mut code);
            if queried != 0 && code != STILL_ACTIVE {
                CloseHandle(handle);
                return Ok(());
            }
            let killed = TerminateProcess(handle, 1);
            let err = if killed == 0 { GetLastError() } else { 0 };
            CloseHandle(handle);
            if killed == 0 && err != 87 {
                Err(format!("descendant {pid} could not be stopped: operating system error {err}"))
            } else {
                Ok(())
            }
        }
    }

    fn stop_tracked_descendants(root: u32) -> Option<String> {
        for _ in 0..3 {
            let pids = match tracked_descendants(root) {
                Ok(pids) => pids,
                Err(error) => return Some(error),
            };
            let mut live = Vec::new();
            let mut denied = false;
            for pid in pids {
                if pid == root {
                    continue;
                }
                match query_state(pid) {
                    QueryState::Active => live.push(pid),
                    QueryState::Denied => denied = true,
                    QueryState::Inactive => {}
                }
            }
            if live.is_empty() {
                if denied {
                    return Some("access denied while querying a descendant; the process cannot be confirmed gone".into());
                }
                return None;
            }
            for pid in live {
                if let Err(error) = terminate_pid(pid) {
                    return Some(error);
                }
            }
            thread::sleep(Duration::from_millis(40));
        }
        Some("a descendant could not be stopped".into())
    }

    fn terminate_captured_tree(process: Handle, job: Handle, root: u32) -> Result<(), String> {
        let job_ok = unsafe { job != 0 && TerminateJobObject(job, 1) != 0 };
        let descendant_gap = if job == 0 {
            stop_tracked_descendants(root)
        } else {
            for pid in descendant_pids(root) {
                if pid == root { continue; }
                unsafe {
                    let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                    if handle != 0 {
                        TerminateProcess(handle, 1);
                        CloseHandle(handle);
                    }
                }
            }
            None
        };
        let mut root_error = None;
        if unsafe { TerminateProcess(process, 1) } == 0 && !job_ok {
            let code = unsafe { GetLastError() };
            if code != 5 && code != 87 {
                root_error = Some(format!("TerminateProcess failed: operating system error {code} ({})", error_text(code)));
            }
        }
        if let Some(error) = descendant_gap {
            return Err(error);
        }
        if let Some(error) = root_error {
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn command_line(exe: &Path, args: &[String]) -> String {
        let mut line = quote_arg(&exe.display().to_string());
        for arg in args {
            line.push(' ');
            line.push_str(&quote_arg(arg));
        }
        line
    }

    pub(super) fn quote_arg(value: &str) -> String {
        if value.is_empty() {
            return "\"\"".to_string();
        }
        if !value.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            return value.to_string();
        }
        let mut out = String::from("\"");
        let mut slashes = 0;
        for c in value.chars() {
            if c == '\\' {
                slashes += 1;
                continue;
            }
            if c == '"' {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
            } else {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
            }
            slashes = 0;
        }
        out.push_str(&"\\".repeat(slashes * 2));
        out.push('"');
        out
    }

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn wide_mut(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn folded_env_key(key: &OsStr) -> OsString {
        match key.to_str() {
            Some(text) => OsString::from(text.to_lowercase()),
            None => key.to_os_string(),
        }
    }

    fn environment_row(key: &OsStr, value: &OsStr) -> Vec<u16> {
        let mut row: Vec<u16> = key.encode_wide().collect();
        row.push(u16::from(b'='));
        row.extend(value.encode_wide());
        row
    }

    fn environment_block(overrides: &BTreeMap<String, String>, run_id: &str) -> Vec<u16> {
        let mut map: BTreeMap<OsString, (OsString, OsString)> = BTreeMap::new();
        for (key, value) in std::env::vars_os() {
            map.insert(folded_env_key(&key), (key, value));
        }
        for (key, value) in overrides {
            let key = OsString::from(key);
            map.insert(folded_env_key(&key), (key, OsString::from(value)));
        }
        let run_key = OsString::from("REA_PROCESS_RUN_ID");
        map.insert(folded_env_key(&run_key), (run_key, OsString::from(run_id)));
        let mut entries: Vec<Vec<u16>> = map.into_values().map(|(key, value)| environment_row(&key, &value)).collect();
        entries.sort_by(|a, b| {
            let order = unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) };
            match order { 1 => std::cmp::Ordering::Less, 3 => std::cmp::Ordering::Greater, _ => a.cmp(b) }
        });
        let mut block = Vec::new();
        for mut row in entries {
            block.append(&mut row);
            block.push(0);
        }
        block.push(0);
        block
    }

    fn os_error(what: &str) -> String {
        let code = unsafe { GetLastError() };
        format!("{what} failed: operating system error {code} ({})", error_text(code))
    }

    fn error_text(code: u32) -> &'static str {
        match code {
            5 => "access denied",
            2 => "not found",
            87 => "invalid parameter",
            183 => "already exists",
            1314 => "privilege not held",
            _ => "system status",
        }
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }
    #[repr(C)]
    struct WnodeHeader {
        buffer_size: u32,
        provider_id: u32,
        historical: u64,
        time_stamp: i64,
        guid: Guid,
        client_context: u32,
        flags: u32,
    }
    #[repr(C)]
    struct TraceProperties {
        wnode: WnodeHeader,
        buffer_size: u32,
        minimum_buffers: u32,
        maximum_buffers: u32,
        maximum_file_size: u32,
        log_file_mode: u32,
        flush_timer: u32,
        enable_flags: u32,
        age_limit: i32,
        number_of_buffers: u32,
        free_buffers: u32,
        events_lost: u32,
        buffers_written: u32,
        log_buffers_lost: u32,
        real_time_buffers_lost: u32,
        logger_thread: Handle,
        log_file_name_offset: u32,
        logger_name_offset: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct TraceLogfileVersionDetail {
        major_version: u8,
        minor_version: u8,
        sub_version: u8,
        sub_minor_version: u8,
    }
    #[repr(C)]
    union TraceLogfileVersion {
        version: u32,
        version_detail: TraceLogfileVersionDetail,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct TraceLogfileInstanceDetails {
        start_buffers: u32,
        pointer_size: u32,
        events_lost: u32,
        cpu_speed_in_mhz: u32,
    }
    #[repr(C)]
    union TraceLogfileInstance {
        log_instance_guid: Guid,
        details: TraceLogfileInstanceDetails,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartTraceW(handle: *mut u64, name: *const u16, properties: *mut u8) -> u32;
        fn ControlTraceW(handle: u64, name: *const u16, properties: *mut u8, control: u32) -> u32;
        fn OpenTraceW(logfile: *mut u8) -> u64;
        fn ProcessTrace(handles: *mut u64, count: u32, start: *const u8, end: *const u8) -> u32;
        fn CloseTrace(handle: u64) -> u32;
    }

    #[repr(C)]
    struct EventTraceHeader {
        size: u16,
        field_type: u16,
        version: u32,
        thread_id: u32,
        process_id: u32,
        time_stamp: i64,
        guid: [u8; 16],
        processor_time: u64,
    }
    #[repr(C)]
    struct EventTrace {
        header: EventTraceHeader,
        instance_id: u32,
        parent_instance_id: u32,
        parent_guid: [u8; 16],
        mof_data: *mut u8,
        mof_length: u32,
        client_context: u32,
    }
    #[repr(C)]
    struct TraceLogfileHeader {
        buffer_size: u32,
        version: TraceLogfileVersion,
        provider_version: u32,
        processors: u32,
        end_time: i64,
        timer_resolution: u32,
        maximum_file_size: u32,
        log_file_mode: u32,
        buffers_written: u32,
        instance: TraceLogfileInstance,
        logger_name: *mut u16,
        log_file_name: *mut u16,
        time_zone: TimeZoneInformation,
        boot_time: i64,
        perf_freq: i64,
        start_time: i64,
        reserved_flags: u32,
        buffers_lost: u32,
    }
    #[repr(C)]
    struct EventTraceLogfile {
        log_file_name: *mut u16,
        logger_name: *mut u16,
        current_time: i64,
        buffers_read: u32,
        process_trace_mode: u32,
        current_event: EventTrace,
        logfile_header: TraceLogfileHeader,
        buffer_callback: *mut u8,
        buffer_size: u32,
        filled: u32,
        events_lost: u32,
        event_callback: Option<extern "system" fn(*mut EventTrace)>,
        is_kernel_trace: u32,
        context: *mut u8,
    }
    const _: () = {
        assert!(std::mem::size_of::<EventTrace>() == 88);
        assert!(std::mem::size_of::<TimeZoneInformation>() == 172);
    };
    #[cfg(target_pointer_width = "32")]
    const _: () = {
        assert!(std::mem::size_of::<TraceLogfileHeader>() == 272);
        assert!(std::mem::size_of::<EventTraceLogfile>() == 416);
    };
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(std::mem::size_of::<TraceLogfileHeader>() == 280);
        assert!(std::mem::size_of::<EventTraceLogfile>() == 448);
    };

    struct EtwRows {
        pid: u32,
        rows: Vec<crate::Json>,
        bounded: bool,
        malformed: u32,
    }

    fn etw_rows() -> &'static Mutex<Option<EtwRows>> {
        static SLOT: std::sync::OnceLock<Mutex<Option<EtwRows>>> = std::sync::OnceLock::new();
        SLOT.get_or_init(|| Mutex::new(None))
    }

    extern "system" fn on_syscall_event(event: *mut EventTrace) {
        if event.is_null() {
            return;
        }
        let event = unsafe { &*event };
        let Ok(mut slot) = etw_rows().try_lock() else { return; };
        let Some(slot) = slot.as_mut() else { return; };
        if event.header.process_id != slot.pid {
            return;
        }
        if slot.rows.len() >= 400 {
            slot.bounded = true;
            return;
        }
        let (event_type, version) = event_class(event.header.version);
        if event_type != SYSCALL_ENTER_TYPE && event_type != SYSCALL_EXIT_TYPE {
            return;
        }
        let mut buf = [0u8; 8];
        let copied = unsafe { copy_syscall_payload(event.mof_data, event.mof_length, &mut buf) };
        let Some(n) = copied else {
            slot.malformed = slot.malformed.saturating_add(1);
            return;
        };
        let Some(record) = decode_syscall_payload(event_type, version, &buf[..n]) else {
            slot.malformed = slot.malformed.saturating_add(1);
            return;
        };
        slot.rows.push(syscall_event_row(event.header.process_id, event.header.thread_id, &record));
    }

    struct TracedProcess {
        process: Handle,
        thread: Handle,
        pid: u32,
    }

    impl Drop for TracedProcess {
        fn drop(&mut self) {
            unsafe {
                if exit_code(self.process).is_none() {
                    TerminateProcess(self.process, 1);
                }
                CloseHandle(self.thread);
                CloseHandle(self.process);
            }
        }
    }

    struct TraceSession {
        name: Vec<u16>,
        buffer: Vec<u8>,
        session: u64,
        open: u64,
        logfile: Box<EventTraceLogfile>,
        worker: Option<thread::JoinHandle<u32>>,
    }

    impl TraceSession {
        fn start(name: &[u16]) -> Result<Self, String> {
            let header = std::mem::size_of::<TraceProperties>();
            let mut buffer = vec![0u8; header + name.len() * 2 + 8];
            let mut session = 0u64;
            unsafe {
                let props = buffer.as_mut_ptr() as *mut TraceProperties;
                (*props).wnode.buffer_size = buffer.len() as u32;
                (*props).wnode.guid = Guid { d1: 0x9e814aad, d2: 0x3204, d3: 0x11d2, d4: [0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39] };
                (*props).wnode.client_context = 1;
                (*props).wnode.flags = 0x00020000;
                (*props).buffer_size = 64;
                (*props).minimum_buffers = 4;
                (*props).maximum_buffers = 16;
                (*props).log_file_mode = 0x02000100;
                (*props).enable_flags = 0x00000080;
                (*props).logger_name_offset = header as u32;
                let name_at = buffer.as_mut_ptr().add(header) as *mut u16;
                std::ptr::copy_nonoverlapping(name.as_ptr(), name_at, name.len());
                let started = StartTraceW(&mut session, name.as_ptr(), buffer.as_mut_ptr());
                if started != 0 {
                    return Err(format!("event tracing failed to start: operating system error {started} ({})", error_text(started)));
                }
            }
            Ok(Self {
                name: name.to_vec(),
                buffer,
                session,
                open: 0,
                logfile: Box::new(unsafe { std::mem::zeroed() }),
                worker: None,
            })
        }

        fn consume(&mut self, pid: u32) -> Result<(), String> {
            {
                let mut slot = etw_rows().lock().unwrap_or_else(|poison| poison.into_inner());
                if slot.is_some() {
                    return Err("event tracing is already consuming another process".into());
                }
                *slot = Some(EtwRows { pid, rows: Vec::new(), bounded: false, malformed: 0 });
            }
            self.logfile.logger_name = self.name.as_mut_ptr();
            self.logfile.process_trace_mode = 0x00000100;
            self.logfile.event_callback = Some(on_syscall_event);
            self.logfile.is_kernel_trace = 1;
            let opened = unsafe { OpenTraceW(self.logfile.as_mut() as *mut EventTraceLogfile as *mut u8) };
            if opened == u64::MAX {
                *etw_rows().lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                return Err(os_error("OpenTraceW"));
            }
            self.open = opened;
            self.worker = Some(thread::spawn(move || unsafe {
                let mut handle = opened;
                ProcessTrace(&mut handle, 1, std::ptr::null(), std::ptr::null())
            }));
            Ok(())
        }

        fn stop(&mut self) -> u32 {
            if self.session == 0 {
                return 0;
            }
            let status = unsafe { ControlTraceW(self.session, self.name.as_ptr(), self.buffer.as_mut_ptr(), 1) };
            if control_trace_stopped(status) {
                self.session = 0;
            }
            status
        }

        fn close_trace(&mut self) {
            if self.open != 0 && self.open != u64::MAX {
                unsafe { CloseTrace(self.open); }
                self.open = 0;
            }
        }
    }

    impl Drop for TraceSession {
        fn drop(&mut self) {
            let _ = self.stop();
            self.close_trace();
            if let Some(worker) = self.worker.take() {
                let _ = finish_consumer(worker, Duration::from_millis(500));
            }
        }
    }

    fn spawn_traced(executable: &str, arguments: &[String]) -> Result<TracedProcess, String> {
        unsafe {
            let mut command = wide_mut(&command_line(Path::new(executable), arguments));
            let mut startup: StartupInfoExW = std::mem::zeroed();
            startup.startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
            let mut info = ProcessInformation { process: 0, thread: 0, pid: 0, tid: 0 };
            let ok = CreateProcessW(std::ptr::null(), command.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 0, 0x08000000, std::ptr::null_mut(), std::ptr::null(), &mut startup, &mut info);
            if ok == 0 {
                return Err(os_error("CreateProcessW"));
            }
            Ok(TracedProcess { process: info.process, thread: info.thread, pid: info.pid })
        }
    }

    pub fn trace(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
        let resolved = resolve_executable(executable)?;
        let program = resolved.display().to_string();
        let name = wide(OsStr::new(&format!("rea-proc-{}", fresh_id())));
        let mut session = TraceSession::start(&name)?;
        let child = match spawn_traced(&program, arguments) {
            Ok(child) => child,
            Err(error) => return Err(error),
        };
        if let Err(error) = session.consume(child.pid) {
            return Err(error);
        }
        let started_at = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let mut cancelled = false;
        loop {
            if capture_cancelled() {
                cancelled = true;
                break;
            }
            if started_at.elapsed() >= deadline {
                timed_out = true;
                break;
            }
            if exit_code(child.process).is_some() {
                let drain = Instant::now();
                while drain.elapsed() < Duration::from_millis(40) && started_at.elapsed() < deadline {
                    thread::sleep(Duration::from_millis(10));
                }
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let lost = session.logfile.events_lost;
        let stop_status = session.stop();
        let stopped = control_trace_stopped(stop_status);
        if !stopped {
            session.close_trace();
        }
        let consumer = session.worker.take().map(|worker| finish_consumer(worker, consumer_budget(timeout_ms)));
        session.close_trace();
        let collected = etw_rows().lock().unwrap_or_else(|poison| poison.into_inner()).take();
        let pid = child.pid;
        drop(child);
        drop(session);
        let mut consumer_error = None;
        match consumer {
            Some(Ok(status)) => {
                let rows_empty = collected.as_ref().map(|rows| rows.rows.is_empty()).unwrap_or(true);
                match consumer_status_note(status, rows_empty) {
                    Ok(note) => consumer_error = note,
                    Err(error) => return Err(error),
                }
            }
            Some(Err(error)) => consumer_error = Some(error),
            None => {}
        }
        let collected = collected.unwrap_or(EtwRows { pid, rows: Vec::new(), bounded: false, malformed: 0 });
        Ok(report_syscall_trace(&program, pid, stopped, cancelled, timed_out, lost, consumer_error, collected))
    }

    fn consumer_status_note(status: u32, rows_empty: bool) -> Result<Option<String>, String> {
        if status == 0 || status == 1223 {
            return Ok(None);
        }
        if rows_empty {
            return Err(format!("event tracing consumer failed: operating system error {status} ({})", error_text(status)));
        }
        Ok(Some(format!("event tracing consumer status {status} ({})", error_text(status))))
    }

    fn report_syscall_trace(
        program: &str,
        pid: u32,
        stopped: bool,
        cancelled: bool,
        timed_out: bool,
        lost: u32,
        consumer_error: Option<String>,
        collected: EtwRows,
    ) -> crate::Json {
        let mut reasons = Vec::new();
        if cancelled {
            reasons.push("cancelled");
        }
        if timed_out {
            reasons.push("capture deadline elapsed");
        }
        if !stopped {
            reasons.push("event tracing failed to stop");
        }
        if let Some(error) = &consumer_error {
            reasons.push(error.as_str());
        }
        if collected.bounded {
            reasons.push("syscall event budget reached");
        }
        if collected.malformed > 0 {
            reasons.push("a syscall payload did not match the documented enter or exit record");
        }
        if lost > 0 {
            reasons.push("the session reported lost events");
        }
        if collected.rows.is_empty() {
            reasons.push("no syscall events were observed for the process");
        }
        let coverage = if reasons.is_empty() { "syscall-events" } else { "partial" };
        let detail = format!(
            "Observed {} events delivered for pid {pid} of {program}. No rows were invented.",
            collected.rows.len()
        );
        let mut value = obj([
            ("mechanism", s("event-trace")),
            ("started", bool_json(true)),
            ("stopped", bool_json(stopped)),
            ("enable_flags", s("syscall")),
            ("pid", num(u64::from(pid))),
            ("events", arr(collected.rows)),
            ("coverage", s(coverage)),
            ("detail", s(detail)),
        ]);
        if coverage == "partial" {
            insert(&mut value, "partial_reason", s(reasons.join("; ")));
        }
        value
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    pub fn launch(exe: &Path, args: &[String], cwd: &Path, env: &BTreeMap<String, String>, terminal: &Terminal, run_id: &str, limits: &Limits) -> Result<Child, String> {
        unsafe {
            let master = posix_openpt(2);
            if master < 0 {
                return Err("posix_openpt failed".into());
            }
            if grantpt(master) != 0 || unlockpt(master) != 0 {
                libc_close(master);
                return Err("pseudoterminal setup failed".into());
            }
            let slave_ptr = ptsname(master);
            if slave_ptr.is_null() {
                libc_close(master);
                return Err("ptsname failed".into());
            }
            let slave_name = std::ffi::CStr::from_ptr(slave_ptr).to_owned();
            let winsize = match unix_winsize(terminal.columns, terminal.rows) {
                Ok(size) => size,
                Err(error) => {
                    libc_close(master);
                    return Err(error);
                }
            };
            let prepared = match prepare_exec(exe, args, cwd, env, run_id) {
                Ok(prepared) => prepared,
                Err(error) => {
                    libc_close(master);
                    return Err(error);
                }
            };
            let mut report = [0i32; 2];
            if pipe(report.as_mut_ptr()) != 0 {
                libc_close(master);
                return Err("pseudoterminal setup pipe failed".into());
            }
            if fcntl(report[0], 2, 1) < 0 || fcntl(report[1], 2, 1) < 0 {
                libc_close(report[0]);
                libc_close(report[1]);
                libc_close(master);
                return Err("pseudoterminal setup pipe failed".into());
            }
            let pid = fork();
            if pid < 0 {
                libc_close(report[0]);
                libc_close(report[1]);
                libc_close(master);
                return Err("fork failed".into());
            }
            if pid == 0 {
                libc_close(master);
                libc_close(report[0]);
                let slave = open(slave_name.as_ptr(), 2);
                let code = child_configure(slave, &winsize, prepared.cwd.as_ptr());
                if slave > 2 {
                    libc_close(slave);
                }
                if code != 0 {
                    child_fail(report[1], code);
                }
                execve(prepared.path.as_ptr(), prepared.argv.as_ptr(), prepared.envp.as_ptr());
                child_fail(report[1], 7);
            }
            libc_close(report[1]);
            let setup = read_setup_byte(report[0]);
            libc_close(report[0]);
            let setup = match setup {
                Ok(value) => value,
                Err(error) => {
                    abandon_child(pid);
                    libc_close(master);
                    return Err(error);
                }
            };
            if let Some(code) = setup {
                abandon_child(pid);
                libc_close(master);
                return Err(pty_setup_error(code));
            }
            let created = proc_start(pid as u32).unwrap_or(0);
            let reader = dup(master);
            if reader < 0 {
                abandon_child(pid);
                libc_close(master);
                return Err("pseudoterminal duplication failed".into());
            }
            if let Err(error) = set_nonblock(master) {
                libc_close(reader);
                abandon_child(pid);
                libc_close(master);
                return Err(error);
            }
            let limit = resident_output(limits);
            let fault = Arc::new(Mutex::new(None));
            let fault_for_reader = Arc::clone(&fault);
            let (tx, rx) = mpsc::sync_channel(OUTPUT_QUEUE_CHUNKS);
            thread::spawn(move || read_pty(reader, tx, limit, fault_for_reader));
            let master_write = master;
            let root = pid;
            let created_for_contain = created;
            let tree_gap = Arc::new(Mutex::new(None));
            let tree_gap_for_contain = Arc::clone(&tree_gap);
            Ok(Child {
                pid: pid as u32,
                created,
                process: ProcessHandle { raw: pid as isize, close: |_| {} },
                input: Some(Writer {
                    raw: master_write as isize,
                    write: write_master,
                    close: |fd| release_raw_fd(fd as i32, libc_close),
                }),
                output_rx: rx,
                release: None,
                contain: Some(Box::new(move || contain_unix(root, created_for_contain, &tree_gap_for_contain))),
                resize: Box::new(move |columns, rows| {
                    let winsize = unix_winsize(columns, rows)?;
                    pty_resize_status(ioctl_winsize(master_write, &winsize))
                }),
                stop_term: Box::new(move || signal_tree(root, 15)),
                stop_kill: Box::new(move || signal_tree(root, 9)),
                pty: true,
                note: None,
                reader_fault: fault,
                job_assigned: true,
                tree_gap,
            })
        }
    }

    pub fn exit_code(pid: u32) -> Option<u32> {
        let mut status = 0i32;
        let got = unsafe { waitpid(pid as i32, &mut status, 1) };
        if got == pid as i32 {
            if status & 0x7f == 0 { Some((status >> 8) as u32) } else { Some(128 + (status & 0x7f) as u32) }
        } else {
            None
        }
    }

    pub fn same_identity(pid: u32, created: u64) -> bool {
        proc_start(pid) == Some(created) && created != 0
    }

    fn proc_start(pid: u32) -> Option<u64> {
        let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let end = text.rfind(')')?;
        let rest = text[end + 2..].split_whitespace().nth(19)?;
        rest.parse().ok()
    }

    pub fn descendant_pids(root: u32) -> Vec<u32> {
        let mut edges = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.chars().all(|c| c.is_ascii_digit()) { continue; }
                let Ok(text) = fs::read_to_string(entry.path().join("stat")) else { continue; };
                if let Some((pid, parent)) = parse_proc_stat(&text) {
                    edges.push((pid, parent));
                }
            }
        }
        tree_postorder(&edges, root)
    }

    pub fn descendant_count(root: u32) -> u64 {
        descendant_pids(root).len() as u64
    }

    fn parse_proc_stat(text: &str) -> Option<(u32, u32)> {
        let end = text.rfind(')')?;
        let pid: u32 = text[..text.find('(')?].trim().parse().ok()?;
        let mut fields = text[end + 1..].split_whitespace();
        let _state = fields.next()?;
        let parent = fields.next()?.parse().ok()?;
        Some((pid, parent))
    }

    fn signal_tree(root: i32, sig: i32) -> Result<(), String> {
        let order = descendant_pids(root as u32);
        let mut root_rc = 0;
        let mut root_err = 0i32;
        for pid in order {
            let rc = unsafe { kill(pid as i32, sig) };
            if pid == root as u32 {
                root_rc = rc;
                root_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            }
        }
        unsafe { kill(-root, sig); }
        if root_rc != 0 && root_err != 3 {
            return Err(format!("signal {sig} delivery failed"));
        }
        Ok(())
    }

    fn contain_unix(root: i32, created: u64, tree_gap: &Mutex<Option<String>>) {
        match proc_start(root as u32) {
            Some(start) if start == created => { let _ = signal_tree(root, 9); }
            Some(_) => {}
            None => {
                unsafe { kill(-root, 9); }
                let mut guard = tree_gap.lock().unwrap_or_else(|poison| poison.into_inner());
                *guard = Some("descendants outside the original group cannot be confirmed gone".into());
            }
        }
    }

    extern "C" {
        fn posix_openpt(flags: i32) -> i32;
        fn grantpt(fd: i32) -> i32;
        fn unlockpt(fd: i32) -> i32;
        fn ptsname(fd: i32) -> *mut std::ffi::c_char;
        fn fork() -> i32;
        fn setsid() -> i32;
        fn open(path: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn close(fd: i32) -> i32;
        fn dup(fd: i32) -> i32;
        fn dup2(old: i32, new: i32) -> i32;
        fn execve(path: *const std::ffi::c_char, argv: *const *const std::ffi::c_char, envp: *const *const std::ffi::c_char) -> i32;
        fn chdir(path: *const std::ffi::c_char) -> i32;
        fn pipe(fds: *mut i32) -> i32;
        fn read(fd: i32, buf: *mut std::ffi::c_void, len: usize) -> isize;
        fn write(fd: i32, buf: *const std::ffi::c_void, len: usize) -> isize;
        fn kill(pid: i32, sig: i32) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn _exit(code: i32) -> !;
        fn ioctl(fd: i32, req: u64, ...) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    }
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    fn libc_close(fd: i32) { unsafe { close(fd); } }
    fn ioctl_tiocsctty(fd: i32) -> i32 { unsafe { ioctl(fd, 0x540E, 0) } }
    fn ioctl_winsize(fd: i32, size: &[u16; 4]) -> i32 { unsafe { ioctl(fd, 0x5414, size.as_ptr()) } }
    fn set_nonblock(fd: i32) -> Result<(), String> {
        let flags = unsafe { fcntl(fd, 3, 0) };
        if flags < 0 {
            return Err("pseudoterminal could not be made nonblocking".into());
        }
        let rc = unsafe { fcntl(fd, 4, flags | 0x800) };
        if rc < 0 {
            Err("pseudoterminal could not be made nonblocking".into())
        } else {
            Ok(())
        }
    }
    fn child_configure(slave: i32, winsize: &[u16; 4], cwd: *const std::ffi::c_char) -> u8 {
        if slave < 0 {
            return pty_setup_code(-1, 0, 0, 0, 0, 0);
        }
        let session = unsafe { setsid() };
        if session < 0 {
            return pty_setup_code(0, -1, 0, 0, 0, 0);
        }
        let ctty = ioctl_tiocsctty(slave);
        if ctty < 0 {
            return pty_setup_code(0, 0, -1, 0, 0, 0);
        }
        let duplicated = unsafe { dup2(slave, 0) >= 0 && dup2(slave, 1) >= 0 && dup2(slave, 2) >= 0 };
        if !duplicated {
            return pty_setup_code(0, 0, 0, -1, 0, 0);
        }
        if unsafe { chdir(cwd) } < 0 {
            return pty_setup_code(0, 0, 0, 0, -1, 0);
        }
        let sized = ioctl_winsize(0, winsize);
        pty_setup_code(0, 0, 0, 0, 0, sized)
    }
    fn child_fail(fd: i32, code: u8) -> ! {
        let byte = [code];
        unsafe {
            let _ = write(fd, byte.as_ptr().cast(), 1);
            _exit(127);
        }
    }
    fn abandon_child(pid: i32) {
        unsafe {
            kill(pid, 9);
            let mut status = 0i32;
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(200) {
                let got = waitpid(pid, &mut status, 1);
                if got == pid || got < 0 {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    fn read_setup_byte(fd: i32) -> Result<Option<u8>, String> {
        let start = Instant::now();
        let mut buf = [0u8; 1];
        while start.elapsed() < Duration::from_secs(2) {
            let mut slot = PollFd { fd, events: 1, revents: 0 };
            let ready = unsafe { poll(&mut slot, 1, 50) };
            if ready < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if classify_read(-1, err) == ReadKind::Retry {
                    continue;
                }
                return Err("pseudoterminal setup status failed".into());
            }
            if ready == 0 {
                continue;
            }
            let n = unsafe { read(fd, buf.as_mut_ptr().cast(), 1) };
            match classify_read(n, std::io::Error::last_os_error().raw_os_error().unwrap_or(0)) {
                ReadKind::Data => return Ok(Some(buf[0])),
                ReadKind::Eof => return Ok(None),
                ReadKind::Retry => continue,
                ReadKind::Failed => return Err("pseudoterminal setup status failed".into()),
            }
        }
        Err("pseudoterminal setup did not finish".into())
    }
    fn read_pty(reader: i32, tx: mpsc::SyncSender<OutChunk>, limit: u64, fault: Arc<Mutex<Option<String>>>) {
        let _guard = CloseGuard(Some(move || libc_close(reader)));
        let mut buf = [0u8; 4096];
        let mut sent = 0u64;
        loop {
            let mut slot = PollFd { fd: reader, events: 1, revents: 0 };
            let ready = unsafe { poll(&mut slot, 1, 50) };
            if ready < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if classify_read(-1, err) == ReadKind::Retry {
                    continue;
                }
                note_fault(&fault, "pseudoterminal read failed");
                break;
            }
            if ready == 0 {
                continue;
            }
            let got = unsafe { read(reader, buf.as_mut_ptr().cast(), buf.len()) };
            match classify_read(got, std::io::Error::last_os_error().raw_os_error().unwrap_or(0)) {
                ReadKind::Retry => continue,
                ReadKind::Eof => break,
                ReadKind::Failed => {
                    note_fault(&fault, "pseudoterminal read failed");
                    break;
                }
                ReadKind::Data => {
                    let n = got as usize;
                    let (chunk, cut) = accept_output(&buf[..n], &mut sent, limit);
                    if cut || chunk.is_empty() {
                        let _ = tx.send(OutChunk { bytes: chunk, truncated: cut, observed_bytes: n as u64, observed_at: Instant::now() });
                        break;
                    }
                    if tx.send(OutChunk { bytes: chunk, truncated: false, observed_bytes: n as u64, observed_at: Instant::now() }).is_err() {
                        break;
                    }
                }
            }
        }
    }
    fn unix_winsize(columns: u64, rows: u64) -> Result<[u16; 4], String> {
        if columns > u16::MAX as u64 || rows > u16::MAX as u64 {
            return Err(format!("terminal dimension {columns}x{rows} is not clamped; it does not fit a terminal coordinate"));
        }
        Ok([rows as u16, columns as u16, 0, 0])
    }
    fn write_master(fd: isize, data: &[u8], budget: Duration) -> Result<(), String> {
        let fd = fd as i32;
        let started = Instant::now();
        let mut off = 0usize;
        while off < data.len() {
            if hook_cancelled() {
                return Err("input write cancelled".into());
            }
            if started.elapsed() >= budget {
                return Err("input write exceeded the capture deadline".into());
            }
            let left = budget.saturating_sub(started.elapsed());
            let mut slot = PollFd { fd, events: 4, revents: 0 };
            let wait = left.as_millis().min(20) as i32;
            let ready = unsafe { poll(&mut slot, 1, wait) };
            if ready < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if classify_read(-1, err) == ReadKind::Retry {
                    continue;
                }
                return Err("pseudoterminal poll failed".into());
            }
            if ready == 0 {
                continue;
            }
            let n = unsafe { write(fd, data[off..].as_ptr().cast(), data.len() - off) };
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if classify_read(n, err) == ReadKind::Retry {
                    continue;
                }
                return Err("pseudoterminal write failed".into());
            }
            if n == 0 {
                return Err("pseudoterminal write made no progress".into());
            }
            off += n as usize;
        }
        Ok(())
    }
}

fn ptrace_run(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_ptrace::collect(executable, arguments, timeout_ms)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (executable, arguments, timeout_ms);
        Err("ptrace is unsupported on this operating system; it is available on Linux and Android.".into())
    }
}

fn ftrace_run(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    #[cfg(target_os = "linux")]
    {
        linux_ftrace::collect(executable, arguments, timeout_ms)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (executable, arguments, timeout_ms);
        Err("ftrace is unsupported on this operating system; tracefs syscall events are available on Linux.".into())
    }
}

fn etw_run(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
    #[cfg(windows)]
    {
        win::trace(executable, arguments, timeout_ms)
    }
    #[cfg(not(windows))]
    {
        let _ = (executable, arguments, timeout_ms);
        Err("event tracing is unsupported on this operating system; it is available on Windows.".into())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_ptrace {
    use super::*;
    const PTRACE_TRACEME: i32 = 0;
    const PTRACE_SYSCALL: i32 = 24;
    const PTRACE_SETOPTIONS: i32 = 0x4200;
    const PTRACE_GETREGSET: i32 = 0x4204;
    const PTRACE_O_TRACESYSGOOD: usize = 1;

    pub fn collect(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
        let prepared = prepare_argv(executable, arguments)?;
        let pid = unsafe { fork() };
        if pid < 0 {
            return Err("ptrace fork failed".into());
        }
        if pid == 0 {
            unsafe {
                if ptrace(PTRACE_TRACEME, 0, std::ptr::null_mut(), std::ptr::null_mut()) < 0 {
                    _exit(PTRACE_DENIED_EXIT as i32);
                }
                execv(prepared.path.as_ptr(), prepared.argv.as_ptr());
                _exit(127);
            }
        }
        let mut reap = Reap { pid, reaped: false };
        let start = Instant::now();
        let mut events = Vec::new();
        let mut attached = false;
        let mut exit_code = None;
        let mut term_signal = None;
        let mut core_dump = false;
        let mut timed_out = false;
        let mut cancelled = false;
        let mut bounded = false;
        loop {
            let deadline_hit = start.elapsed() >= Duration::from_millis(timeout_ms);
            let cancel_hit = capture_cancelled();
            if deadline_hit || cancel_hit {
                timed_out = deadline_hit;
                cancelled = cancel_hit;
                if child_may_be_signaled(reap.reaped) {
                    unsafe { kill(pid, 9); }
                }
                break;
            }
            let mut status = 0i32;
            let got = unsafe { waitpid(pid, &mut status, PTRACE_WAIT_OPTIONS) };
            if got == 0 {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            if got < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == 4 {
                    continue;
                }
                if err == 10 {
                    reap.reaped = true;
                }
                return Err("ptrace wait failed".into());
            }
            match trace_step(status, attached) {
                TraceStep::Finished { exit_code: code, signal, core_dump: dumped } => {
                    reap.reaped = true;
                    exit_code = Some(code);
                    term_signal = signal;
                    core_dump = dumped;
                    break;
                }
                TraceStep::Syscall => {
                    if !attached {
                        commit_restart(unsafe { ptrace(PTRACE_SETOPTIONS, pid, std::ptr::null_mut(), PTRACE_O_TRACESYSGOOD as *mut core::ffi::c_void) }).map_err(|error| {
                            unsafe { kill(pid, 9); }
                            error
                        })?;
                        attached = true;
                    }
                    let mut regs = [0u64; 32];
                    let mut iov = IoVec { base: regs.as_mut_ptr() as *mut u8, len: std::mem::size_of_val(&regs) };
                    commit_register_read(unsafe { ptrace(PTRACE_GETREGSET, pid, 1 as *mut core::ffi::c_void, &mut iov as *mut IoVec as *mut core::ffi::c_void) }).map_err(|error| {
                        unsafe { kill(pid, 9); }
                        error
                    })?;
                    let number = if cfg!(target_arch = "x86_64") { regs[15] } else if cfg!(target_arch = "aarch64") { regs[8] } else { 0 };
                    events.push(obj([("syscall", num(number)), ("stop", num(events.len() as u64))]));
                    if events.len() > 400 {
                        bounded = true;
                        if child_may_be_signaled(reap.reaped) {
                            unsafe { kill(pid, 9); }
                        }
                        break;
                    }
                    commit_restart(unsafe { ptrace(PTRACE_SYSCALL, pid, std::ptr::null_mut(), std::ptr::null_mut()) }).map_err(|error| {
                        unsafe { kill(pid, 9); }
                        error
                    })?;
                }
                TraceStep::Restart { deliver } => {
                    if !attached {
                        commit_restart(unsafe { ptrace(PTRACE_SETOPTIONS, pid, std::ptr::null_mut(), PTRACE_O_TRACESYSGOOD as *mut core::ffi::c_void) }).map_err(|_| {
                            unsafe { kill(pid, 9); }
                            String::from("ptrace options failed; the trace was not attached")
                        })?;
                        attached = true;
                    }
                    commit_restart(unsafe { ptrace(PTRACE_SYSCALL, pid, std::ptr::null_mut(), deliver as *mut core::ffi::c_void) })?;
                }
            }
        }
        finish_ptrace_trace(pid as u64, events, attached, timed_out, cancelled, bounded, exit_code, term_signal, core_dump)
    }

    struct Reap { pid: i32, reaped: bool }
    impl Drop for Reap {
        fn drop(&mut self) {
            if !child_may_be_signaled(self.reaped) {
                return;
            }
            unsafe { kill(self.pid, 9); }
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(200) {
                let mut status = 0i32;
                let got = unsafe { waitpid(self.pid, &mut status, PTRACE_WAIT_OPTIONS) };
                if got == self.pid || got < 0 { return; }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    #[repr(C)]
    struct IoVec { base: *mut u8, len: usize }
    extern "C" {
        fn fork() -> i32;
        fn execv(path: *const std::ffi::c_char, argv: *const *const std::ffi::c_char) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn ptrace(req: i32, pid: i32, addr: *mut core::ffi::c_void, data: *mut core::ffi::c_void) -> isize;
        fn kill(pid: i32, sig: i32) -> i32;
        fn _exit(code: i32) -> !;
    }
}

#[cfg(target_os = "linux")]
mod linux_ftrace {
    use super::*;
    struct RemoveTraceInstance(PathBuf);
    impl Drop for RemoveTraceInstance {
        fn drop(&mut self) {
            let _ = fs::write(self.0.join("tracing_on"), b"0");
            let _ = fs::write(self.0.join("events").join("raw_syscalls").join("sys_enter").join("enable"), b"0");
            let _ = fs::remove_dir(&self.0);
        }
    }

    pub fn collect(executable: &str, arguments: &[String], timeout_ms: u64) -> Result<crate::Json, String> {
        let mount = if Path::new("/sys/kernel/tracing").exists() {
            PathBuf::from("/sys/kernel/tracing")
        } else if Path::new("/sys/kernel/debug/tracing").exists() {
            PathBuf::from("/sys/kernel/debug/tracing")
        } else {
            return Err("ftrace is unavailable: tracefs is not mounted".into());
        };
        let instance = private_instance_dir(&mount, &format!("rea-{}", fresh_id()))?;
        fs::create_dir(&instance).map_err(|error| format!("ftrace could not create a private instance: {error}"))?;
        let instance = RemoveTraceInstance(instance);
        let prepared = prepare_argv(executable, arguments)?;
        let mut pipes = [0i32; 2];
        let pid = unsafe {
            if pipe(pipes.as_mut_ptr()) != 0 {
                return Err("ftrace pipe failed".into());
            }
            let pid = fork();
            if pid < 0 {
                close(pipes[0]);
                close(pipes[1]);
                return Err("ftrace fork failed".into());
            }
            if pid == 0 {
                close(pipes[1]);
                let mut byte = [0u8; 1];
                let n = read(pipes[0], byte.as_mut_ptr().cast(), 1);
                close(pipes[0]);
                if n != 1 || byte[0] != 1 {
                    _exit(127);
                }
                execv(prepared.path.as_ptr(), prepared.argv.as_ptr());
                _exit(127);
            }
            close(pipes[0]);
            pid
        };
        let mut release = Some(pipes[1]);
        let reaped = std::cell::Cell::new(false);
        let result = capture_tracefs(&instance.0, pid as u32, timeout_ms, || {
            if let Some(fd) = release.take() {
                let byte = [1u8];
                unsafe {
                    let _ = write(fd, byte.as_ptr().cast(), 1);
                    close(fd);
                }
            }
            let stop = wait_child(pid, timeout_ms)?;
            reaped.set(stop.finished);
            Ok(stop)
        });
        if let Some(fd) = release.take() {
            unsafe { close(fd); }
        }
        if child_may_be_signaled(reaped.get()) {
            unsafe {
                kill(pid, 9);
                let mut status = 0i32;
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(200) {
                    let got = waitpid(pid, &mut status, PTRACE_WAIT_OPTIONS);
                    if got == pid || got < 0 { break; }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        result
    }

    fn wait_child(pid: i32, timeout_ms: u64) -> Result<TraceStop, String> {
        let start = Instant::now();
        loop {
            let timed_out = start.elapsed() >= Duration::from_millis(timeout_ms);
            let cancelled = capture_cancelled();
            if timed_out || cancelled {
                return Ok(TraceStop { finished: false, timed_out, cancelled });
            }
            let mut status = 0i32;
            let got = unsafe { waitpid(pid, &mut status, PTRACE_WAIT_OPTIONS) };
            if got == pid {
                return Ok(TraceStop::finished());
            }
            if got < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == 4 {
                    continue;
                }
                if err == 10 {
                    return Ok(TraceStop::finished());
                }
                return Err("ftrace wait failed".into());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn fork() -> i32;
        fn read(fd: i32, buf: *mut std::ffi::c_void, len: usize) -> isize;
        fn write(fd: i32, buf: *const std::ffi::c_void, len: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn execv(path: *const std::ffi::c_char, argv: *const *const std::ffi::c_char) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn _exit(code: i32) -> !;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestScope {
    Full,
    Prefix,
    Unavailable,
    None,
}

#[derive(Clone)]
struct Snap {
    path: String,
    kind: String,
    size: u64,
    mode: u32,
    digest: String,
    modified: u64,
    scope: DigestScope,
    symlink_target: Option<String>,
    symlink_target_hex: Option<String>,
}

struct Observed {
    snaps: Vec<Snap>,
    limit_note: Option<String>,
}

fn snapshot(paths: &[String], limits: &Limits) -> Result<Observed, String> {
    let mut out = Vec::new();
    let mut truncated = false;
    let files = resident_files(limits);
    for path in paths {
        walk(Path::new(path), 0, limits, &mut out, &mut truncated)?;
        if out.len() as u64 > files {
            return Err(format!("filesystem observation exceeded {files} files"));
        }
    }
    let limit_note = if truncated {
        Some("filesystem observation stopped at the depth budget".into())
    } else {
        None
    };
    Ok(Observed { snaps: out, limit_note })
}

fn modified_nanos(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|stamp| stamp.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn blank_snap(path: String, kind: &str, size: u64, mode: u32, modified: u64, scope: DigestScope, symlink_target: Option<(String, String)>) -> Snap {
    let (symlink_target, symlink_target_hex) = symlink_target.map_or((None, None), |(text, hex)| (Some(text), Some(hex)));
    Snap { path, kind: kind.into(), size, mode, digest: String::new(), modified, scope, symlink_target, symlink_target_hex }
}

fn file_mode(meta: &fs::Metadata, _directory: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    }
    #[cfg(windows)]
    {
        if meta.permissions().readonly() { if _directory { 0o555 } else { 0o444 } }
        else if _directory { 0o777 } else { 0o666 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        if _directory { 0o755 } else { 0o644 }
    }
}

fn symlink_target(path: &Path) -> Option<(String, String)> {
    let target = fs::read_link(path).ok()?;
    let text = target.to_string_lossy().into_owned();
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        target.as_os_str().as_bytes().to_vec()
    };
    #[cfg(windows)]
    let bytes = {
        use std::os::windows::ffi::OsStrExt;
        target.as_os_str().encode_wide().flat_map(u16::to_le_bytes).collect::<Vec<_>>()
    };
    #[cfg(not(any(unix, windows)))]
    let bytes = text.as_bytes().to_vec();
    Some((text, hex(&bytes)))
}

fn special_file_kind(meta: &fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let kind = meta.file_type();
        if kind.is_fifo() {
            "fifo"
        } else if kind.is_socket() {
            "socket"
        } else if kind.is_block_device() {
            "block"
        } else if kind.is_char_device() {
            "character"
        } else {
            "special"
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        "special"
    }
}

fn walk(path: &Path, depth: u64, limits: &Limits, out: &mut Vec<Snap>, truncated: &mut bool) -> Result<(), String> {
    if out.len() as u64 > resident_files(limits) {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) => {
            if metadata_observation(error.kind()).is_ok() {
                out.push(blank_snap(path.display().to_string(), "missing", 0, 0, 0, DigestScope::None, None));
                return Ok(());
            }
            return Err(format!("filesystem observation failed for {}: {error}", path.display()));
        }
    };
    let modified = modified_nanos(&meta);
    if meta.file_type().is_symlink() {
        out.push(blank_snap(path.display().to_string(), "symlink", meta.len(), file_mode(&meta, false), modified, DigestScope::None, symlink_target(path)));
        return Ok(());
    }
    if meta.is_dir() {
        out.push(blank_snap(path.display().to_string(), "dir", 0, file_mode(&meta, true), modified, DigestScope::None, None));
        if depth < resident_depth(limits) {
            read_directory(path, depth, limits, out, truncated)?;
        } else if directory_has_child(path)? {
            *truncated = true;
        }
        return Ok(());
    }
    if !meta.file_type().is_file() {
        out.push(blank_snap(path.display().to_string(), special_file_kind(&meta), meta.len(), file_mode(&meta, false), modified, DigestScope::None, None));
        return Ok(());
    }
    let size = meta.len();
    let file_cap = resident_file_bytes(limits);
    let hashed = digest_file(path, file_cap);
    out.push(Snap {
        path: path.display().to_string(),
        kind: "file".into(),
        size,
        mode: file_mode(&meta, false),
        digest: hashed.hash,
        modified,
        scope: hashed.scope,
        symlink_target: None,
        symlink_target_hex: None,
    });
    Ok(())
}

fn directory_has_child(path: &Path) -> Result<bool, String> {
    let mut entries = fs::read_dir(path).map_err(|error| format!("filesystem observation could not read {}: {error}", path.display()))?;
    match entries.next() {
        None => Ok(false),
        Some(Ok(_)) => Ok(true),
        Some(Err(error)) => Err(format!("filesystem observation could not read an entry of {}: {error}", path.display())),
    }
}

fn read_directory(path: &Path, depth: u64, limits: &Limits, out: &mut Vec<Snap>, truncated: &mut bool) -> Result<(), String> {
    let entries = fs::read_dir(path).map_err(|error| format!("filesystem observation could not read {}: {error}", path.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("filesystem observation could not read an entry of {}: {error}", path.display()))?;
        walk(&entry.path(), depth + 1, limits, out, truncated)?;
        if out.len() as u64 > resident_files(limits) {
            return Ok(());
        }
    }
    Ok(())
}

fn digest_scope_name(scope: DigestScope) -> &'static str {
    match scope {
        DigestScope::Full => "full",
        DigestScope::Prefix => "prefix",
        DigestScope::Unavailable => "unavailable",
        DigestScope::None => "none",
    }
}

fn file_change(name: &str, change: &str, now: &Snap) -> crate::Json {
    let sha = if now.scope == DigestScope::Full { now.digest.as_str() } else { "" };
    obj([
        ("path", s(name)),
        ("change", s(change)),
        ("kind", s(&now.kind)),
        ("size", num(now.size)),
        ("sha256", s(sha)),
        ("modified_ns", num(now.modified)),
        ("digest_scope", s(digest_scope_name(now.scope))),
    ])
}

fn snap_content_changed(was: &Snap, now: &Snap) -> bool {
    if was.kind != now.kind || was.size != now.size || was.modified != now.modified {
        return true;
    }
    match (was.scope, now.scope) {
        (DigestScope::Full, DigestScope::Full) | (DigestScope::Prefix, DigestScope::Prefix) => was.digest != now.digest,
        (DigestScope::None, DigestScope::None) | (DigestScope::Unavailable, DigestScope::Unavailable) => false,
        _ => true,
    }
}

fn diff_snapshots(before: &[Snap], after: &[Snap]) -> Vec<crate::Json> {
    let left: BTreeMap<_, _> = before.iter().map(|s| (s.path.clone(), s)).collect();
    let right: BTreeMap<_, _> = after.iter().map(|s| (s.path.clone(), s)).collect();
    let mut names = BTreeSet::new();
    names.extend(left.keys().cloned());
    names.extend(right.keys().cloned());
    let mut changes = Vec::new();
    for name in names {
        match (left.get(&name), right.get(&name)) {
            (None, Some(now)) => changes.push(file_change(&name, "added", now)),
            (Some(_), None) => changes.push(obj([("path", s(&name)), ("change", s("removed"))])),
            (Some(was), Some(now)) if snap_content_changed(was, now) => changes.push(file_change(&name, "modified", now)),
            _ => {}
        }
    }
    changes
}

fn digest_gap(snaps: &[Snap]) -> Option<String> {
    let mut prefix = false;
    let mut unread = false;
    for snap in snaps {
        match snap.scope {
            DigestScope::Prefix => prefix = true,
            DigestScope::Unavailable => unread = true,
            _ => {}
        }
    }
    match (prefix, unread) {
        (false, false) => None,
        (true, false) => Some("filesystem observation hashed only a prefix because a file exceeded the byte cap".into()),
        (false, true) => Some("filesystem observation could not read a file digest".into()),
        (true, true) => Some("filesystem observation hashed only a prefix because a file exceeded the byte cap; filesystem observation could not read a file digest".into()),
    }
}

fn filesystem_report(before: &[Snap], after: Result<Vec<Snap>, String>) -> (Vec<crate::Json>, Option<String>) {
    match after {
        Ok(after) => {
            let changes = diff_snapshots(before, &after);
            let mut notes = Vec::new();
            if let Some(gap) = digest_gap(before) { notes.push(gap); }
            if let Some(gap) = digest_gap(&after) {
                if !notes.iter().any(|note| note == &gap) { notes.push(gap); }
            }
            let reason = if notes.is_empty() { None } else { Some(notes.join("; ")) };
            (changes, reason)
        }
        Err(error) => (Vec::new(), Some(error)),
    }
}

fn join_observation(before: Option<String>, after: Option<String>, gap: Option<String>) -> Option<String> {
    let mut notes = Vec::new();
    if let Some(note) = before { notes.push(note); }
    if let Some(note) = after {
        if !notes.iter().any(|item| item == &note) { notes.push(note); }
    }
    if let Some(note) = gap {
        if !notes.iter().any(|item| item == &note) { notes.push(note); }
    }
    if notes.is_empty() { None } else { Some(notes.join("; ")) }
}

fn filesystem_json(observed: bool, changes: Vec<crate::Json>, error: Option<String>) -> crate::Json {
    let mut value = obj([
        ("observed", bool_json(observed)),
        ("changes", arr(changes)),
    ]);
    if let Some(error) = error {
        insert(&mut value, "error", s(error));
    }
    value
}

fn tree_postorder(edges: &[(u32, u32)], root: u32) -> Vec<u32> {
    let mut kids: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &(pid, parent) in edges {
        if pid != parent {
            kids.entry(parent).or_default().push(pid);
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack = vec![(root, false)];
    while let Some((pid, ready)) = stack.pop() {
        if ready {
            out.push(pid);
            continue;
        }
        if !seen.insert(pid) {
            continue;
        }
        stack.push((pid, true));
        if let Some(list) = kids.get(&pid) {
            for child in list.iter().rev() {
                stack.push((*child, false));
            }
        }
    }
    out
}

fn child_may_be_signaled(reaped: bool) -> bool {
    !reaped
}

fn accept_output(chunk: &[u8], sent: &mut u64, limit: u64) -> (Vec<u8>, bool) {
    if chunk.is_empty() {
        return (Vec::new(), false);
    }
    if *sent >= limit {
        return (Vec::new(), true);
    }
    let room = ((limit - *sent) as usize).min(chunk.len());
    let kept_len = room;
    let kept = chunk[..kept_len].to_vec();
    *sent = sent.saturating_add(kept_len as u64);
    (kept, kept_len < chunk.len())
}

fn resident_output(limits: &Limits) -> u64 { limits.output_bytes.min(MAX_OUTPUT_BYTES) }
fn resident_files(limits: &Limits) -> u64 { limits.files.min(MAX_FILES) }
fn resident_file_bytes(limits: &Limits) -> u64 { limits.file_bytes.min(MAX_FILE_BYTES) }
fn resident_processes(limits: &Limits) -> u64 { limits.processes.min(MAX_PROCESSES) }
fn resident_depth(limits: &Limits) -> u64 { limits.depth.min(MAX_FILESYSTEM_DEPTH) }

struct CloseGuard<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for CloseGuard<F> {
    fn drop(&mut self) {
        if let Some(close) = self.0.take() { close(); }
    }
}

fn release_raw_fd(fd: i32, close_fd: fn(i32)) {
    if fd >= 0 {
        close_fd(fd);
    }
}

#[cfg(windows)]
fn pseudoconsole_fallback_note(code: u32) -> String {
    let name = match code {
        0xC000_013A => "STATUS_CONTROL_C_EXIT",
        0xC000_0142 => "STATUS_DLL_INIT_FAILED",
        _ => "an unexpected status",
    };
    format!("The pseudoconsole was created, and the operating system terminated that process with {name} (0x{code:08X}) before it produced output. The capture continued on anonymous pipes.")
}

#[derive(Debug, PartialEq, Eq)]
enum WaitKind {
    Exited(u32),
    Signaled { signal: u32, core: bool },
    SyscallStop,
    SignalStop(u32),
    Continued,
    Other,
}

enum TraceStep {
    Finished { exit_code: u32, signal: Option<u32>, core_dump: bool },
    Syscall,
    Restart { deliver: usize },
}

fn classify_wait_status(status: i32) -> WaitKind {
    if status & 0x7f == 0 {
        return WaitKind::Exited(((status >> 8) & 0xff) as u32);
    }
    if status == 0xffff {
        return WaitKind::Continued;
    }
    if (status & 0xff) == 0x7f {
        let sig = ((status >> 8) & 0xff) as u32;
        if sig == 0x85 {
            return WaitKind::SyscallStop;
        }
        return WaitKind::SignalStop(sig);
    }
    // A signal termination stays a signal termination when the core-dump bit is set.
    if signaled_wait(status) {
        return WaitKind::Signaled { signal: (status & 0x7f) as u32, core: (status & 0x80) != 0 };
    }
    WaitKind::Other
}

fn signaled_wait(status: i32) -> bool {
    let low = (status & 0x7f) as u8;
    ((low as i8).wrapping_add(1) >> 1) > 0
}

fn trace_step(status: i32, attached: bool) -> TraceStep {
    match classify_wait_status(status) {
        WaitKind::Exited(code) => TraceStep::Finished { exit_code: code, signal: None, core_dump: false },
        WaitKind::Signaled { signal, core } => TraceStep::Finished {
            exit_code: 128 + signal,
            signal: Some(signal),
            core_dump: core,
        },
        WaitKind::SyscallStop => TraceStep::Syscall,
        other => TraceStep::Restart { deliver: restart_signal(&other, attached) },
    }
}

fn finish_ptrace_trace(
    pid: u64,
    events: Vec<crate::Json>,
    attached: bool,
    timed_out: bool,
    cancelled: bool,
    bounded: bool,
    exit_code: Option<u32>,
    signal: Option<u32>,
    core_dump: bool,
) -> Result<crate::Json, String> {
    let coverage = ptrace_coverage(attached, timed_out, cancelled, bounded, exit_code)?;
    let mut value = obj([
        ("mechanism", s("ptrace")),
        ("pid", num(pid)),
        ("events", arr(events)),
        ("coverage", s(coverage)),
    ]);
    if let Some(code) = exit_code {
        insert(&mut value, "exit_code", num(u64::from(code)));
    }
    if let Some(signal) = signal {
        insert(&mut value, "termination", s("signalled"));
        insert(&mut value, "signal", num(u64::from(signal)));
        insert(&mut value, "core_dump", bool_json(core_dump));
    }
    if let Some(reason) = ptrace_reason(coverage, cancelled, timed_out, bounded, exit_code) {
        insert(&mut value, "partial_reason", s(reason));
    }
    Ok(value)
}

fn commit_register_read(result: isize) -> Result<(), String> {
    if result < 0 { Err("ptrace register read failed".into()) } else { Ok(()) }
}

fn commit_restart(result: isize) -> Result<(), String> {
    if result < 0 { Err("ptrace restart failed".into()) } else { Ok(()) }
}

fn ptrace_coverage(attached: bool, timed_out: bool, cancelled: bool, bounded: bool, exit_code: Option<u32>) -> Result<&'static str, String> {
    if !attached {
        return Err("ptrace was denied or did not attach; syscall coverage was not observed".into());
    }
    if cancelled {
        return Ok("partial");
    }
    if timed_out {
        return Ok("timeout");
    }
    if bounded {
        return Ok("bounded");
    }
    if exit_code.is_none() {
        return Ok("partial");
    }
    Ok("syscall-stops")
}

fn ptrace_reason(coverage: &str, cancelled: bool, timed_out: bool, bounded: bool, exit_code: Option<u32>) -> Option<String> {
    if coverage == "syscall-stops" {
        return None;
    }
    let mut reasons = Vec::new();
    if cancelled {
        reasons.push("cancelled");
    }
    if timed_out {
        reasons.push("capture deadline elapsed");
    }
    if bounded {
        reasons.push("syscall event budget reached");
    }
    if exit_code.is_none() {
        reasons.push("the traced process did not report an exit code");
    }
    if reasons.is_empty() { None } else { Some(reasons.join("; ")) }
}

struct RestoreFile {
    path: PathBuf,
    bytes: Vec<u8>,
    pending: bool,
}
impl RestoreFile {
    fn new(path: PathBuf, bytes: Vec<u8>) -> Self {
        Self { path, bytes, pending: true }
    }
    fn restore(&mut self) -> Result<(), String> {
        if !self.pending {
            return Ok(());
        }
        self.pending = false;
        fs::write(&self.path, &self.bytes).map_err(|error| {
            format!("ftrace restore failed for {}: {error}; shared trace state may still be altered", self.path.display())
        })
    }
}
impl Drop for RestoreFile {
    fn drop(&mut self) {
        if self.pending {
            let _ = fs::write(&self.path, &self.bytes);
            self.pending = false;
        }
    }
}

fn restore_notes(enable: &mut RestoreFile, pids: &mut RestoreFile) -> Vec<String> {
    let mut notes = Vec::new();
    if let Err(error) = enable.restore() { notes.push(error); }
    if let Err(error) = pids.restore() { notes.push(error); }
    notes
}

fn tracefs_lock() -> &'static Mutex<()> {
    static SLOT: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(()))
}

fn is_global_tracefs(root: &Path) -> bool {
    let text = root.to_string_lossy().replace('\\', "/");
    let text = text.trim_end_matches('/');
    if text.contains("/instances/") {
        return false;
    }
    text == "/sys/kernel/tracing"
        || text == "/sys/kernel/debug/tracing"
        || text.ends_with("/sys/kernel/tracing")
        || text.ends_with("/sys/kernel/debug/tracing")
}

fn tracefs_instance_root(root: &Path) -> bool {
    !is_global_tracefs(root) && root.components().any(|component| component.as_os_str() == "instances")
}

fn private_instance_dir(mount: &Path, name: &str) -> Result<PathBuf, String> {
    let usable = !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if !usable {
        return Err("ftrace instance name is not usable".into());
    }
    let path = mount.join("instances").join(name);
    if !tracefs_instance_root(&path) {
        return Err("ftrace instance path is not a private instances directory".into());
    }
    Ok(path)
}

fn clear_trace_buffer(path: &Path) -> Result<(), String> {
    fs::write(path, b"\n").map_err(|error| format!("ftrace could not clear the private trace buffer: {error}"))
}

fn join_trace_error(error: String, notes: &[String]) -> String {
    if notes.is_empty() { error } else { format!("{error}; {}", notes.join("; ")) }
}

fn capture_tracefs(root: &Path, pid: u32, timeout_ms: u64, body: impl FnOnce() -> Result<TraceStop, String>) -> Result<crate::Json, String> {
    if !tracefs_instance_root(root) {
        return Err("ftrace refuses to clear or reconfigure a shared tracefs root; a private instances directory is required".into());
    }
    let _hold = tracefs_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    let enable = root.join("events/raw_syscalls/sys_enter/enable");
    if !enable.is_file() {
        return Err("ftrace is unavailable: raw_syscalls/sys_enter is not present".into());
    }
    let pids_path = root.join("set_event_pid");
    if !pids_path.is_file() {
        return Err("ftrace is unavailable: set_event_pid is not present".into());
    }
    let trace_path = root.join("trace");
    let previous_enable = read_capped(&enable, 64)?;
    let previous_pids = read_capped(&pids_path, MAX_FILE_BYTES)?;
    let mut restore_enable = RestoreFile::new(enable.clone(), previous_enable);
    let mut restore_pids = RestoreFile::new(pids_path.clone(), previous_pids);
    if let Err(error) = fs::write(&pids_path, format!("{pid}\n")) {
        let notes = restore_notes(&mut restore_enable, &mut restore_pids);
        return Err(join_trace_error(format!("ftrace pid filter failed: {error}"), &notes));
    }
    if let Err(error) = fs::write(&enable, b"1") {
        let notes = restore_notes(&mut restore_enable, &mut restore_pids);
        return Err(join_trace_error(format!("ftrace enable failed: {error}"), &notes));
    }
    if let Err(error) = clear_trace_buffer(&trace_path) {
        let notes = restore_notes(&mut restore_enable, &mut restore_pids);
        return Err(join_trace_error(error, &notes));
    }
    let ran = body();
    let trace = match read_capped(&trace_path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            let notes = restore_notes(&mut restore_enable, &mut restore_pids);
            return Err(join_trace_error(error, &notes));
        }
    };
    let mut notes = restore_notes(&mut restore_enable, &mut restore_pids);
    let stop = match ran {
        Ok(stop) => stop,
        Err(error) => return Err(join_trace_error(error, &notes)),
    };
    if stop.cancelled {
        notes.push("cancelled".into());
    }
    if stop.timed_out {
        notes.push("capture deadline elapsed".into());
    }
    let text = String::from_utf8_lossy(&trace);
    let lines: Vec<_> = ftrace_rows_for_pid(&text, pid).into_iter().map(s).collect();
    let restore_failed = notes.iter().any(|note| note.contains("restore failed"));
    if restore_failed {
        return Err(notes.join("; "));
    }
    if lines.is_empty() {
        let error = format!("ftrace ran but raw_syscalls produced no sys_enter rows for pid {pid}");
        return Err(join_trace_error(error, &notes));
    }
    if lines.len() == 50 {
        notes.push("syscall event budget reached".into());
    }
    let coverage = if notes.is_empty() { "raw_syscalls" } else { "partial" };
    let mut value = obj([
        ("mechanism", s("ftrace")),
        ("pid", num(u64::from(pid))),
        ("timeout_ms", num(timeout_ms)),
        ("events", arr(lines)),
        ("coverage", s(coverage)),
        ("filtered", bool_json(true)),
        ("buffer_cleared", bool_json(true)),
        ("global_buffer_preserved", bool_json(true)),
        ("trace_scope", s("private-instance")),
    ]);
    if !notes.is_empty() {
        insert(&mut value, "partial_reason", s(notes.join("; ")));
    }
    Ok(value)
}

fn ftrace_rows_for_pid(trace: &str, pid: u32) -> Vec<String> {
    let mut rows = Vec::new();
    for line in trace.lines() {
        if !line.contains("sys_enter") { continue; }
        if trace_line_pid(line) == Some(pid) {
            rows.push(line.to_string());
            if rows.len() == 50 { break; }
        }
    }
    rows
}

fn trace_line_pid(line: &str) -> Option<u32> {
    let bracket = line.find('[')?;
    let head = line[..bracket].trim_end();
    let task = head.split_whitespace().last()?;
    let digits = task.rsplit('-').next()?;
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        digits.parse().ok()
    } else {
        None
    }
}

fn read_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("read failed: {e}"))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while (out.len() as u64) < max_bytes {
        let room = (max_bytes as usize).saturating_sub(out.len()).min(buf.len());
        if room == 0 { break; }
        let n = file.read(&mut buf[..room]).map_err(|e| format!("read failed: {e}"))?;
        if n == 0 { break; }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

struct FileDigest {
    hash: String,
    scope: DigestScope,
}

fn digest_file(path: &Path, max_bytes: u64) -> FileDigest {
    let unavailable = FileDigest { hash: String::new(), scope: DigestScope::Unavailable };
    if max_bytes == 0 {
        return unavailable;
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return unavailable,
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut read_total = 0u64;
    loop {
        if read_total >= max_bytes {
            let mut extra = [0u8; 1];
            return match file.read(&mut extra) {
                Ok(0) => FileDigest { hash: hex(&hasher.finish()), scope: DigestScope::Full },
                Ok(_) => FileDigest { hash: hex(&hasher.finish()), scope: DigestScope::Prefix },
                Err(_) => unavailable,
            };
        }
        let room = ((max_bytes - read_total) as usize).min(buf.len());
        if room == 0 {
            break;
        }
        match file.read(&mut buf[..room]) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                read_total = read_total.saturating_add(n as u64);
            }
            Err(_) => return unavailable,
        }
    }
    FileDigest { hash: hex(&hasher.finish()), scope: DigestScope::Full }
}

fn resolve_executable(name: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(name);
    if path.is_absolute() || name.contains('/') || name.contains('\\') {
        return if path.is_file() { Ok(path) } else { Err(format!("executable not found: {name}")) };
    }
    let paths = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(windows)]
    let extensions: Vec<String> = std::env::var("PATHEXT").unwrap_or(".COM;.EXE;.BAT;.CMD".into()).split(';').map(|e| e.to_string()).collect();
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        #[cfg(windows)]
        if !name.contains('.') {
            for ext in &extensions {
                let with = dir.join(format!("{name}{ext}"));
                if with.is_file() {
                    return Ok(with);
                }
            }
        }
    }
    Err(format!("executable not found: {name}"))
}

fn terminal_of(value: Option<&crate::Json>) -> Result<Terminal, String> {
    let Some(value) = value else {
        return Ok(Terminal { columns: DEFAULT_COLUMNS, rows: DEFAULT_ROWS, scrollback: DEFAULT_SCROLLBACK });
    };
    if matches!(value, crate::Json::Null) {
        return Ok(Terminal { columns: DEFAULT_COLUMNS, rows: DEFAULT_ROWS, scrollback: DEFAULT_SCROLLBACK });
    }
    let map = object(value)?;
    require_only(map, &["columns", "rows", "scrollback"])?;
    let columns = optional_u64(map, "columns", DEFAULT_COLUMNS, 2, 65535)?;
    let rows = optional_u64(map, "rows", DEFAULT_ROWS, 1, 65535)?;
    let scrollback = optional_u64(map, "scrollback", DEFAULT_SCROLLBACK, 0, CATALOG_INT_MAX)?;
    if columns > 65535 || rows > 65535 {
        return Err("terminal dimension is outside the allowed range".into());
    }
    Ok(Terminal { columns, rows, scrollback })
}

fn fits_cells(columns: u64, rows: u64, scrollback: u64) -> bool {
    columns > 0 && rows.saturating_add(scrollback) <= CELL_LIMIT / columns
}

fn check_cells(columns: u64, rows: u64, scrollback: u64) -> Result<(), String> {
    if fits_cells(columns, rows, scrollback) {
        Ok(())
    } else {
        Err(format!("terminal size {columns} x ({rows} + {scrollback}) exceeds 1000000 cells"))
    }
}

fn refuse_windows_capture() -> Result<(), String> {
    #[cfg(windows)]
    {
        return Err(windows_pty_unavailable());
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(windows)]
fn windows_pty_unavailable() -> String {
    obj([
        ("error", obj([
            ("code", s("capability_unavailable")),
            ("category", s("unsupported_provider")),
            ("message", s(WINDOWS_PTY_UNAVAILABLE)),
            ("retryable", bool_json(false)),
            ("remediation", obj([("action", s(WINDOWS_PTY_UNAVAILABLE))])),
            ("details", obj([
                ("provider_id", s("rea-process")),
                ("operation", s("capture_process_scenario")),
                ("reason", s(WINDOWS_PTY_UNAVAILABLE)),
            ])),
        ])),
    ]).string()
}

fn schema_mismatch(issues: &[crate::Json], rejected_keys: &[String]) -> String {
    let mut message = String::from("The arguments for MCP tool capture_process_scenario do not match its advertised input schema.");
    for key in rejected_keys {
        message.push_str(" environment.");
        message.push_str(key);
        message.push_str(": Invalid key in record");
    }
    obj([
        ("error", obj([
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(&message)),
            ("retryable", bool_json(false)),
            ("remediation", obj([("action", s(INPUT_REMEDIATION))])),
            ("recovery", obj([
                ("kind", s("inspect_input_contract")),
                ("operation", s("capture_process_scenario")),
            ])),
            ("details", obj([
                ("operation", s("capture_process_scenario")),
                ("issues", arr(issues.iter().cloned())),
            ])),
        ])),
    ]).string()
}

fn invalid_value_issue(path: crate::Json, message: &str) -> crate::Json {
    obj([("path", path), ("reason", s("invalid_value")), ("message", s(message))])
}

fn format_issue(path: crate::Json, message: &str) -> crate::Json {
    obj([
        ("path", path),
        ("reason", s("invalid_format")),
        ("message", s(message)),
        ("expected", s("regex")),
    ])
}

fn scenario_refinement_issues(terminal: &Terminal, events: &[Event], timeout_ms: u64, settle_ms: u64, finalization_ms: u64) -> Vec<crate::Json> {
    let mut issues = Vec::new();
    let lifecycle = timeout_ms as u128 + finalization_ms as u128 + settle_ms as u128;
    if lifecycle > CATALOG_INT_MAX as u128 {
        issues.push(invalid_value_issue(
            arr([s("timeout_ms")]),
            "timeout_ms + finalization_ms + settle_ms must stay at or below 9007199254740991 ms, the largest total exactly representable as a JavaScript number",
        ));
    }
    if !fits_cells(terminal.columns, terminal.rows, terminal.scrollback) {
        issues.push(invalid_value_issue(
            arr([s("terminal")]),
            "terminal columns × (rows + scrollback) must not exceed 1000000 renderer cells. This release has no runtime override.",
        ));
    }
    for index in 1..events.len() {
        if event_at(&events[index]) < event_at(&events[index - 1]) {
            issues.push(invalid_value_issue(arr([s("events"), num(index as u64)]), "events must be ordered by at_ms"));
        }
    }
    for (index, event) in events.iter().enumerate() {
        if let Event::Resize { at_ms, columns, rows } = event {
            if !fits_cells(*columns, *rows, terminal.scrollback) {
                issues.push(invalid_value_issue(
                    arr([s("events"), num(index as u64)]),
                    &format!("resize event at {at_ms} ms exceeds the 1000000-cell renderer budget with the selected scrollback. This release has no runtime override."),
                ));
            }
        }
        let at_ms = event_at(event);
        if at_ms > timeout_ms {
            issues.push(invalid_value_issue(
                arr([s("events"), num(index as u64)]),
                &format!("event at {at_ms} ms occurs after the {timeout_ms} ms scenario timeout"),
            ));
        }
    }
    issues
}

fn environment_schema_issues(value: Option<&crate::Json>) -> (Vec<crate::Json>, Vec<String>) {
    let mut issues = Vec::new();
    let mut rejected = Vec::new();
    let Some(value) = value else { return (issues, rejected) };
    if matches!(value, crate::Json::Null) { return (issues, rejected) }
    let Ok(map) = object(value) else { return (issues, rejected) };
    for (key, item) in map {
        let path = arr([s("environment"), s(key)]);
        let mut key_rejected = false;
        if key.is_empty() {
            key_rejected = true;
            issues.push(obj([("path", path.clone()), ("reason", s("out_of_range")), ("minimum", num(1))]));
        }
        if key.is_empty() || key.contains('=') || key.contains('\0') || key == "REA_PROCESS_RUN_ID" {
            key_rejected = true;
            let message = if key == "REA_PROCESS_RUN_ID" {
                "REA_PROCESS_RUN_ID is reserved by the process adapter"
            } else {
                "Environment names cannot contain '=' or NUL"
            };
            issues.push(format_issue(path.clone(), message));
        }
        if key.is_empty() || key.contains('=') || key.contains('\0') || key == "__proto__" {
            key_rejected = true;
            issues.push(format_issue(
                path.clone(),
                "The installed PTY backend cannot preserve the __proto__ environment name; pass it through /usr/bin/env instead.",
            ));
        }
        match item {
            crate::Json::Str(text) if text.contains('\0') => {
                issues.push(format_issue(path, "Values passed to operating-system APIs cannot contain NUL"));
            }
            crate::Json::Str(_) => {}
            other => {
                let received = match other {
                    crate::Json::Null => "null",
                    crate::Json::Bool(_) => "boolean",
                    crate::Json::Num(_) => "number",
                    crate::Json::Arr(_) => "array",
                    crate::Json::Obj(_) => "object",
                    crate::Json::Str(_) => "string",
                };
                issues.push(obj([
                    ("path", path),
                    ("reason", s("invalid_type")),
                    ("message", s(&format!("Invalid input: expected string, received {received}"))),
                    ("expected", s("string")),
                ]));
            }
        }
        if key_rejected {
            rejected.push(key.clone());
        }
    }
    (issues, rejected)
}

fn limits_of(value: Option<&crate::Json>) -> Result<Limits, String> {
    let limits = Limits { output_bytes: DEFAULT_OUTPUT_BYTES, files: DEFAULT_FILES, file_bytes: DEFAULT_FILE_BYTES, processes: DEFAULT_PROCESSES, depth: DEFAULT_DEPTH };
    let Some(value) = value else { return Ok(limits) };
    if matches!(value, crate::Json::Null) { return Ok(limits); }
    let map = object(value)?;
    require_only(map, &["output_bytes", "files", "file_bytes", "processes", "filesystem_depth"])?;
    Ok(Limits {
        output_bytes: optional_u64(map, "output_bytes", limits.output_bytes, 1, CATALOG_INT_MAX)?,
        files: optional_u64(map, "files", limits.files, 1, CATALOG_INT_MAX)?,
        file_bytes: optional_u64(map, "file_bytes", limits.file_bytes, 1, CATALOG_INT_MAX)?,
        processes: optional_u64(map, "processes", limits.processes, 1, CATALOG_INT_MAX)?,
        depth: optional_u64(map, "filesystem_depth", limits.depth, 0, CATALOG_INT_MAX)?,
    })
}

fn normalization_of(value: Option<&crate::Json>) -> Result<Norm, String> {
    let default = || Norm {
        paths: false,
        pids: true,
        ports: true,
        time_bucket_ms: Some(10),
        patterns: Vec::new(),
        regex_patterns: Vec::new(),
    };
    let Some(value) = value else { return Ok(default()) };
    if matches!(value, crate::Json::Null) { return Ok(default()); }
    let map = object(value)?;
    require_only(map, &["paths", "pids", "ports", "time_bucket_ms", "patterns", "regex_patterns"])?;
    let mut patterns = Vec::new();
    match map.get("patterns") {
        None | Some(crate::Json::Null) => {}
        Some(crate::Json::Arr(items)) => {
            for item in items {
                let fields = object(item)?;
                require_only(fields, &["pattern", "replacement"])?;
                patterns.push((required_str(fields, "pattern")?.to_string(), required_str(fields, "replacement")?.to_string()));
            }
        }
        Some(_) => return Err("patterns must be an array".into()),
    }
    let mut regex_patterns = Vec::new();
    match map.get("regex_patterns") {
        None | Some(crate::Json::Null) => {}
        Some(crate::Json::Arr(items)) => {
            for (index, item) in items.iter().enumerate() {
                let fields = object(item)?;
                require_only(fields, &["pattern", "replacement"])?;
                let pattern = required_str(fields, "pattern")?.to_string();
                let replacement = required_str(fields, "replacement")?.to_string();
                // The pattern is checked here, so a caller learns that it is
                // malformed before the command runs, not after.
                validate_normalization_pattern(&pattern, &replacement, index)?;
                regex_patterns.push((pattern, replacement));
            }
        }
        Some(_) => return Err("regex_patterns must be an array".into()),
    }
    let time_bucket_ms = match map.get("time_bucket_ms") {
        None | Some(crate::Json::Null) => Some(10),
        Some(_) => optional_u64_opt(map, "time_bucket_ms", 1, CATALOG_INT_MAX)?,
    };
    Ok(Norm {
        paths: optional_bool(map, "paths", false)?,
        pids: optional_bool(map, "pids", true)?,
        ports: optional_bool(map, "ports", true)?,
        time_bucket_ms,
        patterns,
        regex_patterns,
    })
}

/// Check one normalization pattern before the capture runs.
///
/// The pattern is a REA regular expression and the replacement may name its
/// groups with `$1`. Both are checked here, so a caller learns that a pattern
/// is malformed before the command runs, not after.
fn validate_normalization_pattern(pattern: &str, replacement: &str, index: usize) -> Result<(), String> {
    let parsed = parse_re(pattern)
        .map_err(|reason| format!("normalization pattern {index} is not a valid regular expression: {reason}"))?;
    check_pattern_escapes(pattern)
        .map_err(|reason| format!("normalization pattern {index} {reason}"))?;
    let groups = group_slots(&parsed) - 1;
    check_replacement_groups(replacement, groups)
        .map_err(|reason| format!("normalization pattern {index} {reason}"))
}

/// Check the escapes in a pattern.
///
/// The matcher reads a backslash as an escape, so `C:\Users` would quietly
/// become `C:Users` and stop matching what the caller meant. A backslash
/// before a letter or a digit is refused, and the caller is told to write
/// `\\` for a literal backslash.
fn check_pattern_escapes(pattern: &str) -> Result<(), String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '\\' {
            index += 1;
            continue;
        }
        match chars.get(index + 1) {
            None => return Err("ends with an escape".into()),
            Some('\\') | Some('d') => index += 2,
            Some(ch) if ch.is_alphanumeric() => {
                return Err(format!("uses the escape `\\{ch}`; write `\\\\` for a literal backslash"));
            }
            Some(_) => index += 2,
        }
    }
    Ok(())
}

/// Check that every group the replacement names exists in the pattern.
fn check_replacement_groups(replacement: &str, groups: usize) -> Result<(), String> {
    let bytes = replacement.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'$' {
            if index + 1 < bytes.len() && bytes[index + 1] == b'$' {
                index += 2;
                continue;
            }
            if index + 1 < bytes.len() && bytes[index + 1].is_ascii_digit() {
                let digit = (bytes[index + 1] - b'0') as usize;
                if digit > groups {
                    return Err(format!("names group {digit} in its replacement, but the pattern has {groups} group(s)"));
                }
                index += 2;
                continue;
            }
        }
        index += 1;
    }
    Ok(())
}

/// Normalize `text` under the caller's rules, keeping whatever was
/// normalized when a rule fails partway through.
///
/// The result carries the normalized text, whether the budget truncated
/// it, and the error that stopped the normalization, if any.
/// `apply_normalization` is the all-or-nothing view of this function: it
/// discards the partial result and reports the error. A caller that must
/// show something - the root command of a capture, for instance - uses
/// this view and publishes the partial text with the failure, so the
/// evidence is never an empty string beside an incompleteness marker.
fn apply_normalization_best_effort(text: &str, norm: &Norm, cwd: &Path, pid: u32, bound: Bound) -> (String, bool, Option<String>) {
    let limit = match bound {
        Bound::Limit(value) => value.min(MAX_OUTPUT_BYTES) as usize,
        Bound::FieldLength => text.len().saturating_mul(2).saturating_add(4096),
    };
    let mut truncated = false;
    let mut out = String::new();
    if !append_budget(&mut out, text, limit) {
        truncated = true;
    }
    if !truncated && norm.paths {
        let prefix = cwd.display().to_string();
        let (next, cut) = replace_token_within(&out, &prefix, "{cwd}", limit);
        out = next;
        truncated = cut;
    }
    if !truncated && norm.pids {
        let token = pid.to_string();
        let (next, cut) = replace_token_within(&out, &token, "{pid}", limit);
        out = next;
        truncated = cut;
    }
    if !truncated && norm.ports {
        let (next, cut) = match bound {
            Bound::Limit(_) => replace_ports_within(&out, limit),
            Bound::FieldLength => (replace_ports(&out), false),
        };
        out = next;
        truncated = cut;
    }
    if !truncated {
        if let Some(bucket) = norm.time_bucket_ms {
            let (next, cut) = match bound {
                Bound::Limit(_) => bucket_epochs_within(&out, bucket, limit),
                Bound::FieldLength => (bucket_epochs(&out, bucket), false),
            };
            out = next;
            truncated = cut;
        }
    }
    if !truncated {
        for (pattern, replacement) in &norm.patterns {
            let (next, cut) = match bound {
                Bound::Limit(_) => match rewrite_within(pattern, &out, replacement, limit) {
                    Ok(value) => value,
                    Err(err) => return (out, truncated, Some(err)),
                },
                Bound::FieldLength => match rewrite(pattern, &out, replacement) {
                    Ok(value) => (value, false),
                    Err(err) => return (out, truncated, Some(err)),
                },
            };
            out = next;
            if cut {
                truncated = true;
                break;
            }
        }
    }
    if !truncated {
        for (pattern, replacement) in &norm.regex_patterns {
            let (next, cut) = match rewrite_pattern_within(pattern, &out, replacement, limit) {
                Ok(value) => value,
                Err(err) => return (out, truncated, Some(err)),
            };
            out = next;
            if cut {
                truncated = true;
                break;
            }
        }
    }
    (out, truncated, None)
}

fn apply_normalization(text: &str, norm: &Norm, cwd: &Path, pid: u32, bound: Bound) -> Result<(String, bool), String> {
    let (out, truncated, failure) = apply_normalization_best_effort(text, norm, cwd, pid, bound);
    match failure {
        Some(err) => Err(err),
        None => Ok((out, truncated)),
    }
}

fn append_budget(out: &mut String, extra: &str, budget: usize) -> bool {
    if out.len() >= budget {
        return extra.is_empty();
    }
    let room = budget - out.len();
    if extra.len() <= room {
        out.push_str(extra);
        return true;
    }
    let mut end = room;
    while end > 0 && !extra.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&extra[..end]);
    false
}

fn push_budget(out: &mut String, ch: char, budget: usize) -> bool {
    if out.len() >= budget || out.len() + ch.len_utf8() > budget {
        return false;
    }
    out.push(ch);
    true
}

fn replace_token_within(text: &str, from: &str, to: &str, budget: usize) -> (String, bool) {
    let mut out = String::new();
    if from.is_empty() {
        let cut = !append_budget(&mut out, text, budget);
        return (out, cut);
    }
    let mut rest = text;
    let mut truncated = false;
    while let Some(at) = rest.find(from) {
        if !append_budget(&mut out, &rest[..at], budget) || !append_budget(&mut out, to, budget) {
            truncated = true;
            rest = "";
            break;
        }
        rest = &rest[at + from.len()..];
    }
    if !truncated && !append_budget(&mut out, rest, budget) {
        truncated = true;
    }
    (out, truncated)
}

fn replace_ports(text: &str) -> String {
    let budget = text.len().saturating_mul(2).saturating_add(16).max(16);
    replace_ports_within(text, budget).0
}

fn host_before_port(text: &str, colon: usize) -> bool {
    let Some(before) = text.get(..colon) else { return false };
    if before.ends_with(']') {
        let Some(open) = before.rfind('[') else { return false };
        let inside = &before[open + 1..before.len() - 1];
        return !inside.is_empty() && inside.chars().all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.');
    }
    let mut start = before.len();
    for (idx, ch) in before.char_indices().rev() {
        if ch.is_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            start = idx;
        } else {
            break;
        }
    }
    if start == before.len() {
        return false;
    }
    let token = &before[start..];
    if date_time_host(token) {
        return false;
    }
    token.chars().any(|ch| ch.is_alphabetic() || ch == '.')
}

fn date_time_host(token: &str) -> bool {
    let bytes = token.as_bytes();
    let mut index = 0usize;
    if index >= bytes.len() || !bytes[index].is_ascii_digit() {
        return false;
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    let mut dashes = false;
    while index < bytes.len() && bytes[index] == b'-' {
        dashes = true;
        index += 1;
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return false;
        }
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    if !dashes || index >= bytes.len() || bytes[index] != b'T' {
        return false;
    }
    index += 1;
    if index >= bytes.len() || !bytes[index].is_ascii_digit() {
        return false;
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    index == bytes.len()
}

fn port_end(text: &str, colon: usize) -> Option<usize> {
    if !host_before_port(text, colon) {
        return None;
    }
    let after = text.get(colon + 1..)?;
    let mut value: u32 = 0;
    let mut digits = 0usize;
    let mut end = colon + 1;
    for (offset, ch) in after.char_indices() {
        if !ch.is_ascii_digit() {
            break;
        }
        digits += 1;
        if digits > 5 {
            return None;
        }
        value = value.saturating_mul(10).saturating_add(ch.to_digit(10).unwrap_or(0));
        end = colon + 1 + offset + ch.len_utf8();
    }
    if !(2..=5).contains(&digits) || value > 65535 {
        None
    } else {
        Some(end)
    }
}

fn replace_ports_within(text: &str, budget: usize) -> (String, bool) {
    let mut out = String::new();
    let mut index = 0usize;
    let mut truncated = false;
    while index < text.len() {
        if out.len() >= budget {
            truncated = true;
            break;
        }
        if text.as_bytes()[index] == b':' {
            if let Some(end) = port_end(text, index) {
                if !append_budget(&mut out, ":{port}", budget) {
                    truncated = true;
                    break;
                }
                index = end;
                continue;
            }
        }
        let Some(ch) = text[index..].chars().next() else { break };
        let len = ch.len_utf8();
        if !append_budget(&mut out, &text[index..index + len], budget) {
            truncated = true;
            break;
        }
        index += len;
    }
    (out, truncated)
}

fn identifier_glue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'
}

fn epoch_token(token: &str, before: Option<char>, after: Option<char>) -> bool {
    if before.is_some_and(identifier_glue) || after.is_some_and(identifier_glue) {
        return false;
    }
    if token.len() != 10 && token.len() != 13 {
        return false;
    }
    if !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(value) = token.parse::<u64>() else { return false };
    if token.len() == 10 {
        (EPOCH_SECONDS_MIN..EPOCH_SECONDS_MAX).contains(&value)
    } else {
        let lo = EPOCH_SECONDS_MIN.saturating_mul(1_000);
        let hi = EPOCH_SECONDS_MAX.saturating_mul(1_000);
        (lo..hi).contains(&value)
    }
}

fn bucket_epochs(text: &str, bucket: u64) -> String {
    let budget = text.len().saturating_mul(2).saturating_add(32).max(32);
    bucket_epochs_within(text, bucket, budget).0
}

fn bucket_epochs_within(text: &str, bucket: u64, budget: usize) -> (String, bool) {
    let mut out = String::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut truncated = false;
    while index < text.len() {
        if out.len() >= budget {
            truncated = true;
            break;
        }
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < text.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            let token = &text[start..index];
            let before = if start == 0 { None } else { text[..start].chars().next_back() };
            let after = text[index..].chars().next();
            if epoch_token(token, before, after) {
                if let Ok(value) = token.parse::<u64>() {
                    let scale = if token.len() == 13 { bucket.max(1) } else { (bucket / 1000).max(1) };
                    let rounded = value / scale * scale;
                    let rendered = rounded.to_string();
                    if !append_budget(&mut out, &rendered, budget) {
                        truncated = true;
                        break;
                    }
                    continue;
                }
            }
            if !append_budget(&mut out, token, budget) {
                truncated = true;
                break;
            }
        } else {
            let Some(ch) = text[index..].chars().next() else { break };
            let len = ch.len_utf8();
            if !append_budget(&mut out, &text[index..index + len], budget) {
                truncated = true;
                break;
            }
            index += len;
        }
    }
    (out, truncated)
}

fn events_of(value: Option<&crate::Json>) -> Result<Vec<Event>, String> {
    let Some(value) = value else { return Ok(Vec::new()) };
    if matches!(value, crate::Json::Null) { return Ok(Vec::new()); }
    let crate::Json::Arr(items) = value else { return Err("events must be an array".into()) };
    let mut events = Vec::new();
    for item in items {
        let map = object(item)?;
        let at_ms = check_range("at_ms", required_u64(map, "at_ms")?, 0, CATALOG_INT_MAX)?;
        let kind = required_str(map, "type")?;
        match kind {
            "input" => {
                require_only(map, &["at_ms", "type", "data", "sensitive"])?;
                events.push(Event::Input { at_ms, data: required_str(map, "data")?.to_string(), sensitive: optional_bool(map, "sensitive", false)? });
            }
            "resize" => {
                require_only(map, &["at_ms", "type", "columns", "rows"])?;
                let columns = check_range("columns", required_u64(map, "columns")?, 2, 65535)?;
                let rows = check_range("rows", required_u64(map, "rows")?, 1, 65535)?;
                events.push(Event::Resize { at_ms, columns, rows });
            }
            "signal" => {
                require_only(map, &["at_ms", "type", "signal"])?;
                let signal = required_str(map, "signal")?;
                if !matches!(signal, "SIGINT" | "SIGTERM" | "SIGKILL") {
                    return Err("signal is outside the allowed set".into());
                }
                events.push(Event::Signal { at_ms, signal: signal.to_string() });
            }
            other => return Err(format!("unknown event type {other}")),
        }
    }
    Ok(events)
}

fn optional_environment(value: Option<&crate::Json>) -> Result<BTreeMap<String, String>, String> {
    let Some(value) = value else { return Ok(BTreeMap::new()) };
    if matches!(value, crate::Json::Null) { return Ok(BTreeMap::new()); }
    let map = object(value)?;
    let mut out = BTreeMap::new();
    for (key, item) in map {
        if key.contains('=') || key.contains('\0') || key.is_empty() {
            return Err(format!("environment key {key} is not usable"));
        }
        if key == "REA_PROCESS_RUN_ID" {
            return Err("REA_PROCESS_RUN_ID is reserved".into());
        }
        let text = environment_text(item).map_err(|error| format!("environment {key} {error}"))?;
        if text.contains('\0') {
            return Err(format!("environment {key} contains a NUL"));
        }
        out.insert(key.clone(), text);
    }
    Ok(out)
}

fn environment_text(value: &crate::Json) -> Result<String, String> {
    const BUDGET: usize = 65_536;
    match value {
        crate::Json::Str(text) => Ok(text.clone()),
        crate::Json::Num(text) => Ok(text.clone()),
        crate::Json::Bool(flag) => Ok(if *flag { "true".into() } else { "false".into() }),
        crate::Json::Null => Ok(String::new()),
        crate::Json::Arr(_) | crate::Json::Obj(_) => {
            let mut out = String::new();
            write_json(value, &mut out, BUDGET)?;
            if out.len() > BUDGET {
                return Err("exceeds the resident budget".into());
            }
            Ok(out)
        }
    }
}

fn write_json(value: &crate::Json, out: &mut String, budget: usize) -> Result<(), String> {
    write_json_depth(value, out, budget, 0)
}

fn write_json_depth(value: &crate::Json, out: &mut String, budget: usize, depth: usize) -> Result<(), String> {
    if depth > 32 || out.len() > budget {
        return Err("exceeds the resident budget".into());
    }
    match value {
        crate::Json::Null => out.push_str("null"),
        crate::Json::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        crate::Json::Num(text) => out.push_str(text),
        crate::Json::Str(text) => {
            out.push('"');
            for ch in text.chars() {
                if out.len() > budget {
                    return Err("exceeds the resident budget".into());
                }
                match ch {
                    '"' | '\\' => {
                        out.push('\\');
                        out.push(ch);
                    }
                    ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
                    ch => out.push(ch),
                }
            }
            out.push('"');
        }
        crate::Json::Arr(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 { out.push(','); }
                write_json_depth(item, out, budget, depth + 1)?;
            }
            out.push(']');
        }
        crate::Json::Obj(map) => {
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 { out.push(','); }
                write_json_depth(&crate::Json::Str(key.clone()), out, budget, depth + 1)?;
                out.push(':');
                write_json_depth(item, out, budget, depth + 1)?;
            }
            out.push('}');
        }
    }
    if out.len() > budget {
        return Err("exceeds the resident budget".into());
    }
    Ok(())
}

fn screen_of(text: &str, rows: u64) -> String {
    if rows == 0 || text.is_empty() {
        return String::new();
    }
    let keep = usize::try_from(rows).unwrap_or(usize::MAX);
    let bytes = text.as_bytes();
    let mut index = bytes.len();
    let mut newlines = 0usize;
    while index > 0 {
        index -= 1;
        if bytes[index] == b'\n' {
            newlines = newlines.saturating_add(1);
            if newlines == keep {
                return text[index + 1..].to_string();
            }
        }
    }
    text.to_string()
}

fn fresh_id() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&nanos.to_le_bytes()[..8]);
    format!("run-{}", hex(&bytes))
}

fn object(value: &crate::Json) -> Result<&BTreeMap<String, crate::Json>, String> {
    match value {
        crate::Json::Obj(map) => Ok(map),
        _ => Err("expected an object".into()),
    }
}

fn require_only(map: &BTreeMap<String, crate::Json>, allowed: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.iter().any(|name| name == key) {
            return Err(format!("unknown field {key}"));
        }
    }
    Ok(())
}

fn required_str<'a>(map: &'a BTreeMap<String, crate::Json>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(crate::Json::Str(value)) => Ok(value),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("missing {key}")),
    }
}

fn optional_str<'a>(map: &'a BTreeMap<String, crate::Json>, key: &str) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(None),
        Some(crate::Json::Str(value)) => Ok(Some(value)),
        Some(_) => Err(format!("{key} must be text")),
    }
}

fn optional_string_list(map: &BTreeMap<String, crate::Json>, key: &str) -> Result<Vec<String>, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(Vec::new()),
        Some(crate::Json::Arr(items)) => items.iter().map(|item| match item {
            crate::Json::Str(value) if !value.contains('\0') => Ok(value.clone()),
            crate::Json::Str(_) => Err(format!("{key} contains a NUL")),
            _ => Err(format!("{key} must be text")),
        }).collect(),
        Some(_) => Err(format!("{key} must be an array")),
    }
}

fn optional_bool(map: &BTreeMap<String, crate::Json>, key: &str, default: bool) -> Result<bool, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(default),
        Some(crate::Json::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn required_u64(map: &BTreeMap<String, crate::Json>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(crate::Json::Num(value)) => integral_u64(key, value),
        Some(_) => Err(format!("{key} must be an integer")),
        None => Err(format!("missing {key}")),
    }
}

fn check_range(key: &str, value: u64, minimum: u64, maximum: u64) -> Result<u64, String> {
    if value < minimum || value > maximum {
        Err(format!("{key} is outside the allowed range"))
    } else {
        Ok(value)
    }
}

enum Integral {
    Value(u64),
    NotInteger,
    OutOfRange,
}

fn json_integral(raw: &str) -> Integral {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 4096 {
        return Integral::NotInteger;
    }
    let mut index = 0usize;
    let neg = if bytes[0] == b'-' {
        index = 1;
        true
    } else {
        false
    };
    if index >= bytes.len() {
        return Integral::NotInteger;
    }
    let int_start = index;
    if bytes[index] == b'0' {
        index += 1;
    } else if (b'1'..=b'9').contains(&bytes[index]) {
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    } else {
        return Integral::NotInteger;
    }
    let int_end = index;
    let (frac_start, frac_end) = if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return Integral::NotInteger;
        }
        (start, index)
    } else {
        (index, index)
    };
    let mut exp_neg = false;
    let mut exp: i32 = 0;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            exp_neg = bytes[index] == b'-';
            index += 1;
        }
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return Integral::NotInteger;
        }
        let exp_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            let digit = i32::from(bytes[index] - b'0');
            index += 1;
            if index - exp_start > 9 {
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
                if index != bytes.len() {
                    return Integral::NotInteger;
                }
                let all_zero = bytes[int_start..int_end].iter().chain(bytes[frac_start..frac_end].iter()).all(|byte| *byte == b'0');
                if all_zero {
                    return Integral::Value(0);
                }
                return if exp_neg { Integral::NotInteger } else { Integral::OutOfRange };
            }
            exp = exp.saturating_mul(10).saturating_add(digit);
        }
    }
    if index != bytes.len() {
        return Integral::NotInteger;
    }
    if exp_neg {
        exp = -exp;
    }
    let int_len = int_end - int_start;
    let frac_len = frac_end - frac_start;
    let total = int_len + frac_len;
    let digit_at = |pos: usize| -> u8 {
        if pos < int_len { bytes[int_start + pos] - b'0' } else { bytes[frac_start + (pos - int_len)] - b'0' }
    };
    if (0..total).all(|pos| digit_at(pos) == 0) {
        return Integral::Value(0);
    }
    if neg {
        return Integral::OutOfRange;
    }
    let point = int_len as i64 + i64::from(exp);
    if point <= 0 {
        return Integral::NotInteger;
    }
    if point > 20 {
        return Integral::OutOfRange;
    }
    let point = point as usize;
    if point < total && (point..total).any(|pos| digit_at(pos) != 0) {
        return Integral::NotInteger;
    }
    let keep = point.min(total);
    let zeros = point - keep;
    let mut value: u64 = 0;
    for pos in 0..keep {
        let digit = u64::from(digit_at(pos));
        value = match value.checked_mul(10).and_then(|next| next.checked_add(digit)) {
            Some(next) => next,
            None => return Integral::OutOfRange,
        };
    }
    for _ in 0..zeros {
        value = match value.checked_mul(10) {
            Some(next) => next,
            None => return Integral::OutOfRange,
        };
    }
    Integral::Value(value)
}

fn integral_u64(key: &str, raw: &str) -> Result<u64, String> {
    match json_integral(raw) {
        Integral::Value(value) => Ok(value),
        Integral::NotInteger => Err(format!("{key} must be an integer")),
        Integral::OutOfRange => Err(format!("{key} is outside the allowed range")),
    }
}

fn optional_u64(map: &BTreeMap<String, crate::Json>, key: &str, default: u64, minimum: u64, maximum: u64) -> Result<u64, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(default),
        Some(crate::Json::Num(value)) => {
            let parsed = integral_u64(key, value)?;
            check_range(key, parsed, minimum, maximum)
        }
        Some(_) => Err(format!("{key} must be an integer")),
    }
}

fn optional_u64_opt(map: &BTreeMap<String, crate::Json>, key: &str, minimum: u64, maximum: u64) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(None),
        Some(crate::Json::Num(value)) => {
            let parsed = integral_u64(key, value)?;
            Ok(Some(check_range(key, parsed, minimum, maximum)?))
        }
        Some(_) => Err(format!("{key} must be an integer")),
    }
}

fn s(value: impl Into<String>) -> crate::Json { crate::Json::Str(value.into()) }
fn num(value: u64) -> crate::Json { crate::Json::Num(value.to_string()) }
fn bool_json(value: bool) -> crate::Json { crate::Json::Bool(value) }
fn arr<I>(value: I) -> crate::Json
where
    I: IntoIterator<Item = crate::Json>,
{
    crate::Json::Arr(value.into_iter().collect())
}
fn obj<'a, I>(fields: I) -> crate::Json
where
    I: IntoIterator<Item = (&'a str, crate::Json)>,
{
    crate::Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn terminal_json(terminal: &Terminal) -> crate::Json {
    obj([
        ("columns", num(terminal.columns)),
        ("rows", num(terminal.rows)),
        ("scrollback", num(terminal.scrollback)),
    ])
}
fn limits_json(limits: &Limits) -> crate::Json {
    obj([
        ("output_bytes", num(limits.output_bytes)),
        ("files", num(limits.files)),
        ("file_bytes", num(limits.file_bytes)),
        ("processes", num(limits.processes)),
        ("filesystem_depth", num(limits.depth)),
    ])
}
fn limits_applied_json(limits: &Limits) -> crate::Json {
    obj([
        ("output_bytes", num(resident_output(limits))),
        ("files", num(resident_files(limits))),
        ("file_bytes", num(resident_file_bytes(limits))),
        ("processes", num(resident_processes(limits))),
        ("filesystem_depth", num(resident_depth(limits))),
    ])
}
fn insert(value: &mut crate::Json, key: &str, item: crate::Json) {
    if let crate::Json::Obj(map) = value { map.insert(key.to_string(), item); }
}

struct Sha256 {
    h: [u32; 8],
    block: [u8; 64],
    filled: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            block: [0; 64],
            filled: 0,
            bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.filled > 0 {
            let n = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled == 64 {
                let block = self.block;
                self.consume(&block);
                self.filled = 0;
            }
        }
        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.consume(&chunk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.filled = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.bits;
        self.block[self.filled] = 0x80;
        self.filled += 1;
        if self.filled > 56 {
            while self.filled < 64 {
                self.block[self.filled] = 0;
                self.filled += 1;
            }
            let block = self.block;
            self.consume(&block);
            self.block = [0; 64];
            self.filled = 0;
        }
        while self.filled < 56 {
            self.block[self.filled] = 0;
            self.filled += 1;
        }
        self.block[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.block;
        self.consume(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn consume(&mut self, chunk: &[u8]) {
        const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = self.h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1);
            a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { self.h[i] = self.h[i].wrapping_add(a[i]); }
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finish()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

#[derive(Clone)]
enum Re {
    Empty,
    Lit(char),
    Any,
    Class { chars: String, negated: bool },
    Digit,
    Repeat { inner: Box<Re>, min: usize, max: Option<usize> },
    Seq(Vec<Re>),
    Alt(Vec<Re>),
    Group { slot: usize, inner: Box<Re> },
}

/// Rewrite every literal match of a pattern in the text.
///
/// The field's own length bounds the result: a pattern matches at most once
/// per character, and the replacement is the caller's own text.
fn rewrite(pattern: &str, text: &str, replacement: &str) -> Result<String, String> {
    let budget = text
        .len()
        .saturating_mul(2)
        .saturating_add(replacement.len().saturating_mul(text.len().min(1024)))
        .saturating_add(16);
    rewrite_within(pattern, text, replacement, budget).map(|(text, _)| text)
}

fn rewrite_within(pattern: &str, text: &str, replacement: &str, budget: usize) -> Result<(String, bool), String> {
    if pattern.is_empty() {
        return rewrite_empty_literal(text, replacement, budget);
    }
    if pattern == replacement {
        let mut out = String::new();
        let truncated = !append_budget(&mut out, text, budget);
        return Ok((out, truncated));
    }
    let mut out = String::new();
    let mut rest = text;
    let mut truncated = false;
    while let Some(at) = rest.find(pattern) {
        if !append_budget(&mut out, &rest[..at], budget) || !append_budget(&mut out, replacement, budget) {
            truncated = true;
            rest = "";
            break;
        }
        rest = &rest[at + pattern.len()..];
    }
    if !truncated && !append_budget(&mut out, rest, budget) {
        truncated = true;
    }
    Ok((out, truncated))
}

fn rewrite_empty_literal(text: &str, replacement: &str, budget: usize) -> Result<(String, bool), String> {
    if replacement.is_empty() {
        let mut out = String::new();
        let truncated = !append_budget(&mut out, text, budget);
        return Ok((out, truncated));
    }
    let mut out = String::new();
    let mut truncated = !append_budget(&mut out, replacement, budget);
    if !truncated {
        for ch in text.chars() {
            if !push_budget(&mut out, ch, budget) || !append_budget(&mut out, replacement, budget) {
                truncated = true;
                break;
            }
        }
    }
    Ok((out, truncated))
}

fn pattern_can_be_empty(re: &Re) -> bool {
    match re {
        Re::Empty => true,
        // A repeat matches the empty string whenever its inner can match the
        // empty string, for any minimum: the first iteration alone can match
        // empty, so `(a*)+`, `(a|)+` and `(|a)+` all match empty even though
        // their minimum is one or more.
        Re::Repeat { inner, min, .. } => *min == 0 || pattern_can_be_empty(inner),
        Re::Seq(items) => items.iter().all(pattern_can_be_empty),
        Re::Alt(items) => items.iter().any(pattern_can_be_empty),
        Re::Group { inner, .. } => pattern_can_be_empty(inner),
        _ => false,
    }
}

/// Rewrite every match of a regular expression in the text.
///
/// The pattern is a REA regular expression: `.` any character, `\d` a digit,
/// `[a-z]` a character class (`[^a-z]` its complement), `|` alternation, `*`,
/// `+` and `?` repetition, `(...)` a capture group and `\` an escape. The
/// replacement may name a group with `$1` to `$7`; `$$` writes a dollar sign.
///
/// The result is bounded by `budget`, and the second value says whether the
/// budget clipped it.
fn rewrite_pattern_within(pattern: &str, text: &str, replacement: &str, budget: usize) -> Result<(String, bool), String> {
    let parsed = parse_re(pattern)?;
    let slots = group_slots(&parsed);
    check_replacement_groups(replacement, slots - 1)?;
    if pattern_is_literal(pattern) {
        // A literal pattern has no groups, so the replacement is expanded once
        // and the literal rewriter does the work.
        let mut expanded = String::new();
        if !expand_into(&mut expanded, replacement, &[pattern.to_string()], budget)? {
            return Err("the replacement exceeds the output budget".into());
        }
        return rewrite_within(pattern, text, &expanded, budget);
    }
    rewrite_regex_within(&parsed, text, replacement, slots, budget)
}

/// Whether a pattern is a literal string.
///
/// A pattern without a metacharacter is a literal string, and the literal
/// rewriter finds it faster than the matcher can.
fn pattern_is_literal(pattern: &str) -> bool {
    !pattern.chars().any(|ch| matches!(ch, '.' | '\\' | '[' | ']' | '(' | ')' | '|' | '*' | '+' | '?'))
}

/// Rewrite every match of a regular expression, with the matcher.
fn rewrite_regex_within(parsed: &Re, text: &str, replacement: &str, slots: usize, budget: usize) -> Result<(String, bool), String> {
    let program = compile_re(parsed);
    let chars: Vec<char> = text.chars().collect();
    let may_match_empty = pattern_can_be_empty(parsed);
    let leading = leading_chars(parsed);
    let mut out = String::new();
    let mut copied = 0usize;
    let mut index = 0usize;
    let mut truncated = false;
    while index <= chars.len() {
        if let Some(set) = &leading {
            while index < chars.len() && !set.contains(&chars[index]) {
                index += 1;
            }
            if index >= chars.len() {
                break;
            }
        }
        match exec_re(&program, &chars, index, slots) {
            Scan::Found(end, caps) => {
                let before: String = chars[copied..index].iter().collect();
                if !append_budget(&mut out, &before, budget) {
                    truncated = true;
                    break;
                }
                if !expand_into(&mut out, replacement, &caps, budget)? {
                    truncated = true;
                    break;
                }
                copied = end;
                if end == index {
                    if !may_match_empty {
                        return Err("the pattern matched the empty string although it cannot match the empty string".into());
                    }
                    // An empty match: the text advances one character, or the
                    // rewrite would repeat this position forever.
                    if index < chars.len() {
                        if !push_budget(&mut out, chars[index], budget) {
                            truncated = true;
                            break;
                        }
                        copied = index + 1;
                    }
                    index += 1;
                } else {
                    index = end;
                }
            }
            Scan::Absent => index += 1,
            Scan::Exhausted => {
                truncated = true;
                break;
            }
        }
    }
    if !truncated {
        let tail: String = chars[copied..].iter().collect();
        if !append_budget(&mut out, &tail, budget) {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

/// The characters a match can begin with.
///
/// The set lets the rewrite skip the positions where no match can start.
/// `None` means every position is tried: any character can start a match, or
/// the pattern can match the empty string.
fn leading_chars(parsed: &Re) -> Option<Vec<char>> {
    fn walk(parsed: &Re) -> Option<Vec<char>> {
        match parsed {
            Re::Empty => Some(Vec::new()),
            Re::Lit(ch) => Some(vec![*ch]),
            Re::Any | Re::Digit | Re::Class { .. } => None,
            Re::Repeat { inner, min, .. } => {
                if *min == 0 { None } else { walk(inner) }
            }
            Re::Group { inner, .. } => walk(inner),
            Re::Seq(items) => {
                let first = items.first()?;
                let set = walk(first)?;
                if set.is_empty() { return None; }
                Some(set)
            }
            Re::Alt(items) => {
                let mut set: Vec<char> = Vec::new();
                for item in items {
                    let part = walk(item)?;
                    if part.is_empty() { return None; }
                    for ch in part {
                        if !set.contains(&ch) { set.push(ch); }
                    }
                }
                Some(set)
            }
        }
    }
    let set = walk(parsed)?;
    if set.is_empty() || set.len() > 4 {
        return None;
    }
    Some(set)
}

fn expand_into(out: &mut String, replacement: &str, caps: &[String], budget: usize) -> Result<bool, String> {
    let mut chars = replacement.chars().peekable();
    while let Some(ch) = chars.next() {
        if out.len() >= budget {
            return Ok(false);
        }
        if ch == '$' {
            match chars.peek().copied() {
                Some('$') => {
                    chars.next();
                    if !append_budget(out, "$", budget) {
                        return Ok(false);
                    }
                    continue;
                }
                Some(digit) if digit.is_ascii_digit() => {
                    chars.next();
                    let n = digit.to_digit(10).unwrap_or(0) as usize;
                    let piece = caps.get(n).map(String::as_str).unwrap_or("");
                    if !append_budget(out, piece, budget) {
                        return Ok(false);
                    }
                    continue;
                }
                _ => {}
            }
        }
        if !push_budget(out, ch, budget) {
            return Ok(false);
        }
    }
    Ok(true)
}

enum Code {
    Lit(char),
    Any,
    Digit,
    Class { set: String, negated: bool },
    Split { prefer: usize, fallback: usize },
    Jump(usize),
    Open(usize),
    Close(usize),
    Match,
}

fn group_slots(re: &Re) -> usize {
    fn walk(re: &Re, max: &mut usize) {
        match re {
            Re::Group { slot, inner } => {
                *max = (*max).max(slot + 1);
                walk(inner, max);
            }
            Re::Seq(items) | Re::Alt(items) => {
                for item in items { walk(item, max); }
            }
            Re::Repeat { inner, .. } => walk(inner, max),
            _ => {}
        }
    }
    let mut max = 1;
    walk(re, &mut max);
    max
}

fn compile_re(re: &Re) -> Vec<Code> {
    let mut prog = Vec::new();
    compile_into(re, &mut prog);
    prog.push(Code::Match);
    prog
}

fn compile_into(re: &Re, prog: &mut Vec<Code>) {
    match re {
        Re::Empty => {}
        Re::Lit(ch) => prog.push(Code::Lit(*ch)),
        Re::Any => prog.push(Code::Any),
        Re::Digit => prog.push(Code::Digit),
        Re::Class { chars, negated } => prog.push(Code::Class { set: chars.clone(), negated: *negated }),
        Re::Seq(items) => {
            for item in items { compile_into(item, prog); }
        }
        Re::Alt(items) => {
            if items.is_empty() { return; }
            let mut splits = Vec::new();
            let mut jumps = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if index + 1 != items.len() {
                    splits.push(prog.len());
                    prog.push(Code::Split { prefer: 0, fallback: 0 });
                }
                let body = prog.len();
                compile_into(item, prog);
                if let Some(at) = splits.get(index).copied() {
                    if let Code::Split { prefer, .. } = &mut prog[at] { *prefer = body; }
                }
                if index + 1 != items.len() {
                    jumps.push(prog.len());
                    prog.push(Code::Jump(0));
                    let next = prog.len();
                    if let Some(at) = splits.get(index).copied() {
                        if let Code::Split { fallback, .. } = &mut prog[at] { *fallback = next; }
                    }
                }
            }
            let end = prog.len();
            for at in jumps {
                if let Code::Jump(target) = &mut prog[at] { *target = end; }
            }
        }
        Re::Group { slot, inner } => {
            prog.push(Code::Open(*slot));
            compile_into(inner, prog);
            prog.push(Code::Close(*slot));
        }
        Re::Repeat { inner, min, max } => match (*min, *max) {
            (0, Some(1)) => {
                let split = prog.len();
                prog.push(Code::Split { prefer: 0, fallback: 0 });
                let body = prog.len();
                compile_into(inner, prog);
                let after = prog.len();
                prog[split] = Code::Split { prefer: body, fallback: after };
            }
            (1, None) => {
                let body = prog.len();
                compile_into(inner, prog);
                prog.push(Code::Split { prefer: body, fallback: prog.len() + 1 });
            }
            _ => {
                let split = prog.len();
                prog.push(Code::Split { prefer: 0, fallback: 0 });
                let body = prog.len();
                compile_into(inner, prog);
                prog.push(Code::Jump(split));
                let after = prog.len();
                prog[split] = Code::Split { prefer: body, fallback: after };
            }
        },
    }
}

enum Scan {
    Found(usize, Vec<String>),
    Absent,
    Exhausted,
}

fn exec_re(prog: &[Code], chars: &[char], start: usize, slots: usize) -> Scan {
    struct Thread {
        pc: usize,
        sp: usize,
        caps: Vec<String>,
        open: Vec<Option<usize>>,
        seen: BTreeSet<(usize, usize)>,
    }
    let mut stack = vec![Thread {
        pc: 0,
        sp: start,
        caps: vec![String::new(); slots],
        open: vec![None; slots],
        seen: BTreeSet::new(),
    }];
    let mut fuel = 20_000u32;
    while let Some(mut th) = stack.pop() {
        if stack.len() > 4_096 { return Scan::Exhausted; }
        loop {
            if fuel == 0 { return Scan::Exhausted; }
            fuel -= 1;
            if th.pc >= prog.len() { break; }
            if !th.seen.insert((th.pc, th.sp)) { break; }
            match &prog[th.pc] {
                Code::Match => {
                    if start <= th.sp && th.sp <= chars.len() {
                        th.caps[0] = chars[start..th.sp].iter().collect();
                    }
                    return Scan::Found(th.sp, th.caps);
                }
                Code::Jump(target) => th.pc = *target,
                Code::Split { prefer, fallback } => {
                    stack.push(Thread {
                        pc: *fallback,
                        sp: th.sp,
                        caps: th.caps.clone(),
                        open: th.open.clone(),
                        seen: th.seen.clone(),
                    });
                    th.pc = *prefer;
                }
                Code::Lit(ch) => {
                    if chars.get(th.sp) != Some(ch) { break; }
                    th.sp += 1;
                    th.pc += 1;
                }
                Code::Any => {
                    if th.sp >= chars.len() { break; }
                    th.sp += 1;
                    th.pc += 1;
                }
                Code::Digit => {
                    if !chars.get(th.sp).is_some_and(|c| c.is_ascii_digit()) { break; }
                    th.sp += 1;
                    th.pc += 1;
                }
                Code::Class { set, negated } => {
                    let Some(ch) = chars.get(th.sp) else { break; };
                    let hit = set.chars().any(|c| c == *ch);
                    if hit == *negated { break; }
                    th.sp += 1;
                    th.pc += 1;
                }
                Code::Open(slot) => {
                    if *slot < th.open.len() { th.open[*slot] = Some(th.sp); }
                    th.pc += 1;
                }
                Code::Close(slot) => {
                    if *slot < th.caps.len() {
                        if let Some(from) = th.open[*slot] {
                            if from <= th.sp && th.sp <= chars.len() {
                                th.caps[*slot] = chars[from..th.sp].iter().collect();
                            }
                        }
                    }
                    th.pc += 1;
                }
            }
        }
    }
    Scan::Absent
}

fn parse_re(pattern: &str) -> Result<Re, String> {
    if pattern.chars().count() > 8_192 {
        return Err("pattern exceeds the resident budget".into());
    }
    let mut p = Pat { s: pattern.chars().collect(), i: 0, next_group: 1 };
    let re = parse_alt(&mut p)?;
    if p.i != p.s.len() { return Err("pattern did not parse".into()); }
    Ok(re)
}

struct Pat { s: Vec<char>, i: usize, next_group: usize }
impl Pat {
    fn peek(&self) -> Option<char> { self.s.get(self.i).copied() }
    fn bump(&mut self) -> Option<char> { let c = self.peek()?; self.i += 1; Some(c) }
}

fn parse_alt(p: &mut Pat) -> Result<Re, String> {
    let mut items = vec![parse_seq(p)?];
    while p.peek() == Some('|') {
        p.bump();
        items.push(parse_seq(p)?);
    }
    Ok(if items.len() == 1 { items.pop().unwrap() } else { Re::Alt(items) })
}

fn parse_seq(p: &mut Pat) -> Result<Re, String> {
    let mut items = Vec::new();
    while let Some(ch) = p.peek() {
        if ch == ')' || ch == '|' { break; }
        items.push(parse_repeat(p)?);
    }
    Ok(if items.is_empty() { Re::Empty } else if items.len() == 1 { items.pop().unwrap() } else { Re::Seq(items) })
}

fn parse_repeat(p: &mut Pat) -> Result<Re, String> {
    let atom = parse_atom(p)?;
    let quant = p.peek();
    if !matches!(quant, Some('*' | '+' | '?')) { return Ok(atom); }
    p.bump();
    let (min, max) = match quant {
        Some('*') => (0, None),
        Some('+') => (1, None),
        Some('?') => (0, Some(1)),
        _ => (1, Some(1)),
    };
    Ok(Re::Repeat { inner: Box::new(atom), min, max })
}

fn parse_atom(p: &mut Pat) -> Result<Re, String> {
    match p.bump() {
        Some('.') => Ok(Re::Any),
        Some('\\') => match p.bump() {
            Some('d') => Ok(Re::Digit),
            Some(ch) => Ok(Re::Lit(ch)),
            None => Err("pattern ends with an escape".into()),
        },
        Some('(') => {
            if p.next_group > 7 { return Err("pattern has too many groups".into()); }
            let slot = p.next_group;
            p.next_group += 1;
            let inner = parse_alt(p)?;
            if p.bump() != Some(')') { return Err("pattern is missing a closing group".into()); }
            Ok(Re::Group { slot, inner: Box::new(inner) })
        }
        Some('[') => {
            let negated = if p.peek() == Some('^') { p.bump(); true } else { false };
            let mut set = String::new();
            while let Some(ch) = p.bump() {
                if ch == ']' { return Ok(Re::Class { chars: set, negated }); }
                if ch == '-' && !set.is_empty() && p.peek().is_some_and(|next| next != ']') {
                    let end = p.bump().unwrap();
                    let start = set.chars().last().unwrap() as u32;
                    let end_code = end as u32;
                    if end_code < start {
                        return Err("pattern class range is inverted".into());
                    }
                    for code in start..=end_code {
                        if set.len() > 1024 {
                            return Err("pattern class exceeds the resident budget".into());
                        }
                        if code != start {
                            if let Some(item) = char::from_u32(code) { set.push(item); }
                        }
                    }
                } else {
                    set.push(ch);
                }
            }
            Err("pattern is missing a closing class".into())
        }
        Some(ch) => Ok(Re::Lit(ch)),
        None => Err("pattern ended early".into()),
    }
}
