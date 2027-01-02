//! In-process instrumentation sessions and process discovery.
#![allow(dead_code)]

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[path = "instrumentation/engine.rs"]
pub(crate) mod engine;
#[path = "instrumentation/hook.rs"]
pub(crate) mod hook;
#[path = "instrumentation/paging.rs"]
mod paging;
#[path = "instrumentation/script.rs"]
mod script;
// The persisted execution timeline of an instrumented target: the event
// log, the cursor a reader holds, and the navigation back to the write of
// one register. The store belongs to the service, so a timeline stays
// re-readable after the session that recorded it has closed.
#[path = "instrumentation/trace.rs"]
mod trace;
#[path = "instrumentation/validation.rs"]
mod validation;
// The instrumentation controller is REA's own. It binds the nine
// instrumentation tools to the native engine and the native trap layer. The
// third-party binding it replaced was retired with the purge, so no build can
// select a third-party controller any more.
#[path = "instrumentation/runtime.rs"]
mod runtime;

pub const TOOLS: &[&str] = &[
    "close_instrumentation_session",
    "instrumentation_session_status",
    "run_instrumentation_script",
    "list_instrumentation_devices",
    "list_instrumentation_processes",
    "load_instrumentation_script",
    "resume_instrumentation_session",
    "start_instrumentation_session",
    "unload_instrumentation_script",
    "set_debug_breakpoint",
    "clear_debug_breakpoint",
    "read_debug_registers",
    "write_debug_register",
    "read_debug_memory",
    "write_debug_memory",
    "step_debug_target",
    "run_debug_to_breakpoint",
    "read_execution_timeline",
    "trace_back_to_register_write",
];

const UNAVAILABLE_MESSAGE: &str =
    "This analysis is unavailable for the current target. Choose another analysis or target.";
const INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
const SESSION_BYTES: u64 = 16 * 1024 * 1024;
const MESSAGE_METADATA_BYTES: u64 = 128 * 1024;
const MESSAGE_TYPE_BYTES: u64 = 4 * 1024;
const MESSAGE_TEXT_BYTES: u64 = 32 * 1024;
const JSON_NODES: u64 = 250_000;
const JSON_DEPTH: u64 = 64;

#[derive(Clone)]
struct CapturePolicy {
    session_bytes: u64,
    message_type_bytes: u64,
    message_text_bytes: u64,
    json_nodes: u64,
    json_depth: u64,
}

impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            session_bytes: SESSION_BYTES,
            message_type_bytes: MESSAGE_TYPE_BYTES,
            message_text_bytes: MESSAGE_TEXT_BYTES,
            json_nodes: JSON_NODES,
            json_depth: JSON_DEPTH,
        }
    }
}

impl CapturePolicy {
    fn json(&self) -> Json {
        obj(vec![
            ("session_bytes", num(self.session_bytes)),
            ("message_type_bytes", num(self.message_type_bytes)),
            ("message_text_bytes", num(self.message_text_bytes)),
            ("json_nodes", num(self.json_nodes)),
            ("json_depth", num(self.json_depth)),
        ])
    }
}

struct ScriptEntry {
    id: String,
    name: String,
    source_kind: String,
    source_path: Option<String>,
    source_sha256: String,
}

struct Session {
    id: String,
    device_id: String,
    mode: String,
    target_label: String,
    pid: u32,
    runtime: runtime::Client,
    policy: CapturePolicy,
    scripts: BTreeMap<String, ScriptEntry>,
    messages: VecDeque<Json>,
    captured_bytes: u64,
    messages_truncated: bool,
    target_resume_observed: bool,
    detached: bool,
}

fn sessions() -> &'static Mutex<BTreeMap<String, Arc<Mutex<Session>>>> {
    static SESSIONS: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<Session>>>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The session the caller named, with the registry lock released.
///
/// The registry is the directory of the service's sessions, not the place
/// where a session is worked on. An operation that waits for a target — a
/// run to a breakpoint, an observation of native calls — holds the session
/// while it waits and never the registry: a registry held across such a
/// wait would stop every other session of the service from answering.
fn session_handle(session_id: &str) -> Option<Arc<Mutex<Session>>> {
    let registry = sessions().lock().unwrap_or_else(|poison| poison.into_inner());
    registry.get(session_id).cloned()
}

/// Point the execution timeline store at the data root the service owns.
///
/// Without this the store would fall back to its own default location and the
/// timeline a session writes would not live beside the rest of the session's
/// artifacts.
pub(crate) fn bind_root(root: &std::path::Path) {
    trace::bind_root(root);
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "list_instrumentation_devices" => list_devices(args),
        "list_instrumentation_processes" => list_processes(args),
        "start_instrumentation_session" => start_session(args),
        "load_instrumentation_script" => load_script(args),
        "resume_instrumentation_session" => resume_session(args),
        "unload_instrumentation_script" => unload_script(args),
        "instrumentation_session_status" => session_status(args),
        "close_instrumentation_session" => close_session(args),
        "run_instrumentation_script" => instrument(args),
        "observe_native_calls" => observe_native_calls(args),
        "set_debug_breakpoint" => set_debug_breakpoint(args),
        "clear_debug_breakpoint" => clear_debug_breakpoint(args),
        "read_debug_registers" => read_debug_registers(args),
        "write_debug_register" => write_debug_register(args),
        "read_debug_memory" => read_debug_memory(args),
        "write_debug_memory" => write_debug_memory(args),
        "step_debug_target" => step_debug_target(args),
        "run_debug_to_breakpoint" => run_debug_to_breakpoint(args),
        "read_execution_timeline" => read_execution_timeline(args),
        "trace_back_to_register_write" => trace_back_to_register_write(args),
        _ => Err(format!("{tool} is not implemented in this build")),
    }
}

fn list_devices(args: &Json) -> Result<Json, String> {
    let mut issues = Vec::new();
    if let Some(address) = validation::remote_address(args) {
        if !validation::is_valid_remote_address(&address) {
            issues.push(validation::issue_json(&validation::remote_address_issue()));
        }
    }
    if !issues.is_empty() {
        return Err(schema_issues("list_instrumentation_devices", issues));
    }
    let pending_cleanup = runtime::retry_pending();
    let mut client = runtime::Client::start().map_err(|reason| {
        runtime_failure("list_instrumentation_devices", device_diagnostics(args), &redact_provider_text(&reason, &request_secrets(args)))
    })?;
    let remote = args.get("remote").cloned().unwrap_or(Null);
    let response = match client.request("devices", obj(vec![("remote", remote)])) {
        Ok(response) => response,
        Err(reason) => {
            let cleanup = client.shutdown(false);
            let cleanup = cleanup_summary(cleanup, &client);
            runtime::retain_pending(client);
            let reason = join_cleanup_messages([Some(reason), cleanup].into_iter().flatten());
            return Err(runtime_failure("list_instrumentation_devices", device_diagnostics(args), &reason));
        }
    };
    let cleanup = client.shutdown(false);
    let shutdown_cleanup = cleanup_summary(cleanup, &client);
    if !client.is_closed() {
        runtime::retain_pending(client);
    }
    let mut result = response.result;
    let inventory_cleanup = cleanup_string(get(&result, "cleanup_error"));
    if let Obj(fields) = &mut result {
        let mut errors = pending_cleanup;
        if let Some(error) = inventory_cleanup { errors.push(error); }
        if let Some(error) = shutdown_cleanup { errors.push(error); }
        fields.insert("cleanup_error".into(), errors.is_empty().then_some(Null).unwrap_or_else(|| s(&errors.join("; "))));
    }
    Ok(result)
}

fn list_processes(args: &Json) -> Result<Json, String> {
    let mut issues = Vec::new();
    if let Some(address) = validation::remote_address(args) {
        if !validation::is_valid_remote_address(&address) {
            issues.push(validation::issue_json(&validation::remote_address_issue()));
        }
    }
    if validation::selects_both_device_and_remote(args) {
        issues.push(validation::issue_json(&validation::both_device_and_remote_issue()));
    }
    if validation::selects_neither_device_nor_remote(args) {
        issues.push(validation::issue_json(&validation::neither_device_nor_remote_issue()));
    }
    if !issues.is_empty() {
        return Err(schema_issues("list_instrumentation_processes", issues));
    }
    let window = match paging::window(args) {
        Ok(window) => window,
        Err(issue) => return Err(schema_issues("list_instrumentation_processes", vec![validation::issue_json(&issue)])),
    };
    let pending_cleanup = runtime::retry_pending();
    let device_id = selected_device(args, "list_instrumentation_processes")?;
    let mut client = runtime::Client::start().map_err(|reason| {
        runtime_failure("list_instrumentation_processes", remote_selection_diagnostics(args), &redact_provider_text(&reason, &request_secrets(args)))
    })?;
    let remote = args.get("remote").cloned().unwrap_or(Null);
    let response = match client.request("processes", obj(vec![
        ("device_id", s(&device_id)),
        ("remote", remote),
    ])) {
        Ok(response) => response,
        Err(reason) => {
            let cleanup = client.shutdown(false);
            let cleanup = cleanup_summary(cleanup, &client);
            runtime::retain_pending(client);
            let reason = join_cleanup_messages([Some(reason), cleanup].into_iter().flatten());
            return Err(runtime_failure("list_instrumentation_processes", remote_selection_diagnostics(args), &reason));
        }
    };
    let cleanup = client.shutdown(false);
    let shutdown_cleanup = cleanup_summary(cleanup, &client);
    if !client.is_closed() {
        runtime::retain_pending(client);
    }
    let mut result = response.result;
    if window.requested() {
        let mut listed = match get(&result, "processes") {
            Arr(items) => items.clone(),
            _ => Vec::new(),
        };
        paging::order_by_process_id(&mut listed);
        let page = window.apply(listed);
        if let Obj(fields) = &mut result {
            fields.insert("processes".into(), arr(page.items));
            fields.insert("total_processes".into(), num(page.total));
            fields.insert("truncated".into(), bool_json(page.truncated));
            fields.insert("offset".into(), num(page.offset));
            fields.insert("next_offset".into(), page.next_offset.map(num).unwrap_or(Null));
        }
    }
    let inventory_cleanup = cleanup_string(get(&result, "cleanup_error"));
    if let Obj(fields) = &mut result {
        let mut errors = pending_cleanup;
        if let Some(error) = inventory_cleanup { errors.push(error); }
        if let Some(error) = shutdown_cleanup { errors.push(error); }
        fields.insert("cleanup_error".into(), errors.is_empty().then_some(Null).unwrap_or_else(|| s(&errors.join("; "))));
    }
    Ok(result)
}

fn start_session(args: &Json) -> Result<Json, String> {
    let mut issues = Vec::new();
    if let Some(address) = validation::remote_address(args) {
        if !validation::is_valid_remote_address(&address) {
            issues.push(validation::issue_json(&validation::remote_address_issue()));
        }
    }
    if let Some(issue) = validation::start_session_issue(args) {
        issues.push(validation::issue_json(&issue));
    }
    if !issues.is_empty() {
        return Err(schema_issues("start_instrumentation_session", issues));
    }
    let mode = required_text(args, "mode")?;
    if mode != "attach" && mode != "spawn" {
        return Err(input_error("start_instrumentation_session", "[\"mode\"]", "invalid_value", "Expected attach or spawn."));
    }
    let policy = capture_policy(args, "capture_limits")?;
    let device_id = selected_device(args, "start_instrumentation_session")?;
    let (program, argv, pid) = match mode {
        "attach" => {
            if args.get("program").is_ok() || args.get("argv").is_ok() {
                return Err(input_error("start_instrumentation_session", "[\"mode\"]", "invalid_value", "Attach requires pid and rejects program and argv."));
            }
            (None, Vec::new(), Some(required_u32(args, "pid")?))
        }
        "spawn" => {
            if args.get("pid").is_ok() {
                return Err(input_error("start_instrumentation_session", "[\"pid\"]", "invalid_value", "Spawn requires program and rejects pid."));
            }
            (Some(required_text(args, "program")?.to_owned()), optional_string_array(args, "argv")?, None)
        }
        _ => unreachable!(),
    };
    let mut runtime_client = runtime::Client::start().map_err(|reason| {
        runtime_failure("start_instrumentation_session", session_diagnostics(args, mode), &redact_provider_text(&reason, &request_secrets(args)))
    })?;
    let mut start_fields = vec![
        ("mode", s(mode)),
        ("device_id", s(&device_id)),
        ("capture_limits", policy.json()),
        ("remote", args.get("remote").cloned().unwrap_or(Null)),
    ];
    if let Some(program) = &program {
        start_fields.push(("program", s(program)));
        start_fields.push(("argv", arr(argv.iter().map(|value| s(value)).collect())));
    }
    if let Some(pid) = pid {
        start_fields.push(("pid", num(pid as u64)));
    }
    let started = match runtime_client.request("start", obj(start_fields)) {
        Ok(response) => response,
        Err(reason) => {
            let cleanup = cleanup_summary(runtime_client.shutdown(false), &runtime_client);
            let reason = join_cleanup_messages([Some(reason), cleanup].into_iter().flatten());
            if !runtime_client.is_closed() {
                runtime::retain_pending(runtime_client);
            }
            return Err(runtime_failure("start_instrumentation_session", session_diagnostics(args, mode), &reason));
        }
    };
    let pid = match started.result.get("pid") {
        Ok(Num(value)) => match value.parse::<u32>() {
            Ok(pid) => pid,
            Err(_) => {
                let cleanup = cleanup_summary(runtime_client.shutdown(false), &runtime_client);
                let reason = join_cleanup_messages([
                    Some("The instrumentation runtime returned a process identifier outside the supported range.".to_owned()),
                    cleanup,
                ].into_iter().flatten());
                if !runtime_client.is_closed() { runtime::retain_pending(runtime_client); }
                return Err(runtime_failure("start_instrumentation_session", session_diagnostics(args, mode), &reason));
            }
        },
        _ => {
            let cleanup = cleanup_summary(runtime_client.shutdown(false), &runtime_client);
            let reason = join_cleanup_messages([
                Some("The instrumentation runtime did not return a process identifier for the attached target.".to_owned()),
                cleanup,
            ].into_iter().flatten());
            if !runtime_client.is_closed() { runtime::retain_pending(runtime_client); }
            return Err(runtime_failure("start_instrumentation_session", session_diagnostics(args, mode), &reason));
        }
    };
    let actual_device_id = started.result.get("device_id").and_then(Json::text).unwrap_or(&device_id).to_owned();
    let process_name = started.result.get("target_name").and_then(Json::text).unwrap_or("unknown process");
    let target_label = if mode == "spawn" {
        program.clone().unwrap_or_else(|| process_name.to_owned())
    } else if process_name == format!("pid {pid}") {
        process_name.to_owned()
    } else {
        format!("{process_name} (pid {pid})")
    };
    let id = engine::new_id();
    let session = Session {
        id: id.clone(),
        device_id: actual_device_id,
        mode: mode.to_owned(),
        target_label,
        pid,
        runtime: runtime_client,
        policy,
        scripts: BTreeMap::new(),
        messages: VecDeque::new(),
        captured_bytes: 0,
        messages_truncated: false,
        target_resume_observed: mode != "spawn",
        detached: false,
    };
    let observation = session_observation(&session);
    sessions().lock().unwrap_or_else(|poison| poison.into_inner())
        .insert(id, Arc::new(Mutex::new(session)));
    Ok(observation)
}

fn load_script(args: &Json) -> Result<Json, String> {
    if let Some(issue) = validation::script_source_issue(args) {
        return Err(schema_issues("load_instrumentation_script", vec![validation::issue_json(&issue)]));
    }
    let session_id = required_text(args, "session_id")?.to_owned();
    if let Some(error) = runtime_unavailable("load_instrumentation_script", Some(&session_id)) {
        return Err(error);
    }
    let source_kind = required_text(args, "source_kind")?;
    {
        let Some(handle) = session_handle(&session_id) else {
            return Err(unknown_session_error("load_instrumentation_script", &session_id));
        };
        let session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
        if session.detached {
            return Err(unknown_session_error("load_instrumentation_script", &session_id));
        }
    }
    let (source, original_bytes, source_path) = match source_kind {
        "inline" => {
            if args.get("path").is_ok() {
                return Err(input_error("load_instrumentation_script", "[\"path\"]", "invalid_value", "Inline source rejects path."));
            }
            let source = required_text(args, "source")?.to_owned();
            let bytes = source.as_bytes().to_vec();
            (source, bytes, None)
        }
        "file" => {
            if args.get("source").is_ok() {
                return Err(input_error("load_instrumentation_script", "[\"source\"]", "invalid_value", "File source rejects source."));
            }
            let path = required_text(args, "path")?.to_owned();
            match std::fs::metadata(&path) {
                Ok(metadata) if !metadata.is_file() => return Err(input_error("load_instrumentation_script", "[\"path\"]", "invalid_value", &format!("Cannot read instrumentation script file {path}: it is not a regular file."))),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(input_error("load_instrumentation_script", "[\"path\"]", "invalid_value", &format!("Cannot read instrumentation script file {path}: no file exists there."))),
                Err(error) => return Err(script_file_error("load_instrumentation_script", &path, error)),
            }
            let bytes = std::fs::read(&path).map_err(|error| script_file_error("load_instrumentation_script", &path, error))?;
            let source = String::from_utf8_lossy(&bytes).into_owned();
            (source, bytes, Some(path))
        }
        _ => return Err(input_error("load_instrumentation_script", "[\"source_kind\"]", "invalid_value", "Expected inline or file.")),
    };
    let source_sha256 = crate::cdp_client::sha256_hex(&original_bytes);
    let loaded_source_sha256 = crate::cdp_client::sha256_hex(source.as_bytes());
    let invalid_utf8 = loaded_source_sha256 != source_sha256;
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("load_instrumentation_script", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    refresh_liveness(&mut session);
    if session.detached {
        return Err(unknown_session_error("load_instrumentation_script", &session_id));
    }
    let script_id = engine::new_id();
    let loaded = match session.runtime.request("load", obj(vec![
        ("script_id", s(&script_id)),
        ("source", s(&source)),
    ])) {
        Ok(response) => response,
        Err(reason) => {
            // A script the target refused to run is a failure of the target;
            // a script the interpreter could not read is a failure of the
            // script. The two are reported apart, so a caller knows whether to
            // correct the script or to look at the target.
            let script_reason = reason.strip_prefix("The script could not be evaluated: ").unwrap_or(reason.as_str());
            return Err(if script_runtime_failure(script_reason) {
                runtime_failure("load_instrumentation_script", selector_diagnostics(&session.device_id), &reason)
            } else {
                script_failure("load_instrumentation_script", &reason)
            });
        }
    };
    // The runtime names the script it loaded; the answer carries that name
    // rather than a second one built here.
    let name = text(&loaded.result, "name").map(str::to_owned).unwrap_or_else(|| format!("rea-{script_id}"));
    let load_events = loaded.events.iter().filter(|event| text(event, "script_id") == Some(script_id.as_str())).count();
    let events_truncated = loaded.events_truncated;
    let retained_events = capture_runtime_events(&mut session, loaded.events, events_truncated);
    let messages: Vec<Json> = retained_events.into_iter()
        .filter(|message| text(message, "script_id") == Some(script_id.as_str()))
        .collect();
    let script_messages_truncated = events_truncated || messages.len() < load_events;
    let entry = ScriptEntry {
        id: script_id.clone(),
        name,
        source_kind: source_kind.to_owned(),
        source_path: source_path.clone(),
        source_sha256: source_sha256.clone(),
    };
    session.scripts.insert(script_id.clone(), entry);
    let mut result = obj(vec![
        ("capture_limits", session.policy.json()),
        ("script_id", s(&script_id)),
        ("source_kind", s(source_kind)),
        ("source_path", source_path.as_deref().map_or(Null, s)),
        ("source_sha256", s(&source_sha256)),
        ("messages", arr(messages)),
        ("messages_truncated", bool_json(script_messages_truncated)),
    ]);
    let mut raw_result = Null;
    let mut limitations = base_limitations();
    if invalid_utf8 {
        raw_result = obj(vec![("source_representation", obj(vec![
            ("encoding", s("utf8")),
            ("decoding", s("replacement")),
            ("loaded_source_sha256", s(&loaded_source_sha256)),
        ]))]);
        limitations.push("Invalid UTF-8 in the selected script file was decoded with replacement characters. source_sha256 identifies the original file bytes; raw_result.source_representation.loaded_source_sha256 identifies the UTF-8 encoding of the string passed to the instrumentation runtime.".into());
    }
    if let Obj(fields) = &mut result {
        fields.insert("source_kind".into(), s(source_kind));
    }
    let parameters = obj(vec![("session_id", s(&session_id))]);
    Ok(instrumentation_evidence("load_instrumentation_script", parameters, result, raw_result, limitations))
}

fn resume_session(args: &Json) -> Result<Json, String> {
    let session_id = required_text(args, "session_id")?.to_owned();
    if let Some(error) = runtime_unavailable("resume_instrumentation_session", Some(&session_id)) {
        return Err(error);
    }
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("resume_instrumentation_session", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    refresh_liveness(&mut session);
    if session.mode != "spawn" || session.target_resume_observed || session.detached {
        return Err(input_error("resume_instrumentation_session", "[\"session_id\"]", "invalid_value", "Select a paused process spawned by this session."));
    }
    session.runtime.request("resume", obj(Vec::new())).map_err(|reason| {
        runtime_failure("resume_instrumentation_session", selector_diagnostics(&session.device_id), &reason)
    })?;
    session.target_resume_observed = true;
    Ok(obj(vec![("state", s("running"))]))
}

fn unload_script(args: &Json) -> Result<Json, String> {
    let session_id = required_text(args, "session_id")?.to_owned();
    let script_id = required_text(args, "script_id")?.to_owned();
    if let Some(error) = runtime_unavailable("unload_instrumentation_script", Some(&session_id)) {
        return Err(error);
    }
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("unload_instrumentation_script", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    if !session.scripts.contains_key(&script_id) {
        return Err(unknown_script_error("unload_instrumentation_script", &script_id));
    }
    let unloaded = session.runtime.request("unload", obj(vec![
        ("script_id", s(&script_id)),
    ])).map_err(|reason| {
        runtime_failure("unload_instrumentation_script", selector_diagnostics(&session.device_id), &reason)
    })?;
    let _ = capture_runtime_events(&mut session, unloaded.events, unloaded.events_truncated);
    session.scripts.remove(&script_id);
    Ok(obj(vec![("unloaded", Bool(true))]))
}

fn session_status(args: &Json) -> Result<Json, String> {
    let session_id = required_text(args, "session_id")?.to_owned();
    if let Some(error) = runtime_unavailable("instrumentation_session_status", Some(&session_id)) {
        return Err(error);
    }
    let detail = optional_text(args, "detail").unwrap_or("complete");
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("instrumentation_session_status", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    refresh_liveness(&mut session);
    let result = status_result(&session);
    let evidence = instrumentation_evidence(
        "instrumentation_session_status",
        obj(vec![("session_id", s(&session_id))]),
        result,
        Null,
        base_limitations(),
    );
    if detail == "summary" {
        Ok(status_summary(evidence))
    } else {
        Ok(evidence)
    }
}

fn close_session(args: &Json) -> Result<Json, String> {
    let session_id = required_text(args, "session_id")?.to_owned();
    if let Some(error) = runtime_unavailable("close_instrumentation_session", Some(&session_id)) {
        return Err(error);
    }
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("close_instrumentation_session", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    let resume_paused = session.mode == "spawn" && !session.target_resume_observed && !session.detached;
    let trace_id = session.runtime.trace_id();
    let closed = session.runtime.shutdown(resume_paused).map_err(|reason| {
        let message = format!("Unable to detach the instrumentation runtime: {reason}");
        runtime_failure("close_instrumentation_session", selector_diagnostics(&session.device_id), &message)
    })?;
    let _ = capture_runtime_events(&mut session, closed.events, closed.events_truncated);
    let cleanup = cleanup_string(&cleanup_error(&closed.result));
    if !matches!(closed.result.get("closed"), Ok(Bool(true))) {
        let error = cleanup.unwrap_or_else(|| "Instrumentation session cleanup is incomplete; retry close_instrumentation_session.".into());
        return Err(runtime_failure("close_instrumentation_session", selector_diagnostics(&session.device_id), &error));
    }
    // The session leaves the registry. The timeline it recorded stays on the
    // disk and stays readable, and its identifier is named in the answer so
    // the caller can still address it.
    drop(session);
    sessions().lock().unwrap_or_else(|poison| poison.into_inner()).remove(&session_id);
    Ok(obj(vec![
        ("target_state", s("unknown")),
        ("trace_id", trace_id.map_or(Null, |value| s(&value))),
    ]))
}

// ---------------------------------------------------------------------------
// The debugger surface
//
// These tools work on the target an instrumentation session already holds.
// They never attach a second tracer: the session's own trap layer owns the
// one trace, and every stop, register and byte they report comes from it.
// ---------------------------------------------------------------------------

/// Run one debugger operation on the session the caller named.
fn debugger_operation(
    operation: &str,
    runtime_operation: &str,
    args: &Json,
    fields: Vec<(&str, Json)>,
) -> Result<Json, String> {
    let session_id = required_text(args, "session_id")?.to_owned();
    if let Some(error) = runtime_unavailable(operation, Some(&session_id)) {
        return Err(error);
    }
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error(operation, &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    refresh_liveness(&mut session);
    if session.detached {
        return Err(unknown_session_error(operation, &session_id));
    }
    let device_id = session.device_id.clone();
    // The session is held across the operation and the registry is not: a
    // run to a breakpoint waits for the target, up to a minute, and every
    // other session of the service keeps answering while it waits.
    let response = session.runtime.request(runtime_operation, obj(fields.clone())).map_err(|reason| {
        runtime_failure(operation, selector_diagnostics(&device_id), &reason)
    })?;
    let mut parameters = vec![("session_id", s(&session_id))];
    parameters.extend(fields);
    let raw_result = obj(vec![
        ("result", response.result.clone()),
        ("events", Arr(response.events.clone())),
        ("events_truncated", bool_json(response.events_truncated)),
    ]);
    Ok(instrumentation_evidence(operation, obj(parameters), response.result.clone(), raw_result, debugger_limitations()))
}

/// Arm one user breakpoint at an address or at a symbol.
fn set_debug_breakpoint(args: &Json) -> Result<Json, String> {
    let mut fields = Vec::new();
    for key in ["breakpoint_id", "address", "symbol", "module"] {
        if let Ok(value) = args.get(key) {
            fields.push((key, value.clone()));
        }
    }
    debugger_operation("set_debug_breakpoint", "set_breakpoint", args, fields)
}

/// Take one user breakpoint out again.
fn clear_debug_breakpoint(args: &Json) -> Result<Json, String> {
    let breakpoint_id = get(args, "breakpoint_id").clone();
    debugger_operation("clear_debug_breakpoint", "clear_breakpoint", args, vec![("breakpoint_id", breakpoint_id)])
}

/// Read the register file of the target at its current stop.
fn read_debug_registers(args: &Json) -> Result<Json, String> {
    debugger_operation("read_debug_registers", "read_registers", args, Vec::new())
}

/// Write one register of the stopped target.
fn write_debug_register(args: &Json) -> Result<Json, String> {
    let register = get(args, "register").clone();
    let value = get(args, "value").clone();
    debugger_operation("write_debug_register", "write_register", args, vec![
        ("register", register),
        ("value", value),
    ])
}

/// Read the memory of the target at its current stop.
fn read_debug_memory(args: &Json) -> Result<Json, String> {
    let address = get(args, "address").clone();
    let length = get(args, "length").clone();
    debugger_operation("read_debug_memory", "read_memory", args, vec![
        ("address", address),
        ("length", length),
    ])
}

/// Write bytes into the memory of the stopped target.
fn write_debug_memory(args: &Json) -> Result<Json, String> {
    let address = get(args, "address").clone();
    let bytes = get(args, "bytes").clone();
    debugger_operation("write_debug_memory", "write_memory", args, vec![
        ("address", address),
        ("bytes", bytes),
    ])
}

/// Single-step the target one instruction.
fn step_debug_target(args: &Json) -> Result<Json, String> {
    debugger_operation("step_debug_target", "step", args, Vec::new())
}

/// Continue the target until it reaches a breakpoint.
fn run_debug_to_breakpoint(args: &Json) -> Result<Json, String> {
    let timeout_ms = get(args, "timeout_ms").clone();
    debugger_operation("run_debug_to_breakpoint", "run_to_breakpoint", args, vec![("timeout_ms", timeout_ms)])
}

/// Read the recorded execution timeline from a cursor.
///
/// The timeline is named by the session that recorded it or by the trace
/// identifier it carries. With neither, the stored timelines are listed.
fn read_execution_timeline(args: &Json) -> Result<Json, String> {
    let trace_id = optional_text(args, "trace_id").map(str::to_owned);
    let session_id = optional_text(args, "session_id").map(str::to_owned);
    let since = optional_number(args, "since")?.unwrap_or(0);
    let limit = optional_number(args, "limit")?.unwrap_or(trace::DEFAULT_PAGE as u64).clamp(1, trace::MAX_PAGE as u64) as usize;
    if let Some(trace_id) = trace_id {
        // The trace identifier names one trace under the data root. A name
        // that carries a path is refused here, before the store is asked
        // to read it, so the call never reaches outside the root the
        // service owns.
        if let Err(reason) = trace::validate_trace_id(&trace_id) {
            return Err(input_error("read_execution_timeline", "[\"trace_id\"]", "invalid_value", &reason));
        }
        // A name that names no stored trace is an argument the caller got
        // wrong, and the refusal names it. A trace that is stored but
        // cannot be read is a capability that is unavailable, and it keeps
        // that class: a caller must not be told that its argument was bad
        // when the disk is what refused.
        if !trace::store().exists(&trace_id) {
            return Err(input_error(
                "read_execution_timeline",
                "[\"trace_id\"]",
                "invalid_value",
                &format!("No trace {trace_id} is stored under the data root."),
            ));
        }
        let page = trace::store().read(&trace_id, since, limit).map_err(|reason| {
            capability_error("read_execution_timeline", "The stored execution timeline".to_owned(), &reason)
        })?;
        return Ok(instrumentation_evidence(
            "read_execution_timeline",
            obj(vec![("trace_id", s(&trace_id)), ("since", num(since)), ("limit", num(limit as u64))]),
            trace::page_json(&page),
            Null,
            timeline_limitations(),
        ));
    }
    if let Some(session_id) = session_id {
        if let Some(error) = runtime_unavailable("read_execution_timeline", Some(&session_id)) {
            return Err(error);
        }
        let Some(handle) = session_handle(&session_id) else {
            return Err(unknown_session_error("read_execution_timeline", &session_id));
        };
        let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(trace_id) = session.runtime.trace_id() else {
            return Err(input_error(
                "read_execution_timeline",
                "[\"session_id\"]",
                "invalid_value",
                "This instrumentation session has no execution timeline.",
            ));
        };
        // The session's own runtime reads the timeline, so the page the
        // caller receives is the page the session's store holds.
        let page = session.runtime.request("timeline", obj(vec![
            ("since", num(since)),
            ("limit", num(limit as u64)),
        ])).map_err(|reason| {
            capability_error("read_execution_timeline", "The session execution timeline".to_owned(), &reason)
        })?;
        return Ok(instrumentation_evidence(
            "read_execution_timeline",
            obj(vec![("session_id", s(&session_id)), ("trace_id", s(&trace_id)), ("since", num(since)), ("limit", num(limit as u64))]),
            page.result,
            Null,
            timeline_limitations(),
        ));
    }
    let listed = trace::store().list();
    let footprint = trace::store().footprint();
    Ok(instrumentation_evidence(
        "read_execution_timeline",
        obj(vec![("selection", s("stored traces"))]),
        obj(vec![
            ("traces", trace::list_json(&listed)),
            ("footprint", trace::footprint_json(&footprint)),
        ]),
        Null,
        timeline_limitations(),
    ))
}

/// Go back to the last write of one register and, when the caller asks for
/// it, write the value it held back into the target.
fn trace_back_to_register_write(args: &Json) -> Result<Json, String> {
    let register = get(args, "register").clone();
    let cursor = get(args, "cursor").clone();
    let apply = get(args, "apply").clone();
    let trace_id = get(args, "trace_id").clone();
    // The cursor and the trace identifier are read here, before the runtime
    // is asked to do anything. A write-back changes the live target, so an
    // argument that cannot be read must never reach it: the refusal comes
    // first, and the target is left alone.
    if !matches!(cursor, Null) {
        if let Err(reason) = parse_sequence(&cursor) {
            return Err(input_error("trace_back_to_register_write", "[\"cursor\"]", "invalid_value", &reason));
        }
    }
    if let Some(named) = optional_text(args, "trace_id") {
        if let Err(reason) = trace::validate_trace_id(named) {
            return Err(input_error("trace_back_to_register_write", "[\"trace_id\"]", "invalid_value", &reason));
        }
    }
    debugger_operation("trace_back_to_register_write", "trace_back", args, vec![
        ("register", register),
        ("cursor", cursor),
        ("apply", apply),
        ("trace_id", trace_id),
    ])
}

/// The limits of what this build's debugger surface establishes.
fn debugger_limitations() -> Vec<String> {
    vec![
        "Native breakpoints, register access and memory access are implemented for x86_64 Linux; on another platform this surface reports the observation only.".into(),
        "The traced thread is the one the session attached; a target with further threads is not followed into them.".into(),
        "A register write and a memory write change the target in place; the recorded timeline is the record of the change, not a rollback of it.".into(),
    ]
}

/// The limits of what a recorded timeline establishes.
fn timeline_limitations() -> Vec<String> {
    vec![
        "The timeline records what this service observed: the stops, the steps and the writes it performed. Events the target produced between two observations are attributed to the observation, not to one instruction.".into(),
        "A register write is attributed to the instruction that made it only when the analyst single-stepped that instruction.".into(),
        "The timeline is a record of this session; it is not a snapshot of the target's whole execution.".into(),
    ]
}

fn instrument(args: &Json) -> Result<Json, String> {
    let mut issues = Vec::new();
    if let Some(address) = validation::remote_address(args) {
        if !validation::is_valid_remote_address(&address) {
            issues.push(validation::issue_json(&validation::remote_address_issue()));
        }
    }
    if let Some(issue) = validation::instrument_issue(args) {
        issues.push(validation::issue_json(&issue));
    }
    if !issues.is_empty() {
        return Err(schema_issues("run_instrumentation_script", issues));
    }
    let source_kind = required_text(args, "source_kind")?.to_owned();
    if source_kind != "inline" && source_kind != "file" {
        return Err(input_error("run_instrumentation_script", "[\"source_kind\"]", "invalid_value", "Expected inline or file."));
    }
    let duration_ms = optional_u64(args, "duration_ms")?.unwrap_or(1_000);
    if source_kind == "file" {
        let path = required_text(args, "path")?;
        match std::fs::metadata(path) {
            Ok(metadata) if !metadata.is_file() => return Err(input_error("run_instrumentation_script", "[\"path\"]", "invalid_value", &format!("Cannot read instrumentation script file {path}: it is not a regular file."))),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(input_error("run_instrumentation_script", "[\"path\"]", "invalid_value", &format!("Cannot read instrumentation script file {path}: no file exists there."))),
            Err(error) => return Err(script_file_error("run_instrumentation_script", path, error)),
        }
        std::fs::File::open(path).map_err(|error| script_file_error("run_instrumentation_script", path, error))?;
    }
    if let Some(error) = runtime_unavailable_with("run_instrumentation_script", device_diagnostics(args)) {
        return Err(error);
    }
    let session = start_session(args)?;
    let session_id = field(&session, "session_id")?.to_owned();
    let mut script_fields = vec![("session_id", s(&session_id)), ("source_kind", s(&source_kind))];
    if let Ok(source) = args.get("source") { script_fields.push(("source", source.clone())); }
    if let Ok(path) = args.get("path") { script_fields.push(("path", path.clone())); }
    let script_args = obj(script_fields);
    let loaded = match load_script(&script_args) {
        Ok(value) => value,
        Err(error) => {
            let close_args = obj(vec![("session_id", s(&session_id))]);
            return Err(operation_with_cleanup_failure(error, close_session(&close_args), &session_id));
        }
    };
    let source_result = get(&loaded, "normalized_result").clone();
    if optional_text(args, "mode") == Some("spawn") {
        let resume_args = obj(vec![("session_id", s(&session_id))]);
        if let Err(error) = resume_session(&resume_args) {
            let close_args = obj(vec![("session_id", s(&session_id))]);
            return Err(operation_with_cleanup_failure(error, close_session(&close_args), &session_id));
        }
    }
    std::thread::sleep(Duration::from_millis(duration_ms));
    let status_args = obj(vec![("session_id", s(&session_id))]);
    let observed_status = session_handle(&session_id).map(|handle| {
        let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
        refresh_liveness(&mut session);
        status_result(&session)
    });
    let mut status = match observed_status {
        Some(status) => status,
        None => {
            let close_args = obj(vec![("session_id", s(&session_id))]);
            return Err(operation_with_cleanup_failure(
                unknown_session_error("run_instrumentation_script", &session_id),
                close_session(&close_args),
                &session_id,
            ));
        }
    };
    let close_result = close_session(&status_args);
    let cleanup_error = match close_result {
        Ok(_) => Null,
        Err(error) => s(&error_reason(&error)),
    };
    let parameters = instrument_parameters(args, &session_id, field(&session, "device_id")?);
    if let Obj(fields) = &mut status {
        fields.insert("source_kind".into(), s(&source_kind));
        fields.insert("source_path".into(), args.get("path").cloned().unwrap_or(Null));
        fields.insert("source_sha256".into(), get(&source_result, "source_sha256").clone());
        fields.insert("cleanup_error".into(), cleanup_error);
    }
    Ok(instrumentation_evidence("run_instrumentation_script", parameters, status, Null, base_limitations()))
}

fn observe_native_calls(args: &Json) -> Result<Json, String> {
    if let Some(error) = runtime_unavailable("observe_native_calls", optional_text(args, "session_id")) {
        return Err(error);
    }
    let breakpoints = args.get("breakpoints").map_err(|_| {
        input_error("observe_native_calls", "[\"breakpoints\"]", "required", "Expected a breakpoint list.")
    })?;
    let requested = breakpoints.array().map_err(|_| {
        input_error("observe_native_calls", "[\"breakpoints\"]", "invalid_value", "Expected an array of native breakpoints.")
    })?;
    if requested.is_empty() {
        return Err(input_error("observe_native_calls", "[\"breakpoints\"]", "invalid_value", "At least one native breakpoint is required."));
    }
    let duration_ms = optional_u64(args, "duration_ms")?.unwrap_or(10_000).clamp(100, 600_000);
    let max_events = optional_u64(args, "max_events")?.unwrap_or(1_000).clamp(1, 100_000) as usize;
    let argument_registers = optional_u64(args, "argument_registers")?.unwrap_or(4).clamp(0, 8) as usize;
    let backtrace_frames = optional_u64(args, "backtrace_frames")?.unwrap_or(4).clamp(0, 64) as usize;
    // The trace source is REA's own script dialect, not the retired third-party
    // binding's. One Interceptor.attach is emitted per requested breakpoint, in
    // the order the caller listed them, so the engine's hook index (and the
    // breakpoint_index it reports) stays aligned with the request. A function
    // breakpoint resolves by name through the target's symbol table; an
    // Objective-C method request carries its selector and is reported unresolved
    // when the target exports no such name.
    let mut trace_source = String::new();
    for request in requested.iter() {
        let symbol = if text(request, "kind") == Some("objc-method") {
            text(request, "selector").unwrap_or("")
        } else {
            text(request, "name").unwrap_or("")
        };
        let module_literal = match optional_text(request, "module") {
            Some(module) => script_string(module),
            None => "null".to_owned(),
        };
        trace_source.push_str("Interceptor.attach(");
        trace_source.push_str(&module_literal);
        trace_source.push_str(", ");
        trace_source.push_str(&script_string(symbol));
        trace_source.push_str(", null, {argument_registers: ");
        trace_source.push_str(&argument_registers.to_string());
        trace_source.push_str(", backtrace_frames: ");
        trace_source.push_str(&backtrace_frames.to_string());
        trace_source.push_str("});\n");
    }
    // The registry is the service's directory of sessions, not the place a
    // session is worked on. This observation waits for a running target for
    // as long as the caller asked for, so it holds the one session it works
    // on and never the registry: a registry held across that wait would stop
    // every other session of the service from answering.
    let selected_id = {
        let registry = sessions().lock().unwrap_or_else(|poison| poison.into_inner());
        optional_text(args, "session_id").map(str::to_owned).or_else(|| {
            (registry.len() == 1).then(|| registry.keys().next().cloned()).flatten()
        })
    };
    let Some(session_id) = selected_id else {
        return Err(input_error(
            "observe_native_calls",
            "[\"session_id\"]",
            "invalid_value",
            "Native call tracing requires one open instrumentation session. Start a session for the target before requesting function-entry observation.",
        ));
    };
    let Some(handle) = session_handle(&session_id) else {
        return Err(unknown_session_error("observe_native_calls", &session_id));
    };
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    refresh_liveness(&mut session);
    if session.detached {
        return Err(target_unavailable("observe_native_calls", "The selected instrumentation session is detached."));
    }
    let script_id = engine::new_id();
    let source_sha256 = crate::cdp_client::sha256_hex(trace_source.as_bytes());
    let name = format!("rea-{script_id}");
    session.scripts.insert(script_id.clone(), ScriptEntry {
        id: script_id.clone(),
        name,
        source_kind: "inline".into(),
        source_path: None,
        source_sha256: source_sha256.clone(),
    });
    let loaded = match session.runtime.request("load", obj(vec![
        ("script_id", s(&script_id)),
        ("source", s(&trace_source)),
    ])) {
        Ok(response) => response,
        Err(reason) => {
            session.scripts.remove(&script_id);
            return Err(runtime_failure("observe_native_calls", selector_diagnostics(&session.device_id), &reason));
        }
    };
    let mut captured = capture_runtime_events(&mut session, loaded.events, loaded.events_truncated);
    // A spawned target is held at its first stop. The engine observes only a
    // running target, so the session releases it here, mirroring the resume
    // run_instrumentation_script performs after it loads a script.
    if session.mode == "spawn" && !session.target_resume_observed && !session.detached {
        session.runtime.request("resume", obj(Vec::new())).map_err(|reason| {
            let _ = session.runtime.request("unload", obj(vec![("script_id", s(&script_id))]));
            session.scripts.remove(&script_id);
            runtime_failure("observe_native_calls", selector_diagnostics(&session.device_id), &reason)
        })?;
        session.target_resume_observed = true;
    }
    let started = std::time::Instant::now();
    let deadline = started + Duration::from_millis(duration_ms);
    let mut calls = captured.iter().filter(|event| message_kind(event) == Some("call")).count();
    while calls < max_events && std::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
        let polled = match session.runtime.request("poll", obj(Vec::new())) {
            Ok(response) => response,
            Err(reason) => {
                session.detached = true;
                let _ = session.runtime.request("unload", obj(vec![("script_id", s(&script_id))]));
                session.scripts.remove(&script_id);
                return Err(runtime_failure("observe_native_calls", selector_diagnostics(&session.device_id), &reason));
            }
        };
        if matches!(polled.result.get("detached"), Ok(Bool(true))) {
            session.detached = true;
            break;
        }
        let before = captured.len();
        captured.extend(capture_runtime_events(&mut session, polled.events, polled.events_truncated));
        calls += captured[before..].iter().filter(|event| message_kind(event) == Some("call")).count();
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let unloaded = session.runtime.request("unload", obj(vec![("script_id", s(&script_id))])).map_err(|reason| {
        runtime_failure("observe_native_calls", selector_diagnostics(&session.device_id), &reason)
    })?;
    captured.extend(capture_runtime_events(&mut session, unloaded.events, unloaded.events_truncated));
    session.scripts.remove(&script_id);

    // The row's contract names the bound that ends the observation and the fate
    // of the owned process. A target that exited on its own is reported as such;
    // a target still running when the bound is reached is killed, so the owned
    // process does not outlive the observation. An attached target belongs to
    // its launcher and is left running.
    let stopped_by = if session.detached {
        "process-exited"
    } else if calls >= max_events {
        "max-events"
    } else {
        "duration"
    };
    let owned_process_killed = if session.mode == "spawn" && !session.detached {
        match session.runtime.request("kill", obj(Vec::new())) {
            Ok(response) => {
                let _ = capture_runtime_events(&mut session, response.events, response.events_truncated);
                matches!(response.result.get("killed"), Ok(Bool(true)))
            }
            Err(_) => false,
        }
    } else {
        false
    };
    if owned_process_killed {
        session.detached = true;
    }

    let resolutions: BTreeMap<usize, Json> = captured.iter().filter_map(|event| {
        let payload = event.get("payload").ok()?;
        let kind = text(payload, "kind")?;
        if kind != "resolved" && kind != "unresolved" { return None; }
        let index = required_u32(payload, "breakpoint_index").ok()? as usize;
        Some((index, payload.clone()))
    }).collect();
    let breakpoint_results = requested.iter().enumerate().map(|(index, request)| {
        let resolution = resolutions.get(&index);
        obj(vec![
            ("index", num(index as u64)),
            ("request", request.clone()),
            ("resolved", bool_json(resolution.is_some_and(|item| text(item, "kind") == Some("resolved")))),
            ("address", resolution.and_then(|item| item.get("address").ok().cloned()).unwrap_or(Null)),
            ("module", resolution.and_then(|item| item.get("module").ok().cloned()).unwrap_or(Null)),
            ("reason", resolution.and_then(|item| item.get("reason").ok().cloned()).unwrap_or(Null)),
        ])
    }).collect();
    let event_results: Vec<Json> = captured.into_iter().filter(|event| message_kind(event) == Some("call")).collect();
    let limitations: Vec<String> = vec![
        "Function entries are hooked inside the selected target by REA's own instrumentation engine and delivered through the script message channel.".into(),
        "Only exported function addresses resolve by name. Objective-C method requests are reported unresolved: this build reads named function exports and reads no Objective-C runtime method table.".into(),
        "Argument values are captured as pointer-sized values; their types and meanings are not inferred.".into(),
    ];
    let result = obj(vec![
        ("session_id", s(&session_id)),
        ("pid", num(session.pid as u64)),
        ("target", s(&session.target_label)),
        ("breakpoints", arr(breakpoint_results)),
        ("events", arr(event_results.clone())),
        ("event_count", num(event_results.len() as u64)),
        ("duration_ms", num(elapsed_ms)),
        ("max_events", num(max_events as u64)),
        ("stopped_by", s(stopped_by)),
        ("owned_process_killed", bool_json(owned_process_killed)),
        ("messages_truncated", bool_json(session.messages_truncated)),
        ("limitations", arr(limitations.iter().map(|item| s(item)).collect())),
    ]);
    let parameters = obj(vec![
        ("session_id", s(&session_id)),
        ("breakpoints", arr(requested.clone())),
        ("duration_ms", num(duration_ms)),
        ("max_events", num(max_events as u64)),
        ("argument_registers", num(argument_registers as u64)),
        ("backtrace_frames", num(backtrace_frames as u64)),
    ]);
    Ok(instrumentation_evidence("observe_native_calls", parameters, result, Null, limitations))
}

fn message_kind(message: &Json) -> Option<&str> {
    text(message.get("payload").ok()?, "kind")
}

fn capture_runtime_events(session: &mut Session, candidates: Vec<Json>, truncated_by_runtime: bool) -> Vec<Json> {
    if truncated_by_runtime {
        session.messages_truncated = true;
    }
    let batch_scripts: BTreeMap<String, ()> = candidates.iter()
        .filter_map(|candidate| text(candidate, "script_id").map(|id| (id.to_owned(), ())))
        .collect();
    for candidate in candidates {
        let _ = retain_messages(session, std::slice::from_ref(&candidate));
    }
    session.messages.iter()
        .filter(|message| text(message, "script_id").is_some_and(|id| batch_scripts.contains_key(id)))
        .cloned()
        .collect()
}

fn retain_messages(session: &mut Session, candidates: &[Json]) -> (Vec<Json>, bool) {
    let mut retained = Vec::new();
    let mut truncated = false;
    for candidate in candidates {
        let mut candidate = candidate.clone();
        apply_message_limits(&mut candidate, &session.policy);
        let byte_len = candidate.string().as_bytes().len() as u64;
        if byte_len > session.policy.session_bytes {
            truncated = true;
            continue;
        }
        while session.captured_bytes.saturating_add(byte_len) > session.policy.session_bytes {
            let Some(oldest) = session.messages.pop_front() else { break };
            session.captured_bytes = session.captured_bytes.saturating_sub(oldest.string().as_bytes().len() as u64);
            truncated = true;
        }
        session.captured_bytes = session.captured_bytes.saturating_add(byte_len);
        session.messages.push_back(candidate.clone());
        retained.push(candidate);
    }
    session.messages_truncated |= truncated;
    (retained, truncated)
}

fn apply_message_limits(message: &mut Json, policy: &CapturePolicy) {
    let Json::Obj(fields) = message else { return };
    let mut flags = Vec::new();
    if let Some(Json::Str(value)) = fields.get_mut("type") {
        if value.len() as u64 > policy.message_type_bytes {
            *value = truncate_utf8(value, policy.message_type_bytes as usize);
            flags.push(("type_truncated", Bool(true)));
        }
    }
    if let Some(value) = fields.get_mut("payload") {
        // The session declares the shape its captured payloads must respect.
        // A payload outside the declared node count, depth or byte budget is
        // degraded in place: the bounded walk keeps as much of the observed
        // payload as the budget allows and clips the rest, and the bound it
        // reached is named, so a caller can tell a clipped payload from a
        // small one. The observation is never discarded whole - the base's
        // graceful degradation is the contract - and the clipped result never
        // exceeds the declared budget, because a clip placeholder is not
        // pushed where it would not be counted (see bounded_json_visit).
        let maximum = policy.session_bytes.saturating_sub(MESSAGE_METADATA_BYTES);
        let bounded = bounded_json_value(value, maximum, policy);
        *value = bounded.value;
        if bounded.truncated {
            flags.push(("payload_truncated", Bool(true)));
            if let Some(limit) = bounded.limit {
                flags.push(("payload_capture_limit", s(limit)));
            }
        }
    }
    for key in ["description", "stack", "file_name"] {
        if let Some(Json::Str(value)) = fields.get_mut(key) {
            if value.len() as u64 > policy.message_text_bytes {
                *value = truncate_utf8(value, policy.message_text_bytes as usize);
                let flag = match key { "description" => "description_truncated", "stack" => "stack_truncated", _ => "file_name_truncated" };
                flags.push((flag, Bool(true)));
            }
        }
    }
    for (key, value) in flags { fields.insert(key.into(), value); }
}

fn truncate_utf8(value: &str, maximum: usize) -> String {
    if value.len() <= maximum { return value.to_owned(); }
    let mut end = 0usize;
    for (offset, character) in value.char_indices() {
        let next = offset + character.len_utf8();
        if next > maximum { break; }
        end = next;
    }
    value[..end].to_owned()
}

struct BoundedJson {
    value: Json,
    truncated: bool,
    limit: Option<&'static str>,
}

fn bounded_json_value(value: &Json, maximum_bytes: u64, policy: &CapturePolicy) -> BoundedJson {
    let mut remaining_nodes = policy.json_nodes;
    let mut bounded = bounded_json_visit(value, maximum_bytes, 0, &mut remaining_nodes, policy);
    let bytes = bounded.value.string().as_bytes().len() as u64;
    if bytes > maximum_bytes {
        bounded.value = Null;
        bounded.truncated = true;
        bounded.limit.get_or_insert("payload_bytes");
    }
    bounded
}

fn bounded_json_visit(
    value: &Json,
    budget: u64,
    depth: u64,
    remaining_nodes: &mut u64,
    policy: &CapturePolicy,
) -> BoundedJson {
    if *remaining_nodes == 0 {
        return clipped_json("json_nodes");
    }
    *remaining_nodes -= 1;
    if depth > policy.json_depth {
        return clipped_json("json_depth");
    }
    if budget < 8 {
        return clipped_json("payload_bytes");
    }
    match value {
        Null | Bool(_) | Num(_) => {
            if value.string().as_bytes().len() as u64 > budget {
                clipped_json("payload_bytes")
            } else {
                BoundedJson { value: value.clone(), truncated: false, limit: None }
            }
        }
        Str(text) => {
            let (text, truncated) = truncate_json_string(text, budget.saturating_sub(2));
            BoundedJson {
                value: s(&text),
                truncated,
                limit: truncated.then_some("payload_bytes"),
            }
        }
        Arr(items) => {
            let mut output = Vec::new();
            let mut used_bytes = 2u64;
            let mut limit = None;
            for item in items {
                let separator_bytes = u64::from(!output.is_empty());
                let remaining = budget.saturating_sub(used_bytes + separator_bytes + 1);
                if remaining < 8 {
                    limit.get_or_insert("payload_bytes");
                    break;
                }
                let bounded = bounded_json_visit(item, remaining, depth + 1, remaining_nodes, policy);
                if bounded.truncated && matches!(bounded.value, Null) {
                    // The visit that returned this placeholder stopped at a
                    // budget boundary without taking a node slot, so pushing
                    // it would let the result exceed the declared node count
                    // by one. The clipped array ends where the budget ends;
                    // the message flags name the bound that clipped it.
                    limit.get_or_insert(bounded.limit.unwrap_or("payload_bytes"));
                    break;
                }
                let item_bytes = bounded.value.string().as_bytes().len() as u64;
                if item_bytes > remaining {
                    limit.get_or_insert("payload_bytes");
                    break;
                }
                output.push(bounded.value);
                used_bytes = used_bytes.saturating_add(separator_bytes + item_bytes);
                if bounded.truncated {
                    limit.get_or_insert(bounded.limit.unwrap_or("payload_bytes"));
                    break;
                }
            }
            if output.len() < items.len() {
                limit.get_or_insert("payload_bytes");
            }
            BoundedJson {
                value: arr(output),
                truncated: limit.is_some(),
                limit,
            }
        }
        Obj(fields) => {
            let mut output = BTreeMap::new();
            let mut used_bytes = 2u64;
            let mut entries = 0u64;
            let mut limit = None;
            for (raw_key, item) in fields {
                let separator_bytes = if entries > 0 { 1 } else { 0 };
                let key_limit = budget.saturating_sub(used_bytes + separator_bytes + 10);
                let (key, key_truncated) = truncate_json_string(raw_key, key_limit.saturating_sub(2));
                if key_truncated {
                    limit.get_or_insert("payload_bytes");
                    break;
                }
                if output.contains_key(&key) {
                    limit.get_or_insert("unrepresentable");
                    break;
                }
                let key_bytes = json_string_byte_length(&key).saturating_add(1);
                let remaining = budget.saturating_sub(used_bytes + separator_bytes + key_bytes + 1);
                if remaining < 8 {
                    limit.get_or_insert("payload_bytes");
                    break;
                }
                let bounded = bounded_json_visit(item, remaining, depth + 1, remaining_nodes, policy);
                if bounded.truncated && matches!(bounded.value, Null) {
                    // The visit that returned this placeholder stopped at a
                    // budget boundary without taking a node slot, so inserting
                    // it would let the result exceed the declared node count
                    // by one. The clipped object ends where the budget ends;
                    // the message flags name the bound that clipped it.
                    limit.get_or_insert(bounded.limit.unwrap_or("payload_bytes"));
                    break;
                }
                let item_bytes = bounded.value.string().as_bytes().len() as u64;
                if item_bytes > remaining {
                    limit.get_or_insert("payload_bytes");
                    break;
                }
                output.insert(key, bounded.value);
                entries += 1;
                used_bytes = used_bytes.saturating_add(separator_bytes + key_bytes + item_bytes);
                if bounded.truncated {
                    limit.get_or_insert(bounded.limit.unwrap_or("payload_bytes"));
                    break;
                }
            }
            BoundedJson {
                value: Json::Obj(output.into()),
                truncated: limit.is_some(),
                limit,
            }
        }
    }
}

fn clipped_json(limit: &'static str) -> BoundedJson {
    BoundedJson { value: Null, truncated: true, limit: Some(limit) }
}

fn json_string_byte_length(value: &str) -> u64 {
    Json::Str(value.to_owned()).string().as_bytes().len() as u64
}

fn truncate_json_string(value: &str, maximum_content_bytes: u64) -> (String, bool) {
    let mut output = String::new();
    let mut used = 0u64;
    for character in value.chars() {
        let character_bytes = json_string_byte_length(&character.to_string()).saturating_sub(2);
        if used.saturating_add(character_bytes) > maximum_content_bytes {
            return (output, true);
        }
        output.push(character);
        used += character_bytes;
    }
    (output, false)
}

fn session_observation(session: &Session) -> Json {
    let state = session_state(session);
    obj(vec![
        ("capture_limits", session.policy.json()),
        ("session_id", s(&session.id)),
        ("device_id", s(&session.device_id)),
        ("state", s(state)),
        ("target", s(&session.target_label)),
        ("pid", num(session.pid as u64)),
        ("mode", s(&session.mode)),
        // The execution timeline the session records into. The identifier is
        // named here so a reader can address the timeline directly, and the
        // reason is named when the timeline could not be opened.
        ("trace_id", session.runtime.trace_id().map_or(Null, |value| s(&value))),
        ("trace_error", session.runtime.trace_error().map_or(Null, |value| s(&value))),
    ])
}

fn status_result(session: &Session) -> Json {
    let support = session.runtime.trap_support();
    obj(vec![
        ("capture_limits", session.policy.json()),
        ("session_id", s(&session.id)),
        ("device_id", s(&session.device_id)),
        ("state", s(session_state(session))),
        ("target", s(&session.target_label)),
        ("pid", num(session.pid as u64)),
        ("mode", s(&session.mode)),
        ("scripts", arr(session.scripts.values().map(|script| obj(vec![
            ("script_id", s(&script.id)),
            ("name", s(&script.name)),
            ("source_kind", s(&script.source_kind)),
            ("source_path", script.source_path.clone().as_deref().map_or(Null, s)),
            ("source_sha256", s(&script.source_sha256)),
        ])).collect())),
        ("hooks", session.runtime.hook_json()),
        ("hooks_armed", bool_json(session.runtime.hooks_armed())),
        ("target_held", bool_json(session.runtime.target_held())),
        ("target_alive", bool_json(session.runtime.target_alive())),
        ("trap_support", obj(vec![
            ("supported", bool_json(support.supported)),
            ("reason", support.reason.map_or(Null, s)),
        ])),
        ("messages", arr(session.messages.iter().cloned().collect())),
        ("messages_truncated", bool_json(session.messages_truncated)),
    ])
}

fn session_state(session: &Session) -> &'static str {
    if session.detached {
        "detached"
    } else if session.mode == "spawn" && !session.target_resume_observed {
        "paused"
    } else {
        "running"
    }
}

fn refresh_liveness(session: &mut Session) {
    if session.detached {
        return;
    }
    match session.runtime.request("poll", obj(Vec::new())) {
        Ok(response) => {
            if matches!(response.result.get("detached"), Ok(Bool(true))) {
                session.detached = true;
            }
            let _ = capture_runtime_events(session, response.events, response.events_truncated);
        }
        Err(_) => session.detached = true,
    }
}

fn instrument_parameters(args: &Json, session_id: &str, device_id: &str) -> Json {
    let mut fields = vec![
        ("session_id", s(session_id)),
        ("device_id", s(device_id)),
        ("mode", get(args, "mode").clone()),
    ];
    if let Ok(limits) = args.get("capture_limits") {
        fields.push(("capture_limits", limits.clone()));
    }
    if let Ok(pid) = args.get("pid") {
        fields.push(("pid", pid.clone()));
    }
    if let Ok(program) = args.get("program") {
        fields.push(("program", program.clone()));
    }
    if let Ok(argv) = args.get("argv") {
        fields.push(("argv", argv.clone()));
    }
    if let Ok(remote) = args.get("remote") {
        let mut safe = vec![("address", get(remote, "address").clone())];
        for key in ["origin", "keepalive_interval"] {
            if let Ok(value) = remote.get(key) {
                safe.push((key, value.clone()));
            }
        }
        fields.push(("remote", obj(safe)));
    }
    obj(fields)
}

fn status_summary(evidence: Json) -> Json {
    let evidence_id = text(&evidence, "evidence_id").unwrap_or_default().to_owned();
    let parent_digest = evidence_id.strip_prefix("ev_").unwrap_or_default().to_owned();
    let provider = get(&evidence, "provider").clone();
    let parameters = get(&evidence, "parameters").clone();
    let result = get(&evidence, "normalized_result");
    let messages = result.get("messages").and_then(Json::array).map_or(0, |rows| rows.len());
    let mut summary = result.clone();
    if let Obj(fields) = &mut summary {
        fields.remove("messages");
        fields.insert("messages_retained".into(), num(messages as u64));
    }
    let limitations = match get(&evidence, "limitations") {
        Json::Arr(items) => {
            let mut values = items.clone();
            values.push(s(&format!("Message payloads remain in complete parent Evidence {evidence_id}; export_evidence_bundle preserves them.")));
            arr(values)
        }
        _ => arr(Vec::new()),
    };
    let mut projection = obj(vec![
        ("kind", s("summary")),
        ("view", obj(vec![("kind", s("summary"))])),
        ("parent_evidence_id", s(&evidence_id)),
        ("parent_digest", s(&parent_digest)),
        ("parent_operation", s("instrumentation_session_status")),
        ("artifact", Null),
        ("source_provider", provider),
        ("source_parameters", parameters),
        ("summary", summary),
        ("coverage", obj(vec![
            ("status", s("complete-within-view")),
            ("examined", num(1)),
            ("total", num(1)),
            ("next_offset", Null),
            ("exhausted", Bool(true)),
        ])),
        ("limitations", limitations),
        ("unknowns", arr(vec![
            s("This is a captured session observation; querying retained Evidence does not refresh live state or establish target process identity after exit or reuse."),
            s("messages_retained counts queued messages, not all target events. messages_truncated preserves the provider's capture limitation; payload meanings and global event coverage are unknown."),
        ])),
    ]);
    let digest = crate::cdp_client::sha256_hex(projection.string().as_bytes());
    if let Obj(fields) = &mut projection {
        fields.insert("view_digest".into(), s(&digest));
    }
    projection
}

fn instrumentation_evidence(operation: &str, parameters: Json, result: Json, raw_result: Json, limitations: Vec<String>) -> Json {
    let identity = obj(vec![("kind", s("unknown")), ("reason", s("not-observed"))]);
    let subject = obj(vec![("identity", identity), ("name", Null), ("local_path", Null)]);
    let provider = obj(vec![("id", s("rea-instrumentation")), ("name", s("REA instrumentation engine")), ("version", Null)]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation.
    crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.instrumentation-observation")),
        ("operation", s(operation)),
        ("parameters", parameters),
        ("raw_result", raw_result),
        ("normalized_result", result),
        ("confidence", s("observed")),
        ("authority", s("external-service")),
        ("environment", Null),
        ("limitations", arr(limitations.iter().map(|item| s(item)).collect())),
        ("relationship_coverage", Null),
        ("locations", arr(Vec::new())),
        ("evidence_links", arr(Vec::new())),
        ("evidence_format", num(2)),
    ]))
}

fn capture_policy(args: &Json, key: &str) -> Result<CapturePolicy, String> {
    let mut policy = CapturePolicy::default();
    let value = match args.get(key) {
        Ok(value) => value,
        Err(_) => return Ok(policy),
    };
    for (name, slot) in [
        ("session_bytes", &mut policy.session_bytes),
        ("message_type_bytes", &mut policy.message_type_bytes),
        ("message_text_bytes", &mut policy.message_text_bytes),
        ("json_nodes", &mut policy.json_nodes),
        ("json_depth", &mut policy.json_depth),
    ] {
        if let Ok(number) = value.get(name) {
            let raw = match number { Num(raw) => raw, _ => return Err(format!("capture_limits.{name} must be a positive integer")) };
            let parsed = raw.parse::<u64>().map_err(|_| format!("capture_limits.{name} must be a positive integer"))?;
            if parsed == 0 || (name == "json_depth" && parsed > 992) {
                return Err(format!("capture_limits.{name} is outside the allowed range"));
            }
            *slot = parsed;
        }
    }
    Ok(policy)
}

fn selected_device(args: &Json, operation: &str) -> Result<String, String> {
    let _ = operation;
    Ok(optional_text(args, "device_id").unwrap_or("local").to_owned())
}

fn selector_diagnostics(device_id: &str) -> String {
    format!("{{\"device_id\":{}}}", json_string(device_id))
}

/// The diagnostics a session-scoped tool carries when it names a session.
fn session_selector_diagnostics(session_id: Option<&str>) -> String {
    match session_id {
        Some(session_id) => format!("{{\"session_id\":{}}}", json_string(session_id)),
        None => "{}".to_owned(),
    }
}

/// The capability probe for the session-scoped tools.
///
/// A build with no linked runtime cannot open a session, so a session-scoped
/// call would otherwise report an unknown session id that no caller can ever
/// use. The tool reports the missing capability instead. The probe has no side
/// effects and never reports a runtime that is present.
fn runtime_unavailable(operation: &str, session_id: Option<&str>) -> Option<String> {
    runtime_unavailable_with(operation, session_selector_diagnostics(session_id))
}

/// The capability probe for a tool that names its own selection.
///
/// The tool reports itself as the operation, so a caller never sees the name
/// of an inner step it did not ask for.
fn runtime_unavailable_with(operation: &str, diagnostics: String) -> Option<String> {
    runtime::unavailable_reason().map(|reason| capability_error(operation, diagnostics, reason))
}

/// The device inventory names no selection, so its diagnostics stay empty
/// unless the caller selected a remote endpoint.
fn device_diagnostics(args: &Json) -> String {
    if let Some(address) = validation::remote_address(args) {
        return remote_diagnostics(&redact_provider_text(&address, &request_secrets(args)));
    }
    "{}".to_owned()
}

fn remote_diagnostics(address: &str) -> String {
    format!("{{\"remote_address\":{}}}", json_string(address))
}

fn remote_selection_diagnostics(args: &Json) -> String {
    let secrets = request_secrets(args);
    if let Ok(remote) = args.get("remote") {
        if let Ok(address) = remote.get("address").and_then(Json::text) {
            return remote_diagnostics(&redact_provider_text(address, &secrets));
        }
    }
    selector_diagnostics(&redact_provider_text(optional_text(args, "device_id").unwrap_or("local"), &secrets))
}

/// The diagnostics a session names before the provider reports its device.
///
/// The original names the selected device only when the caller named one; a
/// session without a named device reports no selection at all.
fn session_diagnostics(args: &Json, mode: &str) -> String {
    let _ = mode;
    let secrets = request_secrets(args);
    if let Ok(remote) = args.get("remote") {
        if let Ok(address) = remote.get("address").and_then(Json::text) {
            return remote_diagnostics(&redact_provider_text(address, &secrets));
        }
    }
    match optional_text(args, "device_id") {
        Some(device_id) => selector_diagnostics(&redact_provider_text(device_id, &secrets)),
        None => "{}".to_owned(),
    }
}

fn cleanup_error(result: &Json) -> Json {
    match result.get("cleanup_errors").and_then(Json::array) {
        Ok(errors) if !errors.is_empty() => s(&errors.iter().filter_map(|item| item.text().ok()).collect::<Vec<_>>().join("; ")),
        _ => Null,
    }
}

fn cleanup_string(value: &Json) -> Option<String> {
    match value {
        Str(value) if !value.is_empty() => Some(value.clone()),
        _ => None,
    }
}

fn cleanup_summary(result: Result<runtime::Response, String>, client: &runtime::Client) -> Option<String> {
    let failure = match result {
        Ok(response) => cleanup_string(&cleanup_error(&response.result)),
        Err(error) => Some(error),
    };
    failure.or_else(|| (!client.is_closed()).then(|| "Instrumentation cleanup remains pending; retry cleanup when the provider is available.".into()))
}

fn join_cleanup_messages(messages: impl IntoIterator<Item = String>) -> String {
    messages.into_iter().filter(|message| !message.is_empty()).collect::<Vec<_>>().join("; ")
}

fn operation_with_cleanup_failure(primary: String, cleanup: Result<Json, String>, session_id: &str) -> String {
    match cleanup {
        Ok(_) => primary,
        Err(error) => format!("{primary}; cleanup incomplete for session {session_id}: {}", error_reason(&error)),
    }
}

fn error_reason(error: &str) -> String {
    let Ok(parsed) = crate::parse(error) else { return error.to_owned() };
    parsed.get("error")
        .and_then(|value| value.get("details"))
        .and_then(|value| value.get("reason"))
        .and_then(Json::text)
        .map(str::to_owned)
        .unwrap_or_else(|_| error.to_owned())
}

fn script_file_error(operation: &str, path: &str, error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        #[cfg(windows)]
        let code = "EPERM";
        #[cfg(not(windows))]
        let code = if error.raw_os_error() == Some(1) { "EPERM" } else { "EACCES" };
        return access_denied_error(operation, path, code);
    }
    input_error(operation, "[\"path\"]", "invalid_value", &format!("Cannot read instrumentation script file {path}: {error}."))
}

fn access_denied_error(operation: &str, path: &str, system_code: &str) -> String {
    obj(vec![("error", obj(vec![
        ("code", s("access_denied")),
        ("category", s("unavailable")),
        ("message", s("Host filesystem permissions denied read access to the selected path.")),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s("Check the current process's read access to the selected path. Retry with a readable local file."))])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("path", s(path)),
            ("system_code", s(system_code)),
            ("boundary", s("filesystem-read")),
        ])),
    ]))]).string()
}

/// Declared remote token and certificate, longest first, matching the original's secret order.
fn request_secrets(args: &Json) -> Vec<String> {
    let Ok(remote) = args.get("remote") else { return Vec::new(); };
    let mut secrets = Vec::new();
    for key in ["token", "certificate"] {
        if let Ok(Str(value)) = remote.get(key) {
            if !value.is_empty() && !secrets.iter().any(|item| item == value) {
                secrets.push(value.clone());
            }
        }
    }
    secrets.sort_by(|left, right| right.len().cmp(&left.len()));
    secrets
}

fn find_from(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let mut start = from.min(haystack.len());
    while start < haystack.len() && !haystack.is_char_boundary(start) {
        start += 1;
    }
    haystack[start..].find(needle).map(|offset| start + offset)
}

/// Occurrences of the declared secrets, merged where they overlap.
fn explicit_spans(value: &str, secrets: &[String]) -> Vec<(usize, usize)> {
    if secrets.is_empty() {
        return Vec::new();
    }
    let mut next: Vec<Option<usize>> = secrets.iter().map(|literal| value.find(literal)).collect();
    let mut pending: Option<(usize, usize)> = None;
    let mut spans = Vec::new();
    loop {
        let mut selected: Option<usize> = None;
        for (index, position) in next.iter().enumerate() {
            if let Some(start) = *position {
                let earlier = match selected {
                    Some(chosen) => start < next[chosen].unwrap_or(usize::MAX),
                    None => true,
                };
                if earlier {
                    selected = Some(index);
                }
            }
        }
        let Some(selected) = selected else { break };
        let start = next[selected].unwrap();
        let end = start + secrets[selected].len();
        next[selected] = find_from(value, &secrets[selected], start + 1);
        if let Some((pending_start, pending_end)) = pending {
            if start < pending_end {
                pending = Some((pending_start, pending_end.max(end)));
                continue;
            }
            spans.push((pending_start, pending_end));
        }
        pending = Some((start, end));
    }
    if let Some(span) = pending {
        spans.push(span);
    }
    spans
}

/// Replace declared secrets, then keep the first 4096 JSON-string content bytes.
///
/// The original does this once in the provider error. The replacement is not
/// searched again, so a secret that occurs inside `[redacted]` stays there.
fn redact_provider_text(input: &str, secrets: &[String]) -> String {
    const MAXIMUM_BYTES: u64 = 4096;
    const REPLACEMENT: &str = "[redacted]";
    let replacement_bytes = json_string_byte_length(REPLACEMENT).saturating_sub(2);
    let mut output = String::new();
    let mut output_bytes = 0u64;
    let mut cursor = 0usize;
    let keep = |end: usize, output: &mut String, cursor: &mut usize, output_bytes: &mut u64| -> bool {
        for character in input[*cursor..].chars() {
            let character_len = character.len_utf8();
            if *cursor + character_len > end {
                break;
            }
            let character_bytes = json_string_byte_length(&character.to_string()).saturating_sub(2);
            if output_bytes.saturating_add(character_bytes) > MAXIMUM_BYTES {
                return false;
            }
            output.push(character);
            *output_bytes += character_bytes;
            *cursor += character_len;
        }
        *cursor == end
    };
    for (start, end) in explicit_spans(input, secrets) {
        if !keep(start, &mut output, &mut cursor, &mut output_bytes) {
            return output;
        }
        if output_bytes.saturating_add(replacement_bytes) > MAXIMUM_BYTES {
            return output;
        }
        output.push_str(REPLACEMENT);
        output_bytes += replacement_bytes;
        cursor = end;
    }
    let _ = keep(input.len(), &mut output, &mut cursor, &mut output_bytes);
    output
}

/// A failure of the instrumentation engine itself.
///
/// The engine is REA's own code and it is present in every build, so a
/// failure inside it is an operation that did not complete. It is not a
/// missing capability, and it is not reported as one: the capability probe
/// owns that refusal, and only the probe may use it.
fn runtime_failure(operation: &str, diagnostics: String, reason: &str) -> String {
    let diagnostics = crate::parse(&diagnostics).unwrap_or(Null);
    let remediation = format!(
        "The instrumentation engine could not complete {operation}. Read the reason, check the target and the arguments, and retry. Do not repeat the unchanged call."
    );
    obj(vec![("error", obj(vec![
        ("code", s("operation_failed")),
        ("category", s("operation_failed")),
        ("message", s(reason)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(&remediation))])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("reason", s(reason)),
            ("diagnostics", diagnostics),
        ])),
    ]))]).string()
}

/// A script the interpreter could not read or run.
///
/// This is a failure of the script, not of the target and not of the engine:
/// the script was read, and it does not say what the engine should do.
fn script_failure(operation: &str, reason: &str) -> String {
    let remediation = "Read the script, correct it, and load it again. Do not repeat the unchanged call.";
    obj(vec![("error", obj(vec![
        ("code", s("script_failed")),
        ("category", s("invalid_input")),
        ("message", s(reason)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(&remediation))])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("reason", s(reason)),
        ])),
    ]))]).string()
}

/// A target that is no longer there to be observed.
fn target_unavailable(operation: &str, message: &str) -> String {
    obj(vec![("error", obj(vec![
        ("code", s("target_unavailable")),
        ("category", s("unavailable")),
        ("message", s(message)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(message))])),
        ("details", obj(vec![("operation", s(operation))])),
    ]))]).string()
}

/// The refusal of the capability probe itself.
///
/// This is the only place in the instrumentation family that may answer
/// `capability_unavailable`: the probe asks the engine whether it is present,
/// and only a probe that is told "no" reports the missing capability. The
/// engine is REA's own code and is present in every build, so the probe
/// answers for the engine and never for a third-party provider.
fn capability_error(operation: &str, diagnostics: String, reason: &str) -> String {
    let diagnostics = crate::parse(&diagnostics).unwrap_or(Null);
    let details = obj(vec![
        ("operation", s(operation)),
        ("reason", s(reason)),
        ("diagnostics", diagnostics),
    ]);
    obj(vec![("error", obj(vec![
        ("code", s("capability_unavailable")),
        ("category", s("unsupported_provider")),
        ("message", s(UNAVAILABLE_MESSAGE)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(UNAVAILABLE_MESSAGE))])),
        ("details", details),
    ]))]).string()
}

/// A schema-level refusal: the arguments disagree with the advertised contract.
///
/// The original rejects these before the provider runs, so the refusal
/// carries the schema-admission message.
fn schema_issues(operation: &str, issues: Vec<Json>) -> String {
    let remediation = format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    let summary = format!("The arguments for MCP tool {operation} do not match its advertised input schema.");
    obj(vec![("error", obj(vec![
        ("code", s("invalid_request")),
        ("category", s("invalid_input")),
        ("message", s(&summary)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(&remediation))])),
        ("recovery", obj(vec![
            ("kind", s("inspect_input_contract")),
            ("operation", s(operation)),
        ])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("issues", arr(issues)),
        ])),
    ]))]).string()
}

fn input_error(operation: &str, path: &str, reason: &str, message: &str) -> String {
    let remediation = format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    format!(
        "{{\"error\":{{\"code\":\"invalid_request\",\"category\":\"invalid_input\",\"message\":{},\"retryable\":false,\"remediation\":{{\"action\":{}}},\"recovery\":{{\"kind\":\"inspect_input_contract\",\"operation\":{}}},\"details\":{{\"operation\":{},\"issues\":[{{\"path\":{path},\"reason\":{},\"message\":{}}}]}}}}}}",
        json_string(INPUT_MESSAGE), json_string(&remediation), json_string(operation), json_string(operation), json_string(reason), json_string(message)
    )
}

fn unknown_session_error(operation: &str, session_id: &str) -> String {
    let message = format!("No open instrumentation session {session_id}; start one with start_instrumentation_session.");
    input_error(operation, "[\"session_id\"]", "invalid_value", &message)
}

fn unknown_script_error(operation: &str, script_id: &str) -> String {
    let message = format!("No loaded instrumentation script {script_id} in this session.");
    input_error(operation, "[\"script_id\"]", "invalid_value", &message)
}

fn base_limitations() -> Vec<String> {
    vec![
        "The target operating system and architecture were not reported by this observation.".into(),
    ]
}

fn script_runtime_failure(error: &str) -> bool {
    [
        "Cannot enumerate target modules:",
        "Cannot read target memory:",
        "Cannot write target memory:",
        "Target memory read returned fewer bytes than requested.",
        "Process.getCurrentThreadId requires execution inside the target process.",
    ]
    .iter()
    .any(|prefix| error.starts_with(prefix))
}

// json_depth and json_nodes (the whole-value census helpers whose only
// caller was the capture-limit pre-check) are relocated verbatim to
// review/instrumentation-superseded-capture-limit-precheck-helpers.rs.

fn optional_string_array(args: &Json, key: &str) -> Result<Vec<String>, String> {
    let value = match args.get(key) { Ok(value) => value, Err(_) => return Ok(Vec::new()) };
    value.array()?.iter().map(|item| Ok(item.text()?.to_owned())).collect()
}

fn required_text<'a>(args: &'a Json, key: &str) -> Result<&'a str, String> {
    args.get(key)?.text()
}

fn optional_text<'a>(args: &'a Json, key: &str) -> Option<&'a str> {
    args.get(key).ok()?.text().ok()
}

fn required_u32(args: &Json, key: &str) -> Result<u32, String> {
    let value = args.get(key)?;
    match value {
        Num(number) => number.parse::<u32>().map_err(|_| format!("{key} must be a positive integer")),
        _ => Err(format!("{key} must be a positive integer")),
    }
}

fn optional_u64(args: &Json, key: &str) -> Result<Option<u64>, String> {
    let value = match args.get(key) { Ok(value) => value, Err(_) => return Ok(None) };
    match value {
        Num(number) => number.parse::<u64>().map(Some).map_err(|_| format!("{key} must be an integer")),
        _ => Err(format!("{key} must be an integer")),
    }
}

/// One number the caller named, as a JSON number or as a decimal string.
///
/// The timeline's cursor is a position in a log. A caller that carries it in
/// a string still names the same position.
fn optional_number(args: &Json, key: &str) -> Result<Option<u64>, String> {
    let value = match args.get(key) { Ok(value) => value, Err(_) => return Ok(None) };
    match value {
        Num(number) => number.parse::<u64>().map(Some).map_err(|_| format!("{key} must be an integer")),
        Str(text) => text.trim().parse::<u64>().map(Some).map_err(|_| format!("{key} must be an integer")),
        _ => Err(format!("{key} must be an integer")),
    }
}

/// Read a sequence number the caller named, as a JSON number or as a
/// decimal string.
///
/// A sequence number counts events; it is never an address, so it is read
/// in base ten. A value that is neither is refused by name: the store
/// would otherwise answer about an event the caller never asked for, and a
/// write-back would restore the wrong value into the live target.
fn parse_sequence(value: &Json) -> Result<u64, String> {
    match value {
        Num(number) => number.trim().parse::<u64>()
            .map_err(|_| format!("The sequence number {number} is not an unsigned integer.")),
        Str(text) => text.trim().parse::<u64>()
            .map_err(|_| format!("The sequence number {text} is not an unsigned integer.")),
        _ => Err("The sequence number is not an unsigned integer.".into()),
    }
}

fn field<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value.get(key)?.text()
}

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).ok()?.text().ok()
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    static NULL: OnceLock<Json> = OnceLock::new();
    value.get(key).unwrap_or_else(|_| NULL.get_or_init(|| Null))
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn arr(items: Vec<Json>) -> Json { Arr(items) }
fn s(value: &str) -> Json { Str(value.to_owned()) }
fn num(value: u64) -> Json { Num(value.to_string()) }
fn bool_json(value: bool) -> Json { Bool(value) }
fn json_string(value: &str) -> String { Json::Str(value.to_owned()).string() }

/// Render one value as a string literal the instrumentation script dialect
/// reads. The dialect's tokenizer unescapes \n \r \t and passes any other
/// escaped character through, so only the characters that would otherwise end
/// the literal or escape themselves need quoting here.
fn script_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}
