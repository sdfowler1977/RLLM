use super::*;
use crate::Json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_LIMIT: u64 = 16 * 1024 * 1024;
const MIN_LIMIT: u64 = 7464;
const MAX_LIMIT: u64 = 536_870_887;
const MAX_DESCRIPTOR: u64 = 64 * 1024;
const MAX_CANDIDATES: usize = 256;
const CHALLENGE_LIMIT: usize = 2048;
const REQUEST_TIMEOUT: Duration = Duration::from_millis(25_000);
const SAFE_INT: u64 = 9_007_199_254_740_991;
const LIMIT_CONSTRAINT: &str = "REA_BRIDGE_MAX_REQUEST_BYTES must be a positive decimal integer from 7464 to 536870887 bytes; the default is 16777216 bytes (16 MiB). A value below 7464 bytes cannot carry the largest admitted symbol-name command, and a larger value is refused so the encoded payload plus its framing LF stays one string under Node's single-string ceiling.";
const INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
const INPUT_REMEDIATION: &str = "Read the declared input schema or CLI usage for cutter_command; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
const OUTPUT_MESSAGE: &str = "Analysis returned a result REA could not read. Review the reported details; repeating the unchanged request is not expected to succeed.";
const NO_LIVE: &str = "No REA bridge session in bridge_directory answered. Discovery cannot tell whether Cutter is not running, did not load the REA Python plugin, loaded it but could not publish a session (for example, an unwritable or full bridge directory), or uses another REA_CUTTER_BRIDGE_DIR. Cutter's startup log shows whether the plugin loaded; the bridge does not log a publication failure. Official Cutter 2.5.0 builds have been observed to reject Python plugins, including this one (rizinorg/cutter#3659).";

#[derive(Clone)]
struct Limit { maximum: u64, source: &'static str }
#[derive(Clone)]
struct Descriptor {
    session: String, pid: u64, generation: u64, current_file: Option<String>, version: Option<String>,
    port: u16, token: String, max_request: Option<u64>, source_sha: Option<String>,
}
struct Loaded { descriptors: Vec<Descriptor>, security: &'static str, error: Option<&'static str>, unreadable: usize }
struct SourceClass { kind: &'static str, recovery: Option<String> }
enum WireFail { Timeout, Closed, Auth, Unavailable(String), Oversize }
#[derive(Clone)]
struct PendingCompletion { request_id: String, completion_token: Option<String>, failure: Option<Json> }

pub(super) fn list_sessions(args: &Json) -> Result<Json, String> {
    if let Json::Obj(map) = args {
        if let Some(key) = map.keys().next() { return Err(format!("Unexpected argument {key}")); }
    } else { return Err("Expected object".into()); }
    let limit = match request_limit() { Ok(limit) => limit, Err(error) => return error_result(error) };
    let loaded = load_descriptors();
    if let Some(error) = loaded.error {
        return Ok(discovery(&bridge_directory(), Vec::new(), error, loaded.security, 0, 0));
    }
    let mut sessions = Vec::new();
    let mut mismatches = Vec::new();
    for descriptor in &loaded.descriptors {
        let advertised = descriptor.max_request.unwrap_or(DEFAULT_LIMIT);
        if advertised != limit.maximum {
            if live_hello(descriptor) { mismatches.push(advertised); }
            continue;
        }
        let source = match source_class(descriptor, "list_cutter_sessions") { Ok(source) => source, Err(error) => return error_result(error) };
        match request_json(descriptor, &limit, &status_request(&descriptor.session)) {
            Ok(status) if status_ok(&status, &descriptor.session) => sessions.push(session_record(descriptor, &status, &source)),
            Err((WireFail::Oversize, _)) => return error_result(response_oversize("list_cutter_sessions", &limit)),
            _ => {}
        }
    }
    if let Some(advertised) = mismatches.first().copied() {
        return error_result(mismatch_error("list_cutter_sessions", &limit, advertised, "No status request was sent to the mismatched session."));
    }
    let unanswered = loaded.descriptors.len() - sessions.len();
    let status = if sessions.is_empty() { "no_live_bridge_found" } else { "sessions_found" };
    Ok(discovery(&bridge_directory(), sessions, status, loaded.security, loaded.unreadable, unanswered))
}

pub(super) fn command(args: &Json) -> Result<Json, String> {
    let allowed = ["session_id", "expected_generation", "command", "json"];
    let fields = match args { Json::Obj(map) => map, _ => return Err("Expected object".into()) };
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) { return Err(format!("Unexpected argument {key}")); }
    let session = text(args, "session_id").ok_or("session_id is required")?;
    if !valid_uuid(session) { return Err("session_id must be a UUID".into()); }
    let generation = integer(args, "expected_generation").ok_or("expected_generation is required")?;
    if generation > SAFE_INT { return Err("expected_generation is outside the safe integer range".into()); }
    let cmd = text(args, "command").ok_or("command is required")?;
    if cmd.is_empty() { return Err("command must be at least 1 character".into()); }
    if cmd.contains(['\n', '\r']) {
        return error_result(schema_issue("command", "invalid_value", "A single Rizin command line is required"));
    }
    if field(args, "json").is_some() && boolean(args, "json").is_none() { return Err("json must be a boolean".into()); }
    let wants_json = boolean(args, "json").unwrap_or(false);
    let limit = match request_limit() { Ok(limit) => limit, Err(error) => return error_result(error) };
    let directory = bridge_directory();
    let loaded = load_descriptors();
    if loaded.error == Some("bridge_directory_capacity_exceeded") { return error_result(capacity_exceeded(&directory)); }
    if let Some(error) = loaded.error {
        return error_result(capability_error("cutter", "cutter_command", &format!("Cutter descriptor discovery failed: {error}")));
    }
    let Some(descriptor) = loaded.descriptors.into_iter().find(|item| item.session == session) else { return error_result(stale_gui_session()); };
    let source = match source_class(&descriptor, "cutter_command") { Ok(source) => source, Err(error) => return error_result(error) };
    if source.kind == "modified" { return error_result(modified_refusal(&source)); }
    let advertised = descriptor.max_request.unwrap_or(DEFAULT_LIMIT);
    if advertised != limit.maximum { return error_result(mismatch_error("cutter_command", &limit, advertised, "No command was sent.")); }
    let request_id = uuid()?;
    let request_bytes = match serialize_request(&limit, &descriptor.session, vec![
        ("kind", s("command")), ("request_id", s(&request_id)), ("expected_generation", n(generation)),
        ("command", s(cmd)), ("json", b(wants_json)),
    ]) { Ok(bytes) => bytes, Err(error) => return error_result(error) };
    let status = match request_json(&descriptor, &limit, &status_request(&descriptor.session)) {
        Ok(status) => status,
        Err((WireFail::Oversize, _)) => return error_result(capability_error("cutter", "cutter_command", &response_oversize_reason(&limit))),
        Err((fail, _)) => return error_result(capability_error("cutter", "cutter_command", &wire_message(&fail))),
    };
    if !status_ok(&status, &descriptor.session) {
        return error_result(output_error("The bridge status response did not contain a valid session identity.", Some(auxiliary_status()), None, None));
    }
    let watermark = status.get("completed_connection").ok().and_then(|value| value.text().ok()).unwrap_or("");
    if watermark.len() != 16 || !watermark.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
        return error_result(output_error("The bridge did not provide authenticated proof that earlier connections reached a terminal state.", Some(auxiliary_status()), None, None));
    }
    remember_completed(&descriptor.session, &status);
    if let Err(error) = retry_pending_completions(&descriptor, &limit, &status) { return error_result(error); }
    if let Err(error) = retry_pending(&descriptor, &limit) { return error_result(error); }
    let (command_response, completion_token) = request_json_with_completion(&descriptor, &limit, &request_bytes);
    let mut response = match command_response {
        Ok(response) => response,
        Err((WireFail::Oversize, true)) => return unknown_command(&descriptor, session, generation, cmd, wants_json, &request_id, completion_token.as_deref(), "transport-response-missing", &format!("{}; the command may have completed; do not retry automatically", response_oversize_reason(&limit)), true, Some(limit_object(&limit))),
        Err((fail, true)) => return unknown_command(&descriptor, session, generation, cmd, wants_json, &request_id, completion_token.as_deref(), "transport-response-missing", &format!("{}; the command may have completed; do not retry automatically", wire_message(&fail)), false, None),
        Err((fail, false)) => return error_result(capability_error("cutter", "cutter_command", &wire_message(&fail))),
    };
    if !command_response_ok(&response) {
        return unknown_command(&descriptor, session, generation, cmd, wants_json, &request_id, completion_token.as_deref(), "malformed-bridge-response", "Cutter may have completed the command, but its response was invalid; do not retry automatically", false, None);
    }
    if wants_json { retain_output_integers(&mut response); }
    let execution = execution_state(&response);
    if execution != "unknown" { let _ = acknowledge(&descriptor, &limit, &request_id); }
    else { remember_pending_completion(session, &request_id, completion_token.as_deref(), None); }
    if execution == "not_started" && response.get("error").ok().and_then(|value| value.text().ok()) == Some("active-document-generation-changed") {
        let observed = response.get("document_generation").ok().and_then(json_u64);
        return error_result(generation_error(session, generation, observed));
    }
    let result = command_result(cmd, &descriptor, &response, execution);
    Ok(command_evidence(session, generation, cmd, wants_json, &descriptor, &result, execution))
}

fn status_request(session: &str) -> String { object(vec![("kind", s("status")), ("session_id", s(session))]).string() }
fn session_record(descriptor: &Descriptor, status: &Json, source: &SourceClass) -> Json {
    let mut fields = vec![
        ("session_id", s(&descriptor.session)), ("pid", n(descriptor.pid)),
        ("document_generation", status.get("document_generation").ok().cloned().unwrap_or_else(|| n(descriptor.generation))),
        ("current_file", if status.get("current_file").is_ok() { status.get("current_file").unwrap().clone() } else { option_string(descriptor.current_file.as_deref()) }),
        ("cutter_version", status.get("cutter_version").ok().cloned().filter(|value| !matches!(value, Json::Null)).unwrap_or_else(|| option_string(descriptor.version.as_deref()))),
        ("identity_status", s("partial")), ("bridge_source", s(source.kind)),
    ];
    if let Some(recovery) = &source.recovery { fields.push(("bridge_source_recovery", s(recovery))); }
    object(fields)
}
fn command_result(cmd: &str, descriptor: &Descriptor, response: &Json, execution: &str) -> Json {
    let ok = response.get("ok").ok().and_then(|value| match value { Json::Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
    let truncated = match response.get("output_truncated") {
        Ok(Json::Bool(flag)) => Json::Bool(*flag),
        Ok(_) => Json::Null,
        Err(_) => if execution == "not_started" { b(false) } else { Json::Null },
    };
    object(vec![
        ("command", s(cmd)),
        ("output", response.get("output").ok().cloned().unwrap_or(Json::Null)),
        ("execution_state", s(execution)),
        ("error", if ok { Json::Null } else { response.get("error").ok().cloned().filter(|value| matches!(value, Json::Str(_))).unwrap_or_else(|| s("cutter-command-failed")) }),
        ("message", response.get("message").ok().cloned().filter(|value| matches!(value, Json::Str(_))).unwrap_or(Json::Null)),
        ("output_truncated", truncated),
        ("cutter_version", response.get("cutter_version").ok().cloned().filter(|value| !matches!(value, Json::Null)).unwrap_or_else(|| option_string(descriptor.version.as_deref()))),
        ("current_file", if response.get("current_file").is_ok() { response.get("current_file").unwrap().clone() } else { option_string(descriptor.current_file.as_deref()) }),
        ("document_generation", response.get("document_generation").ok().cloned().filter(|value| matches!(value, Json::Num(_))).unwrap_or(Json::Null)),
        ("identity_status", s("partial")),
    ])
}
fn execution_state(response: &Json) -> &'static str {
    let ok = matches!(response.get("ok"), Ok(Json::Bool(true)));
    let state = response.get("execution_state").ok().and_then(|value| value.text().ok()).unwrap_or("");
    if ok { if state == "complete" { "complete" } else if state == "not_started" { "not_started" } else { "unknown" } }
    else if state == "failed" { "failed" } else if state == "not_started" { "not_started" } else { "unknown" }
}
fn unknown_command(descriptor: &Descriptor, session: &str, generation: u64, cmd: &str, wants_json: bool, request_id: &str, completion_token: Option<&str>, error_code: &str, message: &str, truncated: bool, output_limit: Option<Json>) -> Result<Json, String> {
    let result = object(vec![
        ("command", s(cmd)), ("output", Json::Null), ("execution_state", s("unknown")), ("error", s(error_code)),
        ("message", s(message)), ("output_truncated", if truncated { b(true) } else { Json::Null }),
        ("cutter_version", option_string(descriptor.version.as_deref())), ("current_file", option_string(descriptor.current_file.as_deref())),
        ("document_generation", Json::Null), ("identity_status", s("partial")),
    ]);
    let evidence = command_evidence(session, generation, cmd, wants_json, descriptor, &result, "unknown");
    let resources = arr([s(format!("cutter-session:{session}"))]);
    let failure = output_error("Cutter command completion is unknown; the bound binary remains unavailable until the UI dispatcher confirms this request reached a terminal state.", None, Some((evidence, resources)), output_limit);
    remember_pending_completion(session, request_id, completion_token, Some(failure.clone()));
    error_result(failure)
}
fn command_evidence(session: &str, generation: u64, cmd: &str, wants_json: bool, descriptor: &Descriptor, result: &Json, execution: &str) -> Json {
    let _ = descriptor;
    let raw = result.get("output").ok().cloned().unwrap_or(Json::Null);
    let mut limitations = vec![
        s("Cutter exposes no verified stable identity for the active unsaved document or tab."),
        s("Document identity is partial: the bridge uses a plugin instance UUID and observed generation; a same-path tab switch or reload may not be distinguishable."),
        s("Cutter command effects depend on the Rizin command and active plugins."),
        s("The local IPC protocol is implemented by REA and is not an upstream Cutter API."),
    ];
    if wants_json { limitations.push(s("JSON integer literals outside JavaScript's safe integer range are retained as decimal strings.")); }
    if execution == "unknown" { limitations.push(s("Command completion or its output could not be confirmed; do not retry automatically because the command may have produced partial or persistent effects.")); }
    match result.get("output_truncated") {
        Ok(Json::Bool(true)) => limitations.push(s("The command completed or may have completed, but output exceeded the bridge transport limit and was omitted.")),
        Ok(Json::Null) | Err(_) => limitations.push(s("The bridge did not declare whether output was omitted, so the output may be incomplete.")),
        _ => {}
    }
    if matches!(result.get("document_generation"), Ok(Json::Null) | Err(_)) {
        limitations.push(s("The bridge did not report the document generation after this command; list Cutter sessions again before selecting an expected_generation."));
    }
    let version = result.get("cutter_version").ok().cloned().unwrap_or(Json::Null);
    let provider = object(vec![("id", s("cutter.python-plugin")), ("name", s("Cutter Python plugin")), ("version", version)]);
    let parameters = object(vec![("session_id", s(session)), ("expected_generation", n(generation)), ("command", s(cmd)), ("json", b(wants_json))]);
    let subject_identity = object(vec![("kind", s("unknown")), ("reason", s("not-observed"))]);
    let semantic = object(vec![
        ("subject", subject_identity.clone()), ("provider", provider.clone()), ("analysis_profile", Json::Null),
        ("predicate_type", s("rea.cutter.command-observation")), ("operation", s("cutter_command")), ("parameters", parameters.clone()),
        ("raw_result", raw.clone()), ("normalized_result", result.clone()), ("confidence", s("observed")), ("authority", s("external-service")),
        ("environment", Json::Null), ("limitations", Json::Arr(limitations.clone())), ("relationship_coverage", Json::Null),
        ("locations", Json::Arr(Vec::new())), ("evidence_links", Json::Arr(Vec::new())),
    ]);
    let evidence_id = format!("ev_{}", crate::cdp_client::sha256_hex(crate::evidence_bundle::canonical_json(&semantic).as_bytes()));
    let subject = object(vec![("identity", subject_identity), ("name", Json::Null), ("local_path", Json::Null)]);
    object(vec![
        ("evidence_id", s(evidence_id)), ("evidence_format", n(2u64)), ("subject", subject), ("provider", provider),
        ("analysis_profile", Json::Null), ("predicate_type", s("rea.cutter.command-observation")), ("operation", s("cutter_command")),
        ("parameters", parameters), ("raw_result", raw), ("normalized_result", result.clone()), ("confidence", s("observed")),
        ("authority", s("external-service")), ("environment", Json::Null), ("limitations", Json::Arr(limitations)),
        ("relationship_coverage", Json::Null), ("locations", Json::Arr(Vec::new())), ("evidence_links", Json::Arr(Vec::new())),
    ])
}

fn stale_gui_session() -> Json { input_issue("session_id", "invalid_value", "Cutter bridge session is unavailable or stale; list sessions again and select an available session.", None) }
fn generation_error(session: &str, expected: u64, observed: Option<u64>) -> Json {
    let mut diagnostics = crate::JsonObject::new();
    diagnostics.insert("session_id".into(), s(session));
    diagnostics.insert("expected_generation".into(), n(expected));
    if let Some(observed) = observed { diagnostics.insert("observed_generation".into(), n(observed)); }
    diagnostics.insert("execution_state".into(), s("not_started"));
    input_issue("expected_generation", "invalid_value", "Cutter's active document generation changed. List sessions again and select the current generation.", Some(Json::Obj(diagnostics)))
}
fn schema_issue(path: &str, reason: &str, message: &str) -> Json {
    let issue = object(vec![("path", Json::Arr(vec![s(path)])), ("reason", s(reason)), ("message", s(message))]);
    object(vec![("error", object(vec![
        ("code", s("invalid_request")), ("category", s("invalid_input")),
        ("message", s("The arguments for MCP tool cutter_command do not match its advertised input schema.")),
        ("retryable", b(false)),
        ("remediation", object(vec![("action", s(INPUT_REMEDIATION))])),
        ("recovery", object(vec![("kind", s("inspect_input_contract")), ("operation", s("cutter_command"))])),
        ("details", object(vec![("operation", s("cutter_command")), ("issues", arr([issue]))])),
    ]))])
}
fn input_issue(path: &str, reason: &str, message: &str, diagnostics: Option<Json>) -> Json {
    let issue = object(vec![("path", Json::Arr(vec![s(path)])), ("reason", s(reason)), ("message", s(message))]);
    let mut details = crate::JsonObject::new();
    details.insert("operation".into(), s("cutter_command"));
    details.insert("issues".into(), arr([issue]));
    if let Some(diagnostics) = diagnostics { details.insert("diagnostics".into(), diagnostics); }
    object(vec![("error", object(vec![
        ("code", s("invalid_request")), ("category", s("invalid_input")), ("message", s(INPUT_MESSAGE)), ("retryable", b(false)),
        ("remediation", object(vec![("action", s(INPUT_REMEDIATION))])),
        ("recovery", object(vec![("kind", s("inspect_input_contract")), ("operation", s("cutter_command"))])),
        ("details", Json::Obj(details)),
    ]))])
}
fn output_error(reason: &str, diagnostics: Option<Json>, partial: Option<(Json, Json)>, output_limit: Option<Json>) -> Json {
    let cleanup = partial.is_some();
    let mut details = crate::JsonObject::new();
    details.insert("operation".into(), s("cutter_command"));
    details.insert("reason".into(), s(reason));
    if let Some(diagnostics) = diagnostics { details.insert("diagnostics".into(), diagnostics); }
    if let Some(limit) = output_limit { details.insert("limit".into(), limit); }
    if let Some((evidence, resources)) = partial {
        details.insert("cleanup".into(), s("incomplete"));
        details.insert("resources".into(), resources);
        details.insert("cleanup_reason".into(), s("The exact UI dispatcher completion receipt has not arrived; the dispatched command may still be running."));
        details.insert("execution_failure".into(), s("unreadable_output"));
        details.insert("partial_observation".into(), evidence);
    }
    object(vec![("error", object(vec![
        ("code", s(if cleanup { "cleanup_incomplete" } else { "unreadable_output" })),
        ("category", s("execution_failure")), ("message", s(OUTPUT_MESSAGE)), ("retryable", b(false)),
        ("remediation", object(vec![("action", s(OUTPUT_MESSAGE))])),
        ("details", Json::Obj(details)),
    ]))])
}
fn auxiliary_status() -> Json { object(vec![("auxiliary_operation", s("status"))]) }
fn user_capability(operation: &str, reason: &str, user_message: &str) -> Json {
    object(vec![("error", object(vec![
        ("code", s("capability_unavailable")), ("category", s("unsupported_provider")), ("message", s(user_message)), ("retryable", b(false)),
        ("remediation", object(vec![("action", s(user_message))])),
        ("details", object(vec![("provider_id", s("cutter")), ("operation", s(operation)), ("reason", s(reason))])),
    ]))])
}
fn configuration_error() -> Json {
    let shown = LIMIT_CONSTRAINT.trim_end_matches('.');
    object(vec![("error", object(vec![
        ("code", s("configuration_invalid")), ("category", s("invalid_input")),
        ("message", s(format!("REA configuration is invalid: {shown}."))), ("retryable", b(false)),
        ("remediation", object(vec![("action", s("Correct REA_BRIDGE_MAX_REQUEST_BYTES in the environment that starts REA (your shell or the MCP client's registration), then rerun."))])),
        ("details", object(vec![("settings", arr([object(vec![
            ("setting", s("REA_BRIDGE_MAX_REQUEST_BYTES")),
            ("constraint", s(LIMIT_CONSTRAINT)),
        ])]))])),
    ]))])
}
fn bridge_recovery(limit: &Limit) -> String {
    format!("The effective bridge.max_request_bytes value is {} bytes (source {}; default 16777216, floor 7464, maximum 536870887). It can be changed at runtime with update_analysis_settings. The launch seed is REA_BRIDGE_MAX_REQUEST_BYTES. The Hopper or Cutter bridge keeps the ceiling it started with until that bridge starts again.", limit.maximum, limit.source)
}
fn limit_object(limit: &Limit) -> Json {
    object(vec![
        ("setting", s("bridge.max_request_bytes")), ("effective_value", n(limit.maximum)), ("source", s(limit.source)),
        ("unit", s("bytes")), ("minimum", n(MIN_LIMIT)), ("maximum", n(MAX_LIMIT)), ("applies_at", s("next_operation")),
        ("agent_editable", b(true)), ("scope", s("rea-runtime")),
        ("update_mode", s(if limit.source == "request" { "parameter" } else { "runtime" })), ("pending_restart", b(false)),
    ])
}
fn resource_error(operation: &str, reason: &str, reported: Json, remediation: &str, request_sent: bool, limit: Option<&Limit>) -> Json {
    let mut details = crate::JsonObject::new();
    details.insert("operation".into(), s(operation));
    details.insert("resource".into(), s("transport"));
    details.insert("reason".into(), s(reason));
    details.insert("reported_limits".into(), reported);
    details.insert("request_sent".into(), b(request_sent));
    if let Some(limit) = limit { details.insert("limit".into(), limit_object(limit)); }
    object(vec![("error", object(vec![
        ("code", s("resource_constraint")), ("category", s("resource_constraint")), ("message", s(reason)), ("retryable", b(false)),
        ("remediation", object(vec![("action", s(remediation))])), ("details", Json::Obj(details)),
    ]))])
}
fn mismatch_error(operation: &str, limit: &Limit, advertised: u64, sent: &str) -> Json {
    let recovery = bridge_recovery(limit);
    let reason = format!("The Cutter bridge ceiling is {advertised} bytes and the REA client ceiling is {} bytes. {sent} An out-of-band Cutter process defaults to 16777216 bytes when REA_BRIDGE_MAX_REQUEST_BYTES is unset. {recovery}", limit.maximum);
    resource_error(operation, &reason, object(vec![("bridge_max_request_bytes", n(advertised)), ("client_max_request_bytes", n(limit.maximum))]), &recovery, false, Some(limit))
}
fn oversize_request(limit: &Limit, payload: usize) -> Json {
    let recovery = bridge_recovery(limit);
    let reason = format!("Cutter request exceeds its authenticated frame limit of {} bytes; no command was sent. {recovery}", limit.maximum);
    resource_error("cutter_command", &reason, object(vec![("max_request_bytes", n(limit.maximum)), ("payload_bytes", n(payload as u64))]), &recovery, false, Some(limit))
}
fn response_oversize_reason(limit: &Limit) -> String {
    format!("Cutter bridge response exceeded its framed transport limit of {} bytes. {}", limit.maximum, bridge_recovery(limit))
}
fn response_oversize(operation: &str, limit: &Limit) -> Json {
    let recovery = bridge_recovery(limit);
    resource_error(operation, &response_oversize_reason(limit), object(vec![("max_request_bytes", n(limit.maximum))]), &recovery, true, Some(limit))
}
fn capacity_exceeded(dir: &str) -> Json {
    let reason = "Cutter descriptor discovery exceeded its candidate budget of 256 descriptors; no command was sent. This release has no runtime override.";
    let remediation = "Reduce the number of Cutter bridge descriptors in the bridge directory. This budget of 256 descriptors has no runtime override. Descriptor files above 65536 bytes are skipped, and at most 8 descriptors are probed at once; those caps also have no runtime override.";
    let mut details = crate::JsonObject::new();
    details.insert("operation".into(), s("cutter_command"));
    details.insert("resource".into(), s("transport"));
    details.insert("reason".into(), s(reason));
    details.insert("reported_limits".into(), object(vec![("max_descriptor_candidates", n(256u64)), ("bridge_directory", s(dir))]));
    details.insert("request_sent".into(), b(false));
    object(vec![("error", object(vec![
        ("code", s("resource_constraint")), ("category", s("resource_constraint")), ("message", s(reason)), ("retryable", b(false)),
        ("remediation", object(vec![("action", s(remediation))])), ("details", Json::Obj(details)),
    ]))])
}
fn discovery(dir: &str, sessions: Vec<Json>, status: &str, security: &str, unreadable: usize, unanswered: usize) -> Json {
    let mut limitations = Vec::new();
    if status == "no_live_bridge_found" { limitations.push(s(NO_LIVE)); }
    if status == "no_live_bridge_found" || status == "sessions_found" {
        if unreadable > 0 {
            let noun = if unreadable == 1 { "candidate" } else { "candidates" };
            let pronoun = if unreadable == 1 { "it describes a Cutter session" } else { "they describe Cutter sessions" };
            limitations.push(s(format!("{unreadable} descriptor {noun} in bridge_directory could not be read (removed, not a private regular file, unreadable, oversized, malformed, or not matching its file name). Whether {pronoun} is unknown.")));
        }
        if unanswered > 0 {
            let noun = if unanswered == 1 { "session" } else { "sessions" };
            let verb = if unanswered == 1 { "is" } else { "are" };
            limitations.push(s(format!("{unanswered} published {noun} in bridge_directory did not return a valid status (stale after Cutter exited, unresponsive, or an incompatible bridge version) and {verb} not listed.")));
        }
    }
    object(vec![("sessions", Json::Arr(sessions)), ("bridge_directory", s(dir)), ("discovery_status", s(status)), ("bridge_directory_security", s(security)), ("limitations", Json::Arr(limitations))])
}
fn option_string(value: Option<&str>) -> Json { value.map(s).unwrap_or(Json::Null) }

fn request_limit() -> Result<Limit, Json> {
    // A bound operation keeps the ceiling it accepted. The snapshot override wins over the launch seed, including an invalid one.
    if let Some(maximum) = runtime_request_override() {
        return Ok(Limit { maximum, source: "runtime" });
    }
    match std::env::var("REA_BRIDGE_MAX_REQUEST_BYTES") {
        Err(_) => Ok(Limit { maximum: DEFAULT_LIMIT, source: "default" }),
        Ok(value) => match parse_limit(&value) {
            Some(maximum) => Ok(Limit { maximum, source: "setting" }),
            None => Err(configuration_error()),
        },
    }
}
fn runtime_request_override() -> Option<u64> {
    let request = object(vec![("settings", arr([s("bridge.max_request_bytes")]))]);
    let report = crate::procedures::call("inspect_analysis_settings", &request).ok()?;
    let row = report.get("settings").ok()?.array().ok()?.first()?;
    if row.get("source").ok().and_then(|value| value.text().ok()) != Some("runtime") {
        return None;
    }
    match row.get("value") {
        Ok(Json::Num(raw)) => parse_limit(raw),
        _ => None,
    }
}
fn parse_limit(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) || value.starts_with('0') { return None; }
    let parsed: u64 = value.parse().ok()?;
    (MIN_LIMIT..=MAX_LIMIT).contains(&parsed).then_some(parsed)
}
fn bridge_directory() -> String {
    if let Ok(configured) = std::env::var("REA_CUTTER_BRIDGE_DIR") {
        if !configured.is_empty() {
            if configured == "~" { return home_string(); }
            if let Some(suffix) = configured.strip_prefix("~/") { return join_home(suffix); }
            if cfg!(windows) { if let Some(suffix) = configured.strip_prefix("~\\") { return join_home(suffix); } }
            return configured;
        }
    }
    if cfg!(windows) { if let Some(local) = nonempty_env("LOCALAPPDATA") { return PathBuf::from(local).join("REA").join("CutterBridge").display().to_string(); } }
    PathBuf::from(home_string()).join(".cache").join("rea").join("cutter-bridge").display().to_string()
}
fn join_home(suffix: &str) -> String { PathBuf::from(home_string()).join(suffix).display().to_string() }
fn home_string() -> String { home().display().to_string() }
fn home() -> PathBuf {
    if cfg!(windows) {
        if let Some(value) = nonempty_env("USERPROFILE") { return PathBuf::from(value); }
        if let (Some(drive), Some(path)) = (nonempty_env("HOMEDRIVE"), nonempty_env("HOMEPATH")) { return PathBuf::from(format!("{drive}{path}")); }
        if let Some(value) = nonempty_env("HOME") { return PathBuf::from(value); }
    } else if let Some(value) = nonempty_env("HOME").or_else(|| nonempty_env("USERPROFILE")) { return PathBuf::from(value); }
    PathBuf::new()
}
fn nonempty_env(key: &str) -> Option<String> { std::env::var(key).ok().filter(|value| !value.is_empty()) }
fn valid_uuid(value: &str) -> bool {
    if value.eq_ignore_ascii_case("00000000-0000-0000-0000-000000000000") || value.eq_ignore_ascii_case("ffffffff-ffff-ffff-ffff-ffffffffffff") { return true; }
    let bytes = value.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|index| bytes[*index] != b'-') { return false; }
    for (index, byte) in bytes.iter().enumerate() {
        if [8, 13, 18, 23].contains(&index) { continue; }
        if !byte.is_ascii_hexdigit() { return false; }
        if index == 14 && !matches!(byte.to_ascii_lowercase(), b'1'..=b'8') { return false; }
        if index == 19 && !matches!(byte.to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b') { return false; }
    }
    true
}
fn candidate_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("cutter-") else { return false };
    let Some((pid, tail)) = rest.split_once('-') else { return false };
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) { return false; }
    let Some(id) = tail.strip_suffix(".json") else { return false };
    id.len() == 36 && id.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}
fn load_descriptors() -> Loaded {
    let directory = bridge_directory();
    let info = match fs::symlink_metadata(&directory) {
        Ok(info) => info,
        Err(error) if error.kind() == ErrorKind::NotFound => return Loaded { descriptors: Vec::new(), security: "not_checked", error: None, unreadable: 0 },
        Err(_) => return Loaded { descriptors: Vec::new(), security: "not_checked", error: Some("bridge_directory_unavailable"), unreadable: 0 },
    };
    if !info.is_dir() || info.file_type().is_symlink() {
        return Loaded { descriptors: Vec::new(), security: "not_private", error: Some("bridge_directory_insecure"), unreadable: 0 };
    }
    let security = if cfg!(windows) {
        match windows_private_acl(Path::new(&directory)) {
            Ok(true) => "private_verified",
            Ok(false) => return Loaded { descriptors: Vec::new(), security: "not_private", error: Some("bridge_directory_insecure"), unreadable: 0 },
            Err(()) => return Loaded { descriptors: Vec::new(), security: "unverified_platform_acl", error: Some("bridge_directory_insecure"), unreadable: 0 },
        }
    } else { match posix_private(&info) { Ok(()) => "private_verified", Err(security) => return Loaded { descriptors: Vec::new(), security, error: Some("bridge_directory_insecure"), unreadable: 0 } } };
    let mut names = Vec::new();
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(_) => return Loaded { descriptors: Vec::new(), security: "not_checked", error: Some("bridge_directory_unavailable"), unreadable: 0 },
    };
    for entry in entries {
        let entry = match entry { Ok(entry) => entry, Err(_) => return Loaded { descriptors: Vec::new(), security: "not_checked", error: Some("bridge_directory_unavailable"), unreadable: 0 } };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !candidate_name(&name) { continue; }
        if names.len() == MAX_CANDIDATES {
            return Loaded { descriptors: Vec::new(), security, error: Some("bridge_directory_capacity_exceeded"), unreadable: 0 };
        }
        names.push(name);
    }
    let mut descriptors = Vec::new();
    for name in &names {
        if let Some(descriptor) = read_descriptor(Path::new(&directory), name) { descriptors.push(descriptor); }
    }
    let unreadable = names.len() - descriptors.len();
    Loaded { descriptors, security, error: None, unreadable }
}
#[cfg(unix)]
fn posix_private(info: &fs::Metadata) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    if info.uid() != unsafe { geteuid() } || info.mode() & 0o077 != 0 { Err("not_private") } else { Ok(()) }
}
#[cfg(not(unix))]
fn posix_private(_info: &fs::Metadata) -> Result<(), &'static str> { Ok(()) }
fn read_descriptor(directory: &Path, name: &str) -> Option<Descriptor> {
    let path = directory.join(name);
    let info = fs::symlink_metadata(&path).ok()?;
    if !info.is_file() || info.file_type().is_symlink() || info.len() > MAX_DESCRIPTOR { return None; }
    #[cfg(unix)]
    { use std::os::unix::fs::MetadataExt; if info.mode() & 0o077 != 0 || info.uid() != unsafe { geteuid() } { return None; } }
    #[cfg(windows)]
    { if !matches!(windows_private_acl(&path), Ok(true)) { return None; } }
    let bytes = fs::read(&path).ok()?;
    if bytes.len() as u64 > MAX_DESCRIPTOR { return None; }
    let raw = std::str::from_utf8(&bytes).ok()?;
    let value = crate::parse(raw).ok()?;
    let session = value.get("session_id").ok()?.text().ok()?.to_owned();
    if !valid_uuid(&session) { return None; }
    let pid = json_u64(value.get("pid").ok()?)?;
    if pid == 0 { return None; }
    let generation = json_u64(value.get("document_generation").ok()?)?;
    if value.get("identity_status").ok()?.text().ok()? != "partial" { return None; }
    let current_file = required_optional_text(&value, "current_file")?;
    let version = required_optional_text(&value, "cutter_version")?;
    if value.get("host").ok()?.text().ok()? != "127.0.0.1" { return None; }
    let port = u16::try_from(json_u64(value.get("port").ok()?)?).ok()?;
    if port == 0 { return None; }
    let token = value.get("token").ok()?.text().ok()?.to_owned();
    if token.len() < 20 { return None; }
    let max_request = match value.get("max_request_bytes") { Err(_) => None, Ok(value) => Some(json_u64(value).filter(|number| *number >= 1)?) };
    let source_sha = match value.get("bridge_source_sha256") {
        Err(_) => None,
        Ok(Json::Null) => None,
        Ok(Json::Str(sha)) if sha.len() == 64 && sha.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) => Some(sha.clone()),
        _ => return None,
    };
    if name != format!("cutter-{pid}-{session}.json") { return None; }
    Some(Descriptor { session, pid, generation, current_file, version, port, token, max_request, source_sha })
}
fn required_optional_text(value: &Json, key: &str) -> Option<Option<String>> {
    match value.get(key).ok()? { Json::Null => Some(None), Json::Str(text) => Some(Some(text.clone())), _ => None }
}
fn json_u64(value: &Json) -> Option<u64> {
    let Json::Num(raw) = value else { return None };
    if raw != "0" && (raw.starts_with('0') || !raw.bytes().all(|byte| byte.is_ascii_digit())) { return None; }
    let number = raw.parse::<u64>().ok()?;
    (number <= SAFE_INT).then_some(number)
}
fn source_class(descriptor: &Descriptor, operation: &str) -> Result<SourceClass, Json> {
    let Some(advertised) = descriptor.source_sha.as_deref() else {
        return Ok(SourceClass { kind: "unknown", recovery: Some(unknown_recovery()) });
    };
    let digest = packaged_digest(operation)?;
    if digest == advertised { Ok(SourceClass { kind: "packaged", recovery: None }) }
    else { Ok(SourceClass { kind: "modified", recovery: Some(recopy_text()) }) }
}
fn packaged_plugin_path() -> PathBuf {
    std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join("bridge").join("cutter").join("rea_bridge.py"))).unwrap_or_else(|| PathBuf::from("bridge/cutter/rea_bridge.py"))
}
fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}
fn recopy_text() -> String { format!("Copy {} into Cutter's plugins/python directory, restart Cutter, and list sessions again.", display_path(&packaged_plugin_path())) }
fn unknown_recovery() -> String { format!("The running plugin publishes no SHA-256, so its source is unknown. {}", recopy_text()) }
fn packaged_digest(operation: &str) -> Result<String, Json> {
    static CACHE: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    let slot = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(digest) = guard.clone() { return Ok(digest); }
    let path = packaged_plugin_path();
    let bytes = fs::read(&path).map_err(|_| unreadable_plugin(operation, &path))?;
    let digest = crate::cdp_client::sha256_hex(&bytes);
    *guard = Some(digest.clone());
    Ok(digest)
}
fn unreadable_plugin(operation: &str, path: &Path) -> Json {
    let shown = display_path(path);
    let user = format!("Reinstall REA so {shown} is present and readable, then retry. REA could not compare the running Cutter plugin with it, and no command was sent.");
    user_capability(operation, "REA's packaged Cutter plugin could not be read, so the running plugin's source cannot be identified.", &user)
}
fn modified_refusal(source: &SourceClass) -> Json {
    let user = format!("{} No command was sent.", source.recovery.clone().unwrap_or_else(recopy_text));
    user_capability("cutter_command", "The Cutter session runs a REA plugin whose source differs from the packaged plugin, so its protocol cannot be trusted to match this REA release.", &user)
}
fn remember_completed(session: &str, status: &Json) {
    let Ok(commands) = status.get("completed_commands") else { return };
    let Json::Arr(items) = commands else { return };
    if items.len() > 64 { return; }
    let mut pending = pending_acks().lock().unwrap_or_else(|error| error.into_inner());
    let queue = pending.entry(session.to_owned()).or_default();
    for item in items {
        let Ok(id) = item.get("request_id").and_then(|value| value.text().map(str::to_owned)) else { continue };
        if valid_uuid(&id) && !queue.iter().any(|existing| existing == &id) { queue.push(id); }
    }
    if queue.is_empty() { pending.remove(session); }
}
fn retry_pending(descriptor: &Descriptor, limit: &Limit) -> Result<(), Json> {
    let queued = pending_acks().lock().unwrap_or_else(|error| error.into_inner()).get(&descriptor.session).cloned().unwrap_or_default();
    for request_id in queued {
        if !acknowledge(descriptor, limit, &request_id) {
            return Err(capability_error("cutter", "cutter_command", "A retained Cutter completion receipt could not be acknowledged; no new command was sent."));
        }
    }
    Ok(())
}
fn pending_completions() -> &'static Mutex<BTreeMap<String, Vec<PendingCompletion>>> {
    static PENDING: OnceLock<Mutex<BTreeMap<String, Vec<PendingCompletion>>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn remember_pending_completion(session: &str, request_id: &str, completion_token: Option<&str>, failure: Option<Json>) {
    let mut pending = pending_completions().lock().unwrap_or_else(|error| error.into_inner());
    let queue = pending.entry(session.to_owned()).or_default();
    if let Some(existing) = queue.iter_mut().find(|item| item.request_id == request_id) {
        if existing.completion_token.is_none() { existing.completion_token = completion_token.map(str::to_owned); }
        if existing.failure.is_none() { existing.failure = failure; }
    } else {
        queue.push(PendingCompletion { request_id: request_id.to_owned(), completion_token: completion_token.map(str::to_owned), failure });
    }
}
fn completion_proven(status: &Json, pending: &PendingCompletion) -> bool {
    let receipt = status.get("completed_commands").ok().and_then(|value| match value { Json::Arr(items) => Some(items), _ => None }).is_some_and(|items| {
        items.iter().any(|item| item.get("request_id").ok().and_then(|value| value.text().ok()) == Some(pending.request_id.as_str()))
    });
    if receipt { return true; }
    let Some(token) = pending.completion_token.as_deref() else { return false };
    let watermark = status.get("completed_connection").ok().and_then(|value| value.text().ok()).unwrap_or("");
    match (u64::from_str_radix(watermark, 16), u64::from_str_radix(token, 16)) {
        (Ok(watermark), Ok(token)) => watermark >= token,
        _ => false,
    }
}
fn retry_pending_completions(descriptor: &Descriptor, limit: &Limit, status: &Json) -> Result<(), Json> {
    let queued = pending_completions().lock().unwrap_or_else(|error| error.into_inner()).clone();
    for (session, commands) in queued {
        let (pending_descriptor, pending_status) = if session == descriptor.session {
            (descriptor.clone(), status.clone())
        } else {
            let loaded = load_descriptors();
            if loaded.error.is_some() { return Err(pending_completion_failure(&commands)); }
            let Some(pending_descriptor) = loaded.descriptors.into_iter().find(|item| item.session == session) else { return Err(pending_completion_failure(&commands)); };
            let pending_status = match request_json(&pending_descriptor, limit, &status_request(&session)) {
                Ok(status) if status_ok(&status, &session) => status,
                _ => return Err(pending_completion_failure(&commands)),
            };
            (pending_descriptor, pending_status)
        };
        for pending in commands {
            if completion_proven(&pending_status, &pending) {
                if command_receipt_present(&pending_status, &pending.request_id) { let _ = acknowledge(&pending_descriptor, limit, &pending.request_id); }
                forget_pending_completion(&session, &pending.request_id);
            } else {
                return Err(pending.failure.unwrap_or_else(|| capability_error("cutter", "cutter_command", "A previous Cutter command has not been confirmed complete; no new command was sent.")));
            }
        }
    }
    Ok(())
}
fn pending_completion_failure(commands: &[PendingCompletion]) -> Json {
    commands.iter().find_map(|pending| pending.failure.clone()).unwrap_or_else(|| capability_error("cutter", "cutter_command", "A previous Cutter command has not been confirmed complete; no new command was sent."))
}
fn command_receipt_present(status: &Json, request_id: &str) -> bool {
    status.get("completed_commands").ok().and_then(|value| match value { Json::Arr(items) => Some(items), _ => None }).is_some_and(|items| {
        items.iter().any(|item| item.get("request_id").ok().and_then(|value| value.text().ok()) == Some(request_id))
    })
}
fn forget_pending_completion(session: &str, request_id: &str) {
    let mut pending = pending_completions().lock().unwrap_or_else(|error| error.into_inner());
    if let Some(queue) = pending.get_mut(session) { queue.retain(|item| item.request_id != request_id); if queue.is_empty() { pending.remove(session); } }
}
fn acknowledge(descriptor: &Descriptor, limit: &Limit, request_id: &str) -> bool {
    let bytes = match serialize_request(limit, &descriptor.session, vec![("kind", s("ack")), ("request_id", s(request_id))]) { Ok(bytes) => bytes, Err(_) => { remember_ack(&descriptor.session, request_id); return false; } };
    match request_json(descriptor, limit, &bytes) {
        Ok(response) if matches!(response.get("ok"), Ok(Json::Bool(true))) && matches!(response.get("acknowledged"), Ok(Json::Bool(_))) => { forget_ack(&descriptor.session, request_id); true }
        _ => { remember_ack(&descriptor.session, request_id); false }
    }
}
fn pending_acks() -> &'static Mutex<BTreeMap<String, Vec<String>>> {
    static PENDING: OnceLock<Mutex<BTreeMap<String, Vec<String>>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn remember_ack(session: &str, request_id: &str) {
    let mut pending = pending_acks().lock().unwrap_or_else(|error| error.into_inner());
    let queue = pending.entry(session.to_owned()).or_default();
    if !queue.iter().any(|existing| existing == request_id) { queue.push(request_id.to_owned()); }
}
fn forget_ack(session: &str, request_id: &str) {
    let mut pending = pending_acks().lock().unwrap_or_else(|error| error.into_inner());
    if let Some(queue) = pending.get_mut(session) { queue.retain(|existing| existing != request_id); if queue.is_empty() { pending.remove(session); } }
}
fn serialize_request(limit: &Limit, session: &str, mut fields: Vec<(&str, Json)>) -> Result<String, Json> {
    if !fields.iter().any(|(key, _)| *key == "session_id") { fields.push(("session_id", s(session))); }
    let request = object(fields).string();
    if request.len() > limit.maximum as usize { return Err(oversize_request(limit, request.len())); }
    let frame = frame_len(&request);
    if frame > limit.maximum as usize { return Err(oversize_request(limit, frame)); }
    Ok(request)
}
fn frame_len(request: &str) -> usize {
    let prefix = "{\"request\":\"\",\"proof\":\"";
    let mut len = prefix.len() + 64 + 2 + request.len();
    for character in request.chars() { if character == '"' || character == '\\' { len += 1; } }
    len
}
fn status_ok(status: &Json, session: &str) -> bool {
    response_schema(status) && matches!(status.get("ok"), Ok(Json::Bool(true))) && status.get("session_id").ok().and_then(|value| value.text().ok()) == Some(session)
}
fn command_response_ok(response: &Json) -> bool { response_schema(response) }
fn response_schema(value: &Json) -> bool {
    let Json::Obj(map) = value else { return false };
    if !matches!(map.get("ok"), Some(Json::Bool(_))) { return false; }
    if let Some(session) = map.get("session_id") {
        let Json::Str(text) = session else { return false };
        if !valid_uuid(text) { return false; }
    }
    if let Some(current) = map.get("current_file") {
        if !matches!(current, Json::Str(_) | Json::Null) { return false; }
    }
    if let Some(version) = map.get("cutter_version") {
        if !matches!(version, Json::Str(_) | Json::Null) { return false; }
    }
    if let Some(generation) = map.get("document_generation") {
        if !nonnegative_safe_int(generation) { return false; }
    }
    if let Some(identity) = map.get("identity_status") {
        if identity.text().ok() != Some("partial") { return false; }
    }
    if let Some(error) = map.get("error") {
        if !matches!(error, Json::Str(_)) { return false; }
    }
    if let Some(message) = map.get("message") {
        if !matches!(message, Json::Str(_)) { return false; }
    }
    if let Some(state) = map.get("execution_state") {
        let Ok(text) = state.text() else { return false };
        if !matches!(text, "not_started" | "running" | "complete" | "failed" | "unknown") { return false; }
    }
    if let Some(truncated) = map.get("output_truncated") {
        if !matches!(truncated, Json::Bool(_)) { return false; }
    }
    if let Some(commands) = map.get("completed_commands") {
        let Json::Arr(items) = commands else { return false };
        if items.len() > 64 { return false; }
        for item in items {
            let Json::Obj(fields) = item else { return false };
            let Some(Json::Str(id)) = fields.get("request_id") else { return false };
            if !valid_uuid(id) { return false; }
            let Some(state) = fields.get("execution_state").and_then(|value| value.text().ok()) else { return false };
            if !matches!(state, "not_started" | "complete" | "failed") { return false; }
        }
    }
    if let Some(connection) = map.get("completed_connection") {
        let Json::Str(text) = connection else { return false };
        if text.len() != 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) { return false; }
    }
    true
}
fn nonnegative_safe_int(value: &Json) -> bool {
    let Json::Num(raw) = value else { return false };
    let Ok(number) = raw.parse::<f64>() else { return false };
    number.is_finite() && number >= 0.0 && number.fract() == 0.0 && number <= SAFE_INT as f64
}
fn live_hello(descriptor: &Descriptor) -> bool { handshake(descriptor, None).is_ok() }
fn request_json(descriptor: &Descriptor, limit: &Limit, request: &str) -> Result<Json, (WireFail, bool)> {
    let response = handshake(descriptor, Some((request, limit)))?;
    crate::parse(&response).map_err(|_| (WireFail::Auth, true))
}
fn request_json_with_completion(descriptor: &Descriptor, limit: &Limit, request: &str) -> (Result<Json, (WireFail, bool)>, Option<String>) {
    let mut completion_token = None;
    let result = match handshake_with_completion(descriptor, Some((request, limit)), &mut completion_token) {
        Ok(response) => crate::parse(&response).map_err(|_| (WireFail::Auth, true)),
        Err(error) => Err(error),
    };
    (result, completion_token)
}
fn handshake(descriptor: &Descriptor, request: Option<(&str, &Limit)>) -> Result<String, (WireFail, bool)> {
    let mut completion_token = None;
    handshake_with_completion(descriptor, request, &mut completion_token)
}
fn handshake_with_completion(descriptor: &Descriptor, request: Option<(&str, &Limit)>, completion_token: &mut Option<String>) -> Result<String, (WireFail, bool)> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut stream = connect_loopback(descriptor.port, deadline).map_err(|fail| (fail, false))?;
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let client_nonce = random_hex(32).map_err(|_| (WireFail::Auth, false))?;
    let hello = format!("{{\"kind\":\"rea-auth-v2\",\"nonce\":{}}}\n", quote(&client_nonce));
    stream.write_all(hello.as_bytes()).map_err(|error| (map_io(error), false))?;
    let mut reader = ChunkReader { stream: &mut stream, pending: Vec::new(), at: 0 };
    let challenge_line = read_frame(&mut reader, CHALLENGE_LIMIT, deadline, false).map_err(|fail| (fail, false))?;
    let challenge = crate::parse(&challenge_line).map_err(|_| (WireFail::Auth, false))?;
    let value = if challenge.get("kind").ok().and_then(|item| item.text().ok()) == Some("challenge") { challenge.get("value").map_err(|_| (WireFail::Auth, false))? } else { &challenge };
    let peer = value.get("session_id").ok().and_then(|item| item.text().ok()).unwrap_or("");
    let server_nonce = value.get("nonce").ok().and_then(|item| item.text().ok()).unwrap_or("");
    let proof = value.get("proof").ok().and_then(|item| item.text().ok()).unwrap_or("");
    if peer != descriptor.session || !hex64(server_nonce) || !hex64(proof) { return Err((WireFail::Auth, false)); }
    let expected = hmac_hex_with_part(descriptor.token.as_bytes(), format!("rea-cutter-server-v2:{}:{client_nonce}:{server_nonce}", descriptor.session).as_bytes(), &[]);
    if !constant_eq(&expected, proof) { return Err((WireFail::Auth, false)); }
    let Some((request, limit)) = request else { return Ok(String::new()); };
    *completion_token = Some(server_nonce[..16].to_owned());
    let client_proof = hmac_hex_with_part(descriptor.token.as_bytes(), format!("rea-cutter-client-v2:{}:{client_nonce}:{server_nonce}:", descriptor.session).as_bytes(), request.as_bytes());
    let frame = format!("{{\"request\":{},\"proof\":{}}}\n", quote(request), quote(&client_proof));
    reader.stream.write_all(frame.as_bytes()).map_err(|error| (map_io(error), true))?;
    let response_line = read_frame(&mut reader, limit.maximum as usize, deadline, true).map_err(|fail| (fail, true))?;
    let envelope = crate::parse(&response_line).map_err(|_| (WireFail::Auth, true))?;
    let response = envelope.get("response").ok().and_then(|item| item.text().ok()).ok_or((WireFail::Auth, true))?;
    let response_proof = envelope.get("proof").ok().and_then(|item| item.text().ok()).ok_or((WireFail::Auth, true))?;
    if !hex64(response_proof) { return Err((WireFail::Auth, true)); }
    let response_expected = hmac_hex_with_part(descriptor.token.as_bytes(), format!("rea-cutter-response-v2:{}:{client_nonce}:{server_nonce}:", descriptor.session).as_bytes(), response.as_bytes());
    if !constant_eq(&response_expected, response_proof) { return Err((WireFail::Auth, true)); }
    Ok(response.to_owned())
}
fn connect_loopback(port: u16, deadline: Instant) -> Result<TcpStream, WireFail> {
    let mut last = None;
    let addresses = format!("127.0.0.1:{port}").to_socket_addrs().map_err(|error| WireFail::Unavailable(error.to_string()))?;
    for addr in addresses {
        if !is_loopback(&addr) { continue; }
        if Instant::now() >= deadline { return Err(WireFail::Timeout); }
        match TcpStream::connect_timeout(&addr, deadline.saturating_duration_since(Instant::now())) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == ErrorKind::TimedOut => return Err(WireFail::Timeout),
            Err(error) => last = Some(error),
        }
    }
    Err(WireFail::Unavailable(last.map(|error| error.to_string()).unwrap_or_else(|| "no loopback address".into())))
}
fn is_loopback(addr: &SocketAddr) -> bool { addr.ip().is_loopback() }
struct ChunkReader<'a> { stream: &'a mut TcpStream, pending: Vec<u8>, at: usize }
fn read_frame(reader: &mut ChunkReader<'_>, limit: usize, deadline: Instant, response: bool) -> Result<String, WireFail> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        while reader.at < reader.pending.len() {
            let byte = reader.pending[reader.at];
            reader.at += 1;
            if byte == b'\n' { return String::from_utf8(out).map_err(|_| WireFail::Auth); }
            if out.len() >= limit { return Err(if response { WireFail::Oversize } else { WireFail::Auth }); }
            out.push(byte);
        }
        reader.pending.clear();
        reader.at = 0;
        if Instant::now() >= deadline { return Err(WireFail::Timeout); }
        let _ = reader.stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))));
        match reader.stream.read(&mut chunk) {
            Ok(0) => return Err(WireFail::Closed),
            Ok(count) => reader.pending.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock => return Err(WireFail::Timeout),
            Err(error) if matches!(error.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => return Err(WireFail::Closed),
            Err(error) => return Err(map_io(error)),
        }
    }
}
fn map_io(error: std::io::Error) -> WireFail {
    if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock { WireFail::Timeout }
    else if matches!(error.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) { WireFail::Closed }
    else { WireFail::Unavailable(error.to_string()) }
}
fn wire_message(fail: &WireFail) -> String {
    match fail {
        WireFail::Timeout => "Cutter bridge request timed out after 25000 ms (deadlineExpired). This release has no runtime override".into(),
        WireFail::Closed => "Cutter bridge closed before returning a complete response".into(),
        WireFail::Auth => "Cutter bridge peer authentication or response failed".into(),
        WireFail::Unavailable(message) => format!("Cutter bridge is unavailable: {message}"),
        WireFail::Oversize => "Cutter bridge response exceeded its framed transport limit".into(),
    }
}
fn hex64(value: &str) -> bool { value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) }
fn retain_output_integers(response: &mut Json) {
    let Json::Obj(map) = response else { return };
    if let Some(output) = map.get_mut("output") { retain_unsafe(output); }
}
fn retain_unsafe(value: &mut Json) {
    match value {
        Json::Num(raw) if unsafe_integer(raw) => { let raw = raw.clone(); *value = Json::Str(raw); }
        Json::Arr(items) => { for item in items { retain_unsafe(item); } }
        Json::Obj(map) => {
            let keys = map.keys().cloned().collect::<Vec<_>>();
            for key in keys { if let Some(child) = map.get_mut(&key) { retain_unsafe(child); } }
        }
        _ => {}
    }
}
fn unsafe_integer(raw: &str) -> bool {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) || (digits.starts_with('0') && digits != "0") { return false; }
    if digits.len() < 16 { return false; }
    if digits.len() > 16 { return true; }
    digits > "9007199254740991"
}

#[cfg(windows)]
fn windows_private_acl(path: &Path) -> Result<bool, ()> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)] struct AclSize { ace_count: u32, used: u32, free: u32 }
    #[repr(C)] struct SidAndAttributes { sid: *mut u8, attributes: u32 }
    #[repr(C)] struct TokenUser { user: SidAndAttributes }
    #[link(name = "advapi32")] unsafe extern "system" {
        fn GetNamedSecurityInfoW(name: *mut u16, object_type: u32, security_info: u32, owner: *mut *mut u8, group: *mut *mut u8, dacl: *mut *mut u8, sacl: *mut *mut u8, descriptor: *mut *mut u8) -> u32;
        fn GetSecurityDescriptorDacl(descriptor: *mut u8, present: *mut i32, dacl: *mut *mut u8, defaulted: *mut i32) -> i32;
        fn GetSecurityDescriptorOwner(descriptor: *mut u8, owner: *mut *mut u8, defaulted: *mut i32) -> i32;
        fn GetAclInformation(acl: *mut u8, info: *mut u8, size: u32, class: u32) -> i32;
        fn GetAce(acl: *mut u8, index: u32, ace: *mut *mut u8) -> i32;
        fn OpenProcessToken(process: *mut u8, access: u32, token: *mut *mut u8) -> i32;
        fn GetTokenInformation(token: *mut u8, class: u32, info: *mut u8, size: u32, needed: *mut u32) -> i32;
        fn EqualSid(left: *mut u8, right: *mut u8) -> i32;
        fn IsWellKnownSid(sid: *mut u8, kind: i32) -> i32;
    }
    #[link(name = "kernel32")] unsafe extern "system" { fn GetCurrentProcess() -> *mut u8; fn CloseHandle(handle: *mut std::ffi::c_void) -> i32; fn LocalFree(memory: *mut u8) -> *mut u8; }
    let mut name = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect::<Vec<_>>();
    let mut descriptor: *mut u8 = std::ptr::null_mut();
    let status = unsafe { GetNamedSecurityInfoW(name.as_mut_ptr(), 1, 1 | 4, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut descriptor) };
    if status != 0 || descriptor.is_null() { return Err(()); }
    let mut token: *mut u8 = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 { unsafe { LocalFree(descriptor) }; return Err(()); }
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut needed) };
    let words = ((needed as usize) + 7) / 8;
    let mut token_buf = vec![0u64; words.max(1)];
    let ok = unsafe { GetTokenInformation(token, 1, token_buf.as_mut_ptr().cast::<u8>(), needed, &mut needed) };
    if ok == 0 { unsafe { CloseHandle(token.cast()); LocalFree(descriptor); } return Err(()); }
    let user = unsafe { (*(token_buf.as_ptr().cast::<TokenUser>())).user.sid };
    let mut descriptor_owner: *mut u8 = std::ptr::null_mut();
    let mut owner_defaulted = 0;
    let owner_ok = unsafe { GetSecurityDescriptorOwner(descriptor, &mut descriptor_owner, &mut owner_defaulted) };
    let mut present = 0; let mut defaulted = 0; let mut descriptor_dacl: *mut u8 = std::ptr::null_mut();
    let dacl_ok = unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut descriptor_dacl, &mut defaulted) };
    let mut private = owner_ok != 0 && dacl_ok != 0 && present != 0 && !descriptor_dacl.is_null() && !descriptor_owner.is_null() && unsafe { EqualSid(user, descriptor_owner) } != 0;
    if private {
        let mut info = AclSize { ace_count: 0, used: 0, free: 0 };
        if unsafe { GetAclInformation(descriptor_dacl, (&mut info as *mut AclSize).cast(), std::mem::size_of::<AclSize>() as u32, 2) } == 0 { private = false; }
        for index in 0..info.ace_count {
            if !private { break; }
            let mut ace: *mut u8 = std::ptr::null_mut();
            if unsafe { GetAce(descriptor_dacl, index, &mut ace) } == 0 || ace.is_null() { private = false; break; }
            let kind = unsafe { *ace };
            let sid = unsafe { ace.add(8) };
            if kind == 0 {
                let broad = unsafe { IsWellKnownSid(sid, 1) != 0 || IsWellKnownSid(sid, 11) != 0 || IsWellKnownSid(sid, 13) != 0 || IsWellKnownSid(sid, 17) != 0 || IsWellKnownSid(sid, 24) != 0 || IsWellKnownSid(sid, 27) != 0 || IsWellKnownSid(sid, 28) != 0 };
                let system_or_admin = unsafe { IsWellKnownSid(sid, 22) != 0 || IsWellKnownSid(sid, 26) != 0 };
                let is_owner = unsafe { EqualSid(sid, user) != 0 };
                if broad || (!is_owner && !system_or_admin) { private = false; }
            } else if kind == 5 || kind == 9 || kind == 11 { private = false; }
        }
    }
    unsafe { CloseHandle(token.cast()); LocalFree(descriptor); }
    Ok(private)
}
#[cfg(not(windows))]
fn windows_private_acl(_path: &Path) -> Result<bool, ()> { Err(()) }
#[cfg(unix)]
unsafe extern "C" { fn geteuid() -> u32; }

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut out = vec![0u8; bytes];
    #[cfg(unix)] { let mut file = fs::File::open("/dev/urandom").map_err(|error| error.to_string())?; file.read_exact(&mut out).map_err(|error| error.to_string())?; }
    #[cfg(windows)] { use std::ffi::c_void; #[link(name = "bcrypt")] unsafe extern "system" { fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32; } let result = unsafe { BCryptGenRandom(std::ptr::null_mut(), out.as_mut_ptr(), out.len() as u32, 2) }; if result < 0 { return Err(format!("The system random source failed with status {result}")); } }
    Ok(out.iter().map(|byte| format!("{byte:02x}")).collect())
}
fn uuid() -> Result<String, String> {
    let nonce = random_hex(16)?;
    let mut bytes = nonce.as_bytes().chunks_exact(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0)).collect::<Vec<_>>();
    bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128;
    Ok(format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
}
fn hmac_hex_with_part(key: &[u8], first: &[u8], second: &[u8]) -> String {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hash = crate::cdp_client::sha256_hex(key);
        for (index, pair) in hash.as_bytes().chunks_exact(2).enumerate() { k[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0); }
    } else { k[..key.len()].copy_from_slice(key); }
    let mut inner = Vec::with_capacity(64 + first.len() + second.len());
    let mut outer = Vec::with_capacity(96);
    for index in 0..64 { inner.push(k[index] ^ 0x36); outer.push(k[index] ^ 0x5c); }
    inner.extend_from_slice(first); inner.extend_from_slice(second);
    let inner_hash = hex_bytes(&crate::cdp_client::sha256_hex(&inner));
    outer.extend_from_slice(&inner_hash);
    crate::cdp_client::sha256_hex(&outer)
}
fn hex_bytes(text: &str) -> Vec<u8> { text.as_bytes().chunks_exact(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0)).collect() }
fn constant_eq(left: &str, right: &str) -> bool { if left.len() != right.len() { return false; } let mut diff = 0u8; for (a, b) in left.bytes().zip(right.bytes()) { diff |= a ^ b; } diff == 0 }
