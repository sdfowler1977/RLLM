//! Loopback inspector client for runtime targets.
//! Attaches only to a literal loopback endpoint. Runtime reporting and the
//! debugger domain are enabled with an explicit script-cache limit so
//! execution-context and script metadata can be recorded. Inbound events are
//! counted against a byte budget while they are read, and only bounded fields
//! are retained. Source text is not read, and execution is not evaluated,
//! paused, resumed, or profiled.
#![allow(dead_code)]

use super::cdp_client::{self, file_location, literal_loopback};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &["list_javascript_runtime_targets", "observe_javascript_runtime"];

/// JSON Schema maximum for `observation_ms` (the largest exact integer in the interchange format).
const OBSERVATION_SCHEMA_MAX: u64 = 9_007_199_254_740_991;
/// Operational collection window. The schema maximum is not a wait duration.
const OBSERVATION_WINDOW_MAX_MS: u64 = 10_000;
const MAX_DISCOVERY_FILE_BYTES: u64 = 8_192;
const MAX_RETAINED_RECORDS: usize = 4_096;
const MAX_RETAINED_BYTES: usize = 1024 * 1024;
const MAX_SCANNED_EVENTS: usize = 8_192;
const MAX_FIELD_BYTES: usize = 32 * 1024;
/// Remote script-cache ceiling. The protocol treats omission as unlimited.
const SCRIPT_CACHE_LIMIT_BYTES: u64 = 1024 * 1024;
/// Largest event body this session will parse. Larger bodies are discarded or refused.
const MAX_EVENT_FRAME_BYTES: usize = 128 * 1024;
/// Declared frame sizes above this are refused before the body is read.
const MAX_PROTOCOL_FRAME_BYTES: u64 = 32 * 1024 * 1024;
/// Aggregate socket bytes accepted for one observation, applied before retention.
const MAX_SESSION_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// A close frame that violates the two-byte status rule is not a peer close.
const MALFORMED_CLOSE: &str = "malformed debug close frame";

pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    use crate::evidence_bundle::admission;
    match tool {
        "list_javascript_runtime_targets" | "observe_javascript_runtime" => {
            let result = match tool {
                "list_javascript_runtime_targets" => list_targets(args),
                "observe_javascript_runtime" => observe(args),
                _ => unreachable!(),
            };
            result.map_err(|error| {
                if error.contains("could not reach the selected loopback") {
                    admission::provider_down(tool)
                } else {
                    error
                }
            })
        }
        other => Err(format!("unknown tool {other}")),
    }
}

fn list_targets(args: &Json) -> std::result::Result<Json, String> {
    const OPERATION: &str = "list_javascript_runtime_targets";
    let map = object(args)?;
    require(map, &["inspector_endpoint"], &[])?;
    let endpoint = resolve_endpoint(text(map, "inspector_endpoint")?)?;
    let discovery = discover_inspector(&endpoint, OPERATION)?;
    let mut allowed = Vec::new();
    let mut unsupported_location = 0u64;
    let mut unconnectable = 0u64;
    for target in &discovery.targets {
        let decision = authorize_target_location(&target.url, &target.kind, &discovery.runtime.product);
        if !decision.allowed {
            unsupported_location += 1;
            continue;
        }
        if decision.location.kind == "builtin" {
            unsupported_location += 1;
            continue;
        }
        let Some(socket) = validated_inspector_socket(&endpoint, &target.id, target.websocket.as_deref()) else {
            unconnectable += 1;
            continue;
        };
        allowed.push(ListedTarget { id: target.id.clone(), kind: target.kind.clone(), attached: target.attached, location: decision.location, socket });
    }
    allowed.sort_by(|left, right| left.id.cmp(&right.id));
    let attachment_unknown = allowed.iter().any(|target| target.attached.is_none());
    let mut limitations = discovery.limitations.clone();
    limitations.extend(target_limitations(attachment_unknown));
    let targets = allowed.iter().map(|target| cdp_client::js_obj(vec![
        ("attached", json_bool_or_null(target.attached)),
        ("location", location_json(&target.location)),
        ("protocol_type", cdp_client::js_str(&target.kind)),
        ("target_id", cdp_client::js_str(&target.id)),
    ])).collect();
    let result = cdp_client::js_obj(vec![
        ("excluded", cdp_client::js_obj(vec![
            ("unconnectable", cdp_client::js_num(unconnectable)),
            ("unsupported_location", cdp_client::js_num(unsupported_location)),
        ])),
        ("limitations", strings_json(&limitations)),
        ("runtime", runtime_json(&discovery.runtime)),
        ("targets", cdp_client::js_arr(targets)),
    ]);
    Ok(inspector_evidence(OPERATION, "rea.javascript-runtime-target-list", &endpoint, None, None, None, &discovery.runtime, &result, &limitations))
}

fn observe(args: &Json) -> std::result::Result<Json, String> {
    const OPERATION: &str = "observe_javascript_runtime";
    let map = object(args)?;
    require(map, &["inspector_endpoint", "target_id"], &["observation_ms", "runtime_kind"])?;
    let endpoint = resolve_endpoint(text(map, "inspector_endpoint")?)?;
    let target_id = text(map, "target_id")?.to_string();
    if target_id.is_empty() {
        return Err(format!("{OPERATION} could not find the selected target at the debugging endpoint. Refresh target discovery for that endpoint and retry with a returned target ID."));
    }
    let observation_ms = observation_millis(map)?;
    let runtime_kind = match map.get("runtime_kind") {
        None => None,
        Some(Str(value)) if matches!(value.as_str(), "node" | "electron-main" | "electron-preload" | "electron-renderer") => Some(value.clone()),
        Some(Str(_)) => return Err("runtime_kind is outside the allowed set".into()),
        Some(_) => return Err("runtime_kind must be text".into()),
    };
    let discovery = discover_inspector(&endpoint, OPERATION)?;
    let matches: Vec<&DiscoveredTarget> = discovery.targets.iter().filter(|target| target.id == target_id).collect();
    if matches.len() > 1 || discovery.ambiguous.iter().any(|id| id == &target_id) {
        return Err(format!("Target ID {target_id} is ambiguous in endpoint discovery; REA cannot select its identity or location."));
    }
    let Some(found) = matches.first() else {
        return Err(format!("{OPERATION} could not find the selected target at the debugging endpoint. Refresh target discovery for that endpoint and retry with a returned target ID."));
    };
    let decision = authorize_target_location(&found.url, &found.kind, &discovery.runtime.product);
    if found.attached == Some(true) {
        return Err(format!("Inspector target {target_id} reports attached: true; REA will not displace its debugger."));
    }
    if !decision.allowed || decision.location.kind == "builtin" {
        return Err(format!("Inspector target {target_id} has no supported observable target location."));
    }
    let Some(socket) = validated_inspector_socket(&endpoint, &found.id, found.websocket.as_deref()) else {
        return Err("The selected Inspector target has no validated direct WebSocket endpoint.".into());
    };
    if let Some(kind) = runtime_kind.as_deref() {
        let accepted = if matches!(kind, "electron-preload" | "electron-renderer") { found.kind == "page" } else { found.kind == "node" };
        if !accepted {
            return Err(format!("Declared runtime_kind {kind} is incompatible with Inspector target {target_id} protocol type {}.", found.kind));
        }
    }
    let mut folded = Observation::default();
    {
        let mut session = InspectorSession::open(&socket, COMMAND_TIMEOUT_MS)?;
        session.call("Runtime.enable", &cdp_client::js_obj(vec![]), &mut folded)?;
        session.call(
            "Debugger.enable",
            &cdp_client::js_obj(vec![("maxScriptsCacheSize", cdp_client::js_num(SCRIPT_CACHE_LIMIT_BYTES))]),
            &mut folded,
        )?;
        session.collect(observation_ms, &mut folded)?;
    }
    if folded.window_ended_early {
        return Err(format!("{OPERATION} lost its debugging connection. Verify that the target process is still running, refresh target discovery, and retry the observation."));
    }
    let result = finalize_capture(&discovery, found, &decision.location, runtime_kind.as_deref(), observation_ms, &folded);
    Ok(inspector_evidence(OPERATION, "rea.javascript-runtime-observation", &endpoint, Some(&target_id), runtime_kind.as_deref(), Some(observation_ms), &discovery.runtime, &result, &text_array(&result, "limitations")))
}

fn applied_window(requested: u64) -> u64 {
    requested.min(OBSERVATION_WINDOW_MAX_MS)
}

fn observation_millis(map: &BTreeMap<String, Json>) -> std::result::Result<u64, String> {
    match map.get("observation_ms") {
        None => Ok(100),
        Some(crate::Json::Num(value)) => match json_magnitude(value) {
            Ok((negative, magnitude)) => {
                if negative && magnitude != 0 || magnitude > u128::from(OBSERVATION_SCHEMA_MAX) {
                    Err("observation_ms is outside the allowed range".into())
                } else {
                    Ok(magnitude as u64)
                }
            }
            Err(NumberFail::NotInteger) => Err("observation_ms must be an integer".into()),
            Err(NumberFail::OutOfRange) => Err("observation_ms is outside the allowed range".into()),
        },
        Some(_) => Err("observation_ms must be an integer".into()),
    }
}

struct RuntimeFacts {
    product: String,
    protocol_version: String,
    v8_version: Option<String>,
}

struct DiscoveredTarget {
    id: String,
    kind: String,
    url: String,
    attached: Option<bool>,
    websocket: Option<String>,
}

struct Discovery {
    runtime: RuntimeFacts,
    targets: Vec<DiscoveredTarget>,
    limitations: Vec<String>,
    ambiguous: Vec<String>,
}

struct ListedTarget {
    id: String,
    kind: String,
    attached: Option<bool>,
    location: RuntimeLocation,
    socket: String,
}

struct RuntimeLocation {
    kind: &'static str,
    file_path: String,
    origin: String,
    sanitized_url: String,
    specifier: String,
    reported_url: String,
    reason: String,
}

struct LocationDecision {
    allowed: bool,
    location: RuntimeLocation,
}

struct ScriptDraft {
    script_id: String,
    raw_url: String,
    execution_context_key: Option<String>,
    execution_context_id: Option<i64>,
    cdp_hash: Option<String>,
    length: Option<i64>,
    is_module: Option<bool>,
}

struct ContextDraft {
    context_key: String,
    execution_context_id: i64,
    state: String,
    name: Option<String>,
    origin: Option<String>,
}

struct Observation {
    scripts: Vec<ScriptDraft>,
    contexts: BTreeMap<String, ContextDraft>,
    latest: BTreeMap<String, String>,
    events_observed: u64,
    events_retained: u64,
    events_dropped: u64,
    metadata_bytes: u64,
    scripts_observed: u64,
    invalid_scripts: u64,
    parse_failed_scripts: u64,
    invalid_contexts: u64,
    truncated: bool,
    truncation_reasons: BTreeSet<String>,
    malformed: u64,
    scanned: u64,
    inbound_omitted: bool,
    read_after_inbound_omission: bool,
    scan_stopped: bool,
    frame_limit_stopped: bool,
    budget_stopped: bool,
    partial_frame: bool,
    window_ended_early: bool,
    bound_ended_early: bool,
    elapsed_ms: u64,
}

impl Default for Observation {
    fn default() -> Self {
        Self {
            scripts: Vec::new(),
            contexts: BTreeMap::new(),
            latest: BTreeMap::new(),
            events_observed: 0,
            events_retained: 0,
            events_dropped: 0,
            metadata_bytes: 0,
            scripts_observed: 0,
            invalid_scripts: 0,
            parse_failed_scripts: 0,
            invalid_contexts: 0,
            truncated: false,
            truncation_reasons: BTreeSet::new(),
            malformed: 0,
            scanned: 0,
            inbound_omitted: false,
            read_after_inbound_omission: false,
            scan_stopped: false,
            frame_limit_stopped: false,
            budget_stopped: false,
            partial_frame: false,
            window_ended_early: false,
            bound_ended_early: false,
            elapsed_ms: 0,
        }
    }
}

impl Observation {
    fn absorb(&mut self, event: &Json) {
        let Ok(method) = event.get("method").and_then(|item| item.text()) else { return };
        match method {
            "Debugger.scriptParsed" => {
                self.events_observed += 1;
                self.absorb_script(event);
            }
            "Debugger.scriptFailedToParse" => {
                self.events_observed += 1;
                match script_fields(event) {
                    Ok(_) => self.parse_failed_scripts += 1,
                    Err(FieldFail::Malformed) => self.invalid_scripts += 1,
                    Err(FieldFail::Oversize) => {
                        self.invalid_scripts += 1;
                        self.note_script_field_bound();
                    }
                }
                self.retain(0);
            }
            "Runtime.executionContextCreated" | "Runtime.executionContextDestroyed" | "Runtime.executionContextsCleared" => {
                self.events_observed += 1;
                self.absorb_context(method, event.get("params").ok());
            }
            _ => {}
        }
    }

    fn note_script_field_bound(&mut self) {
        self.truncated = true;
        self.truncation_reasons.insert("script_field_bound_exceeded".into());
    }

    fn absorb_script(&mut self, event: &Json) {
        self.scripts_observed += 1;
        let (script_id, raw_url) = match script_fields(event) {
            Ok(pair) => pair,
            Err(FieldFail::Malformed) => {
                self.invalid_scripts += 1;
                self.retain(0);
                return;
            }
            Err(FieldFail::Oversize) => {
                self.invalid_scripts += 1;
                self.note_script_field_bound();
                self.retain(0);
                return;
            }
        };
        let params = event.get("params").ok();
        let identity = context_identity(params.and_then(|value| value.get("executionContextId").ok()));
        let metadata_hash = params.and_then(|value| cdp_string(value, "hash"));
        let length = params.and_then(|value| value.get("length").ok()).and_then(safe_non_negative);
        let is_module = params.and_then(|value| match value.get("isModule") { Ok(Bool(flag)) => Some(*flag), _ => None });
        let context = identity.as_ref().and_then(|item| self.latest.get(&item.key)).and_then(|key| self.contexts.get(key)).filter(|context| context.state == "created");
        let draft = ScriptDraft {
            script_id: script_id.to_string(),
            raw_url: raw_url.to_string(),
            execution_context_key: context.map(|item| item.context_key.clone()),
            execution_context_id: identity.as_ref().map(|item| item.id),
            cdp_hash: metadata_hash,
            length,
            is_module,
        };
        let bytes = script_metadata_bytes(&draft);
        if self.retain(bytes) { self.scripts.push(draft); }
    }

    fn absorb_context(&mut self, method: &str, params: Option<&Json>) {
        if method == "Runtime.executionContextsCleared" {
            let keys: Vec<String> = self.latest.values().cloned().collect();
            for key in keys {
                if let Some(context) = self.contexts.get_mut(&key) {
                    if context.state == "created" { context.state = "cleared".into(); }
                }
            }
            self.latest.clear();
            self.retain(0);
            return;
        }
        let created = method == "Runtime.executionContextCreated";
        let record = if created { params.and_then(|value| value.get("context").ok()) } else { params };
        let id_value = if created { record.and_then(|value| value.get("id").ok()) } else { record.and_then(|value| value.get("executionContextId").ok()) };
        let identity = context_identity(id_value);
        let Some(identity) = identity else {
            self.invalid_contexts += 1;
            self.retain(0);
            return;
        };
        let previous_key = self.latest.remove(&identity.key);
        if !created {
            if let Some(key) = previous_key {
                if let Some(context) = self.contexts.get_mut(&key) { context.state = "destroyed".into(); }
                self.latest.insert(identity.key, key);
                self.retain(0);
                return;
            }
        }
        let draft = ContextDraft {
            context_key: format!("context_{}", self.contexts.len()),
            execution_context_id: identity.id,
            state: if created { "created" } else { "destroyed" }.into(),
            name: if created { record.and_then(|value| cdp_string(value, "name")) } else { None },
            origin: if created { record.and_then(|value| cdp_string(value, "origin")) } else { None },
        };
        let bytes = context_metadata_bytes(&draft);
        if !self.retain(bytes) { return; }
        self.latest.insert(identity.key, draft.context_key.clone());
        self.contexts.insert(draft.context_key.clone(), draft);
    }

    fn retain(&mut self, bytes: u64) -> bool {
        if self.metadata_bytes.saturating_add(bytes) > INSPECTOR_MAX_RETAINED_METADATA_BYTES {
            self.events_dropped += 1;
            self.truncated = true;
            self.truncation_reasons.insert("retained_metadata_budget_exceeded".into());
            return false;
        }
        self.metadata_bytes = self.metadata_bytes.saturating_add(bytes);
        self.events_retained += 1;
        true
    }
}

const INSPECTOR_MAX_RETAINED_METADATA_BYTES: u64 = 8 * 1024 * 1024;
const RETAINED_OBJECT_OVERHEAD_BYTES: u64 = 512;

struct ContextIdentity { id: i64, key: String }

fn context_identity(value: Option<&Json>) -> Option<ContextIdentity> {
    let id = safe_integer(value?)?;
    Some(ContextIdentity { id, key: id.to_string() })
}

fn safe_integer(value: &Json) -> Option<i64> {
    let Num(text) = value else { return None };
    let (negative, magnitude) = json_magnitude(text).ok()?;
    if magnitude > 9_007_199_254_740_991 { return None; }
    if negative { (magnitude != 0).then_some(-(magnitude as i64)) } else { Some(magnitude as i64) }
}

fn safe_non_negative(value: &Json) -> Option<i64> {
    let number = safe_integer(value)?;
    (number >= 0).then_some(number)
}

fn cdp_string(value: &Json, key: &str) -> Option<String> {
    match value.get(key) { Ok(Str(text)) => Some(text.clone()), _ => None }
}

fn utf16_len(text: &str) -> u64 { text.encode_utf16().count() as u64 }

fn script_metadata_bytes(draft: &ScriptDraft) -> u64 {
    let raw = utf16_len(&draft.raw_url);
    let script_id = utf16_len(&draft.script_id);
    let context = utf16_len(draft.execution_context_key.as_deref().unwrap_or(""));
    let hash = utf16_len(draft.cdp_hash.as_deref().unwrap_or(""));
    RETAINED_OBJECT_OVERHEAD_BYTES + (raw + raw + script_id + context + hash) * 2
}

fn context_metadata_bytes(draft: &ContextDraft) -> u64 {
    let name = utf16_len(draft.name.as_deref().unwrap_or(""));
    let origin = utf16_len(draft.origin.as_deref().unwrap_or(""));
    RETAINED_OBJECT_OVERHEAD_BYTES + (utf16_len(&draft.context_key) + name + origin) * 2
}

fn empty_location() -> RuntimeLocation {
    RuntimeLocation { kind: "", file_path: String::new(), origin: String::new(), sanitized_url: String::new(), specifier: String::new(), reported_url: String::new(), reason: String::new() }
}

fn authorize_target_location(url: &str, kind: &str, product: &str) -> LocationDecision {
    let node_discovery = kind == "node" && product.len() >= 9 && product[..9].eq_ignore_ascii_case("node.js/v") && url.starts_with("file://");
    if node_discovery {
        let reported = &url["file://".len()..];
        let rooted = reported.starts_with('/') || reported.as_bytes().get(1) == Some(&b':') && reported.as_bytes().get(2).is_some_and(|byte| matches!(byte, b'/' | b'\\' | b'_'));
        if rooted {
            if !cfg!(windows) && !reported.chars().any(|ch| matches!(ch, '_' | '"' | '\\')) && reported.starts_with('/') {
                if let Some(decision) = authorize_runtime_location(&file_url_from_path(reported)) {
                    if decision.allowed { return decision; }
                }
            }
            let mut location = empty_location();
            location.kind = "unresolved";
            location.reported_url = url.to_string();
            location.reason = "unverifiable-file-location".into();
            return LocationDecision { allowed: true, location };
        }
    }
    authorize_runtime_location(url).unwrap_or(LocationDecision { allowed: false, location: empty_location() })
}

fn file_url_from_path(path: &str) -> String { format!("file://{path}") }

fn authorize_runtime_location(value: &str) -> Option<LocationDecision> {
    if value.starts_with("file:") {
        return Some(authorize_file(value));
    }
    if value.starts_with("node:") && !value.is_empty() {
        let mut location = empty_location();
        location.kind = "builtin";
        location.specifier = value.to_string();
        return Some(LocationDecision { allowed: true, location });
    }
    let Some((scheme, rest)) = value.split_once("://") else { return Some(LocationDecision { allowed: false, location: empty_location() }); };
    if !matches!(scheme, "http" | "https") || rest.contains('@') {
        return Some(LocationDecision { allowed: false, location: empty_location() });
    }
    let (authority, _path) = rest.split_once('/').map(|(host, path)| (host, path)).unwrap_or((rest, ""));
    if authority.is_empty() || authority.contains('*') { return Some(LocationDecision { allowed: false, location: empty_location() }); }
    let origin = format!("{scheme}://{authority}");
    let mut location = empty_location();
    location.kind = "url";
    location.origin = origin;
    location.sanitized_url = value.to_string();
    Some(LocationDecision { allowed: true, location })
}

fn authorize_file(value: &str) -> LocationDecision {
    let denied = LocationDecision { allowed: false, location: empty_location() };
    let Some(rest) = value.strip_prefix("file://") else { return denied; };
    let (authority, path_and_more) = if let Some(stripped) = rest.strip_prefix('/') { if stripped.starts_with('/') { return denied; } ("", rest) } else { return denied; };
    let _ = authority;
    if value.contains('@') { return denied; }
    let pathname = path_and_more.split(['?', '#']).next().unwrap_or(path_and_more);
    let lower = pathname.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") { return denied; }
    let (_, verified) = file_location(value);
    let Some(path) = verified else { return denied; };
    if !Path::new(&path).is_file() { return denied; }
    let mut location = empty_location();
    location.kind = "file";
    location.file_path = path;
    LocationDecision { allowed: true, location }
}

fn target_limitations(attachment_unknown: bool) -> Vec<String> {
    let mut lines = vec![
        "REA attaches to an already-running exact target. It does not launch the target, evaluate JavaScript, install breakpoints, or send pause/resume commands.".into(),
        "Enabling Debugger can make target-authored debugger statements pause execution; observation does not suppress or resume these pauses.".into(),
        "Only Runtime.enable and Debugger.enable are sent; source text, object values, EventEmitter activity, and Electron IPC are not inspected.".into(),
        "The selected endpoint and target ID authorize observation; discovery file locations can remain unresolved and do not prove filesystem identity.".into(),
        "Node discovery reports a best-effort pathname rather than an encoded file URL; lossy Windows paths and ambiguous underscores are preserved without guessing a file path.".into(),
        "Every target exposed by the selected Inspector endpoint is eligible for observation; target IDs and locations are not authenticated as operating-system process identity.".into(),
    ];
    if attachment_unknown {
        lines.push("Inspector discovery did not report the target's current debugger attachment state; it is retained as unknown, and observation rejects only targets explicitly marked attached.".into());
    }
    lines.push("No runtime graph depth is traversed because passive Inspector events do not establish require/import caller edges.".into());
    lines
}

fn finalize_capture(discovery: &Discovery, target: &DiscoveredTarget, location: &RuntimeLocation, runtime_kind: Option<&str>, observation_ms: u64, state: &Observation) -> Json {
    let mut scripts = BTreeMap::new();
    let mut unsupported = 0u64;
    for draft in &state.scripts {
        let Some(decision) = authorize_runtime_location(&draft.raw_url) else { unsupported += 1; continue; };
        if !decision.allowed { unsupported += 1; continue; }
        let script = script_json(draft, &decision.location);
        let key = script.get("script_key").and_then(|item| item.text()).unwrap_or("").to_string();
        scripts.insert(key, script);
    }
    let mut items: Vec<Json> = scripts.into_values().collect();
    items.sort_by(|left, right| left.get("script_key").and_then(|item| item.text()).unwrap_or("").cmp(right.get("script_key").and_then(|item| item.text()).unwrap_or("")));
    let unresolved_scripts = items.iter().filter(|item| item.get("location").ok().and_then(|value| value.get("kind").ok()).and_then(|value| value.text().ok()) == Some("unresolved")).count();
    let mut contexts: Vec<&ContextDraft> = state.contexts.values().collect();
    contexts.sort_by(|left, right| left.context_key.cmp(&right.context_key));
    let context_json = contexts.iter().map(|context| cdp_client::js_obj(vec![
        ("context_key", cdp_client::js_str(&context.context_key)),
        ("execution_context_id", cdp_client::js_i64(context.execution_context_id)),
        ("name", optional_string(context.name.as_deref())),
        ("origin", optional_string(context.origin.as_deref())),
        ("state", cdp_client::js_str(&context.state)),
    ])).collect();
    let mut unknowns = Vec::new();
    if location.kind == "unresolved" {
        unknowns.push("The discovery-reported file location cannot be verified; loaded script locations are resolved independently from Debugger.scriptParsed.".to_string());
    }
    if unresolved_scripts > 0 {
        let plural = if unresolved_scripts == 1 { " remains" } else { "s remain" };
        unknowns.push(format!("{unresolved_scripts} observed script location{plural} unverified; raw URLs and script metadata are retained."));
    }
    if state.invalid_contexts > 0 {
        let sentence = if state.invalid_contexts == 1 {
            "1 execution-context lifecycle event with a missing or malformed execution-context ID was".to_string()
        } else {
            format!("{} execution-context lifecycle events with a missing or malformed execution-context ID were", state.invalid_contexts)
        };
        unknowns.push(format!("{sentence} excluded; the affected contexts' lifecycle state is unknown."));
    }
    unknowns.push("Scripts collected before attachment may have been garbage-collected and therefore omitted.".into());
    unknowns.push("A bounded observation window cannot establish that an unobserved script or behavior never occurs.".into());
    unknowns.push("The declared Node/Electron process role is not authenticated by the Inspector protocol.".into());
    let mut limitations = discovery.limitations.clone();
    limitations.extend(target_limitations(target.attached.is_none()));
    cdp_client::js_obj(vec![
        ("capture", cdp_client::js_obj(vec![
            ("events_dropped", cdp_client::js_num(state.events_dropped)),
            ("events_observed", cdp_client::js_num(state.events_observed)),
            ("events_retained", cdp_client::js_num(state.events_retained)),
            ("metadata_bytes_retained", cdp_client::js_num(state.metadata_bytes)),
            ("observation_ms", cdp_client::js_num(observation_ms)),
            ("truncated", Bool(state.truncated)),
            ("truncation_reasons", strings_json(&state.truncation_reasons.iter().cloned().collect::<Vec<_>>())),
        ])),
        ("directly_observed", strings_json(&[
            "Debugger.scriptParsed established script presence within the bounded capture window.".into(),
            "Runtime execution-context lifecycle events established context creation, destruction, or clearing.".into(),
        ])),
        ("execution_contexts", cdp_client::js_arr(context_json)),
        ("limitations", strings_json(&limitations)),
        ("runtime", runtime_json(&discovery.runtime)),
        ("scripts", cdp_client::js_obj(vec![
            ("excluded", cdp_client::js_obj(vec![
                ("invalid_protocol_value", cdp_client::js_num(state.invalid_scripts)),
                ("unsupported_location", cdp_client::js_num(unsupported)),
            ])),
            ("items", cdp_client::js_arr(items)),
            ("observed_total", cdp_client::js_num(state.scripts_observed)),
            ("parse_failed_total", cdp_client::js_num(state.parse_failed_scripts)),
        ])),
        ("target", cdp_client::js_obj(vec![
            ("attached", json_bool_or_null(target.attached)),
            ("location", location_json(location)),
            ("protocol_type", cdp_client::js_str(&target.kind)),
            ("runtime_kind", cdp_client::js_str(runtime_kind.unwrap_or("unknown"))),
            ("runtime_kind_authority", cdp_client::js_str(if runtime_kind.is_none() { "not-declared" } else { "caller-declared-unverified" })),
            ("target_id", cdp_client::js_str(&target.id)),
        ])),
        ("unavailable_without_instrumentation", strings_json(&[
            "require/import caller-to-callee edges".into(),
            "EventEmitter emissions and listener invocation".into(),
            "Electron IPC messages and handlers".into(),
            "script unload events".into(),
        ])),
        ("unknowns", strings_json(&unknowns)),
    ])
}

fn script_json(draft: &ScriptDraft, location: &RuntimeLocation) -> Json {
    let mut fields = vec![
        ("cdp_hash", optional_string(draft.cdp_hash.as_deref())),
        ("execution_context_id", draft.execution_context_id.map(cdp_client::js_i64).unwrap_or(Null)),
        ("execution_context_key", optional_string(draft.execution_context_key.as_deref())),
        ("is_module", draft.is_module.map(Bool).unwrap_or(Null)),
        ("length", draft.length.map(|value| cdp_client::js_i64(value)).unwrap_or(Null)),
        ("location", location_json(location)),
    ];
    if location.kind == "file" { fields.push(("reported_url", cdp_client::js_str(&draft.raw_url))); }
    let stable = stable_script_json(draft, location);
    fields.push(("script_id", cdp_client::js_str(&draft.script_id)));
    fields.push(("script_key", cdp_client::js_str(&format!("v8_script_{}", cdp_client::sha256_hex(stable.as_bytes())))));
    fields.push(("status", cdp_client::js_str("observed-loaded")));
    cdp_client::js_obj(fields)
}

fn stable_script_json(draft: &ScriptDraft, location: &RuntimeLocation) -> String {
    let mut out = String::from("{\"location\":");
    out.push_str(&location_stable(location));
    if location.kind == "file" {
        out.push_str(",\"reported_url\":");
        out.push_str(&json_quote(&draft.raw_url));
    }
    out.push_str(",\"execution_context_key\":");
    out.push_str(&optional_stable(draft.execution_context_key.as_deref()));
    out.push_str(",\"execution_context_id\":");
    out.push_str(&optional_number(draft.execution_context_id));
    out.push_str(",\"cdp_hash\":");
    out.push_str(&optional_stable(draft.cdp_hash.as_deref()));
    out.push_str(",\"length\":");
    out.push_str(&optional_number(draft.length));
    out.push_str(",\"is_module\":");
    out.push_str(match draft.is_module { Some(true) => "true", Some(false) => "false", None => "null" });
    out.push_str(",\"script_id\":");
    out.push_str(&json_quote(&draft.script_id));
    out.push('}');
    out
}

fn location_stable(location: &RuntimeLocation) -> String {
    match location.kind {
        "file" => format!("{{\"kind\":\"file\",\"file_path\":{}}}", json_quote(&location.file_path)),
        "url" => format!("{{\"kind\":\"url\",\"origin\":{},\"sanitized_url\":{}}}", json_quote(&location.origin), json_quote(&location.sanitized_url)),
        "builtin" => format!("{{\"kind\":\"builtin\",\"specifier\":{}}}", json_quote(&location.specifier)),
        _ => format!("{{\"kind\":\"unresolved\",\"reported_url\":{},\"reason\":{}}}", json_quote(&location.reported_url), json_quote(&location.reason)),
    }
}

fn optional_stable(value: Option<&str>) -> String { value.map(json_quote).unwrap_or_else(|| "null".into()) }
fn optional_number(value: Option<i64>) -> String { value.map(|item| item.to_string()).unwrap_or_else(|| "null".into()) }
fn json_quote(value: &str) -> String { Str(value.to_string()).string() }
fn optional_string(value: Option<&str>) -> Json { value.map(cdp_client::js_str).unwrap_or(Null) }
fn json_bool_or_null(value: Option<bool>) -> Json { value.map(Bool).unwrap_or(Null) }
fn strings_json(values: &[String]) -> Json { cdp_client::js_arr(values.iter().map(|item| cdp_client::js_str(item)).collect()) }
fn text_array(value: &Json, key: &str) -> Vec<String> { value.get(key).ok().and_then(|item| item.array().ok()).map(|items| items.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect()).unwrap_or_default() }

fn location_json(location: &RuntimeLocation) -> Json {
    match location.kind {
        "file" => cdp_client::js_obj(vec![("file_path", cdp_client::js_str(&location.file_path)), ("kind", cdp_client::js_str("file"))]),
        "url" => cdp_client::js_obj(vec![("kind", cdp_client::js_str("url")), ("origin", cdp_client::js_str(&location.origin)), ("sanitized_url", cdp_client::js_str(&location.sanitized_url))]),
        "builtin" => cdp_client::js_obj(vec![("kind", cdp_client::js_str("builtin")), ("specifier", cdp_client::js_str(&location.specifier))]),
        _ => cdp_client::js_obj(vec![("kind", cdp_client::js_str("unresolved")), ("reason", cdp_client::js_str(&location.reason)), ("reported_url", cdp_client::js_str(&location.reported_url))]),
    }
}

fn runtime_json(runtime: &RuntimeFacts) -> Json {
    cdp_client::js_obj(vec![
        ("product", cdp_client::js_str(&runtime.product)),
        ("protocol_version", cdp_client::js_str(&runtime.protocol_version)),
        ("v8_version", runtime.v8_version.as_deref().map(cdp_client::js_str).unwrap_or(Null)),
    ])
}

fn inspector_evidence(operation: &str, predicate: &str, endpoint: &str, target_id: Option<&str>, runtime_kind: Option<&str>, observation_ms: Option<u64>, runtime: &RuntimeFacts, result: &Json, result_limitations: &[String]) -> Json {
    let mut parameters = vec![("inspector_endpoint", cdp_client::js_str(endpoint))];
    if let Some(target_id) = target_id {
        parameters.push(("target_id", cdp_client::js_str(target_id)));
        if let Some(kind) = runtime_kind { parameters.push(("runtime_kind", cdp_client::js_str(kind))); }
        if let Some(window) = observation_ms { parameters.push(("observation_ms", cdp_client::js_num(window))); }
    }
    let mut limitations = result_limitations.to_vec();
    limitations.push("Runtime host platform and architecture were not observed.".into());
    let provider = cdp_client::js_obj(vec![
        ("id", cdp_client::js_str("rea-v8-inspector")),
        ("name", cdp_client::js_str("REA passive Node/Electron V8 Inspector provider")),
        ("version", cdp_client::js_str("1")),
    ]);
    let environment = cdp_client::js_obj(vec![
        ("architecture", cdp_client::js_str("unknown")),
        ("id", cdp_client::js_str(&format!("{}@{}", runtime.product, runtime.protocol_version))),
        ("isolation", cdp_client::js_str("none")),
        ("platform", cdp_client::js_str("unknown")),
    ]);
    let subject_identity = cdp_client::js_obj(vec![("kind", cdp_client::js_str("unknown")), ("reason", cdp_client::js_str("not-observed"))]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    crate::evidence_bundle::seal_evidence_record(cdp_client::js_obj(vec![
        ("analysis_profile", Null),
        ("authority", cdp_client::js_str("external-service")),
        ("confidence", cdp_client::js_str("observed")),
        ("environment", environment),
        ("evidence_format", cdp_client::js_num(2)),
        ("evidence_links", cdp_client::js_arr(vec![])),
        ("limitations", strings_json(&limitations)),
        ("locations", cdp_client::js_arr(vec![])),
        ("normalized_result", result.clone()),
        ("operation", cdp_client::js_str(operation)),
        ("parameters", cdp_client::js_obj(parameters)),
        ("predicate_type", cdp_client::js_str(predicate)),
        ("provider", provider),
        ("raw_result", Null),
        ("relationship_coverage", Null),
        ("subject", cdp_client::js_obj(vec![("identity", subject_identity), ("local_path", Null), ("name", Null)])),
    ]))
}

fn discover_inspector(endpoint: &str, operation: &str) -> std::result::Result<Discovery, String> {
    let version_text = http_get(endpoint, "/json/version").map_err(|_| format!("{operation} could not reach the selected loopback debugging endpoint. Verify that the target process is running with debugging enabled and that the endpoint's port matches it, then retry."))?;
    let list_text = http_get(endpoint, "/json/list").map_err(|_| format!("{operation} could not reach the selected loopback debugging endpoint. Verify that the target process is running with debugging enabled and that the endpoint's port matches it, then retry."))?;
    let version = cdp_client::parse_json(&version_text).map_err(|_| format!("{operation} received an invalid endpoint response."))?;
    let product = version.get("Browser").ok().and_then(|item| item.text().ok()).map(str::to_string).filter(|text| !text.is_empty()).ok_or_else(|| format!("{operation} received an invalid endpoint response."))?;
    let protocol_version = version.get("Protocol-Version").ok().and_then(|item| item.text().ok()).map(str::to_string).filter(|text| !text.is_empty()).ok_or_else(|| format!("{operation} received an invalid endpoint response."))?;
    let v8_version = version.get("V8-Version").ok().and_then(|item| item.text().ok()).filter(|text| !text.is_empty()).map(str::to_string);
    let rows = cdp_client::parse_json(&list_text).map_err(|_| format!("{operation} received an invalid endpoint response."))?;
    let Arr(rows) = rows else { return Err(format!("{operation} received an invalid endpoint response.")) };
    let mut counts = BTreeMap::<String, usize>::new();
    for row in &rows {
        if let Ok(id) = row.get("id").and_then(|item| item.text()) {
            if !id.is_empty() { *counts.entry(id.to_string()).or_default() += 1; }
        }
    }
    let mut limitations = Vec::new();
    let mut ambiguous = Vec::new();
    for (id, count) in &counts {
        if *count > 1 {
            ambiguous.push(id.clone());
            limitations.push(format!("CDP /json/list reported target ID {id} in {count} rows; its identity is ambiguous and cannot be selected."));
        }
    }
    let mut targets = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let Obj(_) = row else { continue };
        let id = row.get("id").and_then(|item| item.text()).unwrap_or("");
        let kind = row.get("type").and_then(|item| item.text()).unwrap_or("");
        let url = match row.get("url").and_then(|item| item.text()) { Ok(value) => value, Err(_) => { limitations.push(format!("CDP /json/list row {index} was excluded because its target identity is malformed.")); continue; } };
        if id.is_empty() || kind.is_empty() { limitations.push(format!("CDP /json/list row {index} was excluded because its target identity is malformed.")); continue; }
        let attached = match row.get("attached") { Err(_) => None, Ok(Bool(flag)) => Some(*flag), Ok(Null) => None, Ok(other) => { limitations.push(format!("CDP /json/list row {index} target {id} reported malformed attached metadata {}; attachment state is unknown.", other.string())); None } };
        if row.get("title").ok().is_some_and(|value| !matches!(value, Str(_))) {
            limitations.push(format!("CDP /json/list row {index} target {id} reported malformed title metadata {}; title is unavailable.", row.get("title").unwrap_or(&Null).string()));
        }
        let websocket = row.get("webSocketDebuggerUrl").ok().and_then(|item| item.text().ok()).filter(|text| !text.is_empty()).map(str::to_string);
        targets.push(DiscoveredTarget { id: id.to_string(), kind: kind.to_string(), url: url.to_string(), attached, websocket });
    }
    Ok(Discovery { runtime: RuntimeFacts { product, protocol_version, v8_version }, targets, limitations, ambiguous })
}

fn validated_inspector_socket(endpoint: &str, target_id: &str, reported: Option<&str>) -> Option<String> {
    let reported = reported?;
    let rest = reported.strip_prefix("ws://")?;
    if rest.contains('@') || rest.contains('?') || rest.contains('#') { return None; }
    let (authority, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    let allowed = [format!("/{target_id}"), format!("/devtools/node/{target_id}"), format!("/devtools/page/{target_id}")];
    if !allowed.iter().any(|item| item == &path) { return None; }
    let (_host, port) = authority.rsplit_once(':')?;
    let endpoint_rest = endpoint.strip_prefix("http://")?;
    let endpoint_authority = endpoint_rest.split('/').next().unwrap_or(endpoint_rest);
    let (endpoint_host, endpoint_port) = endpoint_authority.rsplit_once(':')?;
    if port != endpoint_port { return None; }
    Some(format!("ws://{endpoint_host}:{endpoint_port}{path}"))
}

fn normalize_inspector_endpoint(raw: &str) -> std::result::Result<String, String> {
    let message = "CDP endpoint must be an explicit-port HTTP URL on 127.0.0.1 or ::1";
    if raw.is_empty() { return Err("Invalid CDP endpoint URL".into()); }
    let Some(rest) = raw.strip_prefix("http://") else { return Err(message.into()); };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('\\') { return Err(message.into()); }
    let (authority, path) = match rest.split_once('/') { Some((authority, path)) => (authority, format!("/{path}")), None => (rest, "/".into()) };
    if path != "/" { return Err(message.into()); }
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']').ok_or(message)?;
        let host = &inner[..close];
        let port = inner[close + 1..].strip_prefix(':').ok_or(message)?;
        (format!("[{host}]"), port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or(message)?;
        (host.to_string(), port)
    };
    if port_text.is_empty() || port_text.len() > 5 || !port_text.bytes().all(|byte| byte.is_ascii_digit()) { return Err(message.into()); }
    let port: u32 = port_text.trim_start_matches('0').parse().unwrap_or(0);
    if port == 0 || port > 65535 { return Err(message.into()); }
    let host_lower = host.to_ascii_lowercase();
    if host_lower != "127.0.0.1" && host_lower != "[::1]" && host_lower != "::1" { return Err(message.into()); }
    let rendered_host = if host_lower == "::1" || host_lower == "[::1]" { "[::1]" } else { "127.0.0.1" };
    Ok(format!("http://{rendered_host}:{port}"))
}

fn http_get(endpoint: &str, path: &str) -> std::result::Result<String, String> {
    let rest = endpoint.strip_prefix("http://").ok_or("invalid endpoint")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']').ok_or("invalid endpoint")?;
        let host = &inner[..close];
        let port = inner[close + 1..].strip_prefix(':').unwrap_or("80").parse::<u16>().map_err(|_| "invalid endpoint")?;
        (host.to_string(), port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or("invalid endpoint")?;
        (host.to_string(), port.parse::<u16>().map_err(|_| "invalid endpoint")?)
    };
    let ip: IpAddr = if host == "127.0.0.1" { IpAddr::from([127, 0, 0, 1]) } else { IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]) };
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(10_000)).map_err(|error| error.to_string())?;
    stream.set_read_timeout(Some(Duration::from_millis(10_000))).ok();
    stream.set_write_timeout(Some(Duration::from_millis(10_000))).ok();
    let host_header = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n").map_err(|error| error.to_string())?;
    let deadline = Instant::now() + Duration::from_millis(10_000);
    let mut response = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut header_end = None;
    let mut content_length = None;
    let mut chunked = false;
    loop {
        if Instant::now() >= deadline { return Err("discovery read timed out".into()); }
        let remaining = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        stream.set_read_timeout(Some(remaining)).ok();
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                response.extend_from_slice(&buffer[..count]);
                if response.len() > 8 * 1024 * 1024 { return Err("discovery response exceeds 8 MiB".into()); }
                if header_end.is_none() {
                    if let Some(split) = response.windows(4).position(|window| window == b"\r\n\r\n") {
                        let header = std::str::from_utf8(&response[..split]).map_err(|_| "discovery headers are not UTF-8")?;
                        if !header.lines().next().is_some_and(|line| line.contains(" 200 ")) { return Err("discovery endpoint did not return HTTP 200".into()); }
                        for line in header.lines() {
                            let Some((name, value)) = line.split_once(':') else { continue };
                            if name.eq_ignore_ascii_case("content-length") { content_length = value.trim().parse::<usize>().ok(); }
                            if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") { chunked = true; }
                        }
                        header_end = Some(split);
                    }
                }
                if let Some(split) = header_end {
                    let body_len = response.len().saturating_sub(split + 4);
                    if let Some(expected) = content_length {
                        if body_len >= expected { break; }
                    } else if chunked && decode_chunks(&response[split + 4..]).is_ok() {
                        break;
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock => {
                if header_end.is_some() { break; }
                return Err(error.to_string());
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    let split = header_end.ok_or("malformed discovery response")?;
    let mut body = response[split + 4..].to_vec();
    if let Some(expected) = content_length {
        if body.len() < expected { return Err("truncated discovery response".into()); }
        body.truncate(expected);
    } else if chunked {
        body = decode_chunks(&body)?;
    }
    String::from_utf8(body).map_err(|_| "discovery body is not UTF-8".to_string())
}

fn decode_chunks(bytes: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let line_end = bytes.get(at..).and_then(|tail| tail.windows(2).position(|pair| pair == b"\r\n")).ok_or("malformed chunked response")? + at;
        let line = std::str::from_utf8(&bytes[at..line_end]).map_err(|_| "malformed chunk size")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "malformed chunk size")?;
        at = line_end + 2;
        if size == 0 { break; }
        let end = at.checked_add(size).ok_or("chunk size overflow")?;
        out.extend_from_slice(bytes.get(at..end).ok_or("truncated chunked response")?);
        if bytes.get(end..end + 2) != Some(b"\r\n") { return Err("malformed chunk terminator".into()); }
        at = end + 2;
    }
    Ok(out)
}

enum FieldFail {
    Malformed,
    Oversize,
}

fn script_fields(event: &Json) -> std::result::Result<(&str, &str), FieldFail> {
    let params = event.get("params").map_err(|_| FieldFail::Malformed)?;
    let script_id = match params.get("scriptId") {
        Ok(Str(value)) if !value.is_empty() => value.as_str(),
        _ => return Err(FieldFail::Malformed),
    };
    let url = match params.get("url") {
        Ok(Str(value)) => value.as_str(),
        _ => return Err(FieldFail::Malformed),
    };
    let hash = match params.get("hash") {
        Ok(Str(value)) => value.as_str(),
        _ => return Err(FieldFail::Malformed),
    };
    let build_id = match params.get("buildId") {
        Ok(Str(value)) => value.as_str(),
        _ => return Err(FieldFail::Malformed),
    };
    for key in ["startLine", "startColumn", "endLine", "endColumn", "executionContextId"] {
        match params.get(key) {
            Ok(value) => match json_i64_exact(value) {
                Ok(number) if number >= 0 => {}
                _ => return Err(FieldFail::Malformed),
            },
            Err(_) => return Err(FieldFail::Malformed),
        }
    }
    if script_id.len() > MAX_FIELD_BYTES || url.len() > MAX_FIELD_BYTES || hash.len() > MAX_FIELD_BYTES || build_id.len() > MAX_FIELD_BYTES {
        return Err(FieldFail::Oversize);
    }
    Ok((script_id, url))
}

fn json_i64_exact(value: &Json) -> std::result::Result<i64, NumberFail> {
    let crate::Json::Num(text) = value else {
        return Err(NumberFail::NotInteger);
    };
    let (negative, magnitude) = json_magnitude(text)?;
    if negative {
        if magnitude == 0 {
            return Ok(0);
        }
        if magnitude > u128::from(i64::MAX as u64) + 1 {
            return Err(NumberFail::OutOfRange);
        }
        if magnitude == u128::from(i64::MAX as u64) + 1 {
            return Ok(i64::MIN);
        }
        return Ok(-(magnitude as i64));
    }
    if magnitude > i64::MAX as u128 {
        return Err(NumberFail::OutOfRange);
    }
    Ok(magnitude as i64)
}

#[derive(Debug)]
enum NumberFail {
    NotInteger,
    OutOfRange,
}

/// Integer value of one JSON number token.
///
/// The token's character length is not the value. A long run of zeros around a
/// short significand can still be an in-range integer. Scanning stops at the
/// shared per-event byte budget; the walk stores only the running total.
fn json_magnitude(text: &str) -> std::result::Result<(bool, u128), NumberFail> {
    if text.len() > MAX_EVENT_FRAME_BYTES {
        return Err(NumberFail::OutOfRange);
    }
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'+') {
        return Err(NumberFail::NotInteger);
    }
    let mut index = 0usize;
    let mut negative = false;
    if bytes.first() == Some(&b'-') {
        negative = true;
        index = 1;
    }
    if index >= bytes.len() {
        return Err(NumberFail::NotInteger);
    }
    let mut exponent_at = None;
    let mut dot_at = None;
    for (offset, byte) in bytes[index..].iter().enumerate() {
        match byte {
            b'e' | b'E' => {
                exponent_at = Some(index + offset);
                break;
            }
            b'.' if dot_at.is_none() => dot_at = Some(index + offset),
            b'.' => return Err(NumberFail::NotInteger),
            b'0'..=b'9' => {}
            _ => return Err(NumberFail::NotInteger),
        }
    }
    let mantissa_end = exponent_at.unwrap_or(bytes.len());
    if mantissa_end == index {
        return Err(NumberFail::NotInteger);
    }
    let exponent = if let Some(at) = exponent_at {
        if at + 1 >= bytes.len() {
            return Err(NumberFail::NotInteger);
        }
        let exponent_text = std::str::from_utf8(&bytes[at + 1..]).map_err(|_| NumberFail::NotInteger)?;
        parse_exponent(exponent_text)?
    } else {
        0
    };
    let frac_len = if let Some(dot) = dot_at {
        if dot + 1 > mantissa_end {
            return Err(NumberFail::NotInteger);
        }
        let frac = mantissa_end - dot - 1;
        if frac == 0 {
            return Err(NumberFail::NotInteger);
        }
        i64::try_from(frac).map_err(|_| NumberFail::OutOfRange)?
    } else {
        0
    };
    let mut saw_digit = false;
    let mut sig_count: i64 = 0;
    let mut counting = false;
    for pos in index..mantissa_end {
        let byte = bytes[pos];
        if byte == b'.' {
            continue;
        }
        saw_digit = true;
        if !counting {
            if byte == b'0' {
                continue;
            }
            counting = true;
        }
        sig_count += 1;
    }
    if !saw_digit {
        return Err(NumberFail::NotInteger);
    }
    if sig_count == 0 {
        return Ok((negative, 0));
    }
    let power_of_last = i64::from(exponent) - frac_len;
    let first_power = power_of_last + sig_count - 1;
    if first_power > 38 {
        return Err(NumberFail::OutOfRange);
    }
    if first_power < 0 {
        return Err(NumberFail::NotInteger);
    }
    let mut value: u128 = 0;
    let mut power = first_power;
    let mut started = false;
    for pos in index..mantissa_end {
        let byte = bytes[pos];
        if byte == b'.' {
            continue;
        }
        if !started {
            if byte == b'0' {
                continue;
            }
            started = true;
        }
        let digit = u128::from(byte - b'0');
        if power >= 0 {
            if value > (u128::MAX - digit) / 10 {
                return Err(NumberFail::OutOfRange);
            }
            value = value * 10 + digit;
        } else if digit != 0 {
            return Err(NumberFail::NotInteger);
        }
        power -= 1;
    }
    if power >= 0 {
        let extra = power + 1;
        for _ in 0..extra {
            if value > u128::MAX / 10 {
                return Err(NumberFail::OutOfRange);
            }
            value *= 10;
        }
    }
    Ok((negative, value))
}

fn parse_exponent(text: &str) -> std::result::Result<i32, NumberFail> {
    if text.is_empty() {
        return Err(NumberFail::NotInteger);
    }
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NumberFail::NotInteger);
    }
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.len() > 9 {
        return Ok(if negative { -1_000_000_000 } else { 1_000_000_000 });
    }
    let value: i32 = trimmed.parse().map_err(|_| NumberFail::NotInteger)?;
    Ok(if negative { -value } else { value })
}

fn eligible(kind: &str, _url: &str) -> bool {
    matches!(kind, "node" | "worker" | "page")
}

/// Neutral runtime roles and the target kinds each role may observe.
fn runtime_targets(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "node" | "main-process" => Some(&["node"]),
        "renderer-process" => Some(&["page"]),
        "preload-script" => Some(&["page", "worker", "node"]),
        _ => None,
    }
}

fn runtime_compatible(kind: &str, target_kind: &str) -> bool {
    match runtime_targets(kind) {
        Some(kinds) => kinds.iter().any(|item| *item == target_kind),
        None => false,
    }
}

fn resolve_endpoint(raw: &str) -> std::result::Result<String, String> {
    let candidate = if raw.starts_with("http://") || raw.starts_with("https://") || raw.starts_with("ws://") || raw.starts_with("wss://") {
        literal_loopback(raw)?;
        if raw.starts_with("ws://") {
            format!("http://{}", raw.trim_start_matches("ws://"))
        } else {
            raw.to_string()
        }
    } else if raw.contains('\0') {
        return Err("inspector endpoint must be a literal loopback URL or a discovery file".into());
    } else {
        let path = Path::new(raw);
        if !path.is_file() {
            return Err("inspector endpoint must be a literal loopback URL or a discovery file".into());
        }
        let text = read_discovery_text(path)?;
        let line = text.lines().next().unwrap_or("").trim();
        if !line.is_empty() && line.chars().all(|ch| ch.is_ascii_digit()) {
            format!("http://127.0.0.1:{line}")
        } else if line.starts_with("http://") || line.starts_with("ws://") {
            literal_loopback(line)?;
            if line.starts_with("ws://") {
                format!("http://{}", line.trim_start_matches("ws://"))
            } else {
                line.to_string()
            }
        } else {
            return Err("discovery file does not contain a literal loopback endpoint".into());
        }
    };
    // Discovery speaks cleartext HTTP on one explicit loopback port. A file
    // or a ws URL is rewritten to that form, and the normalizer rejects the rest.
    normalize_inspector_endpoint(&candidate)
}

fn read_discovery_text(path: &Path) -> std::result::Result<String, String> {
    let linked = fs::symlink_metadata(path).map_err(|error| format!("discovery file could not be read: {error}"))?;
    if linked.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(|error| format!("discovery file could not be read: {error}"))?;
        let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        if path_escapes_directory(directory, &target) {
            return Err("discovery file symlink escapes its directory".into());
        }
        if let (Ok(resolved), Ok(root)) = (fs::canonicalize(path), fs::canonicalize(directory)) {
            if path_escapes_directory(&root, &resolved) {
                return Err("discovery file symlink escapes its directory".into());
            }
        }
    }
    let meta = fs::metadata(path).map_err(|error| format!("discovery file could not be read: {error}"))?;
    if meta.len() > MAX_DISCOVERY_FILE_BYTES {
        return Err(format!("discovery file exceeds {MAX_DISCOVERY_FILE_BYTES} bytes"));
    }
    let mut file = fs::File::open(path).map_err(|error| format!("discovery file could not be read: {error}"))?;
    let mut buf = vec![0u8; MAX_DISCOVERY_FILE_BYTES as usize + 1];
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => {
                filled = filled.saturating_add(read);
                if filled > MAX_DISCOVERY_FILE_BYTES as usize {
                    return Err(format!("discovery file exceeds {MAX_DISCOVERY_FILE_BYTES} bytes"));
                }
            }
            Err(error) => return Err(format!("discovery file could not be read: {error}")),
        }
    }
    if filled > MAX_DISCOVERY_FILE_BYTES as usize {
        return Err(format!("discovery file exceeds {MAX_DISCOVERY_FILE_BYTES} bytes"));
    }
    std::str::from_utf8(&buf[..filled]).map(|value| value.to_string()).map_err(|_| "discovery file is not UTF-8".to_string())
}

fn strip_verbatim(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let text = path.as_os_str().to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return std::path::PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn normalized_components(path: &Path) -> Vec<std::path::Component<'_>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => match parts.last().copied() {
                Some(std::path::Component::Normal(_)) => {
                    parts.pop();
                }
                Some(std::path::Component::RootDir) | Some(std::path::Component::Prefix(_)) => {}
                _ => parts.push(component),
            },
            other => parts.push(other),
        }
    }
    parts
}

fn component_anchored(parts: &[std::path::Component<'_>]) -> bool {
    matches!(parts.first(), Some(std::path::Component::Prefix(_)) | Some(std::path::Component::RootDir))
}

fn path_escapes_directory(directory: &Path, target: &Path) -> bool {
    if target.as_os_str().is_empty() {
        return true;
    }
    if target.is_absolute() {
        let base_path = strip_verbatim(directory);
        let target_path = strip_verbatim(target);
        let base = normalized_components(&base_path);
        let parts = normalized_components(&target_path);
        if base.is_empty() || parts.is_empty() || !component_anchored(&base) || !component_anchored(&parts) {
            return true;
        }
        return parts.len() < base.len() || parts[..base.len()] != base[..];
    }
    let mut depth = 0i32;
    for component in target.components() {
        match component {
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            std::path::Component::Normal(_) => depth = depth.saturating_add(1),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return true,
            std::path::Component::CurDir => {}
        }
    }
    false
}

struct InspectorSession {
    stream: TcpStream,
    incoming: Vec<u8>,
    next_id: i64,
    session_read: u64,
    stop: bool,
    /// Bytes already taken toward the frame currently being read. Zero means the
    /// session is waiting for a new frame, so an idle timeout is the window end.
    message_progress: u64,
}

enum SessionMessage {
    Text(String),
    Oversized,
    Closed,
}

impl Drop for InspectorSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

impl InspectorSession {
    fn open(websocket: &str, timeout_ms: u64) -> std::result::Result<Self, String> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let (address, path, host) = websocket_target(websocket)?;
        let stream = TcpStream::connect_timeout(&address, deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)))
            .map_err(|error| format!("debug socket connect failed: {error}"))?;
        stream.set_nodelay(true).ok();
        let key = websocket_client_key()?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        let mut session = Self { stream, incoming: Vec::new(), next_id: 1, session_read: 0, stop: false, message_progress: 0 };
        session.write_all(request.as_bytes(), deadline)?;
        let header = session.read_handshake(deadline)?;
        if !handshake_status_is_101(&header) {
            return Err(format!("debug handshake status was not 101: {}", header.lines().next().unwrap_or("")));
        }
        if !header_has_token(&header, "upgrade", "websocket") {
            return Err("debug handshake missing Upgrade: websocket".into());
        }
        if !header_has_token(&header, "connection", "upgrade") {
            return Err("debug handshake missing Connection: Upgrade".into());
        }
        let accept = header_value(&header, "sec-websocket-accept").ok_or("debug handshake missing accept")?;
        if accept.trim() != cdp_client::websocket_accept(&key) {
            return Err("debug handshake accept value did not match".into());
        }
        Ok(session)
    }

    fn call(&mut self, method: &str, params: &Json, folded: &mut Observation) -> std::result::Result<(), String> {
        let deadline = Instant::now() + Duration::from_millis(COMMAND_TIMEOUT_MS);
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let message = cdp_client::js_obj(vec![
            ("id", cdp_client::js_i64(id)),
            ("method", cdp_client::js_str(method)),
            ("params", params.clone()),
        ]);
        self.write_text(&message.string(), deadline)?;
        loop {
            if self.stop || folded.scan_stopped {
                return Err(format!("{method}: event scan bound was reached before the command completed"));
            }
            match self.read_text_message(deadline)? {
                SessionMessage::Closed => return Err(format!("{method}: debug peer closed the socket")),
                SessionMessage::Oversized => {
                    self.note_oversized(folded);
                    if folded.scan_stopped {
                        self.stop = true;
                        return Err(format!("{method}: event scan bound was reached before the command completed"));
                    }
                }
                SessionMessage::Text(text) => {
                    let value = match cdp_client::parse_json(&text) {
                        Ok(value) => value,
                        Err(_) => {
                            self.note_malformed(folded)?;
                            continue;
                        }
                    };
                    if let Ok(id_value) = value.get("id") {
                        if json_i64_exact(id_value).ok() == Some(id) {
                            if let Ok(error) = value.get("error") {
                                let text = error.get("message").and_then(|item| item.text()).unwrap_or("command failed");
                                return Err(format!("{method}: {text}"));
                            }
                            let Ok(result) = value.get("result") else {
                                return Err(format!("{method}: response omitted result and error"));
                            };
                            if let Err(reason) = validate_command_result(method, result) {
                                return Err(format!("{method}: {reason}"));
                            }
                            return Ok(());
                        }
                    }
                    if value.get("method").is_ok() {
                        self.note_event(folded, &value)?;
                    }
                }
            }
        }
    }

    fn collect(&mut self, window_ms: u64, folded: &mut Observation) -> std::result::Result<(), String> {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(window_ms);
        while Instant::now() < deadline && !self.stop && !folded.scan_stopped {
            match self.read_text_message(deadline) {
                Ok(SessionMessage::Closed) => {
                    note_early_peer_close(started, window_ms, folded);
                    break;
                }
                Ok(SessionMessage::Oversized) => {
                    self.note_oversized(folded);
                    if folded.scan_stopped {
                        self.stop = true;
                    }
                }
                Ok(SessionMessage::Text(text)) => match cdp_client::parse_json(&text) {
                    Ok(value) => {
                        if value.get("method").is_ok() {
                            let _ = self.note_event(folded, &value);
                        }
                    }
                    Err(_) => {
                        let _ = self.note_malformed(folded);
                    }
                },
                Err(error) if error.contains(MALFORMED_CLOSE) => {
                    let _ = self.note_malformed(folded);
                    folded.partial_frame = true;
                    self.stop = true;
                    break;
                }
                Err(error) if error.contains("partial debug frame") => {
                    let _ = self.note_malformed(folded);
                    folded.partial_frame = true;
                    self.stop = true;
                    break;
                }
                Err(error) if error.contains("collection budget") => {
                    folded.budget_stopped = true;
                    self.stop = true;
                    break;
                }
                Err(error) if error.contains("collection limit") => {
                    folded.frame_limit_stopped = true;
                    self.stop = true;
                    break;
                }
                Err(error) if self.message_progress == 0 && error.contains("timed out") => break,
                Err(error) if self.message_progress == 0 && peer_transport_closed(&error) => {
                    note_early_peer_close(started, window_ms, folded);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        note_bound_stop(started, window_ms, folded);
        Ok(())
    }

    fn close(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn note_oversized(&mut self, folded: &mut Observation) {
        folded.inbound_omitted = true;
        folded.scanned = folded.scanned.saturating_add(1);
        if folded.scanned >= MAX_SCANNED_EVENTS as u64 {
            folded.scan_stopped = true;
            self.stop = true;
        }
    }

    fn note_malformed(&mut self, folded: &mut Observation) -> std::result::Result<(), String> {
        if folded.inbound_omitted {
            folded.read_after_inbound_omission = true;
        }
        folded.malformed += 1;
        folded.scanned = folded.scanned.saturating_add(1);
        if folded.scanned >= MAX_SCANNED_EVENTS as u64 {
            folded.scan_stopped = true;
            self.stop = true;
            return Err("event scan bound was reached before the command completed".into());
        }
        Ok(())
    }

    fn note_event(&mut self, folded: &mut Observation, event: &Json) -> std::result::Result<(), String> {
        if folded.inbound_omitted {
            folded.read_after_inbound_omission = true;
        }
        if folded.scanned >= MAX_SCANNED_EVENTS as u64 {
            folded.scan_stopped = true;
            self.stop = true;
            return Err("event scan bound was reached before the command completed".into());
        }
        folded.scanned = folded.scanned.saturating_add(1);
        folded.absorb(event);
        if folded.scanned >= MAX_SCANNED_EVENTS as u64 {
            folded.scan_stopped = true;
            self.stop = true;
        }
        Ok(())
    }

    fn remaining_budget(&self) -> u64 {
        MAX_SESSION_READ_BYTES.saturating_sub(self.session_read)
    }

    fn note_read(&mut self, bytes: u64) {
        self.session_read = self.session_read.saturating_add(bytes);
    }

    fn read_text_message(&mut self, deadline: Instant) -> std::result::Result<SessionMessage, String> {
        match self.read_text_message_body(deadline) {
            Err(error) if self.message_progress > 0 && transport_interrupted(&error) => Err("partial debug frame was dropped".into()),
            other => other,
        }
    }

    fn read_text_message_body(&mut self, deadline: Instant) -> std::result::Result<SessionMessage, String> {
        let mut assembled: Vec<u8> = Vec::new();
        let mut started = false;
        let mut binary = false;
        loop {
            if !started {
                self.message_progress = self.incoming.len() as u64;
            }
            let (opcode, fin, length) = self.read_frame_header(deadline)?;
            if length > MAX_PROTOCOL_FRAME_BYTES {
                return Err("debug frame exceeds the collection limit".into());
            }
            if length > self.remaining_budget() {
                return Err("debug frame exceeds the collection budget".into());
            }
            if matches!(opcode, 0x8 | 0x9 | 0xA) {
                if !fin || length > 125 {
                    return Err("debug control frame is malformed".into());
                }
                self.note_read(length);
                let payload = self.read_exact(length_to_usize(length)?, deadline)?;
                match opcode {
                    0x8 => {
                        if !close_payload_has_status(&payload) {
                            return Err(MALFORMED_CLOSE.into());
                        }
                        let _ = self.write_control(0x8, &payload, deadline);
                        return Ok(SessionMessage::Closed);
                    }
                    0x9 => self.write_control(0xA, &payload, deadline)?,
                    _ => {}
                }
                continue;
            }
            let projected = (assembled.len() as u64).saturating_add(length);
            if projected > MAX_EVENT_FRAME_BYTES as u64 {
                self.message_progress = self.message_progress.saturating_add(1).max(1);
                self.note_read(length);
                self.discard(length, deadline)?;
                if !fin {
                    self.skip_continuations(deadline)?;
                }
                return Ok(SessionMessage::Oversized);
            }
            self.note_read(length);
            let payload = self.read_exact(length_to_usize(length)?, deadline)?;
            match opcode {
                0x1 | 0x2 => {
                    if started {
                        return Err("debug protocol nested a new message inside a fragment".into());
                    }
                    started = true;
                    binary = opcode == 0x2;
                    assembled = payload;
                }
                0x0 => {
                    if !started {
                        return Err("debug protocol sent a continuation without a start".into());
                    }
                    assembled.extend_from_slice(&payload);
                }
                _ => return Err(format!("debug protocol opcode {opcode} is not supported")),
            }
            if fin {
                break;
            }
        }
        if binary {
            return Err("debug peer sent a binary message".into());
        }
        String::from_utf8(assembled).map(SessionMessage::Text).map_err(|_| "debug message was not UTF-8".to_string())
    }

    fn skip_continuations(&mut self, deadline: Instant) -> std::result::Result<(), String> {
        loop {
            let (opcode, fin, length) = self.read_frame_header(deadline)?;
            if length > MAX_PROTOCOL_FRAME_BYTES {
                return Err("debug frame exceeds the collection limit".into());
            }
            if length > self.remaining_budget() {
                return Err("debug frame exceeds the collection budget".into());
            }
            if opcode != 0x0 {
                return Err("debug protocol nested a new message inside a fragment".into());
            }
            self.note_read(length);
            self.discard(length, deadline)?;
            if fin {
                return Ok(());
            }
        }
    }

    fn read_frame_header(&mut self, deadline: Instant) -> std::result::Result<(u8, bool, u64), String> {
        let first = self.read_exact(2, deadline)?;
        if first[0] & 0x70 != 0 {
            return Err("debug frame uses an unsupported extension".into());
        }
        let fin = first[0] & 0x80 != 0;
        let opcode = first[0] & 0x0F;
        if first[1] & 0x80 != 0 {
            return Err("debug server frame was masked".into());
        }
        let marker = first[1] & 0x7F;
        let length = if marker < 126 {
            u64::from(marker)
        } else if marker == 126 {
            let extra = self.read_exact(2, deadline)?;
            let value = u64::from(u16::from_be_bytes([extra[0], extra[1]]));
            if value < 126 {
                return Err("debug frame length is not minimally encoded".into());
            }
            value
        } else {
            let extra = self.read_exact(8, deadline)?;
            let mut wide = [0u8; 8];
            wide.copy_from_slice(&extra);
            let value = u64::from_be_bytes(wide);
            if value & 0x8000_0000_0000_0000 != 0 {
                return Err("debug frame length is invalid".into());
            }
            if value < 65536 {
                return Err("debug frame length is not minimally encoded".into());
            }
            value
        };
        Ok((opcode, fin, length))
    }

    fn read_exact(&mut self, count: usize, deadline: Instant) -> std::result::Result<Vec<u8>, String> {
        if count > MAX_EVENT_FRAME_BYTES {
            return Err("debug frame exceeds the collection limit".into());
        }
        while self.incoming.len() < count {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err("debug read timed out".into());
            }
            self.stream.set_read_timeout(Some(remain)).ok();
            let mut buf = [0u8; 8192];
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("debug socket closed".into()),
                Ok(read) => {
                    self.message_progress = self.message_progress.saturating_add(read as u64);
                    if self.incoming.len().saturating_add(read) > MAX_EVENT_FRAME_BYTES.saturating_add(8192) {
                        return Err("debug frame exceeds the collection limit".into());
                    }
                    self.incoming.extend_from_slice(&buf[..read]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("debug read timed out".into());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("debug read failed: {error}")),
            }
        }
        Ok(self.incoming.drain(..count).collect())
    }

    fn discard(&mut self, mut length: u64, deadline: Instant) -> std::result::Result<(), String> {
        if !self.incoming.is_empty() {
            let take = (self.incoming.len() as u64).min(length) as usize;
            self.incoming.drain(..take);
            length = length.saturating_sub(take as u64);
        }
        let mut buf = [0u8; 8192];
        while length > 0 {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err("debug read timed out".into());
            }
            self.stream.set_read_timeout(Some(remain)).ok();
            let want = std::cmp::min(length, buf.len() as u64) as usize;
            match self.stream.read(&mut buf[..want]) {
                Ok(0) => return Err("debug socket closed".into()),
                Ok(read) => {
                    self.message_progress = self.message_progress.saturating_add(read as u64);
                    length = length.saturating_sub(read as u64);
                }
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("debug read timed out".into());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("debug read failed: {error}")),
            }
        }
        Ok(())
    }

    fn write_text(&mut self, text: &str, deadline: Instant) -> std::result::Result<(), String> {
        let payload = text.as_bytes();
        if payload.len() > MAX_EVENT_FRAME_BYTES {
            return Err("debug message exceeds the collection limit".into());
        }
        let mask = random_mask()?;
        let mut frame = Vec::with_capacity(payload.len().saturating_add(14));
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.write_all(&frame, deadline)
    }

    fn write_control(&mut self, opcode: u8, payload: &[u8], deadline: Instant) -> std::result::Result<(), String> {
        let payload = if payload.len() > 125 { &payload[..125] } else { payload };
        let mask = random_mask()?;
        let mut frame = Vec::with_capacity(payload.len().saturating_add(6));
        frame.push(0x80 | opcode);
        frame.push(0x80 | payload.len() as u8);
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.write_all(&frame, deadline)
    }

    fn write_all(&mut self, bytes: &[u8], deadline: Instant) -> std::result::Result<(), String> {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err("debug write timed out".into());
        }
        self.stream.set_write_timeout(Some(remain)).ok();
        self.stream.write_all(bytes).map_err(|error| format!("debug write failed: {error}"))
    }

    fn read_handshake(&mut self, deadline: Instant) -> std::result::Result<String, String> {
        while self.incoming.windows(4).position(|window| window == b"\r\n\r\n").is_none() {
            if self.incoming.len() > MAX_HANDSHAKE_BYTES {
                return Err("debug handshake header is too large".into());
            }
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err("debug read timed out".into());
            }
            self.stream.set_read_timeout(Some(remain)).ok();
            let mut buf = [0u8; 1024];
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("debug handshake ended early".into()),
                Ok(read) => {
                    if self.incoming.len().saturating_add(read) > MAX_HANDSHAKE_BYTES.saturating_add(1024) {
                        return Err("debug handshake header is too large".into());
                    }
                    self.incoming.extend_from_slice(&buf[..read]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err("debug read timed out".into());
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("debug handshake read failed: {error}")),
            }
        }
        let end = self.incoming.windows(4).position(|window| window == b"\r\n\r\n").ok_or("debug handshake missing header end")?;
        if end > MAX_HANDSHAKE_BYTES {
            return Err("debug handshake header is too large".into());
        }
        let header = String::from_utf8_lossy(&self.incoming[..end]).into_owned();
        self.incoming.drain(..end.saturating_add(4));
        Ok(header)
    }
}

fn length_to_usize(length: u64) -> std::result::Result<usize, String> {
    usize::try_from(length).map_err(|_| "debug frame exceeds the collection limit".to_string())
}

fn transport_interrupted(error: &str) -> bool {
    error.contains("timed out") || peer_transport_closed(error)
}

fn peer_transport_closed(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("closed") || lower.contains("reset") || lower.contains("broken pipe") || lower.contains("aborted")
}

fn validate_command_result(method: &str, result: &Json) -> std::result::Result<(), String> {
    if !matches!(result, Obj(_)) {
        return Err("result must be an object".into());
    }
    if method == "Debugger.enable" {
        match result.get("debuggerId") {
            Ok(Str(value)) if !value.is_empty() && value.len() <= MAX_FIELD_BYTES => Ok(()),
            Ok(Str(value)) if value.len() > MAX_FIELD_BYTES => Err("result debuggerId exceeds the field limit".into()),
            _ => Err("result must include a string debuggerId".into()),
        }
    } else {
        Ok(())
    }
}

fn note_bound_stop(started: Instant, window_ms: u64, folded: &mut Observation) {
    if folded.window_ended_early {
        return;
    }
    let stopped = folded.scan_stopped || folded.frame_limit_stopped || folded.budget_stopped || folded.partial_frame;
    if !stopped || window_ms == 0 {
        return;
    }
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_millis(window_ms) {
        return;
    }
    let millis = u64::try_from(elapsed.as_millis()).unwrap_or(window_ms);
    folded.elapsed_ms = millis.min(window_ms);
    folded.bound_ended_early = true;
}

fn note_early_peer_close(started: Instant, window_ms: u64, folded: &mut Observation) {
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_millis(window_ms) {
        return;
    }
    folded.window_ended_early = true;
    let millis = u64::try_from(elapsed.as_millis()).unwrap_or(0);
    folded.elapsed_ms = millis.min(window_ms);
}

fn websocket_target(raw: &str) -> std::result::Result<(SocketAddr, String, String), String> {
    literal_loopback(raw)?;
    let rest = raw.trim().strip_prefix("ws://").ok_or("websocket URL must use ws://")?;
    if rest.contains('@') || rest.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err("websocket URL is not a literal loopback endpoint".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if path.bytes().any(|byte| byte < 0x20 || byte == 0x7F || byte == b' ') {
        return Err("websocket path contains a control character or space".into());
    }
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or("invalid IPv6 endpoint")?;
        let host = &inner[..end];
        let port_text = inner[end + 1..].strip_prefix(':').ok_or("endpoint port is invalid")?;
        (host, port_text)
    } else {
        let (host, port_text) = authority.rsplit_once(':').ok_or("endpoint port is invalid")?;
        (host, port_text)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Err("inspector endpoint must be a literal loopback address".into());
    }
    let port: u16 = port_text.parse().map_err(|_| "endpoint port is invalid".to_string())?;
    if port == 0 {
        return Err("endpoint port is invalid".into());
    }
    let ip: IpAddr = host.parse().map_err(|_| "endpoint host is not a loopback address".to_string())?;
    let loopback = match ip {
        IpAddr::V4(value) => value.octets()[0] == 127,
        IpAddr::V6(value) => value.is_loopback(),
    };
    if !loopback {
        return Err("endpoint host is not a loopback address".into());
    }
    let host_header = match ip {
        IpAddr::V4(value) => format!("{value}:{port}"),
        IpAddr::V6(value) => format!("[{value}]:{port}"),
    };
    Ok((SocketAddr::new(ip, port), path, host_header))
}

fn handshake_status_is_101(header: &str) -> bool {
    let line = header.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    matches!(version, "HTTP/1.0" | "HTTP/1.1") && code == "101"
}

/// An empty close body is allowed. A nonempty body starts with a two-byte
/// status code, and any reason after that status must be text.
fn close_payload_has_status(payload: &[u8]) -> bool {
    payload.is_empty() || (payload.len() >= 2 && std::str::from_utf8(&payload[2..]).is_ok())
}

fn header_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for line in header.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case(name) {
                return Some(value.trim());
            }
        }
    }
    None
}

fn header_has_token(header: &str, name: &str, token: &str) -> bool {
    header.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else { return false };
        key.trim().eq_ignore_ascii_case(name) && value.split(',').any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

fn websocket_client_key() -> std::result::Result<String, String> {
    let mut bytes = [0u8; 16];
    fill_entropy(&mut bytes)?;
    Ok(base64_encode(&bytes))
}

fn random_mask() -> std::result::Result<[u8; 4], String> {
    let mut bytes = [0u8; 4];
    fill_entropy(&mut bytes)?;
    Ok(bytes)
}

fn fill_entropy(dest: &mut [u8]) -> std::result::Result<(), String> {
    if dest.is_empty() {
        return Ok(());
    }
    if fill_entropy_os(dest) {
        Ok(())
    } else {
        Err("operating system entropy is unavailable".into())
    }
}

#[cfg(windows)]
fn fill_entropy_os(dest: &mut [u8]) -> bool {
    #[link(name = "advapi32")]
    extern "system" {
        #[link_name = "SystemFunction036"]
        fn rtl_gen_random(buffer: *mut u8, length: u32) -> u8;
    }
    let mut offset = 0usize;
    while offset < dest.len() {
        let chunk = (dest.len() - offset).min(1 << 20) as u32;
        let ok = unsafe { rtl_gen_random(dest[offset..].as_mut_ptr(), chunk) };
        if ok == 0 {
            return false;
        }
        offset = offset.saturating_add(chunk as usize);
    }
    true
}

#[cfg(not(windows))]
fn fill_entropy_os(dest: &mut [u8]) -> bool {
    #[link(name = "c")]
    extern "C" {
        fn getentropy(buffer: *mut u8, length: usize) -> i32;
    }
    let mut offset = 0usize;
    while offset < dest.len() {
        let chunk = (dest.len() - offset).min(256);
        let status = unsafe { getentropy(dest[offset..].as_mut_ptr(), chunk) };
        if status != 0 {
            return false;
        }
        offset = offset.saturating_add(chunk);
    }
    true
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0usize;
    while index + 3 <= data.len() {
        let word = (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8) | u32::from(data[index + 2]);
        out.push(TABLE[((word >> 18) & 63) as usize] as char);
        out.push(TABLE[((word >> 12) & 63) as usize] as char);
        out.push(TABLE[((word >> 6) & 63) as usize] as char);
        out.push(TABLE[(word & 63) as usize] as char);
        index += 3;
    }
    if index < data.len() {
        let remain = data.len() - index;
        let word = if remain == 1 {
            u32::from(data[index]) << 16
        } else {
            (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8)
        };
        out.push(TABLE[((word >> 18) & 63) as usize] as char);
        out.push(TABLE[((word >> 12) & 63) as usize] as char);
        if remain == 2 {
            out.push(TABLE[((word >> 6) & 63) as usize] as char);
            out.push('=');
        } else {
            out.push('=');
            out.push('=');
        }
    }
    out
}

fn object(value: &Json) -> std::result::Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(map) => Ok(map),
        _ => Err("Expected object".into()),
    }
}

fn require(map: &BTreeMap<String, Json>, required: &[&str], optional: &[&str]) -> std::result::Result<(), String> {
    for key in required {
        if !map.contains_key(*key) {
            return Err(format!("Missing {key}"));
        }
    }
    for key in map.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(format!("Unknown field {key}"));
        }
    }
    Ok(())
}

fn text<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> std::result::Result<&'a str, String> {
    match map.get(key) {
        Some(crate::Json::Str(value)) if !value.is_empty() => Ok(value),
        Some(crate::Json::Str(_)) => Err(format!("{key} must not be empty")),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("Missing {key}")),
    }
}
