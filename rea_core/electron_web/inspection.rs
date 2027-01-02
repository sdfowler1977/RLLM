//! Passive Electron file-page discovery and inspection.
//! Page commands use the target's direct page socket. `Target.getTargets` uses
//! the browser socket. Flattened browser sessions need `sessionId` on each
//! command, and `DebugLink::request` cannot send one.
use super::{
    display_local_path, envelope, get, json_array, json_num, json_obj, json_string, required_text, strict_keys,
};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, MAIN_SEPARATOR};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DISCOVERY_TIMEOUT_MS: u64 = 10_000;
const COMMAND_TIMEOUT_MS: u64 = 20_000;
const DISCOVERY_BYTES: usize = 8 * 1024 * 1024;
const SCRIPT_METADATA_BYTES: usize = 8 * 1024 * 1024;
const ASAR_HEADER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TIMER_MS: i64 = 2_147_483_647;
const HOST_LIMIT: &str = "Browser host platform and architecture were not observed.";
const UNCLASSIFIED: &str = "Analysis could not complete, and REA did not classify the failure. Review the reported details.";

type Out<T> = std::result::Result<T, String>;

struct Version {
    product: String,
    protocol_version: String,
    revision: String,
    user_agent: String,
    js_version: String,
}

struct SocketEndpoint {
    scope: &'static str,
    target_id: Option<String>,
    url: String,
}

struct DiscoveredTarget {
    id: String,
    kind: String,
    title: String,
    url: String,
    attached: Option<bool>,
    page_socket: Option<SocketEndpoint>,
}

struct Discovery {
    version: Version,
    browser_socket: Option<String>,
    targets: Vec<DiscoveredTarget>,
    limitations: Vec<String>,
    ambiguous: Vec<String>,
}

struct InspectInput {
    endpoint: String,
    target_id: String,
    observation_ms: i64,
    command_timeout_ms: u64,
    command_timeout_supplied: Option<i64>,
    include_sources: bool,
}

#[derive(Clone)]
struct ScriptFact {
    script_id: String,
    raw_url: String,
    hash: Option<String>,
    length: Option<i64>,
    is_module: Option<bool>,
    language: Option<String>,
    frame_id: Option<String>,
    claims: Vec<(String, String)>,
    has_source_url: Option<bool>,
    generation: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
struct FrameDocument {
    url: String,
    loader_id: String,
    parent_id: Option<String>,
}

#[derive(Clone)]
struct FrameNode {
    frame_id: Option<String>,
    parent_relation: ParentRelation,
    parent_id: Option<String>,
    scope_url: String,
    missing_url: bool,
    loader_id: Option<String>,
    loader_invalid: bool,
    enclosing: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentRelation { Root, Child, Unknown, NotApplicable }

struct Completeness {
    policy: BTreeSet<String>,
    attach: BTreeSet<String>,
    truncated: BTreeSet<String>,
    unavailable: BTreeSet<String>,
    excluded: BTreeMap<(String, String), Option<i64>>,
    /// The named blocker behind each exclusion, so a refusal names the gate
    /// that stopped it. The coarse counters above stay the aggregate view.
    blockers: BTreeMap<(String, String), NamedBlocker>,
    dropped: BTreeMap<&'static str, i64>,
}

/// One named blocker: the distinct reason a section's content was excluded,
/// with the sentence that names it and the count of the exclusions it caused.
#[derive(Clone, Debug)]
struct NamedBlocker {
    section: String,
    bucket: String,
    reason: String,
    detail: String,
    count: Option<i64>,
}

struct ObserveState {
    completeness: Completeness,
    scripts: Vec<ScriptFact>,
    script_bytes: usize,
    contexts: BTreeMap<String, FrameClaim>,
    generations: BTreeMap<String, u64>,
    parents: BTreeMap<String, Option<String>>,
    documents: BTreeMap<String, FrameDocument>,
    unknown_documents: BTreeSet<String>,
    authorized: BTreeSet<String>,
    excluded_generations: BTreeSet<String>,
    limitations: Vec<String>,
    main_frame_id: Option<String>,
    last_main_document: Option<FrameDocument>,
    navigation_during_capture: bool,
}

#[derive(Clone)]
struct FrameClaim {
    state: ClaimState,
    frame_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClaimState { Missing, Invalid, Observed }

struct FrameRead {
    frames: Vec<Json>,
    parents: BTreeMap<String, Option<String>>,
    excluded_ids: BTreeSet<String>,
    generations: BTreeMap<String, u64>,
    documents: BTreeMap<String, FrameDocument>,
    unproven_documents: BTreeSet<String>,
    nodes: Vec<FrameNode>,
}

pub fn list_electron_targets(args: &Json) -> Out<Json> {
    strict_keys(args, &["cdp_endpoint"], &[])?;
    let endpoint = normalize_http_endpoint(&required_text(args, "cdp_endpoint")?)?;
    let discovery = discover(&endpoint, "list_electron_targets")?;
    let mut included = Vec::new();
    let mut unsupported_url = 0i64;
    let mut non_page = 0i64;
    let mut unconnectable = 0i64;
    let mut blockers: BTreeMap<&'static str, (String, i64)> = BTreeMap::new();
    for target in &discovery.targets {
        if target.kind != "page" {
            non_page += 1;
            continue;
        }
        let path = match authorized_file(&target.url) {
            Ok(path) => path,
            Err(blocker) => {
                // The counter stays the aggregate view; the named blocker says
                // which gate stopped this target, so the exclusion is not
                // anonymous.
                unsupported_url += 1;
                let entry = blockers.entry(blocker.reason).or_insert_with(|| (blocker.detail.clone(), 0));
                entry.1 += 1;
                continue;
            }
        };
        if !target_connectable(&discovery, target) {
            unconnectable += 1;
            continue;
        }
        included.push(json_obj(vec![
            ("target_id", json_string(&target.id)),
            ("type", json_string(&target.kind)),
            ("title", json_string(&target.title)),
            ("file_path", json_string(&path)),
            ("attached", match target.attached { Some(value) => Bool(value), None => Null }),
        ]));
    }
    included.sort_by(|left, right| code_point_cmp(field_text(left, "target_id"), field_text(right, "target_id")));
    let mut limitations = discovery.limitations;
    limitations.push("Every local file page exposed by the selected loopback CDP endpoint is eligible for listing.".into());
    if unconnectable > 0 {
        limitations.push(format!("{unconnectable} otherwise allowed page target(s) lacked a validated direct CDP WebSocket and were excluded."));
    }
    if included.iter().any(|target| matches!(get(target, "attached"), Null)) {
        limitations.push("CDP discovery could not establish debugger attachment state for one or more targets.".into());
    }
    let result = json_obj(vec![
        ("browser", version_json(&discovery.version)),
        ("targets", json_array(included)),
        ("excluded", json_obj(vec![
            ("unsupported_url", json_num(unsupported_url)),
            ("non_page", json_num(non_page)),
            ("blockers", json_array(blockers.iter().map(|(reason, (detail, count))| json_obj(vec![
                ("blocker", json_string(reason)),
                ("detail", json_string(detail)),
                ("count", json_num(*count)),
            ])).collect())),
        ])),
        ("limitations", strings(&limitations)),
    ]);
    Ok(finish("list_electron_targets", json_obj(vec![("cdp_endpoint", json_string(&endpoint))]), result, limitations))
}

pub fn inspect_electron_page(args: &Json) -> Out<Json> {
    let input = parse_inspect(args)?;
    let discovery = discover(&input.endpoint, "inspect_electron_page")?;
    let target = select_target(&discovery, &input.target_id, "inspect_electron_page")?;
    if target.kind != "page" {
        return Err(fail("inspect_electron_page", "target_not_allowed", Some(format!("The selected target {} has type '{}'; only page targets are admitted.", target.id, target.kind)), Some("Select a page target from the same CDP endpoint and retry.".to_string())));
    }
    let main_path = authorized_file(&target.url).map_err(|blocker| fail(
        "inspect_electron_page",
        "target_not_allowed",
        Some(format!("The selected target {} was refused: {}.", target.id, blocker.detail)),
        Some("Select a page target whose URL is a local file:// URL naming an existing file on this host, then retry.".to_string()),
    ))?;
    let page_socket = target.page_socket.as_ref().ok_or_else(|| {
        fail("inspect_electron_page", "invalid_endpoint_response", None, None)
    })?;
    let mut page = connect_debug(&page_socket.url, input.command_timeout_ms, "inspect_electron_page")?;
    let mut seen = 0usize;
    let outcome = inspect_page(&input, &discovery, target, &main_path, &mut page, &mut seen);
    page.close_link();
    outcome
}

fn inspect_page(input: &InspectInput, discovery: &Discovery, target: &DiscoveredTarget, main_path: &str, page: &mut crate::cdp_client::DebugLink, seen: &mut usize) -> Out<Json> {
    let started_at = now_iso();
    let mut state = ObserveState::new(discovery, target.attached);
    send(page, seen, &mut state, "Page.enable", json_obj(Vec::new()), input)?;
    let initial = read_frames(page, seen, &mut state, input)?;
    let main = selected_main(&initial, None)?;
    if !initial.unproven_documents.contains(&main.0) && unproven_ids(&initial, &state).contains(&main.0) {
        return Err(fail("inspect_electron_page", "target_changed", None, None));
    }
    let main_id = main.0.clone();
    let main_file = main.1.clone();
    state.main_frame_id = Some(main_id.clone());
    state.last_main_document = state.documents.get(&main_id).cloned();
    authorize_generations(&initial, &mut state);
    send(page, seen, &mut state, "Runtime.enable", json_obj(Vec::new()), input)?;
    send(page, seen, &mut state, "Debugger.enable", json_obj(Vec::new()), input)?;
    page.collect_for(input.observation_ms.max(0) as u64).map_err(|error| command_failure("inspect_electron_page", "observation", &error, input.command_timeout_ms))?;
    drain(page, seen, &mut state);
    let current = read_frames(page, seen, &mut state, input)?;
    let frames = current.frames.clone();
    authorize_generations(&current, &mut state);
    if inventory_key(&initial.frames) != inventory_key(&frames) {
        state.limitations.push("The frame inventory changed during observation. Returned frames describe the current inventory; retained script frame IDs can identify earlier authorized frames.".into());
    }
    let frame_ids = frames.iter().filter_map(|frame| get(frame, "frame_id").text().ok().map(|text| text.to_string())).collect::<BTreeSet<_>>();
    let resources = capture_resources(page, seen, &mut state, input)?;
    let dom = capture_dom(page, seen, &mut state, input)?;
    let scripts = capture_scripts(page, seen, &mut state, input)?;
    let workers = capture_workers(discovery, &target.id, &frame_ids, &mut state, input)?;
    let final_frames = assert_stable(page, seen, &mut state, &main_file, input)?;
    if inventory_key(&frames) != inventory_key(&final_frames) {
        for section in ["frames", "scripts", "workers"] {
            state.completeness.attach_limited(section);
        }
        state.limitations.push("The frame inventory changed during content capture; frame membership and dependent attribution are incomplete.".into());
    }
    if state.navigation_during_capture {
        return Err(fail("inspect_electron_page", "target_changed", None, None));
    }
    let _ = main_path;
    let result = json_obj(vec![
        ("browser", version_json(&discovery.version)),
        ("target", json_obj(vec![
            ("target_id", json_string(&target.id)),
            ("type", json_string(&target.kind)),
            ("title", json_string(&target.title)),
            ("file_path", json_string(&main_file)),
            ("attached", match target.attached { Some(value) => Bool(value), None => Null }),
        ])),
        ("capture_window", json_obj(vec![
            ("started_at", json_string(&started_at)),
            ("ended_at", json_string(&now_iso())),
            ("observation_ms", json_num(input.observation_ms)),
        ])),
        ("completeness", state.completeness.snapshot()),
        ("frames", json_array(frames)),
        ("dom", dom),
        ("scripts", scripts),
        ("resources", json_array(resources)),
        ("workers", json_array(workers)),
        ("limitations", strings(&state.limitations)),
    ]);
    let mut parameters = vec![
        ("cdp_endpoint", json_string(&input.endpoint)),
        ("target_id", json_string(&input.target_id)),
        ("observation_ms", json_num(input.observation_ms)),
        ("include_script_sources", Bool(input.include_sources)),
    ];
    if let Some(timeout) = input.command_timeout_supplied {
        parameters.push(("command_timeout_ms", json_num(timeout)));
    }
    Ok(finish("inspect_electron_page", json_obj(parameters), result, state.limitations))
}

fn parse_inspect(args: &Json) -> Out<InspectInput> {
    strict_keys(args, &["cdp_endpoint", "target_id"], &["observation_ms", "command_timeout_ms", "include_script_sources"])?;
    let endpoint = normalize_http_endpoint(&required_text(args, "cdp_endpoint")?)?;
    let target_id = required_text(args, "target_id")?;
    let observation_ms = match get(args, "observation_ms") {
        Null => 100,
        other => match zod_int(other) {
            Some(value) if (0..=MAX_TIMER_MS).contains(&value) => value,
            _ => return Err("observation_ms must be an integer from 0 through 2147483647".into()),
        },
    };
    let command_timeout_supplied = match get(args, "command_timeout_ms") {
        Null => None,
        other => match zod_int(other) {
            Some(value) if (1..=MAX_TIMER_MS).contains(&value) => Some(value),
            _ => return Err("command_timeout_ms must be an integer from 1 through 2147483647".into()),
        },
    };
    let include_sources = match get(args, "include_script_sources") {
        Null => false,
        Bool(value) => *value,
        _ => return Err("include_script_sources must be boolean".into()),
    };
    Ok(InspectInput {
        endpoint,
        target_id,
        observation_ms,
        command_timeout_ms: command_timeout_supplied.unwrap_or(COMMAND_TIMEOUT_MS as i64) as u64,
        command_timeout_supplied,
        include_sources,
    })
}

fn discover(endpoint: &str, operation: &str) -> Out<Discovery> {
    let version_value = http_json(endpoint, "/json/version", operation)?;
    let list_value = http_json(endpoint, "/json/list", operation)?;
    let version = parse_version(&version_value, operation)?;
    let browser = safe_websocket(endpoint, &version.websocket, operation)?;
    if browser.scope != "browser" {
        return Err(fail(operation, "invalid_endpoint_response", None, None));
    }
    let parsed = parse_targets(&list_value, operation)?;
    let targets = parsed.0.into_iter().map(|target| {
        let page_socket = target.raw_socket.as_deref().and_then(|reported| {
            let socket = safe_websocket(endpoint, reported, operation).ok()?;
            if socket.scope == "page" && socket.target_id.as_deref() == Some(target.id.as_str()) { Some(socket) } else { None }
        });
        DiscoveredTarget { id: target.id, kind: target.kind, title: target.title, url: target.url, attached: target.attached, page_socket }
    }).collect();
    Ok(Discovery {
        version: version.version,
        browser_socket: Some(browser.url),
        targets,
        limitations: parsed.1,
        ambiguous: parsed.2,
    })
}

struct ParsedVersion { version: Version, websocket: String }
struct RawTarget {
    id: String,
    kind: String,
    title: String,
    url: String,
    attached: Option<bool>,
    raw_socket: Option<String>,
    page_socket: Option<SocketEndpoint>,
}

fn parse_version(value: &Json, operation: &str) -> Out<ParsedVersion> {
    let Some(fields) = record(value) else { return Err(fail(operation, "invalid_endpoint_response", None, None)); };
    let browser = required_min(fields, "Browser")?;
    let protocol = required_min(fields, "Protocol-Version")?;
    let user_agent = required_string(fields, "User-Agent")?;
    let v8 = required_string(fields, "V8-Version")?;
    let webkit = required_string(fields, "WebKit-Version")?;
    let socket = required_min(fields, "webSocketDebuggerUrl")?;
    if browser.is_none() || protocol.is_none() || user_agent.is_none() || v8.is_none() || webkit.is_none() || socket.is_none() {
        return Err(fail(operation, "invalid_endpoint_response", None, None));
    }
    Ok(ParsedVersion {
        version: Version {
            product: browser.unwrap(),
            protocol_version: protocol.unwrap(),
            revision: webkit.unwrap(),
            user_agent: user_agent.unwrap(),
            js_version: v8.unwrap(),
        },
        websocket: socket.unwrap(),
    })
}

fn required_min(fields: &BTreeMap<String, Json>, key: &str) -> Out<Option<String>> {
    match fields.get(key) {
        None => Ok(None),
        Some(Str(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(_) => Ok(None),
    }
}

fn required_string(fields: &BTreeMap<String, Json>, key: &str) -> Out<Option<String>> {
    match fields.get(key) {
        None => Ok(None),
        Some(Str(text)) => Ok(Some(text.clone())),
        Some(_) => Ok(None),
    }
}

fn parse_targets(value: &Json, operation: &str) -> Out<(Vec<RawTarget>, Vec<String>, Vec<String>)> {
    let Arr(rows) = value else {
        return Err(fail(operation, "invalid_endpoint_response", Some("CDP /json/list must return an array of target rows.".into()), None));
    };
    let mut counts = BTreeMap::<String, usize>::new();
    let mut order = Vec::new();
    for row in rows {
        let Some(fields) = record(row) else { continue; };
        if let Some(id) = fields.get("id").and_then(text_of).filter(|text| !text.is_empty()) {
            if !counts.contains_key(id) { order.push(id.to_string()); }
            *counts.entry(id.to_string()).or_insert(0) += 1;
        }
    }
    let mut limitations = Vec::new();
    let mut ambiguous = Vec::new();
    for id in &order {
        let count = counts[id];
        if count > 1 {
            ambiguous.push(id.clone());
            limitations.push(format!("CDP /json/list reported target ID {id} in {count} rows; its identity is ambiguous and cannot be selected."));
        }
    }
    let mut targets = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let Some(fields) = record(row) else { continue; };
        let id = fields.get("id").and_then(text_of).filter(|text| !text.is_empty());
        let kind = fields.get("type").and_then(text_of).filter(|text| !text.is_empty());
        let url = fields.get("url").and_then(text_of);
        let (Some(id), Some(kind), Some(url)) = (id, kind, url) else {
            limitations.push(format!("CDP /json/list row {index} was excluded because its target identity is malformed: {}", row_issue()));
            continue;
        };
        let attached_value = fields.get("attached");
        if let Some(attached) = attached_value {
            if !matches!(attached, Null | Bool(_)) {
                limitations.push(format!("CDP /json/list row {index} target {id} reported malformed attached metadata {}; attachment state is unknown.", attached.string()));
            }
        }
        let title_value = fields.get("title");
        if let Some(title) = title_value {
            if !matches!(title, Str(_)) {
                limitations.push(format!("CDP /json/list row {index} target {id} reported malformed title metadata {}; title is unavailable.", title.string()));
            }
        }
        let title = match title_value.and_then(text_of) {
            Some(text) => sanitize_title(text, url),
            None => String::new(),
        };
        let attached = match attached_value { Some(Bool(value)) => Some(*value), _ => None };
        let raw_socket = fields.get("webSocketDebuggerUrl").and_then(text_of).filter(|text| !text.is_empty()).map(|text| text.to_string());
        targets.push(RawTarget { id: id.to_string(), kind: kind.to_string(), title, url: url.to_string(), attached, raw_socket, page_socket: None });
    }
    Ok((targets, limitations, ambiguous))
}

const ROW_ISSUE: &str = "[]";
fn row_issue() -> &'static str { ROW_ISSUE }

fn select_target<'a>(discovery: &'a Discovery, target_id: &str, operation: &str) -> Out<&'a DiscoveredTarget> {
    if discovery.ambiguous.iter().any(|id| id == target_id) || discovery.targets.iter().filter(|target| target.id == target_id).count() > 1 {
        return Err(fail(operation, "invalid_endpoint_response", Some(format!("Target ID {target_id} is ambiguous in endpoint discovery; REA cannot select its identity or location.")), Some("Refresh discovery after the endpoint reports a unique row for this target ID, or select a different target.".into())));
    }
    discovery.targets.iter().find(|target| target.id == target_id).ok_or_else(|| fail(operation, "target_not_found", None, None))
}

fn target_connectable(discovery: &Discovery, target: &DiscoveredTarget) -> bool {
    discovery.browser_socket.is_some() || target.page_socket.is_some()
}

fn version_json(version: &Version) -> Json {
    json_obj(vec![
        ("product", json_string(&version.product)),
        ("protocol_version", json_string(&version.protocol_version)),
        ("revision", json_string(&version.revision)),
        ("user_agent", json_string(&version.user_agent)),
        ("js_version", json_string(&version.js_version)),
    ])
}

fn finish(operation: &str, parameters: Json, result: Json, limitations: Vec<String>) -> Json {
    let mut evidence_limits = limitations;
    evidence_limits.push(HOST_LIMIT.into());
    envelope(operation, parameters, result, evidence_limits, Vec::new())
}

fn send(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, method: &str, params: Json, input: &InspectInput) -> Out<Json> {
    let result = page.request(method, &params, input.command_timeout_ms).map_err(|error| command_failure("inspect_electron_page", method, &error, input.command_timeout_ms))?;
    drain(page, seen, state);
    Ok(result)
}

fn drain(page: &crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState) {
    let events = page.events()[*seen..].to_vec();
    *seen = page.events().len();
    for event in events {
        apply_event(state, &event);
    }
}

fn apply_event(state: &mut ObserveState, event: &Json) {
    let method = get(event, "method").text().unwrap_or("");
    let params = get(event, "params");
    advance_frame(state, method, params);
    match method {
        "Runtime.executionContextsCleared" => state.contexts.clear(),
        "Runtime.executionContextDestroyed" => {
            if let Some(key) = context_key(get(params, "executionContextId")) {
                state.contexts.remove(&key);
            }
        }
        "Runtime.executionContextCreated" => {
            let context = get(params, "context");
            if let Some(key) = context_key(get(context, "id")) {
                state.contexts.insert(key, frame_claim(get(context, "auxData")));
            }
        }
        "Debugger.scriptParsed" => ingest_script(state, params),
        _ => {}
    }
}

fn ingest_script(state: &mut ObserveState, params: &Json) {
    let Some(fields) = record(params) else {
        state.completeness.exclude("scripts", "invalid_protocol_value", Some(1));
        return;
    };
    let script_id = fields.get("scriptId").and_then(text_of);
    let raw_url = fields.get("url").and_then(text_of);
    if script_id.map(|text| text.is_empty()).unwrap_or(true) {
        state.completeness.exclude("scripts", "invalid_protocol_value", Some(1));
        return;
    }
    if raw_url.map(|text| text.is_empty()).unwrap_or(true) {
        state.completeness.exclude("scripts", "unattributed_origin", Some(1));
        return;
    }
    let script_id = script_id.unwrap().to_string();
    let raw_url = raw_url.unwrap().to_string();
    let identity = context_key(fields.get("executionContextId").unwrap_or(&Null));
    let context = identity.as_ref().and_then(|key| state.contexts.get(key)).cloned();
    let claim = frame_claim(fields.get("executionContextAuxData").unwrap_or(&Null));
    let attribution = select_frame(&claim, context.as_ref());
    let has_source = fields.get("hasSourceURL");
    let invalid_has_source = has_source.is_some() && !matches!(has_source, Some(Bool(_)));
    if attribution.invalid || attribution.conflicting || invalid_has_source {
        state.completeness.exclude("scripts", "invalid_protocol_value", Some(1));
    }
    let mut claims = Vec::new();
    if claim.state == ClaimState::Observed {
        if let Some(frame_id) = &claim.frame_id {
            claims.push(("script_event_frame_id".into(), frame_id.clone()));
        }
    }
    if let Some(context) = &context {
        if context.state == ClaimState::Observed {
            if let Some(frame_id) = &context.frame_id {
                claims.push(("execution_context_frame_id".into(), frame_id.clone()));
            }
        }
    }
    let length = fields.get("length").and_then(finite).and_then(safe_int).filter(|value| *value >= 0);
    let script = ScriptFact {
        script_id,
        raw_url,
        hash: fields.get("hash").and_then(text_of).map(|text| text.to_string()),
        length,
        is_module: match fields.get("isModule") { Some(Bool(value)) => Some(*value), _ => None },
        language: fields.get("scriptLanguage").and_then(text_of).map(|text| text.to_string()),
        frame_id: attribution.frame_id,
        claims,
        has_source_url: match has_source { Some(Bool(value)) => Some(*value), _ => None },
        generation: None,
    };
    let measured = script_event_bytes(&script) + usize::from(!state.scripts.is_empty());
    if state.script_bytes.saturating_add(measured) > SCRIPT_METADATA_BYTES {
        state.completeness.exclude("scripts", "resource_budget_exhausted", Some(1));
        return;
    }
    state.script_bytes = state.script_bytes.saturating_add(measured);
    let generation = script.frame_id.as_ref().map(|frame_id| state.generations.get(frame_id).copied().unwrap_or(0));
    let mut script = script;
    script.generation = generation;
    state.scripts.push(script);
}

fn script_event_bytes(script: &ScriptFact) -> usize {
    let mut fields = vec![
        ("scriptId".into(), json_string(&script.script_id)),
        ("rawUrl".into(), json_string(&script.raw_url)),
        ("hash".into(), optional_string(&script.hash)),
        ("length".into(), optional_i64(script.length)),
        ("isModule".into(), optional_bool(script.is_module)),
        ("language".into(), optional_string(&script.language)),
        ("frameId".into(), optional_string(&script.frame_id)),
        ("frameClaims".into(), claims_json(&script.claims)),
        ("hasSourceUrl".into(), optional_bool(script.has_source_url)),
    ];
    Obj(fields.drain(..).collect()).string().len()
}

fn select_frame(script: &FrameClaim, context: Option<&FrameClaim>) -> FrameAttribution {
    let invalid = script.state == ClaimState::Invalid || context.is_some_and(|item| item.state == ClaimState::Invalid);
    let conflicting = script.state == ClaimState::Observed && context.is_some_and(|item| item.state == ClaimState::Observed && item.frame_id != script.frame_id);
    let frame_id = if invalid || conflicting {
        None
    } else {
        script.frame_id.clone().or_else(|| context.and_then(|item| item.frame_id.clone()))
    };
    FrameAttribution { frame_id, invalid, conflicting }
}

struct FrameAttribution { frame_id: Option<String>, invalid: bool, conflicting: bool }

fn frame_claim(value: &Json) -> FrameClaim {
    let Some(fields) = record(value) else {
        return if matches!(value, Null) && !matches!(value, Obj(_)) {
            FrameClaim { state: ClaimState::Missing, frame_id: None }
        } else if matches!(value, Null) {
            FrameClaim { state: ClaimState::Missing, frame_id: None }
        } else {
            FrameClaim { state: ClaimState::Invalid, frame_id: None }
        };
    };
    match fields.get("frameId") {
        None => FrameClaim { state: ClaimState::Missing, frame_id: None },
        Some(Str(text)) if !text.is_empty() => FrameClaim { state: ClaimState::Observed, frame_id: Some(text.clone()) },
        Some(_) => FrameClaim { state: ClaimState::Invalid, frame_id: None },
    }
}

fn context_key(value: &Json) -> Option<String> {
    finite(value).and_then(safe_int).map(|id| id.to_string())
}

fn advance_frame(state: &mut ObserveState, method: &str, params: &Json) {
    let kind = match method {
        "Page.frameNavigated" => "navigated",
        "Page.frameRequestedNavigation" => "requested",
        "Page.navigatedWithinDocument" => "within_document",
        "Page.frameAttached" => "attached",
        "Page.frameDetached" => "detached",
        _ => return,
    };
    let (facts_id, relation, parent_id, loader_id, loader_invalid, observation) = frame_event_facts(kind, params);
    if kind == "within_document" {
        let Some(id) = facts_id else { return; };
        if state.main_frame_id.as_deref() == Some(id.as_str()) { state.navigation_during_capture = true; }
        let Some(previous) = state.documents.get(&id).cloned() else { return; };
        if observation.is_none() || observation.as_deref() == Some("") {
            state.documents.remove(&id);
        } else if let Some(url) = observation {
            let mut updated = previous;
            updated.url = url;
            state.documents.insert(id, updated);
        }
        return;
    }
    if kind == "requested" { return; }
    let Some(id) = facts_id else { return; };
    let document = if kind == "navigated" { frame_document(observation.as_deref(), loader_id.as_deref(), loader_invalid, relation, parent_id.clone()) } else { None };
    if let (Some(document), Some(previous)) = (&document, state.documents.get(&id)) {
        if same_document(previous, document) && previous.url == document.url { return; }
    }
    invalidate_generations(state, &id, true);
    if relation == ParentRelation::Child {
        if let Some(parent) = parent_id.clone() { state.parents.insert(id.clone(), Some(parent)); }
        else { state.parents.remove(&id); }
    } else {
        state.parents.remove(&id);
    }
    if let Some(document) = document { retain_document(state, &id, document); }
}

fn frame_event_facts(kind: &str, params: &Json) -> (Option<String>, ParentRelation, Option<String>, Option<String>, bool, Option<String>) {
    let Some(fields) = record(params) else { return (None, ParentRelation::NotApplicable, None, None, false, None); };
    if kind == "navigated" {
        let frame = get(params, "frame");
        let (id, relation, parent, loader, invalid) = frame_record(frame);
        let url = observed_url(frame);
        return (id, relation, parent, loader, invalid, url);
    }
    let id = fields.get("frameId").and_then(text_of).filter(|text| !text.is_empty()).map(|text| text.to_string());
    let (relation, parent) = if kind == "attached" {
        child_parent(id.as_deref(), fields.get("parentFrameId"))
    } else {
        (ParentRelation::NotApplicable, None)
    };
    let url = if kind == "within_document" || kind == "requested" { observed_url(params) } else { None };
    (id, relation, parent, None, false, url)
}

fn frame_record(frame: &Json) -> (Option<String>, ParentRelation, Option<String>, Option<String>, bool) {
    let Some(fields) = record(frame) else { return (None, ParentRelation::Unknown, None, None, false); };
    let id = fields.get("id").and_then(text_of).filter(|text| !text.is_empty()).map(|text| text.to_string());
    let (relation, parent) = if !fields.contains_key("parentId") {
        (ParentRelation::Root, None)
    } else {
        child_parent(id.as_deref(), fields.get("parentId"))
    };
    let loader_invalid = fields.get("loaderId").is_some_and(|value| !matches!(value, Str(_)));
    let loader = fields.get("loaderId").and_then(text_of).map(|text| text.to_string());
    (id, relation, parent, loader, loader_invalid)
}

fn child_parent(frame_id: Option<&str>, raw: Option<&Json>) -> (ParentRelation, Option<String>) {
    let parent = raw.and_then(text_of).filter(|text| !text.is_empty()).map(|text| text.to_string());
    match parent {
        Some(parent) if frame_id != Some(parent.as_str()) => (ParentRelation::Child, Some(parent)),
        _ => (ParentRelation::Unknown, None),
    }
}

fn observed_url(frame: &Json) -> Option<String> {
    let Some(fields) = record(frame) else { return None; };
    let url = fields.get("url").and_then(text_of)?.to_string();
    if !fields.contains_key("urlFragment") { return Some(url); }
    let Some(fragment) = fields.get("urlFragment").and_then(text_of) else { return Some(url); };
    if !fragment.is_empty() && !fragment.starts_with('#') { return Some(url); }
    let base = url.split('#').next().unwrap_or("");
    Some(format!("{base}{fragment}"))
}

fn scope_url(frame: &Json) -> (bool, String) {
    let Some(fields) = record(frame) else { return (true, String::new()); };
    let Some(url) = fields.get("url").and_then(text_of) else { return (true, String::new()); };
    if !fields.contains_key("urlFragment") { return (false, url.to_string()); }
    (false, url.to_string())
}

fn frame_document(url: Option<&str>, loader: Option<&str>, loader_invalid: bool, relation: ParentRelation, parent_id: Option<String>) -> Option<FrameDocument> {
    let url = url.filter(|text| !text.is_empty())?;
    let loader_id = loader.filter(|text| !text.is_empty())?;
    if loader_invalid || !matches!(relation, ParentRelation::Root | ParentRelation::Child) { return None; }
    Some(FrameDocument { url: url.to_string(), loader_id: loader_id.to_string(), parent_id })
}

fn same_document(left: &FrameDocument, right: &FrameDocument) -> bool {
    left.loader_id == right.loader_id && left.parent_id == right.parent_id
}

fn retain_document(state: &mut ObserveState, id: &str, document: FrameDocument) {
    let previous = state.documents.get(id).cloned().or_else(|| {
        if state.main_frame_id.as_deref() == Some(id) { state.last_main_document.clone() } else { None }
    });
    if let Some(previous) = &previous {
        if same_document(previous, &document) && previous.url == document.url {
            state.documents.insert(id.to_string(), document);
            return;
        }
    }
    if state.main_frame_id.as_deref() == Some(id) {
        if let Some(previous) = &previous {
            if previous.url != document.url { state.navigation_during_capture = true; }
        }
    }
    state.documents.insert(id.to_string(), document.clone());
    if state.main_frame_id.as_deref() == Some(id) { state.last_main_document = Some(document); }
}

fn invalidate_generations(state: &mut ObserveState, id: &str, changed: bool) {
    let mut pending = vec![id.to_string()];
    let mut visited = BTreeSet::new();
    while let Some(current) = pending.pop() {
        if !visited.insert(current.clone()) { continue; }
        if changed && state.main_frame_id.as_deref() == Some(current.as_str()) { state.navigation_during_capture = true; }
        let next = state.generations.get(&current).copied().unwrap_or(0).saturating_add(1);
        state.generations.insert(current.clone(), next);
        state.documents.remove(&current);
        for (child, parent) in &state.parents {
            if parent.as_deref() == Some(current.as_str()) { pending.push(child.clone()); }
        }
    }
}

fn read_frames(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, input: &InspectInput) -> Out<FrameRead> {
    let generations = state.generations.clone();
    let documents = state.documents.clone();
    let tree = send(page, seen, state, "Page.getFrameTree", json_obj(Vec::new()), input)?;
    let root = get(&tree, "frameTree");
    if record(root).is_none() {
        return Err(fail("inspect_electron_page", "protocol_error", Some("CDP Page.getFrameTree returned a malformed result at /frameTree: Expected a frame tree object.".into()), None));
    }
    let walked = walk_tree(root);
    if walked.omitted { state.completeness.exclude("frames", "invalid_protocol_value", None); }
    let unproven_documents = seed_documents(state, &walked.nodes, &generations, &documents);
    let inventory = capture_frame_rows(&walked.nodes, &mut state.completeness)?;
    selected_main(&FrameRead { frames: inventory.frames.clone(), parents: inventory.parents.clone(), excluded_ids: inventory.excluded_ids.clone(), generations: generations.clone(), documents: documents.clone(), unproven_documents: unproven_documents.clone(), nodes: walked.nodes.clone() }, state.main_frame_id.clone())?;
    Ok(FrameRead { frames: inventory.frames, parents: inventory.parents, excluded_ids: inventory.excluded_ids, generations, documents, unproven_documents, nodes: walked.nodes })
}

struct Walk { nodes: Vec<FrameNode>, omitted: bool }

fn walk_tree(root: &Json) -> Walk {
    let mut nodes = Vec::new();
    let mut omitted = false;
    let mut pending = vec![(root.clone(), None)];
    while let Some((tree, enclosing)) = pending.pop() {
        let frame = get(&tree, "frame");
        let (frame_id, parent_relation, parent_id, loader_id, loader_invalid) = frame_record(frame);
        let (missing_url, scope_url) = scope_url(frame);
        let index = nodes.len();
        nodes.push(FrameNode { frame_id, parent_relation, parent_id, scope_url, missing_url, loader_id, loader_invalid, enclosing });
        let children = get(&tree, "childFrames");
        if !matches!(children, Null) {
            match children {
                Arr(items) => {
                    let mut records = Vec::new();
                    for item in items {
                        if record(item).is_some() { records.push(item.clone()); } else { omitted = true; }
                    }
                    for child in records.into_iter().rev() { pending.push((child, Some(index))); }
                }
                _ => omitted = true,
            }
        }
    }
    Walk { nodes, omitted }
}

fn seed_documents(state: &mut ObserveState, nodes: &[FrameNode], generations: &BTreeMap<String, u64>, documents: &BTreeMap<String, FrameDocument>) -> BTreeSet<String> {
    let mut unproven = BTreeSet::new();
    for node in nodes {
        let Some(id) = node.frame_id.clone() else { continue; };
        let document = frame_document(if node.missing_url { None } else { Some(node.scope_url.as_str()) }, node.loader_id.as_deref(), node.loader_invalid, node.parent_relation, node.parent_id.clone());
        let same_generation = generations.get(&id).copied().unwrap_or(0) == state.generations.get(&id).copied().unwrap_or(0);
        let same_cached = state.documents.get(&id) == documents.get(&id);
        if document.is_none() && same_cached && same_generation {
            unproven.insert(id.clone());
            state.unknown_documents.insert(id.clone());
            if documents.contains_key(&id) { invalidate_generations(state, &id, false); }
            continue;
        }
        if let Some(document) = document.clone() {
            if state.unknown_documents.contains(&id) && same_cached && same_generation {
                state.unknown_documents.remove(&id);
                let previous = if state.main_frame_id.as_deref() == Some(id.as_str()) { state.last_main_document.clone() } else { None };
                let changed = previous.as_ref().is_some_and(|previous| !same_document(previous, &document));
                invalidate_generations(state, &id, changed);
                unproven.insert(id.clone());
                retain_document(state, &id, document);
                continue;
            }
            if same_cached && same_generation {
                let previous = documents.get(&id).cloned().or_else(|| if state.main_frame_id.as_deref() == Some(id.as_str()) { state.last_main_document.clone() } else { None });
                if previous.as_ref().is_some_and(|previous| !same_document(previous, &document)) {
                    invalidate_generations(state, &id, true);
                }
                retain_document(state, &id, document);
            }
        }
    }
    unproven
}

struct FrameInventory { frames: Vec<Json>, parents: BTreeMap<String, Option<String>>, excluded_ids: BTreeSet<String> }

fn capture_frame_rows(nodes: &[FrameNode], completeness: &mut Completeness) -> Out<FrameInventory> {
    let mut frames = Vec::new();
    let mut proved = BTreeSet::new();
    let mut parents = BTreeMap::new();
    let mut excluded_ids = BTreeSet::new();
    for (index, node) in nodes.iter().enumerate() {
        let ancestry_known = match node.enclosing {
            None => node.parent_relation == ParentRelation::Root,
            Some(parent_index) => node.parent_relation == ParentRelation::Child && node.parent_id.is_some() && proved.contains(&parent_index) && nodes.get(parent_index).and_then(|parent| parent.frame_id.as_ref()) == node.parent_id.as_ref(),
        };
        let Some(frame_id) = node.frame_id.clone() else {
            completeness.exclude("frames", "invalid_protocol_value", Some(1));
            continue;
        };
        if !ancestry_known {
            completeness.exclude("frames", "invalid_protocol_value", Some(1));
            continue;
        }
        parents.insert(frame_id.clone(), if node.parent_relation == ParentRelation::Root { None } else { node.parent_id.clone() });
        proved.insert(index);
        // A frame that reported no URL and a frame whose URL failed a gate
        // are different blockers; each is named, and the coarse counter stays.
        let path = if node.missing_url {
            Err(AuthorizedFileBlocker::new("frame_reported_no_url", "the frame reported no URL to authorize"))
        } else {
            authorized_file(&node.scope_url)
        };
        let path = match path {
            Ok(path) => path,
            Err(blocker) => {
                completeness.exclude_named("frames", "out_of_target_scope", &blocker, Some(1));
                excluded_ids.insert(frame_id);
                continue;
            }
        };
        frames.push(json_obj(vec![
            ("frame_id", json_string(&frame_id)),
            ("parent_frame_id", node.parent_id.as_ref().map(|value| json_string(value)).unwrap_or(Null)),
            ("file_path", json_string(&path)),
        ]));
    }
    Ok(FrameInventory { frames, parents, excluded_ids })
}

fn selected_main(read: &FrameRead, selected: Option<String>) -> Out<(String, String)> {
    let Some(main) = read.frames.first() else {
        return Err(fail("inspect_electron_page", "target_not_allowed", Some("The selected target reported no frame inventory, so no main document could be authorized.".into()), Some("Refresh target discovery and retry against a page that has loaded its main document.".to_string())));
    };
    let id = get(main, "frame_id").text().unwrap_or("").to_string();
    if read.parents.get(&id).cloned().flatten().is_some() || !read.parents.contains_key(&id) {
        return Err(fail("inspect_electron_page", "target_not_allowed", Some("The selected target's main frame is not a root frame of the target's frame inventory.".into()), Some("Refresh target discovery and retry against the target's root page.".to_string())));
    }
    if selected.as_ref().is_some_and(|selected| selected != &id) {
        return Err(fail("inspect_electron_page", "target_changed", None, None));
    }
    Ok((id, get(main, "file_path").text().unwrap_or("").to_string()))
}

fn unproven_ids(read: &FrameRead, state: &ObserveState) -> BTreeSet<String> {
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unproven = read.unproven_documents.clone();
    for (id, parent) in &read.parents {
        if read.generations.get(id).copied().unwrap_or(0) != state.generations.get(id).copied().unwrap_or(0) { unproven.insert(id.clone()); }
        let Some(parent) = parent else { continue; };
        if !read.parents.contains_key(parent) { unproven.insert(id.clone()); }
        children.entry(parent.clone()).or_default().push(id.clone());
    }
    let mut pending = unproven.iter().cloned().collect::<Vec<_>>();
    while let Some(parent) = pending.pop() {
        for child in children.get(&parent).into_iter().flatten() {
            if unproven.insert(child.clone()) { pending.push(child.clone()); }
        }
    }
    unproven
}

fn authorize_generations(read: &FrameRead, state: &mut ObserveState) {
    let unproven = mark_unstable(read, state);
    for id in &unproven {
        let generation = state.generations.get(id).copied().unwrap_or(0);
        if read.generations.get(id).copied().unwrap_or(0) == generation {
            state.generations.insert(id.clone(), generation.saturating_add(1));
        }
    }
    for (id, parent) in &read.parents {
        if !unproven.contains(id) { state.parents.insert(id.clone(), parent.clone()); }
    }
    for frame in &read.frames {
        let id = get(frame, "frame_id").text().unwrap_or("");
        if id.is_empty() || unproven.contains(id) { continue; }
        let generation = read.generations.get(id).copied().unwrap_or(0);
        state.authorized.insert(generation_key(id, generation));
    }
    for id in &read.excluded_ids {
        if unproven.contains(id) { continue; }
        let generation = read.generations.get(id).copied().unwrap_or(0);
        state.excluded_generations.insert(generation_key(id, generation));
    }
}

fn mark_unstable(read: &FrameRead, state: &mut ObserveState) -> BTreeSet<String> {
    let unproven = unproven_ids(read, state);
    if unproven.is_empty() { return unproven; }
    for section in ["frames", "scripts", "workers"] { state.completeness.attach_limited(section); }
    state.limitations.push("A frame or its ancestry could not be verified across the tree read and local file checks; this read cannot authorize an unchecked document.".into());
    unproven
}

fn generation_key(frame_id: &str, generation: u64) -> String {
    json_array(vec![json_string(frame_id), json_num(generation)]).string()
}

fn inventory_key(frames: &[Json]) -> Vec<String> {
    let mut keys = frames.iter().map(|frame| {
        let parent = get(frame, "parent_frame_id");
        json_array(vec![get(frame, "frame_id").clone(), parent.clone(), get(frame, "file_path").clone()]).string()
    }).collect::<Vec<_>>();
    keys.sort_by(|left, right| code_point_cmp(left, right));
    keys
}

fn assert_stable(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, expected_path: &str, input: &InspectInput) -> Out<Vec<Json>> {
    let generations = state.generations.clone();
    let documents = state.documents.clone();
    let tree = send(page, seen, state, "Page.getFrameTree", json_obj(Vec::new()), input)?;
    let root = get(&tree, "frameTree");
    if record(root).is_none() {
        return Err(fail("inspect_electron_page", "protocol_error", Some("CDP Page.getFrameTree returned a malformed result at /frameTree: Expected a frame tree object.".into()), None));
    }
    let walked = walk_tree(root);
    let mut completeness = Completeness::new();
    if walked.omitted { completeness.exclude("frames", "invalid_protocol_value", None); }
    let unproven_documents = seed_documents(state, &walked.nodes, &generations, &documents);
    let inventory = capture_frame_rows(&walked.nodes, &mut completeness)?;
    let read = FrameRead { frames: inventory.frames.clone(), parents: inventory.parents.clone(), excluded_ids: inventory.excluded_ids, generations: generations.clone(), documents, unproven_documents: unproven_documents.clone(), nodes: walked.nodes };
    let main = selected_main(&read, state.main_frame_id.clone())?;
    let generation_changed = state.main_frame_id.as_ref().is_some_and(|id| {
        !unproven_documents.contains(id) && generations.get(id).copied().unwrap_or(0) != state.generations.get(id).copied().unwrap_or(0)
    });
    if main.1 != expected_path || state.navigation_during_capture || generation_changed {
        return Err(fail("inspect_electron_page", "target_changed", None, None));
    }
    mark_unstable(&read, state);
    let snapshot = completeness.snapshot();
    let conditions = get(&snapshot, "conditions").array().map(|items| items.to_vec()).unwrap_or_default();
    if conditions.iter().any(|condition| condition.text().ok() != Some("complete_within_window")) {
        for section in ["frames", "scripts", "workers"] { state.completeness.attach_limited(section); }
        state.limitations.push("The final frame inventory was incomplete; frame stability could not be fully verified.".into());
    }
    Ok(inventory.frames)
}

fn capture_resources(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, input: &InspectInput) -> Out<Vec<Json>> {
    let tree = send(page, seen, state, "Page.getResourceTree", json_obj(Vec::new()), input)?;
    let root = get(&tree, "frameTree");
    if record(root).is_none() {
        return Err(fail("inspect_electron_page", "protocol_error", Some("CDP Page.getResourceTree returned a malformed result at /frameTree: Expected a frame tree object.".into()), None));
    }
    let mut resources = Vec::new();
    let mut omitted = false;
    let mut malformed = 0i64;
    let mut pending = vec![root.clone()];
    while let Some(node) = pending.pop() {
        let children = get(&node, "childFrames");
        if !matches!(children, Null) {
            match children {
                Arr(items) => {
                    let mut records = Vec::new();
                    for item in items {
                        if record(item).is_some() { records.push(item.clone()); } else { omitted = true; }
                    }
                    for child in records.into_iter().rev() { pending.push(child); }
                }
                _ => omitted = true,
            }
        }
        let listed = get(&node, "resources");
        let Arr(entries) = listed else { omitted = true; continue; };
        for entry in entries {
            let Some(fields) = record(entry) else { malformed += 1; continue; };
            resources.push((
                fields.get("url").and_then(text_of).unwrap_or("").to_string(),
                fields.get("type").and_then(text_of).map(|text| text.to_string()),
                fields.get("mimeType").and_then(text_of).map(|text| text.to_string()),
                content_size(fields.get("contentSize")),
            ));
        }
    }
    if omitted { state.completeness.exclude("resources", "invalid_protocol_value", None); }
    if malformed > 0 { state.completeness.exclude("resources", "invalid_protocol_value", Some(malformed)); }
    let mut items = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for (url, kind, mime, size) in resources {
        let path = match authorized_file(&url) {
            Ok(path) => path,
            Err(blocker) => {
                state.completeness.exclude_named("resources", "out_of_target_scope", &blocker, Some(1));
                continue;
            }
        };
        if !size.0 { state.completeness.exclude("resources", "invalid_protocol_value", Some(1)); }
        let item = json_obj(vec![
            ("file_path", json_string(&path)),
            ("type", json_string(kind.as_deref().unwrap_or("Other"))),
            ("mime_type", json_string(mime.as_deref().unwrap_or(""))),
            ("content_size", size.1),
        ]);
        let key = format!("electron_resource_{}", crate::cdp_client::sha256_hex(item.string().as_bytes()));
        if !seen_keys.insert(key.clone()) { continue; }
        let mut fields = record(&item).cloned().unwrap_or_default();
        fields.insert("resource_key".into(), json_string(&key));
        items.push(Obj(fields.into()));
    }
    items.sort_by(|left, right| code_point_cmp(field_text(left, "resource_key"), field_text(right, "resource_key")));
    Ok(items)
}

fn content_size(value: Option<&Json>) -> (bool, Json) {
    match value {
        None => (true, Null),
        Some(number) => match finite(number).filter(|value| *value >= 0.0) {
            Some(value) => (true, canonical_number(number, value)),
            None => (false, Null),
        },
    }
}

fn capture_dom(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, input: &InspectInput) -> Out<Json> {
    let empty = || json_obj(vec![
        ("total_nodes", json_num(0)),
        ("node_value_length_unit", json_string("utf8-bytes")),
        ("nodes", json_array(Vec::new())),
    ]);
    let snapshot = match send(page, seen, state, "DOMSnapshot.captureSnapshot", json_obj(vec![
        ("computedStyles", json_array(Vec::new())),
        ("includePaintOrder", Bool(false)),
        ("includeDOMRects", Bool(false)),
    ]), input) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if error.contains("malformed") { state.completeness.exclude("dom", "invalid_protocol_value", None); return Ok(empty()); }
            return Err(error);
        }
    };
    let Some(fields) = record(&snapshot) else { state.completeness.exclude("dom", "invalid_protocol_value", None); return Ok(empty()); };
    let (Some(Arr(documents)), Some(Arr(strings_raw))) = (fields.get("documents"), fields.get("strings")) else {
        state.completeness.exclude("dom", "invalid_protocol_value", None);
        return Ok(empty());
    };
    if documents.is_empty() {
        state.completeness.exclude("dom", "invalid_protocol_value", None);
        return Ok(empty());
    }
    let strings = strings_raw.iter().map(|value| match value { Str(text) => Some(text.clone()), _ => None }).collect::<Vec<_>>();
    let mut nodes = Vec::new();
    let mut total = 0i64;
    for document in documents {
        let Some(document) = record(document) else { state.completeness.exclude("dom", "invalid_protocol_value", Some(1)); continue; };
        let Some(document_url) = snapshot_string(&strings, document.get("documentURL")) else {
            state.completeness.exclude("dom", "invalid_protocol_value", Some(1));
            continue;
        };
        if let Err(blocker) = authorized_file(&document_url) {
            state.completeness.exclude_named("dom", "out_of_target_scope", &blocker, Some(1));
            continue;
        }
        let Some(parsed) = snapshot_nodes(document.get("nodes"), &strings) else {
            state.completeness.exclude("dom", "invalid_protocol_value", Some(1));
            continue;
        };
        if parsed.excess > 0 { state.completeness.exclude("dom", "invalid_protocol_value", Some(parsed.excess)); }
        let base = total;
        total += parsed.count;
        for index in 0..parsed.count as usize {
            let Some(node) = parsed.at(index) else { state.completeness.exclude("dom", "invalid_protocol_value", Some(1)); continue; };
            nodes.push(json_obj(vec![
                ("index", json_num(base + index as i64)),
                ("parent_index", json_num(if node.parent < 0 { -1 } else { base + node.parent })),
                ("node_type", json_num(node.node_type)),
                ("node_name", json_string(&node.name)),
                ("node_value_length", json_num(node.value.len() as i64)),
                ("attribute_names", json_array(node.attributes.iter().map(|name| json_string(name)).collect())),
            ]));
        }
    }
    Ok(json_obj(vec![
        ("total_nodes", json_num(total)),
        ("node_value_length_unit", json_string("utf8-bytes")),
        ("nodes", json_array(nodes)),
    ]))
}

struct SnapshotNodes {
    count: i64,
    types: Vec<Option<i64>>,
    names: Vec<Option<String>>,
    values: Vec<Option<String>>,
    parents: Vec<Option<i64>>,
    attributes: Vec<Option<Vec<String>>>,
    excess: i64,
}

struct AdmittedNode { node_type: i64, name: String, value: String, parent: i64, attributes: Vec<String> }

impl SnapshotNodes {
    fn at(&self, index: usize) -> Option<AdmittedNode> {
        Some(AdmittedNode {
            node_type: self.types.get(index)?.clone()?,
            name: self.names.get(index)?.clone()?,
            value: self.values.get(index)?.clone()?,
            parent: self.parents.get(index)?.clone()?,
            attributes: self.attributes.get(index)?.clone()?,
        })
    }
}

fn snapshot_nodes(value: Option<&Json>, strings: &[Option<String>]) -> Option<SnapshotNodes> {
    let fields = record(value?)?;
    let types = fields.get("nodeType")?.array().ok()?;
    let names = fields.get("nodeName")?.array().ok()?;
    let values = fields.get("nodeValue")?.array().ok()?;
    let parents = fields.get("parentIndex")?.array().ok()?;
    let attributes = fields.get("attributes")?.array().ok()?;
    let count = types.len();
    if names.len() != count || values.len() != count || parents.len() != count { return None; }
    let mut parent_values = parents.iter().enumerate().map(|(index, value)| {
        let parent = finite(value).and_then(safe_int)?;
        if (-1..count as i64).contains(&parent) && parent != index as i64 { Some(parent) } else { None }
    }).collect::<Vec<_>>();
    invalidate_cycles(&mut parent_values);
    let parsed_attributes = attributes.iter().take(count).map(|value| attribute_names(value, strings)).collect::<Vec<_>>();
    Some(SnapshotNodes {
        count: count as i64,
        types: types.iter().map(|value| finite(value).and_then(safe_int).filter(|value| *value >= 0)).collect(),
        names: names.iter().map(|value| snapshot_string(strings, Some(value))).collect(),
        values: values.iter().map(|value| snapshot_value(strings, Some(value))).collect(),
        parents: parent_values,
        attributes: parsed_attributes,
        excess: (attributes.len() as i64 - count as i64).max(0),
    })
}

fn attribute_names(value: &Json, strings: &[Option<String>]) -> Option<Vec<String>> {
    let items = value.array().ok()?;
    if items.len() % 2 != 0 { return None; }
    let mut names = Vec::new();
    for pair in items.chunks(2) {
        let name = snapshot_string(strings, Some(&pair[0]))?;
        snapshot_value(strings, Some(&pair[1]))?;
        names.push(name);
    }
    Some(names)
}

fn invalidate_cycles(parents: &mut [Option<i64>]) {
    let mut state = vec![0u8; parents.len()];
    for start in 0..parents.len() {
        if state[start] != 0 { continue; }
        let mut path = Vec::new();
        let mut cursor = start as i64;
        while cursor >= 0 && state.get(cursor as usize).copied() == Some(0) {
            state[cursor as usize] = 1;
            path.push(cursor as usize);
            cursor = parents[cursor as usize].unwrap_or(-1);
        }
        if cursor >= 0 && state.get(cursor as usize).copied() == Some(1) {
            if let Some(at) = path.iter().position(|index| *index == cursor as usize) {
                for index in &path[at..] { parents[*index] = None; }
            }
        }
        for index in path { state[index] = 2; }
    }
}

fn snapshot_string(strings: &[Option<String>], index: Option<&Json>) -> Option<String> {
    let integer = finite(index?).and_then(safe_int)?;
    if integer < 0 { return None; }
    strings.get(integer as usize)?.clone()
}

fn snapshot_value(strings: &[Option<String>], index: Option<&Json>) -> Option<String> {
    if finite(index?).and_then(safe_int) == Some(-1) { return Some(String::new()); }
    snapshot_string(strings, index)
}

fn capture_scripts(page: &mut crate::cdp_client::DebugLink, seen: &mut usize, state: &mut ObserveState, input: &InspectInput) -> Out<Json> {
    let mut items = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut metadata_bytes = 2usize;
    let mut index = 0usize;
    while index < state.scripts.len() {
        let script = state.scripts[index].clone();
        index += 1;
        let scope = script_scope(state, &script);
        if scope == "excluded" {
            state.completeness.exclude("scripts", "out_of_target_scope", Some(1));
            continue;
        }
        let path = match authorized_file(&script.raw_url) {
            Ok(path) => path,
            Err(blocker) => {
                state.completeness.exclude_named("scripts", "out_of_target_scope", &blocker, Some(1));
                continue;
            }
        };
        if scope == "unknown" { state.completeness.attach_limited("scripts"); }
        let identity = script_identity(&script, scope, &path);
        let retained = identity.string().len() + usize::from(!items.is_empty());
        if metadata_bytes.saturating_add(retained) > SCRIPT_METADATA_BYTES {
            state.completeness.exclude("scripts", "resource_budget_exhausted", Some(1));
            continue;
        }
        let key = format!("electron_script_{}", crate::cdp_client::sha256_hex(identity_without_key(&identity).string().as_bytes()));
        if !seen_keys.insert(key.clone()) { continue; }
        metadata_bytes = metadata_bytes.saturating_add(retained);
        let source = if input.include_sources {
            let reply = send(page, seen, state, "Debugger.getScriptSource", json_obj(vec![("scriptId", json_string(&script.script_id))]), input)?;
            let text = get(&reply, "scriptSource").text().map_err(|_| fail("inspect_electron_page", "protocol_error", Some("CDP Debugger.getScriptSource returned a malformed result at /scriptSource: Expected string.".into()), None))?.to_string();
            json_obj(vec![
                ("included", Bool(true)),
                ("artifact", json_obj(vec![
                    ("sha256", json_string(&crate::cdp_client::sha256_hex(text.as_bytes()))),
                    ("bytes", json_num(text.len() as u64)),
                    ("media_type", json_string("text/javascript")),
                    ("charset", json_string("utf-8")),
                    ("text", json_string(&text)),
                ])),
            ])
        } else {
            json_obj(vec![("included", Bool(false)), ("reason", json_string("source capture was not selected"))])
        };
        let mut fields = record(&identity).cloned().unwrap_or_default();
        fields.insert("script_key".into(), json_string(&key));
        fields.insert("source".into(), source);
        items.push(Obj(fields.into()));
    }
    let total = items.len() as i64;
    if !input.include_sources { state.completeness.exclude("script_sources", "not_approved", Some(total)); }
    items.sort_by(|left, right| code_point_cmp(field_text(left, "script_key"), field_text(right, "script_key")));
    Ok(json_obj(vec![("total", json_num(total)), ("items", json_array(items))]))
}

fn script_scope(state: &ObserveState, script: &ScriptFact) -> &'static str {
    let Some(frame_id) = &script.frame_id else { return "unknown"; };
    let Some(generation) = script.generation else { return "unknown"; };
    let key = generation_key(frame_id, generation);
    if state.excluded_generations.contains(&key) { "excluded" } else if state.authorized.contains(&key) { "authorized" } else { "unknown" }
}

fn script_identity(script: &ScriptFact, scope: &str, path: &str) -> Json {
    json_obj(vec![
        ("frame_id", optional_string(&script.frame_id)),
        ("frame_scope", json_string(scope)),
        ("frame_claims", claims_json(&script.claims)),
        ("file_path", json_string(path)),
        ("reported_url", json_string(&script.raw_url)),
        ("has_source_url", optional_bool(script.has_source_url)),
        ("cdp_hash", optional_string(&script.hash)),
        ("length", optional_i64(script.length)),
        ("is_module", optional_bool(script.is_module)),
        ("language", optional_string(&script.language)),
    ])
}

fn identity_without_key(identity: &Json) -> Json { identity.clone() }

fn capture_workers(discovery: &Discovery, target_id: &str, frame_ids: &BTreeSet<String>, state: &mut ObserveState, input: &InspectInput) -> Out<Vec<Json>> {
    let Some(browser) = discovery.browser_socket.as_deref() else {
        state.completeness.unavailable("workers");
        push_unique(&mut state.limitations, "Target.getTargets was unavailable from this browser target.");
        return Ok(Vec::new());
    };
    let mut link = match connect_debug(browser, input.command_timeout_ms, "inspect_electron_page") {
        Ok(link) => link,
        Err(error) => return Err(error),
    };
    let reply = link.request("Target.getTargets", &json_obj(Vec::new()), input.command_timeout_ms);
    link.close_link();
    let reply = match reply {
        Ok(reply) => reply,
        Err(error) => {
            if method_missing(&error) {
                state.completeness.unavailable("workers");
                push_unique(&mut state.limitations, "Target.getTargets was unavailable from this browser target.");
                return Ok(Vec::new());
            }
            return Err(command_failure("inspect_electron_page", "Target.getTargets", &error, input.command_timeout_ms));
        }
    };
    let Some(entries) = get(&reply, "targetInfos").array().ok() else {
        state.completeness.exclude("workers", "invalid_protocol_value", None);
        push_unique(&mut state.limitations, "Target.getTargets returned a malformed result; the section that reads it is incomplete.");
        return Ok(Vec::new());
    };
    let mut workers = Vec::new();
    for entry in entries {
        let Some(worker) = parse_worker(entry) else {
            if record(entry).is_none() || !worker_type(entry).is_some_and(|kind| kind.contains("worker")) && worker_type(entry).is_none() {
                if !worker_type(entry).is_some_and(|kind| !kind.is_empty() && !kind.contains("worker")) {
                    state.completeness.exclude("workers", "invalid_protocol_value", Some(1));
                }
            } else if worker_type(entry).is_some_and(|kind| kind.contains("worker")) {
                state.completeness.exclude("workers", "invalid_protocol_value", Some(1));
            }
            continue;
        };
        if worker.non_worker { continue; }
        let ownership = if worker.opener.as_deref() == Some(target_id) || worker.parent.as_ref().is_some_and(|parent| frame_ids.contains(parent)) {
            "selected"
        } else if worker.opener.is_none() && worker.parent.is_none() {
            "unknown"
        } else {
            "foreign"
        };
        if ownership != "selected" {
            state.completeness.exclude("workers", if ownership == "unknown" { "unattributed_target" } else { "out_of_target_scope" }, Some(1));
            continue;
        }
        let path = match authorized_file(&worker.url) {
            Ok(path) => path,
            Err(blocker) => {
                state.completeness.exclude_named("workers", "out_of_target_scope", &blocker, Some(1));
                continue;
            }
        };
        workers.push(json_obj(vec![
            ("target_id", json_string(&worker.id)),
            ("type", json_string(&worker.kind)),
            ("file_path", json_string(&path)),
            ("attached", Bool(worker.attached)),
            ("opener_target_id", optional_string(&worker.opener)),
            ("parent_frame_id", optional_string(&worker.parent)),
        ]));
    }
    workers.sort_by(|left, right| code_point_cmp(field_text(left, "target_id"), field_text(right, "target_id")));
    Ok(workers)
}

struct WorkerRow { non_worker: bool, id: String, kind: String, url: String, attached: bool, opener: Option<String>, parent: Option<String> }

fn worker_type(value: &Json) -> Option<&str> { record(value)?.get("type").and_then(text_of) }

fn parse_worker(value: &Json) -> Option<WorkerRow> {
    let fields = record(value)?;
    let kind = fields.get("type").and_then(text_of).filter(|text| !text.is_empty())?;
    if !kind.contains("worker") { return Some(WorkerRow { non_worker: true, id: String::new(), kind: kind.to_string(), url: String::new(), attached: false, opener: None, parent: None }); }
    let id = fields.get("targetId").and_then(text_of).filter(|text| !text.is_empty())?;
    let url = fields.get("url").and_then(text_of)?;
    let Bool(attached) = fields.get("attached")? else { return None; };
    if fields.contains_key("openerId") && fields.get("openerId").and_then(text_of).filter(|text| !text.is_empty()).is_none() { return None; }
    if fields.contains_key("parentFrameId") && fields.get("parentFrameId").and_then(text_of).filter(|text| !text.is_empty()).is_none() { return None; }
    Some(WorkerRow {
        non_worker: false,
        id: id.to_string(),
        kind: kind.to_string(),
        url: url.to_string(),
        attached: *attached,
        opener: fields.get("openerId").and_then(text_of).map(|text| text.to_string()),
        parent: fields.get("parentFrameId").and_then(text_of).map(|text| text.to_string()),
    })
}

/// The blocker that stopped one local file URL from being admitted.
///
/// The reason is the stable key the product counts that exclusion under; the
/// detail is the sentence that names the blocker. Every gate in
/// `authorized_file` has its own reason, so an exclusion is never anonymous:
/// the coarse counter says how many were excluded and the named blocker says
/// which gate stopped them.
#[derive(Clone, Debug)]
struct AuthorizedFileBlocker {
    reason: &'static str,
    detail: String,
}

impl AuthorizedFileBlocker {
    fn new(reason: &'static str, detail: impl Into<String>) -> Self {
        Self { reason, detail: detail.into() }
    }
}

fn authorized_file(value: &str) -> std::result::Result<String, AuthorizedFileBlocker> {
    let Some(url) = parse_http_url(value) else {
        return Err(AuthorizedFileBlocker::new("unparsable_url", "its URL is not a parsable local file URL"));
    };
    if url.scheme != "file" {
        return Err(AuthorizedFileBlocker::new("non_file_scheme", "its URL does not use the file scheme"));
    }
    if !url.host.is_empty() {
        return Err(AuthorizedFileBlocker::new("file_url_names_host", "its file URL names a host; only a hostless local file URL is admitted"));
    }
    if !url.user.is_empty() {
        return Err(AuthorizedFileBlocker::new("file_url_carries_user_information", "its file URL carries user information"));
    }
    if url.path_has_encoded_separator {
        return Err(AuthorizedFileBlocker::new("file_url_encoded_separator", "its file URL path contains an encoded path separator"));
    }
    let Some(path) = file_url_path(&url.path) else {
        return Err(AuthorizedFileBlocker::new("file_url_path_shape", if cfg!(target_os = "windows") {
            "its file URL path is not a drive-letter path".to_string()
        } else {
            "its file URL path is not a root-absolute local path".to_string()
        }));
    };
    if path.contains('\0') || !Path::new(&path).is_absolute() {
        return Err(AuthorizedFileBlocker::new("file_url_not_absolute", "its file URL does not name an absolute local path"));
    }
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {
            let canonical = std::fs::canonicalize(&path).map_err(|_| AuthorizedFileBlocker::new("local_path_unresolvable", "its local path could not be resolved"))?;
            return Ok(display_local_path(&canonical));
        }
        _ => {}
    }
    authorized_asar(&path).ok_or_else(|| AuthorizedFileBlocker::new("local_path_missing", "its local path does not name an existing regular file or an .asar member"))
}

fn authorized_asar(path: &str) -> Option<String> {
    let separator = MAIN_SEPARATOR;
    let segments = path.split(separator).collect::<Vec<_>>();
    for index in 1..segments.len().saturating_sub(1) {
        if !segments[index].to_ascii_lowercase().ends_with(".asar") { continue; }
        let archive = segments[..=index].join(&separator.to_string());
        let member = &segments[index + 1..];
        if member.iter().any(|part| part.is_empty() || *part == "." || *part == "..") { return None; }
        let metadata = std::fs::metadata(&archive).ok()?;
        if !metadata.is_file() { continue; }
        let canonical = std::fs::canonicalize(&archive).ok()?;
        let files = asar_files(&canonical)?;
        if asar_regular_file(&files, member) {
            let mut full = display_local_path(&canonical);
            for part in member {
                if !full.ends_with(separator) { full.push(separator); }
                full.push_str(part);
            }
            return Some(full);
        }
        return None;
    }
    None
}

fn asar_files(path: &Path) -> Option<Json> {
    let mut file = File::open(path).ok()?;
    let mut prefix = [0u8; 16];
    file.read_exact(&mut prefix).ok()?;
    let marker = u32::from_le_bytes(prefix[0..4].try_into().ok()?);
    let header_bytes = u32::from_le_bytes(prefix[4..8].try_into().ok()?) as u64;
    let payload_bytes = u32::from_le_bytes(prefix[8..12].try_into().ok()?) as u64;
    let json_bytes = u32::from_le_bytes(prefix[12..16].try_into().ok()?) as u64;
    if marker != 4 || header_bytes < 8 || payload_bytes != header_bytes - 4 || json_bytes > payload_bytes - 4 || header_bytes > ASAR_HEADER_BYTES { return None; }
    let mut json = vec![0u8; json_bytes as usize];
    file.read_exact(&mut json).ok()?;
    let text = std::str::from_utf8(&json).ok()?;
    let parsed = crate::cdp_client::parse_json(text).ok()?;
    record(&parsed)?.get("files").cloned()
}

fn asar_regular_file(files: &Json, member: &[&str]) -> bool {
    let mut node = json_obj(vec![("files", files.clone())]);
    for part in member {
        if record(&node).is_some_and(|fields| fields.contains_key("link")) { return false; }
        let Some(children) = record(&node).and_then(|fields| fields.get("files")).and_then(record) else { return false; };
        let Some(next) = children.get(*part) else { return false; };
        node = next.clone();
    }
    let Some(fields) = record(&node) else { return false; };
    fields.get("size").and_then(finite).is_some() && !fields.contains_key("files") && !fields.contains_key("link")
}

fn normalize_http_endpoint(value: &str) -> Out<String> {
    if value.is_empty() { return Err("Invalid CDP endpoint URL".into()); }
    let Some(url) = parse_http_url(value) else { return Err("Invalid CDP endpoint URL".into()); };
    if url.scheme != "http" || !matches!(url.host.as_str(), "127.0.0.1" | "::1" | "[::1]") || !url.user.is_empty() || url.path != "/" || url.has_query_or_fragment {
        return Err("CDP endpoint must be an explicit-port HTTP URL on 127.0.0.1 or ::1".into());
    }
    let Some(port) = url.explicit_port else { return Err("CDP endpoint must be an explicit-port HTTP URL on 127.0.0.1 or ::1".into()); };
    let host = if url.host == "[::1]" { "::1" } else { url.host.as_str() };
    Ok(format!("http://{host}:{port}"))
}

struct ParsedUrl { scheme: String, host: String, user: String, path: String, explicit_port: Option<u16>, has_query_or_fragment: bool, path_has_encoded_separator: bool }

fn parse_http_url(value: &str) -> Option<ParsedUrl> {
    let scheme_end = value.find("://")?;
    let scheme = value[..scheme_end].to_ascii_lowercase();
    if !scheme.chars().next()?.is_ascii_alphabetic() { return None; }
    let rest = &value[scheme_end + 3..];
    let cut = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..cut];
    let tail = &rest[cut..];
    if scheme != "file" && authority.is_empty() { return None; }
    if authority.contains('@') && authority.rsplit_once('@').is_none() { return None; }
    let (user, host_port) = if let Some((user, host)) = authority.rsplit_once('@') { (user.to_string(), host) } else { (String::new(), authority) };
    if user.contains(['/', '?', '#', '\\']) { return None; }
    let (host, explicit_port) = if let Some(inner) = host_port.strip_prefix('[') {
        let end = inner.find(']')?;
        let host = format!("[{}]", &inner[..end]);
        let port = inner[end + 1..].strip_prefix(':').map(|text| text.parse::<u16>().ok()).unwrap_or(Some(0));
        if inner[end + 1..].starts_with(':') && port.is_none() { return None; }
        let explicit = inner[end + 1..].strip_prefix(':').and_then(|text| text.parse::<u16>().ok());
        (host, explicit)
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        if port.chars().all(|ch| ch.is_ascii_digit()) && !port.is_empty() {
            (host.to_string(), port.parse::<u16>().ok())
        } else {
            (host_port.to_string(), None)
        }
    } else {
        (host_port.to_string(), None)
    };
    let (path, extra) = if tail.is_empty() { ("/".to_string(), "") } else { 
        let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
        (tail[..path_end].to_string(), &tail[path_end..])
    };
    let has_query_or_fragment = !extra.is_empty() || value.contains('\\');
    let path_has_encoded_separator = path.to_ascii_lowercase().contains("%2f") || path.to_ascii_lowercase().contains("%5c");
    Some(ParsedUrl { scheme, host, user, path, explicit_port, has_query_or_fragment, path_has_encoded_separator })
}

fn file_url_path(pathname: &str) -> Option<String> {
    let decoded = percent_decode(pathname);
    let bytes = decoded.as_bytes();
    // A drive-letter URL ("/C:/dir/file.html") names a Windows path.
    let drive_letter = bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':';
    if cfg!(target_os = "windows") {
        if drive_letter { return Some(decoded[1..].replace('/', "\\")); }
        return None;
    }
    if drive_letter { return None; }
    // A POSIX host admits a root-absolute local path.
    if bytes.first() == Some(&b'/') { return Some(decoded); }
    None
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""), 16) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn safe_websocket(endpoint: &str, reported: &str, operation: &str) -> Out<SocketEndpoint> {
    let parsed = parse_http_url(reported).ok_or_else(|| fail(operation, "invalid_endpoint_response", None, None))?;
    let trusted = parse_http_url(endpoint).ok_or_else(|| fail(operation, "invalid_endpoint_response", None, None))?;
    let browser_id = path_id(&parsed.path, "/devtools/browser/");
    let page_id = path_id(&parsed.path, "/devtools/page/");
    if parsed.scheme != "ws" || parsed.explicit_port != trusted.explicit_port || !parsed.user.is_empty() || parsed.has_query_or_fragment || browser_id.is_none() && page_id.is_none() {
        return Err(fail(operation, "invalid_endpoint_response", None, None));
    }
    let host = if trusted.host == "[::1]" || trusted.host == "::1" { "[::1]".to_string() } else { trusted.host.clone() };
    let port = trusted.explicit_port.unwrap_or(80);
    let url = format!("ws://{host}:{port}{}", parsed.path);
    if let Some(_) = browser_id { return Ok(SocketEndpoint { scope: "browser", target_id: None, url }); }
    Ok(SocketEndpoint { scope: "page", target_id: page_id, url })
}

fn path_id(path: &str, prefix: &str) -> Option<String> {
    let id = path.strip_prefix(prefix)?;
    if id.is_empty() || id.contains('/') { None } else { Some(id.to_string()) }
}

fn http_json(endpoint: &str, path: &str, operation: &str) -> Out<Json> {
    let url = parse_http_url(endpoint).ok_or_else(|| fail(operation, "invalid_endpoint_response", None, None))?;
    let port = url.explicit_port.ok_or_else(|| fail(operation, "invalid_endpoint_response", None, None))?;
    let ip: IpAddr = if url.host == "::1" || url.host == "[::1]" {
        "::1".parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    } else {
        url.host.parse().map_err(|_| fail(operation, "endpoint_unreachable", None, None))?
    };
    let timeout = Duration::from_millis(DISCOVERY_TIMEOUT_MS);
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).map_err(|_| fail(operation, "endpoint_unreachable", None, None))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let host = if ip.is_ipv6() { format!("[{}]:{port}", url.host.trim_matches(['[', ']'])) } else { format!("{}:{port}", url.host) };
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n").map_err(|_| fail(operation, "endpoint_unreachable", None, None))?;
    let mut response = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if response.len() > DISCOVERY_BYTES { return Err(payload_limit(operation)); }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() > DISCOVERY_BYTES { return Err(payload_limit(operation)); }
                if discovery_document_complete(&response) { break; }
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                if discovery_document_complete(&response) { break; }
                return Err(discovery_timeout(operation));
            }
            Err(_) => {
                if discovery_document_complete(&response) { break; }
                return Err(fail(operation, "invalid_endpoint_response", None, None));
            }
        }
    }
    let split = response.windows(4).position(|window| window == b"\r\n\r\n").ok_or_else(|| fail(operation, "invalid_endpoint_response", None, None))?;
    let header = std::str::from_utf8(&response[..split]).map_err(|_| fail(operation, "invalid_endpoint_response", None, None))?;
    let status = header.lines().next().unwrap_or("");
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "200" { return Err(fail(operation, "invalid_endpoint_response", None, None)); }
    let mut body = response[split + 4..].to_vec();
    let chunked = header.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if chunked { body = decode_chunks(&body).map_err(|_| fail(operation, "invalid_endpoint_response", None, None))?; }
    else if let Some(length) = content_length(header) {
        if body.len() < length { return Err(fail(operation, "invalid_endpoint_response", None, None)); }
        body.truncate(length);
    }
    if body.len() > DISCOVERY_BYTES { return Err(payload_limit(operation)); }
    let text = std::str::from_utf8(&body).map_err(|_| fail(operation, "invalid_endpoint_response", None, None))?;
    crate::cdp_client::parse_json(text).map_err(|_| fail(operation, "invalid_endpoint_response", None, None))
}

fn discovery_document_complete(bytes: &[u8]) -> bool {
    let Some(split) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else { return false; };
    let Ok(header) = std::str::from_utf8(&bytes[..split]) else { return false; };
    let chunked = header.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if chunked { return decode_chunks(&bytes[split + 4..]).is_ok(); }
    match content_length(header) {
        Some(length) => bytes.len() >= split + 4 + length,
        None => false,
    }
}

fn content_length(header: &str) -> Option<usize> {
    header.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().ok())?
    })
}

fn decode_chunks(bytes: &[u8]) -> Out<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let line_end = bytes.get(at..).and_then(|tail| tail.windows(2).position(|pair| pair == b"\r\n")).ok_or("chunk")? + at;
        let line = std::str::from_utf8(&bytes[at..line_end]).map_err(|_| "chunk")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "chunk")?;
        at = line_end + 2;
        if size == 0 { break; }
        let end = at.checked_add(size).ok_or("chunk")?;
        out.extend_from_slice(bytes.get(at..end).ok_or("chunk")?);
        if bytes.get(end..end + 2) != Some(b"\r\n") { return Err("chunk".into()); }
        at = end + 2;
    }
    Ok(out)
}

fn connect_debug(url: &str, timeout: u64, operation: &str) -> Out<crate::cdp_client::DebugLink> {
    match crate::cdp_client::connect_debug(url, timeout) {
        Ok(link) => Ok(link),
        Err(error) if error.to_ascii_lowercase().contains("timed out") => Err(handshake_timeout(operation, timeout)),
        Err(_) => Err(fail(operation, "disconnected", None, None)),
    }
}

fn command_failure(operation: &str, method: &str, error: &str, timeout_ms: u64) -> String {
    let prefix = format!("{method}: ");
    let rest = error.strip_prefix(&prefix).unwrap_or(error);
    if rest == "command timed out" || error.contains("command timed out") {
        return command_timeout(operation, method, timeout_ms);
    }
    fail(operation, "protocol_error", Some(format!("CDP {method} failed (unknown code): {rest}")), None)
}

fn method_missing(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("wasn't found") || lower.contains("not found")
}

fn payload_limit(operation: &str) -> String {
    let allowance = format!("CDP discovery response exceeds its {DISCOVERY_BYTES}-byte limit.");
    let unrelated = (operation == "inspect_electron_page").then_some("command_timeout_ms");
    let detail = no_override(&allowance, unrelated);
    fail(operation, "payload_limit", Some(detail), None)
}

fn discovery_timeout(operation: &str) -> String {
    let subject = format!("CDP discovery response exceeded its {DISCOVERY_TIMEOUT_MS} ms deadline.");
    let fixed = no_override(&format!("The {DISCOVERY_BYTES}-byte discovery document budget and the {DISCOVERY_TIMEOUT_MS} ms discovery deadline stay fixed."), (operation == "inspect_electron_page").then_some("command_timeout_ms"));
    fail(operation, "timeout", Some(format!("{subject} {fixed}")), Some(fixed))
}

fn handshake_timeout(operation: &str, timeout_ms: u64) -> String {
    let selectable = operation == "inspect_electron_page";
    let budget = if selectable { format!("{timeout_ms} ms command_timeout_ms") } else { format!("fixed {timeout_ms} ms") };
    let subject = format!("CDP WebSocket handshake exceeded its {budget} deadline (deadlineExpired).");
    if !selectable {
        let fixed = no_override(&format!("{subject} This is not the caller observation window and not the {DISCOVERY_TIMEOUT_MS} ms CDP discovery deadline."), None);
        return fail(operation, "timeout", Some(fixed.clone()), Some(fixed));
    }
    let detail = format!("{subject} This is not the caller observation window, not the {DISCOVERY_TIMEOUT_MS} ms CDP discovery deadline, and not the 5000 ms cleanup grace.");
    fail(operation, "timeout", Some(detail), Some(command_timeout_remediation(timeout_ms)))
}

fn command_timeout(operation: &str, method: &str, timeout_ms: u64) -> String {
    let subject = format!("CDP command {method} exceeded its {timeout_ms} ms command_timeout_ms response deadline (deadlineExpired).");
    let detail = format!("{subject} This is not the caller observation window, not the {DISCOVERY_TIMEOUT_MS} ms CDP discovery deadline, and not the 5000 ms cleanup grace.");
    fail(operation, "timeout", Some(detail), Some(command_timeout_remediation(timeout_ms)))
}

fn command_timeout_remediation(timeout_ms: u64) -> String {
    let increase = if (timeout_ms as i64) < MAX_TIMER_MS {
        format!("Increase command_timeout_ms above {timeout_ms} (integer milliseconds from 1 to {MAX_TIMER_MS}; omitted means {COMMAND_TIMEOUT_MS}).")
    } else {
        format!("command_timeout_ms is already at the maximum {MAX_TIMER_MS} ms; do not increase it further.")
    };
    format!("{increase} Applies on the next call. Allow execution, cleanup and delivery headroom in the outer MCP client deadline. Confirm outstanding work and cleanup before retrying. command_timeout_ms does not raise the CDP discovery deadline (default {DISCOVERY_TIMEOUT_MS} ms, or discovery_timeout_ms where supported), nor the fixed protocol, retained-event, or source byte budgets or the 5000 ms cleanup grace, which have no runtime override.")
}

fn no_override(allowance: &str, unrelated: Option<&str>) -> String {
    match unrelated {
        Some(name) => format!("{allowance} This release has no runtime override. {name} does not raise it."),
        None => format!("{allowance} This release has no runtime override."),
    }
}

fn fail(operation: &str, reason: &str, detail: Option<String>, remediation: Option<String>) -> String {
    let (code, category, retryable) = match reason {
        "endpoint_unreachable" | "disconnected" => ("provider_unavailable", "unavailable", true),
        "invalid_endpoint_response" | "protocol_error" => ("unreadable_output", "execution_failure", false),
        "target_not_found" | "target_not_allowed" | "target_changed" | "target_session_detached" => ("target_unavailable", "unavailable", false),
        "payload_limit" => ("truncated", "truncated", false),
        "timeout" => ("provider_timeout", "timeout", true),
        _ => ("unreadable_output", "execution_failure", false),
    };
    let authored = match reason {
        "timeout" => Some(format!("{operation} exceeded its execution deadline. Review the target's responsiveness and retained observations before retrying.")),
        "endpoint_unreachable" => Some(format!("{operation} could not reach the selected loopback debugging endpoint. Verify that the target process is running with debugging enabled and that the endpoint's port matches it, then retry.")),
        "target_not_found" => Some(format!("{operation} could not find the selected target at the debugging endpoint. Refresh target discovery for that endpoint and retry with a returned target ID.")),
        "target_not_allowed" => Some(format!("{operation} refused the selected target: it is not an admitted local file page. Select a page target whose URL is a local file:// URL that names an existing file on this host, and retry.")),
        "target_changed" => Some(format!("{operation} could not retain a stable document because the target changed during observation. Retry after navigation settles; refresh target discovery if the selected page was replaced.")),
        "target_session_detached" => Some(format!("{operation} lost its debugging session while the target may still exist. Refresh target discovery and attach to the selected target again.")),
        "disconnected" => Some(format!("{operation} lost its debugging connection. Verify that the target process is still running, refresh target discovery, and retry the observation.")),
        "invalid_endpoint_response" => Some(format!("{operation} could not read the selected loopback debugging endpoint's answer as a CDP target list or debugger socket. Verify that the endpoint belongs to a running target process, refresh target discovery, and retry.")),
        _ => None,
    };
    let message = detail.clone().or(authored).unwrap_or_else(|| UNCLASSIFIED.to_string());
    let action = remediation.unwrap_or_else(|| message.clone());
    json_obj(vec![("error", json_obj(vec![
        ("code", json_string(code)),
        ("category", json_string(category)),
        ("message", json_string(&message)),
        ("retryable", Bool(retryable)),
        ("remediation", json_obj(vec![("action", json_string(&action))])),
        ("details", json_obj(vec![("operation", json_string(operation)), ("reason", json_string(reason))])),
    ]))]).string()
}

fn sanitize_title(title: &str, _target_url: &str) -> String {
    if let Some(url) = parse_http_url(title) {
        if matches!(url.scheme.as_str(), "http" | "https") && url.user.is_empty() { return title.to_string(); }
        if matches!(url.scheme.as_str(), "http" | "https") { return title.to_string(); }
    }
    title.to_string()
}

impl ObserveState {
    fn new(discovery: &Discovery, attached: Option<bool>) -> Self {
        let mut limitations = discovery.limitations.clone();
        limitations.extend([
            "Local file paths exposed by the selected CDP target are retained in the observation.".to_string(),
            "REA does not evaluate renderer JavaScript, invoke Electron APIs, navigate, click, or close the page.".to_string(),
            "Select include_script_sources to retain script contents.".to_string(),
            "Script file_path is the admitted local-file URL or sourceURL label, not a verification that disk bytes supplied the runtime code. has_source_url retains CDP's sourceURL declaration flag; null or an omitted historical field is unknown.".to_string(),
            "Known script frame identity is retained independently from frame_scope authorization. Unknown frame scope is attach-limited; scripts from known excluded document generations are omitted before source reads.".to_string(),
        ]);
        if attached.is_none() {
            limitations.push("CDP discovery could not establish the target's debugger attachment state.".into());
        }
        Self {
            completeness: Completeness::new(),
            scripts: Vec::new(),
            script_bytes: 2,
            contexts: BTreeMap::new(),
            generations: BTreeMap::new(),
            parents: BTreeMap::new(),
            documents: BTreeMap::new(),
            unknown_documents: BTreeSet::new(),
            authorized: BTreeSet::new(),
            excluded_generations: BTreeSet::new(),
            limitations,
            main_frame_id: None,
            last_main_document: None,
            navigation_during_capture: false,
        }
    }
}

impl Completeness {
    fn new() -> Self {
        let mut dropped = BTreeMap::new();
        for key in ["scripts", "network_requests", "console_events", "websocket_connections", "websocket_frames", "webmcp_tools", "timeline_events"] {
            dropped.insert(key, 0);
        }
        Self { policy: BTreeSet::new(), attach: BTreeSet::new(), truncated: BTreeSet::new(), unavailable: BTreeSet::new(), excluded: BTreeMap::new(), blockers: BTreeMap::new(), dropped }
    }
    fn exclude(&mut self, section: &str, reason: &str, count: Option<i64>) {
        if matches!(reason, "disallowed_origin" | "unsupported_url" | "unattributed_origin" | "not_approved" | "out_of_target_scope") {
            self.policy.insert(section.to_string());
        }
        if matches!(reason, "provider_unavailable" | "unattributed_target" | "invalid_protocol_value" | "unknown_target_relationship") {
            self.unavailable.insert(section.to_string());
        }
        if reason == "resource_budget_exhausted" { self.truncated.insert(section.to_string()); }
        let entry = self.excluded.entry((section.to_string(), reason.to_string())).or_insert(Some(0));
        *entry = match (*entry, count) {
            (None, _) | (_, None) => None,
            (Some(existing), Some(count)) => Some(existing.saturating_add(count)),
        };
    }
    /// Record one exclusion under its coarse reason and under the named
    /// blocker that caused it. The coarse counter is the aggregate view; the
    /// named blocker is why those exclusions happened.
    fn exclude_named(&mut self, section: &str, reason: &str, blocker: &AuthorizedFileBlocker, count: Option<i64>) {
        self.exclude(section, reason, count);
        let entry = self.blockers.entry((section.to_string(), blocker.reason.to_string())).or_insert_with(|| NamedBlocker {
            section: section.to_string(),
            bucket: reason.to_string(),
            reason: blocker.reason.to_string(),
            detail: blocker.detail.clone(),
            count: Some(0),
        });
        entry.count = match (entry.count, count) {
            (Some(existing), Some(count)) => Some(existing.saturating_add(count)),
            _ => None,
        };
    }
    fn attach_limited(&mut self, section: &str) { self.attach.insert(section.to_string()); }
    fn unavailable(&mut self, section: &str) {
        self.unavailable.insert(section.to_string());
        self.exclude(section, "provider_unavailable", None);
    }
    fn snapshot(&self) -> Json {
        let truncated = !self.truncated.is_empty() || self.dropped.values().any(|count| *count > 0);
        let policy = !self.policy.is_empty();
        let attach = !self.attach.is_empty() || !self.unavailable.is_empty();
        let status = if truncated { "truncated" } else if policy { "policy_filtered" } else if attach { "attach_limited" } else { "complete_within_window" };
        let mut conditions = Vec::new();
        if attach { conditions.push(json_string("attach_limited")); }
        if policy { conditions.push(json_string("policy_filtered")); }
        if truncated { conditions.push(json_string("truncated")); }
        if conditions.is_empty() { conditions.push(json_string("complete_within_window")); }
        let mut dropped = self.dropped.iter().map(|(key, value)| (*key, json_num(*value))).collect::<Vec<_>>();
        let total = self.dropped.values().sum::<i64>();
        dropped.push(("total", json_num(total)));
        let excluded = self.excluded.iter().map(|((section, reason), count)| json_obj(vec![
            ("section", json_string(section)),
            ("reason", json_string(reason)),
            ("count", count.map(json_num).unwrap_or(Null)),
        ])).collect::<Vec<_>>();
        let excluded_blockers = self.blockers.values().map(|blocker| json_obj(vec![
            ("section", json_string(&blocker.section)),
            ("reason", json_string(&blocker.bucket)),
            ("blocker", json_string(&blocker.reason)),
            ("detail", json_string(&blocker.detail)),
            ("count", blocker.count.map(json_num).unwrap_or(Null)),
        ])).collect::<Vec<_>>();
        json_obj(vec![
            ("status", json_string(status)),
            ("conditions", json_array(conditions)),
            ("policy_filtered_sections", strings_set(&self.policy)),
            ("attach_limited_sections", strings_set(&self.attach)),
            ("truncated_sections", strings_set(&self.truncated)),
            ("unavailable_sections", strings_set(&self.unavailable)),
            ("excluded", json_array(excluded)),
            ("excluded_blockers", json_array(excluded_blockers)),
            ("dropped_events", json_obj(dropped)),
        ])
    }
}

fn strings_set(values: &BTreeSet<String>) -> Json { json_array(values.iter().map(|value| json_string(value)).collect()) }
fn strings(values: &[String]) -> Json { json_array(values.iter().map(|value| json_string(value)).collect()) }
fn optional_string(value: &Option<String>) -> Json { value.as_ref().map(|text| json_string(text)).unwrap_or(Null) }
fn optional_i64(value: Option<i64>) -> Json { value.map(json_num).unwrap_or(Null) }
fn optional_bool(value: Option<bool>) -> Json { value.map(Bool).unwrap_or(Null) }
fn claims_json(claims: &[(String, String)]) -> Json {
    Obj(claims.iter().map(|(key, value)| (key.clone(), json_string(value))).collect())
}
fn record(value: &Json) -> Option<&BTreeMap<String, Json>> { match value { Obj(fields) => Some(fields), _ => None } }
fn text_of(value: &Json) -> Option<&str> { match value { Str(text) => Some(text.as_str()), _ => None } }
fn finite(value: &Json) -> Option<f64> {
    let Num(text) = value else { return None };
    text.parse::<f64>().ok().filter(|number| number.is_finite())
}
fn safe_int(value: f64) -> Option<i64> {
    if value.fract() != 0.0 || !(-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&value) { None } else { Some(value as i64) }
}
fn canonical_number(original: &Json, value: f64) -> Json {
    if let Some(integer) = safe_int(value) { json_num(integer) } else if let Num(text) = original { Num(text.clone()) } else { json_num(0) }
}
fn zod_int(value: &Json) -> Option<i64> {
    let Num(text) = value else { return None };
    if text.contains(['.', 'e', 'E']) { return None; }
    text.parse().ok()
}
fn field_text<'a>(value: &'a Json, key: &str) -> &'a str { get(value, key).text().unwrap_or("") }
fn code_point_cmp(left: &str, right: &str) -> std::cmp::Ordering { left.cmp(right) }
fn push_unique(limitations: &mut Vec<String>, text: &str) {
    if !limitations.iter().any(|item| item == text) { limitations.push(text.to_string()); }
}
fn now_iso() -> String {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let seconds = (millis / 1000) as i64;
    let day = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day_of_month = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}.{:03}Z", day_seconds / 3600, day_seconds % 3600 / 60, day_seconds % 60, millis % 1000)
}
