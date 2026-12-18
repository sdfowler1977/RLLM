//! Closed-loop REA workshop bridge: blueprint lookup, session resume, artifact
//! harvest into device_tool install, and sanitized live-capture ingest.

use super::rea_owned::{arr, get, text};
use super::{obj, parse, s, Json, Result};
use super::Json::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const TOOL: &str = "workshop_bridge";
pub(crate) const REFERENCE: &str = "workshop_bridge(action,...) bridges RLLM to REA GAP-8 workshop tools. action lookup_blueprint reuses REA blueprints. action start_or_resume persists rea_session_id under data_root/workshop/sessions.json. action harvest_artifact installs a verified lkg bundle via device_tool. action submit_live_mismatch scrubs sealed slots and credential patterns, refuses unredacted secrets, then calls workshop_ingest_capture.";

const SESSIONS_FILE: &str = "sessions.json";
const WORKSHOP_DIR: &str = "workshop";
const REDACTED: &str = "{{REDACTED}}";

/// Transport used to reach REA workshop MCP tools.
pub trait WorkshopTransport {
    fn call_tool(&self, name: &str, arguments: &Json) -> Result<Json>;
}

/// Production path: in-process `rea_native` plus optional remote MCP offload via `rea_tool`.
pub struct ReaToolTransport {
    pub hint: String,
}

impl WorkshopTransport for ReaToolTransport {
    fn call_tool(&self, name: &str, arguments: &Json) -> Result<Json> {
        let raw = crate::rea_tool::invoke(
            &self.hint,
            &obj(vec![("name", s(name)), ("arguments", arguments.clone())]),
        )?;
        parse_tool_result(&raw)
    }
}

/// Direct loopback HTTP JSON-RPC MCP client (no TLS). Used by acceptance tests
/// against a real `127.0.0.1:0` listener and for plaintext local workshop peers.
pub struct LoopbackHttpTransport {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl LoopbackHttpTransport {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            path: "/mcp".into(),
        }
    }
}

impl WorkshopTransport for LoopbackHttpTransport {
    fn call_tool(&self, name: &str, arguments: &Json) -> Result<Json> {
        static IDS: AtomicU64 = AtomicU64::new(1);
        let id = IDS.fetch_add(1, Ordering::Relaxed);
        let body = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Num(id.to_string())),
            ("method", s("tools/call")),
            (
                "params",
                obj(vec![("name", s(name)), ("arguments", arguments.clone())]),
            ),
        ])
        .string();
        let raw = http_post_json(&self.host, self.port, &self.path, &body)?;
        let doc = parse(&raw).map_err(|e| format!("workshop MCP response is not JSON: {e}"))?;
        if get(&doc, "error") != &Null {
            return Err(format!(
                "workshop MCP error: {}",
                get(&doc, "error").string()
            ));
        }
        let result = get(&doc, "result");
        if result == &Null {
            return Err("workshop MCP response missing result".into());
        }
        if get(result, "isError") == &Bool(true) {
            let message = tool_content_text(result);
            return Err(if message.is_empty() {
                "workshop MCP tool reported failure".into()
            } else {
                message
            });
        }
        Ok(result.clone())
    }
}

/// Enum wrapper so callers can store either transport without generics at every site.
pub enum WorkshopClient {
    Rea(ReaToolTransport),
    Loopback(LoopbackHttpTransport),
}

impl WorkshopTransport for WorkshopClient {
    fn call_tool(&self, name: &str, arguments: &Json) -> Result<Json> {
        match self {
            WorkshopClient::Rea(t) => t.call_tool(name, arguments),
            WorkshopClient::Loopback(t) => t.call_tool(name, arguments),
        }
    }
}

fn parse_tool_result(raw: &str) -> Result<Json> {
    let doc = parse(raw).map_err(|e| format!("workshop tool result is not JSON: {e}"))?;
    if get(&doc, "isError") == &Bool(true) {
        let message = tool_content_text(&doc);
        return Err(if message.is_empty() {
            "workshop tool reported failure".into()
        } else {
            message
        });
    }
    Ok(doc)
}

fn tool_content_text(result: &Json) -> String {
    arr(get(result, "content"))
        .iter()
        .filter_map(|item| get(item, "text").text().ok())
        .filter(|t| !t.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

const CONNECT_SLICE: Duration = Duration::from_millis(200);
pub(crate) const CONNECT_CANCELLED_PREFIX: &str = "workshop_wait_stopped:";

fn resolve_cancel_aware(host: &str, port: u16, addr: &str) -> Result<Vec<std::net::SocketAddr>> {
    use std::io::ErrorKind;
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    use std::sync::mpsc::{self, RecvTimeoutError};
    let cancelled = || crate::execution::stop_requested();
    if cancelled() {
        return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    loop {
        if cancelled() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
        }
        let host_owned = host.to_string();
        let (tx, rx) = mpsc::channel::<std::io::Result<Vec<SocketAddr>>>();
        std::thread::spawn(move || {
            let res = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>());
            let _ = tx.send(res);
        });
        loop {
            if cancelled() {
                return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
            }
            match rx.recv_timeout(CONNECT_SLICE) {
                Ok(Ok(addrs)) => {
                    if addrs.is_empty() {
                        return Err(format!("workshop MCP connect to {addr} failed: no address resolved"));
                    }
                    return Ok(addrs);
                }
                Ok(Err(e)) => {
                    if !matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::TimedOut) {
                        return Err(format!("workshop MCP connect to {addr} failed: {e}"));
                    }
                    break;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("workshop MCP connect to {addr} failed: resolver disconnected"));
                }
            }
        }
        if cancelled() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
        }
        std::thread::sleep(CONNECT_SLICE);
    }
}

fn connect_cancel_aware(host: &str, port: u16, addr: &str) -> Result<TcpStream> {
    use std::io::ErrorKind;
    let cancelled = || crate::execution::stop_requested();
    let resolved = resolve_cancel_aware(host, port, addr)?;
    loop {
        let mut hard: Option<std::io::Error> = None;
        let mut pending = false;
        for sa in &resolved {
            if cancelled() {
                return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
            }
            match TcpStream::connect_timeout(sa, CONNECT_SLICE) {
                Ok(stream) => return Ok(stream),
                Err(e) => match e.kind() {
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted => {
                        pending = true;
                    }
                    _ => {
                        hard = Some(e);
                    }
                },
            }
        }
        if cancelled() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP connect to {addr} cancelled by user"));
        }
        if !pending {
            if let Some(e) = hard {
                return Err(format!("workshop MCP connect to {addr} failed: {e}"));
            }
        }
    }
}

fn http_post_json(host: &str, port: u16, path: &str, body: &str) -> Result<String> {
    use std::io::ErrorKind;
    let addr = format!("{host}:{port}");
    let mut stream = connect_cancel_aware(host, port, &addr)?;
    let _ = stream.set_read_timeout(Some(CONNECT_SLICE));
    let _ = stream.set_write_timeout(Some(CONNECT_SLICE));
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let req_bytes = request.as_bytes();
    let mut written = 0usize;
    while written < req_bytes.len() {
        if crate::execution::stop_requested() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP request send to {addr} cancelled by user"));
        }
        match stream.write(&req_bytes[written..]) {
            Ok(0) => return Err("workshop MCP request send failed: write zero bytes".into()),
            Ok(n) => written += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("workshop MCP request send failed: {e}")),
        }
    }
    loop {
        if crate::execution::stop_requested() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP request flush to {addr} cancelled by user"));
        }
        match stream.flush() {
            Ok(()) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("workshop MCP request send failed: {e}")),
        }
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if crate::execution::stop_requested() {
            return Err(format!("{CONNECT_CANCELLED_PREFIX}workshop MCP response read from {addr} cancelled by user"));
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 16 * 1024 * 1024 {
                    return Err("workshop MCP response exceeded 16 MiB".into());
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("workshop MCP response read failed: {e}")),
        }
    }
    let text = String::from_utf8(raw).map_err(|_| "workshop MCP response is not UTF-8".to_string())?;
    let Some(split) = text.find("\r\n\r\n") else {
        return Err("workshop MCP response missing header terminator".into());
    };
    Ok(text[split + 4..].to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn workshop_root(data_root: &Path) -> PathBuf {
    data_root.join(WORKSHOP_DIR)
}

fn sessions_path(data_root: &Path) -> PathBuf {
    workshop_root(data_root).join(SESSIONS_FILE)
}

fn load_sessions(data_root: &Path) -> Json {
    let path = sessions_path(data_root);
    match std::fs::read_to_string(&path) {
        Ok(text) => parse(&text).unwrap_or_else(|_| obj(vec![("sessions", Arr(vec![]))])),
        Err(_) => obj(vec![("sessions", Arr(vec![]))]),
    }
}

fn save_sessions(data_root: &Path, doc: &Json) -> Result<()> {
    std::fs::create_dir_all(workshop_root(data_root))
        .map_err(|e| format!("Could not create workshop directory: {e}"))?;
    crate::data_root::write_atomic(&sessions_path(data_root), doc.string().as_bytes())
        .map_err(|e| format!("Could not write workshop sessions: {e}"))
}

fn remember_session(data_root: &Path, session_id: &str, goal: &str) -> Result<()> {
    let mut doc = load_sessions(data_root);
    let mut rows = match get(&doc, "sessions") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    };
    rows.retain(|row| text(row, "rea_session_id") != session_id);
    rows.push(obj(vec![
        ("rea_session_id", s(session_id)),
        ("goal", s(goal)),
        ("updated_ms", Num(now_ms().to_string())),
    ]));
    if let Obj(fields) = &mut doc {
        fields.insert("sessions".into(), Arr(rows));
        fields.insert("active".into(), s(session_id));
        fields.insert("updated_ms".into(), Num(now_ms().to_string()));
    }
    save_sessions(data_root, &doc)
}

fn extract_session_id(result: &Json) -> String {
    let direct = text(result, "rea_session_id");
    if !direct.is_empty() {
        return direct.to_string();
    }
    let alt = text(result, "session_id");
    if !alt.is_empty() {
        return alt.to_string();
    }
    let nested = tool_content_text(result);
    if let Ok(parsed) = parse(&nested) {
        let id = text(&parsed, "rea_session_id");
        if !id.is_empty() {
            return id.to_string();
        }
        let id = text(&parsed, "session_id");
        if !id.is_empty() {
            return id.to_string();
        }
    }
    String::new()
}

/// List existing REA workshop blueprints for a device class / protocol hint.
pub fn lookup_blueprint(
    transport: &dyn WorkshopTransport,
    device_class: &str,
    protocol_hint: &str,
) -> Result<Json> {
    let args = obj(vec![
        ("device_class", s(device_class)),
        ("protocol_hint", s(protocol_hint)),
    ]);
    transport.call_tool("workshop_list_blueprints", &args)
}

/// Start a new workshop session or resume a persisted one; store `rea_session_id`
/// under `<data_root>/workshop/sessions.json` via atomic same-dir rename.
pub fn start_or_resume(
    transport: &dyn WorkshopTransport,
    session_id_opt: Option<&str>,
    subject_paths: &[String],
    goal: &str,
    read_only_target: bool,
    data_root: &Path,
) -> Result<Json> {
    let subjects = Arr(subject_paths.iter().map(|p| s(p)).collect());
    let (tool, args) = if let Some(session_id) = session_id_opt.filter(|id| !id.is_empty()) {
        (
            "workshop_resume",
            obj(vec![
                ("session_id", s(session_id)),
                ("subject_paths", subjects),
                ("goal", s(goal)),
                ("read_only_target", Bool(read_only_target)),
            ]),
        )
    } else {
        let stored = load_sessions(data_root);
        let active = text(&stored, "active");
        if !active.is_empty() {
            let status_args = obj(vec![("session_id", s(active))]);
            if transport.call_tool("workshop_status", &status_args).is_ok() {
                (
                    "workshop_resume",
                    obj(vec![
                        ("session_id", s(active)),
                        ("subject_paths", subjects),
                        ("goal", s(goal)),
                        ("read_only_target", Bool(read_only_target)),
                    ]),
                )
            } else {
                (
                    "workshop_start",
                    obj(vec![
                        ("subject_paths", subjects),
                        ("goal", s(goal)),
                        ("read_only_target", Bool(read_only_target)),
                    ]),
                )
            }
        } else {
            (
                "workshop_start",
                obj(vec![
                    ("subject_paths", subjects),
                    ("goal", s(goal)),
                    ("read_only_target", Bool(read_only_target)),
                ]),
            )
        }
    };
    let result = transport.call_tool(tool, &args)?;
    let session_id = extract_session_id(&result);
    if session_id.is_empty() {
        return Err("workshop start/resume did not return a session_id".into());
    }
    remember_session(data_root, &session_id, goal)?;
    Ok(obj(vec![
        ("action", s(tool)),
        ("rea_session_id", s(&session_id)),
        ("result", result),
    ]))
}

/// Stop a workshop session when the caller is done.
pub fn workshop_stop(transport: &dyn WorkshopTransport, session_id: &str) -> Result<Json> {
    transport.call_tool("workshop_stop", &obj(vec![("session_id", s(session_id))]))
}

fn artifact_object(result: &Json) -> Json {
    let artifact = get(result, "artifact");
    if artifact != &Null {
        return artifact.clone();
    }
    let nested = tool_content_text(result);
    if let Ok(parsed) = parse(&nested) {
        let artifact = get(&parsed, "artifact");
        if artifact != &Null {
            return artifact.clone();
        }
        if text(&parsed, "tool_id").is_empty() == false || text(&parsed, "tool_rs").is_empty() == false {
            return parsed;
        }
    }
    result.clone()
}

/// Fetch the verified lkg two-part artifact and install it through `device_tool`.
pub fn harvest_artifact(
    transport: &dyn WorkshopTransport,
    session_id: &str,
    data_root: &Path,
) -> Result<Json> {
    let status = transport.call_tool(
        "workshop_status",
        &obj(vec![("session_id", s(session_id))]),
    )?;
    let mut artifact = artifact_object(&status);
    if text(&artifact, "tool_rs").is_empty() && text(&artifact, "prebuilt_b64").is_empty() {
        let emitted = transport.call_tool(
            "emit_tool_spec",
            &obj(vec![("session_id", s(session_id))]),
        )?;
        artifact = artifact_object(&emitted);
    }
    let tool_id = {
        let id = text(&artifact, "tool_id");
        if id.is_empty() {
            text(&artifact, "name")
        } else {
            id
        }
    };
    if tool_id.is_empty() {
        return Err("workshop artifact missing tool_id".into());
    }
    let blueprint = match get(&artifact, "blueprint") {
        Null => obj(vec![("id", s(text(&artifact, "blueprint_id")))]),
        other => other.clone(),
    };
    let usage_recipe = {
        let recipe = text(&artifact, "usage_recipe");
        if recipe.is_empty() {
            "# Workshop-harvested device tool\n".to_string()
        } else {
            recipe.to_string()
        }
    };
    let tool_rs = text(&artifact, "tool_rs").to_string();
    let prebuilt_b64 = text(&artifact, "prebuilt_b64").to_string();
    let sha = text(&artifact, "sha256").to_string();
    if sha.is_empty() {
        return Err("workshop artifact missing sha256".into());
    }
    let target_triple = {
        let triple = text(&artifact, "target_triple");
        if !triple.is_empty() {
            triple.to_string()
        } else {
            let host = host_target_triple();
            if !host.is_empty() {
                host
            } else {
                crate::device_tools::current_host_triple()
            }
        }
    };
    if target_triple.is_empty() {
        return Err("workshop artifact target_triple unresolved".into());
    }
    let mut args = vec![
        ("action", s("install")),
        ("tool_id", s(&tool_id)),
        ("blueprint", blueprint.clone()),
        ("usage_recipe", s(&usage_recipe)),
        ("sha256", s(&sha)),
        ("target_triple", s(&target_triple)),
        ("data_root", s(&data_root.to_string_lossy())),
    ];
    if tool_rs.is_empty() && prebuilt_b64.is_empty() {
        return Err("workshop artifact needs tool_rs or prebuilt_b64".into());
    }
    // Forward every present artifact field: prebuilt_b64 even when tool_rs is
    // also present (foreign-target installs take the prebuilt path).
    if !tool_rs.is_empty() {
        args.push(("tool_rs", s(&tool_rs)));
    }
    if !prebuilt_b64.is_empty() {
        args.push(("prebuilt_b64", s(&prebuilt_b64)));
    }
    let binary_sha = text(&artifact, "binary_sha256").to_string();
    if !binary_sha.is_empty() {
        args.push(("binary_sha256", s(&binary_sha)));
    } else if !tool_rs.is_empty() && !prebuilt_b64.is_empty() {
        let bytes = crate::network::unbase64(&prebuilt_b64)
            .map_err(|_| "workshop artifact prebuilt_b64 is not valid base64".to_string())?;
        args.push(("binary_sha256", s(&crate::self_build::sha256(&bytes))));
    }
    if get(&artifact, "required_secret_slots") != &Null {
        args.push((
            "required_secret_slots",
            get(&artifact, "required_secret_slots").clone(),
        ));
    } else if get(&blueprint, "required_secret_slots") != &Null {
        args.push((
            "required_secret_slots",
            get(&blueprint, "required_secret_slots").clone(),
        ));
    }
    if get(&artifact, "commands") != &Null {
        args.push(("commands", get(&artifact, "commands").clone()));
    } else if get(&blueprint, "commands") != &Null {
        args.push(("commands", get(&blueprint, "commands").clone()));
    }
    let mut st = obj(vec![
        ("data_root", s(&data_root.to_string_lossy())),
        ("permission_mode", s("yolo")),
    ]);
    let installed = crate::device_tools::execute(&mut st, &obj(args), false)?;
    Ok(obj(vec![
        ("action", s("harvest_artifact")),
        ("session_id", s(session_id)),
        ("install", parse(&installed).unwrap_or(s(&installed))),
    ]))
}

fn host_target_triple() -> String {
    let output = std::process::Command::new("rustc")
        .arg("-vV")
        .output();
    if let Ok(output) = output {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("host: ") {
                let triple = rest.trim();
                if !triple.is_empty() {
                    return triple.to_string();
                }
            }
        }
    }
    // Android / no-rustc hosts: compile-time cfg arch/OS, never empty.
    crate::device_tools::current_host_triple()
}

/// Live mismatch payload extracted from a failing `device_tool` invoke.
#[derive(Clone, Debug)]
pub struct LiveMismatchRequest {
    pub session_id: String,
    pub blueprint_id: String,
    pub capture_format: String,
    pub wire_trace: String,
    pub observed_error: String,
    pub expected_outcome: String,
    pub scrubbed_frames: Vec<String>,
}

/// Optional post-scrub gate used by tests to inject refusal without sending bytes.
pub type PostScrubVerifier = Box<dyn Fn(&Path, &str) -> Result<()> + Send>;

fn default_post_scrub_verifier(data_root: &Path, payload: &str) -> Result<()> {
    if crate::application::sealed_slot::contains_any_secret_for_root(data_root, payload) {
        return Err("sealed slot encoding remains".into());
    }
    Ok(())
}

/// Strip sealed-slot encodings then standard credential header/query patterns.
pub fn scrub_live_capture(data_root: &Path, input: &str) -> String {
    let slotted = crate::application::sealed_slot::scrub_secrets_for_root(data_root, input);
    scrub_credential_patterns(&slotted)
}

/// Deterministic credential scrubber. Preserves `{{SLOT:...}}` placeholders.
pub fn scrub_credential_patterns(input: &str) -> String {
    let mut out = input.to_string();
    out = redact_header_value(&out, "authorization", &["bearer", "basic"]);
    out = redact_cookie_header(&out, "cookie");
    out = redact_cookie_header(&out, "set-cookie");
    out = redact_header_value(&out, "x-api-key", &[]);
    out = redact_assignment(&out, "api_key");
    out = redact_assignment(&out, "token");
    out
}

fn is_slot_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with("{{SLOT:") && trimmed.ends_with("}}")
}

fn redact_if_needed(value: &str) -> String {
    if value.is_empty() || is_slot_placeholder(value) || value == REDACTED {
        value.to_string()
    } else {
        REDACTED.to_string()
    }
}

fn redact_header_value(input: &str, header: &str, schemes: &[&str]) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let header_pat = format!("{header}:");
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&header_pat) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let after_colon = start + header_pat.len();
        let rest = &input[after_colon..];
        let rest_lower = &lower[after_colon..];
        let mut value_start = 0usize;
        while value_start < rest.len()
            && rest.as_bytes()[value_start].is_ascii_whitespace()
            && rest.as_bytes()[value_start] != b'\n'
            && rest.as_bytes()[value_start] != b'\r'
        {
            value_start += 1;
        }
        out.push_str(&input[start..after_colon + value_start]);
        let body = &rest[value_start..];
        let body_lower = &rest_lower[value_start..];
        let line_end = body
            .find(['\r', '\n'])
            .unwrap_or(body.len());
        let line = &body[..line_end];
        let line_lower = &body_lower[..line_end];
        let mut rewritten = line.to_string();
        if schemes.is_empty() {
            let leading = line.len() - line.trim_start().len();
            let trailing = line.len() - line.trim_end().len();
            rewritten = format!(
                "{}{}{}",
                &line[..leading],
                redact_if_needed(line.trim()),
                if trailing > 0 {
                    &line[line.len() - trailing..]
                } else {
                    ""
                }
            );
        } else {
            for scheme in schemes {
                let prefix = format!("{scheme} ");
                if line_lower.starts_with(&prefix) {
                    let after = &line[prefix.len()..];
                    let lead = after.len() - after.trim_start().len();
                    let token = after.trim();
                    rewritten = format!(
                        "{}{}{}",
                        &line[..prefix.len()],
                        &after[..lead],
                        redact_if_needed(token)
                    );
                    break;
                }
            }
        }
        out.push_str(&rewritten);
        cursor = after_colon + value_start + line_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_cookie_header(input: &str, header: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let header_pat = format!("{header}:");
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&header_pat) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let after_colon = start + header_pat.len();
        let rest = &input[after_colon..];
        let mut value_start = 0usize;
        while value_start < rest.len()
            && rest.as_bytes()[value_start].is_ascii_whitespace()
            && rest.as_bytes()[value_start] != b'\n'
            && rest.as_bytes()[value_start] != b'\r'
        {
            value_start += 1;
        }
        out.push_str(&input[start..after_colon + value_start]);
        let body = &rest[value_start..];
        let line_end = body.find(['\r', '\n']).unwrap_or(body.len());
        let line = &body[..line_end];
        let rewritten = line
            .split(';')
            .map(|part| {
                let trimmed = part.trim();
                if let Some((name, value)) = trimmed.split_once('=') {
                    let space = if part.starts_with(' ') { " " } else { "" };
                    format!("{space}{name}={}", redact_if_needed(value.trim()))
                } else {
                    part.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(";");
        out.push_str(&rewritten);
        cursor = after_colon + value_start + line_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_assignment(input: &str, key: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let key_lower = key.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&key_lower) {
        let start = cursor + rel;
        let before_ok = start == 0
            || !input.as_bytes()[start - 1].is_ascii_alphanumeric()
                && input.as_bytes()[start - 1] != b'_'
                && input.as_bytes()[start - 1] != b'-';
        let after_key = start + key.len();
        if !before_ok || after_key > input.len() {
            out.push_str(&input[cursor..start + 1]);
            cursor = start + 1;
            continue;
        }
        let mut eq = after_key;
        while eq < input.len() && input.as_bytes()[eq].is_ascii_whitespace() {
            eq += 1;
        }
        if eq >= input.len() || input.as_bytes()[eq] != b'=' {
            out.push_str(&input[cursor..start + 1]);
            cursor = start + 1;
            continue;
        }
        eq += 1;
        while eq < input.len() && input.as_bytes()[eq].is_ascii_whitespace() {
            eq += 1;
        }
        out.push_str(&input[cursor..eq]);
        let value_slice = &input[eq..];
        let end = value_slice
            .find(|c: char| c.is_whitespace() || c == '&' || c == ';' || c == '"' || c == '\'')
            .unwrap_or(value_slice.len());
        let value = &value_slice[..end];
        out.push_str(&redact_if_needed(value));
        cursor = eq + end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn build_ingest_payload(data_root: &Path, request: &LiveMismatchRequest) -> Result<(Json, String)> {
    let mut frames = Vec::new();
    if !request.wire_trace.is_empty() {
        frames.push(scrub_live_capture(data_root, &request.wire_trace));
    }
    for frame in &request.scrubbed_frames {
        frames.push(scrub_live_capture(data_root, frame));
    }
    let observed = scrub_live_capture(data_root, &request.observed_error);
    let expected = scrub_live_capture(data_root, &request.expected_outcome);
    let scrubbed_frames = Arr(frames.iter().map(|f| s(f)).collect());
    let payload = obj(vec![
        ("session_id", s(&request.session_id)),
        ("blueprint_id", s(&request.blueprint_id)),
        ("capture_format", s(&request.capture_format)),
        ("scrubbed_frames", scrubbed_frames),
        ("observed_error", s(&observed)),
        ("expected_outcome", s(&expected)),
    ]);
    let serialized = payload.string();
    Ok((payload, serialized))
}

fn refuse_unredacted(detail: &str) -> String {
    format!("refused to send unredacted secret to REA workshop_ingest_capture: {detail}")
}

/// Scrub a live failure capture and, only after the hard gate passes, call
/// `workshop_ingest_capture`. Never sends when any sealed-slot encoding survives.
pub fn submit_live_mismatch(
    transport: &dyn WorkshopTransport,
    data_root: &Path,
    request: &LiveMismatchRequest,
) -> Result<Json> {
    submit_live_mismatch_with_verifier(transport, data_root, request, None)
}

/// Same as [`submit_live_mismatch`] with an injectable post-scrub verifier for tests.
pub fn submit_live_mismatch_with_verifier(
    transport: &dyn WorkshopTransport,
    data_root: &Path,
    request: &LiveMismatchRequest,
    verifier: Option<&dyn Fn(&Path, &str) -> Result<()>>,
) -> Result<Json> {
    let (payload, serialized) = build_ingest_payload(data_root, request)?;
    match default_post_scrub_verifier(data_root, &serialized) {
        Ok(()) => {}
        Err(error) => return Err(refuse_unredacted(&error)),
    }
    if let Some(check) = verifier {
        if let Err(error) = check(data_root, &serialized) {
            let message = if error.contains("refused to send unredacted secret") {
                error
            } else {
                refuse_unredacted(&error)
            };
            return Err(message);
        }
    }
    let result = transport.call_tool("workshop_ingest_capture", &payload)?;
    Ok(obj(vec![
        ("action", s("submit_live_mismatch")),
        ("ingested", Bool(true)),
        ("result", result),
    ]))
}

/// Ingest a scrubbed capture, resume the workshop, harvest the updated artifact, install it.
pub fn submit_mismatch_and_refine(
    transport: &dyn WorkshopTransport,
    data_root: &Path,
    request: &LiveMismatchRequest,
    subject_paths: &[String],
    goal: &str,
    read_only_target: bool,
) -> Result<Json> {
    let ingest = submit_live_mismatch(transport, data_root, request)?;
    let resumed = start_or_resume(
        transport,
        Some(&request.session_id),
        subject_paths,
        goal,
        read_only_target,
        data_root,
    )?;
    let session_id = text(&resumed, "rea_session_id").to_string();
    let harvested = harvest_artifact(transport, &session_id, data_root)?;
    Ok(obj(vec![
        ("action", s("submit_mismatch_and_refine")),
        ("ingest", ingest),
        ("resume", resumed),
        ("harvest", harvested),
    ]))
}

fn resolve_data_root(st: &Json, args: &Json) -> Result<PathBuf> {
    let override_root = text(args, "data_root");
    if !override_root.is_empty() {
        return Ok(PathBuf::from(override_root));
    }
    let from_state = text(st, "data_root");
    if !from_state.is_empty() {
        return Ok(PathBuf::from(from_state));
    }
    crate::data_root::data_root()
}

fn default_transport() -> WorkshopClient {
    WorkshopClient::Rea(ReaToolTransport {
        hint: String::new(),
    })
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(rows) => rows
            .iter()
            .filter_map(|row| row.text().ok().map(|t| t.to_string()))
            .collect(),
        Str(text) if !text.is_empty() => vec![text.clone()],
        _ => Vec::new(),
    }
}

pub(crate) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else {
        return Err("workshop_bridge arguments must be an object".into());
    };
    let action = text(args, "action");
    let allowed: &[&str] = match action {
        "lookup_blueprint" => &["action", "device_class", "protocol_hint", "data_root"],
        "start_or_resume" => &[
            "action",
            "session_id",
            "subject_paths",
            "goal",
            "read_only_target",
            "data_root",
        ],
        "harvest_artifact" => &["action", "session_id", "data_root"],
        "submit_live_mismatch" | "submit_mismatch_and_refine" => &[
            "action",
            "session_id",
            "blueprint_id",
            "capture_format",
            "wire_trace",
            "observed_error",
            "expected_outcome",
            "scrubbed_frames",
            "subject_paths",
            "goal",
            "read_only_target",
            "data_root",
        ],
        "workshop_stop" => &["action", "session_id", "data_root"],
        _ => {
            return Err(
                "Choose lookup_blueprint, start_or_resume, harvest_artifact, submit_live_mismatch, submit_mismatch_and_refine, or workshop_stop"
                    .into(),
            )
        }
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected workshop_bridge arguments".into());
    }
    Ok(())
}

pub(crate) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action"), "lookup_blueprint")
}

pub(crate) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(crate) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    crate::application::harness_rules::check(st, TOOL, args, model_origin)?;
    let data_root = resolve_data_root(st, args)?;
    std::fs::create_dir_all(&data_root).map_err(|e| format!("Could not create data root: {e}"))?;
    let transport = default_transport();
    let outcome = match text(args, "action") {
        "lookup_blueprint" => lookup_blueprint(
            &transport,
            text(args, "device_class"),
            text(args, "protocol_hint"),
        ),
        "start_or_resume" => {
            let session = text(args, "session_id");
            start_or_resume(
                &transport,
                if session.is_empty() {
                    None
                } else {
                    Some(session)
                },
                &string_list(get(args, "subject_paths")),
                text(args, "goal"),
                get(args, "read_only_target") == &Bool(true),
                &data_root,
            )
        }
        "harvest_artifact" => {
            harvest_artifact(&transport, text(args, "session_id"), &data_root)
        }
        "submit_live_mismatch" => {
            let request = LiveMismatchRequest {
                session_id: text(args, "session_id").to_string(),
                blueprint_id: text(args, "blueprint_id").to_string(),
                capture_format: {
                    let fmt = text(args, "capture_format");
                    if fmt.is_empty() {
                        "wire_trace".into()
                    } else {
                        fmt.to_string()
                    }
                },
                wire_trace: text(args, "wire_trace").to_string(),
                observed_error: text(args, "observed_error").to_string(),
                expected_outcome: text(args, "expected_outcome").to_string(),
                scrubbed_frames: string_list(get(args, "scrubbed_frames")),
            };
            submit_live_mismatch(&transport, &data_root, &request)
        }
        "submit_mismatch_and_refine" => {
            let request = LiveMismatchRequest {
                session_id: text(args, "session_id").to_string(),
                blueprint_id: text(args, "blueprint_id").to_string(),
                capture_format: {
                    let fmt = text(args, "capture_format");
                    if fmt.is_empty() {
                        "wire_trace".into()
                    } else {
                        fmt.to_string()
                    }
                },
                wire_trace: text(args, "wire_trace").to_string(),
                observed_error: text(args, "observed_error").to_string(),
                expected_outcome: text(args, "expected_outcome").to_string(),
                scrubbed_frames: string_list(get(args, "scrubbed_frames")),
            };
            submit_mismatch_and_refine(
                &transport,
                &data_root,
                &request,
                &string_list(get(args, "subject_paths")),
                text(args, "goal"),
                get(args, "read_only_target") == &Bool(true),
            )
        }
        "workshop_stop" => workshop_stop(&transport, text(args, "session_id")),
        _ => Err("Choose lookup_blueprint, start_or_resume, harvest_artifact, submit_live_mismatch, submit_mismatch_and_refine, or workshop_stop".into()),
    };
    match outcome {
        Ok(document) => Ok(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root,
            &document.string(),
        )),
        Err(error) => Err(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root, &error,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct Scratch {
        path: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let mut root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            for _ in 0..10 {
                if root.join("core").join("lib.rs").is_file() {
                    break;
                }
                if !root.pop() {
                    break;
                }
            }
            let path = root.join("output").join("checks").join(format!(
                "g3_test_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            assert!(
                !path.display().to_string().contains("/tmp"),
                "g3 scratch must not use /tmp"
            );
            Self { path }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn encode_hex(bytes: &[u8], upper: bool) -> String {
        bytes
            .iter()
            .map(|byte| {
                if upper {
                    format!("{byte:02X}")
                } else {
                    format!("{byte:02x}")
                }
            })
            .collect()
    }

    fn encode_b64(bytes: &[u8]) -> String {
        crate::network::b64(bytes)
    }

    fn encode_percent(bytes: &[u8]) -> String {
        let mut out = String::new();
        for &byte in bytes {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char)
                }
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    }

    struct MockRea {
        requests: Arc<Mutex<Vec<String>>>,
        join: Option<thread::JoinHandle<()>>,
        port: u16,
        stop: Arc<Mutex<bool>>,
    }

    impl MockRea {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(Mutex::new(false));
            let reqs = Arc::clone(&requests);
            let stop_flag = Arc::clone(&stop);
            let join = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                loop {
                    if *stop_flag.lock().unwrap() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match stream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(end) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            let headers = String::from_utf8_lossy(&buf[..end]);
                                            let mut content_length = 0usize;
                                            for line in headers.lines().skip(1) {
                                                if let Some((k, v)) = line.split_once(':') {
                                                    if k.eq_ignore_ascii_case("content-length") {
                                                        content_length =
                                                            v.trim().parse().unwrap_or(0);
                                                    }
                                                }
                                            }
                                            let body_start = end + 4;
                                            while buf.len() < body_start + content_length {
                                                match stream.read(&mut tmp) {
                                                    Ok(0) => break,
                                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                                    Err(_) => break,
                                                }
                                            }
                                            let body = String::from_utf8_lossy(
                                                &buf[body_start..body_start + content_length],
                                            )
                                            .to_string();
                                            reqs.lock().unwrap().push(body.clone());
                                            let parsed = parse(&body).unwrap_or(Null);
                                            let id = get(&parsed, "id").clone();
                                            let params = get(&parsed, "params");
                                            let name = text(params, "name");
                                            let tool_result = match name {
                                                "workshop_ingest_capture" => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{\"ok\":true}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_list_blueprints" => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            (
                                                                "text",
                                                                s("{\"blueprints\":[]}"),
                                                            ),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_start" | "workshop_resume" => obj(vec![
                                                    ("session_id", s("ws-test-1")),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            (
                                                                "text",
                                                                s("{\"session_id\":\"ws-test-1\"}"),
                                                            ),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                _ => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                            };
                                            let response = obj(vec![
                                                ("jsonrpc", s("2.0")),
                                                ("id", id),
                                                ("result", tool_result),
                                            ])
                                            .string();
                                            let header = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                response.len(),
                                                response
                                            );
                                            let _ = stream.write_all(header.as_bytes());
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                requests,
                join: Some(join),
                port,
                stop,
            }
        }

        fn bodies(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn ingest_count(&self) -> usize {
            self.bodies()
                .iter()
                .filter(|body| body.contains("workshop_ingest_capture"))
                .count()
        }
    }

    impl Drop for MockRea {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            // Nudge the accept loop so Drop does not hang.
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    /// Loopback-only mock device that records the request and replies with a
    /// mismatch payload echoing the sealed secret in plain/hex/b64 plus credential headers.
    struct MockDevice {
        port: u16,
        received: Arc<Mutex<Vec<u8>>>,
        sent: Arc<Mutex<Vec<u8>>>,
        join: Option<thread::JoinHandle<()>>,
        stop: Arc<Mutex<bool>>,
    }

    impl MockDevice {
        fn spawn(secret: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("device loopback bind");
            let port = listener.local_addr().unwrap().port();
            let received = Arc::new(Mutex::new(Vec::new()));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(Mutex::new(false));
            let recv_buf = Arc::clone(&received);
            let sent_buf = Arc::clone(&sent);
            let stop_flag = Arc::clone(&stop);
            let secret = secret.to_string();
            let join = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                loop {
                    if *stop_flag.lock().unwrap() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, addr)) => {
                            assert!(
                                addr.ip().is_loopback(),
                                "mock device must stay loopback-only"
                            );
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match stream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                    Err(_) => break,
                                }
                                if buf.windows(2).any(|w| w == b"\n\n") || buf.len() > 8 {
                                    break;
                                }
                            }
                            *recv_buf.lock().unwrap() = buf.clone();
                            let hex_lo = encode_hex(secret.as_bytes(), false);
                            let hex_hi = encode_hex(secret.as_bytes(), true);
                            let b64 = encode_b64(secret.as_bytes());
                            let pct = encode_percent(secret.as_bytes());
                            let bearer = "other-bearer-token-9f3a";
                            let cookie = "other-cookie-value-77";
                            let reply = format!(
                                "ERROR mismatch\nplain={secret}\nhex_lo={hex_lo}\nhex_hi={hex_hi}\nb64={b64}\npct={pct}\nAuthorization: Bearer {bearer}\nCookie: session={cookie}\napi_key=leaked-key-1\ntoken=leaked-token-2\n"
                            );
                            let _ = stream.write_all(reply.as_bytes());
                            *sent_buf.lock().unwrap() = reply.into_bytes();
                            break;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                received,
                sent,
                join: Some(join),
                stop,
            }
        }

        fn received_bytes(&self) -> Vec<u8> {
            self.received.lock().unwrap().clone()
        }

        fn sent_bytes(&self) -> Vec<u8> {
            self.sent.lock().unwrap().clone()
        }

        fn join_now(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    impl Drop for MockDevice {
        fn drop(&mut self) {
            self.join_now();
        }
    }

    fn failing_tcp_tool_rs(slot: &str) -> String {
        let env_name = format!(
            "RLLM_SECRET_{}",
            slot.replace('-', "_").to_ascii_uppercase()
        );
        let describe = format!(
            r#"{{"name":"g8_live_fail","description":"loopback mismatch probe","inputSchema":{{"type":"object"}},"required_secret_slots":["{slot}"],"protocol_class":"demo","blueprint_id":"demo-blueprint","revision":"g8-1"}}"#
        );
        format!(
            r##"use std::io::{{self, Read, Write}};
use std::net::TcpStream;
fn main() {{
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {{
        Some("--describe") => {{
            println!("{{}}", r#"{describe}"#);
        }}
        Some("--run") => {{
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            let secret = std::env::var("{env_name}").unwrap_or_default();
            let port = {{
                let key = "\"port\":";
                if let Some(idx) = input.find(key) {{
                    let rest = &input[idx + key.len()..];
                    let digits: String = rest.chars().skip_while(|c| c.is_whitespace() || *c == '"')
                        .take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse::<u16>().unwrap_or(0)
                }} else {{ 0 }}
            }};
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect mock device");
            let request = format!("AUTH {{}}\n\n", secret);
            stream.write_all(request.as_bytes()).expect("write request");
            let mut reply = String::new();
            let _ = stream.read_to_string(&mut reply);
            println!("{{}}", reply);
            eprintln!("device mismatch response received");
            std::process::exit(1);
        }}
        _ => std::process::exit(2),
    }}
}}
"##
        )
    }

    #[test]
    fn live_failure_sanitized_capture_to_workshop_ingest() {
        let scratch = Scratch::new();
        let secret = "TvAuth/Secret+42~G3";
        let slot = "tv_auth_token";
        crate::application::sealed_slot::set_slot(&scratch.path, slot, secret)
            .expect("seed sealed slot");

        let mut device = MockDevice::spawn(secret);
        let device_port = device.port;

        let tool_rs = failing_tcp_tool_rs(slot);
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let host = {
            let output = std::process::Command::new("rustc").arg("-vV").output();
            let Ok(output) = output else {
                panic!("rustc required to install host sample tool");
            };
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("host: ").map(str::trim).map(str::to_string))
                .expect("rustc host triple")
        };

        let mut st = obj(vec![
            ("data_root", s(&scratch.path.to_string_lossy())),
            ("permission_mode", s("yolo")),
        ]);
        crate::device_tools::execute(
            &mut st,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("g8_live_fail")),
                ("blueprint", obj(vec![("id", s("demo-blueprint"))])),
                ("usage_recipe", s("# g8 live failure probe\n")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&scratch.path.to_string_lossy())),
            ]),
            false,
        )
        .expect("install host sample tool");

        let invoked = crate::device_tools::execute(
            &mut st,
            &obj(vec![
                ("action", s("invoke")),
                ("tool_id", s("g8_live_fail")),
                ("args", obj(vec![("port", Num(device_port.to_string()))])),
                ("data_root", s(&scratch.path.to_string_lossy())),
            ]),
            false,
        )
        .expect("invoke returns a scrubbed document even on tool failure");
        let invoked_json = parse(&invoked).expect("invoke json");
        assert_eq!(get(&invoked_json, "ok"), &Bool(false));

        let stdout = text(&invoked_json, "stdout").to_string();
        let stderr = text(&invoked_json, "stderr").to_string();
        // Invoke stdout/stderr are already scrubbed by device_tools before return.
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "invoke result must already be scrubbed of plaintext secret"
        );
        let device_sent = String::from_utf8_lossy(&device.sent_bytes()).into_owned();
        let device_recv = String::from_utf8_lossy(&device.received_bytes()).into_owned();
        assert!(
            !device_recv.is_empty(),
            "mock device should have received the tool request"
        );
        assert!(
            device_recv.contains(secret),
            "sealed secret reaches the mock only over the live request body"
        );

        let bytes = secret.as_bytes();
        let hex_lo = encode_hex(bytes, false);
        let hex_hi = encode_hex(bytes, true);
        let b64 = encode_b64(bytes);
        let pct = encode_percent(bytes);
        let bearer = "other-bearer-token-9f3a";
        let cookie = "other-cookie-value-77";

        // Raw device reply must carry plaintext secret + bearer/cookie BEFORE scrubbing,
        // so later ingest sanitization assertions are meaningful (not vacuous).
        assert!(
            !device_sent.is_empty(),
            "mock device must have sent a reply"
        );
        assert!(
            device_sent.contains(secret),
            "raw device_sent must contain plaintext secret before scrubbing"
        );
        assert!(
            device_sent.contains(bearer),
            "raw device_sent must contain bearer token before scrubbing"
        );
        assert!(
            device_sent.contains(cookie),
            "raw device_sent must contain cookie value before scrubbing"
        );
        assert!(
            device_sent.contains("leaked-key-1") && device_sent.contains("leaked-token-2"),
            "raw device_sent must contain credential-pattern secrets before scrubbing"
        );

        // Build the mismatch request from the real invoke result and the bytes the
        // mock device actually exchanged (not a hand-built LiveMismatchRequest alone).
        // device_sent carries the unsanitized wire reply into capture->ingest.
        let wire = format!(
            "invoke_stdout={stdout}\ninvoke_stderr={stderr}\ndevice_recv={device_recv}\ndevice_sent={device_sent}\n"
        );
        assert!(
            wire.contains(secret) && wire.contains(bearer) && wire.contains(cookie),
            "wire_trace must carry raw device_sent secrets into the ingest pipeline"
        );
        let observed_error = if !stderr.is_empty() {
            stderr.clone()
        } else if !stdout.is_empty() {
            stdout.clone()
        } else {
            format!("invoke failed exit={}", text(&invoked_json, "exit_code"))
        };

        let mock = MockRea::spawn();
        let transport = LoopbackHttpTransport::new("127.0.0.1", mock.port);

        let request = LiveMismatchRequest {
            session_id: "ws-test-1".into(),
            blueprint_id: "demo-blueprint".into(),
            capture_format: "wire_trace".into(),
            wire_trace: wire,
            observed_error,
            expected_outcome: "power_on ok".into(),
            scrubbed_frames: vec![],
        };

        let ok = submit_live_mismatch(&transport, &scratch.path, &request)
            .expect("sanitized ingest should succeed");
        assert_eq!(get(&ok, "ingested"), &Bool(true));
        assert_eq!(mock.ingest_count(), 1);

        let bodies = mock.bodies();
        let ingest = bodies
            .iter()
            .find(|b| b.contains("workshop_ingest_capture"))
            .expect("workshop_ingest_capture call");
        assert!(
            ingest.contains("{{SLOT:tv_auth_token}}"),
            "expected sealed-slot placeholder in outbound payload"
        );
        assert!(
            ingest.contains(REDACTED),
            "expected credential redaction marker"
        );
        assert!(
            !ingest.contains(secret),
            "plaintext secret must not leave the host"
        );
        assert!(!ingest.contains(&hex_lo), "hex-lower secret must not leave");
        assert!(!ingest.contains(&hex_hi), "hex-upper secret must not leave");
        assert!(!ingest.contains(&b64), "base64 secret must not leave");
        assert!(!ingest.contains(&pct), "url-encoded secret must not leave");
        assert!(!ingest.contains(bearer), "bearer token must not leave");
        assert!(!ingest.contains(cookie), "cookie value must not leave");
        assert!(!ingest.contains("leaked-key-1"));
        assert!(!ingest.contains("leaked-token-2"));

        // Hard refusal gate: injected verifier detects a surviving secret and
        // must block the wire call entirely.
        let before = mock.ingest_count();
        let refused = submit_live_mismatch_with_verifier(
            &transport,
            &scratch.path,
            &request,
            Some(&|_root, _payload| {
                Err("simulated surviving secret encoding".into())
            }),
        );
        let err = refused.expect_err("gate must refuse");
        assert!(
            err.contains("refused to send unredacted secret to REA workshop_ingest_capture"),
            "unexpected refusal text: {err}"
        );
        assert_eq!(
            mock.ingest_count(),
            before,
            "refused call must not touch the workshop server"
        );

        // Also prove the default sealed-slot gate refuses when scrubbing is bypassed:
        // build a payload that still contains the secret and run the verifier alone.
        let dirty = format!("still-has-{secret}");
        let gate = default_post_scrub_verifier(&scratch.path, &dirty);
        assert!(gate.is_err());

        // Join the mock device thread so a hung accept/read cannot leak across tests.
        device.join_now();
        drop(mock);
    }

    #[test]
    fn credential_scrub_preserves_slot_placeholders() {
        let input = "Authorization: Bearer {{SLOT:tv_auth_token}}\nCookie: session={{SLOT:tv_auth_token}}";
        let scrubbed = scrub_credential_patterns(input);
        assert!(scrubbed.contains("{{SLOT:tv_auth_token}}"));
        assert!(!scrubbed.contains(REDACTED) || scrubbed.contains("{{SLOT:tv_auth_token}}"));
        assert!(scrubbed.contains("Bearer {{SLOT:tv_auth_token}}"));
    }

    /// Minimal little-endian ELF64 header with the given e_machine.
    fn minimal_elf64(e_machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        let em = e_machine.to_le_bytes();
        bytes[18] = em[0];
        bytes[19] = em[1];
        bytes
    }

    struct ArtifactTransport {
        artifact: Json,
    }

    impl WorkshopTransport for ArtifactTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_status" => Ok(obj(vec![
                    ("status", s("completed")),
                    ("session_id", s("harvest-test")),
                    ("artifact", self.artifact.clone()),
                ])),
                "emit_tool_spec" => Ok(obj(vec![
                    ("status", s("completed")),
                    ("artifact", self.artifact.clone()),
                ])),
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    #[test]
    fn harvest_forwards_prebuilt_even_when_tool_rs_present() {
        let scratch = Scratch::new();
        let host = crate::device_tools::current_host_triple();
        assert!(
            host != "aarch64-linux-android",
            "test assumes host is not aarch64-linux-android"
        );
        let foreign = "aarch64-linux-android";
        let prebuilt = minimal_elf64(183);
        let tool_rs = "fn main() { println!(\"describe-only\"); }";
        let sha_rs = crate::self_build::sha256(tool_rs.as_bytes());
        let sha_bin = crate::self_build::sha256(&prebuilt);
        let prebuilt_b64 = crate::network::b64(&prebuilt);
        let artifact = obj(vec![
            ("tool_id", s("harvest_both")),
            ("name", s("harvest_both")),
            ("tool_rs", s(tool_rs)),
            ("prebuilt_b64", s(&prebuilt_b64)),
            ("sha256", s(&sha_rs)),
            ("binary_sha256", s(&sha_bin)),
            ("target_triple", s(foreign)),
            ("blueprint_id", s("harvest-both-bp")),
            (
                "blueprint",
                obj(vec![("id", s("harvest-both-bp"))]),
            ),
            ("usage_recipe", s("# harvest both\n")),
        ]);
        let transport = ArtifactTransport { artifact };
        let harvested = harvest_artifact(&transport, "harvest-test", &scratch.path)
            .expect("harvest with tool_rs+prebuilt must install via prebuilt path");
        assert_eq!(text(&harvested, "action"), "harvest_artifact");
        assert_eq!(text(get(&harvested, "install"), "tool_id"), "harvest_both");
        let manifest = parse(
            &std::fs::read_to_string(
                scratch
                    .path
                    .join("device-tools")
                    .join("harvest_both")
                    .join("lkg")
                    .join("manifest.json"),
            )
            .expect("manifest"),
        )
        .expect("manifest json");
        assert_eq!(text(&manifest, "target_triple"), foreign);
        assert_eq!(text(&manifest, "sha256"), sha_rs);
        assert_eq!(text(&manifest, "binary_sha256"), sha_bin);
    }

    #[test]
    fn harvest_omitted_target_triple_falls_back_to_current_host_triple() {
        let scratch = Scratch::new();
        let host = crate::device_tools::current_host_triple();
        assert!(!host.is_empty());
        // Host-target install needs a runnable binary; compile a tiny tool_rs.
        let tool_rs = r##"use std::io::{self, Read};
fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--describe") => {
            println!(r#"{{"name":"harvest_host","description":"host","inputSchema":{{"type":"object"}},"required_secret_slots":[],"protocol_class":"demo","blueprint_id":"host-bp","revision":"1"}}"#);
        }
        Some("--run") => {
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            println!(r#"{{"ok":true}}"#);
        }
        _ => std::process::exit(2),
    }
}
"##;
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let artifact = obj(vec![
            ("tool_id", s("harvest_host")),
            ("name", s("harvest_host")),
            ("tool_rs", s(tool_rs)),
            ("sha256", s(&sha)),
            // Intentionally omit target_triple so harvest must fall back.
            ("blueprint_id", s("host-bp")),
            ("blueprint", obj(vec![("id", s("host-bp"))])),
            ("usage_recipe", s("# host harvest\n")),
        ]);
        let transport = ArtifactTransport { artifact };
        let harvested = harvest_artifact(&transport, "harvest-test", &scratch.path)
            .expect("harvest without target_triple must use current_host_triple");
        assert_eq!(text(get(&harvested, "install"), "tool_id"), "harvest_host");
        let manifest = parse(
            &std::fs::read_to_string(
                scratch
                    .path
                    .join("device-tools")
                    .join("harvest_host")
                    .join("lkg")
                    .join("manifest.json"),
            )
            .expect("manifest"),
        )
        .expect("manifest json");
        assert_eq!(
            text(&manifest, "target_triple"),
            crate::device_tools::current_host_triple()
        );
    }

    #[test]
    fn harvest_forwards_top_level_required_secret_slots() {
        let scratch = Scratch::new();
        let host = crate::device_tools::current_host_triple();
        assert!(
            host != "aarch64-linux-android",
            "test assumes host is not aarch64-linux-android"
        );
        let foreign = "aarch64-linux-android";
        let prebuilt = minimal_elf64(183);
        let tool_rs = "fn main() { println!(\"describe-only\"); }";
        let sha_rs = crate::self_build::sha256(tool_rs.as_bytes());
        let sha_bin = crate::self_build::sha256(&prebuilt);
        let prebuilt_b64 = crate::network::b64(&prebuilt);
        let artifact = obj(vec![
            ("tool_id", s("harvest_slots")),
            ("name", s("harvest_slots")),
            ("tool_rs", s(tool_rs)),
            ("prebuilt_b64", s(&prebuilt_b64)),
            ("sha256", s(&sha_rs)),
            ("binary_sha256", s(&sha_bin)),
            ("target_triple", s(foreign)),
            ("blueprint_id", s("harvest-slots-bp")),
            ("blueprint", obj(vec![("id", s("harvest-slots-bp"))])),
            ("usage_recipe", s("# harvest slots\n")),
            (
                "required_secret_slots",
                Arr(vec![s("harvest_slot_a")]),
            ),
            (
                "commands",
                Arr(vec![obj(vec![("name", s("status")), ("args", Arr(vec![]))])]),
            ),
        ]);
        let transport = ArtifactTransport { artifact };
        let harvested = harvest_artifact(&transport, "harvest-slots", &scratch.path)
            .expect("harvest must forward top-level slots");
        assert_eq!(text(get(&harvested, "install"), "tool_id"), "harvest_slots");
        let manifest = parse(
            &std::fs::read_to_string(
                scratch
                    .path
                    .join("device-tools")
                    .join("harvest_slots")
                    .join("lkg")
                    .join("manifest.json"),
            )
            .expect("manifest"),
        )
        .expect("manifest json");
        let slots = match get(&manifest, "required_secret_slots") {
            Arr(rows) => rows
                .iter()
                .map(|row| row.string().trim_matches('"').to_string())
                .collect::<Vec<_>>(),
            _ => panic!("manifest missing required_secret_slots"),
        };
        assert!(
            slots.iter().any(|s| s == "harvest_slot_a"),
            "expected harvest_slot_a in {slots:?}"
        );
    }

    #[test]
    fn workshop_connect_reaches_a_reachable_server() {
        let mock = MockRea::spawn();
        let transport = LoopbackHttpTransport::new("127.0.0.1", mock.port);
        let result = transport
            .call_tool("workshop_list_blueprints", &obj(vec![]))
            .expect("reachable loopback workshop must connect and answer");
        assert_ne!(result, Null);
        assert!(!mock.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn workshop_connect_refused_is_surfaced_as_a_real_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let transport = LoopbackHttpTransport::new("127.0.0.1", port);
        let started = std::time::Instant::now();
        let err = transport
            .call_tool("workshop_list_blueprints", &obj(vec![]))
            .expect_err("closed port must fail");
        assert!(started.elapsed() < Duration::from_secs(5), "refused took {:?}", started.elapsed());
        assert!(err.contains("workshop MCP connect to"), "{err}");
        assert!(!err.starts_with(CONNECT_CANCELLED_PREFIX), "{err}");
    }

    #[test]
    fn workshop_connect_cancel_during_stuck_connect_returns_promptly_as_cancel() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::execution::install_test_stop_flag(Arc::clone(&flag));
        let setter = Arc::clone(&flag);
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            setter.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let transport = LoopbackHttpTransport::new("192.0.2.1", 9);
        let started = std::time::Instant::now();
        let err = transport
            .call_tool("workshop_status", &obj(vec![("session_id", s("stuck"))]))
            .expect_err("cancel must end the stuck connect");
        let elapsed = started.elapsed();
        crate::execution::clear_test_stop_flag();
        canceller.join().unwrap();
        assert!(
            err.starts_with(CONNECT_CANCELLED_PREFIX),
            "expected cancel, got {err}"
        );
        assert!(err.contains("cancelled by user"), "{err}");
        assert!(
            elapsed < Duration::from_secs(3),
            "cancel during stuck connect took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(400),
            "stuck connect returned before the cancel was issued: {elapsed:?}"
        );
    }

    #[test]
    fn workshop_connect_already_cancelled_returns_cancel_without_connecting() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        crate::execution::install_test_stop_flag(flag);
        let transport = LoopbackHttpTransport::new("192.0.2.1", 9);
        let started = std::time::Instant::now();
        let err = transport
            .call_tool("workshop_status", &obj(vec![]))
            .expect_err("pre-set cancel must be observed");
        let elapsed = started.elapsed();
        crate::execution::clear_test_stop_flag();
        assert!(err.starts_with(CONNECT_CANCELLED_PREFIX), "{err}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }
}
