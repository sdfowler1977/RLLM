//! In-process gateway to the REA core. The clone is linked into this binary as
//! `rea_native` and serves its full MCP catalog. No external executable is started.
use super::{obj, parse, s, Json, JsonObject, Result};
use super::Json::{Bool, Null, Obj, Str};
use std::path::PathBuf;
use std::sync::Mutex;

fn jget<'a>(v: &'a Json, k: &str) -> &'a Json {
    match v {
        Obj(o) => o.get(k).unwrap_or(&Null),
        _ => &Null,
    }
}
fn text_of(v: &Json, k: &str) -> String {
    jget(v, k).text().unwrap_or("").to_string()
}

fn accept_path(path: &str) -> Result<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return Err("REA core path is empty".into());
    }
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err("REA core path must be absolute".into());
    }
    if !path.is_file() {
        return Err("REA core binary was not found".into());
    }
    Ok(path)
}

/// `hint` is the saved state path, never a model-supplied path.
/// An absolute existing file wins. Otherwise `RLLM_REA_BIN`.
pub fn resolve(hint: &str) -> Result<PathBuf> {
    let hint = hint.trim();
    if !hint.is_empty() {
        if let Ok(path) = accept_path(hint) {
            return Ok(path);
        }
    }
    match std::env::var("RLLM_REA_BIN") {
        Ok(value) => accept_path(value.trim()),
        Err(_) => Err("REA core binary is not configured".into()),
    }
}

/// A proposal does not choose the executable. `rea_binary` on `proposal` is not a launch path.
pub fn validate_proposal(proposal: &Json) -> Result<()> {
    let _ignored_path = text_of(proposal, "rea_binary");
    Ok(())
}

pub fn configured(_hint: &str) -> bool {
    true
}

pub fn operation(v: &Json) -> Result<Json> {
    let hint = text_of(v, "rea_binary");
    let args = if jget(v, "args") != &Null {
        jget(v, "args").clone()
    } else {
        let mut copy = v.clone();
        if let Obj(fields) = &mut copy {
            fields.remove("op");
            fields.remove("rea_binary");
        }
        copy
    };
    Ok(Str(invoke(&hint, &args)?))
}

pub fn invoke(_hint: &str, args: &Json) -> Result<String> {
    if !matches!(args, Obj(_)) {
        return Err("REA arguments must be an object. Use action list, action schema with name, action catalog, or name plus arguments.".into());
    }
    perform(args)
}

fn perform(args: &Json) -> Result<String> {
    let action = text_of(args, "action");
    match action.as_str() {
        "list" => list_tools(),
        "schema" => schema(&text_of(args, "name")),
        "catalog" => cached_catalog(),
        "" => call_named(args),
        other => Err(format!(
            "REA action must be list, schema, catalog, or a named call with name and arguments. Unknown action: {other}"
        )),
    }
}

fn call_named(args: &Json) -> Result<String> {
    let mut name = text_of(args, "name");
    if name.is_empty() {
        name = text_of(args, "tool");
    }
    if name.is_empty() {
        return Err("REA call needs a tool name. action list returns every live name. action schema with name returns one input schema. action catalog returns the raw tools list.".into());
    }
    let arguments = call_arguments(args)?;
    let value = rpc("tools/call", obj(vec![("name", s(&name)), ("arguments", arguments)]))?;
    match rea_failure(&value) {
        Some(message) => Err(message),
        None => Ok(value),
    }
}

fn call_arguments(args: &Json) -> Result<Json> {
    let supplied = jget(args, "arguments");
    if supplied != &Null {
        if let Str(text) = supplied {
            return parse(text).map_err(|error| format!("REA arguments must be one JSON object: {error}"));
        }
        if !matches!(supplied, Obj(_)) {
            return Err("REA arguments must be an object".into());
        }
        return Ok(supplied.clone());
    }
    let Obj(fields) = args else { return Err("REA arguments must be an object".into()); };
    let mut rest = Obj(JsonObject::new());
    for (key, value) in fields {
        if matches!(key.as_str(), "action" | "name" | "tool" | "arguments") {
            continue;
        }
        if let Obj(out) = &mut rest {
            out.insert(key.clone(), value.clone());
        }
    }
    Ok(rest)
}

/// Detect an REA-level failure inside a transport-Ok result. REA reports a failed
/// tool call with the MCP result still Ok at the JSON-RPC layer, carrying either an
/// inner isError:true or an error envelope {"error":{"code","category","message",...}}
/// (often serialized inside content[].text). Returns the failure message when present.
fn rea_failure(value: &str) -> Option<String> {
    let parsed = parse(value).ok()?;
    if let Some(message) = error_envelope(&parsed) {
        return Some(message);
    }
    if jget(&parsed, "isError") == &Bool(true) {
        let text = first_text(&parsed);
        return Some(if text.trim().is_empty() {
            "REA core reported an error.".to_string()
        } else {
            text
        });
    }
    None
}

fn error_envelope(payload: &Json) -> Option<String> {
    if let Some(message) = envelope_message(jget(payload, "error")) {
        return Some(message);
    }
    if let Ok(items) = jget(payload, "content").array() {
        for item in items {
            let text = jget(item, "text").text().unwrap_or("");
            if let Ok(inner) = parse(text) {
                if let Some(message) = envelope_message(jget(&inner, "error")) {
                    return Some(message);
                }
            }
        }
    }
    None
}

fn envelope_message(error: &Json) -> Option<String> {
    if !matches!(error, Obj(_)) {
        return None;
    }
    let message = jget(error, "message").text().unwrap_or("").trim();
    if !message.is_empty() {
        return Some(message.to_string());
    }
    let code = jget(error, "code").text().unwrap_or("");
    let category = jget(error, "category").text().unwrap_or("");
    if code.is_empty() && category.is_empty() {
        return None;
    }
    Some(format!("REA error {}.", if code.is_empty() { category } else { code }))
}

fn first_text(payload: &Json) -> String {
    if let Ok(items) = jget(payload, "content").array() {
        if let Some(item) = items.first() {
            return jget(item, "text").text().unwrap_or("").to_string();
        }
    }
    String::new()
}

fn list_tools() -> Result<String> {
    let raw = cached_catalog()?;
    let parsed = match parse(&raw) {
        Ok(value) => value,
        Err(error) => return Ok(format!("REA catalog parse failed: {error}\nUse action catalog for the raw tools list.")),
    };
    let tools = match jget(&parsed, "tools").array() {
        Ok(tools) => tools,
        Err(_) => return Ok("REA catalog has no tools array. Use action catalog for the raw tools list.".into()),
    };
    let mut lines = Vec::with_capacity(tools.len());
    for tool in tools {
        let name = text_of(tool, "name");
        if name.is_empty() {
            continue;
        }
        let description = text_of(tool, "description").replace(['\n', '\r', '\t'], " ");
        let mut end = description.len().min(160);
        while !description.is_char_boundary(end) {
            end -= 1;
        }
        let short = if end < description.len() { format!("{}...", &description[..end]) } else { description };
        lines.push(format!("{name}\t{short}"));
    }
    Ok(lines.join("\n"))
}

fn schema(name: &str) -> Result<String> {
    if name.is_empty() {
        return Err("REA schema needs a name. action list returns every live name.".into());
    }
    let raw = cached_catalog()?;
    let parsed = match parse(&raw) {
        Ok(value) => value,
        Err(error) => return Ok(format!("REA catalog parse failed: {error}\nUse action catalog for the raw tools list.")),
    };
    let tools = match jget(&parsed, "tools").array() {
        Ok(tools) => tools,
        Err(_) => return Ok("REA catalog has no tools array.".into()),
    };
    for tool in tools {
        if text_of(tool, "name") == name {
            return Ok(obj(vec![
                ("name", s(name)),
                ("description", jget(tool, "description").clone()),
                ("inputSchema", jget(tool, "inputSchema").clone()),
            ]).string());
        }
    }
    Err(format!("REA catalog has no tool named {name}."))
}

fn cached_catalog() -> Result<String> {
    if let Ok(guard) = host().lock() {
        if guard.ready {
            if let Some(hit) = &guard.catalog {
                return Ok(hit.clone());
            }
        }
    }
    rpc("tools/list", obj(vec![]))
}

struct Host {
    root: PathBuf,
    next_id: u64,
    ready: bool,
    catalog: Option<String>,
}

fn host() -> &'static Mutex<Host> {
    static HOST: Mutex<Host> = Mutex::new(Host {
        root: PathBuf::new(),
        next_id: 1,
        ready: false,
        catalog: None,
    });
    &HOST
}

fn data_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("REA_DATA_DIR") {
        let path = PathBuf::from(value);
        if !path.as_os_str().is_empty() {
            return path;
        }
    }
    if let Ok(base) = std::env::var("XDG_DATA_HOME") {
        if !base.trim().is_empty() {
            return PathBuf::from(base).join("rllm").join("rea");
        }
    }
    #[cfg(windows)]
    if let Ok(base) = std::env::var("LOCALAPPDATA") {
        if !base.trim().is_empty() {
            return PathBuf::from(base).join("rllm").join("rea");
        }
    }
    PathBuf::from("analysis-data")
}

fn rpc(method: &str, params: Json) -> Result<String> {
    let mut guard = host().lock().unwrap_or_else(|poison| poison.into_inner());
    let root = data_dir();
    if guard.root != root {
        guard.root = root.clone();
        guard.ready = false;
        guard.catalog = None;
    }
    std::fs::create_dir_all(&guard.root).map_err(|error| format!("REA data directory was not created: {error}"))?;
    if !guard.ready {
        let id = guard.alloc();
        let init = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", super::Json::Num(id.to_string())),
            ("method", s("initialize")),
            ("params", obj(vec![
                ("protocolVersion", s("2025-03-26")),
                ("capabilities", obj(vec![])),
                ("clientInfo", obj(vec![("name", s("rllm")), ("version", s("1"))])),
            ])),
        ]).string();
        let raw = rea_native::exchange(&guard.root, &init);
        let value = take_result(&raw)?;
        if !value.contains("protocolVersion") && !value.contains("serverInfo") {
            return Err(format!("REA core initialize failed: {value}"));
        }
        let _ = rea_native::exchange(&guard.root, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        guard.ready = true;
    }
    let id = guard.alloc();
    let line = obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", super::Json::Num(id.to_string())),
        ("method", s(method)),
        ("params", params),
    ]).string();
    let raw = rea_native::exchange(&guard.root, &line);
    let value = take_result(&raw)?;
    if method == "tools/list" {
        guard.catalog = Some(value.clone());
    }
    Ok(value)
}

impl Host {
    fn alloc(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }
}

fn take_result(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("REA core returned no result".into());
    }
    match classify_line(trimmed)? {
        Some((_, value)) => Ok(value),
        None => Err(format!("REA core returned no result: {trimmed}")),
    }
}

fn classify_line(line: &str) -> Result<Option<(String, String)>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with('{') {
        return Err("REA core sent a non-JSON line".into());
    }
    let Some(id_raw) = raw_member(trimmed, "id") else { return Ok(None); };
    let id = id_raw.trim().trim_matches('"').to_string();
    if id.is_empty() {
        return Ok(None);
    }
    if let Some(error) = raw_member(trimmed, "error") {
        if error != "null" {
            return Err(format!("REA core rejected the call: {error}"));
        }
    }
    let value = raw_member(trimmed, "result").unwrap_or_else(|| trimmed.to_string());
    Ok(Some((id, value)))
}

fn raw_member(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = format!("\"{key}\"");
    let needle = needle.as_bytes();
    let mut i = 0;
    let mut depth = 0i32;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if depth == 1 && i + needle.len() <= bytes.len() && &bytes[i..i + needle.len()] == needle {
                let mut j = i + needle.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
                    let end = end_of_value(bytes, j)?;
                    return Some(line[j..end].to_string());
                }
            }
            i = skip_string(bytes, i)?;
            continue;
        }
        match bytes[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() { return None; }
                i += 2;
            }
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn end_of_value(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() { return None; }
    match bytes[start] {
        b'"' => skip_string(bytes, start),
        b'{' | b'[' => {
            let open = bytes[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut i = start + 1;
            let mut depth = 1i32;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i = skip_string(bytes, i)?;
                    continue;
                }
                if bytes[i] == open { depth += 1; }
                else if bytes[i] == close {
                    depth -= 1;
                    if depth == 0 { return Some(i + 1); }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') { i += 1; }
            if i == start { None } else { Some(i) }
        }
    }
}
