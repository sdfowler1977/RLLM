//! Gateway to REA. The REA core is linked into this binary as `rea_native` and
//! serves its full MCP catalog in-process; no external executable is started.
//! When a REA MCP server is configured (RLLM_REA_MCP_URL or `mcp-offload.json` in
//! the REA data directory), `offload` routes work the local core cannot finish to
//! that server and falls back to the local core whenever the server is absent.
#![allow(unexpected_cfgs)]
use super::{obj, parse, s, Json, JsonObject, Result};
use super::Json::{Null, Obj, Str};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Android staticlib builds that did not link librea_native.rlib compile the
/// stand-in in this module. A local module named `rea_native` resolves before
/// the extern crate, so that build does not pass `--extern rea_native`.
/// Desktop and the unit binary keep the extern crate and do not set this cfg.
#[cfg(rllm_android_rea_stub)]
#[path = "rea_cabi_stub.rs"]
mod rea_native;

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

/// Whether the in-process REA core answers. The core is linked into this binary as
/// `rea_native`; a build that did not link it must not advertise the rea tool and must
/// not report an absent core as ready. The probe runs once and is then cached.
pub fn configured(_hint: &str) -> bool {
    static READY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *READY.get_or_init(|| rpc("tools/list", obj(vec![])).is_ok())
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
        return Ok("REA arguments must be an object. Use action list, action schema with name, action catalog, or name plus arguments.".into());
    }
    perform(args)
}

fn perform(args: &Json) -> Result<String> {
    match text_of(args, "action").as_str() {
        "discover" => discover(args),
        "list" => list_tools(),
        "schema" => schema_with(&text_of(args, "name"), &text_of(args, "execution")),
        "catalog" => cached_catalog(),
        "route" => route(&text_of(args, "path")),
        "offload_status" => Ok(offload::status()),
        "offload_configure" => {
            invalidate_catalog_cache();
            Ok(offload::configure(args, &data_dir()))
        }
        "offload_clear" => {
            invalidate_catalog_cache();
            Ok(offload::clear(&data_dir()))
        }
        _ => call_named(args),
    }
}

/// The route for one subject, read from the subject's own bytes. It names the
/// operations that fit the family the bytes show, marks the ones that need a
/// provider the caller supplies, and lists the traps that family hides. It
/// replaces a scan of the whole catalog with the few operations that matter.
fn route(path: &str) -> Result<String> {
    if path.trim().is_empty() {
        return Ok("A route needs the path of the subject. action route with path returns the family the subject's bytes show, the observations that decided it, the operations that fit that family and the traps that family hides.".into());
    }
    let path = path.trim();
    let subject = crate::rea_route::route(path)?;
    Ok(crate::rea_route::describe(&subject, path))
}

fn call_named(args: &Json) -> Result<String> {
    let mut name = text_of(args, "name");
    if name.is_empty() {
        name = text_of(args, "tool");
    }
    if name.is_empty() {
        return Ok("REA call needs a tool name. action list returns every live name. action schema with name returns one input schema. action catalog returns the raw tools list.".into());
    }
    let mut arguments = call_arguments(args)?;
    // Workshop tools get non-secret UTC-5 routing hints only (no API keys).
    // discover_tools and other catalog paths are left unchanged for RLLM-G1.
    if crate::provider_routing::is_workshop_tool(&name) {
        let preferred = crate::provider::schedule_routing_primary_model();
        let hint = crate::provider_routing::ReaRoutingHint::new(
            preferred,
            crate::provider_routing::DEFAULT_TIMEOUT_MS,
            crate::provider_routing::queen_url(),
        );
        crate::provider_routing::attach_routing_hint(&mut arguments, &hint);
    }
    if let Some(result) = super::rea_owned::run(&name, &arguments) {
        return result.map(|v| obj(vec![("content", Json::Arr(vec![obj(vec![("type",s("text")),("text",s(&v.string()))])])),("isError",Json::Bool(false))]).string());
    }
    let params = obj(vec![("name", s(&name)), ("arguments", arguments)]);
    let result = match offload::route(&name, &text_of(args, "execution"), &data_dir(), params, |params| rpc("tools/call", params)) {
        Ok(result) => result,
        Err(error) => {
            if super::mcp_schema::is_stale_error(&error) {
                invalidate_catalog_cache();
            }
            return Err(error);
        }
    };
    match tool_failure(&result) {
        Some(failed) => {
            if super::mcp_schema::is_stale_error(&failed) {
                invalidate_catalog_cache();
            }
            Err(failed)
        }
        None => Ok(result),
    }
}

fn tool_failure(result: &str) -> Option<String> {
    let parsed = parse(result).ok()?;
    let failed = if jget(&parsed, "isError") == &Json::Bool(true) {
        &parsed
    } else if jget(&parsed, "workflow") != &Null
        && jget(jget(&parsed, "tool_result"), "isError") == &Json::Bool(true) {
        jget(&parsed, "tool_result")
    } else {
        return None;
    };
    let mut message = super::rea_owned::arr(jget(failed, "content")).iter()
        .filter_map(|item| jget(item, "text").text().ok())
        .filter(|text| !text.trim().is_empty())
        .collect::<Vec<_>>().join("\n");
    if message.is_empty() {
        message.push_str("REA tool call reported failure");
    }
    let execution = jget(&parsed, "rllm_execution");
    if execution != &Null {
        message.push_str(&format!("\nExecuted via {}", execution.string()));
    }
    Some(message)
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
        if matches!(key.as_str(), "action" | "name" | "tool" | "arguments" | "execution") {
            continue;
        }
        if let Obj(out) = &mut rest {
            out.insert(key.clone(), value.clone());
        }
    }
    Ok(rest)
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

fn discover_rpc(arguments: Json, execution: &str) -> Result<String> {
    let params = obj(vec![("name", s("discover_tools")), ("arguments", arguments)]);
    let root = data_dir();
    let offload_url = offload::active_url(&root);
    let result = match offload::route("discover_tools", execution, &root, params, |params| rpc("tools/call", params)) {
        Ok(result) => result,
        Err(error) => {
            if super::mcp_schema::is_stale_error(&error) {
                invalidate_catalog_cache();
            }
            return Err(error);
        }
    };
    if let Some(failed) = tool_failure(&result) {
        if super::mcp_schema::is_stale_error(&failed) {
            invalidate_catalog_cache();
        }
        return Err(failed);
    }
    if let Ok(parsed) = parse(&result) {
        let (tools, rev) = super::mcp_schema::extract_discovered_tools(&parsed);
        cache_discovered_tools(&root, &offload_url, &tools, rev.as_deref());
    }
    Ok(result)
}

fn discover(args: &Json) -> Result<String> {
    let arguments = super::mcp_schema::discover_tools_arguments(args);
    let execution = text_of(args, "execution");
    match discover_rpc(arguments.clone(), &execution) {
        Ok(result) => Ok(result),
        Err(error) if super::mcp_schema::is_stale_error(&error) => {
            invalidate_catalog_cache();
            let _ = cached_catalog();
            discover_rpc(arguments, &execution)
        }
        Err(error) => Err(error),
    }
}

fn find_tool_in_catalog(raw: &str, name: &str) -> Option<Json> {
    let parsed = parse(raw).ok()?;
    let tools = jget(&parsed, "tools").array().ok()?;
    for tool in tools {
        if text_of(tool, "name") == name {
            return Some(obj(vec![
                ("name", s(name)),
                ("description", jget(tool, "description").clone()),
                ("inputSchema", jget(tool, "inputSchema").clone()),
            ]));
        }
    }
    None
}

fn schema_with(name: &str, execution: &str) -> Result<String> {
    if name.is_empty() {
        return Ok("REA schema needs a name. action list or action discover returns live names.".into());
    }
    let root = data_dir();
    let offload_url = offload::active_url(&root);
    for attempt in 0..2 {
        let raw = match cached_catalog() {
            Ok(raw) => raw,
            Err(error) if super::mcp_schema::is_stale_error(&error) && attempt == 0 => {
                invalidate_catalog_cache();
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(found) = find_tool_in_catalog(&raw, name) {
            return Ok(found.string());
        }
        if let Some(cached) = lookup_discovered_schema(&root, &offload_url, name) {
            return Ok(cached.string());
        }
        let query_args = obj(vec![
            ("query", s(name)),
            ("include_schema", Json::Bool(true)),
            ("limit", Json::Num("8".into())),
        ]);
        match discover_rpc(query_args, execution) {
            Ok(_) => {
                if let Some(found) = lookup_discovered_schema(&root, &offload_url, name) {
                    return Ok(found.string());
                }
                break;
            }
            Err(error) if super::mcp_schema::is_stale_error(&error) && attempt == 0 => {
                invalidate_catalog_cache();
                continue;
            }
            Err(_) => break,
        }
    }
    Ok(format!("REA catalog has no tool named {name}."))
}

fn cached_catalog() -> Result<String> {
    let root = data_dir();
    let offload_url = offload::active_url(&root);
    let cached = if let Ok(mut guard) = host().lock() {
        sync_host_scope(&mut guard, &root, &offload_url);
        guard.catalog.clone()
    } else { None };
    let raw = match cached {
        Some(raw) => raw,
        None => {
            let mut fetched = None;
            for attempt in 0..2 {
                match offload::list_tools(&root, || rpc("tools/list", obj(vec![]))) {
                    Ok(raw) => {
                        fetched = Some(raw);
                        break;
                    }
                    Err(error) if super::mcp_schema::is_stale_error(&error) && attempt == 0 => {
                        invalidate_catalog_cache();
                        continue;
                    }
                    Err(error) => match catalog_without_core(&error) {
                        Some(raw) => return Ok(raw),
                        None => return Err(error),
                    },
                }
            }
            let raw = fetched.ok_or_else(|| "REA catalog could not be fetched".to_string())?;
            if let Ok(parsed) = parse(&raw) {
                let rev = super::mcp_schema::catalog_revision(&parsed);
                if let Ok(mut guard) = host().lock() {
                    sync_host_scope(&mut guard, &root, &offload_url);
                    observe_catalog_revision(&mut guard, rev.as_deref());
                    guard.catalog = Some(raw.clone());
                }
            }
            raw
        }
    };
    let mut value = parse(&raw)?;
    let mut shadowed: Vec<Json> = Vec::new();
    if let Obj(fields) = &mut value {
        if let Some(Json::Arr(tools)) = fields.get_mut("tools") {
            // A built-in tool that replaces a same-named core tool is a silent override
            // unless the caller is told which core names stopped answering.
            let present: Vec<String> = tools.iter().map(|tool| text_of(tool, "name")).collect();
            tools.retain(|tool| !super::rea_owned::TOOLS.iter().any(|(name,_)|text_of(tool,"name")==*name));
            for (name, _) in super::rea_owned::TOOLS.iter() {
                if present.iter().any(|candidate| candidate == name) { shadowed.push(s(name)); }
            }
            tools.extend(super::rea_owned::definitions());
        }
        if !shadowed.is_empty() {
            fields.insert("rllm_shadowed_core_tools".into(), Json::Arr(shadowed));
        }
    }
    Ok(value.string())
}

struct Host {
    root: PathBuf,
    offload_url: String,
    next_id: u64,
    ready: bool,
    catalog: Option<String>,
    catalog_revision: Option<String>,
    discovered_schemas: Option<HashMap<String, Json>>,
}

fn host() -> &'static Mutex<Host> {
    static HOST: Mutex<Host> = Mutex::new(Host {
        root: PathBuf::new(),
        offload_url: String::new(),
        next_id: 1,
        ready: false,
        catalog: None,
        catalog_revision: None,
        discovered_schemas: None,
    });
    &HOST
}

fn invalidate_catalog_cache() {
    if let Ok(mut guard) = host().lock() {
        guard.catalog = None;
        guard.catalog_revision = None;
        guard.discovered_schemas = None;
    }
}

fn sync_host_scope(guard: &mut Host, root: &Path, offload_url: &str) {
    if guard.root != root {
        guard.root = root.to_path_buf();
        guard.offload_url = offload_url.to_string();
        guard.ready = false;
        guard.catalog = None;
        guard.catalog_revision = None;
        guard.discovered_schemas = None;
    } else if guard.offload_url != offload_url {
        guard.offload_url = offload_url.to_string();
        guard.catalog = None;
        guard.catalog_revision = None;
        guard.discovered_schemas = None;
    }
}

fn observe_catalog_revision(guard: &mut Host, rev: Option<&str>) {
    let Some(new_rev) = rev else { return; };
    if let Some(old_rev) = guard.catalog_revision.as_deref() {
        if old_rev != new_rev {
            guard.catalog = None;
            guard.discovered_schemas = None;
        }
    }
    guard.catalog_revision = Some(new_rev.to_string());
}

fn cache_discovered_tools(root: &Path, offload_url: &str, tools: &[Json], rev: Option<&str>) {
    if tools.is_empty() && rev.is_none() {
        return;
    }
    if let Ok(mut guard) = host().lock() {
        sync_host_scope(&mut guard, root, offload_url);
        observe_catalog_revision(&mut guard, rev);
        let map = guard.discovered_schemas.get_or_insert_with(HashMap::new);
        for tool in tools {
            let name = text_of(tool, "name");
            if !name.is_empty() {
                map.insert(name, tool.clone());
            }
        }
    }
}

fn lookup_discovered_schema(root: &Path, offload_url: &str, name: &str) -> Option<Json> {
    let guard = host().lock().ok()?;
    if guard.root != root || guard.offload_url != offload_url {
        return None;
    }
    guard.discovered_schemas.as_ref()?.get(name).cloned()
}

fn data_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("REA_DATA_DIR") {
        let path = PathBuf::from(value);
        if acceptable_data_dir(&path) {
            return path;
        }
    }
    match super::data_root::rea_dir() {
        Ok(path) if acceptable_data_dir(&path) => path,
        _ => PathBuf::new(),
    }
}

#[cfg(test)]
pub(crate) fn data_dir_for_test() -> PathBuf {
    data_dir()
}

/// REA state must live under an absolute directory. Relative fallbacks such as
/// "analysis-data" are refused on every platform.
fn acceptable_data_dir(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let raw = path.to_string_lossy();
    if raw == "analysis-data" || raw == "." || raw.starts_with("./") {
        return false;
    }
    path.is_absolute()
}

fn prepare_data_dir(dir: &Path) -> Result<()> {
    if !acceptable_data_dir(dir) {
        return Err("REA data directory is not set to an absolute app-private path".into());
    }
    std::fs::create_dir_all(dir).map_err(|error| format!("REA data directory was not created: {error}"))?;
    restrict_private(dir);
    Ok(())
}

/// Owner-only on Android. Other platforms keep the process umask.
fn restrict_private(path: &Path) {
    #[cfg(target_os = "android")]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    let _ = path;
}

/// On Android the stand-in core is not a catalogue. Built-in tools still answer,
/// so list, schema, and catalog report those tools instead of inventing core ones.
fn catalog_without_core(error: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    if error.contains("not linked") {
        return Some(obj(vec![("tools", Json::Arr(super::rea_owned::definitions()))]).string());
    }
    let _ = error;
    None
}

fn rpc(method: &str, params: Json) -> Result<String> {
    let mut guard = host().lock().unwrap_or_else(|poison| poison.into_inner());
    let root = data_dir();
    let offload_url = offload::active_url(&root);
    sync_host_scope(&mut guard, &root, &offload_url);
    prepare_data_dir(&guard.root)?;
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
    let (value, list_changed) = match take_result_with_notice(&raw) {
        Ok(pair) => pair,
        Err(error) => {
            if super::mcp_schema::is_stale_error(&error) {
                guard.catalog = None;
                guard.catalog_revision = None;
                guard.discovered_schemas = None;
            }
            return Err(error);
        }
    };
    if list_changed {
        guard.catalog = None;
        guard.catalog_revision = None;
        guard.discovered_schemas = None;
    }
    if method == "tools/list" {
        if let Ok(parsed) = parse(&value) {
            let rev = super::mcp_schema::catalog_revision(&parsed);
            observe_catalog_revision(&mut guard, rev.as_deref());
        }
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

fn is_tools_list_changed_notification(line: &str) -> bool {
    line.contains("notifications/tools/list_changed")
}

fn take_result_with_notice(raw: &str) -> Result<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("REA core returned no result".into());
    }
    if trimmed.contains('\n') {
        let mut last = None;
        let mut list_changed = false;
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if is_tools_list_changed_notification(line) {
                list_changed = true;
            }
            if let Some((_, value)) = classify_line(line)? {
                last = Some(value);
            }
        }
        if let Some(value) = last {
            return Ok((value, list_changed));
        }
        return Err(format!("REA core returned no result: {trimmed}"));
    }
    let list_changed = is_tools_list_changed_notification(trimmed);
    match classify_line(trimmed)? {
        Some((_, value)) => Ok((value, list_changed)),
        None => Err(format!("REA core returned no result: {trimmed}")),
    }
}

fn take_result(raw: &str) -> Result<String> {
    let (value, list_changed) = take_result_with_notice(raw)?;
    if list_changed {
        invalidate_catalog_cache();
    }
    Ok(value)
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

/// REA MCP offload. The in-process core always runs first unless the caller asks
/// for `execution: "remote"` or the tool belongs to the remote-preferred set; a
/// configured server takes over only when it answers its handshake. Any server
/// absence, timeout, or transport error falls back to the local core.
/// The in-process TLS client for HTTPS offload on hosts that do not use the operating
/// system's stack. Windows offload goes through WinHTTP, so it is not built there.
#[cfg(not(windows))]
#[path = "tls_client.rs"]
mod tls_client;

mod offload {
    use super::{jget, obj, parse, s, take_result, text_of, Json, Result};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const CONFIG_FILE: &str = "mcp-offload.json";
    const PROTOCOL: &str = "2025-06-18";
    const PROBE_TTL: Duration = Duration::from_secs(60);
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
    const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
    const DEFAULT_CALL_TIMEOUT_S: u64 = 900;
    const MAX_RESPONSE: usize = 256 << 20;
    /// Tools that launch or drive heavy host infrastructure go to the server first.
    const REMOTE_PREFERRED: &[&str] = &[
        "start_build_computer", "act_on_build_computer", "close_build_computer",
        "start_build_capture", "stop_build_capture",
    ];
    /// Local outcomes that mean "this device cannot do it", not "the input is wrong".
    const HANDOFF_MARKERS: &[&str] = &[
        "capability_unavailable", "unsupported_provider", "provider_timeout",
        "resource_exhausted", "address_space", "budget_exceeded", "not available on this platform",
    ];

    #[derive(Clone, PartialEq)]
    enum Prefer { Auto, Local, Remote }

    #[derive(Clone)]
    struct Remote {
        source: &'static str,
        url: String,
        host: String,
        port: u16,
        path: String,
        https: bool,
        token: String,
        timeout: Duration,
        prefer: Prefer,
    }

    struct Session {
        url: String,
        id: Option<String>,
        checked: Option<Instant>,
        available: bool,
        server: String,
        last_error: String,
        next_id: u64,
    }

    fn session() -> &'static Mutex<Session> {
        static SESSION: Mutex<Session> = Mutex::new(Session {
            url: String::new(), id: None, checked: None, available: false,
            server: String::new(), last_error: String::new(), next_id: 1,
        });
        &SESSION
    }

    fn prefer_of(text: &str) -> Prefer {
        match text.trim().to_ascii_lowercase().as_str() {
            "local" => Prefer::Local,
            "remote" => Prefer::Remote,
            _ => Prefer::Auto,
        }
    }

    fn split_url(url: &str) -> std::result::Result<(String, u16, String, bool), String> {
        let url = url.trim();
        let (rest, https) = if let Some(rest) = url.strip_prefix("http://") {
            (rest, false)
        } else if let Some(rest) = url.strip_prefix("https://") {
            (rest, true)
        } else {
            return Err("REA MCP url must start with http:// or https://".into());
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], rest[index..].to_string()),
            None => (rest, "/mcp".to_string()),
        };
        if authority.is_empty() || authority.contains('@') || authority.chars().any(|ch| matches!(ch, '?' | '#' | '\\' | ' ')) || authority.chars().any(char::is_control) {
            return Err("REA MCP url needs host[:port] without credentials".into());
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let close = bracketed.find(']').ok_or("REA MCP url has an unclosed IPv6 bracket")?;
            let host = bracketed[..close].to_string();
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("REA MCP url has an invalid IPv6 host".into());
            }
            let tail = &bracketed[close + 1..];
            let port = match tail {
                "" => if https { 443 } else { 80 },
                value if value.starts_with(':') => value[1..].parse().map_err(|_| "REA MCP url port is invalid")?,
                _ => return Err("REA MCP url has invalid text after its IPv6 host".into()),
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), port.parse().map_err(|_| "REA MCP url port is invalid")?),
                None => (authority.to_string(), if https { 443 } else { 80 }),
            }
        };
        if host.is_empty() || port == 0 || path.len() > 16_384 || path.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == '#') {
            return Err("REA MCP url must have a host, a nonzero port, and a path without whitespace, fragments, or control characters".into());
        }
        Ok((host, port, if path.is_empty() { "/mcp".into() } else { path }, https))
    }

    fn build(source: &'static str, url: &str, token: &str, prefer: &str, timeout_s: u64) -> Option<Remote> {
        if token.len() > 16_384 || token.chars().any(char::is_control) { return None; }
        let (host, port, path, https) = split_url(url).ok()?;
        Some(Remote {
            source, url: url.trim().to_string(), host, port, path, https,
            token: token.trim().to_string(),
            timeout: Duration::from_secs(if timeout_s == 0 { DEFAULT_CALL_TIMEOUT_S } else { timeout_s }),
            prefer: prefer_of(prefer),
        })
    }

    fn file_config(dir: &Path) -> Option<(String, String, String, u64)> {
        let raw = std::fs::read_to_string(dir.join(CONFIG_FILE)).ok()?;
        let value = parse(&raw).ok()?;
        let url = text_of(&value, "url");
        if url.trim().is_empty() { return None; }
        let timeout = match jget(&value, "timeout_s") { Json::Num(n) => n.parse().unwrap_or(0), _ => 0 };
        Some((url, text_of(&value, "token"), text_of(&value, "prefer"), timeout))
    }

    /// Environment wins over the saved file so a desktop launcher can override it.
    fn config(dir: &Path) -> Option<Remote> {
        if let Ok(url) = std::env::var("RLLM_REA_MCP_URL") {
            if !url.trim().is_empty() {
                let token = std::env::var("RLLM_REA_MCP_TOKEN").unwrap_or_default();
                let prefer = std::env::var("RLLM_REA_MCP_PREFER").unwrap_or_default();
                let timeout = std::env::var("RLLM_REA_MCP_TIMEOUT_S").ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
                return build("environment", &url, &token, &prefer, timeout);
            }
        }
        let (url, token, prefer, timeout) = file_config(dir)?;
        build("mcp-offload.json", &url, &token, &prefer, timeout)
    }

    struct Reply { status: u16, session: Option<String>, content_type: String, body: Vec<u8> }

    fn connect(remote: &Remote) -> std::result::Result<TcpStream, String> {
        let addrs: Vec<SocketAddr> = (remote.host.as_str(), remote.port).to_socket_addrs()
            .map_err(|error| format!("REA MCP host {} did not resolve: {error}", remote.host))?.collect();
        let mut last = String::from("no address");
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error.to_string(),
            }
        }
        Err(format!("REA MCP server {} is unreachable: {last}", remote.url))
    }

    fn post(remote: &Remote, body: &str, sid: Option<&str>, timeout: Duration) -> std::result::Result<Reply, String> {
        if remote.https {
            #[cfg(windows)]
            { return post_winhttps(remote, body, sid, timeout); }
            #[cfg(not(windows))]
            { return post_tls(remote, body, sid, timeout); }
        }
        // A bearer token over plaintext http travels in the clear. Refuse rather than send
        // a credential the transport does not protect.
        if !remote.token.is_empty() {
            return Err("A REA MCP bearer token cannot be sent over plaintext http; configure an https:// URL".into());
        }
        let mut stream = connect(remote)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let host = if remote.host.contains(':') { format!("[{}]:{}", remote.host, remote.port) } else { format!("{}:{}", remote.host, remote.port) };
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: {PROTOCOL}\r\nConnection: close\r\nContent-Length: {}\r\n",
            remote.path, body.len()
        );
        if !remote.token.is_empty() { head.push_str(&format!("Authorization: Bearer {}\r\n", remote.token)); }
        if let Some(sid) = sid { head.push_str(&format!("Mcp-Session-Id: {sid}\r\n")); }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body.as_bytes())).and_then(|_| stream.flush())
            .map_err(|error| format!("REA MCP request was not sent: {error}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_RESPONSE { return Err("REA MCP response exceeded 256 MiB".into()); }
                    if let Some(done) = complete(&raw) { raw.truncate(done); break; }
                }
                Err(error) => return Err(format!("REA MCP response failed: {error}")),
            }
        }
        decode(&raw)
    }

    /// Every host that is not Windows uses the in-process TLS client, so HTTPS offload
    /// works on every platform instead of only where a native TLS stack is linked.
    /// Windows keeps the operating system's stack, so this is unused there.
    #[cfg(not(windows))]
    fn post_tls(remote: &Remote, body: &str, sid: Option<&str>, timeout: Duration) -> std::result::Result<Reply, String> {
        let stream = connect(remote)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut tls = super::tls_client::Client::open(stream, &remote.host)
            .map_err(|error| format!("REA MCP TLS handshake failed: {error}"))?;
        let host = if remote.host.contains(':') { format!("[{}]:{}", remote.host, remote.port) } else { format!("{}:{}", remote.host, remote.port) };
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: {PROTOCOL}\r\nConnection: close\r\nContent-Length: {}\r\n",
            remote.path, body.len()
        );
        if !remote.token.is_empty() { head.push_str(&format!("Authorization: Bearer {}\r\n", remote.token)); }
        if let Some(sid) = sid { head.push_str(&format!("Mcp-Session-Id: {sid}\r\n")); }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).and_then(|_| tls.write_all(body.as_bytes())).and_then(|_| tls.flush())
            .map_err(|error| format!("REA MCP request was not sent: {error}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_RESPONSE { return Err("REA MCP response exceeded 256 MiB".into()); }
                    if let Some(done) = complete(&raw) { raw.truncate(done); break; }
                }
                Err(error) => return Err(format!("REA MCP response failed: {error}")),
            }
        }
        decode(&raw)
    }

    /// Windows uses the operating system's certificate-validated TLS stack.
    /// The handles and request buffers are local to this call; no TLS crate or
    /// external executable is needed by the desktop build.
    #[cfg(windows)]
    fn post_winhttps(remote: &Remote, body: &str, sid: Option<&str>, timeout: Duration) -> std::result::Result<Reply, String> {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        use std::ffi::OsStr;
        type H = *mut std::ffi::c_void;
        type D = u32;
        #[link(name = "winhttp")]
        extern "system" {
            fn WinHttpOpen(agent: *const u16, access: D, proxy: *const u16, bypass: *const u16, flags: D) -> H;
            fn WinHttpConnect(session: H, server: *const u16, port: u16, reserved: D) -> H;
            fn WinHttpOpenRequest(connect: H, verb: *const u16, path: *const u16, version: *const u16, referrer: *const u16, accept: *const *const u16, flags: D) -> H;
            fn WinHttpSetTimeouts(handle: H, resolve: i32, connect: i32, send: i32, receive: i32) -> i32;
            fn WinHttpSendRequest(request: H, headers: *const u16, header_len: D, optional: *mut std::ffi::c_void, optional_len: D, total_len: D, context: usize) -> i32;
            fn WinHttpReceiveResponse(request: H, reserved: *mut std::ffi::c_void) -> i32;
            fn WinHttpQueryHeaders(request: H, info: D, name: *const u16, buffer: *mut std::ffi::c_void, size: *mut D, index: *mut D) -> i32;
            fn WinHttpQueryDataAvailable(request: H, available: *mut D) -> i32;
            fn WinHttpReadData(request: H, buffer: *mut std::ffi::c_void, size: D, read: *mut D) -> i32;
            fn WinHttpCloseHandle(handle: H) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" { fn GetLastError() -> D; }
        fn wide(value: &OsStr) -> Vec<u16> { value.encode_wide().chain(Some(0)).collect() }
        fn text(value: &str) -> Vec<u16> { wide(OsStr::new(value)) }
        struct Handles(Vec<H>);
        impl Drop for Handles {
            fn drop(&mut self) { unsafe { for h in self.0.drain(..).rev() { if !h.is_null() { WinHttpCloseHandle(h); } } } }
        }
        fn fail(stage: &str) -> String { format!("WinHTTP {stage} failed (Windows error {})", unsafe { GetLastError() }) }
        let agent = text("RLLM REA MCP/1");
        let host = text(&remote.host);
        let path = text(&remote.path);
        let verb = text("POST");
        let version = text("HTTP/1.1");
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let mut handles = Handles(Vec::new());
        unsafe {
            let session = WinHttpOpen(agent.as_ptr(), 0, null(), null(), 0);
            if session.is_null() { return Err(fail("session open")); }
            handles.0.push(session);
            let _ = WinHttpSetTimeouts(session, 3000, 3000, timeout_ms, timeout_ms);
            let connection = WinHttpConnect(session, host.as_ptr(), remote.port, 0);
            if connection.is_null() { return Err(fail("connection")); }
            handles.0.push(connection);
            let request = WinHttpOpenRequest(connection, verb.as_ptr(), path.as_ptr(), version.as_ptr(), null(), null(), 0x0080_0000);
            if request.is_null() { return Err(fail("secure request")); }
            handles.0.push(request);
            let host_header = if remote.host.contains(':') { format!("[{}]:{}", remote.host, remote.port) } else { format!("{}:{}", remote.host, remote.port) };
            let mut headers = format!("Host: {host_header}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: {PROTOCOL}\r\nConnection: close\r\n");
            if !remote.token.is_empty() { headers.push_str(&format!("Authorization: Bearer {}\r\n", remote.token)); }
            if let Some(sid) = sid { headers.push_str(&format!("Mcp-Session-Id: {sid}\r\n")); }
            let headers_w = text(&headers);
            let payload = body.as_bytes();
            if payload.len() > D::MAX as usize { return Err("REA MCP request exceeds WinHTTP's request-size limit".into()); }
            if WinHttpSendRequest(request, headers_w.as_ptr(), (headers_w.len() - 1) as D, payload.as_ptr() as *mut _, payload.len() as D, payload.len() as D, 0) == 0 {
                return Err(fail("send request"));
            }
            if WinHttpReceiveResponse(request, null_mut()) == 0 { return Err(fail("receive response")); }
            let mut status: D = 0;
            let mut status_size = std::mem::size_of::<D>() as D;
            if WinHttpQueryHeaders(request, 19 | 0x2000_0000, null(), &mut status as *mut _ as *mut _, &mut status_size, null_mut()) == 0 {
                return Err(fail("query status"));
            }
            let mut header_size = 0;
            let _ = WinHttpQueryHeaders(request, 22, null(), null_mut(), &mut header_size, null_mut());
            let mut header_buf = vec![0u16; (header_size as usize / 2).saturating_add(2)];
            let mut header_bytes = (header_buf.len() * 2) as D;
            let headers_text = if WinHttpQueryHeaders(request, 22, null(), header_buf.as_mut_ptr() as *mut _, &mut header_bytes, null_mut()) != 0 {
                String::from_utf16_lossy(&header_buf[..(header_bytes as usize / 2).min(header_buf.len())]).replace('\0', "")
            } else { String::new() };
            let mut raw = format!("HTTP/1.1 {} WinHTTP\r\n{}\r\n", status, headers_text).into_bytes();
            loop {
                let mut available = 0;
                if WinHttpQueryDataAvailable(request, &mut available) == 0 { return Err(fail("query response body")); }
                if available == 0 { break; }
                if raw.len().saturating_add(available as usize) > MAX_RESPONSE { return Err("REA MCP response exceeded 256 MiB".into()); }
                let offset = raw.len();
                raw.resize(offset + available as usize, 0);
                let mut got = 0;
                if WinHttpReadData(request, raw[offset..].as_mut_ptr() as *mut _, available, &mut got) == 0 { return Err(fail("read response body")); }
                raw.truncate(offset + got as usize);
            }
            decode(&raw)
        }
    }

    fn header_end(raw: &[u8]) -> Option<usize> {
        raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
    }

    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    /// Byte length of a complete response when framing says it is complete.
    fn complete(raw: &[u8]) -> Option<usize> {
        let end = header_end(raw)?;
        let head = String::from_utf8_lossy(&raw[..end]);
        if let Some(len) = header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
            return (raw.len() >= end + len).then_some(end + len);
        }
        if header(&head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
            return dechunk(&raw[end..]).ok().flatten().map(|(_, used)| end + used);
        }
        None
    }

    fn dechunk(mut data: &[u8]) -> std::result::Result<Option<(Vec<u8>, usize)>, String> {
        let total = data.len();
        let mut out = Vec::new();
        loop {
            let Some(line) = data.windows(2).position(|w| w == b"\r\n") else { return Ok(None); };
            let size_text = String::from_utf8_lossy(&data[..line]);
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "REA MCP sent a malformed chunk size".to_string())?;
            data = &data[line + 2..];
            if size == 0 {
                let Some(trailer) = data.windows(2).position(|w| w == b"\r\n") else { return Ok(None); };
                let used = total - data.len() + trailer + 2;
                return Ok(Some((out, used)));
            }
            if data.len() < size + 2 { return Ok(None); }
            out.extend_from_slice(&data[..size]);
            data = &data[size + 2..];
        }
    }

    fn decode(raw: &[u8]) -> std::result::Result<Reply, String> {
        let end = header_end(raw).ok_or("REA MCP response had no complete header")?;
        let head = String::from_utf8_lossy(&raw[..end]).to_string();
        let status = head.split_whitespace().nth(1).and_then(|code| code.parse().ok()).ok_or("REA MCP response had no status")?;
        let chunked = header(&head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let body = if chunked {
            dechunk(&raw[end..])?.map(|(body, _)| body).ok_or("REA MCP chunked response was truncated")?
        } else {
            raw[end..].to_vec()
        };
        Ok(Reply {
            status,
            session: header(&head, "mcp-session-id").map(str::to_string),
            content_type: header(&head, "content-type").unwrap_or("").to_ascii_lowercase(),
            body,
        })
    }

    /// The JSON-RPC message carried by a JSON or SSE body.
    fn message(reply: &Reply) -> std::result::Result<String, String> {
        let text = String::from_utf8_lossy(&reply.body).to_string();
        if reply.status == 401 || reply.status == 403 {
            return Err(format!("REA MCP server refused the bearer token (HTTP {})", reply.status));
        }
        if !(200..300).contains(&reply.status) {
            return Err(format!("REA MCP server answered HTTP {}: {}", reply.status, text.chars().take(400).collect::<String>()));
        }
        if reply.content_type.contains("text/event-stream") {
            let mut last = None;
            let mut list_changed = false;
            for event in text.split("\n\n") {
                let data: Vec<&str> = event.lines().filter_map(|line| line.strip_prefix("data:")).map(str::trim_start).collect();
                if !data.is_empty() {
                    let joined = data.join("\n");
                    if super::is_tools_list_changed_notification(&joined) {
                        list_changed = true;
                    }
                    if joined.contains("\"result\"") || joined.contains("\"error\"") { last = Some(joined); }
                }
            }
            if list_changed {
                super::invalidate_catalog_cache();
            }
            return last.ok_or_else(|| "REA MCP event stream carried no response".into());
        }
        if super::is_tools_list_changed_notification(&text) {
            super::invalidate_catalog_cache();
        }
        Ok(text)
    }

    fn envelope(id: u64, method: &str, params: Json) -> String {
        obj(vec![("jsonrpc", s("2.0")), ("id", Json::Num(id.to_string())), ("method", s(method)), ("params", params)]).string()
    }

    fn handshake(remote: &Remote, state: &mut Session) -> std::result::Result<(), String> {
        let id = state.next_id;
        state.next_id += 1;
        let init = envelope(id, "initialize", obj(vec![
            ("protocolVersion", s(PROTOCOL)),
            ("capabilities", obj(vec![])),
            ("clientInfo", obj(vec![("name", s("rllm-rea-offload")), ("version", s("1"))])),
        ]));
        let reply = post(remote, &init, None, PROBE_TIMEOUT)?;
        let sid = reply.session.clone();
        let value = take_result(&message(&reply)?).map_err(|error| error.to_string())?;
        if !value.contains("serverInfo") && !value.contains("protocolVersion") {
            return Err(format!("REA MCP initialize returned no server info: {}", value.chars().take(300).collect::<String>()));
        }
        let server = parse(&value).ok().map(|v| text_of(jget(&v, "serverInfo"), "name")).unwrap_or_default();
        let _ = post(remote, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, sid.as_deref(), PROBE_TIMEOUT);
        state.id = sid;
        state.server = server;
        Ok(())
    }

    /// Cached availability: a handshake at most once per minute per endpoint.
    fn available(remote: &Remote) -> bool {
        let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
        if state.url != remote.url {
            *state = Session { url: remote.url.clone(), id: None, checked: None, available: false, server: String::new(), last_error: String::new(), next_id: state.next_id };
        }
        if let Some(at) = state.checked {
            if at.elapsed() < PROBE_TTL { return state.available; }
        }
        let outcome = handshake(remote, &mut state);
        state.checked = Some(Instant::now());
        state.available = outcome.is_ok();
        state.last_error = outcome.err().unwrap_or_default();
        state.available
    }

    fn mark_down(error: &str) {
        let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
        state.available = false;
        state.id = None;
        state.checked = Some(Instant::now());
        state.last_error = error.to_string();
    }

    fn call(remote: &Remote, method: &str, params: &Json) -> std::result::Result<String, String> {
        if !available(remote) {
            let state = session().lock().unwrap_or_else(|poison| poison.into_inner());
            return Err(state.last_error.clone());
        }
        for attempt in 0..2 {
            let (sid, id) = {
                let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
                let id = state.next_id;
                state.next_id += 1;
                (state.id.clone(), id)
            };
            let reply = match post(remote, &envelope(id, method, params.clone()), sid.as_deref(), remote.timeout) {
                Ok(reply) => reply,
                Err(error) => { mark_down(&error); return Err(error); }
            };
            if reply.status == 404 && sid.is_some() && attempt == 0 {
                let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
                if let Err(error) = handshake(remote, &mut state) { drop(state); mark_down(&error); return Err(error); }
                continue;
            }
            let text = match message(&reply) { Ok(text) => text, Err(error) => { mark_down(&error); return Err(error); } };
            return take_result(&text).map_err(|error| error.to_string());
        }
        Err("REA MCP session could not be re-established".into())
    }

    fn needs_handoff(result: &str) -> bool {
        result.contains("\"isError\":true") && HANDOFF_MARKERS.iter().any(|marker| result.contains(marker))
    }

    /// The stand-in core reports that it is not linked. That is a missing
    /// capability, so a configured server can take the call.
    fn core_not_linked(error: &str) -> bool {
        error.contains("not linked")
    }

    /// Adds `rllm_execution` to an object result so the model sees where it ran.
    fn tag(result: String, path: &str, remote: Option<&Remote>, note: &str) -> String {
        let mut meta = vec![("path", s(path))];
        if let Some(remote) = remote { meta.push(("server", s(&remote.url))); meta.push(("config", s(remote.source))); }
        if !note.is_empty() { meta.push(("note", s(note))); }
        let meta = obj(meta).string();
        let trimmed = result.trim_start();
        match trimmed.strip_prefix('{') {
            Some(rest) if rest.trim_start().starts_with('}') => format!("{{\"rllm_execution\":{meta}{rest}"),
            Some(rest) => format!("{{\"rllm_execution\":{meta},{rest}"),
            None => result,
        }
    }

    pub(super) fn active_url(dir: &Path) -> String {
        config(dir).map(|remote| remote.url).unwrap_or_default()
    }

    pub(super) fn list_tools(dir: &Path, local: impl Fn() -> Result<String>) -> Result<String> {
        let Some(remote) = config(dir) else {
            return local();
        };
        if remote.prefer == Prefer::Remote {
            return match call(&remote, "tools/list", &obj(vec![])) {
                Ok(result) => Ok(result),
                Err(error) => {
                    if super::super::mcp_schema::is_stale_error(&error) {
                        return Err(error);
                    }
                    local()
                }
            };
        }
        match local() {
            Ok(result) => Ok(result),
            Err(error) if core_not_linked(&error) => call(&remote, "tools/list", &obj(vec![])).map_err(|_| error),
            Err(error) => Err(error),
        }
    }

    pub(super) fn route(name: &str, execution: &str, dir: &Path, params: Json, local: impl Fn(Json) -> Result<String>) -> Result<String> {
        let Some(remote) = config(dir) else {
            return local(params);
        };
        if execution.trim().eq_ignore_ascii_case("workflow") {
            let prompt_name = match &params { Json::Obj(map) => map.get("workflow").and_then(|v| v.text().ok()).unwrap_or(name), _ => name };
            let prompt_args = obj(vec![("name", s(prompt_name)), ("arguments", params.clone())]);
            let prompt = call(&remote, "prompts/get", &prompt_args);
            let result = call(&remote, "tools/call", &params);
            return match (prompt, result) {
                (Ok(prompt), Ok(result)) => Ok(tag(format!("{{\"workflow\":{},\"tool_result\":{}}}", prompt, result), "remote-workflow", Some(&remote), "REA MCP prompts/get followed by tools/call")),
                (Err(error), _) | (_, Err(error)) => local(params).map(|r| tag(r, "local", Some(&remote), &format!("REA workflow route unavailable: {error}"))),
            };
        }        let requested = if execution.trim().is_empty() { remote.prefer.clone() } else { prefer_of(execution) };
        if requested == Prefer::Local {
            return local(params).map(|r| tag(r, "local", None, "local execution requested"));
        }
        let remote_first = requested == Prefer::Remote || REMOTE_PREFERRED.contains(&name);
        if remote_first {
            return match call(&remote, "tools/call", &params) {
                Ok(result) => Ok(tag(result, "remote", Some(&remote), "")),
                Err(error) => local(params).map(|r| tag(r, "local", Some(&remote), &format!("REA MCP server unavailable, ran on this device: {error}"))),
            };
        }
        let result = match local(params.clone()) {
            Ok(result) => result,
            Err(error) if core_not_linked(&error) => {
                return match call(&remote, "tools/call", &params) {
                    Ok(remote_result) if !needs_handoff(&remote_result) => Ok(tag(remote_result, "remote", Some(&remote), "this device has no in-process REA core; offloaded to the REA MCP server")),
                    Ok(_) => Err(error),
                    Err(_) => Err(error),
                };
            }
            Err(error) => return Err(error),
        };
        if !needs_handoff(&result) {
            return Ok(result);
        }
        match call(&remote, "tools/call", &params) {
            Ok(remote_result) if !needs_handoff(&remote_result) => Ok(tag(remote_result, "remote", Some(&remote), "this device lacked the capability; offloaded to the REA MCP server")),
            Ok(_) => Ok(tag(result, "local", Some(&remote), "the REA MCP server also lacked the capability")),
            Err(error) => Ok(tag(result, "local", Some(&remote), &format!("REA MCP server unavailable: {error}"))),
        }
    }

    pub(super) fn status() -> String {
        let dir = super::data_dir();
        let Some(remote) = config(&dir) else {
            let invalid = file_config(&dir).map(|(url, ..)| url).or_else(|| std::env::var("RLLM_REA_MCP_URL").ok().filter(|u| !u.trim().is_empty()));
            let mut fields = vec![
                ("configured", Json::Bool(false)),
                ("mode", s("standalone")),
                ("detail", s("No REA MCP server is configured; every REA tool runs in-process on this device. Use action offload_configure with url (http://host:port/mcp) and token to add one.")),
            ];
            if let Some(url) = invalid { fields.push(("invalid_url", s(&url))); fields.push(("url_error", s(&split_url(&url).err().unwrap_or_default()))); }
            return obj(fields).string();
        };
        {
            let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
            state.checked = None;
        }
        let up = available(&remote);
        let state = session().lock().unwrap_or_else(|poison| poison.into_inner());
        obj(vec![
            ("configured", Json::Bool(true)),
            ("config", s(remote.source)),
            ("url", s(&remote.url)),
            ("token_set", Json::Bool(!remote.token.is_empty())),
            ("prefer", s(match remote.prefer { Prefer::Auto => "auto", Prefer::Local => "local", Prefer::Remote => "remote" })),
            ("available", Json::Bool(up)),
            ("server", s(&state.server)),
            ("session", Json::Bool(state.id.is_some())),
            ("mode", s(if up { "offload" } else { "standalone-fallback" })),
            ("error", s(&state.last_error)),
        ]).string()
    }

    pub(super) fn configure(args: &Json, dir: &Path) -> String {
        let url = text_of(args, "url");
        if let Err(error) = split_url(&url) { return format!("REA offload was not configured: {error}"); }
        let mut token = text_of(args, "token");
        if token.is_empty() {
            token = file_config(dir).map(|(_, token, ..)| token).unwrap_or_default();
        }
        if !token.is_empty() && url.trim().to_ascii_lowercase().starts_with("http://") {
            return "REA offload was not configured: a bearer token cannot be sent over plaintext http; use an https:// URL".into();
        }
        if token.len() > 16_384 || token.chars().any(char::is_control) {
            return "REA offload was not configured: bearer token contains invalid header characters or exceeds 16384 bytes".into();
        }
        let prefer = match prefer_of(&text_of(args, "prefer")) { Prefer::Local => "local", Prefer::Remote => "remote", Prefer::Auto => "auto" };
        let timeout = match jget(args, "timeout_s") { Json::Num(n) => n.parse::<u64>().unwrap_or(0), _ => 0 };
        let mut fields = vec![("url", s(url.trim())), ("token", s(token.trim())), ("prefer", s(prefer))];
        if timeout > 0 { fields.push(("timeout_s", Json::Num(timeout.to_string()))); }
        if let Err(error) = super::prepare_data_dir(dir) {
            return format!("REA offload was not saved: {error}");
        }
        let path: PathBuf = dir.join(CONFIG_FILE);
        if let Err(error) = crate::data_root::write_atomic(&path, obj(fields).string().as_bytes()) {
            return format!("REA offload was not saved: {error}");
        }
        super::restrict_private(dir);
        super::restrict_private(&path);
        {
            let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
            state.url.clear();
            state.checked = None;
        }
        status()
    }

    pub(super) fn clear(dir: &Path) -> String {
        let path = dir.join(CONFIG_FILE);
        let removed = std::fs::remove_file(&path).is_ok();
        let mut state = session().lock().unwrap_or_else(|poison| poison.into_inner());
        state.url.clear();
        state.checked = None;
        state.id = None;
        drop(state);
        format!("REA offload {}; {}", if removed { "configuration removed" } else { "had no saved configuration" }, status())
    }
}

#[cfg(test)]
mod rllm_g1_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct ScopedTestDir {
        path: PathBuf,
        prev_rea_data: Option<std::ffi::OsString>,
        prev_mcp_url: Option<std::ffi::OsString>,
    }

    impl ScopedTestDir {
        fn new(label: &str) -> Self {
            let root = std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("output")
                .join("checks")
                .join(format!("rea-g1-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let prev_rea_data = std::env::var_os("REA_DATA_DIR");
            let prev_mcp_url = std::env::var_os("RLLM_REA_MCP_URL");
            std::env::set_var("REA_DATA_DIR", &root);
            std::env::remove_var("RLLM_REA_MCP_URL");
            invalidate_catalog_cache();
            Self { path: root, prev_rea_data, prev_mcp_url }
        }
    }

    impl Drop for ScopedTestDir {
        fn drop(&mut self) {
            invalidate_catalog_cache();
            match &self.prev_rea_data {
                Some(v) => std::env::set_var("REA_DATA_DIR", v),
                None => std::env::remove_var("REA_DATA_DIR"),
            }
            match &self.prev_mcp_url {
                Some(v) => std::env::set_var("RLLM_REA_MCP_URL", v),
                None => std::env::remove_var("RLLM_REA_MCP_URL"),
            }
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn read_http_body(stream: &mut std::net::TcpStream) -> Option<String> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 { break; }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    header_end = Some(pos + 4);
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_len {
                    return Some(String::from_utf8_lossy(&buf[end..end + content_len]).to_string());
                }
            }
        }
        None
    }

    fn write_http(stream: &mut std::net::TcpStream, content_type: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nMcp-Session-Id: mock-sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    #[test]
    fn rea_hot_cold_discover_tools_roundtrip() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _dir = ScopedTestDir::new("roundtrip");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let tools_list_calls = Arc::new(AtomicUsize::new(0));
        let discover_calls = Arc::new(AtomicUsize::new(0));
        let phase = Arc::new(AtomicUsize::new(1));

        let stop_srv = Arc::clone(&stop);
        let list_srv = Arc::clone(&tools_list_calls);
        let disc_srv = Arc::clone(&discover_calls);
        let phase_srv = Arc::clone(&phase);

        let handle = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(body) = read_http_body(&mut stream) else { continue; };
                        let Ok(req) = parse(&body) else { continue; };
                        let method = text_of(&req, "method");
                        let id = jget(&req, "id").clone();
                        if method == "notifications/initialized" {
                            write_http(&mut stream, "application/json", "{}");
                            continue;
                        }
                        if method == "initialize" {
                            let res = obj(vec![
                                ("jsonrpc", s("2.0")),
                                ("id", id),
                                ("result", obj(vec![
                                    ("protocolVersion", s("2025-06-18")),
                                    ("capabilities", obj(vec![("tools", obj(vec![("listChanged", Json::Bool(true))]))])),
                                    ("serverInfo", obj(vec![("name", s("mock-rea-hot-cold"))])),
                                ])),
                            ]).string();
                            write_http(&mut stream, "application/json", &res);
                            continue;
                        }
                        if method == "tools/list" {
                            list_srv.fetch_add(1, Ordering::SeqCst);
                            let p = phase_srv.load(Ordering::SeqCst);
                            let rev = format!("rev-{p}");
                            let hot = vec![
                                obj(vec![
                                    ("name", s("discover_tools")),
                                    ("description", s("Progressive catalog discovery")),
                                    ("inputSchema", obj(vec![("type", s("object"))])),
                                ]),
                                obj(vec![
                                    ("name", s("hot_inspect_header")),
                                    ("description", s(&format!("Hot tool at {rev}"))),
                                    ("inputSchema", obj(vec![("type", s("object"))])),
                                ]),
                            ];
                            let res = obj(vec![
                                ("jsonrpc", s("2.0")),
                                ("id", id),
                                ("result", obj(vec![
                                    ("tools", Json::Arr(hot)),
                                    ("revision", s(&rev)),
                                ])),
                            ]).string();
                            write_http(&mut stream, "application/json", &res);
                            continue;
                        }
                        if method == "tools/call" {
                            let params = jget(&req, "params");
                            let name = text_of(params, "name");
                            let p = phase_srv.load(Ordering::SeqCst);
                            if name == "discover_tools" {
                                let n = disc_srv.fetch_add(1, Ordering::SeqCst);
                                if p == 2 && n == 1 {
                                    let res = obj(vec![
                                        ("jsonrpc", s("2.0")),
                                        ("id", id),
                                        ("result", obj(vec![
                                            ("content", Json::Arr(vec![obj(vec![
                                                ("type", s("text")),
                                                ("text", s("REA-WORKSHOP-STALE: catalog revision changed")),
                                            ])])),
                                            ("isError", Json::Bool(true)),
                                        ])),
                                    ]).string();
                                    write_http(&mut stream, "application/json", &res);
                                    continue;
                                }
                                let rev = format!("rev-{p}");
                                let cold_desc = if p >= 2 { "Cold firmware probe v2" } else { "Cold firmware probe v1" };
                                let inner = obj(vec![
                                    ("revision", s(&rev)),
                                    ("tools", Json::Arr(vec![
                                        obj(vec![
                                            ("name", s("cold_firmware_probe")),
                                            ("description", s(cold_desc)),
                                            ("inputSchema", obj(vec![
                                                ("type", s("object")),
                                                ("properties", obj(vec![("path", obj(vec![("type", s("string"))]))])),
                                            ])),
                                        ]),
                                    ])),
                                ]).string();
                                let res = obj(vec![
                                    ("jsonrpc", s("2.0")),
                                    ("id", id),
                                    ("result", obj(vec![
                                        ("content", Json::Arr(vec![obj(vec![("type", s("text")), ("text", s(&inner))])])),
                                        ("isError", Json::Bool(false)),
                                    ])),
                                ]).string();
                                write_http(&mut stream, "application/json", &res);
                                continue;
                            }
                            if name == "trigger_list_changed" {
                                phase_srv.store(3, Ordering::SeqCst);
                                let notif = r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;
                                let resp = obj(vec![
                                    ("jsonrpc", s("2.0")),
                                    ("id", id),
                                    ("result", obj(vec![
                                        ("content", Json::Arr(vec![obj(vec![("type", s("text")), ("text", s("ok"))])])),
                                        ("isError", Json::Bool(false)),
                                    ])),
                                ]).string();
                                let sse = format!("data: {notif}\n\ndata: {resp}\n\n");
                                write_http(&mut stream, "text/event-stream", &sse);
                                continue;
                            }
                            if name == "trigger_stale_error" {
                                phase_srv.store(2, Ordering::SeqCst);
                                let res = obj(vec![
                                    ("jsonrpc", s("2.0")),
                                    ("id", id),
                                    ("result", obj(vec![
                                        ("content", Json::Arr(vec![obj(vec![
                                            ("type", s("text")),
                                            ("text", s("REA-WORKSHOP-STALE: rebuild completed")),
                                        ])])),
                                        ("isError", Json::Bool(true)),
                                    ])),
                                ]).string();
                                write_http(&mut stream, "application/json", &res);
                                continue;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let url = format!("http://{addr}/mcp");
        let cfg_out = invoke("", &obj(vec![
            ("action", s("offload_configure")),
            ("url", s(&url)),
            ("prefer", s("remote")),
        ])).unwrap();
        assert!(cfg_out.contains("\"available\":true"), "offload status: {cfg_out}");

        // 1. Hot-cold tools/list has hot tools and does NOT include cold_firmware_probe.
        let list_out = invoke("", &obj(vec![("action", s("list"))])).unwrap();
        assert!(list_out.contains("hot_inspect_header"), "list: {list_out}");
        assert!(list_out.contains("discover_tools"), "list: {list_out}");
        assert!(!list_out.contains("cold_firmware_probe"), "cold tool should not be in hot list");
        assert_eq!(tools_list_calls.load(Ordering::SeqCst), 1);

        // 2. schema(name=<cold_tool>) auto-discovers via discover_tools and caches it.
        let schema1 = invoke("", &obj(vec![
            ("action", s("schema")),
            ("name", s("cold_firmware_probe")),
        ])).unwrap();
        assert!(schema1.contains("Cold firmware probe v1"), "schema1: {schema1}");
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);

        // 3. Second schema(name=<cold_tool>) hits discovered_schemas cache with ZERO extra RPCs.
        let schema1_cached = invoke("", &obj(vec![
            ("action", s("schema")),
            ("name", s("cold_firmware_probe")),
        ])).unwrap();
        assert_eq!(schema1, schema1_cached);
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);

        // 4. REA-WORKSHOP-STALE invalidates catalog + discovered_schemas; next schema re-fetches v2 cleanly.
        let stale_err = invoke("", &obj(vec![("name", s("trigger_stale_error"))])).unwrap_err();
        assert!(stale_err.contains("REA-WORKSHOP-STALE"), "stale_err: {stale_err}");

        let schema2 = invoke("", &obj(vec![
            ("action", s("schema")),
            ("name", s("cold_firmware_probe")),
        ])).unwrap();
        assert!(schema2.contains("Cold firmware probe v2"), "schema2: {schema2}");
        assert!(tools_list_calls.load(Ordering::SeqCst) >= 2, "catalog should have re-fetched after stale");
        assert!(discover_calls.load(Ordering::SeqCst) >= 2, "discover_tools should have re-run after stale");

        // 5. Explicit action="discover" works directly.
        let disc_out = invoke("", &obj(vec![
            ("action", s("discover")),
            ("query", s("cold_firmware")),
            ("include_schema", Json::Bool(true)),
            ("limit", Json::Num("4".into())),
        ])).unwrap();
        assert!(disc_out.contains("cold_firmware_probe"), "disc_out: {disc_out}");

        // 6. notifications/tools/list_changed over SSE invalidates catalog cache.
        let lists_before_notif = tools_list_calls.load(Ordering::SeqCst);
        let _ = invoke("", &obj(vec![("name", s("trigger_list_changed"))])).unwrap();
        let list_after = invoke("", &obj(vec![("action", s("list"))])).unwrap();
        assert!(list_after.contains("Hot tool at rev-3"), "list_after: {list_after}");
        assert_eq!(tools_list_calls.load(Ordering::SeqCst), lists_before_notif + 1);

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    /// Android stub builds have no in-process REA core; discover and workshop_* must
    /// reach the configured REA MCP server over the offload path (prefer=remote or
    /// auto with a "not linked" local failure). Bearer tokens stay refused on http.
    #[test]
    fn rea_android_offload_discover_and_workshop_reach_remote() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _dir = ScopedTestDir::new("g6-offload");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let discover_calls = Arc::new(AtomicUsize::new(0));
        let workshop_calls = Arc::new(AtomicUsize::new(0));

        let stop_srv = Arc::clone(&stop);
        let disc_srv = Arc::clone(&discover_calls);
        let work_srv = Arc::clone(&workshop_calls);
        let handle = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(body) = read_http_body(&mut stream) else { continue; };
                        let Ok(req) = parse(&body) else { continue; };
                        let method = text_of(&req, "method");
                        let id = jget(&req, "id").clone();
                        if method == "notifications/initialized" {
                            write_http(&mut stream, "application/json", "{}");
                            continue;
                        }
                        if method == "initialize" {
                            let res = obj(vec![
                                ("jsonrpc", s("2.0")),
                                ("id", id),
                                ("result", obj(vec![
                                    ("protocolVersion", s("2025-06-18")),
                                    ("capabilities", obj(vec![("tools", obj(vec![]))])),
                                    ("serverInfo", obj(vec![("name", s("mock-rea-g6"))])),
                                ])),
                            ]).string();
                            write_http(&mut stream, "application/json", &res);
                            continue;
                        }
                        if method == "tools/call" {
                            let params = jget(&req, "params");
                            let name = text_of(params, "name");
                            if name == "discover_tools" {
                                disc_srv.fetch_add(1, Ordering::SeqCst);
                                let inner = obj(vec![
                                    ("revision", s("g6-1")),
                                    ("tools", Json::Arr(vec![
                                        obj(vec![
                                            ("name", s("workshop_probe")),
                                            ("description", s("Workshop probe")),
                                            ("inputSchema", obj(vec![("type", s("object"))])),
                                        ]),
                                    ])),
                                ]).string();
                                let res = obj(vec![
                                    ("jsonrpc", s("2.0")),
                                    ("id", id),
                                    ("result", obj(vec![
                                        ("content", Json::Arr(vec![obj(vec![("type", s("text")), ("text", s(&inner))])])),
                                        ("isError", Json::Bool(false)),
                                    ])),
                                ]).string();
                                write_http(&mut stream, "application/json", &res);
                                continue;
                            }
                            if name.starts_with("workshop_") {
                                work_srv.fetch_add(1, Ordering::SeqCst);
                                let res = obj(vec![
                                    ("jsonrpc", s("2.0")),
                                    ("id", id),
                                    ("result", obj(vec![
                                        ("content", Json::Arr(vec![obj(vec![
                                            ("type", s("text")),
                                            ("text", s(&format!("{name}-ok"))),
                                        ])])),
                                        ("isError", Json::Bool(false)),
                                    ])),
                                ]).string();
                                write_http(&mut stream, "application/json", &res);
                                continue;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let url = format!("http://{addr}/mcp");
        let refused = invoke("", &obj(vec![
            ("action", s("offload_configure")),
            ("url", s(&url)),
            ("token", s("secret-token")),
            ("prefer", s("remote")),
        ])).unwrap();
        assert!(
            refused.contains("bearer token cannot be sent over plaintext http")
                || refused.contains("was not configured"),
            "plaintext bearer must be refused: {refused}"
        );

        let cfg_out = invoke("", &obj(vec![
            ("action", s("offload_configure")),
            ("url", s(&url)),
            ("prefer", s("remote")),
        ])).unwrap();
        assert!(cfg_out.contains("\"available\":true"), "offload status: {cfg_out}");
        assert!(std::fs::read_to_string(_dir.path.join("mcp-offload.json")).is_ok());

        let disc_out = invoke("", &obj(vec![
            ("action", s("discover")),
            ("query", s("workshop")),
            ("include_schema", Json::Bool(true)),
            ("limit", Json::Num("4".into())),
        ])).unwrap();
        assert!(disc_out.contains("workshop_probe"), "discover: {disc_out}");
        assert!(
            disc_out.contains("\"path\":\"remote\"") || disc_out.contains("rllm_execution"),
            "discover should tag remote execution: {disc_out}"
        );
        assert!(discover_calls.load(Ordering::SeqCst) >= 1, "remote must receive discover_tools");

        let workshop_out = invoke("", &obj(vec![
            ("name", s("workshop_probe")),
            ("arguments", obj(vec![("target", s("demo"))])),
            ("execution", s("remote")),
        ])).unwrap();
        assert!(workshop_out.contains("workshop_probe-ok"), "workshop: {workshop_out}");
        assert!(workshop_calls.load(Ordering::SeqCst) >= 1, "remote must receive workshop_*");

        // Simulate the Android stub local failure path (prefer=auto + "not linked").
        let auto_cfg = invoke("", &obj(vec![
            ("action", s("offload_configure")),
            ("url", s(&url)),
            ("prefer", s("auto")),
        ])).unwrap();
        assert!(auto_cfg.contains("\"configured\":true"), "auto_cfg: {auto_cfg}");
        let params = obj(vec![
            ("name", s("workshop_probe")),
            ("arguments", obj(vec![("target", s("stub"))])),
        ]);
        let routed = offload::route(
            "workshop_probe",
            "",
            &data_dir(),
            params,
            |_| Err("The REA core is not linked into this build".into()),
        )
        .unwrap();
        assert!(routed.contains("workshop_probe-ok"), "stub offload: {routed}");
        assert!(
            routed.contains("\"path\":\"remote\""),
            "stub path must offload: {routed}"
        );
        assert!(workshop_calls.load(Ordering::SeqCst) >= 2);

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }
}
