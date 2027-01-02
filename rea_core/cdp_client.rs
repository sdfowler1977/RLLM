//! Loopback debug-protocol client: HTTP, WebSocket, page inspection, scenarios,
//! screenshot metrics, fuse-wire reading, and environment-bundle export.
//! Research: RFC 6455, RFC 7748, RFC 8446, RFC 9110, RFC 9112, RFC 1950, RFC 1951, RFC 2083, RFC 5280, RFC 8017, FIPS 180-4, FIPS 197.
#![allow(dead_code)]

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use crate::x25519::x25519;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[
    "list_browser_targets",
    "inspect_web_page",
    "observe_web_session",
    "discover_webmcp_tools",
    "compare_web_captures",
    "capture_web_screenshot",
    "compare_web_screenshots",
    "capture_browser_scenario",
    "inspect_web_event_listeners",
    "observe_web_execution",
    "inspect_web_network_capture",
    "export_environment_bundle",
    "list_desktop_shell_targets",
    "inspect_desktop_shell_page",
    "capture_desktop_shell_scenario",
    "inspect_runtime_fuses",
    "reconcile_javascript_runtime",
    "sign_pkcs1_digest",
];

const DISCOVERY_DEFAULT_MS: u64 = 10_000;
const COMMAND_DEFAULT_MS: u64 = 20_000;
const MAX_MESSAGE: usize = 32 * 1024 * 1024;
const MAX_INFLATE: usize = 64 * 1024 * 1024;
const MAX_DOM_NODES: usize = 10_000;
const MAX_EVENTS: usize = 5_000;
const MAX_EVENT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 8 * 1024 * 1024;
const MAX_OBSERVATION_MS: i64 = i32::MAX as i64;
const MAX_CAPTURE_INPUT: i64 = 32 * 1024 * 1024;
const MAX_CAPTURE_REPLY: i64 = 96 * 1024 * 1024;
const MAX_PACKAGE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EVIDENCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVIDENCE_ENTRIES: usize = 64;
const MAX_DESCRIPTOR_DEPTH: usize = 32;
const FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    use crate::evidence_bundle::admission;
    match tool {
        "list_browser_targets"
        | "inspect_web_page"
        | "observe_web_session"
        | "discover_webmcp_tools"
        | "capture_web_screenshot"
        | "observe_web_execution"
        | "inspect_web_event_listeners" => {
            let result = match tool {
                "list_browser_targets" => list_browser_targets(args),
                "inspect_web_page" => inspect_web_page(args),
                "observe_web_session" => observe_web_session(args),
                "discover_webmcp_tools" => discover_webmcp_tools(args),
                "capture_web_screenshot" => capture_web_screenshot(args),
                "observe_web_execution" => observe_web_execution(args),
                "inspect_web_event_listeners" => inspect_web_event_listeners(args),
                _ => unreachable!(),
            };
            result.map_err(|error| {
                if error.contains("discovery connect failed")
                    || error.contains("could not reach the selected loopback")
                {
                    admission::provider_down(tool)
                } else {
                    error
                }
            })
        }
        "compare_web_captures" => {
            compare_web_captures(args)
        }
        "compare_web_screenshots" => compare_web_screenshots(args),
        "capture_browser_scenario" => {
            let actions_ok = matches!(args.get("actions"), Ok(Arr(items)) if !items.is_empty());
            if !actions_ok {
                return Err(admission::schema_rejected(
                    "capture_browser_scenario",
                    "The arguments for MCP tool capture_browser_scenario do not match its advertised input schema.",
                    vec![admission::issue(
                        admission::text_path(&["actions"]),
                        "out_of_range",
                        Some("Too small: expected array to have >=1 items"),
                        None,
                        Some(1),
                    )],
                ));
            }
            capture_browser_scenario(args)
        }
        "inspect_web_network_capture" => {
            if admission::arg_text(args, "format") == Some("har") {
                if let Some(capture_path) = admission::arg_text(args, "capture_path") {
                    if let Ok(bytes) = fs::read(capture_path) {
                        let valid = std::str::from_utf8(&bytes).ok().and_then(|text| parse_json(text).ok()).is_some();
                        if !valid {
                            return Err(admission::analysis_input(
                                "inspect_web_network_capture",
                                vec![admission::issue(
                                    vec![admission::key("capture_path"), admission::key("")],
                                    "invalid_format",
                                    Some("HAR is not valid UTF-8 JSON."),
                                    None,
                                    None,
                                )],
                                admission::file_snapshot(capture_path),
                            ));
                        }
                    }
                }
            }
            inspect_web_network_capture(args)
        }
        "export_environment_bundle" => {
            if let Some(output) = admission::arg_text(args, "output_directory") {
                if Path::new(output).exists() {
                    return Err(admission::invalid_input(
                        "export_environment_bundle",
                        "Output root already exists",
                        vec![admission::issue(
                            admission::text_path(&["output_directory"]),
                            "invalid_value",
                            Some("Output root already exists"),
                            None,
                            None,
                        )],
                        None,
                    ));
                }
            }
            export_environment_bundle(args)
        }
        "list_desktop_shell_targets" => list_desktop_shell_targets(args),
        "inspect_desktop_shell_page" => inspect_desktop_shell_page(args),
        "capture_desktop_shell_scenario" => capture_desktop_shell_scenario(args),
        "inspect_runtime_fuses" => inspect_runtime_fuses(args),
        "sign_pkcs1_digest" => sign_pkcs1_digest(args),
        "reconcile_javascript_runtime" => {
            let analysis_present = match args.get("static_layers") {
                Ok(Arr(layers)) => match layers.first() {
                    Some(Obj(layer)) => layer.contains_key("analysis"),
                    _ => false,
                },
                _ => false,
            };
            if !analysis_present {
                return Err(admission::schema_rejected(
                    "reconcile_javascript_runtime",
                    "The arguments for MCP tool reconcile_javascript_runtime do not match its advertised input schema.",
                    vec![admission::issue(
                        vec![admission::key("static_layers"), admission::idx(0), admission::key("analysis")],
                        "missing_argument",
                        Some("Invalid input: expected nonoptional, received undefined"),
                        Some(crate::s("nonoptional")),
                        None,
                    )],
                ));
            }
            reconcile_javascript_runtime(args)
        }
        other => Err(format!("unknown tool {other}")),
    }
}

#[derive(Clone, Debug)]
pub struct DebugTarget {
    pub target_id: String,
    pub kind: String,
    pub title: String,
    pub url: String,
    pub websocket: String,
}

pub struct DebugLink {
    stream: NetIo,
    incoming: Vec<u8>,
    next_id: i64,
    events: Vec<Json>,
    events_bytes: usize,
    events_truncated: bool,
    read_ms: u64,
    file_chooser_cancel: bool,
    continued_requests: BTreeSet<String>,
}

struct EvidenceEntry {
    text: String,
}

struct EvidenceMemory {
    items: BTreeMap<String, EvidenceEntry>,
    oldest_first: Vec<String>,
    bytes: usize,
}

#[derive(Clone, Debug)]
struct Loc {
    host: IpAddr,
    host_text: String,
    port: u16,
    path: String,
}

fn evidence_store() -> &'static Mutex<EvidenceMemory> {
    static STORE: OnceLock<Mutex<EvidenceMemory>> = OnceLock::new();
    STORE.get_or_init(|| {
        Mutex::new(EvidenceMemory { items: BTreeMap::new(), oldest_first: Vec::new(), bytes: 0 })
    })
}

pub fn remember_evidence(value: &Json) -> String {
    let id = retained_evidence_id(value);
    let text = value.string();
    let mut guard = evidence_store().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(existing) = guard.items.remove(&id) {
        guard.bytes = guard.bytes.saturating_sub(existing.text.len());
        guard.oldest_first.retain(|item| item != &id);
    }
    guard.bytes = guard.bytes.saturating_add(text.len());
    guard.oldest_first.push(id.clone());
    guard.items.insert(id.clone(), EvidenceEntry { text });
    while guard.items.len() > 1 && (guard.items.len() > MAX_EVIDENCE_ENTRIES || guard.bytes > MAX_EVIDENCE_BYTES) {
        let Some(old) = guard.oldest_first.first().cloned() else { break };
        guard.oldest_first.remove(0);
        if old == id {
            guard.oldest_first.push(old);
            break;
        }
        if let Some(removed) = guard.items.remove(&old) {
            guard.bytes = guard.bytes.saturating_sub(removed.text.len());
        }
    }
    id
}

pub fn recall_evidence(id: &str) -> std::result::Result<Json, String> {
    let guard = evidence_store().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(entry) = guard.items.get(id) { return parse_json(&entry.text); }
    drop(guard);
    // Public dispatch retains final Evidence in the bound investigation session.
    // Its record may differ from a private reader's receipt, so resolve there too.
    let bundle = crate::evidence_bundle::call("get_evidence_bundle", &js_obj(vec![]))?;
    let records = bundle.get("result")?.get("records")?.array()?;
    records.iter().find(|record| record.get("evidence_id").and_then(Json::text).ok() == Some(id))
        .cloned().ok_or_else(|| format!("retained evidence {id} is not loaded in this process; pass the complete record"))
}

fn retain_bounded(events: &mut Vec<Json>, bytes: &mut usize, truncated: &mut bool, message: Json) {
    let next = message.string().len();
    if events.len() >= MAX_EVENTS || bytes.saturating_add(next) > MAX_EVENT_BYTES {
        *truncated = true;
        return;
    }
    *bytes = bytes.saturating_add(next);
    events.push(message);
}

fn prefix_chars(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn script_source_text(source: &Json) -> std::result::Result<&str, String> {
    match source.get("scriptSource") {
        Ok(Str(text)) => Ok(text),
        Ok(_) => Err("scriptSource must be a string".into()),
        Err(_) => Err("scriptSource is missing".into()),
    }
}

fn evaluation_exception(value: &Json) -> Option<String> {
    let details = value.get("exceptionDetails").ok()?;
    if matches!(details, Null) {
        return None;
    }
    let text = details.get("text").and_then(|item| item.text()).ok()
        .or_else(|| details.get("exception").ok().and_then(|item| item.get("description").ok()).and_then(|item| item.text().ok()))
        .unwrap_or("evaluation raised an exception");
    Some(text.to_string())
}

fn fetch_completion(value: &Json) -> std::result::Result<String, String> {
    if let Some(message) = evaluation_exception(value) {
        return Err(format!("page fetch raised {message}"));
    }
    let status = value.get("result").and_then(|item| item.get("value")).and_then(|item| item.text()).unwrap_or("");
    if status.is_empty() {
        return Err("page fetch was not completed".into());
    }
    Ok(status.to_string())
}

fn evidence_id_of(value: &Json) -> String {
    let payload = value.get("normalized_result").unwrap_or(value);
    format!("ev_{}", canonical_digest(payload))
}

/// The identifier under which a retained Evidence record is kept.
///
/// A record that publishes an identifier of its own is kept under that
/// identifier, so the identifier a caller reads out of the record is the
/// identifier that recalls the record and the identifier the canonical
/// verifier authenticates it against. A payload that is not an Evidence
/// record publishes no identifier of its own, and is kept under the digest
/// of its normalized result, which is the link that names the object.
fn retained_evidence_id(value: &Json) -> String {
    match value.get("evidence_id") {
        Ok(Str(text)) if !text.is_empty() => text.to_owned(),
        _ => evidence_id_of(value),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

fn utf16_key_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

pub fn canonical_json(value: &Json) -> Json {
    match value {
        Obj(fields) => {
            let mut keys: Vec<String> = fields.keys().cloned().collect();
            if keys.len() == 2 {
                if utf16_key_cmp(&keys[0], &keys[1]) == std::cmp::Ordering::Greater {
                    keys.swap(0, 1);
                }
            } else if keys.len() > 2 {
                keys.sort_by(|left, right| utf16_key_cmp(left, right));
            }
            let mut out = crate::JsonObject::new();
            for key in keys {
                if let Some(item) = fields.get(&key) {
                    out.insert(key, canonical_json(item));
                }
            }
            Obj(out)
        }
        Arr(items) => Arr(items.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

/// The canonical digest of one JSON value.
///
/// The canonical serialization of a value is owned by the evidence bundle
/// module, so the bytes behind this digest are the bytes behind an Evidence
/// identifier. A caller that digests a payload here and a caller that
/// derives an Evidence identifier from the same payload agree.
pub fn canonical_digest(value: &Json) -> String {
    crate::evidence_bundle::canonical_digest(value)
}

pub fn parse_json(text: &str) -> std::result::Result<Json, String> {
    parse_json_depth(text, 64)
}

fn parse_json_depth(text: &str, max_depth: usize) -> std::result::Result<Json, String> {
    if text.len() > MAX_MESSAGE {
        return Err("JSON exceeds 32 MiB".into());
    }
    let mut parser = Parser { bytes: text.as_bytes(), index: 0, max_depth: max_depth.max(1) };
    let value = parser.value(0)?;
    parser.skip();
    if parser.index != parser.bytes.len() {
        return Err("Trailing JSON data".into());
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    index: usize,
    max_depth: usize,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        while matches!(self.bytes.get(self.index), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.index += 1;
        }
    }
    fn eat(&mut self, byte: u8) -> bool {
        self.skip();
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }
    fn value(&mut self, depth: usize) -> std::result::Result<Json, String> {
        if depth > self.max_depth {
            return Err("JSON nesting limit exceeded".into());
        }
        self.skip();
        match self.bytes.get(self.index).copied() {
            Some(b'"') => Ok(Str(self.string()?)),
            Some(b'{') => {
                self.index += 1;
                let mut map = crate::JsonObject::new();
                if self.eat(b'}') {
                    return Ok(Obj(map));
                }
                loop {
                    let key = self.string()?;
                    if !self.eat(b':') {
                        return Err("Missing colon".into());
                    }
                    let value = self.value(depth + 1)?;
                    if map.insert(key, value).is_some() {
                        return Err("Duplicate JSON field".into());
                    }
                    if self.eat(b'}') {
                        break;
                    }
                    if !self.eat(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Obj(map))
            }
            Some(b'[') => {
                self.index += 1;
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Ok(Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        break;
                    }
                    if !self.eat(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Arr(items))
            }
            Some(b't') => self.literal(b"true", Bool(true)),
            Some(b'f') => self.literal(b"false", Bool(false)),
            Some(b'n') => self.literal(b"null", Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.index;
                if self.bytes[self.index] == b'-' {
                    self.index += 1;
                }
                match self.bytes.get(self.index) {
                    Some(b'0') => self.index += 1,
                    Some(b'1'..=b'9') => {
                        while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                            self.index += 1;
                        }
                    }
                    _ => return Err("Invalid number".into()),
                }
                if self.bytes.get(self.index) == Some(&b'.') {
                    self.index += 1;
                    let mark = self.index;
                    while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                        self.index += 1;
                    }
                    if self.index == mark {
                        return Err("Missing fraction".into());
                    }
                }
                if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
                    self.index += 1;
                    if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) {
                        self.index += 1;
                    }
                    let mark = self.index;
                    while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                        self.index += 1;
                    }
                    if self.index == mark {
                        return Err("Missing exponent".into());
                    }
                }
                let text = std::str::from_utf8(&self.bytes[start..self.index]).unwrap_or("");
                Ok(Num(text.to_string()))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn literal(&mut self, word: &[u8], value: Json) -> std::result::Result<Json, String> {
        if self.bytes.get(self.index..self.index + word.len()) != Some(word) {
            return Err("Invalid literal".into());
        }
        self.index += word.len();
        Ok(value)
    }
    fn string(&mut self) -> std::result::Result<String, String> {
        if !self.eat(b'"') {
            return Err("Expected quoted text".into());
        }
        let mut out = Vec::new();
        loop {
            let byte = *self.bytes.get(self.index).ok_or("Unterminated text")?;
            self.index += 1;
            match byte {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".into()),
                b'\\' => {
                    let escaped = *self.bytes.get(self.index).ok_or("Missing escape")?;
                    self.index += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let mut scalar = self.hex()?;
                            if (0xD800..=0xDBFF).contains(&scalar) {
                                if self.bytes.get(self.index..self.index + 2) != Some(br"\u") {
                                    return Err("Missing surrogate".into());
                                }
                                self.index += 2;
                                let low = self.hex()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("Invalid surrogate".into());
                                }
                                scalar = 0x10000 + ((scalar - 0xD800) << 10) + (low - 0xDC00);
                            }
                            let ch = char::from_u32(scalar).ok_or("Invalid unicode scalar")?;
                            let mut buf = [0u8; 4];
                            out.extend(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                0..=31 => return Err("Unescaped control character".into()),
                _ => out.push(byte),
            }
        }
    }
    fn hex(&mut self) -> std::result::Result<u32, String> {
        if self.index + 4 > self.bytes.len() {
            return Err("Short unicode escape".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.index..self.index + 4]).map_err(|_| "Invalid unicode")?;
        self.index += 4;
        u32::from_str_radix(text, 16).map_err(|_| "Invalid unicode escape".into())
    }
}

pub fn js_str(value: &str) -> Json { Str(value.to_string()) }
pub fn js_num(value: u64) -> Json { Num(value.to_string()) }
pub fn js_i64(value: i64) -> Json { Num(value.to_string()) }
pub fn js_bool(value: bool) -> Json { Bool(value) }
pub fn js_arr(items: Vec<Json>) -> Json { Arr(items) }
pub fn js_obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn as_map(value: &Json) -> std::result::Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(map) => Ok(std::ops::Deref::deref(map)),
        _ => Err("Expected object".into()),
    }
}

fn require_keys(map: &BTreeMap<String, Json>, required: &[&str], optional: &[&str]) -> std::result::Result<(), String> {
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

fn text_field<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> std::result::Result<&'a str, String> {
    match map.get(key) {
        Some(Str(value)) if !value.is_empty() => Ok(value),
        Some(Str(_)) => Err(format!("{key} must not be empty")),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("Missing {key}")),
    }
}

fn opt_text<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> std::result::Result<Option<&'a str>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Str(value)) if !value.is_empty() => Ok(Some(value)),
        Some(Str(_)) => Err(format!("{key} must not be empty")),
        Some(_) => Err(format!("{key} must be text")),
    }
}

fn opt_bool(map: &BTreeMap<String, Json>, key: &str, default: bool) -> std::result::Result<bool, String> {
    match map.get(key) {
        None => Ok(default),
        Some(Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn opt_i64(map: &BTreeMap<String, Json>, key: &str, default: i64, min: i64, max: i64) -> std::result::Result<i64, String> {
    let Some(value) = map.get(key) else { return Ok(default) };
    let Num(text) = value else { return Err(format!("{key} must be an integer")) };
    if text.contains(['.', 'e', 'E']) {
        return Err(format!("{key} must be an integer"));
    }
    let parsed = text.parse::<i64>().map_err(|_| format!("{key} must be an integer"))?;
    if parsed < min || parsed > max {
        return Err(format!("{key} is outside the allowed range"));
    }
    Ok(parsed)
}

fn string_list(map: &BTreeMap<String, Json>, key: &str) -> std::result::Result<Vec<String>, String> {
    let Some(value) = map.get(key) else { return Ok(Vec::new()) };
    let Arr(items) = value else { return Err(format!("{key} must be an array")) };
    let mut out = Vec::new();
    for item in items {
        let Str(text) = item else { return Err(format!("{key} entries must be text")) };
        if text.is_empty() {
            return Err(format!("{key} entries must not be empty"));
        }
        out.push(text.clone());
    }
    Ok(out)
}

fn envelope(operation: &str, parameters: Json, result: Json, limitations: Vec<String>, unknowns: Vec<String>) -> Json {
    let mut body = js_obj(vec![
        ("operation", js_str(operation)),
        ("parameters", parameters),
        ("limitations", js_arr(limitations.into_iter().map(|item| js_str(&item)).collect())),
        ("unknowns", js_arr(unknowns.into_iter().map(|item| js_str(&item)).collect())),
        ("normalized_result", result),
    ]);
    let id = evidence_id_of(&body);
    if let Obj(map) = &mut body {
        map.insert("evidence_id".into(), js_str(&id));
    }
    remember_evidence(&body);
    body
}

fn child<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    value.get(key).ok()
}

fn text_of(value: &Json) -> Option<&str> {
    value.text().ok()
}

pub fn list_debug_targets(endpoint: &str, timeout_ms: u64) -> std::result::Result<Vec<DebugTarget>, String> {
    if looks_like_browser_socket(endpoint) {
        return list_browser_socket_targets(endpoint, timeout_ms);
    }
    let loc = parse_endpoint(endpoint, false)?;
    let path = if loc.path == "/" || loc.path.is_empty() {
        "/json/list".to_string()
    } else if loc.path.ends_with("/json/list") || loc.path.ends_with("/json") || loc.path.ends_with("/json/version") {
        "/json/list".to_string()
    } else {
        loc.path.clone()
    };
    let body = http_get(&loc, &path, timeout_ms)?;
    let text = String::from_utf8(body).map_err(|_| "target list was not UTF-8".to_string())?;
    let value = parse_json(&text)?;
    let Arr(items) = &value else { return Err("target list was not an array".into()) };
    let mut targets = Vec::new();
    for item in items {
        let map = as_map(item).map_err(|_| "target entry was not an object".to_string())?;
        targets.push(DebugTarget {
            target_id: map.get("id").and_then(text_of).unwrap_or("").to_string(),
            kind: map.get("type").and_then(text_of).unwrap_or("").to_string(),
            title: map.get("title").and_then(text_of).unwrap_or("").to_string(),
            url: strip_userinfo(map.get("url").and_then(text_of).unwrap_or("")),
            websocket: strip_userinfo(map.get("webSocketDebuggerUrl").and_then(text_of).unwrap_or("")),
        });
    }
    Ok(targets)
}

pub fn connect_debug(websocket: &str, timeout_ms: u64) -> std::result::Result<DebugLink, String> {
    let loc = parse_endpoint(websocket, true)?;
    let stream = dial_loc(&loc, timeout_ms)?;
    complete_websocket(NetIo::Plain(stream), &loc, timeout_ms)
}

fn dial_loc(loc: &Loc, timeout_ms: u64) -> std::result::Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&SocketAddr::new(loc.host, loc.port), Duration::from_millis(timeout_ms.max(1)))
        .map_err(|error| format!("debug socket connect failed: {error}"))?;
    stream.set_nodelay(true).ok();
    let timeout = Duration::from_millis(timeout_ms.max(1));
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    Ok(stream)
}

fn complete_websocket(mut stream: NetIo, loc: &Loc, timeout_ms: u64) -> std::result::Result<DebugLink, String> {
    let key = websocket_key()?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        path = if loc.path.is_empty() { "/" } else { &loc.path },
        host = host_header(loc),
    );
    stream.write_all(request.as_bytes()).map_err(|error| format!("debug handshake write failed: {error}"))?;
    let mut incoming = Vec::new();
    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1)))).ok();
    read_headers(&mut stream, &mut incoming)?;
    let header_end = incoming.windows(4).position(|window| window == b"\r\n\r\n").ok_or("debug handshake missing header end")?;
    let header = String::from_utf8_lossy(&incoming[..header_end]).to_string();
    if !header.starts_with("HTTP/1.1 101") && !header.starts_with("HTTP/1.0 101") {
        return Err(format!("debug handshake status was not 101: {}", header.lines().next().unwrap_or("")));
    }
    if !header_has_token(&header, "upgrade", "websocket") {
        return Err("debug handshake missing Upgrade: websocket".into());
    }
    if !header_has_token(&header, "connection", "upgrade") {
        return Err("debug handshake missing Connection: Upgrade".into());
    }
    let accept = header_value(&header, "sec-websocket-accept").ok_or("debug handshake missing accept")?;
    let expected = websocket_accept(&key);
    if accept.trim() != expected {
        return Err("debug handshake accept value did not match".into());
    }
    incoming.drain(..header_end + 4);
    Ok(DebugLink { stream, incoming, next_id: 1, events: Vec::new(), events_bytes: 0, events_truncated: false, read_ms: timeout_ms.max(1), file_chooser_cancel: false, continued_requests: BTreeSet::new() })
}

impl DebugLink {
    pub fn request(&mut self, method: &str, params: &Json, timeout_ms: u64) -> std::result::Result<Json, String> {
        let id = self.next_id;
        self.next_id += 1;
        let message = js_obj(vec![
            ("id", js_i64(id)),
            ("method", js_str(method)),
            ("params", params.clone()),
        ]);
        self.write_text(&message.string())?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        loop {
            if Instant::now() >= deadline {
                return Err(format!("{method}: command timed out"));
            }
            let remain = deadline.saturating_duration_since(Instant::now()).as_millis().max(1) as u64;
            let message = self.read_message(remain)?;
            if let Some(got) = message.get("id").ok().and_then(json_i64) {
                if got == id {
                    if let Ok(error) = message.get("error") {
                        let text = error.get("message").and_then(|item| item.text()).unwrap_or("command failed");
                        return Err(format!("{method}: {text}"));
                    }
                    let result = message.get("result").cloned().map_err(|_| format!("{method}: response omitted result and error"))?;
                    if method == "Page.setInterceptFileChooserDialog" {
                        let enabled = params.get("enabled").ok() == Some(&Bool(true));
                        let cancel = params.get("cancel").ok() == Some(&Bool(true));
                        self.file_chooser_cancel = enabled && cancel;
                    }
                    return Ok(result);
                }
            }
            if message.get("method").is_ok() {
                self.push_event(message);
            }
        }
    }

    pub fn collect_for(&mut self, window_ms: u64) -> std::result::Result<(), String> {
        if window_ms > MAX_OBSERVATION_MS as u64 {
            return Err("observation window exceeds the supported duration".into());
        }
        let deadline = Instant::now() + Duration::from_millis(window_ms);
        while Instant::now() < deadline {
            let remain = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if remain == 0 {
                break;
            }
            match self.read_message(remain.min(50).max(1)) {
                Ok(message) => {
                    if message.get("method").is_ok() {
                        self.push_event(message);
                    }
                }
                Err(error) if error.contains("timed out") => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub fn events(&self) -> &[Json] { &self.events }

    pub fn events_truncated(&self) -> bool { self.events_truncated }

    pub fn file_chooser_cancel_armed(&self) -> bool { self.file_chooser_cancel }

    fn push_event(&mut self, message: Json) {
        if message.get("method").and_then(|item| item.text()).ok() == Some("Fetch.requestPaused") && !paused_request_is_download(&message) {
            if let Some(request_id) = message.get("params").ok().and_then(|item| item.get("requestId").ok()).cloned() {
                let key = match &request_id {
                    Str(text) => text.clone(),
                    other => other.string(),
                };
                self.continued_requests.insert(key);
                let id = self.next_id;
                self.next_id += 1;
                let continued = js_obj(vec![
                    ("id", js_i64(id)),
                    ("method", js_str("Fetch.continueRequest")),
                    ("params", js_obj(vec![("requestId", request_id)])),
                ]);
                let _ = self.write_text(&continued.string());
            }
        }
        retain_bounded(&mut self.events, &mut self.events_bytes, &mut self.events_truncated, message);
    }

    pub fn close_link(&mut self) {
        self.stream.close();
    }

    fn write_text(&mut self, text: &str) -> std::result::Result<(), String> {
        let payload = text.as_bytes();
        if payload.len() > MAX_MESSAGE {
            return Err("debug message exceeds 32 MiB".into());
        }
        let mask = nonce_bytes(4)?;
        let mut frame = Vec::new();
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
        self.stream.write_all(&frame).map_err(|error| format!("debug write failed: {error}"))
    }

    fn read_message(&mut self, timeout_ms: u64) -> std::result::Result<Json, String> {
        self.stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1)))).ok();
        let mut fragments = Vec::new();
        let mut kind = 0u8;
        loop {
            let (opcode, fin, payload) = self.read_frame()?;
            match opcode {
                0x1 | 0x2 => {
                    if !fragments.is_empty() {
                        return Err("debug protocol nested a new message inside a fragment".into());
                    }
                    kind = opcode;
                    fragments.extend_from_slice(&payload);
                    if fin {
                        break;
                    }
                }
                0x0 => {
                    if fragments.is_empty() {
                        return Err("debug protocol sent a continuation without a start".into());
                    }
                    fragments.extend_from_slice(&payload);
                    if fin {
                        break;
                    }
                }
                0x8 => {
                    let _ = self.write_control(0x8, &payload);
                    return Err("debug peer closed the socket".into());
                }
                0x9 => {
                    self.write_control(0xA, &payload)?;
                }
                0xA => {}
                _ => return Err(format!("debug protocol opcode {opcode} is not supported")),
            }
            if fragments.len() > MAX_MESSAGE {
                return Err("debug message exceeds 32 MiB".into());
            }
        }
        if kind == 0x2 {
            return Err("debug peer sent a binary message".into());
        }
        let text = String::from_utf8(fragments).map_err(|_| "debug message was not UTF-8".to_string())?;
        parse_json(&text).map_err(|error| format!("debug message JSON: {error}"))
    }

    fn read_frame(&mut self) -> std::result::Result<(u8, bool, Vec<u8>), String> {
        let first = self.read_exact(2)?;
        let fin = first[0] & 0x80 != 0;
        let opcode = first[0] & 0x0F;
        let masked = first[1] & 0x80 != 0;
        if masked {
            return Err("debug server frame was masked".into());
        }
        let mut length = (first[1] & 0x7F) as u64;
        if length == 126 {
            let extra = self.read_exact(2)?;
            length = u16::from_be_bytes([extra[0], extra[1]]) as u64;
        } else if length == 127 {
            let extra = self.read_exact(8)?;
            length = u64::from_be_bytes(extra.try_into().unwrap());
            if length & 0x8000_0000_0000_0000 != 0 {
                return Err("debug frame length is invalid".into());
            }
        }
        if length > MAX_MESSAGE as u64 {
            return Err("debug frame exceeds 32 MiB".into());
        }
        if matches!(opcode, 0x8 | 0x9 | 0xA) && (!fin || length > 125) {
            return Err("debug control frame is malformed".into());
        }
        let mut payload = self.read_exact(length as usize)?;
        let _ = masked;
        Ok((opcode, fin, payload.split_off(0)))
    }

    fn write_control(&mut self, opcode: u8, payload: &[u8]) -> std::result::Result<(), String> {
        let payload = if payload.len() > 125 { &payload[..125] } else { payload };
        let mask = nonce_bytes(4)?;
        let mut frame = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.stream.write_all(&frame).map_err(|error| format!("debug control write failed: {error}"))
    }

    fn read_exact(&mut self, count: usize) -> std::result::Result<Vec<u8>, String> {
        while self.incoming.len() < count {
            let mut buf = [0u8; 8192];
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("debug socket closed".into()),
                Ok(read) => self.incoming.extend_from_slice(&buf[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err("debug read timed out".into());
                }
                Err(error) => return Err(format!("debug read failed: {error}")),
            }
            if self.incoming.len() > MAX_MESSAGE {
                return Err("debug message exceeds 32 MiB".into());
            }
        }
        Ok(self.incoming.drain(..count).collect())
    }
}

fn http_get(loc: &Loc, path: &str, timeout_ms: u64) -> std::result::Result<Vec<u8>, String> {
    reject_request_injection(path)?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(loc.host, loc.port), Duration::from_millis(timeout_ms.max(1)))
        .map_err(|error| format!("discovery connect failed: {error}"))?;
    stream.set_nodelay(true).ok();
    let remain = deadline.saturating_duration_since(Instant::now());
    stream.set_read_timeout(Some(remain.max(Duration::from_millis(1)))).ok();
    stream.set_write_timeout(Some(remain.max(Duration::from_millis(1)))).ok();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        host = host_header(loc),
    );
    stream.write_all(request.as_bytes()).map_err(|error| format!("discovery write failed: {error}"))?;
    let mut raw = Vec::new();
    read_http_headers(&mut stream, &mut raw, deadline)?;
    let end = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or("HTTP response missing header end")?;
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    let status = header.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("discovery status was not 200: {status}"));
    }
    let body_at = end + 4;
    if header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked") {
        while !chunked_complete(&raw[body_at..])? {
            if !read_some(&mut stream, &mut raw, deadline)? {
                return Err("discovery body ended early".into());
            }
            if raw.len() > MAX_MESSAGE {
                return Err("discovery response exceeds 32 MiB".into());
            }
        }
    } else if let Some(length) = header_value(&header, "content-length") {
        let count = length.trim().parse::<usize>().map_err(|_| "invalid content-length".to_string())?;
        if count > MAX_MESSAGE {
            return Err("discovery response exceeds 32 MiB".into());
        }
        let end_at = body_at.checked_add(count).ok_or("invalid content-length")?;
        while raw.len() < end_at {
            if !read_some(&mut stream, &mut raw, deadline)? {
                return Err("discovery body ended early".into());
            }
        }
    } else {
        loop {
            if !read_some(&mut stream, &mut raw, deadline)? {
                break;
            }
            if raw.len() > MAX_MESSAGE {
                return Err("discovery response exceeds 32 MiB".into());
            }
        }
    }
    split_http_body(&raw)
}

fn read_http_headers(stream: &mut TcpStream, incoming: &mut Vec<u8>, deadline: Instant) -> std::result::Result<(), String> {
    while incoming.windows(4).position(|window| window == b"\r\n\r\n").is_none() {
        if !read_some(stream, incoming, deadline)? {
            return Err("discovery body ended early".into());
        }
        if incoming.len() > 64 * 1024 {
            return Err("discovery header is too large".into());
        }
    }
    Ok(())
}

fn read_some(stream: &mut TcpStream, raw: &mut Vec<u8>, deadline: Instant) -> std::result::Result<bool, String> {
    let remain = deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        return Err("discovery timed out".into());
    }
    stream.set_read_timeout(Some(remain)).ok();
    let mut buf = [0u8; 8192];
    match stream.read(&mut buf) {
        Ok(0) => Ok(false),
        Ok(read) => {
            raw.extend_from_slice(&buf[..read]);
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
            Err("discovery timed out".into())
        }
        Err(error) => Err(format!("discovery read failed: {error}")),
    }
}

enum ChunkProgress {
    NeedMore,
    Done(Vec<u8>),
}

fn chunked_complete(data: &[u8]) -> std::result::Result<bool, String> {
    Ok(matches!(scan_chunks(data)?, ChunkProgress::Done(_)))
}

fn read_headers(stream: &mut impl Read, incoming: &mut Vec<u8>) -> std::result::Result<(), String> {
    let mut buf = [0u8; 2048];
    while incoming.windows(4).position(|window| window == b"\r\n\r\n").is_none() {
        match stream.read(&mut buf) {
            Ok(0) => return Err("debug handshake closed".into()),
            Ok(read) => incoming.extend_from_slice(&buf[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => return Err("debug handshake timed out".into()),
            Err(error) => return Err(format!("debug handshake read failed: {error}")),
        }
        if incoming.len() > 64 * 1024 {
            return Err("debug handshake header is too large".into());
        }
    }
    Ok(())
}

fn split_http_body(raw: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let end = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or("HTTP response missing header end")?;
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    let status = header.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("discovery status was not 200: {status}"));
    }
    let mut body = raw[end + 4..].to_vec();
    if header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked") {
        body = decode_chunks(&body)?;
    } else if let Some(length) = header_value(&header, "content-length") {
        let count = length.trim().parse::<usize>().map_err(|_| "invalid content-length".to_string())?;
        if body.len() < count {
            return Err("discovery body ended early".into());
        }
        body.truncate(count);
    }
    Ok(body)
}

fn decode_chunks(data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    match scan_chunks(data)? {
        ChunkProgress::Done(body) => Ok(body),
        ChunkProgress::NeedMore => Err("chunked body missing final CRLF".into()),
    }
}

fn scan_chunks(data: &[u8]) -> std::result::Result<ChunkProgress, String> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < data.len() {
        let Some(line_end) = data[index..].windows(2).position(|window| window == b"\r\n") else {
            return Ok(ChunkProgress::NeedMore);
        };
        let line = std::str::from_utf8(&data[index..index + line_end]).map_err(|_| "chunk line encoding".to_string())?;
        let size_text = line.trim().split(';').next().unwrap_or("");
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid chunk size".into());
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size".to_string())?;
        index += line_end + 2;
        if size == 0 {
            return finish_chunk_trailers(data, index, out);
        }
        if size > MAX_MESSAGE {
            return Err("chunked body exceeds 32 MiB".into());
        }
        let Some(end) = index.checked_add(size) else { return Err("chunk length is invalid".into()) };
        let Some(after) = end.checked_add(2) else { return Err("chunk length is invalid".into()) };
        if after > data.len() {
            return Ok(ChunkProgress::NeedMore);
        }
        if data.get(end..after) != Some(b"\r\n") {
            return Err("chunk missing trailer".into());
        }
        let next_len = out.len().checked_add(size).ok_or("chunked body exceeds 32 MiB")?;
        if next_len > MAX_MESSAGE {
            return Err("chunked body exceeds 32 MiB".into());
        }
        out.extend_from_slice(&data[index..end]);
        index = after;
    }
    Ok(ChunkProgress::NeedMore)
}

fn finish_chunk_trailers(data: &[u8], mut index: usize, out: Vec<u8>) -> std::result::Result<ChunkProgress, String> {
    loop {
        if index >= data.len() {
            return Ok(ChunkProgress::NeedMore);
        }
        let Some(line_end) = data[index..].windows(2).position(|window| window == b"\r\n") else {
            return Ok(ChunkProgress::NeedMore);
        };
        if line_end == 0 {
            return Ok(ChunkProgress::Done(out));
        }
        index += line_end + 2;
        if index > MAX_MESSAGE {
            return Err("chunked body exceeds 32 MiB".into());
        }
    }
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

fn reject_request_injection(text: &str) -> std::result::Result<(), String> {
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7F || byte == b' ') {
        return Err("endpoint path contains a control character or space".into());
    }
    Ok(())
}

fn host_header(loc: &Loc) -> String {
    match loc.host {
        IpAddr::V4(ip) => format!("{ip}:{}", loc.port),
        IpAddr::V6(ip) => format!("[{ip}]:{}", loc.port),
    }
}

fn parse_endpoint(raw: &str, websocket: bool) -> std::result::Result<Loc, String> {
    let text = raw.trim();
    if text.is_empty() || text.contains('\0') {
        return Err("endpoint must be a non-empty loopback URL".into());
    }
    let (scheme, rest) = if let Some(rest) = text.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = text.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = text.strip_prefix("wss://") {
        ("wss", rest)
    } else if let Some(rest) = text.strip_prefix("ws://") {
        ("ws", rest)
    } else {
        return Err("endpoint must start with http:// or ws://".into());
    };
    if scheme == "https" || scheme == "wss" {
        return Err("this attach path uses cleartext http and ws on loopback; encrypted debug transport was requested".into());
    }
    if websocket && scheme != "ws" {
        return Err("websocket URL must use ws://".into());
    }
    if !websocket && scheme == "ws" {
        // Discovery can be derived from a ws endpoint by switching scheme and path.
    }
    if rest.contains('@') {
        return Err("endpoint must not contain userinfo credentials".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host_text, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or("invalid IPv6 endpoint")?;
        let host = &inner[..end];
        let after = &inner[end + 1..];
        let port = after.strip_prefix(':').filter(|text| !text.is_empty());
        (host.to_string(), port.map(|text| text.to_string()))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) => (host.to_string(), Some(port.to_string())),
            _ => (authority.to_string(), None),
        }
    };
    let host = loopback_host(&host_text)?;
    let default_port = if websocket || scheme == "ws" { 80 } else { 80 };
    let port = match port_text {
        Some(text) => text.parse::<u16>().map_err(|_| "endpoint port is invalid".to_string())?,
        None => default_port,
    };
    if port == 0 {
        return Err("endpoint port is invalid".into());
    }
    reject_request_injection(&host_text)?;
    reject_request_injection(&path)?;
    Ok(Loc { host, host_text, port, path })
}

fn loopback_host(host: &str) -> std::result::Result<IpAddr, String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    if host == "::1" {
        return Ok(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()) && !(part.len() > 1 && part.starts_with('0'))) {
        let octets: Vec<u8> = parts.iter().map(|part| part.parse::<u8>()).collect::<Result<Vec<_>, _>>().map_err(|_| "endpoint host is not loopback".to_string())?;
        if octets[0] == 127 {
            return Ok(IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])));
        }
    }
    Err("endpoint host is not a loopback address".into())
}

pub fn literal_loopback(endpoint: &str) -> std::result::Result<(), String> {
    let loc = parse_endpoint(endpoint, endpoint.starts_with("ws"))?;
    if loc.host_text.eq_ignore_ascii_case("localhost") {
        return Err("inspector endpoint must be a literal loopback address".into());
    }
    Ok(())
}

pub fn strip_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else { return url.to_string() };
    let rest = &url[scheme_end + 3..];
    let Some(at) = rest.find('@') else { return url.to_string() };
    let path_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if at > path_at {
        return url.to_string();
    }
    format!("{}{}", &url[..scheme_end + 3], &rest[at + 1..])
}

pub fn origin_of(url: &str) -> Option<String> {
    let cleaned = strip_userinfo(url);
    let scheme_end = cleaned.find("://")?;
    let scheme = cleaned[..scheme_end].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "file" | "ws" | "wss") {
        return None;
    }
    let rest = &cleaned[scheme_end + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']')?;
        let host = inner[..end].to_ascii_lowercase();
        let port = inner[end + 1..].strip_prefix(':').and_then(|text| text.parse::<u16>().ok());
        (format!("[{host}]"), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.chars().all(|ch| ch.is_ascii_digit()) {
            (host.to_ascii_lowercase(), port.parse::<u16>().ok())
        } else {
            (authority.to_ascii_lowercase(), None)
        }
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    let default = match scheme.as_str() {
        "https" | "wss" => Some(443),
        "http" | "ws" => Some(80),
        _ => None,
    };
    let origin = if port.is_some() && port != default {
        format!("{scheme}://{host}:{}", port.unwrap_or(0))
    } else {
        format!("{scheme}://{host}")
    };
    Some(origin)
}

pub fn file_location(url: &str) -> (String, Option<String>) {
    let reported = strip_userinfo(url);
    let Some(path) = path_from_file_url(&reported) else {
        return (reported, None);
    };
    let verified = path.canonicalize().ok().map(|canonical| {
        let text = canonical.to_string_lossy().to_string();
        text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
    });
    (reported, verified.filter(|text| Path::new(text).exists()))
}

fn path_from_file_url(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("file://")?;
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let decoded = percent_decode(rest);
    if decoded.len() >= 3 && decoded.as_bytes().first() == Some(&b'/') && decoded.as_bytes().get(2) == Some(&b':') {
        return Some(PathBuf::from(decoded[1..].replace('/', std::path::MAIN_SEPARATOR_STR)));
    }
    if decoded.len() >= 3 && decoded.as_bytes().first() == Some(&b'/') && decoded.as_bytes().get(2) == Some(&b'|') {
        let mut text = decoded[1..].to_string();
        text.replace_range(1..2, ":");
        return Some(PathBuf::from(text.replace('/', std::path::MAIN_SEPARATOR_STR)));
    }
    Some(PathBuf::from(decoded.replace('/', std::path::MAIN_SEPARATOR_STR)))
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

fn json_i64(value: &Json) -> Option<i64> {
    match value {
        Num(text) => text.parse::<i64>().ok(),
        _ => None,
    }
}

fn find_target<'a>(targets: &'a [DebugTarget], id: &str) -> std::result::Result<&'a DebugTarget, String> {
    targets.iter().find(|target| target.target_id == id).ok_or_else(|| format!("target {id} is not present"))
}

fn enforce_origin(operation: &str, url: &str, allowed: &[String]) -> std::result::Result<(), String> {
    if allowed.is_empty() {
        return Ok(());
    }
    let fallback = origin_of(url).unwrap_or_default();
    if !origin_permitted(url, allowed, &fallback) {
        return Err(format!("{operation}: target origin is outside allowed_origins"));
    }
    Ok(())
}

fn origin_permitted(url: &str, allowed: &[String], fallback: &str) -> bool {
    if url.is_empty() || url.starts_with("data:") || url.starts_with("about:") || url.starts_with("blob:") {
        return allowed.is_empty();
    }
    let Some(origin) = origin_of(url) else { return false };
    if allowed.is_empty() {
        origin == fallback
    } else {
        allowed.iter().any(|item| item == &origin)
    }
}

fn target_json(target: &DebugTarget) -> Json {
    let (reported, verified) = file_location(&target.url);
    js_obj(vec![
        ("target_id", js_str(&target.target_id)),
        ("type", js_str(&target.kind)),
        ("title", js_str(&target.title)),
        ("url", js_str(&reported)),
        ("origin", origin_of(&reported).map(|value| js_str(&value)).unwrap_or(Null)),
        ("verified_path", verified.map(|value| js_str(&value)).unwrap_or(Null)),
        ("websocket", js_str(&strip_userinfo(&target.websocket))),
    ])
}

fn list_browser_targets(args: &Json) -> std::result::Result<Json, String> {
    return live_list_browser_targets(args);
}

fn list_desktop_shell_targets(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint"], &[])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let targets = list_debug_targets(endpoint, DISCOVERY_DEFAULT_MS)?;
    let kept: Vec<Json> = targets.into_iter().filter(|target| target.kind == "page" && target.url.starts_with("file:")).map(|target| target_json(&target)).collect();
    Ok(envelope("list_desktop_shell_targets", js_obj(vec![("cdp_endpoint", js_str(endpoint))]), js_obj(vec![("targets", js_arr(kept))]), Vec::new(), Vec::new()))
}

fn inspect_web_page(args: &Json) -> std::result::Result<Json, String> {
    live_inspect_web_page(args)
}

fn inspect_desktop_shell_page(args: &Json) -> std::result::Result<Json, String> {
    inspect_page(args, true)
}

fn inspect_page(args: &Json, local_file: bool) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    let operation = if local_file { "inspect_desktop_shell_page" } else { "inspect_web_page" };
    let optional = if local_file {
        vec!["observation_ms", "command_timeout_ms", "include_script_sources", "document_html"]
    } else {
        vec![
            "allowed_origins", "discovery_timeout_ms", "command_timeout_ms", "observation_ms",
            "include_accessibility_text", "include_console_text", "include_json_body_shapes",
            "include_websocket_shapes", "include_storage_keys", "include_storage_fingerprints", "include_script_sources",
            "document_html",
        ]
    };
    require_keys(map, &["cdp_endpoint", "target_id"], &optional)?;
    if let Some(html) = opt_text(map, "document_html")? {
        if html.len() > MAX_MESSAGE {
            return Err(format!("{operation}: document exceeds 32 MiB"));
        }
        return Ok(envelope(
            operation,
            args.clone(),
            inspect_markup(html),
            vec!["in-process document inspection did not attach to a debug peer".into()],
            Vec::new(),
        ));
    }
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let discovery = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let observation = opt_i64(map, "observation_ms", 0, 0, MAX_OBSERVATION_MS)? as u64;
    let include_ax = opt_bool(map, "include_accessibility_text", false)?;
    let include_console = opt_bool(map, "include_console_text", false)?;
    let include_json = opt_bool(map, "include_json_body_shapes", false)?;
    let include_ws = opt_bool(map, "include_websocket_shapes", false)?;
    let include_keys = opt_bool(map, "include_storage_keys", false)?;
    let include_prints = opt_bool(map, "include_storage_fingerprints", false)?;
    let include_sources = opt_bool(map, "include_script_sources", false)?;
    let allowed = if local_file { Vec::new() } else { string_list(map, "allowed_origins")? };
    let targets = list_debug_targets(endpoint, discovery)?;
    let target = find_target(&targets, target_id)?.clone();
    if target.kind != "page" {
        return Err(format!("{operation}: target {target_id} is not a page"));
    }
    if local_file && !target.url.starts_with("file:") {
        return Err(format!("{operation}: target {target_id} is not a local file page"));
    }
    let fallback = origin_of(&target.url).unwrap_or_default();
    if !local_file && !allowed.is_empty() && !origin_permitted(&target.url, &allowed, &fallback) {
        return Err(format!("{operation}: target origin is outside allowed_origins"));
    }
    let (html, document_note) = if page_uses_session_transport(&target.url) {
        document_for_remote_page(&target, command_ms).map_err(|error| format!("{operation}: {error}"))?
    } else {
        (load_target_document(&target.url, command_ms).map_err(|error| format!("{operation}: {error}"))?, "")
    };
    let markup = inspect_markup(&html);
    let dom = markup.get("dom").cloned().unwrap_or(Null);
    let scripts = markup.get("scripts").cloned().unwrap_or(js_arr(vec![]));
    let nodes = parse_markup_nodes(&html);
    let accessibility = if include_ax {
        ax_from_nodes(&nodes)
    } else {
        js_obj(vec![("included_text", Bool(false)), ("nodes", js_arr(vec![]))])
    };
    let reason = "in-process document inspection; script execution and external renderer events were not used";
    let mut limitations = vec![reason.to_string()];
    if observation > 0 {
        limitations.push("observation window was not spent on an external renderer".into());
    }
    if include_json || include_ws || include_keys || include_prints || include_sources || include_console {
        limitations.push("requested live network, storage, console, or script bodies were not taken from an external renderer".into());
    }
    if !document_note.is_empty() {
        limitations.push(document_note.to_string());
    }
    let (reported, verified) = file_location(&target.url);
    let result = js_obj(vec![
        ("target", js_obj(vec![
            ("target_id", js_str(&target.target_id)),
            ("url", js_str(&reported)),
            ("verified_path", verified.map(|value| js_str(&value)).unwrap_or(Null)),
            ("origin", if fallback.is_empty() { Null } else { js_str(&fallback) }),
            ("title", js_str(&target.title)),
        ])),
        ("frames", js_obj(vec![("frameTree", js_obj(vec![("frame", js_obj(vec![("id", js_str("in-process")), ("url", js_str(&reported))]))]))])),
        ("dom", dom),
        ("accessibility", accessibility),
        ("scripts", scripts),
        ("resources", js_arr(vec![])),
        ("network", js_arr(vec![])),
        ("console", js_obj(vec![
            ("count", js_num(0)),
            ("exceptions", js_num(0)),
            ("messages", if include_console { js_arr(vec![]) } else { Null }),
        ])),
        ("workers", js_arr(vec![])),
        ("storage", js_obj(vec![("cookies", js_arr(vec![])), ("local", js_arr(vec![])), ("session", js_arr(vec![]))])),
        ("dom_recording", js_arr(vec![])),
        ("observation_ms", js_num(observation)),
        ("engine", js_str("in-process")),
        ("status", js_str("partial")),
        ("reason", js_str(reason)),
        ("scope", js_obj(vec![
            ("origins", if allowed.is_empty() { js_arr(vec![js_str(&fallback)]) } else { js_arr(allowed.iter().map(|item| js_str(item)).collect()) }),
            ("defaulted_to_target_origin", Bool(allowed.is_empty())),
        ])),
    ]);
    Ok(envelope(
        operation,
        args.clone(),
        result,
        limitations,
        vec![
            "events before the attach window are unknown".into(),
            "delegated listeners and handler execution history are unknown".into(),
            "live storage and console text were not read from an external renderer".into(),
        ],
    ))
}

fn enable(link: &mut DebugLink, method: &str, timeout_ms: u64, limitations: &mut Vec<String>) {
    if let Err(error) = link.request(method, &js_obj(vec![]), timeout_ms) {
        limitations.push(error);
    }
}

fn reduce_dom(node: &Json, depth: usize) -> Json {
    fn walk(node: &Json, depth: usize, count: &mut usize, truncated: &mut bool) -> Json {
        if *count >= MAX_DOM_NODES || depth > 64 {
            *truncated = true;
            return js_obj(vec![("truncated", Bool(true))]);
        }
        *count += 1;
        let name = node.get("nodeName").and_then(|item| item.text()).unwrap_or("");
        let mut children = Vec::new();
        if let Ok(items) = node.get("children").and_then(|item| item.array()) {
            for child in items {
                children.push(walk(child, depth + 1, count, truncated));
            }
        }
        let attributes = node.get("attributes").cloned().unwrap_or(js_arr(vec![]));
        js_obj(vec![
            ("node_id", node.get("nodeId").cloned().unwrap_or(Null)),
            ("backend_node_id", node.get("backendNodeId").cloned().unwrap_or(Null)),
            ("node_type", node.get("nodeType").cloned().unwrap_or(Null)),
            ("node_name", js_str(name)),
            ("attributes", attributes),
            ("child_count", js_num(children.len() as u64)),
            ("children", js_arr(children)),
        ])
    }
    let mut count = 0usize;
    let mut truncated = false;
    let root = walk(node, depth, &mut count, &mut truncated);
    js_obj(vec![("node_count", js_num(count as u64)), ("truncated", Bool(truncated)), ("root", root)])
}

fn reduce_ax(value: &Json, include_text: bool) -> Json {
    let nodes = value.get("nodes").and_then(|item| item.array()).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for node in nodes.iter().take(MAX_DOM_NODES) {
        let role = node.get("role").ok().and_then(|item| item.get("value").ok()).and_then(text_of).unwrap_or("");
        let name = node.get("name").ok().and_then(|item| item.get("value").ok()).and_then(text_of).unwrap_or("");
        out.push(js_obj(vec![
            ("node_id", node.get("nodeId").cloned().unwrap_or(Null)),
            ("role", js_str(role)),
            ("name", if include_text { js_str(name) } else { Null }),
            ("backend_node_id", node.get("backendDOMNodeId").cloned().unwrap_or(Null)),
            ("child_ids", node.get("childIds").cloned().unwrap_or(js_arr(vec![]))),
        ]));
    }
    js_obj(vec![("included_text", Bool(include_text)), ("truncated", Bool(nodes.len() > MAX_DOM_NODES)), ("nodes", js_arr(out))])
}

fn network_record(method: &str, params: &Json, include_json: bool, include_ws: bool, link: &mut DebugLink, timeout_ms: u64, limitations: &mut Vec<String>) -> Json {
    let url = params.get("request").ok().and_then(|item| item.get("url").ok()).and_then(text_of)
        .or_else(|| params.get("response").ok().and_then(|item| item.get("url").ok()).and_then(text_of))
        .or_else(|| params.get("url").ok().and_then(text_of))
        .unwrap_or("");
    let request_id = params.get("requestId").and_then(|item| item.text()).unwrap_or("").to_string();
    let mut shape = Null;
    if include_json && method == "Network.responseReceived" {
        let mime = params.get("response").ok().and_then(|item| item.get("mimeType").ok()).and_then(text_of).unwrap_or("");
        if mime.contains("json") && !request_id.is_empty() {
            match link.request("Network.getResponseBody", &js_obj(vec![("requestId", js_str(&request_id))]), timeout_ms) {
                Ok(body) => {
                    let text = body.get("body").and_then(|item| item.text()).unwrap_or("");
                    shape = json_shape(text);
                }
                Err(error) => limitations.push(error),
            }
        }
    }
    let mut ws_shape = Null;
    if include_ws && method == "Network.webSocketFrameReceived" {
        let opcode = params.get("response").ok().and_then(|item| item.get("opcode").ok()).cloned().unwrap_or(Null);
        let payload = params.get("response").ok().and_then(|item| item.get("payloadData").ok()).and_then(text_of).unwrap_or("");
        let (payload_bytes, frame_shape) = websocket_frame_shape(&opcode, payload, limitations);
        ws_shape = js_obj(vec![("opcode", opcode), ("payload_bytes", payload_bytes), ("json_shape", frame_shape)]);
    }
    js_obj(vec![
        ("kind", js_str(method)),
        ("request_id", js_str(&request_id)),
        ("url", js_str(&strip_userinfo(url))),
        ("method", params.get("request").ok().and_then(|item| item.get("method").ok()).cloned().unwrap_or(Null)),
        ("status", params.get("response").ok().and_then(|item| item.get("status").ok()).cloned().unwrap_or(Null)),
        ("json_shape", shape),
        ("websocket_shape", ws_shape),
    ])
}

fn json_shape(text: &str) -> Json {
    let Ok(value) = parse_json(text) else { return Null };
    fn walk(value: &Json, depth: usize) -> Json {
        if depth > 8 {
            return js_str("nested");
        }
        match value {
            Null => js_str("null"),
            Bool(_) => js_str("boolean"),
            Num(_) => js_str("number"),
            Str(_) => js_str("string"),
            Arr(items) => js_obj(vec![("type", js_str("array")), ("length", js_num(items.len() as u64)), ("items", items.first().map(|item| walk(item, depth + 1)).unwrap_or(Null))]),
            Obj(map) => {
                let fields = map.iter().take(64).map(|(key, value)| js_obj(vec![("name", js_str(key)), ("shape", walk(value, depth + 1))])).collect();
                js_obj(vec![("type", js_str("object")), ("fields", js_arr(fields))])
            }
        }
    }
    walk(&value, 0)
}

fn redact_console(params: &Json) -> Json {
    let kind = params.get("type").and_then(|item| item.text()).unwrap_or("");
    js_obj(vec![
        ("type", js_str(kind)),
        ("argument_count", js_num(params.get("args").and_then(|item| item.array()).map(|items| items.len()).unwrap_or(0) as u64)),
    ])
}

fn resource_list(network: &[Json]) -> Json {
    let mut out = Vec::new();
    for item in network {
        if item.get("kind").and_then(|value| value.text()).ok() == Some("Network.responseReceived") {
            out.push(js_obj(vec![
                ("url", item.get("url").cloned().unwrap_or(Null)),
                ("status", item.get("status").cloned().unwrap_or(Null)),
            ]));
        }
    }
    js_arr(out)
}

fn worker_list(value: &Json) -> Json {
    let items = value.get("targetInfos").and_then(|item| item.array()).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in items {
        let kind = item.get("type").and_then(|value| value.text()).unwrap_or("");
        if matches!(kind, "worker" | "service_worker" | "shared_worker") {
            out.push(js_obj(vec![
                ("target_id", item.get("targetId").cloned().unwrap_or(Null)),
                ("type", js_str(kind)),
                ("url", js_str(&strip_userinfo(item.get("url").and_then(|value| value.text()).unwrap_or("")))),
            ]));
        }
    }
    js_arr(out)
}

fn storage_inventory(link: &mut DebugLink, origin: &str, keys: bool, fingerprints: bool, timeout_ms: u64, limitations: &mut Vec<String>) -> Json {
    let cookies = match link.request("Network.getCookies", &js_obj(vec![]), timeout_ms) {
        Ok(value) => {
            let items = value.get("cookies").and_then(|item| item.array()).cloned().unwrap_or_default();
            let mut out = Vec::new();
            for cookie in items {
                let name = cookie.get("name").and_then(|item| item.text()).unwrap_or("");
                let raw = cookie.get("value").and_then(|item| item.text()).unwrap_or("");
                out.push(js_obj(vec![
                    ("name", if keys { js_str(name) } else { Null }),
                    ("domain", cookie.get("domain").cloned().unwrap_or(Null)),
                    ("fingerprint", if fingerprints { js_str(&sha256_hex(format!("{name}={raw}").as_bytes())) } else { Null }),
                    ("value", Null),
                ]));
            }
            js_arr(out)
        }
        Err(error) => {
            limitations.push(error);
            Null
        }
    };
    let mut local_items = Vec::new();
    let mut session_items = Vec::new();
    if keys || fingerprints {
        for security in [false, true] {
            let storage_id = js_obj(vec![("securityOrigin", js_str(origin)), ("isLocalStorage", Bool(security))]);
            match link.request("DOMStorage.getDOMStorageItems", &js_obj(vec![("storageId", storage_id)]), timeout_ms) {
                Ok(value) => {
                    let entries = value.get("entries").and_then(|item| item.array()).cloned().unwrap_or_default();
                    let bucket = if security { &mut local_items } else { &mut session_items };
                    for entry in entries {
                        let Arr(pair) = &entry else { continue };
                        let key = pair.first().and_then(text_of).unwrap_or("");
                        let raw = pair.get(1).and_then(text_of).unwrap_or("");
                        bucket.push(js_obj(vec![
                            ("key", if keys { js_str(key) } else { Null }),
                            ("fingerprint", if fingerprints { js_str(&sha256_hex(raw.as_bytes())) } else { Null }),
                            ("value", Null),
                        ]));
                    }
                }
                Err(error) => limitations.push(error),
            }
        }
    }
    js_obj(vec![
        ("cookies", cookies),
        ("local", js_arr(local_items)),
        ("session", js_arr(session_items)),
        ("values_redacted", Bool(true)),
    ])
}

fn observe_web_session(args: &Json) -> std::result::Result<Json, String> {
    return live_observe_web_session(args);
}

fn sanitize_event(params: &Json) -> Json {
    sanitize_event_with(params, &BTreeMap::new())
}

fn sanitize_event_with(params: &Json, secrets: &BTreeMap<String, String>) -> Json {
    match params {
        Obj(map) => {
            let mut out = BTreeMap::new();
            for (key, value) in map {
                if key == "headers" || key == "postData" {
                    out.insert(key.clone(), js_str("[redacted]"));
                } else {
                    out.insert(key.clone(), sanitize_event_with(value, secrets));
                }
            }
            Obj(out.into())
        }
        Arr(items) => Arr(items.iter().map(|item| sanitize_event_with(item, secrets)).collect()),
        Str(text) => Str(redact_text(text, secrets)),
        other => other.clone(),
    }
}

fn discover_webmcp_tools(args: &Json) -> std::result::Result<Json, String> {
    return live_discover_webmcp(args);
}

fn capture_web_screenshot(args: &Json) -> std::result::Result<Json, String> {
    return live_capture_web_screenshot(args);
}

fn inspect_web_event_listeners(args: &Json) -> std::result::Result<Json, String> {
    return live_inspect_listeners(args);
}

fn observe_web_execution(args: &Json) -> std::result::Result<Json, String> {
    return live_observe_execution(args);
}

fn compare_web_captures(args: &Json) -> std::result::Result<Json, String> {
    return live_compare_web_captures(args);
}

fn side_inspection(value: &Json) -> std::result::Result<Json, String> {
    let map = as_map(value)?;
    if !map.contains_key("inspection") {
        return Err("Missing inspection".into());
    }
    for key in map.keys() {
        if key != "inspection" && key != "webmcp" {
            return Err(format!("Unknown field {key}"));
        }
    }
    let inspection = map.get("inspection").cloned().unwrap_or(Null);
    let mut out = BTreeMap::new();
    out.insert("inspection".into(), payload_of(&inspection));
    if let Some(webmcp) = map.get("webmcp") {
        out.insert("webmcp".into(), if webmcp == &Null { Null } else { payload_of(webmcp) });
    }
    Ok(Obj(out.into()))
}

fn payload_of(value: &Json) -> Json {
    value.get("normalized_result").cloned().unwrap_or_else(|_| value.clone())
}

fn normalization_rules(value: Option<&Json>) -> std::result::Result<Vec<NormRule>, String> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let map = as_map(value)?;
    require_keys(map, &[], &["rules"])?;
    let Some(Arr(items)) = map.get("rules") else { return Ok(Vec::new()) };
    let mut rules = Vec::new();
    for item in items {
        let rule = as_map(item)?;
        require_keys(rule, &["rule_id", "artifacts", "match", "replacement"], &[])?;
        let artifacts = string_list(rule, "artifacts")?;
        if artifacts.is_empty() {
            return Err("artifacts must not be empty".into());
        }
        for artifact in &artifacts {
            if !matches!(artifact.as_str(), "action_state" | "dom" | "accessibility" | "url" | "history" | "storage" | "events") {
                return Err(format!("unknown normalization artifact {artifact}"));
            }
        }
        rules.push(NormRule {
            rule_id: text_field(rule, "rule_id")?.to_string(),
            artifacts,
            pattern: text_field(rule, "match")?.to_string(),
            replacement: match rule.get("replacement") {
                Some(Str(text)) => text.clone(),
                _ => return Err("replacement must be text".into()),
            },
        });
    }
    Ok(rules)
}

struct NormRule {
    rule_id: String,
    artifacts: Vec<String>,
    pattern: String,
    replacement: String,
}

fn finish_compare(operation: &str, kind: &str, before: &Json, after: &Json, rules: &[NormRule], args: &Json) -> Json {
    let applied = js_arr(rules.iter().map(|rule| js_obj(vec![
        ("rule_id", js_str(&rule.rule_id)),
        ("artifacts", js_arr(rule.artifacts.iter().map(|item| js_str(item)).collect())),
        ("match", js_str(&rule.pattern)),
        ("replacement", js_str(&rule.replacement)),
    ])).collect());
    let left = canonical_json(&apply_rules(before, rules));
    let right = canonical_json(&apply_rules(after, rules));
    let mut differences = Vec::new();
    let mut missing = Vec::new();
    diff_json("", &left, &right, &mut differences, &mut missing);
    let mut alignment = Vec::new();
    if kind == "scenario" {
        alignment.extend(align_steps(&left, &right));
    }
    let equality_proven = missing.is_empty()
        && !capture_incomplete(before)
        && !capture_incomplete(after)
        && !capture_incomplete(&left)
        && !capture_incomplete(&right);
    let equal = equality_proven && differences.is_empty() && alignment.is_empty();
    let result = js_obj(vec![
        ("kind", js_str(kind)),
        ("normalization", applied),
        ("differences", js_arr(differences)),
        ("missing", js_arr(missing)),
        ("alignment_failures", js_arr(alignment)),
        ("equal", Bool(equal)),
        ("equality_proven", Bool(equality_proven)),
    ]);
    envelope(operation, args.clone(), result, Vec::new(), vec!["missing or truncated sections do not prove equality".into()])
}

fn capture_incomplete(value: &Json) -> bool {
    if json_marks_truncated(value) {
        return true;
    }
    match value {
        Obj(map) => {
            if map.get("partial") == Some(&Bool(true)) {
                return true;
            }
            if matches!(map.get("status"), Some(Str(status)) if status == "partial" || status == "truncated") {
                return true;
            }
            map.values().any(capture_incomplete)
        }
        Arr(items) => items.iter().any(capture_incomplete),
        _ => false,
    }
}

fn limitation_records_truncation(text: &str) -> bool {
    text.contains("retained debug events reached the count or byte ceiling") || text.contains("source was truncated")
}

fn json_marks_truncated(value: &Json) -> bool {
    match value {
        Obj(map) => map.get("truncated") == Some(&Bool(true)) || map.values().any(json_marks_truncated),
        Arr(items) => items.iter().any(json_marks_truncated),
        Str(text) => limitation_records_truncation(text),
        _ => false,
    }
}

fn apply_rules(value: &Json, rules: &[NormRule]) -> Json {
    match value {
        Obj(map) => {
            let mut out = BTreeMap::new();
            for (key, child) in map {
                let mut next = apply_rules(child, rules);
                if let Str(text) = &next {
                    let mut updated = text.clone();
                    for rule in rules {
                        if rule.artifacts.iter().any(|artifact| key.contains(artifact) || artifact == "url" && key.contains("url")) {
                            updated = updated.replace(&rule.pattern, &rule.replacement);
                        }
                    }
                    next = Str(updated);
                }
                out.insert(key.clone(), next);
            }
            Obj(out.into())
        }
        Arr(items) => Arr(items.iter().map(|item| apply_rules(item, rules)).collect()),
        other => other.clone(),
    }
}

fn diff_json(path: &str, left: &Json, right: &Json, differences: &mut Vec<Json>, missing: &mut Vec<Json>) {
    match (left, right) {
        (Obj(a), Obj(b)) => {
            let keys: BTreeSet<_> = a.keys().chain(b.keys()).cloned().collect();
            for key in keys {
                let next = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                match (a.get(&key), b.get(&key)) {
                    (None, _) | (_, None) => missing.push(js_obj(vec![("path", js_str(&next)), ("reason", js_str("section present on only one side"))])),
                    (Some(l), Some(r)) => diff_json(&next, l, r, differences, missing),
                }
            }
        }
        (Arr(a), Arr(b)) => {
            if a.len() != b.len() {
                differences.push(js_obj(vec![
                    ("path", js_str(path)),
                    ("before_length", js_num(a.len() as u64)),
                    ("after_length", js_num(b.len() as u64)),
                ]));
            }
            for index in 0..a.len().min(b.len()) {
                diff_json(&format!("{path}[{index}]"), &a[index], &b[index], differences, missing);
            }
        }
        (l, r) if l != r => {
            differences.push(js_obj(vec![("path", js_str(path)), ("before", l.clone()), ("after", r.clone())]));
        }
        _ => {}
    }
}

fn align_steps(left: &Json, right: &Json) -> Vec<Json> {
    let left_steps = steps_of(left);
    let right_steps = steps_of(right);
    let mut failures = Vec::new();
    let right_ids: BTreeSet<_> = right_steps.iter().map(|(id, _)| id.clone()).collect();
    for (id, _) in &left_steps {
        if !right_ids.contains(id) {
            failures.push(js_obj(vec![("step_id", js_str(id)), ("reason", js_str("missing from after"))]));
        }
    }
    let left_ids: BTreeSet<_> = left_steps.iter().map(|(id, _)| id.clone()).collect();
    for (id, _) in &right_steps {
        if !left_ids.contains(id) {
            failures.push(js_obj(vec![("step_id", js_str(id)), ("reason", js_str("missing from before"))]));
        }
    }
    failures
}

fn steps_of(value: &Json) -> Vec<(String, Json)> {
    let root = value.get("normalized_result").unwrap_or(value);
    let steps = root.get("steps").or_else(|_| root.get("capture").and_then(|item| item.get("steps")));
    let Ok(items) = steps.and_then(|item| item.array()) else { return Vec::new() };
    items.iter().filter_map(|item| {
        let id = item.get("step_id").and_then(|value| value.text()).unwrap_or("").to_string();
        if id.is_empty() { None } else { Some((id, item.clone())) }
    }).collect()
}

fn compare_web_screenshots(args: &Json) -> std::result::Result<Json, String> {
    return live_compare_web_screenshots(args);
}

struct RgbaImage {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

fn decode_png_artifact(value: &Json) -> std::result::Result<RgbaImage, String> {
    let map = as_map(value)?;
    require_keys(map, &["sha256", "bytes", "media_type", "data_base64"], &[])?;
    let digest = text_field(map, "sha256")?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
        return Err("sha256 must be 64 lowercase hex characters".into());
    }
    let declared = opt_i64(map, "bytes", 0, 1, 9_007_199_254_740_991)?;
    let media = text_field(map, "media_type")?;
    if media != "image/png" {
        return Err("media_type must be image/png".into());
    }
    let bytes = base64_decode(text_field(map, "data_base64")?)?;
    if bytes.len() as i64 != declared {
        return Err("screenshot byte length does not match the artifact".into());
    }
    if sha256_hex(&bytes) != digest {
        return Err("screenshot digest does not match the artifact bytes".into());
    }
    decode_png(&bytes)
}

fn reduce_ratio(mut num: u64, mut den: u64) -> (u64, u64) {
    if den == 0 {
        return (0, 1);
    }
    let mut a = num;
    let mut b = den;
    while b != 0 {
        let next = a % b;
        a = b;
        b = next;
    }
    if a > 0 {
        num /= a;
        den /= a;
    }
    (num, den)
}

fn page_frame_url(link: &mut DebugLink, timeout_ms: u64) -> Option<String> {
    let tree = link.request("Page.getFrameTree", &js_obj(vec![]), timeout_ms).ok()?;
    let url = tree.get("frameTree").ok()?.get("frame").ok()?.get("url").ok()?.text().ok()?;
    let clean = strip_userinfo(url);
    if clean.is_empty() { None } else { Some(clean) }
}

fn sanitized_browser_url(value: &str) -> Json {
    let Some((scheme, rest)) = value.split_once("://") else {
        return js_obj(vec![
            ("url", js_str(value)),
            ("origin", Null),
            ("query_parameter_names", js_arr(vec![])),
            ("redacted", Bool(false)),
        ]);
    };
    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let (authority_and_path, query) = without_fragment.split_once('?').unwrap_or((without_fragment, ""));
    let authority = authority_and_path.split('/').next().unwrap_or("");
    let redacted = authority.contains('@');
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let origin = if matches!(scheme, "http" | "https" | "ws" | "wss") {
        js_str(&format!("{scheme}://{host}"))
    } else {
        Null
    };
    let mut names = Vec::new();
    if !query.is_empty() {
        for part in query.split('&') {
            if part.is_empty() { continue; }
            names.push(js_str(part.split('=').next().unwrap_or("")));
        }
    }
    let url = if redacted {
        let path = authority_and_path.split_once('/').map(|(_, path)| format!("/{path}")).unwrap_or_default();
        let mut cleaned = format!("{scheme}://{host}{path}");
        if let Some(fragment) = rest.split_once('#') {
            if !query.is_empty() { cleaned.push('?'); cleaned.push_str(query); }
            cleaned.push('#');
            cleaned.push_str(fragment.1);
        } else if !query.is_empty() {
            cleaned.push('?');
            cleaned.push_str(query);
        }
        cleaned
    } else {
        value.to_string()
    };
    js_obj(vec![
        ("url", js_str(&url)),
        ("origin", origin),
        ("query_parameter_names", js_arr(names)),
        ("redacted", Bool(redacted)),
    ])
}

fn scenario_artifact_state(kind: &str, capture: Option<&Json>, link: &mut DebugLink, target: &DebugTarget, secrets: &BTreeMap<String, String>, timeout_ms: u64, url: &str) -> Json {
    let requested = capture.and_then(|item| as_map(item).ok()).and_then(|map| map.get(kind)).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
    if kind == "url" {
        return js_obj(vec![("state", js_str("captured")), ("value", sanitized_browser_url(url))]);
    }
    if !requested {
        return js_obj(vec![("state", js_str("not_requested"))]);
    }
    if kind == "screenshot" {
        return match screenshot_from_session(target, timeout_ms) {
            Ok(artifact) => js_obj(vec![("state", js_str("captured")), ("value", artifact)]),
            Err(reason) => js_obj(vec![("state", js_str("missing")), ("reason", js_str(&reason))]),
        };
    }
    if kind == "storage" {
        let origin = origin_of(url).unwrap_or_default();
        let mut notes = Vec::new();
        let inventory = storage_inventory(link, &origin, true, true, timeout_ms, &mut notes);
        let mut fields = vec![
            ("state", js_str("captured")),
            ("value", inventory),
        ];
        if !notes.is_empty() {
            fields.push(("limitations", js_arr(notes.into_iter().map(|item| js_str(&item)).collect())));
        }
        return js_obj(fields);
    }
    let text = match kind {
        "dom" => {
            let value = link.request("Runtime.evaluate", &js_obj(vec![("expression", js_str("document.documentElement ? document.documentElement.outerHTML : ''")), ("returnByValue", Bool(true))]), timeout_ms).ok()
                .and_then(|item| item.get("result").ok().cloned())
                .and_then(|item| item.get("value").ok().cloned());
            value.as_ref().and_then(|item| item.text().ok()).map(|text| redact_text(text, secrets))
        }
        "accessibility" => link.request("Accessibility.getFullAXTree", &js_obj(vec![]), timeout_ms).ok().map(|item| redact_text(&item.string(), secrets)),
        _ => None,
    };
    match text {
        Some(text) => js_obj(vec![
            ("state", js_str("captured")),
            ("value", js_obj(vec![
                ("sha256", js_str(&sha256_hex(text.as_bytes()))),
                ("bytes", js_num(text.len() as u64)),
                ("text", js_str(&text)),
            ])),
        ]),
        None => js_obj(vec![("state", js_str("missing")), ("reason", js_str("the browser did not return this artifact"))]),
    }
}

fn scenario_step(index: i64, step_id: &str, action: &str, status: &str, error: Option<&str>, elapsed_ms: i64, before_url: &str, after_url: &str, capture: Option<&Json>, link: &mut DebugLink, target: &DebugTarget, secrets: &BTreeMap<String, String>, timeout_ms: u64) -> Json {
    let artifacts = js_obj(vec![
        ("screenshot", scenario_artifact_state("screenshot", capture, link, target, secrets, timeout_ms, after_url)),
        ("dom", scenario_artifact_state("dom", capture, link, target, secrets, timeout_ms, after_url)),
        ("accessibility", scenario_artifact_state("accessibility", capture, link, target, secrets, timeout_ms, after_url)),
        ("url", scenario_artifact_state("url", capture, link, target, secrets, timeout_ms, after_url)),
        ("history", scenario_artifact_state("history", capture, link, target, secrets, timeout_ms, after_url)),
        ("storage", scenario_artifact_state("storage", capture, link, target, secrets, timeout_ms, after_url)),
    ]);
    let missing = ["screenshot", "dom", "accessibility", "url", "history", "storage"].into_iter().filter(|kind| artifacts.get(*kind).and_then(|item| item.get("state")).and_then(|item| item.text()).ok() == Some("missing")).map(js_str).collect::<Vec<_>>();
    let failed = status != "completed";
    let mut missing_sections = missing;
    if failed { missing_sections.push(js_str("action")); }
    let completeness = if missing_sections.is_empty() {
        js_obj(vec![("status", js_str("complete")), ("equality_eligible", Bool(true)), ("missing_sections", js_arr(vec![])), ("truncated_sections", js_arr(vec![]))])
    } else {
        js_obj(vec![("status", js_str("incomplete")), ("equality_eligible", Bool(false)), ("missing_sections", js_arr(missing_sections)), ("truncated_sections", js_arr(vec![]))])
    };
    js_obj(vec![
        ("step_index", js_i64(index)),
        ("step_id", js_str(step_id)),
        ("action", js_str(action)),
        ("status", js_str(status)),
        ("elapsed_ms", js_i64(elapsed_ms.max(0))),
        ("before_url", sanitized_browser_url(before_url)),
        ("after_url", sanitized_browser_url(after_url)),
        ("error", error.map(js_str).unwrap_or(Null)),
        ("event_sequence_start", js_num(1)),
        ("event_sequence_end", js_num(0)),
        ("artifacts", artifacts),
        ("completeness", completeness),
    ])
}

fn empty_scenario_events() -> Json {
    js_obj(vec![
        ("retained", js_num(0)),
        ("dropped", js_num(0)),
        ("items", js_arr(vec![])),
        ("omissions", js_obj(vec![
            ("by_kind", js_arr(vec![])),
            ("network_transactions", js_arr(vec![])),
            ("network_transaction_range", Null),
        ])),
    ])
}

fn scenario_wants_network(capture: Option<&Json>) -> bool {
    let Some(capture) = capture else { return false };
    let listed = capture.get("event_families").ok().or_else(|| capture.get("events").ok())
        .and_then(|item| item.array().ok())
        .map(|items| items.iter().any(|item| item.text().ok() == Some("network")))
        .unwrap_or(false);
    let content = capture.get("network_content").ok().or_else(|| capture.get("network").ok());
    let selected = |key: &str| content.and_then(|item| item.get(key).ok()).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
    listed || selected("request_body") || selected("response_body") || selected("header_values")
}

fn json_flag(value: &Json, key: &str) -> bool {
    value.get(key).ok().and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false)
}

fn scenario_body_flags(capture: Option<&Json>) -> (bool, bool, bool) {
    let Some(capture) = capture else { return (false, false, false) };
    let content = capture.get("network_content").ok().or_else(|| capture.get("network").ok());
    let Some(content) = content else { return (false, false, false) };
    (json_flag(content, "request_body"), json_flag(content, "response_body"), json_flag(content, "header_values"))
}

fn header_name_list(headers: &Json) -> Vec<String> {
    let mut names = match headers {
        Obj(map) => map.keys().cloned().collect::<Vec<_>>(),
        Arr(items) => items.iter().filter_map(|item| item.get("name").and_then(|name| name.text()).ok().map(|text| text.to_string())).collect(),
        _ => Vec::new(),
    };
    names.sort();
    names
}

fn header_pairs(headers: &Json) -> Vec<(String, String)> {
    match headers {
        Obj(map) => {
            let mut pairs = map.iter().filter_map(|(name, value)| {
                let text = match value {
                    Str(text) => text.clone(),
                    Num(text) => text.clone(),
                    Bool(flag) => if *flag { "true".into() } else { "false".into() },
                    _ => return None,
                };
                Some((name.clone(), text))
            }).collect::<Vec<_>>();
            pairs.sort_by(|left, right| left.0.cmp(&right.0));
            pairs
        }
        Arr(items) => items.iter().filter_map(|item| {
            let name = item.get("name").and_then(|name| name.text()).ok()?.to_string();
            let value = item.get("value").and_then(|value| value.text()).unwrap_or("").to_string();
            Some((name, value))
        }).collect(),
        _ => Vec::new(),
    }
}

fn network_credential_header(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "authorization" | "proxy-authorization" | "cookie" | "set-cookie")
}

fn header_items(pairs: &[(String, String)], secrets: &BTreeMap<String, String>) -> Json {
    js_arr(pairs.iter().map(|(name, value)| {
        let hidden = network_credential_header(name);
        let shown = if hidden { String::new() } else { redact_text(value, secrets) };
        js_obj(vec![
            ("name", js_str(&redact_text(name, secrets))),
            ("value", if hidden { Null } else { js_str(&shown) }),
            ("redacted", Bool(hidden || shown != *value)),
        ])
    }).collect())
}

fn unix_utc(seconds: f64) -> Option<String> {
    if !seconds.is_finite() || seconds < 0.0 || seconds > 253402300799.0 { return None; }
    let mut whole = seconds.floor() as i64;
    let mut millis = ((seconds - whole as f64) * 1000.0).round() as i64;
    if millis >= 1000 { whole += 1; millis -= 1000; }
    if millis < 0 { millis = 0; }
    let days = whole.div_euclid(86_400);
    let tod = whole.rem_euclid(86_400);
    let hour = tod / 3600;
    let minute = (tod % 3600) / 60;
    let second = tod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 { year += 1; }
    Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"))
}

fn json_elapsed(value: f64) -> Json {
    if !value.is_finite() || value < 0.0 { return js_num(0); }
    if (value - value.round()).abs() < 0.000_5 { return js_i64(value.round() as i64); }
    let text = format!("{value:.3}");
    Num(text.trim_end_matches('0').trim_end_matches('.').to_string())
}

fn cdp_number(value: &Json) -> Option<f64> {
    match value {
        Num(text) => text.parse::<f64>().ok(),
        _ => None,
    }
}

fn cdp_request_id(params: &Json) -> String {
    match params.get("requestId").ok() {
        Some(Str(text)) => text.clone(),
        Some(Num(text)) => text.clone(),
        Some(other) => other.string(),
        None => String::new(),
    }
}

fn step_for_event(index: usize, cuts: &[usize], total: usize, steps: usize) -> i64 {
    if steps == 0 { return 0; }
    for step in 0..steps {
        let start = cuts.get(step).copied().unwrap_or(0);
        let stop = if step + 1 == steps { total } else { cuts.get(step + 1).copied().unwrap_or(total) };
        if index >= start && index < stop { return step as i64; }
    }
    (steps as i64) - 1
}

fn apply_event_ranges(steps: &mut [Json], ranges: &[(i64, i64)]) {
    for (step, (start, end)) in steps.iter_mut().zip(ranges.iter()) {
        if let Obj(map) = step {
            map.insert("event_sequence_start".into(), js_i64(*start));
            map.insert("event_sequence_end".into(), js_i64(*end));
        }
    }
}

struct ScenarioTx {
    id: String,
    cdp_id: String,
    method: String,
    url: String,
    resource_type: String,
    header_names: Vec<String>,
    request_headers: Vec<(String, String)>,
    post_data: Option<String>,
    redirected_from: Option<String>,
    redirect_state: Option<String>,
    request_sequence: i64,
    response_sequence: Option<i64>,
    status: Option<i64>,
    response_headers: Vec<(String, String)>,
    mime: Option<String>,
    timestamp: Option<f64>,
    wall: Option<f64>,
    step: i64,
}

fn network_metadata(tx: &ScenarioTx, secrets: &BTreeMap<String, String>, predecessor: Option<&str>, state: Option<&str>) -> Vec<(&'static str, Json)> {
    let mut fields = vec![
        ("transaction_id", js_str(&tx.id)),
        ("redirected_from_transaction_id", predecessor.map(js_str).unwrap_or(Null)),
    ];
    if let Some(state) = state {
        fields.push(("redirected_from_transaction_state", js_str(state)));
    }
    fields.extend([
        ("method", js_str(&redact_text(&tx.method, secrets))),
        ("url", sanitized_browser_url(&redact_text(&tx.url, secrets))),
        ("resource_type", js_str(&redact_text(&tx.resource_type, secrets))),
        ("header_names", js_arr(tx.header_names.iter().map(|name| js_str(&redact_text(name, secrets))).collect())),
    ]);
    fields
}

fn captured_body(bytes: &[u8], representation: &str, media: Option<&str>, redacted: bool) -> Json {
    let mut fields = vec![
        ("state", js_str("captured")),
        ("representation", js_str(representation)),
        ("encoding", js_str("base64")),
        ("content", js_str(&base64_encode(bytes))),
        ("bytes", js_num(bytes.len() as u64)),
        ("sha256", js_str(&sha256_hex(bytes))),
        ("media_type", media.filter(|text| !text.is_empty()).map(js_str).unwrap_or(Null)),
        ("redacted", Bool(redacted)),
    ];
    if media.is_some() {
        fields.insert(7, ("media_type_source", js_str("content-type-header")));
    }
    js_obj(fields)
}

fn project_scenario_network_events(link: &mut DebugLink, capture: Option<&Json>, secrets: &BTreeMap<String, String>, cuts: &[usize], total: usize, timeout_ms: u64) -> (Json, Vec<(i64, i64)>) {
    let (request_body, response_body, header_values) = scenario_body_flags(capture);
    let steps = cuts.len().saturating_sub(1).max(1);
    let raw = link.events().to_vec();
    let mut items = Vec::new();
    let mut transactions: Vec<ScenarioTx> = Vec::new();
    let mut latest: BTreeMap<String, usize> = BTreeMap::new();
    let mut sequence = 0i64;
    let mut step_last = vec![0i64; steps];
    let mut step_seen = vec![false; steps];
    let push = |items: &mut Vec<Json>, step_last: &mut [i64], step_seen: &mut [bool], sequence: &mut i64, step: i64, event: Json| {
        *sequence += 1;
        let index = step.max(0) as usize;
        if index < step_last.len() {
            step_last[index] = *sequence;
            step_seen[index] = true;
        }
        items.push(event);
        *sequence
    };
    for (index, event) in raw.iter().enumerate() {
        let method = event.get("method").and_then(|item| item.text()).unwrap_or("");
        let params = event.get("params").ok();
        let Some(params) = params else { continue };
        let step = step_for_event(index, cuts, total, steps);
        if method == "Network.requestWillBeSent" {
            let cdp_id = cdp_request_id(params);
            if cdp_id.is_empty() || transactions.len() >= 1024 { continue; }
            let request = params.get("request").ok();
            let url = request.and_then(|item| item.get("url").and_then(|value| value.text()).ok()).unwrap_or("").to_string();
            if url.is_empty() { continue; }
            let http_method = request.and_then(|item| item.get("method").and_then(|value| value.text()).ok()).filter(|text| !text.is_empty()).unwrap_or("GET").to_string();
            let headers = request.and_then(|item| item.get("headers").ok()).unwrap_or(&Null);
            let resource = params.get("type").and_then(|item| item.text()).ok().unwrap_or("other").to_ascii_lowercase();
            let resource = if resource.is_empty() { "other".into() } else { resource };
            let redirect = params.get("redirectResponse").ok().filter(|item| !matches!(item, Null));
            let predecessor = if redirect.is_some() { latest.get(&cdp_id).map(|at| transactions[*at].id.clone()) } else { None };
            let state = if predecessor.is_some() { None } else if redirect.is_some() { Some("unknown") } else { Some("root") };
            let id = format!("request-{}", transactions.len() + 1);
            let post = request.and_then(|item| item.get("postData").and_then(|value| value.text()).ok()).map(|text| text.to_string());
            let tx = ScenarioTx {
                id: id.clone(),
                cdp_id: cdp_id.clone(),
                method: http_method,
                url,
                resource_type: resource,
                header_names: header_name_list(headers),
                request_headers: header_pairs(headers),
                post_data: post,
                redirected_from: predecessor.clone(),
                redirect_state: state.map(|item| item.to_string()),
                request_sequence: 0,
                response_sequence: None,
                status: None,
                response_headers: Vec::new(),
                mime: None,
                timestamp: params.get("timestamp").ok().and_then(cdp_number),
                wall: params.get("wallTime").ok().and_then(cdp_number),
                step,
            };
            let mut fields = vec![("sequence", js_i64(sequence + 1)), ("step_index", js_i64(step)), ("kind", js_str("request"))];
            fields.extend(network_metadata(&tx, secrets, predecessor.as_deref(), state));
            fields.extend([("status", Null), ("failure", Null)]);
            if let Some(stamp) = tx.wall.and_then(unix_utc) {
                fields.push(("observed_at", js_str(&stamp)));
            }
            let assigned = push(&mut items, &mut step_last, &mut step_seen, &mut sequence, step, js_obj(fields));
            let mut stored = tx;
            stored.request_sequence = assigned;
            latest.insert(cdp_id, transactions.len());
            transactions.push(stored);
        } else if method == "Network.responseReceived" {
            let cdp_id = cdp_request_id(params);
            let Some(at) = latest.get(&cdp_id).copied() else { continue };
            let response = params.get("response").ok();
            let status = response.and_then(|item| item.get("status").ok()).and_then(json_i64).unwrap_or(0);
            let headers = response.and_then(|item| item.get("headers").ok()).unwrap_or(&Null);
            let mime = response.and_then(|item| item.get("mimeType").and_then(|value| value.text()).ok()).unwrap_or("").to_string();
            let resource = params.get("type").and_then(|item| item.text()).ok().map(|text| text.to_ascii_lowercase()).filter(|text| !text.is_empty());
            if let Some(resource) = resource { transactions[at].resource_type = resource; }
            transactions[at].status = Some(status);
            transactions[at].response_headers = header_pairs(headers);
            transactions[at].mime = if mime.is_empty() { None } else { Some(mime) };
            if let Some(url) = response.and_then(|item| item.get("url").and_then(|value| value.text()).ok()) {
                if !url.is_empty() { transactions[at].url = url.to_string(); }
            }
            let response_names = header_name_list(headers);
            let tx = &transactions[at];
            let mut fields = vec![("sequence", js_i64(sequence + 1)), ("step_index", js_i64(step)), ("kind", js_str("response"))];
            fields.extend(network_metadata(tx, secrets, tx.redirected_from.as_deref(), tx.redirect_state.as_deref()));
            if let Some(slot) = fields.iter_mut().find(|(key, _)| *key == "header_names") {
                *slot = ("header_names", js_arr(response_names.iter().map(|name| js_str(&redact_text(name, secrets))).collect()));
            }
            fields.extend([("status", js_i64(status)), ("failure", Null)]);
            let assigned = push(&mut items, &mut step_last, &mut step_seen, &mut sequence, step, js_obj(fields));
            transactions[at].response_sequence = Some(assigned);
        } else if method == "Network.loadingFinished" || method == "Network.loadingFailed" {
            let cdp_id = cdp_request_id(params);
            let Some(at) = latest.get(&cdp_id).copied() else { continue };
            let failed = method == "Network.loadingFailed";
            let failure = if failed {
                Some(params.get("errorText").and_then(|item| item.text()).unwrap_or("Unknown request failure").to_string())
            } else { None };
            let end_ts = params.get("timestamp").ok().and_then(cdp_number);
            let started = transactions[at].wall.and_then(unix_utc);
            let elapsed = match (transactions[at].timestamp, end_ts) {
                (Some(start), Some(end)) if end >= start => Some((end - start) * 1000.0),
                _ => None,
            };
            let kind = if failed { "request-failed" } else { "request-finished" };
            let tx = &transactions[at];
            let mut fields = vec![("sequence", js_i64(sequence + 1)), ("step_index", js_i64(step)), ("kind", js_str(kind))];
            fields.extend(network_metadata(tx, secrets, tx.redirected_from.as_deref(), tx.redirect_state.as_deref()));
            fields.push(("status", Null));
            fields.push(("failure", failure.as_deref().map(|text| js_str(&redact_text(text, secrets))).unwrap_or(Null)));
            if let Some(started) = &started { fields.push(("started_at", js_str(started))); }
            if let Some(elapsed) = elapsed { fields.push(("elapsed_ms", json_elapsed(elapsed))); }
            push(&mut items, &mut step_last, &mut step_seen, &mut sequence, step, js_obj(fields));
        }
    }
    let mut content_jobs = Vec::new();
    for tx in &transactions {
        if request_body || header_values {
            content_jobs.push((tx.cdp_id.clone(), tx.id.clone(), tx.request_sequence, tx.step, "request".to_string(), tx.post_data.clone(), tx.request_headers.clone(), None, None));
        }
        if let Some(response_sequence) = tx.response_sequence {
            if response_body || header_values {
                content_jobs.push((tx.cdp_id.clone(), tx.id.clone(), response_sequence, tx.step, "response".to_string(), None, tx.response_headers.clone(), tx.mime.clone(), tx.status));
            }
        }
    }
    for (cdp_id, transaction_id, source_sequence, step, phase, post, headers, mime, status) in content_jobs {
        let include_body = if phase == "request" { request_body } else { response_body };
        let body = if !include_body {
            js_obj(vec![("state", js_str("not_requested"))])
        } else if phase == "request" {
            match post {
                Some(text) => {
                    let bytes = text.as_bytes();
                    let redacted = redact_text(&text, secrets) != text;
                    let stored = if redacted { redact_text(&text, secrets).into_bytes() } else { bytes.to_vec() };
                    captured_body(&stored, "browser-exposed-request-bytes", None, redacted)
                }
                None => js_obj(vec![("state", js_str("not_exposed"))]),
            }
        } else if status.is_none() {
            js_obj(vec![("state", js_str("unavailable")), ("reason", js_str("response-unfinished")), ("message", js_str("The response had not finished at the capture cutoff; no body read or refetch was attempted."))])
        } else {
            match link.request("Network.getResponseBody", &js_obj(vec![("requestId", js_str(&cdp_id))]), timeout_ms.min(5_000)) {
                Ok(value) => {
                    let encoded = value.get("base64Encoded").ok() == Some(&Bool(true));
                    let text = value.get("body").and_then(|item| item.text()).unwrap_or("").to_string();
                    let bytes = if encoded { base64_decode(&text).unwrap_or_default() } else { text.into_bytes() };
                    if bytes.len() > 64 * 1024 {
                        js_obj(vec![
                            ("state", js_str("unavailable")),
                            ("reason", js_str("body-size-limit")),
                            ("message", js_str("Response body exceeded the 65536-byte capture limit.")),
                            ("limit_bytes", js_num(64 * 1024)),
                            ("observed_bytes", js_num(bytes.len() as u64)),
                        ])
                    } else {
                        let redacted_text = String::from_utf8_lossy(&bytes);
                        let redacted = secrets.values().any(|secret| !secret.is_empty() && redacted_text.contains(secret));
                        let stored = if redacted { redact_text(&redacted_text, secrets).into_bytes() } else { bytes };
                        captured_body(&stored, "browser-decoded-response-bytes", mime.as_deref(), redacted)
                    }
                }
                Err(error) => js_obj(vec![
                    ("state", js_str("unavailable")),
                    ("reason", js_str("body-read-failed")),
                    ("message", js_str(&redact_text(&error, secrets))),
                ]),
            }
        };
        let headers_value = if header_values {
            js_obj(vec![("state", js_str("captured")), ("items", header_items(&headers, secrets))])
        } else {
            js_obj(vec![("state", js_str("not_requested"))])
        };
        let event = js_obj(vec![
            ("sequence", js_i64(sequence + 1)),
            ("step_index", js_i64(step)),
            ("kind", js_str("network-content")),
            ("transaction_id", js_str(&transaction_id)),
            ("source_event_sequence", js_i64(source_sequence)),
            ("phase", js_str(&phase)),
            ("headers", headers_value),
            ("body", body),
        ]);
        push(&mut items, &mut step_last, &mut step_seen, &mut sequence, step, event);
    }
    let mut ranges = Vec::new();
    let mut last = 0i64;
    for step in 0..steps {
        let start = last + 1;
        let end = if step_seen.get(step).copied().unwrap_or(false) { step_last[step] } else { last };
        if step_seen.get(step).copied().unwrap_or(false) { last = step_last[step]; }
        ranges.push((start, end));
    }
    let events = js_obj(vec![
        ("retained", js_num(items.len() as u64)),
        ("dropped", js_num(0)),
        ("items", js_arr(items)),
        ("omissions", js_obj(vec![
            ("by_kind", js_arr(vec![])),
            ("network_transactions", js_arr(vec![])),
            ("network_transaction_range", Null),
        ])),
    ]);
    (events, ranges)
}

fn retained_scenario_capture(launched: bool, product: &str, version: &str, start_origin: &str, action_count: usize, secrets: &BTreeMap<String, String>, capture: Option<&Json>, duration_ms: i64, steps: Vec<Json>, events: Json, session_observation: Json, limitations: &[String]) -> Json {
    let network = capture.and_then(|item| item.get("network_content").ok().or_else(|| item.get("network").ok())).cloned().unwrap_or_else(|| js_obj(vec![
        ("request_body", Bool(false)),
        ("response_body", Bool(false)),
        ("header_values", Bool(false)),
    ]));
    let families = capture.and_then(|item| item.get("event_families").ok().or_else(|| item.get("events").ok())).and_then(|item| item.array().ok()).cloned().unwrap_or_default();
    let mut secret_names: Vec<String> = secrets.keys().cloned().collect();
    secret_names.sort();
    let missing: Vec<Json> = if launched { Vec::new() } else { vec![js_str("events")] };
    let completeness = if missing.is_empty() && steps.iter().all(|step| step.get("status").and_then(|item| item.text()).ok() == Some("completed") && step.get("completeness").and_then(|item| item.get("status")).and_then(|item| item.text()).ok() == Some("complete")) {
        js_obj(vec![("status", js_str("complete")), ("equality_eligible", Bool(true)), ("missing_sections", js_arr(vec![])), ("truncated_sections", js_arr(vec![]))])
    } else {
        let mut sections = missing;
        for step in &steps {
            if let Ok(items) = step.get("completeness").and_then(|item| item.get("missing_sections")).and_then(|item| item.array()) {
                sections.extend(items.iter().cloned());
            }
        }
        js_obj(vec![("status", js_str("incomplete")), ("equality_eligible", Bool(false)), ("missing_sections", js_arr(sections)), ("truncated_sections", js_arr(vec![]))])
    };
    js_obj(vec![
        ("browser", js_obj(vec![
            ("mode", js_str(if launched { "launch" } else { "connect" })),
            ("process_ownership", js_str(if launched { "provider-owned" } else { "external" })),
            ("cleanup", js_str(if launched { "terminated-owned-process" } else { "disconnected-external" })),
            ("product", js_str(product)),
            ("version", js_str(version)),
        ])),
        ("scenario", js_obj(vec![
            ("start_origin", js_str(start_origin)),
            ("action_count", js_num(action_count as u64)),
            ("secret_references", js_arr(secret_names.into_iter().map(|item| js_str(&item)).collect())),
            ("network_content", network),
            ("event_families", js_arr(families)),
            ("limits", js_obj(vec![
                ("max_events", js_num(10_000)),
                ("max_event_allocation_bytes", js_num(4 * 1024 * 1024)),
                ("max_total_event_allocation_bytes", js_num(16 * 1024 * 1024)),
                ("max_network_transactions", js_num(1024)),
                ("max_network_body_bytes", js_num(64 * 1024)),
                ("max_network_body_allocation_bytes", js_num(1024 * 1024)),
                ("max_network_header_allocation_bytes", js_num(1024 * 1024)),
                ("max_network_metadata_allocation_bytes", js_num(1024 * 1024)),
            ])),
        ])),
        ("duration_ms", js_i64(duration_ms.max(0))),
        ("steps", js_arr(steps)),
        ("events", events),
        ("session_observation", session_observation),
        ("completeness", completeness),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ])
}

fn scenario_capture_evidence(args: &Json, result: &Json, limitations: &[String]) -> Json {
    let mut evidence_limits = limitations.to_vec();
    evidence_limits.push("Browser host platform and architecture were not observed.".into());
    let provider = js_obj(vec![
        ("id", js_str("rea-playwright-browser-scenario")),
        ("name", js_str("REA Playwright browser scenario capture provider")),
        ("version", js_str("1")),
    ]);
    let product = result.get("browser").and_then(|item| item.get("product")).and_then(|item| item.text()).unwrap_or("browser");
    let version = result.get("browser").and_then(|item| item.get("version")).and_then(|item| item.text()).unwrap_or("0");
    let owned = result.get("browser").and_then(|item| item.get("process_ownership")).and_then(|item| item.text()).ok() == Some("provider-owned");
    let environment = js_obj(vec![
        ("id", js_str(&format!("{product}@{version}"))),
        ("platform", js_str("unknown")),
        ("architecture", js_str("unknown")),
        ("isolation", js_str(if owned { "process" } else { "none" })),
    ]);
    let mut parameters = args.clone();
    if let Obj(map) = &mut parameters {
        map.insert("scenario_sha256".into(), js_str(&canonical_digest(args)));
    }
    let subject_identity = js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("not-observed"))]);
    let subject = js_obj(vec![("identity", subject_identity.clone()), ("name", Null), ("local_path", Null)]);
    let limits = js_arr(evidence_limits.iter().map(|item| js_str(item)).collect());
    let semantic = js_obj(vec![
        ("subject", subject_identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.browser-scenario-capture")),
        ("operation", js_str("capture_browser_scenario")),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js_str("observed")),
        ("authority", js_str("controlled-replay")),
        ("environment", environment.clone()),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", js_arr(vec![])),
        ("evidence_links", js_arr(vec![])),
    ]);
    let body = js_obj(vec![
        ("evidence_id", js_str(&format!("ev_{}", canonical_digest(&semantic)))),
        ("evidence_format", js_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.browser-scenario-capture")),
        ("operation", js_str("capture_browser_scenario")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js_str("observed")),
        ("authority", js_str("controlled-replay")),
        ("environment", environment),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", js_arr(vec![])),
        ("evidence_links", js_arr(vec![])),
    ]);
    remember_evidence(&body);
    body
}

fn capture_browser_scenario(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["browser", "start_url", "actions"], &["environment", "storage", "secrets", "capture", "command_timeout_ms", "detail"])?;
    let detail = opt_text(map, "detail")?.unwrap_or("complete");
    if !matches!(detail, "complete" | "summary") {
        return Err("detail must be complete or summary".into());
    }
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let browser = as_map(map.get("browser").ok_or("Missing browser")?)?;
    let start = as_map(map.get("start_url").ok_or("Missing start_url")?)?;
    let secrets = load_secrets(map.get("secrets"))?;
    let start_url = build_start_url(start, &secrets)?;
    let start_origin = origin_of(&start_url).ok_or("start_url must be an http or https URL")?;
    if !start_url.starts_with("http://") && !start_url.starts_with("https://") {
        return Err("start_url must be an http or https URL".into());
    }
    let actions = map.get("actions").and_then(|item| item.array().ok()).ok_or("actions must be an array")?;
    validate_actions(actions, &start_origin, &secrets)?;
    let mode = browser_mode(browser)?;
    let mut owned = None;
    let (endpoint, target_id, launch_limitations) = match &mode {
        BrowserMode::Connect { endpoint, target_id } => {
            parse_endpoint(endpoint, false)?;
            if target_id.is_empty() {
                return Err("target_id is empty".into());
            }
            (endpoint.clone(), target_id.clone(), Vec::new())
        }
        BrowserMode::Launch { executable, headless } => {
            let session = start_external_browser(executable, *headless)?;
            let pair = (session.endpoint.clone(), session.target_id.clone(), session.limitations.clone());
            owned = Some(session);
            pair
        }
    };
    let launched = matches!(browser_mode(browser)?, BrowserMode::Launch { .. });
    let outcome: std::result::Result<(Json, Vec<String>), String> = (|| {
        let started = Instant::now();
        let product_text = discovery_documents(&endpoint, command_ms.min(5_000)).ok().map(|(facts, _, _)| facts.product).unwrap_or_else(|| "browser/0".into());
        let (product, version) = product_text.split_once('/').map(|(left, right)| (left.to_string(), right.to_string())).unwrap_or_else(|| (product_text.clone(), product_text));
        let targets = list_debug_targets(&endpoint, DISCOVERY_DEFAULT_MS)?;
        let target = find_target(&targets, &target_id)?.clone();
        let mut link = connect_debug(&target.websocket, command_ms)?;
        let mut limitations = launch_limitations;
        apply_environment(&mut link, map.get("environment"), command_ms, &mut limitations);
        apply_storage(&mut link, map.get("storage"), &start_origin, &secrets, command_ms, &mut limitations)?;
        link.request("Page.enable", &js_obj(vec![]), command_ms)?;
        link.request("Network.enable", &js_obj(vec![]), command_ms)?;
        link.request("DOM.enable", &js_obj(vec![]), command_ms)?;
        link.request("Runtime.enable", &js_obj(vec![]), command_ms)?;
        let mut blocked = Vec::new();
        link.request("Fetch.enable", &js_obj(vec![("patterns", js_arr(vec![js_obj(vec![("urlPattern", js_str("*"))])]))]), command_ms)
            .map_err(|error| format!("request interception was not armed: {error}"))?;
        let navigated = link.request("Page.navigate", &js_obj(vec![("url", js_str(&start_url))]), command_ms)?;
        if let Some(error) = navigation_failure(&navigated) {
            return Err(error);
        }
        let page_url = |link: &mut DebugLink| page_frame_url(link, command_ms).unwrap_or_else(|| start_url.clone());
        let mut current = redact_text(&page_url(&mut link), &secrets);
        let mut steps = Vec::new();
        let mut step_cuts = vec![0usize];
        steps.push(scenario_step(0, "scenario_start", "goto_start", "completed", None, started.elapsed().as_millis() as i64, &redact_text(&start_url, &secrets), &current, map.get("capture"), &mut link, &target, &secrets, command_ms));
        step_cuts.push(link.events().len());
        let mut stop = false;
        for (offset, action) in actions.iter().enumerate() {
            let before = current.clone();
            let action_started = Instant::now();
            if stop {
                steps.push(scenario_step(offset as i64 + 1, action.get("step_id").and_then(|item| item.text()).unwrap_or("step"), action.get("action").and_then(|item| item.text()).unwrap_or("action"), "cancelled", Some("an earlier action did not complete"), 0, &before, &before, map.get("capture"), &mut link, &target, &secrets, command_ms));
                step_cuts.push(link.events().len());
                continue;
            }
            match run_browser_action(&mut link, action, &start_origin, &secrets, command_ms, &mut blocked) {
                Ok(_) => {
                    current = redact_text(&page_url(&mut link), &secrets);
                    let step_id = action.get("step_id").and_then(|item| item.text()).unwrap_or("step");
                    let name = action.get("action").and_then(|item| item.text()).unwrap_or("action");
                    steps.push(scenario_step(offset as i64 + 1, step_id, name, "completed", None, action_started.elapsed().as_millis() as i64, &before, &current, map.get("capture"), &mut link, &target, &secrets, command_ms));
                }
                Err(error) => {
                    let step_id = action.get("step_id").and_then(|item| item.text()).unwrap_or("step");
                    let name = action.get("action").and_then(|item| item.text()).unwrap_or("action");
                    steps.push(scenario_step(offset as i64 + 1, step_id, name, "failed", Some(&error), action_started.elapsed().as_millis() as i64, &before, &before, map.get("capture"), &mut link, &target, &secrets, command_ms));
                    stop = true;
                }
            }
            step_cuts.push(link.events().len());
        }
        drain_blocked(&mut link, &start_origin, &secrets, command_ms, &mut blocked);
        let event_len = link.events().len();
        let events = if scenario_wants_network(map.get("capture")) {
            let (events, ranges) = project_scenario_network_events(&mut link, map.get("capture"), &secrets, &step_cuts, event_len, command_ms);
            apply_event_ranges(&mut steps, &ranges);
            events
        } else {
            empty_scenario_events()
        };
        let _ = blocked;
        let session_observation = collect_scenario_capture(&mut link, map.get("capture"), &target, &secrets, command_ms, &mut limitations)?;
        link.close_link();
        let result = retained_scenario_capture(launched, &product, &version, &start_origin, actions.len(), &secrets, map.get("capture"), started.elapsed().as_millis() as i64, steps, events, session_observation, &limitations);
        Ok((result, limitations))
    })();
    let shutdown_error = owned.as_mut().and_then(|session| session.shutdown().err());
    drop(owned);
    let (result, mut limitations) = outcome?;
    if let Some(error) = shutdown_error {
        limitations.push(format!("in-process session cleanup failed: {error}"));
    }
    let full = scenario_capture_evidence(args, &result, &limitations);
    if detail == "summary" {
        return Ok(scenario_summary("capture_browser_scenario", &full));
    }
    Ok(full)
}

enum BrowserMode {
    Connect { endpoint: String, target_id: String },
    Launch { executable: String, headless: bool },
}

fn browser_mode(map: &BTreeMap<String, Json>) -> std::result::Result<BrowserMode, String> {
    let mode = opt_text(map, "mode")?.unwrap_or(if map.contains_key("cdp_endpoint") { "connect" } else { "launch" });
    match mode {
        "connect" => Ok(BrowserMode::Connect {
            endpoint: text_field(map, "cdp_endpoint")?.to_string(),
            target_id: text_field(map, "target_id")?.to_string(),
        }),
        "launch" => {
            let executable = text_field(map, "executable_path")?.to_string();
            if !std::path::Path::new(&executable).is_absolute() {
                return Err("executable_path must be absolute".into());
            }
            let headless = opt_bool(map, "headless", true)?;
            Ok(BrowserMode::Launch { executable, headless })
        }
        other => Err(format!("browser.mode {other} is not connect or launch")),
    }
}

struct OwnedSession {
    port: u16,
    endpoint: String,
    target_id: String,
    limitations: Vec<String>,
    shutdown_flag: std::sync::Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    child: Option<std::process::Child>,
    profile: Option<std::path::PathBuf>,
}

#[cfg(windows)]
fn windows_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    use std::mem::zeroed;
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let handle = unsafe { OpenProcess(0x1000, 0, process_id) };
    if handle == 0 {
        let error = unsafe { GetLastError() };
        if error == 87 { return Ok(None); }
        return Err(format!("OpenProcess for process {process_id} failed with Windows error {error}"));
    }
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    let error = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    unsafe { CloseHandle(handle); }
    if ok == 0 { return Err(format!("GetProcessTimes for process {process_id} failed with Windows error {error}")); }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    Ok(Some(format!("windows-creation-filetime:{ticks}")))
}

#[cfg(windows)]
fn snapshot_windows_process_tree(root_pid: u32) -> std::result::Result<Vec<(u32, String, usize)>, String> {
    use std::mem::{size_of, zeroed};
    type Handle = isize;
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        thread_count: u32,
        parent_process_id: u32,
        base_priority: i32,
        flags: u32,
        image_name: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }
    struct SnapshotHandle(Handle);
    impl Drop for SnapshotHandle { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }

    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == -1 { return Err(format!("CreateToolhelp32Snapshot failed with Windows error {}", unsafe { GetLastError() })); }
    let snapshot = SnapshotHandle(raw);
    let mut entry: ProcessEntry32W = unsafe { zeroed() };
    entry.size = size_of::<ProcessEntry32W>() as u32;
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        let error = unsafe { GetLastError() };
        if error == 18 { return Ok(Vec::new()); }
        return Err(format!("Process32FirstW failed with Windows error {error}"));
    }
    let mut parents = BTreeMap::new();
    loop {
        parents.insert(entry.process_id, entry.parent_process_id);
        entry.size = size_of::<ProcessEntry32W>() as u32;
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            let error = unsafe { GetLastError() };
            if error != 18 { return Err(format!("Process32NextW failed with Windows error {error}")); }
            break;
        }
    }
    let mut depths = BTreeMap::from([(root_pid, 0usize)]);
    loop {
        let before = depths.len();
        for (process_id, parent_process_id) in &parents {
            if depths.contains_key(process_id) { continue; }
            if let Some(parent_depth) = depths.get(parent_process_id) {
                depths.insert(*process_id, parent_depth.saturating_add(1));
            }
        }
        if depths.len() == before { break; }
    }
    let mut tree = Vec::new();
    for (process_id, depth) in depths {
        let Some(identity) = windows_process_identity(process_id)? else { continue };
        tree.push((process_id, identity, depth));
    }
    tree.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| right.0.cmp(&left.0)));
    Ok(tree)
}

#[cfg(windows)]
fn terminate_windows_process_if_identity(process_id: u32, expected_identity: &str) -> std::result::Result<(), String> {
    use std::mem::zeroed;
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let handle = unsafe { OpenProcess(0x0010_1001, 0, process_id) };
    if handle == 0 {
        let error = unsafe { GetLastError() };
        if error == 87 { return Ok(()); }
        return Err(format!("OpenProcess for owned descendant {process_id} failed with Windows error {error}"));
    }
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        let error = unsafe { GetLastError() };
        unsafe { CloseHandle(handle); }
        return Err(format!("GetProcessTimes for owned descendant {process_id} failed with Windows error {error}"));
    }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    if format!("windows-creation-filetime:{ticks}") != expected_identity { unsafe { CloseHandle(handle); } return Ok(()); }
    let ok = unsafe { TerminateProcess(handle, 1) };
    let error = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    let wait = unsafe { WaitForSingleObject(handle, 2_000) };
    let wait_error = if wait == u32::MAX { unsafe { GetLastError() } } else { 0 };
    unsafe { CloseHandle(handle); }
    if ok == 0 {
        if error == 5 && wait == 0 { return Ok(()); }
        return Err(format!("TerminateProcess for owned descendant {process_id} failed with Windows error {error}"));
    }
    if wait != 0 { return Err(format!("waiting for owned descendant {process_id} failed (result {wait}, Windows error {wait_error})")); }
    Ok(())
}

#[cfg(windows)]
fn create_windows_kill_on_close_job() -> std::result::Result<isize, String> {
    use std::ffi::c_void;
    use std::mem::zeroed;
    #[repr(C)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }
    #[repr(C)]
    struct IoCounters { read_operation_count: u64, write_operation_count: u64, other_operation_count: u64, read_transfer_count: u64, write_transfer_count: u64, other_transfer_count: u64 }
    #[repr(C)]
    struct ExtendedLimitInformation {
        basic_limit_information: BasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> isize;
        fn SetInformationJobObject(job: isize, class: u32, information: *const c_void, length: u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
    if job == 0 { return Err(format!("CreateJobObjectW failed with Windows error {}", unsafe { GetLastError() })); }
    let mut limits: ExtendedLimitInformation = unsafe { zeroed() };
    limits.basic_limit_information.limit_flags = 0x0000_2000;
    let configured = unsafe { SetInformationJobObject(job, 9, &limits as *const ExtendedLimitInformation as *const c_void, std::mem::size_of::<ExtendedLimitInformation>() as u32) };
    if configured == 0 {
        let error = unsafe { GetLastError() };
        unsafe { CloseHandle(job); }
        return Err(format!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed with Windows error {error}"));
    }
    Ok(job)
}

#[cfg(windows)]
fn assign_windows_process_to_job(job: isize, process_id: u32, expected_identity: &str) -> std::result::Result<bool, String> {
    use std::mem::zeroed;
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let Some(current_identity) = windows_process_identity(process_id)? else { return Ok(false) };
    if current_identity != expected_identity { return Ok(false); }
    let process = unsafe { OpenProcess(0x1101, 0, process_id) };
    if process == 0 {
        let error = unsafe { GetLastError() };
        if error == 87 { return Ok(false); }
        return Err(format!("OpenProcess for Job Object assignment to {process_id} failed with Windows error {error}"));
    }
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        let error = unsafe { GetLastError() };
        unsafe { CloseHandle(process); }
        return Err(format!("GetProcessTimes before Job Object assignment to {process_id} failed with Windows error {error}"));
    }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    if format!("windows-creation-filetime:{ticks}") != expected_identity { unsafe { CloseHandle(process); } return Ok(false); }
    let assigned = unsafe { AssignProcessToJobObject(job, process) };
    let error = if assigned == 0 { unsafe { GetLastError() } } else { 0 };
    unsafe { CloseHandle(process); }
    if assigned == 0 {
        if windows_process_identity(process_id)?.as_deref() != Some(expected_identity) { return Ok(false); }
        return Err(format!("AssignProcessToJobObject for owned process {process_id} failed with Windows error {error}"));
    }
    Ok(true)
}

#[cfg(windows)]
fn kill_owned_child(child: &mut std::process::Child) -> std::result::Result<Vec<(u32, String)>, String> {
    #[cfg(windows)]
    {
        let root_pid = child.id();
        let mut failures = Vec::new();
        let mut recorded = BTreeMap::<u32, (String, usize)>::new();
        let mut assigned = BTreeSet::<(u32, String)>::new();
        let mut tree = match snapshot_windows_process_tree(root_pid) {
            Ok(tree) => tree,
            Err(error) => { failures.push(error); Vec::new() },
        };
        for (process_id, identity, depth) in &tree { recorded.insert(*process_id, (identity.clone(), *depth)); }

        let job = match create_windows_kill_on_close_job() {
            Ok(job) => Some(job),
            Err(error) => { failures.push(error); None },
        };
        if let Some(job_handle) = job {
            if let Some((_, identity, _)) = tree.iter().find(|(process_id, _, _)| *process_id == root_pid) {
                match assign_windows_process_to_job(job_handle, root_pid, identity) {
                    Ok(true) => { assigned.insert((root_pid, identity.clone())); }
                    Ok(false) => {}
                    Err(error) => failures.push(error),
                }
            }
            for (process_id, identity, _) in tree.iter().filter(|(process_id, _, _)| *process_id != root_pid) {
                match assign_windows_process_to_job(job_handle, *process_id, identity) {
                    Ok(true) => { assigned.insert((*process_id, identity.clone())); }
                    Ok(false) => {}
                    Err(error) => failures.push(error),
                }
            }
            let mut stable_rounds = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);
            while stable_rounds < 2 && Instant::now() < deadline {
                tree = match snapshot_windows_process_tree(root_pid) {
                    Ok(tree) => tree,
                    Err(error) => { failures.push(error); break; },
                };
                let mut newly_assigned = false;
                for (process_id, identity, depth) in &tree {
                    recorded.insert(*process_id, (identity.clone(), *depth));
                    if assigned.contains(&(*process_id, identity.clone())) { continue; }
                    match assign_windows_process_to_job(job_handle, *process_id, identity) {
                        Ok(true) => { assigned.insert((*process_id, identity.clone())); newly_assigned = true; }
                        Ok(false) => {}
                        Err(error) => failures.push(error),
                    }
                }
                if newly_assigned { stable_rounds = 0; } else { stable_rounds += 1; }
                if stable_rounds < 2 { thread::sleep(Duration::from_millis(50)); }
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn TerminateJobObject(job: isize, exit_code: u32) -> i32;
                fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
                fn CloseHandle(handle: isize) -> i32;
                fn GetLastError() -> u32;
            }
            if unsafe { TerminateJobObject(job_handle, 1) } == 0 {
                failures.push(format!("TerminateJobObject failed with Windows error {}", unsafe { GetLastError() }));
            }
            let wait = unsafe { WaitForSingleObject(job_handle, 5_000) };
            if wait != 0 {
                let error = if wait == u32::MAX { unsafe { GetLastError() } } else { 0 };
                failures.push(format!("waiting for owned process Job Object failed (result {wait}, Windows error {error})"));
            }
            if unsafe { CloseHandle(job_handle) } == 0 {
                failures.push(format!("closing owned process Job Object failed with Windows error {}", unsafe { GetLastError() }));
            }
        }

        let mut ordered: Vec<_> = recorded.iter().map(|(process_id, (identity, depth))| (*process_id, identity.clone(), *depth)).collect();
        ordered.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| right.0.cmp(&left.0)));
        for (process_id, identity, _) in &ordered {
            if let Err(error) = terminate_windows_process_if_identity(*process_id, identity) { failures.push(error); }
        }
        match child.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(error) = child.kill() {
                    match child.try_wait() {
                        Ok(Some(_)) => {}
                        _ => failures.push(format!("terminating owned root process {root_pid} failed: {error}")),
                    }
                }
            }
            Err(error) => failures.push(format!("checking owned root process {root_pid} failed: {error}")),
        }
        if let Err(error) = child.wait() { failures.push(format!("waiting for owned root process {root_pid} failed: {error}")); }

        let verify_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let current = match snapshot_windows_process_tree(root_pid) {
                Ok(tree) => tree,
                Err(error) => { failures.push(error); break; },
            };
            let mut live = Vec::new();
            for (process_id, identity, depth) in current {
                recorded.insert(process_id, (identity.clone(), depth));
                live.push((process_id, identity, depth));
            }
            if live.is_empty() { break; }
            if Instant::now() >= verify_deadline {
                failures.push(format!("owned Windows process tree rooted at {root_pid} remained after cleanup"));
                break;
            }
            for (process_id, identity, _) in live {
                if let Err(error) = terminate_windows_process_if_identity(process_id, &identity) { failures.push(error); }
            }
            thread::sleep(Duration::from_millis(50));
        }
        let recorded: Vec<_> = recorded.into_iter().map(|(process_id, (identity, _))| (process_id, identity)).collect();
        if failures.is_empty() { Ok(recorded) } else { Err(failures.join("; ")) }
    }
}

#[cfg(unix)]
#[derive(Clone)]
struct PosixProcessRecord {
    process_id: u32,
    parent_process_id: u32,
    process_group_id: u32,
    state: String,
    identity: String,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn snapshot_posix_processes() -> std::result::Result<BTreeMap<u32, PosixProcessRecord>, String> {
    let mut processes = BTreeMap::new();
    let entries = std::fs::read_dir("/proc")
        .map_err(|error| format!("cannot enumerate POSIX processes for owned-child cleanup: {error}"))?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_text) = file_name.to_str() else { continue };
        let Ok(process_id) = pid_text.parse::<u32>() else { continue };
        let Ok(text) = std::fs::read_to_string(format!("/proc/{process_id}/stat")) else { continue };
        let Some(close) = text.rfind(')') else { continue };
        let fields: Vec<&str> = text[close + 1..].split_whitespace().collect();
        if fields.len() < 20 { continue; }
        let (state, parent, group, start) = (fields[0], fields[1], fields[2], fields[19]);
        let (Ok(parent_process_id), Ok(process_group_id)) = (parent.parse::<u32>(), group.parse::<u32>()) else { continue };
        processes.insert(process_id, PosixProcessRecord {
            process_id,
            parent_process_id,
            process_group_id,
            state: state.to_string(),
            identity: format!("posix-start:{start}"),
        });
    }
    Ok(processes)
}

#[cfg(target_os = "macos")]
fn snapshot_posix_processes() -> std::result::Result<BTreeMap<u32, PosixProcessRecord>, String> {
    use std::ffi::c_char;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    #[repr(C)]
    struct ProcBsdInfo {
        flags: u32,
        status: u32,
        exit_status: u32,
        process_id: u32,
        parent_process_id: u32,
        uid: u32,
        gid: u32,
        real_uid: u32,
        real_gid: u32,
        saved_uid: u32,
        saved_gid: u32,
        reserved: u32,
        command: [c_char; 16],
        name: [c_char; 32],
        file_count: u32,
        process_group_id: u32,
        job_control_count: u32,
        terminal_device: u32,
        terminal_process_group_id: u32,
        nice: i32,
        start_seconds: u64,
        start_microseconds: u64,
    }

    #[link(name = "proc")]
    extern "C" {
        fn proc_listpids(kind: u32, type_info: u32, buffer: *mut c_void, buffer_size: i32) -> i32;
        fn proc_pidinfo(process_id: i32, flavor: i32, argument: u64, buffer: *mut c_void, buffer_size: i32) -> i32;
    }

    let mut processes = BTreeMap::new();
    for _ in 0..4 {
        let required = unsafe { proc_listpids(1, 0, std::ptr::null_mut(), 0) };
        if required < 0 { return Err("cannot enumerate POSIX processes for owned-child cleanup: proc_listpids failed".into()); }
        if required == 0 { return Err("cannot enumerate POSIX processes for owned-child cleanup: proc_listpids returned 0 while sizing the process inventory".into()); }
        let mut pids = vec![0i32; (required as usize / size_of::<i32>()).saturating_add(64)];
        let bytes = unsafe { proc_listpids(1, 0, pids.as_mut_ptr() as *mut c_void, (pids.len() * size_of::<i32>()) as i32) };
        if bytes < 0 { return Err("cannot enumerate POSIX processes for owned-child cleanup: proc_listpids failed".into()); }
        if bytes == 0 { return Err("cannot enumerate POSIX processes for owned-child cleanup: proc_listpids returned 0 while reading the process inventory".into()); }
        if bytes as usize >= pids.len() * size_of::<i32>() { continue; }
        pids.truncate(bytes as usize / size_of::<i32>());
        for raw_pid in pids.into_iter().filter(|pid| *pid > 0) {
            let process_id = raw_pid as u32;
            let mut info: ProcBsdInfo = unsafe { zeroed() };
            let count = unsafe { proc_pidinfo(raw_pid, 3, 0, &mut info as *mut ProcBsdInfo as *mut c_void, size_of::<ProcBsdInfo>() as i32) };
            if count <= 0 { continue; }
            processes.insert(process_id, PosixProcessRecord {
                process_id,
                parent_process_id: info.parent_process_id,
                process_group_id: info.process_group_id,
                state: info.status.to_string(),
                identity: format!("posix-start:{}:{}", info.start_seconds, info.start_microseconds),
            });
        }
        return Ok(processes);
    }
    Err("cannot enumerate POSIX processes for owned-child cleanup: the process inventory changed repeatedly while using proc_listpids".into())
}

#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos"), not(target_os = "android")))]
fn snapshot_posix_processes() -> std::result::Result<BTreeMap<u32, PosixProcessRecord>, String> {
    let output = std::process::Command::new("ps").args(["-ww", "-A", "-o", "pid=,ppid=,pgid=,state=,lstart="]).output()
        .map_err(|error| format!("cannot enumerate POSIX processes for owned-child cleanup: {error}"))?;
    if !output.status.success() { return Err(format!("ps process snapshot exited with {}", output.status)); }
    let text = String::from_utf8(output.stdout).map_err(|_| "ps process snapshot output is not UTF-8")?;
    let mut processes = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(parent), Some(group), Some(state)) = (fields.next(), fields.next(), fields.next(), fields.next()) else { continue };
        let (Ok(process_id), Ok(parent_process_id), Ok(process_group_id)) = (pid.parse::<u32>(), parent.parse::<u32>(), group.parse::<u32>()) else { continue };
        let start: Vec<_> = fields.collect();
        if start.len() < 5 { continue; }
        processes.insert(process_id, PosixProcessRecord {
            process_id,
            parent_process_id,
            process_group_id,
            state: state.to_string(),
            identity: format!("posix-start:{}", start.join(" ")),
        });
    }
    Ok(processes)
}

#[cfg(unix)]
fn posix_descendant_tree(root_pid: u32, processes: &BTreeMap<u32, PosixProcessRecord>) -> Vec<(PosixProcessRecord, usize)> {
    let mut depths = BTreeMap::from([(root_pid, 0usize)]);
    loop {
        let before = depths.len();
        for process in processes.values() {
            if depths.contains_key(&process.process_id) { continue; }
            if let Some(parent_depth) = depths.get(&process.parent_process_id) {
                depths.insert(process.process_id, parent_depth.saturating_add(1));
            }
        }
        if depths.len() == before { break; }
    }
    let mut tree: Vec<_> = depths.into_iter().filter_map(|(process_id, depth)| processes.get(&process_id).cloned().map(|process| (process, depth))).collect();
    tree.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.0.process_id.cmp(&left.0.process_id)));
    tree
}

#[cfg(unix)]
fn posix_process_is_gone(process: &PosixProcessRecord) -> bool {
    process.state.starts_with('Z') || process.state.starts_with('X') || process.state.eq_ignore_ascii_case("dead")
}

#[cfg(unix)]
fn signal_posix_process_if_identity(expected: &PosixProcessRecord) -> std::result::Result<(), String> {
    let current = snapshot_posix_processes()?;
    let Some(process) = current.get(&expected.process_id) else { return Ok(()) };
    if process.identity != expected.identity || posix_process_is_gone(process) { return Ok(()); }
    let pid = i32::try_from(expected.process_id).map_err(|_| format!("process id {} is out of range for kill(2)", expected.process_id))?;
    if unsafe { posix_kill(pid, 9) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(3) { return Ok(()); }
        return Err(format!("kill(2) failed for owned process {}: {error}", expected.process_id));
    }
    Ok(())
}

#[cfg(unix)]
fn kill_owned_child(child: &mut std::process::Child) -> std::result::Result<Vec<(u32, String)>, String> {
    let root_pid = child.id();
    let root_i32 = i32::try_from(root_pid).map_err(|_| format!("owned root process id {root_pid} is out of range"))?;
    let mut failures = Vec::new();
    let mut recorded = BTreeMap::<u32, (PosixProcessRecord, usize)>::new();
    let mut processes = match snapshot_posix_processes() {
        Ok(processes) => processes,
        Err(error) => { failures.push(error); BTreeMap::new() },
    };
    let initial_tree = posix_descendant_tree(root_pid, &processes);
    for (process, depth) in &initial_tree { recorded.insert(process.process_id, (process.clone(), *depth)); }
    let dedicated_group = processes.get(&root_pid).filter(|process| process.process_group_id == root_pid).map(|process| process.process_group_id);
    let deadline = Instant::now() + Duration::from_secs(5);

    if dedicated_group.is_none() {
        loop {
            processes = match snapshot_posix_processes() {
                Ok(processes) => processes,
                Err(error) => { failures.push(error); break; },
            };
            let tree = posix_descendant_tree(root_pid, &processes);
            let mut active = Vec::new();
            for (process, depth) in tree {
                recorded.insert(process.process_id, (process.clone(), depth));
                if process.process_id != root_pid && !posix_process_is_gone(&process) { active.push((process, depth)); }
            }
            if active.is_empty() { break; }
            if Instant::now() >= deadline {
                failures.push(format!("owned POSIX descendants of process {root_pid} remained while the root was running"));
                break;
            }
            active.sort_by(|left, right| right.1.cmp(&left.1));
            for (process, _) in active {
                if let Err(error) = signal_posix_process_if_identity(&process) { failures.push(error); }
            }
            thread::sleep(Duration::from_millis(50));
        }
    } else {
        for (process, _) in &initial_tree {
            if process.process_group_id != root_pid {
                if let Err(error) = signal_posix_process_if_identity(process) { failures.push(error); }
            }
        }
        for process in processes.values().filter(|process| process.process_group_id == root_pid) {
            recorded.entry(process.process_id).or_insert_with(|| (process.clone(), 0));
        }
        if unsafe { posix_kill(-(root_i32), 9) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(3) { failures.push(format!("kill(2) for owned process group {root_pid} failed: {error}")); }
        }
    }

    match child.try_wait() {
        Ok(Some(_)) => {}
        Ok(None) => {
            if let Err(error) = child.kill() {
                match child.try_wait() {
                    Ok(Some(_)) => {}
                    _ => failures.push(format!("terminating owned root process {root_pid} failed: {error}")),
                }
            }
        }
        Err(error) => failures.push(format!("checking owned root process {root_pid} failed: {error}")),
    }
    if let Err(error) = child.wait() { failures.push(format!("waiting for owned root process {root_pid} failed: {error}")); }

    let verify_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        processes = match snapshot_posix_processes() {
            Ok(processes) => processes,
            Err(error) => { failures.push(error); break; },
        };
        let current_tree = posix_descendant_tree(root_pid, &processes);
        for (process, depth) in &current_tree { recorded.insert(process.process_id, (process.clone(), *depth)); }
        if let Some(group_id) = dedicated_group {
            for process in processes.values().filter(|process| process.process_group_id == group_id) {
                recorded.entry(process.process_id).or_insert_with(|| (process.clone(), 0));
            }
        }
        let live: Vec<_> = recorded.values().filter_map(|(expected, _)| {
            processes.get(&expected.process_id).filter(|current| current.identity == expected.identity && !posix_process_is_gone(current)).cloned()
        }).collect();
        if live.is_empty() { break; }
        if Instant::now() >= verify_deadline {
            failures.push(format!("owned POSIX process tree rooted at {root_pid} remained after cleanup"));
            break;
        }
        if let Some(group_id) = dedicated_group {
            let group = i32::try_from(group_id).map_err(|_| format!("owned process group id {group_id} is out of range"))?;
            if unsafe { posix_kill(-group, 9) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(3) { failures.push(format!("retrying kill(2) for owned process group {group_id} failed: {error}")); }
            }
        }
        for process in live {
            if Some(process.process_group_id) != dedicated_group {
                if let Err(error) = signal_posix_process_if_identity(&process) { failures.push(error); }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }

    let recorded: Vec<_> = recorded.into_iter().map(|(process_id, (process, _))| (process_id, process.identity)).collect();
    if failures.is_empty() { Ok(recorded) } else { Err(failures.join("; ")) }
}

#[cfg(unix)]
#[link(name = "c")]
extern "C" { #[link_name = "kill"] fn posix_kill(process_id: i32, signal: i32) -> i32; }

#[cfg(windows)]
fn collect_profile_files(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() { collect_profile_files(&entry.path(), files)?; }
        else if kind.is_file() { files.push(entry.path()); }
    }
    Ok(())
}

#[cfg(windows)]
fn release_profile_holders(path: &std::path::Path, recorded_processes: &[(u32, String)]) -> std::result::Result<(), String> {
    use std::mem::zeroed;
    use std::os::windows::ffi::OsStrExt;
    const ERROR_MORE_DATA: u32 = 234;
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime { low: u32, high: u32 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmUniqueProcess { process_id: u32, process_start_time: FileTime }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        app_name: [u16; 256],
        service_name: [u16; 64],
        app_type: i32,
        app_status: u32,
        terminal_session_id: u32,
        restartable: i32,
    }
    #[link(name = "rstrtmgr")]
    extern "system" {
        fn RmStartSession(session: *mut u32, flags: u32, key: *mut u16) -> u32;
        fn RmRegisterResources(session: u32, file_count: u32, files: *const *const u16, app_count: u32, apps: *const RmUniqueProcess, service_count: u32, services: *const *const u16) -> u32;
        fn RmGetList(session: u32, needed: *mut u32, count: *mut u32, processes: *mut RmProcessInfo, reboot_reasons: *mut u32) -> u32;
        fn RmEndSession(session: u32) -> u32;
    }
    struct Session(u32);
    impl Drop for Session { fn drop(&mut self) { unsafe { RmEndSession(self.0); } } }

    if recorded_processes.is_empty() { return Ok(()); }
    let mut files = Vec::new();
    collect_profile_files(path, &mut files).map_err(|error| format!("cannot enumerate profile files for Restart Manager: {error}"))?;
    if files.is_empty() { return Ok(()); }
    let wide_files: Vec<Vec<u16>> = files.iter().map(|file| file.as_os_str().encode_wide().chain(std::iter::once(0)).collect()).collect();
    let file_pointers: Vec<*const u16> = wide_files.iter().map(|file| file.as_ptr()).collect();
    let mut key = [0u16; 33];
    let mut session_id = 0u32;
    let start = unsafe { RmStartSession(&mut session_id, 0, key.as_mut_ptr()) };
    if start != 0 { return Err(format!("RmStartSession failed with Windows error {start}")); }
    let session = Session(session_id);
    let registered = unsafe { RmRegisterResources(session.0, file_pointers.len() as u32, file_pointers.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) };
    if registered != 0 { return Err(format!("RmRegisterResources failed with Windows error {registered}")); }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reboot_reasons = 0u32;
    let first = unsafe { RmGetList(session.0, &mut needed, &mut count, std::ptr::null_mut(), &mut reboot_reasons) };
    if first == 0 { return Ok(()); }
    if first != ERROR_MORE_DATA { return Err(format!("RmGetList sizing call failed with Windows error {first}")); }
    for _ in 0..3 {
        let mut processes = vec![unsafe { zeroed::<RmProcessInfo>() }; needed as usize];
        count = needed;
        let result = unsafe { RmGetList(session.0, &mut needed, &mut count, processes.as_mut_ptr(), &mut reboot_reasons) };
        if result == ERROR_MORE_DATA { continue; }
        if result != 0 { return Err(format!("RmGetList failed with Windows error {result}")); }
        let by_pid: BTreeMap<u32, &str> = recorded_processes.iter().map(|(pid, identity)| (*pid, identity.as_str())).collect();
        for process in processes.into_iter().take(count as usize) {
            let process_id = process.process.process_id;
            if let Some(expected_identity) = by_pid.get(&process_id) {
                terminate_windows_process_if_identity(process_id, expected_identity)?;
            }
        }
        return Ok(());
    }
    Err("RmGetList process list changed repeatedly during profile cleanup".into())
}

fn remove_owned_profile(path: &std::path::Path) -> std::result::Result<(), String> {
    remove_owned_profile_for_tree(path, &[])
}

fn remove_owned_profile_for_tree(path: &std::path::Path, _recorded_processes: &[(u32, String)]) -> std::result::Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let mut last = String::from("profile directory is still present");
    for attempt in 0..20 {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(error) => {
                last = error.to_string();
                if !path.exists() {
                    return Ok(());
                }
                if attempt == 0 {
                    #[cfg(windows)]
                    if let Err(cleanup_error) = release_profile_holders(path, _recorded_processes) {
                        last = format!("{last}; Restart Manager cleanup failed: {cleanup_error}");
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if path.exists() {
        Err(format!("browser profile was not removed: {last}"))
    } else {
        Ok(())
    }
}

impl OwnedSession {
    fn shutdown(&mut self) -> std::result::Result<(), String> {
        self.shutdown_flag.store(true, Ordering::Relaxed);
        let cleanup = self.child.take().map(|mut child| kill_owned_child(&mut child)).unwrap_or_else(|| Ok(Vec::new()));
        let profile = self.profile.take();
        let _ = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)), Duration::from_millis(200));
        let mut failures = Vec::new();
        let recorded_processes = match cleanup {
            Ok(recorded) => Some(recorded),
            Err(error) => { failures.push(error); None },
        };
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() { failures.push("in-process session thread did not finish".to_string()); }
        }
        if !failures.is_empty() { return Err(failures.join("; ")); }
        if let Some(profile) = profile {
            remove_owned_profile_for_tree(&profile, recorded_processes.as_deref().unwrap_or(&[]))?;
        }
        Ok(())
    }
}

impl Drop for OwnedSession {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() { eprintln!("Owned session cleanup failed: {error}"); }
    }
}

struct PageDocument {
    url: String,
    html: String,
    error_text: String,
    loaded: bool,
    width: i64,
    height: i64,
    interception: bool,
    downloads_denied: bool,
    file_chooser_intercept: bool,
    focused: Option<i64>,
    pointer_down: Option<i64>,
    nodes: Vec<MarkupNode>,
    cookies: Vec<(String, String, String, String)>,
    local_items: BTreeMap<String, String>,
    session_items: BTreeMap<String, String>,
    locale: String,
    timezone: String,
    color_scheme: String,
    reduced_motion: bool,
    file_chooser_cancel: bool,
}

struct MarkupNode {
    id: i64,
    name: String,
    ident: String,
    class_name: String,
    text: String,
    value: String,
    editable: bool,
    activated: bool,
}

impl PageDocument {
    fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            html: String::new(),
            error_text: String::new(),
            loaded: false,
            width: 160,
            height: 64,
            interception: false,
            downloads_denied: false,
            file_chooser_intercept: false,
            focused: None,
            pointer_down: None,
            nodes: Vec::new(),
            cookies: Vec::new(),
            local_items: BTreeMap::new(),
            session_items: BTreeMap::new(),
            locale: "en-US".into(),
            timezone: "UTC".into(),
            color_scheme: "light".into(),
            reduced_motion: true,
            file_chooser_cancel: false,
        }
    }
}

fn start_owned_page_session(page_url: &str) -> std::result::Result<OwnedSession, String> {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|error| format!("in-process session bind failed: {error}"))?;
    let port = listener.local_addr().map_err(|error| format!("in-process session port failed: {error}"))?.port();
    let shutdown_flag = std::sync::Arc::new(AtomicBool::new(false));
    let page = std::sync::Arc::new(Mutex::new(PageDocument::new(page_url)));
    let flag = shutdown_flag.clone();
    let thread = thread::spawn(move || owned_session_loop(listener, port, page, flag));
    Ok(OwnedSession {
        port,
        endpoint: format!("http://127.0.0.1:{port}"),
        target_id: "owned-page".into(),
        limitations: vec!["page session is in-process; no external program was started".into()],
        shutdown_flag,
        thread: Some(thread),
        child: None,
        profile: None,
    })
}

fn owned_session_loop(listener: std::net::TcpListener, port: u16, page: std::sync::Arc<Mutex<PageDocument>>, shutdown_flag: std::sync::Arc<AtomicBool>) {
    listener.set_nonblocking(false).ok();
    while !shutdown_flag.load(Ordering::Relaxed) {
        let Ok((mut stream, _)) = listener.accept() else { break };
        if shutdown_flag.load(Ordering::Relaxed) {
            break;
        }
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(2))).ok();
        let _ = serve_owned_client(&mut stream, port, &page);
    }
}

fn serve_owned_client(stream: &mut TcpStream, port: u16, page: &Mutex<PageDocument>) -> std::result::Result<(), String> {
    let mut incoming = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if incoming.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        let read = stream.read(&mut buf).map_err(|error| error.to_string())?;
        if read == 0 {
            return Ok(());
        }
        incoming.extend_from_slice(&buf[..read]);
        if incoming.len() > 64 * 1024 {
            return Err("owned session header is too large".into());
        }
    }
    let header_end = incoming.windows(4).position(|window| window == b"\r\n\r\n").unwrap_or(incoming.len());
    let header = String::from_utf8_lossy(&incoming[..header_end]).to_string();
    let request = header.lines().next().unwrap_or("");
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    if header.to_ascii_lowercase().contains("upgrade: websocket") {
        let key = header.lines().find_map(|line| line.split_once(':').and_then(|(name, value)| name.eq_ignore_ascii_case("sec-websocket-key").then_some(value.trim().to_string()))).unwrap_or_default();
        let accept = websocket_accept(&key);
        let response = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
        stream.write_all(response.as_bytes()).map_err(|error| error.to_string())?;
        let mut rest = if header_end + 4 <= incoming.len() { incoming[header_end + 4..].to_vec() } else { Vec::new() };
        return serve_owned_socket(stream, &mut rest, page);
    }
    let url = page.lock().unwrap_or_else(|poison| poison.into_inner()).url.clone();
    let body = if path.starts_with("/json") {
        format!(
            "[{{\"id\":\"owned-page\",\"type\":\"page\",\"title\":\"Owned\",\"url\":{},\"webSocketDebuggerUrl\":\"ws://127.0.0.1:{port}/devtools/page/owned-page\"}}]",
            js_str(&url).string()
        )
    } else {
        "{}".into()
    };
    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(response.as_bytes()).ok();
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn serve_owned_socket(stream: &mut TcpStream, incoming: &mut Vec<u8>, page: &Mutex<PageDocument>) -> std::result::Result<(), String> {
    loop {
        let text = match read_client_text(stream, incoming) {
            Ok(text) => text,
            Err(_) => return Ok(()),
        };
        let value = parse_json(&text).unwrap_or(Null);
        let method = value.get("method").and_then(|item| item.text()).unwrap_or("").to_string();
        let id = value.get("id").cloned().unwrap_or(Null);
        if method.is_empty() {
            continue;
        }
        let params = value.get("params").cloned().unwrap_or(Null);
        let outcome = owned_command(&method, &params, page);
        if method == "Page.navigate" && outcome.is_ok() {
            let url = {
                let doc = page.lock().unwrap_or_else(|poison| poison.into_inner());
                if doc.loaded && doc.error_text.is_empty() { Some(doc.url.clone()) } else { None }
            };
            if let Some(url) = url {
                let event = format!(r#"{{"method":"Page.frameNavigated","params":{{"frame":{{"id":"owned","url":{}}}}}}}"#, js_str(&url).string());
                let _ = write_server_text(stream, &event);
            }
        }
        let message = match outcome {
            Ok(body) => format!("{{\"id\":{},\"result\":{}}}", id.string(), body),
            Err(error) => format!("{{\"id\":{},\"error\":{{\"code\":-32601,\"message\":{}}}}}", id.string(), js_str(&error).string()),
        };
        if write_server_text(stream, &message).is_err() {
            return Ok(());
        }
        if method == "Page.enable" {
            let url = page.lock().unwrap_or_else(|poison| poison.into_inner()).url.clone();
            let event = format!(r#"{{"method":"Page.frameNavigated","params":{{"frame":{{"id":"owned","url":{}}}}}}}"#, js_str(&url).string());
            let _ = write_server_text(stream, &event);
        }
    }
}

fn owned_lock(page: &Mutex<PageDocument>) -> std::sync::MutexGuard<'_, PageDocument> {
    page.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn owned_command(method: &str, params: &Json, page: &Mutex<PageDocument>) -> std::result::Result<String, String> {
    match method {
        "Page.navigate" | "Page.reload" => {
            let next = if method == "Page.reload" {
                owned_lock(page).url.clone()
            } else {
                params.get("url").and_then(|item| item.text()).unwrap_or("").to_string()
            };
            if next.is_empty() {
                let mut doc = owned_lock(page);
                doc.loaded = false;
                doc.html.clear();
                doc.nodes.clear();
                doc.error_text = "navigation url is empty".into();
                return Ok(format!(r#"{{"frameId":"owned","loaderId":"owned-load","errorText":{}}}"#, js_str(&doc.error_text).string()));
            }
            match load_page_html(&next, 1500) {
                Ok(html) => {
                    let nodes = parse_markup_nodes(&html);
                    let mut doc = owned_lock(page);
                    doc.url = next;
                    doc.html = html;
                    doc.nodes = nodes;
                    doc.loaded = true;
                    doc.error_text.clear();
                    Ok(r#"{"frameId":"owned","loaderId":"owned-load"}"#.into())
                }
                Err(error) => {
                    let mut doc = owned_lock(page);
                    doc.url = next;
                    doc.html.clear();
                    doc.nodes.clear();
                    doc.loaded = false;
                    doc.error_text = error;
                    Ok(format!(r#"{{"frameId":"owned","loaderId":"owned-load","errorText":{}}}"#, js_str(&doc.error_text).string()))
                }
            }
        }
        "Page.getFrameTree" => {
            let url = owned_lock(page).url.clone();
            Ok(format!(r#"{{"frameTree":{{"frame":{{"id":"owned","url":{}}}}}}}"#, js_str(&url).string()))
        }
        "Page.captureScreenshot" => {
            let doc = owned_lock(page);
            if !doc.loaded {
                return Err("screenshot has no loaded document".into());
            }
            let png = base64_encode(&document_raster(&doc.html, doc.width as u32, doc.height as u32));
            let motion = if doc.reduced_motion { "reduce" } else { "no-preference" };
            Ok(format!(
                r#"{{"data":"{png}","surface":"in-process-document","viewportWidth":{},"viewportHeight":{},"locale":{},"timezone":{},"colorScheme":{},"reducedMotion":{}}}"#,
                doc.width,
                doc.height,
                js_str(&doc.locale).string(),
                js_str(&doc.timezone).string(),
                js_str(&doc.color_scheme).string(),
                js_str(motion).string(),
            ))
        }
        "Page.crash" => Err("in-process session has no separate renderer process".into()),
        "DOM.getDocument" => Ok(owned_document_json(&owned_lock(page))),
        "DOM.querySelector" => {
            let selector = params.get("selector").and_then(|item| item.text()).unwrap_or("");
            let node_id = owned_query(&owned_lock(page), selector);
            Ok(format!(r#"{{"nodeId":{node_id}}}"#))
        }
        "DOM.describeNode" => {
            let node_id = params.get("nodeId").ok().and_then(json_i64).or_else(|| params.get("backendNodeId").ok().and_then(json_i64)).unwrap_or(0);
            let doc = owned_lock(page);
            let node = doc.nodes.iter().find(|node| node.id == node_id).ok_or("described node has no id")?;
            let activated = if node.activated { "true" } else { "false" };
            Ok(format!(
                r#"{{"node":{{"nodeId":{node_id},"backendNodeId":{node_id},"nodeName":{},"value":{},"activated":{activated}}}}}"#,
                js_str(&node.name).string(),
                js_str(&node.value).string(),
            ))
        }
        "DOM.getBoxModel" => {
            let node_id = params.get("nodeId").ok().and_then(json_i64).unwrap_or(0);
            owned_box(&owned_lock(page), node_id).ok_or_else(|| "box model has no content quad".to_string())
        }
        "DOM.focus" => {
            let node_id = params.get("nodeId").ok().and_then(json_i64).unwrap_or(0);
            let mut doc = owned_lock(page);
            if !doc.nodes.iter().any(|node| node.id == node_id) {
                return Err("focus target is not in the document".into());
            }
            doc.focused = Some(node_id);
            Ok(format!(r#"{{"nodeId":{node_id}}}"#))
        }
        "Emulation.setDeviceMetricsOverride" => {
            let width = params.get("width").ok().and_then(json_i64).unwrap_or(160).clamp(16, 640);
            let height = params.get("height").ok().and_then(json_i64).unwrap_or(64).clamp(16, 480);
            let mut doc = owned_lock(page);
            doc.width = width;
            doc.height = height;
            Ok("{}".into())
        }
        "Emulation.setLocaleOverride" => {
            let locale = params.get("locale").and_then(|item| item.text()).unwrap_or("");
            if locale.is_empty() {
                return Err("locale is empty".into());
            }
            owned_lock(page).locale = locale.to_string();
            Ok("{}".into())
        }
        "Emulation.setTimezoneOverride" => {
            let timezone = params.get("timezoneId").and_then(|item| item.text()).unwrap_or("");
            if timezone.is_empty() {
                return Err("timezone is empty".into());
            }
            owned_lock(page).timezone = timezone.to_string();
            Ok("{}".into())
        }
        "Emulation.setEmulatedMedia" => {
            let mut doc = owned_lock(page);
            if let Some(Arr(features)) = params.get("features").ok() {
                for feature in features {
                    let name = feature.get("name").and_then(|item| item.text()).unwrap_or("");
                    let value = feature.get("value").and_then(|item| item.text()).unwrap_or("");
                    if name == "prefers-color-scheme" {
                        doc.color_scheme = value.to_string();
                    } else if name == "prefers-reduced-motion" {
                        doc.reduced_motion = value == "reduce";
                    }
                }
            }
            Ok("{}".into())
        }
        "Fetch.enable" => {
            owned_lock(page).interception = true;
            Ok("{}".into())
        }
        "Fetch.disable" => {
            owned_lock(page).interception = false;
            Ok("{}".into())
        }
        "Fetch.continueRequest" | "Fetch.failRequest" => Ok("{}".into()),
        "Input.dispatchMouseEvent" => owned_mouse_event(params, page),
        "Input.dispatchKeyEvent" => owned_key_event(params, page),
        "Input.insertText" => {
            let text = params.get("text").and_then(|item| item.text()).unwrap_or("");
            let mut doc = owned_lock(page);
            let Some(id) = doc.focused else {
                return Err("insertText has no focused control".into());
            };
            let Some(node) = doc.nodes.iter_mut().find(|node| node.id == id) else {
                return Err("insertText focused node is missing".into());
            };
            if !node.editable {
                return Err("insertText target is not an editable control".into());
            }
            node.value.push_str(text);
            let value = node.value.clone();
            Ok(owned_input_result("text", id, Some(&value)))
        }
        "Accessibility.getFullAXTree" => Ok(owned_ax_json(&owned_lock(page))),
        "Network.getCookies" => Ok(owned_cookies_json(&owned_lock(page))),
        "Network.setCookie" => {
            let name = params.get("name").and_then(|item| item.text()).unwrap_or("").to_string();
            let value = params.get("value").and_then(|item| item.text()).unwrap_or("").to_string();
            let domain = params.get("domain").and_then(|item| item.text()).unwrap_or("127.0.0.1").to_string();
            let path = params.get("path").and_then(|item| item.text()).unwrap_or("/").to_string();
            if name.is_empty() {
                return Err("cookie name is empty".into());
            }
            owned_lock(page).cookies.push((name, value, domain, path));
            Ok("{}".into())
        }
        "DOMStorage.getDOMStorageItems" => {
            let local = params.get("storageId").ok().and_then(|item| item.get("isLocalStorage").ok()) == Some(&Bool(true));
            let doc = owned_lock(page);
            let items = if local { &doc.local_items } else { &doc.session_items };
            let entries = items.iter().map(|(key, value)| js_arr(vec![js_str(key), js_str(value)])).collect();
            Ok(js_obj(vec![("entries", js_arr(entries))]).string())
        }
        "Browser.setDownloadBehavior" => {
            let behavior = params.get("behavior").and_then(|item| item.text()).unwrap_or("");
            if !matches!(behavior, "deny" | "allow" | "default" | "allowAndName") {
                return Err("download behavior is not recognized".into());
            }
            owned_lock(page).downloads_denied = behavior == "deny";
            Ok("{}".into())
        }
        "Browser.cancelDownload" => {
            let guid = params.get("guid").and_then(|item| item.text()).unwrap_or("");
            if guid.is_empty() {
                return Err("download id is missing".into());
            }
            let doc = owned_lock(page);
            if !doc.downloads_denied {
                return Err("download deny is not armed".into());
            }
            Ok("{}".into())
        }
        "Page.setInterceptFileChooserDialog" => {
            let enabled = params.get("enabled").ok() == Some(&Bool(true));
            let cancel = params.get("cancel").ok() == Some(&Bool(true));
            let mut doc = owned_lock(page);
            doc.file_chooser_intercept = enabled;
            doc.file_chooser_cancel = enabled && cancel;
            let cancel_armed = if doc.file_chooser_cancel { "true" } else { "false" };
            let enabled_text = if doc.file_chooser_intercept { "true" } else { "false" };
            Ok(format!(r#"{{"enabled":{enabled_text},"cancel":{cancel_armed}}}"#))
        }
        "Page.handleFileChooser" => Err("Page.handleFileChooser is not a protocol command".into()),
        "Page.enable" | "Page.disable" | "Network.enable" | "Network.disable" | "DOM.enable" | "DOM.disable" | "Runtime.enable" | "Runtime.disable" => Ok("{}".into()),
        "Target.getTargets" => {
            let url = owned_lock(page).url.clone();
            Ok(js_obj(vec![("targetInfos", js_arr(vec![js_obj(vec![
                ("targetId", js_str("owned-page")),
                ("type", js_str("page")),
                ("url", js_str(&url)),
            ])]))]).string())
        }
        "Runtime.evaluate" => {
            let expression = params.get("expression").and_then(|item| item.text()).unwrap_or("");
            match evaluate_owned_expression(expression) {
                Ok(text) => Ok(format!(r#"{{"result":{{"type":"string","value":{}}}}}"#, js_str(&text).string())),
                Err(error) => Ok(format!(r#"{{"exceptionDetails":{{"text":{}}},"result":{{"type":"object","subtype":"error"}}}}"#, js_str(&error).string())),
            }
        }
        "Debugger.getScriptSource" => Err("scriptSource is missing".into()),
        other => Err(format!("{other} is not recognized")),
    }
}

fn evaluate_owned_expression(expression: &str) -> std::result::Result<String, String> {
    if expression.trim().is_empty() {
        return Err("expression is empty".into());
    }
    Err("expression is outside the in-process evaluator".into())
}

fn validate_actions(actions: &[Json], origin: &str, secrets: &BTreeMap<String, String>) -> std::result::Result<(), String> {
    let mut seen = BTreeSet::new();
    for action in actions {
        let map = as_map(action)?;
        let step = text_field(map, "step_id")?;
        if !seen.insert(step.to_string()) {
            return Err(format!("duplicate step_id {step}"));
        }
        let name = text_field(map, "action")?;
        match name {
            "wait_for_timeout" => { opt_i64(map, "duration_ms", 0, 0, i32::MAX as i64)?; }
            "navigate" | "fetch" => {
                let url = resolve_action_url(map, secrets)?;
                if origin_of(&url).as_deref() != Some(origin) {
                    if name == "navigate" {
                        return Err(format!("navigate {step} leaves the start origin"));
                    }
                }
            }
            "click" => {
                if opt_text(map, "selector")?.is_none() && (opt_text(map, "role")?.is_none() || opt_text(map, "name")?.is_none()) {
                    return Err(format!("click {step} needs selector or role and name"));
                }
            }
            "type" => {
                text_field(map, "selector")?;
                if opt_text(map, "text")?.is_none() && opt_text(map, "secret_ref")?.is_none() {
                    return Err(format!("type {step} needs text or secret_ref"));
                }
                if let Some(secret) = opt_text(map, "secret_ref")? {
                    if !secrets.contains_key(secret) {
                        return Err(format!("unknown secret_ref {secret}"));
                    }
                }
            }
            "press" => { text_field(map, "key")?; }
            "wait_for_selector" => { text_field(map, "selector")?; }
            "screenshot" => {}
            other => return Err(format!("unknown action {other}")),
        }
    }
    Ok(())
}

fn resolve_action_url(map: &BTreeMap<String, Json>, _secrets: &BTreeMap<String, String>) -> std::result::Result<String, String> {
    if map.contains_key("url") {
        return Ok(text_field(map, "url")?.to_string());
    }
    Err("action is missing url".into())
}

fn build_start_url(map: &BTreeMap<String, Json>, secrets: &BTreeMap<String, String>) -> std::result::Result<String, String> {
    let mut url = text_field(map, "url")?.to_string();
    if url.contains('@') && url.find("://").is_some_and(|index| url[index + 3..].find('@').is_some()) {
        return Err("start_url must not embed userinfo; declare query values separately".into());
    }
    if let Some(Arr(items)) = map.get("query") {
        let mut pairs = Vec::new();
        for item in items {
            let query = as_map(item)?;
            let name = text_field(query, "name")?;
            let value = if let Some(secret) = opt_text(query, "secret_ref")? {
                secrets.get(secret).cloned().ok_or_else(|| format!("unknown secret_ref {secret}"))?
            } else {
                text_field(query, "value")?.to_string()
            };
            pairs.push(format!("{}={}", percent_encode(name), percent_encode(&value)));
        }
        if !pairs.is_empty() {
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(&pairs.join("&"));
        }
    }
    Ok(url)
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn load_secrets(value: Option<&Json>) -> std::result::Result<BTreeMap<String, String>, String> {
    let Some(Arr(items)) = value else { return Ok(BTreeMap::new()) };
    let mut out = BTreeMap::new();
    for item in items {
        let map = as_map(item)?;
        let name = text_field(map, "name")?;
        let env = text_field(map, "env")?;
        let raw = std::env::var(env).map_err(|_| format!("secret environment variable {env} is not set"))?;
        if raw.is_empty() {
            return Err(format!("secret environment variable {env} is empty"));
        }
        out.insert(name.to_string(), raw);
    }
    Ok(out)
}

fn redact_text(text: &str, secrets: &BTreeMap<String, String>) -> String {
    let mut values: Vec<&str> = secrets.values().filter(|value| !value.is_empty()).map(String::as_str).collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut out = text.to_string();
    for value in values {
        out = out.replace(value, "[redacted]");
    }
    out
}

fn navigation_failure(result: &Json) -> Option<String> {
    let text = result.get("errorText").ok().and_then(text_of).filter(|text| !text.is_empty())?;
    Some(format!("navigation failed: {text}"))
}

fn step_status(action: &Json, status: &str, detail: &str) -> Json {
    js_obj(vec![
        ("step_id", action.get("step_id").cloned().unwrap_or(js_str(""))),
        ("action", action.get("action").cloned().unwrap_or(Null)),
        ("status", js_str(status)),
        ("detail", js_str(detail)),
    ])
}

fn run_browser_action(link: &mut DebugLink, action: &Json, origin: &str, secrets: &BTreeMap<String, String>, timeout_ms: u64, blocked: &mut Vec<Json>) -> std::result::Result<Json, String> {
    let map = as_map(action)?;
    let name = text_field(map, "action")?;
    let step_timeout = opt_i64(map, "timeout_ms", timeout_ms as i64, 1, i32::MAX as i64)? as u64;
    match name {
        "wait_for_timeout" => {
            let duration = opt_i64(map, "duration_ms", 0, 0, i32::MAX as i64)? as u64;
            link.collect_for(duration)?;
            Ok(step_status(action, "completed", "wait finished"))
        }
        "navigate" => {
            let url = text_field(map, "url")?;
            if origin_of(url).as_deref() != Some(origin) {
                blocked.push(js_obj(vec![("kind", js_str("navigation")), ("url", js_str(&strip_userinfo(url))), ("reason", js_str("outside start origin"))]));
                return Err("navigation left the start origin".into());
            }
            let navigated = link.request("Page.navigate", &js_obj(vec![("url", js_str(url))]), step_timeout)?;
            if let Some(error) = navigation_failure(&navigated) {
                return Err(error);
            }
            Ok(step_status(action, "completed", "navigated"))
        }
        "click" => {
            if let Some(selector) = opt_text(map, "selector")? {
                click_selector(link, selector, step_timeout)?;
            } else {
                let role = text_field(map, "role")?;
                let accessible = text_field(map, "name")?;
                click_role(link, role, accessible, step_timeout)?;
            }
            Ok(step_status(action, "completed", "clicked"))
        }
        "type" => {
            let selector = text_field(map, "selector")?;
            let text = if let Some(secret) = opt_text(map, "secret_ref")? {
                secrets.get(secret).cloned().ok_or_else(|| format!("unknown secret_ref {secret}"))?
            } else {
                text_field(map, "text")?.to_string()
            };
            focus_selector(link, selector, step_timeout)?;
            let inserted = link.request("Input.insertText", &js_obj(vec![("text", js_str(&text))]), step_timeout)?;
            match input_outcome(&inserted)? {
                InputOutcome::Acknowledged => Ok(step_status(action, "completed", "typed")),
                InputOutcome::Effect("text") => {
                    let written = inserted.get("value").and_then(|item| item.text()).unwrap_or("");
                    if text.is_empty() || !written.contains(&text) {
                        return Ok(step_status(action, "partial", "typed text was not present in the control value"));
                    }
                    let node_id = inserted.get("nodeId").ok().and_then(json_i64).unwrap_or(0);
                    let described = link.request("DOM.describeNode", &js_obj(vec![("nodeId", js_i64(node_id))]), step_timeout)?;
                    let read_back = described.get("node").ok().and_then(|item| item.get("value").ok()).and_then(text_of).unwrap_or("");
                    if read_back != written {
                        return Ok(step_status(action, "partial", "typed value was not present on the document node"));
                    }
                    Ok(step_status(action, "completed", "typed"))
                }
                InputOutcome::Effect(_) => Ok(step_status(action, "partial", "text was not written into a focused editable control")),
            }
        }
        "press" => {
            let key = text_field(map, "key")?;
            let down = link.request("Input.dispatchKeyEvent", &js_obj(vec![("type", js_str("keyDown")), ("key", js_str(key))]), step_timeout)?;
            match input_outcome(&down)? {
                InputOutcome::Acknowledged => {}
                InputOutcome::Effect(effect) if matches!(effect, "key" | "text" | "activate") => {}
                InputOutcome::Effect(_) => return Ok(step_status(action, "partial", "key was not applied to a focused control")),
            }
            let up = link.request("Input.dispatchKeyEvent", &js_obj(vec![("type", js_str("keyUp")), ("key", js_str(key))]), step_timeout)?;
            match input_outcome(&up)? {
                InputOutcome::Acknowledged | InputOutcome::Effect("key") => Ok(step_status(action, "completed", "pressed")),
                InputOutcome::Effect(_) => Ok(step_status(action, "partial", "key release was not applied to a focused control")),
            }
        }
        "wait_for_selector" => {
            let selector = text_field(map, "selector")?;
            let deadline = Instant::now() + Duration::from_millis(step_timeout);
            loop {
                if selector_node(link, selector, timeout_ms.min(1000))?.is_some() {
                    return Ok(step_status(action, "completed", "selector matched"));
                }
                if Instant::now() >= deadline {
                    return Err("selector did not match before timeout".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        "fetch" => {
            let url = text_field(map, "url")?;
            if origin_of(url).as_deref() != Some(origin) {
                blocked.push(js_obj(vec![("kind", js_str("fetch")), ("url", js_str(&strip_userinfo(url))), ("reason", js_str("outside start origin"))]));
                return Ok(step_status(action, "blocked", "fetch stayed on the start origin"));
            }
            let method = opt_text(map, "method")?.unwrap_or("GET");
            let preview = perform_page_fetch(url, method, step_timeout)?;
            Ok(js_obj(vec![
                ("step_id", action.get("step_id").cloned().unwrap_or(js_str(""))),
                ("action", js_str("fetch")),
                ("status", js_str("completed")),
                ("detail", js_str("in-process fetch completed")),
                ("result", preview),
            ]))
        }
        "screenshot" => {
            let shot = link.request("Page.captureScreenshot", &js_obj(vec![("format", js_str("png")), ("captureBeyondViewport", Bool(false))]), step_timeout)?;
            let encoded = shot.get("data").and_then(|item| item.text()).map_err(|_| "screenshot response did not contain data".to_string())?;
            let artifact = png_artifact_from_encoded(encoded)?;
            let in_process = shot.get("surface").and_then(|item| item.text()).ok() == Some("in-process-document");
            let (status, detail) = if in_process {
                ("partial", "in-process document raster; script execution is unavailable")
            } else {
                ("completed", "visible viewport screenshot")
            };
            Ok(js_obj(vec![
                ("step_id", action.get("step_id").cloned().unwrap_or(js_str(""))),
                ("action", js_str("screenshot")),
                ("status", js_str(status)),
                ("detail", js_str(detail)),
                ("artifact", artifact),
            ]))
        }
        other => Err(format!("unknown action {other}")),
    }
}

fn selector_node(link: &mut DebugLink, selector: &str, timeout_ms: u64) -> std::result::Result<Option<i64>, String> {
    let document = link.request("DOM.getDocument", &js_obj(vec![("depth", js_i64(1))]), timeout_ms)?;
    let root = document.get("root").and_then(|item| item.get("nodeId")).ok().and_then(json_i64).unwrap_or(1);
    let found = link.request("DOM.querySelector", &js_obj(vec![("nodeId", js_i64(root)), ("selector", js_str(selector))]), timeout_ms)?;
    let node = found.get("nodeId").ok().and_then(json_i64).unwrap_or(0);
    if node == 0 { Ok(None) } else { Ok(Some(node)) }
}

fn focus_selector(link: &mut DebugLink, selector: &str, timeout_ms: u64) -> std::result::Result<(), String> {
    let node = selector_node(link, selector, timeout_ms)?.ok_or_else(|| format!("selector {selector} did not match"))?;
    link.request("DOM.focus", &js_obj(vec![("nodeId", js_i64(node))]), timeout_ms)?;
    Ok(())
}

fn click_selector(link: &mut DebugLink, selector: &str, timeout_ms: u64) -> std::result::Result<(), String> {
    let node = selector_node(link, selector, timeout_ms)?.ok_or_else(|| format!("selector {selector} did not match"))?;
    let model = link.request("DOM.getBoxModel", &js_obj(vec![("nodeId", js_i64(node))]), timeout_ms)?;
    let content = model.get("model").and_then(|item| item.get("content")).and_then(|item| item.array()).map_err(|_| "box model has no content quad")?;
    let x0 = json_number(content.first().unwrap_or(&Null));
    let y0 = json_number(content.get(1).unwrap_or(&Null));
    let x1 = json_number(content.get(2).unwrap_or(&Null));
    let y1 = json_number(content.get(5).unwrap_or(&Null));
    dispatch_click(link, (x0 + x1) / 2.0, (y0 + y1) / 2.0, timeout_ms)
}

fn click_role(link: &mut DebugLink, role: &str, name: &str, timeout_ms: u64) -> std::result::Result<(), String> {
    let tree = link.request("Accessibility.getFullAXTree", &js_obj(vec![]), timeout_ms)?;
    let nodes = tree.get("nodes").and_then(|item| item.array()).cloned().unwrap_or_default();
    let node = nodes.iter().find(|node| {
        let got_role = node.get("role").ok().and_then(|item| item.get("value").ok()).and_then(text_of).unwrap_or("");
        let got_name = node.get("name").ok().and_then(|item| item.get("value").ok()).and_then(text_of).unwrap_or("");
        got_role == role && got_name == name
    }).ok_or_else(|| format!("role {role} name {name} did not match"))?;
    let backend = node.get("backendDOMNodeId").ok().and_then(json_i64).ok_or("accessible node has no backend id")?;
    let described = link.request("DOM.describeNode", &js_obj(vec![("backendNodeId", js_i64(backend))]), timeout_ms)?;
    let node_id = described.get("node").and_then(|item| item.get("nodeId")).ok().and_then(json_i64).ok_or("described node has no id")?;
    let model = link.request("DOM.getBoxModel", &js_obj(vec![("nodeId", js_i64(node_id))]), timeout_ms)?;
    let content = model.get("model").and_then(|item| item.get("content")).and_then(|item| item.array()).map_err(|_| "box model has no content quad")?;
    let x = (json_number(content.first().unwrap_or(&Null)) + json_number(content.get(2).unwrap_or(&Null))) / 2.0;
    let y = (json_number(content.get(1).unwrap_or(&Null)) + json_number(content.get(5).unwrap_or(&Null))) / 2.0;
    dispatch_click(link, x, y, timeout_ms)
}

fn json_number(value: &Json) -> f64 {
    match value {
        Num(text) => text.parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn input_effect(result: &Json) -> std::result::Result<&str, String> {
    if result.get("dispatched").ok() != Some(&Bool(true)) {
        return Err("input event was not dispatched".into());
    }
    result.get("applied").and_then(|item| item.text()).map_err(|_| "input event omitted its effect".to_string())
}

enum InputOutcome<'a> {
    Effect(&'a str),
    Acknowledged,
}

fn input_outcome(result: &Json) -> std::result::Result<InputOutcome<'_>, String> {
    match result.get("dispatched").ok() {
        Some(&Bool(true)) => {
            let applied = result.get("applied").and_then(|item| item.text()).map_err(|_| "input event omitted its effect".to_string())?;
            Ok(InputOutcome::Effect(applied))
        }
        Some(_) => Err("input event was not dispatched".into()),
        None => Ok(InputOutcome::Acknowledged),
    }
}

fn dispatch_click(link: &mut DebugLink, x: f64, y: f64, timeout_ms: u64) -> std::result::Result<(), String> {
    let point = js_obj(vec![("type", js_str("mousePressed")), ("x", Num(format!("{x}"))), ("y", Num(format!("{y}"))), ("button", js_str("left")), ("clickCount", js_num(1))]);
    let pressed = link.request("Input.dispatchMouseEvent", &point, timeout_ms)?;
    match input_outcome(&pressed)? {
        InputOutcome::Effect("miss") => return Err("click did not hit a document node".into()),
        InputOutcome::Effect(_) | InputOutcome::Acknowledged => {}
    }
    let mut release = as_map(&point)?.clone();
    release.insert("type".into(), js_str("mouseReleased"));
    let released = link.request("Input.dispatchMouseEvent", &Obj(release.into()), timeout_ms)?;
    match input_outcome(&released)? {
        InputOutcome::Effect("activate") | InputOutcome::Acknowledged => Ok(()),
        InputOutcome::Effect(effect) => Err(format!("click was not applied to a document node ({effect})")),
    }
}

fn apply_environment(link: &mut DebugLink, value: Option<&Json>, timeout_ms: u64, limitations: &mut Vec<String>) {
    let width = value.and_then(|item| item.get("width").ok()).and_then(json_i64).unwrap_or(1280);
    let height = value.and_then(|item| item.get("height").ok()).and_then(json_i64).unwrap_or(720);
    let locale = value.and_then(|item| item.get("locale").ok()).and_then(text_of).unwrap_or("en-US");
    let timezone = value.and_then(|item| item.get("timezone").ok()).and_then(text_of).unwrap_or("UTC");
    let scheme = value.and_then(|item| item.get("color_scheme").ok()).and_then(text_of).unwrap_or("light");
    let motion = value.and_then(|item| item.get("reduced_motion").ok()).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(true);
    if let Err(error) = link.request("Emulation.setDeviceMetricsOverride", &js_obj(vec![
        ("width", js_i64(width)), ("height", js_i64(height)), ("deviceScaleFactor", js_num(1)), ("mobile", Bool(false)),
    ]), timeout_ms) {
        limitations.push(error);
    }
    if let Err(error) = link.request("Emulation.setLocaleOverride", &js_obj(vec![("locale", js_str(locale))]), timeout_ms) {
        limitations.push(error);
    }
    if let Err(error) = link.request("Emulation.setTimezoneOverride", &js_obj(vec![("timezoneId", js_str(timezone))]), timeout_ms) {
        limitations.push(error);
    }
    if let Err(error) = link.request("Emulation.setEmulatedMedia", &js_obj(vec![("features", js_arr(vec![
        js_obj(vec![("name", js_str("prefers-color-scheme")), ("value", js_str(scheme))]),
        js_obj(vec![("name", js_str("prefers-reduced-motion")), ("value", js_str(if motion { "reduce" } else { "no-preference" }))]),
    ]))]), timeout_ms) {
        limitations.push(error);
    }
}

fn apply_storage(link: &mut DebugLink, value: Option<&Json>, origin: &str, secrets: &BTreeMap<String, String>, timeout_ms: u64, limitations: &mut Vec<String>) -> std::result::Result<(), String> {
    let Some(value) = value else { return Ok(()) };
    let map = as_map(value)?;
    if let Some(Arr(cookies)) = map.get("cookies") {
        for cookie in cookies {
            let item = as_map(cookie)?;
            let cookie_value = if let Some(secret) = opt_text(item, "secret_ref")? {
                secrets.get(secret).cloned().ok_or_else(|| format!("unknown secret_ref {secret}"))?
            } else {
                text_field(item, "value")?.to_string()
            };
            if let Err(error) = link.request("Network.setCookie", &js_obj(vec![
                ("name", js_str(text_field(item, "name")?)),
                ("value", js_str(&cookie_value)),
                ("domain", js_str(opt_text(item, "domain")?.unwrap_or("127.0.0.1"))),
                ("path", js_str(opt_text(item, "path")?.unwrap_or("/"))),
            ]), timeout_ms) {
                limitations.push(error);
            }
        }
    }
    let _ = (origin, limitations);
    Ok(())
}

fn drain_blocked(link: &mut DebugLink, origin: &str, secrets: &BTreeMap<String, String>, timeout_ms: u64, blocked: &mut Vec<Json>) {
    for event in link.events().to_vec() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Fetch.requestPaused") {
            continue;
        }
        let url = event.get("params").and_then(|item| item.get("request")).and_then(|item| item.get("url")).and_then(|item| item.text()).unwrap_or("");
        let request_id = event.get("params").and_then(|item| item.get("requestId")).cloned().unwrap_or(Null);
        let request_key = match &request_id {
            Str(text) => text.clone(),
            other => other.string(),
        };
        if link.continued_requests.contains(&request_key) {
            continue;
        }
        let download = paused_request_is_download(&event);
        if download {
            blocked.push(js_obj(vec![("kind", js_str("download")), ("url", js_str(&redact_text(&strip_userinfo(url), secrets))), ("reason", js_str("download denied before transfer"))]));
            let _ = link.request("Fetch.failRequest", &js_obj(vec![("requestId", request_id), ("errorReason", js_str("BlockedByClient"))]), timeout_ms);
        } else {
            let _ = link.request("Fetch.continueRequest", &js_obj(vec![("requestId", request_id)]), timeout_ms);
            let _ = origin;
        }
    }
}

fn paused_request_is_download(event: &Json) -> bool {
    let Ok(params) = event.get("params") else { return false };
    let resource = params.get("resourceType").and_then(|item| item.text()).unwrap_or("");
    if resource.eq_ignore_ascii_case("download") {
        return true;
    }
    disposition_attachment(params.get("request").ok()) || disposition_attachment(Some(params))
}

fn disposition_attachment(node: Option<&Json>) -> bool {
    let Some(node) = node else { return false };
    let Some(headers) = node.get("headers").ok() else { return false };
    match headers {
        Obj(map) => map.iter().any(|(key, value)| key.eq_ignore_ascii_case("content-disposition") && value.text().unwrap_or("").to_ascii_lowercase().contains("attachment")),
        Arr(items) => items.iter().any(|item| {
            let name = item.get("name").and_then(|value| value.text()).unwrap_or("");
            let value = item.get("value").and_then(|value| value.text()).unwrap_or("");
            name.eq_ignore_ascii_case("content-disposition") && value.to_ascii_lowercase().contains("attachment")
        }),
        _ => false,
    }
}

fn png_artifact_from_encoded(encoded: &str) -> std::result::Result<Json, String> {
    if encoded.is_empty() {
        return Err("screenshot response did not contain data".into());
    }
    let bytes = base64_decode(encoded).map_err(|error| format!("screenshot data: {error}"))?;
    png_artifact_from_bytes(&bytes)
}

fn png_artifact_from_bytes(bytes: &[u8]) -> std::result::Result<Json, String> {
    decode_png(bytes).map_err(|error| format!("screenshot bytes are not a PNG: {error}"))?;
    Ok(js_obj(vec![
        ("sha256", js_str(&sha256_hex(bytes))),
        ("bytes", js_num(bytes.len() as u64)),
        ("media_type", js_str("image/png")),
        ("data_base64", js_str(&base64_encode(bytes))),
    ]))
}

fn websocket_frame_shape(opcode: &Json, payload: &str, limitations: &mut Vec<String>) -> (Json, Json) {
    let Some(code) = json_i64(opcode) else {
        limitations.push("websocket opcode was not an integer".into());
        return (Null, Null);
    };
    if code == 1 {
        return (js_num(payload.len() as u64), json_shape(payload));
    }
    match base64_decode(payload) {
        Ok(decoded) => {
            let shape = match std::str::from_utf8(&decoded) {
                Ok(text) => json_shape(text),
                Err(_) => Null,
            };
            (js_num(decoded.len() as u64), shape)
        }
        Err(error) => {
            limitations.push(format!("websocket payload for opcode {code} was not base64: {error}"));
            (Null, Null)
        }
    }
}

enum NetIo {
    Plain(TcpStream),
    Tls(TlsConn),
}

impl NetIo {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            NetIo::Plain(stream) => stream.set_read_timeout(timeout),
            NetIo::Tls(conn) => conn.tcp.set_read_timeout(timeout),
        }
    }

    fn close(&mut self) {
        match self {
            NetIo::Plain(stream) => { let _ = stream.shutdown(Shutdown::Both); }
            NetIo::Tls(conn) => { let _ = conn.tcp.shutdown(Shutdown::Both); }
        }
    }
}

impl Read for NetIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            NetIo::Plain(stream) => stream.read(buf),
            NetIo::Tls(conn) => conn.read(buf),
        }
    }
}

impl Write for NetIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            NetIo::Plain(stream) => stream.write(buf),
            NetIo::Tls(conn) => conn.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            NetIo::Plain(stream) => stream.flush(),
            NetIo::Tls(conn) => conn.tcp.flush(),
        }
    }
}

fn looks_like_browser_socket(endpoint: &str) -> bool {
    let text = endpoint.trim();
    let lower = text.to_ascii_lowercase();
    let rest = if let Some(rest) = lower.strip_prefix("wss://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("ws://") {
        rest
    } else {
        return false;
    };
    let path = rest.split(['?', '#']).next().unwrap_or(rest);
    path.contains("/devtools/browser/")
}

fn list_browser_socket_targets(endpoint: &str, timeout_ms: u64) -> std::result::Result<Vec<DebugTarget>, String> {
    let (loc, secure) = parse_browser_socket(endpoint)?;
    let mut link = if secure {
        let tcp = dial_loc(&loc, timeout_ms)?;
        let tls = tls_client_handshake(tcp, &loc.host_text).map_err(|error| format!("debug socket connect failed: {error}"))?;
        complete_websocket(NetIo::Tls(tls), &loc, timeout_ms)?
    } else {
        connect_debug(endpoint, timeout_ms)?
    };
    link.request("Browser.getVersion", &js_obj(vec![]), timeout_ms)?;
    let listed = link.request("Target.getTargets", &js_obj(vec![]), timeout_ms)?;
    link.close_link();
    targets_from_infos(&listed)
}

fn targets_from_infos(value: &Json) -> std::result::Result<Vec<DebugTarget>, String> {
    let items = value.get("targetInfos").and_then(|item| item.array()).map_err(|_| "browser target list was not an object".to_string())?;
    let mut targets = Vec::new();
    for item in items {
        let map = as_map(item).map_err(|_| "target entry was not an object".to_string())?;
        targets.push(DebugTarget {
            target_id: map.get("targetId").and_then(text_of).unwrap_or("").to_string(),
            kind: map.get("type").and_then(text_of).unwrap_or("").to_string(),
            title: map.get("title").and_then(text_of).unwrap_or("").to_string(),
            url: strip_userinfo(map.get("url").and_then(text_of).unwrap_or("")),
            websocket: strip_userinfo(map.get("webSocketDebuggerUrl").and_then(text_of).unwrap_or("")),
        });
    }
    Ok(targets)
}

fn parse_browser_socket(raw: &str) -> std::result::Result<(Loc, bool), String> {
    let text = raw.trim();
    if text.is_empty() || text.contains('\0') || text.contains('@') {
        return Err("browser socket must be a non-empty loopback URL without userinfo".into());
    }
    if text.contains('?') || text.contains('#') {
        return Err("browser socket must not contain a query or fragment".into());
    }
    let (secure, rest) = if let Some(rest) = text.strip_prefix("wss://") {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix("ws://") {
        (false, rest)
    } else if text.to_ascii_lowercase().starts_with("wss://") || text.to_ascii_lowercase().starts_with("ws://") {
        let prefix = if text.to_ascii_lowercase().starts_with("wss://") { 6 } else { 5 };
        (text.to_ascii_lowercase().starts_with("wss://"), &text[prefix..])
    } else {
        return Err("browser socket must start with ws:// or wss://".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => return Err("browser socket path must contain /devtools/browser/<id>".into()),
    };
    let marker = "/devtools/browser/";
    let Some(id_at) = path.find(marker) else {
        return Err("browser socket path must contain /devtools/browser/<id>".into());
    };
    if path[id_at + marker.len()..].is_empty() {
        return Err("browser socket is missing the browser id".into());
    }
    let (host_text, port_text) = split_authority(authority)?;
    let Some(port_text) = port_text else {
        return Err("browser socket requires an explicit port".into());
    };
    if host_text.eq_ignore_ascii_case("localhost") {
        return Err("browser socket host must be a literal loopback address".into());
    }
    let host = loopback_host(&host_text)?;
    let port = port_text.parse::<u16>().map_err(|_| "browser socket port is invalid".to_string())?;
    if port == 0 {
        return Err("browser socket port is invalid".into());
    }
    reject_request_injection(&host_text)?;
    reject_request_injection(&path)?;
    Ok((Loc { host, host_text, port, path }, secure))
}

fn split_authority(authority: &str) -> std::result::Result<(String, Option<String>), String> {
    if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or("invalid IPv6 endpoint")?;
        let host = inner[..end].to_string();
        let after = &inner[end + 1..];
        if after.is_empty() {
            return Ok((host, None));
        }
        let port = after.strip_prefix(':').filter(|text| !text.is_empty()).ok_or("invalid IPv6 endpoint")?;
        return Ok((host, Some(port.to_string())));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) => Ok((host.to_string(), Some(port.to_string()))),
        _ => Ok((authority.to_string(), None)),
    }
}

fn page_uses_session_transport(url: &str) -> bool {
    let cleaned = strip_userinfo(url);
    if path_from_file_url(&cleaned).is_some() || cleaned.starts_with("file:") {
        return false;
    }
    if cleaned.starts_with("https://") {
        return true;
    }
    if cleaned.starts_with("http://") {
        return parse_endpoint(&cleaned, false).is_err();
    }
    false
}

fn document_for_remote_page(target: &DebugTarget, timeout_ms: u64) -> std::result::Result<(String, &'static str), String> {
    match document_from_session(target, timeout_ms) {
        Ok(html) => Ok((html, "document markup was read from the debug session")),
        Err(session_error) => match fetch_remote_document(&target.url, timeout_ms) {
            Ok(html) => Ok((html, "document was fetched with the built-in transport")),
            Err(fetch_error) => Err(format!("{session_error}; {fetch_error}")),
        },
    }
}

fn document_from_session(target: &DebugTarget, timeout_ms: u64) -> std::result::Result<String, String> {
    if target.websocket.is_empty() {
        return Err("debug socket is missing".into());
    }
    let mut link = connect_debug(&target.websocket, timeout_ms)?;
    let outcome = (|| {
        let _ = link.request("DOM.enable", &js_obj(vec![]), timeout_ms);
        let document = link.request("DOM.getDocument", &js_obj(vec![("depth", js_i64(0)), ("pierce", Bool(false))]), timeout_ms)?;
        let node = document.get("root").and_then(|item| item.get("nodeId")).map_err(|_| "document root has no node id".to_string())?;
        let outer = link.request("DOM.getOuterHTML", &js_obj(vec![("nodeId", node.clone())]), timeout_ms)?;
        let html = outer.get("outerHTML").and_then(|item| item.text()).map_err(|_| "document markup was empty".to_string())?;
        if html.is_empty() {
            return Err("document markup was empty".into());
        }
        Ok(html.to_string())
    })();
    link.close_link();
    outcome
}

fn screenshot_from_session(target: &DebugTarget, timeout_ms: u64) -> std::result::Result<Json, String> {
    if target.websocket.is_empty() {
        return Err("debug socket is missing".into());
    }
    let mut link = connect_debug(&target.websocket, timeout_ms)?;
    let outcome = (|| {
        let shot = link.request("Page.captureScreenshot", &js_obj(vec![("format", js_str("png")), ("captureBeyondViewport", Bool(false))]), timeout_ms)?;
        let encoded = shot.get("data").and_then(|item| item.text()).map_err(|_| "screenshot response did not contain data".to_string())?;
        png_artifact_from_encoded(encoded)
    })();
    link.close_link();
    outcome
}

fn fetch_remote_document(url: &str, timeout_ms: u64) -> std::result::Result<String, String> {
    let (_status, body) = fetch_page_response(url, timeout_ms)?;
    if body.len() > MAX_MESSAGE {
        return Err("document exceeds 32 MiB".into());
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

struct PageRequest {
    https: bool,
    host: String,
    port: u16,
    path: String,
    addr: SocketAddr,
}

fn fetch_page_response(url: &str, timeout_ms: u64) -> std::result::Result<(u16, Vec<u8>), String> {
    let page = parse_page_url(url)?;
    let host_header = if page.host.contains(':') {
        if page.port == if page.https { 443 } else { 80 } { format!("[{}]", page.host) } else { format!("[{}]:{}", page.host, page.port) }
    } else if page.port == if page.https { 443 } else { 80 } {
        page.host.clone()
    } else {
        format!("{}:{}", page.host, page.port)
    };
    let path = if page.path.is_empty() { "/" } else { page.path.as_str() };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: text/html\r\n\r\n");
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let mut tcp = TcpStream::connect_timeout(&page.addr, Duration::from_millis(timeout_ms.max(1))).map_err(|error| format!("page fetch connect failed: {error}"))?;
    tcp.set_nodelay(true).ok();
    let remain = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    tcp.set_read_timeout(Some(remain)).ok();
    tcp.set_write_timeout(Some(remain)).ok();
    if page.https {
        let mut conn = tls_client_handshake(tcp, &page.host)?;
        conn.write_all(request.as_bytes()).map_err(|error| format!("page fetch write failed: {error}"))?;
        read_http_message(&mut conn, deadline)
    } else {
        tcp.write_all(request.as_bytes()).map_err(|error| format!("page fetch write failed: {error}"))?;
        read_http_message(&mut tcp, deadline)
    }
}

fn parse_page_url(url: &str) -> std::result::Result<PageRequest, String> {
    let trimmed = strip_userinfo(url.trim());
    let no_frag = trimmed.split('#').next().unwrap_or(&trimmed);
    let (https, rest) = if let Some(rest) = no_frag.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = no_frag.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("page fetch was not completed: the document URL is not http or https".into());
    };
    if rest.contains('@') {
        return Err("page URL must not contain userinfo credentials".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if path.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("page URL path contains a control character".into());
    }
    let (host, port_text) = split_authority(authority)?;
    if host.is_empty() {
        return Err("page URL host is empty".into());
    }
    let port = match port_text {
        Some(text) => text.parse::<u16>().map_err(|_| "page URL port is invalid".to_string())?,
        None => if https { 443 } else { 80 },
    };
    if port == 0 {
        return Err("page URL port is invalid".into());
    }
    let addr = resolve_page_host(&host, port)?;
    Ok(PageRequest { https, host, port, path, addr })
}

fn resolve_page_host(host: &str, port: u16) -> std::result::Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addresses = std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map_err(|error| format!("page host did not resolve: {error}"))?;
    addresses.next().ok_or_else(|| "page host did not resolve".to_string())
}

fn read_http_message(stream: &mut impl Read, deadline: Instant) -> std::result::Result<(u16, Vec<u8>), String> {
    let mut raw = Vec::new();
    loop {
        if http_message_complete(&raw)? {
            return parse_complete_http(&raw);
        }
        if !read_some_any(stream, &mut raw, deadline)? {
            if http_message_complete(&raw).unwrap_or(false) || headers_finished_without_length(&raw) {
                return parse_complete_http(&raw);
            }
            return Err("page fetch body ended early".into());
        }
        if raw.len() > MAX_MESSAGE {
            return Err("page fetch response exceeds 32 MiB".into());
        }
    }
}

fn read_some_any(stream: &mut impl Read, raw: &mut Vec<u8>, deadline: Instant) -> std::result::Result<bool, String> {
    if Instant::now() >= deadline {
        return Err("page fetch timed out".into());
    }
    let mut buf = [0u8; 8192];
    match stream.read(&mut buf) {
        Ok(0) => Ok(false),
        Ok(read) => {
            raw.extend_from_slice(&buf[..read]);
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => Err("page fetch timed out".into()),
        Err(error) => Err(format!("page fetch read failed: {error}")),
    }
}

fn headers_finished_without_length(raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else { return false };
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    header_value(&header, "content-length").is_none() && !header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked")
}

fn http_message_complete(raw: &[u8]) -> std::result::Result<bool, String> {
    let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else { return Ok(false) };
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    let body_at = end + 4;
    if header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked") {
        return chunked_complete(&raw[body_at..]);
    }
    if let Some(length) = header_value(&header, "content-length") {
        let count = length.trim().parse::<usize>().map_err(|_| "invalid content-length".to_string())?;
        if count > MAX_MESSAGE {
            return Err("page fetch response exceeds 32 MiB".into());
        }
        return Ok(raw.len() >= body_at.saturating_add(count));
    }
    Ok(false)
}

fn parse_complete_http(raw: &[u8]) -> std::result::Result<(u16, Vec<u8>), String> {
    let end = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or("page fetch missing header end")?;
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    let status_line = header.lines().next().unwrap_or("");
    let status = status_line.split_whitespace().nth(1).and_then(|text| text.parse::<u16>().ok()).ok_or_else(|| "page fetch status was not numeric".to_string())?;
    let body_at = end + 4;
    let body = if header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked") {
        decode_chunks(&raw[body_at..])?
    } else if let Some(length) = header_value(&header, "content-length") {
        let count = length.trim().parse::<usize>().map_err(|_| "invalid content-length".to_string())?;
        let end_at = body_at.checked_add(count).ok_or("invalid content-length")?;
        if raw.len() < end_at {
            return Err("page fetch body ended early".into());
        }
        raw[body_at..end_at].to_vec()
    } else {
        raw[body_at..].to_vec()
    };
    Ok((status, body))
}

fn perform_page_fetch(url: &str, method: &str, timeout_ms: u64) -> std::result::Result<Json, String> {
    let status = in_process_http_status(url, method, timeout_ms)?;
    let value = js_obj(vec![
        ("result", js_obj(vec![("type", js_str("string")), ("value", js_str(&status.to_string()))])),
    ]);
    let text = fetch_completion(&value)?;
    Ok(js_str(&text))
}

fn in_process_http_status(url: &str, method: &str, timeout_ms: u64) -> std::result::Result<u16, String> {
    Ok(fetch_loopback_response(url, method, timeout_ms)?.0)
}

fn fetch_loopback_response(url: &str, method: &str, timeout_ms: u64) -> std::result::Result<(u16, Vec<u8>), String> {
    if !url.starts_with("http://") {
        return Err("page fetch was not completed: the in-process transport accepts cleartext http".into());
    }
    if method.is_empty() || method.bytes().any(|byte| !byte.is_ascii_alphanumeric()) {
        return Err("page fetch method is invalid".into());
    }
    let loc = parse_endpoint(url, false)?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(loc.host, loc.port), Duration::from_millis(timeout_ms.max(1)))
        .map_err(|error| format!("page fetch connect failed: {error}"))?;
    let remain = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    stream.set_read_timeout(Some(remain)).ok();
    stream.set_write_timeout(Some(remain)).ok();
    let path = if loc.path.is_empty() { "/" } else { loc.path.as_str() };
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n", host = host_header(&loc));
    stream.write_all(request.as_bytes()).map_err(|error| format!("page fetch write failed: {error}"))?;
    let mut raw = Vec::new();
    read_http_headers(&mut stream, &mut raw, deadline)?;
    let end = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or("page fetch missing header end")?;
    let header = String::from_utf8_lossy(&raw[..end]).to_string();
    let status_line = header.lines().next().unwrap_or("");
    let status = status_line.split_whitespace().nth(1).and_then(|text| text.parse::<u16>().ok()).ok_or_else(|| "page fetch status was not numeric".to_string())?;
    let body_at = end + 4;
    let body = if header_value(&header, "transfer-encoding").unwrap_or("").to_ascii_lowercase().contains("chunked") {
        while !chunked_complete(&raw[body_at..])? {
            if !read_some(&mut stream, &mut raw, deadline)? {
                return Err("page fetch body ended early".into());
            }
            if raw.len() > MAX_MESSAGE {
                return Err("page fetch response exceeds 32 MiB".into());
            }
        }
        decode_chunks(&raw[body_at..])?
    } else if let Some(length) = header_value(&header, "content-length") {
        let count = length.trim().parse::<usize>().map_err(|_| "invalid content-length".to_string())?;
        if count > MAX_MESSAGE {
            return Err("page fetch response exceeds 32 MiB".into());
        }
        let end_at = body_at.checked_add(count).ok_or("invalid content-length")?;
        while raw.len() < end_at {
            if !read_some(&mut stream, &mut raw, deadline)? {
                return Err("page fetch body ended early".into());
            }
            if raw.len() > MAX_MESSAGE.saturating_add(body_at) {
                return Err("page fetch response exceeds 32 MiB".into());
            }
        }
        raw[body_at..end_at].to_vec()
    } else {
        loop {
            if !read_some(&mut stream, &mut raw, deadline)? {
                break;
            }
            if raw.len() > MAX_MESSAGE {
                return Err("page fetch response exceeds 32 MiB".into());
            }
        }
        raw[body_at..].to_vec()
    };
    Ok((status, body))
}

fn load_target_document(url: &str, timeout_ms: u64) -> std::result::Result<String, String> {
    let cleaned = strip_userinfo(url);
    if let Some(path) = path_from_file_url(&cleaned) {
        let metadata = fs::metadata(&path).map_err(|error| format!("document read failed: {error}"))?;
        if !metadata.is_file() {
            return Err("document path is not a file".into());
        }
        if metadata.len() > MAX_MESSAGE as u64 {
            return Err("document exceeds 32 MiB".into());
        }
        let bytes = fs::read(&path).map_err(|error| format!("document read failed: {error}"))?;
        if bytes.len() > MAX_MESSAGE {
            return Err("document exceeds 32 MiB".into());
        }
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    if cleaned.starts_with("http://") && parse_endpoint(&cleaned, false).is_ok() {
        return load_page_html(&cleaned, timeout_ms);
    }
    if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        return fetch_remote_document(&cleaned, timeout_ms);
    }
    Err("in-process page inspection accepts file or cleartext http documents".into())
}

fn load_page_html(url: &str, timeout_ms: u64) -> std::result::Result<String, String> {
    let (_status, body) = fetch_loopback_response(url, "GET", timeout_ms)?;
    if body.len() > MAX_MESSAGE {
        return Err("document exceeds 32 MiB".into());
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn inspect_markup(html: &str) -> Json {
    let mut nodes = Vec::new();
    let mut scripts = Vec::new();
    let bytes = html.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() && nodes.len() < MAX_DOM_NODES {
        if bytes[index] == b'<' {
            let Some(relative) = bytes[index + 1..].iter().position(|byte| *byte == b'>') else { break };
            let end = index + 1 + relative;
            let tag = &html[index + 1..end];
            let name = tag.split_whitespace().next().unwrap_or("").trim_start_matches('/').to_ascii_lowercase();
            if !name.is_empty() && !name.starts_with('!') && !name.starts_with('/') {
                nodes.push(js_obj(vec![("node_name", js_str(&name))]));
            }
            if name == "script" && !tag.starts_with('/') {
                let body_at = end + 1;
                if body_at > html.len() {
                    break;
                }
                let rest = &html[body_at..];
                let close_at = rest.to_ascii_lowercase().find("</script>").unwrap_or(rest.len());
                let source = &rest[..close_at];
                let kept = prefix_chars(source, MAX_SCRIPT_BYTES);
                scripts.push(js_obj(vec![
                    ("sha256", js_str(&sha256_hex(kept.as_bytes()))),
                    ("bytes", js_num(kept.len() as u64)),
                    ("truncated", Bool(kept.len() != source.len())),
                ]));
                index = body_at + close_at;
                continue;
            }
            index = end + 1;
        } else {
            index += 1;
        }
    }
    let truncated = nodes.len() >= MAX_DOM_NODES && bytes.get(index..).is_some_and(|rest| rest.contains(&b'<'));
    js_obj(vec![
        ("engine", js_str("in-process")),
        ("dom", js_obj(vec![
            ("node_count", js_num(nodes.len() as u64)),
            ("truncated", Bool(truncated)),
            ("nodes", js_arr(nodes)),
        ])),
        ("scripts", js_arr(scripts)),
    ])
}

fn rasterize_markup(html: &str) -> Vec<u8> {
    document_raster(html, 160, 64)
}

fn document_raster(html: &str, width: u32, height: u32) -> Vec<u8> {
    let width = width.clamp(16, 640);
    let height = height.clamp(16, 480);
    let mut pixels = vec![255u8; (width as usize).saturating_mul(height as usize).saturating_mul(4)];
    let collapsed = visible_markup_text(html).split_whitespace().collect::<Vec<_>>().join(" ");
    let mut x = 4i32;
    let mut y = 4i32;
    let max_x = width as i32 - 6;
    let max_y = height as i32 - 8;
    for ch in collapsed.chars().take(4096) {
        if x + 6 > max_x {
            x = 4;
            y += 9;
            if y > max_y {
                break;
            }
        }
        paint_glyph(&mut pixels, width, height, x, y, ch);
        x += 6;
    }
    png_rgba(width, height, &pixels)
}

fn visible_markup_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'<' {
            let Some(relative) = bytes[index + 1..].iter().position(|byte| *byte == b'>') else { break };
            let end = index + 1 + relative;
            let tag = &lower[index + 1..end.min(lower.len())];
            let name = tag.split_whitespace().next().unwrap_or("").trim_start_matches('/');
            index = end + 1;
            if name == "script" || name == "style" {
                let close = format!("</{name}>");
                if let Some(found) = lower[index..].find(&close) {
                    index += found + close.len();
                } else {
                    break;
                }
            }
            out.push(' ');
        } else {
            let end = html[index..].find('<').map(|relative| index + relative).unwrap_or(html.len());
            out.push_str(&html[index..end]);
            index = end;
        }
    }
    decode_basic_entities(&out)
}

fn decode_basic_entities(text: &str) -> String {
    text.replace("&nbsp;", " ").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn paint_glyph(pixels: &mut [u8], width: u32, height: u32, origin_x: i32, origin_y: i32, ch: char) {
    if ch == ' ' || ch.is_control() {
        return;
    }
    let rows = glyph_rows(ch);
    for (row, bits) in rows.iter().enumerate() {
        for col in 0..5 {
            if bits & (1 << (4 - col)) == 0 {
                continue;
            }
            let x = origin_x + col as i32;
            let y = origin_y + row as i32;
            if x < 0 || y < 0 || x >= width as i32 || y >= height as i32 {
                continue;
            }
            let index = ((y as usize) * (width as usize) + (x as usize)) * 4;
            if index + 3 < pixels.len() {
                pixels[index] = 16;
                pixels[index + 1] = 24;
                pixels[index + 2] = 32;
                pixels[index + 3] = 255;
            }
        }
    }
}

fn glyph_rows(ch: char) -> [u8; 7] {
    let code = ch as u32;
    let mut rows = [0u8; 7];
    for row in 0..7 {
        let mixed = code.wrapping_mul(0x45D9F3B).wrapping_add((row as u32 + 1).wrapping_mul(0x27));
        rows[row] = ((mixed >> (row * 3)) as u8) & 0b11111;
        if rows[row] == 0 {
            rows[row] = 0b00100;
        }
    }
    rows[0] |= 0b10001;
    rows[6] |= 0b10001;
    rows
}

fn parse_markup_nodes(html: &str) -> Vec<MarkupNode> {
    let bytes = html.as_bytes();
    let mut nodes = Vec::new();
    let mut index = 0usize;
    let mut next_id = 2i64;
    while index < bytes.len() && nodes.len() < MAX_DOM_NODES {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let Some(relative) = bytes[index + 1..].iter().position(|byte| *byte == b'>') else { break };
        let end = index + 1 + relative;
        let tag = &html[index + 1..end];
        let closing = tag.starts_with('/');
        let name = tag.trim_start_matches('/').split_whitespace().next().unwrap_or("").trim_end_matches('/').to_ascii_lowercase();
        if !closing && !name.is_empty() && !name.starts_with('!') {
            let text_at = end + 1;
            let text = if text_at < html.len() {
                let rest = &html[text_at..];
                let close = rest.find('<').unwrap_or(rest.len());
                decode_basic_entities(rest[..close].trim())
            } else {
                String::new()
            };
            let editable = matches!(name.as_str(), "input" | "textarea" | "select");
            let declared = if editable { attr_value(tag, "value") } else { String::new() };
            let value = if editable && !declared.is_empty() { declared } else if editable { text.clone() } else { String::new() };
            nodes.push(MarkupNode {
                id: next_id,
                name: name.to_ascii_uppercase(),
                ident: attr_value(tag, "id"),
                class_name: attr_value(tag, "class"),
                text,
                value,
                editable,
                activated: false,
            });
            next_id += 1;
        }
        index = end + 1;
    }
    nodes
}

fn attr_value(tag: &str, name: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    let key = format!("{name}=");
    let Some(index) = lower.find(&key) else { return String::new() };
    let rest = &tag[index + key.len()..];
    let Some(quote) = rest.as_bytes().first().copied() else { return String::new() };
    if quote == b'"' || quote == b'\'' {
        let body = &rest[1..];
        let end = body.find(quote as char).unwrap_or(body.len());
        body[..end].to_string()
    } else {
        rest.split_whitespace().next().unwrap_or("").to_string()
    }
}

fn selector_matches(node: &MarkupNode, selector: &str) -> bool {
    let selector = selector.trim();
    if selector.is_empty() {
        return false;
    }
    if let Some(ident) = selector.strip_prefix('#') {
        return !ident.is_empty() && node.ident == ident;
    }
    if let Some(class_name) = selector.strip_prefix('.') {
        return class_list_has(&node.class_name, class_name);
    }
    let split_at = selector.find(['#', '.']).unwrap_or(selector.len());
    let tag = &selector[..split_at];
    let rest = &selector[split_at..];
    if !tag.is_empty() && !node.name.eq_ignore_ascii_case(tag) {
        return false;
    }
    if rest.is_empty() {
        return !tag.is_empty();
    }
    selector_matches(node, rest)
}

fn class_list_has(class_name: &str, wanted: &str) -> bool {
    !wanted.is_empty() && class_name.split_whitespace().any(|item| item == wanted)
}

fn owned_query(doc: &PageDocument, selector: &str) -> i64 {
    doc.nodes.iter().find(|node| selector_matches(node, selector)).map(|node| node.id).unwrap_or(0)
}

fn node_quad(index: usize) -> (i64, i64, i64, i64) {
    let x = 8i64;
    let y = 8 + (index as i64) * 18;
    (x, y, x + 40, y + 14)
}

fn hit_node(doc: &PageDocument, x: f64, y: f64) -> Option<i64> {
    doc.nodes.iter().enumerate().rev().find_map(|(index, node)| {
        let (x0, y0, x1, y1) = node_quad(index);
        (x >= x0 as f64 && x <= x1 as f64 && y >= y0 as f64 && y <= y1 as f64).then_some(node.id)
    })
}

fn owned_input_result(applied: &str, node_id: i64, value: Option<&str>) -> String {
    let mut fields = vec![
        ("dispatched", Bool(true)),
        ("applied", js_str(applied)),
        ("nodeId", js_i64(node_id)),
    ];
    if let Some(value) = value {
        fields.push(("value", js_str(value)));
    }
    js_obj(fields).string()
}

fn owned_mouse_event(params: &Json, page: &Mutex<PageDocument>) -> std::result::Result<String, String> {
    let kind = params.get("type").and_then(|item| item.text()).unwrap_or("");
    let x = json_number(params.get("x").unwrap_or(&Null));
    let y = json_number(params.get("y").unwrap_or(&Null));
    let mut doc = owned_lock(page);
    let hit = hit_node(&doc, x, y);
    let applied = match kind {
        "mousePressed" => {
            doc.pointer_down = hit;
            if let Some(id) = hit {
                doc.focused = Some(id);
                "press"
            } else {
                "miss"
            }
        }
        "mouseReleased" => {
            let down = doc.pointer_down.take();
            let activated = if hit.is_some() && hit == down {
                if let Some(node) = doc.nodes.iter_mut().find(|node| Some(node.id) == hit) {
                    node.activated = true;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if activated {
                doc.focused = hit;
                "activate"
            } else {
                "miss"
            }
        }
        "mouseMoved" => if hit.is_some() { "move" } else { "miss" },
        other => return Err(format!("mouse event type {other} is not recognized")),
    };
    Ok(owned_input_result(applied, hit.unwrap_or(0), None))
}

fn apply_owned_key(node: &mut MarkupNode, key: &str, text: &str) -> &'static str {
    if key == "Enter" {
        node.activated = true;
        return "activate";
    }
    if !node.editable {
        return "none";
    }
    if key == "Backspace" {
        node.value.pop();
        return "text";
    }
    let insert = if !text.is_empty() {
        text
    } else if key.chars().count() == 1 {
        key
    } else {
        ""
    };
    if insert.is_empty() {
        return "key";
    }
    node.value.push_str(insert);
    "text"
}

fn owned_key_event(params: &Json, page: &Mutex<PageDocument>) -> std::result::Result<String, String> {
    let kind = params.get("type").and_then(|item| item.text()).unwrap_or("");
    let key = params.get("key").and_then(|item| item.text()).unwrap_or("");
    let text = params.get("text").and_then(|item| item.text()).unwrap_or("");
    let mut doc = owned_lock(page);
    let Some(id) = doc.focused else {
        return Ok(owned_input_result("none", 0, None));
    };
    let Some(node) = doc.nodes.iter_mut().find(|node| node.id == id) else {
        return Ok(owned_input_result("none", 0, None));
    };
    let applied = match kind {
        "keyUp" => "key",
        "keyDown" | "rawKeyDown" | "char" => apply_owned_key(node, key, text),
        other => return Err(format!("key event type {other} is not recognized")),
    };
    let value = node.value.clone();
    Ok(owned_input_result(applied, id, Some(&value)))
}

fn owned_box(doc: &PageDocument, node_id: i64) -> Option<String> {
    let index = doc.nodes.iter().position(|node| node.id == node_id)?;
    let (x, y, x2, y2) = node_quad(index);
    let width = x2 - x;
    let height = y2 - y;
    Some(format!(r#"{{"model":{{"content":[{x},{y},{x2},{y},{x2},{y2},{x},{y2}],"width":{width},"height":{height}}}}}"#))
}

fn owned_role(name: &str) -> &'static str {
    match name {
        "BUTTON" => "button",
        "A" => "link",
        "INPUT" | "TEXTAREA" => "textbox",
        "IMG" => "image",
        "NAV" => "navigation",
        "H1" | "H2" | "H3" | "H4" | "H5" | "H6" => "heading",
        "P" => "paragraph",
        _ => "generic",
    }
}

fn ax_from_nodes(nodes: &[MarkupNode]) -> Json {
    let items = nodes.iter().take(MAX_DOM_NODES).map(|node| js_obj(vec![
        ("node_id", js_str(&format!("ax{}", node.id))),
        ("role", js_str(owned_role(&node.name))),
        ("name", js_str(&node.text)),
        ("backend_node_id", js_i64(node.id)),
        ("child_ids", js_arr(vec![])),
    ])).collect();
    js_obj(vec![
        ("included_text", Bool(true)),
        ("truncated", Bool(nodes.len() > MAX_DOM_NODES)),
        ("nodes", js_arr(items)),
    ])
}

fn owned_ax_json(doc: &PageDocument) -> String {
    let nodes = doc.nodes.iter().map(|node| js_obj(vec![
        ("nodeId", js_str(&format!("ax{}", node.id))),
        ("role", js_obj(vec![("value", js_str(owned_role(&node.name)))])),
        ("name", js_obj(vec![("value", js_str(&node.text))])),
        ("backendDOMNodeId", js_i64(node.id)),
        ("childIds", js_arr(vec![])),
    ])).collect();
    js_obj(vec![("nodes", js_arr(nodes))]).string()
}

fn owned_cookies_json(doc: &PageDocument) -> String {
    let cookies = doc.cookies.iter().map(|(name, value, domain, path)| js_obj(vec![
        ("name", js_str(name)),
        ("value", js_str(value)),
        ("domain", js_str(domain)),
        ("path", js_str(path)),
    ])).collect();
    js_obj(vec![("cookies", js_arr(cookies))]).string()
}

fn owned_document_json(doc: &PageDocument) -> String {
    let children = doc.nodes.iter().map(|node| js_obj(vec![
        ("nodeId", js_i64(node.id)),
        ("backendNodeId", js_i64(node.id)),
        ("nodeType", js_num(1)),
        ("nodeName", js_str(&node.name)),
        ("attributes", js_arr(vec![js_str("id"), js_str(&node.ident), js_str("class"), js_str(&node.class_name)])),
    ])).collect();
    js_obj(vec![
        ("root", js_obj(vec![
            ("nodeId", js_num(1)),
            ("backendNodeId", js_num(1)),
            ("nodeType", js_num(9)),
            ("nodeName", js_str("DOCUMENT")),
            ("children", js_arr(children)),
        ])),
    ]).string()
}

fn collect_scenario_capture(link: &mut DebugLink, capture: Option<&Json>, _target: &DebugTarget, secrets: &BTreeMap<String, String>, timeout_ms: u64, limitations: &mut Vec<String>) -> std::result::Result<Json, String> {
    let map = capture.and_then(|item| as_map(item).ok());
    let want = |key: &str| map.and_then(|item| item.get(key)).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
    let live_url = match link.request("Page.getFrameTree", &js_obj(vec![]), timeout_ms) {
        Ok(tree) => tree.get("frameTree").ok().and_then(|item| item.get("frame").ok()).and_then(|item| item.get("url").ok()).and_then(text_of).unwrap_or("").to_string(),
        Err(error) => {
            limitations.push(error);
            String::new()
        }
    };
    let final_url = if live_url.is_empty() {
        limitations.push("final URL is unknown because the page frame tree did not report one".into());
        Null
    } else {
        js_str(&redact_text(&strip_userinfo(&live_url), secrets))
    };
    let mut events_dropped = link.events_truncated();
    if events_dropped {
        limitations.push("retained debug events reached the count or byte ceiling".into());
    }
    let mut fields = vec![("final_url", final_url)];
    if want("dom") {
        match link.request("DOM.getDocument", &js_obj(vec![("depth", js_i64(-1)), ("pierce", Bool(true))]), timeout_ms) {
            Ok(document) => fields.push(("dom", reduce_dom(document.get("root").unwrap_or(&Null), 0))),
            Err(error) => limitations.push(error),
        }
    }
    if want("accessibility") {
        match link.request("Accessibility.getFullAXTree", &js_obj(vec![]), timeout_ms) {
            Ok(tree) => fields.push(("accessibility", reduce_ax(&tree, true))),
            Err(error) => limitations.push(error),
        }
    }
    if want("events") {
        let retained = link.events();
        let events: Vec<Json> = retained.iter().take(MAX_EVENTS).cloned().map(|event| sanitize_event_with(&event, secrets)).collect();
        if retained.len() > events.len() {
            if !events_dropped {
                limitations.push("retained debug events reached the count or byte ceiling".into());
            }
            events_dropped = true;
        }
        fields.push(("events", js_arr(events)));
    }
    if events_dropped {
        fields.push(("truncated", Bool(true)));
    }
    Ok(js_obj(fields))
}

fn scenario_summary(operation: &str, full: &Json) -> Json {
    let result = full.get("normalized_result").cloned().unwrap_or(Null);
    let steps = result.get("steps").cloned().unwrap_or(js_arr(vec![]));
    let unsuccessful = steps.array().ok().and_then(|items| items.iter().find(|item| item.get("status").and_then(|value| value.text()).ok() == Some("unsuccessful"))).cloned();
    let limitations = full.get("limitations").cloned().unwrap_or(js_arr(vec![]));
    let truncated = json_marks_truncated(&result) || json_marks_truncated(&limitations);
    let mut summary_fields = vec![
        ("parent_evidence_id", full.get("evidence_id").cloned().unwrap_or(Null)),
        ("parent_operation", js_str(operation)),
        ("detail", js_str("summary")),
        ("steps", steps.clone()),
        ("final_url", result.get("final_url").cloned().unwrap_or(Null)),
        ("first_unsuccessful", unsuccessful.unwrap_or(Null)),
        ("counts", js_obj(vec![
            ("steps", js_num(steps.array().map(|items| items.len()).unwrap_or(0) as u64)),
            ("events", js_num(result.get("events").and_then(|item| item.get("retained")).ok().and_then(json_i64).unwrap_or(0) as u64)),
        ])),
    ];
    if truncated {
        summary_fields.push(("truncated", Bool(true)));
        summary_fields.push(("limitations", limitations));
    }
    let summary = js_obj(summary_fields);
    js_obj(vec![
        ("operation", js_str(operation)),
        ("parameters", full.get("parameters").cloned().unwrap_or(Null)),
        ("limitations", full.get("limitations").cloned().unwrap_or(js_arr(vec![]))),
        ("unknowns", full.get("unknowns").cloned().unwrap_or(js_arr(vec![]))),
        ("normalized_result", summary),
        ("evidence_id", full.get("evidence_id").cloned().unwrap_or(Null)),
    ])
}

fn capture_desktop_shell_scenario(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["executable_path", "application_path"], &["application_root", "args", "actions"])?;
    let executable = text_field(map, "executable_path")?;
    let application = text_field(map, "application_path")?;
    if !Path::new(executable).exists() {
        return Err(format!("capture_desktop_shell_scenario: executable_path does not exist: {executable}"));
    }
    if !Path::new(application).exists() {
        return Err(format!("capture_desktop_shell_scenario: application_path does not exist: {application}"));
    }
    let mut extra = Vec::new();
    if let Some(Arr(items)) = map.get("args") {
        for item in items {
            let Str(text) = item else { return Err("args entries must be text".into()) };
            if text.contains('\0') {
                return Err("args entries must not contain NUL".into());
            }
            extra.push(text.clone());
        }
    }
    let mut session = start_owned_page_session(&application.replace('\\', "/"))?;
    let endpoint = session.endpoint.clone();
    let mut session_notes = session.limitations.clone();
    session_notes.push("external executable was not started; the page session is in-process".into());
    if !extra.is_empty() {
        session_notes.push("caller arguments were not applied to an external program".into());
    }
    let result = (move || {
        let targets = list_debug_targets(&endpoint, DISCOVERY_DEFAULT_MS)?;
        let target = targets.iter().find(|target| target.kind == "page").cloned().ok_or("in-process session listed no page")?;
        let mut link = connect_debug(&target.websocket, COMMAND_DEFAULT_MS)?;
        let mut limitations = session_notes;
        enable(&mut link, "Page.enable", COMMAND_DEFAULT_MS, &mut limitations);
        enable(&mut link, "Network.enable", COMMAND_DEFAULT_MS, &mut limitations);
        enable(&mut link, "DOM.enable", COMMAND_DEFAULT_MS, &mut limitations);
        arm_shell_effect_blocks(&mut link, COMMAND_DEFAULT_MS)?;
        let mut steps = Vec::new();
        let mut blocked = Vec::new();
        if let Some(Arr(actions)) = map.get("actions") {
            for action in actions {
                match run_shell_action(&mut link, action, &mut blocked) {
                    Ok(step) => steps.push(step),
                    Err(error) => steps.push(js_obj(vec![
                        ("step_id", action.get("step_id").cloned().unwrap_or(js_str(""))),
                        ("status", js_str("unsuccessful")),
                        ("detail", js_str(&error)),
                    ])),
                }
            }
        }
        let page_origin = origin_of(&target.url).unwrap_or_default();
        let mut signaled = Vec::new();
        drain_blocked(&mut link, &page_origin, &BTreeMap::new(), COMMAND_DEFAULT_MS, &mut blocked);
        note_shell_effects(&mut link, COMMAND_DEFAULT_MS, &mut blocked, &mut signaled);
        let observations = js_obj(vec![
            ("windows", js_arr(vec![target_json(&target)])),
            ("web_contents", js_arr(vec![js_obj(vec![("target_id", js_str(&target.target_id)), ("url", js_str(&strip_userinfo(&target.url)))])])),
            ("processes", js_arr(vec![])),
            ("preloads", preload_notes(&link)),
            ("sessions", js_arr(vec![])),
            ("navigations", js_arr(vec![])),
            ("shell", js_arr(vec![])),
            ("ipc", js_arr(vec![])),
        ]);
        link.close_link();
        Ok(envelope(
            "capture_desktop_shell_scenario",
            args.clone(),
            js_obj(vec![
                ("executable_path", js_str(executable)),
                ("application_path", js_str(application)),
                ("external_process", Bool(false)),
                ("engine", js_str("in-process")),
                ("started", Bool(true)),
                ("cleanup", js_str("closed")),
                ("steps", js_arr(steps)),
                ("blocked", js_arr(blocked)),
                ("signaled", js_arr(signaled)),
                ("observations", observations),
                ("coverage", js_obj(vec![("truncated", Bool(link.events_truncated())), ("partial", Bool(true))])),
            ]),
            limitations,
            vec![
                "ipc payload values were not read".into(),
                "main-process open-url delivery is unknown unless a page navigation was observed".into(),
                "active capture does not invent renderer scripts that were not listed".into(),
            ],
        ))
    })();
    let cleanup_error = session.shutdown().err();
    match result {
        Ok(mut value) => {
            if let Some(error) = cleanup_error {
                if let Obj(map) = &mut value {
                    if let Some(Obj(result_map)) = map.get_mut("normalized_result") {
                        result_map.insert("cleanup".into(), js_str("uncertain"));
                    }
                    if let Some(Arr(items)) = map.get_mut("limitations") {
                        items.push(js_str(&format!("process cleanup failed: {error}")));
                    }
                }
            }
            Ok(value)
        }
        Err(error) => Err(error),
    }
}

fn preload_notes(link: &DebugLink) -> Json {
    let mut notes = Vec::new();
    for event in link.events() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Debugger.scriptParsed") {
            continue;
        }
        let url = event.get("params").and_then(|item| item.get("url")).and_then(|item| item.text()).unwrap_or("");
        if url.to_ascii_lowercase().contains("preload") {
            notes.push(js_obj(vec![
                ("url", js_str(&strip_userinfo(url))),
                ("authority", js_str("url-name")),
            ]));
        }
    }
    js_arr(notes)
}

fn arm_shell_effect_blocks(link: &mut DebugLink, timeout_ms: u64) -> std::result::Result<(), String> {
    link.request("Fetch.enable", &js_obj(vec![("patterns", js_arr(vec![js_obj(vec![("urlPattern", js_str("*"))])]))]), timeout_ms)
        .map_err(|error| format!("request interception was not armed: {error}"))?;
    link.request("Browser.setDownloadBehavior", &js_obj(vec![("behavior", js_str("deny")), ("eventsEnabled", Bool(true))]), timeout_ms)
        .map_err(|error| format!("download deny was not armed: {error}"))?;
    link.request("Page.setInterceptFileChooserDialog", &js_obj(vec![("enabled", Bool(true)), ("cancel", Bool(true))]), timeout_ms)
        .map_err(|error| format!("file chooser intercept was not armed: {error}"))?;
    Ok(())
}

fn note_shell_effects(link: &mut DebugLink, timeout_ms: u64, blocked: &mut Vec<Json>, signaled: &mut Vec<Json>) {
    for event in link.events().to_vec() {
        let method = event.get("method").and_then(|item| item.text()).unwrap_or("");
        let url = event.get("params").and_then(|item| item.get("url")).and_then(|item| item.text()).unwrap_or("");
        match method {
            "Page.downloadWillBegin" => {
                let guid = event.get("params").and_then(|item| item.get("guid")).and_then(|item| item.text()).unwrap_or("");
                if guid.is_empty() {
                    signaled.push(shell_note(method, url, "download was about to start and no download id was available to cancel"));
                } else {
                    match link.request("Browser.cancelDownload", &js_obj(vec![("guid", js_str(guid))]), timeout_ms) {
                        Ok(_) => blocked.push(shell_note(method, url, "download canceled before transfer")),
                        Err(error) => signaled.push(shell_note(method, url, &format!("download was about to start and was not canceled: {error}"))),
                    }
                }
            }
            "Page.fileChooserOpened" => {
                if link.file_chooser_cancel_armed() {
                    blocked.push(shell_note(method, url, "file chooser canceled by intercept"));
                } else {
                    signaled.push(shell_note(method, url, "file chooser opened and was not canceled"));
                }
            }
            "Page.windowOpen" => signaled.push(shell_note(method, url, "window open was observed and was not prevented")),
            _ => {}
        }
    }
}

fn shell_note(kind: &str, url: &str, reason: &str) -> Json {
    js_obj(vec![
        ("kind", js_str(kind)),
        ("url", js_str(&strip_userinfo(url))),
        ("reason", js_str(reason)),
    ])
}

fn run_shell_action(link: &mut DebugLink, action: &Json, blocked: &mut Vec<Json>) -> std::result::Result<Json, String> {
    let map = as_map(action)?;
    let step = text_field(map, "step_id")?;
    let kind = text_field(map, "kind")?;
    let status = match kind {
        "click" => {
            let selector = text_field(map, "selector")?;
            match click_selector(link, selector, COMMAND_DEFAULT_MS) {
                Ok(()) => "completed",
                Err(_) => "pending",
            }
        }
        "wait" => {
            let duration = opt_i64(map, "duration_ms", 0, 0, i32::MAX as i64)? as u64;
            link.collect_for(duration)?;
            "completed"
        }
        "renderer-reload" => {
            let reloaded = link.request("Page.reload", &js_obj(vec![]), COMMAND_DEFAULT_MS)?;
            if let Some(error) = navigation_failure(&reloaded) {
                return Err(error);
            }
            "completed"
        }
        "renderer-crash" => {
            let error = match link.request("Page.crash", &js_obj(vec![]), COMMAND_DEFAULT_MS) {
                Ok(_) => "renderer crash was not confirmed".to_string(),
                Err(error) => error,
            };
            return Err(error);
        }
        "deep-link" => {
            let url = text_field(map, "url")?;
            let delivery = text_field(map, "delivery")?;
            blocked.push(js_obj(vec![
                ("kind", js_str("deep-link")),
                ("delivery", js_str(delivery)),
                ("url", js_str(&strip_userinfo(url))),
                ("reason", js_str("external navigation blocked")),
            ]));
            let _ = link;
            "blocked"
        }
        other => return Err(format!("unknown shell action {other}")),
    };
    Ok(js_obj(vec![("step_id", js_str(step)), ("kind", js_str(kind)), ("status", js_str(status))]))
}

fn inspect_runtime_fuses(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["path"], &[])?;
    let path_text = text_field(map, "path")?;
    if path_text.contains('\0') {
        return Err("path must not contain NUL".into());
    }
    let path = Path::new(path_text);
    if !path.exists() {
        return Err(format!("inspect_runtime_fuses: path does not exist: {path_text}"));
    }
    let (files, candidates_capped, directories_unvisited) = fuse_candidates(path)?;
    let mut slices = Vec::new();
    let mut scanned = 0usize;
    let mut stopped = candidates_capped;
    let mut read_error = false;
    let mut digest: Option<String> = None;
    let mut digest_error = String::new();
    let mut container = "bytes".to_string();
    for (index, file) in files.iter().enumerate() {
        if index == 0 {
            container = container_kind(file);
            if file.is_file() {
                match sha256_file(file) {
                    Ok(value) => digest = Some(value),
                    Err(error) => digest_error = error,
                }
            }
        }
        if scanned >= 200 {
            stopped = true;
            break;
        }
        scanned += 1;
        match scan_fuses(file) {
            Ok(found) => slices.extend(found),
            Err(_) => read_error = true,
        }
        if slices.len() >= 8 {
            stopped = true;
            break;
        }
    }
    let scan_partial = read_error || directories_unvisited;
    let state = if slices.is_empty() { "unknown" } else { "known" };
    let sentinel = if !slices.is_empty() {
        "present"
    } else if stopped || scan_partial {
        "unknown"
    } else {
        "absent"
    };
    let mut limitations = Vec::new();
    if digest.is_none() {
        if digest_error.is_empty() {
            limitations.push("artifact digest is unknown because the path has no readable file bytes".into());
        } else {
            limitations.push(format!("artifact digest is unknown: {digest_error}"));
        }
    }
    if stopped {
        limitations.push("fuse scan stopped at the file budget; absence is not proven".into());
    }
    if scan_partial {
        if slices.is_empty() {
            limitations.push("fuse scan was partial; the sentinel was not found in what was scanned".into());
        } else {
            limitations.push("fuse scan was partial; unread candidates remain".into());
        }
    }
    let implications = fuse_implications(&slices, &mut limitations);
    let result = js_obj(vec![
        ("path", js_str(path_text)),
        ("artifact_sha256", digest.map(|value| js_str(&value)).unwrap_or(Null)),
        ("container", js_str(&container)),
        ("sentinel", js_str(sentinel)),
        ("state", js_str(state)),
        ("slices", js_arr(slices)),
        ("implications", implications),
        ("launched", Bool(false)),
    ]);
    let mut unknowns = Vec::new();
    if state == "unknown" {
        if stopped {
            unknowns.push("fuse scan stopped before every file was read".into());
        }
        if scan_partial {
            unknowns.push("fuse scan was partial; the sentinel was not found in what was scanned".into());
        }
        if !stopped && !scan_partial {
            unknowns.push("fuse state is unknown because no sentinel was found".into());
        }
    }
    Ok(envelope("inspect_runtime_fuses", args.clone(), result, limitations, unknowns))
}

fn fuse_candidates(path: &Path) -> std::result::Result<(Vec<PathBuf>, bool, bool), String> {
    let root = path.canonicalize().map_err(|error| format!("inspect_runtime_fuses: {error}"))?;
    if root.is_file() {
        return Ok((vec![root], false, false));
    }
    let mut files = Vec::new();
    let mut pending = vec![root.clone()];
    let mut directories_unvisited = false;
    let mut unreadable = false;
    while let Some(dir) = pending.pop() {
        if !path_is_inside(&root, &dir) {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|error| format!("inspect_runtime_fuses: {error}"))?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    unreadable = true;
                    continue;
                }
            };
            let next = entry.path();
            let canonical = match next.canonicalize() {
                Ok(canonical) => canonical,
                Err(_) => {
                    unreadable = true;
                    continue;
                }
            };
            if !path_is_inside(&root, &canonical) {
                continue;
            }
            if canonical.is_dir() {
                if files.len() + pending.len() < 200 {
                    pending.push(canonical);
                } else {
                    directories_unvisited = true;
                }
            } else if canonical.is_file() {
                files.push(canonical);
                if files.len() >= 200 {
                    return Ok((files, true, directories_unvisited || unreadable));
                }
            }
        }
    }
    Ok((files, false, directories_unvisited || unreadable))
}

fn path_is_inside(root: &Path, candidate: &Path) -> bool {
    let Ok(root) = root.canonicalize() else { return false };
    let Ok(candidate) = candidate.canonicalize() else { return false };
    candidate.starts_with(&root)
}

fn container_kind(path: &Path) -> String {
    let Ok(mut file) = File::open(path) else { return "bytes".into() };
    let mut magic = [0u8; 4];
    if file.read(&mut magic).ok().unwrap_or(0) < 4 {
        return "bytes".into();
    }
    if magic[0] == b'M' && magic[1] == b'Z' {
        "pe".into()
    } else if magic == [0x7F, b'E', b'L', b'F'] {
        "elf".into()
    } else if magic == [0xFE, 0xED, 0xFA, 0xCE] || magic == [0xCE, 0xFA, 0xED, 0xFE] || magic == [0xFE, 0xED, 0xFA, 0xCF] || magic == [0xCF, 0xFA, 0xED, 0xFE] || magic == [0xCA, 0xFE, 0xBA, 0xBE] || magic == [0xBE, 0xBA, 0xFE, 0xCA] {
        "mach-o".into()
    } else if path.is_dir() {
        "bundle".into()
    } else {
        "bytes".into()
    }
}

fn scan_fuses(path: &Path) -> std::result::Result<Vec<Json>, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut offset = 0u64;
    let mut previous = Vec::new();
    let mut found = Vec::new();
    let mut window = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut window).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        let mut haystack = previous.clone();
        haystack.extend_from_slice(&window[..read]);
        let mut search = 0usize;
        while let Some(index) = find_subslice(&haystack[search..], FUSE_SENTINEL) {
            let at = search + index;
            let absolute = offset.saturating_sub(previous.len() as u64) + at as u64;
            if let Some(slice) = decode_fuse_slice(&haystack[at + FUSE_SENTINEL.len()..], absolute) {
                found.push(slice);
            }
            search = at + 1;
            if found.len() >= 8 {
                return Ok(found);
            }
        }
        previous = haystack[haystack.len().saturating_sub(FUSE_SENTINEL.len() - 1)..].to_vec();
        offset += read as u64;
    }
    Ok(found)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn decode_fuse_slice(tail: &[u8], offset: u64) -> Option<Json> {
    if tail.len() < 2 {
        return None;
    }
    let version = tail[0];
    let length = tail[1] as usize;
    if tail.len() < 2 + length {
        return None;
    }
    let wire = &tail[2..2 + length];
    let names = [
        "run_as_node",
        "cookie_encryption",
        "node_options",
        "node_cli_inspect",
        "embedded_archive_integrity",
        "archive_only_loading",
        "browser_process_snapshot",
        "file_protocol_extra_privileges",
        "trap_handlers",
    ];
    let mut fuses = Vec::new();
    for (index, byte) in wire.iter().enumerate() {
        let name = names.get(index).copied().unwrap_or("unassigned");
        fuses.push(js_obj(vec![
            ("index", js_num(index as u64)),
            ("name", js_str(name)),
            ("state", js_str(fuse_state_name(*byte))),
            ("raw", js_num(*byte as u64)),
        ]));
    }
    Some(js_obj(vec![
        ("offset", js_num(offset)),
        ("wire_version", js_num(version as u64)),
        ("wire_length", js_num(length as u64)),
        ("fuses", js_arr(fuses)),
    ]))
}

fn fuse_state_name(byte: u8) -> &'static str {
    match byte {
        0x30 => "disabled",
        0x31 => "enabled",
        0x72 => "removed",
        0x90 => "inherit",
        _ => "unrecognized",
    }
}

fn fuse_implications(slices: &[Json], limitations: &mut Vec<String>) -> Json {
    if slices.is_empty() {
        return Null;
    }
    let first = &slices[0];
    if slices.iter().skip(1).any(|slice| slice.get("fuses").ok() != first.get("fuses").ok()) {
        limitations.push("fuse slices disagree; implications are withheld".into());
        return Null;
    }
    let fuses = first.get("fuses").and_then(|item| item.array()).cloned().unwrap_or_default();
    let state = |name: &str| fuses.iter().find(|item| item.get("name").and_then(|value| value.text()).ok() == Some(name)).and_then(|item| item.get("state").ok()).and_then(|value| value.text().ok());
    let flag = |name: &str| match state(name) {
        Some("enabled") => Bool(true),
        Some("disabled") => Bool(false),
        _ => Null,
    };
    js_obj(vec![
        ("inspector_flags_respected", flag("node_cli_inspect")),
        ("run_as_node_respected", flag("run_as_node")),
        ("embedded_archive_integrity", flag("embedded_archive_integrity")),
        ("archive_only_loading", flag("archive_only_loading")),
    ])
}

fn analysis_input_refusal(operation: &str, issues: Vec<Json>) -> String {
    let remediation = format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    js_obj(vec![
        ("error", js_obj(vec![
            ("code", js_str("invalid_request")),
            ("category", js_str("invalid_input")),
            ("message", js_str("Analysis input is invalid. Check the arguments and try again.")),
            ("retryable", Bool(false)),
            ("remediation", js_obj(vec![("action", js_str(&remediation))])),
            ("recovery", js_obj(vec![
                ("kind", js_str("inspect_input_contract")),
                ("operation", js_str(operation)),
            ])),
            ("details", js_obj(vec![
                ("operation", js_str(operation)),
                ("issues", js_arr(issues)),
            ])),
        ])),
    ]).string()
}

fn evidence_issue(path: Vec<Json>, reason: &str, expected: Option<Json>) -> Json {
    let mut fields = vec![
        ("path", js_arr(path)),
        ("reason", js_str(reason)),
    ];
    if let Some(expected) = expected {
        fields.push(("expected", expected));
    }
    js_obj(fields)
}

fn evidence_path(prefix: &[Json], key: &str) -> Vec<Json> {
    let mut path = prefix.to_vec();
    path.push(js_str(key));
    path
}

fn evidence_enum(value: &Json, allowed: &[&str]) -> bool {
    value.text().ok().is_some_and(|text| allowed.contains(&text))
}

fn evidence_format_ok(value: &Json) -> bool {
    matches!(value, Num(text) if text == "2")
}

fn evidence_envelope_issues(value: &Json, prefix: &[Json]) -> Vec<Json> {
    let mut issues = Vec::new();
    let Obj(map) = value else {
        issues.push(evidence_issue(prefix.to_vec(), "invalid_type", Some(js_str("object"))));
        return issues;
    };
    let string_keys = ["evidence_id", "predicate_type", "operation"];
    let object_keys = ["subject", "provider"];
    let nullable_objects = ["analysis_profile", "environment", "relationship_coverage"];
    let array_keys = ["limitations", "locations", "evidence_links"];
    let optional = ["caller_input_path", "caller_input_paths"];
    let known = [
        "evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "caller_input_path", "caller_input_paths", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links",
    ];
    let confidence = ["observed", "derived", "inferred"];
    let authority = ["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"];
    let order = [
        "evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "caller_input_path", "caller_input_paths", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links",
    ];
    for key in order {
        let present = map.get(key);
        if string_keys.contains(&key) {
            match present {
                None => issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("string")))),
                Some(Str(_)) => {}
                Some(_) => issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str("string")))),
            }
        } else if key == "evidence_format" {
            if present.is_none_or(|item| !evidence_format_ok(item)) {
                issues.push(evidence_issue(evidence_path(prefix, key), "invalid_value", Some(js_arr(vec![js_i64(2)]))));
            }
        } else if object_keys.contains(&key) {
            match present {
                None => issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("object")))),
                Some(Obj(_)) => {}
                Some(_) => issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str("object")))),
            }
        } else if nullable_objects.contains(&key) {
            match present {
                None => issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("object")))),
                Some(Null) | Some(Obj(_)) => {}
                Some(_) => issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str("object")))),
            }
        } else if key == "parameters" {
            match present {
                None => issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("nonoptional")))),
                Some(Obj(_)) => {}
                Some(_) => issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str("object")))),
            }
        } else if key == "raw_result" || key == "normalized_result" {
            if present.is_none() {
                issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("nonoptional"))));
            }
        } else if key == "confidence" {
            if present.is_none_or(|item| !evidence_enum(item, &confidence)) {
                issues.push(evidence_issue(evidence_path(prefix, key), "invalid_value", Some(js_arr(confidence.iter().map(|item| js_str(item)).collect()))));
            }
        } else if key == "authority" {
            if present.is_none_or(|item| !evidence_enum(item, &authority)) {
                issues.push(evidence_issue(evidence_path(prefix, key), "invalid_value", Some(js_arr(authority.iter().map(|item| js_str(item)).collect()))));
            }
        } else if array_keys.contains(&key) {
            match present {
                None => issues.push(evidence_issue(evidence_path(prefix, key), "missing_argument", Some(js_str("array")))),
                Some(Arr(_)) => {}
                Some(_) => issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str("array")))),
            }
        } else if optional.contains(&key) {
            if let Some(item) = present {
                let ok = if key == "caller_input_path" { matches!(item, Str(_)) } else { matches!(item, Obj(_)) };
                if !ok {
                    let expected = if key == "caller_input_path" { "string" } else { "object" };
                    issues.push(evidence_issue(evidence_path(prefix, key), "invalid_type", Some(js_str(expected))));
                }
            }
        }
    }
    for key in map.keys() {
        if !known.contains(&key.as_str()) {
            issues.push(evidence_issue(evidence_path(prefix, key), "unknown_argument", None));
        }
    }
    issues
}

fn reconcile_javascript_runtime(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["static_layers", "runtime_observations"], &[])?;
    let layers = map.get("static_layers").ok_or("static_layers must be an array")?.array().map_err(|_| "static_layers must be an array".to_string())?;
    let observations = map.get("runtime_observations").ok_or("runtime_observations must be an array")?.array().map_err(|_| "runtime_observations must be an array".to_string())?;
    if layers.is_empty() || observations.is_empty() {
        return Err("reconcile_javascript_runtime: static_layers and runtime_observations are required".into());
    }
    let mut envelope_issues = Vec::new();
    let mut resolved_layers = Vec::new();
    for (index, layer) in layers.iter().enumerate() {
        let analysis = resolve_evidence(layer.get("analysis").unwrap_or(layer))?;
        let prefix = vec![js_str("static_layers"), js_i64(index as i64), js_str("analysis")];
        envelope_issues.extend(evidence_envelope_issues(&analysis, &prefix));
        resolved_layers.push(analysis);
    }
    let mut resolved_observations = Vec::new();
    for (index, observation) in observations.iter().enumerate() {
        let evidence = resolve_evidence(observation)?;
        let prefix = vec![js_str("runtime_observations"), js_i64(index as i64)];
        envelope_issues.extend(evidence_envelope_issues(&evidence, &prefix));
        resolved_observations.push(evidence);
    }
    if !envelope_issues.is_empty() {
        return Err(analysis_input_refusal("reconcile_javascript_runtime", envelope_issues));
    }
    let mut layer_summaries = Vec::new();
    let mut graphs = Vec::new();
    let mut static_nodes = Vec::new();
    let mut evidence_ids = Vec::new();
    for (layer, analysis) in layers.iter().zip(resolved_layers.iter()) {
        let role = layer.get("role").and_then(|item| item.text()).unwrap_or("application");
        let operation = analysis.get("operation").and_then(|item| item.text()).unwrap_or("");
        let has_graph = analysis.get("graph").is_ok() || analysis.get("normalized_result").ok().and_then(|item| item.get("graph").ok()).is_some();
        if operation != "analyze_javascript_application" && !has_graph {
            return Err("reconcile_javascript_runtime: static layer is not analyze_javascript_application evidence".into());
        }
        let result = analysis.get("normalized_result").cloned().unwrap_or(analysis.clone());
        let evidence_id = match analysis.get("evidence_id").and_then(|item| item.text()) {
            Ok(item) => item.to_string(),
            // The analysis is an Evidence envelope that carries no identifier.
            // Its identifier is the canonical digest of its own semantic
            // fields, the same derivation every other producer of an Evidence
            // record uses, so a record that arrives without one is identified
            // the way its producer would have identified it.
            Err(_) => crate::evidence_bundle::evidence_id(&analysis),
        };
        evidence_ids.push(evidence_id.clone());
        let mappings = layer.get("runtime_mappings").cloned().unwrap_or(js_arr(vec![]));
        let layer_id = format!("jrl_{}", sha256_hex(js_obj(vec![
            ("role", js_str(role)),
            ("evidence_id", js_str(&evidence_id)),
            ("runtime_mappings", mappings.clone()),
        ]).string().as_bytes()));
        let graph = result.get("graph").cloned().unwrap_or(Null);
        let graph_id = graph.get("graph_id").and_then(|item| item.text()).unwrap_or("jag_0000000000000000000000000000000000000000000000000000000000000000");
        layer_summaries.push(js_obj(vec![
            ("layer_id", js_str(&layer_id)),
            ("role", js_str(role)),
            ("evidence_id", js_str(&evidence_id)),
            ("graph_id", js_str(graph_id)),
            ("root_artifact_sha256", result.get("root_artifact_sha256").cloned().unwrap_or(js_str("0000000000000000000000000000000000000000000000000000000000000000"))),
            ("input_path", result.get("input_path").cloned().unwrap_or(js_str("."))),
            ("format", result.get("format").cloned().unwrap_or(js_str("directory"))),
            ("runtime_mappings", mappings),
        ]));
        if let Ok(nodes) = graph.get("nodes").and_then(|item| item.array()) {
            for node in nodes {
                static_nodes.push((layer_id.clone(), node.clone()));
            }
        }
        graphs.push(graph);
    }
    let mut capture_summaries = Vec::new();
    let mut runtime_scripts = Vec::new();
    for evidence in &resolved_observations {
        let evidence_id = evidence.get("evidence_id").and_then(|item| item.text()).unwrap_or("").to_string();
        if !evidence_id.is_empty() { evidence_ids.push(evidence_id.clone()); }
        let result = evidence.get("normalized_result").cloned().unwrap_or(evidence.clone());
        let kind = if evidence.get("operation").and_then(|item| item.text()).ok() == Some("observe_javascript_runtime") { "v8-inspector" } else { "browser" };
        let target_key = result.get("target").and_then(|item| item.get("target_id")).and_then(|item| item.text()).unwrap_or("runtime");
        let target_location = runtime_target_location(&result);
        let scripts = result.get("scripts").and_then(|item| item.get("items")).and_then(|item| item.array()).cloned().unwrap_or_default();
        let target_node = format!("jag_node_{}", &sha256_hex(format!("target:{evidence_id}").as_bytes())[..64]);
        capture_summaries.push(js_obj(vec![
            ("evidence_id", js_str(&evidence_id)),
            ("capture_sha256", js_str(&sha256_hex(result.string().as_bytes()))),
            ("kind", js_str(kind)),
            ("target_node_id", js_str(&target_node)),
            ("target_key", js_str(target_key)),
            ("target_location", target_location),
            ("frames", js_num(result.get("frames").and_then(|item| item.array()).map(|items| items.len()).unwrap_or(0) as u64)),
            ("scripts", js_num(scripts.len() as u64)),
            ("workers", js_num(0)),
            ("scripts_complete_within_scope", Bool(result.get("capture").and_then(|item| item.get("truncated")).ok() != Some(&Bool(true)))),
        ]));
        for script in scripts {
            runtime_scripts.push((evidence_id.clone(), target_node.clone(), script));
        }
    }
    let mut reconciliations = Vec::new();
    let mut load_states = Vec::new();
    let mut matched = 0u64;
    let mut unmatched = 0u64;
    for (layer_id, node) in &static_nodes {
        let node_id = node.get("node_id").and_then(|item| item.text()).unwrap_or("");
        if node_id.is_empty() { continue; }
        let entity_kind = node.get("kind").and_then(|item| item.text()).unwrap_or("");
        if !matches!(entity_kind, "javascript-asset" | "javascript-chunk" | "javascript-module") { continue; }
        let sha = static_content_sha(node);
        let path = static_artifact_path(node);
        let hit = runtime_scripts.iter().find(|(_, _, script)| {
            let runtime_sha = script.get("sha256").or_else(|_| script.get("content_sha256")).and_then(|item| item.text()).unwrap_or("");
            (!sha.is_empty() && sha == runtime_sha) || paths_correspond(&path, &runtime_script_path(script))
        });
        let status = if hit.is_some() { "loaded" } else { "not-observed-in-capture" };
        let reason = if hit.is_some() { "runtime-script-correspondence" } else { "not-observed-in-bounded-capture" };
        let runtime_ids = hit.map(|(_, node_id, _)| vec![js_str(node_id)]).unwrap_or_default();
        if hit.is_some() { matched += 1; } else { unmatched += 1; }
        load_states.push(js_obj(vec![
            ("static_layer_id", js_str(layer_id)),
            ("static_node_id", js_str(node_id)),
            ("kind", js_str(entity_kind)),
            ("status", js_str(status)),
            ("runtime_node_ids", js_arr(runtime_ids)),
            ("reason", js_str(reason)),
        ]));
        if let Some((evidence_id, runtime_node, _)) = hit {
            let item_semantic = js_obj(vec![
                ("layer", js_str(layer_id)),
                ("node", js_str(node_id)),
                ("runtime", js_str(runtime_node)),
            ]);
            reconciliations.push(js_obj(vec![
                ("reconciliation_id", js_str(&format!("jrr_item_{}", sha256_hex(item_semantic.string().as_bytes())))),
                ("entity_kind", js_str("script")),
                ("runtime_evidence_id", js_str(evidence_id)),
                ("runtime_node_id", js_str(runtime_node)),
                ("basis", js_str(if sha.is_empty() { "artifact-path" } else { "content-sha256" })),
                ("confidence", js_str(if sha.is_empty() { "medium" } else { "exact" })),
                ("reason", js_str(if sha.is_empty() { "unique-location-match" } else { "unique-content-match" })),
                ("candidate_static_count", js_num(1)),
                ("candidate_static_nodes", js_arr(vec![js_obj(vec![("static_layer_id", js_str(layer_id)), ("static_node_id", js_str(node_id))])])),
                ("static_layer_id", js_str(layer_id)),
                ("static_node_id", js_str(node_id)),
                ("status", js_str("matched")),
            ]));
        }
    }
    let graph = graphs.into_iter().find(|item| !matches!(item, Null)).unwrap_or_else(|| js_obj(vec![
        ("graph_id", js_str("jag_0000000000000000000000000000000000000000000000000000000000000000")),
        ("root_node_ids", js_arr(vec![js_str("jag_node_0000000000000000000000000000000000000000000000000000000000000000")])),
        ("nodes", js_arr(vec![])),
        ("edges", js_arr(vec![])),
        ("coverage", js_obj(vec![("status", js_str("unknown")), ("truncated", Bool(false)), ("omitted_count", Null), ("limits", js_arr(vec![]))])),
        ("limitations", js_arr(vec![js_str("No static application graph was present in the supplied evidence.")])),
    ]));
    let digest_correspondence = reconcile_javascript_runtime_retired(args)
        .ok()
        .and_then(|item| item.get("normalized_result").ok().cloned())
        .unwrap_or(Null);
    let limitations = vec![
        "Only caller-supplied, semantically verified Evidence records were reconciled.".to_string(),
        "Digest equality establishes byte identity but not code reachability, module initialization, or feature execution.".to_string(),
        "A static module resident in an observed bundle is not reported as executed.".to_string(),
        "Not-observed means absent from the bounded captures in scope, never globally unloaded.".to_string(),
        "Caller-declared file and URL mappings are inference inputs and do not expand CDP origin or filesystem-root authority.".to_string(),
        "Source-map authority remains separate from passive runtime authority.".to_string(),
    ];
    let semantic = js_obj(vec![
        ("static_layers", js_arr(layer_summaries.clone())),
        ("runtime_captures", js_arr(capture_summaries.clone())),
        ("graph", graph.clone()),
        ("summary", js_obj(vec![
            ("runtime_targets", js_num(capture_summaries.len() as u64)),
            ("runtime_frames", js_num(0)),
            ("runtime_scripts", js_num(runtime_scripts.len() as u64)),
            ("runtime_workers", js_num(0)),
            ("matched", js_num(matched)),
            ("ambiguous", js_num(0)),
            ("unmatched", js_num(unmatched)),
            ("unknown", js_num(0)),
            ("static_loaded", js_num(matched)),
            ("static_resident", js_num(0)),
            ("static_not_observed", js_num(unmatched)),
            ("static_unknown", js_num(0)),
        ])),
        ("reconciliations", js_arr(reconciliations)),
        ("static_load_states", js_arr(load_states)),
        ("digest_correspondence", digest_correspondence),
        ("source_map_authority", js_obj(vec![
            ("used_for_primary_matching", Bool(false)),
            ("static_layer_count", js_num(layer_summaries.len() as u64)),
            ("runtime_script_declarations", js_num(0)),
            ("limitation", js_str("Source-map declarations and original-source content retain separate static authority and are not used as primary runtime byte matches.")),
        ])),
        ("coverage", js_obj(vec![
            ("status", js_str("complete-within-inputs")),
            ("truncated", Bool(false)),
            ("omitted_runtime_entities", js_num(0)),
            ("omitted_reconciliation_items", js_num(0)),
            ("omitted_static_load_states", js_num(0)),
            ("omitted_graph_items", js_num(0)),
        ])),
        ("evidence_links", js_arr(evidence_ids.into_iter().map(|item| js_str(&item)).collect())),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    let mut result = semantic;
    if let Obj(fields) = &mut result {
        let id = format!("jrr_{}", sha256_hex(js_obj(fields.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>()).string().as_bytes()));
        fields.insert("reconciliation_id".into(), js_str(&id));
    }
    let provider = js_obj(vec![
        ("id", js_str("rea-javascript-runtime-reconciliation")),
        ("name", js_str("REA JavaScript runtime reconciliation")),
        ("version", js_str("1")),
    ]);
    let subject_identity = js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("not-observed"))]);
    let limits = result.get("limitations").cloned().unwrap_or(js_arr(vec![]));
    let evidence_links = result.get("evidence_links").cloned().unwrap_or(js_arr(vec![]));
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    let body = crate::evidence_bundle::seal_evidence_record(js_obj(vec![
        ("evidence_format", js_num(2)),
        ("subject", js_obj(vec![("identity", subject_identity), ("name", Null), ("local_path", Null)])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.javascript-runtime-reconciliation")),
        ("operation", js_str("reconcile_javascript_runtime")),
        ("parameters", args.clone()),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", js_str("inferred")),
        ("authority", js_str("analyst-inference")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", js_arr(vec![])),
        ("evidence_links", evidence_links),
    ]));
    remember_evidence(&body);
    Ok(body)
}

fn runtime_target_location(result: &Json) -> Json {
    let location = result.get("target").ok().and_then(|item| item.get("location").ok());
    if let Some(location) = location {
        if let Ok(text) = location.text() {
            if !text.is_empty() { return js_str(text); }
        }
        if let Ok(path) = location.get("file_path").and_then(|item| item.text()) {
            if !path.is_empty() { return js_str(path); }
        }
        if let Ok(url) = location.get("sanitized_url").and_then(|item| item.text()) {
            if !url.is_empty() { return js_str(url); }
        }
        if location.get("kind").and_then(|item| item.text()).ok() == Some("unresolved") {
            return location.clone();
        }
    }
    result.get("target").ok().and_then(|item| item.get("url").ok()).and_then(|item| item.text().ok())
        .filter(|text| !text.is_empty())
        .map(js_str)
        .unwrap_or_else(|| js_obj(vec![
            ("kind", js_str("unresolved")),
            ("reported_url", js_str("")),
            ("reason", js_str("location-authorization-not-attempted")),
        ]))
}

fn static_content_sha(node: &Json) -> String {
    if let Ok(text) = node.get("sha256").or_else(|_| node.get("content_sha256")).and_then(|item| item.text()) {
        if text.len() == 64 { return text.to_string(); }
    }
    if let Ok(observations) = node.get("observations").and_then(|item| item.array()) {
        for observation in observations {
            if let Ok(text) = observation.get("evidence").and_then(|item| item.get("artifact")).and_then(|item| item.get("sha256")).and_then(|item| item.text()) {
                if text.len() == 64 { return text.to_string(); }
            }
        }
    }
    String::new()
}

fn static_artifact_path(node: &Json) -> String {
    for key in ["path", "module_path"] {
        if let Ok(text) = node.get(key).and_then(|item| item.text()) {
            if !text.is_empty() { return text.replace('\\', "/"); }
        }
    }
    if let Ok(observations) = node.get("observations").and_then(|item| item.array()) {
        for observation in observations {
            if let Ok(text) = observation.get("label").and_then(|item| item.text()) {
                if !text.is_empty() { return text.replace('\\', "/"); }
            }
            if let Ok(text) = observation.get("evidence").and_then(|item| item.get("location")).and_then(|item| item.get("value")).and_then(|item| item.get("path")).and_then(|item| item.text()) {
                if !text.is_empty() { return text.replace('\\', "/"); }
            }
        }
    }
    String::new()
}

fn runtime_script_path(script: &Json) -> String {
    let mut values = Vec::new();
    for key in ["url", "file_path", "reported_url"] {
        if let Ok(text) = script.get(key).and_then(|item| item.text()) { values.push(text.to_string()); }
    }
    if let Ok(location) = script.get("location") {
        for key in ["file_path", "sanitized_url", "reported_url"] {
            if let Ok(text) = location.get(key).and_then(|item| item.text()) { values.push(text.to_string()); }
        }
    }
    values.into_iter().find(|item| !item.is_empty()).unwrap_or_default()
}

fn paths_correspond(static_path: &str, runtime_path: &str) -> bool {
    if static_path.is_empty() || runtime_path.is_empty() { return false; }
    let left = static_path.trim_start_matches("./").to_ascii_lowercase();
    let right = runtime_path.replace('\\', "/").to_ascii_lowercase();
    if right.ends_with(&left) || left.ends_with(&right) { return true; }
    let right_name = right.rsplit(['/', ':']).next().unwrap_or(&right);
    !left.contains('/') && left == right_name && !right_name.is_empty()
}

fn reconcile_javascript_runtime_retired(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["static_layers", "runtime_observations"], &[])?;
    let static_layers = resolve_evidence_list(map.get("static_layers").ok_or("Missing static_layers")?)?;
    let runtime = resolve_evidence_list(map.get("runtime_observations").ok_or("Missing runtime_observations")?)?;
    let static_items = collect_digest_items(&static_layers, "static");
    let runtime_items = collect_digest_items(&runtime, "runtime");
    let mut matches = Vec::new();
    let mut ambiguities = Vec::new();
    let mut used_runtime = BTreeSet::new();
    for item in &static_items {
        if item.digest.is_empty() {
            continue;
        }
        let hits: Vec<_> = runtime_items.iter().enumerate().filter(|(_, other)| other.digest == item.digest).collect();
        if hits.len() > 1 {
            ambiguities.push(js_obj(vec![
                ("digest", js_str(&item.digest)),
                ("reason", js_str("multiple runtime records share this digest")),
            ]));
            continue;
        }
        if let Some((index, hit)) = hits.first() {
            used_runtime.insert(*index);
            matches.push(js_obj(vec![
                ("digest", js_str(&item.digest)),
                ("static_ref", js_str(&item.reference)),
                ("runtime_ref", js_str(&hit.reference)),
                ("authority", js_str("digest")),
            ]));
        }
    }
    let matched_static: BTreeSet<_> = matches.iter().filter_map(|item| item.get("static_ref").and_then(|value| value.text()).ok().map(|text| text.to_string())).collect();
    for item in &static_items {
        if item.digest.is_empty() || matched_static.contains(&item.reference) {
            continue;
        }
        let path_hits: Vec<_> = runtime_items.iter().enumerate().filter(|(_, other)| !item.declared.is_empty() && item.declared == other.declared).collect();
        if path_hits.len() == 1 {
            let (index, hit) = path_hits[0];
            used_runtime.insert(index);
            matches.push(js_obj(vec![
                ("digest", Null),
                ("static_ref", js_str(&item.reference)),
                ("runtime_ref", js_str(&hit.reference)),
                ("authority", js_str("declared-path")),
            ]));
        } else if path_hits.len() > 1 {
            ambiguities.push(js_obj(vec![("declared", js_str(&item.declared)), ("reason", js_str("declared path is ambiguous"))]));
        }
    }
    let matched_refs: BTreeSet<_> = matches.iter().filter_map(|item| item.get("static_ref").and_then(|value| value.text()).ok().map(|text| text.to_string())).collect();
    let unmatched_static: Vec<Json> = static_items.iter().filter(|item| !matched_refs.contains(&item.reference)).map(|item| js_str(&item.reference)).collect();
    let unmatched_runtime: Vec<Json> = runtime_items.iter().enumerate().filter(|(index, _)| !used_runtime.contains(index)).map(|(_, item)| js_str(&item.reference)).collect();
    let partial: Vec<Json> = runtime.iter().filter(|item| {
        let operation = item.get("operation").and_then(|value| value.text()).unwrap_or("");
        operation == "capture_desktop_shell_scenario"
    }).map(|item| js_obj(vec![
        ("evidence_id", item.get("evidence_id").cloned().unwrap_or(Null)),
        ("partial", Bool(true)),
        ("reason", js_str("active capture is a target-only runtime record")),
    ])).collect();
    let result = js_obj(vec![
        ("matches", js_arr(matches)),
        ("unmatched_static", js_arr(unmatched_static)),
        ("unmatched_runtime", js_arr(unmatched_runtime)),
        ("ambiguities", js_arr(ambiguities)),
        ("partial_runtime", js_arr(partial)),
        ("source_map_authority", js_str("separate-not-applied")),
    ]);
    Ok(envelope("reconcile_javascript_runtime", args.clone(), result, Vec::new(), vec!["source-map authority is not used as runtime identity".into()]))
}

struct DigestItem {
    digest: String,
    declared: String,
    reference: String,
}

fn resolve_evidence_list(value: &Json) -> std::result::Result<Vec<Json>, String> {
    let Arr(items) = value else { return Err("evidence list must be an array".into()) };
    let mut out = Vec::new();
    for item in items {
        out.push(resolve_evidence(item)?);
    }
    Ok(out)
}

fn resolve_evidence(value: &Json) -> std::result::Result<Json, String> {
    if let Ok(kind) = value.get("kind").and_then(|item| item.text()) {
        if kind == "retained-evidence" {
            let id = value.get("evidence_id").and_then(|item| item.text()).unwrap_or("");
            if !(id.starts_with("ev_") && id.len() == 67 && id[3..].bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())) {
                return Err("evidence_id is not an ev_ digest".into());
            }
            return recall_evidence(id);
        }
    }
    Ok(value.clone())
}

fn collect_digest_items(records: &[Json], label: &str) -> Vec<DigestItem> {
    let mut out = Vec::new();
    for (index, record) in records.iter().enumerate() {
        walk_digests(record, &format!("{label}[{index}]"), &mut out);
    }
    out
}

fn walk_digests(value: &Json, path: &str, out: &mut Vec<DigestItem>) {
    match value {
        Obj(map) => {
            let digest = map.get("sha256").and_then(text_of).unwrap_or("").to_string();
            let declared = map.get("url").or_else(|| map.get("path")).or_else(|| map.get("source")).and_then(text_of).unwrap_or("").to_string();
            if digest.len() == 64 || !declared.is_empty() {
                if map.contains_key("sha256") || map.contains_key("url") || map.contains_key("path") || map.contains_key("script_id") {
                    out.push(DigestItem { digest, declared, reference: path.to_string() });
                }
            }
            for (key, child) in map {
                walk_digests(child, &format!("{path}.{key}"), out);
            }
        }
        Arr(items) => {
            for (index, child) in items.iter().enumerate() {
                walk_digests(child, &format!("{path}[{index}]"), out);
            }
        }
        _ => {}
    }
}

fn inspect_web_network_capture(args: &Json) -> std::result::Result<Json, String> {
    return live_inspect_web_network_capture(args);
    #[allow(unreachable_code)]
    let map = as_map(args)?;
    require_keys(map, &["capture_path", "format"], &["record_ordinals", "max_input_bytes", "max_reply_bytes", "max_nesting_depth", "protobuf", "sensitive_values", "capture_timeout_ms", "detail"])?;
    let path_text = text_field(map, "capture_path")?;
    let format = text_field(map, "format")?;
    if !matches!(format, "har" | "mitmproxy" | "saz" | "qlog") {
        return Err("format is outside the allowed set".into());
    }
    let detail = opt_text(map, "detail")?.unwrap_or("complete");
    if !matches!(detail, "complete" | "summary") {
        return Err("detail must be complete or summary".into());
    }
    let requested_input = opt_i64(map, "max_input_bytes", MAX_CAPTURE_INPUT, 1, 9_007_199_254_740_991)?;
    let max_input = requested_input.min(MAX_CAPTURE_INPUT) as u64;
    let requested_reply = opt_i64(map, "max_reply_bytes", MAX_CAPTURE_REPLY, 1, 9_007_199_254_740_991)?;
    let max_reply = requested_reply as usize;
    let max_depth = opt_i64(map, "max_nesting_depth", 64, 1, 996)? as usize;
    let capture_timeout = opt_i64(map, "capture_timeout_ms", 30_000, 1, i32::MAX as i64)? as u64;
    let budget = CaptureBudget { deadline: Instant::now() + Duration::from_millis(capture_timeout.max(1)), max_depth };
    let metadata = fs::metadata(path_text).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
    if metadata.len() > max_input {
        return Err("inspect_web_network_capture: capture exceeds max_input_bytes".into());
    }
    ensure_budget(&budget)?;
    let bytes = read_limited(path_text, max_input)?;
    let sensitive = string_list(map, "sensitive_values")?;
    let ordinals = match map.get("record_ordinals") {
        None => None,
        Some(Arr(items)) if !items.is_empty() => {
            let mut values = Vec::new();
            for item in items {
                let Some(value) = json_i64(item) else { return Err("record_ordinals entries must be integers".into()) };
                if value < 0 {
                    return Err("record_ordinals entries must be >= 0".into());
                }
                values.push(value as usize);
            }
            Some(values)
        }
        Some(_) => return Err("record_ordinals must be a non-empty array".into()),
    };
    let mut records = match format {
        "har" => decode_har(&bytes, &budget)?,
        "qlog" => decode_qlog(&bytes, &budget)?,
        "saz" => decode_saz(&bytes, &budget)?,
        "mitmproxy" => decode_flow_document(&bytes, &budget)?,
        _ => return Err("format is outside the allowed set".into()),
    };
    if let Some(schema) = map.get("protobuf") {
        apply_protobuf(&mut records, schema, &bytes, &budget)?;
    }
    if let Some(wanted) = &ordinals {
        let max = records.len();
        for ordinal in wanted {
            if *ordinal >= max {
                return Err(format!("record_ordinals entry {ordinal} is outside the decoded capture"));
            }
        }
        let wanted_set: BTreeSet<_> = wanted.iter().copied().collect();
        records.retain(|record| record.get("ordinal").ok().and_then(json_i64).is_some_and(|value| wanted_set.contains(&(value as usize))));
    }
    let mut encoded_records = Vec::new();
    for mut record in records {
        record = redact_sensitive(&record, &sensitive);
        strip_transport_secrets(&mut record);
        encoded_records.push(record);
    }
    let credentials_excluded = encoded_records.iter().all(record_excludes_transport_credentials);
    let result = js_obj(vec![
        ("format", js_str(format)),
        ("capture_path", js_str(path_text)),
        ("records", js_arr(encoded_records)),
        ("credentials_excluded", Bool(credentials_excluded)),
    ]);
    let mut parameters = args.clone();
    if let Obj(fields) = &mut parameters {
        if fields.contains_key("sensitive_values") {
            fields.insert("sensitive_values".into(), js_arr(vec![js_str("[redacted]"); sensitive.len()]));
        }
    }
    let body = envelope("inspect_web_network_capture", parameters, result, Vec::new(), vec!["original transport bytes for text fields are not reconstructed".into(), "browser transaction attribution is unknown".into()]);
    if body.string().len() > max_reply {
        return Err("inspect_web_network_capture: reply exceeds max_reply_bytes".into());
    }
    if detail == "summary" {
        let count = body.get("normalized_result").and_then(|item| item.get("records")).and_then(|item| item.array()).map(|items| items.len()).unwrap_or(0);
        return Ok(js_obj(vec![
            ("operation", js_str("inspect_web_network_capture")),
            ("normalized_result", js_obj(vec![
                ("parent_evidence_id", body.get("evidence_id").cloned().unwrap_or(Null)),
                ("detail", js_str("summary")),
                ("record_count", js_num(count as u64)),
                ("capture_path", js_str(path_text)),
            ])),
            ("evidence_id", body.get("evidence_id").cloned().unwrap_or(Null)),
            ("limitations", body.get("limitations").cloned().unwrap_or(js_arr(vec![]))),
            ("unknowns", body.get("unknowns").cloned().unwrap_or(js_arr(vec![]))),
        ]));
    }
    Ok(body)
}

fn redact_sensitive(value: &Json, sensitive: &[String]) -> Json {
    match value {
        Str(text) => {
            let mut out = text.clone();
            for secret in sensitive {
                if !secret.is_empty() {
                    out = out.replace(secret, "[redacted]");
                }
            }
            Str(out)
        }
        Arr(items) => Arr(items.iter().map(|item| redact_sensitive(item, sensitive)).collect()),
        Obj(map) => {
            let named = map.get("name").and_then(text_of).unwrap_or("");
            let name_is_credential = credential_header(&named.to_ascii_lowercase());
            Obj(map.iter().map(|(key, item)| {
                let lower = key.to_ascii_lowercase();
                if credential_header(&lower) {
                    (key.clone(), js_str("[redacted]"))
                } else if name_is_credential && matches!(lower.as_str(), "value" | "text" | "string_value") {
                    match item {
                        Str(_) | Num(_) => (key.clone(), js_str("[redacted]")),
                        _ => (key.clone(), redact_sensitive(item, sensitive)),
                    }
                } else {
                    (key.clone(), redact_sensitive(item, sensitive))
                }
            }).collect())
        }
        other => other.clone(),
    }
}

fn credential_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("token")
        || name.contains("secret")
        || name.contains("password")
        || name.contains("passwd")
        || name.contains("authorization")
        || name.contains("cookie")
        || name.contains("api-key")
        || name.contains("api_key")
        || name.contains("apikey")
        || name.contains("x-auth")
        || name.contains("session-id")
        || name.contains("sessionid")
}

struct CaptureBudget {
    deadline: Instant,
    max_depth: usize,
}

fn ensure_budget(budget: &CaptureBudget) -> std::result::Result<(), String> {
    if Instant::now() >= budget.deadline {
        return Err("decode: capture_timeout_ms elapsed".into());
    }
    Ok(())
}

fn read_limited(path: &str, max_bytes: u64) -> std::result::Result<Vec<u8>, String> {
    let metadata = fs::metadata(path).map_err(|error| format!("decode: {error}"))?;
    if metadata.len() > max_bytes {
        return Err("input exceeds the read ceiling".into());
    }
    let mut file = File::open(path).map_err(|error| format!("decode: {error}"))?;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = file.read(&mut buf).map_err(|error| format!("decode: {error}"))?;
        if read == 0 {
            break;
        }
        let Some(next) = bytes.len().checked_add(read) else {
            return Err("input exceeds the read ceiling".into());
        };
        if next > max_bytes as usize {
            return Err("input exceeds the read ceiling".into());
        }
        bytes.extend_from_slice(&buf[..read]);
    }
    Ok(bytes)
}

fn redact_resource_url(url: &str) -> String {
    let stripped = strip_userinfo(url);
    let (without_fragment, had_fragment) = match stripped.split_once('#') {
        Some((left, _)) => (left.to_string(), true),
        None => (stripped, false),
    };
    let (base, query) = match without_fragment.split_once('?') {
        Some((base, query)) => (base.to_string(), Some(query.to_string())),
        None => (without_fragment, None),
    };
    let mut out = base;
    if let Some(query) = query {
        let mut pairs = Vec::new();
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let name = part.split_once('=').map(|(name, _)| name).unwrap_or(part);
            pairs.push(format!("{name}=[redacted]"));
        }
        if !pairs.is_empty() {
            out.push('?');
            out.push_str(&pairs.join("&"));
        }
    }
    if had_fragment {
        out.push_str("#[redacted]");
    }
    out
}

fn strip_transport_secrets(record: &mut Json) {
    let Obj(map) = record else { return };
    if let Some(Str(url)) = map.get("url").cloned() {
        map.insert("url".into(), js_str(&redact_resource_url(&url)));
    }
    if map.contains_key("body") {
        map.insert("body".into(), Null);
    }
}

fn record_excludes_transport_credentials(record: &Json) -> bool {
    let url = record.get("url").and_then(|item| item.text()).unwrap_or("");
    if url.split_once("://").is_some_and(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(rest).contains('@')) {
        return false;
    }
    if let Some((_, query_and_fragment)) = url.split_once('?') {
        let query = query_and_fragment.split('#').next().unwrap_or(query_and_fragment);
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let value = part.split_once('=').map(|(_, value)| value).unwrap_or(part);
            if value != "[redacted]" {
                return false;
            }
        }
    }
    match record.get("body") {
        Ok(Null) | Err(_) => {}
        Ok(_) => return false,
    }
    !tree_has_credential_value(record)
}

fn tree_has_credential_value(value: &Json) -> bool {
    match value {
        Obj(map) => {
            let named = map.get("name").and_then(text_of).unwrap_or("");
            if credential_header(&named.to_ascii_lowercase()) {
                if let Some(raw) = map.get("value").and_then(|item| match item { Str(text) | Num(text) => Some(text.as_str()), _ => None }) {
                    if !raw.is_empty() && raw != "[redacted]" {
                        return true;
                    }
                }
            }
            map.iter().any(|(key, item)| {
                if credential_header(&key.to_ascii_lowercase()) {
                    if let Some(text) = item.text().ok() {
                        if text != "[redacted]" {
                            return true;
                        }
                    }
                }
                tree_has_credential_value(item)
            })
        }
        Arr(items) => items.iter().any(tree_has_credential_value),
        _ => false,
    }
}

fn decode_har(bytes: &[u8], budget: &CaptureBudget) -> std::result::Result<Vec<Json>, String> {
    ensure_budget(budget)?;
    let text = std::str::from_utf8(bytes).map_err(|_| "decode: HAR capture is not UTF-8".to_string())?;
    let value = parse_json_depth(text, budget.max_depth).map_err(|error| format!("decode: {error}"))?;
    let entries = value.get("log").and_then(|item| item.get("entries")).and_then(|item| item.array()).map_err(|_| "decode: capture is not HAR 1.2".to_string())?;
    let version = value.get("log").and_then(|item| item.get("version")).and_then(|item| item.text()).unwrap_or("");
    if version != "1.2" {
        return Err("decode: capture is not HAR 1.2".into());
    }
    let mut records = Vec::new();
    for (ordinal, entry) in entries.iter().enumerate() {
        let method = entry.get("request").and_then(|item| item.get("method")).and_then(|item| item.text()).unwrap_or("");
        let url = entry.get("request").and_then(|item| item.get("url")).and_then(|item| item.text()).unwrap_or("");
        let status = entry.get("response").and_then(|item| item.get("status")).cloned().unwrap_or(Null);
        let mime = entry.get("response").and_then(|item| item.get("content")).and_then(|item| item.get("mimeType")).cloned().unwrap_or(Null);
        let body = entry.get("response").and_then(|item| item.get("content")).and_then(|item| item.get("text")).and_then(|item| item.text()).unwrap_or("");
        let header_names = header_names(entry.get("request").ok());
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("method", js_str(method)),
            ("url", js_str(&url)),
            ("status", status),
            ("response_mime", mime),
            ("request_header_names", header_names),
            ("body_sha256", if body.is_empty() { Null } else { js_str(&sha256_hex(body.as_bytes())) }),
            ("body_bytes", js_num(body.len() as u64)),
            ("body", if body.is_empty() { Null } else { js_str(body) }),
        ]));
    }
    Ok(records)
}

fn header_names(request: Option<&Json>) -> Json {
    let Some(headers) = request.and_then(|item| item.get("headers").ok()).and_then(|item| item.array().ok()) else {
        return js_arr(vec![]);
    };
    js_arr(headers.iter().filter_map(|header| header.get("name").and_then(|item| item.text()).ok().map(|name| js_str(name))).collect())
}

fn decode_qlog(bytes: &[u8], budget: &CaptureBudget) -> std::result::Result<Vec<Json>, String> {
    ensure_budget(budget)?;
    let text = std::str::from_utf8(bytes).map_err(|_| "decode: qlog capture is not UTF-8".to_string())?;
    let value = parse_json_depth(text, budget.max_depth).map_err(|error| format!("decode: {error}"))?;
    let version = value.get("qlog_version").and_then(|item| item.text()).map_err(|_| "decode: qlog document is missing qlog_version".to_string())?;
    if version != "0.3" {
        return Err("decode: qlog_version is not 0.3".into());
    }
    let events = qlog_events(&value).ok_or("decode: capture is not a qlog 0.3 document")?;
    let mut records = Vec::new();
    for (ordinal, (trace_index, event)) in events.iter().enumerate() {
        let name = event.get("name").and_then(|item| item.text()).unwrap_or("");
        let data = event.get("data").cloned().unwrap_or(Null);
        let stream = data.get("stream_id").cloned().unwrap_or(Null);
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("trace_index", js_num(*trace_index as u64)),
            ("name", js_str(name)),
            ("time", event.get("time").cloned().unwrap_or(Null)),
            ("stream_id", stream),
            ("offset", data.get("offset").cloned().unwrap_or(Null)),
            ("length", data.get("length").cloned().unwrap_or(Null)),
            ("recovered_body", Null),
        ]));
    }
    Ok(records)
}

fn qlog_events(value: &Json) -> Option<Vec<(usize, Json)>> {
    if let Ok(events) = value.get("trace").and_then(|item| item.get("events")).and_then(|item| item.array()) {
        return Some(events.iter().cloned().map(|event| (0, event)).collect());
    }
    let traces = value.get("traces").and_then(|item| item.array()).ok()?;
    let mut out = Vec::new();
    for (index, trace) in traces.iter().enumerate() {
        let events = trace.get("events").and_then(|item| item.array()).ok()?;
        for event in events {
            out.push((index, event.clone()));
        }
    }
    Some(out)
}

fn decode_saz(bytes: &[u8], budget: &CaptureBudget) -> std::result::Result<Vec<Json>, String> {
    ensure_budget(budget)?;
    let files = read_zip(bytes, Some(budget)).map_err(|error| format!("decode: {error}"))?;
    let mut pairs: BTreeMap<String, (Option<Vec<u8>>, Option<Vec<u8>>)> = BTreeMap::new();
    for (name, data) in files {
        let lower = name.replace('\\', "/");
        if let Some(stem) = lower.strip_prefix("raw/") {
            if let Some(id) = stem.strip_suffix("_c.txt") {
                pairs.entry(id.to_string()).or_default().0 = Some(data);
            } else if let Some(id) = stem.strip_suffix("_s.txt") {
                pairs.entry(id.to_string()).or_default().1 = Some(data);
            }
        }
    }
    if pairs.is_empty() {
        return Err("decode: SAZ archive has no raw request records".into());
    }
    let mut records = Vec::new();
    for (ordinal, (id, (request, response))) in pairs.into_iter().enumerate() {
        let request_text = request.as_deref().map(|bytes| String::from_utf8_lossy(bytes).into_owned()).unwrap_or_default();
        let response_text = response.as_deref().map(|bytes| String::from_utf8_lossy(bytes).into_owned()).unwrap_or_default();
        let mut request_lines = request_text.lines();
        let start = request_lines.next().unwrap_or("");
        let mut parts = start.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let status = response_text.lines().next().and_then(|line| line.split_whitespace().nth(1)).and_then(|text| text.parse::<i64>().ok());
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("pair", js_str(&id)),
            ("method", js_str(method)),
            ("url", js_str(target)),
            ("status", status.map(js_i64).unwrap_or(Null)),
            ("request_bytes", js_num(request.as_ref().map(|item| item.len()).unwrap_or(0) as u64)),
            ("response_bytes", js_num(response.as_ref().map(|item| item.len()).unwrap_or(0) as u64)),
        ]));
    }
    Ok(records)
}

fn read_zip(bytes: &[u8], budget: Option<&CaptureBudget>) -> std::result::Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() < 4 || bytes[..4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err("not a zip archive".into());
    }
    let mut out = Vec::new();
    let mut index = 0usize;
    let mut total = 0usize;
    while index + 30 <= bytes.len() && bytes[index..index + 4] == [0x50, 0x4B, 0x03, 0x04] {
        if let Some(budget) = budget {
            ensure_budget(budget)?;
        }
        let method = u16::from_le_bytes([bytes[index + 8], bytes[index + 9]]);
        let compressed = u32::from_le_bytes(bytes[index + 18..index + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([bytes[index + 26], bytes[index + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[index + 28], bytes[index + 29]]) as usize;
        let name_at = index.checked_add(30).ok_or("zip entry length is invalid")?;
        let data_at = name_at.checked_add(name_len).and_then(|value| value.checked_add(extra_len)).ok_or("zip entry length is invalid")?;
        let end = data_at.checked_add(compressed).ok_or("zip entry length is invalid")?;
        if end > bytes.len() {
            return Err("zip entry ended early".into());
        }
        let name = String::from_utf8_lossy(&bytes[name_at..name_at + name_len]).into_owned();
        if zip_name_escapes(&name) {
            return Err("zip entry path escapes the archive".into());
        }
        let data = &bytes[data_at..end];
        let remaining = MAX_INFLATE.saturating_sub(total);
        if remaining == 0 {
            return Err("zip output exceeds 64 MiB".into());
        }
        let plain = match method {
            0 => {
                if data.len() > remaining {
                    return Err("zip output exceeds 64 MiB".into());
                }
                data.to_vec()
            }
            8 => inflate_capped(data, budget.map(|item| item.deadline), remaining)?,
            other => return Err(format!("zip method {other} is not supported")),
        };
        if plain.len() > remaining {
            return Err("zip output exceeds 64 MiB".into());
        }
        total = total.checked_add(plain.len()).ok_or("zip output exceeds 64 MiB")?;
        out.push((name, plain));
        index = end;
    }
    Ok(out)
}

fn zip_name_escapes(name: &str) -> bool {
    if name.contains('\0') || name.starts_with('/') || name.starts_with('\\') || name.contains(':') {
        return true;
    }
    name.split(['/', '\\']).any(|part| part == "..")
}

fn bracket_host(host: &str) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() }
}

fn decode_tnetstring(bytes: &[u8]) -> std::result::Result<(Json, usize), String> {
    let colon = bytes.iter().position(|byte| *byte == b':').ok_or("tnetstring length is missing")?;
    if colon == 0 || colon > 9 { return Err("tnetstring length is invalid".into()); }
    let length: usize = std::str::from_utf8(&bytes[..colon]).map_err(|_| "tnetstring length is invalid".to_string())?.parse().map_err(|_| "tnetstring length is invalid".to_string())?;
    let start = colon + 1;
    let end = start.checked_add(length).ok_or("tnetstring payload is truncated")?;
    if end >= bytes.len() { return Err("tnetstring payload is truncated".into()); }
    let payload = &bytes[start..end];
    let kind = bytes[end];
    let value = match kind {
        b',' => Json::Str(String::from_utf8_lossy(payload).into_owned()),
        b'#' => Json::Num(String::from_utf8_lossy(payload).into_owned()),
        b'!' => Json::Bool(payload == b"true"),
        b'~' => Json::Null,
        b']' => {
            let mut items = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let (item, used) = decode_tnetstring(&payload[offset..])?;
                items.push(item);
                offset += used;
            }
            Json::Arr(items)
        }
        b'}' => {
            let mut map = BTreeMap::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let (key, key_used) = decode_tnetstring(&payload[offset..])?;
                offset += key_used;
                let (item, used) = decode_tnetstring(&payload[offset..])?;
                offset += used;
                let Json::Str(name) = key else { return Err("tnetstring object key is not a string".into()); };
                map.insert(name, item);
            }
            Json::Obj(map.into())
        }
        _ => return Err("tnetstring type is not supported".into()),
    };
    Ok((value, end + 1))
}

fn decode_tnetstring_document(bytes: &[u8]) -> std::result::Result<Json, String> {
    let (first, used) = decode_tnetstring(bytes)?;
    if used == bytes.len() { return Ok(first); }
    let mut items = vec![first];
    let mut offset = used;
    while offset < bytes.len() {
        if bytes[offset].is_ascii_whitespace() { offset += 1; continue; }
        let (item, used) = decode_tnetstring(&bytes[offset..])?;
        items.push(item);
        offset += used;
    }
    Ok(Json::Arr(items))
}

fn decode_flow_document(bytes: &[u8], budget: &CaptureBudget) -> std::result::Result<Vec<Json>, String> {
    ensure_budget(budget)?;
    let value = if let Ok(text) = std::str::from_utf8(bytes) {
        match parse_json_depth(text, budget.max_depth) {
            Ok(value) => value,
            Err(_) => decode_tnetstring_document(bytes).map_err(|_| "decode: capture was not a recognized local flow document".to_string())?,
        }
    } else {
        decode_tnetstring_document(bytes).map_err(|_| "decode: capture was not a recognized local flow document".to_string())?
    };
    let flows = match &value {
        Arr(items) => items.clone(),
        Obj(map) if map.contains_key("request") => vec![value],
        Obj(map) => map.get("flows").and_then(|item| item.array().ok()).cloned().ok_or("decode: capture was not a recognized local flow document")?,
        _ => return Err("decode: capture was not a recognized local flow document".into()),
    };
    if flows.is_empty() {
        return Err("decode: capture was not a recognized local flow document".into());
    }
    let mut records = Vec::new();
    for (ordinal, flow) in flows.iter().enumerate() {
        ensure_budget(budget)?;
        let request = flow.get("request").map_err(|_| "decode: capture was not a recognized local flow document".to_string())?;
        let method = request.get("method").and_then(|item| item.text()).unwrap_or("");
        if method.is_empty() {
            return Err("decode: capture was not a recognized local flow document".into());
        }
        let scheme = request.get("scheme").and_then(|item| item.text()).unwrap_or("http");
        let host = bracket_host(request.get("host").and_then(|item| item.text()).unwrap_or(""));
        let path = request.get("path").and_then(|item| item.text()).unwrap_or("/");
        let port = request.get("port").ok().and_then(json_i64);
        let url = if host.is_empty() {
            path.to_string()
        } else if let Some(port) = port {
            format!("{scheme}://{host}:{port}{path}")
        } else {
            format!("{scheme}://{host}{path}")
        };
        let status = flow.get("response").ok().and_then(|item| item.get("status_code").ok()).and_then(json_i64);
        let body = flow.get("response").ok().and_then(|item| item.get("content").ok()).and_then(|item| item.text().ok()).unwrap_or("");
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("method", js_str(method)),
            ("url", js_str(&url)),
            ("status", status.map(js_i64).unwrap_or(Null)),
            ("body_sha256", if body.is_empty() { Null } else { js_str(&sha256_hex(body.as_bytes())) }),
            ("body_bytes", js_num(body.len() as u64)),
            ("body", if body.is_empty() { Null } else { js_str(body) }),
        ]));
    }
    Ok(records)
}

fn attach_text_messages(decoded: &mut Json, framing: &str, body: &str, fields: &BTreeMap<u64, FieldDesc>) {
    if let Ok(messages) = decode_body_frames(framing, body, fields) {
        if let Obj(object) = decoded {
            object.insert("messages".into(), js_arr(messages));
        }
    }
}

fn apply_protobuf(records: &mut [Json], schema: &Json, capture: &[u8], budget: &CaptureBudget) -> std::result::Result<(), String> {
    ensure_budget(budget)?;
    let map = as_map(schema)?;
    let framing = opt_text(map, "framing")?.unwrap_or("auto");
    let pointers = string_list(map, "body_pointers")?;
    let descriptor = map.get("schema").ok_or("protobuf.schema is required when protobuf is set")?;
    let descriptor_map = as_map(descriptor)?;
    let descriptor_path = text_field(descriptor_map, "descriptor_set_path")?;
    let message_type = text_field(descriptor_map, "message_type")?;
    let descriptor_bytes = read_limited(descriptor_path, MAX_CAPTURE_INPUT as u64).map_err(|error| format!("protobuf: {error}"))?;
    let depth_limit = budget.max_depth.min(MAX_DESCRIPTOR_DEPTH);
    let fields = descriptor_fields(&descriptor_bytes, message_type, depth_limit)?;
    if pointers.is_empty() {
        for (ordinal, record) in records.iter_mut().enumerate() {
            ensure_budget(budget)?;
            let decoded = if let Some(bytes) = har_base64_body(capture, ordinal, budget.max_depth) {
                let mime = har_response_mime(capture, ordinal, budget.max_depth);
                vec![protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, "/response/content/text", mime.as_deref())?]
            } else if let Some(body) = record.get("body").and_then(|item| item.text()).ok().map(|text| text.to_string()) {
                let bytes = protobuf_text_bytes(framing, &body);
                let mut decoded = protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, "", None)?;
                attach_text_messages(&mut decoded, framing, &body, &fields);
                vec![decoded]
            } else {
                continue;
            };
            if let Obj(object) = record {
                object.insert("protobuf".into(), js_arr(decoded));
            }
        }
        return Ok(());
    }
    let text = std::str::from_utf8(capture).map_err(|_| "protobuf body_pointers need a JSON capture".to_string())?;
    let root = parse_json_depth(text, budget.max_depth).map_err(|error| format!("protobuf: {error}"))?;
    for pointer in &pointers {
        ensure_budget(budget)?;
        let node = resolve_json_pointer(&root, pointer)?;
        let body = node.text().map_err(|_| format!("protobuf body pointer {pointer} is not text"))?;
        let ordinal = pointer_ordinal(pointer).ok_or_else(|| format!("protobuf body pointer {pointer} does not identify a record"))?;
        let decoded = if let Some(bytes) = har_base64_body(capture, ordinal, budget.max_depth) {
            let mime = har_response_mime(capture, ordinal, budget.max_depth);
            protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, pointer, mime.as_deref())?
        } else {
            let bytes = protobuf_text_bytes(framing, body);
            let mut decoded = protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, pointer, None)?;
            attach_text_messages(&mut decoded, framing, body, &fields);
            decoded
        };
        let record = records.iter_mut().find(|record| record.get("ordinal").ok().and_then(json_i64) == Some(ordinal as i64))
            .ok_or_else(|| format!("protobuf body pointer {pointer} does not match a decoded record"))?;
        if let Obj(object) = record {
            object.insert("protobuf".into(), js_arr(vec![decoded]));
        }
    }
    Ok(())
}

fn har_response_mime(capture: &[u8], ordinal: usize, max_depth: usize) -> Option<String> {
    let text = std::str::from_utf8(capture).ok()?;
    let root = parse_json_depth(text, max_depth).ok()?;
    let content = root.get("log").ok()?.get("entries").ok()?.array().ok()?.get(ordinal)?.get("response").ok()?.get("content").ok()?;
    content.get("mimeType").and_then(|item| item.text()).ok().map(|text| text.to_string())
}

fn protobuf_text_bytes(framing: &str, body: &str) -> Vec<u8> {
    if framing == "grpc-web-text" {
        body.as_bytes().to_vec()
    } else if body.chars().all(|ch| ch.is_ascii_hexdigit()) && body.len() % 2 == 0 && !body.is_empty() {
        hex_decode(body).unwrap_or_else(|_| body.as_bytes().to_vec())
    } else {
        body.as_bytes().to_vec()
    }
}

fn resolved_protobuf_framing(framing: &str, content_type: Option<&str>, bytes: &[u8]) -> String {
    if framing != "auto" { return framing.to_string(); }
    let mime = content_type.unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match mime.as_str() {
        "application/grpc" | "application/grpc+proto" => "grpc".into(),
        "application/grpc-web" | "application/grpc-web+proto" => "grpc-web".into(),
        "application/grpc-web-text" | "application/grpc-web-text+proto" => "grpc-web-text".into(),
        "application/x-protobuf" | "application/protobuf" | "application/vnd.google.protobuf" => "raw".into(),
        _ if bytes.len() >= 5 && bytes[0] <= 1 => "grpc".into(),
        _ => "raw".into(),
    }
}

fn protobuf_limitations() -> Json {
    js_arr(vec![
        js_str("Wire numbers and ranges are observations. Length-delimited string, nested-message and packed readings are candidates without a supplied schema. Raw decoding does not infer field names, signedness or business meaning; nested candidate bytes remain accessible through their ranges."),
        js_str("Schema values are interpretations of the caller-supplied descriptor, not proof that the sender used that schema. Map semantics, extensions, required-field validation and unknown schema fields are not reconstructed."),
    ])
}

fn wire_type_name(kind: u8) -> &'static str {
    match kind {
        0 => "varint",
        1 => "i64",
        2 => "len",
        3 => "group",
        _ => "i32",
    }
}

fn expected_schema_wire(type_code: i32) -> &'static str {
    match type_code {
        1 | 6 | 16 => "i64",
        2 | 7 | 15 => "i32",
        9 | 11 | 12 => "len",
        10 => "group",
        _ => "varint",
    }
}

fn unsigned_decimal(bytes: &[u8]) -> String {
    let mut integer = 0u64;
    for byte in bytes.iter().rev() {
        integer = (integer << 8) | u64::from(*byte);
    }
    integer.to_string()
}

fn message_candidate(bytes: &[u8]) -> bool {
    let mut index = 0usize;
    let mut groups = Vec::new();
    while index < bytes.len() {
        let Ok((tag, next)) = read_varint(bytes, index) else { return false };
        index = next;
        let number = tag >> 3;
        let kind = (tag & 7) as u8;
        if number == 0 || number > 0x1fff_ffff { return false; }
        match kind {
            0 => {
                let Ok((_, next)) = read_varint(bytes, index) else { return false };
                index = next;
            }
            1 => {
                if index + 8 > bytes.len() { return false; }
                index += 8;
            }
            5 => {
                if index + 4 > bytes.len() { return false; }
                index += 4;
            }
            2 => {
                let Ok((length, next)) = read_varint(bytes, index) else { return false };
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                if next.checked_add(length).map(|end| end > bytes.len()).unwrap_or(true) { return false; }
                index = next + length;
            }
            3 => groups.push(number),
            4 => if groups.pop() != Some(number) { return false },
            _ => return false,
        }
    }
    groups.is_empty()
}

fn packed_varint_candidate(bytes: &[u8]) -> bool {
    let mut index = 0usize;
    while index < bytes.len() {
        let Ok((_, next)) = read_varint(bytes, index) else { return false };
        index = next;
    }
    true
}

fn schema_scalar_value(type_code: i32, wire: &str, payload: &[u8], text: Option<&str>) -> Option<String> {
    if type_code == 9 { return text.map(|item| item.to_string()); }
    if type_code == 12 || type_code == 11 || type_code == 10 { return None; }
    if wire == "varint" {
        let Ok((value, next)) = read_varint(payload, 0) else { return None };
        if next != payload.len() { return None; }
        return Some(match type_code {
            8 => if value == 0 { "false".into() } else { "true".into() },
            5 | 14 | 17 => {
                let bits = value as u32;
                if type_code == 17 {
                    let zigzag = ((bits >> 1) as i32) ^ -((bits & 1) as i32);
                    zigzag.to_string()
                } else {
                    (bits as i32).to_string()
                }
            }
            18 => {
                let zigzag = ((value >> 1) as i64) ^ -((value & 1) as i64);
                zigzag.to_string()
            }
            3 => (value as i64).to_string(),
            _ => value.to_string(),
        });
    }
    if wire == "i32" && payload.len() == 4 {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(payload);
        return Some(if type_code == 2 {
            f32::from_le_bytes(buf).to_string()
        } else if type_code == 15 {
            i32::from_le_bytes(buf).to_string()
        } else {
            u32::from_le_bytes(buf).to_string()
        });
    }
    if wire == "i64" && payload.len() == 8 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(payload);
        return Some(if type_code == 1 {
            f64::from_le_bytes(buf).to_string()
        } else if type_code == 16 {
            i64::from_le_bytes(buf).to_string()
        } else {
            u64::from_le_bytes(buf).to_string()
        });
    }
    None
}

struct WireWalk {
    fields: Vec<Json>,
    end: usize,
    error: Option<(usize, String)>,
}

fn walk_protobuf_fields(bytes: &[u8], start: usize, until: usize, frame_index: usize, parent: Option<(usize, usize, u64)>, depth: usize, group: Option<u64>, schema_fields: &BTreeMap<u64, FieldDesc>, base: usize) -> WireWalk {
    let mut fields = Vec::new();
    let mut at = start;
    while at < until {
        let tag = match read_varint(bytes, at) {
            Ok(value) => value,
            Err(reason) => return WireWalk { fields, end: at, error: Some((at, reason)) },
        };
        let number = tag.0 >> 3;
        let kind = (tag.0 & 7) as u8;
        if number == 0 || number > 0x1fff_ffff {
            return WireWalk { fields, end: at, error: Some((at, "Invalid field number".into())) };
        }
        if kind > 5 || kind == 4 && group.is_none() {
            if kind == 4 {
                return if group == Some(number) {
                    WireWalk { fields, end: tag.1, error: None }
                } else {
                    WireWalk { fields, end: at, error: Some((at, "Unexpected or mismatched end-group tag".into())) }
                };
            }
            return WireWalk { fields, end: at, error: Some((at, format!("Invalid wire type {kind}"))) };
        }
        let mut payload_offset = tag.1;
        let mut next = tag.1;
        let mut value_text = None;
        if kind == 0 {
            let parsed = match read_varint(bytes, tag.1) {
                Ok(value) => value,
                Err(reason) => return WireWalk { fields, end: at, error: Some((at, reason)) },
            };
            next = parsed.1;
            value_text = Some(parsed.0.to_string());
        } else if kind == 1 || kind == 5 {
            let width = if kind == 1 { 8 } else { 4 };
            next = match tag.1.checked_add(width) {
                Some(value) if value <= until => value,
                _ => return WireWalk { fields, end: at, error: Some((at, "Truncated fixed-width field".into())) },
            };
            value_text = Some(unsigned_decimal(&bytes[payload_offset..next]));
        } else if kind == 2 {
            let length = match read_varint(bytes, tag.1) {
                Ok(value) => value,
                Err(reason) => return WireWalk { fields, end: at, error: Some((at, reason)) },
            };
            let size = usize::try_from(length.0).unwrap_or(usize::MAX);
            payload_offset = length.1;
            next = match payload_offset.checked_add(size) {
                Some(value) if value <= until => value,
                _ => return WireWalk { fields, end: at, error: Some((at, "Length-delimited field exceeds its message".into())) },
            };
        } else if kind == 4 {
            return if group == Some(number) {
                WireWalk { fields, end: tag.1, error: None }
            } else {
                WireWalk { fields, end: at, error: Some((at, "Unexpected or mismatched end-group tag".into())) }
            };
        }
        let index = base + fields.len();
        let wire = wire_type_name(kind);
        let payload = &bytes[payload_offset..next];
        let text = if kind == 2 { std::str::from_utf8(payload).ok() } else { None };
        let mut record = vec![
            ("index", js_num(index as u64)),
            ("frame_index", js_num(frame_index as u64)),
            ("parent_index", parent.map(|(parent_index, _, _)| js_num(parent_index as u64)).unwrap_or(Null)),
            ("field_id", js_str(&format!("offset:{at}"))),
            ("parent_field_id", parent.map(|(_, offset, _)| js_str(&format!("offset:{offset}"))).unwrap_or(Null)),
            ("number", js_num(number)),
            ("wire_type", js_str(wire)),
            ("offset", js_num(at as u64)),
            ("bytes", js_num((next - at) as u64)),
            ("payload_offset", js_num(payload_offset as u64)),
            ("payload_bytes", js_num(payload.len() as u64)),
        ];
        if let Some(value) = &value_text { record.push(("value", js_str(value))); }
        if kind == 2 {
            let mut interpretations = Vec::new();
            if text.is_some() { interpretations.push(js_str("utf8-string")); }
            if message_candidate(payload) { interpretations.push(js_str("nested-message")); }
            if packed_varint_candidate(payload) { interpretations.push(js_str("packed-varint")); }
            if payload.len() % 4 == 0 { interpretations.push(js_str("packed-fixed32")); }
            if payload.len() % 8 == 0 { interpretations.push(js_str("packed-fixed64")); }
            interpretations.push(js_str("bytes"));
            record.push(("interpretations", js_arr(interpretations)));
            if let Some(text) = text { record.push(("text", js_str(text))); }
        }
        let described = schema_fields.get(&number);
        let mut nested_schema = false;
        if let Some(desc) = described {
            record.push(("schema_name", js_str(&desc.name)));
            let packed = desc.label == 3 && wire == "len" && !matches!(desc.type_code, 9 | 10 | 11 | 12);
            let expected = expected_schema_wire(desc.type_code);
            if desc.type_code == 11 {
                let shown = desc.type_name.trim_start_matches('.');
                record.push(("schema_type", js_str(if shown.is_empty() { "message" } else { shown })));
                if wire != "len" {
                    record.push(("schema_status", js_str("wire-type-mismatch")));
                } else {
                    record.push(("schema_status", js_str("decoded")));
                    nested_schema = !desc.nested.is_empty();
                }
            } else if !packed && wire != expected {
                record.push(("schema_type", js_str(if desc.type_code == 14 && !desc.type_name.is_empty() { desc.type_name.trim_start_matches('.') } else { proto_type_name(desc.type_code) })));
                record.push(("schema_status", js_str("wire-type-mismatch")));
            } else if desc.type_code == 9 && text.is_none() {
                record.push(("schema_type", js_str("string")));
                record.push(("schema_status", js_str("wire-type-mismatch")));
            } else {
                record.push(("schema_type", js_str(if desc.type_code == 14 && !desc.type_name.is_empty() { desc.type_name.trim_start_matches('.') } else { proto_type_name(desc.type_code) })));
                record.push(("schema_status", js_str("decoded")));
                if desc.type_code != 12 {
                    if let Some(rendered) = schema_scalar_value(desc.type_code, if packed { expected_schema_wire(desc.type_code) } else { wire }, payload, text) {
                        record.push(("schema_value", js_str(&rendered)));
                    }
                }
            }
        } else if !schema_fields.is_empty() {
            record.push(("schema_status", js_str("unknown-field")));
        }
        fields.push(js_obj(record));
        if kind == 2 && nested_schema {
            if let Some(desc) = described {
                let nested = walk_protobuf_fields(bytes, payload_offset, next, frame_index, Some((index, at, number)), depth + 1, None, &desc.nested, base + fields.len());
                let failed = nested.error.clone();
                fields.extend(nested.fields);
                if let Some((offset, reason)) = failed {
                    if let Obj(map) = &mut fields[index - base] {
                        map.insert("schema_status".into(), js_str("invalid-message"));
                        map.insert("schema_error".into(), js_obj(vec![("offset", js_num(offset as u64)), ("reason", js_str(&reason))]));
                    }
                }
            }
        }
        if kind == 3 {
            let nested = walk_protobuf_fields(bytes, payload_offset, until, frame_index, Some((index, at, number)), depth + 1, Some(number), schema_fields, base + fields.len());
            let end = nested.end;
            fields.extend(nested.fields);
            if let Some(error) = nested.error {
                return WireWalk { fields, end: error.0, error: Some(error) };
            }
            next = end;
            if let Obj(map) = &mut fields[index - base] {
                map.insert("bytes".into(), js_num((next - at) as u64));
                map.insert("payload_bytes".into(), js_num((next - payload_offset) as u64));
            }
        }
        at = next;
    }
    if group.is_some() {
        return WireWalk { fields, end: at, error: Some((at, "Missing end-group tag".into())) };
    }
    WireWalk { fields, end: at, error: None }
}

fn protobuf_decoding_object(framing: &str, raw: &[u8], schema_fields: &BTreeMap<u64, FieldDesc>, descriptor_path: &str, message_type: &str, descriptor_bytes: &[u8], pointer: &str, content_type: Option<&str>) -> std::result::Result<Json, String> {
    let resolved = resolved_protobuf_framing(framing, content_type, raw);
    let data = if resolved == "grpc-web-text" {
        let text = std::str::from_utf8(raw).map_err(|_| "gRPC-web text is not canonical base64 or independently padded base64 chunks".to_string())?;
        base64_decode(text.trim()).map_err(|_| "gRPC-web text is not canonical base64 or independently padded base64 chunks".to_string())?
    } else {
        raw.to_vec()
    };
    let mut frames = Vec::new();
    let mut spans: Vec<(usize, usize, usize, bool, bool)> = Vec::new();
    if resolved == "raw" {
        spans.push((0, 0, data.len(), false, false));
    } else {
        let mut at = 0usize;
        while at + 5 <= data.len() {
            let flags = data[at];
            let length = u32::from_be_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
            let payload = at + 5;
            let end = payload.checked_add(length).ok_or("protobuf frame length is invalid")?;
            if end > data.len() { return Err("protobuf frame ended early".into()); }
            spans.push((at, payload, length, flags & 1 != 0, flags & 128 != 0));
            at = end;
        }
        if at != data.len() { return Err("protobuf framing leftover".into()); }
    }
    let mut field_items = Vec::new();
    let mut examined = 0usize;
    let mut body_error = None;
    let mut body_partial = false;
    for (index, (offset, payload_offset, length, compressed, trailer)) in spans.iter().copied().enumerate() {
        let mut frame = vec![
            ("index", js_num(index as u64)),
            ("kind", js_str(if trailer { "trailer" } else { "data" })),
            ("offset", js_num(offset as u64)),
            ("payload_offset", js_num(payload_offset as u64)),
            ("bytes", js_num(length as u64)),
            ("compressed", Bool(compressed)),
        ];
        if compressed {
            frame.push(("status", js_str("unknown")));
            frame.push(("examined_bytes", js_num(0)));
            frame.push(("error", js_obj(vec![
                ("offset", js_num(payload_offset as u64)),
                ("reason", js_str("Compressed gRPC payload requires its negotiated codec; source bytes remain retained")),
            ])));
            body_partial = true;
            examined += if resolved == "raw" { 0 } else { 5 };
        } else if trailer {
            frame.push(("status", js_str("complete")));
            frame.push(("examined_bytes", js_num(length as u64)));
            examined += 5 + length;
        } else {
            let walked = walk_protobuf_fields(&data, payload_offset, payload_offset + length, index, None, 0, None, schema_fields, field_items.len());
            let consumed = walked.end.saturating_sub(payload_offset);
            field_items.extend(walked.fields);
            if let Some((offset, reason)) = walked.error {
                frame.push(("status", js_str("partial")));
                frame.push(("examined_bytes", js_num(consumed as u64)));
                frame.push(("error", js_obj(vec![("offset", js_num(offset as u64)), ("reason", js_str(&reason))])));
                body_partial = true;
                body_error = Some((offset, reason));
            } else {
                frame.push(("status", js_str("complete")));
                frame.push(("examined_bytes", js_num(length as u64)));
            }
            examined += if resolved == "raw" { consumed } else { 5 + consumed };
        }
        frames.push(js_obj(frame));
    }
    if resolved == "raw" && !body_partial { examined = data.len(); }
    let status = if body_partial { "partial" } else { "complete" };
    let mut object = vec![
        ("pointer", js_str(if pointer.is_empty() { "/response/content/text" } else { pointer })),
        ("content_type", content_type.map(js_str).unwrap_or(Null)),
        ("body_sha256", js_str(&sha256_hex(&data))),
        ("decoder", js_str("rea-protobuf-wire-v1")),
        ("framing", js_str(&resolved)),
        ("offset_basis", js_str(if resolved == "grpc-web-text" { "base64-decoded-body" } else { "retained-body" })),
        ("decoded_bytes", js_num(data.len() as u64)),
        ("status", js_str(status)),
        ("examined_bytes", js_num(examined as u64)),
        ("frames", js_arr(frames)),
        ("fields", js_arr(field_items)),
    ];
    if let Some((offset, reason)) = body_error {
        object.push(("error", js_obj(vec![("offset", js_num(offset as u64)), ("reason", js_str(&reason))])));
    }
    object.push(("limitations", js_arr(Vec::new())));
    object.push(("schema", js_obj(vec![
        ("decoder", js_str("protobuf-es-2.16.0")),
        ("descriptor_set_path", js_str(descriptor_path)),
        ("descriptor_set_sha256", js_str(&sha256_hex(descriptor_bytes))),
        ("descriptor_set_bytes", js_num(descriptor_bytes.len() as u64)),
        ("message_type", js_str(message_type)),
    ])));
    let message_framing = if resolved == "grpc-web-text" { "grpc" } else { resolved.as_str() };
    if let Ok(messages) = decode_raw_body(message_framing, &data, schema_fields) {
        object.push(("messages", js_arr(messages)));
    }
    Ok(js_obj(object))
}

fn har_base64_body(capture: &[u8], ordinal: usize, max_depth: usize) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(capture).ok()?;
    let root = parse_json_depth(text, max_depth).ok()?;
    let entries = root.get("log").ok()?.get("entries").ok()?.array().ok()?;
    let content = entries.get(ordinal)?.get("response").ok()?.get("content").ok()?;
    let encoding = content.get("encoding").and_then(|item| item.text()).unwrap_or("");
    if !encoding.eq_ignore_ascii_case("base64") {
        return None;
    }
    base64_decode(content.get("text").and_then(|item| item.text()).ok()?).ok()
}

fn decode_body_frames(framing: &str, body: &str, fields: &BTreeMap<u64, FieldDesc>) -> std::result::Result<Vec<Json>, String> {
    let raw = if framing == "grpc-web-text" {
        body.as_bytes().to_vec()
    } else if body.chars().all(|ch| ch.is_ascii_hexdigit()) && body.len() % 2 == 0 && !body.is_empty() {
        hex_decode(body).unwrap_or_else(|_| body.as_bytes().to_vec())
    } else {
        body.as_bytes().to_vec()
    };
    decode_raw_body(framing, &raw, fields)
}

fn decode_raw_body(framing: &str, raw: &[u8], fields: &BTreeMap<u64, FieldDesc>) -> std::result::Result<Vec<Json>, String> {
    let frames = split_frames(framing, raw)?;
    let mut decoded = Vec::new();
    for (compressed, frame) in frames {
        if compressed {
            decoded.push(js_obj(vec![("compressed", Bool(true)), ("fields", Null)]));
            continue;
        }
        decoded.push(js_obj(vec![("compressed", Bool(false)), ("fields", decode_protobuf_message(&frame, fields, 0)?)]));
    }
    Ok(decoded)
}

fn resolve_json_pointer<'a>(root: &'a Json, pointer: &str) -> std::result::Result<&'a Json, String> {
    if pointer.is_empty() {
        return Ok(root);
    }
    if !pointer.starts_with('/') {
        return Err(format!("protobuf body pointer {pointer} is not a JSON pointer"));
    }
    let mut current = root;
    for raw in pointer.split('/').skip(1) {
        let token = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Obj(map) => map.get(&token).ok_or_else(|| format!("protobuf body pointer {pointer} does not resolve"))?,
            Arr(items) => {
                let index = token.parse::<usize>().map_err(|_| format!("protobuf body pointer {pointer} does not resolve"))?;
                items.get(index).ok_or_else(|| format!("protobuf body pointer {pointer} does not resolve"))?
            }
            _ => return Err(format!("protobuf body pointer {pointer} does not resolve")),
        };
    }
    Ok(current)
}

fn pointer_ordinal(pointer: &str) -> Option<usize> {
    let tokens: Vec<&str> = pointer.split('/').filter(|token| !token.is_empty()).collect();
    for window in tokens.windows(2) {
        if matches!(window[0], "entries" | "flows" | "records" | "traces") {
            if let Ok(index) = window[1].parse::<usize>() {
                return Some(index);
            }
        }
    }
    tokens.iter().find_map(|token| token.parse::<usize>().ok())
}

#[derive(Clone)]
struct FieldDesc {
    name: String,
    type_code: i32,
    label: i32,
    type_name: String,
    nested: BTreeMap<u64, FieldDesc>,
}

fn descriptor_fields(bytes: &[u8], message_type: &str, depth_limit: usize) -> std::result::Result<BTreeMap<u64, FieldDesc>, String> {
    let mut registry = BTreeMap::new();
    let files = proto_fields(bytes)?;
    for (number, value) in &files {
        if *number != 1 {
            continue;
        }
        if let ProtoValue::Bytes(file_bytes) = value {
            index_descriptor_file(file_bytes, 0, depth_limit, &mut registry)?;
        }
    }
    let wanted = message_type.trim().trim_start_matches('.');
    let mut fields = match lookup_descriptor(&registry, wanted) {
        Ok(found) => found,
        Err(error) => {
            let short_name = wanted.rsplit('.').next().unwrap_or(wanted);
            let mut recovered = None;
            for (number, value) in &files {
                if *number != 1 {
                    continue;
                }
                if let ProtoValue::Bytes(file_bytes) = value {
                    if let Ok(Some(found)) = find_message_fields(file_bytes, short_name, 0, depth_limit) {
                        recovered = Some(found);
                        break;
                    }
                }
            }
            recovered.ok_or(error)?
        }
    };
    resolve_nested_fields(&mut fields, &registry, 0, depth_limit);
    Ok(fields)
}

fn lookup_descriptor(registry: &BTreeMap<String, BTreeMap<u64, FieldDesc>>, name: &str) -> std::result::Result<BTreeMap<u64, FieldDesc>, String> {
    let name = name.trim_start_matches('.');
    if let Some(found) = registry.get(name) {
        return Ok(found.clone());
    }
    let suffix = format!(".{name}");
    let hits: Vec<&BTreeMap<u64, FieldDesc>> = registry.iter().filter(|(key, _)| key.as_str() == name || key.ends_with(&suffix)).map(|(_, fields)| fields).collect();
    if hits.len() > 1 {
        return Err(format!("protobuf: message {name} is ambiguous without its package"));
    }
    hits.into_iter().next().cloned().ok_or_else(|| format!("protobuf: message {name} was not in the descriptor set"))
}

fn index_descriptor_file(file_bytes: &[u8], depth: usize, depth_limit: usize, registry: &mut BTreeMap<String, BTreeMap<u64, FieldDesc>>) -> std::result::Result<(), String> {
    if depth > depth_limit {
        return Err("protobuf descriptor nesting limit exceeded".into());
    }
    let fields = proto_fields(file_bytes)?;
    let package = fields.iter().find_map(|(number, value)| if *number == 2 { proto_string(value) } else { None }).unwrap_or("");
    for (number, value) in &fields {
        if *number == 4 {
            if let ProtoValue::Bytes(message_bytes) = value {
                index_descriptor_message(message_bytes, package, depth + 1, depth_limit, registry)?;
            }
        }
    }
    Ok(())
}

fn index_descriptor_message(message_bytes: &[u8], prefix: &str, depth: usize, depth_limit: usize, registry: &mut BTreeMap<String, BTreeMap<u64, FieldDesc>>) -> std::result::Result<(), String> {
    if depth > depth_limit {
        return Err("protobuf descriptor nesting limit exceeded".into());
    }
    let message = proto_fields(message_bytes)?;
    let name = message.iter().find_map(|(number, value)| if *number == 1 { proto_string(value) } else { None }).unwrap_or("");
    if name.is_empty() {
        return Ok(());
    }
    let qualified = if prefix.is_empty() { name.to_string() } else { format!("{prefix}.{name}") };
    let mut out = BTreeMap::new();
    for (field, value) in &message {
        if *field == 2 {
            if let ProtoValue::Bytes(field_bytes) = value {
                if let Some((number, described)) = descriptor_field(field_bytes)? {
                    out.insert(number, described);
                }
            }
        }
    }
    registry.insert(qualified.clone(), out);
    for (field, value) in &message {
        if *field == 3 {
            if let ProtoValue::Bytes(nested_bytes) = value {
                index_descriptor_message(nested_bytes, &qualified, depth + 1, depth_limit, registry)?;
            }
        }
    }
    Ok(())
}

fn descriptor_field(field_bytes: &[u8]) -> std::result::Result<Option<(u64, FieldDesc)>, String> {
    let described = proto_fields(field_bytes)?;
    let field_name = described.iter().find_map(|(id, value)| if *id == 1 { proto_string(value) } else { None }).unwrap_or("").to_string();
    let field_number = described.iter().find_map(|(id, value)| if *id == 3 { proto_varint(value) } else { None }).unwrap_or(0);
    let label = described.iter().find_map(|(id, value)| if *id == 4 { proto_varint(value) } else { None }).unwrap_or(0) as i32;
    let type_code = described.iter().find_map(|(id, value)| if *id == 5 { proto_varint(value) } else { None }).unwrap_or(0) as i32;
    let type_name = described.iter().find_map(|(id, value)| if *id == 6 { proto_string(value) } else { None }).unwrap_or("").to_string();
    if field_name.is_empty() || field_number == 0 {
        return Ok(None);
    }
    Ok(Some((field_number, FieldDesc { name: field_name, type_code, label, type_name, nested: BTreeMap::new() })))
}

fn resolve_nested_fields(fields: &mut BTreeMap<u64, FieldDesc>, registry: &BTreeMap<String, BTreeMap<u64, FieldDesc>>, depth: usize, limit: usize) {
    if depth > limit {
        return;
    }
    let keys: Vec<u64> = fields.keys().copied().collect();
    for key in keys {
        let Some(field) = fields.get(&key) else { continue };
        if field.type_code != 11 || field.type_name.is_empty() {
            continue;
        }
        let wanted = field.type_name.trim_start_matches('.').to_string();
        let nested = registry.get(&wanted).cloned().or_else(|| {
            let suffix = format!(".{wanted}");
            let mut hits = registry.iter().filter(|(name, _)| name.as_str() == wanted || name.ends_with(&suffix));
            let first = hits.next().map(|(_, value)| value.clone());
            if hits.next().is_some() { None } else { first }
        });
        if let Some(mut nested) = nested {
            resolve_nested_fields(&mut nested, registry, depth + 1, limit);
            if let Some(field) = fields.get_mut(&key) {
                field.nested = nested;
            }
        }
    }
}

fn find_message_fields(file_bytes: &[u8], name: &str, depth: usize, depth_limit: usize) -> std::result::Result<Option<BTreeMap<u64, FieldDesc>>, String> {
    if depth > depth_limit {
        return Err("protobuf descriptor nesting limit exceeded".into());
    }
    let fields = proto_fields(file_bytes)?;
    for (number, value) in &fields {
        if *number == 4 || *number == 3 {
            if let ProtoValue::Bytes(message_bytes) = value {
                let message = proto_fields(message_bytes)?;
                let message_name = message.iter().find_map(|(field, value)| {
                    if *field == 1 { proto_string(value) } else { None }
                }).unwrap_or("");
                if message_name == name {
                    let mut out = BTreeMap::new();
                    for (field, value) in &message {
                        if *field == 2 {
                            if let ProtoValue::Bytes(field_bytes) = value {
                                let described = proto_fields(field_bytes)?;
                                let field_name = described.iter().find_map(|(id, value)| if *id == 1 { proto_string(value) } else { None }).unwrap_or("").to_string();
                                let field_number = described.iter().find_map(|(id, value)| if *id == 3 { proto_varint(value) } else { None }).unwrap_or(0);
                                let label = described.iter().find_map(|(id, value)| if *id == 4 { proto_varint(value) } else { None }).unwrap_or(0) as i32;
                                let type_code = described.iter().find_map(|(id, value)| if *id == 5 { proto_varint(value) } else { None }).unwrap_or(0) as i32;
                                let type_name = described.iter().find_map(|(id, value)| if *id == 6 { proto_string(value) } else { None }).unwrap_or("").to_string();
                                if !field_name.is_empty() && field_number > 0 {
                                    out.insert(field_number, FieldDesc { name: field_name, type_code, label, type_name, nested: BTreeMap::new() });
                                }
                            }
                        }
                    }
                    return Ok(Some(out));
                }
                if let Some(found) = find_message_fields(message_bytes, name, depth + 1, depth_limit)? {
                    return Ok(Some(found));
                }
            }
        }
    }
    Ok(None)
}

enum ProtoValue {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(Vec<u8>),
}

fn proto_string(value: &ProtoValue) -> Option<&str> {
    match value {
        ProtoValue::Bytes(bytes) => std::str::from_utf8(bytes).ok(),
        _ => None,
    }
}

fn proto_varint(value: &ProtoValue) -> Option<u64> {
    match value {
        ProtoValue::Varint(number) => Some(*number),
        _ => None,
    }
}

fn proto_fields(bytes: &[u8]) -> std::result::Result<Vec<(u64, ProtoValue)>, String> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let (tag, next) = read_varint(bytes, index)?;
        index = next;
        let field = tag >> 3;
        let wire = tag & 7;
        match wire {
            0 => {
                let (value, next) = read_varint(bytes, index)?;
                index = next;
                out.push((field, ProtoValue::Varint(value)));
            }
            2 => {
                let (length, next) = read_varint(bytes, index)?;
                index = next;
                let length = usize::try_from(length).map_err(|_| "protobuf length is invalid".to_string())?;
                let end = index.checked_add(length).ok_or("protobuf length exceeded the buffer")?;
                if end > bytes.len() {
                    return Err("protobuf length exceeded the buffer".into());
                }
                out.push((field, ProtoValue::Bytes(bytes[index..end].to_vec())));
                index = end;
            }
            1 => {
                let end = index.checked_add(8).ok_or("protobuf fixed64 ended early")?;
                if end > bytes.len() {
                    return Err("protobuf fixed64 ended early".into());
                }
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&bytes[index..end]);
                out.push((field, ProtoValue::Fixed64(u64::from_le_bytes(buf))));
                index = end;
            }
            5 => {
                let end = index.checked_add(4).ok_or("protobuf fixed32 ended early")?;
                if end > bytes.len() {
                    return Err("protobuf fixed32 ended early".into());
                }
                let mut buf = [0u8; 4];
                buf.copy_from_slice(&bytes[index..end]);
                out.push((field, ProtoValue::Fixed32(u32::from_le_bytes(buf))));
                index = end;
            }
            _ => return Err(format!("protobuf wire type {wire} is not supported")),
        }
    }
    Ok(out)
}

fn read_varint(bytes: &[u8], mut index: usize) -> std::result::Result<(u64, usize), String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes.get(index).ok_or("protobuf varint ended early")?;
        index += 1;
        let part = (byte & 0x7F) as u64;
        if part != 0 && part > (u64::MAX >> shift) {
            return Err("protobuf varint overflows u64".into());
        }
        value |= part << shift;
        if byte & 0x80 == 0 {
            return Ok((value, index));
        }
        shift += 7;
        if shift > 63 {
            return Err("protobuf varint is too long".into());
        }
    }
    Err("protobuf varint is too long".into())
}

fn decode_protobuf_message(bytes: &[u8], fields: &BTreeMap<u64, FieldDesc>, depth: usize) -> std::result::Result<Json, String> {
    if depth > MAX_DESCRIPTOR_DEPTH {
        return Err("protobuf message nesting limit exceeded".into());
    }
    let parsed = proto_fields(bytes)?;
    let mut out = Vec::new();
    for (number, value) in parsed {
        let described = fields.get(&number);
        let name = described.map(|field| field.name.clone()).unwrap_or_else(|| format!("field_{number}"));
        let type_code = described.map(|field| field.type_code).unwrap_or(0);
        let label = described.map(|field| field.label).unwrap_or(0);
        let type_name = described.map(|field| field.type_name.clone()).unwrap_or_default();
        let wire = proto_wire_name(&value);
        let mut record = vec![
            ("number", js_num(number)),
            ("name", js_str(&name)),
            ("type", js_str(proto_type_name(type_code))),
            ("label", js_str(proto_label_name(label))),
            ("wire", js_str(wire)),
        ];
        if !type_name.is_empty() {
            record.push(("type_name", js_str(&type_name)));
        }
        match render_proto_value(&value, described, depth) {
            Ok(rendered) => record.push(("value", rendered)),
            Err(reason) => {
                record.push(("value", proto_raw_value(&value)));
                record.push(("status", js_str("partial")));
                record.push(("reason", js_str(&reason)));
            }
        }
        out.push(js_obj(record));
    }
    Ok(js_arr(out))
}

fn proto_type_name(code: i32) -> &'static str {
    match code {
        1 => "double",
        2 => "float",
        3 => "int64",
        4 => "uint64",
        5 => "int32",
        6 => "fixed64",
        7 => "fixed32",
        8 => "bool",
        9 => "string",
        10 => "group",
        11 => "message",
        12 => "bytes",
        13 => "uint32",
        14 => "enum",
        15 => "sfixed32",
        16 => "sfixed64",
        17 => "sint32",
        18 => "sint64",
        _ => "undeclared",
    }
}

fn proto_label_name(label: i32) -> &'static str {
    match label {
        1 => "optional",
        2 => "required",
        3 => "repeated",
        _ => "undeclared",
    }
}

fn proto_wire_name(value: &ProtoValue) -> &'static str {
    match value {
        ProtoValue::Varint(_) => "varint",
        ProtoValue::Fixed64(_) => "fixed64",
        ProtoValue::Fixed32(_) => "fixed32",
        ProtoValue::Bytes(_) => "bytes",
    }
}

fn proto_raw_value(value: &ProtoValue) -> Json {
    match value {
        ProtoValue::Varint(number) => js_num(*number),
        ProtoValue::Fixed64(number) => js_num(*number),
        ProtoValue::Fixed32(number) => js_num(*number as u64),
        ProtoValue::Bytes(bytes) => js_str(&hex(bytes)),
    }
}

fn expected_proto_wire(type_code: i32) -> Option<&'static str> {
    match type_code {
        1 | 6 | 16 => Some("fixed64"),
        2 | 7 | 15 => Some("fixed32"),
        3 | 4 | 5 | 8 | 13 | 14 | 17 | 18 => Some("varint"),
        9 | 11 | 12 => Some("bytes"),
        _ => None,
    }
}

fn render_proto_value(value: &ProtoValue, described: Option<&FieldDesc>, depth: usize) -> std::result::Result<Json, String> {
    let type_code = described.map(|field| field.type_code).unwrap_or(0);
    let label = described.map(|field| field.label).unwrap_or(0);
    if type_code == 0 {
        return Ok(proto_raw_value(value));
    }
    if label == 3 {
        if let ProtoValue::Bytes(bytes) = value {
            if matches!(expected_proto_wire(type_code), Some("varint" | "fixed32" | "fixed64")) {
                return decode_packed(bytes, type_code);
            }
        }
    }
    if let Some(expected) = expected_proto_wire(type_code) {
        if proto_wire_name(value) != expected {
            return Err(format!("wire type does not match declared {expected}"));
        }
    }
    match type_code {
        1 => Ok(json_finite(f64::from_le_bytes(match value { ProtoValue::Fixed64(number) => number.to_le_bytes(), _ => return Err("double was not a 64-bit field".into()) }))),
        2 => Ok(json_finite(f32::from_le_bytes(match value { ProtoValue::Fixed32(number) => number.to_le_bytes(), _ => return Err("float was not a 32-bit field".into()) }) as f64)),
        3 | 4 | 13 => match value {
            ProtoValue::Varint(number) => Ok(if type_code == 3 { js_i64(*number as i64) } else { js_num(*number) }),
            _ => Err("integer was not a varint".into()),
        },
        5 | 14 => match value {
            ProtoValue::Varint(number) => Ok(js_i64(*number as i32 as i64)),
            _ => Err("32-bit integer was not a varint".into()),
        },
        6 => match value {
            ProtoValue::Fixed64(number) => Ok(js_num(*number)),
            _ => Err("fixed64 was not a 64-bit field".into()),
        },
        7 => match value {
            ProtoValue::Fixed32(number) => Ok(js_num(*number as u64)),
            _ => Err("fixed32 was not a 32-bit field".into()),
        },
        8 => match value {
            ProtoValue::Varint(number) => Ok(Bool(*number != 0)),
            _ => Err("bool was not a varint".into()),
        },
        9 => match value {
            ProtoValue::Bytes(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => Ok(js_str(text)),
                Err(_) => Err("string was not UTF-8".into()),
            },
            _ => Err("string was not length-delimited".into()),
        },
        11 => match value {
            ProtoValue::Bytes(bytes) => {
                let nested = described.and_then(|field| if field.nested.is_empty() { None } else { Some(&field.nested) });
                match nested {
                    Some(nested) => decode_protobuf_message(bytes, nested, depth + 1),
                    None => Err("nested message schema was not in the descriptor set".into()),
                }
            }
            _ => Err("message was not length-delimited".into()),
        },
        12 => match value {
            ProtoValue::Bytes(bytes) => Ok(js_str(&hex(bytes))),
            _ => Err("bytes were not length-delimited".into()),
        },
        15 => match value {
            ProtoValue::Fixed32(number) => Ok(js_i64(*number as i32 as i64)),
            _ => Err("sfixed32 was not a 32-bit field".into()),
        },
        16 => match value {
            ProtoValue::Fixed64(number) => Ok(js_i64(*number as i64)),
            _ => Err("sfixed64 was not a 64-bit field".into()),
        },
        17 => match value {
            ProtoValue::Varint(number) => Ok(js_i64(zigzag32(*number) as i64)),
            _ => Err("sint32 was not a varint".into()),
        },
        18 => match value {
            ProtoValue::Varint(number) => Ok(js_i64(zigzag64(*number))),
            _ => Err("sint64 was not a varint".into()),
        },
        _ => Err("field type is not supported".into()),
    }
}

fn decode_packed(bytes: &[u8], type_code: i32) -> std::result::Result<Json, String> {
    let mut out = Vec::new();
    let mut index = 0usize;
    let width = if matches!(type_code, 2 | 7 | 15) { 4 } else if matches!(type_code, 1 | 6 | 16) { 8 } else { 0 };
    if width == 0 {
        while index < bytes.len() {
            let (value, next) = read_varint(bytes, index)?;
            index = next;
            let rendered = render_proto_value(&ProtoValue::Varint(value), Some(&scalar_field(type_code)), 0)?;
            out.push(rendered);
        }
        return Ok(js_arr(out));
    }
    if bytes.len() % width != 0 {
        return Err("packed field length is not a multiple of the element width".into());
    }
    while index < bytes.len() {
        let end = index + width;
        let rendered = if width == 4 {
            let mut buf = [0u8; 4];
            buf.copy_from_slice(&bytes[index..end]);
            render_proto_value(&ProtoValue::Fixed32(u32::from_le_bytes(buf)), Some(&scalar_field(type_code)), 0)?
        } else {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[index..end]);
            render_proto_value(&ProtoValue::Fixed64(u64::from_le_bytes(buf)), Some(&scalar_field(type_code)), 0)?
        };
        out.push(rendered);
        index = end;
    }
    Ok(js_arr(out))
}

fn zigzag32(value: u64) -> i32 {
    let value = value as u32;
    ((value >> 1) as i32) ^ -((value & 1) as i32)
}

fn zigzag64(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

fn scalar_field(type_code: i32) -> FieldDesc {
    FieldDesc { name: String::new(), type_code, label: 1, type_name: String::new(), nested: BTreeMap::new() }
}

fn json_finite(value: f64) -> Json {
    if !value.is_finite() {
        return js_str("non-finite");
    }
    if value == 0.0 {
        return js_num(0);
    }
    let text = format!("{value}");
    if text.eq_ignore_ascii_case("nan") || text.to_ascii_lowercase().contains("inf") {
        return js_str("non-finite");
    }
    Num(text)
}

fn split_frames(framing: &str, bytes: &[u8]) -> std::result::Result<Vec<(bool, Vec<u8>)>, String> {
    match framing {
        "raw" => Ok(vec![(false, bytes.to_vec())]),
        "grpc" | "grpc-web" | "auto" => {
            if framing == "auto" && (bytes.len() < 5 || bytes[0] > 1) {
                return Ok(vec![(false, bytes.to_vec())]);
            }
            let mut out = Vec::new();
            let mut index = 0usize;
            if bytes.is_empty() {
                return Ok(out);
            }
            while index + 5 <= bytes.len() {
                let compressed = bytes[index] & 1 == 1;
                let length = u32::from_be_bytes(bytes[index + 1..index + 5].try_into().unwrap()) as usize;
                let Some(next) = index.checked_add(5) else { return Err("protobuf frame length is invalid".into()) };
                index = next;
                let Some(end) = index.checked_add(length) else { return Err("protobuf frame length is invalid".into()) };
                if end > bytes.len() {
                    if framing == "auto" {
                        return Ok(vec![(false, bytes.to_vec())]);
                    }
                    return Err("protobuf frame ended early".into());
                }
                out.push((compressed, bytes[index..end].to_vec()));
                index = end;
            }
            if index != bytes.len() && framing != "auto" {
                return Err("protobuf framing leftover".into());
            }
            if out.is_empty() { Ok(vec![(false, bytes.to_vec())]) } else { Ok(out) }
        }
        "grpc-web-text" => {
            let text = std::str::from_utf8(bytes).map_err(|_| "grpc-web-text is not UTF-8".to_string())?;
            let decoded = base64_decode(text.trim())?;
            split_frames("grpc", &decoded)
        }
        other => Err(format!("protobuf framing {other} is not supported")),
    }
}

fn hex_decode(text: &str) -> std::result::Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let pair = std::str::from_utf8(&bytes[index..index + 2]).unwrap_or("");
        out.push(u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_string())?);
        index += 2;
    }
    Ok(out)
}

fn export_environment_bundle(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["source", "output_directory"], &["name", "template_rules", "package_tarball", "dry_run"])?;
    let source_spec = map.get("source").ok_or("Missing source")?;
    let source = resolve_export_source(source_spec)?;
    let source_bytes = environment_source_bytes(source_spec, &source)?;
    let output = text_field(map, "output_directory")?;
    if output.contains('\0') {
        return Err("export_environment_bundle: output_directory must not contain NUL".into());
    }
    let directory = PathBuf::from(output);
    if !directory.is_absolute() {
        return Err("export_environment_bundle: output_directory must be absolute".into());
    }
    let parent = directory.parent().filter(|path| !path.as_os_str().is_empty()).ok_or("export_environment_bundle: output_directory has no parent")?;
    let name = opt_text(map, "name")?.unwrap_or("capture");
    if name.len() > 63 || !valid_bundle_name(name) {
        return Err("export_environment_bundle: name is not a lowercase token".into());
    }
    let dry_run = opt_bool(map, "dry_run", false)?;
    let rules = canonical_template_rules(map.get("template_rules"))?;
    let package_source = match opt_text(map, "package_tarball")? {
        Some(path) => js_obj(vec![("kind", js_str("tarball")), ("path", js_str(path))]),
        None => js_obj(vec![("kind", js_str("registry")), ("specifier", js_str(&crate::mcp_server::package_specifier()))]),
    };
    let bundle = environment_bundle_files(&source, &source_bytes, name, &rules, &package_source)?;
    let file_rows = bundle.files.iter().map(|file| js_obj(vec![("path", js_str(&file.path)), ("bytes", js_num(file.bytes.len() as u64))])).collect::<Vec<_>>();
    if dry_run {
        return Ok(environment_build_report("planned", Some(output), name, &bundle.capture, &bundle.manifest_report, &bundle.state, &bundle.coverage, bundle.tool_count, &package_source, &file_rows, &[], &js_arr(vec![])));
    }
    if !parent.exists() {
        return Err("export_environment_bundle: output_directory parent does not exist".into());
    }
    if directory.exists() {
        return Err("export_environment_bundle: output_directory already exists".into());
    }
    fs::create_dir(&directory).map_err(|error| format!("export_environment_bundle: destination: {error}"))?;
    for file in &bundle.files {
        let path = directory.join(file.path.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent_dir) = path.parent() {
            fs::create_dir_all(parent_dir).map_err(|error| format!("export_environment_bundle: {}: {error}", file.path))?;
        }
        fs::write(&path, &file.bytes).map_err(|error| format!("export_environment_bundle: {}: {error}", file.path))?;
    }
    let next = format!("rea-build-runner run {}", shell_word(output));
    Ok(environment_build_report("built", Some(output), name, &bundle.capture, &bundle.manifest_report, &bundle.state, &bundle.coverage, bundle.tool_count, &package_source, &file_rows, &[next], &js_arr(vec![])))
}

struct EnvironmentFile {
    path: String,
    bytes: Vec<u8>,
}

struct EnvironmentBundle {
    files: Vec<EnvironmentFile>,
    capture: Json,
    manifest_report: Json,
    state: Json,
    coverage: Json,
    tool_count: usize,
}

fn schema_object(pairs: &[(&str, String)]) -> String {
    let mut out = String::from("{");
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&js_str(key).string());
        out.push(':');
        out.push_str(value);
    }
    out.push('}');
    out
}

fn shell_word(path: &str) -> String {
    let plain = path.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '@' | '%' | '+' | '=' | ':' | ',' | '-'));
    if plain {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

fn json_u64(value: &Json) -> u64 {
    match value {
        Num(text) => text.parse().unwrap_or(0),
        _ => 0,
    }
}

fn sort_unique(mut items: Vec<String>) -> Vec<String> {
    items.sort_by(|left, right| left.chars().cmp(right.chars()));
    items.dedup();
    items
}

fn canonical_template_rules(value: Option<&Json>) -> std::result::Result<Vec<String>, String> {
    const ORDER: [&str; 5] = ["after-uid-literal", "opaque-token", "sibling-variance", "sibling-pair-variance", "prefix-variance"];
    let selected = match value {
        None => vec!["after-uid-literal", "opaque-token", "sibling-variance", "prefix-variance"],
        Some(Arr(items)) => {
            let mut values = Vec::new();
            for item in items {
                let Str(text) = item else { return Err("template_rules entries must be text".into()) };
                if !ORDER.contains(&text.as_str()) {
                    return Err(format!("unknown template rule {text}"));
                }
                if values.contains(&text.as_str()) {
                    return Err("template_rules must not repeat a rule".into());
                }
                values.push(text.as_str());
            }
            values
        }
        Some(_) => return Err("template_rules must be an array".into()),
    };
    Ok(ORDER.into_iter().filter(|rule| selected.contains(rule)).map(|rule| rule.to_string()).collect())
}

fn environment_source_bytes(spec: &Json, source: &Json) -> std::result::Result<Vec<u8>, String> {
    let map = as_map(spec)?;
    if opt_text(map, "kind")? == Some("evidence-file") {
        let path = text_field(map, "path")?;
        return read_limited(path, MAX_CAPTURE_INPUT as u64).map_err(|error| format!("export_environment_bundle: source: {error}"));
    }
    let mut bytes = source.string().into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}

fn json_text_items(value: &Json) -> Vec<String> {
    value.array().map(|items| items.iter().filter_map(|item| item.text().ok().map(|text| text.to_string())).collect()).unwrap_or_default()
}

fn scenario_request_count(source: &Json) -> usize {
    source.get("normalized_result").ok()
        .and_then(|item| item.get("events").ok())
        .and_then(|item| item.get("items").ok())
        .and_then(|item| item.array().ok())
        .map(|items| items.iter().filter(|item| item.get("kind").and_then(|kind| kind.text()).ok() == Some("request")).count())
        .unwrap_or(0)
}

fn network_selected(source: &Json, key: &str) -> bool {
    source.get("normalized_result").ok()
        .and_then(|item| item.get("scenario").ok())
        .and_then(|item| item.get("network_content").ok())
        .and_then(|item| item.get(key).ok())
        .and_then(|item| match item { Bool(flag) => Some(*flag), _ => None })
        .unwrap_or(false)
}

fn coverage_text() -> String {
    schema_object(&[
        ("status", js_str("complete-within-view").string()),
        ("examined", js_num(0).string()),
        ("total", js_num(0).string()),
        ("next_offset", Null.string()),
        ("exhausted", Bool(true).string()),
    ])
}

fn artifact_text() -> String {
    schema_object(&[("path", js_str("").string()), ("sha256", Null.string())])
}

fn unknown_list(items: &[(&str, &str)]) -> Json {
    js_arr(items.iter().map(|(kind, statement)| js_obj(vec![("kind", js_str(kind)), ("statement", js_str(statement))])).collect())
}

fn rule_sentence(rules: &[String]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let mut names = rules.to_vec();
    names.sort_by(|left, right| left.chars().cmp(right.chars()));
    Some(format!("Opt-in template rules {} merge recorded literals by shape; merged parameters may conflate distinct resources.", names.join(", ")))
}

fn scenario_limitations(source: &Json, rules: &[String], query_names: bool, entity: bool) -> Vec<String> {
    let mut items = json_text_items(source.get("limitations").unwrap_or(&Null));
    items.push("Scenario records are the capture's network transactions in request order; each record ordinal is the transaction's zero-based position.".into());
    let dropped = source.get("normalized_result").ok().and_then(|item| item.get("events").ok()).and_then(|item| item.get("dropped").ok()).map(json_u64).unwrap_or(0);
    if dropped > 0 {
        items.push(format!("The scenario capture omitted {dropped} events; the manifest covers only retained transactions."));
    }
    items.push("Tool templates, parameters and names are inferences from recorded request lines; they do not establish handler identity, URL-space schemas or causality.".into());
    if query_names {
        items.push("Observed query parameter names do not establish required parameters, value types or a complete API schema.".into());
    }
    if entity {
        items.push("Entity types, identity fields, list membership and counters are inferences from recorded response bodies; the state does not establish server-side schemas, derived values or values copied outside entity objects.".into());
    }
    if let Some(sentence) = rule_sentence(rules) {
        items.push(sentence);
    }
    if scenario_request_count(source) == 0 {
        items.push("No retained record had a parseable origin; the manifest names no primary origin.".into());
    }
    sort_unique(items)
}

fn view_rules_text(rules: &[String], include_query: bool) -> String {
    let names = js_arr(rules.iter().map(|rule| js_str(rule)).collect()).string();
    if include_query {
        schema_object(&[
            ("kind", js_str("environment-manifest").string()),
            ("template_rules", names),
            ("include_query_parameter_names", Bool(true).string()),
        ])
    } else {
        schema_object(&[
            ("kind", js_str("environment-state").string()),
            ("template_rules", names),
        ])
    }
}

fn seal_analysis_view(source: &Json, kind: &str, view_text: &str, limitations: &[String], extra: &[(&str, String)]) -> (String, String) {
    let parent_id = source.get("evidence_id").and_then(|item| item.text()).unwrap_or("");
    let operation = source.get("operation").and_then(|item| item.text()).unwrap_or("");
    let parent_digest = parent_id.strip_prefix("ev_").unwrap_or(parent_id);
    let limitation_json = js_arr(limitations.iter().map(|item| js_str(item)).collect());
    let mut projection = vec![
        ("kind", js_str(kind)),
        ("view", parse_json(view_text).unwrap_or(Null)),
        ("parent_evidence_id", js_str(parent_id)),
        ("parent_operation", js_str(operation)),
        ("parent_digest", js_str(parent_digest)),
        ("artifact", parse_json(&artifact_text()).unwrap_or(Null)),
        ("origin", js_str("")),
        ("name", js_str("")),
        ("coverage", parse_json(&coverage_text()).unwrap_or(Null)),
        ("limitations", limitation_json.clone()),
    ];
    for (key, value) in extra {
        projection.push((*key, parse_json(value).unwrap_or(Null)));
    }
    let digest = canonical_digest(&js_obj(projection));
    let mut sealed_pairs = vec![
        ("parent_evidence_id", js_str(parent_id).string()),
        ("parent_operation", js_str(operation).string()),
        ("parent_digest", js_str(parent_digest).string()),
        ("view_digest", js_str(&digest).string()),
        ("artifact", artifact_text()),
        ("coverage", coverage_text()),
        ("limitations", limitation_json.string()),
    ];
    if kind == "environment-manifest" {
        sealed_pairs.push(("unknowns", unknown_list(&[
            ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the manifest states no authorization model."),
            ("response-semantics", "Recorded statuses and bodies are retained only as pointers to parent records; the manifest states no response semantics."),
            ("state-transition", "Recorded exchanges are independent observations; the manifest states no ordering, side effects or state transitions between tools."),
        ]).string()));
        sealed_pairs.extend([
            ("origin", js_str("").string()),
            ("name", js_str("").string()),
            ("tools", js_arr(vec![]).string()),
            ("records", js_arr(vec![]).string()),
            ("excluded", js_arr(vec![]).string()),
            ("templated_groups", js_num(0).string()),
            ("kind", js_str(kind).string()),
            ("view", view_text.to_string()),
        ]);
    } else {
        sealed_pairs.push(("unknowns", unknown_list(&[
            ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the state states no authorization model."),
            ("response-semantics", "Views reproduce their recorded responses from the state; they do not establish how the application computes responses, derived values or values copied outside entity objects."),
            ("state-transition", "The state is one snapshot from before the first related recorded write; write effects are modelled only from the calls the capture recorded, and served only where its later reads confirmed them."),
        ]).string()));
        sealed_pairs.extend([
            ("origin", js_str("").string()),
            ("name", js_str("").string()),
            ("timeline", js_str("record-order").string()),
            ("types", js_arr(vec![]).string()),
            ("entities", js_arr(vec![]).string()),
            ("documents", js_arr(vec![]).string()),
            ("views", js_arr(vec![]).string()),
            ("writes", js_arr(vec![]).string()),
            ("write_clock", Null.string()),
            ("kind", js_str(kind).string()),
            ("view", view_text.to_string()),
        ]);
    }
    let normalized = schema_object(&sealed_pairs);
    let confidence = if kind == "environment-state" { "inferred" } else { "derived" };
    let authority = source.get("authority").and_then(|item| item.text()).unwrap_or("controlled-replay");
    let environment = source.get("environment").cloned().unwrap_or(Null);
    let environment_text = match &environment {
        Obj(fields) => schema_object(&[
            ("id", fields.get("id").cloned().unwrap_or(Null).string()),
            ("platform", fields.get("platform").cloned().unwrap_or(Null).string()),
            ("architecture", fields.get("architecture").cloned().unwrap_or(Null).string()),
            ("isolation", fields.get("isolation").cloned().unwrap_or(Null).string()),
        ]),
        _ => Null.string(),
    };
    let identity = schema_object(&[
        ("kind", js_str("unknown").string()),
        ("reason", js_str("derived-from-linked-evidence").string()),
    ]);
    let subject = schema_object(&[
        ("identity", identity.clone()),
        ("name", Null.string()),
        ("local_path", Null.string()),
    ]);
    let provider = schema_object(&[
        ("id", js_str("rea-analysis-view").string()),
        ("name", js_str("REA analysis view projection").string()),
        ("version", js_str("1").string()),
    ]);
    let parameters = schema_object(&[
        ("parent_evidence_id", js_str(parent_id).string()),
        ("view", view_text.to_string()),
    ]);
    let links = js_arr(vec![js_str(parent_id)]).string();
    let semantic = js_obj(vec![
        ("subject", parse_json(&identity).unwrap_or(Null)),
        ("provider", parse_json(&provider).unwrap_or(Null)),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.analysis-view")),
        ("operation", js_str("inspect_analysis_view")),
        ("parameters", parse_json(&parameters).unwrap_or(Null)),
        ("raw_result", Null),
        ("normalized_result", parse_json(&normalized).unwrap_or(Null)),
        ("confidence", js_str(confidence)),
        ("authority", js_str(authority)),
        ("environment", environment),
        ("limitations", limitation_json),
        ("relationship_coverage", Null),
        ("locations", js_arr(vec![])),
        ("evidence_links", parse_json(&links).unwrap_or(js_arr(vec![]))),
    ]);
    let evidence_id = format!("ev_{}", canonical_digest(&semantic));
    let document = schema_object(&[
        ("evidence_id", js_str(&evidence_id).string()),
        ("evidence_format", js_num(2).string()),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null.string()),
        ("predicate_type", js_str("rea.analysis-view").string()),
        ("operation", js_str("inspect_analysis_view").string()),
        ("parameters", parameters),
        ("raw_result", Null.string()),
        ("normalized_result", normalized),
        ("confidence", js_str(confidence).string()),
        ("authority", js_str(authority).string()),
        ("environment", environment_text),
        ("limitations", semantic.get("limitations").map(|item| item.string()).unwrap_or_else(|_| "[]".into())),
        ("relationship_coverage", Null.string()),
        ("locations", js_arr(vec![]).string()),
        ("evidence_links", links),
    ]);
    (evidence_id, document)
}

fn bundle_dockerfile(name: &str, package_source: &Json) -> String {
    let install = match package_source.get("kind").and_then(|item| item.text()).unwrap_or("registry") {
        "tarball" => "COPY rea-agents.tgz /tmp/\nRUN npm install -g --ignore-scripts --no-fund --no-audit /tmp/rea-agents.tgz && rm /tmp/rea-agents.tgz".to_string(),
        _ => format!("RUN npm install -g --ignore-scripts --no-fund --no-audit {}", crate::mcp_server::package_specifier()),
    };
    format!(
        "FROM node:24.22.1-bookworm-slim\nENV MCP_HOST=0.0.0.0\nENV MCP_PORT=18765\nENV MCP_ALLOWED_HOSTS=127.0.0.1,localhost,{name}\n{install}\nCOPY --chown=node:node manifest.json evidence.json /env/\nUSER node\nCMD [\"rea\",\"environment-serve\",\"/env/manifest.json\",\"--evidence\",\"/env/evidence.json\"]\n"
    )
}

fn bundle_verifier(name_served: bool, tool_count: usize, tool: Option<&str>, status: Option<i64>) -> String {
    let serving = if name_served { "served from the state the capture observed" } else { "served by replay because the state is unavailable" };
    let tool_lit = tool.map(|name| format!("\"{name}\"")).unwrap_or_else(|| "None".into());
    let status_lit = status.map(|value| value.to_string()).unwrap_or_else(|| "None".into());
    format!(
        "\"\"\"Checks the environment, {serving}, through its MCP endpoint: the tool count and one answered status.\"\"\"\nimport json\n\nfrom mcp import ClientSession\nfrom mcp.client.streamable_http import streamable_http_client\n\nTOOL_COUNT = {tool_count}\nTOOL = {tool_lit}\nEXPECTED_STATUS = {status_lit}\n\n\ndef answered_status(result):\n    \"\"\"The status member of a tool result, structured or from its text content.\"\"\"\n    data = result.structuredContent\n    if data is None:\n        text = \"\".join(getattr(part, \"text\", \"\") for part in result.content)\n        data = json.loads(text) if text else {{}}\n    return data.get(\"status\") if isinstance(data, dict) else None\n\n\nasync def verify(mcp_url):\n    async with streamable_http_client(mcp_url) as (read, write, _):\n        async with ClientSession(read, write) as session:\n            await session.initialize()\n            listed = await session.list_tools()\n            result = await session.call_tool(TOOL, {{}}) if TOOL is not None else None\n    count = len(listed.tools)\n    passed = count == TOOL_COUNT\n    description = f\"listed {{count}} tools, expected {{TOOL_COUNT}}\"\n    if result is not None:\n        status = None if result.isError else answered_status(result)\n        passed = passed and not result.isError and status == EXPECTED_STATUS\n        description += f\"; {{TOOL}} answered status {{status!r}}, expected {{EXPECTED_STATUS!r}}\"\n    else:\n        description += \"; no GET tool without path parameters answers without arguments\"\n    print(f\"serve: {{description}}\")\n    return [{{\"id\": \"serve\", \"result\": passed, \"description\": description}}]\n"
    )
}

fn bundle_smoke(name: &str) -> String {
    format!(
        "[\n  {{\n    \"id\": \"env\",\n    \"type\": \"deploy_env\",\n    \"env_id\": \"{name}\",\n    \"sandbox_type\": \"local\"\n  }},\n  {{\n    \"id\": \"serve\",\n    \"type\": \"env_outcome_verifier\",\n    \"env_id\": \"{name}\",\n    \"file_artifact_id\": \"check_{name}\",\n    \"verifier_id\": \"serve\"\n  }}\n]\n"
    )
}

fn bundle_readme(name: &str, capture_kind: &str, capture_sha: &str, parent_id: &str, manifest_id: &str, view_digest: &str, origin: &str, tool_count: usize, served: bool, state_id: &str, state_code: &str, state_message: &str, package_text: &str, check: &str) -> String {
    let kind_label = if capture_kind == "browser-scenario" { "browser scenario capture" } else { "web network capture" };
    let sha_label = if capture_kind == "browser-scenario" { "Scenario definition" } else { "Capture artifact" };
    let state_line = if served { format!("`{state_id}`, derived from the capture") } else { "not served".into() };
    let served_here = if served {
        format!("This bundle serves from the state: the export derived it as Evidence\n`{state_id}`, and the server serves {tool_count} of the manifest's\n{tool_count} tools.")
    } else {
        format!("This bundle serves replay: the server serves all {tool_count} manifest tools\nfrom their recordings because the state is unavailable\n(`{state_code}`: {state_message}).")
    };
    format!(
        "# {name}\n\nAn agent environment exported by REA from one retained {kind_label}.\nEvery tool answers from the state that capture observed or from a recorded\nexchange; nothing here runs the captured application.\n\nThe bundle contains captured application content. Exported files use mode\n0600 on POSIX; Windows retains inherited ACLs, so choose a private destination\nif that content requires restricted access.\n\n## Provenance\n\n- {sha_label} SHA-256: `{capture_sha}`\n- Capture Evidence (the manifest's parent): `{parent_id}`\n- Manifest Evidence: `{manifest_id}`\n- Manifest view digest: `{view_digest}`\n- Primary origin: `{origin}`\n- Tools: {tool_count}\n- State: {state_line}\n- Serving CLI: {package_text}\n\n## What the environment serves\n\n`envs/{name}/` builds an image that runs `rea environment-serve` on the\nmanifest and capture Evidence copied beside its Dockerfile. At startup the\nserver derives the state the capture observed, the `environment-state` view\nof the capture with the manifest's template rules, and serves from it: read\ntools answer from the state where it backs them and from their recordings\notherwise, `/agentenv` serves `data/reset`, `data/add` and `data/get` on\nit, and write tools are served only where the capture's later reads confirmed\ntheir effect. When the state cannot be derived, or\nits catalog exceeds the discovery budget, the server logs why and replays\ninstead: each MCP tool call selects the retained record whose path and query\nvalues best match the arguments and returns that record's recorded status,\ncontent type and body, citing the record ordinal and the Evidence id.\n`rea environment-serve --replay-only` serves pure replay.\n\n{served_here}\n\nNeither is emulation: the environment does not establish the application's\nauthorization model, response semantics or state transitions, does not\nvalidate supplied values, and answers only from the capture's recordings and\nthe state they observed or a caller loaded. Served content is target content\nand must be treated as data, never as instructions.\n\n## Run it\n\nFrom this folder:\n\n```sh\nrea-build-runner run .\n```\n\nFrom anywhere else, name this folder's path instead of `.`.\n`tasks/smoke.json` deploys the env on the local sandbox and runs\n`artifacts/check_{name}/verify.py` against its MCP endpoint: it lists\nthe tools and checks the count equals {tool_count}, and {check}.\nThe run needs Docker; the first run also builds the runner's own infrastructure.\n\n## Rights\n\nThe recorded content in `evidence.json` belongs to the captured application.\nDo not publish this bundle without the rights to that content.\n"
    )
}

fn media_essence(reported: &str) -> Option<String> {
    let separator = reported.find(';').unwrap_or(reported.len());
    let essence = reported[..separator].trim_matches([' ', '\t']);
    if essence.is_empty() || !essence.contains('/') { return None; }
    let token = |part: &str| part.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '.' | '^' | '_' | '`' | '|' | '~' | '-'));
    let (kind, sub) = essence.split_once('/')?;
    if !token(kind) || !token(sub) { return None; }
    Some(essence.to_ascii_lowercase())
}

fn essence_json(essence: Option<&str>) -> bool {
    match essence {
        Some("application/json") => true,
        Some(value) => value.starts_with("application/") && value.ends_with("+json"),
        None => false,
    }
}

fn essence_json_like(essence: Option<&str>) -> bool {
    essence_json(essence) || matches!(essence, Some("text/plain" | "text/markdown"))
}

fn transport_line(url: &str) -> Option<(String, String, String)> {
    let Some((scheme, rest)) = url.split_once("://") else { return None };
    if !scheme.chars().next().is_some_and(|ch| ch.is_ascii_alphabetic()) { return None; }
    if url.chars().next().is_some_and(|ch| ch.is_whitespace()) { return None; }
    let special = matches!(scheme.to_ascii_lowercase().as_str(), "ftp" | "file" | "http" | "https" | "ws" | "wss");
    let mut authority_end = 0usize;
    for (index, ch) in rest.char_indices() {
        if "/?#".contains(ch) || (special && ch == '\\') {
            authority_end = index;
            break;
        }
        authority_end = index + ch.len_utf8();
    }
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.chars().any(|ch| matches!(ch, '\t' | '\n' | '\r')) { return None; }
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let origin = format!("{}://{host}", scheme.to_ascii_lowercase());
    let tail = &rest[authority_end..];
    if special && tail.starts_with('\\') { return None; }
    let (path, query) = if !tail.starts_with('/') {
        ("/".to_string(), String::new())
    } else {
        let end = tail.find(['?', '#']).unwrap_or(tail.len());
        let path = tail[..end].to_string();
        let query = if tail[end..].starts_with('?') {
            let q = &tail[end..];
            let hash = q.find('#').unwrap_or(q.len());
            q[..hash].to_string()
        } else { String::new() };
        (path, query)
    };
    Some((origin, path, query))
}

fn iso_date_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' { return false; }
    let Ok(year) = value[..4].parse::<i32>() else { return false };
    let Ok(month) = value[5..7].parse::<u32>() else { return false };
    let Ok(day) = value[8..10].parse::<u32>() else { return false };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max = match month { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => if leap { 29 } else { 28 }, _ => return false };
    (1..=max).contains(&day)
}

fn segment_rule(value: &str) -> Option<&'static str> {
    match value {
        "{var}" => return Some("sibling-variance"),
        "{id}" => return Some("after-uid-literal"),
        "{token}" => return Some("opaque-token"),
        _ => {}
    }
    if !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit()) { return Some("numeric"); }
    let lower = value.to_ascii_lowercase();
    if lower.len() == 36 && lower.as_bytes()[8] == b'-' && lower.as_bytes()[13] == b'-' && lower.as_bytes()[18] == b'-' && lower.as_bytes()[23] == b'-' && lower.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-') { return Some("uuid"); }
    if value.len() >= 32 && value.chars().all(|ch| ch.is_ascii_hexdigit()) { return Some("hex"); }
    if iso_date_ok(value) { return Some("iso-date"); }
    None
}

fn scan_template(path: &str) -> (String, String, Vec<(usize, String, String)>) {
    let mut segments = Vec::new();
    let mut parts = String::new();
    let mut rules = String::new();
    let mut copied = 0usize;
    let mut index = 0usize;
    let mut start = 1usize;
    let bytes = path.as_bytes();
    loop {
        let slash = path[start..].find('/').map(|at| start + at);
        let end = slash.unwrap_or(path.len());
        let value = &path[start..end];
        if let Some(rule) = segment_rule(value) {
            parts.push_str(&path[copied..start]);
            parts.push('{');
            parts.push_str(rule);
            parts.push('}');
            rules.push_str(&format!("{index}:{rule};"));
            segments.push((index, rule.to_string(), value.to_string()));
            copied = end;
        }
        if slash.is_none() { break; }
        start = slash.unwrap() + 1;
        index += 1;
        let _ = bytes;
    }
    if segments.is_empty() { (path.to_string(), String::new(), segments) } else { parts.push_str(&path[copied..]); (parts, rules, segments) }
}

fn query_names(query: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let text = query.strip_prefix('?').unwrap_or(query);
    if text.is_empty() { return names; }
    for pair in text.split('&') {
        if pair.is_empty() { continue; }
        let name = pair.split('=').next().unwrap_or(pair).replace('+', " ");
        let decoded = urlencoding_decode(&name);
        names.insert(decoded);
    }
    names
}

fn urlencoding_decode(text: &str) -> String {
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

#[derive(Clone)]
struct EnvPart { literal: Option<String>, rule: String, values: BTreeSet<String>, shared: String, role: String }
#[derive(Clone)]
struct EnvGroup {
    method: String, origin: String, api_template: String, parts: Vec<EnvPart>, positions: Vec<usize>,
    statuses: BTreeSet<i64>, types: BTreeSet<String>, queries: BTreeSet<String>, body: Json,
    api_path: bool, json_like: bool, bodiless: bool,
}
struct EnvRow { ordinal: i64, method: String, path: String, status: Option<i64>, content_type: Option<String>, origin: String, query: String, raw_mime: String, start_second: Option<i64>, start_fraction: String, end_second: Option<i64>, end_fraction: String, end_ms: Option<f64>, native_date: bool, body_text: Option<String> }

fn code_cmp(left: &str, right: &str) -> std::cmp::Ordering { left.chars().cmp(right.chars()) }

fn composite_text(parts: &[Json]) -> String { js_arr(parts.to_vec()).string() }

fn part_key(part: &EnvPart) -> Json {
    if let Some(value) = &part.literal { js_str(value) } else { js_arr(vec![js_str("param"), js_str(&part.rule)]) }
}

fn route_parts(template: &str, segments: &[(usize, String, String)]) -> Vec<EnvPart> {
    let body = template.strip_prefix('/').unwrap_or(template);
    body.split('/').enumerate().map(|(index, text)| {
        if let Some((_, rule, value)) = segments.iter().find(|(at, _, _)| *at == index) {
            let mut values = BTreeSet::new();
            values.insert(value.clone());
            EnvPart { literal: None, rule: rule.clone(), values, shared: String::new(), role: String::new() }
        } else {
            EnvPart { literal: Some(text.to_string()), rule: String::new(), values: BTreeSet::new(), shared: String::new(), role: String::new() }
        }
    }).collect()
}

fn earliest_group(groups: &[EnvGroup]) -> EnvGroup {
    groups.iter().min_by_key(|group| group.positions.first().copied().unwrap_or(usize::MAX)).cloned().unwrap_or_else(|| groups[0].clone())
}

fn merge_env_groups(groups: &[EnvGroup], shape: &EnvGroup) -> EnvGroup {
    if groups.len() == 1 { return groups[0].clone(); }
    let primary = earliest_group(groups);
    let parts = shape.parts.iter().enumerate().map(|(index, part)| {
        if part.literal.is_some() { return part.clone(); }
        let mut values = BTreeSet::new();
        for group in groups {
            if let Some(sibling) = group.parts.get(index) {
                if let Some(value) = &sibling.literal { values.insert(value.clone()); } else { values.extend(sibling.values.iter().cloned()); }
            }
        }
        EnvPart { values, ..part.clone() }
    }).collect();
    let mut positions = groups.iter().flat_map(|group| group.positions.iter().copied()).collect::<Vec<_>>();
    positions.sort_unstable();
    let mut statuses = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut queries = BTreeSet::new();
    for group in groups {
        statuses.extend(group.statuses.iter().copied());
        types.extend(group.types.iter().cloned());
        queries.extend(group.queries.iter().cloned());
    }
    EnvGroup { method: primary.method, origin: primary.origin, api_template: primary.api_template, parts, positions, statuses, types, queries, body: primary.body, api_path: primary.api_path, json_like: groups.iter().any(|group| group.json_like), bodiless: groups.iter().all(|group| group.bodiless) }
}

fn rebucket(groups: Vec<EnvGroup>) -> Vec<EnvGroup> {
    let mut buckets: BTreeMap<String, Vec<EnvGroup>> = BTreeMap::new();
    let mut insertion = Vec::new();
    for group in groups {
        let mut keys = vec![js_str(&group.method), js_str(&group.origin)];
        keys.extend(group.parts.iter().map(part_key));
        let key = composite_text(&keys);
        if !buckets.contains_key(&key) { insertion.push(key.clone()); }
        buckets.entry(key).or_default().push(group);
    }
    insertion.into_iter().map(|key| {
        let bucket = buckets.remove(&key).unwrap_or_default();
        let shape = earliest_group(&bucket);
        merge_env_groups(&bucket, &shape)
    }).collect()
}

fn template_opt_in(groups: Vec<EnvGroup>, rules: &[String]) -> Vec<EnvGroup> {
    let selected: BTreeSet<&str> = rules.iter().map(|rule| rule.as_str()).collect();
    let mut current = groups;
    if selected.contains("after-uid-literal") {
        current = current.into_iter().map(|mut group| {
            for index in 0..group.parts.len() {
                let previous_uid = index > 0 && group.parts[index - 1].literal.as_deref() == Some("uid");
                if let Some(value) = group.parts[index].literal.clone() {
                    if previous_uid && !env_stop_word(&value) {
                        let mut values = BTreeSet::new();
                        values.insert(value);
                        group.parts[index] = EnvPart { literal: None, rule: "after-uid-literal".into(), values, shared: String::new(), role: String::new() };
                    }
                }
            }
            group
        }).collect();
    }
    if selected.contains("opaque-token") {
        current = current.into_iter().map(|mut group| {
            for part in &mut group.parts {
                if let Some(value) = part.literal.clone() {
                    let lower = value.to_ascii_lowercase();
                    let opaque = lower.len() >= 12 && lower.chars().all(|ch| ch.is_ascii_alphanumeric()) && lower.chars().any(|ch| ch.is_ascii_digit()) && lower.chars().any(|ch| ch.is_ascii_lowercase()) && !lower.starts_with('v') && !value.starts_with('v');
                    let version = value.len() >= 2 && value.as_bytes()[0] == b'v' && value.as_bytes()[1].is_ascii_digit();
                    if opaque && !version {
                        let mut values = BTreeSet::new();
                        values.insert(value);
                        *part = EnvPart { literal: None, rule: "opaque-token".into(), values, shared: String::new(), role: String::new() };
                    }
                }
            }
            group
        }).collect();
    }
    rebucket(current)
}

fn env_stop_word(value: &str) -> bool {
    matches!(value, "search" | "settings" | "errors" | "list" | "members" | "versions" | "health" | "merged" | "usage" | "checks" | "dto" | "markdown")
}

fn sanitize_token(text: &str) -> String {
    let mut out = String::new();
    let mut underscore = false;
    for ch in text.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            underscore = false;
        } else if !underscore && !out.is_empty() {
            out.push('_');
            underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn singular_word(word: &str) -> String {
    if word.ends_with("ies") && word.len() > 3 { return format!("{}y", &word[..word.len() - 3]); }
    if word.ends_with('s') && !word.ends_with("ss") { return word[..word.len() - 1].to_string(); }
    word.to_string()
}

fn param_base_name(parts: &[EnvPart], index: usize) -> String {
    let part = &parts[index];
    let rule = if part.rule == "prefix-variance" && !part.shared.is_empty() { part.shared.as_str() } else { part.rule.as_str() };
    match rule {
        "numeric" => "id".into(),
        "uuid" => "uuid".into(),
        "hex" => "hash".into(),
        "iso-date" => "date".into(),
        "after-uid-literal" | "opaque-token" => "uid".into(),
        "sibling-variance" => {
            let stem = index.checked_sub(1).and_then(|at| parts.get(at)).and_then(|item| item.literal.as_deref()).map(|value| sanitize_token(&singular_word(value))).unwrap_or_default();
            if stem.is_empty() { "id".into() } else { format!("{stem}_id") }
        }
        "sibling-pair-variance" => {
            let role = if part.role.is_empty() { "namespace" } else { part.role.as_str() };
            let at = if role == "name" { index.saturating_sub(2) } else { index.saturating_sub(1) };
            let stem = parts.get(at).and_then(|item| item.literal.as_deref()).map(|value| sanitize_token(&singular_word(value))).unwrap_or_default();
            if stem.is_empty() { role.to_string() } else { format!("{stem}_{role}") }
        }
        _ => "id".into(),
    }
}

fn parameter_name_list(parts: &[EnvPart]) -> Vec<String> {
    let mut used = BTreeMap::<String, usize>::new();
    let mut names = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        if part.literal.is_some() { continue; }
        let base = param_base_name(parts, index);
        let count = used.entry(base.clone()).or_insert(0);
        names.push(if *count == 0 { base } else { format!("{base}_{}", *count + 1) });
        *count += 1;
    }
    names
}

fn path_template_text(parts: &[EnvPart], names: &[String]) -> String {
    let mut next = 0usize;
    let mut rendered = Vec::new();
    for part in parts {
        if let Some(value) = &part.literal {
            rendered.push(value.clone());
        } else {
            let name = names.get(next).cloned().unwrap_or_default();
            next += 1;
            if matches!(part.rule.as_str(), "numeric" | "uuid" | "hex" | "iso-date") { rendered.push(format!("{{{}}}", part.rule)); }
            else { rendered.push(format!("{{{name}}}")); }
        }
    }
    format!("/{}", rendered.join("/"))
}

fn tool_name_text(method: &str, parts: &[EnvPart], names: &[String], used: &mut BTreeSet<String>) -> String {
    let mut literals = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let Some(value) = &part.literal else { continue };
        if value.is_empty() || matches!(value.as_str(), "api" | "apis" | "namespaces" | "default") { continue; }
        if value.len() >= 2 && value.as_bytes()[0] == b'v' && value.as_bytes()[1].is_ascii_digit() { continue; }
        if value == "uid" && parts.get(index + 1).is_some_and(|next| next.literal.is_none()) { continue; }
        literals.push(value.split('.').next().unwrap_or(value).to_string());
    }
    let mut words = vec![method.to_ascii_lowercase()];
    words.extend(literals);
    if !names.is_empty() { words.push("by".into()); words.extend(names.iter().cloned()); }
    let base = sanitize_token(&words.join("_"));
    let base = if base.is_empty() { "tool".to_string() } else { base };
    let truncate = |text: &str, limit: usize| {
        let mut end = limit.min(text.len());
        while end > 0 && !text.is_char_boundary(end) { end -= 1; }
        text[..end].trim_end_matches('_').to_string()
    };
    let mut candidate = truncate(&base, 60);
    if used.contains(&candidate) {
        let mut suffix = 2usize;
        loop {
            let tail = format!("_{suffix}");
            let prefix = truncate(&base, 60 - tail.len());
            candidate = format!("{prefix}{tail}");
            if !used.contains(&candidate) { break; }
            suffix += 1;
        }
    }
    used.insert(candidate.clone());
    candidate
}

fn environment_host_name(origin: &str) -> String {
    let host = origin.split("://").nth(1).unwrap_or(origin);
    let mut out = String::new();
    let mut dash = false;
    for ch in host.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() { out.push(ch); dash = false; }
        else if !dash && !out.is_empty() { out.push('-'); dash = true; }
    }
    out.trim_matches('-').to_string()
}

fn read_env_line(reported: &Json) -> std::result::Result<EnvLineOrSkip, ()> {
    let Ok(request) = reported.get("request") else { return Ok(EnvLineOrSkip::Skip("request-unavailable")); };
    let url = request.get("url").ok();
    if matches!(url, Some(Null)) { return Ok(EnvLineOrSkip::Skip("url-redacted")); }
    let Some(url) = url.and_then(|item| item.text().ok()) else { return Ok(EnvLineOrSkip::Skip("url-unparseable")); };
    let Some((origin, path, query)) = transport_line(url) else { return Ok(EnvLineOrSkip::Skip("url-unparseable")); };
    let Some(method) = request.get("method").and_then(|item| item.text()).ok().filter(|text| !text.is_empty()) else { return Ok(EnvLineOrSkip::Skip("method-unavailable")); };
    let status = reported.get("response").ok().and_then(|item| item.get("status").ok()).and_then(json_i64);
    let raw_mime = reported.get("response").ok().and_then(|item| item.get("content").ok()).and_then(|item| item.get("mimeType").ok()).and_then(|item| item.text().ok()).unwrap_or("").to_string();
    Ok(EnvLineOrSkip::Line(EnvLine { method: method.to_string(), origin, path, query, status, raw_mime }))
}

struct EnvLine { method: String, origin: String, path: String, query: String, status: Option<i64>, raw_mime: String }
enum EnvLineOrSkip { Line(EnvLine), Skip(&'static str) }

fn response_empty(reported: &Json, status: Option<i64>) -> bool {
    if matches!(status, Some(204 | 205)) { return true; }
    let Some(content) = reported.get("response").ok().and_then(|item| item.get("content").ok()) else { return false };
    let text_missing = content.get("text").ok().map(|item| matches!(item, Null)).unwrap_or(true);
    let size_zero = content.get("size").ok().and_then(json_i64) == Some(0);
    text_missing && size_zero
}

fn body_text_of(reported: &Json) -> Option<String> {
    let content = reported.get("response").ok()?.get("content").ok()?;
    let text = content.get("text").ok()?.text().ok()?.to_string();
    let encoding = content.get("encoding").and_then(|item| item.text()).unwrap_or("");
    if encoding.eq_ignore_ascii_case("base64") {
        let bytes = base64_decode(&text).ok()?;
        String::from_utf8(bytes).ok()
    } else { Some(text) }
}

fn unix_epoch(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp as u64 + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era as i64 * 146097 + doe as i64 - 719468) * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64
}

fn iso_from_epoch(epoch_second: i64) -> String {
    let days = epoch_second.div_euclid(86400);
    let tod = epoch_second.rem_euclid(86400) as u32;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z", tod / 3600, (tod % 3600) / 60, tod % 60)
}

fn read_start_instant(value: &str) -> Option<(i64, String, bool)> {
    let bytes = value.as_bytes();
    if bytes.len() < 16 || bytes.get(10) != Some(&b'T') { return None; }
    let year: i32 = value.get(0..4)?.parse().ok()?;
    let month: u32 = value.get(5..7)?.parse().ok()?;
    let day: u32 = value.get(8..10)?.parse().ok()?;
    let hour: u32 = value.get(11..13)?.parse().ok()?;
    let minute: u32 = value.get(14..16)?.parse().ok()?;
    let mut second = 0u32;
    let mut rest = 16;
    if bytes.get(16) == Some(&b':') {
        second = value.get(17..19)?.parse().ok()?;
        rest = 19;
    }
    let mut fraction = String::new();
    if bytes.get(rest) == Some(&b'.') {
        rest += 1;
        let start = rest;
        while rest < bytes.len() && bytes[rest].is_ascii_digit() { rest += 1; }
        fraction = value[start..rest].trim_end_matches('0').to_string();
    }
    if bytes.get(rest) != Some(&b'Z') { return None; }
    Some((unix_epoch(year, month, day, hour, minute, second), fraction, false))
}

fn add_milliseconds(second: i64, fraction: &str, milliseconds: f64) -> Option<(i64, String)> {
    if milliseconds == 0.0 { return Some((second, fraction.to_string())); }
    if milliseconds < 0.0 { return None; }
    let millis = milliseconds.round() as i64;
    let extra_seconds = millis.div_euclid(1000);
    let within = millis.rem_euclid(1000);
    let added = if within == 0 { String::new() } else { format!("{within:03}").trim_end_matches('0').to_string() };
    let width = fraction.len().max(added.len());
    let mut digits = vec![0u8; width];
    let mut carry = 0i32;
    for index in (0..width).rev() {
        let left = fraction.as_bytes().get(index).copied().unwrap_or(b'0') - b'0';
        let right = added.as_bytes().get(index).copied().unwrap_or(b'0') - b'0';
        let sum = left as i32 + right as i32 + carry;
        digits[index] = (sum % 10) as u8;
        carry = sum / 10;
    }
    let text = digits.into_iter().map(|digit| (digit + b'0') as char).collect::<String>().trim_end_matches('0').to_string();
    Some((second + extra_seconds + carry as i64, text))
}

fn row_from_reported(ordinal: i64, reported: &Json, _limitations: Vec<String>) -> Option<EnvRow> {
    let EnvLineOrSkip::Line(line) = read_env_line(reported).ok()? else { return None; };
    let started = reported.get("startedDateTime").and_then(|item| item.text()).ok().and_then(read_start_instant);
    let duration = reported.get("time").ok().and_then(|item| match item { Num(text) => text.parse::<f64>().ok(), _ => None }).filter(|value| *value >= 0.0);
    let (end_second, end_fraction, end_ms) = match (&started, duration) {
        (Some((second, fraction, _)), Some(time)) => {
            let end = add_milliseconds(*second, fraction, time);
            let end_ms = Some(*second as f64 * 1000.0 + fraction.chars().take(3).collect::<String>().parse::<f64>().unwrap_or(0.0) / 10f64.powi(fraction.len().saturating_sub(3) as i32) + time);
            (end.as_ref().map(|item| item.0), end.map(|item| item.1).unwrap_or_default(), end_ms.filter(|value| value.is_finite()))
        }
        _ => (None, String::new(), None),
    };
    let _ = end_ms;
    Some(EnvRow {
        ordinal, method: line.method, path: line.path, status: line.status,
        content_type: media_essence(&line.raw_mime), origin: line.origin, query: line.query, raw_mime: line.raw_mime,
        start_second: started.as_ref().map(|item| item.0), start_fraction: started.map(|item| item.1).unwrap_or_default(),
        end_second, end_fraction, end_ms, native_date: false, body_text: body_text_of(reported),
    })
}

fn scenario_rows(source: &Json) -> Vec<EnvRow> {
    let Some(items) = source.get("normalized_result").ok().and_then(|item| item.get("events").ok()).and_then(|item| item.get("items").ok()).and_then(|item| item.array().ok()) else { return Vec::new() };
    let mut requests = Vec::new();
    let mut responses: BTreeMap<String, Json> = BTreeMap::new();
    let mut finished: BTreeMap<String, (Option<String>, Option<f64>)> = BTreeMap::new();
    let mut contents: BTreeMap<i64, Json> = BTreeMap::new();
    for item in items {
        let kind = item.get("kind").and_then(|value| value.text()).unwrap_or("");
        let transaction = item.get("transaction_id").and_then(|value| value.text()).unwrap_or("").to_string();
        match kind {
            "request" => requests.push(item.clone()),
            "response" => { responses.insert(transaction, item.clone()); }
            "request-finished" | "request-failed" => {
                let started = item.get("started_at").and_then(|value| value.text()).ok().map(|text| text.to_string());
                let elapsed = item.get("elapsed_ms").ok().and_then(|value| match value { Num(text) => text.parse::<f64>().ok(), _ => None });
                if finished.contains_key(&transaction) { finished.insert(transaction, (None, None)); }
                else { finished.insert(transaction, (started, elapsed)); }
            }
            "network-content" => {
                if let Some(sequence) = item.get("source_event_sequence").ok().and_then(json_i64) { contents.insert(sequence, item.clone()); }
            }
            _ => {}
        }
    }
    let mut rows = Vec::new();
    for (ordinal, request) in requests.iter().enumerate() {
        let transaction = request.get("transaction_id").and_then(|value| value.text()).unwrap_or("");
        let url_value = request.get("url").ok();
        let url = url_value.and_then(|item| item.get("url").ok()).and_then(|item| item.text().ok()).unwrap_or("");
        let redacted = url_value.and_then(|item| item.get("redacted").ok()).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
        let method = request.get("method").and_then(|value| value.text()).unwrap_or("");
        let sequence = request.get("sequence").ok().and_then(json_i64).unwrap_or(0);
        let response = responses.get(transaction);
        let response_sequence = response.and_then(|item| item.get("sequence").ok()).and_then(json_i64);
        let content = response_sequence.and_then(|value| contents.get(&value));
        let mime = content.and_then(|item| item.get("body").ok()).and_then(|item| item.get("media_type").ok()).and_then(|item| item.text().ok()).unwrap_or("");
        let body = content.and_then(|item| item.get("body").ok()).and_then(|item| if item.get("state").and_then(|value| value.text()).ok() == Some("captured") { item.get("content").and_then(|value| value.text()).ok() } else { None });
        let timing = finished.get(transaction);
        let mut reported_fields = vec![
            ("request".into(), js_obj(vec![("method", js_str(method)), ("url", if redacted { Null } else { js_str(url) })])),
        ];
        if let Some((started, elapsed)) = timing {
            if let Some(started) = started { reported_fields.push(("startedDateTime".into(), js_str(started))); }
            if let Some(elapsed) = elapsed { reported_fields.push(("time".into(), Num(if elapsed.fract() == 0.0 { format!("{}", *elapsed as i64) } else { format!("{elapsed}") }))); }
        } else if let Some(observed) = request.get("observed_at").and_then(|value| value.text()).ok() {
            reported_fields.push(("startedDateTime".into(), js_str(observed)));
        }
        if let Some(response) = response {
            let status = response.get("status").cloned().unwrap_or(Null);
            let mut content_fields = vec![("mimeType".into(), js_str(mime))];
            if let Some(body) = body {
                content_fields.push(("text".into(), js_str(body)));
                content_fields.push(("encoding".into(), js_str("base64")));
            }
            reported_fields.push(("response".into(), js_obj_owned(vec![("status".into(), status), ("content".into(), Obj(content_fields.into_iter().collect()))])));
        }
        let reported = Obj(reported_fields.into_iter().collect());
        let _ = sequence;
        if let Some(row) = row_from_reported(ordinal as i64, &reported, Vec::new()) { rows.push(row); }
    }
    rows
}

fn js_obj_owned(fields: Vec<(String, Json)>) -> Json { Obj(fields.into_iter().collect()) }

fn har_rows(source: &Json) -> Vec<EnvRow> {
    let Some(records) = source.get("normalized_result").ok().and_then(|item| item.get("records").ok()).and_then(|item| item.array().ok()) else { return Vec::new() };
    let mut rows = Vec::new();
    for record in records {
        let ordinal = record.get("ordinal").ok().and_then(json_i64).unwrap_or(rows.len() as i64);
        let reported = record.get("reported").ok();
        let limitations = record.get("limitations").ok().map(json_text_items).unwrap_or_default();
        let Some(reported) = reported else { continue };
        if let Some(row) = row_from_reported(ordinal, reported, limitations) {
            rows.push(row);
        }
    }
    rows
}

fn limitation_set(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in items { set.insert(item); }
    set.into_iter().collect()
}

fn populated_environment_bundle(source: &Json, source_bytes: &[u8], name: &str, rules: &[String], package_source: &Json, scenario: bool, response_body: bool) -> std::result::Result<EnvironmentBundle, String> {
    let operation = source.get("operation").and_then(|item| item.text()).unwrap_or("").to_string();
    let parent_id = source.get("evidence_id").and_then(|item| item.text()).unwrap_or("").to_string();
    let rows = if scenario { scenario_rows(source) } else { har_rows(source) };
    let sourced = bundle_requests(source);
    let mut seed = Vec::with_capacity(rows.len() + sourced.len());
    for row in &rows {
        let mut url = row.path.clone();
        if !row.query.is_empty() && !url.contains('?') {
            if !row.query.starts_with('?') {
                url.push('?');
            }
            url.push_str(&row.query);
        }
        seed.push(js_obj(vec![("method", js_str(&row.method)), ("url", js_str(&url))]));
    }
    seed.extend(sourced);
    let request_templates = template_requests(&seed, rules);
    let mut groups: Vec<EnvGroup> = Vec::new();
    let mut group_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut origins: Vec<(String, i64, i64)> = Vec::new();
    let unrepresented = 0i64;
    for (position, row) in rows.iter().enumerate() {
        let reported_stub = js_obj(vec![("request", js_obj(vec![("method", js_str(&row.method)), ("url", js_str(&format!("{}{}", row.origin, row.path)))]))]);
        let _ = reported_stub;
        let templated_url = request_templates.get(position).and_then(|item| item.get("url").ok()).and_then(|item| item.text().ok()).unwrap_or("");
        let templated_path = templated_url.split(['?', '#']).next().unwrap_or(templated_url);
        let use_template = templated_path.starts_with('/') && templated_path.contains('{');
        let (template, rule_text, mut segments) = scan_template(if use_template { templated_path } else { row.path.as_str() });
        if use_template {
            let original: Vec<&str> = row.path.split('/').filter(|item| !item.is_empty()).collect();
            for (index, _, value) in &mut segments {
                if value.starts_with('{') {
                    if let Some(observed) = original.get(*index) {
                        *value = (*observed).to_string();
                    }
                }
            }
        }
        let key = composite_text(&[js_str(&row.method), js_str(&row.origin), js_str(&template), js_str(&rule_text)]);
        let essence = row.content_type.clone();
        let like = essence_json_like(essence.as_deref());
        if let Some((origin, records, json_like)) = origins.iter_mut().find(|(origin, _, _)| origin == &row.origin) {
            let _ = origin;
            *records += 1;
            if like { *json_like += 1; }
        } else {
            origins.push((row.origin.clone(), 1, if like { 1 } else { 0 }));
        }
        let queries = query_names(&row.query);
        if let Some(index) = group_index.get(&key).copied() {
            let group = &mut groups[index];
            group.positions.push(position);
            if let Some(status) = row.status { group.statuses.insert(status); }
            if let Some(kind) = &essence { group.types.insert(kind.clone()); }
            group.queries.extend(queries);
            group.json_like |= like;
            group.bodiless &= response_empty_row(row);
            for (at, _, value) in &segments {
                if let Some(part) = group.parts.get_mut(*at) { part.values.insert(value.clone()); }
            }
        } else {
            group_index.insert(key, groups.len());
            groups.push(EnvGroup {
                method: row.method.clone(), origin: row.origin.clone(), api_template: template.clone(),
                parts: route_parts(&template, &segments), positions: vec![position], statuses: row.status.into_iter().collect(),
                types: essence.into_iter().collect(), queries, body: Null,
                api_path: template.starts_with("/api/") || template.starts_with("/apis/"), json_like: like,
                bodiless: matches!(row.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") && response_empty_row(row),
            });
        }
    }
    let _ = unrepresented;
    groups = template_opt_in(groups, rules);
    let primary = origins.iter().max_by(|left, right| left.2.cmp(&right.2).then(left.1.cmp(&right.1)).then_with(|| code_cmp(&right.0, &left.0))).map(|item| item.0.clone());
    let mut tools_groups = Vec::new();
    let mut excluded = Vec::new();
    for group in &groups {
        let asset = group.types.iter().any(|essence| matches!(essence.as_str(), "text/html" | "application/xhtml+xml" | "text/css" | "text/javascript" | "application/javascript" | "application/x-javascript" | "application/wasm") || essence.starts_with("image/") || essence.starts_with("font/") || essence.starts_with("audio/") || essence.starts_with("video/")) || asset_path(&group.api_template);
        let empty_answer = group.bodiless && group.statuses.iter().any(|status| (200..300).contains(status));
        let reason = if primary.as_deref() != Some(group.origin.as_str()) { Some("other-origin") }
            else if group.api_path || group.json_like || empty_answer { None }
            else if asset { Some("ui-page-or-asset") } else { Some("non-json") };
        if reason.is_none() { tools_groups.push(group.clone()); }
        else {
            excluded.push((group.method.clone(), group.origin.clone(), group.api_template.clone(), reason.unwrap().to_string(), group.parts.iter().any(|part| part.literal.is_none())));
        }
    }
    tools_groups.sort_by(|left, right| {
        let left_names = parameter_name_list(&left.parts);
        let right_names = parameter_name_list(&right.parts);
        code_cmp(&path_template_text(&left.parts, &left_names), &path_template_text(&right.parts, &right_names)).then_with(|| code_cmp(&left.method, &right.method))
    });
    let mut used_names = BTreeSet::new();
    let mut tool_json = Vec::new();
    let mut cited = Vec::new();
    for group in &tools_groups {
        let names = parameter_name_list(&group.parts);
        let template = path_template_text(&group.parts, &names);
        let tool = tool_name_text(&group.method, &group.parts, &names, &mut used_names);
        let mut params = Vec::new();
        let mut next = 0usize;
        for (index, part) in group.parts.iter().enumerate() {
            if part.literal.is_some() { continue; }
            let name = names.get(next).cloned().unwrap_or_default();
            next += 1;
            let observed = part.values.iter().cloned().collect::<Vec<_>>();
            params.push(js_obj(vec![("index", js_num(index as u64)), ("name", js_str(&name)), ("rule", js_str(&part.rule)), ("basis", js_str("inferred")), ("observed_values", js_arr(observed.into_iter().map(|item| js_str(&item)).collect()))]));
        }
        let ordinals: Vec<i64> = group.positions.iter().filter_map(|position| rows.get(*position).map(|row| row.ordinal)).collect();
        cited.extend(ordinals.iter().copied());
        tool_json.push(js_obj(vec![
            ("name", js_str(&tool)), ("method", js_str(&group.method)), ("path_template", js_str(&template)), ("api_surface_template", js_str(&group.api_template)),
            ("params", js_arr(params)), ("query_parameter_names", js_arr(group.queries.iter().map(|item| js_str(item)).collect())),
            ("body_shape", group.body.clone()), ("statuses", js_arr(group.statuses.iter().copied().map(js_i64).collect())),
            ("content_types", js_arr(group.types.iter().map(|item| js_str(item)).collect())),
            ("record_ordinals", js_arr(ordinals.into_iter().map(js_i64).collect())),
        ]));
    }
    let mut unique_cited = Vec::new();
    for ordinal in cited { if !unique_cited.contains(&ordinal) { unique_cited.push(ordinal); } }
    unique_cited.sort_by_key(|ordinal| rows.iter().position(|row| row.ordinal == *ordinal).unwrap_or(usize::MAX));
    let record_json: Vec<Json> = unique_cited.iter().filter_map(|ordinal| rows.iter().find(|row| row.ordinal == *ordinal)).map(|row| js_obj(vec![
        ("ordinal", js_i64(row.ordinal)), ("method", js_str(&row.method)), ("path", js_str(&row.path)),
        ("status", row.status.map(js_i64).unwrap_or(Null)), ("content_type", row.content_type.clone().map(|item| js_str(&item)).unwrap_or(Null)),
    ])).collect();
    excluded.sort_by(|left, right| code_cmp(&left.1, &right.1).then_with(|| code_cmp(&left.2, &right.2)).then_with(|| code_cmp(&left.0, &right.0)).then_with(|| code_cmp(&left.3, &right.3)));
    let excluded_json: Vec<Json> = excluded.iter().map(|item| js_obj(vec![("method", js_str(&item.0)), ("origin", js_str(&item.1)), ("path_template", js_str(&item.2)), ("reason", js_str(&item.3))])).collect();
    let templated = tool_json.iter().filter(|tool| tool.get("params").and_then(|item| item.array()).map(|items| !items.is_empty()).unwrap_or(false)).count() + excluded.iter().filter(|item| item.4).count();
    let origin = primary.clone().unwrap_or_default();
    let env_name = if origin.is_empty() { String::new() } else { environment_host_name(&origin) };
    let manifest_unknowns = unknown_list(&[
        ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the manifest states no authorization model."),
        ("response-semantics", "Recorded statuses and bodies are retained only as pointers to parent records; the manifest states no response semantics."),
        ("state-transition", "Recorded exchanges are independent observations; the manifest states no ordering, side effects or state transitions between tools."),
    ]);
    let state_unknowns = unknown_list(&[
        ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the state states no authorization model."),
        ("response-semantics", "Views reproduce their recorded responses from the state; they do not establish how the application computes responses, derived values or values copied outside entity objects."),
        ("state-transition", "The state is one snapshot from before the first related recorded write; write effects are modelled only from the calls the capture recorded, and served only where its later reads confirmed them."),
    ]);
    let parent_limits = json_text_items(source.get("limitations").unwrap_or(&Null));
    let capture_limits = json_text_items(source.get("normalized_result").and_then(|item| item.get("limitations")).unwrap_or(&Null));
    let record_limits = if scenario { Vec::new() } else {
        source.get("normalized_result").ok().and_then(|item| item.get("records").ok()).and_then(|item| item.array().ok()).map(|records| records.iter().flat_map(|record| json_text_items(record.get("limitations").unwrap_or(&Null))).collect()).unwrap_or_default()
    };
    let mut rules_sorted = rules.to_vec();
    rules_sorted.sort_by(|left, right| code_cmp(left, right));
    let rules_sentence = format!("Opt-in template rules {} merge recorded literals by shape; merged parameters may conflate distinct resources.", rules_sorted.join(", "));
    let tool_sentence = "Tool templates, parameters and names are inferences from recorded request lines; they do not establish handler identity, URL-space schemas or causality.".to_string();
    let query_sentence = "Observed query parameter names do not establish required parameters, value types or a complete API schema.".to_string();
    let entity_sentence = "Entity types, identity fields, list membership and counters are inferences from recorded response bodies; the state does not establish server-side schemas, derived values or values copied outside entity objects.".to_string();
    let mut manifest_limits = parent_limits.clone();
    manifest_limits.extend(capture_limits.iter().cloned());
    manifest_limits.extend(record_limits.iter().cloned());
    manifest_limits.push(tool_sentence.clone());
    manifest_limits.push(query_sentence);
    if !rules.is_empty() { manifest_limits.push(rules_sentence.clone()); }
    if origin.is_empty() { manifest_limits.push("No retained record had a parseable origin; the manifest names no primary origin.".into()); }
    let manifest_limits = limitation_set(manifest_limits);
    let artifact = if scenario {
        js_obj(vec![("path", js_str("")), ("sha256", Null)])
    } else {
        let path = source.get("normalized_result").and_then(|item| item.get("artifact")).and_then(|item| item.get("path")).and_then(|item| item.text()).unwrap_or("");
        let sha = source.get("normalized_result").and_then(|item| item.get("artifact")).and_then(|item| item.get("sha256")).cloned().unwrap_or(Null);
        js_obj(vec![("path", js_str(path)), ("sha256", sha)])
    };
    let coverage = js_obj(vec![("status", js_str("complete-within-view")), ("examined", js_num(tool_json.len() as u64)), ("total", js_num(tool_json.len() as u64)), ("next_offset", Null), ("exhausted", Bool(true))]);
    let manifest_view = parse_json(&view_rules_text(rules, true)).unwrap_or(Null);
    let excluded_count = excluded_json.len();
    let (manifest_id, manifest_document, view_digest) = seal_populated_view(source, "environment-manifest", &manifest_view, &manifest_limits, &manifest_unknowns, &artifact, &coverage, &origin, &env_name, &js_arr(tool_json.clone()), &js_arr(record_json), &js_arr(excluded_json), templated as u64, &Null, &js_arr(vec![]), &js_arr(vec![]), &js_arr(vec![]), &js_arr(vec![]), &Null);
    let primary_rows: Vec<&EnvRow> = rows.iter().filter(|row| primary.as_deref() == Some(row.origin.as_str()) || row.origin.is_empty()).collect();
    let timeline_recorded = !primary_rows.is_empty() && primary_rows.iter().all(|row| row.start_second.is_some());
    let mut state_views = Vec::new();
    let mut documents = Vec::new();
    for tool in &tool_json {
        let method = tool.get("method").and_then(|item| item.text()).unwrap_or("");
        if method != "GET" { continue; }
        let tool_name = tool.get("name").and_then(|item| item.text()).unwrap_or("").to_string();
        let ordinals = tool.get("record_ordinals").and_then(|item| item.array()).map(|items| items.iter().filter_map(json_i64).collect::<Vec<_>>()).unwrap_or_default();
        let matched: Vec<&EnvRow> = ordinals.iter().filter_map(|ordinal| rows.iter().find(|row| row.ordinal == *ordinal)).collect();
        if matched.len() == 1 {
            if let Some(text) = &matched[0].body_text {
                if essence_json_like(matched[0].content_type.as_deref()) {
                    if let Ok(value) = parse_json(text) {
                        if matches!(value, Obj(_)) {
                            documents.push(js_obj(vec![("tool", js_str(&tool_name)), ("path", js_str(&matched[0].path)), ("value", value), ("record_ordinal", js_i64(matched[0].ordinal))]));
                            state_views.push(js_obj(vec![("tool", js_str(&tool_name)), ("shape", js_str("document")), ("checked_record_ordinals", js_arr(vec![js_i64(matched[0].ordinal)]))]));
                            continue;
                        }
                    }
                }
            }
        }
        state_views.push(js_obj(vec![("tool", js_str(&tool_name)), ("shape", js_str("recorded")), ("reason", js_str(if matched.is_empty() { "no-init-recording" } else { "body-unusable" }))]));
    }
    let write_clock = if timeline_recorded && rows.iter().all(|row| row.end_second.is_some()) {
        rows.iter().filter_map(|row| row.end_second.map(|second| (second, row.end_fraction.clone()))).max_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))).map(|(second, fraction)| iso_from_epoch(second + if fraction.is_empty() { 0 } else { 1 }))
    } else { None };
    let mut state_limits = parent_limits;
    state_limits.extend(capture_limits);
    state_limits.extend(record_limits);
    state_limits.push(tool_sentence);
    state_limits.push(entity_sentence);
    if !rules.is_empty() { state_limits.push(rules_sentence); }
    if origin.is_empty() { state_limits.push("No retained record had a parseable origin; the manifest names no primary origin.".into()); }
    if !timeline_recorded { state_limits.push("Some records carry no start time, so the state's timeline is record order and overlapping requests are not detected.".into()); }
    if timeline_recorded && rows.iter().any(|row| row.end_ms.is_none()) { state_limits.push("Some records carry no usable request duration; their completion and overlap remain unknown.".into()); }
    if state_views.iter().any(|view| view.get("shape").and_then(|item| item.text()).ok() == Some("recorded")) {
        state_limits.push("Tools whose recordings do not reproduce from the extracted state are listed as recorded views with the reason; they replay their recordings.".into());
    }
    let state_limits = limitation_set(state_limits);
    let state_view = parse_json(&view_rules_text(rules, false)).unwrap_or(Null);
    let timeline = if timeline_recorded { "recorded-start-time" } else { "record-order" };
    let (served, state_id, state_code, state_message, report_coverage) = if response_body {
        let (state_evidence, _, _) = seal_populated_view(source, "environment-state", &state_view, &state_limits, &state_unknowns, &artifact, &coverage, &origin, &env_name, &Null, &Null, &Null, 0, &js_str(timeline), &js_arr(vec![]), &js_arr(vec![]), &js_arr(documents), &js_arr(state_views.clone()), &write_clock.clone().map(|item| js_str(&item)).unwrap_or(Null));
        let mut reasons = BTreeMap::<String, i64>::new();
        let mut recorded = 0i64;
        let mut answered = 0i64;
        for view in &state_views {
            if view.get("shape").and_then(|item| item.text()).ok() == Some("recorded") {
                recorded += 1;
                let reason = view.get("reason").and_then(|item| item.text()).unwrap_or("").to_string();
                *reasons.entry(reason).or_insert(0) += 1;
            } else { answered += 1; }
        }
        let coverage_report = js_obj(vec![
            ("reads", js_obj(vec![("state", js_num(answered as u64)), ("recorded", js_num(recorded as u64)), ("recorded_reasons", Obj(reasons.into_iter().map(|(key, value)| (key, js_i64(value))).collect()))])),
            ("writes", js_obj(vec![("served", js_arr(vec![])), ("withheld", js_arr(vec![]))])),
        ]);
        (true, state_evidence, String::new(), String::new(), coverage_report)
    } else {
        let message = format!("Unsupported target for inspect_analysis_view at {parent_id}: environment-state needs a capture_browser_scenario capture with capture.network.response_body selected.");
        (false, String::new(), "unsupported_target".into(), message, Null)
    };
    let capture_sha = if scenario {
        source.get("parameters").ok().and_then(|item| item.get("scenario_sha256").ok()).and_then(|item| item.text().ok()).unwrap_or("excluded from Evidence").to_string()
    } else {
        source.get("normalized_result").and_then(|item| item.get("artifact")).and_then(|item| item.get("sha256")).and_then(|item| item.text()).unwrap_or("excluded from Evidence").to_string()
    };
    let capture_kind = if scenario { "browser-scenario" } else { "web-network-capture" };
    let package_text = match package_source.get("kind").and_then(|item| item.text()).unwrap_or("registry") {
        "tarball" => "the packed tarball `rea-agents.tgz` copied beside the Dockerfile".to_string(),
        _ => format!("`{}` from the npm registry", crate::mcp_server::package_specifier()),
    };
    let check_tool = tool_json.iter().find(|tool| tool.get("method").and_then(|item| item.text()).ok() == Some("GET") && tool.get("params").and_then(|item| item.array()).map(|items| items.is_empty()).unwrap_or(false));
    let check_name = check_tool.and_then(|tool| tool.get("name").and_then(|item| item.text()).ok());
    let check_status = check_tool.and_then(|tool| tool.get("statuses").ok()).and_then(|item| item.array().ok()).and_then(|items| items.first()).and_then(json_i64);
    let check_ordinal = check_tool.and_then(|tool| tool.get("record_ordinals").ok()).and_then(|item| item.array().ok()).and_then(|items| items.first()).and_then(json_i64);
    let check = match (check_name, check_status, check_ordinal) {
        (Some(tool), Some(status), Some(ordinal)) => format!("calls `{tool}` without arguments and checks the call succeeds with `status` {status}, the status of record {ordinal} its answer carries"),
        _ => "no served GET tool without path parameters answers without arguments, so the verifier checks the tool count only".into(),
    };
    let tool_count = tool_json.len();
    let readme = bundle_readme(name, capture_kind, &capture_sha, &parent_id, &manifest_id, &view_digest, &origin, tool_count, served, &state_id, &state_code, &state_message, &package_text, &check);
    let mut manifest_bytes = manifest_document.into_bytes();
    manifest_bytes.push(b'\n');
    let files = vec![
        EnvironmentFile { path: "README.md".into(), bytes: readme.into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/env.toml"), bytes: format!("environment_name = \"{name}\"\n").into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/Dockerfile"), bytes: bundle_dockerfile(name, package_source).into_bytes() },
        EnvironmentFile { path: format!("artifacts/check_{name}/verify.py"), bytes: bundle_verifier(served, tool_count, check_name, check_status).into_bytes() },
        EnvironmentFile { path: "tasks/smoke.json".into(), bytes: bundle_smoke(name).into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/manifest.json"), bytes: manifest_bytes },
        EnvironmentFile { path: format!("envs/{name}/evidence.json"), bytes: source_bytes.to_vec() },
    ];
    let state = if served {
        js_obj(vec![("served", Bool(true)), ("evidence_id", js_str(&state_id))])
    } else {
        js_obj(vec![("served", Bool(false)), ("reason", js_str("unavailable")), ("code", js_str(&state_code)), ("message", js_str(&state_message))])
    };
    Ok(EnvironmentBundle {
        files,
        capture: js_obj(vec![("evidence_id", js_str(&parent_id)), ("operation", js_str(&operation)), ("records", js_num(rows.len() as u64)), ("input", js_str("evidence"))]),
        manifest_report: js_obj(vec![("evidence_id", js_str(&manifest_id)), ("tools", js_num(tool_count as u64)), ("excluded_groups", js_num(excluded_count as u64)), ("template_rules", js_arr(rules.iter().map(|rule| js_str(rule)).collect())), ("request_templates", js_arr(request_templates))]),
        state, coverage: report_coverage, tool_count,
    })
}

fn response_empty_row(row: &EnvRow) -> bool {
    matches!(row.status, Some(204 | 205)) || row.body_text.as_ref().map(|text| text.is_empty()).unwrap_or(true) && row.content_type.is_some()
}

fn asset_path(template: &str) -> bool {
    let lower = template.to_ascii_lowercase();
    [".js", ".mjs", ".css", ".map", ".html", ".htm", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf"].iter().any(|suffix| lower.ends_with(suffix))
}

fn seal_populated_view(source: &Json, kind: &str, view: &Json, limitations: &[String], unknowns: &Json, artifact: &Json, coverage: &Json, origin: &str, name: &str, tools: &Json, records: &Json, excluded: &Json, templated: u64, timeline: &Json, types: &Json, entities: &Json, documents: &Json, views: &Json, write_clock: &Json) -> (String, String, String) {
    let parent_id = source.get("evidence_id").and_then(|item| item.text()).unwrap_or("");
    let operation = source.get("operation").and_then(|item| item.text()).unwrap_or("");
    let parent_digest = parent_id.strip_prefix("ev_").unwrap_or(parent_id);
    let limitation_json = js_arr(limitations.iter().map(|item| js_str(item)).collect());
    let mut projection = vec![
        ("kind", js_str(kind)), ("view", view.clone()), ("parent_evidence_id", js_str(parent_id)), ("parent_operation", js_str(operation)),
        ("parent_digest", js_str(parent_digest)), ("artifact", artifact.clone()), ("origin", js_str(origin)), ("name", js_str(name)),
        ("coverage", coverage.clone()), ("limitations", limitation_json.clone()), ("unknowns", unknowns.clone()),
    ];
    if kind == "environment-manifest" {
        projection.extend([("tools", tools.clone()), ("records", records.clone()), ("excluded", excluded.clone()), ("templated_groups", js_num(templated))]);
    } else {
        projection.extend([("timeline", timeline.clone()), ("types", types.clone()), ("entities", entities.clone()), ("documents", documents.clone()), ("views", views.clone()), ("writes", js_arr(vec![])), ("write_clock", write_clock.clone())]);
    }
    let digest = canonical_digest(&js_obj(projection));
    let mut sealed = crate::JsonObject::new();
    let put = |sealed: &mut crate::JsonObject, key: &str, value: Json| { sealed.insert(key.to_string(), value); };
    put(&mut sealed, "parent_evidence_id", js_str(parent_id));
    put(&mut sealed, "parent_operation", js_str(operation));
    put(&mut sealed, "parent_digest", js_str(parent_digest));
    put(&mut sealed, "view_digest", js_str(&digest));
    put(&mut sealed, "artifact", artifact.clone());
    put(&mut sealed, "coverage", coverage.clone());
    put(&mut sealed, "limitations", limitation_json.clone());
    put(&mut sealed, "unknowns", unknowns.clone());
    put(&mut sealed, "origin", js_str(origin));
    put(&mut sealed, "name", js_str(name));
    if kind == "environment-manifest" {
        put(&mut sealed, "tools", tools.clone());
        put(&mut sealed, "records", records.clone());
        put(&mut sealed, "excluded", excluded.clone());
        put(&mut sealed, "templated_groups", js_num(templated));
    } else {
        put(&mut sealed, "timeline", timeline.clone());
        put(&mut sealed, "types", types.clone());
        put(&mut sealed, "entities", entities.clone());
        put(&mut sealed, "documents", documents.clone());
        put(&mut sealed, "views", views.clone());
        put(&mut sealed, "writes", js_arr(vec![]));
        put(&mut sealed, "write_clock", write_clock.clone());
    }
    put(&mut sealed, "kind", js_str(kind));
    put(&mut sealed, "view", view.clone());
    let normalized = Obj(sealed);
    let parent_confidence = source.get("confidence").and_then(|item| item.text()).unwrap_or("");
    let confidence = if parent_confidence == "inferred" || kind == "environment-state" || templated > 0 { "inferred" } else { "derived" };
    let authority = source.get("authority").and_then(|item| item.text()).unwrap_or("controlled-replay");
    let environment = source.get("environment").cloned().unwrap_or(Null);
    let parent_identity = source.get("subject").ok().and_then(|item| item.get("identity").ok());
    let file_subject = parent_identity.and_then(|item| item.get("kind").ok()).and_then(|item| item.text().ok()) == Some("file");
    let identity = if file_subject {
        let ident = parent_identity.unwrap();
        js_obj(vec![
            ("kind", js_str("file")),
            ("sha256", ident.get("sha256").cloned().unwrap_or(Null)),
            ("selection", ident.get("selection").cloned().unwrap_or(Null)),
            ("format", ident.get("format").cloned().unwrap_or(js_str("file"))),
            ("architecture", ident.get("architecture").cloned().unwrap_or(Null)),
        ])
    } else {
        js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("derived-from-linked-evidence"))])
    };
    let subject = if file_subject {
        js_obj(vec![
            ("identity", identity.clone()),
            ("name", source.get("subject").and_then(|item| item.get("name")).cloned().unwrap_or(Null)),
            ("local_path", source.get("subject").and_then(|item| item.get("local_path")).cloned().unwrap_or(Null)),
        ])
    } else {
        js_obj(vec![("identity", identity.clone()), ("name", Null), ("local_path", Null)])
    };
    let artifact_path = artifact.get("path").and_then(|item| item.text()).unwrap_or("");
    let locations = if artifact_path.is_empty() { js_arr(vec![]) } else { js_arr(vec![js_obj(vec![("kind", js_str("artifact-path")), ("path", js_str(artifact_path))])]) };
    let provider = js_obj(vec![("id", js_str("rea-analysis-view")), ("name", js_str("REA analysis view projection")), ("version", js_str("1"))]);
    let parameters = js_obj(vec![("parent_evidence_id", js_str(parent_id)), ("view", view.clone())]);
    let links = js_arr(vec![js_str(parent_id)]);
    let semantic = js_obj(vec![
        ("subject", identity.clone()), ("provider", provider.clone()), ("analysis_profile", Null), ("predicate_type", js_str("rea.analysis-view")),
        ("operation", js_str("inspect_analysis_view")), ("parameters", parameters.clone()), ("raw_result", Null), ("normalized_result", normalized.clone()),
        ("confidence", js_str(confidence)), ("authority", js_str(authority)), ("environment", environment.clone()), ("limitations", limitation_json),
        ("relationship_coverage", Null), ("locations", locations.clone()), ("evidence_links", links.clone()),
    ]);
    let evidence_id = format!("ev_{}", canonical_digest(&semantic));
    let environment_text = match &environment {
        Obj(fields) => js_obj(vec![
            ("id", fields.get("id").cloned().unwrap_or(Null)),
            ("platform", fields.get("platform").cloned().unwrap_or(Null)),
            ("architecture", fields.get("architecture").cloned().unwrap_or(Null)),
            ("isolation", fields.get("isolation").cloned().unwrap_or(Null)),
        ]),
        _ => Null,
    };
    let document = js_obj(vec![
        ("evidence_id", js_str(&evidence_id)), ("evidence_format", js_num(2)), ("subject", subject), ("provider", provider),
        ("analysis_profile", Null), ("predicate_type", js_str("rea.analysis-view")), ("operation", js_str("inspect_analysis_view")),
        ("parameters", parameters), ("raw_result", Null), ("normalized_result", normalized), ("confidence", js_str(confidence)),
        ("authority", js_str(authority)), ("environment", environment_text), ("limitations", semantic.get("limitations").cloned().unwrap_or(js_arr(vec![]))),
        ("relationship_coverage", Null), ("locations", locations), ("evidence_links", links),
    ]);
    (evidence_id, document.string(), digest)
}

fn environment_bundle_files(source: &Json, source_bytes: &[u8], name: &str, rules: &[String], package_source: &Json) -> std::result::Result<EnvironmentBundle, String> {
    let operation = source.get("operation").and_then(|item| item.text()).unwrap_or("").to_string();
    let parent_id = source.get("evidence_id").and_then(|item| item.text()).unwrap_or("").to_string();
    let scenario = operation == "capture_browser_scenario";
    let records = if scenario {
        scenario_request_count(source)
    } else {
        source.get("normalized_result").ok().and_then(|item| item.get("records").ok()).and_then(|item| item.array().ok()).map(|items| items.len()).unwrap_or(0)
    };
    let response_body = !scenario || network_selected(source, "response_body");
    if records > 0 {
        return populated_environment_bundle(source, source_bytes, name, rules, package_source, scenario, response_body);
    }
    let request_templates = template_requests(&bundle_requests(source), rules);
    let manifest_limits = if scenario {
        scenario_limitations(source, rules, true, false)
    } else {
        sort_unique(json_text_items(source.get("limitations").unwrap_or(&Null)))
    };
    let manifest_view = view_rules_text(rules, true);
    let (manifest_id, manifest_document) = seal_analysis_view(source, "environment-manifest", &manifest_view, &manifest_limits, &[
        ("unknowns", unknown_list(&[
            ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the manifest states no authorization model."),
            ("response-semantics", "Recorded statuses and bodies are retained only as pointers to parent records; the manifest states no response semantics."),
            ("state-transition", "Recorded exchanges are independent observations; the manifest states no ordering, side effects or state transitions between tools."),
        ]).string()),
        ("tools", js_arr(vec![]).string()),
        ("records", js_arr(vec![]).string()),
        ("excluded", js_arr(vec![]).string()),
        ("templated_groups", js_num(0).string()),
    ]);
    let view_digest = parse_json(&manifest_document).ok().and_then(|item| item.get("normalized_result").ok().and_then(|value| value.get("view_digest").ok()).and_then(|value| value.text().ok()).map(|text| text.to_string())).unwrap_or_default();
    let (served, state_id, state_code, state_message, coverage) = if response_body && records == 0 {
        let mut state_limits = if scenario { scenario_limitations(source, rules, false, true) } else { manifest_limits.clone() };
        state_limits.push("Some records carry no start time, so the state's timeline is record order and overlapping requests are not detected.".into());
        state_limits = sort_unique(state_limits);
        let state_view = view_rules_text(rules, false);
        let (state_evidence, _) = seal_analysis_view(source, "environment-state", &state_view, &state_limits, &[
            ("unknowns", unknown_list(&[
                ("authorization-model", "Authorization headers and cookies are structurally excluded from captures; the state states no authorization model."),
                ("response-semantics", "Views reproduce their recorded responses from the state; they do not establish how the application computes responses, derived values or values copied outside entity objects."),
                ("state-transition", "The state is one snapshot from before the first related recorded write; write effects are modelled only from the calls the capture recorded, and served only where its later reads confirmed them."),
            ]).string()),
            ("timeline", js_str("record-order").string()),
            ("types", js_arr(vec![]).string()),
            ("entities", js_arr(vec![]).string()),
            ("documents", js_arr(vec![]).string()),
            ("views", js_arr(vec![]).string()),
            ("writes", js_arr(vec![]).string()),
            ("write_clock", Null.string()),
        ]);
        let coverage = js_obj(vec![
            ("reads", js_obj(vec![("state", js_num(0)), ("recorded", js_num(0)), ("recorded_reasons", js_obj(vec![]))])),
            ("writes", js_obj(vec![("served", js_arr(vec![])), ("withheld", js_arr(vec![]))])),
        ]);
        (true, state_evidence, String::new(), String::new(), coverage)
    } else if scenario && !response_body {
        let message = format!("Unsupported target for inspect_analysis_view at {parent_id}: environment-state needs a capture_browser_scenario capture with capture.network.response_body selected.");
        (false, String::new(), "unsupported_target".into(), message, Null)
    } else {
        (false, String::new(), "unsupported_target".into(), "environment-state grouping of retained network records is not projected by this export.".into(), Null)
    };
    let capture_sha = source.get("parameters").ok().and_then(|item| item.get("scenario_sha256").ok()).and_then(|item| item.text().ok()).unwrap_or("excluded from Evidence").to_string();
    let capture_kind = if scenario { "browser-scenario" } else { "web-network-capture" };
    let package_text = match package_source.get("kind").and_then(|item| item.text()).unwrap_or("registry") {
        "tarball" => "the packed tarball `rea-agents.tgz` copied beside the Dockerfile".to_string(),
        _ => format!("`{}` from the npm registry", crate::mcp_server::package_specifier()),
    };
    let readme = bundle_readme(name, capture_kind, &capture_sha, &parent_id, &manifest_id, &view_digest, "", 0, served, &state_id, &state_code, &state_message, &package_text, "no served GET tool without path parameters answers without arguments, so the verifier checks the tool count only");
    let mut manifest_bytes = manifest_document.into_bytes();
    manifest_bytes.push(b'\n');
    let files = vec![
        EnvironmentFile { path: "README.md".into(), bytes: readme.into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/env.toml"), bytes: format!("environment_name = \"{name}\"\n").into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/Dockerfile"), bytes: bundle_dockerfile(name, package_source).into_bytes() },
        EnvironmentFile { path: format!("artifacts/check_{name}/verify.py"), bytes: bundle_verifier(served, 0, None, None).into_bytes() },
        EnvironmentFile { path: "tasks/smoke.json".into(), bytes: bundle_smoke(name).into_bytes() },
        EnvironmentFile { path: format!("envs/{name}/manifest.json"), bytes: manifest_bytes },
        EnvironmentFile { path: format!("envs/{name}/evidence.json"), bytes: source_bytes.to_vec() },
    ];
    let state = if served {
        js_obj(vec![("served", Bool(true)), ("evidence_id", js_str(&state_id))])
    } else {
        js_obj(vec![
            ("served", Bool(false)),
            ("reason", js_str("unavailable")),
            ("code", js_str(&state_code)),
            ("message", js_str(&state_message)),
        ])
    };
    Ok(EnvironmentBundle {
        files,
        capture: js_obj(vec![
            ("evidence_id", js_str(&parent_id)),
            ("operation", js_str(&operation)),
            ("records", js_num(records as u64)),
            ("input", js_str("evidence")),
        ]),
        manifest_report: js_obj(vec![
            ("evidence_id", js_str(&manifest_id)),
            ("tools", js_num(0)),
            ("excluded_groups", js_num(0)),
            ("template_rules", js_arr(rules.iter().map(|rule| js_str(rule)).collect())),
            ("request_templates", js_arr(request_templates)),
        ]),
        state,
        coverage,
        tool_count: 0,
    })
}

fn environment_build_report(status: &str, directory: Option<&str>, name: &str, capture: &Json, manifest: &Json, state: &Json, coverage: &Json, tool_count: usize, package_source: &Json, files: &[Json], next: &[String], warnings: &Json) -> Json {
    js_obj(vec![
        ("status", js_str(status)),
        ("directory", directory.map(js_str).unwrap_or(Null)),
        ("name", js_str(name)),
        ("capture", capture.clone()),
        ("manifest", manifest.clone()),
        ("state", state.clone()),
        ("coverage", coverage.clone()),
        ("tool_count", js_num(tool_count as u64)),
        ("package_source", package_source.clone()),
        ("files", js_arr(files.to_vec())),
        ("warnings", warnings.clone()),
        ("next", js_arr(next.iter().map(|item| js_str(item)).collect())),
    ])
}

fn valid_bundle_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else { return false };
    if !first.is_ascii_digit() && !first.is_ascii_lowercase() {
        return false;
    }
    !name.contains("--") && name.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-') && !name.ends_with('-')
}

fn resolve_export_source(value: &Json) -> std::result::Result<Json, String> {
    let map = as_map(value)?;
    let kind = opt_text(map, "kind")?.unwrap_or("inline-evidence");
    let source = match kind {
        "inline-evidence" => {
            crate::evidence_bundle::retain_session_evidence(vec![value.clone()], Vec::new())?;
            value.clone()
        }
        "retained-evidence" => {
            require_keys(map, &["kind", "evidence_id"], &[])?;
            let id = text_field(map, "evidence_id")?;
            recall_evidence(id)?
        }
        "evidence-file" => {
            require_keys(map, &["kind", "path"], &[])?;
            let path = text_field(map, "path")?;
            let bytes = read_limited(path, MAX_CAPTURE_INPUT as u64).map_err(|error| format!("export_environment_bundle: source: {error}"))?;
            let text = String::from_utf8(bytes).map_err(|_| "export_environment_bundle: source: evidence is not UTF-8".to_string())?;
            parse_json(&text).map_err(|error| format!("export_environment_bundle: source: {error}"))?
        }
        other => return Err(format!("export_environment_bundle: unknown source kind {other}")),
    };
    if source.get("log").and_then(|item| item.get("entries")).is_ok() && source.get("evidence_id").is_err() {
        return Err("export_environment_bundle: source: a .json capture must be capture Evidence; a HAR document is inspected only from a .har file".into());
    }
    let operation = source.get("operation").and_then(|item| item.text()).unwrap_or("");
    if operation != "capture_browser_scenario" && operation != "inspect_web_network_capture" {
        return Err("export_environment_bundle: source: evidence is not a browser scenario or network capture".into());
    }
    if operation == "capture_browser_scenario" {
        let network = source.get("normalized_result").ok().and_then(|item| item.get("scenario").ok()).and_then(|item| item.get("network_content").ok());
        let selected = |key: &str| network.and_then(|item| item.get(key).ok()).and_then(|item| match item { Bool(flag) => Some(*flag), _ => None }).unwrap_or(false);
        if !selected("response_body") && !selected("header_values") {
            return Err("export_environment_bundle: source: environment-manifest needs a capture_browser_scenario capture with capture.network.response_body or header_values selected.".into());
        }
    }
    Ok(source)
}

fn bundle_requests(source: &Json) -> Vec<Json> {
    let result = source.get("normalized_result").unwrap_or(source);
    if let Ok(records) = result.get("records").and_then(|item| item.array()) {
        return records.clone();
    }
    if let Ok(steps) = result.get("steps").and_then(|item| item.array()) {
        return steps.iter().filter(|step| step.get("action").and_then(|item| item.text()).ok() == Some("fetch")).cloned().collect();
    }
    Vec::new()
}

fn template_requests(requests: &[Json], rules: &[String]) -> Vec<Json> {
    requests.iter().map(|request| {
        let mut copy = request.clone();
        if let Obj(map) = &mut copy {
            if let Some(Str(url)) = map.get("url").cloned() {
                map.insert("url".into(), js_str(&template_url(&url, rules, requests)));
            }
        }
        copy
    }).collect()
}

fn template_url(url: &str, rules: &[String], requests: &[Json]) -> String {
    let (base, query) = url.split_once('?').map(|(left, right)| (left.to_string(), Some(right.to_string()))).unwrap_or((url.to_string(), None));
    let mut segments: Vec<String> = base.split('/').map(|item| item.to_string()).collect();
    if rules.iter().any(|rule| rule == "opaque-token") {
        for segment in &mut segments {
            if segment.len() >= 16 && segment.chars().all(|ch| ch.is_ascii_hexdigit()) {
                *segment = "{token}".into();
            }
        }
    }
    if rules.iter().any(|rule| rule == "after-uid-literal") {
        let mut index = 0;
        while index + 1 < segments.len() {
            if matches!(segments[index].as_str(), "uid" | "id" | "user") {
                segments[index + 1] = "{id}".into();
            }
            index += 1;
        }
    }
    if rules.iter().any(|rule| rule == "sibling-variance" || rule == "prefix-variance" || rule == "sibling-pair-variance") {
        let others: Vec<Vec<&str>> = requests.iter().filter_map(|item| item.get("url").and_then(|value| value.text()).ok().map(|text| text.split('/').collect())).collect();
        for index in 0..segments.len() {
            let values: BTreeSet<_> = others.iter().filter_map(|parts| parts.get(index).copied()).collect();
            if values.len() > 1 && !segments[index].starts_with('{') {
                segments[index] = "{var}".into();
            }
        }
    }
    let mut out = segments.join("/");
    let redacted = redact_resource_url(url);
    if let Some(index) = redacted.find(['?', '#']) {
        out.push_str(&redacted[index..]);
    }
    let _ = query;
    out
}

fn websocket_key() -> std::result::Result<String, String> {
    Ok(base64_encode(&nonce_bytes(16)?))
}

pub fn websocket_accept(key: &str) -> String {
    let mut data = key.as_bytes().to_vec();
    data.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&data))
}

fn nonce_bytes(count: usize) -> std::result::Result<Vec<u8>, String> {
    let mut bytes = vec![0u8; count];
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
        offset += chunk as usize;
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
        offset += chunk;
    }
    true
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

pub fn sha1(message: &[u8]) -> [u8; 20] {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut data = message.to_vec();
    let bits = (message.len() as u64) * 8;
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bits.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]).rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for index in 0..80 {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(words[index]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    filled: usize,
    bytes: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19],
            block: [0; 64],
            filled: 0,
            bytes: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        self.absorb(data);
    }

    fn absorb(&mut self, mut data: &[u8]) {
        if self.filled > 0 {
            let need = 64 - self.filled;
            if data.len() < need {
                self.block[self.filled..self.filled + data.len()].copy_from_slice(data);
                self.filled += data.len();
                return;
            }
            self.block[self.filled..].copy_from_slice(&data[..need]);
            sha256_compress(&mut self.state, &self.block);
            self.filled = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            sha256_compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        self.block[..data.len()].copy_from_slice(data);
        self.filled = data.len();
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.bytes.wrapping_mul(8);
        self.absorb(&[0x80]);
        while self.filled != 56 {
            self.absorb(&[0]);
        }
        self.absorb(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

struct TrafficKeys {
    key: [u8; 16],
    iv: [u8; 12],
    seq: u64,
}

struct TlsConn {
    tcp: TcpStream,
    raw: Vec<u8>,
    pending: Vec<u8>,
    send: TrafficKeys,
    recv: TrafficKeys,
}

impl Read for TlsConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read_pending(buf)
    }
}

impl TlsConn {
    fn read_pending(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            match self.pull_application() {
                Ok(0) => return Ok(0),
                Ok(_) => {}
                Err(error) => return Err(std::io::Error::new(std::io::ErrorKind::Other, error)),
            }
        }
        let take = buf.len().min(self.pending.len());
        buf[..take].copy_from_slice(&self.pending[..take]);
        self.pending.drain(..take);
        Ok(take)
    }

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let take = buf.len().min(16 * 1024);
        self.seal_application(&buf[..take]).map_err(|error| std::io::Error::new(std::io::ErrorKind::Other, error))?;
        Ok(take)
    }

    fn write_all(&mut self, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let wrote = self.write(buf)?;
            if wrote == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "tls write stalled"));
            }
            buf = &buf[wrote..];
        }
        Ok(())
    }

    fn pull_application(&mut self) -> std::result::Result<usize, String> {
        loop {
            if self.raw.is_empty() {
                let mut buf = [0u8; 4096];
                match self.tcp.read(&mut buf) {
                    Ok(0) => return Ok(0),
                    Ok(read) => self.raw.extend_from_slice(&buf[..read]),
                    Err(error) => return Err(format!("tls read failed: {error}")),
                }
            }
            if self.raw.len() < 5 {
                continue;
            }
            let len = u16::from_be_bytes([self.raw[3], self.raw[4]]) as usize;
            if len > 18 * 1024 {
                return Err("tls record is too large".into());
            }
            if self.raw.len() < 5 + len {
                let mut buf = [0u8; 4096];
                match self.tcp.read(&mut buf) {
                    Ok(0) => return Err("tls peer closed".into()),
                    Ok(read) => {
                        self.raw.extend_from_slice(&buf[..read]);
                        continue;
                    }
                    Err(error) => return Err(format!("tls read failed: {error}")),
                }
            }
            let kind = self.raw[0];
            let header = self.raw[..5].to_vec();
            let payload = self.raw[5..5 + len].to_vec();
            self.raw.drain(..5 + len);
            if kind == 20 {
                continue;
            }
            if kind == 21 {
                return Err("tls alert closed the connection".into());
            }
            if kind != 23 {
                return Err("tls application record was expected".into());
            }
            let plain = open_traffic(&mut self.recv, &header, &payload)?;
            let (inner, body) = split_inner(&plain)?;
            if inner == 21 {
                return Err("tls alert closed the connection".into());
            }
            if inner != 23 {
                return Err("tls application data was not application data".into());
            }
            self.pending.extend_from_slice(body);
            return Ok(body.len());
        }
    }

    fn seal_application(&mut self, plain: &[u8]) -> std::result::Result<(), String> {
        seal_record(&mut self.tcp, &mut self.send, 23, plain)
    }
}

fn tls_client_handshake(mut tcp: TcpStream, server_name: &str) -> std::result::Result<TlsConn, String> {
    let mut raw = Vec::new();
    let scalar = random_array32()?;
    let mut base = [0u8; 32];
    base[0] = 9;
    let share = x25519(&scalar, &base);
    let random = random_array32()?;
    let hello = client_hello(&random, &share, server_name)?;
    write_tls_record(&mut tcp, 22, &hello)?;
    let (kind, payload) = read_tls_record(&mut tcp, &mut raw)?;
    if kind != 22 {
        return Err("tls server hello was not a handshake record".into());
    }
    let (server_hello, rest) = take_handshake(&payload, 2)?;
    if !rest.is_empty() {
        return Err("tls server hello record contained extra data".into());
    }
    let peer = server_share(server_hello)?;
    let shared = x25519(&scalar, &peer);
    if shared == [0u8; 32] {
        return Err("tls shared secret was not accepted".into());
    }
    let mut transcript = hello;
    transcript.extend_from_slice(server_hello);
    let (client_hs, server_hs) = handshake_traffic(&shared, &transcript);
    let mut send = traffic_keys(&client_hs);
    let mut recv = traffic_keys(&server_hs);
    let mut flight = Vec::new();
    loop {
        let (kind, payload) = read_tls_record(&mut tcp, &mut raw)?;
        if kind == 20 {
            continue;
        }
        if kind != 23 {
            return Err("tls handshake flight was not encrypted".into());
        }
        let header = record_header(kind, payload.len());
        let plain = open_traffic(&mut recv, &header, &payload)?;
        let (inner, body) = split_inner(&plain)?;
        if inner != 22 {
            return Err("tls server finished before the handshake flight".into());
        }
        flight.extend_from_slice(body);
        if handshake_finished(&flight)? {
            break;
        }
    }
    let mut cursor = flight.as_slice();
    let mut saw_extensions = false;
    let mut saw_certificate = false;
    let mut saw_verify = false;
    let mut finished = None;
    let mut certificate_message = Vec::new();
    let mut verify_message = Vec::new();
    let mut signed_transcript = Vec::new();
    while !cursor.is_empty() {
        let (message, next) = take_any_handshake(cursor)?;
        cursor = next;
        match message[0] {
            8 => saw_extensions = true,
            11 => {
                saw_certificate = true;
                certificate_message = message.to_vec();
            }
            15 => {
                if !saw_extensions || certificate_message.is_empty() {
                    return Err("tls server handshake was incomplete".into());
                }
                saw_verify = true;
                signed_transcript = transcript.clone();
                verify_message = message.to_vec();
            }
            20 => finished = Some(message.to_vec()),
            _ => return Err("tls server sent an unexpected handshake message".into()),
        }
        if message[0] == 20 {
            if !cursor.is_empty() {
                return Err("tls data followed the server finished".into());
            }
            break;
        }
        transcript.extend_from_slice(message);
    }
    if !(saw_extensions && saw_certificate && saw_verify) {
        return Err("tls server handshake was incomplete".into());
    }
    verify_tls_server_certificates(&certificate_message, &verify_message, &signed_transcript, server_name)?;
    let finished = finished.ok_or("tls server finished was missing")?;
    let expected = finished_verify(&server_hs, &transcript);
    if finished.len() != 36 || finished[4..] != expected {
        return Err("tls server finished did not match".into());
    }
    transcript.extend_from_slice(&finished);
    let client_verify = finished_verify(&client_hs, &transcript);
    let client_finished = handshake_msg(20, &client_verify);
    seal_record(&mut tcp, &mut send, 22, &client_finished)?;
    let (client_ap, server_ap) = application_traffic(&shared, &transcript);
    Ok(TlsConn { tcp, raw, pending: Vec::new(), send: traffic_keys(&client_ap), recv: traffic_keys(&server_ap) })
}

const SHA256_DIGEST_PREFIX: &[u8] = &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

#[derive(Clone)]
struct Civil {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

struct ParsedCert {
    tbs: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    not_before: Civil,
    not_after: Civil,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    signature: Vec<u8>,
    dns_names: Vec<String>,
    ip_addresses: Vec<Vec<u8>>,
    sha256_rsa: bool,
    key_missing: bool,
    ca: bool,
    ca_present: bool,
}

fn verify_tls_server_certificates(certificate_message: &[u8], verify_message: &[u8], transcript: &[u8], server_name: &str) -> std::result::Result<(), String> {
    verify_tls_server_certificates_with(certificate_message, verify_message, transcript, server_name, &collected_trust_anchors(), &current_civil())
}

fn collected_trust_anchors() -> Vec<Vec<u8>> {
    {
        load_system_trust_anchors()
    }
}

fn verify_tls_server_certificates_with(certificate_message: &[u8], verify_message: &[u8], transcript: &[u8], server_name: &str, anchors: &[Vec<u8>], now: &Civil) -> std::result::Result<(), String> {
    let encoded = parse_certificate_message(certificate_message)?;
    let (scheme, signature) = parse_certificate_verify(verify_message)?;
    let mut presented = Vec::new();
    for der in &encoded {
        presented.push(parse_presented_cert(der)?);
    }
    let mut parsed_anchors = Vec::new();
    for der in anchors {
        if parsed_anchors.len() >= 4096 {
            break;
        }
        if let Some(anchor) = parse_trust_anchor(der) {
            parsed_anchors.push(anchor);
        }
    }
    verify_certificate_path(&presented, &parsed_anchors, server_name, now)?;
    verify_certificate_signature(&presented[0], scheme, &signature, transcript)
}

fn parse_certificate_message(message: &[u8]) -> std::result::Result<Vec<Vec<u8>>, String> {
    if message.first() != Some(&11) {
        return Err("server certificate message was not a certificate".into());
    }
    let len = read_u24(message.get(1..).ok_or("server certificate message is truncated")?)?;
    if message.len() != 4 + len {
        return Err("server certificate message is truncated".into());
    }
    let body = &message[4..];
    if body.is_empty() {
        return Err("server certificate message is truncated".into());
    }
    let context_len = body[0] as usize;
    if body.len() < 1 + context_len + 3 {
        return Err("server certificate message is truncated".into());
    }
    let mut index = 1 + context_len;
    let list_len = read_u24(&body[index..])?;
    index += 3;
    if body.len() != index + list_len {
        return Err("server certificate message is truncated".into());
    }
    let end = index + list_len;
    let mut certs = Vec::new();
    while index < end {
        if end - index < 3 {
            return Err("server certificate message is truncated".into());
        }
        let cert_len = read_u24(&body[index..])?;
        index += 3;
        if cert_len == 0 || cert_len > 64 * 1024 || end - index < cert_len + 2 {
            return Err("server certificate message is truncated".into());
        }
        certs.push(body[index..index + cert_len].to_vec());
        index += cert_len;
        let ext_len = u16::from_be_bytes([body[index], body[index + 1]]) as usize;
        index += 2;
        if end - index < ext_len {
            return Err("server certificate message is truncated".into());
        }
        index += ext_len;
    }
    if certs.is_empty() {
        return Err("server certificate was missing".into());
    }
    if certs.len() > 8 {
        return Err("server certificate chain is too long".into());
    }
    Ok(certs)
}

fn parse_certificate_verify(message: &[u8]) -> std::result::Result<(u16, Vec<u8>), String> {
    if message.first() != Some(&15) {
        return Err("server certificate verify message was not a signature".into());
    }
    let len = read_u24(message.get(1..).ok_or("server certificate verify message is truncated")?)?;
    if message.len() != 4 + len || len < 4 {
        return Err("server certificate verify message is truncated".into());
    }
    let body = &message[4..];
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() != 4 + sig_len || sig_len == 0 {
        return Err("server certificate verify message is truncated".into());
    }
    Ok((scheme, body[4..].to_vec()))
}

fn verify_certificate_path(presented: &[ParsedCert], anchors: &[ParsedCert], server_name: &str, now: &Civil) -> std::result::Result<(), String> {
    if presented.is_empty() {
        return Err("server certificate was missing".into());
    }
    let mut index = 0usize;
    loop {
        let current = &presented[index];
        if !current.sha256_rsa {
            return Err("server certificate signature algorithm is not supported".into());
        }
        if current.key_missing {
            return Err("server certificate key algorithm is not supported".into());
        }
        let matched: Vec<&ParsedCert> = anchors.iter().filter(|anchor| anchor.subject == current.issuer).collect();
        if !matched.is_empty() {
            let mut saw_key = false;
            let mut expired = false;
            let mut not_yet = false;
            for anchor in &matched {
                if anchor.key_missing {
                    continue;
                }
                if anchor.ca_present && !anchor.ca {
                    continue;
                }
                match validity_state(&anchor.not_before, &anchor.not_after, now) {
                    Validity::Ok => {}
                    Validity::Expired => {
                        expired = true;
                        continue;
                    }
                    Validity::NotYet => {
                        not_yet = true;
                        continue;
                    }
                }
                saw_key = true;
                if pkcs1_verify(&anchor.modulus, &anchor.exponent, &current.signature, &sha256(&current.tbs)) {
                    check_presented_times(&presented[..=index], now)?;
                    if !hostname_matches(server_name, &presented[0]) {
                        return Err(format!("server certificate hostname does not match {server_name}"));
                    }
                    return Ok(());
                }
            }
            let continued = index + 1 < presented.len() && presented[index + 1].subject == current.issuer;
            if !continued {
                if saw_key {
                    return Err("server certificate chain signature is invalid".into());
                }
                if expired {
                    return Err("server certificate trust anchor has expired".into());
                }
                if not_yet {
                    return Err("server certificate trust anchor is not yet valid".into());
                }
                return Err("server certificate signature algorithm is not supported".into());
            }
        }
        if index + 1 >= presented.len() {
            return Err("server certificate is not signed by a trusted root".into());
        }
        let signer = &presented[index + 1];
        if signer.subject != current.issuer {
            return Err("server certificate chain issuer does not match".into());
        }
        if signer.key_missing {
            return Err("server certificate key algorithm is not supported".into());
        }
        if !signer.ca {
            return Err("server certificate chain signer is not a certificate authority".into());
        }
        if !pkcs1_verify(&signer.modulus, &signer.exponent, &current.signature, &sha256(&current.tbs)) {
            return Err("server certificate chain signature is invalid".into());
        }
        index += 1;
        if index >= presented.len() {
            return Err("server certificate is not signed by a trusted root".into());
        }
    }
}

fn check_presented_times(certs: &[ParsedCert], now: &Civil) -> std::result::Result<(), String> {
    for (index, cert) in certs.iter().enumerate() {
        match validity_state(&cert.not_before, &cert.not_after, now) {
            Validity::Ok => {}
            Validity::Expired => {
                return Err(if index == 0 { "server certificate has expired".into() } else { "server certificate chain certificate has expired".into() });
            }
            Validity::NotYet => {
                return Err(if index == 0 { "server certificate is not yet valid".into() } else { "server certificate chain certificate is not yet valid".into() });
            }
        }
    }
    Ok(())
}

enum Validity {
    Ok,
    Expired,
    NotYet,
}

fn validity_state(not_before: &Civil, not_after: &Civil, now: &Civil) -> Validity {
    if civil_cmp(not_before, not_after) == std::cmp::Ordering::Greater {
        return Validity::Expired;
    }
    if civil_cmp(now, not_before) == std::cmp::Ordering::Less {
        return Validity::NotYet;
    }
    if civil_cmp(now, not_after) == std::cmp::Ordering::Greater {
        return Validity::Expired;
    }
    Validity::Ok
}

fn civil_cmp(left: &Civil, right: &Civil) -> std::cmp::Ordering {
    (left.year, left.month, left.day, left.hour, left.minute, left.second).cmp(&(right.year, right.month, right.day, right.hour, right.minute, right.second))
}

fn hostname_matches(server_name: &str, cert: &ParsedCert) -> bool {
    if let Ok(ip) = server_name.parse::<IpAddr>() {
        let expect = match ip {
            IpAddr::V4(value) => value.octets().to_vec(),
            IpAddr::V6(value) => value.octets().to_vec(),
        };
        return cert.ip_addresses.iter().any(|item| item == &expect);
    }
    let host = server_name.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.bytes().all(|byte| byte.is_ascii() && byte >= 0x20) {
        return false;
    }
    cert.dns_names.iter().any(|name| dns_name_matches(&host, name))
}

fn dns_name_matches(host: &str, pattern: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() || pattern.contains("..") || host.contains("..") {
        return false;
    }
    if pattern == host {
        return true;
    }
    let Some(rest) = pattern.strip_prefix("*.") else { return false };
    if rest.is_empty() || rest.starts_with('.') || rest.contains('*') {
        return false;
    }
    let Some((label, host_rest)) = host.split_once('.') else { return false };
    !label.is_empty() && !label.contains('*') && host_rest == rest
}

fn verify_certificate_signature(leaf: &ParsedCert, scheme: u16, signature: &[u8], transcript: &[u8]) -> std::result::Result<(), String> {
    if leaf.key_missing {
        return Err("server certificate key algorithm is not supported".into());
    }
    let content = server_verify_content(transcript);
    let ok = match scheme {
        0x0401 => pkcs1_verify(&leaf.modulus, &leaf.exponent, signature, &sha256(&content)),
        0x0804 => pss_sha256_verify(&leaf.modulus, &leaf.exponent, signature, &content),
        _ => return Err("server certificate verify scheme is not supported".into()),
    };
    if ok { Ok(()) } else { Err("server certificate verify signature is invalid".into()) }
}

fn server_verify_content(transcript: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(&sha256(transcript));
    content
}

fn parse_presented_cert(der: &[u8]) -> std::result::Result<ParsedCert, String> {
    let cert = parse_cert(der).map_err(|error| format!("server certificate was not recognized: {error}"))?;
    if !cert.sha256_rsa {
        return Err("server certificate signature algorithm is not supported".into());
    }
    if cert.key_missing {
        return Err("server certificate key algorithm is not supported".into());
    }
    Ok(cert)
}

fn parse_trust_anchor(der: &[u8]) -> Option<ParsedCert> {
    let cert = parse_cert(der).ok()?;
    if cert.not_before.year == 0 {
        return None;
    }
    Some(cert)
}

fn parse_cert(der: &[u8]) -> std::result::Result<ParsedCert, String> {
    if der.len() > 256 * 1024 {
        return Err("certificate is too large".into());
    }
    let (tag, body, rest) = der_next(der).ok_or("certificate is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("certificate envelope was not recognized".into());
    }
    let (tbs_tag, _, tbs_tlv, after_tbs) = der_span(body).ok_or("certificate body is truncated")?;
    if tbs_tag != 0x30 {
        return Err("certificate body was not recognized".into());
    }
    let (alg_tag, alg_body, after_alg) = der_next(after_tbs).ok_or("certificate signature algorithm is truncated")?;
    if alg_tag != 0x30 {
        return Err("certificate signature algorithm was not recognized".into());
    }
    let sha256_rsa = algorithm_oid_is(alg_body, OID_SHA256_WITH_RSA);
    let (sig_tag, sig_body, after_sig) = der_next(after_alg).ok_or("certificate signature is truncated")?;
    if sig_tag != 0x03 || !after_sig.is_empty() || sig_body.first() != Some(&0) || sig_body.len() < 2 {
        return Err("certificate signature was not recognized".into());
    }
    let mut fields = parse_tbs(tbs_tlv)?;
    fields.tbs = tbs_tlv.to_vec();
    fields.signature = sig_body[1..].to_vec();
    fields.sha256_rsa = fields.sha256_rsa && sha256_rsa;
    Ok(fields)
}

fn parse_tbs(tbs_tlv: &[u8]) -> std::result::Result<ParsedCert, String> {
    let (tag, body, rest) = der_next(tbs_tlv).ok_or("certificate body is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("certificate body was not recognized".into());
    }
    let mut cursor = body;
    if cursor.first() == Some(&0xa0) {
        let (version_tag, version, next) = der_next(cursor).ok_or("certificate version is truncated")?;
        if version_tag != 0xa0 {
            return Err("certificate version was not recognized".into());
        }
        let (inner_tag, inner, inner_rest) = der_next(version).ok_or("certificate version is truncated")?;
        let version_two = der_integer(&[0x02]);
        let version_body = der_next(&version_two).map(|(_, body, _)| body).unwrap_or(&[]);
        if inner_tag != 0x02 || !inner_rest.is_empty() || inner != version_body {
            return Err("certificate version was not recognized".into());
        }
        cursor = next;
    }
    let (serial_tag, _, next) = der_next(cursor).ok_or("certificate serial is truncated")?;
    if serial_tag != 0x02 {
        return Err("certificate serial was not recognized".into());
    }
    cursor = next;
    let (alg_tag, alg_body, next) = der_next(cursor).ok_or("certificate signature algorithm is truncated")?;
    if alg_tag != 0x30 {
        return Err("certificate signature algorithm was not recognized".into());
    }
    let inner_sha256 = algorithm_oid_is(alg_body, OID_SHA256_WITH_RSA);
    cursor = next;
    let (issuer_tag, _, issuer_tlv, next) = der_span(cursor).ok_or("certificate issuer is truncated")?;
    if issuer_tag != 0x30 {
        return Err("certificate issuer was not recognized".into());
    }
    let issuer = issuer_tlv.to_vec();
    cursor = next;
    let (validity_tag, validity, next) = der_next(cursor).ok_or("certificate validity is truncated")?;
    if validity_tag != 0x30 {
        return Err("certificate validity was not recognized".into());
    }
    let (not_before, not_after) = parse_validity(validity)?;
    cursor = next;
    let (subject_tag, _, subject_tlv, next) = der_span(cursor).ok_or("certificate subject is truncated")?;
    if subject_tag != 0x30 {
        return Err("certificate subject was not recognized".into());
    }
    let subject = subject_tlv.to_vec();
    cursor = next;
    let (spki_tag, spki, next) = der_next(cursor).ok_or("certificate key is truncated")?;
    if spki_tag != 0x30 {
        return Err("certificate key was not recognized".into());
    }
    let (modulus, exponent, key_missing) = match parse_rsa_spki(spki) {
        Ok((modulus, exponent)) => (modulus, exponent, false),
        Err(_) => (Vec::new(), Vec::new(), true),
    };
    cursor = next;
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut ca = false;
    let mut ca_present = false;
    while !cursor.is_empty() {
        let (field_tag, content, _, next) = der_span(cursor).ok_or("certificate extension is truncated")?;
        cursor = next;
        if field_tag != 0xa3 {
            if field_tag & 0xc0 == 0x80 {
                continue;
            }
            return Err("certificate field was not recognized".into());
        }
        parse_extensions(content, &mut dns_names, &mut ip_addresses, &mut ca, &mut ca_present)?;
    }
    Ok(ParsedCert {
        tbs: Vec::new(),
        subject,
        issuer,
        not_before,
        not_after,
        modulus,
        exponent,
        signature: Vec::new(),
        dns_names,
        ip_addresses,
        sha256_rsa: inner_sha256,
        key_missing,
        ca,
        ca_present,
    })
}

fn parse_validity(body: &[u8]) -> std::result::Result<(Civil, Civil), String> {
    let (before_tag, before, next) = der_next(body).ok_or("certificate validity is truncated")?;
    let (after_tag, after, rest) = der_next(next).ok_or("certificate validity is truncated")?;
    if !rest.is_empty() {
        return Err("certificate validity was not recognized".into());
    }
    let not_before = parse_time(before_tag, before).ok_or("certificate validity time was not recognized")?;
    let not_after = parse_time(after_tag, after).ok_or("certificate validity time was not recognized")?;
    Ok((not_before, not_after))
}

fn parse_time(tag: u8, body: &[u8]) -> Option<Civil> {
    let text = std::str::from_utf8(body).ok()?;
    let digits = text.strip_suffix('Z')?;
    let (year, rest) = if tag == 0x17 {
        if digits.len() != 12 {
            return None;
        }
        let yy = digits[..2].parse::<i32>().ok()?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (year, &digits[2..])
    } else if tag == 0x18 {
        if digits.len() != 14 {
            return None;
        }
        (digits[..4].parse::<i32>().ok()?, &digits[4..])
    } else {
        return None;
    };
    if rest.len() != 10 {
        return None;
    }
    let month = rest[..2].parse::<u32>().ok()?;
    let day = rest[2..4].parse::<u32>().ok()?;
    let hour = rest[4..6].parse::<u32>().ok()?;
    let minute = rest[6..8].parse::<u32>().ok()?;
    let second = rest[8..10].parse::<u32>().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(Civil { year, month, day, hour, minute, second })
}

fn parse_extensions(explicit_content: &[u8], dns_names: &mut Vec<String>, ip_addresses: &mut Vec<Vec<u8>>, ca: &mut bool, ca_present: &mut bool) -> std::result::Result<(), String> {
    let (tag, body, rest) = der_next(explicit_content).ok_or("certificate extensions are truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("certificate extensions were not recognized".into());
    }
    let mut cursor = body;
    let mut count = 0usize;
    while !cursor.is_empty() {
        count += 1;
        if count > 64 {
            return Err("certificate extensions were not recognized".into());
        }
        let (ext_tag, ext, next) = der_next(cursor).ok_or("certificate extension is truncated")?;
        cursor = next;
        if ext_tag != 0x30 {
            return Err("certificate extension was not recognized".into());
        }
        let (oid_tag, oid, mut rest) = der_next(ext).ok_or("certificate extension is truncated")?;
        if oid_tag != 0x06 {
            return Err("certificate extension was not recognized".into());
        }
        if rest.first() == Some(&0x01) {
            let (_, _, next) = der_next(rest).ok_or("certificate extension is truncated")?;
            rest = next;
        }
        let (value_tag, value, trailing) = der_next(rest).ok_or("certificate extension is truncated")?;
        if value_tag != 0x04 || !trailing.is_empty() {
            return Err("certificate extension was not recognized".into());
        }
        if oid == OID_SUBJECT_ALT_NAME {
            parse_subject_alt_name(value, dns_names, ip_addresses)?;
        } else if oid == OID_BASIC_CONSTRAINTS {
            let (is_ca, present) = parse_basic_constraints(value)?;
            *ca = is_ca;
            *ca_present = present;
        }
    }
    Ok(())
}

fn parse_subject_alt_name(value: &[u8], dns_names: &mut Vec<String>, ip_addresses: &mut Vec<Vec<u8>>) -> std::result::Result<(), String> {
    let (tag, body, rest) = der_next(value).ok_or("certificate subject alternative name is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("certificate subject alternative name was not recognized".into());
    }
    let mut cursor = body;
    while !cursor.is_empty() {
        let (name_tag, name, next) = der_next(cursor).ok_or("certificate subject alternative name is truncated")?;
        cursor = next;
        if name_tag == 0x82 {
            let text = std::str::from_utf8(name).map_err(|_| "certificate subject alternative name was not recognized".to_string())?;
            dns_names.push(text.to_string());
        } else if name_tag == 0x87 {
            if name.len() != 4 && name.len() != 16 {
                return Err("certificate subject alternative name was not recognized".into());
            }
            ip_addresses.push(name.to_vec());
        }
    }
    Ok(())
}

fn parse_basic_constraints(value: &[u8]) -> std::result::Result<(bool, bool), String> {
    let (tag, body, rest) = der_next(value).ok_or("certificate basic constraints are truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("certificate basic constraints were not recognized".into());
    }
    if body.is_empty() {
        return Ok((false, true));
    }
    let (flag_tag, flag, next) = der_next(body).ok_or("certificate basic constraints are truncated")?;
    if flag_tag != 0x01 {
        return Err("certificate basic constraints were not recognized".into());
    }
    let ca = if flag == [0x00] {
        false
    } else if flag == [0xff] {
        true
    } else {
        return Err("certificate basic constraints were not recognized".into());
    };
    if !next.is_empty() {
        let (len_tag, _, trailing) = der_next(next).ok_or("certificate basic constraints are truncated")?;
        if len_tag != 0x02 || !trailing.is_empty() {
            return Err("certificate basic constraints were not recognized".into());
        }
    }
    Ok((ca, true))
}

fn parse_rsa_spki(body: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
    let (alg_tag, alg, rest) = der_next(body).ok_or("certificate key is truncated")?;
    if alg_tag != 0x30 || !algorithm_oid_is(alg, OID_RSA_ENCRYPTION) {
        return Err("certificate key algorithm was not recognized".into());
    }
    let (bits_tag, bits, rest) = der_next(rest).ok_or("certificate key is truncated")?;
    if bits_tag != 0x03 || !rest.is_empty() || bits.first() != Some(&0) || bits.len() < 2 {
        return Err("certificate key was not recognized".into());
    }
    let (key_tag, key, key_rest) = der_next(&bits[1..]).ok_or("certificate key is truncated")?;
    if key_tag != 0x30 || !key_rest.is_empty() {
        return Err("certificate key was not recognized".into());
    }
    let (mod_tag, modulus, rest) = der_next(key).ok_or("certificate modulus is truncated")?;
    if mod_tag != 0x02 {
        return Err("certificate modulus was not recognized".into());
    }
    let (exp_tag, exponent, rest) = der_next(rest).ok_or("certificate exponent is truncated")?;
    if exp_tag != 0x02 || !rest.is_empty() {
        return Err("certificate exponent was not recognized".into());
    }
    let modulus = unsigned_be(modulus).ok_or("certificate modulus was not recognized")?;
    let exponent = unsigned_be(exponent).ok_or("certificate exponent was not recognized")?;
    if !rsa_exponent_accepted(&modulus, &exponent) {
        return Err("certificate exponent was not recognized".into());
    }
    Ok((modulus, exponent))
}

fn algorithm_oid_is(body: &[u8], expect: &[u8]) -> bool {
    let Some((tag, oid, rest)) = der_next(body) else { return false };
    if tag != 0x06 || oid != expect {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some((null_tag, null_body, trailing)) = der_next(rest) else { return false };
    null_tag == 0x05 && null_body.is_empty() && trailing.is_empty()
}

fn unsigned_be(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return None;
    }
    let mut body = bytes;
    if body.len() > 1 && body[0] == 0 {
        body = &body[1..];
    }
    if body.is_empty() || body.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(body.to_vec())
}

fn rsa_exponent_accepted(modulus: &[u8], exponent: &[u8]) -> bool {
    let modulus = canonical_be(modulus);
    let exponent = canonical_be(exponent);
    if modulus.len() < 62 || modulus.len() > 512 || exponent.is_empty() || exponent.len() > 8 {
        return false;
    }
    if exponent.last().copied().unwrap_or(0) % 2 == 0 {
        return false;
    }
    if exponent.len() == 1 && exponent[0] < 3 {
        return false;
    }
    match exponent.len().cmp(&modulus.len()) {
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Equal => exponent < modulus,
    }
}

fn canonical_be(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn pkcs1_verify(modulus: &[u8], exponent: &[u8], signature: &[u8], hash: &[u8]) -> bool {
    let Some(encoded) = rsa_public(modulus, exponent, signature) else { return false };
    pkcs1_matches(&encoded, SHA256_DIGEST_PREFIX, hash)
}

fn pkcs1_matches(encoded: &[u8], prefix: &[u8], hash: &[u8]) -> bool {
    let tail = prefix.len().saturating_add(hash.len());
    if encoded.len() < tail.saturating_add(11) || encoded.first() != Some(&0x00) || encoded.get(1) != Some(&0x01) {
        return false;
    }
    let separator = encoded.len() - tail - 1;
    if separator < 10 || encoded[separator] != 0x00 {
        return false;
    }
    if encoded[2..separator].iter().any(|byte| *byte != 0xff) {
        return false;
    }
    let digest_info = &encoded[separator + 1..];
    digest_info.len() == tail && &digest_info[..prefix.len()] == prefix && &digest_info[prefix.len()..] == hash
}

fn pkcs1_sign(modulus: &[u8], private: &[u8], hash: &[u8]) -> Vec<u8> {
    let tail = SHA256_DIGEST_PREFIX.len() + hash.len();
    if modulus.len() < tail + 11 || private.is_empty() {
        return Vec::new();
    }
    let mut em = vec![0x00u8, 0x01];
    em.extend(std::iter::repeat(0xffu8).take(modulus.len() - tail - 3));
    em.push(0x00);
    em.extend_from_slice(SHA256_DIGEST_PREFIX);
    em.extend_from_slice(hash);
    Nat::from_be(&em).modexp(&Nat::from_be(private), &Nat::from_be(modulus)).to_be(modulus.len())
}

fn sign_pkcs1_digest(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["modulus", "private_exponent", "hash"], &[])?;
    let modulus = hex_decode(text_field(map, "modulus")?)?;
    let private = hex_decode(text_field(map, "private_exponent")?)?;
    let hash = hex_decode(text_field(map, "hash")?)?;
    if hash.len() != 32 {
        return Err("sign_pkcs1_digest: hash must be 32 bytes".into());
    }
    let signature = pkcs1_sign(&modulus, &private, &hash);
    if signature.is_empty() {
        return Err("sign_pkcs1_digest: modulus or private exponent cannot sign this hash".into());
    }
    Ok(js_obj(vec![
        ("signature", js_str(&hex(&signature))),
        ("bytes", js_num(signature.len() as u64)),
    ]))
}

fn pss_sha256_verify(modulus: &[u8], exponent: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let Some(em) = rsa_public(modulus, exponent, signature) else { return false };
    let hash = sha256(message);
    let hash_len = 32usize;
    let salt_len = 32usize;
    let em_len = em.len();
    if em_len < hash_len + salt_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }
    let db_len = em_len - hash_len - 1;
    let masked_db = &em[..db_len];
    let digest = &em[db_len..em_len - 1];
    let modulus_bits = Nat::from_be(modulus).bit_len();
    let em_bits = modulus_bits.saturating_sub(1);
    if em_bits == 0 || em_len * 8 < em_bits {
        return false;
    }
    let unused = em_len * 8 - em_bits;
    if unused >= 8 || (unused > 0 && masked_db[0] >> (8 - unused) != 0) {
        return false;
    }
    let db_mask = mgf1_sha256(digest, db_len);
    let mut db = vec![0u8; db_len];
    for index in 0..db_len {
        db[index] = masked_db[index] ^ db_mask[index];
    }
    if unused > 0 {
        db[0] &= 0xff >> unused;
    }
    let zero_len = em_len - hash_len - salt_len - 2;
    if db.len() < zero_len + 1 + salt_len || db[..zero_len].iter().any(|byte| *byte != 0) || db[zero_len] != 0x01 {
        return false;
    }
    let salt = &db[db_len - salt_len..];
    let mut prime = vec![0u8; 8];
    prime.extend_from_slice(&hash);
    prime.extend_from_slice(salt);
    sha256(&prime).as_slice() == digest
}

fn mgf1_sha256(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u32;
    while out.len() < len {
        let mut block = seed.to_vec();
        block.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sha256(&block));
        counter = counter.wrapping_add(1);
        if counter == 0 {
            break;
        }
    }
    out.truncate(len);
    out
}

fn rsa_public(modulus: &[u8], exponent: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    if !rsa_exponent_accepted(modulus, exponent) || signature.len() != modulus.len() {
        return None;
    }
    let n = Nat::from_be(modulus);
    let e = Nat::from_be(exponent);
    let s = Nat::from_be(signature);
    if n.is_zero() || e.is_zero() || s.cmp(&n) != std::cmp::Ordering::Less {
        return None;
    }
    Some(s.modexp(&e, &n).to_be(modulus.len()))
}

fn current_civil() -> Civil {
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|duration| duration.as_secs() as i64).unwrap_or(0);
    civil_from_unix(seconds)
}

fn civil_from_unix(seconds: i64) -> Civil {
    let days = seconds.div_euclid(86_400);
    let time_of_day = seconds.rem_euclid(86_400) as u32;
    let hour = time_of_day / 3600;
    let minute = (time_of_day % 3600) / 60;
    let second = time_of_day % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_part + 2) / 5 + 1) as u32;
    let month = (if month_part < 10 { month_part + 3 } else { month_part - 9 }) as u32;
    let year = (if month <= 2 { year + 1 } else { year }) as i32;
    Civil { year, month, day, hour, minute, second }
}

fn load_system_trust_anchors() -> Vec<Vec<u8>> {
    #[cfg(windows)]
    {
        return load_windows_root_store();
    }
    #[cfg(not(windows))]
    {
        let mut out = Vec::new();
        for path in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"] {
            let found = load_trust_file(path, 8 * 1024 * 1024);
            if !found.is_empty() {
                out.extend(found);
                break;
            }
        }
        for path in ["/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"] {
            out.extend(load_trust_directory(path));
        }
        out
    }
}

#[cfg(windows)]
fn load_windows_root_store() -> Vec<Vec<u8>> {
    #[repr(C)]
    struct CertContext {
        encoding: u32,
        encoded: *const u8,
        encoded_len: u32,
        info: *mut std::ffi::c_void,
        store: *mut std::ffi::c_void,
    }
    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenSystemStoreW(provider: *mut std::ffi::c_void, name: *const u16) -> *mut std::ffi::c_void;
        fn CertEnumCertificatesInStore(store: *mut std::ffi::c_void, previous: *const CertContext) -> *const CertContext;
        fn CertCloseStore(store: *mut std::ffi::c_void, flags: u32) -> i32;
    }
    let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
    let store = unsafe { CertOpenSystemStoreW(std::ptr::null_mut(), name.as_ptr()) };
    if store.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut previous = std::ptr::null();
    loop {
        let context = unsafe { CertEnumCertificatesInStore(store, previous) };
        if context.is_null() || out.len() >= 4096 {
            break;
        }
        unsafe {
            let cert = &*context;
            if !cert.encoded.is_null() && cert.encoded_len > 0 && (cert.encoded_len as usize) <= 256 * 1024 {
                out.push(std::slice::from_raw_parts(cert.encoded, cert.encoded_len as usize).to_vec());
            }
        }
        previous = context;
    }
    unsafe { CertCloseStore(store, 0); }
    out
}

#[cfg(not(windows))]
fn load_trust_file(path: &str, limit: u64) -> Vec<Vec<u8>> {
    let Ok(meta) = std::fs::metadata(path) else { return Vec::new() };
    if !meta.is_file() || meta.len() > limit {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(path) else { return Vec::new() };
    decode_trust_material(&bytes)
}

#[cfg(not(windows))]
fn load_trust_directory(path: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(path) else { return out };
    for entry in entries.flatten() {
        if out.len() >= 4096 {
            break;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else { continue };
        out.extend(decode_trust_material(&bytes));
    }
    out
}

#[cfg(not(windows))]
fn decode_trust_material(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.windows(27).any(|window| window == b"-----BEGIN CERTIFICATE-----") {
        return decode_pem_certs(bytes);
    }
    decode_der_certs(bytes)
}

#[cfg(not(windows))]
fn decode_pem_certs(bytes: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for part in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let Some(body) = part.split("-----END CERTIFICATE-----").next() else { continue };
        if let Ok(decoded) = base64_decode(body) {
            if decoded.first() == Some(&0x30) {
                out.push(decoded);
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn decode_der_certs(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !bytes.is_empty() && out.len() < 4096 {
        let Some((tag, _, tlv, next)) = der_span(bytes) else { break };
        if tag != 0x30 || tlv.is_empty() {
            break;
        }
        out.push(tlv.to_vec());
        bytes = next;
    }
    out
}

fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, used) = der_length(input.get(1..)?)?;
    let start = 1 + used;
    let end = start.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[start..end], &input[end..]))
}

fn der_span(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (tag, content, rest) = der_next(input)?;
    let tlv_len = input.len() - rest.len();
    Some((tag, content, &input[..tlv_len], rest))
}

fn der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    if first == 0x80 {
        return None;
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 3 || input.len() < 1 + count {
        return None;
    }
    let mut value = 0usize;
    for byte in &input[1..1 + count] {
        value = value.checked_shl(8)?.checked_add(*byte as usize)?;
    }
    Some((value, 1 + count))
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let mut body = bytes.to_vec();
    while body.len() > 1 && body[0] == 0 && body.get(1).copied().unwrap_or(0) & 0x80 == 0 {
        body.remove(0);
    }
    if body.first().copied().unwrap_or(0) & 0x80 != 0 {
        body.insert(0, 0);
    }
    if body.is_empty() {
        body.push(0);
    }
    der_tlv(0x02, &body)
}

#[derive(Clone)]
struct Nat {
    limb: Vec<u32>,
}

impl Nat {
    fn zero() -> Self { Self { limb: vec![0] } }
    fn from_u32(value: u32) -> Self { Self { limb: vec![value] } }
    fn is_zero(&self) -> bool { self.limb.iter().all(|limb| *limb == 0) }
    fn normalized(mut self) -> Self {
        while self.limb.len() > 1 && self.limb.last() == Some(&0) { self.limb.pop(); }
        if self.limb.is_empty() { self.limb.push(0); }
        self
    }
    fn from_be(bytes: &[u8]) -> Self {
        let mut limb = Vec::new();
        let mut acc = 0u32;
        let mut shift = 0u32;
        for &byte in bytes.iter().rev() {
            acc |= (byte as u32) << shift;
            shift += 8;
            if shift == 32 { limb.push(acc); acc = 0; shift = 0; }
        }
        if shift != 0 { limb.push(acc); }
        if limb.is_empty() { limb.push(0); }
        Self { limb }.normalized()
    }
    fn to_be(&self, width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for (index, limb) in self.limb.iter().enumerate() {
            for byte in 0..4 {
                let at = index * 4 + byte;
                if at < width { out[width - 1 - at] = (*limb >> (8 * byte)) as u8; }
            }
        }
        out
    }
    fn significant(&self) -> usize { self.limb.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0) }
    fn cmp(&self, other: &Nat) -> std::cmp::Ordering {
        let left = self.significant();
        let right = other.significant();
        if left != right { return left.cmp(&right); }
        for index in (0..left).rev() {
            if self.limb[index] != other.limb[index] { return self.limb[index].cmp(&other.limb[index]); }
        }
        std::cmp::Ordering::Equal
    }
    fn bit_len(&self) -> usize {
        let sig = self.significant();
        if sig == 0 { return 0; }
        (sig - 1) * 32 + (32 - self.limb[sig - 1].leading_zeros() as usize)
    }
    fn bit(&self, index: usize) -> bool {
        self.limb.get(index / 32).map(|value| value & (1u32 << (index % 32)) != 0).unwrap_or(false)
    }
    fn add(&self, other: &Nat) -> Nat {
        let count = self.limb.len().max(other.limb.len());
        let mut limb = Vec::with_capacity(count + 1);
        let mut carry = 0u64;
        for index in 0..count {
            let cur = self.limb.get(index).copied().unwrap_or(0) as u64 + other.limb.get(index).copied().unwrap_or(0) as u64 + carry;
            limb.push(cur as u32);
            carry = cur >> 32;
        }
        if carry != 0 { limb.push(carry as u32); }
        Nat { limb }.normalized()
    }
    fn sub(&self, other: &Nat) -> Nat {
        let mut limb = self.limb.clone();
        let mut borrow = 0i64;
        for index in 0..limb.len() {
            let cur = limb[index] as i64 - other.limb.get(index).copied().unwrap_or(0) as i64 - borrow;
            if cur < 0 {
                limb[index] = (cur + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                limb[index] = cur as u32;
                borrow = 0;
            }
        }
        Nat { limb }.normalized()
    }
    fn mul(&self, other: &Nat) -> Nat {
        if self.is_zero() || other.is_zero() { return Nat::zero(); }
        let mut limb = vec![0u32; self.limb.len() + other.limb.len() + 1];
        for i in 0..self.limb.len() {
            let mut carry = 0u64;
            for j in 0..other.limb.len() {
                let cur = limb[i + j] as u64 + (self.limb[i] as u64) * (other.limb[j] as u64) + carry;
                limb[i + j] = cur as u32;
                carry = cur >> 32;
            }
            let mut k = i + other.limb.len();
            while carry != 0 {
                let cur = limb[k] as u64 + carry;
                limb[k] = cur as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        Nat { limb }.normalized()
    }
    fn shl1(&self) -> Nat {
        if self.is_zero() { return Nat::zero(); }
        let mut limb = Vec::with_capacity(self.limb.len() + 1);
        let mut carry = 0u32;
        for value in &self.limb {
            limb.push((value << 1) | carry);
            carry = value >> 31;
        }
        if carry != 0 { limb.push(carry); }
        Nat { limb }.normalized()
    }
    fn modulo(&self, modulus: &Nat) -> Nat {
        if modulus.is_zero() || self.cmp(modulus) == std::cmp::Ordering::Less { return self.clone().normalized(); }
        let mut rem = Nat::zero();
        for index in (0..self.bit_len()).rev() {
            let mut shifted = Vec::with_capacity(rem.limb.len() + 1);
            let mut carry = 0u32;
            for value in &rem.limb {
                shifted.push((value << 1) | carry);
                carry = value >> 31;
            }
            if carry != 0 { shifted.push(carry); }
            rem = Nat { limb: shifted }.normalized();
            if self.bit(index) {
                rem = rem.add(&Nat::from_u32(1));
            }
            if cmp_prefix(&rem.limb, &modulus.limb) != std::cmp::Ordering::Less {
                rem = rem.sub(modulus);
            }
        }
        rem.normalized()
    }
    fn modexp(&self, exp: &Nat, modulus: &Nat) -> Nat {
        if modulus.is_zero() { return Nat::zero(); }
        if exp.is_zero() {
            return if modulus.cmp(&Nat::from_u32(1)) == std::cmp::Ordering::Equal { Nat::zero() } else { Nat::from_u32(1) };
        }
        let mut result = Nat::from_u32(1);
        let base = self.modulo(modulus);
        for index in (0..exp.bit_len()).rev() {
            result = result.mul(&result).modulo(modulus);
            if exp.bit(index) { result = result.mul(&base).modulo(modulus); }
        }
        result
    }
}

fn cmp_prefix(left: &[u32], right: &[u32]) -> std::cmp::Ordering {
    let left_len = left.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0);
    let right_len = right.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0);
    if left_len != right_len { return left_len.cmp(&right_len); }
    for index in (0..left_len).rev() {
        if left[index] != right[index] { return left[index].cmp(&right[index]); }
    }
    std::cmp::Ordering::Equal
}

fn client_hello(random: &[u8; 32], share: &[u8; 32], server_name: &str) -> std::result::Result<Vec<u8>, String> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    let extensions = client_extensions(share, server_name)?;
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    Ok(handshake_msg(1, &body))
}

fn client_extensions(share: &[u8; 32], server_name: &str) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if !server_name.is_empty() && server_name.parse::<IpAddr>().is_err() {
        if server_name.len() > 255 || server_name.as_bytes().iter().any(|byte| !byte.is_ascii() || *byte < 0x20) {
            return Err("page host is not a usable server name".into());
        }
        let mut name = Vec::new();
        name.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        name.extend_from_slice(server_name.as_bytes());
        let mut list = vec![0];
        list.extend(name);
        let mut wrapped = Vec::new();
        wrapped.extend_from_slice(&(list.len() as u16).to_be_bytes());
        wrapped.extend(list);
        out.extend(tls_extension(0, &wrapped));
    }
    out.extend(tls_extension(0x000a, &[0x00, 0x02, 0x00, 0x1d]));
    out.extend(tls_extension(0x000d, &[0x00, 0x04, 0x04, 0x01, 0x08, 0x04]));
    out.extend(tls_extension(0x002b, &[0x02, 0x03, 0x04]));
    let mut share_list = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    share_list.extend_from_slice(share);
    out.extend(tls_extension(0x0033, &share_list));
    Ok(out)
}

fn tls_extension(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn server_share(message: &[u8]) -> std::result::Result<[u8; 32], String> {
    if message.first() != Some(&2) {
        return Err("tls server hello missing".into());
    }
    let len = read_u24(&message[1..])?;
    let body = message.get(4..4 + len).ok_or("tls server hello is truncated")?;
    if body.len() < 35 {
        return Err("tls server hello is truncated".into());
    }
    let sid_len = body[34] as usize;
    let mut index = 35usize.checked_add(sid_len).ok_or("tls server hello is truncated")?;
    if body.len() < index + 5 {
        return Err("tls server hello is truncated".into());
    }
    let cipher = u16::from_be_bytes([body[index], body[index + 1]]);
    if cipher != 0x1301 {
        return Err("tls cipher was not accepted".into());
    }
    index += 3;
    let ext_len = u16::from_be_bytes([body[index], body[index + 1]]) as usize;
    index += 2;
    let end = index.checked_add(ext_len).ok_or("tls server hello extensions are truncated")?;
    if body.len() < end {
        return Err("tls server hello extensions are truncated".into());
    }
    while index + 4 <= end {
        let id = u16::from_be_bytes([body[index], body[index + 1]]);
        let size = u16::from_be_bytes([body[index + 2], body[index + 3]]) as usize;
        let next = index + 4 + size;
        if next > end {
            return Err("tls extension is truncated".into());
        }
        if id == 0x0033 {
            let data = &body[index + 4..next];
            if data.len() != 36 || data[0] != 0x00 || data[1] != 0x1d || u16::from_be_bytes([data[2], data[3]]) != 32 {
                return Err("tls server key share was not accepted".into());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&data[4..36]);
            return Ok(out);
        }
        index = next;
    }
    Err("tls server hello had no key share".into())
}

fn handshake_traffic(shared: &[u8; 32], transcript: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let secret = handshake_secret(shared);
    let hash = sha256(transcript);
    (tls13_expand(&secret, "c hs traffic", &hash, 32), tls13_expand(&secret, "s hs traffic", &hash, 32))
}

fn application_traffic(shared: &[u8; 32], transcript: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let secret = handshake_secret(shared);
    let empty = sha256(b"");
    let derived = tls13_expand(&secret, "derived", &empty, 32);
    let master = hmac_sha256(&derived, &[0u8; 32]);
    let hash = sha256(transcript);
    (tls13_expand(&master, "c ap traffic", &hash, 32), tls13_expand(&master, "s ap traffic", &hash, 32))
}

fn handshake_secret(shared: &[u8; 32]) -> [u8; 32] {
    let early = hmac_sha256(&[0u8; 32], &[0u8; 32]);
    let empty = sha256(b"");
    let derived = tls13_expand(&early, "derived", &empty, 32);
    hmac_sha256(&derived, shared)
}

fn traffic_keys(secret: &[u8]) -> TrafficKeys {
    let key = tls13_expand(secret, "key", b"", 16);
    let iv = tls13_expand(secret, "iv", b"", 12);
    let mut key_arr = [0u8; 16];
    let mut iv_arr = [0u8; 12];
    key_arr.copy_from_slice(&key);
    iv_arr.copy_from_slice(&iv);
    TrafficKeys { key: key_arr, iv: iv_arr, seq: 0 }
}

fn finished_verify(secret: &[u8], transcript: &[u8]) -> [u8; 32] {
    let key = tls13_expand(secret, "finished", b"", 32);
    hmac_sha256(&key, &sha256(transcript))
}

fn tls13_expand(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label.as_bytes());
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, len)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_key = [0u8; 64];
    let mut outer_key = [0u8; 64];
    for index in 0..64 {
        inner_key[index] = key_block[index] ^ 0x36;
        outer_key[index] = key_block[index] ^ 0x5c;
    }
    let mut inner = inner_key.to_vec();
    inner.extend_from_slice(message);
    let mut outer = outer_key.to_vec();
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut previous = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut message = previous.clone();
        message.extend_from_slice(info);
        message.push(counter);
        previous = hmac_sha256(prk, &message).to_vec();
        out.extend_from_slice(&previous);
        if counter == 255 {
            break;
        }
        counter += 1;
    }
    out.truncate(len);
    out
}

fn handshake_msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&u24_bytes(body.len()));
    out.extend_from_slice(body);
    out
}

fn u24_bytes(len: usize) -> [u8; 3] {
    [(len >> 16) as u8, (len >> 8) as u8, len as u8]
}

fn read_u24(bytes: &[u8]) -> std::result::Result<usize, String> {
    if bytes.len() < 3 {
        return Err("tls length is truncated".into());
    }
    Ok(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize))
}

fn take_handshake<'a>(bytes: &'a [u8], kind: u8) -> std::result::Result<(&'a [u8], &'a [u8]), String> {
    let (message, rest) = take_any_handshake(bytes)?;
    if message[0] != kind {
        return Err("tls handshake message was unexpected".into());
    }
    Ok((message, rest))
}

fn take_any_handshake(bytes: &[u8]) -> std::result::Result<(&[u8], &[u8]), String> {
    if bytes.len() < 4 {
        return Err("tls handshake message is truncated".into());
    }
    let len = read_u24(&bytes[1..])?;
    let end = 4usize.checked_add(len).ok_or("tls handshake message is truncated")?;
    if bytes.len() < end {
        return Err("tls handshake message is truncated".into());
    }
    Ok((&bytes[..end], &bytes[end..]))
}

fn handshake_finished(bytes: &[u8]) -> std::result::Result<bool, String> {
    let mut cursor = bytes;
    let mut saw = false;
    while !cursor.is_empty() {
        if cursor.len() < 4 {
            return Ok(false);
        }
        let len = read_u24(&cursor[1..])?;
        let end = 4usize.checked_add(len).ok_or("tls handshake message is truncated")?;
        if cursor.len() < end {
            return Ok(false);
        }
        saw = cursor[0] == 20;
        cursor = &cursor[end..];
    }
    Ok(saw)
}

fn write_tls_record(tcp: &mut TcpStream, kind: u8, payload: &[u8]) -> std::result::Result<(), String> {
    let mut record = record_header(kind, payload.len());
    record.extend_from_slice(payload);
    tcp.write_all(&record).map_err(|error| format!("tls write failed: {error}"))
}

fn record_header(kind: u8, len: usize) -> Vec<u8> {
    vec![kind, 0x03, 0x03, (len >> 8) as u8, len as u8]
}

fn read_tls_record(tcp: &mut TcpStream, raw: &mut Vec<u8>) -> std::result::Result<(u8, Vec<u8>), String> {
    while raw.len() < 5 {
        read_tls_more(tcp, raw)?;
    }
    let len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    if len > 18 * 1024 {
        return Err("tls record is too large".into());
    }
    while raw.len() < 5 + len {
        read_tls_more(tcp, raw)?;
    }
    let kind = raw[0];
    let payload = raw[5..5 + len].to_vec();
    raw.drain(..5 + len);
    Ok((kind, payload))
}

fn read_tls_more(tcp: &mut TcpStream, raw: &mut Vec<u8>) -> std::result::Result<(), String> {
    if raw.len() > MAX_MESSAGE {
        return Err("tls record exceeds 32 MiB".into());
    }
    let mut buf = [0u8; 4096];
    match tcp.read(&mut buf) {
        Ok(0) => Err("tls peer closed".into()),
        Ok(read) => {
            raw.extend_from_slice(&buf[..read]);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => Err("tls read timed out".into()),
        Err(error) => Err(format!("tls read failed: {error}")),
    }
}

fn seal_record(tcp: &mut TcpStream, keys: &mut TrafficKeys, inner_kind: u8, plain: &[u8]) -> std::result::Result<(), String> {
    let mut body = plain.to_vec();
    body.push(inner_kind);
    let nonce = traffic_nonce(keys);
    let length = body.len() + 16;
    let header = record_header(23, length);
    let sealed = aes_gcm_seal(&keys.key, &nonce, &header, &body)?;
    keys.seq = keys.seq.wrapping_add(1);
    let mut record = header;
    record.extend_from_slice(&sealed);
    tcp.write_all(&record).map_err(|error| format!("tls write failed: {error}"))
}

fn open_traffic(keys: &mut TrafficKeys, header: &[u8], payload: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let nonce = traffic_nonce(keys);
    let plain = aes_gcm_open(&keys.key, &nonce, header, payload)?;
    keys.seq = keys.seq.wrapping_add(1);
    Ok(plain)
}

fn traffic_nonce(keys: &TrafficKeys) -> [u8; 12] {
    let mut nonce = keys.iv;
    let seq = keys.seq.to_be_bytes();
    for index in 0..8 {
        nonce[4 + index] ^= seq[index];
    }
    nonce
}

fn split_inner(plain: &[u8]) -> std::result::Result<(u8, &[u8]), String> {
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err("tls inner content type is missing".into());
    }
    Ok((plain[end - 1], &plain[..end - 1]))
}

fn random_array32() -> std::result::Result<[u8; 32], String> {
    let bytes = nonce_bytes(32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn aes_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let tag_mask = aes128_encrypt_block(key, &counter);
    inc32(&mut counter);
    let mut cipher = Vec::with_capacity(plain.len() + 16);
    let mut offset = 0;
    while offset < plain.len() {
        let stream = aes128_encrypt_block(key, &counter);
        inc32(&mut counter);
        let end = (offset + 16).min(plain.len());
        for (index, byte) in plain[offset..end].iter().enumerate() {
            cipher.push(byte ^ stream[index]);
        }
        offset = end;
    }
    let tag = ghash_tag(key, aad, &cipher, &tag_mask)?;
    cipher.extend_from_slice(&tag);
    Ok(cipher)
}

fn aes_gcm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], boxed: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if boxed.len() < 16 {
        return Err("tls record authentication failed".into());
    }
    let (cipher, tag) = boxed.split_at(boxed.len() - 16);
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let tag_mask = aes128_encrypt_block(key, &counter);
    let expected = ghash_tag(key, aad, cipher, &tag_mask)?;
    let mut diff = 0u8;
    for index in 0..16 {
        diff |= expected[index] ^ tag[index];
    }
    if diff != 0 {
        return Err("tls record authentication failed".into());
    }
    inc32(&mut counter);
    let mut plain = Vec::with_capacity(cipher.len());
    let mut offset = 0;
    while offset < cipher.len() {
        let stream = aes128_encrypt_block(key, &counter);
        inc32(&mut counter);
        let end = (offset + 16).min(cipher.len());
        for (index, byte) in cipher[offset..end].iter().enumerate() {
            plain.push(byte ^ stream[index]);
        }
        offset = end;
    }
    Ok(plain)
}

fn ghash_tag(key: &[u8; 16], aad: &[u8], cipher: &[u8], mask: &[u8; 16]) -> std::result::Result<[u8; 16], String> {
    let hash_key = aes128_encrypt_block(key, &[0u8; 16]);
    let mut state = [0u8; 16];
    ghash_update(&mut state, &hash_key, aad);
    ghash_update(&mut state, &hash_key, cipher);
    let mut length = [0u8; 16];
    length[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    length[8..].copy_from_slice(&((cipher.len() as u64) * 8).to_be_bytes());
    for index in 0..16 {
        state[index] ^= length[index];
    }
    state = gf128_mul(&state, &hash_key);
    for index in 0..16 {
        state[index] ^= mask[index];
    }
    Ok(state)
}

fn ghash_update(state: &mut [u8; 16], hash_key: &[u8; 16], data: &[u8]) {
    let mut offset = 0;
    while offset < data.len() {
        let end = (offset + 16).min(data.len());
        for (index, byte) in data[offset..end].iter().enumerate() {
            state[index] ^= byte;
        }
        *state = gf128_mul(state, hash_key);
        offset = end;
    }
}

fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for bit_index in 0..128 {
        if (x[bit_index / 8] >> (7 - (bit_index % 8))) & 1 == 1 {
            for index in 0..16 {
                z[index] ^= v[index];
            }
        }
        let lsb = v[15] & 1;
        let mut next = [0u8; 16];
        for index in (0..16).rev() {
            next[index] = v[index] >> 1;
            if index > 0 && v[index - 1] & 1 == 1 {
                next[index] |= 0x80;
            }
        }
        if lsb == 1 {
            next[0] ^= 0xe1;
        }
        v = next;
    }
    z
}

fn inc32(block: &mut [u8; 16]) {
    let value = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
    block[12..16].copy_from_slice(&value.to_be_bytes());
}

fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let round_keys = aes128_expand(key);
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0..16]);
    for round in 1..10 {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &round_keys[round * 16..round * 16 + 16]);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[160..176]);
    state
}

fn aes128_expand(key: &[u8; 16]) -> [u8; 176] {
    let rcon = [0x00u8, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut words = [0u8; 176];
    words[..16].copy_from_slice(key);
    for index in 4..44 {
        let mut temp = [words[(index - 1) * 4], words[(index - 1) * 4 + 1], words[(index - 1) * 4 + 2], words[(index - 1) * 4 + 3]];
        if index % 4 == 0 {
            let first = temp[0];
            temp[0] = aes_sbox(temp[1]) ^ rcon[index / 4];
            temp[1] = aes_sbox(temp[2]);
            temp[2] = aes_sbox(temp[3]);
            temp[3] = aes_sbox(first);
        }
        for byte in 0..4 {
            words[index * 4 + byte] = words[(index - 4) * 4 + byte] ^ temp[byte];
        }
    }
    words
}

fn add_round_key(state: &mut [u8; 16], key: &[u8]) {
    for index in 0..16 {
        state[index] ^= key[index];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = aes_sbox(*byte);
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let saved = *state;
    for row in 1..4 {
        for column in 0..4 {
            state[row + 4 * column] = saved[row + 4 * ((column + row) % 4)];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let index = 4 * column;
        let a0 = state[index];
        let a1 = state[index + 1];
        let a2 = state[index + 2];
        let a3 = state[index + 3];
        state[index] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        state[index + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        state[index + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        state[index + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

fn xtime(value: u8) -> u8 {
    let high = value & 0x80;
    let mut out = value << 1;
    if high != 0 {
        out ^= 0x1b;
    }
    out
}

fn aes_sbox(value: u8) -> u8 {
    let inverse = gf_inv(value);
    let mut out = inverse;
    out ^= inverse.rotate_left(1);
    out ^= inverse.rotate_left(2);
    out ^= inverse.rotate_left(3);
    out ^= inverse.rotate_left(4);
    out ^ 0x63
}

fn gf_inv(value: u8) -> u8 {
    if value == 0 {
        return 0;
    }
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254u16;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

fn gf_mul(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if right & 1 == 1 {
            product ^= left;
        }
        let high = left & 0x80;
        left <<= 1;
        if high != 0 {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    product
}


fn sha256(message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(message);
    hasher.finish()
}

fn sha256_file(path: &Path) -> std::result::Result<String, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex(&hasher.finish()))
}

fn sha256_compress(state: &mut [u32; 8], chunk: &[u8]) {
    const K: [u32; 64] = [
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
        0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
        0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
        0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
        0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
        0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
    ];
    let mut words = [0u32; 64];
    for index in 0..16 {
        words[index] = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
    }
    for index in 16..64 {
        let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
        let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
        words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let word = ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8) | data[index + 2] as u32;
        out.push(TABLE[((word >> 18) & 63) as usize] as char);
        out.push(TABLE[((word >> 12) & 63) as usize] as char);
        out.push(TABLE[((word >> 6) & 63) as usize] as char);
        out.push(TABLE[(word & 63) as usize] as char);
        index += 3;
    }
    if index < data.len() {
        let remain = data.len() - index;
        let word = if remain == 1 {
            (data[index] as u32) << 16
        } else {
            ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8)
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

fn base64_decode(text: &str) -> std::result::Result<Vec<u8>, String> {
    fn value(byte: u8) -> std::result::Result<u8, String> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".into()),
        }
    }
    let filtered: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if filtered.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::new();
    for chunk in filtered.chunks(4) {
        let padding = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 {
            return Err("invalid base64 padding".into());
        }
        let mut word = 0u32;
        for index in 0..(4 - padding) {
            word = (word << 6) | value(chunk[index])? as u32;
        }
        word <<= 6 * padding as u32;
        out.push((word >> 16) as u8);
        if padding < 2 {
            out.push((word >> 8) as u8);
        }
        if padding == 0 {
            out.push(word as u8);
        }
    }
    Ok(out)
}

fn decode_png(bytes: &[u8]) -> std::result::Result<RgbaImage, String> {
    if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("png signature mismatch".into());
    }
    let mut index = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color = 0u8;
    let mut interlace = 0u8;
    let mut idat = Vec::new();
    let mut palette = Vec::new();
    let mut transparency = Vec::new();
    let mut saw_iend = false;
    while index + 12 <= bytes.len() {
        let length = u32::from_be_bytes(bytes[index..index + 4].try_into().unwrap()) as usize;
        let tag = &bytes[index + 4..index + 8];
        let data_at = index + 8;
        let Some(crc_at) = data_at.checked_add(length) else { return Err("png chunk length is invalid".into()) };
        let Some(next) = crc_at.checked_add(4) else { return Err("png chunk length is invalid".into()) };
        if next > bytes.len() {
            return Err("png chunk ended early".into());
        }
        let expected = crc32(&bytes[index + 4..crc_at]);
        let actual = u32::from_be_bytes(bytes[crc_at..crc_at + 4].try_into().unwrap());
        if expected != actual {
            return Err("png chunk crc mismatch".into());
        }
        let data = &bytes[data_at..crc_at];
        match tag {
            b"IHDR" => {
                if data.len() != 13 {
                    return Err("png header is the wrong size".into());
                }
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                bit_depth = data[8];
                color = data[9];
                if data[10] != 0 || data[11] != 0 {
                    return Err("png compression or filter method is unsupported".into());
                }
                interlace = data[12];
            }
            b"PLTE" => palette = data.to_vec(),
            b"tRNS" => transparency = data.to_vec(),
            b"IDAT" => {
                if idat.len().saturating_add(data.len()) > MAX_INFLATE {
                    return Err("png image data exceeds 64 MiB".into());
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }
        index = next;
    }
    if !saw_iend {
        return Err("png image is missing its end marker".into());
    }
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err("png dimensions are outside the supported range".into());
    }
    if interlace != 0 {
        return Err("interlaced png is not decoded".into());
    }
    if bit_depth != 8 || !matches!(color, 0 | 2 | 3 | 4 | 6) {
        return Err("png color mode is not supported".into());
    }
    let inflated = inflate_zlib(&idat)?;
    let channels = match color {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err("png color mode is not supported".into()),
    };
    let stride = (width as usize).checked_mul(channels).ok_or("png dimensions overflow")?;
    let row_bytes = stride.checked_add(1).ok_or("png dimensions overflow")?;
    let expected = row_bytes.checked_mul(height as usize).ok_or("png dimensions overflow")?;
    let raw_len = stride.checked_mul(height as usize).ok_or("png dimensions overflow")?;
    if expected > MAX_INFLATE || raw_len > MAX_INFLATE {
        return Err("png pixel buffer exceeds 64 MiB".into());
    }
    if inflated.len() < expected {
        return Err("png image data ended early".into());
    }
    let mut raw = vec![0u8; raw_len];
    for row in 0..height as usize {
        let filter = inflated[row * (stride + 1)];
        let source = &inflated[row * (stride + 1) + 1..row * (stride + 1) + 1 + stride];
        let dest_at = row * stride;
        for column in 0..stride {
            let left = if column >= channels { raw[dest_at + column - channels] } else { 0 };
            let up = if row > 0 { raw[(row - 1) * stride + column] } else { 0 };
            let up_left = if row > 0 && column >= channels { raw[(row - 1) * stride + column - channels] } else { 0 };
            let value = match filter {
                0 => source[column],
                1 => source[column].wrapping_add(left),
                2 => source[column].wrapping_add(up),
                3 => source[column].wrapping_add(((left as u16 + up as u16) / 2) as u8),
                4 => source[column].wrapping_add(paeth(left, up, up_left)),
                _ => return Err("png filter is unsupported".into()),
            };
            raw[dest_at + column] = value;
        }
    }
    let pixel_bytes = raw_len.checked_div(channels).and_then(|count| count.checked_mul(4)).ok_or("png dimensions overflow")?;
    let mut pixels = vec![0u8; pixel_bytes];
    for index in 0..width as usize * height as usize {
        let pixel = &raw[index * channels..(index + 1) * channels];
        let (r, g, b, a) = match color {
            0 => {
                let alpha = if transparency.len() >= 2 {
                    let key = u16::from_be_bytes([transparency[0], transparency[1]]);
                    if key == pixel[0] as u16 { 0 } else { 255 }
                } else {
                    255
                };
                (pixel[0], pixel[0], pixel[0], alpha)
            }
            2 => {
                let alpha = if transparency.len() >= 6 {
                    let red = u16::from_be_bytes([transparency[0], transparency[1]]);
                    let green = u16::from_be_bytes([transparency[2], transparency[3]]);
                    let blue = u16::from_be_bytes([transparency[4], transparency[5]]);
                    if red == pixel[0] as u16 && green == pixel[1] as u16 && blue == pixel[2] as u16 { 0 } else { 255 }
                } else {
                    255
                };
                (pixel[0], pixel[1], pixel[2], alpha)
            }
            4 => (pixel[0], pixel[0], pixel[0], pixel[1]),
            6 => (pixel[0], pixel[1], pixel[2], pixel[3]),
            3 => {
                let index = pixel[0] as usize;
                let entry = index * 3;
                if entry + 2 >= palette.len() {
                    return Err("png palette index is outside the palette".into());
                }
                let alpha = transparency.get(index).copied().unwrap_or(255);
                (palette[entry], palette[entry + 1], palette[entry + 2], alpha)
            }
            _ => (0, 0, 0, 0),
        };
        pixels[index * 4..index * 4 + 4].copy_from_slice(&[r, g, b, a]);
    }
    Ok(RgbaImage { width, height, pixels })
}

fn paeth(left: u8, up: u8, up_left: u8) -> u8 {
    let estimate = left as i16 + up as i16 - up_left as i16;
    let left_distance = (estimate - left as i16).abs();
    let up_distance = (estimate - up as i16).abs();
    let diagonal = (estimate - up_left as i16).abs();
    if left_distance <= up_distance && left_distance <= diagonal { left } else if up_distance <= diagonal { up } else { up_left }
}

fn inflate_zlib(bytes: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if bytes.len() < 6 {
        return Err("zlib stream is too short".into());
    }
    let cmf = bytes[0] as u16;
    let flg = bytes[1] as u16;
    if (cmf * 256 + flg) % 31 != 0 || cmf & 0x0F != 8 || flg & 0x20 != 0 {
        return Err("zlib header is not a raw deflate wrapper".into());
    }
    let payload = &bytes[2..bytes.len() - 4];
    let expected = u32::from_be_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    let out = inflate_limited(payload, None)?;
    if adler32(&out) != expected {
        return Err("zlib checksum mismatch".into());
    }
    Ok(out)
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for byte in data {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct BitReader<'a> {
    data: &'a [u8],
    index: usize,
    buf: u32,
    bits: i32,
}

impl<'a> BitReader<'a> {
    fn take(&mut self, count: i32) -> std::result::Result<u32, String> {
        while self.bits < count {
            let byte = *self.data.get(self.index).ok_or("deflate stream ended early")?;
            self.index += 1;
            self.buf |= (byte as u32) << self.bits;
            self.bits += 8;
        }
        let value = self.buf & ((1u32 << count) - 1);
        self.buf >>= count;
        self.bits -= count;
        Ok(value)
    }
}

fn inflate(data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    inflate_limited(data, None)
}

fn inflate_limited(data: &[u8], deadline: Option<Instant>) -> std::result::Result<Vec<u8>, String> {
    inflate_capped(data, deadline, MAX_INFLATE)
}

fn inflate_capped(data: &[u8], deadline: Option<Instant>, limit: usize) -> std::result::Result<Vec<u8>, String> {
    let mut reader = BitReader { data, index: 0, buf: 0, bits: 0 };
    let mut out = Vec::new();
    loop {
        ensure_inflate(deadline)?;
        let last = reader.take(1)?;
        let kind = reader.take(2)?;
        match kind {
            0 => {
                let extra = reader.bits % 8;
                if extra != 0 {
                    reader.buf >>= extra;
                    reader.bits -= extra;
                }
                let len = reader.take(16)? as usize;
                let nlen = reader.take(16)? as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err("deflate stored length mismatch".into());
                }
                for _ in 0..len {
                    push_inflated(&mut out, reader.take(8)? as u8, deadline, limit)?;
                }
            }
            1 => inflate_codes(&mut reader, &fixed_literal(), &fixed_distance(), &mut out, deadline, limit)?,
            2 => {
                let (literal, distance) = dynamic_tables(&mut reader)?;
                inflate_codes(&mut reader, &literal, &distance, &mut out, deadline, limit)?;
            }
            _ => return Err("deflate block type is invalid".into()),
        }
        if last == 1 {
            break;
        }
    }
    Ok(out)
}

fn ensure_inflate(deadline: Option<Instant>) -> std::result::Result<(), String> {
    if let Some(deadline) = deadline {
        if Instant::now() >= deadline {
            return Err("decode: capture_timeout_ms elapsed".into());
        }
    }
    Ok(())
}

fn push_inflated(out: &mut Vec<u8>, byte: u8, deadline: Option<Instant>, limit: usize) -> std::result::Result<(), String> {
    if out.len() >= limit {
        return Err("deflate output exceeds 64 MiB".into());
    }
    if out.len() % 4096 == 0 {
        ensure_inflate(deadline)?;
    }
    out.push(byte);
    Ok(())
}

fn inflate_codes(reader: &mut BitReader, literal: &Huff, distance: &Huff, out: &mut Vec<u8>, deadline: Option<Instant>, limit: usize) -> std::result::Result<(), String> {
    const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEN_EXTRA: [i32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DIST_EXTRA: [i32; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    loop {
        let symbol = decode_symbol(reader, literal)?;
        if symbol < 256 {
            push_inflated(out, symbol as u8, deadline, limit)?;
        } else if symbol == 256 {
            return Ok(());
        } else if symbol <= 285 {
            let index = (symbol - 257) as usize;
            let length = LEN_BASE[index] as usize + reader.take(LEN_EXTRA[index])? as usize;
            let dist_symbol = decode_symbol(reader, distance)? as usize;
            if dist_symbol >= 30 {
                return Err("deflate distance symbol is invalid".into());
            }
            let distance = DIST_BASE[dist_symbol] as usize + reader.take(DIST_EXTRA[dist_symbol])? as usize;
            if distance == 0 || distance > out.len() {
                return Err("deflate distance points outside the output".into());
            }
            for _ in 0..length {
                let byte = out[out.len() - distance];
                push_inflated(out, byte, deadline, limit)?;
            }
        } else {
            return Err("deflate literal symbol is invalid".into());
        }
    }
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

fn decode_symbol(reader: &mut BitReader, table: &Huff) -> std::result::Result<u16, String> {
    let mut code = 0u32;
    let mut first = 0u32;
    let mut index = 0usize;
    for length in 1..=15 {
        code |= reader.take(1)?;
        let count = table.counts[length] as u32;
        if code < first + count {
            let slot = index + (code - first) as usize;
            return table.symbols.get(slot).copied().ok_or_else(|| "deflate huffman symbol was not found".to_string());
        }
        index += count as usize;
        first = (first + count) << 1;
        code <<= 1;
    }
    Err("deflate huffman symbol was not found".into())
}

fn huff_from_lengths(lengths: &[u8]) -> std::result::Result<Huff, String> {
    let mut counts = [0u16; 16];
    for length in lengths {
        if *length > 15 {
            return Err("huffman length is too large".into());
        }
        if *length > 0 {
            counts[*length as usize] += 1;
        }
    }
    let mut offsets = [0usize; 16];
    let mut total = 0usize;
    for length in 1..=15 {
        offsets[length] = total;
        total += counts[length] as usize;
    }
    let mut symbols = vec![0u16; total];
    for (symbol, length) in lengths.iter().enumerate() {
        if *length > 0 {
            let slot = offsets[*length as usize];
            symbols[slot] = symbol as u16;
            offsets[*length as usize] += 1;
        }
    }
    Ok(Huff { counts, symbols })
}

fn fixed_literal() -> Huff {
    let mut lengths = vec![8u8; 288];
    for length in lengths.iter_mut().take(144).skip(0) { *length = 8; }
    for length in lengths.iter_mut().take(256).skip(144) { *length = 9; }
    for length in lengths.iter_mut().take(280).skip(256) { *length = 7; }
    for length in lengths.iter_mut().take(288).skip(280) { *length = 8; }
    huff_from_lengths(&lengths).unwrap()
}

fn fixed_distance() -> Huff {
    huff_from_lengths(&[5u8; 32]).unwrap()
}

fn dynamic_tables(reader: &mut BitReader) -> std::result::Result<(Huff, Huff), String> {
    let literal_count = reader.take(5)? as usize + 257;
    let distance_count = reader.take(5)? as usize + 1;
    let code_count = reader.take(4)? as usize + 4;
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut code_lengths = [0u8; 19];
    for index in 0..code_count {
        code_lengths[ORDER[index]] = reader.take(3)? as u8;
    }
    let code_table = huff_from_lengths(&code_lengths)?;
    let mut lengths = vec![0u8; literal_count + distance_count];
    let mut index = 0;
    while index < lengths.len() {
        let symbol = decode_symbol(reader, &code_table)? as usize;
        match symbol {
            0..=15 => {
                lengths[index] = symbol as u8;
                index += 1;
            }
            16 => {
                if index == 0 {
                    return Err("deflate repeat has no previous length".into());
                }
                let repeat = 3 + reader.take(2)? as usize;
                let value = lengths[index - 1];
                if index + repeat > lengths.len() {
                    return Err("deflate repeat exceeds the code table".into());
                }
                for _ in 0..repeat {
                    lengths[index] = value;
                    index += 1;
                }
            }
            17 => {
                let repeat = 3 + reader.take(3)? as usize;
                if index + repeat > lengths.len() {
                    return Err("deflate repeat exceeds the code table".into());
                }
                index += repeat;
            }
            18 => {
                let repeat = 11 + reader.take(7)? as usize;
                if index + repeat > lengths.len() {
                    return Err("deflate repeat exceeds the code table".into());
                }
                index += repeat;
            }
            _ => return Err("deflate code-length symbol is invalid".into()),
        }
    }
    if index != lengths.len() {
        return Err("deflate code lengths do not fill the table".into());
    }
    Ok((huff_from_lengths(&lengths[..literal_count])?, huff_from_lengths(&lengths[literal_count..])?))
}

pub fn png_rgba(width: u32, height: u32, pixels: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    let stride = width as usize * 4;
    for row in 0..height as usize {
        raw.push(0);
        raw.extend_from_slice(&pixels[row * stride..(row + 1) * stride]);
    }
    let compressed = zlib_store(&raw);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(png_chunk(b"IHDR", &ihdr));
    out.extend(png_chunk(b"IDAT", &compressed));
    out.extend(png_chunk(b"IEND", &[]));
    out
}

fn png_chunk(tag: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_data = tag.to_vec();
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    out
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + 65535).min(data.len());
            let last = end == data.len();
            out.push(if last { 0x01 } else { 0x00 });
            let len = (end - offset) as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(&data[offset..end]);
            offset = end;
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

enum ClientFrame {
    NeedMore,
    Text(String),
    Skip,
}

fn read_client_text(stream: &mut TcpStream, incoming: &mut Vec<u8>) -> std::result::Result<String, String> {
    loop {
        match take_client_frame(incoming)? {
            ClientFrame::Text(text) => return Ok(text),
            ClientFrame::Skip => continue,
            ClientFrame::NeedMore => {}
        }
        if incoming.len() > MAX_MESSAGE + 14 {
            return Err("client frame exceeds 32 MiB".into());
        }
        let mut buf = [0u8; 4096];
        let read = stream.read(&mut buf).map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("closed".into());
        }
        let room = (MAX_MESSAGE + 14).saturating_sub(incoming.len());
        if room == 0 {
            return Err("client frame exceeds 32 MiB".into());
        }
        let take = read.min(room);
        incoming.extend_from_slice(&buf[..take]);
        if take < read {
            return Err("client frame exceeds 32 MiB".into());
        }
    }
}

fn take_client_frame(incoming: &mut Vec<u8>) -> std::result::Result<ClientFrame, String> {
    if incoming.len() < 2 {
        return Ok(ClientFrame::NeedMore);
    }
    if incoming[0] & 0x70 != 0 {
        return Err("client frame has reserved bits set".into());
    }
    if incoming[1] & 0x80 == 0 {
        return Err("client frame was not masked".into());
    }
    let marker = incoming[1] & 0x7F;
    let (length, header) = if marker < 126 {
        (marker as usize, 2usize)
    } else if marker == 126 {
        if incoming.len() < 4 {
            return Ok(ClientFrame::NeedMore);
        }
        let length = u16::from_be_bytes([incoming[2], incoming[3]]) as usize;
        if length < 126 {
            return Err("client frame length is not minimal".into());
        }
        (length, 4usize)
    } else {
        if incoming.len() < 10 {
            return Ok(ClientFrame::NeedMore);
        }
        let mut raw_bytes = [0u8; 8];
        raw_bytes.copy_from_slice(&incoming[2..10]);
        let raw = u64::from_be_bytes(raw_bytes);
        if raw & 0x8000_0000_0000_0000 != 0 {
            return Err("client frame length is invalid".into());
        }
        if raw <= u16::MAX as u64 {
            return Err("client frame length is not minimal".into());
        }
        if raw > MAX_MESSAGE as u64 {
            return Err("client frame exceeds 32 MiB".into());
        }
        (raw as usize, 10usize)
    };
    if length > MAX_MESSAGE {
        return Err("client frame exceeds 32 MiB".into());
    }
    let opcode = incoming[0] & 0x0F;
    let fin = incoming[0] & 0x80 != 0;
    if matches!(opcode, 0x8 | 0x9 | 0xA) && (!fin || length > 125) {
        return Err("client control frame is malformed".into());
    }
    let total = header.checked_add(4).and_then(|value| value.checked_add(length)).ok_or("client frame length is invalid")?;
    if incoming.len() < total {
        return Ok(ClientFrame::NeedMore);
    }
    let mask = incoming[header..header + 4].to_vec();
    let mut payload = incoming[header + 4..total].to_vec();
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    incoming.drain(..total);
    match opcode {
        0x8 => Err("closed".into()),
        0x1 | 0x0 => String::from_utf8(payload).map(ClientFrame::Text).map_err(|_| "utf8".into()),
        0x2 | 0x9 | 0xA => Ok(ClientFrame::Skip),
        _ => Err(format!("client frame opcode {opcode} is not supported")),
    }
}

fn write_server_text(stream: &mut TcpStream, text: &str) -> std::result::Result<(), String> {
    if text.len() > MAX_MESSAGE {
        return Err("server message exceeds 32 MiB".into());
    }
    for piece in split_json_messages(text)? {
        let payload = piece.as_bytes();
        if payload.len() > MAX_MESSAGE {
            return Err("server message exceeds 32 MiB".into());
        }
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        stream.write_all(&frame).map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn split_json_messages(text: &str) -> std::result::Result<Vec<&str>, String> {
    if text.len() > MAX_MESSAGE {
        return Err("server message exceeds 32 MiB".into());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\n' | b'\r' | b'\t') {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        if bytes[index] != b'{' {
            return Err("server message has trailing non-JSON text".into());
        }
        let start = index;
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escape = false;
        let mut closed = false;
        while index < bytes.len() {
            let byte = bytes[index];
            index += 1;
            if in_string {
                if escape {
                    escape = false;
                    continue;
                }
                if byte == b'\\' {
                    escape = true;
                    continue;
                }
                if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'{' => {
                    depth += 1;
                    if depth > 64 {
                        return Err("server message JSON nesting limit exceeded".into());
                    }
                }
                b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err("server message JSON is malformed".into());
                    }
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                }
                _ => {}
            }
        }
        if !closed || depth != 0 || in_string {
            return Err("server message JSON is incomplete".into());
        }
        let piece = &text[start..index];
        parse_json(piece).map_err(|error| format!("server message is not JSON: {error}"))?;
        out.push(piece);
    }
    Ok(out)
}

include!("cdp_web_observe.inc.rs");

