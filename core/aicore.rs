use super::*;
use super::aicore_wire::{identity_valid, row};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const MAX_CALLBACK_UTF16_UNITS: usize = 128 * 1024;
const MAX_HANDLES: usize = 16;
const MAX_QUEUE_PER_HANDLE: usize = 512 * 1024;
const MAX_QUEUE_TOTAL: usize = 2 * 1024 * 1024;
const ERROR_RESERVE: usize = MAX_HANDLES * 64;
// Rust uses the record's conservative token budget only to choose a first projection.
// Android validates every serialized request with the actual AICore tokenizer
// and runtime token limit before calling generateContent.
const MAX_MODEL_INPUT_TOKENS: usize = 4000;
const MAX_PROJECTION_LEVEL: usize = 18;
const MEMORY_SUMMARY_MAX_CHARS: usize = 1800;
const MEMORY_SUMMARY_MAX_MESSAGES: usize = 24;
const MEMORY_SUMMARY_MESSAGE_CHARS: usize = 180;
const VERBATIM_TAIL_MESSAGES: usize = 4;
const CHUNK: i32 = 0;
const COMPLETE: i32 = 1;
const ERROR: i32 = 2;
const STATUS: i32 = 3;
const PROGRESS: i32 = 4;
const FUNCTION: i32 = 5;
const DOWNLOAD_DONE: i32 = 6;
const WARMUP_DONE: i32 = 7;
const THOUGHT: i32 = 8;

/// The bounds of this provider, read from its measured capability record.
fn limits() -> ondevice_capability::Limits {
    ondevice_capability::limits(ondevice_capability::AICORE)
}

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static CALLBACKS: OnceLock<Mutex<Callbacks>> = OnceLock::new();
const QUEUE_LIMIT_ERROR: &str = "AICore callback queue exceeded its bounded memory limit";

pub fn images(message: &Json) -> Result<Vec<Json>> {
    let list = match message.get("attachments") {
        Ok(value) => value.array()?,
        Err(_) => return Ok(Vec::new()),
    };
    if !list.is_empty() && field(message, "role")? != "user" {
        return Err("AICore images may only be attached to user turns".into());
    }
    list.iter().map(attachments::image).collect()
}

pub fn encoded_bytes(messages: &[Json]) -> Result<usize> {
    let mut image_count = 0usize;
    let mut image_bytes = 0usize;
    let mut encoded_bytes = 0usize;
    for message in messages {
        for image in images(message)? {
            image_count = image_count.checked_add(1).ok_or("AICore image count overflow")?;
            if image_count > limits().max_images {
                return Err(format!("AICore accepts at most {} images in one replay", limits().max_images).into());
            }
            let bytes = match image.get("bytes")? {
                Num(value) => value.parse::<usize>().map_err(|_| "Invalid AICore image byte count")?,
                _ => return Err("Invalid AICore image byte count".into()),
            };
            image_bytes = image_bytes.checked_add(bytes).ok_or("AICore image byte count overflow")?;
            if image_bytes > limits().max_image_bytes {
                return Err(format!("AICore images exceed the {} KiB raw image budget; reduce image size or remove images", limits().max_image_bytes / 1024).into());
            }
            encoded_bytes = encoded_bytes.checked_add(field(&image, "data")?.len()).ok_or("AICore encoded image size overflow")?;
        }
    }
    Ok(encoded_bytes)
}

fn compact_excerpt(value: &str, max_chars: usize) -> String {
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let length = normalized.chars().count();
    if length <= max_chars {
        return normalized;
    }
    let keep = max_chars.saturating_sub(3) / 2;
    let prefix = normalized.chars().take(keep).collect::<String>();
    let suffix = normalized.chars().skip(length - keep).collect::<String>();
    format!("{prefix} … {suffix}")
}

pub fn single_turn_messages(messages: &[Json]) -> Result<Vec<Json>> {
    single_turn_messages_level(messages, 0)
}

fn single_turn_messages_level(messages: &[Json], level: usize) -> Result<Vec<Json>> {
    let current_index = messages.iter().rposition(|message| field(message, "role") == Ok("user"))
        .ok_or("AICore requires a current user message")?;
    let systems: Vec<Json> = messages.iter()
        .filter(|message| field(message, "role") == Ok("system"))
        .cloned()
        .collect();
    let conversation: Vec<Json> = messages[..current_index].iter()
        .filter(|message| matches!(field(message, "role"), Ok("user" | "assistant")))
        .map(|message| {
            // AICore replays the canonical conversation as user/model text. Keep
            // completed function-call turns legible even though the Android
            // Prompt API history format is projected to plain chat messages.
            if field(message, "role") == Ok("assistant") && message.get("content").unwrap_or(&Null) == &Null {
                let calls = message.get("tool_calls").and_then(Json::array).map_or(&[][..], |items| items.as_slice());
                let rendered = calls.iter().map(|call| {
                    let function = call.get("function").unwrap_or(&Null);
                    format!("{}({})", field(function, "name").unwrap_or("tool"), field(function, "arguments").unwrap_or("{}"))
                }).collect::<Vec<_>>().join("\n");
                let mut projected = (*message).clone();
                if let Obj(fields) = &mut projected { fields.insert("content".into(), s(&format!("Requested operation(s):\n{rendered}"))); }
                projected
            } else { (*message).clone() }
        })
        .collect();
    let conversation_refs: Vec<&Json> = conversation.iter().collect();
    let current_message = messages[current_index].clone();

    if level > 6 {
        let pressure = level - 6;
        let current_limit = (4096usize >> pressure.min(12)).max(32);
        let mut minimal = Vec::new();
        let system_text=systems.iter().map(|system|field(system,"content").unwrap_or("")).collect::<Vec<_>>().join("\n");
        if !system_text.is_empty() {
            let limit=(1024usize >> pressure.min(10)).max(32);
            minimal.push(obj(vec![("role",s("system")),("content",s(&compact_excerpt(&system_text,limit)))]));
        }
        let summary = rolling_summary(&conversation_refs, (512usize >> pressure.min(9)).max(32), 8, (96usize >> pressure.min(7)).max(16));
        if !summary.is_empty() { minimal.push(obj(vec![("role",s("system")),("content",s(&summary))])); }
        let mut current = current_message.clone();
        if let Obj(fields)=&mut current {
            let content=field(&current_message,"content")?;
            fields.insert("content".into(),s(&compact_excerpt(content,current_limit)));
            if pressure>=8 { fields.remove("attachments"); }
        }
        minimal.push(current);
        return Ok(minimal);
    }
    // First move the oldest verbatim tail entries into the rolling summary;
    // if needed, then halve summary limits until the current request fits.
    let mut tail_count = VERBATIM_TAIL_MESSAGES.saturating_sub(level).min(conversation.len());
    loop {
        let summary_end = conversation.len().saturating_sub(tail_count);
        let mut max_chars = (MEMORY_SUMMARY_MAX_CHARS >> level.min(5)).max(48);
        let mut max_messages = (MEMORY_SUMMARY_MAX_MESSAGES >> level.min(5)).max(2);
        let mut message_chars = (MEMORY_SUMMARY_MESSAGE_CHARS >> level.min(5)).max(24);
        loop {
            let mut result = systems.clone();
            let summary = rolling_summary(&conversation_refs[..summary_end], max_chars, max_messages, message_chars);
            if !summary.is_empty() { result.push(obj(vec![("role", s("system")), ("content", s(&summary))])); }
            let tail = &conversation[summary_end..];
            let mut promoted = Vec::new();
            for message in &conversation[..summary_end] {
                for image in images(message)? {
                    if !tail.iter().any(|retained| images(retained).map(|items| items.iter().any(|candidate| same_image(candidate, &image))).unwrap_or(false))
                        && !images(&current_message)?.iter().any(|candidate| same_image(candidate, &image))
                        && !promoted.iter().any(|candidate| same_image(candidate, &image)) {
                        promoted.push(image);
                    }
                }
            }
            result.extend(tail.iter().map(|message| (*message).clone()));
            let mut current = current_message.clone();
            if !promoted.is_empty() {
                let mut attached = images(&current)?;
                attached.extend(promoted);
                let Obj(fields) = &mut current else { return Err("Invalid AICore current user message".into()); };
                fields.insert("attachments".into(), Arr(attached));
            }
            result.push(current);
            deduplicate_images(&mut result)?;
            compact_historical_images(&mut result, &messages[..current_index], &messages[current_index])?;
            if estimate_messages(&result)? <= limits().context_budget_tokens { return Ok(result); }
            if max_chars > 96 {
                max_chars = (max_chars / 2).max(96);
                max_messages = (max_messages / 2).max(2);
                message_chars = (message_chars / 2).max(48);
            } else { break; }
        }
        if tail_count == 0 { break; }
        tail_count -= 1;
    }
    // If the minimum summary itself cannot fit the safety target, retain one
    // compact memory note when possible. Only the actual model window is a
    // hard stop; the local transcript remains complete in either case.
    let mut minimal = systems;
    if level < 6 {
        let summary = rolling_summary(&conversation_refs, 48 >> level.min(1), 2, 24 >> level.min(1));
        if !summary.is_empty() { minimal.push(obj(vec![("role", s("system")), ("content", s(&summary))])); }
    }
    minimal.push(current_message.clone());
    if estimate_messages(&minimal)? < MAX_MODEL_INPUT_TOKENS { return Ok(minimal); }
    let mut last_resort: Vec<Json> = messages.iter()
        .filter(|message| field(message, "role") == Ok("system"))
        .cloned()
        .collect();
    last_resort.push(current_message);
    Ok(last_resort)
}

/// Add the native web operations to the chat-shaped function catalog consumed
/// by the ML Kit Prompt API. The Rust harness still performs every operation.
pub fn declare_web_tools(body: &mut Json, available: &[String]) -> Result<()> {
    let mut tools = body.get("tools").and_then(Json::array).cloned().unwrap_or_default();
    let mut add = |name: &str, description: &str, permission: &str, argument: &str| {
        if !available.iter().any(|tool| tool == permission) { return; }
        if tools.iter().any(|entry| entry.get("function").and_then(|function| function.get("name")).ok().and_then(|value| value.text().ok()) == Some(name)) { return; }
        let parameters = obj(vec![
            ("type", s("object")),
            ("properties", obj(vec![(argument, obj(vec![("type", s("string")), ("description", s(description))]))])),
            ("required", Arr(vec![s(argument)])),
            ("additionalProperties", Bool(false)),
        ]);
        tools.push(obj(vec![("type", s("function")), ("function", obj(vec![
            ("name", s(name)), ("description", s(description)), ("parameters", parameters),
        ]))]));
    };
    add("web_search", "Search the live web for current information. The harness performs the search and returns source results.", "web_search", "query");
    add("web_fetch", "Fetch and read a specific public web page URL. The harness performs the fetch and returns page content.", "web_read", "url");
    if let Obj(fields) = body { fields.insert("tools".into(), Arr(tools)); Ok(()) }
    else { Err("Invalid AICore request body".into()) }
}

pub fn declare_phone_tools(body: &mut Json, available: &[String]) -> Result<()> {
    let mut tools = Vec::new();
    let mut declare = |name: &str, description: &str, parameters: &[(&str, &str, &str)], required: &[&str]| {
        if !available.iter().any(|tool| tool == name) { return; }
        let properties = obj(parameters.iter().map(|&(key, kind, detail)| {
            (key, obj(vec![("type", s(kind)), ("description", s(detail))]))
        }).collect());
        let function = obj(vec![
            ("name", s(name)), ("description", s(description)),
            ("parameters", obj(vec![
                ("type", s("object")), ("properties", properties),
                ("required", Arr(required.iter().map(|key| s(key)).collect())),
                ("additionalProperties", Bool(false)),
            ])),
        ]);
        tools.push(obj(vec![("type", s("function")), ("function", function)]));
    };
    declare("device_shell_connect", "Connect to the phone. For this phone call with no arguments. App tasks can use on-device control without a network. Remote phones use Wireless debugging. Use the returned session.",
        &[("host", "string", "Address of a different phone supplied by the user"),
          ("port", "integer", "Wireless debugging port of that different phone")], &[]);
    declare("device_phone", "Operate the connected phone. For a search in Chrome use browser_search and query. Use the phone UI for installed apps.",
        &[
            ("session", "string", "Session returned by device_shell_connect"),
            ("action", "string", "Choose email_compose, calendar_draft, browser_search, open_app, apps, info, foreground, recent_app, ui_tree, screen, tap, swipe, press, or type_text"),
            ("title", "string", "Event title for calendar_draft. Inspect the editor before saving."),
            ("local_start", "string", "Event start on the phone in YYYY-MM-DDTHH:MM format"),
            ("query", "string", "Plain search terms for browser_search"),
            ("package", "string", "Android package for open_app, ui_tree, screen, or browser_search. Browser search defaults to Chrome."),
            ("text", "string", "Text for type_text"),
            ("key", "string", "Key for press, such as enter or back"),
            ("x", "integer", "Horizontal position for tap or swipe"),
            ("y", "integer", "Vertical position for tap or swipe"),
            ("to_x", "integer", "Swipe end horizontal position"),
            ("to_y", "integer", "Swipe end vertical position"),
            ("duration_ms", "integer", "Swipe duration in milliseconds"),
        ], &["session", "action"]);
    declare("device_shell_close", "Close the phone debugging connection after the task. Leave the open app and its screen in place.",
        &[("session", "string", "Session returned by device_shell_connect")], &["session"]);
    let Obj(fields) = body else { return Err("Invalid AICore request body".into()); };
    if !tools.is_empty() { fields.insert("tools".into(), Arr(tools)); }
    Ok(())
}

#[cfg(test)]
mod phone_tool_tests {
    use super::*;

    #[test]
    fn phone_functions_expose_the_device_operations_in_the_enabled_catalog() {
        let mut body = obj(vec![]);
        declare_phone_tools(&mut body, &["device_shell_connect".into(), "device_phone".into(), "web_search".into()]).unwrap();
        let functions = body.get("tools").unwrap().array().unwrap();
        assert_eq!(functions.len(), 2);
        let connect = functions[0].get("function").unwrap();
        assert_eq!(field(connect, "name").unwrap(), "device_shell_connect");
        assert!(connect.get("parameters").unwrap().get("required").unwrap().array().unwrap().is_empty());
        let phone = functions[1].get("function").unwrap();
        assert_eq!(field(phone, "name").unwrap(), "device_phone");
        assert!(phone.get("parameters").unwrap().get("properties").unwrap().get("query").is_ok());
    }
}

fn same_image(left: &Json, right: &Json) -> bool {
    field(left, "mime") == field(right, "mime") && field(left, "data") == field(right, "data")
}

fn deduplicate_images(messages: &mut [Json]) -> Result<()> {
    let mut seen: Vec<Json> = Vec::new();
    for message in messages.iter_mut().rev() {
        let Obj(fields) = message else { continue; };
        let Some(Arr(attachments)) = fields.get_mut("attachments") else { continue; };
        let mut unique = Vec::new();
        for image in attachments.drain(..) {
            if !seen.iter().any(|previous| same_image(previous, &image)) {
                seen.push(image.clone());
                unique.push(image);
            }
        }
        *attachments = unique;
    }
    Ok(())
}

fn image_totals(messages: &[Json]) -> Result<(usize, usize)> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for message in messages {
        for image in images(message)? {
            count = count.checked_add(1).ok_or("AICore image count overflow")?;
            let image_bytes = match image.get("bytes")? {
                Num(value) => value.parse::<usize>().map_err(|_| "Invalid AICore image byte count")?,
                _ => return Err("Invalid AICore image byte count".into()),
            };
            bytes = bytes.checked_add(image_bytes).ok_or("AICore image byte count overflow")?;
        }
    }
    Ok((count, bytes))
}

fn compact_historical_images(projected: &mut [Json], history: &[Json], current: &Json) -> Result<()> {
    let current_images = images(current)?;
    let mut candidates = Vec::new();
    for message in history {
        for image in images(message)? {
            if !current_images.iter().any(|current| same_image(current, &image))
                && !candidates.iter().any(|seen| same_image(seen, &image)) {
                candidates.push(image);
            }
        }
    }
    for candidate in candidates {
        let (count, bytes) = image_totals(projected)?;
        if count <= limits().max_images && bytes <= limits().max_image_bytes { break; }
        for message in projected.iter_mut() {
            let Obj(fields) = message else { continue; };
            let Some(Arr(attachments)) = fields.get_mut("attachments") else { continue; };
            attachments.retain(|image| !same_image(image, &candidate));
        }
    }
    Ok(())
}

fn rolling_summary(history: &[&Json], max_chars: usize, max_messages: usize, message_chars: usize) -> String {
    let mut excerpts = Vec::new();
    let mut used = 0usize;
    for message in history.iter().rev().take(max_messages) {
        let role = field(message, "role").unwrap_or("");
        let label = if role == "assistant" { "Assistant" } else if role == "user" { "User" } else { continue };
        let excerpt = compact_excerpt(field(message, "content").unwrap_or(""), message_chars);
        let entry = format!("{label}: {excerpt}");
        let added = entry.chars().count() + usize::from(!excerpts.is_empty());
        if used.saturating_add(added) > max_chars { break; }
        used += added;
        excerpts.push(entry);
    }
    excerpts.reverse();
    if excerpts.is_empty() { return String::new(); }
    let omitted = history.len().saturating_sub(excerpts.len());
    let mut summary = String::from("Rolling summary of saved on-device conversation:");
    if omitted > 0 { summary.push_str(" Earlier details are retained in RLLM's local conversation store."); }
    for entry in excerpts { summary.push('\n'); summary.push_str(&entry); }
    summary
}

fn estimate_text(value: &str) -> usize {
    let ascii = value.chars().filter(|c| c.is_ascii()).count();
    let non_ascii = value.chars().filter(|c| !c.is_ascii()).count();
    (ascii + 3) / 4 + non_ascii
}

fn estimate_messages(messages: &[Json]) -> Result<usize> {
    let mut estimate = messages.len().saturating_mul(4);
    for message in messages {
        estimate = estimate.checked_add(estimate_text(field(message, "content")?)).ok_or("AICore context estimate overflow")?;
        estimate = estimate.checked_add(images(message)?.len().saturating_mul(256)).ok_or("AICore context estimate overflow")?;
    }
    Ok(estimate)
}

struct Callback {
    kind: i32,
    text: String,
}

#[derive(Default)]
struct Entry {
    queue: VecDeque<Callback>,
    bytes: usize,
    done: bool,
    retry_body: Option<Json>,
    retry_level: usize,
    started: Option<Instant>,
}

#[derive(Default)]
struct Callbacks {
    entries: HashMap<i64, Entry>,
    bytes: usize,
}

fn callbacks() -> &'static Mutex<Callbacks> {
    CALLBACKS.get_or_init(|| Mutex::new(Callbacks::default()))
}

pub fn allocate_handle() -> Result<i64> { allocate() }
pub fn release_handle(handle: i64) { release(handle) }
pub fn project(body: &mut Json, minimum_level: usize) -> Result<()> { preflight(body, minimum_level) }

fn allocate() -> Result<i64> {
    let handle = NEXT_HANDLE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
        (next > 0 && next <= i64::MAX as u64).then(|| next + 1)
    }).map_err(|_| "AICore callback handle space is exhausted")?;
    let mut state = callbacks().lock().map_err(|_| "AICore callback registry is unavailable")?;
    if state.entries.len() >= MAX_HANDLES {
        return Err("Too many active AICore requests; finish or cancel the current operation first".into());
    }
    state.entries.insert(handle as i64, Entry { started: Some(Instant::now()), ..Entry::default() });
    Ok(handle as i64)
}

fn release(handle: i64) {
    if let Ok(mut state) = callbacks().lock() {
        if let Some(entry) = state.entries.remove(&handle) {
            state.bytes = state.bytes.saturating_sub(entry.bytes);
        }
    }
}

fn event_name(kind: i32) -> Option<&'static str> {
    match kind {
        CHUNK => Some("chunk"),
        COMPLETE => Some("complete"),
        ERROR => Some("error"),
        STATUS => Some("status"),
        PROGRESS => Some("progress"),
        FUNCTION => Some("function"),
        DOWNLOAD_DONE => Some("download_done"),
        WARMUP_DONE => Some("warmup_done"),
        THOUGHT => Some("thought"),
        _ => None,
    }
}

fn exact_count(text: &str) -> Option<usize> {
    let suffix = text.trim().strip_prefix("AICORE_EXACT_COUNT:")?.trim_start();
    let digits: String = suffix.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    if digits.is_empty() { None } else { digits.parse().ok() }
}

fn terminal(kind: i32) -> bool {
    match kind {
        COMPLETE | ERROR | STATUS | DOWNLOAD_DONE | WARMUP_DONE => true,
        CHUNK | PROGRESS | FUNCTION | THOUGHT => false,
        _ => false,
    }
}

pub fn callback_error(handle: i64, message: &str) {
    on_token(handle, message.to_string(), ERROR);
}

pub fn on_token(handle: i64, text: String, kind: i32) {
    let mut state = match callbacks().lock() {
        Ok(state) => state,
        Err(_) => return,
    };
    let Some(entry) = state.entries.get(&handle) else { return };
    if entry.done || event_name(kind).is_none() { return; }
    let size = text.len();
    let over_limit = size > MAX_QUEUE_PER_HANDLE
        || entry.bytes.saturating_add(size) > MAX_QUEUE_PER_HANDLE
        || state.bytes.saturating_add(size) > MAX_QUEUE_TOTAL - ERROR_RESERVE;
    if over_limit {
        let old_bytes = {
            let entry = state.entries.get_mut(&handle).expect("validated AICore callback handle");
            let old_bytes = entry.bytes;
            entry.queue.clear();
            entry.bytes = QUEUE_LIMIT_ERROR.len();
            entry.queue.push_back(Callback { kind: ERROR, text: QUEUE_LIMIT_ERROR.to_string() });
            entry.done = true;
            old_bytes
        };
        state.bytes = state.bytes.saturating_sub(old_bytes).saturating_add(QUEUE_LIMIT_ERROR.len());
        return;
    }
    state.bytes = state.bytes.saturating_add(size);
    let entry = state.entries.get_mut(&handle).expect("validated AICore callback handle");
    entry.bytes = entry.bytes.saturating_add(size);
    entry.queue.push_back(Callback { kind, text });
    if terminal(kind) { entry.done = true; }
}

// Generation controls are built as JSON numbers (generation.rs / generation_controls.rs)
// and read by AiCore.java with optInt/getDouble/getInt, so accept the numeric
// form here; a string form remains accepted for persisted legacy profiles.
fn generation_number<'a>(value: &'a Json, label: &str) -> Result<&'a str> {
    match value {
        Num(n) => Ok(n),
        Str(n) => Ok(n),
        _ => Err(format!("Invalid {label}")),
    }
}

fn apply_projection(body: &mut Json, projected: &[Json]) -> Result<()> {
    let Obj(fields) = body else { return Err("Invalid AICore request body".into()); };
    let mut roles = Vec::new();
    let mut texts = Vec::new();
    let mut image_rows = Vec::new();
    let mut call_rows = Vec::new();
    let mut system = Vec::new();
    for message in projected {
        let role = field(message, "role")?;
        let content = field(message, "content")?;
        if role == "system" { system.push(content.to_string()); continue; }
        roles.push(s(role));
        texts.push(s(content));
        image_rows.push(Arr(images(message)?));
        call_rows.push(row(message)?.unwrap_or(Null));
    }
    fields.insert("roles".into(), Arr(roles));
    fields.insert("texts".into(), Arr(texts));
    fields.insert("images".into(), Arr(image_rows));
    fields.insert("calls".into(), Arr(call_rows));
    fields.insert("system_instruction".into(), s(&system.join("\n\n")));
    Ok(())
}

fn preflight(body: &mut Json, minimum_level: usize) -> Result<()> {
    let tool_tokens = body.get("tools").map(|tools| (tools.string().chars().count() + 3) / 4).unwrap_or(0);
    if let Ok(source) = body.get("source_messages").and_then(Json::array) {
        let source = source.to_vec();
        let mut selected = None;
        let mut selected_level = minimum_level.min(6);
        for level in minimum_level.min(MAX_PROJECTION_LEVEL)..=MAX_PROJECTION_LEVEL {
            let projected = if level == 0 { single_turn_messages(&source)? } else { single_turn_messages_level(&source, level)? };
            let estimate = estimate_messages(&projected)?;
            selected = Some(projected.clone());
            selected_level = level;
            if estimate.saturating_add(tool_tokens) <= limits().context_budget_tokens || level==MAX_PROJECTION_LEVEL {
                break;
            }
        }
        if let Some(projected) = selected {
            apply_projection(body, &projected)?;
        }
        if let Obj(fields) = body { fields.insert("projection_level".into(), Num(selected_level.to_string())); }
    } else if let Obj(fields) = body {
        fields.insert("projection_level".into(), Num("6".into()));
    }
    let roles = body.get("roles")?.array()?;
    let texts = body.get("texts")?.array()?;
    let generation = body.get("generation").unwrap_or(&Null).clone();
    let has_images = body.get("images").is_ok();
    let empty_images = Vec::new();
    let images = if has_images { body.get("images")?.array()? } else { &empty_images };
    if roles.is_empty() || roles.len() != texts.len() || roles.len() > 2000 {
        return Err("AICore requires the complete ordered conversation with 1–2000 user/model turns".into());
    }
    if !matches!(generation.get("enable_thinking"), Ok(Bool(true)|Bool(false))) {
        return Err("AICore thinking must be set to a boolean".into());
    }
    if has_images && images.len() != roles.len() {
        return Err("AICore image rows must align with every conversation turn".into());
    }
    let has_calls = body.get("calls").is_ok();
    let empty_calls = Vec::new();
    let calls = if has_calls { body.get("calls")?.array()? } else { &empty_calls };
    if has_calls && calls.len() != roles.len() {
        return Err("AICore function rows must align with every conversation turn".into());
    }
    let mut estimate = roles.len().checked_mul(4).ok_or("AICore context estimate overflow")?;
    let mut image_bytes = 0usize;
    let mut image_count = 0usize;
    for (index, (role, content)) in roles.iter().zip(texts).enumerate() {
        let role = role.text()?;
        if !["user", "assistant"].contains(&role) {
            return Err("AICore conversation roles must be user or assistant".into());
        }
        let empty: &[Json] = &[];
        let turn_images = if has_images { images[index].array()? } else { empty };
        if !turn_images.is_empty() && role != "user" {
            return Err("AICore images may only be attached to user turns".into());
        }
        for image in turn_images {
            let image = attachments::image(image)?;
            let bytes = match image.get("bytes")? {
                Num(value) => value.parse::<usize>().map_err(|_| "Invalid AICore image byte count")?,
                _ => return Err("Invalid AICore image byte count".into()),
            };
            image_count = image_count.checked_add(1).ok_or("AICore image count overflow")?;
            if image_count > limits().max_images {
                return Err(format!("AICore accepts at most {} images in one replay", limits().max_images).into());
            }
            image_bytes = image_bytes.checked_add(bytes).ok_or("AICore image byte count overflow")?;
            if image_bytes > limits().max_image_bytes {
                return Err(format!("AICore images exceed the {} KiB raw image budget; reduce image size or remove images", limits().max_image_bytes / 1024).into());
            }
        }
        let content = content.text()?;
        if content.len() > 1024 * 1024 {
            return Err("AICore message exceeds 1 MiB; no conversation turns were removed".into());
        }
        let ascii = content.chars().filter(|c| c.is_ascii()).count();
        let non_ascii = content.chars().filter(|c| !c.is_ascii()).count();
        estimate = estimate.checked_add((ascii + 3) / 4).and_then(|n| n.checked_add(non_ascii))
            .ok_or("AICore context estimate overflow")?;
        estimate = estimate.checked_add(turn_images.len().saturating_mul(256))
            .ok_or("AICore context estimate overflow")?;
        if has_calls {
            let value = &calls[index];
            if !matches!(value, Null) {
                let kind = field(value, "kind")?;
                let expected = match kind {
                    "call" => "assistant",
                    "result" => "user",
                    _ => return Err("AICore function rows must declare the kind call or result".into()),
                };
                if role != expected {
                    return Err(format!("AICore function {kind} rows ride on {expected} turns"));
                }
                let id = field(value, "id")?;
                let name = field(value, "name")?;
                if !identity_valid(id, name) {
                    return Err("AICore function rows require a provider call identity and a function name".into());
                }
                let payload = value.get(if kind == "call" { "arguments" } else { "response" })?;
                if !matches!(payload, Obj(_)) {
                    return Err("AICore function-call arguments and results must be objects".into());
                }
                let serialized = value.string();
                estimate = estimate.checked_add((serialized.chars().count() + 3) / 4)
                    .ok_or("AICore context estimate overflow")?;
            }
        }
    }
    let system = body.get("system_instruction")?.text()?;
    let ascii = system.chars().filter(|c| c.is_ascii()).count();
    let non_ascii = system.chars().filter(|c| !c.is_ascii()).count();
    estimate = estimate.checked_add((ascii + 3) / 4).and_then(|n| n.checked_add(non_ascii))
        .ok_or("AICore context estimate overflow")?;
    let mut projected_bytes = system.len();
    for (index, content) in texts.iter().enumerate() {
        projected_bytes = projected_bytes.checked_add(content.text()?.len()).ok_or("AICore context size overflow")?;
        if let Some(row) = images.get(index) {
            for image in row.array()? {
                projected_bytes = projected_bytes.checked_add(field(image, "data")?.len()).ok_or("AICore context size overflow")?;
            }
        }
    }
    if let Ok(limit) = body.get("context_bytes_limit") {
        let limit = generation_number(limit, "AICore context byte budget")?.parse::<usize>().map_err(|_| "Invalid AICore context byte budget")?;
        if projected_bytes > limit && body.get("source_messages").is_err() {
            return Err(format!("Projected AICore request has {projected_bytes} UTF-8 text plus encoded image bytes, above this connection's {limit}-byte context budget."));
        }
    }
    if let Obj(fields) = body { fields.insert("projected_context_bytes".into(), Num(projected_bytes.to_string())); }
    let drop_tools = estimate.saturating_add(tool_tokens) > limits().context_budget_tokens && tool_tokens > 0;
    if let Ok(output) = generation.get("max_output_tokens") {
        let output = generation_number(output, "AICore output-token limit")?.parse::<usize>().map_err(|_| "Invalid AICore output-token limit")?;
        if !(1..=4096).contains(&output) {
            return Err("AICore output-token limit must be 1–4096".into());
        }
    }
    if let Ok(temperature) = generation.get("temperature") {
        let temperature = generation_number(temperature, "AICore temperature")?.parse::<f32>().map_err(|_| "Invalid AICore temperature")?;
        if !temperature.is_finite() || !(0.0..=1.0).contains(&temperature) {
            return Err("AICore temperature must be between 0 and 1".into());
        }
    }
    if let Ok(top_k) = generation.get("top_k") {
        let top_k = generation_number(top_k, "AICore top K")?.parse::<usize>().map_err(|_| "Invalid AICore top K")?;
        if !(1..=64).contains(&top_k) {
            return Err("AICore top K must be between 1 and 64".into());
        }
    }
    if drop_tools {
        if let Obj(fields) = body { fields.remove("tools"); fields.insert("tools_omitted".into(), Bool(true)); }
    }
    let mut wire_body = body.clone();
    if let Obj(fields) = &mut wire_body { fields.remove("source_messages"); fields.remove("tools_omitted"); fields.remove("context_bytes_limit"); fields.remove("projected_context_bytes"); fields.remove("projection_level"); }
    let request_ceiling = limits().max_request_bytes;
    if wire_body.string().len() > request_ceiling {
        return Err(format!("AICore replay request exceeds {} KiB; no conversation turns were removed.", request_ceiling / 1024));
    }
    Ok(())
}

fn effect(handle: i64, purpose: &str, operation: &str) -> Json {
    obj(vec![
        ("kind", s("aicore")),
        ("purpose", s(purpose)),
        ("operation", s(operation)),
        ("handle", Num(handle.to_string())),
    ])
}

pub fn status_effect(purpose: &str) -> Result<Json> {
    let handle = allocate()?;
    let started = unsafe { bridge_aicore_check_status(handle) };
    if started != 0 {
        release(handle);
        return Err("AICore status check could not be scheduled".into());
    }
    Ok(effect(handle, purpose, "check_status"))
}

pub fn control_effect(operation: &str) -> Result<Json> {
    let handle = allocate()?;
    let started = unsafe {
        match operation {
            "check_status" => bridge_aicore_check_status(handle),
            "download" => bridge_aicore_download(handle),
            "warmup" => bridge_aicore_warmup(handle),
            _ => {
                release(handle);
                return Err("Unsupported AICore operation".into());
            }
        }
    };
    if started != 0 {
        release(handle);
        return Err(format!("AICore {operation} could not be scheduled"));
    }
    Ok(effect(handle, "status", operation))
}

pub fn start_effect(body: Json) -> Result<Json> {
    let mut body = body;
    preflight(&mut body, 0)?;
    let handle = allocate()?;
    let mut wire_body = body.clone();
    if let Obj(fields) = &mut wire_body { fields.remove("source_messages"); fields.remove("tools_omitted"); fields.remove("context_bytes_limit"); fields.remove("projected_context_bytes"); fields.remove("projection_level"); }
    let request = wire_body.string();
    if let Ok(mut state) = callbacks().lock() {
        if let Some(entry) = state.entries.get_mut(&handle) {
            entry.retry_level = body.get("projection_level").and_then(Json::text).ok().and_then(|value| value.parse().ok()).unwrap_or(0);
            entry.retry_body = Some(body.clone());
        }
    }
    let started = unsafe { bridge_aicore_start(handle, request.as_ptr(), request.len()) };
    if started != 0 {
        release(handle);
        return Err("AICore generation could not be scheduled".into());
    }
    let mut result = effect(handle, "model", "generate");
    if body.get("tools_omitted").is_ok() {
        if let Obj(fields) = &mut result { fields.insert("tools_omitted".into(), Bool(true)); }
    }
    if let Ok(value) = body.get("projected_context_bytes") {
        if let Obj(fields) = &mut result { fields.insert("projected_context_bytes".into(), value.clone()); }
    }
    Ok(result)
}

pub fn operation(v: &Json) -> Result<Json> {
    let action = field(v, "op")?;
    let handle = super::aicore_callback_handle(v.get("handle").unwrap_or(&Null))?;
    match action {
        "aicore_poll" => {
            let mut state = callbacks().lock().map_err(|_| "AICore callback registry is unavailable")?;
            let Some(entry) = state.entries.get_mut(&handle) else {
                return Err("AICore callback handle is stale".into());
            };
            let Some(callback) = entry.queue.pop_front() else {
                return Ok(obj(vec![("event", s("pending"))]));
            };
            entry.bytes = entry.bytes.saturating_sub(callback.text.len());
            let elapsed = if terminal(callback.kind) { entry.started.map(|started| started.elapsed().as_millis() as u64).unwrap_or(0) } else { 0 };
            state.bytes = state.bytes.saturating_sub(callback.text.len());
            if callback.kind == ERROR && exact_count(&callback.text).is_some() {
                let count = exact_count(&callback.text).unwrap_or(4000);
                let retry = state.entries.get_mut(&handle).and_then(|entry| {
                    let mut body = entry.retry_body.clone()?;
                    let level;
                    let mut tools_omitted_now = false;
                    if entry.retry_level < MAX_PROJECTION_LEVEL {
                        entry.retry_level += 1;
                        level = entry.retry_level;
                    } else if body.get("tools").map(|tools| tools.string().chars().any(|ch| !ch.is_whitespace() && ch != '[' && ch != ']')).unwrap_or(false) {
                        if let Obj(fields) = &mut body {
                            fields.remove("tools");
                            fields.insert("tools_omitted".into(), Bool(true));
                        }
                        entry.retry_level = 7;
                        level = 6;
                        tools_omitted_now = true;
                    } else {
                        return None;
                    }
                    Some((body, level, tools_omitted_now))
                });
                if let Some((mut body, level, tools_omitted_now)) = retry {
                    drop(state);
                    if preflight(&mut body, level).is_ok() {
                        let mut wire_body = body.clone();
                        if let Obj(fields) = &mut wire_body { fields.remove("source_messages"); fields.remove("tools_omitted"); fields.remove("context_bytes_limit"); fields.remove("projected_context_bytes"); fields.remove("projection_level"); }
                        let request = wire_body.string();
                        if let Ok(mut state) = callbacks().lock() {
                            if let Some(entry) = state.entries.get_mut(&handle) {
                                entry.queue.clear(); entry.bytes = 0; entry.done = false;
                                entry.retry_level = body.get("projection_level").and_then(Json::text).ok().and_then(|value| value.parse().ok()).unwrap_or(level);
                                entry.retry_body = Some(body);
                            }
                        }
                        if unsafe { bridge_aicore_start(handle, request.as_ptr(), request.len()) } == 0 {
                            return Ok(obj(vec![("event", s("pending")), ("tools_omitted", Bool(tools_omitted_now))]));
                        }
                        release(handle);
                        return Ok(obj(vec![("event", s("error")), ("text", s("AICore exact-count retry could not be scheduled."))]));
                    }
                    release(handle);
                    return Ok(obj(vec![("event", s("error")), ("text", s("AICore could not schedule the compacted request."))]));
                }
                drop(state);
                release(handle);
                return Ok(obj(vec![("event", s("error")), ("text", s(&format!("AICore input remains {count} exact tokens after maximum compaction; system instructions plus the current user turn must fit under 4,000 tokens.")))]));
            }
            let mut fields = vec![("event", s(event_name(callback.kind).unwrap_or("error"))), ("text", s(&callback.text))];
            if terminal(callback.kind) {
                fields.push(("elapsed_ms", Num(elapsed.to_string())));
            }
            let result = obj(fields);
            if terminal(callback.kind) {
                state.entries.remove(&handle);
            }
            Ok(result)
        }
        "aicore_close" => {
            release(handle);
            Ok(Null)
        }
        "aicore_cancel" => {
            unsafe { bridge_aicore_cancel(handle); }
            release(handle);
            Ok(Null)
        }
        _ => Err("Unknown AICore operation".into()),
    }
}

unsafe extern "C" {
    fn bridge_aicore_start(handle: i64, request: *const u8, length: usize) -> i32;
    fn bridge_aicore_check_status(handle: i64) -> i32;
    fn bridge_aicore_download(handle: i64) -> i32;
    fn bridge_aicore_warmup(handle: i64) -> i32;
    fn bridge_aicore_cancel(handle: i64);
}

#[cfg(test)]
#[test]
fn thinking_keeps_multiturn_aicore_history() {
    let roles = Arr(vec![s("user"), s("assistant"), s("user")]);
    let texts = Arr(vec![s("Earlier question"), s("Earlier answer"), s("Follow-up")]);
    for enabled in [false, true] {
        let mut body = obj(vec![
            ("roles", roles.clone()),
            ("texts", texts.clone()),
            ("system_instruction", s("Keep context.")),
            ("generation", obj(vec![("enable_thinking", Bool(enabled))])),
        ]);
        project(&mut body, 0).unwrap();
        assert_eq!(body.get("roles"), Ok(&roles));
        assert_eq!(body.get("texts"), Ok(&texts));
        assert_eq!(body.get("generation").unwrap().get("enable_thinking"), Ok(&Bool(enabled)));
    }
}
