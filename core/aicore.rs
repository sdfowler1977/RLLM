use super::*;
// The replay encoding and its ceilings are target-independent; only the JNI
// device transport below the effect functions needs the Android build.
#[cfg(target_os = "android")]
use std::collections::{HashMap, VecDeque};
#[cfg(target_os = "android")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "android")]
use std::sync::{Mutex, OnceLock};

pub const MAX_CALLBACK_UTF16_UNITS: usize = 128 * 1024;
#[cfg(target_os = "android")]
const MAX_HANDLES: usize = 16;
const MAX_REQUEST_BYTES: usize = 256 * 1024;
// Raw image bytes use a 128 KiB budget. Base64 is about 171 KiB, leaving room
// for text and tools under the existing 256 KiB serialized request ceiling.
const MAX_IMAGE_BYTES: usize = 128 * 1024;
const MAX_IMAGES: usize = 10;
#[cfg(target_os = "android")]
const MAX_QUEUE_PER_HANDLE: usize = 512 * 1024;
#[cfg(target_os = "android")]
const MAX_QUEUE_TOTAL: usize = 2 * 1024 * 1024;
#[cfg(target_os = "android")]
const ERROR_RESERVE: usize = MAX_HANDLES * 64;
const MAX_CONTEXT_ESTIMATE: usize = 3000;
#[cfg(target_os = "android")]
const CHUNK: i32 = 0;
#[cfg(target_os = "android")]
const COMPLETE: i32 = 1;
#[cfg(target_os = "android")]
const ERROR: i32 = 2;
#[cfg(target_os = "android")]
const STATUS: i32 = 3;
#[cfg(target_os = "android")]
const PROGRESS: i32 = 4;
#[cfg(target_os = "android")]
const FUNCTION: i32 = 5;
#[cfg(target_os = "android")]
const DOWNLOAD_DONE: i32 = 6;
#[cfg(target_os = "android")]
const WARMUP_DONE: i32 = 7;
#[cfg(target_os = "android")]
const THOUGHT: i32 = 8;

#[cfg(target_os = "android")]
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "android")]
static CALLBACKS: OnceLock<Mutex<Callbacks>> = OnceLock::new();
#[cfg(target_os = "android")]
const QUEUE_LIMIT_ERROR: &str = "AICore callback queue exceeded its bounded memory limit";

pub fn images(message: &Json) -> Result<Vec<Json>> {
    let list = match message.get("attachments") {
        Ok(value) => value.array()?,
        Err(_) => return Ok(Vec::new()),
    };
    if list.len() > MAX_IMAGES {
        return Err("AICore accepts at most ten images in one replay".into());
    }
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
            if image_count > MAX_IMAGES {
                return Err("AICore accepts at most ten images in one replay".into());
            }
            let bytes = match image.get("bytes")? {
                Num(value) => value.parse::<usize>().map_err(|_| "Invalid AICore image byte count")?,
                _ => return Err("Invalid AICore image byte count".into()),
            };
            image_bytes = image_bytes.checked_add(bytes).ok_or("AICore image byte count overflow")?;
            if image_bytes > MAX_IMAGE_BYTES {
                return Err("AICore images exceed the 128 KiB raw image budget; reduce image size or remove images".into());
            }
            encoded_bytes = encoded_bytes.checked_add(field(&image, "data")?.len()).ok_or("AICore encoded image size overflow")?;
        }
    }
    Ok(encoded_bytes)
}

// Structured function rows ride beside the text replay: an assistant turn may
// carry the provider function call it made, and a user turn may carry the
// typed result returned for one of those calls. The text rows stay the
// truthful replay for older AICore builds that reject function-response parts.

fn identity_valid(id: &str, name: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
        && !name.is_empty() && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The structured row of one conversation turn, or None when the turn is pure
/// text. Call rows ride on assistant turns; result rows ride on user turns.
pub(super) fn row(message: &Json) -> Result<Option<Json>> {
    let call = message.get("call").ok();
    let result = message.get("result").ok();
    match (call, result) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err("AICore structured turns carry either a function call or a function result".into()),
        (Some(call), None) => {
            if field(message, "role")? != "assistant" {
                return Err("AICore function calls ride on assistant turns".into());
            }
            let id = field(call, "id")?;
            let name = field(call, "name")?;
            if !identity_valid(id, name) {
                return Err("AICore function rows require a provider call identity and a function name".into());
            }
            let Obj(arguments) = call.get("arguments")? else {
                return Err("AICore function-call arguments must be an object".into());
            };
            Ok(Some(obj(vec![
                ("kind", s("call")), ("id", s(id)), ("name", s(name)), ("arguments", Obj(arguments.clone())),
            ])))
        }
        (None, Some(result)) => {
            if field(message, "role")? != "user" {
                return Err("AICore function results ride on user turns".into());
            }
            let id = field(result, "id")?;
            let name = field(result, "name")?;
            if !identity_valid(id, name) {
                return Err("AICore function rows require a provider call identity and a function name".into());
            }
            let Obj(response) = result.get("response")? else {
                return Err("AICore function results must carry an object response".into());
            };
            Ok(Some(obj(vec![
                ("kind", s("result")), ("id", s(id)), ("name", s(name)), ("response", Obj(response.clone())),
            ])))
        }
    }
}

/// The message-level call row derived from a bound provider wire call in chat
/// tool_calls shape. An unusable wire identity falls back to the ordinary text
/// replay instead of failing the turn.
pub(super) fn wire_call(wire: &Json) -> Option<Json> {
    let id = wire.get("id").and_then(|value| value.text()).ok()?;
    let function = wire.get("function").ok()?;
    let name = function.get("name").and_then(|value| value.text()).ok()?;
    if !identity_valid(id, name) {
        return None;
    }
    let arguments = parse(function.get("arguments").and_then(|value| value.text()).ok()?).ok()?;
    let Obj(fields) = arguments else {
        return None;
    };
    Some(obj(vec![("id", s(id)), ("name", s(name)), ("arguments", Obj(fields.clone()))]))
}

/// Index of the last turn whose function call has no matching typed result
/// anywhere later in the conversation. None when every call is answered or no
/// structured call exists.
pub(super) fn unanswered(messages: &[Json]) -> Option<usize> {
    (0..messages.len()).rev().find_map(|index| {
        let call = messages[index].get("call").ok()?;
        let id = call.get("id").and_then(|value| value.text()).ok()?;
        let answered = messages[index + 1..].iter().any(|later| {
            later.get("result").is_ok_and(|result| {
                result.get("id").is_ok_and(|value| value.text() == Ok(id))
            })
        });
        (!answered).then_some(index)
    })
}

/// The provider identity of the call carried by one turn, when it has a usable
/// one.
pub(super) fn call_identity(message: &Json) -> Option<(String, String)> {
    let call = message.get("call").ok()?;
    let id = call.get("id").and_then(|value| value.text()).ok()?.to_owned();
    let name = call.get("name").and_then(|value| value.text()).ok()?.to_owned();
    if !identity_valid(&id, &name) {
        return None;
    }
    Some((id, name))
}

#[cfg(target_os = "android")]
struct Callback {
    kind: i32,
    text: String,
}

#[cfg(target_os = "android")]
#[derive(Default)]
struct Entry {
    queue: VecDeque<Callback>,
    bytes: usize,
    done: bool,
}

#[cfg(target_os = "android")]
#[derive(Default)]
struct Callbacks {
    entries: HashMap<i64, Entry>,
    bytes: usize,
}

#[cfg(target_os = "android")]
fn callbacks() -> &'static Mutex<Callbacks> {
    CALLBACKS.get_or_init(|| Mutex::new(Callbacks::default()))
}

#[cfg(target_os = "android")]
fn allocate() -> Result<i64> {
    let handle = NEXT_HANDLE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
        (next > 0 && next <= i64::MAX as u64).then(|| next + 1)
    }).map_err(|_| "AICore callback handle space is exhausted")?;
    let mut state = callbacks().lock().map_err(|_| "AICore callback registry is unavailable")?;
    if state.entries.len() >= MAX_HANDLES {
        return Err("Too many active AICore requests; finish or cancel the current operation first".into());
    }
    state.entries.insert(handle as i64, Entry::default());
    Ok(handle as i64)
}

#[cfg(target_os = "android")]
fn release(handle: i64) {
    if let Ok(mut state) = callbacks().lock() {
        if let Some(entry) = state.entries.remove(&handle) {
            state.bytes = state.bytes.saturating_sub(entry.bytes);
        }
    }
}

#[cfg(target_os = "android")]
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

#[cfg(target_os = "android")]
fn terminal(kind: i32) -> bool {
    match kind {
        COMPLETE | ERROR | STATUS | DOWNLOAD_DONE | WARMUP_DONE => true,
        CHUNK | PROGRESS | FUNCTION | THOUGHT => false,
        _ => false,
    }
}

#[cfg(target_os = "android")]
pub fn callback_error(handle: i64, message: &str) {
    on_token(handle, message.to_string(), ERROR);
}

#[cfg(target_os = "android")]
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

/// Generation settings reach preflight as the numeric JSON scalars that the
/// shared generation encoder writes; accept those alongside plain strings.
fn generation_scalar(value: &Json) -> Result<String> {
    match value {
        Str(text) | Num(text) => Ok(text.clone()),
        _ => Err("Expected text".into()),
    }
}

pub(super) fn preflight(body: &Json) -> Result<()> {
    let roles = body.get("roles")?.array()?;
    let texts = body.get("texts")?.array()?;
    let generation = body.get("generation").unwrap_or(&Null);
    let has_images = body.get("images").is_ok();
    let empty_images = Vec::new();
    let images = if has_images { body.get("images")?.array()? } else { &empty_images };
    let has_calls = body.get("calls").is_ok();
    let empty_calls = Vec::new();
    let calls = if has_calls { body.get("calls")?.array()? } else { &empty_calls };
    if roles.is_empty() || roles.len() != texts.len() || roles.len() > 2000 {
        return Err("AICore requires the complete ordered conversation with 1–2000 user/model turns".into());
    }
    if roles.len() > 1 && matches!(generation.get("enable_thinking"), Ok(Bool(true))) {
        return Err("AICore thinking mode supports single-turn requests only; this request contains multiple turns. No conversation turns were removed".into());
    }
    if has_images && images.len() != roles.len() {
        return Err("AICore image rows must align with every conversation turn".into());
    }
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
            if image_count > MAX_IMAGES {
                return Err("AICore accepts at most ten images in one replay".into());
            }
            image_bytes = image_bytes.checked_add(bytes).ok_or("AICore image byte count overflow")?;
            if image_bytes > MAX_IMAGE_BYTES {
                return Err("AICore images exceed the 128 KiB raw image budget; reduce image size or remove images".into());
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
    if let Ok(tools) = body.get("tools") {
        let serialized = tools.string();
        estimate = estimate.checked_add((serialized.chars().count() + 3) / 4)
            .ok_or("AICore context estimate overflow")?;
    }
    if estimate > MAX_CONTEXT_ESTIMATE {
        return Err(format!("Replayed AICore context is estimated at {estimate} tokens, above RLLM's 3000-token input budget. No turns were trimmed; compact the conversation explicitly."));
    }
    if let Ok(output) = generation.get("max_output_tokens") {
        let output = generation_scalar(output)?.parse::<usize>().map_err(|_| "Invalid AICore output-token limit")?;
        if !(1..=4096).contains(&output) {
            return Err("AICore output-token limit must be 1–4096".into());
        }
    }
    if let Ok(temperature) = generation.get("temperature") {
        let temperature = generation_scalar(temperature)?.parse::<f32>().map_err(|_| "Invalid AICore temperature")?;
        if !temperature.is_finite() || !(0.0..=1.0).contains(&temperature) {
            return Err("AICore temperature must be between 0 and 1".into());
        }
    }
    if let Ok(top_k) = generation.get("top_k") {
        let top_k = generation_scalar(top_k)?.parse::<usize>().map_err(|_| "Invalid AICore top K")?;
        if !(1..=64).contains(&top_k) {
            return Err("AICore top K must be between 1 and 64".into());
        }
    }
    if let Ok(enable_thinking) = generation.get("enable_thinking") {
        if !matches!(enable_thinking, Bool(_)) {
            return Err("AICore enable_thinking must be a boolean".into());
        }
    }
    if body.string().len() > MAX_REQUEST_BYTES {
        return Err("AICore replay request exceeds 256 KiB; no conversation turns were removed".into());
    }
    Ok(())
}

#[cfg(target_os = "android")]
fn effect(handle: i64, purpose: &str, operation: &str) -> Json {
    obj(vec![
        ("kind", s("aicore")),
        ("purpose", s(purpose)),
        ("operation", s(operation)),
        ("handle", Num(handle.to_string())),
    ])
}

#[cfg(target_os = "android")]
pub fn status_effect(purpose: &str) -> Result<Json> {
    let handle = allocate()?;
    let started = unsafe { bridge_aicore_check_status(handle) };
    if started != 0 {
        release(handle);
        return Err("AICore status check could not be scheduled".into());
    }
    Ok(effect(handle, purpose, "check_status"))
}

#[cfg(target_os = "android")]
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

#[cfg(target_os = "android")]
pub fn start_effect(body: Json) -> Result<Json> {
    preflight(&body)?;
    let handle = allocate()?;
    let request = body.string();
    let started = unsafe { bridge_aicore_start(handle, request.as_ptr(), request.len()) };
    if started != 0 {
        release(handle);
        return Err("AICore generation could not be scheduled".into());
    }
    Ok(effect(handle, "model", "generate"))
}

#[cfg(target_os = "android")]
pub fn operation(v: &Json) -> Result<Json> {
    let action = field(v, "op")?;
    let handle = field(v, "handle")?.parse::<i64>().map_err(|_| "Invalid AICore callback handle")?;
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
            state.bytes = state.bytes.saturating_sub(callback.text.len());
            let result = obj(vec![("event", s(event_name(callback.kind).unwrap_or("error"))), ("text", s(&callback.text))]);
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

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn bridge_aicore_start(handle: i64, request: *const u8, length: usize) -> i32;
    fn bridge_aicore_check_status(handle: i64) -> i32;
    fn bridge_aicore_download(handle: i64) -> i32;
    fn bridge_aicore_warmup(handle: i64) -> i32;
    fn bridge_aicore_cancel(handle: i64);
}
