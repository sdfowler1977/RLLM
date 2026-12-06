use super::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const MAX_CALLBACK_UTF16_UNITS: usize = 128 * 1024;
const MAX_HANDLES: usize = 16;
const MAX_QUEUE_PER_HANDLE: usize = 512 * 1024;
const MAX_QUEUE_TOTAL: usize = 2 * 1024 * 1024;
const ERROR_RESERVE: usize = MAX_HANDLES * 64;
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
    if list.len() > limits().max_images {
        return Err(format!("AICore accepts at most {} images in one replay", limits().max_images).into());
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

struct Callback {
    kind: i32,
    text: String,
}

#[derive(Default)]
struct Entry {
    queue: VecDeque<Callback>,
    bytes: usize,
    done: bool,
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

fn preflight(body: &Json) -> Result<()> {
    let roles = body.get("roles")?.array()?;
    let texts = body.get("texts")?.array()?;
    let generation = body.get("generation").unwrap_or(&Null);
    let has_images = body.get("images").is_ok();
    let empty_images = Vec::new();
    let images = if has_images { body.get("images")?.array()? } else { &empty_images };
    if roles.is_empty() || roles.len() != texts.len() || roles.len() > 2000 {
        return Err("AICore requires the complete ordered conversation with 1–2000 user/model turns".into());
    }
    if roles.len() > 1 && matches!(generation.get("enable_thinking"), Ok(Bool(true))) {
        return Err("AICore thinking mode supports single-turn requests only; this request contains multiple turns. No conversation turns were removed".into());
    }
    if has_images && images.len() != roles.len() {
        return Err("AICore image rows must align with every conversation turn".into());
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
    let budget = limits().context_budget_tokens;
    if estimate > budget {
        return Err(format!("Replayed AICore context is estimated at {estimate} tokens, above RLLM's {budget}-token input budget. No turns were trimmed; compact the conversation explicitly."));
    }
    if let Ok(output) = generation.get("max_output_tokens") {
        let output = output.text()?.parse::<usize>().map_err(|_| "Invalid AICore output-token limit")?;
        if !(1..=4096).contains(&output) {
            return Err("AICore output-token limit must be 1–4096".into());
        }
    }
    if let Ok(temperature) = generation.get("temperature") {
        let temperature = temperature.text()?.parse::<f32>().map_err(|_| "Invalid AICore temperature")?;
        if !temperature.is_finite() || !(0.0..=1.0).contains(&temperature) {
            return Err("AICore temperature must be between 0 and 1".into());
        }
    }
    if let Ok(top_k) = generation.get("top_k") {
        let top_k = top_k.text()?.parse::<usize>().map_err(|_| "Invalid AICore top K")?;
        if !(1..=64).contains(&top_k) {
            return Err("AICore top K must be between 1 and 64".into());
        }
    }
    if let Ok(enable_thinking) = generation.get("enable_thinking") {
        if !matches!(enable_thinking, Bool(_)) {
            return Err("AICore enable_thinking must be a boolean".into());
        }
    }
    let request_ceiling = limits().max_request_bytes;
    if body.string().len() > request_ceiling {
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
            let elapsed = if terminal(callback.kind) { entry.started.map(|started| started.elapsed().as_millis() as u64).unwrap_or(0) } else { 0 };
            state.bytes = state.bytes.saturating_sub(callback.text.len());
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
