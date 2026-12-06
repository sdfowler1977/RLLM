//! The on-device runtime that serves a LiteRT-LM model bundle.
//!
//! The profile keeps the path of the .litertlm bundle the user chose on this
//! device. The backend and the NPU flags come from the bundle's own metadata,
//! never from the name of the file. The measured facts about this provider
//! live in the same capability record the other on-device providers use, so
//! one measured table describes every on-device runtime.

use super::*;

/// The model bundle path a profile keeps.
pub fn bundle_path(p: &Json) -> String {
    p.get("model").ok().and_then(|value| value.text().ok()).unwrap_or("").trim().to_string()
}

/// Fill the profile of the model bundle provider. The bundle path is the only
/// thing this provider adds: the runtime reads the rest from the bundle.
pub fn normalize(p: &Json) -> Result<Json> {
    let path = bundle_path(p);
    if path.is_empty() {
        return Err("Choose the LiteRT-LM model bundle (.litertlm) this device will run.".into());
    }
    if !path.to_lowercase().ends_with(".litertlm") {
        return Err("The LiteRT-LM model bundle must be a .litertlm file.".into());
    }
    if path.len() > 4096 {
        return Err("The LiteRT-LM model bundle path exceeds its size limit".into());
    }
    crate::provider::normalize_ondevice(crate::ondevice::LITERT, p, path)
}

/// The measured bounds of this provider. The bundle reports its own context
/// and image limits, so the record follows the bundle rather than a name.
pub fn measured_limits(context_tokens: usize, max_images: usize) -> ondevice_capability::Limits {
    let mut limits = ondevice_capability::limits(ondevice_capability::LITERT);
    if context_tokens > 0 {
        limits.context_budget_tokens = context_tokens;
    }
    if max_images > 0 {
        limits.max_images = max_images;
    }
    limits
}

/// The device status of the bundle this provider names.
#[cfg(target_os = "android")]
pub fn status_effect(purpose: &str) -> Result<Json> {
    let handle = crate::aicore::allocate_handle()?;
    let started = unsafe { bridge_litert_check_status(handle) };
    if started != 0 {
        crate::aicore::release_handle(handle);
        return Err("LiteRT-LM status check could not be scheduled".into());
    }
    Ok(obj(vec![
        ("kind", s("litert")),
        ("purpose", s(purpose)),
        ("operation", s("check_status")),
        ("handle", Num(handle.to_string())),
    ]))
}

/// The device control operation of the model bundle runtime.
#[cfg(target_os = "android")]
pub fn control_effect(operation: &str) -> Result<Json> {
    if operation != "check_status" {
        return Err("Unsupported LiteRT-LM operation".into());
    }
    status_effect("status")
}

/// Start one replayed request on the device. The conversation projection is the
/// one every on-device runtime uses; only the wire body differs.
#[cfg(target_os = "android")]
pub fn start_effect(body: Json) -> Result<Json> {
    let mut body = body;
    crate::aicore::project(&mut body, 0)?;
    let handle = crate::aicore::allocate_handle()?;
    let mut wire = body.clone();
    if let Obj(fields) = &mut wire {
        fields.remove("source_messages");
        fields.remove("tools_omitted");
        fields.remove("context_bytes_limit");
        fields.remove("projected_context_bytes");
        fields.remove("projection_level");
    }
    let request = wire.string();
    let started = unsafe { bridge_litert_start(handle, request.as_ptr(), request.len()) };
    if started != 0 {
        crate::aicore::release_handle(handle);
        return Err("LiteRT-LM generation could not be scheduled".into());
    }
    Ok(obj(vec![
        ("kind", s("litert")),
        ("purpose", s("model")),
        ("operation", s("generate")),
        ("handle", Num(handle.to_string())),
    ]))
}

/// The poll of one started request. Every on-device runtime on this platform
/// shares one handle space and one event queue, so the events of a request
/// arrive at the queue that owns it.
#[cfg(target_os = "android")]
pub fn operation(v: &Json) -> Result<Json> {
    let action = field(v, "op")?;
    let handle = super::aicore_callback_handle(v.get("handle").unwrap_or(&Null))?;
    let shared = |op: &str| obj(vec![("op", s(op)), ("handle", Num(handle.to_string()))]);
    match action {
        "litert_poll" => crate::aicore::operation(&shared("aicore_poll")),
        "litert_close" => crate::aicore::operation(&shared("aicore_close")),
        "litert_cancel" => {
            unsafe { bridge_litert_cancel(handle); }
            crate::aicore::operation(&shared("aicore_close"))
        }
        _ => Err("Unknown LiteRT-LM operation".into()),
    }
}

/// The device events of the model bundle runtime reach the shared queue.
#[cfg(target_os = "android")]
pub fn on_token(handle: i64, text: String, kind: i32) {
    crate::aicore::on_token(handle, text, kind);
}

/// The device reported a failure of the model bundle runtime.
#[cfg(target_os = "android")]
pub fn callback_error(handle: i64, message: &str) {
    crate::aicore::callback_error(handle, message);
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn bridge_litert_start(handle: i64, request: *const u8, length: usize) -> i32;
    fn bridge_litert_check_status(handle: i64) -> i32;
    fn bridge_litert_cancel(handle: i64);
}
