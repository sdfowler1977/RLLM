extern crate rea_native;
use std::ffi::{c_char, CString, CStr};
use std::path::Path;

#[no_mangle]
pub extern "C" fn rllm_rea_exchange(root: *const c_char, message: *const c_char) -> *mut c_char {
    if root.is_null() || message.is_null() {
        return std::ptr::null_mut();
    }
    let root = unsafe { CStr::from_ptr(root) }.to_string_lossy().into_owned();
    let message = unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned();
    let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rea_native::exchange(Path::new(&root), &message)))
        .unwrap_or_else(|panic| {
            let detail = panic
                .downcast_ref::<&str>()
                .map(|text| text.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            let escaped: String = detail
                .chars()
                .flat_map(|c| match c {
                    '"' => vec!['\\', '"'],
                    '\\' => vec!['\\', '\\'],
                    c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32).chars().collect(),
                    c => vec![c],
                })
                .collect();
            format!(r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32603,"message":"REA exchange panicked: {escaped}"}}}}"#)
        });
    match CString::new(reply.replace('\0', "")) {
        Ok(text) => text.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rllm_rea_free(reply: *mut c_char) {
    if !reply.is_null() {
        unsafe { drop(CString::from_raw(reply)); }
    }
}
