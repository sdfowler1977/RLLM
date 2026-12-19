use std::ffi::{c_char, CStr, CString};
use std::path::Path;

extern "C" {
    fn rllm_rea_exchange(root: *const c_char, message: *const c_char) -> *mut c_char;
    fn rllm_rea_free(reply: *mut c_char);
}

pub fn exchange(root: &Path, line: &str) -> String {
    let root_text = root.to_string_lossy();
    let root_c = match CString::new(root_text.as_bytes()) {
        Ok(value) => value,
        Err(_) => return String::new(),
    };
    let line_c = match CString::new(line) {
        Ok(value) => value,
        Err(_) => return String::new(),
    };
    let reply = unsafe { rllm_rea_exchange(root_c.as_ptr(), line_c.as_ptr()) };
    if reply.is_null() {
        return String::new();
    }
    let text = unsafe { CStr::from_ptr(reply) }.to_string_lossy().into_owned();
    unsafe { rllm_rea_free(reply) };
    text
}
