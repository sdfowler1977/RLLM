use std::ffi::{c_char, CStr, CString};
use std::path::Path;

extern "C" {
    fn rllm_rea_exchange(root: *const c_char, message: *const c_char) -> *mut c_char;
    fn rllm_rea_free(reply: *mut c_char);
}

fn c_text(value: &str) -> Option<CString> {
    CString::new(value.replace('\0', "")).ok()
}

pub fn exchange(root: &Path, line: &str) -> String {
    let root_text = root.to_string_lossy();
    let Some(root_c) = c_text(root_text.as_ref()) else {
        return "REA bridge could not encode the data directory".into();
    };
    let Some(line_c) = c_text(line) else {
        return "REA bridge could not encode the request".into();
    };
    let reply = unsafe { rllm_rea_exchange(root_c.as_ptr(), line_c.as_ptr()) };
    if reply.is_null() {
        return "REA bridge received a null reply from the REA core".into();
    }
    let text = unsafe { CStr::from_ptr(reply) }.to_string_lossy().into_owned();
    unsafe { rllm_rea_free(reply) };
    text
}
