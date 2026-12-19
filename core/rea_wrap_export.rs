extern crate rea_native;
use std::ffi::{c_char, CString, CStr};
use std::path::Path;

#[no_mangle]
pub extern "C" fn rllm_rea_exchange(root: *const c_char, message: *const c_char) -> *mut c_char {
    if root.is_null() || message.is_null() {
        return std::ptr::null_mut();
    }
    let root = unsafe { CStr::from_ptr(root) }.to_string_lossy();
    let message = unsafe { CStr::from_ptr(message) }.to_string_lossy();
    let reply = rea_native::exchange(Path::new(root.as_ref()), message.as_ref());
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
