//! DOS header e_lfanew field.
//! The offset is lowercase hex with no forced width. Zero is still printed.
//! The DOS header offset is reported. The DOS stub was not executed.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a DOS header e_lfanew offset without executing the DOS stub.
pub fn dos_lfanew(value: u32) -> String {
    format!("DOS header offset {value:#x}. The DOS stub was not executed.")
}
