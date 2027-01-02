//! PE Win32 version value.
//! The value is lowercase hex with no forced width. Zero is still printed.
//! The value is reported. The value was not interpreted.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE Win32 version value without interpreting it.
pub fn pe_win32(value: u32) -> String {
    format!("PE Win32 version value {value:#x}. The value was not interpreted.")
}
