//! PE section raw file pointer.
//! The pointer is lowercase hex with no forced width. Zero is still printed.
//! The raw bytes are reported. The raw bytes were not mapped from this pointer.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE section raw file pointer without mapping the raw bytes.
pub fn pe_raw_ptr(value: u32) -> String {
    format!("PE section 0 raw file {value:#x}. The raw bytes were not mapped from this pointer.")
}
