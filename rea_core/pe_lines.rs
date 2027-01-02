//! PE section line numbers.
//! The file offset is lowercase hex with no forced width. The count is decimal.
//! Line numbers were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE section line-number file offset and count without decoding line numbers.
pub fn pe_lines(offset: u32, count: u16) -> String {
    format!(
        "PE section 0 line numbers file {offset:#x} count {count}. Line numbers were not decoded."
    )
}
