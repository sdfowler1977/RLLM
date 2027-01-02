//! PE section count.
//! The count is decimal.
//! Section contents were not decoded from this count.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE section count without decoding section contents.
pub fn pe_sections(count: u16) -> String {
    format!("PE section count {count}. Section contents were not decoded from this count.")
}
