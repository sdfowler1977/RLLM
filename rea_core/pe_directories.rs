//! PE data directory count.
//! The count is decimal.
//! Directory contents were not decoded from this count.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE data directory count without decoding directory contents.
pub fn pe_directories(count: u32) -> String {
    format!("PE data directory count {count}. Directory contents were not decoded from this count.")
}
