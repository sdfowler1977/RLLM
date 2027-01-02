//! PE header size.
//! The size is decimal bytes.
//! The headers were not mapped.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE header size without mapping the headers.
pub fn pe_headers(value: u32) -> String {
    format!("PE header size {value} bytes. The headers were not mapped.")
}
