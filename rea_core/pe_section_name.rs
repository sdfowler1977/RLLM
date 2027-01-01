//! PE section name.
//! A section name is 8 bytes and stops at the first NUL.
//! An empty name is reported as "(unnamed)".
//! Section contents were not decoded from this name.
#![cfg_attr(not(test), allow(dead_code))]

const NAME_BYTES: usize = 8;
const UNNAMED: &str = "(unnamed)";

/// Report a PE section name without decoding section contents.
pub fn pe_section_name(name: &[u8]) -> String {
    let limit = name.len().min(NAME_BYTES);
    let window = &name[..limit];
    let end = window
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(window.len());
    let decoded = String::from_utf8_lossy(&window[..end]);
    let label = if decoded.is_empty() {
        UNNAMED
    } else {
        decoded.as_ref()
    };
    format!("PE section 0 {label}. Section contents were not decoded from this name.")
}
