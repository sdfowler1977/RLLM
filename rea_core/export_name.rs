//! Export name.
//! The bytes are one NUL-terminated ASCII name.
//! At most 256 bytes precede the NUL.
//! A printable ASCII name is reported.
//! An empty name is reported as "(empty)".
//! The address is not resolved.
//! Any other input says an export name was not read.
#![cfg_attr(not(test), allow(dead_code))]

const NAME_LIMIT: usize = 256;
const EMPTY: &str = "(empty)";
const UNREAD: &str = "An export name was not read.";

/// Report one NUL-terminated export name from `bytes`.
/// The address is not resolved.
pub fn export_name(bytes: &[u8]) -> String {
    match read_name(bytes) {
        Some(name) => {
            let label = if name.is_empty() { EMPTY } else { name };
            format!("Export name {label}. The address was not resolved.")
        }
        None => UNREAD.to_string(),
    }
}

fn read_name(bytes: &[u8]) -> Option<&str> {
    let end = bytes.len().min(NAME_LIMIT.saturating_add(1));
    let window = bytes.get(..end)?;
    let nul = window.iter().position(|byte| *byte == 0)?;
    let name = window.get(..nul)?;
    if !name.iter().copied().all(is_printable_ascii) {
        return None;
    }
    std::str::from_utf8(name).ok()
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}
