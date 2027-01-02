//! Import library name.
//! The bytes are one NUL-terminated ASCII DLL name.
//! At most 256 bytes precede the NUL.
//! A printable ASCII name is reported.
//! An empty name is reported as "(empty)".
//! The library is not resolved.
//! Any other input says an import library was not read.
#![cfg_attr(not(test), allow(dead_code))]

const NAME_LIMIT: usize = 256;
const EMPTY: &str = "(empty)";
const UNREAD: &str = "An import library was not read.";

/// Report one NUL-terminated import library name from `bytes`.
/// The library is not resolved.
pub fn import_library(bytes: &[u8]) -> String {
    match read_name(bytes) {
        Some(name) => {
            let label = if name.is_empty() { EMPTY } else { name };
            format!("Import library {label}. The library was not resolved.")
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
