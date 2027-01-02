//! COFF section name.
//! The first 8 bytes are the name.
//! Printable ASCII is reported.
//! Printable ASCII followed by trailing NULs is reported with the NULs removed.
//! A string-table offset is not followed.
//! Any other input says a section name was not read.
#![cfg_attr(not(test), allow(dead_code))]

const NAME_BYTES: usize = 8;
const UNREAD: &str = "A section name was not read.";

/// Report the COFF section name in the first 8 bytes of `bytes`.
/// Trailing NULs are removed. A string-table offset is not followed.
pub fn section_text(bytes: &[u8]) -> String {
    match coff_name(bytes) {
        Some(name) => format!("COFF section {name}. A string-table offset was not followed."),
        None => UNREAD.to_string(),
    }
}

fn coff_name(bytes: &[u8]) -> Option<String> {
    let field = bytes.get(..NAME_BYTES)?;
    let split = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(NAME_BYTES);
    let (text, tail) = field.split_at(split);
    if text.is_empty() || !text.iter().copied().all(is_printable_ascii) {
        return None;
    }
    if tail.iter().any(|byte| *byte != 0) {
        return None;
    }
    std::str::from_utf8(text).ok().map(str::to_string)
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}
