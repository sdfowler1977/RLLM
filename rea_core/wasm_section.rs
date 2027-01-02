//! Module section header.
//! A module begins with 00 61 73 6d 01 00 00 00.
//! The next byte is a section id.
//! The following unsigned LEB128 is the section size, limited to one byte (0-127).
//! The section id and size are reported.
//! The module is not executed.
//! Any other input says a WASM section was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
const UNREAD: &str = "A WASM section was not read.";

/// Report a module section id and size from `bytes`.
/// The size is one unsigned LEB128 byte, 0 through 127.
/// The module is not executed.
pub fn wasm_section(bytes: &[u8]) -> String {
    match section(bytes) {
        Some((id, size)) => {
            format!("WASM section id {id} size {size}. The module was not executed.")
        }
        None => UNREAD.to_string(),
    }
}

fn section(bytes: &[u8]) -> Option<(u8, u8)> {
    if !bytes.starts_with(&MAGIC) {
        return None;
    }
    let id = *bytes.get(MAGIC.len())?;
    let encoded = *bytes.get(MAGIC.len() + 1)?;
    if encoded > 127 {
        return None;
    }
    Some((id, encoded))
}
