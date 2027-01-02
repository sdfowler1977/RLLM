//! High Sierra volume descriptor.
//! A descriptor is read only when at least 32774 bytes are present.
//! Byte 32768 is 1.
//! Bytes 32769..32774 are ASCII CDROM.
//! The volume is not mounted.
//! Any other input says a High Sierra header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 32774;
const TYPE_AT: usize = 32768;
const PRIMARY: u8 = 1;
const ID_AT: usize = 32769;
const ID: [u8; 5] = *b"CDROM";
const READ: &str = "high sierra. The volume is not mounted.";
const UNREAD: &str = "A High Sierra header was not read.";

/// Report `high sierra` from the descriptor marker in `bytes`.
/// Byte 32768 and bytes 32769..32774 are the only bytes used.
/// The volume is not mounted.
pub fn hs_header(bytes: &[u8]) -> String {
    match standard_identifier(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn standard_identifier(bytes: &[u8]) -> Option<&'static str> {
    let window = bytes.get(..MIN_LEN)?;
    if window.get(TYPE_AT).copied()? != PRIMARY {
        return None;
    }
    if window.get(ID_AT..ID_AT + ID.len())? != ID {
        return None;
    }
    Some(READ)
}
