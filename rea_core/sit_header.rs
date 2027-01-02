//! SIT! archive header.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII SIT!.
//! The archive is not extracted.
//! Any other input says a StuffIt header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: [u8; HEADER_LEN] = *b"SIT!";
const READ: &str = "stuffit";
const UNREAD: &str = "A StuffIt header was not read.";

/// Report `stuffit` when bytes 0..4 are ASCII SIT!.
/// Those four bytes are the only bytes used.
/// The archive is not extracted.
pub fn sit_header(bytes: &[u8]) -> String {
    match marker(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn marker(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
