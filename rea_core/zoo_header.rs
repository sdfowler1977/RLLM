//! Zoo archive header.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII ZOO followed by a space.
//! The archive is not extracted.
//! Any other input says a Zoo header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: [u8; HEADER_LEN] = *b"ZOO ";
const READ: &str = "zoo";
const UNREAD: &str = "A Zoo header was not read.";

/// Report `zoo` when bytes 0..4 are ASCII ZOO followed by a space.
/// Those four bytes are the only bytes used.
/// The archive is not extracted.
pub fn zoo_header(bytes: &[u8]) -> String {
    match archive_marker(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn archive_marker(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
