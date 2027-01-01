//! Pack200 header.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..4 are CA FE D0 0D.
//! The archive is not unpacked.
//! Any other input says a Pack200 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: [u8; HEADER_LEN] = [0xCA, 0xFE, 0xD0, 0x0D];
const READ: &str = "pack200";
const UNREAD: &str = "A Pack200 header was not read.";

/// Report `pack200` when bytes 0..4 are CA FE D0 0D.
/// Those four bytes are the only bytes used.
/// The archive is not unpacked.
pub fn pack_header(bytes: &[u8]) -> String {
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
