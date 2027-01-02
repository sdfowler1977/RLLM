//! Lzop magic.
//! A header is read only when at least 9 bytes are present.
//! Those bytes are 89 4C 5A 4F 00 0D 0A 1A 0A.
//! The body is not decompressed.
//! Any other input says an lzop header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 9;
const MAGIC: [u8; HEADER_LEN] = [0x89, 0x4C, 0x5A, 0x4F, 0x00, 0x0D, 0x0A, 0x1A, 0x0A];
const READ: &str = "lzop";
const UNREAD: &str = "An lzop header was not read.";

/// Report `lzop` when `bytes` begins with the lzop magic.
/// The 9 magic bytes are the only bytes used.
/// The body is not decompressed.
pub fn lzop_header(bytes: &[u8]) -> String {
    match magic_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn magic_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
