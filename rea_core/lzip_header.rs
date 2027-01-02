//! Lzip member header.
//! A header is read only when at least 6 bytes are present.
//! Bytes 0..4 are ASCII LZIP, byte 4 is version 0 or 1, and byte 5 is 0.
//! The body is not decompressed.
//! Any other input says an lzip header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 6;
const MAGIC: [u8; 4] = *b"LZIP";
const DICT_BYTE: u8 = 0;
const READ: &str = "lzip";
const UNREAD: &str = "An lzip header was not read.";

/// Report `lzip` when `bytes` begins with an lzip header.
/// Bytes 0..6 are the only bytes used.
/// The body is not decompressed.
pub fn lzip_header(bytes: &[u8]) -> String {
    match member_header(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn member_header(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let version = header.get(4).copied()?;
    if version != 0 && version != 1 {
        return None;
    }
    if header.get(5).copied()? != DICT_BYTE {
        return None;
    }
    Some(READ)
}
