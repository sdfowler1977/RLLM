//! FLV header.
//! A header is read only when at least 5 bytes are present.
//! Bytes 0..3 are ASCII FLV.
//! Byte 3 is version 1.
//! The low 6 bits of byte 4 are 0.
//! Tags are not parsed.
//! Any other input says an FLV header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 5;
const SIGNATURE: [u8; 3] = *b"FLV";
const VERSION: u8 = 1;
const FLAG_LOW_MASK: u8 = 0x3F;
const READ: &str = "flv";
const UNREAD: &str = "An FLV header was not read.";

/// Report `flv` when `bytes` begins with an FLV header.
/// The 5-byte header fields above are the only bytes used.
/// Tags are not parsed.
pub fn flv_header(bytes: &[u8]) -> String {
    match header_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn header_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    if header.get(3).copied()? != VERSION {
        return None;
    }
    let flags = header.get(4).copied()?;
    if flags & FLAG_LOW_MASK != 0 {
        return None;
    }
    Some(READ)
}
