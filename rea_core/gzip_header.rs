//! Gzip member header.
//! A header is read only when at least 10 bytes are present.
//! Bytes 0..2 are 1F 8B, byte 2 is method 8, and flag byte 3 has none of the reserved bits 0xE0 set.
//! The deflate body is not inflated.
//! Extra fields, names, comments, and the CRC are not parsed.
//! Any other input says a gzip header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 10;
const MAGIC: [u8; 2] = [0x1F, 0x8B];
const METHOD: u8 = 8;
const RESERVED_FLAG_BITS: u8 = 0xE0;
const UNREAD: &str = "A gzip header was not read.";

/// Report gzip method and flags from `bytes`.
/// The fixed 10-byte header fields above are the only bytes used.
/// The deflate body is not inflated.
/// Extra fields, names, comments, and the CRC are not parsed.
pub fn gzip_header(bytes: &[u8]) -> String {
    match header_flags(bytes) {
        Some(flags) => format!("gzip method 8 flags {flags:#x}"),
        None => UNREAD.to_string(),
    }
}

fn header_flags(bytes: &[u8]) -> Option<u8> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    if header.get(2).copied()? != METHOD {
        return None;
    }
    let flags = header.get(3).copied()?;
    if flags & RESERVED_FLAG_BITS != 0 {
        return None;
    }
    Some(flags)
}
