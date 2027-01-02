//! Ogg page header.
//! A page is read only when at least 6 bytes are present.
//! Bytes 0..4 are ASCII OggS, byte 4 is version 0, and byte 5 has none of the reserved bits 0xF8 set.
//! The page body is not decoded.
//! Any other input says an Ogg page was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 6;
const CAPTURE: [u8; 4] = *b"OggS";
const VERSION: u8 = 0;
const RESERVED_FLAG_BITS: u8 = 0xF8;
const UNREAD: &str = "An Ogg page was not read.";

/// Report the page type flags from `bytes`.
/// The fixed 6-byte header fields above are the only bytes used.
/// The page body is not decoded.
pub fn ogg_page(bytes: &[u8]) -> String {
    match page_flags(bytes) {
        Some(flags) => format!("ogg page type {flags:#x}"),
        None => UNREAD.to_string(),
    }
}

fn page_flags(bytes: &[u8]) -> Option<u8> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..CAPTURE.len())? != CAPTURE {
        return None;
    }
    if header.get(4).copied()? != VERSION {
        return None;
    }
    let flags = header.get(5).copied()?;
    if flags & RESERVED_FLAG_BITS != 0 {
        return None;
    }
    Some(flags)
}
