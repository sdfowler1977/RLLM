//! AVI container header.
//! A header is read only when at least 12 bytes are present.
//! Bytes 0..4 are ASCII RIFF and bytes 8..12 are ASCII AVI followed by a space.
//! The little-endian u32 at offset 4 is at least 4.
//! Frames are not decoded.
//! Any other input says an AVI header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const RIFF: [u8; 4] = *b"RIFF";
const AVI: [u8; 4] = *b"AVI ";
const MIN_SIZE: u32 = 4;
const UNREAD: &str = "An AVI header was not read.";

/// Report the RIFF size field from `bytes`.
/// The 12-byte header fields above are the only bytes used.
/// Frames are not decoded.
pub fn avi_header(bytes: &[u8]) -> String {
    match chunk_size(bytes) {
        Some(size) => format!("avi size {size}"),
        None => UNREAD.to_string(),
    }
}

fn chunk_size(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..RIFF.len())? != RIFF {
        return None;
    }
    if header.get(8..12)? != AVI {
        return None;
    }
    let size = u32_at(header, 4)?;
    if size < MIN_SIZE {
        return None;
    }
    Some(size)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
