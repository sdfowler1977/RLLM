//! BMP file header.
//! A header is read only when at least 14 bytes are present.
//! Bytes 0..2 are ASCII BM.
//! The little-endian u32 file size at offset 2 is at least 14.
//! The little-endian u32 pixel offset at offset 10 is at least 14 and not greater than the file size.
//! Pixels are not decoded.
//! Any other input says a BMP header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 14;
const SIGNATURE: [u8; 2] = *b"BM";
const MIN_FIELD: u32 = 14;
const UNREAD: &str = "A BMP header was not read.";

/// Report the file size and pixel offset from `bytes`.
/// The 14-byte header fields above are the only bytes used.
/// Pixels are not decoded.
pub fn bmp_header(bytes: &[u8]) -> String {
    match file_fields(bytes) {
        Some((size, offset)) => format!("bmp size {size} offset {offset}"),
        None => UNREAD.to_string(),
    }
}

fn file_fields(bytes: &[u8]) -> Option<(u32, u32)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let size = u32_at(header, 2)?;
    if size < MIN_FIELD {
        return None;
    }
    let offset = u32_at(header, 10)?;
    if offset < MIN_FIELD || offset > size {
        return None;
    }
    Some((size, offset))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
