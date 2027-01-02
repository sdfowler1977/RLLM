//! Cabinet file header.
//! The header is the first 36 bytes and begins with ASCII MSCF.
//! Reserved little-endian u32 fields at offsets 4, 12, and 20 are zero.
//! The cabinet size at offset 8 is a little-endian u32 of at least 36.
//! The files offset at offset 16 is a little-endian u32 of at least 36 and not past that size.
//! Version minor at offset 24 is 3 and version major at offset 25 is 1.
//! The file count at offset 28 is a little-endian u16.
//! Files are not extracted.
//! Any other input says a cabinet header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE: &[u8; 4] = b"MSCF";
const HEADER_LEN: usize = 36;
const MIN_SPAN: u32 = 36;
const VERSION_MINOR: u8 = 3;
const VERSION_MAJOR: u8 = 1;
const UNREAD: &str = "A cabinet header was not read.";

/// Report cabinet size and file count from `bytes`.
/// The 36-byte header fields above are the only bytes used.
/// Files are not extracted.
pub fn cab_header(bytes: &[u8]) -> String {
    match header_fields(bytes) {
        Some((size, count)) => {
            format!("Cabinet size {size} files {count}. Files are not extracted.")
        }
        None => UNREAD.to_string(),
    }
}

fn header_fields(bytes: &[u8]) -> Option<(u32, u16)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    if u32_at(header, 4)? != 0 || u32_at(header, 12)? != 0 || u32_at(header, 20)? != 0 {
        return None;
    }
    let size = u32_at(header, 8)?;
    if size < MIN_SPAN {
        return None;
    }
    let files_offset = u32_at(header, 16)?;
    if files_offset < MIN_SPAN || files_offset > size {
        return None;
    }
    if header.get(24).copied()? != VERSION_MINOR || header.get(25).copied()? != VERSION_MAJOR {
        return None;
    }
    Some((size, u16_at(header, 28)?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}
