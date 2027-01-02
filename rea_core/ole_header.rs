//! Compound file header.
//! A header is read only when at least 34 bytes are present.
//! Bytes 0..8 are D0 CF 11 E0 A1 B1 1A E1.
//! The little-endian u16 major version at offset 0x1A is 3 or 4.
//! The little-endian u16 byte order at offset 0x1C is 0xFFFE.
//! The little-endian u16 sector shift at offset 0x1E is 9 when major is 3 and 12 when major is 4.
//! Sector size is 512 for shift 9 and 4096 for shift 12.
//! Streams are not walked.
//! Any other input says a compound file header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const HEADER_LEN: usize = 34;
const MAJOR_OFFSET: usize = 0x1A;
const ORDER_OFFSET: usize = 0x1C;
const SHIFT_OFFSET: usize = 0x1E;
const BYTE_ORDER: u16 = 0xFFFE;
const UNREAD: &str = "A compound file header was not read.";

/// Report compound-file major version and sector size from `bytes`.
/// The magic, major version, byte order, and sector shift are the only fields used.
/// Streams are not walked.
pub fn ole_header(bytes: &[u8]) -> String {
    match header_fields(bytes) {
        Some((major, size)) => format!("Compound file major {major} sector {size}."),
        None => UNREAD.to_string(),
    }
}

fn header_fields(bytes: &[u8]) -> Option<(u16, u32)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let major = u16_at(header, MAJOR_OFFSET)?;
    if u16_at(header, ORDER_OFFSET)? != BYTE_ORDER {
        return None;
    }
    let shift = u16_at(header, SHIFT_OFFSET)?;
    let size = match (major, shift) {
        (3, 9) => 512,
        (4, 12) => 4096,
        _ => return None,
    };
    Some((major, size))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}
