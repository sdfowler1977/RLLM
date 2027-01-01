//! PNG header.
//! A header is read only when at least 26 bytes are present.
//! Bytes 0..8 are 89 50 4E 47 0D 0A 1A 0A.
//! The big-endian u32 at offset 8 is 13.
//! Bytes 12..16 are ASCII IHDR.
//! The big-endian u32 width at offset 16 and height at offset 20 are both at least 1.
//! Bit depth at offset 24 is 1, 2, 4, 8, or 16.
//! Color type at offset 25 is 0, 2, 3, 4, or 6.
//! Pixels are not decoded.
//! Any other input says a PNG header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 26;
const SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const CHUNK_LEN: u32 = 13;
const CHUNK_TYPE: [u8; 4] = *b"IHDR";
const MIN_DIMENSION: u32 = 1;
const UNREAD: &str = "A PNG header was not read.";

/// Report width, height, bit depth, and color type from `bytes`.
/// The 26-byte header fields above are the only bytes used.
/// Pixels are not decoded.
pub fn png_ihdr(bytes: &[u8]) -> String {
    match fields(bytes) {
        Some((width, height, depth, color)) => {
            format!("png {width}x{height} depth {depth} color {color}")
        }
        None => UNREAD.to_string(),
    }
}

fn fields(bytes: &[u8]) -> Option<(u32, u32, u8, u8)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let length = u32_at(header, 8)?;
    if length != CHUNK_LEN {
        return None;
    }
    if header.get(12..16)? != CHUNK_TYPE {
        return None;
    }
    let width = u32_at(header, 16)?;
    let height = u32_at(header, 20)?;
    if width < MIN_DIMENSION || height < MIN_DIMENSION {
        return None;
    }
    let depth = header.get(24).copied()?;
    if !matches!(depth, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let color = header.get(25).copied()?;
    if !matches!(color, 0 | 2 | 3 | 4 | 6) {
        return None;
    }
    Some((width, height, depth, color))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
