//! GIF header.
//! A header is read only when at least 10 bytes are present.
//! Bytes 0..6 are ASCII GIF87a or GIF89a.
//! The little-endian u16 width at offset 6 and height at offset 8 are both at least 1.
//! Pixels are not decoded.
//! Any other input says a GIF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 10;
const GIF87A: [u8; 6] = *b"GIF87a";
const GIF89A: [u8; 6] = *b"GIF89a";
const MIN_DIMENSION: u16 = 1;
const UNREAD: &str = "A GIF header was not read.";

/// Report GIF version and screen size from `bytes`.
/// The 10-byte header fields above are the only bytes used.
/// Pixels are not decoded.
pub fn gif_header(bytes: &[u8]) -> String {
    match screen(bytes) {
        Some((version, width, height)) => format!("gif {version} {width}x{height}"),
        None => UNREAD.to_string(),
    }
}

fn screen(bytes: &[u8]) -> Option<(&'static str, u16, u16)> {
    let header = bytes.get(..HEADER_LEN)?;
    let version = if header.get(..GIF87A.len())? == GIF87A {
        "87a"
    } else if header.get(..GIF89A.len())? == GIF89A {
        "89a"
    } else {
        return None;
    };
    let width = u16_at(header, 6)?;
    let height = u16_at(header, 8)?;
    if width < MIN_DIMENSION || height < MIN_DIMENSION {
        return None;
    }
    Some((version, width, height))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}
