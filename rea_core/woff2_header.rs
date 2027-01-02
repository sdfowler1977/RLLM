//! WOFF2 header.
//! A header is read only when at least 12 bytes are present.
//! Bytes 0..4 are ASCII wOF2.
//! The big-endian u32 at offset 4 is flavor 0x00010000 or ASCII OTTO.
//! The big-endian u32 at offset 8 is a length of at least 48.
//! The compressed font is not decompressed.
//! Any other input says a WOFF2 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const SIGNATURE: [u8; 4] = *b"wOF2";
const TRUETYPE: [u8; 4] = [0x00, 0x01, 0x00, 0x00];
const CFF: [u8; 4] = *b"OTTO";
const MIN_LENGTH: u32 = 48;
const UNREAD: &str = "A WOFF2 header was not read.";

/// Report the WOFF2 flavor and length from `bytes`.
/// The 12-byte header fields above are the only bytes used.
/// The compressed font is not decompressed.
pub fn woff2_header(bytes: &[u8]) -> String {
    match flavor_and_length(bytes) {
        Some((flavor, length)) => format!("woff2 flavor {flavor} length {length}."),
        None => UNREAD.to_string(),
    }
}

fn flavor_and_length(bytes: &[u8]) -> Option<(&'static str, u32)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let flavor = flavor_name(header.get(4..8)?)?;
    let length = u32_be(header, 8)?;
    if length < MIN_LENGTH {
        return None;
    }
    Some((flavor, length))
}

fn flavor_name(tag: &[u8]) -> Option<&'static str> {
    if tag == TRUETYPE {
        Some("TrueType")
    } else if tag == CFF {
        Some("CFF")
    } else {
        None
    }
}

fn u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
