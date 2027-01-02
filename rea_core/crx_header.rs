//! CRX header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..4 are ASCII Cr24.
//! The little-endian u32 version at offset 4 is 2 or 3.
//! The extension is not unpacked.
//! Any other input says a CRX header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; 4] = *b"Cr24";
const VERSION_2: u32 = 2;
const VERSION_3: u32 = 3;
const UNREAD: &str = "A CRX header was not read.";

/// Report the CRX version from `bytes`.
/// The 8-byte header fields above are the only bytes used.
/// The extension is not unpacked.
pub fn crx_header(bytes: &[u8]) -> String {
    match version(bytes) {
        Some(version) => format!("crx version {version}"),
        None => UNREAD.to_string(),
    }
}

fn version(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let version = u32_at(header, 4)?;
    if version != VERSION_2 && version != VERSION_3 {
        return None;
    }
    Some(version)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
