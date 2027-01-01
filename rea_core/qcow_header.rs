//! QCOW header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..4 are 51 46 49 FB.
//! The big-endian u32 version at offset 4 is 1, 2, or 3.
//! The image is not opened.
//! Any other input says a QCOW header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; 4] = [0x51, 0x46, 0x49, 0xFB];
const VERSION_1: u32 = 1;
const VERSION_2: u32 = 2;
const VERSION_3: u32 = 3;
const UNREAD: &str = "A QCOW header was not read.";

/// Report `qcow version {version}` when the 8-byte header matches.
/// Bytes 0..8 are the only bytes used.
/// The image is not opened.
pub fn qcow_header(bytes: &[u8]) -> String {
    match version(bytes) {
        Some(version) => format!("qcow version {version}"),
        None => UNREAD.to_string(),
    }
}

fn version(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let version = u32_be(header, 4)?;
    if version != VERSION_1 && version != VERSION_2 && version != VERSION_3 {
        return None;
    }
    Some(version)
}

fn u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
