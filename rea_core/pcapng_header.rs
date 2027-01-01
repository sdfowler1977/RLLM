//! Pcapng section header.
//! A header is read only when at least 12 bytes are present.
//! Bytes 0..4 are 0A 0D 0D 0A and bytes 8..12 are 4D 3C 2B 1A.
//! Blocks are not walked.
//! Any other input says a pcapng header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const BLOCK_TYPE: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
const BYTE_ORDER: [u8; 4] = [0x4D, 0x3C, 0x2B, 0x1A];
const READ: &str = "pcapng";
const UNREAD: &str = "A pcapng header was not read.";

/// Report `pcapng` when `bytes` begins with a pcapng section header.
/// Bytes 0..4 and 8..12 are the only bytes used.
/// Blocks are not walked.
pub fn pcapng_header(bytes: &[u8]) -> String {
    match section_header(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn section_header(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..4)? != BLOCK_TYPE {
        return None;
    }
    if header.get(8..12)? != BYTE_ORDER {
        return None;
    }
    Some(READ)
}
