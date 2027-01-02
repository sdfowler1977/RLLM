//! FLAC stream header.
//! A header is read only when at least 5 bytes are present.
//! Bytes 0..4 are ASCII fLaC.
//! Byte 4 has the last-metadata bit in bit 7 and a block type in bits 6-0.
//! The block type must be 0 through 6.
//! Audio frames are not decoded.
//! Any other input says a FLAC header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 5;
const MAGIC: [u8; 4] = *b"fLaC";
const LAST_BIT: u8 = 0x80;
const TYPE_MASK: u8 = 0x7F;
const MAX_BLOCK_TYPE: u8 = 6;
const UNREAD: &str = "A FLAC header was not read.";

/// Report the metadata block type and last-metadata bit from `bytes`.
/// The 5-byte header fields above are the only bytes used.
/// Audio frames are not decoded.
pub fn flac_header(bytes: &[u8]) -> String {
    match block_fields(bytes) {
        Some((block_type, last)) => format!("flac block {block_type} last {last}"),
        None => UNREAD.to_string(),
    }
}

fn block_fields(bytes: &[u8]) -> Option<(u8, u8)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let marker = header.get(4).copied()?;
    let block_type = marker & TYPE_MASK;
    if block_type > MAX_BLOCK_TYPE {
        return None;
    }
    let last = u8::from(marker & LAST_BIT != 0);
    Some((block_type, last))
}
