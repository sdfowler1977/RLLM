//! LUKS header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..6 are ASCII LUKS followed by BA BE.
//! The big-endian u16 version at offset 6 is 1.
//! The volume is not unlocked.
//! Any other input says a LUKS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; 6] = [b'L', b'U', b'K', b'S', 0xBA, 0xBE];
const VERSION_AT: usize = 6;
const VERSION_1: u16 = 1;
const READ: &str = "luks version 1. The volume is not unlocked.";
const UNREAD: &str = "A LUKS header was not read.";

/// Report a LUKS version 1 header from `bytes`.
/// Bytes 0..8 are the only bytes used.
/// The volume is not unlocked.
pub fn luks_header(bytes: &[u8]) -> String {
    match version_one(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn version_one(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    if u16_be(header, VERSION_AT)? != VERSION_1 {
        return None;
    }
    Some(READ)
}

fn u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}
