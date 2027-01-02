//! VHD header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..8 are ASCII conectix.
//! The disk is not opened.
//! Any other input says a VHD header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; HEADER_LEN] = *b"conectix";
const READ: &str = "vhd";
const UNREAD: &str = "A VHD header was not read.";

/// Report `vhd` when bytes 0..8 are ASCII conectix.
/// Those eight bytes are the only bytes used.
/// The disk is not opened.
pub fn vhd_header(bytes: &[u8]) -> String {
    match header_cookie(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn header_cookie(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
