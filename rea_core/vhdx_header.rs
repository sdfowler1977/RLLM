//! VHDX signature.
//! A signature is read only when at least 8 bytes are present.
//! Bytes 0..8 are ASCII vhdxfile.
//! The disk is not opened.
//! Any other input says a VHDX header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; HEADER_LEN] = *b"vhdxfile";
const READ: &str = "vhdx";
const UNREAD: &str = "A VHDX header was not read.";

/// Report `vhdx` when bytes 0..8 are ASCII vhdxfile.
/// Those eight bytes are the only bytes used.
/// The disk is not opened.
pub fn vhdx_header(bytes: &[u8]) -> String {
    match file_signature(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn file_signature(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
