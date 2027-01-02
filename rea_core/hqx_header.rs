//! BinHex banner.
//! A banner is read only when at least 10 bytes are present.
//! Bytes 0..10 are ASCII (This file.
//! The body is not decoded.
//! Any other input says a BinHex header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 10;
const BANNER: [u8; HEADER_LEN] = *b"(This file";
const READ: &str = "binhex";
const UNREAD: &str = "A BinHex header was not read.";

/// Report `binhex` when `bytes` begins with the BinHex banner.
/// Bytes 0..10 are the only bytes used.
/// The body is not decoded.
pub fn hqx_header(bytes: &[u8]) -> String {
    match banner(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn banner(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != BANNER {
        return None;
    }
    Some(READ)
}
