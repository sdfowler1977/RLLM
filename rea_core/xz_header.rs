//! Xz stream header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..6 are FD 37 7A 58 5A 00, byte 6 is 0, and the high 4 bits of byte 7 are 0.
//! The low 4 bits of byte 7 are the check type, from 0 through 15.
//! The stream is not decompressed.
//! Any other input says an xz header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FLAGS_NULL: u8 = 0;
const CHECK_MASK: u8 = 0x0F;
const HIGH_NIBBLE: u8 = 0xF0;
const UNREAD: &str = "An xz header was not read.";

/// Report the xz check type from `bytes`.
/// The 8-byte header fields above are the only bytes used.
/// The stream is not decompressed.
pub fn xz_header(bytes: &[u8]) -> String {
    match check_type(bytes) {
        Some(check) => format!("xz check {check}"),
        None => UNREAD.to_string(),
    }
}

fn check_type(bytes: &[u8]) -> Option<u8> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    if header.get(6).copied()? != FLAGS_NULL {
        return None;
    }
    let flags = header.get(7).copied()?;
    if flags & HIGH_NIBBLE != 0 {
        return None;
    }
    Some(flags & CHECK_MASK)
}
