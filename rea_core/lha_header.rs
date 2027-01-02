//! LHA header.
//! A method is read only when at least 7 bytes are present.
//! Byte 2 is ASCII -, bytes 3..5 are ASCII lh, byte 5 is an ASCII digit from 0 through 7, and byte 6 is ASCII -.
//! The archive is not extracted.
//! Any other input says an LHA header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 7;
const READ: &str = "lha";
const UNREAD: &str = "An LHA header was not read.";

/// Report `lha` when bytes 2..7 are `-lh`, a digit 0 through 7, and `-`.
/// Those bytes are the only bytes used.
/// The archive is not extracted.
pub fn lha_header(bytes: &[u8]) -> String {
    match method_marker(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn method_marker(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(2).copied()? != b'-' {
        return None;
    }
    if header.get(3..5)? != b"lh" {
        return None;
    }
    let digit = header.get(5).copied()?;
    if !(b'0'..=b'7').contains(&digit) {
        return None;
    }
    if header.get(6).copied()? != b'-' {
        return None;
    }
    Some(READ)
}
