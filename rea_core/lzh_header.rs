//! Lzh header.
//! A header is read only when at least 7 bytes are present.
//! Bytes 2..5 are ASCII -lh, byte 5 is an ASCII digit from 0 through 7, and byte 6 is ASCII -.
//! The archive is not extracted.
//! Any other input says an LZH header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 7;
const MARKER: [u8; 3] = *b"-lh";
const UNREAD: &str = "An LZH header was not read.";

/// Report the LZH method digit from `bytes`.
/// Bytes 2..5, byte 5, and byte 6 are the only bytes used.
/// The archive is not extracted.
pub fn lzh_header(bytes: &[u8]) -> String {
    match method_digit(bytes) {
        Some(digit) => format!("lzh method {digit}"),
        None => UNREAD.to_string(),
    }
}

fn method_digit(bytes: &[u8]) -> Option<char> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(2..5)? != MARKER {
        return None;
    }
    let digit = header.get(5).copied()?;
    if !(b'0'..=b'7').contains(&digit) {
        return None;
    }
    if header.get(6).copied()? != b'-' {
        return None;
    }
    Some(digit as char)
}
