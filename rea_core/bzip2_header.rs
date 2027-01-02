//! Bzip2 stream header.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..3 are ASCII BZh, and byte 3 is an ASCII digit from 1 through 9.
//! The block size digit is that character.
//! The stream is not decompressed.
//! Any other input says a bzip2 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: [u8; 3] = *b"BZh";
const UNREAD: &str = "A bzip2 header was not read.";

/// Report the bzip2 block-size digit from `bytes`.
/// Bytes 0..3 and the following digit are the only bytes used.
/// The stream is not decompressed.
pub fn bzip2_header(bytes: &[u8]) -> String {
    match block_digit(bytes) {
        Some(digit) => format!("bzip2 block size {digit}"),
        None => UNREAD.to_string(),
    }
}

fn block_digit(bytes: &[u8]) -> Option<char> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let digit = header.get(3).copied()?;
    if !(b'1'..=b'9').contains(&digit) {
        return None;
    }
    Some(digit as char)
}
