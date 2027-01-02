//! Unix compress magic.
//! A magic is read only when at least 2 bytes are present.
//! Bytes 0..2 are 1F 9D.
//! The body is not decompressed.
//! Any other input says a compress header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 2] = [0x1F, 0x9D];
const HEADER_LEN: usize = 2;
const READ: &str = "compress";
const UNREAD: &str = "A compress header was not read.";

/// Report a Unix compress magic when `bytes` begins with 1F 9D.
/// The 2-byte magic is the only field used.
/// The body is not decompressed.
pub fn compress_magic(bytes: &[u8]) -> String {
    if header_matches(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_matches(bytes: &[u8]) -> bool {
    match bytes.get(..HEADER_LEN) {
        Some(head) => head == MAGIC,
        None => false,
    }
}
