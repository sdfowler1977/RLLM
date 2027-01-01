//! Snappy framed stream identifier.
//! A frame is read only when at least 10 bytes are present.
//! Bytes 0..4 are FF 06 00 00.
//! Bytes 4..10 are ASCII sNaPpY.
//! The frame is not decompressed.
//! Any other input says a Snappy header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 10;
const IDENTIFIER: [u8; HEADER_LEN] = [
    0xFF, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y',
];
const READ: &str = "snappy";
const UNREAD: &str = "A Snappy header was not read.";

/// Report `snappy` when `bytes` begins with a framed stream identifier.
/// The 10-byte identifier is the only field used.
/// The frame is not decompressed.
pub fn snappy_header(bytes: &[u8]) -> String {
    if stream_identifier(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn stream_identifier(bytes: &[u8]) -> bool {
    match bytes.get(..HEADER_LEN) {
        Some(header) => header == IDENTIFIER,
        None => false,
    }
}
