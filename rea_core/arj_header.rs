//! ARJ archive header.
//! A header is read only when at least 3 bytes are present.
//! Bytes 0..2 are 60 EA, and byte 2 is a basic header size of at least 30.
//! The archive is not extracted.
//! Any other input says an ARJ header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 3;
const MAGIC: [u8; 2] = [0x60, 0xEA];
const MIN_BASIC_SIZE: u8 = 30;
const UNREAD: &str = "An ARJ header was not read.";

/// Report the ARJ basic header size from `bytes`.
/// The 3-byte header fields above are the only bytes used.
/// The archive is not extracted.
pub fn arj_header(bytes: &[u8]) -> String {
    match basic_size(bytes) {
        Some(size) => format!("arj size {size}"),
        None => UNREAD.to_string(),
    }
}

fn basic_size(bytes: &[u8]) -> Option<u8> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let size = header.get(2).copied()?;
    if size < MIN_BASIC_SIZE {
        return None;
    }
    Some(size)
}
