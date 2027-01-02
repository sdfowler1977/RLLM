//! Xar archive header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..4 are ASCII xar!.
//! The big-endian u16 header size at offset 4 is at least 28.
//! The big-endian u16 version at offset 6 is 1.
//! The archive is not extracted.
//! Any other input says a xar header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: [u8; 4] = *b"xar!";
const SIZE_AT: usize = 4;
const VERSION_AT: usize = 6;
const MIN_SIZE: u16 = 28;
const VERSION: u16 = 1;
const UNREAD: &str = "A xar header was not read.";

/// Report the xar header size when the version field is 1.
/// The 8-byte header fields above are the only bytes used.
/// The archive is not extracted.
pub fn xar_header(bytes: &[u8]) -> String {
    match header_size(bytes) {
        Some(size) => format!("xar header {size} version 1"),
        None => UNREAD.to_string(),
    }
}

fn header_size(bytes: &[u8]) -> Option<u16> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let size = u16_be(header, SIZE_AT)?;
    if size < MIN_SIZE {
        return None;
    }
    let version = u16_be(header, VERSION_AT)?;
    if version != VERSION {
        return None;
    }
    Some(size)
}

fn u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}
