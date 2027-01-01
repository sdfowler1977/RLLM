//! TIFF header.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..2 are ASCII II for little-endian or MM for big-endian.
//! The following u16, in that endianness, is version 42.
//! The IFD is not walked.
//! Any other input says a TIFF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const LITTLE: [u8; 2] = *b"II";
const BIG: [u8; 2] = *b"MM";
const VERSION: u16 = 42;
const UNREAD: &str = "A TIFF header was not read.";

/// Report little-endian or big-endian when the version field is 42.
/// The four-byte header fields above are the only bytes used.
/// The IFD is not walked.
pub fn tiff_header(bytes: &[u8]) -> String {
    match byte_order(bytes) {
        Some(order) => format!("tiff {order} version {VERSION}."),
        None => UNREAD.to_string(),
    }
}

fn byte_order(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    let mark = header.get(..2)?;
    let (order, little) = if mark == LITTLE {
        ("little", true)
    } else if mark == BIG {
        ("big", false)
    } else {
        return None;
    };
    if u16_at(header, little)? != VERSION {
        return None;
    }
    Some(order)
}

fn u16_at(bytes: &[u8], little: bool) -> Option<u16> {
    let raw = bytes.get(2..4)?;
    let pair = [raw[0], raw[1]];
    Some(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}
