//! ISO base-media header.
//! A header is read only when at least 12 bytes are present.
//! The big-endian u32 at offset 0 is at least 12.
//! Bytes 4..8 are ASCII ftyp.
//! Boxes are not walked.
//! Any other input says an ftyp header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const MARK: &[u8] = b"ftyp";
const SIZE_MIN: u32 = 12;
const READ: &str = "ftyp";
const UNREAD: &str = "An ftyp header was not read.";

/// Report `ftyp` when `bytes` begins with an ISO base-media file-type header.
/// The size field and the 4 marker bytes are the only bytes used.
/// Boxes are not walked.
pub fn mp4_header(bytes: &[u8]) -> String {
    match header_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn header_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    let size = be_u32(header.get(..4)?)?;
    if size < SIZE_MIN {
        return None;
    }
    if header.get(4..8)? != MARK {
        return None;
    }
    Some(READ)
}

fn be_u32(bytes: &[u8]) -> Option<u32> {
    let chunk = bytes.get(..4)?;
    Some(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}
