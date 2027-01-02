//! ICC profile header.
//! A header is read only when at least 40 bytes are present.
//! Bytes 36..40 are ASCII acsp.
//! The big-endian u32 profile size at offset 0 is at least 128.
//! The profile body is not parsed.
//! Any other input says an ICC header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 40;
const SIGNATURE: [u8; 4] = *b"acsp";
const SIGNATURE_AT: usize = 36;
const MIN_SIZE: u32 = 128;
const UNREAD: &str = "An ICC header was not read.";

/// Report the profile size from `bytes`.
/// The size field and the acsp signature are the only bytes used.
/// The profile body is not parsed.
pub fn icc_header(bytes: &[u8]) -> String {
    match profile_size(bytes) {
        Some(size) => format!("icc size {size}."),
        None => UNREAD.to_string(),
    }
}

fn profile_size(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(SIGNATURE_AT..SIGNATURE_AT + SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let size = u32_at(header, 0)?;
    if size < MIN_SIZE {
        return None;
    }
    Some(size)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
