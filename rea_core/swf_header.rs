//! SWF header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..3 are ASCII FWS or CWS.
//! Byte 3 is a version from 1 through 50.
//! The little-endian u32 at offset 4 is at least 8.
//! The body is not parsed.
//! Any other input says a SWF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const KIND_FWS: &[u8] = b"FWS";
const KIND_CWS: &[u8] = b"CWS";
const VERSION_MIN: u8 = 1;
const VERSION_MAX: u8 = 50;
const LENGTH_MIN: u32 = 8;
const UNREAD: &str = "A SWF header was not read.";

/// Report `swf {kind} version {version}` when `bytes` begins with an SWF header.
/// The 8-byte header fields above are the only bytes used.
/// The body is not parsed.
pub fn swf_header(bytes: &[u8]) -> String {
    match header_text(bytes) {
        Some(text) => text,
        None => UNREAD.to_string(),
    }
}

fn header_text(bytes: &[u8]) -> Option<String> {
    let header = bytes.get(..HEADER_LEN)?;
    let kind = kind_name(header.get(..3)?)?;
    let version = header.get(3).copied()?;
    if !(VERSION_MIN..=VERSION_MAX).contains(&version) {
        return None;
    }
    let length = le_u32(header.get(4..8)?)?;
    if length < LENGTH_MIN {
        return None;
    }
    Some(format!("swf {kind} version {version}"))
}

fn kind_name(bytes: &[u8]) -> Option<&'static str> {
    if bytes == KIND_FWS {
        Some("FWS")
    } else if bytes == KIND_CWS {
        Some("CWS")
    } else {
        None
    }
}

fn le_u32(bytes: &[u8]) -> Option<u32> {
    let chunk = bytes.get(..4)?;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}
