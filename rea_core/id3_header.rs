//! ID3 header.
//! A header is read only when at least 6 bytes are present.
//! Bytes 0..3 are ASCII ID3.
//! Byte 3 is major version 2, 3, or 4.
//! Byte 4 is the revision and may be any value.
//! The low 4 bits of flag byte 5 are clear.
//! Audio frames are not decoded.
//! Any other input says an ID3 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 6;
const MAGIC: [u8; 3] = *b"ID3";
const MIN_MAJOR: u8 = 2;
const MAX_MAJOR: u8 = 4;
const LOW_FLAG_BITS: u8 = 0x0F;
const UNREAD: &str = "An ID3 header was not read.";

/// Report the major version, revision, and flags from `bytes`.
/// The 6-byte header fields above are the only bytes used.
/// Audio frames are not decoded.
pub fn id3_header(bytes: &[u8]) -> String {
    match header_fields(bytes) {
        Some((major, revision, flags)) => format!("id3 {major}.{revision} flags {flags:#x}"),
        None => UNREAD.to_string(),
    }
}

fn header_fields(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let major = header.get(3).copied()?;
    if !(MIN_MAJOR..=MAX_MAJOR).contains(&major) {
        return None;
    }
    let revision = header.get(4).copied()?;
    let flags = header.get(5).copied()?;
    if flags & LOW_FLAG_BITS != 0 {
        return None;
    }
    Some((major, revision, flags))
}
