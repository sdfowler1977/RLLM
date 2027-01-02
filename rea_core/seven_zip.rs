//! 7z archive header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..6 are 37 7A BC AF 27 1C, and byte 6 is major version 0.
//! Byte 7 is the minor version and may be any value.
//! Archive members are not extracted.
//! Any other input says a 7z header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const MAJOR_VERSION: u8 = 0;
const UNREAD: &str = "A 7z header was not read.";

/// Report the 7z version from `bytes`.
/// The 8-byte header fields above are the only bytes used.
/// Archive members are not extracted.
pub fn seven_zip(bytes: &[u8]) -> String {
    match version(bytes) {
        Some((major, minor)) => format!("7z version {major}.{minor}"),
        None => UNREAD.to_string(),
    }
}

fn version(bytes: &[u8]) -> Option<(u8, u8)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let major = header.get(6).copied()?;
    if major != MAJOR_VERSION {
        return None;
    }
    let minor = header.get(7).copied()?;
    Some((major, minor))
}
