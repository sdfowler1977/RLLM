//! Cpio archive header.
//! A header is read only when at least 6 bytes are present.
//! Bytes 0..6 are ASCII 070701 or 070702.
//! The archive is not extracted.
//! Any other input says a cpio header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 6;
const NEWC: &[u8; HEADER_LEN] = b"070701";
const CRC: &[u8; HEADER_LEN] = b"070702";
const UNREAD: &str = "A cpio header was not read.";

/// Report newc or crc from the six-byte magic in `bytes`.
/// Those six bytes are the only bytes used.
/// The archive is not extracted.
pub fn cpio_header(bytes: &[u8]) -> String {
    match magic_kind(bytes) {
        Some(kind) => format!("cpio {kind}."),
        None => UNREAD.to_string(),
    }
}

fn magic_kind(bytes: &[u8]) -> Option<&'static str> {
    let magic = bytes.get(..HEADER_LEN)?;
    if magic == NEWC {
        Some("newc")
    } else if magic == CRC {
        Some("crc")
    } else {
        None
    }
}
