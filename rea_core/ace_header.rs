//! ACE archive header.
//! A header is read only when at least 14 bytes are present.
//! Bytes 7..14 are ASCII **ACE**.
//! The archive is not extracted.
//! Any other input says an ACE header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 14;
const SIGNATURE_AT: usize = 7;
const SIGNATURE: [u8; 7] = *b"**ACE**";
const READ: &str = "ace";
const UNREAD: &str = "An ACE header was not read.";

/// Report `ace` when bytes 7..14 are ASCII **ACE**.
/// Those seven bytes are the only bytes used.
/// The archive is not extracted.
pub fn ace_header(bytes: &[u8]) -> String {
    match archive_marker(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn archive_marker(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(SIGNATURE_AT..SIGNATURE_AT + SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    Some(READ)
}
