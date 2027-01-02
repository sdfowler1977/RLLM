//! EBML header.
//! A header is read only when at least 4 bytes are present.
//! Those bytes are 1A 45 DF A3.
//! Clusters are not walked.
//! Any other input says an EBML header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: [u8; HEADER_LEN] = [0x1A, 0x45, 0xDF, 0xA3];
const READ: &str = "ebml";
const UNREAD: &str = "An EBML header was not read.";

/// Report `ebml` when `bytes` begins with the EBML magic.
/// The 4 magic bytes are the only bytes used.
/// Clusters are not walked.
pub fn webm_header(bytes: &[u8]) -> String {
    match magic_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn magic_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
