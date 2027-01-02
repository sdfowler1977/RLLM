//! BeFS superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII BFS1 or 1SFB.
//! The filesystem is not mounted.
//! Any other input says a BeFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const READ: &str = "befs";
const UNREAD: &str = "A BeFS header was not read.";

/// Report a BeFS magic without mounting the filesystem.
/// Only bytes 0..4 are read, and only from a buffer of at least 4 bytes.
pub fn befs_magic(bytes: &[u8]) -> String {
    match header_magic(bytes) {
        Some(b"BFS1") | Some(b"1SFB") => READ.to_string(),
        _ => UNREAD.to_string(),
    }
}

fn header_magic(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    bytes.get(..MIN_LEN)
}
