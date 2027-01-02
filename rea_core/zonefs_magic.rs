//! zonefs superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII SFOZ.
//! The filesystem is not mounted.
//! Any other input says a zonefs header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: &[u8; HEADER_LEN] = b"SFOZ";
const READ: &str = "zonefs";
const UNREAD: &str = "A zonefs header was not read.";

/// Report a zonefs superblock magic without mounting the filesystem.
/// Only bytes 0..4 are read, and only from a buffer of at least 4 bytes.
pub fn zonefs_magic(bytes: &[u8]) -> String {
    if magic_matches(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn magic_matches(bytes: &[u8]) -> bool {
    match bytes.get(..HEADER_LEN) {
        Some(head) => head == MAGIC && head.is_ascii(),
        None => false,
    }
}
