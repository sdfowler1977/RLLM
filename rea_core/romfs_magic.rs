//! ROMFS magic.
//! A magic is read only when at least 8 bytes are present.
//! Bytes 0..8 are ASCII -rom1fs-.
//! The filesystem is not mounted.
//! Any other input says a ROMFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const MAGIC: &[u8; HEADER_LEN] = b"-rom1fs-";
const READ: &str = "romfs";
const UNREAD: &str = "A ROMFS header was not read.";

/// Report a ROMFS magic without mounting the filesystem.
/// Only bytes 0..8 are read, and only from a buffer of at least 8 bytes.
pub fn romfs_magic(bytes: &[u8]) -> String {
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
