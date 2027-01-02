//! QNX6 superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII QNX6.
//! The filesystem is not mounted.
//! Any other input says a QNX6 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const MAGIC: &[u8; HEADER_LEN] = b"QNX6";
const READ: &str = "qnx6";
const UNREAD: &str = "A QNX6 header was not read.";

/// Report a QNX6 superblock magic without mounting the filesystem.
/// Only bytes 0..4 are read, and only from a buffer of at least 4 bytes.
pub fn qnx6_magic(bytes: &[u8]) -> String {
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
