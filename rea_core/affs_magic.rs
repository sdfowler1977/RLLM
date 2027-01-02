//! AFFS boot block magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..3 are ASCII DOS and byte 3 is 0 through 5.
//! The filesystem is not mounted.
//! Any other input says an AFFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const PREFIX: &[u8; 3] = b"DOS";
const TYPE_MAX: u8 = 5;
const READ: &str = "affs";
const UNREAD: &str = "An AFFS header was not read.";

/// Report an AFFS magic without mounting the filesystem.
/// Only bytes 0..3 and byte 3 are read, and only from a buffer of at least 4 bytes.
pub fn affs_magic(bytes: &[u8]) -> String {
    if header_matches(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_matches(bytes: &[u8]) -> bool {
    let Some(head) = bytes.get(..MIN_LEN) else {
        return false;
    };
    let prefix = &head[..3];
    prefix == PREFIX && prefix.is_ascii() && head[3] <= TYPE_MAX
}
