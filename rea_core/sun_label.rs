//! Sun disk label.
//! A label is read only when at least 2 bytes are present.
//! The big-endian u16 at offset 0 is 0xDABE.
//! Partition entries are not walked.
//! Any other input says a Sun label was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 2;
const MAGIC: u16 = 0xDABE;
const READ: &str = "sun label";
const UNREAD: &str = "A Sun label was not read.";

/// Report a Sun disk label from `bytes`.
/// Only the big-endian u16 at offset 0 is read, and only from a buffer of at least 2 bytes.
/// Partition entries are not walked.
pub fn sun_label(bytes: &[u8]) -> String {
    if magic(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn magic(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    let word = match bytes.get(0..2) {
        Some(pair) => [pair[0], pair[1]],
        None => return false,
    };
    u16::from_be_bytes(word) == MAGIC
}
