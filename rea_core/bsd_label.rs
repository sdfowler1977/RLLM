//! BSD disk label.
//! A label is read only when at least 4 bytes are present.
//! The little-endian u32 at offset 0 is 0x82564557.
//! Partition entries are not walked.
//! Any other input says a BSD label was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC: u32 = 0x8256_4557;
const READ: &str = "bsd label";
const UNREAD: &str = "A BSD label was not read.";

/// Report a BSD disk label from `bytes`.
/// Only the little-endian u32 at offset 0 is read, and only from a buffer of at least 4 bytes.
/// Partition entries are not walked.
pub fn bsd_label(bytes: &[u8]) -> String {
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
    let word = match bytes.get(0..4) {
        Some(quad) => [quad[0], quad[1], quad[2], quad[3]],
        None => return false,
    };
    u32::from_le_bytes(word) == MAGIC
}
