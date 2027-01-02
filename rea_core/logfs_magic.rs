//! LogFS superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! The little-endian u32 at offset 0 is 0x7A3A8E5C.
//! The filesystem is not mounted.
//! Any other input says a LogFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC_OFF: usize = 0;
const LOGFS_MAGIC: u32 = 0x7A3A_8E5C;
const READ: &str = "logfs";
const UNREAD: &str = "A LogFS header was not read.";

/// Report a LogFS superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 0 is read, and only from a buffer
/// of at least 4 bytes.
pub fn logfs_magic(bytes: &[u8]) -> String {
    if header_magic(bytes) == Some(LOGFS_MAGIC) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_magic(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let word = bytes.get(MAGIC_OFF..MAGIC_OFF + 4)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}
