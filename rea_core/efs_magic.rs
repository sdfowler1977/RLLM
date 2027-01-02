//! SGI EFS superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! The big-endian u32 at offset 0 is 0x00072959.
//! The filesystem is not mounted.
//! Any other input says an EFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC_OFF: usize = 0;
const EFS_MAGIC: u32 = 0x0007_2959;
const READ: &str = "efs";
const UNREAD: &str = "An EFS header was not read.";

/// Report an EFS superblock magic without mounting the filesystem.
/// Only the big-endian u32 at offset 0 is read, and only from a buffer
/// of at least 4 bytes.
pub fn efs_magic(bytes: &[u8]) -> String {
    if header_magic(bytes) == Some(EFS_MAGIC) {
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
    Some(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
}
