//! EROFS superblock magic.
//! A magic is read only when at least 1028 bytes are present.
//! The little-endian u32 at offset 1024 is 0xE0F5E1E2.
//! The filesystem is not mounted.
//! Any other input says an EROFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1028;
const MAGIC_OFF: usize = 1024;
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const READ: &str = "erofs";
const UNREAD: &str = "An EROFS header was not read.";

/// Report an EROFS superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 1024 is read, and only from a buffer
/// of at least 1028 bytes.
pub fn erofs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(EROFS_MAGIC) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn superblock_magic(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let word = bytes.get(MAGIC_OFF..MAGIC_OFF + 4)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}
