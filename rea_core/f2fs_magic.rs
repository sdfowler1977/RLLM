//! F2FS superblock magic.
//! A magic is read only when at least 1028 bytes are present.
//! The little-endian u32 at offset 1024 is 0xF2F52010.
//! The filesystem is not mounted.
//! Any other input says an F2FS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1028;
const MAGIC_OFF: usize = 1024;
const F2FS_MAGIC: u32 = 0xF2F5_2010;
const READ: &str = "f2fs";
const UNREAD: &str = "An F2FS header was not read.";

/// Report an F2FS superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 1024 is read, and only from a buffer
/// of at least 1028 bytes.
pub fn f2fs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(F2FS_MAGIC) {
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
