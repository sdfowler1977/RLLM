//! XiaFS superblock magic.
//! A magic is read only when at least 1046 bytes are present.
//! The little-endian u32 at offset 1042 is 0x012FD16D.
//! The filesystem is not mounted.
//! Any other input says a XiaFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1046;
const MAGIC_OFF: usize = 1042;
const XIAFS_MAGIC: u32 = 0x012F_D16D;
const READ: &str = "xiafs";
const UNREAD: &str = "A XiaFS header was not read.";

/// Report a XiaFS superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 1042 is read, and only from a buffer
/// of at least 1046 bytes.
pub fn xiafs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(XIAFS_MAGIC) {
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
