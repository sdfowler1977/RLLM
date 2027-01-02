//! NILFS2 superblock magic.
//! A magic is read only when at least 1026 bytes are present.
//! The little-endian u16 at offset 1024 is 0x3434.
//! The filesystem is not mounted.
//! Any other input says a NILFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1026;
const MAGIC_OFF: usize = 1024;
const NILFS_MAGIC: u16 = 0x3434;
const READ: &str = "nilfs";
const UNREAD: &str = "A NILFS header was not read.";

/// Report a NILFS2 superblock magic without mounting the filesystem.
/// Only the little-endian u16 at offset 1024 is read, and only from a buffer
/// of at least 1026 bytes.
pub fn nilfs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(NILFS_MAGIC) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn superblock_magic(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let pair = bytes.get(MAGIC_OFF..MAGIC_OFF + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}
