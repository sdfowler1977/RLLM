//! HPFS superblock magic.
//! A magic is read only when at least 8196 bytes are present.
//! The little-endian u32 at offset 8192 is 0xF995E849.
//! The filesystem is not mounted.
//! Any other input says an HPFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 8196;
const MAGIC_OFF: usize = 8192;
const HPFS_MAGIC: u32 = 0xF995_E849;
const READ: &str = "hpfs";
const UNREAD: &str = "An HPFS header was not read.";

/// Report an HPFS superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 8192 is read, and only from a buffer
/// of at least 8196 bytes.
pub fn hpfs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(HPFS_MAGIC) {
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
