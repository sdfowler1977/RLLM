//! XFS superblock magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII XFSB.
//! The filesystem is not mounted.
//! Any other input says an XFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC_OFF: usize = 0;
const MAGIC: &[u8; 4] = b"XFSB";
const READ: &str = "xfs";
const UNREAD: &str = "An XFS header was not read.";

/// Report an XFS superblock magic without mounting the filesystem.
/// Only bytes 0..4 are read, and only from a buffer of at least 4 bytes.
pub fn xfs_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn superblock_magic(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(MAGIC_OFF..MAGIC_OFF + MAGIC.len()) == Some(MAGIC.as_slice())
}
