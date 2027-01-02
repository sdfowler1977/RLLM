//! JFS superblock magic.
//! A magic is read only when at least 32772 bytes are present.
//! Bytes 32768..32772 are ASCII JFS1.
//! The filesystem is not mounted.
//! Any other input says a JFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 32772;
const MAGIC_OFF: usize = 32768;
const MAGIC: &[u8; 4] = b"JFS1";
const READ: &str = "jfs";
const UNREAD: &str = "A JFS header was not read.";

/// Report a JFS superblock magic without mounting the filesystem.
/// Only bytes 32768..32772 are read, and only from a buffer of at least 32772 bytes.
pub fn jfs_magic(bytes: &[u8]) -> String {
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
