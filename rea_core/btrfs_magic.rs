//! btrfs superblock magic.
//! A magic is read only when at least 65544 bytes are present.
//! Bytes 65536..65544 are ASCII _BHRfS_M.
//! The filesystem is not mounted.
//! Any other input says a btrfs header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 65544;
const MAGIC_OFF: usize = 65536;
const MAGIC: &[u8; 8] = b"_BHRfS_M";
const READ: &str = "btrfs";
const UNREAD: &str = "A btrfs header was not read.";

/// Report a btrfs superblock magic without mounting the filesystem.
/// Only bytes 65536..65544 are read, and only from a buffer of at least 65544 bytes.
pub fn btrfs_magic(bytes: &[u8]) -> String {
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
