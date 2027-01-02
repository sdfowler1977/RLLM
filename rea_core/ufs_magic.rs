//! UFS2 magic.
//! A magic is read only when at least 4 bytes are present.
//! The u32 at offset 0 is 0x19540119 in either little-endian or big-endian byte order.
//! The filesystem is not mounted.
//! Any other input says a UFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC_OFF: usize = 0;
const UFS_MAGIC: u32 = 0x1954_0119;
const READ: &str = "ufs";
const UNREAD: &str = "A UFS header was not read.";

/// Report a UFS2 magic without mounting the filesystem.
/// Only the u32 at offset 0 is read, in either byte order, and only from a
/// buffer of at least 4 bytes.
pub fn ufs_magic(bytes: &[u8]) -> String {
    if header_matches(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_matches(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    let Some(word) = bytes.get(MAGIC_OFF..MAGIC_OFF + 4) else {
        return false;
    };
    let block = [word[0], word[1], word[2], word[3]];
    u32::from_le_bytes(block) == UFS_MAGIC || u32::from_be_bytes(block) == UFS_MAGIC
}
