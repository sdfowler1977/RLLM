//! ext superblock magic.
//! A magic is read only when at least 1082 bytes are present.
//! The little-endian u16 at offset 1080 is 0xEF53.
//! The filesystem is not mounted.
//! Any other input says an ext header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1082;
const MAGIC_OFF: usize = 1080;
const EXT_MAGIC: u16 = 0xEF53;
const READ: &str = "ext superblock. The filesystem is not mounted.";
const UNREAD: &str = "An ext header was not read.";

/// Report an ext superblock magic without mounting the filesystem.
/// Only the little-endian u16 at offset 1080 is read, and only from a buffer
/// of at least 1082 bytes.
pub fn ext_magic(bytes: &[u8]) -> String {
    if superblock_magic(bytes) == Some(EXT_MAGIC) {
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
