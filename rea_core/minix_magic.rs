//! Minix superblock magic.
//! A magic is read only when at least 1042 bytes are present.
//! The little-endian u16 at offset 1040 is 0x137F or 0x138F.
//! The filesystem is not mounted.
//! Any other input says a Minix header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1042;
const MAGIC_OFF: usize = 1040;
const MAGIC_137F: u16 = 0x137F;
const MAGIC_138F: u16 = 0x138F;
const READ: &str = "minix";
const UNREAD: &str = "A Minix header was not read.";

/// Report a Minix superblock magic without mounting the filesystem.
/// Only the little-endian u16 at offset 1040 is read, and only from a buffer
/// of at least 1042 bytes.
pub fn minix_magic(bytes: &[u8]) -> String {
    match superblock_magic(bytes) {
        Some(MAGIC_137F) | Some(MAGIC_138F) => READ.to_string(),
        _ => UNREAD.to_string(),
    }
}

fn superblock_magic(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let pair = bytes.get(MAGIC_OFF..MAGIC_OFF + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}
