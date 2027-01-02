//! System V superblock magic.
//! A magic is read only when at least 2044 bytes are present.
//! The little-endian u32 at offset 2040 is 0x012FF7B4, 0x012FF7B5, or 0x012FF7B6.
//! The filesystem is not mounted.
//! Any other input says a SysV header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 2044;
const MAGIC_OFF: usize = 2040;
const MAGIC_F7B4: u32 = 0x012F_F7B4;
const MAGIC_F7B5: u32 = 0x012F_F7B5;
const MAGIC_F7B6: u32 = 0x012F_F7B6;
const READ: &str = "sysv";
const UNREAD: &str = "A SysV header was not read.";

/// Report a System V superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 2040 is read, and only from a buffer
/// of at least 2044 bytes.
pub fn sysv_magic(bytes: &[u8]) -> String {
    match superblock_magic(bytes) {
        Some(MAGIC_F7B4) | Some(MAGIC_F7B5) | Some(MAGIC_F7B6) => READ.to_string(),
        _ => UNREAD.to_string(),
    }
}

fn superblock_magic(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let word = bytes.get(MAGIC_OFF..MAGIC_OFF + 4)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}
