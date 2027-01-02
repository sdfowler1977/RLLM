//! JFFS2 node magic.
//! A magic is read only when at least 2 bytes are present.
//! The little-endian u16 at offset 0 is 0x1985.
//! The filesystem is not mounted.
//! Any other input says a JFFS2 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 2;
const MAGIC_OFF: usize = 0;
const JFFS2_MAGIC: u16 = 0x1985;
const READ: &str = "jffs2";
const UNREAD: &str = "A JFFS2 header was not read.";

/// Report a JFFS2 node magic without mounting the filesystem.
/// Only the little-endian u16 at offset 0 is read, and only from a buffer
/// of at least 2 bytes.
pub fn jffs2_magic(bytes: &[u8]) -> String {
    if node_magic(bytes) == Some(JFFS2_MAGIC) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn node_magic(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let word = bytes.get(MAGIC_OFF..MAGIC_OFF + 2)?;
    Some(u16::from_le_bytes([word[0], word[1]]))
}
