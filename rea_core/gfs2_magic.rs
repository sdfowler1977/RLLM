//! GFS2 superblock magic.
//! A magic is read only when at least 65540 bytes are present.
//! The little-endian u32 at offset 65536 is 0x01161970.
//! The filesystem is not mounted.
//! Any other input says a GFS2 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 65540;
const MAGIC_OFF: usize = 65536;
const GFS2_MAGIC: u32 = 0x0116_1970;
const READ: &str = "gfs2";
const UNREAD: &str = "A GFS2 header was not read.";

/// Report a GFS2 superblock magic without mounting the filesystem.
/// Only the little-endian u32 at offset 65536 is read, and only from a buffer
/// of at least 65540 bytes.
pub fn gfs2_magic(bytes: &[u8]) -> String {
    if header_magic(bytes) == Some(GFS2_MAGIC) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_magic(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    let word = bytes.get(MAGIC_OFF..MAGIC_OFF + 4)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}
