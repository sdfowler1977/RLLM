//! ReiserFS superblock magic.
//! A magic is read only when at least 65597 bytes are present.
//! Bytes 65588..65597 are ASCII ReIsErFs followed by a NUL, ReIsEr2Fs, or ReIsEr3Fs.
//! For the 8-byte form, byte 65596 is 0.
//! The filesystem is not mounted.
//! Any other input says a ReiserFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 65597;
const MAGIC_OFF: usize = 65588;
const MAGIC_FS: &[u8; 9] = b"ReIsErFs\0";
const MAGIC_2: &[u8; 9] = b"ReIsEr2Fs";
const MAGIC_3: &[u8; 9] = b"ReIsEr3Fs";
const READ_FS: &str = "reiserfs.";
const READ_2: &str = "reiserfs 2.";
const READ_3: &str = "reiserfs 3.";
const UNREAD: &str = "A ReiserFS header was not read.";

/// Report a ReiserFS superblock magic without mounting the filesystem.
/// Only bytes 65588..65597 are read, and only from a buffer of at least 65597 bytes.
pub fn reiser_magic(bytes: &[u8]) -> String {
    match superblock_magic(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn superblock_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    match bytes.get(MAGIC_OFF..MAGIC_OFF + 9)? {
        window if window == MAGIC_FS => Some(READ_FS),
        window if window == MAGIC_2 => Some(READ_2),
        window if window == MAGIC_3 => Some(READ_3),
        _ => None,
    }
}
