//! FAT32 filesystem type name.
//! A type name is read only when at least 90 bytes are present.
//! Bytes 82..90 are ASCII FAT32 followed by three spaces.
//! The volume is not mounted.
//! Any other input says a FAT32 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 90;
const TYPE_OFF: usize = 82;
const TYPE_NAME: &[u8; 8] = b"FAT32   ";
const READ: &str = "fat32";
const UNREAD: &str = "A FAT32 header was not read.";

/// Report a FAT32 type name without mounting the volume.
/// Only bytes 82..90 are read, and only from a buffer of at least 90 bytes.
pub fn fat32_type(bytes: &[u8]) -> String {
    if type_name(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn type_name(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(TYPE_OFF..TYPE_OFF + TYPE_NAME.len()) == Some(TYPE_NAME.as_slice())
}
