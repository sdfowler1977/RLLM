//! FAT12 and FAT16 filesystem type names.
//! A type name is read only when at least 62 bytes are present.
//! Bytes 54..62 are ASCII FAT12 followed by three spaces,
//! or ASCII FAT16 followed by three spaces.
//! The volume is not mounted.
//! Any other input says a FAT header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 62;
const TYPE_OFF: usize = 54;
const FAT12_NAME: &[u8; 8] = b"FAT12   ";
const FAT16_NAME: &[u8; 8] = b"FAT16   ";
const FAT12_READ: &str = "fat12";
const FAT16_READ: &str = "fat16";
const UNREAD: &str = "A FAT header was not read.";

/// Report a FAT12 or FAT16 type name without mounting the volume.
/// Only bytes 54..62 are read, and only from a buffer of at least 62 bytes.
pub fn fat16_type(bytes: &[u8]) -> String {
    match type_name(bytes) {
        Some(name) => name.to_string(),
        None => UNREAD.to_string(),
    }
}

fn type_name(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    match bytes.get(TYPE_OFF..TYPE_OFF + FAT12_NAME.len()) {
        Some(field) if field == FAT12_NAME.as_slice() => Some(FAT12_READ),
        Some(field) if field == FAT16_NAME.as_slice() => Some(FAT16_READ),
        _ => None,
    }
}
