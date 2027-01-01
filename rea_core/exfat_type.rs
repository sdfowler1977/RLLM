//! exFAT filesystem type name.
//! A type name is read only when at least 11 bytes are present.
//! Bytes 3..11 are ASCII EXFAT followed by three spaces.
//! The volume is not mounted.
//! Any other input says an exFAT header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 11;
const TYPE_OFF: usize = 3;
const TYPE_NAME: &[u8; 8] = b"EXFAT   ";
const READ: &str = "exfat";
const UNREAD: &str = "An exFAT header was not read.";

/// Report an exFAT type name without mounting the volume.
/// Only bytes 3..11 are read, and only from a buffer of at least 11 bytes.
pub fn exfat_type(bytes: &[u8]) -> String {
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
