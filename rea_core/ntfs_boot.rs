//! NTFS boot sector OEM name.
//! An OEM name is read only when at least 11 bytes are present.
//! Bytes 3..11 are the ASCII name NTFS followed by four spaces.
//! The volume is not mounted.
//! Any other input says an NTFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 11;
const OEM_OFF: usize = 3;
const OEM_NAME: &[u8; 8] = b"NTFS    ";
const READ: &str = "ntfs. The volume is not mounted.";
const UNREAD: &str = "An NTFS header was not read.";

/// Report an NTFS boot sector OEM name without mounting the volume.
/// Only bytes 3..11 are read, and only from a buffer of at least 11 bytes.
pub fn ntfs_boot(bytes: &[u8]) -> String {
    if oem_name(bytes) == Some(OEM_NAME.as_slice()) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn oem_name(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    bytes.get(OEM_OFF..OEM_OFF + OEM_NAME.len())
}
