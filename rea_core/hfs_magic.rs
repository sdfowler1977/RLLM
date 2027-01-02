//! HFS volume magic.
//! A magic is read only when at least 1026 bytes are present.
//! Bytes 1024..1026 are ASCII BD or H+.
//! The volume is not mounted.
//! Any other input says an HFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 1026;
const MAGIC_OFF: usize = 1024;
const READ_BD: &str = "hfs.";
const READ_PLUS: &str = "hfs plus.";
const UNREAD: &str = "An HFS header was not read.";

/// Report an HFS magic without mounting the volume.
/// Only bytes 1024..1026 are read, and only from a buffer of at least 1026 bytes.
pub fn hfs_magic(bytes: &[u8]) -> String {
    match volume_magic(bytes) {
        Some(b"BD") => READ_BD.to_string(),
        Some(b"H+") => READ_PLUS.to_string(),
        _ => UNREAD.to_string(),
    }
}

fn volume_magic(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    bytes.get(MAGIC_OFF..MAGIC_OFF + 2)
}
