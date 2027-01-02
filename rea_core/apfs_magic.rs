//! APFS container magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII NXSB.
//! The container is not mounted.
//! Any other input says an APFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4;
const MAGIC_OFF: usize = 0;
const MAGIC: &[u8; 4] = b"NXSB";
const READ: &str = "apfs";
const UNREAD: &str = "An APFS header was not read.";

/// Report an APFS container magic without mounting the container.
/// Only bytes 0..4 are read, and only from a buffer of at least 4 bytes.
pub fn apfs_magic(bytes: &[u8]) -> String {
    if container_magic(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn container_magic(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(MAGIC_OFF..MAGIC_OFF + MAGIC.len()) == Some(MAGIC.as_slice())
}
