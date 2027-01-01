//! OCFS2 signature.
//! A signature is read only when at least 6 bytes are present.
//! Bytes 0..6 are ASCII OCFSV2.
//! The filesystem is not mounted.
//! Any other input says an OCFS2 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 6;
const MAGIC_OFF: usize = 0;
const MAGIC: &[u8; 6] = b"OCFSV2";
const READ: &str = "ocfs2";
const UNREAD: &str = "An OCFS2 header was not read.";

/// Report an OCFS2 signature without mounting the filesystem.
/// Only bytes 0..6 are read, and only from a buffer of at least 6 bytes.
pub fn ocfs_magic(bytes: &[u8]) -> String {
    if signature(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn signature(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(MAGIC_OFF..MAGIC_OFF + MAGIC.len()) == Some(MAGIC.as_slice())
}
