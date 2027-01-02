//! Unix ar signature.
//! A signature is read only when at least 8 bytes are present.
//! Bytes 0..8 are the ASCII bytes of !<arch> followed by a newline.
//! Members are not extracted.
//! Any other input says an ar header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 8;
const MAGIC: [u8; 8] = [0x21, 0x3C, 0x61, 0x72, 0x63, 0x68, 0x3E, 0x0A];
const READ: &str = "ar";
const UNREAD: &str = "An ar header was not read.";

/// Report a Unix ar signature.
/// Only bytes 0..8 are read, and only from a buffer of at least 8 bytes.
/// Members are not extracted.
pub fn ar_magic(bytes: &[u8]) -> String {
    if header_matches(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn header_matches(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    let Some(word) = bytes.get(..MIN_LEN) else {
        return false;
    };
    word == MAGIC
}
