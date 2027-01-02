//! SquashFS magic.
//! A magic is read only when at least 4 bytes are present.
//! Bytes 0..4 are ASCII hsqs for little-endian or sqsh for big-endian.
//! The filesystem is not unpacked.
//! Any other input says a SquashFS header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const LITTLE: &[u8; HEADER_LEN] = b"hsqs";
const BIG: &[u8; HEADER_LEN] = b"sqsh";
const UNREAD: &str = "A SquashFS header was not read.";

/// Report little-endian or big-endian from the four-byte magic in `bytes`.
/// Those four bytes are the only bytes used.
/// The filesystem is not unpacked.
pub fn squash_magic(bytes: &[u8]) -> String {
    match endian(bytes) {
        Some(kind) => format!("squash {kind}."),
        None => UNREAD.to_string(),
    }
}

fn endian(bytes: &[u8]) -> Option<&'static str> {
    let magic = bytes.get(..HEADER_LEN)?;
    if magic == LITTLE {
        Some("little")
    } else if magic == BIG {
        Some("big")
    } else {
        None
    }
}
