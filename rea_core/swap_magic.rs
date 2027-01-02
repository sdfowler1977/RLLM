//! Linux swap signature.
//! A signature is read only when at least 4096 bytes are present.
//! Bytes 4086..4096 are ASCII SWAPSPACE2.
//! The swap area is not activated.
//! Any other input says a swap header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 4096;
const MAGIC_OFF: usize = 4086;
const MAGIC: &[u8; 10] = b"SWAPSPACE2";
const READ: &str = "swap. The swap area is not activated.";
const UNREAD: &str = "A swap header was not read.";

/// Report a Linux swap signature from `bytes`.
/// Bytes 4086..4096 are the only bytes used.
/// The swap area is not activated.
pub fn swap_magic(bytes: &[u8]) -> String {
    match swap_space(bytes) {
        Some(text) => text.to_string(),
        None => UNREAD.to_string(),
    }
}

fn swap_space(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    if bytes.get(MAGIC_OFF..MAGIC_OFF + MAGIC.len())? != MAGIC.as_slice() {
        return None;
    }
    Some(READ)
}
