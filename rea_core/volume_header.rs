//! UEFI firmware volume header.
//! The ASCII signature `_FVH` is at offset 40.
//! The volume length is a little-endian u64 at offset 32.
//! A length of at least 64 is reported.
//! File bodies are not extracted.
//! Any other input says a firmware volume was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE_AT: usize = 40;
const LENGTH_AT: usize = 32;
const SIGNATURE: &[u8; 4] = b"_FVH";
const MIN_LENGTH: u64 = 64;
const UNREAD: &str = "A firmware volume was not read.";

/// Report a firmware volume length from `bytes`.
/// The signature and length fields are the only bytes used.
/// File bodies are not extracted.
pub fn volume_header(bytes: &[u8]) -> String {
    match declared_length(bytes) {
        Some(length) => {
            format!("Firmware volume length {length} bytes. File bodies were not extracted.")
        }
        None => UNREAD.to_string(),
    }
}

fn declared_length(bytes: &[u8]) -> Option<u64> {
    let signature = bytes.get(SIGNATURE_AT..SIGNATURE_AT + SIGNATURE.len())?;
    if signature != SIGNATURE {
        return None;
    }
    let raw = bytes.get(LENGTH_AT..LENGTH_AT + 8)?;
    let length = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    if length < MIN_LENGTH {
        return None;
    }
    Some(length)
}
