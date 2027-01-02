//! AMI NVAR entry.
//! An entry begins with the ASCII signature NVAR.
//! The next little-endian u16 is the entry size.
//! A size of at least 8 that is not larger than the buffer is reported.
//! Nested defaults are not parsed.
//! Any other input says an NVAR entry was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE: &[u8; 4] = b"NVAR";
const MIN_SIZE: u16 = 8;
const UNREAD: &str = "An NVAR entry was not read.";

/// Report an AMI NVAR entry size from `bytes`.
/// The signature and size are the only fields used.
/// Nested defaults are not parsed.
pub fn nvram_entry(bytes: &[u8]) -> String {
    match entry_size(bytes) {
        Some(size) => {
            format!("NVAR entry size {size} bytes. Nested defaults were not parsed.")
        }
        None => UNREAD.to_string(),
    }
}

fn entry_size(bytes: &[u8]) -> Option<u16> {
    let signature = bytes.get(..SIGNATURE.len())?;
    if signature != SIGNATURE {
        return None;
    }
    let raw = bytes.get(4..6)?;
    let size = u16::from_le_bytes([raw[0], raw[1]]);
    if size < MIN_SIZE {
        return None;
    }
    if usize::from(size) > bytes.len() {
        return None;
    }
    Some(size)
}
