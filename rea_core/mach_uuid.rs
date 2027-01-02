//! Mach-O uuid.
//! The first 16 bytes are 32 lowercase hex digits with no separators.
//! A shorter slice is reported and is not formatted.
//! The uuid was not checked.
#![cfg_attr(not(test), allow(dead_code))]

const UUID_LEN: usize = 16;
const SHORT: &str = "Mach-O uuid was shorter than 16 bytes. The uuid was not checked.";

/// Report a Mach-O uuid without checking it.
pub fn mach_uuid(bytes: &[u8]) -> String {
    if bytes.len() < UUID_LEN {
        return SHORT.to_string();
    }
    format!(
        "Mach-O uuid {}. The uuid was not checked.",
        hex_bytes(&bytes[..UUID_LEN])
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
