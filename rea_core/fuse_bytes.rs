//! Fuse wire bytes.
//! A record begins with sentinel bytes 64 66 75 73 65 65 64 3f.
//! The next 32 bytes are shown as lowercase hex.
//! A missing sentinel means the fuse bytes were not present.
//! The application is not launched.
#![cfg_attr(not(test), allow(dead_code))]

const SENTINEL: [u8; 8] = [0x64, 0x66, 0x75, 0x73, 0x65, 0x65, 0x64, 0x3f];
const WIRE: usize = 32;
const MISSING: &str = "The fuse bytes were not present.";

/// Report fuse wire bytes that begin with the sentinel.
/// The application is not launched.
pub fn fuse_bytes(bytes: &[u8]) -> String {
    match wire(bytes) {
        Some(wire) if wire.is_empty() => {
            "Fuse bytes. The application was not launched.".to_string()
        }
        Some(wire) => format!(
            "Fuse bytes {}. The application was not launched.",
            hex_bytes(wire)
        ),
        None => MISSING.to_string(),
    }
}

fn wire(bytes: &[u8]) -> Option<&[u8]> {
    if !bytes.starts_with(&SENTINEL) {
        return None;
    }
    let start = SENTINEL.len();
    let take = bytes.len().saturating_sub(start).min(WIRE);
    Some(&bytes[start..start + take])
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}
