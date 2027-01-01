//! Multi-stream file header.
//! The header begins with the 32-byte MSF 7.00 signature.
//! The next little-endian u32 is the page size.
//! Page sizes 512, 1024, 2048, and 4096 are reported.
//! Streams are not walked.
//! Any other input says an MSF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const UNREAD: &str = "An MSF header was not read.";

/// Report an MSF page size from `bytes`.
/// The signature and page size are the only fields used.
/// Streams are not walked.
pub fn msf_header(bytes: &[u8]) -> String {
    match page_size(bytes) {
        Some(size) => format!("MSF page size {size} bytes. Streams were not walked."),
        None => UNREAD.to_string(),
    }
}

fn page_size(bytes: &[u8]) -> Option<u32> {
    let signature = bytes.get(..SIGNATURE.len())?;
    if signature != SIGNATURE {
        return None;
    }
    let raw = bytes.get(SIGNATURE.len()..SIGNATURE.len() + 4)?;
    let size = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    match size {
        512 | 1024 | 2048 | 4096 => Some(size),
        _ => None,
    }
}
