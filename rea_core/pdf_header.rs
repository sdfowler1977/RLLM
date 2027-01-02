//! PDF header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..5 are ASCII %PDF-.
//! Bytes 5..8 are a digit, a dot, and a digit.
//! The document is not parsed.
//! Any other input says a PDF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const SIGNATURE: &[u8] = b"%PDF-";
const UNREAD: &str = "A PDF header was not read.";

/// Report `pdf {major}.{minor}` when `bytes` begins with a PDF header.
/// The 8 header bytes are the only bytes used.
/// The document is not parsed.
pub fn pdf_header(bytes: &[u8]) -> String {
    match version_label(bytes) {
        Some(label) => label,
        None => UNREAD.to_string(),
    }
}

fn version_label(bytes: &[u8]) -> Option<String> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let major = *header.get(5)?;
    let dot = *header.get(6)?;
    let minor = *header.get(7)?;
    if !major.is_ascii_digit() || dot != b'.' || !minor.is_ascii_digit() {
        return None;
    }
    Some(format!("pdf {}.{}", major as char, minor as char))
}
