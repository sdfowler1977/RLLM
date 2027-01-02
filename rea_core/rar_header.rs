//! RAR archive header.
//! A header is read only when at least 7 bytes are present.
//! Bytes 0..6 are ASCII Rar! followed by 1A 07.
//! Byte 6 is 0 for RAR 4 and 1 for RAR 5.
//! The archive is not extracted.
//! Any other input says a RAR header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 7;
const SIGNATURE: [u8; 6] = *b"Rar!\x1a\x07";
const RAR4: u8 = 0;
const RAR5: u8 = 1;
const LABEL_RAR4: &str = "rar 4";
const LABEL_RAR5: &str = "rar 5";
const UNREAD: &str = "A RAR header was not read.";

/// Report `rar 4` or `rar 5` from `bytes`.
/// The 7-byte header fields above are the only bytes used.
/// The archive is not extracted.
pub fn rar_header(bytes: &[u8]) -> String {
    match format_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn format_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    match header.get(6).copied()? {
        RAR4 => Some(LABEL_RAR4),
        RAR5 => Some(LABEL_RAR5),
        _ => None,
    }
}
