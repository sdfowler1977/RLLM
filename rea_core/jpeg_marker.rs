//! JPEG marker.
//! A header is read only when at least 4 bytes are present.
//! Bytes 0..3 are FF D8 FF, and byte 3 is neither 00 nor FF.
//! The marker is byte 3.
//! Scan data is not decoded.
//! Any other input says a JPEG header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 4;
const SOI: [u8; 3] = [0xFF, 0xD8, 0xFF];
const UNREAD: &str = "A JPEG header was not read.";

/// Report the JPEG marker from `bytes`.
/// The four-byte header fields above are the only bytes used.
/// Scan data is not decoded.
pub fn jpeg_marker(bytes: &[u8]) -> String {
    match marker_byte(bytes) {
        Some(marker) => format!("jpeg marker {marker:#x}"),
        None => UNREAD.to_string(),
    }
}

fn marker_byte(bytes: &[u8]) -> Option<u8> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SOI.len())? != SOI {
        return None;
    }
    let marker = header.get(3).copied()?;
    if marker == 0x00 || marker == 0xFF {
        return None;
    }
    Some(marker)
}
