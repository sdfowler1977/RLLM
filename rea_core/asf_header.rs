//! ASF header.
//! A header is read only when at least 16 bytes are present.
//! Those bytes are 30 26 B2 75 8E 66 CF 11 A6 D9 00 AA 00 62 CE 6C.
//! Objects are not walked.
//! Any other input says an ASF header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 16;
const MAGIC: [u8; HEADER_LEN] = [
    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];
const READ: &str = "asf";
const UNREAD: &str = "An ASF header was not read.";

/// Report `asf` when `bytes` begins with the ASF header marker.
/// The 16 marker bytes are the only bytes used.
/// Objects are not walked.
pub fn asf_header(bytes: &[u8]) -> String {
    match marker_label(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn marker_label(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != MAGIC {
        return None;
    }
    Some(READ)
}
