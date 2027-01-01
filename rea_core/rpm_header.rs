//! RPM lead.
//! A lead is read only when at least 6 bytes are present.
//! Bytes 0..4 are ED AB EE DB.
//! Byte 4 is the major version and byte 5 is the minor version.
//! Both may be any value.
//! The payload is not extracted.
//! Any other input says an RPM header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 6;
const MAGIC: [u8; 4] = [0xED, 0xAB, 0xEE, 0xDB];
const UNREAD: &str = "An RPM header was not read.";

/// Report the RPM major and minor version from `bytes`.
/// The six-byte lead fields above are the only bytes used.
/// The payload is not extracted.
pub fn rpm_header(bytes: &[u8]) -> String {
    match lead_version(bytes) {
        Some((major, minor)) => format!("rpm {major}.{minor}"),
        None => UNREAD.to_string(),
    }
}

fn lead_version(bytes: &[u8]) -> Option<(u8, u8)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let major = header.get(4).copied()?;
    let minor = header.get(5).copied()?;
    Some((major, minor))
}
