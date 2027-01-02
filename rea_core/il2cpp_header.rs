//! Metadata header.
//! The first four bytes are the little-endian magic 0xFAB11BAF.
//! The next four bytes are a little-endian version.
//! Versions 24 through 39 inclusive are reported.
//! Any other input says the metadata header was not read.
//! String and type tables are not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: u32 = 0xFAB1_1BAF;
const VERSION_MIN: i32 = 24;
const VERSION_MAX: i32 = 39;
const UNREAD: &str = "The metadata header was not read.";

/// Report a metadata version from the first eight header bytes.
/// Versions 24 through 39 inclusive are reported.
/// Any other input says the metadata header was not read.
/// String and type tables are not read.
pub fn il2cpp_header(bytes: &[u8]) -> String {
    match version(bytes) {
        Some(version) => {
            format!("metadata version {version}. String and type tables were not read.")
        }
        None => UNREAD.to_string(),
    }
}

fn version(bytes: &[u8]) -> Option<i32> {
    let magic = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    if magic != MAGIC {
        return None;
    }
    let version = i32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?);
    if (VERSION_MIN..=VERSION_MAX).contains(&version) {
        Some(version)
    } else {
        None
    }
}
