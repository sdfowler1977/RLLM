//! CodeView RSDS record.
//! A record begins with the ASCII bytes RSDS.
//! Bytes 4 through 20 are a 16-byte GUID.
//! Bytes 20 through 24 are a little-endian age.
//! The rest is a NUL-terminated PDB path.
//! The path and the age are reported.
//! The path is not opened.
//! Any other input says a CodeView path was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE: &[u8; 4] = b"RSDS";
const GUID_AT: usize = 4;
const GUID_LEN: usize = 16;
const AGE_AT: usize = 20;
const PATH_AT: usize = 24;
const UNREAD: &str = "A CodeView path was not read.";

/// Report a CodeView PDB path and age from `bytes`.
/// The path is the NUL-terminated ASCII text that follows the age.
/// The path is not opened.
pub fn rsds_path(bytes: &[u8]) -> String {
    match path_and_age(bytes) {
        Some((path, age)) => {
            format!("CodeView path {path} age {age}. The path was not opened.")
        }
        None => UNREAD.to_string(),
    }
}

fn path_and_age(bytes: &[u8]) -> Option<(String, u32)> {
    if bytes.get(..SIGNATURE.len())? != SIGNATURE.as_slice() {
        return None;
    }
    let _guid = bytes.get(GUID_AT..GUID_AT + GUID_LEN)?;
    let raw = bytes.get(AGE_AT..PATH_AT)?;
    let age = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let rest = bytes.get(PATH_AT..)?;
    let nul = rest.iter().position(|byte| *byte == 0)?;
    if nul == 0 {
        return None;
    }
    let path = rest.get(..nul)?;
    if !path.is_ascii() {
        return None;
    }
    let text = std::str::from_utf8(path).ok()?;
    Some((text.to_string(), age))
}
