//! One USN_RECORD_V2 header from caller-supplied bytes.
//! A complete header reports the record length, major version, and file name.
//! An empty file name is "(empty)".
//! A short or incomplete buffer says the record was not read.
//! No live disk is opened.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER: usize = 60;
const UNREAD: &str = "The USN record was not read. No live disk was opened.";
const DISK: &str = "No live disk was opened.";

/// Read one USN_RECORD_V2 header from `bytes`.
/// The record length, major version, and file name are reported when that header is complete.
pub fn journal_record(bytes: &[u8]) -> String {
    match header(bytes) {
        Some((length, major, name)) => {
            format!("USN record length {length} major version {major} file name {name}. {DISK}")
        }
        None => UNREAD.to_string(),
    }
}

fn header(bytes: &[u8]) -> Option<(u32, u16, String)> {
    if bytes.len() < HEADER {
        return None;
    }
    let length = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?);
    let major = u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?);
    if major != 2 {
        return None;
    }
    let record = usize::try_from(length).ok()?;
    if record < HEADER || record > bytes.len() {
        return None;
    }
    let name_len = u16::from_le_bytes(bytes.get(56..58)?.try_into().ok()?) as usize;
    let name_off = u16::from_le_bytes(bytes.get(58..60)?.try_into().ok()?) as usize;
    if name_len % 2 != 0 || name_off < HEADER {
        return None;
    }
    let name_end = name_off.checked_add(name_len)?;
    if name_end > record {
        return None;
    }
    let name = if name_len == 0 {
        "(empty)".to_string()
    } else {
        let raw = bytes.get(name_off..name_end)?;
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).ok()?
    };
    Some((length, major, name))
}
