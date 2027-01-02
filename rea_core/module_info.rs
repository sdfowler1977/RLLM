//! NUL-separated module info.
//! Each record is an ASCII key=value pair ending at NUL.
//! At most 32 pairs are listed. A record longer than 128 bytes is skipped.
//! Records that are not ASCII key=value pairs are skipped.
//! The bytes are only read. They are not executed.
#![cfg_attr(not(test), allow(dead_code))]

use std::fmt::Write as _;

const SHOWN: usize = 32;
const STRING_LIMIT: usize = 128;
const ABSENT: &str = "Module info was not present.\nThe bytes were not executed.";
const UNEXECUTED: &str = "The bytes were not executed.";

/// List ASCII key=value pairs separated by NUL.
/// At most 32 pairs are listed. The bytes are not executed.
pub fn module_info(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    let mut offset = 0usize;
    let mut more = false;
    while offset < bytes.len() {
        let (record, next, bounded) = next_record(bytes, offset);
        offset = next;
        if !bounded {
            continue;
        }
        let Some(pair) = ascii_pair(record) else {
            continue;
        };
        if index >= SHOWN {
            more = true;
            break;
        }
        let _ = writeln!(out, "module info {index} {pair}");
        index += 1;
    }
    if index == 0 {
        return ABSENT.to_string();
    }
    if more {
        let _ = writeln!(out, "Later module info was not listed.");
    }
    out.push_str(UNEXECUTED);
    out
}

/// One NUL-separated record.
/// `bounded` is false when the record is longer than 128 bytes or has no end.
fn next_record(bytes: &[u8], offset: usize) -> (&[u8], usize, bool) {
    let rest = &bytes[offset..];
    if let Some(nul) = rest.iter().position(|byte| *byte == 0) {
        if nul <= STRING_LIMIT {
            return (&rest[..nul], offset + nul + 1, true);
        }
        return (&[], offset + nul + 1, false);
    }
    if rest.len() <= STRING_LIMIT {
        return (rest, bytes.len(), true);
    }
    (&[], bytes.len(), false)
}

/// `key=value` where key and value are printable ASCII.
/// The key is non-empty and contains no space. The value may be empty.
/// Split on the first `=`.
fn ascii_pair(record: &[u8]) -> Option<&str> {
    if record.is_empty() {
        return None;
    }
    let split = record.iter().position(|byte| *byte == b'=')?;
    if split == 0 {
        return None;
    }
    let key = &record[..split];
    let value = &record[split + 1..];
    if !key.iter().copied().all(is_key_byte) || !value.iter().copied().all(is_value_byte) {
        return None;
    }
    std::str::from_utf8(record).ok()
}

fn is_key_byte(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte) && byte != b'='
}

fn is_value_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}
