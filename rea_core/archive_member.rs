//! System V archive member name.
//! An archive begins with the eight bytes !<arch>\n.
//! The first member header is 60 bytes at offset 8.
//! The name is the first 16 bytes of that header, trimmed of trailing spaces.
//! A printable ASCII name is reported.
//! The member body is not extracted.
//! Any other input says an archive member was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: &[u8; 8] = b"!<arch>\n";
const HEADER_AT: usize = 8;
const HEADER_LEN: usize = 60;
const NAME_LEN: usize = 16;
const UNREAD: &str = "An archive member was not read.";

/// Report the first System V archive member name from `bytes`.
/// The name is the first 16 header bytes, trimmed of trailing spaces.
/// The member body is not extracted.
pub fn archive_member(bytes: &[u8]) -> String {
    match member_name(bytes) {
        Some(name) => format!("Archive member {name}. The member body was not extracted."),
        None => UNREAD.to_string(),
    }
}

fn member_name(bytes: &[u8]) -> Option<String> {
    if bytes.get(..MAGIC.len())? != MAGIC.as_slice() {
        return None;
    }
    let header_end = HEADER_AT.checked_add(HEADER_LEN)?;
    let _header = bytes.get(HEADER_AT..header_end)?;
    let field = bytes.get(HEADER_AT..HEADER_AT + NAME_LEN)?;
    if !field.iter().copied().all(is_printable_ascii) {
        return None;
    }
    let end = match field.iter().rposition(|byte| *byte != b' ') {
        Some(index) => index + 1,
        None => 0,
    };
    let name = std::str::from_utf8(&field[..end]).ok()?;
    Some(name.to_string())
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}
