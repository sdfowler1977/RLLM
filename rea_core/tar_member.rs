//! ustar member name.
//! A member is read only when the buffer holds at least 263 bytes.
//! Bytes 257 through 261 are the ASCII magic ustar.
//! Byte 262 is NUL or an ASCII space.
//! The name is the first 100 bytes with trailing NUL and space bytes removed.
//! That name is non-empty printable ASCII and does not contain NUL.
//! The member body is not extracted.
//! Any other input says a tar member was not read.
#![cfg_attr(not(test), allow(dead_code))]

const NAME_LEN: usize = 100;
const MAGIC_AT: usize = 257;
const MAGIC: &[u8; 5] = b"ustar";
const HEADER_LEN: usize = 263;
const UNREAD: &str = "A tar member was not read.";

/// Report the ustar member name from `bytes`.
/// Trailing NUL and space bytes in the 100-byte name field are removed.
/// The member body is not extracted.
pub fn tar_member(bytes: &[u8]) -> String {
    match member_name(bytes) {
        Some(name) => format!("tar member {name}."),
        None => UNREAD.to_string(),
    }
}

fn member_name(bytes: &[u8]) -> Option<String> {
    if bytes.len() < HEADER_LEN {
        return None;
    }
    let magic = bytes.get(MAGIC_AT..MAGIC_AT + MAGIC.len())?;
    if magic != MAGIC.as_slice() {
        return None;
    }
    let version = *bytes.get(MAGIC_AT + MAGIC.len())?;
    if version != 0 && version != b' ' {
        return None;
    }
    let field = bytes.get(..NAME_LEN)?;
    let end = field
        .iter()
        .rposition(|byte| *byte != 0 && *byte != b' ')
        .map(|index| index + 1)
        .unwrap_or(0);
    let name = field.get(..end)?;
    if name.is_empty() || name.contains(&0) || !name.iter().copied().all(is_printable_ascii) {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_string)
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}
