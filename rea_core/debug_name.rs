//! Separate debug file name and checksum.
//! The bytes are a NUL-terminated ASCII name, then 0 to 3 pad bytes
//! so the following checksum is 4-aligned, then 4 checksum bytes.
//! The checksum is those four bytes in order, printed as hex.
//! A missing or non-ASCII name was not read.
//! The named file was not opened.
#![cfg_attr(not(test), allow(dead_code))]

const UNREAD: &str = "The debug name was not read. The named file was not opened.";
const CLOSED: &str = "The named file was not opened.";

/// Report the debug file name and checksum from `bytes`.
/// The named file is not opened.
pub fn debug_name(bytes: &[u8]) -> String {
    match link(bytes) {
        Some((name, sum)) => format!("debug name {name} checksum {sum}. {CLOSED}"),
        None => UNREAD.to_string(),
    }
}

fn link(bytes: &[u8]) -> Option<(String, String)> {
    let nul = bytes.iter().position(|byte| *byte == 0)?;
    if nul == 0 {
        return None;
    }
    let name = bytes.get(..nul)?;
    if !name.is_ascii() {
        return None;
    }
    let text = std::str::from_utf8(name).ok()?;
    let at = checksum_at(nul)?;
    let end = at.checked_add(4)?;
    let sum = bytes.get(at..end)?;
    Some((text.to_string(), hex_bytes(sum)))
}

/// Offset of the checksum that follows the NUL and 0 to 3 pad bytes.
fn checksum_at(nul: usize) -> Option<usize> {
    let with_terminator = nul.checked_add(1)?;
    let aligned = with_terminator.checked_add(3)?;
    Some(aligned & !3)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}
