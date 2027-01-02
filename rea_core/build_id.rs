//! One ELF note.
//! Little-endian header: namesz u32, descsz u32, type u32,
//! then name bytes padded to 4, then the description.
//! A build id has type 3 and name GNU.
//! At most 32 description bytes are shown.
//! The build id is not used to fetch a file.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER: usize = 12;
const GNU_BUILD_ID: u32 = 3;
const DESC_LIMIT: usize = 32;
const MISSING: &str = "No GNU build id was captured.\nThe build id was not used to fetch a file.";

/// Read one little-endian ELF note and report a GNU build id.
pub fn build_id(note: &[u8]) -> String {
    match description(note) {
        Some(bytes) => {
            format!(
                "GNU build id {}. The build id was not used to fetch a file.",
                hex_bytes(bytes)
            )
        }
        None => MISSING.to_string(),
    }
}

fn description(note: &[u8]) -> Option<&[u8]> {
    if note.len() < HEADER {
        return None;
    }
    let namesz = u32::from_le_bytes([note[0], note[1], note[2], note[3]]) as usize;
    let descsz = u32::from_le_bytes([note[4], note[5], note[6], note[7]]) as usize;
    let kind = u32::from_le_bytes([note[8], note[9], note[10], note[11]]);
    if kind != GNU_BUILD_ID {
        return None;
    }
    let name_end = HEADER.checked_add(namesz)?;
    let name = note.get(HEADER..name_end)?;
    if !name_is_gnu(name) {
        return None;
    }
    let desc_at = HEADER.checked_add(align4(namesz)?)?;
    let desc_end = desc_at.checked_add(descsz.min(DESC_LIMIT))?;
    note.get(desc_at..desc_end)
}

fn name_is_gnu(name: &[u8]) -> bool {
    let end = name
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    &name[..end] == b"GNU"
}

fn align4(value: usize) -> Option<usize> {
    Some(value.checked_add(3)? & !3)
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
