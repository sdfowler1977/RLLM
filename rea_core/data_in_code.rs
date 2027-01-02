//! Mach-O LC_DATA_IN_CODE payload.
//! Each entry is eight little-endian bytes: a u32 offset from the Mach-O
//! header, a u16 length, and a u16 kind. A reported range is declared data.

use std::fmt::Write as _;

const SHOWN: usize = 32;
const ENTRY: usize = 8;
const DECLARED: &str = "These are declared data ranges, not decoded instructions.";

/// List up to 32 data-in-code ranges from an LC_DATA_IN_CODE payload.
pub fn data_in_code(payload: &[u8]) -> String {
    if payload.len() < ENTRY {
        return format!("No data-in-code entries were captured.\n{DECLARED}");
    }

    let mut out = String::new();
    let complete = payload.len() / ENTRY;
    for index in 0..complete.min(SHOWN) {
        let at = index * ENTRY;
        let offset = u32::from_le_bytes([
            payload[at],
            payload[at + 1],
            payload[at + 2],
            payload[at + 3],
        ]);
        let length = u16::from_le_bytes([payload[at + 4], payload[at + 5]]);
        let kind = u16::from_le_bytes([payload[at + 6], payload[at + 7]]);
        let _ = writeln!(
            out,
            "data range offset {offset:#x} length {length} kind {}",
            kind_label(kind)
        );
    }
    if complete > SHOWN {
        out.push_str("Later data-in-code entries were not listed.\n");
    }
    if payload.len() % ENTRY != 0 {
        out.push_str("A trailing data-in-code byte was not a full entry.\n");
    }
    out.push_str(DECLARED);
    out
}

fn kind_label(kind: u16) -> String {
    match kind {
        1 => "data".to_string(),
        2 => "jump-table-8".to_string(),
        3 => "jump-table-16".to_string(),
        4 => "jump-table-32".to_string(),
        5 => "absolute-jump-table-32".to_string(),
        other => format!("0x{other:04x}"),
    }
}
