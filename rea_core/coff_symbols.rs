//! COFF symbol table.
//! Each symbol record is 18 bytes. Byte 17 is the number of auxiliary records
//! that follow that symbol, and those records are skipped. A name is the first
//! 8 bytes when the first 4 are not zero, stopping at NUL. When the first 4
//! bytes are zero, the next little-endian u32 is an offset into `strings`.
//! The first u32 of `strings` is the table size and is not a name.
//! At most 32 named symbols are listed.

use std::fmt::Write as _;

const RECORD: usize = 18;
const SHOWN: usize = 32;
const FOOTER: &str = "These are declared names, not recovered procedures.";

/// List up to 32 declared COFF symbol names.
pub fn coff_symbols(symbols: &[u8], strings: &[u8]) -> String {
    let mut out = String::new();
    let mut at = 0usize;
    let mut shown = 0usize;
    while shown < SHOWN {
        let Some(record) = symbols.get(at..at + RECORD) else {
            break;
        };
        if let Some(name) = symbol_name(record, strings) {
            let value = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
            let section = i16::from_le_bytes([record[12], record[13]]);
            let _ = writeln!(out, "coff symbol {name} value {value:#x} section {section}");
            shown += 1;
        }
        let aux = usize::from(record[17]);
        let span = aux.saturating_add(1).saturating_mul(RECORD);
        let Some(next) = at.checked_add(span) else {
            break;
        };
        at = next;
    }
    if shown == 0 {
        return format!("No COFF symbol names were captured.\n{FOOTER}");
    }
    out.push_str(FOOTER);
    out
}

/// Short name, or a string-table offset when the first four bytes are zero.
fn symbol_name(record: &[u8], strings: &[u8]) -> Option<String> {
    let inline = &record[..8];
    if inline[..4] != [0, 0, 0, 0] {
        return text_ending_at_nul(inline);
    }
    let offset = u32::from_le_bytes([inline[4], inline[5], inline[6], inline[7]]) as usize;
    let limit = string_limit(strings);
    if offset < 4 || offset >= limit {
        return None;
    }
    text_ending_at_nul(&strings[offset..limit])
}

/// Usable string-table length. The leading size includes itself and is not a name.
fn string_limit(strings: &[u8]) -> usize {
    if strings.len() < 4 {
        return 0;
    }
    let size = u32::from_le_bytes([strings[0], strings[1], strings[2], strings[3]]) as usize;
    if size < 4 {
        return 0;
    }
    size.min(strings.len())
}

fn text_ending_at_nul(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    if end == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}
