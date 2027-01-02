//! Mach-O indirect symbol table.
//! Each entry is a little-endian u32 symbol index.
//! The values 0x80000000, 0x40000000, and 0xc0000000 are local, absolute,
//! and local-absolute markers. Symbol names are not resolved.

use std::fmt::Write as _;

const SHOWN: usize = 32;
const ENTRY: usize = 4;
const LOCAL: u32 = 0x8000_0000;
const ABSOLUTE: u32 = 0x4000_0000;
const LOCAL_ABSOLUTE: u32 = 0xc000_0000;
const UNRESOLVED: &str = "Symbol names were not resolved.";

/// List up to 32 indirect symbol indexes from a Mach-O indirect symbol table.
pub fn indirect_symbols(table: &[u8]) -> String {
    if table.len() < ENTRY {
        return format!("No indirect symbol indexes were captured.\n{UNRESOLVED}");
    }

    let mut out = String::new();
    let complete = table.len() / ENTRY;
    for index in 0..complete.min(SHOWN) {
        let at = index * ENTRY;
        let value = u32::from_le_bytes([
            table[at],
            table[at + 1],
            table[at + 2],
            table[at + 3],
        ]);
        let label = match value {
            LOCAL => "local".to_string(),
            ABSOLUTE => "absolute".to_string(),
            LOCAL_ABSOLUTE => "local absolute".to_string(),
            other => format!("symbol {other}"),
        };
        let _ = writeln!(out, "indirect symbol {index} is {label}");
    }
    if complete > SHOWN {
        out.push_str("Later indirect symbols were not listed.\n");
    }
    if table.len() % ENTRY != 0 {
        out.push_str("A trailing indirect-symbol byte was not a full entry.\n");
    }
    out.push_str(UNRESOLVED);
    out
}
