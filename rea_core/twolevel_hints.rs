//! Mach-O two-level hint table.
//! Each hint is a little-endian u32. The low 8 bits are the sub-image index.
//! The high 24 bits are the table-of-contents index. Targets are not resolved.

use std::fmt::Write as _;

const SHOWN: usize = 32;
const ENTRY: usize = 4;
const UNRESOLVED: &str = "Hint targets were not resolved.";

/// List up to 32 two-level hints from a hint table.
pub fn twolevel_hints(table: &[u8]) -> String {
    if table.len() < ENTRY {
        return format!("No two-level hints were captured.\n{UNRESOLVED}");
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
        let sub_image = value & 0xff;
        let toc = value >> 8;
        let _ = writeln!(out, "hint {index} sub-image {sub_image} toc {toc}");
    }
    if complete > SHOWN {
        out.push_str("Later two-level hints were not listed.\n");
    }
    if table.len() % ENTRY != 0 {
        out.push_str("A trailing two-level hint byte was not a full entry.\n");
    }
    out.push_str(UNRESOLVED);
    out
}
