//! PE relocation entry.
//! Type 0 is absolute, type 3 is highlow, and type 10 is dir64.
//! Any other type is decimal. The offset is lowercase hex with no forced width.
//! The entry was not applied.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one PE relocation entry without applying it.
pub fn pe_reloc_entry(kind: u16, offset: u16) -> String {
    let type_name = match kind {
        0 => "absolute".to_string(),
        3 => "highlow".to_string(),
        10 => "dir64".to_string(),
        other => other.to_string(),
    };
    format!("PE relocation entry type {type_name} offset {offset:#x}. The entry was not applied.")
}
