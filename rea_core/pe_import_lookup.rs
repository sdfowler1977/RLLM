//! PE import lookup.
//! Ordinal and hint numbers are decimal.
//! An empty name is reported as "(empty)".
//! The import was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

const EMPTY: &str = "(empty)";

/// Report a PE import ordinal or hint and name without loading the import.
pub fn pe_import_lookup(by_ordinal: bool, number: u16, name: &str) -> String {
    if by_ordinal {
        format!("PE import ordinal {number}. The import was not loaded.")
    } else {
        let label = if name.is_empty() { EMPTY } else { name };
        format!("PE import hint {number} name {label}. The import was not loaded.")
    }
}
