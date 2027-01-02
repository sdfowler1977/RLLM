//! PE export name.
//! An empty name is reported as "(empty)".
//! The export name was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

const EMPTY: &str = "(empty)";

/// Report a PE export name without loading the named export.
pub fn pe_export_name(name: &str) -> String {
    let label = if name.is_empty() { EMPTY } else { name };
    format!("PE export name {label}. The name was not loaded.")
}
