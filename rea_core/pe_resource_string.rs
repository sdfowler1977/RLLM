//! PE resource name.
//! An empty name is reported as "(empty)".
//! The resource name was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

const EMPTY: &str = "(empty)";

/// Report a PE resource name without loading the named resource.
pub fn pe_resource_string(name: &str) -> String {
    let label = if name.is_empty() { EMPTY } else { name };
    format!("PE resource name {label}. The name was not loaded.")
}
