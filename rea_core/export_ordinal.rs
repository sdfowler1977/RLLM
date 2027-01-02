//! Export ordinal range.
//! The base and the count are decimal.
//! Ordinals were not resolved to names.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an export ordinal base and count without resolving names.
pub fn export_ordinal(base: u32, count: u32) -> String {
    format!("export ordinal base {base} count {count}. Ordinals were not resolved to names.")
}
