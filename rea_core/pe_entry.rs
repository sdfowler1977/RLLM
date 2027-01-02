//! PE entry-point RVA.
//! The value is lowercase hex with no forced width. Zero is still printed.
//! The entry address is reported. The entry was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE entry RVA without calling the entry.
pub fn pe_entry(value: u32) -> String {
    format!("PE entry RVA {value:#x}. The entry was not called.")
}
