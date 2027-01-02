//! Mach-O segment section count and flags.
//! The count is decimal. Flags are lowercase hex with no forced width.
//! Zero values are still printed.
//! Sections were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O segment section count and flags without decoding sections.
pub fn mach_sect_count(count: u32, flags: u32) -> String {
    format!("Mach-O segment sections {count} flags {flags:#x}. Sections were not decoded.")
}
