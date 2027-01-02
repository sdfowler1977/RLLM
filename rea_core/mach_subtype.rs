//! Mach-O CPU subtype.
//! The subtype is lowercase hex with no forced width. Zero is still printed.
//! The subtype was not used to select instructions.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O CPU subtype without selecting instructions.
pub fn mach_subtype(value: u32) -> String {
    format!("Mach-O CPU subtype 0x{value:x}. The subtype was not used to select instructions.")
}
