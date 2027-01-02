//! Mach-O reserved field.
//! The reserved field is lowercase hex with no forced width. Zero is still printed.
//! The reserved field was not interpreted.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O reserved field without interpreting it.
pub fn mach_reserved(value: u32) -> String {
    format!("Mach-O reserved field 0x{value:x}. The reserved field was not interpreted.")
}
