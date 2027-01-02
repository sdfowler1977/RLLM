//! Mach-O entry offset and stack size.
//! The entry offset is lowercase hex with no forced width. Zero is still printed.
//! The stack size is decimal bytes. Zero is still printed.
//! The entry is reported. The entry was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O entry offset and stack size without calling the entry.
pub fn mach_main(entry: u64, stack: u64) -> String {
    format!("Mach-O entry offset {entry:#x} stack {stack} bytes. The entry was not called.")
}
