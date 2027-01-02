//! Mach-O section indirect symbol index and reserved field.
//! Both values are decimal. Zero values are still printed.
//! The index was not resolved.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O section indirect index and reserved field without resolving the index.
pub fn mach_reserved_sect(index: u32, extra: u32) -> String {
    format!("Mach-O section indirect index {index} reserved {extra}. The index was not resolved.")
}
