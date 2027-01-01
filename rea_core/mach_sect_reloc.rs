//! Mach-O section relocation file offset and count.
//! The file offset is lowercase hex with no forced width. The count is decimal.
//! Zero values are still printed.
//! Relocations were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O section relocation span without decoding relocations.
pub fn mach_sect_reloc(offset: u32, count: u32) -> String {
    format!("Mach-O section relocations file {offset:#x} count {count}. Relocations were not decoded.")
}
