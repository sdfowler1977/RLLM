//! ELF section entry size `sh_entsize`.
//! The size is decimal. Zero is still printed.
//! Entries were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF section entry size without decoding entries.
/// `value` is `sh_entsize`.
pub fn elf_entry_size(value: u64) -> String {
    format!("ELF section 1 entry size {value} bytes. Entries were not decoded.")
}
