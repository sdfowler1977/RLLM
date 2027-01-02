//! ELF symbol name index.
//! The index is decimal. Zero is still printed.
//! The index is reported. The name was not resolved.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF symbol name index without resolving the name.
/// `index` is the symbol name string-table index.
pub fn elf_sym_name(index: u32) -> String {
    format!("ELF symbol name index {index}. The name was not resolved.")
}
