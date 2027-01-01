//! ELF section name index `sh_name`.
//! The index is decimal. Zero is still printed.
//! The index is reported. The name was not resolved.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF section name index without resolving the name.
/// `index` is `sh_name`.
pub fn elf_sh_name(index: u32) -> String {
    format!("ELF section 1 name index {index}. The name was not resolved.")
}
