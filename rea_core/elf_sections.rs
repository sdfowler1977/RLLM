//! ELF section count and name-string index.
//! Both numbers are decimal.
//! Section contents were not decoded from this count.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF section count and name index without decoding section contents.
pub fn elf_sections(count: u16, names: u16) -> String {
    format!(
        "ELF section count {count} name index {names}. Section contents were not decoded from this count."
    )
}
