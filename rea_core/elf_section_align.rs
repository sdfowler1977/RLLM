//! ELF section alignment `sh_addralign`.
//! The alignment is decimal. Zero is still printed.
//! The alignment is reported. The alignment was not used to map the section.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF section alignment without mapping the section.
/// `value` is `sh_addralign`.
pub fn elf_section_align(value: u64) -> String {
    format!(
        "ELF section 1 alignment {value} bytes. The alignment was not used to map the section."
    )
}
