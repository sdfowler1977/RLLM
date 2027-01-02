//! ELF section file offset `sh_offset`.
//! The offset is lowercase hex with no forced width. Zero is still printed as `0x0`.
//! The offset is reported. The offset was not used to read the section.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF section file offset without reading the section.
/// `value` is `sh_offset`.
pub fn elf_section_offset(value: u64) -> String {
    format!("ELF section 1 file offset 0x{value:x}. The offset was not used to read the section.")
}
