//! ELF program-header and section-header file offsets.
//! Both numbers are lowercase hex with no forced width.
//! The offsets were not used to walk past the captured records.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF program and section header offsets without walking past captured records.
pub fn elf_offsets(program: u64, section: u64) -> String {
    format!(
        "ELF program headers at 0x{program:x} section headers at 0x{section:x}. The offsets were not used to walk past the captured records."
    )
}
