//! ELF header, program entry, and section entry sizes.
//! All three numbers are decimal.
//! The sizes were not used to walk past the captured records.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF header and entry sizes without walking past captured records.
pub fn elf_sizes(header: u16, program: u16, section: u16) -> String {
    format!(
        "ELF header size {header} program entry size {program} section entry size {section}. The sizes were not used to walk past the captured records."
    )
}
