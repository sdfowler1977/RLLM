//! ELF program header count.
//! The number is decimal.
//! Program contents were not decoded from this count.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF program header count without decoding program contents.
pub fn elf_programs(count: u16) -> String {
    format!(
        "ELF program header count {count}. Program contents were not decoded from this count."
    )
}
