//! ELF program span.
//! File offset and address are lowercase hex with no forced width. Size is decimal.
//! The span is reported. The program was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF program span without loading the program.
pub fn elf_program_span(offset: u64, address: u64, size: u64) -> String {
    format!(
        "ELF program 0 file {offset:#x} address {address:#x} size {size}. The program was not loaded."
    )
}
