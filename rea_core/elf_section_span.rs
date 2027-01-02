//! ELF section span.
//! Address is lowercase hex with no forced width. Size is decimal.
//! The span is reported. The section was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF section span without decoding the section.
pub fn elf_section_span(address: u64, size: u64) -> String {
    format!("ELF section 1 address {address:#x} size {size}. The section was not decoded.")
}
