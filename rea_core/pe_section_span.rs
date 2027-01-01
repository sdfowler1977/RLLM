//! PE section span.
//! RVA is lowercase hex with no forced width. Virtual size and raw size are decimal.
//! The span is reported. The section was not mapped.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE section span without mapping the section.
pub fn pe_section_span(rva: u32, virtual_size: u32, raw_size: u32) -> String {
    format!(
        "PE section 0 RVA {rva:#x} virtual {virtual_size} raw {raw_size}. The section was not mapped."
    )
}
