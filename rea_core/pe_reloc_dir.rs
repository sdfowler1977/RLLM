//! PE relocation directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Relocations were not applied from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE relocation directory RVA and size without applying relocations.
pub fn pe_reloc_dir(rva: u32, size: u32) -> String {
    format!(
        "PE relocation directory RVA {rva:#x} size {size}. Relocations were not applied from this range."
    )
}
