//! PE architecture directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Architecture bytes were not decoded from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE architecture directory RVA and size without decoding architecture bytes.
pub fn pe_arch_dir(rva: u32, size: u32) -> String {
    format!(
        "PE architecture directory RVA {rva:#x} size {size}. Architecture bytes were not decoded from this range."
    )
}
