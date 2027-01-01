//! PE exception directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Exception entries were not decoded from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE exception directory RVA and size without decoding exception entries.
pub fn pe_exception_dir(rva: u32, size: u32) -> String {
    format!(
        "PE exception directory RVA {rva:#x} size {size}. Exception entries were not decoded from this range."
    )
}
