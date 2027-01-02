//! PE resource directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Resource bytes were not decoded from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE resource directory RVA and size without decoding resource bytes.
pub fn pe_resource_dir(rva: u32, size: u32) -> String {
    format!(
        "PE resource directory RVA {rva:#x} size {size}. Resource bytes were not decoded from this range."
    )
}
