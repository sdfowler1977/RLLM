//! PE resource data entry.
//! The RVA is lowercase hex with no forced width. The size and code page are decimal.
//! Zero values are still printed. The data was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE resource data RVA, size, and code page without decoding the data.
pub fn pe_resource_data(rva: u32, size: u32, code_page: u32) -> String {
    format!(
        "PE resource data RVA {rva:#x} size {size} code page {code_page}. The data was not decoded."
    )
}
