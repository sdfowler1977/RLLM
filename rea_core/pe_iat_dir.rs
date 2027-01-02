//! PE import address table directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Import addresses were not resolved from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE import address table RVA and size without resolving addresses.
pub fn pe_iat_dir(rva: u32, size: u32) -> String {
    format!(
        "PE import address table RVA {rva:#x} size {size}. Import addresses were not resolved from this range."
    )
}
