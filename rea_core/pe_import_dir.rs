//! PE import directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Import names were not resolved from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE import directory RVA and size without resolving import names.
pub fn pe_import_dir(rva: u32, size: u32) -> String {
    format!(
        "PE import directory RVA {rva:#x} size {size}. Import names were not resolved from this range."
    )
}
