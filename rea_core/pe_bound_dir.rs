//! PE bound-import directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Bound-import names were not resolved from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE bound-import directory RVA and size without resolving bound-import names.
pub fn pe_bound_dir(rva: u32, size: u32) -> String {
    format!(
        "PE bound-import directory RVA {rva:#x} size {size}. Bound-import names were not resolved from this range."
    )
}
