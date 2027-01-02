//! PE export directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Export names were not resolved from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE export directory RVA and size without resolving export names.
pub fn pe_export_dir(rva: u32, size: u32) -> String {
    format!(
        "PE export directory RVA {rva:#x} size {size}. Export names were not resolved from this range."
    )
}
