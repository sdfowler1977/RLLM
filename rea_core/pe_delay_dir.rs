//! PE delay-import directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! Delay-import names were not resolved from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE delay-import directory RVA and size without resolving delay-import names.
pub fn pe_delay_dir(rva: u32, size: u32) -> String {
    format!(
        "PE delay-import directory RVA {rva:#x} size {size}. Delay-import names were not resolved from this range."
    )
}
