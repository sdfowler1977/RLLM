//! PE global pointer directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! The global pointer was not used.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE global pointer directory RVA and size without using the global pointer.
pub fn pe_gp_dir(rva: u32, size: u32) -> String {
    format!("PE global pointer RVA {rva:#x} size {size}. The global pointer was not used.")
}
