//! PE section relocation file pointer.
//! The offset is lowercase hex with no forced width. The count is decimal.
//! Zero values are still printed. Relocations were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE section relocation file pointer and count without decoding relocations.
pub fn pe_reloc_ptr(offset: u32, count: u16) -> String {
    format!(
        "PE section 0 relocations file {offset:#x} count {count}. Relocations were not decoded."
    )
}
