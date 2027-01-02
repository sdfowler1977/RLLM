//! PE relocation block.
//! The page is lowercase hex with no forced width. The size is decimal.
//! Zero values are still printed. Entries were not applied.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE relocation block page and size without applying entries.
pub fn pe_reloc_block(page: u32, block: u32) -> String {
    format!("PE relocation block page {page:#x} size {block} bytes. Entries were not applied.")
}
