//! PE load-config directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! The load-config record was not read from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE load-config directory RVA and size without reading the load-config record.
pub fn pe_config_dir(rva: u32, size: u32) -> String {
    format!(
        "PE load-config directory RVA {rva:#x} size {size}. The load-config record was not read from this range."
    )
}
