//! PE TLS directory.
//! The RVA is lowercase hex with no forced width. The size is decimal.
//! The TLS record was not read from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE TLS directory RVA and size without reading the TLS record.
pub fn pe_tls_dir(rva: u32, size: u32) -> String {
    format!(
        "PE TLS directory RVA {rva:#x} size {size}. The TLS record was not read from this range."
    )
}
