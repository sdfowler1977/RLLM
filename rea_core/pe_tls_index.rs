//! PE TLS index.
//! The address is lowercase hex with no forced width. Zero is still printed as 0x0.
//! The index was not read.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE TLS index address without reading the index.
pub fn pe_tls_index(address: u64) -> String {
    format!("PE TLS index {address:#x}. The index was not read.")
}
