//! PE TLS callback.
//! The address is lowercase hex with no forced width. Zero is still printed as 0x0.
//! The callback was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE TLS callback address without calling the callback.
pub fn pe_tls_callback(address: u64) -> String {
    format!("PE TLS callback {address:#x}. The callback was not called.")
}
