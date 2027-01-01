//! PE certificate directory.
//! The directory uses a file offset, not an RVA.
//! The offset is lowercase hex with no forced width. The size is decimal.
//! The certificate was not checked from this range.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE certificate directory file offset and size without checking the certificate.
pub fn pe_security_dir(offset: u32, size: u32) -> String {
    format!(
        "PE certificate directory file {offset:#x} size {size}. The certificate was not checked."
    )
}
