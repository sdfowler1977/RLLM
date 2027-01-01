//! Declared PE checksum value.
//! The value is printed as given. It is not recomputed or verified.

/// Print a PE checksum value without verifying it.
pub fn pe_checksum(value: u32) -> String {
    format!("PE checksum {value:#x}. The checksum was not verified.")
}
