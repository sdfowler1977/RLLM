//! PE optional-header SizeOfUninitializedData field.
//! The size is decimal bytes. Zero is still printed.
//! The uninitialized data is reported. The uninitialized data was not synthesized.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE uninitialized-data size without synthesizing the data.
pub fn pe_uninitialized(value: u32) -> String {
    format!("PE uninitialized data {value} bytes. The uninitialized data was not synthesized.")
}
