//! PE optional-header SizeOfInitializedData field.
//! The size is decimal bytes.
//! The initialized data is reported. The initialized data was not mapped.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE initialized-data size without mapping the initialized data.
pub fn pe_initialized(value: u32) -> String {
    format!("PE initialized data {value} bytes. The initialized data was not mapped.")
}
