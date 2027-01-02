//! PE optional-header SizeOfCode field.
//! The size is decimal bytes.
//! The code size is reported. The code size was not used to map code.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE code size without mapping code.
pub fn pe_code_size(value: u32) -> String {
    format!("PE code size {value} bytes. The code size was not used to map code.")
}
