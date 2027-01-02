//! PE code-base RVA.
//! The value is lowercase hex with no forced width. Zero is still printed.
//! The code base is reported. The code was not mapped from this field.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE code-base RVA without mapping the code from this field.
pub fn pe_code_base(value: u32) -> String {
    format!("PE code base RVA {value:#x}. The code was not mapped from this field.")
}
