//! PE export name ordinal.
//! The ordinal is decimal. Zero is still printed.
//! The function was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE export name ordinal without calling the function.
pub fn pe_name_ordinal(ordinal: u32) -> String {
    format!("PE export name ordinal {ordinal}. The function was not called.")
}
