//! PE data-base RVA.
//! The value is lowercase hex with no forced width. Zero is still printed.
//! The data base is reported. The data was not mapped from this field.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE data-base RVA without mapping the data from this field.
pub fn pe_base_data(value: u32) -> String {
    format!("PE data base RVA {value:#x}. The data was not mapped from this field.")
}
