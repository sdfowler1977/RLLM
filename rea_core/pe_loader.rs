//! PE loader flags.
//! The value is lowercase hex with no forced width. Zero is still printed.
//! The loader flags are reported. The loader flags were not used.
#![cfg_attr(not(test), allow(dead_code))]

/// Report PE loader flags without using them.
pub fn pe_loader(value: u32) -> String {
    format!("PE loader flags {value:#x}. The loader flags were not used.")
}
