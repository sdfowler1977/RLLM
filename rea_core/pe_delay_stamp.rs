//! PE delay-load stamp.
//! The stamp is lowercase hex with no forced width.
//! Zero is still printed as 0x0. The import was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE delay-load stamp without loading the import.
pub fn pe_delay_stamp(stamp: u32) -> String {
    format!("PE delay-load stamp {stamp:#x}. The import was not loaded.")
}
