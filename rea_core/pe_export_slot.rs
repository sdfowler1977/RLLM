//! PE export slot.
//! The slot index is 0. The RVA is lowercase hex with no forced width.
//! The slot was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report PE export slot 0 and its RVA without calling the slot.
pub fn pe_export_slot(value: u32) -> String {
    format!("PE export slot 0 RVA {value:#x}. The slot was not called.")
}
