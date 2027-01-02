//! PE bound import stamp.
//! The stamp is lowercase hex with no forced width. The forwarder count is decimal.
//! Zero values are still printed. The import was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE bound-import stamp and forwarder count without loading the import.
pub fn pe_bound_stamp(stamp: u32, forwarders: u16) -> String {
    format!("PE bound import stamp {stamp:#x} forwarders {forwarders}. The import was not loaded.")
}
