//! PE import timestamp and forwarder.
//! Both values are lowercase hex with no forced width. Zero is printed as `0x0`.
//! The import was not bound.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE import timestamp and forwarder without binding the import.
pub fn pe_import_meta(stamp: u32, forwarder: u32) -> String {
    format!("PE import stamp {stamp:#x} forwarder {forwarder:#x}. The import was not bound.")
}
