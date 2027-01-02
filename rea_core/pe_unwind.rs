//! PE unwind.
//! Begin, end, and info are lowercase hex with no forced width. Zero is still printed as 0x0.
//! The unwind was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE unwind range without decoding the unwind information.
pub fn pe_unwind(begin: u32, end: u32, info: u32) -> String {
    format!("PE unwind begin {begin:#x} end {end:#x} info {info:#x}. The unwind was not decoded.")
}
