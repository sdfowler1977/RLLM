//! PE line-number record.
//! The value is lowercase hex with no forced width. The line is decimal.
//! Zero values are still printed. The line was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one PE line-number record without decoding it.
pub fn pe_line_entry(value: u32, line: u16) -> String {
    format!("PE line record value {value:#x} line {line}. The line was not decoded.")
}
