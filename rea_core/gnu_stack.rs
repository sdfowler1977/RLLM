//! PT_GNU_STACK p_flags.
//! Bit 0 means execute, bit 1 means write, and bit 2 means read.
//! A missing bit is absent from the words.
//! The words are reported. The stack permissions were not applied.
#![cfg_attr(not(test), allow(dead_code))]

const EXECUTE: u32 = 1;
const WRITE: u32 = 2;
const READ: u32 = 4;

/// Report PT_GNU_STACK permission words from `p_flags`.
pub fn gnu_stack(flags: u32) -> String {
    let words = match (flags & READ != 0, flags & WRITE != 0, flags & EXECUTE != 0) {
        (false, false, false) => "none",
        (true, false, false) => "read",
        (false, true, false) => "write",
        (false, false, true) => "execute",
        (true, true, false) => "read, write",
        (true, false, true) => "read, execute",
        (false, true, true) => "write, execute",
        (true, true, true) => "read, write, execute",
    };
    format!("GNU stack {words}. The stack permissions were not applied.")
}
