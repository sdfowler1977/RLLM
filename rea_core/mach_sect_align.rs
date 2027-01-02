//! Mach-O section alignment shift and section flags.
//! The alignment byte size is one shifted left by the shift when the shift is less than 32.
//! A shift of 32 or more is not expanded.
//! The shift and size are decimal. Flags are lowercase hex with no forced width.
//! Zero values are still printed.
//! The alignment was not used.
#![cfg_attr(not(test), allow(dead_code))]

/// Report Mach-O section alignment and flags without using the alignment.
/// `shift` is the section alignment power. `flags` are the section flags.
pub fn mach_sect_align(shift: u32, flags: u32) -> String {
    if shift < 32 {
        let size = 1u32 << shift;
        format!(
            "Mach-O section alignment shift {shift} ({size} bytes) flags {flags:#x}. The alignment was not used."
        )
    } else {
        format!(
            "Mach-O section alignment shift {shift} (not expanded) flags {flags:#x}. The alignment was not used."
        )
    }
}
