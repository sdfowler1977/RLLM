//! Mach-O thread state.
//! Flavor and count are decimal. Zero values are still printed.
//! The thread state is reported. The state was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O thread state without decoding it.
pub fn mach_thread(flavor: u32, count: u32) -> String {
    format!("Mach-O thread flavor {flavor} count {count}. The state was not decoded.")
}
