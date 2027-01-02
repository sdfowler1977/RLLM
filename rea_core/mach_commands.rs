//! Mach-O command count and the byte span of those commands.
//! Both numbers are decimal.
//! This count does not repeat the command bodies.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O command count and byte span without repeating command bodies.
pub fn mach_commands(count: u32, bytes: u32) -> String {
    format!(
        "Mach-O command count {count} spanning {bytes} bytes. This count does not repeat the command bodies."
    )
}
