//! Mach-O dylib current and compatibility versions.
//! Each u32 is X.Y.Z. X is the high 16 bits, Y is the next 8 bits, and Z is the low 8 bits.
#![cfg_attr(not(test), allow(dead_code))]

pub fn dylib_version(name: &str, current: u32, compatibility: u32) -> String {
    let label = if name.is_empty() { "(unnamed)" } else { name };
    format!(
        "dylib {label} current {} compatibility {}. The library was not loaded.",
        dotted(current),
        dotted(compatibility)
    )
}

fn dotted(packed: u32) -> String {
    let x = packed >> 16;
    let y = (packed >> 8) & 0xff;
    let z = packed & 0xff;
    format!("{x}.{y}.{z}")
}
