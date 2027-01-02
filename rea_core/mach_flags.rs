//! Mach-O header flags.
//! Bit 0x1 means no undefined symbols, bit 0x4 means dynamic linker,
//! bit 0x80 means two-level, and bit 0x200000 means position independent.
//! Present bits are named in that order. Other bits are not named.
//! The header flags are reported. The header flags were not used to load the image.
#![cfg_attr(not(test), allow(dead_code))]

const NO_UNDEFINED: u32 = 0x1;
const DYNAMIC_LINKER: u32 = 0x4;
const TWO_LEVEL: u32 = 0x80;
const POSITION_INDEPENDENT: u32 = 0x0020_0000;

const NAMED: &[(u32, &str)] = &[
    (NO_UNDEFINED, "no undefined symbols"),
    (DYNAMIC_LINKER, "dynamic linker"),
    (TWO_LEVEL, "two-level"),
    (POSITION_INDEPENDENT, "position independent"),
];

/// Report Mach-O header flag names from `value` without loading the image.
pub fn mach_flags(value: u32) -> String {
    let mut names = String::new();
    for (bit, name) in NAMED {
        if value & bit != 0 {
            if !names.is_empty() {
                names.push_str(", ");
            }
            names.push_str(name);
        }
    }
    if names.is_empty() {
        names.push_str("none");
    }
    format!("Mach-O header flags {names}. The header flags were not used to load the image.")
}
