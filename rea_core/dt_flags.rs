//! DT_FLAGS_1 bits.
//! Bit 0 means NOW, bit 1 means GLOBAL, bit 3 means GROUP, and bit 27 means PIE.
//! Present bits are named in that order. Other bits are not named.
//! The flags are reported. The flags were not applied.
#![cfg_attr(not(test), allow(dead_code))]

const NOW: u64 = 1 << 0;
const GLOBAL: u64 = 1 << 1;
const GROUP: u64 = 1 << 3;
const PIE: u64 = 1 << 27;

const NAMED: &[(u64, &str)] = &[(NOW, "NOW"), (GLOBAL, "GLOBAL"), (GROUP, "GROUP"), (PIE, "PIE")];

/// Report DT_FLAGS_1 names from `value` without applying them.
pub fn dt_flags(value: u64) -> String {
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
    format!("DT_FLAGS_1 0x{value:x} {names}. The flags were not applied.")
}
