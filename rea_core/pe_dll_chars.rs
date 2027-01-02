//! PE DLL characteristics.
//! Bit 0x0040 means dynamic base, bit 0x0100 means NX compatible, and bit 0x4000 means control-flow guard.
//! Present bits are named in that order. Other bits are not named.
//! The characteristics are reported. The DLL characteristics were not enforced.
#![cfg_attr(not(test), allow(dead_code))]

const DYNAMIC_BASE: u16 = 0x0040;
const NX_COMPATIBLE: u16 = 0x0100;
const CONTROL_FLOW_GUARD: u16 = 0x4000;

const NAMED: &[(u16, &str)] = &[
    (DYNAMIC_BASE, "dynamic base"),
    (NX_COMPATIBLE, "NX compatible"),
    (CONTROL_FLOW_GUARD, "control-flow guard"),
];

/// Report PE DLL characteristic names from `value` without enforcing them.
pub fn pe_dll_chars(value: u16) -> String {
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
    format!("PE DLL flags {names}. The DLL characteristics were not enforced.")
}
