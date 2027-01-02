//! PE section characteristics.
//! Bit 0x40000000 means readable, bit 0x80000000 means writable, and bit 0x20000000 means executable.
//! Present bits are named in that order. Other bits are not named.
//! The characteristics are reported. The flags were not used to map the section.
#![cfg_attr(not(test), allow(dead_code))]

const READABLE: u32 = 0x4000_0000;
const WRITABLE: u32 = 0x8000_0000;
const EXECUTABLE: u32 = 0x2000_0000;

const NAMED: &[(u32, &str)] = &[
    (READABLE, "readable"),
    (WRITABLE, "writable"),
    (EXECUTABLE, "executable"),
];

/// Report PE section characteristic names from `value` without mapping the section.
pub fn pe_section_flags(value: u32) -> String {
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
    format!("PE section 0 flags {names}. The flags were not used to map the section.")
}
