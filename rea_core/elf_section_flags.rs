//! ELF section flags.
//! Bit 0 means write, bit 1 means allocate, and bit 2 means execute.
//! Present bits are named in that order. Other bits are not named.
//! The flags are reported. The flags were not used to map the section.
#![cfg_attr(not(test), allow(dead_code))]

const WRITE: u64 = 1;
const ALLOCATE: u64 = 2;
const EXECUTE: u64 = 4;

const NAMED: &[(u64, &str)] = &[
    (WRITE, "write"),
    (ALLOCATE, "allocate"),
    (EXECUTE, "execute"),
];

/// Report ELF section flag names from `value` without mapping the section.
pub fn elf_section_flags(value: u64) -> String {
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
    format!("ELF section 1 flags {names}. The flags were not used to map the section.")
}
