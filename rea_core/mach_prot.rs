//! Mach-O segment protection.
//! Bit 0 means read, bit 1 means write, and bit 2 means execute.
//! Present bits are named in the order read, write, execute. Other bits are not named.
//! An empty set is none.
//! The protection is reported. The protection was not applied.
#![cfg_attr(not(test), allow(dead_code))]

const READ: u32 = 1;
const WRITE: u32 = 2;
const EXECUTE: u32 = 4;

const NAMED: &[(u32, &str)] = &[(READ, "read"), (WRITE, "write"), (EXECUTE, "execute")];

fn protection_names(value: u32) -> String {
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
    names
}

/// Report Mach-O segment protection names without applying the protection.
pub fn mach_prot(maximum: u32, initial: u32) -> String {
    let maximum_names = protection_names(maximum);
    let initial_names = protection_names(initial);
    format!(
        "Mach-O segment protection maximum {maximum_names} initial {initial_names}. The protection was not applied."
    )
}
