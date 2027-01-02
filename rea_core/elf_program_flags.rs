//! ELF program flags.
//! Bit 0 means execute, bit 1 means write, and bit 2 means read.
//! Present bits are named in the order read, write, execute. Other bits are not named.
//! The flags are reported. The flags were not used to map the program.
#![cfg_attr(not(test), allow(dead_code))]

const EXECUTE: u32 = 1;
const WRITE: u32 = 2;
const READ: u32 = 4;

const NAMED: &[(u32, &str)] = &[(READ, "read"), (WRITE, "write"), (EXECUTE, "execute")];

/// Report ELF program flag names from `value` without mapping the program.
pub fn elf_program_flags(value: u32) -> String {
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
    format!("ELF program 0 flags {names}. The flags were not used to map the program.")
}
