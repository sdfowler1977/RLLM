//! ELF header flags.
//! The numeric value is reported in lowercase hexadecimal with no forced width.
//! Zero is still printed. The flags were not interpreted.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF flags from `value` without interpreting them.
pub fn elf_flags(value: u32) -> String {
    format!("ELF flags 0x{value:x}. The flags were not interpreted.")
}
