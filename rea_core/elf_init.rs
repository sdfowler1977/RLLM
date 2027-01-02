//! ELF initialization address.
//! The address is lowercase hex with no forced width. Zero is still printed.
//! The address is reported. The address was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF initialization address without calling it.
pub fn elf_init(address: u64) -> String {
    format!("ELF init address {address:#x}. The address was not called.")
}
