//! ELF fini address.
//! The address is lowercase hex with no forced width. Zero is still printed as `0x0`.
//! The address was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF fini address without calling the address.
/// `address` is the fini address.
pub fn elf_fini(address: u64) -> String {
    format!("ELF fini address 0x{address:x}. The address was not called.")
}
