//! ELF program physical address `p_paddr`.
//! The address is lowercase hex with no forced width. Zero is still printed as `0x0`.
//! The address is reported. The address was not used to map the program.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF program physical address without mapping the program.
/// `value` is `p_paddr`.
pub fn elf_paddr(value: u64) -> String {
    format!(
        "ELF program 0 physical address 0x{value:x}. The address was not used to map the program."
    )
}
