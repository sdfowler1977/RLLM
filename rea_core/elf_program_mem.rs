//! ELF program memory size `p_memsz`.
//! The memory size is decimal. Zero is still printed.
//! The memory size is reported. The memory size was not used to map the program.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF program memory size without mapping the program.
/// `value` is `p_memsz`.
pub fn elf_program_mem(value: u64) -> String {
    format!(
        "ELF program 0 memory size {value} bytes. The memory size was not used to map the program."
    )
}
