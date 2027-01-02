//! ELF program alignment `p_align`.
//! The alignment is decimal. Zero is still printed.
//! The alignment is reported. The alignment was not used to map the program.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF program alignment without mapping the program.
/// `value` is `p_align`.
pub fn elf_program_align(value: u64) -> String {
    format!(
        "ELF program 0 alignment {value} bytes. The alignment was not used to map the program."
    )
}
