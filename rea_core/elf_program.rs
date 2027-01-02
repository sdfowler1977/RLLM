//! ELF program header type `p_type`.
//! Type 1 is load, 2 is dynamic, 3 is interpreter, and 4 is note.
//! Type 0x6474e551 is GNU stack.
//! Any other value is "type 0xN" with lowercase hexadecimal and no forced width.
//! The type name is reported. The program was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report the first ELF program header type without loading the program.
/// `value` is `p_type`.
pub fn elf_program(value: u32) -> String {
    let name = match value {
        1 => "load".to_string(),
        2 => "dynamic".to_string(),
        3 => "interpreter".to_string(),
        4 => "note".to_string(),
        0x6474e551 => "GNU stack".to_string(),
        other => format!("type 0x{other:x}"),
    };
    format!("ELF first program header {name}. The program was not loaded.")
}
