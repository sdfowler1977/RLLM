//! ELF section type `sh_type`.
//! Type 1 is program bits, 2 is symbol table, 3 is string table, and 4 is relocation with addend.
//! Type 7 is note, 8 is no bits, and 11 is dynamic symbols.
//! Any other value is "type N" with decimal N.
//! The type name is reported. The section was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report the ELF section type without decoding the section.
/// `value` is `sh_type`.
pub fn elf_section(value: u32) -> String {
    let name = match value {
        1 => "program bits".to_string(),
        2 => "symbol table".to_string(),
        3 => "string table".to_string(),
        4 => "relocation with addend".to_string(),
        7 => "note".to_string(),
        8 => "no bits".to_string(),
        11 => "dynamic symbols".to_string(),
        other => format!("type {other}"),
    };
    format!("ELF section 1 {name}. The section was not decoded.")
}
