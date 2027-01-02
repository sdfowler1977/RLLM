//! ELF symbol bind, type, section, value, and size.
//! Bind 0 is local, 1 is global, and 2 is weak. Any other bind is decimal.
//! Type 0 is none, 1 is object, 2 is function, and 10 is ifunc. Any other type is decimal.
//! Section and size are decimal. Value is lowercase hex with no forced width.
//! Zero values are still printed. The symbol was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF symbol without calling it.
/// `bind` is the symbol binding. `kind` is the symbol type.
/// `section` is the section index. `value` is the symbol value. `size` is the symbol size.
pub fn elf_sym_info(bind: u8, kind: u8, section: u16, value: u64, size: u64) -> String {
    let bind_name = match bind {
        0 => "local".to_string(),
        1 => "global".to_string(),
        2 => "weak".to_string(),
        other => other.to_string(),
    };
    let type_name = match kind {
        0 => "none".to_string(),
        1 => "object".to_string(),
        2 => "function".to_string(),
        10 => "ifunc".to_string(),
        other => other.to_string(),
    };
    format!(
        "ELF symbol bind {bind_name} type {type_name} section {section} value 0x{value:x} size {size}. The symbol was not called."
    )
}
