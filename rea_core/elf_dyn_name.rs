//! ELF dynamic symbol name.
//! An empty name is "(empty)".
//! The symbol was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF dynamic symbol name without calling the symbol.
/// `name` is the symbol name. An empty name is shown as "(empty)".
pub fn elf_dyn_name(name: &str) -> String {
    let label = if name.is_empty() { "(empty)" } else { name };
    format!("ELF symbol name {label}. The symbol was not called.")
}
