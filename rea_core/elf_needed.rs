//! ELF needed library.
//! An empty name is "(empty)".
//! The library was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF needed library without loading the library.
/// `name` is the library name. An empty name is shown as "(empty)".
pub fn elf_needed(name: &str) -> String {
    let label = if name.is_empty() { "(empty)" } else { name };
    format!("ELF needed library {label}. The library was not loaded.")
}
