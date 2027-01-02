//! ELF shared object name.
//! An empty name is "(empty)".
//! The name was not loaded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF shared object name without loading the name.
/// `name` is the shared object name. An empty name is shown as "(empty)".
pub fn elf_soname(name: &str) -> String {
    let label = if name.is_empty() { "(empty)" } else { name };
    format!("ELF shared object name {label}. The name was not loaded.")
}
