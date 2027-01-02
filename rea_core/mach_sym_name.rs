//! Mach-O symbol name.
//! An empty name is "(empty)".
//! The symbol was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O symbol name. The symbol is not called.
/// An empty name is shown as `(empty)`.
pub fn mach_sym_name(name: &str) -> String {
    let shown = if name.is_empty() { "(empty)" } else { name };
    format!("Mach-O symbol name {shown}. The symbol was not called.")
}
