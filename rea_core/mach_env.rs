//! Mach-O environment variable.
//! The variable is reported as text. The variable was not applied.
//! An empty name is shown as `(empty)`.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O environment variable without applying it.
/// An empty name is shown as `(empty)`.
pub fn mach_env(name: &str) -> String {
    let shown = if name.is_empty() { "(empty)" } else { name };
    format!("Mach-O environment {shown}. The variable was not applied.")
}
