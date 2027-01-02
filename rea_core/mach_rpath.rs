//! Mach-O run path.
//! The path is reported as text. The path is not searched.
//! An empty path is shown as `(empty)`.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O run path without searching it.
/// An empty path is shown as `(empty)`.
pub fn mach_rpath(path: &str) -> String {
    let shown = if path.is_empty() { "(empty)" } else { path };
    format!("Mach-O run path {shown}. The path was not searched.")
}
