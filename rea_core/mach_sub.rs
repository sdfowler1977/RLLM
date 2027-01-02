//! Mach-O subframework kind and path.
//! An empty kind is `(unnamed)`. An empty path is `(empty)`.
//! The path was not searched.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O subframework kind and path without searching the path.
/// An empty kind is `(unnamed)`. An empty path is `(empty)`.
pub fn mach_sub(kind: &str, path: &str) -> String {
    let kind_text = if kind.is_empty() { "(unnamed)" } else { kind };
    let path_text = if path.is_empty() { "(empty)" } else { path };
    format!("Mach-O {kind_text} path {path_text}. The path was not searched.")
}
