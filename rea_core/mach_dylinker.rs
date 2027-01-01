//! Mach-O dynamic linker path.
//! The path is reported as text. The linker was not invoked.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O dynamic linker path. The linker is not invoked.
/// An empty path is shown as `(empty)`.
pub fn mach_dylinker(path: &str) -> String {
    let shown = if path.is_empty() { "(empty)" } else { path };
    format!("Mach-O dynamic linker {shown}. The linker was not invoked.")
}
