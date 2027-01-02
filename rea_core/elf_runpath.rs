//! ELF run path.
//! The path is reported as text. The path is not searched.
//! An empty path is shown as `(empty)`.
#![cfg_attr(not(test), allow(dead_code))]

/// Report an ELF run path or rpath without searching it.
/// When `runpath` is true the label is "run path"; otherwise it is "rpath".
/// An empty path is shown as `(empty)`.
pub fn elf_runpath(runpath: bool, path: &str) -> String {
    let shown = if path.is_empty() { "(empty)" } else { path };
    let kind = if runpath { "run path" } else { "rpath" };
    format!("ELF {kind} {shown}. The path was not searched.")
}
