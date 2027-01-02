//! Declared program-interpreter path.
//! The path is reported as text. The interpreter is not executed.

/// Report a declared interpreter path without executing it.
/// An empty path is shown as `(empty)`.
pub fn interpreter(path: &str) -> String {
    let shown = if path.is_empty() { "(empty)" } else { path };
    format!("interpreter {shown}. The interpreter was not executed.")
}
