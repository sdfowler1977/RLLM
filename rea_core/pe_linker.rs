//! PE linker version.
//! Major and minor are decimal. The linker was not invoked.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE linker version. The linker is not invoked.
pub fn pe_linker(major: u8, minor: u8) -> String {
    format!("PE linker {major}.{minor}. The linker was not invoked.")
}
