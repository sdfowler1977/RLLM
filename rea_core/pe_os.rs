//! PE operating system version.
//! Major and minor are decimal. The operating system was not checked.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE operating system version. The operating system is not checked.
pub fn pe_os(major: u16, minor: u16) -> String {
    format!("PE operating system {major}.{minor}. The operating system was not checked.")
}
