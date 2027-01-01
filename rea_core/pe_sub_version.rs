//! PE optional-header subsystem version.
//! Major and minor are independent decimal u16 values.
//! The subsystem version is reported. The subsystem version was not checked.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE subsystem version without checking it.
pub fn pe_sub_version(major: u16, minor: u16) -> String {
    format!("PE subsystem version {major}.{minor}. The subsystem version was not checked.")
}
