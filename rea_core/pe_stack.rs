//! PE optional-header stack reserve and commit sizes.
//! Both sizes are decimal bytes.
//! The sizes are reported. The stack was not allocated.
#![cfg_attr(not(test), allow(dead_code))]

/// Report PE stack reserve and commit sizes without allocating the stack.
pub fn pe_stack(reserve: u64, commit: u64) -> String {
    format!("PE stack reserve {reserve} commit {commit}. The stack was not allocated.")
}
