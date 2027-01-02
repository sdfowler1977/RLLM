//! PE optional-header heap reserve and commit sizes.
//! Both sizes are decimal bytes.
//! The sizes are reported. The heap was not allocated.
#![cfg_attr(not(test), allow(dead_code))]

/// Report PE heap reserve and commit sizes without allocating the heap.
pub fn pe_heap(reserve: u64, commit: u64) -> String {
    format!("PE heap reserve {reserve} commit {commit}. The heap was not allocated.")
}
