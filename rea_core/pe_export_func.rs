//! PE export function.
//! An empty name is reported as "(empty)".
//! The function was not called.
#![cfg_attr(not(test), allow(dead_code))]

const EMPTY: &str = "(empty)";

/// Report a PE export function without calling it.
pub fn pe_export_func(name: &str) -> String {
    let label = if name.is_empty() { EMPTY } else { name };
    format!("PE export function {label}. The function was not called.")
}
