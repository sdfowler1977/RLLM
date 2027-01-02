//! Mach-O nlist symbol record.
//! The name index and section are decimal.
//! Type, description, and value are lowercase hex with no forced width.
//! Zero values are still printed. The symbol was not resolved.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one Mach-O nlist symbol without resolving its name.
/// `index` is the string-table name index. `kind` is the type byte.
/// `section` is the section ordinal. `description` is the description field.
/// `value` is the symbol value.
pub fn mach_nlist(index: u32, kind: u8, section: u8, description: u16, value: u64) -> String {
    format!(
        "Mach-O symbol name index {index} type {kind:#x} section {section} description {description:#x} value {value:#x}. The symbol was not resolved."
    )
}
