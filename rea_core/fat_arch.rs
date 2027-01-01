//! Mach-O fat_arch fields for the first universal-image slice.
//! Slice count and size are decimal. Cpu, subtype, and offset are lowercase hex.
//! The slice is reported. The slice was not selected.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one universal-image slice without selecting it.
pub fn fat_arch(count: u32, cpu: u32, subtype: u32, offset: u32, size: u32) -> String {
    format!(
        "universal image slices {count} first cpu {cpu:#x} subtype {subtype:#x} offset {offset:#x} size {size}. The slice was not selected."
    )
}
