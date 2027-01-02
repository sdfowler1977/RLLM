//! Mach-O segment name and its virtual and file spans.
//! The name is the given string, or "(unnamed)" when empty.
//! Virtual and file offsets are lowercase hex with no forced width. Sizes are decimal.
//! Zero values are still printed.
//! The span is reported. The segment was not mapped.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O segment span without mapping the segment.
pub fn mach_segment(name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64) -> String {
    let label = if name.is_empty() { "(unnamed)" } else { name };
    format!(
        "Mach-O segment {label} vm {vmaddr:#x} size {vmsize} file {fileoff:#x} size {filesize}. The segment was not mapped."
    )
}
