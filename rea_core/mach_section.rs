//! Mach-O section name, segment, address, size, and file offset.
//! An empty section or segment name is "(unnamed)".
//! Address and file offset are lowercase hex with no forced width. Size is decimal.
//! Zero values are still printed.
//! The section was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O section span without decoding the section.
pub fn mach_section(section: &str, segment: &str, address: u64, size: u64, offset: u32) -> String {
    let section_name = if section.is_empty() {
        "(unnamed)"
    } else {
        section
    };
    let segment_name = if segment.is_empty() {
        "(unnamed)"
    } else {
        segment
    };
    format!(
        "Mach-O section {section_name} segment {segment_name} address {address:#x} size {size} file {offset:#x}. The section was not decoded."
    )
}
