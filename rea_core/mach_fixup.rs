//! Mach-O chained-fixups file range.
//! The offset and size name the payload. The fixups are not decoded.

/// Report one chained-fixups file range. A zero offset and a zero size are still printed.
pub fn mach_fixup(offset: u32, size: u32) -> String {
    format!(
        "Mach-O chained fixups file {offset:#x} size {size} bytes. The fixups were not decoded."
    )
}
