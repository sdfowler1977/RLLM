//! COFF header TimeDateStamp field.
//! The 32-bit value is shown as lowercase hexadecimal and is not turned into a calendar date.

/// Format a COFF `TimeDateStamp` value.
/// Zero is printed as `0x0`. The width is not padded.
pub fn coff_time(value: u32) -> String {
    format!("COFF timestamp {value:#x}. The timestamp was not converted to a date.")
}
