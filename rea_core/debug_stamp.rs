//! PE debug directory entry.
//! One entry is 28 little-endian bytes: characteristics at 0, timestamp at 4,
//! major version at 8, minor version at 10, type at 12, data size at 16,
//! raw data address at 20, and raw file offset at 24.
//! Only the first entry is reported. The debug data is not opened.

const ENTRY: usize = 28;

/// Format the first PE debug directory entry.
/// Returns `None` when `entry` is shorter than 28 bytes.
pub fn debug_stamp(entry: &[u8]) -> Option<String> {
    if entry.len() < ENTRY {
        return None;
    }
    let timestamp = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
    let major = u16::from_le_bytes([entry[8], entry[9]]);
    let minor = u16::from_le_bytes([entry[10], entry[11]]);
    let kind = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
    let size = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
    let offset = u32::from_le_bytes([entry[24], entry[25], entry[26], entry[27]]);
    Some(format!(
        "debug entry type {kind} timestamp {timestamp:#x} major {major} minor {minor} data size {size} file offset {offset:#x}. The debug data was not opened."
    ))
}
