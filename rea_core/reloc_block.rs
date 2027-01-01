//! PE base relocation block.
//! The block begins with a little-endian u32 page RVA and a little-endian u32 block size.
//! The block size must be at least 8, even, and not larger than the buffer.
//! The following 16-bit entry count is (size - 8) / 2.
//! Relocations are not applied.
//! Any other input says a relocation block was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER: usize = 8;
const UNREAD: &str = "A relocation block was not read.";

/// Report a PE base-relocation block page RVA and 16-bit entry count.
/// The block size must be at least 8, even, and not larger than `bytes`.
/// Relocations are not applied.
pub fn reloc_block(bytes: &[u8]) -> String {
    match read_block(bytes) {
        Some((page, entries)) => format!(
            "PE relocation block page RVA {page:#x} entries {entries}. Relocations were not applied."
        ),
        None => UNREAD.to_string(),
    }
}

fn read_block(bytes: &[u8]) -> Option<(u32, u32)> {
    let header = bytes.get(..HEADER)?;
    let page = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if size < HEADER as u32 || size % 2 != 0 {
        return None;
    }
    let size_len = usize::try_from(size).ok()?;
    if size_len > bytes.len() {
        return None;
    }
    let entries = (size - HEADER as u32) / 2;
    Some((page, entries))
}
