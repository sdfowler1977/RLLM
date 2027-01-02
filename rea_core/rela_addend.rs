//! ELF Elf64_Rela relocation.
//! One entry is 24 little-endian bytes: offset u64, info u64, addend i64.
//! The symbol index is the high 32 bits of info. The type is the low 32 bits.
//! The relocation is reported. The relocation was not applied.
#![cfg_attr(not(test), allow(dead_code))]

const ENTRY: usize = 24;

/// Report one Elf64_Rela relocation.
/// Returns `None` when `entry` is shorter than 24 bytes.
pub fn rela_addend(entry: &[u8]) -> Option<String> {
    if entry.len() < ENTRY {
        return None;
    }
    let offset = u64::from_le_bytes([
        entry[0], entry[1], entry[2], entry[3], entry[4], entry[5], entry[6], entry[7],
    ]);
    let info = u64::from_le_bytes([
        entry[8], entry[9], entry[10], entry[11], entry[12], entry[13], entry[14], entry[15],
    ]);
    let addend = i64::from_le_bytes([
        entry[16], entry[17], entry[18], entry[19], entry[20], entry[21], entry[22], entry[23],
    ]);
    let symbol = info >> 32;
    let reloc_type = info as u32;
    Some(format!(
        "relocation offset {offset:#x} type {reloc_type} symbol {symbol} addend {addend}. The relocation was not applied."
    ))
}
