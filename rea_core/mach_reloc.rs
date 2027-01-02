//! Mach-O relocation_info.
//! A set high bit marks a scattered relocation. The scattered address is the low 24 bits.
//! Otherwise info holds the symbol, pc-relative, length, external, and type fields.
//! Addresses and the scattered value are lowercase hex with no forced width.
//! Zero values are still printed. The relocation was not applied.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one Mach-O relocation without applying it.
pub fn mach_reloc(address: u32, info: u32) -> String {
    if address & 0x8000_0000 != 0 {
        let scattered = address & 0x00FF_FFFF;
        return format!(
            "Mach-O scattered relocation address {scattered:#x} value {info:#x}. The relocation was not applied."
        );
    }
    let symbol = info & 0x00FF_FFFF;
    let pc = (info >> 24) & 1;
    let length = (info >> 25) & 0b11;
    let external = (info >> 27) & 1;
    let reloc_type = info >> 28;
    format!(
        "Mach-O relocation address {address:#x} symbol {symbol} pc-relative {pc} length {length} external {external} type {reloc_type}. The relocation was not applied."
    )
}
