//! PE COFF relocation.
//! The address is lowercase hex with no forced width. The symbol and type are decimal.
//! Zero values are still printed. The relocation was not applied.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one PE COFF relocation without applying it.
pub fn pe_coff_reloc(address: u32, symbol: u32, kind: u16) -> String {
    format!(
        "PE relocation address {address:#x} symbol {symbol} type {kind}. The relocation was not applied."
    )
}
