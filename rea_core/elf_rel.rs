//! ELF relocation.
//! Offset is lowercase hex with no forced width.
//! Symbol and type are decimal. Zero values are still printed.
//! The relocation was not applied.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one ELF relocation without applying it.
/// `offset` is the relocation offset. `symbol` is the symbol index. `kind` is the relocation type.
pub fn elf_rel(offset: u64, symbol: u32, kind: u32) -> String {
    format!(
        "ELF relocation offset {offset:#x} symbol {symbol} type {kind}. The relocation was not applied."
    )
}
