//! Mach-O symbol table and string table locations.
//! Offsets are file offsets. Symbol names are not resolved.

/// Report the symbol-table file offset and count, and the string-table file offset and size.
/// A zero offset, count, or size is still printed.
pub fn mach_symtab(symoff: u32, nsyms: u32, stroff: u32, strsize: u32) -> String {
    format!(
        "Mach-O symbols file {symoff:#x} count {nsyms} strings file {stroff:#x} size {strsize} bytes. The symbols were not resolved."
    )
}
