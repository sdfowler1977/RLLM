//! Mach-O LC_DYSYMTAB symbol index ranges.
//! The first three pairs are a symbol index and a count.
//! The indirect pair is a file offset and a count.
//! Symbol names are not resolved.

use std::fmt::Write as _;

const UNRESOLVED: &str = "Symbol names were not resolved.";

/// Report local, external, undefined, and indirect symbol table ranges.
/// The first three pairs are `(symbol index, count)`.
/// The indirect pair is `(file offset, count)`.
/// A zero index is still printed.
pub fn dysymtab(
    local: (u32, u32),
    external: (u32, u32),
    undefined: (u32, u32),
    indirect: (u32, u32),
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "local symbols index {} count {}", local.0, local.1);
    let _ = writeln!(
        out,
        "external symbols index {} count {}",
        external.0, external.1
    );
    let _ = writeln!(
        out,
        "undefined symbols index {} count {}",
        undefined.0, undefined.1
    );
    let _ = writeln!(
        out,
        "indirect symbols file {:#x} count {}",
        indirect.0, indirect.1
    );
    out.push_str(UNRESOLVED);
    out
}
