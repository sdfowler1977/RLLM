//! Dynamic linker information ranges.
//! Each pair is a file offset and a byte size. The opcode streams are not decoded.

use std::fmt::Write as _;

const UNDECODED: &str = "The opcode streams were not decoded.";

/// Report rebase, bind, weak bind, lazy bind, and export ranges.
/// Each pair is `(file offset, size)`. A zero offset and a zero size are still printed.
pub fn dyld_info(
    rebase: (u32, u32),
    bind: (u32, u32),
    weak_bind: (u32, u32),
    lazy_bind: (u32, u32),
    export: (u32, u32),
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "dyld rebase file {:#x} size {}",
        rebase.0, rebase.1
    );
    let _ = writeln!(out, "dyld bind file {:#x} size {}", bind.0, bind.1);
    let _ = writeln!(
        out,
        "dyld weak bind file {:#x} size {}",
        weak_bind.0, weak_bind.1
    );
    let _ = writeln!(
        out,
        "dyld lazy bind file {:#x} size {}",
        lazy_bind.0, lazy_bind.1
    );
    let _ = writeln!(
        out,
        "dyld export file {:#x} size {}",
        export.0, export.1
    );
    out.push_str(UNDECODED);
    out
}
