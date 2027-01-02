//! ELF SHT_GNU_versym halfwords. Each entry is a little-endian u16.
//! Zero is local, one is global, and every other value is a decimal version
//! index. The table does not name a symbol version.

use std::fmt::Write as _;

const SHOWN: usize = 32;

pub fn symbol_versions(versym: &[u8]) -> String {
    if versym.len() < 2 {
        return "No symbol-version entries were captured.\nSymbol versions were not resolved.".to_string();
    }
    let mut out = String::new();
    let complete = versym.len() / 2;
    for index in 0..complete.min(SHOWN) {
        let at = index * 2;
        let value = u16::from_le_bytes([versym[at], versym[at + 1]]);
        let class = match value {
            0 => "local".to_string(),
            1 => "global".to_string(),
            other => format!("version {other}"),
        };
        let _ = writeln!(out, "symbol version index {index} is {class}");
    }
    if complete > SHOWN {
        out.push_str("Later symbol-version entries were not listed.\n");
    }
    if versym.len() % 2 == 1 {
        out.push_str("A trailing symbol-version byte was not a full entry.\n");
    }
    out.push_str("Symbol versions were not resolved.");
    out
}
