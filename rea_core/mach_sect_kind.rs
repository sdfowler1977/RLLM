//! Mach-O section type and the pure-instruction attribute.
//! The section type is the low 8 bits of the flags.
//! Bit 31 appends pure instructions after the type name.
//! Any other type is "type N" with N decimal.
//! The section was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O section kind without decoding the section.
/// `flags` are the section flags. The type is the low 8 bits.
pub fn mach_sect_kind(flags: u32) -> String {
    let section_type = flags & 0xff;
    let name = match section_type {
        0 => "regular".to_string(),
        1 => "zero-fill".to_string(),
        2 => "cstring literals".to_string(),
        3 => "4-byte literals".to_string(),
        4 => "8-byte literals".to_string(),
        5 => "literal pointers".to_string(),
        6 => "non-lazy symbol pointers".to_string(),
        7 => "lazy symbol pointers".to_string(),
        8 => "symbol stubs".to_string(),
        9 => "init function pointers".to_string(),
        10 => "term function pointers".to_string(),
        11 => "coalesced".to_string(),
        12 => "interposing".to_string(),
        13 => "16-byte literals".to_string(),
        other => format!("type {other}"),
    };
    let kind = if flags & 0x8000_0000 != 0 {
        format!("{name}, pure instructions")
    } else {
        name
    };
    format!("Mach-O section kind {kind}. The section was not decoded.")
}
