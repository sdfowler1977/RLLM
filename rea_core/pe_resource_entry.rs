//! PE resource directory entry.
//! The high bit of the name (0x80000000) means the low 31 bits are a name-string offset.
//! Otherwise the name is an integer id.
//! The high bit of the offset means the low 31 bits are a subdirectory offset.
//! Otherwise they are a data-entry offset.
//! Offsets are lowercase hex with no forced width. An integer id is decimal.
//! The entry was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

const HIGH_BIT: u32 = 0x8000_0000;
const LOW_31: u32 = 0x7FFF_FFFF;

/// Report one PE resource directory entry without decoding it.
pub fn pe_resource_entry(name: u32, offset: u32) -> String {
    let name_part = if name & HIGH_BIT != 0 {
        format!("name offset {:#x}", name & LOW_31)
    } else {
        format!("id {name}")
    };
    let offset_part = if offset & HIGH_BIT != 0 {
        format!("subdirectory {:#x}", offset & LOW_31)
    } else {
        format!("data {:#x}", offset & LOW_31)
    };
    format!("PE resource entry {name_part} {offset_part}. The entry was not decoded.")
}
