//! Mach-O magic.
//! 0xFEEDFACE is 32-bit. 0xFEEDFACF is 64-bit.
//! 0xCAFEBABE is universal. 0xCAFEBABF is 64-bit universal.
//! Any other value is "magic 0xNNNNNNNN" with eight lowercase hex digits.
//! The magic name is reported. The magic was not used to select a loader.
#![cfg_attr(not(test), allow(dead_code))]

const THIN_32: u32 = 0xFEED_FACE;
const THIN_64: u32 = 0xFEED_FACF;
const UNIVERSAL: u32 = 0xCAFE_BABE;
const UNIVERSAL_64: u32 = 0xCAFE_BABF;

/// Report a Mach-O magic without using it to select a loader.
pub fn mach_magic(value: u32) -> String {
    let name = match value {
        THIN_32 => "32-bit".to_string(),
        THIN_64 => "64-bit".to_string(),
        UNIVERSAL => "universal".to_string(),
        UNIVERSAL_64 => "64-bit universal".to_string(),
        other => format!("magic 0x{other:08x}"),
    };
    format!("Mach-O magic {name}. The magic was not used to select a loader.")
}
