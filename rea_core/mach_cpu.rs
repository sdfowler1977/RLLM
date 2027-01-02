//! Mach-O cputype.
//! 7 is x86. 0x01000007 is x86-64. 12 is ARM. 0x0100000c is ARM64.
//! Any other value is "cpu 0xN" with lowercase hex and no forced width.
//! The CPU type is reported. The CPU type was not used to select instructions.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O CPU type without selecting instructions.
pub fn mach_cpu(value: u32) -> String {
    let name = match value {
        7 => "x86".to_string(),
        0x0100_0007 => "x86-64".to_string(),
        12 => "ARM".to_string(),
        0x0100_000c => "ARM64".to_string(),
        other => format!("cpu 0x{other:x}"),
    };
    format!("Mach-O CPU {name}. The CPU type was not used to select instructions.")
}
