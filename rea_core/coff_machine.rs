//! COFF machine field.
//! 0x14c is Intel 386. 0x8664 is AMD64. 0xaa64 is ARM64. 0x1c0 is ARM.
//! Any other value is "machine 0xNNNN" with four lowercase hex digits.
//! The machine is reported. The machine was not used to select instructions.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a COFF machine without selecting instructions.
pub fn coff_machine(value: u16) -> String {
    let name = match value {
        0x14c => "Intel 386".to_string(),
        0x8664 => "AMD64".to_string(),
        0xaa64 => "ARM64".to_string(),
        0x1c0 => "ARM".to_string(),
        other => format!("machine 0x{other:04x}"),
    };
    format!("COFF machine {name}. The machine was not used to select instructions.")
}
