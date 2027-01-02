//! ELF file version.
//! Version 1 is current. Any other value is "version N" with decimal N.
//! The version name is reported. The version was not used to load the file.
#![cfg_attr(not(test), allow(dead_code))]

/// Report the ELF file version.
/// Version 1 is named current. Any other value is version N in decimal.
/// The version was not used to load the file.
pub fn elf_version(value: u32) -> String {
    let name = match value {
        1 => "current".to_string(),
        other => format!("version {other}"),
    };
    format!("ELF {name}. The version was not used to load the file.")
}
