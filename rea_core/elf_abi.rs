//! ELF identification bytes EI_OSABI and EI_ABIVERSION.
//! Known OS ABI names: 0 System V, 3 Linux, 9 FreeBSD, 10 Solaris.
//! Any other value is "ABI N" with decimal N.
//! The ABI name is reported. The ABI was not used to load the file.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF OS ABI and ABI version.
/// `osabi` is EI_OSABI. `abiversion` is EI_ABIVERSION.
pub fn elf_abi(osabi: u8, abiversion: u8) -> String {
    let name = match osabi {
        0 => "System V".to_string(),
        3 => "Linux".to_string(),
        9 => "FreeBSD".to_string(),
        10 => "Solaris".to_string(),
        other => format!("ABI {other}"),
    };
    format!("ELF OS ABI {name} version {abiversion}. The ABI was not used to load the file.")
}
