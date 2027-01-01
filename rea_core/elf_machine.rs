//! ELF file type `e_type` and machine `e_machine`.
//! Known types: 2 executable, 3 shared object, 4 core. Any other value is "type N".
//! Known machines: 3 Intel 80386, 62 AMD x86-64, 183 AArch64, 40 ARM.
//! Any other value is "machine N".
//! The entry address is reported. The entry was not called.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF type, machine, and entry address without calling the entry.
/// `kind` is `e_type`. `machine` is `e_machine`. `entry` is `e_entry`.
pub fn elf_machine(kind: u16, machine: u16, entry: u64) -> String {
    let kind_name = match kind {
        2 => "executable".to_string(),
        3 => "shared object".to_string(),
        4 => "core".to_string(),
        other => format!("type {other}"),
    };
    let machine_name = match machine {
        3 => "Intel 80386".to_string(),
        40 => "ARM".to_string(),
        62 => "AMD x86-64".to_string(),
        183 => "AArch64".to_string(),
        other => format!("machine {other}"),
    };
    format!(
        "ELF {kind_name} for {machine_name} entry 0x{entry:x}. The entry was not called."
    )
}
