//! ELF identification bytes EI_CLASS and EI_DATA.
//! Class 1 is 32-bit, class 2 is 64-bit. Any other value is "class N".
//! Data 1 is little-endian, data 2 is big-endian. Any other value is "data N".
//! The class and data names are reported. The class was not used to load the file.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF class and data encoding.
/// `class` is EI_CLASS. `data` is EI_DATA.
/// The class was not used to load the file.
pub fn elf_class(class: u8, data: u8) -> String {
    let class_name = match class {
        1 => "32-bit".to_string(),
        2 => "64-bit".to_string(),
        other => format!("class {other}"),
    };
    let data_name = match data {
        1 => "little-endian".to_string(),
        2 => "big-endian".to_string(),
        other => format!("data {other}"),
    };
    format!("ELF {class_name} {data_name}. The class was not used to load the file.")
}
