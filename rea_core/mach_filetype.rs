//! Mach-O filetype.
//! 1 object, 2 executable, 6 dynamic library, 8 bundle.
//! Any other value is "type N" with decimal N.
//! The file type is reported. The file type was not used to load the image.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O file type without loading the image.
pub fn mach_filetype(value: u32) -> String {
    let name = match value {
        1 => "object".to_string(),
        2 => "executable".to_string(),
        6 => "dynamic library".to_string(),
        8 => "bundle".to_string(),
        other => format!("type {other}"),
    };
    format!("Mach-O file {name}. The file type was not used to load the image.")
}
