//! PE COFF file characteristics.
//! Bit 0x0002 means executable, bit 0x0020 means large-address-aware, and bit 0x2000 means DLL.
//! Present bits are named in that order. Other bits are not named.
//! The characteristics are reported. The characteristics were not used to load the image.
#![cfg_attr(not(test), allow(dead_code))]

const EXECUTABLE: u16 = 0x0002;
const LARGE_ADDRESS_AWARE: u16 = 0x0020;
const DLL: u16 = 0x2000;

const NAMED: &[(u16, &str)] = &[
    (EXECUTABLE, "executable"),
    (LARGE_ADDRESS_AWARE, "large-address-aware"),
    (DLL, "DLL"),
];

/// Report PE COFF characteristic names from `value` without loading the image.
pub fn pe_file_chars(value: u16) -> String {
    let mut names = String::new();
    for (bit, name) in NAMED {
        if value & bit != 0 {
            if !names.is_empty() {
                names.push_str(", ");
            }
            names.push_str(name);
        }
    }
    if names.is_empty() {
        names.push_str("none");
    }
    format!("PE file flags {names}. The characteristics were not used to load the image.")
}
