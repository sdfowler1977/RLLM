//! PE optional-header magic.
//! 0x10b is PE32. 0x20b is PE32+.
//! Any other value is "magic 0xNNNN" with four lowercase hex digits.
//! The magic name is reported. The optional header was not used to load the image.
#![cfg_attr(not(test), allow(dead_code))]

const PE32: u16 = 0x10b;
const PE32_PLUS: u16 = 0x20b;

/// Report a PE optional-header magic without using it to load the image.
pub fn pe_magic(value: u16) -> String {
    let name = match value {
        PE32 => "PE32".to_string(),
        PE32_PLUS => "PE32+".to_string(),
        other => format!("magic 0x{other:04x}"),
    };
    format!("PE optional header {name}. The optional header was not used to load the image.")
}
