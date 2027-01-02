//! PE optional-header SizeOfImage field.
//! The size is decimal bytes.
//! The image size is reported. The image size was not used to allocate memory.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE image size without allocating memory for the image.
pub fn pe_image_size(value: u32) -> String {
    format!("PE image size {value} bytes. The image size was not used to allocate memory.")
}
