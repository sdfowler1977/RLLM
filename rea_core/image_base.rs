//! PE optional-header ImageBase field.
//! The preferred base is lowercase hexadecimal with no forced width.
//! When `wide` is false, only the low 32 bits are printed.
//! The image base is reported. The image was not relocated.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a preferred image base without relocating the image.
pub fn image_base(value: u64, wide: bool) -> String {
    let shown = if wide { value } else { value & 0xffff_ffff };
    format!("preferred image base {shown:#x}. The image was not relocated.")
}
