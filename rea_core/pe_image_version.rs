//! PE optional-header image version.
//! Major and minor are decimal.
//! The version is reported. The version was not used to select the image.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE image version without selecting the image.
pub fn pe_image_version(major: u16, minor: u16) -> String {
    format!("PE image version {major}.{minor}. The version was not used to select the image.")
}
