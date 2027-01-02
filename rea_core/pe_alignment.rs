//! PE section alignment and file alignment.
//! Both alignments are decimal.
//! The alignments were not used to map the image.
#![cfg_attr(not(test), allow(dead_code))]

/// Report PE section and file alignment without mapping the image.
pub fn pe_alignment(section: u32, file: u32) -> String {
    format!(
        "PE section alignment {section} file alignment {file}. The alignments were not used to map the image."
    )
}
