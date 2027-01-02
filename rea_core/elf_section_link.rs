//! ELF section link.
//! Link and info are decimal section indexes.
//! The indexes are reported. The link was not followed.
#![cfg_attr(not(test), allow(dead_code))]

/// Report ELF section link and info without following the link.
/// `link` is `sh_link`. `info` is `sh_info`.
pub fn elf_section_link(link: u32, info: u32) -> String {
    format!("ELF section 1 link {link} info {info}. The link was not followed.")
}
