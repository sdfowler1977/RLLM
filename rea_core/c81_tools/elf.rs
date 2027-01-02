//! A minimal ELF reader shared by the firmware tools: header identity,
//! machine, endianness, entry point, and the section table with its string
//! names. Enough for architecture detection and executable-section walks;
//! it never loads or relocates anything.

#[derive(Clone)]
pub struct ElfSection {
    pub name: String,
    pub section_type: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub entry_size: u64,
    pub link: u32,
    pub info: u32,
}

impl ElfSection {
    /// True for SHT_PROGBITS sections carrying the executable flag.
    pub fn executable_progbits(&self) -> bool {
        self.section_type == 1 && self.flags & 0x4 != 0
    }
}

pub struct ElfImage {
    pub wide: bool,
    pub little: bool,
    pub machine: u16,
    pub entry: u64,
    pub sections: Vec<ElfSection>,
}

impl ElfImage {
    /// The executable sections in section-header order.
    pub fn executable_sections(&self) -> Vec<&ElfSection> {
        self.sections.iter().filter(|section| section.executable_progbits()).collect()
    }
}

fn u16_at(bytes: &[u8], at: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn u32_at(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn u64_at(bytes: &[u8], at: usize, little: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(at..at + 8)?.try_into().ok()?;
    Some(if little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}

/// The NUL-terminated name at `index` inside one string-table section.
fn table_name(bytes: &[u8], table: &ElfSection, index: u32) -> String {
    let start = table
        .offset
        .checked_add(u64::from(index))
        .and_then(|value| usize::try_from(value).ok());
    let Some(start) = start else {
        return String::new();
    };
    let limit = usize::try_from(table.offset + table.size).unwrap_or(usize::MAX);
    let Some(window) = bytes.get(start..limit) else {
        return String::new();
    };
    let stop = window.iter().position(|byte| *byte == 0).unwrap_or(window.len());
    String::from_utf8_lossy(&window[..stop]).into_owned()
}

/// Parse an ELF image from its full file bytes; None when the signature,
/// header, or section table does not hold.
pub fn parse(bytes: &[u8]) -> Option<ElfImage> {
    if bytes.len() < 64 || bytes[0] != 0x7F || &bytes[1..4] != b"ELF" {
        return None;
    }
    let wide = bytes[4] == 2;
    let little = bytes[5] == 1;
    if !matches!(bytes[4], 1 | 2) || !matches!(bytes[5], 1 | 2) {
        return None;
    }
    let machine = u16_at(bytes, 18, little)?;
    // Header field offsets are fixed for both classes; only the widths of
    // e_entry/e_shoff and of each section entry differ.
    let (shoff_at, shentsize_at, shnum_at, shstrndx_at) = if wide {
        (40usize, 58usize, 60usize, 62usize)
    } else {
        (32usize, 46usize, 48usize, 50usize)
    };
    let entry = if wide {
        u64_at(bytes, 24, little)?
    } else {
        u64::from(u32_at(bytes, 24, little)?)
    };
    let sh_off = u64_at(bytes, shoff_at, little)?;
    let sh_entry_size = u16_at(bytes, shentsize_at, little)? as usize;
    let section_count = u16_at(bytes, shnum_at, little)? as usize;
    let sh_string_index = u16_at(bytes, shstrndx_at, little)? as usize;
    if sh_entry_size == 0 || section_count > 4096 {
        return None;
    }
    let entry_size = u64::try_from(sh_entry_size).ok()?;
    let total = entry_size.checked_mul(section_count as u64)?;
    let sh_start = usize::try_from(sh_off).ok()?;
    let sh_end = usize::try_from(sh_off.checked_add(total)?).ok()?;
    if sh_end > bytes.len() {
        return None;
    }
    // Per-class section-entry field offsets.
    let (name_at, flags_at, addr_at, off_at, size_at, link_at, info_at, entsize_at) = if wide {
        (0usize, 8, 16, 24, 32, 40, 44, 56)
    } else {
        (0, 8, 12, 16, 20, 24, 28, 36)
    };
    let mut sections: Vec<ElfSection> = Vec::with_capacity(section_count);
    let mut name_indexes: Vec<u32> = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = sh_start + index * sh_entry_size;
        let name_index = u32_at(bytes, at + name_at, little)?;
        name_indexes.push(name_index);
        let section_type = u32_at(bytes, at + 4, little)?;
        let flags = if wide {
            u64_at(bytes, at + flags_at, little)?
        } else {
            u64::from(u32_at(bytes, at + flags_at, little)?)
        };
        let address = if wide {
            u64_at(bytes, at + addr_at, little)?
        } else {
            u64::from(u32_at(bytes, at + addr_at, little)?)
        };
        let offset = if wide {
            u64_at(bytes, at + off_at, little)?
        } else {
            u64::from(u32_at(bytes, at + off_at, little)?)
        };
        let size = if wide {
            u64_at(bytes, at + size_at, little)?
        } else {
            u64::from(u32_at(bytes, at + size_at, little)?)
        };
        let entry_size_field = if wide {
            u64_at(bytes, at + entsize_at, little)?
        } else {
            u64::from(u32_at(bytes, at + entsize_at, little)?)
        };
        let link = u32_at(bytes, at + link_at, little)?;
        let info = u32_at(bytes, at + info_at, little)?;
        sections.push(ElfSection {
            name: String::new(),
            section_type,
            flags,
            address,
            offset,
            size,
            entry_size: entry_size_field,
            link,
            info,
        });
    }
    let mut image = ElfImage { wide, little, machine, entry, sections };
    if let Some(table) = image.sections.get(sh_string_index).cloned() {
        for (section, name_index) in image.sections.iter_mut().zip(name_indexes) {
            section.name = table_name(bytes, &table, name_index);
        }
    }
    Some(image)
}