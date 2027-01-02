//! x64 PE exception directory (.pdata RUNTIME_FUNCTION) inspection.
//! White-room implementation from the documented PE/x64 unwind layout and the
//! inspect_pe_unwind_ranges contract. No execution, no disassembler.
#![cfg_attr(not(test), allow(dead_code))]

const UNW_FLAG_CHAININFO: u8 = 0x4;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
}

struct Image<'a> {
    bytes: &'a [u8],
    machine: u16,
    sections: Vec<Section>,
    exception_rva: u32,
    exception_size: u32,
}

fn pe_signature_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || bytes.get(0..2)? != b"MZ" {
        return None;
    }
    let off = u32_at(bytes, 0x3c)? as usize;
    if bytes.get(off..off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(off)
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Image<'a>> {
        let off = pe_signature_offset(bytes)?;
        let machine = u16_at(bytes, off + 4)?;
        let num_sections = u16_at(bytes, off + 6)? as usize;
        let size_opt = u16_at(bytes, off + 20)? as usize;
        let opt = off + 24;
        let magic = u16_at(bytes, opt)?;
        let (dir_base, dir_count_at) = if magic == 0x10b {
            (opt + 96, opt + 92)
        } else if magic == 0x20b {
            (opt + 112, opt + 108)
        } else {
            return None;
        };
        let number_of_dirs = u32_at(bytes, dir_count_at)?;
        let (exception_rva, exception_size) = if number_of_dirs > 3 {
            let at = dir_base + 3 * 8;
            (u32_at(bytes, at)?, u32_at(bytes, at + 4)?)
        } else {
            (0, 0)
        };
        let table = opt + size_opt;
        let mut sections = Vec::new();
        for index in 0..num_sections {
            let entry = table + index * 40;
            if entry + 40 > bytes.len() {
                break;
            }
            sections.push(Section {
                virtual_address: u32_at(bytes, entry + 12)?,
                virtual_size: u32_at(bytes, entry + 8)?,
                raw_pointer: u32_at(bytes, entry + 20)?,
                raw_size: u32_at(bytes, entry + 16)?,
            });
        }
        Some(Image { bytes, machine, sections, exception_rva, exception_size })
    }

    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for section in &self.sections {
            let start = section.virtual_address;
            let span = section.virtual_size.max(section.raw_size);
            if rva >= start && (rva - start) < span {
                let delta = rva - start;
                if delta < section.raw_size {
                    return usize::try_from(section.raw_pointer as u64 + delta as u64).ok();
                }
                return None; // inside virtual-only slack, no file bytes
            }
        }
        None
    }

    fn read_u32(&self, rva: u32) -> Option<u32> {
        let at = self.rva_to_offset(rva)?;
        u32_at(self.bytes, at)
    }

    /// Returns (flags_byte, count_of_codes) for the UNWIND_INFO at rva.
    fn unwind_info(&self, rva: u32) -> Option<(u8, u8)> {
        let at = self.rva_to_offset(rva)?;
        let version_flags = *self.bytes.get(at)?;
        let count = *self.bytes.get(at + 2)?;
        Some((version_flags >> 3, count))
    }

    /// For a chained entry, return the parent's BeginAddress RVA.
    fn chained_parent(&self, unwind_rva: u32) -> Option<u32> {
        self.chain_runtime_function(unwind_rva).map(|(begin, _)| begin)
    }

    /// The chained RUNTIME_FUNCTION trailing an UNWIND_INFO: (parent begin, parent unwind rva).
    fn chain_runtime_function(&self, unwind_rva: u32) -> Option<(u32, u32)> {
        let at = self.rva_to_offset(unwind_rva)?;
        let count = *self.bytes.get(at + 2)? as usize;
        let codes = count + (count & 1); // pad to even slot count
        let chain_at = at + 4 + codes * 2;
        let begin = u32_at(self.bytes, chain_at)?;
        let parent_unwind = u32_at(self.bytes, chain_at + 8)?;
        Some((begin, parent_unwind))
    }
}

struct Entry {
    index: usize,
    begin: u32,
    end: u32,
    unwind: u32,
    chained: bool,
    parent: Option<u32>,
    issue: Option<String>,
}

fn opt_u64(args: &crate::Json, key: &str, default: u64) -> u64 {
    match args.get(key).ok() {
        Some(crate::Json::Num(value)) => value.parse().unwrap_or(default),
        Some(crate::Json::Str(value)) => value.parse().unwrap_or(default),
        _ => default,
    }
}

fn opt_text<'a>(args: &'a crate::Json, key: &str) -> Option<&'a str> {
    match args.get(key).ok()? {
        crate::Json::Str(value) => Some(value.as_str()),
        _ => None,
    }
}

pub fn report(bytes: &[u8], args: &crate::Json) -> Result<String, String> {
    let image = Image::parse(bytes).ok_or("Not a PE32 or PE32+ image.")?;
    if image.machine != 0x8664 {
        return Err(format!(
            "unsupported_machine: the PE exception directory decoder supports x64 (0x8664); this image is machine {:#06x}.",
            image.machine
        ));
    }
    if image.exception_rva == 0 || image.exception_size == 0 {
        return Ok("x64 PE exception directory absent. No .pdata RUNTIME_FUNCTION table is declared. Leaf functions have no entry, so this does not prove no function starts.".into());
    }
    let max_entries = opt_u64(args, "max_entries", 2_097_152).clamp(1, 16_777_216) as usize;
    let declared = image.exception_size as usize / 12;
    if declared > max_entries {
        return Err(format!(
            "The exception directory declares {declared} entries, over max_entries {max_entries}. No partial report."
        ));
    }
    let base_at = image
        .rva_to_offset(image.exception_rva)
        .ok_or("The exception directory RVA does not map to file bytes.")?;
    let fits = bytes.len().saturating_sub(base_at) / 12;
    let (declared, truncated) = if declared > fits { (fits, true) } else { (declared, false) };

    let mut entries = Vec::new();
    let mut prev_end: Option<u32> = None;
    let mut primary_count = 0usize;
    let mut chained_count = 0usize;
    let mut issue_count = 0usize;
    for index in 0..declared {
        let at = base_at + index * 12;
        let begin = match u32_at(bytes, at) {
            Some(value) => value,
            None => {
                entries.push(Entry { index, begin: 0, end: 0, unwind: 0, chained: false, parent: None, issue: Some("entry bytes unreadable".into()) });
                issue_count += 1;
                continue;
            }
        };
        let end = u32_at(bytes, at + 4).unwrap_or(0);
        let unwind = u32_at(bytes, at + 8).unwrap_or(0);
        let mut issue = Vec::new();
        if end <= begin {
            issue.push("end not greater than begin".to_string());
        }
        if let Some(previous) = prev_end {
            if begin < previous {
                issue.push("entry overlaps or is not sorted ascending".to_string());
            }
        }
        prev_end = Some(end);
        let (chained, parent) = match image.unwind_info(unwind) {
            Some((flags, _)) => {
                let chained = flags & UNW_FLAG_CHAININFO != 0;
                let mut parent = None;
                if chained {
                    let mut cur = unwind;
                    let mut visited: Vec<u32> = Vec::new();
                    let mut depth = 0u32;
                    loop {
                        if visited.contains(&cur) { issue.push("chained unwind cycle detected".to_string()); break; }
                        visited.push(cur);
                        depth += 1;
                        if depth > 32 { issue.push("chained unwind depth exceeds 32".to_string()); break; }
                        match image.chain_runtime_function(cur) {
                            Some((pbegin, punwind)) => {
                                if parent.is_none() { parent = Some(pbegin); }
                                match image.unwind_info(punwind) {
                                    Some((pflags, _)) if pflags & UNW_FLAG_CHAININFO != 0 => { cur = punwind; continue; }
                                    _ => break,
                                }
                            }
                            None => { issue.push("chained unwind info parent unreadable".to_string()); break; }
                        }
                    }
                }
                (chained, parent)
            }
            None => {
                issue.push("unwind info RVA does not map to file bytes".to_string());
                (false, None)
            }
        };
        if chained { chained_count += 1; } else if issue.is_empty() { primary_count += 1; }
        let issue = if issue.is_empty() { None } else { issue_count += 1; Some(issue.join("; ")) };
        entries.push(Entry { index, begin, end, unwind, chained, parent, issue });
    }

    let kind = opt_text(args, "kind").unwrap_or("all");
    let offset = opt_u64(args, "offset", 0) as usize;
    let limit = opt_u64(args, "limit", 64).min(4096) as usize;

    let selected: Vec<&Entry> = entries
        .iter()
        .filter(|entry| match kind {
            "primary" => !entry.chained && entry.issue.is_none(),
            "chained" => entry.chained,
            "issues" => entry.issue.is_some(),
            _ => true,
        })
        .collect();
    let total_selected = selected.len();
    let page: Vec<&&Entry> = selected.iter().skip(offset).take(limit).collect();

    let mut lines = Vec::new();
    lines.push(format!(
        "x64 PE exception directory. machine 0x8664 exception_rva {:#x} size {}.",
        image.exception_rva, image.exception_size
    ));
    lines.push(format!(
        "counts total {} primary {} chained {} issues {} truncated {}.",
        declared, primary_count, chained_count, issue_count, truncated
    ));
    lines.push(format!(
        "kind {kind} offset {offset} limit {limit} selected {total_selected} returned {}.",
        page.len()
    ));
    for entry in page {
        let parent = entry.parent.map(|rva| format!("{rva:#x}")).unwrap_or_else(|| "none".into());
        let role = if entry.chained { "chained" } else { "primary" };
        let issue = entry.issue.clone().unwrap_or_else(|| "none".into());
        lines.push(format!(
            "entry {} begin {:#x} end {:#x} unwind {:#x} role {role} parent {parent} issue {issue}",
            entry.index, entry.begin, entry.end, entry.unwind
        ));
    }
    lines.push("Leaf functions have no entry; a missing entry does not prove no function starts there.".into());
    Ok(lines.join("\n"))
}
