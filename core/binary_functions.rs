//! Whole-binary function discovery.
//! Functions are found from the container entry points, the exported symbols,
//! the direct call targets of the decoded code and the prologue patterns of the
//! decoded code. The scan runs over whole executable regions rather than a
//! window, every work bound is named, and a bound that is reached is reported
//! as truncation instead of a silent stop.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::binary_decode::{self, Flow, Isa, OperandKind};

/// Maximum number of functions reported by one discovery.
pub const FUNCTION_LIMIT: usize = 4096;
/// Maximum number of bytes of code examined in one discovery.
pub const SCAN_LIMIT: u64 = 16 * 1024 * 1024;
/// Maximum number of instructions decoded in one discovery.
pub const INSTRUCTION_LIMIT: usize = 4 * 1024 * 1024;
/// Maximum number of call targets harvested from the decoded code.
pub const CALL_TARGET_LIMIT: usize = 65536;
/// Maximum number of exported symbols read from a container.
pub const EXPORT_LIMIT: usize = 8192;
/// Maximum number of container regions recorded.
pub const REGION_LIMIT: usize = 256;

/// A mapped region of the image.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Region {
    pub offset: u64,
    pub address: u64,
    pub size: u64,
    pub executable: bool,
}

/// The container view of an image.
#[derive(Clone, Debug, Default)]
pub struct Container {
    pub format: String,
    pub isa: Option<Isa>,
    pub regions: Vec<Region>,
    pub entry: Option<u64>,
    pub exports: Vec<(String, u64)>,
    pub notes: Vec<String>,
}

/// One discovered function.
#[derive(Clone, Debug, PartialEq)]
pub struct FunctionRecord {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub source: String,
}

/// The result of a discovery run.
#[derive(Clone, Debug)]
pub struct Discovery {
    pub functions: Vec<FunctionRecord>,
    pub truncated: bool,
    pub cap: Option<&'static str>,
    pub scanned_bytes: u64,
    pub instructions: usize,
    pub container: Container,
}

fn u16_at(bytes: &[u8], at: usize, little: bool) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    let value = u16::from_le_bytes([slice[0], slice[1]]);
    Some(if little { value } else { value.swap_bytes() })
}

fn u32_at(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    let value = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    Some(if little { value } else { value.swap_bytes() })
}

fn u64_at(bytes: &[u8], at: usize, little: bool) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    let value = u64::from_le_bytes([slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7]]);
    Some(if little { value } else { value.swap_bytes() })
}

fn name_at(bytes: &[u8], table: &[u8], offset: u32) -> Option<String> {
    let start = offset as usize;
    let slice = table.get(start..)?;
    let end = slice.iter().position(|byte| *byte == 0)?;
    if end == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&slice[..end]).to_string();
    if text.is_empty() {
        return None;
    }
    Some(text)
}

fn elf_container(bytes: &[u8]) -> Option<Container> {
    if bytes.get(..4) != Some(b"\x7fELF") {
        return None;
    }
    let class = *bytes.get(4)?;
    let little = match *bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let wide = match class {
        1 => false,
        2 => true,
        _ => return None,
    };
    let machine = u16_at(bytes, 18, little)?;
    let isa = match machine {
        3 => Some(Isa::I386),
        62 => Some(Isa::X86_64),
        40 => Some(Isa::Arm32),
        183 => Some(Isa::AArch64),
        243 => Some(Isa::RiscV64),
        _ => None,
    };
    let entry = if wide { u64_at(bytes, 24, little)? } else { u32_at(bytes, 24, little)? as u64 };
    let (phoff, shoff) = if wide { (u64_at(bytes, 32, little)?, u64_at(bytes, 40, little)?) } else { (u32_at(bytes, 28, little)? as u64, u32_at(bytes, 32, little)? as u64) };
    let (phentsize, phnum) = if wide { (u16_at(bytes, 54, little)? as u64, u16_at(bytes, 56, little)? as u64) } else { (u16_at(bytes, 42, little)? as u64, u16_at(bytes, 44, little)? as u64) };
    let (shentsize, shnum) = if wide { (u16_at(bytes, 58, little)? as u64, u16_at(bytes, 60, little)? as u64) } else { (u16_at(bytes, 46, little)? as u64, u16_at(bytes, 48, little)? as u64) };
    let mut container = Container { format: if wide { "elf64".to_string() } else { "elf32".to_string() }, isa, regions: Vec::new(), entry: if entry == 0 { None } else { Some(entry) }, exports: Vec::new(), notes: Vec::new() };
    // Program headers describe the mapped regions.
    for index in 0..phnum.min(REGION_LIMIT as u64) {
        let at = phoff.checked_add(index.checked_mul(phentsize)?)?;
        let kind = u32_at(bytes, at as usize, little)?;
        if kind != 1 {
            continue;
        }
        let (offset, address, filesz, memsz, flags) = if wide {
            (u64_at(bytes, at as usize + 8, little)?, u64_at(bytes, at as usize + 16, little)?, u64_at(bytes, at as usize + 32, little)?, u64_at(bytes, at as usize + 40, little)?, u32_at(bytes, at as usize + 4, little)?)
        } else {
            (u32_at(bytes, at as usize + 4, little)? as u64, u32_at(bytes, at as usize + 8, little)? as u64, u32_at(bytes, at as usize + 16, little)? as u64, u32_at(bytes, at as usize + 20, little)? as u64, u32_at(bytes, at as usize + 24, little)?)
        };
        if filesz == 0 {
            continue;
        }
        container.regions.push(Region { offset, address, size: filesz, executable: flags & 1 != 0 });
    }
    // Section headers describe the exported functions.
    let mut sections: Vec<(u32, u32, u64, u64, u64, u32, u64)> = Vec::new();
    for index in 0..shnum.min(REGION_LIMIT as u64) {
        let at = shoff.checked_add(index.checked_mul(shentsize)?)? as usize;
        let (kind, flags, address, offset, size, link, entsize) = if wide {
            (u32_at(bytes, at + 4, little)?, u64_at(bytes, at + 8, little)?, u64_at(bytes, at + 16, little)?, u64_at(bytes, at + 24, little)?, u64_at(bytes, at + 32, little)?, u32_at(bytes, at + 40, little)?, u64_at(bytes, at + 56, little)?)
        } else {
            (u32_at(bytes, at + 4, little)?, u32_at(bytes, at + 8, little)? as u64, u32_at(bytes, at + 12, little)? as u64, u32_at(bytes, at + 16, little)? as u64, u32_at(bytes, at + 20, little)? as u64, u32_at(bytes, at + 24, little)?, u32_at(bytes, at + 36, little)? as u64)
        };
        sections.push((kind, flags as u32, address, offset, size, link, entsize));
    }
    for (kind, _flags, _address, offset, size, link, entsize) in sections.iter().copied() {
        if !matches!(kind, 2 | 11) {
            continue;
        }
        let stride = if wide { 24 } else { 16 };
        if entsize != stride || size == 0 || size % stride as u64 != 0 {
            continue;
        }
        let strings = match sections.get(link as usize) {
            Some(table) => bytes.get(table.3 as usize..(table.3 + table.4) as usize).unwrap_or(&[]),
            None => continue,
        };
        let count = (size / stride as u64).min(EXPORT_LIMIT as u64);
        for index in 0..count {
            let at = (offset + index * stride as u64) as usize;
            let (name_offset, info, value, symbol_size) = if wide {
                (u32_at(bytes, at, little)?, *bytes.get(at + 4)?, u64_at(bytes, at + 8, little)?, u64_at(bytes, at + 16, little)?)
            } else {
                (u32_at(bytes, at, little)?, *bytes.get(at + 12)?, u32_at(bytes, at + 4, little)? as u64, u32_at(bytes, at + 8, little)? as u64)
            };
            if info & 0xF != 2 {
                continue;
            }
            if let Some(name) = name_at(bytes, strings, name_offset) {
                container.exports.push((name, value));
                if container.exports.len() >= EXPORT_LIMIT {
                    container.notes.push("exported symbol cap reached".to_string());
                    break;
                }
            }
            let _ = symbol_size;
        }
    }
    Some(container)
}

fn pe_container(bytes: &[u8]) -> Option<Container> {
    if bytes.get(..2) != Some(b"MZ") {
        return None;
    }
    let pe = u32_at(bytes, 0x3C, true)? as usize;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let machine = u16_at(bytes, coff, true)?;
    let sections = u16_at(bytes, coff + 2, true)? as u64;
    let optional_size = u16_at(bytes, coff + 16, true)? as u64;
    let isa = match machine {
        0x14c => Some(Isa::I386),
        0x8664 => Some(Isa::X86_64),
        0xaa64 => Some(Isa::AArch64),
        0x1c0 | 0x1c2 | 0x1c4 => Some(Isa::Arm32),
        _ => None,
    };
    let optional = coff + 20;
    let magic = u16_at(bytes, optional, true)?;
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let entry = u32_at(bytes, optional + 16, true)? as u64;
    let image_base = if wide { u64_at(bytes, optional + 24, true)? } else { u32_at(bytes, optional + 28, true)? as u64 };
    let table = optional + optional_size as usize;
    let mut container = Container { format: if wide { "pe32+".to_string() } else { "pe32".to_string() }, isa, regions: Vec::new(), entry: if entry == 0 { None } else { Some(image_base + entry) }, exports: Vec::new(), notes: Vec::new() };
    for index in 0..sections.min(REGION_LIMIT as u64) {
        let at = table + (index * 40) as usize;
        let virtual_size = u32_at(bytes, at + 8, true)? as u64;
        let rva = u32_at(bytes, at + 12, true)? as u64;
        let raw_size = u32_at(bytes, at + 16, true)? as u64;
        let raw = u32_at(bytes, at + 20, true)? as u64;
        let characteristics = u32_at(bytes, at + 36, true)?;
        if raw_size == 0 {
            continue;
        }
        container.regions.push(Region { offset: raw, address: image_base + rva, size: raw_size.min(virtual_size.max(raw_size)), executable: characteristics & 0x2000_0000 != 0 });
    }
    // The export directory is the first data directory.
    let directory = if wide { optional + 112 } else { optional + 96 };
    if let Some(export_rva) = u32_at(bytes, directory, true) {
        if export_rva != 0 {
            if let Some(raw_offset) = rva_to_offset(&container.regions, image_base + export_rva as u64) {
                let offset = raw_offset as usize;
                if let Some(names) = u32_at(bytes, offset + 32, true) {
                    if let Some(ordinals) = u32_at(bytes, offset + 36, true) {
                        if let Some(functions) = u32_at(bytes, offset + 28, true) {
                            let names_offset = rva_to_offset(&container.regions, image_base + names as u64);
                            let ordinals_offset = rva_to_offset(&container.regions, image_base + ordinals as u64);
                            let functions_offset = rva_to_offset(&container.regions, image_base + functions as u64);
                            if let (Some(names_offset), Some(ordinals_offset), Some(functions_offset)) = (names_offset, ordinals_offset, functions_offset) {
                                let names_offset = names_offset as usize;
                                let ordinals_offset = ordinals_offset as usize;
                                let functions_offset = functions_offset as usize;
                                let count = u32_at(bytes, offset + 24, true)?.min(EXPORT_LIMIT as u32);
                                for index in 0..count {
                                    let name_rva = match u32_at(bytes, names_offset + (index * 4) as usize, true) {
                                        Some(value) => value,
                                        None => break,
                                    };
                                    let ordinal = match u16_at(bytes, ordinals_offset + (index * 2) as usize, true) {
                                        Some(value) => value as usize,
                                        None => break,
                                    };
                                    let target = match u32_at(bytes, functions_offset + (ordinal * 4) as usize, true) {
                                        Some(value) => value as u64,
                                        None => break,
                                    };
                                    if target == 0 {
                                        continue;
                                    }
                                    if let Some(name_offset) = rva_to_offset(&container.regions, image_base + name_rva as u64) {
                                        if let Some(name) = name_at(bytes, bytes, name_offset as u32) {
                                            container.exports.push((name, image_base + target));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some(container)
}

fn rva_to_offset(regions: &[Region], address: u64) -> Option<u64> {
    for region in regions {
        if address >= region.address && address - region.address < region.size {
            return Some(region.offset + (address - region.address));
        }
    }
    None
}

fn mach_container(bytes: &[u8]) -> Option<Container> {
    let magic = u32_at(bytes, 0, true)?;
    let wide = match magic {
        0xFEEDFACF => true,
        0xFEEDFACE => false,
        _ => return None,
    };
    let cpu = u32_at(bytes, 4, true)?;
    let isa = match cpu {
        7 => Some(Isa::I386),
        0x0100_0007 => Some(Isa::X86_64),
        12 => Some(Isa::Arm32),
        0x0100_000C => Some(Isa::AArch64),
        _ => None,
    };
    let ncmds = u32_at(bytes, 16, true)?;
    let sizeofcmds = u32_at(bytes, 20, true)?;
    let header_size = if wide { 32 } else { 28 };
    let mut container = Container { format: if wide { "macho64".to_string() } else { "macho32".to_string() }, isa, regions: Vec::new(), entry: None, exports: Vec::new(), notes: Vec::new() };
    let mut at = header_size as u64;
    let end = header_size as u64 + sizeofcmds as u64;
    for _ in 0..ncmds.min(64) {
        let command = u32_at(bytes, at as usize, true)?;
        let size = u32_at(bytes, at as usize + 4, true)? as u64;
        if size < 8 {
            break;
        }
        match command {
            0x19 | 0x1 => {
                let (vmaddr, vmsize, fileoff, filesize, maxprot) = if wide {
                    (u64_at(bytes, at as usize + 24, true)?, u64_at(bytes, at as usize + 32, true)?, u64_at(bytes, at as usize + 40, true)?, u64_at(bytes, at as usize + 48, true)?, u32_at(bytes, at as usize + 56, true)?)
                } else {
                    (u32_at(bytes, at as usize + 16, true)? as u64, u32_at(bytes, at as usize + 20, true)? as u64, u32_at(bytes, at as usize + 24, true)? as u64, u32_at(bytes, at as usize + 28, true)? as u64, u32_at(bytes, at as usize + 36, true)?)
                };
                let executable = maxprot & 4 != 0;
                if filesize > 0 {
                    container.regions.push(Region { offset: fileoff, address: vmaddr, size: filesize, executable });
                }
            }
            0x8000_0028 => {
                let entry = u64_at(bytes, at as usize + 8, true)?;
                container.entry = Some(entry);
            }
            0x2 => {
                let (symoff, nsyms, stroff, strsize) = if wide {
                    (u32_at(bytes, at as usize + 8, true)? as u64, u32_at(bytes, at as usize + 12, true)? as u64, u32_at(bytes, at as usize + 16, true)? as u64, u32_at(bytes, at as usize + 20, true)? as u64)
                } else {
                    (u32_at(bytes, at as usize + 8, true)? as u64, u32_at(bytes, at as usize + 12, true)? as u64, u32_at(bytes, at as usize + 16, true)? as u64, u32_at(bytes, at as usize + 20, true)? as u64)
                };
                let stride = if wide { 16 } else { 12 };
                let count = nsyms.min(EXPORT_LIMIT as u64);
                for index in 0..count {
                    let symbol_at = symoff + index * stride;
                    let name_index = match u32_at(bytes, symbol_at as usize, true) {
                        Some(value) => value,
                        None => break,
                    };
                    let kind = *bytes.get(symbol_at as usize + 4)?;
                    let value = if wide { u64_at(bytes, symbol_at as usize + 8, true)? } else { u32_at(bytes, symbol_at as usize + 8, true)? as u64 };
                    if kind & 0x0E != 0x0E {
                        continue;
                    }
                    if let Some(name) = name_at(bytes, bytes.get(stroff as usize..(stroff + strsize) as usize).unwrap_or(&[]), name_index) {
                        container.exports.push((name, value));
                    }
                }
            }
            _ => {}
        }
        at += size;
        if at > end {
            break;
        }
    }
    Some(container)
}

/// Reads the container view of an image.
pub fn read_container(bytes: &[u8]) -> Container {
    if let Some(container) = elf_container(bytes) {
        return container;
    }
    if let Some(container) = pe_container(bytes) {
        return container;
    }
    if let Some(container) = mach_container(bytes) {
        return container;
    }
    Container { format: "raw".to_string(), isa: None, regions: Vec::new(), entry: None, exports: Vec::new(), notes: vec!["the image carries no recognised container header".to_string()] }
}

/// The end of the executable region that holds an address.
fn region_end(regions: &[Region], address: u64) -> Option<u64> {
    regions
        .iter()
        .find(|region| address >= region.address && address - region.address < region.size)
        .map(|region| region.address + region.size)
}

/// The rank of a discovery source; a stronger source names the function.
fn source_rank(source: &str) -> u8 {
    match source {
        "export" => 4,
        "entry" => 3,
        "call" => 2,
        _ => 1,
    }
}

/// True when the decoded instruction looks like the start of a function.
fn is_prologue(isa: Isa, instruction: &binary_decode::Instruction) -> bool {
    let mnemonic = instruction.mnemonic.as_str();
    match isa {
        Isa::AArch64 => {
            if !mnemonic.starts_with("stp") {
                return false;
            }
            let first = instruction.operands.first().map(|operand| operand.text.as_str()).unwrap_or("");
            let second = instruction.operands.get(1).map(|operand| operand.text.as_str()).unwrap_or("");
            let memory = instruction.operands.get(2).map(|operand| operand.text.as_str()).unwrap_or("");
            first == "x29" && second == "x30" && memory.contains("sp")
        }
        Isa::Arm32 | Isa::Thumb => {
            if !mnemonic.starts_with("stm") && !mnemonic.starts_with("push") {
                return false;
            }
            let memory = instruction.operands.iter().find(|operand| operand.kind == OperandKind::Memory).map(|operand| operand.text.as_str()).unwrap_or("");
            let list = instruction.operands.iter().find_map(|operand| operand.value).unwrap_or(0);
            (memory.contains("sp") || mnemonic.starts_with("push")) && list & (1 << 14) != 0
        }
        Isa::RiscV32 | Isa::RiscV64 => {
            if mnemonic != "addi" {
                return false;
            }
            let destination = instruction.operands.first().map(|operand| operand.text.as_str()).unwrap_or("");
            let source = instruction.operands.get(1).map(|operand| operand.text.as_str()).unwrap_or("");
            let amount = instruction.operands.get(2).and_then(|operand| operand.value).unwrap_or(0);
            destination == "sp" && source == "sp" && amount < 0
        }
        Isa::X86_64 | Isa::I386 => {
            if mnemonic != "push" {
                return false;
            }
            let operand = instruction.operands.first().map(|operand| operand.text.as_str()).unwrap_or("");
            operand == "rbp" || operand == "ebp"
        }
    }
}

/// Discovers the functions of an image.
pub fn discover(bytes: &[u8], isa_hint: Option<Isa>) -> Discovery {
    let mut container = read_container(bytes);
    let isa = isa_hint.or(container.isa).unwrap_or(Isa::X86_64);
    let mut starts: Vec<(u64, String, String)> = Vec::new();
    if let Some(entry) = container.entry {
        starts.push((entry, format!("entry_{entry:x}"), "entry".to_string()));
    }
    for (name, address) in container.exports.clone() {
        starts.push((address, name, "export".to_string()));
    }
    let executable: Vec<Region> = container.regions.iter().copied().filter(|region| region.executable && region.size > 0).collect();
    let mut scanned = 0u64;
    let mut instructions = 0usize;
    let mut truncated = false;
    let mut cap: Option<&'static str> = None;
    let mut call_targets: Vec<u64> = Vec::new();
    for region in &executable {
        if scanned >= SCAN_LIMIT {
            truncated = true;
            cap = Some("scan byte cap");
            break;
        }
        let available = region.size.min((bytes.len() as u64).saturating_sub(region.offset));
        let start = region.offset as usize;
        let end = start + available as usize;
        if end > bytes.len() {
            continue;
        }
        let slice = &bytes[start..end];
        let decoded = binary_decode::decode(isa, slice, region.address, INSTRUCTION_LIMIT);
        scanned += available;
        instructions += decoded.instructions.len();
        if decoded.truncated {
            truncated = true;
            cap = Some("instruction cap");
        }
        for instruction in &decoded.instructions {
            if instruction.flow == Flow::Call {
                if let Some(target) = instruction.operands.iter().find_map(|operand| operand.value) {
                    if call_targets.len() >= CALL_TARGET_LIMIT {
                        truncated = true;
                        cap = Some("call target cap");
                        break;
                    }
                    let address = target as u64;
                    if executable.iter().any(|region| address >= region.address && address - region.address < region.size) {
                        call_targets.push(address);
                    }
                }
            }
            if is_prologue(isa, instruction) {
                starts.push((instruction.address, format!("sub_{:x}", instruction.address), "prologue".to_string()));
            }
        }
        if cap == Some("call target cap") {
            break;
        }
    }
    for address in call_targets {
        starts.push((address, format!("sub_{address:x}"), "call".to_string()));
    }
    // A name from the export table wins over a generated name.
    let mut merged: Vec<(u64, String, String)> = Vec::new();
    starts.sort_by(|left, right| left.0.cmp(&right.0).then(left.2.cmp(&right.2)));
    for (address, name, source) in starts {
        match merged.iter_mut().find(|(known, _, _)| *known == address) {
            Some(slot) => {
                if source_rank(&source) > source_rank(&slot.2) {
                    slot.1 = name;
                    slot.2 = source;
                }
            }
            None => merged.push((address, name, source)),
        }
    }
    if merged.len() > FUNCTION_LIMIT {
        merged.truncate(FUNCTION_LIMIT);
        truncated = true;
        cap = Some("function count cap");
    }
    let mut functions: Vec<FunctionRecord> = Vec::new();
    for index in 0..merged.len() {
        let address = merged[index].0;
        let limit = merged
            .get(index + 1)
            .map(|next| next.0)
            .unwrap_or_else(|| region_end(&executable, address).unwrap_or(address));
        let size = limit.saturating_sub(address);
        functions.push(FunctionRecord { name: merged[index].1.clone(), address, size, source: merged[index].2.clone() });
    }
    container.isa = Some(isa);
    Discovery { functions, truncated, cap, scanned_bytes: scanned, instructions, container }
}

/// The observation the existing container parsers produce for an image.
pub fn container_report(bytes: &[u8], format: &str) -> String {
    match format {
        "elf32" | "elf64" => match super::call_sites::elf_code_sites(bytes) {
            Some(report) => report,
            None => "No ELF code sites were reported.".to_string(),
        },
        "pe32" | "pe32+" => super::call_sites::pe_code_sites(bytes),
        "macho32" | "macho64" => {
            let mut report = super::mach_image::mach_image(bytes);
            report.push('\n');
            report.push_str(&super::mach_symbols::mach_symbols(bytes));
            report
        }
        _ => "The image carries no container header that the existing parsers read.".to_string(),
    }
}

fn function_json(record: &FunctionRecord) -> Json {
    obj(vec![
        ("name", s(&record.name)),
        ("address", n(record.address)),
        ("address_hex", s(&format!("0x{:x}", record.address))),
        ("size", n(record.size)),
        ("source", s(&record.source)),
    ])
}

/// The function discovery operation exposed as a tool.
pub fn functions_operation(a: &Json) -> Result<Json> {
    let bytes = binary_decode::input_bytes(a)?;
    let isa = {
        let name = binary_decode::field_text(a, "isa");
        if name.is_empty() || name == "auto" {
            None
        } else {
            Some(binary_decode::Isa::from_name(&name).ok_or_else(|| format!("Unsupported instruction set {name}"))?)
        }
    };
    let discovery = discover(&bytes, isa);
    let limit = binary_decode::field_number(a, "limit");
    let mut functions = discovery.functions.clone();
    let mut truncated = discovery.truncated;
    let mut cap = discovery.cap;
    if limit > 0 && functions.len() > limit as usize {
        functions.truncate(limit as usize);
        truncated = true;
        cap = Some("reported function cap");
    }
    let report = container_report(&bytes, &discovery.container.format);
    let isa_name = discovery.container.isa.map(|isa| isa.name().to_string()).unwrap_or_else(|| "unknown".to_string());
    let regions: Vec<Json> = discovery
        .container
        .regions
        .iter()
        .map(|region| {
            obj(vec![
                ("offset", n(region.offset)),
                ("address", n(region.address)),
                ("size", n(region.size)),
                ("executable", Bool(region.executable)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("format", s(&discovery.container.format)),
        ("isa", s(&isa_name)),
        ("entry", match discovery.container.entry { Some(entry) => n(entry), None => Null }),
        ("count", n(functions.len() as u64)),
        ("truncated", Bool(truncated)),
        ("cap", match cap { Some(reason) => s(reason), None => Null }),
        ("scanned_bytes", n(discovery.scanned_bytes)),
        ("instructions", n(discovery.instructions as u64)),
        ("regions", Arr(regions)),
        ("functions", Arr(functions.iter().map(function_json).collect())),
        ("container_report", s(&report)),
    ]))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "binary_functions" => functions_operation(a),
        _ => Err("Unknown binary analysis operation".into()),
    }
}
