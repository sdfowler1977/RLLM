//! Image-backed native call, ABI, and value-flow analysis.
//!
//! This module reads the currently open image through the product's verified
//! image loader and decodes its executable mappings with the in-process
//! instruction decoders. Indirect relationships remain explicitly unknown
//! unless their memory target can be read from the same image.

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Address {
    space: String,
    value: u64,
}

impl Address {
    fn parse(text: &str) -> Result<Self, String> {
        let (space, raw) = text.rsplit_once(':').unwrap_or(("", text));
        let digits = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
            .ok_or_else(|| format!("Invalid native address {text:?}"))?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!("Invalid native address {text:?}"));
        }
        let value = u64::from_str_radix(digits, 16)
            .map_err(|_| format!("Native address is outside the supported range: {text}"))?;
        Ok(Self { space: space.to_owned(), value })
    }

    fn shown(&self) -> String {
        if self.space.is_empty() || self.space == "ram" {
            format!("0x{:x}", self.value)
        } else {
            format!("{}:0x{:x}", self.space, self.value)
        }
    }

    fn add(&self, offset: u64) -> Option<Self> {
        Some(Self { space: self.space.clone(), value: self.value.checked_add(offset)? })
    }
}

#[derive(Clone)]
struct MemoryRegion {
    name: String,
    start: Address,
    executable: bool,
    readable: bool,
    writable: bool,
    bytes: Vec<u8>,
    architecture: String,
}

impl MemoryRegion {
    fn contains(&self, address: &Address) -> bool {
        address.space == self.start.space
            && address.value >= self.start.value
            && address.value - self.start.value < self.bytes.len() as u64
    }

    fn bytes_at(&self, address: &Address) -> Option<&[u8]> {
        if !self.contains(address) { return None; }
        let offset = usize::try_from(address.value - self.start.value).ok()?;
        self.bytes.get(offset..)
    }
}

#[derive(Clone)]
struct Symbol {
    address: Address,
    name: String,
    kind: String,
    external: bool,
}

struct BinaryImage {
    path: String,
    identity: Json,
    digest: String,
    format: String,
    architecture: String,
    image_base: u64,
    regions: Vec<MemoryRegion>,
    symbols: Vec<Symbol>,
    annotations: BTreeMap<u64, Json>,
    import_targets: BTreeMap<Address, String>,
    entry_points: Vec<Address>,
    symbol_coverage: String,
    symbols_complete: bool,
    limitations: Vec<String>,
}

impl BinaryImage {
    fn open(args: &Json) -> Result<Self, String> {
        let empty = Obj(crate::JsonObject::new());
        let mut requested = BTreeMap::new();
        let explicit_document = optional_text(args, "document");
        let active = crate::session_db::active_document();
        let document = match (explicit_document, active.as_ref()) {
            (Some(document), Some(active)) if document == active.name || document == active.path.to_string_lossy() => {
                Some(active.path.to_string_lossy().into_owned())
            }
            (Some(document), Some(active)) => {
                return Err(format!("Document is not open: {document} (active document is {})", active.name));
            }
            (Some(document), None) => Some(document.to_owned()),
            (None, Some(active)) => Some(active.path.to_string_lossy().into_owned()),
            (None, None) => None,
        };
        if let Some(document) = document {
            crate::image_load::bind_open_image(&document)?;
            requested.insert("document".into(), Str(document));
        }
        let requested = Obj(requested.into());
        let segments = crate::image_load::call("list_segments", &requested)?;
        let overview = crate::image_load::call("inspect_native_load_image", &empty)?;
        let path = required_text(&overview, "caller_input_path")?.to_owned();
        let subject = overview.get("subject")?;
        let identity = subject.get("identity")?.clone();
        let digest = required_text(&identity, "sha256")?.to_owned();
        let annotations = load_annotations(&digest)?;
        let format = identity.get("format").and_then(Json::text).unwrap_or("unknown").to_owned();
        let architecture = identity.get("architecture").and_then(Json::text).unwrap_or("unknown").to_owned();
        let names = crate::image_load::call("list_names", &empty)?;
        let segment_rows = segments.get("normalized_result")?.array()?;
        let name_rows = names.get("normalized_result")?.array()?;
        let mut regions = Vec::new();
        let mut limitations = Vec::new();
        if let Ok(items) = segments.get("limitations").and_then(Json::array) {
            limitations.extend(items.iter().filter_map(|item| item.text().ok().map(str::to_owned)));
        }
        if let Ok(items) = names.get("limitations").and_then(Json::array) {
            limitations.extend(items.iter().filter_map(|item| item.text().ok().map(str::to_owned)));
        }
        for row in segment_rows {
            let start = match row.get("start").and_then(Json::text).and_then(Address::parse) {
                Ok(value) => value,
                Err(error) => { limitations.push(format!("A mapped region start was not readable: {error}")); continue; }
            };
            let file_size = number_field(row, "file_size").unwrap_or(0);
            let name = row.get("name").and_then(Json::text).unwrap_or("image-region").to_owned();
            let executable = matches!(row.get("executable"), Ok(Bool(true)));
            let readable = matches!(row.get("readable"), Ok(Bool(true)));
            let writable = matches!(row.get("writable"), Ok(Bool(true)));
            let region_arch = row.get("architecture").or_else(|_| row.get("architecture_name")).and_then(Json::text).unwrap_or(&architecture).to_owned();
            let mut bytes = Vec::new();
            let mut offset = 0u64;
            while offset < file_size {
                let count = (file_size - offset).min(16 * 1024 * 1024);
                let at = start.add(offset).ok_or("Mapped image address overflowed")?;
                let result = crate::image_load::call("read_bytes", &object(vec![
                    ("address", Str(at.shown())),
                    ("length", Num(count.to_string())),
                ]))?;
                let data = result.get("normalized_result")?;
                let hex = required_text(data, "bytes_hex")?;
                let mut chunk = decode_hex(hex)?;
                if chunk.is_empty() {
                    limitations.push(format!("{} at {} has no readable file-backed bytes.", name, at.shown()));
                    break;
                }
                let returned = chunk.len() as u64;
                bytes.append(&mut chunk);
                offset = offset.checked_add(returned).ok_or("Mapped byte cursor overflowed")?;
                if returned < count {
                    limitations.push(format!("{} at {} yielded a partial file-backed byte range.", name, at.shown()));
                    break;
                }
            }
            regions.push(MemoryRegion { name, start, executable, readable, writable, bytes, architecture: region_arch });
        }
        let mut symbols = Vec::new();
        let mut names_complete = true;
        let symbol_report = names.get("raw_result").ok().and_then(|raw| raw.get("coverage").ok()).and_then(|value| value.text().ok());
        if let Some(value) = symbol_report { /* The loader reports textual coverage; preserve it below. */ let _ = value; }
        for row in name_rows {
            let address = match row.get("address").and_then(Json::text).and_then(Address::parse) {
                Ok(value) => value,
                Err(_) => { names_complete = false; continue; }
            };
            let name = row.get("value").and_then(Json::text).unwrap_or("").to_owned();
            let symbol = row.get("symbol");
            let kind = symbol.as_ref().ok().and_then(|value| value.get("type").ok()).and_then(|value| value.text().ok()).unwrap_or("unknown").to_owned();
            let external = matches!(symbol.and_then(|value| value.get("external")), Ok(Bool(true)));
            if !name.is_empty() { symbols.push(Symbol { address, name, kind, external }); }
        }
        let symbols_complete = matches!(names.get("symbols_complete"), Ok(Bool(true))) && names_complete;
        let symbol_coverage = names.get("coverage").and_then(Json::text).unwrap_or("Image symbol coverage was not reported.").to_owned();
        if !symbols_complete { limitations.push(format!("Symbol discovery is partial: {symbol_coverage}")); }
        let mut entry_points = Vec::new();
        if let Ok(points) = overview.get("normalized_result")?.get("observations")?.get("entry_points")?.array() {
            for point in points {
                if let Ok(text) = point.text() {
                    if let Ok(address) = Address::parse(text) { entry_points.push(address); }
                }
            }
        }
        regions.sort_by(|left, right| left.start.cmp(&right.start));
        symbols.sort_by(|left, right| left.address.cmp(&right.address).then_with(|| left.name.cmp(&right.name)));
        limitations.sort();
        limitations.dedup();
        let image_base = regions.iter().map(|region| region.start.value).min().unwrap_or(0);
        let mut image = Self { path, identity, digest, format, architecture, image_base, regions, symbols, annotations, import_targets: BTreeMap::new(), entry_points, symbol_coverage, symbols_complete, limitations };
        if image.format == "pe" {
            image.import_targets = image.parse_pe_import_targets();
        }
        Ok(image)
    }

    fn procedure_starts(&self) -> BTreeSet<Address> {
        let mut starts = BTreeSet::new();
        for symbol in &self.symbols {
            let is_function = symbol.kind == "function" || symbol.kind == "func" || symbol.kind == "procedure";
            let executable_symbol = self.executable_region(&symbol.address).is_some();
            if !symbol.external && executable_symbol && (is_function || self.format == "pe") {
                starts.insert(symbol.address.clone());
            }
        }
        for entry in &self.entry_points {
            if self.executable_region(entry).is_some() { starts.insert(entry.clone()); }
        }
        starts
    }

    fn executable_region(&self, address: &Address) -> Option<&MemoryRegion> {
        self.regions.iter().find(|region| region.executable && region.contains(address))
    }

    fn any_region(&self, address: &Address) -> Option<&MemoryRegion> {
        self.regions.iter().find(|region| region.contains(address))
    }

    fn symbol_at(&self, address: &Address) -> Option<&Symbol> {
        self.symbols.iter().find(|symbol| symbol.address == *address)
    }

    fn name_at(&self, address: &Address) -> String {
        self.annotations.get(&address.value)
            .and_then(|annotation| optional_text(annotation, "name"))
            .map(str::to_owned)
            .unwrap_or_else(|| self.base_name_at(address))
    }

    fn base_name_at(&self, address: &Address) -> String {
        self.symbol_at(address).map(|symbol| symbol.name.clone())
            .or_else(|| self.import_targets.get(address).cloned())
            .unwrap_or_else(|| format!("sub_{:x}", address.value))
    }

    fn resolve_procedure(&self, text: &str) -> Result<Address, String> {
        if let Ok(address) = Address::parse(text) {
            if self.executable_region(&address).is_none() {
                if self.import_targets.contains_key(&address) { return Ok(address); }
                return Err(format!("Address {} is not in a file-backed executable mapping", address.shown()));
            }
            let exact = self.symbols.iter().find(|symbol| symbol.address == address && !symbol.external && matches!(symbol.kind.as_str(), "function" | "func" | "procedure"));
            if exact.is_some() { return Ok(address); }
            let containing = self.procedure_starts().into_iter()
                .filter(|entry| entry.space == address.space && entry.value <= address.value)
                .filter(|entry| self.executable_region(entry).is_some())
                .max_by_key(|entry| entry.value);
            if let Some(entry) = containing {
                // A PE may have executable call destinations that are not exports.
                // Do not silently attribute such an address to the nearest earlier
                // export: use that entry only when its decoded body actually covers
                // the requested address. Otherwise preserve the address supplied by
                // the caller as a candidate function entry.
                if decode_function(self, &entry).ok().is_some_and(|function| {
                    function.instructions.iter().any(|instruction| instruction.address == address)
                }) {
                    return Ok(entry);
                }
            }
            return Ok(address);
        }
        let mut imported = self.import_targets.iter().filter(|(_, name)| name.as_str() == text);
        if let Some((address, _)) = imported.next() {
            if imported.any(|(other, _)| other != address) {
                return Err(format!("Imported function {text:?} resolves to multiple image slots"));
            }
            return Ok(address.clone());
        }
        let mut found = self.symbols.iter().filter(|symbol| symbol.name == text && !symbol.external);
        let first = found.next().ok_or_else(|| format!("No function symbol resolves {text:?}"))?;
        if found.any(|item| item.address != first.address) {
            return Err(format!("Function symbol {text:?} resolves to multiple addresses"));
        }
        if !matches!(first.kind.as_str(), "function" | "func" | "procedure")
            && self.executable_region(&first.address).is_none()
        {
            return Err(format!("Symbol {text:?} is not classified as a function"));
        }
        Ok(first.address.clone())
    }

    fn read_pointer(&self, at: &Address, bytes: usize, little: bool) -> Option<u64> {
        let region = self.any_region(at)?;
        let raw = region.bytes_at(at)?.get(..bytes)?;
        let mut word = [0u8; 8];
        if little { word[..bytes].copy_from_slice(raw); Some(u64::from_le_bytes(word)) }
        else { word[8 - bytes..].copy_from_slice(raw); Some(u64::from_be_bytes(word)) }
    }

    fn read_ascii_string(&self, at: &Address) -> Option<String> {
        let bytes = self.any_region(at)?.bytes_at(at)?;
        let end = bytes.iter().take(4096).position(|byte| *byte == 0)?;
        if end == 0 || !bytes[..end].iter().all(|byte| byte.is_ascii_graphic() || *byte == b' ') {
            return None;
        }
        String::from_utf8(bytes[..end].to_vec()).ok()
    }

    fn parse_pe_import_targets(&self) -> BTreeMap<Address, String> {
        let mut targets = BTreeMap::new();
        if self.format != "pe" || self.image_base == 0 { return targets; }
        let space = self.regions.iter().min_by_key(|region| region.start.value)
            .map(|region| region.start.space.clone()).unwrap_or_default();
        let base = Address { space, value: self.image_base };
        let Some(lfanew_at) = base.add(0x3c) else { return targets; };
        let Some(lfanew) = self.read_pointer(&lfanew_at, 4, true) else { return targets; };
        let Some(pe_at) = base.add(lfanew) else { return targets; };
        if self.any_region(&pe_at).and_then(|region| region.bytes_at(&pe_at)).and_then(|bytes| bytes.get(..4)) != Some(b"PE\0\0") {
            return targets;
        }
        let Some(optional_at) = pe_at.add(24) else { return targets; };
        let Some(magic) = self.read_pointer(&optional_at, 2, true) else { return targets; };
        let (width, directory_offset) = match magic { 0x20b => (8usize, 112u64), 0x10b => (4usize, 96u64), _ => return targets };
        let Some(import_directory_at) = optional_at.add(directory_offset + 8) else { return targets; };
        let Some(import_rva) = self.read_pointer(&import_directory_at, 4, true) else { return targets; };
        if import_rva == 0 { return targets; }
        let Some(descriptor_start) = base.add(import_rva) else { return targets; };
        for descriptor_index in 0..2048u64 {
            let Some(descriptor) = descriptor_start.add(descriptor_index.saturating_mul(20)) else { break; };
            let read_u32 = |offset: u64| descriptor.add(offset).and_then(|at| self.read_pointer(&at, 4, true)).map(|value| value as u32);
            let original_thunk = read_u32(0).unwrap_or(0) as u64;
            let name_rva = read_u32(12).unwrap_or(0) as u64;
            let first_thunk = read_u32(16).unwrap_or(0) as u64;
            if original_thunk == 0 && name_rva == 0 && first_thunk == 0 { break; }
            if name_rva == 0 || first_thunk == 0 { continue; }
            let Some(dll_at) = base.add(name_rva) else { continue; };
            let dll = self.read_ascii_string(&dll_at).unwrap_or_else(|| "unknown-library".into());
            let lookup_rva = if original_thunk == 0 { first_thunk } else { original_thunk };
            let ordinal_mask = if width == 8 { 1u64 << 63 } else { 1u64 << 31 };
            for thunk_index in 0..65_536u64 {
                let Some(byte_offset) = thunk_index.checked_mul(width as u64) else { break; };
                let Some(lookup_at) = base.add(lookup_rva.saturating_add(byte_offset)) else { break; };
                let Some(value) = self.read_pointer(&lookup_at, width, true) else { break; };
                if value == 0 { break; }
                let imported_name = if value & ordinal_mask != 0 {
                    format!("#{}", value & !ordinal_mask)
                } else {
                    let name_rva = (value as u32 as u64).saturating_add(2);
                    let Some(name_at) = base.add(name_rva) else { continue; };
                    let Some(name) = self.read_ascii_string(&name_at) else { continue; };
                    name
                };
                let Some(slot) = base.add(first_thunk.saturating_add(byte_offset)) else { break; };
                targets.insert(slot, format!("{dll}!{imported_name}"));
            }
        }
        targets
    }
}

#[derive(Clone, Debug)]
struct RegisterOperand {
    name: String,
    size: u32,
}

#[derive(Clone, Debug)]
struct DecodedInstruction {
    address: Address,
    length: usize,
    mnemonic: String,
    text: String,
    flow: String,
    conditional: bool,
    computed: bool,
    targets: Vec<Address>,
    reads: Vec<RegisterOperand>,
    writes: Vec<RegisterOperand>,
    constants: Vec<(u64, u32)>,
    memory_operands: Vec<(usize, String, Option<Address>, u32)>,
    static_addresses: Vec<Address>,
}

#[derive(Clone)]
struct CallSite {
    address: Address,
    target: Option<Address>,
    target_name: Option<String>,
    indirect: bool,
    resolution: String,
    reason: Option<String>,
}

struct FunctionAnalysis {
    address: Address,
    instructions: Vec<DecodedInstruction>,
    calls: Vec<CallSite>,
    limitations: Vec<String>,
    complete: bool,
}

struct TraceCallBinding {
    caller: Address,
    callee: Address,
    call_node: String,
    call_address: String,
    argument_registers: Vec<Option<String>>,
    pointer_bytes: u32,
    has_output: bool,
    evidence_id: String,
}

fn decode_instruction(image: &BinaryImage, address: &Address) -> Result<DecodedInstruction, String> {
    let region = image.executable_region(address).ok_or_else(|| format!("Address {} is outside file-backed executable bytes", address.shown()))?;
    let bytes = region.bytes_at(address).ok_or_else(|| format!("Address {} has no bytes", address.shown()))?;
    let arch = architecture_class(&region.architecture, &image.format);
    let (length, mnemonic, text, flow, conditional, computed, targets, mut reads, mut writes, constants, memory, static_addresses) = match arch {
        Arch::X86(machine) => {
            let instruction = crate::x86_decode::decode(bytes, machine, address.value)?;
            let (flow, conditional, computed, targets) = match instruction.flow {
                crate::x86_decode::Flow::Fallthrough => ("fallthrough", false, false, Vec::new()),
                crate::x86_decode::Flow::Call { indirect, target } => ("call", false, indirect, target.into_iter().collect()),
                crate::x86_decode::Flow::Jump { indirect, conditional, target } => ("jump", conditional, indirect, target.into_iter().collect()),
                crate::x86_decode::Flow::Return => ("return", false, true, Vec::new()),
                crate::x86_decode::Flow::Terminal => ("terminal", false, false, Vec::new()),
            };
            let mut reads = Vec::new();
            let mut writes = Vec::new();
            let mut constants = Vec::new();
            let mut mem = Vec::new();
            for operand in &instruction.operands {
                let operand_registers = match operand.kind {
                    crate::x86_decode::OperandKind::Register => {
                        registers_in(&operand.raw, false)
                    }
                    crate::x86_decode::OperandKind::Immediate => {
                        if let Some(component) = operand.components.first() {
                            if let Some(value) = component.value.as_deref().and_then(parse_numeric) {
                                constants.push((value, component.bit_width.unwrap_or(64)));
                            }
                        }
                        Vec::new()
                    }
                    crate::x86_decode::OperandKind::Memory => {
                        let component = operand.components.first();
                        let slot = component.and_then(|value| value.value.as_deref()).and_then(|value| Address::parse(value).ok());
                        mem.push((operand.index, operand.raw.clone(), slot, component.and_then(|value| value.bit_width).unwrap_or(64)));
                        registers_in(&operand.raw, false)
                    }
                    crate::x86_decode::OperandKind::Relative => Vec::new(),
                };
                let written_destination = operand.index == 0 && operand.kind == crate::x86_decode::OperandKind::Register && writes_first(&instruction.mnemonic);
                if written_destination {
                    writes.extend(operand_registers.iter().cloned());
                    if reads_destination(&instruction.mnemonic) || (instruction.mnemonic == "imul" && instruction.operands.len() == 2) {
                        reads.extend(operand_registers);
                    }
                } else {
                    reads.extend(operand_registers);
                }
            }
            (instruction.length, instruction.mnemonic, instruction.text, flow, conditional, computed, targets.into_iter().map(|value| Address { space: address.space.clone(), value }).collect(), reads, writes, constants, mem, Vec::new())
        }
        Arch::A64 => {
            if address.value % 4 != 0 { return Err(format!("AArch64 instruction address {} is not word-aligned", address.shown())); }
            if bytes.len() < 4 { return Err(format!("Truncated AArch64 instruction at {}", address.shown())); }
            let word = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| "AArch64 instruction word could not be read")?);
            let instruction = crate::a64_decode::decode(word, address.value);
            let mut reads = Vec::new();
            let mut writes = Vec::new();
            for (index, operand) in instruction.operands.iter().enumerate() {
                let registers = registers_in(&operand.raw, true);
                if a64_writes_operand(&instruction.mnemonic, index) {
                    writes.extend(registers.iter().cloned());
                    if index == 0 && a64_reads_destination(&instruction.mnemonic) { reads.extend(registers); }
                } else {
                    reads.extend(registers);
                }
            }
            if instruction.flow.kind == "call" {
                writes.push(RegisterOperand { name: "x30".into(), size: 64 });
            }
            let targets = instruction.flow.destinations.iter().copied().map(|value| Address { space: address.space.clone(), value }).collect();
            let mut constants = Vec::new();
            for operand in &instruction.operands {
                for component in &operand.components {
                    if component.kind == "immediate" {
                        if let Some(value) = component.value.as_deref().and_then(parse_numeric) {
                            constants.push((value, component.bit_width.unwrap_or(64)));
                        }
                    }
                }
            }
            let mut memory = Vec::new();
            let mut static_addresses = Vec::new();
            for (index, operand) in instruction.operands.iter().enumerate() {
                if operand.provider_type == 3 {
                    let width = if instruction.mnemonic.starts_with("ld") { writes.first().map(|register| register.size).unwrap_or(64) } else { 64 };
                    memory.push((index, operand.raw.clone(), None, width));
                }
                for component in &operand.components {
                    if component.kind == "address" {
                        if let Some(value) = component.value.as_deref().and_then(parse_numeric) {
                            static_addresses.push(Address { space: address.space.clone(), value });
                        }
                    }
                }
            }
            static_addresses.sort();
            static_addresses.dedup();
            (4, instruction.mnemonic, instruction.text, instruction.flow.kind, instruction.flow.conditional, instruction.flow.computed, targets, reads, writes, constants, memory, static_addresses)
        }
        Arch::Unsupported(label) => return Err(format!("The in-process decoder does not support {label} instructions")),
    };
    reads.sort_by(|left, right| left.name.cmp(&right.name));
    reads.dedup_by(|left, right| left.name == right.name);
    writes.sort_by(|left, right| left.name.cmp(&right.name));
    writes.dedup_by(|left, right| left.name == right.name);
    Ok(DecodedInstruction { address: address.clone(), length, mnemonic, text, flow: flow.to_owned(), conditional, computed, targets, reads, writes, constants, memory_operands: memory, static_addresses })
}

#[derive(Clone, Copy)]
enum Arch { X86(crate::x86_decode::Machine), A64, Unsupported(&'static str) }

fn architecture_class(value: &str, format: &str) -> Arch {
    let name = value.to_ascii_lowercase();
    if name.contains("aarch64") || name.contains("arm64") || name == "arm64e" { return Arch::A64; }
    if name.contains("x86_64") || name.contains("x86-64") || name == "amd64" || (name == "unknown" && format == "pe") { return Arch::X86(crate::x86_decode::Machine::Bits64); }
    if name == "x86" || name.contains("i386") || name.contains("i686") { return Arch::X86(crate::x86_decode::Machine::Bits32); }
    if name.contains("arm") { return Arch::Unsupported("32-bit Arm"); }
    Arch::Unsupported("unknown-architecture")
}

fn decode_function(image: &BinaryImage, start: &Address) -> Result<FunctionAnalysis, String> {
    let known = image.procedure_starts();
    if image.executable_region(start).is_none() { return Err(format!("Procedure {} is not in executable bytes", start.shown())); }
    let mut pending = VecDeque::from([start.clone()]);
    let mut visited = BTreeSet::new();
    let mut instructions = BTreeMap::<Address, DecodedInstruction>::new();
    let mut limitations = Vec::new();
    let mut complete = true;
    loop {
        while let Some(address) = pending.pop_front() {
            if visited.contains(&address) { continue; }
            if address != *start && known.contains(&address) { continue; }
            let Some(_region) = image.executable_region(&address) else { continue };
            visited.insert(address.clone());
            let decoded = match decode_instruction(image, &address) {
                Ok(value) => value,
                Err(error) => { complete = false; limitations.push(format!("Decoding stopped at {}: {error}", address.shown())); continue; }
            };
            let next = address.add(decoded.length as u64).ok_or("Instruction address overflowed")?;
            let should_fall = matches!(decoded.flow.as_str(), "fallthrough" | "call") || (decoded.flow == "jump" && decoded.conditional);
            if should_fall && image.executable_region(&next).is_some() { pending.push_back(next); }
            if decoded.flow == "jump" {
                for target in &decoded.targets {
                    if image.executable_region(target).is_some() { pending.push_back(target.clone()); }
                }
            }
            instructions.insert(address, decoded);
        }

        let inferred = resolve_a64_computed_flows(image, start, &instructions);
        let mut added_branch = false;
        for (site, target) in inferred {
            let Some(instruction) = instructions.get_mut(&site) else { continue };
            if instruction.flow != "jump" || !instruction.computed || !instruction.targets.is_empty()
                || (image.executable_region(&target).is_none() && !image.import_targets.contains_key(&target)) { continue; }
            instruction.targets.push(target.clone());
            if !visited.contains(&target) { pending.push_back(target); }
            added_branch = true;
        }
        if !added_branch { break; }
    }
    if instructions.is_empty() { return Err(format!("No decodable instructions were found at {}", start.shown())); }

    let inferred = resolve_a64_computed_flows(image, start, &instructions);
    let mut calls = Vec::new();
    for instruction in instructions.values().filter(|instruction| instruction.flow == "call") {
        let direct = instruction.targets.first().cloned();
        let region = image.executable_region(&instruction.address);
        let (target, name, resolution, reason) = if let Some(target) = direct {
            let symbol = image.symbol_at(&target);
            (Some(target), symbol.map(|item| item.name.clone()), "direct".to_owned(), None)
        } else if let Some(target) = inferred.get(&instruction.address).cloned() {
            let name = image.import_targets.get(&target).cloned().or_else(|| image.symbol_at(&target).map(|item| item.name.clone()));
            let resolution = if image.import_targets.contains_key(&target) { "resolved-import-slot" } else { "resolved-register-value" };
            (Some(target), name, resolution.to_owned(), None)
        } else if instruction.computed {
            region.map(|region| resolve_indirect(image, instruction, is_32bit_arch(&region.architecture)))
                .unwrap_or_else(|| (None, None, "unresolved".into(), Some("Call site is outside file-backed executable bytes.".into())))
        } else {
            (None, None, "unresolved".to_owned(), Some("The call instruction has no statically decoded destination.".to_owned()))
        };
        if instruction.computed && target.is_none() {
            complete = false;
            limitations.push(format!("Computed call at {} has no statically recovered destination.", instruction.address.shown()));
        }
        calls.push(CallSite { address: instruction.address.clone(), target, target_name: name, indirect: instruction.computed, resolution, reason });
    }
    for instruction in instructions.values().filter(|instruction| instruction.flow == "jump" && instruction.computed && instruction.targets.is_empty()) {
        complete = false;
        limitations.push(format!("Computed branch at {} has no statically recovered destination.", instruction.address.shown()));
    }
    for instruction in instructions.values().filter(|instruction| instruction.flow == "jump" && instruction.computed) {
        let Some(target) = instruction.targets.first() else { continue; };
        let Some(name) = image.import_targets.get(target) else { continue; };
        calls.push(CallSite {
            address: instruction.address.clone(), target: Some(target.clone()), target_name: Some(name.clone()),
            indirect: true, resolution: "resolved-import-slot".into(), reason: None,
        });
    }
    calls.sort_by(|left, right| left.address.cmp(&right.address));
    limitations.sort(); limitations.dedup();
    Ok(FunctionAnalysis { address: start.clone(), instructions: instructions.into_values().collect(), calls, limitations, complete })
}

fn resolve_a64_computed_flows(image: &BinaryImage, start: &Address, instructions: &BTreeMap<Address, DecodedInstruction>) -> BTreeMap<Address, Address> {
    let mut block_starts = BTreeSet::from([start.clone()]);
    for instruction in instructions.values().filter(|instruction| instruction.flow == "jump") {
        block_starts.extend(instruction.targets.iter().cloned());
    }
    let mut values = BTreeMap::<String, u64>::new();
    let mut imported_values = BTreeMap::<String, (Address, String)>::new();
    let mut inferred = BTreeMap::new();
    let mut previous: Option<&DecodedInstruction> = None;
    for instruction in instructions.values() {
        let contiguous = previous.and_then(|prior| prior.address.add(prior.length as u64)) == Some(instruction.address.clone());
        let previous_ends_block = previous.is_some_and(|prior| matches!(prior.flow.as_str(), "jump" | "call" | "return" | "terminal"));
        if !contiguous || block_starts.contains(&instruction.address) || previous_ends_block { values.clear(); }

        if instruction.computed && matches!(instruction.mnemonic.as_str(), "br" | "blr") {
            if let Some(source) = instruction.reads.first() {
                if let Some((slot, _)) = imported_values.get(&source.name) {
                    inferred.insert(instruction.address.clone(), slot.clone());
                } else if let Some(value) = values.get(&source.name).copied() {
                    if let Some(target) = resolve_a64_indirect_value(image, &instruction.address, value) {
                        inferred.insert(instruction.address.clone(), target);
                    }
                }
            }
        }

        let imported_result = if instruction.mnemonic.starts_with("ldr") || instruction.mnemonic.starts_with("ldur") || instruction.mnemonic.starts_with("ldtr") {
            let slot = instruction.static_addresses.first().cloned().or_else(|| {
                let raw = instruction.memory_operands.first()?.1.as_str();
                a64_memory_effective_address(&instruction.address, raw, &values)
            });
            slot.and_then(|slot| image.import_targets.get(&slot).cloned().map(|name| (slot, name)))
        } else if instruction.mnemonic == "mov" && instruction.reads.len() == 1 {
            imported_values.get(&instruction.reads[0].name).cloned()
        } else { None };

        let value = if instruction.writes.len() == 1 {
            a64_constant_result(image, instruction, &values)
        } else { None };
        for written in &instruction.writes {
            values.remove(&written.name);
            imported_values.remove(&written.name);
        }
        if let (Some(destination), Some(value)) = (instruction.writes.first(), value) {
            values.insert(destination.name.clone(), value);
        }
        if let (Some(destination), Some(imported)) = (instruction.writes.first(), imported_result) {
            imported_values.insert(destination.name.clone(), imported);
        }
        previous = Some(instruction);
    }
    inferred
}

fn a64_constant_result(image: &BinaryImage, instruction: &DecodedInstruction, values: &BTreeMap<String, u64>) -> Option<u64> {
    let destination = instruction.writes.first()?;
    let width = destination.size;
    let mask = if width == 32 { 0xffff_ffff } else { u64::MAX };
    let value = match instruction.mnemonic.as_str() {
        "adr" | "adrp" => instruction.static_addresses.first()?.value,
        "mov" if instruction.reads.len() == 1 => *values.get(&instruction.reads[0].name)?,
        "mov" | "movz" if instruction.reads.is_empty() => instruction.constants.first()?.0,
        "add" | "adds" | "sub" | "subs" if instruction.reads.len() == 1 => {
            let base = *values.get(&instruction.reads[0].name)?;
            let immediate = instruction.constants.first()?.0;
            if instruction.mnemonic.starts_with("sub") { base.checked_sub(immediate)? } else { base.checked_add(immediate)? }
        }
        mnemonic if mnemonic.starts_with("ldr") || mnemonic.starts_with("ldur") || mnemonic.starts_with("ldtr") => {
            if width != 32 && width != 64 { return None; }
            let bytes = (width / 8) as usize;
            let slot = instruction.static_addresses.first().cloned().or_else(|| {
                let raw = instruction.memory_operands.first()?.1.as_str();
                a64_memory_effective_address(&instruction.address, raw, values)
            })?;
            image.read_pointer(&slot, bytes, true)?
        }
        _ => return None,
    };
    Some(value & mask)
}

fn a64_memory_effective_address(instruction: &Address, raw: &str, values: &BTreeMap<String, u64>) -> Option<Address> {
    let body = raw.trim().strip_prefix('[')?.split(']').next()?;
    let parts = body.split(',').map(str::trim).collect::<Vec<_>>();
    if parts.is_empty() || parts.len() > 2 { return None; }
    let base_register = parts[0].to_ascii_lowercase();
    if !base_register.starts_with('x') && base_register != "sp" { return None; }
    let base = *values.get(&base_register)?;
    let offset = if parts.len() == 2 { parse_signed_numeric(parts[1])? } else { 0 };
    let value = if offset < 0 { base.checked_sub(offset.unsigned_abs())? } else { base.checked_add(offset as u64)? };
    Some(Address { space: instruction.space.clone(), value })
}

fn parse_signed_numeric(value: &str) -> Option<i64> {
    let value = value.trim().strip_prefix('#').unwrap_or(value.trim());
    if let Some(hex) = value.strip_prefix("-0x").or_else(|| value.strip_prefix("-0X")) {
        return i64::from_str_radix(hex, 16).ok()?.checked_neg();
    }
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return i64::try_from(u64::from_str_radix(hex, 16).ok()?).ok();
    }
    value.parse().ok()
}

fn resolve_a64_indirect_value(image: &BinaryImage, site: &Address, value: u64) -> Option<Address> {
    let direct = Address { space: site.space.clone(), value };
    if image.executable_region(&direct).is_some() { return Some(direct); }
    let pointer = image.read_pointer(&direct, 8, true)?;
    if pointer == 0 { return None; }
    let target = Address { space: site.space.clone(), value: pointer };
    image.executable_region(&target).map(|_| target)
}

fn resolve_indirect(image: &BinaryImage, instruction: &DecodedInstruction, is_32: bool) -> (Option<Address>, Option<String>, String, Option<String>) {
    let Some((_, _, slot, bits)) = instruction.memory_operands.first() else {
        return (None, None, "unresolved".into(), Some("The call target is computed from registers and no concrete memory slot was decoded.".into()));
    };
    let Some(slot) = slot else {
        return (None, None, "unresolved".into(), Some("The indirect call's memory expression is not a fixed image address.".into()));
    };
    if let Some(name) = image.import_targets.get(slot) {
        return (Some(slot.clone()), Some(name.clone()), "resolved-import-slot".into(), None);
    }
    let width = if is_32 || *bits <= 32 { 4 } else { 8 };
    let Some(value) = image.read_pointer(slot, width, true) else {
        if let Some(symbol) = image.symbol_at(slot) {
            return (Some(slot.clone()), Some(symbol.name.clone()), "resolved-import-slot".into(), None);
        }
        return (None, None, "unresolved".into(), Some(format!("Call target slot {} is not backed by readable image bytes.", slot.shown())));
    };
    if value == 0 { return (None, None, "unresolved".into(), Some(format!("Call target slot {} contains zero in the file image; no runtime value is assumed.", slot.shown()))); }
    let target = Address { space: slot.space.clone(), value };
    if let Some(symbol) = image.symbol_at(slot) {
        return (Some(target), Some(symbol.name.clone()), "resolved-import-slot".into(), None);
    }
    if image.executable_region(&target).is_some() {
        let name = image.symbol_at(&target).map(|symbol| symbol.name.clone());
        return (Some(target), name, "resolved-memory-pointer".into(), None);
    }
    (None, None, "unresolved".into(), Some(format!("Call target slot {} points to unmapped address 0x{value:x}.", slot.shown())))
}

fn scan_linear_calls(image: &BinaryImage) -> (BTreeMap<Address, Vec<Address>>, Vec<String>) {
    let starts = image.procedure_starts();
    let mut reverse = BTreeMap::<Address, Vec<Address>>::new();
    let mut limitations = Vec::new();
    for region in image.regions.iter().filter(|region| region.executable) {
        let mut offset = 0usize;
        while offset < region.bytes.len() {
            let address = match region.start.add(offset as u64) { Some(value) => value, None => break };
            let decoded = match decode_instruction(image, &address) {
                Ok(value) if value.length > 0 => value,
                Ok(_) | Err(_) => {
                    let step = if matches!(architecture_class(&region.architecture, &image.format), Arch::A64) { 4 } else { 1 };
                    offset = offset.saturating_add(step);
                    continue;
                }
            };
            if decoded.flow == "call" {
                let target = decoded.targets.first().cloned().or_else(|| {
                    if decoded.computed { resolve_indirect(image, &decoded, is_32bit_arch(&region.architecture)).0 } else { None }
                });
                if let Some(target) = target {
                    let owner = starts.iter().filter(|start| start.space == address.space && start.value <= address.value)
                        .max_by_key(|start| start.value).cloned().unwrap_or_else(|| region.start.clone());
                    reverse.entry(target).or_default().push(owner);
                }
            }
            offset = offset.saturating_add(decoded.length);
        }
    }
    for callers in reverse.values_mut() { callers.sort(); callers.dedup(); }
    if starts.is_empty() { limitations.push("No function-entry symbols were available; caller ownership uses executable mapping starts.".into()); }
    (reverse, limitations)
}

fn graph_walk(image: &BinaryImage, start: &Address, direction: &str, goal: Option<&Address>) -> Result<Json, String> {
    let mut reverse_cache = None;
    if direction == "backward" { reverse_cache = Some(scan_linear_calls(image)); }
    let mut depths = BTreeMap::from([(start.clone(), 0usize)]);
    let mut parents = BTreeMap::<Address, Address>::new();
    let mut queue = VecDeque::from([start.clone()]);
    let mut edges = BTreeSet::<(Address, Address, usize)>::new();
    let mut coverage = BTreeMap::<String, Json>::new();
    let mut failures = Vec::new();
    let mut limitations = image.limitations.clone();
    let mut path_found = (goal == Some(start)).then(|| vec![start.clone()]);
    while let Some(current) = queue.pop_front() {
        if path_found.is_some() { break; }
        let depth = depths.get(&current).copied().unwrap_or(0);
        let (neighbors, node_limitations, status) = if direction == "forward" {
            if let Some(name) = image.import_targets.get(&current) {
                let reason = format!("Imported target {name} is identified by the image's import table; its implementation is outside this image.");
                (Vec::new(), vec![reason], "unknown")
            } else {
                match decode_function(image, &current) {
                    Ok(function) => {
                        let calls: Vec<Address> = function.calls.iter().filter_map(|call| call.target.clone()).collect();
                        let status = if function.complete && function.calls.iter().all(|call| call.target.is_some()) { "complete" } else { "partial" };
                        let mut row_limits = function.limitations.clone();
                        for call in &function.calls { if let Some(reason) = &call.reason { row_limits.push(reason.clone()); } }
                        (calls, row_limits, status)
                    }
                    Err(error) => {
                        failures.push(object(vec![("address", Str(current.shown())), ("reason", Str(error.clone()))]));
                        (Vec::new(), vec![error], "unknown")
                    }
                }
            }
        } else {
            let (reverse, scan_limits) = reverse_cache.as_ref().expect("backward graph has a reverse index");
            let neighbors = reverse.get(&current).cloned().unwrap_or_default();
            (neighbors, scan_limits.clone(), if image.symbols_complete { "complete" } else { "unknown" })
        };
        let mut unique = neighbors;
        unique.sort(); unique.dedup();
        let mut row = vec![("address", Str(current.shown())), ("status", Str("ok".into())), ("calls", Arr(unique.iter().map(|address| Str(address.shown())).collect()))];
        let node_coverage = if node_limitations.is_empty() {
            object(vec![("status", Str(status.into()))])
        } else {
            object(vec![("status", Str(status.into())), ("limitations", strings(node_limitations.clone()))])
        };
        row.push(("relationship_coverage", node_coverage.clone()));
        if !node_limitations.is_empty() { row.push(("limitations", strings(node_limitations.clone()))); }
        coverage.insert(current.shown(), node_coverage);
        limitations.extend(node_limitations);
        for neighbor in unique {
            let (source, target) = if direction == "forward" { (current.clone(), neighbor.clone()) } else { (neighbor.clone(), current.clone()) };
            edges.insert((source, target, depth + 1));
            if !depths.contains_key(&neighbor) {
                depths.insert(neighbor.clone(), depth + 1);
                parents.insert(neighbor.clone(), current.clone());
                if image.executable_region(&neighbor).is_none() {
                    let reason = if let Some(name) = image.import_targets.get(&neighbor) {
                        format!("Imported target {name} is identified by the image's import table; its implementation is outside this image.")
                    } else {
                        format!("Call target {} is outside file-backed executable bytes; its implementation was not analyzed.", neighbor.shown())
                    };
                    coverage.insert(neighbor.shown(), object(vec![("status", Str("unknown".into())), ("limitations", strings(vec![reason.clone()]))]));
                    limitations.push(reason);
                }
                if goal == Some(&neighbor) {
                    let mut path = vec![neighbor.clone()];
                    let mut cursor = current.clone();
                    path.push(cursor.clone());
                    while let Some(previous) = parents.get(&cursor) { cursor = previous.clone(); path.push(cursor.clone()); }
                    path.reverse();
                    path_found = Some(path);
                    break;
                }
                if image.executable_region(&neighbor).is_some() {
                    queue.push_back(neighbor);
                }
            }
        }
    }
    let node_rows: Vec<Json> = depths.iter().map(|(address, depth)| object(vec![("address", Str(address.shown())), ("depth", number(*depth)), ("name", Str(image.name_at(address)))] )).collect();
    let edge_rows = edges.iter().map(|(source, target, depth)| object(vec![("source_address", Str(source.shown())), ("target_address", Str(target.shown())), ("discovery_depth", number(*depth))])).collect::<Vec<_>>();
    let graph_nodes = depths.iter().map(|(address, _)| {
        let calls = if direction == "forward" {
            decode_function(image, address).map(|function| function.calls.iter().filter_map(|call| call.target.as_ref().map(Address::shown)).map(Str).collect::<Vec<_>>()).unwrap_or_default()
        } else {
            reverse_cache.as_ref().and_then(|(reverse, _)| reverse.get(address)).cloned().unwrap_or_default().iter().map(|value| Str(value.shown())).collect()
        };
        let row_coverage = coverage.get(&address.shown()).cloned().unwrap_or_else(|| object(vec![("status", Str("unknown".into())), ("reason", Str("No relationship observation was produced.".into()))]));
        object(vec![("address", Str(address.shown())), ("status", Str("ok".into())), ("calls", Arr(calls)), ("relationship_coverage", row_coverage)])
    }).collect::<Vec<_>>();
    let mut traversal = vec![
        ("start", Str(start.shown())),
        ("goal", goal.map(|address| Str(address.shown())).unwrap_or(Null)),
        ("direction", Str(direction.into())),
        ("nodes", Arr(node_rows)),
        ("edges", Arr(edge_rows)),
        ("relationship_coverage", Obj(coverage.into())),
        ("failures", Arr(failures)),
        ("traversal", object(vec![("nodes_visited", number(depths.len()))])),
        ("limitations", strings(unique_strings(limitations.clone()))),
    ];
    if let Some(path) = path_found {
        let observed = if goal.is_none() { "not_requested" } else { "reached" };
        traversal.extend([
            ("goal_status", Str(observed.into())),
            ("traversal_path", strings(path.iter().map(Address::shown).collect())),
            ("search_scope", object(vec![("graph", Str("provider_observed_graph".into())), ("discovery", Str(if limitations.is_empty() { "complete" } else { "partial" }.into())), ("observed_goal_status", Str(observed.into()))])),
            ("truncated", Bool(!limitations.is_empty())),
            ("residual_unknowns", strings(unique_strings(limitations))),
        ]);
    } else {
        let observed = if goal.is_none() { "not_requested" } else { "not_reached" };
        let status = if goal.is_some() && !limitations.is_empty() { "unknown" } else { observed };
        traversal.extend([
            ("goal_status", Str(status.into())),
            ("traversal_path", Arr(Vec::new())),
            ("search_scope", object(vec![("graph", Str("provider_observed_graph".into())), ("discovery", Str(if limitations.is_empty() { "complete" } else { "partial" }.into())), ("observed_goal_status", Str(observed.into()))])),
            ("truncated", Bool(!limitations.is_empty())),
            ("residual_unknowns", strings(unique_strings(limitations))),
        ]);
    }
    let graph = object(vec![("graph", object(vec![(start.shown().as_str(), Arr(graph_nodes))])), ("limitations", strings(unique_strings(image.limitations.clone())))]);
    Ok(object(vec![("call_graph", graph), ("trace", object(traversal))]))
}

pub(super) fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "analyze_function" => analyze_function(args),
        "get_call_graph" => get_call_graph(args),
        "trace_call_path" => trace_call_path(args),
        "resolve_native_call_targets" => resolve_call_targets(args),
        "inspect_native_api" => inspect_api(args),
        "inspect_native_data_type" => inspect_data_type(args),
        "trace_native_values" => trace_values(args),
        "annotate_native_function" => annotate_function(args),
        "define_native_data_types" => define_data_types(args),
        _ => Err(format!("Unknown tool: {tool}")),
    }
}

fn analyze_function(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let address = image.resolve_procedure(required_text(args, "procedure")?)?;
    let detail = optional_text(args, "detail").unwrap_or("summary");
    if !matches!(detail, "summary" | "complete") {
        return Err("detail must be summary or complete".into());
    }
    let function = decode_function(&image, &address)?;
    analyze_function_evidence(&image, &address, &function, args, detail)
}

/// The artifact-lane record readers are prefix-tolerant by design. A bounded
/// prefix keeps the answer inside the producer budget while still covering
/// the DWARF unit header and the PE import directory of an ordinary image.
const RECORD_FACT_PREFIX: u64 = 64 * 1024 * 1024;

/// Record-model facts the calls lane attaches to an analyze_function answer:
/// the DWARF unit header with its first DIE and first attributes when the
/// subject carries DWARF, and the declared PE import directory when the
/// subject is a PE image. Both readers live in the artifact lane's record
/// module; the calls lane consumes their answers, it does not reimplement them.
fn record_facts(image: &BinaryImage, limitations: &mut Vec<String>) -> Vec<(&'static str, String)> {
    let file = match fs::File::open(&image.path) {
        Ok(file) => file,
        Err(error) => {
            limitations.push(format!("The subject file was not opened for record facts: {error}"));
            return Vec::new();
        }
    };
    let mut prefix = Vec::new();
    if let Err(error) = file.take(RECORD_FACT_PREFIX).read_to_end(&mut prefix) {
        limitations.push(format!("The subject prefix was not read for record facts: {error}"));
        return Vec::new();
    }
    let mut facts = Vec::new();
    if let Some(report) = crate::application::format_records::dwarf_header(&prefix) {
        facts.push(("dwarf", report));
    }
    if image.format == "pe" {
        if let Some(report) = crate::application::format_records::standard_imports(&prefix) {
            facts.push(("import_directory", report));
        }
    }
    facts
}

fn analyze_function_evidence(image: &BinaryImage, address: &Address, function: &FunctionAnalysis, args: &Json, detail: &str) -> Result<Json, String> {
    let name = image.name_at(&address);
    let annotation = image.annotations.get(&address.value);
    let comment = annotation.and_then(|record| optional_text(record, "comment"));
    let inline_comment = annotation.and_then(|record| optional_text(record, "inline"));
    let dossier = annotation_dossier(image, function, &name, comment, inline_comment);
    let mut limitations = dossier
        .get("limitations")?
        .array()?
        .iter()
        .filter_map(|item| item.text().ok().map(str::to_owned))
        .collect::<Vec<_>>();
    let mut raw = object(vec![
        ("procedure_address", Str(address.shown())),
        ("instruction_count", number(function.instructions.len())),
        ("decoded_from", Str("file-backed executable bytes".into())),
    ]);
    if let Json::Obj(map) = &mut raw {
        for (key, report) in record_facts(image, &mut limitations) {
            map.insert(key.to_owned(), Str(report));
        }
    }
    let coverage = object(vec![
        ("status", Str("unknown".into())),
        ("reason", Str("The static instruction decoder does not establish complete provider relationships or source-level pseudocode.".into())),
    ]);
    evidence("analyze_function", args, image, dossier, raw, limitations, coverage, detail)
}

fn get_call_graph(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let start = image.resolve_procedure(required_text(args, "address")?)?;
    let direction = optional_text(args, "direction").unwrap_or("forward");
    if !matches!(direction, "forward" | "backward") { return Err("direction must be forward or backward".into()); }
    let detail = optional_text(args, "detail").unwrap_or("complete");
    if !matches!(detail, "complete" | "summary") { return Err("detail must be complete or summary".into()); }
    let result = graph_walk(&image, &start, direction, None)?;
    let payload = result.get("call_graph")?.clone();
    let limitations = result.get("trace")?.get("limitations")?.array()?.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect::<Vec<_>>();
    evidence("get_call_graph", args, &image, payload, object(vec![("scope", Str("decoded-image-call-relationships".into())), ("address", Str(start.shown())), ("direction", Str(direction.into()))]), limitations, object(vec![("status", Str(if image.symbols_complete { "complete" } else { "unknown" }.into())), ("limited_directions", strings(vec![if direction == "forward" { "callers".into() } else { "callees".into() }]))]), detail)
}

fn trace_call_path(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let start = image.resolve_procedure(required_text(args, "start")?)?;
    let goal = optional_text(args, "goal").map(|value| image.resolve_procedure(value)).transpose()?;
    let direction = optional_text(args, "direction").unwrap_or("forward");
    if !matches!(direction, "forward" | "backward") { return Err("direction must be forward or backward".into()); }
    let result = graph_walk(&image, &start, direction, goal.as_ref())?;
    let payload = result.get("trace")?.clone();
    let limitations = payload.get("limitations")?.array()?.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect();
    evidence("trace_call_path", args, &image, payload, object(vec![("scope", Str("decoded-image-call-relationships".into()))]), limitations, object(vec![("status", Str("unknown".into())), ("reason", Str("Static symbol and indirect-call coverage is not equivalent to a provider's complete relationship inventory.".into()))]), "complete")
}

fn resolve_call_targets(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let address = Address::parse(required_text(args, "address")?)?;
    let mut targets = Vec::new();
    let mut limitations = Vec::new();
    let containing = image.procedure_starts().into_iter()
        .filter(|start| start.space == address.space && start.value <= address.value)
        .max_by_key(|start| start.value);
    let procedure = containing.as_ref().map(|start| Str(image.name_at(start))).unwrap_or(Null);
    let decoded = decode_instruction(&image, &address);
    let (status, mechanism, instruction_text) = match decoded {
        Err(error) => {
            limitations.push(error);
            ("unavailable", "unavailable", None)
        }
        Ok(instruction) if instruction.flow != "call" => {
            limitations.push(format!("Address {} is not a call instruction.", address.shown()));
            ("not-call", "unavailable", Some(instruction.text))
        }
        Ok(instruction) => {
            let mut resolved = Vec::<(Address, Option<String>, bool)>::new();
            if !instruction.targets.is_empty() {
                resolved.extend(instruction.targets.iter().cloned().map(|target| (target, None, false)));
            } else if instruction.computed {
                let region = image.executable_region(&address);
                let contextual = region.and_then(|region| {
                    if matches!(architecture_class(&region.architecture, &image.format), Arch::A64) {
                        resolve_contextual_a64_call(&image, &address)
                    } else { None }
                });
                let (target, name, _resolution, reason) = contextual
                    .map(|call| (call.target, call.target_name, call.resolution, call.reason))
                    .unwrap_or_else(|| region.map(|region| resolve_indirect(&image, &instruction, is_32bit_arch(&region.architecture)))
                        .unwrap_or_else(|| (None, None, "unresolved".into(), Some("Call site is outside file-backed executable bytes.".into()))));
                if let Some(target) = target {
                    resolved.push((target, name, true));
                } else if let Some(reason) = reason {
                    limitations.push(reason);
                }
            }
            if resolved.is_empty() && limitations.is_empty() {
                limitations.push("The call destination was not statically established.".into());
            }
            let is_indirect = instruction.computed;
            for (target, name, indirect) in &resolved {
                let references = Arr(vec![object(vec![
                    ("target_address", Str(target.shown())), ("type", Str("call".into())),
                    ("call", Bool(true)), ("jump", Bool(false)), ("indirect", Bool(*indirect)),
                    ("computed", Bool(*indirect)), ("operand_index", Num("0".into())),
                    ("source_address", Str(address.shown())), ("provenance", Str("native-instruction-decoder".into())),
                    ("source", Str("analysis".into())),
                ])]);
                let target_status = if resolved.len() > 1 { "candidate" } else if *indirect { "resolved-indirect" } else { "direct" };
                targets.push(object(vec![
                    ("address", Str(target.shown())),
                    ("procedure", name.clone().or_else(|| Some(image.name_at(target))).map(Str).unwrap_or(Null)),
                    ("status", Str(target_status.into())), ("basis", Str("provider-reference".into())),
                    ("references", references),
                ]));
            }
            let status = if resolved.len() > 1 { "ambiguous" }
                else if resolved.is_empty() { "unresolved" }
                else if is_indirect { "resolved-indirect" } else { "direct" };
            let mechanism = if !is_indirect { "direct" }
                else if instruction.mnemonic == "blr" { "computed" }
                else { "indirect" };
            (status, mechanism, Some(instruction.text))
        }
    };
    let payload = object(vec![
        ("call_site", Str(address.shown())),
        ("procedure", procedure),
        ("status", Str(status.into())),
        ("mechanism", Str(mechanism.into())),
        ("targets", Arr(targets)),
        ("limitations", strings(limitations.clone())),
    ]);
    let limitations = payload.get("limitations")?.array()?.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect();
    let raw = object(vec![("instruction", instruction_text.map(Str).unwrap_or(Null)), ("address", Str(address.shown()))]);
    evidence("resolve_native_call_targets", args, &image, payload, raw, limitations, object(vec![("status", Str("unknown".into())), ("reason", Str("Call classification is derived from statically decoded image bytes.".into()))]), "complete")
}

fn resolve_contextual_a64_call(image: &BinaryImage, site: &Address) -> Option<CallSite> {
    let start = image.procedure_starts().into_iter()
        .filter(|entry| entry.space == site.space && entry.value <= site.value)
        .max_by_key(|entry| entry.value)?;
    let function = decode_function(image, &start).ok()?;
    if let Some(call) = function.calls.into_iter().find(|call| call.address == *site) { return Some(call); }
    let function = decode_function(image, site).ok()?;
    function.calls.into_iter().find(|call| call.address == *site)
}

fn inspect_api(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let address = image.resolve_procedure(required_text(args, "procedure")?)?;
    let function = decode_function(&image, &address)?;
    let convention = calling_convention(&image, &address);
    let argument_registers = abi_argument_registers(convention);
    let mut parameters = Vec::new();
    let mut used = BTreeSet::new();
    let mut written = BTreeSet::new();
    for instruction in &function.instructions {
        for register in &instruction.reads {
            if argument_registers.contains(&register.name) && !written.contains(&register.name) {
                used.insert(register.name.clone());
            }
        }
        for register in &instruction.writes { written.insert(register.name.clone()); }
    }
    let ordered_parameters = parameter_register_order(&function, convention, &argument_registers, &used);
    for (ordinal, register) in &ordered_parameters {
        let floating=register.starts_with("xmm")||register.starts_with('v')||register.starts_with('s');
        let (float_type,float_size)=abi_value_type(&function,register);
        let data_type=if floating && float_type=="vector"{format!("vector{}",float_size*8)}else if floating{float_type.into()}else{"uintptr_t".into()};
        parameters.push(object(vec![
            ("role", Str("parameter".into())), ("ordinal", number(*ordinal)), ("name", Null),
            ("data_type", Str(data_type)),
            ("size_bytes", number(if floating{float_size}else if convention == "aarch64" || convention.contains("64") { 8 } else { 4 })),
            ("storage", Str(register.clone())), ("confidence", Str("low".into())),
            ("evidence", Arr(vec![object(vec![("kind", Str("calling-convention".into())), ("source", Str("decoded-instruction-register-use".into())), ("detail", Str(format!("{register} is read before a local definition in {}; its argument position follows the ABI slot or first-use ordering available from this code.", address.shown())))] )])),
            ("decompiler_artifacts", strings(vec!["register-or-stack-storage".into()])),
        ]));
    }
    let integer_return=abi_integer_return(convention).unwrap_or("eax");
    let floating_return=abi_floating_return(convention);
    let has_return=function.instructions.iter().any(|instruction|instruction.flow=="return");
    let integer_observed=has_return&&function.instructions.iter().any(|instruction|instruction.writes.iter().any(|register|register.name==integer_return));
    let floating_observed=has_return&&floating_return.is_some_and(|candidate|function.instructions.iter().any(|instruction|instruction.writes.iter().any(|register|register.name==candidate)));
    let return_observed=integer_observed||floating_observed;
    let ambiguous_return=integer_observed&&floating_observed;
    let selected_return=if floating_observed&&!integer_observed{floating_return}else if integer_observed&&!floating_observed{Some(integer_return)}else{None};
    let (return_data_type,return_size)=if ambiguous_return{("unknown".into(),None)}else if floating_observed{let(name,size)=abi_value_type(&function,selected_return.unwrap_or(""));(if name=="vector"{format!("vector{}",size*8)}else{name.into()},Some(size))}else if integer_observed{("uintptr_t".into(),Some(if convention.contains("64")||convention=="aarch64"{8}else{4}))}else{("void".into(),Some(0))};
    let return_type = object(vec![
        ("role", Str("return".into())), ("ordinal", Null), ("name", Null),
        ("data_type", Str(return_data_type)),
        ("size_bytes", return_size.map(number).unwrap_or(Null)),
        ("storage", selected_return.map(|name|Str(name.into())).unwrap_or(Null)),
        ("confidence", Str("low".into())),
        ("evidence", Arr(vec![object(vec![("kind", Str("calling-convention".into())), ("source", Str("decoded-return-path".into())), ("detail", Str(if ambiguous_return { "Return paths write both integer and floating-point result registers; the result class remains unknown.".into() } else if return_observed { format!("Return paths write ABI result register {}.", selected_return.unwrap_or(integer_return)) } else { "No write to an ABI result register was observed before return instructions.".into() }))])])),
        ("decompiler_artifacts", strings(vec!["register-or-stack-storage".into()])),
    ]);
    let mut boundary_limitations = vec![
        "Types are inferred from ABI register use; source declarations, signedness, pointer semantics, and variadic status are not established.".into(),
        "This instruction-level boundary does not recover jump-table case values.".into(),
    ];
    if convention != "windows-x64" && has_mixed_argument_classes(&ordered_parameters) {
        boundary_limitations.push("This ABI allocates integer and floating-point arguments in independent register banks. When both banks are used, source argument order is inferred from first-use order because register names alone do not encode the cross-bank order.".into());
    }
    let limitations = unique_strings([
        image.limitations.clone(),
        function.limitations.clone(),
        boundary_limitations,
    ].into_iter().flatten().collect());
    let boundary = object(vec![
        ("available", Bool(true)),
        ("provenance", Str("in-process-native-instruction-lifter".into())),
        ("signature_source", Str("machine-code ABI register use".into())),
        ("calling_convention", Str(convention.into())),
        ("return_type", return_type), ("parameters", Arr(parameters)),
        ("jump_tables", Arr(Vec::new())),
        ("pseudocode", object(vec![("classification", Str("decompiler-generated-non-source".into())), ("compilable", Bool(false))])),
        ("decompiler_artifacts", strings(vec!["register-and-stack-variables".into(), "compiler-generated-control-flow".into()])),
        ("limitations", strings(limitations.clone())),
    ]);
    let boundary_unknowns = vec![
        format!("What source-level types and signedness belong to the inferred boundary of {}?", address.shown()),
        format!("Does the function at {} contain jump-table dispatch whose data mapping is not represented?", address.shown()),
    ];
    let payload = object(vec![
        ("procedure", object(vec![("address", Str(address.shown())), ("name", Str(image.name_at(&address)))])),
        ("boundary", boundary),
        ("substeps", Arr(vec![
            object(vec![("operation", Str("analyze_function".into())), ("status", Str("completed".into())), ("observations", strings(vec!["decoded function control flow".into(), "ABI register reads and writes".into()]))]),
            object(vec![("operation", Str("project_native_api_boundary".into())), ("status", Str("completed".into())), ("observations", strings(vec!["return and parameter register use".into(), "static confidence and limitations".into()]))]),
            object(vec![("operation", Str("preserve_residual_unknowns".into())), ("status", Str("completed".into())), ("observations", strings(boundary_unknowns.clone()))]),
        ])),
        ("unsupported_branches", strings(vec!["structured-source-types".into(), "jump-table-data-mapping".into()])),
        ("residual_unknowns", strings(boundary_unknowns)),
    ]);
    evidence("inspect_native_api", args, &image, payload, object(vec![("function", Str(address.shown())), ("instruction_count", number(function.instructions.len()))]), limitations, object(vec![("status", Str("unknown".into())), ("reason", Str("Symbol and source-type coverage is incomplete.".into()))]), "complete")
}

fn trace_values(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let seed = image.resolve_procedure(required_text(args, "procedure")?)?;
    let max_depth = number_field(args, "max_depth").unwrap_or(3) as usize;
    let max_functions = number_field(args, "max_functions").unwrap_or(16) as usize;
    let max_call_sites = number_field(args, "max_call_sites").unwrap_or(256) as usize;
    let max_nodes = number_field(args, "max_nodes").unwrap_or(5000) as usize;
    let max_edges = number_field(args, "max_edges").unwrap_or(10000) as usize;
    let offset = number_field(args, "offset").unwrap_or(0) as usize;
    let limit = number_field(args, "limit").unwrap_or(1000) as usize;
    let mut queue = VecDeque::from([(seed.clone(), 0usize)]);
    let mut visited = BTreeMap::<Address, usize>::new();
    let mut functions = Vec::new();
    let mut instruction_nodes = BTreeMap::<Address, (String, Json)>::new();
    let mut edges = Vec::<Json>::new();
    let mut unknowns = Vec::<Json>::new();
    let mut procedures = Vec::<Json>::new();
    let mut call_bindings = Vec::<TraceCallBinding>::new();
    let mut truncation_reasons = BTreeSet::<String>::new();
    let mut call_sites_seen = 0usize;
    while let Some((address, depth)) = queue.pop_front() {
        if visited.contains_key(&address) { continue; }
        if functions.len() >= max_functions { truncation_reasons.insert("max_functions".into()); break; }
        let function = match decode_function(&image, &address) {
            Ok(function) => function,
            Err(error) => {
                if address == seed { return Err(error); }
                unknowns.push(object(vec![("procedure", Str(address.shown())), ("address", Null), ("reason", Str(error))]));
                continue;
            }
        };
        let analysis_args = object(vec![("procedure", Str(address.shown()))]);
        let analysis_evidence = analyze_function_evidence(&image, &address, &function, &analysis_args, "summary")?;
        // The summary names the complete record this route retains. That
        // complete record is the one a retained-Evidence reference resolves
        // to, so the procedure list names it rather than the summary.
        let function_evidence_id = analysis_evidence
            .get("normalized_result")
            .ok()
            .and_then(|value| value.get("parent_evidence_id").ok())
            .and_then(|value| value.text().ok())
            .unwrap_or_default()
            .to_owned();
        let _retained_record = retained_evidence(&function_evidence_id)?;
        let analysis_subject = analysis_evidence.get("subject")?;
        let analysis_digest = required_text(analysis_subject.get("identity")?, "sha256")?;
        if analysis_digest != image.digest {
            return Err(format!("analyze_function Evidence for {} belongs to another image", address.shown()));
        }
        let provider = analysis_evidence.get("provider").ok().and_then(|value| optional_text(value, "id")).unwrap_or("native-static").to_owned();
        let analysis_profile_digest = analysis_evidence.get("analysis_profile").ok()
            .and_then(|profile| optional_text(profile, "digest"))
            .map(|digest| Str(digest.to_owned())).unwrap_or(Null);
        visited.insert(address.clone(), depth);
        functions.push(function);
        let function = functions.last().unwrap();
        procedures.push(object(vec![("address", Str(address.shown())), ("depth", number(depth)), ("evidence_id", Str(function_evidence_id.clone())), ("provider", Str(provider)), ("analysis_profile_digest", analysis_profile_digest)]));
        let mut last_definition = BTreeMap::<String, String>::new();
        let mut last_definition_sequence = BTreeMap::<String, usize>::new();
        let mut first_use = BTreeSet::<String>::new();
        let abi = calling_convention(&image, &address);
        let args_regs=abi_argument_registers(abi);
        let pointer_bytes = if abi == "aarch64" || abi.contains("64") { 8 } else { 4 };
        let mut used_parameters = BTreeSet::new();
        let mut defined_registers = BTreeSet::new();
        for instruction in &function.instructions {
            for register in &instruction.reads {
                if args_regs.contains(&register.name) && !defined_registers.contains(&register.name) {
                    used_parameters.insert(register.name.clone());
                }
            }
            for register in &instruction.writes { defined_registers.insert(register.name.clone()); }
        }
        let ordered_parameters = parameter_register_order(function, abi, &args_regs, &used_parameters);
        let mut parameter_ids = BTreeMap::<String, String>::new();
        for (ordinal, register) in &ordered_parameters {
            if instruction_nodes.len() >= max_nodes {
                truncation_reasons.insert("max_nodes".into());
                break;
            }
            let id = format!("{}/parameter:{ordinal}:{register}", address.shown());
            parameter_ids.insert(register.clone(), id.clone());
            let floating=register.starts_with("xmm")||register.starts_with('v')||register.starts_with('s');
            let (float_type,float_size)=abi_value_type(function,register);
            let data_type=if floating&&float_type=="vector"{format!("vector{}",float_size*8)}else if floating{float_type.into()}else{"uintptr_t".into()};
            let register_rank = args_regs.iter().position(|candidate| candidate == register).unwrap_or(0) as u64;
            let synthetic_rank = (*ordinal as u64).saturating_mul(32).saturating_add(register_rank);
            let node = object(vec![("id", Str(id)), ("procedure", Str(address.shown())), ("evidence_id", Str(function_evidence_id.clone())), ("kind", Str("parameter".into())), ("operation", Null), ("parameter", object(vec![("ordinal", number(*ordinal)), ("name", Str(register.clone())), ("data_type", Str(data_type))]))]);
            instruction_nodes.insert(Address { space: address.space.clone(), value: u64::MAX - synthetic_rank }, (register.clone(), node));
        }
        let mut call_arguments = BTreeMap::<Address, (Vec<Option<String>>, Option<String>)>::new();
        for (sequence, instruction) in function.instructions.iter().enumerate() {
            if instruction_nodes.len() >= max_nodes {
                truncation_reasons.insert("max_nodes".into());
                break;
            }
            let id = format!("{}/op_{:x}", address.shown(), instruction.address.value);
            let is_call = instruction.flow == "call";
            let is_return = instruction.flow == "return";
            let call_site = if is_call { function.calls.iter().find(|call| call.address == instruction.address) } else { None };
            let call_output = if is_call { trace_call_result_register(function, sequence, abi) } else { None };
            let call_input_registers = if is_call {
                Some(trace_call_argument_registers(abi, &args_regs, &last_definition, &parameter_ids, &last_definition_sequence))
            } else {
                None
            };
            let argument_count = call_input_registers.as_ref().map(Vec::len).unwrap_or(0);
            if let Some(registers) = &call_input_registers {
                call_arguments.insert(instruction.address.clone(), (registers.clone(), call_output.clone()));
            }
            let return_registers = if is_return {
                [abi_integer_return(abi), abi_floating_return(abi)].into_iter().flatten()
                    .filter(|register| last_definition.contains_key(*register))
                    .map(str::to_owned).collect::<Vec<_>>()
            } else { Vec::new() };
            let inputs = if is_call {
                let mut values = Vec::with_capacity(argument_count + 1);
                if let Some(target) = call_site.and_then(|call| call.target.as_ref()).or_else(|| instruction.targets.first()) {
                    values.push(varnode("address", pointer_bytes, Some(target.shown()), None));
                } else if let Some(register) = instruction.reads.first() {
                    values.push(varnode("register", register.size / 8, Some(register.name.clone()), None));
                } else {
                    values.push(varnode("other", pointer_bytes, None, None));
                }
                if let Some(registers) = &call_input_registers {
                    for register in registers {
                        if let Some(register) = register {
                            let floating = register.starts_with("xmm") || register.starts_with('v') || register.starts_with('s');
                            let size = if floating { abi_value_type(function, register).1 as u32 } else { pointer_bytes };
                            values.push(varnode("register", size, Some(register.clone()), None));
                        } else {
                            values.push(varnode("other", pointer_bytes, None, None));
                        }
                    }
                }
                values
            } else if is_return {
                let mut values = vec![varnode("other", pointer_bytes, Some("return-control".into()), None)];
                for register in &return_registers {
                    let floating = register.starts_with("xmm") || register.starts_with('v') || register.starts_with('s');
                    let size = if floating { abi_value_type(function, register).1 as u32 } else { pointer_bytes };
                    values.push(varnode("register", size, Some(register.clone()), None));
                }
                values
            } else {
                instruction.reads.iter().map(|register| varnode("register", register.size / 8, Some(register.name.clone()), None))
                    .chain(instruction.constants.iter().map(|(value,bits)| varnode("constant", (bits / 8).max(1), None, Some(format!("{value:x}")))))
                    .collect::<Vec<_>>()
            };
            let output = if is_call {
                call_output.as_ref().map(|register| {
                    let floating = register.starts_with("xmm") || register.starts_with('v') || register.starts_with('s');
                    let size = if floating { abi_value_type(function, register).1 as u32 } else { pointer_bytes };
                    varnode("register", size, Some(register.clone()), None)
                }).unwrap_or(Null)
            } else {
                instruction.writes.first().map(|register| varnode("register", register.size / 8, Some(register.name.clone()), None)).unwrap_or(Null)
            };
            let operation = object(vec![
                ("id", Str(format!("op_{:x}", instruction.address.value))), ("address", Str(instruction.address.shown())), ("sequence", number(sequence)),
                ("opcode", Str(lift_opcode(&instruction.mnemonic).into())), ("is_dead", Bool(false)), ("block_membership", Str("member".into())),
                ("inputs", Arr(inputs)), ("output", output),
            ]);
            let node = object(vec![("id", Str(id.clone())), ("procedure", Str(address.shown())), ("evidence_id", Str(function_evidence_id.clone())), ("kind", Str("operation".into())), ("operation", operation), ("parameter", Null)]);
            instruction_nodes.insert(instruction.address.clone(), (id.clone(), node));
            let mut value_inputs = Vec::<(usize, String)>::new();
            if is_call {
                if let Some(register) = instruction.reads.first() { value_inputs.push((0, register.name.clone())); }
                if let Some(registers) = &call_input_registers {
                    for (ordinal, register) in registers.iter().enumerate() {
                        if let Some(register) = register { value_inputs.push((ordinal + 1, register.clone())); }
                    }
                }
            } else if is_return {
                for (index, register) in return_registers.iter().enumerate() { value_inputs.push((index + 1, register.clone())); }
            } else {
                value_inputs.extend(instruction.reads.iter().enumerate().map(|(index, register)| (index, register.name.clone())));
            }
            for (input_index, register) in value_inputs {
                if let Some(definition) = last_definition.get(&register) {
                    edges.push(object(vec![("source", Str(definition.clone())), ("target", Str(id.clone())), ("input_index", number(input_index)), ("kind", Str("def-use".into())), ("status", Str("derived".into())), ("evidence_id", Str(function_evidence_id.clone()))]));
                } else if let Some(parameter) = parameter_ids.get(&register) {
                    if is_call || first_use.insert(register.clone()) {
                        edges.push(object(vec![("source", Str(parameter.clone())), ("target", Str(id.clone())), ("input_index", number(input_index)), ("kind", Str("parameter-use".into())), ("status", Str("derived".into())), ("evidence_id", Str(function_evidence_id.clone()))]));
                    }
                }
            }
            for register in &instruction.writes {
                last_definition.insert(register.name.clone(), id.clone());
                last_definition_sequence.insert(register.name.clone(), sequence);
            }
            if let Some(register) = call_output {
                last_definition.insert(register.clone(), id.clone());
                last_definition_sequence.insert(register, sequence);
            }
            if edges.len() > max_edges { edges.truncate(max_edges); truncation_reasons.insert("max_edges".into()); }
        }
        for call in &function.calls {
            if !function.instructions.iter().any(|instruction| instruction.address == call.address && instruction.flow == "call") { continue; }
            let Some((call_node, _)) = instruction_nodes.get(&call.address) else { continue; };
            call_sites_seen += 1;
            if call_sites_seen > max_call_sites { truncation_reasons.insert("max_call_sites".into()); break; }
            if edges.len() >= max_edges { truncation_reasons.insert("max_edges".into()); break; }
            if let Some(target) = &call.target {
                let status = if call.indirect { "resolved-indirect" } else { "direct" };
                edges.push(object(vec![("source", Str(call_node.clone())), ("target", Str(target.shown())), ("input_index", Null), ("kind", Str("call".into())), ("status", Str(status.into())), ("evidence_id", Str(function_evidence_id.clone()))]));
                let (argument_registers, call_output) = call_arguments.get(&call.address).cloned().unwrap_or((Vec::new(), None));
                let callee_procedure = if image.executable_region(target).is_some() {
                    image.resolve_procedure(&target.shown()).unwrap_or_else(|_| target.clone())
                } else { target.clone() };
                call_bindings.push(TraceCallBinding {
                    caller: address.clone(), callee: callee_procedure.clone(), call_node: call_node.clone(),
                    call_address: call.address.shown(), argument_registers, pointer_bytes, has_output: call_output.is_some(),
                    evidence_id: function_evidence_id.clone(),
                });
                if depth < max_depth && image.executable_region(target).is_some() {
                    if visited.len() + queue.len() < max_functions { queue.push_back((callee_procedure, depth + 1)); }
                    else { truncation_reasons.insert("max_functions".into()); }
                } else if depth >= max_depth {
                    truncation_reasons.insert("max_depth".into());
                    unknowns.push(object(vec![("procedure", Str(address.shown())), ("address", Str(call.address.shown())), ("related_procedure", Str(target.shown())), ("reason", Str(format!("Call destination {} was not expanded because max_depth was reached.", target.shown())))]));
                } else if let Some(name) = image.import_targets.get(target) {
                    unknowns.push(object(vec![("procedure", Str(address.shown())), ("address", Str(call.address.shown())), ("related_procedure", Str(target.shown())), ("reason", Str(format!("Imported target {name} is identified by the image's import table, but its implementation is outside this image.")))]));
                } else if image.executable_region(target).is_none() {
                    unknowns.push(object(vec![("procedure", Str(address.shown())), ("address", Str(call.address.shown())), ("related_procedure", Str(target.shown())), ("reason", Str("The resolved call target is outside executable bytes and has no import identity in this image.".into()))]));
                }
            } else {
                unknowns.push(object(vec![("procedure", Str(address.shown())), ("address", Str(call.address.shown())), ("reason", Str(call.reason.clone().unwrap_or_else(|| "Call destination is unresolved.".into())))]));
            }
        }
    }
    let mut parameters_by_procedure = BTreeMap::<String, Vec<(usize, String, String)>>::new();
    let mut returns_by_procedure = BTreeMap::<String, Vec<(String, String)>>::new();
    for (id, node) in instruction_nodes.values() {
        let procedure = node.get("procedure")?.text()?.to_owned();
        if node.get("kind")?.text()? == "parameter" {
            let ordinal = number_field(node.get("parameter")?, "ordinal").ok_or("Trace parameter has no integer ordinal")? as usize;
            let register = required_text(node.get("parameter")?, "name")?.to_owned();
            let parameter_id = required_text(node, "id")?.to_owned();
            parameters_by_procedure.entry(procedure).or_default().push((ordinal, parameter_id, register));
        } else if node.get("operation")?.get("opcode")?.text()? == "RETURN"
            && node.get("operation")?.get("inputs")?.array()?.len() > 1 {
            returns_by_procedure.entry(procedure).or_default().push((id.clone(), required_text(node, "evidence_id")?.to_owned()));
        }
    }
    for parameters in parameters_by_procedure.values_mut() {
        parameters.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.2.cmp(&right.2)));
    }
    for mut binding in call_bindings {
        let caller = binding.caller.shown();
        let callee = binding.callee.shown();
        let parameters = parameters_by_procedure.get(&callee).cloned().unwrap_or_default();
        if !parameters.is_empty() {
            reorder_trace_call_inputs(&mut binding, &parameters, &mut instruction_nodes, &mut edges)?;
        }
        if parameters.is_empty() && !visited.contains_key(&binding.callee) {
            unknowns.push(object(vec![("procedure", Str(caller.clone())), ("address", Null), ("reason", Str(format!("Parameter bindings for {callee} are unavailable or omitted")))]));
        }
        let mut bound_inputs = BTreeSet::new();
        for (ordinal, parameter_id, _) in parameters {
            if ordinal >= binding.argument_registers.len() || binding.argument_registers[ordinal].is_none() {
                unknowns.push(object(vec![("procedure", Str(caller.clone())), ("address", Null), ("reason", Str(format!("Argument {ordinal} for {callee} was not recovered")))]));
                continue;
            }
            if edges.len() >= max_edges { truncation_reasons.insert("max_edges".into()); break; }
            edges.push(object(vec![("source", Str(binding.call_node.clone())), ("target", Str(parameter_id)), ("input_index", number(ordinal + 1)), ("kind", Str("argument-binding".into())), ("status", Str("derived".into())), ("evidence_id", Str(binding.evidence_id.clone()))]));
            bound_inputs.insert(ordinal + 1);
        }
        if !binding.argument_registers.is_empty() && !bound_inputs.is_empty() && edges.len() < max_edges {
            let uncovered = (1..=binding.argument_registers.len()).filter(|index| !bound_inputs.contains(index)).collect::<Vec<_>>();
            if !uncovered.is_empty() {
                unknowns.push(object(vec![("procedure", Str(caller)), ("address", Str(binding.call_address.clone())), ("reason", Str("Recovered call inputs have no recovered parameter binding; formal and variadic signature details remain unknown.".into())), ("call_inputs", object(vec![("call_node_id", Str(binding.call_node.clone())), ("destination", Str(callee.clone())), ("evidence_id", Str(binding.evidence_id.clone())), ("input_indices", Arr(uncovered.into_iter().map(number).collect()))]))]));
            }
        }
        if binding.has_output {
            for (return_node, return_evidence_id) in returns_by_procedure.get(&callee).cloned().unwrap_or_default() {
                if edges.len() >= max_edges { truncation_reasons.insert("max_edges".into()); break; }
                edges.push(object(vec![("source", Str(return_node)), ("target", Str(binding.call_node.clone())), ("input_index", number(1)), ("kind", Str("return-binding".into())), ("status", Str("derived".into())), ("evidence_id", Str(return_evidence_id))]));
            }
        }
    }
    let mut all_nodes = instruction_nodes.values().map(|(_, node)| node.clone()).collect::<Vec<_>>();
    all_nodes.sort_by(|left, right| {
        let la = left.get("operation").ok().and_then(|op| op.get("address").ok()).and_then(|value| value.text().ok()).unwrap_or("");
        let ra = right.get("operation").ok().and_then(|op| op.get("address").ok()).and_then(|value| value.text().ok()).unwrap_or("");
        la.cmp(ra).then_with(|| left.get("id").and_then(Json::text).unwrap_or("").cmp(right.get("id").and_then(Json::text).unwrap_or("")))
    });
    let total_nodes = all_nodes.len();
    let total_edges = edges.len();
    let shown_nodes = all_nodes.into_iter().skip(offset).take(limit).collect::<Vec<_>>();
    let next_offset = (offset + shown_nodes.len() < total_nodes).then_some(Num((offset + shown_nodes.len()).to_string())).unwrap_or(Null);
    let page_truncated = offset > 0 || next_offset != Null;
    let traversal = if truncation_reasons.is_empty() { object(vec![("status", Str("complete".into()))]) }
        else { object(vec![("status", Str("truncated".into())), ("reasons", strings(truncation_reasons.iter().map(|value| value.replace("max_", "max_")).collect()))]) };
    let payload = object(vec![
        ("seed", Str(seed.shown())), ("target_sha256", Str(image.digest.clone())),
        ("nodes", Arr(shown_nodes)), ("edges", Arr(edges)), ("procedures", Arr(procedures)), ("unknowns", Arr(unknowns)),
        ("total_nodes", number(total_nodes)), ("total_edges", number(total_edges)), ("decompilations", number(functions.len())),
        ("next_offset", next_offset), ("page_truncated", Bool(page_truncated)), ("traversal", traversal.clone()),
        ("truncated", Bool(page_truncated || !truncation_reasons.is_empty())),
        ("limitations", strings(unique_strings([image.limitations.clone(), vec!["Operations are lifted from decoded native instructions; alias effects and source-level variable identities remain unknown.".into(), "Call argument positions and returned values are inferred from ABI register use and remain approximate.".into()]].into_iter().flatten().collect()))),
    ]);
    let limitations = payload.get("limitations")?.array()?.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect::<Vec<_>>();
    evidence("trace_native_values", args, &image, payload, object(vec![("scope", Str("instruction-level-def-use".into()))]), limitations, object(vec![("status", Str("unknown".into())), ("reason", Str("Direct-call and decoded-instruction coverage does not establish all dynamic values.".into()))]), "complete")
}

fn elf_architecture(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let class = bytes[4];
    let data = bytes[5];
    if class != 1 && class != 2 || data != 1 && data != 2 {
        return None;
    }
    let machine = if data == 1 {
        u16::from_le_bytes([bytes[18], bytes[19]])
    } else {
        u16::from_be_bytes([bytes[18], bytes[19]])
    };
    match (machine, class) {
        (3, _) => Some("x86"),
        (62, _) => Some("x86_64"),
        (8, _) => Some("mips"),
        (20, 1) => Some("powerpc"),
        (21, 2) => Some("powerpc"),
        (40, _) => Some("arm"),
        (164, _) => Some("hexagon"),
        (94, _) => Some("xtensa"),
        (183, _) => Some("arm64"),
        (243, _) => Some("riscv"),
        _ => None,
    }
}

/// When an app is already open, Windows type reads still ask Ghidra, Hopper,
/// IDA, and Kuna. Ghidra P0 admits PE, DOS MZ, and explicit raw 6502 only.
/// A call with no open app never reaches this refusal.
fn windows_provider_refusal(args: &Json) -> Option<Json> {
    if std::env::consts::OS != "windows" {
        return None;
    }
    let selector = std::env::var("REA_ANALYSIS_PROVIDER").unwrap_or_default();
    if selector != "ghidra" {
        return None;
    }
    let install = std::env::var("GHIDRA_INSTALL_DIR").unwrap_or_default();
    if install.is_empty() || !Path::new(&install).is_dir() {
        return None;
    }
    if std::env::var("REA_IDA_MCP_CONFIG").ok().is_some_and(|value| !value.is_empty()) {
        return None;
    }
    if std::env::var("REA_KUNA_COMMAND").ok().is_some_and(|value| !value.is_empty()) {
        return None;
    }
    let path = optional_text(args, "document")?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 64];
    let got = file.read(&mut header).ok()?;
    let architecture = elf_architecture(&header[..got])?;
    if !matches!(architecture, "x86_64" | "arm" | "arm64") {
        return None;
    }
    let message = "The selected analysis provider does not support this target. Choose another provider or open a supported extracted binary.";
    let ida_constraint = "Set REA_IDA_MCP_CONFIG to an upstream IDA MCP JSON registration; see docs/providers/ida-provider.md.";
    let kuna_reason = "Set REA_KUNA_COMMAND to the absolute path of a caller-supplied kuna executable. REA does not download, install or update Kuna.";
    let launcher = std::env::var("HOPPER_LAUNCHER_PATH")
        .unwrap_or_else(|_| "/Applications/Hopper Disassembler.app/Contents/MacOS/hopper".into());
    let ghidra_diagnostics = object(vec![
        ("host_platform", Str("win32".into())),
        ("target_kind", Str("executable".into())),
        ("target_format", Str("elf".into())),
        ("architecture", Str(architecture.into())),
        ("available_architectures", Arr(vec![Str(architecture.into())])),
        ("executable_role", Null),
        ("managed", Null),
    ]);
    let rejection = |provider: &str, origin: &str, code: &str, reason: &str, remediation: Option<&str>, diagnostics: Json| {
        let mut fields = vec![
            ("provider_id", Str(provider.into())),
            ("origin", Str(origin.into())),
            ("code", Str(code.into())),
            ("reason", Str(reason.into())),
        ];
        if let Some(remediation) = remediation {
            fields.push(("remediation", Str(remediation.into())));
        }
        fields.push(("diagnostics", diagnostics));
        object(fields)
    };
    Some(object(vec![
        ("error", Str("Analysis failed".into())),
        ("code", Str("capability_unavailable".into())),
        ("category", Str("unsupported_provider".into())),
        ("message", Str(message.into())),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str(message.into()))])),
        ("details", object(vec![
            ("operation", Str("open_binary".into())),
            ("selection_reason", Str("target_unsupported".into())),
            ("requested_provider_id", Str("ghidra".into())),
            ("candidate_ids", Arr(vec![
                Str("ghidra".into()),
                Str("hopper".into()),
                Str("ida".into()),
                Str("kuna".into()),
            ])),
            ("rejections", Arr(vec![
                    rejection(
                        "ghidra",
                        "target",
                        "target_format_unsupported",
                        "Windows Ghidra P0 accepts native PE, DOS MZ, and explicitly selected raw 6502 targets only.",
                        None,
                        ghidra_diagnostics,
                    ),
                    rejection(
                        "hopper",
                        "availability",
                        "unsupported_host",
                        "Hopper integration is not supported on win32.",
                        Some("Run Hopper analysis on macOS or Linux, or select another analysis provider with REA_ANALYSIS_PROVIDER."),
                        object(vec![
                            ("launcher_path", Str(launcher)),
                            ("platform", Str("win32".into())),
                        ]),
                    ),
                    rejection(
                        "ida",
                        "availability",
                        "not_configured",
                        &format!("REA configuration is invalid: {ida_constraint}"),
                        Some("Correct REA_IDA_MCP_CONFIG in the environment that starts REA (your shell or the MCP client's registration), then rerun."),
                        object(vec![
                            ("configured", Bool(false)),
                            ("registration_path", Null),
                            ("live_connection_probed", Bool(false)),
                            ("configuration_details", object(vec![
                                ("settings", Arr(vec![object(vec![
                                    ("setting", Str("REA_IDA_MCP_CONFIG".into())),
                                    ("constraint", Str(ida_constraint.into())),
                                ])])),
                            ])),
                        ]),
                    ),
                    rejection(
                        "kuna",
                        "availability",
                        "not_configured",
                        kuna_reason,
                        Some(kuna_reason),
                        object(vec![
                            ("configured", Bool(false)),
                            ("version_probed", Bool(false)),
                        ]),
                    ),
                ])),
            ])),
    ]))
}

fn inspect_data_type(args: &Json) -> Result<Json, String> {
    let type_name = optional_text(args, "type");
    let address_text = optional_text(args, "address");
    if type_name.is_some() == address_text.is_some() {
        use crate::evidence_bundle::admission;
        return Err(admission::schema_rejected(
            "inspect_native_data_type",
            "The arguments for MCP tool inspect_native_data_type do not match its advertised input schema.",
            vec![admission::issue(
                Vec::new(),
                "invalid_value",
                Some("Supply exactly one of type or address"),
                None,
                None,
            )],
        ));
    }
    if crate::session_db::active_document().is_none() {
        return Err(crate::evidence_bundle::admission::no_app_with_message(
            "No document is open. Call open_binary with a local path.",
        ));
    }
    if let Some(refusal) = windows_provider_refusal(args) {
        return Ok(refusal);
    }
    let image = BinaryImage::open(args)?;
    if let Some(name) = type_name {
        if let Some(record) = lookup_caller_type(&image.digest, name)? {
            return evidence("inspect_native_data_type", args, &image, record, object(vec![("source", Str("caller-defined-type-store".into()))]), Vec::new(), object(vec![("status", Str("complete".into()))]), "complete");
        }
    }
    if let Some(layout) = super::type_layout::inspect(&image.path, &image.digest, &image.architecture, type_name, address_text)? {
        return evidence(
            "inspect_native_data_type",
            args,
            &image,
            layout.value,
            layout.raw,
            layout.limitations,
            layout.coverage,
            "complete",
        );
    }
    let address = if let Some(value) = address_text { Some(Address::parse(value)?) } else { None };
    let named = type_name.and_then(|name| image.symbols.iter().find(|symbol| symbol.name == name));
    if type_name.is_some() && named.is_none() {
        return Err(format!("No recovered native data type matches {:?}", type_name.unwrap_or_default()));
    }
    let resolved_address = address.or_else(|| named.map(|symbol| symbol.address.clone()));
    let value = if let Some(at) = &resolved_address {
        let region = image.any_region(at);
        let readable = region.and_then(|region| region.bytes_at(at)).map(|bytes| bytes.iter().take(32).map(|byte| format!("{byte:02x}")).collect::<String>());
        let _ = readable;
        object(vec![
            ("status", Str("unavailable".into())),
            ("reason", Str("The image contains no recovered type layout for this address; raw bytes do not establish fields or source-level types.".into())),
            ("id", Null), ("name", type_name.map(|name| Str(name.into())).unwrap_or_else(|| named.map(|symbol| Str(symbol.name.clone())).unwrap_or(Null))),
            ("kind", Str("unavailable".into())), ("source", Str("analysis-database".into())), ("source_archive", Null),
            ("address", Str(at.shown())), ("size_bytes", Null), ("alignment_bytes", Null), ("packing_enabled", Null),
            ("referenced_type", Null), ("array_count", Null), ("array_stride_bytes", Null),
            ("fields", Arr(Vec::new())), ("members", Arr(Vec::new())), ("total_fields", number(0)), ("truncated", Bool(false)),
            ("limitations", strings(vec!["No DWARF, CodeView, or other recovered type layout was associated with the selected image address.".into(), "Raw bytes were not reinterpreted as a source-level record.".into()])),
        ])
    } else {
        object(vec![("status", Str("unavailable".into())), ("reason", Str("The selected image has no recovered type-layout database.".into())), ("id", Null), ("name", type_name.map(|name| Str(name.into())).unwrap_or(Null)), ("kind", Str("unavailable".into())), ("source", Str("analysis-database".into())), ("source_archive", Null), ("address", Null), ("size_bytes", Null), ("alignment_bytes", Null), ("packing_enabled", Null), ("referenced_type", Null), ("array_count", Null), ("array_stride_bytes", Null), ("fields", Arr(Vec::new())), ("members", Arr(Vec::new())), ("total_fields", number(0)), ("truncated", Bool(false)), ("limitations", strings(vec!["No DWARF, CodeView, or other recovered type-layout database was available from the image.".into()]))])
    };
    evidence("inspect_native_data_type", args, &image, value, object(vec![("source", Str("image-symbols-and-mapped-bytes".into()))]), vec!["Type metadata is not present in the current image inspection.".into()], object(vec![("status", Str("unknown".into())), ("reason", Str("No source type layout was recovered.".into()))]), "complete")
}

fn caller_types_path(digest: &str) -> PathBuf {
    analysis_data_root().join(format!("{digest}.types.json"))
}

fn load_caller_types(digest: &str) -> Result<crate::JsonObject, String> {
    let path = caller_types_path(digest);
    match fs::read_to_string(&path) {
        Ok(text) => match crate::parse(&text)? {
            Obj(map) => Ok(map),
            _ => Err("Caller-defined type store must contain an object".into()),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(crate::JsonObject::new()),
        Err(error) => Err(format!("Could not read caller-defined type store {}: {error}", path.display())),
    }
}

fn store_caller_types(digest: &str, records: &crate::JsonObject) -> Result<(), String> {
    let root = analysis_data_root();
    fs::create_dir_all(&root).map_err(|error| format!("Could not create analysis data directory {}: {error}", root.display()))?;
    let path = caller_types_path(digest);
    let output = Obj(records.clone()).string();
    static TYPE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let (mut file, pending) = loop {
        let sequence = TYPE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pending = path.with_extension(format!("pending-{}-{sequence}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&pending) {
            Ok(file) => break (file, pending),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("Could not stage caller-defined types: {error}")),
        }
    };
    file.write_all(output.as_bytes()).map_err(|error| format!("Could not write caller-defined types: {error}"))?;
    file.sync_all().map_err(|error| format!("Could not flush caller-defined types: {error}"))?;
    drop(file);
    if let Err(error) = publish_metadata(&pending, &path) {
        let _ = fs::remove_file(&pending);
        return Err(format!("Could not publish caller-defined types: {error}"));
    }
    Ok(())
}

fn lookup_caller_type(digest: &str, name: &str) -> Result<Option<Json>, String> {
    let store = load_caller_types(digest)?;
    Ok(store.get(name).cloned())
}

fn caller_type_record(def: &crate::ctype_parser::TypeDef) -> Json {
    let id = format!("/rea_caller_defined/{}", def.name);
    let fields: Vec<Json> = def.fields.iter().map(|field| object(vec![
        ("ordinal", number(field.ordinal)),
        ("name", field.name.clone().map(Str).unwrap_or(Null)),
        ("offset_bytes", number(field.offset as usize)),
        ("size_bytes", field.size.map(|value| number(value as usize)).unwrap_or(Null)),
        ("type_id", Str(field.type_id.clone())),
        ("bit_size", field.bit_size.map(|value| number(value as usize)).unwrap_or(Null)),
        ("bit_offset", field.bit_offset.map(|value| number(value as usize)).unwrap_or(Null)),
        ("status", Str("observed".into())),
        ("flexible_tail", Str("unknown".into())),
    ])).collect();
    let members: Vec<Json> = def.members.iter().map(|(name, value)| object(vec![("name", Str(name.clone())), ("value", Str(value.clone()))])).collect();
    let total_fields = fields.len();
    let mut record = vec![
        ("status", Str("available".into())),
        ("reason", Null),
        ("id", Str(id)),
        ("name", Str(def.name.clone())),
        ("kind", Str(def.kind.text().into())),
        ("source", Str("caller-defined".into())),
        ("source_archive", Null),
        ("address", Null),
        ("size_bytes", def.size.map(|value| number(value as usize)).unwrap_or(Null)),
        ("alignment_bytes", def.align.map(|value| number(value as usize)).unwrap_or(Null)),
        ("packing_enabled", Bool(def.packing_enabled)),
        ("referenced_type", def.referenced_type.clone().map(Str).unwrap_or(Null)),
        ("array_count", Null),
        ("array_stride_bytes", Null),
    ];
    if let Some(function) = &def.function_definition {
        let params: Vec<Json> = function.params.iter().map(|param| object(vec![("name", param.name.clone().map(Str).unwrap_or(Null)), ("type", Str(param.ty.clone()))])).collect();
        let total = params.len();
        record.push(("function_definition", object(vec![
            ("return_type", Str(function.return_type.clone())),
            ("parameters", Arr(params)),
            ("total_parameters", number(total)),
            ("parameters_truncated", Bool(false)),
            ("varargs", Bool(function.varargs)),
            ("calling_convention", Str(function.calling_convention.clone())),
        ])));
    }
    record.push(("fields", Arr(fields)));
    record.push(("members", Arr(members)));
    record.push(("total_fields", number(total_fields)));
    record.push(("truncated", Bool(false)));
    record.push(("limitations", strings(vec!["Layout computed by the REA native C type parser from the target ABI; this is a caller-defined record, not a provider type recovery.".into()])));
    object(record)
}

fn define_data_types(args: &Json) -> Result<Json, String> {
    let declarations = required_text(args, "declarations")?.to_owned();
    if declarations.trim().is_empty() {
        return Err("declarations must not be empty".into());
    }
    let limit = match args.get("declarations_max_utf16") {
        Ok(Num(text)) => text.parse::<usize>().ok(),
        Ok(other) => other.text().ok().and_then(|text| text.parse::<usize>().ok()),
        Err(_) => None,
    }.unwrap_or(4096);
    let units = declarations.encode_utf16().count();
    if units > limit {
        return Err(format!("declarations is {units} UTF-16 code units, over the declarations_max_utf16 limit of {limit}."));
    }
    if crate::session_db::active_document().is_none() {
        return Err(crate::evidence_bundle::admission::no_app_with_message(
            "No document is open. Call open_binary with a local path.",
        ));
    }
    if let Some(refusal) = windows_provider_refusal(args) {
        return Ok(refusal);
    }
    let image = BinaryImage::open(args)?;
    let abi = crate::ctype_parser::Abi::for_target(&image.architecture, &image.format);
    let existing = load_caller_types(&image.digest)?;
    let mut seed: Vec<(String, Option<u64>, u64)> = Vec::new();
    for (name, record) in existing.ordered_pairs() {
        let size = record.get("size_bytes").ok().and_then(|value| value.text().ok()).and_then(|text| text.parse::<u64>().ok());
        let align = record.get("alignment_bytes").ok().and_then(|value| value.text().ok()).and_then(|text| text.parse::<u64>().ok()).unwrap_or(1);
        seed.push((format!("/rea_caller_defined/{name}"), size, align));
    }
    let mut env = crate::ctype_parser::Env::new(abi, &seed);
    let parsed = crate::ctype_parser::parse(&declarations, &mut env)?;
    let mut seen_names = std::collections::BTreeSet::new();
    for def in &parsed.types {
        if !seen_names.insert(def.name.clone()) {
            return Err(format!("Declarations define the type name {:?} more than once in a single call.", def.name));
        }
    }
    let mut records = existing.clone();
    let mut summary: Vec<Json> = Vec::new();
    for def in &parsed.types {
        let candidate = caller_type_record(def);
        let status = if let Some(prior) = existing.get(&def.name) {
            if prior == &candidate {
                "unchanged"
            } else {
                return Err(format!("A type named {:?} is already defined in the analysis database; existing caller-defined types are never replaced. Choose a different name.", def.name));
            }
        } else {
            "defined"
        };
        if status == "defined" {
            records.insert(def.name.clone(), candidate);
        }
        summary.push(object(vec![
            ("id", Str(format!("/rea_caller_defined/{}", def.name))),
            ("name", Str(def.name.clone())),
            ("kind", Str(def.kind.text().into())),
            ("size_bytes", def.size.map(|value| number(value as usize)).unwrap_or(Null)),
            ("status", Str(status.into())),
        ]));
    }
    store_caller_types(&image.digest, &records)?;
    let dropped: Vec<Json> = parsed.dropped.iter().map(|drop| object(vec![
        ("qualifier", Str(drop.qualifier.clone())),
        ("line", number(drop.line)),
        ("column", number(drop.column)),
    ])).collect();
    let mut payload = vec![
        ("types", Arr(summary)),
        ("effects", object(vec![("scope", Str("session-analysis-database".into())), ("source_bytes_modified", Bool(false))])),
    ];
    if !dropped.is_empty() {
        payload.insert(1, ("dropped_qualifiers", Arr(dropped)));
    }
    evidence(
        "define_native_data_types",
        args,
        &image,
        object(payload),
        object(vec![("source", Str("caller-defined-type-store".into()))]),
        Vec::new(),
        object(vec![("status", Str("complete".into()))]),
        "complete",
    )
}

fn annotate_function(args: &Json) -> Result<Json, String> {
    let image = BinaryImage::open(args)?;
    let selected = image.resolve_procedure(required_text(args, "procedure")?)?;
    let function = decode_function(&image, &selected)?;
    let mut changes = BTreeMap::<String, Json>::new();
    for key in ["name", "comment", "inline_comment"] {
        if let Ok(value) = args.get(key) { changes.insert(key.into(), value.clone()); }
    }
    if changes.is_empty() { return Err("At least one of name, comment, or inline_comment must be supplied".into()); }
    if let Some(Str(name)) = changes.get("name") { if name.trim().is_empty() { return Err("name must not be empty".into()); } }
    let root = analysis_data_root();
    fs::create_dir_all(&root).map_err(|error| format!("Could not create analysis data directory {}: {error}", root.display()))?;
    let path = root.join(format!("{}.json", image.digest));
    let mut records = match fs::read_to_string(&path) {
        Ok(text) => match crate::parse(&text)? { Obj(map) => map, _ => return Err("Session database must contain an object".into()) },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new().into(),
        Err(error) => return Err(format!("Could not read session annotations: {error}")),
    };
    let key = format!("{:#x}", selected.value);
    let mut note = match records.get(&key) { Some(Obj(fields)) => fields.clone(), Some(_) => return Err(format!("Session annotation for {} is malformed", selected.shown())), None => BTreeMap::new().into() };
    for (key, value) in changes {
        let storage_key = if key == "inline_comment" { "inline" } else { key.as_str() };
        match value {
            Str(text) if text.is_empty() => { note.remove(storage_key); }
            other => { note.insert(storage_key.to_owned(), other); }
        }
    }
    if note.is_empty() { records.remove(&key); } else { records.insert(key.clone(), Obj(note)); }
    let output = Obj(records).string();
    static ANNOTATION_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let (mut file, pending) = loop {
        let sequence = ANNOTATION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pending = path.with_extension(format!("pending-{}-{sequence}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&pending) {
            Ok(file) => break (file, pending),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("Could not stage session annotations: {error}")),
        }
    };
    file.write_all(output.as_bytes()).map_err(|error| format!("Could not write session annotations: {error}"))?;
    file.sync_all().map_err(|error| format!("Could not flush session annotations: {error}"))?;
    drop(file);
    if let Err(error) = publish_metadata(&pending, &path) {
        let _ = fs::remove_file(&pending);
        return Err(format!("Could not publish session annotations: {error}"));
    }
    let stored = match crate::parse(&fs::read_to_string(&path).map_err(|error| error.to_string())?)? {
        Obj(records) => records.get(&key).cloned().unwrap_or_else(|| Obj(crate::JsonObject::new())),
        _ => return Err("Session annotation readback was not an object".into()),
    };
    let effective_name = optional_text(&stored, "name").map(str::to_owned).unwrap_or_else(|| image.base_name_at(&selected));
    let comment = optional_text(&stored, "comment").map(str::to_owned);
    let inline_comment = optional_text(&stored, "inline").map(str::to_owned);
    let dossier = annotation_dossier(&image, &function, &effective_name, comment.as_deref(), inline_comment.as_deref());
    let changed = object(vec![
        ("annotations", object(vec![
            ("address", Str(selected.shown())), ("name", Str(effective_name)),
            ("comment", comment.map(Str).unwrap_or(Null)),
            ("inline_comment", inline_comment.map(Str).unwrap_or(Null)),
        ])),
        ("dossier", dossier),
        ("effects", object(vec![
            ("scope", Str("session-analysis-database".into())),
            ("source_bytes_modified", Bool(false)),
            ("persists_after_close", Bool(true)),
        ])),
    ]);
    evidence("annotate_native_function", args, &image, changed.clone(), changed, function.limitations, object(vec![("status", Str("complete".into()))]), "complete")
}

fn publish_metadata(pending: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" { fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32; }
        let from: Vec<u16> = pending.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let to: Vec<u16> = destination.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0x1 | 0x8) };
        if ok == 0 { return Err(std::io::Error::last_os_error()); }
        Ok(())
    }
    #[cfg(not(windows))]
    { fs::rename(pending, destination) }
}

fn observed_function_body(function: &FunctionAnalysis) -> Json {
    let mut ranges: Vec<(Address, Address)> = Vec::new();
    for instruction in &function.instructions {
        if instruction.length == 0 { return object(vec![("available", Bool(false)), ("reason", Str("The decoder reported a zero-length instruction, so a body range cannot be represented.".into()))]); }
        let Some(end) = instruction.address.add((instruction.length - 1) as u64) else {
            return object(vec![("available", Bool(false)), ("reason", Str("An instruction body range exceeded its address space.".into()))]);
        };
        if let Some((_, previous_end)) = ranges.last_mut() {
            if previous_end.add(1) == Some(instruction.address.clone()) {
                *previous_end = end;
                continue;
            }
        }
        ranges.push((instruction.address.clone(), end));
    }
    if ranges.is_empty() { return object(vec![("available", Bool(false)), ("reason", Str("The decoder did not report an instruction body range.".into()))]); }
    let total_bytes = function.instructions.iter().map(|instruction| instruction.length).sum::<usize>();
    let span_bytes = if ranges.iter().all(|(start, _)| start.space == ranges[0].0.space) {
        Some((ranges.last().unwrap().1.value - ranges[0].0.value + 1) as usize)
    } else { None };
    object(vec![
        ("available", Bool(true)),
        ("provenance", Str("in-process-decoder-observed-instruction-ranges".into())),
        ("ranges", Arr(ranges.iter().map(|(start, end)| object(vec![("start", Str(start.shown())), ("end", Str(end.shown()))])).collect())),
        ("total_bytes", number(total_bytes)),
        ("span_bytes", span_bytes.map(number).unwrap_or(Null)),
        ("non_contiguous", Bool(ranges.len() > 1)),
        ("contains_entry", Bool(ranges.iter().any(|(start, end)| start.space == function.address.space && function.address.value >= start.value && function.address.value <= end.value))),
    ])
}

fn related_function_identity(address: &Address, name: String) -> Json {
    object(vec![
        ("address", Str(address.shown())),
        ("name", Str(name)),
        ("classification", Null),
        ("body", object(vec![("available", Bool(false)), ("reason", Str("Only the relationship endpoint was observed; its body was not decoded.".into()))])),
    ])
}

fn unavailable_reference_kind(reason: &str) -> Json {
    object(vec![("available", Bool(false)), ("reason", Str(reason.into()))])
}

fn annotation_dossier(image: &BinaryImage, function: &FunctionAnalysis, name: &str, comment: Option<&str>, inline_comment: Option<&str>) -> Json {
    let mut assembly = Vec::new();
    let mut pseudo = Vec::new();
    let mut outgoing = Vec::new();
    let mut referenced_names = Vec::new();
    let mut referenced_strings = Vec::new();
    let mut leaders = BTreeSet::from([function.address.clone()]);
    let instruction_indices = function.instructions.iter().enumerate().map(|(index, instruction)| (instruction.address.clone(), index)).collect::<BTreeMap<_, _>>();
    let procedure_identity = object(vec![
        ("address", Str(function.address.shown())), ("name", Str(name.into())),
        ("classification", Null), ("body", observed_function_body(function)),
    ]);
    for (index, instruction) in function.instructions.iter().enumerate() {
        assembly.push(Str(instruction.text.clone()));
        pseudo.push(format!("{}: {}({})", instruction.address.shown(), lift_opcode(&instruction.mnemonic), instruction.text));
        let next = function.instructions.get(index + 1).map(|item| item.address.clone());
        if instruction.flow == "jump" || instruction.flow == "return" || instruction.flow == "terminal" {
            if let Some(next) = next { leaders.insert(next); }
        }
        for target in &instruction.targets {
            if instruction_indices.contains_key(target) { leaders.insert(target.clone()); }
            let code_target = instruction.flow == "call" || instruction.flow == "jump";
            let kind = if code_target {
                object(vec![
                    ("available", Bool(true)), ("provenance", Str("in-process-instruction-decoder".into())),
                    ("type", Str(instruction.flow.clone())), ("flow", Bool(true)),
                    ("call", Bool(instruction.flow == "call")), ("jump", Bool(instruction.flow == "jump")),
                    ("data", Bool(false)), ("read", Bool(false)), ("write", Bool(false)),
                    ("indirect", Bool(instruction.computed)), ("computed", Bool(instruction.computed)),
                    ("conditional", Bool(instruction.conditional)), ("terminal", Bool(false)),
                    ("primary", Bool(true)), ("operand_index", number(0)),
                    ("external", Bool(image.executable_region(target).is_none())),
                ])
            } else { unavailable_reference_kind("The target address was decoded, but this instruction relationship was not classified as a call or branch.") };
            let mut edge = vec![
                ("source_address", Str(instruction.address.shown())), ("target_address", Str(target.shown())),
                ("source_procedure", procedure_identity.clone()),
                ("target_procedure", if *target == function.address || instruction_indices.contains_key(target) { procedure_identity.clone() } else if code_target { related_function_identity(target, image.name_at(target)) } else { Null }),
                ("kind", kind),
            ];
            if instruction.flow == "call" {
                edge.push(("call", object(vec![
                    ("classification", Str(if instruction.computed { "unknown" } else { "direct" }.into())),
                    ("provider_type", number(0)), ("provenance", Str("in-process-instruction-decoder".into())),
                ])));
            }
            outgoing.push(object(edge));
            if let Some(symbol) = image.symbol_at(target) { referenced_names.push(object(vec![("address", Str(target.shown())), ("value", Str(symbol.name.clone())), ("source_address", Str(instruction.address.shown()))])); }
        }
        for (_, _, slot, _) in &instruction.memory_operands {
            if let Some(slot) = slot {
                outgoing.push(object(vec![
                    ("source_address", Str(instruction.address.shown())), ("target_address", Str(slot.shown())),
                    ("source_procedure", procedure_identity.clone()), ("target_procedure", Null),
                    ("kind", unavailable_reference_kind("The decoder recovered a memory address, but did not classify its provider-neutral read/write reference flags.")),
                ]));
                if let Some(symbol) = image.symbol_at(slot) { referenced_names.push(object(vec![("address", Str(slot.shown())), ("value", Str(symbol.name.clone())), ("source_address", Str(instruction.address.shown()))])); }
            }
        }
        for (constant, _) in &instruction.constants {
            let candidate = Address { space: instruction.address.space.clone(), value: *constant };
            if let Some(text) = image.any_region(&candidate).and_then(|region| region.bytes_at(&candidate)).and_then(readable_ascii) {
                referenced_strings.push(object(vec![("address", Str(candidate.shown())), ("value", Str(text)), ("source_address", Str(instruction.address.shown()))]));
            }
        }
    }
    let starts = leaders.iter().filter_map(|address| instruction_indices.get(address).copied().map(|index| (index, address.clone()))).collect::<Vec<_>>();
    let mut basic_blocks = Vec::new();
    for (position, (start_index, block_start)) in starts.iter().enumerate() {
        let end_index = starts.get(position + 1).map(|(index, _)| *index).unwrap_or(function.instructions.len());
        let body = &function.instructions[*start_index..end_index];
        let Some(last) = body.last() else { continue; };
        let mut successors = Vec::new();
        if last.flow == "jump" { successors.extend(last.targets.iter().filter(|target| instruction_indices.contains_key(*target)).cloned()); }
        if last.flow != "return" && last.flow != "terminal" && (last.flow != "jump" || last.conditional) {
            if let Some(next) = function.instructions.get(end_index) { successors.push(next.address.clone()); }
        }
        successors.sort(); successors.dedup();
        basic_blocks.push(object(vec![
            ("start", Str(block_start.shown())), ("end", Str(last.address.shown())),
            ("successors", Arr(successors.iter().map(|address| Str(address.shown())).collect())),
        ]));
    }
    let callees = function.calls.iter().filter_map(|call| call.target.as_ref().map(|target| (target.clone(), call.target_name.clone().unwrap_or_else(|| image.name_at(target)))))
        .collect::<BTreeMap<_, _>>().into_iter().map(|(address, name)| related_function_identity(&address, name)).collect::<Vec<_>>();
    let unresolved_calls = function.calls.iter().filter(|call| call.target.is_none()).map(|call| object(vec![
        ("address", Str(call.address.shown())), ("reason", Str(call.reason.clone().unwrap_or_else(|| "Call destination is unresolved.".into()))),
    ])).collect::<Vec<_>>();
    let (incoming_calls, scan_limitations) = scan_linear_calls(image);
    let caller_addresses = incoming_calls.get(&function.address).cloned().unwrap_or_default();
    let callers = caller_addresses.iter().map(|address| related_function_identity(address, image.name_at(address))).collect::<Vec<_>>();
    let incoming_references = caller_addresses.iter().map(|address| object(vec![
        ("source_address", Str(address.shown())), ("target_address", Str(function.address.shown())),
        ("source_procedure", related_function_identity(address, image.name_at(address))),
        ("target_procedure", procedure_identity.clone()),
        ("kind", object(vec![
            ("available", Bool(true)), ("provenance", Str("in-process-linear-call-scan".into())),
            ("type", Str("call".into())), ("flow", Bool(true)), ("call", Bool(true)), ("jump", Bool(false)),
            ("data", Bool(false)), ("read", Bool(false)), ("write", Bool(false)), ("indirect", Bool(false)),
            ("computed", Bool(false)), ("conditional", Bool(false)), ("terminal", Bool(false)),
            ("primary", Bool(true)), ("operand_index", number(0)), ("external", Bool(false)),
        ])),
        ("call", object(vec![("classification", Str("direct".into())), ("provider_type", number(0)), ("provenance", Str("in-process-linear-call-scan".into()))])),
    ])).collect::<Vec<_>>();
    let mut limitations = function.limitations.clone();
    limitations.extend(scan_limitations);
    limitations.push("The pseudocode field is a deterministic instruction-level lift, not source-level decompilation; variable identities and source types were not recovered.".into());
    limitations.push("No local variables or source signature were recovered by the in-process static decoder.".into());
    limitations.push("Native API boundary and provider p-code value flow were not recovered by the in-process static decoder.".into());
    let mut comments = Vec::new();
    if let Some(text) = comment { comments.push(object(vec![("address", Str(function.address.shown())), ("kind", Str("comment".into())), ("text", Str(text.into()))])); }
    if let Some(text) = inline_comment { comments.push(object(vec![("address", Str(function.address.shown())), ("kind", Str("inline".into())), ("text", Str(text.into()))])); }
    referenced_names.sort_by(|left, right| left.get("address").and_then(Json::text).unwrap_or("").cmp(right.get("address").and_then(Json::text).unwrap_or("")));
    referenced_names.dedup_by(|left, right| left.get("address").and_then(Json::text) == right.get("address").and_then(Json::text));
    referenced_strings.sort_by(|left, right| left.get("address").and_then(Json::text).unwrap_or("").cmp(right.get("address").and_then(Json::text).unwrap_or("")));
    referenced_strings.dedup_by(|left, right| left.get("address").and_then(Json::text) == right.get("address").and_then(Json::text));
    outgoing.sort_by(|left, right| left.get("source_address").and_then(Json::text).unwrap_or("").cmp(right.get("source_address").and_then(Json::text).unwrap_or("")).then_with(|| left.get("target_address").and_then(Json::text).unwrap_or("").cmp(right.get("target_address").and_then(Json::text).unwrap_or(""))));
    outgoing.dedup_by(|left, right| left.get("source_address").and_then(Json::text) == right.get("source_address").and_then(Json::text) && left.get("target_address").and_then(Json::text) == right.get("target_address").and_then(Json::text));
    limitations.sort(); limitations.dedup();
    object(vec![
        ("procedure", object(vec![("address", Str(function.address.shown())), ("name", Str(name.into())), ("classification", Null), ("body", observed_function_body(function)), ("signature", Null), ("locals", Arr(Vec::new()))])),
        ("pseudocode", Str(pseudo.join("\n"))), ("assembly", Arr(assembly)), ("comments", Arr(comments)),
        ("callers", Arr(callers)), ("callees", Arr(callees)), ("unresolved_calls", Arr(unresolved_calls)),
        ("incoming_references", Arr(incoming_references)), ("outgoing_references", Arr(outgoing)),
        ("referenced_strings", Arr(referenced_strings)), ("referenced_names", Arr(referenced_names)),
        ("basic_blocks", Arr(basic_blocks)), ("limitations", strings(limitations)),
        ("native_api", Null), ("native_value_flow", Null),
    ])
}

fn readable_ascii(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    if !(3..=4096).contains(&end) || !bytes[..end].iter().all(|byte| byte.is_ascii_graphic() || *byte == b' ') { return None; }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn evidence(operation: &str, args: &Json, image: &BinaryImage, payload: Json, raw: Json, mut limitations: Vec<String>, coverage: Json, detail: &str) -> Result<Json, String> {
    limitations.extend(image.limitations.clone());
    limitations.sort(); limitations.dedup();
    let subject = object(vec![("identity", image.identity.clone()), ("name", Str(Path::new(&image.path).file_name().and_then(|value| value.to_str()).unwrap_or(&image.path).to_owned())), ("local_path", Str(image.path.clone()))]);
    let provider = object(vec![("id", Str("native-static".into())), ("name", Str("native-static".into())), ("version", Null)]);
    let locations = Arr(vec![object(vec![("kind", Str("artifact-path".into())), ("path", Str(image.path.clone()))])]);
    let finalized = object(vec![
        ("subject", image.identity.clone()), ("provider", provider.clone()), ("analysis_profile", Null), ("predicate_type", Str("rea.analysis".into())),
        ("operation", Str(operation.into())), ("parameters", args.clone()), ("raw_result", raw), ("normalized_result", payload.clone()),
        ("confidence", Str("derived".into())), ("authority", Str("shipped-artifact".into())), ("environment", Null),
        ("limitations", strings(limitations.clone())), ("relationship_coverage", coverage), ("locations", locations.clone()), ("evidence_links", Arr(Vec::new())),
    ]);
    // The complete record is the record this route retains for the caller to
    // page through, and the record a summary names as its parent. It is
    // sealed here, so the identifier the summary names as its parent is the
    // identifier of a record the canonical verifier accepts.
    let complete_record = crate::evidence_bundle::seal_evidence_record(object(vec![
        ("evidence_format", Num("2".into())),
        ("subject", subject.clone()), ("provider", provider.clone()), ("analysis_profile", Null),
        ("predicate_type", Str("rea.analysis".into())), ("operation", Str(operation.into())),
        ("parameters", args.clone()), ("caller_input_path", Str(image.path.clone())),
        ("raw_result", finalized.get("raw_result")?.clone()), ("normalized_result", payload.clone()),
        ("confidence", Str("derived".into())), ("authority", Str("shipped-artifact".into())),
        ("environment", Null), ("limitations", strings(limitations.clone())),
        ("relationship_coverage", finalized.get("relationship_coverage")?.clone()),
        ("locations", locations.clone()), ("evidence_links", Arr(Vec::new())),
    ]));
    let complete_id = required_text(&complete_record, "evidence_id")?.to_owned();
    retain_evidence(&complete_id, &complete_record);
    let normalized = if detail == "summary" {
        object(vec![
            ("kind", Str("summary".into())), ("parent_evidence_id", Str(complete_id.clone())), ("parent_operation", Str(operation.into())),
            ("parent_digest", Str(complete_id.trim_start_matches("ev_").into())),
            ("coverage", object(vec![("status", Str("complete-within-view".into())), ("examined", number(1)), ("total", number(1)), ("next_offset", Null), ("exhausted", Bool(true))])),
            ("limitations", strings(limitations.clone())), ("unknowns", Arr(Vec::new())), ("source_provider", provider.clone()), ("summary", payload.clone()),
        ])
    } else { payload.clone() };
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts. The
    // summary view is sealed as its own record, and names the complete
    // record as its parent, so the identifier this route publishes always
    // names the record it published.
    Ok(crate::evidence_bundle::seal_evidence_record(object(vec![
        ("evidence_format", Num("2".into())), ("subject", subject), ("provider", provider),
        ("analysis_profile", Null), ("predicate_type", Str("rea.analysis".into())), ("operation", Str(operation.into())), ("parameters", args.clone()),
        ("caller_input_path", Str(image.path.clone())), ("raw_result", finalized.get("raw_result")?.clone()), ("normalized_result", normalized),
        ("confidence", Str("derived".into())), ("authority", Str("shipped-artifact".into())), ("environment", Null), ("limitations", strings(limitations)),
        ("relationship_coverage", finalized.get("relationship_coverage")?.clone()), ("locations", locations), ("evidence_links", Arr(Vec::new())),
    ])))
}

fn retained() -> &'static Mutex<BTreeMap<String, Json>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, Json>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn retain_evidence(id: &str, record: &Json) {
    let mut store = retained().lock().unwrap_or_else(|poison| poison.into_inner());
    store.insert(id.to_owned(), record.clone());
    while store.len() > 256 {
        if let Some(first) = store.keys().next().cloned() { store.remove(&first); } else { break; }
    }
}

pub(super) fn retained_evidence(id: &str) -> Result<Json, String> {
    retained().lock().unwrap_or_else(|poison| poison.into_inner()).get(id).cloned().ok_or_else(|| format!("retained Evidence {id} is not loaded in this process"))
}

pub(super) fn session_inventory_evidence(record: &Json) -> Result<Json, String> {
    if required_text(record, "operation")? != "list_procedures" {
        return Err("Only a list_procedures session observation can be promoted to inventory Evidence".into());
    }
    let active = crate::session_db::active_document().ok_or("No active document is bound to this MCP session")?;
    let document = required_text(record, "document")?;
    if document != active.name && document != active.path.to_string_lossy() {
        return Err(format!("Inventory document {document} is not the active document {}", active.name));
    }
    let parameters = record.get("parameters")?;
    let fresh = crate::session_db::with_current_session(|db| {
        let mut session = db.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut progress = |_: u64, _: u64| {};
        session.call("list_procedures", parameters, &|| false, &mut progress)
    })
    .ok_or("The active MCP session was not available for inventory verification")??;
    for field in ["operation", "parameters", "document", "artifact_sha256", "raw_result", "normalized_result"] {
        if super::canonical_json(record.get(field)?)? != super::canonical_json(fresh.get(field)?)? {
            return Err(format!("The supplied list_procedures observation does not match the active session's {field}"));
        }
    }

    let image = BinaryImage::open(&object(vec![("document", Str(active.path.to_string_lossy().into_owned()))]))?;
    let inventory_digest = required_text(&fresh, "artifact_sha256")?;
    if inventory_digest != image.digest {
        return Err("The active list_procedures inventory digest does not match its opened file".into());
    }
    let observed_payload = fresh.get("normalized_result")?;
    let mut limitations = Vec::new();
    if !matches!(observed_payload.get("symbols_complete"), Ok(Bool(true))) {
        limitations.push(observed_payload.get("coverage").and_then(Json::text).unwrap_or("Function symbol inventory is partial.").to_owned());
    }
    if let Ok(Null) = observed_payload.get("refusal") {
    } else if let Ok(reason) = observed_payload.get("refusal").and_then(Json::text) {
        limitations.push(format!("Function symbol inventory refusal: {reason}"));
    }
    let mut rows = Vec::new();
    for row in observed_payload.get("symbols")?.array()? {
        let kind = row.get("kind").and_then(Json::text).unwrap_or("");
        if !matches!(kind, "function" | "func" | "procedure") { continue; }
        let mut fields = vec![
            ("address", Str(required_text(row, "address")?.to_owned())),
            ("value", Str(required_text(row, "name")?.to_owned())),
        ];
        if let Ok(symbol) = row.get("symbol") {
            let metadata = (|| -> Result<Json, String> {
                let primary = matches!(symbol.get("primary")?, Bool(true));
                let dynamic = matches!(symbol.get("dynamic")?, Bool(true));
                let external = matches!(symbol.get("external")?, Bool(true));
                let symbol_type = required_text(symbol, "type")?;
                let source = required_text(symbol, "source")?;
                if !matches!(source, "default" | "analysis" | "ai" | "imported" | "user_defined") {
                    return Err("Unsupported symbol source".into());
                }
                Ok(object(vec![("primary", Bool(primary)), ("dynamic", Bool(dynamic)), ("external", Bool(external)), ("type", Str(symbol_type.to_owned())), ("source", Str(source.to_owned()))]))
            })();
            if let Ok(metadata) = metadata { fields.push(("symbol", metadata)); }
        }
        if let Ok(procedure) = row.get("procedure") {
            let metadata = (|| -> Result<Json, String> {
                let external = matches!(procedure.get("external")?, Bool(true));
                let thunk = matches!(procedure.get("thunk")?, Bool(true));
                let thunk_target = procedure.get("thunk_target")?.clone();
                if !matches!(thunk_target, Null | Str(_)) { return Err("Invalid thunk target".into()); }
                Ok(object(vec![("external", Bool(external)), ("thunk", Bool(thunk)), ("thunk_target", thunk_target)]))
            })();
            if let Ok(metadata) = metadata { fields.push(("procedure", metadata)); }
        }
        rows.push(object(fields));
    }
    let payload = Arr(rows);
    evidence(
        "list_procedures",
        fresh.get("parameters")?,
        &image,
        payload,
        fresh.get("raw_result")?.clone(),
        limitations,
        Null,
        "complete",
    )
}

fn analysis_data_root() -> PathBuf {
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--data-dir" { if let Some(path) = arguments.next() { return PathBuf::from(path); } }
    }
    std::env::var_os("REA_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("analysis-data"))
}

fn load_annotations(digest: &str) -> Result<BTreeMap<u64, Json>, String> {
    let path = analysis_data_root().join(format!("{digest}.json"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(format!("Could not read session annotations {}: {error}", path.display())),
    };
    let records = match crate::parse(&text)? {
        Obj(records) => records,
        _ => return Err("Session database must contain an object".into()),
    };
    let mut annotations = BTreeMap::new();
    for (key, record) in records {
        let address = Address::parse(&key).map_err(|error| format!("Invalid session annotation key {key:?}: {error}"))?;
        if !matches!(record, Obj(_)) {
            return Err(format!("Session annotation for {} is malformed", address.shown()));
        }
        annotations.insert(address.value, record);
    }
    Ok(annotations)
}

fn calling_convention(image: &BinaryImage, address: &Address) -> &'static str {
    let region_arch = image.executable_region(address).map(|region| region.architecture.as_str()).unwrap_or(&image.architecture).to_ascii_lowercase();
    if region_arch.contains("aarch64") || region_arch.contains("arm64") { "aarch64" }
    else if region_arch.contains("x86_64") || region_arch.contains("x86-64") || region_arch.contains("amd64") {
        if image.format == "pe" { "windows-x64" } else { "sysv-amd64" }
    } else if region_arch == "arm" || region_arch.starts_with("armv") || region_arch.contains("arm32") { "aapcs-arm" }
    else { "x86-stack" }
}

fn trace_call_result_register(function: &FunctionAnalysis, call_index: usize, convention: &str) -> Option<String> {
    let candidates = [abi_integer_return(convention), abi_floating_return(convention)]
        .into_iter().flatten().collect::<Vec<_>>();
    let mut observed = Vec::new();
    for candidate in candidates {
        for instruction in function.instructions.iter().skip(call_index + 1) {
            if instruction.reads.iter().any(|register| register.name == candidate) {
                observed.push(candidate.to_owned());
                break;
            }
            if instruction.writes.iter().any(|register| register.name == candidate)
                || matches!(instruction.flow.as_str(), "jump" | "return" | "terminal") {
                break;
            }
        }
    }
    observed.sort();
    observed.dedup();
    if observed.len() == 1 { observed.pop() } else { None }
}

fn abi_argument_registers(convention: &str) -> Vec<String> {
    let (integer, floating) = match convention {
        "windows-x64" => (vec!["rcx","rdx","r8","r9"], Some(("xmm",4))),
        "sysv-amd64" => (vec!["rdi","rsi","rdx","rcx","r8","r9"], Some(("xmm",8))),
        "aarch64" => (vec!["x0","x1","x2","x3","x4","x5","x6","x7"], Some(("v",8))),
        "aapcs-arm" => (vec!["r0","r1","r2","r3"], Some(("s",16))),
        _ => (Vec::new(), None),
    };
    let mut registers=integer.into_iter().map(str::to_owned).collect::<Vec<_>>();
    if let Some((prefix,count))=floating { registers.extend((0..count).map(|index|format!("{prefix}{index}"))); }
    registers
}

fn parameter_register_order(
    function: &FunctionAnalysis,
    convention: &str,
    candidates: &[String],
    used: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    let mut first_use = BTreeMap::<String, usize>::new();
    let mut defined = BTreeSet::<String>::new();
    for (sequence, instruction) in function.instructions.iter().enumerate() {
        for (operand, register) in instruction.reads.iter().enumerate() {
            if candidates.contains(&register.name) && !defined.contains(&register.name) {
                first_use.entry(register.name.clone()).or_insert(sequence.saturating_mul(64).saturating_add(operand));
            }
        }
        for register in &instruction.writes { defined.insert(register.name.clone()); }
    }
    let mut observed = used.iter()
        .filter_map(|register| first_use.get(register).map(|sequence| (*sequence, register.clone())))
        .collect::<Vec<_>>();
    if convention == "windows-x64" {
        observed.sort_by(|left, right| {
            windows_x64_argument_position(&left.1).unwrap_or(usize::MAX)
                .cmp(&windows_x64_argument_position(&right.1).unwrap_or(usize::MAX))
                .then_with(|| left.0.cmp(&right.0))
                .then_with(|| left.1.cmp(&right.1))
        });
        let mut seen_positions = BTreeSet::new();
        observed.into_iter().filter_map(|(_, register)| {
            let ordinal = windows_x64_argument_position(&register)?;
            seen_positions.insert(ordinal).then_some((ordinal, register))
        }).collect()
    } else {
        let mut integer = Vec::<(usize, usize, String)>::new();
        let mut floating = Vec::<(usize, usize, String)>::new();
        for (first, register) in observed {
            if let Some((is_floating, bank_index)) = abi_argument_bank_index(convention, &register) {
                let entry = (bank_index, first, register);
                if is_floating { floating.push(entry); } else { integer.push(entry); }
            }
        }
        integer.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        floating.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        if integer.is_empty() || floating.is_empty() {
            return integer.into_iter().chain(floating).map(|(index, _, register)| (index, register)).collect();
        }
        let mut merged = Vec::<(usize, String)>::new();
        let (mut integer_index, mut floating_index) = (0usize, 0usize);
        while integer_index < integer.len() || floating_index < floating.len() {
            let take_integer = match (integer.get(integer_index), floating.get(floating_index)) {
                (Some(left), Some(right)) => left.1 <= right.1,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_integer {
                let (bank_index, _, register) = integer[integer_index].clone();
                merged.push((bank_index, register));
                integer_index += 1;
            } else {
                let (bank_index, _, register) = floating[floating_index].clone();
                merged.push((bank_index, register));
                floating_index += 1;
            }
        }
        let mut next_ordinal = 0usize;
        merged.into_iter().map(|(bank_index, register)| {
            let ordinal = next_ordinal.max(bank_index);
            next_ordinal = ordinal.saturating_add(1);
            (ordinal, register)
        }).collect()
    }
}

fn abi_argument_bank_index(convention: &str, register: &str) -> Option<(bool, usize)> {
    match convention {
        "sysv-amd64" => {
            let integer = match register {
                "rdi" => Some(0), "rsi" => Some(1), "rdx" => Some(2), "rcx" => Some(3),
                "r8" => Some(4), "r9" => Some(5), _ => None,
            };
            integer.map(|index| (false, index)).or_else(|| {
                register.strip_prefix("xmm")?.parse::<usize>().ok().filter(|index| *index < 8).map(|index| (true, index))
            })
        }
        "aarch64" => {
            let integer = register.strip_prefix('x').and_then(|value| value.parse::<usize>().ok()).filter(|index| *index < 8);
            let floating = register.strip_prefix('v').and_then(|value| value.parse::<usize>().ok()).filter(|index| *index < 8);
            integer.map(|index| (false, index)).or_else(|| floating.map(|index| (true, index)))
        }
        "aapcs-arm" => {
            let integer = register.strip_prefix('r').and_then(|value| value.parse::<usize>().ok()).filter(|index| *index < 4);
            let floating = register.strip_prefix('s').and_then(|value| value.parse::<usize>().ok()).filter(|index| *index < 16);
            integer.map(|index| (false, index)).or_else(|| floating.map(|index| (true, index)))
        }
        _ => None,
    }
}

fn windows_x64_argument_position(register: &str) -> Option<usize> {
    match register {
        "rcx" | "xmm0" => Some(0),
        "rdx" | "xmm1" => Some(1),
        "r8" | "xmm2" => Some(2),
        "r9" | "xmm3" => Some(3),
        _ => None,
    }
}

fn has_mixed_argument_classes(parameters: &[(usize, String)]) -> bool {
    let has_floating = parameters.iter().any(|(_, register)| {
        register.starts_with("xmm") || register.starts_with('v') || register.starts_with('s')
    });
    let has_integer = parameters.iter().any(|(_, register)| {
        !(register.starts_with("xmm") || register.starts_with('v') || register.starts_with('s'))
    });
    has_floating && has_integer
}

fn trace_call_argument_registers(
    convention: &str,
    candidates: &[String],
    definitions: &BTreeMap<String, String>,
    parameters: &BTreeMap<String, String>,
    definition_sequences: &BTreeMap<String, usize>,
) -> Vec<Option<String>> {
    let mut available = candidates.iter()
        .filter(|register| definitions.contains_key(*register) || parameters.contains_key(*register))
        .cloned()
        .collect::<Vec<_>>();
    if convention == "windows-x64" {
        let Some(last_position) = available.iter().filter_map(|register| windows_x64_argument_position(register)).max() else {
            return Vec::new();
        };
        let mut ordered = vec![None; last_position + 1];
        for register in available {
            let Some(position) = windows_x64_argument_position(&register) else { continue; };
            let replace = ordered[position].as_ref().is_none_or(|current: &String| {
                definition_sequences.get(&register).copied().unwrap_or(0)
                    > definition_sequences.get(current).copied().unwrap_or(0)
            });
            if replace { ordered[position] = Some(register); }
        }
        ordered
    } else {
        available.sort_by(|left, right| {
            definition_sequences.get(left).copied().unwrap_or(0)
                .cmp(&definition_sequences.get(right).copied().unwrap_or(0))
                .then_with(|| left.cmp(right))
        });
        available.into_iter().map(Some).collect()
    }
}

fn reorder_trace_call_inputs(
    binding: &mut TraceCallBinding,
    parameters: &[(usize, String, String)],
    instruction_nodes: &mut BTreeMap<Address, (String, Json)>,
    edges: &mut [Json],
) -> Result<(), String> {
    let original_registers = binding.argument_registers.clone();
    let mut known_positions = BTreeSet::<usize>::new();
    let required_len = parameters.iter().fold(original_registers.len(), |size, (ordinal, _, _)| {
        known_positions.insert(*ordinal);
        size.max(ordinal.saturating_add(1))
    });
    let mut ordered = vec![None; required_len];
    let mut assigned = BTreeSet::<String>::new();
    for (ordinal, _, callee_register) in parameters {
        if let Some(caller_register) = original_registers.iter().flatten().find(|register| *register == callee_register) {
            if ordered[*ordinal].is_none() {
                ordered[*ordinal] = Some(caller_register.clone());
                assigned.insert(caller_register.clone());
            }
        }
    }
    for register in original_registers.iter().flatten() {
        if assigned.contains(register) { continue; }
        if let Some(position) = (0..ordered.len()).find(|position| !known_positions.contains(position) && ordered[*position].is_none()) {
            ordered[position] = Some(register.clone());
            assigned.insert(register.clone());
        } else {
            ordered.push(Some(register.clone()));
            assigned.insert(register.clone());
        }
    }

    let original_values = instruction_nodes.values()
        .find(|(id, _)| id == &binding.call_node)
        .ok_or("Trace call node is missing while ordering its inputs")?
        .1.get("operation")?.get("inputs")?.array()?.to_vec();
    let mut values_by_register = BTreeMap::<String, Json>::new();
    for (register, value) in original_registers.iter().zip(original_values.iter().skip(1)) {
        if let Some(register) = register { values_by_register.insert(register.clone(), value.clone()); }
    }
    let target = original_values.first().cloned()
        .unwrap_or_else(|| varnode("other", binding.pointer_bytes as u32, None, None));
    let mut reordered_values = vec![target];
    for register in &ordered {
        reordered_values.push(register.as_ref()
            .and_then(|name| values_by_register.get(name).cloned())
            .unwrap_or_else(|| varnode("other", binding.pointer_bytes as u32, None, None)));
    }
    let node = instruction_nodes.values_mut()
        .find(|(id, _)| id == &binding.call_node)
        .ok_or("Trace call node is missing while updating its inputs")?;
    match &mut node.1 {
        Obj(fields) => match fields.get_mut("operation") {
            Some(Obj(operation)) => { operation.insert("inputs".into(), Arr(reordered_values)); }
            _ => return Err("Trace call node has no mutable operation".into()),
        },
        _ => return Err("Trace call node is not an object".into()),
    }

    for edge in edges {
        if edge.get("target").ok().and_then(|value| value.text().ok()) != Some(binding.call_node.as_str()) {
            continue;
        }
        let kind = edge.get("kind").ok().and_then(|value| value.text().ok());
        if !matches!(kind, Some("def-use" | "parameter-use")) { continue; }
        let Some(input_index) = number_field(edge, "input_index").map(|value| value as usize) else { continue; };
        if input_index == 0 { continue; }
        let Some(Some(register)) = original_registers.get(input_index - 1) else { continue; };
        if let Some(position) = ordered.iter().position(|candidate| candidate.as_ref() == Some(register)) {
            if let Obj(fields) = edge { fields.insert("input_index".into(), number(position + 1)); }
        }
    }
    binding.argument_registers = ordered;
    Ok(())
}

fn abi_integer_return(convention: &str) -> Option<&'static str> {
    match convention { "aarch64"=>Some("x0"),"aapcs-arm"=>Some("r0"),value if value.contains("64")=>Some("rax"),_=>Some("eax") }
}

fn abi_floating_return(convention: &str) -> Option<&'static str> {
    match convention { "aarch64"=>Some("v0"),"windows-x64"|"sysv-amd64"=>Some("xmm0"),"aapcs-arm"=>Some("s0"),_=>None }
}

fn abi_value_type(function: &FunctionAnalysis, register: &str) -> (&'static str, usize) {
    let mut width=function.instructions.iter().flat_map(|instruction|instruction.reads.iter().chain(&instruction.writes))
        .filter(|item|item.name==register).map(|item|item.size).max().unwrap_or(64);
    if register.starts_with("xmm") {
        let scalar=function.instructions.iter().filter(|instruction|instruction.reads.iter().chain(&instruction.writes).any(|item|item.name==register))
            .map(|instruction|instruction.mnemonic.as_str()).any(|name|name.ends_with("ss")||name.contains("ss "));
        let double=function.instructions.iter().filter(|instruction|instruction.reads.iter().chain(&instruction.writes).any(|item|item.name==register))
            .map(|instruction|instruction.mnemonic.as_str()).any(|name|name.ends_with("sd")||name.contains("sd "));
        if scalar {width=32;} else if double {width=64;}
    }
    let (name,bits)=if width<=32 {("float",32)} else if width<=64 {("double",64)} else {("vector",width)};
    (name,(bits/8) as usize)
}

fn is_32bit_arch(architecture: &str) -> bool {
    let value = architecture.to_ascii_lowercase();
    if value.contains("x86_64") || value.contains("x86-64") || value.contains("amd64") || value.contains("aarch64") || value.contains("arm64") || value.contains("64") {
        return false;
    }
    value == "x86" || value.starts_with("i386") || value.starts_with("i486") || value.starts_with("i586") || value.starts_with("i686") || value == "arm" || value.starts_with("armv") || value.contains("32")
}

fn registers_in(text: &str, a64: bool) -> Vec<RegisterOperand> {
    let lowered = text.to_ascii_lowercase();
    let mut values = Vec::<(String, String, u32)>::new();
    if a64 {
        values.extend([("sp".into(),"sp".into(),64),("wsp".into(),"sp".into(),32),("xzr".into(),"xzr".into(),64),("wzr".into(),"xzr".into(),32)]);
        for index in 0..=30 {
            values.push((format!("x{index}"),format!("x{index}"),64));
            values.push((format!("w{index}"),format!("x{index}"),32));
        }
        for index in 0..=31 {
            for (prefix,width) in [("v",128),("q",128),("d",64),("s",32),("h",16),("b",8)] {
                values.push((format!("{prefix}{index}"),format!("v{index}"),width));
            }
        }
    } else {
        let families = [
            ("rax",["rax","eax","ax","al","ah"]),("rbx",["rbx","ebx","bx","bl","bh"]),
            ("rcx",["rcx","ecx","cx","cl","ch"]),("rdx",["rdx","edx","dx","dl","dh"]),
            ("rsi",["rsi","esi","si","sil",""]),("rdi",["rdi","edi","di","dil",""]),
            ("rbp",["rbp","ebp","bp","bpl",""]),("rsp",["rsp","esp","sp","spl",""]),
            ("rip",["rip","eip","ip","",""]),
        ];
        for (canonical,aliases) in families {
            for (index,alias) in aliases.into_iter().enumerate() {
                if !alias.is_empty() { values.push((alias.into(),canonical.into(),[64,32,16,8,8][index])); }
            }
        }
        for index in 8..=15 {
            values.push((format!("r{index}"),format!("r{index}"),64));
            values.push((format!("r{index}d"),format!("r{index}"),32));
            values.push((format!("r{index}w"),format!("r{index}"),16));
            values.push((format!("r{index}b"),format!("r{index}"),8));
        }
        for index in 0..=31 {
            for (prefix,width) in [("xmm",128),("ymm",256),("zmm",512)] {
                values.push((format!("{prefix}{index}"),format!("xmm{index}"),width));
            }
        }
        for index in 0..=7 { values.push((format!("mm{index}"),format!("mm{index}"),64)); }
        for index in 0..=7 { values.push((format!("k{index}"),format!("k{index}"),64)); }
    }
    let mut found = BTreeMap::<String,u32>::new();
    for (alias,canonical,width) in values {
        if contains_token(&lowered,&alias) { found.entry(canonical).and_modify(|previous|*previous=(*previous).max(width)).or_insert(width); }
    }
    found.into_iter().map(|(name,size)|RegisterOperand{name,size}).collect()
}

fn contains_token(text: &str, token: &str) -> bool {
    text.match_indices(token).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + token.len()..].chars().next();
        !before.is_some_and(|value| value.is_ascii_alphanumeric() || value == '_')
            && !after.is_some_and(|value| value.is_ascii_alphanumeric() || value == '_')
    })
}

fn writes_first(mnemonic: &str) -> bool {
    !matches!(mnemonic, "cmp" | "test" | "push" | "call" | "jmp" | "ret" | "retn" | "retf" | "jcc" | "nop" | "int" | "syscall" | "sysenter" | "leave")
}

fn a64_writes_operand(mnemonic: &str, index: usize) -> bool {
    if matches!(mnemonic, "b" | "br" | "blr" | "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" | "drps" | "bl")
        || mnemonic.starts_with("b.")
        || matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz" | "cmp" | "cmn" | "tst")
        || matches!(mnemonic, "svc" | "hvc" | "smc" | "brk" | "hlt")
    {
        return false;
    }
    if mnemonic.starts_with("st") {
        return index == 0 && matches!(mnemonic,"stxr"|"stlxr"|"stxp"|"stlxp"|"stxrb"|"stlxrb"|"stxrh"|"stlxrh");
    }
    if matches!(mnemonic,"ldp"|"ldnp"|"ldpsw"|"ldxp"|"ldaxp") { return index <= 1; }
    if matches!(mnemonic,"ldadd"|"ldadda"|"ldaddl"|"ldaddal"|"ldclr"|"ldclra"|"ldclrl"|"ldclral"|"ldeor"|"ldeora"|"ldeorl"|"ldeoral"|"ldset"|"ldseta"|"ldsetl"|"ldsetal"|"ldsmax"|"ldsmaxa"|"ldsmaxl"|"ldsmaxal"|"ldsmin"|"ldsmina"|"ldsminl"|"ldsminal"|"ldumax"|"ldumaxa"|"ldumaxl"|"ldumaxal"|"ldumin"|"ldumina"|"lduminl"|"lduminal"|"swp"|"swpa"|"swpl"|"swpal") { return index == 1; }
    index == 0
}

fn a64_reads_destination(mnemonic: &str) -> bool {
    matches!(mnemonic, "movk" | "bfi" | "bfxil" | "bfm" | "cas" | "casa" | "casl" | "casal" | "casp" | "caspa" | "caspl" | "caspal")
}

fn reads_destination(mnemonic: &str) -> bool {
    !matches!(mnemonic, "mov" | "movabs" | "movzx" | "movsx" | "movsxd" | "lea" | "pop" | "seta" | "setae" | "setb" | "setbe" | "sete" | "setne" | "setg" | "setge" | "setl" | "setle" | "seto" | "setno" | "setc" | "setnc" | "setp" | "setnp")
}

fn lift_opcode(mnemonic: &str) -> String {
    match mnemonic {
        "mov" | "movabs" | "movzx" | "movsx" | "movsxd" | "lea" => "COPY".into(),
        "add" | "adds" => "INT_ADD".into(), "sub" | "subs" => "INT_SUB".into(),
        "and" | "ands" => "INT_AND".into(), "or" | "orr" => "INT_OR".into(),
        "xor" | "eor" => "INT_XOR".into(), "mul" | "imul" | "madd" => "INT_MULT".into(),
        "cmp" | "test" | "tst" => "INT_COMPARE".into(), "call" | "bl" | "blr" => "CALL".into(),
        "jmp" | "b" | "br" | "b.eq" | "b.ne" => "BRANCH".into(), "ret" | "retn" | "retf" => "RETURN".into(),
        value => value.to_ascii_uppercase(),
    }
}

fn varnode(kind: &str, size: u32, location: Option<String>, constant_hex: Option<String>) -> Json {
    object(vec![("kind", Str(kind.into())), ("size_bytes", number(size as usize)), ("location", location.map(Str).unwrap_or(Null)), ("constant_hex", constant_hex.map(Str).unwrap_or(Null))])
}

fn optional_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> { value.get(key).ok().and_then(|item| item.text().ok()) }
fn required_text<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> { value.get(key)?.text() }
fn number_field(value: &Json, key: &str) -> Option<u64> { value.get(key).ok().and_then(|item| match item { Num(raw) => raw.parse().ok(), _ => None }) }
fn parse_numeric(value: &str) -> Option<u64> { value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).map(|text| u64::from_str_radix(text,16).ok()).flatten().or_else(|| value.parse().ok()) }
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 { return Err("Image loader returned an odd-length hex string".into()); }
    let mut out = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) { out.push(u8::from_str_radix(&text[index..index+2],16).map_err(|_| "Image loader returned invalid hex bytes")?); }
    Ok(out)
}
fn unique_strings(mut values: Vec<String>) -> Vec<String> { values.sort(); values.dedup(); values }
fn object(fields: Vec<(&str, Json)>) -> Json { Obj(fields.into_iter().map(|(key,value)|(key.to_owned(),value)).collect()) }
fn number(value: usize) -> Json { Num(value.to_string()) }
fn strings(values: Vec<String>) -> Json { Arr(values.into_iter().map(Str).collect()) }
