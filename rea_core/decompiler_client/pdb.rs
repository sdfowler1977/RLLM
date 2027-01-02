use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAX_DEBUG_FILE_BYTES: u64 = 268_435_456;
const MSF7_SIGNATURE: [u8; 32] = [
    0x4d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66,
    0x74, 0x20, 0x43, 0x2f, 0x43, 0x2b, 0x2b, 0x20,
    0x4d, 0x53, 0x46, 0x20, 0x37, 0x2e, 0x30, 0x30,
    0x0d, 0x0a, 0x1a, 0x44, 0x53, 0x00, 0x00, 0x00,
];

#[derive(Clone, Debug)]
pub struct PdbLayout {
    pub file_name: String,
    pub guid: String,
    pub age: u32,
    pub functions: BTreeMap<u64, PdbFunction>,
    pub source_files: BTreeSet<String>,
    pub source_lines: Vec<PdbSourceLine>,
}

#[derive(Clone, Debug)]
pub struct PdbFunction {
    pub address: u64,
    pub size: u32,
    pub name: String,
    pub source_file: Option<String>,
    pub line: Option<u32>,
    pub signature: Option<PdbSignature>,
}

#[derive(Clone, Debug)]
pub struct PdbSignature {
    pub return_type: String,
    pub parameter_types: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbSourceLine {
    pub address: u64,
    pub file: String,
    pub line: u32,
}

impl PdbLayout {
    pub fn function_at(&self, address: u64) -> Option<&PdbFunction> {
        self.functions.get(&address)
    }

    pub fn function_containing(&self, address: u64) -> Option<&PdbFunction> {
        self.functions.values().find(|function| {
            address >= function.address
                && address < function.address.saturating_add(u64::from(function.size))
        })
    }

    pub fn source_line_at(&self, address: u64) -> Option<&PdbSourceLine> {
        let index = self.source_lines.partition_point(|line| line.address <= address);
        index.checked_sub(1).and_then(|index| self.source_lines.get(index))
    }
}

#[derive(Clone)]
struct PeSection {
    rva: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

struct CodeViewReference {
    path: String,
    guid: [u8; 16],
    age: u32,
    image_base: u64,
    sections: Vec<PeSection>,
}

struct ModuleInfo {
    stream: u16,
    symbol_bytes: u32,
    c11_bytes: u32,
    c13_bytes: u32,
}

pub fn load_for_image(image_path: &Path, image: &[u8]) -> Result<Option<PdbLayout>, String> {
    let Some(reference) = codeview_reference(image)? else { return Ok(None); };
    let sidecar_name = Path::new(&reference.path)
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or("The CodeView record did not contain a usable PDB file name")?;
    let parent = image_path.parent().unwrap_or_else(|| Path::new("."));
    let sidecar = parent.join(sidecar_name);
    let metadata = fs::metadata(&sidecar)
        .map_err(|error| format!("Unable to inspect adjacent PDB sidecar {}: {error}", sidecar.display()))?;
    if !metadata.is_file() { return Err("The adjacent debug sidecar is not a regular file".into()); }
    if metadata.len() > MAX_DEBUG_FILE_BYTES { return Err("The adjacent debug sidecar exceeds the supported input size".into()); }
    let bytes = fs::read(&sidecar)
        .map_err(|error| format!("Unable to read adjacent PDB sidecar {}: {error}", sidecar.display()))?;
    let streams = read_msf_streams(&bytes)?;
    let info = stream(&streams, 1).ok_or("The debug sidecar omitted its information stream")?;
    if info.len() < 28 { return Err("The debug information stream is truncated".into()); }
    let age = u32_at(info, 8)?;
    let guid: [u8; 16] = info.get(12..28).ok_or("The debug identifier is truncated")?
        .try_into().map_err(|_| "The debug identifier has an invalid size")?;
    if age != reference.age || guid != reference.guid {
        return Err("The adjacent debug sidecar identifier does not match the executable".into());
    }
    let dbi = stream(&streams, 3).ok_or("The debug sidecar omitted its database information stream")?;
    let modules = read_modules(dbi)?;
    let type_records = stream(&streams, 2)
        .and_then(|stream| read_codeview_types(stream).ok())
        .unwrap_or_default();
    let mut functions = BTreeMap::<u64, PdbFunction>::new();
    let mut source_files = BTreeSet::<String>::new();
    let mut source_lines = Vec::<PdbSourceLine>::new();
    for module in modules {
        let Some(module_stream) = stream(&streams, usize::from(module.stream)) else { continue; };
        let symbol_end = usize::try_from(module.symbol_bytes).map_err(|_| "A module symbol range is too large")?;
        if symbol_end > module_stream.len() { continue; }
        let mut module_functions = read_module_functions(module_stream, symbol_end, &reference, &type_records)?;
        let line_entries = read_module_lines(module_stream, &module, &reference)?;
        for line in &line_entries { source_files.insert(line.file.clone()); }
        source_lines.extend(line_entries.iter().cloned());
        for function in &mut module_functions {
            let end = function.address.saturating_add(u64::from(function.size));
            if let Some(line) = line_entries.iter()
                .filter(|entry| entry.address >= function.address && entry.address < end)
                .min_by_key(|entry| entry.address)
            {
                function.source_file = Some(line.file.clone());
                function.line = Some(line.line);
            }
            match functions.get(&function.address) {
                Some(existing) if existing.size >= function.size && !existing.name.is_empty() => {}
                _ => { functions.insert(function.address, function.clone()); }
            }
        }
    }
    if functions.is_empty() { return Err("The matching debug sidecar contained no procedure records".into()); }
    source_lines.sort_by(|left, right| left.address.cmp(&right.address).then_with(|| left.file.cmp(&right.file)).then_with(|| left.line.cmp(&right.line)));
    source_lines.dedup();
    let guid_text = format_guid(&guid);
    Ok(Some(PdbLayout {
        file_name: sidecar.file_name().and_then(|value| value.to_str()).unwrap_or("debug.pdb").to_owned(),
        guid: guid_text,
        age,
        functions,
        source_files,
        source_lines,
    }))
}

fn codeview_reference(bytes: &[u8]) -> Result<Option<CodeViewReference>, String> {
    if !bytes.starts_with(b"MZ") { return Ok(None); }
    let pe_offset = usize::try_from(u32_at(bytes, 0x3c)?).map_err(|_| "PE header offset is too large")?;
    if slice(bytes, pe_offset, 4) != Some(b"PE\0\0") { return Err("The PE signature is missing".into()); }
    let coff = pe_offset.checked_add(4).ok_or("PE header offset overflow")?;
    let section_count = usize::from(u16_at(bytes, coff + 2)?);
    let optional_size = usize::from(u16_at(bytes, coff + 16)?);
    let optional = coff.checked_add(20).ok_or("PE optional header offset overflow")?;
    let optional_header = slice(bytes, optional, optional_size).ok_or("PE optional header is truncated")?;
    let magic = u16_at(optional_header, 0)?;
    let (image_base, directory_count_offset, directory_offset) = match magic {
        0x20b => (u64_at(optional_header, 24)?, 108usize, 112usize),
        0x10b => (u64::from(u32_at(optional_header, 28)?), 92usize, 96usize),
        _ => return Err("The PE optional header kind is unsupported".into()),
    };
    let directory_count = usize::try_from(u32_at(optional_header, directory_count_offset)?)
        .map_err(|_| "PE data-directory count is too large")?;
    if directory_count <= 6 { return Ok(None); }
    let debug_entry = directory_offset.checked_add(6usize.checked_mul(8).ok_or("PE data-directory offset overflow")?)
        .ok_or("PE data-directory offset overflow")?;
    let debug_rva = u32_at(optional_header, debug_entry)?;
    let debug_size = u32_at(optional_header, debug_entry + 4)?;
    if debug_rva == 0 || debug_size < 28 { return Ok(None); }
    let section_table = optional.checked_add(optional_size).ok_or("PE section table offset overflow")?;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = section_table.checked_add(index.checked_mul(40).ok_or("PE section offset overflow")?)
            .ok_or("PE section offset overflow")?;
        sections.push(PeSection {
            virtual_size: u32_at(bytes, at + 8)?,
            rva: u32_at(bytes, at + 12)?,
            raw_size: u32_at(bytes, at + 16)?,
            raw_offset: u32_at(bytes, at + 20)?,
        });
    }
    let debug_offset = rva_to_file(&sections, debug_rva, 28).ok_or("The PE debug directory points outside file data")?;
    let rows = usize::try_from(debug_size / 28).map_err(|_| "PE debug directory is too large")?;
    for index in 0..rows {
        let at = debug_offset.checked_add(index.checked_mul(28).ok_or("PE debug row offset overflow")?)
            .ok_or("PE debug row offset overflow")?;
        if u32_at(bytes, at + 12)? != 2 { continue; }
        let data_size = usize::try_from(u32_at(bytes, at + 16)?).map_err(|_| "CodeView record is too large")?;
        let data_offset = usize::try_from(u32_at(bytes, at + 24)?).map_err(|_| "CodeView file offset is too large")?;
        let Some(record) = slice(bytes, data_offset, data_size) else { continue; };
        if record.get(..4) != Some(b"RSDS") || record.len() < 25 { continue; }
        let guid = record.get(4..20).ok_or("CodeView identifier is truncated")?
            .try_into().map_err(|_| "CodeView identifier has an invalid size")?;
        let age = u32_at(record, 20)?;
        let path_bytes = record.get(24..).unwrap_or_default();
        let path_end = path_bytes.iter().position(|byte| *byte == 0).unwrap_or(path_bytes.len());
        if path_end == 0 { continue; }
        let path = String::from_utf8_lossy(&path_bytes[..path_end]).into_owned();
        return Ok(Some(CodeViewReference { path, guid, age, image_base, sections }));
    }
    Ok(None)
}

fn rva_to_file(sections: &[PeSection], rva: u32, length: usize) -> Option<usize> {
    let section = sections.iter().find(|section| {
        rva.checked_sub(section.rva).is_some_and(|delta| {
            u64::from(delta).saturating_add(length as u64) <= u64::from(section.raw_size)
        })
    })?;
    usize::try_from(u64::from(section.raw_offset).checked_add(u64::from(rva - section.rva))?).ok()
}

fn read_msf_streams(bytes: &[u8]) -> Result<Vec<Option<Vec<u8>>>, String> {
    if bytes.get(..32) != Some(MSF7_SIGNATURE.as_slice()) { return Err("The adjacent file is not an MSF 7 stream container".into()); }
    let block_size = usize::try_from(u32_at(bytes, 32)?).map_err(|_| "MSF block size is too large")?;
    let block_count = usize::try_from(u32_at(bytes, 40)?).map_err(|_| "MSF block count is too large")?;
    let directory_size = usize::try_from(u32_at(bytes, 44)?).map_err(|_| "MSF directory is too large")?;
    let block_map = usize::try_from(u32_at(bytes, 52)?).map_err(|_| "MSF block-map index is too large")?;
    if !matches!(block_size, 512 | 1024 | 2048 | 4096) || block_count == 0 {
        return Err("The MSF superblock has an unsupported block geometry".into());
    }
    let file_size = block_size.checked_mul(block_count).ok_or("MSF file size overflow")?;
    if file_size > bytes.len() || file_size as u64 > MAX_DEBUG_FILE_BYTES { return Err("The MSF block table exceeds the available file".into()); }
    let directory_blocks = directory_size.div_ceil(block_size);
    if directory_blocks > block_size / 4 { return Err("The MSF block map exceeds its supported size".into()); }
    let block_map_offset = block_map.checked_mul(block_size).ok_or("MSF block-map offset overflow")?;
    let block_map_bytes = slice(bytes, block_map_offset, directory_blocks.checked_mul(4).ok_or("MSF directory map overflow")?)
        .ok_or("MSF directory block map is truncated")?;
    let mut directory = Vec::with_capacity(directory_size);
    for index in 0..directory_blocks {
        let block = usize::try_from(u32_at(block_map_bytes, index * 4)?).map_err(|_| "MSF directory block index is too large")?;
        if block >= block_count { return Err("MSF directory block index exceeds the file".into()); }
        let start = block.checked_mul(block_size).ok_or("MSF directory block offset overflow")?;
        let amount = directory_size.saturating_sub(directory.len()).min(block_size);
        directory.extend_from_slice(slice(bytes, start, amount).ok_or("MSF directory block is truncated")?);
    }
    if directory.len() < 4 { return Err("MSF stream directory is truncated".into()); }
    let stream_count = usize::try_from(u32_at(&directory, 0)?).map_err(|_| "MSF stream count is too large")?;
    if stream_count > 65_536 { return Err("MSF stream count exceeds the supported bound".into()); }
    let sizes_end = 4usize.checked_add(stream_count.checked_mul(4).ok_or("MSF stream-size table overflow")?)
        .ok_or("MSF stream-size table overflow")?;
    if sizes_end > directory.len() { return Err("MSF stream-size table is truncated".into()); }
    let mut sizes = Vec::with_capacity(stream_count);
    for index in 0..stream_count { sizes.push(u32_at(&directory, 4 + index * 4)?); }
    let mut cursor = sizes_end;
    let mut streams = Vec::with_capacity(stream_count);
    for size in sizes {
        if size == u32::MAX { streams.push(None); continue; }
        let size = usize::try_from(size).map_err(|_| "MSF stream is too large")?;
        if size as u64 > MAX_DEBUG_FILE_BYTES { return Err("An MSF stream exceeds the supported size".into()); }
        let block_count = size.div_ceil(block_size);
        let block_bytes = block_count.checked_mul(4).ok_or("MSF stream block list overflow")?;
        if cursor.checked_add(block_bytes).is_none_or(|end| end > directory.len()) {
            return Err("MSF stream block list is truncated".into());
        }
        let mut stream = Vec::with_capacity(size);
        for _ in 0..block_count {
            let block = usize::try_from(u32_at(&directory, cursor)?).map_err(|_| "MSF stream block index is too large")?;
            cursor += 4;
            if block >= file_size / block_size { return Err("MSF stream block index exceeds the file".into()); }
            let start = block.checked_mul(block_size).ok_or("MSF stream block offset overflow")?;
            let amount = size.saturating_sub(stream.len()).min(block_size);
            stream.extend_from_slice(slice(bytes, start, amount).ok_or("MSF stream block is truncated")?);
        }
        streams.push(Some(stream));
    }
    Ok(streams)
}

fn read_modules(dbi: &[u8]) -> Result<Vec<ModuleInfo>, String> {
    if dbi.len() < 64 { return Err("The debug database information stream is truncated".into()); }
    let module_bytes = usize::try_from(u32_at(dbi, 24)?).map_err(|_| "The module-info substream is too large")?;
    let mut cursor = 64usize;
    let end = cursor.checked_add(module_bytes).ok_or("The module-info range overflowed")?;
    if end > dbi.len() { return Err("The module-info substream exceeds its stream".into()); }
    let mut modules = Vec::new();
    while cursor < end {
        if cursor.checked_add(64).is_none_or(|value| value > end) { return Err("A module-info record is truncated".into()); }
        let stream = u16_at(dbi, cursor + 34)?;
        let symbol_bytes = u32_at(dbi, cursor + 36)?;
        let c11_bytes = u32_at(dbi, cursor + 40)?;
        let c13_bytes = u32_at(dbi, cursor + 44)?;
        if stream != u16::MAX { modules.push(ModuleInfo { stream, symbol_bytes, c11_bytes, c13_bytes }); }
        let strings = cursor + 64;
        let module_name_end = nul_end(dbi, strings, end).ok_or("A module-info name is unterminated")?;
        let object_name = module_name_end.checked_add(1).ok_or("Module-info string offset overflow")?;
        let object_end = nul_end(dbi, object_name, end).ok_or("A module-info object name is unterminated")?;
        cursor = object_end.checked_add(1).ok_or("Module-info record offset overflow")?;
        cursor = cursor.checked_add(3).ok_or("Module-info alignment overflow")? & !3;
    }
    Ok(modules)
}

#[derive(Clone)]
struct CodeViewTypeRecord {
    leaf: u16,
    payload: Vec<u8>,
}

fn read_codeview_types(stream: &[u8]) -> Result<BTreeMap<u32, CodeViewTypeRecord>, String> {
    if stream.len() < 20 { return Err("The CodeView type stream header is truncated".into()); }
    let header_size = usize::try_from(u32_at(stream, 4)?).map_err(|_| "The CodeView type header is too large")?;
    let type_begin = u32_at(stream, 8)?;
    let type_end = u32_at(stream, 12)?;
    let records_size = usize::try_from(u32_at(stream, 16)?).map_err(|_| "The CodeView type records are too large")?;
    if header_size < 20 || header_size > stream.len() || type_end < type_begin {
        return Err("The CodeView type stream has an invalid range".into());
    }
    let type_count = type_end.saturating_sub(type_begin);
    if type_count > 2_000_000 { return Err("The CodeView type count exceeds the supported bound".into()); }
    let records = slice(stream, header_size, records_size).ok_or("The CodeView type records exceed their stream")?;
    let mut output = BTreeMap::new();
    let mut cursor = 0usize;
    let mut index = type_begin;
    while cursor < records.len() {
        if cursor.checked_add(4).is_none_or(|end| end > records.len()) {
            return Err("A CodeView type record header is truncated".into());
        }
        let length = usize::from(u16_at(records, cursor)?);
        if length < 2 { return Err("A CodeView type record has an invalid length".into()); }
        let end = cursor.checked_add(2).and_then(|start| start.checked_add(length))
            .ok_or("A CodeView type record range overflowed")?;
        if end > records.len() { return Err("A CodeView type record exceeds its stream".into()); }
        let leaf = u16_at(records, cursor + 2)?;
        output.insert(index, CodeViewTypeRecord {
            leaf,
            payload: records[cursor + 4..end].to_vec(),
        });
        index = index.checked_add(1).ok_or("CodeView type index overflowed")?;
        cursor = end;
    }
    if index != type_end { return Err("The CodeView type count does not match its record stream".into()); }
    Ok(output)
}

fn read_codeview_signature(index: u32, types: &BTreeMap<u32, CodeViewTypeRecord>) -> Option<PdbSignature> {
    let record = types.get(&index)?;
    let (return_index, parameter_count, argument_list) = match record.leaf {
        0x1008 if record.payload.len() >= 12 => (
            u32::from_le_bytes(record.payload.get(0..4)?.try_into().ok()?),
            usize::from(u16::from_le_bytes(record.payload.get(6..8)?.try_into().ok()?)),
            u32::from_le_bytes(record.payload.get(8..12)?.try_into().ok()?),
        ),
        0x1009 if record.payload.len() >= 20 => (
            u32::from_le_bytes(record.payload.get(0..4)?.try_into().ok()?),
            usize::from(u16::from_le_bytes(record.payload.get(14..16)?.try_into().ok()?)),
            u32::from_le_bytes(record.payload.get(16..20)?.try_into().ok()?),
        ),
        _ => return None,
    };
    if parameter_count > 256 { return None; }
    let return_type = codeview_type_name(return_index, types, 0, &mut BTreeSet::new())
        .unwrap_or_else(|| "unknown".into());
    let mut parameter_types = Vec::with_capacity(parameter_count);
    if parameter_count > 0 {
        let list = types.get(&argument_list)?;
        if list.leaf != 0x1201 || list.payload.len() < 4 { return None; }
        let count = usize::try_from(u32::from_le_bytes(list.payload.get(0..4)?.try_into().ok()?)).ok()?;
        if count < parameter_count || count > 4096 { return None; }
        for parameter in 0..parameter_count {
            let at = 4usize.checked_add(parameter.checked_mul(4)?)?;
            let type_index = u32::from_le_bytes(list.payload.get(at..at + 4)?.try_into().ok()?);
            parameter_types.push(codeview_type_name(type_index, types, 0, &mut BTreeSet::new())
                .unwrap_or_else(|| "unknown".into()));
        }
    }
    Some(PdbSignature { return_type, parameter_types })
}

fn codeview_type_name(
    index: u32,
    types: &BTreeMap<u32, CodeViewTypeRecord>,
    depth: usize,
    visited: &mut BTreeSet<u32>,
) -> Option<String> {
    if depth > 20 { return None; }
    if index < 0x1000 {
        let mode = index & 0x700;
        let base = index & !0x700;
        let name = match base {
            0x0000 => return None,
            0x0003 => "void",
            0x0008 => "HRESULT",
            0x0010 => "char",
            0x0011 => "short",
            0x0012 => "long",
            0x0013 => "long long",
            0x0020 => "unsigned char",
            0x0021 => "unsigned short",
            0x0022 => "unsigned long",
            0x0023 => "unsigned long long",
            0x0030 => "bool",
            0x0040 => "float",
            0x0041 => "double",
            0x0042 => "long double",
            0x0068 => "int8_t",
            0x0069 => "uint8_t",
            0x0072 => "int16_t",
            0x0073 => "uint16_t",
            0x0074 => "int32_t",
            0x0075 => "uint32_t",
            0x0076 => "int64_t",
            0x0077 => "uint64_t",
            0x0078 => "int128_t",
            0x0079 => "uint128_t",
            0x007a => "char16_t",
            0x007b => "char32_t",
            _ => return None,
        };
        return Some(if mode == 0 { name.to_owned() } else { format!("{name} *") });
    }
    if !visited.insert(index) { return None; }
    let record = types.get(&index)?;
    let payload = record.payload.as_slice();
    match record.leaf {
        0x1001 if payload.len() >= 6 => {
            let modified = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
            let flags = u16::from_le_bytes(payload.get(4..6)?.try_into().ok()?);
            let mut name = codeview_type_name(modified, types, depth + 1, visited)?;
            if flags & 1 != 0 && !name.starts_with("const ") { name.insert_str(0, "const "); }
            if flags & 2 != 0 && !name.starts_with("volatile ") { name.insert_str(0, "volatile "); }
            Some(name)
        }
        0x1002 if payload.len() >= 4 => {
            let referent = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
            Some(format!("{} *", codeview_type_name(referent, types, depth + 1, visited)?))
        }
        0x1205 if payload.len() >= 4 => {
            let underlying = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
            codeview_type_name(underlying, types, depth + 1, visited)
        }
        0x1503 if payload.len() >= 8 => {
            let element = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
            Some(format!("{}[]", codeview_type_name(element, types, depth + 1, visited)?))
        }
        0x1504 | 0x1505 | 0x1506 => {
            let name_offset = match record.leaf {
                0x1504 | 0x1505 if payload.len() >= 18 => 18usize.checked_add(codeview_numeric_size(payload, 16)?)?,
                0x1506 if payload.len() >= 10 => 10usize.checked_add(codeview_numeric_size(payload, 8)?)?,
                _ => return None,
            };
            let name = nul_string(payload, name_offset)?;
            (!name.is_empty()).then_some(name)
        }
        0x1507 if payload.len() >= 13 => {
            let name = nul_string(payload, 12)?;
            (!name.is_empty()).then_some(name)
        }
        0x1010 if payload.len() >= 5 => {
            let name = nul_string(payload, 4)?;
            (!name.is_empty()).then_some(name)
        }
        _ => None,
    }
}

fn codeview_numeric_size(bytes: &[u8], offset: usize) -> Option<usize> {
    let leaf = u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?);
    Some(if leaf < 0x8000 { 2 } else {
        match leaf {
            0x8000 => 3,
            0x8001 | 0x8002 | 0x8008 => 4,
            0x8003 | 0x8004 | 0x8005 | 0x8006 | 0x8007 | 0x8009 | 0x800a => 6,
            0x800b | 0x800c | 0x800d | 0x800e | 0x800f => 10,
            _ => return None,
        }
    })
}

fn read_module_functions(
    stream: &[u8],
    symbol_end: usize,
    pe: &CodeViewReference,
    types: &BTreeMap<u32, CodeViewTypeRecord>,
) -> Result<Vec<PdbFunction>, String> {
    if symbol_end < 4 || symbol_end > stream.len() { return Ok(Vec::new()); }
    let mut cursor = 4usize;
    let mut output = Vec::new();
    while cursor + 4 <= symbol_end {
        let length = usize::from(u16_at(stream, cursor)?);
        if length < 2 { break; }
        let total = length.checked_add(2).ok_or("CodeView symbol record length overflow")?;
        let end = cursor.checked_add(total).ok_or("CodeView symbol record offset overflow")?;
        if end > symbol_end { break; }
        let kind = u16_at(stream, cursor + 2)?;
        if matches!(kind, 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156) && length >= 37 {
            let size = u32_at(stream, cursor + 16)?;
            let type_index = u32_at(stream, cursor + 28)?;
            let offset = u32_at(stream, cursor + 32)?;
            let segment = usize::from(u16_at(stream, cursor + 36)?);
            let name_start = cursor + 39;
            let name_end = nul_end(stream, name_start, end).unwrap_or(end);
            let name = String::from_utf8_lossy(&stream[name_start..name_end]).trim().to_owned();
            if !name.is_empty() && size > 0 {
                if let Some(section) = segment.checked_sub(1).and_then(|index| pe.sections.get(index)) {
                    if offset < section.virtual_size.max(section.raw_size) {
                        let address = pe.image_base.saturating_add(u64::from(section.rva)).saturating_add(u64::from(offset));
                        output.push(PdbFunction {
                            address,
                            size,
                            name,
                            source_file: None,
                            line: None,
                            signature: read_codeview_signature(type_index, types),
                        });
                    }
                }
            }
        }
        cursor = end;
    }
    Ok(output)
}

fn read_module_lines(stream: &[u8], module: &ModuleInfo, pe: &CodeViewReference) -> Result<Vec<PdbSourceLine>, String> {
    if module.c13_bytes == 0 { return Ok(Vec::new()); }
    let symbol_end = usize::try_from(module.symbol_bytes).map_err(|_| "Module symbol range is too large")?;
    let c11_bytes = usize::try_from(module.c11_bytes).map_err(|_| "Module C11 range is too large")?;
    let c13_bytes = usize::try_from(module.c13_bytes).map_err(|_| "Module C13 range is too large")?;
    let start = symbol_end.checked_add(c11_bytes).ok_or("Module C13 start overflow")?;
    let data = slice(stream, start, c13_bytes).ok_or("Module C13 line data is truncated")?;
    let mut subsections = Vec::<(u32, &[u8])>::new();
    let mut cursor = 0usize;
    while cursor + 8 <= data.len() {
        let kind = u32_at(data, cursor)?;
        let length = usize::try_from(u32_at(data, cursor + 4)?).map_err(|_| "A C13 subsection is too large")?;
        let begin = cursor + 8;
        let end = begin.checked_add(length).ok_or("C13 subsection range overflow")?;
        if end > data.len() { return Err("A C13 subsection exceeds its module stream".into()); }
        subsections.push((kind, &data[begin..end]));
        cursor = end.checked_add(3).ok_or("C13 subsection alignment overflow")? & !3;
    }
    let strings = subsections.iter().find(|(kind, _)| *kind == 0xf3).map(|(_, data)| *data);
    let checksums = subsections.iter().find(|(kind, _)| *kind == 0xf4).map(|(_, data)| *data);
    let Some(strings) = strings else { return Ok(Vec::new()); };
    let Some(checksums) = checksums else { return Ok(Vec::new()); };
    let files = read_checksum_files(checksums, strings)?;
    let mut lines = Vec::new();
    for (kind, subsection) in subsections {
        if kind != 0xf2 { continue; }
        if subsection.len() < 12 { continue; }
        let contribution_offset = u32_at(subsection, 0)?;
        let contribution_segment = usize::from(u16_at(subsection, 4)?);
        let flags = u16_at(subsection, 6)?;
        let mut block_cursor = 12usize;
        while block_cursor + 12 <= subsection.len() {
            let name_index = usize::try_from(u32_at(subsection, block_cursor)?).map_err(|_| "C13 file index is too large")?;
            let line_count = usize::try_from(u32_at(subsection, block_cursor + 4)?).map_err(|_| "C13 line count is too large")?;
            let block_size = usize::try_from(u32_at(subsection, block_cursor + 8)?).map_err(|_| "C13 line block is too large")?;
            if block_size < 12 { break; }
            let block_end = block_cursor.checked_add(block_size).ok_or("C13 line block range overflow")?;
            if block_end > subsection.len() { break; }
            let Some(file) = files.get(&name_index) else { block_cursor = block_end; continue; };
            let line_record_size = if flags & 1 != 0 { 12usize } else { 8usize };
            let records_start = block_cursor + 12;
            if records_start.checked_add(line_count.saturating_mul(line_record_size)).is_none_or(|end| end > block_end) {
                block_cursor = block_end;
                continue;
            }
            for index in 0..line_count {
                let at = records_start + index * line_record_size;
                let offset = u64::from(u32_at(subsection, at)?);
                let line_flags = u32_at(subsection, at + 4)?;
                let line = line_flags & 0x00ff_ffff;
                let Some(section) = contribution_segment.checked_sub(1).and_then(|number| pe.sections.get(number)) else { continue; };
                if contribution_offset.saturating_add(offset as u32) >= section.virtual_size.max(section.raw_size) { continue; }
                let address = pe.image_base.saturating_add(u64::from(section.rva))
                    .saturating_add(u64::from(contribution_offset)).saturating_add(offset);
                lines.push(PdbSourceLine { address, file: file.clone(), line });
            }
            block_cursor = block_end;
        }
    }
    Ok(lines)
}

fn read_checksum_files(data: &[u8], strings: &[u8]) -> Result<BTreeMap<usize, String>, String> {
    let mut files = BTreeMap::new();
    let mut cursor = 0usize;
    while cursor + 6 <= data.len() {
        let record_offset = cursor;
        let name_offset = usize::try_from(u32_at(data, cursor)?).map_err(|_| "C13 file-name offset is too large")?;
        let checksum_size = usize::from(data[cursor + 4]);
        let record_size = 6usize.checked_add(checksum_size).ok_or("C13 checksum record overflow")?;
        let end = cursor.checked_add(record_size).ok_or("C13 checksum record range overflow")?;
        if end > data.len() { break; }
        if let Some(file) = nul_string(strings, name_offset) {
            if !file.is_empty() { files.insert(record_offset, file); }
        }
        cursor = end.checked_add(3).ok_or("C13 checksum alignment overflow")? & !3;
    }
    Ok(files)
}

fn stream(streams: &[Option<Vec<u8>>], index: usize) -> Option<&[u8]> {
    streams.get(index)?.as_deref()
}

fn nul_string(bytes: &[u8], offset: usize) -> Option<String> {
    let rest = bytes.get(offset..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn nul_end(bytes: &[u8], offset: usize, limit: usize) -> Option<usize> {
    if offset > limit || limit > bytes.len() { return None; }
    bytes.get(offset..limit)?.iter().position(|byte| *byte == 0).map(|value| offset + value)
}

fn format_guid(guid: &[u8; 16]) -> String {
    guid.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    bytes.get(offset..end)
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let value = slice(bytes, offset, 2).ok_or("A 16-bit debug field is truncated")?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let value = slice(bytes, offset, 4).ok_or("A 32-bit debug field is truncated")?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let value = slice(bytes, offset, 8).ok_or("A 64-bit debug field is truncated")?;
    Ok(u64::from_le_bytes([value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7]]))
}
