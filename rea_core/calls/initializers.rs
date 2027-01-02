//! ELF and Mach-O initializer inventory from file declarations.

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const STANDING_LIMITATIONS: &[&str] = &[
    "This inspection does not execute the image and does not prove that a listed address runs before main or at exit.",
    "A missing dynamic tag or section is observed absence of that declaration, not proof that no constructor exists in code.",
    "Symbol and section names are exact file text and are untrusted. A resolved address is named only when a defined symbol value equals that address. An unresolved import keeps the relocation symbol name.",
    "PIE and shared-object slots are resolved through RELATIVE and RELR dynamic relocations, and through section REL or RELA records when no dynamic relocation covers the slot. Other relocation kinds stay unresolved.",
    ".ctors and .dtors values 0 and -1 are sentinels and are omitted. Those sections are listed in file order, not reverse runtime order.",
    "DT_FINI is listed before fini_array. The dynamic linker runs fini_array first at exit.",
    "Mach-O __init_offsets entries are 32-bit offsets from the image base, not pointers. Chained binds are unresolved imports.",
];

struct Input {
    path: String,
    max_file_bytes: u64,
    offset: usize,
    limit: usize,
    architecture: Option<String>,
}

#[derive(Clone)]
struct Section {
    index: usize,
    name: String,
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: usize,
    info: usize,
    entry_size: u64,
}

#[derive(Clone)]
struct Mapping { address: u64, offset: u64, file_size: u64, memory_size: u64 }

#[derive(Clone)]
struct FunctionSymbol { value: u64, name: String, defined: bool }

#[derive(Clone)]
struct Relocation { kind: u64, symbol: Option<FunctionSymbol>, addend: Option<i64>, relative: bool }

#[derive(Clone)]
struct Entry {
    kind: String,
    slot_va: Option<u64>,
    slot_file_offset: Option<u64>,
    slot_bytes: usize,
    value_va: Option<u64>,
    value_file_offset: Option<u64>,
    slot_section: Option<String>,
    section: Option<String>,
    symbol: Option<String>,
    resolution: String,
    detail: Option<String>,
}

pub(crate) fn call(args: &Json) -> Result<Json, String> {
    let input = parse_input(args)?;
    if !Path::new(&input.path).is_absolute() { return Err("path must be absolute".into()); }
    let mut file = File::open(&input.path).map_err(|error| format!("Could not read inspect_native_initializers input {}: {error}", input.path))?;
    let size = file.metadata().map_err(|error| error.to_string())?.len();
    if size > input.max_file_bytes { return Err(format!("Selected artifact {} is {size} bytes, above max_file_bytes {}", input.path, input.max_file_bytes)); }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
    if bytes.len() as u64 != size || File::open(&input.path).and_then(|file| file.metadata()).map(|metadata| metadata.len()).unwrap_or(0) != size {
        return Err(format!("Selected artifact {} changed while it was read", input.path));
    }
    let digest = super::sha256_hex(&bytes);
    let report = if bytes.starts_with(b"\x7fELF") {
        inspect_elf(&bytes, &input, &digest)?
    } else if macho_magic(&bytes).is_some() || fat_magic(&bytes).is_some() {
        inspect_macho(&bytes, &input, &digest)?
    } else {
        return Err(format!("Selected artifact {}: Selected file is not an ELF or Mach-O image", input.path));
    };
    let subject_format = if report.get("slice")? == &Null { report.get("format")?.text()?.to_owned() } else { "mach-o-universal".into() };
    let architecture = report.get("architecture").ok().and_then(|value| value.text().ok()).map(str::to_owned);
    let identity_selection = if subject_format == "mach-o-universal" { Null } else { report.get("slice")?.clone() };
    let identity = object(vec![
        ("kind", Str("file".into())), ("sha256", Str(digest.clone())), ("format", Str(subject_format)),
        ("architecture", architecture.map(Str).unwrap_or(Null)), ("selection", identity_selection),
    ]);
    let subject = object(vec![
        ("identity", identity.clone()),
        ("name", Str(Path::new(&input.path).file_name().and_then(|value| value.to_str()).unwrap_or(&input.path).to_owned())),
        ("local_path", Str(input.path.clone())),
    ]);
    let provider = object(vec![("id", Str("rea-native-initializers".into())), ("name", Str("REA ELF and Mach-O initializer parser".into())), ("version", Str("1".into()))]);
    let mut parameter_fields = vec![
        ("path", Str(input.path.clone())), ("max_file_bytes", Num(input.max_file_bytes.to_string())),
        ("offset", Num(input.offset.to_string())), ("limit", Num(input.limit.to_string())),
    ];
    if let Some(architecture) = &input.architecture { parameter_fields.push(("architecture", Str(architecture.clone()))); }
    let parameters = object(parameter_fields);
    let limitations = report.get("limitations")?.clone();
    let location = object(vec![("kind", Str("artifact-path".into())), ("path", Str(input.path.clone()))]);
    let mut location_rows = vec![location.clone()];
    for entry in report.get("entries")?.array()? {
        let offset = entry.get("slot_file_offset").ok().and_then(|value| match value { Num(raw) => raw.parse::<u64>().ok(), _ => None });
        let width = entry.get("slot_bytes").ok().and_then(|value| match value { Num(raw) => raw.parse::<u64>().ok(), _ => None });
        if let (Some(start), Some(width)) = (offset, width) {
            if let Some(end) = start.checked_add(width) {
                location_rows.push(object(vec![("kind", Str("file-offset-range".into())), ("start", Num(start.to_string())), ("end", Num(end.to_string()))]));
            }
        }
    }
    let locations = Arr(location_rows);
    let semantic = object(vec![
        ("subject", identity.clone()), ("provider", provider.clone()), ("analysis_profile", Null),
        ("predicate_type", Str("rea.analysis".into())), ("operation", Str("inspect_native_initializers".into())),
        ("parameters", parameters.clone()), ("raw_result", Null), ("normalized_result", report.clone()),
        ("confidence", Str("observed".into())), ("authority", Str("shipped-artifact".into())), ("environment", Null),
        ("limitations", limitations.clone()),
        ("relationship_coverage", Null),
        ("locations", locations.clone()), ("evidence_links", Arr(Vec::new())),
    ]);
    let evidence_id = format!("ev_{}", super::sha256_hex(super::canonical_json(&semantic)?.as_bytes()));
    Ok(object(vec![
        ("evidence_id", Str(evidence_id)), ("evidence_format", Num("2".into())), ("subject", subject),
        ("provider", provider), ("analysis_profile", Null), ("predicate_type", Str("rea.analysis".into())),
        ("operation", Str("inspect_native_initializers".into())), ("parameters", parameters),
        ("caller_input_path", Str(input.path)), ("raw_result", Null), ("normalized_result", report),
        ("confidence", Str("observed".into())), ("authority", Str("shipped-artifact".into())),
        ("environment", Null), ("limitations", limitations),
        ("relationship_coverage", Null),
        ("locations", locations), ("evidence_links", Arr(Vec::new())),
    ]))
}

fn parse_input(args: &Json) -> Result<Input, String> {
    let path = args.get("path")?.text()?.to_owned();
    if path.is_empty() || path.contains('\0') { return Err("path must identify a local artifact".into()); }
    let max_file_bytes = number(args, "max_file_bytes").unwrap_or(67_108_864);
    if !(64..=536_870_912).contains(&max_file_bytes) { return Err("max_file_bytes must be from 64 through 536870912".into()); }
    let offset = number(args, "offset").unwrap_or(0) as usize;
    if offset > 65_536 { return Err("offset must be from 0 through 65536".into()); }
    let limit = number(args, "limit").unwrap_or(64) as usize;
    if !(1..=4096).contains(&limit) { return Err("limit must be from 1 through 4096".into()); }
    let architecture = args.get("architecture").ok().and_then(|value| value.text().ok()).map(str::to_owned);
    if architecture.as_deref().is_some_and(|value| !["x86", "x86_64", "arm", "arm64", "arm64e"].contains(&value)) {
        return Err("architecture must be x86, x86_64, arm, arm64, or arm64e".into());
    }
    Ok(Input { path, max_file_bytes, offset, limit, architecture })
}

fn inspect_elf(bytes: &[u8], input: &Input, digest: &str) -> Result<Json, String> {
    if bytes.len() < 52 { return Err("ELF header is truncated".into()); }
    let bits = match bytes[4] { 1 => 32, 2 => 64, _ => return Err("ELF class is unsupported".into()) };
    let little = match bytes[5] { 1 => true, 2 => false, _ => return Err("ELF byte order is unsupported".into()) };
    let header_len = if bits == 64 { 64 } else { 52 };
    if bytes.len() < header_len { return Err("ELF header is truncated".into()); }
    let width = (bits / 8) as usize;
    let elf_type = u16_at(bytes, 16, little).ok_or("ELF type could not be read")?;
    let machine = u16_at(bytes, 18, little).ok_or("ELF machine could not be read")? as u32;
    let (phoff, shoff, phentsize, phnum_raw, shentsize, shnum_raw, shstr_raw) = if bits == 64 {
        (u64_at(bytes, 32, little).ok_or("ELF program table offset could not be read")?, u64_at(bytes, 40, little).ok_or("ELF section table offset could not be read")?, u16_at(bytes, 54, little).unwrap_or(0) as usize, u16_at(bytes, 56, little).unwrap_or(0) as usize, u16_at(bytes, 58, little).unwrap_or(0) as usize, u16_at(bytes, 60, little).unwrap_or(0) as usize, u16_at(bytes, 62, little).unwrap_or(0) as usize)
    } else {
        (u32_at(bytes, 28, little).unwrap_or(0) as u64, u32_at(bytes, 32, little).unwrap_or(0) as u64, u16_at(bytes, 42, little).unwrap_or(0) as usize, u16_at(bytes, 44, little).unwrap_or(0) as usize, u16_at(bytes, 46, little).unwrap_or(0) as usize, u16_at(bytes, 48, little).unwrap_or(0) as usize, u16_at(bytes, 50, little).unwrap_or(0) as usize)
    };
    let mut limitations = standing();
    let (phnum, shnum, shstr) = extended_counts(bytes, bits, little, phnum_raw, shnum_raw, shstr_raw, shoff, shentsize, phentsize)?;
    let mut mappings = Vec::new();
    let mut dynamic = Vec::new();
    let ph_expected = if bits == 64 { 56 } else { 32 };
    if phnum > 0 && phentsize < ph_expected { return Err("ELF program-header entry is shorter than the native record".into()); }
    for index in 0..phnum {
        let at = table_entry(phoff, index, phentsize, bytes.len())?;
        let kind = u32_at(bytes, at, little).ok_or("ELF program header is truncated")?;
        let (offset, address, file_size, memory_size) = if bits == 64 {
            (u64_at(bytes, at+8, little).ok_or("ELF segment offset is truncated")?, u64_at(bytes, at+16, little).ok_or("ELF segment address is truncated")?, u64_at(bytes, at+32, little).ok_or("ELF segment file size is truncated")?, u64_at(bytes, at+40, little).ok_or("ELF segment memory size is truncated")?)
        } else {
            (u32_at(bytes, at+4, little).ok_or("ELF segment offset is truncated")? as u64, u32_at(bytes, at+8, little).ok_or("ELF segment address is truncated")? as u64, u32_at(bytes, at+16, little).ok_or("ELF segment file size is truncated")? as u64, u32_at(bytes, at+20, little).ok_or("ELF segment memory size is truncated")? as u64)
        };
        if kind == 1 { mappings.push(Mapping { address, offset, file_size, memory_size }); }
        if kind == 2 { dynamic.push((offset, file_size, address)); }
    }
    mappings.sort_by_key(|item| item.address);
    let sections = read_elf_sections(bytes, bits, little, shoff, shentsize, shnum, shstr)?;
    for section in &sections {
        if section.kind == 6 { dynamic.push((section.offset, section.size, section.address)); }
    }
    dynamic.sort_by_key(|(offset, size, _)| (*offset, *size));
    dynamic.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
    if dynamic.len() > 1 { limitations.push("Multiple dynamic directories were observed; the first declared directory is used.".into()); }
    let mut tags = BTreeMap::<i64, u64>::new();
    let mut tag_slots = BTreeMap::<i64, u64>::new();
    if let Some((offset, size, address)) = dynamic.first().copied() {
        let start = usize::try_from(offset).map_err(|_| "ELF dynamic offset does not fit memory")?;
        let length = usize::try_from(size).map_err(|_| "ELF dynamic size does not fit memory")?;
        let data = bytes.get(start..start.checked_add(length).ok_or("ELF dynamic range overflows")?).ok_or("ELF dynamic table is outside the file")?;
        let stride = width * 2;
        let mut terminated = false;
        for (index, row) in data.chunks_exact(stride).enumerate() {
            let tag = read_word(row, 0, width, little).ok_or("ELF dynamic entry is truncated")? as i64;
            let value = read_word(row, width, width, little).ok_or("ELF dynamic entry is truncated")?;
            if tag == 0 { terminated = true; break; }
            if [2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 18, 19, 20, 23, 25, 26, 27, 28, 32, 33, 35, 36, 37].contains(&tag) {
                if tags.contains_key(&tag) {
                    limitations.push(format!("Duplicate dynamic tag {tag} was ignored after its first value."));
                } else {
                    tags.insert(tag, value);
                    if let Some(slot) = address.checked_add((index as u64).saturating_mul(stride as u64)).and_then(|slot|slot.checked_add(width as u64)) { tag_slots.insert(tag, slot); }
                }
            }
        }
        if !terminated { limitations.push("PT_DYNAMIC has no DT_NULL terminator. Tags seen before the end were used.".into()); }
    }
    let symbols = read_elf_symbols(bytes, &sections, bits, little)?;
    let relocations = read_elf_relocations(bytes, &sections, bits, little, machine, elf_type, &mappings, &tags, &mut limitations)?;
    let mut entries = Vec::new();
    if let Some(value) = tags.get(&32) { // DT_PREINIT_ARRAY
        if let Some(size) = tags.get(&33) { add_array(&mut entries, bytes, *value, *size, width, "preinit_array", "DT_PREINIT_ARRAY", None, &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?; }
        else { limitations.push("DT_PREINIT_ARRAY has no DT_PREINIT_ARRAYSZ; its slots were not read.".into()); }
    } else {
        for section in sections.iter().filter(|section| section.kind == 16 || section.name == ".preinit_array" || section.name.starts_with(".preinit_array.")) {
            add_section_array(&mut entries, bytes, section, width, "preinit_array", &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?;
        }
    }
    if let Some(value) = tags.get(&12) { entries.push(direct_entry("init", *value, "DT_INIT", width, &mappings, &sections, &symbols, tag_slots.get(&12).copied())); }
    if let Some(value) = tags.get(&25) {
        if let Some(size) = tags.get(&27) { add_array(&mut entries, bytes, *value, *size, width, "init_array", "DT_INIT_ARRAY", None, &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?; }
        else { limitations.push("DT_INIT_ARRAY has no DT_INIT_ARRAYSZ; its slots were not read.".into()); }
    } else {
        for section in sections.iter().filter(|section| section.kind == 14 || section.name == ".init_array" || section.name.starts_with(".init_array.")) {
            add_section_array(&mut entries, bytes, section, width, "init_array", &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?;
        }
    }
    for section in sections.iter().filter(|section| section.name == ".ctors" || section.name.starts_with(".ctors.")) {
        add_section_array(&mut entries, bytes, section, width, "ctors", &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?;
    }
    if let Some(value) = tags.get(&13) { entries.push(direct_entry("fini", *value, "DT_FINI", width, &mappings, &sections, &symbols, tag_slots.get(&13).copied())); }
    if let Some(value) = tags.get(&26) {
        if let Some(size) = tags.get(&28) { add_array(&mut entries, bytes, *value, *size, width, "fini_array", "DT_FINI_ARRAY", None, &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?; }
        else { limitations.push("DT_FINI_ARRAY has no DT_FINI_ARRAYSZ; its slots were not read.".into()); }
    } else {
        for section in sections.iter().filter(|section| section.kind == 15 || section.name == ".fini_array" || section.name.starts_with(".fini_array.")) {
            add_section_array(&mut entries, bytes, section, width, "fini_array", &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?;
        }
    }
    for section in sections.iter().filter(|section| section.name == ".dtors" || section.name.starts_with(".dtors.")) {
        add_section_array(&mut entries, bytes, section, width, "dtors", &mappings, &sections, &symbols, &relocations, elf_type, machine, little, &mut limitations)?;
    }
    let arch = elf_architecture(machine);
    if input.architecture.as_deref().is_some_and(|requested| arch != Some(requested) && !(requested == "arm64e" && arch == Some("arm64"))) {
        return Err(format!("ELF architecture {} does not match requested architecture {}", arch.unwrap_or("unknown"), input.architecture.as_deref().unwrap_or("")));
    }
    finish_report(input, bytes.len(), digest, "elf", arch, Some(bits), Some(if little { "little" } else { "big" }), Some(machine), Some(elf_type as u32), Null, entries, limitations)
}

fn extended_counts(bytes: &[u8], bits: u8, little: bool, phnum: usize, shnum: usize, shstr: usize, shoff: u64, shentsize: usize, _phentsize: usize) -> Result<(usize,usize,usize),String> {
    if (phnum != 0xffff && shnum != 0 && shstr != 0xffff) || shoff == 0 || shentsize == 0 { return Ok((phnum,shnum,shstr)); }
    let at = usize::try_from(shoff).map_err(|_| "ELF section zero offset does not fit memory")?;
    let need = if bits == 64 { 64 } else { 40 };
    let row = bytes.get(at..at.checked_add(need).ok_or("ELF section zero range overflows")?).ok_or("ELF section zero is truncated")?;
    let extended_shnum = if shnum == 0 { if bits == 64 { u64_at(row,32,little).unwrap_or(0) as usize } else { u32_at(row,20,little).unwrap_or(0) as usize } } else { shnum };
    let extended_phnum = if phnum == 0xffff { if bits == 64 { u32_at(row,44,little).unwrap_or(0) as usize } else { u32_at(row,28,little).unwrap_or(0) as usize } } else { phnum };
    let extended_shstr = if shstr == 0xffff { if bits == 64 { u32_at(row,40,little).unwrap_or(0) as usize } else { u32_at(row,24,little).unwrap_or(0) as usize } } else { shstr };
    Ok((extended_phnum,extended_shnum,extended_shstr))
}

fn read_elf_sections(bytes: &[u8], bits: u8, little: bool, shoff: u64, shentsize: usize, count: usize, shstr: usize) -> Result<Vec<Section>,String> {
    if count == 0 { return Ok(Vec::new()); }
    let expected = if bits == 64 {64} else {40};
    if shentsize < expected { return Err("ELF section-header entry is shorter than the native record".into()); }
    let mut sections = Vec::new();
    for index in 0..count {
        let at = table_entry(shoff,index,shentsize,bytes.len())?;
        let _name_index = u32_at(bytes,at,little).ok_or("ELF section header is truncated")? as usize;
        let kind = u32_at(bytes,at+4,little).ok_or("ELF section header is truncated")?;
        let (flags,address,offset,size,link,info,entry_size) = if bits == 64 {
            (u64_at(bytes,at+8,little).ok_or("ELF section flags are truncated")?,u64_at(bytes,at+16,little).ok_or("ELF section address is truncated")?,u64_at(bytes,at+24,little).ok_or("ELF section offset is truncated")?,u64_at(bytes,at+32,little).ok_or("ELF section size is truncated")?,u32_at(bytes,at+40,little).unwrap_or(0) as usize,u32_at(bytes,at+44,little).unwrap_or(0) as usize,u64_at(bytes,at+56,little).unwrap_or(0))
        } else {
            (u32_at(bytes,at+8,little).unwrap_or(0) as u64,u32_at(bytes,at+12,little).unwrap_or(0) as u64,u32_at(bytes,at+16,little).unwrap_or(0) as u64,u32_at(bytes,at+20,little).unwrap_or(0) as u64,u32_at(bytes,at+24,little).unwrap_or(0) as usize,u32_at(bytes,at+28,little).unwrap_or(0) as usize,u32_at(bytes,at+36,little).unwrap_or(0) as u64)
        };
        sections.push(Section { index,name:String::new(),kind,flags,address,offset,size,link,info,entry_size });
    }
    if shstr == 0 { return Ok(sections); }
    let names = sections.get(shstr).and_then(|section| slice(bytes,section.offset,section.size)).ok_or("ELF section-name string table is outside the file")?;
    for (index, section) in sections.iter_mut().enumerate() {
        let at = u32_at(bytes,usize::try_from(shoff).unwrap_or(usize::MAX).saturating_add(index.saturating_mul(shentsize)),little).unwrap_or(0) as usize;
        section.name = c_string(names,at).unwrap_or_default();
    }
    Ok(sections)
}

fn read_elf_symbols(bytes: &[u8], sections: &[Section], bits: u8, little: bool) -> Result<Vec<FunctionSymbol>,String> {
    let mut symbols = Vec::new();
    for section in sections.iter().filter(|section| section.kind == 2 || section.kind == 11) {
        let stride = if section.entry_size == 0 { if bits == 64 {24} else {16} } else { section.entry_size as usize };
        if stride < if bits == 64 {24} else {16} { continue; }
        let Some(table) = slice(bytes,section.offset,section.size) else { continue };
        let strings = sections.get(section.link).and_then(|section| slice(bytes,section.offset,section.size)).unwrap_or(&[]);
        for row in table.chunks_exact(stride) {
            let (name_off,info,value,shndx) = if bits == 64 { (u32_at(row,0,little).unwrap_or(0) as usize,row[4],u64_at(row,8,little).unwrap_or(0),u16_at(row,6,little).unwrap_or(0)) } else { (u32_at(row,0,little).unwrap_or(0) as usize,row[12],u32_at(row,4,little).unwrap_or(0) as u64,u16_at(row,14,little).unwrap_or(0)) };
            if info & 0xf != 2 { continue; }
            if let Some(name) = c_string(strings,name_off).filter(|name| !name.is_empty()) {
                symbols.push(FunctionSymbol { value, name, defined: shndx != 0 });
            }
        }
    }
    symbols.sort_by(|left,right| left.value.cmp(&right.value).then_with(|| left.name.cmp(&right.name)));
    symbols.dedup_by(|left,right| left.value == right.value && left.name == right.name);
    Ok(symbols)
}

fn read_elf_relocations(bytes: &[u8], sections: &[Section], bits: u8, little: bool, machine: u32, elf_type: u16, mappings: &[Mapping], tags: &BTreeMap<i64,u64>, limitations: &mut Vec<String>) -> Result<BTreeMap<u64,Relocation>,String> {
    let width = (bits / 8) as usize;
    let mut found = BTreeMap::new();
    for section in sections.iter().filter(|section| section.kind == 4 || section.kind == 9) {
        let rela = section.kind == 4;
        let expected = relocation_entry_width(bits, rela);
        let stride = if section.entry_size == 0 { expected } else { section.entry_size as usize };
        if stride < expected { limitations.push(format!("{} relocation entry width is shorter than the native record.",section.name)); continue; }
        let Some(table) = slice(bytes,section.offset,section.size) else { limitations.push(format!("{} relocation table is outside the file.",section.name)); continue; };
        let symtab = sections.get(section.link);
        let strings = symtab.and_then(|sym| sections.get(sym.link)).and_then(|strs| slice(bytes,strs.offset,strs.size)).unwrap_or(&[]);
        let sym_stride = symtab.map(|sym| sym.entry_size as usize).filter(|size| *size>0).unwrap_or(if bits==64 {24} else {16});
        if table.len() % stride != 0 { limitations.push(format!("{} has trailing bytes outside complete relocation records.",section.name)); }
        for row in table.chunks_exact(stride) {
            let (mut place, info, addend) = relocation_row(row, bits, little, rela).ok_or("ELF relocation record is truncated")?;
            if elf_type == 1 {
                if let Some(target) = sections.get(section.info) { place = place.saturating_add(target.address); }
            }
            let (symbol_index, kind) = split_relocation_info(info, bits);
            let symbol = if symbol_index == 0 { None } else {
                let symbol_index = symbol_index as usize;
                let table = symtab.and_then(|sym| slice(bytes,sym.offset,sym.size));
                table.and_then(|table| table.get(symbol_index.saturating_mul(sym_stride)..symbol_index.saturating_add(1).saturating_mul(sym_stride))).and_then(|entry| {
                    let (name_off,value,shndx) = if bits==64 { (u32_at(entry,0,little)? as usize,u64_at(entry,8,little)?,u16_at(entry,6,little)?) } else { (u32_at(entry,0,little)? as usize,u32_at(entry,4,little)? as u64,u16_at(entry,14,little)?) };
                    c_string(strings,name_off).map(|name| FunctionSymbol { value,name,defined:shndx!=0 })
                })
            };
            found.insert(place,Relocation { kind,symbol,addend,relative:kind == relative_type(machine) });
        }
    }
    for section in sections.iter().filter(|section| section.kind == 19) {
        let Some(table) = slice(bytes,section.offset,section.size) else { limitations.push(format!("{} RELR table is outside the file.",section.name)); continue; };
        for place in decode_relr(table, width, little, limitations) {
            found.insert(place,Relocation { kind:relative_type(machine),symbol:None,addend:None,relative:true });
        }
    }
    for (pointer_tag,size_tag,entry_tag,rela) in [(7i64,8i64,9i64,true),(17,18,19,false)] {
        if let Some(pointer) = tags.get(&pointer_tag).copied() {
            if let Some(size) = tags.get(&size_tag).copied() {
                let expected = relocation_entry_width(bits,rela);
                let stride = tags.get(&entry_tag).copied().map(|value| value as usize).unwrap_or(expected);
                parse_dynamic_relocations(bytes,mappings,tags,bits,little,machine,pointer,size,stride,rela,&mut found,limitations)?;
            } else {
                limitations.push(format!("Dynamic relocation table at tag {pointer_tag} has no size tag {size_tag}; its records were not read."));
            }
        }
    }
    if let (Some(pointer),Some(size),Some(kind)) = (tags.get(&23).copied(),tags.get(&2).copied(),tags.get(&20).copied()) {
        match kind {
            7 | 17 => {
                let rela = kind == 7;
                let expected = relocation_entry_width(bits,rela);
                let entry_tag = if rela {9} else {19};
                let stride = tags.get(&entry_tag).copied().map(|value| value as usize).unwrap_or(expected);
                parse_dynamic_relocations(bytes,mappings,tags,bits,little,machine,pointer,size,stride,rela,&mut found,limitations)?;
            }
            _ => limitations.push(format!("DT_PLTREL value {kind} is not REL or RELA; PLT relocations were not read.")),
        }
    } else if tags.contains_key(&23) || tags.contains_key(&2) || tags.contains_key(&20) {
        limitations.push("The PLT relocation table is missing DT_JMPREL, DT_PLTRELSZ, or DT_PLTREL.".into());
    }
    if let (Some(pointer),Some(size)) = (tags.get(&36).copied(),tags.get(&35).copied()) {
        let offset = map_va(mappings,pointer,size).ok_or("DT_RELR table is not backed by a file mapping")?;
        let table = slice(bytes,offset,size).ok_or("DT_RELR table is outside the file")?;
        for place in decode_relr(table,width,little,limitations) {
            found.insert(place,Relocation { kind:relative_type(machine),symbol:None,addend:None,relative:true });
        }
    } else if tags.contains_key(&36) || tags.contains_key(&35) {
        limitations.push("DT_RELR is missing DT_RELR or DT_RELRSZ; its slots were not read.".into());
    }
    Ok(found)
}

fn parse_dynamic_relocations(bytes:&[u8],mappings:&[Mapping],tags:&BTreeMap<i64,u64>,bits:u8,little:bool,machine:u32,pointer:u64,size:u64,stride:usize,rela:bool,found:&mut BTreeMap<u64,Relocation>,limitations:&mut Vec<String>)->Result<(),String>{
    let expected=relocation_entry_width(bits,rela);
    if stride<expected {limitations.push(format!("Dynamic {} relocation entry width is shorter than the native record.",if rela{"RELA"}else{"REL"}));return Ok(());}
    let Some(offset)=map_va(mappings,pointer,size)else{limitations.push(format!("Dynamic {} relocation table is not fully file-backed.",if rela{"RELA"}else{"REL"}));return Ok(());};
    let Some(table)=slice(bytes,offset,size)else{limitations.push(format!("Dynamic {} relocation table is outside the file.",if rela{"RELA"}else{"REL"}));return Ok(());};
    if table.len()%stride!=0 {limitations.push(format!("Dynamic {} relocation table has trailing bytes outside complete records.",if rela{"RELA"}else{"REL"}));}
    for row in table.chunks_exact(stride){
        let (place,info,addend)=relocation_row(row,bits,little,rela).ok_or("Dynamic ELF relocation record is truncated")?;
        let (symbol_index,kind)=split_relocation_info(info,bits);
        let symbol=if symbol_index==0{None}else{read_dynamic_symbol(bytes,mappings,tags,bits,little,symbol_index as usize)};
        found.insert(place,Relocation{kind,symbol,addend,relative:kind==relative_type(machine)});
    }
    Ok(())
}

fn read_dynamic_symbol(bytes:&[u8],mappings:&[Mapping],tags:&BTreeMap<i64,u64>,bits:u8,little:bool,index:usize)->Option<FunctionSymbol>{
    let symtab=*tags.get(&6)?;
    let strtab=*tags.get(&5)?;
    let strsize=*tags.get(&10)?;
    let width=(bits/8) as usize;
    let stride=tags.get(&11).copied().map(|value|value as usize).unwrap_or(if bits==64{24}else{16});
    if stride<if bits==64{24}else{16}{return None;}
    let symbol_va=symtab.checked_add((index as u64).checked_mul(stride as u64)?)?;
    let symbol_offset=map_va(mappings,symbol_va,stride as u64)?;
    let row=slice(bytes,symbol_offset,stride as u64)?;
    let (name_offset,value,section_index)=if bits==64{(u32_at(row,0,little)? as u64,u64_at(row,8,little)?,u16_at(row,6,little)?)}else{(u32_at(row,0,little)? as u64,u32_at(row,4,little)? as u64,u16_at(row,14,little)?)};
    let string_va=strtab.checked_add(name_offset)?;
    let remain=strsize.checked_sub(name_offset)?;
    let string_offset=map_va(mappings,string_va,remain.min(1))?;
    let name=c_string(slice(bytes,string_offset,remain)?,0)?;
    let _=width;
    Some(FunctionSymbol{value,name,defined:section_index!=0})
}

fn decode_relr(bytes:&[u8],width:usize,little:bool,limitations:&mut Vec<String>)->Vec<u64>{
    let mut places=Vec::new();
    if width==0||bytes.len()%width!=0{limitations.push("RELR table length is not a multiple of the pointer width; trailing bytes were not read.".into());}
    let word_bits=width.saturating_mul(8);
    let mut next=0u64;
    for chunk in bytes.chunks_exact(width){
        let Some(entry)=read_word(chunk,0,width,little)else{limitations.push("A RELR entry is truncated.".into());break;};
        if entry&1==0{
            places.push(entry);
            let Some(value)=entry.checked_add(width as u64)else{limitations.push("RELR address overflowed.".into());break;};
            next=value;
        }else{
            for bit in 1..word_bits{
                if entry&(1u64<<bit)!=0{
                    let Some(place)=next.checked_add(((bit-1)*width) as u64)else{limitations.push("RELR bitmap address overflowed.".into());break;};
                    places.push(place);
                    if places.len()>65_536{limitations.push("RELR decoding stopped at the 65536-slot budget.".into());places.truncate(65_536);return places;}
                }
            }
            let Some(value)=next.checked_add(((word_bits-1)*width) as u64)else{limitations.push("RELR bitmap cursor overflowed.".into());break;};
            next=value;
        }
        if places.len()>65_536{limitations.push("RELR decoding stopped at the 65536-slot budget.".into());places.truncate(65_536);break;}
    }
    places
}

fn relocation_entry_width(bits:u8,rela:bool)->usize{if bits==64{if rela{24}else{16}}else if rela{12}else{8}}
fn split_relocation_info(info:u64,bits:u8)->(u64,u64){if bits==64{(info>>32,info&0xffff_ffff)}else{(info>>8,info&0xff)}}
fn relocation_row(row:&[u8],bits:u8,little:bool,rela:bool)->Option<(u64,u64,Option<i64>)>{
    if bits==64{Some((u64_at(row,0,little)?,u64_at(row,8,little)?,if rela{Some(i64_at(row,16,little)?)}else{None}))}
    else{Some((u32_at(row,0,little)? as u64,u32_at(row,4,little)? as u64,if rela{Some(i32_at(row,8,little)? as i64)}else{None}))}
}

fn add_array(entries: &mut Vec<Entry>, bytes: &[u8], address: u64, size: u64, width: usize, kind: &str, detail: &str, section_name: Option<String>, mappings: &[Mapping], sections: &[Section], symbols: &[FunctionSymbol], relocations: &BTreeMap<u64,Relocation>, elf_type: u16, machine: u32, little: bool, limitations: &mut Vec<String>) -> Result<(),String> {
    if size % width as u64 != 0 { limitations.push(format!("{detail} size is not a multiple of the pointer width. Trailing bytes were not read.")); }
    for index in 0..(size / width as u64) {
        if entries.len() >= 65_536 { limitations.push("Initializer scanning stopped at the 65536-entry budget.".into()); break; }
        let slot = address.checked_add(index.saturating_mul(width as u64)).ok_or("Initializer slot address overflowed")?;
        let file_offset = map_va(mappings,slot,width as u64);
        let raw = file_offset.and_then(|offset| read_word_at(bytes,offset,width,little));
        let relocation = relocations.get(&slot);
        let resolved = resolve_elf_value(raw,relocation,width,elf_type,machine,sections,symbols);
        if let Some(reason) = resolved.5 { limitations.push(reason); }
        if matches!(kind,"ctors"|"dtors") && is_ctor_sentinel(raw,width) { continue; }
        let slot_section=section_name.clone().or_else(||section_name_at(sections,slot));
        entries.push(Entry { kind:kind.into(),slot_va:Some(slot),slot_file_offset:file_offset,slot_bytes:width,value_va:resolved.0,value_file_offset:resolved.1,slot_section,section:resolved.2,symbol:resolved.3,resolution:resolved.4,detail:Some(detail.into()) });
    }
    Ok(())
}

fn add_section_array(entries:&mut Vec<Entry>, bytes:&[u8], section:&Section, width:usize, kind:&str, mappings:&[Mapping], sections:&[Section], symbols:&[FunctionSymbol], relocations:&BTreeMap<u64,Relocation>, elf_type:u16,machine:u32,little:bool,limitations:&mut Vec<String>) -> Result<(),String> {
    let Some(data)=slice(bytes,section.offset,section.size) else { limitations.push(format!("{} is not fully file-backed; its initializer slots were omitted.",section.name)); return Ok(()); };
    let mut size=section.size;
    if size % width as u64 != 0 { limitations.push(format!("{} size is not a multiple of the pointer width. Trailing bytes were not read.",section.name)); size-=size%(width as u64); }
    for index in 0..(size/width as u64) {
        if entries.len()>=65_536 { limitations.push("Initializer scanning stopped at the 65536-entry budget.".into()); break; }
        let slot=section.address.checked_add(index.saturating_mul(width as u64)).ok_or("Initializer slot address overflowed")?;
        let offset=section.offset.checked_add(index.saturating_mul(width as u64));
        let raw=offset.and_then(|value| read_word_at(bytes,value,width,little));
        let relocation=relocations.get(&slot);
        let resolved=resolve_elf_value(raw,relocation,width,elf_type,machine,sections,symbols);
        if matches!(kind,"ctors"|"dtors") && is_ctor_sentinel(raw,width) { continue; }
        if let Some(reason)=resolved.5 { limitations.push(reason); }
        let _=data;
        entries.push(Entry {kind:kind.into(),slot_va:Some(slot),slot_file_offset:offset,slot_bytes:width,value_va:resolved.0,value_file_offset:resolved.1,slot_section:Some(section.name.clone()),section:resolved.2,symbol:resolved.3,resolution:resolved.4,detail:Some(section.name.clone())});
    }
    let _=mappings;
    Ok(())
}

fn is_ctor_sentinel(raw:Option<u64>,pointer_bytes:usize)->bool {
    raw == Some(0) || raw == Some(if pointer_bytes >= 8 { u64::MAX } else { (1u64 << (pointer_bytes * 8)) - 1 })
}

fn resolve_elf_value(raw:Option<u64>, relocation:Option<&Relocation>, pointer_bytes:usize, elf_type:u16, machine:u32, sections:&[Section], symbols:&[FunctionSymbol])->(Option<u64>,Option<u64>,Option<String>,Option<String>,String,Option<String>) {
    let mut resolution="raw".to_owned();
    let mut target=raw;
    let mut symbol_name=None;
    if let Some(relocation)=relocation {
        if relocation.relative {
            if let Some(addend)=relocation.addend {
                target=Some(addend as u64);
                resolution="relative_addend".into();
            } else if let Some(value)=raw {
                target=Some(value);
                resolution="relative_addend".into();
            } else { target=None; resolution="unresolved".into(); }
        } else if let Some(symbol)=&relocation.symbol {
            symbol_name=(!symbol.name.is_empty()).then(||symbol.name.clone());
            if !symbol.defined {
                target=None; resolution="unresolved_import".into();
            } else if let Some(addend)=relocation.addend {
                target=Some(symbol.value.wrapping_add(addend as u64)); resolution="symbol_addend".into();
            } else { target=Some(symbol.value); resolution="symbol_addend".into(); }
        } else {
            target=None; resolution="unresolved".into();
        }
    } else if is_ctor_sentinel(raw,pointer_bytes) {
        target=None; resolution="unresolved".into();
    }
    let section=target.and_then(|address| sections.iter().filter(|section| section.address<=address && address<section.address.saturating_add(section.size)).min_by_key(|section|section.size).map(|section|section.name.clone())).filter(|name|!name.is_empty());
    if symbol_name.is_none() {
        symbol_name=target.and_then(|address|symbols.iter().find(|symbol|symbol.defined && symbol.value==address).map(|symbol|symbol.name.clone()));
    }
    let file=target.and_then(|address| sections.iter().find(|section|section.address<=address && address<section.address.saturating_add(section.size)).and_then(|section|section.offset.checked_add(address-section.address)));
    let reason=if raw.is_none() && target.is_none() { Some("Initializer slot was not file-backed or its target was unresolved.".into()) }
        else if target.is_some() && file.is_none() { Some("Initializer target has no established file offset in this image.".into()) }
        else {None};
    let _=(elf_type,machine);
    (target,file,section,symbol_name,resolution,reason)
}

fn section_name_at(sections:&[Section],address:u64)->Option<String>{
    sections.iter().filter(|section|section.address<=address&&address<section.address.saturating_add(section.size)).min_by_key(|section|section.size).map(|section|section.name.clone()).filter(|name|!name.is_empty())
}

fn direct_entry(kind:&str,address:u64,detail:&str,width:usize,mappings:&[Mapping],sections:&[Section],symbols:&[FunctionSymbol],slot:Option<u64>)->Entry {
    let file=map_va(mappings,address,1);
    let section=section_name_at(sections,address);
    let symbol=symbols.iter().find(|symbol|symbol.defined && symbol.value==address).map(|symbol|symbol.name.clone());
    let slot_file_offset=slot.and_then(|value|map_va(mappings,value,width as u64));
    let slot_section=slot.and_then(|value|section_name_at(sections,value));
    Entry {kind:kind.into(),slot_va:slot,slot_file_offset,slot_bytes:width,value_va:Some(address),value_file_offset:file,slot_section,section,symbol,resolution:"raw".into(),detail:Some(detail.into())}
}

fn finish_report(input:&Input,bytes:usize,digest:&str,format:&str,architecture:Option<&str>,bits:Option<u8>,byte_order:Option<&str>,machine:Option<u32>,elf_type:Option<u32>,slice:Json,mut entries:Vec<Entry>,limitations:Vec<String>)->Result<Json,String> {
    let mut ordered = STANDING_LIMITATIONS.iter().filter(|value| limitations.iter().any(|item| item == **value)).map(|value| (*value).to_owned()).collect::<Vec<_>>();
    let mut seen = ordered.iter().cloned().collect::<BTreeSet<_>>();
    for item in limitations {
        if seen.insert(item.clone()) { ordered.push(item); }
    }
    let mut limitations = ordered;
    let total=entries.len();
    if total>65_536 { entries.truncate(65_536); limitations.push("Initializer scanning stopped at the 65536-entry budget.".into()); }
    let examined=entries.len();
    let page=entries.iter().skip(input.offset).take(input.limit).enumerate().map(|(relative,entry)|entry_json(entry,input.offset+relative)).collect::<Vec<_>>();
    let chained_fixup_gap = format == "mach-o" && limitations.iter().any(|text| text == "Mach-O chained fixup coverage is incomplete.");
    let status=if chained_fixup_gap {"unknown"} else if limitations.len()==STANDING_LIMITATIONS.len(){"complete"}else if limitations.iter().any(|text|text.contains("omitted")||text.contains("not read")||text.contains("budget")){"partial"}else{"unknown"};
    let report_status=if status=="complete" {"parsed"} else {"incomplete"};
    let arch=architecture.filter(|name|["x86","x86_64","arm","arm64"].contains(name)).map(|name|Str(name.into())).unwrap_or(Null);
    Ok(object(vec![
        ("artifact",object(vec![("path",Str(input.path.clone())),("sha256",Str(digest.into())), ("bytes",Num(bytes.to_string()))])),
        ("format",Str(format.into())),("status",Str(report_status.into())),("applicability",Str("applicable".into())),("architecture",arch),
        ("bits",bits.map(|value|Num(value.to_string())).unwrap_or(Null)),("byte_order",byte_order.map(|value|Str(value.into())).unwrap_or(Null)),
        ("machine",machine.map(|value|Num(value.to_string())).unwrap_or(Null)),("elf_type",elf_type.map(|value|Num(value.to_string())).unwrap_or(Null)),("slice",slice),
        ("coverage",object(vec![("status",Str(status.into())),("examined_entries",Num(examined.to_string())),("total_entries",if status=="unknown"{Null}else{Num(total.to_string())}),("returned_entries",Num(page.len().to_string())),("offset",Num(input.offset.to_string())),("limit",Num(input.limit.to_string()))])),
        ("entries",Arr(page)),("limitations",strings(limitations)),
    ]))
}

fn entry_json(entry:&Entry,index:usize)->Json {
    object(vec![
        ("index",Num(index.to_string())),("kind",Str(entry.kind.clone())),("slot_va",entry.slot_va.map(hex).unwrap_or(Null)),
        ("slot_file_offset",entry.slot_file_offset.map(|value|Num(value.to_string())).unwrap_or(Null)),("slot_bytes",Num(entry.slot_bytes.to_string())),
        ("value_va",entry.value_va.map(hex).unwrap_or(Null)),("value_file_offset",entry.value_file_offset.map(|value|Num(value.to_string())).unwrap_or(Null)),
        ("slot_section",trusted_name(entry.slot_section.as_deref())),("section",trusted_name(entry.section.as_deref())),
        ("symbol",trusted_name(entry.symbol.as_deref())),("resolution",Str(entry.resolution.clone())),("detail",entry.detail.as_ref().map(|value|Str(value.clone())).unwrap_or(Null)),
    ])
}

fn trusted_name(name:Option<&str>)->Json { name.filter(|value|!value.is_empty() && value.len()<=1024).map(|value|object(vec![("name",Str(value.into())),("trust",Str("observed-untrusted".into()))])).unwrap_or(Null) }

fn inspect_macho(bytes:&[u8],input:&Input,digest:&str)->Result<Json,String> {
    let (slice_bytes,file_base,selection)=if let Some((_,_,cpu,_,_))=macho_magic(bytes) {
        let requested=input.architecture.as_deref();
        let arch=cpu_architecture(cpu);
        if requested.is_some_and(|requested| arch!=Some(requested) && !(requested=="arm64e"&&arch==Some("arm64"))) { return Err(format!("Mach-O architecture {} does not match requested architecture {}",arch.unwrap_or("unknown"),requested.unwrap_or(""))); }
        (&bytes[..],0u64,None)
    } else {
        let (little,entry_size)=fat_magic(bytes).ok_or("Selected file is not a Mach-O image")?;
        let count=u32_at(bytes,4,little).ok_or("Mach-O universal header is truncated")? as usize;
        let mut choices=Vec::new();
        for index in 0..count {
            let at=8usize.checked_add(index.checked_mul(entry_size).ok_or("Universal architecture table overflows")?).ok_or("Universal architecture table overflows")?;
            let row=bytes.get(at..at+entry_size).ok_or("Mach-O universal architecture table is truncated")?;
            let cpu=u32_at(row,0,little).unwrap_or(0) as i32;
            let subtype=u32_at(row,4,little).unwrap_or(0) as i32;
            let offset=if entry_size==32 {u64_at(row,8,little).unwrap_or(0)}else{u32_at(row,8,little).unwrap_or(0) as u64};
            let size=if entry_size==32 {u64_at(row,16,little).unwrap_or(0)}else{u32_at(row,12,little).unwrap_or(0) as u64};
            let arch=cpu_architecture(cpu as u32);
            if arch.is_some() { choices.push((cpu,subtype,offset,size,arch.unwrap())); }
        }
        let selected=if let Some(requested)=input.architecture.as_deref() {
            choices.iter().find(|(_,_,_,_,arch)| *arch==requested || (requested=="arm64e"&&*arch=="arm64")).cloned().ok_or_else(||format!("Mach-O universal image has no {requested} slice"))?
        } else if choices.len()==1 { choices[0].clone() } else { return Err("Mach-O universal image contains multiple supported slices; select architecture".into()); };
        let start=usize::try_from(selected.2).map_err(|_|"Mach-O slice offset does not fit memory")?;
        let len=usize::try_from(selected.3).map_err(|_|"Mach-O slice size does not fit memory")?;
        let chosen=bytes.get(start..start.checked_add(len).ok_or("Mach-O slice size overflows")?).ok_or("Mach-O selected slice is outside the container")?;
        (chosen,selected.2,Some(object(vec![("file_offset",Num(selected.2.to_string())),("size",Num(selected.3.to_string())),("cpu_type",Num(selected.0.to_string())),("cpu_subtype",Num(selected.1.to_string())),("architecture",Str(selected.4.into()))])))
    };
    let (little,wide,cpu,_subtype,header_size)=macho_magic(slice_bytes).ok_or("Selected file is not a supported Mach-O image")?;
    let bits=if wide {64u8}else{32u8};
    let width=(bits/8) as usize;
    let commands=u32_at(slice_bytes,16,little).ok_or("Mach-O header is truncated")? as usize;
    let command_bytes=u32_at(slice_bytes,20,little).ok_or("Mach-O header is truncated")? as usize;
    let command_end=header_size.checked_add(command_bytes).ok_or("Mach-O load-command range overflows")?;
    if command_end>slice_bytes.len(){return Err("Mach-O load commands are truncated".into());}
    let mut limitations=standing();
    let mut sections=Vec::<MachSection>::new();
    let mut mappings=Vec::<Mapping>::new();
    let mut symbols=Vec::<FunctionSymbol>::new();
    let mut initializer_sections=Vec::<MachSection>::new();
    let mut symtab=None;
    let mut image_base=u64::MAX;
    let mut dyld_rebase:Vec<u8>=Vec::new();
    let mut chained_import_formats=Vec::<u32>::new();
    let mut at=header_size;
    for _ in 0..commands {
        let cmd=u32_at(slice_bytes,at,little).ok_or("Mach-O load command is truncated")?;
        let size=u32_at(slice_bytes,at+4,little).ok_or("Mach-O load command is truncated")? as usize;
        if size<8 || at.checked_add(size).is_none_or(|end|end>command_end){return Err("Mach-O load command size is invalid".into());}
        match cmd {
            0x1 | 0x19 => {
                let segment64=cmd==0x19;
                let nsects=if segment64 {u32_at(slice_bytes,at+64,little).unwrap_or(0) as usize}else{u32_at(slice_bytes,at+48,little).unwrap_or(0) as usize};
                let name=c_string_fixed(slice_bytes.get(at+8..at+24).unwrap_or(&[]));
                let (vmaddr,vmsize,fileoff,filesize,flags,section_at,section_size)=if segment64 {
                    (u64_at(slice_bytes,at+24,little).unwrap_or(0),u64_at(slice_bytes,at+32,little).unwrap_or(0),u64_at(slice_bytes,at+40,little).unwrap_or(0),u64_at(slice_bytes,at+48,little).unwrap_or(0),u32_at(slice_bytes,at+68,little).unwrap_or(0),at+72,80)
                }else{
                    (u32_at(slice_bytes,at+24,little).unwrap_or(0) as u64,u32_at(slice_bytes,at+28,little).unwrap_or(0) as u64,u32_at(slice_bytes,at+32,little).unwrap_or(0) as u64,u32_at(slice_bytes,at+36,little).unwrap_or(0) as u64,u32_at(slice_bytes,at+52,little).unwrap_or(0),at+56,68)
                };
                if filesize>0 { mappings.push(Mapping{address:vmaddr,offset:file_base.saturating_add(fileoff),file_size:filesize,memory_size:vmsize}); }
                if filesize>0 && (flags&1)!=0 { image_base=image_base.min(vmaddr); }
                for section_index in 0..nsects {
                    let row_at=section_at.checked_add(section_index.checked_mul(section_size).ok_or("Mach-O section table overflows")?).ok_or("Mach-O section table overflows")?;
                    let row=slice_bytes.get(row_at..row_at+section_size).ok_or("Mach-O section table is truncated")?;
                    let section_name=c_string_fixed(&row[..16]);
                    let (address,size,offset,flags)=if segment64 { (u64_at(row,32,little).unwrap_or(0),u64_at(row,40,little).unwrap_or(0),u32_at(row,48,little).unwrap_or(0) as u64,u32_at(row,64,little).unwrap_or(0)) } else { (u32_at(row,32,little).unwrap_or(0) as u64,u32_at(row,36,little).unwrap_or(0) as u64,u32_at(row,40,little).unwrap_or(0) as u64,u32_at(row,56,little).unwrap_or(0)) };
                    let section=MachSection{name:section_name.clone(),segment:name.clone(),address,size,offset,flags};
                    if ["__mod_init_func","__mod_term_func","__init_offsets"].contains(&section.name.as_str()) { initializer_sections.push(section.clone()); }
                    sections.push(section);
                }
            }
            0x2 => {
                let symoff=u32_at(slice_bytes,at+8,little).unwrap_or(0) as u64;
                let nsyms=u32_at(slice_bytes,at+12,little).unwrap_or(0) as usize;
                let stroff=u32_at(slice_bytes,at+16,little).unwrap_or(0) as u64;
                let strsize=u32_at(slice_bytes,at+20,little).unwrap_or(0) as u64;
                symtab=Some((symoff,nsyms,stroff,strsize));
            }
            0x8000_0022 | 0x22 => {
                let rebase_off=u32_at(slice_bytes,at+8,little).unwrap_or(0) as usize;
                let rebase_size=u32_at(slice_bytes,at+12,little).unwrap_or(0) as usize;
                if let Some(data)=slice_bytes.get(rebase_off..rebase_off.saturating_add(rebase_size)){dyld_rebase=data.to_vec();}
            }
            0x8000_0034 => {
                let data_offset=u32_at(slice_bytes,at+8,little).unwrap_or(0) as u64;
                let data_size=u32_at(slice_bytes,at+12,little).unwrap_or(0) as u64;
                if let Some(data)=slice(slice_bytes,data_offset,data_size) {
                    if data.len()<28 {
                        limitations.push("Mach-O chained fixups header is truncated.".into());
                    } else if let Some(import_format)=u32_at(data,20,little) {
                        chained_import_formats.push(import_format);
                    }
                } else {
                    limitations.push("Mach-O chained fixups data is outside the selected slice.".into());
                }
            }
            _=>{}
        }
        at+=size;
    }
    for import_format in chained_import_formats {
        if !matches!(import_format,1|2|3) {
            limitations.push(format!("Unsupported chained import format {import_format}"));
        }
        limitations.push("Mach-O chained fixup coverage is incomplete.".into());
    }
    if let Some((symoff,nsyms,stroff,strsize))=symtab {
        let strings=slice(slice_bytes,stroff,strsize).unwrap_or(&[]);
        let stride=if wide {16usize}else{12usize};
        for index in 0..nsyms {
            let row_at=usize::try_from(symoff).unwrap_or(usize::MAX).saturating_add(index.saturating_mul(stride));
            let Some(row)=slice_bytes.get(row_at..row_at+stride) else {limitations.push("Mach-O symbol table is truncated.".into());break;};
            let strx=u32_at(row,0,little).unwrap_or(0) as usize;
            let typ=row[4];
            let value=if wide {u64_at(row,8,little).unwrap_or(0)}else{u32_at(row,8,little).unwrap_or(0) as u64};
            if typ&0x0e==0x0e { if let Some(name)=c_string(strings,strx).filter(|name|!name.is_empty()){ symbols.push(FunctionSymbol{value,name,defined:true}); } }
        }
    }
    let mut entries=Vec::<Entry>::new();
    for section in initializer_sections {
        let kind=match section.name.as_str(){"__mod_init_func"=>"mod_init","__mod_term_func"=>"mod_term","__init_offsets"=>"init_offsets",_=>continue};
        let slot_width=if kind=="init_offsets"{4}else{width};
        if section.size%slot_width as u64!=0 {limitations.push(format!("{} size is not a multiple of its slot width.",section.name));}
        for index in 0..(section.size/slot_width as u64) {
            if entries.len()>=65_536 {limitations.push("Initializer scanning stopped at the 65536-entry budget.".into());break;}
            let slot=section.address.saturating_add(index*slot_width as u64);
            let local_offset=section.offset.saturating_add(index*slot_width as u64);
            let file_offset=file_base.saturating_add(local_offset);
            let raw=read_word_at(slice_bytes,local_offset,slot_width,little);
            let (value,resolution)=if kind=="init_offsets" {
                raw.map(|value|(Some(image_base.saturating_add(value as u32 as u64)),"offset_table".into())).unwrap_or((None,"unresolved".into()))
            } else if !dyld_rebase.is_empty() && rebase_has_slot(&dyld_rebase,slot,width,image_base) {
                raw.map(|value|(Some(value),"dyld_info_rebase".into())).unwrap_or((None,"unresolved".into()))
            } else {
                match raw {Some(0)|None=>(None,"unresolved".into()),Some(value)=>(Some(value),"raw".into())}
            };
            let value=value.filter(|value|*value!=u64::MAX);
            let target_section=value.and_then(|address|sections.iter().filter(|item|item.address<=address&&address<item.address.saturating_add(item.size)).min_by_key(|item|item.size).map(|item|item.name.clone()));
            let target_symbol=value.and_then(|address|symbols.iter().find(|symbol|symbol.defined&&symbol.value==address).map(|symbol|symbol.name.clone()));
            let value_file_offset=value.and_then(|address|map_va(&mappings,address,1));
            entries.push(Entry{kind:kind.into(),slot_va:Some(slot),slot_file_offset:Some(file_offset),slot_bytes:slot_width,value_va:value,value_file_offset,slot_section:Some(section.name.clone()),section:target_section,symbol:target_symbol,resolution,detail:Some(format!("{} {}",section.segment,section.name))});
        }
    }
    let arch=cpu_architecture(cpu);
    if let Some(requested)=input.architecture.as_deref(){if arch!=Some(requested)&&!(requested=="arm64e"&&arch==Some("arm64")){return Err(format!("Mach-O architecture {} does not match requested architecture {requested}",arch.unwrap_or("unknown")));}}
    let endian=if little{"little"}else{"big"};
    finish_report(input,bytes.len(),digest,"mach-o",arch,Some(bits),Some(endian),Some(cpu),None,selection.unwrap_or(Null),entries,limitations)
}

#[derive(Clone)]
struct MachSection { name:String, segment:String, address:u64, size:u64, offset:u64, flags:u32 }

fn rebase_has_slot(program:&[u8],slot:u64,width:usize,image_base:u64)->bool {
    let mut index=0usize;let mut segment=0usize;let mut offset=0u64;let mut pointer_size=width as u64;
    while index<program.len(){let byte=program[index];index+=1;let opcode=byte&0xf0;let imm=(byte&0x0f) as u64;match opcode{
        0x00=>return false,0x10=>segment=imm as usize,0x20=>{let Some(value)=read_uleb(program,&mut index)else{return false;};offset=value;},
        0x30=>{let Some(value)=read_uleb(program,&mut index)else{return false;};offset=offset.saturating_add(value);},
        0x40=>offset=offset.saturating_add(imm*pointer_size),0x50=>pointer_size=if imm==1{4}else{8},
        0x60=>{for _ in 0..imm{if image_base.saturating_add(offset)==slot{return true;}offset=offset.saturating_add(pointer_size);}},
        0x70=>{let Some(count)=read_uleb(program,&mut index)else{return false;};if image_base.saturating_add(offset)==slot{return true;}offset=offset.saturating_add(pointer_size).saturating_add(count.saturating_mul(pointer_size));},
        0x80=>{let Some(count)=read_uleb(program,&mut index)else{return false;};let Some(skip)=read_uleb(program,&mut index)else{return false;};for _ in 0..count{if image_base.saturating_add(offset)==slot{return true;}offset=offset.saturating_add(pointer_size).saturating_add(skip);}},_=>{let _=segment;return false;}}
    }false
}

fn table_entry(base:u64,index:usize,stride:usize,len:usize)->Result<usize,String>{let at=base.checked_add((index as u64).checked_mul(stride as u64).ok_or("ELF table offset overflows")?).ok_or("ELF table offset overflows")?;let at=usize::try_from(at).map_err(|_|"ELF table offset does not fit memory")?;if at.checked_add(stride).is_none_or(|end|end>len){return Err("ELF table is truncated".into());}Ok(at)}
fn slice(bytes:&[u8],offset:u64,size:u64)->Option<&[u8]>{let start=usize::try_from(offset).ok()?;let len=usize::try_from(size).ok()?;bytes.get(start..start.checked_add(len)?)}
fn map_va(mappings:&[Mapping],address:u64,size:u64)->Option<u64>{let mut found=None;for mapping in mappings{if address<mapping.address{continue;}let delta=address-mapping.address;if delta.checked_add(size)?<=mapping.file_size{let offset=mapping.offset.checked_add(delta)?;if found.is_some_and(|previous|previous!=offset){return None;}found=Some(offset);}}found}
fn read_word_at(bytes:&[u8],offset:u64,width:usize,little:bool)->Option<u64>{let at=usize::try_from(offset).ok()?;read_word(bytes.get(at..at.checked_add(width)?)?,0,width,little)}
fn read_word(bytes:&[u8],at:usize,width:usize,little:bool)->Option<u64>{let raw=bytes.get(at..at.checked_add(width)?)?;let mut word=[0u8;8];if little{word[..width].copy_from_slice(raw);Some(u64::from_le_bytes(word))}else{word[8-width..].copy_from_slice(raw);Some(u64::from_be_bytes(word))}}
fn u16_at(bytes:&[u8],at:usize,little:bool)->Option<u16>{let raw=bytes.get(at..at.checked_add(2)?)?;Some(if little{u16::from_le_bytes([raw[0],raw[1]])}else{u16::from_be_bytes([raw[0],raw[1]])})}
fn u32_at(bytes:&[u8],at:usize,little:bool)->Option<u32>{let raw=bytes.get(at..at.checked_add(4)?)?;Some(if little{u32::from_le_bytes(raw.try_into().ok()?)}else{u32::from_be_bytes(raw.try_into().ok()?)})}
fn u64_at(bytes:&[u8],at:usize,little:bool)->Option<u64>{let raw=bytes.get(at..at.checked_add(8)?)?;Some(if little{u64::from_le_bytes(raw.try_into().ok()?)}else{u64::from_be_bytes(raw.try_into().ok()?)})}
fn i32_at(bytes:&[u8],at:usize,little:bool)->Option<i32>{u32_at(bytes,at,little).map(|value|value as i32)}
fn i64_at(bytes:&[u8],at:usize,little:bool)->Option<i64>{u64_at(bytes,at,little).map(|value|value as i64)}
fn c_string(bytes:&[u8],at:usize)->Option<String>{let rest=bytes.get(at..)?;let end=rest.iter().position(|byte|*byte==0).unwrap_or(rest.len());String::from_utf8(rest[..end].to_vec()).ok()}
fn c_string_fixed(bytes:&[u8])->String{let end=bytes.iter().position(|byte|*byte==0).unwrap_or(bytes.len());String::from_utf8_lossy(&bytes[..end]).into_owned()}
fn read_uleb(bytes:&[u8],index:&mut usize)->Option<u64>{let mut value=0u64;let mut shift=0;loop{let byte=*bytes.get(*index)?;*index+=1;value|=u64::from(byte&0x7f).checked_shl(shift)?;if byte&0x80==0{return Some(value);}shift+=7;if shift>=64{return None;}}}
fn relative_type(machine:u32)->u64{match machine{3=>8,40=>23,62=>8,183=>1027,21=>22,243=>3,_=>u64::MAX}}
fn elf_architecture(machine:u32)->Option<&'static str>{match machine{3=>Some("x86"),40=>Some("arm"),62=>Some("x86_64"),183=>Some("arm64"),_=>None}}
fn cpu_architecture(cpu:u32)->Option<&'static str>{match cpu&0x00ff_ffff{7=>if cpu&0x0100_0000!=0{Some("x86_64")}else{Some("x86")},12=>if cpu&0x0100_0000!=0{Some("arm64")}else{Some("arm")},_=>None}}
fn macho_magic(bytes:&[u8])->Option<(bool,bool,u32,i32,usize)>{let magic=bytes.get(0..4)?;let (little,wide)=match magic{[0xce,0xfa,0xed,0xfe]=>(true,false),[0xcf,0xfa,0xed,0xfe]=>(true,true),[0xfe,0xed,0xfa,0xce]=>(false,false),[0xfe,0xed,0xfa,0xcf]=>(false,true),_=>return None};let cpu=u32_at(bytes,4,little)?;let subtype=u32_at(bytes,8,little)? as i32;Some((little,wide,cpu,subtype,if wide{32}else{28}))}
fn fat_magic(bytes:&[u8])->Option<(bool,usize)>{match bytes.get(0..4)?{[0xca,0xfe,0xba,0xbe]=>Some((false,20)),[0xca,0xfe,0xba,0xbf]=>Some((false,32)),[0xbe,0xba,0xfe,0xca]=>Some((true,20)),[0xbf,0xba,0xfe,0xca]=>Some((true,32)),_=>None}}
fn hex(value:u64)->Json{Str(format!("0x{value:x}"))}
fn number(args:&Json,key:&str)->Option<u64>{args.get(key).ok().and_then(|value|match value{Num(raw)=>raw.parse().ok(),_=>None})}
fn standing()->Vec<String>{STANDING_LIMITATIONS.iter().map(|value|(*value).into()).collect()}
fn strings(values:Vec<String>)->Json{Arr(values.into_iter().map(Str).collect())}
fn object(fields:Vec<(&str,Json)>)->Json{Obj(fields.into_iter().map(|(key,value)|(key.into(),value)).collect())}
