use crate::{Json, JsonObject};
use std::fs;
use std::path::Path;

#[path = "../incremental_digest.rs"]
mod digest;

const LIMITATIONS: &[&str] = &[
    "Rows reproduce the PE import and delay-load directories; they do not establish that an import is bound, forwarded or reachable at runtime.",
    "Bound import snapshots, the import address table as loaded, and export-forward resolution in another DLL remain unobserved.",
];

#[derive(Clone, Copy)]
struct Directory {
    rva: u32,
    size: u32,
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
    bits: u8,
    wide: bool,
    image_base: u64,
    size_headers: u32,
    import: Option<Directory>,
    delay: Option<Directory>,
    sections: Vec<Section>,
}

pub fn project(arguments: &Json, tool_result: &Json) -> Result<Option<Json>, String> {
    let path = match arguments.get("path").ok().and_then(|value| value.text().ok()) {
        Some(path) => path,
        None => return Ok(None),
    };
    let fields = match tool_result {
        Json::Obj(fields) => fields,
        _ => return Ok(None),
    };
    let expected_hash = match fields.get("source_sha256") {
        Some(Json::Str(hash)) if hash.len() == 64 => hash.as_str(),
        _ => return Ok(None),
    };
    let expected_length = number(fields.get("source_length")).unwrap_or(u64::MAX);
    let limit = number(arguments.get("max_file_bytes").ok()).unwrap_or(67_108_864);
    let bytes = match fs::read(path) {
        Ok(bytes) if bytes.len() as u64 == expected_length && bytes.len() as u64 <= limit => bytes,
        _ => return Ok(None),
    };
    let mut hasher = digest::Digest::new();
    hasher.update(&bytes)?;
    if hasher.finish() != expected_hash {
        return Ok(None);
    }
    let image = match Image::parse(&bytes) {
        Some(image) => image,
        None => return Ok(None),
    };
    let max_dlls = number(arguments.get("max_dlls").ok()).unwrap_or(256) as usize;
    let max_functions = number(arguments.get("max_functions").ok()).unwrap_or(8192) as usize;
    let normalized = match image.normalize(path, &bytes, max_dlls, max_functions) {
        Some(value) => value,
        None => return Ok(None),
    };
    let identity = object(vec![
        ("kind", Json::Str("file".into())),
        ("sha256", Json::Str(expected_hash.into())),
        ("selection", Json::Null),
        ("format", Json::Str("pe".into())),
        // The Evidence subject architecture must be one of the canonical
        // subject-schema names (x86, x86_64, arm, arm64, ...) or null, not the
        // display label used in normalized_result (e.g. "x64").
        ("architecture", subject_architecture(image.machine)),
    ]);
    let subject = object(vec![
        ("identity", identity),
        ("name", Json::Str(file_name(path))),
        ("local_path", Json::Str(path.into())),
    ]);
    let provider = object(vec![
        ("id", Json::Str("rea-pe-imports".into())),
        ("name", Json::Str("REA PE import parser".into())),
        ("version", Json::Str("1".into())),
    ]);
    let mut record = crate::evidence_bundle::create_evidence_record(
        subject,
        provider,
        "rea.analysis",
        "inspect_pe_imports",
        arguments.clone(),
        Json::Null,
        normalized,
        "observed",
        "shipped-artifact",
        Json::Null,
        LIMITATIONS.iter().map(|item| (*item).to_owned()).collect(),
    )?;
    let locations = image.top_locations(path);
    let Json::Obj(record_fields) = &mut record else {
        return Ok(None);
    };
    record_fields.insert("locations".into(), Json::Arr(locations));
    record_fields.insert("caller_input_path".into(), Json::Str(path.into()));
    refresh_id(&mut record)?;
    Ok(Some(super::results::reorder_record(record)?))
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(0..2)? != b"MZ" {
            return None;
        }
        let pe_offset = u32_at(bytes, 0x3c)? as usize;
        if bytes.get(pe_offset..pe_offset + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe_offset.checked_add(4)?;
        let machine = u16_at(bytes, coff)?;
        let section_count = u16_at(bytes, coff + 2)? as usize;
        let optional_size = u16_at(bytes, coff + 16)? as usize;
        let optional = coff.checked_add(20)?;
        let magic = u16_at(bytes, optional)?;
        let (wide, bits, directory_start, directory_count_offset, image_base) = match magic {
            0x10b => (false, 32, 96usize, 92usize, u32_at(bytes, optional + 28)? as u64),
            0x20b => (true, 64, 112usize, 108usize, u64_at(bytes, optional + 24)?),
            _ => return None,
        };
        let size_headers = u32_at(bytes, optional + 60)?;
        let declared_directories = u32_at(bytes, optional + directory_count_offset)? as usize;
        let available_directories = optional_size.saturating_sub(directory_start) / 8;
        let directory_count = declared_directories.min(available_directories);
        let directory = |index: usize| -> Option<Directory> {
            if index >= directory_count {
                return None;
            }
            let at = optional.checked_add(directory_start.checked_add(index.checked_mul(8)?)?)?;
            let rva = u32_at(bytes, at)?;
            let size = u32_at(bytes, at + 4)?;
            (rva != 0).then_some(Directory { rva, size })
        };
        let section_table = optional.checked_add(optional_size)?;
        let mut sections = Vec::new();
        if section_table.checked_add(section_count.checked_mul(40)?)? > bytes.len() {
            return None;
        }
        for index in 0..section_count {
            let at = section_table + index * 40;
            sections.push(Section {
                virtual_size: u32_at(bytes, at + 8)?,
                virtual_address: u32_at(bytes, at + 12)?,
                raw_size: u32_at(bytes, at + 16)?,
                raw_pointer: u32_at(bytes, at + 20)?,
            });
        }
        Some(Self {
            bytes,
            machine,
            bits,
            wide,
            image_base,
            size_headers,
            import: directory(1),
            delay: directory(13),
            sections,
        })
    }

    fn normalize(&self, path: &str, bytes: &[u8], max_dlls: usize, max_functions: usize) -> Option<Json> {
        let word = if self.wide { 8u32 } else { 4u32 };
        let mut examined_dlls = 0usize;
        let mut function_total = 0usize;
        let mut import_functions = 0usize;
        let mut delay_functions = 0usize;
        let mut imports = Vec::new();
        let mut delay_imports = Vec::new();
        let import_directory = self.parse_import_directory(
            self.import,
            false,
            word,
            max_dlls,
            max_functions,
            &mut examined_dlls,
            &mut function_total,
            &mut import_functions,
            &mut imports,
        )?;
        let delay_directory = self.parse_import_directory(
            self.delay,
            true,
            word,
            max_dlls,
            max_functions,
            &mut examined_dlls,
            &mut function_total,
            &mut delay_functions,
            &mut delay_imports,
        )?;
        let imphash = imphash(&imports);
        Some(object(vec![
            ("artifact", object(vec![
                ("path", Json::Str(path.into())),
                ("sha256", Json::Str(sha256(bytes)?)),
                ("bytes", Json::Num(bytes.len().to_string())),
            ])),
            ("format", Json::Str(if self.wide { "pe32-plus" } else { "pe32" }.into())),
            ("machine", Json::Num(self.machine.to_string())),
            ("bits", Json::Num(self.bits.to_string())),
            ("architecture", Json::Str(architecture(self.machine).into())),
            ("import_directory", import_directory),
            ("delay_import_directory", delay_directory),
            ("imports", Json::Arr(imports)),
            ("delay_imports", Json::Arr(delay_imports)),
            ("imphash", imphash),
            ("coverage", object(vec![
                ("status", Json::Str("complete".into())),
                ("reason", Json::Null),
                ("examined_dlls", Json::Num(examined_dlls.to_string())),
                ("imports", Json::Num(import_functions.to_string())),
                ("delay_imports", Json::Num(delay_functions.to_string())),
            ])),
            ("issues", Json::Arr(Vec::new())),
            ("limitations", Json::Arr(LIMITATIONS.iter().map(|value| Json::Str((*value).into())).collect())),
        ]))
    }

    fn parse_import_directory(
        &self,
        directory: Option<Directory>,
        delay: bool,
        word: u32,
        max_dlls: usize,
        max_functions: usize,
        examined_dlls: &mut usize,
        function_total: &mut usize,
        function_count: &mut usize,
        output: &mut Vec<Json>,
    ) -> Option<Json> {
        let Some(directory) = directory else {
            return Some(Json::Null);
        };
        let descriptor_size = if delay { 32u32 } else { 20u32 };
        let mut index = 0usize;
        while (index as u64).checked_mul(descriptor_size as u64)? < directory.size as u64 {
            let descriptor_rva = directory.rva.checked_add((index as u32).checked_mul(descriptor_size)?)?;
            let descriptor_offset = self.rva_offset(descriptor_rva, descriptor_size)?;
            let d = self.bytes.get(descriptor_offset..descriptor_offset + descriptor_size as usize)?;
            if d.iter().all(|byte| *byte == 0) {
                break;
            }
            *examined_dlls = examined_dlls.checked_add(1)?;
            if *examined_dlls > max_dlls {
                return None;
            }
            if delay {
                let attributes = u32_at(d, 0)?;
                let mut name_rva = u32_at(d, 4)?;
                let mut module_handle_rva = u32_at(d, 8)?;
                let mut iat_rva = u32_at(d, 12)?;
                let mut int_rva = u32_at(d, 16)?;
                let mut bound_rva = u32_at(d, 20)?;
                let mut unload_rva = u32_at(d, 24)?;
                if attributes & 1 == 0 {
                    name_rva = va_to_rva(self.image_base, name_rva as u64)?;
                    module_handle_rva = va_to_rva(self.image_base, module_handle_rva as u64)?;
                    iat_rva = va_to_rva(self.image_base, iat_rva as u64)?;
                    int_rva = va_to_rva(self.image_base, int_rva as u64)?;
                    bound_rva = va_to_rva(self.image_base, bound_rva as u64)?;
                    unload_rva = va_to_rva(self.image_base, unload_rva as u64)?;
                }
                let name = self.c_string_rva(name_rva)?;
                let functions = self.read_functions(int_rva, iat_rva, word, max_functions, function_total)?;
                *function_count = function_count.checked_add(functions.len())?;
                output.push(object(vec![
                    ("index", Json::Num(index.to_string())),
                    ("name", Json::Str(name)),
                    ("name_rva", Json::Num(name_rva.to_string())),
                    ("attributes", Json::Num(attributes.to_string())),
                    ("import_address_table_rva", Json::Num(iat_rva.to_string())),
                    ("import_name_table_rva", Json::Num(int_rva.to_string())),
                    ("bound_import_rva", Json::Num(bound_rva.to_string())),
                    ("unload_information_table_rva", Json::Num(unload_rva.to_string())),
                    ("module_handle_rva", Json::Num(module_handle_rva.to_string())),
                    ("time_date_stamp", Json::Num(u32_at(d, 28)?.to_string())),
                    ("location", location(descriptor_offset as u64, descriptor_size as u64)),
                    ("functions", Json::Arr(functions)),
                ]));
            } else {
                let original_first_thunk = u32_at(d, 0)?;
                let time_date_stamp = u32_at(d, 4)?;
                let forwarder_chain = u32_at(d, 8)?;
                let name_rva = u32_at(d, 12)?;
                let first_thunk = u32_at(d, 16)?;
                let lookup = if original_first_thunk == 0 { first_thunk } else { original_first_thunk };
                let name = self.c_string_rva(name_rva)?;
                let functions = self.read_functions(lookup, first_thunk, word, max_functions, function_total)?;
                *function_count = function_count.checked_add(functions.len())?;
                output.push(object(vec![
                    ("index", Json::Num(index.to_string())),
                    ("name", Json::Str(name)),
                    ("name_rva", Json::Num(name_rva.to_string())),
                    ("original_first_thunk_rva", Json::Num(original_first_thunk.to_string())),
                    ("first_thunk_rva", Json::Num(first_thunk.to_string())),
                    ("time_date_stamp", Json::Num(time_date_stamp.to_string())),
                    ("forwarder_chain", Json::Num(forwarder_chain.to_string())),
                    ("location", location(descriptor_offset as u64, descriptor_size as u64)),
                    ("functions", Json::Arr(functions)),
                ]));
            }
            index += 1;
        }
        let directory_location = self.rva_offset(directory.rva, directory.size)
            .map(|offset| vec![location(offset as u64, directory.size as u64)])
            .unwrap_or_default();
        Some(object(vec![
            ("rva", Json::Num(directory.rva.to_string())),
            ("size", Json::Num(directory.size.to_string())),
            ("locations", Json::Arr(directory_location)),
        ]))
    }

    fn read_functions(
        &self,
        lookup: u32,
        address_table: u32,
        word: u32,
        max_functions: usize,
        function_total: &mut usize,
    ) -> Option<Vec<Json>> {
        if lookup == 0 || address_table == 0 {
            return Some(Vec::new());
        }
        let ordinal_flag = if self.wide { 1u64 << 63 } else { 1u64 << 31 };
        let mut functions = Vec::new();
        for index in 0..max_functions {
            let delta = (index as u32).checked_mul(word)?;
            let lookup_rva = lookup.checked_add(delta)?;
            let lookup_offset = self.rva_offset(lookup_rva, word)?;
            let value = if self.wide {
                u64_at(self.bytes, lookup_offset)?
            } else {
                u32_at(self.bytes, lookup_offset)? as u64
            };
            if value == 0 {
                return Some(functions);
            }
            *function_total = function_total.checked_add(1)?;
            if *function_total > max_functions {
                return None;
            }
            let (hint, name, ordinal) = if value & ordinal_flag != 0 {
                (Json::Null, Json::Null, Json::Num((value & 0xffff).to_string()))
            } else {
                let name_rva = u32::try_from(value).ok()?;
                let hint_offset = self.rva_offset(name_rva, 2)?;
                let hint = u16_at(self.bytes, hint_offset)?;
                let function_name = self.c_string_rva(name_rva.checked_add(2)?)?;
                (Json::Num(hint.to_string()), Json::Str(function_name), Json::Null)
            };
            functions.push(object(vec![
                ("hint", hint),
                ("name", name),
                ("ordinal", ordinal),
                ("ilt_rva", Json::Num(lookup_rva.to_string())),
                ("iat_rva", Json::Num(address_table.checked_add(delta)?.to_string())),
                ("thunk_hex", Json::Str(format!("{value:x}"))),
            ]));
        }
        None
    }

    fn c_string_rva(&self, rva: u32) -> Option<String> {
        let mut bytes = Vec::new();
        for index in 0..512u32 {
            let offset = self.rva_offset(rva.checked_add(index)?, 1)?;
            let byte = *self.bytes.get(offset)?;
            if byte == 0 {
                return String::from_utf8(bytes).ok();
            }
            bytes.push(byte);
        }
        None
    }

    fn rva_offset(&self, rva: u32, length: u32) -> Option<usize> {
        let end = rva.checked_add(length)?;
        if end <= self.size_headers {
            let start = rva as usize;
            return start.checked_add(length as usize).filter(|end| *end <= self.bytes.len()).map(|_| start);
        }
        for section in &self.sections {
            let section_end = section.virtual_address.checked_add(section.virtual_size.max(section.raw_size))?;
            if rva < section.virtual_address || end > section_end {
                continue;
            }
            let offset_in_section = rva - section.virtual_address;
            if offset_in_section.checked_add(length)? > section.raw_size {
                return None;
            }
            let offset = section.raw_pointer.checked_add(offset_in_section)? as usize;
            return offset.checked_add(length as usize).filter(|end| *end <= self.bytes.len()).map(|_| offset);
        }
        None
    }

    fn top_locations(&self, path: &str) -> Vec<Json> {
        let mut result = vec![object(vec![
            ("kind", Json::Str("artifact-path".into())),
            ("path", Json::Str(path.into())),
        ])];
        for directory in [self.import, self.delay].into_iter().flatten() {
            if let Some(offset) = self.rva_offset(directory.rva, directory.size) {
                result.push(object(vec![
                    ("kind", Json::Str("file-offset-range".into())),
                    ("start", Json::Num(offset.to_string())),
                    ("end", Json::Num((offset as u64 + directory.size as u64).to_string())),
                ]));
            }
        }
        result
    }
}

fn refresh_id(record: &mut Json) -> Result<(), String> {
    let Json::Obj(fields) = record else {
        return Err("Evidence projection did not produce an object".into());
    };
    let subject_identity = fields.get("subject")
        .and_then(|subject| subject.get("identity").ok())
        .cloned()
        .ok_or("Evidence subject has no identity")?;
    let mut semantic = JsonObject::new();
    semantic.insert("subject".into(), subject_identity);
    for key in [
        "provider", "analysis_profile", "predicate_type", "operation", "parameters",
        "raw_result", "normalized_result", "confidence", "authority", "environment",
        "limitations", "relationship_coverage", "locations", "evidence_links",
    ] {
        semantic.insert(key.into(), fields.get(key).cloned().ok_or("Evidence record is incomplete")?);
    }
    let digest = crate::evidence_bundle::digest_json(&Json::Obj(semantic))?;
    fields.insert("evidence_id".into(), Json::Str(format!("ev_{digest}")));
    Ok(())
}

/// Canonical Evidence-subject architecture name for a PE machine, or Json::Null
/// when the machine is not one the subject schema enumerates. Kept separate
/// from architecture() so normalized_result display labels never leak into the
/// validated subject identity.
fn subject_architecture(machine: u16) -> Json {
    match machine {
        0x014c => Json::Str("x86".into()),
        0x8664 => Json::Str("x86_64".into()),
        0xaa64 | 0xa641 => Json::Str("arm64".into()),
        0x01c0 | 0x01c2 | 0x01c4 => Json::Str("arm".into()),
        _ => Json::Null,
    }
}

fn architecture(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x64",
        0xaa64 | 0xa641 => "arm64",
        0x01c0 => "arm",
        0x01c2 => "thumb",
        0x01c4 => "armv7",
        _ => "unknown",
    }
}

fn imphash(imports: &[Json]) -> Json {
    let mut parts = Vec::new();
    for dll in imports {
        let name = dll.get("name").ok().and_then(|value| value.text().ok()).unwrap_or("");
        let mut library = name.to_ascii_lowercase();
        for extension in [".dll", ".sys", ".ocx"] {
            if library.ends_with(extension) {
                library.truncate(library.len() - extension.len());
                break;
            }
        }
        let functions = dll.get("functions").ok().and_then(|value| value.array().ok()).cloned().unwrap_or_default();
        for function in functions {
            let name = function.get("name").ok().and_then(|value| value.text().ok())
                .map(str::to_owned)
                .or_else(|| function.get("ordinal").ok().and_then(|value| number(Some(value))).map(|ordinal| format!("ord{ordinal}")))
                .unwrap_or_default();
            parts.push(format!("{library}.{}", name.to_ascii_lowercase()));
        }
    }
    object(vec![
        ("algorithm", Json::Str("pefile".into())),
        ("md5", Json::Str(md5_hex(parts.join(",").as_bytes()))),
        ("reason", Json::Null),
    ])
}

fn md5_hex(input: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21,
    ];
    let mut message = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 { message.push(0); }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for block in message.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
        }
        let [mut a, mut b, mut c, mut d] = state;
        for index in 0..64 {
            let (mut function, word_index) = if index < 16 {
                ((b & c) | (!b & d), index)
            } else if index < 32 {
                ((d & b) | (!d & c), (5 * index + 1) % 16)
            } else if index < 48 {
                (b ^ c ^ d, (3 * index + 5) % 16)
            } else {
                (c ^ (b | !d), (7 * index) % 16)
            };
            let constant = ((index as f64 + 1.0).sin().abs() * 4_294_967_296.0).floor() as u32;
            function = function.wrapping_add(a).wrapping_add(constant).wrapping_add(words[word_index]);
            let next = b.wrapping_add(function.rotate_left(SHIFTS[index]));
            a = d;
            d = c;
            c = b;
            b = next;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    state.iter().map(|word| word.to_le_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>()).collect()
}

fn va_to_rva(image_base: u64, value: u64) -> Option<u32> {
    u32::try_from(value.checked_sub(image_base)?).ok()
}

fn number(value: Option<&Json>) -> Option<u64> {
    match value? {
        Json::Num(value) => value.parse().ok(),
        Json::Str(value) => value.parse().ok(),
        _ => None,
    }
}

fn sha256(bytes: &[u8]) -> Option<String> {
    let mut digest = digest::Digest::new();
    digest.update(bytes).ok()?;
    Some(digest.finish())
}

fn file_name(path: &str) -> String {
    Path::new(path).file_name().and_then(|value| value.to_str()).unwrap_or(path).to_owned()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?))
}

fn location(offset: u64, bytes: u64) -> Json {
    object(vec![
        ("offset", Json::Num(offset.to_string())),
        ("bytes", Json::Num(bytes.to_string())),
    ])
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields {
        object.insert(key.into(), value);
    }
    Json::Obj(object)
}
