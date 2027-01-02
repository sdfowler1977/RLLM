//! The WASM module container reader.
//!
//! A module is a magic number, a version word and a sequence of sections.
//! This reader walks every section, records each section's boundary, and
//! decodes the identity sections a decompiler needs: the type section
//! (signatures), the import section (imported functions, which occupy
//! function indices but have no body), the function section (the type index
//! of each defined function), the code section (where each body lives) and
//! the export section (exported names). The custom name section is decoded
//! when present so call sites can be named.
//!
//! The module version word is the gate for the multi-memory `memidx`
//! immediate: it is a version-2 feature, so the decoder reads a memidx only
//! when the version word is at least 2. This reader exposes the version so
//! the decoder can honour that gate.
//!
//! Sections this reader does not decode (table, memory, global, start,
//! element, data, data count) are counted, not silently dropped: each one is
//! recorded as a skipped section so the coverage report can say what was
//! passed over.
//!
//! The module is read in process; nothing is executed.
use crate::Result;
use super::leb::Reader;

/// A function type signature: parameter and result value types, as the raw
/// value-type bytes from the type section.
#[derive(Clone)]
pub struct FuncType {
    pub params: Vec<u8>,
    pub results: Vec<u8>,
}

/// An imported function. It occupies a function index but has no body; the
/// decompiler reports a call to it by its import name.
pub struct ImportedFunc {
    pub module: String,
    pub name: String,
    pub type_index: u32,
}

/// An export entry: a name bound to a function index.
pub struct Export {
    pub name: String,
    pub kind: u8,
    pub index: u32,
}

/// A section boundary as it was found in the file.
pub struct SectionRecord {
    pub id: u8,
    pub start: usize,
    pub end: usize,
}

/// A section this reader passed over without decoding.
pub struct Skipped {
    pub id: u8,
    pub size: usize,
}

/// The parsed module. `bytes` is borrowed from the caller's artifact so code
/// bodies can be sliced without copying.
pub struct Module<'a> {
    pub bytes: &'a [u8],
    pub version: u32,
    pub types: Vec<FuncType>,
    pub imports: Vec<ImportedFunc>,
    pub func_type_indices: Vec<u32>,
    pub code_bodies: Vec<(usize, usize)>,
    pub exports: Vec<Export>,
    pub func_names: Vec<Option<String>>,
    pub sections: Vec<SectionRecord>,
    pub skipped: Vec<Skipped>,
}

impl<'a> Module<'a> {
    /// The number of defined functions (the code section's count).
    pub fn defined_count(&self) -> usize {
        self.code_bodies.len()
    }

    /// Imported functions plus defined functions: the whole index space.
    pub fn total_functions(&self) -> usize {
        self.imports.len() + self.code_bodies.len()
    }

    /// The type index of defined function `i`, from the function section.
    pub fn type_index_of_defined(&self, i: usize) -> Option<u32> {
        self.func_type_indices.get(i).copied()
    }

    /// The body bytes of defined function `i`, sliced from the artifact.
    pub fn body_of_defined(&self, i: usize) -> Option<&'a [u8]> {
        let (offset, size) = *self.code_bodies.get(i)?;
        let end = offset.checked_add(size)?;
        self.bytes.get(offset..end)
    }

    /// The signature of a global function index (imports first, then defined).
    pub fn signature_of_global(&self, global: u32) -> Option<&FuncType> {
        let global = global as usize;
        if global < self.imports.len() {
            let type_index = self.imports[global].type_index as usize;
            return self.types.get(type_index);
        }
        let defined = global - self.imports.len();
        let type_index = self.type_index_of_defined(defined)? as usize;
        self.types.get(type_index)
    }

    /// The resolved display name of a global function index, if one exists.
    pub fn name_of_global(&self, global: u32) -> Option<&str> {
        self.func_names.get(global as usize)?.as_deref()
    }

    /// True when a global index names an imported function.
    pub fn is_import(&self, global: u32) -> bool {
        (global as usize) < self.imports.len()
    }
}

/// Name a raw value-type byte. Unknown bytes are reported, not guessed.
pub fn value_type_name(byte: u8) -> &'static str {
    match byte {
        0x7f => "i32",
        0x7e => "i64",
        0x7d => "f32",
        0x7c => "f64",
        0x7b => "v128",
        0x70 => "funcref",
        0x6f => "externref",
        0x6e => "anyref",
        0x6d => "eqref",
        0x6c => "i31ref",
        0x6b => "structref",
        0x6a => "arrayref",
        _ => "unknown",
    }
}

/// Render a signature as a compact WAT-like type string, e.g. `(i32) -> (i32)`.
pub fn signature_text(sig: &FuncType) -> String {
    let params: Vec<String> = sig.params.iter().map(|b| value_type_name(*b).to_owned()).collect();
    let results: Vec<String> = sig.results.iter().map(|b| value_type_name(*b).to_owned()).collect();
    format!("({}) -> ({})", params.join(", "), results.join(", "))
}

/// Parse a whole module from its artifact bytes.
pub fn parse<'a>(bytes: &'a [u8]) -> Result<Module<'a>> {
    if bytes.len() < 8 {
        return Err("A WASM module is shorter than its eight-byte header.".into());
    }
    if &bytes[0..4] != b"\0asm" {
        return Err("Not a WASM module: the magic number is absent.".into());
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut module = Module {
        bytes,
        version,
        types: Vec::new(),
        imports: Vec::new(),
        func_type_indices: Vec::new(),
        code_bodies: Vec::new(),
        exports: Vec::new(),
        func_names: Vec::new(),
        sections: Vec::new(),
        skipped: Vec::new(),
    };

    let mut reader = Reader::new(bytes);
    reader.at = 8;
    let mut name_pairs: Vec<(u32, String)> = Vec::new();

    while !reader.done() {
        let start = reader.at;
        let id = reader.byte()?;
        let size = reader.u32()? as usize;
        let payload_start = reader.at;
        let end = payload_start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| format!("Truncated WASM section {id} at byte {start}."))?;
        module.sections.push(SectionRecord { id, start, end });
        let payload = &bytes[payload_start..end];

        match id {
            0 => {
                let (names, matched) = parse_name_section(payload)?;
                if matched {
                    name_pairs = names;
                }
            }
            1 => module.types = parse_type_section(payload)?,
            2 => module.imports = parse_import_section(payload)?,
            3 => module.func_type_indices = parse_function_section(payload)?,
            7 => module.exports = parse_export_section(payload)?,
            10 => module.code_bodies = parse_code_section(payload, payload_start)?,
            _ => module.skipped.push(Skipped { id, size }),
        }
        reader.at = end;
    }

    // The name section indexes the whole function space (imports first). Build
    // the name table now that both counts are known.
    let total = module.imports.len() + module.code_bodies.len();
    let mut names: Vec<Option<String>> = (0..total).map(|_| None).collect();
    for (index, name) in name_pairs {
        if let Some(slot) = names.get_mut(index as usize) {
            *slot = Some(name);
        }
    }
    module.func_names = names;
    Ok(module)
}

fn parse_type_section(payload: &[u8]) -> Result<Vec<FuncType>> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    let mut types = Vec::new();
    for _ in 0..count {
        if reader.byte()? != 0x60 {
            return Err("An extended WASM type definition is not decoded.".into());
        }
        let params = read_value_types(&mut reader)?;
        let results = read_value_types(&mut reader)?;
        types.push(FuncType { params, results });
    }
    Ok(types)
}

fn read_value_types(reader: &mut Reader) -> Result<Vec<u8>> {
    let count = reader.u32()?;
    if count as usize > reader.rest() {
        return Err("A WASM value-type vector exceeds its section.".into());
    }
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        values.push(reader.byte()?);
    }
    Ok(values)
}

fn parse_function_section(payload: &[u8]) -> Result<Vec<u32>> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    if count as usize > reader.rest() {
        return Err("A WASM function vector exceeds its section.".into());
    }
    let mut indices = Vec::with_capacity(count as usize);
    for _ in 0..count {
        indices.push(reader.u32()?);
    }
    Ok(indices)
}

fn parse_import_section(payload: &[u8]) -> Result<Vec<ImportedFunc>> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    if count as usize > reader.rest() {
        return Err("A WASM import vector exceeds its section.".into());
    }
    let mut imports = Vec::new();
    for _ in 0..count {
        let module = reader.name()?;
        let name = reader.name()?;
        let kind = reader.byte()?;
        match kind {
            0 => {
                let type_index = reader.u32()?;
                imports.push(ImportedFunc { module, name, type_index });
            }
            1 => {
                let _element = reader.byte()?;
                read_limits(&mut reader)?;
            }
            2 => {
                read_limits(&mut reader)?;
            }
            3 => {
                let _value_type = reader.byte()?;
                let _mutable = reader.byte()?;
            }
            other => return Err(format!("Unknown WASM import kind {other}.")),
        }
    }
    Ok(imports)
}

fn read_limits(reader: &mut Reader) -> Result<()> {
    let flags = reader.u32()?;
    if flags & !1 != 0 {
        return Err("Extended WASM limits are not decoded.".into());
    }
    let _minimum = reader.u32()?;
    if flags & 1 != 0 {
        let _maximum = reader.u32()?;
    }
    Ok(())
}

fn parse_export_section(payload: &[u8]) -> Result<Vec<Export>> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    if count as usize > reader.rest() {
        return Err("A WASM export vector exceeds its section.".into());
    }
    let mut exports = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let name = reader.name()?;
        let kind = reader.byte()?;
        let index = reader.u32()?;
        exports.push(Export { name, kind, index });
    }
    Ok(exports)
}

fn parse_code_section(payload: &[u8], payload_start: usize) -> Result<Vec<(usize, usize)>> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    let mut bodies = Vec::new();
    for _ in 0..count {
        let size = reader.u32()? as usize;
        let offset = payload_start + reader.at;
        reader.bytes_at(size)?;
        bodies.push((offset, size));
    }
    Ok(bodies)
}

/// Decode the custom name section. Returns the function-name pairs and
/// whether this custom section was in fact the name section.
fn parse_name_section(payload: &[u8]) -> Result<(Vec<(u32, String)>, bool)> {
    let mut reader = Reader::new(payload);
    let section_name = reader.name()?;
    if section_name != "name" {
        return Ok((Vec::new(), false));
    }
    let mut pairs = Vec::new();
    while !reader.done() {
        let sub_id = reader.byte()?;
        let sub_size = reader.u32()? as usize;
        let sub_start = reader.at;
        let sub_end = sub_start
            .checked_add(sub_size)
            .filter(|end| *end <= payload.len())
            .ok_or("Truncated WASM name subsection.")?;
        if sub_id == 1 {
            let mut sub = Reader::new(&payload[sub_start..sub_end]);
            let count = sub.u32()?;
            for _ in 0..count {
                let index = sub.u32()?;
                let name = sub.name()?;
                pairs.push((index, name));
            }
        }
        reader.at = sub_end;
    }
    Ok((pairs, true))
}