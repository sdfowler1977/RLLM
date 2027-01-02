//! Bounded FOR1/BEAM reader. Matches the original chunk, atom, and table walk.
use crate::{
    obj, s,
    Json::{self, Arr, Null, Num},
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const FILE_MAX: u64 = 536_870_912;
const CHUNK_MAX: u64 = 256;
const ATOM_MAX: u64 = 65_536;
const TABLE_ROWS: u64 = 65_536;

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    strict_keys(args, &["path", "max_file_bytes", "max_chunks", "max_atoms"])?;
    let path = required_text(args, "path")?;
    let max_file = optional_u64(args, "max_file_bytes", 64 * 1024 * 1024, 16, FILE_MAX)?;
    let max_chunks = optional_u64(args, "max_chunks", 64, 1, CHUNK_MAX)? as usize;
    let max_atoms = optional_u64(args, "max_atoms", 4096, 1, ATOM_MAX)? as usize;
    let bytes = read_bounded(&path, max_file)?;
    let digest = crate::plist::sha256(&bytes);
    let parameters = obj(vec![
        ("path", s(&path)),
        ("max_file_bytes", n(max_file)),
        ("max_chunks", n(max_chunks as u64)),
        ("max_atoms", n(max_atoms as u64)),
    ]);
    let artifact = obj(vec![
        ("path", s(&path)),
        ("sha256", s(&digest)),
        ("bytes", n(bytes.len() as u64)),
    ]);
    let report = parse_beam(&bytes, artifact, max_chunks, max_atoms)?;
    let limitations = string_list(report.get("limitations").unwrap_or(&Arr(Vec::new())));
    let form = report.get("form")?;
    let location = form.get("location")?;
    let start = json_u64(location.get("offset")?)?;
    let size = json_u64(location.get("bytes")?)?;
    let end = start.checked_add(size).ok_or_else(|| "BEAM form range overflows.".to_string())?;
    let locations = vec![
        obj(vec![("kind", s("artifact-path")), ("path", s(&path))]),
        obj(vec![("kind", s("file-offset-range")), ("start", n(start)), ("end", n(end))]),
    ];
    Ok(evidence(&path, &digest, parameters, report, limitations, locations))
}

fn parse_beam(bytes: &[u8], artifact: Json, max_chunks: usize, max_atoms: usize) -> Result<Json, String> {
    require_range(bytes.len(), 0, 12)?;
    if &bytes[0..4] != b"FOR1" {
        return Err("Expected a FOR1 IFF container.".into());
    }
    let form_size = u32be(bytes, 4) as usize;
    if form_size < 4 {
        return Err("BEAM form size is shorter than the BEAM tag.".into());
    }
    require_range(bytes.len(), 8, form_size)?;
    if &bytes[8..12] != b"BEAM" {
        return Err("Expected a BEAM form type.".into());
    }
    let form_end = 8 + form_size;
    let mut chunks = Vec::new();
    let mut payloads: HashMap<String, (usize, usize, usize)> = HashMap::new();
    let mut at = 12usize;
    while at < form_end {
        if form_end - at < 8 {
            return Err("BEAM chunk header is truncated.".into());
        }
        let size = u32be(bytes, at + 4) as usize;
        let payload_offset = at + 8;
        if size > form_end - payload_offset {
            return Err("BEAM chunk payload exceeds the form.".into());
        }
        let pad = (4 - (size % 4)) % 4;
        let padded = payload_offset + size + pad;
        if padded > form_end {
            return Err("BEAM chunk padding exceeds the form.".into());
        }
        if chunks.len() >= max_chunks {
            return Err(format!("BEAM form exceeds the {max_chunks}-chunk budget."));
        }
        let name = latin1(&bytes[at..at + 4]);
        let payload = &bytes[payload_offset..payload_offset + size];
        chunks.push(obj(vec![
            ("index", n(chunks.len() as u64)),
            ("name", s(&name)),
            ("location", range(at, padded - at)),
            ("payload", obj(vec![
                ("location", range(payload_offset, size)),
                ("bytes", n(size as u64)),
                ("sha256", s(&crate::plist::sha256(payload))),
            ])),
        ]));
        payloads.insert(name, (payload_offset, size, at));
        at = padded;
    }
    let utf8_chunk = payloads.get("AtU8").copied();
    let legacy_chunk = payloads.get("Atom").copied();
    let use_utf8 = match utf8_chunk {
        Some((_, length, _)) => length > 0 || legacy_chunk.is_none(),
        None => false,
    };
    let atom_format = if use_utf8 {
        Some("AtU8")
    } else if legacy_chunk.is_some() {
        Some("Atom")
    } else {
        None
    };
    let atom_chunk = if use_utf8 { utf8_chunk } else { legacy_chunk };
    let atom_encoding = match atom_format {
        Some("AtU8") => Some("utf8"),
        Some("Atom") => Some("latin1"),
        _ => None,
    };
    let atom_table = match (atom_chunk, atom_format) {
        (Some((offset, length, _)), Some(format)) => Some(parse_atoms(&bytes[offset..offset + length], max_atoms, format)?),
        _ => None,
    };
    let atoms = atom_table.as_ref().map(|table| table.atoms.clone());
    let export_table = table_of(&payloads, bytes, "ExpT", 3, "export")?;
    let import_table = table_of(&payloads, bytes, "ImpT", 3, "import")?;
    let lambda_table = match payloads.get("FunT").copied() {
        Some((_, 0, _)) => None,
        Some((offset, length, _)) => Some(frame_rows(&bytes[offset..offset + length], 6, "lambda")?),
        None => None,
    };
    let table_rows = export_table.as_ref().map(|table| table.count).unwrap_or(0)
        + import_table.as_ref().map(|table| table.count).unwrap_or(0)
        + lambda_table.as_ref().map(|table| table.count).unwrap_or(0);
    if table_rows > TABLE_ROWS as usize {
        return Err(format!("BEAM tables exceed the {TABLE_ROWS}-row budget."));
    }
    let exports = export_table.as_ref().map(|table| map_exports(&table.rows, atoms.as_deref()));
    let imports = import_table.as_ref().map(|table| map_imports(&table.rows, atoms.as_deref()));
    let lambdas = lambda_table.as_ref().map(|table| map_lambdas(&table.rows, atoms.as_deref()));
    let code = match payloads.get("Code").copied() {
        Some((offset, length, chunk_at)) => Some(parse_code(&bytes[offset..offset + length], chunk_at)?),
        None => None,
    };
    let module = atoms.as_ref().and_then(|rows| rows.first()).and_then(|row| row.get("name").ok()).and_then(|item| item.text().ok()).map(str::to_owned);
    let trailing = bytes.len() - form_end;
    let mut unexamined = Vec::new();
    if trailing > 0 {
        let noun = if trailing == 1 { "byte was" } else { "bytes were" };
        unexamined.push(format!("The declared FOR1 form ends at offset {form_end}; {trailing} trailing {noun} not examined."));
    }
    for (name, extra) in [
        (atom_format, atom_table.as_ref().map(|table| table.trailing).unwrap_or(0)),
        (Some("ExpT"), export_table.as_ref().map(|table| table.trailing).unwrap_or(0)),
        (Some("ImpT"), import_table.as_ref().map(|table| table.trailing).unwrap_or(0)),
        (Some("FunT"), lambda_table.as_ref().map(|table| table.trailing).unwrap_or(0)),
    ] {
        if extra > 0 {
            if let Some(name) = name {
                let noun = if extra == 1 { "byte that was" } else { "bytes that were" };
                unexamined.push(format!("The selected {name} table has {extra} trailing {noun} not examined."));
            }
        }
    }
    let mut limitations = vec![
        "This workflow does not execute BEAM bytecode, inflate LitT literals, or decode Attr/CInf external-term payloads.".to_string(),
        "Atom names are structural table entries; they do not authenticate the originating compiler or module checksum.".to_string(),
    ];
    limitations.extend(unexamined.iter().cloned());
    let examined_chunks = chunks.len() as u64;
    let atom_rows = atom_table.as_ref().map(|table| table.atoms.len()).unwrap_or(0) as u64;
    Ok(obj(vec![
        ("artifact", artifact),
        ("form", obj(vec![("location", range(0, form_end)), ("size", n(form_size as u64))])),
        ("chunks", Arr(chunks)),
        ("atoms", atoms.map(Arr).unwrap_or(Null)),
        ("atom_encoding", atom_encoding.map(s).unwrap_or(Null)),
        ("exports", exports.map(Arr).unwrap_or(Null)),
        ("imports", imports.map(Arr).unwrap_or(Null)),
        ("lambdas", lambdas.map(Arr).unwrap_or(Null)),
        ("code", code.unwrap_or(Null)),
        ("module", module.map(|name| s(&name)).unwrap_or(Null)),
        ("coverage", obj(vec![
            ("status", s(if unexamined.is_empty() { "complete" } else { "partial" })),
            ("examined_chunks", n(examined_chunks)),
            ("atoms", n(atom_rows)),
            ("trailing_bytes", n(trailing as u64)),
        ])),
        ("limitations", strings(limitations)),
    ]))
}

struct AtomTable {
    atoms: Vec<Json>,
    trailing: usize,
}

struct RowTable {
    count: usize,
    rows: Vec<[u32; 6]>,
    trailing: usize,
}

fn parse_atoms(payload: &[u8], max_atoms: usize, format: &str) -> Result<AtomTable, String> {
    if payload.len() < 4 {
        return Err("BEAM atom table is truncated.".into());
    }
    let raw = u32be(payload, 0);
    let (compact, count) = if format == "AtU8" {
        let declared = raw as i32;
        if declared < 0 {
            (true, (-(declared as i64)) as u64)
        } else {
            (false, declared as u64)
        }
    } else {
        (false, raw as u64)
    };
    if count > payload.len().saturating_sub(4) as u64 {
        return Err("BEAM atom table is truncated.".into());
    }
    let over_budget = count > max_atoms as u64;
    let examined = count.min(max_atoms as u64);
    let mut atoms = Vec::new();
    let mut at = 4usize;
    let mut index = 1u64;
    while index <= examined {
        let (length, next) = atom_length(payload, at, compact)?;
        let reserved = (count as i64) - (index as i64);
        let rhs = (payload.len() as i64) - (next as i64) - reserved;
        if (length as i64) > rhs {
            return Err("BEAM atom table is truncated.".into());
        }
        let end = next + length;
        if !over_budget {
            let name_bytes = &payload[next..end];
            let name = if format == "AtU8" {
                std::str::from_utf8(name_bytes).map(|text| text.to_string()).map_err(|_| "BEAM atom name is not valid UTF-8.".to_string())?
            } else {
                latin1(name_bytes)
            };
            atoms.push(obj(vec![("index", n(index)), ("name", s(&name))]));
        }
        at = end;
        index += 1;
    }
    if over_budget {
        return Err(format!("BEAM atom table exceeds the {max_atoms}-atom budget."));
    }
    Ok(AtomTable { atoms, trailing: payload.len() - at })
}

fn atom_length(payload: &[u8], at: usize, compact: bool) -> Result<(usize, usize), String> {
    if at >= payload.len() {
        return Err("BEAM atom table is truncated.".into());
    }
    if !compact {
        return Ok((payload[at] as usize, at + 1));
    }
    let (value, next) = compact_unsigned(payload, at)?;
    if value > (payload.len() - next) as u64 {
        return Err("BEAM atom table is truncated.".into());
    }
    Ok((value as usize, next))
}

fn compact_unsigned(payload: &[u8], at: usize) -> Result<(u64, usize), String> {
    let mut cursor = at;
    if cursor >= payload.len() {
        return Err("BEAM atom table is truncated.".into());
    }
    let first = payload[cursor];
    if first & 0x07 != 0 {
        return Err("BEAM atom length is not a u tag.".into());
    }
    if first & 0x08 == 0 {
        return Ok(((first >> 4) as u64, cursor + 1));
    }
    if first & 0x10 == 0 {
        if cursor + 1 >= payload.len() {
            return Err("BEAM atom table is truncated.".into());
        }
        let value = (((first >> 5) as u64) << 8) | payload[cursor + 1] as u64;
        return Ok((value, cursor + 2));
    }
    let byte_count_code = first >> 5;
    cursor += 1;
    if byte_count_code == 7 {
        return Err("BEAM atom length encoding overflows.".into());
    }
    let byte_count = byte_count_code as usize + 2;
    let value = read_compact_bytes(payload, cursor, byte_count)?;
    Ok((value, cursor + byte_count))
}

fn read_compact_bytes(payload: &[u8], at: usize, byte_count: usize) -> Result<u64, String> {
    if byte_count > payload.len().saturating_sub(at) {
        return Err("BEAM atom table is truncated.".into());
    }
    let max_value: u128 = 9_223_372_036_854_775_807;
    let mut value: u128 = 0;
    for index in 0..byte_count {
        let byte = payload[at + index] as u128;
        if value > (max_value - byte) >> 8 {
            return Err("BEAM atom length encoding overflows.".into());
        }
        value = (value << 8) | byte;
    }
    Ok(value as u64)
}

fn table_of(payloads: &HashMap<String, (usize, usize, usize)>, bytes: &[u8], name: &str, width: usize, label: &str) -> Result<Option<RowTable>, String> {
    match payloads.get(name).copied() {
        Some((offset, length, _)) => Ok(Some(frame_rows(&bytes[offset..offset + length], width, label)?)),
        None => Ok(None),
    }
}

fn frame_rows(payload: &[u8], width: usize, label: &str) -> Result<RowTable, String> {
    if payload.len() < 4 {
        return Err(format!("BEAM {label} table is truncated."));
    }
    let count = u32be(payload, 0) as usize;
    let row_bytes = width * 4;
    let bytes_read = 4usize.checked_add(count.checked_mul(row_bytes).ok_or_else(|| format!("BEAM {label} table is truncated."))?)
        .ok_or_else(|| format!("BEAM {label} table is truncated."))?;
    if bytes_read > payload.len() {
        return Err(format!("BEAM {label} table is truncated."));
    }
    let mut rows = Vec::with_capacity(count);
    for index in 0..count {
        let start = 4 + index * row_bytes;
        let mut row = [0u32; 6];
        for field in 0..width {
            row[field] = u32be(payload, start + field * 4);
        }
        rows.push(row);
    }
    Ok(RowTable { count, rows, trailing: payload.len() - bytes_read })
}

fn parse_code(payload: &[u8], chunk_offset: usize) -> Result<Json, String> {
    if payload.len() < 20 {
        return Err("BEAM Code chunk is truncated.".into());
    }
    let info_size = u32be(payload, 0) as usize;
    if info_size < 16 || info_size > payload.len() - 4 {
        return Err("BEAM Code header size is invalid.".into());
    }
    let instructions_offset = 4 + info_size;
    Ok(obj(vec![
        ("instruction_set", n(u32be(payload, 4) as u64)),
        ("opcode_max", n(u32be(payload, 8) as u64)),
        ("labels", n(u32be(payload, 12) as u64)),
        ("functions", n(u32be(payload, 16) as u64)),
        ("extra_header_bytes", n((info_size - 16) as u64)),
        ("instructions", range(chunk_offset + 8 + instructions_offset, payload.len() - instructions_offset)),
    ]))
}

fn atom_at(atoms: Option<&[Json]>, index: u32) -> Json {
    if atoms.is_none() || index < 1 {
        return Null;
    }
    atoms.and_then(|rows| rows.get(index as usize - 1)).and_then(|row| row.get("name").ok()).cloned().unwrap_or(Null)
}

fn map_exports(rows: &[[u32; 6]], atoms: Option<&[Json]>) -> Vec<Json> {
    rows.iter().map(|row| obj(vec![
        ("function_index", n(row[0] as u64)),
        ("function", atom_at(atoms, row[0])),
        ("arity", n(row[1] as u64)),
        ("label", n(row[2] as u64)),
    ])).collect()
}

fn map_imports(rows: &[[u32; 6]], atoms: Option<&[Json]>) -> Vec<Json> {
    rows.iter().map(|row| obj(vec![
        ("module_index", n(row[0] as u64)),
        ("module", atom_at(atoms, row[0])),
        ("function_index", n(row[1] as u64)),
        ("function", atom_at(atoms, row[1])),
        ("arity", n(row[2] as u64)),
    ])).collect()
}

fn map_lambdas(rows: &[[u32; 6]], atoms: Option<&[Json]>) -> Vec<Json> {
    rows.iter().map(|row| obj(vec![
        ("function_index", n(row[0] as u64)),
        ("function", atom_at(atoms, row[0])),
        ("arity", n(row[1] as u64)),
        ("label", n(row[2] as u64)),
        ("index", n(row[3] as u64)),
        ("free_vars", n(row[4] as u64)),
        ("old_unique", n(row[5] as u64)),
    ])).collect()
}

fn evidence(path: &str, digest: &str, parameters: Json, result: Json, limitations: Vec<String>, locations: Vec<Json>) -> Json {
    let identity = obj(vec![
        ("kind", s("file")),
        ("sha256", s(digest)),
        ("format", s("file")),
        ("architecture", Null),
        ("selection", Null),
    ]);
    let provider = obj(vec![
        ("id", s("rea-erlang-beam")),
        ("name", s("REA Erlang BEAM reader")),
        ("version", s("1")),
    ]);
    let limitations_json = strings(limitations);
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("evidence_format", n(2)),
        ("subject", obj(vec![("identity", identity), ("name", s(name)), ("local_path", s(path))])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s("inspect_erlang_beam")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limitations_json),
        ("relationship_coverage", Null),
        ("locations", Arr(locations)),
        ("evidence_links", Arr(Vec::new())),
        ("caller_input_path", s(path)),
    ]))
}

fn n(value: u64) -> Json { Num(value.to_string()) }
fn range(offset: usize, bytes: usize) -> Json { obj(vec![("offset", n(offset as u64)), ("bytes", n(bytes as u64))]) }
fn strings(items: Vec<String>) -> Json { Arr(items.into_iter().map(|item| s(&item)).collect()) }
fn latin1(bytes: &[u8]) -> String { bytes.iter().map(|byte| char::from(*byte)).collect() }
fn u32be(bytes: &[u8], at: usize) -> u32 { u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) }

fn require_range(len: usize, offset: usize, length: usize) -> Result<(), String> {
    if offset.checked_add(length).is_none_or(|end| end > len) {
        return Err(format!("BEAM range {offset} + {length} leaves the artifact."));
    }
    Ok(())
}

fn strict_keys(value: &Json, allowed: &[&str]) -> Result<(), String> {
    let Json::Obj(map) = value else { return Err("Expected object".into()); };
    for key in map.keys() {
        if !allowed.iter().any(|known| *known == key) {
            return Err(format!("Unrecognized key: {key}"));
        }
    }
    Ok(())
}

fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let item = value.get(key)?;
    let text = item.text()?;
    if text.is_empty() || text.contains('\0') {
        return Err(format!("Invalid {key}"));
    }
    Ok(text.to_string())
}

fn optional_u64(value: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Json::Obj(map) = value else { return Err("Expected object".into()); };
    let parsed = match map.get(key) {
        None => default,
        Some(Num(raw)) => raw.parse::<u64>().map_err(|_| format!("Invalid integer for {key}"))?,
        Some(_) => return Err(format!("Expected integer for {key}")),
    };
    if parsed < min || parsed > max {
        return Err(format!("{key} must be between {min} and {max}"));
    }
    Ok(parsed)
}

fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let file = Path::new(path);
    if !file.is_absolute() {
        return Err("path must be an absolute local path".into());
    }
    let before = fs::metadata(file).map_err(|error| format!("Could not inspect {path}: {error}"))?;
    if !before.is_file() {
        return Err(format!("Selected path is not a regular file: {path}"));
    }
    if before.len() > max {
        return Err(format!("Selected file is {} bytes; max_file_bytes is {max}", before.len()));
    }
    let bytes = fs::read(file).map_err(|error| format!("Could not read {path}: {error}"))?;
    let after = fs::metadata(file).map_err(|error| format!("Could not recheck {path}: {error}"))?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() || after.modified().ok() != before.modified().ok() {
        return Err(format!("Selected file changed while it was being read: {path}"));
    }
    Ok(bytes)
}

fn json_u64(value: &Json) -> Result<u64, String> {
    match value {
        Num(text) => text.parse().map_err(|_| "Expected integer".into()),
        _ => Err("Expected integer".into()),
    }
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}
