//! Mapped-byte string inventory.
//! ASCII, UTF-8, UTF-16LE, and UTF-16BE runs of at least five characters are
//! read from file-backed sections, segments, or the whole file when no map exists.
//! Cross-references are left empty because this scan does not compute them.

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

pub const TOOLS: &[&str] = &["list_strings", "search_strings"];

const MIN_CHARS: usize = 5;
const MAX_CHARS: usize = 65_536;
const MAX_ROWS: usize = 250_000;
const RESIDENT_LIMIT: u64 = 256 * 1024 * 1024;
const MAX_SECTIONS: usize = 4_096;
const PARALLEL_FLOOR: usize = 1024 * 1024;
const MAX_NAME_BYTES: usize = 256;
const MAX_NAME_TOTAL: usize = MAX_SECTIONS * MAX_NAME_BYTES + 65_536;
const MAX_TEXT_BYTES: usize = 64 * 1024 * 1024;
const MAX_SEARCH_STEPS: u32 = 1_000_000;
const MAX_NFA_SEARCH_STEPS: u64 = 2_000_000;
const MAX_NFA_OPS: usize = 16_384;
const MAP_BUDGET_NOTE: &str =
    "Overlapping mapped ranges were scanned once; repeated file bytes were not scanned again";
const NAME_TRUNCATED: &str = "A section name exceeded 256 bytes and was truncated";
const NAME_BUDGET_NOTE: &str = "Section name storage reached its aggregate bound; later names were omitted";
const LIST_KEYS: &[&str] = &["path", "document", "address", "detail"];
const SEARCH_KEYS: &[&str] = &[
    "path",
    "document",
    "pattern",
    "mode",
    "case_sensitive",
    "detail",
];

const LIMIT_SCAN: &str = "Mapped file bytes are scanned for runs of at least five text characters, including runs without a NUL terminator. Encodings are ASCII, UTF-8, UTF-16LE, and UTF-16BE. Bytes already kept as an ASCII or UTF-8 run are not read again as UTF-16.";
const LIMIT_XREF: &str = "Cross-references are not computed. An empty xrefs array is not a finding that the string has no references.";
const LIMIT_FOLD: &str = "Case-insensitive matching folds one code point at a time. ASCII letters fold to ASCII lowercase. Any other character folds to its lowercase form when that form is a single code point; expanding folds are left unchanged.";

type Out = std::result::Result<Json, String>;

struct Image<'a> {
    format: &'static str,
    image_base: u64,
    scanned: &'static str,
    regions: Vec<Region<'a>>,
    notes: Vec<String>,
    map_partial: bool,
}

struct Region<'a> {
    name: Option<String>,
    address: u64,
    data: &'a [u8],
    virtual_only: bool,
}

struct Hit {
    address: u64,
    section: Option<String>,
    value: String,
    encoding: &'static str,
    terminated: bool,
    byte_length: u64,
    classes: Vec<&'static str>,
    clipped: bool,
}

struct Cover {
    bits: Vec<u64>,
    len: usize,
}

pub fn call(tool: &str, args: &Json) -> Out {
    match tool {
        "list_strings" => list_strings(args),
        "search_strings" => search_strings(args),
        _ => Err(format!("{tool} is not a string inventory tool")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

fn list_strings(args: &Json) -> Out {
    reject_unknown(args, LIST_KEYS)?;
    let detail = detail_of(args)?;
    let address = match optional_text(args, "address")? {
        Some(text) => Some(parse_address(text)?),
        None => None,
    };
    let (image_owned, bytes) = load(args)?;
    let image = parse_image(&bytes)?;
    let mut notes = image.notes.clone();
    let mut hits = Vec::new();
    let (coverage, digest) = scan_and_digest(&image, &bytes, &mut hits, &mut notes);
    if let Some(address) = address {
        hits.retain(|hit| hit.address == address);
    }
    finish(
        "list_strings",
        args,
        &image_owned,
        &bytes,
        &digest,
        &image,
        &hits,
        &hits,
        coverage,
        &notes,
        detail,
    )
}

fn search_strings(args: &Json) -> Out {
    reject_unknown(args, SEARCH_KEYS)?;
    let detail = detail_of(args)?;
    let pattern = args
        .get("pattern")
        .map_err(|_| "Missing pattern".to_string())?
        .text()
        .map_err(|_| "pattern must be text".to_string())?;
    if pattern.is_empty() {
        return Err("pattern must be at least 1 character".into());
    }
    if pattern.chars().count() > 4_096 {
        return Err("pattern exceeds 4096 characters".into());
    }
    let regex = match optional_text(args, "mode")? {
        None | Some("literal") => false,
        Some("regex") => true,
        Some(_) => return Err("mode must be literal or regex".into()),
    };
    let case_sensitive = match args.get("case_sensitive") {
        Err(_) => false,
        Ok(Bool(value)) => *value,
        Ok(_) => return Err("case_sensitive must be a boolean".into()),
    };
    let matcher = if regex {
        let expression = parse_regex(pattern)?;
        if needs_backtrack(&expression) {
            Matcher::Backtrack(expression)
        } else {
            Matcher::Nfa(compile_program(&expression)?)
        }
    } else {
        Matcher::Literal
    };
    let (image_owned, bytes) = load(args)?;
    let image = parse_image(&bytes)?;
    let mut notes = image.notes.clone();
    if !case_sensitive {
        notes.push(LIMIT_FOLD.to_string());
    }
    let mut hits = Vec::new();
    let (coverage, digest) = scan_and_digest(&image, &bytes, &mut hits, &mut notes);
    let matched = select(&hits, pattern, matcher, case_sensitive)?;
    let raw = if !regex && !case_sensitive { &hits } else { &matched };
    finish(
        "search_strings",
        args,
        &image_owned,
        &bytes,
        &digest,
        &image,
        raw,
        &matched,
        coverage,
        &notes,
        detail,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Detail {
    Default,
    Complete,
    Summary,
}

fn detail_of(args: &Json) -> std::result::Result<Detail, String> {
    match optional_text(args, "detail")? {
        None => Ok(Detail::Default),
        Some("complete") => Ok(Detail::Complete),
        Some("summary") => Ok(Detail::Summary),
        Some(_) => Err("detail must be complete or summary".into()),
    }
}

fn finish(
    tool: &str,
    args: &Json,
    loaded: &Loaded,
    bytes: &[u8],
    digest: &str,
    image: &Image,
    raw: &[Hit],
    normalized: &[Hit],
    coverage: &str,
    notes: &[String],
    detail: Detail,
) -> Out {
    let mut limitations = vec![LIMIT_SCAN.to_string(), LIMIT_XREF.to_string()];
    limitations.extend(notes.iter().cloned());
    let raw_result = rows(raw);
    let normalized_result = rows(normalized);
    let complete = obj(vec![
        ("artifact_sha256", js(digest)),
        ("document", js(&loaded.document)),
        ("format", js(image.format)),
        ("image_base", js(&hex_addr(image.image_base))),
        ("limitations", Arr(limitations.iter().map(|line| js(line)).collect())),
        ("min_length", num(MIN_CHARS as u64)),
        ("normalized_result", normalized_result),
        ("operation", js(tool)),
        ("parameters", args.clone()),
        ("raw_result", raw_result),
        ("scan_coverage", js(coverage)),
        ("scanned", js(image.scanned)),
        ("xrefs_computed", Bool(false)),
    ]);
    if detail.retain_result(&complete) {
        let Obj(mut fields) = complete else { unreachable!() };
        return retained_summary(
            tool,
            args,
            loaded,
            bytes,
            digest,
            image,
            fields.remove("raw_result").unwrap(),
            fields.remove("normalized_result").unwrap(),
            coverage,
            limitations,
        );
    }
    Ok(complete)
}

fn retained_summary(
    tool: &str,
    args: &Json,
    loaded: &Loaded,
    bytes: &[u8],
    digest: &str,
    image: &Image<'_>,
    raw_result: Json,
    normalized_result: Json,
    coverage: &str,
    limitations: Vec<String>,
) -> Out {
    let identity = obj(vec![
        ("kind", js("file")),
        ("sha256", js(digest)),
        ("selection", Null),
        ("format", js(image.format)),
        ("architecture", image_architecture(bytes)),
    ]);
    let subject = obj(vec![
        ("identity", identity.clone()),
        ("name", js(&loaded.document)),
        ("local_path", js(&loaded.path)),
    ]);
    let provider = obj(vec![
        ("id", js("rea-local-string-index")),
        ("name", js("REA local string inventory")),
        ("version", js("1")),
    ]);
    let mut limitations = limitations;
    if coverage != "complete" {
        limitations.push(format!("The local string scan reports {coverage} coverage."));
    }
    let limitations = Arr(limitations.iter().map(|line| js(line)).collect());
    let locations = Arr(vec![obj(vec![
        ("kind", js("artifact-path")),
        ("path", js(&loaded.path)),
    ])]);
    let evidence_links = Arr(Vec::new());
    let mut semantic = BTreeMap::new();
    semantic.insert("analysis_profile".into(), Null);
    semantic.insert("authority".into(), js("shipped-artifact"));
    semantic.insert("confidence".into(), js("observed"));
    semantic.insert("environment".into(), Null);
    semantic.insert("evidence_links".into(), evidence_links.clone());
    semantic.insert("limitations".into(), limitations.clone());
    semantic.insert("locations".into(), locations.clone());
    semantic.insert("normalized_result".into(), normalized_result.clone());
    semantic.insert("operation".into(), js(tool));
    semantic.insert("parameters".into(), args.clone());
    semantic.insert("predicate_type".into(), js("rea.analysis"));
    semantic.insert("provider".into(), provider.clone());
    semantic.insert("raw_result".into(), raw_result.clone());
    semantic.insert("relationship_coverage".into(), Null);
    semantic.insert("subject".into(), identity);
    let evidence_id = format!("ev_{}", crate::evidence_bundle::digest_json(&Obj(semantic.into()))?);
    let record = obj(vec![
        ("analysis_profile", Null),
        ("authority", js("shipped-artifact")),
        ("confidence", js("observed")),
        ("environment", Null),
        ("evidence_format", Num("2".into())),
        ("evidence_id", js(&evidence_id)),
        ("evidence_links", evidence_links),
        ("limitations", limitations),
        ("locations", locations),
        ("normalized_result", normalized_result),
        ("operation", js(tool)),
        ("parameters", args.clone()),
        ("predicate_type", js("rea.analysis")),
        ("provider", provider),
        ("raw_result", raw_result),
        ("relationship_coverage", Null),
        ("subject", subject),
    ]);
    if let Some(merged) = crate::session_db::with_current_session(|database| {
        database.lock().unwrap_or_else(|poison| poison.into_inner())
            .merge_evidence_bundle(vec![record.clone()], Vec::new())
    }) {
        merged?;
    }
    crate::procedures::call("inspect_analysis_view", &obj(vec![
        ("source", obj(vec![
            ("kind", js("inline")),
            ("evidence", record),
        ])),
        ("view", obj(vec![("kind", js("summary"))])),
    ]))
}

fn image_architecture(bytes: &[u8]) -> Json {
    let machine = if bytes.starts_with(b"MZ") {
        let Some(pe) = read_u32(bytes, 0x3c).map(|value| value as usize) else { return Null };
        let Some(coff) = pe.checked_add(4) else { return Null };
        read_u16(bytes, coff)
    } else if bytes.starts_with(b"\x7fELF") {
        read_u16(bytes, 18)
    } else {
        None
    };
    match machine {
        Some(0x14c) | Some(3) => js("x86"),
        Some(0x8664) | Some(62) => js("x86_64"),
        Some(0x1c0) | Some(0x1c2) | Some(0x1c4) | Some(40) => js("arm"),
        Some(0xaa64) | Some(0xa641) | Some(0xa64e) | Some(183) => js("arm64"),
        Some(243) => js("riscv"),
        _ => Null,
    }
}

fn rows(hits: &[Hit]) -> Json {
    Arr(hits.iter().map(row).collect())
}

fn row(hit: &Hit) -> Json {
    let section = hit.section.as_deref().map(js).unwrap_or(Null);
    let classes = Arr(hit.classes.iter().copied().map(js).collect());
    obj(vec![
        ("address", js(&hex_addr(hit.address))),
        ("classification", classes),
        ("section", section),
        (
            "string",
            obj(vec![
                ("byte_length", num(hit.byte_length)),
                ("encoding", js(hit.encoding)),
                ("encoding_status", js("inferred")),
                (
                    "termination",
                    js(if hit.terminated {
                        "present_or_not_required"
                    } else {
                        "missing"
                    }),
                ),
            ]),
        ),
        ("value", js(&hit.value)),
        ("xrefs", Arr(Vec::new())),
        ("xrefs_status", js("not_computed")),
    ])
}

struct Loaded {
    document: String,
    path: String,
}

fn load(args: &Json) -> std::result::Result<(Loaded, Vec<u8>), String> {
    let path_text = optional_text(args, "path")?;
    let document = optional_text(args, "document")?;
    let caller = match (path_text, document) {
        (None, None) => return Err("No binary is open".into()),
        (Some(path), _) => path.to_string(),
        (None, Some(name)) => {
            if Path::new(name).is_file() {
                name.to_string()
            } else {
                return Err(format!("Document is not open: {name}"));
            }
        }
    };
    let path = Path::new(&caller);
    let meta = fs::metadata(path).map_err(|error| error.to_string())?;
    if !meta.is_file() {
        return Err("Expected a regular binary file".into());
    }
    if meta.len() > RESIDENT_LIMIT {
        return Err(format!(
            "File exceeds the {RESIDENT_LIMIT} byte resident bound for a string scan"
        ));
    }
    let canonical = fs::canonicalize(path).map_err(|error| error.to_string())?;
    if let Some(name) = document {
        let file_name = canonical
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical_text = canonical.to_string_lossy();
        if name != caller && name != file_name && name != canonical_text {
            return Err(format!("Document is not open: {name}"));
        }
    }
    let bytes = read_capped(&canonical, RESIDENT_LIMIT)?;
    if bytes.len() as u64 != meta.len() {
        return Err("Binary length changed while reading".into());
    }
    let document = canonical
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or(caller);
    Ok((Loaded { document, path: canonical.to_string_lossy().into_owned() }, bytes))
}

fn read_capped(path: &Path, limit: u64) -> std::result::Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let before = file.metadata().map_err(|error| error.to_string())?;
    if !before.is_file() {
        return Err("Expected a regular binary file".into());
    }
    if before.len() > limit {
        return Err(format!(
            "File exceeds the {limit} byte resident bound for a string scan"
        ));
    }
    let mut bytes = Vec::new();
    {
        let mut limited = (&mut file).take(limit.saturating_add(1));
        limited
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
    }
    if bytes.len() as u64 > limit {
        return Err(format!(
            "File exceeds the {limit} byte resident bound for a string scan"
        ));
    }
    let after = file.metadata().map_err(|error| error.to_string())?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() {
        return Err("Binary length changed while reading".into());
    }
    Ok(bytes)
}

fn parse_image(bytes: &[u8]) -> std::result::Result<Image<'_>, String> {
    if bytes.len() >= 2 && &bytes[..2] == b"MZ" {
        if let Some(image) = parse_pe(bytes)? {
            return Ok(image);
        }
    }
    if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" {
        return parse_elf(bytes);
    }
    Ok(Image {
        format: "file",
        image_base: 0,
        scanned: "file",
        regions: vec![Region {
            name: None,
            address: 0,
            data: bytes,
            virtual_only: false,
        }],
        notes: Vec::new(),
        map_partial: false,
    })
}

fn parse_pe(bytes: &[u8]) -> std::result::Result<Option<Image<'_>>, String> {
    if bytes.len() < 0x40 {
        return Ok(None);
    }
    let lfanew = read_u32(bytes, 0x3c).ok_or("PE header offset is truncated")? as usize;
    if lfanew.checked_add(4).is_none_or(|end| end > bytes.len()) {
        return Ok(None);
    }
    if &bytes[lfanew..lfanew + 4] != b"PE\0\0" {
        return Ok(None);
    }
    let coff = lfanew + 4;
    let count = read_u16(bytes, coff + 2).ok_or("PE COFF header is truncated")? as usize;
    let optional_size = read_u16(bytes, coff + 16).ok_or("PE COFF header is truncated")? as usize;
    let optional = coff + 20;
    if optional.checked_add(optional_size).is_none_or(|end| end > bytes.len()) {
        return Err("PE optional header is truncated".into());
    }
    if optional_size < 64 {
        return Err("PE optional header is too small to locate sections".into());
    }
    let magic = read_u16(bytes, optional).ok_or("PE optional header is truncated")?;
    let image_base = match magic {
        0x10b => read_u32(bytes, optional + 28).ok_or("PE image base is truncated")? as u64,
        0x20b => {
            if optional_size < 112 {
                return Err("PE32+ optional header is truncated".into());
            }
            read_u64(bytes, optional + 24).ok_or("PE32+ image base is truncated")?
        }
        _ => return Err("PE optional header magic is not recognized".into()),
    };
    let headers = read_u32(bytes, optional + 60).ok_or("PE header size is truncated")? as usize;
    if count > MAX_SECTIONS {
        return Err(format!(
            "PE section count {count} exceeds the {MAX_SECTIONS} section inspection bound"
        ));
    }
    let table = optional + optional_size;
    let table_bytes = count.checked_mul(40).ok_or("PE section table size overflow")?;
    if table.checked_add(table_bytes).is_none_or(|end| end > bytes.len()) {
        return Err("PE section table is truncated".into());
    }
    let mut notes = Vec::new();
    let mut name_budget = MAX_NAME_TOTAL;
    let mut regions = Vec::new();
    let mut raw_spans = Vec::new();
    let mut covered = Vec::new();
    let mut map_partial = false;
    let mut virtual_only = false;
    for index in 0..count {
        let at = table + index * 40;
        let name = accept_name(coff_name(&bytes[at..at + 8], bytes, coff), &mut name_budget, &mut notes);
        let (Some(virtual_size), Some(rva), Some(raw_size), Some(raw)) = (
            read_u32(bytes, at + 8),
            read_u32(bytes, at + 12),
            read_u32(bytes, at + 16),
            read_u32(bytes, at + 20),
        ) else {
            map_partial = true;
            notes.push(format!("PE section {index} header is truncated"));
            continue;
        };
        let virtual_size = virtual_size as u64;
        let rva = rva as u64;
        let raw_size = raw_size as u64;
        let raw = raw as u64;
        if virtual_size == 0 || raw_size == 0 {
            if virtual_size > raw_size {
                virtual_only = true;
            }
            continue;
        }
        let mapped = virtual_size.min(raw_size);
        if virtual_size > raw_size {
            virtual_only = true;
        }
        let start = usize::try_from(raw).unwrap_or(usize::MAX);
        let end = usize::try_from(raw.saturating_add(mapped)).unwrap_or(usize::MAX);
        if start >= bytes.len() {
            map_partial = true;
            notes.push(format!(
                "Section {} raw offset is past the end of the file; that section was not scanned",
                name.as_deref().unwrap_or("(unnamed)")
            ));
            continue;
        }
        let end = end.min(bytes.len());
        if raw.checked_add(raw_size).is_none_or(|extent| extent > bytes.len() as u64) {
            map_partial = true;
            notes.push(format!(
                "Section {} raw extent was clipped at the end of the file",
                name.as_deref().unwrap_or("(unnamed)")
            ));
        }
        let address = image_base.checked_add(rva).ok_or("PE section address overflow")?;
        raw_spans.push(start..end);
        push_mapped(
            &mut regions,
            &mut covered,
            bytes,
            start,
            end,
            address,
            name,
            &mut notes,
            &mut map_partial,
        );
    }
    if virtual_only {
        notes.push(
            "Virtual-only section tails have no file bytes and were not scanned".into(),
        );
    }
    let header_end = headers.min(bytes.len());
    for (start, end) in subtract_ranges(0..header_end, &raw_spans) {
        let address = image_base
            .checked_add(start as u64)
            .ok_or("PE header address overflow")?;
        push_mapped(
            &mut regions,
            &mut covered,
            bytes,
            start,
            end,
            address,
            accept_name(Some(("headers".to_string(), false)), &mut name_budget, &mut notes),
            &mut notes,
            &mut map_partial,
        );
    }
    regions.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then(left.name.cmp(&right.name))
    });
    Ok(Some(Image {
        format: "pe",
        image_base,
        scanned: "sections",
        regions,
        notes,
        map_partial,
    }))
}

fn note_once(notes: &mut Vec<String>, line: &str) {
    if notes.iter().all(|note| note != line) {
        notes.push(line.to_string());
    }
}

fn accept_name(name: Option<(String, bool)>, budget: &mut usize, notes: &mut Vec<String>) -> Option<String> {
    let Some((name, truncated)) = name else {
        return None;
    };
    if truncated {
        note_once(notes, NAME_TRUNCATED);
    }
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return None;
    }
    if name.len() > *budget {
        note_once(notes, NAME_BUDGET_NOTE);
        return None;
    }
    *budget -= name.len();
    Some(name)
}

fn coff_name(field: &[u8], file: &[u8], coff: usize) -> Option<(String, bool)> {
    if field.first() == Some(&b'/') {
        let digits = std::str::from_utf8(&field[1..]).ok()?.trim_end_matches('\0');
        if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            if let Ok(offset) = digits.parse::<usize>() {
                if let Some(name) = coff_string_table(file, coff, offset) {
                    return Some(name);
                }
            }
        }
    }
    let end = field.iter().position(|byte| *byte == 0).unwrap_or(8);
    if field[end..].iter().any(|byte| *byte != 0) {
        return None;
    }
    let text = &field[..end];
    if text.is_empty() || !text.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return None;
    }
    std::str::from_utf8(text).ok().map(|text| (text.to_string(), false))
}

fn coff_string_table(file: &[u8], coff: usize, offset: usize) -> Option<(String, bool)> {
    let pointer = read_u32(file, coff + 8)? as usize;
    let symbols = read_u32(file, coff + 12)? as usize;
    if pointer == 0 {
        return None;
    }
    let start = pointer.checked_add(symbols.checked_mul(18)?)?;
    let at = start.checked_add(offset)?;
    if at >= file.len() {
        return None;
    }
    let mut end = 0usize;
    while at + end < file.len() && file[at + end] != 0 && end < MAX_NAME_BYTES {
        let byte = file[at + end];
        if !(0x20..=0x7e).contains(&byte) {
            return None;
        }
        end += 1;
    }
    if end == 0 {
        return None;
    }
    let saw_nul = at + end < file.len() && file[at + end] == 0;
    let hit_cap = end == MAX_NAME_BYTES;
    if !saw_nul && !hit_cap {
        return None;
    }
    let text = std::str::from_utf8(&file[at..at + end]).ok()?;
    Some((text.to_string(), hit_cap && !saw_nul))
}

fn parse_elf(bytes: &[u8]) -> std::result::Result<Image<'_>, String> {
    if bytes.len() < 16 {
        return Err("ELF header is truncated".into());
    }
    let (wide, little) = match (bytes[4], bytes[5]) {
        (1, 1) => (false, true),
        (1, 2) => (false, false),
        (2, 1) => (true, true),
        (2, 2) => (true, false),
        _ => return Err("ELF class or byte order is not recognized".into()),
    };
    let header = if wide { 64 } else { 40 };
    if bytes.len() < header {
        return Err("ELF header is truncated".into());
    }
    let shoff = elf_word(bytes, if wide { 40 } else { 32 }, wide, little)?;
    let shentsize = read_endian(bytes, if wide { 58 } else { 46 }, 2, little)? as usize;
    let mut shnum = read_endian(bytes, if wide { 60 } else { 48 }, 2, little)? as usize;
    let mut shstrndx = read_endian(bytes, if wide { 62 } else { 50 }, 2, little)? as usize;
    let phoff = elf_word(bytes, if wide { 32 } else { 28 }, wide, little)?;
    let phentsize = read_endian(bytes, if wide { 54 } else { 42 }, 2, little)? as usize;
    let phnum = read_endian(bytes, if wide { 56 } else { 44 }, 2, little)? as usize;
    let mut notes = Vec::new();
    let mut name_budget = MAX_NAME_TOTAL;
    let mut map_partial = false;
    let mut covered = Vec::new();
    let shoff_at = match usize::try_from(shoff) {
        Ok(value) => value,
        Err(_) => {
            notes.push("ELF section header offset does not fit the address width".into());
            map_partial = true;
            0
        }
    };
    if shnum == 0 && shoff_at != 0 {
        if let Some(first) = elf_section(bytes, shoff_at, shentsize, 0, wide, little) {
            if first.size > 0 && first.size <= MAX_SECTIONS as u64 {
                shnum = first.size as usize;
            }
            if shstrndx == 0xffff {
                shstrndx = first.link as usize;
            }
        }
    }
    if shnum > MAX_SECTIONS {
        return Err(format!(
            "ELF section count {shnum} exceeds the {MAX_SECTIONS} section inspection bound"
        ));
    }
    let mut regions = Vec::new();
    let mut image_base = None;
    let sh_defined = if wide { 64 } else { 40 };
    if shoff_at != 0 && shnum > 0 && shentsize < sh_defined {
        notes.push(format!(
            "ELF section header entry size {shentsize} is shorter than the defined {sh_defined}-byte section header; the malformed section header was not used"
        ));
        map_partial = true;
    }
    if shoff_at != 0 && shnum > 0 && shentsize >= sh_defined {
        let table_bytes = shnum
            .checked_mul(shentsize)
            .ok_or("ELF section table size overflow")?;
        let table_end = shoff_at
            .checked_add(table_bytes)
            .filter(|end| *end <= bytes.len());
        if table_end.is_none() {
            notes.push("The ELF section table is truncated".into());
            map_partial = true;
        } else {
            let mut names: &[u8] = &[];
            if let Some(strings) = elf_section(bytes, shoff_at, shentsize, shstrndx, wide, little) {
                if strings.kind == 3 {
                    if let Some(slice) = file_slice(bytes, strings.offset, strings.size) {
                        names = slice;
                    }
                }
            }
            for index in 0..shnum {
                let Some(section) = elf_section(bytes, shoff_at, shentsize, index, wide, little) else {
                    notes.push(format!("ELF section {index} could not be read"));
                    map_partial = true;
                    continue;
                };
                if section.kind == 0 || section.kind == 8 || section.flags & 2 == 0 || section.size == 0
                {
                    if section.kind == 8 && section.flags & 2 != 0 && section.size > 0 {
                        notes.push(
                            "A virtual-only ELF section has no file bytes and was not scanned".into(),
                        );
                    }
                    continue;
                }
                let Some(slice) = file_slice(bytes, section.offset, section.size) else {
                    notes.push(format!(
                        "ELF section {index} file extent is outside the file and was not scanned"
                    ));
                    map_partial = true;
                    continue;
                };
                let start = usize::try_from(section.offset).unwrap_or(usize::MAX);
                if start >= bytes.len() {
                    notes.push(format!(
                        "ELF section {index} file extent is outside the file and was not scanned"
                    ));
                    map_partial = true;
                    continue;
                }
                let end = start.saturating_add(slice.len()).min(bytes.len());
                image_base = Some(image_base.map_or(section.address, |base: u64| base.min(section.address)));
                push_mapped(
                    &mut regions,
                    &mut covered,
                    bytes,
                    start,
                    end,
                    section.address,
                    accept_name(section_name(names, section.name), &mut name_budget, &mut notes),
                    &mut notes,
                    &mut map_partial,
                );
            }
        }
    }
    let scanned = if !regions.is_empty() {
        "sections"
    } else if let Some(loads) = elf_loads(
        bytes,
        phoff,
        phentsize,
        phnum,
        wide,
        little,
        &mut notes,
        &mut name_budget,
        &mut map_partial,
    ) {
        image_base = loads.iter().map(|region| region.address).min();
        regions = loads;
        "segments"
    } else {
        notes.push(
            "ELF headers did not yield a mapped section or segment; file bytes were scanned from offset 0"
                .into(),
        );
        regions.push(Region {
            name: None,
            address: 0,
            data: bytes,
            virtual_only: false,
        });
        "file"
    };
    Ok(Image {
        format: "elf",
        image_base: image_base.unwrap_or(0),
        scanned,
        regions,
        notes,
        map_partial,
    })
}

struct ElfSection {
    name: u32,
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
}

fn elf_section(
    bytes: &[u8],
    shoff: usize,
    shentsize: usize,
    index: usize,
    wide: bool,
    little: bool,
) -> Option<ElfSection> {
    let at = shoff.checked_add(index.checked_mul(shentsize)?)?;
    if wide {
        Some(ElfSection {
            name: read_endian(bytes, at, 4, little).ok()? as u32,
            kind: read_endian(bytes, at + 4, 4, little).ok()? as u32,
            flags: read_endian(bytes, at + 8, 8, little).ok()?,
            address: read_endian(bytes, at + 16, 8, little).ok()?,
            offset: read_endian(bytes, at + 24, 8, little).ok()?,
            size: read_endian(bytes, at + 32, 8, little).ok()?,
            link: read_endian(bytes, at + 40, 4, little).ok()? as u32,
        })
    } else {
        Some(ElfSection {
            name: read_endian(bytes, at, 4, little).ok()? as u32,
            kind: read_endian(bytes, at + 4, 4, little).ok()? as u32,
            flags: read_endian(bytes, at + 8, 4, little).ok()?,
            address: read_endian(bytes, at + 12, 4, little).ok()?,
            offset: read_endian(bytes, at + 16, 4, little).ok()?,
            size: read_endian(bytes, at + 20, 4, little).ok()?,
            link: read_endian(bytes, at + 24, 4, little).ok()? as u32,
        })
    }
}

fn elf_loads<'a>(
    bytes: &'a [u8],
    phoff: u64,
    phentsize: usize,
    phnum: usize,
    wide: bool,
    little: bool,
    notes: &mut Vec<String>,
    name_budget: &mut usize,
    map_partial: &mut bool,
) -> Option<Vec<Region<'a>>> {
    if phoff == 0 || phnum == 0 {
        return None;
    }
    if phnum > MAX_SECTIONS {
        notes.push(format!(
            "ELF program header count {phnum} exceeds the {MAX_SECTIONS} inspection bound"
        ));
        return None;
    }
    let defined = if wide { 56 } else { 32 };
    if phentsize < defined {
        notes.push(format!(
            "ELF program header entry size {phentsize} is shorter than the defined {defined}-byte program header; the malformed program header was not used as a segment map"
        ));
        *map_partial = true;
        return None;
    }
    let Some(base) = usize::try_from(phoff).ok() else {
        notes.push("ELF program header offset does not fit the address width".into());
        *map_partial = true;
        return None;
    };
    let Some(table_bytes) = phnum.checked_mul(phentsize) else {
        notes.push("ELF program header table size overflowed".into());
        *map_partial = true;
        return None;
    };
    if base.checked_add(table_bytes).is_none_or(|end| end > bytes.len()) {
        notes.push("The ELF program header table is truncated".into());
        *map_partial = true;
        return None;
    }
    let mut regions = Vec::new();
    let mut covered = Vec::new();
    for index in 0..phnum {
        let at = base.checked_add(index.checked_mul(phentsize)?)?;
        let kind = read_endian(bytes, at, 4, little).ok()?;
        if kind != 1 {
            continue;
        }
        let (offset, address, file_size) = if wide {
            (
                read_endian(bytes, at + 8, 8, little).ok()?,
                read_endian(bytes, at + 16, 8, little).ok()?,
                read_endian(bytes, at + 32, 8, little).ok()?,
            )
        } else {
            (
                read_endian(bytes, at + 4, 4, little).ok()?,
                read_endian(bytes, at + 8, 4, little).ok()?,
                read_endian(bytes, at + 16, 4, little).ok()?,
            )
        };
        let Some(slice) = file_slice(bytes, offset, file_size) else {
            notes.push(format!(
                "ELF load segment {index} file extent is outside the file and was not scanned"
            ));
            *map_partial = true;
            continue;
        };
        if slice.is_empty() {
            continue;
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() {
            continue;
        }
        let end = start.saturating_add(slice.len()).min(bytes.len());
        push_mapped(
            &mut regions,
            &mut covered,
            bytes,
            start,
            end,
            address,
            accept_name(Some((format!("LOAD{index}"), false)), name_budget, notes),
            notes,
            map_partial,
        );
    }
    if regions.is_empty() {
        None
    } else {
        Some(regions)
    }
}

fn section_name(strings: &[u8], offset: u32) -> Option<(String, bool)> {
    let rest = strings.get(offset as usize..)?;
    let mut end = 0usize;
    while end < rest.len() && rest[end] != 0 && end < MAX_NAME_BYTES {
        end += 1;
    }
    if end == 0 {
        return None;
    }
    let saw_nul = end < rest.len() && rest[end] == 0;
    let hit_cap = end == MAX_NAME_BYTES;
    if !saw_nul && !hit_cap {
        return None;
    }
    let mut keep = end;
    if std::str::from_utf8(&rest[..keep]).is_err() {
        if !hit_cap {
            return None;
        }
        while keep > 0 && std::str::from_utf8(&rest[..keep]).is_err() {
            keep -= 1;
        }
        if keep == 0 {
            return None;
        }
    }
    let text = std::str::from_utf8(&rest[..keep]).ok()?;
    Some((text.to_string(), hit_cap && !saw_nul))
}

fn file_slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    bytes.get(start..end)
}

fn elf_word(bytes: &[u8], at: usize, wide: bool, little: bool) -> std::result::Result<u64, String> {
    read_endian(bytes, at, if wide { 8 } else { 4 }, little).map_err(|error| error.to_string())
}

fn subtract_ranges(span: std::ops::Range<usize>, cuts: &[std::ops::Range<usize>]) -> Vec<(usize, usize)> {
    let mut pieces = vec![(span.start, span.end)];
    for cut in cuts {
        let mut next = Vec::new();
        for (start, end) in pieces {
            if cut.end <= start || cut.start >= end {
                next.push((start, end));
                continue;
            }
            if cut.start > start {
                next.push((start, cut.start));
            }
            if cut.end < end {
                next.push((cut.end, end));
            }
        }
        pieces = next;
    }
    pieces.into_iter().filter(|(start, end)| end > start).collect()
}

fn carve(spans: &[(usize, usize)], mut start: usize, end: usize) -> (Vec<(usize, usize)>, bool) {
    let mut pieces = Vec::new();
    let mut repeated = false;
    if end <= start {
        return (pieces, false);
    }
    for &(left, right) in spans {
        if right <= start {
            continue;
        }
        if left >= end {
            break;
        }
        repeated = true;
        if left > start {
            pieces.push((start, left.min(end)));
        }
        start = right.max(start);
        if start >= end {
            break;
        }
    }
    if start < end {
        pieces.push((start, end));
    }
    (pieces, repeated)
}

fn remember(spans: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if end <= start {
        return;
    }
    spans.push((start, end));
    spans.sort_unstable();
    let mut merged = Vec::new();
    for (left, right) in spans.drain(..) {
        if let Some((_, last)) = merged.last_mut() {
            if left <= *last {
                *last = (*last).max(right);
                continue;
            }
        }
        merged.push((left, right));
    }
    *spans = merged;
}

fn push_mapped<'a>(
    regions: &mut Vec<Region<'a>>,
    covered: &mut Vec<(usize, usize)>,
    bytes: &'a [u8],
    start: usize,
    end: usize,
    address: u64,
    name: Option<String>,
    notes: &mut Vec<String>,
    map_partial: &mut bool,
) {
    if end <= start || start >= bytes.len() {
        return;
    }
    let end = end.min(bytes.len());
    let (pieces, repeated) = carve(covered, start, end);
    if repeated {
        *map_partial = true;
        note_once(notes, MAP_BUDGET_NOTE);
    }
    remember(covered, start, end);
    if pieces.is_empty() {
        regions.push(Region {
            name,
            address,
            data: &bytes[start..start],
            virtual_only: false,
        });
        return;
    }
    let mut name = name;
    for (piece_start, piece_end) in pieces {
        let delta = (piece_start - start) as u64;
        let Some(piece_address) = address.checked_add(delta) else {
            *map_partial = true;
            notes.push("A mapped range address overflowed u64 and was omitted".to_string());
            continue;
        };
        regions.push(Region {
            name: name.take(),
            address: piece_address,
            data: &bytes[piece_start..piece_end],
            virtual_only: false,
        });
    }
}

fn scan_and_digest(
    image: &Image,
    bytes: &[u8],
    hits: &mut Vec<Hit>,
    notes: &mut Vec<String>,
) -> (&'static str, String) {
    if bytes.len() < PARALLEL_FLOOR {
        let coverage = scan_image(image, hits, notes);
        return (coverage, sha256(bytes));
    }
    thread::scope(|scope| {
        let hashed = scope.spawn(|| sha256(bytes));
        let coverage = scan_image(image, hits, notes);
        let digest = match hashed.join() {
            Ok(digest) => digest,
            Err(_) => sha256(bytes),
        };
        (coverage, digest)
    })
}

struct ScanState {
    truncated: bool,
    overflow: bool,
    bytes_left: usize,
    limited: &'static str,
}

fn fresh_scan() -> ScanState {
    ScanState {
        truncated: false,
        overflow: false,
        bytes_left: MAX_TEXT_BYTES,
        limited: "",
    }
}

fn retained_charge(value_len: usize, name_len: usize) -> usize {
    // The hit plus both result arrays retain the value and the section name.
    value_len.saturating_mul(4).saturating_add(name_len.saturating_mul(4))
}

fn hit_charge(hit: &Hit) -> usize {
    retained_charge(hit.value.len(), hit.section.as_ref().map(|name| name.len()).unwrap_or(0))
}

fn charges_fit(hits: &[Hit], mut bytes_left: usize) -> bool {
    for hit in hits {
        let charge = hit_charge(hit);
        if charge > bytes_left {
            return false;
        }
        bytes_left -= charge;
    }
    true
}

fn record_scan_notes(notes: &mut Vec<String>, state: &ScanState, workers: usize) {
    note_workers(notes, workers);
    if state.truncated {
        notes.push(format!(
            "A printable run exceeded {MAX_CHARS} characters and was truncated; the omitted tail is not reported as another string"
        ));
    }
    if state.overflow {
        notes.push("A string address overflowed u64 and was omitted".into());
    }
}

fn limit_note(kind: &str) -> String {
    if kind == "bytes" {
        format!(
            "String text budget of {MAX_TEXT_BYTES} bytes was reached before every mapped byte was scanned; later runs are omitted"
        )
    } else {
        format!(
            "String row limit {MAX_ROWS} was reached before every mapped byte was scanned; later runs are omitted"
        )
    }
}

fn scan_image(image: &Image, hits: &mut Vec<Hit>, notes: &mut Vec<String>) -> &'static str {
    let mut state = fresh_scan();
    let mut workers_used = 1usize;
    for region in &image.regions {
        if region.virtual_only {
            continue;
        }
        let (done, workers) = scan_region(region, hits, &mut state);
        workers_used = workers_used.max(workers);
        if !done || !state.limited.is_empty() {
            record_scan_notes(notes, &state, workers_used);
            let kind = if state.limited.is_empty() { "rows" } else { state.limited };
            notes.push(limit_note(kind));
            return "partial";
        }
    }
    record_scan_notes(notes, &state, workers_used);
    hits.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then(left.encoding.cmp(right.encoding))
            .then(left.value.cmp(&right.value))
    });
    hits.dedup_by(|right, left| {
        right.address == left.address && right.encoding == left.encoding && right.value == left.value
    });
    if image.map_partial { "partial" } else { "complete" }
}

fn note_workers(notes: &mut Vec<String>, workers: usize) {
    if workers > 1 {
        notes.push(format!(
            "Large mapped regions were scanned concurrently across {workers} workers"
        ));
    }
}

fn scan_region(region: &Region, hits: &mut Vec<Hit>, state: &mut ScanState) -> (bool, usize) {
    if region.data.is_empty() {
        return (true, 1);
    }
    let workers = worker_count(region.data.len());
    if workers > 1 {
        if let Some(done) = scan_region_parallel(region, hits, state, workers) {
            return (done, workers);
        }
    }
    (scan_region_linear(region, hits, state), 1)
}

fn worker_count(len: usize) -> usize {
    if len < PARALLEL_FLOOR {
        return 1;
    }
    let cores = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let by_size = (len / (256 * 1024)).clamp(1, 32);
    cores.clamp(1, 32).min(by_size).max(2)
}

fn scan_region_linear(region: &Region, hits: &mut Vec<Hit>, state: &mut ScanState) -> bool {
    let data = region.data;
    let mut cover = Cover::new(data.len());
    let mut index = 0;
    while index < data.len() {
        if let Some(run) = byte_run(data, index) {
            if run.chars >= MIN_CHARS {
                if !push_hit(region, hits, index, &run, state) {
                    return false;
                }
                cover.mark(index, index + run.consumed);
                index = (index + advance_of(&run)).min(data.len());
                continue;
            }
        }
        index += 1;
    }
    scan_utf16_linear(region, &cover, 0, data.len(), hits, state)
}

fn scan_utf16_linear(
    region: &Region,
    cover: &Cover,
    start: usize,
    end: usize,
    hits: &mut Vec<Hit>,
    state: &mut ScanState,
) -> bool {
    let data = region.data;
    let phase = usize::from(region.address % 2 != 0);
    let mut index = start.max(phase);
    if index > phase && (index - phase) % 2 != 0 {
        index += 1;
    }
    let end = end.min(data.len());
    while index + 1 < data.len() && index < end {
        if cover.hits(index) {
            index += 2;
            continue;
        }
        let little = utf16_run(data, index, false, cover).filter(|run| run.chars >= MIN_CHARS);
        let big = utf16_run(data, index, true, cover).filter(|run| run.chars >= MIN_CHARS);
        if little.is_some() || big.is_some() {
            let mut advance = 2usize;
            for run in [&little, &big].into_iter().flatten() {
                if !push_hit(region, hits, index, run, state) {
                    return false;
                }
                advance = advance.max(advance_of(run));
            }
            index = index.saturating_add(advance);
            continue;
        }
        index += 2;
    }
    true
}

struct ChunkOut {
    hits: Vec<Hit>,
    covers: Vec<(usize, usize)>,
    overflow: bool,
    more: bool,
    limit_kind: &'static str,
}

struct RetainBudget {
    rows: AtomicUsize,
    bytes: AtomicUsize,
}

impl RetainBudget {
    fn new(rows: usize, bytes: usize) -> Self {
        Self {
            rows: AtomicUsize::new(rows),
            bytes: AtomicUsize::new(bytes),
        }
    }

    fn try_take(&self, charge: usize) -> Result<(), &'static str> {
        loop {
            let rows = self.rows.load(Ordering::Relaxed);
            if rows == 0 {
                return Err("rows");
            }
            let available = self.bytes.load(Ordering::Relaxed);
            if charge > available {
                return Err("bytes");
            }
            if self
                .bytes
                .compare_exchange(available, available - charge, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            if self
                .rows
                .compare_exchange(rows, rows - 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(());
            }
            self.bytes.fetch_add(charge, Ordering::AcqRel);
        }
    }
}

fn scan_region_parallel(
    region: &Region,
    hits: &mut Vec<Hit>,
    state: &mut ScanState,
    workers: usize,
) -> Option<bool> {
    let data = region.data;
    let budget = RetainBudget::new(MAX_ROWS.saturating_sub(hits.len()), state.bytes_left);
    let byte_ranges = split_range(0, data.len(), workers, 1);
    let byte_parts = join_chunks(&byte_ranges, |lo, hi| scan_byte_chunk(region, lo, hi, &budget))?;
    let mut local_hits = Vec::new();
    let mut covers = Vec::new();
    let mut local_truncated = false;
    let mut local_overflow = false;
    let mut limit_kind = "";
    let byte_merged = merge_parts(
        byte_parts,
        &mut local_hits,
        &mut covers,
        &mut local_truncated,
        &mut local_overflow,
        &mut limit_kind,
    );
    if !byte_merged || !charges_fit(&local_hits, state.bytes_left) {
        let over_bytes = !charges_fit(&local_hits, state.bytes_left);
        let _ = commit_parallel(hits, state, local_hits, local_truncated, local_overflow);
        if state.limited.is_empty() {
            state.limited = if !limit_kind.is_empty() {
                limit_kind
            } else if over_bytes {
                "bytes"
            } else {
                "rows"
            };
        }
        return Some(false);
    }
    let mut cover = Cover::new(data.len());
    for (start, end) in covers {
        cover.mark(start, end);
    }
    let phase = usize::from(region.address % 2 != 0);
    if phase < data.len() {
        let utf_ranges = split_range(phase, data.len(), workers, 2);
        let utf_parts = join_chunks(&utf_ranges, |lo, hi| scan_utf16_chunk(region, lo, hi, &cover, &budget))?;
        let utf_merged = merge_parts(
            utf_parts,
            &mut local_hits,
            &mut Vec::new(),
            &mut local_truncated,
            &mut local_overflow,
            &mut limit_kind,
        );
        if !utf_merged || !charges_fit(&local_hits, state.bytes_left) {
            let over_bytes = !charges_fit(&local_hits, state.bytes_left);
            let _ = commit_parallel(hits, state, local_hits, local_truncated, local_overflow);
            if state.limited.is_empty() {
                state.limited = if !limit_kind.is_empty() {
                    limit_kind
                } else if over_bytes {
                    "bytes"
                } else {
                    "rows"
                };
            }
            return Some(false);
        }
    }
    let committed = commit_parallel(hits, state, local_hits, local_truncated, local_overflow);
    Some(committed && state.limited.is_empty())
}

fn commit_parallel(
    hits: &mut Vec<Hit>,
    state: &mut ScanState,
    local_hits: Vec<Hit>,
    local_truncated: bool,
    local_overflow: bool,
) -> bool {
    if local_truncated {
        state.truncated = true;
    }
    if local_overflow {
        state.overflow = true;
    }
    for hit in local_hits {
        if hit.clipped {
            state.truncated = true;
        }
        if hits.len() >= MAX_ROWS {
            state.limited = "rows";
            return false;
        }
        let charge = hit_charge(&hit);
        if charge > state.bytes_left {
            state.limited = "bytes";
            return false;
        }
        state.bytes_left -= charge;
        hits.push(hit);
    }
    true
}

fn join_chunks<F>(ranges: &[(usize, usize)], work: F) -> Option<Vec<ChunkOut>>
where
    F: Fn(usize, usize) -> ChunkOut + Sync + Send,
{
    thread::scope(|scope| {
        let work = &work;
        let mut jobs = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            let lo = *lo;
            let hi = *hi;
            jobs.push(scope.spawn(move || work(lo, hi)));
        }
        let mut parts = Vec::with_capacity(jobs.len());
        for job in jobs {
            parts.push(job.join().ok()?);
        }
        Some(parts)
    })
}

fn split_range(start: usize, end: usize, workers: usize, align: usize) -> Vec<(usize, usize)> {
    if end <= start || workers <= 1 {
        return vec![(start, end)];
    }
    let span = end - start;
    let workers = workers.min(span.max(1));
    let mut edges = vec![start];
    for worker in 1..workers {
        let mut at = start + span * worker / workers;
        if align > 1 {
            let phase = start % align;
            let delta = at % align;
            if delta != phase {
                at += (phase + align - delta) % align;
            }
        }
        if at <= *edges.last().unwrap_or(&start) || at >= end {
            continue;
        }
        edges.push(at);
    }
    edges.push(end);
    edges.windows(2).map(|pair| (pair[0], pair[1])).collect()
}

fn merge_parts(
    parts: Vec<ChunkOut>,
    hits: &mut Vec<Hit>,
    covers: &mut Vec<(usize, usize)>,
    truncated: &mut bool,
    overflow: &mut bool,
    limit: &mut &'static str,
) -> bool {
    for part in parts {
        if !part.limit_kind.is_empty() && limit.is_empty() {
            *limit = part.limit_kind;
        }
        let room = MAX_ROWS.saturating_sub(hits.len());
        let available = part.hits.len();
        let take = available.min(room);
        let complete = take == available && !part.more;
        for hit in part.hits.into_iter().take(take) {
            if hit.clipped {
                *truncated = true;
            }
            hits.push(hit);
        }
        if part.overflow && (complete || take > 0) {
            *overflow = true;
        }
        if !complete {
            return false;
        }
        covers.extend(part.covers);
    }
    true
}

fn scan_byte_chunk(region: &Region, lo: usize, hi: usize, budget: &RetainBudget) -> ChunkOut {
    let data = region.data;
    let mut out = ChunkOut {
        hits: Vec::new(),
        covers: Vec::new(),
        overflow: false,
        more: false,
        limit_kind: "",
    };
    let mut index = lo.min(data.len());
    if index > 0 {
        if let Some(skip) = skip_owned_byte_run(data, index) {
            index = skip.min(data.len());
        }
    }
    let hi = hi.min(data.len());
    while index < hi {
        if let Some(run) = byte_run(data, index) {
            if run.chars >= MIN_CHARS {
                match make_hit(region, index, &run) {
                    Some(hit) => match budget.try_take(hit_charge(&hit)) {
                        Ok(()) => out.hits.push(hit),
                        Err(kind) => {
                            out.more = true;
                            out.limit_kind = kind;
                            break;
                        }
                    },
                    None => out.overflow = true,
                }
                out.covers.push((index, (index + run.consumed).min(data.len())));
                index = (index + advance_of(&run)).min(data.len());
                continue;
            }
        }
        index += 1;
    }
    out
}

fn scan_utf16_chunk(region: &Region, lo: usize, hi: usize, cover: &Cover, budget: &RetainBudget) -> ChunkOut {
    let data = region.data;
    let mut out = ChunkOut {
        hits: Vec::new(),
        covers: Vec::new(),
        overflow: false,
        more: false,
        limit_kind: "",
    };
    let phase = usize::from(region.address % 2 != 0);
    let mut index = lo;
    if index < phase {
        index = phase;
    }
    if index > phase && (index.wrapping_sub(phase)) % 2 != 0 {
        index += 1;
    }
    if let Some(skip) = skip_prior_utf16(data, index, cover) {
        index = skip;
    }
    let hi = hi.min(data.len());
    while index + 1 < data.len() && index < hi {
        if cover.hits(index) {
            index += 2;
            continue;
        }
        let little = utf16_run(data, index, false, cover).filter(|run| run.chars >= MIN_CHARS);
        let big = utf16_run(data, index, true, cover).filter(|run| run.chars >= MIN_CHARS);
        if little.is_some() || big.is_some() {
            let mut advance = 2usize;
            for run in [&little, &big].into_iter().flatten() {
                match make_hit(region, index, run) {
                    Some(hit) => match budget.try_take(hit_charge(&hit)) {
                        Ok(()) => out.hits.push(hit),
                        Err(kind) => {
                            out.more = true;
                            out.limit_kind = kind;
                            return out;
                        }
                    },
                    None => out.overflow = true,
                }
                advance = advance.max(advance_of(run));
            }
            index = index.saturating_add(advance);
            continue;
        }
        index += 2;
    }
    out
}

fn preceded_by_text(data: &[u8], index: usize) -> bool {
    if index == 0 {
        return false;
    }
    for width in 1..=4.min(index) {
        let start = index - width;
        if matches!(utf8_text(data, start), Some((_, found)) if found == width) {
            return true;
        }
    }
    false
}

fn text_run_start(data: &[u8], index: usize) -> usize {
    let mut at = index;
    while preceded_by_text(data, at) {
        let mut next = at;
        for width in 1..=4.min(at) {
            let start = at - width;
            if matches!(utf8_text(data, start), Some((_, found)) if found == width) {
                next = start;
                break;
            }
        }
        if next == at {
            break;
        }
        at = next;
    }
    at
}

fn skip_owned_byte_run(data: &[u8], index: usize) -> Option<usize> {
    if !preceded_by_text(data, index) {
        return None;
    }
    let start = text_run_start(data, index);
    if start >= index {
        return None;
    }
    let run = byte_run(data, start)?;
    if run.chars < MIN_CHARS {
        return None;
    }
    let end = start + advance_of(&run);
    (end > index).then_some(end)
}

fn utf16_run_start(data: &[u8], index: usize, big: bool, cover: &Cover) -> usize {
    let mut at = index;
    while at >= 2 {
        let mut stepped = false;
        if at >= 4 {
            let start = at - 4;
            if !cover.hits(start)
                && !cover.hits(start + 1)
                && !cover.hits(start + 2)
                && !cover.hits(start + 3)
                && matches!(utf16_text(data, start, big), Some((_, 4)))
            {
                at = start;
                stepped = true;
            }
        }
        if !stepped {
            let start = at - 2;
            if cover.hits(start) || cover.hits(start + 1) {
                break;
            }
            if matches!(utf16_text(data, start, big), Some((_, 2))) {
                at = start;
                stepped = true;
            }
        }
        if !stepped {
            break;
        }
    }
    at
}

fn skip_prior_utf16(data: &[u8], index: usize, cover: &Cover) -> Option<usize> {
    if index < 2 {
        return None;
    }
    let mut skip_to = None;
    for big in [false, true] {
        let start = utf16_run_start(data, index, big, cover);
        if start >= index {
            continue;
        }
        let Some(run) = utf16_run(data, start, big, cover) else {
            continue;
        };
        if run.chars < MIN_CHARS {
            continue;
        }
        let end = start + advance_of(&run);
        if end > index {
            skip_to = Some(skip_to.map_or(end, |current: usize| current.max(end)));
        }
    }
    skip_to
}

fn advance_of(run: &Run) -> usize {
    let term = if run.terminated {
        if run.encoding.starts_with("utf16") { 2 } else { 1 }
    } else {
        0
    };
    run.consumed + term
}

struct Run {
    value: String,
    chars: usize,
    text_bytes: usize,
    consumed: usize,
    terminated: bool,
    encoding: &'static str,
    clipped: bool,
}

fn make_hit(region: &Region, offset: usize, run: &Run) -> Option<Hit> {
    let address = region.address.checked_add(offset as u64)?;
    let terminator = if run.terminated {
        if run.encoding.starts_with("utf16") { 2 } else { 1 }
    } else {
        0
    };
    Some(Hit {
        address,
        section: region.name.clone(),
        classes: classify(&run.value),
        encoding: run.encoding,
        terminated: run.terminated,
        byte_length: run.text_bytes as u64 + terminator,
        value: run.value.clone(),
        clipped: run.clipped,
    })
}

fn push_hit(region: &Region, hits: &mut Vec<Hit>, offset: usize, run: &Run, state: &mut ScanState) -> bool {
    if hits.len() >= MAX_ROWS {
        state.limited = "rows";
        return false;
    }
    let name_len = region.name.as_ref().map(|name| name.len()).unwrap_or(0);
    let charge = retained_charge(run.value.len(), name_len);
    if charge > state.bytes_left {
        if run.clipped {
            state.truncated = true;
        }
        state.limited = "bytes";
        return false;
    }
    if run.clipped {
        state.truncated = true;
    }
    match make_hit(region, offset, run) {
        Some(hit) => {
            state.bytes_left -= charge;
            hits.push(hit);
        }
        None => state.overflow = true,
    }
    true
}

fn byte_run(data: &[u8], start: usize) -> Option<Run> {
    let mut value = String::new();
    let mut index = start;
    let mut non_ascii = false;
    let mut chars = 0usize;
    while index < data.len() && chars < MAX_CHARS {
        let Some((character, width)) = utf8_text(data, index) else {
            break;
        };
        if character as u32 > 0x7f {
            non_ascii = true;
        }
        value.push(character);
        index += width;
        chars += 1;
    }
    if value.is_empty() {
        return None;
    }
    let kept = index - start;
    let mut clipped = false;
    if chars >= MAX_CHARS && utf8_text(data, index).is_some() {
        clipped = true;
        while index < data.len() {
            let Some((_, width)) = utf8_text(data, index) else {
                break;
            };
            index += width;
        }
    }
    let terminated = data.get(index) == Some(&0);
    Some(Run {
        chars,
        text_bytes: kept,
        consumed: index - start,
        terminated,
        encoding: if non_ascii { "utf8" } else { "ascii" },
        clipped,
        value,
    })
}

fn utf16_run(data: &[u8], start: usize, big: bool, cover: &Cover) -> Option<Run> {
    let mut value = String::new();
    let mut index = start;
    let mut chars = 0usize;
    while index + 1 < data.len() && chars < MAX_CHARS {
        if cover.hits(index) || cover.hits(index + 1) {
            break;
        }
        let Some((character, width)) = utf16_text(data, index, big) else {
            break;
        };
        if width == 4 && (cover.hits(index + 2) || cover.hits(index + 3)) {
            break;
        }
        value.push(character);
        index += width;
        chars += 1;
    }
    if value.is_empty() {
        return None;
    }
    let kept = index - start;
    let continues = chars >= MAX_CHARS
        && index + 1 < data.len()
        && !cover.hits(index)
        && !cover.hits(index + 1)
        && utf16_text(data, index, big).is_some();
    let mut clipped = false;
    if continues {
        clipped = true;
        while index + 1 < data.len() {
            if cover.hits(index) || cover.hits(index + 1) {
                break;
            }
            let Some((_, width)) = utf16_text(data, index, big) else {
                break;
            };
            if width == 4 && (cover.hits(index + 2) || cover.hits(index + 3)) {
                break;
            }
            index += width;
        }
    }
    let terminated = index + 1 < data.len()
        && data[index] == 0
        && data[index + 1] == 0
        && !cover.hits(index)
        && !cover.hits(index + 1);
    Some(Run {
        chars,
        text_bytes: kept,
        consumed: index - start,
        terminated,
        encoding: if big { "utf16be" } else { "utf16le" },
        clipped,
        value,
    })
}

fn utf8_text(data: &[u8], index: usize) -> Option<(char, usize)> {
    let lead = *data.get(index)?;
    if lead < 0x80 {
        return is_text(lead as u32).then_some((lead as char, 1));
    }
    let (width, min, mut point) = if lead & 0xe0 == 0xc0 {
        (2, 0x80u32, (lead & 0x1f) as u32)
    } else if lead & 0xf0 == 0xe0 {
        (3, 0x800, (lead & 0x0f) as u32)
    } else if lead & 0xf8 == 0xf0 {
        (4, 0x10000, (lead & 0x07) as u32)
    } else {
        return None;
    };
    if index + width > data.len() {
        return None;
    }
    for byte in &data[index + 1..index + width] {
        if byte & 0xc0 != 0x80 {
            return None;
        }
        point = (point << 6) | (byte & 0x3f) as u32;
    }
    if point < min || point > 0x10ffff || (0xd800..=0xdfff).contains(&point) || !is_text(point) {
        return None;
    }
    Some((char::from_u32(point)?, width))
}

fn utf16_text(data: &[u8], index: usize, big: bool) -> Option<(char, usize)> {
    let unit = read_u16_order(data, index, big)?;
    if (0xd800..=0xdbff).contains(&unit) {
        let low = read_u16_order(data, index + 2, big)?;
        if !(0xdc00..=0xdfff).contains(&low) {
            return None;
        }
        let point = 0x10000 + (((unit as u32 - 0xd800) << 10) | (low as u32 - 0xdc00));
        if !is_text(point) {
            return None;
        }
        return Some((char::from_u32(point)?, 4));
    }
    if (0xdc00..=0xdfff).contains(&unit) || unit == 0 || !is_text(unit as u32) {
        return None;
    }
    // A low byte of zero with an ASCII-text high byte is the other endian's
    // single-byte text (U+0077 is 77 00, not U+7700). U+0100 keeps a zero byte
    // whose other byte is not itself text, so that character stays.
    if unit > 0xff && unit & 0xff == 0 {
        let high = (unit >> 8) as u32;
        if high < 0x80 && is_text(high) {
            return None;
        }
    }
    Some((char::from_u32(unit as u32)?, 2))
}

fn is_text(point: u32) -> bool {
    // Letters, marks, numbers, punctuation, symbols, and space separators.
    // Controls, format characters, surrogates, private-use, and unassigned
    // code points stay out of a text run so a combining mark cannot split a word.
    matches!(general_category(point), 1..=23)
}

impl Cover {
    fn new(len: usize) -> Self {
        Self {
            bits: vec![0; len.div_ceil(64)],
            len,
        }
    }

    fn hits(&self, index: usize) -> bool {
        if index >= self.len {
            return false;
        }
        let cell = self.bits.get(index / 64).copied().unwrap_or(0);
        cell & (1u64 << (index % 64)) != 0
    }

    fn mark(&mut self, start: usize, mut end: usize) {
        if start >= self.len || end <= start {
            return;
        }
        end = end.min(self.len);
        let mut index = start;
        while index < end {
            let word = index / 64;
            let bit = index % 64;
            let span = (end - index).min(64 - bit);
            let mask = if span == 64 {
                u64::MAX
            } else {
                ((1u64 << span) - 1) << bit
            };
            if let Some(cell) = self.bits.get_mut(word) {
                *cell |= mask;
            }
            index += span;
        }
    }
}

fn classify(value: &str) -> Vec<&'static str> {
    let mut classes = Vec::new();
    if is_url(value) {
        classes.push("url");
    }
    if is_path(value) {
        classes.push("path");
    }
    if is_key(value) {
        classes.push("key");
    }
    if is_format(value) {
        classes.push("format_string");
    }
    if is_keyword(value) {
        classes.push("keyword");
    }
    if is_threshold(value) {
        classes.push("threshold");
    }
    classes
}

fn is_url(value: &str) -> bool {
    ["https://", "http://", "ftp://", "file://", "ws://", "wss://"]
        .iter()
        .any(|prefix| starts_with_ignore_ascii(value, prefix))
}

fn is_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if value.starts_with('/')
        || value.starts_with('\\')
        || value.starts_with("./")
        || value.starts_with(".\\")
        || value.starts_with("../")
        || value.starts_with("..\\")
    {
        return true;
    }
    (value.contains('/') || value.contains('\\')) && value.chars().any(|c| c.is_ascii_alphabetic())
}

fn is_key(value: &str) -> bool {
    if let Some((left, _)) = value.split_once('=') {
        return is_ident(left);
    }
    if !value.contains("://") {
        if let Some((left, right)) = value.split_once(':') {
            let path_separator = right.starts_with('\\') || right.starts_with('/');
            if is_ident(left) && !right.is_empty() && !path_separator {
                return true;
            }
        }
    }
    value.len() >= MIN_CHARS
        && is_ident(value)
        && (value.contains('_') || value.contains('-'))
        && !value.contains('/')
        && !value.contains('\\')
}

fn is_ident(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(character) if character.is_ascii_alphabetic() || character == '_' => {}
        _ => return false,
    }
    chars.all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.'))
}

fn is_format(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{' {
            let rest = &value[index + 1..];
            if rest.starts_with('}') {
                return true;
            }
            let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 && rest[digits..].starts_with('}') {
                return true;
            }
        }
        if bytes[index] == b'%' && printf_conversion(&bytes[index + 1..]) {
            return true;
        }
        index += 1;
    }
    false
}

fn printf_conversion(bytes: &[u8]) -> bool {
    let mut index = 0;
    if bytes.first() == Some(&b'%') {
        return false;
    }
    while index < bytes.len() && matches!(bytes[index], b'-' | b'+' | b' ' | b'#' | b'0') {
        index += 1;
    }
    if bytes.get(index) == Some(&b'*') {
        index += 1;
    } else {
        while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
            index += 1;
        }
    }
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        if bytes.get(index) == Some(&b'*') {
            index += 1;
        } else {
            while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
                index += 1;
            }
        }
    }
    if let Some(marker) = bytes.get(index).copied() {
        if matches!(marker, b'h' | b'l' | b'z' | b'j' | b't' | b'L') {
            index += 1;
            if bytes.get(index) == Some(&marker) && (marker == b'h' || marker == b'l') {
                index += 1;
            }
        }
    }
    matches!(
        bytes.get(index).copied(),
        Some(
            b'd' | b'i'
                | b'u'
                | b'o'
                | b'x'
                | b'X'
                | b'e'
                | b'E'
                | b'f'
                | b'F'
                | b'g'
                | b'G'
                | b'a'
                | b'A'
                | b'c'
                | b's'
                | b'p'
                | b'n'
        )
    )
}

fn is_keyword(value: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "password",
        "secret",
        "token",
        "admin",
        "credential",
        "authorization",
        "debug",
        "license",
        "copyright",
        "error",
        "failed",
        "private",
    ];
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| KEYWORDS.iter().any(|keyword| word.eq_ignore_ascii_case(keyword)))
}

fn is_threshold(value: &str) -> bool {
    let lower: String = value
        .chars()
        .map(|character| {
            if character.is_ascii() {
                character.to_ascii_lowercase()
            } else {
                character
            }
        })
        .collect();
    let bytes = lower.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !matches!(bytes[index], b'>' | b'<' | b'=' | b'!') {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && matches!(bytes[index], b'>' | b'<' | b'=' | b'!') {
            index += 1;
        }
        let operator = &bytes[start..index];
        let comparison = matches!(operator, b">" | b"<" | b">=" | b"<=" | b"==" | b"!=");
        while index < bytes.len() && bytes[index] == b' ' {
            index += 1;
        }
        if comparison && index < bytes.len() && bytes[index].is_ascii_digit() {
            return true;
        }
    }
    for word in ["threshold", "limit", "maximum", "minimum"] {
        let Some(position) = lower.find(word) else {
            continue;
        };
        let boundary = position == 0 || !lower.as_bytes()[position - 1].is_ascii_alphanumeric();
        let after = position + word.len();
        let after_boundary = after == lower.len() || !lower.as_bytes()[after].is_ascii_alphanumeric();
        if boundary && after_boundary && (lower[..position].chars().any(|c| c.is_ascii_digit()) || lower[after..].chars().any(|c| c.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

fn starts_with_ignore_ascii(value: &str, prefix: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

enum Matcher {
    Literal,
    Nfa(Vec<Op>),
    Backtrack(Expr),
}

fn select(
    hits: &[Hit],
    pattern: &str,
    matcher: Matcher,
    case_sensitive: bool,
) -> std::result::Result<Vec<Hit>, String> {
    let mut matched = Vec::new();
    match matcher {
        Matcher::Literal => {
            for hit in hits {
                if contains_text(&hit.value, pattern, case_sensitive) {
                    matched.push(clone_hit(hit));
                }
            }
        }
        Matcher::Nfa(code) => {
            let mut steps = 0u64;
            let cap = MAX_NFA_SEARCH_STEPS;
            for hit in hits {
                let chars: Vec<char> = hit.value.chars().collect();
                if nfa_match(&code, &chars, case_sensitive, &mut steps, cap)? {
                    matched.push(clone_hit(hit));
                }
            }
        }
        Matcher::Backtrack(expression) => {
            let mut steps = 0u32;
            for hit in hits {
                if regex_match_budget(&expression, &hit.value, case_sensitive, &mut steps)? {
                    matched.push(clone_hit(hit));
                }
            }
        }
    }
    Ok(matched)
}

fn clone_hit(hit: &Hit) -> Hit {
    Hit {
        address: hit.address,
        section: hit.section.clone(),
        value: hit.value.clone(),
        encoding: hit.encoding,
        terminated: hit.terminated,
        byte_length: hit.byte_length,
        classes: hit.classes.clone(),
        clipped: hit.clipped,
    }
}

fn contains_text(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        return haystack.contains(needle);
    }
    let folded: Vec<char> = needle.chars().map(fold_char).collect();
    if folded.is_empty() {
        return true;
    }
    // Same folded-code-point hits as a window compare, in time linear in both lengths.
    let borders = prefix_borders(&folded);
    let mut matched = 0usize;
    for character in haystack.chars().map(fold_char) {
        while matched > 0 && character != folded[matched] {
            matched = borders[matched - 1];
        }
        if character == folded[matched] {
            matched += 1;
            if matched == folded.len() {
                return true;
            }
        }
    }
    false
}

fn prefix_borders(needle: &[char]) -> Vec<usize> {
    let mut borders = vec![0usize; needle.len()];
    let mut length = 0usize;
    let mut index = 1usize;
    while index < needle.len() {
        if needle[index] == needle[length] {
            length += 1;
            borders[index] = length;
            index += 1;
        } else if length > 0 {
            length = borders[length - 1];
        } else {
            index += 1;
        }
    }
    borders
}

fn fold_char(character: char) -> char {
    if character.is_ascii() {
        return character.to_ascii_lowercase();
    }
    let mut lower = character.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(one), None) => one,
        _ => character,
    }
}

fn parse_address(value: &str) -> std::result::Result<u64, String> {
    let Some(digits) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) else {
        return Err("Use an explicit hexadecimal u64 string address.".into());
    };
    if digits.is_empty() || digits.len() > 16 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Use an explicit hexadecimal u64 string address.".into());
    }
    u64::from_str_radix(digits, 16).map_err(|_| "Use an explicit hexadecimal u64 string address.".into())
}

fn reject_unknown(args: &Json, allowed: &[&str]) -> std::result::Result<(), String> {
    let Obj(map) = args else {
        return Err("Expected object".into());
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("Unexpected argument {key}"));
        }
    }
    Ok(())
}

fn optional_text<'a>(args: &'a Json, key: &str) -> std::result::Result<Option<&'a str>, String> {
    match args.get(key) {
        Err(_) => Ok(None),
        Ok(value) => value
            .text()
            .map(Some)
            .map_err(|_| format!("{key} must be text")),
    }
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn js(value: &str) -> Json {
    Str(value.to_string())
}

fn num(value: u64) -> Json {
    Num(value.to_string())
}

fn hex_addr(value: u64) -> String {
    format!("{value:#x}")
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn read_u16_order(bytes: &[u8], at: usize, big: bool) -> Option<u16> {
    let pair = bytes.get(at..at + 2)?;
    Some(if big {
        u16::from_be_bytes([pair[0], pair[1]])
    } else {
        u16::from_le_bytes([pair[0], pair[1]])
    })
}

fn read_endian(bytes: &[u8], at: usize, width: usize, little: bool) -> std::result::Result<u64, String> {
    let slice = bytes
        .get(at..at.checked_add(width).ok_or("Binary header offset overflow")?)
        .ok_or("Truncated binary header")?;
    let mut padded = [0u8; 8];
    if little {
        padded[..width].copy_from_slice(slice);
        Ok(u64::from_le_bytes(padded))
    } else {
        padded[8 - width..].copy_from_slice(slice);
        Ok(u64::from_be_bytes(padded))
    }
}

fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut hash = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut block = [0u8; 64];
    let mut filled = 0usize;
    let bit_len = (data.len() as u64).saturating_mul(8);
    let absorb = |hash: &mut [u32; 8], block: &[u8; 64]| {
        let mut words = [0u32; 64];
        for (index, chunk) in block.chunks(4).enumerate() {
            words[index] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut a = hash[0];
        let mut b = hash[1];
        let mut c = hash[2];
        let mut d = hash[3];
        let mut e = hash[4];
        let mut f = hash[5];
        let mut g = hash[6];
        let mut h = hash[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
        hash[5] = hash[5].wrapping_add(f);
        hash[6] = hash[6].wrapping_add(g);
        hash[7] = hash[7].wrapping_add(h);
    };
    for byte in data {
        block[filled] = *byte;
        filled += 1;
        if filled == 64 {
            absorb(&mut hash, &block);
            filled = 0;
        }
    }
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        for slot in block.iter_mut().skip(filled) {
            *slot = 0;
        }
        absorb(&mut hash, &block);
        block = [0; 64];
    } else {
        for slot in block.iter_mut().take(56).skip(filled) {
            *slot = 0;
        }
    }
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    absorb(&mut hash, &block);
    let mut out = String::with_capacity(64);
    for word in hash {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[derive(Clone)]
enum Atom {
    Char(char),
    Any,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        props: Vec<(bool, Prop)>,
        negated_sets: Vec<Vec<(char, char)>>,
    },
    Start,
    End,
    Group(Option<u16>, Box<Expr>),
    Look {
        behind: bool,
        negative: bool,
        inner: Box<Expr>,
    },
    BackRef(u16),
}

#[derive(Clone, Copy)]
enum Prop {
    Cat(u8),
    Group(u8),
    Any,
    Ascii,
    Assigned,
    Alphabetic,
    Lower,
    Upper,
    White,
    Hex,
    AsciiHex,
    Emoji,
    IdStart,
    IdContinue,
    XidStart,
    XidContinue,
    Math,
    Dash,
    Script(u8),
    ScriptExt(u8),
}

#[derive(Clone)]
struct Piece {
    atom: Atom,
    min: u32,
    max: Option<u32>,
    greedy: bool,
}

#[derive(Clone)]
struct Expr {
    alts: Vec<Vec<Piece>>,
    groups: u16,
}

struct Engine<'a> {
    chars: &'a [char],
    case_sensitive: bool,
    steps: u32,
    caps: Vec<Option<(usize, usize)>>,
}

struct MatchEnd {
    pos: usize,
    caps: Vec<Option<(usize, usize)>>,
}

#[derive(Clone)]
struct Choice {
    again: bool,
    pos: usize,
    taken: u32,
    caps: Vec<Option<(usize, usize)>>,
}

struct Frame<'a> {
    seq: &'a [Piece],
    index: usize,
    pos: usize,
    taken: u32,
    phase: u8,
    choices: Vec<Choice>,
    choice_i: usize,
    caps: Vec<Option<(usize, usize)>>,
}

struct Parse<'a> {
    chars: &'a [char],
    cursor: usize,
    next_group: u16,
    backrefs: Vec<u16>,
    depth: u32,
}

fn parse_regex(pattern: &str) -> std::result::Result<Expr, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = Parse {
        chars: &chars,
        cursor: 0,
        next_group: 0,
        backrefs: Vec::new(),
        depth: 0,
    };
    let mut expression = parser.parse_alt()?;
    if parser.cursor != parser.chars.len() {
        return Err("Invalid regular expression".into());
    }
    for id in &parser.backrefs {
        if *id == 0 || *id > parser.next_group {
            return Err("Invalid regular expression".into());
        }
    }
    expression.groups = parser.next_group;
    Ok(expression)
}

impl<'a> Parse<'a> {
    fn parse_alt(&mut self) -> std::result::Result<Expr, String> {
        self.depth += 1;
        if self.depth > 128 {
            return Err("Invalid regular expression".into());
        }
        let parsed = self.parse_alt_body();
        self.depth -= 1;
        parsed
    }

    fn parse_alt_body(&mut self) -> std::result::Result<Expr, String> {
        let mut alts = vec![self.parse_concat()?];
        while self.chars.get(self.cursor) == Some(&'|') {
            self.cursor += 1;
            alts.push(self.parse_concat()?);
        }
        Ok(Expr { alts, groups: 0 })
    }

    fn parse_concat(&mut self) -> std::result::Result<Vec<Piece>, String> {
        let mut pieces = Vec::new();
        while let Some(character) = self.chars.get(self.cursor).copied() {
            if character == '|' || character == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let (min, max, greedy) = self.parse_quantifier()?;
            if min > max.unwrap_or(u32::MAX) {
                return Err("Invalid regular expression".into());
            }
            pieces.push(Piece { atom, min, max, greedy });
        }
        Ok(pieces)
    }

    fn parse_atom(&mut self) -> std::result::Result<Atom, String> {
        let character = self.chars.get(self.cursor).copied().ok_or("Invalid regular expression")?;
        self.cursor += 1;
        match character {
            '.' => Ok(Atom::Any),
            '^' => Ok(Atom::Start),
            '$' => Ok(Atom::End),
            '(' => self.parse_group(),
            '[' => self.parse_class(),
            '\\' => self.parse_escape(false),
            '*' | '+' | '?' | '{' | ')' => Err("Invalid regular expression".into()),
            other => Ok(Atom::Char(other)),
        }
    }

    fn parse_group(&mut self) -> std::result::Result<Atom, String> {
        if self.chars.get(self.cursor) != Some(&'?') {
            let id = self.alloc_group()?;
            let inner = self.parse_alt()?;
            self.expect(')')?;
            return Ok(Atom::Group(Some(id), Box::new(inner)));
        }
        self.cursor += 1;
        let kind = self.chars.get(self.cursor).copied().ok_or("Invalid regular expression")?;
        self.cursor += 1;
        match kind {
            ':' => {
                let inner = self.parse_alt()?;
                self.expect(')')?;
                Ok(Atom::Group(None, Box::new(inner)))
            }
            '=' => {
                let inner = self.parse_alt()?;
                self.expect(')')?;
                Ok(Atom::Look { behind: false, negative: false, inner: Box::new(inner) })
            }
            '!' => {
                let inner = self.parse_alt()?;
                self.expect(')')?;
                Ok(Atom::Look { behind: false, negative: true, inner: Box::new(inner) })
            }
            '<' => {
                let next = self.chars.get(self.cursor).copied().ok_or("Invalid regular expression")?;
                if next != '=' && next != '!' {
                    return Err("Invalid regular expression".into());
                }
                self.cursor += 1;
                let inner = self.parse_alt()?;
                self.expect(')')?;
                Ok(Atom::Look { behind: true, negative: next == '!', inner: Box::new(inner) })
            }
            _ => Err("Invalid regular expression".into()),
        }
    }

    fn alloc_group(&mut self) -> std::result::Result<u16, String> {
        if self.next_group == 1024 {
            return Err("Invalid regular expression".into());
        }
        let id = self.next_group;
        self.next_group += 1;
        Ok(id)
    }

    fn expect(&mut self, wanted: char) -> std::result::Result<(), String> {
        if self.chars.get(self.cursor) != Some(&wanted) {
            return Err("Invalid regular expression".into());
        }
        self.cursor += 1;
        Ok(())
    }

    fn parse_class(&mut self) -> std::result::Result<Atom, String> {
        let negated = if self.chars.get(self.cursor) == Some(&'^') {
            self.cursor += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut props = Vec::new();
        let mut negated_sets = Vec::new();
        if self.chars.get(self.cursor) == Some(&']') {
            ranges.push((']', ']'));
            self.cursor += 1;
        }
        while let Some(character) = self.chars.get(self.cursor).copied() {
            if character == ']' {
                self.cursor += 1;
                return Ok(Atom::Class { negated, ranges, props, negated_sets });
            }
            let start = if character == '\\' {
                self.cursor += 1;
                self.class_escape(&mut ranges, &mut props, &mut negated_sets)?
            } else {
                self.cursor += 1;
                Some(character)
            };
            if let Some(start) = start {
                if self.chars.get(self.cursor) == Some(&'-')
                    && self.chars.get(self.cursor + 1).is_some_and(|next| *next != ']')
                {
                    self.cursor += 1;
                    let end = if self.chars.get(self.cursor) == Some(&'\\') {
                        self.cursor += 1;
                        self.class_escape(&mut ranges, &mut props, &mut negated_sets)?
                            .ok_or("Invalid regular expression")?
                    } else {
                        let end = self.chars.get(self.cursor).copied().ok_or("Invalid regular expression")?;
                        self.cursor += 1;
                        end
                    };
                    if (end as u32) < (start as u32) {
                        return Err("Invalid regular expression".into());
                    }
                    ranges.push((start, end));
                } else {
                    ranges.push((start, start));
                }
            }
        }
        Err("Invalid regular expression".into())
    }

    fn class_escape(
        &mut self,
        ranges: &mut Vec<(char, char)>,
        props: &mut Vec<(bool, Prop)>,
        negated_sets: &mut Vec<Vec<(char, char)>>,
    ) -> std::result::Result<Option<char>, String> {
        match self.parse_escape(true)? {
            Atom::Char(character) => Ok(Some(character)),
            Atom::Class {
                negated,
                ranges: extra,
                props: extra_props,
                negated_sets: extra_sets,
            } => {
                absorb_class(negated, extra, extra_props, extra_sets, ranges, props, negated_sets);
                Ok(None)
            }
            _ => Err("Invalid regular expression".into()),
        }
    }

    fn parse_escape(&mut self, in_class: bool) -> std::result::Result<Atom, String> {
        let character = self.chars.get(self.cursor).copied().ok_or("Invalid regular expression")?;
        self.cursor += 1;
        match character {
            'n' => Ok(Atom::Char('\n')),
            'r' => Ok(Atom::Char('\r')),
            't' => Ok(Atom::Char('\t')),
            'u' => Ok(Atom::Char(self.parse_unicode()?)),
            'd' => Ok(shorthand(false, vec![('0', '9')])),
            'D' => Ok(shorthand(true, vec![('0', '9')])),
            'w' => Ok(shorthand(false, vec![('A', 'Z'), ('a', 'z'), ('0', '9'), ('_', '_')])),
            'W' => Ok(shorthand(true, vec![('A', 'Z'), ('a', 'z'), ('0', '9'), ('_', '_')])),
            's' => Ok(shorthand(false, whitespace_ranges())),
            'S' => Ok(shorthand(true, whitespace_ranges())),
            'p' => self.parse_property(false),
            'P' => self.parse_property(true),
            '0' => {
                if self.chars.get(self.cursor).is_some_and(|next| next.is_ascii_digit()) {
                    return Err("Invalid regular expression".into());
                }
                Ok(Atom::Char('\0'))
            }
            '1'..='9' => self.parse_backref(character),
            'k' | 'b' | 'B' | 'A' | 'Z' => Err("Invalid regular expression: unsupported escape".into()),
            other if "\\.^$|*+?()[]{}-/".contains(other) || (in_class && other == ']') => Ok(Atom::Char(other)),
            other if other.is_ascii_alphabetic() => Err("Invalid regular expression: unsupported escape".into()),
            other => Ok(Atom::Char(other)),
        }
    }

    fn parse_backref(&mut self, first: char) -> std::result::Result<Atom, String> {
        let mut number = first.to_digit(10).ok_or("Invalid regular expression")?;
        while self.chars.get(self.cursor).is_some_and(|next| next.is_ascii_digit()) {
            let digit = self.chars[self.cursor].to_digit(10).ok_or("Invalid regular expression")?;
            self.cursor += 1;
            number = number.saturating_mul(10).saturating_add(digit);
            if number > 1024 {
                return Err("Invalid regular expression".into());
            }
        }
        if number == 0 {
            return Err("Invalid regular expression".into());
        }
        self.backrefs.push(number as u16);
        Ok(Atom::BackRef((number - 1) as u16))
    }

    fn parse_property(&mut self, negated: bool) -> std::result::Result<Atom, String> {
        if self.chars.get(self.cursor) != Some(&'{') {
            return Err("Invalid regular expression".into());
        }
        self.cursor += 1;
        let start = self.cursor;
        while self.chars.get(self.cursor).is_some_and(|character| *character != '}') {
            self.cursor += 1;
        }
        if self.chars.get(self.cursor) != Some(&'}') || self.cursor == start {
            return Err("Invalid regular expression".into());
        }
        let name: String = self.chars[start..self.cursor].iter().collect();
        self.cursor += 1;
        let prop = lookup_prop(&name)?;
        Ok(Atom::Class {
            negated: false,
            ranges: Vec::new(),
            props: vec![(negated, prop)],
            negated_sets: Vec::new(),
        })
    }

    fn parse_unicode(&mut self) -> std::result::Result<char, String> {
        if self.chars.get(self.cursor) == Some(&'{') {
            self.cursor += 1;
            let start = self.cursor;
            while self.chars.get(self.cursor).is_some_and(|character| character.is_ascii_hexdigit()) {
                self.cursor += 1;
            }
            if self.chars.get(self.cursor) != Some(&'}') || self.cursor == start {
                return Err("Invalid regular expression".into());
            }
            let digits: String = self.chars[start..self.cursor].iter().collect();
            self.cursor += 1;
            let point = u32::from_str_radix(&digits, 16).map_err(|_| "Invalid regular expression".to_string())?;
            return char::from_u32(point).ok_or("Invalid regular expression".into());
        }
        if self.cursor + 4 > self.chars.len() {
            return Err("Invalid regular expression".into());
        }
        let digits: String = self.chars[self.cursor..self.cursor + 4].iter().collect();
        self.cursor += 4;
        if !digits.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err("Invalid regular expression".into());
        }
        let point = u32::from_str_radix(&digits, 16).map_err(|_| "Invalid regular expression".to_string())?;
        char::from_u32(point).ok_or("Invalid regular expression".into())
    }

    fn parse_quantifier(&mut self) -> std::result::Result<(u32, Option<u32>, bool), String> {
        let Some(character) = self.chars.get(self.cursor).copied() else {
            return Ok((1, Some(1), true));
        };
        let (min, max) = match character {
            '*' => (0, None),
            '+' => (1, None),
            '?' => (0, Some(1)),
            '{' => {
                self.cursor += 1;
                let min = self.parse_bound()?;
                let max = if self.chars.get(self.cursor) == Some(&',') {
                    self.cursor += 1;
                    if self.chars.get(self.cursor) == Some(&'}') {
                        None
                    } else {
                        Some(self.parse_bound()?)
                    }
                } else {
                    Some(min)
                };
                if self.chars.get(self.cursor) != Some(&'}') {
                    return Err("Invalid regular expression".into());
                }
                (min, max)
            }
            _ => return Ok((1, Some(1), true)),
        };
        self.cursor += 1;
        let greedy = if self.chars.get(self.cursor) == Some(&'?') {
            self.cursor += 1;
            false
        } else {
            true
        };
        if max.is_some_and(|bound| bound > 10_000) || min > 10_000 {
            return Err("Invalid regular expression: repeat bound exceeds 10000".into());
        }
        Ok((min, max, greedy))
    }

    fn parse_bound(&mut self) -> std::result::Result<u32, String> {
        let start = self.cursor;
        while self.chars.get(self.cursor).is_some_and(|character| character.is_ascii_digit()) {
            self.cursor += 1;
        }
        if self.cursor == start {
            return Err("Invalid regular expression".into());
        }
        self.chars[start..self.cursor]
            .iter()
            .collect::<String>()
            .parse()
            .map_err(|_| "Invalid regular expression".into())
    }
}

fn shorthand(negated: bool, ranges: Vec<(char, char)>) -> Atom {
    Atom::Class {
        negated,
        ranges,
        props: Vec::new(),
        negated_sets: Vec::new(),
    }
}

fn whitespace_ranges() -> Vec<(char, char)> {
    vec![
        ('\t', '\r'),
        (' ', ' '),
        ('\u{00a0}', '\u{00a0}'),
        ('\u{1680}', '\u{1680}'),
        ('\u{2000}', '\u{200a}'),
        ('\u{2028}', '\u{2029}'),
        ('\u{202f}', '\u{202f}'),
        ('\u{205f}', '\u{205f}'),
        ('\u{3000}', '\u{3000}'),
        ('\u{feff}', '\u{feff}'),
    ]
}

fn absorb_class(
    negated: bool,
    ranges: Vec<(char, char)>,
    props: Vec<(bool, Prop)>,
    negated_sets: Vec<Vec<(char, char)>>,
    into_ranges: &mut Vec<(char, char)>,
    into_props: &mut Vec<(bool, Prop)>,
    into_sets: &mut Vec<Vec<(char, char)>>,
) {
    if negated {
        if !ranges.is_empty() {
            into_sets.push(ranges);
        }
        for (neg, prop) in props {
            into_props.push((!neg, prop));
        }
        for set in negated_sets {
            into_ranges.extend(set);
        }
    } else {
        into_ranges.extend(ranges);
        into_props.extend(props);
        into_sets.extend(negated_sets);
    }
}

fn needs_backtrack(expression: &Expr) -> bool {
    expression.alts.iter().any(|sequence| sequence.iter().any(|piece| atom_needs_backtrack(&piece.atom)))
}

fn atom_needs_backtrack(atom: &Atom) -> bool {
    match atom {
        Atom::BackRef(_) | Atom::Look { .. } => true,
        Atom::Group(_, inner) => needs_backtrack(inner),
        _ => false,
    }
}

fn regex_match(expression: &Expr, text: &str, case_sensitive: bool) -> std::result::Result<bool, String> {
    let mut steps = 0u32;
    regex_match_budget(expression, text, case_sensitive, &mut steps)
}

fn regex_match_budget(
    expression: &Expr,
    text: &str,
    case_sensitive: bool,
    steps: &mut u32,
) -> std::result::Result<bool, String> {
    let chars: Vec<char> = text.chars().collect();
    if !needs_backtrack(expression) {
        let code = compile_program(expression)?;
        return nfa_match(&code, &chars, case_sensitive, &mut 0, MAX_NFA_SEARCH_STEPS);
    }
    let mut engine = Engine {
        chars: &chars,
        case_sensitive,
        steps: *steps,
        caps: vec![None; expression.groups as usize],
    };
    let anchored = expression.alts.iter().all(|seq| {
        matches!(seq.first().map(|piece| &piece.atom), Some(Atom::Start)) && piece_required(seq)
    });
    let last = if anchored { 0 } else { chars.len() };
    let mut matched = false;
    let mut failure = None;
    for start in 0..=last {
        engine.caps.fill(None);
        match engine.expr_first(expression, start) {
            Ok(true) => {
                matched = true;
                break;
            }
            Ok(false) => {}
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    *steps = engine.steps;
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(matched)
}

fn piece_required(seq: &[Piece]) -> bool {
    seq.first().is_some_and(|piece| piece.min >= 1)
}

impl Engine<'_> {
    fn bump(&mut self) -> std::result::Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_SEARCH_STEPS {
            Err("Regular expression exceeded the match work bound".into())
        } else {
            Ok(())
        }
    }

    fn expr_first(&mut self, expression: &Expr, pos: usize) -> std::result::Result<bool, String> {
        let saved = self.caps.clone();
        for sequence in &expression.alts {
            self.caps.clone_from(&saved);
            let mut paths = self.explore(sequence, pos, false)?;
            if let Some(path) = paths.pop() {
                self.caps = path.caps;
                return Ok(true);
            }
        }
        self.caps = saved;
        Ok(false)
    }

    fn expr_paths(&mut self, expression: &Expr, pos: usize) -> std::result::Result<Vec<MatchEnd>, String> {
        let saved = self.caps.clone();
        let mut paths = Vec::new();
        for sequence in &expression.alts {
            self.caps.clone_from(&saved);
            paths.extend(self.explore(sequence, pos, true)?);
            if paths.len() > self.chars.len().saturating_add(1) {
                return Err("Regular expression exceeded the match work bound".into());
            }
        }
        self.caps = saved;
        Ok(paths)
    }

    fn explore(&mut self, seq: &[Piece], pos: usize, all: bool) -> std::result::Result<Vec<MatchEnd>, String> {
        let mut found = Vec::new();
        let mut stack = vec![Frame {
            seq,
            index: 0,
            pos,
            taken: 0,
            phase: 0,
            choices: Vec::new(),
            choice_i: 0,
            caps: self.caps.clone(),
        }];
        while let Some(mut frame) = stack.pop() {
            self.bump()?;
            if frame.index >= frame.seq.len() {
                found.push(MatchEnd { pos: frame.pos, caps: frame.caps });
                if !all {
                    return Ok(found);
                }
                if found.len() > self.chars.len().saturating_add(1) {
                    return Err("Regular expression exceeded the match work bound".into());
                }
                continue;
            }
            if frame.phase == 0 {
                let piece_index = frame.index;
                let min = frame.seq[piece_index].min;
                let max = frame.seq[piece_index].max.unwrap_or(u32::MAX);
                let greedy = frame.seq[piece_index].greedy;
                let zero = frame.seq[piece_index].atom.atom_width_zero();
                let at = frame.pos;
                let taken = frame.taken;
                let mut expansions = Vec::new();
                if taken < max {
                    self.caps.clone_from(&frame.caps);
                    let atom = frame.seq[piece_index].atom.clone();
                    for end in self.atom_ends(&atom, at)? {
                        if end.pos == at && taken > 0 {
                            continue;
                        }
                        if end.pos == at && zero && taken >= min {
                            continue;
                        }
                        expansions.push(Choice {
                            again: true,
                            pos: end.pos,
                            taken: taken + 1,
                            caps: end.caps,
                        });
                    }
                }
                let rest = if taken >= min {
                    Some(Choice {
                        again: false,
                        pos: at,
                        taken: 0,
                        caps: frame.caps.clone(),
                    })
                } else {
                    None
                };
                let mut choices = Vec::new();
                if greedy {
                    choices.append(&mut expansions);
                    if let Some(rest) = rest {
                        choices.push(rest);
                    }
                } else if let Some(rest) = rest {
                    choices.push(rest);
                    choices.append(&mut expansions);
                } else {
                    choices.append(&mut expansions);
                }
                frame.choices = choices;
                frame.phase = 1;
                frame.choice_i = 0;
            }
            if frame.choice_i >= frame.choices.len() {
                continue;
            }
            let choice = frame.choices[frame.choice_i].clone();
            frame.choice_i += 1;
            let seq = frame.seq;
            let index = frame.index;
            stack.push(frame);
            stack.push(Frame {
                seq,
                index: if choice.again { index } else { index + 1 },
                pos: choice.pos,
                taken: if choice.again { choice.taken } else { 0 },
                phase: 0,
                choices: Vec::new(),
                choice_i: 0,
                caps: choice.caps,
            });
        }
        Ok(found)
    }

    fn atom_ends(&mut self, atom: &Atom, pos: usize) -> std::result::Result<Vec<MatchEnd>, String> {
        self.bump()?;
        let caps = self.caps.clone();
        match atom {
            Atom::Char(character) => Ok(self.char_at(pos, *character).into_iter().map(|end| MatchEnd { pos: end, caps: caps.clone() }).collect()),
            Atom::Any => match self.chars.get(pos).copied() {
                Some(character) if !matches!(character, '\n' | '\r' | '\u{2028}' | '\u{2029}') => {
                    Ok(vec![MatchEnd { pos: pos + 1, caps }])
                }
                _ => Ok(Vec::new()),
            },
            Atom::Start => Ok(if pos == 0 { vec![MatchEnd { pos, caps }] } else { Vec::new() }),
            Atom::End => Ok(if pos == self.chars.len() { vec![MatchEnd { pos, caps }] } else { Vec::new() }),
            Atom::Class { negated, ranges, props, negated_sets } => {
                match self.chars.get(pos).copied() {
                    Some(character) if self.class_has(character, *negated, ranges, props, negated_sets) => {
                        Ok(vec![MatchEnd { pos: pos + 1, caps }])
                    }
                    _ => Ok(Vec::new()),
                }
            }
            Atom::BackRef(id) => Ok(self.backref_paths(pos, *id, caps)),
            Atom::Group(id, inner) => {
                let mut paths = self.expr_paths(inner, pos)?;
                if let Some(id) = *id {
                    let slot = id as usize;
                    for path in &mut paths {
                        if let Some(slot) = path.caps.get_mut(slot) {
                            *slot = Some((pos, path.pos));
                        }
                    }
                }
                Ok(paths)
            }
            Atom::Look { behind, negative, inner } => {
                if *behind {
                    self.look_behind(pos, *negative, inner)
                } else {
                    self.look_ahead(pos, *negative, inner)
                }
            }
        }
    }

    fn look_ahead(&mut self, pos: usize, negative: bool, inner: &Expr) -> std::result::Result<Vec<MatchEnd>, String> {
        let saved = self.caps.clone();
        let ok = self.expr_first(inner, pos)?;
        if ok ^ negative {
            let caps = if negative { saved } else { self.caps.clone() };
            Ok(vec![MatchEnd { pos, caps }])
        } else {
            self.caps = saved;
            Ok(Vec::new())
        }
    }

    fn look_behind(&mut self, pos: usize, negative: bool, inner: &Expr) -> std::result::Result<Vec<MatchEnd>, String> {
        let saved = self.caps.clone();
        let starts: Vec<usize> = if let Some(width) = fixed_width(inner) {
            if pos >= width { vec![pos - width] } else { Vec::new() }
        } else {
            (0..=pos).rev().collect()
        };
        let mut matched = None;
        for start in starts {
            self.caps.clone_from(&saved);
            if let Some(path) = self.ending_at(inner, start, pos)? {
                matched = Some(path);
                break;
            }
        }
        if matched.is_some() ^ negative {
            if negative {
                self.caps.clone_from(&saved);
                Ok(vec![MatchEnd { pos, caps: saved }])
            } else {
                let mut path = matched.unwrap_or(MatchEnd { pos, caps: saved });
                path.pos = pos;
                self.caps.clone_from(&path.caps);
                Ok(vec![path])
            }
        } else {
            self.caps = saved;
            Ok(Vec::new())
        }
    }

    fn ending_at(&mut self, expression: &Expr, start: usize, end: usize) -> std::result::Result<Option<MatchEnd>, String> {
        let saved = self.caps.clone();
        for sequence in &expression.alts {
            self.caps.clone_from(&saved);
            let paths = self.explore(sequence, start, true)?;
            if let Some(path) = paths.into_iter().find(|path| path.pos == end) {
                return Ok(Some(path));
            }
        }
        self.caps = saved;
        Ok(None)
    }

    fn backref_paths(&self, pos: usize, id: u16, caps: Vec<Option<(usize, usize)>>) -> Vec<MatchEnd> {
        let Some(slot) = caps.get(id as usize).copied() else {
            return Vec::new();
        };
        let Some((start, end)) = slot else {
            return vec![MatchEnd { pos, caps }];
        };
        if end < start || end > self.chars.len() || start > self.chars.len() {
            return Vec::new();
        }
        let captured = &self.chars[start..end];
        let rest = self.chars.get(pos..).unwrap_or(&[]);
        if rest.len() < captured.len() {
            return Vec::new();
        }
        let same = if self.case_sensitive {
            &rest[..captured.len()] == captured
        } else {
            rest[..captured.len()]
                .iter()
                .zip(captured.iter())
                .all(|(left, right)| fold_char(*left) == fold_char(*right))
        };
        if same {
            vec![MatchEnd { pos: pos + captured.len(), caps }]
        } else {
            Vec::new()
        }
    }

    fn char_at(&self, pos: usize, expected: char) -> Option<usize> {
        let found = *self.chars.get(pos)?;
        let same = if self.case_sensitive {
            found == expected
        } else {
            fold_char(found) == fold_char(expected)
        };
        same.then_some(pos + 1)
    }

    fn class_has(
        &self,
        character: char,
        negated: bool,
        ranges: &[(char, char)],
        props: &[(bool, Prop)],
        negated_sets: &[Vec<(char, char)>],
    ) -> bool {
        class_matches(self.case_sensitive, character, negated, ranges, props, negated_sets)
    }
}

fn class_matches(
    case_sensitive: bool,
    character: char,
    negated: bool,
    ranges: &[(char, char)],
    props: &[(bool, Prop)],
    negated_sets: &[Vec<(char, char)>],
) -> bool {
    let in_range = ranges.iter().any(|range| range_matches(case_sensitive, character, range.0, range.1));
    let in_prop = props.iter().any(|(neg, prop)| prop_has(*prop, character) ^ *neg);
    let in_set = negated_sets
        .iter()
        .any(|set| !set.iter().any(|range| range_matches(case_sensitive, character, range.0, range.1)));
    (in_range || in_prop || in_set) ^ negated
}

const FOLD_SOURCES: &[(u32, u32)] = &[
    (0x0061,0x0041), (0x0062,0x0042), (0x0063,0x0043), (0x0064,0x0044), (0x0065,0x0045), (0x0066,0x0046), (0x0067,0x0047), (0x0068,0x0048),
    (0x0069,0x0049), (0x006a,0x004a), (0x006b,0x004b), (0x006b,0x212a), (0x006c,0x004c), (0x006d,0x004d), (0x006e,0x004e), (0x006f,0x004f),
    (0x0070,0x0050), (0x0071,0x0051), (0x0072,0x0052), (0x0073,0x0053), (0x0074,0x0054), (0x0075,0x0055), (0x0076,0x0056), (0x0077,0x0057),
    (0x0078,0x0058), (0x0079,0x0059), (0x007a,0x005a), (0x00df,0x1e9e), (0x00e0,0x00c0), (0x00e1,0x00c1), (0x00e2,0x00c2), (0x00e3,0x00c3),
    (0x00e4,0x00c4), (0x00e5,0x00c5), (0x00e5,0x212b), (0x00e6,0x00c6), (0x00e7,0x00c7), (0x00e8,0x00c8), (0x00e9,0x00c9), (0x00ea,0x00ca),
    (0x00eb,0x00cb), (0x00ec,0x00cc), (0x00ed,0x00cd), (0x00ee,0x00ce), (0x00ef,0x00cf), (0x00f0,0x00d0), (0x00f1,0x00d1), (0x00f2,0x00d2),
    (0x00f3,0x00d3), (0x00f4,0x00d4), (0x00f5,0x00d5), (0x00f6,0x00d6), (0x00f8,0x00d8), (0x00f9,0x00d9), (0x00fa,0x00da), (0x00fb,0x00db),
    (0x00fc,0x00dc), (0x00fd,0x00dd), (0x00fe,0x00de), (0x00ff,0x0178), (0x0101,0x0100), (0x0103,0x0102), (0x0105,0x0104), (0x0107,0x0106),
    (0x0109,0x0108), (0x010b,0x010a), (0x010d,0x010c), (0x010f,0x010e), (0x0111,0x0110), (0x0113,0x0112), (0x0115,0x0114), (0x0117,0x0116),
    (0x0119,0x0118), (0x011b,0x011a), (0x011d,0x011c), (0x011f,0x011e), (0x0121,0x0120), (0x0123,0x0122), (0x0125,0x0124), (0x0127,0x0126),
    (0x0129,0x0128), (0x012b,0x012a), (0x012d,0x012c), (0x012f,0x012e), (0x0133,0x0132), (0x0135,0x0134), (0x0137,0x0136), (0x013a,0x0139),
    (0x013c,0x013b), (0x013e,0x013d), (0x0140,0x013f), (0x0142,0x0141), (0x0144,0x0143), (0x0146,0x0145), (0x0148,0x0147), (0x014b,0x014a),
    (0x014d,0x014c), (0x014f,0x014e), (0x0151,0x0150), (0x0153,0x0152), (0x0155,0x0154), (0x0157,0x0156), (0x0159,0x0158), (0x015b,0x015a),
    (0x015d,0x015c), (0x015f,0x015e), (0x0161,0x0160), (0x0163,0x0162), (0x0165,0x0164), (0x0167,0x0166), (0x0169,0x0168), (0x016b,0x016a),
    (0x016d,0x016c), (0x016f,0x016e), (0x0171,0x0170), (0x0173,0x0172), (0x0175,0x0174), (0x0177,0x0176), (0x017a,0x0179), (0x017c,0x017b),
    (0x017e,0x017d), (0x0180,0x0243), (0x0183,0x0182), (0x0185,0x0184), (0x0188,0x0187), (0x018c,0x018b), (0x0192,0x0191), (0x0195,0x01f6),
    (0x0199,0x0198), (0x019a,0x023d), (0x019b,0xa7dc), (0x019e,0x0220), (0x01a1,0x01a0), (0x01a3,0x01a2), (0x01a5,0x01a4), (0x01a8,0x01a7),
    (0x01ad,0x01ac), (0x01b0,0x01af), (0x01b4,0x01b3), (0x01b6,0x01b5), (0x01b9,0x01b8), (0x01bd,0x01bc), (0x01bf,0x01f7), (0x01c6,0x01c4),
    (0x01c6,0x01c5), (0x01c9,0x01c7), (0x01c9,0x01c8), (0x01cc,0x01ca), (0x01cc,0x01cb), (0x01ce,0x01cd), (0x01d0,0x01cf), (0x01d2,0x01d1),
    (0x01d4,0x01d3), (0x01d6,0x01d5), (0x01d8,0x01d7), (0x01da,0x01d9), (0x01dc,0x01db), (0x01dd,0x018e), (0x01df,0x01de), (0x01e1,0x01e0),
    (0x01e3,0x01e2), (0x01e5,0x01e4), (0x01e7,0x01e6), (0x01e9,0x01e8), (0x01eb,0x01ea), (0x01ed,0x01ec), (0x01ef,0x01ee), (0x01f3,0x01f1),
    (0x01f3,0x01f2), (0x01f5,0x01f4), (0x01f9,0x01f8), (0x01fb,0x01fa), (0x01fd,0x01fc), (0x01ff,0x01fe), (0x0201,0x0200), (0x0203,0x0202),
    (0x0205,0x0204), (0x0207,0x0206), (0x0209,0x0208), (0x020b,0x020a), (0x020d,0x020c), (0x020f,0x020e), (0x0211,0x0210), (0x0213,0x0212),
    (0x0215,0x0214), (0x0217,0x0216), (0x0219,0x0218), (0x021b,0x021a), (0x021d,0x021c), (0x021f,0x021e), (0x0223,0x0222), (0x0225,0x0224),
    (0x0227,0x0226), (0x0229,0x0228), (0x022b,0x022a), (0x022d,0x022c), (0x022f,0x022e), (0x0231,0x0230), (0x0233,0x0232), (0x023c,0x023b),
    (0x023f,0x2c7e), (0x0240,0x2c7f), (0x0242,0x0241), (0x0247,0x0246), (0x0249,0x0248), (0x024b,0x024a), (0x024d,0x024c), (0x024f,0x024e),
    (0x0250,0x2c6f), (0x0251,0x2c6d), (0x0252,0x2c70), (0x0253,0x0181), (0x0254,0x0186), (0x0256,0x0189), (0x0257,0x018a), (0x0259,0x018f),
    (0x025b,0x0190), (0x025c,0xa7ab), (0x0260,0x0193), (0x0261,0xa7ac), (0x0263,0x0194), (0x0264,0xa7cb), (0x0265,0xa78d), (0x0266,0xa7aa),
    (0x0268,0x0197), (0x0269,0x0196), (0x026a,0xa7ae), (0x026b,0x2c62), (0x026c,0xa7ad), (0x026f,0x019c), (0x0271,0x2c6e), (0x0272,0x019d),
    (0x0275,0x019f), (0x0277,0xa7dd), (0x027c,0xa7e2), (0x027d,0x2c64), (0x0280,0x01a6), (0x0282,0xa7c5), (0x0283,0x01a9), (0x0287,0xa7b1),
    (0x0288,0x01ae), (0x0289,0x0244), (0x028a,0x01b1), (0x028b,0x01b2), (0x028c,0x0245), (0x0292,0x01b7), (0x029d,0xa7b2), (0x029e,0xa7b0),
    (0x0371,0x0370), (0x0373,0x0372), (0x0377,0x0376), (0x037b,0x03fd), (0x037c,0x03fe), (0x037d,0x03ff), (0x03ac,0x0386), (0x03ad,0x0388),
    (0x03ae,0x0389), (0x03af,0x038a), (0x03b1,0x0391), (0x03b2,0x0392), (0x03b3,0x0393), (0x03b4,0x0394), (0x03b5,0x0395), (0x03b6,0x0396),
    (0x03b7,0x0397), (0x03b8,0x0398), (0x03b8,0x03f4), (0x03b9,0x0399), (0x03ba,0x039a), (0x03bb,0x039b), (0x03bc,0x039c), (0x03bd,0x039d),
    (0x03be,0x039e), (0x03bf,0x039f), (0x03c0,0x03a0), (0x03c1,0x03a1), (0x03c3,0x03a3), (0x03c4,0x03a4), (0x03c5,0x03a5), (0x03c6,0x03a6),
    (0x03c7,0x03a7), (0x03c8,0x03a8), (0x03c9,0x03a9), (0x03c9,0x2126), (0x03ca,0x03aa), (0x03cb,0x03ab), (0x03cc,0x038c), (0x03cd,0x038e),
    (0x03ce,0x038f), (0x03d7,0x03cf), (0x03d9,0x03d8), (0x03db,0x03da), (0x03dd,0x03dc), (0x03df,0x03de), (0x03e1,0x03e0), (0x03e3,0x03e2),
    (0x03e5,0x03e4), (0x03e7,0x03e6), (0x03e9,0x03e8), (0x03eb,0x03ea), (0x03ed,0x03ec), (0x03ef,0x03ee), (0x03f2,0x03f9), (0x03f3,0x037f),
    (0x03f8,0x03f7), (0x03fb,0x03fa), (0x0430,0x0410), (0x0431,0x0411), (0x0432,0x0412), (0x0433,0x0413), (0x0434,0x0414), (0x0435,0x0415),
    (0x0436,0x0416), (0x0437,0x0417), (0x0438,0x0418), (0x0439,0x0419), (0x043a,0x041a), (0x043b,0x041b), (0x043c,0x041c), (0x043d,0x041d),
    (0x043e,0x041e), (0x043f,0x041f), (0x0440,0x0420), (0x0441,0x0421), (0x0442,0x0422), (0x0443,0x0423), (0x0444,0x0424), (0x0445,0x0425),
    (0x0446,0x0426), (0x0447,0x0427), (0x0448,0x0428), (0x0449,0x0429), (0x044a,0x042a), (0x044b,0x042b), (0x044c,0x042c), (0x044d,0x042d),
    (0x044e,0x042e), (0x044f,0x042f), (0x0450,0x0400), (0x0451,0x0401), (0x0452,0x0402), (0x0453,0x0403), (0x0454,0x0404), (0x0455,0x0405),
    (0x0456,0x0406), (0x0457,0x0407), (0x0458,0x0408), (0x0459,0x0409), (0x045a,0x040a), (0x045b,0x040b), (0x045c,0x040c), (0x045d,0x040d),
    (0x045e,0x040e), (0x045f,0x040f), (0x0461,0x0460), (0x0463,0x0462), (0x0465,0x0464), (0x0467,0x0466), (0x0469,0x0468), (0x046b,0x046a),
    (0x046d,0x046c), (0x046f,0x046e), (0x0471,0x0470), (0x0473,0x0472), (0x0475,0x0474), (0x0477,0x0476), (0x0479,0x0478), (0x047b,0x047a),
    (0x047d,0x047c), (0x047f,0x047e), (0x0481,0x0480), (0x048b,0x048a), (0x048d,0x048c), (0x048f,0x048e), (0x0491,0x0490), (0x0493,0x0492),
    (0x0495,0x0494), (0x0497,0x0496), (0x0499,0x0498), (0x049b,0x049a), (0x049d,0x049c), (0x049f,0x049e), (0x04a1,0x04a0), (0x04a3,0x04a2),
    (0x04a5,0x04a4), (0x04a7,0x04a6), (0x04a9,0x04a8), (0x04ab,0x04aa), (0x04ad,0x04ac), (0x04af,0x04ae), (0x04b1,0x04b0), (0x04b3,0x04b2),
    (0x04b5,0x04b4), (0x04b7,0x04b6), (0x04b9,0x04b8), (0x04bb,0x04ba), (0x04bd,0x04bc), (0x04bf,0x04be), (0x04c2,0x04c1), (0x04c4,0x04c3),
    (0x04c6,0x04c5), (0x04c8,0x04c7), (0x04ca,0x04c9), (0x04cc,0x04cb), (0x04ce,0x04cd), (0x04cf,0x04c0), (0x04d1,0x04d0), (0x04d3,0x04d2),
    (0x04d5,0x04d4), (0x04d7,0x04d6), (0x04d9,0x04d8), (0x04db,0x04da), (0x04dd,0x04dc), (0x04df,0x04de), (0x04e1,0x04e0), (0x04e3,0x04e2),
    (0x04e5,0x04e4), (0x04e7,0x04e6), (0x04e9,0x04e8), (0x04eb,0x04ea), (0x04ed,0x04ec), (0x04ef,0x04ee), (0x04f1,0x04f0), (0x04f3,0x04f2),
    (0x04f5,0x04f4), (0x04f7,0x04f6), (0x04f9,0x04f8), (0x04fb,0x04fa), (0x04fd,0x04fc), (0x04ff,0x04fe), (0x0501,0x0500), (0x0503,0x0502),
    (0x0505,0x0504), (0x0507,0x0506), (0x0509,0x0508), (0x050b,0x050a), (0x050d,0x050c), (0x050f,0x050e), (0x0511,0x0510), (0x0513,0x0512),
    (0x0515,0x0514), (0x0517,0x0516), (0x0519,0x0518), (0x051b,0x051a), (0x051d,0x051c), (0x051f,0x051e), (0x0521,0x0520), (0x0523,0x0522),
    (0x0525,0x0524), (0x0527,0x0526), (0x0529,0x0528), (0x052b,0x052a), (0x052d,0x052c), (0x052f,0x052e), (0x0561,0x0531), (0x0562,0x0532),
    (0x0563,0x0533), (0x0564,0x0534), (0x0565,0x0535), (0x0566,0x0536), (0x0567,0x0537), (0x0568,0x0538), (0x0569,0x0539), (0x056a,0x053a),
    (0x056b,0x053b), (0x056c,0x053c), (0x056d,0x053d), (0x056e,0x053e), (0x056f,0x053f), (0x0570,0x0540), (0x0571,0x0541), (0x0572,0x0542),
    (0x0573,0x0543), (0x0574,0x0544), (0x0575,0x0545), (0x0576,0x0546), (0x0577,0x0547), (0x0578,0x0548), (0x0579,0x0549), (0x057a,0x054a),
    (0x057b,0x054b), (0x057c,0x054c), (0x057d,0x054d), (0x057e,0x054e), (0x057f,0x054f), (0x0580,0x0550), (0x0581,0x0551), (0x0582,0x0552),
    (0x0583,0x0553), (0x0584,0x0554), (0x0585,0x0555), (0x0586,0x0556), (0x10d0,0x1c90), (0x10d1,0x1c91), (0x10d2,0x1c92), (0x10d3,0x1c93),
    (0x10d4,0x1c94), (0x10d5,0x1c95), (0x10d6,0x1c96), (0x10d7,0x1c97), (0x10d8,0x1c98), (0x10d9,0x1c99), (0x10da,0x1c9a), (0x10db,0x1c9b),
    (0x10dc,0x1c9c), (0x10dd,0x1c9d), (0x10de,0x1c9e), (0x10df,0x1c9f), (0x10e0,0x1ca0), (0x10e1,0x1ca1), (0x10e2,0x1ca2), (0x10e3,0x1ca3),
    (0x10e4,0x1ca4), (0x10e5,0x1ca5), (0x10e6,0x1ca6), (0x10e7,0x1ca7), (0x10e8,0x1ca8), (0x10e9,0x1ca9), (0x10ea,0x1caa), (0x10eb,0x1cab),
    (0x10ec,0x1cac), (0x10ed,0x1cad), (0x10ee,0x1cae), (0x10ef,0x1caf), (0x10f0,0x1cb0), (0x10f1,0x1cb1), (0x10f2,0x1cb2), (0x10f3,0x1cb3),
    (0x10f4,0x1cb4), (0x10f5,0x1cb5), (0x10f6,0x1cb6), (0x10f7,0x1cb7), (0x10f8,0x1cb8), (0x10f9,0x1cb9), (0x10fa,0x1cba), (0x10fd,0x1cbd),
    (0x10fe,0x1cbe), (0x10ff,0x1cbf), (0x13f8,0x13f0), (0x13f9,0x13f1), (0x13fa,0x13f2), (0x13fb,0x13f3), (0x13fc,0x13f4), (0x13fd,0x13f5),
    (0x1c8a,0x1c89), (0x1d79,0xa77d), (0x1d7d,0x2c63), (0x1d8e,0xa7c6), (0x1e01,0x1e00), (0x1e03,0x1e02), (0x1e05,0x1e04), (0x1e07,0x1e06),
    (0x1e09,0x1e08), (0x1e0b,0x1e0a), (0x1e0d,0x1e0c), (0x1e0f,0x1e0e), (0x1e11,0x1e10), (0x1e13,0x1e12), (0x1e15,0x1e14), (0x1e17,0x1e16),
    (0x1e19,0x1e18), (0x1e1b,0x1e1a), (0x1e1d,0x1e1c), (0x1e1f,0x1e1e), (0x1e21,0x1e20), (0x1e23,0x1e22), (0x1e25,0x1e24), (0x1e27,0x1e26),
    (0x1e29,0x1e28), (0x1e2b,0x1e2a), (0x1e2d,0x1e2c), (0x1e2f,0x1e2e), (0x1e31,0x1e30), (0x1e33,0x1e32), (0x1e35,0x1e34), (0x1e37,0x1e36),
    (0x1e39,0x1e38), (0x1e3b,0x1e3a), (0x1e3d,0x1e3c), (0x1e3f,0x1e3e), (0x1e41,0x1e40), (0x1e43,0x1e42), (0x1e45,0x1e44), (0x1e47,0x1e46),
    (0x1e49,0x1e48), (0x1e4b,0x1e4a), (0x1e4d,0x1e4c), (0x1e4f,0x1e4e), (0x1e51,0x1e50), (0x1e53,0x1e52), (0x1e55,0x1e54), (0x1e57,0x1e56),
    (0x1e59,0x1e58), (0x1e5b,0x1e5a), (0x1e5d,0x1e5c), (0x1e5f,0x1e5e), (0x1e61,0x1e60), (0x1e63,0x1e62), (0x1e65,0x1e64), (0x1e67,0x1e66),
    (0x1e69,0x1e68), (0x1e6b,0x1e6a), (0x1e6d,0x1e6c), (0x1e6f,0x1e6e), (0x1e71,0x1e70), (0x1e73,0x1e72), (0x1e75,0x1e74), (0x1e77,0x1e76),
    (0x1e79,0x1e78), (0x1e7b,0x1e7a), (0x1e7d,0x1e7c), (0x1e7f,0x1e7e), (0x1e81,0x1e80), (0x1e83,0x1e82), (0x1e85,0x1e84), (0x1e87,0x1e86),
    (0x1e89,0x1e88), (0x1e8b,0x1e8a), (0x1e8d,0x1e8c), (0x1e8f,0x1e8e), (0x1e91,0x1e90), (0x1e93,0x1e92), (0x1e95,0x1e94), (0x1ea1,0x1ea0),
    (0x1ea3,0x1ea2), (0x1ea5,0x1ea4), (0x1ea7,0x1ea6), (0x1ea9,0x1ea8), (0x1eab,0x1eaa), (0x1ead,0x1eac), (0x1eaf,0x1eae), (0x1eb1,0x1eb0),
    (0x1eb3,0x1eb2), (0x1eb5,0x1eb4), (0x1eb7,0x1eb6), (0x1eb9,0x1eb8), (0x1ebb,0x1eba), (0x1ebd,0x1ebc), (0x1ebf,0x1ebe), (0x1ec1,0x1ec0),
    (0x1ec3,0x1ec2), (0x1ec5,0x1ec4), (0x1ec7,0x1ec6), (0x1ec9,0x1ec8), (0x1ecb,0x1eca), (0x1ecd,0x1ecc), (0x1ecf,0x1ece), (0x1ed1,0x1ed0),
    (0x1ed3,0x1ed2), (0x1ed5,0x1ed4), (0x1ed7,0x1ed6), (0x1ed9,0x1ed8), (0x1edb,0x1eda), (0x1edd,0x1edc), (0x1edf,0x1ede), (0x1ee1,0x1ee0),
    (0x1ee3,0x1ee2), (0x1ee5,0x1ee4), (0x1ee7,0x1ee6), (0x1ee9,0x1ee8), (0x1eeb,0x1eea), (0x1eed,0x1eec), (0x1eef,0x1eee), (0x1ef1,0x1ef0),
    (0x1ef3,0x1ef2), (0x1ef5,0x1ef4), (0x1ef7,0x1ef6), (0x1ef9,0x1ef8), (0x1efb,0x1efa), (0x1efd,0x1efc), (0x1eff,0x1efe), (0x1f00,0x1f08),
    (0x1f01,0x1f09), (0x1f02,0x1f0a), (0x1f03,0x1f0b), (0x1f04,0x1f0c), (0x1f05,0x1f0d), (0x1f06,0x1f0e), (0x1f07,0x1f0f), (0x1f10,0x1f18),
    (0x1f11,0x1f19), (0x1f12,0x1f1a), (0x1f13,0x1f1b), (0x1f14,0x1f1c), (0x1f15,0x1f1d), (0x1f20,0x1f28), (0x1f21,0x1f29), (0x1f22,0x1f2a),
    (0x1f23,0x1f2b), (0x1f24,0x1f2c), (0x1f25,0x1f2d), (0x1f26,0x1f2e), (0x1f27,0x1f2f), (0x1f30,0x1f38), (0x1f31,0x1f39), (0x1f32,0x1f3a),
    (0x1f33,0x1f3b), (0x1f34,0x1f3c), (0x1f35,0x1f3d), (0x1f36,0x1f3e), (0x1f37,0x1f3f), (0x1f40,0x1f48), (0x1f41,0x1f49), (0x1f42,0x1f4a),
    (0x1f43,0x1f4b), (0x1f44,0x1f4c), (0x1f45,0x1f4d), (0x1f51,0x1f59), (0x1f53,0x1f5b), (0x1f55,0x1f5d), (0x1f57,0x1f5f), (0x1f60,0x1f68),
    (0x1f61,0x1f69), (0x1f62,0x1f6a), (0x1f63,0x1f6b), (0x1f64,0x1f6c), (0x1f65,0x1f6d), (0x1f66,0x1f6e), (0x1f67,0x1f6f), (0x1f70,0x1fba),
    (0x1f71,0x1fbb), (0x1f72,0x1fc8), (0x1f73,0x1fc9), (0x1f74,0x1fca), (0x1f75,0x1fcb), (0x1f76,0x1fda), (0x1f77,0x1fdb), (0x1f78,0x1ff8),
    (0x1f79,0x1ff9), (0x1f7a,0x1fea), (0x1f7b,0x1feb), (0x1f7c,0x1ffa), (0x1f7d,0x1ffb), (0x1f80,0x1f88), (0x1f81,0x1f89), (0x1f82,0x1f8a),
    (0x1f83,0x1f8b), (0x1f84,0x1f8c), (0x1f85,0x1f8d), (0x1f86,0x1f8e), (0x1f87,0x1f8f), (0x1f90,0x1f98), (0x1f91,0x1f99), (0x1f92,0x1f9a),
    (0x1f93,0x1f9b), (0x1f94,0x1f9c), (0x1f95,0x1f9d), (0x1f96,0x1f9e), (0x1f97,0x1f9f), (0x1fa0,0x1fa8), (0x1fa1,0x1fa9), (0x1fa2,0x1faa),
    (0x1fa3,0x1fab), (0x1fa4,0x1fac), (0x1fa5,0x1fad), (0x1fa6,0x1fae), (0x1fa7,0x1faf), (0x1fb0,0x1fb8), (0x1fb1,0x1fb9), (0x1fb3,0x1fbc),
    (0x1fc3,0x1fcc), (0x1fd0,0x1fd8), (0x1fd1,0x1fd9), (0x1fe0,0x1fe8), (0x1fe1,0x1fe9), (0x1fe5,0x1fec), (0x1ff3,0x1ffc), (0x214e,0x2132),
    (0x2170,0x2160), (0x2171,0x2161), (0x2172,0x2162), (0x2173,0x2163), (0x2174,0x2164), (0x2175,0x2165), (0x2176,0x2166), (0x2177,0x2167),
    (0x2178,0x2168), (0x2179,0x2169), (0x217a,0x216a), (0x217b,0x216b), (0x217c,0x216c), (0x217d,0x216d), (0x217e,0x216e), (0x217f,0x216f),
    (0x2184,0x2183), (0x24d0,0x24b6), (0x24d1,0x24b7), (0x24d2,0x24b8), (0x24d3,0x24b9), (0x24d4,0x24ba), (0x24d5,0x24bb), (0x24d6,0x24bc),
    (0x24d7,0x24bd), (0x24d8,0x24be), (0x24d9,0x24bf), (0x24da,0x24c0), (0x24db,0x24c1), (0x24dc,0x24c2), (0x24dd,0x24c3), (0x24de,0x24c4),
    (0x24df,0x24c5), (0x24e0,0x24c6), (0x24e1,0x24c7), (0x24e2,0x24c8), (0x24e3,0x24c9), (0x24e4,0x24ca), (0x24e5,0x24cb), (0x24e6,0x24cc),
    (0x24e7,0x24cd), (0x24e8,0x24ce), (0x24e9,0x24cf), (0x2c30,0x2c00), (0x2c31,0x2c01), (0x2c32,0x2c02), (0x2c33,0x2c03), (0x2c34,0x2c04),
    (0x2c35,0x2c05), (0x2c36,0x2c06), (0x2c37,0x2c07), (0x2c38,0x2c08), (0x2c39,0x2c09), (0x2c3a,0x2c0a), (0x2c3b,0x2c0b), (0x2c3c,0x2c0c),
    (0x2c3d,0x2c0d), (0x2c3e,0x2c0e), (0x2c3f,0x2c0f), (0x2c40,0x2c10), (0x2c41,0x2c11), (0x2c42,0x2c12), (0x2c43,0x2c13), (0x2c44,0x2c14),
    (0x2c45,0x2c15), (0x2c46,0x2c16), (0x2c47,0x2c17), (0x2c48,0x2c18), (0x2c49,0x2c19), (0x2c4a,0x2c1a), (0x2c4b,0x2c1b), (0x2c4c,0x2c1c),
    (0x2c4d,0x2c1d), (0x2c4e,0x2c1e), (0x2c4f,0x2c1f), (0x2c50,0x2c20), (0x2c51,0x2c21), (0x2c52,0x2c22), (0x2c53,0x2c23), (0x2c54,0x2c24),
    (0x2c55,0x2c25), (0x2c56,0x2c26), (0x2c57,0x2c27), (0x2c58,0x2c28), (0x2c59,0x2c29), (0x2c5a,0x2c2a), (0x2c5b,0x2c2b), (0x2c5c,0x2c2c),
    (0x2c5d,0x2c2d), (0x2c5e,0x2c2e), (0x2c5f,0x2c2f), (0x2c61,0x2c60), (0x2c65,0x023a), (0x2c66,0x023e), (0x2c68,0x2c67), (0x2c6a,0x2c69),
    (0x2c6c,0x2c6b), (0x2c73,0x2c72), (0x2c76,0x2c75), (0x2c81,0x2c80), (0x2c83,0x2c82), (0x2c85,0x2c84), (0x2c87,0x2c86), (0x2c89,0x2c88),
    (0x2c8b,0x2c8a), (0x2c8d,0x2c8c), (0x2c8f,0x2c8e), (0x2c91,0x2c90), (0x2c93,0x2c92), (0x2c95,0x2c94), (0x2c97,0x2c96), (0x2c99,0x2c98),
    (0x2c9b,0x2c9a), (0x2c9d,0x2c9c), (0x2c9f,0x2c9e), (0x2ca1,0x2ca0), (0x2ca3,0x2ca2), (0x2ca5,0x2ca4), (0x2ca7,0x2ca6), (0x2ca9,0x2ca8),
    (0x2cab,0x2caa), (0x2cad,0x2cac), (0x2caf,0x2cae), (0x2cb1,0x2cb0), (0x2cb3,0x2cb2), (0x2cb5,0x2cb4), (0x2cb7,0x2cb6), (0x2cb9,0x2cb8),
    (0x2cbb,0x2cba), (0x2cbd,0x2cbc), (0x2cbf,0x2cbe), (0x2cc1,0x2cc0), (0x2cc3,0x2cc2), (0x2cc5,0x2cc4), (0x2cc7,0x2cc6), (0x2cc9,0x2cc8),
    (0x2ccb,0x2cca), (0x2ccd,0x2ccc), (0x2ccf,0x2cce), (0x2cd1,0x2cd0), (0x2cd3,0x2cd2), (0x2cd5,0x2cd4), (0x2cd7,0x2cd6), (0x2cd9,0x2cd8),
    (0x2cdb,0x2cda), (0x2cdd,0x2cdc), (0x2cdf,0x2cde), (0x2ce1,0x2ce0), (0x2ce3,0x2ce2), (0x2cec,0x2ceb), (0x2cee,0x2ced), (0x2cf3,0x2cf2),
    (0x2d00,0x10a0), (0x2d01,0x10a1), (0x2d02,0x10a2), (0x2d03,0x10a3), (0x2d04,0x10a4), (0x2d05,0x10a5), (0x2d06,0x10a6), (0x2d07,0x10a7),
    (0x2d08,0x10a8), (0x2d09,0x10a9), (0x2d0a,0x10aa), (0x2d0b,0x10ab), (0x2d0c,0x10ac), (0x2d0d,0x10ad), (0x2d0e,0x10ae), (0x2d0f,0x10af),
    (0x2d10,0x10b0), (0x2d11,0x10b1), (0x2d12,0x10b2), (0x2d13,0x10b3), (0x2d14,0x10b4), (0x2d15,0x10b5), (0x2d16,0x10b6), (0x2d17,0x10b7),
    (0x2d18,0x10b8), (0x2d19,0x10b9), (0x2d1a,0x10ba), (0x2d1b,0x10bb), (0x2d1c,0x10bc), (0x2d1d,0x10bd), (0x2d1e,0x10be), (0x2d1f,0x10bf),
    (0x2d20,0x10c0), (0x2d21,0x10c1), (0x2d22,0x10c2), (0x2d23,0x10c3), (0x2d24,0x10c4), (0x2d25,0x10c5), (0x2d27,0x10c7), (0x2d2d,0x10cd),
    (0xa641,0xa640), (0xa643,0xa642), (0xa645,0xa644), (0xa647,0xa646), (0xa649,0xa648), (0xa64b,0xa64a), (0xa64d,0xa64c), (0xa64f,0xa64e),
    (0xa651,0xa650), (0xa653,0xa652), (0xa655,0xa654), (0xa657,0xa656), (0xa659,0xa658), (0xa65b,0xa65a), (0xa65d,0xa65c), (0xa65f,0xa65e),
    (0xa661,0xa660), (0xa663,0xa662), (0xa665,0xa664), (0xa667,0xa666), (0xa669,0xa668), (0xa66b,0xa66a), (0xa66d,0xa66c), (0xa681,0xa680),
    (0xa683,0xa682), (0xa685,0xa684), (0xa687,0xa686), (0xa689,0xa688), (0xa68b,0xa68a), (0xa68d,0xa68c), (0xa68f,0xa68e), (0xa691,0xa690),
    (0xa693,0xa692), (0xa695,0xa694), (0xa697,0xa696), (0xa699,0xa698), (0xa69b,0xa69a), (0xa723,0xa722), (0xa725,0xa724), (0xa727,0xa726),
    (0xa729,0xa728), (0xa72b,0xa72a), (0xa72d,0xa72c), (0xa72f,0xa72e), (0xa733,0xa732), (0xa735,0xa734), (0xa737,0xa736), (0xa739,0xa738),
    (0xa73b,0xa73a), (0xa73d,0xa73c), (0xa73f,0xa73e), (0xa741,0xa740), (0xa743,0xa742), (0xa745,0xa744), (0xa747,0xa746), (0xa749,0xa748),
    (0xa74b,0xa74a), (0xa74d,0xa74c), (0xa74f,0xa74e), (0xa751,0xa750), (0xa753,0xa752), (0xa755,0xa754), (0xa757,0xa756), (0xa759,0xa758),
    (0xa75b,0xa75a), (0xa75d,0xa75c), (0xa75f,0xa75e), (0xa761,0xa760), (0xa763,0xa762), (0xa765,0xa764), (0xa767,0xa766), (0xa769,0xa768),
    (0xa76b,0xa76a), (0xa76d,0xa76c), (0xa76f,0xa76e), (0xa77a,0xa779), (0xa77c,0xa77b), (0xa77f,0xa77e), (0xa781,0xa780), (0xa783,0xa782),
    (0xa785,0xa784), (0xa787,0xa786), (0xa78c,0xa78b), (0xa791,0xa790), (0xa793,0xa792), (0xa794,0xa7c4), (0xa797,0xa796), (0xa799,0xa798),
    (0xa79b,0xa79a), (0xa79d,0xa79c), (0xa79f,0xa79e), (0xa7a1,0xa7a0), (0xa7a3,0xa7a2), (0xa7a5,0xa7a4), (0xa7a7,0xa7a6), (0xa7a9,0xa7a8),
    (0xa7b5,0xa7b4), (0xa7b7,0xa7b6), (0xa7b9,0xa7b8), (0xa7bb,0xa7ba), (0xa7bd,0xa7bc), (0xa7bf,0xa7be), (0xa7c1,0xa7c0), (0xa7c3,0xa7c2),
    (0xa7c8,0xa7c7), (0xa7ca,0xa7c9), (0xa7cd,0xa7cc), (0xa7cf,0xa7ce), (0xa7d1,0xa7d0), (0xa7d3,0xa7d2), (0xa7d5,0xa7d4), (0xa7d7,0xa7d6),
    (0xa7d9,0xa7d8), (0xa7db,0xa7da), (0xa7f6,0xa7f5), (0xab4b,0xab6c), (0xab4c,0xab6d), (0xab53,0xa7b3), (0xab70,0x13a0), (0xab71,0x13a1),
    (0xab72,0x13a2), (0xab73,0x13a3), (0xab74,0x13a4), (0xab75,0x13a5), (0xab76,0x13a6), (0xab77,0x13a7), (0xab78,0x13a8), (0xab79,0x13a9),
    (0xab7a,0x13aa), (0xab7b,0x13ab), (0xab7c,0x13ac), (0xab7d,0x13ad), (0xab7e,0x13ae), (0xab7f,0x13af), (0xab80,0x13b0), (0xab81,0x13b1),
    (0xab82,0x13b2), (0xab83,0x13b3), (0xab84,0x13b4), (0xab85,0x13b5), (0xab86,0x13b6), (0xab87,0x13b7), (0xab88,0x13b8), (0xab89,0x13b9),
    (0xab8a,0x13ba), (0xab8b,0x13bb), (0xab8c,0x13bc), (0xab8d,0x13bd), (0xab8e,0x13be), (0xab8f,0x13bf), (0xab90,0x13c0), (0xab91,0x13c1),
    (0xab92,0x13c2), (0xab93,0x13c3), (0xab94,0x13c4), (0xab95,0x13c5), (0xab96,0x13c6), (0xab97,0x13c7), (0xab98,0x13c8), (0xab99,0x13c9),
    (0xab9a,0x13ca), (0xab9b,0x13cb), (0xab9c,0x13cc), (0xab9d,0x13cd), (0xab9e,0x13ce), (0xab9f,0x13cf), (0xaba0,0x13d0), (0xaba1,0x13d1),
    (0xaba2,0x13d2), (0xaba3,0x13d3), (0xaba4,0x13d4), (0xaba5,0x13d5), (0xaba6,0x13d6), (0xaba7,0x13d7), (0xaba8,0x13d8), (0xaba9,0x13d9),
    (0xabaa,0x13da), (0xabab,0x13db), (0xabac,0x13dc), (0xabad,0x13dd), (0xabae,0x13de), (0xabaf,0x13df), (0xabb0,0x13e0), (0xabb1,0x13e1),
    (0xabb2,0x13e2), (0xabb3,0x13e3), (0xabb4,0x13e4), (0xabb5,0x13e5), (0xabb6,0x13e6), (0xabb7,0x13e7), (0xabb8,0x13e8), (0xabb9,0x13e9),
    (0xabba,0x13ea), (0xabbb,0x13eb), (0xabbc,0x13ec), (0xabbd,0x13ed), (0xabbe,0x13ee), (0xabbf,0x13ef), (0xff41,0xff21), (0xff42,0xff22),
    (0xff43,0xff23), (0xff44,0xff24), (0xff45,0xff25), (0xff46,0xff26), (0xff47,0xff27), (0xff48,0xff28), (0xff49,0xff29), (0xff4a,0xff2a),
    (0xff4b,0xff2b), (0xff4c,0xff2c), (0xff4d,0xff2d), (0xff4e,0xff2e), (0xff4f,0xff2f), (0xff50,0xff30), (0xff51,0xff31), (0xff52,0xff32),
    (0xff53,0xff33), (0xff54,0xff34), (0xff55,0xff35), (0xff56,0xff36), (0xff57,0xff37), (0xff58,0xff38), (0xff59,0xff39), (0xff5a,0xff3a),
    (0x10428,0x10400), (0x10429,0x10401), (0x1042a,0x10402), (0x1042b,0x10403), (0x1042c,0x10404), (0x1042d,0x10405), (0x1042e,0x10406), (0x1042f,0x10407),
    (0x10430,0x10408), (0x10431,0x10409), (0x10432,0x1040a), (0x10433,0x1040b), (0x10434,0x1040c), (0x10435,0x1040d), (0x10436,0x1040e), (0x10437,0x1040f),
    (0x10438,0x10410), (0x10439,0x10411), (0x1043a,0x10412), (0x1043b,0x10413), (0x1043c,0x10414), (0x1043d,0x10415), (0x1043e,0x10416), (0x1043f,0x10417),
    (0x10440,0x10418), (0x10441,0x10419), (0x10442,0x1041a), (0x10443,0x1041b), (0x10444,0x1041c), (0x10445,0x1041d), (0x10446,0x1041e), (0x10447,0x1041f),
    (0x10448,0x10420), (0x10449,0x10421), (0x1044a,0x10422), (0x1044b,0x10423), (0x1044c,0x10424), (0x1044d,0x10425), (0x1044e,0x10426), (0x1044f,0x10427),
    (0x104d8,0x104b0), (0x104d9,0x104b1), (0x104da,0x104b2), (0x104db,0x104b3), (0x104dc,0x104b4), (0x104dd,0x104b5), (0x104de,0x104b6), (0x104df,0x104b7),
    (0x104e0,0x104b8), (0x104e1,0x104b9), (0x104e2,0x104ba), (0x104e3,0x104bb), (0x104e4,0x104bc), (0x104e5,0x104bd), (0x104e6,0x104be), (0x104e7,0x104bf),
    (0x104e8,0x104c0), (0x104e9,0x104c1), (0x104ea,0x104c2), (0x104eb,0x104c3), (0x104ec,0x104c4), (0x104ed,0x104c5), (0x104ee,0x104c6), (0x104ef,0x104c7),
    (0x104f0,0x104c8), (0x104f1,0x104c9), (0x104f2,0x104ca), (0x104f3,0x104cb), (0x104f4,0x104cc), (0x104f5,0x104cd), (0x104f6,0x104ce), (0x104f7,0x104cf),
    (0x104f8,0x104d0), (0x104f9,0x104d1), (0x104fa,0x104d2), (0x104fb,0x104d3), (0x10597,0x10570), (0x10598,0x10571), (0x10599,0x10572), (0x1059a,0x10573),
    (0x1059b,0x10574), (0x1059c,0x10575), (0x1059d,0x10576), (0x1059e,0x10577), (0x1059f,0x10578), (0x105a0,0x10579), (0x105a1,0x1057a), (0x105a3,0x1057c),
    (0x105a4,0x1057d), (0x105a5,0x1057e), (0x105a6,0x1057f), (0x105a7,0x10580), (0x105a8,0x10581), (0x105a9,0x10582), (0x105aa,0x10583), (0x105ab,0x10584),
    (0x105ac,0x10585), (0x105ad,0x10586), (0x105ae,0x10587), (0x105af,0x10588), (0x105b0,0x10589), (0x105b1,0x1058a), (0x105b3,0x1058c), (0x105b4,0x1058d),
    (0x105b5,0x1058e), (0x105b6,0x1058f), (0x105b7,0x10590), (0x105b8,0x10591), (0x105b9,0x10592), (0x105bb,0x10594), (0x105bc,0x10595), (0x10cc0,0x10c80),
    (0x10cc1,0x10c81), (0x10cc2,0x10c82), (0x10cc3,0x10c83), (0x10cc4,0x10c84), (0x10cc5,0x10c85), (0x10cc6,0x10c86), (0x10cc7,0x10c87), (0x10cc8,0x10c88),
    (0x10cc9,0x10c89), (0x10cca,0x10c8a), (0x10ccb,0x10c8b), (0x10ccc,0x10c8c), (0x10ccd,0x10c8d), (0x10cce,0x10c8e), (0x10ccf,0x10c8f), (0x10cd0,0x10c90),
    (0x10cd1,0x10c91), (0x10cd2,0x10c92), (0x10cd3,0x10c93), (0x10cd4,0x10c94), (0x10cd5,0x10c95), (0x10cd6,0x10c96), (0x10cd7,0x10c97), (0x10cd8,0x10c98),
    (0x10cd9,0x10c99), (0x10cda,0x10c9a), (0x10cdb,0x10c9b), (0x10cdc,0x10c9c), (0x10cdd,0x10c9d), (0x10cde,0x10c9e), (0x10cdf,0x10c9f), (0x10ce0,0x10ca0),
    (0x10ce1,0x10ca1), (0x10ce2,0x10ca2), (0x10ce3,0x10ca3), (0x10ce4,0x10ca4), (0x10ce5,0x10ca5), (0x10ce6,0x10ca6), (0x10ce7,0x10ca7), (0x10ce8,0x10ca8),
    (0x10ce9,0x10ca9), (0x10cea,0x10caa), (0x10ceb,0x10cab), (0x10cec,0x10cac), (0x10ced,0x10cad), (0x10cee,0x10cae), (0x10cef,0x10caf), (0x10cf0,0x10cb0),
    (0x10cf1,0x10cb1), (0x10cf2,0x10cb2), (0x10d70,0x10d50), (0x10d71,0x10d51), (0x10d72,0x10d52), (0x10d73,0x10d53), (0x10d74,0x10d54), (0x10d75,0x10d55),
    (0x10d76,0x10d56), (0x10d77,0x10d57), (0x10d78,0x10d58), (0x10d79,0x10d59), (0x10d7a,0x10d5a), (0x10d7b,0x10d5b), (0x10d7c,0x10d5c), (0x10d7d,0x10d5d),
    (0x10d7e,0x10d5e), (0x10d7f,0x10d5f), (0x10d80,0x10d60), (0x10d81,0x10d61), (0x10d82,0x10d62), (0x10d83,0x10d63), (0x10d84,0x10d64), (0x10d85,0x10d65),
    (0x118c0,0x118a0), (0x118c1,0x118a1), (0x118c2,0x118a2), (0x118c3,0x118a3), (0x118c4,0x118a4), (0x118c5,0x118a5), (0x118c6,0x118a6), (0x118c7,0x118a7),
    (0x118c8,0x118a8), (0x118c9,0x118a9), (0x118ca,0x118aa), (0x118cb,0x118ab), (0x118cc,0x118ac), (0x118cd,0x118ad), (0x118ce,0x118ae), (0x118cf,0x118af),
    (0x118d0,0x118b0), (0x118d1,0x118b1), (0x118d2,0x118b2), (0x118d3,0x118b3), (0x118d4,0x118b4), (0x118d5,0x118b5), (0x118d6,0x118b6), (0x118d7,0x118b7),
    (0x118d8,0x118b8), (0x118d9,0x118b9), (0x118da,0x118ba), (0x118db,0x118bb), (0x118dc,0x118bc), (0x118dd,0x118bd), (0x118de,0x118be), (0x118df,0x118bf),
    (0x16e60,0x16e40), (0x16e61,0x16e41), (0x16e62,0x16e42), (0x16e63,0x16e43), (0x16e64,0x16e44), (0x16e65,0x16e45), (0x16e66,0x16e46), (0x16e67,0x16e47),
    (0x16e68,0x16e48), (0x16e69,0x16e49), (0x16e6a,0x16e4a), (0x16e6b,0x16e4b), (0x16e6c,0x16e4c), (0x16e6d,0x16e4d), (0x16e6e,0x16e4e), (0x16e6f,0x16e4f),
    (0x16e70,0x16e50), (0x16e71,0x16e51), (0x16e72,0x16e52), (0x16e73,0x16e53), (0x16e74,0x16e54), (0x16e75,0x16e55), (0x16e76,0x16e56), (0x16e77,0x16e57),
    (0x16e78,0x16e58), (0x16e79,0x16e59), (0x16e7a,0x16e5a), (0x16e7b,0x16e5b), (0x16e7c,0x16e5c), (0x16e7d,0x16e5d), (0x16e7e,0x16e5e), (0x16e7f,0x16e5f),
    (0x16ebb,0x16ea0), (0x16ebc,0x16ea1), (0x16ebd,0x16ea2), (0x16ebe,0x16ea3), (0x16ebf,0x16ea4), (0x16ec0,0x16ea5), (0x16ec1,0x16ea6), (0x16ec2,0x16ea7),
    (0x16ec3,0x16ea8), (0x16ec4,0x16ea9), (0x16ec5,0x16eaa), (0x16ec6,0x16eab), (0x16ec7,0x16eac), (0x16ec8,0x16ead), (0x16ec9,0x16eae), (0x16eca,0x16eaf),
    (0x16ecb,0x16eb0), (0x16ecc,0x16eb1), (0x16ecd,0x16eb2), (0x16ece,0x16eb3), (0x16ecf,0x16eb4), (0x16ed0,0x16eb5), (0x16ed1,0x16eb6), (0x16ed2,0x16eb7),
    (0x16ed3,0x16eb8), (0x1df41,0x1df40), (0x1df49,0x1df48), (0x1df4b,0x1df4a), (0x1df4e,0x1df4d), (0x1df52,0x1df51), (0x1df69,0x1df68), (0x1df6b,0x1df6a),
    (0x1df6d,0x1df6c), (0x1df6f,0x1df6e), (0x1df73,0x1df72), (0x1df75,0x1df74), (0x1df77,0x1df76), (0x1df79,0x1df78), (0x1df7b,0x1df7a), (0x1df7d,0x1df7c),
    (0x1df7f,0x1df7e), (0x1e922,0x1e900), (0x1e923,0x1e901), (0x1e924,0x1e902), (0x1e925,0x1e903), (0x1e926,0x1e904), (0x1e927,0x1e905), (0x1e928,0x1e906),
    (0x1e929,0x1e907), (0x1e92a,0x1e908), (0x1e92b,0x1e909), (0x1e92c,0x1e90a), (0x1e92d,0x1e90b), (0x1e92e,0x1e90c), (0x1e92f,0x1e90d), (0x1e930,0x1e90e),
    (0x1e931,0x1e90f), (0x1e932,0x1e910), (0x1e933,0x1e911), (0x1e934,0x1e912), (0x1e935,0x1e913), (0x1e936,0x1e914), (0x1e937,0x1e915), (0x1e938,0x1e916),
    (0x1e939,0x1e917), (0x1e93a,0x1e918), (0x1e93b,0x1e919), (0x1e93c,0x1e91a), (0x1e93d,0x1e91b), (0x1e93e,0x1e91c), (0x1e93f,0x1e91d), (0x1e940,0x1e91e),
    (0x1e941,0x1e91f), (0x1e942,0x1e920), (0x1e943,0x1e921),
];

fn fold_source_in_range(folded: u32, start: u32, end: u32) -> bool {
    let mut low = 0usize;
    let mut high = FOLD_SOURCES.len();
    while low < high {
        let mid = low + (high - low) / 2;
        if FOLD_SOURCES[mid].0 < folded {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    while low < FOLD_SOURCES.len() && FOLD_SOURCES[low].0 == folded {
        let source = FOLD_SOURCES[low].1;
        if source >= start && source <= end {
            return true;
        }
        low += 1;
    }
    false
}

fn range_matches(case_sensitive: bool, character: char, start: char, end: char) -> bool {
    if start > end {
        return false;
    }
    if character >= start && character <= end {
        return true;
    }
    if case_sensitive {
        return false;
    }
    let folded = fold_char(character);
    if folded >= start && folded <= end {
        return true;
    }
    fold_source_in_range(folded as u32, start as u32, end as u32)
}

enum Op {
    Char(char),
    Any,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        props: Vec<(bool, Prop)>,
        negated_sets: Vec<Vec<(char, char)>>,
    },
    Start,
    End,
    Split(usize, usize),
    Jump(usize),
    Match,
}

fn nfa_match(
    code: &[Op],
    chars: &[char],
    case_sensitive: bool,
    steps: &mut u64,
    cap: u64,
) -> std::result::Result<bool, String> {
    let allowance = 1_000_000u64.saturating_add(
        (chars.len() as u64)
            .saturating_mul(code.len().max(1) as u64)
            .saturating_mul(4),
    );
    let limit = steps.saturating_add(allowance).min(cap);
    let mut current = Vec::new();
    closure(&mut current, code, &[0], 0, chars.len(), steps, limit)?;
    if has_match(&current, code) {
        return Ok(true);
    }
    for (pos, character) in chars.iter().enumerate() {
        let mut seeds = Vec::new();
        for pc in &current {
            *steps += 1;
            if *steps > limit {
                return Err("Regular expression exceeded the match work bound".into());
            }
            if op_consumes(&code[*pc], *character, case_sensitive) {
                seeds.push(pc + 1);
            }
        }
        seeds.push(0);
        current.clear();
        closure(&mut current, code, &seeds, pos + 1, chars.len(), steps, limit)?;
        if has_match(&current, code) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_match(threads: &[usize], code: &[Op]) -> bool {
    threads.iter().any(|pc| matches!(code.get(*pc), Some(Op::Match)))
}

fn closure(
    out: &mut Vec<usize>,
    code: &[Op],
    seeds: &[usize],
    pos: usize,
    text_len: usize,
    steps: &mut u64,
    limit: u64,
) -> std::result::Result<(), String> {
    let mut seen = vec![false; code.len()];
    let mut queue: Vec<usize> = seeds.iter().copied().collect();
    while let Some(pc) = queue.pop() {
        *steps += 1;
        if *steps > limit {
            return Err("Regular expression exceeded the match work bound".into());
        }
        if pc >= code.len() || seen[pc] {
            continue;
        }
        seen[pc] = true;
        match &code[pc] {
            Op::Jump(target) => queue.push(*target),
            Op::Split(left, right) => {
                queue.push(*left);
                queue.push(*right);
            }
            Op::Start => {
                if pos == 0 {
                    queue.push(pc + 1);
                }
            }
            Op::End => {
                if pos == text_len {
                    queue.push(pc + 1);
                }
            }
            _ => out.push(pc),
        }
    }
    Ok(())
}

fn op_consumes(op: &Op, character: char, case_sensitive: bool) -> bool {
    match op {
        Op::Char(expected) => {
            if case_sensitive {
                character == *expected
            } else {
                fold_char(character) == fold_char(*expected)
            }
        }
        Op::Any => !matches!(character, '\n' | '\r' | '\u{2028}' | '\u{2029}'),
        Op::Class { negated, ranges, props, negated_sets } => {
            class_matches(case_sensitive, character, *negated, ranges, props, negated_sets)
        }
        _ => false,
    }
}

fn expr_cost(expression: &Expr) -> usize {
    let mut total = 0usize;
    if expression.alts.len() > 1 {
        total = total.saturating_add((expression.alts.len() - 1).saturating_mul(2));
    }
    for sequence in &expression.alts {
        for piece in sequence {
            total = total.saturating_add(piece_cost(piece));
        }
    }
    total
}

fn piece_cost(piece: &Piece) -> usize {
    let atom = atom_cost(&piece.atom).max(1);
    let min = piece.min as usize;
    match piece.max {
        Some(max) => {
            let extra = (max as usize).saturating_sub(min);
            min.saturating_mul(atom)
                .saturating_add(extra.saturating_mul(atom.saturating_add(1)))
        }
        None => min.saturating_mul(atom).saturating_add(atom).saturating_add(2),
    }
}

fn atom_cost(atom: &Atom) -> usize {
    match atom {
        Atom::Group(_, inner) => expr_cost(inner),
        Atom::Look { .. } | Atom::BackRef(_) => 0,
        _ => 1,
    }
}

fn guard_code(code: &[Op]) -> std::result::Result<(), String> {
    if code.len() >= MAX_NFA_OPS {
        Err("Regular expression exceeded the match work bound".into())
    } else {
        Ok(())
    }
}

fn compile_program(expression: &Expr) -> std::result::Result<Vec<Op>, String> {
    if expr_cost(expression).saturating_add(1) > MAX_NFA_OPS {
        return Err("Regular expression exceeded the match work bound".into());
    }
    let mut code = Vec::new();
    compile_expr(expression, &mut code)?;
    if code.len() >= MAX_NFA_OPS {
        return Err("Regular expression exceeded the match work bound".into());
    }
    code.push(Op::Match);
    Ok(code)
}

fn compile_expr(expression: &Expr, code: &mut Vec<Op>) -> std::result::Result<(), String> {
    if expression.alts.len() == 1 {
        return compile_seq(&expression.alts[0], code);
    }
    let mut jumps = Vec::new();
    for (index, sequence) in expression.alts.iter().enumerate() {
        if index + 1 == expression.alts.len() {
            compile_seq(sequence, code)?;
        } else {
            guard_code(code)?;
            let split_at = code.len();
            code.push(Op::Split(0, 0));
            let prefer = code.len();
            compile_seq(sequence, code)?;
            jumps.push(code.len());
            guard_code(code)?;
            code.push(Op::Jump(0));
            let other = code.len();
            code[split_at] = Op::Split(prefer, other);
        }
    }
    let end = code.len();
    for jump in jumps {
        code[jump] = Op::Jump(end);
    }
    Ok(())
}

fn compile_seq(sequence: &[Piece], code: &mut Vec<Op>) -> std::result::Result<(), String> {
    for piece in sequence {
        compile_piece(piece, code)?;
    }
    Ok(())
}

fn compile_piece(piece: &Piece, code: &mut Vec<Op>) -> std::result::Result<(), String> {
    let min = piece.min as usize;
    for _ in 0..min {
        guard_code(code)?;
        compile_atom(&piece.atom, code)?;
    }
    let Some(max) = piece.max else {
        compile_star(&piece.atom, code)?;
        return Ok(());
    };
    for _ in min..max as usize {
        guard_code(code)?;
        let split_at = code.len();
        code.push(Op::Split(0, 0));
        let body = code.len();
        compile_atom(&piece.atom, code)?;
        let after = code.len();
        code[split_at] = if piece.greedy {
            Op::Split(body, after)
        } else {
            Op::Split(after, body)
        };
    }
    Ok(())
}

fn compile_star(atom: &Atom, code: &mut Vec<Op>) -> std::result::Result<(), String> {
    guard_code(code)?;
    let loop_pc = code.len();
    code.push(Op::Split(0, 0));
    let body = code.len();
    compile_atom(atom, code)?;
    guard_code(code)?;
    code.push(Op::Jump(loop_pc));
    let after = code.len();
    code[loop_pc] = Op::Split(body, after);
    Ok(())
}

fn compile_atom(atom: &Atom, code: &mut Vec<Op>) -> std::result::Result<(), String> {
    guard_code(code)?;
    match atom {
        Atom::Char(character) => code.push(Op::Char(*character)),
        Atom::Any => code.push(Op::Any),
        Atom::Class { negated, ranges, props, negated_sets } => code.push(Op::Class {
            negated: *negated,
            ranges: ranges.clone(),
            props: props.clone(),
            negated_sets: negated_sets.clone(),
        }),
        Atom::Start => code.push(Op::Start),
        Atom::End => code.push(Op::End),
        Atom::Group(_, inner) => compile_expr(inner, code)?,
        Atom::Look { .. } | Atom::BackRef(_) => {}
    }
    Ok(())
}

impl Atom {
    fn atom_width_zero(&self) -> bool {
        match self {
            Atom::Start | Atom::End | Atom::Look { .. } => true,
            Atom::Group(_, inner) => fixed_width(inner) == Some(0),
            _ => false,
        }
    }
}

fn fixed_width(expression: &Expr) -> Option<usize> {
    let mut same = None;
    for sequence in &expression.alts {
        let width = seq_width(sequence)?;
        match same {
            None => same = Some(width),
            Some(previous) if previous != width => return None,
            _ => {}
        }
    }
    same
}

fn seq_width(sequence: &[Piece]) -> Option<usize> {
    let mut total = 0usize;
    for piece in sequence {
        let one = atom_width(&piece.atom)?;
        let count = piece.max?;
        if piece.min != count {
            return None;
        }
        total = total.checked_add(one.checked_mul(count as usize)?)?;
    }
    Some(total)
}

fn atom_width(atom: &Atom) -> Option<usize> {
    match atom {
        Atom::Char(_) | Atom::Any | Atom::Class { .. } => Some(1),
        Atom::Start | Atom::End | Atom::Look { .. } => Some(0),
        Atom::BackRef(_) => None,
        Atom::Group(_, inner) => fixed_width(inner),
    }
}

const CATEGORY_RUNS: &[(u32, u32, u8)] = &[
    (0x0,0x1f,26), (0x20,0x20,23), (0x21,0x23,18), (0x24,0x24,20), (0x25,0x27,18), (0x28,0x28,14), (0x29,0x29,15), (0x2a,0x2a,18), (0x2b,0x2b,19),
    (0x2c,0x2c,18), (0x2d,0x2d,13), (0x2e,0x2f,18), (0x30,0x39,9), (0x3a,0x3b,18), (0x3c,0x3e,19), (0x3f,0x40,18), (0x41,0x5a,1), (0x5b,0x5b,14),
    (0x5c,0x5c,18), (0x5d,0x5d,15), (0x5e,0x5e,21), (0x5f,0x5f,12), (0x60,0x60,21), (0x61,0x7a,2), (0x7b,0x7b,14), (0x7c,0x7c,19), (0x7d,0x7d,15),
    (0x7e,0x7e,19), (0x7f,0x9f,26), (0xa0,0xa0,23), (0xa1,0xa1,18), (0xa2,0xa5,20), (0xa6,0xa6,22), (0xa7,0xa7,18), (0xa8,0xa8,21), (0xa9,0xa9,22),
    (0xaa,0xaa,5), (0xab,0xab,16), (0xac,0xac,19), (0xad,0xad,27), (0xae,0xae,22), (0xaf,0xaf,21), (0xb0,0xb0,22), (0xb1,0xb1,19), (0xb2,0xb3,11),
    (0xb4,0xb4,21), (0xb5,0xb5,2), (0xb6,0xb7,18), (0xb8,0xb8,21), (0xb9,0xb9,11), (0xba,0xba,5), (0xbb,0xbb,17), (0xbc,0xbe,11), (0xbf,0xbf,18),
    (0xc0,0xd6,1), (0xd7,0xd7,19), (0xd8,0xde,1), (0xdf,0xf6,2), (0xf7,0xf7,19), (0xf8,0xff,2), (0x100,0x100,1), (0x101,0x101,2), (0x102,0x102,1),
    (0x103,0x103,2), (0x104,0x104,1), (0x105,0x105,2), (0x106,0x106,1), (0x107,0x107,2), (0x108,0x108,1), (0x109,0x109,2), (0x10a,0x10a,1),
    (0x10b,0x10b,2), (0x10c,0x10c,1), (0x10d,0x10d,2), (0x10e,0x10e,1), (0x10f,0x10f,2), (0x110,0x110,1), (0x111,0x111,2), (0x112,0x112,1),
    (0x113,0x113,2), (0x114,0x114,1), (0x115,0x115,2), (0x116,0x116,1), (0x117,0x117,2), (0x118,0x118,1), (0x119,0x119,2), (0x11a,0x11a,1),
    (0x11b,0x11b,2), (0x11c,0x11c,1), (0x11d,0x11d,2), (0x11e,0x11e,1), (0x11f,0x11f,2), (0x120,0x120,1), (0x121,0x121,2), (0x122,0x122,1),
    (0x123,0x123,2), (0x124,0x124,1), (0x125,0x125,2), (0x126,0x126,1), (0x127,0x127,2), (0x128,0x128,1), (0x129,0x129,2), (0x12a,0x12a,1),
    (0x12b,0x12b,2), (0x12c,0x12c,1), (0x12d,0x12d,2), (0x12e,0x12e,1), (0x12f,0x12f,2), (0x130,0x130,1), (0x131,0x131,2), (0x132,0x132,1),
    (0x133,0x133,2), (0x134,0x134,1), (0x135,0x135,2), (0x136,0x136,1), (0x137,0x138,2), (0x139,0x139,1), (0x13a,0x13a,2), (0x13b,0x13b,1),
    (0x13c,0x13c,2), (0x13d,0x13d,1), (0x13e,0x13e,2), (0x13f,0x13f,1), (0x140,0x140,2), (0x141,0x141,1), (0x142,0x142,2), (0x143,0x143,1),
    (0x144,0x144,2), (0x145,0x145,1), (0x146,0x146,2), (0x147,0x147,1), (0x148,0x149,2), (0x14a,0x14a,1), (0x14b,0x14b,2), (0x14c,0x14c,1),
    (0x14d,0x14d,2), (0x14e,0x14e,1), (0x14f,0x14f,2), (0x150,0x150,1), (0x151,0x151,2), (0x152,0x152,1), (0x153,0x153,2), (0x154,0x154,1),
    (0x155,0x155,2), (0x156,0x156,1), (0x157,0x157,2), (0x158,0x158,1), (0x159,0x159,2), (0x15a,0x15a,1), (0x15b,0x15b,2), (0x15c,0x15c,1),
    (0x15d,0x15d,2), (0x15e,0x15e,1), (0x15f,0x15f,2), (0x160,0x160,1), (0x161,0x161,2), (0x162,0x162,1), (0x163,0x163,2), (0x164,0x164,1),
    (0x165,0x165,2), (0x166,0x166,1), (0x167,0x167,2), (0x168,0x168,1), (0x169,0x169,2), (0x16a,0x16a,1), (0x16b,0x16b,2), (0x16c,0x16c,1),
    (0x16d,0x16d,2), (0x16e,0x16e,1), (0x16f,0x16f,2), (0x170,0x170,1), (0x171,0x171,2), (0x172,0x172,1), (0x173,0x173,2), (0x174,0x174,1),
    (0x175,0x175,2), (0x176,0x176,1), (0x177,0x177,2), (0x178,0x179,1), (0x17a,0x17a,2), (0x17b,0x17b,1), (0x17c,0x17c,2), (0x17d,0x17d,1),
    (0x17e,0x180,2), (0x181,0x182,1), (0x183,0x183,2), (0x184,0x184,1), (0x185,0x185,2), (0x186,0x187,1), (0x188,0x188,2), (0x189,0x18b,1),
    (0x18c,0x18d,2), (0x18e,0x191,1), (0x192,0x192,2), (0x193,0x194,1), (0x195,0x195,2), (0x196,0x198,1), (0x199,0x19b,2), (0x19c,0x19d,1),
    (0x19e,0x19e,2), (0x19f,0x1a0,1), (0x1a1,0x1a1,2), (0x1a2,0x1a2,1), (0x1a3,0x1a3,2), (0x1a4,0x1a4,1), (0x1a5,0x1a5,2), (0x1a6,0x1a7,1),
    (0x1a8,0x1a8,2), (0x1a9,0x1a9,1), (0x1aa,0x1ab,2), (0x1ac,0x1ac,1), (0x1ad,0x1ad,2), (0x1ae,0x1af,1), (0x1b0,0x1b0,2), (0x1b1,0x1b3,1),
    (0x1b4,0x1b4,2), (0x1b5,0x1b5,1), (0x1b6,0x1b6,2), (0x1b7,0x1b8,1), (0x1b9,0x1ba,2), (0x1bb,0x1bb,5), (0x1bc,0x1bc,1), (0x1bd,0x1bf,2),
    (0x1c0,0x1c3,5), (0x1c4,0x1c4,1), (0x1c5,0x1c5,3), (0x1c6,0x1c6,2), (0x1c7,0x1c7,1), (0x1c8,0x1c8,3), (0x1c9,0x1c9,2), (0x1ca,0x1ca,1),
    (0x1cb,0x1cb,3), (0x1cc,0x1cc,2), (0x1cd,0x1cd,1), (0x1ce,0x1ce,2), (0x1cf,0x1cf,1), (0x1d0,0x1d0,2), (0x1d1,0x1d1,1), (0x1d2,0x1d2,2),
    (0x1d3,0x1d3,1), (0x1d4,0x1d4,2), (0x1d5,0x1d5,1), (0x1d6,0x1d6,2), (0x1d7,0x1d7,1), (0x1d8,0x1d8,2), (0x1d9,0x1d9,1), (0x1da,0x1da,2),
    (0x1db,0x1db,1), (0x1dc,0x1dd,2), (0x1de,0x1de,1), (0x1df,0x1df,2), (0x1e0,0x1e0,1), (0x1e1,0x1e1,2), (0x1e2,0x1e2,1), (0x1e3,0x1e3,2),
    (0x1e4,0x1e4,1), (0x1e5,0x1e5,2), (0x1e6,0x1e6,1), (0x1e7,0x1e7,2), (0x1e8,0x1e8,1), (0x1e9,0x1e9,2), (0x1ea,0x1ea,1), (0x1eb,0x1eb,2),
    (0x1ec,0x1ec,1), (0x1ed,0x1ed,2), (0x1ee,0x1ee,1), (0x1ef,0x1f0,2), (0x1f1,0x1f1,1), (0x1f2,0x1f2,3), (0x1f3,0x1f3,2), (0x1f4,0x1f4,1),
    (0x1f5,0x1f5,2), (0x1f6,0x1f8,1), (0x1f9,0x1f9,2), (0x1fa,0x1fa,1), (0x1fb,0x1fb,2), (0x1fc,0x1fc,1), (0x1fd,0x1fd,2), (0x1fe,0x1fe,1),
    (0x1ff,0x1ff,2), (0x200,0x200,1), (0x201,0x201,2), (0x202,0x202,1), (0x203,0x203,2), (0x204,0x204,1), (0x205,0x205,2), (0x206,0x206,1),
    (0x207,0x207,2), (0x208,0x208,1), (0x209,0x209,2), (0x20a,0x20a,1), (0x20b,0x20b,2), (0x20c,0x20c,1), (0x20d,0x20d,2), (0x20e,0x20e,1),
    (0x20f,0x20f,2), (0x210,0x210,1), (0x211,0x211,2), (0x212,0x212,1), (0x213,0x213,2), (0x214,0x214,1), (0x215,0x215,2), (0x216,0x216,1),
    (0x217,0x217,2), (0x218,0x218,1), (0x219,0x219,2), (0x21a,0x21a,1), (0x21b,0x21b,2), (0x21c,0x21c,1), (0x21d,0x21d,2), (0x21e,0x21e,1),
    (0x21f,0x21f,2), (0x220,0x220,1), (0x221,0x221,2), (0x222,0x222,1), (0x223,0x223,2), (0x224,0x224,1), (0x225,0x225,2), (0x226,0x226,1),
    (0x227,0x227,2), (0x228,0x228,1), (0x229,0x229,2), (0x22a,0x22a,1), (0x22b,0x22b,2), (0x22c,0x22c,1), (0x22d,0x22d,2), (0x22e,0x22e,1),
    (0x22f,0x22f,2), (0x230,0x230,1), (0x231,0x231,2), (0x232,0x232,1), (0x233,0x239,2), (0x23a,0x23b,1), (0x23c,0x23c,2), (0x23d,0x23e,1),
    (0x23f,0x240,2), (0x241,0x241,1), (0x242,0x242,2), (0x243,0x246,1), (0x247,0x247,2), (0x248,0x248,1), (0x249,0x249,2), (0x24a,0x24a,1),
    (0x24b,0x24b,2), (0x24c,0x24c,1), (0x24d,0x24d,2), (0x24e,0x24e,1), (0x24f,0x293,2), (0x294,0x295,5), (0x296,0x2af,2), (0x2b0,0x2c1,4),
    (0x2c2,0x2c5,21), (0x2c6,0x2d1,4), (0x2d2,0x2df,21), (0x2e0,0x2e4,4), (0x2e5,0x2eb,21), (0x2ec,0x2ec,4), (0x2ed,0x2ed,21), (0x2ee,0x2ee,4),
    (0x2ef,0x2ff,21), (0x300,0x36f,6), (0x370,0x370,1), (0x371,0x371,2), (0x372,0x372,1), (0x373,0x373,2), (0x374,0x374,4), (0x375,0x375,21),
    (0x376,0x376,1), (0x377,0x377,2), (0x37a,0x37a,4), (0x37b,0x37d,2), (0x37e,0x37e,18), (0x37f,0x37f,1), (0x384,0x385,21), (0x386,0x386,1),
    (0x387,0x387,18), (0x388,0x38a,1), (0x38c,0x38c,1), (0x38e,0x38f,1), (0x390,0x390,2), (0x391,0x3a1,1), (0x3a3,0x3ab,1), (0x3ac,0x3ce,2),
    (0x3cf,0x3cf,1), (0x3d0,0x3d1,2), (0x3d2,0x3d4,1), (0x3d5,0x3d7,2), (0x3d8,0x3d8,1), (0x3d9,0x3d9,2), (0x3da,0x3da,1), (0x3db,0x3db,2),
    (0x3dc,0x3dc,1), (0x3dd,0x3dd,2), (0x3de,0x3de,1), (0x3df,0x3df,2), (0x3e0,0x3e0,1), (0x3e1,0x3e1,2), (0x3e2,0x3e2,1), (0x3e3,0x3e3,2),
    (0x3e4,0x3e4,1), (0x3e5,0x3e5,2), (0x3e6,0x3e6,1), (0x3e7,0x3e7,2), (0x3e8,0x3e8,1), (0x3e9,0x3e9,2), (0x3ea,0x3ea,1), (0x3eb,0x3eb,2),
    (0x3ec,0x3ec,1), (0x3ed,0x3ed,2), (0x3ee,0x3ee,1), (0x3ef,0x3f3,2), (0x3f4,0x3f4,1), (0x3f5,0x3f5,2), (0x3f6,0x3f6,19), (0x3f7,0x3f7,1),
    (0x3f8,0x3f8,2), (0x3f9,0x3fa,1), (0x3fb,0x3fc,2), (0x3fd,0x42f,1), (0x430,0x45f,2), (0x460,0x460,1), (0x461,0x461,2), (0x462,0x462,1),
    (0x463,0x463,2), (0x464,0x464,1), (0x465,0x465,2), (0x466,0x466,1), (0x467,0x467,2), (0x468,0x468,1), (0x469,0x469,2), (0x46a,0x46a,1),
    (0x46b,0x46b,2), (0x46c,0x46c,1), (0x46d,0x46d,2), (0x46e,0x46e,1), (0x46f,0x46f,2), (0x470,0x470,1), (0x471,0x471,2), (0x472,0x472,1),
    (0x473,0x473,2), (0x474,0x474,1), (0x475,0x475,2), (0x476,0x476,1), (0x477,0x477,2), (0x478,0x478,1), (0x479,0x479,2), (0x47a,0x47a,1),
    (0x47b,0x47b,2), (0x47c,0x47c,1), (0x47d,0x47d,2), (0x47e,0x47e,1), (0x47f,0x47f,2), (0x480,0x480,1), (0x481,0x481,2), (0x482,0x482,22),
    (0x483,0x487,6), (0x488,0x489,8), (0x48a,0x48a,1), (0x48b,0x48b,2), (0x48c,0x48c,1), (0x48d,0x48d,2), (0x48e,0x48e,1), (0x48f,0x48f,2),
    (0x490,0x490,1), (0x491,0x491,2), (0x492,0x492,1), (0x493,0x493,2), (0x494,0x494,1), (0x495,0x495,2), (0x496,0x496,1), (0x497,0x497,2),
    (0x498,0x498,1), (0x499,0x499,2), (0x49a,0x49a,1), (0x49b,0x49b,2), (0x49c,0x49c,1), (0x49d,0x49d,2), (0x49e,0x49e,1), (0x49f,0x49f,2),
    (0x4a0,0x4a0,1), (0x4a1,0x4a1,2), (0x4a2,0x4a2,1), (0x4a3,0x4a3,2), (0x4a4,0x4a4,1), (0x4a5,0x4a5,2), (0x4a6,0x4a6,1), (0x4a7,0x4a7,2),
    (0x4a8,0x4a8,1), (0x4a9,0x4a9,2), (0x4aa,0x4aa,1), (0x4ab,0x4ab,2), (0x4ac,0x4ac,1), (0x4ad,0x4ad,2), (0x4ae,0x4ae,1), (0x4af,0x4af,2),
    (0x4b0,0x4b0,1), (0x4b1,0x4b1,2), (0x4b2,0x4b2,1), (0x4b3,0x4b3,2), (0x4b4,0x4b4,1), (0x4b5,0x4b5,2), (0x4b6,0x4b6,1), (0x4b7,0x4b7,2),
    (0x4b8,0x4b8,1), (0x4b9,0x4b9,2), (0x4ba,0x4ba,1), (0x4bb,0x4bb,2), (0x4bc,0x4bc,1), (0x4bd,0x4bd,2), (0x4be,0x4be,1), (0x4bf,0x4bf,2),
    (0x4c0,0x4c1,1), (0x4c2,0x4c2,2), (0x4c3,0x4c3,1), (0x4c4,0x4c4,2), (0x4c5,0x4c5,1), (0x4c6,0x4c6,2), (0x4c7,0x4c7,1), (0x4c8,0x4c8,2),
    (0x4c9,0x4c9,1), (0x4ca,0x4ca,2), (0x4cb,0x4cb,1), (0x4cc,0x4cc,2), (0x4cd,0x4cd,1), (0x4ce,0x4cf,2), (0x4d0,0x4d0,1), (0x4d1,0x4d1,2),
    (0x4d2,0x4d2,1), (0x4d3,0x4d3,2), (0x4d4,0x4d4,1), (0x4d5,0x4d5,2), (0x4d6,0x4d6,1), (0x4d7,0x4d7,2), (0x4d8,0x4d8,1), (0x4d9,0x4d9,2),
    (0x4da,0x4da,1), (0x4db,0x4db,2), (0x4dc,0x4dc,1), (0x4dd,0x4dd,2), (0x4de,0x4de,1), (0x4df,0x4df,2), (0x4e0,0x4e0,1), (0x4e1,0x4e1,2),
    (0x4e2,0x4e2,1), (0x4e3,0x4e3,2), (0x4e4,0x4e4,1), (0x4e5,0x4e5,2), (0x4e6,0x4e6,1), (0x4e7,0x4e7,2), (0x4e8,0x4e8,1), (0x4e9,0x4e9,2),
    (0x4ea,0x4ea,1), (0x4eb,0x4eb,2), (0x4ec,0x4ec,1), (0x4ed,0x4ed,2), (0x4ee,0x4ee,1), (0x4ef,0x4ef,2), (0x4f0,0x4f0,1), (0x4f1,0x4f1,2),
    (0x4f2,0x4f2,1), (0x4f3,0x4f3,2), (0x4f4,0x4f4,1), (0x4f5,0x4f5,2), (0x4f6,0x4f6,1), (0x4f7,0x4f7,2), (0x4f8,0x4f8,1), (0x4f9,0x4f9,2),
    (0x4fa,0x4fa,1), (0x4fb,0x4fb,2), (0x4fc,0x4fc,1), (0x4fd,0x4fd,2), (0x4fe,0x4fe,1), (0x4ff,0x4ff,2), (0x500,0x500,1), (0x501,0x501,2),
    (0x502,0x502,1), (0x503,0x503,2), (0x504,0x504,1), (0x505,0x505,2), (0x506,0x506,1), (0x507,0x507,2), (0x508,0x508,1), (0x509,0x509,2),
    (0x50a,0x50a,1), (0x50b,0x50b,2), (0x50c,0x50c,1), (0x50d,0x50d,2), (0x50e,0x50e,1), (0x50f,0x50f,2), (0x510,0x510,1), (0x511,0x511,2),
    (0x512,0x512,1), (0x513,0x513,2), (0x514,0x514,1), (0x515,0x515,2), (0x516,0x516,1), (0x517,0x517,2), (0x518,0x518,1), (0x519,0x519,2),
    (0x51a,0x51a,1), (0x51b,0x51b,2), (0x51c,0x51c,1), (0x51d,0x51d,2), (0x51e,0x51e,1), (0x51f,0x51f,2), (0x520,0x520,1), (0x521,0x521,2),
    (0x522,0x522,1), (0x523,0x523,2), (0x524,0x524,1), (0x525,0x525,2), (0x526,0x526,1), (0x527,0x527,2), (0x528,0x528,1), (0x529,0x529,2),
    (0x52a,0x52a,1), (0x52b,0x52b,2), (0x52c,0x52c,1), (0x52d,0x52d,2), (0x52e,0x52e,1), (0x52f,0x52f,2), (0x531,0x556,1), (0x558,0x559,4),
    (0x55a,0x55f,18), (0x560,0x588,2), (0x589,0x589,18), (0x58a,0x58a,13), (0x58b,0x58c,4), (0x58d,0x58e,22), (0x58f,0x58f,20), (0x591,0x5bd,6),
    (0x5be,0x5be,13), (0x5bf,0x5bf,6), (0x5c0,0x5c0,18), (0x5c1,0x5c2,6), (0x5c3,0x5c3,18), (0x5c4,0x5c5,6), (0x5c6,0x5c6,18), (0x5c7,0x5c9,6),
    (0x5d0,0x5ea,5), (0x5ef,0x5f2,5), (0x5f3,0x5f4,18), (0x600,0x605,27), (0x606,0x608,19), (0x609,0x60a,18), (0x60b,0x60b,20), (0x60c,0x60d,18),
    (0x60e,0x60f,22), (0x610,0x61a,6), (0x61b,0x61b,18), (0x61c,0x61c,27), (0x61d,0x61f,18), (0x620,0x63f,5), (0x640,0x640,4), (0x641,0x64a,5),
    (0x64b,0x65f,6), (0x660,0x669,9), (0x66a,0x66d,18), (0x66e,0x66f,5), (0x670,0x670,6), (0x671,0x6d3,5), (0x6d4,0x6d4,18), (0x6d5,0x6d5,5),
    (0x6d6,0x6dc,6), (0x6dd,0x6dd,27), (0x6de,0x6de,22), (0x6df,0x6e4,6), (0x6e5,0x6e6,4), (0x6e7,0x6e8,6), (0x6e9,0x6e9,22), (0x6ea,0x6ed,6),
    (0x6ee,0x6ef,5), (0x6f0,0x6f9,9), (0x6fa,0x6fc,5), (0x6fd,0x6fe,22), (0x6ff,0x6ff,5), (0x700,0x70d,18), (0x70f,0x70f,27), (0x710,0x710,5),
    (0x711,0x711,6), (0x712,0x72f,5), (0x730,0x74a,6), (0x74d,0x7a5,5), (0x7a6,0x7b0,6), (0x7b1,0x7b1,5), (0x7c0,0x7c9,9), (0x7ca,0x7ea,5),
    (0x7eb,0x7f3,6), (0x7f4,0x7f5,4), (0x7f6,0x7f6,22), (0x7f7,0x7f9,18), (0x7fa,0x7fa,4), (0x7fd,0x7fd,6), (0x7fe,0x7ff,20), (0x800,0x815,5),
    (0x816,0x819,6), (0x81a,0x81a,4), (0x81b,0x823,6), (0x824,0x824,4), (0x825,0x827,6), (0x828,0x828,4), (0x829,0x82d,6), (0x830,0x83e,18),
    (0x840,0x858,5), (0x859,0x85b,6), (0x85e,0x85e,18), (0x860,0x86a,5), (0x870,0x887,5), (0x888,0x888,21), (0x889,0x88f,5), (0x890,0x891,27),
    (0x897,0x89f,6), (0x8a0,0x8c8,5), (0x8c9,0x8c9,4), (0x8ca,0x8e1,6), (0x8e2,0x8e2,27), (0x8e3,0x902,6), (0x903,0x903,7), (0x904,0x939,5),
    (0x93a,0x93a,6), (0x93b,0x93b,7), (0x93c,0x93c,6), (0x93d,0x93d,5), (0x93e,0x940,7), (0x941,0x948,6), (0x949,0x94c,7), (0x94d,0x94d,6),
    (0x94e,0x94f,7), (0x950,0x950,5), (0x951,0x957,6), (0x958,0x961,5), (0x962,0x963,6), (0x964,0x965,18), (0x966,0x96f,9), (0x970,0x970,18),
    (0x971,0x971,4), (0x972,0x980,5), (0x981,0x981,6), (0x982,0x983,7), (0x985,0x98c,5), (0x98f,0x990,5), (0x993,0x9a8,5), (0x9aa,0x9b0,5),
    (0x9b2,0x9b2,5), (0x9b6,0x9b9,5), (0x9bc,0x9bc,6), (0x9bd,0x9bd,5), (0x9be,0x9c0,7), (0x9c1,0x9c4,6), (0x9c7,0x9c8,7), (0x9cb,0x9cc,7),
    (0x9cd,0x9cd,6), (0x9ce,0x9ce,5), (0x9d7,0x9d7,7), (0x9dc,0x9dd,5), (0x9df,0x9e1,5), (0x9e2,0x9e3,6), (0x9e6,0x9ef,9), (0x9f0,0x9f1,5),
    (0x9f2,0x9f3,20), (0x9f4,0x9f9,11), (0x9fa,0x9fa,22), (0x9fb,0x9fb,20), (0x9fc,0x9fc,5), (0x9fd,0x9fd,18), (0x9fe,0x9fe,6), (0xa01,0xa02,6),
    (0xa03,0xa03,7), (0xa05,0xa0a,5), (0xa0f,0xa10,5), (0xa13,0xa28,5), (0xa2a,0xa30,5), (0xa32,0xa33,5), (0xa35,0xa36,5), (0xa38,0xa39,5),
    (0xa3c,0xa3c,6), (0xa3e,0xa40,7), (0xa41,0xa42,6), (0xa47,0xa48,6), (0xa4b,0xa4d,6), (0xa51,0xa51,6), (0xa59,0xa5c,5), (0xa5e,0xa5e,5),
    (0xa66,0xa6f,9), (0xa70,0xa71,6), (0xa72,0xa74,5), (0xa75,0xa75,6), (0xa76,0xa76,18), (0xa81,0xa82,6), (0xa83,0xa83,7), (0xa85,0xa8d,5),
    (0xa8f,0xa91,5), (0xa93,0xaa8,5), (0xaaa,0xab0,5), (0xab2,0xab3,5), (0xab5,0xab9,5), (0xabc,0xabc,6), (0xabd,0xabd,5), (0xabe,0xac0,7),
    (0xac1,0xac5,6), (0xac7,0xac8,6), (0xac9,0xac9,7), (0xacb,0xacc,7), (0xacd,0xacd,6), (0xad0,0xad0,5), (0xae0,0xae1,5), (0xae2,0xae3,6),
    (0xae6,0xaef,9), (0xaf0,0xaf0,18), (0xaf1,0xaf1,20), (0xaf9,0xaf9,5), (0xafa,0xaff,6), (0xb01,0xb01,6), (0xb02,0xb03,7), (0xb05,0xb0c,5),
    (0xb0f,0xb10,5), (0xb13,0xb28,5), (0xb2a,0xb30,5), (0xb32,0xb33,5), (0xb35,0xb39,5), (0xb3c,0xb3c,6), (0xb3d,0xb3d,5), (0xb3e,0xb3e,7),
    (0xb3f,0xb3f,6), (0xb40,0xb40,7), (0xb41,0xb44,6), (0xb47,0xb48,7), (0xb4b,0xb4c,7), (0xb4d,0xb4d,6), (0xb53,0xb56,6), (0xb57,0xb57,7),
    (0xb5c,0xb5d,5), (0xb5f,0xb61,5), (0xb62,0xb63,6), (0xb66,0xb6f,9), (0xb70,0xb70,22), (0xb71,0xb71,5), (0xb72,0xb77,11), (0xb82,0xb82,6),
    (0xb83,0xb83,5), (0xb85,0xb8a,5), (0xb8e,0xb90,5), (0xb92,0xb95,5), (0xb99,0xb9a,5), (0xb9c,0xb9c,5), (0xb9e,0xb9f,5), (0xba3,0xba4,5),
    (0xba8,0xbaa,5), (0xbae,0xbb9,5), (0xbbe,0xbbf,7), (0xbc0,0xbc0,6), (0xbc1,0xbc2,7), (0xbc6,0xbc8,7), (0xbca,0xbcc,7), (0xbcd,0xbcd,6),
    (0xbd0,0xbd0,5), (0xbd7,0xbd7,7), (0xbe6,0xbef,9), (0xbf0,0xbf2,11), (0xbf3,0xbf8,22), (0xbf9,0xbf9,20), (0xbfa,0xbfa,22), (0xc00,0xc00,6),
    (0xc01,0xc03,7), (0xc04,0xc04,6), (0xc05,0xc0c,5), (0xc0e,0xc10,5), (0xc12,0xc28,5), (0xc2a,0xc39,5), (0xc3c,0xc3c,6), (0xc3d,0xc3d,5),
    (0xc3e,0xc40,6), (0xc41,0xc44,7), (0xc46,0xc48,6), (0xc4a,0xc4d,6), (0xc55,0xc56,6), (0xc58,0xc5a,5), (0xc5c,0xc5d,5), (0xc60,0xc61,5),
    (0xc62,0xc63,6), (0xc66,0xc6f,9), (0xc77,0xc77,18), (0xc78,0xc7e,11), (0xc7f,0xc7f,22), (0xc80,0xc80,5), (0xc81,0xc81,6), (0xc82,0xc83,7),
    (0xc84,0xc84,18), (0xc85,0xc8c,5), (0xc8e,0xc90,5), (0xc92,0xca8,5), (0xcaa,0xcb3,5), (0xcb5,0xcb9,5), (0xcbc,0xcbc,6), (0xcbd,0xcbd,5),
    (0xcbe,0xcbe,7), (0xcbf,0xcbf,6), (0xcc0,0xcc4,7), (0xcc6,0xcc6,6), (0xcc7,0xcc8,7), (0xcca,0xccb,7), (0xccc,0xccd,6), (0xcd5,0xcd6,7),
    (0xcdc,0xcde,5), (0xce0,0xce1,5), (0xce2,0xce3,6), (0xce6,0xcef,9), (0xcf1,0xcf2,5), (0xcf3,0xcf3,7), (0xd00,0xd01,6), (0xd02,0xd03,7),
    (0xd04,0xd0c,5), (0xd0e,0xd10,5), (0xd12,0xd3a,5), (0xd3b,0xd3c,6), (0xd3d,0xd3d,5), (0xd3e,0xd40,7), (0xd41,0xd44,6), (0xd46,0xd48,7),
    (0xd4a,0xd4c,7), (0xd4d,0xd4d,6), (0xd4e,0xd4e,5), (0xd4f,0xd4f,22), (0xd54,0xd56,5), (0xd57,0xd57,7), (0xd58,0xd5e,11), (0xd5f,0xd61,5),
    (0xd62,0xd63,6), (0xd66,0xd6f,9), (0xd70,0xd78,11), (0xd79,0xd79,22), (0xd7a,0xd7f,5), (0xd81,0xd81,6), (0xd82,0xd83,7), (0xd85,0xd96,5),
    (0xd9a,0xdb1,5), (0xdb3,0xdbb,5), (0xdbd,0xdbd,5), (0xdc0,0xdc6,5), (0xdca,0xdca,6), (0xdcf,0xdd1,7), (0xdd2,0xdd4,6), (0xdd6,0xdd6,6),
    (0xdd8,0xddf,7), (0xde6,0xdef,9), (0xdf2,0xdf3,7), (0xdf4,0xdf4,18), (0xe01,0xe30,5), (0xe31,0xe31,6), (0xe32,0xe33,5), (0xe34,0xe3a,6),
    (0xe3f,0xe3f,20), (0xe40,0xe45,5), (0xe46,0xe46,4), (0xe47,0xe4e,6), (0xe4f,0xe4f,18), (0xe50,0xe59,9), (0xe5a,0xe5b,18), (0xe81,0xe82,5),
    (0xe84,0xe84,5), (0xe86,0xe8a,5), (0xe8c,0xea3,5), (0xea5,0xea5,5), (0xea7,0xeb0,5), (0xeb1,0xeb1,6), (0xeb2,0xeb3,5), (0xeb4,0xebc,6),
    (0xebd,0xebd,5), (0xec0,0xec4,5), (0xec6,0xec6,4), (0xec8,0xece,6), (0xed0,0xed9,9), (0xedc,0xedf,5), (0xf00,0xf00,5), (0xf01,0xf03,22),
    (0xf04,0xf12,18), (0xf13,0xf13,22), (0xf14,0xf14,18), (0xf15,0xf17,22), (0xf18,0xf19,6), (0xf1a,0xf1f,22), (0xf20,0xf29,9), (0xf2a,0xf33,11),
    (0xf34,0xf34,22), (0xf35,0xf35,6), (0xf36,0xf36,22), (0xf37,0xf37,6), (0xf38,0xf38,22), (0xf39,0xf39,6), (0xf3a,0xf3a,14), (0xf3b,0xf3b,15),
    (0xf3c,0xf3c,14), (0xf3d,0xf3d,15), (0xf3e,0xf3f,7), (0xf40,0xf47,5), (0xf49,0xf6c,5), (0xf71,0xf7e,6), (0xf7f,0xf7f,7), (0xf80,0xf84,6),
    (0xf85,0xf85,18), (0xf86,0xf87,6), (0xf88,0xf8c,5), (0xf8d,0xf97,6), (0xf99,0xfbc,6), (0xfbe,0xfc5,22), (0xfc6,0xfc6,6), (0xfc7,0xfcc,22),
    (0xfce,0xfcf,22), (0xfd0,0xfd4,18), (0xfd5,0xfd8,22), (0xfd9,0xfda,18), (0x1000,0x102a,5), (0x102b,0x102c,7), (0x102d,0x1030,6),
    (0x1031,0x1031,7), (0x1032,0x1037,6), (0x1038,0x1038,7), (0x1039,0x103a,6), (0x103b,0x103c,7), (0x103d,0x103e,6), (0x103f,0x103f,5),
    (0x1040,0x1049,9), (0x104a,0x104f,18), (0x1050,0x1055,5), (0x1056,0x1057,7), (0x1058,0x1059,6), (0x105a,0x105d,5), (0x105e,0x1060,6),
    (0x1061,0x1061,5), (0x1062,0x1064,7), (0x1065,0x1066,5), (0x1067,0x106d,7), (0x106e,0x1070,5), (0x1071,0x1074,6), (0x1075,0x1081,5),
    (0x1082,0x1082,6), (0x1083,0x1084,7), (0x1085,0x1086,6), (0x1087,0x108c,7), (0x108d,0x108d,6), (0x108e,0x108e,5), (0x108f,0x108f,7),
    (0x1090,0x1099,9), (0x109a,0x109c,7), (0x109d,0x109d,6), (0x109e,0x109f,22), (0x10a0,0x10c5,1), (0x10c7,0x10c7,1), (0x10cd,0x10cd,1),
    (0x10d0,0x10fa,2), (0x10fb,0x10fb,18), (0x10fc,0x10fc,4), (0x10fd,0x10ff,2), (0x1100,0x1248,5), (0x124a,0x124d,5), (0x1250,0x1256,5),
    (0x1258,0x1258,5), (0x125a,0x125d,5), (0x1260,0x1288,5), (0x128a,0x128d,5), (0x1290,0x12b0,5), (0x12b2,0x12b5,5), (0x12b8,0x12be,5),
    (0x12c0,0x12c0,5), (0x12c2,0x12c5,5), (0x12c8,0x12d6,5), (0x12d8,0x1310,5), (0x1312,0x1315,5), (0x1318,0x135a,5), (0x135d,0x135f,6),
    (0x1360,0x1368,18), (0x1369,0x137c,11), (0x1380,0x138f,5), (0x1390,0x1399,22), (0x13a0,0x13f5,1), (0x13f8,0x13fd,2), (0x1400,0x1400,13),
    (0x1401,0x166c,5), (0x166d,0x166d,22), (0x166e,0x166e,18), (0x166f,0x167f,5), (0x1680,0x1680,23), (0x1681,0x169a,5), (0x169b,0x169b,14),
    (0x169c,0x169c,15), (0x16a0,0x16ea,5), (0x16eb,0x16ed,18), (0x16ee,0x16f0,10), (0x16f1,0x16f8,5), (0x1700,0x1711,5), (0x1712,0x1714,6),
    (0x1715,0x1715,7), (0x171f,0x1731,5), (0x1732,0x1733,6), (0x1734,0x1734,7), (0x1735,0x1736,18), (0x1740,0x1751,5), (0x1752,0x1753,6),
    (0x1760,0x176c,5), (0x176e,0x1770,5), (0x1772,0x1773,6), (0x1780,0x17b3,5), (0x17b4,0x17b5,6), (0x17b6,0x17b6,7), (0x17b7,0x17bd,6),
    (0x17be,0x17c5,7), (0x17c6,0x17c6,6), (0x17c7,0x17c8,7), (0x17c9,0x17d3,6), (0x17d4,0x17d6,18), (0x17d7,0x17d7,4), (0x17d8,0x17da,18),
    (0x17db,0x17db,20), (0x17dc,0x17dc,5), (0x17dd,0x17dd,6), (0x17e0,0x17e9,9), (0x17f0,0x17f9,11), (0x1800,0x1805,18), (0x1806,0x1806,13),
    (0x1807,0x180a,18), (0x180b,0x180d,6), (0x180e,0x180e,27), (0x180f,0x180f,6), (0x1810,0x1819,9), (0x1820,0x1842,5), (0x1843,0x1843,4),
    (0x1844,0x1878,5), (0x1880,0x1884,5), (0x1885,0x1886,6), (0x1887,0x18a8,5), (0x18a9,0x18a9,6), (0x18aa,0x18aa,5), (0x18b0,0x18f5,5),
    (0x1900,0x191e,5), (0x1920,0x1922,6), (0x1923,0x1926,7), (0x1927,0x1928,6), (0x1929,0x192b,7), (0x1930,0x1931,7), (0x1932,0x1932,6),
    (0x1933,0x1938,7), (0x1939,0x193b,6), (0x1940,0x1940,22), (0x1944,0x1945,18), (0x1946,0x194f,9), (0x1950,0x196d,5), (0x1970,0x1974,5),
    (0x1980,0x19ab,5), (0x19b0,0x19c9,5), (0x19d0,0x19d9,9), (0x19da,0x19da,11), (0x19de,0x19ff,22), (0x1a00,0x1a16,5), (0x1a17,0x1a18,6),
    (0x1a19,0x1a1a,7), (0x1a1b,0x1a1b,6), (0x1a1e,0x1a1f,18), (0x1a20,0x1a54,5), (0x1a55,0x1a55,7), (0x1a56,0x1a56,6), (0x1a57,0x1a57,7),
    (0x1a58,0x1a5e,6), (0x1a60,0x1a60,6), (0x1a61,0x1a61,7), (0x1a62,0x1a62,6), (0x1a63,0x1a64,7), (0x1a65,0x1a6c,6), (0x1a6d,0x1a72,7),
    (0x1a73,0x1a7c,6), (0x1a7f,0x1a7f,6), (0x1a80,0x1a89,9), (0x1a90,0x1a99,9), (0x1aa0,0x1aa6,18), (0x1aa7,0x1aa7,4), (0x1aa8,0x1aad,18),
    (0x1ab0,0x1abd,6), (0x1abe,0x1abe,8), (0x1abf,0x1af0,6), (0x1b00,0x1b03,6), (0x1b04,0x1b04,7), (0x1b05,0x1b33,5), (0x1b34,0x1b34,6),
    (0x1b35,0x1b35,7), (0x1b36,0x1b3a,6), (0x1b3b,0x1b3b,7), (0x1b3c,0x1b3c,6), (0x1b3d,0x1b41,7), (0x1b42,0x1b42,6), (0x1b43,0x1b44,7),
    (0x1b45,0x1b4c,5), (0x1b4e,0x1b4f,18), (0x1b50,0x1b59,9), (0x1b5a,0x1b60,18), (0x1b61,0x1b6a,22), (0x1b6b,0x1b73,6), (0x1b74,0x1b7c,22),
    (0x1b7d,0x1b7f,18), (0x1b80,0x1b81,6), (0x1b82,0x1b82,7), (0x1b83,0x1ba0,5), (0x1ba1,0x1ba1,7), (0x1ba2,0x1ba5,6), (0x1ba6,0x1ba7,7),
    (0x1ba8,0x1ba9,6), (0x1baa,0x1baa,7), (0x1bab,0x1bad,6), (0x1bae,0x1baf,5), (0x1bb0,0x1bb9,9), (0x1bba,0x1be5,5), (0x1be6,0x1be6,6),
    (0x1be7,0x1be7,7), (0x1be8,0x1be9,6), (0x1bea,0x1bec,7), (0x1bed,0x1bed,6), (0x1bee,0x1bee,7), (0x1bef,0x1bf1,6), (0x1bf2,0x1bf3,7),
    (0x1bfc,0x1bff,18), (0x1c00,0x1c23,5), (0x1c24,0x1c2b,7), (0x1c2c,0x1c33,6), (0x1c34,0x1c35,7), (0x1c36,0x1c37,6), (0x1c3b,0x1c3f,18),
    (0x1c40,0x1c49,9), (0x1c4d,0x1c4f,5), (0x1c50,0x1c59,9), (0x1c5a,0x1c77,5), (0x1c78,0x1c7d,4), (0x1c7e,0x1c7f,18), (0x1c80,0x1c88,2),
    (0x1c89,0x1c89,1), (0x1c8a,0x1c8a,2), (0x1c90,0x1cba,1), (0x1cbd,0x1cbf,1), (0x1cc0,0x1cc7,18), (0x1cd0,0x1cd2,6), (0x1cd3,0x1cd3,18),
    (0x1cd4,0x1ce0,6), (0x1ce1,0x1ce1,7), (0x1ce2,0x1ce8,6), (0x1ce9,0x1cec,5), (0x1ced,0x1ced,6), (0x1cee,0x1cf3,5), (0x1cf4,0x1cf4,6),
    (0x1cf5,0x1cf6,5), (0x1cf7,0x1cf7,7), (0x1cf8,0x1cf9,6), (0x1cfa,0x1cfa,5), (0x1d00,0x1d2b,2), (0x1d2c,0x1d6a,4), (0x1d6b,0x1d77,2),
    (0x1d78,0x1d78,4), (0x1d79,0x1d9a,2), (0x1d9b,0x1dbf,4), (0x1dc0,0x1dff,6), (0x1e00,0x1e00,1), (0x1e01,0x1e01,2), (0x1e02,0x1e02,1),
    (0x1e03,0x1e03,2), (0x1e04,0x1e04,1), (0x1e05,0x1e05,2), (0x1e06,0x1e06,1), (0x1e07,0x1e07,2), (0x1e08,0x1e08,1), (0x1e09,0x1e09,2),
    (0x1e0a,0x1e0a,1), (0x1e0b,0x1e0b,2), (0x1e0c,0x1e0c,1), (0x1e0d,0x1e0d,2), (0x1e0e,0x1e0e,1), (0x1e0f,0x1e0f,2), (0x1e10,0x1e10,1),
    (0x1e11,0x1e11,2), (0x1e12,0x1e12,1), (0x1e13,0x1e13,2), (0x1e14,0x1e14,1), (0x1e15,0x1e15,2), (0x1e16,0x1e16,1), (0x1e17,0x1e17,2),
    (0x1e18,0x1e18,1), (0x1e19,0x1e19,2), (0x1e1a,0x1e1a,1), (0x1e1b,0x1e1b,2), (0x1e1c,0x1e1c,1), (0x1e1d,0x1e1d,2), (0x1e1e,0x1e1e,1),
    (0x1e1f,0x1e1f,2), (0x1e20,0x1e20,1), (0x1e21,0x1e21,2), (0x1e22,0x1e22,1), (0x1e23,0x1e23,2), (0x1e24,0x1e24,1), (0x1e25,0x1e25,2),
    (0x1e26,0x1e26,1), (0x1e27,0x1e27,2), (0x1e28,0x1e28,1), (0x1e29,0x1e29,2), (0x1e2a,0x1e2a,1), (0x1e2b,0x1e2b,2), (0x1e2c,0x1e2c,1),
    (0x1e2d,0x1e2d,2), (0x1e2e,0x1e2e,1), (0x1e2f,0x1e2f,2), (0x1e30,0x1e30,1), (0x1e31,0x1e31,2), (0x1e32,0x1e32,1), (0x1e33,0x1e33,2),
    (0x1e34,0x1e34,1), (0x1e35,0x1e35,2), (0x1e36,0x1e36,1), (0x1e37,0x1e37,2), (0x1e38,0x1e38,1), (0x1e39,0x1e39,2), (0x1e3a,0x1e3a,1),
    (0x1e3b,0x1e3b,2), (0x1e3c,0x1e3c,1), (0x1e3d,0x1e3d,2), (0x1e3e,0x1e3e,1), (0x1e3f,0x1e3f,2), (0x1e40,0x1e40,1), (0x1e41,0x1e41,2),
    (0x1e42,0x1e42,1), (0x1e43,0x1e43,2), (0x1e44,0x1e44,1), (0x1e45,0x1e45,2), (0x1e46,0x1e46,1), (0x1e47,0x1e47,2), (0x1e48,0x1e48,1),
    (0x1e49,0x1e49,2), (0x1e4a,0x1e4a,1), (0x1e4b,0x1e4b,2), (0x1e4c,0x1e4c,1), (0x1e4d,0x1e4d,2), (0x1e4e,0x1e4e,1), (0x1e4f,0x1e4f,2),
    (0x1e50,0x1e50,1), (0x1e51,0x1e51,2), (0x1e52,0x1e52,1), (0x1e53,0x1e53,2), (0x1e54,0x1e54,1), (0x1e55,0x1e55,2), (0x1e56,0x1e56,1),
    (0x1e57,0x1e57,2), (0x1e58,0x1e58,1), (0x1e59,0x1e59,2), (0x1e5a,0x1e5a,1), (0x1e5b,0x1e5b,2), (0x1e5c,0x1e5c,1), (0x1e5d,0x1e5d,2),
    (0x1e5e,0x1e5e,1), (0x1e5f,0x1e5f,2), (0x1e60,0x1e60,1), (0x1e61,0x1e61,2), (0x1e62,0x1e62,1), (0x1e63,0x1e63,2), (0x1e64,0x1e64,1),
    (0x1e65,0x1e65,2), (0x1e66,0x1e66,1), (0x1e67,0x1e67,2), (0x1e68,0x1e68,1), (0x1e69,0x1e69,2), (0x1e6a,0x1e6a,1), (0x1e6b,0x1e6b,2),
    (0x1e6c,0x1e6c,1), (0x1e6d,0x1e6d,2), (0x1e6e,0x1e6e,1), (0x1e6f,0x1e6f,2), (0x1e70,0x1e70,1), (0x1e71,0x1e71,2), (0x1e72,0x1e72,1),
    (0x1e73,0x1e73,2), (0x1e74,0x1e74,1), (0x1e75,0x1e75,2), (0x1e76,0x1e76,1), (0x1e77,0x1e77,2), (0x1e78,0x1e78,1), (0x1e79,0x1e79,2),
    (0x1e7a,0x1e7a,1), (0x1e7b,0x1e7b,2), (0x1e7c,0x1e7c,1), (0x1e7d,0x1e7d,2), (0x1e7e,0x1e7e,1), (0x1e7f,0x1e7f,2), (0x1e80,0x1e80,1),
    (0x1e81,0x1e81,2), (0x1e82,0x1e82,1), (0x1e83,0x1e83,2), (0x1e84,0x1e84,1), (0x1e85,0x1e85,2), (0x1e86,0x1e86,1), (0x1e87,0x1e87,2),
    (0x1e88,0x1e88,1), (0x1e89,0x1e89,2), (0x1e8a,0x1e8a,1), (0x1e8b,0x1e8b,2), (0x1e8c,0x1e8c,1), (0x1e8d,0x1e8d,2), (0x1e8e,0x1e8e,1),
    (0x1e8f,0x1e8f,2), (0x1e90,0x1e90,1), (0x1e91,0x1e91,2), (0x1e92,0x1e92,1), (0x1e93,0x1e93,2), (0x1e94,0x1e94,1), (0x1e95,0x1e9d,2),
    (0x1e9e,0x1e9e,1), (0x1e9f,0x1e9f,2), (0x1ea0,0x1ea0,1), (0x1ea1,0x1ea1,2), (0x1ea2,0x1ea2,1), (0x1ea3,0x1ea3,2), (0x1ea4,0x1ea4,1),
    (0x1ea5,0x1ea5,2), (0x1ea6,0x1ea6,1), (0x1ea7,0x1ea7,2), (0x1ea8,0x1ea8,1), (0x1ea9,0x1ea9,2), (0x1eaa,0x1eaa,1), (0x1eab,0x1eab,2),
    (0x1eac,0x1eac,1), (0x1ead,0x1ead,2), (0x1eae,0x1eae,1), (0x1eaf,0x1eaf,2), (0x1eb0,0x1eb0,1), (0x1eb1,0x1eb1,2), (0x1eb2,0x1eb2,1),
    (0x1eb3,0x1eb3,2), (0x1eb4,0x1eb4,1), (0x1eb5,0x1eb5,2), (0x1eb6,0x1eb6,1), (0x1eb7,0x1eb7,2), (0x1eb8,0x1eb8,1), (0x1eb9,0x1eb9,2),
    (0x1eba,0x1eba,1), (0x1ebb,0x1ebb,2), (0x1ebc,0x1ebc,1), (0x1ebd,0x1ebd,2), (0x1ebe,0x1ebe,1), (0x1ebf,0x1ebf,2), (0x1ec0,0x1ec0,1),
    (0x1ec1,0x1ec1,2), (0x1ec2,0x1ec2,1), (0x1ec3,0x1ec3,2), (0x1ec4,0x1ec4,1), (0x1ec5,0x1ec5,2), (0x1ec6,0x1ec6,1), (0x1ec7,0x1ec7,2),
    (0x1ec8,0x1ec8,1), (0x1ec9,0x1ec9,2), (0x1eca,0x1eca,1), (0x1ecb,0x1ecb,2), (0x1ecc,0x1ecc,1), (0x1ecd,0x1ecd,2), (0x1ece,0x1ece,1),
    (0x1ecf,0x1ecf,2), (0x1ed0,0x1ed0,1), (0x1ed1,0x1ed1,2), (0x1ed2,0x1ed2,1), (0x1ed3,0x1ed3,2), (0x1ed4,0x1ed4,1), (0x1ed5,0x1ed5,2),
    (0x1ed6,0x1ed6,1), (0x1ed7,0x1ed7,2), (0x1ed8,0x1ed8,1), (0x1ed9,0x1ed9,2), (0x1eda,0x1eda,1), (0x1edb,0x1edb,2), (0x1edc,0x1edc,1),
    (0x1edd,0x1edd,2), (0x1ede,0x1ede,1), (0x1edf,0x1edf,2), (0x1ee0,0x1ee0,1), (0x1ee1,0x1ee1,2), (0x1ee2,0x1ee2,1), (0x1ee3,0x1ee3,2),
    (0x1ee4,0x1ee4,1), (0x1ee5,0x1ee5,2), (0x1ee6,0x1ee6,1), (0x1ee7,0x1ee7,2), (0x1ee8,0x1ee8,1), (0x1ee9,0x1ee9,2), (0x1eea,0x1eea,1),
    (0x1eeb,0x1eeb,2), (0x1eec,0x1eec,1), (0x1eed,0x1eed,2), (0x1eee,0x1eee,1), (0x1eef,0x1eef,2), (0x1ef0,0x1ef0,1), (0x1ef1,0x1ef1,2),
    (0x1ef2,0x1ef2,1), (0x1ef3,0x1ef3,2), (0x1ef4,0x1ef4,1), (0x1ef5,0x1ef5,2), (0x1ef6,0x1ef6,1), (0x1ef7,0x1ef7,2), (0x1ef8,0x1ef8,1),
    (0x1ef9,0x1ef9,2), (0x1efa,0x1efa,1), (0x1efb,0x1efb,2), (0x1efc,0x1efc,1), (0x1efd,0x1efd,2), (0x1efe,0x1efe,1), (0x1eff,0x1f07,2),
    (0x1f08,0x1f0f,1), (0x1f10,0x1f15,2), (0x1f18,0x1f1d,1), (0x1f20,0x1f27,2), (0x1f28,0x1f2f,1), (0x1f30,0x1f37,2), (0x1f38,0x1f3f,1),
    (0x1f40,0x1f45,2), (0x1f48,0x1f4d,1), (0x1f50,0x1f57,2), (0x1f59,0x1f59,1), (0x1f5b,0x1f5b,1), (0x1f5d,0x1f5d,1), (0x1f5f,0x1f5f,1),
    (0x1f60,0x1f67,2), (0x1f68,0x1f6f,1), (0x1f70,0x1f7d,2), (0x1f80,0x1f87,2), (0x1f88,0x1f8f,3), (0x1f90,0x1f97,2), (0x1f98,0x1f9f,3),
    (0x1fa0,0x1fa7,2), (0x1fa8,0x1faf,3), (0x1fb0,0x1fb4,2), (0x1fb6,0x1fb7,2), (0x1fb8,0x1fbb,1), (0x1fbc,0x1fbc,3), (0x1fbd,0x1fbd,21),
    (0x1fbe,0x1fbe,2), (0x1fbf,0x1fc1,21), (0x1fc2,0x1fc4,2), (0x1fc6,0x1fc7,2), (0x1fc8,0x1fcb,1), (0x1fcc,0x1fcc,3), (0x1fcd,0x1fcf,21),
    (0x1fd0,0x1fd3,2), (0x1fd6,0x1fd7,2), (0x1fd8,0x1fdb,1), (0x1fdd,0x1fdf,21), (0x1fe0,0x1fe7,2), (0x1fe8,0x1fec,1), (0x1fed,0x1fef,21),
    (0x1ff2,0x1ff4,2), (0x1ff6,0x1ff7,2), (0x1ff8,0x1ffb,1), (0x1ffc,0x1ffc,3), (0x1ffd,0x1ffe,21), (0x2000,0x200a,23), (0x200b,0x200f,27),
    (0x2010,0x2015,13), (0x2016,0x2017,18), (0x2018,0x2018,16), (0x2019,0x2019,17), (0x201a,0x201a,14), (0x201b,0x201c,16), (0x201d,0x201d,17),
    (0x201e,0x201e,14), (0x201f,0x201f,16), (0x2020,0x2027,18), (0x2028,0x2028,24), (0x2029,0x2029,25), (0x202a,0x202e,27), (0x202f,0x202f,23),
    (0x2030,0x2038,18), (0x2039,0x2039,16), (0x203a,0x203a,17), (0x203b,0x203e,18), (0x203f,0x2040,12), (0x2041,0x2043,18), (0x2044,0x2044,19),
    (0x2045,0x2045,14), (0x2046,0x2046,15), (0x2047,0x2051,18), (0x2052,0x2052,19), (0x2053,0x2053,18), (0x2054,0x2054,12), (0x2055,0x205e,18),
    (0x205f,0x205f,23), (0x2060,0x2064,27), (0x2066,0x206f,27), (0x2070,0x2070,11), (0x2071,0x2071,4), (0x2074,0x2079,11), (0x207a,0x207c,19),
    (0x207d,0x207d,14), (0x207e,0x207e,15), (0x207f,0x207f,4), (0x2080,0x2089,11), (0x208a,0x208c,19), (0x208d,0x208d,14), (0x208e,0x208e,15),
    (0x208f,0x209f,4), (0x20a0,0x20c4,20), (0x20d0,0x20dc,6), (0x20dd,0x20e0,8), (0x20e1,0x20e1,6), (0x20e2,0x20e4,8), (0x20e5,0x20f0,6),
    (0x2100,0x2101,22), (0x2102,0x2102,1), (0x2103,0x2106,22), (0x2107,0x2107,1), (0x2108,0x2109,22), (0x210a,0x210a,2), (0x210b,0x210d,1),
    (0x210e,0x210f,2), (0x2110,0x2112,1), (0x2113,0x2113,2), (0x2114,0x2114,22), (0x2115,0x2115,1), (0x2116,0x2117,22), (0x2118,0x2118,19),
    (0x2119,0x211d,1), (0x211e,0x2123,22), (0x2124,0x2124,1), (0x2125,0x2125,22), (0x2126,0x2126,1), (0x2127,0x2127,22), (0x2128,0x2128,1),
    (0x2129,0x2129,22), (0x212a,0x212d,1), (0x212e,0x212e,22), (0x212f,0x212f,2), (0x2130,0x2133,1), (0x2134,0x2134,2), (0x2135,0x2138,5),
    (0x2139,0x2139,2), (0x213a,0x213b,22), (0x213c,0x213d,2), (0x213e,0x213f,1), (0x2140,0x2144,19), (0x2145,0x2145,1), (0x2146,0x2149,2),
    (0x214a,0x214a,22), (0x214b,0x214b,19), (0x214c,0x214d,22), (0x214e,0x214e,2), (0x214f,0x214f,22), (0x2150,0x215f,11), (0x2160,0x2182,10),
    (0x2183,0x2183,1), (0x2184,0x2184,2), (0x2185,0x2188,10), (0x2189,0x2189,11), (0x218a,0x218b,22), (0x2190,0x2194,19), (0x2195,0x2199,22),
    (0x219a,0x219b,19), (0x219c,0x219f,22), (0x21a0,0x21a0,19), (0x21a1,0x21a2,22), (0x21a3,0x21a3,19), (0x21a4,0x21a5,22), (0x21a6,0x21a6,19),
    (0x21a7,0x21ad,22), (0x21ae,0x21ae,19), (0x21af,0x21cd,22), (0x21ce,0x21cf,19), (0x21d0,0x21d1,22), (0x21d2,0x21d2,19), (0x21d3,0x21d3,22),
    (0x21d4,0x21d4,19), (0x21d5,0x21f3,22), (0x21f4,0x22ff,19), (0x2300,0x2307,22), (0x2308,0x2308,14), (0x2309,0x2309,15), (0x230a,0x230a,14),
    (0x230b,0x230b,15), (0x230c,0x231f,22), (0x2320,0x2321,19), (0x2322,0x2328,22), (0x2329,0x2329,14), (0x232a,0x232a,15), (0x232b,0x237b,22),
    (0x237c,0x237c,19), (0x237d,0x239a,22), (0x239b,0x23b3,19), (0x23b4,0x23db,22), (0x23dc,0x23e1,19), (0x23e2,0x2429,22), (0x2440,0x244a,22),
    (0x2460,0x249b,11), (0x249c,0x24e9,22), (0x24ea,0x24ff,11), (0x2500,0x25b6,22), (0x25b7,0x25b7,19), (0x25b8,0x25c0,22), (0x25c1,0x25c1,19),
    (0x25c2,0x25f7,22), (0x25f8,0x25ff,19), (0x2600,0x266e,22), (0x266f,0x266f,19), (0x2670,0x2767,22), (0x2768,0x2768,14), (0x2769,0x2769,15),
    (0x276a,0x276a,14), (0x276b,0x276b,15), (0x276c,0x276c,14), (0x276d,0x276d,15), (0x276e,0x276e,14), (0x276f,0x276f,15), (0x2770,0x2770,14),
    (0x2771,0x2771,15), (0x2772,0x2772,14), (0x2773,0x2773,15), (0x2774,0x2774,14), (0x2775,0x2775,15), (0x2776,0x2793,11), (0x2794,0x27bf,22),
    (0x27c0,0x27c4,19), (0x27c5,0x27c5,14), (0x27c6,0x27c6,15), (0x27c7,0x27e5,19), (0x27e6,0x27e6,14), (0x27e7,0x27e7,15), (0x27e8,0x27e8,14),
    (0x27e9,0x27e9,15), (0x27ea,0x27ea,14), (0x27eb,0x27eb,15), (0x27ec,0x27ec,14), (0x27ed,0x27ed,15), (0x27ee,0x27ee,14), (0x27ef,0x27ef,15),
    (0x27f0,0x27ff,19), (0x2800,0x28ff,22), (0x2900,0x2982,19), (0x2983,0x2983,14), (0x2984,0x2984,15), (0x2985,0x2985,14), (0x2986,0x2986,15),
    (0x2987,0x2987,14), (0x2988,0x2988,15), (0x2989,0x2989,14), (0x298a,0x298a,15), (0x298b,0x298b,14), (0x298c,0x298c,15), (0x298d,0x298d,14),
    (0x298e,0x298e,15), (0x298f,0x298f,14), (0x2990,0x2990,15), (0x2991,0x2991,14), (0x2992,0x2992,15), (0x2993,0x2993,14), (0x2994,0x2994,15),
    (0x2995,0x2995,14), (0x2996,0x2996,15), (0x2997,0x2997,14), (0x2998,0x2998,15), (0x2999,0x29d7,19), (0x29d8,0x29d8,14), (0x29d9,0x29d9,15),
    (0x29da,0x29da,14), (0x29db,0x29db,15), (0x29dc,0x29fb,19), (0x29fc,0x29fc,14), (0x29fd,0x29fd,15), (0x29fe,0x2aff,19), (0x2b00,0x2b2f,22),
    (0x2b30,0x2b44,19), (0x2b45,0x2b46,22), (0x2b47,0x2b4c,19), (0x2b4d,0x2b73,22), (0x2b76,0x2bff,22), (0x2c00,0x2c2f,1), (0x2c30,0x2c5f,2),
    (0x2c60,0x2c60,1), (0x2c61,0x2c61,2), (0x2c62,0x2c64,1), (0x2c65,0x2c66,2), (0x2c67,0x2c67,1), (0x2c68,0x2c68,2), (0x2c69,0x2c69,1),
    (0x2c6a,0x2c6a,2), (0x2c6b,0x2c6b,1), (0x2c6c,0x2c6c,2), (0x2c6d,0x2c70,1), (0x2c71,0x2c71,2), (0x2c72,0x2c72,1), (0x2c73,0x2c74,2),
    (0x2c75,0x2c75,1), (0x2c76,0x2c7b,2), (0x2c7c,0x2c7d,4), (0x2c7e,0x2c80,1), (0x2c81,0x2c81,2), (0x2c82,0x2c82,1), (0x2c83,0x2c83,2),
    (0x2c84,0x2c84,1), (0x2c85,0x2c85,2), (0x2c86,0x2c86,1), (0x2c87,0x2c87,2), (0x2c88,0x2c88,1), (0x2c89,0x2c89,2), (0x2c8a,0x2c8a,1),
    (0x2c8b,0x2c8b,2), (0x2c8c,0x2c8c,1), (0x2c8d,0x2c8d,2), (0x2c8e,0x2c8e,1), (0x2c8f,0x2c8f,2), (0x2c90,0x2c90,1), (0x2c91,0x2c91,2),
    (0x2c92,0x2c92,1), (0x2c93,0x2c93,2), (0x2c94,0x2c94,1), (0x2c95,0x2c95,2), (0x2c96,0x2c96,1), (0x2c97,0x2c97,2), (0x2c98,0x2c98,1),
    (0x2c99,0x2c99,2), (0x2c9a,0x2c9a,1), (0x2c9b,0x2c9b,2), (0x2c9c,0x2c9c,1), (0x2c9d,0x2c9d,2), (0x2c9e,0x2c9e,1), (0x2c9f,0x2c9f,2),
    (0x2ca0,0x2ca0,1), (0x2ca1,0x2ca1,2), (0x2ca2,0x2ca2,1), (0x2ca3,0x2ca3,2), (0x2ca4,0x2ca4,1), (0x2ca5,0x2ca5,2), (0x2ca6,0x2ca6,1),
    (0x2ca7,0x2ca7,2), (0x2ca8,0x2ca8,1), (0x2ca9,0x2ca9,2), (0x2caa,0x2caa,1), (0x2cab,0x2cab,2), (0x2cac,0x2cac,1), (0x2cad,0x2cad,2),
    (0x2cae,0x2cae,1), (0x2caf,0x2caf,2), (0x2cb0,0x2cb0,1), (0x2cb1,0x2cb1,2), (0x2cb2,0x2cb2,1), (0x2cb3,0x2cb3,2), (0x2cb4,0x2cb4,1),
    (0x2cb5,0x2cb5,2), (0x2cb6,0x2cb6,1), (0x2cb7,0x2cb7,2), (0x2cb8,0x2cb8,1), (0x2cb9,0x2cb9,2), (0x2cba,0x2cba,1), (0x2cbb,0x2cbb,2),
    (0x2cbc,0x2cbc,1), (0x2cbd,0x2cbd,2), (0x2cbe,0x2cbe,1), (0x2cbf,0x2cbf,2), (0x2cc0,0x2cc0,1), (0x2cc1,0x2cc1,2), (0x2cc2,0x2cc2,1),
    (0x2cc3,0x2cc3,2), (0x2cc4,0x2cc4,1), (0x2cc5,0x2cc5,2), (0x2cc6,0x2cc6,1), (0x2cc7,0x2cc7,2), (0x2cc8,0x2cc8,1), (0x2cc9,0x2cc9,2),
    (0x2cca,0x2cca,1), (0x2ccb,0x2ccb,2), (0x2ccc,0x2ccc,1), (0x2ccd,0x2ccd,2), (0x2cce,0x2cce,1), (0x2ccf,0x2ccf,2), (0x2cd0,0x2cd0,1),
    (0x2cd1,0x2cd1,2), (0x2cd2,0x2cd2,1), (0x2cd3,0x2cd3,2), (0x2cd4,0x2cd4,1), (0x2cd5,0x2cd5,2), (0x2cd6,0x2cd6,1), (0x2cd7,0x2cd7,2),
    (0x2cd8,0x2cd8,1), (0x2cd9,0x2cd9,2), (0x2cda,0x2cda,1), (0x2cdb,0x2cdb,2), (0x2cdc,0x2cdc,1), (0x2cdd,0x2cdd,2), (0x2cde,0x2cde,1),
    (0x2cdf,0x2cdf,2), (0x2ce0,0x2ce0,1), (0x2ce1,0x2ce1,2), (0x2ce2,0x2ce2,1), (0x2ce3,0x2ce4,2), (0x2ce5,0x2cea,22), (0x2ceb,0x2ceb,1),
    (0x2cec,0x2cec,2), (0x2ced,0x2ced,1), (0x2cee,0x2cee,2), (0x2cef,0x2cf1,6), (0x2cf2,0x2cf2,1), (0x2cf3,0x2cf3,2), (0x2cf9,0x2cfc,18),
    (0x2cfd,0x2cfd,11), (0x2cfe,0x2cff,18), (0x2d00,0x2d25,2), (0x2d27,0x2d27,2), (0x2d2d,0x2d2d,2), (0x2d30,0x2d67,5), (0x2d6f,0x2d6f,4),
    (0x2d70,0x2d70,18), (0x2d7f,0x2d7f,6), (0x2d80,0x2d96,5), (0x2da0,0x2da6,5), (0x2da8,0x2dae,5), (0x2db0,0x2db6,5), (0x2db8,0x2dbe,5),
    (0x2dc0,0x2dc6,5), (0x2dc8,0x2dce,5), (0x2dd0,0x2dd6,5), (0x2dd8,0x2dde,5), (0x2de0,0x2dff,6), (0x2e00,0x2e01,18), (0x2e02,0x2e02,16),
    (0x2e03,0x2e03,17), (0x2e04,0x2e04,16), (0x2e05,0x2e05,17), (0x2e06,0x2e08,18), (0x2e09,0x2e09,16), (0x2e0a,0x2e0a,17), (0x2e0b,0x2e0b,18),
    (0x2e0c,0x2e0c,16), (0x2e0d,0x2e0d,17), (0x2e0e,0x2e16,18), (0x2e17,0x2e17,13), (0x2e18,0x2e19,18), (0x2e1a,0x2e1a,13), (0x2e1b,0x2e1b,18),
    (0x2e1c,0x2e1c,16), (0x2e1d,0x2e1d,17), (0x2e1e,0x2e1f,18), (0x2e20,0x2e20,16), (0x2e21,0x2e21,17), (0x2e22,0x2e22,14), (0x2e23,0x2e23,15),
    (0x2e24,0x2e24,14), (0x2e25,0x2e25,15), (0x2e26,0x2e26,14), (0x2e27,0x2e27,15), (0x2e28,0x2e28,14), (0x2e29,0x2e29,15), (0x2e2a,0x2e2e,18),
    (0x2e2f,0x2e2f,4), (0x2e30,0x2e39,18), (0x2e3a,0x2e3b,13), (0x2e3c,0x2e3f,18), (0x2e40,0x2e40,13), (0x2e41,0x2e41,18), (0x2e42,0x2e42,14),
    (0x2e43,0x2e4f,18), (0x2e50,0x2e51,22), (0x2e52,0x2e54,18), (0x2e55,0x2e55,14), (0x2e56,0x2e56,15), (0x2e57,0x2e57,14), (0x2e58,0x2e58,15),
    (0x2e59,0x2e59,14), (0x2e5a,0x2e5a,15), (0x2e5b,0x2e5b,14), (0x2e5c,0x2e5c,15), (0x2e5d,0x2e5d,13), (0x2e60,0x2e61,18), (0x2e62,0x2e62,14),
    (0x2e63,0x2e63,15), (0x2e80,0x2e99,22), (0x2e9b,0x2ef3,22), (0x2f00,0x2fd5,22), (0x2ff0,0x2fff,22), (0x3000,0x3000,23), (0x3001,0x3003,18),
    (0x3004,0x3004,22), (0x3005,0x3005,4), (0x3006,0x3006,5), (0x3007,0x3007,10), (0x3008,0x3008,14), (0x3009,0x3009,15), (0x300a,0x300a,14),
    (0x300b,0x300b,15), (0x300c,0x300c,14), (0x300d,0x300d,15), (0x300e,0x300e,14), (0x300f,0x300f,15), (0x3010,0x3010,14), (0x3011,0x3011,15),
    (0x3012,0x3013,22), (0x3014,0x3014,14), (0x3015,0x3015,15), (0x3016,0x3016,14), (0x3017,0x3017,15), (0x3018,0x3018,14), (0x3019,0x3019,15),
    (0x301a,0x301a,14), (0x301b,0x301b,15), (0x301c,0x301c,13), (0x301d,0x301d,14), (0x301e,0x301f,15), (0x3020,0x3020,22), (0x3021,0x3029,10),
    (0x302a,0x302d,6), (0x302e,0x302f,7), (0x3030,0x3030,13), (0x3031,0x3035,4), (0x3036,0x3037,22), (0x3038,0x303a,10), (0x303b,0x303b,4),
    (0x303c,0x303c,5), (0x303d,0x303d,18), (0x303e,0x303f,22), (0x3041,0x3096,5), (0x3099,0x309a,6), (0x309b,0x309c,21), (0x309d,0x309e,4),
    (0x309f,0x309f,5), (0x30a0,0x30a0,13), (0x30a1,0x30fa,5), (0x30fb,0x30fb,18), (0x30fc,0x30fe,4), (0x30ff,0x30ff,5), (0x3105,0x312f,5),
    (0x3131,0x318e,5), (0x3190,0x3191,22), (0x3192,0x3195,11), (0x3196,0x319f,22), (0x31a0,0x31bf,5), (0x31c0,0x31e5,22), (0x31ef,0x31ef,22),
    (0x31f0,0x31ff,5), (0x3200,0x321e,22), (0x3220,0x3229,11), (0x322a,0x3247,22), (0x3248,0x324f,11), (0x3250,0x3250,22), (0x3251,0x325f,11),
    (0x3260,0x327f,22), (0x3280,0x3289,11), (0x328a,0x32b0,22), (0x32b1,0x32bf,11), (0x32c0,0x33ff,22), (0x3400,0x4dbf,5), (0x4dc0,0x4dff,22),
    (0x4e00,0xa014,5), (0xa015,0xa015,4), (0xa016,0xa48c,5), (0xa490,0xa4c6,22), (0xa4d0,0xa4f7,5), (0xa4f8,0xa4fd,4), (0xa4fe,0xa4ff,18),
    (0xa500,0xa60b,5), (0xa60c,0xa60c,4), (0xa60d,0xa60f,18), (0xa610,0xa61f,5), (0xa620,0xa629,9), (0xa62a,0xa62b,5), (0xa640,0xa640,1),
    (0xa641,0xa641,2), (0xa642,0xa642,1), (0xa643,0xa643,2), (0xa644,0xa644,1), (0xa645,0xa645,2), (0xa646,0xa646,1), (0xa647,0xa647,2),
    (0xa648,0xa648,1), (0xa649,0xa649,2), (0xa64a,0xa64a,1), (0xa64b,0xa64b,2), (0xa64c,0xa64c,1), (0xa64d,0xa64d,2), (0xa64e,0xa64e,1),
    (0xa64f,0xa64f,2), (0xa650,0xa650,1), (0xa651,0xa651,2), (0xa652,0xa652,1), (0xa653,0xa653,2), (0xa654,0xa654,1), (0xa655,0xa655,2),
    (0xa656,0xa656,1), (0xa657,0xa657,2), (0xa658,0xa658,1), (0xa659,0xa659,2), (0xa65a,0xa65a,1), (0xa65b,0xa65b,2), (0xa65c,0xa65c,1),
    (0xa65d,0xa65d,2), (0xa65e,0xa65e,1), (0xa65f,0xa65f,2), (0xa660,0xa660,1), (0xa661,0xa661,2), (0xa662,0xa662,1), (0xa663,0xa663,2),
    (0xa664,0xa664,1), (0xa665,0xa665,2), (0xa666,0xa666,1), (0xa667,0xa667,2), (0xa668,0xa668,1), (0xa669,0xa669,2), (0xa66a,0xa66a,1),
    (0xa66b,0xa66b,2), (0xa66c,0xa66c,1), (0xa66d,0xa66d,2), (0xa66e,0xa66e,5), (0xa66f,0xa66f,6), (0xa670,0xa672,8), (0xa673,0xa673,18),
    (0xa674,0xa67d,6), (0xa67e,0xa67e,18), (0xa67f,0xa67f,4), (0xa680,0xa680,1), (0xa681,0xa681,2), (0xa682,0xa682,1), (0xa683,0xa683,2),
    (0xa684,0xa684,1), (0xa685,0xa685,2), (0xa686,0xa686,1), (0xa687,0xa687,2), (0xa688,0xa688,1), (0xa689,0xa689,2), (0xa68a,0xa68a,1),
    (0xa68b,0xa68b,2), (0xa68c,0xa68c,1), (0xa68d,0xa68d,2), (0xa68e,0xa68e,1), (0xa68f,0xa68f,2), (0xa690,0xa690,1), (0xa691,0xa691,2),
    (0xa692,0xa692,1), (0xa693,0xa693,2), (0xa694,0xa694,1), (0xa695,0xa695,2), (0xa696,0xa696,1), (0xa697,0xa697,2), (0xa698,0xa698,1),
    (0xa699,0xa699,2), (0xa69a,0xa69a,1), (0xa69b,0xa69b,2), (0xa69c,0xa69d,4), (0xa69e,0xa69f,6), (0xa6a0,0xa6e5,5), (0xa6e6,0xa6ef,10),
    (0xa6f0,0xa6f1,6), (0xa6f2,0xa6f7,18), (0xa700,0xa716,21), (0xa717,0xa71f,4), (0xa720,0xa721,21), (0xa722,0xa722,1), (0xa723,0xa723,2),
    (0xa724,0xa724,1), (0xa725,0xa725,2), (0xa726,0xa726,1), (0xa727,0xa727,2), (0xa728,0xa728,1), (0xa729,0xa729,2), (0xa72a,0xa72a,1),
    (0xa72b,0xa72b,2), (0xa72c,0xa72c,1), (0xa72d,0xa72d,2), (0xa72e,0xa72e,1), (0xa72f,0xa731,2), (0xa732,0xa732,1), (0xa733,0xa733,2),
    (0xa734,0xa734,1), (0xa735,0xa735,2), (0xa736,0xa736,1), (0xa737,0xa737,2), (0xa738,0xa738,1), (0xa739,0xa739,2), (0xa73a,0xa73a,1),
    (0xa73b,0xa73b,2), (0xa73c,0xa73c,1), (0xa73d,0xa73d,2), (0xa73e,0xa73e,1), (0xa73f,0xa73f,2), (0xa740,0xa740,1), (0xa741,0xa741,2),
    (0xa742,0xa742,1), (0xa743,0xa743,2), (0xa744,0xa744,1), (0xa745,0xa745,2), (0xa746,0xa746,1), (0xa747,0xa747,2), (0xa748,0xa748,1),
    (0xa749,0xa749,2), (0xa74a,0xa74a,1), (0xa74b,0xa74b,2), (0xa74c,0xa74c,1), (0xa74d,0xa74d,2), (0xa74e,0xa74e,1), (0xa74f,0xa74f,2),
    (0xa750,0xa750,1), (0xa751,0xa751,2), (0xa752,0xa752,1), (0xa753,0xa753,2), (0xa754,0xa754,1), (0xa755,0xa755,2), (0xa756,0xa756,1),
    (0xa757,0xa757,2), (0xa758,0xa758,1), (0xa759,0xa759,2), (0xa75a,0xa75a,1), (0xa75b,0xa75b,2), (0xa75c,0xa75c,1), (0xa75d,0xa75d,2),
    (0xa75e,0xa75e,1), (0xa75f,0xa75f,2), (0xa760,0xa760,1), (0xa761,0xa761,2), (0xa762,0xa762,1), (0xa763,0xa763,2), (0xa764,0xa764,1),
    (0xa765,0xa765,2), (0xa766,0xa766,1), (0xa767,0xa767,2), (0xa768,0xa768,1), (0xa769,0xa769,2), (0xa76a,0xa76a,1), (0xa76b,0xa76b,2),
    (0xa76c,0xa76c,1), (0xa76d,0xa76d,2), (0xa76e,0xa76e,1), (0xa76f,0xa76f,2), (0xa770,0xa770,4), (0xa771,0xa778,2), (0xa779,0xa779,1),
    (0xa77a,0xa77a,2), (0xa77b,0xa77b,1), (0xa77c,0xa77c,2), (0xa77d,0xa77e,1), (0xa77f,0xa77f,2), (0xa780,0xa780,1), (0xa781,0xa781,2),
    (0xa782,0xa782,1), (0xa783,0xa783,2), (0xa784,0xa784,1), (0xa785,0xa785,2), (0xa786,0xa786,1), (0xa787,0xa787,2), (0xa788,0xa788,4),
    (0xa789,0xa78a,21), (0xa78b,0xa78b,1), (0xa78c,0xa78c,2), (0xa78d,0xa78d,1), (0xa78e,0xa78e,2), (0xa78f,0xa78f,5), (0xa790,0xa790,1),
    (0xa791,0xa791,2), (0xa792,0xa792,1), (0xa793,0xa795,2), (0xa796,0xa796,1), (0xa797,0xa797,2), (0xa798,0xa798,1), (0xa799,0xa799,2),
    (0xa79a,0xa79a,1), (0xa79b,0xa79b,2), (0xa79c,0xa79c,1), (0xa79d,0xa79d,2), (0xa79e,0xa79e,1), (0xa79f,0xa79f,2), (0xa7a0,0xa7a0,1),
    (0xa7a1,0xa7a1,2), (0xa7a2,0xa7a2,1), (0xa7a3,0xa7a3,2), (0xa7a4,0xa7a4,1), (0xa7a5,0xa7a5,2), (0xa7a6,0xa7a6,1), (0xa7a7,0xa7a7,2),
    (0xa7a8,0xa7a8,1), (0xa7a9,0xa7a9,2), (0xa7aa,0xa7ae,1), (0xa7af,0xa7af,2), (0xa7b0,0xa7b4,1), (0xa7b5,0xa7b5,2), (0xa7b6,0xa7b6,1),
    (0xa7b7,0xa7b7,2), (0xa7b8,0xa7b8,1), (0xa7b9,0xa7b9,2), (0xa7ba,0xa7ba,1), (0xa7bb,0xa7bb,2), (0xa7bc,0xa7bc,1), (0xa7bd,0xa7bd,2),
    (0xa7be,0xa7be,1), (0xa7bf,0xa7bf,2), (0xa7c0,0xa7c0,1), (0xa7c1,0xa7c1,2), (0xa7c2,0xa7c2,1), (0xa7c3,0xa7c3,2), (0xa7c4,0xa7c7,1),
    (0xa7c8,0xa7c8,2), (0xa7c9,0xa7c9,1), (0xa7ca,0xa7ca,2), (0xa7cb,0xa7cc,1), (0xa7cd,0xa7cd,2), (0xa7ce,0xa7ce,1), (0xa7cf,0xa7cf,2),
    (0xa7d0,0xa7d0,1), (0xa7d1,0xa7d1,2), (0xa7d2,0xa7d2,1), (0xa7d3,0xa7d3,2), (0xa7d4,0xa7d4,1), (0xa7d5,0xa7d5,2), (0xa7d6,0xa7d6,1),
    (0xa7d7,0xa7d7,2), (0xa7d8,0xa7d8,1), (0xa7d9,0xa7d9,2), (0xa7da,0xa7da,1), (0xa7db,0xa7db,2), (0xa7dc,0xa7dd,1), (0xa7e2,0xa7e2,1),
    (0xa7f1,0xa7f4,4), (0xa7f5,0xa7f5,1), (0xa7f6,0xa7f6,2), (0xa7f7,0xa7f7,5), (0xa7f8,0xa7f9,4), (0xa7fa,0xa7fa,2), (0xa7fb,0xa801,5),
    (0xa802,0xa802,6), (0xa803,0xa805,5), (0xa806,0xa806,6), (0xa807,0xa80a,5), (0xa80b,0xa80b,6), (0xa80c,0xa822,5), (0xa823,0xa824,7),
    (0xa825,0xa826,6), (0xa827,0xa827,7), (0xa828,0xa82b,22), (0xa82c,0xa82c,6), (0xa830,0xa835,11), (0xa836,0xa837,22), (0xa838,0xa838,20),
    (0xa839,0xa839,22), (0xa840,0xa873,5), (0xa874,0xa877,18), (0xa880,0xa881,7), (0xa882,0xa8b3,5), (0xa8b4,0xa8c3,7), (0xa8c4,0xa8c5,6),
    (0xa8ce,0xa8cf,18), (0xa8d0,0xa8d9,9), (0xa8e0,0xa8f1,6), (0xa8f2,0xa8f7,5), (0xa8f8,0xa8fa,18), (0xa8fb,0xa8fb,5), (0xa8fc,0xa8fc,18),
    (0xa8fd,0xa8fe,5), (0xa8ff,0xa8ff,6), (0xa900,0xa909,9), (0xa90a,0xa925,5), (0xa926,0xa92d,6), (0xa92e,0xa92f,18), (0xa930,0xa946,5),
    (0xa947,0xa951,6), (0xa952,0xa953,7), (0xa95f,0xa95f,18), (0xa960,0xa97c,5), (0xa980,0xa982,6), (0xa983,0xa983,7), (0xa984,0xa9b2,5),
    (0xa9b3,0xa9b3,6), (0xa9b4,0xa9b5,7), (0xa9b6,0xa9b9,6), (0xa9ba,0xa9bb,7), (0xa9bc,0xa9bd,6), (0xa9be,0xa9c0,7), (0xa9c1,0xa9cd,18),
    (0xa9cf,0xa9cf,4), (0xa9d0,0xa9d9,9), (0xa9de,0xa9df,18), (0xa9e0,0xa9e4,5), (0xa9e5,0xa9e5,6), (0xa9e6,0xa9e6,4), (0xa9e7,0xa9ef,5),
    (0xa9f0,0xa9f9,9), (0xa9fa,0xa9fe,5), (0xaa00,0xaa28,5), (0xaa29,0xaa2e,6), (0xaa2f,0xaa30,7), (0xaa31,0xaa32,6), (0xaa33,0xaa34,7),
    (0xaa35,0xaa36,6), (0xaa40,0xaa42,5), (0xaa43,0xaa43,6), (0xaa44,0xaa4b,5), (0xaa4c,0xaa4c,6), (0xaa4d,0xaa4d,7), (0xaa50,0xaa59,9),
    (0xaa5c,0xaa5f,18), (0xaa60,0xaa6f,5), (0xaa70,0xaa70,4), (0xaa71,0xaa76,5), (0xaa77,0xaa79,22), (0xaa7a,0xaa7a,5), (0xaa7b,0xaa7b,7),
    (0xaa7c,0xaa7c,6), (0xaa7d,0xaa7d,7), (0xaa7e,0xaaaf,5), (0xaab0,0xaab0,6), (0xaab1,0xaab1,5), (0xaab2,0xaab4,6), (0xaab5,0xaab6,5),
    (0xaab7,0xaab8,6), (0xaab9,0xaabd,5), (0xaabe,0xaabf,6), (0xaac0,0xaac0,5), (0xaac1,0xaac1,6), (0xaac2,0xaac2,5), (0xaadb,0xaadc,5),
    (0xaadd,0xaadd,4), (0xaade,0xaadf,18), (0xaae0,0xaaea,5), (0xaaeb,0xaaeb,7), (0xaaec,0xaaed,6), (0xaaee,0xaaef,7), (0xaaf0,0xaaf1,18),
    (0xaaf2,0xaaf2,5), (0xaaf3,0xaaf4,4), (0xaaf5,0xaaf5,7), (0xaaf6,0xaaf6,6), (0xab01,0xab06,5), (0xab09,0xab0e,5), (0xab11,0xab16,5),
    (0xab20,0xab26,5), (0xab28,0xab2e,5), (0xab30,0xab5a,2), (0xab5b,0xab5b,21), (0xab5c,0xab5f,4), (0xab60,0xab68,2), (0xab69,0xab69,4),
    (0xab6a,0xab6b,21), (0xab6c,0xab6d,1), (0xab70,0xabbf,2), (0xabc0,0xabe2,5), (0xabe3,0xabe4,7), (0xabe5,0xabe5,6), (0xabe6,0xabe7,7),
    (0xabe8,0xabe8,6), (0xabe9,0xabea,7), (0xabeb,0xabeb,18), (0xabec,0xabec,7), (0xabed,0xabed,6), (0xabf0,0xabf9,9), (0xac00,0xd7a3,5),
    (0xd7b0,0xd7c6,5), (0xd7cb,0xd7fb,5), (0xd800,0xdfff,28), (0xe000,0xf8ff,29), (0xf900,0xfa6d,5), (0xfa70,0xfad9,5), (0xfb00,0xfb06,2),
    (0xfb13,0xfb17,2), (0xfb1d,0xfb1d,5), (0xfb1e,0xfb1e,6), (0xfb1f,0xfb28,5), (0xfb29,0xfb29,19), (0xfb2a,0xfb36,5), (0xfb38,0xfb3c,5),
    (0xfb3e,0xfb3e,5), (0xfb40,0xfb41,5), (0xfb43,0xfb44,5), (0xfb46,0xfbb1,5), (0xfbb2,0xfbc2,21), (0xfbc3,0xfbd2,22), (0xfbd3,0xfd3d,5),
    (0xfd3e,0xfd3e,15), (0xfd3f,0xfd3f,14), (0xfd40,0xfd4f,22), (0xfd50,0xfd8f,5), (0xfd90,0xfd91,22), (0xfd92,0xfdc7,5), (0xfdc8,0xfdcf,22),
    (0xfdf0,0xfdfb,5), (0xfdfc,0xfdfc,20), (0xfdfd,0xfdff,22), (0xfe00,0xfe0f,6), (0xfe10,0xfe16,18), (0xfe17,0xfe17,14), (0xfe18,0xfe18,15),
    (0xfe19,0xfe19,18), (0xfe20,0xfe2f,6), (0xfe30,0xfe30,18), (0xfe31,0xfe32,13), (0xfe33,0xfe34,12), (0xfe35,0xfe35,14), (0xfe36,0xfe36,15),
    (0xfe37,0xfe37,14), (0xfe38,0xfe38,15), (0xfe39,0xfe39,14), (0xfe3a,0xfe3a,15), (0xfe3b,0xfe3b,14), (0xfe3c,0xfe3c,15), (0xfe3d,0xfe3d,14),
    (0xfe3e,0xfe3e,15), (0xfe3f,0xfe3f,14), (0xfe40,0xfe40,15), (0xfe41,0xfe41,14), (0xfe42,0xfe42,15), (0xfe43,0xfe43,14), (0xfe44,0xfe44,15),
    (0xfe45,0xfe46,18), (0xfe47,0xfe47,14), (0xfe48,0xfe48,15), (0xfe49,0xfe4c,18), (0xfe4d,0xfe4f,12), (0xfe50,0xfe52,18), (0xfe54,0xfe57,18),
    (0xfe58,0xfe58,13), (0xfe59,0xfe59,14), (0xfe5a,0xfe5a,15), (0xfe5b,0xfe5b,14), (0xfe5c,0xfe5c,15), (0xfe5d,0xfe5d,14), (0xfe5e,0xfe5e,15),
    (0xfe5f,0xfe61,18), (0xfe62,0xfe62,19), (0xfe63,0xfe63,13), (0xfe64,0xfe66,19), (0xfe68,0xfe68,18), (0xfe69,0xfe69,20), (0xfe6a,0xfe6b,18),
    (0xfe70,0xfe74,5), (0xfe76,0xfefc,5), (0xfeff,0xfeff,27), (0xff01,0xff03,18), (0xff04,0xff04,20), (0xff05,0xff07,18), (0xff08,0xff08,14),
    (0xff09,0xff09,15), (0xff0a,0xff0a,18), (0xff0b,0xff0b,19), (0xff0c,0xff0c,18), (0xff0d,0xff0d,13), (0xff0e,0xff0f,18), (0xff10,0xff19,9),
    (0xff1a,0xff1b,18), (0xff1c,0xff1e,19), (0xff1f,0xff20,18), (0xff21,0xff3a,1), (0xff3b,0xff3b,14), (0xff3c,0xff3c,18), (0xff3d,0xff3d,15),
    (0xff3e,0xff3e,21), (0xff3f,0xff3f,12), (0xff40,0xff40,21), (0xff41,0xff5a,2), (0xff5b,0xff5b,14), (0xff5c,0xff5c,19), (0xff5d,0xff5d,15),
    (0xff5e,0xff5e,19), (0xff5f,0xff5f,14), (0xff60,0xff60,15), (0xff61,0xff61,18), (0xff62,0xff62,14), (0xff63,0xff63,15), (0xff64,0xff65,18),
    (0xff66,0xff6f,5), (0xff70,0xff70,4), (0xff71,0xff9d,5), (0xff9e,0xff9f,4), (0xffa0,0xffbe,5), (0xffc2,0xffc7,5), (0xffca,0xffcf,5),
    (0xffd2,0xffd7,5), (0xffda,0xffdc,5), (0xffe0,0xffe1,20), (0xffe2,0xffe2,19), (0xffe3,0xffe3,21), (0xffe4,0xffe4,22), (0xffe5,0xffe6,20),
    (0xffe8,0xffe8,22), (0xffe9,0xffec,19), (0xffed,0xffee,22), (0xfff9,0xfffb,27), (0xfffc,0xfffd,22), (0x10000,0x1000b,5), (0x1000d,0x10026,5),
    (0x10028,0x1003a,5), (0x1003c,0x1003d,5), (0x1003f,0x1004d,5), (0x10050,0x1005d,5), (0x10080,0x100fa,5), (0x10100,0x10102,18),
    (0x10107,0x10133,11), (0x10137,0x1013f,22), (0x10140,0x10174,10), (0x10175,0x10178,11), (0x10179,0x10189,22), (0x1018a,0x1018b,11),
    (0x1018c,0x1018e,22), (0x10190,0x1019c,22), (0x101a0,0x101a0,22), (0x101d0,0x101fc,22), (0x101fd,0x101fd,6), (0x10280,0x1029c,5),
    (0x102a0,0x102d0,5), (0x102e0,0x102e0,6), (0x102e1,0x102fb,11), (0x10300,0x1031f,5), (0x10320,0x10323,11), (0x1032d,0x10340,5),
    (0x10341,0x10341,10), (0x10342,0x10349,5), (0x1034a,0x1034a,10), (0x10350,0x10375,5), (0x10376,0x1037a,6), (0x10380,0x1039d,5),
    (0x1039f,0x1039f,18), (0x103a0,0x103c3,5), (0x103c8,0x103cf,5), (0x103d0,0x103d0,18), (0x103d1,0x103d5,10), (0x10400,0x10427,1),
    (0x10428,0x1044f,2), (0x10450,0x1049d,5), (0x104a0,0x104a9,9), (0x104b0,0x104d3,1), (0x104d8,0x104fb,2), (0x10500,0x10527,5),
    (0x10530,0x10563,5), (0x1056f,0x1056f,18), (0x10570,0x1057a,1), (0x1057c,0x1058a,1), (0x1058c,0x10592,1), (0x10594,0x10595,1),
    (0x10597,0x105a1,2), (0x105a3,0x105b1,2), (0x105b3,0x105b9,2), (0x105bb,0x105bc,2), (0x105c0,0x105f3,5), (0x10600,0x10736,5),
    (0x10740,0x10755,5), (0x10760,0x10767,5), (0x10780,0x10785,4), (0x10787,0x107b0,4), (0x107b2,0x107bf,4), (0x10800,0x10805,5),
    (0x10808,0x10808,5), (0x1080a,0x10835,5), (0x10837,0x10838,5), (0x1083c,0x1083c,5), (0x1083f,0x10855,5), (0x10857,0x10857,18),
    (0x10858,0x1085f,11), (0x10860,0x10876,5), (0x10877,0x10878,22), (0x10879,0x1087f,11), (0x10880,0x1089e,5), (0x108a7,0x108af,11),
    (0x108e0,0x108f2,5), (0x108f4,0x108f5,5), (0x108fb,0x108ff,11), (0x10900,0x10915,5), (0x10916,0x1091b,11), (0x1091f,0x1091f,18),
    (0x10920,0x10939,5), (0x1093f,0x1093f,18), (0x10940,0x10959,5), (0x10980,0x109b7,5), (0x109bc,0x109bd,11), (0x109be,0x109bf,5),
    (0x109c0,0x109cf,11), (0x109d2,0x109ff,11), (0x10a00,0x10a00,5), (0x10a01,0x10a03,6), (0x10a05,0x10a06,6), (0x10a0c,0x10a0f,6),
    (0x10a10,0x10a13,5), (0x10a15,0x10a17,5), (0x10a19,0x10a35,5), (0x10a38,0x10a3a,6), (0x10a3f,0x10a3f,6), (0x10a40,0x10a48,11),
    (0x10a50,0x10a58,18), (0x10a60,0x10a7c,5), (0x10a7d,0x10a7e,11), (0x10a7f,0x10a7f,18), (0x10a80,0x10a9c,5), (0x10a9d,0x10a9f,11),
    (0x10ac0,0x10ac7,5), (0x10ac8,0x10ac8,22), (0x10ac9,0x10ae4,5), (0x10ae5,0x10ae6,6), (0x10aeb,0x10aef,11), (0x10af0,0x10af6,18),
    (0x10b00,0x10b35,5), (0x10b39,0x10b3f,18), (0x10b40,0x10b55,5), (0x10b58,0x10b5f,11), (0x10b60,0x10b72,5), (0x10b78,0x10b7f,11),
    (0x10b80,0x10b91,5), (0x10b99,0x10b9c,18), (0x10ba9,0x10baf,11), (0x10c00,0x10c48,5), (0x10c80,0x10cb2,1), (0x10cc0,0x10cf2,2),
    (0x10cfa,0x10cff,11), (0x10d00,0x10d23,5), (0x10d24,0x10d27,6), (0x10d30,0x10d39,9), (0x10d40,0x10d49,9), (0x10d4a,0x10d4d,5),
    (0x10d4e,0x10d4e,4), (0x10d4f,0x10d4f,5), (0x10d50,0x10d65,1), (0x10d69,0x10d6d,6), (0x10d6e,0x10d6e,13), (0x10d6f,0x10d6f,4),
    (0x10d70,0x10d85,2), (0x10d8e,0x10d8f,19), (0x10e60,0x10e7e,11), (0x10e80,0x10ea9,5), (0x10eab,0x10eac,6), (0x10ead,0x10ead,13),
    (0x10eb0,0x10eb1,5), (0x10ec2,0x10ec4,5), (0x10ec5,0x10ec5,4), (0x10ec6,0x10ec7,5), (0x10ec9,0x10eca,21), (0x10ecb,0x10ecf,6),
    (0x10ed0,0x10ed0,18), (0x10ed1,0x10ed8,22), (0x10ed9,0x10eee,5), (0x10ef0,0x10eff,6), (0x10f00,0x10f1c,5), (0x10f1d,0x10f26,11),
    (0x10f27,0x10f27,5), (0x10f30,0x10f45,5), (0x10f46,0x10f50,6), (0x10f51,0x10f54,11), (0x10f55,0x10f59,18), (0x10f70,0x10f81,5),
    (0x10f82,0x10f85,6), (0x10f86,0x10f89,18), (0x10fb0,0x10fc4,5), (0x10fc5,0x10fcb,11), (0x10fe0,0x10ff6,5), (0x11000,0x11000,7),
    (0x11001,0x11001,6), (0x11002,0x11002,7), (0x11003,0x11037,5), (0x11038,0x11046,6), (0x11047,0x1104d,18), (0x11052,0x11065,11),
    (0x11066,0x1106f,9), (0x11070,0x11070,6), (0x11071,0x11072,5), (0x11073,0x11074,6), (0x11075,0x11075,5), (0x1107f,0x11081,6),
    (0x11082,0x11082,7), (0x11083,0x110af,5), (0x110b0,0x110b2,7), (0x110b3,0x110b6,6), (0x110b7,0x110b8,7), (0x110b9,0x110ba,6),
    (0x110bb,0x110bc,18), (0x110bd,0x110bd,27), (0x110be,0x110c1,18), (0x110c2,0x110c2,6), (0x110cd,0x110cd,27), (0x110d0,0x110e8,5),
    (0x110f0,0x110f9,9), (0x11100,0x11102,6), (0x11103,0x11126,5), (0x11127,0x1112b,6), (0x1112c,0x1112c,7), (0x1112d,0x11134,6),
    (0x11136,0x1113f,9), (0x11140,0x11143,18), (0x11144,0x11144,5), (0x11145,0x11146,7), (0x11147,0x11147,5), (0x11150,0x11172,5),
    (0x11173,0x11173,6), (0x11174,0x11175,18), (0x11176,0x11176,5), (0x11180,0x11181,6), (0x11182,0x11182,7), (0x11183,0x111b2,5),
    (0x111b3,0x111b5,7), (0x111b6,0x111be,6), (0x111bf,0x111c0,7), (0x111c1,0x111c4,5), (0x111c5,0x111c8,18), (0x111c9,0x111cc,6),
    (0x111cd,0x111cd,18), (0x111ce,0x111ce,7), (0x111cf,0x111cf,6), (0x111d0,0x111d9,9), (0x111da,0x111da,5), (0x111db,0x111db,18),
    (0x111dc,0x111dc,5), (0x111dd,0x111df,18), (0x111e1,0x111f4,11), (0x11200,0x11211,5), (0x11213,0x1122b,5), (0x1122c,0x1122e,7),
    (0x1122f,0x11231,6), (0x11232,0x11233,7), (0x11234,0x11234,6), (0x11235,0x11235,7), (0x11236,0x11237,6), (0x11238,0x1123d,18),
    (0x1123e,0x1123e,6), (0x1123f,0x11240,5), (0x11241,0x11241,6), (0x11280,0x11286,5), (0x11288,0x11288,5), (0x1128a,0x1128d,5),
    (0x1128f,0x1129d,5), (0x1129f,0x112a8,5), (0x112a9,0x112a9,18), (0x112b0,0x112de,5), (0x112df,0x112df,6), (0x112e0,0x112e2,7),
    (0x112e3,0x112ea,6), (0x112f0,0x112f9,9), (0x11300,0x11301,6), (0x11302,0x11303,7), (0x11305,0x1130c,5), (0x1130f,0x11310,5),
    (0x11313,0x11328,5), (0x1132a,0x11330,5), (0x11332,0x11333,5), (0x11335,0x11339,5), (0x1133b,0x1133c,6), (0x1133d,0x1133d,5),
    (0x1133e,0x1133f,7), (0x11340,0x11340,6), (0x11341,0x11344,7), (0x11347,0x11348,7), (0x1134b,0x1134d,7), (0x11350,0x11350,5),
    (0x11357,0x11357,7), (0x1135d,0x11361,5), (0x11362,0x11363,7), (0x11366,0x1136c,6), (0x11370,0x11374,6), (0x11380,0x11389,5),
    (0x1138b,0x1138b,5), (0x1138e,0x1138e,5), (0x11390,0x113b5,5), (0x113b7,0x113b7,5), (0x113b8,0x113ba,7), (0x113bb,0x113c0,6),
    (0x113c2,0x113c2,7), (0x113c5,0x113c5,7), (0x113c7,0x113ca,7), (0x113cc,0x113cd,7), (0x113ce,0x113ce,6), (0x113cf,0x113cf,7),
    (0x113d0,0x113d0,6), (0x113d1,0x113d1,5), (0x113d2,0x113d2,6), (0x113d3,0x113d3,5), (0x113d4,0x113d5,18), (0x113d7,0x113d8,18),
    (0x113e1,0x113e2,6), (0x11400,0x11434,5), (0x11435,0x11437,7), (0x11438,0x1143f,6), (0x11440,0x11441,7), (0x11442,0x11444,6),
    (0x11445,0x11445,7), (0x11446,0x11446,6), (0x11447,0x1144a,5), (0x1144b,0x1144f,18), (0x11450,0x11459,9), (0x1145a,0x1145b,18),
    (0x1145d,0x1145d,18), (0x1145e,0x1145e,6), (0x1145f,0x11461,5), (0x11480,0x114af,5), (0x114b0,0x114b2,7), (0x114b3,0x114b8,6),
    (0x114b9,0x114b9,7), (0x114ba,0x114ba,6), (0x114bb,0x114be,7), (0x114bf,0x114c0,6), (0x114c1,0x114c1,7), (0x114c2,0x114c3,6),
    (0x114c4,0x114c5,5), (0x114c6,0x114c6,18), (0x114c7,0x114c7,5), (0x114d0,0x114d9,9), (0x11580,0x115ae,5), (0x115af,0x115b1,7),
    (0x115b2,0x115b5,6), (0x115b8,0x115bb,7), (0x115bc,0x115bd,6), (0x115be,0x115be,7), (0x115bf,0x115c0,6), (0x115c1,0x115d7,18),
    (0x115d8,0x115db,5), (0x115dc,0x115dd,6), (0x11600,0x1162f,5), (0x11630,0x11632,7), (0x11633,0x1163a,6), (0x1163b,0x1163c,7),
    (0x1163d,0x1163d,6), (0x1163e,0x1163e,7), (0x1163f,0x11640,6), (0x11641,0x11643,18), (0x11644,0x11644,5), (0x11650,0x11659,9),
    (0x11660,0x1166c,18), (0x11680,0x116aa,5), (0x116ab,0x116ab,6), (0x116ac,0x116ac,7), (0x116ad,0x116ad,6), (0x116ae,0x116af,7),
    (0x116b0,0x116b5,6), (0x116b6,0x116b6,7), (0x116b7,0x116b7,6), (0x116b8,0x116b8,5), (0x116b9,0x116b9,18), (0x116c0,0x116c9,9),
    (0x116d0,0x116e3,9), (0x11700,0x1171a,5), (0x1171d,0x1171d,6), (0x1171e,0x1171e,7), (0x1171f,0x1171f,6), (0x11720,0x11721,7),
    (0x11722,0x11725,6), (0x11726,0x11726,7), (0x11727,0x1172b,6), (0x11730,0x11739,9), (0x1173a,0x1173b,11), (0x1173c,0x1173e,18),
    (0x1173f,0x1173f,22), (0x11740,0x11746,5), (0x11800,0x1182b,5), (0x1182c,0x1182e,7), (0x1182f,0x11837,6), (0x11838,0x11838,7),
    (0x11839,0x1183a,6), (0x1183b,0x1183b,18), (0x118a0,0x118bf,1), (0x118c0,0x118df,2), (0x118e0,0x118e9,9), (0x118ea,0x118f2,11),
    (0x118ff,0x11906,5), (0x11909,0x11909,5), (0x1190c,0x11913,5), (0x11915,0x11916,5), (0x11918,0x1192f,5), (0x11930,0x11935,7),
    (0x11937,0x11938,7), (0x1193b,0x1193c,6), (0x1193d,0x1193d,7), (0x1193e,0x1193e,6), (0x1193f,0x1193f,5), (0x11940,0x11940,7),
    (0x11941,0x11941,5), (0x11942,0x11942,7), (0x11943,0x11943,6), (0x11944,0x11946,18), (0x11950,0x11959,9), (0x119a0,0x119a7,5),
    (0x119aa,0x119d0,5), (0x119d1,0x119d3,7), (0x119d4,0x119d7,6), (0x119da,0x119db,6), (0x119dc,0x119df,7), (0x119e0,0x119e0,6),
    (0x119e1,0x119e1,5), (0x119e2,0x119e2,18), (0x119e3,0x119e3,5), (0x119e4,0x119e4,7), (0x11a00,0x11a00,5), (0x11a01,0x11a0a,6),
    (0x11a0b,0x11a32,5), (0x11a33,0x11a38,6), (0x11a39,0x11a39,7), (0x11a3a,0x11a3a,5), (0x11a3b,0x11a3e,6), (0x11a3f,0x11a46,18),
    (0x11a47,0x11a47,6), (0x11a50,0x11a50,5), (0x11a51,0x11a56,6), (0x11a57,0x11a58,7), (0x11a59,0x11a5b,6), (0x11a5c,0x11a89,5),
    (0x11a8a,0x11a96,6), (0x11a97,0x11a97,7), (0x11a98,0x11a99,6), (0x11a9a,0x11a9c,18), (0x11a9d,0x11a9d,5), (0x11a9e,0x11aa2,18),
    (0x11ab0,0x11af8,5), (0x11b00,0x11b09,18), (0x11b0a,0x11b0a,5), (0x11b60,0x11b60,6), (0x11b61,0x11b61,7), (0x11b62,0x11b64,6),
    (0x11b65,0x11b65,7), (0x11b66,0x11b66,6), (0x11b67,0x11b67,7), (0x11bc0,0x11be0,5), (0x11be1,0x11be1,18), (0x11bf0,0x11bf9,9),
    (0x11c00,0x11c08,5), (0x11c0a,0x11c2e,5), (0x11c2f,0x11c2f,7), (0x11c30,0x11c36,6), (0x11c38,0x11c3d,6), (0x11c3e,0x11c3e,7),
    (0x11c3f,0x11c3f,6), (0x11c40,0x11c40,5), (0x11c41,0x11c45,18), (0x11c50,0x11c59,9), (0x11c5a,0x11c6c,11), (0x11c70,0x11c71,18),
    (0x11c72,0x11c8f,5), (0x11c92,0x11ca7,6), (0x11ca9,0x11ca9,7), (0x11caa,0x11cb0,6), (0x11cb1,0x11cb1,7), (0x11cb2,0x11cb3,6),
    (0x11cb4,0x11cb4,7), (0x11cb5,0x11cb6,6), (0x11d00,0x11d06,5), (0x11d08,0x11d09,5), (0x11d0b,0x11d30,5), (0x11d31,0x11d36,6),
    (0x11d3a,0x11d3a,6), (0x11d3c,0x11d3d,6), (0x11d3f,0x11d45,6), (0x11d46,0x11d46,5), (0x11d47,0x11d47,6), (0x11d50,0x11d59,9),
    (0x11d60,0x11d65,5), (0x11d67,0x11d68,5), (0x11d6a,0x11d89,5), (0x11d8a,0x11d8e,7), (0x11d90,0x11d91,6), (0x11d93,0x11d94,7),
    (0x11d95,0x11d95,6), (0x11d96,0x11d96,7), (0x11d97,0x11d97,6), (0x11d98,0x11d98,5), (0x11da0,0x11da9,9), (0x11db0,0x11dd8,5),
    (0x11dd9,0x11dd9,4), (0x11dda,0x11ddb,5), (0x11de0,0x11de9,9), (0x11df0,0x11df0,6), (0x11df1,0x11df1,5), (0x11ee0,0x11ef2,5),
    (0x11ef3,0x11ef4,6), (0x11ef5,0x11ef6,7), (0x11ef7,0x11ef8,18), (0x11f00,0x11f01,6), (0x11f02,0x11f02,5), (0x11f03,0x11f03,7),
    (0x11f04,0x11f10,5), (0x11f12,0x11f33,5), (0x11f34,0x11f35,7), (0x11f36,0x11f3a,6), (0x11f3e,0x11f3f,7), (0x11f40,0x11f40,6),
    (0x11f41,0x11f41,7), (0x11f42,0x11f42,6), (0x11f43,0x11f4f,18), (0x11f50,0x11f59,9), (0x11f5a,0x11f5a,6), (0x11fb0,0x11fb0,5),
    (0x11fc0,0x11fd4,11), (0x11fd5,0x11fdc,22), (0x11fdd,0x11fe0,20), (0x11fe1,0x11ff1,22), (0x11fff,0x11fff,18), (0x12000,0x12399,5),
    (0x12400,0x1246f,10), (0x12470,0x12474,18), (0x12475,0x1247f,10), (0x12480,0x12543,5), (0x12550,0x12686,10), (0x12f90,0x12ff0,5),
    (0x12ff1,0x12ff2,18), (0x13000,0x1342f,5), (0x13430,0x1343f,27), (0x13440,0x13440,6), (0x13441,0x13446,5), (0x13447,0x13455,6),
    (0x13460,0x143fa,5), (0x14400,0x14646,5), (0x16100,0x1611d,5), (0x1611e,0x16129,6), (0x1612a,0x1612c,7), (0x1612d,0x1612f,6),
    (0x16130,0x16139,9), (0x16800,0x16a38,5), (0x16a40,0x16a5e,5), (0x16a60,0x16a69,9), (0x16a6e,0x16a6f,18), (0x16a70,0x16abe,5),
    (0x16ac0,0x16ac9,9), (0x16ad0,0x16aed,5), (0x16af0,0x16af4,6), (0x16af5,0x16af5,18), (0x16b00,0x16b2f,5), (0x16b30,0x16b36,6),
    (0x16b37,0x16b3b,18), (0x16b3c,0x16b3f,22), (0x16b40,0x16b43,4), (0x16b44,0x16b44,18), (0x16b45,0x16b45,22), (0x16b50,0x16b59,9),
    (0x16b5b,0x16b61,11), (0x16b63,0x16b77,5), (0x16b7d,0x16b8f,5), (0x16d40,0x16d42,4), (0x16d43,0x16d6a,5), (0x16d6b,0x16d6c,4),
    (0x16d6d,0x16d6f,18), (0x16d70,0x16d79,9), (0x16e40,0x16e5f,1), (0x16e60,0x16e7f,2), (0x16e80,0x16e96,11), (0x16e97,0x16e9a,18),
    (0x16ea0,0x16eb8,1), (0x16ebb,0x16ed3,2), (0x16f00,0x16f4a,5), (0x16f4f,0x16f4f,6), (0x16f50,0x16f50,5), (0x16f51,0x16f87,7),
    (0x16f8f,0x16f92,6), (0x16f93,0x16f9f,4), (0x16fe0,0x16fe1,4), (0x16fe2,0x16fe2,18), (0x16fe3,0x16fe3,4), (0x16fe4,0x16fe4,6),
    (0x16ff0,0x16ff1,7), (0x16ff2,0x16ff3,4), (0x16ff4,0x16ff6,10), (0x17000,0x18cda,5), (0x18cff,0x18d20,5), (0x18d80,0x18df2,5),
    (0x18e00,0x19191,5), (0x191a0,0x191d2,5), (0x1aff0,0x1aff3,4), (0x1aff5,0x1affb,4), (0x1affd,0x1affe,4), (0x1b000,0x1b128,5),
    (0x1b132,0x1b132,5), (0x1b150,0x1b152,5), (0x1b155,0x1b155,5), (0x1b164,0x1b168,5), (0x1b170,0x1b2fb,5), (0x1bc00,0x1bc6a,5),
    (0x1bc70,0x1bc7c,5), (0x1bc80,0x1bc88,5), (0x1bc90,0x1bc99,5), (0x1bc9c,0x1bc9c,22), (0x1bc9d,0x1bc9e,6), (0x1bc9f,0x1bc9f,18),
    (0x1bca0,0x1bca3,27), (0x1cc00,0x1ccef,22), (0x1ccf0,0x1ccf9,9), (0x1ccfa,0x1ccfc,22), (0x1cd00,0x1ceb3,22), (0x1ceba,0x1ced0,22),
    (0x1ced2,0x1ced4,22), (0x1cedd,0x1cedf,19), (0x1cee0,0x1ceef,22), (0x1cef0,0x1cefd,19), (0x1cf00,0x1cf2d,6), (0x1cf30,0x1cf46,6),
    (0x1cf50,0x1cfc3,22), (0x1d000,0x1d0f5,22), (0x1d100,0x1d126,22), (0x1d127,0x1d128,6), (0x1d129,0x1d164,22), (0x1d165,0x1d166,7),
    (0x1d167,0x1d169,6), (0x1d16a,0x1d16c,22), (0x1d16d,0x1d172,7), (0x1d173,0x1d17a,27), (0x1d17b,0x1d182,6), (0x1d183,0x1d184,22),
    (0x1d185,0x1d18b,6), (0x1d18c,0x1d1a9,22), (0x1d1aa,0x1d1ad,6), (0x1d1ae,0x1d241,22), (0x1d242,0x1d244,6), (0x1d245,0x1d245,22),
    (0x1d250,0x1d252,7), (0x1d253,0x1d25a,22), (0x1d25b,0x1d25c,6), (0x1d25d,0x1d25e,22), (0x1d25f,0x1d25f,7), (0x1d260,0x1d27f,22),
    (0x1d280,0x1d281,7), (0x1d2c0,0x1d2d3,11), (0x1d2e0,0x1d2f3,11), (0x1d300,0x1d356,22), (0x1d360,0x1d378,11), (0x1d400,0x1d419,1),
    (0x1d41a,0x1d433,2), (0x1d434,0x1d44d,1), (0x1d44e,0x1d454,2), (0x1d456,0x1d467,2), (0x1d468,0x1d481,1), (0x1d482,0x1d49b,2),
    (0x1d49c,0x1d49c,1), (0x1d49e,0x1d49f,1), (0x1d4a2,0x1d4a2,1), (0x1d4a5,0x1d4a6,1), (0x1d4a9,0x1d4ac,1), (0x1d4ae,0x1d4b5,1),
    (0x1d4b6,0x1d4b9,2), (0x1d4bb,0x1d4bb,2), (0x1d4bd,0x1d4c3,2), (0x1d4c5,0x1d4cf,2), (0x1d4d0,0x1d4e9,1), (0x1d4ea,0x1d503,2),
    (0x1d504,0x1d505,1), (0x1d507,0x1d50a,1), (0x1d50d,0x1d514,1), (0x1d516,0x1d51c,1), (0x1d51e,0x1d537,2), (0x1d538,0x1d539,1),
    (0x1d53b,0x1d53e,1), (0x1d540,0x1d544,1), (0x1d546,0x1d546,1), (0x1d54a,0x1d550,1), (0x1d552,0x1d56b,2), (0x1d56c,0x1d585,1),
    (0x1d586,0x1d59f,2), (0x1d5a0,0x1d5b9,1), (0x1d5ba,0x1d5d3,2), (0x1d5d4,0x1d5ed,1), (0x1d5ee,0x1d607,2), (0x1d608,0x1d621,1),
    (0x1d622,0x1d63b,2), (0x1d63c,0x1d655,1), (0x1d656,0x1d66f,2), (0x1d670,0x1d689,1), (0x1d68a,0x1d6a6,2), (0x1d6a8,0x1d6c0,1),
    (0x1d6c1,0x1d6c1,19), (0x1d6c2,0x1d6da,2), (0x1d6db,0x1d6db,19), (0x1d6dc,0x1d6e1,2), (0x1d6e2,0x1d6fa,1), (0x1d6fb,0x1d6fb,19),
    (0x1d6fc,0x1d714,2), (0x1d715,0x1d715,19), (0x1d716,0x1d71b,2), (0x1d71c,0x1d734,1), (0x1d735,0x1d735,19), (0x1d736,0x1d74e,2),
    (0x1d74f,0x1d74f,19), (0x1d750,0x1d755,2), (0x1d756,0x1d76e,1), (0x1d76f,0x1d76f,19), (0x1d770,0x1d788,2), (0x1d789,0x1d789,19),
    (0x1d78a,0x1d78f,2), (0x1d790,0x1d7a8,1), (0x1d7a9,0x1d7a9,19), (0x1d7aa,0x1d7c2,2), (0x1d7c3,0x1d7c3,19), (0x1d7c4,0x1d7c9,2),
    (0x1d7ca,0x1d7ca,1), (0x1d7cb,0x1d7cb,2), (0x1d7ce,0x1d7ff,9), (0x1d800,0x1d9ff,22), (0x1da00,0x1da36,6), (0x1da37,0x1da3a,22),
    (0x1da3b,0x1da6c,6), (0x1da6d,0x1da74,22), (0x1da75,0x1da75,6), (0x1da76,0x1da83,22), (0x1da84,0x1da84,6), (0x1da85,0x1da86,22),
    (0x1da87,0x1da8b,18), (0x1da9b,0x1da9f,6), (0x1daa1,0x1daaf,6), (0x1db00,0x1db1c,19), (0x1df00,0x1df09,2), (0x1df0a,0x1df0a,5),
    (0x1df0b,0x1df3f,2), (0x1df40,0x1df40,1), (0x1df41,0x1df47,2), (0x1df48,0x1df48,1), (0x1df49,0x1df49,2), (0x1df4a,0x1df4a,1),
    (0x1df4b,0x1df4c,2), (0x1df4d,0x1df4d,1), (0x1df4e,0x1df50,2), (0x1df51,0x1df51,1), (0x1df52,0x1df67,2), (0x1df68,0x1df68,1),
    (0x1df69,0x1df69,2), (0x1df6a,0x1df6a,1), (0x1df6b,0x1df6b,2), (0x1df6c,0x1df6c,1), (0x1df6d,0x1df6d,2), (0x1df6e,0x1df6e,1),
    (0x1df6f,0x1df71,2), (0x1df72,0x1df72,1), (0x1df73,0x1df73,2), (0x1df74,0x1df74,1), (0x1df75,0x1df75,2), (0x1df76,0x1df76,1),
    (0x1df77,0x1df77,2), (0x1df78,0x1df78,1), (0x1df79,0x1df79,2), (0x1df7a,0x1df7a,1), (0x1df7b,0x1df7b,2), (0x1df7c,0x1df7c,1),
    (0x1df7d,0x1df7d,2), (0x1df7e,0x1df7e,1), (0x1df7f,0x1df7f,2), (0x1df80,0x1df81,5), (0x1df90,0x1df96,2), (0x1dfcd,0x1dfff,4),
    (0x1e000,0x1e006,6), (0x1e008,0x1e018,6), (0x1e01b,0x1e021,6), (0x1e023,0x1e024,6), (0x1e026,0x1e02a,6), (0x1e030,0x1e06d,4),
    (0x1e08f,0x1e08f,6), (0x1e100,0x1e12c,5), (0x1e130,0x1e136,6), (0x1e137,0x1e13d,4), (0x1e140,0x1e149,9), (0x1e14e,0x1e14e,5),
    (0x1e14f,0x1e14f,22), (0x1e290,0x1e2ad,5), (0x1e2ae,0x1e2ae,6), (0x1e2c0,0x1e2eb,5), (0x1e2ec,0x1e2ef,6), (0x1e2f0,0x1e2f9,9),
    (0x1e2ff,0x1e2ff,20), (0x1e4d0,0x1e4ea,5), (0x1e4eb,0x1e4eb,4), (0x1e4ec,0x1e4ef,6), (0x1e4f0,0x1e4f9,9), (0x1e5d0,0x1e5ed,5),
    (0x1e5ee,0x1e5ef,6), (0x1e5f0,0x1e5f0,5), (0x1e5f1,0x1e5fa,9), (0x1e5ff,0x1e5ff,18), (0x1e6c0,0x1e6de,5), (0x1e6e0,0x1e6e2,5),
    (0x1e6e3,0x1e6e3,6), (0x1e6e4,0x1e6e5,5), (0x1e6e6,0x1e6e6,6), (0x1e6e7,0x1e6ed,5), (0x1e6ee,0x1e6ef,6), (0x1e6f0,0x1e6f4,5),
    (0x1e6f5,0x1e6f5,6), (0x1e6fe,0x1e6fe,5), (0x1e6ff,0x1e6ff,4), (0x1e7e0,0x1e7e6,5), (0x1e7e8,0x1e7eb,5), (0x1e7ed,0x1e7ee,5),
    (0x1e7f0,0x1e7fe,5), (0x1e800,0x1e8c4,5), (0x1e8c7,0x1e8cf,11), (0x1e8d0,0x1e8d6,6), (0x1e900,0x1e921,1), (0x1e922,0x1e943,2),
    (0x1e944,0x1e94a,6), (0x1e94b,0x1e94b,4), (0x1e950,0x1e959,9), (0x1e95e,0x1e95f,18), (0x1ec71,0x1ecab,11), (0x1ecac,0x1ecac,22),
    (0x1ecad,0x1ecaf,11), (0x1ecb0,0x1ecb0,20), (0x1ecb1,0x1ecb4,11), (0x1ed01,0x1ed2d,11), (0x1ed2e,0x1ed2e,22), (0x1ed2f,0x1ed3d,11),
    (0x1ee00,0x1ee03,5), (0x1ee05,0x1ee1f,5), (0x1ee21,0x1ee22,5), (0x1ee24,0x1ee24,5), (0x1ee27,0x1ee27,5), (0x1ee29,0x1ee32,5),
    (0x1ee34,0x1ee37,5), (0x1ee39,0x1ee39,5), (0x1ee3b,0x1ee3b,5), (0x1ee42,0x1ee42,5), (0x1ee47,0x1ee47,5), (0x1ee49,0x1ee49,5),
    (0x1ee4b,0x1ee4b,5), (0x1ee4d,0x1ee4f,5), (0x1ee51,0x1ee52,5), (0x1ee54,0x1ee54,5), (0x1ee57,0x1ee57,5), (0x1ee59,0x1ee59,5),
    (0x1ee5b,0x1ee5b,5), (0x1ee5d,0x1ee5d,5), (0x1ee5f,0x1ee5f,5), (0x1ee61,0x1ee62,5), (0x1ee64,0x1ee64,5), (0x1ee67,0x1ee6a,5),
    (0x1ee6c,0x1ee72,5), (0x1ee74,0x1ee77,5), (0x1ee79,0x1ee7c,5), (0x1ee7e,0x1ee7e,5), (0x1ee80,0x1ee89,5), (0x1ee8b,0x1ee9b,5),
    (0x1eea1,0x1eea3,5), (0x1eea5,0x1eea9,5), (0x1eeab,0x1eebb,5), (0x1eef0,0x1eef1,19), (0x1f000,0x1f02b,22), (0x1f030,0x1f093,22),
    (0x1f0a0,0x1f0ae,22), (0x1f0b1,0x1f0bf,22), (0x1f0c1,0x1f0cf,22), (0x1f0d1,0x1f0f5,22), (0x1f100,0x1f10c,11), (0x1f10d,0x1f1ae,22),
    (0x1f1e6,0x1f202,22), (0x1f210,0x1f23b,22), (0x1f240,0x1f248,22), (0x1f250,0x1f251,22), (0x1f260,0x1f265,22), (0x1f300,0x1f3fa,22),
    (0x1f3fb,0x1f3ff,21), (0x1f400,0x1f6d9,22), (0x1f6dc,0x1f6ec,22), (0x1f6f0,0x1f6fc,22), (0x1f700,0x1f7db,22), (0x1f7e0,0x1f7eb,22),
    (0x1f7f0,0x1f80b,22), (0x1f810,0x1f847,22), (0x1f850,0x1f859,22), (0x1f860,0x1f887,22), (0x1f890,0x1f8ad,22), (0x1f8b0,0x1f8bb,22),
    (0x1f8c0,0x1f8c1,22), (0x1f8d0,0x1f8d8,19), (0x1f900,0x1fa57,22), (0x1fa60,0x1fa6d,22), (0x1fa70,0x1fa7c,22), (0x1fa80,0x1fac6,22),
    (0x1fac8,0x1fac8,22), (0x1facc,0x1fadd,22), (0x1fadf,0x1faeb,22), (0x1faef,0x1fafa,22), (0x1fb00,0x1fb92,22), (0x1fb94,0x1fbef,22),
    (0x1fbf0,0x1fbf9,9), (0x1fbfa,0x1fbfa,22), (0x20000,0x2a6df,5), (0x2a700,0x2b81e,5), (0x2b820,0x2cead,5), (0x2ceb0,0x2ebe0,5),
    (0x2ebf0,0x2ee5d,5), (0x2f800,0x2fa1d,5), (0x30000,0x3134a,5), (0x31350,0x33479,5), (0x3d000,0x3fc3f,5), (0xe0001,0xe0001,27),
    (0xe0020,0xe007f,27), (0xe0100,0xe01ef,6), (0xf0000,0xffffd,29), (0x100000,0x10fffd,29),
];

fn general_category(point: u32) -> u8 {
    let mut low = 0usize;
    let mut high = CATEGORY_RUNS.len();
    while low < high {
        let mid = (low + high) / 2;
        let (start, end, category) = CATEGORY_RUNS[mid];
        if point < start {
            high = mid;
        } else if point > end {
            low = mid + 1;
        } else {
            return category;
        }
    }
    0
}

fn category_group(category: u8) -> u8 {
    match category {
        1..=5 => 1,
        6..=8 => 2,
        9..=11 => 3,
        12..=18 => 4,
        19..=22 => 5,
        23..=25 => 6,
        26..=29 => 7,
        _ => 0,
    }
}

const IDENTIFIER_EXCLUDED: &[(u32, u32)] = &[(0x2e2f, 0x2e2f)];

const OTHER_ID_START: &[(u32, u32)] = &[
    (0x1885, 0x1886),
    (0x2118, 0x2118),
    (0x212e, 0x212e),
    (0x309b, 0x309c),
];

const OTHER_ID_CONTINUE: &[(u32, u32)] = &[
    (0xb7, 0xb7),
    (0x387, 0x387),
    (0x1369, 0x1371),
    (0x19da, 0x19da),
    (0x200c, 0x200d),
    (0x30fb, 0x30fb),
    (0xff65, 0xff65),
];

const XID_START_EXCLUDED: &[(u32, u32)] = &[
    (0x37a, 0x37a),
    (0xe33, 0xe33),
    (0xeb3, 0xeb3),
    (0x309b, 0x309c),
    (0xfc5e, 0xfc63),
    (0xfdfa, 0xfdfb),
    (0xfe70, 0xfe70),
    (0xfe72, 0xfe72),
    (0xfe74, 0xfe74),
    (0xfe76, 0xfe76),
    (0xfe78, 0xfe78),
    (0xfe7a, 0xfe7a),
    (0xfe7c, 0xfe7c),
    (0xfe7e, 0xfe7e),
    (0xff9e, 0xff9f),
];

const XID_CONTINUE_EXCLUDED: &[(u32, u32)] = &[
    (0x37a, 0x37a),
    (0x309b, 0x309c),
    (0xfc5e, 0xfc63),
    (0xfdfa, 0xfdfb),
    (0xfe70, 0xfe70),
    (0xfe72, 0xfe72),
    (0xfe74, 0xfe74),
    (0xfe76, 0xfe76),
    (0xfe78, 0xfe78),
    (0xfe7a, 0xfe7a),
    (0xfe7c, 0xfe7c),
    (0xfe7e, 0xfe7e),
];

const DASH_EXTRA: &[(u32, u32)] = &[
    (0x2053, 0x2053),
    (0x207b, 0x207b),
    (0x208b, 0x208b),
    (0x2212, 0x2212),
];

const OTHER_MATH: &[(u32, u32)] = &[
    (0x5e, 0x5e),
    (0x3d0, 0x3d2),
    (0x3d5, 0x3d5),
    (0x3f0, 0x3f1),
    (0x3f4, 0x3f5),
    (0x2016, 0x2016),
    (0x2032, 0x2034),
    (0x2040, 0x2040),
    (0x2061, 0x2064),
    (0x207d, 0x207e),
    (0x208d, 0x208e),
    (0x20d0, 0x20dc),
    (0x20e1, 0x20e1),
    (0x20e5, 0x20e6),
    (0x20eb, 0x20ef),
    (0x2102, 0x2102),
    (0x2107, 0x2107),
    (0x210a, 0x2113),
    (0x2115, 0x2115),
    (0x2119, 0x211d),
    (0x2124, 0x2124),
    (0x2128, 0x2129),
    (0x212c, 0x212d),
    (0x212f, 0x2131),
    (0x2133, 0x2134),
    (0x2135, 0x2138),
    (0x213c, 0x213f),
    (0x2145, 0x2149),
    (0x2195, 0x2199),
    (0x219c, 0x219f),
    (0x21a1, 0x21a2),
    (0x21a4, 0x21a5),
    (0x21a7, 0x21a7),
    (0x21a9, 0x21ad),
    (0x21b0, 0x21b1),
    (0x21b6, 0x21b7),
    (0x21bc, 0x21cd),
    (0x21d0, 0x21d1),
    (0x21d3, 0x21d3),
    (0x21d5, 0x21db),
    (0x21dd, 0x21dd),
    (0x21e4, 0x21e5),
    (0x2308, 0x230b),
    (0x23b4, 0x23b5),
    (0x23b7, 0x23b7),
    (0x23d0, 0x23d0),
    (0x23e2, 0x23e2),
    (0x25a0, 0x25a1),
    (0x25ae, 0x25b6),
    (0x25bc, 0x25c0),
    (0x25c6, 0x25c7),
    (0x25ca, 0x25cb),
    (0x25cf, 0x25d3),
    (0x25e2, 0x25e2),
    (0x25e4, 0x25e4),
    (0x25e7, 0x25ec),
    (0x2605, 0x2606),
    (0x2640, 0x2640),
    (0x2642, 0x2642),
    (0x2660, 0x2663),
    (0x266d, 0x266e),
    (0x27c5, 0x27c6),
    (0x27e6, 0x27ef),
    (0x2983, 0x2998),
    (0x29d8, 0x29db),
    (0x29fc, 0x29fd),
    (0xfe61, 0xfe61),
    (0xfe63, 0xfe63),
    (0xfe68, 0xfe68),
    (0xff3c, 0xff3c),
    (0xff3e, 0xff3e),
    (0x1d400, 0x1d454),
    (0x1d456, 0x1d49c),
    (0x1d49e, 0x1d49f),
    (0x1d4a2, 0x1d4a2),
    (0x1d4a5, 0x1d4a6),
    (0x1d4a9, 0x1d4ac),
    (0x1d4ae, 0x1d4b9),
    (0x1d4bb, 0x1d4bb),
    (0x1d4bd, 0x1d4c3),
    (0x1d4c5, 0x1d505),
    (0x1d507, 0x1d50a),
    (0x1d50d, 0x1d514),
    (0x1d516, 0x1d51c),
    (0x1d51e, 0x1d539),
    (0x1d53b, 0x1d53e),
    (0x1d540, 0x1d544),
    (0x1d546, 0x1d546),
    (0x1d54a, 0x1d550),
    (0x1d552, 0x1d6a6),
    (0x1d6a8, 0x1d6c0),
    (0x1d6c2, 0x1d6da),
    (0x1d6dc, 0x1d6fa),
    (0x1d6fc, 0x1d714),
    (0x1d716, 0x1d734),
    (0x1d736, 0x1d74e),
    (0x1d750, 0x1d76e),
    (0x1d770, 0x1d788),
    (0x1d78a, 0x1d7a8),
    (0x1d7aa, 0x1d7c2),
    (0x1d7c4, 0x1d7cb),
    (0x1d7ce, 0x1d7ff),
    (0x1ee00, 0x1ee03),
    (0x1ee05, 0x1ee1f),
    (0x1ee21, 0x1ee22),
    (0x1ee24, 0x1ee24),
    (0x1ee27, 0x1ee27),
    (0x1ee29, 0x1ee32),
    (0x1ee34, 0x1ee37),
    (0x1ee39, 0x1ee39),
    (0x1ee3b, 0x1ee3b),
    (0x1ee42, 0x1ee42),
    (0x1ee47, 0x1ee47),
    (0x1ee49, 0x1ee49),
    (0x1ee4b, 0x1ee4b),
    (0x1ee4d, 0x1ee4f),
    (0x1ee51, 0x1ee52),
    (0x1ee54, 0x1ee54),
    (0x1ee57, 0x1ee57),
    (0x1ee59, 0x1ee59),
    (0x1ee5b, 0x1ee5b),
    (0x1ee5d, 0x1ee5d),
    (0x1ee5f, 0x1ee5f),
    (0x1ee61, 0x1ee62),
    (0x1ee64, 0x1ee64),
    (0x1ee67, 0x1ee6a),
    (0x1ee6c, 0x1ee72),
    (0x1ee74, 0x1ee77),
    (0x1ee79, 0x1ee7c),
    (0x1ee7e, 0x1ee7e),
    (0x1ee80, 0x1ee89),
    (0x1ee8b, 0x1ee9b),
    (0x1eea1, 0x1eea3),
    (0x1eea5, 0x1eea9),
    (0x1eeab, 0x1eebb),
    (0x1f7db, 0x1f7db),
    (0x1f7f1, 0x1f7ff),
];

fn range_has(ranges: &[(u32, u32)], point: u32) -> bool {
    let mut low = 0usize;
    let mut high = ranges.len();
    while low < high {
        let mid = (low + high) / 2;
        let (start, end) = ranges[mid];
        if point < start {
            high = mid;
        } else if point > end {
            low = mid + 1;
        } else {
            return true;
        }
    }
    false
}

fn identifier_start(point: u32) -> bool {
    if range_has(IDENTIFIER_EXCLUDED, point) {
        return false;
    }
    matches!(general_category(point), 1..=5 | 10) || range_has(OTHER_ID_START, point)
}

fn identifier_continue(point: u32) -> bool {
    if range_has(IDENTIFIER_EXCLUDED, point) {
        return false;
    }
    identifier_start(point)
        || matches!(general_category(point), 6 | 7 | 9 | 12)
        || range_has(OTHER_ID_CONTINUE, point)
}

fn hex_digit(point: u32, ascii_only: bool) -> bool {
    let ascii = matches!(point, 0x30..=0x39 | 0x41..=0x46 | 0x61..=0x66);
    if ascii_only {
        return ascii;
    }
    ascii
        || (0xff10..=0xff19).contains(&point)
        || (0xff21..=0xff26).contains(&point)
        || (0xff41..=0xff46).contains(&point)
}

fn prop_has(prop: Prop, character: char) -> bool {
    let point = character as u32;
    match prop {
        Prop::Any => true,
        Prop::Ascii => character.is_ascii(),
        Prop::Assigned => general_category(point) != 0,
        Prop::Alphabetic => character.is_alphabetic(),
        Prop::Lower => character.is_lowercase(),
        Prop::Upper => character.is_uppercase(),
        Prop::White => character.is_whitespace(),
        Prop::Hex => hex_digit(point, false),
        Prop::AsciiHex => hex_digit(point, true),
        Prop::Emoji => emoji_block(point),
        Prop::IdStart => identifier_start(point),
        Prop::IdContinue => identifier_continue(point),
        Prop::XidStart => identifier_start(point) && !range_has(XID_START_EXCLUDED, point),
        Prop::XidContinue => identifier_continue(point) && !range_has(XID_CONTINUE_EXCLUDED, point),
        Prop::Math => general_category(point) == 19 || range_has(OTHER_MATH, point),
        Prop::Dash => general_category(point) == 13 || range_has(DASH_EXTRA, point),
        Prop::Cat(category) => general_category(point) == category,
        Prop::Group(group) => category_group(general_category(point)) == group,
        Prop::Script(script) => script_has(script, point),
        Prop::ScriptExt(script) => script_ext_has(script, point),
    }
}

const EMOJI_RANGES: &[(u32, u32)] = &[
    (0x23,0x23), (0x2a,0x2a), (0x30,0x39), (0xa9,0xa9),
    (0xae,0xae), (0x203c,0x203c), (0x2049,0x2049), (0x2122,0x2122),
    (0x2139,0x2139), (0x2194,0x2199), (0x21a9,0x21aa), (0x231a,0x231b),
    (0x2328,0x2328), (0x23cf,0x23cf), (0x23e9,0x23f3), (0x23f8,0x23fa),
    (0x24c2,0x24c2), (0x25aa,0x25ab), (0x25b6,0x25b6), (0x25c0,0x25c0),
    (0x25fb,0x25fe), (0x2600,0x2604), (0x260e,0x260e), (0x2611,0x2611),
    (0x2614,0x2615), (0x2618,0x2618), (0x261d,0x261d), (0x2620,0x2620),
    (0x2622,0x2623), (0x2626,0x2626), (0x262a,0x262a), (0x262e,0x262f),
    (0x2638,0x263a), (0x2640,0x2640), (0x2642,0x2642), (0x2648,0x2653),
    (0x265f,0x2660), (0x2663,0x2663), (0x2665,0x2666), (0x2668,0x2668),
    (0x267b,0x267b), (0x267e,0x267f), (0x2692,0x2697), (0x2699,0x2699),
    (0x269b,0x269c), (0x26a0,0x26a1), (0x26a7,0x26a7), (0x26aa,0x26ab),
    (0x26b0,0x26b1), (0x26bd,0x26be), (0x26c4,0x26c5), (0x26c8,0x26c8),
    (0x26ce,0x26cf), (0x26d1,0x26d1), (0x26d3,0x26d4), (0x26e9,0x26ea),
    (0x26f0,0x26f5), (0x26f7,0x26fa), (0x26fd,0x26fd), (0x2702,0x2702),
    (0x2705,0x2705), (0x2708,0x270d), (0x270f,0x270f), (0x2712,0x2712),
    (0x2714,0x2714), (0x2716,0x2716), (0x271d,0x271d), (0x2721,0x2721),
    (0x2728,0x2728), (0x2733,0x2734), (0x2744,0x2744), (0x2747,0x2747),
    (0x274c,0x274c), (0x274e,0x274e), (0x2753,0x2755), (0x2757,0x2757),
    (0x2763,0x2764), (0x2795,0x2797), (0x27a1,0x27a1), (0x27b0,0x27b0),
    (0x27bf,0x27bf), (0x2934,0x2935), (0x2b05,0x2b07), (0x2b1b,0x2b1c),
    (0x2b50,0x2b50), (0x2b55,0x2b55), (0x3030,0x3030), (0x303d,0x303d),
    (0x3297,0x3297), (0x3299,0x3299), (0x1f004,0x1f004), (0x1f0cf,0x1f0cf),
    (0x1f170,0x1f171), (0x1f17e,0x1f17f), (0x1f18e,0x1f18e), (0x1f191,0x1f19a),
    (0x1f1e6,0x1f1ff), (0x1f201,0x1f202), (0x1f21a,0x1f21a), (0x1f22f,0x1f22f),
    (0x1f232,0x1f23a), (0x1f250,0x1f251), (0x1f300,0x1f321), (0x1f324,0x1f393),
    (0x1f396,0x1f397), (0x1f399,0x1f39b), (0x1f39e,0x1f3f0), (0x1f3f3,0x1f3f5),
    (0x1f3f7,0x1f4fd), (0x1f4ff,0x1f53d), (0x1f549,0x1f54e), (0x1f550,0x1f567),
    (0x1f56f,0x1f570), (0x1f573,0x1f57a), (0x1f587,0x1f587), (0x1f58a,0x1f58d),
    (0x1f590,0x1f590), (0x1f595,0x1f596), (0x1f5a4,0x1f5a5), (0x1f5a8,0x1f5a8),
    (0x1f5b1,0x1f5b2), (0x1f5bc,0x1f5bc), (0x1f5c2,0x1f5c4), (0x1f5d1,0x1f5d3),
    (0x1f5dc,0x1f5de), (0x1f5e1,0x1f5e1), (0x1f5e3,0x1f5e3), (0x1f5e8,0x1f5e8),
    (0x1f5ef,0x1f5ef), (0x1f5f3,0x1f5f3), (0x1f5fa,0x1f64f), (0x1f680,0x1f6c5),
    (0x1f6cb,0x1f6d2), (0x1f6d5,0x1f6d9), (0x1f6dc,0x1f6e5), (0x1f6e9,0x1f6e9),
    (0x1f6eb,0x1f6ec), (0x1f6f0,0x1f6f0), (0x1f6f3,0x1f6fc), (0x1f7e0,0x1f7eb),
    (0x1f7f0,0x1f7f0), (0x1f90c,0x1f93a), (0x1f93c,0x1f945), (0x1f947,0x1f9ff),
    (0x1fa70,0x1fa7c), (0x1fa80,0x1fac6), (0x1fac8,0x1fac8), (0x1facc,0x1fadd),
    (0x1fadf,0x1faeb), (0x1faef,0x1fafa),
];

fn emoji_block(point: u32) -> bool {
    let mut low = 0usize;
    let mut high = EMOJI_RANGES.len();
    while low < high {
        let mid = (low + high) / 2;
        let (start, end) = EMOJI_RANGES[mid];
        if point < start {
            high = mid;
        } else if point > end {
            low = mid + 1;
        } else {
            return true;
        }
    }
    false
}

fn lookup_prop(name: &str) -> std::result::Result<Prop, String> {
    let mut key: String = name
        .chars()
        .filter(|character| *character != '_' && *character != '-' && !character.is_whitespace())
        .flat_map(|character| character.to_lowercase())
        .collect();
    if let Some(rest) = key.strip_prefix("generalcategory=").map(str::to_string) {
        key = rest;
    } else if let Some(rest) = key.strip_prefix("gc=").map(str::to_string) {
        key = rest;
    }
    if let Some(rest) = key.strip_prefix("scriptextensions=").or_else(|| key.strip_prefix("scx=")) {
        return script_ext_prop(rest).ok_or("Invalid regular expression".into());
    }
    if let Some(rest) = key.strip_prefix("script=").or_else(|| key.strip_prefix("sc=")) {
        return script_prop(rest).ok_or("Invalid regular expression".into());
    }
    if let Some(prop) = named_prop(&key).or_else(|| script_prop(&key)) {
        return Ok(prop);
    }
    Err("Invalid regular expression".into())
}

fn named_prop(key: &str) -> Option<Prop> {
    Some(match key {
        "l" | "letter" => Prop::Group(1),
        "lu" | "uppercaseletter" => Prop::Cat(1),
        "ll" | "lowercaseletter" => Prop::Cat(2),
        "lt" | "titlecaseletter" => Prop::Cat(3),
        "lm" | "modifierletter" => Prop::Cat(4),
        "lo" | "otherletter" => Prop::Cat(5),
        "m" | "mark" | "combiningmark" => Prop::Group(2),
        "mn" | "nonspacingmark" => Prop::Cat(6),
        "mc" | "spacingmark" => Prop::Cat(7),
        "me" | "enclosingmark" => Prop::Cat(8),
        "n" | "number" => Prop::Group(3),
        "nd" | "decimalnumber" | "digit" => Prop::Cat(9),
        "nl" | "letternumber" => Prop::Cat(10),
        "no" | "othernumber" => Prop::Cat(11),
        "p" | "punctuation" | "punct" => Prop::Group(4),
        "pc" | "connectorpunctuation" => Prop::Cat(12),
        "pd" | "dashpunctuation" => Prop::Cat(13),
        "ps" | "openpunctuation" => Prop::Cat(14),
        "pe" | "closepunctuation" => Prop::Cat(15),
        "pi" | "initialpunctuation" => Prop::Cat(16),
        "pf" | "finalpunctuation" => Prop::Cat(17),
        "po" | "otherpunctuation" => Prop::Cat(18),
        "s" | "symbol" => Prop::Group(5),
        "sm" | "mathsymbol" => Prop::Cat(19),
        "sc" | "currencysymbol" => Prop::Cat(20),
        "sk" | "modifiersymbol" => Prop::Cat(21),
        "so" | "othersymbol" => Prop::Cat(22),
        "z" | "separator" => Prop::Group(6),
        "zs" | "spaceseparator" => Prop::Cat(23),
        "zl" | "lineseparator" => Prop::Cat(24),
        "zp" | "paragraphseparator" => Prop::Cat(25),
        "c" | "other" => Prop::Group(7),
        "cc" | "control" | "cntrl" => Prop::Cat(26),
        "cf" | "format" => Prop::Cat(27),
        "cs" | "surrogate" => Prop::Cat(28),
        "co" | "privateuse" => Prop::Cat(29),
        "cn" | "unassigned" => Prop::Cat(0),
        "any" => Prop::Any,
        "ascii" => Prop::Ascii,
        "assigned" => Prop::Assigned,
        "alphabetic" | "alpha" => Prop::Alphabetic,
        "lowercase" | "lower" => Prop::Lower,
        "uppercase" | "upper" => Prop::Upper,
        "whitespace" | "wspace" | "space" => Prop::White,
        "hexdigit" | "hex" => Prop::Hex,
        "ahex" | "asciihexdigit" => Prop::AsciiHex,
        "emoji" => Prop::Emoji,
        "idstart" | "ids" => Prop::IdStart,
        "idcontinue" | "idc" => Prop::IdContinue,
        "xidstart" | "xids" => Prop::XidStart,
        "xidcontinue" | "xidc" => Prop::XidContinue,
        "math" => Prop::Math,
        "dash" => Prop::Dash,
        _ => return None,
    })
}

fn script_has(script: u8, point: u32) -> bool {
    script_at(point) == Some(script)
}

fn script_ext_has(script: u8, point: u32) -> bool {
    if let Some(ids) = script_ext_ids(point) {
        return ids.contains(&script);
    }
    script_at(point) == Some(script)
}

fn script_ext_ids(point: u32) -> Option<&'static [u8]> {
    let mut low = 0usize;
    let mut high = SCRIPT_EXT_RANGES.len();
    while low < high {
        let mid = (low + high) / 2;
        let (start, end, offset, len) = SCRIPT_EXT_RANGES[mid];
        if point < start {
            high = mid;
        } else if point > end {
            low = mid + 1;
        } else {
            let offset = offset as usize;
            let len = len as usize;
            return SCRIPT_EXT_IDS.get(offset..offset + len);
        }
    }
    None
}

fn script_at(point: u32) -> Option<u8> {
    let mut low = 0usize;
    let mut high = SCRIPT_RUNS.len();
    while low < high {
        let mid = (low + high) / 2;
        let (start, end, script) = SCRIPT_RUNS[mid];
        if point < start {
            high = mid;
        } else if point > end {
            low = mid + 1;
        } else {
            return Some(script);
        }
    }
    None
}

fn script_prop(name: &str) -> Option<Prop> {
    script_id_named(name).map(Prop::Script)
}

fn script_ext_prop(name: &str) -> Option<Prop> {
    script_id_named(name).map(Prop::ScriptExt)
}

fn script_id_named(name: &str) -> Option<u8> {
    let mut low = 0usize;
    let mut high = SCRIPT_NAMES.len();
    while low < high {
        let mid = (low + high) / 2;
        let (key, id) = SCRIPT_NAMES[mid];
        match name.cmp(key) {
            std::cmp::Ordering::Less => high = mid,
            std::cmp::Ordering::Greater => low = mid + 1,
            std::cmp::Ordering::Equal => return Some(id),
        }
    }
    None
}

const SCRIPT_EXT_RANGES: &[(u32, u32, u16, u8)] = &[
    (0xb7,0xb7,0,16),(0x2bc,0x2bc,16,7),(0x2c7,0x2c7,23,2),(0x2c9,0x2cb,25,2),(0x2cd,0x2cd,27,2),(0x2d7,0x2d7,29,2),
    (0x2d9,0x2d9,31,2),(0x300,0x300,33,8),(0x301,0x301,41,8),(0x302,0x302,49,4),(0x303,0x303,53,5),
    (0x304,0x304,58,11),(0x305,0x305,69,6),(0x306,0x306,75,5),(0x307,0x307,80,9),(0x308,0x308,89,11),
    (0x309,0x309,100,2),(0x30a,0x30a,102,3),(0x30b,0x30b,105,4),(0x30c,0x30c,109,3),(0x30d,0x30d,112,2),
    (0x30e,0x30e,114,2),(0x310,0x310,116,2),(0x311,0x311,118,3),(0x313,0x313,121,4),(0x323,0x323,125,6),
    (0x324,0x324,131,4),(0x325,0x325,135,2),(0x32d,0x32d,137,3),(0x32e,0x32e,140,2),(0x330,0x330,142,3),
    (0x331,0x331,145,7),(0x342,0x342,152,1),(0x345,0x345,153,1),(0x358,0x358,154,2),(0x35e,0x35e,156,3),
    (0x363,0x36f,159,1),(0x374,0x374,160,2),(0x375,0x375,162,2),(0x483,0x483,164,2),(0x484,0x484,166,2),
    (0x485,0x486,168,2),(0x487,0x487,170,2),(0x589,0x589,172,3),(0x60c,0x60c,175,7),(0x61b,0x61b,182,7),
    (0x61c,0x61c,189,3),(0x61f,0x61f,192,8),(0x640,0x640,200,9),(0x64b,0x655,209,2),(0x660,0x669,211,3),
    (0x670,0x670,214,2),(0x6d4,0x6d4,216,2),(0x951,0x951,218,15),(0x952,0x952,233,13),(0x964,0x964,246,21),
    (0x965,0x965,267,23),(0x966,0x96f,290,4),(0x9e6,0x9ef,294,3),(0xa66,0xa6f,297,2),(0xae6,0xaef,299,2),
    (0xbe6,0xbef,301,2),(0xbf0,0xbf2,303,2),(0xbf3,0xbf3,305,2),(0xce6,0xcef,307,3),(0x1040,0x1049,310,3),
    (0x10fb,0x10fb,313,3),(0x16eb,0x16ed,316,1),(0x1735,0x1736,317,4),(0x1802,0x1803,321,2),(0x1805,0x1805,323,2),
    (0x1cd0,0x1cd0,325,4),(0x1cd1,0x1cd1,329,1),(0x1cd2,0x1cd2,330,4),(0x1cd3,0x1cd3,334,3),(0x1cd4,0x1cd4,337,1),
    (0x1cd5,0x1cd5,338,5),(0x1cd6,0x1cd6,343,3),(0x1cd7,0x1cd7,346,3),(0x1cd8,0x1cd8,349,4),(0x1cd9,0x1cd9,353,2),
    (0x1cda,0x1cda,355,6),(0x1cdb,0x1cdb,361,1),(0x1cdc,0x1cdd,362,2),(0x1cde,0x1cdf,364,1),(0x1ce0,0x1ce0,365,2),
    (0x1ce1,0x1ce1,367,2),(0x1ce2,0x1ce2,369,3),(0x1ce3,0x1ce8,372,1),(0x1ce9,0x1ce9,373,3),(0x1cea,0x1cea,376,3),
    (0x1ceb,0x1ceb,379,2),(0x1cec,0x1cec,381,1),(0x1ced,0x1ced,382,4),(0x1cee,0x1cf1,386,1),(0x1cf2,0x1cf2,387,11),
    (0x1cf3,0x1cf3,398,2),(0x1cf4,0x1cf4,400,4),(0x1cf5,0x1cf6,404,2),(0x1cf7,0x1cf7,406,1),(0x1cf8,0x1cf9,407,2),
    (0x1cfa,0x1cfa,409,1),(0x1dc0,0x1dc1,410,1),(0x1df8,0x1df8,411,3),(0x1dfa,0x1dfa,414,1),(0x202f,0x202f,415,3),
    (0x204f,0x204f,418,2),(0x205a,0x205a,420,6),(0x205d,0x205d,426,4),(0x20f0,0x20f0,430,3),(0x2e17,0x2e17,433,2),
    (0x2e30,0x2e30,435,2),(0x2e31,0x2e31,437,7),(0x2e3c,0x2e3c,444,1),(0x2e41,0x2e41,445,3),(0x2e43,0x2e43,448,2),
    (0x2ff0,0x2fff,450,2),(0x3001,0x3001,452,7),(0x3002,0x3002,459,8),(0x3003,0x3003,467,5),(0x3006,0x3006,472,1),
    (0x3008,0x3008,473,8),(0x3009,0x3009,481,8),(0x300a,0x300a,489,9),(0x300b,0x300b,498,9),(0x300c,0x300c,507,6),
    (0x300d,0x300d,513,6),(0x300e,0x300e,519,6),(0x300f,0x300f,525,6),(0x3010,0x3010,531,6),(0x3011,0x3011,537,6),
    (0x3013,0x3013,543,5),(0x3014,0x3014,548,6),(0x3015,0x3015,554,6),(0x3016,0x3016,560,6),(0x3017,0x3017,566,6),
    (0x3018,0x3018,572,6),(0x3019,0x3019,578,6),(0x301a,0x301a,584,6),(0x301b,0x301b,590,6),(0x301c,0x301c,596,5),
    (0x301d,0x301d,601,5),(0x301e,0x301f,606,5),(0x302a,0x302d,611,2),(0x3030,0x3030,613,5),(0x3031,0x3035,618,2),
    (0x3037,0x3037,620,5),(0x303c,0x303c,625,3),(0x303d,0x303d,628,3),(0x303e,0x303f,631,1),(0x3099,0x309a,632,2),
    (0x309b,0x309c,634,2),(0x30a0,0x30a0,636,2),(0x30fb,0x30fb,638,6),(0x30fc,0x30fc,644,2),(0x3190,0x3191,646,1),
    (0x3192,0x3195,647,1),(0x3196,0x319f,648,1),(0x31c0,0x31e5,649,1),(0x31ef,0x31ef,650,2),(0x3220,0x3229,652,1),
    (0x322a,0x3247,653,1),(0x3280,0x3289,654,1),(0x328a,0x32b0,655,1),(0x32c0,0x32cb,656,1),(0x32ff,0x32ff,657,1),
    (0x3358,0x3370,658,1),(0x337b,0x337f,659,1),(0x33e0,0x33fe,660,1),(0xa66f,0xa66f,661,2),(0xa700,0xa707,663,2),
    (0xa830,0xa832,665,16),(0xa833,0xa835,681,15),(0xa836,0xa837,696,11),(0xa838,0xa838,707,12),
    (0xa839,0xa839,719,11),(0xa8f1,0xa8f1,730,3),(0xa8f3,0xa8f3,733,2),(0xa92e,0xa92e,735,3),(0xa9cf,0xa9cf,738,2),
    (0xfd3e,0xfd3e,740,2),(0xfd3f,0xfd3f,742,2),(0xfdf2,0xfdf2,744,2),(0xfdfd,0xfdfd,746,2),(0xfe45,0xfe46,748,5),
    (0xff61,0xff61,753,6),(0xff62,0xff62,759,6),(0xff63,0xff63,765,6),(0xff64,0xff65,771,6),(0xff70,0xff70,777,2),
    (0xff9e,0xff9f,779,2),(0x10100,0x10101,781,3),(0x10102,0x10102,784,2),(0x10107,0x10133,786,3),
    (0x10137,0x1013f,789,2),(0x102e0,0x102e0,791,2),(0x102e1,0x102fb,793,2),(0x10af2,0x10af2,795,2),
    (0x11301,0x11301,797,2),(0x11303,0x11303,799,2),(0x1133b,0x1133c,801,2),(0x11fd0,0x11fd1,803,2),
    (0x11fd3,0x11fd3,805,2),(0x1bca0,0x1bca3,807,1),(0x1d360,0x1d371,808,1),(0x1f250,0x1f251,809,1),
];
const SCRIPT_EXT_IDS: &[u8] = &[
    6,20,27,36,38,42,43,48,44,46,51,76,83,84,116,138,11,31,33,76,81,162,168,14,76,14,76,76,81,76,162,14,76,24,27,31,
    46,76,116,147,152,24,31,46,76,123,147,152,166,24,31,76,164,43,76,147,149,162,21,24,27,31,44,46,76,123,149,164,
    166,27,38,43,44,66,76,31,46,76,116,164,27,36,56,76,116,149,152,164,166,5,31,36,44,46,56,76,116,149,152,164,76,
    164,36,76,149,24,31,76,123,24,76,152,76,147,40,76,76,147,31,76,166,46,76,116,166,24,36,66,76,149,164,24,36,76,
    149,76,149,76,147,149,76,149,24,76,149,21,24,44,76,147,149,162,46,46,76,123,21,76,166,76,27,46,27,46,31,116,31,
    43,31,76,31,43,5,42,43,4,41,107,53,149,161,175,4,41,107,53,149,161,175,4,149,161,1,4,41,107,53,149,161,175,1,4,
    87,88,121,131,53,143,149,4,149,4,161,175,4,149,4,53,11,33,45,47,49,65,76,86,104,106,122,137,157,160,165,11,33,
    45,47,49,65,76,86,106,122,157,160,165,11,33,35,48,90,45,47,49,65,84,86,104,112,122,73,142,148,156,157,160,165,
    11,33,35,48,90,45,47,50,49,65,78,84,86,104,112,122,73,142,148,156,157,160,165,33,35,64,84,11,22,148,49,100,47,
    72,45,157,45,157,45,157,65,104,169,22,101,152,42,43,76,133,18,54,151,150,98,128,98,128,11,33,45,65,33,11,33,45,
    65,33,45,65,33,11,33,106,160,165,11,33,160,33,106,137,11,33,106,160,33,137,33,65,86,122,157,160,33,33,137,33,33,
    137,11,33,33,106,165,33,33,104,106,11,33,137,33,106,33,11,33,106,137,33,11,33,45,65,86,104,122,142,160,165,169,
    33,45,33,45,65,169,11,33,11,33,45,104,46,31,76,149,149,76,98,128,1,4,20,42,43,113,82,120,20,46,113,95,33,45,76,
    27,76,6,120,6,20,42,113,64,83,134,36,1,4,113,31,43,51,159,14,52,51,57,66,98,176,14,52,51,57,66,98,128,176,14,52,
    51,57,66,51,14,52,51,57,66,98,163,176,14,52,51,57,66,98,163,176,14,52,51,57,66,81,98,163,176,14,52,51,57,66,81,
    98,163,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,
    51,57,66,176,14,52,51,57,66,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,
    51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,14,52,51,57,66,14,52,51,57,
    66,14,51,14,52,51,57,66,57,66,14,52,51,57,66,51,57,66,51,57,66,51,57,66,57,66,57,66,14,52,51,57,66,176,57,66,51,
    51,51,51,51,159,51,51,51,51,51,51,51,51,51,31,43,51,76,33,35,47,49,72,65,64,84,86,97,104,137,73,156,165,169,33,
    35,47,49,72,65,64,84,97,104,137,73,156,165,169,33,35,47,49,72,64,84,97,73,156,165,33,35,47,49,72,64,84,97,137,
    73,156,165,33,35,47,49,72,64,84,97,73,156,165,11,33,169,33,157,68,76,101,17,62,4,107,4,107,4,161,4,161,14,52,51,
    57,66,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,14,52,51,57,66,176,57,66,57,66,30,29,80,29,80,29,
    79,80,29,80,4,27,4,27,88,121,45,157,45,157,45,157,45,157,45,157,36,51,51,
];

const SCRIPT_RUNS: &[(u32, u32, u8)] = &[
    (0x0,0x40,26),(0x41,0x5a,76),(0x5b,0x60,26),(0x61,0x7a,76),(0x7b,0xa9,26),(0xaa,0xaa,76),(0xab,0xb9,26),
    (0xba,0xba,76),(0xbb,0xbf,26),(0xc0,0xd6,76),(0xd7,0xd7,26),(0xd8,0xf6,76),(0xf7,0xf7,26),(0xf8,0x2b8,76),
    (0x2b9,0x2df,26),(0x2e0,0x2e4,76),(0x2e5,0x2e9,26),(0x2ea,0x2eb,14),(0x2ec,0x2ff,26),(0x300,0x36f,59),
    (0x370,0x373,46),(0x374,0x374,26),(0x375,0x377,46),(0x37a,0x37d,46),(0x37e,0x37e,26),(0x37f,0x37f,46),
    (0x384,0x384,46),(0x385,0x385,26),(0x386,0x386,46),(0x387,0x387,26),(0x388,0x38a,46),(0x38c,0x38c,46),
    (0x38e,0x3a1,46),(0x3a3,0x3e1,46),(0x3e2,0x3ef,27),(0x3f0,0x3ff,46),(0x400,0x484,31),(0x485,0x486,59),
    (0x487,0x52f,31),(0x531,0x556,5),(0x558,0x58f,5),(0x591,0x5c9,56),(0x5d0,0x5ea,56),(0x5ef,0x5f4,56),
    (0x600,0x604,4),(0x605,0x605,26),(0x606,0x60b,4),(0x60c,0x60c,26),(0x60d,0x61a,4),(0x61b,0x61b,26),
    (0x61c,0x61e,4),(0x61f,0x61f,26),(0x620,0x63f,4),(0x640,0x640,26),(0x641,0x64a,4),(0x64b,0x655,59),
    (0x656,0x66f,4),(0x670,0x670,59),(0x671,0x6dc,4),(0x6dd,0x6dd,26),(0x6de,0x6ff,4),(0x700,0x70d,149),
    (0x70f,0x74a,149),(0x74d,0x74f,149),(0x750,0x77f,4),(0x780,0x7b1,161),(0x7c0,0x7fa,107),(0x7fd,0x7ff,107),
    (0x800,0x82d,134),(0x830,0x83e,134),(0x840,0x85b,87),(0x85e,0x85e,87),(0x860,0x86a,149),(0x870,0x891,4),
    (0x897,0x8e1,4),(0x8e2,0x8e2,26),(0x8e3,0x8ff,4),(0x900,0x950,33),(0x951,0x954,59),(0x955,0x963,33),
    (0x964,0x965,26),(0x966,0x97f,33),(0x980,0x983,11),(0x985,0x98c,11),(0x98f,0x990,11),(0x993,0x9a8,11),
    (0x9aa,0x9b0,11),(0x9b2,0x9b2,11),(0x9b6,0x9b9,11),(0x9bc,0x9c4,11),(0x9c7,0x9c8,11),(0x9cb,0x9ce,11),
    (0x9d7,0x9d7,11),(0x9dc,0x9dd,11),(0x9df,0x9e3,11),(0x9e6,0x9fe,11),(0xa01,0xa03,49),(0xa05,0xa0a,49),
    (0xa0f,0xa10,49),(0xa13,0xa28,49),(0xa2a,0xa30,49),(0xa32,0xa33,49),(0xa35,0xa36,49),(0xa38,0xa39,49),
    (0xa3c,0xa3c,49),(0xa3e,0xa42,49),(0xa47,0xa48,49),(0xa4b,0xa4d,49),(0xa51,0xa51,49),(0xa59,0xa5c,49),
    (0xa5e,0xa5e,49),(0xa66,0xa76,49),(0xa81,0xa83,47),(0xa85,0xa8d,47),(0xa8f,0xa91,47),(0xa93,0xaa8,47),
    (0xaaa,0xab0,47),(0xab2,0xab3,47),(0xab5,0xab9,47),(0xabc,0xac5,47),(0xac7,0xac9,47),(0xacb,0xacd,47),
    (0xad0,0xad0,47),(0xae0,0xae3,47),(0xae6,0xaf1,47),(0xaf9,0xaff,47),(0xb01,0xb03,122),(0xb05,0xb0c,122),
    (0xb0f,0xb10,122),(0xb13,0xb28,122),(0xb2a,0xb30,122),(0xb32,0xb33,122),(0xb35,0xb39,122),(0xb3c,0xb44,122),
    (0xb47,0xb48,122),(0xb4b,0xb4d,122),(0xb53,0xb57,122),(0xb5c,0xb5d,122),(0xb5f,0xb63,122),(0xb66,0xb77,122),
    (0xb82,0xb83,157),(0xb85,0xb8a,157),(0xb8e,0xb90,157),(0xb92,0xb95,157),(0xb99,0xb9a,157),(0xb9c,0xb9c,157),
    (0xb9e,0xb9f,157),(0xba3,0xba4,157),(0xba8,0xbaa,157),(0xbae,0xbb9,157),(0xbbe,0xbc2,157),(0xbc6,0xbc8,157),
    (0xbca,0xbcd,157),(0xbd0,0xbd0,157),(0xbd7,0xbd7,157),(0xbe6,0xbfa,157),(0xc00,0xc0c,160),(0xc0e,0xc10,160),
    (0xc12,0xc28,160),(0xc2a,0xc39,160),(0xc3c,0xc44,160),(0xc46,0xc48,160),(0xc4a,0xc4d,160),(0xc55,0xc56,160),
    (0xc58,0xc5a,160),(0xc5c,0xc5d,160),(0xc60,0xc63,160),(0xc66,0xc6f,160),(0xc77,0xc7f,160),(0xc80,0xc8c,65),
    (0xc8e,0xc90,65),(0xc92,0xca8,65),(0xcaa,0xcb3,65),(0xcb5,0xcb9,65),(0xcbc,0xcc4,65),(0xcc6,0xcc8,65),
    (0xcca,0xccd,65),(0xcd5,0xcd6,65),(0xcdc,0xcde,65),(0xce0,0xce3,65),(0xce6,0xcef,65),(0xcf1,0xcf3,65),
    (0xd00,0xd0c,86),(0xd0e,0xd10,86),(0xd12,0xd44,86),(0xd46,0xd48,86),(0xd4a,0xd4f,86),(0xd54,0xd63,86),
    (0xd66,0xd7f,86),(0xd81,0xd83,142),(0xd85,0xd96,142),(0xd9a,0xdb1,142),(0xdb3,0xdbb,142),(0xdbd,0xdbd,142),
    (0xdc0,0xdc6,142),(0xdca,0xdca,142),(0xdcf,0xdd4,142),(0xdd6,0xdd6,142),(0xdd8,0xddf,142),(0xde6,0xdef,142),
    (0xdf2,0xdf4,142),(0xe01,0xe3a,162),(0xe3f,0xe3f,26),(0xe40,0xe5b,162),(0xe81,0xe82,75),(0xe84,0xe84,75),
    (0xe86,0xe8a,75),(0xe8c,0xea3,75),(0xea5,0xea5,75),(0xea7,0xebd,75),(0xec0,0xec4,75),(0xec6,0xec6,75),
    (0xec8,0xece,75),(0xed0,0xed9,75),(0xedc,0xedf,75),(0xf00,0xf47,163),(0xf49,0xf6c,163),(0xf71,0xf97,163),
    (0xf99,0xfbc,163),(0xfbe,0xfcc,163),(0xfce,0xfd4,163),(0xfd5,0xfd8,26),(0xfd9,0xfda,163),(0x1000,0x109f,101),
    (0x10a0,0x10c5,42),(0x10c7,0x10c7,42),(0x10cd,0x10cd,42),(0x10d0,0x10fa,42),(0x10fb,0x10fb,26),(0x10fc,0x10ff,42),
    (0x1100,0x11ff,52),(0x1200,0x1248,40),(0x124a,0x124d,40),(0x1250,0x1256,40),(0x1258,0x1258,40),(0x125a,0x125d,40),
    (0x1260,0x1288,40),(0x128a,0x128d,40),(0x1290,0x12b0,40),(0x12b2,0x12b5,40),(0x12b8,0x12be,40),(0x12c0,0x12c0,40),
    (0x12c2,0x12c5,40),(0x12c8,0x12d6,40),(0x12d8,0x1310,40),(0x1312,0x1315,40),(0x1318,0x135a,40),(0x135d,0x137c,40),
    (0x1380,0x1399,40),(0x13a0,0x13f5,24),(0x13f8,0x13fd,24),(0x1400,0x167f,19),(0x1680,0x169c,110),
    (0x16a0,0x16ea,133),(0x16eb,0x16ed,26),(0x16ee,0x16f8,133),(0x1700,0x1715,150),(0x171f,0x171f,150),
    (0x1720,0x1734,54),(0x1735,0x1736,26),(0x1740,0x1753,18),(0x1760,0x176c,151),(0x176e,0x1770,151),
    (0x1772,0x1773,151),(0x1780,0x17dd,71),(0x17e0,0x17e9,71),(0x17f0,0x17f9,71),(0x1800,0x1801,98),
    (0x1802,0x1803,26),(0x1804,0x1804,98),(0x1805,0x1805,26),(0x1806,0x1819,98),(0x1820,0x1878,98),(0x1880,0x18aa,98),
    (0x18b0,0x18f5,19),(0x1900,0x191e,78),(0x1920,0x192b,78),(0x1930,0x193b,78),(0x1940,0x1940,78),(0x1944,0x194f,78),
    (0x1950,0x196d,152),(0x1970,0x1974,152),(0x1980,0x19ab,105),(0x19b0,0x19c9,105),(0x19d0,0x19da,105),
    (0x19de,0x19df,105),(0x19e0,0x19ff,71),(0x1a00,0x1a1b,17),(0x1a1e,0x1a1f,17),(0x1a20,0x1a5e,153),
    (0x1a60,0x1a7c,153),(0x1a7f,0x1a89,153),(0x1a90,0x1a99,153),(0x1aa0,0x1aad,153),(0x1ab0,0x1af0,59),
    (0x1b00,0x1b4c,7),(0x1b4e,0x1b7f,7),(0x1b80,0x1bbf,146),(0x1bc0,0x1bf3,10),(0x1bfc,0x1bff,10),(0x1c00,0x1c37,77),
    (0x1c3b,0x1c49,77),(0x1c4d,0x1c4f,77),(0x1c50,0x1c7f,111),(0x1c80,0x1c8a,31),(0x1c90,0x1cba,42),
    (0x1cbd,0x1cbf,42),(0x1cc0,0x1cc7,146),(0x1cd0,0x1cd2,59),(0x1cd3,0x1cd3,26),(0x1cd4,0x1ce0,59),
    (0x1ce1,0x1ce1,26),(0x1ce2,0x1ce8,59),(0x1ce9,0x1cec,26),(0x1ced,0x1ced,59),(0x1cee,0x1cf3,26),(0x1cf4,0x1cf4,59),
    (0x1cf5,0x1cf7,26),(0x1cf8,0x1cf9,59),(0x1cfa,0x1cfa,26),(0x1d00,0x1d25,76),(0x1d26,0x1d2a,46),(0x1d2b,0x1d2b,31),
    (0x1d2c,0x1d5c,76),(0x1d5d,0x1d61,46),(0x1d62,0x1d65,76),(0x1d66,0x1d6a,46),(0x1d6b,0x1d77,76),(0x1d78,0x1d78,31),
    (0x1d79,0x1dbe,76),(0x1dbf,0x1dbf,46),(0x1dc0,0x1dff,59),(0x1e00,0x1eff,76),(0x1f00,0x1f15,46),(0x1f18,0x1f1d,46),
    (0x1f20,0x1f45,46),(0x1f48,0x1f4d,46),(0x1f50,0x1f57,46),(0x1f59,0x1f59,46),(0x1f5b,0x1f5b,46),(0x1f5d,0x1f5d,46),
    (0x1f5f,0x1f7d,46),(0x1f80,0x1fb4,46),(0x1fb6,0x1fc4,46),(0x1fc6,0x1fd3,46),(0x1fd6,0x1fdb,46),(0x1fdd,0x1fef,46),
    (0x1ff2,0x1ff4,46),(0x1ff6,0x1ffe,46),(0x2000,0x200b,26),(0x200c,0x200d,59),(0x200e,0x2064,26),(0x2066,0x2070,26),
    (0x2071,0x2071,76),(0x2074,0x207e,26),(0x207f,0x207f,76),(0x2080,0x208f,26),(0x2090,0x209f,76),(0x20a0,0x20c4,26),
    (0x20d0,0x20f0,59),(0x2100,0x2125,26),(0x2126,0x2126,46),(0x2127,0x2129,26),(0x212a,0x212b,76),(0x212c,0x2131,26),
    (0x2132,0x2132,76),(0x2133,0x214d,26),(0x214e,0x214e,76),(0x214f,0x215f,26),(0x2160,0x2188,76),(0x2189,0x218b,26),
    (0x2190,0x2429,26),(0x2440,0x244a,26),(0x2460,0x27ff,26),(0x2800,0x28ff,16),(0x2900,0x2b73,26),(0x2b76,0x2bff,26),
    (0x2c00,0x2c5f,43),(0x2c60,0x2c7f,76),(0x2c80,0x2cf3,27),(0x2cf9,0x2cff,27),(0x2d00,0x2d25,42),(0x2d27,0x2d27,42),
    (0x2d2d,0x2d2d,42),(0x2d30,0x2d67,164),(0x2d6f,0x2d70,164),(0x2d7f,0x2d7f,164),(0x2d80,0x2d96,40),
    (0x2da0,0x2da6,40),(0x2da8,0x2dae,40),(0x2db0,0x2db6,40),(0x2db8,0x2dbe,40),(0x2dc0,0x2dc6,40),(0x2dc8,0x2dce,40),
    (0x2dd0,0x2dd6,40),(0x2dd8,0x2dde,40),(0x2de0,0x2dff,31),(0x2e00,0x2e5d,26),(0x2e60,0x2e63,26),(0x2e80,0x2e99,51),
    (0x2e9b,0x2ef3,51),(0x2f00,0x2fd5,51),(0x2ff0,0x3004,26),(0x3005,0x3005,51),(0x3006,0x3006,26),(0x3007,0x3007,51),
    (0x3008,0x3020,26),(0x3021,0x3029,51),(0x302a,0x302d,59),(0x302e,0x302f,52),(0x3030,0x3037,26),(0x3038,0x303b,51),
    (0x303c,0x303f,26),(0x3041,0x3096,57),(0x3099,0x309a,59),(0x309b,0x309c,26),(0x309d,0x309f,57),(0x30a0,0x30a0,26),
    (0x30a1,0x30fa,66),(0x30fb,0x30fc,26),(0x30fd,0x30ff,66),(0x3105,0x312f,14),(0x3131,0x318e,52),(0x3190,0x319f,26),
    (0x31a0,0x31bf,14),(0x31c0,0x31e5,26),(0x31ef,0x31ef,26),(0x31f0,0x31ff,66),(0x3200,0x321e,52),(0x3220,0x325f,26),
    (0x3260,0x327e,52),(0x327f,0x32cf,26),(0x32d0,0x32fe,66),(0x32ff,0x32ff,26),(0x3300,0x3357,66),(0x3358,0x33ff,26),
    (0x3400,0x4dbf,51),(0x4dc0,0x4dff,26),(0x4e00,0x9fff,51),(0xa000,0xa48c,176),(0xa490,0xa4c6,176),
    (0xa4d0,0xa4ff,81),(0xa500,0xa62b,171),(0xa640,0xa69f,31),(0xa6a0,0xa6f7,8),(0xa700,0xa721,26),(0xa722,0xa787,76),
    (0xa788,0xa78a,26),(0xa78b,0xa7dd,76),(0xa7e2,0xa7e2,76),(0xa7f1,0xa7ff,76),(0xa800,0xa82c,148),
    (0xa830,0xa839,26),(0xa840,0xa877,128),(0xa880,0xa8c5,135),(0xa8ce,0xa8d9,135),(0xa8e0,0xa8ff,33),
    (0xa900,0xa92d,68),(0xa92e,0xa92e,26),(0xa92f,0xa92f,68),(0xa930,0xa953,132),(0xa95f,0xa95f,132),
    (0xa960,0xa97c,52),(0xa980,0xa9cd,62),(0xa9cf,0xa9cf,26),(0xa9d0,0xa9d9,62),(0xa9de,0xa9df,62),
    (0xa9e0,0xa9fe,101),(0xaa00,0xaa36,23),(0xaa40,0xaa4d,23),(0xaa50,0xaa59,23),(0xaa5c,0xaa5f,23),
    (0xaa60,0xaa7f,101),(0xaa80,0xaac2,154),(0xaadb,0xaadf,154),(0xaae0,0xaaf6,92),(0xab01,0xab06,40),
    (0xab09,0xab0e,40),(0xab11,0xab16,40),(0xab20,0xab26,40),(0xab28,0xab2e,40),(0xab30,0xab5a,76),(0xab5b,0xab5b,26),
    (0xab5c,0xab64,76),(0xab65,0xab65,46),(0xab66,0xab69,76),(0xab6a,0xab6b,26),(0xab6c,0xab6d,76),(0xab70,0xabbf,24),
    (0xabc0,0xabed,92),(0xabf0,0xabf9,92),(0xac00,0xd7a3,52),(0xd7b0,0xd7c6,52),(0xd7cb,0xd7fb,52),(0xf900,0xfa6d,51),
    (0xfa70,0xfad9,51),(0xfb00,0xfb06,76),(0xfb13,0xfb17,5),(0xfb1d,0xfb36,56),(0xfb38,0xfb3c,56),(0xfb3e,0xfb3e,56),
    (0xfb40,0xfb41,56),(0xfb43,0xfb44,56),(0xfb46,0xfb4f,56),(0xfb50,0xfd3d,4),(0xfd3e,0xfd3f,26),(0xfd40,0xfdcf,4),
    (0xfdf0,0xfdff,4),(0xfe00,0xfe0f,59),(0xfe10,0xfe19,26),(0xfe20,0xfe2d,59),(0xfe2e,0xfe2f,31),(0xfe30,0xfe52,26),
    (0xfe54,0xfe66,26),(0xfe68,0xfe6b,26),(0xfe70,0xfe74,4),(0xfe76,0xfefc,4),(0xfeff,0xfeff,26),(0xff01,0xff20,26),
    (0xff21,0xff3a,76),(0xff3b,0xff40,26),(0xff41,0xff5a,76),(0xff5b,0xff65,26),(0xff66,0xff6f,66),(0xff70,0xff70,26),
    (0xff71,0xff9d,66),(0xff9e,0xff9f,26),(0xffa0,0xffbe,52),(0xffc2,0xffc7,52),(0xffca,0xffcf,52),(0xffd2,0xffd7,52),
    (0xffda,0xffdc,52),(0xffe0,0xffe6,26),(0xffe8,0xffee,26),(0xfff9,0xfffd,26),(0x10000,0x1000b,80),
    (0x1000d,0x10026,80),(0x10028,0x1003a,80),(0x1003c,0x1003d,80),(0x1003f,0x1004d,80),(0x10050,0x1005d,80),
    (0x10080,0x100fa,80),(0x10100,0x10102,26),(0x10107,0x10133,26),(0x10137,0x1013f,26),(0x10140,0x1018e,46),
    (0x10190,0x1019c,26),(0x101a0,0x101a0,46),(0x101d0,0x101fc,26),(0x101fd,0x101fd,59),(0x10280,0x1029c,82),
    (0x102a0,0x102d0,20),(0x102e0,0x102e0,59),(0x102e1,0x102fb,26),(0x10300,0x10323,114),(0x1032d,0x1032f,114),
    (0x10330,0x1034a,44),(0x10350,0x1037a,116),(0x10380,0x1039d,170),(0x1039f,0x1039f,170),(0x103a0,0x103c3,117),
    (0x103c8,0x103d5,117),(0x10400,0x1044f,32),(0x10450,0x1047f,138),(0x10480,0x1049d,124),(0x104a0,0x104a9,124),
    (0x104b0,0x104d3,123),(0x104d8,0x104fb,123),(0x10500,0x10527,38),(0x10530,0x10563,21),(0x1056f,0x1056f,21),
    (0x10570,0x1057a,172),(0x1057c,0x1058a,172),(0x1058c,0x10592,172),(0x10594,0x10595,172),(0x10597,0x105a1,172),
    (0x105a3,0x105b1,172),(0x105b3,0x105b9,172),(0x105bb,0x105bc,172),(0x105c0,0x105f3,166),(0x10600,0x10736,79),
    (0x10740,0x10755,79),(0x10760,0x10767,79),(0x10780,0x10785,76),(0x10787,0x107b0,76),(0x107b2,0x107bf,76),
    (0x10800,0x10805,29),(0x10808,0x10808,29),(0x1080a,0x10835,29),(0x10837,0x10838,29),(0x1083c,0x1083c,29),
    (0x1083f,0x1083f,29),(0x10840,0x10855,58),(0x10857,0x1085f,58),(0x10860,0x1087f,126),(0x10880,0x1089e,102),
    (0x108a7,0x108af,102),(0x108e0,0x108f2,55),(0x108f4,0x108f5,55),(0x108fb,0x108ff,55),(0x10900,0x1091b,129),
    (0x1091f,0x1091f,129),(0x10920,0x10939,83),(0x1093f,0x1093f,83),(0x10940,0x10959,140),(0x10980,0x1099f,95),
    (0x109a0,0x109b7,94),(0x109bc,0x109cf,94),(0x109d2,0x109ff,94),(0x10a00,0x10a03,69),(0x10a05,0x10a06,69),
    (0x10a0c,0x10a13,69),(0x10a15,0x10a17,69),(0x10a19,0x10a35,69),(0x10a38,0x10a3a,69),(0x10a3f,0x10a48,69),
    (0x10a50,0x10a58,69),(0x10a60,0x10a7f,119),(0x10a80,0x10a9f,115),(0x10ac0,0x10ae6,88),(0x10aeb,0x10af6,88),
    (0x10b00,0x10b35,6),(0x10b39,0x10b3f,6),(0x10b40,0x10b55,61),(0x10b58,0x10b5f,61),(0x10b60,0x10b72,60),
    (0x10b78,0x10b7f,60),(0x10b80,0x10b91,131),(0x10b99,0x10b9c,131),(0x10ba9,0x10baf,131),(0x10c00,0x10c48,120),
    (0x10c80,0x10cb2,113),(0x10cc0,0x10cf2,113),(0x10cfa,0x10cff,113),(0x10d00,0x10d27,53),(0x10d30,0x10d39,53),
    (0x10d40,0x10d65,41),(0x10d69,0x10d85,41),(0x10d8e,0x10d8f,41),(0x10e60,0x10e7e,4),(0x10e80,0x10ea9,175),
    (0x10eab,0x10ead,175),(0x10eb0,0x10eb1,175),(0x10ec2,0x10ec7,4),(0x10ec9,0x10eee,4),(0x10ef0,0x10eff,4),
    (0x10f00,0x10f27,118),(0x10f30,0x10f59,143),(0x10f70,0x10f89,121),(0x10fb0,0x10fcb,25),(0x10fe0,0x10ff6,39),
    (0x11000,0x1104d,15),(0x11052,0x11075,15),(0x1107f,0x1107f,15),(0x11080,0x110c2,64),(0x110cd,0x110cd,64),
    (0x110d0,0x110e8,144),(0x110f0,0x110f9,144),(0x11100,0x11134,22),(0x11136,0x11147,22),(0x11150,0x11176,84),
    (0x11180,0x111df,137),(0x111e1,0x111f4,142),(0x11200,0x11211,72),(0x11213,0x11241,72),(0x11280,0x11286,100),
    (0x11288,0x11288,100),(0x1128a,0x1128d,100),(0x1128f,0x1129d,100),(0x1129f,0x112a9,100),(0x112b0,0x112ea,73),
    (0x112f0,0x112f9,73),(0x11300,0x11303,45),(0x11305,0x1130c,45),(0x1130f,0x11310,45),(0x11313,0x11328,45),
    (0x1132a,0x11330,45),(0x11332,0x11333,45),(0x11335,0x11339,45),(0x1133b,0x1133b,59),(0x1133c,0x11344,45),
    (0x11347,0x11348,45),(0x1134b,0x1134d,45),(0x11350,0x11350,45),(0x11357,0x11357,45),(0x1135d,0x11363,45),
    (0x11366,0x1136c,45),(0x11370,0x11374,45),(0x11380,0x11389,169),(0x1138b,0x1138b,169),(0x1138e,0x1138e,169),
    (0x11390,0x113b5,169),(0x113b7,0x113c0,169),(0x113c2,0x113c2,169),(0x113c5,0x113c5,169),(0x113c7,0x113ca,169),
    (0x113cc,0x113d5,169),(0x113d7,0x113d8,169),(0x113e1,0x113e2,169),(0x11400,0x1145b,106),(0x1145d,0x11461,106),
    (0x11480,0x114c7,165),(0x114d0,0x114d9,165),(0x11580,0x115b5,139),(0x115b8,0x115dd,139),(0x11600,0x11644,97),
    (0x11650,0x11659,97),(0x11660,0x1166c,98),(0x11680,0x116b9,156),(0x116c0,0x116c9,156),(0x116d0,0x116e3,101),
    (0x11700,0x1171a,2),(0x1171d,0x1172b,2),(0x11730,0x11746,2),(0x11800,0x1183b,35),(0x118a0,0x118f2,174),
    (0x118ff,0x118ff,174),(0x11900,0x11906,34),(0x11909,0x11909,34),(0x1190c,0x11913,34),(0x11915,0x11916,34),
    (0x11918,0x11935,34),(0x11937,0x11938,34),(0x1193b,0x11946,34),(0x11950,0x11959,34),(0x119a0,0x119a7,104),
    (0x119aa,0x119d7,104),(0x119da,0x119e4,104),(0x11a00,0x11a47,177),(0x11a50,0x11aa2,145),(0x11ab0,0x11abf,19),
    (0x11ac0,0x11af8,127),(0x11b00,0x11b0a,33),(0x11b60,0x11b67,137),(0x11bc0,0x11be1,147),(0x11bf0,0x11bf9,147),
    (0x11c00,0x11c08,13),(0x11c0a,0x11c36,13),(0x11c38,0x11c45,13),(0x11c50,0x11c6c,13),(0x11c70,0x11c8f,89),
    (0x11c92,0x11ca7,89),(0x11ca9,0x11cb6,89),(0x11d00,0x11d06,90),(0x11d08,0x11d09,90),(0x11d0b,0x11d36,90),
    (0x11d3a,0x11d3a,90),(0x11d3c,0x11d3d,90),(0x11d3f,0x11d47,90),(0x11d50,0x11d59,90),(0x11d60,0x11d65,48),
    (0x11d67,0x11d68,48),(0x11d6a,0x11d8e,48),(0x11d90,0x11d91,48),(0x11d93,0x11d98,48),(0x11da0,0x11da9,48),
    (0x11db0,0x11ddb,167),(0x11de0,0x11de9,167),(0x11df0,0x11df1,11),(0x11ee0,0x11ef8,85),(0x11f00,0x11f10,67),
    (0x11f12,0x11f3a,67),(0x11f3e,0x11f5a,67),(0x11fb0,0x11fb0,81),(0x11fc0,0x11ff1,157),(0x11fff,0x11fff,157),
    (0x12000,0x12399,28),(0x12400,0x12543,28),(0x12550,0x125a7,28),(0x125a8,0x1264b,130),(0x1264c,0x12686,28),
    (0x12f90,0x12ff2,30),(0x13000,0x13455,37),(0x13460,0x143fa,37),(0x14400,0x14646,3),(0x16100,0x16139,50),
    (0x16800,0x16a38,8),(0x16a40,0x16a5e,99),(0x16a60,0x16a69,99),(0x16a6e,0x16a6f,99),(0x16a70,0x16abe,158),
    (0x16ac0,0x16ac9,158),(0x16ad0,0x16aed,9),(0x16af0,0x16af5,9),(0x16b00,0x16b45,125),(0x16b50,0x16b59,125),
    (0x16b5b,0x16b61,125),(0x16b63,0x16b77,125),(0x16b7d,0x16b8f,125),(0x16d40,0x16d79,74),(0x16e40,0x16e9a,91),
    (0x16ea0,0x16eb8,12),(0x16ebb,0x16ed3,12),(0x16f00,0x16f4a,96),(0x16f4f,0x16f87,96),(0x16f8f,0x16f9f,96),
    (0x16fe0,0x16fe0,159),(0x16fe1,0x16fe1,108),(0x16fe2,0x16fe3,51),(0x16fe4,0x16fe4,70),(0x16ff0,0x16ff6,51),
    (0x17000,0x18aff,159),(0x18b00,0x18cda,70),(0x18cff,0x18cff,70),(0x18d00,0x18d20,159),(0x18d80,0x18df2,159),
    (0x18e00,0x19191,63),(0x191a0,0x191d2,63),(0x1aff0,0x1aff3,66),(0x1aff5,0x1affb,66),(0x1affd,0x1affe,66),
    (0x1b000,0x1b000,66),(0x1b001,0x1b11f,57),(0x1b120,0x1b122,66),(0x1b123,0x1b123,57),(0x1b124,0x1b128,66),
    (0x1b132,0x1b132,57),(0x1b150,0x1b152,57),(0x1b155,0x1b155,66),(0x1b164,0x1b168,66),(0x1b170,0x1b2fb,108),
    (0x1bc00,0x1bc6a,36),(0x1bc70,0x1bc7c,36),(0x1bc80,0x1bc88,36),(0x1bc90,0x1bc99,36),(0x1bc9c,0x1bc9f,36),
    (0x1bca0,0x1bca3,26),(0x1cc00,0x1ccfc,26),(0x1cd00,0x1ceb3,26),(0x1ceba,0x1ced0,26),(0x1ced2,0x1ced4,26),
    (0x1cedd,0x1cefd,26),(0x1cf00,0x1cf2d,59),(0x1cf30,0x1cf46,59),(0x1cf50,0x1cfc3,26),(0x1d000,0x1d0f5,26),
    (0x1d100,0x1d126,26),(0x1d127,0x1d128,59),(0x1d129,0x1d166,26),(0x1d167,0x1d169,59),(0x1d16a,0x1d17a,26),
    (0x1d17b,0x1d182,59),(0x1d183,0x1d184,26),(0x1d185,0x1d18b,59),(0x1d18c,0x1d1a9,26),(0x1d1aa,0x1d1ad,59),
    (0x1d1ae,0x1d1ff,26),(0x1d200,0x1d245,46),(0x1d250,0x1d25a,26),(0x1d25b,0x1d25c,59),(0x1d25d,0x1d281,26),
    (0x1d2c0,0x1d2d3,26),(0x1d2e0,0x1d2f3,26),(0x1d300,0x1d356,26),(0x1d360,0x1d378,26),(0x1d400,0x1d454,26),
    (0x1d456,0x1d49c,26),(0x1d49e,0x1d49f,26),(0x1d4a2,0x1d4a2,26),(0x1d4a5,0x1d4a6,26),(0x1d4a9,0x1d4ac,26),
    (0x1d4ae,0x1d4b9,26),(0x1d4bb,0x1d4bb,26),(0x1d4bd,0x1d4c3,26),(0x1d4c5,0x1d505,26),(0x1d507,0x1d50a,26),
    (0x1d50d,0x1d514,26),(0x1d516,0x1d51c,26),(0x1d51e,0x1d539,26),(0x1d53b,0x1d53e,26),(0x1d540,0x1d544,26),
    (0x1d546,0x1d546,26),(0x1d54a,0x1d550,26),(0x1d552,0x1d6a6,26),(0x1d6a8,0x1d7cb,26),(0x1d7ce,0x1d7ff,26),
    (0x1d800,0x1da8b,141),(0x1da9b,0x1da9f,141),(0x1daa1,0x1daaf,141),(0x1db00,0x1db1c,26),(0x1df00,0x1df81,76),
    (0x1df90,0x1df96,76),(0x1dfcd,0x1dff2,76),(0x1dff3,0x1dff4,46),(0x1dff5,0x1dfff,76),(0x1e000,0x1e006,43),
    (0x1e008,0x1e018,43),(0x1e01b,0x1e021,43),(0x1e023,0x1e024,43),(0x1e026,0x1e02a,43),(0x1e030,0x1e06d,31),
    (0x1e08f,0x1e08f,31),(0x1e100,0x1e12c,109),(0x1e130,0x1e13d,109),(0x1e140,0x1e149,109),(0x1e14e,0x1e14f,109),
    (0x1e290,0x1e2ae,168),(0x1e2c0,0x1e2f9,173),(0x1e2ff,0x1e2ff,173),(0x1e4d0,0x1e4f9,103),(0x1e5d0,0x1e5fa,112),
    (0x1e5ff,0x1e5ff,112),(0x1e6c0,0x1e6de,155),(0x1e6e0,0x1e6f5,155),(0x1e6fe,0x1e6ff,155),(0x1e7e0,0x1e7e6,40),
    (0x1e7e8,0x1e7eb,40),(0x1e7ed,0x1e7ee,40),(0x1e7f0,0x1e7fe,40),(0x1e800,0x1e8c4,93),(0x1e8c7,0x1e8d6,93),
    (0x1e900,0x1e94b,1),(0x1e950,0x1e959,1),(0x1e95e,0x1e95f,1),(0x1ec71,0x1ecb4,26),(0x1ed01,0x1ed3d,26),
    (0x1ee00,0x1ee03,4),(0x1ee05,0x1ee1f,4),(0x1ee21,0x1ee22,4),(0x1ee24,0x1ee24,4),(0x1ee27,0x1ee27,4),
    (0x1ee29,0x1ee32,4),(0x1ee34,0x1ee37,4),(0x1ee39,0x1ee39,4),(0x1ee3b,0x1ee3b,4),(0x1ee42,0x1ee42,4),
    (0x1ee47,0x1ee47,4),(0x1ee49,0x1ee49,4),(0x1ee4b,0x1ee4b,4),(0x1ee4d,0x1ee4f,4),(0x1ee51,0x1ee52,4),
    (0x1ee54,0x1ee54,4),(0x1ee57,0x1ee57,4),(0x1ee59,0x1ee59,4),(0x1ee5b,0x1ee5b,4),(0x1ee5d,0x1ee5d,4),
    (0x1ee5f,0x1ee5f,4),(0x1ee61,0x1ee62,4),(0x1ee64,0x1ee64,4),(0x1ee67,0x1ee6a,4),(0x1ee6c,0x1ee72,4),
    (0x1ee74,0x1ee77,4),(0x1ee79,0x1ee7c,4),(0x1ee7e,0x1ee7e,4),(0x1ee80,0x1ee89,4),(0x1ee8b,0x1ee9b,4),
    (0x1eea1,0x1eea3,4),(0x1eea5,0x1eea9,4),(0x1eeab,0x1eebb,4),(0x1eef0,0x1eef1,4),(0x1f000,0x1f02b,26),
    (0x1f030,0x1f093,26),(0x1f0a0,0x1f0ae,26),(0x1f0b1,0x1f0bf,26),(0x1f0c1,0x1f0cf,26),(0x1f0d1,0x1f0f5,26),
    (0x1f100,0x1f1ae,26),(0x1f1e6,0x1f1ff,26),(0x1f200,0x1f200,57),(0x1f201,0x1f202,26),(0x1f210,0x1f23b,26),
    (0x1f240,0x1f248,26),(0x1f250,0x1f251,26),(0x1f260,0x1f265,26),(0x1f300,0x1f6d9,26),(0x1f6dc,0x1f6ec,26),
    (0x1f6f0,0x1f6fc,26),(0x1f700,0x1f7db,26),(0x1f7e0,0x1f7eb,26),(0x1f7f0,0x1f80b,26),(0x1f810,0x1f847,26),
    (0x1f850,0x1f859,26),(0x1f860,0x1f887,26),(0x1f890,0x1f8ad,26),(0x1f8b0,0x1f8bb,26),(0x1f8c0,0x1f8c1,26),
    (0x1f8d0,0x1f8d8,26),(0x1f900,0x1fa57,26),(0x1fa60,0x1fa6d,26),(0x1fa70,0x1fa7c,26),(0x1fa80,0x1fac6,26),
    (0x1fac8,0x1fac8,26),(0x1facc,0x1fadd,26),(0x1fadf,0x1faeb,26),(0x1faef,0x1fafa,26),(0x1fb00,0x1fb92,26),
    (0x1fb94,0x1fbfa,26),(0x20000,0x2a6df,51),(0x2a700,0x2b81e,51),(0x2b820,0x2cead,51),(0x2ceb0,0x2ebe0,51),
    (0x2ebf0,0x2ee5d,51),(0x2f800,0x2fa1d,51),(0x30000,0x3134a,51),(0x31350,0x33479,51),(0x3d000,0x3fc3f,136),
    (0xe0001,0xe0001,26),(0xe0020,0xe007f,26),(0xe0100,0xe01ef,59),
];

const SCRIPT_NAMES: &[(&str, u8)] = &[
    ("adlam", 1),
    ("adlm", 1),
    ("aghb", 21),
    ("ahom", 2),
    ("anatolianhieroglyphs", 3),
    ("arab", 4),
    ("arabic", 4),
    ("armenian", 5),
    ("armi", 58),
    ("armn", 5),
    ("avestan", 6),
    ("avst", 6),
    ("bali", 7),
    ("balinese", 7),
    ("bamu", 8),
    ("bamum", 8),
    ("bass", 9),
    ("bassavah", 9),
    ("batak", 10),
    ("batk", 10),
    ("beng", 11),
    ("bengali", 11),
    ("berf", 12),
    ("beriaerfe", 12),
    ("bhaiksuki", 13),
    ("bhks", 13),
    ("bopo", 14),
    ("bopomofo", 14),
    ("brah", 15),
    ("brahmi", 15),
    ("brai", 16),
    ("braille", 16),
    ("bugi", 17),
    ("buginese", 17),
    ("buhd", 18),
    ("buhid", 18),
    ("cakm", 22),
    ("canadianaboriginal", 19),
    ("cans", 19),
    ("cari", 20),
    ("carian", 20),
    ("caucasianalbanian", 21),
    ("chakma", 22),
    ("cham", 23),
    ("cher", 24),
    ("cherokee", 24),
    ("chorasmian", 25),
    ("chrs", 25),
    ("common", 26),
    ("copt", 27),
    ("coptic", 27),
    ("cpmn", 30),
    ("cprt", 29),
    ("cuneiform", 28),
    ("cypriot", 29),
    ("cyprominoan", 30),
    ("cyrillic", 31),
    ("cyrl", 31),
    ("deseret", 32),
    ("deva", 33),
    ("devanagari", 33),
    ("diak", 34),
    ("divesakuru", 34),
    ("dogr", 35),
    ("dogra", 35),
    ("dsrt", 32),
    ("dupl", 36),
    ("duployan", 36),
    ("egyp", 37),
    ("egyptianhieroglyphs", 37),
    ("elba", 38),
    ("elbasan", 38),
    ("elym", 39),
    ("elymaic", 39),
    ("ethi", 40),
    ("ethiopic", 40),
    ("gara", 41),
    ("garay", 41),
    ("geor", 42),
    ("georgian", 42),
    ("glag", 43),
    ("glagolitic", 43),
    ("gong", 48),
    ("gonm", 90),
    ("goth", 44),
    ("gothic", 44),
    ("gran", 45),
    ("grantha", 45),
    ("greek", 46),
    ("grek", 46),
    ("gujarati", 47),
    ("gujr", 47),
    ("gukh", 50),
    ("gunjalagondi", 48),
    ("gurmukhi", 49),
    ("guru", 49),
    ("gurungkhema", 50),
    ("han", 51),
    ("hang", 52),
    ("hangul", 52),
    ("hani", 51),
    ("hanifirohingya", 53),
    ("hano", 54),
    ("hanunoo", 54),
    ("hatr", 55),
    ("hatran", 55),
    ("hebr", 56),
    ("hebrew", 56),
    ("hira", 57),
    ("hiragana", 57),
    ("hluw", 3),
    ("hmng", 125),
    ("hmnp", 109),
    ("hung", 113),
    ("imperialaramaic", 58),
    ("inherited", 59),
    ("inscriptionalpahlavi", 60),
    ("inscriptionalparthian", 61),
    ("ital", 114),
    ("java", 62),
    ("javanese", 62),
    ("jurc", 63),
    ("jurchen", 63),
    ("kaithi", 64),
    ("kali", 68),
    ("kana", 66),
    ("kannada", 65),
    ("katakana", 66),
    ("kawi", 67),
    ("kayahli", 68),
    ("khar", 69),
    ("kharoshthi", 69),
    ("khitansmallscript", 70),
    ("khmer", 71),
    ("khmr", 71),
    ("khoj", 72),
    ("khojki", 72),
    ("khudawadi", 73),
    ("kiratrai", 74),
    ("kits", 70),
    ("knda", 65),
    ("krai", 74),
    ("kthi", 64),
    ("lana", 153),
    ("lao", 75),
    ("laoo", 75),
    ("latin", 76),
    ("latn", 76),
    ("lepc", 77),
    ("lepcha", 77),
    ("limb", 78),
    ("limbu", 78),
    ("lina", 79),
    ("linb", 80),
    ("lineara", 79),
    ("linearb", 80),
    ("lisu", 81),
    ("lyci", 82),
    ("lycian", 82),
    ("lydi", 83),
    ("lydian", 83),
    ("mahajani", 84),
    ("mahj", 84),
    ("maka", 85),
    ("makasar", 85),
    ("malayalam", 86),
    ("mand", 87),
    ("mandaic", 87),
    ("mani", 88),
    ("manichaean", 88),
    ("marc", 89),
    ("marchen", 89),
    ("masaramgondi", 90),
    ("medefaidrin", 91),
    ("medf", 91),
    ("meeteimayek", 92),
    ("mend", 93),
    ("mendekikakui", 93),
    ("merc", 94),
    ("mero", 95),
    ("meroiticcursive", 94),
    ("meroitichieroglyphs", 95),
    ("miao", 96),
    ("mlym", 86),
    ("modi", 97),
    ("mong", 98),
    ("mongolian", 98),
    ("mro", 99),
    ("mroo", 99),
    ("mtei", 92),
    ("mult", 100),
    ("multani", 100),
    ("myanmar", 101),
    ("mymr", 101),
    ("nabataean", 102),
    ("nagm", 103),
    ("nagmundari", 103),
    ("nand", 104),
    ("nandinagari", 104),
    ("narb", 115),
    ("nbat", 102),
    ("newa", 106),
    ("newtailue", 105),
    ("nko", 107),
    ("nkoo", 107),
    ("nshu", 108),
    ("nushu", 108),
    ("nyiakengpuachuehmong", 109),
    ("ogam", 110),
    ("ogham", 110),
    ("olchiki", 111),
    ("olck", 111),
    ("oldhungarian", 113),
    ("olditalic", 114),
    ("oldnortharabian", 115),
    ("oldpermic", 116),
    ("oldpersian", 117),
    ("oldsogdian", 118),
    ("oldsoutharabian", 119),
    ("oldturkic", 120),
    ("olduyghur", 121),
    ("olonal", 112),
    ("onao", 112),
    ("oriya", 122),
    ("orkh", 120),
    ("orya", 122),
    ("osage", 123),
    ("osge", 123),
    ("osma", 124),
    ("osmanya", 124),
    ("ougr", 121),
    ("pahawhhmong", 125),
    ("palm", 126),
    ("palmyrene", 126),
    ("pauc", 127),
    ("paucinhau", 127),
    ("pcun", 130),
    ("perm", 116),
    ("phag", 128),
    ("phagspa", 128),
    ("phli", 60),
    ("phlp", 131),
    ("phnx", 129),
    ("phoenician", 129),
    ("plrd", 96),
    ("protocuneiform", 130),
    ("prti", 61),
    ("psalterpahlavi", 131),
    ("qaac", 27),
    ("qaai", 59),
    ("rejang", 132),
    ("rjng", 132),
    ("rohg", 53),
    ("runic", 133),
    ("runr", 133),
    ("samaritan", 134),
    ("samr", 134),
    ("sarb", 119),
    ("saur", 135),
    ("saurashtra", 135),
    ("seal", 136),
    ("sgnw", 141),
    ("sharada", 137),
    ("shavian", 138),
    ("shaw", 138),
    ("shrd", 137),
    ("sidd", 139),
    ("siddham", 139),
    ("sidetic", 140),
    ("sidt", 140),
    ("signwriting", 141),
    ("sind", 73),
    ("sinh", 142),
    ("sinhala", 142),
    ("sogd", 143),
    ("sogdian", 143),
    ("sogo", 118),
    ("sora", 144),
    ("sorasompeng", 144),
    ("soyo", 145),
    ("soyombo", 145),
    ("sund", 146),
    ("sundanese", 146),
    ("sunu", 147),
    ("sunuwar", 147),
    ("sylo", 148),
    ("sylotinagri", 148),
    ("syrc", 149),
    ("syriac", 149),
    ("tagalog", 150),
    ("tagb", 151),
    ("tagbanwa", 151),
    ("taile", 152),
    ("taitham", 153),
    ("taiviet", 154),
    ("taiyo", 155),
    ("takr", 156),
    ("takri", 156),
    ("tale", 152),
    ("talu", 105),
    ("tamil", 157),
    ("taml", 157),
    ("tang", 159),
    ("tangsa", 158),
    ("tangut", 159),
    ("tavt", 154),
    ("tayo", 155),
    ("telu", 160),
    ("telugu", 160),
    ("tfng", 164),
    ("tglg", 150),
    ("thaa", 161),
    ("thaana", 161),
    ("thai", 162),
    ("tibetan", 163),
    ("tibt", 163),
    ("tifinagh", 164),
    ("tirh", 165),
    ("tirhuta", 165),
    ("tnsa", 158),
    ("todhri", 166),
    ("todr", 166),
    ("tolongsiki", 167),
    ("tols", 167),
    ("toto", 168),
    ("tulutigalari", 169),
    ("tutg", 169),
    ("ugar", 170),
    ("ugaritic", 170),
    ("vai", 171),
    ("vaii", 171),
    ("vith", 172),
    ("vithkuqi", 172),
    ("wancho", 173),
    ("wara", 174),
    ("warangciti", 174),
    ("wcho", 173),
    ("xpeo", 117),
    ("xsux", 28),
    ("yezi", 175),
    ("yezidi", 175),
    ("yi", 176),
    ("yiii", 176),
    ("zanabazarsquare", 177),
    ("zanb", 177),
    ("zinh", 59),
    ("zyyy", 26),
];
