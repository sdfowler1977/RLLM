//! LabVIEW RSRC container inventory. Reads a direct container or the largest
//! RT_RCDATA resource in a PE. Section payloads are not returned.
use super::Json;
use super::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const OPERATION: &str = "inspect_labview_artifact";
const MAGIC: &[u8] = b"RSRC\r\n";
pub(super) const SUBJECT_FORMAT: &str = "rsrc-container";
pub(super) const PROVIDER_ID: &str = "rea-rsrc-container";
const PROVIDER_NAME: &str = "REA RSRC container parser";
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const HEADER_BYTES: u64 = 32;
const LIST_HEADER_BYTES: u64 = 20;
const BLOCK_HEADER_BYTES: u64 = 12;
const SECTION_START_BYTES: u64 = 20;
const MAX_BLOCKS: u64 = 4096;
const MAX_SECTIONS_PER_BLOCK: u64 = 4096;
const MAX_TOTAL_SECTIONS: u64 = 4096;
const MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIRECTORY_VISITS: u64 = 1024;
const MAX_ENTRIES_PER_DIRECTORY: u64 = 4096;
const MAX_RESOURCE_ENTRIES: u64 = 4096;
const MAX_CONTAINERS: usize = 64;
const AGENT_RESULT_BUDGET: usize = 32768;
const RT_RCDATA: u32 = 10;
const DIRECTORY_BYTES: u64 = 16;
const ENTRY_BYTES: u64 = 8;
const DATA_ENTRY_BYTES: u64 = 16;

struct Fail {
    kind: FailKind,
    message: String,
    offset: u64,
    limit: Option<Limit>,
}

struct Limit {
    name: &'static str,
    maximum: u64,
    required: u64,
}

enum FailKind {
    Truncated,
    Malformed,
    Limit,
}

struct SectionRec {
    index: i32,
    name: Option<String>,
    stored_bytes: u64,
    decoded_bytes: Option<u64>,
    coding: &'static str,
}

struct BlockRec {
    identifier: String,
    sections: Vec<SectionRec>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Omission {
    Preset,
    Compressed,
    Decoded,
    Inflate,
}

struct Parsed {
    format_version: u16,
    file_type: String,
    creator: String,
    data_offset: u64,
    data_bytes: u64,
    info_offset: u64,
    info_bytes: u64,
    labview_version: Option<String>,
    version_coverage: &'static str,
    block_diagram: &'static str,
    front_panel: &'static str,
    program_tree: bool,
    blocks: Vec<BlockRec>,
    omissions: Vec<(Omission, u32)>,
}

struct Found {
    offset: usize,
    len: usize,
}

struct Scan {
    containers: Vec<Found>,
    complete: bool,
}

#[derive(Clone)]
struct Decoded {
    coding: &'static str,
    omission: Option<Omission>,
    decoded_bytes: Option<u64>,
    decoded: Option<Vec<u8>>,
}

struct Budget {
    decoded: u64,
    input: u64,
}

struct SectionMap {
    virtual_address: u64,
    raw_size: u64,
    raw_ptr: u64,
}

fn store() -> &'static Mutex<BTreeMap<String, Json>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, Json>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn retained_evidence_by_id(id: &str) -> Result<Json, String> {
    store()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(id)
        .cloned()
        .ok_or_else(|| format!("No retained LabVIEW Evidence {id}"))
}

pub(crate) fn retained_labview_evidence(id: &str) -> Option<Json> {
    retained_evidence_by_id(id).ok()
}

fn remember_complete(record: &Json) {
    if let Ok(id) = record.get("evidence_id").and_then(Json::text) {
        let mut map = store().lock().unwrap_or_else(|poison| poison.into_inner());
        if map.len() >= 32 && !map.contains_key(id) {
            if let Some(oldest) = map.keys().next().cloned() {
                map.remove(&oldest);
            }
        }
        map.insert(id.to_owned(), record.clone());
    }
    let _ = crate::session_db::with_current_session(|database| {
        let mut database = database.lock().unwrap_or_else(|poison| poison.into_inner());
        let _ = database.merge_evidence_bundle(vec![record.clone()], Vec::new());
    });
}

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    let path = selected_path(args)?;
    let detail = selected_detail(args)?;
    let bytes = read_artifact(&path)?;
    let digest = super::sha256(&bytes);
    let (chosen, embedded, coverage) = select_container(&path, &bytes)?;
    let mut parsed = parse_rsrc(&bytes[chosen.offset..chosen.offset + chosen.len], chosen.offset as u64).map_err(|failure| failure_error(&path, failure))?;
    let direct = chosen.offset == 0;
    let unexamined = embedded > 1 || direct || !coverage || parsed.program_tree;
    parsed.block_diagram = presence(parsed.block_diagram, unexamined);
    parsed.front_panel = presence(parsed.front_panel, unexamined);
    let limitations = limitations_for(&parsed, embedded, direct, coverage);
    let normalized = artifact_json(&path, &digest, bytes.len(), chosen.offset, embedded, &parsed, &limitations);
    let mut locations = vec![super::object(vec![
        ("kind", super::text("artifact-path")),
        ("path", super::text(&path)),
    ])];
    let end = chosen.offset.saturating_add(chosen.len);
    locations.push(super::object(vec![
        ("kind", super::text("file-offset-range")),
        ("start", super::integer(chosen.offset)),
        ("end", super::integer(end)),
    ]));
    let complete = super::evidence(
        &path,
        SUBJECT_FORMAT,
        None,
        &digest,
        PROVIDER_ID,
        PROVIDER_NAME,
        super::text("1"),
        OPERATION,
        super::parameter_copy(args, &[]),
        normalized,
        limitations,
        locations,
    );
    remember_complete(&complete);
    let complete_bytes = complete.string().len();
    let summarize = detail == Some("summary") || (detail.is_none() && complete_bytes > AGENT_RESULT_BUDGET);
    if !summarize {
        return Ok(complete);
    }
    let mut summary = summary_evidence(&path, &digest, args, &complete)?;
    if detail.is_none() {
        if let Obj(fields) = &mut summary {
            fields.insert(
                "delivery".into(),
                super::object(vec![
                    ("agent_result_budget_bytes", super::integer(AGENT_RESULT_BUDGET)),
                    ("complete_bytes", super::integer(complete_bytes)),
                    ("reason", super::text("agent_result_budget")),
                    ("selected", super::text("summary")),
                ]),
            );
        }
    }
    Ok(summary)
}

fn selected_path(args: &Json) -> Result<String, String> {
    let Obj(fields) = args else {
        return Err(input_error("arguments must be an object", "invalid_format"));
    };
    for key in fields.keys() {
        if key != "path" && key != "detail" {
            return Err(input_error(&format!("{key} is not an argument of {OPERATION}"), "invalid_value"));
        }
    }
    let path = super::field_text(args, "path").map_err(|_| input_error("path is required", "missing_argument"))?;
    if path.is_empty() {
        return Err(input_error("path is required", "missing_argument"));
    }
    if path.contains('\0') {
        return Err(input_error("path must not contain NUL", "invalid_format"));
    }
    if !absolute_path(path) {
        return Err(input_error("must be an absolute local filesystem path", "invalid_format"));
    }
    Ok(path.to_owned())
}

fn selected_detail(args: &Json) -> Result<Option<&str>, String> {
    match args.get("detail") {
        Err(_) => Ok(None),
        Ok(Str(value)) if value == "complete" || value == "summary" => Ok(Some(value.as_str())),
        Ok(_) => Err(input_error("detail must be complete or summary", "invalid_value")),
    }
}

fn absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return true;
    }
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
}

fn read_artifact(path: &str) -> Result<Vec<u8>, String> {
    let candidate = Path::new(path);
    let meta = match fs::symlink_metadata(candidate) {
        Ok(meta) => meta,
        Err(error) => return Err(input_error(&format!("{path}: {error}"), "invalid_value")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(input_error(&format!("Selected file is not a regular file: {path}"), "invalid_value"));
    }
    if meta.len() > MAX_BYTES {
        return Err(size_limit(path));
    }
    let bytes = match fs::read(candidate) {
        Ok(bytes) => bytes,
        Err(error) => return Err(input_error(&format!("{path}: {error}"), "invalid_value")),
    };
    if bytes.len() as u64 > MAX_BYTES {
        return Err(size_limit(path));
    }
    Ok(bytes)
}

fn select_container(path: &str, bytes: &[u8]) -> Result<(Found, usize, bool), String> {
    if bytes.starts_with(MAGIC) {
        return Ok((Found { offset: 0, len: bytes.len() }, 1, true));
    }
    let scan = find_embedded(bytes).map_err(|failure| failure_error(path, failure))?;
    if scan.containers.is_empty() {
        let message = if scan.complete {
            "The selected file is not a LabVIEW RSRC container and carries no embedded RSRC resource."
        } else {
            "No embedded RSRC container was located, but part of the PE resource tree could not be read, so one may still be present. The tree is malformed or points outside the file-backed resource span."
        };
        return Err(input_error(message, "invalid_format"));
    }
    let mut chosen = 0usize;
    for (index, container) in scan.containers.iter().enumerate().skip(1) {
        if container.len > scan.containers[chosen].len {
            chosen = index;
        }
    }
    let count = scan.containers.len();
    let complete = scan.complete;
    let Some(container) = scan.containers.into_iter().nth(chosen) else {
        return Err(input_error("The selected file is not a LabVIEW RSRC container and carries no embedded RSRC resource.", "invalid_format"));
    };
    Ok((container, count, complete))
}

fn presence(observed: &'static str, unexamined: bool) -> &'static str {
    if observed == "present" {
        "present"
    } else if unexamined {
        "unknown"
    } else {
        "absent"
    }
}

fn limitations_for(parsed: &Parsed, embedded: usize, direct: bool, coverage: bool) -> Vec<String> {
    let mut lines = vec!["Stored section bytes are inventoried; only zlib-coded sections are decoded, and no section payload is returned.".to_string()];
    if embedded > 1 {
        lines.push(format!("The file carries {embedded} embedded RSRC containers; only the largest was inventoried, and the others were not examined."));
    }
    if direct {
        lines.push("The selected file is a direct RSRC container: this reader cannot establish from its content whether it is a VI, a control, or an .llb archive whose member VIs were not opened.".to_string());
    }
    if !coverage {
        lines.push("Part of the PE resource tree could not be examined, so heap presence is unknown for that content.".to_string());
    }
    for (reason, count) in &parsed.omissions {
        lines.push(omission_sentence(*reason, *count));
    }
    if parsed.version_coverage == "unknown" {
        lines.push("The container has a vers section whose content could not be decoded, so the version is unknown rather than absent.".to_string());
    }
    if parsed.program_tree {
        lines.push("The inspected container carries an embedded program tree (LVzp) that this reader does not decode.".to_string());
    }
    lines.push(match parsed.block_diagram {
        "absent" => "The inspected container has no block-diagram heap block (BDH*); source-level block diagrams are not present in that container.".to_string(),
        "unknown" => "No block-diagram heap block (BDH*) was found in the inspected container, and unexamined content could still hold one, so diagram presence is unknown.".to_string(),
        _ => String::new(),
    });
    lines.push(match parsed.front_panel {
        "absent" => "The inspected container has no front-panel heap block (FPH*); front-panel object details are not present in that container.".to_string(),
        "unknown" => "No front-panel heap block (FPH*) was found in the inspected container, and unexamined content could still hold one, so front-panel presence is unknown.".to_string(),
        _ => String::new(),
    });
    lines.retain(|line| !line.is_empty());
    lines
}

fn omission_sentence(reason: Omission, count: u32) -> String {
    let sections = if count == 1 { "1 zlib section".to_string() } else { format!("{count} zlib sections") };
    let verb = if count == 1 { "was" } else { "were" };
    let declares = if count == 1 { "declares" } else { "declare" };
    let carries = if count == 1 { "carries" } else { "carry" };
    let does = if count == 1 { "does" } else { "do" };
    let it = if count == 1 { "it was" } else { "they were" };
    match reason {
        Omission::Preset => format!("{sections} {declares} a zlib preset dictionary (FDICT) that the container does not supply, so {it} not decoded."),
        Omission::Compressed => format!("{sections} {verb} not decoded because the container reached its fixed {MAX_COMPRESSED_BYTES}-byte compressed-input allowance. This release has no override; the stored bytes are inventoried but not decoded."),
        Omission::Decoded => format!("{sections} {verb} not decoded because the container reached its fixed {MAX_DECODED_BYTES}-byte decoded-output allowance. This release has no override; the stored bytes are inventoried but not decoded."),
        Omission::Inflate => format!("{sections} {carries} a zlib header but {does} not inflate to the declared length, so {it} not decoded."),
    }
}

fn artifact_json(path: &str, digest: &str, file_bytes: usize, file_offset: usize, embedded: usize, parsed: &Parsed, limitations: &[String]) -> Json {
    let blocks = Arr(parsed.blocks.iter().map(|block| {
        super::object(vec![
            ("identifier", super::text(&block.identifier)),
            ("sections", Arr(block.sections.iter().map(section_json).collect())),
        ])
    }).collect());
    super::object(vec![
        ("artifact", super::object(vec![
            ("bytes", super::integer(file_bytes)),
            ("path", super::text(path)),
            ("sha256", super::text(digest)),
        ])),
        ("block_diagram", super::text(parsed.block_diagram)),
        ("blocks", blocks),
        ("container", super::object(vec![
            ("creator", super::text(&parsed.creator)),
            ("data_bytes", num_u64(parsed.data_bytes)),
            ("data_offset", num_u64(parsed.data_offset)),
            ("embedded_containers", super::integer(embedded)),
            ("file_offset", super::integer(file_offset)),
            ("file_type", super::text(&parsed.file_type)),
            ("format_version", super::integer(parsed.format_version as usize)),
            ("info_bytes", num_u64(parsed.info_bytes)),
            ("info_offset", num_u64(parsed.info_offset)),
            ("kind", super::text(if file_offset == 0 { "rsrc" } else { "pe-rcdata-rsrc" })),
        ])),
        ("front_panel", super::text(parsed.front_panel)),
        ("labview_version", parsed.labview_version.as_deref().map(super::text).unwrap_or(Null)),
        ("limitations", super::strings(limitations.iter().cloned())),
        ("version_coverage", super::text(parsed.version_coverage)),
    ])
}

fn section_json(section: &SectionRec) -> Json {
    super::object(vec![
        ("coding", super::text(section.coding)),
        ("decoded_bytes", section.decoded_bytes.map(num_u64).unwrap_or(Null)),
        ("index", Num(section.index.to_string())),
        ("name", section.name.as_deref().map(super::text).unwrap_or(Null)),
        ("stored_bytes", num_u64(section.stored_bytes)),
    ])
}

fn summary_evidence(path: &str, digest: &str, args: &Json, complete: &Json) -> Result<Json, String> {
    let evidence_id = complete.get("evidence_id")?.text()?.to_owned();
    let parent_digest = evidence_id.trim_start_matches("ev_").to_owned();
    let report = complete.get("normalized_result")?;
    let limitations = string_list(report.get("limitations").unwrap_or(&Arr(Vec::new())));
    let blocks = report.get("blocks")?.array()?;
    let section_count: usize = blocks.iter().map(|block| block.get("sections").and_then(Json::array).map(|items| items.len()).unwrap_or(0)).sum();
    let facts = super::object(vec![
        ("artifact", report.get("artifact")?.clone()),
        ("block_count", super::integer(blocks.len())),
        ("block_diagram", report.get("block_diagram")?.clone()),
        ("container", report.get("container")?.clone()),
        ("front_panel", report.get("front_panel")?.clone()),
        ("labview_version", report.get("labview_version")?.clone()),
        ("section_count", super::integer(section_count)),
        ("version_coverage", report.get("version_coverage")?.clone()),
    ]);
    let artifact = report.get("artifact")?;
    let short = super::object(vec![
        ("path", artifact.get("path")?.clone()),
        ("sha256", artifact.get("sha256")?.clone()),
    ]);
    let body = super::object(vec![
        ("artifact", short.clone()),
        ("coverage", coverage_complete(blocks.len())),
        ("kind", super::text("summary")),
        ("limitations", super::strings(limitations.clone())),
        ("parent_digest", super::text(&parent_digest)),
        ("parent_evidence_id", super::text(&evidence_id)),
        ("parent_operation", super::text(OPERATION)),
        ("summary", facts),
        ("unknowns", Arr(Vec::new())),
        ("view", super::object(vec![("kind", super::text("summary"))])),
    ]);
    let view_digest = super::sha256(super::canonical_string(&body).as_bytes());
    let mut normalized = body;
    if let Obj(fields) = &mut normalized {
        fields.insert("view_digest".into(), super::text(&view_digest));
    }
    let locations = vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(path))])];
    Ok(super::evidence(
        path,
        SUBJECT_FORMAT,
        None,
        digest,
        PROVIDER_ID,
        PROVIDER_NAME,
        super::text("1"),
        OPERATION,
        super::parameter_copy(args, &[]),
        normalized,
        limitations,
        locations,
    ))
}

fn coverage_complete(total: usize) -> Json {
    super::object(vec![
        ("examined", super::integer(total)),
        ("exhausted", Bool(true)),
        ("next_offset", Null),
        ("status", super::text("complete-within-view")),
        ("total", super::integer(total)),
    ])
}

fn string_list(value: &Json) -> Vec<String> {
    value.array().map(|items| items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()).unwrap_or_default()
}

fn parse_rsrc(bytes: &[u8], origin: u64) -> Result<Parsed, Fail> {
    if (bytes.len() as u64) < HEADER_BYTES || !bytes.starts_with(MAGIC) {
        return Err(fail_at(FailKind::Malformed, "not an RSRC container", origin, 0));
    }
    let format_version = u16_be(bytes, 6)?;
    let file_type = latin1(&bytes[8..12]);
    let creator = latin1(&bytes[12..16]);
    let info_offset = u32_be(bytes, 16)?;
    let info_bytes = u32_be(bytes, 20)?;
    let data_offset = u32_be(bytes, 24)?;
    let data_bytes = u32_be(bytes, 28)?;
    let file_len = bytes.len() as u64;
    if !inside(data_offset, data_bytes, file_len) || !inside(info_offset, info_bytes, file_len) {
        return Err(fail_at(FailKind::Truncated, "RSRC data or info range exceeds the file", origin, info_offset));
    }
    if data_offset < HEADER_BYTES {
        return Err(fail_at(FailKind::Malformed, "RSRC data section overlaps the fixed header", origin, 24));
    }
    if data_bytes > 0 && data_offset < info_offset.saturating_add(info_bytes) && info_offset < data_offset.saturating_add(data_bytes) {
        return Err(fail_at(FailKind::Malformed, "RSRC data and info sections overlap", origin, 24));
    }
    if info_bytes < HEADER_BYTES + LIST_HEADER_BYTES || info_offset < HEADER_BYTES {
        return Err(fail_at(FailKind::Truncated, "RSRC info section is too small", origin, info_offset));
    }
    let info_end = info_offset + info_bytes;
    let data_end = data_offset + data_bytes;
    let block_info_offset = u32_be(bytes, (info_offset + 44) as usize)?;
    if block_info_offset < HEADER_BYTES + LIST_HEADER_BYTES {
        return Err(fail_at(FailKind::Malformed, "RSRC block-info offset overlaps its header", origin, info_offset + 44));
    }
    let block_info = info_offset + block_info_offset;
    if !inside(block_info, 4, info_end) {
        return Err(fail_at(FailKind::Truncated, "RSRC block-info list is outside the info section", origin, block_info));
    }
    let block_info_bytes = u32_be(bytes, (info_offset + 48) as usize)?;
    if block_info_bytes < 4 {
        return Err(fail_at(FailKind::Truncated, "RSRC block-info list declares no records", origin, info_offset + 48));
    }
    let list_end = (info_offset + block_info_bytes).min(info_end);
    let block_count = u64::from(u32_be(bytes, block_info as usize)?).saturating_add(1);
    let headers_at = block_info + 4;
    let headers_span = checked_mul(block_count, BLOCK_HEADER_BYTES).ok_or_else(|| fail_at(FailKind::Truncated, "truncated RSRC block headers", origin, headers_at))?;
    if !inside(headers_at, headers_span, list_end) {
        return Err(fail_at(FailKind::Truncated, "truncated RSRC block headers", origin, headers_at));
    }
    if block_count > MAX_BLOCKS {
        return Err(limit_fail("labview_rsrc_blocks", MAX_BLOCKS, block_count, "RSRC block count exceeds the supported bound", origin + block_info));
    }
    let headers_end = headers_at + headers_span;
    let mut plans = Vec::with_capacity(block_count as usize);
    let mut total_sections = 0u64;
    let mut names_base = block_info;
    for index in 0..block_count {
        let header_at = headers_at + index * BLOCK_HEADER_BYTES;
        let identifier = latin1(&bytes[header_at as usize..header_at as usize + 4]);
        let section_count = u64::from(u32_be(bytes, header_at as usize + 4)?).saturating_add(1);
        let starts_at = block_info + u32_be(bytes, header_at as usize + 8)?;
        if starts_at < headers_end {
            return Err(fail_field(FailKind::Malformed, "RSRC section-start table overlaps the block headers", origin, header_at + 8, &identifier));
        }
        let table_bytes = checked_mul(section_count, SECTION_START_BYTES).ok_or_else(|| fail_field(FailKind::Truncated, "truncated RSRC section starts", origin, starts_at, &identifier))?;
        if !inside(starts_at, table_bytes, list_end) {
            return Err(fail_field(FailKind::Truncated, "truncated RSRC section starts", origin, starts_at, &identifier));
        }
        if section_count > MAX_SECTIONS_PER_BLOCK {
            return Err(limit_fail("labview_rsrc_sections_per_block", MAX_SECTIONS_PER_BLOCK, section_count, "RSRC section count exceeds the supported bound", origin + header_at + 4));
        }
        total_sections = total_sections.saturating_add(section_count);
        if total_sections > MAX_TOTAL_SECTIONS {
            return Err(limit_fail("labview_rsrc_total_sections", MAX_TOTAL_SECTIONS, total_sections, "RSRC total section count exceeds the supported bound", origin + header_at + 4));
        }
        names_base = names_base.max(starts_at + table_bytes);
        plans.push((identifier, section_count, starts_at));
    }
    if names_base > list_end {
        return Err(fail_at(FailKind::Truncated, "RSRC section-name list exceeds the declared list", origin, names_base));
    }
    let mut budget = Budget { decoded: MAX_DECODED_BYTES, input: MAX_COMPRESSED_BYTES };
    let mut cache: HashMap<String, Decoded> = HashMap::new();
    let mut omissions = Vec::new();
    let mut version_sections = Vec::new();
    let mut saw_version = false;
    let mut blocks = Vec::with_capacity(plans.len());
    for (identifier, section_count, starts_at) in plans {
        let mut sections = Vec::with_capacity(section_count as usize);
        for index in 0..section_count {
            let at = starts_at + index * SECTION_START_BYTES;
            let declared_index = i32_be(bytes, at as usize)?;
            let name_offset = u32_be(bytes, at as usize + 4)?;
            let section_offset = u32_be(bytes, at as usize + 12)?;
            let section_at = data_offset + section_offset;
            if !inside(section_at, 4, data_end) {
                return Err(fail_field(FailKind::Truncated, "truncated RSRC section data header", origin, section_at, &identifier));
            }
            let stored_bytes = u32_be(bytes, section_at as usize)?;
            if !inside(section_at + 4, stored_bytes, data_end) {
                return Err(fail_field(FailKind::Truncated, "RSRC section data exceeds the container's data section", origin, section_at, &identifier));
            }
            let stored = &bytes[section_at as usize + 4..section_at as usize + 4 + stored_bytes as usize];
            let key = format!("{identifier}:{section_offset}");
            let decoded = decode_section(&identifier, stored, &mut budget, &key, &mut cache);
            if let Some(reason) = decoded.omission {
                note_omission(&mut omissions, reason);
            }
            if identifier == "vers" {
                saw_version = true;
                if decoded.coding == "none" {
                    version_sections.push(stored.to_vec());
                } else if decoded.coding == "zlib" {
                    if let Some(payload) = &decoded.decoded {
                        version_sections.push(payload.clone());
                    }
                }
            }
            let name = section_name(bytes, names_base, name_offset, info_end).map_err(|mut failure| {
                failure.offset = failure.offset.saturating_add(origin);
                failure
            })?;
            sections.push(SectionRec {
                index: declared_index,
                name,
                stored_bytes,
                decoded_bytes: decoded.decoded_bytes,
                coding: decoded.coding,
            });
        }
        blocks.push(BlockRec { identifier, sections });
    }
    let labview_version = version_sections.iter().find_map(|content| decode_version(content));
    let version_coverage = if labview_version.is_some() {
        "observed"
    } else if saw_version {
        "unknown"
    } else {
        "absent"
    };
    let mut block_diagram = "absent";
    let mut front_panel = "absent";
    let mut program_tree = false;
    for block in &blocks {
        if block.identifier.starts_with("BDH") {
            block_diagram = "present";
        } else if block.identifier.starts_with("FPH") {
            front_panel = "present";
        }
        if block.identifier == "LVzp" {
            program_tree = true;
        }
    }
    Ok(Parsed {
        format_version,
        file_type,
        creator,
        data_offset,
        data_bytes,
        info_offset,
        info_bytes,
        labview_version,
        version_coverage,
        block_diagram,
        front_panel,
        program_tree,
        blocks,
        omissions,
    })
}

fn decode_section(identifier: &str, stored: &[u8], budget: &mut Budget, key: &str, cache: &mut HashMap<String, Decoded>) -> Decoded {
    if let Some(cached) = cache.get(key) {
        return cached.clone();
    }
    let value = decode_fresh(identifier, stored, budget);
    cache.insert(key.to_owned(), value.clone());
    value
}

fn decode_fresh(identifier: &str, stored: &[u8], budget: &mut Budget) -> Decoded {
    if identifier == "LVzp" {
        return Decoded { coding: "xor", omission: None, decoded_bytes: None, decoded: None };
    }
    if stored.len() < 6 {
        return Decoded { coding: "none", omission: None, decoded_bytes: None, decoded: None };
    }
    let declared = u32::from_be_bytes([stored[0], stored[1], stored[2], stored[3]]) as u64;
    let Some(header) = zlib_header(stored[4], stored[5]) else {
        return Decoded { coding: "none", omission: None, decoded_bytes: None, decoded: None };
    };
    if header {
        return Decoded { coding: "unknown", omission: Some(Omission::Preset), decoded_bytes: None, decoded: None };
    }
    let stored_len = stored.len() as u64;
    if stored_len > budget.input {
        return Decoded { coding: "unknown", omission: Some(Omission::Compressed), decoded_bytes: None, decoded: None };
    }
    if declared > budget.decoded {
        return Decoded { coding: "unknown", omission: Some(Omission::Decoded), decoded_bytes: None, decoded: None };
    }
    budget.input -= stored_len;
    budget.decoded -= declared;
    let limit = declared.max(1) as usize;
    match super::compression::inflate_auto(&stored[4..], declared as usize, limit) {
        Ok(decoded) if decoded.len() as u64 == declared => Decoded {
            coding: "zlib",
            omission: None,
            decoded_bytes: Some(declared),
            decoded: (identifier == "vers").then_some(decoded),
        },
        _ => Decoded { coding: "unknown", omission: Some(Omission::Inflate), decoded_bytes: None, decoded: None },
    }
}

fn zlib_header(cmf: u8, flg: u8) -> Option<bool> {
    if cmf & 0x0f != 8 || cmf >> 4 > 7 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return None;
    }
    Some(flg & 0x20 != 0)
}

fn decode_version(content: &[u8]) -> Option<String> {
    if content.len() < 4 {
        return None;
    }
    let major_high = content[0] >> 4;
    let major_low = content[0] & 0x0f;
    let minor = content[1] >> 4;
    if major_high > 9 || major_low > 9 || minor > 9 {
        return None;
    }
    Some(format!("{}.{}", u16::from(major_high) * 10 + u16::from(major_low), minor))
}

fn section_name(bytes: &[u8], names_base: u64, name_offset: u64, info_end: u64) -> Result<Option<String>, Fail> {
    if name_offset == 0xffff_ffff {
        return Ok(None);
    }
    let at = names_base + name_offset;
    if !inside(at, 1, info_end) {
        return Err(fail_at(FailKind::Truncated, "RSRC section name leaves the info section", 0, at));
    }
    let length = u64::from(bytes[at as usize]);
    if !inside(at + 1, length, info_end) {
        return Err(fail_at(FailKind::Truncated, "RSRC section name exceeds the info section", 0, at));
    }
    Ok(Some(latin1(&bytes[at as usize + 1..at as usize + 1 + length as usize])))
}

fn note_omission(omissions: &mut Vec<(Omission, u32)>, reason: Omission) {
    if let Some(slot) = omissions.iter_mut().find(|(kind, _)| *kind == reason) {
        slot.1 = slot.1.saturating_add(1);
    } else {
        omissions.push((reason, 1));
    }
}

fn find_embedded(bytes: &[u8]) -> Result<Scan, Fail> {
    let declared = declares_pe(bytes);
    let layout = match read_layout(bytes) {
        Layout::NotPe => return Ok(Scan { containers: Vec::new(), complete: true }),
        Layout::Failed => return Ok(Scan { containers: Vec::new(), complete: !declared }),
        Layout::Ready(layout) => layout,
    };
    if layout.rva == 0 {
        return Ok(Scan { containers: Vec::new(), complete: true });
    }
    if layout.size < DIRECTORY_BYTES {
        return Ok(Scan { containers: Vec::new(), complete: false });
    }
    let mut walk = Walk {
        bytes,
        root: layout.rva,
        size: layout.size,
        sections: &layout.sections,
        found: Vec::new(),
        seen: BTreeSet::new(),
        visited: BTreeSet::new(),
        visits: 0,
        entries: 0,
        complete: true,
    };
    walk.visit(0, 0)?;
    Ok(Scan { containers: walk.found, complete: walk.complete })
}

struct LayoutReady {
    rva: u64,
    size: u64,
    sections: Vec<SectionMap>,
}

enum Layout {
    NotPe,
    Failed,
    Ready(LayoutReady),
}

struct Walk<'a> {
    bytes: &'a [u8],
    root: u64,
    size: u64,
    sections: &'a [SectionMap],
    found: Vec<Found>,
    seen: BTreeSet<(usize, usize)>,
    visited: BTreeSet<u64>,
    visits: u64,
    entries: u64,
    complete: bool,
}

impl Walk<'_> {
    fn visit(&mut self, relative: u64, depth: u32) -> Result<(), Fail> {
        if depth > 3 {
            self.complete = false;
            return Ok(());
        }
        if !self.visited.insert(relative) {
            return Ok(());
        }
        self.visits += 1;
        if self.visits > MAX_DIRECTORY_VISITS {
            return Err(limit_fail("pe_resource_directory_visits", MAX_DIRECTORY_VISITS, self.visits, "The PE resource-directory walk exceeded its visit allowance", relative));
        }
        let Some(directory) = self.metadata(relative, DIRECTORY_BYTES) else {
            self.complete = false;
            return Ok(());
        };
        let named = u16_le(self.bytes, directory + 12).unwrap_or(0) as u64;
        let ids = u16_le(self.bytes, directory + 14).unwrap_or(0) as u64;
        let entry_count = named + ids;
        let rows_at = relative + DIRECTORY_BYTES;
        let rows_len = entry_count.saturating_mul(ENTRY_BYTES);
        let Some(rows) = self.metadata(rows_at, rows_len) else {
            self.complete = false;
            return Ok(());
        };
        if entry_count > MAX_ENTRIES_PER_DIRECTORY {
            return Err(limit_fail("pe_resource_directory_entries", MAX_ENTRIES_PER_DIRECTORY, entry_count, "A PE resource directory exceeds its entry allowance", rows_at));
        }
        self.entries = self.entries.saturating_add(entry_count);
        if self.entries > MAX_RESOURCE_ENTRIES {
            return Err(limit_fail("pe_resource_entries", MAX_RESOURCE_ENTRIES, self.entries, "The PE resource walk exceeded its total entry allowance", rows_at));
        }
        for index in 0..entry_count {
            let at = rows + (index * ENTRY_BYTES) as usize;
            let identity = u32_le(self.bytes, at).unwrap_or(0);
            let target = u32_le(self.bytes, at + 4).unwrap_or(0);
            if depth == 0 && (identity & 0x8000_0000 != 0 || identity != RT_RCDATA) {
                continue;
            }
            if target & 0x8000_0000 != 0 {
                self.visit(u64::from(target & 0x7fff_ffff), depth + 1)?;
                continue;
            }
            let Some(data_entry) = self.metadata(u64::from(target), DATA_ENTRY_BYTES) else {
                self.complete = false;
                continue;
            };
            let rva = u32_le(self.bytes, data_entry).unwrap_or(0) as u64;
            let size = u32_le(self.bytes, data_entry + 4).unwrap_or(0) as u64;
            if size < MAGIC.len() as u64 {
                continue;
            }
            let Some(data_offset) = map_rva(self.bytes.len(), self.sections, rva, size) else {
                self.complete = false;
                continue;
            };
            if self.bytes.get(data_offset..data_offset + MAGIC.len()) != Some(MAGIC) {
                continue;
            }
            let len = size as usize;
            if !self.seen.insert((data_offset, len)) {
                continue;
            }
            self.found.push(Found { offset: data_offset, len });
            if self.found.len() > MAX_CONTAINERS {
                return Err(limit_fail(
                    "pe_embedded_rsrc_containers",
                    MAX_CONTAINERS as u64,
                    self.found.len() as u64,
                    "The file carries more embedded RSRC containers than the inspection allowance admits",
                    data_offset as u64,
                ));
            }
        }
        Ok(())
    }

    fn metadata(&self, relative: u64, length: u64) -> Option<usize> {
        if relative.checked_add(length).is_none_or(|end| end > self.size) {
            return None;
        }
        if length == 0 {
            return Some(0);
        }
        map_rva(self.bytes.len(), self.sections, self.root.checked_add(relative)?, length)
    }
}

fn read_layout(bytes: &[u8]) -> Layout {
    if !declares_pe(bytes) {
        return Layout::NotPe;
    }
    let lfanew = u32_le(bytes, 0x3c).unwrap_or(0) as u64;
    let coff = lfanew + 4;
    let sections = u16_le(bytes, (coff + 2) as usize).unwrap_or(0) as u64;
    let optional_size = u16_le(bytes, (coff + 16) as usize).unwrap_or(0) as u64;
    let optional = coff + 20;
    if optional.checked_add(optional_size).is_none_or(|end| end > bytes.len() as u64) {
        return Layout::Failed;
    }
    let magic = u16_le(bytes, optional as usize).unwrap_or(0);
    let (count_at, dir_at) = match magic {
        0x10b => (92u64, 96u64),
        0x20b => (108u64, 112u64),
        _ => return Layout::Failed,
    };
    if count_at.saturating_add(4) > optional_size || dir_at.saturating_add(8 * 3) > optional_size {
        return Layout::Failed;
    }
    let directory_count = u32_le(bytes, (optional + count_at) as usize).unwrap_or(0) as u64;
    let (rva, size) = if directory_count <= 2 {
        (0, 0)
    } else if dir_at.saturating_add(16 + 8) > optional_size {
        return Layout::Failed;
    } else {
        let resource = optional + dir_at + 16;
        (u32_le(bytes, resource as usize).unwrap_or(0) as u64, u32_le(bytes, resource as usize + 4).unwrap_or(0) as u64)
    };
    let table = optional + optional_size;
    let table_bytes = match sections.checked_mul(40) {
        Some(value) => value,
        None => return Layout::Failed,
    };
    if table.checked_add(table_bytes).is_none_or(|end| end > bytes.len() as u64) {
        return Layout::Failed;
    }
    let mut mapped = Vec::with_capacity(sections as usize);
    for index in 0..sections {
        let at = (table + index * 40) as usize;
        mapped.push(SectionMap {
            virtual_address: u32_le(bytes, at + 12).unwrap_or(0) as u64,
            raw_size: u32_le(bytes, at + 16).unwrap_or(0) as u64,
            raw_ptr: u32_le(bytes, at + 20).unwrap_or(0) as u64,
        });
    }
    Layout::Ready(LayoutReady { rva, size, sections: mapped })
}

fn declares_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let lfanew = u32_le(bytes, 0x3c).unwrap_or(0) as usize;
    bytes.get(lfanew..lfanew.saturating_add(4)) == Some(b"PE\0\0")
}

fn map_rva(file_len: usize, sections: &[SectionMap], rva: u64, length: u64) -> Option<usize> {
    if length == 0 {
        return None;
    }
    let file_len = file_len as u64;
    for section in sections {
        if section.raw_ptr > file_len || rva < section.virtual_address {
            continue;
        }
        let backed = section.raw_size.min(file_len - section.raw_ptr);
        let delta = rva - section.virtual_address;
        if delta >= backed || length > backed - delta {
            continue;
        }
        let file_off = section.raw_ptr + delta;
        if file_off.checked_add(length).is_none_or(|end| end > file_len) {
            continue;
        }
        return usize::try_from(file_off).ok();
    }
    None
}

fn fail_at(kind: FailKind, message: &str, origin: u64, offset: u64) -> Fail {
    Fail { kind, message: message.to_owned(), offset: origin.saturating_add(offset), limit: None }
}

fn fail_field(kind: FailKind, message: &str, origin: u64, offset: u64, field: &str) -> Fail {
    Fail {
        kind,
        message: format!("{message} ({field})"),
        offset: origin.saturating_add(offset),
        limit: None,
    }
}

fn limit_fail(name: &'static str, maximum: u64, required: u64, message: &str, offset: u64) -> Fail {
    Fail {
        kind: FailKind::Limit,
        message: message.to_owned(),
        offset,
        limit: Some(Limit { name, maximum, required }),
    }
}

fn failure_error(path: &str, failure: Fail) -> String {
    if let Some(limit) = failure.limit {
        return limit_error(path, &failure.message, failure.offset, limit);
    }
    let reason = match failure.kind {
        FailKind::Truncated => "truncated",
        _ => "invalid_format",
    };
    let message = format!("{} at file offset {}", failure.message, failure.offset);
    input_error(&message, reason)
}

fn input_error(message: &str, reason: &str) -> String {
    crate::evidence_bundle::admission::invalid_input(
        OPERATION,
        message,
        vec![crate::evidence_bundle::admission::issue(
            crate::evidence_bundle::admission::text_path(&["path"]),
            reason,
            Some(message),
            None,
            None,
        )],
        None,
    )
}

fn size_limit(path: &str) -> String {
    let message = format!("The selected artifact exceeds the {MAX_BYTES}-byte LabVIEW input allowance: {path}");
    limit_error(path, &message, 0, Limit { name: "labview_input_bytes", maximum: MAX_BYTES, required: MAX_BYTES.saturating_add(1) })
}

fn limit_error(path: &str, message: &str, offset: u64, limit: Limit) -> String {
    let allowance = allowance_name(limit.name);
    let unit = if limit.name == "labview_input_bytes" { "bytes" } else { "entries" };
    let remediation = format!("{allowance} is a fixed allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Select another complete input within the allowance when that preserves the needed observation. Repeating the unchanged request fails the same way. The allowance is {} {unit}; this release has no runtime override.", limit.maximum);
    let details = super::object(vec![
        ("operation", super::text(OPERATION)),
        ("path", super::text(path)),
        ("reason", super::text(message)),
        ("reported_limits", super::object(vec![
            ("maximum", num_u64(limit.maximum)),
            ("offset", num_u64(offset)),
            ("required", num_u64(limit.required)),
        ])),
        ("resource", super::text(if unit == "bytes" { "input" } else { "capacity" })),
        ("refusal", super::object(vec![
            ("allowance", super::text(allowance)),
            ("allowance_kind", super::text("parser")),
            ("kind", super::text("fixed_ceiling")),
            ("limit", num_u64(limit.maximum)),
            ("operation", super::text(OPERATION)),
            ("unit", super::text(unit)),
        ])),
    ]);
    crate::evidence_bundle::admission::envelope("resource_constraint", "resource_constraint", message, false, &remediation, None, Some(details))
}

fn allowance_name(name: &str) -> &'static str {
    match name {
        "labview_rsrc_blocks" => "The LabVIEW RSRC block allowance",
        "labview_rsrc_sections_per_block" => "The LabVIEW RSRC per-block section allowance",
        "labview_rsrc_total_sections" => "The LabVIEW RSRC total section allowance",
        "pe_resource_directory_visits" => "The PE resource-directory walk allowance",
        "pe_resource_directory_entries" => "The PE resource-directory entry allowance",
        "pe_resource_entries" => "The PE resource entry allowance",
        "pe_embedded_rsrc_containers" => "The embedded RSRC container allowance",
        "labview_input_bytes" => "The 256 MiB LabVIEW artifact input allowance",
        _ => "The LabVIEW inspection allowance",
    }
}

fn inside(offset: u64, length: u64, total: u64) -> bool {
    offset.checked_add(length).is_some_and(|end| end <= total)
}

fn checked_mul(left: u64, right: u64) -> Option<u64> {
    left.checked_mul(right)
}

fn u16_be(bytes: &[u8], at: usize) -> Result<u16, Fail> {
    let raw = bytes.get(at..at + 2).ok_or_else(|| fail_at(FailKind::Truncated, "truncated RSRC field", 0, at as u64))?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn u32_be(bytes: &[u8], at: usize) -> Result<u64, Fail> {
    let raw = bytes.get(at..at + 4).ok_or_else(|| fail_at(FailKind::Truncated, "truncated RSRC field", 0, at as u64))?;
    Ok(u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])))
}

fn i32_be(bytes: &[u8], at: usize) -> Result<i32, Fail> {
    Ok(u32_be(bytes, at)? as i32)
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let raw = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn num_u64(value: u64) -> Json {
    Num(value.to_string())
}
