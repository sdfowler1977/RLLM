//! Recover sources from source maps, split bundle module tables, and report
//! static structure for a local application or retained page scripts.
//! Bytes are read from the caller-supplied path or a loopback debug endpoint. Page script is not executed.
use super::{Json, Json::*};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[
    "analyze_javascript_application",
    "analyze_web_bundle",
    "beautify_javascript",
    "deobfuscate_javascript",
];

const MAX_JSON: usize = 32 * 1024 * 1024;
const MAX_SCRIPT: usize = 16 * 1024 * 1024;
const MAX_FILES: usize = 1024;
const MAX_TEXT: usize = 32 * 1024 * 1024;
const MAX_MODULES: usize = 4096;
const MAX_MAPPINGS: usize = 20_000;
const MAX_TOKENS: usize = 2_000_000;
const MAX_DIR_DEPTH: usize = 32;
const MAX_STMT_DEPTH: u32 = 64;
const MAX_TEMPLATE_DEPTH: u32 = 32;
const MAX_COMMAND_TIMEOUT_MS: i64 = 120_000;
const MAX_DISCOVERY_TIMEOUT_MS: i64 = 120_000;
const MAX_FETCH_TIMEOUT_MS: i64 = 120_000;
const MAX_OBSERVATION_MS: i64 = 10_000;
const OBSERVATION_SCHEMA_MAX: i64 = 9_007_199_254_740_991;
const MAX_ANALYSIS_TIMEOUT_MS: i64 = 604_800_000;

pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    match tool {
        "analyze_javascript_application" => {
            if let Some(input) = optional_str(args, "input_path") {
                let root = PathBuf::from(input);
                if root.is_file() {
                    let lower = input.to_ascii_lowercase();
                    if !lower.ends_with(".asar") {
                        let path = input.replace('\\', "/");
                        let reason = "JavaScript application analysis accepts only a directory or an .asar file";
                        let message = format!("Unsupported target for analyze_javascript_application at {path}: {reason}");
                        let remediation = "Select an extracted application directory, an app bundle, or an .asar file such as Contents/Resources/app.asar.";
                        return Err(crate::evidence_bundle::admission::envelope(
                            "unsupported_target",
                            "unsupported_target",
                            &message,
                            false,
                            remediation,
                            None,
                            Some(obj(vec![
                                ("operation", js("analyze_javascript_application")),
                                ("path", js(&path)),
                                ("reason", js(reason)),
                            ])),
                        ));
                    }
                }
            }
            let result = analyze_application(args)?;
            let identity = obj(vec![("kind", js("file")), ("sha256", result.get("root_artifact_sha256")?.clone()), ("selection", Null), ("format", result.get("format")?.clone()), ("architecture", Null)]);
            let subject = obj(vec![("identity", identity), ("name", js(Path::new(required_str(args, "input_path")?).file_name().and_then(|name| name.to_str()).unwrap_or("application"))), ("local_path", result.get("input_path")?.clone())]);
            crate::desktop_app::evidence_envelope_with_metadata(
                tool, args.clone(), subject, result, "derived", "shipped-artifact", Vec::new(), Vec::new(), Vec::new(), Null,
                "rea-javascript-application", "REA JavaScript application analyzer", "rea.javascript-application-analysis",
            )
        }
        "analyze_web_bundle" => match analyze_web_bundle(args) {
            Err(err)
                if err.contains("could not reach the selected loopback")
                    || err.contains("discovery connect failed") =>
            {
                Err(crate::evidence_bundle::admission::provider_down("analyze_web_bundle"))
            }
            other => other,
        },
        "beautify_javascript" => {
            let source = required_str(args, "source")?;
            Ok(obj(vec![("text", js(beautify_script(source)?))]))
        }
        "deobfuscate_javascript" => {
            let source = required_str(args, "source")?;
            Ok(obj(vec![("text", js(deobfuscate_script(source)?))]))
        }
        other => Err(format!("unknown tool {other}")),
    }
}

#[cfg(not(test))]
fn lane_call(tool: &str, args: &crate::Json) -> crate::Result<crate::Json> {
    call(tool, args)
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, lane_call);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializedSource {
    pub declared: String,
    pub path: String,
    pub text: Option<String>,
    pub declaration_index: usize,
    pub source_index: usize,
    entry_null: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSegment {
    pub declaration_index: usize,
    pub generated_line: u32,
    pub generated_column: u32,
    pub source_index: usize,
    pub source: Option<String>,
    pub original_line: u32,
    pub original_column: u32,
    pub name: Option<String>,
    pub mapped: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMap {
    pub sources: Vec<MaterializedSource>,
    pub mappings: Vec<DecodedSegment>,
    pub mapping_total: usize,
    pub mappings_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackedModule {
    pub runtime: &'static str,
    pub module_id: String,
    pub body: String,
}

pub fn unpack_modules(script: &str) -> Vec<UnpackedModule> {
    split_modules(script).modules
}

struct ModuleSplit {
    modules: Vec<UnpackedModule>,
    region_capped: bool,
    concat_capped: bool,
    stopped_runtime: Option<&'static str>,
}

fn split_modules(script: &str) -> ModuleSplit {
    let mut found: Vec<Vec<UnpackedModule>> = Vec::new();
    let mut table_len = 0usize;
    let mut table_capped = false;
    if let Some((modules, capped)) = unpack_module_table(script) {
        if !modules.is_empty() {
            table_len = modules.len();
            table_capped = capped;
            found.push(modules);
        }
    }
    let mut wrapper_len = 0usize;
    let mut wrapper_capped = false;
    if let Some((modules, capped)) = unpack_wrappers(script) {
        if !modules.is_empty() {
            wrapper_len = modules.len();
            wrapper_capped = capped;
            found.push(modules);
        }
    }
    let (concatenated, concat_capped) = unpack_concatenated(script);
    let concatenated_len = concatenated.len();
    if !concatenated.is_empty() {
        found.push(concatenated);
    }
    let (regions, region_capped) = unpack_regions(script);
    let other_len = found.iter().map(|items| items.len()).max().unwrap_or(0);
    let regions_chosen = !regions.is_empty() && regions.len() >= other_len;
    if !regions.is_empty() {
        found.push(regions);
    }
    let best = found.into_iter().max_by_key(|items| items.len()).unwrap_or_default();
    if !best.is_empty() {
        let concat_chosen = concat_capped
            && best.len() == concatenated_len
            && best.first().is_some_and(|module| module.runtime == "concatenated-modules");
        let runtime = best.first().map(|module| module.runtime);
        let stopped_runtime = if runtime == Some("module-table") && table_capped && best.len() == table_len {
            Some("module-table")
        } else if runtime == Some("wrapper-table") && wrapper_capped && best.len() == wrapper_len {
            Some("wrapper-table")
        } else {
            None
        };
        return ModuleSplit { modules: best, region_capped: regions_chosen && region_capped, concat_capped: concat_chosen, stopped_runtime };
    }
    let (closures, closures_capped) = unpack_factory_closures(script);
    if !closures.is_empty() {
        return ModuleSplit {
            modules: closures,
            region_capped: false,
            concat_capped: false,
            stopped_runtime: if closures_capped { Some("factory-closure") } else { None },
        };
    }
    let (exported, exported_capped) = unpack_export_iife(script);
    ModuleSplit {
        modules: exported,
        region_capped: false,
        concat_capped: false,
        stopped_runtime: if exported_capped { Some("export-closure") } else { None },
    }
}

fn note_module_caps(limitations: &mut Vec<String>, label: &str, split: &ModuleSplit) {
    if split.region_capped {
        limitations.push(format!("{label} region module cap stopped extraction at {MAX_MODULES} modules"));
    }
    if split.concat_capped {
        limitations.push(format!("{label} concatenated module cap stopped extraction at {MAX_MODULES} modules"));
    }
    if let Some(kind) = split.stopped_runtime {
        limitations.push(format!("{label} {kind} module cap stopped extraction at {MAX_MODULES} modules"));
    }
}

pub fn beautify_script(script: &str) -> Result<String, String> {
    if script.len() > MAX_SCRIPT {
        return Err(format!("script exceeds {MAX_SCRIPT} bytes"));
    }
    let tokens = tokenize(script)?;
    Ok(print_tokens(script, &tokens, true))
}

pub fn deobfuscate_script(script: &str) -> Result<String, String> {
    if script.len() > MAX_SCRIPT {
        return Err(format!("script exceeds {MAX_SCRIPT} bytes"));
    }
    let tokens = tokenize(script)?;
    let pieces = deobfuscate_tokens(script, &tokens);
    Ok(print_pieces(&pieces, true))
}

pub fn source_mapping_target(script: &str) -> Option<String> {
    // A sourceMappingURL directive is a trailing comment. Reverse through comments and
    // stop at the first non-comment token so a directive before executable code is ignored.
    let Ok(tokens) = tokenize(script) else { return None; };
    for token in tokens.iter().rev() {
        if token.kind != Tk::Comment {
            return None;
        }
        if let Some(target) = directive_in_comment(&script[token.a..token.b]) {
            return Some(target);
        }
    }
    None
}

fn directive_in_comment(text: &str) -> Option<String> {
    let body = if let Some(rest) = text.strip_prefix("//") {
        rest
    } else if let Some(rest) = text.strip_prefix("/*") {
        rest.trim_end_matches("*/")
    } else {
        return None;
    };
    let body = body.trim();
    let marked = if let Some(rest) = body.strip_prefix('#') {
        rest
    } else if let Some(rest) = body.strip_prefix('@') {
        rest
    } else {
        return None;
    };
    let rest = marked.trim_start().strip_prefix("sourceMappingURL=")?;
    let target = rest.trim().trim_end_matches("*/").trim();
    if target.is_empty() { None } else { Some(target.to_string()) }
}

pub fn normalize_source_path(declared: &str) -> String {
    let mut raw = declared;
    if let Some(idx) = raw.find("://") {
        let after = &raw[idx + 3..];
        raw = after.find('/').map(|p| &after[p + 1..]).unwrap_or(after);
    }
    if let Some(q) = raw.find(['?', '#']) {
        raw = &raw[..q];
    }
    let mut parts = Vec::new();
    for part in raw.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop();
            continue;
        }
        parts.push(part);
    }
    parts.join("/")
}

/// Locate the original source a source map declares.
///
/// A source map names its originals relative to the map itself, and a bundler
/// may keep the map in a build directory while the original lives in the
/// source tree beside it. The search therefore starts in the directory that
/// holds the map and walks up through the parent directories above it.
///
/// `present` decides whether a candidate names a file. The caller supplies
/// that test, so one search serves an application read from a directory and an
/// application read from an archive, and the caller keeps the boundary of what
/// the search may reach.
pub fn locate_original(map_dir: &Path, declared: &str, present: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    let rel = normalize_source_path(declared);
    if rel.is_empty() {
        return None;
    }
    let mut dir = Some(map_dir.to_path_buf());
    for _ in 0..8 {
        let current = dir?;
        let candidate = current.join(&rel);
        if present(&candidate) {
            return Some(candidate);
        }
        dir = current.parent().map(Path::to_path_buf);
    }
    None
}

/// The application inventory entry a candidate path names.
///
/// The candidate path is relative to the application root, which is the
/// boundary of the application the caller selected. The inventory is the
/// application's own retained bytes, so a candidate outside it names nothing.
fn inventory_file<'a>(files: &'a [KeptFile], candidate: &Path) -> Option<&'a KeptFile> {
    let key = path_key(&candidate.to_string_lossy());
    files.iter().find(|file| file.rel == key)
}

/// Locate the original source a source map declares inside the application.
///
/// The map's own directory is the starting point, because a map names its
/// originals relative to itself. The application root is the boundary: the
/// search walks up out of the map's directory and stops at the root, so a
/// declared name never reaches a file the caller did not select.
fn locate_inventory<'a>(files: &'a [KeptFile], map_dir: &Path, declared: &str) -> Option<&'a KeptFile> {
    let found = locate_original(map_dir, declared, &|candidate| inventory_file(files, candidate).is_some())?;
    inventory_file(files, &found)
}

#[derive(Clone, Copy)]
struct MapLimits {
    map_bytes: usize,
    output_bytes: usize,
    decoded_rows: usize,
    decoded_segments: usize,
    decoded_records: usize,
    section_depth: u32,
    codec_heap: usize,
}

impl Default for MapLimits {
    fn default() -> Self {
        Self {
            map_bytes: MAX_JSON,
            output_bytes: MAX_TEXT,
            decoded_rows: MAX_MAPPINGS,
            decoded_segments: MAX_MAPPINGS,
            decoded_records: MAX_MAPPINGS,
            section_depth: 32,
            codec_heap: 1024 * 1024 * 1024,
        }
    }
}

fn mapping_cap(limits: &MapLimits) -> usize {
    limits.decoded_rows.min(limits.decoded_segments).min(limits.decoded_records).max(1)
}

fn bounded_limit(value: i64, max: i64, key: &str) -> Result<i64, String> {
    Ok(positive(value, key)?.min(max))
}

fn deadline_due(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn map_limits_from(args: &Json) -> Result<MapLimits, String> {
    let mut limits = MapLimits::default();
    let Some(value) = field(args, "source_map_limits") else { return Ok(limits); };
    let Obj(map) = value else { return Err("source_map_limits must be an object".into()); };
    limits.map_bytes = bounded_limit(map_i64(map, "map_bytes", limits.map_bytes as i64)?, MAX_JSON as i64, "map_bytes")? as usize;
    limits.output_bytes = bounded_limit(map_i64(map, "output_bytes", limits.output_bytes as i64)?, MAX_TEXT as i64, "output_bytes")? as usize;
    limits.decoded_rows = bounded_limit(map_i64(map, "decoded_rows", limits.decoded_rows as i64)?, MAX_MAPPINGS as i64, "decoded_rows")? as usize;
    limits.decoded_segments = bounded_limit(map_i64(map, "decoded_segments", limits.decoded_segments as i64)?, MAX_MAPPINGS as i64, "decoded_segments")? as usize;
    limits.decoded_records = bounded_limit(map_i64(map, "decoded_records", limits.decoded_records as i64)?, MAX_MAPPINGS as i64, "decoded_records")? as usize;
    limits.section_depth = bounded_limit(map_i64(map, "section_depth", limits.section_depth as i64)?, 32, "section_depth")? as u32;
    let heap = bounded_limit(map_i64(map, "codec_heap_mib", 1024)?, 1024, "codec_heap_mib")?;
    limits.codec_heap = (heap as usize).saturating_mul(1024 * 1024);
    Ok(limits)
}

pub fn materialize_map(map_text: &str) -> Result<DecodedMap, String> {
    materialize_map_limited(map_text, &MapLimits::default(), None)
}

fn materialize_map_limited(map_text: &str, limits: &MapLimits, deadline: Option<Instant>) -> Result<DecodedMap, String> {
    if deadline_due(deadline) {
        return Err("analysis timeout".into());
    }
    if map_text.len() > limits.map_bytes {
        return Err(format!("source map exceeds {} bytes", limits.map_bytes));
    }
    let mut codec_used = map_text.len().saturating_mul(2);
    if map_text.len() > limits.codec_heap || codec_used > limits.codec_heap {
        return Err("source map exceeds the codec heap".into());
    }
    let value = parse_json(strip_bom(map_text))?;
    decode_map_value(&value, 0, 0, 0, 0, limits, &mut codec_used, deadline)
}

fn require_map_version(map: &BTreeMap<String, Json>) -> Result<(), String> {
    match map.get("version") {
        Some(Num(text)) if text == "3" => Ok(()),
        Some(Num(text)) => Err(format!("source map version {text} is not 3")),
        Some(_) => Err("source map version is not 3".into()),
        None => Err("source map has no version".into()),
    }
}

fn charge_codec(codec_used: &mut usize, heap: usize, bytes: usize) -> bool {
    match codec_used.checked_add(bytes) {
        Some(next) if next <= heap => {
            *codec_used = next;
            true
        }
        _ => false,
    }
}

fn strict_u32(value: Option<&Json>, label: &str) -> Result<u32, String> {
    match value {
        None => Err(format!("{label} is required")),
        Some(Num(text)) if !text.contains(['.', 'e', 'E']) => json_u32(value).ok_or_else(|| format!("{label} overflows")),
        Some(_) => Err(format!("{label} overflows")),
    }
}

fn decode_map_value(value: &Json, declaration: usize, line_offset: u32, column_offset: u32, depth: u32, limits: &MapLimits, codec_used: &mut usize, deadline: Option<Instant>) -> Result<DecodedMap, String> {
    if deadline_due(deadline) {
        return Err("analysis timeout".into());
    }
    let Obj(map) = value else {
        return Err("source map is not an object".into());
    };
    if map.contains_key("sections") && !map.contains_key("mappings") {
        return decode_index(map, depth, limits, codec_used, deadline);
    }
    require_map_version(map)?;
    let Some(Arr(source_items)) = map.get("sources") else {
        return Err("source map sources is not a list".into());
    };
    let source_root = match map.get("sourceRoot") {
        Some(Str(text)) => text.as_str(),
        _ => "",
    };
    let mut truncated = false;
    let names = take_string_list(map.get("names"), limits, codec_used, &mut truncated, deadline)?;
    let contents = match map.get("sourcesContent") {
        Some(Arr(items)) => items.as_slice(),
        Some(Null) | None => &[],
        Some(_) => return Err("source map sourcesContent is not a list".into()),
    };
    let mut sources = Vec::new();
    let mut output_used = 0usize;
    let source_cap = mapping_cap(limits);
    for (index, item) in source_items.iter().enumerate() {
        if index & 63 == 0 && deadline_due(deadline) {
            return Err("analysis timeout".into());
        }
        if sources.len() >= source_cap {
            truncated = true;
            break;
        }
        let (name, entry_null) = match item {
            Str(text) => (text.clone(), false),
            Null => (String::new(), true),
            _ => return Err("source map sources entries must be text".into()),
        };
        // A null source is unknown. Joining sourceRoot onto it invents a path.
        let joined = if entry_null { String::new() } else { join_root(source_root, &name) };
        let path = if entry_null { String::new() } else { normalize_source_path(&joined) };
        let overhead = name.len().saturating_add(joined.len()).saturating_add(path.len());
        if !charge_codec(codec_used, limits.codec_heap, overhead) {
            truncated = true;
            break;
        }
        let text = contents.get(index).and_then(|item| match item {
            Str(text) => Some(text.clone()),
            Null => None,
            _ => None,
        });
        let text = match text {
            Some(body) if output_used.saturating_add(body.len()) <= limits.output_bytes && charge_codec(codec_used, limits.codec_heap, body.len()) => {
                output_used += body.len();
                Some(body)
            }
            Some(_) => {
                truncated = true;
                None
            }
            None => None,
        };
        sources.push(MaterializedSource {
            path,
            declared: name,
            text,
            declaration_index: declaration,
            source_index: index,
            entry_null,
        });
    }
    let mapping_text = match map.get("mappings") {
        Some(Str(text)) => text.as_str(),
        _ => return Err("source map mappings is not text".into()),
    };
    let (mappings, total, map_truncated) = decode_mappings(mapping_text, &sources, &names, declaration, line_offset, column_offset, mapping_cap(limits), limits, codec_used, deadline)?;
    Ok(DecodedMap { sources, mappings, mapping_total: total, mappings_truncated: truncated || map_truncated })
}

fn decode_index(map: &BTreeMap<String, Json>, depth: u32, limits: &MapLimits, codec_used: &mut usize, deadline: Option<Instant>) -> Result<DecodedMap, String> {
    require_map_version(map)?;
    if depth >= limits.section_depth {
        return Err("source map section depth exceeds the limit".into());
    }
    let Some(Arr(sections)) = map.get("sections") else {
        return Err("source map sections is not an array".into());
    };
    let cap = mapping_cap(limits);
    let mut ordered = Vec::with_capacity(sections.len());
    let mut previous: Option<(u32, u32)> = None;
    for section in sections {
        let Obj(body) = section else {
            return Err("source map section is not an object".into());
        };
        let offset = match body.get("offset") {
            Some(Obj(offset)) => (strict_u32(offset.get("line"), "source map section line")?, strict_u32(offset.get("column"), "source map section column")?),
            Some(_) => return Err("source map section offset is not an object".into()),
            None => return Err("source map section offset is required".into()),
        };
        if previous.is_some_and(|prev| offset <= prev) {
            return Err("source map sections are not sorted or overlap".into());
        }
        previous = Some(offset);
        ordered.push((offset, body));
    }
    let mut out = DecodedMap { sources: Vec::new(), mappings: Vec::new(), mapping_total: 0, mappings_truncated: false };
    for (index, ((line, column), body)) in ordered.iter().enumerate() {
        if deadline_due(deadline) {
            return Err("analysis timeout".into());
        }
        let Some(nested) = body.get("map") else {
            return Err("source map section has no map".into());
        };
        let decoded = decode_map_value(nested, index, *line, *column, depth + 1, limits, codec_used, deadline)?;
        out.mapping_total += decoded.mapping_total;
        out.mappings_truncated |= decoded.mappings_truncated;
        if out.mappings.len() < cap {
            let room = cap - out.mappings.len();
            let decoded_len = decoded.mappings.len();
            out.mappings.extend(decoded.mappings.into_iter().take(room));
            if decoded_len > room { out.mappings_truncated = true; }
        } else if !decoded.mappings.is_empty() {
            out.mappings_truncated = true;
        }
        out.sources.extend(decoded.sources);
    }
    Ok(out)
}

fn join_root(root: &str, source: &str) -> String {
    if source.contains("://") || root.is_empty() {
        return source.to_string();
    }
    if root.ends_with('/') {
        format!("{root}{source}")
    } else {
        format!("{root}/{source}")
    }
}

fn take_string_list(value: Option<&Json>, limits: &MapLimits, codec_used: &mut usize, truncated: &mut bool, deadline: Option<Instant>) -> Result<Vec<String>, String> {
    // ECMA-426 decodes a non-string name entry as the empty string.
    let Some(Arr(items)) = value else { return Ok(Vec::new()); };
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index & 63 == 0 && deadline_due(deadline) {
            return Err("analysis timeout".into());
        }
        let text = match item {
            Str(text) => text.clone(),
            _ => String::new(),
        };
        if !charge_codec(codec_used, limits.codec_heap, text.len()) {
            *truncated = true;
            break;
        }
        out.push(text);
    }
    Ok(out)
}

fn path_key(path: &str) -> String {
    path.replace('\\', "/")
}

fn resolve_relative_ref(from_rel: &str, spec: &str) -> Option<String> {
    let spec = spec.split(['?', '#']).next().unwrap_or(spec).trim();
    if spec.is_empty() || spec.contains("://") { return None; }
    if spec.starts_with('/') || spec.starts_with('\\') { return None; }
    if spec.len() >= 2 && spec.as_bytes().get(1) == Some(&b':') { return None; }
    let mut parts: Vec<String> = path_key(from_rel).split('/').filter(|part| !part.is_empty()).map(|part| part.to_string()).collect();
    if !parts.is_empty() { parts.pop(); }
    for part in spec.split(['/', '\\']) {
        if part.is_empty() || part == "." { continue; }
        if part == ".." {
            if parts.pop().is_none() { return None; }
        } else if part.contains(':') {
            return None;
        } else {
            parts.push(part.to_string());
        }
    }
    Some(parts.join("/"))
}

fn import_target_path(from_rel: &str, spec: &str) -> Option<String> {
    let spec = spec.split(['?', '#']).next().unwrap_or(spec).trim();
    let relative = spec.starts_with("./") || spec.starts_with("../") || spec.starts_with(".\\") || spec.starts_with("..\\");
    if relative {
        resolve_relative_ref(from_rel, spec)
    } else if spec.contains("://") || spec.starts_with('/') || spec.starts_with('\\') || (spec.len() >= 2 && spec.as_bytes().get(1) == Some(&b':')) {
        None
    } else {
        Some(path_key(spec))
    }
}

fn decode_mappings(
    text: &str,
    sources: &[MaterializedSource],
    names: &[String],
    declaration: usize,
    line_offset: u32,
    column_offset: u32,
    cap: usize,
    limits: &MapLimits,
    codec_used: &mut usize,
    deadline: Option<Instant>,
) -> Result<(Vec<DecodedSegment>, usize, bool), String> {
    let mut mappings = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut src = 0i32;
    let mut orig_line = 0i32;
    let mut orig_col = 0i32;
    let mut name = 0i32;
    if codec_used.saturating_add(text.len()) > limits.codec_heap {
        return Ok((mappings, 0, true));
    }
    *codec_used += text.len();
    'lines: for (line_index, line) in text.split(';').enumerate() {
        if deadline_due(deadline) {
            return Err("analysis timeout".into());
        }
        let mut gen_col = 0i32;
        if line.is_empty() {
            continue;
        }
        for segment in line.split(',') {
            if total & 63 == 0 && deadline_due(deadline) {
                return Err("analysis timeout".into());
            }
            if segment.is_empty() {
                continue;
            }
            if mappings.len() >= cap {
                truncated = true;
                break 'lines;
            }
            let fields = decode_vlq_fields(segment)?;
            if fields.is_empty() {
                continue;
            }
            if !matches!(fields.len(), 1 | 4 | 5) {
                return Err("source map segment must contain 1, 4, or 5 fields".into());
            }
            gen_col = checked_coord(gen_col, fields[0])?;
            if gen_col < 0 {
                return Err("source map coordinate became negative".into());
            }
            let mapped = fields.len() >= 4;
            let mut segment_name = None;
            let mut source_index = 0usize;
            if mapped {
                src = checked_coord(src, fields[1])?;
                orig_line = checked_coord(orig_line, fields[2])?;
                orig_col = checked_coord(orig_col, fields[3])?;
                if fields.len() >= 5 {
                    name = checked_coord(name, fields[4])?;
                }
                if src < 0 || orig_line < 0 || orig_col < 0 {
                    return Err("source map coordinate became negative".into());
                }
                source_index = src as usize;
                if fields.len() >= 5 && name >= 0 {
                    segment_name = names.get(name as usize).cloned();
                }
            }
            let declared = if mapped {
                sources.get(source_index).and_then(|item| if item.entry_null { None } else { Some(item.declared.clone()) })
            } else {
                None
            };
            let cost = 64usize
                .saturating_add(segment_name.as_ref().map(String::len).unwrap_or(0))
                .saturating_add(declared.as_ref().map(String::len).unwrap_or(0));
            if codec_used.saturating_add(cost) > limits.codec_heap {
                truncated = true;
                break 'lines;
            }
            *codec_used += cost;
            let mut generated_column = gen_col as u32;
            let generated_line = u32::try_from(line_index)
                .ok()
                .and_then(|line| line.checked_add(line_offset))
                .ok_or_else(|| "source map generated line overflows".to_string())?;
            if line_index == 0 {
                generated_column = generated_column.checked_add(column_offset).ok_or_else(|| "source map generated column overflows".to_string())?;
            }
            total += 1;
            mappings.push(DecodedSegment {
                declaration_index: declaration,
                generated_line,
                generated_column,
                source_index,
                source: declared,
                original_line: if mapped { orig_line as u32 } else { 0 },
                original_column: if mapped { orig_col as u32 } else { 0 },
                name: segment_name,
                mapped,
            });
        }
    }
    Ok((mappings, total, truncated))
}

fn decode_vlq_fields(segment: &str) -> Result<Vec<i32>, String> {
    let bytes = segment.as_bytes();
    let mut index = 0;
    let mut fields = Vec::new();
    while index < bytes.len() {
        fields.push(decode_vlq(bytes, &mut index)?);
        if fields.len() > 5 {
            return Err("source map segment has more than 5 fields".into());
        }
    }
    Ok(fields)
}

fn checked_coord(acc: i32, delta: i32) -> Result<i32, String> {
    acc.checked_add(delta).ok_or_else(|| "source map coordinate overflow".to_string())
}

fn decode_vlq(bytes: &[u8], index: &mut usize) -> Result<i32, String> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *index >= bytes.len() {
            return Err("source map segment ended inside a vlq value".into());
        }
        let digit = b64(bytes[*index]).ok_or_else(|| "source map vlq digit is not base64".to_string())? as u64;
        *index += 1;
        if shift >= 32 {
            return Err("source map vlq value is too wide".into());
        }
        let bits = (digit & 31).checked_shl(shift).ok_or_else(|| "source map vlq value is too wide".to_string())?;
        value = value.checked_add(bits).ok_or_else(|| "source map vlq value is too wide".to_string())?;
        shift += 5;
        if digit & 32 == 0 {
            break;
        }
        if shift > 30 {
            return Err("source map vlq value is too wide".into());
        }
    }
    if value > i32::MAX as u64 {
        return Err("source map vlq value is too wide".into());
    }
    let negative = value & 1 == 1;
    let magnitude = i32::try_from(value >> 1).map_err(|_| "source map vlq value is too wide")?;
    if negative {
        magnitude.checked_neg().ok_or_else(|| "source map vlq value is too wide".to_string())
    } else {
        Ok(magnitude)
    }
}

fn b64(byte: u8) -> Option<i32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as i32),
        b'a'..=b'z' => Some((byte - b'a') as i32 + 26),
        b'0'..=b'9' => Some((byte - b'0') as i32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn unpack_concatenated(script: &str) -> (Vec<UnpackedModule>, bool) {
    let bytes = script.as_bytes();
    let mut marks = Vec::new();
    let mut i = 0;
    while i + 4 < bytes.len() {
        let at_line = i == 0 || bytes[i - 1] == b'\n';
        if at_line && bytes.get(i..i + 4) == Some(b";// ") {
            let end = bytes[i..].iter().position(|b| *b == b'\n').map(|n| i + n).unwrap_or(bytes.len());
            let id = script[i + 4..end].trim().to_string();
            if !id.is_empty() {
                marks.push((i, end, id));
            }
            i = end;
            continue;
        }
        i += 1;
    }
    if marks.is_empty() {
        return (Vec::new(), false);
    }
    let mut modules = Vec::new();
    if marks[0].0 > 0 {
        let preamble = script[..marks[0].0].trim();
        if !preamble.is_empty() {
            modules.push(UnpackedModule {
                runtime: "concatenated-modules",
                module_id: "runtime".into(),
                body: preamble.to_string(),
            });
        }
    }
    let mut capped = false;
    for (index, (start, line_end, id)) in marks.iter().enumerate() {
        let body_end = marks.get(index + 1).map(|next| next.0).unwrap_or(script.len());
        let body = script[*line_end..body_end].trim().to_string();
        modules.push(UnpackedModule {
            runtime: "concatenated-modules",
            module_id: id.clone(),
            body,
        });
        if modules.len() >= MAX_MODULES {
            capped = index + 1 < marks.len();
            break;
        }
        let _ = start;
    }
    (modules, capped)
}

fn unpack_regions(script: &str) -> (Vec<UnpackedModule>, bool) {
    let mut modules = Vec::new();
    for (index, line) in script.lines().enumerate() {
        let trimmed = line.trim();
        let id = trimmed
            .strip_prefix("//#region ")
            .or_else(|| trimmed.strip_prefix("//# region "))
            .or_else(|| trimmed.strip_prefix("// CONCATENATED MODULE: "))
            .map(str::trim);
        if let Some(id) = id {
            if !id.is_empty() {
                modules.push((index, id.to_string()));
            }
        }
    }
    if modules.is_empty() {
        return (Vec::new(), false);
    }
    let lines: Vec<&str> = script.lines().collect();
    let mut out = Vec::new();
    let mut capped = false;
    for (index, (line_no, id)) in modules.iter().enumerate() {
        let end = modules.get(index + 1).map(|next| next.0).unwrap_or(lines.len());
        let body = lines[line_no + 1..end].join("\n");
        out.push(UnpackedModule { runtime: "region-modules", module_id: id.clone(), body });
        if out.len() >= MAX_MODULES {
            capped = index + 1 < modules.len();
            break;
        }
    }
    (out, capped)
}

fn unpack_module_table(script: &str) -> Option<(Vec<UnpackedModule>, bool)> {
    let tokens = tokenize(script).ok()?;
    if let Some(open) = assigned_function_table(script, &tokens) {
        let entries = split_object(script, &tokens, open);
        if entries.iter().any(|(_, body)| body.trim_start().starts_with("function")) {
            return Some(tag_entries("module-table", entries));
        }
    }
    if let Some(open) = call_argument_table(script, &tokens) {
        let entries = split_object(script, &tokens, open);
        if entries.iter().any(|(_, body)| body.trim_start().starts_with("function")) {
            return Some(tag_entries("module-table", entries));
        }
    }
    None
}

fn unpack_factory_closures(script: &str) -> (Vec<UnpackedModule>, bool) {
    let Ok(tokens) = tokenize(script) else { return (Vec::new(), false); };
    let mut modules = Vec::new();
    let mut capped = false;
    let mut index = 0;
    while index + 3 < tokens.len() {
        if tokens[index].kind == Tk::Ident && tokens[index + 1].text(script) == "(" && tokens[index + 2].text(script) == "function" {
            if let Some(body) = function_body(script, &tokens, index + 2) {
                if body.contains("exports") || body.contains("module") {
                    let module_id = assigned_name(script, &tokens, index).unwrap_or_else(|| format!("closure-{}", modules.len()));
                    modules.push(UnpackedModule { runtime: "factory-closure", module_id, body });
                }
            }
        }
        index += 1;
        if modules.len() >= MAX_MODULES {
            capped = factory_remains(script, &tokens, index);
            break;
        }
    }
    (modules, capped)
}

fn factory_remains(script: &str, tokens: &[Tok], mut index: usize) -> bool {
    while index + 3 < tokens.len() {
        if tokens[index].kind == Tk::Ident && tokens[index + 1].text(script) == "(" && tokens[index + 2].text(script) == "function" {
            if let Some(body) = function_body(script, &tokens, index + 2) {
                if body.contains("exports") || body.contains("module") {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

fn unpack_export_iife(script: &str) -> (Vec<UnpackedModule>, bool) {
    let Ok(tokens) = tokenize(script) else { return (Vec::new(), false); };
    let mut modules = Vec::new();
    let mut capped = false;
    let mut index = 0;
    while index + 3 < tokens.len() {
        if tokens[index].text(script) == "function" && tokens[index + 1].text(script) == "(" && matches!(tokens[index + 2].text(script), "exports" | "module") {
            if let Some(body) = function_body(script, &tokens, index) {
                if body.contains("exports") {
                    let module_id = assigned_name(script, &tokens, index).unwrap_or_else(|| "export-closure".into());
                    modules.push(UnpackedModule { runtime: "export-closure", module_id, body });
                }
            }
        }
        index += 1;
        if modules.len() >= MAX_MODULES {
            capped = export_remains(script, &tokens, index);
            break;
        }
    }
    (modules, capped)
}

fn export_remains(script: &str, tokens: &[Tok], mut index: usize) -> bool {
    while index + 3 < tokens.len() {
        if tokens[index].text(script) == "function" && tokens[index + 1].text(script) == "(" && matches!(tokens[index + 2].text(script), "exports" | "module") {
            if let Some(body) = function_body(script, &tokens, index) {
                if body.contains("exports") {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

fn assigned_name(script: &str, tokens: &[Tok], index: usize) -> Option<String> {
    let mut cursor = index;
    while cursor > 0 && tokens[cursor - 1].kind == Tk::Comment { cursor -= 1; }
    if cursor >= 2 && tokens[cursor - 1].text(script) == "=" && tokens[cursor - 2].kind == Tk::Ident {
        Some(tokens[cursor - 2].text(script).to_string())
    } else if cursor >= 3 && tokens[cursor - 1].text(script) == "=" && tokens[cursor - 2].kind == Tk::Ident {
        Some(tokens[cursor - 2].text(script).to_string())
    } else {
        None
    }
}

fn function_body(script: &str, tokens: &[Tok], fn_index: usize) -> Option<String> {
    let mut index = fn_index + 1;
    while index < tokens.len() && tokens[index].text(script) != "{" { index += 1; }
    let open = index;
    if open >= tokens.len() { return None; }
    let mut depth = 0i32;
    while index < tokens.len() {
        match tokens[index].text(script) {
            "{" => depth += 1,
            "}" => {
                depth -= 1;
                if depth == 0 {
                    return Some(script[tokens[open].b..tokens[index].a].trim().to_string());
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn code_at(tokens: &[Tok], mut index: usize) -> Option<usize> {
    while index < tokens.len() && tokens[index].kind == Tk::Comment { index += 1; }
    if index < tokens.len() { Some(index) } else { None }
}

fn assigned_function_table(script: &str, tokens: &[Tok]) -> Option<usize> {
    let mut best = None;
    let mut best_len = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        if token.text(script) != "=" { continue; }
        let Some(open) = code_at(tokens, index + 1) else { continue; };
        if tokens[open].text(script) != "{" { continue; }
        let entries = split_object(script, tokens, open);
        let functions = entries.iter().filter(|(_, body)| body.trim_start().starts_with("function")).count();
        if functions > 0 && entries.len() > best_len {
            best = Some(open);
            best_len = entries.len();
        }
    }
    best
}

fn call_argument_table(script: &str, tokens: &[Tok]) -> Option<usize> {
    let mut best = None;
    let mut best_len = 0usize;
    for index in 0..tokens.len() {
        if tokens[index].text(script) != ")" { continue; }
        let Some(open_paren) = code_at(tokens, index + 1) else { continue; };
        if tokens[open_paren].text(script) != "(" { continue; }
        let Some(open) = code_at(tokens, open_paren + 1) else { continue; };
        if tokens[open].text(script) != "{" { continue; }
        let entries = split_object(script, tokens, open);
        let functions = entries.iter().filter(|(_, body)| body.trim_start().starts_with("function")).count();
        if functions > 0 && entries.len() > best_len {
            best = Some(open);
            best_len = entries.len();
        }
    }
    best
}

fn unpack_wrappers(script: &str) -> Option<(Vec<UnpackedModule>, bool)> {
    let tokens = tokenize(script).ok()?;
    let mut modules = Vec::new();
    let mut capped = false;
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].kind == Tk::Ident && &script[tokens[index].a..tokens[index].b] == "__commonJS" {
            let mut next = index + 1;
            if tokens.get(next).map(|t| t.text(script) == "(").unwrap_or(false) {
                next += 1;
            }
            if tokens.get(next).map(|t| t.text(script) == "{").unwrap_or(false) {
                let (found, stopped) = tag_entries("wrapper-table", split_object(script, &tokens, next));
                capped |= stopped;
                modules.extend(found);
            }
        }
        index += 1;
        if modules.len() >= MAX_MODULES {
            if !capped {
                capped = wrapper_remains(script, &tokens, index);
            }
            break;
        }
    }
    if modules.is_empty() { None } else { Some((modules, capped)) }
}

fn wrapper_remains(script: &str, tokens: &[Tok], mut index: usize) -> bool {
    while index < tokens.len() {
        if tokens[index].kind == Tk::Ident && tokens[index].text(script) == "__commonJS" {
            let mut next = index + 1;
            if tokens.get(next).map(|t| t.text(script) == "(").unwrap_or(false) {
                next += 1;
            }
            if tokens.get(next).map(|t| t.text(script) == "{").unwrap_or(false) {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn tag_entries(runtime: &'static str, entries: Vec<(String, String)>) -> (Vec<UnpackedModule>, bool) {
    let capped = entries.len() > MAX_MODULES;
    let modules = entries
        .into_iter()
        .take(MAX_MODULES)
        .map(|(module_id, body)| UnpackedModule { runtime, module_id, body })
        .collect();
    (modules, capped)
}

fn split_object(script: &str, tokens: &[Tok], open: usize) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut depth = 0i32;
    let mut index = open;
    while index < tokens.len() {
        let text = tokens[index].text(script);
        if matches!(text, "{" | "(" | "[") {
            depth += 1;
            index += 1;
            continue;
        }
        if matches!(text, "}" | ")" | "]") {
            depth -= 1;
            if depth == 0 {
                break;
            }
            index += 1;
            continue;
        }
        if depth == 1 && is_key_token(&tokens[index]) {
            let key = key_text(script, &tokens[index]);
            let mut cursor = index + 1;
            if tokens.get(cursor).map(|t| t.text(script) == ":").unwrap_or(false) {
                cursor += 1;
            }
            let start = tokens.get(cursor).map(|t| t.a).unwrap_or(tokens[index].b);
            let mut value_depth = depth;
            let mut end = start;
            while cursor < tokens.len() {
                let piece = tokens[cursor].text(script);
                if matches!(piece, "{" | "(" | "[") {
                    value_depth += 1;
                } else if matches!(piece, "}" | ")" | "]") {
                    value_depth -= 1;
                    if value_depth < depth {
                        break;
                    }
                } else if piece == "," && value_depth == depth {
                    break;
                }
                end = tokens[cursor].b;
                cursor += 1;
            }
            if !key.is_empty() {
                entries.push((key, script[start..end].trim().to_string()));
            }
            index = cursor;
            continue;
        }
        index += 1;
    }
    entries
}

fn is_key_token(token: &Tok) -> bool {
    matches!(token.kind, Tk::Ident | Tk::Num | Tk::Str)
}

fn key_text(script: &str, token: &Tok) -> String {
    match token.kind {
        Tk::Str => decode_js_string(&script[token.a..token.b]).unwrap_or_else(|_| script[token.a..token.b].to_string()),
        _ => token.text(script).to_string(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tk { Ident, Num, Str, Template, Comment, Regex, Op }

#[derive(Clone, Copy, Debug)]
struct Tok { kind: Tk, a: usize, b: usize, nl: bool }

impl Tok {
    fn text<'a>(&self, script: &'a str) -> &'a str { &script[self.a..self.b] }
}

fn tokenize(script: &str) -> Result<Vec<Tok>, String> {
    tokenize_until(script, None)
}

fn tokenize_until(script: &str, deadline: Option<Instant>) -> Result<Vec<Tok>, String> {
    let bytes = script.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    let mut prev_expr = false;
    let mut prev_text = String::new();
    let mut saw_nl = false;
    let mut steps = 0usize;
    while i < bytes.len() {
        steps += 1;
        if steps & 2047 == 0 {
            if let Some(deadline) = deadline {
                if Instant::now() >= deadline {
                    return Err("analysis timeout".into());
                }
            }
        }
        if out.len() > MAX_TOKENS {
            return Err(format!("script exceeds {MAX_TOKENS} tokens"));
        }
        if let Some(len) = line_terminator_len(bytes, i) {
            saw_nl = true;
            i += len;
            continue;
        }
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && line_terminator_len(bytes, i).is_none() { i += 1; }
            out.push(Tok { kind: Tk::Comment, a: start, b: i, nl: saw_nl });
            saw_nl = false;
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            if i + 1 >= bytes.len() {
                return Err("unterminated block comment".into());
            }
            i += 2;
            out.push(Tok { kind: Tk::Comment, a: start, b: i, nl: saw_nl });
            saw_nl = false;
            continue;
        }
        if c == b'\'' || c == b'"' {
            let end = eat_string(bytes, i).ok_or("unterminated string")?;
            out.push(Tok { kind: Tk::Str, a: i, b: end, nl: saw_nl });
            prev_expr = true;
            prev_text = script[i..end].to_string();
            saw_nl = false;
            i = end;
            continue;
        }
        if c == b'`' {
            let end = eat_template(bytes, i).ok_or("unterminated template")?;
            out.push(Tok { kind: Tk::Template, a: i, b: end, nl: saw_nl });
            prev_expr = true;
            prev_text.clear();
            saw_nl = false;
            i = end;
            continue;
        }
        if c == b'/' && regex_allowed(prev_expr, &prev_text) {
            if let Some(end) = eat_regex(bytes, i) {
                out.push(Tok { kind: Tk::Regex, a: i, b: end, nl: saw_nl });
                prev_expr = true;
                prev_text.clear();
                saw_nl = false;
                i = end;
                continue;
            }
        }
        if c.is_ascii_digit() || (c == b'.' && bytes.get(i + 1).map(|d| d.is_ascii_digit()).unwrap_or(false)) {
            let start = i;
            if c == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')) {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() { i += 1; }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b'_') { i += 1; }
                if matches!(bytes.get(i), Some(b'e' | b'E')) {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'+' | b'-')) { i += 1; }
                    while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
                }
            }
            if matches!(bytes.get(i), Some(b'n')) { i += 1; }
            out.push(Tok { kind: Tk::Num, a: start, b: i, nl: saw_nl });
            prev_expr = true;
            prev_text = script[start..i].to_string();
            saw_nl = false;
            continue;
        }
        if let Some(end) = identifier_name_end(script, bytes, i)? {
            let text = &script[i..end];
            out.push(Tok { kind: Tk::Ident, a: i, b: end, nl: saw_nl });
            prev_expr = true;
            prev_text = text.to_string();
            saw_nl = false;
            i = end;
            continue;
        }
        if c == b'#' {
            if let Some(end) = identifier_name_end(script, bytes, i + 1)? {
                let text = &script[i..end];
                out.push(Tok { kind: Tk::Ident, a: i, b: end, nl: saw_nl });
                prev_expr = true;
                prev_text = text.to_string();
                saw_nl = false;
                i = end;
                continue;
            }
        }
        if c >= 128 {
            let ch = script[i..].chars().next().ok_or("source is not utf-8")?;
            let len = ch.len_utf8();
            out.push(Tok { kind: Tk::Op, a: i, b: i + len, nl: saw_nl });
            prev_expr = false;
            prev_text.clear();
            i += len;
            saw_nl = false;
            continue;
        }
        let start = i;
        i += punctuator_len(bytes, start);
        let text = &script[start..i];
        out.push(Tok { kind: Tk::Op, a: start, b: i, nl: saw_nl });
        prev_expr = matches!(text, "++" | "--");
        prev_text = text.to_string();
        saw_nl = false;
    }
    Ok(out)
}

fn punctuator_len(bytes: &[u8], start: usize) -> usize {
    let rest = bytes.get(start..).unwrap_or(&[]);
    const MULTI: &[&[u8]] = &[
        b">>>=",
        b">>=", b"<<=", b"===", b"!==", b"**=", b"&&=", b"||=", b"??=",
        b">>>",
        b"=>", b"==", b"!=", b"<=", b">=", b"&&", b"||", b"??", b"++", b"--",
        b"**", b"<<", b">>", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=",
        b"^=", b"?.", b"...",
    ];
    for candidate in MULTI {
        if rest.starts_with(candidate) {
            return candidate.len();
        }
    }
    1
}

fn regex_allowed(prev_expr: bool, prev_text: &str) -> bool {
    !prev_expr || matches!(prev_text, "return" | "throw" | "case" | "else" | "do" | "typeof" | "void" | "delete" | "new" | "yield" | "await" | "in" | "of" | "instanceof")
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'$' || byte == b'_' || byte.is_ascii_alphabetic()
}
fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit()
}

fn unicode_ident_start(ch: char) -> bool {
    ch == '$' || ch == '_' || ch.is_alphabetic() || matches!(ch, '\u{1885}' | '\u{1886}' | '\u{2118}' | '\u{212E}' | '\u{309B}' | '\u{309C}')
}

fn unicode_ident_continue(ch: char) -> bool {
    unicode_ident_start(ch) || ch.is_numeric() || matches!(ch, '\u{00B7}' | '\u{0387}' | '\u{19DA}') || ('\u{1369}'..='\u{1371}').contains(&ch) || identifier_continue(ch)
}

fn identifier_continue(ch: char) -> bool {
    let point = ch as u32;
    id_continue_range(ID_CONTINUE_RANGES, point) || id_continue_range(ID_CONTINUE_OTHER, point)
}

fn id_continue_range(ranges: &[(u32, u32)], point: u32) -> bool {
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

const ID_CONTINUE_OTHER: &[(u32, u32)] = &[
    (0xb7, 0xb7),
    (0x387, 0x387),
    (0x1369, 0x1371),
    (0x19da, 0x19da),
    (0x200c, 0x200d),
    (0x2118, 0x2118),
    (0x212e, 0x212e),
    (0x309b, 0x309c),
    (0x30fb, 0x30fb),
    (0xff65, 0xff65),
];
const ID_CONTINUE_RANGES: &[(u32, u32)] = &[
    (0x30, 0x39), (0x5f, 0x5f), (0x300, 0x36f), (0x483, 0x487), (0x591, 0x5bd), (0x5bf, 0x5bf),
    (0x5c1, 0x5c2), (0x5c4, 0x5c5), (0x5c7, 0x5c9), (0x610, 0x61a), (0x64b, 0x669), (0x670, 0x670),
    (0x6d6, 0x6dc), (0x6df, 0x6e4), (0x6e7, 0x6e8), (0x6ea, 0x6ed), (0x6f0, 0x6f9), (0x711, 0x711),
    (0x730, 0x74a), (0x7a6, 0x7b0), (0x7c0, 0x7c9), (0x7eb, 0x7f3), (0x7fd, 0x7fd), (0x816, 0x819),
    (0x81b, 0x823), (0x825, 0x827), (0x829, 0x82d), (0x859, 0x85b), (0x897, 0x89f), (0x8ca, 0x8e1),
    (0x8e3, 0x903), (0x93a, 0x93c), (0x93e, 0x94f), (0x951, 0x957), (0x962, 0x963), (0x966, 0x96f),
    (0x981, 0x983), (0x9bc, 0x9bc), (0x9be, 0x9c4), (0x9c7, 0x9c8), (0x9cb, 0x9cd), (0x9d7, 0x9d7),
    (0x9e2, 0x9e3), (0x9e6, 0x9ef), (0x9fe, 0x9fe), (0xa01, 0xa03), (0xa3c, 0xa3c), (0xa3e, 0xa42),
    (0xa47, 0xa48), (0xa4b, 0xa4d), (0xa51, 0xa51), (0xa66, 0xa71), (0xa75, 0xa75), (0xa81, 0xa83),
    (0xabc, 0xabc), (0xabe, 0xac5), (0xac7, 0xac9), (0xacb, 0xacd), (0xae2, 0xae3), (0xae6, 0xaef),
    (0xafa, 0xaff), (0xb01, 0xb03), (0xb3c, 0xb3c), (0xb3e, 0xb44), (0xb47, 0xb48), (0xb4b, 0xb4d),
    (0xb53, 0xb57), (0xb62, 0xb63), (0xb66, 0xb6f), (0xb82, 0xb82), (0xbbe, 0xbc2), (0xbc6, 0xbc8),
    (0xbca, 0xbcd), (0xbd7, 0xbd7), (0xbe6, 0xbef), (0xc00, 0xc04), (0xc3c, 0xc3c), (0xc3e, 0xc44),
    (0xc46, 0xc48), (0xc4a, 0xc4d), (0xc55, 0xc56), (0xc62, 0xc63), (0xc66, 0xc6f), (0xc81, 0xc83),
    (0xcbc, 0xcbc), (0xcbe, 0xcc4), (0xcc6, 0xcc8), (0xcca, 0xccd), (0xcd5, 0xcd6), (0xce2, 0xce3),
    (0xce6, 0xcef), (0xcf3, 0xcf3), (0xd00, 0xd03), (0xd3b, 0xd3c), (0xd3e, 0xd44), (0xd46, 0xd48),
    (0xd4a, 0xd4d), (0xd57, 0xd57), (0xd62, 0xd63), (0xd66, 0xd6f), (0xd81, 0xd83), (0xdca, 0xdca),
    (0xdcf, 0xdd4), (0xdd6, 0xdd6), (0xdd8, 0xddf), (0xde6, 0xdef), (0xdf2, 0xdf3), (0xe31, 0xe31),
    (0xe34, 0xe3a), (0xe47, 0xe4e), (0xe50, 0xe59), (0xeb1, 0xeb1), (0xeb4, 0xebc), (0xec8, 0xece),
    (0xed0, 0xed9), (0xf18, 0xf19), (0xf20, 0xf29), (0xf35, 0xf35), (0xf37, 0xf37), (0xf39, 0xf39),
    (0xf3e, 0xf3f), (0xf71, 0xf84), (0xf86, 0xf87), (0xf8d, 0xf97), (0xf99, 0xfbc), (0xfc6, 0xfc6),
    (0x102b, 0x103e), (0x1040, 0x1049), (0x1056, 0x1059), (0x105e, 0x1060), (0x1062, 0x1064),
    (0x1067, 0x106d), (0x1071, 0x1074), (0x1082, 0x108d), (0x108f, 0x109d), (0x135d, 0x135f),
    (0x1712, 0x1715), (0x1732, 0x1734), (0x1752, 0x1753), (0x1772, 0x1773), (0x17b4, 0x17d3),
    (0x17dd, 0x17dd), (0x17e0, 0x17e9), (0x180b, 0x180d), (0x180f, 0x1819), (0x1885, 0x1886),
    (0x18a9, 0x18a9), (0x1920, 0x192b), (0x1930, 0x193b), (0x1946, 0x194f), (0x19d0, 0x19d9),
    (0x1a17, 0x1a1b), (0x1a55, 0x1a5e), (0x1a60, 0x1a7c), (0x1a7f, 0x1a89), (0x1a90, 0x1a99),
    (0x1ab0, 0x1abd), (0x1abf, 0x1af0), (0x1b00, 0x1b04), (0x1b34, 0x1b44), (0x1b50, 0x1b59),
    (0x1b6b, 0x1b73), (0x1b80, 0x1b82), (0x1ba1, 0x1bad), (0x1bb0, 0x1bb9), (0x1be6, 0x1bf3),
    (0x1c24, 0x1c37), (0x1c40, 0x1c49), (0x1c50, 0x1c59), (0x1cd0, 0x1cd2), (0x1cd4, 0x1ce8),
    (0x1ced, 0x1ced), (0x1cf4, 0x1cf4), (0x1cf7, 0x1cf9), (0x1dc0, 0x1dff), (0x203f, 0x2040),
    (0x2054, 0x2054), (0x20d0, 0x20dc), (0x20e1, 0x20e1), (0x20e5, 0x20f0), (0x2cef, 0x2cf1),
    (0x2d7f, 0x2d7f), (0x2de0, 0x2dff), (0x302a, 0x302f), (0x3099, 0x309a), (0xa620, 0xa629),
    (0xa66f, 0xa66f), (0xa674, 0xa67d), (0xa69e, 0xa69f), (0xa6f0, 0xa6f1), (0xa802, 0xa802),
    (0xa806, 0xa806), (0xa80b, 0xa80b), (0xa823, 0xa827), (0xa82c, 0xa82c), (0xa880, 0xa881),
    (0xa8b4, 0xa8c5), (0xa8d0, 0xa8d9), (0xa8e0, 0xa8f1), (0xa8ff, 0xa909), (0xa926, 0xa92d),
    (0xa947, 0xa953), (0xa980, 0xa983), (0xa9b3, 0xa9c0), (0xa9d0, 0xa9d9), (0xa9e5, 0xa9e5),
    (0xa9f0, 0xa9f9), (0xaa29, 0xaa36), (0xaa43, 0xaa43), (0xaa4c, 0xaa4d), (0xaa50, 0xaa59),
    (0xaa7b, 0xaa7d), (0xaab0, 0xaab0), (0xaab2, 0xaab4), (0xaab7, 0xaab8), (0xaabe, 0xaabf),
    (0xaac1, 0xaac1), (0xaaeb, 0xaaef), (0xaaf5, 0xaaf6), (0xabe3, 0xabea), (0xabec, 0xabed),
    (0xabf0, 0xabf9), (0xfb1e, 0xfb1e), (0xfe00, 0xfe0f), (0xfe20, 0xfe2f), (0xfe33, 0xfe34),
    (0xfe4d, 0xfe4f), (0xff10, 0xff19), (0xff3f, 0xff3f), (0x101fd, 0x101fd), (0x102e0, 0x102e0),
    (0x10376, 0x1037a), (0x104a0, 0x104a9), (0x10a01, 0x10a03), (0x10a05, 0x10a06), (0x10a0c, 0x10a0f),
    (0x10a38, 0x10a3a), (0x10a3f, 0x10a3f), (0x10ae5, 0x10ae6), (0x10d24, 0x10d27), (0x10d30, 0x10d39),
    (0x10d40, 0x10d49), (0x10d69, 0x10d6d), (0x10eab, 0x10eac), (0x10ecb, 0x10ecf), (0x10ef0, 0x10eff),
    (0x10f46, 0x10f50), (0x10f82, 0x10f85), (0x11000, 0x11002), (0x11038, 0x11046), (0x11066, 0x11070),
    (0x11073, 0x11074), (0x1107f, 0x11082), (0x110b0, 0x110ba), (0x110c2, 0x110c2), (0x110f0, 0x110f9),
    (0x11100, 0x11102), (0x11127, 0x11134), (0x11136, 0x1113f), (0x11145, 0x11146), (0x11173, 0x11173),
    (0x11180, 0x11182), (0x111b3, 0x111c0), (0x111c9, 0x111cc), (0x111ce, 0x111d9), (0x1122c, 0x11237),
    (0x1123e, 0x1123e), (0x11241, 0x11241), (0x112df, 0x112ea), (0x112f0, 0x112f9), (0x11300, 0x11303),
    (0x1133b, 0x1133c), (0x1133e, 0x11344), (0x11347, 0x11348), (0x1134b, 0x1134d), (0x11357, 0x11357),
    (0x11362, 0x11363), (0x11366, 0x1136c), (0x11370, 0x11374), (0x113b8, 0x113c0), (0x113c2, 0x113c2),
    (0x113c5, 0x113c5), (0x113c7, 0x113ca), (0x113cc, 0x113d0), (0x113d2, 0x113d2), (0x113e1, 0x113e2),
    (0x11435, 0x11446), (0x11450, 0x11459), (0x1145e, 0x1145e), (0x114b0, 0x114c3), (0x114d0, 0x114d9),
    (0x115af, 0x115b5), (0x115b8, 0x115c0), (0x115dc, 0x115dd), (0x11630, 0x11640), (0x11650, 0x11659),
    (0x116ab, 0x116b7), (0x116c0, 0x116c9), (0x116d0, 0x116e3), (0x1171d, 0x1172b), (0x11730, 0x11739),
    (0x1182c, 0x1183a), (0x118e0, 0x118e9), (0x11930, 0x11935), (0x11937, 0x11938), (0x1193b, 0x1193e),
    (0x11940, 0x11940), (0x11942, 0x11943), (0x11950, 0x11959), (0x119d1, 0x119d7), (0x119da, 0x119e0),
    (0x119e4, 0x119e4), (0x11a01, 0x11a0a), (0x11a33, 0x11a39), (0x11a3b, 0x11a3e), (0x11a47, 0x11a47),
    (0x11a51, 0x11a5b), (0x11a8a, 0x11a99), (0x11b60, 0x11b67), (0x11bf0, 0x11bf9), (0x11c2f, 0x11c36),
    (0x11c38, 0x11c3f), (0x11c50, 0x11c59), (0x11c92, 0x11ca7), (0x11ca9, 0x11cb6), (0x11d31, 0x11d36),
    (0x11d3a, 0x11d3a), (0x11d3c, 0x11d3d), (0x11d3f, 0x11d45), (0x11d47, 0x11d47), (0x11d50, 0x11d59),
    (0x11d8a, 0x11d8e), (0x11d90, 0x11d91), (0x11d93, 0x11d97), (0x11da0, 0x11da9), (0x11de0, 0x11de9),
    (0x11df0, 0x11df0), (0x11ef3, 0x11ef6), (0x11f00, 0x11f01), (0x11f03, 0x11f03), (0x11f34, 0x11f3a),
    (0x11f3e, 0x11f42), (0x11f50, 0x11f5a), (0x13440, 0x13440), (0x13447, 0x13455), (0x1611e, 0x16139),
    (0x16a60, 0x16a69), (0x16ac0, 0x16ac9), (0x16af0, 0x16af4), (0x16b30, 0x16b36), (0x16b50, 0x16b59),
    (0x16d70, 0x16d79), (0x16f4f, 0x16f4f), (0x16f51, 0x16f87), (0x16f8f, 0x16f92), (0x16fe4, 0x16fe4),
    (0x16ff0, 0x16ff1), (0x1bc9d, 0x1bc9e), (0x1ccf0, 0x1ccf9), (0x1cf00, 0x1cf2d), (0x1cf30, 0x1cf46),
    (0x1d127, 0x1d128), (0x1d165, 0x1d169), (0x1d16d, 0x1d172), (0x1d17b, 0x1d182), (0x1d185, 0x1d18b),
    (0x1d1aa, 0x1d1ad), (0x1d242, 0x1d244), (0x1d250, 0x1d252), (0x1d25b, 0x1d25c), (0x1d25f, 0x1d25f),
    (0x1d280, 0x1d281), (0x1d7ce, 0x1d7ff), (0x1da00, 0x1da36), (0x1da3b, 0x1da6c), (0x1da75, 0x1da75),
    (0x1da84, 0x1da84), (0x1da9b, 0x1da9f), (0x1daa1, 0x1daaf), (0x1e000, 0x1e006), (0x1e008, 0x1e018),
    (0x1e01b, 0x1e021), (0x1e023, 0x1e024), (0x1e026, 0x1e02a), (0x1e08f, 0x1e08f), (0x1e130, 0x1e136),
    (0x1e140, 0x1e149), (0x1e2ae, 0x1e2ae), (0x1e2ec, 0x1e2f9), (0x1e4ec, 0x1e4f9), (0x1e5ee, 0x1e5ef),
    (0x1e5f1, 0x1e5fa), (0x1e6e3, 0x1e6e3), (0x1e6e6, 0x1e6e6), (0x1e6ee, 0x1e6ef), (0x1e6f5, 0x1e6f5),
    (0x1e8d0, 0x1e8d6), (0x1e944, 0x1e94a), (0x1e950, 0x1e959), (0x1fbf0, 0x1fbf9), (0xe0100, 0xe01ef),
];

fn identifier_name_end(script: &str, bytes: &[u8], start: usize) -> Result<Option<usize>, String> {
    let Some(mut index) = ident_atom_end(script, bytes, start, true)? else {
        return Ok(None);
    };
    while let Some(next) = ident_atom_end(script, bytes, index, false)? {
        index = next;
    }
    Ok(Some(index))
}

fn ident_atom_end(script: &str, bytes: &[u8], index: usize, start: bool) -> Result<Option<usize>, String> {
    if index >= bytes.len() {
        return Ok(None);
    }
    let byte = bytes[index];
    if byte == b'\\' {
        return Ok(escaped_ident_end(bytes, index, start));
    }
    if byte < 128 {
        let keep = if start { is_ident_start(byte) } else { is_ident_continue(byte) };
        return Ok(if keep { Some(index + 1) } else { None });
    }
    let ch = script[index..].chars().next().ok_or("identifier is not utf-8")?;
    let keep = if start { unicode_ident_start(ch) } else { unicode_ident_continue(ch) };
    Ok(if keep { Some(index + ch.len_utf8()) } else { None })
}

fn escaped_ident_end(bytes: &[u8], index: usize, start: bool) -> Option<usize> {
    if bytes.get(index) != Some(&b'\\') || bytes.get(index + 1) != Some(&b'u') {
        return None;
    }
    let (ch, end) = if bytes.get(index + 2) == Some(&b'{') {
        let hex_at = index + 3;
        let mut cursor = hex_at;
        while cursor < bytes.len() && bytes[cursor].is_ascii_hexdigit() && cursor - hex_at < 12 {
            cursor += 1;
        }
        if cursor == hex_at || bytes.get(cursor) != Some(&b'}') {
            return None;
        }
        let hex = std::str::from_utf8(bytes.get(hex_at..cursor)?).ok()?;
        let value = u32::from_str_radix(hex, 16).ok()?;
        (char::from_u32(value)?, cursor + 1)
    } else {
        let hex_bytes = bytes.get(index + 2..index + 6)?;
        if !hex_bytes.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let hex = std::str::from_utf8(hex_bytes).ok()?;
        let value = u32::from_str_radix(hex, 16).ok()?;
        (char::from_u32(value)?, index + 6)
    };
    let keep = if start {
        unicode_ident_start(ch)
    } else {
        unicode_ident_continue(ch) || matches!(ch, '\u{200C}' | '\u{200D}')
    };
    if keep { Some(end) } else { None }
}

fn line_terminator_len(bytes: &[u8], index: usize) -> Option<usize> {
    match bytes.get(index)? {
        b'\n' => Some(1),
        b'\r' => Some(if bytes.get(index + 1) == Some(&b'\n') { 2 } else { 1 }),
        0xE2 if bytes.get(index + 1) == Some(&0x80) && matches!(bytes.get(index + 2), Some(0xA8 | 0xA9)) => Some(3),
        _ => None,
    }
}

fn legacy_octal(bytes: &[u8], start: usize) -> (u32, usize) {
    let max = if bytes.get(start).copied().unwrap_or(b'0') <= b'3' { 3 } else { 2 };
    let mut value = 0u32;
    let mut count = 0usize;
    while count < max {
        let Some(digit) = bytes.get(start + count).copied() else { break };
        if !matches!(digit, b'0'..=b'7') { break; }
        value = value * 8 + u32::from(digit - b'0');
        count += 1;
    }
    (value, count.max(1))
}

fn eat_string(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = *bytes.get(start)?;
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() { return None; }
            if let Some(len) = line_terminator_len(bytes, i) { i += len; } else { i += 1; }
            continue;
        }
        if bytes[i] == quote { return Some(i + 1); }
        if line_terminator_len(bytes, i).is_some() { return None; }
        i += 1;
    }
    None
}

fn eat_regex(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut class = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() || line_terminator_len(bytes, i).is_some() { return None; }
            i += 1;
            continue;
        }
        if line_terminator_len(bytes, i).is_some() { return None; }
        match bytes[i] {
            b'[' => { class = true; i += 1; }
            b']' => { class = false; i += 1; }
            b'/' if !class => {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() { i += 1; }
                return Some(i);
            }
            _ => i += 1,
        }
    }
    None
}

fn eat_template(bytes: &[u8], start: usize) -> Option<usize> {
    eat_template_at(bytes, start, 0)
}

fn eat_template_at(bytes: &[u8], start: usize, depth: u32) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH { return None; }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= bytes.len() { return None; }
                if let Some(len) = line_terminator_len(bytes, i) { i += len; } else { i += 1; }
            }
            b'`' => return Some(i + 1),
            b'$' if bytes.get(i + 1) == Some(&b'{') => i = eat_expr_brace(bytes, i + 2, depth + 1)?,
            _ => i += 1,
        }
    }
    None
}

fn eat_expr_brace(bytes: &[u8], start: usize, depth: u32) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH { return None; }
    let script = std::str::from_utf8(bytes).ok()?;
    let mut i = start;
    let mut nest = 1i32;
    let mut prev_expr = false;
    let mut prev_text = String::new();
    while i < bytes.len() && nest > 0 {
        if let Some(len) = line_terminator_len(bytes, i) {
            i += len;
            continue;
        }
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && line_terminator_len(bytes, i).is_none() { i += 1; }
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if c == b'\'' || c == b'"' {
            let end = eat_string(bytes, i)?;
            prev_text = script.get(i..end)?.to_string();
            prev_expr = true;
            i = end;
            continue;
        }
        if c == b'`' {
            let end = eat_template_at(bytes, i, depth + 1)?;
            prev_expr = true;
            prev_text.clear();
            i = end;
            continue;
        }
        if c == b'/' && regex_allowed(prev_expr, &prev_text) {
            if let Some(end) = eat_regex(bytes, i) {
                prev_expr = true;
                prev_text.clear();
                i = end;
                continue;
            }
        }
        if c.is_ascii_digit() || (c == b'.' && bytes.get(i + 1).map(|d| d.is_ascii_digit()).unwrap_or(false)) {
            let start_num = i;
            if c == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')) {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() { i += 1; }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b'_') { i += 1; }
                if matches!(bytes.get(i), Some(b'e' | b'E')) {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'+' | b'-')) { i += 1; }
                    while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
                }
            }
            if matches!(bytes.get(i), Some(b'n')) { i += 1; }
            prev_text = script.get(start_num..i)?.to_string();
            prev_expr = true;
            continue;
        }
        match identifier_name_end(script, bytes, i) {
            Ok(Some(end)) => {
                prev_text = script.get(i..end)?.to_string();
                prev_expr = true;
                i = end;
                continue;
            }
            Ok(None) => {}
            Err(_) => return None,
        }
        if c == b'#' {
            match identifier_name_end(script, bytes, i + 1) {
                Ok(Some(end)) => {
                    prev_text = script.get(i..end)?.to_string();
                    prev_expr = true;
                    i = end;
                    continue;
                }
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        if c >= 128 {
            let ch = script[i..].chars().next()?;
            prev_expr = false;
            prev_text.clear();
            i += ch.len_utf8();
            continue;
        }
        let op_at = i;
        i += punctuator_len(bytes, op_at);
        let text = script.get(op_at..i)?;
        if text == "{" {
            nest += 1;
        } else if text == "}" {
            nest -= 1;
            if nest == 0 { return Some(i); }
        }
        prev_expr = text == "++" || text == "--";
        prev_text = text.to_string();
    }
    if nest == 0 { Some(i) } else { None }
}

fn tokenize_span(script: &str, start: usize, end: usize, deadline: Option<Instant>) -> Result<Vec<Tok>, String> {
    let slice = script.get(start..end).ok_or("template substitution is out of range")?;
    let mut tokens = tokenize_until(slice, deadline)?;
    for token in &mut tokens {
        token.a = token.a.checked_add(start).ok_or("token offset overflows")?;
        token.b = token.b.checked_add(start).ok_or("token offset overflows")?;
    }
    Ok(tokens)
}

fn template_substitutions(text: &str, token: &Tok, deadline: Option<Instant>, depth: u32) -> Result<Vec<Tok>, String> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err("template substitution depth exceeds the limit".into());
    }
    let bytes = text.as_bytes();
    let end = token.b.min(bytes.len());
    let mut i = token.a.saturating_add(1).min(end);
    let mut out = Vec::new();
    let mut steps = 0usize;
    while i < end {
        steps += 1;
        if steps & 2047 == 0 && deadline_due(deadline) {
            return Err("analysis timeout".into());
        }
        if bytes[i] == b'\\' {
            i += 1;
            if i >= end { break; }
            if let Some(len) = line_terminator_len(bytes, i) { i += len; } else { i += 1; }
            continue;
        }
        if bytes[i] == b'`' { break; }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            let expr_start = i + 2;
            let expr_end = eat_expr_brace(bytes, expr_start, depth + 1).ok_or("unterminated template substitution")?;
            let close = expr_end.saturating_sub(1);
            if close >= expr_start {
                let inner = tokenize_span(text, expr_start, close, deadline)?;
                out.extend(expand_templates(text, &inner, deadline, depth + 1)?);
            }
            i = expr_end;
            continue;
        }
        i += 1;
    }
    Ok(out)
}

fn expand_templates(text: &str, tokens: &[Tok], deadline: Option<Instant>, depth: u32) -> Result<Vec<Tok>, String> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err("template substitution depth exceeds the limit".into());
    }
    let mut out = Vec::new();
    for token in tokens {
        if token.kind == Tk::Template {
            out.extend(template_substitutions(text, token, deadline, depth)?);
        } else {
            out.push(*token);
        }
        if out.len() > MAX_TOKENS {
            return Err(format!("script exceeds {MAX_TOKENS} tokens"));
        }
    }
    Ok(out)
}

fn analysis_tokens(text: &str, tokens: &[Tok], deadline: Option<Instant>) -> Result<Vec<Tok>, String> {
    expand_templates(text, tokens, deadline, 0)
}

#[derive(Clone, Debug)]
struct Piece { kind: Tk, text: String, nl: bool }

fn deobfuscate_tokens(script: &str, tokens: &[Tok]) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = tokens.iter().map(|token| {
        if token.kind == Tk::Str {
            literal_piece(script, token)
        } else {
            Piece { kind: token.kind, text: token.text(script).to_string(), nl: token.nl }
        }
    }).collect();
    fold_strings(&mut pieces);
    fold_literals(&mut pieces);
    fold_member_strings(&mut pieces);
    fold_string_array(&mut pieces);
    fold_shadowed_loop_calls(&mut pieces);
    pieces
}

fn fold_strings(pieces: &mut Vec<Piece>) {
    let mut index = 0;
    while index + 2 < pieces.len() {
        if pieces[index].kind == Tk::Str && pieces[index + 1].text == "+" && pieces[index + 2].kind == Tk::Str {
            let mut joined = pieces[index].text.clone();
            joined.push_str(&pieces[index + 2].text);
            pieces[index].text = joined;
            pieces.drain(index + 1..index + 3);
            continue;
        }
        index += 1;
    }
}

struct Lexical {
    parent: Vec<Option<usize>>,
    names: Vec<BTreeMap<String, ()>>,
    at: Vec<usize>,
    fn_decls: Vec<(String, usize, usize)>,
}

impl Lexical {
    fn resolve_scope(&self, index: usize, name: &str) -> Option<usize> {
        let mut scope = self.at.get(index).copied();
        let mut guard = 0usize;
        while let Some(id) = scope {
            if self.names.get(id).is_some_and(|map| map.contains_key(name)) {
                return Some(id);
            }
            scope = self.parent.get(id).copied().flatten();
            guard += 1;
            if guard > self.parent.len() {
                break;
            }
        }
        None
    }

    fn binds(&self, index: usize, name: &str) -> bool {
        self.resolve_scope(index, name).is_some()
    }

    fn drop_at(&mut self, index: usize) {
        if index < self.at.len() {
            self.at.remove(index);
        }
    }

    fn drop_range(&mut self, start: usize, end: usize) {
        if start < self.at.len() {
            let end = end.min(self.at.len());
            if start < end {
                self.at.drain(start..end);
            }
        }
    }
}

struct ClassHeader { paren: i32, bracket: i32, brace: i32 }

fn next_code(pieces: &[Piece], mut index: usize) -> Option<usize> {
    while index < pieces.len() && pieces[index].kind == Tk::Comment { index += 1; }
    if index < pieces.len() { Some(index) } else { None }
}

fn prev_code(pieces: &[Piece], index: usize) -> Option<usize> {
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        if pieces[cursor].kind != Tk::Comment {
            return Some(cursor);
        }
    }
    None
}

fn method_name_at(pieces: &[Piece], index: usize) -> bool {
    match pieces.get(index) {
        Some(piece) if matches!(piece.kind, Tk::Ident | Tk::Str | Tk::Num) => true,
        Some(piece) if piece.text.starts_with('#') => true,
        _ => false,
    }
}

fn class_method_paren(pieces: &[Piece], start: usize) -> Option<usize> {
    let mut index = start;
    let mut stage = 0u8;
    loop {
        index = next_code(pieces, index)?;
        let text = pieces[index].text.as_str();
        if stage == 0 {
            if text == "*" {
                index += 1;
                stage = 1;
                continue;
            }
            if matches!(text, "static" | "async" | "get" | "set") {
                let next = next_code(pieces, index + 1)?;
                let ahead = pieces[next].text.as_str();
                let is_modifier = if matches!(text, "get" | "set") {
                    method_name_at(pieces, next)
                } else {
                    ahead == "*" || matches!(ahead, "get" | "set") || method_name_at(pieces, next)
                };
                if is_modifier {
                    index += 1;
                    if matches!(text, "get" | "set") { stage = 1; }
                    continue;
                }
            }
            stage = 1;
        }
        if stage == 1 {
            if text == "[" {
                let mut depth = 0i32;
                let mut cursor = index;
                let mut closed = false;
                while cursor < pieces.len() {
                    if pieces[cursor].kind != Tk::Comment {
                        if pieces[cursor].text == "[" { depth += 1; }
                        if pieces[cursor].text == "]" {
                            depth -= 1;
                            if depth == 0 {
                                index = cursor + 1;
                                closed = true;
                                break;
                            }
                        }
                    }
                    cursor += 1;
                }
                if !closed { return None; }
                stage = 2;
                continue;
            }
            if method_name_at(pieces, index) {
                index += 1;
                stage = 2;
                continue;
            }
            return None;
        }
        return if text == "(" { Some(index) } else { None };
    }
}

struct UnbracedLoop { scope: usize, body: usize, brace: i32 }

fn retreat_to_parent(current: &mut usize, parent: &[Option<usize>], scope: usize) {
    let mut cursor = *current;
    let mut guard = 0usize;
    loop {
        if cursor == scope {
            *current = parent.get(scope).copied().flatten().unwrap_or(0);
            return;
        }
        match parent.get(cursor).copied().flatten() {
            Some(next) => cursor = next,
            None => return,
        }
        guard += 1;
        if guard > parent.len() {
            return;
        }
    }
}

fn unbraced_ready(unbraced: &[UnbracedLoop], index: usize, paren: i32, bracket: i32, brace: i32) -> bool {
    unbraced.last().is_some_and(|top| index >= top.body && paren == 0 && bracket == 0 && brace == top.brace)
}

fn pop_unbraced(current: &mut usize, parent: &[Option<usize>], unbraced: &mut Vec<UnbracedLoop>, index: usize, paren: i32, bracket: i32, brace: i32) {
    while unbraced_ready(unbraced, index, paren, bracket, brace) {
        let scope = unbraced.pop().unwrap().scope;
        retreat_to_parent(current, parent, scope);
    }
}

fn finish_unbraced_statement(current: &mut usize, parent: &[Option<usize>], unbraced: &mut Vec<UnbracedLoop>, pieces: &[Piece], index: usize, paren: i32, bracket: i32, brace: i32) {
    if next_code(pieces, index + 1).is_some_and(|at| pieces[at].text == "else") {
        return;
    }
    pop_unbraced(current, parent, unbraced, index, paren, bracket, brace);
}

fn lexical_scopes(pieces: &[Piece]) -> Lexical {
    let mut parent = vec![None];
    let mut names: Vec<BTreeMap<String, ()>> = vec![BTreeMap::new()];
    let mut at = vec![0usize; pieces.len()];
    let mut fn_decls = Vec::new();
    let mut current = 0usize;
    let mut fn_scope = vec![0usize];
    let mut pending_body = false;
    let mut expr_scope: Option<usize> = None;
    let mut headers: Vec<ClassHeader> = Vec::new();
    let mut class_depth: Vec<i32> = Vec::new();
    let mut brace_depth = 0i32;
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut lexical_loops: Vec<(usize, usize)> = Vec::new();
    let mut unbraced: Vec<UnbracedLoop> = Vec::new();
    let mut i = 0usize;
    while i < pieces.len() {
        at[i] = current;
        if pieces[i].kind == Tk::Comment {
            i += 1;
            continue;
        }
        let text = pieces[i].text.as_str();
        if text == "(" { paren_depth += 1; }
        else if text == ")" { paren_depth = paren_depth.saturating_sub(1); }
        else if text == "[" { bracket_depth += 1; }
        else if text == "]" { bracket_depth = bracket_depth.saturating_sub(1); }
        if let Some(header) = headers.last_mut() {
            match text {
                "(" => header.paren += 1,
                ")" => { if header.paren > 0 { header.paren -= 1; } }
                "[" => header.bracket += 1,
                "]" => { if header.bracket > 0 { header.bracket -= 1; } }
                _ => {}
            }
        }
        if text == "class" && pieces[i].kind == Tk::Ident && prev_sig(pieces, i) != Some(".") {
            headers.push(ClassHeader { paren: 0, bracket: 0, brace: 0 });
        }
        if expr_scope == Some(current) && (text == ";" || text == "}") {
            current = parent.get(current).copied().flatten().unwrap_or(0);
            expr_scope = None;
            at[i] = current;
        }
        if text == ";" {
            finish_unbraced_statement(&mut current, &parent, &mut unbraced, pieces, i, paren_depth, bracket_depth, brace_depth);
        }
        if text == "function" && prev_sig(pieces, i) != Some(".") {
            let decl = is_fn_decl(pieces, i);
            let mut j = i + 1;
            while j < pieces.len() && pieces[j].kind == Tk::Comment { j += 1; }
            let mut fname = None;
            if j < pieces.len() && pieces[j].kind == Tk::Ident {
                fname = Some(pieces[j].text.clone());
                j += 1;
            }
            while j < pieces.len() && pieces[j].kind == Tk::Comment { j += 1; }
            let mut params = Vec::new();
            if j < pieces.len() && pieces[j].text == "(" {
                let (found, after) = collect_param_names(pieces, j);
                params = found;
                j = after;
            }
            if decl {
                if let Some(name) = &fname {
                    names[current].insert(name.clone(), ());
                    fn_decls.push((name.clone(), current, i));
                }
            }
            let id = names.len();
            parent.push(Some(current));
            names.push(BTreeMap::new());
            current = id;
            fn_scope.push(current);
            if let Some(name) = fname {
                names[current].insert(name, ());
            }
            for param in params {
                names[current].insert(param, ());
            }
            pending_body = true;
            i += 1;
            while i < j && i < pieces.len() {
                at[i] = current;
                i += 1;
            }
            continue;
        }
        if text == "catch" {
            let mut j = i + 1;
            while j < pieces.len() && pieces[j].kind == Tk::Comment { j += 1; }
            let mut params = Vec::new();
            if j < pieces.len() && pieces[j].text == "(" {
                let (found, after) = collect_param_names(pieces, j);
                params = found;
                j = after;
            }
            let id = names.len();
            parent.push(Some(current));
            names.push(BTreeMap::new());
            current = id;
            for param in params {
                names[current].insert(param, ());
            }
            pending_body = true;
            i += 1;
            while i < j && i < pieces.len() {
                at[i] = current;
                i += 1;
            }
            continue;
        }
        if text == "=>" {
            let params = arrow_params(pieces, i);
            let id = names.len();
            parent.push(Some(current));
            names.push(BTreeMap::new());
            current = id;
            for param in params {
                names[current].insert(param, ());
            }
            let mut k = i + 1;
            while k < pieces.len() && pieces[k].kind == Tk::Comment { k += 1; }
            if k < pieces.len() && pieces[k].text == "{" {
                pending_body = true;
            } else {
                expr_scope = Some(current);
            }
            i += 1;
            continue;
        }
        if class_depth.last().copied() == Some(brace_depth) {
            if let Some(paren_at) = class_method_paren(pieces, i) {
                let (params, after) = collect_param_names(pieces, paren_at);
                let mut body_at = after;
                while body_at < pieces.len() && pieces[body_at].kind == Tk::Comment { body_at += 1; }
                if pieces.get(body_at).is_some_and(|piece| piece.text == "{") {
                    let id = names.len();
                    parent.push(Some(current));
                    names.push(BTreeMap::new());
                    current = id;
                    fn_scope.push(current);
                    for param in params {
                        names[current].insert(param, ());
                    }
                    pending_body = true;
                    while i < body_at && i < pieces.len() {
                        at[i] = current;
                        i += 1;
                    }
                    continue;
                }
            }
        }
        if text == "{" {
            let opens_class = headers.last().is_some_and(|header| header.paren == 0 && header.bracket == 0 && header.brace == 0);
            if opens_class {
                headers.pop();
            } else if let Some(header) = headers.last_mut() {
                header.brace += 1;
            }
            brace_depth += 1;
            if opens_class {
                class_depth.push(brace_depth);
            }
            if pending_body {
                pending_body = false;
            } else if lexical_loops.last().is_some_and(|(body, _)| *body == i) {
                let (_, scope_id) = lexical_loops.pop().unwrap();
                current = scope_id;
                expr_scope = None;
            } else {
                let id = names.len();
                parent.push(Some(current));
                names.push(BTreeMap::new());
                current = id;
            }
            i += 1;
            continue;
        }
        if text == "}" {
            pop_unbraced(&mut current, &parent, &mut unbraced, i, paren_depth, bracket_depth, brace_depth);
            if class_depth.last().copied() == Some(brace_depth) {
                class_depth.pop();
            }
            if let Some(header) = headers.last_mut() {
                if header.brace > 0 { header.brace -= 1; }
            }
            if brace_depth > 0 { brace_depth -= 1; }
            if current != 0 {
                if fn_scope.last().copied() == Some(current) {
                    fn_scope.pop();
                }
                current = parent.get(current).copied().flatten().unwrap_or(0);
            }
            finish_unbraced_statement(&mut current, &parent, &mut unbraced, pieces, i, paren_depth, bracket_depth, brace_depth);
            pending_body = false;
            i += 1;
            continue;
        }
        if matches!(text, "let" | "const" | "var") && is_decl_keyword(pieces, i) {
            if matches!(text, "let" | "const") {
                if let Some(body) = for_lexical_body(pieces, i) {
                    let id = names.len();
                    parent.push(Some(current));
                    names.push(BTreeMap::new());
                    current = id;
                    bind_declarators(pieces, i + 1, &mut names[current]);
                    if pieces[body].text == "{" {
                        lexical_loops.push((body, id));
                    } else {
                        unbraced.push(UnbracedLoop { scope: id, body, brace: brace_depth });
                    }
                    i += 1;
                    continue;
                }
            }
            let is_var = text == "var";
            let target = if is_var { fn_scope.last().copied().unwrap_or(0) } else { current };
            if target < names.len() {
                bind_declarators(pieces, i + 1, &mut names[target]);
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    Lexical { parent, names, at, fn_decls }
}

fn prev_sig<'a>(pieces: &'a [Piece], index: usize) -> Option<&'a str> {
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        if pieces[cursor].kind != Tk::Comment {
            return Some(pieces[cursor].text.as_str());
        }
    }
    None
}

fn is_fn_decl(pieces: &[Piece], index: usize) -> bool {
    matches!(prev_sig(pieces, index), None | Some(";" | "{" | "}" | "else" | "do" | "export" | "=>"))
}

fn is_decl_keyword(pieces: &[Piece], index: usize) -> bool {
    matches!(prev_sig(pieces, index), None | Some(";" | "{" | "}" | "(" | "," | "=" | "=>" | "else" | "do" | "export"))
}

fn collect_param_names(pieces: &[Piece], open: usize) -> (Vec<String>, usize) {
    let mut names = Vec::new();
    let mut depth = 0i32;
    let mut at_binding = true;
    let mut i = open;
    while i < pieces.len() {
        if pieces[i].kind == Tk::Comment { i += 1; continue; }
        let text = pieces[i].text.as_str();
        if text == "(" {
            depth += 1;
            if depth > 1 { at_binding = false; }
            i += 1;
            continue;
        }
        if text == ")" {
            depth -= 1;
            i += 1;
            if depth == 0 { return (names, i); }
            continue;
        }
        if depth == 1 && (text == "," || text == "...") {
            at_binding = true;
            i += 1;
            continue;
        }
        if depth == 1 && text == "=" {
            at_binding = false;
            i += 1;
            continue;
        }
        if depth == 1 && at_binding && pieces[i].kind == Tk::Ident {
            names.push(pieces[i].text.clone());
            at_binding = false;
            i += 1;
            continue;
        }
        i += 1;
    }
    (names, i)
}

fn arrow_params(pieces: &[Piece], arrow: usize) -> Vec<String> {
    let mut j = arrow;
    while j > 0 {
        j -= 1;
        if pieces[j].kind != Tk::Comment { break; }
    }
    if pieces.get(j).map(|piece| piece.text.as_str()) == Some(")") {
        let mut depth = 0i32;
        let mut k = j;
        loop {
            if pieces[k].text == ")" { depth += 1; }
            if pieces[k].text == "(" {
                depth -= 1;
                if depth == 0 { return collect_param_names(pieces, k).0; }
            }
            if k == 0 { break; }
            k -= 1;
        }
        Vec::new()
    } else if pieces.get(j).is_some_and(|piece| piece.kind == Tk::Ident) {
        vec![pieces[j].text.clone()]
    } else {
        Vec::new()
    }
}

fn bind_declarators(pieces: &[Piece], start: usize, names: &mut BTreeMap<String, ()>) {
    let mut i = start;
    let mut depth = 0i32;
    let mut expect_name = true;
    while i < pieces.len() {
        if pieces[i].kind == Tk::Comment { i += 1; continue; }
        let text = pieces[i].text.as_str();
        if depth == 0 && (text == ";" || text == ")") { break; }
        if matches!(text, "{" | "(" | "[") {
            depth += 1;
            expect_name = false;
            i += 1;
            continue;
        }
        if matches!(text, "}" | ")" | "]") {
            depth -= 1;
            if depth < 0 { break; }
            i += 1;
            continue;
        }
        if depth == 0 && text == "," { expect_name = true; i += 1; continue; }
        if depth == 0 && text == "=" { expect_name = false; i += 1; continue; }
        if depth == 0 && expect_name && pieces[i].kind == Tk::Ident {
            names.insert(pieces[i].text.clone(), ());
            expect_name = false;
        }
        i += 1;
    }
}

fn fold_literals(pieces: &mut Vec<Piece>) {
    let mut scopes = lexical_scopes(pieces);
    let mut index = 0;
    while index + 1 < pieces.len() {
        if pieces[index].text == "!" && is_zero(&pieces[index + 1].text) {
            pieces[index] = Piece { kind: Tk::Ident, text: "true".into(), nl: pieces[index].nl };
            pieces.remove(index + 1);
            scopes.drop_at(index + 1);
            continue;
        }
        if pieces[index].text == "!" && is_one(&pieces[index + 1].text) {
            pieces[index] = Piece { kind: Tk::Ident, text: "false".into(), nl: pieces[index].nl };
            pieces.remove(index + 1);
            scopes.drop_at(index + 1);
            continue;
        }
        if pieces[index].text == "void" && is_zero(&pieces[index + 1].text) {
            if !scopes.binds(index, "undefined") {
                pieces[index] = Piece { kind: Tk::Ident, text: "undefined".into(), nl: pieces[index].nl };
                pieces.remove(index + 1);
                scopes.drop_at(index + 1);
                continue;
            }
        }
        index += 1;
    }
}

fn is_zero(text: &str) -> bool { text == "0" || text == "0.0" || text == "0x0" || text == "0x00" }
fn is_one(text: &str) -> bool { text == "1" || text == "0x1" }

fn fold_member_strings(pieces: &mut Vec<Piece>) {
    let mut index = 0;
    while index + 3 < pieces.len() {
        let head = &pieces[index];
        let can_dot = head.kind == Tk::Ident || head.text == ")";
        if can_dot && pieces[index + 1].text == "[" && pieces[index + 2].kind == Tk::Str && pieces[index + 3].text == "]" && is_property_name(&pieces[index + 2].text) {
            let name = pieces[index + 2].text.clone();
            pieces[index + 1] = Piece { kind: Tk::Op, text: ".".into(), nl: false };
            pieces[index + 2] = Piece { kind: Tk::Ident, text: name, nl: false };
            pieces.remove(index + 3);
            continue;
        }
        index += 1;
    }
}

fn is_property_name(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c == '_' || c == '$' || c.is_ascii_alphabetic() => chars.all(|c| c == '_' || c == '$' || c.is_ascii_alphanumeric()),
        _ => false,
    }
}

fn fold_string_array(pieces: &mut Vec<Piece>) {
    let mut arrays: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut index = 0;
    while index + 4 < pieces.len() {
        if matches!(pieces[index].text.as_str(), "var" | "let" | "const") && pieces[index + 1].kind == Tk::Ident && pieces[index + 2].text == "=" && pieces[index + 3].text == "[" {
            let name = pieces[index + 1].text.clone();
            let mut cursor = index + 4;
            let mut values = Vec::new();
            let mut ok = true;
            while cursor < pieces.len() && pieces[cursor].text != "]" {
                if pieces[cursor].kind == Tk::Str {
                    values.push(pieces[cursor].text.clone());
                } else if pieces[cursor].text != "," {
                    ok = false;
                    break;
                }
                cursor += 1;
            }
            if ok && cursor < pieces.len() {
                arrays.insert(name, values);
            }
        }
        index += 1;
    }
    let mut scopes = lexical_scopes(pieces);
    let mut decoders: Vec<(String, String, i64, usize)> = Vec::new();
    for (name, scope, at) in &scopes.fn_decls {
        if let Some((array, offset)) = decoder_at(pieces, *at) {
            if arrays.contains_key(&array) && binding_is_stable(pieces, &array) && decoder_binding_is_stable(pieces, &scopes, name, *scope) {
                decoders.push((name.clone(), array, offset, *scope));
            }
        }
    }
    if decoders.is_empty() {
        return;
    }
    index = 0;
    while index + 3 < pieces.len() {
        if pieces[index].kind == Tk::Ident && pieces[index + 1].text == "(" && pieces[index + 3].text == ")" {
            let found = scopes.resolve_scope(index, &pieces[index].text);
            if let Some((_, array, offset, _)) = decoders.iter().find(|item| item.0 == pieces[index].text && found == Some(item.3)) {
                if let Some(number) = parse_int(&pieces[index + 2].text) {
                    let slot = number - offset;
                    if slot >= 0 {
                        if let Some(value) = arrays.get(array).and_then(|items| items.get(slot as usize)) {
                            pieces[index] = Piece { kind: Tk::Str, text: value.clone(), nl: pieces[index].nl };
                            pieces.drain(index + 1..index + 4);
                            scopes.drop_range(index + 1, index + 4);
                            continue;
                        }
                    }
                }
            }
        }
        index += 1;
    }
}

fn decoder_at(pieces: &[Piece], index: usize) -> Option<(String, i64)> {
    if pieces.get(index)?.text != "function" { return None; }
    if pieces.get(index + 1)?.kind != Tk::Ident { return None; }
    if pieces.get(index + 2)?.text != "(" { return None; }
    let param = pieces.get(index + 3)?;
    if param.kind != Tk::Ident { return None; }
    if pieces.get(index + 4)?.text != ")" { return None; }
    if pieces.get(index + 5)?.text != "{" { return None; }
    if pieces.get(index + 6)?.text != "return" { return None; }
    let array = pieces.get(index + 7)?;
    if array.kind != Tk::Ident { return None; }
    if pieces.get(index + 8)?.text != "[" { return None; }
    if pieces.get(index + 9)?.text != param.text { return None; }
    let mut offset = 0i64;
    if pieces.get(index + 10).map(|piece| piece.text == "-").unwrap_or(false) {
        if let Some(num) = pieces.get(index + 11).and_then(|piece| parse_int(&piece.text)) {
            offset = num;
        }
    }
    Some((array.text.clone(), offset))
}

fn decoder_binding_is_stable(pieces: &[Piece], scopes: &Lexical, name: &str, scope: usize) -> bool {
    let mut index = 0;
    while index < pieces.len() {
        if pieces[index].kind == Tk::Ident && pieces[index].text == name && binding_write(pieces, index) && scopes.resolve_scope(index, name) == Some(scope) {
            return false;
        }
        index += 1;
    }
    true
}

fn binding_write(pieces: &[Piece], index: usize) -> bool {
    if index > 0 && matches!(pieces[index - 1].text.as_str(), "." | "?.") {
        return false;
    }
    let next = pieces.get(index + 1).map(|piece| piece.text.as_str()).unwrap_or("");
    if matches!(next, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "<<=" | ">>=" | ">>>=" | "&=" | "|=" | "^=" | "&&=" | "||=" | "??=" | "++" | "--") {
        return true;
    }
    if for_in_of_assignment(pieces, index) {
        return true;
    }
    index > 0 && matches!(pieces[index - 1].text.as_str(), "++" | "--" | "delete")
}

enum LoopBind { Bare, Var, Lexical }

fn loop_binding_kind(pieces: &[Piece], index: usize) -> Option<LoopBind> {
    let next_at = next_code(pieces, index + 1)?;
    if !matches!(pieces[next_at].text.as_str(), "in" | "of") {
        return None;
    }
    let prev_at = prev_code(pieces, index)?;
    let prev = pieces[prev_at].text.as_str();
    let open_at = if prev == "(" {
        prev_at
    } else if matches!(prev, "var" | "let" | "const") {
        match prev_code(pieces, prev_at) {
            Some(at) if pieces[at].text == "(" => at,
            _ => return None,
        }
    } else {
        return None;
    };
    let head_at = prev_code(pieces, open_at)?;
    let is_for = pieces[head_at].text == "for"
        || (pieces[head_at].text == "await" && prev_code(pieces, head_at).is_some_and(|at| pieces[at].text == "for"));
    if !is_for {
        return None;
    }
    Some(match prev {
        "var" => LoopBind::Var,
        "let" | "const" => LoopBind::Lexical,
        _ => LoopBind::Bare,
    })
}

fn for_in_of_assignment(pieces: &[Piece], index: usize) -> bool {
    // A let or const loop binding is a block-scoped shadow, not a write of the outer name.
    matches!(loop_binding_kind(pieces, index), Some(LoopBind::Bare | LoopBind::Var))
}

fn for_lexical_body(pieces: &[Piece], keyword: usize) -> Option<usize> {
    let open = prev_code(pieces, keyword)?;
    if pieces[open].text != "(" {
        return None;
    }
    let head = prev_code(pieces, open)?;
    let is_for = pieces[head].text == "for"
        || (pieces[head].text == "await" && prev_code(pieces, head).is_some_and(|at| pieces[at].text == "for"));
    if !is_for {
        return None;
    }
    let name = next_code(pieces, keyword + 1)?;
    if !matches!(loop_binding_kind(pieces, name), Some(LoopBind::Lexical)) {
        return None;
    }
    let mut depth = 0i32;
    let mut index = open;
    while index < pieces.len() {
        if pieces[index].kind != Tk::Comment {
            if pieces[index].text == "(" {
                depth += 1;
            } else if pieces[index].text == ")" {
                depth -= 1;
                if depth == 0 {
                    return next_code(pieces, index + 1);
                }
            }
        }
        index += 1;
    }
    None
}

fn fold_shadowed_loop_calls(pieces: &mut Vec<Piece>) {
    let scopes = lexical_scopes(pieces);
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut index = 0;
    while index < pieces.len() {
        if pieces[index].kind == Tk::Ident && pieces[index].text == "for" {
            if let Some((name, literal, body_open, body_close, scope)) = shadowed_of_loop(pieces, &scopes, index) {
                let mut cursor = body_open + 1;
                while cursor < body_close {
                    if pieces[cursor].kind == Tk::Ident && pieces[cursor].text == name && scopes.resolve_scope(cursor, &name) == Some(scope) {
                        if let Some(end) = direct_call_end(pieces, cursor) {
                            if end <= body_close {
                                replacements.push((cursor, end, literal.clone()));
                                cursor = end;
                                continue;
                            }
                        }
                    }
                    cursor += 1;
                }
            }
        }
        index += 1;
    }
    replacements.sort_by(|left, right| right.0.cmp(&left.0));
    let mut applied: Vec<(usize, usize)> = Vec::new();
    for (start, end, literal) in replacements {
        if start >= end || end > pieces.len() || applied.iter().any(|(lo, hi)| start < *hi && *lo < end) {
            continue;
        }
        pieces[start] = Piece { kind: Tk::Str, text: literal, nl: pieces[start].nl };
        pieces.drain(start + 1..end);
        applied.push((start, end));
    }
}

fn shadowed_of_loop(pieces: &[Piece], scopes: &Lexical, for_at: usize) -> Option<(String, String, usize, usize, usize)> {
    let mut cursor = next_code(pieces, for_at + 1)?;
    if pieces[cursor].text == "await" {
        cursor = next_code(pieces, cursor + 1)?;
    }
    if pieces[cursor].text != "(" {
        return None;
    }
    cursor = next_code(pieces, cursor + 1)?;
    if !matches!(pieces[cursor].text.as_str(), "let" | "const") {
        return None;
    }
    cursor = next_code(pieces, cursor + 1)?;
    if pieces[cursor].kind != Tk::Ident {
        return None;
    }
    let name = pieces[cursor].text.clone();
    let scope = scopes.resolve_scope(cursor, &name)?;
    cursor = next_code(pieces, cursor + 1)?;
    if pieces[cursor].text != "of" {
        return None;
    }
    cursor = next_code(pieces, cursor + 1)?;
    if pieces[cursor].text != "[" {
        return None;
    }
    cursor = next_code(pieces, cursor + 1)?;
    let (literal, after) = arrow_literal_end(pieces, cursor)?;
    let bracket = next_code(pieces, after)?;
    if pieces[bracket].text != "]" {
        return None;
    }
    let close = next_code(pieces, bracket + 1)?;
    if pieces[close].text != ")" {
        return None;
    }
    let body = next_code(pieces, close + 1)?;
    if pieces[body].text != "{" {
        return None;
    }
    let end = matching_closer(pieces, body, "{", "}")?;
    Some((name, literal, body, end, scope))
}

fn arrow_literal_end(pieces: &[Piece], at: usize) -> Option<(String, usize)> {
    let body = if pieces.get(at)?.text == "(" {
        let close = matching_closer(pieces, at, "(", ")")?;
        let arrow = next_code(pieces, close + 1)?;
        if pieces[arrow].text != "=>" {
            return None;
        }
        next_code(pieces, arrow + 1)?
    } else if pieces.get(at)?.kind == Tk::Ident {
        let arrow = next_code(pieces, at + 1)?;
        if pieces[arrow].text != "=>" {
            return None;
        }
        next_code(pieces, arrow + 1)?
    } else {
        return None;
    };
    if pieces.get(body)?.kind != Tk::Str {
        return None;
    }
    Some((pieces[body].text.clone(), body + 1))
}

fn direct_call_end(pieces: &[Piece], index: usize) -> Option<usize> {
    if prev_code(pieces, index).is_some_and(|at| matches!(pieces[at].text.as_str(), "." | "?." | "new")) {
        return None;
    }
    let open = next_code(pieces, index + 1)?;
    if pieces[open].text != "(" {
        return None;
    }
    let close = matching_closer(pieces, open, "(", ")")?;
    Some(close + 1)
}

fn matching_closer(pieces: &[Piece], open: usize, open_text: &str, close_text: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut index = open;
    while index < pieces.len() {
        if pieces[index].kind != Tk::Comment {
            if pieces[index].text == open_text {
                depth += 1;
            } else if pieces[index].text == close_text {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
        }
        index += 1;
    }
    None
}

fn binding_is_stable(pieces: &[Piece], name: &str) -> bool {
    let mut index = 0;
    let mut skipped_init = false;
    while index < pieces.len() {
        if pieces[index].kind == Tk::Ident && pieces[index].text == name {
            let next = pieces.get(index + 1).map(|piece| piece.text.as_str()).unwrap_or("");
            if !skipped_init && next == "=" && pieces.get(index + 2).map(|piece| piece.text == "[").unwrap_or(false) {
                skipped_init = true;
                index = skip_bracket(pieces, index + 2);
                continue;
            }
            // A returned, yielded, or otherwise published binding can be mutated by the caller.
            // Only the initializer and unread element lookups keep the array stable.
            if index > 0 && matches!(pieces[index - 1].text.as_str(), "++" | "--" | "delete") {
                return false;
            }
            if next == "[" && element_read_only(pieces, index + 1) {
                index = skip_bracket(pieces, index + 1);
                continue;
            }
            return false;
        }
        index += 1;
    }
    true
}

fn skip_bracket(pieces: &[Piece], open: usize) -> usize {
    let mut depth = 0i32;
    let mut index = open;
    while index < pieces.len() {
        if pieces[index].text == "[" { depth += 1; }
        if pieces[index].text == "]" {
            depth -= 1;
            if depth == 0 { return index + 1; }
        }
        index += 1;
    }
    pieces.len()
}

fn element_read_only(pieces: &[Piece], open: usize) -> bool {
    let close = skip_bracket(pieces, open);
    !matches!(
        pieces.get(close).map(|piece| piece.text.as_str()),
        Some("=" | "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "<<=" | ">>=" | ">>>=" | "&=" | "|=" | "^=" | "&&=" | "||=" | "??=" | "++" | "--")
    )
}

fn parse_int(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).ok();
    }
    text.parse().ok()
}

fn literal_piece(script: &str, token: &Tok) -> Piece {
    match decode_js_string(token.text(script)) {
        Ok(text) => Piece { kind: Tk::Str, text, nl: token.nl },
        Err(_) => Piece { kind: Tk::Op, text: token.text(script).to_string(), nl: token.nl },
    }
}

fn hex4_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    let hex = std::str::from_utf8(bytes.get(at..at + 4).ok_or("short unicode escape")?).map_err(|_| "unicode escape is not utf-8")?;
    u32::from_str_radix(hex, 16).map_err(|_| "unicode escape is invalid".into())
}

fn decode_js_string(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return Err("string is empty".into());
    }
    let quote = bytes[0];
    let mut i = 1;
    let mut out = String::new();
    while i < bytes.len() {
        let c = bytes[i];
        if c == quote {
            return Ok(out);
        }
        if c == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err("string escape is truncated".into());
            }
            if let Some(len) = line_terminator_len(bytes, i) {
                i += len;
                continue;
            }
            let esc = bytes[i];
            match esc {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'v' => out.push('\u{000b}'),
                b'\\' | b'\'' | b'"' | b'`' => out.push(esc as char),
                b'0'..=b'7' => {
                    let (value, consumed) = legacy_octal(bytes, i);
                    out.push(char::from_u32(value).ok_or("octal escape is not a character")?);
                    i += consumed;
                    continue;
                }
                b'x' => {
                    let hex = std::str::from_utf8(bytes.get(i + 1..i + 3).ok_or("short hex escape")?).map_err(|_| "hex escape is not utf-8")?;
                    let value = u32::from_str_radix(hex, 16).map_err(|_| "hex escape is invalid")?;
                    out.push(char::from_u32(value).ok_or("hex escape is not a character")?);
                    i += 2;
                }
                b'u' => {
                    if bytes.get(i + 1) == Some(&b'{') {
                        let end = bytes[i + 2..].iter().position(|b| *b == b'}').ok_or("unterminated unicode escape")?;
                        let hex = std::str::from_utf8(&bytes[i + 2..i + 2 + end]).map_err(|_| "unicode escape is not utf-8")?;
                        if hex.is_empty() || hex.len() > 6 { return Err("unicode escape is not a scalar".into()); }
                        let value = u32::from_str_radix(hex, 16).map_err(|_| "unicode escape is invalid")?;
                        out.push(char::from_u32(value).ok_or("unicode escape is not a scalar")?);
                        i += end + 2;
                    } else {
                        let unit = hex4_at(bytes, i + 1)?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            let pair_at = i + 5;
                            if bytes.get(pair_at) == Some(&b'\\') && bytes.get(pair_at + 1) == Some(&b'u') && bytes.get(pair_at + 2) != Some(&b'{') {
                                if let Ok(low) = hex4_at(bytes, pair_at + 2) {
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        let scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                                        out.push(char::from_u32(scalar).ok_or("unicode escape is not a scalar")?);
                                        i = pair_at + 6;
                                        continue;
                                    }
                                }
                            }
                            return Err("unicode escape is an unpaired surrogate".into());
                        }
                        if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err("unicode escape is an unpaired surrogate".into());
                        }
                        out.push(char::from_u32(unit).ok_or("unicode escape is not a scalar")?);
                        i += 4;
                    }
                }
                other => out.push(other as char),
            }
            i += 1;
            continue;
        }
        let ch = script_char_at(raw, i);
        out.push(ch);
        i += ch.len_utf8();
    }
    Err("unterminated string".into())
}

fn script_char_at(text: &str, index: usize) -> char {
    text[index..].chars().next().unwrap_or('\u{fffd}')
}

fn print_tokens(script: &str, tokens: &[Tok], pretty: bool) -> String {
    let pieces: Vec<Piece> = tokens.iter().map(|token| {
        if token.kind == Tk::Str {
            literal_piece(script, token)
        } else {
            Piece { kind: token.kind, text: token.text(script).to_string(), nl: token.nl }
        }
    }).collect();
    print_pieces(&pieces, pretty)
}

fn print_pieces(pieces: &[Piece], pretty: bool) -> String {
    let mut out = String::new();
    let mut indent = 0i32;
    let mut paren = 0i32;
    let mut for_paren = None;
    let mut at_line_start = true;
    for (index, piece) in pieces.iter().enumerate() {
        if piece.kind == Tk::Comment && piece.text.starts_with("//") {
            if !at_line_start { out.push('\n'); }
            push_indent(&mut out, indent);
            out.push_str(&piece.text);
            out.push('\n');
            at_line_start = true;
            continue;
        }
        if piece.kind == Tk::Comment && piece.text.starts_with("/*") {
            if !at_line_start { out.push(' '); }
            out.push_str(&piece.text);
            at_line_start = false;
            continue;
        }
        let text = if piece.kind == Tk::Str { quote_js(&piece.text) } else { piece.text.clone() };
        if piece.nl && !at_line_start {
            out.push('\n');
            if pretty { push_indent(&mut out, indent); }
            at_line_start = false;
        }
        if pretty && text == "{" {
            if !at_line_start && !piece.nl { out.push(' '); }
            out.push('{');
            out.push('\n');
            indent += 1;
            at_line_start = true;
            continue;
        }
        if pretty && text == "}" {
            indent = (indent - 1).max(0);
            if !at_line_start { out.push('\n'); }
            push_indent(&mut out, indent);
            out.push('}');
            at_line_start = false;
            continue;
        }
        if at_line_start && pretty {
            push_indent(&mut out, indent);
            at_line_start = false;
        } else if needs_space(pieces, index) {
            out.push(' ');
        }
        if text == "(" { paren += 1; }
        if text == ")" { paren -= 1; if for_paren == Some(paren) { for_paren = None; } }
        if piece.kind == Tk::Ident && text == "for" { for_paren = Some(paren); }
        out.push_str(&text);
        if pretty && text == ";" && paren == 0 && for_paren.is_none() {
            out.push('\n');
            at_line_start = true;
        }
        if pretty && text == "," && paren == 0 {
            out.push('\n');
            at_line_start = true;
        }
    }
    if !out.ends_with('\n') { out.push('\n'); }
    out
}

fn needs_space(pieces: &[Piece], index: usize) -> bool {
    if index == 0 { return false; }
    let prev = &pieces[index - 1];
    let cur = &pieces[index];
    if prev.text == "." || cur.text == "." || prev.text == "?." || cur.text == "?." || prev.text == "..." || cur.text == "(" || cur.text == ")" || cur.text == "[" || cur.text == "]" || cur.text == "," || cur.text == ";" || cur.text == ":" {
        return false;
    }
    if prev.text == "(" || prev.text == "[" || prev.text == "!" || prev.text == "{" {
        return false;
    }
    true
}

fn push_indent(out: &mut String, indent: i32) {
    for _ in 0..indent.max(0) {
        out.push_str("    ");
    }
}

fn quote_js(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let bit_len = (message.len() as u64).saturating_mul(8);
    let mut data = Vec::with_capacity(message.len() + 72);
    data.extend_from_slice(message);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f); h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes()); }
    out
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let dig = sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in dig {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn prefixed(prefix: &str, bytes: &[u8]) -> String {
    format!("{prefix}_{}", hex_digest(bytes))
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn arr(items: Vec<Json>) -> Json { Arr(items) }
fn js(text: impl Into<String>) -> Json { Str(text.into()) }
fn jn(value: u64) -> Json { Num(value.to_string()) }
fn jni(value: i64) -> Json { Num(value.to_string()) }
fn jb(value: bool) -> Json { Bool(value) }

fn field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value { Obj(map) => map.get(key), _ => None }
}
fn required_str<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    match field(value, key) {
        Some(Str(text)) if !text.is_empty() => Ok(text),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("Missing {key}")),
    }
}
fn optional_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    match field(value, key) { Some(Str(text)) => Some(text), _ => None }
}
fn optional_bool(value: &Json, key: &str, default: bool) -> Result<bool, String> {
    match field(value, key) {
        None => Ok(default),
        Some(Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}
fn optional_i64(value: &Json, key: &str) -> Result<Option<i64>, String> {
    match field(value, key) {
        None => Ok(None),
        Some(Num(text)) | Some(Str(text)) => text.parse().map(Some).map_err(|_| format!("{key} must be an integer")),
        Some(_) => Err(format!("{key} must be an integer")),
    }
}

fn json_u32(value: Option<&Json>) -> Option<u32> {
    match value {
        Some(Num(text)) | Some(Str(text)) => text.parse().ok(),
        _ => None,
    }
}

fn strip_bom(text: &str) -> &str { text.strip_prefix('\u{feff}').unwrap_or(text) }

fn parse_json(text: &str) -> Result<Json, String> {
    if text.len() > MAX_JSON { return Err(format!("JSON exceeds {MAX_JSON} bytes")); }
    let mut parser = Parser { b: text.as_bytes(), i: 0 };
    let value = parser.value(0)?;
    parser.ws();
    if parser.i != parser.b.len() { return Err("Trailing JSON data".into()); }
    Ok(value)
}

struct Parser<'a> { b: &'a [u8], i: usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') { self.i += 1; } }
    fn take(&mut self, c: u8) -> bool { self.ws(); if self.b.get(self.i) == Some(&c) { self.i += 1; true } else { false } }
    fn hex(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() { return Err("Short unicode escape".into()); }
        let v = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| "Invalid unicode")?;
        self.i += 4;
        u32::from_str_radix(v, 16).map_err(|_| "Invalid unicode escape".into())
    }
    fn str(&mut self) -> Result<String, String> {
        if !self.take(b'"') { return Err("Expected quoted text".into()); }
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("Unterminated text")?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".into()),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("Missing escape")?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8), b'f' => out.push(12), b'n' => out.push(10), b'r' => out.push(13), b't' => out.push(9),
                        b'u' => {
                            let mut n = self.hex()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") { return Err("Missing surrogate".into()); }
                                self.i += 2;
                                let low = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&low) { return Err("Invalid surrogate".into()); }
                                n = 0x10000 + ((n - 0xd800) << 10) + (low - 0xdc00);
                            }
                            let ch = char::from_u32(n).ok_or("Invalid unicode scalar")?;
                            let mut buf = [0u8; 4];
                            out.extend(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                0..=31 => return Err("Unescaped control character".into()),
                _ => out.push(c),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 64 { return Err("JSON nesting limit exceeded".into()); }
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'"') => Ok(Str(self.str()?)),
            Some(b'{') => {
                self.i += 1;
                let mut m = BTreeMap::new();
                if self.take(b'}') { return Ok(Obj(m.into())); }
                loop {
                    let k = self.str()?;
                    if !self.take(b':') { return Err("Missing colon".into()); }
                    if m.insert(k, self.value(depth + 1)?).is_some() { return Err("Duplicate JSON field".into()); }
                    if self.take(b'}') { break; }
                    if !self.take(b',') { return Err("Missing comma".into()); }
                }
                Ok(Obj(m.into()))
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.take(b']') { return Ok(Arr(v)); }
                loop {
                    v.push(self.value(depth + 1)?);
                    if self.take(b']') { break; }
                    if !self.take(b',') { return Err("Missing comma".into()); }
                }
                Ok(Arr(v))
            }
            Some(b't') => self.literal(b"true", Bool(true)),
            Some(b'f') => self.literal(b"false", Bool(false)),
            Some(b'n') => self.literal(b"null", Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                if self.b[self.i] == b'-' { self.i += 1; }
                match self.b.get(self.i) {
                    Some(b'0') => self.i += 1,
                    Some(b'1'..=b'9') => while matches!(self.b.get(self.i), Some(b'0'..=b'9')) { self.i += 1 },
                    _ => return Err("Invalid number".into()),
                }
                if self.b.get(self.i) == Some(&b'.') {
                    self.i += 1;
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) { self.i += 1 }
                    if self.i == n { return Err("Missing fraction".into()); }
                }
                if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                    self.i += 1;
                    if matches!(self.b.get(self.i), Some(b'+' | b'-')) { self.i += 1 }
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) { self.i += 1 }
                    if self.i == n { return Err("Missing exponent".into()); }
                }
                Ok(Num(std::str::from_utf8(&self.b[start..self.i]).unwrap().into()))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn literal(&mut self, w: &[u8], v: Json) -> Result<Json, String> {
        if self.b.get(self.i..self.i + w.len()) != Some(w) { return Err("Invalid literal".into()); }
        self.i += w.len();
        Ok(v)
    }
}

struct KeptFile { rel: String, bytes: Vec<u8>, sha: String }

#[derive(Clone, Copy)]
struct SemLimits {
    primitive_candidates: u64,
    primitive_bytes: u64,
    expression_depth: u32,
    getter_expansions: u64,
    alias_selections: u64,
    wrapper_visits: u64,
    wrapper_depth: u32,
    max_nodes: u64,
    max_nodes_per_file: u64,
    max_unknowns: u64,
    max_unknowns_per_file: u64,
}

impl Default for SemLimits {
    fn default() -> Self {
        Self {
            primitive_candidates: 256,
            primitive_bytes: 1_048_576,
            expression_depth: 256,
            getter_expansions: 512,
            alias_selections: 512,
            wrapper_visits: 1_000_000,
            wrapper_depth: 128,
            max_nodes: 100_000,
            max_nodes_per_file: 20_000,
            max_unknowns: 100_000,
            max_unknowns_per_file: 20_000,
        }
    }
}

#[derive(Clone, Copy)]
struct Job {
    deadline: Instant,
    per: Duration,
    heap_limit: usize,
}

fn job_from(args: &Json, per_default: i64, total_default: i64) -> Result<Job, String> {
    check_timeouts(args)?;
    let per = optional_i64(args, "analysis_timeout_ms")?.unwrap_or(per_default);
    let total = optional_i64(args, "total_analysis_timeout_ms")?.unwrap_or(total_default.max(per));
    if per > total {
        return Err(format!("analysis_timeout_ms {per} ms must be less than or equal to total_analysis_timeout_ms {total} ms"));
    }
    if !(1..=MAX_ANALYSIS_TIMEOUT_MS).contains(&per) {
        return Err(format!("analysis_timeout_ms must be from 1 to {MAX_ANALYSIS_TIMEOUT_MS}"));
    }
    if !(1..=MAX_ANALYSIS_TIMEOUT_MS).contains(&total) {
        return Err(format!("total_analysis_timeout_ms must be from 1 to {MAX_ANALYSIS_TIMEOUT_MS}"));
    }
    let heap = optional_i64(args, "max_heap_mb")?.unwrap_or(1024);
    let deadline = Instant::now().checked_add(Duration::from_millis(total as u64)).ok_or_else(|| "total_analysis_timeout_ms is too large".to_string())?;
    Ok(Job {
        deadline,
        per: Duration::from_millis(per as u64),
        heap_limit: (heap as usize).saturating_mul(1024 * 1024),
    })
}

fn sem_limits(args: &Json) -> Result<SemLimits, String> {
    let mut limits = SemLimits::default();
    if let Some(value) = field(args, "semantic_precision") {
        let Obj(map) = value else { return Err("semantic_precision must be an object".into()); };
        limits.primitive_candidates = positive(map_i64(map, "primitive_candidates", limits.primitive_candidates as i64)?, "primitive_candidates")? as u64;
        limits.primitive_bytes = positive(map_i64(map, "primitive_bytes", limits.primitive_bytes as i64)?, "primitive_bytes")? as u64;
        limits.expression_depth = positive(map_i64(map, "expression_depth", limits.expression_depth as i64)?, "expression_depth")? as u32;
        limits.getter_expansions = positive(map_i64(map, "getter_expansions", limits.getter_expansions as i64)?, "getter_expansions")? as u64;
        limits.alias_selections = positive(map_i64(map, "alias_selections", limits.alias_selections as i64)?, "alias_selections")? as u64;
        limits.wrapper_visits = positive(map_i64(map, "wrapper_visits", limits.wrapper_visits as i64)?, "wrapper_visits")? as u64;
        limits.wrapper_depth = positive(map_i64(map, "wrapper_depth", limits.wrapper_depth as i64)?, "wrapper_depth")? as u32;
    }
    if let Some(value) = optional_i64(args, "max_semantic_nodes")? { limits.max_nodes = positive(value, "max_semantic_nodes")? as u64; }
    if let Some(value) = optional_i64(args, "max_semantic_nodes_per_file")? { limits.max_nodes_per_file = positive(value, "max_semantic_nodes_per_file")? as u64; }
    if let Some(value) = optional_i64(args, "max_semantic_unknowns")? { limits.max_unknowns = positive(value, "max_semantic_unknowns")? as u64; }
    if let Some(value) = optional_i64(args, "max_semantic_unknowns_per_file")? { limits.max_unknowns_per_file = positive(value, "max_semantic_unknowns_per_file")? as u64; }
    Ok(limits)
}

fn map_i64(map: &BTreeMap<String, Json>, key: &str, default: i64) -> Result<i64, String> {
    match map.get(key) {
        None => Ok(default),
        Some(Num(text)) | Some(Str(text)) => text.parse().map_err(|_| format!("{key} must be an integer")),
        Some(_) => Err(format!("{key} must be an integer")),
    }
}

fn positive(value: i64, key: &str) -> Result<i64, String> {
    if value < 1 { Err(format!("{key} must be at least 1")) } else { Ok(value) }
}

struct SyntaxWalk {
    nodes: u64,
    complete: bool,
    reads: Vec<(String, usize, usize)>,
    requests: Vec<(String, usize, usize)>,
    calls: Vec<(String, usize, usize, bool)>,
    events: u64,
    timers: u64,
    forks: u64,
}

impl SyntaxWalk {
    fn empty() -> Self {
        Self { nodes: 0, complete: false, reads: Vec::new(), requests: Vec::new(), calls: Vec::new(), events: 0, timers: 0, forks: 0 }
    }
}

struct SourcePrep {
    tokens: Result<Vec<Tok>, String>,
    walk: SyntaxWalk,
}

fn prepare_sources(files: &[&KeptFile], job: &Job, sem: &SemLimits) -> Vec<SourcePrep> {
    let count = files.len();
    if count == 0 { return Vec::new(); }
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(count);
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count { slots.push(None); }
    std::thread::scope(|scope| {
        let mut joins = Vec::new();
        for worker in 0..workers {
            joins.push(scope.spawn(move || {
                let mut local = Vec::new();
                let mut index = worker;
                while index < count {
                    local.push((index, prep_one(files[index], job, sem)));
                    index += workers;
                }
                local
            }));
        }
        for join in joins {
            if let Ok(local) = join.join() {
                for (index, prep) in local { slots[index] = Some(prep); }
            }
        }
    });
    slots.into_iter().map(|slot| slot.unwrap_or(SourcePrep { tokens: Err("worker failed".into()), walk: SyntaxWalk::empty() })).collect()
}

fn prep_one(file: &KeptFile, job: &Job, sem: &SemLimits) -> SourcePrep {
    let Ok(text) = std::str::from_utf8(&file.bytes) else {
        return SourcePrep { tokens: Err("not utf-8".into()), walk: SyntaxWalk::empty() };
    };
    let file_deadline = Instant::now().checked_add(job.per).unwrap_or(job.deadline);
    let deadline = if file_deadline < job.deadline { file_deadline } else { job.deadline };
    match tokenize_until(text, Some(deadline)) {
        Ok(tokens) => {
            let walk = walk_syntax(text, &tokens, sem, deadline);
            SourcePrep { tokens: Ok(tokens), walk }
        }
        Err(err) => SourcePrep { tokens: Err(err), walk: SyntaxWalk::empty() },
    }
}

struct Px<'a> {
    text: &'a str,
    tok: &'a [Tok],
    i: usize,
    nodes: u64,
    complete: bool,
    depth: u32,
    sem: &'a SemLimits,
    deadline: Instant,
    scopes: Vec<Vec<String>>,
    fn_scopes: Vec<usize>,
    reads: Vec<(String, usize, usize)>,
    requests: Vec<(String, usize, usize)>,
    calls: Vec<(String, usize, usize, bool)>,
    events: u64,
    timers: u64,
    forks: u64,
    wrappers: u64,
    primitive_bytes: u64,
    stmt_depth: u32,
}

fn walk_syntax(text: &str, tokens: &[Tok], sem: &SemLimits, deadline: Instant) -> SyntaxWalk {
    let mut px = Px {
        text, tok: tokens, i: 0, nodes: 0, complete: true, depth: 0, sem, deadline,
        scopes: vec![Vec::new()], fn_scopes: vec![0], reads: Vec::new(), requests: Vec::new(), calls: Vec::new(),
        events: 0, timers: 0, forks: 0, wrappers: 0, primitive_bytes: 0, stmt_depth: 0,
    };
    px.program();
    SyntaxWalk {
        nodes: px.nodes, complete: px.complete, reads: px.reads, requests: px.requests,
        calls: px.calls, events: px.events, timers: px.timers, forks: px.forks,
    }
}

impl<'a> Px<'a> {
    fn program(&mut self) {
        let mut steps = 0usize;
        let cap = self.tok.len().saturating_mul(4).max(8);
        while self.i < self.tok.len() && self.budget() {
            let before = self.i;
            self.stmt();
            steps += 1;
            if self.i == before {
                self.i += 1;
                self.complete = false;
            }
            if steps > cap {
                self.complete = false;
                break;
            }
        }
    }
    fn budget(&mut self) -> bool {
        if Instant::now() >= self.deadline || self.nodes >= self.sem.max_nodes_per_file || self.wrappers > self.sem.wrapper_visits || self.depth > self.sem.wrapper_depth {
            self.complete = false;
            false
        } else {
            true
        }
    }
    fn node(&mut self) -> bool {
        self.nodes += 1;
        self.budget()
    }
    fn skip(&mut self) {
        while self.tok.get(self.i).is_some_and(|token| token.kind == Tk::Comment) { self.i += 1; }
    }
    fn eof(&self) -> bool { self.i >= self.tok.len() }
    fn word(&self) -> &str {
        self.tok.get(self.i).filter(|token| token.kind == Tk::Ident).map(|token| token.text(self.text)).unwrap_or("")
    }
    fn peek(&self) -> &str { self.tok.get(self.i).map(|token| token.text(self.text)).unwrap_or("") }
    fn bump(&mut self) { if self.i < self.tok.len() { self.i += 1; } self.skip(); }
    fn stmt(&mut self) {
        self.skip();
        if self.eof() || !self.node() { return; }
        if self.stmt_depth >= MAX_STMT_DEPTH {
            self.complete = false;
            self.bump();
            return;
        }
        self.stmt_depth += 1;
        if self.peek() == "{" {
            self.block();
        } else {
            match self.word() {
                "function" => self.walk_function(true),
                "class" => self.walk_class(),
                "async" if self.follows_function() => {
                    self.bump();
                    self.walk_function(true);
                }
                "return" | "throw" | "break" | "continue" | "yield" => {
                    let nl = self.tok.get(self.i + 1).is_some_and(|token| token.nl);
                    self.bump();
                    if !nl { self.expr(); }
                }
                "let" | "const" | "var" => {
                    let is_var = self.word() == "var";
                    self.bump();
                    self.bind_decl(is_var);
                    self.expr();
                    self.skip_semi();
                }
                "catch" => {
                    self.bump();
                    self.enter_block();
                    self.bind_params();
                    self.stmt();
                    self.exit_scope();
                }
                "if" | "while" | "for" | "switch" => { self.bump(); self.skip_parens(); self.stmt(); }
                "else" | "do" | "try" | "finally" => { self.bump(); self.stmt(); }
                "import" | "export" => { self.bump(); self.skip_semi(); }
                _ => { self.expr(); self.skip_semi(); }
            }
        }
        self.stmt_depth -= 1;
    }
    fn bind_decl(&mut self, is_var: bool) {
        self.skip();
        if self.word() != "" && self.peek() != "{" && self.peek() != "[" {
            let name = self.word().to_string();
            if is_var { self.bind_var(&name); } else { self.bind_here(&name); }
            self.bump();
        }
    }
    fn enter_block(&mut self) { self.scopes.push(Vec::new()); }
    fn enter_function_scope(&mut self) {
        self.scopes.push(Vec::new());
        self.fn_scopes.push(self.scopes.len() - 1);
    }
    fn exit_scope(&mut self) {
        if self.scopes.len() <= 1 {
            self.complete = false;
            return;
        }
        if self.fn_scopes.last().copied() == Some(self.scopes.len() - 1) {
            self.fn_scopes.pop();
        }
        self.scopes.pop();
    }
    fn bind_here(&mut self, name: &str) {
        if let Some(scope) = self.scopes.last_mut() { scope.push(name.to_string()); }
    }
    fn bind_var(&mut self, name: &str) {
        let idx = self.fn_scopes.last().copied().unwrap_or(0).min(self.scopes.len().saturating_sub(1));
        self.scopes[idx].push(name.to_string());
    }
    fn is_bound(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.iter().any(|item| item == name))
    }
    fn expr(&mut self) {
        self.skip();
        if self.eof() || self.depth > self.sem.expression_depth { self.complete = false; return; }
        if !self.node() { return; }
        self.depth += 1;
        if self.word() == "function" {
            self.walk_function(false);
            self.depth -= 1;
            return;
        }
        if self.word() == "class" {
            self.walk_class();
            self.depth -= 1;
            return;
        }
        if self.tok.get(self.i).is_some_and(|token| token.kind == Tk::Ident) {
            let name = self.word().to_string();
            let (start, end) = (self.tok[self.i].a, self.tok[self.i].b);
            self.bump();
            if self.is_bound(&name) && self.reads.len() < self.sem.primitive_candidates as usize && self.primitive_bytes < self.sem.primitive_bytes {
                self.primitive_bytes += name.len() as u64;
                self.reads.push((name.clone(), start, end));
            }
            if self.peek() == "(" {
                self.note_call(&name, start, end);
                if matches!(name.as_str(), "fetch" | "Request") {
                    if let Some(spec) = self.string_after_paren() { self.note_request(spec, start, end); }
                }
                if matches!(name.as_str(), "setTimeout" | "setInterval") { self.timers += 1; }
                if name == "addEventListener" { self.events += 1; }
                self.skip_parens();
                if self.peek() == "=>" { self.walk_arrow_body(); }
            } else if self.peek() == "=>" {
                self.walk_arrow_body();
            } else if self.peek() == "." {
                self.bump();
                let member = self.word().to_string();
                self.bump();
                if name == "utilityProcess" && member == "fork" { self.forks += 1; }
                if matches!(member.as_str(), "on" | "once" | "addEventListener") { self.events += 1; }
                if self.peek() == "(" { self.skip_parens(); }
            }
        } else if matches!(self.peek(), "(" | "[" | "{") {
            self.skip_balanced_here();
        } else {
            self.bump();
        }
        self.depth -= 1;
    }
    fn string_after_paren(&self) -> Option<String> {
        let mut index = self.i;
        while self.tok.get(index).is_some_and(|token| token.kind == Tk::Comment) { index += 1; }
        if self.tok.get(index).map(|token| token.text(self.text)) != Some("(") { return None; }
        index += 1;
        while self.tok.get(index).is_some_and(|token| token.kind == Tk::Comment) { index += 1; }
        let token = self.tok.get(index)?;
        if token.kind == Tk::Str { decode_js_string(token.text(self.text)).ok() } else { None }
    }
    fn block(&mut self) {
        if self.peek() == "{" { self.bump(); }
        self.enter_block();
        while !self.eof() && self.peek() != "}" && self.budget() { self.stmt(); }
        self.exit_scope();
        if self.peek() == "}" { self.bump(); }
    }
    fn skip_parens(&mut self) {
        self.skip();
        if self.peek() == "(" { self.skip_balanced_here(); }
    }
    fn follows_function(&self) -> bool {
        let mut index = self.i + 1;
        while self.tok.get(index).is_some_and(|token| token.kind == Tk::Comment) { index += 1; }
        self.tok.get(index).is_some_and(|token| token.kind == Tk::Ident && token.text(self.text) == "function")
    }
    fn note_call(&mut self, name: &str, start: usize, end: usize) {
        if self.calls.iter().any(|(_, at, _, _)| *at == start) { return; }
        if self.calls.len() >= self.sem.max_nodes_per_file as usize {
            self.complete = false;
            return;
        }
        let bound = self.is_bound(name);
        self.calls.push((name.to_string(), start, end, bound));
    }
    fn note_request(&mut self, spec: String, start: usize, end: usize) {
        if self.requests.iter().any(|(have, at, _)| have == &spec && *at == start) { return; }
        if self.requests.len() >= self.sem.max_nodes_per_file as usize {
            self.complete = false;
            return;
        }
        self.requests.push((spec, start, end));
    }
    fn literal_after(&self, index: usize) -> Option<String> {
        let mut cursor = index + 1;
        while self.tok.get(cursor).is_some_and(|token| token.kind == Tk::Comment) { cursor += 1; }
        if self.tok.get(cursor).map(|token| token.text(self.text)) != Some("(") { return None; }
        cursor += 1;
        while self.tok.get(cursor).is_some_and(|token| token.kind == Tk::Comment) { cursor += 1; }
        let token = self.tok.get(cursor)?;
        if token.kind == Tk::Str { decode_js_string(token.text(self.text)).ok() } else { None }
    }
    fn walk_arrow_body(&mut self) {
        if self.peek() == "=>" { self.bump(); }
        self.enter_function_scope();
        if self.peek() == "{" { self.block(); }
        else { self.expr(); }
        self.exit_scope();
    }
    fn bind_params(&mut self) {
        if self.peek() != "(" { return; }
        let start = self.i;
        self.bump();
        let mut depth = 1i32;
        let mut at_binding = true;
        let mut steps = 0usize;
        while !self.eof() && depth > 0 {
            steps += 1;
            if steps & 127 == 0 && Instant::now() >= self.deadline {
                self.complete = false;
                break;
            }
            if self.peek() == "(" {
                depth += 1;
                at_binding = false;
                self.bump();
                continue;
            }
            if self.peek() == ")" {
                depth -= 1;
                self.bump();
                if depth == 0 { break; }
                continue;
            }
            if depth == 1 && (self.peek() == "," || self.peek() == "...") {
                at_binding = true;
                self.bump();
                continue;
            }
            if depth == 1 && self.peek() == "=" {
                at_binding = false;
                self.bump();
                continue;
            }
            if depth == 1 && at_binding && self.word() != "" {
                let name = self.word().to_string();
                self.bind_here(&name);
                at_binding = false;
                self.bump();
                continue;
            }
            self.bump();
        }
        self.harvest_calls(start, self.i);
    }
    fn walk_function(&mut self, bind_name: bool) {
        if self.wrappers >= self.sem.wrapper_visits || Instant::now() >= self.deadline {
            self.complete = false;
            self.bump();
            self.skip_balanced_ahead();
            if self.peek() == "{" { self.skip_balanced_ahead(); }
            return;
        }
        self.wrappers += 1;
        self.bump();
        if self.peek() == "*" { self.bump(); }
        let mut fname = None;
        if self.tok.get(self.i).is_some_and(|token| token.kind == Tk::Ident) {
            fname = Some(self.word().to_string());
            if bind_name {
                if let Some(name) = &fname { self.bind_here(name); }
            }
            self.bump();
        }
        self.enter_function_scope();
        if let Some(name) = &fname { self.bind_here(name); }
        if self.peek() == "(" { self.bind_params(); }
        if self.peek() == "{" { self.block(); }
        else { self.complete = false; }
        self.exit_scope();
    }
    fn walk_class(&mut self) {
        if self.wrappers >= self.sem.wrapper_visits || Instant::now() >= self.deadline {
            self.complete = false;
            self.bump();
            self.skip_balanced_ahead();
            return;
        }
        self.wrappers += 1;
        self.bump();
        if self.tok.get(self.i).is_some_and(|token| token.kind == Tk::Ident) { self.bump(); }
        if self.word() == "extends" {
            self.bump();
            let mut steps = 0usize;
            while !self.eof() && self.peek() != "{" && self.budget() {
                steps += 1;
                if steps > self.tok.len().saturating_add(1) { self.complete = false; break; }
                if self.word() == "function" { self.walk_function(false); continue; }
                if matches!(self.peek(), "(" | "[" | "{") { self.skip_balanced_here(); continue; }
                self.bump();
            }
        }
        if self.peek() == "{" { self.class_body(); }
        else { self.complete = false; }
    }
    fn class_body(&mut self) {
        self.bump();
        while !self.eof() && self.peek() != "}" && self.budget() {
            let before = self.i;
            if matches!(self.word(), "static" | "async" | "get" | "set") || self.peek() == "*" || self.peek() == ";" {
                self.bump();
            } else if self.peek() == "{" {
                self.block();
            } else if self.word() == "function" {
                self.walk_function(false);
            } else if self.peek() == "[" {
                self.skip_balanced_here();
            } else {
                self.bump();
                if self.peek() == "(" { self.skip_parens(); }
                if self.peek() == "{" { self.block(); }
                else if self.peek() == "=" { self.bump(); self.skip_semi(); }
            }
            if self.i == before {
                self.complete = false;
                self.bump();
            }
        }
        if self.peek() == "}" { self.bump(); }
        else { self.complete = false; }
    }
    fn skip_balanced_ahead(&mut self) {
        let mut steps = 0usize;
        while !self.eof() && !matches!(self.peek(), "{" | "(" | "[") {
            steps += 1;
            if steps & 127 == 0 && Instant::now() >= self.deadline {
                self.complete = false;
                return;
            }
            self.bump();
        }
        self.skip_balanced_raw();
    }
    fn skip_balanced_raw(&mut self) {
        let open = self.peek().to_string();
        let close = match open.as_str() { "(" => ")", "[" => "]", "{" => "}", _ => return };
        let close = close.to_string();
        let mut depth = 0i32;
        let mut steps = 0usize;
        while !self.eof() {
            steps += 1;
            if steps & 127 == 0 && Instant::now() >= self.deadline {
                self.complete = false;
                return;
            }
            let text = self.peek().to_string();
            if text == open { depth += 1; }
            if text == close {
                depth -= 1;
                self.bump();
                if depth == 0 { return; }
                continue;
            }
            self.bump();
        }
        self.complete = false;
    }
    fn skip_balanced_here(&mut self) {
        let open = self.peek().to_string();
        let close = match open.as_str() { "(" => ")", "[" => "]", "{" => "}", _ => return };
        let close = close.to_string();
        let start = self.i;
        let mut depth = 0i32;
        let mut steps = 0usize;
        while !self.eof() {
            steps += 1;
            if steps & 127 == 0 && !self.budget() {
                self.complete = false;
                return;
            }
            if depth > 0 && self.word() == "function" {
                self.walk_function(false);
                continue;
            }
            if depth > 0 && self.word() == "class" {
                self.walk_class();
                continue;
            }
            if depth > 0 && self.word() == "async" && self.follows_function() {
                self.bump();
                self.walk_function(false);
                continue;
            }
            let text = self.peek().to_string();
            if text == open { depth += 1; self.bump(); continue; }
            if text == close {
                depth -= 1;
                self.bump();
                if depth == 0 {
                    self.harvest_calls(start, self.i);
                    return;
                }
                continue;
            }
            self.bump();
        }
        self.complete = false;
    }
    fn harvest_calls(&mut self, from: usize, to: usize) {
        let mut index = from;
        let end = to.min(self.tok.len());
        while index < end {
            if index & 127 == 0 && Instant::now() >= self.deadline {
                self.complete = false;
                return;
            }
            if self.tok[index].kind == Tk::Ident && self.tok.get(index + 1).map(|token| token.text(self.text)) == Some("(") {
                let name = self.tok[index].text(self.text);
                let (start, stop) = (self.tok[index].a, self.tok[index].b);
                if matches!(name, "fetch" | "Request") {
                    if let Some(spec) = self.literal_after(index) { self.note_request(spec, start, stop); }
                }
                self.note_call(name, start, stop);
            }
            index += 1;
        }
    }
    fn skip_semi(&mut self) {
        let mut steps = 0usize;
        while !self.eof() && self.peek() != ";" && self.peek() != "}" && self.budget() {
            steps += 1;
            if steps > self.tok.len().saturating_add(1) { self.complete = false; break; }
            if self.word() == "function" { self.walk_function(false); continue; }
            if self.word() == "class" { self.walk_class(); continue; }
            if self.word() == "async" && self.follows_function() {
                self.bump();
                self.walk_function(false);
                continue;
            }
            if self.peek() == "=>" { self.walk_arrow_body(); continue; }
            if self.tok.get(self.i).is_some_and(|token| token.kind == Tk::Ident) && self.tok.get(self.i + 1).map(|token| token.text(self.text)) == Some("(") {
                let name = self.word().to_string();
                let (start, end) = (self.tok[self.i].a, self.tok[self.i].b);
                self.note_call(&name, start, end);
                if matches!(name.as_str(), "fetch" | "Request") {
                    if let Some(spec) = self.literal_after(self.i) { self.note_request(spec, start, end); }
                }
                if matches!(name.as_str(), "setTimeout" | "setInterval") { self.timers += 1; }
                if name == "addEventListener" { self.events += 1; }
                self.bump();
                self.skip_parens();
                if self.peek() == "=>" { self.walk_arrow_body(); }
                continue;
            }
            if matches!(self.peek(), "(" | "[" | "{") { self.skip_balanced_here(); continue; }
            self.bump();
        }
        if self.peek() == ";" { self.bump(); }
        else if !self.eof() && self.peek() != "}" && !self.budget() { self.complete = false; }
    }
}

struct NodeCapHit {
    global: BTreeSet<&'static str>,
    per_file: BTreeSet<&'static str>,
}

fn semantic_relation_family(relation: &str) -> Option<&'static str> {
    match relation {
        "imports" => Some("boundary"),
        "reads" => Some("data-flow"),
        "constructs-request" => Some("request"),
        "calls" => Some("call-flow"),
        "forks" => Some("child-process"),
        "handles-event" => Some("event"),
        "schedules" => Some("timer"),
        _ => None,
    }
}

fn absorb_walk(walk: &SyntaxWalk, rel: &str, file_id: &str, sha: &str, semantic_nodes: &mut Vec<Json>, semantic_relations: &mut Vec<Json>, sem: &SemLimits) -> NodeCapHit {
    let module = semantic_node("module", sha, rel, "module", file_id);
    let from = id_of(&module);
    let mut room = sem.max_nodes_per_file as usize;
    let global_limit = sem.max_nodes as usize;
    let mut hit = NodeCapHit { global: BTreeSet::new(), per_file: BTreeSet::new() };
    let mut push_rel = |relations: &mut Vec<Json>, nodes: &mut Vec<Json>, kind: &str, role: &str, relation: &str, resolution: &str, room: &mut usize| {
        let blocked_global = nodes.len() >= global_limit;
        let blocked_file = *room == 0;
        if blocked_global || blocked_file {
            if let Some(family) = semantic_relation_family(relation) {
                if blocked_global { hit.global.insert(family); } else { hit.per_file.insert(family); }
            }
            return;
        }
        let node = semantic_node(kind, sha, rel, role, file_id);
        let id = id_of(&node);
        relations.push(semantic_relation(&from, &id, relation, sha, rel, resolution));
        nodes.push(node);
        *room -= 1;
    };
    for (name, _, _) in &walk.reads {
        push_rel(semantic_relations, semantic_nodes, "literal", &format!("read:{name}"), "reads", "resolved", &mut room);
    }
    for (spec, _, _) in &walk.requests {
        push_rel(semantic_relations, semantic_nodes, "request", &format!("request:{spec}"), "constructs-request", "resolved", &mut room);
    }
    for (name, _, _, bound) in &walk.calls {
        let resolution = if *bound { "resolved" } else { "unresolved" };
        push_rel(semantic_relations, semantic_nodes, "call", &format!("call:{name}"), "calls", resolution, &mut room);
    }
    for _ in 0..walk.forks {
        push_rel(semantic_relations, semantic_nodes, "process", "fork", "forks", "observed", &mut room);
    }
    for _ in 0..walk.events {
        push_rel(semantic_relations, semantic_nodes, "event", "listener", "handles-event", "observed", &mut room);
    }
    for _ in 0..walk.timers {
        push_rel(semantic_relations, semantic_nodes, "timer", "timer", "schedules", "observed", &mut room);
    }
    hit
}

fn contained_spec(root: &Path, from_rel: &str, spec: &str, files: &[KeptFile]) -> Option<String> {
    if spec.contains("://") || spec.starts_with('/') || spec.starts_with('\\') { return None; }
    if spec.len() >= 2 && spec.as_bytes()[1] == b':' { return None; }
    let mut parts: Vec<String> = Path::new(from_rel).parent().unwrap_or(Path::new("")).components().filter_map(|component| match component {
        Component::Normal(text) => Some(text.to_string_lossy().into_owned()),
        _ => None,
    }).collect();
    for part in spec.split(['/', '\\']) {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { parts.pop()?; } else { parts.push(part.to_string()); }
    }
    let rel = parts.join("/");
    let disk = lexical_path(&root.join(&rel));
    if !disk.starts_with(&lexical_path(root)) { return None; }
    if files.iter().any(|file| file.rel == rel) { return Some(rel); }
    if escapes_by_reparse(root, &disk) { return None; }
    if disk.is_file() { Some(rel) } else { None }
}

fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        return meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn escapes_by_reparse(root: &Path, candidate: &Path) -> bool {
    let root = lexical_path(root);
    let candidate = lexical_path(candidate);
    let Ok(rel) = candidate.strip_prefix(&root) else { return true };
    let mut cursor = root;
    for component in rel.components() {
        cursor.push(component);
        if is_reparse_point(&cursor) {
            return true;
        }
    }
    false
}

fn contained_map(root: &Path, script_url: &str, target: &str) -> Result<PathBuf, String> {
    let raw = target.split(['?', '#']).next().unwrap_or(target).trim();
    if raw.is_empty() { return Err("source map path is empty".into()); }
    if raw.contains("://") || raw.starts_with('/') || raw.starts_with('\\') || (raw.len() >= 2 && raw.as_bytes()[1] == b':') {
        return Err("source map path escapes the selected directory".into());
    }
    let script = Path::new(script_url);
    let base = script.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(root);
    let mut acc = base.to_path_buf();
    for part in raw.split(['/', '\\']) {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { acc.pop(); } else if part.contains(':') {
            return Err("source map path escapes the selected directory".into());
        } else { acc.push(part); }
    }
    let root_n = lexical_path(root);
    let acc_n = lexical_path(&acc);
    if !acc_n.starts_with(&root_n) {
        return Err("source map path escapes the selected directory".into());
    }
    Ok(acc_n)
}

fn lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => { out.pop(); }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn project_application_view(view: &Json, result: &Json) -> Result<Json, String> {
    let collection = required_str(view, "collection")?;
    let kind = optional_str(view, "kind").unwrap_or("application");
    if matches!(collection, "routes" | "patterns" | "occurrences" | "sources" | "unknowns") {
        let routes = match field(result, "routes") { Some(Arr(items)) => items.as_slice(), _ => &[] };
        let unknowns = field(result, "semantic_graph").and_then(|item| field(item, "unknowns")).and_then(|item| match item { Arr(rows) => Some(rows.as_slice()), _ => None }).unwrap_or(&[]);
        let route_kind = if kind == "application" { "javascript-routes" } else { kind };
        return project_route_rows(view, route_kind, collection, routes, unknowns);
    }
    let graph = field(result, "graph").ok_or_else(|| "graph is missing".to_string())?;
    let semantic = field(result, "semantic_graph");
    let rows = match collection {
        "nodes" => field(graph, "nodes"),
        "edges" => field(graph, "edges"),
        "semantic_nodes" => semantic.and_then(|item| field(item, "nodes")),
        "semantic_relations" => semantic.and_then(|item| field(item, "relations")),
        other => return Err(format!("view collection {other} is not nodes, edges, semantic_nodes, semantic_relations, routes, patterns, occurrences, sources, or unknowns")),
    };
    let empty = Vec::new();
    let rows = match rows { Some(Arr(items)) => items.as_slice(), _ => empty.as_slice() };
    project_rows(view, "application", collection, rows)
}

fn project_route_rows(view: &Json, kind: &str, collection: &str, routes: &[Json], unknowns: &[Json]) -> Result<Json, String> {
    let rows = match collection {
        "routes" | "occurrences" => routes.to_vec(),
        "patterns" => {
            let mut seen = Vec::new();
            for route in routes {
                let value = optional_str(route, "value").unwrap_or("");
                if !value.is_empty() && !seen.iter().any(|item| item == value) { seen.push(value.to_string()); }
            }
            seen.into_iter().map(|value| obj(vec![("value", js(value))])).collect()
        }
        "sources" => {
            let mut seen = Vec::new();
            for route in routes {
                let source = optional_str(route, "path").or_else(|| field(route, "location").and_then(|item| optional_str(item, "script_key"))).unwrap_or("");
                if !source.is_empty() && !seen.iter().any(|item| item == source) { seen.push(source.to_string()); }
            }
            seen.into_iter().map(|value| obj(vec![("source", js(value))])).collect()
        }
        "unknowns" => unknowns.to_vec(),
        other => return Err(format!("view collection {other} is not routes, patterns, occurrences, sources, or unknowns")),
    };
    project_rows(&obj(vec![
        ("kind", js(kind)),
        ("offset", field(view, "offset").cloned().unwrap_or(jn(0))),
        ("limit", field(view, "limit").cloned().unwrap_or(jn(64))),
    ]), kind, collection, &rows)
}

fn project_rows(view: &Json, kind_default: &str, collection: &str, rows: &[Json]) -> Result<Json, String> {
    let kind = optional_str(view, "kind").unwrap_or(kind_default);
    let offset = optional_i64(view, "offset")?.unwrap_or(0);
    let limit = optional_i64(view, "limit")?.unwrap_or(64);
    if offset < 0 || limit < 1 { return Err("view offset and limit must page a non-empty window".into()); }
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(rows.len());
    let end = start.saturating_add(usize::try_from(limit).unwrap_or(usize::MAX)).min(rows.len());
    Ok(obj(vec![
        ("kind", js(kind)),
        ("collection", js(collection)),
        ("offset", jni(offset)),
        ("limit", jni(limit)),
        ("total", jn(rows.len() as u64)),
        ("rows", arr(rows[start..end].to_vec())),
        ("coverage", obj(vec![("status", js(if end == rows.len() { "complete" } else { "partial" })), ("truncated", jb(end != rows.len()))])),
    ]))
}

struct EndpointLoc { host: String, port: u16, path: String, websocket: bool }

fn endpoint_loc(raw: &str) -> Result<EndpointLoc, String> {
    let (websocket, rest) = if let Some(rest) = raw.strip_prefix("ws://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("cdp_endpoint must be http://127.0.0.1:PORT or ws://127.0.0.1:PORT/devtools/browser/ID".into());
    };
    let (hostport, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port_text) = hostport.rsplit_once(':').ok_or_else(|| "cdp_endpoint needs a port".to_string())?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err("cdp_endpoint must be a loopback address".into());
    }
    let port = port_text.parse::<u16>().map_err(|_| "cdp_endpoint port is invalid".to_string())?;
    Ok(EndpointLoc { host: host.to_string(), port, path, websocket })
}

fn connect_loopback(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = if host == "::1" {
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
    } else {
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))
    };
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|err| format!("could not reach the selected loopback debugging endpoint: {err}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn time_left(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline { return None; }
    let left = deadline.saturating_duration_since(now);
    if left.is_zero() { None } else { Some(left) }
}

fn http_header_value(header: &str, name: &str) -> Option<String> {
    header.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

fn http_body_ready(header: &str, body: &[u8]) -> bool {
    if let Some(text) = http_header_value(header, "content-length") {
        if let Ok(length) = text.parse::<usize>() {
            return body.len() >= length;
        }
    }
    if http_header_value(header, "transfer-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("chunked")) {
        return body.windows(5).any(|window| window == b"0\r\n\r\n") || body.windows(7).any(|window| window == b"\r\n0\r\n\r\n");
    }
    false
}

fn http_get(host: &str, port: u16, path: &str, timeout: Duration, cap: usize, analysis_deadline: Instant) -> Result<String, String> {
    let fetch_deadline = Instant::now().checked_add(timeout).unwrap_or(analysis_deadline);
    let deadline = if analysis_deadline < fetch_deadline { analysis_deadline } else { fetch_deadline };
    let connect_for = time_left(deadline).ok_or_else(|| "response timed out".to_string())?;
    let mut stream = connect_loopback(host, port, connect_for)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/json\r\n\r\n");
    let write_for = time_left(deadline).ok_or_else(|| "response timed out".to_string())?;
    stream.set_write_timeout(Some(write_for)).ok();
    stream.write_all(req.as_bytes()).map_err(|err| format!("cdp endpoint was contacted and the write failed: {err}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if buf.len() > cap { return Err("response exceeds the retained byte cap".into()); }
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&buf[..pos]).into_owned();
            if http_body_ready(&header, &buf[pos + 4..]) { break; }
        }
        let Some(left) = time_left(deadline) else { return Err("response timed out".into()); };
        stream.set_read_timeout(Some(left)).ok();
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut || err.kind() == std::io::ErrorKind::WouldBlock => {
                if buf.windows(4).any(|window| window == b"\r\n\r\n") { break; }
                return Err("response timed out".into());
            }
            Err(err) => return Err(format!("cdp endpoint was contacted and the read failed: {err}")),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err("cdp discovery status was not 200".into());
    }
    let body = if let Some(length) = http_header_value(head, "content-length").and_then(|text| text.parse::<usize>().ok()) {
        let end = length.min(body.len());
        &body[..end]
    } else {
        body
    };
    Ok(body.to_string())
}

fn bounded_millis(args: &Json, key: &str, default_ms: i64, max_ms: i64) -> Result<Duration, String> {
    let value = optional_i64(args, key)?.unwrap_or(default_ms);
    if value < 1 || value > max_ms {
        return Err(format!("{key} must be from 1 to {max_ms} milliseconds"));
    }
    Ok(Duration::from_millis(value as u64))
}

fn observation_window(args: &Json) -> Result<(Duration, bool), String> {
    match optional_i64(args, "observation_ms")? {
        None => Ok((Duration::ZERO, false)),
        Some(value) if value < 0 || value > OBSERVATION_SCHEMA_MAX => Err("observation_ms is outside the allowed range".into()),
        Some(value) => Ok((Duration::from_millis(value.min(MAX_OBSERVATION_MS) as u64), value > MAX_OBSERVATION_MS)),
    }
}

struct WebLoad {
    scripts: Vec<ScriptIn>,
    notes: Vec<String>,
    page_url: String,
    observed: u64,
}

fn collect_cdp(args: &Json, job: &Job) -> Result<WebLoad, String> {
    let endpoint = required_str(args, "cdp_endpoint")?;
    let target_id = required_str(args, "target_id")?;
    let loc = endpoint_loc(endpoint)?;
    let discovery = bounded_millis(args, "discovery_timeout_ms", 10_000, MAX_DISCOVERY_TIMEOUT_MS)?;
    let command = bounded_millis(args, "command_timeout_ms", 20_000, MAX_COMMAND_TIMEOUT_MS)?;
    let (observation, capped) = observation_window(args)?;
    if capped {
        return Err(format!("observation_ms is capped at {MAX_OBSERVATION_MS} milliseconds; live endpoint capture depends on an external program and was not contacted"));
    }
    let pages = discover_pages(&loc, discovery, job.deadline)?;
    let page = pages.iter().find(|page| page.id == target_id).ok_or_else(|| format!("target {target_id} was not listed"))?;
    let page_url = page.url.clone();
    let socket = if page.websocket.is_empty() {
        format!("ws://{}/devtools/page/{target_id}", endpoint_authority(&loc.host, loc.port))
    } else {
        page.websocket.clone()
    };
    let mut link = cdp_connect(&socket, command, job.deadline)?;
    let mut notes = Vec::new();
    let allowed = allowed_origins(args).unwrap_or_default();
    for method in ["Page.enable", "Runtime.enable", "Debugger.enable", "Network.enable"] {
        if let Err(err) = link.call(method, &obj(vec![]), command, job.deadline) {
            notes.push(err);
        }
    }
    if !observation.is_zero() {
        if let Err(err) = link.collect(observation, job.deadline) {
            notes.push(err);
        }
    }
    let mut scripts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut observed = 0u64;
    let mut index = 0usize;
    let mut steps = 0usize;
    while index < link.events.len() {
        steps += 1;
        if steps > MAX_FILES.saturating_mul(8) {
            notes.push("retained debug events reached the script cap".into());
            break;
        }
        let event = link.events[index].clone();
        index += 1;
        let method = optional_str(&event, "method").unwrap_or("").to_string();
        let Some(params) = field(&event, "params").cloned() else { continue };
        if method == "Debugger.scriptParsed" {
            let script_id = optional_str(&params, "scriptId").unwrap_or("").to_string();
            if script_id.is_empty() { continue; }
            let url = optional_str(&params, "url").unwrap_or("").to_string();
            if !script_in_scope(&url, &allowed) { continue; }
            observed += 1;
            let hash = optional_str(&params, "hash").map(|item| item.to_string());
            let length = json_i64(field(&params, "length"));
            let is_module = match field(&params, "isModule") { Some(Bool(value)) => Some(*value), _ => None };
            let language = optional_str(&params, "scriptLanguage").map(|item| item.to_string());
            let source_map = optional_str(&params, "sourceMapURL").filter(|item| !item.is_empty()).map(|item| item.to_string());
            match link.call("Debugger.getScriptSource", &obj(vec![("scriptId", js(script_id.clone()))]), command, job.deadline) {
                Ok(result) => {
                    let text = optional_str(&result, "scriptSource").unwrap_or("");
                    if text.is_empty() {
                        notes.push(format!("script {script_id} had no source"));
                    } else {
                        let before = scripts.len();
                        if let Err(err) = retain_script(&mut scripts, &mut seen, &script_id, &url, text) {
                            let stop = err.contains("budget") || err.contains("cap");
                            notes.push(err);
                            if stop { break; }
                        } else if scripts.len() > before {
                            if let Some(script) = scripts.last_mut() {
                                script.cdp_hash = hash;
                                script.cdp_length = length;
                                script.is_module = is_module;
                                script.language = language;
                                script.source_map = source_map;
                                script.key = stable_script_key(script);
                            }
                        }
                    }
                }
                Err(err) => notes.push(err),
            }
        } else if method == "Network.responseReceived" && script_response(&params) {
            let request_id = optional_str(&params, "requestId").unwrap_or("").to_string();
            if request_id.is_empty() { continue; }
            let mut url = field(&params, "response").and_then(|item| optional_str(item, "url")).unwrap_or("").to_string();
            if url.is_empty() { url = page_url.clone(); }
            if !script_in_scope(&url, &allowed) || scripts.iter().any(|script| script.url == url) { continue; }
            match link.call("Network.getResponseBody", &obj(vec![("requestId", js(request_id.clone()))]), command, job.deadline) {
                Ok(result) => match response_text(&result) {
                    Ok(text) if text.is_empty() => notes.push(format!("response {request_id} had no body")),
                    Ok(text) => {
                        if let Err(err) = retain_script(&mut scripts, &mut seen, &request_id, &url, &text) {
                            let stop = err.contains("budget") || err.contains("cap");
                            notes.push(err);
                            if stop { break; }
                        }
                    }
                    Err(err) => notes.push(err),
                },
                Err(err) => notes.push(err),
            }
        }
    }
    if scripts.is_empty() {
        if notes.is_empty() { notes.push("no scripts were observed".into()); }
        return Err(notes.join("; "));
    }
    Ok(WebLoad { scripts, notes, page_url, observed })
}

fn script_in_scope(url: &str, allowed: &[String]) -> bool {
    if !(url.starts_with("http://") || url.starts_with("https://")) { return false; }
    allowed.is_empty() || origin_allowed(url, allowed)
}

fn stable_script_key(script: &ScriptIn) -> String {
    let facts = obj(vec![
        ("url", js(&script.url)),
        ("cdp_hash", script.cdp_hash.clone().map(js).unwrap_or(Null)),
        ("length", script.cdp_length.map(|value| jni(value)).unwrap_or(Null)),
        ("is_module", script.is_module.map(jb).unwrap_or(Null)),
        ("language", script.language.clone().map(js).unwrap_or(Null)),
        ("source_map_url", script.source_map.clone().map(js).unwrap_or(Null)),
    ]);
    format!("scr_{}", hex_digest(crate::evidence_bundle::canonical_json(&facts).as_bytes()))
}

struct CdpPage { id: String, url: String, websocket: String }

fn endpoint_authority(host: &str, port: u16) -> String {
    if host.starts_with('[') || host.contains(':') {
        format!("[{}]:{port}", host.trim_matches(['[', ']']))
    } else {
        format!("{host}:{port}")
    }
}

fn dial_host(host: &str) -> &str { host.trim_matches(['[', ']']) }

fn discovery_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed.ends_with("/json") || trimmed.ends_with("/json/list") || trimmed.ends_with("/json/version") {
        "/json/list".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn discover_pages(loc: &EndpointLoc, timeout: Duration, deadline: Instant) -> Result<Vec<CdpPage>, String> {
    if loc.websocket {
        if loc.path.contains("/devtools/browser/") {
            let mut link = cdp_connect_loc(loc, timeout, deadline)?;
            let listed = link.call("Target.getTargets", &obj(vec![]), timeout, deadline)?;
            return pages_from_infos(&listed, loc);
        }
        let id = loc.path.rsplit('/').next().unwrap_or("").to_string();
        let websocket = format!("ws://{}{}", endpoint_authority(&loc.host, loc.port), if loc.path.is_empty() { "/" } else { &loc.path });
        return Ok(vec![CdpPage { id, url: String::new(), websocket }]);
    }
    let body = http_get(dial_host(&loc.host), loc.port, &discovery_path(&loc.path), timeout, MAX_JSON, deadline)?;
    let value = parse_json(body.trim()).map_err(|err| format!("target list was not JSON: {err}"))?;
    let Arr(items) = &value else { return Err("target list was not an array".into()) };
    let mut pages = Vec::new();
    for item in items {
        let id = optional_str(item, "id").unwrap_or("").to_string();
        if id.is_empty() { continue; }
        pages.push(CdpPage {
            id,
            url: optional_str(item, "url").unwrap_or("").to_string(),
            websocket: optional_str(item, "webSocketDebuggerUrl").unwrap_or("").to_string(),
        });
    }
    Ok(pages)
}

fn pages_from_infos(value: &Json, loc: &EndpointLoc) -> Result<Vec<CdpPage>, String> {
    let Some(Arr(items)) = field(value, "targetInfos") else { return Err("target list was not an array".into()) };
    let mut pages = Vec::new();
    for item in items {
        let id = optional_str(item, "targetId").unwrap_or("").to_string();
        if id.is_empty() { continue; }
        let mut websocket = optional_str(item, "webSocketDebuggerUrl").unwrap_or("").to_string();
        if websocket.is_empty() {
            websocket = format!("ws://{}/devtools/page/{id}", endpoint_authority(&loc.host, loc.port));
        }
        pages.push(CdpPage { id, url: optional_str(item, "url").unwrap_or("").to_string(), websocket });
    }
    Ok(pages)
}

fn script_url(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let mut parts = name.rsplitn(2, '.');
    let ext = parts.next().unwrap_or("");
    let stem = parts.next().unwrap_or("");
    !stem.is_empty() && matches!(ext, "js" | "mjs" | "cjs")
}

fn script_response(params: &Json) -> bool {
    let Some(response) = field(params, "response") else { return false };
    let mime = optional_str(response, "mimeType").unwrap_or("").to_ascii_lowercase();
    if mime.contains("javascript") || mime.contains("ecmascript") { return true; }
    script_url(optional_str(response, "url").unwrap_or(""))
}

fn response_text(value: &Json) -> Result<String, String> {
    let raw = optional_str(value, "body").unwrap_or("");
    if matches!(field(value, "base64Encoded"), Some(Bool(true))) { decode_base64(raw) } else { Ok(raw.to_string()) }
}

fn retain_script(scripts: &mut Vec<ScriptIn>, seen: &mut BTreeSet<String>, key: &str, url: &str, text: &str) -> Result<(), String> {
    if text.is_empty() { return Ok(()); }
    if text.len() > MAX_SCRIPT { return Err(format!("{key} exceeds the script byte cap")); }
    let identity = if url.is_empty() { format!("id:{key}") } else { format!("{url}\0{}", hex_digest(text.as_bytes())) };
    if !seen.insert(identity) { return Ok(()); }
    let used: usize = scripts.iter().map(|script| script.text.len()).sum();
    if scripts.len() >= MAX_FILES || used.saturating_add(text.len()) > MAX_TEXT {
        return Err("script list exceeded the retained file or text budget".into());
    }
    let url = if url.is_empty() { "retained-script" } else { url };
    scripts.push(script_from_text(key, url, text.to_string()));
    Ok(())
}

fn cdp_connect(raw: &str, timeout: Duration, deadline: Instant) -> Result<CdpLink, String> {
    let loc = endpoint_loc(raw)?;
    if !loc.websocket { return Err("cdp target socket must be a loopback ws:// URL".into()); }
    cdp_connect_loc(&loc, timeout, deadline)
}

fn cdp_connect_loc(loc: &EndpointLoc, timeout: Duration, deadline: Instant) -> Result<CdpLink, String> {
    let handshake_deadline = sooner_deadline(timeout, deadline);
    let connect_for = time_left(handshake_deadline).ok_or_else(|| "response timed out".to_string())?;
    let stream = connect_loopback(dial_host(&loc.host), loc.port, connect_for)?;
    let key = base64_encode(&nonce_bytes(16));
    let path = if loc.path.is_empty() { "/" } else { loc.path.as_str() };
    let host_header = endpoint_authority(&loc.host, loc.port);
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let mut link = CdpLink { stream, incoming: Vec::new(), next_id: 1, events: Vec::new() };
    link.write_all(request.as_bytes(), handshake_deadline)?;
    let header = link.read_headers(handshake_deadline)?;
    let status = header.lines().next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 101") && !status.starts_with("HTTP/1.0 101") {
        let shown: String = status.chars().take(80).collect();
        return Err(format!("cdp handshake status was not 101: {shown}"));
    }
    if !header_has_token(&header, "upgrade", "websocket") { return Err("cdp handshake missing upgrade".into()); }
    if !header_has_token(&header, "connection", "upgrade") { return Err("cdp handshake missing connection upgrade".into()); }
    let accept = header_value(&header, "sec-websocket-accept").ok_or("cdp handshake missing accept")?;
    if accept != cdp_accept(&key) { return Err("cdp handshake accept value did not match".into()); }
    Ok(link)
}

fn sooner_deadline(timeout: Duration, deadline: Instant) -> Instant {
    let from_timeout = Instant::now().checked_add(timeout).unwrap_or(deadline);
    if from_timeout < deadline { from_timeout } else { deadline }
}

fn header_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn header_has_token(header: &str, name: &str, token: &str) -> bool {
    header_value(header, name).is_some_and(|value| value.split(',').any(|part| part.trim().eq_ignore_ascii_case(token)))
}

struct CdpLink { stream: TcpStream, incoming: Vec<u8>, next_id: i64, events: Vec<Json> }

impl CdpLink {
    fn call(&mut self, method: &str, params: &Json, timeout: Duration, deadline: Instant) -> Result<Json, String> {
        let id = self.next_id;
        self.next_id += 1;
        let message = obj(vec![("id", jni(id)), ("method", js(method)), ("params", params.clone())]);
        let deadline = sooner_deadline(timeout, deadline);
        self.write_text(&message.string(), deadline)?;
        loop {
            if Instant::now() >= deadline { return Err("response timed out".into()); }
            let message = self.read_message(deadline)?;
            if json_i64(field(&message, "id")) == Some(id) {
                if let Some(error) = field(&message, "error") {
                    let text = optional_str(error, "message").unwrap_or("command failed");
                    return Err(format!("{method}: {text}"));
                }
                return field(&message, "result").cloned().ok_or_else(|| format!("{method}: response omitted result and error"));
            }
            if field(&message, "method").is_some() { self.events.push(message); }
        }
    }

    fn collect(&mut self, window: Duration, deadline: Instant) -> Result<(), String> {
        let end = sooner_deadline(window, deadline);
        while Instant::now() < end {
            match self.read_message(end) {
                Ok(message) => { if field(&message, "method").is_some() { self.events.push(message); } }
                Err(err) if err.contains("timed out") => break,
                Err(err) if err.contains("closed") => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn write_text(&mut self, text: &str, deadline: Instant) -> Result<(), String> {
        let payload = text.as_bytes();
        if payload.len() > MAX_JSON { return Err("cdp message exceeds the retained byte cap".into()); }
        let mask = nonce_bytes(4);
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() { frame.push(byte ^ mask[index % 4]); }
        self.write_all(&frame, deadline)
    }

    fn write_control(&mut self, opcode: u8, payload: &[u8], deadline: Instant) -> Result<(), String> {
        let payload = if payload.len() > 125 { &payload[..125] } else { payload };
        let mask = nonce_bytes(4);
        let mut frame = Vec::with_capacity(payload.len() + 6);
        frame.push(0x80 | opcode);
        frame.push(0x80 | payload.len() as u8);
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() { frame.push(byte ^ mask[index % 4]); }
        self.write_all(&frame, deadline)
    }

    fn write_all(&mut self, bytes: &[u8], deadline: Instant) -> Result<(), String> {
        let left = time_left(deadline).ok_or_else(|| "response timed out".to_string())?;
        self.stream.set_write_timeout(Some(left)).ok();
        self.stream.write_all(bytes).map_err(|err| {
            if err.kind() == std::io::ErrorKind::TimedOut || err.kind() == std::io::ErrorKind::WouldBlock {
                "response timed out".to_string()
            } else {
                format!("cdp endpoint was contacted and the write failed: {err}")
            }
        })
    }

    fn read_headers(&mut self, deadline: Instant) -> Result<String, String> {
        loop {
            if let Some(pos) = self.incoming.windows(4).position(|window| window == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&self.incoming[..pos]).into_owned();
                self.incoming.drain(..pos + 4);
                return Ok(header);
            }
            if self.incoming.len() > 65_536 { return Err("cdp handshake exceeds the retained byte cap".into()); }
            let need = self.incoming.len().saturating_add(1);
            self.read_exact(need, deadline)?;
        }
    }

    fn read_message(&mut self, deadline: Instant) -> Result<Json, String> {
        let mut fragments = Vec::new();
        loop {
            let (opcode, fin, payload) = self.read_frame(deadline)?;
            match opcode {
                0x1 => {
                    if !fragments.is_empty() { return Err("cdp protocol nested a new message inside a fragment".into()); }
                    fragments.extend_from_slice(&payload);
                    if fin { break; }
                }
                0x0 => {
                    if fragments.is_empty() { return Err("cdp protocol sent a continuation without a start".into()); }
                    fragments.extend_from_slice(&payload);
                    if fin { break; }
                }
                0x2 => return Err("cdp peer sent a binary message".into()),
                0x8 => {
                    let _ = self.write_control(0x8, &payload, deadline);
                    return Err("cdp peer closed the socket".into());
                }
                0x9 => self.write_control(0xA, &payload, deadline)?,
                0xA => {}
                _ => return Err(format!("cdp protocol opcode {opcode} is not supported")),
            }
            if fragments.len() > MAX_JSON { return Err("cdp message exceeds the retained byte cap".into()); }
        }
        let text = String::from_utf8(fragments).map_err(|_| "cdp message was not UTF-8".to_string())?;
        parse_json(&text).map_err(|err| format!("cdp message was not JSON: {err}"))
    }

    fn read_frame(&mut self, deadline: Instant) -> Result<(u8, bool, Vec<u8>), String> {
        self.read_exact(2, deadline)?;
        let first: Vec<u8> = self.incoming.drain(..2).collect();
        let fin = first[0] & 0x80 != 0;
        let opcode = first[0] & 0x0f;
        if first[1] & 0x80 != 0 { return Err("cdp server frame was masked".into()); }
        let mut length = (first[1] & 0x7f) as usize;
        if length == 126 {
            self.read_exact(2, deadline)?;
            let extra: Vec<u8> = self.incoming.drain(..2).collect();
            length = u16::from_be_bytes([extra[0], extra[1]]) as usize;
        } else if length == 127 {
            self.read_exact(8, deadline)?;
            let extra: Vec<u8> = self.incoming.drain(..8).collect();
            let mut wide = [0u8; 8];
            wide.copy_from_slice(&extra);
            let full = u64::from_be_bytes(wide);
            if full > MAX_JSON as u64 { return Err("cdp frame exceeds the retained byte cap".into()); }
            length = full as usize;
        }
        if length > MAX_JSON { return Err("cdp frame exceeds the retained byte cap".into()); }
        if matches!(opcode, 0x8 | 0x9 | 0xA) && (!fin || length > 125) { return Err("cdp control frame is malformed".into()); }
        self.read_exact(length, deadline)?;
        Ok((opcode, fin, self.incoming.drain(..length).collect()))
    }

    fn read_exact(&mut self, n: usize, deadline: Instant) -> Result<(), String> {
        let mut chunk = [0u8; 8192];
        while self.incoming.len() < n {
            let left = time_left(deadline).ok_or_else(|| "response timed out".to_string())?;
            self.stream.set_read_timeout(Some(left)).ok();
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("cdp peer closed the socket".into()),
                Ok(count) => self.incoming.extend_from_slice(&chunk[..count]),
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut || err.kind() == std::io::ErrorKind::WouldBlock => return Err("response timed out".into()),
                Err(err) => return Err(format!("cdp endpoint was contacted and the read failed: {err}")),
            }
        }
        Ok(())
    }
}

fn json_i64(value: Option<&Json>) -> Option<i64> {
    match value {
        Some(Num(text)) | Some(Str(text)) => text.parse().ok(),
        _ => None,
    }
}

fn nonce_bytes(count: usize) -> Vec<u8> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|item| item.as_nanos()).unwrap_or(0);
    let mut state = nanos ^ ((seq as u128) << 48) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        state = state.wrapping_mul(0x6C62_272E_07BB_0142).wrapping_add(0xA076_1D64_78BD_642F);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(count);
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let n = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8) | bytes[index + 2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        index += 3;
    }
    let rest = bytes.len() - index;
    if rest == 1 {
        let n = (bytes[index] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let n = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

pub(crate) fn cdp_accept(key: &str) -> String {
    let mut data = key.as_bytes().to_vec();
    data.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1(&data))
}

fn sha1(message: &[u8]) -> [u8; 20] {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut data = message.to_vec();
    let bits = (message.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bits.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes([chunk[index * 4], chunk[index * 4 + 1], chunk[index * 4 + 2], chunk[index * 4 + 3]]);
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]).rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for index in 0..80 {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(words[index]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in state.iter().enumerate() { out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes()); }
    out
}

fn packaged_module(id: &str) -> bool {
    id.split(['/', '\\']).any(|part| part == "node_modules")
}

fn allowed_origins(args: &Json) -> Result<Vec<String>, String> {
    match field(args, "allowed_origins") {
        None => Ok(Vec::new()),
        Some(Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                let Str(text) = item else { return Err("allowed_origins entries must be text".into()); };
                out.push(normalize_origin(text));
            }
            Ok(out)
        }
        Some(_) => Err("allowed_origins must be an array".into()),
    }
}

fn normalize_origin(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else {
        return trimmed.to_string();
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    format!("{scheme}://{host}")
}

fn origin_allowed(url: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() { return false; }
    let origin = normalize_origin(url);
    allowed.iter().any(|item| item == &origin)
}

fn fetch_http_text(url: &str, timeout: Duration, deadline: Instant) -> Result<String, String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| "source map url is not http".to_string())?;
    let (hostport, path) = rest.split_once('/').map(|(host, path)| (host, format!("/{path}"))).unwrap_or((rest, "/".into()));
    let (host, port_text) = match hostport.rsplit_once(':') {
        Some((host, port)) => (host, port),
        None => (hostport, "80"),
    };
    let port: u16 = port_text.parse().map_err(|_| "source map port is invalid".to_string())?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err("remote source map host was not contacted".into());
    }
    let host = if host == "localhost" { "127.0.0.1" } else { host.trim_matches(['[', ']']) };
    http_get(host, port, &path, timeout, MAX_JSON, deadline)
}

fn analyze_application(args: &Json) -> Result<Json, String> {
    let input = required_str(args, "input_path")?;
    let format = optional_str(args, "format").unwrap_or("auto");
    // The default integrity policy is record-and-continue: the located-original
    // comparison is the improvement and stays - a genuine mismatch between an
    // embedded source and the bytes at the same relative path is recorded as an
    // integrity contradiction and the analysis still answers. Refusal is the
    // explicit caller's choice (integrity_policy "fail"), not a default that
    // withholds the answer where the comparison finds a mismatch.
    let policy = optional_str(args, "integrity_policy").unwrap_or("record-and-continue");
    if !matches!(format, "auto" | "asar" | "directory") { return Err(format!("format {format} is not auto, asar, or directory")); }
    if !matches!(policy, "fail" | "record-and-continue") { return Err("integrity_policy must be fail or record-and-continue".into()); }
    check_timeouts(args)?;
    let job = job_from(args, 300_000, 300_000 * MAX_FILES as i64)?;
    let root = PathBuf::from(input);
    if !root.exists() { return Err(format!("input_path does not exist: {input}")); }
    let mut limitations = Vec::new();
    let mut walk_complete = true;
    let (kind, files) = if root.is_dir() {
        if format == "asar" { return Err("format asar was requested but input_path is a directory".into()); }
        let mut files = Vec::new();
        let mut bytes_used = 0usize;
        walk_dir(&root, &root, &mut files, &mut bytes_used, &mut limitations, 0, job.heap_limit, job.deadline, &mut walk_complete)?;
        ("directory", files)
    } else if format == "directory" {
        return Err("format directory was requested but input_path is a file".into());
    } else if looks_like_asar(&root)? || format == "asar" {
        let bytes = read_within(&root, job.heap_limit.min(MAX_TEXT), &mut limitations)?;
        let mut files = Vec::new();
        read_asar_bytes(&bytes, "", &mut files, &mut limitations, 0, job.heap_limit, &mut walk_complete)?;
        ("asar", files)
    } else {
        return Err("input_path is neither a directory nor an asar archive".into());
    };
    let selected = match field(args, "source_paths") {
        None => None,
        Some(Arr(items)) => {
            if items.is_empty() { return Err("source_paths must list at least one path".into()); }
            let mut paths = Vec::new();
            for item in items {
                let Str(text) = item else { return Err("source_paths entries must be text".into()); };
                paths.push(normalize_source_path(text));
            }
            Some(paths)
        }
        Some(_) => return Err("source_paths must be an array".into()),
    };
    let detail = optional_str(args, "detail").unwrap_or("complete");
    if !matches!(detail, "complete" | "summary") { return Err("detail must be complete or summary".into()); }
    if detail == "summary" && field(args, "view").is_none() {
        return Err("detail summary requires view".into());
    }
    let sem = sem_limits(args)?;
    finish_application(input, kind, &files, selected.as_deref(), policy, &mut limitations, &job, detail, field(args, "view").cloned(), &sem, walk_complete)
}

fn walk_dir(root: &Path, dir: &Path, files: &mut Vec<KeptFile>, bytes_used: &mut usize, limitations: &mut Vec<String>, depth: usize, heap_limit: usize, deadline: Instant, walk_complete: &mut bool) -> Result<(), String> {
    if Instant::now() >= deadline {
        limitations.push("total analysis timeout stopped directory traversal".into());
        return Ok(());
    }
    if depth > MAX_DIR_DEPTH {
        limitations.push(format!("directory depth cap stopped descent at {MAX_DIR_DEPTH}"));
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|err| format!("directory could not be read: {err}"))?;
    for entry in entries {
        if Instant::now() >= deadline {
            limitations.push("total analysis timeout stopped directory traversal".into());
            return Ok(());
        }
        let entry = entry.map_err(|err| format!("directory entry could not be read: {err}"))?;
        let path = entry.path();
        if files.len() >= MAX_FILES {
            if !limitations.iter().any(|item| item.contains("file cap")) {
                limitations.push(format!("javascript file cap stopped the inventory at {MAX_FILES} files"));
            }
            return Ok(());
        }
        let kind = entry.file_type().map_err(|err| format!("file type could not be read: {err}"))?;
        if kind.is_symlink() { limitations.push(format!("symlink skipped: {}", display_rel(root, &path))); *walk_complete = false; continue; }
        if is_reparse_point(&path) { limitations.push(format!("reparse point skipped: {}", display_rel(root, &path))); *walk_complete = false; continue; }
        if kind.is_dir() {
            walk_dir(root, &path, files, bytes_used, limitations, depth + 1, heap_limit, deadline, walk_complete)?;
            continue;
        }
        if !kind.is_file() { continue; }
        let rel = display_rel(root, &path);
        if !interesting(&rel) { continue; }
        let allowance = MAX_TEXT.saturating_sub(*bytes_used).min(MAX_SCRIPT).min(heap_limit.saturating_sub(*bytes_used));
        if allowance == 0 {
            limitations.push(format!("text byte cap stopped further reads at {MAX_TEXT} bytes"));
            return Ok(());
        }
        let meta_len = entry.metadata().map(|meta| meta.len() as usize).unwrap_or(usize::MAX);
        if meta_len > allowance {
            limitations.push(format!("{rel} exceeds the retained byte cap of {allowance} bytes"));
            continue;
        }
        match read_at_most(&path, allowance) {
            Ok(Some(bytes)) => {
                *bytes_used += bytes.len();
                let sha = hex_digest(&bytes);
                files.push(KeptFile { rel, bytes, sha });
            }
            Ok(None) => limitations.push(format!("{rel} exceeds the retained byte cap of {allowance} bytes")),
            Err(err) => {
                limitations.push(format!("{rel} could not be read: {err}"));
                *walk_complete = false;
            }
        }
    }
    Ok(())
}

fn read_at_most(path: &Path, allowance: usize) -> Result<Option<Vec<u8>>, String> {
    let file = fs::File::open(path).map_err(|err| err.to_string())?;
    let mut limited = file.take(allowance as u64 + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|err| err.to_string())?;
    if bytes.len() > allowance {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn read_contained(root: &Path, path: &Path, allowance: usize) -> Result<Option<Vec<u8>>, String> {
    let root_real = fs::canonicalize(root).map_err(|err| format!("source map root could not be resolved: {err}"))?;
    let real = fs::canonicalize(path).map_err(|err| format!("source map could not be resolved: {err}"))?;
    if !real.starts_with(&root_real) || real == root_real {
        return Err("source map path escapes the selected directory".into());
    }
    read_at_most(&real, allowance)
}

fn read_within(path: &Path, allowance: usize, limitations: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|err| format!("input_path could not be read: {err}"))?;
    if meta.len() as usize > allowance {
        return Err(format!("archive exceeds the retained byte cap of {allowance} bytes"));
    }
    match read_at_most(path, allowance).map_err(|err| format!("input_path could not be read: {err}"))? {
        Some(bytes) => Ok(bytes),
        None => {
            limitations.push(format!("archive exceeds the retained byte cap of {allowance} bytes"));
            Err(format!("archive exceeds the retained byte cap of {allowance} bytes"))
        }
    }
}

fn interesting(rel: &str) -> bool {
    let name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    if name == "package.json" { return true; }
    matches!(Path::new(name).extension().and_then(|ext| ext.to_str()), Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" | "map" | "node" | "asar"))
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}

fn looks_like_asar(path: &Path) -> Result<bool, String> {
    let file = fs::File::open(path).map_err(|err| format!("input_path could not be opened: {err}"))?;
    let mut header = [0u8; 16];
    use std::io::Read;
    let n = file.take(16).read(&mut header).map_err(|err| format!("input_path could not be read: {err}"))?;
    Ok(n >= 8 && u32::from_le_bytes(header[0..4].try_into().unwrap()) == 4)
}

fn read_asar_bytes(bytes: &[u8], prefix: &str, files: &mut Vec<KeptFile>, limitations: &mut Vec<String>, depth: usize, heap_limit: usize, walk_complete: &mut bool) -> Result<(), String> {
    if depth > 4 { limitations.push("nested archive depth stopped further expansion".into()); *walk_complete = false; return Ok(()); }
    if bytes.len() < 16 || u32::from_le_bytes(bytes[0..4].try_into().unwrap()) != 4 {
        return Err("asar header is not a size pickle".into());
    }
    let header_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if header_len > bytes.len().saturating_sub(8) || header_len < 8 { return Err("asar directory length exceeds the container".into()); }
    let header = &bytes[8..8 + header_len];
    let json_len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if 8 + json_len > header.len() { return Err("asar directory length exceeds the header".into()); }
    let json = std::str::from_utf8(&header[8..8 + json_len]).map_err(|_| "asar directory is not UTF-8".to_string())?;
    let value = parse_json(json).map_err(|err| format!("asar directory JSON was refused: {err}"))?;
    let header_end = 8 + header_len;
    let mut entries = Vec::new();
    walk_asar(&value, prefix, &mut entries, limitations, walk_complete)?;
    let mut used = files.iter().map(|file| file.bytes.len()).sum::<usize>();
    for entry in entries {
        if files.len() >= MAX_FILES {
            limitations.push(format!("javascript file cap stopped the inventory at {MAX_FILES} files"));
            break;
        }
        if entry.unpacked {
            limitations.push(format!("{} is marked unpacked and its bytes are not in this archive", entry.name));
            *walk_complete = false;
            continue;
        }
        if entry.size as usize > MAX_SCRIPT || entry.size as usize > heap_limit {
            limitations.push(format!("{} exceeds the retained byte cap", entry.name));
            continue;
        }
        if used.saturating_add(entry.size as usize) > MAX_TEXT.min(heap_limit) {
            limitations.push(format!("text byte cap stopped further archive reads at {MAX_TEXT} bytes"));
            break;
        }
        let start = header_end.checked_add(entry.offset as usize).ok_or_else(|| format!("asar entry range overflows: {}", entry.name))?;
        let end = start.checked_add(entry.size as usize).ok_or_else(|| format!("asar entry range overflows: {}", entry.name))?;
        if end > bytes.len() { return Err(format!("asar entry range exceeds the container: {}", entry.name)); }
        let slice = bytes[start..end].to_vec();
        used += slice.len();
        if entry.name.ends_with(".asar") {
            read_asar_bytes(&slice, &entry.name, files, limitations, depth + 1, heap_limit, walk_complete)?;
            continue;
        }
        if !interesting(&entry.name) { continue; }
        let sha = hex_digest(&slice);
        files.push(KeptFile { rel: entry.name, bytes: slice, sha });
    }
    Ok(())
}

struct AsarFile { name: String, offset: u64, size: u64, unpacked: bool }

fn walk_asar(node: &Json, prefix: &str, entries: &mut Vec<AsarFile>, limitations: &mut Vec<String>, walk_complete: &mut bool) -> Result<(), String> {
    let Some(files) = field(node, "files") else { return Err("asar directory has no files object".into()); };
    let Obj(map) = files else { return Err("asar files object is absent".into()); };
    for (name, child) in map {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
            return Err(format!("asar entry path escapes the container: {name}"));
        }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if field(child, "files").is_some() { walk_asar(child, &path, entries, limitations, walk_complete)?; continue; }
        let Some(size) = json_u64(field(child, "size")) else {
            limitations.push(format!("{path} has no numeric size and was omitted"));
            *walk_complete = false;
            continue;
        };
        let Some(offset) = json_u64(field(child, "offset")) else { return Err(format!("asar file entry lacks offset: {path}")); };
        let unpacked = matches!(field(child, "unpacked"), Some(Bool(true)));
        entries.push(AsarFile { name: path, offset, size, unpacked });
    }
    Ok(())
}

fn json_u64(value: Option<&Json>) -> Option<u64> {
    let text = match value { Some(Num(text) | Str(text)) => text.as_str(), _ => return None };
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) { return None; }
    text.parse().ok()
}

struct Counts {
    browser_windows: u64, explicit_web_preferences: u64, preload_entrypoints: u64,
    context_bridge_apis: u64, exposed_api_members: u64, ipc_operations: u64,
    literal_channels: u64, dynamic_channel_operations: u64, renderer_transmissions: u64,
    renderer_listeners: u64, main_handlers: u64, sender_validation_observations: u64,
    utility_processes: u64, resolved_utility_entrypoints: u64, native_addon_bindings: u64,
    resolved_native_addon_bindings: u64, protocol_registrations: u64, cached_data_compilations: u64,
    saw_shell: bool,
}
impl Counts { fn new() -> Self { Self { browser_windows: 0, explicit_web_preferences: 0, preload_entrypoints: 0, context_bridge_apis: 0, exposed_api_members: 0, ipc_operations: 0, literal_channels: 0, dynamic_channel_operations: 0, renderer_transmissions: 0, renderer_listeners: 0, main_handlers: 0, sender_validation_observations: 0, utility_processes: 0, resolved_utility_entrypoints: 0, native_addon_bindings: 0, resolved_native_addon_bindings: 0, protocol_registrations: 0, cached_data_compilations: 0, saw_shell: false } } }

fn finish_application(input: &str, kind: &str, files: &[KeptFile], selected: Option<&[String]>, policy: &str, limitations: &mut Vec<String>, job: &Job, detail: &str, view: Option<Json>, sem: &SemLimits, mut walk_complete: bool) -> Result<Json, String> {
    let mut listing = String::new();
    let mut ordered: Vec<&KeptFile> = files.iter().collect();
    ordered.sort_by(|a, b| a.rel.cmp(&b.rel));
    for file in &ordered {
        listing.push_str(&file.rel);
        listing.push('\n');
        listing.push_str(&file.sha);
        listing.push('\n');
    }
    let root_sha = hex_digest(listing.as_bytes());
    let manifest = prefixed("agm", listing.as_bytes());
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut contradictions = Vec::new();
    let root_id = prefixed("jag_node", format!("artifact\n{root_sha}").as_bytes());
    nodes.push(node_json(&root_id, "artifact", obj(vec![
        ("strategy", js("content-digest")), ("stability", js("global-exact")), ("sha256", js(&root_sha)),
    ]), &root_sha, "", "inventory-root"));
    let mut counts = Counts::new();
    let mut stats_text = 0u64;
    let mut invalid_utf8 = 0u64;
    let mut parsed = 0u64;
    let mut skipped = 0u64;
    let mut findings = 0u64;
    let mut modules = 0u64;
    let mut parse_failures = 0u64;
    let mut nested = 0u64;
    let mut renderer_channels = BTreeMap::<String, u64>::new();
    let mut main_channels = BTreeMap::<String, u64>::new();
    let mut semantic_nodes = Vec::new();
    let mut semantic_relations = Vec::new();
    let mut node_cap = NodeCapHit { global: BTreeSet::new(), per_file: BTreeSet::new() };
    let mut routes = Vec::new();
    let unselected = if let Some(paths) = selected {
        files.iter().filter(|file| !paths.iter().any(|path| path == &file.rel)).count() as u64
    } else { 0 };
    let prepared = prepare_sources(&ordered, job, sem);
    let mut ast_nodes = 0u64;
    let root_dir = PathBuf::from(input);
    let app_root = if root_dir.is_dir() { root_dir.clone() } else { root_dir.parent().unwrap_or(Path::new("")).to_path_buf() };
    for (file_index, file) in ordered.iter().enumerate() {
        if file.rel.ends_with(".asar") { nested += 1; }
        let analyze = selected.map(|paths| paths.iter().any(|path| path == &file.rel)).unwrap_or(true);
        let file_id = prefixed("jag_node", format!("path\n{}\n{}", file.rel, file.sha).as_bytes());
        let node_kind = if file.rel.ends_with("package.json") { "package" } else if file.rel.ends_with(".map") { "source-map" } else if file.rel.ends_with(".node") { "native-addon" } else if file.rel.ends_with(".asar") { "artifact" } else { "javascript-module" };
        nodes.push(node_json(&file_id, node_kind, obj(vec![
            ("strategy", js("canonical-path")), ("stability", js("artifact-version")), ("artifact_sha256", js(&file.sha)), ("path", js(&file.rel)),
        ]), &file.sha, &file.rel, "read-file"));
        edges.push(edge_json(&root_id, &file_id, "contains", &file.rel, &file.sha, 0, file.bytes.len()));
        if !analyze || !(file.rel.ends_with(".js") || file.rel.ends_with(".mjs") || file.rel.ends_with(".cjs") || file.rel.ends_with(".jsx") || file.rel.ends_with(".ts") || file.rel.ends_with(".tsx") || file.rel.ends_with(".mts") || file.rel.ends_with(".cts")) {
            if analyze && file.rel.ends_with(".map") {
                let file_deadline = Instant::now().checked_add(job.per).unwrap_or(job.deadline);
                let deadline = if file_deadline < job.deadline { file_deadline } else { job.deadline };
                if Instant::now() >= deadline {
                    limitations.push(format!("{} stopped at the analysis deadline", file.rel));
                    walk_complete = false;
                } else if let Ok(text) = std::str::from_utf8(&file.bytes) {
                    let map_dir = Path::new(&file.rel).parent().unwrap_or(Path::new("")).to_path_buf();
                    match materialize_map_limited(text, &MapLimits::default(), Some(deadline)) {
                        Ok(decoded) => {
                            for source in decoded.sources {
                                // A source map names its originals relative to
                                // the map itself. The application holds the
                                // file that name points at, so the original is
                                // located in the application instead of being
                                // guessed from the declared string.
                                let located = locate_inventory(files, &map_dir, &source.declared)
                                    .or_else(|| locate_inventory(files, &map_dir, &source.path));
                                let located_rel = located.map(|file| file.rel.clone());
                                // The map's own text is the original when the
                                // map embeds it. A map that omits its sources
                                // still names them, and the application holds
                                // the file the name points at.
                                let embedded = source.text;
                                let (sha, length, origin) = match embedded {
                                    Some(text) => (hex_digest(text.as_bytes()), text.len(), "source-map-embedded"),
                                    None => match located {
                                        Some(disk) => (disk.sha.clone(), disk.bytes.len(), "application-file"),
                                        None => continue,
                                    },
                                };
                                let id = prefixed("jag_node", format!("source\n{}\n{sha}", source.path).as_bytes());
                                let map_sha = file.sha.clone();
                                let location = located_rel.clone().unwrap_or_else(|| source.path.clone());
                                nodes.push(node_json(&id, "source-module", obj(vec![
                                    ("strategy", js("source-map-original")), ("stability", js("source-map-exact")),
                                    ("source_map_sha256", js(&map_sha)), ("original_source", if source.entry_null { Null } else { js(&source.declared) }),
                                    ("source_root", Null), ("source_sha256", js(&sha)),
                                    ("original_path", located_rel.as_deref().map(js).unwrap_or(Null)),
                                    ("original_text_origin", js(origin)),
                                ]), &sha, &location, "materialize-source-map"));
                                edges.push(edge_json(&file_id, &id, "maps_to", &source.declared, &file.sha, 0, length));
                                modules += 1;
                                if let Some(disk) = located.or_else(|| files.iter().find(|item| item.rel == source.path)) {
                                    if disk.sha != sha {
                                        contradictions.push(contradiction(&root_sha, &disk.rel, &sha, &disk.sha));
                                    }
                                }
                            }
                        }
                        Err(err) if err.contains("timeout") || err.contains("deadline") => {
                            limitations.push(format!("{} stopped at the analysis deadline", file.rel));
                            walk_complete = false;
                        }
                        Err(_) => {}
                    }
                }
            }
            if !analyze { skipped += 1; }
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.bytes) else {
            invalid_utf8 += 1;
            parse_failures += 1;
            limitations.push(format!("{} is not UTF-8", file.rel));
            walk_complete = false;
            continue;
        };
        stats_text += text.len() as u64;
        if stats_text as usize > job.heap_limit {
            limitations.push("heap budget stopped further analysis".into());
            walk_complete = false;
            break;
        }
        if Instant::now() >= job.deadline {
            limitations.push("total analysis timeout stopped further files".into());
            walk_complete = false;
            break;
        }
        let tokens = match &prepared[file_index].tokens {
            Ok(tokens) => tokens,
            Err(err) => { parse_failures += 1; limitations.push(format!("{} was not tokenized: {err}", file.rel)); walk_complete = false; continue; }
        };
        let walk = &prepared[file_index].walk;
        ast_nodes += walk.nodes;
        walk_complete &= walk.complete;
        parsed += 1;
        let split = split_modules(text);
        note_module_caps(limitations, &file.rel, &split);
        let unpacked = split.modules;
        modules += unpacked.len() as u64;
        for module in &unpacked {
            let sha = hex_digest(module.body.as_bytes());
            let id = prefixed("jag_node", format!("chunk\n{}\n{sha}", module.module_id).as_bytes());
            nodes.push(node_json(&id, "javascript-chunk", obj(vec![
                ("strategy", js("artifact-local-key")), ("stability", js("artifact-version")),
                ("artifact_sha256", js(&file.sha)), ("namespace", js(module.runtime)), ("key", js(&module.module_id)),
                ("body", js(&module.body)),
            ]), &sha, &file.rel, "unpack-module"));
            edges.push(edge_json(&file_id, &id, "contains", &module.module_id, &file.sha, 0, module.body.len()));
        }
        if let Some(target) = source_mapping_target(text) {
            let resolved_map = resolve_relative_ref(&file.rel, &target);
            if let Some(map_file) = files.iter().find(|item| resolved_map.as_deref() == Some(path_key(&item.rel).as_str())) {
                if let Ok(map_text) = std::str::from_utf8(&map_file.bytes) {
                    if let Ok(decoded) = materialize_map(map_text) {
                        let map_dir = Path::new(&map_file.rel).parent().unwrap_or(Path::new("")).to_path_buf();
                        for source in &decoded.sources {
                            if let Some(body) = &source.text {
                                let sha = hex_digest(body.as_bytes());
                                // The map's own text is compared against the
                                // file the map points at, which is the file
                                // the map names relative to itself.
                                let disk = locate_inventory(files, &map_dir, &source.declared)
                                    .or_else(|| locate_inventory(files, &map_dir, &source.path))
                                    .or_else(|| files.iter().find(|item| item.rel == source.path));
                                if let Some(disk) = disk {
                                    if disk.sha != sha { contradictions.push(contradiction(&root_sha, &disk.rel, &sha, &disk.sha)); }
                                }
                            }
                        }
                    }
                }
            } else if target.starts_with("data:") {
                if let Some(json) = decode_data_url(&target) {
                    let _ = materialize_map(&json);
                }
            } else if target.starts_with("http://") || target.starts_with("https://") {
                limitations.push(format!("{} names a remote source map that was not fetched", file.rel));
            }
        }
        let (scanned, import_caps) = scan_script(text, tokens, &file.rel, &file_id, &file.sha, &mut counts, &mut edges, &nodes, &mut renderer_channels, &mut main_channels, &mut semantic_nodes, &mut semantic_relations, &mut findings, &app_root, files, sem, &mut routes, job.deadline);
        if !scanned {
            walk_complete = false;
            limitations.push(format!("{} stopped at the analysis deadline", file.rel));
        }
        let mut hit = absorb_walk(walk, &file.rel, &file_id, &file.sha, &mut semantic_nodes, &mut semantic_relations, sem);
        hit.global.extend(import_caps);
        node_cap.global.extend(hit.global);
        node_cap.per_file.extend(hit.per_file);
        if counts.browser_windows + counts.ipc_operations + counts.context_bridge_apis + counts.utility_processes > 0 {
            counts.saw_shell = true;
        }
    }
    if policy == "fail" && !contradictions.is_empty() {
        return Err(format!("integrity mismatch on {}; integrity_policy is fail", contradictions.len()));
    }
    if policy == "record-and-continue" && !contradictions.is_empty() {
        limitations.push("integrity mismatches were retained and the observed bytes are untrusted".into());
    }
    let paired = renderer_channels.keys().filter(|key| main_channels.contains_key(*key)).count() as u64;
    let unpaired = renderer_channels.keys().filter(|key| !main_channels.contains_key(*key)).count() as u64;
    counts.literal_channels = renderer_channels.len() as u64 + main_channels.len() as u64;
    if !node_cap.global.is_empty() {
        let names = node_cap.global.iter().copied().collect::<Vec<_>>().join(", ");
        limitations.push(format!("max_semantic_nodes reached {} and omitted relations for {names}", sem.max_nodes));
    }
    if !node_cap.per_file.is_empty() {
        let names = node_cap.per_file.iter().copied().collect::<Vec<_>>().join(", ");
        limitations.push(format!("max_semantic_nodes_per_file reached {} and omitted relations for {names}", sem.max_nodes_per_file));
    }
    let mut capped_families = BTreeSet::new();
    capped_families.extend(node_cap.global.iter().copied());
    capped_families.extend(node_cap.per_file.iter().copied());
    let truncated = limitations.iter().any(|item| item.contains("cap") || item.contains("timeout") || item.contains("heap")) || !walk_complete;
    let coverage = if truncated {
        obj(vec![
            ("status", js("partial")),
            ("truncated", jb(true)),
            ("omitted_count", Null),
            ("limits", arr(vec![obj(vec![
                ("name", js("files")),
                ("value", jn(MAX_FILES as u64)),
                ("unit", js("items")),
            ])])),
        ])
    } else {
        obj(vec![("status", js("complete")), ("truncated", jb(false)), ("omitted_count", jn(0)), ("limits", arr(vec![]))])
    };
    let old_root = root_id.clone();
    let id_map = seal_entity_ids(&mut nodes, &mut edges);
    let root_id = id_map.get(&old_root).cloned().unwrap_or(old_root);
    for node in &mut semantic_nodes {
        remap_application_ids(node, &id_map);
    }
    let mut graph_limits = limitations.clone();
    graph_limits.sort_by(|left, right| unicode_cmp(left, right));
    graph_limits.dedup();
    let graph_content = obj(vec![
        ("schema", js("JavaScriptApplicationGraph")),
        ("root_node_ids", arr(vec![js(&root_id)])),
        ("nodes", arr(nodes.clone())),
        ("edges", arr(edges)),
        ("coverage", coverage),
        ("limitations", arr(graph_limits.into_iter().map(js).collect())),
    ]);
    let graph_id = format!("jag_{}", crate::evidence_bundle::digest_json(&graph_content)?);
    let mut graph = graph_content;
    if let Obj(fields) = &mut graph {
        fields.insert("graph_id".into(), js(&graph_id));
    }
    let graph_sha = crate::evidence_bundle::digest_json(&graph)?;
    let mut summary = obj(vec![
        ("browser_windows", jn(counts.browser_windows)),
        ("explicit_web_preferences", jn(counts.explicit_web_preferences)),
        ("preload_entrypoints", jn(counts.preload_entrypoints)),
        ("context_bridge_apis", jn(counts.context_bridge_apis)),
        ("exposed_api_members", jn(counts.exposed_api_members)),
        ("ipc", obj(vec![
            ("operations", jn(counts.ipc_operations)),
            ("literal_channels", jn(counts.literal_channels)),
            ("dynamic_channel_operations", jn(counts.dynamic_channel_operations)),
            ("renderer_transmissions", jn(counts.renderer_transmissions)),
            ("renderer_listeners", jn(counts.renderer_listeners)),
            ("main_handlers", jn(counts.main_handlers)),
            ("paired_renderer_transmissions", jn(paired)),
            ("ambiguous_renderer_transmissions", jn(counts.dynamic_channel_operations)),
            ("unpaired_literal_renderer_transmissions", jn(unpaired)),
        ])),
        ("sender_validation_observations", jn(counts.sender_validation_observations)),
        ("utility_processes", jn(counts.utility_processes)),
        ("resolved_utility_entrypoints", jn(counts.resolved_utility_entrypoints)),
        ("native_addon_bindings", jn(counts.native_addon_bindings)),
        ("resolved_native_addon_bindings", jn(counts.resolved_native_addon_bindings)),
        ("protocol_registrations", jn(counts.protocol_registrations)),
        ("cached_data_compilations", jn(counts.cached_data_compilations)),
    ]);
    if counts.saw_shell {
        let status = if truncated { "partial" } else if counts.browser_windows + counts.ipc_operations + counts.context_bridge_apis == 0 { "empty" } else { "recovered" };
        if let Obj(map) = &mut summary { map.insert("shell_semantics".into(), js(status)); }
    }
    if semantic_nodes.is_empty() {
        semantic_nodes.push(semantic_node("module", &root_sha, "application", "root", &root_id));
    }
    let semantic = semantic_graph(&root_sha, &graph_id, &semantic_nodes, &semantic_relations, limitations, truncated, walk_complete, &capped_families);
    let mut result_fields = vec![
        ("input_path", js(input)),
        ("format", js(kind)),
        ("root_artifact_sha256", js(&root_sha)),
        ("inventory_manifest_id", js(&manifest)),
        ("inventory_graph_sha256", js(&graph_sha)),
        ("integrity_contradictions", arr(contradictions)),
        ("graph", graph),
        ("summary", summary),
        ("statistics", obj(vec![
            ("relevant_files", jn(files.len() as u64)),
            ("nested_asar_containers", jn(nested)),
            ("text_bytes_read", jn(stats_text)),
            ("invalid_utf8_files", jn(invalid_utf8)),
            ("parsed_javascript_files", jn(parsed)),
            ("skipped_javascript_files", jn(skipped)),
            ("visited_ast_nodes", jn(ast_nodes)),
            ("findings", jn(findings)),
            ("modules", jn(modules)),
            ("parse_failures", jn(parse_failures)),
        ])),
        ("limitations", arr(limitations.iter().cloned().map(js).collect())),
        ("semantic_graph", semantic),
        ("routes", arr(routes)),
    ];
    if let Some(paths) = selected {
        result_fields.insert(6, ("source_selection", obj(vec![
            ("requested_paths", arr(paths.iter().cloned().map(js).collect())),
            ("unselected_files", jn(unselected)),
        ])));
    }
    let mut result = obj(result_fields);
    if detail == "summary" {
        if let Some(view) = view {
            let page = project_application_view(&view, &result)?;
            if let Obj(map) = &mut result { map.insert("view".into(), page); }
        }
    }
    Ok(result)
}

fn scan_script(text: &str, tokens: &[Tok], rel: &str, file_id: &str, sha: &str, counts: &mut Counts, edges: &mut Vec<Json>, nodes: &[Json], renderer: &mut BTreeMap<String, u64>, main: &mut BTreeMap<String, u64>, semantic_nodes: &mut Vec<Json>, semantic_relations: &mut Vec<Json>, findings: &mut u64, root: &Path, files: &[KeptFile], sem: &SemLimits, routes: &mut Vec<Json>, deadline: Instant) -> (bool, BTreeSet<&'static str>) {
    let expanded = match analysis_tokens(text, tokens, Some(deadline)) {
        Ok(tokens) => tokens,
        Err(_) => return (false, BTreeSet::new()),
    };
    let tokens = expanded.as_slice();
    let mut capped = BTreeSet::new();
    let module_sem = semantic_node("module", sha, rel, "module", file_id);
    let module_sem_id = field(&module_sem, "node_id").and_then(|v| match v { Str(s) => Some(s.clone()), _ => None }).unwrap_or_default();
    if semantic_nodes.len() < sem.max_nodes as usize {
        semantic_nodes.push(module_sem);
    }
    let mut index = 0;
    while index < tokens.len() {
        if index & 127 == 0 && Instant::now() >= deadline { return (false, capped); }
        let token = &tokens[index];
        if token.kind == Tk::Ident {
            let name = token.text(text);
            if name == "BrowserWindow" { counts.browser_windows += 1; *findings += 1; }
            if name == "webPreferences" { counts.explicit_web_preferences += 1; }
            if name == "preload" { counts.preload_entrypoints += 1; }
            if name == "utilityProcess" { counts.utility_processes += 1; }
            if name == "cachedData" { counts.cached_data_compilations += 1; }
            if name == "import" {
                if let Some((spec, start, end)) = following_span(text, tokens, index) {
                    let (line, column) = line_col(text, token.a);
                    if let Some(family) = note_import(rel, file_id, sha, &spec, if tokens.get(index + 1).map(|t| t.text(text) == "(").unwrap_or(false) { "dynamic" } else { "static" }, line, column, start, end, edges, nodes, semantic_nodes, semantic_relations, &module_sem_id, findings, sem) {
                        capped.insert(family);
                    }
                }
            }
            if name == "require" {
                if let Some((spec, start, end)) = call_span(text, tokens, index) {
                    if spec.ends_with(".node") {
                        counts.native_addon_bindings += 1;
                        if contained_spec(root, rel, &spec, files).is_some() {
                            counts.resolved_native_addon_bindings += 1;
                        }
                    }
                    let (line, column) = line_col(text, token.a);
                    if let Some(family) = note_import(rel, file_id, sha, &spec, "require", line, column, start, end, edges, nodes, semantic_nodes, semantic_relations, &module_sem_id, findings, sem) {
                        capped.insert(family);
                    }
                }
            }
            if name == "fetch" || name == "Request" {
                if call_string(text, tokens, index).is_some() { *findings += 1; }
            }
            if matches!(name, "get" | "post" | "put" | "patch" | "delete" | "all" | "use") {
                if let Some(spec) = call_string(text, tokens, index) {
                    if spec.starts_with('/') {
                        *findings += 1;
                        routes.push(obj(vec![("value", js(&spec)), ("mechanism", js(name)), ("path", js(rel))]));
                    }
                }
            }
            if index > 0 && tokens[index - 1].text(text) == "." {
                let owner = if index > 1 { tokens[index - 2].text(text) } else { "" };
                if owner == "contextBridge" && name == "exposeInMainWorld" {
                    counts.context_bridge_apis += 1;
                    if call_string(text, tokens, index).is_some() { counts.exposed_api_members += 1; }
                }
                if owner == "ipcRenderer" && matches!(name, "send" | "invoke" | "sendSync" | "postMessage") {
                    counts.ipc_operations += 1;
                    counts.renderer_transmissions += 1;
                    note_channel(text, tokens, index, renderer, counts);
                }
                if owner == "ipcRenderer" && matches!(name, "on" | "once") {
                    counts.ipc_operations += 1;
                    counts.renderer_listeners += 1;
                    note_channel(text, tokens, index, renderer, counts);
                }
                if owner == "ipcMain" && matches!(name, "on" | "once" | "handle" | "handleOnce") {
                    counts.ipc_operations += 1;
                    counts.main_handlers += 1;
                    note_channel(text, tokens, index, main, counts);
                }
                if owner == "protocol" && (name.starts_with("register") || name == "handle") { counts.protocol_registrations += 1; }
                if name == "sender" || name == "senderFrame" { counts.sender_validation_observations += 1; }
                if owner == "utilityProcess" && name == "fork" {
                    if let Some(spec) = call_string(text, tokens, index) {
                        if contained_spec(root, rel, &spec, files).is_some() {
                            counts.resolved_utility_entrypoints += 1;
                        }
                    }
                }
            }
            if matches!(name, "BrowserWindow" | "ipcMain" | "ipcRenderer" | "contextBridge" | "utilityProcess") {
                counts.saw_shell = true;
            }
        }
        index += 1;
    }
    (true, capped)
}

fn note_channel(text: &str, tokens: &[Tok], index: usize, store: &mut BTreeMap<String, u64>, counts: &mut Counts) {
    match call_string(text, tokens, index) {
        Some(channel) => *store.entry(channel).or_insert(0) += 1,
        None => counts.dynamic_channel_operations += 1,
    }
}

fn note_import(rel: &str, file_id: &str, sha: &str, spec: &str, _kind: &str, _line: u32, _column: u32, start: usize, end: usize, edges: &mut Vec<Json>, nodes: &[Json], semantic_nodes: &mut Vec<Json>, semantic_relations: &mut Vec<Json>, from_sem: &str, findings: &mut u64, sem: &SemLimits) -> Option<&'static str> {
    *findings += 1;
    if semantic_nodes.len() >= sem.max_nodes as usize || semantic_relations.len() >= sem.max_nodes as usize {
        return semantic_relation_family("imports");
    }
    let want = import_target_path(rel, spec);
    let target = nodes.iter().find_map(|node| {
        let path = field(node, "identity").and_then(|id| field(id, "path")).and_then(|v| match v { Str(s) => Some(s.as_str()), _ => None });
        let id = field(node, "node_id").and_then(|v| match v { Str(s) => Some(s.clone()), _ => None });
        match (path, id, &want) {
            (Some(path), Some(id), Some(want)) if path_key(path) == *want => Some(id),
            _ => None,
        }
    });
    let resolved = target.is_some();
    if let Some(target) = target {
        if target != file_id { edges.push(edge_json(file_id, &target, "imports", spec, sha, start, end)); }
    }
    let literal = semantic_node("literal", sha, rel, &format!("import:{spec}"), file_id);
    let literal_id = id_of(&literal);
    semantic_relations.push(semantic_relation(from_sem, &literal_id, "imports", sha, rel, if resolved { "resolved" } else { "unresolved" }));
    semantic_nodes.push(literal);
    None
}

fn following_span(text: &str, tokens: &[Tok], index: usize) -> Option<(String, usize, usize)> {
    if tokens.get(index + 1).map(|t| t.text(text) == "(").unwrap_or(false) { return call_span(text, tokens, index); }
    let token = tokens.iter().skip(index + 1).take(12).find(|t| t.kind == Tk::Str)?;
    Some((decode_js_string(token.text(text)).ok()?, token.a, token.b))
}
fn following_string(text: &str, tokens: &[Tok], index: usize) -> Option<String> {
    following_span(text, tokens, index).map(|item| item.0)
}
fn call_span(text: &str, tokens: &[Tok], index: usize) -> Option<(String, usize, usize)> {
    let open = tokens.iter().enumerate().skip(index + 1).take(3).find(|(_, t)| t.text(text) == "(")?.0;
    let next = tokens.get(open + 1)?;
    if next.kind == Tk::Str { Some((decode_js_string(next.text(text)).ok()?, next.a, next.b)) } else { None }
}
fn call_string(text: &str, tokens: &[Tok], index: usize) -> Option<String> {
    call_span(text, tokens, index).map(|item| item.0)
}
struct LineIndex { breaks: Vec<usize> }

impl LineIndex {
    fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut breaks = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if let Some(len) = line_terminator_len(bytes, index) {
                index += len;
                breaks.push(index);
            } else {
                index += 1;
            }
        }
        Self { breaks }
    }
    fn line_col(&self, text: &str, offset: usize) -> (u32, u32) {
        let line_index = self.breaks.partition_point(|mark| *mark <= offset);
        let start = if line_index == 0 { 0 } else { self.breaks[line_index - 1] };
        let column = text.get(start..offset).map(utf16_units).unwrap_or(0);
        (u32::try_from(line_index).unwrap_or(u32::MAX).saturating_add(1), column)
    }
}

fn line_col(text: &str, offset: usize) -> (u32, u32) {
    LineIndex::new(text).line_col(text, offset)
}

fn utf16_units(slice: &str) -> u32 {
    let mut units = 0u32;
    for ch in slice.chars() {
        units = units.saturating_add(ch.len_utf16() as u32);
    }
    units
}

fn unicode_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.chars().cmp(right.chars())
}

fn seal_entity_ids(nodes: &mut Vec<Json>, edges: &mut Vec<Json>) -> BTreeMap<String, String> {
    let mut ids = BTreeMap::new();
    for node in nodes.iter_mut() {
        let old = optional_str(node, "node_id").unwrap_or("").to_string();
        let kind = optional_str(node, "kind").unwrap_or("").to_string();
        let identity = field(node, "identity").cloned().unwrap_or(Null);
        let semantic = obj(vec![("kind", js(kind)), ("identity", identity)]);
        let new_id = format!("jag_node_{}", hex_digest(crate::evidence_bundle::canonical_json(&semantic).as_bytes()));
        if !old.is_empty() {
            ids.insert(old, new_id.clone());
        }
        if let Obj(fields) = node {
            fields.insert("node_id".into(), js(&new_id));
            if let Some(Arr(observations)) = fields.get_mut("observations") {
                for observation in observations.iter_mut() {
                    let mut semantic = observation.clone();
                    if let Obj(map) = &mut semantic {
                        map.remove("observation_id");
                        map.insert("node_id".into(), js(&new_id));
                    }
                    let observation_id = format!("jag_observation_{}", hex_digest(crate::evidence_bundle::canonical_json(&semantic).as_bytes()));
                    if let Obj(map) = observation {
                        map.insert("observation_id".into(), js(observation_id));
                    }
                }
                observations.sort_by(|left, right| unicode_cmp(optional_str(left, "observation_id").unwrap_or(""), optional_str(right, "observation_id").unwrap_or("")));
            }
        }
    }
    nodes.sort_by(|left, right| unicode_cmp(optional_str(left, "node_id").unwrap_or(""), optional_str(right, "node_id").unwrap_or("")));
    for edge in edges.iter_mut() {
        if let Obj(fields) = edge {
            for key in ["source_node_id", "target_node_id"] {
                if let Some(Str(text)) = fields.get_mut(key) {
                    if let Some(next) = ids.get(text.as_str()).cloned() {
                        *text = next;
                    }
                }
            }
        }
        let mut semantic = edge.clone();
        if let Obj(fields) = &mut semantic {
            fields.remove("edge_id");
        }
        let edge_id = format!("jag_edge_{}", hex_digest(crate::evidence_bundle::canonical_json(&semantic).as_bytes()));
        if let Obj(fields) = edge {
            fields.insert("edge_id".into(), js(edge_id));
        }
    }
    edges.sort_by(|left, right| unicode_cmp(optional_str(left, "edge_id").unwrap_or(""), optional_str(right, "edge_id").unwrap_or("")));
    ids
}

fn remap_application_ids(node: &mut Json, ids: &BTreeMap<String, String>) {
    let Obj(fields) = node else { return };
    let Some(Arr(links)) = fields.get_mut("application_node_ids") else { return };
    for link in links {
        if let Str(text) = link {
            if let Some(next) = ids.get(text.as_str()).cloned() {
                *text = next;
            }
        }
    }
}

fn node_json(id: &str, kind: &str, identity: Json, sha: &str, path: &str, operation: &str) -> Json {
    let location = if path.is_empty() {
        obj(vec![("available", jb(true)), ("value", obj(vec![("kind", js("file-offset-range")), ("start", jn(0)), ("end", jn(0))]))])
    } else {
        obj(vec![("available", jb(true)), ("value", obj(vec![("kind", js("artifact-path")), ("path", js(path))]))])
    };
    obj(vec![
        ("node_id", js(id)),
        ("kind", js(kind)),
        ("identity", identity),
        ("observations", arr(vec![obj(vec![
            ("observation_id", js(prefixed("jag_observation", format!("{id}\n{operation}").as_bytes()))),
            ("identifier_strategy", obj(vec![("strategy", js("semantic-content-sha256")), ("stability", js("observation-exact"))])),
            ("label", if path.is_empty() { Null } else { js(path) }),
            ("source_map_reference", Null),
            ("properties", obj(vec![])),
            ("evidence", evidence(sha, operation, location)),
        ])])),
    ])
}

fn edge_json(from: &str, to: &str, relation: &str, specifier: &str, sha: &str, start: usize, end: usize) -> Json {
    let evidence = evidence(sha, relation, obj(vec![
        ("available", jb(true)),
        ("value", obj(vec![("kind", js("file-offset-range")), ("start", jn(start as u64)), ("end", jn(end as u64))])),
    ]));
    let body = format!("{from}\n{to}\n{relation}\n{specifier}");
    obj(vec![
        ("edge_id", js(prefixed("jag_edge", body.as_bytes()))),
        ("identifier_strategy", obj(vec![("strategy", js("semantic-content-sha256")), ("stability", js("relationship-exact"))])),
        ("source_node_id", js(from)),
        ("target_node_id", js(to)),
        ("relation", js(relation)),
        ("properties", obj(vec![("specifier", js(specifier))])),
        ("evidence", evidence),
    ])
}

fn evidence(sha: &str, operation: &str, location: Json) -> Json {
    let inferred = matches!(operation, "imports" | "reads" | "constructs-request");
    obj(vec![
        ("authority", js(if inferred { "static-relationship-inference" } else { "artifact-bytes" })),
        ("state", js(if inferred { "inferred" } else { "observed" })),
        ("confidence", js(if inferred { "high" } else { "exact" })),
        ("artifact", obj(vec![("available", jb(true)), ("artifact_id", js(format!("art_{sha}"))), ("sha256", js(sha))])),
        ("location", location),
        ("extractor", obj(vec![("name", js("javascript-static")), ("version", js("1")), ("operation", js(operation)), ("executable_sha256", Null)])),
        ("coverage", obj(vec![("status", js("complete")), ("truncated", jb(false)), ("omitted_count", jn(0)), ("limits", arr(vec![]))])),
        ("limitations", if inferred { arr(vec![js("the relation was read from literal syntax and was not executed")]) } else { arr(vec![]) }),
        ("evidence_ids", arr(vec![])),
    ])
}

fn contradiction(root_sha: &str, path: &str, declared: &str, observed: &str) -> Json {
    obj(vec![
        ("contradiction_id", js(prefixed("ic", format!("{path}\n{declared}\n{observed}").as_bytes()))),
        ("occurrence_id", js(prefixed("occ", path.as_bytes()))),
        ("parent_artifact_id", js(format!("art_{root_sha}"))),
        ("logical_path", js(path)),
        ("entry_kind", js("file")),
        ("unpacked", jb(true)),
        ("trust", js("observed-untrusted")),
        ("provenance", js("container-integrity-metadata-versus-observed-bytes")),
        ("limitations", arr(vec![js("embedded source text does not match the file bytes at the same relative path")])),
        ("declared_sha256", js(declared)),
        ("observed_sha256", js(observed)),
    ])
}

fn semantic_node(kind: &str, sha: &str, module_path: &str, role: &str, app_id: &str) -> Json {
    let path = if module_path.is_empty() { "application".to_string() } else { module_path.to_string() };
    let id = prefixed("jsrg_node", format!("{kind}\n{sha}\n{path}\n{role}").as_bytes());
    obj(vec![
        ("node_id", js(&id)),
        ("kind", js(kind)),
        ("identity", obj(vec![("artifact_sha256", js(sha)), ("module_path", js(&path)), ("source_range", Null), ("role_key", js(role))])),
        ("function_node_id", Null),
        ("application_node_ids", arr(vec![js(app_id)])),
        ("label", js(role)),
        ("properties", obj(vec![])),
        ("evidence", obj(vec![
            ("context_id", js(prefixed("jsrg_evidence", sha.as_bytes()))),
            ("location", obj(vec![("available", jb(true)), ("value", obj(vec![("kind", js("artifact-path")), ("path", js(&path))]))])),
        ])),
    ])
}

fn id_of(node: &Json) -> String {
    field(node, "node_id").and_then(|v| match v { Str(s) => Some(s.clone()), _ => None }).unwrap_or_default()
}

fn semantic_relation(from: &str, to: &str, relation: &str, sha: &str, path: &str, resolution: &str) -> Json {
    let id = prefixed("jsrg_relation", format!("{from}\n{to}\n{relation}").as_bytes());
    obj(vec![
        ("relation_id", js(&id)),
        ("source_node_id", js(from)),
        ("target_node_id", js(to)),
        ("relation", js(relation)),
        ("resolution", js(resolution)),
        ("properties", obj(vec![])),
        ("evidence", obj(vec![
            ("context_id", js(prefixed("jsrg_evidence", sha.as_bytes()))),
            ("location", obj(vec![("available", jb(true)), ("value", obj(vec![("kind", js("artifact-path")), ("path", js(if path.is_empty() { "application" } else { path }))]))])),
        ])),
    ])
}

fn semantic_graph(root_sha: &str, graph_id: &str, nodes: &[Json], relations: &[Json], limitations: &[String], truncated: bool, walk_complete: bool, capped_families: &BTreeSet<&'static str>) -> Json {
    let families = ["boundary", "call-flow", "child-process", "closure", "configuration", "data-flow", "event", "object-flow", "promise-ownership", "request", "resource-lifecycle", "timer"];
    let count_of = |name: &str| relations.iter().filter(|rel| field(rel, "relation").and_then(|v| match v { Str(s) => Some(s.as_str()), _ => None }) == Some(name)).count() as u64;
    let evaluated = ["boundary", "call-flow", "child-process", "data-flow", "event", "request", "timer"];
    let unknown_specs = [
        ("closure", "closure capture and escape were not evaluated"),
        ("configuration", "configuration values were not evaluated"),
        ("object-flow", "object field flow was not evaluated"),
        ("promise-ownership", "promise ownership was not evaluated"),
        ("resource-lifecycle", "resource acquisition and release were not evaluated"),
    ];
    let mut unknown_rows = Vec::new();
    let mut unknown_ids: BTreeMap<&str, Vec<Json>> = BTreeMap::new();
    for (family, reason) in unknown_specs {
        let id = prefixed("jsrg_unknown", format!("{family}\n{reason}\n{root_sha}").as_bytes());
        unknown_rows.push(obj(vec![("unknown_id", js(&id)), ("family", js(family)), ("reason", js(reason))]));
        unknown_ids.entry(family).or_default().push(js(id));
    }
    let family_rows = families.iter().map(|family| {
        let retained = match *family {
            "boundary" => count_of("imports"),
            "call-flow" => count_of("calls"),
            "child-process" => count_of("forks"),
            "data-flow" => count_of("reads"),
            "event" => count_of("handles-event"),
            "request" => count_of("constructs-request"),
            "timer" => count_of("schedules"),
            _ => 0,
        };
        let status = if !evaluated.contains(family) {
            "unknown"
        } else if truncated || !walk_complete || capped_families.contains(*family) {
            "partial"
        } else {
            "complete"
        };
        obj(vec![
            ("family", js(*family)),
            ("status", js(status)),
            ("retained_relations", jn(retained)),
            ("omitted_relations", if status == "complete" { jn(0) } else { Null }),
            ("unknown_ids", arr(unknown_ids.get(family).cloned().unwrap_or_default())),
        ])
    }).collect();
    let aggregate = if truncated || !walk_complete || !unknown_rows.is_empty() { "partial" } else { "complete" };
    let mut notes = limitations.to_vec();
    let family_note = "closure, configuration, object-flow, promise-ownership, and resource-lifecycle were not evaluated";
    if !notes.iter().any(|item| item == family_note) { notes.push(family_note.into()); }
    let root = id_of(&nodes[0]);
    let body = obj(vec![
        ("schema", js("JavaScriptSemanticRelationGraph")),
        ("root_artifact_sha256", js(root_sha)),
        ("application_graph_id", js(graph_id)),
        ("root_node_ids", arr(vec![js(&root)])),
        ("evidence_contexts", arr(vec![obj(vec![
            ("context_id", js(prefixed("jsrg_evidence", root_sha.as_bytes()))),
            ("authority", js("artifact-bytes")),
            ("state", js("observed")),
            ("confidence", js("exact")),
            ("artifact", obj(vec![("available", jb(true)), ("artifact_id", js(format!("art_{root_sha}"))), ("sha256", js(root_sha))])),
            ("extractor", obj(vec![("name", js("javascript-static")), ("version", js("1")), ("operation", js("semantic-graph")), ("executable_sha256", Null)])),
            ("coverage", obj(vec![("status", js(aggregate)), ("truncated", jb(truncated || aggregate != "complete")), ("omitted_count", if aggregate == "complete" { jn(0) } else { Null }), ("limits", arr(vec![]))])),
            ("limitations", arr(notes.iter().cloned().map(js).collect())),
            ("evidence_ids", arr(vec![])),
        ])])),
        ("nodes", arr(nodes.to_vec())),
        ("relations", arr(relations.to_vec())),
        ("fingerprints", arr(vec![])),
        ("unknowns", arr(unknown_rows)),
        ("coverage", obj(vec![
            ("status", js(aggregate)),
            ("truncated", jb(truncated || aggregate != "complete")),
            ("omitted_nodes", if aggregate == "complete" { jn(0) } else { Null }),
            ("omitted_relations", if aggregate == "complete" { jn(0) } else { Null }),
            ("limits", arr(vec![])),
            ("families", arr(family_rows)),
        ])),
        ("limitations", arr(notes.into_iter().map(js).collect())),
    ]);
    let id = prefixed("jsrg", body.string().as_bytes());
    if let Obj(mut map) = body { map.insert("graph_id".into(), js(&id)); Obj(map) } else { body }
}

fn decode_data_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    if meta_has_base64(meta) { decode_base64(data).ok() } else { Some(percent_decode(data)) }
}

fn meta_has_base64(meta: &str) -> bool {
    let bytes = meta.as_bytes();
    let marker = b";base64";
    bytes.windows(marker.len()).any(|window| window.eq_ignore_ascii_case(marker))
}

fn decode_base64(text: &str) -> Result<String, String> {
    fn val(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'), b'a'..=b'z' => Ok(c - b'a' + 26), b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62), b'/' => Ok(63), _ => Err("source map data is not base64".into()),
        }
    }
    let mut bytes = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect::<Vec<_>>();
    if bytes.len() % 4 == 0 {
        let mut dropped = 0;
        while dropped < 2 && bytes.last() == Some(&b'=') {
            bytes.pop();
            dropped += 1;
        }
    }
    if bytes.len() % 4 == 1 {
        return Err("source map data is not base64".into());
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index + 4 <= bytes.len() {
        let a = val(bytes[index])?;
        let b = val(bytes[index + 1])?;
        let c = val(bytes[index + 2])?;
        let d = val(bytes[index + 3])?;
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        index += 4;
    }
    let rest = bytes.len() - index;
    if rest == 2 {
        let a = val(bytes[index])?;
        let b = val(bytes[index + 1])?;
        let n = ((a as u32) << 18) | ((b as u32) << 12);
        out.push((n >> 16) as u8);
    } else if rest == 3 {
        let a = val(bytes[index])?;
        let b = val(bytes[index + 1])?;
        let c = val(bytes[index + 2])?;
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
    }
    String::from_utf8(out).map_err(|_| "source map data is not UTF-8".into())
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(v); i += 3; continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn check_timeouts(args: &Json) -> Result<(), String> {
    let per = optional_i64(args, "analysis_timeout_ms")?;
    let total = optional_i64(args, "total_analysis_timeout_ms")?;
    if let Some(value) = per { if value < 1 { return Err("analysis_timeout_ms must be at least 1".into()); } }
    if let Some(value) = total { if value < 1 { return Err("total_analysis_timeout_ms must be at least 1".into()); } }
    if let (Some(per), Some(total)) = (per, total) {
        if per > total { return Err(format!("analysis_timeout_ms {per} ms must be less than or equal to total_analysis_timeout_ms {total} ms")); }
    }
    if let Some(heap) = optional_i64(args, "max_heap_mb")? {
        if !(128..=16_384).contains(&heap) { return Err("max_heap_mb must be an integer from 128 to 16384".into()); }
    }
    Ok(())
}

struct ScriptIn {
    key: String,
    url: String,
    text: String,
    sha: String,
    cdp_hash: Option<String>,
    cdp_length: Option<i64>,
    is_module: Option<bool>,
    language: Option<String>,
    source_map: Option<String>,
}

fn analyze_web_bundle(args: &Json) -> Result<Json, String> {
    let job = job_from(args, 30_000, 300_000)?;
    let sem = sem_limits(args)?;
    let fetch_maps = optional_bool(args, "fetch_source_maps", false)?;
    if field(args, "source_map_limits").is_some() && !fetch_maps {
        return Err("source_map_limits requires fetch_source_maps: true".into());
    }
    let map_limits = map_limits_from(args)?;
    let allowed = allowed_origins(args)?;
    let _ = optional_bool(args, "include_script_sources", false)?;
    let mut unavailable = Vec::new();
    for key in ["include_accessibility_text", "include_console_text", "include_json_body_shapes", "include_websocket_shapes", "include_storage_keys", "include_storage_fingerprints"] {
        if optional_bool(args, key, false)? {
            unavailable.push(obj(vec![
                ("option", js(key)),
                ("status", js("not_observed")),
                ("reason", js("static script analysis has no runtime capture for this option")),
            ]));
        }
    }
    let detail = optional_str(args, "detail").unwrap_or("complete");
    if detail == "summary" && field(args, "view").is_none() {
        return Err("detail summary requires view".into());
    }
    if !matches!(detail, "complete" | "summary") { return Err("detail must be complete or summary".into()); }
    let loaded = load_web_scripts(args, &job)?;
    let scripts = loaded.scripts;
    let load_notes = loaded.notes;
    let map_root = optional_str(args, "input_path").map(|path| {
        let root = PathBuf::from(path);
        if root.is_dir() { root } else { root.parent().unwrap_or(Path::new("")).to_path_buf() }
    });
    let mut limitations = load_notes;
    if optional_str(args, "cdp_endpoint").is_some() && (field(args, "input_path").is_some() || field(args, "scripts").is_some()) {
        limitations.push("retained local scripts were analyzed; the endpoint was not the byte source".into());
    }
    let mut chunk_nodes = Vec::new();
    let mut chunk_edges = Vec::new();
    let mut routes = Vec::new();
    let mut endpoints = Vec::new();
    let mut webmcp = Vec::new();
    let mut map_items = Vec::new();
    let mut map_budget = map_limits.output_bytes.min(job.heap_limit);
    let mut inferences = Vec::new();
    let mut unknowns = Vec::new();
    let mut parsed = 0u64;
    let mut failures = 0u64;
    let mut visited = 0u64;
    let mut artifacts = Vec::new();
    let mut requested_maps = 0u64;
    let mut module_rows = Vec::new();
    let mut walk_stopped = false;
    for script in &scripts {
        let until = Instant::now().checked_add(job.per).unwrap_or(job.deadline);
        let script_deadline = if until < job.deadline { until } else { job.deadline };
        if Instant::now() >= script_deadline {
            limitations.push(format!("{} stopped at the analysis deadline", script.key));
            failures += 1;
            continue;
        }
        artifacts.push(obj(vec![
            ("sha256", js(&script.sha)),
            ("bytes", jn(script.text.len() as u64)),
            ("media_type", js("text/javascript")),
            ("charset", js("utf-8")),
            ("text_available", jb(true)),
        ]));
        chunk_nodes.push(obj(vec![
            ("script_key", js(&script.key)),
            ("url", js(&script.url)),
            ("artifact_sha256", js(&script.sha)),
            ("bytes", jn(script.text.len() as u64)),
        ]));
        let tokens = match tokenize_until(&script.text, Some(script_deadline)) {
            Ok(tokens) => tokens,
            Err(err) => {
                failures += 1;
                unknowns.push(obj(vec![
                    ("dimension", js("parse")),
                    ("reason", js(err)),
                    ("affected_script_keys", arr(vec![js(&script.key)])),
                ]));
                continue;
            }
        };
        parsed += 1;
        let walk = walk_syntax(&script.text, &tokens, &sem, script_deadline);
        visited += walk.nodes;
        if !walk.complete {
            limitations.push(format!("{} syntax walk stopped at its budget", script.key));
            walk_stopped = true;
        }
        let split = split_modules(&script.text);
        note_module_caps(&mut limitations, &script.key, &split);
        let modules = split.modules;
        if let Some(first) = modules.first() {
            inferences.push(inference("bundle_runtime", first.runtime, "high", &script.key, &script.sha, "module-boundary"));
        }
        for module in &modules {
            module_rows.push(obj(vec![
                ("script_key", js(&script.key)),
                ("runtime", js(module.runtime)),
                ("module_id", js(&module.module_id)),
                ("body", js(&module.body)),
            ]));
            if packaged_module(&module.module_id) {
                inferences.push(inference("vendor_fingerprint", &module.module_id, "medium", &script.key, &script.sha, "module-id"));
            }
        }
        let lines = LineIndex::new(&script.text);
        let held = tokens.clone();
        let tokens = match analysis_tokens(&script.text, &held, Some(script_deadline)) {
            Ok(expanded) => expanded,
            Err(err) => {
                limitations.push(format!("{} template substitutions were not fully scanned: {err}", script.key));
                walk_stopped = true;
                held
            }
        };
        let mut index = 0;
        while index < tokens.len() {
            if index & 127 == 0 && Instant::now() >= script_deadline {
                limitations.push(format!("{} stopped at the analysis deadline", script.key));
                walk_stopped = true;
                break;
            }
            if tokens[index].kind == Tk::Ident {
                let name = tokens[index].text(&script.text);
                let (line, column) = lines.line_col(&script.text, tokens[index].a);
                if name == "import" || name == "require" {
                    if let Some(spec) = if name == "require" { call_string(&script.text, &tokens, index) } else { following_string(&script.text, &tokens, index) } {
                        let kind = if name == "require" { "require" } else if tokens.get(index + 1).map(|t| t.text(&script.text) == "(").unwrap_or(false) { "dynamic_import" } else { "static_import" };
                        chunk_edges.push(obj(vec![
                            ("from_script_key", js(&script.key)),
                            ("kind", js(kind)),
                            ("specifier", js(&spec)),
                            ("resolved_url", Null),
                            ("location", location_json(&script.key, line, column)),
                        ]));
                    }
                }
                if matches!(name, "get" | "post" | "put" | "patch" | "delete") {
                    if let Some(spec) = call_string(&script.text, &tokens, index) {
                        if spec.starts_with('/') {
                            routes.push(obj(vec![("value", js(&spec)), ("mechanism", js(name)), ("location", location_json(&script.key, line, column))]));
                            inferences.push(inference("route_framework", name, "medium", &script.key, &script.sha, "call-name"));
                        }
                    }
                }
                if name == "fetch" || name == "Request" {
                    if let Some(spec) = call_string(&script.text, &tokens, index) {
                        endpoints.push(obj(vec![("value", js(&spec)), ("mechanism", js(name)), ("location", location_json(&script.key, line, column))]));
                        inferences.push(inference("endpoint_candidate", &spec, "medium", &script.key, &script.sha, "call-argument"));
                    }
                }
                if name == "registerTool" {
                    let tool_name = call_string(&script.text, &tokens, index);
                    webmcp.push(obj(vec![
                        ("name", tool_name.map(js).unwrap_or(Null)),
                        ("description", Null),
                        ("schema_property_names", arr(vec![])),
                        ("schema_property_names_coverage", js("not_present")),
                        ("trust", js("page-declared-untrusted")),
                        ("location", location_json(&script.key, line, column)),
                    ]));
                }
            }
            index += 1;
        }
        if fetch_maps {
            if let Some(target) = source_mapping_target(&script.text) {
                requested_maps += 1;
                if let Some(rest) = target.strip_prefix("https://") {
                    let _ = rest;
                    limitations.push(format!("{} names a tls source map that was not retrieved", script.url));
                    map_items.push(map_failure(&script.key, &target, "fetch_failed", "tls source map was not retrieved"));
                } else if target.starts_with("http://") {
                    if !origin_allowed(&target, &allowed) {
                        map_items.push(map_failure(&script.key, &target, "fetch_failed", "source map origin is not an allowed origin"));
                    } else {
                        let timeout = bounded_millis(args, "source_map_fetch_timeout_ms", 30_000, MAX_FETCH_TIMEOUT_MS)?;
                        match fetch_http_text(&target, timeout, script_deadline) {
                            Ok(json) => map_items.push(adopt_map(&script.key, &target, &json, &map_limits, &mut map_budget, script_deadline)),
                            Err(err) => map_items.push(map_failure(&script.key, &target, "fetch_failed", &err)),
                        }
                    }
                } else if target.starts_with("data:") {
                    match decode_data_url(&target) {
                        Some(json) => map_items.push(adopt_map(&script.key, &target, &json, &map_limits, &mut map_budget, script_deadline)),
                        None => {
                            limitations.push(format!("{} source map data was rejected", script.key));
                            map_items.push(map_failure(&script.key, &target, "invalid", "source map data is not valid"));
                        }
                    }
                } else if let Some(root) = &map_root {
                    let located = match script_map_path(&script.url, &target) {
                        Some(path) => Ok(path),
                        None => contained_map(root, &script.url, &target),
                    };
                    match located {
                        Ok(path) => match read_contained(root, &path, map_limits.map_bytes.min(MAX_JSON)) {
                            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                                Ok(json) => map_items.push(adopt_map(&script.key, &target, &json, &map_limits, &mut map_budget, script_deadline)),
                                Err(_) => map_items.push(map_failure(&script.key, &target, "invalid", "source map is not UTF-8")),
                            },
                            Ok(None) => map_items.push(map_failure(&script.key, &target, "fetch_failed", "source map exceeds the retained byte cap")),
                            Err(err) => map_items.push(map_failure(&script.key, &target, "fetch_failed", &err)),
                        },
                        Err(err) => map_items.push(map_failure(&script.key, &target, "fetch_failed", &err)),
                    }
                } else {
                    map_items.push(map_failure(&script.key, &target, "fetch_failed", "source map path could not be resolved from the script url"));
                }
            }
        }
    }
    let source_maps = if !fetch_maps {
        obj(vec![("status", js("not_requested")), ("requested", jn(0)), ("processed", jn(0)), ("items", arr(vec![]))])
    } else if map_items.is_empty() {
        obj(vec![("status", js("unavailable")), ("requested", jn(requested_maps)), ("processed", jn(0)), ("items", arr(vec![])), ("limitation", js("no source map directive was found in the retained scripts"))])
    } else {
        let status_eq = |item: &Json, want: &str| matches!(field(item, "status"), Some(Str(s)) if s == want);
        let included = map_items.iter().filter(|item| status_eq(item, "included")).count();
        let invalid = map_items.iter().filter(|item| status_eq(item, "invalid")).count();
        let partial_items = map_items.iter().filter(|item| status_eq(item, "partial")).count();
        let status = if included == map_items.len() {
            "included"
        } else if included > 0 || partial_items > 0 {
            "partial"
        } else if invalid == map_items.len() {
            "invalid"
        } else {
            "unavailable"
        };
        let mut fields = vec![
            ("status", js(status)),
            ("requested", jn(requested_maps)),
            ("processed", jn(map_items.len() as u64)),
            ("items", arr(map_items)),
        ];
        if status != "included" { fields.push(("limitation", js("one or more source maps were missing, remote, invalid, or past the aggregate byte budget"))); }
        obj(fields)
    };
    let _ = (module_rows, unavailable, visited);
    let partial = failures > 0 || walk_stopped || !limitations.is_empty() || Instant::now() >= job.deadline;
    for note in &limitations {
        unknowns.push(obj(vec![
            ("dimension", js("capture")),
            ("reason", js(note.clone())),
            ("affected_script_keys", arr(vec![])),
        ]));
    }
    let bundle_limits = bundle_limitation_sentences();
    let visited_nodes = scripts.iter().map(|script| babel_enter_count(&script.text)).sum::<u64>();
    let target_url = if loaded.page_url.is_empty() { input_label(args).to_string() } else { loaded.page_url.clone() };
    let target_origin = if target_url.starts_with("http://") || target_url.starts_with("https://") {
        js(normalize_origin(&target_url))
    } else {
        Null
    };
    let inventory = route_inventory(&scripts, failures > 0 || walk_stopped);
    let mut result = obj(vec![
        ("route_inventory", inventory),
        ("capture", obj(vec![
            ("target_url", js(&target_url)),
            ("target_origin", target_origin),
            ("scripts_observed", jn(loaded.observed.max(scripts.len() as u64))),
            ("scripts_analyzed", jn(parsed)),
            ("source_artifacts", arr(artifacts)),
        ])),
        ("observations", obj(vec![
            ("chunks", obj(vec![("nodes", arr(chunk_nodes)), ("edges", arr(chunk_edges.clone()))])),
            ("routes", arr(routes.clone())),
            ("endpoints", arr(endpoints.clone())),
            ("webmcp_declarations", arr(webmcp)),
            ("source_maps", source_maps),
        ])),
        ("inferences", arr(inferences.clone())),
        ("unknowns", arr(unknowns.clone())),
        ("completeness", obj(vec![
            ("status", js(if partial { "partial" } else { "complete" })),
            ("parsed_scripts", jn(parsed)),
            ("parse_failures", jn(failures)),
            ("visited_ast_nodes", jn(visited_nodes)),
        ])),
        ("limitations", arr(bundle_limits.iter().map(|item| js(*item)).collect())),
    ]);
    if detail == "summary" {
        if let Some(view) = field(args, "view") {
            let page = project_view(view, &routes, &endpoints, &inferences, &chunk_edges, &unknowns)?;
            if let Obj(map) = &mut result { map.insert("view".into(), page); }
        }
    }
    Ok(web_bundle_evidence(args, &result, &bundle_limits, &target_url))
}

fn bundle_limitation_sentences() -> Vec<&'static str> {
    vec![
        "Static bundle findings are observations or bounded inferences; REA does not execute captured JavaScript.",
        "Bare string arguments of unbound HTTP-method-named calls are low-confidence endpoint candidates; form, translation, storage and other APIs can use the same syntax. URL-shaped findings still do not prove network execution.",
        "Endpoint candidates are deduplicated by script, value and detector; basis retains only the first matching source coordinate. They are not a complete call-site inventory or a runtime occurrence count. completeness.status=\"complete\" describes examination of captured source, not a call-site census.",
        "String-built routes and endpoints, encrypted configuration, and server-side behavior may remain unknown.",
        "Page-declared WebMCP metadata is untrusted and is never registered or invoked as an REA tool.",
    ]
}

fn route_inventory(scripts: &[ScriptIn], partial_parse: bool) -> Json {
    let limits = [
        "Routes are static candidates from the provided code sources. Reachability, permissions, server-only routes and the complete application route set are unverified.",
        "Pattern IDs are exact path identities within this inventory. Occurrence and source IDs retain source/content identity and precise syntax ranges; metadata-only discoveries have no AST range.",
        "System classification is a path-name heuristic. Asset URL prefixes can differ from routing bases; inferred prefixes retain the original unprefixed path.",
        "Unbound path strings require a top-level segment supported by structural routes or navigation candidates. Unknown or missing source facts do not establish route absence.",
    ];
    let mut sources = Vec::new();
    let mut ids = Vec::new();
    for script in scripts {
        let url = if script.url.starts_with("http://") || script.url.starts_with("https://") { Some(js(&script.url)) } else { None };
        let identity = arr(vec![js(&script.key), Null, url.clone().unwrap_or(Null), js(&script.sha), Null]);
        let id = format!("jss:{}", &hex_digest(crate::evidence_bundle::canonical_json(&identity).as_bytes())[..32]);
        ids.push(js(id.clone()));
        sources.push(obj(vec![
            ("id", js(id)),
            ("key", js(&script.key)),
            ("path", Null),
            ("url", url.unwrap_or(Null)),
            ("sha256", js(&script.sha)),
            ("container_sha256", Null),
            ("status", js(if partial_parse { "partial" } else { "complete" })),
            ("reported_route_capacity", Null),
            ("reason", Null),
            ("base_path", Null),
        ]));
    }
    let manifest = hex_digest(arr(ids).string().as_bytes());
    let parsing = if scripts.is_empty() { "unknown" } else if partial_parse { "partial" } else { "complete" };
    let body = obj(vec![
        ("source_manifest_sha256", js(&manifest)),
        ("sources", arr(sources)),
        ("routes", arr(vec![])),
        ("occurrences", arr(vec![])),
        ("unknowns", arr(vec![])),
        ("capacity", Null),
        ("coverage", obj(vec![
            ("scope", js("provided-code-sources")),
            ("source_parsing", js(parsing)),
            ("candidate_enumeration", js(if partial_parse { "partial" } else { "complete" })),
            ("application_routes", js("unknown")),
        ])),
        ("statistics", obj(vec![
            ("sources_seen", jn(scripts.len() as u64)),
            ("sources_retained", jn(scripts.len() as u64)),
            ("route_patterns", jn(0)),
            ("occurrences", jn(0)),
            ("unanchored_literals_excluded", jn(0)),
        ])),
        ("limitations", arr(limits.iter().map(|item| js(*item)).collect())),
    ]);
    let inventory_id = format!("jsri:{}", hex_digest(arr(vec![js("javascript-routes-v1"), body.clone()]).string().as_bytes()));
    if let Obj(map) = &body {
        let mut fields = map.clone();
        fields.insert("inventory_id".into(), js(inventory_id));
        return Obj(fields);
    }
    body
}

fn web_bundle_evidence(args: &Json, result: &Json, limitations: &[&str], target_url: &str) -> Json {
    let provider = obj(vec![
        ("id", js("rea-cdp-browser")),
        ("name", js("REA Chrome DevTools Protocol observation provider")),
        ("version", js("2")),
    ]);
    let subject_identity = if target_url.starts_with("http://") || target_url.starts_with("https://") {
        obj(vec![("kind", js("url")), ("url", js(target_url)), ("origin", js(normalize_origin(target_url)))])
    } else {
        obj(vec![("kind", js("unknown")), ("reason", js("not-observed"))])
    };
    let subject = obj(vec![("identity", subject_identity.clone()), ("name", Null), ("local_path", Null)]);
    let parameters = bundle_parameters(args);
    let limits = arr(limitations.iter().map(|item| js(*item)).collect());
    let semantic = obj(vec![
        ("subject", subject_identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", js("rea.web-bundle-analysis")),
        ("operation", js("analyze_web_bundle")),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js("observed")),
        ("authority", js("external-service")),
        ("environment", Null),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", arr(vec![])),
        ("evidence_links", arr(vec![])),
    ]);
    obj(vec![
        ("evidence_id", js(format!("ev_{}", hex_digest(crate::evidence_bundle::canonical_json(&semantic).as_bytes())))),
        ("evidence_format", jn(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", js("rea.web-bundle-analysis")),
        ("operation", js("analyze_web_bundle")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js("observed")),
        ("authority", js("external-service")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", arr(vec![])),
        ("evidence_links", arr(vec![])),
    ])
}

fn bundle_parameters(args: &Json) -> Json {
    let endpoint = optional_str(args, "cdp_endpoint").unwrap_or("");
    let origins = match field(args, "allowed_origins") {
        Some(Arr(items)) => arr(items.clone()),
        _ => arr(vec![]),
    };
    let flag = |key: &str| jb(optional_bool(args, key, false).unwrap_or(false));
    let mut fields = vec![
        ("cdp_endpoint", js(endpoint)),
        ("allowed_origins", origins),
        ("target_id", js(optional_str(args, "target_id").unwrap_or(""))),
        ("observation_ms", jni(optional_i64(args, "observation_ms").ok().flatten().unwrap_or(0))),
        ("include_accessibility_text", flag("include_accessibility_text")),
        ("include_console_text", flag("include_console_text")),
        ("include_json_body_shapes", flag("include_json_body_shapes")),
        ("include_websocket_shapes", flag("include_websocket_shapes")),
        ("include_storage_keys", flag("include_storage_keys")),
        ("include_storage_fingerprints", flag("include_storage_fingerprints")),
        ("include_script_sources", flag("include_script_sources")),
        ("fetch_source_maps", flag("fetch_source_maps")),
    ];
    if optional_str(args, "cdp_endpoint").is_none() {
        fields.retain(|(key, _)| !matches!(*key, "cdp_endpoint" | "target_id" | "observation_ms" | "allowed_origins"));
        if let Some(path) = optional_str(args, "input_path") {
            fields.insert(0, ("input_path", js(path)));
        }
    }
    obj(fields)
}

fn babel_enter_count(text: &str) -> u64 {
    let tokens = tokenize_until(text, None).unwrap_or_default();
    let mut cursor = BabelCount { text, tokens: &tokens, index: 0, nodes: 2 };
    cursor.skip();
    while !cursor.eof() {
        cursor.statement();
    }
    cursor.nodes
}

struct BabelCount<'a> {
    text: &'a str,
    tokens: &'a [Tok],
    index: usize,
    nodes: u64,
}

impl<'a> BabelCount<'a> {
    fn eof(&self) -> bool { self.index >= self.tokens.len() }
    fn skip(&mut self) {
        while self.tokens.get(self.index).is_some_and(|token| token.kind == Tk::Comment) { self.index += 1; }
    }
    fn peek(&self) -> &str { self.tokens.get(self.index).map(|token| token.text(self.text)).unwrap_or("") }
    fn word(&self) -> &str {
        self.tokens.get(self.index).filter(|token| token.kind == Tk::Ident).map(|token| token.text(self.text)).unwrap_or("")
    }
    fn bump(&mut self) { if self.index < self.tokens.len() { self.index += 1; } self.skip(); }
    fn node(&mut self) { self.nodes += 1; }
    fn statement(&mut self) {
        self.skip();
        if self.eof() { return; }
        if matches!(self.peek(), ")" | "]" | "}" | "," | ";") { self.bump(); return; }
        if self.word() == "function" {
            self.function_node(true);
            return;
        }
        self.node();
        if self.peek() == "{" { self.block(); return; }
        self.expression();
        if self.peek() == ";" { self.bump(); }
    }
    fn block(&mut self) {
        self.node();
        if self.peek() == "{" { self.bump(); }
        while !self.eof() && self.peek() != "}" { self.statement(); }
        if self.peek() == "}" { self.bump(); }
    }
    fn function_node(&mut self, declaration: bool) {
        self.node();
        self.bump();
        if self.word() != "" { self.node(); self.bump(); }
        if self.peek() == "(" { self.bump(); while !self.eof() && self.peek() != ")" { self.bump(); } if self.peek() == ")" { self.bump(); } }
        if self.peek() == "{" { self.block(); }
        let _ = declaration;
    }
    fn expression(&mut self) {
        self.skip();
        if self.eof() { return; }
        if self.word() == "function" { self.function_node(false); return; }
        if matches!(self.word(), "return" | "throw" | "typeof" | "void" | "delete" | "new" | "case" | "await" | "yield" | "var" | "let" | "const" | "if" | "else" | "while" | "for" | "switch" | "break" | "continue" | "debugger") {
            self.bump();
            if self.eof() || matches!(self.peek(), ";" | ")" | "]" | "}" | ",") { return; }
        }
        if self.tokens.get(self.index).is_some_and(|token| token.kind == Tk::Ident) {
            self.node();
            self.bump();
        } else if self.tokens.get(self.index).is_some_and(|token| matches!(token.kind, Tk::Str | Tk::Num)) {
            self.node();
            self.bump();
        } else if self.peek() == "(" {
            self.bump();
            self.expression();
            if self.peek() == ")" { self.bump(); }
        } else {
            self.bump();
            return;
        }
        loop {
            if self.peek() == "." {
                self.node();
                self.bump();
                if self.word() != "" { self.node(); self.bump(); } else { self.bump(); }
            } else if self.peek() == "(" {
                self.node();
                self.bump();
                if self.peek() != ")" { self.arguments(); }
                if self.peek() == ")" { self.bump(); }
            } else {
                break;
            }
        }
    }
    fn arguments(&mut self) {
        loop {
            self.skip();
            if self.eof() || self.peek() == ")" { break; }
            self.expression();
            if self.peek() == "," { self.bump(); } else { break; }
        }
    }
}

fn input_label(args: &Json) -> &str { optional_str(args, "input_path").unwrap_or("retained-scripts") }

fn location_json(script_key: &str, line: u32, column: u32) -> Json {
    obj(vec![("script_key", js(script_key)), ("line", jn(line as u64)), ("column", jn(column as u64))])
}

fn inference(kind: &str, value: &str, confidence: &str, script_key: &str, sha: &str, detector: &str) -> Json {
    obj(vec![
        ("kind", js(kind)),
        ("value", js(value)),
        ("confidence", js(confidence)),
        ("basis", arr(vec![obj(vec![
            ("script_key", js(script_key)),
            ("artifact_sha256", js(sha)),
            ("line", Null),
            ("column", Null),
            ("detector", js(detector)),
        ])])),
    ])
}

fn take_budget(budget: &mut usize, bytes: usize) -> bool {
    if bytes > *budget { false } else { *budget -= bytes; true }
}

fn display_map_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("data:") {
        let head = rest.split(',').next().unwrap_or("");
        format!("data:{head},")
    } else {
        url.to_string()
    }
}

fn adopt_map(script_key: &str, url: &str, json: &str, limits: &MapLimits, budget: &mut usize, deadline: Instant) -> Json {
    if Instant::now() >= deadline {
        return map_failure(script_key, url, "partial", "analysis deadline stopped source map decoding");
    }
    match materialize_map_limited(json, limits, Some(deadline)) {
        Ok(decoded) => map_success(script_key, url, json, &decoded, budget, deadline),
        Err(err) if err.contains("timeout") || err.contains("deadline") || err.contains("codec heap") => map_failure(script_key, url, "partial", &err),
        Err(err) => map_failure(script_key, url, "invalid", &err),
    }
}

fn map_failure(script_key: &str, url: &str, status: &str, limitation: &str) -> Json {
    obj(vec![
        ("script_key", js(script_key)),
        ("declared_url", js(&display_map_url(url))),
        ("effective_url", Null),
        ("status", js(status)),
        ("artifact", Null),
        ("original_sources", arr(vec![])),
        ("original_module_edges", arr(vec![])),
        ("mappings", arr(vec![])),
        ("limitation", js(limitation)),
    ])
}

fn map_success(script_key: &str, url: &str, json: &str, decoded: &DecodedMap, budget: &mut usize, deadline: Instant) -> Json {
    let sha = hex_digest(json.as_bytes());
    let shown_url = display_map_url(url);
    let mut partial = decoded.mappings_truncated || decoded.sources.iter().any(|source| source.text.is_none());
    let mut note = if partial { "mappings or embedded sources were incomplete".to_string() } else { String::new() };
    let keep_body = take_budget(budget, json.len());
    if !keep_body {
        partial = true;
        note = "aggregate source-map byte budget exhausted".into();
    }
    let mut sources = Vec::new();
    let mut edges = Vec::new();
    let mut mappings = Vec::new();
    if keep_body {
        for source in &decoded.sources {
            if Instant::now() >= deadline {
                partial = true;
                note = "analysis deadline stopped source map retention".into();
                break;
            }
            let kept = source.text.as_ref().filter(|text| take_budget(budget, text.len()));
            if source.text.is_some() && kept.is_none() {
                partial = true;
                note = "aggregate source-map byte budget exhausted".into();
            }
            let keep_text = kept.is_some();
            let artifact = kept.map(|text| obj(vec![
                ("sha256", js(hex_digest(text.as_bytes()))),
                ("bytes", jn(text.len() as u64)),
                ("media_type", js("text/plain")),
                ("charset", js("utf-8")),
                ("text", js(text.as_str())),
            ]));
            sources.push(obj(vec![
                ("source_index", jn(source.source_index as u64)),
                ("declaration_index", jn(source.declaration_index as u64)),
                ("source", if source.entry_null { Null } else { js(&source.declared) }),
                ("artifact", artifact.unwrap_or(Null)),
            ]));
            if let Some(text) = source.text.as_deref().filter(|_| keep_text) {
                match tokenize_until(text, Some(deadline)) {
                    Ok(tokens) => {
                        let held = tokens.clone();
                        let tokens = match analysis_tokens(text, &held, Some(deadline)) {
                            Ok(expanded) => expanded,
                            Err(err) => {
                                partial = true;
                                note = format!("template substitutions were not fully scanned: {err}");
                                held
                            }
                        };
                        let mut index = 0;
                        while index < tokens.len() {
                            if index & 127 == 0 && Instant::now() >= deadline {
                                partial = true;
                                note = "analysis deadline stopped source map retention".into();
                                break;
                            }
                            if tokens[index].kind == Tk::Ident && matches!(tokens[index].text(text), "import" | "require") {
                                let spec = if tokens[index].text(text) == "require" { call_string(text, &tokens, index) } else { following_string(text, &tokens, index) };
                                if let Some(spec) = spec {
                                    let kind = if tokens[index].text(text) == "require" { "require" } else if tokens.get(index + 1).map(|token| token.text(text) == "(").unwrap_or(false) { "dynamic_import" } else { "static_import" };
                                    edges.push(obj(vec![
                                        ("declaration_index", jn(source.declaration_index as u64)),
                                        ("from_source", if source.entry_null { Null } else { js(&source.declared) }),
                                        ("kind", js(kind)),
                                        ("specifier", js(spec)),
                                        ("resolved_source", Null),
                                    ]));
                                }
                            }
                            index += 1;
                        }
                    }
                    Err(err) if err.contains("timeout") || err.contains("deadline") => {
                        partial = true;
                        note = "analysis deadline stopped source map retention".into();
                    }
                    Err(_) => {}
                }
            }
        }
        for seg in &decoded.mappings {
            if !take_budget(budget, 64) {
                partial = true;
                note = "aggregate source-map byte budget exhausted".into();
                break;
            }
            mappings.push(obj(vec![
                ("source_index", if seg.mapped { jn(seg.source_index as u64) } else { Null }),
                ("declaration_index", jn(seg.declaration_index as u64)),
                ("generated_line", jn(seg.generated_line as u64)),
                ("generated_column", jn(seg.generated_column as u64)),
                ("source", seg.source.clone().map(js).unwrap_or(Null)),
                ("original_line", if seg.mapped { jn(seg.original_line as u64) } else { Null }),
                ("original_column", if seg.mapped { jn(seg.original_column as u64) } else { Null }),
                ("name", seg.name.clone().map(js).unwrap_or(Null)),
            ]));
        }
    }
    obj(vec![
        ("script_key", js(script_key)),
        ("declared_url", js(&shown_url)),
        ("effective_url", js(&shown_url)),
        ("status", js(if partial { "partial" } else { "included" })),
        ("artifact", obj(vec![
            ("sha256", js(&sha)),
            ("bytes", jn(json.len() as u64)),
            ("media_type", js("application/json")),
            ("charset", js("utf-8")),
            ("text", if keep_body { js(json) } else { Null }),
        ])),
        ("original_sources", arr(sources)),
        ("original_module_edges", arr(edges)),
        ("mappings", arr(mappings)),
        ("limitation", if partial {
            if note.is_empty() { note = "mappings or embedded sources were incomplete".into(); }
            js(&note)
        } else { Null }),
    ])
}

fn script_map_path(script_url: &str, target: &str) -> Option<PathBuf> {
    let script = Path::new(script_url);
    let dir = script.parent().filter(|dir| !dir.as_os_str().is_empty())?;
    contained_map(dir, script_url, target).ok()
}

fn load_web_scripts(args: &Json, job: &Job) -> Result<WebLoad, String> {
    if field(args, "input_path").is_some() && field(args, "scripts").is_some() {
        return Err("supply input_path or scripts, not both".into());
    }
    if let Some(path) = optional_str(args, "input_path") {
        let root = PathBuf::from(path);
        if !root.exists() { return Err(format!("input_path does not exist: {path}")); }
        let mut files = Vec::new();
        let mut notes = Vec::new();
        if root.is_file() {
            let bytes = read_at_most(&root, MAX_SCRIPT).map_err(|err| format!("script could not be read: {err}"))?;
            let Some(bytes) = bytes else { return Err("script exceeds the retained byte cap".into()); };
            let text = String::from_utf8(bytes).map_err(|_| "script is not UTF-8".to_string())?;
            files.push(script_from_text(path, path, text));
        } else {
            let mut kept = Vec::new();
            let mut used = 0usize;
            let mut walk_complete = true;
            walk_dir(&root, &root, &mut kept, &mut used, &mut notes, 0, job.heap_limit, job.deadline, &mut walk_complete)?;
            for file in kept {
                if !(file.rel.ends_with(".js") || file.rel.ends_with(".mjs") || file.rel.ends_with(".cjs")) { continue; }
                let text = String::from_utf8(file.bytes).map_err(|_| format!("{} is not UTF-8", file.rel))?;
                let url = root.join(&file.rel).to_string_lossy().replace('\\', "/");
                files.push(script_from_text(&file.rel, &url, text));
            }
            if !notes.is_empty() && files.is_empty() {
                return Err(notes.join("; "));
            }
        }
        if files.is_empty() { return Err("no JavaScript scripts were found at input_path".into()); }
        return Ok(WebLoad { observed: files.len() as u64, page_url: path.to_string(), scripts: files, notes });
    }
    if let Some(Arr(items)) = field(args, "scripts") {
        let mut files = Vec::new();
        let mut notes = Vec::new();
        let mut used = 0usize;
        for (index, item) in items.iter().enumerate() {
            let Obj(_) = item else { return Err("scripts entries must be objects".into()); };
            let text = required_str(item, "source")?;
            let url = optional_str(item, "url").unwrap_or("retained-script");
            let key = optional_str(item, "script_key").map(|s| s.to_string()).unwrap_or_else(|| format!("script-{index}"));
            if text.len() > MAX_SCRIPT {
                notes.push(format!("{key} exceeds the script byte cap"));
                continue;
            }
            if files.len() >= MAX_FILES || used.saturating_add(text.len()) > MAX_TEXT {
                notes.push("script list exceeded the retained file or text budget".into());
                break;
            }
            used += text.len();
            files.push(script_from_text(&key, url, text.to_string()));
        }
        if files.is_empty() && notes.is_empty() { return Err("scripts did not contain any source text".into()); }
        return Ok(WebLoad { observed: files.len() as u64, page_url: "retained-scripts".into(), scripts: files, notes });
    }
    if optional_str(args, "cdp_endpoint").is_some() && optional_str(args, "target_id").is_some() {
        return collect_cdp(args, job);
    }
    if optional_str(args, "cdp_endpoint").is_some() {
        return Err("Missing target_id".into());
    }
    Err("Missing input_path".into())
}

fn script_from_text(key: &str, url: &str, text: String) -> ScriptIn {
    let sha = hex_digest(text.as_bytes());
    ScriptIn {
        key: key.to_string(),
        url: url.to_string(),
        text,
        sha,
        cdp_hash: None,
        cdp_length: None,
        is_module: None,
        language: None,
        source_map: None,
    }
}

fn project_view(view: &Json, routes: &[Json], endpoints: &[Json], inferences: &[Json], edges: &[Json], unknowns: &[Json]) -> Result<Json, String> {
    let kind = optional_str(view, "kind").unwrap_or("web-bundle");
    let collection = required_str(view, "collection")?;
    if kind == "javascript-routes" || matches!(collection, "patterns" | "occurrences" | "sources" | "unknowns") {
        return project_route_rows(view, "javascript-routes", collection, routes, unknowns);
    }
    let offset = optional_i64(view, "offset")?.unwrap_or(0);
    let limit = optional_i64(view, "limit")?.unwrap_or(64);
    if offset < 0 || limit < 1 { return Err("view offset and limit must page a non-empty window".into()); }
    let rows = match collection {
        "endpoints" => endpoints,
        "routes" => routes,
        "inferences" => inferences,
        "edges" => edges,
        other => return Err(format!("view collection {other} is not endpoints, routes, inferences, or edges")),
    };
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(rows.len());
    let end = start.saturating_add(usize::try_from(limit).unwrap_or(usize::MAX)).min(rows.len());
    Ok(obj(vec![
        ("kind", js(kind)),
        ("collection", js(collection)),
        ("offset", jni(offset)),
        ("limit", jni(limit)),
        ("total", jn(rows.len() as u64)),
        ("rows", arr(rows[start..end].to_vec())),
        ("coverage", obj(vec![("status", js(if end == rows.len() { "complete" } else { "partial" })), ("truncated", jb(end != rows.len()))])),
    ]))
}

