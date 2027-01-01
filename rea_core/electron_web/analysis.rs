//! Native recovery and offline web evidence analysis.
use super::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Instant;

#[path = "deflate.rs"]
mod deflate;

const RECOVERY_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const SOURCE_MAP_DEFAULT_MS: u64 = 20_000;

fn fail(operation: &str, message: impl std::fmt::Display) -> String {
    format!("{operation}: {message}")
}

fn field_text<'a>(value: &'a Json, key: &str) -> std::result::Result<&'a str, String> {
    value.get(key)?.text()
}

fn optional_bool(value: &Json, key: &str) -> Option<bool> {
    match get(value, key) { Bool(value) => Some(*value), _ => None }
}

fn path_text(path: &Path) -> String { path.to_string_lossy().into_owned() }

fn platform_path(path: &Path) -> String {
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        normalized.push(component.as_os_str());
    }
    path_text(&normalized)
}

fn file_record(path: &str, bytes: &[u8]) -> Json {
    json_obj(vec![
        ("path", json_string(path)),
        ("sha256", json_string(&crate::cdp_client::sha256_hex(bytes))),
        ("bytes", json_num(bytes.len())),
    ])
}

fn source_file(path: &str, bytes: &[u8], snapshot: &str, published: &str) -> Json {
    json_obj(vec![
        ("path", json_string(path)),
        ("sha256", json_string(&crate::cdp_client::sha256_hex(bytes))),
        ("bytes", json_num(bytes.len())),
        ("snapshot_path", json_string(snapshot)),
        ("published_copy", file_record(published, bytes)),
    ])
}

fn write_new(root: &Path, relative: &str, bytes: &[u8]) -> std::result::Result<String, String> {
    let relative_path = Path::new(relative);
    if relative_path.components().any(|component| !matches!(component, std::path::Component::Normal(_))) {
        return Err(format!("invalid output-relative path {relative}"));
    }
    let destination = root.join(relative_path);
    let parent = destination.parent().ok_or("output path has no parent")?;
    fs::create_dir_all(parent).map_err(|error| format!("Cannot create output directory {}: {error}", parent.display()))?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&destination)
        .map_err(|error| format!("Cannot create {}: {error}", destination.display()))?;
    file.write_all(bytes).map_err(|error| format!("Cannot write {}: {error}", destination.display()))?;
    file.flush().map_err(|error| format!("Cannot flush {}: {error}", destination.display()))?;
    Ok(path_text(&destination))
}

fn output_parent(output: &str, operation: &str) -> std::result::Result<(PathBuf, PathBuf), String> {
    let selected = Path::new(output);
    if selected.exists() { return Err(fail(operation, format!("output_directory must not already exist: {output}"))); }
    let parent = selected.parent().ok_or_else(|| fail(operation, "output_directory must have an existing parent"))?;
    let parent = parent.canonicalize().map_err(|error| fail(operation, format!("Cannot resolve output parent: {error}")))?;
    let name = selected.file_name().ok_or_else(|| fail(operation, "output_directory must name a directory"))?;
    Ok((parent.clone(), parent.join(name)))
}

fn write_all_planned(root: &Path, files: &[(String, Vec<u8>)], operation: &str) -> std::result::Result<(), String> {
    fs::create_dir(root).map_err(|error| fail(operation, format!("Cannot create output directory: {error}")))?;
    for (relative, bytes) in files {
        write_new(root, relative, bytes).map_err(|error| fail(operation, error))?;
    }
    Ok(())
}

#[derive(Clone)]
struct RecoveryInput {
    path: String,
    bytes: Vec<u8>,
    text: String,
}

pub fn recover_javascript_sources(args: &Json) -> std::result::Result<Json, String> {
    const OP: &str = "recover_javascript_sources";
    strict_keys(args, &["path", "output_directory"], &["additional_paths", "extraction_mode", "rewrite_level"])?;
    let selected = absolute_path(args, "path")?;
    let output = absolute_path(args, "output_directory")?;
    let extraction = optional_text(args, "extraction_mode")?.unwrap_or_else(|| "structural".into());
    if !matches!(extraction.as_str(), "structural" | "heuristic" | "inspection") {
        return Err(fail(OP, "extraction_mode must be structural, heuristic, or inspection"));
    }
    let rewrite = optional_text(args, "rewrite_level")?.unwrap_or_else(|| "standard".into());
    if !matches!(rewrite.as_str(), "minimal" | "standard" | "aggressive") {
        return Err(fail(OP, "rewrite_level must be minimal, standard, or aggressive"));
    }
    let mut selected_paths = vec![selected];
    match get(args, "additional_paths") {
        Null => {}
        Arr(items) => {
            if items.len() > 16 { return Err("additional_paths has more than 16 entries".into()); }
            for item in items {
                let path = item.text()?;
                if !absolute_text(path) { return Err("additional_paths entries must be absolute local paths".into()); }
                selected_paths.push(path.to_string());
            }
        }
        _ => return Err("additional_paths must be an array".into()),
    }
    let mut inputs = Vec::with_capacity(selected_paths.len());
    let mut total_bytes = 0u64;
    for path in selected_paths {
        let meta = fs::symlink_metadata(&path).map_err(|error| fail(OP, format!("Cannot inspect {path}: {error}")))?;
        if !meta.is_file() || meta.file_type().is_symlink() { return Err(fail(OP, format!("Expected a regular file without a symlink: {path}"))); }
        let bytes = fs::read(&path).map_err(|error| fail(OP, format!("Cannot read {path}: {error}")))?;
        total_bytes = total_bytes.checked_add(bytes.len() as u64).ok_or("selected source byte count overflow")?;
        if total_bytes > RECOVERY_TOTAL_BYTES { return Err(fail(OP, format!("Selected JavaScript inputs exceed {RECOVERY_TOTAL_BYTES} bytes"))); }
        let text = String::from_utf8(bytes.clone()).map_err(|_| fail(OP, format!("selected source is not valid UTF-8: {path}")))?;
        inputs.push(RecoveryInput { path, bytes, text });
    }
    let (parent, root) = output_parent(&output, OP)?;
    let mut planned: Vec<(String, Vec<u8>)> = Vec::new();
    let mut source_rows = Vec::new();
    let mut additional_source_rows = Vec::new();
    let mut module_rows = Vec::new();
    let mut warnings = Vec::new();
    let mut extracted_any = false;
    let mut input_relations = Vec::new();
    for (input_index, input) in inputs.iter().enumerate() {
        let group = format!("input-{:02}", input_index + 1);
        let basename = Path::new(&input.path).file_name().and_then(|name| name.to_str()).filter(|name| !name.is_empty()).unwrap_or("source.js");
        let snapshot_rel = format!("snapshots/{group}/{basename}");
        let published_rel = format!("sources/{group}/{basename}");
        planned.push((snapshot_rel.clone(), input.bytes.clone()));
        planned.push((published_rel.clone(), input.bytes.clone()));
        let snapshot_path = path_text(&root.join(&snapshot_rel));
        let published_path = path_text(&root.join(&published_rel));
        let record = source_file(&input.path, &input.bytes, &snapshot_path, &published_path);
        if input_index == 0 { source_rows.push(record); } else { additional_source_rows.push(record); }

        let extracted = crate::application::js_unpack::unpack_modules(&input.text);
        let whole_input = extracted.is_empty();
        if !whole_input { extracted_any = true; }
        let mut modules: Vec<(String, String, String)> = if whole_input {
            vec![("whole-input".into(), basename.to_string(), input.text.clone())]
        } else {
            extracted.into_iter().map(|module| (module.runtime.to_string(), module.module_id, module.body)).collect()
        };
        if extraction == "inspection" && modules.len() == 1 && whole_input {
            warnings.push(json_obj(vec![
                ("filename", json_string(basename)),
                ("kind", json_string("structural-boundary-not-found")),
                ("is_error", Bool(false)),
                ("message", json_string("No stable structural module table was present; the complete source was retained as one inspection unit.")),
            ]));
        }
        let mut search_from = 0usize;
        for (module_index, (runtime, module_id, body)) in modules.drain(..).enumerate() {
            let rendered = match rewrite.as_str() {
                "minimal" => Ok(body.clone()),
                "standard" => crate::application::js_unpack::beautify_script(&body),
                "aggressive" => crate::application::js_unpack::deobfuscate_script(&body),
                _ => unreachable!(),
            };
            let (rendered, rewrite_note) = match rendered {
                Ok(text) => (text, None),
                Err(reason) => (body.clone(), Some(reason)),
            };
            if let Some(reason) = rewrite_note {
                warnings.push(json_obj(vec![
                    ("filename", json_string(&module_id)),
                    ("kind", json_string("rewrite-fallback")),
                    ("is_error", Bool(false)),
                    ("message", json_string(&format!("The source was retained without this rewrite pass: {reason}"))),
                ]));
            }
            let range = locate_bytes(&input.bytes, body.as_bytes(), search_from).unwrap_or((0, input.bytes.len()));
            search_from = range.1.max(search_from);
            let leaf = safe_leaf(&module_id, module_index + 1);
            let relative = format!("modules/{group}/{leaf}.js");
            let artifact_path = path_text(&root.join(&relative));
            planned.push((relative, rendered.as_bytes().to_vec()));
            let extraction_name = if whole_input { "whole-input" } else { &runtime };
            let module = json_obj(vec![
                ("reported_filename", json_string(&format!("{group}/{leaf}.js"))),
                ("reported_status", json_string("ok")),
                ("artifact", file_record(&artifact_path, rendered.as_bytes())),
                ("source_map", Null),
                ("provenance", json_obj(vec![
                    ("reported_input", json_string(&input.path)),
                    ("original_path", json_string(&input.path)),
                    ("original_sha256", json_string(&crate::cdp_client::sha256_hex(&input.bytes))),
                    ("extraction", json_string(extraction_name)),
                    ("byte_ranges", json_array(vec![json_obj(vec![("start", json_num(range.0)), ("end", json_num(range.1))])])),
                    ("context_byte_ranges", json_array(vec![json_obj(vec![("start", json_num(range.0)), ("end", json_num(range.1))])])),
                    ("range_semantics", json_string("half-open-utf8-bytes")),
                ])),
            ]);
            input_relations.push(json_obj(vec![
                ("input", json_string(&input.path)),
                ("runtime", json_string(extraction_name)),
                ("module_id", json_string(&module_id)),
                ("module_index", json_num(module_index)),
            ]));
            module_rows.push(module);
        }
        if whole_input {
            warnings.push(json_obj(vec![
                ("filename", json_string(&input.path)),
                ("kind", json_string("module-splitting-not-detected")),
                ("is_error", Bool(false)),
                ("message", json_string("No structural module table was detected; the full input was preserved and formatted as one module.")),
            ]));
        }
    }
    let executable = std::env::current_exe().map_err(|error| fail(OP, format!("Cannot identify the native recovery executable: {error}")))?;
    let executable_bytes = fs::read(&executable).map_err(|error| fail(OP, format!("Cannot identify the native recovery executable: {error}")))?;
    let executable_path = path_text(&executable);
    let report_data = json_obj(vec![
        ("operation", json_string(OP)),
        ("source", source_rows.first().cloned().unwrap_or(Null)),
        ("additional_sources", json_array(additional_source_rows.clone())),
        ("modules", json_array(module_rows.clone())),
        ("warnings", json_array(warnings.clone())),
    ]);
    let report_bytes = format!("{}\n", report_data.string()).into_bytes();
    let report_path = path_text(&root.join("report.json"));
    planned.push(("report.json".into(), report_bytes.clone()));
    let provenance_data = json_obj(vec![
        ("sources", json_array(source_rows.iter().chain(additional_source_rows.iter()).cloned().collect())),
        ("module_inputs", json_array(input_relations)),
        ("runtime_equivalence", json_string("unknown")),
    ]);
    let provenance_bytes = format!("{}\n", provenance_data.string()).into_bytes();
    let provenance_path = path_text(&root.join("provenance.json"));
    planned.push(("provenance.json".into(), provenance_bytes.clone()));
    let mut limitations = vec![
        "Recovered source is derived from selected local UTF-8 bytes and was never executed.".to_string(),
        "Runtime equivalence, original module names, and exact bundler semantics remain unknown.".to_string(),
        "Source-map directives are retained in source text; external maps and dependencies are not fetched.".to_string(),
        "Additional inputs are independently snapshotted and analyzed; relationships are not inferred from filenames alone.".to_string(),
    ];
    if !extracted_any { limitations.push("No supported structural module table was detected in the selected inputs; each whole file is still published as a readable module.".into()); }
    let manifest_core = json_obj(vec![
        ("source", source_rows.first().cloned().unwrap_or(Null)),
        ("additional_sources", json_array(additional_source_rows.clone())),
        ("module_count", json_num(module_rows.len())),
        ("report", file_record(&report_path, &report_bytes)),
        ("provenance", file_record(&provenance_path, &provenance_bytes)),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
    ]);
    let manifest_bytes = format!("{}\n", manifest_core.string()).into_bytes();
    let manifest_path = path_text(&root.join("manifest.json"));
    planned.push(("manifest.json".into(), manifest_bytes.clone()));
    let executable_record = file_record(&executable_path, &executable_bytes);
    let normalized = json_obj(vec![
        ("source", source_rows.first().cloned().unwrap_or(Null)),
        ("additional_sources", json_array(additional_source_rows)),
        ("engine", json_obj(vec![
            ("id", json_string("native-javascript-source-recovery")),
            ("version", json_string("1")),
            ("executable", executable_record),
            ("audited_source_revision", json_string("native-source-recovery")),
            ("executed_source_revision", Null),
        ])),
        ("options", json_obj(vec![("extraction_mode", json_string(&extraction)), ("rewrite_level", json_string(&rewrite))])),
        ("status", json_string(if warnings.is_empty() { "complete" } else { "partial" })),
        ("detected_formats", json_array(vec![json_string("javascript-bundle")])),
        ("reported_safety", json_string("Selected source bytes were parsed as data and were not executed.")),
        ("reported_strategy", json_string("Native structural module recovery with source-preserving whole-file fallback.")),
        ("reported_format", json_string("javascript-bundle")),
        ("total", json_num(module_rows.len())),
        ("failed", json_num(0)),
        ("modules", json_array(module_rows)),
        ("warnings", json_array(warnings)),
        ("report", file_record(&report_path, &report_bytes)),
        ("provenance", file_record(&provenance_path, &provenance_bytes)),
        ("manifest", file_record(&manifest_path, &manifest_bytes)),
        ("analysis_input", json_obj(vec![("input_path", json_string(&path_text(&root.join("modules")))), ("format", json_string("directory"))])),
        ("runtime_equivalence", json_string("unknown")),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
    ]);
    let _ = parent;
    write_all_planned(&root, &planned, OP)?;
    let parameters = match args { Obj(fields) => Obj(fields.clone()), _ => json_obj(Vec::new()) };
    Ok(envelope(OP, parameters, normalized, limitations, vec!["Application behavior after rewriting is unknown because selected JavaScript was not executed.".into()]))
}

fn locate_bytes(source: &[u8], needle: &[u8], from: usize) -> Option<(usize, usize)> {
    if needle.is_empty() { return Some((0, 0)); }
    source.get(from..)?.windows(needle.len()).position(|window| window == needle).map(|offset| (from + offset, from + offset + needle.len()))
}

fn safe_leaf(name: &str, index: usize) -> String {
    let leaf = Path::new(name).file_stem().and_then(|item| item.to_str()).unwrap_or("module");
    let mut output = String::new();
    for ch in leaf.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') { output.push(ch); }
        else if !output.ends_with('-') { output.push('-'); }
    }
    let output = output.trim_matches('-');
    if output.is_empty() { format!("module-{index}") } else { output.chars().take(80).collect() }
}

fn exported_source(manifest_path: &str, manifest: &Json, index: usize, operation: &str) -> std::result::Result<(Json, Json, String, String, Vec<u8>, Json), String> {
    let scripts = manifest.get("scripts")?.array()?;
    let selected = scripts.get(index).ok_or_else(|| fail(operation, format!("script_index {index} is outside the manifest scripts array")))?.clone();
    let content = required_object(&selected, "content")?;
    if get(content, "state") != &Str("exported".into()) { return Err(fail(operation, "selected manifest script has no exported source bytes")); }
    let relative = required_text(content, "relative_path")?;
    let rel = Path::new(&relative);
    if rel.components().any(|part| !matches!(part, std::path::Component::Normal(_))) { return Err(fail(operation, "manifest script path escapes the export tree")); }
    let output_directory = required_text(manifest, "output_directory")?;
    let path = Path::new(&output_directory).join("files").join(rel);
    let resolved = path.canonicalize().map_err(|error| fail(operation, format!("Cannot resolve selected script: {error}")))?;
    let root = Path::new(&output_directory).join("files").canonicalize().map_err(|error| fail(operation, format!("Cannot resolve export tree: {error}")))?;
    if !resolved.starts_with(&root) { return Err(fail(operation, "manifest script path escapes the export tree")); }
    let bytes = fs::read(&resolved).map_err(|error| fail(operation, format!("Cannot read selected script: {error}")))?;
    let digest = crate::cdp_client::sha256_hex(&bytes);
    if required_text(content, "sha256")? != digest { return Err(fail(operation, "selected source digest does not match the manifest")); }
    if number_u64(content.get("bytes")?) != Some(bytes.len() as u64) { return Err(fail(operation, "selected source byte count does not match the manifest")); }
    let text = String::from_utf8(bytes.clone()).map_err(|_| fail(operation, "selected source bytes are not valid UTF-8"))?;
    let manifest_bytes = fs::read(manifest_path).map_err(|error| fail(operation, format!("Cannot read manifest: {error}")))?;
    let manifest_file = file_record(manifest_path, &manifest_bytes);
    let recorded = platform_path(&path);
    let source_file = file_record(&recorded, &bytes);
    Ok((selected, manifest_file, recorded, text, bytes, source_file))
}

fn captured_manifest_identity(manifest: &Json, file: &Json) -> Json {
    json_obj(vec![
        ("path", get(file, "path").clone()),
        ("sha256", get(file, "sha256").clone()),
        ("bytes", get(file, "bytes").clone()),
        ("reported_output_directory", get(manifest, "output_directory").clone()),
        ("capture_path", get(manifest, "capture_path").clone()),
        ("capture_sha256", get(manifest, "capture_sha256").clone()),
        ("capture_kind", get(manifest, "capture_kind").clone()),
        ("capture_completeness", get(manifest, "capture_completeness").clone()),
        ("source_evidence_id", get(manifest, "source_evidence_id").clone()),
    ])
}

const WEB_MODULE_LIMITATIONS: &[&str] = &[
    "Resolution is derived under the selected importer URL and optional import map; it does not establish that the map was installed in the captured page.",
    "Reported source URLs do not establish an inline script's document base. Select importer_url explicitly when that context differs or is unknown.",
    "Captured candidates retain reported capture metadata; their bytes are not reverified by this trace unless selected as the source.",
    "A resolved URL or captured source does not prove loading, execution, UI causality, or module namespace identity. Execution remains unknown.",
    "Only native ES module syntax is resolved. Bundler module IDs, computed imports, workers and non-HTTP(S) importer contexts are outside this trace.",
    "Source-map declarations do not establish retained map bytes or executed original-source coverage.",
    "Selected application code is parsed as data and never executed. The owned resolver executes only REA's trusted stub; its page requests are locally fulfilled or blocked.",
    "Manifest, source and import-map limits are 32 MiB, 16 MiB and 4 MiB. Native resolution has a 20-second deadline; cleanup may extend it. One renderer is requested; no aggregate host memory limit is claimed.",
];

#[derive(Clone)]
struct JsToken { start: usize, end: usize, kind: JsTokenKind, value: String }
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsTokenKind { Ident, String, Punct, Template, Number }

fn skip_js_quoted(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut at = start.checked_add(1)?;
    while at < bytes.len() {
        match bytes[at] {
            byte if byte == quote => return Some(at + 1),
            b'\\' => at = at.checked_add(2)?,
            b'\r' | b'\n' if quote != b'`' => return None,
            _ => at += 1,
        }
    }
    None
}

fn regex_can_start(bytes: &[u8], slash: usize) -> bool {
    let mut end = slash;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() { end -= 1; }
    if end == 0 { return true; }
    if matches!(bytes[end - 1], b'(' | b'[' | b'{' | b'=' | b':' | b',' | b';' | b'!' | b'?' | b'&' | b'|' | b'+' | b'-' | b'*' | b'%' | b'^' | b'~') { return true; }
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_' || bytes[start - 1] == b'$') { start -= 1; }
    matches!(&bytes[start..end], b"return" | b"throw" | b"case" | b"delete" | b"void" | b"typeof" | b"instanceof" | b"in" | b"of" | b"yield" | b"await" | b"else" | b"do")
}

fn skip_js_regex(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start.checked_add(1)?;
    let mut in_class = false;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at = at.checked_add(2)?,
            b'[' => { in_class = true; at += 1; },
            b']' if in_class => { in_class = false; at += 1; },
            b'/' if !in_class => {
                at += 1;
                while at < bytes.len() && (bytes[at].is_ascii_alphabetic() || bytes[at] == b'_' || bytes[at] == b'$') { at += 1; }
                return Some(at);
            }
            b'\r' | b'\n' => return None,
            _ => at += 1,
        }
    }
    None
}

fn skip_js_template_expression(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    let mut depth = 1usize;
    while at < bytes.len() {
        match bytes[at] {
            b'\'' | b'"' => at = skip_js_quoted(bytes, at, bytes[at])?,
            b'`' => at = skip_js_template_literal(bytes, at)?,
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                at += 2;
                while at < bytes.len() && !matches!(bytes[at], b'\r' | b'\n') { at += 1; }
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                at += 2;
                let end = bytes.get(at..)?.windows(2).position(|pair| pair == b"*/")?;
                at += end + 2;
            }
            b'/' if regex_can_start(bytes, at) => at = skip_js_regex(bytes, at)?,
            b'{' => { depth = depth.checked_add(1)?; at += 1; }
            b'}' => {
                depth -= 1;
                at += 1;
                if depth == 0 { return Some(at); }
            }
            _ => at += 1,
        }
    }
    None
}

fn skip_js_template_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start.checked_add(1)?;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at = at.checked_add(2)?,
            b'`' => return Some(at + 1),
            b'$' if bytes.get(at + 1) == Some(&b'{') => at = skip_js_template_expression(bytes, at + 2)?,
            _ => at += 1,
        }
    }
    None
}

fn decode_plain_template(source: &str, start: usize, end: usize) -> Option<String> {
    fn hex(bytes: &[u8]) -> Option<u32> {
        bytes.iter().try_fold(0u32, |value, byte| {
            let digit = match byte { b'0'..=b'9' => (byte - b'0') as u32, b'a'..=b'f' => (byte - b'a') as u32 + 10, b'A'..=b'F' => (byte - b'A') as u32 + 10, _ => return None };
            value.checked_mul(16)?.checked_add(digit)
        })
    }
    let raw = source.get(start + 1..end.checked_sub(1)?)?;
    let bytes = raw.as_bytes();
    let mut at = 0usize;
    let mut value = String::new();
    while at < bytes.len() {
        if bytes[at] == b'$' && bytes.get(at + 1) == Some(&b'{') { return None; }
        if bytes[at] == b'\\' {
            at += 1;
            let escaped = *bytes.get(at)?;
            match escaped {
                b'\r' => { at += 1; if bytes.get(at) == Some(&b'\n') { at += 1; } },
                b'\n' => at += 1,
                b'n' => { value.push('\n'); at += 1; },
                b'r' => { value.push('\r'); at += 1; },
                b't' => { value.push('\t'); at += 1; },
                b'b' => { value.push('\u{0008}'); at += 1; },
                b'f' => { value.push('\u{000c}'); at += 1; },
                b'v' => { value.push('\u{000b}'); at += 1; },
                b'0' => { value.push('\0'); at += 1; },
                b'x' => {
                    let code = hex(bytes.get(at + 1..at + 3)?)?;
                    value.push(char::from_u32(code)?);
                    at += 3;
                }
                b'u' if bytes.get(at + 1) == Some(&b'{') => {
                    let close = bytes.get(at + 2..)?.iter().position(|byte| *byte == b'}')? + at + 2;
                    let code = hex(bytes.get(at + 2..close)?)?;
                    value.push(char::from_u32(code)?);
                    at = close + 1;
                }
                b'u' => {
                    let code = hex(bytes.get(at + 1..at + 5)?)?;
                    value.push(char::from_u32(code)?);
                    at += 5;
                }
                _ => {
                    let width = raw.get(at..)?.chars().next()?.len_utf8();
                    value.push(raw.get(at..at + width)?.chars().next()?);
                    at += width;
                }
            }
            continue;
        }
        let width = raw.get(at..)?.chars().next()?.len_utf8();
        value.push(raw.get(at..at + width)?.chars().next()?);
        at += width;
    }
    Some(value)
}

fn tokenize_js(source: &str) -> (Vec<JsToken>, Vec<String>) {
    let bytes = source.as_bytes();
    let mut at = 0usize;
    let mut tokens = Vec::new();
    let mut diagnostics = Vec::new();
    while at < bytes.len() {
        let b = bytes[at];
        if b.is_ascii_whitespace() { at += 1; continue; }
        if b == b'/' && bytes.get(at + 1) == Some(&b'/') {
            at += 2; while at < bytes.len() && !matches!(bytes[at], b'\r' | b'\n') { at += 1; } continue;
        }
        if b == b'/' && bytes.get(at + 1) == Some(&b'*') {
            at += 2;
            if let Some(end) = source.get(at..).and_then(|tail| tail.find("*/")) { at += end + 2; }
            else { diagnostics.push("Unterminated block comment; trailing source is not parsed.".into()); break; }
            continue;
        }
        let start = at;
        if b == b'/' && regex_can_start(bytes, at) {
            if let Some(end) = skip_js_regex(bytes, at) {
                tokens.push(JsToken { start, end, kind: JsTokenKind::Punct, value: source[start..end].to_string() });
                at = end;
                continue;
            }
        }
        if b == b'`' {
            if let Some(end) = skip_js_template_literal(bytes, at) {
                let plain = decode_plain_template(source, start, end);
                tokens.push(JsToken { start, end, kind: if plain.is_some() { JsTokenKind::String } else { JsTokenKind::Template }, value: plain.unwrap_or_default() });
                at = end;
            } else {
                diagnostics.push(format!("Unterminated template literal at byte {start}; trailing source is not parsed."));
                break;
            }
            continue;
        }
        if matches!(b, b'\'' | b'"') {
            let quote = b; at += 1; let mut value = String::new(); let mut closed = false;
            while at < bytes.len() {
                let ch = bytes[at];
                if ch == quote { at += 1; closed = true; break; }
                if ch == b'\\' {
                    at += 1;
                    if at >= bytes.len() { break; }
                    match bytes[at] {
                        b'n' => value.push('\n'), b'r' => value.push('\r'), b't' => value.push('\t'), b'b' => value.push('\u{0008}'), b'f' => value.push('\u{000c}'),
                        b'\n' => {}, b'\r' => { if bytes.get(at + 1) == Some(&b'\n') { at += 1; } },
                        escaped => value.push(escaped as char),
                    }
                    at += 1; continue;
                }
                if quote != b'`' && matches!(ch, b'\r' | b'\n') { break; }
                let char_len = source[at..].chars().next().map(char::len_utf8).unwrap_or(1);
                if let Some(ch) = source[at..at + char_len].chars().next() { value.push(ch); }
                at += char_len;
            }
            if !closed { diagnostics.push(format!("Unterminated string literal at byte {start}; trailing source is not parsed.")); break; }
            tokens.push(JsToken { start, end: at, kind: if quote == b'`' { JsTokenKind::Template } else { JsTokenKind::String }, value });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80 {
            at += 1;
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'_' | b'$') || bytes[at] >= 0x80) { at += 1; }
            tokens.push(JsToken { start, end: at, kind: JsTokenKind::Ident, value: source[start..at].to_string() });
            continue;
        }
        if b.is_ascii_digit() {
            at += 1; while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'.' | b'_')) { at += 1; }
            tokens.push(JsToken { start, end: at, kind: JsTokenKind::Number, value: source[start..at].to_string() });
            continue;
        }
        let width = if source[start..].starts_with("...") || source[start..].starts_with("===") || source[start..].starts_with("!==") || source[start..].starts_with("**=") { 3 } else if source[start..].starts_with("=>") || source[start..].starts_with("?.") || source[start..].starts_with("??") || source[start..].starts_with("==") || source[start..].starts_with("!=") { 2 } else { 1 };
        at = at.saturating_add(width).min(bytes.len());
        tokens.push(JsToken { start, end: at, kind: JsTokenKind::Punct, value: source[start..at].to_string() });
    }
    (tokens, diagnostics)
}

fn js_position(source: &str, byte_offset: usize) -> Json {
    let prefix = source.get(..byte_offset).unwrap_or("");
    let mut line = 1u64; let mut column = 0u64; let mut offset = 0u64;
    for ch in prefix.chars() {
        offset += ch.len_utf16() as u64;
        if ch == '\n' { line += 1; column = 0; } else if ch != '\r' { column += ch.len_utf16() as u64; }
    }
    json_obj(vec![("offset", json_num(offset)), ("line", json_num(line)), ("column", json_num(column))])
}

fn collect_imports(source: &str) -> (Vec<Json>, Vec<String>, String) {
    let (tokens, diagnostics) = tokenize_js(source);
    let mut imports = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let token = &tokens[i];
        if token.kind != JsTokenKind::Ident || !matches!(token.value.as_str(), "import" | "export") { i += 1; continue; }
        if i > 0 && tokens[i - 1].value == "." { i += 1; continue; }
        if token.value == "import" && tokens.get(i + 1).is_some_and(|item| item.value == ".") { i += 2; continue; }
        let (kind, spec_index, end_index) = if token.value == "import" && tokens.get(i + 1).is_some_and(|item| item.value == "(") {
            let spec = i + 2;
            let close = find_balanced_close(&tokens, i + 1, "(", ")").unwrap_or(spec.min(tokens.len().saturating_sub(1)));
            ("dynamic-import", spec, close)
        } else {
            let end_stmt = statement_end(&tokens, i + 1);
            let from = (i + 1..end_stmt).find(|index| tokens[*index].value == "from");
            let spec = if token.value == "import" && from.is_none() { Some(i + 1) } else { from.map(|index| index + 1) };
            let Some(spec) = spec else { i += 1; continue; };
            if token.value == "export" && from.is_none() { i += 1; continue; }
            (if token.value == "import" { "static-import" } else { "re-export" }, spec, end_stmt.saturating_sub(1).max(spec))
        };
        let Some(end_token) = tokens.get(end_index) else { i += 1; continue; };
        let end_byte = if kind == "dynamic-import" { end_token.end } else { statement_end_byte(source, &tokens, i, end_index) };
        let end_byte = end_byte.max(end_token.end);
        let specifier = tokens.get(spec_index).filter(|item| item.kind == JsTokenKind::String).map(|item| item.value.clone());
        let expression = source.get(token.start..end_byte).unwrap_or("").to_string();
        imports.push(json_obj(vec![
            ("kind", json_string(kind)),
            ("specifier", specifier.as_deref().map(json_string).unwrap_or(Null)),
            ("expression", json_string(&expression)),
            ("start", js_position(source, token.start)),
            ("end", js_position(source, end_byte)),
        ]));
        i = end_index.saturating_add(1).max(i + 1);
    }
    let state = if diagnostics.iter().any(|item| item.starts_with("Unterminated")) { "unparseable" } else { "parsed" }.to_string();
    (imports, diagnostics, state)
}

fn statement_end(tokens: &[JsToken], mut index: usize) -> usize {
    let mut braces = 0i32; let mut parens = 0i32; let mut brackets = 0i32;
    while index < tokens.len() {
        let value = tokens[index].value.as_str();
        if value == ";" && braces == 0 && parens == 0 && brackets == 0 { return index + 1; }
        if matches!(value, "{" | "(" | "[") { match value { "{" => braces += 1, "(" => parens += 1, _ => brackets += 1 }; }
        if matches!(value, "}" | ")" | "]") { match value { "}" => braces -= 1, ")" => parens -= 1, _ => brackets -= 1 }; if braces <= 0 && parens <= 0 && brackets <= 0 && value == "}" { return index + 1; } }
        index += 1;
    }
    tokens.len()
}

fn find_balanced_close(tokens: &[JsToken], start: usize, open: &str, close: &str) -> Option<usize> {
    let mut depth = 0i32;
    for index in start..tokens.len() {
        if tokens[index].value == open { depth += 1; }
        if tokens[index].value == close { depth -= 1; if depth == 0 { return Some(index); } }
    }
    None
}

fn statement_end_byte(source: &str, tokens: &[JsToken], start: usize, end: usize) -> usize {
    let token_end = tokens.get(end).map(|item| item.end).unwrap_or_else(|| tokens.get(start).map(|item| item.end).unwrap_or(0));
    let tail = source.get(token_end..).unwrap_or("");
    let newline = tail.find(['\n', '\r']);
    let semicolon = tail.find(';');
    match (newline, semicolon) { (Some(n), Some(s)) => token_end + n.min(s) + 1, (Some(n), None) => token_end + n, (None, Some(s)) => token_end + s + 1, _ => token_end }
}

#[derive(Clone, Debug)]
struct WebUrl { scheme: String, authority: String, path: String, query: Option<String>, fragment: Option<String> }

fn parse_web_url(raw: &str) -> Option<WebUrl> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "file") { return None; }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if (authority.is_empty() && scheme != "file") || authority.contains('@') { return None; }
    let tail = &rest[authority_end..];
    let hash = tail.find('#');
    let without_fragment = hash.map(|index| &tail[..index]).unwrap_or(tail);
    let fragment = hash.map(|index| tail[index + 1..].to_string());
    let query_at = without_fragment.find('?');
    let path = query_at.map(|index| &without_fragment[..index]).unwrap_or(without_fragment);
    let query = query_at.map(|index| without_fragment[index + 1..].to_string());
    if scheme == "file" && !authority.is_empty() && !authority.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_')) { return None; }
    let authority = if scheme == "file" { authority.to_string() } else { authority.to_ascii_lowercase() };
    Some(WebUrl { scheme, authority, path: if path.is_empty() { "/".into() } else { path.into() }, query, fragment })
}

fn serialize_url(url: &WebUrl) -> String {
    let mut out = format!("{}://{}{}", url.scheme, url.authority, url.path);
    if let Some(query) = &url.query { out.push('?'); out.push_str(query); }
    if let Some(fragment) = &url.fragment { out.push('#'); out.push_str(fragment); }
    out
}

fn normalize_url_path(path: &str) -> String {
    let trailing = path.ends_with('/');
    let mut pieces: Vec<&str> = Vec::new();
    for piece in path.split('/') {
        match piece { "" | "." => {}, ".." => { pieces.pop(); }, _ => pieces.push(piece) }
    }
    let mut out = format!("/{}", pieces.join("/"));
    if trailing && !out.ends_with('/') { out.push('/'); }
    out
}

fn resolve_url(base: &str, specifier: &str) -> Option<String> {
    if let Some(absolute) = parse_web_url(specifier) { return Some(serialize_url(&absolute)); }
    let mut base = parse_web_url(base)?;
    if specifier.starts_with("//") { return parse_web_url(&format!("{}:{}", base.scheme, specifier)).map(|url| serialize_url(&url)); }
    if let Some(fragment) = specifier.strip_prefix('#') { base.fragment = Some(fragment.into()); return Some(serialize_url(&base)); }
    let (without_fragment, fragment) = match specifier.split_once('#') { Some((left, right)) => (left, Some(right.to_string())), None => (specifier, None) };
    let (path_ref, query_ref) = match without_fragment.split_once('?') { Some((left, right)) => (left, Some(right.to_string())), None => (without_fragment, None) };
    if path_ref.is_empty() {
        if query_ref.is_some() { base.query = query_ref; }
        base.fragment = fragment;
        return Some(serialize_url(&base));
    }
    if path_ref.starts_with('/') { base.path = normalize_url_path(path_ref); }
    else {
        let dir_end = base.path.rfind('/').unwrap_or(0);
        let joined = format!("{}{}", &base.path[..=dir_end], path_ref);
        base.path = normalize_url_path(&joined);
    }
    base.query = query_ref;
    base.fragment = fragment;
    Some(serialize_url(&base))
}

fn import_map_resolve(specifier: &str, importer: &str, map: Option<(&str, &Json)>) -> Json {
    let Some((map_base, value)) = map else {
        if let Some(url) = resolve_url(importer, specifier) { return json_obj(vec![("state", json_string("resolved")), ("url", json_string(&url))]); }
        return json_obj(vec![("state", json_string("rejected")), ("message", json_string(&format!("Failed to resolve module specifier '{specifier}' from '{importer}'.")))]);
    };
    let resolve_key = |table: &Json| -> Option<Option<String>> {
        let fields = object(table).ok()?;
        let mut entries: Vec<(&str, &Json)> = fields.iter().map(|(key, item)| (key.as_str(), item)).collect();
        entries.sort_by_key(|(key, _)| std::cmp::Reverse(key.len()));
        for (key, address) in entries {
            let key_url = if key.starts_with("/") || key.starts_with("./") || key.starts_with("../") { resolve_url(map_base, key).unwrap_or_else(|| key.to_string()) } else { key.to_string() };
            let remainder = if specifier == key_url { "" } else if key_url.ends_with('/') && specifier.starts_with(&key_url) { &specifier[key_url.len()..] } else { continue };
            match address {
                Null => return Some(None),
                Str(address) => {
                    if !remainder.is_empty() && !address.ends_with('/') { return Some(None); }
                    let url = resolve_url(map_base, address)?;
                    return Some(if remainder.is_empty() { Some(url) } else { resolve_url(&url, remainder) });
                }
                _ => return Some(None),
            }
        }
        None
    };
    let importer_url = parse_web_url(importer).map(|url| serialize_url(&url)).unwrap_or_else(|| importer.to_string());
    if let Ok(scopes) = object(get(value, "scopes")) {
        let mut scopes: Vec<(&String, &Json)> = scopes.iter().collect();
        scopes.sort_by_key(|(scope, _)| std::cmp::Reverse(scope.len()));
        for (scope, table) in scopes {
            let normalized = resolve_url(map_base, scope).unwrap_or_else(|| scope.clone());
            if importer_url.starts_with(&normalized) {
                if let Some(result) = resolve_key(table) { return resolution_json(result, specifier, importer); }
                break;
            }
        }
    }
    let mapped = resolve_key(get(value, "imports"));
    if let Some(mapped) = mapped { return resolution_json(mapped, specifier, importer); }
    if let Some(url) = resolve_url(importer, specifier) { return json_obj(vec![("state", json_string("resolved")), ("url", json_string(&url))]); }
    json_obj(vec![("state", json_string("rejected")), ("message", json_string(&format!("Failed to resolve module specifier '{specifier}' from '{importer}'.")))])
}

fn resolution_json(result: Option<String>, specifier: &str, importer: &str) -> Json {
    match result {
        Some(url) => json_obj(vec![("state", json_string("resolved")), ("url", json_string(&url))]),
        None => json_obj(vec![("state", json_string("rejected")), ("message", json_string(&format!("Import map could not resolve '{specifier}' from '{importer}'.")))]),
    }
}

pub fn trace_web_module_imports(args: &Json) -> std::result::Result<Json, String> {
    const OP: &str = "trace_web_module_imports";
    strict_keys(args, &["manifest_path", "script_index"], &["importer_url", "import_map"])?;
    let manifest_path = absolute_path(args, "manifest_path")?;
    let index = number_u64(args.get("script_index")?).ok_or("script_index must be a non-negative integer")? as usize;
    let importer_override = optional_text(args, "importer_url")?;
    let manifest = read_json_file(&manifest_path, OP)?;
    let (script, manifest_file, source_path, source_text, _source_bytes, source_file) = exported_source(&manifest_path, &manifest, index, OP)?;
    let importer_was_selected = importer_override.is_some();
    let importer = importer_override.clone().unwrap_or_else(|| get(&script, "url").text().unwrap_or("").to_string());
    if parse_web_url(&importer).is_none() { return Err(fail(OP, "importer URL must be an absolute HTTP(S) or file URL without userinfo")); }
    let mut import_map_value: Option<Json> = None;
    let mut import_map_file = Null;
    let mut import_map_base = String::new();
    if !matches!(get(args, "import_map"), Null) {
        let import_map = required_object(args, "import_map")?;
        strict_keys(import_map, &["path", "base_url"], &[])?;
        let path = absolute_path(import_map, "path")?;
        import_map_base = required_text(import_map, "base_url")?;
        if parse_web_url(&import_map_base).is_none() { return Err(fail(OP, "import_map.base_url must be an absolute HTTP(S) or file URL without userinfo")); }
        let bytes = fs::read(&path).map_err(|error| fail(OP, format!("Cannot read import map: {error}")))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| fail(OP, "selected import map is not valid UTF-8"))?;
        let value = crate::cdp_client::parse_json(text).map_err(|error| fail(OP, error))?;
        object(&value).map_err(|_| fail(OP, "selected import map must be a JSON object"))?;
        import_map_file = file_record(&path, &bytes);
        import_map_value = Some(value);
    }
    let (imports, diagnostics, parser_state) = collect_imports(&source_text);
    let mut normalized_imports = Vec::new();
    let mut raw_resolutions = Vec::new();
    let mut candidate_records = Vec::new();
    let scripts = manifest.get("scripts")?.array()?;
    for reference in imports {
        let specifier = get(&reference, "specifier").text().ok();
        let resolution = match specifier {
            Some(specifier) => {
                let output = import_map_resolve(specifier, &importer, import_map_value.as_ref().map(|value| (import_map_base.as_str(), value)));
                raw_resolutions.push(output.clone());
                output
            }
            None => json_obj(vec![("state", json_string("unknown")), ("reason", json_string("computed-specifier"))]),
        };
        let resolved_url = get(&resolution, "url").text().ok();
        let mut candidates = Vec::new();
        if let Some(url) = resolved_url {
            let transport = url.split('#').next().unwrap_or(url);
            for (candidate_index, candidate) in scripts.iter().enumerate() {
                let candidate_url = get(candidate, "url").text().unwrap_or("");
                let source_kind = get(get(candidate, "source"), "kind").text().unwrap_or("");
                let candidate_match = if candidate_url == url { Some("exact-reported-url") }
                    else if source_kind == "scenario-response" && candidate_url == transport { Some("response-url-without-fragment") }
                    else { None };
                if let Some(matched) = candidate_match {
                    candidates.push(json_obj(vec![("script_index", json_num(candidate_index)), ("match", json_string(matched)), ("script", candidate.clone())]));
                }
            }
        }
        candidate_records.push(json_array(candidates));
        let mut fields = match reference { Obj(fields) => fields, _ => crate::JsonObject::new() };
        fields.insert("resolution".into(), resolution);
        fields.insert("captured_candidates".into(), candidate_records.last().cloned().unwrap_or(Arr(Vec::new())));
        fields.insert("execution".into(), json_string("unknown"));
        normalized_imports.push(Obj(fields));
    }
    let manifest_bytes = fs::read(&manifest_path).map_err(|error| fail(OP, format!("Cannot read manifest: {error}")))?;
    let manifest_identity = captured_manifest_identity(&manifest, &manifest_file);
    let normalized = json_obj(vec![
        ("manifest", manifest_identity),
        ("source", json_obj(vec![
            ("path", get(&source_file, "path").clone()), ("sha256", get(&source_file, "sha256").clone()), ("bytes", get(&source_file, "bytes").clone()),
            ("script_index", json_num(index)), ("script", script),
        ])),
        ("importer", json_obj(vec![("url", json_string(&importer)), ("basis", json_string(if importer_was_selected { "caller-selected" } else { "reported-source-url" }))])),
        ("import_map", if import_map_value.is_some() { json_obj(vec![("path", get(&import_map_file, "path").clone()), ("sha256", get(&import_map_file, "sha256").clone()), ("bytes", get(&import_map_file, "bytes").clone()), ("base_url", json_string(&import_map_base))]) } else { Null }),
        ("parser", json_obj(vec![("state", json_string(&parser_state)), ("diagnostics", json_array(diagnostics.iter().map(|item| json_string(item)).collect())), ("location_units", json_string("UTF-16 offsets and columns; one-based lines"))])),
        ("engine", if raw_resolutions.is_empty() { Null } else { json_obj(vec![("id", json_string("native-url-resolution")), ("version", json_string("1"))]) }),
        ("imports", json_array(normalized_imports)),
        ("diagnostics", json_array(Vec::new())),
        ("limitations", json_array(WEB_MODULE_LIMITATIONS.iter().map(|item| json_string(item)).collect())),
    ]);
    let limitations: Vec<String> = WEB_MODULE_LIMITATIONS.iter().map(|item| item.to_string()).collect();
    let mut parameters = crate::JsonObject::new();
    parameters.insert("manifest_path".into(), json_string(&manifest_path));
    parameters.insert("script_index".into(), json_num(index));
    if importer_was_selected {
        parameters.insert("importer_url".into(), json_string(&importer));
    }
    if import_map_value.is_some() {
        parameters.insert("import_map".into(), import_map_file);
    }
    let source_sha = get(&source_file, "sha256").text().unwrap_or("").to_string();
    let source_name = std::path::Path::new(&source_path).file_name().and_then(|item| item.to_str()).unwrap_or("artifact").to_string();
    let evidence_links = match get(&manifest, "source_evidence_id").text().ok() {
        Some(id) if !id.is_empty() => json_array(vec![json_string(id)]),
        _ => json_array(Vec::new()),
    };
    let identity = json_obj(vec![
        ("kind", json_string("file")),
        ("sha256", json_string(&source_sha)),
        ("selection", Null),
        ("format", json_string("file")),
        ("architecture", Null),
    ]);
    let subject = json_obj(vec![
        ("identity", identity),
        ("name", json_string(&source_name)),
        ("local_path", json_string(&source_path)),
    ]);
    let provider = json_obj(vec![
        ("id", json_string("rea-web-module-trace")),
        ("name", json_string("REA captured module relationship trace")),
        ("version", json_string("1")),
    ]);
    let limits = json_array(limitations.iter().map(|item| json_string(item)).collect());
    let locations = json_array(vec![
        json_obj(vec![("kind", json_string("artifact-path")), ("path", json_string(&source_path))]),
        json_obj(vec![("kind", json_string("artifact-path")), ("path", json_string(&manifest_path))]),
    ]);
    let _ = manifest_bytes;
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // of the record on one derivation.
    Ok(crate::evidence_bundle::seal_evidence_record(json_obj(vec![
        ("evidence_format", json_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", json_string("rea.analysis")),
        ("operation", json_string(OP)),
        ("parameters", Obj(parameters)),
        ("raw_result", Null),
        ("normalized_result", normalized),
        ("confidence", json_string("derived")),
        ("authority", json_string("historical-reference")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", evidence_links),
    ])))
}

#[derive(Clone)]
struct SourceRecord {
    flat_index: usize,
    section_path: Vec<usize>,
    source_index: usize,
    source: Option<String>,
    root: Option<String>,
    content: Option<String>,
    ignored: bool,
}

#[derive(Clone)]
struct SourceSegment {
    line: u32,
    column: u32,
    source_flat: Option<usize>,
    original_line: u32,
    original_column: u32,
    name: Option<String>,
}

struct DecodedSourceMap {
    sources: Vec<SourceRecord>,
    segments: Vec<SourceSegment>,
    format: &'static str,
    reported_file: Option<String>,
    diagnostics: Vec<String>,
    rows: usize,
    records: usize,
}

#[derive(Clone, Copy)]
struct SourceMapLimits {
    map_bytes: usize,
    output_bytes: usize,
    decoded_rows: usize,
    decoded_segments: usize,
    decoded_records: usize,
    section_depth: usize,
}

fn source_map_limits(value: &Json) -> std::result::Result<SourceMapLimits, String> {
    let defaults = SourceMapLimits { map_bytes: 8 * 1024 * 1024, output_bytes: 32 * 1024 * 1024, decoded_rows: 262_144, decoded_segments: 262_144, decoded_records: 262_144, section_depth: 64 };
    let map_value = if matches!(value, Null) { None } else { Some(object(value)?) };
    let pick = |key: &str, fallback: usize| -> std::result::Result<usize, String> {
        let Some(map) = map_value else { return Ok(fallback) };
        let Some(value) = map.get(key) else { return Ok(fallback) };
        let number = number_u64(value).ok_or_else(|| format!("source_map_limits.{key} must be a positive integer"))?;
        if number == 0 || number > usize::MAX as u64 { return Err(format!("source_map_limits.{key} is outside the supported range")); }
        Ok(number as usize)
    };
    Ok(SourceMapLimits {
        map_bytes: pick("map_bytes", defaults.map_bytes)?,
        output_bytes: pick("output_bytes", defaults.output_bytes)?,
        decoded_rows: pick("decoded_rows", defaults.decoded_rows)?,
        decoded_segments: pick("decoded_segments", defaults.decoded_segments)?,
        decoded_records: pick("decoded_records", defaults.decoded_records)?,
        section_depth: pick("section_depth", defaults.section_depth)?,
    })
}

fn json_usize(value: Option<&Json>, label: &str) -> std::result::Result<usize, String> {
    let number = value.and_then(number_u64).ok_or_else(|| format!("{label} must be a non-negative integer"))?;
    usize::try_from(number).map_err(|_| format!("{label} is too large"))
}

fn json_string_list(value: Option<&Json>, label: &str) -> std::result::Result<Vec<Option<String>>, String> {
    match value {
        None | Some(Null) => Ok(Vec::new()),
        Some(Arr(items)) => items.iter().map(|item| match item { Str(text) => Ok(Some(text.clone())), Null => Ok(None), _ => Err(format!("{label} entries must be text or null")) }).collect(),
        Some(_) => Err(format!("{label} must be an array")),
    }
}

fn source_map_decode(value: &Json, section_path: &[usize], base_line: u32, base_column: u32, depth: usize, limits: SourceMapLimits, out: &mut DecodedSourceMap, deadline: Instant) -> std::result::Result<(), String> {
    if Instant::now() >= deadline { return Err("source-map decode deadlineExpired".into()); }
    if depth > limits.section_depth { return Err("source map section depth exceeds the selected limit".into()); }
    let map = object(value).map_err(|_| "source map is not an object")?;
    match map.get("version") { Some(Num(number)) if number == "3" => {}, Some(Num(number)) => return Err(format!("source map version {number} is not 3")), Some(_) => return Err("source map version is not 3".into()), None => return Err("source map has no version".into()) }
    if let Some(Arr(sections)) = map.get("sections") {
        out.format = "indexed";
        let mut previous = None;
        out.records += sections.len();
        if out.records > limits.decoded_records { return Err("source-map decoded record limit exceeded".into()); }
        for (index, section) in sections.iter().enumerate() {
            let section_map = object(section).map_err(|_| "source map section is not an object")?;
            let offset = object(section_map.get("offset").ok_or("source map section offset is required")?).map_err(|_| "source map section offset is not an object")?;
            let line = u32::try_from(json_usize(offset.get("line"), "source map section line")?).map_err(|_| "source map section line overflows")?;
            let column = u32::try_from(json_usize(offset.get("column"), "source map section column")?).map_err(|_| "source map section column overflows")?;
            if previous.is_some_and(|last| (line, column) <= last) { return Err("source map sections are not sorted or overlap".into()); }
            previous = Some((line, column));
            let mut nested_path = section_path.to_vec(); nested_path.push(index);
            if let Some(url) = section_map.get("url") {
                if let Ok(url) = url.text() { out.diagnostics.push(format!("External source-map section URL {url} was not fetched.")); }
                continue;
            }
            let nested = section_map.get("map").ok_or("source map section has no map")?;
            let global_line = base_line.checked_add(line).ok_or("source map section line overflows")?;
            let global_col = if line == 0 { base_column.checked_add(column).ok_or("source map section column overflows")? } else { column };
            source_map_decode(nested, &nested_path, global_line, global_col, depth + 1, limits, out, deadline)?;
        }
        return Ok(());
    }
    let source_names = json_string_list(map.get("sources"), "source map sources")?;
    let name_list = match map.get("names") { None | Some(Null) => Vec::new(), Some(Arr(items)) => items.iter().map(|item| item.text().map(str::to_string)).collect::<std::result::Result<Vec<_>, _>>()?, Some(_) => return Err("source map names is not a list".into()) };
    let contents = match map.get("sourcesContent") { None | Some(Null) => Vec::new(), Some(Arr(items)) => items.iter().map(|item| match item { Str(text) => Ok::<Option<String>, String>(Some(text.clone())), Null => Ok(None), _ => Err("source map sourcesContent entries must be text or null".into()) }).collect::<std::result::Result<Vec<_>, _>>()?, Some(_) => return Err("source map sourcesContent is not a list".into()) };
    let root = map.get("sourceRoot").and_then(|item| item.text().ok()).map(str::to_string);
    let ignored_list = map.get("ignoreList").or_else(|| map.get("x_google_ignoreList"));
    let ignored: BTreeSet<usize> = match ignored_list {
        Some(Arr(items)) => items.iter().filter_map(number_u64).filter_map(|value| usize::try_from(value).ok()).collect(),
        _ => BTreeSet::new(),
    };
    let mut flat_for_local = Vec::with_capacity(source_names.len());
    for (index, source) in source_names.iter().enumerate() {
        if out.sources.len() >= limits.decoded_records { return Err("source-map decoded record limit exceeded".into()); }
        let content = contents.get(index).cloned().unwrap_or(None);
        out.records += 1;
        out.sources.push(SourceRecord {
            flat_index: out.sources.len(), section_path: section_path.to_vec(), source_index: index, source: source.clone(), root: root.clone(), content,
            ignored: ignored.contains(&index),
        });
        flat_for_local.push(out.sources.len() - 1);
    }
    let mapping = map.get("mappings").and_then(|item| item.text().ok()).ok_or("source map mappings is not text")?;
    let mut source_acc = 0i32; let mut original_line_acc = 0i32; let mut original_column_acc = 0i32; let mut name_acc = 0i32;
    for (line_index, row) in mapping.split(';').enumerate() {
        if Instant::now() >= deadline { return Err("source-map decode deadlineExpired".into()); }
        if line_index >= limits.decoded_rows { return Err("source-map generated-row limit exceeded".into()); }
        out.rows += 1;
        let global_line = base_line.checked_add(u32::try_from(line_index).map_err(|_| "source-map generated line overflows")?).ok_or("source-map generated line overflows")?;
        let mut generated_column = 0i32;
        if row.is_empty() { continue; }
        for encoded in row.split(',') {
            if out.segments.len() >= limits.decoded_segments || out.records >= limits.decoded_records { return Err("source-map decoded segment/record limit exceeded".into()); }
            if encoded.is_empty() { continue; }
            let fields = decode_vlq(encoded)?;
            if !matches!(fields.len(), 1 | 4 | 5) { return Err("source map segment must contain 1, 4, or 5 fields".into()); }
            generated_column = generated_column.checked_add(fields[0]).ok_or("source map generated column overflows")?;
            if generated_column < 0 { return Err("source map generated coordinate became negative".into()); }
            let global_column = u32::try_from(generated_column).map_err(|_| "source map generated column overflows")?.checked_add(if line_index == 0 { base_column } else { 0 }).ok_or("source map generated column overflows")?;
            let (source_flat, original_line, original_column, name) = if fields.len() >= 4 {
                source_acc = source_acc.checked_add(fields[1]).ok_or("source map source index overflows")?;
                original_line_acc = original_line_acc.checked_add(fields[2]).ok_or("source map original line overflows")?;
                original_column_acc = original_column_acc.checked_add(fields[3]).ok_or("source map original column overflows")?;
                if fields.len() == 5 { name_acc = name_acc.checked_add(fields[4]).ok_or("source map name index overflows")?; }
                if source_acc < 0 || original_line_acc < 0 || original_column_acc < 0 { return Err("source map original coordinate became negative".into()); }
                let source_index = source_acc as usize;
                let flat = *flat_for_local.get(source_index).ok_or("source map segment references a missing source")?;
                let name = if fields.len() == 5 && name_acc >= 0 { name_list.get(name_acc as usize).cloned() } else { None };
                (Some(flat), original_line_acc as u32, original_column_acc as u32, name)
            } else { (None, 0, 0, None) };
            out.segments.push(SourceSegment { line: global_line, column: global_column, source_flat, original_line, original_column, name });
            out.records += 1;
        }
    }
    Ok(())
}

fn decode_vlq(text: &str) -> std::result::Result<Vec<i32>, String> {
    fn digit(b: u8) -> Option<u32> { match b { b'A'..=b'Z' => Some((b-b'A') as u32), b'a'..=b'z' => Some((b-b'a') as u32 + 26), b'0'..=b'9' => Some((b-b'0') as u32 + 52), b'+' => Some(62), b'/' => Some(63), _ => None } }
    let bytes = text.as_bytes(); let mut at = 0usize; let mut values = Vec::new();
    while at < bytes.len() {
        let mut acc = 0u64; let mut shift = 0u32;
        loop {
            let b = *bytes.get(at).ok_or("source map VLQ ended inside a value")?;
            let part = digit(b).ok_or("source map VLQ contains a non-base64 digit")?; at += 1;
            acc |= ((part & 31) as u64).checked_shl(shift).ok_or("source map VLQ value overflows")?;
            shift += 5;
            if part & 32 == 0 { break; }
            if shift > 35 { return Err("source map VLQ value is too wide".into()); }
        }
        let negative = acc & 1 != 0;
        let magnitude = i32::try_from(acc >> 1).map_err(|_| "source map VLQ value overflows")?;
        values.push(if negative { magnitude.checked_neg().ok_or("source map VLQ value overflows")? } else { magnitude });
        if values.len() > 5 { return Err("source map segment has more than 5 fields".into()); }
    }
    Ok(values)
}

fn utf16_position_offset(source: &str, line: u64, column: u64, label: &str) -> std::result::Result<usize, String> {
    if line == 0 { return Err(format!("{label}.line must be positive")); }
    let mut current_line = 1u64;
    let mut line_start = 0usize;
    while current_line < line {
        let next = source.get(line_start..).and_then(|tail| tail.find('\n')).ok_or_else(|| format!("{label}.line {line} is outside the selected source"))?;
        line_start += next + 1;
        current_line += 1;
    }
    let remaining = &source[line_start..];
    let end = remaining.find('\n').map(|index| line_start + index).unwrap_or(source.len());
    let line_text = source.get(line_start..end).unwrap_or("").trim_end_matches('\r');
    let line_units = line_text.encode_utf16().count();
    if column as usize > line_units { return Err(format!("{label}.column {column} exceeds line {line} length {line_units}")); }
    Ok(source[..line_start].encode_utf16().count() + column as usize)
}

fn content_position(source: Option<&str>, line: u32, column: u32) -> Json {
    let Some(source) = source else {
        return json_obj(vec![("line", json_num(line as u64 + 1)), ("column", json_num(column)), ("offset", Null), ("content_position", json_string("content-unavailable"))]);
    };
    match utf16_position_offset(source, line as u64 + 1, column as u64, "original_position") {
        Ok(offset) => json_obj(vec![("line", json_num(line as u64 + 1)), ("column", json_num(column)), ("offset", json_num(offset)), ("content_position", json_string("verified-in-embedded-text"))]),
        Err(_) => json_obj(vec![("line", json_num(line as u64 + 1)), ("column", json_num(column)), ("offset", Null), ("content_position", json_string("outside-embedded-text"))]),
    }
}

fn source_map_resolved_url(map_url: &str, root: Option<&str>, source: Option<&str>) -> Option<String> {
    let source = source?;
    if source.starts_with("//") { return resolve_url(map_url, source); }
    if source.split_once(':').is_some_and(|(scheme, _)| !scheme.is_empty() && scheme.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))) { return Some(source.into()); }
    let joined = match root.filter(|root| !root.is_empty()) {
        None => source.to_string(),
        Some(root) if root.ends_with('/') => format!("{root}{source}"),
        Some(root) => format!("{root}/{source}"),
    };
    resolve_url(map_url, &joined).or_else(|| if joined.contains("://") { Some(joined) } else { None })
}

const SOURCE_MAP_LIMITATIONS: &[&str] = &[
    "The source/map pairing and source-map URL context are caller-selected. Deployment authenticity and execution remain unknown.",
    "Capture metadata and its Evidence reference are historical context; this trace independently verifies only the selected manifest, script and map bytes.",
    "Source names and sourceRoot are reported declarations. Resolution uses the selected map URL context; no original source is fetched or executed.",
    "Embedded source hashes identify the UTF-8 encoding of decoded sourcesContent text, not an independently retained original file. Missing or out-of-range original content positions remain explicit.",
    "Lookup returns all segments at the greatest generated position not greater than the selected point, including earlier lines and generated-only segments. A mapped point does not establish an executed range or UI causality.",
    "Regular maps and inline indexed sections are supported. External section URLs are reported but not fetched.",
];

pub fn trace_web_source_location(args: &Json) -> std::result::Result<Json, String> {
    const OP: &str = "trace_web_source_location";
    strict_keys(args, &["manifest_path", "script_index", "source_map", "generated_position"], &["source_map_limits", "decode_timeout_ms", "detail", "view"])?;
    let manifest_path = absolute_path(args, "manifest_path")?;
    let index = number_u64(args.get("script_index")?).ok_or("script_index must be a non-negative integer")? as usize;
    let map_choice = required_object(args, "source_map")?;
    strict_keys(map_choice, &["path", "url"], &[])?;
    let map_path = absolute_path(map_choice, "path")?;
    let map_url = required_text(map_choice, "url")?;
    if map_url.is_empty() { return Err(fail(OP, "source_map.url must not be empty")); }
    let generated = required_object(args, "generated_position")?;
    let line = number_u64(generated.get("line")?).ok_or("generated_position.line must be a positive integer")?;
    let column = number_u64(generated.get("column")?).ok_or("generated_position.column must be a non-negative integer")?;
    if line == 0 { return Err("generated_position.line must be a positive integer".into()); }
    if let Some(detail) = optional_text(args, "detail")? { if !matches!(detail.as_str(), "summary" | "complete") { return Err("detail must be summary or complete".into()); } }
    let limits = source_map_limits(get(args, "source_map_limits"))?;
    let decode_ms = number_u64(get(args, "decode_timeout_ms")).unwrap_or(SOURCE_MAP_DEFAULT_MS);
    let manifest = read_json_file(&manifest_path, OP)?;
    let (script, manifest_file, source_path, source_text, _source_bytes, source_file) = exported_source(&manifest_path, &manifest, index, OP)?;
    let generated_offset = utf16_position_offset(&source_text, line, column, "generated_position")?;
    let map_meta = fs::metadata(&map_path).map_err(|error| fail(OP, format!("Cannot inspect source map: {error}")))?;
    if map_meta.len() > limits.map_bytes as u64 { return Err(fail(OP, format!("source map exceeds {} bytes", limits.map_bytes))); }
    let map_bytes = fs::read(&map_path).map_err(|error| fail(OP, format!("Cannot read source map: {error}")))?;
    let map_text = String::from_utf8(map_bytes.clone()).map_err(|_| fail(OP, "selected source map is not valid UTF-8"))?;
    let digest = crate::cdp_client::sha256_hex(&map_bytes);
    let deadline = Instant::now() + Duration::from_millis(decode_ms);
    let map_json = crate::cdp_client::parse_json(map_text.trim_start_matches('\u{feff}')).map_err(|error| fail(OP, error))?;
    let mut decoded = DecodedSourceMap { sources: Vec::new(), segments: Vec::new(), format: "regular", reported_file: None, diagnostics: Vec::new(), rows: 0, records: 0 };
    source_map_decode(&map_json, &[], 0, 0, 0, limits, &mut decoded, deadline).map_err(|error| fail(OP, error))?;
    decoded.reported_file = get(&map_json, "file").text().ok().map(str::to_string);
    decoded.segments.sort_by_key(|item| (item.line, item.column));
    let requested = (line.saturating_sub(1) as u32, column as u32);
    let matched_position = decoded.segments.iter().filter(|segment| (segment.line, segment.column) <= requested).map(|segment| (segment.line, segment.column)).max();
    let matches = decoded.segments.iter().filter(|segment| Some((segment.line, segment.column)) == matched_position).map(|segment| {
        let Some(flat) = segment.source_flat else { return json_obj(vec![("state", json_string("generated-only"))]); };
        let source = decoded.sources.get(flat);
        let source_text = source.and_then(|source| source.content.as_deref());
        let original_position = content_position(source_text, segment.original_line, segment.original_column);
        let source_name = source.and_then(|source| source.source.as_deref());
        let root = source.and_then(|source| source.root.as_deref());
        let resolved = source_map_resolved_url(&map_url, root, source_name);
        let content = if let Some(text) = source_text {
            json_obj(vec![("state", json_string("embedded")), ("text", json_string(text)), ("utf8_sha256", json_string(&crate::cdp_client::sha256_hex(text.as_bytes()))), ("utf8_bytes", json_num(text.len())), ("representation", json_string("UTF-8 encoding of decoded sourcesContent text"))])
        } else { json_obj(vec![("state", json_string("unavailable")), ("reason", json_string("sourcesContent-not-retained"))]) };
        json_obj(vec![
            ("state", json_string("mapped")),
            ("flattened_source_index", json_num(source.map(|item| item.flat_index).unwrap_or(flat))),
            ("section_path", json_array(source.map(|item| item.section_path.iter().map(|value| json_num(*value)).collect()).unwrap_or_default())),
            ("source_index", json_num(source.map(|item| item.source_index).unwrap_or(0))),
            ("reported_source", source_name.map(json_string).unwrap_or(Null)),
            ("reported_source_root", root.map(json_string).unwrap_or(Null)),
            ("resolved_url", resolved.map(|url| json_string(&url)).unwrap_or(Null)),
            ("ignored", Bool(source.is_some_and(|item| item.ignored))),
            ("content", content),
            ("original_position", original_position),
            ("name", segment.name.as_deref().map(json_string).unwrap_or(Null)),
        ])
    }).collect::<Vec<_>>();
    let matched = matched_position.map(|(line, column)| json_obj(vec![("line", json_num(line as u64 + 1)), ("column", json_num(column))])).unwrap_or(Null);
    let runtime = json_obj(vec![("id", json_string("native-rust")), ("version", json_string("2021")), ("process_memory_limit_bytes", Null)]);
    let engine = json_obj(vec![("id", json_string("native-source-map-decoder")), ("version", json_string("1"))]);
    let mut limitations = SOURCE_MAP_LIMITATIONS.iter().map(|item| (*item).to_string()).collect::<Vec<_>>();
    limitations.push(format!("Native source-map decoding used a {decode_ms} ms deadline and the selected per-call byte, row, segment, record, and section budgets."));
    let normalized = json_obj(vec![
        ("source_map_sha256", json_string(&digest)),
        ("url_context", json_string(&map_url)),
        ("engine", engine),
        ("runtime", runtime),
        ("format", json_string(decoded.format)),
        ("reported_file", decoded.reported_file.as_deref().map(json_string).unwrap_or(Null)),
        ("lookup", json_obj(vec![
            ("requested", json_obj(vec![("line", json_num(line)), ("column", json_num(column))])),
            ("matched_generated_position", matched),
            ("semantics", json_string("greatest generated position <= requested, across lines; all equal-position segments")),
            ("location_units", json_string("one-based lines; zero-based UTF-16 columns")),
        ])),
        ("matches", json_array(matches)),
        ("diagnostics", json_array(decoded.diagnostics.into_iter().map(|item| json_string(&item)).collect())),
        ("manifest", captured_manifest_identity(&manifest, &manifest_file)),
        ("source", json_obj(vec![("path", get(&source_file, "path").clone()), ("sha256", get(&source_file, "sha256").clone()), ("bytes", get(&source_file, "bytes").clone()), ("script_index", json_num(index)), ("script", script)])),
        ("source_map", json_obj(vec![("path", json_string(&map_path)), ("sha256", json_string(&digest)), ("bytes", json_num(map_bytes.len())), ("url", json_string(&map_url)), ("association", json_string("caller-selected"))])),
        ("generated_offset", json_num(source_text.encode_utf16().take(0).count() + source_text.get(..generated_offset).unwrap_or("").encode_utf16().count())),
        ("source_authenticity", json_string("unknown")),
        ("execution", json_string("unknown")),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
    ]);
    let _ = source_path;
    let parameters = match args { Obj(fields) => Obj(fields.clone()), _ => json_obj(Vec::new()) };
    Ok(envelope(OP, parameters, normalized, limitations, Vec::new()))
}

fn resolve_application_evidence(application: &Json) -> std::result::Result<Json, String> {
    let map = object(application).map_err(|_| "application must be an Evidence object or {evidence_id}")?;
    if !map.contains_key("evidence_id") && map.contains_key("semantic_graph") {
        let graph = required_object(application, "semantic_graph")?;
        let _ = required_text(graph, "graph_id")?;
        for key in ["nodes", "relations", "unknowns", "fingerprints"] { let _ = graph.get(key)?.array()?; }
        let digest = format!("ev_{}", crate::evidence_bundle::digest_json(application)?);
        return Ok(json_obj(vec![
            ("operation", json_string("analyze_javascript_application")),
            ("evidence_id", json_string(&digest)),
            ("normalized_result", application.clone()),
            ("evidence_source", json_string("caller-supplied-analysis-result")),
        ]));
    }
    let evidence_id = map.get("evidence_id").and_then(|item| item.text().ok()).ok_or("application.evidence_id is required")?;
    let evidence = if map.contains_key("normalized_result") { application.clone() }
        else { crate::cdp_client::recall_evidence(evidence_id).map_err(|error| format!("application: {error}"))? };
    if get(&evidence, "normalized_result") == &Null { return Err("application Evidence has no normalized_result".into()); }
    if !application_evidence_authentic(&evidence) {
        return Err(format!("Evidence semantic identifier does not match its record: {evidence_id}"));
    }
    Ok(evidence)
}

fn application_evidence_authentic(evidence: &Json) -> bool {
    let Some(id) = get(evidence, "evidence_id").text().ok() else { return false };
    // The identifier is the canonical digest of the record's semantic fields.
    // Recomputing it in any other field order refuses every well-formed
    // record, so both sides derive it with the same function.
    crate::evidence_bundle::evidence_id(evidence) == id
}

fn trace_subject(evidence: &Json) -> Json {
    let result = get(evidence, "normalized_result");
    let root = get(result, "root_artifact_sha256").text().unwrap_or("");
    let observed = get(get(result, "graph"), "nodes").array().ok().is_some_and(|nodes| nodes.iter().any(|node| {
        get(node, "kind").text().ok() == Some("artifact")
            && get(get(node, "identity"), "strategy").text().ok() == Some("content-digest")
            && get(get(node, "identity"), "sha256").text().ok() == Some(root)
            && get(node, "observations").array().ok().is_some_and(|items| items.iter().any(|item| {
                get(get(get(item, "evidence"), "extractor"), "operation").text().ok() == Some("inventory-root")
            }))
    }));
    let subject = get(evidence, "subject");
    if observed && get(get(subject, "identity"), "kind").text().ok() == Some("file") {
        subject.clone()
    } else {
        json_obj(vec![
            ("identity", json_obj(vec![("kind", json_string("unknown")), ("reason", json_string("derived-from-linked-evidence"))])),
            ("name", Null),
            ("local_path", Null),
        ])
    }
}

fn workflow_trace_evidence(subject: Json, parameters: Json, normalized: Json, limitations: &[String]) -> std::result::Result<Json, String> {
    let provider = json_obj(vec![
        ("id", json_string("rea-javascript-application-workflows")),
        ("name", json_string("REA JavaScript application workflows")),
        ("version", json_string("1")),
    ]);
    let limits = json_array(limitations.iter().map(|item| json_string(item)).collect());
    let links = get(&normalized, "evidence_links").clone();
    let record = json_obj(vec![
        ("evidence_format", json_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", json_string("rea.javascript-semantic-trace")),
        ("operation", json_string("trace_javascript_semantics")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized),
        ("confidence", json_string("inferred")),
        ("authority", json_string("analyst-inference")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", json_array(Vec::new())),
        ("evidence_links", links),
    ]);
    if !matches!(&record, Obj(_)) { return Err("the traced semantic record is not an object".into()); }
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // of the record on one derivation, and the sealed record publishes its
    // identifier first.
    Ok(crate::evidence_bundle::seal_evidence_record(record))
}
fn scalar_equal(left: &Json, right: &Json) -> bool {
    match (left, right) {
        (Str(a), Str(b)) => a == b,
        (Bool(a), Bool(b)) => a == b,
        (Null, Null) => true,
        (Num(a), Num(b)) => a.parse::<f64>().ok() == b.parse::<f64>().ok(),
        _ => false,
    }
}

fn value_at<'a>(value: &'a Json, key: &str) -> Option<&'a Json> { value.get(key).ok() }

fn node_matches_seed(node: &Json, seed: &Json, fingerprint_nodes: &BTreeSet<String>, object_unknowns: &BTreeSet<String>) -> bool {
    let kind = get(seed, "kind").text().unwrap_or("");
    let node_kind = get(node, "kind").text().unwrap_or("");
    let node_id = get(node, "node_id").text().unwrap_or("");
    let properties = get(node, "properties");
    match kind {
        "semantic-node" => get(seed, "node_id").text().ok() == Some(node_id),
        "application-node" => get(node, "application_node_ids").array().is_ok_and(|items| items.iter().any(|item| item.text().ok() == get(seed, "node_id").text().ok())),
        "function" => fingerprint_nodes.contains(node_id),
        "literal" => {
            let value = get(seed, "value");
            let has = |key: &str| object(properties).is_ok_and(|fields| fields.contains_key(key));
            (node_kind == "literal" && has("value") && scalar_equal(get(properties, "value"), value))
                || (node_kind == "expression" && has("literal_argument_value") && scalar_equal(get(properties, "literal_argument_value"), value))
                || (node_kind == "call" && has("literal_argument_value") && scalar_equal(get(properties, "literal_argument_value"), value))
        }
        "property" => {
            let name = get(seed, "name").text().unwrap_or("");
            (node_kind == "property-slot" && get(properties, "name").text().ok() == Some(name))
                || (node_kind == "expression" && {
                    let unresolved = get(properties, "property_slot_resolution").text().ok() == Some("unresolved") || object_unknowns.contains(node_id);
                    let last = get(properties, "property_path").array().ok().and_then(|path| path.last()).and_then(|item| item.text().ok());
                    unresolved && last == Some(name)
                })
        }
        "endpoint" => matches!(node_kind, "request" | "response") && get(properties, "endpoint").text().ok() == get(seed, "value").text().ok(),
        "event" => matches!(node_kind, "event" | "listener") && get(properties, "event_name").text().ok() == get(seed, "name").text().ok(),
        "boundary-field" => node_kind == "boundary" && get(properties, "field").text().ok() == get(seed, "field").text().ok(),
        _ => false,
    }
}

fn ownership_relation(relation: &str) -> bool {
    matches!(relation, "acquires" | "aggregates" | "awaits" | "chains" | "connects-stdio" | "creates-promise" | "detaches-task" | "owns" | "releases" | "returns-task" | "spawns")
}

fn semantic_direction_allows(direction: &str, relation: &str) -> bool {
    if direction == "callers" { relation == "calls" } else if direction == "ownership" { ownership_relation(relation) } else { true }
}

fn unique_sorted_strings<I: IntoIterator<Item = String>>(items: I) -> Vec<String> {
    let mut items: Vec<String> = items.into_iter().collect();
    items.sort(); items.dedup(); items
}

pub fn trace_javascript_semantics(args: &Json) -> std::result::Result<Json, String> {
    strict_keys(args, &["application", "query"], &[])?;
    let evidence = resolve_application_evidence(args.get("application")?)?;
    if get(&evidence, "operation").text().ok() != Some("analyze_javascript_application") {
        return Err("application Evidence must be produced by analyze_javascript_application".into());
    }
    let application_id = required_text(&evidence, "evidence_id")?;
    let result = evidence.get("normalized_result")?;
    let graph = required_object(result, "semantic_graph")?;
    let graph_id = required_text(graph, "graph_id")?;
    let nodes = graph.get("nodes")?.array()?;
    let relations = graph.get("relations")?.array()?;
    let unknowns = graph.get("unknowns")?.array()?;
    let fingerprints = graph.get("fingerprints")?.array()?;
    let query = required_object(args, "query")?;
    strict_keys(query, &["seed", "direction"], &["allowed_relations", "include_ambiguous_dynamic_edges", "expected"])?;
    let seed = required_object(query, "seed")?.clone();
    let direction = required_text(query, "direction")?;
    if !matches!(direction.as_str(), "backward-provenance" | "forward-influence" | "callers" | "ownership") { return Err("query.direction is not a supported semantic traversal direction".into()); }
    let seed_kind = required_text(&seed, "kind")?;
    let _seed_fields = object(&seed)?;
    match seed_kind.as_str() {
        "semantic-node" | "application-node" => { let _ = required_text(&seed, "node_id")?; }
        "function" => { let _ = required_text(&seed, "fingerprint_sha256")?; }
        "literal" => { let _ = seed.get("value")?; }
        "property" | "event" => { let _ = required_text(&seed, "name")?; }
        "endpoint" => { let _ = seed.get("value")?.text()?; }
        "boundary-field" => { let _ = required_text(&seed, "field")?; }
        _ => return Err(format!("unsupported semantic seed kind {seed_kind}")),
    }
    if let Some(Arr(allowed)) = match query { Obj(fields) => fields.get("allowed_relations"), _ => None } {
        if allowed.is_empty() { return Err("query.allowed_relations must not be empty".into()); }
        for item in allowed { item.text()?; }
    } else if !matches!(get(query, "allowed_relations"), Null) { return Err("query.allowed_relations must be an array".into()); }
    let include_ambiguous = optional_bool(query, "include_ambiguous_dynamic_edges").unwrap_or(false);
    let expected = match get(query, "expected") { Null => Null, value => {
        strict_keys(value, &["role", "classes"], &[])?;
        if !matches!(required_text(value, "role")?.as_str(), "source" | "sink") { return Err("query.expected.role must be source or sink".into()); }
        if value.get("classes")?.array()?.is_empty() { return Err("query.expected.classes must not be empty".into()); }
        value.clone()
    }};
    let allowed = match get(query, "allowed_relations") { Arr(items) => Some(items.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect::<BTreeSet<_>>()), _ => None };
    let fingerprint_nodes: BTreeSet<String> = if seed_kind == "function" {
        fingerprints.iter().filter(|item| get(item, "fingerprint_sha256").text().ok() == get(&seed, "fingerprint_sha256").text().ok()).filter_map(|item| get(item, "function_node_id").text().ok().map(str::to_string)).collect()
    } else { BTreeSet::new() };
    let object_unknowns: BTreeSet<String> = if seed_kind == "property" {
        unknowns.iter().filter(|item| get(item, "family").text().ok() == Some("object-flow")).filter_map(|item| get(item, "node_id").text().ok().map(str::to_string)).collect()
    } else { BTreeSet::new() };
    let mut seed_node_ids: Vec<String> = nodes.iter().filter(|node| node_matches_seed(node, &seed, &fingerprint_nodes, &object_unknowns)).filter_map(|node| get(node, "node_id").text().ok().map(str::to_string)).collect();
    seed_node_ids.sort();
    let mut adjacency: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for (index, relation) in relations.iter().enumerate() {
        let relation_kind = get(relation, "relation").text().unwrap_or("");
        if allowed.as_ref().is_some_and(|items| !items.contains(relation_kind)) { continue; }
        if get(relation, "resolution").text().ok() == Some("candidate") && !include_ambiguous { continue; }
        let source = get(relation, "source_node_id").text().unwrap_or("").to_string();
        let target = get(relation, "target_node_id").text().unwrap_or("").to_string();
        match direction.as_str() {
            "callers" if relation_kind == "calls" => adjacency.entry(target).or_default().push((index, source)),
            "ownership" if ownership_relation(relation_kind) => {
                adjacency.entry(source.clone()).or_default().push((index, target.clone()));
                adjacency.entry(target).or_default().push((index, source));
            }
            "backward-provenance" => adjacency.entry(target).or_default().push((index, source)),
            "forward-influence" => adjacency.entry(source).or_default().push((index, target)),
            _ => {}
        }
    }
    let node_by_id: BTreeMap<String, &Json> = nodes.iter().filter_map(|node| get(node, "node_id").text().ok().map(|id| (id.to_string(), node))).collect();
    let mut reached: BTreeSet<String> = seed_node_ids.iter().cloned().collect();
    let mut relation_ids: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<String> = seed_node_ids.iter().cloned().collect();
    let mut owner_functions = BTreeSet::new(); let mut modules = BTreeSet::new();
    let retain_owner = |id: &str, functions: &mut BTreeSet<String>, modules: &mut BTreeSet<String>| {
        if let Some(node) = node_by_id.get(id) {
            let kind = get(node, "kind").text().unwrap_or("");
            if kind == "function" { functions.insert(id.to_string()); }
            else if let Some(function) = get(node, "function_node_id").text().ok() { functions.insert(function.to_string()); }
            if let Some(module) = get(get(node, "identity"), "module_path").text().ok() { modules.insert(module.to_string()); }
        }
    };
    for id in &seed_node_ids { retain_owner(id, &mut owner_functions, &mut modules); }
    while let Some(current) = queue.pop_front() {
        if let Some(entries) = adjacency.get(&current) {
            for (relation_index, next) in entries {
                relation_ids.insert(*relation_index);
                if reached.insert(next.clone()) { retain_owner(next, &mut owner_functions, &mut modules); queue.push_back(next.clone()); }
            }
        }
    }
    let retained_nodes: Vec<Json> = nodes.iter().filter(|node| get(node, "node_id").text().ok().is_some_and(|id| reached.contains(id))).cloned().collect();
    let retained_relations: Vec<Json> = relations.iter().enumerate().filter(|(index, _)| relation_ids.contains(index)).map(|(_, relation)| relation.clone()).collect();
    let relevant_unknowns: Vec<Json> = unknowns.iter().filter(|unknown| {
        let node_id = get(unknown, "node_id").text().ok();
        let node_relevant = node_id.is_none() || node_id.is_some_and(|id| reached.contains(id));
        node_relevant && get(unknown, "relation_kinds").array().is_ok_and(|kinds| kinds.iter().any(|kind| kind.text().ok().is_some_and(|relation| semantic_direction_allows(&direction, relation) && allowed.as_ref().is_none_or(|set| set.contains(relation)))))
    }).cloned().collect();
    let mut candidate_relations = 0usize;
    for relation in relations {
        if get(relation, "resolution").text().ok() != Some("candidate") { continue; }
        let kind = get(relation, "relation").text().unwrap_or("");
        if allowed.as_ref().is_some_and(|set| !set.contains(kind)) { continue; }
        let source = get(relation, "source_node_id").text().unwrap_or("");
        let target = get(relation, "target_node_id").text().unwrap_or("");
        if (direction == "callers" && kind == "calls" && reached.contains(target))
            || (direction == "ownership" && ownership_relation(kind) && (reached.contains(source) || reached.contains(target)))
            || (direction == "backward-provenance" && reached.contains(target))
            || (direction == "forward-influence" && reached.contains(source)) { candidate_relations += 1; }
    }
    let expected_matches = if expected == Null { Vec::new() } else {
        let classes: BTreeSet<String> = get(&expected, "classes").array()?.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect();
        let role = get(&expected, "role").text()?;
        let connected: BTreeSet<String> = retained_relations.iter().filter_map(|relation| get(relation, if role == "source" { "target_node_id" } else { "source_node_id" }).text().ok().map(str::to_string)).collect();
        retained_nodes.iter().filter(|node| classes.contains(get(node, "kind").text().unwrap_or("")) && !connected.contains(get(node, "node_id").text().unwrap_or(""))).filter_map(|node| get(node, "node_id").text().ok().map(str::to_string)).collect()
    };
    let mut context_ids = BTreeSet::new();
    for value in retained_nodes.iter().chain(retained_relations.iter()).chain(relevant_unknowns.iter()) {
        if let Some(id) = get(get(value, "evidence"), "context_id").text().ok() { context_ids.insert(id.to_string()); }
    }
    let contexts = get(graph, "evidence_contexts").array()?.iter().filter(|context| get(context, "context_id").text().ok().is_some_and(|id| context_ids.contains(id))).cloned().collect();
    let graph_limitations = get(graph, "limitations").array().map(|items| items.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default();
    let coverage_status = get(get(graph, "coverage"), "status").text().unwrap_or("partial");
    let truncated = get(get(graph, "coverage"), "truncated") == &Bool(true);
    let coverage = if coverage_status == "unavailable" { "unavailable" } else if !relevant_unknowns.is_empty() || candidate_relations > 0 || coverage_status != "complete" || truncated { "partial" } else { "complete" };
    let status = if coverage == "unavailable" { "unsupported" } else if candidate_relations > 0 { "ambiguous" } else if !relevant_unknowns.is_empty() || truncated { "partial" } else if seed_node_ids.is_empty() || (expected != Null && expected_matches.is_empty()) { if coverage != "complete" { "partial" } else { "no-match" } } else if seed_node_ids.len() > 1 { "ambiguous" } else { "found" };
    let mut limitations = vec!["Semantic graph reachability is a static inference and does not prove runtime execution.".to_string()];
    if get(&evidence, "evidence_source").text().ok() == Some("caller-supplied-analysis-result") {
        limitations.push("The selected analyzer result did not include its original Evidence envelope; source identity is the digest of the caller-provided analysis result.".into());
    }
    limitations.extend(graph_limitations);
    if !relevant_unknowns.is_empty() { limitations.push("Relevant dynamic, unsupported, incomplete, or ambiguous semantics remain unknown.".into()); }
    if candidate_relations > 0 { limitations.push("Candidate relations remain ambiguous and do not establish a resolved semantic path.".into()); }
    let limitations = unique_sorted_strings(limitations);
    let mut query_fields = BTreeMap::new();
    query_fields.insert("seed".into(), seed.clone());
    query_fields.insert("direction".into(), json_string(&direction));
    query_fields.insert("include_ambiguous_dynamic_edges".into(), Bool(include_ambiguous));
    query_fields.insert("expected".into(), expected.clone());
    if let Some(allowed) = &allowed { query_fields.insert("allowed_relations".into(), json_array(allowed.iter().map(|value| json_string(value)).collect())); }
    let query_value = Obj(query_fields.clone().into());
    let mut id_fields = BTreeMap::new(); id_fields.insert("source_graph_id".into(), json_string(&graph_id));
    for (key, value) in query_fields { id_fields.insert(key, value); }
    let query_id = format!("jsrq_{}", crate::cdp_client::sha256_hex(Obj(id_fields.into()).string().as_bytes()));
    let normalized = json_obj(vec![
        ("query_id", json_string(&query_id)),
        ("source_graph_id", json_string(&graph_id)),
        ("seed", seed.clone()),
        ("direction", json_string(&direction)),
        ("status", json_string(status)),
        ("seed_node_ids", json_array(seed_node_ids.iter().map(|id| json_string(id)).collect())),
        ("evidence_contexts", json_array(contexts)),
        ("nodes", json_array(retained_nodes.clone())),
        ("relations", json_array(retained_relations.clone())),
        ("unknowns", json_array(relevant_unknowns.clone())),
        ("expected_match_node_ids", json_array(expected_matches.iter().map(|id| json_string(id)).collect())),
        ("summary", json_obj(vec![
            ("total_seed_matches", json_num(seed_node_ids.len())),
            ("traversed_nodes", json_num(reached.len())),
            ("traversed_relations", json_num(relation_ids.len())),
            ("traversed_functions", json_num(owner_functions.len())),
            ("traversed_modules", json_num(modules.len())),
            ("relevant_unknowns", json_num(relevant_unknowns.len())),
        ])),
        ("coverage", json_obj(vec![("status", json_string(coverage))])),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
        ("source_evidence_id", json_string(&application_id)),
        ("evidence_links", json_array(vec![json_string(&application_id)])),
    ]);
    let parameters = json_obj(vec![
        ("application_evidence_id", json_string(&application_id)),
        ("query", query_value),
    ]);
    workflow_trace_evidence(trace_subject(&evidence), parameters, normalized, &limitations)
}

#[derive(Clone)]
struct TraceZipEntry {
    name: String,
    logical_path: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
    kind: &'static str,
    occurrence: usize,
    member_id: String,
}

pub(super) fn read_le16(bytes: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?)) }
pub(super) fn read_le32(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?)) }
pub(super) fn read_le64(bytes: &[u8], at: usize) -> Option<u64> { Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?)) }

fn zip_entries(bytes: &[u8], archive_sha: &str, path: &str) -> std::result::Result<Vec<TraceZipEntry>, String> {
    let headers = super::zip_member_headers(bytes)?;
    let mut entries = Vec::new();
    for (occurrence, header) in headers.into_iter().enumerate() {
        let logical_path = normalize_archive_path(&header.name);
        let unix_mode = header.external_attributes >> 16;
        let kind = if header.name.ends_with('/') || header.name.ends_with('\\') {
            "directory"
        } else if unix_mode & 0xf000 == 0xa000 {
            "symlink"
        } else {
            "file"
        };
        let member_id = trace_digest(
            "trace_member",
            &json_array(vec![json_string(archive_sha), json_string(&format!("zip-entry:{occurrence}"))]),
        );
        entries.push(TraceZipEntry {
            name: header.name,
            logical_path,
            flags: header.flags,
            method: header.method,
            crc: header.crc,
            compressed: header.compressed,
            uncompressed: header.uncompressed,
            local_offset: header.local_offset,
            kind,
            occurrence,
            member_id,
        });
    }
    let _ = path;
    Ok(entries)
}

fn normalize_archive_path(name: &str) -> String {
    let replaced = name.replace('\\', "/");
    let mut pieces = Vec::new();
    for part in replaced.split('/') {
        match part { "" | "." => {}, ".." => { if pieces.last().is_some_and(|item: &&str| *item != "..") { pieces.pop(); } else { pieces.push(".."); } }, _ => pieces.push(part) }
    }
    pieces.join("/")
}

fn trace_digest(prefix: &str, value: &Json) -> String {
    format!("{prefix}_{}", crate::cdp_client::canonical_digest(value))
}

fn zip_member_bytes(archive: &[u8], entry: &TraceZipEntry) -> std::result::Result<Vec<u8>, String> {
    if entry.flags & 1 != 0 { return Err("selected trace stream is encrypted".into()); }
    let local = usize::try_from(entry.local_offset).map_err(|_| "ZIP local offset is too large")?;
    if archive.get(local..local + 4) != Some(b"PK\x03\x04") { return Err("ZIP local member header is malformed".into()); }
    let name_len = read_le16(archive, local + 26).ok_or("truncated ZIP local name length")? as usize;
    let extra_len = read_le16(archive, local + 28).ok_or("truncated ZIP local extra length")? as usize;
    let data_start = local.checked_add(30).and_then(|value| value.checked_add(name_len)).and_then(|value| value.checked_add(extra_len)).ok_or("ZIP member data offset overflows")?;
    let compressed_size = usize::try_from(entry.compressed).map_err(|_| "compressed trace member is too large")?;
    let data_end = data_start.checked_add(compressed_size).ok_or("compressed trace member size overflows")?;
    let compressed = archive.get(data_start..data_end).ok_or("ZIP trace member is truncated")?;
    if entry.uncompressed > 32 * 1024 * 1024 { return Err("decoded trace streams exceed the 32 MiB aggregate evidence budget".into()); }
    let expected = usize::try_from(entry.uncompressed).map_err(|_| "decoded trace member is too large")?;
    let decoded = match entry.method {
        0 => compressed.to_vec(),
        8 => deflate::inflate(compressed, expected).map_err(|error| format!("ZIP trace member inflate failed: {error}"))?,
        method => return Err(format!("ZIP compression method {method} is not supported for trace streams")),
    };
    if decoded.len() != expected { return Err("decoded ZIP member size does not match its central directory".into()); }
    if crc32(&decoded) != entry.crc { return Err("decoded ZIP member CRC does not match its central directory".into()); }
    Ok(decoded)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes { crc ^= *byte as u32; for _ in 0..8 { crc = (crc >> 1) ^ (0xedb8_8320u32 & (0u32.wrapping_sub(crc & 1))); } }
    !crc
}

fn trace_string(value: &Json) -> Option<String> { value.text().ok().map(str::to_string) }

fn pointer_escape(value: &str) -> String { value.replace('~', "~0").replace('/', "~1") }

fn sanitize_trace_value(value: &Json, pointer: &str, redactions: &mut Vec<Json>, numeric: &mut Vec<Json>) -> Json {
    match value {
        Obj(fields) => Obj(fields.iter().map(|(key, value)| {
            let selected = format!("{pointer}/{}", pointer_escape(key));
            let lower = key.to_ascii_lowercase();
            if matches!(lower.as_str(), "authorization" | "cookie" | "set-cookie" | "password" | "passwd" | "access_token" | "refresh_token" | "client_secret" | "proxy-authorization") {
                redactions.push(json_obj(vec![("pointer", json_string(&selected)), ("reason", json_string("credential-field"))]));
                (key.clone(), json_string("[redacted]"))
            } else { (key.clone(), sanitize_trace_value(value, &selected, redactions, numeric)) }
        }).collect()),
        Arr(items) => Arr(items.iter().enumerate().map(|(index, item)| sanitize_trace_value(item, &format!("{pointer}/{index}"), redactions, numeric)).collect()),
        Num(raw) => { numeric.push(json_obj(vec![("pointer", json_string(pointer)), ("literal", json_string(raw))])); value.clone() },
        Str(text) => {
            if let Some(sanitized) = redact_url_userinfo(text) {
                redactions.push(json_obj(vec![("pointer", json_string(pointer)), ("reason", json_string("transport-credential"))]));
                json_string(&sanitized)
            } else { value.clone() }
        }
        _ => value.clone(),
    }
}

fn redact_url_userinfo(text: &str) -> Option<String> {
    let scheme = text.find("://")?;
    let authority_start = scheme + 3;
    let authority_end = text[authority_start..].find(['/', '?', '#']).map(|index| authority_start + index).unwrap_or(text.len());
    let authority = &text[authority_start..authority_end];
    let at = authority.rfind('@')?;
    let sanitized = format!("{}{}{}", &text[..authority_start], &authority[at + 1..], &text[authority_end..]);
    Some(sanitized)
}

fn trace_reference(path: &str, pointer: &str) -> Json {
    json_obj(vec![("path", json_string(path)), ("source_pointer", json_string(pointer)), ("state", json_string("missing")), ("member_id", Null), ("matching_members", json_num(0))])
}

fn project_trace_event(raw: &Json, member_id: &str, line: usize, stream_id: &str) -> Option<Json> {
    let type_name = get(raw, "type").text().ok()?;
    let (kind, selected, pointer) = match type_name {
        "before" | "after" if get(raw, "callId").text().is_ok() => {
            let mut selected = crate::JsonObject::new();
            for key in ["type", "callId", "parentId", "pageId", "startTime", "endTime", "class", "method", "title"] { if let Some(value) = match raw { Obj(fields) => fields.get(key), _ => None } { selected.insert(key.to_string(), value.clone()); } }
            let params = get(raw, "params");
            let mut selected_params = crate::JsonObject::new();
            if let Some(value) = match params { Obj(fields) => fields.get("selector"), _ => None } { selected_params.insert("selector".into(), value.clone()); }
            if matches!(get(raw, "class").text().ok(), Some("Frame" | "Page")) && get(raw, "method").text().ok() == Some("goto") {
                if let Some(value) = match params { Obj(fields) => fields.get("url"), _ => None } { selected_params.insert("url".into(), value.clone()); }
            }
            if !selected_params.is_empty() { selected.insert("params".into(), Obj(selected_params)); }
            if let Some(error) = match raw { Obj(fields) => fields.get("error"), _ => None } { selected.insert("error".into(), error.clone()); }
            (if type_name == "before" { "action-before" } else { "action-after" }, Obj(selected), "")
        }
        "console" => {
            let mut selected = crate::JsonObject::new();
            for key in ["type", "messageType", "text", "time", "pageId", "location"] { if let Some(value) = match raw { Obj(fields) => fields.get(key), _ => None } { selected.insert(key.to_string(), value.clone()); } }
            ("console", Obj(selected), "")
        }
        "resource-snapshot" if matches!(get(raw, "snapshot"), Obj(_)) => ("network", get(raw, "snapshot").clone(), "/snapshot"),
        "screencast-frame" => {
            let mut selected = crate::JsonObject::new();
            for key in ["type", "pageId", "file", "width", "height", "timestamp", "frameSwapWallTime"] { if let Some(value) = match raw { Obj(fields) => fields.get(key), _ => None } { selected.insert(key.to_string(), value.clone()); } }
            ("screenshot", Obj(selected), "")
        }
        _ => return None,
    };
    let mut redactions = Vec::new(); let mut numeric_literals = Vec::new();
    let reported = sanitize_trace_value(&selected, "", &mut redactions, &mut numeric_literals);
    let facts = &reported;
    let params = get(facts, "params");
    let request = get(facts, "request");
    let response = get(facts, "response");
    let error = get(facts, "error");
    let network = kind == "network";
    let url = if network { get(request, "url").text().ok() } else { get(params, "url").text().ok() };
    let status = if network { number_u64(get(response, "status")) } else { None };
    let mut references = Vec::new();
    let mut add_reference = |value: &Json, pointer: &str| { if let Ok(path) = value.text() { references.push(trace_reference(path, pointer)); } };
    if kind == "screenshot" { add_reference(get(facts, "file"), "/file"); }
    if network {
        add_reference(get(get(request, "postData"), "_file"), "/snapshot/request/postData/_file");
        add_reference(get(get(response, "content"), "_file"), "/snapshot/response/content/_file");
    }
    let time = if network { get(facts, "_monotonicTime") } else if kind == "screenshot" { get(facts, "timestamp") } else if kind == "action-before" { get(facts, "startTime") } else if kind == "action-after" { get(facts, "endTime") } else { get(facts, "time") };
    let text = if kind == "console" { get(facts, "text") } else if kind == "action-after" { get(error, "message") } else { get(facts, "title") };
    let event_id = trace_digest("trace_event", &json_array(vec![json_string(member_id), json_num(line)]));
    Some(json_obj(vec![
        ("event_id", json_string(&event_id)), ("stream_id", json_string(stream_id)), ("ordinal", json_num(line - 1)),
        ("source", json_obj(vec![("member_id", json_string(member_id)), ("line", json_num(line)), ("record_pointer", json_string(pointer))])),
        ("kind", json_string(kind)), ("call_id", get(facts, "callId").text().ok().map(json_string).unwrap_or(Null)),
        ("page_id", get(facts, if network { "pageref" } else { "pageId" }).text().ok().map(json_string).unwrap_or(Null)),
        ("time", time.clone()), ("method", get(if network { request } else { facts }, "method").text().ok().map(json_string).unwrap_or(Null)),
        ("url", url.map(json_string).unwrap_or(Null)), ("status", status.map(json_num).unwrap_or(Null)),
        ("text", text.text().ok().map(json_string).unwrap_or(Null)), ("selector", get(params, "selector").text().ok().map(json_string).unwrap_or(Null)),
        ("resource_references", json_array(references)), ("credential_redacted", Bool(redactions.iter().any(|item| get(item, "reason").text().ok() == Some("transport-credential")))),
        ("reported", reported), ("numeric_literals", json_array(numeric_literals)), ("redactions", json_array(redactions)),
    ]))
}

fn find_trace_streams(entries: &[TraceZipEntry]) -> Vec<TraceZipEntry> {
    entries.iter().filter(|entry| entry.kind == "file" && (entry.name.ends_with(".trace") || entry.name.ends_with(".network"))).cloned().collect()
}

fn playwright_unsupported(path: &str) -> String {
    let message = format!("Unsupported target for inspect_playwright_trace at {path}: Only Playwright trace version 10 is supported.");
    json_obj(vec![
        ("error", json_obj(vec![
            ("code", json_string("unsupported_target")),
            ("category", json_string("unsupported_target")),
            ("message", json_string(&message)),
            ("retryable", Bool(false)),
            ("remediation", json_obj(vec![("action", json_string("Select a target supported by this operation or choose an operation supporting the reported target format."))])),
            ("details", json_obj(vec![
                ("operation", json_string("inspect_playwright_trace")),
                ("path", json_string(path)),
                ("reason", json_string("Only Playwright trace version 10 is supported.")),
            ])),
        ])),
    ]).string()
}

pub fn inspect_playwright_trace(args: &Json) -> std::result::Result<Json, String> {
    const OP: &str = "inspect_playwright_trace";
    strict_keys(args, &["path"], &["detail", "view"])?;
    let path = absolute_path(args, "path")?;
    let detail = optional_text(args, "detail")?.unwrap_or_else(|| "summary".into());
    if !matches!(detail.as_str(), "summary" | "complete") { return Err("detail must be summary or complete".into()); }
    let bytes = fs::read(&path).map_err(|error| fail(OP, format!("Cannot read {path}: {error}")))?;
    if bytes.len() > 256 * 1024 * 1024 { return Err(fail(OP, "Trace archive exceeds the 256 MiB input allowance.")); }
    let archive_sha = crate::cdp_client::sha256_hex(&bytes);
    let artifact = json_obj(vec![("path", json_string(&path)), ("sha256", json_string(&archive_sha)), ("bytes", json_num(bytes.len()))]);
    let entries = zip_entries(&bytes, &archive_sha, &path)?;
    let mut member_rows = Vec::new();
    let mut member_by_id = BTreeMap::new();
    for entry in &entries {
        let encrypted = entry.flags & 1 != 0;
        let limitations = if encrypted { vec![json_string("Archive member is encrypted and cannot be decoded.")] } else { Vec::new() };
        let row = json_obj(vec![
            ("member_id", json_string(&entry.member_id)), ("path", json_string(&entry.name)), ("logical_path", json_string(&entry.logical_path)),
            ("kind", json_string(entry.kind)), ("declared_bytes", json_num(entry.uncompressed)), ("declared_compressed_bytes", json_num(entry.compressed)),
            ("encrypted", Bool(encrypted)), ("decoded", Bool(false)), ("limitations", json_array(limitations)),
        ]);
        member_by_id.insert(entry.member_id.clone(), row.clone()); member_rows.push(row);
    }
    let streams_entries = find_trace_streams(&entries);
    if streams_entries.is_empty() { return Err(fail(OP, "Archive contains no Playwright trace or network stream members.")); }
    let mut diagnostics: Vec<Json> = Vec::new();
    let mut streams = Vec::new();
    let mut events = Vec::new();
    let mut stream_profiles: BTreeMap<String, bool> = BTreeMap::new();
    let mut decoded_total = 0usize;
    for entry in streams_entries.iter().filter(|item| item.name.ends_with(".trace")) {
        let stream_id = trace_digest("trace_stream", &json_string(&entry.member_id));
        let decoded = zip_member_bytes(&bytes, entry).map_err(|error| fail(OP, format!("{}: {error}", entry.name)))?;
        decoded_total = decoded_total.saturating_add(decoded.len());
        if decoded_total > 32 * 1024 * 1024 { return Err(fail(OP, "Decoded trace streams exceed the 32 MiB aggregate evidence allowance.")); }
        let text = std::str::from_utf8(&decoded).map_err(|_| fail(OP, format!("Trace member {} is not valid UTF-8.", entry.name)))?;
        let lines: Vec<&str> = text.lines().collect();
        let mut version = None; let mut state = "unknown"; let mut producer = Null; let mut stream_diagnostics = Vec::new();
        let mut omitted: BTreeMap<String, usize> = BTreeMap::new();
        let mut pending = Vec::new();
        for (line_index, line) in lines.iter().enumerate() {
            let line_number = line_index + 1;
            if line.len() > 4 * 1024 * 1024 { return Err(fail(OP, "A trace stream line exceeds the 4 MiB line allowance.")); }
            if line.is_empty() { continue; }
            let raw = match crate::cdp_client::parse_json(line) {
                Ok(raw) => raw,
                Err(error) => {
                    stream_diagnostics.push((Some(line_number), "malformed-record", format!("Trace line could not be parsed: {error}")));
                    continue;
                }
            };
            let raw_type = get(&raw, "type").text().unwrap_or("");
            if line_index == 0 {
                if raw_type != "context-options" { stream_diagnostics.push((Some(line_number), "missing-context-header", "A trace member has no initial context-options record; its event version stays unknown.".into())); continue; }
                version = number_u64(get(&raw, "version"));
                if version == Some(10) {
                    state = "supported";
                    producer = json_obj(vec![("playwright_version", get(&raw, "playwrightVersion").text().ok().map(json_string).unwrap_or(Null)), ("browser_name", get(&raw, "browserName").text().ok().map(json_string).unwrap_or(Null)), ("origin", get(&raw, "origin").text().ok().map(json_string).unwrap_or(Null))]);
                } else if version.is_some() {
                    return Err(playwright_unsupported(&path));
                } else { stream_diagnostics.push((Some(line_number), "unknown-version", "The context header does not declare numeric trace version 10.".into())); }
                continue;
            }
            if raw_type == "context-options" { state = "unknown"; stream_diagnostics.push((Some(line_number), "duplicate-context-header", "Repeated context headers make the remaining stream version unknown; later events are not interpreted.".into())); continue; }
            if state != "supported" { continue; }
            if let Some(event) = project_trace_event(&raw, &entry.member_id, line_number, &stream_id) { pending.push(event); }
            else { *omitted.entry(raw_type.to_string()).or_default() += 1; }
        }
        if version.is_none() { stream_diagnostics.push((None, "unknown-stream-version", "This stream has no unambiguous v10 trace profile; its events were not interpreted.".into())); }
        for (line, code, message) in stream_diagnostics {
            let diagnostic_id = trace_digest("trace_diagnostic", &json_array(vec![json_string(&archive_sha), json_string(&entry.member_id), line.map(json_num).unwrap_or(Null), json_string(code), json_num(diagnostics.len())]));
            diagnostics.push(json_obj(vec![("diagnostic_id", json_string(&diagnostic_id)), ("member_id", json_string(&entry.member_id)), ("line", line.map(json_num).unwrap_or(Null)), ("code", json_string(code)), ("message", json_string(&message))]));
        }
        for (kind, count) in &omitted {
            if matches!(kind.as_str(), "before" | "after" | "console" | "resource-snapshot" | "screencast-frame") {
                let diagnostic_id = trace_digest("trace_diagnostic", &json_array(vec![json_string(&archive_sha), json_string(&entry.member_id), Null, json_string("malformed-event"), json_num(diagnostics.len())]));
                diagnostics.push(json_obj(vec![("diagnostic_id", json_string(&diagnostic_id)), ("member_id", json_string(&entry.member_id)), ("line", Null), ("code", json_string("malformed-event")), ("message", json_string(&format!("{count} supported event record(s) were missing a required payload identity.")))]));
            }
        }
        events.extend(pending.iter().cloned());
        let mut omitted_rows = omitted.iter().map(|(kind, count)| json_obj(vec![("type", json_string(kind)), ("count", json_num(*count))])).collect::<Vec<_>>();
        omitted_rows.sort_by(|left, right| get(left, "type").text().unwrap_or("").cmp(get(right, "type").text().unwrap_or("")));
        let stream = json_obj(vec![
            ("stream_id", json_string(&stream_id)), ("member_id", json_string(&entry.member_id)), ("role", json_string("trace")),
            ("version", version.map(json_num).unwrap_or(Null)), ("state", json_string(state)), ("lines", json_num(lines.len())),
            ("supported_events", json_num(pending.len())), ("omitted_event_types", json_array(omitted_rows)), ("producer", if producer == Null { Null } else { producer }),
        ]);
        stream_profiles.insert(entry.name.clone(), state == "supported" && version == Some(10));
        streams.push(stream);
        if let Some(Obj(fields)) = member_by_id.get_mut(&entry.member_id) { fields.insert("decoded".into(), Bool(true)); }
    }
    for entry in streams_entries.iter().filter(|item| item.name.ends_with(".network")) {
        let stream_id = trace_digest("trace_stream", &json_string(&entry.member_id));
        let trace_name = entry.name.trim_end_matches(".network").to_string() + ".trace";
        let paired = streams_entries.iter().filter(|item| item.name == trace_name).collect::<Vec<_>>();
        let profile_known = paired.len() == 1 && stream_profiles.get(&trace_name) == Some(&true);
        let mut pending = Vec::new(); let mut omitted = BTreeMap::<String, usize>::new();
        let state = if profile_known { "supported" } else { "unknown" };
        let mut stream_diagnostics = Vec::new();
        let mut lines = 0usize;
        if profile_known {
            let decoded = zip_member_bytes(&bytes, entry).map_err(|error| fail(OP, format!("{}: {error}", entry.name)))?;
            decoded_total = decoded_total.saturating_add(decoded.len());
            if decoded_total > 32 * 1024 * 1024 { return Err(fail(OP, "Decoded trace streams exceed the 32 MiB aggregate evidence allowance.")); }
            let text = std::str::from_utf8(&decoded).map_err(|_| fail(OP, format!("Network member {} is not valid UTF-8.", entry.name)))?;
            let records = text.lines().collect::<Vec<_>>(); lines = records.len();
            for (index, line) in records.iter().enumerate() {
                if line.len() > 4 * 1024 * 1024 { return Err(fail(OP, "A network stream line exceeds the 4 MiB line allowance.")); }
                if line.is_empty() { continue; }
                let raw = match crate::cdp_client::parse_json(line) { Ok(raw) => raw, Err(error) => { stream_diagnostics.push((Some(index + 1), "malformed-record", format!("Network line could not be parsed: {error}"))); continue; } };
                let kind = get(&raw, "type").text().unwrap_or("");
                if let Some(event) = project_trace_event(&raw, &entry.member_id, index + 1, &stream_id) { pending.push(event); } else { *omitted.entry(kind.to_string()).or_default() += 1; }
            }
        }
        for (line, code, message) in stream_diagnostics {
            let id = trace_digest("trace_diagnostic", &json_array(vec![json_string(&archive_sha), json_string(&entry.member_id), line.map(json_num).unwrap_or(Null), json_string(code), json_num(diagnostics.len())]));
            diagnostics.push(json_obj(vec![("diagnostic_id", json_string(&id)), ("member_id", json_string(&entry.member_id)), ("line", line.map(json_num).unwrap_or(Null)), ("code", json_string(code)), ("message", json_string(&message))]));
        }
        events.extend(pending.iter().cloned());
        let omitted_rows = omitted.iter().map(|(kind, count)| json_obj(vec![("type", json_string(kind)), ("count", json_num(*count))])).collect();
        streams.push(json_obj(vec![
            ("stream_id", json_string(&stream_id)), ("member_id", json_string(&entry.member_id)), ("role", json_string("network")),
            ("version", if profile_known { json_num(10) } else { Null }), ("state", json_string(state)), ("lines", json_num(lines)),
            ("supported_events", json_num(pending.len())), ("omitted_event_types", json_array(omitted_rows)), ("producer", Null),
        ]));
        if profile_known { if let Some(Obj(fields)) = member_by_id.get_mut(&entry.member_id) { fields.insert("decoded".into(), Bool(true)); } }
    }
    if !streams_entries.iter().any(|entry| entry.name.ends_with(".network")) {
        let id = trace_digest("trace_diagnostic", &json_array(vec![json_string(&archive_sha), Null, Null, json_string("missing-network-member"), json_num(diagnostics.len())]));
        diagnostics.push(json_obj(vec![("diagnostic_id", json_string(&id)), ("member_id", Null), ("line", Null), ("code", json_string("missing-network-member")), ("message", json_string("No network stream was supplied; this does not establish absent traffic."))]));
    }
    let members = member_rows.into_iter().map(|row| {
        member_by_id.get(get(&row, "member_id").text().unwrap_or("")).cloned().unwrap_or(row)
    }).collect::<Vec<_>>();
    for event in &mut events {
        let references = get(event, "resource_references").array()?.clone();
        let updated = references.into_iter().map(|reference| {
            let wanted = get(&reference, "path").text().unwrap_or("");
            let matching = entries.iter().filter(|entry| entry.name == wanted).collect::<Vec<_>>();
            let member = (matching.len() == 1).then(|| matching[0]);
            let state = if matching.is_empty() { "missing" } else if matching.len() > 1 { "ambiguous" } else if member.is_some_and(|entry| entry.kind != "file" || entry.flags & 1 != 0) { "unavailable" } else { "present-unread" };
            json_obj(vec![("path", get(&reference, "path").clone()), ("source_pointer", get(&reference, "source_pointer").clone()), ("state", json_string(state)), ("member_id", member.map(|entry| json_string(&entry.member_id)).unwrap_or(Null)), ("matching_members", json_num(matching.len()))])
        }).collect();
        if let Obj(fields) = event { fields.insert("resource_references".into(), json_array(updated)); }
    }
    let count_kind = |kind: &str| events.iter().filter(|event| get(event, "kind").text().ok() == Some(kind)).count();
    let unavailable_refs = events.iter().map(|event| get(event, "resource_references").array().map(|rows| rows.iter().filter(|row| get(row, "state").text().ok() != Some("present-unread")).count()).unwrap_or(0)).sum::<usize>();
    let incomplete = diagnostics.len() > 0 || members.iter().any(|member| get(member, "limitations").array().is_ok_and(|items| !items.is_empty())) || unavailable_refs > 0 || streams.iter().any(|stream| get(stream, "state").text().ok() != Some("supported"));
    let limitations = vec![
        "Recorded producer declarations are not authenticated. The archive was read offline without browser launch, replay or requests to recorded URLs.".to_string(),
        "Order is preserved within each source member only; no total order or clock alignment is inferred across trace and network streams.".to_string(),
        "Only v10 action boundaries, console text/location, network metadata and screencast references are interpreted. Other event types, DOM, context options, most action arguments, results, stacks and resource contents are not analyzed. Original archive bytes remain the complete raw source.".to_string(),
        "Only decoded stream members have checked decompression/CRC. Resource reference presence does not establish readable content, valid images, observed runtime behavior or complete capture coverage.".to_string(),
    ];
    let normalized = json_obj(vec![
        ("kind", json_string("playwright-trace")), ("trace_id", json_string(&trace_digest("playwright_trace", &json_array(vec![json_string(&archive_sha), json_num(10)])))),
        ("decoder_profile", json_string("playwright-trace-v10")), ("artifact", artifact), ("ordering", json_string("per-stream-source-order-only")),
        ("streams", json_array(streams)), ("members", json_array(members)), ("events", json_array(events.clone())), ("diagnostics", json_array(diagnostics)),
        ("summary", json_obj(vec![("events", json_num(events.len())), ("action_before", json_num(count_kind("action-before"))), ("action_after", json_num(count_kind("action-after"))), ("console", json_num(count_kind("console"))), ("network", json_num(count_kind("network"))), ("screenshots", json_num(count_kind("screenshot"))), ("unavailable_references", json_num(unavailable_refs))])),
        ("source_coverage", json_obj(vec![("recording_completeness", json_string("unknown")), ("interpretation", json_string(if incomplete { "partial" } else { "scoped" })), ("resource_contents", json_string("not-decoded"))])),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
    ]);
    let parameters = json_obj(vec![("path", json_string(&path)), ("decoder_profile", json_string("playwright-trace-v10"))]);
    let provider = json_obj(vec![
        ("id", json_string("rea-playwright-trace")),
        ("name", json_string("REA offline Playwright trace inventory")),
        ("version", json_string("1")),
    ]);
    let identity = json_obj(vec![
        ("kind", json_string("file")),
        ("sha256", json_string(&archive_sha)),
        ("selection", Null),
        ("format", json_string("file")),
        ("architecture", Null),
    ]);
    let archive_name = std::path::Path::new(&path).file_name().and_then(|item| item.to_str()).unwrap_or("artifact");
    let subject = json_obj(vec![
        ("identity", identity),
        ("name", json_string(archive_name)),
        ("local_path", json_string(&path)),
    ]);
    let limits = json_array(limitations.iter().map(|item| json_string(item)).collect());
    let locations = json_array(vec![json_obj(vec![("kind", json_string("artifact-path")), ("path", json_string(&path))])]);
    let links = json_array(Vec::new());
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // of the record on one derivation.
    Ok(crate::evidence_bundle::seal_evidence_record(json_obj(vec![
        ("evidence_format", json_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", json_string("rea.playwright-trace-inventory")),
        ("operation", json_string(OP)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized),
        ("confidence", json_string("observed")),
        ("authority", json_string("shipped-artifact")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", links),
    ])))
}

