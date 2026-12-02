//! Portable native Evidence bundles, reconstruction verification and application
//! version comparison. The EVB1 row listing remains a separate legacy format.
#![forbid(unsafe_code)]

const ROW_CAP: usize = 32;

/// One document: a header, at most 32 numbered rows, then the bundled count.
/// A further row adds one line that later rows were not bundled.
/// The document ends by stating that the bundle was not installed.
pub fn evidence_bundle(rows: &[&str]) -> String {
    let kept = rows.len().min(ROW_CAP);
    let mut out = String::from("evidence bundle\n");
    for (index, row) in rows.iter().take(kept).enumerate() {
        write_row(&mut out, index + 1, row);
    }
    out.push_str(&format!("bundle rows {kept}\n"));
    if rows.len() > ROW_CAP {
        out.push_str("later rows were not bundled\n");
    }
    out.push_str("The bundle was not installed.\n");
    out
}

fn write_row(out: &mut String, number: usize, row: &str) {
    out.push_str("row ");
    out.push_str(&number.to_string());
    if !row.is_empty() {
        out.push(' ');
        if row.contains(['\n', '\r']) {
            for ch in row.chars() {
                out.push(if ch == '\n' || ch == '\r' { ' ' } else { ch });
            }
        } else {
            out.push_str(row);
        }
    }
    out.push('\n');
}

/// Bundle UTF-8 lines that follow the `EVB1` marker.
/// The marker line is `marker EVB1` when that prefix is present.
/// A missing prefix does not invent a marker.
pub fn evidence_bundle_bytes(bytes: &[u8]) -> String {
    let Some(rest) = bytes.strip_prefix(b"EVB1\n") else {
        return "The bundle was not installed.\n".to_string();
    };
    let text = String::from_utf8_lossy(rest);
    let owned: Vec<String> = text.lines().map(str::to_string).collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let mut out = evidence_bundle(&refs);
    let header = "evidence bundle\n";
    if out.starts_with(header) {
        out.insert_str(header.len(), "marker EVB1\n");
    }
    out
}
// Native evidence reconstruction, ported from REA 96bf337. The optional
// rea_native gateway is independent; every platform uses this catalog/handler.
use crate::{obj, parse, s, Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};
#[path = "incremental_digest.rs"]
mod incremental_digest;
use incremental_digest::Digest;
const MAX_SAFE: f64 = 9007199254740991.0;
#[path = "png_inflate.rs"]
mod png_inflate;
#[path = "image_png.rs"]
mod image_png;

pub(crate) const TOOLS: &[&str] = &[
    "export_evidence_bundle", "get_evidence_bundle", "import_evidence_bundle",
    "verify_reconstruction", "compare_application_versions",
];
#[derive(Clone, Default)]
struct Bundle { records: Vec<Json>, unknowns: Vec<Json> }
fn retained() -> &'static Mutex<Bundle> {
    static BUNDLE: OnceLock<Mutex<Bundle>> = OnceLock::new();
    BUNDLE.get_or_init(|| Mutex::new(Bundle::default()))
}
fn current_bundle() -> Result<Bundle> {
    Ok(retained().lock().unwrap_or_else(|error| error.into_inner()).clone())
}
fn retain_session_evidence(records: Vec<Json>, unknowns: Vec<Json>) -> Result<(usize, usize)> {
    let counts = (records.len(), unknowns.len());
    let mut held = retained().lock().unwrap_or_else(|error| error.into_inner());
    let mut merged = held.clone();
    merge_bundle(&mut merged, Bundle { records, unknowns });
    let authenticated = authenticate_bundle(&make_bundle(merged.records, merged.unknowns))?;
    *held = authenticated;
    Ok(counts)
}
fn retain_question(mut question: Json) -> Result<()> {
    let immutable = obj(vec![("domain", get(&question, "domain").clone()), ("question", s(&normalize_question(text(&question, "question").unwrap_or("")))), ("scope_digest", Null)]);
    let id = format!("unk_{}", digest_json(&immutable)?);
    if current_bundle()?.unknowns.iter().any(|revision| text(revision, "unknown_id") == Some(id.as_str())) { return Ok(()); }
    let mutation = get(&question, "supporting_evidence_ids").clone();
    if let Obj(fields) = &mut question {
        fields.insert("unknown_id".into(), s(&id));
        fields.insert("revision".into(), Num("1".into()));
        fields.insert("previous_revision_digest".into(), Null);
        fields.insert("scope_digest".into(), Null);
        fields.insert("status".into(), s("open"));
        fields.insert("resolution".into(), Null);
        fields.insert("mutation_evidence_ids".into(), mutation);
    }
    let digest = digest_json(&question)?;
    if let Obj(fields) = &mut question { fields.insert("revision_digest".into(), s(&digest)); }
    retain_session_evidence(Vec::new(), vec![question])?;
    Ok(())
}

fn screenshot_pixels(artifact: &Json) -> Result<(u32, u32, Vec<u8>)> {
    let bytes = crate::network::unbase64(artifact.get("data_base64")?.text()?)?;
    if text(artifact, "media_type") != Some("image/png") || u64_value(get(artifact, "bytes")) != Some(bytes.len() as u64)
        || text(artifact, "sha256") != Some(digest_bytes(&bytes)?.as_str()) { return Err("Screenshot artifact metadata disagrees with its bytes".into()); }
    let image = image_png::decode_png(&bytes, &image_png::Limits::default()).map_err(|e| e.to_string())?;
    Ok((image.width, image.height, image.rgba8().map_err(|e| e.to_string())?))
}
// Recompute the REA screenshot metrics locally from retained PNG bytes.
fn screenshot_replay(args: &Json) -> Result<Json> {
    let (bw, bh, before) = screenshot_pixels(args.get("before")?)?;
    let (aw, ah, after) = screenshot_pixels(args.get("after")?)?;
    let threshold = u64_value(args.get("channel_threshold")?).filter(|v| *v <= 255).ok_or("Invalid screenshot threshold")?;
    let num = |n: u64| Num(n.to_string());
    let float = |n: f64| Num(if n == 0.0 { "0".into() } else { n.to_string() });
    let mut fields = vec![
        ("before", obj(vec![("width", num(bw as u64)), ("height", num(bh as u64))])),
        ("after", obj(vec![("width", num(aw as u64)), ("height", num(ah as u64))])),
        ("channel_threshold", num(threshold)), ("limitations", Arr(Vec::new())),
    ];
    if bw != aw || bh != ah {
        fields.extend([("status", s("dimension_mismatch")), ("compared_pixels", num(0)), ("changed_pixels", Null), ("changed_ratio", Null), ("maximum_channel_delta", Null), ("mean_absolute_channel_delta", Null)]);
    } else {
        let (mut changed, mut maximum, mut total) = (0u64, 0u64, 0u64);
        for (left, right) in before.chunks_exact(4).zip(after.chunks_exact(4)) {
            let mut different = false;
            for (l, r) in left.iter().zip(right) { let delta = l.abs_diff(*r) as u64; total += delta; maximum = maximum.max(delta); different |= delta > threshold; }
            changed += u64::from(different);
        }
        let pixels = bw as u64 * bh as u64;
        fields.extend([("status", s(if changed == 0 { "identical" } else { "different" })), ("compared_pixels", num(pixels)), ("changed_pixels", num(changed)), ("changed_ratio", float(changed as f64 / pixels as f64)), ("maximum_channel_delta", num(maximum)), ("mean_absolute_channel_delta", float(total as f64 / (pixels as f64 * 4.0)))]);
    }
    Ok(obj(vec![("normalized_result", obj(fields))]))
}
/// Native operation dispatch and discovery share one platform-independent catalog.
pub(crate) fn operation(request: &Json) -> Result<Json> {
    let tool = request.get("op")?.text()?;
    let args = get(request, "args");
    call(tool, if args == &Null { request } else { args })
}
pub(crate) fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "reconstruction_tools" => Ok(obj(vec![("tools", Arr(TOOLS.iter().map(|name| s(name)).collect()))])),
        "verify_reconstruction" => verification::verify_reconstruction(args),
        "compare_application_versions" => application_versions::compare(args),
        "get_evidence_bundle" => { let bundle = current_bundle()?; Ok(make_bundle(bundle.records, bundle.unknowns)) }
        "import_evidence_bundle" => {
            let input = if get(args, "bundle") != &Null { get(args, "bundle").clone() }
                else { parse(&std::fs::read_to_string(args.get("path")?.text()?).map_err(|e| e.to_string())?)? };
            let bundle = authenticate_bundle(&input)?;
            let imported = bundle.records.len();
            let unknowns_added = bundle.unknowns.len();
            retain_session_evidence(bundle.records, bundle.unknowns)?;
            let total = current_bundle()?.records.len();
            Ok(obj(vec![("imported", Num(imported.to_string())), ("unknowns_added", Num(unknowns_added.to_string())), ("total", Num(total.to_string()))]))
        }
        "export_evidence_bundle" => {
            let path = args.get("path")?.text()?;
            if path.is_empty() { return Err("Invalid path".into()); }
            let bundle = current_bundle()?;
            let records = bundle.records.len();
            let unknowns = bundle.unknowns.len();
            let value = make_bundle(bundle.records, bundle.unknowns);
            let bytes = canonical_json(&value).into_bytes();
            std::fs::write(path, &bytes).map_err(|e| e.to_string())?;
            if std::fs::read(path).map_err(|e| e.to_string())? != bytes { return Err("Evidence bundle readback differs".into()); }
            Ok(obj(vec![("path", s(path)), ("bytes", Num(bytes.len().to_string())), ("records", Num(records.to_string())), ("unknowns", Num(unknowns.to_string()))]))
        }
        _ => Err(format!("Unknown native evidence tool: {tool}")),
    }
}

fn finish(issues: Vec<Json>) -> Option<Vec<Json>> {
    if issues.is_empty() { None } else { Some(issues) }
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(|character: char| {
        matches!(
            character,
            '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | ' ' | '\u{00A0}' | '\u{FEFF}'
                | '\u{1680}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
        ) || ('\u{2000}'..='\u{200A}').contains(&character)
    })
}

fn trim_string_field(value: &mut Json, key: &str) {
    if let Obj(fields) = value {
        if let Some(Str(text)) = fields.get_mut(key) {
            *text = js_trim(text).to_owned();
        }
    }
}

fn with_object_mut(value: &mut Json, key: &str, visit: impl FnOnce(&mut Json)) {
    if let Obj(fields) = value {
        if let Some(child) = fields.get_mut(key) {
            visit(child);
        }
    }
}

fn with_object_array_mut(value: &mut Json, key: &str, mut visit: impl FnMut(&mut Json)) {
    if let Obj(fields) = value {
        if let Some(Arr(items)) = fields.get_mut(key) {
            for item in items {
                visit(item);
            }
        }
    }
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    get(value, key).text().ok()
}

fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    get(value, key).array().ok().map(Vec::as_slice)
}

fn u64_value(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => {
            let number = raw.parse::<f64>().ok()?;
            if !number.is_finite() || number < 0.0 || number.fract() != 0.0 || number > MAX_SAFE {
                return None;
            }
            Some(number as u64)
        }
        _ => None,
    }
}

fn merge_bundle(existing: &mut Bundle, incoming: Bundle) {
    let mut by_id: BTreeMap<String, Json> = existing.records.drain(..).filter_map(|record| {
        let id = text(&record, "evidence_id")?.to_owned();
        Some((id, record))
    }).collect();
    for record in incoming.records {
        if let Some(id) = text(&record, "evidence_id").map(str::to_owned) {
            by_id.entry(id).or_insert(record);
        }
    }
    existing.records = by_id.into_values().collect();
    let mut revisions: BTreeMap<(String, u64), Json> = existing.unknowns.drain(..).filter_map(|unknown| {
        let id = text(&unknown, "unknown_id")?.to_owned();
        let revision = u64_value(get(&unknown, "revision"))?;
        Some(((id, revision), unknown))
    }).collect();
    for unknown in incoming.unknowns {
        if let (Some(id), Some(revision)) = (text(&unknown, "unknown_id").map(str::to_owned), u64_value(get(&unknown, "revision"))) {
            revisions.entry((id, revision)).or_insert(unknown);
        }
    }
    existing.unknowns = revisions.into_values().collect();
}

fn make_bundle(records: Vec<Json>, unknowns: Vec<Json>) -> Json {
    let mut sorted_records = records;
    sorted_records.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    let mut artifacts = Vec::new();
    let mut providers = Vec::new();
    let mut environments = Vec::new();
    let mut scenarios = Vec::new();
    let mut captures = Vec::new();
    for record in &sorted_records {
        let subject = get(record, "subject");
        let identity = get(subject, "identity");
        if text(identity, "kind") == Some("file") {
            artifacts.push(obj(vec![
                ("digest", obj(vec![("sha256", get(identity, "sha256").clone())])),
                ("format", get(identity, "format").clone()),
                ("architecture", get(identity, "architecture").clone()),
            ]));
        }
        providers.push(get(record, "provider").clone());
        if get(record, "environment") != &Null { environments.push(get(record, "environment").clone()); }
        if text(record, "authority") == Some("controlled-replay") {
            scenarios.push(obj(vec![
                ("evidence_id", get(record, "evidence_id").clone()),
                ("operation", get(record, "operation").clone()),
                ("authority", get(record, "authority").clone()),
            ]));
        }
        if text(record, "predicate_type") == Some("rea.process-capture") {
            captures.push(obj(vec![
                ("evidence_id", get(record, "evidence_id").clone()),
                ("predicate_type", get(record, "predicate_type").clone()),
            ]));
        }
    }
    let artifacts = unique_sorted(artifacts);
    let providers = unique_sorted(providers);
    let environments = unique_sorted(environments);
    scenarios.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    captures.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    let mut sorted_unknowns = unknowns;
    sorted_unknowns.sort_by(|left, right| {
        text(left, "unknown_id").unwrap_or("").cmp(text(right, "unknown_id").unwrap_or(""))
            .then_with(|| u64_value(get(left, "revision")).cmp(&u64_value(get(right, "revision"))))
    });
    obj(vec![
        ("evidence_format", Num("2".into())),
        ("artifacts", Arr(artifacts)),
        ("providers", Arr(providers)),
        ("environments", Arr(environments)),
        ("scenarios", Arr(scenarios)),
        ("captures", Arr(captures)),
        ("unknowns", Arr(sorted_unknowns)),
        ("records", Arr(sorted_records)),
    ])
}

fn unique_sorted(values: Vec<Json>) -> Vec<Json> {
    let mut values = values.into_iter().map(|value| (canonical_json(&value), value)).collect::<Vec<_>>();
    values.sort_by(|left, right| left.0.cmp(&right.0));
    values.dedup_by(|left, right| left.0 == right.0);
    values.into_iter().map(|(_, value)| value).collect()
}

fn authenticate_bundle(value: &Json) -> Result<Bundle> {
    let mut normalized = value.clone();
    with_object_array_mut(&mut normalized, "unknowns", |unknown| {
        trim_string_field(unknown, "question");
        trim_string_field(unknown, "domain");
        with_object_array_mut(unknown, "recommended_probes", |probe| trim_string_field(probe, "rationale"));
        with_object_mut(unknown, "resolution", |resolution| trim_string_field(resolution, "rationale"));
    });
    let value = &normalized;
    if !matches!(value, Obj(_)) { return Err("Evidence bundle validation failed: Expected object".into()); }
    if !keys_are(value, &["evidence_format", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"]) {
        if has(value, "evidence_id") && has(value, "normalized_result") {
            return Err("Expected an Evidence bundle with records and manifest arrays, but this JSON is one Evidence record. Export a session bundle with the MCP export_evidence_bundle tool and supply that file.".into());
        }
        return Err("Evidence bundle validation failed: bundle sections do not match the bundle schema".into());
    }
    if u64_value(get(value, "evidence_format")) != Some(2) {
        return Err("Evidence bundle format is unsupported. Recreate or re-export the bundle, then try again.".into());
    }
    let records = array(value, "records").ok_or("Evidence bundle validation failed: records must be an array")?;
    let unknowns = array(value, "unknowns").ok_or("Evidence bundle validation failed: unknowns must be an array")?;
    for section in ["artifacts", "providers", "environments", "scenarios", "captures"] {
        if array(value, section).is_none() { return Err(format!("Evidence bundle validation failed: {section} must be an array")); }
    }
    let mut ids = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        validate_record(record).map_err(|message| format!("Evidence bundle validation failed at records[{index}]: {message}"))?;
        let id = text(record, "evidence_id").unwrap_or("");
        if !ids.insert(id.to_owned()) { return Err("Evidence bundle contains duplicate record IDs".into()); }
        let expected = evidence_id(record)?;
        if id != expected { return Err(format!("Evidence semantic identifier does not match its record: {id}")); }
    }
    for (index, unknown) in unknowns.iter().enumerate() {
        validate_unknown(unknown).map_err(|message| format!("Evidence bundle validation failed at unknowns[{index}]: {message}"))?;
    }
    validate_unknown_graph(unknowns, records)?;
    let canonical = make_bundle(records.to_vec(), unknowns.to_vec());
    if canonical_json(&canonical) != canonical_json(value) {
        let changed = ["evidence_format", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"]
            .into_iter()
            .filter(|section| canonical_json(get(&canonical, section)) != canonical_json(get(value, section)))
            .collect::<Vec<_>>();
        return Err(format!("Evidence bundle sections are not canonical: {}", changed.join(", ")));
    }
    Ok(Bundle { records: records.to_vec(), unknowns: unknowns.to_vec() })
}

fn validate_record(record: &Json) -> std::result::Result<(), String> {
    let required = ["evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"];
    if !matches!(record, Obj(_)) || !keys_are_with_optional(record, &required, &["caller_input_path", "caller_input_paths"]) { return Err("Evidence record does not match the record schema".into()); }
    if u64_value(get(record, "evidence_format")) != Some(2) { return Err("Evidence format is unsupported".into()); }
    let id = text(record, "evidence_id").unwrap_or("");
    if !is_prefixed_digest(id, "ev") { return Err("Evidence ID is invalid".into()); }
    let subject = get(record, "subject");
    if !validate_subject(subject) { return Err("Evidence subject does not match its schema".into()); }
    let provider = get(record, "provider");
    if !keys_are(provider, &["id", "name", "version"]) || !nonempty(text(provider, "id")) || !nonempty(text(provider, "name")) || !(text(provider, "version").is_some() || get(provider, "version") == &Null) { return Err("Evidence provider does not match its schema".into()); }
    let profile = get(record, "analysis_profile");
    if profile != &Null {
        if !keys_are(profile, &["provider", "parameters", "digest"]) || !validate_provider(get(profile, "provider")) || !matches!(get(profile, "parameters"), Obj(_)) || !is_digest(text(profile, "digest").unwrap_or("")) { return Err("Analysis profile does not match its schema".into()); }
        if get(profile, "provider") != provider { return Err("Analysis profile provider does not match Evidence provider".into()); }
    }
    for key in ["predicate_type", "operation"] { if !nonempty(text(record, key)) { return Err(format!("{key} must be nonempty")); } }
    if !matches!(get(record, "parameters"), Obj(_)) { return Err("Evidence parameters must be an object".into()); }
    if !matches!(get(record, "confidence"), Str(value) if ["observed", "derived", "inferred"].contains(&value.as_str())) { return Err("Evidence confidence is invalid".into()); }
    if !matches!(get(record, "authority"), Str(value) if ["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"].contains(&value.as_str())) { return Err("Evidence authority is invalid".into()); }
    let environment = get(record, "environment");
    if environment != &Null && !keys_are(environment, &["id", "platform", "architecture", "isolation"]) { return Err("Evidence environment does not match its schema".into()); }
    if environment != &Null && (!nonempty(text(environment, "id")) || !nonempty(text(environment, "platform")) || !nonempty(text(environment, "architecture")) || !matches!(text(environment, "isolation"), Some("none" | "process" | "container" | "virtual-machine"))) { return Err("Evidence environment does not match its schema".into()); }
    if !array(record, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) { return Err("Evidence limitations must be strings".into()); }
    if !validate_relationship_coverage(get(record, "relationship_coverage")) { return Err("Evidence relationship coverage does not match its schema".into()); }
    if !array(record, "locations").is_some_and(|items| items.iter().all(validate_location)) { return Err("Evidence locations do not match their schema".into()); }
    if !array(record, "evidence_links").is_some_and(|items| items.iter().all(|item| item.text().is_ok_and(|id| is_prefixed_digest(id, "ev")))) { return Err("Evidence links do not match their schema".into()); }
    for key in ["caller_input_path"] { if has(record, key) && !get(record, key).text().is_ok_and(|value| !value.contains('\0')) { return Err(format!("{key} must be a NUL-free string")); } }
    if has(record, "caller_input_paths") && !matches!(get(record, "caller_input_paths"), Obj(fields) if fields.iter().all(|(key, value)| !key.contains('\0') && match value { Str(text) => !text.contains('\0'), Arr(items) => items.iter().all(|item| item.text().is_ok_and(|text| !text.contains('\0'))), _ => false })) { return Err("caller_input_paths does not match its schema".into()); }
    Ok(())
}

fn validate_provider(value: &Json) -> bool {
    keys_are(value, &["id", "name", "version"]) && nonempty(text(value, "id")) && nonempty(text(value, "name")) && nonempty(text(value, "version"))
}

fn validate_subject(subject: &Json) -> bool {
    if !keys_are(subject, &["identity", "name", "local_path"]) { return false; }
    let identity = get(subject, "identity");
    match text(identity, "kind") {
        Some("file") => {
            if !nonempty(text(subject, "name")) || !get(subject, "local_path").text().is_ok_and(|value| !value.contains('\0')) { return false; }
            let format = text(identity, "format").unwrap_or("");
            let architecture = get(identity, "architecture");
            keys_are(identity, &["kind", "sha256", "selection", "format", "architecture"]) &&
                is_digest(text(identity, "sha256").unwrap_or("")) && is_subject_format(format) &&
                valid_architecture(architecture, format) && validate_selection(get(identity, "selection"), format)
        }
        Some("url") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "url", "origin"]) && nonempty(text(identity, "url")) && (get(identity, "origin") == &Null || get(identity, "origin").text().is_ok()),
        Some("process") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "pid", "start_time", "executable_sha256"]) && u64_value(get(identity, "pid")).is_some_and(|pid| pid > 0) && nonempty(text(identity, "start_time")) && (get(identity, "executable_sha256") == &Null || is_digest(text(identity, "executable_sha256").unwrap_or(""))),
        Some("session") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "session_kind", "id", "target"]) && matches!(text(identity, "session_kind"), Some("rizin" | "gdb")) && nonempty(text(identity, "id")) && matches!(text(get(identity, "target"), "kind"), Some("file" | "unknown")),
        Some("unknown") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "reason"]) && matches!(text(identity, "reason"), Some("derived-from-linked-evidence" | "not-observed" | "unsupported-subject" | "withheld-by-caller")),
        _ => false,
    }
}

fn validate_selection(selection: &Json, format: &str) -> bool {
    if selection == &Null { return true; }
    match text(selection, "kind") {
        Some("entry-point") => (format == "raw-binary" || format == "gamecube-dol") && keys_are(selection, &["kind", "entry_point"]) && text(selection, "entry_point").is_some_and(|value| value.strip_prefix("0x").is_some_and(|digits| !digits.is_empty() && digits.len() <= 16 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))),
        Some("esp-flash") => format == "esp-flash-image" && keys_are(selection, &["kind", "flash_offset", "partition_table_offset"]) && ["flash_offset", "partition_table_offset"].iter().all(|key| get(selection, key) == &Null || u64_value(get(selection, key)).is_some_and(|value| value <= u32::MAX as u64)),
        Some("universal-slice") => format == "mach-o-universal" && keys_are(selection, &["kind", "offset", "size", "cpu_type", "cpu_subtype"]) && u64_value(get(selection, "offset")).is_some() && u64_value(get(selection, "size")).is_some_and(|size| size > 0) && ["cpu_type", "cpu_subtype"].iter().all(|key| get(selection, key) == &Null || u64_value(get(selection, key)).is_some_and(|value| value <= u32::MAX as u64)),
        _ => false,
    }
}

fn valid_architecture(value: &Json, format: &str) -> bool {
    if value == &Null { return true; }
    let Some(architecture) = value.text().ok() else { return false };
    if format == "gamecube-dol" { return architecture == "powerpc"; }
    if format == "raw-binary" { return matches!(architecture, "6502" | "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "m68k" | "hexagon" | "xtensa"); }
    matches!(architecture, "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "hexagon" | "xtensa")
}

fn validate_relationship_coverage(value: &Json) -> bool {
    if value == &Null { return true; }
    match text(value, "status") {
        Some("complete") => keys_are_with_optional(value, &["status"], &["diagnostics", "discovery"]),
        Some("partial") => keys_are_with_optional(value, &["status", "limitations"], &["limited_directions", "diagnostics", "discovery"]) && array(value, "limitations").is_some_and(|items| !items.is_empty()),
        Some("unknown") => keys_are_with_optional(value, &["status", "reason"], &["limited_directions", "diagnostics", "discovery"]) && nonempty(text(value, "reason")),
        _ => false,
    }
}

fn validate_location(value: &Json) -> bool {
    match text(value, "kind") {
        Some("address") => keys_are(value, &["kind", "address"]) && nonempty(text(value, "address")),
        Some("address-range") => keys_are(value, &["kind", "start", "end"]) && nonempty(text(value, "start")) && nonempty(text(value, "end")),
        Some("artifact-path") => keys_are(value, &["kind", "path"]) && nonempty(text(value, "path")),
        Some("file-offset") => keys_are(value, &["kind", "offset"]) && u64_value(get(value, "offset")).is_some(),
        Some("file-offset-range") => keys_are(value, &["kind", "start", "end"]) && u64_value(get(value, "start")).is_some() && u64_value(get(value, "end")).is_some(),
        _ => false,
    }
}

fn validate_unknown(value: &Json) -> std::result::Result<(), String> {
    let required = ["unknown_id", "revision", "previous_revision_digest", "revision_digest", "scope_digest", "question", "status", "severity", "domain", "supporting_evidence_ids", "contradicting_evidence_ids", "required_authority", "required_confidence", "required_environment", "recommended_probes", "relationships", "resolution", "mutation_evidence_ids"];
    if !matches!(value, Obj(_)) || !keys_are_with_optional(value, &required, &["comparison_conclusion_scope"]) { return Err("Residual unknown revision does not match its schema".into()); }
    let id = text(value, "unknown_id").unwrap_or("");
    let revision = u64_value(get(value, "revision")).ok_or("Residual unknown revision number is invalid")?;
    let previous = get(value, "previous_revision_digest");
    let digest = text(value, "revision_digest").unwrap_or("");
    let scope = get(value, "scope_digest");
    if revision == 0 || !is_prefixed_digest(id, "unk") || !is_digest(digest) ||
        (previous != &Null && !is_digest(previous.text().unwrap_or(""))) ||
        (scope != &Null && !is_digest(scope.text().unwrap_or(""))) ||
        ((revision == 1) != (previous == &Null)) || !nonempty(text(value, "question")) ||
        !nonempty(text(value, "domain")) ||
        !matches!(text(value, "status"), Some("open" | "investigating" | "blocked" | "contradicted" | "resolved")) ||
        !matches!(text(value, "severity"), Some("low" | "medium" | "high" | "critical")) ||
        !matches!(text(value, "required_confidence"), Some("observed" | "derived" | "inferred")) { return Err("Residual unknown identity or revision facts are invalid".into()); }
    let authority = get(value, "required_authority");
    if authority != &Null && !matches!(authority.text().ok(), Some("shipped-artifact" | "controlled-replay" | "historical-reference" | "external-service" | "analyst-inference")) { return Err("Residual unknown authority is invalid".into()); }
    for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
        let ids = array(value, field).ok_or("Residual unknown evidence references must be arrays")?;
        if field == "mutation_evidence_ids" && ids.is_empty() { return Err("Residual unknown mutation evidence is required".into()); }
        let mut unique = BTreeSet::new();
        for item in ids {
            let evidence_id = item.text().map_err(|_| "Residual unknown Evidence ID is invalid")?;
            if !is_prefixed_digest(evidence_id, "ev") || !unique.insert(evidence_id) { return Err("Residual unknown Evidence ID is invalid or duplicated".into()); }
        }
    }
    if text(value, "status") == Some("contradicted") && array(value, "contradicting_evidence_ids").is_some_and(|ids| ids.is_empty()) { return Err("Contradicted status requires contradicting Evidence".into()); }
    let support: BTreeSet<&str> = array(value, "supporting_evidence_ids").unwrap_or(&[]).iter().filter_map(|item| item.text().ok()).collect();
    let oppose: BTreeSet<&str> = array(value, "contradicting_evidence_ids").unwrap_or(&[]).iter().filter_map(|item| item.text().ok()).collect();
    if support.iter().any(|id| oppose.contains(id)) { return Err("Evidence cannot simultaneously support and contradict".into()); }
    let probes = array(value, "recommended_probes").ok_or("Residual unknown probes must be an array")?;
    if !probes.iter().all(|probe| keys_are(probe, &["operation", "rationale"]) && nonempty(text(probe, "operation")) && nonempty(text(probe, "rationale"))) { return Err("Residual unknown probes are invalid".into()); }
    let relationships = array(value, "relationships").ok_or("Residual unknown relationships must be an array")?;
    let mut relationship_set = BTreeSet::new();
    if !relationships.iter().all(|relationship| {
        let kind = text(relationship, "type").unwrap_or("");
        let related = text(relationship, "unknown_id").unwrap_or("");
        keys_are(relationship, &["type", "unknown_id"]) && matches!(kind, "depends-on" | "related-to" | "contradicts") && is_prefixed_digest(related, "unk") && related != id && relationship_set.insert((kind.to_owned(), related.to_owned()))
    }) { return Err("Residual unknown relationships are invalid".into()); }
    let resolution = get(value, "resolution");
    if (text(value, "status") == Some("resolved")) != (resolution != &Null) { return Err("Residual unknown resolution does not match status".into()); }
    if resolution != &Null {
        let disposition = text(resolution, "disposition").unwrap_or("");
        let ids = array(resolution, "evidence_ids").ok_or("Residual unknown resolution Evidence is invalid")?;
        let resolution_keys = ["disposition", "rationale", "evidence_ids"];
        if !keys_are(resolution, &resolution_keys) || !nonempty(text(resolution, "rationale")) || !matches!(disposition, "verified" | "withdrawn" | "out-of-scope") || (disposition == "verified" && ids.is_empty()) || !ids.iter().all(|item| item.text().is_ok_and(|id| is_prefixed_digest(id, "ev"))) { return Err("Residual unknown resolution is invalid".into()); }
        if disposition == "verified" && ids.iter().filter_map(|item| item.text().ok()).any(|evidence_id| !support.contains(evidence_id)) { return Err("Verified resolution Evidence must support the unknown".into()); }
    }
    let required_environment = get(value, "required_environment");
    if required_environment != &Null && (!keys_are(required_environment, &["id", "platform", "architecture", "isolation"]) || ["id", "platform", "architecture", "isolation"].iter().any(|key| get(required_environment, key) != &Null && get(required_environment, key).text().is_err())) { return Err("Residual unknown environment requirement is invalid".into()); }
    let semantic = Obj(match value {
        Obj(fields) => fields.iter().filter(|(key, _)| key.as_str() != "revision_digest").map(|(key, value)| (key.clone(), value.clone())).collect(),
        _ => crate::JsonObject::new(),
    });
    if digest_json(&semantic)? != digest { return Err("Residual unknown revision digest does not match".into()); }
    let mut immutable = BTreeMap::new();
    immutable.insert("domain".into(), s(text(value, "domain").unwrap_or("").trim()));
    immutable.insert("question".into(), s(&normalize_question(text(value, "question").unwrap_or(""))));
    immutable.insert("scope_digest".into(), scope.clone());
    if has(value, "comparison_conclusion_scope") { immutable.insert("comparison_conclusion_scope".into(), get(value, "comparison_conclusion_scope").clone()); }
    if format!("unk_{}", digest_json(&Obj(immutable.into_iter().collect()))?) != id { return Err("Residual unknown ID does not match its immutable identity".into()); }
    Ok(())
}

fn validate_unknown_graph(unknowns: &[Json], records: &[Json]) -> Result<()> {
    let mut histories: BTreeMap<String, Vec<&Json>> = BTreeMap::new();
    let evidence_by_id: BTreeMap<&str, &Json> = records.iter().filter_map(|record| Some((text(record, "evidence_id")?, record))).collect();
    for unknown in unknowns {
        for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
            for id in array(unknown, field).unwrap_or(&[]) {
                let id = id.text().map_err(|_| "Residual unknown evidence reference is invalid")?;
                if !evidence_by_id.contains_key(id) { return Err(format!("Residual unknown references missing Evidence {id}")); }
            }
        }
        if let Json::Obj(resolution) = get(unknown, "resolution") {
            if let Some(ids) = resolution.get("evidence_ids").and_then(|value| value.array().ok()) {
                for id in ids {
                    let id = id.text().map_err(|_| "Residual unknown resolution Evidence is invalid")?;
                    let Some(evidence) = evidence_by_id.get(id).copied() else { return Err(format!("Residual unknown resolution references missing Evidence {id}")); };
                    if text(&Json::Obj(resolution.clone()), "disposition") == Some("verified") && !evidence_qualifies_unknown(unknown, evidence) { return Err(format!("Verified resolution Evidence {id} does not qualify")); }
                }
            }
        }
        let unknown_id = text(unknown, "unknown_id").unwrap_or("").to_owned();
        histories.entry(unknown_id.clone()).or_default().push(unknown);
    }
    let mut current = BTreeMap::new();
    for (id, revisions) in &histories {
        let mut ordered = revisions.clone();
        ordered.sort_by_key(|unknown| u64_value(get(unknown, "revision")).unwrap_or(0));
        for (index, unknown) in ordered.iter().enumerate() {
            if u64_value(get(unknown, "revision")) != Some(index as u64 + 1) {
                return Err(format!("Residual unknown revision history has a gap: {id}"));
            }
            if index > 0 && get(unknown, "previous_revision_digest") != get(ordered[index - 1], "revision_digest") {
                return Err(format!("Residual unknown revision chain is invalid: {id}"));
            }
        }
        if let Some(head) = ordered.last() { current.insert(id.clone(), *head); }
    }
    for unknown in unknowns {
        for relationship in array(unknown, "relationships").unwrap_or(&[]) {
            let target = text(relationship, "unknown_id").unwrap_or("");
            if !histories.contains_key(target) { return Err(format!("Residual unknown references missing question {target}")); }
        }
    }
    let mut colors: BTreeMap<String, u8> = BTreeMap::new();
    for root in current.keys() {
        if colors.get(root).copied() == Some(2) { continue; }
        let mut stack = vec![(root.clone(), false)];
        while let Some((node, exiting)) = stack.pop() {
            if exiting { colors.insert(node, 2); continue; }
            match colors.get(&node).copied().unwrap_or(0) {
                1 => return Err(format!("Residual unknown dependency cycle: {node}")),
                2 => continue,
                _ => {}
            }
            colors.insert(node.clone(), 1);
            stack.push((node.clone(), true));
            if let Some(head) = current.get(&node) {
                for relationship in array(head, "relationships").unwrap_or(&[]) {
                    if text(relationship, "type") != Some("depends-on") { continue; }
                    let dependency = text(relationship, "unknown_id").unwrap_or("").to_owned();
                    if colors.get(&dependency).copied() == Some(1) { return Err(format!("Residual unknown dependency cycle: {dependency}")); }
                    if colors.get(&dependency).copied() != Some(2) { stack.push((dependency, false)); }
                }
            }
        }
    }
    Ok(())
}

fn evidence_qualifies_unknown(unknown: &Json, evidence: &Json) -> bool {
    if array(unknown, "contradicting_evidence_ids").is_some_and(|items| !items.is_empty()) { return false; }
    let required_authority = get(unknown, "required_authority");
    if required_authority != &Null && required_authority != get(evidence, "authority") { return false; }
    let rank = |value: Option<&str>| match value { Some("inferred") => 1, Some("derived") => 2, Some("observed") => 3, _ => 0 };
    if rank(text(evidence, "confidence")) < rank(text(unknown, "required_confidence")) { return false; }
    let required = get(unknown, "required_environment");
    if required == &Null { return true; }
    let actual = get(evidence, "environment");
    if actual == &Null { return false; }
    ["id", "platform", "architecture", "isolation"].iter().all(|key| get(required, key) == &Null || get(required, key) == get(actual, key))
}

fn evidence_id(record: &Json) -> Result<String> {
    let subject = get(get(record, "subject"), "identity").clone();
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".to_owned(), subject);
    for key in ["provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"] {
        semantic.insert(key.to_owned(), get(record, key).clone());
    }
    let canonical = canonical_json(&Obj(semantic.into_iter().collect()));
    Ok(format!("ev_{}", digest_bytes(canonical.as_bytes())?))
}

pub(crate) fn digest_json(value: &Json) -> Result<String> { digest_bytes(canonical_json(value).as_bytes()) }

fn digest_bytes(value: &[u8]) -> Result<String> {
    let mut digest = Digest::new();
    digest.update(value)?;
    Ok(digest.finish())
}

fn normalize_question(value: &str) -> String { value.split_whitespace().collect::<Vec<_>>().join(" ") }

fn is_subject_format(value: &str) -> bool {
    matches!(value, "hopper" | "analysis-database" | "mach-o" | "elf" | "pe" | "dos-mz" | "dos-com" | "zip" | "ipa" | "apk" | "msix" | "appx" | "hap" | "hsp" | "app-pack" | "asar" | "ines" | "godot-pck" | "unityfs" | "wxapkg" | "uimage" | "android-boot-image" | "android-ota-payload" | "dmg" | "pkg" | "plist" | "javascript" | "uefi" | "source-map" | "directory" | "file" | "unknown" | "mach-o-universal" | "javascript-bundle" | "entitlements" | "pyinstaller" | "node-sea" | "dotnet-bundle" | "bun-standalone" | "deno-standalone" | "intel-hex" | "srec" | "esp-image" | "uf2" | "dfuse" | "esp-flash-image" | "fit" | "ntfs-mft" | "raw-binary" | "gamecube-dol")
}

fn keys_are(value: &Json, required: &[&str]) -> bool {
    matches!(value, Obj(fields) if fields.len() == required.len() && required.iter().all(|key| fields.contains_key(*key)))
}

fn keys_are_with_optional(value: &Json, required: &[&str], optional: &[&str]) -> bool {
    matches!(value, Obj(fields) if required.iter().all(|key| fields.contains_key(*key)) && fields.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())))
}

fn nonempty(value: Option<&str>) -> bool { value.is_some_and(|value| !value.is_empty()) }

fn is_digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) }

fn is_prefixed_digest(value: &str, prefix: &str) -> bool { value.starts_with(&format!("{prefix}_")) && is_digest(value.get(prefix.len() + 1..).unwrap_or("")) }

pub(crate) fn canonical_json(value: &Json) -> String {
    match value {
        Null => "null".into(),
        Bool(value) => if *value { "true" } else { "false" }.into(),
        Num(raw) => canonical_number(raw),
        Str(value) => quote_jcs(value),
        Arr(items) => format!("[{}]", items.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Obj(fields) => {
            let mut keys = fields.keys().collect::<Vec<_>>();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            format!("{{{}}}", keys.into_iter().map(|key| format!("{}:{}", quote_jcs(key), canonical_json(fields.get(key).unwrap_or(&Null)))).collect::<Vec<_>>().join(","))
        }
    }
}

fn quote_jcs(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('\"');
    out
}

fn canonical_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else { return raw.to_owned() };
    if !value.is_finite() { return raw.to_owned(); }
    if value == 0.0 { return "0".into(); }
    let mut shortest = format!("{value:?}");
    if let Some(index) = shortest.find('e') {
        let mantissa = shortest[..index].trim_end_matches('0').trim_end_matches('.').to_owned();
        let exponent = shortest[index + 1..].parse::<i32>().unwrap_or(0);
        if (-6..21).contains(&exponent) {
            let negative = mantissa.starts_with('-');
            let body = mantissa.trim_start_matches('-');
            let dot = body.find('.').unwrap_or(body.len()) as i32;
            let digits = body.replace('.', "");
            let position = dot + exponent;
            let expanded = if position <= 0 {
                format!("0.{}{}", "0".repeat((-position) as usize), digits)
            } else if position as usize >= digits.len() {
                format!("{}{}", digits, "0".repeat(position as usize - digits.len()))
            } else {
                format!("{}.{}", &digits[..position as usize], &digits[position as usize..])
            };
            return format!("{}{}", if negative { "-" } else { "" }, expanded.trim_end_matches('.'));
        }
        shortest = format!("{}e{}{}", mantissa, if exponent >= 0 { "+" } else { "" }, exponent);
        return shortest;
    }
    shortest = shortest.trim_end_matches(".0").to_owned();
    shortest
}
mod verification {
use super::*;
fn arrays<'a>(value: &'a Json, field: &str) -> Result<&'a [Json]> {
    array(value, field).ok_or_else(|| format!("{field} must be an array"))
}

fn need_text<'a>(value: &'a Json, field: &str) -> Result<&'a str> {
    text(value, field).filter(|item| !item.is_empty()).ok_or_else(|| format!("{field} must be nonempty text"))
}

fn num(value: usize) -> Json { Num(value.to_string()) }

fn str_array(values: impl IntoIterator<Item = String>) -> Json { Arr(values.into_iter().map(|value| s(&value)).collect()) }

fn text_vec(value: &Json, field: &str) -> Vec<String> {
    array(value, field).unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()
}

fn comparison_source_ids(record: &Json) -> Result<Vec<String>> {
    fn side(parameters: &Json, single: &str, multiple: &str) -> Result<Vec<String>> {
        let one = if has(parameters, single) {
            Some(get(parameters, single).text().map_err(|_| "Comparison Evidence source ID is invalid")?.to_owned())
        } else { None };
        let many: Option<Vec<String>> = if has(parameters, multiple) {
            Some(array(parameters, multiple).ok_or("Comparison Evidence source IDs are invalid")?.iter()
                .map(|value| value.text().map(|id| id.to_owned()).map_err(|_| "Comparison Evidence source ID is invalid".to_owned()))
                .collect::<Result<Vec<String>>>()?)
        } else { None };
        if one.as_ref().is_some_and(|id| !is_prefixed_digest(id, "ev")) ||
            many.as_ref().is_some_and(|ids| ids.is_empty() || ids.iter().any(|id| !is_prefixed_digest(id, "ev"))) {
            return Err("Comparison Evidence source ID is invalid".into());
        }
        if let (Some(one), Some(many)) = (&one, &many) {
            if many.len() != 1 || many[0] != *one { return Err("Comparison Evidence source representations disagree".into()); }
        }
        let selected = one.map(|value| vec![value]).or(many).unwrap_or_default();
        if selected.is_empty() { return Err("Comparison Evidence omitted its source parameters".into()); }
        let unique: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
        if unique.len() != selected.len() { return Err("Comparison Evidence repeats a source within one side".into()); }
        Ok(selected)
    }
    let parameters = get(record, "parameters");
    let left = side(parameters, "left_evidence_id", "left_evidence_ids")?;
    let right = side(parameters, "right_evidence_id", "right_evidence_ids")?;
    let mut expected = left.into_iter().chain(right).collect::<Vec<_>>();
    expected.sort();
    expected.dedup();
    let mut actual = text_vec(record, "evidence_links");
    actual.sort();
    actual.dedup();
    if expected != actual { return Err("Comparison Evidence closure disagrees with its source parameters".into()); }
    Ok(expected)
}

fn validate_comparison_evidence(record: &Json, operation: &str) -> Result<()> {
    let (predicate, provider_id, provider_name, provider_version, process_provider) = match operation {
        "compare_artifacts" => ("rea.artifact-comparison", "rea-artifact-comparison", "REA artifact comparison", "1", false),
        "compare_functions" => ("rea.function-comparison", "rea-function-comparison", "REA function comparison", "1", false),
        "compare_process_captures" => ("rea.process-comparison", "rea-process", "REA process capture", "3", true),
        _ => return Err("Static/runtime correlation requires comparison Evidence".into()),
    };
    let provider = get(record, "provider");
    let provider_matches = text(provider, "id") == Some(provider_id) &&
        text(provider, "version") == Some(provider_version) &&
        if process_provider { matches!(text(provider, "name"), Some("REA process capture" | "REA deterministic process harness")) }
        else { text(provider, "name") == Some(provider_name) };
    let identity = get(get(record, "subject"), "identity");
    if text(record, "predicate_type") != Some(predicate) || !provider_matches ||
        text(record, "confidence") != Some("derived") || text(record, "authority") != Some("analyst-inference") ||
        text(identity, "kind") != Some("unknown") || text(identity, "reason") != Some("derived-from-linked-evidence") {
        return Err("Comparison Evidence operation, predicate, provider, or citations disagree".into());
    }
    let source_ids = comparison_source_ids(record)?;
    let source_set: BTreeSet<&str> = source_ids.iter().map(String::as_str).collect();
    let result = get(record, "normalized_result");
    let mut nested = Vec::new();
    match operation {
        "compare_artifacts" => {
            let changes = arrays(result, "changes")?;
            for change in changes {
                if !matches!(text(change, "classification"), Some("added" | "removed" | "changed" | "unknown" | "contradiction")) || !need_text(change, "logical_path").is_ok() {
                    return Err("Artifact comparison Evidence result is invalid".into());
                }
                nested.extend(text_vec(change, "evidence_links"));
            }
            nested.extend(text_vec(result, "integrity_mismatch_evidence_ids"));
        }
        "compare_functions" => {
            for dimension in arrays(result, "dimensions")? {
                if !matches!(text(dimension, "status"), Some("unchanged" | "changed" | "unknown")) ||
                    !matches!(text(dimension, "conclusion_kind"), Some("derived_relationship" | "contradiction" | "unresolved_branch")) {
                    return Err("Function comparison Evidence result is invalid".into());
                }
                nested.extend(text_vec(dimension, "evidence_links"));
            }
        }
        "compare_process_captures" => {
            for dimension in ["terminal", "interaction", "exit", "filesystem", "process"] {
                if !matches!(text(result, dimension), Some("unchanged" | "added" | "removed" | "changed" | "truncated" | "unknown" | "contradiction")) {
                    return Err("Process comparison Evidence result is invalid".into());
                }
            }
        }
        _ => unreachable!(),
    }
    if nested.iter().any(|id| !source_set.contains(id.as_str())) {
        return Err("Comparison finding cites Evidence outside its top-level closure".into());
    }
    Ok(())
}

fn stable_id(value:&str)->bool {
    let mut bytes=value.bytes();bytes.next().is_some_and(|byte|byte.is_ascii_alphabetic())&&bytes.all(|byte|byte.is_ascii_alphanumeric()||b"._:/-".contains(&byte))
}

pub(super) fn verify_reconstruction(args: &Json) -> Result<Json> {
    let raw_spec = args.get("specification")?;
    let specification = normalize_reconstruction_spec(raw_spec)?;
    let bundle = current_bundle()?;
    let records: BTreeMap<String, &Json> = bundle.records.iter().filter_map(|record| text(record, "evidence_id").map(|id| (id.to_owned(), record))).collect();
    let heads = reconstruction_unknown_heads(&bundle.unknowns);
    let mut results = Vec::new();
    let mut visual_selectors = BTreeSet::new();
    for (index, claim) in arrays(&specification, "claims")?.iter().enumerate() {
        let result = evaluate_reconstruction_claim(claim, index, &records, &heads)?;
        if text(claim, "kind") == Some("visual") {
            let key = format!("visual\0{}\0{}\0{}\0{}", text(claim, "comparison_evidence_id").unwrap_or(""),
                text(claim, "dimension").unwrap_or(""), text_vec(&result, "left_evidence_ids").first().map(String::as_str).unwrap_or(""),
                text_vec(&result, "right_evidence_ids").first().map(String::as_str).unwrap_or(""));
            if !visual_selectors.insert(key) { return Err("Claim comparison selectors must be unique".into()); }
        }
        results.push(result);
    }
    results.sort_by_key(|item| text(item, "claim_id").unwrap_or("").to_owned());
    let failed = results.iter().filter(|item| text(item, "status") == Some("fail")).count();
    let unresolved = results.iter().filter(|item| text(item, "status") == Some("unknown")).count();
    let status = if failed > 0 { "fail" } else if unresolved > 0 { "unknown" } else { "pass" };
    let direct_evidence_links = unique_strings(results.iter().flat_map(|item| text_vec(item, "evidence_links")));
    let probes = reconstruction_probe_output(&results, &heads);
    let mut digest_spec = specification.clone();
    if let Obj(fields) = &mut digest_spec { if let Some(Arr(claims)) = fields.get_mut("claims") { claims.sort_by_key(|claim| text(claim, "claim_id").unwrap_or("").to_owned()); } }
    let spec_sha = super::digest_json(&digest_spec)?;
    let kind_count = |kinds: &[&str]| results.iter().filter(|item| kinds.contains(&text(item, "kind").unwrap_or(""))).count();
    let verification = obj(vec![
        ("status", s(status)), ("specification_sha256", s(&spec_sha)),
        ("summary", obj(vec![
            ("total", num(results.len())), ("passed", num(results.iter().filter(|item| text(item, "status") == Some("pass")).count())),
            ("failed", num(failed)), ("unknown", num(unresolved)),
            ("behavioral", num(kind_count(&["behavioral"]))),
            ("structural", num(kind_count(&["structural-function", "structural-artifact"]))),
            ("visual", num(kind_count(&["visual"]))),
        ])),
        ("claims", obj(vec![("items", Arr(results.clone()))])),
        ("recommended_probes", Arr(probes.clone())), ("evidence_links", str_array(direct_evidence_links.clone())),
        ("limitations", str_array(vec!["Pass means every declared claim passed; it does not establish global implementation equivalence.".into()])),
    ]);
    let closure_ids = evidence_closure(&direct_evidence_links, &records)?;
    let evidence_links = str_array(closure_ids.clone());
    let claim_ids = arrays(&specification, "claims")?.iter().filter_map(|claim| text(claim, "claim_id").map(str::to_owned)).collect::<Vec<_>>();
    let provider = obj(vec![("id", s("rea-reconstruction-verifier")), ("name", s("REA reconstruction verifier")), ("version", s("1"))]);
    let profile_parameters = obj(vec![("workflow_revision", Num("2".into()))]);
    let profile_digest = super::digest_json(&obj(vec![("provider", provider.clone()), ("parameters", profile_parameters.clone())]))?;
    let mut evidence = obj(vec![
        ("evidence_id", s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format", Num("2".into())),
        ("subject", obj(vec![("identity", obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))])), ("name", Null), ("local_path", Null)])),
        ("provider", provider.clone()),
        ("analysis_profile", obj(vec![("provider", provider), ("parameters", profile_parameters), ("digest", s(&profile_digest))])),
        ("predicate_type", s("rea.reconstruction-verification")), ("operation", s("verify_reconstruction")),
        ("parameters", obj(vec![("specification_sha256", s(&spec_sha)), ("claim_ids", str_array(claim_ids))])),
        ("raw_result", Null), ("normalized_result", verification.clone()), ("confidence", s("derived")),
        ("authority", s("analyst-inference")), ("environment", Null), ("limitations", get(&verification, "limitations").clone()),
        ("relationship_coverage", Null), ("locations", Arr(Vec::new())), ("evidence_links", evidence_links.clone()),
    ]);
    let evidence_id = super::evidence_id(&evidence)?;
    if let Obj(fields) = &mut evidence { fields.insert("evidence_id".into(), s(&evidence_id)); }
    super::validate_record(&evidence)?;
    let mut sources = Vec::new();
    for id in closure_ids {
        let source = records.get(&id).ok_or_else(|| format!("Missing evidence from reconstruction verification closure: {id}"))?;
        sources.push((*source).clone());
    }
    let unresolved_unknown = if status == "unknown" {
        Some(obj(vec![
            ("question", s(&format!("Does the reconstruction satisfy every declared claim? (Evidence {evidence_id})"))),
            ("severity", s("high")), ("domain", s("reconstruction-verification")),
            ("supporting_evidence_ids", str_array(vec![evidence_id.clone()])), ("contradicting_evidence_ids", Arr(Vec::new())),
            ("required_authority", Null), ("required_confidence", s("derived")), ("required_environment", Null),
            ("recommended_probes", probe_unknown_inputs(&probes)), ("relationships", Arr(Vec::new())),
        ]))
    } else { None };
    let mut retained_sources = sources.clone();
    retained_sources.push(evidence.clone());
    super::retain_session_evidence(retained_sources, Vec::new())?;
    if let Some(question) = unresolved_unknown { super::retain_question(question)?; }
    Ok(evidence)
}

fn normalize_reconstruction_spec(input: &Json) -> Result<Json> {
    let name = text(input, "name").ok_or("specification.name is required")?.trim();
    if name.is_empty() { return Err("specification.name must be nonempty".into()); }
    let raw_claims = arrays(input, "claims")?;
    if raw_claims.is_empty() { return Err("specification.claims must contain at least one claim".into()); }
    let mut claims = Vec::new();
    let mut claim_ids = BTreeSet::new();
    let mut selectors = BTreeSet::new();
    for (index, raw) in raw_claims.iter().enumerate() {
        let claim_id = text(raw, "claim_id").filter(|value| stable_id(value)).ok_or_else(|| format!("claims[{index}].claim_id is invalid"))?;
        if !claim_ids.insert(claim_id.to_owned()) { return Err("Claim IDs must be unique".into()); }
        let title = text(raw, "title").map(str::trim).filter(|value| !value.is_empty()).ok_or_else(|| format!("claims[{index}].title is required"))?;
        let comparison_id = text(raw, "comparison_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or_else(|| format!("claims[{index}].comparison_evidence_id is invalid"))?;
        let kind = text(raw, "kind").ok_or_else(|| format!("claims[{index}].kind is required"))?;
        let dimension = text(raw, "dimension").filter(|value| !value.is_empty()).ok_or_else(|| format!("claims[{index}].dimension is required"))?;
        let kind_ok = match kind {
            "behavioral" => ["overall", "terminal", "interaction", "exit", "filesystem", "process"].contains(&dimension),
            "structural-function" => ["overall", "identity", "pseudocode", "assembly", "comments", "calls", "references", "strings_names", "cfg"].contains(&dimension),
            "structural-artifact" | "visual" => dimension == "overall",
            _ => false,
        };
        if !kind_ok { return Err(format!("claims[{index}] has an unsupported kind or dimension")); }
        let mut claim = obj(vec![("claim_id", s(claim_id)), ("title", s(title)), ("comparison_evidence_id", s(comparison_id)), ("kind", s(kind)), ("dimension", s(dimension))]);
        if kind == "visual" {
            if get(raw, "source_evidence") != &Null {
                let selector = get(raw, "source_evidence");
                let before = text(selector, "before_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or("Visual source_evidence.before_evidence_id is invalid")?;
                let after = text(selector, "after_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or("Visual source_evidence.after_evidence_id is invalid")?;
                if let Obj(fields) = &mut claim { fields.insert("source_evidence".into(), obj(vec![("before_evidence_id", s(before)), ("after_evidence_id", s(after))])); }
            }
        }
        let key = format!("{kind}\0{comparison_id}\0{dimension}\0{}", if kind == "visual" { get(&claim, "source_evidence").string() } else { String::new() });
        if !selectors.insert(key) { return Err("Claim comparison selectors must be unique".into()); }
        claims.push(claim);
    }
    Ok(obj(vec![("name", s(name)), ("claims", Arr(claims))]))
}

fn evaluate_reconstruction_claim(claim: &Json, _index: usize, records: &BTreeMap<String, &Json>, heads: &BTreeMap<String, &Json>) -> Result<Json> {
    let id = text(claim, "comparison_evidence_id").unwrap_or("");
    let comparison = records.get(id).ok_or_else(|| format!("Missing comparison Evidence {id}"))?;
    let kind = text(claim, "kind").unwrap_or("");
    let expected_op = match kind { "behavioral" => "compare_process_captures", "structural-function" => "compare_functions", "structural-artifact" => "compare_artifacts", "visual" => "compare_web_screenshots", _ => return Err("Unsupported reconstruction claim kind".into()) };
    if text(comparison, "operation") != Some(expected_op) { return Err(format!("Claim {} requires {expected_op} Evidence; selected {}", text(claim, "claim_id").unwrap_or(""), text(comparison, "operation").unwrap_or("unknown"))); }
    validate_comparison_identity(comparison)?;
    if kind != "visual" { validate_comparison_evidence(comparison, expected_op)?; }
    let (sides, observation, selected_dimensions, independent_function_change) = comparison_observation(claim, comparison, records)?;
    let all_source_ids = unique_strings(sides.0.iter().chain(sides.1.iter()).cloned());
    if kind != "visual" && !same_string_set(&text_vec(comparison, "evidence_links"), &all_source_ids) { return Err("Comparison Evidence closure disagrees with its parameters".into()); }
    if kind == "visual" && !text_vec(comparison, "evidence_links").is_empty() && !same_string_set(&text_vec(comparison, "evidence_links"), &all_source_ids) { return Err("Screenshot comparison Evidence links disagree with its artifact inputs".into()); }
    let sources = all_source_ids.iter().map(|source_id| records.get(source_id).copied().ok_or_else(|| format!("Missing source Evidence {source_id}"))).collect::<Result<Vec<_>>>()?;
    validate_source_types(kind, &sources)?;
    let mut blockers = authority_limitations(kind, &sources, &sides);
    let mut diagnostics = Vec::new();
    if kind == "structural-function" && (text(claim, "dimension") == Some("calls") || (text(claim, "dimension") == Some("overall") && !independent_function_change)) {
        for source in &sources {
            let (source_blockers, source_diagnostics) = function_call_coverage(source);
            blockers.extend(source_blockers.into_iter().map(|reason| format!("Source {}: {reason}", text(source, "evidence_id").unwrap_or(""))));
            diagnostics.extend(source_diagnostics.into_iter().map(|reason| format!("Source {}: {reason}", text(source, "evidence_id").unwrap_or(""))));
        }
    }
    blockers.extend(process_source_coverage(kind, text(claim, "dimension").unwrap_or("overall"), &sources, &observation.0));
    if kind == "structural-artifact" {
        blockers.extend(artifact_source_replay(&sides, records, comparison, &observation.0)?);
    }
    if kind == "visual" {
        blockers.extend(screenshot_source_replay(&sides, records, comparison)?);
    }
    let unknowns = relevant_reconstruction_unknowns(heads, id, &all_source_ids, &selected_dimensions);
    let observed = observation.0;
    let claim_status = if !blockers.is_empty() { "unknown" }
        else if ["changed", "added", "removed", "contradiction"].contains(&observed.as_str()) { "fail" }
        else if ["unknown", "truncated"].contains(&observed.as_str()) || !unknowns.is_empty() { "unknown" }
        else { "pass" };
    let mut limitations = text_vec(comparison, "limitations");
    limitations.extend(observation.1);
    limitations.extend(blockers);
    limitations.extend(diagnostics);
    limitations.extend(unknowns.iter().filter_map(|unknown| text(unknown, "question").map(|question| format!("Residual unknown: {question}"))));
    let mut links = vec![id.to_owned()];
    links.extend(all_source_ids.clone());
    let left_ids = unique_strings(sides.0);
    let right_ids = unique_strings(sides.1);
    Ok(obj(vec![
        ("claim_id", get(claim, "claim_id").clone()), ("kind", get(claim, "kind").clone()), ("dimension", get(claim, "dimension").clone()),
        ("status", s(claim_status)), ("observed_status", s(&observed)), ("comparison_evidence_id", s(id)),
        ("left_evidence_ids", str_array(left_ids)), ("right_evidence_ids", str_array(right_ids)),
        ("evidence_links", str_array(unique_strings(links))),
        ("unknown_ids", str_array(unknowns.iter().filter_map(|unknown| text(unknown, "unknown_id").map(str::to_owned)).collect::<Vec<_>>())),
        ("limitations", str_array(unique_strings(limitations))),
    ]))
}

fn validate_comparison_identity(evidence: &Json) -> Result<()> {
    let operation = text(evidence, "operation").unwrap_or("");
    let (predicate, provider_id, provider_name, provider_version) = match operation {
        "compare_artifacts" => ("rea.artifact-comparison", "rea-artifact-comparison", "REA artifact comparison", "1"),
        "compare_functions" => ("rea.function-comparison", "rea-function-comparison", "REA function comparison", "1"),
        "compare_process_captures" => ("rea.process-comparison", "rea-process", "REA process capture", "3"),
        "compare_web_screenshots" => ("rea.web-screenshot-diff", "rea-cdp-browser", "REA Chrome DevTools Protocol observation provider", "2"),
        _ => return Err("Comparison Evidence identity or authority disagrees".into()),
    };
    let identity = get(get(evidence, "subject"), "identity");
    if text(evidence, "predicate_type") != Some(predicate)
        || text(get(evidence, "provider"), "id") != Some(provider_id)
        || (if operation == "compare_process_captures" {
            !matches!(text(get(evidence, "provider"), "name"), Some("REA process capture" | "REA deterministic process harness"))
        } else { text(get(evidence, "provider"), "name") != Some(provider_name) })
        || text(get(evidence, "provider"), "version") != Some(provider_version)
        || text(evidence, "confidence") != Some("derived")
        || text(evidence, "authority") != Some("analyst-inference")
        || text(identity, "kind") != Some("unknown")
        || text(identity, "reason") != Some("derived-from-linked-evidence")
    { return Err("Comparison Evidence identity or authority disagrees".into()); }
    Ok(())
}

fn comparison_observation(claim: &Json, evidence: &Json, records: &BTreeMap<String, &Json>) -> Result<((Vec<String>, Vec<String>), (String, Vec<String>), Vec<String>, bool)> {
    let operation = text(evidence, "operation").unwrap_or("");
    let kind = text(claim, "kind").unwrap_or("");
    let dimension = text(claim, "dimension").unwrap_or("overall");
    let result = get(evidence, "normalized_result");
    let mut selected_dimensions = vec![dimension.to_owned()];
    let mut independent_function_change = false;
    let mut observation_limitations = Vec::new();
    let (sides, observed) = if operation == "compare_web_screenshots" {
        let parameters = get(evidence, "parameters");
        let before_sha = text(parameters, "before_artifact_sha256").ok_or("Screenshot comparison is missing its before artifact digest")?;
        let after_sha = text(parameters, "after_artifact_sha256").ok_or("Screenshot comparison is missing its after artifact digest")?;
        let selected = get(claim, "source_evidence");
        let before = select_screenshot_source(records, before_sha, text(selected, "before_evidence_id"))?;
        let after = select_screenshot_source(records, after_sha, text(selected, "after_evidence_id"))?;
        let status = match text(result, "status") {
            Some("identical") => "unchanged", Some("different") => "changed", Some("dimension_mismatch") => "unknown",
            Some(value) => return Err(format!("Unsupported screenshot comparison status: {value}")), None => return Err("Screenshot comparison result has no status".into()),
        };
        if status == "unknown" { observation_limitations.push("Screenshot dimensions differ; a pixel comparison is unavailable.".into()); }
        ((vec![before], vec![after]), status.to_owned())
    } else {
        let sides = comparison_sides(evidence)?;
        let status = match operation {
            "compare_process_captures" => {
                if dimension == "overall" {
                    if text(result, "status") == Some("unchanged") && text(get(result, "first_divergence"), "status") == Some("unknown") {
                        observation_limitations.push(text(get(result, "first_divergence"), "reason").unwrap_or("Process comparison has incomplete divergence coverage.").to_owned());
                        "unknown".to_owned()
                    } else { normalize_observed_status(text(result, "status").ok_or("Process comparison result has no status")?)? }
                } else { normalize_observed_status(text(result, dimension).ok_or_else(|| format!("Process comparison dimension missing: {dimension}"))?)? }
            }
            "compare_functions" => {
                if dimension == "overall" {
                    selected_dimensions = vec!["overall".into()];
                    for item in array(result, "dimensions").unwrap_or(&[]) {
                        selected_dimensions.push(text(item, "dimension").unwrap_or("").to_owned());
                        observation_limitations.extend(text_vec(item, "limitations"));
                    }
                    independent_function_change = text(get(result, "function_match"), "status") == Some("mismatched")
                        || (text(get(result, "function_match"), "status") == Some("matched") && array(result, "dimensions").unwrap_or(&[]).iter().any(|item| text(item, "dimension") != Some("calls") && text(item, "status") == Some("changed")));
                    normalize_observed_status(text(result, "status").ok_or("Function comparison result has no status")?)?
                } else {
                    let item = array(result, "dimensions").unwrap_or(&[]).iter().find(|item| text(item, "dimension") == Some(dimension)).ok_or("Function comparison dimension missing")?;
                    observation_limitations.extend(text_vec(item, "limitations"));
                    normalize_observed_status(text(item, "status").ok_or("Function comparison dimension has no status")?)?
                }
            }
            "compare_artifacts" => normalize_observed_status(text(result, "status").ok_or("Artifact comparison result has no status")?)?,
            _ => return Err("Unsupported comparison operation".into()),
        };
        (sides, status)
    };
    let _ = kind;
    Ok((sides, (observed, unique_strings(observation_limitations)), selected_dimensions, independent_function_change))
}

fn normalize_observed_status(status: &str) -> Result<String> {
    match status {
        "unchanged" | "added" | "removed" | "changed" | "truncated" | "unknown" | "contradiction" => Ok(status.to_owned()),
        other => Err(format!("Comparison status is outside the reconstruction contract: {other}")),
    }
}

fn comparison_sides(evidence: &Json) -> Result<(Vec<String>, Vec<String>)> {
    let parameters = get(evidence, "parameters");
    let left_one = text(parameters, "left_evidence_id").map(str::to_owned);
    let right_one = text(parameters, "right_evidence_id").map(str::to_owned);
    let left_many = array(parameters, "left_evidence_ids").map(|items| items.iter().map(|item| item.text().map(str::to_owned)).collect::<Result<Vec<_>>>()).transpose()?;
    let right_many = array(parameters, "right_evidence_ids").map(|items| items.iter().map(|item| item.text().map(str::to_owned)).collect::<Result<Vec<_>>>()).transpose()?;
    if left_one.is_some() != right_one.is_some() || left_many.is_some() != right_many.is_some() { return Err("Comparison Evidence source representation omitted one side".into()); }
    let select = |one: Option<String>, many: Option<Vec<String>>| -> Result<Vec<String>> {
        if let (Some(single), Some(multiple)) = (&one, &many) { if multiple.len() != 1 || multiple[0] != *single { return Err("Comparison Evidence source representations disagree".into()); } }
        let mut selected = one.map(|value| vec![value]).or(many).unwrap_or_default();
        if selected.is_empty() || selected.iter().collect::<BTreeSet<_>>().len() != selected.len() { return Err("Comparison Evidence omitted sources or repeats a source within one side".into()); }
        selected.sort();
        Ok(selected)
    };
    Ok((select(left_one, left_many)?, select(right_one, right_many)?))
}

fn select_screenshot_source(records: &BTreeMap<String, &Json>, sha: &str, selected: Option<&str>) -> Result<String> {
    let mut matches = records.values().filter(|record| text(record, "operation") == Some("capture_web_screenshot")
        && text(record, "predicate_type") == Some("rea.web-screenshot")
        && text(get(get(record, "normalized_result"), "artifact"), "sha256") == Some(sha))
        .filter_map(|record| text(record, "evidence_id").map(str::to_owned)).collect::<Vec<_>>();
    matches.sort();
    if let Some(id) = selected {
        if matches.iter().any(|value| value == id) { return Ok(id.to_owned()); }
        return Err(format!("Screenshot comparison capture Evidence does not match its artifact digest or is missing from the bundle ({id})"));
    }
    if matches.len() != 1 { return Err("Screenshot comparison artifact does not identify exactly one captured Evidence record; provide source_evidence when the digest is ambiguous".into()); }
    Ok(matches.remove(0))
}

fn validate_source_types(kind: &str, sources: &[&Json]) -> Result<()> {
    for source in sources {
        let valid = match kind {
            "behavioral" => text(source, "operation") == Some("capture_process_scenario") && text(source, "predicate_type") == Some("rea.process-capture"),
            "structural-function" => text(source, "operation") == Some("analyze_function") && text(source, "predicate_type") == Some("rea.analysis"),
            "structural-artifact" => ["inventory_artifact", "inspect_artifact"].contains(&text(source, "operation").unwrap_or("")) && text(source, "predicate_type") == Some("rea.analysis"),
            "visual" => text(source, "operation") == Some("capture_web_screenshot") && text(source, "predicate_type") == Some("rea.web-screenshot"),
            _ => false,
        };
        if !valid { return Err("Comparison source Evidence has an unexpected observation type".into()); }
    }
    Ok(())
}

fn function_call_coverage(source: &Json) -> (Vec<String>, Vec<String>) {
    let coverage = get(source, "relationship_coverage");
    let mut blockers = match text(coverage, "status") {
        Some("complete") => Vec::new(),
        Some("partial") => text_vec(coverage, "limitations"),
        Some("unknown") => vec![text(coverage, "reason").unwrap_or("Provider did not establish relationship coverage.").to_owned()],
        _ => vec!["Provider did not report relationship coverage.".into()],
    };
    let dossier = get(source, "normalized_result");
    for unresolved in array(dossier, "unresolved_calls").unwrap_or(&[]) {
        blockers.push(format!("Unresolved call at {}: {}", text(unresolved, "address").unwrap_or("unknown address"), text(unresolved, "reason").unwrap_or("destination was unresolved")));
    }
    let mut missing = Vec::new();
    let mut discovery_limitations = Vec::new();
    for direction in ["callers", "callees"] {
        let discovery = get(get(coverage, "discovery"), direction);
        match text(discovery, "status") {
            Some("complete") => {}
            Some(status) => {
                if let Some(reason) = text(discovery, "reason") {
                    discovery_limitations.push(format!("Static direct-call discovery for {direction} is {status}: {reason}"));
                } else { missing.push(direction); }
            }
            None => missing.push(direction),
        }
    }
    if !missing.is_empty() { discovery_limitations.push(format!("Static direct-call discovery is not established for {}.", missing.join(" and "))); }
    blockers.extend(discovery_limitations);
    (unique_strings(blockers), unique_strings(text_vec(coverage, "diagnostics")))
}

fn process_source_coverage(kind: &str, dimension: &str, sources: &[&Json], observed: &str) -> Vec<String> {
    if kind != "behavioral" || ["changed", "added", "removed", "contradiction"].contains(&observed) { return Vec::new(); }
    let dimensions: &[&str] = if dimension == "overall" { &["terminal", "interaction", "exit", "filesystem", "process"] } else { std::slice::from_ref(&dimension) };
    let mut blockers = Vec::new();
    for source in sources {
        let capture = get(source, "normalized_result");
        let details = get(capture, "truncation_details");
        let truncated = |collection: &str| {
            let value = get(details, collection);
            u64_value(get(value, "observed_frames")).zip(u64_value(get(value, "retained_frames"))).is_some_and(|(observed, retained)| observed > retained)
        };
        for selected in dimensions {
            let incomplete = match *selected {
                "terminal" => truncated("raw_terminal") || truncated("rendered_terminal") || u64_value(get(get(details, "normalized_terminal"), "omitted_frames")).unwrap_or(0) > 0 || u64_value(get(get(details, "rendered_terminal"), "unknown_size_frames")).unwrap_or(0) > 0,
                "interaction" | "exit" => false,
                "process" => matches!(get(get(details, "process"), "sampling_partial"), Bool(true)),
                "filesystem" => ["filesystem_before", "filesystem_after"].iter().any(|field| {
                    let coverage = get(details, field);
                    matches!(get(coverage, "enumeration_truncated"), Bool(true))
                        || array(coverage, "enumeration_omissions").is_some_and(|items| !items.is_empty())
                        || array(coverage, "hash_omissions").is_some_and(|items| !items.is_empty())
                }),
                _ => false,
            };
            if incomplete { blockers.push(format!("Source {}: {selected} observation coverage is incomplete.", text(source, "evidence_id").unwrap_or(""))); }
        }
    }
    unique_strings(blockers)
}

fn artifact_source_replay(sides: &(Vec<String>, Vec<String>), records: &BTreeMap<String, &Json>, comparison: &Json, observed: &str) -> Result<Vec<String>> {
    let select = |ids: &[String]| -> Result<Json> {
        let source = ids.iter().filter_map(|id| records.get(id).copied()).find(|record| text(record, "operation") == Some("inspect_artifact"))
            .or_else(|| ids.iter().filter_map(|id| records.get(id).copied()).find(|record| text(record, "operation") == Some("inventory_artifact")))
            .ok_or("Artifact comparison source has no inventory Evidence")?;
        Ok((*source).clone())
    };
    let left = select(&sides.0)?;
    let right = select(&sides.1)?;
    let replay = super::artifact_replay::call( &obj(vec![("left", left), ("right", right)]))?;
    let replay_evidence = get(&replay, "evidence");
    let replay_result = get(replay_evidence, "normalized_result");
    let recorded = get(comparison, "normalized_result");
    if text(recorded, "left_manifest_id") != text(replay_result, "left_manifest_id") || text(recorded, "right_manifest_id") != text(replay_result, "right_manifest_id") {
        return Err("Artifact comparison manifest identities disagree with their source Evidence".into());
    }
    let replay_status = text(replay_result, "status").unwrap_or("unknown");
    Ok(if ["unchanged", "changed", "added", "removed", "contradiction"].contains(&observed) && replay_status != observed {
        vec!["Artifact source inventories do not corroborate the claimed comparison status.".into()]
    } else { Vec::new() })
}

fn screenshot_source_replay(sides: &(Vec<String>, Vec<String>), records: &BTreeMap<String, &Json>, comparison: &Json) -> Result<Vec<String>> {
    if sides.0.len() != 1 || sides.1.len() != 1 { return Err("Screenshot comparison must resolve exactly one capture for each side".into()); }
    let before = records.get(&sides.0[0]).copied().ok_or("Screenshot before Evidence is missing")?;
    let after = records.get(&sides.1[0]).copied().ok_or("Screenshot after Evidence is missing")?;
    let parameters = get(comparison, "parameters");
    let threshold = get(parameters, "channel_threshold");
    if u64_value(threshold).is_none_or(|value| value > 255) { return Err("Screenshot comparison channel threshold is invalid".into()); }
    let replay = super::screenshot_replay( &obj(vec![
        ("before", get(get(before, "normalized_result"), "artifact").clone()),
        ("after", get(get(after, "normalized_result"), "artifact").clone()),
        ("channel_threshold", threshold.clone()),
    ]))?;
    let replay_result = get(&replay, "normalized_result");
    let mut blockers = Vec::new();
    for source in [before, after] {
        let completeness = get(get(source, "normalized_result"), "completeness");
        let status = text(completeness, "status").unwrap_or("unknown");
        let conditions = text_vec(completeness, "conditions");
        if status != "complete_within_window" || conditions.iter().any(|condition| condition != "complete_within_window") {
            let mut reasons = vec![status.to_owned()]; reasons.extend(conditions);
            blockers.push(format!("Source {}: Screenshot coverage is incomplete ({}).", text(source, "evidence_id").unwrap_or(""), unique_strings(reasons).join(", ")));
        }
        for limitation in text_vec(get(source, "normalized_result"), "limitations") {
            blockers.push(format!("Source {}: {limitation}", text(source, "evidence_id").unwrap_or("")));
        }
    }
    blockers.extend(text_vec(get(comparison, "normalized_result"), "limitations"));
    let without_limitations = |value: &Json| {
        let mut result = value.clone();
        if let Obj(fields) = &mut result { fields.remove("limitations"); }
        result
    };
    if !json_deep_equal(
        &without_limitations(get(comparison, "normalized_result")),
        &without_limitations(replay_result),
    ) {
        blockers.push("Retained screenshot pixels do not corroborate the recorded comparison.".into());
    }
    Ok(unique_strings(blockers))
}

fn json_deep_equal(left: &Json, right: &Json) -> bool {
    match (left, right) {
        (Null, Null) => true,
        (Bool(left), Bool(right)) => left == right,
        (Num(left), Num(right)) => match (left.parse::<f64>(), right.parse::<f64>()) {
            (Ok(left), Ok(right)) => left.to_bits() == right.to_bits(),
            _ => false,
        },
        (Str(left), Str(right)) => left == right,
        (Arr(left), Arr(right)) => left.len() == right.len()
            && left.iter().zip(right).all(|(left, right)| json_deep_equal(left, right)),
        (Obj(left), Obj(right)) => left.len() == right.len()
            && left.iter().all(|(key, left)| right.get(key).is_some_and(|right| json_deep_equal(left, right))),
        _ => false,
    }
}

fn authority_limitations(kind: &str, sources: &[&Json], sides: &(Vec<String>, Vec<String>)) -> Vec<String> {
    let required = if kind == "behavioral" { "controlled-replay" } else if kind == "visual" { "external-service" } else { "shipped-artifact" };
    let mut limitations = Vec::new();
    if sides.0.iter().any(|id| sides.1.contains(id)) { limitations.push("A source observation appears on both comparison sides; independent original and reconstruction observations are unavailable.".into()); }
    if sources.iter().any(|source| text(source, "authority") != Some(required) || if kind == "structural-function" { text(source, "confidence") == Some("inferred") } else { text(source, "confidence") != Some("observed") }) {
        limitations.push(format!("Source Evidence lacks qualifying {required} authority."));
    }
    if ["structural-function", "structural-artifact"].contains(&kind) && sources.iter().any(|source| text(get(get(source, "subject"), "identity"), "kind") != Some("file")) {
        limitations.push("Structural source artifact identity is unavailable.".into());
    }
    if kind == "behavioral" {
        let environment = sources.first().map(|source| get(source, "environment"));
        if environment.is_none_or(|value| value == &Null) || sources.iter().any(|source| get(source, "environment") != environment.unwrap_or(&Null)) {
            limitations.push("Controlled replay environments are unavailable or incompatible.".into());
        }
    }
    unique_strings(limitations)
}

fn reconstruction_unknown_heads(revisions: &[Json]) -> BTreeMap<String, &Json> {
    let mut heads = BTreeMap::<String, &Json>::new();
    for revision in revisions {
        let Some(id) = text(revision, "unknown_id") else { continue };
        let replace = heads.get(id).is_none_or(|current| u64_value(get(current, "revision")).unwrap_or(0) < u64_value(get(revision, "revision")).unwrap_or(0));
        if replace { heads.insert(id.to_owned(), revision); }
    }
    heads
}

fn relevant_reconstruction_unknowns<'a>(heads: &'a BTreeMap<String, &'a Json>, comparison_id: &str, source_ids: &[String], dimensions: &[String]) -> Vec<&'a Json> {
    let evidence: BTreeSet<String> = std::iter::once(comparison_id.to_owned()).chain(source_ids.iter().cloned()).collect();
    let mut relevant = BTreeSet::<String>::new();
    for (id, unknown) in heads {
        if text(unknown, "status") == Some("resolved") { continue; }
        let scope = get(unknown, "comparison_conclusion_scope");
        let applies = scope == &Null || (text(scope, "comparison_evidence_id") == Some(comparison_id)
            && (dimensions.iter().any(|dimension| dimension == "overall")
                || text_vec(scope, "dimensions").iter().any(|dimension| dimensions.contains(dimension))));
        let cites = text_vec(unknown, "supporting_evidence_ids").into_iter().chain(text_vec(unknown, "contradicting_evidence_ids")).any(|id| evidence.contains(&id));
        if applies && cites { relevant.insert(id.clone()); }
    }
    let mut pending = relevant.iter().cloned().collect::<Vec<_>>();
    while let Some(id) = pending.pop() {
        let Some(unknown) = heads.get(&id) else { continue };
        for relationship in array(unknown, "relationships").unwrap_or(&[]) {
            if text(relationship, "type") == Some("related-to") { continue; }
            let dependency = text(relationship, "unknown_id").unwrap_or("");
            if heads.get(dependency).is_some_and(|item| text(item, "status") != Some("resolved")) && relevant.insert(dependency.to_owned()) { pending.push(dependency.to_owned()); }
        }
    }
    relevant.into_iter().filter_map(|id| heads.get(&id).copied()).collect()
}

fn reconstruction_probe_output(results: &[Json], heads: &BTreeMap<String, &Json>) -> Vec<Json> {
    let mut groups = BTreeMap::<String, (String, String, BTreeSet<String>, BTreeSet<String>)>::new();
    for result in results.iter().filter(|item| text(item, "status") == Some("unknown")) {
        let kind = text(result, "kind").unwrap_or("");
        let unknown_ids = text_vec(result, "unknown_ids");
        let mut probes = unknown_ids.iter().filter_map(|id| heads.get(id)).flat_map(|unknown| array(unknown, "recommended_probes").unwrap_or(&[]).iter()).cloned().collect::<Vec<_>>();
        if probes.is_empty() {
            let (operation, rationale) = match kind {
                "behavioral" => ("capture_process_scenario", "Repeat both scenarios under one controlled environment."),
                "structural-function" => ("analyze_function", "Capture complete function dossiers under equal limits."),
                "visual" => ("capture_web_screenshot", "Capture both visible viewports under the same browser scope."),
                _ => ("inspect_artifact", "Capture complete artifact inventories under equal limits."),
            };
            probes.push(obj(vec![("operation", s(operation)), ("rationale", s(rationale))]));
        }
        for probe in probes {
            let (Some(operation), Some(rationale)) = (text(&probe, "operation"), text(&probe, "rationale")) else { continue };
            let key = format!("{operation}\0{rationale}");
            let entry = groups.entry(key).or_insert_with(|| (operation.to_owned(), rationale.to_owned(), BTreeSet::new(), BTreeSet::new()));
            entry.2.insert(text(result, "claim_id").unwrap_or("").to_owned());
            entry.3.extend(unknown_ids.iter().cloned());
        }
    }
    groups.into_values().map(|(operation, rationale, claims, unknowns)| obj(vec![
        ("operation", s(&operation)), ("rationale", s(&rationale)), ("claim_ids", str_array(claims)), ("unknown_ids", str_array(unknowns)),
    ])).collect()
}

fn probe_unknown_inputs(probes: &[Json]) -> Json {
    Arr(probes.iter().map(|probe| obj(vec![("operation", get(probe, "operation").clone()), ("rationale", get(probe, "rationale").clone())])).collect())
}

fn evidence_closure<'a>(direct: &[String], records: &BTreeMap<String, &'a Json>) -> Result<Vec<String>> {
    let mut closure = BTreeSet::new();
    let mut pending = direct.to_vec();
    while let Some(id) = pending.pop() {
        if !closure.insert(id.clone()) { continue; }
        let record = records.get(&id).ok_or_else(|| format!("Missing Evidence {id} from investigation Evidence closure"))?;
        pending.extend(text_vec(record, "evidence_links"));
    }
    Ok(closure.into_iter().collect())
}

fn same_string_set(left: &[String], right: &[String]) -> bool {
    let left = unique_strings(left.iter().cloned());
    let right = unique_strings(right.iter().cloned());
    left == right
}

fn unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> { values.into_iter().collect::<BTreeSet<_>>().into_iter().collect() }

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> { get(value, key).text().ok() }

fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> { get(value, key).array().ok().map(Vec::as_slice) }

fn u64_value(value: &Json) -> Option<u64> { match value { Num(raw) => raw.parse().ok(), _ => None } }
}
mod application_versions {
//! Authenticated JavaScript application graph version comparison.
use super::*;
use crate::{obj, s, Json, Result};
use std::collections::{BTreeMap, BTreeSet};

const PROVIDER_ID: &str = "rea-javascript-application-workflows";
const PROVIDER_NAME: &str = "REA JavaScript application workflows";

struct AppSource {
    evidence: Json,
    graph: Json,
    root_sha256: String,
}

#[derive(Clone)]
struct Pair {
    left: Json,
    right: Json,
    basis: &'static str,
    confidence: &'static str,
}

pub(super) fn compare(args: &Json) -> Result<Json> {
    let bundle = super::current_bundle()?;
    let left_record = resolve_evidence(get(args, "left"), &bundle.records)?;
    let right_record = resolve_evidence(get(args, "right"), &bundle.records)?;
    let left = parse_application_source(left_record)?;
    let right = parse_application_source(right_record)?;
    let left_id = text(&left.evidence, "evidence_id").ok_or("Left application Evidence has no ID")?.to_owned();
    let right_id = text(&right.evidence, "evidence_id").ok_or("Right application Evidence has no ID")?.to_owned();
    if left_id == right_id {
        return Err("Application version Evidence must be distinct".into());
    }

    let left_native = native_sources(get(args, "left_native_observations"), &bundle.records)?;
    let right_native = native_sources(get(args, "right_native_observations"), &bundle.records)?;
    let mut sources = vec![left.evidence.clone(), right.evidence.clone()];
    sources.extend(left_native.iter().cloned());
    sources.extend(right_native.iter().cloned());

    let matches = match_nodes(&left.graph, &right.graph);
    let items = classify_items(&matches, &left, &right, &left_native, &right_native);
    let coverage = comparison_coverage(&left.graph, &right.graph);
    let change_graph = build_change_graph(&left.graph, &right.graph, &items, &left_id, &right_id)?;
    let summary = obj(vec![
        ("unchanged", count_status(&items, "unchanged")),
        ("added", count_status(&items, "added")),
        ("removed", count_status(&items, "removed")),
        ("changed", count_status(&items, "changed")),
        ("unknown", count_status(&items, "unknown")),
    ]);
    let matching = obj(vec![
        ("exact_node_identity", count_basis(&items, "exact-node-identity")),
        ("exact_content_digest", count_basis(&items, "exact-content-digest")),
        ("exact_module_source_digest", count_basis(&items, "exact-module-source-digest")),
        ("source_map_identity", count_basis(&items, "source-map-identity")),
        ("structural_fingerprint", count_basis(&items, "structural-fingerprint")),
        ("semantic_key", count_basis(&items, "semantic-key")),
        ("ambiguous", Num(items.iter().filter(|item| text(get(item, "match"), "status") == Some("ambiguous")).count().to_string())),
        ("unmatched", Num(items.iter().filter(|item| text(get(item, "match"), "status") == Some("unmatched")).count().to_string())),
    ]);
    let limitations = comparison_limitations(&left.graph, &right.graph);
    let mut result = obj(vec![
        ("left", obj(vec![("evidence_id", s(&left_id)), ("graph_id", get(&left.graph, "graph_id").clone()), ("root_artifact_sha256", s(&left.root_sha256))])),
        ("right", obj(vec![("evidence_id", s(&right_id)), ("graph_id", get(&right.graph, "graph_id").clone()), ("root_artifact_sha256", s(&right.root_sha256))])),
        ("summary", summary), ("matching", matching),
        ("items", Arr(items.clone())), ("graph", change_graph), ("coverage", coverage),
        ("evidence_links", string_array(unique_sorted(items.iter().flat_map(|item| text_values(item, "evidence_links"))))),
        ("limitations", string_array(limitations)),
    ]);
    let comparison_id = format!("javc_{}", super::digest_json(&result)?);
    if let Obj(fields) = &mut result { fields.insert("comparison_id".into(), s(&comparison_id)); }

    let left_native_ids = ids(&left_native);
    let right_native_ids = ids(&right_native);
    let parameters = obj(vec![
        ("left_evidence_id", s(&left_id)), ("right_evidence_id", s(&right_id)),
        ("left_native_evidence_ids", string_array(left_native_ids)),
        ("right_native_evidence_ids", string_array(right_native_ids)),
    ]);
    let provider = obj(vec![
        ("id", s(PROVIDER_ID)), ("name", s(PROVIDER_NAME)), ("version", s("1")),
    ]);
    let evidence_links = text_values(&result, "evidence_links");
    let mut evidence = obj(vec![
        ("evidence_id", s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format", Num("2".into())),
        ("subject", obj(vec![("identity", obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))])), ("name", Null), ("local_path", Null)])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.application-version-comparison")),
        ("operation", s("compare_application_versions")),
        ("parameters", parameters), ("raw_result", Null), ("normalized_result", result.clone()),
        ("confidence", s("inferred")), ("authority", s("analyst-inference")), ("environment", Null),
        ("limitations", get(&result, "limitations").clone()), ("relationship_coverage", Null),
        ("locations", Arr(Vec::new())), ("evidence_links", string_array(evidence_links)),
    ]);
    let evidence_id = super::evidence_id(&evidence)?;
    if let Obj(fields) = &mut evidence { fields.insert("evidence_id".into(), s(&evidence_id)); }
    super::validate_record(&evidence)?;
    sources.push(evidence.clone());
    super::retain_session_evidence(sources, Vec::new())?;
    Ok(evidence)
}

fn resolve_evidence(input: &Json, records: &[Json]) -> Result<Json> {
    if text(input, "kind") == Some("retained-evidence") {
        let id = text(input, "evidence_id").ok_or("Retained Evidence reference requires evidence_id")?;
        return records.iter().find(|record| text(record, "evidence_id") == Some(id)).cloned()
            .ok_or_else(|| format!("Evidence reference not found in the selected session: {id}"));
    }
    super::validate_record(input)?;
    let expected = super::evidence_id(input)?;
    if text(input, "evidence_id") != Some(expected.as_str()) {
        return Err("Evidence semantic identifier does not match its record".into());
    }
    Ok(input.clone())
}

fn parse_application_source(evidence: Json) -> Result<AppSource> {
    let op = text(&evidence, "operation").ok_or("Application graph Evidence has no operation")?;
    let (predicate, provider, provider_name, authority, confidence) = match op {
        "analyze_javascript_application" => ("rea.javascript-application-analysis", "rea-javascript-application", "REA JavaScript application analyzer", "shipped-artifact", "derived"),
        "reconcile_javascript_runtime" => ("rea.javascript-runtime-reconciliation", "rea-javascript-runtime-reconciliation", "REA JavaScript runtime reconciliation", "analyst-inference", "inferred"),
        "project_managed_application_graph" => ("rea.managed-application-graph", "rea-dotnet-workflows", "REA managed-code workflows", "analyst-inference", "inferred"),
        _ => return Err("Expected authenticated JavaScript analysis, runtime reconciliation, or managed application graph Evidence".into()),
    };
    if text(&evidence, "predicate_type") != Some(predicate) || text(get(&evidence, "provider"), "id") != Some(provider)
        || text(get(&evidence, "provider"), "name") != Some(provider_name)
        || text(get(&evidence, "provider"), "version") != Some("1")
        || text(&evidence, "authority") != Some(authority) || text(&evidence, "confidence") != Some(confidence)
    { return Err("Application graph Evidence identity or authority disagrees".into()); }
    let normalized = get(&evidence, "normalized_result");
    let source_graph = get(normalized, "graph");
    let graph = if super::graph_parsing::application_graph_valid(source_graph) {
        source_graph.clone()
    } else if op == "analyze_javascript_application" {
        normalize_legacy_application_graph(source_graph)?
    } else {
        return Err("Application graph Evidence contains an invalid graph".into());
    };
    if !super::graph_parsing::application_graph_valid(&graph) {
        return Err("Application graph Evidence contains an invalid graph".into());
    }
    let root_sha256 = if let Some(value) = text(normalized, "root_artifact_sha256") {
        value.to_owned()
    } else if op == "reconcile_javascript_runtime" {
        array(normalized, "static_layers").unwrap_or(&[]).iter()
            .find(|layer| text(layer, "role") == Some("application"))
            .and_then(|layer| text(layer, "root_artifact_sha256"))
            .ok_or("Runtime reconciliation Evidence has no application root digest")?.to_owned()
    } else { return Err("Application graph Evidence has no root artifact digest".into()); };
    if !is_digest(&root_sha256) { return Err("Application graph root artifact digest is invalid".into()); }
    if op == "analyze_javascript_application" {
        let subject = get(&evidence, "subject");
        let identity = get(subject, "identity");
        let result_format = text(normalized, "format");
        let input_path = text(normalized, "input_path");
        if text(identity, "kind") != Some("file")
            || text(identity, "sha256") != Some(root_sha256.as_str())
            || result_format.is_none()
            || text(identity, "format") != result_format
            || input_path.is_none()
            || text(subject, "local_path") != input_path
        {
            return Err("JavaScript application Evidence subject must match the analyzed artifact identity and input path".into());
        }
    }
    if matches!(op, "reconcile_javascript_runtime" | "project_managed_application_graph") {
        let envelope_links = array(&evidence, "evidence_links").unwrap_or(&[]);
        if let Some(unmatched_link) = array(normalized, "evidence_links").unwrap_or(&[]).iter()
            .find(|link| !envelope_links.iter().any(|envelope_link| envelope_link == *link))
        {
            let link = match unmatched_link { Str(value) => value.clone(), _ => unmatched_link.string() };
            let label = if op == "reconcile_javascript_runtime" { "Runtime reconciliation result" } else { "Managed application graph result" };
            return Err(format!("{label} references Evidence {link} outside its envelope."));
        }
    }
    Ok(AppSource { evidence, graph, root_sha256 })
}

// This checkout's in-process JavaScript analyzer predates the canonical graph
// commitments used by REA's application workflows. Verify its legacy IDs and
// graph digest before upgrading only those commitments for version matching.
fn normalize_legacy_application_graph(value: &Json) -> Result<Json> {
    if text(value, "schema") != Some("JavaScriptApplicationGraph") {
        return Err("Application graph Evidence contains an invalid graph".into());
    }
    let nodes = array(value, "nodes").ok_or("Application graph Evidence contains an invalid graph")?;
    let edges = array(value, "edges").ok_or("Application graph Evidence contains an invalid graph")?;
    let roots = array(value, "root_node_ids").ok_or("Application graph Evidence contains an invalid graph")?;
    if nodes.is_empty() || roots.len() != 1 { return Err("Application graph Evidence contains an invalid graph".into()); }

    let root_id = roots[0].text().unwrap_or("");
    if root_id.is_empty() { return Err("Application graph Evidence contains an invalid graph".into()); }
    let legacy_ids = nodes.iter().map(|node| text(node, "node_id").unwrap_or("").to_owned()).collect::<Vec<_>>();
    if legacy_ids.iter().any(String::is_empty) { return Err("Application graph Evidence contains an invalid graph".into()); }
    let old_graph_material = format!("{}\n{}", root_id, legacy_ids.join("\n"));
    if text(value, "graph_id") != Some(legacy_prefixed("jag", old_graph_material.as_bytes())?.as_str()) {
        return Err("Application graph Evidence contains an invalid graph".into());
    }

    let mut remapped = BTreeMap::<String, String>::new();
    let mut upgraded_nodes = Vec::with_capacity(nodes.len());
    for node in nodes {
        let old_id = text(node, "node_id").ok_or("Application graph Evidence contains an invalid graph")?.to_owned();
        let kind = text(node, "kind").ok_or("Application graph Evidence contains an invalid graph")?;
        let identity = get(node, "identity");
        let legacy_material = match text(identity, "strategy") {
            Some("content-digest") if kind == "artifact" => format!("artifact\n{}", text(identity, "sha256").ok_or("Application graph Evidence contains an invalid graph")?),
            Some("canonical-path") => format!("path\n{}\n{}", text(identity, "path").ok_or("Application graph Evidence contains an invalid graph")?, text(identity, "artifact_sha256").ok_or("Application graph Evidence contains an invalid graph")?),
            _ => return Err("Application graph Evidence contains an invalid graph".into()),
        };
        if old_id != legacy_prefixed("jag_node", legacy_material.as_bytes())? {
            return Err("Application graph Evidence contains an invalid graph".into());
        }
        let new_id = super::digest_json(&obj(vec![("kind", get(node, "kind").clone()), ("identity", identity.clone())]))?;
        let new_id = format!("jag_node_{new_id}");
        if remapped.insert(old_id.clone(), new_id.clone()).is_some() { return Err("Application graph Evidence contains an invalid graph".into()); }

        let mut upgraded = match node { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
        upgraded.insert("node_id".into(), s(&new_id));
        let observations = array(node, "observations").ok_or("Application graph Evidence contains an invalid graph")?;
        let mut upgraded_observations = Vec::with_capacity(observations.len());
        for observation in observations {
            let old_observation_id = text(observation, "observation_id").ok_or("Application graph Evidence contains an invalid graph")?;
            let operation = text(get(get(observation, "evidence"), "extractor"), "operation")
                .ok_or("Application graph Evidence contains an invalid graph")?;
            if old_observation_id != legacy_prefixed("jag_observation", format!("{old_id}\n{operation}").as_bytes())? {
                return Err("Application graph Evidence contains an invalid graph".into());
            }
            let mut upgraded_observation = match observation { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
            upgraded_observation.remove("observation_id");
            upgraded_observation.insert("node_id".into(), s(&new_id));
            let observation_id = format!("jag_observation_{}", super::digest_json(&Obj(upgraded_observation.clone()))?);
            upgraded_observation.remove("node_id");
            upgraded_observation.insert("observation_id".into(), s(&observation_id));
            upgraded_observations.push(Obj(upgraded_observation));
        }
        upgraded_observations.sort_by_key(|observation| text(observation, "observation_id").unwrap_or("").to_owned());
        upgraded.insert("observations".into(), Arr(upgraded_observations));
        upgraded_nodes.push(Obj(upgraded));
    }

    let upgraded_roots = roots.iter().map(|root| {
        let old = root.text().map_err(|_| "Application graph Evidence contains an invalid graph")?;
        remapped.get(old).map(|id| s(id)).ok_or("Application graph Evidence contains an invalid graph")
    }).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut upgraded_edges = Vec::with_capacity(edges.len());
    for edge in edges {
        let old_source = text(edge, "source_node_id").ok_or("Application graph Evidence contains an invalid graph")?;
        let old_target = text(edge, "target_node_id").ok_or("Application graph Evidence contains an invalid graph")?;
        let relation = text(edge, "relation").ok_or("Application graph Evidence contains an invalid graph")?;
        let specifier = text(get(edge, "properties"), "specifier").ok_or("Application graph Evidence contains an invalid graph")?;
        let old_id = text(edge, "edge_id").ok_or("Application graph Evidence contains an invalid graph")?;
        if old_id != legacy_prefixed("jag_edge", format!("{old_source}\n{old_target}\n{relation}\n{specifier}").as_bytes())? {
            return Err("Application graph Evidence contains an invalid graph".into());
        }
        let source = remapped.get(old_source).ok_or("Application graph Evidence contains an invalid graph")?;
        let target = remapped.get(old_target).ok_or("Application graph Evidence contains an invalid graph")?;
        let mut upgraded = match edge { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
        upgraded.insert("source_node_id".into(), s(source));
        upgraded.insert("target_node_id".into(), s(target));
        upgraded.remove("edge_id");
        let edge_id = format!("jag_edge_{}", super::digest_json(&Obj(upgraded.clone()))?);
        upgraded.insert("edge_id".into(), s(&edge_id));
        upgraded_edges.push(Obj(upgraded));
    }
    upgraded_nodes.sort_by_key(|node| text(node, "node_id").unwrap_or("").to_owned());
    upgraded_edges.sort_by_key(|edge| text(edge, "edge_id").unwrap_or("").to_owned());
    let mut graph = match value { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
    let mut upgraded_roots = upgraded_roots;
    upgraded_roots.sort_by_key(|root| root.text().unwrap_or("").to_owned());
    graph.insert("root_node_ids".into(), Arr(upgraded_roots));
    graph.insert("nodes".into(), Arr(upgraded_nodes));
    graph.insert("edges".into(), Arr(upgraded_edges));
    graph.remove("graph_id");
    let graph_id = format!("jag_{}", super::digest_json(&Obj(graph.clone()))?);
    graph.insert("graph_id".into(), s(&graph_id));
    Ok(Obj(graph))
}

fn legacy_prefixed(prefix: &str, material: &[u8]) -> Result<String> {
    Ok(format!("{prefix}_{}", super::digest_bytes(material)?))
}

fn native_sources(input: &Json, retained: &[Json]) -> Result<Vec<Json>> {
    let items = match input { Arr(items) => items, Null => return Ok(Vec::new()), _ => return Err("Native observations must be an array".into()) };
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for item in items {
        let record = resolve_evidence(item, retained)?;
        let id = text(&record, "evidence_id").ok_or("Native observation Evidence has no ID")?;
        if !seen.insert(id.to_owned()) { return Err("Native observations must be unique on each side".into()); }
        if !matches!(get(get(&record, "subject"), "identity"), Obj(_)) || text(get(get(&record, "subject"), "identity"), "kind") != Some("file") {
            return Err("Native handoff Evidence requires an artifact subject".into());
        }
        result.push(record);
    }
    Ok(result)
}

fn match_nodes(left: &Json, right: &Json) -> MatchResult {
    let mut l: BTreeMap<String, Json> = array(left, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node.clone()))).collect();
    let mut r: BTreeMap<String, Json> = array(right, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node.clone()))).collect();
    let tiers: [(&str, fn(&Json) -> Option<String>, &'static str, &'static str); 6] = [
        ("exact-content-digest", content_key, "exact-content-digest", "exact"),
        ("exact-module-source-digest", module_source_key, "exact-module-source-digest", "exact"),
        ("exact-node-identity", node_key, "exact-node-identity", "exact"),
        ("source-map-identity", source_map_key, "source-map-identity", "high"),
        ("structural-fingerprint", fingerprint_key, "structural-fingerprint", "medium"),
        ("semantic-key", semantic_key, "semantic-key", "medium"),
    ];
    let mut pairs = Vec::new();
    let mut ambiguous = Vec::<(Vec<String>, Vec<String>)>::new();
    for (_, key_for, basis, confidence) in tiers {
        let left_keys = keyed_nodes(l.values(), key_for);
        let right_keys = keyed_nodes(r.values(), key_for);
        for (key, left_ids) in left_keys {
            let Some(right_ids) = right_keys.get(&key) else { continue };
            if left_ids.len() == 1 && right_ids.len() == 1 {
                let left_id = &left_ids[0];
                let right_id = &right_ids[0];
                let Some(left_node) = l.remove(left_id) else { continue };
                let Some(right_node) = r.remove(right_id) else { l.insert(left_id.clone(), left_node); continue };
                pairs.push(Pair { left: left_node, right: right_node, basis, confidence });
            } else {
                ambiguous.push((left_ids, right_ids.clone()));
            }
        }
    }
    let mut candidates_left = BTreeMap::<String, BTreeSet<String>>::new();
    let mut candidates_right = BTreeMap::<String, BTreeSet<String>>::new();
    for (left_ids, right_ids) in ambiguous {
        let left_ids = left_ids.into_iter().filter(|id| l.contains_key(id)).collect::<Vec<_>>();
        let right_ids = right_ids.into_iter().filter(|id| r.contains_key(id)).collect::<Vec<_>>();
        if left_ids.is_empty() || right_ids.is_empty() { continue; }
        for left_id in &left_ids { candidates_left.entry(left_id.clone()).or_default().extend(right_ids.iter().cloned()); }
        for right_id in &right_ids { candidates_right.entry(right_id.clone()).or_default().extend(left_ids.iter().cloned()); }
    }
    MatchResult { pairs, unmatched_left: l, unmatched_right: r, candidates_left, candidates_right }
}

struct MatchResult {
    pairs: Vec<Pair>,
    unmatched_left: BTreeMap<String, Json>,
    unmatched_right: BTreeMap<String, Json>,
    candidates_left: BTreeMap<String, BTreeSet<String>>,
    candidates_right: BTreeMap<String, BTreeSet<String>>,
}

fn keyed_nodes<'a>(nodes: impl Iterator<Item = &'a Json>, key_for: fn(&Json) -> Option<String>) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::<String, Vec<String>>::new();
    for node in nodes { if let (Some(key), Some(id)) = (key_for(node), text(node, "node_id")) { out.entry(key).or_default().push(id.to_owned()); } }
    out
}

fn content_key(node: &Json) -> Option<String> {
    if text(get(node, "identity"), "strategy") == Some("content-digest") {
        Some(format!("content\0{}\0{}", text(node, "kind")?, text(get(node, "identity"), "sha256")?))
    } else { None }
}
fn module_source_key(node: &Json) -> Option<String> {
    if text(node, "kind") != Some("javascript-module") { return None; }
    let identity = get(node, "identity");
    if text(identity, "strategy") == Some("artifact-local-key") && text(identity, "namespace") == Some("module-export") {
        return unique_string_property(node, "exported_name").map(|name| format!("module-export\0{}\0{name}", text(identity, "artifact_sha256").unwrap_or("")));
    }
    unique_string_property(node, "source_sha256").map(|sha| format!("module-source\0{}\0{sha}", text(node, "kind").unwrap_or("")))
}
fn node_key(node: &Json) -> Option<String> { Some(format!("node\0{}\0{}", text(node, "kind")?, text(node, "node_id")?)) }
fn source_map_key(node: &Json) -> Option<String> {
    let identity = get(node, "identity");
    if text(node, "kind") == Some("source-module") && text(identity, "strategy") == Some("source-map-original") {
        Some(format!("source-map\0{}", super::canonical_json(&Arr(vec![get(identity, "source_root").clone(), get(identity, "original_source").clone()]))))
    } else { None }
}
fn fingerprint_key(node: &Json) -> Option<String> {
    if text(node, "kind") != Some("javascript-module") { return None; }
    let digest = unique_string_property(node, "structural_fingerprint_sha256")?;
    let algorithm = unique_string_property(node, "structural_fingerprint_algorithm")?;
    Some(format!("structural\0{}\0{algorithm}\0{digest}", text(node, "kind")?))
}
fn semantic_key(node: &Json) -> Option<String> {
    let kind = text(node, "kind")?;
    if ["javascript-module", "javascript-chunk", "runtime-script-instance", "unknown"].contains(&kind) { return None; }
    let identity = get(node, "identity");
    let properties = first_properties(node);
    let label = first_label(node);
    let value = match kind {
        "ipc-channel" => {
            if matches!(text(properties, "resolution"), Some("dynamic" | "invalid-literal")) { None }
            else { exact_string(get(properties, "channel")).or(label) }
        }
        "url-scheme" => {
            if matches!(text(properties, "resolution"), Some("dynamic" | "invalid-literal")) { None }
            else { exact_string(get(properties, "scheme")).or(label) }
        }
        "storage" => join_pair(text(properties, "storage_kind"), text(properties, "name").or(text(properties, "mechanism"))),
        "context-bridge-api" => label.or_else(|| exact_string(get(properties, "api_key"))).or(text(properties, "api_name").map(str::to_owned)),
        "package" => text(properties, "name").map(str::to_owned),
        "electron-main" | "electron-preload" | "electron-renderer" | "electron-utility" => join_pair(text(properties, "declared_path"), text(properties, "resolved_path")),
        "endpoint" => endpoint_correspondence(node).0,
        "native-export" => native_export_key(node),
        _ if text(identity, "strategy") == Some("canonical-path") => text(identity, "path").map(str::to_owned),
        _ => text(properties, "path").map(str::to_owned),
    }?;
    Some(format!("semantic\0{kind}\0{value}"))
}
fn join_pair(a: Option<&str>, b: Option<&str>) -> Option<String> { Some(format!("{}\0{}", a.filter(|s| !s.is_empty())?, b.filter(|s| !s.is_empty())?)) }
fn endpoint_correspondence(node: &Json) -> (Option<String>, bool, Option<String>) {
    let observations = array(node, "observations").unwrap_or(&[]);
    let mut kinds = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut exact = !observations.is_empty();
    let mut key_unavailable = observations.is_empty();
    let mut kind_unavailable = observations.is_empty();
    for observation in observations {
        let properties = get(observation, "properties");
        let evidence = get(observation, "evidence");
        let kind = text(properties, "endpoint_kind").filter(|value| !value.is_empty());
        let value = text(properties, "value");
        let interpretation = text(properties, "interpretation").unwrap_or("literal");
        let resolution = text(properties, "resolution").unwrap_or("complete");
        let Some(kind) = kind else { kind_unavailable = true; key_unavailable = true; exact = false; continue; };
        kinds.insert(kind.to_owned());
        if matches!(text(evidence, "state"), Some("unknown" | "unavailable")) {
            exact = false; key_unavailable = true; continue;
        }
        if !matches!(interpretation, "literal" | "candidate") || !matches!(resolution, "complete" | "partial") || value.is_none() {
            exact = false; key_unavailable = true; continue;
        }
        if resolution == "complete" && interpretation == "literal" {
            keys.insert(super::canonical_json(&Arr(vec![s(kind), s("exact"), s(value.unwrap_or(""))])));
            continue;
        }
        exact = false;
        let location = get(evidence, "location");
        let site = if matches!(get(location, "available"), Bool(true)) && text(get(location, "value"), "kind") == Some("source-range") {
            Some(super::canonical_json(get(location, "value")))
        } else { None };
        let Some(site) = site else { key_unavailable = true; continue; };
        keys.insert(super::canonical_json(&Arr(vec![s(kind), s("source-site"), s(interpretation), s(resolution), s(value.unwrap_or("")), s(&site)])));
    }
    let endpoint_kind = if kind_unavailable || kinds.len() != 1 { None } else { kinds.into_iter().next() };
    let target_is_exact = exact && keys.len() == 1;
    let key = if key_unavailable || keys.len() != 1 { None } else { keys.into_iter().next() };
    (key, target_is_exact, endpoint_kind)
}

fn native_export_key(node: &Json) -> Option<String> {
    let observations = array(node, "observations")?;
    if observations.is_empty() { return None; }
    let mut keys = BTreeSet::new();
    for observation in observations {
        let properties = get(observation, "properties");
        let specifier = text(properties, "specifier").filter(|value| !value.is_empty())?;
        let members = |field: &str| -> Option<Json> {
            let Some(value) = array(properties, field) else { return Some(s("unknown")); };
            let mut strings = value.iter().map(|item| item.text().ok().map(str::to_owned)).collect::<Option<Vec<_>>>()?;
            strings.sort();
            Some(Arr(strings.into_iter().map(|value| s(&value)).collect()))
        };
        let flag = |field: &str| match get(properties, field) { Bool(value) => Some(Bool(*value)), Null => Some(Null), _ => None };
        let identity = Arr(vec![s(specifier), members("requested_members")?, members("members")?, flag("namespace_access")?, flag("dynamic_member_access")?]);
        keys.insert(super::canonical_json(&identity));
    }
    (keys.len() == 1).then(|| keys.into_iter().next()).flatten()
}

fn first_properties(node: &Json) -> &Json { array(node, "observations").and_then(|items| items.first()).map(|observation| get(observation, "properties")).unwrap_or(&Null) }
fn first_label(node: &Json) -> Option<String> { array(node, "observations")?.iter().find_map(|item| text(item, "label").map(str::to_owned)) }
fn unique_string_property(node: &Json, key: &str) -> Option<String> {
    let values = array(node, "observations")?.iter().filter_map(|observation| text(get(observation, "properties"), key).map(str::to_owned)).collect::<BTreeSet<_>>();
    (values.len() == 1).then(|| values.into_iter().next()).flatten()
}
fn exact_string(value: &Json) -> Option<String> { value.text().ok().map(str::to_owned) }

fn classify_items(matches: &MatchResult, left: &AppSource, right: &AppSource, left_native: &[Json], right_native: &[Json]) -> Vec<Json> {
    let left_id = text(&left.evidence, "evidence_id").unwrap_or("");
    let right_id = text(&right.evidence, "evidence_id").unwrap_or("");
    let mut pair_right = BTreeMap::<String, String>::new();
    let mut pair_left = BTreeMap::<String, String>::new();
    for pair in &matches.pairs {
        let lid = text(&pair.left, "node_id").unwrap_or("").to_owned();
        let rid = text(&pair.right, "node_id").unwrap_or("").to_owned();
        pair_right.insert(lid.clone(), rid.clone());
        pair_left.insert(rid, lid);
    }
    let complete = graph_complete(&left.graph) && graph_complete(&right.graph);
    let left_unresolved_endpoints = unresolved_endpoint_kinds(&left.graph);
    let right_unresolved_endpoints = unresolved_endpoint_kinds(&right.graph);
    let mut items = Vec::new();
    for pair in &matches.pairs {
        let left_node_id = text(&pair.left, "node_id").unwrap_or("");
        let right_node_id = text(&pair.right, "node_id").unwrap_or("");
        let (dimensions, relationship_unresolved, relationship_coverage_limited) = matched_dimensions(&pair.left, &pair.right, &left.graph, &right.graph, &pair_right, &pair_left);
        let uncertain = own_presence_uncertain(&pair.left) || own_presence_uncertain(&pair.right);
        let source_incomplete = source_analysis_uncertain(&pair.left) || source_analysis_uncertain(&pair.right);
        let endpoint_uncertain = unresolved_endpoint_target(&pair.left) || unresolved_endpoint_target(&pair.right);
        let observed_change = !uncertain && dimensions.iter().any(|dimension| ["content", "properties"].contains(&dimension.as_str()));
        let complete_change = !uncertain && !source_incomplete && complete && dimensions.iter().any(|dimension| dimension != "location");
        let status = if uncertain { "unknown" }
            else if observed_change || complete_change { "changed" }
            else if complete && !relationship_unresolved && !relationship_coverage_limited && !endpoint_uncertain && !source_incomplete { "unchanged" }
            else { "unknown" };
        let mut final_dimensions = if uncertain { Vec::new() } else { dimensions };
        if status == "unknown" && (!complete || source_incomplete) { final_dimensions.push("coverage".into()); }
        let mut limitations = ordered_unique(own_comparison_limitations(&pair.left).into_iter().chain(own_comparison_limitations(&pair.right)));
        match pair.basis {
            "structural-fingerprint" => limitations.push("Structural fingerprint equality is rename-resistant inference; it is not byte identity or proof of semantic equivalence.".into()),
            "source-map-identity" => limitations.push("Source-map original names identify a candidate source lineage; changed or unavailable source content remains explicit.".into()),
            "semantic-key" => limitations.push("Semantic-key pairing is a deterministic inference and is never promoted to exact identity.".into()),
            _ => {}
        }
        if source_incomplete { limitations.push("Source file analysis was not complete on both sides; retained file identity does not establish equality of unexamined facts.".into()); }
        if status == "unknown" && !complete { limitations.push("Incomplete graph coverage prevents a complete node-level conclusion.".into()); }
        if relationship_unresolved { limitations.push("Relationship target identity remains unresolved; equal node kinds do not establish cross-version alignment.".into()); }
        if relationship_coverage_limited { limitations.push("Incomplete source coverage leaves some candidate relationships unconfirmed.".into()); }
        let mut links = vec![left_id.to_owned(), right_id.to_owned()];
        links.extend(native_links(&pair.left, left_native));
        links.extend(native_links(&pair.right, right_native));
        items.push(item_with_id(obj(vec![
            ("status", s(status)), ("node_kind", get(&pair.left, "kind").clone()),
            ("left_node_id", s(left_node_id)), ("right_node_id", s(right_node_id)),
            ("match", obj(vec![("status", s("matched")), ("basis", s(pair.basis)), ("confidence", s(pair.confidence)), ("candidate_left_node_ids", Arr(Vec::new())), ("candidate_right_node_ids", Arr(Vec::new()))])),
            ("dimensions", string_array(final_dimensions)), ("evidence_links", string_array(unique_sorted(links))),
            ("limitations", string_array(limitations)),
        ])));
    }
    for (node_id, node) in &matches.unmatched_left {
        let candidates = matches.candidates_left.get(node_id).map(|set| set.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let item = classify_unmatched(node, Some(node_id), None, &candidates, &right.graph, &left_unresolved_endpoints,
            left_id, right_id, left_native, right_native);
        items.push(item);
    }
    for (node_id, node) in &matches.unmatched_right {
        let candidates = matches.candidates_right.get(node_id).map(|set| set.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let item = classify_unmatched(node, None, Some(node_id), &candidates, &left.graph, &right_unresolved_endpoints,
            left_id, right_id, right_native, left_native);
        items.push(item);
    }
    items.sort_by_key(|item| text(item, "item_id").unwrap_or("").to_owned());
    items
}

fn classify_unmatched(node: &Json, left_node_id: Option<&str>, right_node_id: Option<&str>, candidates: &[String],
    opposite_graph: &Json, opposite_unresolved_endpoints: &BTreeSet<Option<String>>,
    left_id: &str, right_id: &str, own_native: &[Json], opposite_native: &[Json]) -> Json {
    let ambiguous = !candidates.is_empty();
    let uncertain = own_presence_uncertain(node);
    let endpoint_uncertain = unresolved_endpoint_target(node);
    let endpoint_gap = opposite_endpoint_uncertain(node, opposite_unresolved_endpoints);
    let absence = !ambiguous && !uncertain && !endpoint_uncertain && !endpoint_gap && absence_claimable(get(opposite_graph, "coverage"));
    let status = if ambiguous || uncertain || endpoint_uncertain || endpoint_gap { "unknown" }
        else if absence { if left_node_id.is_some() { "removed" } else { "added" } }
        else { "unknown" };
    let mut limitations = own_comparison_limitations(node);
    if ambiguous { limitations.push("Multiple nodes share the same permitted match key; no cross-version pair was selected.".into()); }
    else if endpoint_gap { limitations.push("An unresolved endpoint of the same kind on the opposite side prevents proving this endpoint target absent.".into()); }
    else if !absence && !uncertain && !endpoint_uncertain { limitations.push("The opposite graph is incomplete, so an unmatched node cannot be classified as added or removed.".into()); }
    let dimensions = if status != "unknown" || ambiguous || uncertain || endpoint_uncertain || endpoint_gap {
        vec!["availability".into()]
    } else { vec!["availability".into(), "coverage".into()] };
    let mut links = vec![left_id.to_owned(), right_id.to_owned()];
    links.extend(native_links(node, if left_node_id.is_some() { own_native } else { opposite_native }));
    let candidate_left = if left_node_id.is_none() { candidates.to_vec() } else { Vec::new() };
    let candidate_right = if right_node_id.is_none() { candidates.to_vec() } else { Vec::new() };
    item_with_id(obj(vec![
        ("status", s(status)), ("node_kind", get(node, "kind").clone()),
        ("left_node_id", left_node_id.map(s).unwrap_or(Null)), ("right_node_id", right_node_id.map(s).unwrap_or(Null)),
        ("match", obj(vec![("status", s(if ambiguous { "ambiguous" } else { "unmatched" })), ("basis", s("none")), ("confidence", s("unknown")), ("candidate_left_node_ids", string_array(candidate_left)), ("candidate_right_node_ids", string_array(candidate_right))])),
        ("dimensions", string_array(dimensions)), ("evidence_links", string_array(unique_sorted(links))),
        ("limitations", string_array(limitations)),
    ]))
}

fn item_with_id(mut semantic: Json) -> Json {
    let id = super::digest_json(&semantic).unwrap_or_default();
    if let Obj(fields) = &mut semantic { fields.insert("item_id".into(), s(&format!("javc_item_{id}"))); }
    semantic
}

fn matched_dimensions(left_node: &Json, right_node: &Json, left_graph: &Json, right_graph: &Json,
    left_to_right: &BTreeMap<String, String>, right_to_left: &BTreeMap<String, String>) -> (Vec<String>, bool, bool) {
    let mut dimensions = Vec::new();
    if let (Some(left), Some(right)) = (content_identity(left_node), content_identity(right_node)) {
        if left != right { dimensions.push("content".into()); }
    }
    if node_locations(left_node) != node_locations(right_node) { dimensions.push("location".into()); }
    let source_incomplete = source_analysis_uncertain(left_node) || source_analysis_uncertain(right_node);
    if super::canonical_json(&Arr(node_properties(left_node, source_incomplete))) != super::canonical_json(&Arr(node_properties(right_node, source_incomplete))) {
        dimensions.push("properties".into());
    }
    let left_facts = relationship_facts(left_node, left_graph, left_to_right, true);
    let right_facts = relationship_facts(right_node, right_graph, right_to_left, false);
    let different = unexplained_relationship_difference(&left_facts.0, &right_facts.0, &left_facts.2, &right_facts.2)
        || unexplained_relationship_difference(&left_facts.1, &right_facts.1, &left_facts.3, &right_facts.3);
    if different { dimensions.push("relationships".into()); }
    (dimensions, left_facts.4 || right_facts.4, left_facts.5 || right_facts.5)
}

// matched, unpaired-shape, possible-matched, possible-unpaired-shape, unresolved, coverage-limited
fn relationship_facts(node: &Json, graph: &Json, mapping: &BTreeMap<String, String>, left_side: bool) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>, bool, bool) {
    let id = text(node, "node_id").unwrap_or("");
    let mut matched = Vec::new();
    let mut unpaired = Vec::new();
    let mut possible_matched = Vec::new();
    let mut possible_unpaired = Vec::new();
    let mut unresolved = false;
    let mut coverage_limited = false;
    for edge in array(graph, "edges").unwrap_or(&[]) {
        let source = text(edge, "source_node_id").unwrap_or("");
        let target = text(edge, "target_node_id").unwrap_or("");
        let (direction, neighbor) = if source == id { ("out", target) } else if target == id { ("in", source) } else { continue };
        let neighbor_kind = array(graph, "nodes").unwrap_or(&[]).iter().find(|item| text(item, "node_id") == Some(neighbor)).and_then(|item| text(item, "kind")).unwrap_or("unknown");
        let candidate = text(get(edge, "properties"), "pairing_basis") == Some("observed-literal-channel-incomplete-coverage");
        coverage_limited |= candidate;
        let paired = mapping.get(neighbor);
        if let Some(paired) = paired {
            let pair = if left_side { format!("pair:{neighbor}:{paired}") } else { format!("pair:{paired}:{neighbor}") };
            let fact = format!("{direction}\0{}\0{pair}", text(edge, "relation").unwrap_or(""));
            if candidate { possible_matched.push(fact); } else { matched.push(fact); }
        } else {
            unresolved = true;
            let fact = format!("{direction}\0{}\0{neighbor_kind}", text(edge, "relation").unwrap_or(""));
            if candidate { possible_unpaired.push(fact); } else { unpaired.push(fact); }
        }
    }
    (matched, unpaired, possible_matched, possible_unpaired, unresolved, coverage_limited)
}

fn unexplained_relationship_difference(left: &[String], right: &[String], left_possible: &[String], right_possible: &[String]) -> bool {
    let counts = |values: &[String]| {
        let mut output = BTreeMap::<String, usize>::new();
        for value in values { *output.entry(value.clone()).or_default() += 1; }
        output
    };
    let left_counts = counts(left);
    let right_counts = counts(right);
    let left_candidate_counts = counts(left_possible);
    let right_candidate_counts = counts(right_possible);
    let keys: BTreeSet<String> = left_counts.keys().chain(right_counts.keys()).cloned().collect();
    for key in keys {
        let difference = left_counts.get(&key).copied().unwrap_or(0) as i64 - right_counts.get(&key).copied().unwrap_or(0) as i64;
        if difference > right_candidate_counts.get(&key).copied().unwrap_or(0) as i64
            || -difference > left_candidate_counts.get(&key).copied().unwrap_or(0) as i64 { return true; }
    }
    false
}

fn content_identity(node: &Json) -> Option<String> {
    let identity = get(node, "identity");
    if text(identity, "strategy") == Some("content-digest") {
        return text(identity, "sha256").map(|value| format!("content:{value}"));
    }
    if text(node, "kind") == Some("javascript-module") { return unique_string_property(node, "source_sha256"); }
    if text(node, "kind") == Some("source-module") && text(identity, "strategy") == Some("source-map-original") {
        return text(identity, "source_sha256").map(str::to_owned);
    }
    None
}

fn node_properties(node: &Json, source_incomplete: bool) -> Vec<Json> {
    let mut values = array(node, "observations").unwrap_or(&[]).iter().map(|observation| {
        let mut properties = get(observation, "properties").clone();
        if source_incomplete && is_source_file(properties_kind(&properties)) {
            if let Obj(fields) = &mut properties {
                for key in ["text_status", "parse_status", "analysis_coverage", "vendor_markers", "json_parse_status", "package_parse_status", "json_top_level_keys", "omitted_json_top_level_keys"] { fields.remove(key); }
                if let Some(occurrence) = fields.get("file_occurrence").cloned() {
                    if let (Some(path), Some(sha)) = (text(&occurrence, "path"), text(&occurrence, "sha256")) {
                        fields.insert("file_occurrence".into(), obj(vec![("path", s(path)), ("sha256", s(sha))]));
                    }
                }
            }
        }
        obj(vec![("label", get(observation, "label").clone()), ("properties", properties), ("source_map_reference", get(observation, "source_map_reference").clone())])
    }).collect::<Vec<_>>();
    values.sort_by_key(super::canonical_json);
    values
}

fn properties_kind(properties: &Json) -> &str { text(properties, "file_kind").unwrap_or("") }
fn is_source_file(kind: &str) -> bool { ["javascript", "html", "json", "package-json", "source-map"].contains(&kind) }
fn node_locations(node: &Json) -> Vec<String> {
    let mut values = array(node, "observations").unwrap_or(&[]).iter().map(|observation| {
        let location = get(get(observation, "evidence"), "location");
        if matches!(get(location, "available"), Bool(true)) { super::canonical_json(get(location, "value")) }
        else { super::canonical_json(location) }
    }).collect::<Vec<_>>();
    values.sort();
    values
}
fn own_presence_uncertain(node: &Json) -> bool {
    array(node, "observations").unwrap_or(&[]).iter().all(|obs| matches!(text(get(obs, "evidence"), "state"), Some("unknown" | "unavailable")))
}
fn source_analysis_uncertain(node: &Json) -> bool {
    array(node, "observations").unwrap_or(&[]).iter().any(|observation| {
        let properties = get(observation, "properties");
        let kind = properties_kind(properties);
        if !is_source_file(kind) { return false; }
        matches!(text(properties, "text_status"), Some("outside-analysis-scope" | "invalid-utf8"))
            || (kind == "json" && get(properties, "json_parse_status") != &Null && text(properties, "json_parse_status") != Some("included"))
            || (kind == "package-json" && text(properties, "package_parse_status") != Some("included"))
            || (kind == "javascript" && (get(properties, "parse_status") == &Null && properties_has(properties, "parse_status")
                || matches!(text(properties, "parse_status"), Some("failed" | "skipped" | "partial"))))
    })
}
fn properties_has(value: &Json, key: &str) -> bool { matches!(value, Obj(fields) if fields.contains_key(key)) }
fn unresolved_endpoint_target(node: &Json) -> bool { text(node, "kind") == Some("endpoint") && !endpoint_correspondence(node).1 }
fn unresolved_endpoint_kinds(graph: &Json) -> BTreeSet<Option<String>> {
    array(graph, "nodes").unwrap_or(&[]).iter().filter(|node| text(node, "kind") == Some("endpoint"))
        .filter_map(|node| (!endpoint_correspondence(node).1).then(|| endpoint_correspondence(node).2)).collect()
}
fn opposite_endpoint_uncertain(node: &Json, kinds: &BTreeSet<Option<String>>) -> bool {
    if text(node, "kind") != Some("endpoint") || kinds.is_empty() { return false; }
    let kind = endpoint_correspondence(node).2;
    kind.is_none() || kinds.contains(&None) || kinds.contains(&kind)
}
fn own_comparison_limitations(node: &Json) -> Vec<String> {
    let endpoint_uncertain = unresolved_endpoint_target(node);
    let mut limitations = BTreeSet::new();
    if endpoint_uncertain { limitations.insert("Endpoint target identity remains unresolved; any matched source site aligns retained syntax, not an established runtime destination.".to_owned()); }
    for observation in array(node, "observations").unwrap_or(&[]) {
        if endpoint_uncertain || matches!(text(get(observation, "evidence"), "state"), Some("unknown" | "unavailable")) {
            limitations.extend(text_values(get(observation, "evidence"), "limitations"));
        }
    }
    limitations.into_iter().collect()
}
fn native_links(node: &Json, sources: &[Json]) -> Vec<String> {
    let Some(identity) = content_identity(node) else { return Vec::new() };
    let digest = identity.strip_prefix("content:").unwrap_or(&identity);
    sources.iter().filter(|source| text(get(get(source, "subject"), "identity"), "sha256") == Some(digest))
        .filter_map(|source| text(source, "evidence_id").map(str::to_owned)).collect()
}

fn absence_claimable(coverage: &Json) -> bool {
    text(coverage, "status") == Some("complete") && !matches!(get(coverage, "truncated"), Bool(true))
        && (get(coverage, "omitted_count") == &Null || u64_value(get(coverage, "omitted_count")) == Some(0))
}

fn comparison_coverage(left: &Json, right: &Json) -> Json {
    let lc = get(left, "coverage");
    let rc = get(right, "coverage");
    let ls = text(lc, "status").unwrap_or("unknown");
    let rs = text(rc, "status").unwrap_or("unknown");
    let status = if ls == "complete" && rs == "complete" { "complete-within-inputs" }
        else if ["unknown", "unavailable"].contains(&ls) || ["unknown", "unavailable"].contains(&rs) { "unknown" }
        else if matches!(get(lc, "truncated"), Bool(true)) || matches!(get(rc, "truncated"), Bool(true)) { "truncated" }
        else { "partial" };
    obj(vec![
        ("left_graph_status", s(ls)), ("right_graph_status", s(rs)),
        ("left_graph_omitted_count", get(lc, "omitted_count").clone()),
        ("right_graph_omitted_count", get(rc, "omitted_count").clone()),
        ("status", s(status)),
    ])
}

fn comparison_limitations(left: &Json, right: &Json) -> Vec<String> {
    let mut out = vec![
        "Application comparison never uses bundler module ordinals as persistent identity and performs no fuzzy pairing.".into(),
        "Exact digest equality proves byte identity only; source-map, structural-fingerprint, and semantic-key matches retain inferred confidence.".into(),
        "Minified names and chunk locations are not assumed stable across versions.".into(),
        "The comparison reads retained graphs and Evidence only; it does not execute either application.".into(),
        "Native Evidence is linked only by exact subject digest; provider snapshot reuse remains target/provider/profile exact.".into(),
    ];
    if text(get(left, "coverage"), "status") != Some("complete") || text(get(right, "coverage"), "status") != Some("complete") {
        out.push("At least one source graph is incomplete; unmatched entities on the opposite side remain unknown rather than added or removed.".into());
    }
    unique_sorted(out)
}

fn graph_complete(graph: &Json) -> bool { absence_claimable(get(graph, "coverage")) }

fn required_change_nodes(left: &Json, right: &Json, items: &[Json]) -> BTreeSet<String> {
    let mut required = BTreeSet::new();
    for id in text_values(left, "root_node_ids").into_iter().chain(text_values(right, "root_node_ids")) {
        if !id.is_empty() { required.insert(id); }
    }
    for item in items {
        for key in ["left_node_id", "right_node_id"] {
            if let Some(id) = text(item, key) {
                if !id.is_empty() { required.insert(id.to_owned()); }
            }
        }
    }
    required
}

fn build_change_graph(left: &Json, right: &Json, items: &[Json], left_evidence_id: &str, right_evidence_id: &str) -> Result<Json> {
    let required = required_change_nodes(left, right, items);
    let mut nodes_by_id = BTreeMap::<String, Json>::new();
    for node in array(left, "nodes").unwrap_or(&[]).iter().chain(array(right, "nodes").unwrap_or(&[])) {
        let id = text(node, "node_id").ok_or("Application graph node has no ID")?.to_owned();
        if !required.contains(&id) { continue; }
        if let Some(existing) = nodes_by_id.get_mut(&id) {
            if get(existing, "kind") != get(node, "kind") || get(existing, "identity") != get(node, "identity") {
                return Err("Colliding application node IDs disagree".into());
            }
            let mut observations = BTreeMap::<String, Json>::new();
            for observation in array(existing, "observations").unwrap_or(&[]).iter().chain(array(node, "observations").unwrap_or(&[])) {
                observations.insert(text(observation, "observation_id").unwrap_or("").to_owned(), observation.clone());
            }
            if let Obj(fields) = existing { fields.insert("observations".into(), Arr(observations.into_values().collect())); }
        } else { nodes_by_id.insert(id, node.clone()); }
    }
    let retained: BTreeSet<String> = nodes_by_id.keys().cloned().collect();
    let mut edges_by_id = BTreeMap::<String, Json>::new();
    for edge in array(left, "edges").unwrap_or(&[]).iter().chain(array(right, "edges").unwrap_or(&[])) {
        if retained.contains(text(edge, "source_node_id").unwrap_or("")) && retained.contains(text(edge, "target_node_id").unwrap_or("")) {
            edges_by_id.insert(text(edge, "edge_id").unwrap_or("").to_owned(), edge.clone());
        }
    }
    let left_by_id = array(left, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node))).collect::<BTreeMap<_, _>>();
    let right_by_id = array(right, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node))).collect::<BTreeMap<_, _>>();
    let change_coverage = change_graph_coverage(left, right);
    for item in items {
        if text(get(item, "match"), "status") != Some("matched") || text(item, "status") == Some("unchanged") { continue; }
        if text(item, "status") == Some("unknown") && !text_values(item, "dimensions").iter().any(|dimension| !["location", "coverage"].contains(&dimension.as_str())) { continue; }
        let left_id = text(item, "left_node_id").unwrap_or("");
        let right_id = text(item, "right_node_id").unwrap_or("");
        if left_id.is_empty() || right_id.is_empty() || left_id == right_id || !retained.contains(left_id) || !retained.contains(right_id) { continue; }
        let source_evidence = right_by_id.get(right_id).and_then(|node| first_observation_evidence(node))
            .or_else(|| left_by_id.get(left_id).and_then(|node| first_observation_evidence(node)));
        let (artifact, location) = source_evidence.map(|evidence| (get(evidence, "artifact").clone(), get(evidence, "location").clone()))
            .unwrap_or_else(|| (unavailable("unresolved", "Compared node has no artifact-backed observation."), unavailable("unresolved", "Compared node has no actionable source location.")));
        let mut edge_limits = vec!["Cross-version pairing is inferred from the stated match basis; changed_from does not prove runtime reachability.".to_owned()];
        edge_limits.extend(text_values(item, "limitations"));
        let edge_evidence = obj(vec![
            ("authority", s("cross-version-comparison")), ("state", s("inferred")),
            ("confidence", if text(get(item, "match"), "confidence") == Some("medium") { s("medium") } else { s("high") }),
            ("artifact", artifact), ("location", location),
            ("extractor", obj(vec![("name", s("rea-application-version-comparison")), ("version", s("1")), ("operation", s("compare_application_versions")), ("executable_sha256", Null)])),
            ("coverage", change_coverage.clone()),
            ("limitations", string_array(unique_sorted(edge_limits))),
            ("evidence_ids", string_array(unique_sorted([left_evidence_id.to_owned(), right_evidence_id.to_owned()]))),
        ]);
        let mut semantic = obj(vec![
            ("source_node_id", s(right_id)), ("target_node_id", s(left_id)), ("relation", s("changed_from")),
            ("properties", obj(vec![("comparison_item_id", get(item, "item_id").clone()), ("status", get(item, "status").clone()), ("match_basis", get(get(item, "match"), "basis").clone()), ("match_confidence", get(get(item, "match"), "confidence").clone()), ("dimensions", get(item, "dimensions").clone())])),
            ("evidence", edge_evidence), ("identifier_strategy", obj(vec![("strategy", s("semantic-content-sha256")), ("stability", s("relationship-exact"))])),
        ]);
        let edge_id = format!("jag_edge_{}", super::digest_json(&semantic)?);
        if let Obj(fields) = &mut semantic { fields.insert("edge_id".into(), s(&edge_id)); }
        edges_by_id.insert(edge_id, semantic);
    }
    let roots = unique_sorted(text_values(left, "root_node_ids").into_iter().chain(text_values(right, "root_node_ids")).filter(|id| retained.contains(id)));
    let roots = if roots.is_empty() { nodes_by_id.keys().next().cloned().into_iter().collect() } else { roots };
    let mut limitations = Vec::new();
    limitations.extend(text_values(left, "limitations").into_iter().map(|value| format!("Left: {value}")));
    limitations.extend(text_values(right, "limitations").into_iter().map(|value| format!("Right: {value}")));
    limitations.push("changed_from edges are cross-version inferences and never promote structural or semantic matches to exact identity.".into());
    limitations.push("The change graph contains compared entities and their retained relationships; it is not an executable application.".into());
    let mut graph = obj(vec![
        ("schema", s("JavaScriptApplicationGraph")), ("root_node_ids", string_array(roots)),
        ("nodes", Arr(nodes_by_id.into_values().collect())), ("edges", Arr(edges_by_id.into_values().collect())),
        ("coverage", change_coverage), ("limitations", string_array(unique_sorted(limitations))),
    ]);
    let graph_id = format!("jag_{}", super::digest_json(&graph)?);
    if let Obj(fields) = &mut graph { fields.insert("graph_id".into(), s(&graph_id)); }
    if !super::graph_parsing::application_graph_valid(&graph) { return Err("Generated application comparison graph failed validation".into()); }
    Ok(graph)
}

fn first_observation_evidence(node: &Json) -> Option<&Json> { array(node, "observations")?.first().map(|obs| get(obs, "evidence")) }
fn unavailable(reason: &str, detail: &str) -> Json { obj(vec![("available", Bool(false)), ("reason", s(reason)), ("detail", s(detail))]) }

fn coverage_knowledge(status: &str) -> &str { if status == "unavailable" { "unknown" } else { status } }

fn join_coverage_status(left: &str, right: &str) -> &'static str {
    if left == "unknown" || right == "unknown" { "unknown" }
    else if left == "partial" || right == "partial" { "partial" }
    else { "complete" }
}

fn change_graph_coverage(left: &Json, right: &Json) -> Json {
    let lc = get(left, "coverage"); let rc = get(right, "coverage");
    let joined = join_coverage_status(
        coverage_knowledge(text(lc, "status").unwrap_or("unknown")),
        coverage_knowledge(text(rc, "status").unwrap_or("unknown")),
    );
    let limits = unique_limits(array(lc, "limits").unwrap_or(&[]).iter().chain(array(rc, "limits").unwrap_or(&[])).cloned());
    let (truncated, omitted_count) = if joined == "complete" { (Bool(false), Num("0".into())) }
        else if joined == "unknown" { (Bool(false), Null) }
        else {
            let truncated = matches!(get(lc, "truncated"), Bool(true)) || matches!(get(rc, "truncated"), Bool(true));
            let omitted = match (get(lc, "omitted_count"), get(rc, "omitted_count")) {
                (Null, _) | (_, Null) => Null,
                _ => match (u64_value(get(lc, "omitted_count")), u64_value(get(rc, "omitted_count"))) {
                    (Some(a), Some(b)) => Num(a.saturating_add(b).to_string()),
                    _ => Null,
                },
            };
            (Bool(truncated), omitted)
        };
    obj(vec![("status", s(joined)), ("truncated", truncated), ("omitted_count", omitted_count), ("limits", limits)])
}

fn unique_limits(items: impl Iterator<Item = Json>) -> Json {
    let mut by_key = BTreeMap::<String, Json>::new();
    for item in items { by_key.insert(format!("{}\0{}\0{}", text(&item, "name").unwrap_or(""), get(&item, "value").string(), text(&item, "unit").unwrap_or("")), item); }
    let mut rows = by_key.into_values().collect::<Vec<_>>();
    rows.sort_by_key(|item| text(item, "name").unwrap_or("").to_owned());
    Arr(rows)
}

fn ids(records: &[Json]) -> Vec<String> { records.iter().filter_map(|record| text(record, "evidence_id").map(str::to_owned)).collect() }
fn count_status(items: &[Json], status: &str) -> Json { Num(items.iter().filter(|item| text(item, "status") == Some(status)).count().to_string()) }
fn count_basis(items: &[Json], basis: &str) -> Json { Num(items.iter().filter(|item| text(get(item, "match"), "basis") == Some(basis)).count().to_string()) }
fn is_digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) }
fn string_array(values: impl IntoIterator<Item = String>) -> Json { Arr(values.into_iter().map(|value| s(&value)).collect()) }
fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> { get(value, key).text().ok() }
fn text_values(value: &Json, key: &str) -> Vec<String> { array(value, key).unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect() }
fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> { get(value, key).array().ok().map(Vec::as_slice) }
fn u64_value(value: &Json) -> Option<u64> { match value { Num(raw) => raw.parse().ok(), _ => None } }
fn unique_sorted(values: impl IntoIterator<Item = String>) -> Vec<String> { values.into_iter().collect::<BTreeSet<_>>().into_iter().collect() }
fn ordered_unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut kept = Vec::new();
    for value in values {
        if seen.insert(value.clone()) { kept.push(value); }
    }
    kept
}



}
mod graph_parsing {
use super::*;

const APP_KINDS: &[&str] = &[
    "package", "installer", "artifact", "asar-entry", "electron-main", "electron-preload",
    "electron-renderer", "electron-utility", "javascript-asset", "javascript-chunk",
    "javascript-module", "javascript-expression", "source-map", "source-module", "browser-window",
    "frame", "target", "context-bridge-api", "ipc-channel", "ipc-handler", "url-scheme",
    "worker", "service-worker", "endpoint", "storage", "native-addon", "native-export",
    "managed-assembly", "managed-module", "managed-type", "managed-method", "managed-field",
    "managed-pinvoke-import", "managed-native-implementation", "runtime-script-instance", "unknown",
];
const APP_RELATIONS: &[&str] = &["contains", "loads", "imports", "maps_to", "exposes", "sends", "invokes", "handles", "calls", "accesses", "persists_to", "observed_as", "changed_from"];
const SEMANTIC_KINDS: &[&str] = &[
    "module", "function", "parameter", "binding", "expression", "literal", "property-slot", "call-site",
    "return-site", "closure-capture", "promise", "task", "event", "listener", "timer", "child-process",
    "stdio", "signal", "config-source", "request", "response", "boundary", "resource", "unknown-frontier",
];
const SEMANTIC_RELATIONS: &[&str] = &[
    "acquires", "aggregates", "aliases", "argument-to-parameter", "awaits", "calls", "cancels-timer",
    "captures", "chains", "coerces", "connects-stdio", "consumed-by", "constructs-request",
    "creates-promise", "defaults", "defines", "destructures", "detaches-task", "dispatches-candidate",
    "forwards-signal", "influences", "listens-error", "listens-exit", "owns", "overrides", "parses",
    "reads", "reads-argv", "reads-config", "reads-environment", "reads-property", "registers-listener",
    "releases", "removes-listener", "returns-task", "returns-to-call", "schedules-timer", "spawns",
    "spreads", "supplies-argv", "supplies-env", "supplies-request-field", "validates", "writes",
    "writes-property",
];
const SEMANTIC_FAMILIES: &[&str] = &[
    "boundary", "call-flow", "child-process", "closure", "configuration", "data-flow", "event",
    "object-flow", "promise-ownership", "request", "resource-lifecycle", "timer",
];
const APP_AUTHORITIES: &[&str] = &[
    "artifact-bytes", "ast-static-analysis", "static-relationship-inference", "passive-cdp-runtime",
    "cross-layer-reconciliation", "cross-version-comparison", "controlled-replay", "native-analysis-provider",
    "managed-static-analysis", "historical-reference", "user-assertion", "unknown",
];

pub(super) fn application_graph_valid(value: &Json) -> bool {
    let top = ["schema", "root_node_ids", "nodes", "edges", "coverage", "limitations", "graph_id"];
    if !keys_are(value, &top) || text(value, "schema") != Some("JavaScriptApplicationGraph")
        || !text(value, "graph_id").is_some_and(|id| is_prefixed_digest(id, "jag"))
        || !coverage_valid(get(value, "coverage")) || !string_array(get(value, "limitations"), true)
    { return false; }
    let Some(roots) = array(value, "root_node_ids") else { return false; };
    let Some(nodes) = array(value, "nodes") else { return false; };
    let Some(edges) = array(value, "edges") else { return false; };
    if roots.is_empty() || nodes.is_empty() || !sorted_unique_json_texts(roots) || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[])) || !sorted_unique(nodes.iter().filter_map(|n| text(n, "node_id").map(str::to_owned)).collect::<Vec<_>>().as_slice()) { return false; }
    let mut node_ids = BTreeSet::new();
    let mut node_kinds = BTreeMap::new();
    for node in nodes {
        if !application_node_valid(node) { return false; }
        node_ids.insert(text(node, "node_id").unwrap_or("").to_owned());
        node_kinds.insert(text(node,"node_id").unwrap_or("").to_owned(),text(node,"kind").unwrap_or("").to_owned());
    }
    if roots.iter().any(|root| root.text().ok().is_none_or(|id| !node_ids.contains(id))) { return false; }
    if text(get(value,"coverage"),"status")!=Some("complete")&&array(value,"limitations").is_some_and(|items|items.is_empty()){return false;}
    let mut edge_ids = Vec::new();
    for edge in edges {
        if !application_edge_valid(edge, &node_ids, &node_kinds) { return false; }
        edge_ids.push(text(edge, "edge_id").unwrap_or("").to_owned());
    }
    if !sorted_unique(&edge_ids) { return false; }
    let mut semantic = match value { Obj(fields) => fields.clone(), _ => return false };
    semantic.remove("graph_id");
    digest_json(&Obj(semantic)).is_ok_and(|digest| text(value, "graph_id") == Some(format!("jag_{digest}").as_str()))
}

fn application_node_valid(value: &Json) -> bool {
    if !keys_are(value, &["node_id", "kind", "identity", "observations"])
        || !text(value, "kind").is_some_and(|kind| APP_KINDS.contains(&kind))
        || !application_identity_valid(get(value, "identity"))
        || !text(value, "node_id").is_some_and(|id| is_prefixed_digest(id, "jag_node"))
    { return false; }
    let id_material = obj(vec![("kind", get(value, "kind").clone()), ("identity", get(value, "identity").clone())]);
    if !commitment_matches(value, "node_id", "jag_node", &id_material) { return false; }
    let Some(observations) = array(value, "observations") else { return false; };
    if observations.is_empty() { return false; }
    let mut observation_ids = Vec::new();
    let mut identity_supported = false;
    for observation in observations {
        if !keys_are(observation, &["observation_id", "identifier_strategy", "label", "source_map_reference", "properties", "evidence"])
            || !text(observation, "observation_id").is_some_and(|id| is_prefixed_digest(id, "jag_observation"))
            || !keys_are(get(observation, "identifier_strategy"), &["strategy", "stability"])
            || text(get(observation, "identifier_strategy"), "strategy") != Some("semantic-content-sha256")
            || text(get(observation, "identifier_strategy"), "stability") != Some("observation-exact")
            || !nullable_nonempty(get(observation, "label")) || !properties_valid(get(observation, "properties"))
            || !source_map_reference_valid(get(observation, "source_map_reference"))
            || !application_evidence_valid(get(observation, "evidence"), true)
        { return false; }
        let mut material = match observation { Obj(fields) => fields.clone(), _ => return false };
        material.remove("observation_id");
        material.insert("node_id".into(), get(value, "node_id").clone());
        let Some(id) = digest_json(&Obj(material)).ok().map(|hash| format!("jag_observation_{hash}")) else { return false; };
        if text(observation, "observation_id") != Some(id.as_str()) { return false; }
        identity_supported |= application_observation_matches(get(value,"identity"), observation);
        observation_ids.push(text(observation, "observation_id").unwrap_or("").to_owned());
    }
    sorted_unique(&observation_ids) && identity_supported
}

fn application_edge_valid(value: &Json, node_ids: &BTreeSet<String>, node_kinds: &BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["edge_id", "source_node_id", "target_node_id", "relation", "properties", "evidence", "identifier_strategy"])
        || !text(value, "edge_id").is_some_and(|id| is_prefixed_digest(id, "jag_edge"))
        || !text(value, "source_node_id").is_some_and(|id| node_ids.contains(id))
        || !text(value, "target_node_id").is_some_and(|id| node_ids.contains(id))
        || text(value, "source_node_id") == text(value, "target_node_id")
        || !text(value, "relation").is_some_and(|relation| APP_RELATIONS.contains(&relation))
        || !properties_valid(get(value, "properties")) || !application_evidence_valid(get(value, "evidence"), true)
        || !keys_are(get(value, "identifier_strategy"), &["strategy", "stability"])
        || text(get(value, "identifier_strategy"), "strategy") != Some("semantic-content-sha256")
        || text(get(value, "identifier_strategy"), "stability") != Some("relationship-exact")
    { return false; }
    if text(value,"relation")==Some("changed_from") && text(value,"source_node_id").and_then(|id|node_kinds.get(id))!=text(value,"target_node_id").and_then(|id|node_kinds.get(id)){return false;}
    commitment_matches_without(value, "edge_id", "jag_edge")
}

fn application_identity_valid(value: &Json) -> bool {
    let Some(strategy) = text(value, "strategy") else { return false; };
    match strategy {
        "content-digest" => keys_are(value, &["strategy", "stability", "sha256"]) && text(value, "stability") == Some("global-exact") && digest_field(value, "sha256"),
        "source-map-original" => keys_are(value, &["strategy", "stability", "source_map_sha256", "original_source", "source_root", "source_sha256"]) && text(value, "stability") == Some("source-map-exact") && digest_field(value, "source_map_sha256") && matches!(get(value, "original_source"), Str(_)) && nullable_text(get(value, "source_root")) && nullable_digest(get(value, "source_sha256")),
        "canonical-path" => keys_are(value, &["strategy", "stability", "artifact_sha256", "path"]) && text(value, "stability") == Some("artifact-version") && digest_field(value, "artifact_sha256") && safe_relative(text(value, "path")),
        "structural-fingerprint" => keys_are(value, &["strategy", "stability", "algorithm", "fingerprint_sha256", "basis"]) && text(value, "stability") == Some("cross-version-inference") && has_text(value, "algorithm") && digest_field(value, "fingerprint_sha256") && enum_array(value, "basis", &["syntax-tree", "control-flow", "imports", "exports", "literals", "api-usage"], false) && sorted_unique_json_texts(array(value,"basis").unwrap_or(&[])),
        "artifact-local-key" => keys_are(value, &["strategy", "stability", "artifact_sha256", "namespace", "key"]) && text(value, "stability") == Some("artifact-version") && digest_field(value, "artifact_sha256") && has_text(value, "namespace") && matches!(get(value, "key"), Str(_)),
        "runtime-instance" => keys_are(value, &["strategy", "stability", "capture_evidence_id", "capture_sha256", "runtime_key"]) && text(value, "stability") == Some("capture-only") && prefixed_field(value, "capture_evidence_id", "ev") && digest_field(value, "capture_sha256") && has_text(value, "runtime_key"),
        "observation-fingerprint" => keys_are(value, &["strategy", "stability", "observation_sha256", "scope"]) && text(value, "stability") == Some("observation-only") && digest_field(value, "observation_sha256") && has_text(value, "scope"),
        _ => false,
    }
}

fn application_observation_matches(identity: &Json, observation: &Json) -> bool {
    let evidence=get(observation,"evidence");let artifact=get(evidence,"artifact");let location=get(evidence,"location");
    let available= get(artifact,"available")==&Bool(true);let location_available=get(location,"available")==&Bool(true);let loc=get(location,"value");
    let sha=text(artifact,"sha256");let state=text(evidence,"state");
    match text(identity,"strategy"){
        Some("content-digest")=>state==Some("observed")&&available&&sha==text(identity,"sha256"),
        Some("source-map-original")=>{
            let reference=get(observation,"source_map_reference");let properties=get(observation,"properties");
            let source_digest=text(identity,"source_sha256");let has_source_digest=get(identity,"source_sha256")!=&Null;
            let digests=[get(properties,"content_sha256"),get(properties,"source_sha256")];
            let digest_matches=digests.iter().all(|value|*value==&Null||value.text().ok().is_none_or(|digest|Some(digest)==source_digest))&&(!has_source_digest||digests.iter().any(|value|value.text().ok()==source_digest));
            digest_matches&&((get(properties,"content_available")!=&Bool(true))||has_source_digest)&&((get(properties,"content_available")!=&Bool(false))||!has_source_digest)
                &&reference!=&Null&&state==Some("observed")&&available&&sha==text(identity,"source_map_sha256")
                &&text(reference,"source_name")==text(identity,"original_source")&&get(reference,"source_root")==get(identity,"source_root")
                &&location_available&&text(loc,"kind")==Some("artifact-path")&&text(reference,"map_path")==text(loc,"path")
        },
        Some("canonical-path")=>available&&sha==text(identity,"artifact_sha256")&&location_available&&text(loc,"kind")==Some("artifact-path")&&text(loc,"path")==text(identity,"path"),
        Some("artifact-local-key")=>available&&sha==text(identity,"artifact_sha256"),
        Some("runtime-instance")=>{
            let ids=array(evidence,"evidence_ids").unwrap_or(&[]);
            ["passive-cdp-runtime","controlled-replay"].contains(&text(evidence,"authority").unwrap_or(""))&&location_available&&text(loc,"kind")==Some("runtime")
                &&ids.iter().any(|item|item.text().ok()==text(identity,"capture_evidence_id"))&&text(loc,"capture_sha256")==text(identity,"capture_sha256")
                &&[text(loc,"target_key"),text(loc,"frame_key"),text(loc,"script_key")].contains(&text(identity,"runtime_key"))
        },
        Some("structural-fingerprint")=>state==Some("inferred"),
        Some("observation-fingerprint")=>state==Some("observed"),
        _=>false,
    }
}

fn application_evidence_valid(value: &Json, include_location: bool) -> bool {
    let fields = if include_location { &["authority", "state", "confidence", "artifact", "location", "extractor", "coverage", "limitations", "evidence_ids"][..] } else { &["authority", "state", "confidence", "artifact", "extractor", "coverage", "limitations", "evidence_ids"][..] };
    if !keys_are(value, fields) || !text(value, "authority").is_some_and(|item| APP_AUTHORITIES.contains(&item))
        || !enum_text(value, "state", &["observed", "inferred", "unknown", "unavailable"])
        || !enum_text(value, "confidence", &["exact", "high", "medium", "low", "unknown"])
        || !artifact_valid(get(value, "artifact")) || !keys_are(get(value, "extractor"), &["name", "version", "operation", "executable_sha256"])
        || !has_text(get(value, "extractor"), "name") || !has_text(get(value, "extractor"), "version") || !has_text(get(value, "extractor"), "operation")
        || !nullable_digest(get(get(value, "extractor"), "executable_sha256"))
        || !coverage_valid(get(value, "coverage")) || !string_array(get(value, "limitations"), true)
        || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_json_texts(array(value,"evidence_ids").unwrap_or(&[]))
        || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[]))
        || !prefixed_array(value, "evidence_ids", "ev", true)
        || (include_location && !location_valid(get(value, "location")))
    { return false; }
    let state = text(value, "state").unwrap_or("");
    let confidence = text(value, "confidence").unwrap_or("");
    let authority = text(value, "authority").unwrap_or("");
    let limitations = array(value, "limitations").unwrap_or(&[]);
    if (matches!(authority, "static-relationship-inference" | "cross-layer-reconciliation" | "cross-version-comparison") && state != "inferred")
        || (authority == "unknown" && !matches!(state, "unknown" | "unavailable"))
        || (matches!(state, "unknown" | "unavailable") && (confidence != "unknown" || limitations.is_empty()))
        || (state == "observed" && confidence == "unknown")
        || (state == "inferred" && !matches!(confidence, "high" | "medium" | "low"))
        || (confidence == "exact" && state != "observed")
        || (state == "inferred" && limitations.is_empty())
        || (text(get(value, "coverage"), "status") != Some("complete") && limitations.is_empty())
    { return false; }
    let artifact_backed = ["artifact-bytes", "ast-static-analysis", "controlled-replay", "native-analysis-provider", "managed-static-analysis"].contains(&authority);
    if artifact_backed && state != "unavailable" && matches!(get(get(value, "artifact"), "available"), Bool(false)) { return false; }
    if include_location && state=="observed" && get(get(value,"location"),"available")==&Bool(false) { return false; }
    if include_location && get(get(value,"location"),"available")==&Bool(true) && text(get(get(value,"location"),"value"),"kind")==Some("runtime") && ["artifact-bytes","ast-static-analysis","static-relationship-inference","native-analysis-provider","managed-static-analysis"].contains(&authority){return false;}
    true
}

fn artifact_valid(value: &Json) -> bool {
    match get(value, "available") {
        Bool(true) => {
            if !keys_are(value, &["available", "artifact_id", "sha256"]) || !digest_field(value, "sha256") { return false; }
            let expected = format!("art_{}", text(value, "sha256").unwrap_or(""));
            text(value, "artifact_id") == Some(expected.as_str())
        }
        Bool(false) => keys_are(value, &["available", "reason", "detail"]) && enum_text(value, "reason", &["not-applicable", "not-observed", "truncated", "provider-unavailable", "unresolved", "unknown"]) && has_text(value, "detail"),
        _ => false,
    }
}

fn location_valid(value: &Json) -> bool {
    match get(value, "available") {
        Bool(false) => keys_are(value, &["available", "reason", "detail"]) && enum_text(value, "reason", &["not-applicable", "not-observed", "truncated", "provider-unavailable", "unresolved", "unknown"]) && has_text(value, "detail"),
        Bool(true) => {
            if !keys_are(value, &["available", "value"]) { return false; }
            let loc = get(value, "value");
            match text(loc, "kind") {
                Some("artifact-path") => keys_are(loc, &["kind", "path"]) && safe_relative(text(loc, "path")),
                Some("source-range") => keys_are(loc, &["kind", "source", "start", "end"]) && has_text(loc, "source") && point_valid(get(loc, "start")) && point_valid(get(loc, "end")) && point_before_equal(get(loc, "start"), get(loc, "end")),
                Some("file-offset-range") => keys_are(loc, &["kind", "start", "end"]) && integer(get(loc, "start")) && integer(get(loc, "end")) && number(get(loc, "end")) >= number(get(loc, "start")),
                Some("url") => keys_are(loc, &["kind", "url"]) && has_text(loc, "url"),
                Some("runtime") => keys_are(loc, &["kind", "capture_sha256", "target_key", "frame_key", "script_key"]) && digest_field(loc, "capture_sha256") && has_text(loc, "target_key") && nullable_nonempty(get(loc, "frame_key")) && nullable_nonempty(get(loc, "script_key")),
                Some("native-address") => keys_are(loc, &["kind", "address", "symbol"]) && has_text(loc, "address") && nullable_nonempty(get(loc, "symbol")),
                Some("package-export") => keys_are(loc, &["kind", "package_name", "export_path"]) && has_text(loc, "package_name") && has_text(loc, "export_path"),
                _ => false,
            }
        }
        _ => false,
    }
}

fn source_map_reference_valid(value: &Json) -> bool {
    if value == &Null { return true; }
    if !keys_are(value, &["source_name", "source_root", "map_path", "resolution"]) || !matches!(get(value, "source_name"), Str(_)) || !nullable_text(get(value, "source_root")) || !has_text(value, "map_path") { return false; }
    let resolution = get(value, "resolution");
    match text(resolution, "kind") {
        Some("artifact-relative" | "suffix") => keys_are(resolution, &["kind", "path"]) && has_text(resolution, "path"),
        Some("unresolved") => keys_are(resolution, &["kind", "reason"]) && has_text(resolution, "reason"),
        _ => false,
    }
}

pub(super) fn semantic_graph_valid(value: &Json) -> bool {
    if !keys_are(value, &["schema", "root_artifact_sha256", "application_graph_id", "root_node_ids", "evidence_contexts", "nodes", "relations", "fingerprints", "unknowns", "coverage", "limitations", "graph_id"])
        || text(value, "schema") != Some("JavaScriptSemanticRelationGraph") || !digest_field(value, "root_artifact_sha256")
        || !prefixed_field(value, "application_graph_id", "jag") || !prefixed_field(value, "graph_id", "jsrg")
        || !string_array(get(value, "limitations"), true) || !semantic_coverage_valid(get(value, "coverage"))
    { return false; }
    let Some(roots) = array(value, "root_node_ids") else { return false; };
    let Some(contexts) = array(value, "evidence_contexts") else { return false; };
    let Some(nodes) = array(value, "nodes") else { return false; };
    let Some(relations) = array(value, "relations") else { return false; };
    let Some(fingerprints) = array(value, "fingerprints") else { return false; };
    let Some(unknowns) = array(value, "unknowns") else { return false; };
    if roots.is_empty() || nodes.is_empty() || !sorted_unique_json_texts(roots) || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[])) { return false; }
    let mut context_ids = BTreeSet::new();
    let mut context_states = BTreeMap::new();
    let mut ordered_context_ids=Vec::new();
    for context in contexts {
        if !semantic_context_valid(context) { return false; }
        let id=text(context,"context_id").unwrap_or("").to_owned();context_ids.insert(id.clone());context_states.insert(id.clone(),text(context,"state").unwrap_or("").to_owned());ordered_context_ids.push(id);
    }
    if !sorted_unique(&ordered_context_ids){return false;}
    let mut node_ids = BTreeSet::new();
    let mut node_kinds = BTreeMap::new();
    let mut ordered_node_ids=Vec::new();
    for node in nodes {
        if !semantic_node_valid(node, &context_ids) { return false; }
        let id=text(node,"node_id").unwrap_or("").to_owned();node_ids.insert(id.clone());node_kinds.insert(id.clone(),text(node,"kind").unwrap_or("").to_owned());ordered_node_ids.push(id);
    }
    if !sorted_unique(&ordered_node_ids){return false;}
    if roots.iter().any(|root| root.text().ok().is_none_or(|id| !node_ids.contains(id))) { return false; }
    let relation_ids=relations.iter().filter_map(|item|text(item,"relation_id").map(str::to_owned)).collect::<Vec<_>>();
    let unknown_ids=unknowns.iter().filter_map(|item|text(item,"unknown_id").map(str::to_owned)).collect::<Vec<_>>();
    let fingerprint_ids=fingerprints.iter().filter_map(|item|text(item,"fingerprint_id").map(str::to_owned)).collect::<Vec<_>>();
    if !sorted_unique(&relation_ids)||!sorted_unique(&unknown_ids)||!sorted_unique(&fingerprint_ids){return false;}
    if !semantic_coverage_content_valid(get(value,"coverage"),relations,unknowns,&node_ids)||(text(get(value,"coverage"),"status")!=Some("complete")&&array(value,"limitations").is_some_and(|items|items.is_empty())){return false;}
    for relation in relations {
        if !semantic_relation_valid(relation, &context_ids, &node_ids,&context_states) { return false; }
    }
    for unknown in unknowns {
        if !semantic_unknown_valid(unknown, &context_ids, &node_ids,&context_states) { return false; }
    }
    for fingerprint in fingerprints {
        if !semantic_fingerprint_valid(fingerprint, &context_ids, &node_ids,&node_kinds) { return false; }
    }
    let mut semantic = match value { Obj(fields) => fields.clone(), _ => return false };
    semantic.remove("graph_id");
    digest_json(&Obj(semantic)).is_ok_and(|digest| text(value, "graph_id") == Some(format!("jsrg_{digest}").as_str()))
}

fn semantic_context_valid(value: &Json) -> bool {
    if !keys_are(value, &["context_id", "authority", "state", "confidence", "artifact", "extractor", "coverage", "limitations", "evidence_ids"])
        || !prefixed_field(value, "context_id", "jsrg_evidence") { return false; }
    let mut evidence = match value { Obj(fields) => fields.clone(), _ => return false };
    evidence.remove("context_id");
    if !application_evidence_valid(&Obj(evidence), false) { return false; }
    commitment_matches_without(value, "context_id", "jsrg_evidence")
}

fn semantic_reference_valid(value: &Json, context_ids: &BTreeSet<String>) -> bool {
    keys_are(value, &["context_id", "location"]) && text(value, "context_id").is_some_and(|id| context_ids.contains(id)) && location_valid(get(value, "location"))
}

fn semantic_node_valid(value: &Json, context_ids: &BTreeSet<String>) -> bool {
    if !keys_are(value, &["node_id", "kind", "identity", "function_node_id", "application_node_ids", "label", "properties", "evidence"])
        || !prefixed_field(value, "node_id", "jsrg_node") || !text(value, "kind").is_some_and(|kind| SEMANTIC_KINDS.contains(&kind))
        || !keys_are(get(value, "identity"), &["artifact_sha256", "module_path", "source_range", "role_key"])
        || !digest_field(get(value, "identity"), "artifact_sha256") || !safe_relative(text(get(value, "identity"), "module_path"))
        || !source_range_valid_or_null(get(value, "identity"), "source_range") || !has_text(get(value, "identity"), "role_key")
        || !nullable_prefixed(get(value, "function_node_id"), "jsrg_node") || !prefixed_array(value, "application_node_ids", "jag_node", true) || !sorted_unique_json_texts(array(value,"application_node_ids").unwrap_or(&[]))
        || !nullable_nonempty(get(value, "label")) || !properties_valid(get(value, "properties"))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let material = obj(vec![("kind", get(value, "kind").clone()), ("identity", get(value, "identity").clone())]);
    commitment_matches(value, "node_id", "jsrg_node", &material)
}

fn semantic_relation_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,context_states:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["relation_id", "source_node_id", "target_node_id", "relation", "resolution", "properties", "evidence"])
        || !prefixed_field(value, "relation_id", "jsrg_relation") || !text(value, "source_node_id").is_some_and(|id| node_ids.contains(id))
        || !text(value, "target_node_id").is_some_and(|id| node_ids.contains(id)) || text(value,"source_node_id")==text(value,"target_node_id") || !text(value, "relation").is_some_and(|kind| SEMANTIC_RELATIONS.contains(&kind))
        || !enum_text(value, "resolution", &["resolved", "candidate"]) || !properties_valid(get(value, "properties"))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    if text(value,"resolution")==Some("candidate")&&context_states.get(text(get(value,"evidence"),"context_id").unwrap_or("")).is_some_and(|state|state=="observed"){return false;}
    commitment_matches_without(value, "relation_id", "jsrg_relation")
}

fn semantic_unknown_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,context_states:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["unknown_id", "node_id", "family", "relation_kinds", "reason", "detail", "candidate_node_ids", "evidence"])
        || !prefixed_field(value, "unknown_id", "jsrg_unknown") || !nullable_id_in_set(get(value, "node_id"), node_ids)
        || !text(value, "family").is_some_and(|family| SEMANTIC_FAMILIES.contains(&family))
        || !enum_array(value, "relation_kinds", SEMANTIC_RELATIONS, false) || !sorted_unique_json_texts(array(value,"relation_kinds").unwrap_or(&[]))
        || !enum_text(value, "reason", &["ambiguous-target", "bound-reached", "dynamic-call", "dynamic-property", "dynamic-scope", "eval-or-generated-code", "incomplete-module", "missing-source", "resource-limit", "unknown-value", "unsupported-syntax"])
        || !has_text(value, "detail") || !prefixed_array(value, "candidate_node_ids", "jsrg_node", true) || !sorted_unique_json_texts(array(value,"candidate_node_ids").unwrap_or(&[]))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let family=text(value,"family").unwrap_or("");
    if array(value,"relation_kinds").unwrap_or(&[]).iter().any(|item|item.text().ok().and_then(semantic_relation_family)!=Some(family))||array(value,"candidate_node_ids").unwrap_or(&[]).iter().any(|id|id.text().ok().is_none_or(|id|!node_ids.contains(id)))||!context_states.get(text(get(value,"evidence"),"context_id").unwrap_or("")).is_some_and(|state|state=="unknown"||state=="unavailable"){return false;}
    commitment_matches_without(value, "unknown_id", "jsrg_unknown")
}

fn semantic_fingerprint_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,node_kinds:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["fingerprint_id", "fingerprint_sha256", "function_node_id", "algorithm", "status", "components", "limitations", "evidence"])
        || !prefixed_field(value, "fingerprint_id", "jsrg_fingerprint") || !digest_field(value, "fingerprint_sha256")
        || !text(value, "function_node_id").is_some_and(|id| node_ids.contains(id)&&node_kinds.get(id).is_some_and(|kind|kind=="function")) || text(value, "algorithm") != Some("rea.javascript-semantic-function")
        || !enum_text(value, "status", &["complete", "partial", "unavailable"]) || !string_array(get(value, "limitations"), true)
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let c = get(value, "components");
    if !keys_are(c, &["parameter_arity", "normalized_ast_sha256", "control_flow_sha256", "relation_shape_sha256", "literal_set_sha256", "effects"])
        || !integer(get(c, "parameter_arity")) || !digest_field(c, "normalized_ast_sha256") || !digest_field(c, "control_flow_sha256")
        || !digest_field(c, "relation_shape_sha256") || !digest_field(c, "literal_set_sha256")
        || !enum_array(c, "effects", &["async", "child-process", "event", "network", "promise", "resource", "timer"], false)
    { return false; }
    if digest_json(c).ok().as_deref() != text(value, "fingerprint_sha256") { return false; }
    let expected_material = obj(vec![("function_node_id", get(value, "function_node_id").clone()), ("algorithm", get(value, "algorithm").clone()), ("fingerprint_sha256", get(value, "fingerprint_sha256").clone())]);
    commitment_matches(value, "fingerprint_id", "jsrg_fingerprint", &expected_material)
}

fn semantic_coverage_content_valid(coverage:&Json,relations:&[Json],unknowns:&[Json],node_ids:&BTreeSet<String>)->bool{
    let families=array(coverage,"families").unwrap_or(&[]);let omitted=array(coverage,"omitted_unknown_occurrences").unwrap_or(&[]);
    if relations.iter().any(|relation|text(relation,"relation").and_then(semantic_relation_family).is_none()){return false;}
    if unknowns.iter().any(|unknown|array(unknown,"candidate_node_ids").unwrap_or(&[]).iter().any(|id|id.text().ok().is_none_or(|id|!node_ids.contains(id)))){return false;}
    let unknown_families=unknowns.iter().filter_map(|item|text(item,"family")).collect::<BTreeSet<_>>();
    for row in families{
        let family=text(row,"family").unwrap_or("");let expected=count_relation_family(relations,family);
        if u64_value(get(row,"retained_relations"))!=Some(expected){return false;}
        let ids=array(row,"unknown_ids").unwrap_or(&[]);
        if ids.iter().any(|id|!unknowns.iter().any(|unknown|text(unknown,"unknown_id")==id.text().ok()&&text(unknown,"family")==Some(family))){return false;}
        if text(row,"status")==Some("complete")&&(get(row,"omitted_relations")!=&Num("0".into())||!ids.is_empty()||unknown_families.contains(family)||omitted.iter().any(|item|text(item,"family")==Some(family))){return false;}
    }
    if get(coverage,"status")==&Str("complete".into()){
        if get(coverage,"truncated")!=&Bool(false)||get(coverage,"omitted_nodes")!=&Num("0".into())||get(coverage,"omitted_relations")!=&Num("0".into())||families.iter().any(|row|text(row,"status")!=Some("complete")){return false;}
    }
    if get(coverage,"truncated")==&Bool(true){
        if text(coverage,"status")!=Some("partial")||array(coverage,"limits").is_none_or(|items|items.is_empty())||(get(coverage,"omitted_nodes")==&Num("0".into())&&get(coverage,"omitted_relations")==&Num("0".into())&&omitted.is_empty()){return false;}
    }
    if !omitted.is_empty()&&(get(coverage,"truncated")!=&Bool(true)||text(coverage,"status")!=Some("partial")){return false;}
    true
}
fn count_relation_family(relations:&[Json],family:&str)->u64{relations.iter().filter(|item|text(item,"relation").and_then(semantic_relation_family)==Some(family)).count() as u64}
fn semantic_relation_family(relation:&str)->Option<&'static str>{Some(match relation{
    "acquires"|"releases"=>"resource-lifecycle",
    "aggregates"|"awaits"|"chains"|"creates-promise"|"detaches-task"|"owns"|"returns-task"=>"promise-ownership",
    "aliases"|"defines"|"influences"|"reads"|"writes"=>"data-flow",
    "argument-to-parameter"|"calls"|"returns-to-call"=>"call-flow",
    "cancels-timer"|"schedules-timer"=>"timer",
    "captures"=>"closure",
    "coerces"|"parses"|"validates"=>"boundary",
    "connects-stdio"|"forwards-signal"|"listens-error"|"listens-exit"|"spawns"|"supplies-argv"|"supplies-env"=>"child-process",
    "consumed-by"|"constructs-request"|"supplies-request-field"=>"request",
    "defaults"|"overrides"|"reads-argv"|"reads-config"|"reads-environment"=>"configuration",
    "destructures"|"reads-property"|"spreads"|"writes-property"=>"object-flow",
    "dispatches-candidate"|"registers-listener"|"removes-listener"=>"event",
    _=>return None,
})}

fn semantic_coverage_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["status", "truncated", "omitted_nodes", "omitted_relations", "limits", "families"], &["omitted_unknown_occurrences", "controls"])
        || !enum_text(value, "status", &["complete", "partial", "unknown", "unavailable"]) || !matches!(get(value, "truncated"), Bool(_))
        || !nullable_nonnegative_integer(get(value, "omitted_nodes")) || !nullable_nonnegative_integer(get(value, "omitted_relations"))
    { return false; }
    if has(value, "controls") && (!array(value, "controls").is_some_and(|items| !items.is_empty() && items.iter().all(|item| matches!(item, Obj(_))))) { return false; }
    if has(value, "omitted_unknown_occurrences") {
        let Some(items) = array(value, "omitted_unknown_occurrences") else { return false; };
        if items.is_empty() || items.iter().any(|item| !keys_are(item, &["family", "reason", "occurrences"]) || !text(item, "family").is_some_and(|f| SEMANTIC_FAMILIES.contains(&f)) || !enum_text(item,"reason",&["ambiguous-target","bound-reached","dynamic-call","dynamic-property","dynamic-scope","eval-or-generated-code","incomplete-module","missing-source","resource-limit","unknown-value","unsupported-syntax"]) || !integer_positive(get(item, "occurrences"))) { return false; }
        if !sorted_unique(items.iter().filter_map(|item|Some(format!("{}:{}",text(item,"family")?,text(item,"reason")?))).collect::<Vec<_>>().as_slice()){return false;}
    }
    let Some(limits) = array(value, "limits") else { return false; };
    if !limits.iter().all(|limit| keys_are(limit, &["name", "value", "unit"]) && has_text(limit, "name") && integer(get(limit, "value") ) && enum_text(limit, "unit", &["items", "bytes", "milliseconds", "depth", "other"])) { return false; }
    let Some(families) = array(value, "families") else { return false; };
    families.len() == 12 && families.iter().enumerate().all(|(index,family)| keys_are(family, &["family", "status", "retained_relations", "omitted_relations", "unknown_ids"]) && text(family, "family")==Some(SEMANTIC_FAMILIES[index]) && enum_text(family, "status", &["complete", "partial", "unknown", "unsupported"]) && nonnegative_integer(get(family, "retained_relations")) && nullable_nonnegative_integer(get(family, "omitted_relations")) && prefixed_array(family, "unknown_ids", "jsrg_unknown", true) && sorted_unique_json_texts(array(family,"unknown_ids").unwrap_or(&[])))
        && (text(value,"status")!=Some("complete")||(get(value,"truncated")==&Bool(false)&&get(value,"omitted_nodes")==&Num("0".into())&&get(value,"omitted_relations")==&Num("0".into())&&families.iter().all(|family|text(family,"status")==Some("complete"))))
        && (!matches!(get(value,"truncated"),Bool(true))||(text(value,"status")==Some("partial")&&!limits.is_empty()))
}

pub(super) fn process_capture_valid(value: &Json) -> bool {
    const FIELDS: &[&str] = &["manifest", "normalization", "frames", "rendered_frames", "interaction_events", "exit", "settlement", "process_samples", "filesystem_checkpoints", "event_journal", "files_before", "files_after", "filesystem_effects", "truncated", "truncation_details", "limitations", "residual_unknowns", "cleanup"];
    if !keys_are(value, FIELDS) || !process_manifest_valid(get(value, "manifest")) || !process_normalization_valid(get(value, "normalization"))
        || !string_array(get(value, "limitations"), true) || !matches!(get(value, "truncated"), Bool(_))
        || !array(value, "frames").is_some_and(|items| items.iter().all(frame_valid))
        || !array(value, "rendered_frames").is_some_and(|items| items.iter().all(rendered_frame_valid))
        || !array(value, "interaction_events").is_some_and(|items| items.iter().all(interaction_event_valid))
        || !process_exit_valid(get(value, "exit")) || !process_settlement_valid(get(value, "settlement"))
        || !array(value, "process_samples").is_some_and(|items| items.iter().all(process_sample_valid))
        || !array(value, "filesystem_checkpoints").is_some_and(|items| items.iter().all(|item| keys_are(item, &["name", "at_ms", "files", "effects", "truncated"]) && enum_text(item, "name", &["before", "after_settlement"]) && nonnegative_integer(get(item, "at_ms")) && array(item, "files").is_some_and(|files| files.iter().all(file_state_valid)) && array(item, "effects").is_some_and(|effects| effects.iter().all(file_effect_valid)) && matches!(get(item, "truncated"), Bool(_))))
        || !array(value, "event_journal").is_some_and(|items| items.iter().all(|item| keys_are(item, &["capture_order", "collection", "index"]) && nonnegative_integer(get(item, "capture_order")) && enum_text(item, "collection", &["frames", "rendered_frames", "interaction_events", "lifecycle", "process_samples", "filesystem_checkpoints"]) && nonnegative_integer(get(item, "index"))))
        || !array(value, "files_before").is_some_and(|items| items.iter().all(file_state_valid)) || !array(value, "files_after").is_some_and(|items| items.iter().all(file_state_valid)) || !array(value, "filesystem_effects").is_some_and(|items| items.iter().all(file_effect_valid))
        || !process_truncation_valid(get(value, "truncation_details"))
        || !array(value, "residual_unknowns").is_some_and(|items| items.iter().all(|item| keys_are(item, &["scope", "reason"]) && enum_text(item, "scope", &["terminal", "interaction", "exit", "process", "filesystem", "cleanup", "network", "environment"]) && matches!(get(item, "reason"), Str(_))))
        || !process_cleanup_valid(get(value, "cleanup"))
    { return false; }
    let manifest = get(value, "manifest");
    let identity = get(manifest, "executable_identity");
    let root = get(manifest, "root_process");
    digest_json(get(manifest, "scenario")).ok().as_deref() == text(manifest, "full_scenario_sha256")
        && digest_json(get(manifest, "comparison_contract")).ok().as_deref() == text(manifest, "comparison_contract_sha256")
        && digest_json(get(value, "normalization")).ok().as_deref() == text(manifest, "normalization_sha256")
        && text(get(manifest, "scenario"), "executable_sha256") == text(manifest, "selected_executable_sha256")
        && (text(manifest, "executable_sha256").is_none() || text(manifest, "selected_executable_sha256").is_none() || text(manifest, "executable_sha256") == text(manifest, "selected_executable_sha256"))
        && (text(identity, "state") == Some("path_metadata_unchanged") && text(manifest, "executable_sha256") == text(manifest, "selected_executable_sha256") && get(identity, "reason") == &Null || text(identity, "state") == Some("unknown") && get(manifest, "executable_sha256") == &Null && get(identity, "reason") != &Null)
        && ((text(root, "state") == Some("withheld-by-caller")) == (get(get(value, "normalization"), "pids") == &Bool(true)))
        && process_ordering_valid(value)
        && process_lifecycle_valid(value)
        && event_journal_valid(value)
        && capture_truncation_consistent(value)
}

fn process_manifest_valid(value: &Json) -> bool {
    keys_are(value, &["rea_version", "provider_version", "platform", "architecture", "pty_backend", "started_at", "completed_at", "scenario", "comparison_contract", "full_scenario_sha256", "comparison_contract_sha256", "selected_executable_sha256", "executable_sha256", "executable_identity", "root_process", "normalization_sha256"])
        && ["rea_version", "provider_version", "platform", "architecture", "pty_backend", "started_at", "completed_at"].iter().all(|key| has_text(value, key))
        && matches!(get(value, "scenario"), Obj(_)) && matches!(get(value, "comparison_contract"), Obj(_))
        && digest_field(value, "full_scenario_sha256") && digest_field(value, "comparison_contract_sha256")
        && nullable_digest(get(value, "selected_executable_sha256")) && nullable_digest(get(value, "executable_sha256"))
        && digest_field(value, "normalization_sha256")
        && keys_are(get(value, "executable_identity"), &["state", "reason"])
        && enum_text(get(value, "executable_identity"), "state", &["path_metadata_unchanged", "unknown"])
        && nullable_text(get(get(value, "executable_identity"), "reason"))
        && process_root_valid(get(value, "root_process"))
        && text(value, "started_at").is_some_and(utc_datetime) && text(value, "completed_at").is_some_and(utc_datetime)
}
fn process_normalization_valid(value: &Json) -> bool {
    keys_are(value, &["paths", "pids", "ports", "time_bucket_ms", "patterns"])
        && ["paths", "pids", "ports"].iter().all(|field| matches!(get(value, field), Bool(_)))
        && integer_positive(get(value, "time_bucket_ms"))
        && array(value, "patterns").is_some_and(|items| items.iter().all(|item| keys_are(item, &["pattern", "replacement"]) && matches!(get(item, "pattern"), Str(_)) && matches!(get(item, "replacement"), Str(_))))
}
fn process_truncation_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["raw_terminal", "rendered_terminal", "filesystem_before", "filesystem_after", "process"], &["normalized_terminal"])
        || !byte_retention_valid(get(value, "raw_terminal"), &["redacted_bytes"])
        || !byte_retention_valid(get(value, "rendered_terminal"), &["unknown_size_frames", "normalization_over_budget_frames"])
        || !filesystem_coverage_valid(get(value, "filesystem_before")) || !filesystem_coverage_valid(get(value, "filesystem_after"))
    { return false; }
    if has(value, "normalized_terminal") {
        let item = get(value, "normalized_terminal");
        if !keys_are(item, &["budget_bytes", "retained_bytes", "omitted_frames"]) || !nonnegative_integer(get(item, "budget_bytes")) || !nonnegative_integer(get(item, "retained_bytes")) || !nonnegative_integer(get(item, "omitted_frames")) { return false; }
    }
    let process = get(value, "process");
    keys_are(process, &["sample_limit", "sampling_partial", "retained_samples", "sample_limit_reached", "sampling_failures", "first_sampling_failure", "coverage"])
        && nonnegative_integer(get(process, "sample_limit")) && matches!(get(process, "sampling_partial"), Bool(_))
        && nonnegative_integer(get(process, "retained_samples")) && matches!(get(process, "sample_limit_reached"), Bool(_))
        && nonnegative_integer(get(process, "sampling_failures")) && nullable_text(get(process, "first_sampling_failure"))
        && text(process, "coverage") == Some("sampled")
}
fn byte_retention_valid(value: &Json, optional: &[&str]) -> bool {
    keys_are_with_optional(value, &["budget_bytes", "observed_bytes", "retained_bytes", "observed_frames", "retained_frames"], optional)
        && ["budget_bytes", "observed_bytes", "retained_bytes", "observed_frames", "retained_frames"].iter().all(|field| nonnegative_integer(get(value, field)))
        && optional.iter().all(|field| !has(value, field) || nonnegative_integer(get(value, field)))
}
fn filesystem_coverage_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["files_limit", "depth_limit", "enumeration_truncated", "enumeration_reasons", "enumeration_omissions", "hash_budget_bytes", "hashed_bytes", "hash_omissions"], &["unobserved_subtrees"])
        || !nonnegative_integer(get(value, "files_limit")) || !nonnegative_integer(get(value, "depth_limit")) || !matches!(get(value, "enumeration_truncated"), Bool(_))
        || !enum_array(value, "enumeration_reasons", &["files_limit", "depth_limit", "unrepresentable_name", "identity_changed", "directory_unavailable", "entry_unavailable", "symlink_not_followed"], true)
        || !array(value, "enumeration_omissions").is_some_and(|items| items.iter().all(|item| enumeration_omission_valid(item)))
        || !nonnegative_integer(get(value, "hash_budget_bytes")) || !nonnegative_integer(get(value, "hashed_bytes"))
        || !array(value, "hash_omissions").is_some_and(|items| items.iter().all(|item| keys_are(item, &["path", "size_bytes", "remaining_budget_bytes", "reason", "system_code"]) && matches!(get(item, "path"), Str(_)) && nonnegative_integer(get(item, "size_bytes")) && nonnegative_integer(get(item, "remaining_budget_bytes")) && enum_text(item, "reason", &["file_bytes_budget", "file_changed_or_short_read", "file_unavailable"]) && nullable_text(get(item, "system_code"))))
    { return false; }
    !has(value, "unobserved_subtrees") || array(value, "unobserved_subtrees").is_some_and(|items| items.iter().all(|item| keys_are(item, &["path", "reason"]) && matches!(get(item, "path"), Str(_)) && enum_text(item, "reason", &["symlink_not_followed", "observer_owned"])))
}
fn enumeration_omission_valid(value: &Json) -> bool {
    let base = has(value, "path") && matches!(get(value, "path"), Str(_));
    if text(value, "reason") == Some("unrepresentable_name") {
        keys_are(value, &["path", "reason", "system_code", "raw_name_hex"]) && get(value, "system_code") == &Null && text(value, "raw_name_hex").is_some_and(|hex| !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    } else {
        keys_are(value, &["path", "reason", "system_code"]) && base && enum_text(value, "reason", &["identity_changed", "directory_unavailable", "entry_unavailable", "symlink_not_followed"]) && nullable_text(get(value, "system_code"))
    }
}
fn process_ordering_valid(value: &Json) -> bool {
    let sequential = |field: &str| array(value, field).is_some_and(|items| items.iter().enumerate().all(|(index, item)| u64_value(get(item, "sequence")) == Some(index as u64)));
    let ordered_times = |field: &str, key: &str| array(value, field).is_some_and(|items| items.windows(2).all(|pair| u64_value(get(&pair[0], key)) <= u64_value(get(&pair[1], key))));
    sequential("frames") && sequential("rendered_frames") && sequential("interaction_events")
        && ordered_times("frames", "at_ms") && ordered_times("rendered_frames", "at_ms") && ordered_times("process_samples", "at_ms")
        && ordered_times("interaction_events", "dispatched_at_ms")
}
fn process_lifecycle_valid(value: &Json) -> bool {
    let checkpoints = array(value, "filesystem_checkpoints").unwrap_or(&[]);
    if checkpoints.len() != 2 || text(&checkpoints[0], "name") != Some("before") || text(&checkpoints[1], "name") != Some("after_settlement") { return false; }
    if u64_value(get(&checkpoints[0], "at_ms")).zip(u64_value(get(&checkpoints[1], "at_ms"))).is_none_or(|(before, after)| after < before) { return false; }
    if get(&checkpoints[0], "files") != get(value, "files_before") || !array(&checkpoints[0], "effects").is_some_and(|effects| effects.is_empty())
        || get(&checkpoints[1], "files") != get(value, "files_after") || get(&checkpoints[1], "effects") != get(value, "filesystem_effects")
        || (checkpoints.iter().any(|item| get(item, "truncated") == &Bool(true)) && get(value, "truncated") != &Bool(true))
        || (text(get(value, "exit"), "reason") != Some("exited") && get(get(value, "exit"), "code") != &Null)
    { return false; }
    true
}
fn event_journal_valid(value: &Json) -> bool {
    let journal = array(value, "event_journal").unwrap_or(&[]);
    if journal.is_empty() { return true; }
    let sizes = [("frames", array(value, "frames").map_or(0, <[Json]>::len)), ("rendered_frames", array(value, "rendered_frames").map_or(0, <[Json]>::len)), ("interaction_events", array(value, "interaction_events").map_or(0, <[Json]>::len)), ("lifecycle", 2usize), ("process_samples", array(value, "process_samples").map_or(0, <[Json]>::len)), ("filesystem_checkpoints", array(value, "filesystem_checkpoints").map_or(0, <[Json]>::len))];
    let mut references = BTreeSet::new();
    for (position, item) in journal.iter().enumerate() {
        if u64_value(get(item, "capture_order")) != Some(position as u64) { return false; }
        let collection = text(item, "collection").unwrap_or(""); let index = u64_value(get(item, "index")).unwrap_or(u64::MAX);
        if !sizes.iter().any(|(name, size)| *name == collection && index < *size as u64) || !references.insert(format!("{collection}:{index}")) { return false; }
    }
    journal.len() == sizes.iter().map(|(_, size)| *size).sum::<usize>()
}
fn capture_truncation_consistent(value: &Json) -> bool {
    let details = get(value, "truncation_details"); let raw = get(details, "raw_terminal"); let rendered = get(details, "rendered_terminal");
    let process = get(details, "process");
    if u64_value(get(raw, "retained_frames")) != Some(array(value, "frames").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(rendered, "retained_frames")) != Some(array(value, "rendered_frames").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(process, "retained_samples")) != Some(array(value, "process_samples").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(process, "retained_samples")).is_some_and(|count| count > u64_value(get(process, "sample_limit")).unwrap_or(0))
        || (get(process, "sampling_partial") == &Bool(true)) != (get(process, "sample_limit_reached") == &Bool(true) || u64_value(get(process, "sampling_failures")).unwrap_or(0) > 0)
        || (u64_value(get(process, "sampling_failures")).unwrap_or(0) == 0) != (get(process, "first_sampling_failure") == &Null)
    { return false; }
    let omitted = |item: &Json| u64_value(get(item, "observed_frames")).unwrap_or(0) > u64_value(get(item, "retained_frames")).unwrap_or(0);
    let filesystem_truncated = |item: &Json| get(item, "enumeration_truncated") == &Bool(true) || array(item, "enumeration_omissions").is_some_and(|items| !items.is_empty()) || array(item, "hash_omissions").is_some_and(|items| !items.is_empty());
    let expected = omitted(raw) || omitted(rendered) || u64_value(get(rendered, "unknown_size_frames")).unwrap_or(0) > 0
        || u64_value(get(get(details, "normalized_terminal"), "omitted_frames")).unwrap_or(0) > 0
        || filesystem_truncated(get(details, "filesystem_before")) || filesystem_truncated(get(details, "filesystem_after"))
        || get(process, "sampling_partial") == &Bool(true);
    get(value, "truncated") == &Bool(expected)
}

fn process_exit_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["code", "signal", "reason"], &["finalization"])
        && nullable_integer(get(value, "code")) && nullable_integer(get(value, "signal")) && enum_text(value, "reason", &["exited", "timeout", "idle_timeout"])
        && (!has(value, "finalization") || process_finalization_valid(get(value, "finalization")))
}
fn process_finalization_valid(value: &Json) -> bool {
    keys_are(value, &["requested_ms", "elapsed_ms", "exit_code", "signals"]) && integer_positive(get(value, "requested_ms")) && nullable_nonnegative_integer(get(value, "elapsed_ms")) && nullable_nonnegative_integer(get(value, "exit_code"))
        && array(value, "signals").is_some_and(|items| !items.is_empty() && items.iter().all(|item| keys_are_with_optional(item, &["signal", "sent_at_ms", "delivery"], &["reason"]) && enum_text(item, "signal", &["SIGTERM", "SIGKILL"]) && nonnegative_integer(get(item, "sent_at_ms")) && enum_text(item, "delivery", &["signaled", "gone", "identity-changed", "unverified"]) && (!has(item, "reason") || (has_text(item, "reason") && text(item, "delivery") == Some("unverified")))))
}
fn process_settlement_valid(value: &Json) -> bool {
    match text(value, "state") {
        Some("quiesced") => keys_are(value, &["state", "elapsed_ms", "cleanup_outcome"]) && nonnegative_integer(get(value, "elapsed_ms")) && enum_text(value, "cleanup_outcome", &["not_required", "cleaned", "failed"]),
        Some("alive_at_deadline" | "unverifiable") => keys_are(value, &["state", "elapsed_ms", "cleanup_outcome"]) && nonnegative_integer(get(value, "elapsed_ms")) && enum_text(value, "cleanup_outcome", &["cleaned", "failed"]),
        _ => false,
    }
}
fn process_sample_valid(value: &Json) -> bool {
    keys_are(value, &["at_ms", "pid", "parent_pid", "command", "process_group_id", "session_id"]) && nonnegative_integer(get(value, "at_ms")) && integer_positive(get(value, "pid")) && nonnegative_integer(get(value, "parent_pid")) && matches!(get(value, "command"), Str(_)) && nullable_positive_integer(get(value, "process_group_id")) && nullable_nonnegative_integer(get(value, "session_id"))
}
fn process_root_valid(value: &Json) -> bool {
    match text(value, "state") {
        Some("observed") => keys_are(value, &["state", "pid", "start_time"]) && integer_positive(get(value, "pid")) && has_text(value, "start_time"),
        Some("withheld-by-caller") => keys_are(value, &["state"]),
        Some("unknown") => keys_are(value, &["state", "reason"]) && has_text(value, "reason"),
        _ => false,
    }
}
fn interaction_event_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["sequence", "scheduled_at_ms", "dispatched_at_ms", "type", "data", "outcome"], &["sensitive", "input_bytes"])
        || !nonnegative_integer(get(value, "sequence")) || !nonnegative_integer(get(value, "scheduled_at_ms")) || !nonnegative_integer(get(value, "dispatched_at_ms"))
        || !enum_text(value, "type", &["input", "resize", "signal"]) || !matches!(get(value, "data"), Str(_)) || !enum_text(value, "outcome", &["dispatched", "target_exited", "failed"])
    { return false; }
    if has(value, "sensitive") != has(value, "input_bytes") { return false; }
    !has(value, "sensitive") || (get(value, "sensitive") == &Bool(true) && text(value, "type") == Some("input") && get(value, "data") == &s("") && nonnegative_integer(get(value, "input_bytes")))
}
fn file_state_valid(value: &Json) -> bool {
    let base = has_text(value, "path") && nonnegative_integer(get(value, "mode")) && nonnegative_integer(get(value, "size"));
    match text(value, "type") {
        Some("file") => base && nullable_digest(get(value, "sha256")) && get(value, "symlink_target") == &Null,
        Some("symlink") => base && get(value, "sha256") == &Null && nullable_text(get(value, "symlink_target")) && text(value, "symlink_target_hex").is_some_and(|hex| !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
        Some("directory" | "other") => base && get(value, "sha256") == &Null && get(value, "symlink_target") == &Null,
        _ => false,
    }
}
fn file_effect_valid(value: &Json) -> bool {
    let common = has_text(value, "path");
    match text(value, "status") {
        Some("created") => common && get(value, "before") == &Null && file_state_valid(get(value, "after")),
        Some("deleted") => common && file_state_valid(get(value, "before")) && get(value, "after") == &Null,
        Some("modified" | "unchanged") => common && file_state_valid(get(value, "before")) && file_state_valid(get(value, "after")),
        Some("unknown") => common && nullable_file_state(get(value, "before")) && nullable_file_state(get(value, "after")) && has_text(value, "reason"),
        _ => false,
    }
}
fn nullable_file_state(value: &Json) -> bool { value == &Null || file_state_valid(value) }
fn utc_datetime(value: &str) -> bool { value.len() >= 20 && value.ends_with('Z') && value.as_bytes().get(4) == Some(&b'-') && value.as_bytes().get(7) == Some(&b'-') && value.as_bytes().get(10) == Some(&b'T') }
fn frame_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["sequence", "at_ms", "data"], &["raw_data"]) && nonnegative_integer(get(value, "sequence")) && nonnegative_integer(get(value, "at_ms")) && matches!(get(value, "data"), Str(_)) && (!has(value, "raw_data") || matches!(get(value, "raw_data"), Str(_)))
}
fn rendered_frame_valid(value: &Json) -> bool {
    keys_are(value, &["sequence", "at_ms", "columns", "rows", "cursor_x", "cursor_y", "active_buffer", "lines", "serialized_state"]) && nonnegative_integer(get(value, "sequence")) && nonnegative_integer(get(value, "at_ms")) && integer_positive(get(value, "columns")) && integer_positive(get(value, "rows")) && nonnegative_integer(get(value, "cursor_x")) && nonnegative_integer(get(value, "cursor_y")) && enum_text(value, "active_buffer", &["normal", "alternate"]) && string_array(get(value, "lines"), true) && matches!(get(value, "serialized_state"), Str(_))
}
fn process_cleanup_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["owned_process_group", "temporary_root"], &["unverified_processes"]) && text(value, "owned_process_group") == Some("verified") && text(value, "temporary_root") == Some("removed") && (!has(value, "unverified_processes") || array(value, "unverified_processes").is_some_and(|items| items.iter().all(|item| keys_are(item, &["pid", "reason"]) && integer_positive(get(item, "pid")) && matches!(get(item, "reason"), Str(_)))))
}

fn coverage_valid(value: &Json) -> bool {
    let status = text(value, "status").unwrap_or("");
    if !enum_text(value, "status", &["complete", "partial", "unknown", "unavailable"]) || !matches!(get(value, "truncated"), Bool(_)) || !nullable_nonnegative_integer(get(value, "omitted_count")) || !array(value, "limits").is_some_and(|items| items.iter().all(|item| keys_are(item, &["name", "value", "unit"]) && has_text(item, "name") && nonnegative_integer(get(item, "value")) && enum_text(item, "unit", &["items", "bytes", "milliseconds", "depth", "characters", "instructions", "other"]))) { return false; }
    match (status, get(value, "truncated"), get(value, "omitted_count")) {
        ("complete", Bool(false), Num(n)) if n == "0" => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        ("partial", Bool(false), _) => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        ("partial", Bool(true), Null) => !array(value, "limits").unwrap_or(&[]).is_empty(),
        ("partial", Bool(true), n) => integer_positive(n) && !array(value, "limits").unwrap_or(&[]).is_empty(),
        ("unknown" | "unavailable", Bool(false), Null) => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        _ => false,
    }
}

fn commitment_matches(value: &Json, field: &str, prefix: &str, material: &Json) -> bool {
    digest_json(material).is_ok_and(|digest| text(value, field) == Some(format!("{prefix}_{digest}").as_str()))
}
fn commitment_matches_without(value: &Json, field: &str, prefix: &str) -> bool {
    let mut material = match value { Obj(fields) => fields.clone(), _ => return false };
    material.remove(field);
    commitment_matches(value, field, prefix, &Obj(material))
}
fn digest_field(value: &Json, field: &str) -> bool { text(value, field).is_some_and(is_digest) }
fn prefixed_field(value: &Json, field: &str, prefix: &str) -> bool { text(value, field).is_some_and(|item| is_prefixed_digest(item, prefix)) }
fn nullable_digest(value: &Json) -> bool { value == &Null || value.text().ok().is_some_and(is_digest) }
fn nullable_prefixed(value: &Json, prefix: &str) -> bool { value == &Null || value.text().ok().is_some_and(|id| is_prefixed_digest(id, prefix)) }
fn nullable_id_in_set(value: &Json, ids: &BTreeSet<String>) -> bool { value == &Null || value.text().ok().is_some_and(|id| ids.contains(id)) }
fn prefixed_array(value: &Json, field: &str, prefix: &str, allow_empty: bool) -> bool { array(value, field).is_some_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().ok().is_some_and(|id| is_prefixed_digest(id, prefix)))) }
fn enum_array(value: &Json, field: &str, accepted: &[&str], allow_empty: bool) -> bool { array(value, field).is_some_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().ok().is_some_and(|text| accepted.contains(&text)))) }
fn string_array(value: &Json, allow_empty: bool) -> bool { value.array().is_ok_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().is_ok_and(|text| !text.is_empty()))) }
fn sorted_unique(values: &[String]) -> bool { values.windows(2).all(|pair| pair[0] < pair[1]) }
fn sorted_unique_json_texts(values: &[Json]) -> bool { let Some(strings)=values.iter().map(|value|value.text().ok().map(str::to_owned)).collect::<Option<Vec<_>>>() else{return false;};sorted_unique(&strings) }
fn sorted_unique_text_array(value:&Json)->bool{value.array().is_ok_and(|items|sorted_unique_json_texts(items))}
fn sorted_unique_canonical(values:&[Json])->bool{values.windows(2).all(|pair|super::canonical_json(&pair[0])<super::canonical_json(&pair[1]))}
fn properties_valid(value: &Json) -> bool { matches!(value, Obj(fields) if fields.keys().all(|key| !key.is_empty())) }
fn has_text(value: &Json, field: &str) -> bool { text(value, field).is_some_and(|item| !item.is_empty()) }
fn nullable_text(value: &Json) -> bool { value == &Null || matches!(value, Str(_)) }
fn nullable_nonempty(value: &Json) -> bool { value == &Null || value.text().ok().is_some_and(|item| !item.is_empty()) }
fn enum_text(value: &Json, field: &str, accepted: &[&str]) -> bool { text(value, field).is_some_and(|item| accepted.contains(&item)) }
fn safe_relative(value: Option<&str>) -> bool { value.is_some_and(|path| !path.is_empty() && !path.starts_with('/') && path.split('/').all(|part| !matches!(part, "" | "." | ".."))) }
fn integer(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<i64>().is_ok()) }
fn nonnegative_integer(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<u64>().is_ok()) }
fn integer_positive(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<u64>().is_ok_and(|number| number > 0)) }
fn nullable_integer(value: &Json) -> bool { value == &Null || integer(value) }
fn nullable_nonnegative_integer(value: &Json) -> bool { value == &Null || nonnegative_integer(value) }
fn nullable_positive_integer(value: &Json) -> bool { value == &Null || integer_positive(value) }
fn number(value: &Json) -> u64 { u64_value(value).unwrap_or(0) }
fn point_valid(value: &Json) -> bool { keys_are(value, &["line", "column"]) && integer_positive(get(value, "line")) && nonnegative_integer(get(value, "column")) }
fn point_before_equal(left: &Json, right: &Json) -> bool { number(get(right, "line")) > number(get(left, "line")) || (number(get(right, "line")) == number(get(left, "line")) && number(get(right, "column")) >= number(get(left, "column"))) }
fn source_range_valid_or_null(value: &Json, field: &str) -> bool { let range = get(value, field); range == &Null || (keys_are(range, &["start", "end"]) && point_valid(get(range, "start")) && point_valid(get(range, "end")) && point_before_equal(get(range, "start"), get(range, "end"))) }

}
mod artifact_replay {
use super::*;
use super::artifact_evidence as ev;
use std::collections::{BTreeMap, BTreeSet};

struct Inventory {
    manifest: Json,
    nodes: BTreeMap<String, Json>,
    occurrences: Vec<Json>,
    by_path: BTreeMap<String, Vec<Json>>,
    edges: Vec<Json>,
    coverage: Json,
    limitations: Vec<String>,
    evidence: Vec<ev::Record>,
    complete: bool,
}

pub fn call(args: &Json) -> Result<Json> {
    let left = inventory(&ev::authenticate(args.get("left")?)?, "left")?;
    let right = inventory(&ev::authenticate(args.get("right")?)?, "right")?;
    Ok(obj(vec![("evidence", obj(vec![("normalized_result", compare(&left, &right))]))]))
}
fn inventory(record: &ev::Record, side: &str) -> Result<Inventory> {
    if !matches!(record.operation.as_str(), "inventory_artifact" | "inspect_artifact") {
        return Err(format!("{side} Evidence must contain an inventory_artifact or inspect_artifact result"));
    }
    let mut pages = Vec::<(Json, ev::Record)>::new();
    if record.operation == "inspect_artifact" {
        let substeps = ev::array(&record.result, "substeps").ok_or_else(|| format!("{side} artifact inspection has no inventory substeps"))?;
        for step in substeps {
            let nested = step.get("evidence").map_err(|_| format!("{side} artifact inspection substep has no Evidence"))?;
            let nested_record = ev::authenticate(nested)?;
            if nested_record.operation != "inventory_artifact" { continue; }
            pages.push((nested_record.result.clone(), nested_record));
        }
        if pages.is_empty() { return Err(format!("{side} artifact inspection contains no inventory_artifact Evidence")); }
    } else {
        pages.push((record.result.clone(), record.clone()));
    }
    let source_records = vec![record.clone()];
    let first = &pages[0].0;
    let manifest = first.get("manifest")?.clone();
    validate_inventory(&record.value, first, side)?;
    let root_id = ev::text(&manifest, "root_artifact_id").ok_or("Artifact manifest root_artifact_id is missing")?;
    let root_sha = ev::text(&manifest, "root_sha256").ok_or("Artifact manifest root_sha256 is missing")?;
    let root_format = ev::text(&manifest, "root_format").ok_or("Artifact manifest root_format is missing")?;
    let subject_identity = ev::get(ev::get(&record.value, "subject"), "identity");
    if ev::text(subject_identity, "kind") != Some("file") || ev::text(subject_identity, "sha256") != Some(root_sha) || ev::text(subject_identity, "format") != Some(root_format) {
        return Err(format!("{side} artifact Evidence subject does not match its inventory root"));
    }
    if root_id != format!("art_{}", ev::digest_json(&obj(vec![("sha256", s(root_sha))]))) { return Err("Artifact root identity does not match its manifest digest".into()); }
    let mut nodes = BTreeMap::new();
    let mut occurrences = Vec::new();
    let mut edges = Vec::new();
    let mut limitations = Vec::new();
    let coverage = ev::get(first, "coverage").clone();
    for (page, _) in &pages {
        if ev::get(page, "manifest") != &manifest || ev::get(page, "coverage") != &coverage {
            return Err(format!("{side} artifact inventory pages disagree on manifest or coverage"));
        }
        for node in ev::array(page, "nodes").ok_or("Artifact inventory nodes must be an array")? {
            let id = ev::text(node, "artifact_id").ok_or("Artifact node has no artifact_id")?.to_owned();
            if nodes.insert(id.clone(), node.clone()).is_some() { return Err(format!("{side} artifact inventory repeats node {id}")); }
        }
        occurrences.extend(ev::array(page, "occurrences").ok_or("Artifact inventory occurrences must be an array")?.iter().cloned());
        edges.extend(ev::array(page, "edges").ok_or("Artifact inventory edges must be an array")?.iter().cloned());
        limitations.extend(ev::array(page, "limitations").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)));
    }
    let mut by_path = BTreeMap::<String, Vec<Json>>::new();
    for occurrence in &occurrences {
        let path = ev::text(occurrence, "logical_path").ok_or("Artifact occurrence has no logical_path")?.to_owned();
        by_path.entry(path).or_default().push(occurrence.clone());
    }
    let manifest_occurrences = ev::u64_value(ev::get(&manifest, "occurrence_count")).unwrap_or(0) as usize;
    let manifest_nodes = ev::u64_value(ev::get(&manifest, "node_count")).unwrap_or(0) as usize;
    let manifest_edges = ev::u64_value(ev::get(&manifest, "edge_count")).unwrap_or(0) as usize;
    // orderedInventory sets complete from the member counts alone. Coverage status
    // still decides whether a path is fully covered, and a non-complete status
    // stays unknown rather than truncated.
    let complete = occurrences.len() == manifest_occurrences && nodes.len() == manifest_nodes && edges.len() == manifest_edges;
    Ok(Inventory { manifest, nodes, occurrences, by_path, edges, coverage, limitations: ev::unique_strings(limitations), evidence: source_records, complete })
}

fn validate_inventory(evidence: &Json, value: &Json, side: &str) -> Result<()> {
    for key in ["manifest", "nodes", "occurrences", "edges", "integrity_contradictions", "coverage", "limitations"] {
        if !ev::has(value, key) { return Err(format!("{side} artifact inventory is missing {key}")); }
    }
    let manifest = value.get("manifest")?;
    let nodes = value.get("nodes")?.array()?;
    let occurrences = value.get("occurrences")?.array()?;
    let edges = value.get("edges")?.array()?;
    let contradictions = value.get("integrity_contradictions")?.array()?;
    if ev::u64_value(ev::get(manifest, "node_count")) != Some(nodes.len() as u64) || ev::u64_value(ev::get(manifest, "occurrence_count")) != Some(occurrences.len() as u64) || ev::u64_value(ev::get(manifest, "edge_count")) != Some(edges.len() as u64) {
        return Err(format!("{side} artifact inventory counts do not match its manifest"));
    }
    let graph = obj(vec![("nodes", Arr(nodes.clone())), ("occurrences", Arr(occurrences.clone())), ("edges", Arr(edges.clone())), ("integrity_contradictions", Arr(contradictions.clone()))]);
    if ev::text(manifest, "graph_sha256") != Some(ev::digest_json(&graph).as_str()) { return Err(format!("{side} artifact graph digest does not match its graph")); }
    let root = ev::text(manifest, "root_artifact_id").unwrap_or("");
    let graph_sha = ev::text(manifest, "graph_sha256").unwrap_or("");
    let expected_manifest = format!("agm_{}", ev::digest_json(&obj(vec![("root_artifact_id", s(root)), ("graph_sha256", s(graph_sha))])));
    if ev::text(manifest, "manifest_id") != Some(expected_manifest.as_str()) { return Err(format!("{side} artifact manifest ID does not match its commitment")); }
    if !ev::array(value, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) { return Err(format!("{side} artifact inventory limitations must be strings")); }
    let mut node_ids = BTreeSet::new();
    for node in nodes {
        let id = ev::text(node, "artifact_id").ok_or("Artifact node has no identity")?;
        if !node_ids.insert(id.to_owned()) { return Err(format!("{side} artifact inventory repeats node {id}")); }
        let mut identity = vec![("sha256", ev::get(node, "sha256").clone())];
        if ev::text(node, "content_state") == Some("virtual") { identity.push(("content_state", s("virtual"))); }
        if id != format!("art_{}", ev::digest_json(&obj(identity))) { return Err(format!("{side} artifact node identity does not match its content digest")); }
    }
    let mut occurrence_ids = BTreeSet::new();
    for occurrence in occurrences {
        let id = ev::text(occurrence, "occurrence_id").ok_or("Artifact occurrence has no identity")?;
        if !occurrence_ids.insert(id.to_owned()) { return Err(format!("{side} artifact inventory repeats occurrence {id}")); }
        if let Some(artifact_id) = ev::text(occurrence, "artifact_id") { if !node_ids.contains(artifact_id) { return Err(format!("{side} artifact occurrence references missing node {artifact_id}")); } }
        let logical_path = ev::text(occurrence, "logical_path").unwrap_or("");
        let mut identity = if logical_path == "." { vec![("root", ev::get(manifest, "root_artifact_id").clone())] } else { vec![("root_artifact_id", ev::get(manifest, "root_artifact_id").clone()), ("logical_path", s(logical_path)), ("entry_kind", ev::get(occurrence, "entry_kind").clone())] };
        if ev::has(occurrence, "duplicate_ordinal") { identity.push(("duplicate_ordinal", ev::get(occurrence, "duplicate_ordinal").clone())); }
        if id != format!("occ_{}", ev::digest_json(&obj(identity))) { return Err(format!("{side} artifact occurrence identity does not match its location")); }
    }
    let identity = ev::get(ev::get(evidence, "subject"), "identity");
    if ev::text(identity, "sha256") != ev::text(manifest, "root_sha256") { return Err(format!("{side} artifact subject does not match root digest")); }
    Ok(())
}

fn compare(left: &Inventory, right: &Inventory) -> Json {
    let scope_left = ev::text(&left.coverage, "scope").unwrap_or("");
    let scope_right = ev::text(&right.coverage, "scope").unwrap_or("");
    let same_scope = scope_left == scope_right;
    let root_coverage = same_scope && left.complete && right.complete && scope_left == "root" && ev::text(&left.coverage, "status") == Some("complete") && ev::text(&right.coverage, "status") == Some("complete");
    let entry_coverage = same_scope && left.complete && right.complete && scope_left == "container-entries" && ev::text(&left.coverage, "status") == Some("complete") && ev::text(&right.coverage, "status") == Some("complete");
    let fully_covered = (root_coverage && ev::u64_value(ev::get(&left.manifest, "occurrence_count")) == Some(1) && ev::u64_value(ev::get(&right.manifest, "occurrence_count")) == Some(1)) || entry_coverage;
    let links: Vec<String> = left.evidence.iter().chain(right.evidence.iter()).map(|record| record.id.clone()).collect();
    let mut paths = BTreeSet::new(); paths.extend(left.by_path.keys().cloned()); paths.extend(right.by_path.keys().cloned());
    let left_relations = relations_by_path(left);
    let right_relations = relations_by_path(right);
    let mut changes = Vec::new();
    let mut ambiguous = false;
    for path in paths {
        let l = left.by_path.get(&path).map(Vec::as_slice).unwrap_or(&[]);
        let r = right.by_path.get(&path).map(Vec::as_slice).unwrap_or(&[]);
        if l.len() > 1 || r.len() > 1 {
            ambiguous = true;
            let bad = l.iter().chain(r).any(|occ| ev::text(occ, "hash_status") == Some("mismatched"));
            changes.push(change(if bad { "contradiction" } else { "unknown" }, &path, if bad { vec!["availability", "integrity"] } else { vec!["availability"] }, None, None, &links));
            continue;
        }
        let lo = l.first(); let ro = r.first();
        if lo.is_none() || ro.is_none() {
            let covered = if path == "." { root_coverage } else { entry_coverage };
            let class = if covered { if lo.is_none() { "added" } else { "removed" } } else { "unknown" };
            let dimension = if covered { "content" } else { "availability" };
            changes.push(change(class, &path, vec![dimension], lo, ro, &links));
            continue;
        }
        let lo = lo.unwrap(); let ro = ro.unwrap();
        if ev::text(lo, "hash_status") == Some("mismatched") || ev::text(ro, "hash_status") == Some("mismatched") {
            changes.push(change("contradiction", &path, vec!["integrity"], Some(lo), Some(ro), &links));
            continue;
        }
        let lnode = ev::text(lo, "artifact_id").and_then(|id| left.nodes.get(id));
        let rnode = ev::text(ro, "artifact_id").and_then(|id| right.nodes.get(id));
        let mut dims = Vec::new();
        let mut unknown = false;
        let mut metadata_changed = false;
        if ev::text(lo, "artifact_kind") != ev::text(ro, "artifact_kind") {
            if ev::text(lo, "artifact_kind") == Some("unknown") || ev::text(ro, "artifact_kind") == Some("unknown") { unknown = true; } else { dims.push("kind"); }
        }
        if ev::text(lo, "artifact_format") != ev::text(ro, "artifact_format") {
            if ev::text(lo, "artifact_format").is_none() || ev::text(ro, "artifact_format").is_none() || ev::text(lo, "artifact_format").is_some_and(|v| v == "unknown") || ev::text(ro, "artifact_format").is_some_and(|v| v == "unknown") { unknown = true; } else { dims.push("format"); }
        }
        if ev::get(lo, "executable") != ev::get(ro, "executable") { dims.push("executable"); }
        if ev::get(lo, "entry_kind") != ev::get(ro, "entry_kind") { metadata_changed = true; }
        if ev::get(lo, "encrypted") != ev::get(ro, "encrypted") { metadata_changed = true; }
        for key in ["format_metadata", "unpacked", "declared_integrity"] {
            if ev::get(lo, key) != ev::get(ro, key) { metadata_changed = true; }
        }
        let relation_state = match (left_relations.get(&path), right_relations.get(&path)) {
            (Some(a), Some(b)) if a == b => "unchanged",
            (Some(_), Some(_)) => "changed",
            (None, None) if left.complete && right.complete => "unchanged",
            (None, Some(_)) | (Some(_), None) if left.complete && right.complete => "changed",
            _ => "unknown",
        };
        if relation_state == "changed" { dims.push("relations"); }
        if ev::text(lo, "hash_status") != Some("verified") || ev::text(ro, "hash_status") != Some("verified") || lnode.is_none() || rnode.is_none() { unknown = true; }
        if let (Some(lnode), Some(rnode)) = (lnode, rnode) {
            if ev::text(lnode, "sha256") != ev::text(rnode, "sha256") { dims.push("content"); }
            if ev::u64_value(ev::get(lnode, "size")) != ev::u64_value(ev::get(rnode, "size")) { dims.push("size"); }
            for key in ["format", "media_type", "architecture", "content_state"] {
                if ev::get(lnode, key) != ev::get(rnode, key) {
                    if ev::get(lnode, key) == &Null || ev::get(rnode, key) == &Null || ev::text(lnode, key) == Some("unknown") || ev::text(rnode, key) == Some("unknown") { unknown = true; }
                    else if key != "format" || !dims.contains(&"format") { metadata_changed = true; }
                }
            }
        }
        if metadata_changed { dims.push("metadata"); }
        if relation_state == "unknown" { unknown = true; }
        if unknown { dims.push("availability"); }
        dims.sort_by_key(|dimension| ["content", "kind", "format", "size", "executable", "relations", "metadata", "availability", "integrity"].iter().position(|candidate| candidate == dimension).unwrap_or(99));
        dims.dedup();
        if dims.is_empty() { continue; }
        let class = if unknown && dims.iter().all(|dimension| *dimension == "availability") { "unknown" } else if unknown { "changed" } else { "changed" };
        changes.push(change(class, &path, dims, Some(lo), Some(ro), &links));
    }
    if ev::text(&left.manifest, "root_sha256") != ev::text(&right.manifest, "root_sha256") && !changes.iter().any(|row| ev::text(row, "logical_path") == Some(".") && ev::array(row, "dimensions").unwrap_or(&[]).iter().any(|item| item.text().ok() == Some("content"))) {
        let l = left.by_path.get(".").and_then(|rows| rows.first()); let r = right.by_path.get(".").and_then(|rows| rows.first());
        changes.push(change("changed", ".", vec!["content"], l, r, &links));
    }
    changes.sort_by(|a, b| ev::text(a, "logical_path").unwrap_or("").cmp(ev::text(b, "logical_path").unwrap_or("")));
    let counts = ["unchanged", "added", "removed", "changed", "unknown", "contradiction"].iter().map(|name| (*name, changes.iter().filter(|row| ev::text(row, "classification") == Some(name)).count())).collect::<BTreeMap<_, _>>();
    let unchanged = if fully_covered { left.occurrences.iter().filter(|occ| !changes.iter().any(|row| ev::text(row, "logical_path") == ev::text(occ, "logical_path") && ev::text(row, "classification") != Some("added"))).count() } else { 0 };
    let known_delta = counts["added"] + counts["removed"] + counts["changed"] + counts["contradiction"];
    let unknown_count = if fully_covered { counts["unknown"] } else { counts["unknown"].max(ev::u64_value(ev::get(&left.manifest, "occurrence_count")).unwrap_or(0).max(ev::u64_value(ev::get(&right.manifest, "occurrence_count")).unwrap_or(0)) as usize - known_delta) };
    let left_complete = left.complete; let right_complete = right.complete;
    let status = if !left_complete || !right_complete { "truncated" } else if counts["contradiction"] > 0 { "contradiction" } else if !fully_covered || counts["unknown"] > 0 { "unknown" } else if changes.is_empty() { "unchanged" } else { "changed" };
    let mut limitations = Vec::new();
    limitations.extend(left.limitations.iter().map(|item| format!("Left: {item}")));
    limitations.extend(right.limitations.iter().map(|item| format!("Right: {item}")));
    if !left_complete { limitations.push("Left artifact inventory is incomplete.".into()); }
    if !right_complete { limitations.push("Right artifact inventory is incomplete.".into()); }
    if !same_scope { limitations.push("Artifact inventory scopes differ.".into()); }
    if same_scope && scope_left == "root" && (left.occurrences.len() > 1 || right.occurrences.len() > 1) { limitations.push("Container entry coverage is unavailable for child paths.".into()); }
    if ev::text(&left.coverage, "status") != Some("complete") { limitations.push("Left artifact inventory traversal coverage is unknown.".into()); }
    if ev::text(&right.coverage, "status") != Some("complete") { limitations.push("Right artifact inventory traversal coverage is unknown.".into()); }
    if ambiguous { limitations.push("Duplicate logical paths cannot be paired across inventories; comparisons for those paths are unknown.".into()); }
    let mismatched = left.evidence.iter().filter(|_| left.occurrences.iter().any(|occ| ev::text(occ, "hash_status") == Some("mismatched"))).chain(right.evidence.iter().filter(|_| right.occurrences.iter().any(|occ| ev::text(occ, "hash_status") == Some("mismatched")))).map(|record| record.id.clone()).collect::<BTreeSet<_>>();
    obj(vec![
        ("status", s(status)), ("left_manifest_id", ev::get(&left.manifest, "manifest_id").clone()), ("right_manifest_id", ev::get(&right.manifest, "manifest_id").clone()),
        ("summary", obj(vec![("unchanged", Num(unchanged.to_string())), ("added", Num(counts["added"].to_string())), ("removed", Num(counts["removed"].to_string())), ("changed", Num(counts["changed"].to_string())), ("unknown", Num(unknown_count.to_string())), ("contradiction", Num(counts["contradiction"].to_string()))])),
        ("changes", Arr(changes)),
        ("integrity_mismatch_evidence_ids", Arr(mismatched.into_iter().map(|id| s(&id)).collect())),
        ("limitations", Arr(ev::unique_strings(limitations).into_iter().map(|item| s(&item)).collect())),
    ])
}

fn change(classification: &str, path: &str, dimensions: Vec<&str>, left: Option<&Json>, right: Option<&Json>, links: &[String]) -> Json {
    obj(vec![
        ("classification", s(classification)), ("logical_path", s(path)), ("dimensions", Arr(dimensions.into_iter().map(s).collect())),
        ("left_occurrence_id", left.map(|value| ev::get(value, "occurrence_id").clone()).unwrap_or(Null)),
        ("right_occurrence_id", right.map(|value| ev::get(value, "occurrence_id").clone()).unwrap_or(Null)),
        ("left_artifact_id", left.map(|value| ev::get(value, "artifact_id").clone()).unwrap_or(Null)),
        ("right_artifact_id", right.map(|value| ev::get(value, "artifact_id").clone()).unwrap_or(Null)),
        ("evidence_links", Arr(links.iter().map(|id| s(id)).collect())),
    ])
}

fn relations_by_path(inventory: &Inventory) -> BTreeMap<String, Vec<Json>> {
    if inventory.edges.len() != ev::u64_value(ev::get(&inventory.manifest, "edge_count")).unwrap_or(0) as usize { return BTreeMap::new(); }
    let occurrences = inventory.occurrences.iter().filter_map(|item| Some((ev::text(item, "occurrence_id")?, item))).collect::<BTreeMap<_, _>>();
    let mut output = BTreeMap::<String, Vec<Json>>::new();
    for edge in &inventory.edges {
        let Some(occurrence) = ev::text(edge, "occurrence_id").and_then(|id| occurrences.get(id)) else { continue };
        let Some(artifact) = ev::text(occurrence, "artifact_id") else { continue };
        let path = ev::text(occurrence, "logical_path").unwrap_or("").to_owned();
        let parent = ev::text(occurrence, "parent_occurrence_id").and_then(|id| occurrences.get(id));
        let projection = obj(vec![
            ("parent_logical_path", parent.map(|value| ev::get(value, "logical_path").clone()).unwrap_or(Null)),
            ("mapped_artifact_id", if ev::text(edge, "relation") == Some("maps-source") { ev::get(edge, "parent_artifact_id").clone() } else { Null }),
            ("child_artifact_id", s(artifact)), ("relation", ev::get(edge, "relation").clone()), ("logical_path", s(&path)), ("producer", ev::get(edge, "producer").clone()),
        ]);
        output.entry(path).or_default().push(projection);
    }
    for values in output.values_mut() { values.sort_by_key(ev::canonical_json); }
    output
}

}
mod artifact_evidence {
use super::*;
#[derive(Clone)]
pub struct Record { pub value: Json, pub id: String, pub operation: String, pub predicate: String, pub result: Json }
pub fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

pub fn has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

pub fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    get(value, key).text().ok()
}

pub fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    get(value, key).array().ok().map(Vec::as_slice)
}

pub fn u64_value(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

pub fn canonical_json(value: &Json) -> String {
    match value {
        Null => "null".into(),
        Bool(value) => if *value { "true" } else { "false" }.into(),
        Num(raw) => canonical_number(raw),
        Str(value) => quote_jcs(value),
        Arr(items) => format!("[{}]", items.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Obj(fields) => {
            let mut keys = fields.keys().cloned().collect::<Vec<_>>();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            format!("{{{}}}", keys.iter().map(|key| format!("{}:{}", quote_jcs(key), canonical_json(fields.get(key).unwrap_or(&Null)))).collect::<Vec<_>>().join(","))
        }
    }
}

fn quote_jcs(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('\"');
    out
}

fn canonical_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else { return raw.to_owned() };
    if !value.is_finite() { return raw.to_owned(); }
    if value == 0.0 { return "0".into(); }
    let mut shortest = format!("{value:?}");
    if let Some(index) = shortest.find('e') {
        let mantissa = shortest[..index].trim_end_matches('0').trim_end_matches('.').to_owned();
        let exponent = shortest[index + 1..].parse::<i32>().unwrap_or(0);
        if (-6..21).contains(&exponent) {
            let negative = mantissa.starts_with('-');
            let body = mantissa.trim_start_matches('-');
            let dot = body.find('.').unwrap_or(body.len()) as i32;
            let digits = body.replace('.', "");
            let position = dot + exponent;
            let expanded = if position <= 0 {
                format!("0.{}{}", "0".repeat((-position) as usize), digits)
            } else if position as usize >= digits.len() {
                format!("{}{}", digits, "0".repeat(position as usize - digits.len()))
            } else {
                format!("{}.{}", &digits[..position as usize], &digits[position as usize..])
            };
            return format!("{}{}", if negative { "-" } else { "" }, expanded.trim_end_matches('.'));
        }
        shortest = format!("{}e{}{}", mantissa, if exponent >= 0 { "+" } else { "" }, exponent);
        return shortest;
    }
    shortest.trim_end_matches(".0").to_owned()
}

pub fn digest_json(value: &Json) -> String {
    super::digest_json(value).expect("in-memory SHA-256 length")
}

pub fn unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    set.extend(values);
    set.into_iter().collect()
}
pub fn authenticate(value: &Json) -> Result<Record> {
    super::validate_record(value)?;
    let id = text(value, "evidence_id").ok_or("Evidence ID is missing")?;
    if id != super::evidence_id(value)? { return Err("Evidence identifier disagrees with its content".into()); }
    Ok(Record { value: value.clone(), id: id.into(), operation: text(value, "operation").unwrap_or("").into(), predicate: text(value, "predicate_type").unwrap_or("").into(), result: get(value, "normalized_result").clone() })
}
}
