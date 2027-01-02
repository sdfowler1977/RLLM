//! Portable desktop application inspection and desktop-lane dispatch.
#![allow(dead_code)]

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[path = "desktop_app/ui.rs"]
mod ui;
#[path = "desktop_app/graphs.rs"]
mod graphs;
#[path = "desktop_app/image_analysis.rs"]
mod image_analysis;
#[path = "desktop_app/bundle.rs"]
mod bundle;
#[path = "desktop_app/dylib.rs"]
mod dylib;
#[path = "desktop_app/feature_trace.rs"]
mod feature_trace;

pub const TOOLS: &[&str] = &[
    "capture_native_ui_scenario",
    "observe_native_ui",
    "observe_native_calls",
    "trace_native_ui_action",
    "inspect_desktop_application",
    "trace_application_feature",
    "trace_feature",
    "project_apple_application_graph",
    "project_harmony_application_graph",
    "open_bundle_resources",
    "trace_dylib_resolution",
];

const NO_APP: &str = "No document is open. Pass 'document' or 'path', or call open_binary with a local path.";
const DEFAULT_MAX_ENTRIES: u64 = 20_000;
const DEFAULT_MAX_PROBE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RETAINED_METADATA_BYTES: u64 = 32 * 1024 * 1024;
const RETAINED_ROW_RESERVE: u64 = 1024;

pub(crate) fn active_bundle_resource_root() -> Option<PathBuf> {
    bundle::active_resource_root()
}

pub(crate) fn active_bundle_info_plist() -> Option<PathBuf> {
    bundle::active_resource_info_plist()
}

pub(crate) fn resolve_active_bundle_resource_path(path: &str) -> Result<Option<PathBuf>, String> {
    bundle::resolve_active_resource_path(path)
}

pub(crate) fn resolve_active_bundle_or_root(path: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(root) = bundle::active_resource_root() else { return Ok(None) };
    match path {
        None | Some("") => Ok(Some(root)),
        Some(path) if is_active_binary_path(path) => Ok(Some(root)),
        Some(path) => bundle::resolve_active_resource_path(path),
    }
}

pub(crate) fn is_active_binary_path(path: &str) -> bool {
    let Some(active) = crate::session_db::active_document() else { return false };
    Path::new(path) == active.path.as_path()
        || std::fs::canonicalize(path).is_ok_and(|canonical| canonical == active.path)
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_desktop_application" => inspect_desktop_application(args),
        "observe_native_ui" | "capture_native_ui_scenario" | "observe_native_calls" => ui::call(tool, args),
        "trace_native_ui_action" => image_analysis::trace_ui_action(args),
        "trace_feature" => image_analysis::trace_feature(args),
        "open_bundle_resources" => bundle::open(args),
        "trace_dylib_resolution" => dylib::trace(args),
        "trace_application_feature" => {
            let seed_ok = args
                .get("seed")
                .ok()
                .map(seed_complete)
                .unwrap_or(false);
            if !seed_ok {
                return Err(crate::evidence_bundle::admission::schema_rejected(
                    "trace_application_feature",
                    "The arguments for MCP tool trace_application_feature do not match its advertised input schema. seed: Invalid input",
                    seed_issues(),
                ));
            }
            feature_trace::trace_application_feature(args)
        }
        "project_apple_application_graph" | "project_harmony_application_graph" => {
            graphs::project_application_graph(tool, args)
        }
        _ => Err(format!("{tool} is not implemented in this build")),
    }
}

fn no_active_app() -> Result<Json, String> {
    let quoted = s(NO_APP).string();
    let mut message = String::from("{\"error\":{\"code\":\"target_unavailable\",\"category\":\"unavailable\",\"message\":");
    message.push_str(&quoted);
    message.push_str(",\"retryable\":false,\"remediation\":{\"action\":");
    message.push_str(&quoted);
    message.push_str("}}}");
    Err(message)
}

fn error_envelope(code: &str, category: &str, message: &str, details: Option<Json>) -> Json {
    let mut fields = vec![
        ("code", s(code)),
        ("category", s(category)),
        ("message", s(message)),
        ("retryable", Bool(false)),
        ("remediation", o(vec![("action", s(message))])),
    ];
    if let Some(details) = details {
        fields.push(("details", details));
    }
    o(vec![("error", o(fields))])
}

pub(super) fn evidence_envelope(
    operation: &str,
    parameters: Json,
    subject: Json,
    normalized_result: Json,
    confidence: &str,
    authority: &str,
    limitations: Vec<String>,
    locations: Vec<Json>,
    evidence_links: Vec<Json>,
    environment: Json,
) -> Result<Json, String> {
    evidence_envelope_with_metadata(
        operation,
        parameters,
        subject,
        normalized_result,
        confidence,
        authority,
        limitations,
        locations,
        evidence_links,
        environment,
        "desktop-analysis",
        "Desktop analysis provider",
        "rea.analysis",
    )
}

pub(crate) fn evidence_envelope_with_metadata(
    operation: &str,
    parameters: Json,
    subject: Json,
    normalized_result: Json,
    confidence: &str,
    authority: &str,
    limitations: Vec<String>,
    locations: Vec<Json>,
    evidence_links: Vec<Json>,
    environment: Json,
    provider_id: &str,
    provider_name: &str,
    predicate_name: &str,
) -> Result<Json, String> {
    let identity = get(&subject, "identity").clone();
    let provider = o(vec![
        ("id", s(provider_id)),
        ("name", s(provider_name)),
        ("version", s("1")),
    ]);
    let predicate_type = s(predicate_name);
    let limits = a(limitations.iter().map(|value| s(value)).collect());
    let links = a(evidence_links);
    let locations_json = a(locations.clone());
    let semantic = o(vec![
        ("subject", identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", predicate_type.clone()),
        ("operation", s(operation)),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", normalized_result.clone()),
        ("confidence", s(confidence)),
        ("authority", s(authority)),
        ("environment", environment.clone()),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", locations_json.clone()),
        ("evidence_links", links.clone()),
    ]);
    let evidence_id = format!("ev_{}", digest_json(&semantic)?);
    Ok(o(vec![
        ("evidence_id", s(&evidence_id)),
        ("evidence_format", n(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", predicate_type),
        ("operation", s(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized_result),
        ("confidence", s(confidence)),
        ("authority", s(authority)),
        ("environment", environment),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations_json),
        ("evidence_links", links),
    ]))
}

fn evidence_integrity_error() -> String {
    let message = "Evidence validation failed at evidence_id: Invalid input: expected string, received undefined (16 more issues)";
    let quoted = s(message).string();
    let mut output = String::from("{\"error\":{\"code\":\"evidence_integrity_mismatch\",\"category\":\"integrity_mismatch\",\"message\":");
    output.push_str(&quoted);
    output.push_str(",\"retryable\":false,\"remediation\":{\"action\":");
    output.push_str(&quoted);
    output.push_str("},\"details\":{\"reason\":");
    output.push_str(&quoted);
    output.push_str(",\"issue_path\":[\"evidence_id\"],\"remaining_issue_count\":16}}}");
    output
}

pub(super) fn authenticate_evidence(record: &Json) -> Result<(), String> {
    if text_field(record, "kind") == "retained-evidence" {
        return Err(error_envelope(
            "evidence_reference_unavailable",
            "unavailable",
            "Retained Evidence references require the originating MCP session.",
            None,
        ).string());
    }
    let Ok(evidence_id) = record.get("evidence_id").and_then(Json::text) else {
        return Err(evidence_integrity_error());
    };
    let semantic_names = [
        "subject", "provider", "analysis_profile", "predicate_type", "operation",
        "parameters", "raw_result", "normalized_result", "confidence", "authority",
        "environment", "limitations", "relationship_coverage", "locations", "evidence_links",
    ];
    let mut fields = Vec::new();
    for name in semantic_names {
        let value = record.get(name).map_err(|_| evidence_integrity_error())?;
        let semantic_value = if name == "subject" {
            value.get("identity").cloned().map_err(|_| evidence_integrity_error())?
        } else {
            value.clone()
        };
        fields.push((name, semantic_value));
    }
    let observed = format!("ev_{}", digest_json(&o(fields))?);
    if observed != evidence_id {
        let message = "Evidence semantic identifier does not match its record";
        let details = o(vec![
            ("reason", s(message)),
            ("issue_path", a(vec![s("evidence_id")])),
            ("remaining_issue_count", n(0)),
        ]);
        return Err(error_envelope("evidence_integrity_mismatch", "integrity_mismatch", message, Some(details)).string());
    }
    Ok(())
}

fn inspect_desktop_application(args: &Json) -> Result<Json, String> {
    let selected = args.get("path")?.text()?;
    let root = PathBuf::from(selected);
    if !root.is_absolute() {
        return Err("Expected an absolute directory path".into());
    }
    let root_meta = fs::metadata(&root).map_err(|error| format!("Could not inspect directory: {error}"))?;
    if !root_meta.is_dir() {
        return Err("Selected target is not a directory".into());
    }
    let canonical = fs::canonicalize(&root).map_err(|error| format!("Could not resolve directory: {error}"))?;
    let canonical_text = clean_path(&canonical);
    let selected_text = selected.to_owned();
    let root_identity = filesystem_identity(&root_meta, &root);
    let root_identity_json = o(vec![
        ("device", s(&root_identity.device)),
        ("inode", s(&root_identity.inode)),
    ]);
    let namespace = format!(
        "dsr_{}",
        digest_json(&o(vec![
            ("canonical_path", s(&canonical_text)),
            ("identity", root_identity_json.clone()),
        ]))?
    );
    let max_entries = argument_integer(args, "max_entries", DEFAULT_MAX_ENTRIES)?;
    let max_probe_bytes = argument_integer(args, "max_probe_bytes", DEFAULT_MAX_PROBE_BYTES)?;
    let detail = match args.get("detail") {
        Err(_) => "summary",
        Ok(value) => match value.text()? {
            "summary" => "summary",
            "complete" => "complete",
            other => return Err(format!("detail must be summary or complete; received {other}")),
        },
    };
    let mut files = Vec::<FileEntry>::new();
    let mut omissions = Vec::<Json>::new();
    enum ScanWork {
        Directory(PathBuf),
        Entry(PathBuf, fs::DirEntry, usize),
        FinishDirectory(usize),
    }
    let mut pending = vec![ScanWork::Directory(root.clone())];
    let mut next_directory_batch = 0usize;
    let mut deferred_child_directories = BTreeMap::<usize, Vec<PathBuf>>::new();
    let mut entries_examined = 0u64;
    let mut files_probed = 0u64;
    let mut bytes_read = 0u64;
    let mut symlinks = 0u64;
    let mut special_entries = 0u64;
    let mut traversal_issues = Vec::<String>::new();
    let mut partial = false;
    let mut retained_metadata_bytes = 0u64;
    let mut metadata_cap_reached = false;
    let mut unity_witness_roots = std::collections::BTreeSet::<String>::new();
    let root_name = root.file_name().and_then(|name| name.to_str()).unwrap_or("").to_ascii_lowercase();

    'scan: while let Some(work) = pending.pop() {
        let (directory, child, batch) = match work {
            ScanWork::Directory(directory) => {
                let children = match fs::read_dir(&directory) {
                    Ok(rows) => {
                        let mut observed = Vec::new();
                        for row in rows {
                            match row {
                                Ok(entry) => observed.push(entry),
                                Err(error) => {
                                    partial = true;
                                    let path = relative_path(&root, &directory);
                                    omissions.push(omission(&namespace, &path, "directory-descendants")?);
                                    traversal_issues.push(format!("A directory entry could not be enumerated below {path}: {error}"));
                                }
                            }
                        }
                        observed
                    }
                    Err(error) => {
                        partial = true;
                        let path = relative_path(&root, &directory);
                        omissions.push(omission(&namespace, &path, "unsupported")?);
                        traversal_issues.push(format!("Directory entry metadata was unavailable for {path}: {error}"));
                        continue;
                    }
                };
                let batch = next_directory_batch;
                next_directory_batch += 1;
                pending.push(ScanWork::FinishDirectory(batch));
                for child in children.into_iter().rev() {
                    pending.push(ScanWork::Entry(directory.clone(), child, batch));
                }
                continue;
            }
            ScanWork::Entry(directory, child, batch) => (directory, child, batch),
            ScanWork::FinishDirectory(batch) => {
                if let Some(child_directories) = deferred_child_directories.remove(&batch) {
                    for child_directory in child_directories.into_iter().rev() {
                        pending.push(ScanWork::Directory(child_directory));
                    }
                }
                continue;
            }
        };
        if entries_examined >= max_entries {
            partial = true;
            let mut omitted_paths = BTreeSet::from([relative_path(&root, &directory)]);
            for pending_work in pending.drain(..) {
                match pending_work {
                    ScanWork::Directory(path) => { omitted_paths.insert(relative_path(&root, &path)); }
                    ScanWork::Entry(parent, _, _) => { omitted_paths.insert(relative_path(&root, &parent)); }
                    ScanWork::FinishDirectory(_) => {}
                }
            }
            for path in omitted_paths {
                omissions.push(omission(&namespace, &path, "directory-descendants")?);
            }
            break 'scan;
        }
        entries_examined += 1;
            let child_path = child.path();
            let file_type = match child.file_type() {
                Ok(kind) => kind,
                Err(error) => {
                    partial = true;
                    let path = relative_path(&root, &child_path);
                    omissions.push(omission(&namespace, &path, "unsupported")?);
                    traversal_issues.push(format!("Entry kind was unavailable for {path}: {error}"));
                    continue;
                }
            };
            let (meta, metadata_issue) = match fs::symlink_metadata(&child_path) {
                Ok(metadata) => (Some(metadata), None),
                Err(error) => {
                    partial = true;
                    let path = relative_path(&root, &child_path);
                    (None, Some(format!("Filesystem metadata was unavailable for {path}: {error}")))
                }
            };
            let kind = if file_type.is_symlink() {
                symlinks += 1;
                "symlink"
            } else if file_type.is_dir() {
                deferred_child_directories.entry(batch).or_default().push(child_path.clone());
                "directory"
            } else if file_type.is_file() {
                "file"
            } else {
                special_entries += 1;
                partial = true;
                omissions.push(omission(&namespace, &relative_path(&root, &child_path), "unsupported")?);
                continue;
            };
            let relative = relative_path(&root, &child_path);
            let local = clean_path(&child_path);
            let identity = meta.as_ref().map(|metadata| filesystem_identity(metadata, &child_path));
            let identity_value = identity.as_ref().map(identity_json).unwrap_or(Null);
            let semantic = o(vec![
                ("identity", identity_value.clone()),
                ("kind", s(kind)),
                ("path", s(&relative)),
                ("root_namespace_id", s(&namespace)),
            ]);
            let file_id = format!("dsf_{}", digest_json(&semantic)?);
            let declared_bytes = if kind == "file" { meta.as_ref().map(|m| n(m.len())) } else { None };
            let managed_directory = if kind == "file" { unity_managed_directory(&relative) } else { None };
            let mut row = o(vec![
                ("file_id", s(&file_id)),
                ("path", s(&relative)),
                ("local_path", s(&local)),
                ("kind", s(kind)),
                ("bytes", declared_bytes.unwrap_or(Null)),
                ("identity", identity_value),
                ("read_status", s("not-selected")),
                ("ranges", a(Vec::new())),
                ("facts", a(Vec::new())),
                ("issues", a(metadata_issue.iter().map(|issue| s(issue)).collect())),
            ]);
            if let Some(issue) = &metadata_issue { traversal_issues.push(issue.clone()); }
            if kind == "file" {
                append_path_facts(&mut row, &relative, &root_name);
            }
            let size = meta.as_ref().map(Metadata::len).unwrap_or(0);
            let selected_for_probe = kind == "file" && meta.is_some() && probe_selected(&relative, meta.as_ref());
            let path_charge = (relative.len() as u64).saturating_add(local.len() as u64).saturating_mul(2);
            let fact_charge = get_array(&row, "facts").map_or(0, |facts| facts.len() as u64 * 256);
            let probe_charge = if selected_for_probe { 4096 } else { 0 };
            let reserve = RETAINED_ROW_RESERVE.saturating_add(path_charge).saturating_add(fact_charge).saturating_add(probe_charge);
            if retained_metadata_bytes.saturating_add(reserve) > MAX_RETAINED_METADATA_BYTES {
                partial = true;
                metadata_cap_reached = true;
                let omission_path = relative_path(&root, &directory);
                let omission_charge = 512u64.saturating_add(omission_path.len() as u64);
                if retained_metadata_bytes.saturating_add(omission_charge) <= MAX_RETAINED_METADATA_BYTES {
                    omissions.push(omission(&namespace, &omission_path, "directory-descendants")?);
                }
                break 'scan;
            }
            retained_metadata_bytes = retained_metadata_bytes.saturating_add(reserve);
            if selected_for_probe {
                if bytes_read >= max_probe_bytes {
                    partial = true;
                    set_text(&mut row, "read_status", "unavailable");
                    append_text(&mut row, "issues", "Probe byte budget exhausted; bytes were not inspected.");
                } else {
                    files_probed += 1;
                    let consumed = match probe_file(&child_path, size, max_probe_bytes - bytes_read, &mut row) {
                        Ok(count) => count,
                        Err(issue) => {
                            partial = true;
                            rollback_content_observations(&mut row);
                            append_text(&mut row, "issues", &issue);
                            0
                        }
                    };
                    bytes_read = bytes_read.saturating_add(consumed);
                    if let Some(directory) = managed_directory.as_deref() {
                        if !unity_witness_roots.contains(directory) && has_fact(&row, "pe-cli-directory") {
                            if size <= max_probe_bytes.saturating_sub(bytes_read) {
                                match inspect_unity_reference(&local, directory, &mut row) {
                                    Ok(found) => {
                                        bytes_read = bytes_read.saturating_add(size);
                                        if found { unity_witness_roots.insert(directory.to_owned()); }
                                    }
                                    Err(issue) => {
                                        partial = true;
                                        append_text(&mut row, "issues", &issue);
                                    }
                                }
                            } else {
                                partial = true;
                                append_text(&mut row, "issues", "Managed reference inspection could not read this assembly within the remaining probe byte budget.");
                            }
                        }
                    }
                    let issue_free = get_array(&row, "issues").is_some_and(Vec::is_empty);
                    set_text(&mut row, "read_status", if issue_free { "examined" } else { "partial" });
                }
            }
        files.push(FileEntry { path: relative, local_path: local, row });
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    omissions.sort_by(|left, right| text_field(left, "path").cmp(&text_field(right, "path")));
    let projection = project_candidates(&files)?;
    let mut limitations = vec![
        "Runtime candidates and component markers do not establish loaded code, execution, or build correspondence.".to_string(),
        "The directory SHA-256 commits only to retained paths, omission kinds, available filesystem metadata and read-range digests, not to every file's contents. Unread bytes are unknown.".to_string(),
        "Special-entry payloads are not read. Their paths and kinds are retained; other special-entry metadata is unavailable in this report.".to_string(),
        "Child symlinks are not followed. Executable section-embedded PCKs without a trailer and encrypted contents remain unexamined.".to_string(),
        "This is a sequence of stable entry observations, not an atomic snapshot of the entire directory.".to_string(),
        "Unity reference decoding stops after a witness in each Data/Managed directory; other assemblies' references are unexamined. Header facts remain per-file.".to_string(),
        "Managed metadata that cannot be admitted within the remaining probe byte budget and runtime-specific packed content remain unknown.".to_string(),
    ];
    if metadata_cap_reached {
        limitations.push("Retained metadata reached the 32 MiB safety cap; remaining paths and candidate families are unknown.".to_string());
    }
    limitations.extend(traversal_issues);
    let file_json: Vec<Json> = files.iter().map(|entry| entry.row.clone()).collect();
    let snapshot_rows = files.iter().map(|entry| {
        o(vec![
            ("file_id", get(&entry.row, "file_id").clone()),
            ("bytes", get(&entry.row, "bytes").clone()),
            ("ranges", get(&entry.row, "ranges").clone()),
        ])
    }).collect();
    let omission_ids = omissions.iter().map(|entry| get(entry, "omission_id").clone()).collect();
    let snapshot = digest_json(&o(vec![
        ("root_namespace_id", s(&namespace)),
        ("files", a(snapshot_rows)),
        ("omissions", a(omission_ids)),
    ]))?;
    let report = o(vec![
        ("root", o(vec![
            ("path", s(&selected_text)),
            ("canonical_path", s(&canonical_text)),
            ("namespace_id", s(&namespace)),
            ("identity", root_identity_json),
            ("snapshot_sha256", s(&snapshot)),
            ("identity_scope", s("examined-metadata-and-read-ranges")),
        ])),
        ("files", a(file_json)),
        ("omissions", a(omissions)),
        ("candidates", a(projection.candidates)),
        ("components", a(projection.components)),
        ("next_probes", a(projection.next_probes)),
        ("coverage", o(vec![
            ("status", s(if partial { "partial" } else { "complete-within-scan" })),
            ("entries_examined", n(entries_examined)),
            ("files_probed", n(files_probed)),
            ("bytes_read", n(bytes_read)),
            ("symlinks_not_followed", n(symlinks)),
            ("special_entries_omitted", n(special_entries)),
            ("limits", o(vec![
                ("max_entries", n(max_entries)),
                ("max_probe_bytes", n(max_probe_bytes)),
            ])),
        ])),
        ("limitations", a(limitations.iter().map(|item| s(item)).collect())),
    ]);
    let evidence = desktop_evidence(&selected_text, max_entries, max_probe_bytes, report, limitations)?;
    if detail == "complete" {
        return Ok(evidence);
    }
    let evidence_id = text_field(&evidence, "evidence_id");
    crate::evidence_bundle::retain_session_evidence(vec![evidence.clone()], Vec::new())?;
    desktop_application_summary(&evidence, &evidence_id)
}

fn desktop_application_summary(evidence: &Json, parent_evidence_id: &str) -> Result<Json, String> {
    let report = evidence.get("normalized_result")?;
    let root = report.get("root").cloned().unwrap_or(Null);
    let coverage = report.get("coverage").cloned().unwrap_or(Null);
    let file_count = get_array(report, "files").map_or(0, |rows| rows.len() as u64);
    let candidate_count = get_array(report, "candidates").map_or(0, |rows| rows.len() as u64);
    let component_count = get_array(report, "components").map_or(0, |rows| rows.len() as u64);
    let next_probe_count = get_array(report, "next_probes").map_or(0, |rows| rows.len() as u64);
    Ok(o(vec![
        ("kind", s("summary")),
        ("detail", s("summary")),
        ("parent_evidence_id", s(parent_evidence_id)),
        ("parent_operation", s("inspect_desktop_application")),
        ("view", o(vec![("kind", s("summary"))])),
        ("summary", o(vec![
            ("root", root), ("coverage", coverage),
            ("file_count", n(file_count)), ("candidate_count", n(candidate_count)),
            ("component_count", n(component_count)), ("next_probe_count", n(next_probe_count)),
        ])),
        ("limitations", evidence.get("limitations").cloned().unwrap_or_else(|_| Arr(Vec::new()))),
        ("coverage", o(vec![
            ("status", s("complete-within-view")), ("examined", n(1)), ("total", n(1)),
            ("next_offset", Null), ("exhausted", Bool(true)),
        ])),
    ]))
}

struct FileEntry {
    path: String,
    local_path: String,
    row: Json,
}

struct Projection {
    candidates: Vec<Json>,
    components: Vec<Json>,
    next_probes: Vec<Json>,
}

fn project_candidates(files: &[FileEntry]) -> Result<Projection, String> {
    let has = |file: &&FileEntry, kind: &str| {
        get_array(&file.row, "facts").is_some_and(|facts| facts.iter().any(|fact| text_field(fact, "kind") == kind))
    };
    let mut candidates = Vec::new();
    let mut components = Vec::new();
    let mut next_probes = BTreeMap::<String, Json>::new();
    let mut candidate = |family: &str, bases: Vec<&FileEntry>, rationale: &str, confidence: &str| -> Result<(), String> {
        if bases.is_empty() { return Ok(()); }
        let mut ids: Vec<String> = bases.iter().map(|file| text_field(&file.row, "file_id")).collect();
        ids.sort();
        ids.dedup();
        let basis_ids = a(ids.iter().map(|id| s(id)).collect());
        let semantic = o(vec![
            ("family", s(family)),
            ("basis_file_ids", basis_ids.clone()),
            ("rationale", s(rationale)),
            ("confidence", s(confidence)),
        ]);
        let id = format!("dsc_{}", digest_json(&semantic)?);
        candidates.push(o(vec![
            ("candidate_id", s(&id)),
            ("family", s(family)),
            ("confidence", s(confidence)),
            ("basis_file_ids", basis_ids),
            ("rationale", s(rationale)),
        ]));
        Ok(())
    };
    let mut probe = |operation: &str, file: &FileEntry, rationale: &str| -> Result<(), String> {
        let semantic = o(vec![
            ("operation", s(operation)),
            ("path", s(&file.local_path)),
            ("file_id", s(&text_field(&file.row, "file_id"))),
            ("rationale", s(rationale)),
            ("confidence", s("inferred")),
        ]);
        let id = format!("dsp_{}", digest_json(&semantic)?);
        let mut fields = match semantic { Obj(map) => map.into_iter().collect::<Vec<_>>(), _ => Vec::new() };
        fields.push(("probe_id".into(), s(&id)));
        next_probes.insert(id, Json::Obj(fields.into_iter().collect()));
        Ok(())
    };
    let managed: Vec<&FileEntry> = files.iter().filter(|file| has(file, "pe-cli-directory")).collect();
    candidate("dotnet", managed.clone(), "PE optional headers declare nonempty CLI directories; CLR execution and metadata validity remain unverified.", "derived")?;
    let mono: Vec<&FileEntry> = managed.iter().copied().filter(|file| has(&file, "unity-assembly-reference")).collect();
    let mono_directories = mono.iter().filter_map(|file| {
        get_array(&file.row, "facts")?.iter().find(|fact| text_field(fact, "kind") == "unity-assembly-reference")
            .map(|fact| text_field(get(fact, "value"), "managed_directory"))
    }).collect::<std::collections::BTreeSet<_>>();
    for file in &managed {
        if predefined_unity_assembly(&file.path)
            && unity_managed_directory(&file.path).is_some_and(|directory| mono_directories.contains(&directory))
        {
            probe("inspect_managed_members", file, "Inventory types, members and user strings of this Unity predefined script assembly; its references and contents are unverified. Start with detail summary and page rows through inspect_analysis_view.")?;
        }
    }
    for file in &managed {
        if has(file, "unity-il2cpp-backup-convention") {
            probe("inspect_managed_members", file, "Inventory types, members and user strings of this predefined script assembly in a Unity IL2CPP backup folder; its correspondence to the shipped native code is unknown. Start with detail summary and page rows through inspect_analysis_view.")?;
        }
    }
    for file in &managed {
        probe("inspect_managed_artifact", file, "Inspect the declared managed metadata and references.")?;
    }
    candidate("unity-mono", mono.clone(), "Managed assemblies in a Unity Data/Managed layout reference UnityEngine assemblies.", "derived")?;
    let metadata: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "il2cpp-metadata-header")).collect();
    for file in &metadata {
        let supported = get_array(&file.row, "facts").is_some_and(|facts| facts.iter().any(|fact| {
            text_field(fact, "kind") == "il2cpp-metadata-header"
                && matches!(get(get(fact, "value"), "raw_version"), Num(value) if matches!(value.as_str(), "24" | "27" | "29" | "31" | "39"))
        }));
        if supported {
            probe("inspect_il2cpp_metadata", file, "Inventory this supported-version metadata candidate; complete validity and native binary correspondence remain unverified.")?;
        }
    }
    let il2cpp: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "il2cpp-library-convention") && has(&file, "native-image-header")).collect();
    if !metadata.is_empty() && !il2cpp.is_empty() {
        let mut bases = metadata.clone();
        bases.extend(il2cpp.iter().copied());
        candidate("unity-il2cpp", bases, "IL2CPP metadata magic and conventionally named native libraries coexist; metadata validity and build correspondence are unverified.", "inferred")?;
        for file in &il2cpp {
            probe("open_binary", file, "Inspect this native IL2CPP candidate; metadata-to-address correspondence remains unknown.")?;
        }
    }
    let godot: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "godot-pck-header")).collect();
    candidate("godot", godot, "A standalone or trailer-located Godot pack header was observed; pack contents and encryption are unexamined.", "derived")?;
    let unityfs: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "unityfs-header")).collect();
    for file in unityfs {
        probe("open_binary", file, "A UnityFS AssetBundle header was observed; member contents and encryption are unexamined.")?;
    }
    let gamemaker: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "gamemaker-form-header")).collect();
    candidate("gamemaker", gamemaker, "A FORM container begins with a GEN8 chunk; its game resources remain unexamined.", "derived")?;
    let unreal: Vec<&FileEntry> = files.iter().filter(|file| {
        has(&file, "unreal-container-convention") || has(&file, "unreal-iostore-toc-header")
    }).collect();
    candidate("unreal", unreal, "Unreal Content/Paks paths or an IoStore TOC header suggest an Unreal package layout.", "inferred")?;
    let electron: Vec<&FileEntry> = files.iter().filter(|file| has(&file, "electron-asar-convention")).collect();
    candidate("electron", electron.clone(), "An app.asar in a resources directory suggests an Electron application; archive validity and execution are unverified.", "inferred")?;
    for file in electron {
        probe("open_binary", file, "Select this ASAR target with open_binary, then call inspect_artifact to inventory it before selecting JavaScript sources.")?;
        probe("analyze_javascript_application", file, "Analyze the candidate application archive with the static JavaScript workflow.")?;
    }
    for (name, category) in [
        ("BepInEx", "mod-loader"),
        ("MelonLoader", "mod-loader"),
        ("Easy Anti-Cheat", "protection"),
        ("BattlEye", "protection"),
    ] {
        let basis: Vec<&FileEntry> = files.iter().filter(|file| file.path.to_ascii_lowercase().split('/').any(|part| match name {
            "BepInEx" => part == "bepinex",
            "MelonLoader" => part == "melonloader",
            "Easy Anti-Cheat" => part == "easyanticheat" || part == "easyanticheat_eos",
            "BattlEye" => part == "battleye",
            _ => false,
        })).collect();
        if basis.is_empty() { continue; }
        let ids = a(basis.iter().map(|file| s(&text_field(&file.row, "file_id"))).collect());
        let semantic = o(vec![
            ("name", s(name)),
            ("category", s(category)),
            ("basis_file_ids", ids.clone()),
            ("confidence", s("inferred")),
            ("runtime_presence", s("unknown")),
        ]);
        let id = format!("dsm_{}", digest_json(&semantic)?);
        components.push(o(vec![
            ("component_id", s(&id)),
            ("name", s(name)),
            ("category", s(category)),
            ("basis_file_ids", ids),
            ("confidence", s("inferred")),
            ("runtime_presence", s("unknown")),
        ]));
    }
    drop(candidate);
    drop(probe);
    Ok(Projection { candidates, components, next_probes: next_probes.into_values().collect() })
}

fn append_path_facts(row: &mut Json, relative: &str, root_name: &str) {
    let folded = relative.to_ascii_lowercase();
    let segments: Vec<&str> = folded.split('/').collect();
    let name = segments.last().copied().unwrap_or("");
    if (name == "app.asar" || name == "default_app.asar") && segments.get(segments.len().saturating_sub(2)) == Some(&"resources") {
        push_fact(row, fact("electron-asar-convention", Null, s(relative)));
    }
    if (name.ends_with(".pak") || name.ends_with(".utoc")) && segments.windows(2).any(|pair| pair == ["content", "paks"]) {
        push_fact(row, fact("unreal-container-convention", Null, s(relative)));
    }
    if ["gameassembly.dll", "gameassembly.so", "gameassembly.dylib", "libil2cpp.so"].contains(&name) {
        push_fact(row, fact("il2cpp-library-convention", Null, s(relative)));
    }
    let backup_suffix = "_backupthisfolder_butdontshipitwithyourgame";
    let shift = usize::from(!root_name.is_empty());
    let mut rooted = Vec::with_capacity(segments.len() + shift);
    if shift != 0 { rooted.push(root_name); }
    rooted.extend(segments.iter().copied());
    if let Some(index) = rooted.iter().position(|part| part.ends_with(backup_suffix) && part.len() > backup_suffix.len()) {
        let relative_index = index as isize - shift as isize;
        let backup_directory = if index < shift { ".".to_string() } else { segments[..=index - shift].join("/") };
        let managed_index = relative_index + 1;
        if relative_index == segments.len() as isize - 3
            && managed_index >= 0 && segments.get(managed_index as usize) == Some(&"managed")
            && ["assembly-csharp.dll", "assembly-csharp-firstpass.dll"].contains(&name)
        {
            push_fact(row, fact("unity-il2cpp-backup-convention", Null, o(vec![("backup_directory", s(&backup_directory))])));
        }
    }
}

fn unity_managed_directory(path: &str) -> Option<String> {
    let segments = path.split('/').collect::<Vec<_>>();
    let folded = segments.iter().map(|part| part.to_ascii_lowercase()).collect::<Vec<_>>();
    for index in 0..folded.len().saturating_sub(1) {
        let segment = folded[index].as_str();
        let named_data = segment.len() > 5 && segment.ends_with("_data");
        let bundle_data = segment == "data"
            && index >= 2
            && folded[index - 1] == "resources"
            && folded[index - 2] == "contents";
        if (named_data || bundle_data) && folded.get(index + 1).is_some_and(|next| next == "managed") {
            return Some(segments[..=index + 1].join("/"));
        }
    }
    None
}

fn has_fact(row: &Json, kind: &str) -> bool {
    get_array(row, "facts").is_some_and(|facts| facts.iter().any(|fact| text_field(fact, "kind") == kind))
}

fn inspect_unity_reference(path: &str, managed_directory: &str, row: &mut Json) -> Result<bool, String> {
    let inspected = crate::application::dotnet_evidence::call("inspect_managed_artifact", &o(vec![
        ("path", s(path)),
        ("detail", s("complete")),
    ]))?;
    let references = get_array(get(&inspected, "normalized_result"), "references").cloned().unwrap_or_default();
    for reference in references {
        let name = text_field(&reference, "name");
        if name != "UnityEngine" && !name.starts_with("UnityEngine.") { continue; }
        let mut value = vec![
            ("name", s(&name)),
            ("managed_directory", s(managed_directory)),
        ];
        if get(&reference, "token") != &Null { value.push(("token", get(&reference, "token").clone())); }
        push_fact(row, fact("unity-assembly-reference", Null, o(value)));
        return Ok(true);
    }
    Ok(false)
}

fn probe_selected(path: &str, metadata: Option<&Metadata>) -> bool {
    let lower = path.to_ascii_lowercase();
    [".exe", ".dll", ".so", ".dylib", ".pck", ".utoc", ".bundle", ".ab", ".unity3d"]
        .iter().any(|extension| lower.ends_with(extension))
        || ["global-metadata.dat", "data.win", "game.unx", "game.ios"]
            .iter().any(|name| lower.ends_with(name))
        || is_bundle_executable_path(&lower)
        || metadata.is_some_and(is_executable_metadata)
}

fn is_bundle_executable_path(path: &str) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    parts.len() >= 3 && parts[parts.len() - 3] == "contents" && parts[parts.len() - 2] == "macos"
}

#[cfg(unix)]
fn is_executable_metadata(metadata: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable_metadata(_: &Metadata) -> bool { false }

fn predefined_unity_assembly(path: &str) -> bool {
    matches!(path.rsplit('/').next().unwrap_or("").to_ascii_lowercase().as_str(), "assembly-csharp.dll" | "assembly-csharp-firstpass.dll")
}

fn probe_file(path: &Path, size: u64, remaining: u64, row: &mut Json) -> Result<u64, String> {
    let first_len = size.min(64) as usize;
    if first_len as u64 > remaining {
        return Err("Directory probe byte budget exhausted".into());
    }
    let prefix = read_range(path, 0, first_len)?;
    push_range(row, 0, &prefix)?;
    let mut bytes_read = prefix.len() as u64;
    if path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| extension.eq_ignore_ascii_case("utoc"))
        && prefix.starts_with(b"-==--==--==--==-")
    {
        push_fact(row, fact("unreal-iostore-toc-header", n(0), o(vec![
            ("signature", s(&hex(&prefix[..16]))),
        ])));
    }
    if prefix.len() >= 4 && prefix.starts_with(b"\x7fELF") {
        push_fact(row, fact("native-image-header", n(0), o(vec![
            ("format", s("elf")), ("signature", s(&hex(&prefix[..4]))),
        ])));
    } else if is_macho(&prefix) {
        push_fact(row, fact("native-image-header", n(0), o(vec![
            ("format", s("mach-o")), ("signature", s(&hex(&prefix[..4]))),
        ])));
    }
    if prefix.len() >= 4 && u32le(&prefix, 0) == Some(0xfab11baf) {
        let version = if prefix.len() >= 8 { u32le(&prefix, 4).map(|value| n(value as u64)).unwrap_or(Null) } else { Null };
        push_fact(row, fact("il2cpp-metadata-header", n(0), o(vec![
            ("magic", s("0xfab11baf")), ("raw_version", version),
        ])));
    }
    if prefix.len() >= 20 && &prefix[..4] == b"GDPC" {
        push_fact(row, fact("godot-pck-header", n(0), o(vec![
            ("pack_version", n(u32le(&prefix, 4).unwrap_or(0) as u64)),
            ("engine_version", a((8..20).step_by(4).map(|at| n(u32le(&prefix, at).unwrap_or(0) as u64)).collect())),
            ("placement", s("standalone")),
        ])));
    }
    if prefix.len() >= 16 && &prefix[..4] == b"FORM" && &prefix[8..12] == b"GEN8" {
        let container = u32le(&prefix, 4).unwrap_or(0) as u64;
        let chunk = u32le(&prefix, 12).unwrap_or(0) as u64;
        if container >= 8 && container <= size.saturating_sub(8) && chunk <= container.saturating_sub(8) {
            push_fact(row, fact("gamemaker-form-header", n(0), o(vec![
                ("container", s("FORM")), ("first_chunk", s("GEN8")),
            ])));
        }
    }
    if prefix.len() >= 8 && &prefix[..8] == b"UnityFS\0" {
        let desired = size.min(2080) as usize;
        if desired > prefix.len() && (desired - prefix.len()) as u64 <= remaining.saturating_sub(bytes_read) {
            let tail = read_range(path, prefix.len() as u64, desired - prefix.len())?;
            push_range(row, prefix.len() as u64, &tail)?;
            bytes_read += tail.len() as u64;
            let complete = [prefix.as_slice(), tail.as_slice()].concat();
            if let Some(header) = parse_unityfs(&complete) {
                push_fact(row, fact("unityfs-header", n(0), header));
            }
        } else if desired > prefix.len() {
            append_text(row, "issues", "Directory probe byte budget exhausted");
        }
    }
    if prefix.starts_with(b"MZ") && prefix.len() >= 64 && size >= 0x40 {
        let pe_offset = u32le(&prefix, 0x3c).unwrap_or(0) as u64;
        if pe_offset <= size.saturating_sub(24) && pe_offset < 1024 * 1024 && remaining.saturating_sub(bytes_read) >= 24 {
            let coff = read_range(path, pe_offset, 24)?;
            push_range(row, pe_offset, &coff)?;
            bytes_read += coff.len() as u64;
            if coff.starts_with(b"PE\0\0") {
                let machine = u16le(&coff, 4).unwrap_or(0) as u64;
                let optional_size = u16le(&coff, 20).unwrap_or(0) as usize;
                let optional_offset = pe_offset + 24;
                if machine != 0 {
                    push_fact(row, fact("native-image-header", n(pe_offset), o(vec![
                        ("format", s("pe")), ("machine", n(machine)),
                    ])));
                }
                if optional_size >= 2 && optional_size <= 4096 && optional_offset.saturating_add(optional_size as u64) <= size && remaining.saturating_sub(bytes_read) >= optional_size as u64 {
                    let optional = read_range(path, optional_offset, optional_size)?;
                    push_range(row, optional_offset, &optional)?;
                    bytes_read += optional.len() as u64;
                    let magic = u16le(&optional, 0).unwrap_or(0);
                    let directory_start = match magic { 0x10b => Some(96usize), 0x20b => Some(112usize), _ => None };
                    if let Some(start) = directory_start {
                        let cli_at = start + 14 * 8;
                        if optional.len() >= cli_at + 8 {
                            let rva = u32le(&optional, cli_at).unwrap_or(0);
                            let cli_size = u32le(&optional, cli_at + 4).unwrap_or(0);
                            if rva != 0 && cli_size != 0 {
                                push_fact(row, fact("pe-cli-directory", n(optional_offset + cli_at as u64), o(vec![
                                    ("rva", n(rva as u64)), ("bytes", n(cli_size as u64)),
                                ])));
                            }
                        }
                    }
                } else if optional_size >= 2 && optional_size <= 4096 && optional_offset.saturating_add(optional_size as u64) <= size {
                    append_text(row, "issues", "Directory probe byte budget exhausted");
                }
            }
        } else if pe_offset <= size.saturating_sub(24) && pe_offset < 1024 * 1024 {
            append_text(row, "issues", "Directory probe byte budget exhausted");
        }
    }
    if (prefix.starts_with(b"MZ") || prefix.starts_with(b"\x7fELF") || is_macho(&prefix)) && size >= 12 {
        let remaining_after_prefix = remaining.saturating_sub(bytes_read);
        if remaining_after_prefix < 12 {
            append_text(row, "issues", "Directory probe byte budget exhausted before the embedded pack trailer could be read");
        } else {
            let trailer_offset = size - 12;
            let trailer = read_range(path, trailer_offset, 12)?;
            push_range(row, trailer_offset, &trailer)?;
            bytes_read += 12;
            if &trailer[8..12] == b"GDPC" {
                let pack_bytes = u64le(&trailer, 0).ok_or("Embedded pack trailer is truncated")?;
                let pack_end = size - 12;
                if pack_bytes < 20 || pack_bytes > pack_end {
                    append_text(row, "issues", "Embedded PCK trailer declares an invalid pack extent");
                } else if remaining.saturating_sub(bytes_read) < 20 {
                    append_text(row, "issues", "Directory probe byte budget exhausted before the embedded pack header could be read");
                } else {
                    let start = pack_end - pack_bytes;
                    let header = read_range(path, start, 20)?;
                    push_range(row, start, &header)?;
                    bytes_read += 20;
                    if &header[..4] != b"GDPC" {
                        append_text(row, "issues", "Embedded PCK trailer does not locate a pack header");
                    } else {
                        push_fact(row, fact("godot-pck-header", n(start), o(vec![
                            ("pack_version", n(u32le(&header, 4).unwrap_or(0) as u64)),
                            ("engine_version", a((8..20).step_by(4).map(|at| n(u32le(&header, at).unwrap_or(0) as u64)).collect())),
                            ("placement", s("embedded-trailer")),
                        ])));
                    }
                }
            }
        }
    }
    Ok(bytes_read)
}

fn parse_unityfs(bytes: &[u8]) -> Option<Json> {
    if bytes.len() < 32 || !bytes.starts_with(b"UnityFS\0") { return None; }
    let format_version = u32be(bytes, 8)? as u64;
    let mut cursor = 12usize;
    let _player_version = read_c_string(bytes, &mut cursor, 1024)?;
    let engine_version = read_c_string(bytes, &mut cursor, 1024)?;
    let tail = bytes.get(cursor..cursor.checked_add(20)?)?;
    let size = u64be(tail, 0)?;
    let flags = u32be(tail, 16)?;
    Some(o(vec![
        ("format_version", n(format_version)),
        ("engine_version", s(&engine_version)),
        ("flags", n(flags as u64)),
        ("declared_size", if size <= 9_007_199_254_740_991 { n(size) } else { Null }),
    ]))
}

fn read_c_string(bytes: &[u8], cursor: &mut usize, maximum: usize) -> Option<String> {
    let start = *cursor;
    while *cursor < bytes.len() && *cursor - start < maximum {
        if bytes[*cursor] == 0 {
            let text = std::str::from_utf8(&bytes[start..*cursor]).ok()?.to_owned();
            *cursor += 1;
            return Some(text);
        }
        *cursor += 1;
    }
    None
}

fn read_range(path: &Path, offset: u64, length: usize) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    file.seek(SeekFrom::Start(offset)).map_err(|error| error.to_string())?;
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn push_range(row: &mut Json, offset: u64, bytes: &[u8]) -> Result<(), String> {
    let digest = digest_bytes(bytes)?;
    let value = o(vec![
        ("offset", n(offset)),
        ("bytes", n(bytes.len() as u64)),
        ("sha256", s(&digest)),
    ]);
    if let Obj(fields) = row {
        if let Some(Arr(ranges)) = fields.get_mut("ranges") { ranges.push(value); }
    }
    Ok(())
}

fn push_fact(row: &mut Json, value: Json) {
    if let Obj(fields) = row {
        if let Some(Arr(facts)) = fields.get_mut("facts") { facts.push(value); }
    }
}

fn fact(kind: &str, offset: Json, value: Json) -> Json {
    o(vec![("kind", s(kind)), ("offset", offset), ("value", value)])
}

fn append_text(row: &mut Json, field: &str, value: &str) {
    if let Obj(fields) = row {
        if let Some(Arr(values)) = fields.get_mut(field) { values.push(s(value)); }
    }
}

fn rollback_content_observations(row: &mut Json) {
    if let Obj(fields) = row {
        if let Some(Arr(ranges)) = fields.get_mut("ranges") { ranges.clear(); }
        if let Some(Arr(facts)) = fields.get_mut("facts") {
            facts.retain(|fact| matches!(get(fact, "offset"), Null));
        }
    }
}

fn set_text(row: &mut Json, field: &str, value: &str) {
    if let Obj(fields) = row { fields.insert(field.into(), s(value)); }
}

fn get_array<'a>(value: &'a Json, key: &str) -> Option<&'a Vec<Json>> {
    match value { Obj(fields) => fields.get(key).and_then(|item| if let Arr(rows) = item { Some(rows) } else { None }), _ => None }
}

fn text_field(value: &Json, key: &str) -> String {
    value.get(key).ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned()
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value { Obj(fields) => fields.get(key).unwrap_or(&NULL), _ => &NULL }
}

static NULL: Json = Json::Null;

fn argument_integer(args: &Json, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) {
        Ok(Num(raw)) => raw.parse::<u64>().map_err(|_| format!("{key} must be a positive integer")),
        Ok(Str(raw)) => raw.parse::<u64>().map_err(|_| format!("{key} must be a positive integer")),
        Ok(_) => Err(format!("{key} must be an integer")),
        Err(_) => Ok(default),
    }
}

#[derive(Clone)]
struct FsIdentity {
    device: String,
    inode: String,
    size: String,
    mode: String,
    mtime_ns: String,
    ctime_ns: String,
}

fn filesystem_identity(metadata: &Metadata, _path: &Path) -> FsIdentity {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::ffi::OsStrExt;
        use std::ffi::c_void;
        use std::mem::zeroed;
        use std::ptr::null_mut;

        #[repr(C)]
        struct FileTime { low: u32, high: u32 }
        #[repr(C)]
        struct ByHandleFileInformation {
            attributes: u32,
            creation_time: FileTime,
            access_time: FileTime,
            write_time: FileTime,
            volume_serial: u32,
            size_high: u32,
            size_low: u32,
            links: u32,
            index_high: u32,
            index_low: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(path: *const u16, access: u32, share: u32, security: *mut u8, disposition: u32, flags: u32, template: *mut u8) -> *mut u8;
            fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        const INVALID_HANDLE_VALUE: *mut u8 = -1isize as *mut u8;
        const FILE_READ_ATTRIBUTES: u32 = 0x80;
        const SHARE_ALL: u32 = 0x7;
        const OPEN_EXISTING: u32 = 3;
        const BACKUP_SEMANTICS: u32 = 0x02000000;
        const OPEN_REPARSE_POINT: u32 = 0x00200000;

        let (mode_type, permissions) = if metadata.is_dir() { (0o040000u32, 0o777u32) } else { (0o100000u32, if metadata.permissions().readonly() { 0o444 } else { 0o666 }) };
        let attrs = metadata.file_attributes();
        let mtime = windows_time_ns(metadata.last_write_time());
        let ctime = windows_time_ns(metadata.creation_time());
        let wide = _path.as_os_str().encode_wide().chain(std::iter::once(0)).collect::<Vec<_>>();
        let handle = unsafe { CreateFileW(wide.as_ptr(), FILE_READ_ATTRIBUTES, SHARE_ALL, null_mut(), OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT, null_mut()) };
        let mut info = unsafe { zeroed::<ByHandleFileInformation>() };
        let identity = if !handle.is_null() && handle != INVALID_HANDLE_VALUE && unsafe { GetFileInformationByHandle(handle.cast(), &mut info) } != 0 {
            Some((info.volume_serial.to_string(), (((info.index_high as u64) << 32) | info.index_low as u64).to_string()))
        } else {
            None
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE { unsafe { CloseHandle(handle.cast()); } }
        return FsIdentity {
            device: identity.as_ref().map(|value| value.0.clone()).unwrap_or_default(),
            inode: identity.as_ref().map(|value| value.1.clone()).unwrap_or_default(),
            size: metadata.len().to_string(),
            mode: (mode_type | permissions | if attrs & 0x1 != 0 { 0o222 } else { 0 }).to_string(),
            mtime_ns: mtime.to_string(),
            ctime_ns: ctime.to_string(),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FsIdentity {
            device: metadata.dev().to_string(),
            inode: metadata.ino().to_string(),
            size: metadata.len().to_string(),
            mode: metadata.mode().to_string(),
            mtime_ns: (metadata.mtime() as i128 * 1_000_000_000 + metadata.mtime_nsec() as i128).to_string(),
            ctime_ns: (metadata.ctime() as i128 * 1_000_000_000 + metadata.ctime_nsec() as i128).to_string(),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = _path;
        let modified = metadata.modified().ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
        FsIdentity { device: "0".into(), inode: "0".into(), size: metadata.len().to_string(), mode: "0".into(), mtime_ns: modified.to_string(), ctime_ns: modified.to_string() }
    }
}

#[cfg(windows)]
fn windows_time_ns(ticks: u64) -> i128 {
    (ticks as i128 - 116_444_736_000_000_000i128) * 100
}

fn identity_json(identity: &FsIdentity) -> Json {
    o(vec![
        ("device", s(&identity.device)),
        ("inode", s(&identity.inode)),
        ("size", s(&identity.size)),
        ("mode", s(&identity.mode)),
        ("mtime_ns", s(&identity.mtime_ns)),
        ("ctime_ns", s(&identity.ctime_ns)),
    ])
}

fn omission(namespace: &str, path: &str, kind: &str) -> Result<Json, String> {
    let semantic = o(vec![
        ("root_namespace_id", s(namespace)),
        ("path", s(path)),
        ("kind", s(kind)),
    ]);
    Ok(o(vec![
        ("omission_id", s(&format!("dso_{}", digest_json(&semantic)?))),
        ("path", s(path)),
        ("kind", s(kind)),
    ]))
}

fn desktop_evidence(path: &str, max_entries: u64, max_probe_bytes: u64, report: Json, limitations: Vec<String>) -> Result<Json, String> {
    let root = report.get("root")?;
    let snapshot = root.get("snapshot_sha256")?.text()?;
    let name = Path::new(path).file_name().and_then(|part| part.to_str()).filter(|part| !part.is_empty()).unwrap_or("artifact");
    let subject_identity = o(vec![
        ("kind", s("file")),
        ("sha256", s(snapshot)),
        ("format", s("directory")),
        ("architecture", Null),
        ("selection", Null),
    ]);
    let subject = o(vec![
        ("identity", subject_identity.clone()),
        ("name", s(name)),
        ("local_path", s(path)),
    ]);
    let provider = o(vec![
        ("id", s("rea-artifact-graph")),
        ("name", s("REA safe artifact graph provider")),
        ("version", s("1")),
    ]);
    let parameters = o(vec![
        ("path", s(path)),
        ("max_entries", n(max_entries)),
        ("max_probe_bytes", n(max_probe_bytes)),
    ]);
    let locations = a(vec![o(vec![("kind", s("artifact-path")), ("path", s(path))])]);
    let limits = a(limitations.iter().map(|item| s(item)).collect());
    let semantic = o(vec![
        ("subject", subject_identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s("inspect_desktop_application")),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", report.clone()),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", locations.clone()),
        ("evidence_links", a(Vec::new())),
    ]);
    let evidence_id = format!("ev_{}", digest_json(&semantic)?);
    Ok(o(vec![
        ("evidence_id", s(&evidence_id)),
        ("evidence_format", n(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s("inspect_desktop_application")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", report),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", a(Vec::new())),
    ]))
}

fn digest_json(value: &Json) -> Result<String, String> { crate::evidence_bundle::digest_json(value) }

fn digest_bytes(bytes: &[u8]) -> Result<String, String> {
    let mut digest = crate::application::incremental_digest::Digest::new();
    digest.update(bytes)?;
    Ok(digest.finish())
}

fn o(fields: Vec<(&str, Json)>) -> Json { crate::obj(fields) }
fn s(value: &str) -> Json { crate::s(value) }
fn a(values: Vec<Json>) -> Json { Arr(values) }
fn n(value: u64) -> Json { Num(value.to_string()) }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }

fn seed_complete(seed: &Json) -> bool {
    let Obj(fields) = seed else {
        return false;
    };
    let kind = match fields.get("kind").and_then(|value| value.text().ok()) {
        Some(text) => text,
        None => return false,
    };
    if !matches!(kind, "node-id" | "route" | "string" | "channel" | "module" | "native-export" | "api") {
        return false;
    }
    if !matches!(fields.get("value"), Some(Str(_))) {
        return false;
    }
    if !matches!(fields.get("match").and_then(|value| value.text().ok()), Some("exact" | "contains")) {
        return false;
    }
    matches!(fields.get("entry_path"), Some(Arr(_)))
}

fn seed_issues() -> Vec<Json> {
    use crate::evidence_bundle::admission::{issue, text_path};
    vec![
        issue(
            text_path(&["seed", "kind"]),
            "invalid_value",
            None,
            Some(Arr(vec![
                s("node-id"),
                s("route"),
                s("string"),
                s("channel"),
                s("module"),
                s("native-export"),
                s("api"),
            ])),
            None,
        ),
        issue(text_path(&["seed", "value"]), "missing_argument", None, Some(s("string")), None),
        issue(text_path(&["seed", "value"]), "invalid_value", None, Some(Arr(vec![s("")])), None),
        issue(text_path(&["seed", "match"]), "invalid_value", None, Some(Arr(vec![s("exact")])), None),
        issue(text_path(&["seed", "entry_path"]), "missing_argument", None, Some(s("array")), None),
    ]
}

fn clean_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix("\\\\?\\").unwrap_or(&text).to_owned()
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

fn u32le(bytes: &[u8], offset: usize) -> Option<u32> { Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?)) }
fn u64le(bytes: &[u8], offset: usize) -> Option<u64> { Some(u64::from_le_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?)) }
fn u32be(bytes: &[u8], offset: usize) -> Option<u32> { Some(u32::from_be_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?)) }
fn u64be(bytes: &[u8], offset: usize) -> Option<u64> { Some(u64::from_be_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?)) }
fn u16le(bytes: &[u8], offset: usize) -> Option<u16> { Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?)) }

fn is_macho(bytes: &[u8]) -> bool {
    let Some(magic) = bytes.get(..4).and_then(|raw| <[u8; 4]>::try_from(raw).ok()) else { return false; };
    matches!(magic, [0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca] | [0xca, 0xfe, 0xba, 0xbf] | [0xbf, 0xba, 0xfe, 0xca])
}

#[cfg(test)]
mod no_active_app_tests {
    use super::{no_active_app, NO_APP};
    use crate::parse;
    use crate::Json::*;

    #[test]
    fn no_active_app_returns_target_unavailable_envelope() {
        let err = no_active_app().expect_err("no_active_app must return Err");
        let value = parse(&err).expect("no_active_app error must be valid JSON");
        let error = value.get("error").expect("error object");
        assert_eq!(error.get("code").ok().and_then(|v| v.text().ok()), Some("target_unavailable"));
        assert_eq!(error.get("category").ok().and_then(|v| v.text().ok()), Some("unavailable"));
        assert!(matches!(error.get("retryable"), Ok(Bool(false))));
        let message = error.get("message").ok().and_then(|v| v.text().ok()).expect("message");
        assert_eq!(message, NO_APP);
        assert!(!message.to_ascii_lowercase().contains("ask the user"));
        let action = error
            .get("remediation")
            .ok()
            .and_then(|remediation| remediation.get("action").ok())
            .and_then(|v| v.text().ok())
            .expect("remediation.action");
        assert_eq!(action, NO_APP);
        assert!(!action.to_ascii_lowercase().contains("ask the user"));
        assert!(!err.to_ascii_lowercase().contains("ask the user"));
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);
