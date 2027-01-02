//! Electron and captured-web inspection tools.
#![allow(dead_code)]

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

#[path = "electron_web/analysis.rs"]
mod analysis;
#[path = "electron_web/cdp.rs"]
mod cdp;
#[path = "electron_web/inspection.rs"]
mod inspection;

pub const TOOLS: &[&str] = &[
    "capture_electron_scenario",
    "inspect_electron_fuses",
    "inspect_electron_page",
    "list_electron_targets",
    "export_web_scripts",
    "recover_javascript_sources",
    "trace_javascript_semantics",
    "trace_web_module_imports",
    "trace_web_source_location",
    "inspect_playwright_trace",
];

const FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const FUSE_NAMES: &[&str] = &[
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
];
const MAX_FUSE_FILE: u64 = 1024 * 1024 * 1024;
const FUSE_CHUNK: usize = 256 * 1024;
const MAX_FUSE_HITS: usize = 32;

pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    use crate::evidence_bundle::admission;
    match tool {
        "inspect_electron_fuses" => inspect_electron_fuses(args),
        "list_electron_targets" => list_electron_targets(args),
        "inspect_electron_page" => inspect_electron_page(args),
        "capture_electron_scenario" => capture_electron_scenario(args),
        "export_web_scripts" => {
            if let Some(capture_path) = admission::arg_text(args, "capture_path") {
                if let Ok(bytes) = fs::read(capture_path) {
                    if std::str::from_utf8(&bytes).is_err() {
                        return Err(admission::analysis_input(
                            "export_web_scripts",
                            vec![admission::issue(
                                admission::text_path(&["capture_path"]),
                                "invalid_format",
                                Some("The encoded data was not valid for encoding utf-8"),
                                None,
                                None,
                            )],
                            None,
                        ));
                    }
                }
            }
            export_web_scripts(args)
        }
        "recover_javascript_sources" => {
            let wakaru_ready = std::env::var_os("REA_WAKARU_COMMAND").is_some_and(|value| {
                let path = Path::new(&value);
                path.is_absolute() && path.is_file()
            });
            if !wakaru_ready {
                let message = "Provide an absolute REA_WAKARU_COMMAND pointing to a Wakaru ^1.13.0 Linux x64 binary (verified with 1.14.0); no tool is installed by REA. See docs/guides/javascript/javascript-recovery.md#install-wakaru.";
                return Err(admission::capability(
                    "recover_javascript_sources",
                    "wakaru",
                    message,
                    message,
                    None,
                ));
            }
            recover_javascript_sources(args)
        }
        "trace_javascript_semantics" => {
            let query = args.get("query").ok();
            let seed_ok = matches!(query.and_then(|value| value.get("seed").ok()), Some(Obj(_)));
            let direction = query.and_then(|value| value.get("direction").ok()).and_then(|value| value.text().ok());
            let direction_ok = matches!(
                direction,
                Some("backward-provenance" | "forward-influence" | "callers" | "ownership")
            );
            if !seed_ok || !direction_ok {
                let mut issues = Vec::new();
                if !seed_ok {
                    issues.push(admission::issue(
                        admission::text_path(&["query", "seed"]),
                        "missing_argument",
                        Some("Invalid input: expected object, received undefined"),
                        Some(crate::s("object")),
                        None,
                    ));
                }
                if !direction_ok {
                    issues.push(admission::issue(
                        admission::text_path(&["query", "direction"]),
                        "invalid_value",
                        Some("Invalid option: expected one of \"backward-provenance\"|\"forward-influence\"|\"callers\"|\"ownership\""),
                        Some(Arr(vec![
                            crate::s("backward-provenance"),
                            crate::s("forward-influence"),
                            crate::s("callers"),
                            crate::s("ownership"),
                        ])),
                        None,
                    ));
                }
                return Err(admission::schema_rejected(
                    "trace_javascript_semantics",
                    "The arguments for MCP tool trace_javascript_semantics do not match its advertised input schema.",
                    issues,
                ));
            }
            trace_javascript_semantics(args)
        }
        "trace_web_module_imports" => {
            if let Some(manifest_path) = admission::arg_text(args, "manifest_path") {
                if let Ok(bytes) = fs::read(manifest_path) {
                    if std::str::from_utf8(&bytes).is_err() {
                        let digest = crate::cdp_client::sha256_hex(&bytes);
                        let message = format!("{manifest_path}: Selected artifact is not valid UTF-8.");
                        let partial = json_obj(vec![
                            ("kind", json_string("web-artifact-acquisition")),
                            ("analysis", json_string("not-performed")),
                            ("files", json_array(vec![json_obj(vec![
                                ("role", json_string("manifest")),
                                ("file", json_obj(vec![
                                    ("path", json_string(manifest_path)),
                                    ("sha256", json_string(&digest)),
                                    ("bytes", json_num(bytes.len())),
                                ])),
                                ("admission", json_string("read")),
                            ])])),
                        ]);
                        return Err(admission::analysis_input(
                            "trace_web_module_imports",
                            vec![admission::issue(
                                admission::text_path(&["manifest_path"]),
                                "invalid_format",
                                Some(&message),
                                None,
                                None,
                            )],
                            Some(partial),
                        ));
                    }
                }
            }
            trace_web_module_imports(args)
        }
        "trace_web_source_location" => {
            if let Ok(source_map) = args.get("source_map") {
                if let Ok(url) = source_map.get("url").and_then(|value| value.text()) {
                    let absolute_http = url
                        .strip_prefix("https://")
                        .or_else(|| url.strip_prefix("http://"))
                        .is_some_and(|rest| !rest.is_empty());
                    if !absolute_http {
                        return Err(admission::analysis_input(
                            "trace_web_source_location",
                            vec![admission::issue(
                                admission::text_path(&["source_map", "url"]),
                                "invalid_format",
                                Some("Expected an absolute source-map URL context. Select its deployment context explicitly; no URL is fetched."),
                                None,
                                None,
                            )],
                            None,
                        ));
                    }
                }
            }
            trace_web_source_location(args)
        }
        "inspect_playwright_trace" => {
            inspect_playwright_trace(args).map_err(|error| {
                if error.contains("Archive contains no Playwright trace or network stream members.") {
                    let path = admission::arg_text(args, "path").unwrap_or("");
                    admission::unsupported_target(
                        "inspect_playwright_trace",
                        path,
                        "Archive contains no Playwright trace or network stream members.",
                        None,
                    )
                } else {
                    error
                }
            })
        }
        _ => Err(format!("unknown tool {tool}")),
    }
}

fn object(value: &Json) -> std::result::Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(fields) => Ok(fields),
        _ => Err("Expected object".into()),
    }
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn required_text(value: &Json, key: &str) -> std::result::Result<String, String> {
    let text = value.get(key)?.text()?;
    if text.is_empty() {
        return Err(format!("{key} must not be empty"));
    }
    if text.contains('\0') {
        return Err(format!("{key} must not contain NUL"));
    }
    Ok(text.to_string())
}

fn optional_text(value: &Json, key: &str) -> std::result::Result<Option<String>, String> {
    match get(value, key) {
        Null => Ok(None),
        Str(text) if !text.is_empty() && !text.contains('\0') => Ok(Some(text.clone())),
        Str(_) => Err(format!("{key} must be non-empty and contain no NUL")),
        _ => Err(format!("{key} must be text")),
    }
}

fn required_object<'a>(value: &'a Json, key: &str) -> std::result::Result<&'a Json, String> {
    let selected = value.get(key)?;
    object(selected)?;
    Ok(selected)
}

fn strict_keys(value: &Json, required: &[&str], optional: &[&str]) -> std::result::Result<(), String> {
    let fields = object(value)?;
    for key in required {
        if !fields.contains_key(*key) {
            return Err(format!("Missing {key}"));
        }
    }
    for key in fields.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(format!("Unrecognized key: {key}"));
        }
    }
    Ok(())
}

fn absolute_path(value: &Json, key: &str) -> std::result::Result<String, String> {
    let text = required_text(value, key)?;
    let windows_absolute = text.as_bytes().get(1) == Some(&b':')
        && matches!(text.as_bytes().get(2), Some(b'\\' | b'/'));
    if !Path::new(&text).is_absolute() && !windows_absolute && !text.starts_with("\\\\") {
        return Err(format!("{key} must be an absolute local path"));
    }
    Ok(text)
}

fn json_string(value: &str) -> Json {
    Str(value.to_string())
}

fn json_num(value: impl ToString) -> Json {
    Num(value.to_string())
}

fn json_obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn json_array(values: Vec<Json>) -> Json {
    Arr(values)
}

fn display_local_path(path: &Path) -> String {
    let resolved = path.to_string_lossy();
    if let Some(rest) = resolved.strip_prefix("\\\\?\\UNC\\") { return format!("\\\\{rest}"); }
    resolved.strip_prefix("\\\\?\\").unwrap_or(&resolved).to_string()
}

fn pretty_json(value: &Json) -> String {
    let compact = value.string();
    let bytes = compact.as_bytes();
    let mut index = 0usize;
    let mut out = String::new();
    let mut depth = 0i32;
    let indent = |out: &mut String, depth: i32| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    while index < bytes.len() {
        match bytes[index] {
            b'{' | b'[' => {
                let close = if bytes[index] == b'{' { b'}' } else { b']' };
                if bytes.get(index + 1) == Some(&close) {
                    out.push(bytes[index] as char);
                    out.push(close as char);
                    index += 2;
                } else {
                    out.push(bytes[index] as char);
                    depth += 1;
                    indent(&mut out, depth);
                    index += 1;
                }
            }
            b'}' | b']' => {
                depth -= 1;
                indent(&mut out, depth);
                out.push(bytes[index] as char);
                index += 1;
            }
            b',' => {
                out.push(',');
                indent(&mut out, depth);
                index += 1;
            }
            b':' => {
                out.push_str(": ");
                index += 1;
            }
            b'"' => {
                let start = index;
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == b'\\' {
                        index += 2;
                        continue;
                    }
                    if bytes[index] == b'"' {
                        index += 1;
                        break;
                    }
                    index += 1;
                }
                out.push_str(&compact[start..index]);
            }
            other => {
                out.push(other as char);
                index += 1;
            }
        }
    }
    out
}

fn manifest_completeness(value: &Json) -> Json {
    if get(value, "dropped_events") != &Null {
        let excluded = match get(value, "excluded") {
            Arr(items) => items.iter().map(|item| json_obj(vec![
                ("section", get(item, "section").clone()),
                ("reason", get(item, "reason").clone()),
                ("count", get(item, "count").clone()),
            ])).collect(),
            _ => Vec::new(),
        };
        // The named blocker behind each exclusion travels with the manifest,
        // so an exclusion recorded in the durable artifact still names the
        // gate that stopped it.
        let excluded_blockers = match get(value, "excluded_blockers") {
            Arr(items) => items.iter().map(|item| json_obj(vec![
                ("section", get(item, "section").clone()),
                ("reason", get(item, "reason").clone()),
                ("blocker", get(item, "blocker").clone()),
                ("detail", get(item, "detail").clone()),
                ("count", get(item, "count").clone()),
            ])).collect(),
            _ => Vec::new(),
        };
        let dropped = get(value, "dropped_events");
        return json_obj(vec![
            ("status", get(value, "status").clone()),
            ("conditions", get(value, "conditions").clone()),
            ("policy_filtered_sections", get(value, "policy_filtered_sections").clone()),
            ("attach_limited_sections", get(value, "attach_limited_sections").clone()),
            ("truncated_sections", get(value, "truncated_sections").clone()),
            ("unavailable_sections", get(value, "unavailable_sections").clone()),
            ("excluded", json_array(excluded)),
            ("excluded_blockers", json_array(excluded_blockers)),
            ("dropped_events", json_obj(vec![
                ("scripts", get(dropped, "scripts").clone()),
                ("network_requests", get(dropped, "network_requests").clone()),
                ("console_events", get(dropped, "console_events").clone()),
                ("websocket_connections", get(dropped, "websocket_connections").clone()),
                ("websocket_frames", get(dropped, "websocket_frames").clone()),
                ("webmcp_tools", get(dropped, "webmcp_tools").clone()),
                ("timeline_events", get(dropped, "timeline_events").clone()),
                ("total", get(dropped, "total").clone()),
            ])),
        ]);
    }
    json_obj(vec![
        ("status", get(value, "status").clone()),
        ("equality_eligible", get(value, "equality_eligible").clone()),
        ("missing_sections", get(value, "missing_sections").clone()),
        ("truncated_sections", get(value, "truncated_sections").clone()),
    ])
}

fn published_script_evidence(parameters: Json, facts: Json, limitations: Vec<String>) -> Json {
    let capture_path = get(&parameters, "capture_path").text().unwrap_or("").to_string();
    let digest = match get(&facts, "capture_sha256").text() {
        Ok(text) => text.to_string(),
        Err(_) => fs::read(&capture_path).map(|bytes| crate::cdp_client::sha256_hex(&bytes)).unwrap_or_default(),
    };
    let name = Path::new(&capture_path).file_name().and_then(|item| item.to_str()).unwrap_or("").to_string();
    let identity = json_obj(vec![
        ("kind", json_string("file")),
        ("sha256", json_string(&digest)),
        ("selection", Null),
        ("format", json_string("file")),
        ("architecture", Null),
    ]);
    let subject = json_obj(vec![
        ("identity", identity),
        ("name", if name.is_empty() { Null } else { json_string(&name) }),
        ("local_path", json_string(&capture_path)),
    ]);
    let provider = json_obj(vec![
        ("id", json_string("rea-web-script-export")),
        ("name", json_string("REA captured script export")),
        ("version", json_string("1")),
    ]);
    let manifest_path = get(get(&facts, "manifest"), "path").text().unwrap_or("").to_string();
    let locations = if manifest_path.is_empty() {
        json_array(Vec::new())
    } else {
        json_array(vec![json_obj(vec![("kind", json_string("artifact-path")), ("path", json_string(&manifest_path))])])
    };
    let evidence_links = match get(&facts, "source_evidence_id") {
        Str(text) if !text.is_empty() => json_array(vec![json_string(text)]),
        _ => json_array(Vec::new()),
    };
    let limits = json_array(limitations.into_iter().map(|item| json_string(&item)).collect());
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every
    // verifier of the record on one derivation.
    crate::evidence_bundle::seal_evidence_record(json_obj(vec![
        ("evidence_format", json_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", json_string("rea.web-script-export")),
        ("operation", json_string("export_web_scripts")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", facts),
        ("confidence", json_string("derived")),
        ("authority", json_string("historical-reference")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", evidence_links),
    ]))
}

fn envelope(operation: &str, parameters: Json, normalized_result: Json, limitations: Vec<String>, unknowns: Vec<String>) -> Json {
    let mut facts = normalized_result;
    if !unknowns.is_empty() {
        if let Obj(fields) = &mut facts {
            fields.insert("unknowns".into(), json_array(unknowns.into_iter().map(|item| json_string(&item)).collect()));
        }
    }
    if operation == "export_web_scripts" {
        return published_script_evidence(parameters, facts, limitations);
    }
    let subject = json_obj(vec![
        ("identity", json_obj(vec![("kind", json_string("unknown")), ("reason", json_string("not-observed"))])),
        ("name", Null),
        ("local_path", Null),
    ]);
    let provider = match operation {
        "inspect_electron_fuses" => json_obj(vec![
            ("id", json_string("electron-fuses")),
            ("name", json_string("REA Electron fuse reader")),
            ("version", json_string("1")),
        ]),
        "list_electron_targets" | "inspect_electron_page" => json_obj(vec![
            ("id", json_string("rea-cdp-electron")),
            ("name", json_string("REA Electron file-page CDP observation provider")),
            ("version", json_string("1")),
        ]),
        "capture_electron_scenario" => json_obj(vec![
            ("id", json_string("rea-electron-scenario-native")),
            ("name", json_string("REA native Electron scenario capture provider")),
            ("version", json_string("1")),
        ]),
        _ => json_obj(vec![
            ("id", json_string("rea-electron-web-native")),
            ("name", json_string("REA native Electron and web analysis provider")),
            ("version", json_string("1")),
        ]),
    };
    let predicate = match operation {
        "list_electron_targets" => "rea.electron-target-list",
        "inspect_electron_page" => "rea.electron-page-inspection",
        _ => "rea.analysis",
    };
    let browser = get(&facts, "browser");
    let environment = if matches!(operation, "list_electron_targets" | "inspect_electron_page") {
        let product = get(browser, "product").text().unwrap_or("browser");
        let revision = get(browser, "revision").text().unwrap_or("unknown");
        json_obj(vec![
            ("id", json_string(&format!("{product}@{revision}"))),
            ("platform", json_string("unknown")),
            ("architecture", json_string("unknown")),
            ("isolation", json_string("none")),
        ])
    } else {
        json_obj(vec![
            ("id", json_string("local")),
            ("platform", json_string(std::env::consts::OS)),
            ("architecture", json_string(std::env::consts::ARCH)),
            ("isolation", json_string("process")),
        ])
    };
    let limits = json_array(limitations.into_iter().map(|item| json_string(&item)).collect());
    let locations = json_array(Vec::new());
    let evidence_links = json_array(Vec::new());
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every
    // verifier of the record on one derivation.
    crate::evidence_bundle::seal_evidence_record(json_obj(vec![
        ("evidence_format", json_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", json_string(predicate)),
        ("operation", json_string(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", facts),
        ("confidence", json_string("observed")),
        ("authority", json_string(if matches!(operation, "list_electron_targets" | "inspect_electron_page") { "external-service" } else if operation == "capture_electron_scenario" { "controlled-replay" } else { "shipped-artifact" })),
        ("environment", environment),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", evidence_links),
    ]))
}

fn inspect_electron_fuses(args: &Json) -> std::result::Result<Json, String> {
    strict_keys(args, &["path"], &[])?;
    let selected = absolute_path(args, "path")?;
    let (resolved, mut file) = resolve_fuse_file(&selected)?;
    let metadata = file.metadata().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("inspect_electron_fuses: Expected a regular file: {resolved}"));
    }
    if metadata.len() > MAX_FUSE_FILE {
        return Err(format!("inspect_electron_fuses: Selected artifact exceeds {MAX_FUSE_FILE} bytes: {resolved}"));
    }
    let size = metadata.len();
    let (format, slices) = identify_fuse_container(&mut file, size, &resolved)?;
    let (digest, slices) = scan_fuse_slices(&mut file, size, &slices)?;
    let (implications, mut limitations) = describe_fuses(&slices, &format);
    limitations.push(format!(
        "The selected file is admitted as one regular file of at most 1 GiB. Sentinel search uses {FUSE_CHUNK}-byte windows, and each slice keeps at most {MAX_FUSE_HITS} sentinels."
    ));
    let report = json_obj(vec![
        (
            "artifact",
            json_obj(vec![
                ("selected_path", json_string(&selected)),
                ("resolved_path", json_string(&resolved)),
                ("sha256", json_string(&digest)),
                ("bytes", json_num(size)),
                ("format", json_string(&format)),
            ]),
        ),
        ("slices", json_array(slices)),
        ("runtime_implications", json_array(implications)),
        ("limitations", json_array(limitations.iter().map(|item| json_string(item)).collect())),
    ]);
    Ok(envelope(
        "inspect_electron_fuses",
        json_obj(vec![("path", json_string(&selected))]),
        report,
        limitations,
        Vec::new(),
    ))
}

fn resolve_fuse_file(selected: &str) -> std::result::Result<(String, File), String> {
    let path = Path::new(selected);
    let metadata = fs::symlink_metadata(path).map_err(|error| format!("inspect_electron_fuses: Cannot inspect {selected}: {error}"))?;
    if metadata.is_dir() {
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
        let framework = if name.ends_with(".app") {
            path.join("Contents").join("Frameworks").join("Electron Framework.framework")
        } else if name == "Electron Framework.framework" {
            path.to_path_buf()
        } else {
            return Err(format!("inspect_electron_fuses: Expected an Electron .app bundle, Electron Framework directory, or executable file: {selected}"));
        };
        let candidates = [
            framework.join("Electron Framework"),
            framework.join("Versions").join("Current").join("Electron Framework"),
            framework.join("Versions").join("A").join("Electron Framework"),
        ];
        for candidate in candidates {
            if candidate.exists() {
                let canonical = candidate.canonicalize().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
                let canonical_framework = framework.canonicalize().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
                if !canonical.starts_with(&canonical_framework) {
                    return Err(format!("inspect_electron_fuses: Framework symlink escapes the selected bundle: {selected}"));
                }
                let file = File::open(&canonical).map_err(|error| format!("inspect_electron_fuses: {error}"))?;
                return Ok((canonical.to_string_lossy().into_owned(), file));
            }
        }
        return Err(format!("inspect_electron_fuses: Electron Framework binary was not found inside {selected}."));
    }
    if metadata.file_type().is_symlink() {
        let framework = path.ancestors().find(|part| part.file_name().and_then(|value| value.to_str()) == Some("Electron Framework.framework"));
        let Some(framework) = framework else {
            return Err(format!("inspect_electron_fuses: Expected a regular file without a symlink: {selected}"));
        };
        let root = framework.canonicalize().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
        let canonical = path.canonicalize().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
        if !canonical.starts_with(root) {
            return Err(format!("inspect_electron_fuses: Framework symlink escapes the selected bundle: {selected}"));
        }
        let file = File::open(&canonical).map_err(|error| format!("inspect_electron_fuses: {error}"))?;
        return Ok((canonical.to_string_lossy().into_owned(), file));
    }
    if !metadata.is_file() {
        return Err(format!("inspect_electron_fuses: Expected a regular file or Electron app bundle: {selected}"));
    }
    let resolved = path.canonicalize().map_err(|error| format!("inspect_electron_fuses: {error}"))?;
    let file = File::open(&resolved).map_err(|error| format!("inspect_electron_fuses: {error}"))?;
    Ok((resolved.to_string_lossy().into_owned(), file))
}

#[derive(Clone)]
struct FuseSlice {
    offset: u64,
    size: u64,
    architecture: Option<String>,
}

fn read_range(file: &mut File, offset: u64, size: usize) -> std::result::Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(offset)).map_err(|error| format!("artifact seek failed: {error}"))?;
    let mut bytes = vec![0u8; size];
    file.read_exact(&mut bytes).map_err(|error| format!("artifact read failed: {error}"))?;
    Ok(bytes)
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}

fn macho_layout(magic: &[u8]) -> Option<(bool, bool)> {
    match magic.get(..4)? {
        [0xce, 0xfa, 0xed, 0xfe] => Some((true, false)),
        [0xfe, 0xed, 0xfa, 0xce] => Some((false, false)),
        [0xcf, 0xfa, 0xed, 0xfe] => Some((true, true)),
        [0xfe, 0xed, 0xfa, 0xcf] => Some((false, true)),
        _ => None,
    }
}

fn macho_architecture(cpu: u32) -> Option<String> {
    match cpu {
        7 => Some("i386".into()),
        0x0100_0007 => Some("x86_64".into()),
        12 => Some("arm".into()),
        0x0100_000c => Some("arm64".into()),
        18 => Some("ppc".into()),
        0x0100_0012 => Some("ppc64".into()),
        _ => None,
    }
}

fn identify_fuse_container(file: &mut File, size: u64, path: &str) -> std::result::Result<(String, Vec<FuseSlice>), String> {
    let head = read_range(file, 0, (size.min(64)) as usize)?;
    if let Some((little, _is64)) = macho_layout(&head) {
        let cpu = read_u32(&head, 4, little).ok_or_else(|| format!("Malformed Mach-O header: {path}"))?;
        let header_len = if _is64 { 32 } else { 28 };
        if size < header_len {
            return Err(format!("Malformed Mach-O header: {path}"));
        }
        return Ok(("mach-o".into(), vec![FuseSlice { offset: 0, size, architecture: macho_architecture(cpu) }]));
    }
    if head.starts_with(b"\x7fELF") {
        if head.len() < 20 || !matches!(head[4], 1 | 2) || !matches!(head[5], 1 | 2) {
            return Err(format!("Malformed ELF header: {path}"));
        }
        let machine = read_u16(&head, 18, head[5] == 1).unwrap_or(0);
        let architecture = match machine {
            3 => Some("i386".into()),
            62 => Some("x86_64".into()),
            40 => Some("arm".into()),
            183 => Some("arm64".into()),
            243 => Some("riscv64".into()),
            _ => None,
        };
        return Ok(("elf".into(), vec![FuseSlice { offset: 0, size, architecture }]));
    }
    if head.len() >= 8 && (head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || head.starts_with(&[0xca, 0xfe, 0xba, 0xbf]) || head.starts_with(&[0xbe, 0xba, 0xfe, 0xca]) || head.starts_with(&[0xbf, 0xba, 0xfe, 0xca])) {
        let (little, is64, record) = match &head[..4] {
            [0xca, 0xfe, 0xba, 0xbe] => (false, false, 20usize),
            [0xbe, 0xba, 0xfe, 0xca] => (true, false, 20usize),
            [0xca, 0xfe, 0xba, 0xbf] => (false, true, 32usize),
            _ => (true, true, 32usize),
        };
        let count = read_u32(&head, 4, little).ok_or_else(|| format!("Malformed universal Mach-O header: {path}"))? as usize;
        let table_bytes = count.checked_mul(record).ok_or("Universal Mach-O slice table overflow")?;
        if 8usize.checked_add(table_bytes).is_none_or(|end| end as u64 > size) {
            return Err(format!("Malformed universal Mach-O slice table: {path}"));
        }
        let table = read_range(file, 8, table_bytes)?;
        let mut slices = Vec::with_capacity(count);
        for index in 0..count {
            let at = index * record;
            let cpu = read_u32(&table, at, little).ok_or("Malformed universal Mach-O CPU field")?;
            let (offset, length) = if is64 {
                (read_u64(&table, at + 8, little), read_u64(&table, at + 16, little))
            } else {
                (read_u32(&table, at + 8, little).map(u64::from), read_u32(&table, at + 12, little).map(u64::from))
            };
            let offset = offset.ok_or("Malformed universal Mach-O slice offset")?;
            let length = length.ok_or("Malformed universal Mach-O slice size")?;
            if offset.checked_add(length).is_none_or(|end| end > size) {
                return Err(format!("Universal Mach-O slice {index} extends outside the file"));
            }
            slices.push(FuseSlice { offset, size: length, architecture: macho_architecture(cpu) });
        }
        return Ok(("mach-o-universal".into(), slices));
    }
    if head.starts_with(b"MZ") && size >= 64 {
        let pe_offset = read_u32(&head, 0x3c, true).unwrap_or(u32::MAX) as u64;
        if pe_offset >= 64 && pe_offset <= 1024 * 1024 && pe_offset.checked_add(24).is_some_and(|end| end <= size) {
            let header = read_range(file, pe_offset, 24)?;
            if &header[..4] == b"PE\0\0" {
                let machine = u16::from_le_bytes([header[4], header[5]]);
                let architecture = match machine {
                    0x014c => Some("i386".into()),
                    0x8664 => Some("x86_64".into()),
                    0x01c0 | 0x01c4 => Some("arm".into()),
                    0xaa64 | 0xa641 | 0xa64e => Some("arm64".into()),
                    _ => None,
                };
                return Ok(("pe".into(), vec![FuseSlice { offset: 0, size, architecture }]));
            }
        }
    }
    Err(format!("Selected artifact {path} does not contain a Mach-O, ELF, or PE container."))
}

#[derive(Clone)]
struct FuseHitState {
    slice: FuseSlice,
    carry: Vec<u8>,
    hits: Vec<u64>,
}

fn scan_fuse_slices(file: &mut File, size: u64, ranges: &[FuseSlice]) -> std::result::Result<(String, Vec<Json>), String> {
    let mut states: Vec<FuseHitState> = ranges.iter().cloned().map(|slice| FuseHitState { slice, carry: Vec::new(), hits: Vec::new() }).collect();
    let mut digest = crate::application::incremental_digest::Digest::new();
    file.seek(SeekFrom::Start(0)).map_err(|error| format!("artifact seek failed: {error}"))?;
    let mut position = 0u64;
    let mut buffer = vec![0u8; FUSE_CHUNK];
    while position < size {
        let wanted = ((size - position) as usize).min(buffer.len());
        let count = file.read(&mut buffer[..wanted]).map_err(|error| format!("artifact read failed: {error}"))?;
        if count == 0 {
            return Err("Selected artifact changed while it was being read".into());
        }
        let part = &buffer[..count];
        digest.update(part)?;
        let end = position + count as u64;
        for (state_index, state) in states.iter_mut().enumerate() {
            let slice_end = state.slice.offset.saturating_add(state.slice.size);
            let start = position.max(state.slice.offset);
            let overlap_end = end.min(slice_end);
            if start >= overlap_end { continue; }
            let piece = &part[(start - position) as usize..(overlap_end - position) as usize];
            let carry_len = state.carry.len();
            let mut window = Vec::with_capacity(carry_len + piece.len());
            window.extend_from_slice(&state.carry);
            window.extend_from_slice(piece);
            let window_start = start.saturating_sub(carry_len as u64);
            if window.len() >= FUSE_SENTINEL.len() {
                for offset in 0..=window.len() - FUSE_SENTINEL.len() {
                    if window[offset] == FUSE_SENTINEL[0] && window[offset..].starts_with(FUSE_SENTINEL) {
                        let hit = window_start + offset as u64;
                        if !state.hits.contains(&hit) {
                            if state.hits.len() >= MAX_FUSE_HITS {
                                return Err(format!("Slice {state_index} contains more than {MAX_FUSE_HITS} Electron fuse sentinels."));
                            }
                            state.hits.push(hit);
                        }
                    }
                }
            }
            let keep = FUSE_SENTINEL.len() - 1;
            state.carry = if window.len() <= keep { window } else { window[window.len() - keep..].to_vec() };
        }
        position = end;
    }
    let hash = digest.finish();
    let mut reported = Vec::new();
    for (index, state) in states.iter().enumerate() {
        let end = state.slice.offset.saturating_add(state.slice.size);
        let sentinels = state.hits.iter().map(|offset| parse_fuse_wire(file, *offset, end)).collect::<std::result::Result<Vec<_>, _>>()?;
        let mut fields = vec![
            ("index", json_num(index)),
            ("file_offset", json_num(state.slice.offset)),
            ("size", json_num(state.slice.size)),
            ("architecture", state.slice.architecture.as_deref().map(json_string).unwrap_or(Null)),
            ("sentinel_count", json_num(sentinels.len())),
            ("sentinels", json_array(sentinels)),
        ];
        reported.push(json_obj(std::mem::take(&mut fields)));
    }
    Ok((hash, reported))
}

fn parse_fuse_wire(file: &mut File, offset: u64, slice_end: u64) -> std::result::Result<Json, String> {
    let wire_start = offset.saturating_add(FUSE_SENTINEL.len() as u64);
    let available = slice_end.saturating_sub(wire_start);
    let (version, declared, bytes) = if available == 0 {
        (None, None, Vec::new())
    } else if available == 1 {
        let head = read_range(file, wire_start, 1)?;
        (head.first().copied(), None, Vec::new())
    } else {
        let head = read_range(file, wire_start, 2)?;
        let declared = head[1] as usize;
        let count = declared.min(available.saturating_sub(2) as usize);
        (Some(head[0]), Some(head[1]), if count == 0 { Vec::new() } else { read_range(file, wire_start + 2, count)? })
    };
    let fuses = bytes.iter().enumerate().map(|(index, byte)| {
        let name = if version == Some(1) { FUSE_NAMES.get(index).map(|value| json_string(value)).unwrap_or(Null) } else { Null };
        let state = match byte { 0x30 => "disabled", 0x31 => "enabled", 0x72 => "removed", _ => "unknown" };
        json_obj(vec![
            ("index", json_num(index)),
            ("name", name),
            ("state", json_string(state)),
            ("raw_byte", json_num(*byte)),
        ])
    }).collect();
    let complete = declared.is_some_and(|value| bytes.len() == value as usize);
    Ok(json_obj(vec![
        ("sentinel_offset", json_num(offset)),
        ("wire_version", version.map(json_num).unwrap_or(Null)),
        ("declared_length", declared.map(json_num).unwrap_or(Null)),
        ("fuses", json_array(fuses)),
        ("complete", Bool(complete)),
    ]))
}

fn describe_fuses(slices: &[Json], format: &str) -> (Vec<Json>, Vec<String>) {
    let mut implications = Vec::new();
    let mut limitations = vec![
        "Fuse state does not prove the application enables Inspector through other means, such as app.commandLine or a remote-debugging switch in application code.".to_string(),
        "A missing sentinel means fuse state is unknown, not that every fuse is disabled.".to_string(),
    ];
    for (slice_index, slice) in slices.iter().enumerate() {
        let offset = number_u64(get(slice, "file_offset")).unwrap_or(0);
        let count = number_u64(get(slice, "sentinel_count")).unwrap_or(0) as usize;
        let sentinel_items = get(slice, "sentinels").array().map(Vec::as_slice).unwrap_or(&[]);
        if count == 0 {
            limitations.push(format!("Slice {slice_index} at file offset {offset} contains no Electron fuse sentinel; fuse state for that slice is unknown, not disabled."));
        } else if count > 1 {
            limitations.push(format!("Slice {slice_index} at file offset {offset} contains {count} Electron fuse sentinels; every sentinel is reported and none is selected."));
        }
        for sentinel in sentinel_items {
            let sentinel_offset = number_u64(get(sentinel, "sentinel_offset")).unwrap_or(0);
            if get(sentinel, "complete") == &Bool(false) {
                limitations.push(format!("Electron fuse wire at file offset {sentinel_offset} is truncated; fuse bytes past the slice stay unknown."));
            }
            let version = number_u64(get(sentinel, "wire_version"));
            let Some(version) = version else { continue };
            if version != 1 {
                limitations.push(format!("Electron fuse wire at file offset {sentinel_offset} uses wire version {version}; version 1 is the only pinned name table, so runtime implications for this wire are unknown."));
                continue;
            }
            for (subject, index, enabled, inactive) in [
                ("node_cli_inspect_arguments", 3usize, "honored", "not_honored"),
                ("electron_run_as_node", 0usize, "honored", "not_honored"),
                ("embedded_asar_integrity_validation", 4usize, "enforced", "not_enforced"),
                ("only_load_app_from_asar", 5usize, "restricted_to_app_asar", "not_restricted_to_app_asar"),
            ] {
                let fuses = get(sentinel, "fuses").array().map(Vec::as_slice).unwrap_or(&[]);
                let fuse = fuses.iter().find(|item| number_u64(get(item, "index")) == Some(index as u64));
                let Some(fuse) = fuse else {
                    limitations.push(format!("Electron fuse wire at file offset {sentinel_offset} does not include fuse index {index}; that runtime implication is unknown."));
                    continue;
                };
                let integrity_unknown = subject == "embedded_asar_integrity_validation" && !matches!(format, "mach-o" | "mach-o-universal" | "pe");
                if integrity_unknown {
                    limitations.push(format!("Electron compiles embedded ASAR integrity validation only on macOS and Windows; the observed fuse byte at file offset {sentinel_offset} does not establish enforcement."));
                }
                let outcome = if integrity_unknown || get(fuse, "state") == &Str("unknown".into()) {
                    "unknown"
                } else if get(fuse, "state") == &Str("enabled".into()) {
                    enabled
                } else {
                    inactive
                };
                implications.push(json_obj(vec![
                    ("relationship", json_string("derivation")),
                    ("slice_index", json_num(slice_index)),
                    ("sentinel_offset", json_num(sentinel_offset)),
                    ("subject", json_string(subject)),
                    ("fuse_index", json_num(index)),
                    ("outcome", json_string(outcome)),
                ]));
            }
        }
    }
    (implications, limitations)
}

fn number_u64(value: &Json) -> Option<u64> {
    match value { Num(raw) | Str(raw) => raw.parse().ok(), _ => None }
}

fn node_cli_inspection_disabled(path: &str) -> bool {
    let Ok((resolved, mut file)) = resolve_fuse_file(path) else { return false };
    let Ok(metadata) = file.metadata() else { return false };
    if !metadata.is_file() || metadata.len() > MAX_FUSE_FILE { return false; }
    let size = metadata.len();
    let Ok((_format, ranges)) = identify_fuse_container(&mut file, size, &resolved) else { return false };
    let Ok((_digest, slices)) = scan_fuse_slices(&mut file, size, &ranges) else { return false };
    let host_architecture = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        "x86" => "i386",
        "arm" => "arm",
        other => other,
    };
    let slice = slices.iter().find(|slice| get(slice, "architecture").text().ok() == Some(host_architecture))
        .or_else(|| slices.first());
    let Some(slice) = slice else { return false };
    get(slice, "sentinels").array().is_ok_and(|sentinels| sentinels.iter().any(|sentinel| {
        number_u64(get(sentinel, "wire_version")) == Some(1)
            && get(sentinel, "fuses").array().is_ok_and(|fuses| fuses.iter().any(|fuse| {
                (number_u64(get(fuse, "index")) == Some(3)
                    || get(fuse, "name").text().ok() == Some("EnableNodeCliInspectArguments"))
                    && matches!(get(fuse, "state").text(), Ok("disabled" | "removed"))
            }))
    }))
}

fn unsupported_target_error(path: &str, reason: &str) -> String {
    json_obj(vec![("error", json_obj(vec![
        ("code", json_string("unsupported_target")),
        ("category", json_string("unsupported_target")),
        ("message", json_string(&format!("Unsupported target for capture_electron_scenario at {path}: {reason}"))),
        ("retryable", Bool(false)),
        ("remediation", json_obj(vec![("action", json_string("Use passive CDP observation tools (inspect_electron_page), or launch active capture against an Electron development build or a stock Electron runtime with the extracted app."))])),
        ("details", json_obj(vec![
            ("operation", json_string("capture_electron_scenario")),
            ("path", json_string(path)),
            ("reason", json_string(reason)),
        ])),
    ]))]).string()
}

fn list_electron_targets(args: &Json) -> std::result::Result<Json, String> {
    inspection::list_electron_targets(args)
}

fn inspect_electron_page(args: &Json) -> std::result::Result<Json, String> {
    inspection::inspect_electron_page(args)
}

fn capture_electron_scenario(args: &Json) -> std::result::Result<Json, String> {
    cdp::capture_electron_scenario(args)
}

fn export_web_scripts(args: &Json) -> std::result::Result<Json, String> {
    strict_keys(args, &["capture_path", "output_directory"], &[])?;
    let capture_path = absolute_path(args, "capture_path")?;
    let output_directory = absolute_path(args, "output_directory")?;
    let capture_bytes = fs::read(&capture_path).map_err(|error| format!("export_web_scripts: Cannot read {capture_path}: {error}"))?;
    let capture_text = std::str::from_utf8(&capture_bytes).map_err(|_| format!("export_web_scripts: selected capture is not valid UTF-8: {capture_path}"))?;
    let capture = crate::cdp_client::parse_json(capture_text).map_err(|error| format!("export_web_scripts: {error}"))?;
    if !Path::new(&output_directory).parent().is_some_and(Path::exists) {
        return Err(format!("export_web_scripts: output_directory parent does not exist: {output_directory}"));
    }
    if Path::new(&output_directory).exists() {
        return Err(format!("export_web_scripts: output_directory must not already exist: {output_directory}"));
    }
    let (operation, normalized) = selected_capture(&capture)?;
    let source_evidence_id = match get(&capture, "evidence_id") { Null => Null, value => value.clone() };
    match operation.as_str() {
        "inspect_web_page" | "capture_browser_scenario" | "inspect_electron_page" | "capture_electron_scenario" => export_page_capture(&capture_path, &output_directory, &capture_bytes, normalized, &operation, source_evidence_id),
        _ => return Err("export_web_scripts: capture is not a supported page inspection or scenario capture record".into()),
    }
}

fn selected_capture(capture: &Json) -> std::result::Result<(String, &Json), String> {
    if !matches!(get(capture, "normalized_result"), Null) {
        let normalized = get(capture, "normalized_result");
        let semantic_names = [
            "provider", "analysis_profile", "predicate_type", "operation", "parameters",
            "raw_result", "normalized_result", "confidence", "authority", "environment",
            "limitations", "relationship_coverage", "locations", "evidence_links",
        ];
        let subject = get(capture, "subject");
        let identity = get(subject, "identity");
        let capture_fields = object(capture)?;
        let subject_fields = object(subject)?;
        if identity == &Null || !subject_fields.contains_key("identity") || semantic_names.iter().any(|name| !capture_fields.contains_key(*name)) {
            return Err("export_web_scripts: capture does not contain a complete Evidence record".into());
        }
        // The identifier is the canonical digest of the record's own semantic
        // fields, the same derivation that sealed the record that published
        // it. The verifier cannot read back a record whose identifier the
        // producer's own derivation would not produce.
        let expected = crate::evidence_bundle::evidence_id(capture);
        if get(capture, "evidence_id").text().ok() != Some(expected.as_str()) {
            return Err("export_web_scripts: capture evidence identity does not authenticate its semantic record".into());
        }
        let operation = required_text(capture, "operation")?;
        if get(normalized, "scripts") != &Null && get(normalized, "target") != &Null
            && matches!(operation.as_str(), "inspect_web_page" | "inspect_electron_page") {
            return Ok((operation, normalized));
        }
        if get(normalized, "scripts") != &Null && get(normalized, "actions") != &Null
            && matches!(operation.as_str(), "capture_browser_scenario" | "capture_electron_scenario") {
            return Ok((operation, normalized));
        }
        return Err("export_web_scripts: authenticated capture does not retain page or scenario script sources".into());
    }
    if get(capture, "scripts") != &Null && get(capture, "target") != &Null {
        return Ok(("inspect_web_page".into(), capture));
    }
    if get(capture, "events") != &Null && get(capture, "completeness") != &Null {
        return Ok(("capture_browser_scenario".into(), capture));
    }
    Err("Expected a valid page inspection or scenario capture with retained script sources or response bytes".into())
}

fn validate_page_capture(normalized: &Json) -> std::result::Result<&[Json], String> {
    let scripts = required_object(normalized, "scripts")?;
    let items = scripts.get("items")?.array()?;
    for item in items {
        let _ = required_text(item, "script_key")?;
        if script_url(item).is_none() { return Err("Captured script has no reported URL".into()); }
        let source = required_object(item, "source")?;
        if get(source, "included") == &Bool(true) {
            let artifact = required_object(source, "artifact")?;
            let _ = string_field(artifact, "text")?;
            let _ = required_text(artifact, "sha256")?;
        }
    }
    Ok(items)
}

/// The URL one captured script was reported under.
///
/// A web page capture reports the script's URL as `url`. An Electron page
/// capture reports the same fact as `reported_url`, because the Electron
/// observation records the URL the debugger reported for the script
/// separately from the local path the script was authorized through. Both
/// name the script, so the export route reads whichever one the capture
/// carries.
fn script_url(script: &Json) -> Option<&str> {
    for key in ["url", "reported_url"] {
        if let Ok(text) = script.get(key).and_then(|value| value.text()) {
            if !text.is_empty() { return Some(text); }
        }
    }
    None
}

fn string_field<'a>(value: &'a Json, key: &str) -> std::result::Result<&'a str, String> {
    value.get(key)?.text()
}

fn isolated_script_path(source: &Json, index: usize) -> String {
    let digest = crate::cdp_client::sha256_hex(source.string().as_bytes());
    format!("isolated/source-{}-{digest}.js", index + 1)
}

fn portable_url_script(url: &str) -> std::result::Result<(String, String), String> {
    let (scheme, rest) = url.split_once("://").ok_or("Source has no absolute HTTP URL (for example an inline script).")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" { return Err("Source URL scheme has no local module layout mapping.".into()); }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') { return Err("URL credentials cannot select a canonical local module.".into()); }
    let origin = format!("{scheme}://{}", authority.to_ascii_lowercase());
    let suffix = &rest[end..];
    if suffix.contains('?') || suffix.contains('#') { return Err("URL query or fragment cannot select a canonical local module.".into()); }
    let path = if suffix.is_empty() { "/" } else { suffix };
    if !path.to_ascii_lowercase().ends_with(".js") && !path.to_ascii_lowercase().ends_with(".mjs") && !path.to_ascii_lowercase().ends_with(".cjs") {
        return Err("URL path is not an ordinary portable JavaScript module path.".into());
    }
    let parts = path.strip_prefix('/').unwrap_or(path).split('/').collect::<Vec<_>>();
    if parts.is_empty() || parts.iter().any(|part| {
        part.is_empty() || *part == "." || *part == ".." || part.ends_with('.') ||
        part.starts_with(" ") || part.ends_with(' ') ||
        part.chars().any(|ch| !(ch.is_ascii_alphanumeric() || "_~.!$&'()+,;=@-".contains(ch))) ||
        matches!(part.split('.').next().unwrap_or("").to_ascii_lowercase().as_str(), "con" | "prn" | "aux" | "nul" | "com1" | "com2" | "com3" | "com4" | "com5" | "com6" | "com7" | "com8" | "com9" | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6" | "lpt7" | "lpt8" | "lpt9")
    }) { return Err("URL path is not an ordinary portable JavaScript module path.".into()); }
    let origin_hash = crate::cdp_client::sha256_hex(origin.as_bytes());
    Ok((format!("origins/{origin_hash}/{}", parts.join("/")), origin))
}

fn web_script_destination(url: &str, source: &Json, index: usize, scripts: &[Json]) -> (String, &'static str, Option<String>) {
    let isolated = || isolated_script_path(source, index);
    let (candidate, _origin) = match portable_url_script(url) {
        Ok(candidate) => candidate,
        Err(reason) => return (isolated(), "isolated", Some(reason)),
    };
    let normalized = candidate.to_ascii_lowercase();
    for (other_index, other) in scripts.iter().enumerate() {
        if other_index == index { continue; }
        let other_url = script_url(other).unwrap_or("");
        if let Ok((other_path, _)) = portable_url_script(other_url) {
            let other = other_path.to_ascii_lowercase();
            if normalized == other || normalized.starts_with(&(other.clone() + "/")) || other.starts_with(&(normalized.clone() + "/")) {
                return (isolated(), "isolated", Some("Captured paths collide by content version or file/directory prefix.".into()));
            }
        }
    }
    (candidate, "url-path", None)
}

fn export_page_capture(capture_path: &str, selected_output: &str, capture_bytes: &[u8], normalized: &Json, operation: &str, source_evidence_id: Json) -> std::result::Result<Json, String> {
    let scripts = validate_page_capture(normalized)?;
    let capture_completeness = manifest_completeness(normalized.get("completeness")?);
    let capture_limitations = normalized.get("limitations")?.array()?;
    let parent = Path::new(selected_output).parent().ok_or("output_directory must have an existing parent")?;
    let canonical_parent = parent.canonicalize().map_err(|error| format!("export_web_scripts: Cannot resolve output parent: {error}"))?;
    let directory_name = Path::new(selected_output).file_name().ok_or("output_directory must name a directory")?;
    let output = canonical_parent.join(directory_name);
    if output.exists() { return Err(format!("export_web_scripts: output_directory must not already exist: {}", output.display())); }
    let output_text = display_local_path(&output);
    let mut records = Vec::with_capacity(scripts.len());
    let mut writes: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, script) in scripts.iter().enumerate() {
        let source = page_script_identity(script)?;
        let url = script_url(script).ok_or_else(|| format!("export_web_scripts: retained script {index} has no reported URL"))?.to_string();
        let source_facts = get(script, "source");
        let content = if get(source_facts, "included") != &Bool(true) {
            let message = optional_text(source_facts, "reason")?.filter(|value| !value.is_empty()).unwrap_or_else(|| "Debugger source was not included.".into());
            json_obj(vec![("state", json_string("unavailable")), ("reason", json_string("source-not-included")), ("message", json_string(&message))])
        } else {
            let language = optional_text(script, "language")?;
            if language.as_deref().is_some_and(|value| value != "JavaScript") {
                let reported = language.as_deref().unwrap_or("");
                json_obj(vec![("state", json_string("unavailable")), ("reason", json_string("unsupported-language")), ("message", json_string(&format!("Debugger reported language {reported}; JavaScript export was not inferred.")))])
            } else {
                let artifact = required_object(source_facts, "artifact")?;
                let text = string_field(artifact, "text")?;
                let bytes = text.as_bytes().to_vec();
                let observed = crate::cdp_client::sha256_hex(&bytes);
                if required_text(artifact, "sha256")? != observed { return Err(format!("export_web_scripts: retained script {} digest does not match its UTF-8 bytes", index)); }
                if number_u64(artifact.get("bytes")?) != Some(bytes.len() as u64) { return Err(format!("export_web_scripts: retained script {} byte count does not match its UTF-8 bytes", index)); }
                let (relative, layout, layout_reason) = web_script_destination(&url, &source, index, scripts);
                records.push(json_obj(vec![
                    ("source", source.clone()),
                    ("url", json_string(&url)),
                    ("content", json_obj(vec![
                        ("state", json_string("exported")),
                        ("relative_path", json_string(&relative)),
                        ("layout", json_string(layout)),
                        ("layout_reason", layout_reason.map(|reason| json_string(&reason)).unwrap_or(Null)),
                        ("sha256", json_string(&observed)),
                        ("bytes", json_num(bytes.len())),
                        ("media_type", optional_text(artifact, "media_type")?.map(|value| json_string(&value)).unwrap_or(Null)),
                        ("redacted", Null),
                        ("representation", json_string("debugger-source-utf8")),
                    ])),
                ]));
                writes.push((relative, bytes));
                continue;
            }
        };
        records.push(json_obj(vec![("source", source), ("url", json_string(&url)), ("content", content)]));
    }
    let exported = !writes.is_empty();
    let analysis_input = if exported {
        json_obj(vec![
            ("input_path", json_string(&display_local_path(&output.join("files")))),
            ("format", json_string("directory")),
        ])
    } else { Null };
    let mut limitations: Vec<Json> = capture_limitations.iter().cloned().collect();
    limitations.extend([
        "Only script bytes retained in this capture are exported. Sources are not refetched or executed, and a response or Debugger source does not prove execution.".into(),
        "Ordinary unambiguous URL paths preserve relative module layouts by origin, including case-distinct spellings. Query variants, exact path collisions, file/directory prefixes, inline sources, and unrepresentable paths are isolated. A case-distinct pair is isolated only when the destination filesystem cannot store both spellings; the record names that pair. Browser module relationships of isolated paths remain unknown.".into(),
        "Local JavaScript analysis does not implement browser import maps, root-relative URL resolution, remote URL loading, or browser runtime behavior. It may strip import queries and fragments; isolated variants are not canonical targets.".into(),
        "Source-map declarations are retained as metadata. No source maps or missing dependencies are fetched or reconstructed.".into(),
        "Scenario response bytes preserve the output of Playwright's Response.body() API; any source-body provenance caveat from the capture is retained in this manifest. Debugger sources are the exposed text encoded as UTF-8. Redacted bytes are exported exactly as retained, and may no longer parse as JavaScript.".into(),
    ].into_iter().map(json_string));
    if !exported { limitations.push(json_string("No script bytes were exportable. Include script sources in inspect_web_page or select response_body in capture_browser_scenario, then capture again.")); }
    let capture_digest = crate::cdp_client::sha256_hex(capture_bytes);
    let manifest = json_obj(vec![
        ("capture_path", json_string(capture_path)),
        ("capture_sha256", json_string(&capture_digest)),
        ("capture_kind", json_string(if operation.contains("scenario") { "browser-scenario" } else { "page-inspection" })),
        ("source_evidence_id", source_evidence_id),
        ("capture_completeness", capture_completeness),
        ("output_directory", json_string(&output_text)),
        ("analysis_input", analysis_input),
        ("scripts", json_array(records)),
        ("limitations", json_array(limitations)),
    ]);
    let manifest_text = format!("{}\n", pretty_json(&manifest));
    let manifest_bytes = manifest_text.as_bytes();
    let manifest_digest = crate::cdp_client::sha256_hex(manifest_bytes);
    let manifest_path = output.join("manifest.json");
    let result = match &manifest {
        Obj(fields) => {
            let mut result = fields.clone();
            result.insert("manifest".into(), json_obj(vec![
                ("path", json_string(&display_local_path(&manifest_path))),
                ("sha256", json_string(&manifest_digest)),
                ("bytes", json_num(manifest_bytes.len())),
            ]));
            Obj(result)
        }
        _ => return Err("export_web_scripts: manifest construction failed".into()),
    };
    fs::create_dir(&output).map_err(|error| format!("export_web_scripts: Cannot create output directory: {error}"))?;
    for (relative, bytes) in writes {
        let destination = output.join("files").join(relative);
        let parent = destination.parent().ok_or("export_web_scripts: invalid output path")?;
        fs::create_dir_all(parent).map_err(|error| format!("export_web_scripts: Cannot create script directory: {error}; partial output remains at {}", output.display()))?;
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&destination).map_err(|error| format!("export_web_scripts: Cannot create script output: {error}; partial output remains at {}", output.display()))?;
        file.write_all(&bytes).map_err(|error| format!("export_web_scripts: Cannot write script output: {error}; partial output remains at {}", output.display()))?;
        file.flush().map_err(|error| format!("export_web_scripts: Cannot flush script output: {error}; partial output remains at {}", output.display()))?;
    }
    let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path).map_err(|error| format!("export_web_scripts: Cannot create manifest: {error}; partial output remains at {}", output.display()))?;
    manifest_file.write_all(manifest_bytes).map_err(|error| format!("export_web_scripts: Cannot write manifest: {error}; partial output remains at {}", output.display()))?;
    manifest_file.flush().map_err(|error| format!("export_web_scripts: Cannot flush manifest: {error}; partial output remains at {}", output.display()))?;
    let limitations = get(&result, "limitations").array()?.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect();
    Ok(envelope("export_web_scripts", json_obj(vec![("capture_path", json_string(capture_path)), ("output_directory", json_string(selected_output))]), result, limitations, Vec::new()))
}

fn page_script_identity(script: &Json) -> std::result::Result<Json, String> {
    let script_key = required_text(script, "script_key")?;
    let nullable = |key: &str| -> Json { match get(script, key) { Null => Null, value => value.clone() } };
    Ok(json_obj(vec![
        ("kind", json_string("page-script")),
        ("script_key", json_string(&script_key)),
        ("frame_id", nullable("frame_id")),
        ("is_module", nullable("is_module")),
        ("language", nullable("language")),
        ("source_map_url", nullable("source_map_url")),
    ]))
}

fn recover_javascript_sources(args: &Json) -> std::result::Result<Json, String> {
    analysis::recover_javascript_sources(args)
}

fn trace_javascript_semantics(args: &Json) -> std::result::Result<Json, String> {
    analysis::trace_javascript_semantics(args)
}

fn trace_web_module_imports(args: &Json) -> std::result::Result<Json, String> {
    analysis::trace_web_module_imports(args)
}

fn trace_web_source_location(args: &Json) -> std::result::Result<Json, String> {
    analysis::trace_web_source_location(args)
}

fn verify_file_digest(path: &Path, expected: String, label: &str) -> std::result::Result<Vec<u8>, String> {
    let bytes = fs::read(path).map_err(|error| format!("{label}: {error}"))?;
    let observed = crate::cdp_client::sha256_hex(&bytes);
    if observed != expected { return Err(format!("{label}: byte identity does not match the selected digest")); }
    Ok(bytes)
}

fn inspect_playwright_trace(args: &Json) -> std::result::Result<Json, String> {
    analysis::inspect_playwright_trace(args)
}

#[derive(Clone)]
struct ZipMemberHeader {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
    external_attributes: u32,
}

/// Central-directory walk for a Playwright trace archive. ZIP64 end records
/// and extra fields are honored. Error text is the text `zip_entries` published.
fn zip_member_headers(bytes: &[u8]) -> std::result::Result<Vec<ZipMemberHeader>, String> {
    let fail = |message: &str| format!("inspect_playwright_trace: {message}");
    if bytes.len() < 22 {
        return Err(fail("selected artifact is not a valid ZIP archive"));
    }
    let start = bytes.len().saturating_sub(65_557);
    let eocd = (start..=bytes.len() - 22)
        .rev()
        .find(|at| bytes.get(*at..*at + 4) == Some(b"PK\x05\x06"))
        .ok_or_else(|| fail("ZIP end-of-central-directory record was not found"))?;
    let mut count = analysis::read_le16(bytes, eocd + 10).ok_or("malformed ZIP entry count")? as u64;
    let mut directory_size = analysis::read_le32(bytes, eocd + 12).ok_or("malformed ZIP directory size")? as u64;
    let mut directory_offset = analysis::read_le32(bytes, eocd + 16).ok_or("malformed ZIP directory offset")? as u64;
    if count == u16::MAX as u64 || directory_size == u32::MAX as u64 || directory_offset == u32::MAX as u64 {
        if eocd < 20 || bytes.get(eocd - 20..eocd - 16) != Some(b"PK\x06\x07") {
            return Err(fail("ZIP64 locator was not found"));
        }
        let zip64_at = usize::try_from(analysis::read_le64(bytes, eocd - 12).ok_or("malformed ZIP64 locator")?)
            .map_err(|_| "ZIP64 record offset is too large")?;
        if bytes.get(zip64_at..zip64_at + 4) != Some(b"PK\x06\x06") {
            return Err(fail("ZIP64 end record was not found"));
        }
        count = analysis::read_le64(bytes, zip64_at + 32).ok_or("malformed ZIP64 record count")?;
        directory_size = analysis::read_le64(bytes, zip64_at + 40).ok_or("malformed ZIP64 directory size")?;
        directory_offset = analysis::read_le64(bytes, zip64_at + 48).ok_or("malformed ZIP64 directory offset")?;
    }
    let mut cursor = usize::try_from(directory_offset).map_err(|_| "ZIP directory offset is too large")?;
    let directory_end = cursor
        .checked_add(usize::try_from(directory_size).map_err(|_| "ZIP directory size is too large")?)
        .ok_or("ZIP directory extent overflows")?;
    if directory_end > bytes.len() {
        return Err(fail("ZIP central directory extends past the archive"));
    }
    let mut headers = Vec::new();
    for _ in 0..usize::try_from(count).map_err(|_| "ZIP entry count is too large")? {
        if bytes.get(cursor..cursor + 4) != Some(b"PK\x01\x02") {
            return Err(fail("malformed ZIP central directory entry"));
        }
        let flags = analysis::read_le16(bytes, cursor + 8).ok_or("truncated ZIP flags")?;
        let method = analysis::read_le16(bytes, cursor + 10).ok_or("truncated ZIP compression method")?;
        let crc = analysis::read_le32(bytes, cursor + 16).ok_or("truncated ZIP CRC")?;
        let mut compressed = analysis::read_le32(bytes, cursor + 20).ok_or("truncated ZIP compressed size")? as u64;
        let mut uncompressed = analysis::read_le32(bytes, cursor + 24).ok_or("truncated ZIP uncompressed size")? as u64;
        let name_len = analysis::read_le16(bytes, cursor + 28).ok_or("truncated ZIP name length")? as usize;
        let extra_len = analysis::read_le16(bytes, cursor + 30).ok_or("truncated ZIP extra length")? as usize;
        let comment_len = analysis::read_le16(bytes, cursor + 32).ok_or("truncated ZIP comment length")? as usize;
        let external_attributes = analysis::read_le32(bytes, cursor + 38).ok_or("truncated ZIP external attributes")?;
        let mut local_offset = analysis::read_le32(bytes, cursor + 42).ok_or("truncated ZIP local-header offset")? as u64;
        let name_start = cursor + 46;
        let name_end = name_start.checked_add(name_len).ok_or("ZIP member name length overflows")?;
        let raw_name = bytes.get(name_start..name_end).ok_or("truncated ZIP member name")?;
        let extra_start = name_end;
        let extra_end = extra_start.checked_add(extra_len).ok_or("ZIP extra length overflows")?;
        let extras = bytes.get(extra_start..extra_end).ok_or("truncated ZIP extra fields")?;
        if compressed == u32::MAX as u64 || uncompressed == u32::MAX as u64 || local_offset == u32::MAX as u64 {
            let mut at = 0usize;
            while at + 4 <= extras.len() {
                let kind = analysis::read_le16(extras, at).unwrap_or(0);
                let len = analysis::read_le16(extras, at + 2).unwrap_or(0) as usize;
                let data = extras.get(at + 4..at + 4 + len).ok_or("truncated ZIP extra field")?;
                if kind == 0x0001 {
                    let mut place = 0usize;
                    if uncompressed == u32::MAX as u64 {
                        uncompressed = analysis::read_le64(data, place).ok_or("ZIP64 uncompressed size is missing")?;
                        place += 8;
                    }
                    if compressed == u32::MAX as u64 {
                        compressed = analysis::read_le64(data, place).ok_or("ZIP64 compressed size is missing")?;
                        place += 8;
                    }
                    if local_offset == u32::MAX as u64 {
                        local_offset = analysis::read_le64(data, place).ok_or("ZIP64 local offset is missing")?;
                    }
                    break;
                }
                at = at.saturating_add(4 + len);
            }
        }
        let name = if flags & (1 << 11) != 0 {
            String::from_utf8(raw_name.to_vec()).map_err(|_| "UTF-8 ZIP member name is malformed")?
        } else {
            String::from_utf8_lossy(raw_name).into_owned()
        };
        headers.push(ZipMemberHeader {
            name,
            flags,
            method,
            crc,
            compressed,
            uncompressed,
            local_offset,
            external_attributes,
        });
        cursor = extra_end.checked_add(comment_len).ok_or("ZIP central directory cursor overflows")?;
    }
    Ok(headers)
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> { Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?)) }
fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> { Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?)) }

fn read_json_file(path: &str, operation: &str) -> std::result::Result<Json, String> {
    let bytes = fs::read(path).map_err(|error| format!("{operation}: Cannot read {path}: {error}"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{operation}: selected JSON file is not valid UTF-8: {path}"))?;
    crate::cdp_client::parse_json(text).map_err(|error| format!("{operation}: {error}"))
}

fn absolute_text(value: &str) -> bool {
    Path::new(value).is_absolute() || (value.as_bytes().get(1) == Some(&b':') && matches!(value.as_bytes().get(2), Some(b'\\' | b'/'))) || value.starts_with("\\\\")
}
