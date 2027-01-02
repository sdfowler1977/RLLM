use super::{engine, evidence_result, get, nonnegative_integer, number, object, optional_text, pdb, reject_unknown, required_text, sha256_hex, text, MAX_SAFE_INTEGER};
use super::java_debug::{self, JavaDebugFile};
use crate::Json;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProjectKind { Dex, Apk, Native, Jdb2 }

#[derive(Clone)]
pub struct Project {
    pub path: String,
    pub name: String,
    pub digest: String,
    pub bytes: u64,
    pub kind: ProjectKind,
    pub units: Vec<Json>,
    pub procedures: Vec<Json>,
    pub limitations: Vec<String>,
    pub pdb_layout: Option<pdb::PdbLayout>,
    pub jdb2_file: Option<JavaDebugFile>,
}

fn active_project() -> &'static Mutex<Option<Project>> {
    static ACTIVE: OnceLock<Mutex<Option<Project>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(None))
}

pub fn open(args: &Json) -> Result<Json, String> {
    let fields = super::as_object(args)?;
    reject_unknown(fields, &["path"])?;
    let path = required_text(args, "path")?;
    if path.is_empty() || path.contains('\0') { return Err("path must be a nonempty NUL-free string".into()); }
    if active_project().lock().unwrap_or_else(|poison| poison.into_inner()).is_some() {
        return Err("A project is already open".into());
    }
    let project = build(path)?;
    if project.kind == ProjectKind::Jdb2 {
        return Err(crate::evidence_bundle::admission::capability(
            "open_jeb_project",
            "rea-local-analysis",
            "JEB database projects cannot be analyzed because serialized project units are not reconstructed by the local reader.",
            "jdb2_project_units_unavailable",
            Some(object(vec![("path", text(path))])),
        ));
    }
    let files = if project.kind == ProjectKind::Jdb2 {
        Json::Arr(Vec::new())
    } else {
        Json::Arr(vec![object(vec![
            ("file_name", text(project.name.as_str())),
            ("file_size", number(project.bytes)),
            ("contents_sha256_hash", text(project.digest.as_str())),
        ])])
    };
    let pdb_layout = project.pdb_layout.as_ref().map(|layout| object(vec![
        ("file_name", text(layout.file_name.as_str())),
        ("guid", text(layout.guid.as_str())),
        ("age", number(u64::from(layout.age))),
        ("function_count", number(layout.functions.len() as u64)),
        ("typed_signature_count", number(layout.functions.values().filter(|function| function.signature.as_ref().is_some_and(|signature| {
            signature.return_type != "unknown" && (signature.return_type != "void" || !signature.parameter_types.is_empty())
        })).count() as u64)),
        ("source_file_count", number(layout.source_files.len() as u64)),
        ("source_line_count", number(layout.source_lines.len() as u64)),
    ])).unwrap_or(Json::Null);
    let jdb2_info = project.jdb2_file.as_ref().map(|file| {
        let records = Json::Arr(file.records.iter().map(|record| object(vec![
            ("type", text(record.type_name.as_str())),
            ("type_code", number(u64::from(record.type_code))),
            ("flags", number(u64::from(record.flags))),
            ("compressed", Json::Bool(record.flags & 1 != 0)),
            ("encrypted", Json::Bool(record.flags & 2 != 0)),
            ("crc_checked", Json::Bool(record.flags & 4 != 0)),
            ("crc32", record.crc32.map(|value| number(u64::from(value))).unwrap_or(Json::Null)),
            ("payload_size", number(record.payload.len() as u64)),
        ])).collect());
        object(vec![
            ("version", number(u64::from(file.version))),
            ("record_count", number(file.records.len() as u64)),
            ("records", records),
        ])
    }).unwrap_or(Json::Null);
    let normalized = object(vec![
        ("engine", engine(None)),
        ("project_name", text(project.name.as_str())),
        ("creation_datetime", Json::Null),
        ("input_files", files.clone()),
        ("units", Json::Arr(project.units.clone())),
        ("pdb_layout", pdb_layout.clone()),
        ("jdb2", jdb2_info.clone()),
    ]);
    let raw = object(vec![
        ("success", Json::Bool(true)),
        ("path", text(current_path(&project))),
        ("sha256", text(project.digest.as_str())),
        ("name", text(project.name.as_str())),
        ("creation_datetime", Json::Null),
        ("input_files", files),
        ("units", Json::Arr(project.units.clone())),
        ("pdb_layout", pdb_layout),
        ("jdb2", jdb2_info),
    ]);
    let mut active = active_project().lock().unwrap_or_else(|poison| poison.into_inner());
    if active.is_some() { return Err("A project is already open".into()); }
    *active = Some(project.clone());
    drop(active);
    let mut limitations = project.limitations;
    limitations.push("Project data was read from the local input file; the file was not executed.".into());
    Ok(evidence_result("open_jeb_project", object(vec![("path", text(path))]), raw, normalized, None, false, limitations))
}

pub fn current() -> Result<Project, String> {
    let cached = active_project().lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    if let Some(project) = cached {
        let bytes = std::fs::read(&project.path).map_err(|error| format!("Unable to read {}: {error}", project.path))?;
        if sha256_hex(&bytes) != project.digest {
            return Err("The target changed after the project was opened; open it again to analyze the new bytes.".into());
        }
        return Ok(project);
    }
    build(&active_path()?)
}

fn active_path() -> Result<String, String> {
    let value = crate::image_load::call("inspect_native_load_image", &super::empty_object())?;
    super::required_text(&value, "caller_input_path").map(str::to_owned)
        .map_err(|_| "No local analysis target is open. Pass a target to open_jeb_project or open it with open_binary first.".into())
}

fn build(path: &str) -> Result<Project, String> {
    let file_path = Path::new(path);
    let metadata = std::fs::metadata(file_path).map_err(|error| format!("Unable to inspect {path}: {error}"))?;
    if !metadata.is_file() { return Err(format!("{path} is not a regular file")); }
    let bytes = std::fs::read(file_path).map_err(|error| format!("Unable to read {path}: {error}"))?;
    let digest = sha256_hex(&bytes);
    let name = file_path.file_name().and_then(|value| value.to_str()).unwrap_or(path).to_string();
    let mut jdb2_file = None;
    let is_jdb2_path = file_path.extension().and_then(|value| value.to_str()).is_some_and(|value| value.eq_ignore_ascii_case("jdb2"));
    let (kind, units, procedures, limitations, pdb_layout) = if java_debug::is_java_debug(&bytes) {
        let file = java_debug::parse(&bytes)?;
        let encrypted = file.records.iter().filter(|record| record.flags & 2 != 0).count();
        let compressed = file.records.iter().filter(|record| record.flags & 1 != 0).count();
        let mut limitations = vec![
            "JDB2 record headers were decoded and payload bytes were retained; serialized project units and artifact relationships are not yet reconstructed.".into(),
        ];
        if encrypted > 0 || compressed > 0 {
            limitations.push(format!("{} of {} records are encrypted and {} are compressed; their payloads remain opaque.", encrypted, file.records.len(), compressed));
        }
        jdb2_file = Some(file);
        (ProjectKind::Jdb2, Vec::new(), Vec::new(), limitations, None)
    } else if is_jdb2_path {
        return Err("The .jdb2 input does not contain the JDB2 file marker".into());
    } else if bytes.starts_with(b"dex\n") {
        let image = crate::dex_model::parse(&name, &bytes)?;
        let units = image.classes.iter().map(|class| object(vec![
            ("unit_path", text(class.descriptor.as_str())),
            ("unit_type", text("android-class")),
        ])).collect();
        (ProjectKind::Dex, units, Vec::new(), Vec::new(), None)
    } else if bytes.starts_with(b"PK") || file_path.extension().and_then(|value| value.to_str()).is_some_and(|value| value.eq_ignore_ascii_case("apk")) {
        let reply = crate::apk::call("search_android_classes", &object(vec![("path", text(path)), ("query", text(""))]))?;
        let normalized = get(&reply, "normalized_result");
        let classes = get(normalized, "matches").array().map_err(|_| "The Android class inventory did not return a match array".to_string())?;
        let units = classes.iter().map(|class| {
            let name = class.text().map_err(|_| "The Android class inventory returned a non-text class name".to_string())?;
            Ok(object(vec![("unit_path", text(crate::dex_model::descriptor_from_dotted(name))), ("unit_type", text("android-class"))]))
        }).collect::<Result<Vec<_>, String>>()?;
        let limitations = if get(normalized, "truncated") == &Json::Bool(true) { vec!["The Android class inventory was truncated by its source reader.".into()] } else { Vec::new() };
        (ProjectKind::Apk, units, Vec::new(), limitations, None)
    } else {
        let units = vec![object(vec![
            ("unit_path", text(name.as_str())),
            ("unit_type", text("native-binary")),
        ])];
        let mut limitations = Vec::new();
        let pdb_layout = match pdb::load_for_image(file_path, &bytes) {
            Ok(layout) => layout,
            Err(error) => {
                limitations.push(format!("Debug sidecar layout was not loaded: {error}"));
                None
            }
        };
        let inventory = crate::procedures::call("search_procedures", &object(vec![
            ("document", text(path)), ("pattern", text("^")), ("mode", text("regex")),
        ]));
        let procedure_rows = match inventory {
            Ok(inventory) => {
                let rows = match &inventory {
                    Json::Arr(rows) => Ok(rows.clone()),
                    _ => get(&inventory, "matches").array()
                        .map(|rows| rows.to_vec())
                        .map_err(|_| "The native procedure inventory did not return a match array".to_string()),
                };
                match rows {
                    Ok(rows) => {
                        limitations.extend(get(&inventory, "limitations").array()
                            .map(|values| values.as_slice()).unwrap_or(&[]).iter()
                            .filter_map(|value| value.text().ok().map(str::to_owned)));
                        rows
                    }
                    Err(error) => fallback_procedure_rows(pdb_layout.as_ref(), &error, &mut limitations),
                }
            }
            Err(error) => fallback_procedure_rows(pdb_layout.as_ref(), &error, &mut limitations),
        };
        (ProjectKind::Native, units, procedure_rows, limitations, pdb_layout)
    };
    Ok(Project { path: std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf()).to_string_lossy().into_owned(), name, digest, bytes: metadata.len(), kind, units, procedures, limitations, pdb_layout, jdb2_file })
}

fn fallback_procedure_rows(layout: Option<&pdb::PdbLayout>, error: &str, limitations: &mut Vec<String>) -> Vec<Json> {
    let rows = layout.into_iter().flat_map(|layout| layout.functions.values()).map(|function| {
        object(vec![
            ("address", text(format!("0x{:x}", function.address))),
            ("value", text(function.name.as_str())),
            ("name", text(function.name.as_str())),
        ])
    }).collect::<Vec<_>>();
    if rows.is_empty() {
        limitations.push(format!("Native procedure inventory was unavailable ({error}); explicit address decompilation remains available, but procedure listing and batch export have no inventory."));
    } else {
        limitations.push(format!("Native procedure inventory was unavailable ({error}); listing and batch export use only {} matching PDB procedure records." , rows.len()));
    }
    rows
}

pub fn list_units(args: &Json) -> Result<Json, String> {
    let fields = super::as_object(args)?;
    reject_unknown(fields, &["filter", "parent_unit_path", "index", "count"])?;
    let filter = optional_text(args, "filter")?.map(str::to_owned);
    let parent = optional_text(args, "parent_unit_path")?.map(str::to_owned);
    if parent.as_ref().is_some_and(String::is_empty) { return Err("parent_unit_path must contain at least one character".into()); }
    let index = fields.get("index").map(nonnegative_integer).flatten().filter(|value| *value <= MAX_SAFE_INTEGER).unwrap_or_else(|| if fields.contains_key("index") { u64::MAX } else { 0 });
    if index == u64::MAX { return Err("index must be a nonnegative safe integer".into()); }
    let count = fields.get("count").map(nonnegative_integer).flatten().filter(|value| (1..=100).contains(value)).unwrap_or_else(|| if fields.contains_key("count") { 0 } else { 100 });
    if count == 0 { return Err("count must be an integer from 1 through 100".into()); }
    let project = current()?;
    if project.kind == ProjectKind::Jdb2 {
        return Err(crate::evidence_bundle::admission::capability(
            "list_jeb_units",
            "rea-local-analysis",
            "JEB database units cannot be listed because serialized project units are not reconstructed by the local reader.",
            "jdb2_project_units_unavailable",
            Some(object(vec![("path", text(current_path(&project)))])),
        ));
    }
    let matching: Vec<Json> = project.units.iter().filter(|unit| {
        let unit_path = super::get(unit, "unit_path").text().unwrap_or("");
        let filter_match = filter.as_deref().map(|pattern| wildcard_match(pattern, unit_path)).unwrap_or(true);
        let parent_match = parent.as_deref().map(|base| unit_path == base || unit_path.strip_prefix(base).is_some_and(|suffix| suffix.starts_with('/') || suffix.starts_with('$') || suffix.starts_with('.'))).unwrap_or(true);
        filter_match && parent_match
    }).cloned().collect();
    let page: Vec<Json> = matching.iter().skip(index as usize).take(count as usize).cloned().collect();
    let normalized = object(vec![
        ("engine", engine(None)),
        ("filter", filter.clone().map(text).unwrap_or(Json::Null)),
        ("parent_unit_path", parent.clone().map(text).unwrap_or(Json::Null)),
        ("index", number(index)),
        ("count", number(count)),
        ("coverage", text(if page.len() < count as usize { "complete" } else { "partial" })),
        ("units", Json::Arr(page.clone())),
    ]);
    let raw = object(vec![
        ("success", Json::Bool(true)),
        ("path", text(current_path(&project))),
        ("sha256", text(project.digest.as_str())),
        ("units", Json::Arr(page)),
    ]);
    let parameters = object(vec![
        ("index", number(index)), ("count", number(count)),
        ("filter", filter.map(text).unwrap_or(Json::Null)),
        ("parent_unit_path", parent.map(text).unwrap_or(Json::Null)),
    ]);
    Ok(evidence_result("list_jeb_units", parameters, raw, normalized, None, false, project.limitations))
}

pub fn unit_exists(project: &Project, unit_path: Option<&str>) -> bool {
    unit_path.map(|wanted| project.units.iter().any(|unit| super::get(unit, "unit_path").text().ok() == Some(wanted))).unwrap_or(true)
}

pub fn current_path(project: &Project) -> &str { &project.path }

pub fn inspect_android_client(args: &Json) -> Result<Json, String> {
    reject_unknown(super::as_object(args)?, &[])?;
    let launcher = crate::apk::apktool_launcher();
    let (command, source, limitation) = match &launcher {
        Some(path) => (
            text(path.clone()),
            "observed-path",
            "A caller-selected package launcher path was observed and was not executed. Package reading stays in-process. The published build specification is the contract for an equivalent reader.",
        ),
        None => (
            Json::Null,
            "in-process",
            "Android parsing uses the built-in Rust package reader; no external command or version is observed.",
        ),
    };
    let normalized = object(vec![("client", object(vec![
        ("command", command.clone()),
        ("command_source", text(source)),
        ("apktool_version", Json::Null),
    ]))]);
    let raw = object(vec![
        ("success", Json::Bool(true)),
        ("command", command),
        ("command_source", text(source)),
        ("apktool_version", Json::Null),
    ]);
    Ok(evidence_result(
        "inspect_apktool_client", super::empty_object(), raw, normalized,
        None, false,
        vec![limitation.into()],
    ))
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    let mut row = vec![false; v.len() + 1]; row[0] = true;
    for token in p {
        let mut next = vec![false; v.len() + 1];
        if token == '*' {
            next[0] = row[0];
            for index in 1..=v.len() { next[index] = row[index] || next[index - 1]; }
        } else {
            for index in 1..=v.len() { next[index] = row[index - 1] && token == v[index - 1]; }
        }
        row = next;
    }
    row[v.len()]
}
