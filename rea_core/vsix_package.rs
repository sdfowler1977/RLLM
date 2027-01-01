//! Bounded VS Code .vsix reader. ZIP plus manifest XML and package.json.
//! The package is not installed, executed, or looked up on a marketplace.

use crate::{
    obj, s,
    Json::{self, Arr, Bool, Null, Num, Obj},
};
use std::fs;
use std::path::Path;

const FILE_MAX: u64 = 536_870_912;
const ENTRY_MAX: u64 = 65_536;
const MANIFEST_MAX: u64 = 16 * 1024 * 1024;
const MEMBER_MAX: u64 = 16 * 1024 * 1024;
const XML_NODES: usize = 1_048_576;
const JSON_VALUES: usize = 1_048_576;
const COMMANDS_CAP: usize = 32;
const EXPANSION_FLOOR: u64 = 256 * 1024 * 1024;

const NO_EXECUTION: &str = "This workflow reads the .vsix ZIP, extension.vsixmanifest and extension/package.json without installing, executing, or contacting a marketplace.";
const SIGNATURES: &str = "Signature files are reported as present or absent; this workflow does not verify signatures.";
const MEMBER_KINDS: &str = "Member kinds are derived from ZIP names and, for hashed members, from leading magic bytes; they are not a runtime load inventory.";
const DIRECTORY_MARKERS: &str = "Directory ZIP markers are omitted from contents; only file members are listed.";

const NODE_FILES: &[&str] = &["", ".js", ".json", ".node"];
const NODE_INDEX: &[&str] = &["/index.js", "/index.json", "/index.node"];

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    strict_keys(args, &[
        "path", "max_file_bytes", "max_entries", "max_manifest_bytes", "max_member_bytes", "detail",
    ])?;
    let path = required_text(args, "path")?;
    if !absolute_local(&path) {
        return Err(domain("path must be an absolute local path"));
    }
    let max_file = optional_u64(args, "max_file_bytes", 64 * 1024 * 1024, 16, FILE_MAX)?;
    let max_entries = optional_u64(args, "max_entries", 4096, 1, ENTRY_MAX)? as usize;
    let max_manifest = optional_u64(args, "max_manifest_bytes", 1_048_576, 1, MANIFEST_MAX)? as usize;
    let max_member = optional_u64(args, "max_member_bytes", 1_048_576, 1, MEMBER_MAX)? as usize;
    let detail = optional_detail(args)?;
    let bytes = read_bounded(&path, max_file)?;
    let digest = crate::plist::sha256(&bytes);
    let report = parse_vsix(&path, &digest, &bytes, max_entries, max_manifest, max_member)?;
    let parameters = obj(vec![
        ("path", s(&path)),
        ("max_file_bytes", n(max_file)),
        ("max_entries", n(max_entries as u64)),
        ("max_manifest_bytes", n(max_manifest as u64)),
        ("max_member_bytes", n(max_member as u64)),
        ("detail", s(detail)),
    ]);
    let empty_limits = Arr(Vec::new());
    let limitations = string_list(report.get("limitations").unwrap_or(&empty_limits));
    let evidence = evidence_record(&path, &digest, parameters, report, limitations);
    // Retain the complete Evidence in the session bundle so a summary's
    // parent_evidence_id resolves through inspect_analysis_view (session_record)
    // and the MCP resources/read capability (retained_record). Without this the
    // summary points at a record that was never stored.
    remember_complete(&evidence);
    if detail == "summary" {
        return Ok(summary_view(&evidence));
    }
    Ok(evidence)
}

/// Merge the complete Evidence record into the current session bundle so the
/// retained-view and MCP Resources lanes can resolve it by evidence_id.
fn remember_complete(record: &Json) {
    let _ = crate::session_db::with_current_session(|database| {
        let mut database = database.lock().unwrap_or_else(|poison| poison.into_inner());
        let _ = database.merge_evidence_bundle(vec![record.clone()], Vec::new());
    });
}

fn parse_vsix(
    path: &str, digest: &str, bytes: &[u8], max_entries: usize, max_manifest: usize, max_member: usize,
) -> Result<Json, String> {
    if bytes.len() < 4 || !is_zip_signature(bytes) {
        return Err(domain("Selected file is not a ZIP archive (VS Code .vsix)."));
    }
    let archive = read_zip(bytes, max_entries)?;
    let mut limitations = vec![
        NO_EXECUTION.to_string(),
        MEMBER_KINDS.to_string(),
        SIGNATURES.to_string(),
        DIRECTORY_MARKERS.to_string(),
    ];
    limitations.extend(coverage_limitations(&archive.account));
    let mut files = Vec::new();
    let mut path_counts: Vec<(String, usize)> = Vec::new();
    let mut case_groups: Vec<(String, Vec<String>)> = Vec::new();
    for entry in &archive.entries {
        if entry.directory {
            continue;
        }
        let source_name = entry.name.clone();
        let logical = logical_path(&source_name);
        if logical.is_empty() {
            continue;
        }
        if let Some(note) = &entry.name_note {
            limitations.push(format!("ZIP member {}: {note}", js(&source_name)));
        }
        let traverses = path_traverses(&source_name);
        if traverses {
            limitations.push(format!("ZIP member {} leaves the package root and was not extracted.", js(&source_name)));
        }
        bump_count(&mut path_counts, &logical);
        remember_case(&mut case_groups, &logical);
        files.push(FileMember {
            source_name,
            path: logical,
            kind: path_kind(&logical_path(&entry.name)),
            traverses,
            encrypted: entry.encrypted,
            method: entry.method,
            crc: entry.crc,
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.uncompressed_size,
            local_offset: entry.local_offset,
            external_attr: entry.external_attr,
            data_descriptor: entry.data_descriptor,
            sha: None,
            hashed_len: None,
            classification: "inferred",
        });
    }
    let duplicate_paths: Vec<String> = path_counts.iter().filter(|(_, count)| *count > 1).map(|(path, _)| path.clone()).collect();
    for path in &duplicate_paths {
        limitations.push(format!(
            "ZIP member {} appears more than once; later copies were inventoried and not used as the unique manifest path.",
            js(path)
        ));
    }
    for (_, variants) in &case_groups {
        if variants.len() > 1 {
            let listed = variants.iter().map(|path| js(path)).collect::<Vec<_>>().join(", ");
            limitations.push(format!("ZIP members {listed} differ only in case; each was inventoried as its own member."));
        }
    }
    let present_folded: Vec<String> = files.iter().map(|file| file.path.to_lowercase()).collect();
    let vsix_index = unique_member(&files, &path_counts, &case_groups, "extension.vsixmanifest", &mut limitations);
    let package_index = unique_member(&files, &path_counts, &case_groups, "extension/package.json", &mut limitations);
    let mut examined = 0usize;
    let mut vsix_bytes: Option<u64> = None;
    let mut vsix_parsed: Option<ParsedVsix> = None;
    if vsix_index.is_none() {
        limitations.push("No extension.vsixmanifest was selected.".into());
    } else if let Some(member) = vsix_index.map(|index| &files[index]) {
        if member.traverses || member.encrypted {
            limitations.push(if member.encrypted {
                "Selected extension.vsixmanifest is encrypted and was not extracted.".into()
            } else {
                format!("ZIP member {} leaves the package root and was not extracted.", js(&member.source_name))
            });
        } else {
            let decoded = read_manifest(bytes, member, max_manifest, "Selected extension.vsixmanifest")?;
            vsix_bytes = Some(decoded.len() as u64);
            examined += decoded.len();
            match decode_manifest_text(&decoded) {
                None => limitations.push("The selected extension.vsixmanifest is not valid UTF-8 or BOM-marked UTF-16 XML text.".into()),
                Some(text) => match parse_vsix_xml(&text, &present_folded) {
                    XmlParse::Limit => {
                        return Err(domain(&format!(
                            "Selected extension.vsixmanifest holds more than {XML_NODES} XML nodes, above the node allowance for its document tree."
                        )));
                    }
                    XmlParse::Unsupported => limitations.push("The selected extension.vsixmanifest declares a document type, which is unsupported.".into()),
                    XmlParse::Malformed => limitations.push("The selected extension.vsixmanifest is not well-formed XML.".into()),
                    XmlParse::WrongRoot => limitations.push("The selected extension.vsixmanifest root element is not PackageManifest.".into()),
                    XmlParse::Ok(parsed) => vsix_parsed = Some(parsed),
                },
            }
        }
    }
    let mut package_bytes: Option<u64> = None;
    let mut package_parsed: Option<ParsedPackage> = None;
    if package_index.is_none() {
        limitations.push("No extension/package.json was selected.".into());
    } else if let Some(member) = package_index.map(|index| &files[index]) {
        if member.traverses || member.encrypted {
            limitations.push(if member.encrypted {
                "Selected extension/package.json is encrypted and was not extracted.".into()
            } else {
                format!("ZIP member {} leaves the package root and was not extracted.", js(&member.source_name))
            });
        } else {
            let decoded = read_manifest(bytes, member, max_manifest, "Selected extension/package.json")?;
            package_bytes = Some(decoded.len() as u64);
            examined += decoded.len();
            match decode_manifest_text(&decoded) {
                None => limitations.push("The selected extension/package.json is not valid UTF-8 or BOM-marked UTF-16 JSON text.".into()),
                Some(text) => {
                    let values = count_json_values(&text, JSON_VALUES);
                    if values > JSON_VALUES {
                        return Err(domain(&format!(
                            "Selected extension/package.json holds more than {JSON_VALUES} JSON values, above the value allowance for its parsed document."
                        )));
                    }
                    package_parsed = Some(parse_package_json(&text, &mut limitations));
                }
            }
        }
    }
    let mut kind_counts = KindCounts::default();
    let mut interesting = Vec::new();
    let mut expansion = expansion_budget(bytes.len() as u64);
    let member_paths: Vec<String> = files.iter().map(|file| file.path.clone()).collect();
    for file in &mut files {
        let mode_executable = file.kind == "unknown" && unix_executable(file.external_attr);
        let should_hash = interesting_kind(file.kind) || mode_executable;
        let mut hashed: Option<Vec<u8>> = None;
        if should_hash && !file.traverses && !file.encrypted {
            let declared = file.uncompressed_size;
            let allowance = (max_member as u64).min(expansion);
            let oversize = declared > max_member as u64;
            let blocked = (expansion == 0 && max_member > 0) || declared > allowance;
            if blocked {
                let message = if oversize {
                    format!("Member {} exceeds the {max_member}-byte hash budget and was listed without a digest.", js(&file.path))
                } else if allowance < max_member as u64 {
                    format!(
                        "Member {} was listed without a digest because the package's {}-byte total decode budget was spent.",
                        js(&file.path),
                        expansion_budget(bytes.len() as u64)
                    )
                } else {
                    format!("Member {} exceeds the {max_member}-byte hash budget and was listed without a digest.", js(&file.path))
                };
                limitations.push(message);
            } else {
                match read_member_body(bytes, file, allowance as usize) {
                    Ok(body) => {
                        expansion = expansion.saturating_sub(body.len() as u64);
                        hashed = Some(body);
                    }
                    Err(ReadFail::Limit) => {
                        expansion = expansion.saturating_sub(allowance);
                        let message = if allowance < max_member as u64 {
                            format!(
                                "Member {} was listed without a digest because the package's {}-byte total decode budget was spent.",
                                js(&file.path),
                                expansion_budget(bytes.len() as u64)
                            )
                        } else {
                            format!("Member {} exceeds the {max_member}-byte hash budget and was listed without a digest.", js(&file.path))
                        };
                        limitations.push(message);
                    }
                    Err(ReadFail::Broken(message)) => return Err(domain(&message)),
                }
            }
        } else if should_hash && file.encrypted {
            limitations.push(format!("Member {} is encrypted and was not hashed.", js(&file.path)));
        }
        if let Some(body) = &hashed {
            let magic = magic_kind(body);
            let path_kind = if mode_executable && magic.is_none() { "executable" } else { file.kind };
            let (kind, classification) = resolve_kind(path_kind, magic);
            file.kind = kind;
            file.classification = classification;
            file.sha = Some(crate::plist::sha256(body));
            file.hashed_len = Some(body.len() as u64);
        } else if mode_executable {
            file.kind = "executable";
        }
        if interesting_kind(file.kind) {
            interesting.push(obj(vec![
                ("path", s(&file.path)),
                ("kind", s(file.kind)),
                ("bytes", match file.hashed_len {
                    Some(len) => n(len),
                    None => n(file.uncompressed_size),
                }),
                ("sha256", match &file.sha {
                    Some(digest) => s(digest),
                    None => Null,
                }),
                ("classification", s(file.classification)),
            ]));
        }
        kind_counts.add(file.kind);
    }
    let main_declared = package_parsed.as_ref().and_then(|parsed| parsed.main.clone());
    let main_directory_only = package_parsed.as_ref().is_some_and(|parsed| parsed.main_directory_only);
    let browser_declared = package_parsed.as_ref().and_then(|parsed| parsed.browser.clone());
    let main_path = match &main_declared {
        Some(EntryPath::Resolved(path)) => Some(path.clone()),
        _ => None,
    };
    let browser_path = match &browser_declared {
        Some(EntryPath::Resolved(path)) => Some(path.clone()),
        _ => None,
    };
    let mut directory_main = DirectoryMain::None;
    if let Some(main_path) = &main_path {
        let manifest_path = format!("{main_path}/package.json");
        let matches: Vec<&FileMember> = files.iter().filter(|file| file.path == manifest_path).collect();
        let file_hit = resolve_entry(main_path, NODE_FILES, &member_paths).present;
        let lookup = main_directory_only || !file_hit;
        if lookup && !matches.is_empty() && (matches.len() != 1 || matches[0].traverses || matches[0].encrypted) {
            directory_main = DirectoryMain::Unread;
            limitations.push(format!(
                "Member {} is encrypted or duplicated and was not read, so the directory main is unresolved; its index files were not used.",
                js(&manifest_path)
            ));
        } else if lookup && matches.len() == 1 {
            let manifest = matches[0];
            match read_manifest(bytes, manifest, max_manifest, &format!("Member {}", manifest.path)) {
                Err(message) if message.contains("byte budget") => {
                    directory_main = DirectoryMain::Unread;
                    limitations.push(format!(
                        "Member {} exceeds the {max_manifest}-byte manifest budget and was not read, so the directory main is unresolved; its index files were not used.",
                        js(&manifest.path)
                    ));
                }
                Err(message) => return Err(message),
                Ok(decoded) => {
                    examined += decoded.len();
                    directory_main = match decode_strict_utf8(&decoded) {
                        None => DirectoryMain::Malformed,
                        Some(text) => directory_manifest_main(main_path, &text),
                    };
                    if matches!(directory_main, DirectoryMain::Unread) {
                        limitations.push(format!(
                            "Member {} holds more than {JSON_VALUES} JSON values and was not parsed, so the directory main is unresolved; its index files were not used.",
                            js(&manifest.path)
                        ));
                    }
                    if matches!(directory_main, DirectoryMain::Malformed) {
                        limitations.push(format!(
                            "Member {} is not a JSON object, so the directory main does not resolve; its index files were not used.",
                            js(&manifest.path)
                        ));
                    }
                }
            }
        }
    }
    let main_entry = match &main_declared {
        None => None,
        Some(entry) => Some(match &main_path {
            None => json_entry(&entry.display(), false),
            Some(declared) => {
                let resolved = resolve_node_entry(declared, &member_paths, &directory_main, main_directory_only);
                json_entry(&resolved.path, resolved.present)
            }
        }),
    };
    let browser_suffix = match &browser_path {
        Some(path) if extname(path).is_empty() => ".js",
        _ => "",
    };
    let browser_entry = match &browser_declared {
        None => None,
        Some(entry) => Some(match &browser_path {
            None => json_entry(&entry.display(), false),
            Some(declared) => {
                let resolved = resolve_entry(declared, &[browser_suffix], &member_paths);
                json_entry(&resolved.path, resolved.present)
            }
        }),
    };
    let mut folded_members: Vec<(String, String)> = Vec::new();
    for file in &files {
        folded_members.push((file.path.to_lowercase(), file.path.clone()));
    }
    note_absent_entry(
        main_path.as_ref().and_then(|_| main_entry.as_ref()),
        directory_main.resolved_path(),
        &entry_suffixes(main_directory_only, &directory_main),
        &folded_members,
        &mut limitations,
    );
    note_absent_entry(
        browser_path.as_ref().and_then(|_| browser_entry.as_ref()),
        None,
        &[browser_suffix],
        &folded_members,
        &mut limitations,
    );
    let vsix_identity = vsix_parsed.as_ref().and_then(|parsed| parsed.identity.clone());
    let package_identity = package_parsed.as_ref().and_then(|parsed| parsed.identity.clone());
    let vsix_engine = vsix_parsed.as_ref().and_then(|parsed| parsed.engine.clone());
    let package_engine = package_parsed.as_ref().and_then(|parsed| parsed.engine.clone());
    let extension_kind = match package_parsed.as_ref().map(|parsed| parsed.extension_kind.clone()) {
        Some(kinds) if !kinds.is_empty() => kinds,
        _ => vsix_parsed.as_ref().map(|parsed| parsed.extension_kind.clone()).unwrap_or_default(),
    };
    let contents = files.iter().map(content_json).collect::<Vec<_>>();
    let coverage_status = if archive.account.clean() { "complete" } else { "unknown" };
    Ok(obj(vec![
        ("artifact", obj(vec![
            ("path", s(path)),
            ("sha256", s(digest)),
            ("bytes", n(bytes.len() as u64)),
        ])),
        ("vsix_identity", identity_json(vsix_identity.as_ref())),
        ("package_identity", package_identity_json(package_identity.as_ref())),
        ("identity_disagreements", Arr(identity_disagreements(vsix_identity.as_ref(), package_identity.as_ref()))),
        ("engine", obj(vec![
            ("vsixmanifest", opt_s(vsix_engine.as_deref())),
            ("package_json", opt_s(package_engine.as_deref())),
            ("disagreement", Bool(vsix_engine.is_some() && package_engine.is_some() && vsix_engine != package_engine)),
        ])),
        ("target_platform", opt_s(vsix_identity.as_ref().and_then(|item| item.target_platform.as_deref()))),
        ("entry_points", obj(vec![
            ("main", main_entry.unwrap_or(Null)),
            ("browser", browser_entry.unwrap_or(Null)),
        ])),
        ("activation_events", Arr(package_parsed.as_ref().map(|parsed| parsed.activation_events.iter().map(|event| obj(vec![
            ("event", s(event)),
            ("eager", Bool(event == "*" || event == "onStartupFinished")),
        ])).collect()).unwrap_or_default())),
        ("contributes", package_parsed.as_ref().map(|parsed| parsed.contributes.clone()).unwrap_or_else(empty_contributes)),
        ("extension_dependencies", declared_ids(
            vsix_parsed.as_ref().and_then(|parsed| parsed.dependencies.clone()),
            package_parsed.as_ref().and_then(|parsed| parsed.dependencies.clone()),
        )),
        ("extension_pack", declared_ids(
            vsix_parsed.as_ref().and_then(|parsed| parsed.pack.clone()),
            package_parsed.as_ref().and_then(|parsed| parsed.pack.clone()),
        )),
        ("extension_kind", Arr(extension_kind.iter().map(|item| s(item)).collect())),
        ("capabilities", package_parsed.as_ref().map(|parsed| parsed.capabilities.clone()).unwrap_or_else(empty_capabilities)),
        ("enabled_api_proposals", Arr(package_parsed.as_ref().map(|parsed| parsed.proposals.iter().map(|item| s(item)).collect()).unwrap_or_default())),
        ("assets", Arr(vsix_parsed.as_ref().map(|parsed| parsed.assets.clone()).unwrap_or_default())),
        ("signatures", obj(vec![
            ("p7s", Bool(present_folded.iter().any(|path| path == "extension.signature.p7s"))),
            ("manifest", Bool(present_folded.iter().any(|path| path == ".signature.manifest"))),
        ])),
        ("contents", Arr(contents)),
        ("member_kind_counts", kind_counts.json()),
        ("interesting_members", Arr(interesting)),
        ("duplicate_paths", Arr(duplicate_paths.iter().map(|path| s(path)).collect())),
        ("vsixmanifest", member_ref(vsix_index.and_then(|index| files.get(index)), vsix_bytes)),
        ("package_json", member_ref(package_index.and_then(|index| files.get(index)), package_bytes)),
        ("coverage", obj(vec![
            ("status", s(coverage_status)),
            ("entries", n(files.len() as u64)),
            ("examined_manifest_bytes", n(examined as u64)),
        ])),
        ("limitations", Arr(limitations.iter().map(|item| s(item)).collect())),
    ]))
}

struct ZipEntry {
    name: String,
    name_note: Option<String>,
    directory: bool,
    encrypted: bool,
    method: u16,
    crc: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
    external_attr: u32,
    data_descriptor: bool,
    zip64: bool,
}

struct ZipArchive {
    entries: Vec<ZipEntry>,
    account: Account,
}

struct Account {
    unaccounted_bytes: u64,
    unaccounted_ranges: u64,
    first_unaccounted: Option<u64>,
    unlocated: u64,
    unverified: u64,
}

impl Account {
    fn clean(&self) -> bool {
        self.unaccounted_ranges == 0 && self.unlocated == 0 && self.unverified == 0
    }
}

struct FileMember {
    source_name: String,
    path: String,
    kind: &'static str,
    traverses: bool,
    encrypted: bool,
    method: u16,
    crc: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
    external_attr: u32,
    data_descriptor: bool,
    sha: Option<String>,
    hashed_len: Option<u64>,
    classification: &'static str,
}

#[derive(Clone)]
struct Identity {
    id: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
    target_platform: Option<String>,
    display_name: Option<String>,
    description: Option<String>,
}

#[derive(Clone)]
struct PackageIdentity {
    name: Option<String>,
    publisher: Option<String>,
    version: Option<String>,
}

struct ParsedVsix {
    identity: Option<Identity>,
    engine: Option<String>,
    dependencies: Option<Vec<String>>,
    pack: Option<Vec<String>>,
    extension_kind: Vec<String>,
    assets: Vec<Json>,
}

struct ParsedPackage {
    identity: Option<PackageIdentity>,
    engine: Option<String>,
    main: Option<EntryPath>,
    main_directory_only: bool,
    browser: Option<EntryPath>,
    activation_events: Vec<String>,
    contributes: Json,
    dependencies: Option<Vec<String>>,
    pack: Option<Vec<String>>,
    extension_kind: Vec<String>,
    capabilities: Json,
    proposals: Vec<String>,
}

#[derive(Clone)]
enum EntryPath {
    Resolved(String),
    Escaped(String),
}

impl EntryPath {
    fn display(&self) -> String {
        match self {
            EntryPath::Resolved(path) | EntryPath::Escaped(path) => path.clone(),
        }
    }
}

struct ResolvedEntry {
    path: String,
    present: bool,
}

enum DirectoryMain {
    None,
    Main { path: String, directory_only: bool },
    Malformed,
    Unread,
}

impl DirectoryMain {
    fn stops(&self) -> bool {
        matches!(self, DirectoryMain::Malformed | DirectoryMain::Unread)
    }
    fn resolved_path(&self) -> Option<&str> {
        match self {
            DirectoryMain::Main { path, .. } => Some(path),
            _ => None,
        }
    }
}

enum XmlParse {
    Ok(ParsedVsix),
    Malformed,
    Unsupported,
    WrongRoot,
    Limit,
}

enum ReadFail {
    Limit,
    Broken(String),
}

#[derive(Default)]
struct KindCounts {
    vsixmanifest: u64,
    package_json: u64,
    content_types: u64,
    opc: u64,
    signature: u64,
    javascript: u64,
    native_addon: u64,
    wasm: u64,
    executable: u64,
    shell_script: u64,
    nested_archive: u64,
    unknown: u64,
}

impl KindCounts {
    fn add(&mut self, kind: &str) {
        let slot = match kind {
            "vsixmanifest" => &mut self.vsixmanifest,
            "package_json" => &mut self.package_json,
            "content_types" => &mut self.content_types,
            "opc" => &mut self.opc,
            "signature" => &mut self.signature,
            "javascript" => &mut self.javascript,
            "native_addon" => &mut self.native_addon,
            "wasm" => &mut self.wasm,
            "executable" => &mut self.executable,
            "shell_script" => &mut self.shell_script,
            "nested_archive" => &mut self.nested_archive,
            _ => &mut self.unknown,
        };
        *slot += 1;
    }
    fn json(&self) -> Json {
        obj(vec![
            ("vsixmanifest", n(self.vsixmanifest)),
            ("package_json", n(self.package_json)),
            ("content_types", n(self.content_types)),
            ("opc", n(self.opc)),
            ("signature", n(self.signature)),
            ("javascript", n(self.javascript)),
            ("native_addon", n(self.native_addon)),
            ("wasm", n(self.wasm)),
            ("executable", n(self.executable)),
            ("shell_script", n(self.shell_script)),
            ("nested_archive", n(self.nested_archive)),
            ("unknown", n(self.unknown)),
        ])
    }
}

fn read_zip(bytes: &[u8], max_entries: usize) -> Result<ZipArchive, String> {
    let eocd = find_eocd(bytes).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
    let disk = u16_at(bytes, eocd + 4).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
    let cd_disk = u16_at(bytes, eocd + 6).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
    let mut entries_on_disk = u16_at(bytes, eocd + 8).ok_or_else(|| domain("VS Code extension ZIP is truncated."))? as u64;
    let mut entry_total = u16_at(bytes, eocd + 10).ok_or_else(|| domain("VS Code extension ZIP is truncated."))? as u64;
    let mut cd_size = u32_at(bytes, eocd + 12).ok_or_else(|| domain("VS Code extension ZIP is truncated."))? as u64;
    let mut cd_offset = u32_at(bytes, eocd + 16).ok_or_else(|| domain("VS Code extension ZIP is truncated."))? as u64;
    let zip64 = entries_on_disk == 0xffff || entry_total == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff;
    if zip64 {
        let locator = eocd.checked_sub(20).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
        if bytes.get(locator..locator + 4) != Some(b"PK\x06\x07") {
            return Err(domain("VS Code extension ZIP is truncated."));
        }
        let zip64_offset = u64_at(bytes, locator + 8).ok_or_else(|| domain("VS Code extension ZIP is truncated."))? as usize;
        if bytes.get(zip64_offset..zip64_offset + 4) != Some(b"PK\x06\x06") {
            return Err(domain("VS Code extension ZIP is truncated."));
        }
        entry_total = u64_at(bytes, zip64_offset + 32).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
        entries_on_disk = u64_at(bytes, zip64_offset + 24).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
        cd_size = u64_at(bytes, zip64_offset + 40).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
        cd_offset = u64_at(bytes, zip64_offset + 48).ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
        let _ = entries_on_disk;
    } else if disk != 0 || cd_disk != 0 {
        return Err(domain("VS Code extension ZIP spans multiple disks."));
    }
    if cd_offset.saturating_add(cd_size) > eocd as u64 || cd_offset as usize > bytes.len() {
        return Err(domain("VS Code extension ZIP is truncated."));
    }
    let mut entries = Vec::new();
    let mut at = cd_offset as usize;
    let cd_end = cd_offset as usize + cd_size as usize;
    while at + 46 <= cd_end {
        if entries.len() >= max_entries {
            return Err(domain(&format!("VS Code extension ZIP exceeds the {max_entries}-entry budget.")));
        }
        if bytes.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(domain("VS Code extension ZIP is truncated."));
        }
        let flags = u16_at(bytes, at + 8).unwrap_or(0);
        let method = u16_at(bytes, at + 10).unwrap_or(0);
        let crc = u32_at(bytes, at + 16).unwrap_or(0);
        let mut compressed = u32_at(bytes, at + 20).unwrap_or(0) as u64;
        let mut uncompressed = u32_at(bytes, at + 24).unwrap_or(0) as u64;
        let name_len = u16_at(bytes, at + 28).unwrap_or(0) as usize;
        let extra_len = u16_at(bytes, at + 30).unwrap_or(0) as usize;
        let comment_len = u16_at(bytes, at + 32).unwrap_or(0) as usize;
        let mut local_offset = u32_at(bytes, at + 42).unwrap_or(0) as u64;
        let external_attr = u32_at(bytes, at + 38).unwrap_or(0);
        let name_at = at + 46;
        let extra_at = name_at + name_len;
        let next = extra_at + extra_len + comment_len;
        if next > cd_end || next > bytes.len() {
            return Err(domain("VS Code extension ZIP is truncated."));
        }
        let name_bytes = &bytes[name_at..name_at + name_len];
        let extra = &bytes[extra_at..extra_at + extra_len];
        let mut used_zip64 = false;
        if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff || local_offset == 0xffff_ffff {
            used_zip64 = true;
            let wide = zip64_extra(extra, uncompressed == 0xffff_ffff, compressed == 0xffff_ffff, local_offset == 0xffff_ffff)
                .ok_or_else(|| domain("VS Code extension ZIP is truncated."))?;
            if uncompressed == 0xffff_ffff {
                uncompressed = wide.0;
            }
            if compressed == 0xffff_ffff {
                compressed = wide.1;
            }
            if local_offset == 0xffff_ffff {
                local_offset = wide.2;
            }
            // The ZIP64 extra field widens sizes and offsets only; CRC-32 stays 32 bits.
        }
        let (name, name_note) = decode_name(name_bytes, flags & 0x800 != 0);
        let directory = name.ends_with('/') || name.ends_with('\\');
        entries.push(ZipEntry {
            name,
            name_note,
            directory,
            encrypted: flags & 0x1 != 0,
            method,
            crc,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            local_offset,
            external_attr,
            data_descriptor: flags & 0x8 != 0,
            zip64: used_zip64,
        });
        at = next;
        let _ = entry_total;
    }
    if at != cd_end {
        return Err(domain("VS Code extension ZIP is truncated."));
    }
    let account = account_members(bytes, &entries, cd_offset);
    Ok(ZipArchive { entries, account })
}

fn zip64_extra(extra: &[u8], want_uncomp: bool, want_comp: bool, want_offset: bool) -> Option<(u64, u64, u64)> {
    let mut at = 0usize;
    while at + 4 <= extra.len() {
        let id = u16_at(extra, at)?;
        let size = u16_at(extra, at + 2)? as usize;
        let body = extra.get(at + 4..at + 4 + size)?;
        if id == 0x0001 {
            let mut cursor = 0usize;
            let mut uncompressed = 0u64;
            let mut compressed = 0u64;
            let mut offset = 0u64;
            if want_uncomp {
                uncompressed = u64_at(body, cursor)?;
                cursor += 8;
            }
            if want_comp {
                compressed = u64_at(body, cursor)?;
                cursor += 8;
            }
            if want_offset {
                offset = u64_at(body, cursor)?;
            }
            return Some((uncompressed, compressed, offset));
        }
        at += 4 + size;
    }
    None
}

fn account_members(bytes: &[u8], entries: &[ZipEntry], directory_offset: u64) -> Account {
    let mut ordered: Vec<&ZipEntry> = entries.iter().collect();
    ordered.sort_by_key(|entry| entry.local_offset);
    let mut account = Account {
        unaccounted_bytes: 0,
        unaccounted_ranges: 0,
        first_unaccounted: None,
        unlocated: 0,
        unverified: 0,
    };
    let dir = directory_offset.min(bytes.len() as u64);
    let mut cursor = 0u64;
    for entry in ordered {
        let located = locate_local(bytes, entry, dir);
        let Some((data_off, local_compressed, deferred)) = located else {
            account.unlocated += 1;
            continue;
        };
        let end = data_off.saturating_add(entry.compressed_size);
        if end > dir || deferred != entry.data_descriptor {
            account.unverified += 1;
            continue;
        }
        if !deferred && local_compressed != Some(entry.compressed_size) {
            account.unverified += 1;
            continue;
        }
        if entry.local_offset > cursor {
            note_gap(&mut account, cursor, entry.local_offset);
        }
        if end > cursor {
            cursor = end;
        }
    }
    if dir > cursor {
        note_gap(&mut account, cursor, dir);
    }
    account
}

fn locate_local(bytes: &[u8], entry: &ZipEntry, dir: u64) -> Option<(u64, Option<u64>, bool)> {
    let offset = entry.local_offset;
    if offset.saturating_add(30) > dir {
        return None;
    }
    let at = offset as usize;
    let header = bytes.get(at..at + 30)?;
    if &header[0..4] != b"PK\x03\x04" {
        return None;
    }
    let flags = u16_at(header, 6)?;
    let name_len = u16_at(header, 26)? as u64;
    let extra_len = u16_at(header, 28)? as u64;
    let data_off = offset + 30 + name_len + extra_len;
    if data_off > dir {
        return None;
    }
    let compressed = u32_at(header, 18)?;
    let local_compressed = if compressed != 0xffff_ffff {
        Some(compressed as u64)
    } else if extra_len > 0 && data_off >= extra_len {
        let extra_at = (data_off - extra_len) as usize;
        let extra = bytes.get(extra_at..data_off as usize)?;
        zip64_extra(extra, u32_at(header, 22)? == 0xffff_ffff, true, false).map(|wide| wide.1)
    } else {
        None
    };
    Some((data_off, local_compressed, flags & 0x8 != 0))
}

fn note_gap(account: &mut Account, start: u64, end: u64) {
    if end <= start {
        return;
    }
    account.unaccounted_bytes += end - start;
    account.unaccounted_ranges += 1;
    if account.first_unaccounted.is_none() {
        account.first_unaccounted = Some(start);
    }
}

fn coverage_limitations(account: &Account) -> Vec<String> {
    let mut gaps = Vec::new();
    if account.unaccounted_ranges != 0 {
        gaps.push(format!(
            "ZIP central directory does not account for {} byte(s) in {} range(s) before it, first at offset {}; local entries it does not list may exist there.",
            account.unaccounted_bytes,
            account.unaccounted_ranges,
            account.first_unaccounted.unwrap_or(0)
        ));
    }
    if account.unlocated != 0 {
        gaps.push(format!(
            "{} ZIP central directory record(s) point at no local file header; the bytes they claim were not accounted for.",
            account.unlocated
        ));
    }
    if account.unverified != 0 {
        gaps.push(format!(
            "{} ZIP central directory record(s) have payload extents that conflict with or cannot be established from their local headers or required data descriptors; those claims were not used to establish complete coverage.",
            account.unverified
        ));
    }
    gaps
}

fn read_manifest(bytes: &[u8], member: &FileMember, maximum: usize, label: &str) -> Result<Vec<u8>, String> {
    match read_member_body(bytes, member, maximum) {
        Ok(body) => Ok(body),
        Err(ReadFail::Limit) => Err(domain(&format!("{label} exceeds the {maximum}-byte budget."))),
        Err(ReadFail::Broken(message)) => Err(domain(&message)),
    }
}

fn read_member_body(bytes: &[u8], member: &FileMember, maximum: usize) -> Result<Vec<u8>, ReadFail> {
    if member.uncompressed_size > maximum as u64 {
        return Err(ReadFail::Limit);
    }
    let Some((data_off, _, _)) = locate_local(bytes, &ZipEntry {
        name: String::new(),
        name_note: None,
        directory: false,
        encrypted: member.encrypted,
        method: member.method,
        crc: member.crc,
        compressed_size: member.compressed_size,
        uncompressed_size: member.uncompressed_size,
        local_offset: member.local_offset,
        external_attr: member.external_attr,
        data_descriptor: member.data_descriptor,
        zip64: false,
    }, bytes.len() as u64) else {
        return Err(ReadFail::Broken("VS Code extension ZIP is truncated.".into()));
    };
    let start = data_off as usize;
    let end = start.saturating_add(member.compressed_size as usize);
    if end > bytes.len() || member.compressed_size > usize::MAX as u64 {
        return Err(ReadFail::Broken("VS Code extension ZIP is truncated.".into()));
    }
    let compressed = &bytes[start..end];
    let plain = if member.method == 0 {
        if member.compressed_size != member.uncompressed_size {
            return Err(ReadFail::Broken("VS Code extension ZIP member length does not match its directory.".into()));
        }
        compressed.to_vec()
    } else if member.method == 8 {
        if member.uncompressed_size == 0 && compressed.is_empty() {
            Vec::new()
        } else {
            let expected = member.uncompressed_size as usize;
            match super::compression::inflate_capped(compressed, expected, expected.max(1), compressed.len().max(1)) {
                Ok(plain) => plain,
                Err(message) if message.contains("exceeds") => return Err(ReadFail::Limit),
                Err(message) => return Err(ReadFail::Broken(format!("VS Code extension ZIP member could not be inflated: {message}"))),
            }
        }
    } else {
        return Err(ReadFail::Broken(format!(
            "VS Code extension ZIP member uses compression method {}, which this reader does not decode.",
            member.method
        )));
    };
    if crc32(&plain) != member.crc {
        return Err(ReadFail::Broken("VS Code extension ZIP member CRC does not match its bytes.".into()));
    }
    Ok(plain)
}

fn unique_member(
    files: &[FileMember], counts: &[(String, usize)], cases: &[(String, Vec<String>)], logical: &str, limitations: &mut Vec<String>,
) -> Option<usize> {
    if !counts.iter().any(|(path, _)| path == logical) {
        if let Some((_, variants)) = cases.iter().find(|(folded, _)| folded == &logical.to_lowercase()) {
            for member in variants {
                limitations.push(format!(
                    "ZIP member {} matches {} only when case is ignored; it was not used as the manifest, as a case-sensitive file system would not load it.",
                    js(member),
                    js(logical)
                ));
            }
        }
    }
    if counts.iter().find(|(path, _)| path == logical).map(|(_, count)| *count) != Some(1) {
        return None;
    }
    files.iter().position(|file| file.path == logical)
}

fn content_json(file: &FileMember) -> Json {
    obj(vec![
        ("name", s(&file.source_name)),
        ("path", s(&file.path)),
        ("uncompressed_size", n(file.uncompressed_size)),
        ("compressed_size", n(file.compressed_size)),
        ("encrypted", Bool(file.encrypted)),
        ("kind", s(file.kind)),
        ("traverses", Bool(file.traverses)),
    ])
}

fn member_ref(member: Option<&FileMember>, bytes: Option<u64>) -> Json {
    match member {
        None => Null,
        Some(member) => obj(vec![
            ("path", s(&member.path)),
            ("bytes", match bytes {
                Some(bytes) => n(bytes),
                None => Null,
            }),
        ]),
    }
}

fn logical_path(name: &str) -> String {
    let mut text = name.replace('\\', "/");
    while text.starts_with("./") {
        text = text[2..].to_string();
    }
    text
}

fn path_traverses(name: &str) -> bool {
    let logical = logical_path(name);
    if logical.starts_with('/') || drive_absolute(&logical) {
        return true;
    }
    logical.split('/').any(|segment| segment == "..")
}

fn drive_absolute(logical: &str) -> bool {
    let bytes = logical.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes.len() == 2 || bytes[2] == b'/')
}

fn path_kind(logical: &str) -> &'static str {
    let lower = logical.to_lowercase();
    if lower == "[content_types].xml" {
        return "content_types";
    }
    if lower == "extension.vsixmanifest" {
        return "vsixmanifest";
    }
    if lower == "extension/package.json" {
        return "package_json";
    }
    if lower == "extension.signature.p7s"
        || lower == ".signature.manifest"
        || lower.ends_with("/extension.signature.p7s")
        || lower.ends_with("/.signature.manifest")
    {
        return "signature";
    }
    if lower == "_rels/.rels" || lower.starts_with("_rels/") || lower.ends_with(".rels") {
        return "opc";
    }
    let base = file_name(&lower);
    if base.ends_with(".node") {
        return "native_addon";
    }
    if base.ends_with(".wasm") {
        return "wasm";
    }
    if base.ends_with(".sh") || base.ends_with(".bash") || base.ends_with(".ps1") || base.ends_with(".cmd") || base.ends_with(".bat") {
        return "shell_script";
    }
    if base.ends_with(".exe") || base.ends_with(".com") || base.ends_with(".dll") || base.ends_with(".dylib") || versioned_so(&base) {
        return "executable";
    }
    if [".zip", ".vsix", ".nupkg", ".jar", ".war", ".ear", ".tar", ".gz", ".tgz", ".7z", ".rar"].iter().any(|suffix| base.ends_with(suffix)) {
        return "nested_archive";
    }
    if base.ends_with(".js") || base.ends_with(".cjs") || base.ends_with(".mjs") {
        return "javascript";
    }
    "unknown"
}

fn file_name(logical: &str) -> &str {
    logical.rsplit('/').next().unwrap_or(logical)
}

fn extname(path: &str) -> &str {
    let base = file_name(path);
    match base.rfind('.') {
        Some(dot) if dot > 0 => &base[dot..],
        _ => "",
    }
}

fn versioned_so(base: &str) -> bool {
    let Some(at) = base.rfind(".so") else { return false };
    let mut rest = &base[at + 3..];
    if !rest.is_empty() && !rest.starts_with('.') {
        return false;
    }
    while let Some(stripped) = rest.strip_prefix('.') {
        let digits = stripped.chars().take_while(|ch| ch.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        rest = &stripped[digits..];
    }
    rest.is_empty()
}

fn interesting_kind(kind: &str) -> bool {
    matches!(kind, "native_addon" | "wasm" | "executable" | "shell_script" | "nested_archive")
}

fn magic_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 2 && bytes[0] == 0x23 && bytes[1] == 0x21 {
        return Some("shell_script");
    }
    if bytes.len() < 4 {
        return None;
    }
    let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if b == [0x00, 0x61, 0x73, 0x6d] {
        return Some("wasm");
    }
    if b == [0x7f, 0x45, 0x4c, 0x46] || (b[0] == 0x4d && b[1] == 0x5a) {
        return Some("executable");
    }
    let be = u32::from_be_bytes(b);
    if matches!(be, 0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe | 0xcafebabe | 0xbebafeca) {
        return Some("executable");
    }
    if b[0] == 0x50 && b[1] == 0x4b && matches!(b[2], 0x03 | 0x05 | 0x07) {
        return Some("nested_archive");
    }
    if bytes[0] == 0x1f && bytes[1] == 0x8b {
        return Some("nested_archive");
    }
    if b == [0x37, 0x7a, 0xbc, 0xaf] {
        return Some("nested_archive");
    }
    None
}

fn resolve_kind(path_kind: &str, magic: Option<&str>) -> (&'static str, &'static str) {
    match magic {
        None => (static_kind(path_kind), "inferred"),
        Some(magic) if path_kind == "unknown" || path_kind == magic => (static_kind(magic), "observed"),
        Some("executable") if path_kind == "native_addon" => ("native_addon", "observed"),
        _ => (static_kind(path_kind), "inferred"),
    }
}

fn static_kind(kind: &str) -> &'static str {
    match kind {
        "vsixmanifest" => "vsixmanifest",
        "package_json" => "package_json",
        "content_types" => "content_types",
        "opc" => "opc",
        "signature" => "signature",
        "javascript" => "javascript",
        "native_addon" => "native_addon",
        "wasm" => "wasm",
        "executable" => "executable",
        "shell_script" => "shell_script",
        "nested_archive" => "nested_archive",
        _ => "unknown",
    }
}

fn unix_executable(attr: u32) -> bool {
    let mode = (attr >> 16) & 0xffff;
    let kind = mode & 0o170000;
    if kind != 0 && kind != 0o100000 {
        return false;
    }
    mode & 0o111 != 0
}

fn decode_name(bytes: &[u8], utf8: bool) -> (String, Option<String>) {
    if utf8 {
        return match String::from_utf8(bytes.to_vec()) {
            Ok(name) => (name, None),
            Err(_) => (String::from_utf8_lossy(bytes).into_owned(), Some("ZIP name is not valid UTF-8.".into())),
        };
    }
    let mut name = String::new();
    for byte in bytes {
        name.push(cp437(*byte));
    }
    let note = if bytes.iter().any(|byte| *byte >= 0x80) {
        Some(format!("ZIP name uses CP437 fallback; source encoding unverified; raw hex: {}.", hex_bytes(bytes)))
    } else {
        None
    };
    (name, note)
}

fn cp437(byte: u8) -> char {
    const MAP: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■";
    if byte < 0x80 {
        return byte as char;
    }
    MAP.chars().nth((byte - 0x80) as usize).unwrap_or('\u{FFFD}')
}

fn parse_vsix_xml(text: &str, present: &[String]) -> XmlParse {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.to_ascii_lowercase().contains("<!doctype") {
        return XmlParse::Unsupported;
    }
    let mut nodes = 0usize;
    match parse_xml_root(&normalized, &mut nodes, XML_NODES) {
        Err(XmlFail::Limit) => XmlParse::Limit,
        Err(XmlFail::Unsupported) => XmlParse::Unsupported,
        Err(XmlFail::Malformed) => XmlParse::Malformed,
        Ok(root) => {
            if root.local != "PackageManifest" {
                return XmlParse::WrongRoot;
            }
            XmlParse::Ok(vsix_from_root(&root, present))
        }
    }
}

struct XmlNode {
    local: String,
    ns: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

enum XmlFail {
    Malformed,
    Unsupported,
    Limit,
}

fn parse_xml_root(text: &str, nodes: &mut usize, max_nodes: usize) -> Result<XmlNode, XmlFail> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    skip_xml_misc(bytes, &mut at)?;
    let (node, next) = parse_xml_element(bytes, at, nodes, max_nodes, "", &[])?;
    at = next;
    skip_xml_misc(bytes, &mut at)?;
    if at != bytes.len() {
        return Err(XmlFail::Malformed);
    }
    Ok(node)
}

fn skip_xml_misc(bytes: &[u8], at: &mut usize) -> Result<(), XmlFail> {
    loop {
        skip_ws(bytes, at);
        if bytes.get(*at..*at + 4) == Some(b"<!--") {
            let Some(end) = find_slice(bytes, *at + 4, b"-->") else { return Err(XmlFail::Malformed) };
            *at = end + 3;
            continue;
        }
        if bytes.get(*at..*at + 2) == Some(b"<?") {
            let Some(end) = find_slice(bytes, *at + 2, b"?>") else { return Err(XmlFail::Malformed) };
            *at = end + 2;
            continue;
        }
        if bytes.get(*at..*at + 2) == Some(b"<!") {
            return Err(XmlFail::Unsupported);
        }
        return Ok(());
    }
}

fn parse_xml_element(
    bytes: &[u8], at: usize, nodes: &mut usize, max_nodes: usize, parent_ns: &str, prefixes: &[(String, String)],
) -> Result<(XmlNode, usize), XmlFail> {
    if *nodes >= max_nodes {
        return Err(XmlFail::Limit);
    }
    *nodes += 1;
    if bytes.get(at) != Some(&b'<') {
        return Err(XmlFail::Malformed);
    }
    let mut cursor = at + 1;
    let (raw_name, next) = read_name(bytes, cursor)?;
    cursor = next;
    let mut attrs = Vec::new();
    let mut self_closing = false;
    loop {
        skip_ws(bytes, &mut cursor);
        match bytes.get(cursor) {
            Some(b'>') => {
                cursor += 1;
                break;
            }
            Some(b'/') if bytes.get(cursor + 1) == Some(&b'>') => {
                self_closing = true;
                cursor += 2;
                break;
            }
            Some(_) => {
                let (key, value, next) = read_attr(bytes, cursor)?;
                attrs.push((key, value));
                cursor = next;
            }
            None => return Err(XmlFail::Malformed),
        }
    }
    let (ns, child_prefixes) = element_namespace(&raw_name, &attrs, parent_ns, prefixes);
    let local = split_name(&raw_name).1.to_string();
    if self_closing {
        return Ok((XmlNode { local, ns, attrs, children: Vec::new(), text: String::new() }, cursor));
    }
    let mut children = Vec::new();
    let mut text = String::new();
    loop {
        if cursor >= bytes.len() {
            return Err(XmlFail::Malformed);
        }
        if bytes.get(cursor..cursor + 2) == Some(b"</") {
            cursor += 2;
            let (close, next) = read_name(bytes, cursor)?;
            cursor = next;
            skip_ws(bytes, &mut cursor);
            if bytes.get(cursor) != Some(&b'>') || close != raw_name {
                return Err(XmlFail::Malformed);
            }
            return Ok((XmlNode { local, ns, attrs, children, text }, cursor + 1));
        }
        if bytes.get(cursor..cursor + 9) == Some(b"<![CDATA[") {
            let Some(end) = find_slice(bytes, cursor + 9, b"]]>") else { return Err(XmlFail::Malformed) };
            text.push_str(&decode_utf8_lossy(&bytes[cursor + 9..end]));
            cursor = end + 3;
            continue;
        }
        if bytes[cursor] == b'<' {
            let (child, next) = parse_xml_element(bytes, cursor, nodes, max_nodes, &ns, &child_prefixes)?;
            children.push(child);
            cursor = next;
            continue;
        }
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b'<' {
            cursor += 1;
        }
        text.push_str(&unescape(&decode_utf8_lossy(&bytes[start..cursor])));
    }
}

fn element_namespace(
    raw_name: &str, attrs: &[(String, String)], parent_ns: &str, prefixes: &[(String, String)],
) -> (String, Vec<(String, String)>) {
    let mut ns = parent_ns.to_string();
    let mut local_prefixes = prefixes.to_vec();
    for (key, value) in attrs {
        if key == "xmlns" {
            ns = value.clone();
        } else if let Some(prefix) = key.strip_prefix("xmlns:") {
            local_prefixes.push((prefix.to_string(), value.clone()));
        }
    }
    let (prefix, _) = split_name(raw_name);
    if !prefix.is_empty() {
        if let Some((_, uri)) = local_prefixes.iter().rev().find(|(name, _)| name == prefix) {
            ns = uri.clone();
        }
    }
    (ns, local_prefixes)
}

fn read_name(bytes: &[u8], at: usize) -> Result<(String, usize), XmlFail> {
    let mut cursor = at;
    while cursor < bytes.len() && is_name_byte(bytes[cursor]) {
        cursor += 1;
    }
    if cursor == at {
        return Err(XmlFail::Malformed);
    }
    Ok((decode_utf8_lossy(&bytes[at..cursor]), cursor))
}

fn read_attr(bytes: &[u8], at: usize) -> Result<(String, String, usize), XmlFail> {
    let (name, mut cursor) = read_name(bytes, at)?;
    skip_ws(bytes, &mut cursor);
    if bytes.get(cursor) != Some(&b'=') {
        return Err(XmlFail::Malformed);
    }
    cursor += 1;
    skip_ws(bytes, &mut cursor);
    let quote = *bytes.get(cursor).ok_or(XmlFail::Malformed)?;
    if quote != b'"' && quote != b'\'' {
        return Err(XmlFail::Malformed);
    }
    cursor += 1;
    let start = cursor;
    while cursor < bytes.len() && bytes[cursor] != quote {
        cursor += 1;
    }
    if cursor >= bytes.len() {
        return Err(XmlFail::Malformed);
    }
    let value = unescape(&decode_utf8_lossy(&bytes[start..cursor]));
    Ok((name, value, cursor + 1))
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
}

fn split_name(name: &str) -> (&str, &str) {
    match name.split_once(':') {
        Some((prefix, local)) => (prefix, local),
        None => ("", name),
    }
}

fn skip_ws(bytes: &[u8], at: &mut usize) {
    while bytes.get(*at).is_some_and(|byte| byte.is_ascii_whitespace()) {
        *at += 1;
    }
}

fn find_slice(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    bytes.get(from..)?.windows(needle.len()).position(|window| window == needle).map(|offset| from + offset)
}

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut token = String::new();
        while let Some(next) = chars.peek().copied() {
            chars.next();
            if next == ';' {
                break;
            }
            token.push(next);
            if token.len() > 16 {
                break;
            }
        }
        let decoded = if let Some(hex) = token.strip_prefix("#x").or_else(|| token.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = token.strip_prefix('#') {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            Some(match token.as_str() {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => '\u{FFFD}',
            })
        };
        out.push(decoded.unwrap_or('\u{FFFD}'));
    }
    out
}

fn vsix_from_root(root: &XmlNode, present: &[String]) -> ParsedVsix {
    let ns = root.ns.as_str();
    let metadata = child_named(root, "Metadata", ns);
    let identity_element = metadata.and_then(|node| child_named(node, "Identity", ns));
    let properties = metadata.and_then(|node| child_named(node, "Properties", ns));
    let mut property_ids: Vec<(String, String)> = Vec::new();
    if let Some(properties) = properties {
        for property in children_named(properties, "Property", ns) {
            if let (Some(id), Some(value)) = (attr(property, "Id"), attr(property, "Value")) {
                if !property_ids.iter().any(|(known, _)| known == &id) {
                    property_ids.push((id, value));
                }
            }
        }
    }
    let assets_element = child_named(root, "Assets", ns);
    let assets = assets_element.map(|node| {
        children_named(node, "Asset", ns).into_iter().map(|asset| {
            let path = attr(asset, "Path");
            let logical = path.as_deref().map(logical_path);
            let present_flag = match &logical {
                None => Null,
                Some(logical) => Bool(present.iter().any(|item| item == &logical.to_lowercase())),
            };
            obj(vec![
                ("type", opt_s(attr(asset, "Type").as_deref())),
                ("path", opt_s(path.as_deref())),
                ("present", present_flag),
            ])
        }).collect::<Vec<_>>()
    }).unwrap_or_default();
    let display_name = metadata.and_then(|node| child_named(node, "DisplayName", ns)).and_then(|node| trimmed_text(node));
    let description = metadata.and_then(|node| child_named(node, "Description", ns)).and_then(|node| trimmed_text(node));
    let identity = if identity_element.is_none() && display_name.is_none() && description.is_none() {
        None
    } else {
        Some(Identity {
            id: identity_element.as_ref().and_then(|node| attr(node, "Id")),
            version: identity_element.as_ref().and_then(|node| attr(node, "Version")),
            publisher: identity_element.as_ref().and_then(|node| attr(node, "Publisher")),
            target_platform: identity_element.as_ref().and_then(|node| attr(node, "TargetPlatform")),
            display_name,
            description,
        })
    };
    let property = |id: &str| property_ids.iter().find(|(key, _)| key == id).map(|(_, value)| value.clone());
    ParsedVsix {
        identity,
        engine: property("Microsoft.VisualStudio.Code.Engine"),
        dependencies: Some(parse_extension_list_text(property("Microsoft.VisualStudio.Code.ExtensionDependencies").as_deref())),
        pack: Some(parse_extension_list_text(property("Microsoft.VisualStudio.Code.ExtensionPack").as_deref())),
        extension_kind: parse_extension_list_text(property("Microsoft.VisualStudio.Code.ExtensionKind").as_deref()),
        assets,
    }
}

fn child_named<'a>(node: &'a XmlNode, name: &str, ns: &str) -> Option<&'a XmlNode> {
    node.children.iter().find(|child| child.local == name && child.ns == ns)
}

fn children_named<'a>(node: &'a XmlNode, name: &str, ns: &str) -> Vec<&'a XmlNode> {
    node.children.iter().filter(|child| child.local == name && child.ns == ns).collect()
}

fn attr(node: &XmlNode, name: &str) -> Option<String> {
    node.attrs.iter().find(|(key, _)| split_name(key).1 == name).and_then(|(_, value)| nonempty(value))
}

fn trimmed_text(node: &XmlNode) -> Option<String> {
    nonempty(node.text.trim())
}

fn nonempty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_string()) }
}

fn parse_extension_list_text(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else { return Vec::new() };
    parse_extension_list(&Json::Str(value.to_string()))
}

fn parse_package_json(text: &str, limitations: &mut Vec<String>) -> ParsedPackage {
    let empty = || ParsedPackage {
        identity: None,
        engine: None,
        main: None,
        main_directory_only: false,
        browser: None,
        activation_events: Vec::new(),
        contributes: empty_contributes(),
        dependencies: None,
        pack: None,
        extension_kind: Vec::new(),
        capabilities: empty_capabilities(),
        proposals: Vec::new(),
    };
    let value = match parse_json(text) {
        Ok(value) => value,
        Err(_) => {
            limitations.push("The selected extension/package.json is not well-formed JSON.".into());
            return empty();
        }
    };
    let Obj(record) = &value else {
        limitations.push("The selected extension/package.json is not well-formed JSON.".into());
        return empty();
    };
    let engines = record.get("engines");
    let engine = engines.and_then(|value| match value {
        Obj(map) => map.get("vscode").and_then(|value| value.text().ok()).and_then(nonempty),
        _ => None,
    });
    let contributes_raw = record.get("contributes").and_then(|value| match value {
        Obj(map) => Some(map),
        _ => None,
    });
    if contributes_raw.is_some_and(|map| map.iter_insertion_order().any(|(key, _)| key.is_empty())) {
        limitations.push("extension/package.json contributes has an empty key; it is not listed in contributes.keys.".into());
    }
    let command_rows: Vec<&Json> = match contributes_raw.and_then(|map| map.get("commands")) {
        Some(Arr(items)) => items.iter().collect(),
        Some(item @ Obj(_)) => vec![item],
        _ => Vec::new(),
    };
    let keys = contributes_raw.map(|map| {
        map.iter_insertion_order().filter(|(key, _)| !key.is_empty()).map(|(key, item)| {
            let count = if key == "commands" { command_rows.len() } else { contribute_count(item) };
            obj(vec![("name", s(key)), ("count", n(count as u64))])
        }).collect::<Vec<_>>()
    }).unwrap_or_default();
    let omitted = command_rows.len().saturating_sub(COMMANDS_CAP);
    let commands = command_rows.iter().take(COMMANDS_CAP).map(|item| {
        let Obj(command) = item else { return obj(vec![("command", Null), ("title", Null)]); };
        let command_id = command.get("command").and_then(|value| value.text().ok()).filter(|text| !text.is_empty()).map(str::to_string);
        let title = command.get("title").and_then(|value| value.text().ok()).and_then(nonempty);
        obj(vec![("command", opt_s(command_id.as_deref())), ("title", opt_s(title.as_deref()))])
    }).collect::<Vec<_>>();
    let capabilities_raw = record.get("capabilities").and_then(|value| match value { Obj(map) => Some(map), _ => None });
    ParsedPackage {
        identity: Some(PackageIdentity {
            name: record.get("name").and_then(|value| value.text().ok()).and_then(nonempty),
            publisher: record.get("publisher").and_then(|value| value.text().ok()).and_then(nonempty),
            version: record.get("version").and_then(|value| value.text().ok()).and_then(nonempty),
        }),
        engine,
        main: package_entry_path(record.get("main")),
        main_directory_only: package_directory_only(record.get("main")),
        browser: package_entry_path(record.get("browser")),
        activation_events: literal_strings(record.get("activationEvents")),
        contributes: obj(vec![
            ("keys", Arr(keys)),
            ("commands", Arr(commands)),
            ("commands_total", n(command_rows.len() as u64)),
            ("commands_omitted", n(omitted as u64)),
        ]),
        dependencies: Some(parse_extension_list(record.get("extensionDependencies").unwrap_or(&Null))),
        pack: Some(parse_extension_list(record.get("extensionPack").unwrap_or(&Null))),
        extension_kind: parse_extension_list(record.get("extensionKind").unwrap_or(&Null)),
        capabilities: obj(vec![
            ("untrusted_workspaces", capability_value(capabilities_raw.and_then(|map| map.get("untrustedWorkspaces")))),
            ("virtual_workspaces", capability_value(capabilities_raw.and_then(|map| map.get("virtualWorkspaces")))),
        ]),
        proposals: literal_strings(record.get("enabledApiProposals")),
    }
}

fn contribute_count(value: &Json) -> usize {
    match value {
        Arr(items) => items.len(),
        Obj(map) => map.len(),
        _ => 1,
    }
}

fn literal_strings(value: Option<&Json>) -> Vec<String> {
    let items: Vec<&Json> = match value {
        Some(Arr(items)) => items.iter().collect(),
        Some(item @ Json::Str(_)) => vec![item],
        _ => return Vec::new(),
    };
    let mut seen = Vec::new();
    for item in items {
        if let Ok(text) = item.text() {
            if text.is_empty() || seen.iter().any(|known: &String| known == text) {
                continue;
            }
            seen.push(text.to_string());
        }
    }
    seen
}

fn parse_extension_list(value: &Json) -> Vec<String> {
    let items: Vec<String> = match value {
        Json::Str(text) => text.split(',').map(str::to_string).collect(),
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect(),
        _ => return Vec::new(),
    };
    let mut seen = Vec::new();
    for item in items {
        let id = item.trim();
        if id.is_empty() || seen.iter().any(|known: &String| known == id) {
            continue;
        }
        seen.push(id.to_string());
    }
    seen
}

fn capability_value(value: Option<&Json>) -> Json {
    let Some(value) = value else { return Null };
    match value {
        Bool(flag) => obj(vec![("supported", s(if *flag { "true" } else { "false" })), ("description", Null)]),
        Json::Str(text) => match nonempty(text) {
            None => Null,
            Some(text) => obj(vec![("supported", s(&text)), ("description", Null)]),
        },
        Obj(map) => {
            let supported = match map.get("supported") {
                Some(Bool(flag)) => Some(if *flag { "true".to_string() } else { "false".to_string() }),
                Some(Json::Str(text)) => nonempty(text),
                _ => None,
            };
            let description = map.get("description").and_then(|value| value.text().ok()).and_then(nonempty);
            if supported.is_none() && description.is_none() {
                Null
            } else {
                obj(vec![("supported", opt_s(supported.as_deref())), ("description", opt_s(description.as_deref()))])
            }
        }
        _ => Null,
    }
}

fn package_entry_path(value: Option<&Json>) -> Option<EntryPath> {
    let text = value?.text().ok()?;
    if text.is_empty() {
        return None;
    }
    let relative = text.trim_start_matches('/');
    let mut segments = Vec::new();
    for segment in relative.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if segments.pop().is_none() {
                return Some(EntryPath::Escaped(format!("extension/{relative}")));
            }
        } else {
            segments.push(segment);
        }
    }
    Some(EntryPath::Resolved(if segments.is_empty() {
        "extension".to_string()
    } else {
        format!("extension/{}", segments.join("/"))
    }))
}

fn package_directory_only(value: Option<&Json>) -> bool {
    let Ok(text) = value.map(Json::text).unwrap_or(Ok("")) else { return false };
    text.ends_with('/') || text == "." || text == ".." || text.ends_with("/.") || text.ends_with("/..")
}

fn directory_manifest_main(directory: &str, text: &str) -> DirectoryMain {
    if count_json_values(text, JSON_VALUES) > JSON_VALUES {
        return DirectoryMain::Unread;
    }
    let Ok(value) = parse_json(text) else { return DirectoryMain::Malformed };
    let Obj(record) = value else { return DirectoryMain::Malformed };
    let Some(main) = record.get("main").and_then(|value| value.text().ok()) else { return DirectoryMain::None };
    if main.is_empty() || main.starts_with('/') {
        return DirectoryMain::None;
    }
    let mut segments = Vec::new();
    for segment in format!("{directory}/{main}").split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if segments.len() <= 1 {
                return DirectoryMain::None;
            }
            segments.pop();
        } else {
            segments.push(segment.to_string());
        }
    }
    if segments.is_empty() {
        DirectoryMain::None
    } else {
        DirectoryMain::Main {
            directory_only: segments.len() == 1 && segments[0] == "extension",
            path: segments.join("/"),
        }
    }
}

fn resolve_entry(declared: &str, suffixes: &[&str], members: &[String]) -> ResolvedEntry {
    for suffix in suffixes {
        let candidate = format!("{declared}{suffix}");
        if members.iter().any(|path| path == &candidate) {
            return ResolvedEntry { path: candidate, present: true };
        }
    }
    ResolvedEntry { path: declared.to_string(), present: false }
}

fn resolve_node_entry(declared: &str, members: &[String], directory_main: &DirectoryMain, directory_only: bool) -> ResolvedEntry {
    if !directory_only {
        let as_file = resolve_entry(declared, NODE_FILES, members);
        if as_file.present {
            return as_file;
        }
    }
    if directory_main.stops() {
        return ResolvedEntry { path: declared.to_string(), present: false };
    }
    if let DirectoryMain::Main { path, directory_only } = directory_main {
        let suffixes: Vec<&str> = if *directory_only {
            NODE_INDEX.to_vec()
        } else {
            NODE_FILES.iter().copied().chain(NODE_INDEX.iter().copied()).collect()
        };
        let via = resolve_entry(path, &suffixes, members);
        if via.present {
            return via;
        }
    }
    resolve_entry(declared, NODE_INDEX, members)
}

fn entry_suffixes(directory_only: bool, directory_main: &DirectoryMain) -> Vec<&'static str> {
    let mut suffixes = Vec::new();
    if !directory_only {
        suffixes.extend(NODE_FILES.iter().copied());
    }
    if !directory_main.stops() {
        suffixes.extend(NODE_INDEX.iter().copied());
    }
    suffixes
}

fn note_absent_entry(entry: Option<&Json>, nested: Option<&str>, suffixes: &[&str], folded: &[(String, String)], limitations: &mut Vec<String>) {
    let Some(entry) = entry else { return };
    if entry.get("present") == Ok(&Bool(true)) {
        return;
    }
    let Ok(path) = entry.get("path").and_then(Json::text) else { return };
    let backslash = if path.contains('\\') {
        Some(path.to_string())
    } else {
        nested.filter(|path| path.contains('\\')).map(str::to_string)
    };
    if let Some(backslash) = backslash {
        limitations.push(format!(
            "Entry point {} contains a backslash and is reported absent, as Node on POSIX treats \"\\\\\" as a literal filename character.",
            js(&backslash)
        ));
    }
    for suffix in suffixes {
        let candidate = format!("{path}{suffix}");
        if let Some((_, member)) = folded.iter().find(|(folded, member)| folded == &candidate.to_lowercase() && member != &candidate) {
            limitations.push(format!(
                "Entry point {} matches member {} only when case is ignored; it is reported absent, as a case-sensitive file system would not load it.",
                js(&candidate),
                js(member)
            ));
            break;
        }
    }
}

fn json_entry(path: &str, present: bool) -> Json {
    obj(vec![("path", s(path)), ("present", Bool(present))])
}

fn identity_json(identity: Option<&Identity>) -> Json {
    let Some(identity) = identity else { return Null };
    obj(vec![
        ("id", opt_s(identity.id.as_deref())),
        ("version", opt_s(identity.version.as_deref())),
        ("publisher", opt_s(identity.publisher.as_deref())),
        ("target_platform", opt_s(identity.target_platform.as_deref())),
        ("display_name", opt_s(identity.display_name.as_deref())),
        ("description", opt_s(identity.description.as_deref())),
    ])
}

fn package_identity_json(identity: Option<&PackageIdentity>) -> Json {
    let Some(identity) = identity else { return Null };
    obj(vec![
        ("name", opt_s(identity.name.as_deref())),
        ("publisher", opt_s(identity.publisher.as_deref())),
        ("version", opt_s(identity.version.as_deref())),
    ])
}

fn identity_disagreements(vsix: Option<&Identity>, package: Option<&PackageIdentity>) -> Vec<Json> {
    let (Some(vsix), Some(package)) = (vsix, package) else { return Vec::new() };
    let mut out = Vec::new();
    let expected = match (&package.publisher, &package.name) {
        (Some(publisher), Some(name)) => Some(format!("{publisher}.{name}")),
        _ => package.name.clone(),
    };
    if let (Some(id), Some(expected)) = (&vsix.id, &expected) {
        if id != expected && Some(id) != package.name.as_ref() {
            out.push(obj(vec![("field", s("id")), ("vsixmanifest", s(id)), ("package_json", s(expected))]));
        }
    }
    if let (Some(left), Some(right)) = (&vsix.publisher, &package.publisher) {
        if left != right {
            out.push(obj(vec![("field", s("publisher")), ("vsixmanifest", s(left)), ("package_json", s(right))]));
        }
    }
    if let (Some(left), Some(right)) = (&vsix.version, &package.version) {
        if left != right {
            out.push(obj(vec![("field", s("version")), ("vsixmanifest", s(left)), ("package_json", s(right))]));
        }
    }
    out
}

fn declared_ids(vsix: Option<Vec<String>>, package: Option<Vec<String>>) -> Json {
    let disagreement = match (&vsix, &package) {
        (Some(left), Some(right)) => !same_ids(left, right),
        _ => false,
    };
    obj(vec![
        ("vsixmanifest", opt_list(vsix)),
        ("package_json", opt_list(package)),
        ("disagreement", Bool(disagreement)),
    ])
}

fn same_ids(left: &[String], right: &[String]) -> bool {
    left.len() == right.len() && left.iter().all(|id| right.iter().any(|other| other == id))
}

fn opt_list(items: Option<Vec<String>>) -> Json {
    match items {
        None => Null,
        Some(items) => Arr(items.iter().map(|item| s(item)).collect()),
    }
}

fn empty_contributes() -> Json {
    obj(vec![
        ("keys", Arr(Vec::new())),
        ("commands", Arr(Vec::new())),
        ("commands_total", n(0)),
        ("commands_omitted", n(0)),
    ])
}

fn empty_capabilities() -> Json {
    obj(vec![("untrusted_workspaces", Null), ("virtual_workspaces", Null)])
}

fn count_json_values(source: &str, limit: usize) -> usize {
    let chars: Vec<char> = source.chars().collect();
    let mut values = 0usize;
    let mut in_string = false;
    let mut in_token = false;
    let mut index = 0usize;
    while index < chars.len() {
        let code = chars[index] as u32;
        if in_string {
            if code == 0x5c {
                index += 1;
            } else if code == 0x22 {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if json_token_unit(code) {
            if in_token {
                index += 1;
                continue;
            }
            in_token = true;
        } else {
            in_token = false;
            if code == 0x22 {
                in_string = true;
            } else if code != 0x7b && code != 0x5b {
                index += 1;
                continue;
            }
        }
        values += 1;
        if values > limit {
            return values;
        }
        index += 1;
    }
    values
}

fn json_token_unit(code: u32) -> bool {
    (0x30..=0x39).contains(&code)
        || (0x41..=0x5a).contains(&code)
        || (0x61..=0x7a).contains(&code)
        || code == 0x2b
        || code == 0x2d
        || code == 0x2e
}

fn parse_json(text: &str) -> Result<Json, ()> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    let value = parse_json_value(bytes, &mut at, 0)?;
    json_skip(bytes, &mut at);
    if at != bytes.len() {
        return Err(());
    }
    Ok(value)
}

fn parse_json_value(bytes: &[u8], at: &mut usize, depth: usize) -> Result<Json, ()> {
    if depth > 2048 {
        return Err(());
    }
    json_skip(bytes, at);
    let byte = *bytes.get(*at).ok_or(())?;
    match byte {
        b'{' => parse_json_object(bytes, at, depth),
        b'[' => parse_json_array(bytes, at, depth),
        b'"' => Ok(Json::Str(parse_json_string(bytes, at)?)),
        b't' => json_literal(bytes, at, b"true", Bool(true)),
        b'f' => json_literal(bytes, at, b"false", Bool(false)),
        b'n' => json_literal(bytes, at, b"null", Null),
        b'-' | b'0'..=b'9' => parse_json_number(bytes, at),
        _ => Err(()),
    }
}

fn parse_json_object(bytes: &[u8], at: &mut usize, depth: usize) -> Result<Json, ()> {
    *at += 1;
    let mut fields = crate::JsonObject::new();
    json_skip(bytes, at);
    if bytes.get(*at) == Some(&b'}') {
        *at += 1;
        return Ok(Obj(fields));
    }
    loop {
        json_skip(bytes, at);
        if bytes.get(*at) != Some(&b'"') {
            return Err(());
        }
        let key = parse_json_string(bytes, at)?;
        json_skip(bytes, at);
        if bytes.get(*at) != Some(&b':') {
            return Err(());
        }
        *at += 1;
        let value = parse_json_value(bytes, at, depth + 1)?;
        fields.insert(key, value);
        json_skip(bytes, at);
        match bytes.get(*at) {
            Some(b',') => *at += 1,
            Some(b'}') => {
                *at += 1;
                return Ok(Obj(fields));
            }
            _ => return Err(()),
        }
    }
}

fn parse_json_array(bytes: &[u8], at: &mut usize, depth: usize) -> Result<Json, ()> {
    *at += 1;
    let mut items = Vec::new();
    json_skip(bytes, at);
    if bytes.get(*at) == Some(&b']') {
        *at += 1;
        return Ok(Arr(items));
    }
    loop {
        items.push(parse_json_value(bytes, at, depth + 1)?);
        json_skip(bytes, at);
        match bytes.get(*at) {
            Some(b',') => *at += 1,
            Some(b']') => {
                *at += 1;
                return Ok(Arr(items));
            }
            _ => return Err(()),
        }
    }
}

fn parse_json_string(bytes: &[u8], at: &mut usize) -> Result<String, ()> {
    *at += 1;
    let mut out = String::new();
    while *at < bytes.len() {
        let byte = bytes[*at];
        *at += 1;
        match byte {
            b'"' => return Ok(out),
            b'\\' => {
                let escaped = *bytes.get(*at).ok_or(())?;
                *at += 1;
                match escaped {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = bytes.get(*at..*at + 4).ok_or(())?;
                        *at += 4;
                        let unit = u16::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16).map_err(|_| ())?;
                        out.push(char::from_u32(unit as u32).unwrap_or('\u{FFFD}'));
                    }
                    _ => return Err(()),
                }
            }
            byte if byte < 0x20 => return Err(()),
            byte => {
                let width = utf8_width(byte);
                let start = *at - 1;
                let chunk = bytes.get(start..start + width).ok_or(())?;
                let text = std::str::from_utf8(chunk).map_err(|_| ())?;
                out.push_str(text);
                *at = start + width;
            }
        }
    }
    Err(())
}

fn utf8_width(byte: u8) -> usize {
    if byte < 0x80 { 1 } else if byte & 0xe0 == 0xc0 { 2 } else if byte & 0xf0 == 0xe0 { 3 } else if byte & 0xf8 == 0xf0 { 4 } else { 1 }
}

fn parse_json_number(bytes: &[u8], at: &mut usize) -> Result<Json, ()> {
    let start = *at;
    if bytes.get(*at) == Some(&b'-') {
        *at += 1;
    }
    let digits = *at;
    if bytes.get(*at) == Some(&b'0') {
        *at += 1;
    } else if bytes.get(*at).is_some_and(|byte| byte.is_ascii_digit()) {
        while bytes.get(*at).is_some_and(|byte| byte.is_ascii_digit()) {
            *at += 1;
        }
    } else {
        return Err(());
    }
    if *at == digits {
        return Err(());
    }
    if bytes.get(*at) == Some(&b'.') {
        *at += 1;
        let fraction = *at;
        while bytes.get(*at).is_some_and(|byte| byte.is_ascii_digit()) {
            *at += 1;
        }
        if *at == fraction {
            return Err(());
        }
    }
    if matches!(bytes.get(*at), Some(b'e' | b'E')) {
        *at += 1;
        if matches!(bytes.get(*at), Some(b'+' | b'-')) {
            *at += 1;
        }
        let exponent = *at;
        while bytes.get(*at).is_some_and(|byte| byte.is_ascii_digit()) {
            *at += 1;
        }
        if *at == exponent {
            return Err(());
        }
    }
    let text = std::str::from_utf8(&bytes[start..*at]).map_err(|_| ())?;
    Ok(Num(text.to_string()))
}

fn json_literal(bytes: &[u8], at: &mut usize, literal: &[u8], value: Json) -> Result<Json, ()> {
    if bytes.get(*at..*at + literal.len()) != Some(literal) {
        return Err(());
    }
    *at += literal.len();
    Ok(value)
}

fn json_skip(bytes: &[u8], at: &mut usize) {
    while bytes.get(*at).is_some_and(|byte| byte.is_ascii_whitespace()) {
        *at += 1;
    }
}

fn decode_manifest_text(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(bytes[3..].to_vec()).ok();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], false);
    }
    String::from_utf8(bytes.to_vec()).ok()
}

fn decode_strict_utf8(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).ok()
}

fn decode_utf16(bytes: &[u8], little: bool) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units = bytes.chunks_exact(2).map(|pair| if little { u16::from_le_bytes([pair[0], pair[1]]) } else { u16::from_be_bytes([pair[0], pair[1]]) }).collect::<Vec<_>>();
    String::from_utf16(&units).ok()
}

fn decode_utf8_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn evidence_record(path: &str, digest: &str, parameters: Json, report: Json, limitations: Vec<String>) -> Json {
    let identity = obj(vec![
        ("kind", s("file")),
        ("sha256", s(digest)),
        ("format", s("file")),
        ("architecture", Null),
        ("selection", Null),
    ]);
    let provider = obj(vec![
        ("id", s("rea-vsix-package")),
        ("name", s("VS Code extension package reader")),
        ("version", s("1")),
    ]);
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    let limitations_json = Arr(limitations.iter().map(|item| s(item)).collect());
    // The identifier is the canonical digest of the record's own semantic
    // fields. The digest of the report payload alone did not identify the
    // record, so a verifier that re-derived the identifier from the record's
    // fields refused it. Sealing the record here keeps this producer and
    // every verifier of the record on one derivation.
    crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("evidence_format", n(2)),
        ("subject", obj(vec![("identity", identity), ("name", s(name)), ("local_path", s(path))])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s("inspect_vsix_package")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", report),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limitations_json),
        ("relationship_coverage", Null),
        ("locations", Arr(vec![
            obj(vec![("kind", s("artifact-path")), ("path", s(path))]),
            obj(vec![("kind", s("file-offset-range")), ("start", n(0)), ("end", n(0))]),
        ])),
        ("evidence_links", Arr(Vec::new())),
        ("caller_input_path", s(path)),
    ]))
}

fn summary_view(evidence: &Json) -> Json {
    let report = evidence.get("normalized_result").ok();
    let activation = report.and_then(|item| item.get("activation_events").ok()).and_then(|value| value.array().ok());
    let activation_count = activation.map(|items| items.len()).unwrap_or(0);
    let eager_count = activation
        .map(|items| items.iter().filter(|item| matches!(item.get("eager"), Ok(Bool(true)))).count())
        .unwrap_or(0);
    let keys = report.and_then(|item| item.get("contributes").ok()).and_then(|value| value.get("keys").ok()).and_then(|value| value.array().ok()).map(|items| items.len()).unwrap_or(0);
    let commands_total = report.and_then(|item| item.get("contributes").ok()).and_then(|value| value.get("commands_total").ok()).and_then(|value| match value { Num(raw) => raw.parse::<u64>().ok(), _ => None }).unwrap_or(0);
    let content_count = report.and_then(|item| item.get("contents").ok()).and_then(|value| value.array().ok()).map(|items| items.len()).unwrap_or(0);
    let interesting_count = report.and_then(|item| item.get("interesting_members").ok()).and_then(|value| value.array().ok()).map(|items| items.len()).unwrap_or(0);
    let limitation_count = report.and_then(|item| item.get("limitations").ok()).and_then(|value| value.array().ok()).map(|items| items.len()).unwrap_or(0);
    let summary = obj(vec![
        ("artifact", report.and_then(|item| item.get("artifact").ok()).cloned().unwrap_or(Null)),
        ("vsix_identity", report.and_then(|item| item.get("vsix_identity").ok()).cloned().unwrap_or(Null)),
        ("package_identity", report.and_then(|item| item.get("package_identity").ok()).cloned().unwrap_or(Null)),
        ("identity_disagreements", report.and_then(|item| item.get("identity_disagreements").ok()).cloned().unwrap_or(Arr(Vec::new()))),
        ("engine", report.and_then(|item| item.get("engine").ok()).cloned().unwrap_or(Null)),
        ("target_platform", report.and_then(|item| item.get("target_platform").ok()).cloned().unwrap_or(Null)),
        ("entry_points", report.and_then(|item| item.get("entry_points").ok()).cloned().unwrap_or(Null)),
        ("signatures", report.and_then(|item| item.get("signatures").ok()).cloned().unwrap_or(Null)),
        ("vsixmanifest", report.and_then(|item| item.get("vsixmanifest").ok()).cloned().unwrap_or(Null)),
        ("package_json", report.and_then(|item| item.get("package_json").ok()).cloned().unwrap_or(Null)),
        ("coverage", report.and_then(|item| item.get("coverage").ok()).cloned().unwrap_or(Null)),
        ("text_truncated", Bool(false)),
        ("activation_event_count", n(activation_count as u64)),
        ("eager_activation_event_count", n(eager_count as u64)),
        ("contribute_key_count", n(keys as u64)),
        ("command_count", n(commands_total)),
        ("content_count", n(content_count as u64)),
        ("interesting_member_count", n(interesting_count as u64)),
        ("limitation_count", n(limitation_count as u64)),
    ]);
    obj(vec![
        ("parent_evidence_id", evidence.get("evidence_id").cloned().unwrap_or(Null)),
        ("parent_operation", s("inspect_vsix_package")),
        ("parent_digest", s(evidence.get("evidence_id").and_then(Json::text).unwrap_or("").trim_start_matches("ev_"))),
        ("artifact", obj(vec![
            ("path", report.and_then(|item| item.get("artifact").ok()).and_then(|item| item.get("path").ok()).cloned().unwrap_or(Null)),
            ("sha256", report.and_then(|item| item.get("artifact").ok()).and_then(|item| item.get("sha256").ok()).cloned().unwrap_or(Null)),
        ])),
        ("limitations", evidence.get("limitations").cloned().unwrap_or(Arr(Vec::new()))),
        ("unknowns", Arr(Vec::new())),
        ("kind", s("summary")),
        ("view", obj(vec![("kind", s("summary"))])),
        ("summary", summary),
        ("coverage", obj(vec![
            ("examined", n(content_count as u64)),
            ("exhausted", Bool(true)),
            ("next_offset", Null),
            ("status", s("complete-within-view")),
            ("total", n(content_count as u64)),
        ])),
    ])
}

fn expansion_budget(archive_bytes: u64) -> u64 {
    archive_bytes.saturating_mul(500).max(EXPANSION_FLOOR)
}

fn is_zip_signature(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") || bytes.starts_with(b"PK\x07\x08")
}

fn find_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let start = bytes.len().saturating_sub(22 + 65535);
    let mut at = bytes.len() - 22;
    loop {
        if bytes.get(at..at + 4) == Some(b"PK\x05\x06") {
            let comment = u16_at(bytes, at + 20)? as usize;
            if at + 22 + comment == bytes.len() {
                return Some(at);
            }
        }
        if at == start {
            break;
        }
        at -= 1;
    }
    None
}

fn bump_count(counts: &mut Vec<(String, usize)>, path: &str) {
    if let Some((_, count)) = counts.iter_mut().find(|(known, _)| known == path) {
        *count += 1;
    } else {
        counts.push((path.to_string(), 1));
    }
}

fn remember_case(groups: &mut Vec<(String, Vec<String>)>, path: &str) {
    let folded = path.to_lowercase();
    if let Some((_, paths)) = groups.iter_mut().find(|(key, _)| key == &folded) {
        if !paths.iter().any(|item| item == path) {
            paths.push(path.to_string());
        }
    } else {
        groups.push((folded, vec![path.to_string()]));
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn js(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn n(value: u64) -> Json { Num(value.to_string()) }
fn opt_s(value: Option<&str>) -> Json { match value { Some(text) => s(text), None => Null } }

fn domain(message: &str) -> String {
    crate::evidence_bundle::admission::invalid_input("inspect_vsix_package", message, Vec::new(), None)
}

fn strict_keys(value: &Json, allowed: &[&str]) -> Result<(), String> {
    let Obj(map) = value else { return Err(domain("Expected object")); };
    for key in map.keys() {
        if !allowed.iter().any(|known| *known == key) {
            return Err(domain(&format!("Unrecognized key: {key}")));
        }
    }
    Ok(())
}

fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let text = value.get(key).and_then(Json::text).map_err(|_| domain(&format!("Invalid {key}")))?;
    if text.is_empty() || text.contains('\0') {
        return Err(domain(&format!("Invalid {key}")));
    }
    Ok(text.to_string())
}

fn optional_u64(value: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Obj(map) = value else { return Err(domain("Expected object")) };
    let parsed = match map.get(key) {
        None => default,
        Some(Num(raw)) => raw.parse::<u64>().map_err(|_| domain(&format!("Invalid integer for {key}")))?,
        Some(_) => return Err(domain(&format!("Expected integer for {key}"))),
    };
    if parsed < min || parsed > max {
        return Err(domain(&format!("{key} must be between {min} and {max}")));
    }
    Ok(parsed)
}

fn optional_detail(value: &Json) -> Result<&'static str, String> {
    match value.get("detail") {
        Err(_) => Ok("complete"),
        Ok(Json::Str(text)) if text == "complete" => Ok("complete"),
        Ok(Json::Str(text)) if text == "summary" => Ok("summary"),
        _ => Err(domain("detail must be complete or summary")),
    }
}

fn absolute_local(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() == Some(&b'/') || bytes.first() == Some(&b'\\') {
        return true;
    }
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
}

fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let file = Path::new(path);
    let before = fs::metadata(file).map_err(|error| domain(&format!("Could not inspect {path}: {error}")))?;
    if !before.is_file() {
        return Err(domain(&format!("Selected path is not a regular file: {path}")));
    }
    if before.len() > max {
        return Err(domain(&format!("Selected file is {} bytes; max_file_bytes is {max}", before.len())));
    }
    let bytes = fs::read(file).map_err(|error| domain(&format!("Could not read {path}: {error}")))?;
    let after = fs::metadata(file).map_err(|error| domain(&format!("Could not recheck {path}: {error}")))?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() {
        return Err(domain(&format!("Selected file changed while it was being read: {path}")));
    }
    Ok(bytes)
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}
