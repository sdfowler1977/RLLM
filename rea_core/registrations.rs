//! Registration discovery for the doctor.
//!
//! A registration is a model-context-protocol server a client was told to
//! start. The doctor has to report the registrations that live in the project
//! the analyst works in and the registrations that live in the configuration
//! of the client the analyst uses.
//!
//! The discovery reads configuration *shape* rather than a list of product
//! names: any configuration file that declares a table of servers under
//! `mcpServers`, `mcp_servers` or `servers` is a client configuration, and
//! every client that keeps its servers in a JSON or TOML file is covered
//! without the doctor carrying a list of the products it knows about.

use crate::Json;
use std::fs;
use std::path::{Path, PathBuf};

/// The name this product registers its server under.
pub const SERVER_NAME: &str = "rea";

/// The largest number of files one root contributes to a scan.
pub const MAX_FILES: usize = 5_000;
/// The largest configuration file the doctor reads.
pub const MAX_FILE_BYTES: u64 = 1_048_576;
/// The deepest directory level the doctor descends into.
pub const MAX_DEPTH: usize = 8;

/// Directories that hold no client configuration.
const SKIPPED_DIRECTORIES: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "vendor",
    "Pods",
];

/// One server a client was told to start.
pub struct Registration {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
}

/// One configuration file that declares servers.
pub struct RegistrationFile {
    pub path: String,
    pub relative: String,
    pub format: &'static str,
    pub registrations: Vec<Registration>,
}

/// What one scanned root holds.
pub struct Discovery {
    pub root: String,
    pub files: Vec<RegistrationFile>,
    pub files_read: usize,
    pub files_skipped: usize,
}

/// Find every configuration file under `root` that declares servers.
pub fn discover(root: &Path, depth: usize) -> Discovery {
    let mut files = Vec::new();
    let mut files_read = 0usize;
    let mut files_skipped = 0usize;
    let mut pending: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((directory, level)) = pending.pop() {
        if files_read + files_skipped >= MAX_FILES {
            break;
        }
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut children: Vec<(PathBuf, bool)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_directory = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
            children.push((path, is_directory));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (path, is_directory) in children {
            if is_directory {
                if level >= depth {
                    continue;
                }
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if SKIPPED_DIRECTORIES.contains(&name.as_str()) {
                    continue;
                }
                pending.push((path, level + 1));
                continue;
            }
            if files_read + files_skipped >= MAX_FILES {
                break;
            }
            let extension = path
                .extension()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            if extension != "json" && extension != "toml" {
                continue;
            }
            let metadata = match fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => {
                    files_skipped += 1;
                    continue;
                }
            };
            if metadata.len() > MAX_FILE_BYTES {
                files_skipped += 1;
                continue;
            }
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(_) => {
                    files_skipped += 1;
                    continue;
                }
            };
            files_read += 1;
            let registrations = if extension == "json" {
                json_registrations(&text)
            } else {
                toml_registrations(&text)
            };
            if registrations.is_empty() {
                continue;
            }
            files.push(RegistrationFile {
                path: path.to_string_lossy().into_owned(),
                relative: relative_path(root, &path),
                format: if extension == "json" { "json" } else { "toml" },
                registrations,
            });
        }
    }
    Discovery {
        root: root.to_string_lossy().into_owned(),
        files,
        files_read,
        files_skipped,
    }
}

/// Scan every root and report the registrations found.
pub fn report(roots: &[PathBuf], depth: usize) -> Json {
    let mut findings = Vec::new();
    let mut own = 0usize;
    let mut current = 0usize;
    let mut scanned_files = 0usize;
    for root in roots {
        let discovery = discover(root, depth);
        scanned_files += discovery.files_read;
        let mut entries = Vec::new();
        for file in &discovery.files {
            let mut servers = Vec::new();
            for registration in &file.registrations {
                let points_at_current_build = registration
                    .command
                    .as_deref()
                    .map(|command| same_file(command, &current_exe()))
                    .unwrap_or(false);
                let belongs_to_this_product = registration.name == SERVER_NAME
                    || registration
                        .command
                        .as_deref()
                        .map(|command| is_this_product(command))
                        .unwrap_or(false);
                if belongs_to_this_product {
                    own += 1;
                    if points_at_current_build {
                        current += 1;
                    }
                }
                servers.push(crate::obj(vec![
                    ("name", Json::Str(registration.name.clone())),
                    (
                        "command",
                        registration
                            .command
                            .clone()
                            .map(Json::Str)
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "args",
                        Json::Arr(
                            registration
                                .args
                                .iter()
                                .map(|arg| Json::Str(arg.clone()))
                                .collect(),
                        ),
                    ),
                    (
                        "url",
                        registration.url.clone().map(Json::Str).unwrap_or(Json::Null),
                    ),
                    ("this_product", Json::Bool(belongs_to_this_product)),
                    ("points_at_current_build", Json::Bool(points_at_current_build)),
                ]));
            }
            entries.push(crate::obj(vec![
                ("path", Json::Str(file.path.clone())),
                ("relative_path", Json::Str(file.relative.clone())),
                ("format", Json::Str(file.format.to_string())),
                ("servers", Json::Arr(servers)),
            ]));
        }
        findings.push(crate::obj(vec![
            ("root", Json::Str(discovery.root.clone())),
            (
                "configuration_files",
                Json::Arr(entries),
            ),
            ("files_read", Json::Num(discovery.files_read.to_string())),
            ("files_skipped", Json::Num(discovery.files_skipped.to_string())),
        ]));
    }
    crate::obj(vec![
        ("status", Json::Str("complete".into())),
        ("findings", Json::Arr(findings)),
        (
            "summary",
            crate::obj(vec![
                ("roots", Json::Num(roots.len().to_string())),
                ("files_read", Json::Num(scanned_files.to_string())),
                ("own_registrations", Json::Num(own.to_string())),
                (
                    "pointing_at_current_build",
                    Json::Num(current.to_string()),
                ),
            ]),
        ),
        (
            "notes",
            Json::Arr(vec![Json::Str(
                "The doctor read every JSON and TOML configuration file it found under the scanned roots and reported the ones that declare a table of servers. A client that keeps its servers elsewhere is not covered.".into(),
            )]),
        ),
    ])
}

/// The servers a JSON configuration file declares.
fn json_registrations(text: &str) -> Vec<Registration> {
    let Ok(value) = crate::parse(text) else {
        return Vec::new();
    };
    let Json::Obj(fields) = value else {
        return Vec::new();
    };
    for key in ["mcpServers", "mcp_servers", "servers"] {
        let Some(Json::Obj(servers)) = fields.get(key) else {
            continue;
        };
        let mut registrations = Vec::new();
        for (name, entry) in servers.iter() {
            let Json::Obj(details) = entry else {
                continue;
            };
            registrations.push(Registration {
                name: name.clone(),
                command: details.get("command").and_then(|value| value.text().ok()).map(str::to_owned),
                args: details
                    .get("args")
                    .and_then(|value| value.array().ok())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.text().ok().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default(),
                url: details.get("url").and_then(|value| value.text().ok()).map(str::to_owned),
            });
        }
        if !registrations.is_empty() {
            return registrations;
        }
    }
    Vec::new()
}

/// The servers a TOML configuration file declares.
///
/// The reader takes the server table out of a configuration file: it follows
/// the section headers and reads the string and string-list assignments. It
/// does not read the rest of the TOML grammar.
fn toml_registrations(text: &str) -> Vec<Registration> {
    let mut servers: Vec<Registration> = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && !line.starts_with("[[") {
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_string();
            }
            continue;
        }
        let Some((table, name)) = server_table(&section) else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim();
        let entry = match servers.iter_mut().find(|server| server.name == name) {
            Some(entry) => entry,
            None => {
                servers.push(Registration {
                    name: name.clone(),
                    command: None,
                    args: Vec::new(),
                    url: None,
                });
                servers.last_mut().expect("the registration was just added")
            }
        };
        match key {
            "command" => entry.command = read_string(value),
            "url" => entry.url = read_string(value),
            "args" => entry.args = read_string_list(value),
            _ => {}
        }
        let _ = table;
    }
    servers
}

/// The server name a configuration section holds, when the section is one.
fn server_table(section: &str) -> Option<(&str, String)> {
    let mut parts = section.split('.').map(|part| part.trim().trim_matches('"'));
    let table = parts.next()?;
    if !matches!(table, "mcpServers" | "mcp_servers" | "servers") {
        return None;
    }
    let name = parts.next()?.trim_matches('"').to_string();
    if name.is_empty() {
        return None;
    }
    Some((table, name))
}

/// One quoted string in a configuration value.
fn read_string(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let end = value[1..].find(quote as char)? + 1;
    Some(value[1..end].to_string())
}

/// The strings in a configuration list value.
fn read_string_list(value: &str) -> Vec<String> {
    let trimmed = value.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Vec::new();
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut items = Vec::new();
    let mut rest = inner.trim();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if rest.starts_with(',') {
            rest = &rest[1..];
            continue;
        }
        let Some(item) = read_string(rest) else {
            break;
        };
        let consumed = (item.len() + 2).min(rest.len());
        items.push(item);
        rest = &rest[consumed..];
    }
    items
}

/// The path of `path` relative to `root`.
fn relative_path(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(relative) => relative.to_string_lossy().into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

/// The executable this process runs from.
fn current_exe() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// Whether two paths name the same file.
fn same_file(left: &str, right: &Option<PathBuf>) -> bool {
    let Some(right) = right else {
        return false;
    };
    let left = Path::new(left);
    if left == right {
        return true;
    }
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Whether a registered command starts this product.
fn is_this_product(command: &str) -> bool {
    let name = Path::new(command)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    name == SERVER_NAME
}
