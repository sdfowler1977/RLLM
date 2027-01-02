use crate::{Json, JsonObject};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_ENTRIES: usize = 100_000;
const MAX_TOTAL_BYTES: u64 = 1_073_741_824;

#[derive(Clone)]
struct Entry {
    path: String,
    kind: &'static str,
    json: Json,
    bytes: Option<Vec<u8>>,
}

pub fn import(arguments: &Json) -> Result<Json, String> {
    if cfg!(windows) {
        return Err("Safe no-follow file opens are unavailable on this host. Import the source tree with REA on Linux (including WSL) or macOS.".into());
    }
    let root_text = text(arguments, "root").ok_or("Name a source directory to import.")?;
    if root_text.is_empty() {
        return Err("Name a source directory to import.".into());
    }
    let requested = PathBuf::from(&root_text);
    let root = fs::canonicalize(&requested).map_err(|error| format!("Cannot resolve reference source root {}: {error}", requested.display()))?;
    let root_meta = fs::symlink_metadata(&root).map_err(|error| format!("Cannot inspect reference source root {}: {error}", root.display()))?;
    if !root_meta.is_dir() {
        return Err("Reference source root must be a directory.".into());
    }
    open_directory_nofollow(&root).map_err(|error| format!("Safe no-follow file opens are unavailable or the reference source root cannot be opened: {error}"))?;

    let caller_patterns = string_patterns(arguments, "exclude_paths");
    let secret_patterns = std::env::var("REA_REFERENCE_SECRET_PATTERNS_JSON")
        .ok()
        .and_then(|raw| crate::parse(&raw).ok())
        .and_then(|value| value.array().ok().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.text().ok().map(str::to_owned))
        .collect::<Vec<_>>();

    let mut entries = Vec::new();
    let mut exclusions = Vec::new();
    let mut total_bytes = 0u64;
    let mut partial = false;
    walk(&root, &root, &caller_patterns, &secret_patterns, &mut entries, &mut exclusions, &mut total_bytes, &mut partial)?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    exclusions.sort_by(|left, right| exclusion_sort_key(left).cmp(&exclusion_sort_key(right)));

    let paths = entries.iter().filter(|entry| entry.kind == "file").map(|entry| entry.path.clone()).collect::<HashSet<_>>();
    let mut relationships = Vec::new();
    let mut limitations = Vec::new();
    let mut languages = BTreeSet::new();
    let mut manifests = Vec::new();
    let mut graph_entries = Vec::new();
    for entry in &entries {
        if entry.kind == "file" {
            let language = language(&entry.path);
            if let Some(language) = language { languages.insert(language.to_owned()); }
            let classifications = classifications(&entry.path, false);
            if classifications.iter().any(|item| item == "manifest") { manifests.push(entry.path.clone()); }
            let (found, parser_limited) = parse_references(entry, &paths);
            relationships.extend(found);
            if parser_limited {
                let note = format!("{}: native reference extraction is limited to literal static import declarations", entry.path);
                limitations.push(note.clone());
                graph_entries.push(file_entry(entry, language, classifications, vec![note]));
            } else {
                graph_entries.push(file_entry(entry, language, classifications, Vec::new()));
            }
        } else {
            graph_entries.push(entry.json.clone());
        }
    }
    if partial {
        limitations.push("The source inventory reached a configured safety limit; entries after the limit were not inspected.".into());
    }
    relationships.sort_by(|left, right| relationship_sort_key(left).cmp(&relationship_sort_key(right)));
    relationships.dedup_by(|left, right| relationship_sort_key(left) == relationship_sort_key(right));
    limitations.sort();
    limitations.dedup();
    manifests.sort();

    let inventory_state = if partial || !exclusions.is_empty() || !limitations.is_empty() { "partial" } else { "complete" };
    let root_sha256 = root_commitment(&graph_entries, &exclusions);
    let vcs = read_vcs(&root);
    Ok(object(vec![
        ("schema", Json::Str("HistoricalSourceGraph".into())),
        ("authority", Json::Str("historical-reference".into())),
        ("root_alias", Json::Str("$REFERENCE_ROOT".into())),
        ("root_sha256", Json::Str(root_sha256)),
        ("inventory_state", Json::Str(inventory_state.into())),
        ("entries", Json::Arr(graph_entries)),
        ("relationships", Json::Arr(relationships)),
        ("parse_failures", Json::Arr(Vec::new())),
        ("exclusions", Json::Arr(exclusions)),
        ("languages", Json::Arr(languages.into_iter().map(Json::Str).collect())),
        ("manifests", Json::Arr(manifests.into_iter().map(Json::Str).collect())),
        ("vcs", vcs),
        ("provenance", object(vec![
            ("importer", Json::Str("rea-reference-source-import".into())),
            ("importer_version", Json::Str(crate::mcp_server::PACKAGE_VERSION.into())),
            ("caller", Json::Str("cli".into())),
        ])),
        ("limitations", Json::Arr(limitations.into_iter().map(Json::Str).collect())),
    ]))
}

fn walk(root: &Path, directory: &Path, caller: &[String], secrets: &[String], entries: &mut Vec<Entry>, exclusions: &mut Vec<Json>, total_bytes: &mut u64, partial: &mut bool) -> Result<(), String> {
    let mut children = fs::read_dir(directory).map_err(|error| format!("Cannot enumerate reference source directory {}: {error}", directory.display()))?
        .map(|item| item.map(|item| item.path()).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Cannot enumerate reference source directory {}: {error}", directory.display()))?;
    children.sort_by(|left, right| left.file_name().cmp(&right.file_name()));
    for path in children {
        if entries.len() >= MAX_ENTRIES || *total_bytes >= MAX_TOTAL_BYTES {
            *partial = true;
            return Ok(());
        }
        let relative = path.strip_prefix(root).map_err(|_| "A reference source entry escaped its selected root.")?;
        let rel = relative.to_string_lossy().replace('\\', "/");
        if !valid_relative_path(&rel) { *partial = true; continue; }
        let metadata = fs::symlink_metadata(&path).map_err(|error| format!("Cannot inspect reference source entry {rel}: {error}"))?;
        let kind = if metadata.file_type().is_symlink() { "symlink" } else if metadata.is_dir() { "directory" } else if metadata.is_file() { "file" } else { "unknown" };
        let default_rule = default_ignore(&rel, kind);
        let caller_rule = matching_rule(&rel, kind, caller);
        let secret_rule = matching_rule(&rel, kind, secrets);
        if let Some(pattern) = secret_rule {
            exclusions.push(object(vec![("path", Json::Str(rel)), ("entry_kind", Json::Str(kind.into())), ("reason", Json::Str("configured-secret".into())), ("pattern", Json::Str(pattern.into()))]));
            continue;
        }
        if let Some(pattern) = caller_rule {
            exclusions.push(object(vec![("path", Json::Str(rel)), ("entry_kind", Json::Str(kind.into())), ("reason", Json::Str("caller-excluded".into())), ("pattern", Json::Str(pattern.into()))]));
            continue;
        }
        if let Some(pattern) = default_rule {
            exclusions.push(object(vec![("path", Json::Str(rel)), ("entry_kind", Json::Str(kind.into())), ("reason", Json::Str("default-ignored".into())), ("pattern", Json::Str(pattern.into()))]));
            continue;
        }
        match kind {
            "directory" => {
                let classes = classifications(&rel, true);
                let entry = object(vec![
                    ("path", Json::Str(rel.clone())),
                    ("kind", Json::Str("directory".into())),
                    ("classifications", strings(&classes)),
                    ("tree_state", Json::Str("enumerated".into())),
                    ("limitations", Json::Arr(Vec::new())),
                ]);
                entries.push(Entry { path: rel, kind: "directory", json: entry, bytes: None });
                open_directory_nofollow(&path).map_err(|error| format!("Reference source directory changed or cannot be opened safely: {error}"))?;
                walk(root, &path, caller, secrets, entries, exclusions, total_bytes, partial)?;
            }
            "file" => {
                let bytes = read_file_nofollow(&path).map_err(|error| format!("Reference source files could not be read safely: {error}"))?;
                *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                let classes = classifications(&rel, false);
                let entry = object(vec![
                    ("path", Json::Str(rel.clone())),
                    ("kind", Json::Str("file".into())),
                    ("sha256", Json::Str(hash(&bytes))),
                    ("size", Json::Num(bytes.len().to_string())),
                    ("language", language(&rel).map_or(Json::Null, |value| Json::Str(value.into()))),
                    ("classifications", strings(&classes)),
                    ("content_state", Json::Str("hashed".into())),
                    ("limitations", Json::Arr(Vec::new())),
                ]);
                entries.push(Entry { path: rel, kind: "file", json: entry, bytes: Some(bytes) });
            }
            "symlink" => {
                let target = fs::read_link(&path).map_err(|error| format!("Cannot inspect reference source symbolic link {rel}: {error}"))?;
                let raw = target.to_string_lossy().replace('\\', "/");
                let (target, state) = symlink_target(&rel, &raw, root);
                let entry = object(vec![
                    ("path", Json::Str(rel.clone())),
                    ("kind", Json::Str("symlink".into())),
                    ("target", Json::Str(target)),
                    ("target_state", Json::Str(state.into())),
                    ("classifications", strings(&classifications(&rel, false))),
                    ("limitations", Json::Arr(Vec::new())),
                ]);
                entries.push(Entry { path: rel, kind: "symlink", json: entry, bytes: None });
            }
            _ => {
                let entry = object(vec![
                    ("path", Json::Str(rel.clone())),
                    ("kind", Json::Str("unknown".into())),
                    ("classifications", strings(&vec!["unknown".into()])),
                    ("limitations", Json::Arr(Vec::new())),
                ]);
                entries.push(Entry { path: rel, kind: "unknown", json: entry, bytes: None });
            }
        }
    }
    Ok(())
}

fn open_directory_nofollow(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    options.custom_flags(0x20000 | 0x10000);
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x100 | 0x100000);
    }
    options.open(path)
}

fn read_file_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x20000 | 0x80000);
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x100);
    }
    let file = options.open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_TOTAL_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TOTAL_BYTES { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "source file exceeds the native importer size limit")); }
    Ok(bytes)
}

fn file_entry(entry: &Entry, language: Option<&str>, classes: Vec<String>, limitations: Vec<String>) -> Json {
    object(vec![
        ("path", Json::Str(entry.path.clone())),
        ("kind", Json::Str("file".into())),
        ("sha256", Json::Str(hash(entry.bytes.as_deref().unwrap_or_default()))),
        ("size", Json::Num(entry.bytes.as_ref().map_or(0, |bytes| bytes.len()).to_string())),
        ("language", language.map_or(Json::Null, |value| Json::Str(value.into()))),
        ("classifications", strings(&classes)),
        ("content_state", Json::Str("hashed".into())),
        ("limitations", strings(&limitations)),
    ])
}

fn parse_references(entry: &Entry, paths: &HashSet<String>) -> (Vec<Json>, bool) {
    let Some(language) = language(&entry.path) else { return (Vec::new(), false) };
    if !matches!(language, "JavaScript" | "JSX" | "TypeScript" | "TSX" | "Python" | "Rust" | "C" | "C++" | "Java" | "Kotlin") {
        return (Vec::new(), false);
    }
    let Some(bytes) = entry.bytes.as_deref() else { return (Vec::new(), true) };
    let Ok(source) = std::str::from_utf8(bytes) else { return (Vec::new(), true) };
    let mut specifiers = Vec::<(&str, String)>::new();
    match language {
        "JavaScript" | "JSX" | "TypeScript" | "TSX" => scan_js_imports(source, &mut specifiers),
        "Python" => scan_python_imports(source, &mut specifiers),
        "Rust" => scan_rust_imports(source, &mut specifiers),
        "C" | "C++" => scan_c_includes(source, &mut specifiers),
        "Java" | "Kotlin" => scan_java_imports(source, &mut specifiers),
        _ => {}
    }
    let mut relationships = Vec::new();
    for (kind, specifier) in specifiers {
        let (to, resolution) = resolve_reference(&entry.path, &specifier, paths);
        relationships.push(object(vec![
            ("from_path", Json::Str(entry.path.clone())),
            ("to", Json::Str(to)),
            ("kind", Json::Str(kind.into())),
            ("resolution", Json::Str(resolution.into())),
            ("parse_state", Json::Str("partial".into())),
        ]));
    }
    (relationships, true)
}

fn scan_js_imports(source: &str, output: &mut Vec<(&'static str, String)>) {
    let bytes = source.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") { index = skip_line(bytes, index + 2); continue; }
        if bytes[index..].starts_with(b"/*") { index = skip_block(bytes, index + 2); continue; }
        if matches!(bytes[index], b'\'' | b'"' | b'`') { index = skip_js_string(bytes, index); continue; }
        if ident_start(bytes[index]) {
            let start = index;
            index += 1;
            while index < bytes.len() && ident_continue(bytes[index]) { index += 1; }
            let word = &source[start..index];
            if word == "require" {
                let mut cursor = skip_space(bytes, index);
                if cursor < bytes.len() && bytes[cursor] == b'(' {
                    cursor = skip_space(bytes, cursor + 1);
                    if cursor < bytes.len() && matches!(bytes[cursor], b'\'' | b'"') {
                        if let Some((value, end)) = quoted(bytes, cursor) { output.push(("requires", value)); index = end; }
                    }
                }
            } else if word == "import" || word == "export" {
                let mut cursor = skip_space(bytes, index);
                if cursor < bytes.len() && bytes[cursor] == b'(' { cursor = skip_space(bytes, cursor + 1); }
                if cursor < bytes.len() && matches!(bytes[cursor], b'\'' | b'"') {
                    if let Some((value, end)) = quoted(bytes, cursor) { output.push(("imports", value)); index = end; }
                } else {
                    let limit = (cursor + 4096).min(bytes.len());
                    while cursor < limit {
                        if matches!(bytes[cursor], b'\n' | b';') { break; }
                        if bytes[cursor..].starts_with(b"//") || bytes[cursor..].starts_with(b"/*") || matches!(bytes[cursor], b'\'' | b'"' | b'`') {
                            if matches!(bytes[cursor], b'\'' | b'"') {
                                if let Some((value, end)) = quoted(bytes, cursor) {
                                    let prior = &source[index.min(cursor)..cursor];
                                    if prior.split_whitespace().any(|part| part == "from") { output.push(("imports", value)); index = end; break; }
                                    cursor = end;
                                    continue;
                                }
                            }
                            if bytes[cursor..].starts_with(b"//") { cursor = skip_line(bytes, cursor + 2); continue; }
                            if bytes[cursor..].starts_with(b"/*") { cursor = skip_block(bytes, cursor + 2); continue; }
                        }
                        cursor += 1;
                    }
                }
            }
            continue;
        }
        index += 1;
    }
}

fn scan_python_imports(source: &str, output: &mut Vec<(&'static str, String)>) {
    for line in source.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let candidate = line.strip_prefix("from ").and_then(|value| value.split_once(" import ").map(|(module, _)| module))
            .or_else(|| line.strip_prefix("import ").map(|value| value.split(',').next().unwrap_or(value).trim()));
        if let Some(module) = candidate.filter(|value| !value.is_empty()) { output.push(("imports", module.to_owned())); }
    }
}

fn scan_rust_imports(source: &str, output: &mut Vec<(&'static str, String)>) {
    for line in source.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if let Some(module) = line.strip_prefix("mod ").and_then(|value| value.strip_suffix(';')) { output.push(("imports", module.trim().to_owned())); }
        if let Some(module) = line.strip_prefix("use ").and_then(|value| value.strip_suffix(';')) { output.push(("imports", module.trim().to_owned())); }
    }
}

fn scan_c_includes(source: &str, output: &mut Vec<(&'static str, String)>) {
    for line in source.lines() {
        let line = line.trim_start();
        if let Some(include) = line.strip_prefix("#include ") {
            if let Some(name) = include.trim().strip_prefix('"').and_then(|value| value.split_once('"').map(|(name, _)| name)) { output.push(("imports", name.to_owned())); }
        }
    }
}

fn scan_java_imports(source: &str, output: &mut Vec<(&'static str, String)>) {
    for line in source.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if let Some(name) = line.strip_prefix("import ").and_then(|value| value.strip_suffix(';')) {
            let name = name.trim().trim_start_matches("static ").trim();
            if !name.is_empty() { output.push(("imports", name.to_owned())); }
        }
    }
}

fn resolve_reference(from: &str, specifier: &str, paths: &HashSet<String>) -> (String, &'static str) {
    if !specifier.starts_with('.') {
        return (specifier.to_owned(), if specifier.starts_with('/') { "unresolved" } else { "external" });
    }
    let parent = Path::new(from).parent().unwrap_or_else(|| Path::new(""));
    let combined = normalize_posix(&parent.join(specifier));
    if combined.starts_with("../") || combined == ".." { return (combined, "unresolved"); }
    let base = combined.trim_end_matches('/');
    let suffixes = ["", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".py", ".rs", ".h", ".hpp", ".java", ".kt"];
    for suffix in suffixes {
        let candidate = format!("{base}{suffix}");
        if paths.contains(&candidate) { return (candidate, "internal"); }
    }
    (combined, "unresolved")
}

fn root_commitment(entries: &[Json], exclusions: &[Json]) -> String {
    let mut projections = Vec::new();
    for entry in entries {
        let kind = value_text(entry, "kind").unwrap_or_default();
        let mut fields = vec![("kind", Json::Str(kind.clone())), ("path", entry.get("path").cloned().unwrap_or(Json::Null))];
        match kind.as_str() {
            "file" => fields.extend([
                ("sha256", entry.get("sha256").cloned().unwrap_or(Json::Null)),
                ("size", entry.get("size").cloned().unwrap_or(Json::Null)),
                ("content_state", entry.get("content_state").cloned().unwrap_or(Json::Null)),
            ]),
            "directory" => fields.push(("tree_state", entry.get("tree_state").cloned().unwrap_or(Json::Null))),
            "symlink" => fields.extend([
                ("target", entry.get("target").cloned().unwrap_or(Json::Null)),
                ("target_state", entry.get("target_state").cloned().unwrap_or(Json::Null)),
            ]),
            _ => {}
        }
        projections.push(object(fields));
    }
    let commitment = object(vec![("entries", Json::Arr(projections)), ("exclusions", Json::Arr(exclusions.to_vec()))]);
    hash(canonical_json(&commitment).as_bytes())
}

fn canonical_json(value: &Json) -> String {
    match value {
        Json::Obj(object) => {
            let mut fields = object.iter_insertion_order().collect::<Vec<_>>();
            fields.sort_by(|left, right| left.0.cmp(&right.0));
            format!("{{{}}}", fields.into_iter().map(|(key, value)| format!("{}:{}", Json::Str(key.clone()).string(), canonical_json(value))).collect::<Vec<_>>().join(","))
        }
        Json::Arr(values) => format!("[{}]", values.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        _ => value.string(),
    }
}

fn hash(bytes: &[u8]) -> String {
    let mut digest = super::digest::Digest::new();
    let _ = digest.update(bytes);
    digest.finish()
}

fn language(path: &str) -> Option<&'static str> {
    let file = Path::new(path).file_name()?.to_str()?.to_ascii_lowercase();
    if file == "dockerfile" || file.starts_with("dockerfile.") { return Some("Dockerfile"); }
    let ext = file.rsplit_once('.')?.1;
    Some(match ext {
        "js" | "mjs" | "cjs" => "JavaScript", "jsx" => "JSX", "ts" | "mts" | "cts" => "TypeScript", "tsx" => "TSX",
        "py" => "Python", "rs" => "Rust", "go" => "Go", "java" => "Java", "kt" | "kts" => "Kotlin", "c" | "h" => "C",
        "cpp" | "hpp" | "cc" | "cxx" => "C++", "swift" => "Swift", "cs" => "C#", "php" => "PHP", "m" => "Objective-C", "mm" => "Objective-C++",
        "sh" => "Shell", "json" | "jsonc" => "JSON", "yaml" | "yml" => "YAML", "toml" => "TOML", "ini" | "cfg" | "conf" => "INI",
        "md" | "markdown" => "Markdown", "txt" => "Text", "html" | "htm" => "HTML", "css" => "CSS", "scss" => "SCSS", "sass" => "Sass",
        "less" => "Less", "xml" => "XML", "svg" => "SVG", _ => return None,
    })
}

fn classifications(path: &str, directory: bool) -> Vec<String> {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let mut values = BTreeSet::new();
    if ["tests", "test", "__tests__", "spec", "specs", "testing"].iter().any(|part| lower.split('/').any(|segment| segment == *part)) || file.contains(".test.") || file.contains(".spec.") { values.insert("test".to_owned()); }
    if ["docs", "doc", "documentation", "guides", "examples", "tutorials", "wiki", "man"].iter().any(|part| lower.split('/').any(|segment| segment == *part)) { values.insert("documentation".to_owned()); }
    if ["node_modules", "vendor", "bower_components", "third_party", "third-party", "thirdparty", "external"].iter().any(|part| lower.split('/').any(|segment| segment == *part)) { values.insert("vendor".to_owned()); }
    if ["dist", "build", "out", "target", "coverage", "htmlcov", "site", "public", "__pycache__"].iter().any(|part| lower.split('/').any(|segment| segment == *part)) || file.ends_with(".min.js") || file.ends_with(".map") || file.ends_with(".lock") { values.insert("generated".to_owned()); }
    if ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.json", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pom.xml", "build.gradle", "requirements.txt", "pyproject.toml", "makefile", "dockerfile", "cmakelists.txt"].contains(&file) { values.insert("manifest".to_owned()); }
    if [".gitignore", ".gitattributes", ".npmrc", ".nvmrc", "tsconfig.json", "jsconfig.json", "eslint.config.js"].contains(&file) { values.insert("config".to_owned()); }
    if matches!(file.rsplit_once('.').map(|item| item.1), Some("json" | "yaml" | "yml")) && !values.contains("manifest") { values.insert("config".to_owned()); }
    if language(path).is_some_and(|value| matches!(value, "JavaScript" | "JSX" | "TypeScript" | "TSX" | "Python" | "Rust" | "Go" | "Java" | "Kotlin" | "C" | "C++" | "Swift" | "C#" | "PHP" | "Objective-C" | "Objective-C++" | "Shell")) && !values.contains("vendor") && !values.contains("generated") { values.insert("source".to_owned()); }
    if values.is_empty() { values.insert(if directory { "source" } else if matches!(file, "readme" | "license" | "copying") { "documentation" } else { "unknown" }.to_owned()); }
    values.into_iter().collect()
}

fn default_ignore(path: &str, kind: &str) -> Option<&'static str> {
    if path == ".git" || path.starts_with(".git/") { return Some(".git/"); }
    if kind == "directory" && ["node_modules", "vendor", "third_party", "third-party", "bower_components"].iter().any(|name| path.split('/').any(|segment| segment == *name)) { return Some("**/node_modules/"); }
    None
}

fn string_patterns(arguments: &Json, key: &str) -> Vec<String> {
    text(arguments, key).and_then(|raw| crate::parse(&raw).ok()).and_then(|value| value.array().ok().cloned())
        .unwrap_or_default().into_iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect()
}

fn matching_rule<'a>(path: &str, kind: &str, patterns: &'a [String]) -> Option<&'a str> {
    patterns.iter().find(|pattern| wildcard(pattern.trim_end_matches('/'), path) || (kind == "directory" && wildcard(pattern, &format!("{path}/")))).map(String::as_str)
}

fn wildcard(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut i, mut j, mut star, mut mark) = (0usize, 0usize, None, 0usize);
    while j < v.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == v[j]) { i += 1; j += 1; }
        else if i < p.len() && p[i] == b'*' { star = Some(i); i += 1; mark = j; }
        else if let Some(pos) = star { i = pos + 1; mark += 1; j = mark; }
        else { return false; }
    }
    while i < p.len() && p[i] == b'*' { i += 1; }
    i == p.len()
}

fn symlink_target(link: &str, raw: &str, root: &Path) -> (String, &'static str) {
    let target_path = PathBuf::from(raw);
    if target_path.is_absolute() { return (raw.to_owned(), "external"); }
    let parent = Path::new(link).parent().unwrap_or_else(|| Path::new(""));
    let joined = normalize_posix(&parent.join(&target_path));
    if joined == ".." || joined.starts_with("../") { return (joined, "external"); }
    let _ = root;
    (joined, "internal")
}

fn normalize_posix(path: &Path) -> String {
    let mut parts = Vec::<String>::new();
    for component in path.components() {
        match component {
            Component::CurDir => {},
            Component::ParentDir => { if parts.last().is_some_and(|part| part != "..") { parts.pop(); } else { parts.push("..".into()); } },
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return path.to_string_lossy().replace('\\', "/"),
        }
    }
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

fn valid_relative_path(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('/') && !path.contains('\0') && path.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

fn read_vcs(root: &Path) -> Json {
    let git = root.join(".git");
    if !git.exists() { return object(vec![("kind", Json::Str("none".into())), ("head", Json::Null), ("dirty", Json::Null)]); }
    let git_dir = if git.is_dir() { git } else {
        let Ok(contents) = fs::read_to_string(&git) else { return unknown_vcs() };
        let Some(path) = contents.trim().strip_prefix("gitdir:") else { return unknown_vcs() };
        let path = PathBuf::from(path.trim());
        if path.is_absolute() { path } else { root.join(path) }
    };
    let Ok(head_text) = fs::read_to_string(git_dir.join("HEAD")) else { return unknown_vcs() };
    let head_text = head_text.trim();
    let head = if let Some(reference) = head_text.strip_prefix("ref: ") {
        fs::read_to_string(git_dir.join(reference)).ok().map(|value| value.trim().to_owned())
            .or_else(|| packed_ref(&git_dir, reference))
    } else { Some(head_text.to_owned()) };
    match head.filter(|value| (value.len() == 40 || value.len() == 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        Some(head) => object(vec![("kind", Json::Str("git".into())), ("head", Json::Str(head)), ("dirty", Json::Null)]),
        None => unknown_vcs(),
    }
}

fn packed_ref(git_dir: &Path, wanted: &str) -> Option<String> {
    let contents = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    contents.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let hash = fields.next()?;
        let name = fields.next()?;
        (name == wanted).then(|| hash.to_owned())
    })
}

fn unknown_vcs() -> Json { object(vec![("kind", Json::Str("unknown".into())), ("head", Json::Null), ("dirty", Json::Null)]) }

fn exclusion_sort_key(value: &Json) -> String {
    format!("{}\0{}\0{}", value_text(value, "path").unwrap_or_default(), value_text(value, "reason").unwrap_or_default(), value_text(value, "pattern").unwrap_or_default())
}

fn relationship_sort_key(value: &Json) -> String {
    format!("{}\0{}\0{}\0{}\0{}", value_text(value, "from_path").unwrap_or_default(), value_text(value, "to").unwrap_or_default(), value_text(value, "kind").unwrap_or_default(), value_text(value, "resolution").unwrap_or_default(), value_text(value, "parse_state").unwrap_or_default())
}

fn skip_space(bytes: &[u8], mut index: usize) -> usize { while index < bytes.len() && bytes[index].is_ascii_whitespace() { index += 1; } index }
fn skip_line(bytes: &[u8], mut index: usize) -> usize { while index < bytes.len() && bytes[index] != b'\n' { index += 1; } index }
fn skip_block(bytes: &[u8], mut index: usize) -> usize { while index + 1 < bytes.len() && &bytes[index..index + 2] != b"*/" { index += 1; } (index + 2).min(bytes.len()) }
fn skip_js_string(bytes: &[u8], start: usize) -> usize { let quote = bytes[start]; let mut index = start + 1; while index < bytes.len() { if bytes[index] == b'\\' { index = (index + 2).min(bytes.len()); } else if bytes[index] == quote { return index + 1; } else { index += 1; } } index }
fn quoted(bytes: &[u8], start: usize) -> Option<(String, usize)> { let end = skip_js_string(bytes, start); if end <= start + 1 || bytes.get(end - 1) != bytes.get(start) { return None; } Some((String::from_utf8_lossy(&bytes[start + 1..end - 1]).into_owned(), end)) }
fn ident_start(byte: u8) -> bool { byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' }
fn ident_continue(byte: u8) -> bool { ident_start(byte) || byte.is_ascii_digit() }

fn text(value: &Json, key: &str) -> Option<String> { value.get(key).ok()?.text().ok().map(str::to_owned) }
fn value_text(value: &Json, key: &str) -> Option<String> { value.get(key).ok()?.text().ok().map(str::to_owned) }
fn strings(values: &[String]) -> Json { Json::Arr(values.iter().cloned().map(Json::Str).collect()) }
fn object(fields: Vec<(&str, Json)>) -> Json { let mut object = JsonObject::new(); for (key, value) in fields { object.insert(key.into(), value); } Json::Obj(object) }
