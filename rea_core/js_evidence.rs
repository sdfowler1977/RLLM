//! Bounded JavaScript observation over bytes already retained.
//! A file is a JavaScript module only when its bytes contain an import
//! (including `import.meta`), an export declaration, or a `require` call.
//! A function or method named `require` is not a call. `import`, `export`, and
//! `require` after a member dot are property names, not module syntax.
//! Identifier start and continue characters may be non-ASCII, so a keyword
//! glued to those characters is one identifier. A slash after the closing
//! parenthesis of `if`, `while`, `for`, or `with` begins a regular expression.
//! A slash after a statement block begins a regular expression. A slash after
//! an object literal or a function or class expression is division. A `\u`
//! escape of four hex digits is a code unit, and a surrogate pair is one scalar.
//! Member access is recorded while scanning, so an identifier does not rescan
//! the bytes before it. An unpacked member has no archive byte; its unknown
//! row does not invent one. An unpacked directory keeps its files object.
//! A refused archive does not claim a module count.
//! A valid archive header is a packaged script payload. Plain text is a named refusal. Specifiers are
//! classed bare, relative, or absolute. `sourceMappingURL` is reported present,
//! absent, unreadable, or partial when the directive runs off a retained prefix.
//! The map is not decoded. A custom package field is not a shell runtime; the
//! application entry is the `main` string. ASAR members and `.node` add-ons are
//! listed from the header. Identical packed ranges may share one payload.
//! Unpacked members are listed without an archive content offset. Link members are listed and not
//! followed. A truncated or self-contradicting header refuses the listing.
//! Computed specifiers stay unknown. Nothing is executed, fetched, or treated as behaviour.
use super::{parse, Json, Json::*};

#[path = "js_unpack.rs"]
mod bundle_lane;

const MODULE_EDGE_LIMIT: usize = 64;
const MODULE_UNKNOWN_LIMIT: usize = 64;
const CENSUS_LIMIT: usize = 64;
const SOURCE_MAP_LIMIT: usize = 16;
const ASAR_ENTRY_LIMIT: usize = 128;
const SPECIFIER_LIMIT: usize = 512;
const STATEMENT_LIMIT: usize = 4096;
const TEMPLATE_LIMIT: usize = 8;
const REPORT_LIMIT: usize = 12 * 1024;
const NAME_LIMIT: usize = 512;
const UNPACKED_MODULE_LIMIT: usize = 64;
const UNPACKED_MODULE_CAP: &str = "javascript unpacked-module cap";

const MODULE_EDGE_CAP: &str = "javascript module-edge cap";
const MODULE_UNKNOWN_CAP: &str = "javascript module-unknown cap";
const CENSUS_CAP: &str = "javascript string-census cap";
const SOURCE_MAP_CAP: &str = "javascript source-map cap";
const ASAR_ENTRY_CAP: &str = "javascript asar-entry cap";
const SPECIFIER_CAP: &str = "javascript specifier-length cap";
const STATEMENT_CAP: &str = "javascript statement-bound cap";
const TEMPLATE_NEST_CAP: &str = "javascript template-nesting cap";
const REPORT_CAP: &str = "javascript report cap";
const MODULE_FILE_LIMIT: usize = 128;
const ADDON_LIMIT: usize = 64;
const MODULE_FILE_CAP: &str = "javascript module-file cap";
const ADDON_CAP: &str = "javascript native-addon cap";
const PAREN_LIMIT: usize = 256;
const PAREN_CAP: &str = "javascript parenthesis-nesting cap";
const BRACE_LIMIT: usize = 256;
const BRACE_CAP: &str = "javascript brace-nesting cap";
const BODY_LIMIT: usize = 64;
const BODY_CAP: &str = "javascript function-body cap";

const ASAR_LENGTH_REFUSAL: &str = "asar directory length exceeds the container";
const ASAR_UTF8_REFUSAL: &str = "asar directory is not UTF-8";
const MAP_DANGLING: &str = "source map reference has no target";
const MAP_MALFORMED: &str = "source map directive does not match the anchored comment pattern";
const MAP_OPEN: &str = "source map directive is partial because it reaches the sample boundary";
const ASAR_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const ASAR_SIZE_RANGE: &str = "asar entry size exceeds the safe integer range";
const MAP_UNRESOLVED: &str = "unresolved; the target is not in this observation node";
const MAP_INLINE: &str = "inline data target present in the directive; contents not decoded";
const MAP_PRESENT: &str = "present";
const MAP_ABSENT: &str = "absent";
const MAP_UNREADABLE: &str = "unreadable";
const MAP_REMOTE: &str = "remote source map was not fetched";
const NOT_MODULE: &str = "file is not a JavaScript module";
const ASAR_PREFIX: &str = "asar container was not read whole";
const ASAR_OVERFLOW: &str = "asar entry range overflows";
const ASAR_PAST_END: &str = "asar entry range exceeds the container";
const ASAR_OVERLAP: &str = "asar member ranges overlap";
const ASAR_BOTH: &str = "asar entry is both a file and a directory";
const ASAR_ESCAPE: &str = "asar entry path escapes the container";
const ASAR_DUPLICATE: &str = "asar entry name is duplicated";
const ASAR_LINK_TYPE: &str = "asar link is not a string";
const ASAR_LINK_MIXED: &str = "asar link entry also has file or directory fields";
const ASAR_SHAPE: &str = "asar directory entry is not a file, directory, or link";
const ASAR_NEST: &str = "asar directory nesting exceeds the bound";
const ASAR_NEST_LIMIT: usize = 64;
const ADDON_UNKNOWN: &str = "native add-on ABI, exports, and whether the add-on loads are not in this file";
const SCRIPT_ADDON_UNKNOWN: &str = "a script file has no container member list; add-ons outside this file were not searched";
const NOT_UTF8: &str = "Retained bytes are not UTF-8 JavaScript source. Module graph and string census are empty.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Script,
    Package,
    Asar,
}

/// Whether a source-map file could be opened. The map bytes are never decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MapFile {
    Present,
    Absent,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpecClass {
    Bare,
    Relative,
    Absolute,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Edge {
    offset: usize,
    form: &'static str,
    specifier: Option<String>,
    class: Option<SpecClass>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Unknown {
    /// Retained-byte or container-byte position. `None` when the row has no
    /// such position, including an unpacked member whose content offset is absent.
    offset: Option<usize>,
    reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    offset: usize,
    kind: &'static str,
    value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MapRef {
    offset: usize,
    target: String,
    resolution: &'static str,
    module: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleFile {
    name: String,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Addon {
    name: String,
    size: u64,
    offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fact {
    field: &'static str,
    value: FactValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FactValue {
    Present(String),
    Absent,
    Null,
    Unknown(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AsarEntry {
    name: String,
    size: u64,
    unpacked: bool,
    /// Packed files store the header's decimal offset string. Unpacked files
    /// have none; a header offset on an unpacked member is not an archive position.
    /// Links have none.
    offset: Option<u64>,
    link: Option<String>,
}

pub(super) struct Observation {
    pub(super) text: String,
    graph: Vec<Edge>,
    unknowns: Vec<Unknown>,
    census: Vec<Site>,
    maps: Vec<MapRef>,
    map_unknowns: Vec<Unknown>,
    package: Vec<Fact>,
    package_withheld: Option<&'static str>,
    asar_entries: Vec<AsarEntry>,
    asar_refusal: Option<&'static str>,
    asar_header_end: Option<u64>,
    modules: Vec<ModuleFile>,
    unpacked: Vec<UnpackedRow>,
    addons: Vec<Addon>,
    caps: Vec<&'static str>,
    script_note: Option<&'static str>,
    saw_module: bool,
    byte_len: usize,
    label: String,
    kind: Kind,
    complete: bool,
}

/// One module the bundle lane took out of a bundled script.
struct UnpackedRow {
    runtime: &'static str,
    module_id: String,
    body_bytes: usize,
}

enum Arg {
    Literal(String),
    Computed,
    Incomplete(&'static str),
}

enum Template {
    Literal(String),
    Dynamic,
    Unclosed,
}

enum MapNote {
    None,
    Unknown(&'static str),
    Ref(String, &'static str),
}

enum Word {
    Import,
    Export,
    Require,
    IpcMain,
    IpcRenderer,
    WebContents,
    Router,
    Other,
}

/// File-name classification for a retained observation node. The bytes are not opened here.
pub(super) fn node_kind(path: &std::path::Path) -> Option<Kind> {
    let name = path.file_name().and_then(|value| value.to_str())?;
    if name == "package.json" {
        return Some(Kind::Package);
    }
    match path.extension().and_then(|value| value.to_str()) {
        Some("js" | "mjs" | "cjs") => Some(Kind::Script),
        Some("asar") => Some(Kind::Asar),
        _ => None,
    }
}

/// Read one retained node. `complete` is false when the caller kept only a prefix.
pub(super) fn observe(bytes: &[u8], kind: Kind, complete: bool) -> Observation {
    observe_with(bytes, kind, complete, ".", &|_| None)
}

/// `map_file` answers a relative source-map path. `None` leaves the reference unresolved.
pub(super) fn observe_with(
    bytes: &[u8],
    kind: Kind,
    complete: bool,
    module_label: &str,
    map_file: &dyn Fn(&str) -> Option<MapFile>,
) -> Observation {
    let mut out = Observation {
        text: String::new(),
        graph: Vec::new(),
        unknowns: Vec::new(),
        census: Vec::new(),
        maps: Vec::new(),
        map_unknowns: Vec::new(),
        package: Vec::new(),
        package_withheld: None,
        asar_entries: Vec::new(),
        asar_refusal: None,
        asar_header_end: None,
        modules: Vec::new(),
        unpacked: Vec::new(),
        addons: Vec::new(),
        caps: Vec::new(),
        script_note: None,
        saw_module: false,
        byte_len: bytes.len(),
        label: module_label.to_string(),
        kind,
        complete,
    };
    match kind {
        Kind::Script => read_script_or_payload(bytes, complete, module_label, map_file, &mut out),
        Kind::Package => read_package(bytes, &mut out),
        Kind::Asar => read_asar(bytes, complete, &mut out),
    }
    out.text = render(&out);
    out
}

/// Observation stays a library. Bundle tools register themselves when this module is linked into the service.
pub const TOOLS: &[&str] = &[];

/// This module does not serve a tool. The name is returned so the caller can route it elsewhere.
pub fn call(tool: &str, _args: &Json) -> std::result::Result<Json, String> {
    Err(format!(
        "javascript observation does not implement {tool}"
    ))
}

fn read_script_or_payload(
    bytes: &[u8],
    complete: bool,
    module_label: &str,
    map_file: &dyn Fn(&str) -> Option<MapFile>,
    out: &mut Observation,
) {
    if bytes.len() >= 8 && u32_at(bytes, 0) == Some(4) {
        match asar_directory(bytes) {
            Ok(directory) => {
                out.kind = Kind::Asar;
                if complete {
                    finish_asar(bytes, directory.entries, directory.header_end, out);
                } else {
                    out.asar_refusal = Some(ASAR_PREFIX);
                }
                return;
            }
            Err(_) => {}
        }
    }
    read_script(bytes, complete, module_label, out);
    apply_map_files(out, None, map_file);
}

fn note_cap(caps: &mut Vec<&'static str>, name: &'static str) {
    if !caps.contains(&name) {
        caps.push(name);
    }
}

fn read_script(bytes: &[u8], complete: bool, module_label: &str, out: &mut Observation) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        out.script_note = Some(NOT_UTF8);
        return;
    };
    let bom = text.starts_with('\u{feff}');
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let origin = if bom { 3 } else { 0 };
    lex_source(text, complete, origin, module_label, out);
    if out.saw_module {
        let name = if module_label.is_empty() { "." } else { module_label };
        out.modules.push(ModuleFile { name: name.to_string(), size: out.byte_len as u64 });
    }
    record_unpacked_modules(text, out);
}

/// The modules a bundled script is made of.
///
/// One file can carry many modules. The bundle lane splits the retained bytes
/// into the modules it can prove, and this observation reports that split: how
/// many modules the script holds, which structural table the split came from,
/// and how large each module is. The bodies are not repeated here, because the
/// script bytes already carry them. A script that is not a bundle has no
/// structural table to split, and no module row is reported for it.
fn record_unpacked_modules(text: &str, out: &mut Observation) {
    let modules = bundle_lane::unpack_modules(text);
    if modules.is_empty() {
        return;
    }
    for module in modules.iter().take(UNPACKED_MODULE_LIMIT) {
        out.unpacked.push(UnpackedRow {
            runtime: module.runtime,
            module_id: module.module_id.clone(),
            body_bytes: module.body.len(),
        });
    }
    if modules.len() > UNPACKED_MODULE_LIMIT {
        note_cap(&mut out.caps, UNPACKED_MODULE_CAP);
    }
}

fn lex_source(text: &str, complete: bool, origin: usize, module_name: &str, out: &mut Observation) {
    let mut lexer = Lexer {
        text,
        i: 0,
        complete,
        brace: 0,
        stop_brace: None,
        expr_end: false,
        paren_len: 0,
        paren_overflow: 0,
        paren_control: [false; PAREN_LIMIT],
        member_dot: false,
        prev: Sig::EMPTY,
        before: Sig::EMPTY,
        older: Sig::EMPTY,
        brace_expr: [false; BRACE_LIMIT],
        brace_len: 0,
        brace_overflow: 0,
        pending: [PendingBody::EMPTY; BODY_LIMIT],
        pending_len: 0,
        async_expression: None,
        default_needs_colon: false,
        case_colon: false,
        case_paren: 0,
        case_paren_overflow: 0,
        case_brace: 0,
        case_brace_overflow: 0,
        ternary_count: 0,
        template_depth: 0,
        origin,
        module_name,
        out,
    };
    if text.starts_with("#!") {
        lexer.i = 2;
        while lexer.i < text.len() && line_terminator_len(text, lexer.i) == 0 {
            lexer.i += 1;
        }
        if lexer.i < text.len() {
            lexer.i += line_terminator_len(text, lexer.i);
        }
    }
    lexer.drive();
}

fn read_package(bytes: &[u8], out: &mut Observation) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        out.package_withheld = Some("Package entry facts withheld: retained bytes are not UTF-8. Absence is not claimed.");
        return;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(value) = parse(text) else {
        out.package_withheld = Some("Package entry facts withheld: retained bytes are not a JSON object. Absence is not claimed.");
        return;
    };
    if !matches!(value, Obj(_)) {
        out.package_withheld = Some("Package entry facts withheld: retained bytes are not a JSON object. Absence is not claimed.");
        return;
    }
    out.package = vec![
        Fact { field: "name", value: string_field(&value, "name") },
        Fact { field: "version", value: string_field(&value, "version") },
        Fact { field: "main", value: string_field(&value, "main") },
        Fact { field: "module", value: string_field(&value, "module") },
        Fact { field: "shell-runtime", value: shell_field(&value) },
    ];
}

fn string_field(root: &Json, key: &'static str) -> FactValue {
    match at(root, key) {
        None => FactValue::Absent,
        Some(Null) => FactValue::Null,
        Some(Str(value)) => FactValue::Present(value.clone()),
        Some(_) => FactValue::Unknown(match key {
            "name" => "name is not a string",
            "version" => "version is not a string",
            "main" => "main is not a string",
            "module" => "module is not a string",
            _ => "field is not a string",
        }),
    }
}

/// The application entry is `main`, reported on its own fact. A custom member,
/// including a script-looking string or null, does not identify a shell runtime.
fn shell_field(root: &Json) -> FactValue {
    if !matches!(root, Obj(_)) {
        return FactValue::Unknown("shell-runtime entry is not a string");
    }
    FactValue::Absent
}

fn at<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Obj(map) => map.get(key),
        _ => None,
    }
}

fn read_asar(bytes: &[u8], complete: bool, out: &mut Observation) {
    if !complete {
        out.asar_refusal = Some(ASAR_PREFIX);
        return;
    }
    match asar_directory(bytes) {
        Ok(directory) => finish_asar(bytes, directory.entries, directory.header_end, out),
        Err(reason) => {
            out.asar_entries.clear();
            out.asar_refusal = Some(reason);
        }
    }
}

fn finish_asar(bytes: &[u8], mut entries: Vec<AsarEntry>, header_end: u64, out: &mut Observation) {
    let Some(content_len) = (bytes.len() as u64).checked_sub(header_end) else {
        out.asar_entries.clear();
        out.asar_refusal = Some(ASAR_LENGTH_REFUSAL);
        return;
    };
    if let Err(reason) = certify_entries(&mut entries, content_len) {
        out.asar_entries.clear();
        out.asar_refusal = Some(reason);
        return;
    }
    let mut modules: Vec<AsarEntry> = entries
        .iter()
        .filter(|entry| entry.link.is_none() && is_module_name(&entry.name))
        .cloned()
        .collect();
    modules.sort_by(|left, right| left.name.cmp(&right.name));
    if modules.len() > MODULE_FILE_LIMIT {
        note_cap(&mut out.caps, MODULE_FILE_CAP);
        modules.truncate(MODULE_FILE_LIMIT);
    }
    let mut addons: Vec<AsarEntry> = entries
        .iter()
        .filter(|entry| entry.link.is_none() && is_addon_name(&entry.name))
        .cloned()
        .collect();
    addons.sort_by(|left, right| left.name.cmp(&right.name));
    if addons.len() > ADDON_LIMIT {
        note_cap(&mut out.caps, ADDON_CAP);
        addons.truncate(ADDON_LIMIT);
    }
    out.modules = modules.iter().map(|entry| ModuleFile { name: entry.name.clone(), size: entry.size }).collect();
    out.addons = addons.iter().map(|entry| Addon { name: entry.name.clone(), size: entry.size, offset: entry.offset }).collect();
    for module in &modules {
        if module.unpacked || module.offset.is_none() {
            push_obs_unknown(out, None, "module bytes are not in the container");
            continue;
        }
        let Some(slice) = member_bytes(bytes, header_end, module) else {
            push_obs_unknown(out, member_origin(header_end, module), "module bytes are not in the container");
            continue;
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            push_obs_unknown(out, member_origin(header_end, module), "module bytes are not UTF-8");
            continue;
        };
        let Some(base) = member_origin(header_end, module) else {
            push_obs_unknown(out, None, "module bytes are not in the container");
            continue;
        };
        let bom = text.starts_with('\u{feff}');
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let origin = base.saturating_add(if bom { 3 } else { 0 });
        lex_source(text, true, origin, &module.name, out);
    }
    apply_map_files(out, Some(&entries), &|_| None);
    if entries.len() > ASAR_ENTRY_LIMIT {
        note_cap(&mut out.caps, ASAR_ENTRY_CAP);
        entries.truncate(ASAR_ENTRY_LIMIT);
    }
    out.asar_header_end = Some(header_end);
    out.asar_entries = entries;
}

fn certify_entries(entries: &mut Vec<AsarEntry>, content_len: u64) -> Result<(), &'static str> {
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    if entries.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(ASAR_DUPLICATE);
    }
    let mut ranges = Vec::new();
    for entry in entries.iter() {
        if entry.unpacked || entry.link.is_some() {
            continue;
        }
        let offset = entry.offset.ok_or("asar file entry lacks size and offset")?;
        let end = offset.checked_add(entry.size).ok_or(ASAR_OVERFLOW)?;
        if end > content_len {
            return Err(ASAR_PAST_END);
        }
        ranges.push((offset, end));
    }
    ranges.sort_unstable();
    let mut previous: Option<(u64, u64)> = None;
    for range in ranges {
        if let Some(prior) = previous {
            if range == prior {
                continue;
            }
            if range.0 < prior.1 {
                return Err(ASAR_OVERLAP);
            }
        }
        previous = Some(range);
    }
    Ok(())
}

fn member_origin(header_end: u64, entry: &AsarEntry) -> Option<usize> {
    let offset = entry.offset?;
    let summed = header_end.checked_add(offset)?;
    usize::try_from(summed).ok()
}

fn member_bytes<'a>(bytes: &'a [u8], header_end: u64, entry: &AsarEntry) -> Option<&'a [u8]> {
    if entry.unpacked || entry.link.is_some() {
        return None;
    }
    let offset = entry.offset?;
    let start = usize::try_from(header_end.checked_add(offset)?).ok()?;
    let end = start.checked_add(usize::try_from(entry.size).ok()?)?;
    bytes.get(start..end)
}

fn file_extension(name: &str) -> Option<&str> {
    let file = name.rsplit('/').next().unwrap_or(name);
    let (base, ext) = file.rsplit_once('.')?;
    if base.is_empty() || ext.is_empty() { None } else { Some(ext) }
}

fn is_module_name(name: &str) -> bool {
    matches!(file_extension(name), Some("js" | "mjs" | "cjs"))
}

fn is_addon_name(name: &str) -> bool {
    file_extension(name) == Some("node")
}

fn push_obs_unknown(out: &mut Observation, offset: Option<usize>, reason: &'static str) {
    if out.unknowns.len() >= MODULE_UNKNOWN_LIMIT {
        note_cap(&mut out.caps, MODULE_UNKNOWN_CAP);
        return;
    }
    out.unknowns.push(Unknown { offset, reason });
}

fn apply_map_files(out: &mut Observation, entries: Option<&[AsarEntry]>, map_file: &dyn Fn(&str) -> Option<MapFile>) {
    for map in &mut out.maps {
        if map.resolution != MAP_UNRESOLVED {
            continue;
        }
        if map.target.contains("://") {
            map.resolution = MAP_REMOTE;
            continue;
        }
        let status = if let Some(entries) = entries {
            Some(lookup_asar(entries, &map.module, &map.target))
        } else {
            map_file(&map.target)
        };
        map.resolution = match status {
            None => MAP_UNRESOLVED,
            Some(MapFile::Present) => MAP_PRESENT,
            Some(MapFile::Absent) => MAP_ABSENT,
            Some(MapFile::Unreadable) => MAP_UNREADABLE,
        };
    }
}

fn lookup_asar(entries: &[AsarEntry], module: &str, target: &str) -> MapFile {
    let Some(path) = archive_map_path(module, target) else {
        return MapFile::Unreadable;
    };
    match entries.iter().find(|entry| entry.name == path) {
        None => MapFile::Absent,
        Some(entry) if entry.unpacked || entry.link.is_some() => MapFile::Unreadable,
        Some(_) => MapFile::Present,
    }
}

fn archive_map_path(module: &str, target: &str) -> Option<String> {
    if target.is_empty() || target.starts_with('/') || target.contains('\\') || target.contains('\0') || target.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = module.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("").split('/').filter(|part| !part.is_empty()).collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

struct Directory {
    header_end: u64,
    entries: Vec<AsarEntry>,
}

fn asar_directory(bytes: &[u8]) -> Result<Directory, &'static str> {
    if bytes.len() < 8 {
        return Err("asar header is shorter than the uint32 length blocks");
    }
    let size_payload = u32_at(bytes, 0).ok_or("asar header is shorter than the uint32 length blocks")?;
    if size_payload != 4 {
        return Err("asar size pickle is not a uint32 length block");
    }
    let header_len = u32_at(bytes, 4).ok_or("asar header is shorter than the uint32 length blocks")? as usize;
    let header_end = 8usize.checked_add(header_len).ok_or(ASAR_LENGTH_REFUSAL)?;
    if header_end > bytes.len() {
        return Err(ASAR_LENGTH_REFUSAL);
    }
    let header = &bytes[8..header_end];
    if header.len() < 8 {
        return Err(ASAR_LENGTH_REFUSAL);
    }
    let payload = u32_at(header, 0).ok_or(ASAR_LENGTH_REFUSAL)? as usize;
    let json_len = u32_at(header, 4).ok_or(ASAR_LENGTH_REFUSAL)? as usize;
    let aligned = align4(json_len).ok_or("asar header pickle does not match the directory length")?;
    let payload_span = 4usize.checked_add(aligned).ok_or("asar header pickle does not match the directory length")?;
    let header_span = 8usize.checked_add(aligned).ok_or("asar header pickle does not match the directory length")?;
    let json_end = 8usize.checked_add(json_len).ok_or(ASAR_LENGTH_REFUSAL)?;
    if payload != payload_span || header_len != header_span || json_end > header.len() {
        return Err("asar header pickle does not match the directory length");
    }
    let json_bytes = &header[8..json_end];
    let json = std::str::from_utf8(json_bytes).map_err(|_| ASAR_UTF8_REFUSAL)?;
    let value = parse(json).map_err(|_| "asar directory JSON was refused")?;
    if !matches!(value, Obj(_)) {
        return Err("asar directory is not a JSON object");
    }
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    walk(&value, "", &mut entries, &mut seen, 0)?;
    Ok(Directory {
        header_end: header_end as u64,
        entries,
    })
}

fn component_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.contains('\0') {
        return Err("asar entry name is empty");
    }
    if name.len() > NAME_LIMIT {
        return Err("asar entry name exceeds the name bound");
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(ASAR_ESCAPE);
    }
    Ok(())
}

fn walk(
    node: &Json,
    prefix: &str,
    entries: &mut Vec<AsarEntry>,
    seen: &mut std::collections::BTreeSet<String>,
    depth: usize,
) -> Result<(), &'static str> {
    if depth > ASAR_NEST_LIMIT {
        return Err(ASAR_NEST);
    }
    let files = at(node, "files").ok_or("asar directory has no files object")?;
    let Obj(map) = files else {
        return Err("asar directory files object is absent or not an object");
    };
    for (name, child) in map {
        component_name(name)?;
        let Obj(_) = child else {
            return Err("asar directory entry is not an object");
        };
        let directory = at(child, "files").is_some();
        let link = at(child, "link").is_some();
        if let Some(flag) = at(child, "unpacked") {
            if !matches!(flag, Bool(_) | Null) {
                return Err("asar unpacked flag is not a boolean");
            }
        }
        // `unpacked` beside `files` marks an unpacked directory. It is a file
        // marker only when the node has no files object.
        let file_payload = at(child, "size").is_some() || at(child, "offset").is_some();
        let unpacked = at(child, "unpacked").is_some();
        let file = file_payload || (unpacked && !directory);
        if link && (directory || file) {
            return Err(ASAR_LINK_MIXED);
        }
        if directory && file {
            return Err(ASAR_BOTH);
        }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if directory {
            walk(child, &path, entries, seen, depth + 1)?;
            continue;
        }
        if link || file {
            if let Some(entry) = file_entry(child, path)? {
                remember_entry(entries, seen, entry)?;
            }
            continue;
        }
        return Err(ASAR_SHAPE);
    }
    Ok(())
}

fn remember_entry(
    entries: &mut Vec<AsarEntry>,
    seen: &mut std::collections::BTreeSet<String>,
    entry: AsarEntry,
) -> Result<(), &'static str> {
    if seen.contains(&entry.name) {
        return Err(ASAR_DUPLICATE);
    }
    if entries.len() > ASAR_ENTRY_LIMIT {
        return Ok(());
    }
    seen.insert(entry.name.clone());
    entries.push(entry);
    Ok(())
}

fn file_entry(node: &Json, name: String) -> Result<Option<AsarEntry>, &'static str> {
    if at(node, "link").is_some() {
        let target = match at(node, "link") {
            Some(Str(text)) => text.clone(),
            _ => return Err(ASAR_LINK_TYPE),
        };
        return Ok(Some(AsarEntry { name, size: 0, unpacked: false, offset: None, link: Some(target) }));
    }
    let unpacked = match at(node, "unpacked") {
        None | Some(Null) => false,
        Some(Bool(value)) => *value,
        Some(_) => return Err("asar unpacked flag is not a boolean"),
    };
    let size_value = at(node, "size");
    let offset_value = at(node, "offset");
    if unpacked {
        let size = match size_value {
            Some(value) => entry_size(value)?,
            None => return Err("asar file entry lacks size and offset"),
        };
        return Ok(Some(AsarEntry { name, size, unpacked: true, offset: None, link: None }));
    }
    if size_value.is_none() || offset_value.is_none() {
        return Err("asar file entry lacks size and offset");
    }
    let size = entry_size(size_value.unwrap())?;
    let offset = json_offset(offset_value.unwrap()).ok_or("asar entry offset is not a decimal string")?;
    Ok(Some(AsarEntry { name, size, unpacked, offset: Some(offset), link: None }))
}

fn entry_size(value: &Json) -> Result<u64, &'static str> {
    let Num(text) = value else {
        return Err("asar entry size is not an integer");
    };
    let size = decimal_u64(text).ok_or("asar entry size is not an integer")?;
    if size > ASAR_MAX_SAFE_INTEGER {
        return Err(ASAR_SIZE_RANGE);
    }
    Ok(size)
}

fn json_offset(value: &Json) -> Option<u64> {
    let Str(text) = value else { return None };
    decimal_u64(text)
}

fn decimal_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let slice = bytes.get(at..end)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn bytes_span(bytes: &[u8], index: usize, len: usize) -> Option<&[u8]> {
    let end = index.checked_add(len)?;
    bytes.get(index..end)
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|padded| padded & !3)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigKind {
    None,
    Word,
    Star,
    Other,
}

#[derive(Clone, Copy)]
struct Sig {
    kind: SigKind,
    member: bool,
    start: usize,
    end: usize,
    /// This token is a `:` that begins a statement.
    label_colon: bool,
}

impl Sig {
    const EMPTY: Self = Self { kind: SigKind::None, member: false, start: 0, end: 0, label_colon: false };
}

#[derive(Clone, Copy)]
struct PendingBody {
    expression: bool,
    paren_len: usize,
    paren_overflow: u32,
}

impl PendingBody {
    const EMPTY: Self = Self { expression: false, paren_len: 0, paren_overflow: 0 };
}

struct Lexer<'a> {
    text: &'a str,
    i: usize,
    complete: bool,
    brace: i32,
    stop_brace: Option<i32>,
    expr_end: bool,
    paren_len: usize,
    paren_overflow: u32,
    paren_control: [bool; PAREN_LIMIT],
    /// The next identifier is a property after `.` or `?.`, and the dot run was not `...`.
    member_dot: bool,
    prev: Sig,
    before: Sig,
    older: Sig,
    /// `true` when the matching `}` returns to an expression, so a following slash is division.
    brace_expr: [bool; BRACE_LIMIT],
    brace_len: usize,
    brace_overflow: u32,
    pending: [PendingBody; BODY_LIMIT],
    pending_len: usize,
    async_expression: Option<bool>,
    default_needs_colon: bool,
    case_colon: bool,
    case_paren: usize,
    case_paren_overflow: u32,
    case_brace: usize,
    case_brace_overflow: u32,
    ternary_count: u32,
    template_depth: usize,
    origin: usize,
    module_name: &'a str,
    out: &'a mut Observation,
}

impl<'a> Lexer<'a> {
    fn drive(&mut self) {
        while self.i < self.text.len() {
            let before = self.i;
            if !self.gap() {
                return;
            }
            if self.i >= self.text.len() {
                return;
            }
            if self.one() {
                return;
            }
            if self.i == before {
                self.i = step_char(self.text, self.i);
            }
        }
    }

    fn gap(&mut self) -> bool {
        loop {
            self.skip_ws();
            if self.i >= self.text.len() {
                return true;
            }
            if bytes_span(self.text.as_bytes(), self.i, 2) == Some(b"//") {
                self.line_comment();
                continue;
            }
            if bytes_span(self.text.as_bytes(), self.i, 2) == Some(b"/*") {
                if !self.block_comment() {
                    return false;
                }
                continue;
            }
            return true;
        }
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.text.get(self.i..).and_then(|rest| rest.chars().next()) {
            if is_js_gap(ch) {
                self.i += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn line_comment(&mut self) {
        let offset = self.i;
        self.i += 2;
        let begin = self.i;
        while self.i < self.text.len() && line_terminator_len(self.text, self.i) == 0 {
            self.i += 1;
        }
        let closed = self.i < self.text.len() || self.complete;
        let body = &self.text[begin..self.i];
        let note = if closed { classify_directive(body) } else { classify_open_directive(body) };
        match note {
            MapNote::None => {}
            MapNote::Unknown(reason) => self.push_map_unknown(offset, reason),
            MapNote::Ref(target, resolution) => self.push_map(offset, target, resolution),
        }
    }

    fn block_comment(&mut self) -> bool {
        let offset = self.i;
        self.i += 2;
        let begin = self.i;
        while self.i.checked_add(1).is_some_and(|next| next < self.text.len()) {
            if bytes_span(self.text.as_bytes(), self.i, 2) == Some(b"*/") {
                let body = &self.text[begin..self.i];
                self.i += 2;
                self.note_comment_maps(offset, body);
                return true;
            }
            self.i += 1;
        }
        self.i = self.text.len();
        let reason = if self.complete {
            "block comment is unterminated in the retained bytes"
        } else {
            "block comment reaches the sample boundary"
        };
        self.push_unknown(self.i, reason);
        false
    }

    fn note_comment_maps(&mut self, offset: usize, body: &str) {
        for_each_physical_line(body, |line| {
            match classify_directive(line) {
                MapNote::None => {}
                MapNote::Unknown(reason) => self.push_map_unknown(offset, reason),
                MapNote::Ref(target, resolution) => self.push_map(offset, target, resolution),
            }
        });
    }

    fn one(&mut self) -> bool {
        let byte = self.text.as_bytes()[self.i];
        match byte {
            b'\'' | b'"' => {
                let start = self.i;
                let _ = self.decode_string(byte);
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = true;
                false
            }
            b'`' => {
                let start = self.i;
                let _ = self.take_template();
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = true;
                false
            }
            b'/' => self.slash(),
            c if ident_start_byte(c) || (c >= 0x80 && ident_start_at(self.text, self.i)) => self.word(),
            b'0'..=b'9' => {
                let start = self.i;
                self.skip_number();
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = true;
                false
            }
            b'{' => {
                let expression = self.brace_continues_expression();
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.push_brace(expression);
                self.brace = self.brace.saturating_add(1);
                self.expr_end = false;
                false
            }
            b'}' => {
                if self.stop_brace == Some(self.brace) {
                    let start = self.i;
                    self.i += 1;
                    if self.brace > 0 {
                        self.brace = self.brace.saturating_sub(1);
                    }
                    self.seal(SigKind::Other, start, self.i, false);
                    return true;
                }
                if self.brace > 0 {
                    self.brace = self.brace.saturating_sub(1);
                }
                let expression = self.pop_brace();
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = expression;
                false
            }
            b'(' => {
                let control = self.opens_control();
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.open_paren(control);
                self.expr_end = false;
                false
            }
            b'[' => {
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = false;
                false
            }
            b')' => {
                let start = self.i;
                self.i += 1;
                let control = self.close_paren();
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = !control;
                false
            }
            b']' => {
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = true;
                false
            }
            b';' => {
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = false;
                false
            }
            b':' => {
                let label = self.colon_is_statement();
                let start = self.i;
                self.i += 1;
                self.seal(SigKind::Other, start, self.i, label);
                self.expr_end = false;
                false
            }
            b'?' => {
                let start = self.i;
                self.i += 1;
                let next = self.text.as_bytes().get(self.i).copied();
                if next == Some(b'?') {
                    self.i += 1;
                } else if next != Some(b'.') {
                    self.ternary_count = self.ternary_count.saturating_add(1);
                }
                self.seal(SigKind::Other, start, self.i, false);
                self.expr_end = false;
                false
            }
            b'.' => {
                let start = self.i;
                let mut dots = 0usize;
                while dots < 3 && self.text.as_bytes().get(self.i) == Some(&b'.') {
                    dots += 1;
                    self.i += 1;
                }
                self.seal(SigKind::Other, start, self.i, false);
                self.member_dot = dots != 3;
                self.expr_end = false;
                false
            }
            b'+' | b'-' => {
                let start = self.i;
                let mark = byte;
                let postfix = self.expr_end;
                self.i += 1;
                if self.text.as_bytes().get(self.i) == Some(&mark) {
                    self.i += 1;
                    self.seal(SigKind::Other, start, self.i, false);
                    self.expr_end = postfix;
                } else {
                    self.seal(SigKind::Other, start, self.i, false);
                    self.expr_end = false;
                }
                false
            }
            _ => {
                let start = self.i;
                self.i = step_char(self.text, self.i);
                let star = self.text.as_bytes().get(start) == Some(&b'*') && self.i == start.saturating_add(1);
                self.seal(if star { SigKind::Star } else { SigKind::Other }, start, self.i, false);
                self.expr_end = false;
                false
            }
        }
    }

    fn word(&mut self) -> bool {
        let start = self.i;
        let end = ident_end(self.text, start);
        if end == start {
            self.i += 1;
            self.seal(SigKind::Other, start, self.i, false);
            return false;
        }
        let property = self.member_dot;
        let async_saved = self.async_expression;
        let expects = self.expects_expression();
        let mut kind = classify_word(self.text, start, end);
        if matches!(kind, Word::Import | Word::Export | Word::Require) && property {
            kind = Word::Other;
        }
        self.i = end;
        self.seal(SigKind::Word, start, end, false);
        let word = self.text.get(start..end).unwrap_or("");
        if !property && matches!(word, "function" | "class") {
            let expression = if word == "function"
                && self.before.kind == SigKind::Word
                && self.text.get(self.before.start..self.before.end) == Some("async")
            {
                async_saved.unwrap_or(false)
            } else if self.before.kind == SigKind::Word
                && !self.before.member
                && self.text.get(self.before.start..self.before.end) == Some("default")
            {
                false
            } else {
                expects
            };
            self.push_pending(expression);
        }
        if !property && word == "case" {
            self.arm_case_colon();
        }
        if !property && word == "default" {
            self.default_needs_colon = true;
        }
        if !property && word == "async" {
            let declaration = self.before.kind == SigKind::Word
                && !self.before.member
                && self.text.get(self.before.start..self.before.end) == Some("default");
            self.async_expression = Some(if declaration { false } else { expects });
        }
        match kind {
            Word::Import => self.after_import(start),
            Word::Export => self.after_export(start),
            Word::Require => self.after_require(start),
            Word::IpcMain => self.after_member(start, "on", "ipcMain.on", "computed ipc channel"),
            Word::IpcRenderer => self.after_member(start, "send", "ipcRenderer.send", "computed ipc channel"),
            Word::WebContents => self.after_member(start, "send", "webContents.send", "computed ipc channel"),
            Word::Router => self.after_router(start),
            Word::Other => {
                self.expr_end = property || !keyword_precedes_expression(word);
            }
        }
        false
    }

    fn after_import(&mut self, start: usize) {
        if !self.gap() {
            return;
        }
        let next = self.text.as_bytes().get(self.i).copied();
        if next == Some(b'.') {
            let dot = self.i;
            self.i += 1;
            if !self.gap() {
                self.expr_end = true;
                return;
            }
            let end = ident_end(self.text, self.i);
            if self.text.get(self.i..end) == Some("meta") {
                self.i = end;
                self.push_edge(start, "import.meta", None);
                self.expr_end = true;
                return;
            }
            self.i = dot;
            self.expr_end = true;
            return;
        }
        if next == Some(b'(') {
            self.i += 1;
            self.out.saw_module = true;
            if !self.gap() {
                return;
            }
            match self.literal_argument() {
                Arg::Literal(value) => self.push_edge(start, "import()", Some(value)),
                Arg::Computed => self.push_unknown(start, "computed import specifier"),
                Arg::Incomplete(reason) => self.push_unknown(start, reason),
            }
            return;
        }
        if matches!(next, Some(b'\'' | b'"' | b'`')) {
            match self.literal_argument() {
                Arg::Literal(value) => self.push_edge(start, "import", Some(value)),
                Arg::Computed => self.push_unknown(start, "computed import specifier"),
                Arg::Incomplete(reason) => self.push_unknown(start, reason),
            }
            return;
        }
        self.from_clause(start, "import");
    }

    fn after_export(&mut self, start: usize) {
        if !self.gap() {
            return;
        }
        let next = self.text.as_bytes().get(self.i).copied();
        if next == Some(b'*') || next == Some(b'{') {
            self.from_clause(start, "export");
            return;
        }
        let end = ident_end(self.text, self.i);
        let word = self.text.get(self.i..end).unwrap_or("");
        if matches!(word, "function" | "class" | "const" | "let" | "var" | "async" | "default") {
            self.push_edge(start, "export", None);
            self.expr_end = false;
            return;
        }
        self.expr_end = true;
    }

    fn after_require(&mut self, start: usize) {
        let mark = self.i;
        if !self.gap() {
            self.expr_end = true;
            return;
        }
        if self.text.as_bytes().get(self.i) != Some(&b'(') {
            self.i = mark;
            self.expr_end = true;
            return;
        }
        if self.require_is_declaration_or_method() {
            self.expr_end = true;
            return;
        }
        self.i += 1;
        self.out.saw_module = true;
        if !self.gap() {
            self.expr_end = true;
            return;
        }
        match self.literal_argument() {
            Arg::Literal(value) => self.push_edge(start, "require", Some(value)),
            Arg::Computed => self.push_unknown(start, "computed require specifier"),
            Arg::Incomplete(reason) => self.push_unknown(start, reason),
        }
        self.expr_end = true;
    }

    fn after_member(&mut self, start: usize, method: &str, kind: &'static str, computed: &'static str) {
        let mark = self.i;
        if !self.looks_like_call(mark, method) {
            return;
        }
        match self.literal_argument() {
            Arg::Literal(value) => self.push_site(start, kind, value),
            Arg::Computed => self.push_unknown(start, computed),
            Arg::Incomplete(reason) => self.push_unknown(start, reason),
        }
    }

    fn after_router(&mut self, start: usize) {
        let mark = self.i;
        if !self.gap() {
            self.expr_end = true;
            return;
        }
        if self.text.as_bytes().get(self.i) != Some(&b'.') {
            self.i = mark;
            self.expr_end = true;
            return;
        }
        self.i += 1;
        if !self.gap() {
            return;
        }
        let end = ident_end(self.text, self.i);
        let kind = route_method(self.text.get(self.i..end).unwrap_or(""));
        let Some(kind) = kind else {
            self.i = mark;
            self.expr_end = true;
            return;
        };
        self.i = end;
        if !self.gap() {
            return;
        }
        if self.text.as_bytes().get(self.i) != Some(&b'(') {
            self.i = mark;
            self.expr_end = true;
            return;
        }
        self.i += 1;
        if !self.gap() {
            return;
        }
        match self.literal_argument() {
            Arg::Literal(value) => self.push_site(start, kind, value),
            Arg::Computed => self.push_unknown(start, "computed router path"),
            Arg::Incomplete(reason) => self.push_unknown(start, reason),
        }
    }

    fn looks_like_call(&mut self, mark: usize, method: &str) -> bool {
        if !self.gap() {
            self.expr_end = true;
            return false;
        }
        if self.text.as_bytes().get(self.i) != Some(&b'.') {
            self.i = mark;
            self.expr_end = true;
            return false;
        }
        self.i += 1;
        if !self.gap() {
            return false;
        }
        let end = ident_end(self.text, self.i);
        let matched = self.text.get(self.i..end) == Some(method);
        if !matched {
            self.i = mark;
            self.expr_end = true;
            return false;
        }
        self.i = end;
        if !self.gap() {
            return false;
        }
        if self.text.as_bytes().get(self.i) != Some(&b'(') {
            self.i = mark;
            self.expr_end = true;
            return false;
        }
        self.i += 1;
        self.gap()
    }

    fn from_clause(&mut self, start: usize, form: &'static str) {
        let limit = self.i.saturating_add(STATEMENT_LIMIT);
        let mut saw_from = false;
        while self.i < self.text.len() && self.i < limit {
            if !self.gap() {
                return;
            }
            if self.i >= self.text.len() {
                break;
            }
            let end = ident_end(self.text, self.i);
            if self.text.get(self.i..end) == Some("from") {
                self.i = end;
                saw_from = true;
                break;
            }
            if self.text.as_bytes().get(self.i) == Some(&b';') {
                break;
            }
            if !self.skip_clause_token() {
                break;
            }
        }
        if !saw_from {
            if self.i >= limit {
                self.note(STATEMENT_CAP);
                self.push_unknown(start, "module statement exceeds the observation bound");
            } else if form == "export" {
                self.push_edge(start, form, None);
            }
            return;
        }
        if !self.gap() {
            return;
        }
        // A static import/export specifier is a string. An identifier here is not a computed module edge.
        match self.literal_argument() {
            Arg::Literal(value) => self.push_edge(start, form, Some(value)),
            Arg::Computed => {}
            Arg::Incomplete(reason) => {
                self.out.saw_module = true;
                self.push_unknown(start, reason);
            }
        }
    }

    fn skip_clause_token(&mut self) -> bool {
        let Some(byte) = self.text.as_bytes().get(self.i).copied() else {
            return false;
        };
        match byte {
            b'{' => self.skip_braces(),
            b'\'' | b'"' => {
                let _ = self.decode_string(byte);
                true
            }
            b'`' => {
                let _ = self.take_template();
                true
            }
            c if ident_start_byte(c) || (c >= 0x80 && ident_start_at(self.text, self.i)) => {
                let end = ident_end(self.text, self.i);
                self.i = if end > self.i { end } else { step_char(self.text, self.i) };
                true
            }
            _ => {
                self.i = step_char(self.text, self.i);
                true
            }
        }
    }

    fn skip_braces(&mut self) -> bool {
        if self.text.as_bytes().get(self.i) != Some(&b'{') {
            return false;
        }
        self.i += 1;
        let mut depth = 1i32;
        while self.i < self.text.len() && depth > 0 {
            if !self.gap() {
                return false;
            }
            let Some(byte) = self.text.as_bytes().get(self.i).copied() else {
                break;
            };
            match byte {
                b'{' => {
                    depth = depth.saturating_add(1);
                    self.i += 1;
                }
                b'}' => {
                    depth = depth.saturating_sub(1);
                    self.i += 1;
                }
                b'\'' | b'"' => {
                    let _ = self.decode_string(byte);
                }
                b'`' => {
                    let _ = self.take_template();
                }
                _ => self.i = step_char(self.text, self.i),
            }
        }
        true
    }

    fn literal_argument(&mut self) -> Arg {
        let Some(byte) = self.text.as_bytes().get(self.i).copied() else {
            return Arg::Incomplete(self.boundary_reason());
        };
        match byte {
            b'\'' | b'"' => match self.decode_string(byte) {
                Ok(value) => {
                    if !self.gap() {
                        return Arg::Literal(value);
                    }
                    let next = self.text.as_bytes().get(self.i).copied();
                    if matches!(next, Some(b',' | b')' | b';') | None) {
                        Arg::Literal(value)
                    } else {
                        Arg::Computed
                    }
                }
                Err(reason) => Arg::Incomplete(reason),
            },
            b'`' => match self.take_template() {
                Template::Literal(value) => Arg::Literal(value),
                Template::Dynamic => Arg::Computed,
                Template::Unclosed => Arg::Incomplete(self.boundary_reason()),
            },
            _ => Arg::Computed,
        }
    }

    fn boundary_reason(&self) -> &'static str {
        if self.complete {
            "specifier string is incomplete in the retained bytes"
        } else {
            "specifier reaches the sample boundary"
        }
    }

    fn decode_string(&mut self, quote: u8) -> Result<String, &'static str> {
        self.i += 1;
        let mut out = String::new();
        while self.i < self.text.len() {
            let byte = self.text.as_bytes()[self.i];
            if byte == quote {
                self.i += 1;
                return Ok(out);
            }
            if byte == b'\n' || byte == b'\r' {
                self.abandon_string(quote);
                return Err(self.boundary_reason());
            }
            if byte == b'\\' {
                self.i += 1;
                let Some(escaped) = self.text.as_bytes().get(self.i).copied() else {
                    return Err(self.boundary_reason());
                };
                self.i += 1;
                match escaped {
                    b'\\' | b'\'' | b'"' | b'`' | b'/' => keep_char(&mut out, escaped as char),
                    b'n' => keep_char(&mut out, '\n'),
                    b'r' => keep_char(&mut out, '\r'),
                    b't' => keep_char(&mut out, '\t'),
                    b'b' => keep_char(&mut out, '\u{0008}'),
                    b'f' => keep_char(&mut out, '\u{000c}'),
                    b'v' => keep_char(&mut out, '\u{000b}'),
                    b'0' => keep_char(&mut out, '\0'),
                    b'\n' => {}
                    b'\r' => {
                        if self.text.as_bytes().get(self.i) == Some(&b'\n') {
                            self.i += 1;
                        }
                    }
                    b'x' => {
                        let Some(value) = self.hex_value(2) else {
                            self.abandon_string(quote);
                            return Err("string escape is not decoded");
                        };
                        keep_char(&mut out, char::from_u32(value).unwrap_or('\u{fffd}'));
                    }
                    b'u' => match self.unicode_escape() {
                        Some(ch) => keep_char(&mut out, ch),
                        None => {
                            self.abandon_string(quote);
                            return Err("string escape is not decoded");
                        }
                    },
                    _ => {
                        self.abandon_string(quote);
                        return Err("string escape is not decoded");
                    }
                }
                continue;
            }
            let ch = self.text[self.i..].chars().next().unwrap();
            keep_char(&mut out, ch);
            self.i += ch.len_utf8();
        }
        Err(self.boundary_reason())
    }

    fn abandon_string(&mut self, quote: u8) {
        while let Some(byte) = self.text.as_bytes().get(self.i).copied() {
            self.i += 1;
            if byte == quote || byte == b'\n' {
                break;
            }
        }
    }

    fn hex_value(&mut self, digits: usize) -> Option<u32> {
        let end = self.i.checked_add(digits)?;
        let text = self.text.get(self.i..end)?;
        let value = u32::from_str_radix(text, 16).ok()?;
        self.i = end;
        Some(value)
    }

    fn unicode_escape(&mut self) -> Option<char> {
        if self.text.as_bytes().get(self.i) == Some(&b'{') {
            self.i += 1;
            let start = self.i;
            while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_hexdigit()) && self.i - start < 6 {
                self.i += 1;
            }
            if start == self.i || self.text.as_bytes().get(self.i) != Some(&b'}') {
                return None;
            }
            let value = u32::from_str_radix(&self.text[start..self.i], 16).ok()?;
            self.i += 1;
            return char::from_u32(value);
        }
        let unit = self.hex_value(4)?;
        if (0xD800..=0xDBFF).contains(&unit) {
            let saved = self.i;
            if let Some(ch) = self.paired_surrogate(unit) {
                return Some(ch);
            }
            self.i = saved;
            return Some('\u{FFFD}');
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Some('\u{FFFD}');
        }
        char::from_u32(unit)
    }

    /// A following `\u` low surrogate completes one scalar. A lone high unit is not consumed here.
    fn paired_surrogate(&mut self, high: u32) -> Option<char> {
        let bytes = self.text.as_bytes();
        let slash = self.i;
        let u_at = slash.checked_add(1)?;
        if bytes.get(slash) != Some(&b'\\') || bytes.get(u_at) != Some(&b'u') {
            return None;
        }
        let next = slash.checked_add(2)?;
        if bytes.get(next) == Some(&b'{') {
            return None;
        }
        self.i = next;
        let low = self.hex_value(4)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return None;
        }
        let merged = 0x10000 + (((high - 0xD800) << 10) | (low - 0xDC00));
        char::from_u32(merged)
    }

    fn take_template(&mut self) -> Template {
        if self.template_depth >= TEMPLATE_LIMIT {
            self.note(TEMPLATE_NEST_CAP);
            self.push_unknown(self.i, "template nesting bound reached; remainder not read");
            self.i = self.text.len();
            return Template::Unclosed;
        }
        self.template_depth += 1;
        let value = self.take_template_inner();
        self.template_depth -= 1;
        value
    }

    fn take_template_inner(&mut self) -> Template {
        if self.text.as_bytes().get(self.i) != Some(&b'`') {
            return Template::Unclosed;
        }
        self.i += 1;
        let mut body = String::new();
        let mut dynamic = false;
        while self.i < self.text.len() {
            let byte = self.text.as_bytes()[self.i];
            if byte == b'\\' {
                self.i += 1;
                if self.i >= self.text.len() {
                    return Template::Unclosed;
                }
                let ch = self.text[self.i..].chars().next().unwrap();
                self.i += ch.len_utf8();
                if !dynamic {
                    keep_char(&mut body, ch);
                }
                continue;
            }
            if byte == b'`' {
                self.i += 1;
                return if dynamic { Template::Dynamic } else { Template::Literal(body) };
            }
            if bytes_span(self.text.as_bytes(), self.i, 2) == Some(b"${") {
                dynamic = true;
                body.clear();
                self.i += 2;
                self.brace = self.brace.saturating_add(1);
                let saved = self.stop_brace;
                self.stop_brace = Some(self.brace);
                self.drive();
                self.stop_brace = saved;
                continue;
            }
            let ch = self.text[self.i..].chars().next().unwrap();
            self.i += ch.len_utf8();
            if !dynamic {
                keep_char(&mut body, ch);
            }
        }
        Template::Unclosed
    }

    fn slash(&mut self) -> bool {
        let start = self.i;
        if !self.expr_end {
            self.i += 1;
            let mut escaped = false;
            let mut class = false;
            while self.i < self.text.len() {
                if line_terminator_len(self.text, self.i) != 0 {
                    break;
                }
                let byte = self.text.as_bytes()[self.i];
                self.i += 1;
                if escaped {
                    escaped = false;
                    continue;
                }
                if byte == b'\\' {
                    escaped = true;
                    continue;
                }
                if byte == b'[' {
                    class = true;
                    continue;
                }
                if byte == b']' {
                    class = false;
                    continue;
                }
                if byte == b'/' && !class {
                    break;
                }
            }
            while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_alphabetic()) {
                self.i += 1;
            }
            self.seal(SigKind::Other, start, self.i, false);
            self.expr_end = true;
            return false;
        }
        self.i += 1;
        self.seal(SigKind::Other, start, self.i, false);
        self.expr_end = false;
        false
    }

    fn skip_number(&mut self) {
        let bytes = self.text.as_bytes();
        if bytes.get(self.i) == Some(&b'0')
            && matches!(self.i.checked_add(1).and_then(|next| bytes.get(next)), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O'))
        {
            self.i += 2;
            while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_hexdigit() || *byte == b'_') {
                self.i += 1;
            }
            return;
        }
        while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_digit() || *byte == b'_') {
            self.i += 1;
        }
        if self.text.as_bytes().get(self.i) == Some(&b'.') {
            self.i += 1;
            while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.text.as_bytes().get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.text.as_bytes().get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            while self.text.as_bytes().get(self.i).is_some_and(|byte| byte.is_ascii_digit()) {
                self.i += 1;
            }
        }
    }

    fn at(&self, local: usize) -> usize {
        self.origin.saturating_add(local)
    }

    fn push_edge(&mut self, offset: usize, form: &'static str, specifier: Option<String>) {
        self.out.saw_module = true;
        let class = specifier.as_deref().map(spec_class);
        if let Some(value) = &specifier {
            if value.len() > SPECIFIER_LIMIT {
                self.note(SPECIFIER_CAP);
                self.push_unknown(offset, "specifier exceeds the length bound");
                return;
            }
        }
        if self.out.graph.len() >= MODULE_EDGE_LIMIT {
            self.note(MODULE_EDGE_CAP);
            return;
        }
        self.out.graph.push(Edge { offset: self.at(offset), form, specifier, class });
    }

    fn push_unknown(&mut self, offset: usize, reason: &'static str) {
        if self.out.unknowns.len() >= MODULE_UNKNOWN_LIMIT {
            self.note(MODULE_UNKNOWN_CAP);
            return;
        }
        self.out.unknowns.push(Unknown { offset: Some(self.at(offset)), reason });
    }

    fn push_site(&mut self, offset: usize, kind: &'static str, value: String) {
        if value.len() > SPECIFIER_LIMIT {
            self.note(SPECIFIER_CAP);
            self.push_unknown(offset, "string census value exceeds the length bound");
            return;
        }
        if self.out.census.len() >= CENSUS_LIMIT {
            self.note(CENSUS_CAP);
            return;
        }
        self.out.census.push(Site { offset: self.at(offset), kind, value });
    }

    fn push_map(&mut self, offset: usize, target: String, resolution: &'static str) {
        if target.len() > SPECIFIER_LIMIT {
            self.note(SPECIFIER_CAP);
            self.push_map_unknown(offset, "source map target exceeds the length bound");
            return;
        }
        if self.out.maps.len() + self.out.map_unknowns.len() >= SOURCE_MAP_LIMIT {
            self.note(SOURCE_MAP_CAP);
            return;
        }
        self.out.maps.push(MapRef { offset: self.at(offset), target, resolution, module: self.module_name.to_string() });
    }

    fn push_map_unknown(&mut self, offset: usize, reason: &'static str) {
        if self.out.maps.len() + self.out.map_unknowns.len() >= SOURCE_MAP_LIMIT {
            self.note(SOURCE_MAP_CAP);
            return;
        }
        self.out.map_unknowns.push(Unknown { offset: Some(self.at(offset)), reason });
    }

    fn note(&mut self, name: &'static str) {
        note_cap(&mut self.out.caps, name);
    }

    fn seal(&mut self, kind: SigKind, start: usize, end: usize, label_colon: bool) {
        self.older = self.before;
        self.before = self.prev;
        self.prev = Sig { kind, member: self.member_dot, start, end, label_colon };
        self.member_dot = false;
        self.async_expression = None;
        self.default_needs_colon = false;
    }

    fn opens_control(&self) -> bool {
        let scanned = opens_control_condition(self.text, self.i);
        let sealed = self.sealed_opens_control();
        if scanned == sealed { scanned } else { sealed }
    }

    fn sealed_opens_control(&self) -> bool {
        if self.prev.kind != SigKind::Word || self.prev.member {
            return false;
        }
        match self.text.get(self.prev.start..self.prev.end).unwrap_or("") {
            "if" | "while" | "for" | "with" => true,
            "await" => {
                self.before.kind == SigKind::Word
                    && !self.before.member
                    && self.text.get(self.before.start..self.before.end) == Some("for")
            }
            _ => false,
        }
    }

    fn require_is_declaration_or_method(&mut self) -> bool {
        let ident_at = self.prev.start;
        let paren_at = self.i;
        let scanned = function_declaration_name(self.text, ident_at)
            || method_definition_name(self.text, ident_at, paren_at);
        let sealed = self.sealed_require_is_declaration_or_method();
        if scanned == sealed { scanned } else { sealed }
    }

    fn sealed_require_is_declaration_or_method(&mut self) -> bool {
        if self.word_eq(self.before, "function") || (self.before.kind == SigKind::Star && self.word_eq(self.older, "function")) {
            return true;
        }
        let keyword = matches!(self.before.kind, SigKind::Word | SigKind::Star);
        let introducer = match self.before.kind {
            SigKind::Word => matches!(self.sig_word(self.before), Some("get" | "set" | "static" | "async")),
            SigKind::Star => true,
            SigKind::Other => matches!(self.sig_byte(self.before), Some(b'{' | b',' | b';' | b'}')),
            SigKind::None => false,
        };
        if !introducer || argument_starts_with_string(self.text, self.i) {
            return false;
        }
        if keyword {
            paren_followed_by_block(self.text, self.i)
        } else {
            paren_followed_by_same_line_block(self.text, self.i)
        }
    }

    fn push_brace(&mut self, expression: bool) {
        if self.brace_overflow > 0 || self.brace_len >= BRACE_LIMIT {
            self.note(BRACE_CAP);
            self.brace_overflow = self.brace_overflow.saturating_add(1);
            return;
        }
        self.brace_expr[self.brace_len] = expression;
        self.brace_len += 1;
    }

    fn pop_brace(&mut self) -> bool {
        if self.brace_overflow > 0 {
            self.brace_overflow -= 1;
            return false;
        }
        if self.brace_len == 0 {
            return false;
        }
        self.brace_len -= 1;
        self.brace_expr[self.brace_len]
    }

    fn push_pending(&mut self, expression: bool) {
        if self.pending_len >= BODY_LIMIT {
            self.note(BODY_CAP);
            return;
        }
        self.pending[self.pending_len] = PendingBody {
            expression,
            paren_len: self.paren_len,
            paren_overflow: self.paren_overflow,
        };
        self.pending_len += 1;
    }

    fn take_pending_body(&mut self) -> Option<bool> {
        if self.pending_len == 0 {
            return None;
        }
        let top = self.pending[self.pending_len - 1];
        if self.paren_len != top.paren_len || self.paren_overflow != top.paren_overflow {
            return None;
        }
        self.pending_len -= 1;
        Some(top.expression)
    }

    fn brace_continues_expression(&mut self) -> bool {
        if self.is_arrow_body() {
            return true;
        }
        if let Some(expression) = self.take_pending_body() {
            return expression;
        }
        if self.expr_end {
            return false;
        }
        self.expects_expression()
    }

    fn is_arrow_body(&self) -> bool {
        self.prev.kind == SigKind::Other
            && self.sig_byte(self.prev) == Some(b'>')
            && self.before.kind == SigKind::Other
            && self.sig_byte(self.before) == Some(b'=')
            && self.before.end == self.prev.start
            && self.prev.end == self.prev.start.saturating_add(1)
            && self.before.end == self.before.start.saturating_add(1)
    }

    fn expects_expression(&self) -> bool {
        if self.expr_end {
            return false;
        }
        match self.prev.kind {
            SigKind::None => false,
            SigKind::Star => true,
            SigKind::Word => {
                if self.prev.member {
                    return false;
                }
                let word = self.text.get(self.prev.start..self.prev.end).unwrap_or("");
                if matches!(word, "else" | "do" | "try" | "finally") {
                    return false;
                }
                keyword_precedes_expression(word)
            }
            SigKind::Other => {
                if self.prev.label_colon {
                    return false;
                }
                !matches!(self.sig_byte(self.prev), Some(b';' | b'}' | b')' | b'{'))
            }
        }
    }

    fn arm_case_colon(&mut self) {
        self.case_colon = true;
        self.case_paren = self.paren_len;
        self.case_paren_overflow = self.paren_overflow;
        self.case_brace = self.brace_len;
        self.case_brace_overflow = self.brace_overflow;
    }

    fn colon_is_statement(&mut self) -> bool {
        let default_label = self.default_needs_colon;
        let case_label = self.case_colon
            && self.paren_len == self.case_paren
            && self.paren_overflow == self.case_paren_overflow
            && self.brace_len == self.case_brace
            && self.brace_overflow == self.case_brace_overflow;
        if case_label {
            self.case_colon = false;
        }
        let inside_object = self.brace_overflow == 0 && self.brace_len > 0 && self.brace_expr[self.brace_len - 1];
        let ternary = self.ternary_count > 0 && !inside_object && !case_label && !default_label;
        if ternary {
            self.ternary_count -= 1;
        }
        if default_label || case_label {
            return true;
        }
        if ternary || inside_object {
            return false;
        }
        self.prev.kind == SigKind::Word && !self.prev.member
    }

    fn sig_byte(&self, sig: Sig) -> Option<u8> {
        if sig.kind == SigKind::None || sig.end == 0 || sig.end > self.text.len() {
            return None;
        }
        self.text.as_bytes().get(sig.end - 1).copied()
    }

    fn sig_word(&self, sig: Sig) -> Option<&str> {
        if sig.kind != SigKind::Word {
            return None;
        }
        self.text.get(sig.start..sig.end)
    }

    fn word_eq(&self, sig: Sig, word: &str) -> bool {
        self.sig_word(sig) == Some(word)
    }

    fn open_paren(&mut self, control: bool) {
        if self.paren_overflow > 0 || self.paren_len >= PAREN_LIMIT {
            self.note(PAREN_CAP);
            self.paren_overflow = self.paren_overflow.saturating_add(1);
            return;
        }
        self.paren_control[self.paren_len] = control;
        self.paren_len += 1;
    }

    /// True when this `)` closes `if`, `while`, `for`, or `with`, so a following
    /// slash begins a regular expression. Closes past the nesting bound are
    /// treated the same way and the bound is named; they are not reported as division.
    fn close_paren(&mut self) -> bool {
        if self.paren_overflow > 0 {
            self.paren_overflow -= 1;
            return true;
        }
        if self.paren_len == 0 {
            return false;
        }
        self.paren_len -= 1;
        self.paren_control[self.paren_len]
    }
}

fn function_declaration_name(text: &str, ident_at: usize) -> bool {
    match previous_token(text, ident_at) {
        Prev::Word(start, end) => text.get(start..end) == Some("function"),
        Prev::Star(at) => match previous_token(text, at) {
            Prev::Word(start, end) => text.get(start..end) == Some("function"),
            _ => false,
        },
        Prev::Other => false,
    }
}

fn method_definition_name(text: &str, ident_at: usize, paren_at: usize) -> bool {
    if !method_introducer(text, ident_at) || argument_starts_with_string(text, paren_at) {
        return false;
    }
    let keyword = matches!(previous_token(text, ident_at), Prev::Word(_, _) | Prev::Star(_));
    if keyword {
        paren_followed_by_block(text, paren_at)
    } else {
        paren_followed_by_same_line_block(text, paren_at)
    }
}

fn method_introducer(text: &str, ident_at: usize) -> bool {
    match previous_token(text, ident_at) {
        Prev::Word(start, end) => matches!(text.get(start..end), Some("get" | "set" | "static" | "async")),
        Prev::Star(_) => true,
        Prev::Other => matches!(byte_before(text, ident_at), Some(b'{' | b',' | b';' | b'}')),
    }
}

fn argument_starts_with_string(text: &str, paren_at: usize) -> bool {
    let index = skip_gap_forward(text, paren_at.saturating_add(1));
    matches!(text.as_bytes().get(index), Some(b'\'' | b'"' | b'`'))
}

fn matching_paren_end(text: &str, paren_at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(paren_at) != Some(&b'(') {
        return None;
    }
    let limit = paren_at.saturating_add(STATEMENT_LIMIT).min(text.len());
    let mut index = paren_at.checked_add(1)?;
    let mut depth = 1i32;
    while index < limit && depth > 0 {
        let byte = bytes[index];
        if byte == b'/' && index.checked_add(1).is_some_and(|next| bytes.get(next) == Some(&b'/')) {
            index += 2;
            while index < bytes.len() && line_terminator_len(text, index) == 0 {
                index += 1;
            }
            continue;
        }
        if byte == b'/' && index.checked_add(1).is_some_and(|next| bytes.get(next) == Some(&b'*')) {
            index += 2;
            while index.checked_add(1).is_some_and(|next| next < bytes.len()) && bytes_span(bytes, index, 2) != Some(b"*/") {
                index += 1;
            }
            index = index.saturating_add(2).min(bytes.len());
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            index = skip_quoted(text, index);
            continue;
        }
        if byte == b'(' {
            depth += 1;
        }
        if byte == b')' {
            depth -= 1;
        }
        index += 1;
    }
    if depth == 0 { Some(index) } else { None }
}

fn paren_followed_by_block(text: &str, paren_at: usize) -> bool {
    let Some(end) = matching_paren_end(text, paren_at) else {
        return false;
    };
    text.as_bytes().get(skip_gap_forward(text, end)) == Some(&b'{')
}

fn paren_followed_by_same_line_block(text: &str, paren_at: usize) -> bool {
    let Some(mut index) = matching_paren_end(text, paren_at) else {
        return false;
    };
    while let Some(ch) = text.get(index..).and_then(|rest| rest.chars().next()) {
        if is_js_whitespace(ch) {
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    text.as_bytes().get(index) == Some(&b'{')
}

fn skip_quoted(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let Some(quote) = bytes.get(start).copied() else {
        return start;
    };
    let mut index = start + 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            index = index.saturating_add(2).min(bytes.len());
            continue;
        }
        index += 1;
        if byte == quote || (quote != b'`' && matches!(byte, b'\n' | b'\r')) {
            return index;
        }
    }
    text.len()
}

fn skip_gap_forward(text: &str, mut index: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        while let Some(ch) = text.get(index..).and_then(|rest| rest.chars().next()) {
            if is_js_gap(ch) {
                index += ch.len_utf8();
            } else {
                break;
            }
        }
        if bytes.get(index..index.saturating_add(2)) == Some(b"//") {
            index += 2;
            while index < bytes.len() && line_terminator_len(text, index) == 0 {
                index += 1;
            }
            continue;
        }
        if bytes_span(bytes, index, 2) == Some(b"/*") {
            index += 2;
            while index.checked_add(1).is_some_and(|next| next < bytes.len()) && bytes_span(bytes, index, 2) != Some(b"*/") {
                index += 1;
            }
            index = index.saturating_add(2).min(bytes.len());
            continue;
        }
        return index;
    }
}

enum Prev {
    Word(usize, usize),
    Star(usize),
    Other,
}

fn previous_token(text: &str, before: usize) -> Prev {
    let end = rskip_gap(text, before);
    if end == 0 {
        return Prev::Other;
    }
    let ch = text[..end].chars().next_back().unwrap();
    if ch == '*' {
        return Prev::Star(end - ch.len_utf8());
    }
    if ident_continue(ch) {
        let mut start = end;
        while start > 0 {
            let prev = text[..start].chars().next_back().unwrap();
            if ident_continue(prev) {
                start -= prev.len_utf8();
            } else {
                break;
            }
        }
        return Prev::Word(start, end);
    }
    Prev::Other
}

fn byte_before(text: &str, before: usize) -> Option<u8> {
    let end = rskip_gap(text, before);
    if end == 0 {
        None
    } else {
        Some(text.as_bytes()[end - 1])
    }
}

fn rskip_ws(text: &str, mut index: usize) -> usize {
    while index > 0 {
        let prev = text[..index].chars().next_back().unwrap();
        if is_js_gap(prev) {
            index -= prev.len_utf8();
        } else {
            break;
        }
    }
    index
}

fn rskip_gap(text: &str, mut index: usize) -> usize {
    loop {
        index = rskip_ws(text, index);
        if index >= 2 && text.as_bytes()[index - 2..index] == *b"*/" {
            match text[..index - 2].rfind("/*") {
                Some(open) => {
                    index = open;
                    continue;
                }
                None => return index,
            }
        }
        let line_start = previous_line_start(text, index);
        if let Some(mark) = text[line_start..index].rfind("//") {
            let at = line_start + mark;
            if at < index {
                index = at;
                continue;
            }
        }
        return index;
    }
}

fn classify_word(text: &str, start: usize, end: usize) -> Word {
    match text.get(start..end).unwrap_or("") {
        "import" => Word::Import,
        "export" => Word::Export,
        "require" => Word::Require,
        "ipcMain" => Word::IpcMain,
        "ipcRenderer" => Word::IpcRenderer,
        "webContents" => Word::WebContents,
        "router" => Word::Router,
        _ => Word::Other,
    }
}

/// Reserved words that are not primary expressions. A following `/` starts a
/// regular expression, so a call written inside that literal is not module syntax.
fn keyword_precedes_expression(word: &str) -> bool {
    matches!(
        word,
        "await" | "break" | "case" | "catch" | "class" | "const" | "continue"
            | "debugger" | "default" | "delete" | "do" | "else" | "enum" | "export"
            | "extends" | "finally" | "for" | "function" | "if" | "import" | "in"
            | "instanceof" | "let" | "new" | "return" | "switch" | "throw" | "try"
            | "typeof" | "var" | "void" | "while" | "with" | "yield"
    )
}

fn route_method(name: &str) -> Option<&'static str> {
    match name {
        "get" => Some("router.get"),
        "post" => Some("router.post"),
        "put" => Some("router.put"),
        "patch" => Some("router.patch"),
        "delete" => Some("router.delete"),
        "all" => Some("router.all"),
        "use" => Some("router.use"),
        _ => None,
    }
}

fn code_point_in(ch: char, table: &[(u32, u32)]) -> bool {
    let cp = u32::from(ch);
    match table.binary_search_by_key(&cp, |&(start, _)| start) {
        Ok(_) => true,
        Err(0) => false,
        Err(index) => {
            let (start, end) = table[index - 1];
            (start..=end).contains(&cp)
        }
    }
}

/// Non-ASCII identifier start scalar values, inclusive ranges.
const ID_START: &[(u32, u32)] = &[
    (0x00AA, 0x00AA), (0x00B5, 0x00B5), (0x00BA, 0x00BA), (0x00C0, 0x00D6),
    (0x00D8, 0x00F6), (0x00F8, 0x02C1), (0x02C6, 0x02D1), (0x02E0, 0x02E4),
    (0x02EC, 0x02EC), (0x02EE, 0x02EE), (0x0370, 0x0374), (0x0376, 0x0377),
    (0x037A, 0x037D), (0x037F, 0x037F), (0x0386, 0x0386), (0x0388, 0x038A),
    (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x03F5), (0x03F7, 0x0481),
    (0x048A, 0x052F), (0x0531, 0x0556), (0x0559, 0x0559), (0x0560, 0x0588),
    (0x05D0, 0x05EA), (0x05EF, 0x05F2), (0x0620, 0x064A), (0x066E, 0x066F),
    (0x0671, 0x06D3), (0x06D5, 0x06D5), (0x06E5, 0x06E6), (0x06EE, 0x06EF),
    (0x06FA, 0x06FC), (0x06FF, 0x06FF), (0x0710, 0x0710), (0x0712, 0x072F),
    (0x074D, 0x07A5), (0x07B1, 0x07B1), (0x07CA, 0x07EA), (0x07F4, 0x07F5),
    (0x07FA, 0x07FA), (0x0800, 0x0815), (0x081A, 0x081A), (0x0824, 0x0824),
    (0x0828, 0x0828), (0x0840, 0x0858), (0x0860, 0x086A), (0x0870, 0x0887),
    (0x0889, 0x088E), (0x08A0, 0x08C9), (0x0904, 0x0939), (0x093D, 0x093D),
    (0x0950, 0x0950), (0x0958, 0x0961), (0x0971, 0x0980), (0x0985, 0x098C),
    (0x098F, 0x0990), (0x0993, 0x09A8), (0x09AA, 0x09B0), (0x09B2, 0x09B2),
    (0x09B6, 0x09B9), (0x09BD, 0x09BD), (0x09CE, 0x09CE), (0x09DC, 0x09DD),
    (0x09DF, 0x09E1), (0x09F0, 0x09F1), (0x09FC, 0x09FC), (0x0A05, 0x0A0A),
    (0x0A0F, 0x0A10), (0x0A13, 0x0A28), (0x0A2A, 0x0A30), (0x0A32, 0x0A33),
    (0x0A35, 0x0A36), (0x0A38, 0x0A39), (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E),
    (0x0A72, 0x0A74), (0x0A85, 0x0A8D), (0x0A8F, 0x0A91), (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0), (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABD, 0x0ABD),
    (0x0AD0, 0x0AD0), (0x0AE0, 0x0AE1), (0x0AF9, 0x0AF9), (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10), (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33),
    (0x0B35, 0x0B39), (0x0B3D, 0x0B3D), (0x0B5C, 0x0B5D), (0x0B5F, 0x0B61),
    (0x0B71, 0x0B71), (0x0B83, 0x0B83), (0x0B85, 0x0B8A), (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95), (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4), (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9), (0x0BD0, 0x0BD0),
    (0x0C05, 0x0C0C), (0x0C0E, 0x0C10), (0x0C12, 0x0C28), (0x0C2A, 0x0C39),
    (0x0C3D, 0x0C3D), (0x0C58, 0x0C5A), (0x0C5D, 0x0C5D), (0x0C60, 0x0C61),
    (0x0C80, 0x0C80), (0x0C85, 0x0C8C), (0x0C8E, 0x0C90), (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9), (0x0CBD, 0x0CBD), (0x0CDD, 0x0CDE),
    (0x0CE0, 0x0CE1), (0x0CF1, 0x0CF2), (0x0D04, 0x0D0C), (0x0D0E, 0x0D10),
    (0x0D12, 0x0D3A), (0x0D3D, 0x0D3D), (0x0D4E, 0x0D4E), (0x0D54, 0x0D56),
    (0x0D5F, 0x0D61), (0x0D7A, 0x0D7F), (0x0D85, 0x0D96), (0x0D9A, 0x0DB1),
    (0x0DB3, 0x0DBB), (0x0DBD, 0x0DBD), (0x0DC0, 0x0DC6), (0x0E01, 0x0E30),
    (0x0E32, 0x0E33), (0x0E40, 0x0E46), (0x0E81, 0x0E82), (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3), (0x0EA5, 0x0EA5), (0x0EA7, 0x0EB0),
    (0x0EB2, 0x0EB3), (0x0EBD, 0x0EBD), (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6),
    (0x0EDC, 0x0EDF), (0x0F00, 0x0F00), (0x0F40, 0x0F47), (0x0F49, 0x0F6C),
    (0x0F88, 0x0F8C), (0x1000, 0x102A), (0x103F, 0x103F), (0x1050, 0x1055),
    (0x105A, 0x105D), (0x1061, 0x1061), (0x1065, 0x1066), (0x106E, 0x1070),
    (0x1075, 0x1081), (0x108E, 0x108E), (0x10A0, 0x10C5), (0x10C7, 0x10C7),
    (0x10CD, 0x10CD), (0x10D0, 0x10FA), (0x10FC, 0x1248), (0x124A, 0x124D),
    (0x1250, 0x1256), (0x1258, 0x1258), (0x125A, 0x125D), (0x1260, 0x1288),
    (0x128A, 0x128D), (0x1290, 0x12B0), (0x12B2, 0x12B5), (0x12B8, 0x12BE),
    (0x12C0, 0x12C0), (0x12C2, 0x12C5), (0x12C8, 0x12D6), (0x12D8, 0x1310),
    (0x1312, 0x1315), (0x1318, 0x135A), (0x1380, 0x138F), (0x13A0, 0x13F5),
    (0x13F8, 0x13FD), (0x1401, 0x166C), (0x166F, 0x167F), (0x1681, 0x169A),
    (0x16A0, 0x16EA), (0x16EE, 0x16F8), (0x1700, 0x1711), (0x171F, 0x1731),
    (0x1740, 0x1751), (0x1760, 0x176C), (0x176E, 0x1770), (0x1780, 0x17B3),
    (0x17D7, 0x17D7), (0x17DC, 0x17DC), (0x1820, 0x1878), (0x1880, 0x18A8),
    (0x18AA, 0x18AA), (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1950, 0x196D),
    (0x1970, 0x1974), (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x1A00, 0x1A16),
    (0x1A20, 0x1A54), (0x1AA7, 0x1AA7), (0x1B05, 0x1B33), (0x1B45, 0x1B4C),
    (0x1B83, 0x1BA0), (0x1BAE, 0x1BAF), (0x1BBA, 0x1BE5), (0x1C00, 0x1C23),
    (0x1C4D, 0x1C4F), (0x1C5A, 0x1C7D), (0x1C80, 0x1C8A), (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CBF), (0x1CE9, 0x1CEC), (0x1CEE, 0x1CF3), (0x1CF5, 0x1CF6),
    (0x1CFA, 0x1CFA), (0x1D00, 0x1DBF), (0x1E00, 0x1F15), (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45), (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4),
    (0x1FB6, 0x1FBC), (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC),
    (0x1FD0, 0x1FD3), (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4),
    (0x1FF6, 0x1FFC), (0x2071, 0x2071), (0x207F, 0x207F), (0x2090, 0x209C),
    (0x2102, 0x2102), (0x2107, 0x2107), (0x210A, 0x2113), (0x2115, 0x2115),
    (0x2118, 0x211D), (0x2124, 0x2124), (0x2126, 0x2126), (0x2128, 0x2128),
    (0x212A, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149), (0x214E, 0x214E),
    (0x2160, 0x2188), (0x2C00, 0x2CE4), (0x2CEB, 0x2CEE), (0x2CF2, 0x2CF3),
    (0x2D00, 0x2D25), (0x2D27, 0x2D27), (0x2D2D, 0x2D2D), (0x2D30, 0x2D67),
    (0x2D6F, 0x2D6F), (0x2D80, 0x2D96), (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE), (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE), (0x3005, 0x3007), (0x3021, 0x3029),
    (0x3031, 0x3035), (0x3038, 0x303C), (0x3041, 0x3096), (0x309B, 0x309F),
    (0x30A1, 0x30FA), (0x30FC, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E),
    (0x31A0, 0x31BF), (0x31F0, 0x31FF), (0x3400, 0x4DBF), (0x4E00, 0xA48C),
    (0xA4D0, 0xA4FD), (0xA500, 0xA60C), (0xA610, 0xA61F), (0xA62A, 0xA62B),
    (0xA640, 0xA66E), (0xA67F, 0xA69D), (0xA6A0, 0xA6EF), (0xA717, 0xA71F),
    (0xA722, 0xA788), (0xA78B, 0xA7CD), (0xA7D0, 0xA7D1), (0xA7D3, 0xA7D3),
    (0xA7D5, 0xA7DC), (0xA7F2, 0xA801), (0xA803, 0xA805), (0xA807, 0xA80A),
    (0xA80C, 0xA822), (0xA840, 0xA873), (0xA882, 0xA8B3), (0xA8F2, 0xA8F7),
    (0xA8FB, 0xA8FB), (0xA8FD, 0xA8FE), (0xA90A, 0xA925), (0xA930, 0xA946),
    (0xA960, 0xA97C), (0xA984, 0xA9B2), (0xA9CF, 0xA9CF), (0xA9E0, 0xA9E4),
    (0xA9E6, 0xA9EF), (0xA9FA, 0xA9FE), (0xAA00, 0xAA28), (0xAA40, 0xAA42),
    (0xAA44, 0xAA4B), (0xAA60, 0xAA76), (0xAA7A, 0xAA7A), (0xAA7E, 0xAAAF),
    (0xAAB1, 0xAAB1), (0xAAB5, 0xAAB6), (0xAAB9, 0xAABD), (0xAAC0, 0xAAC0),
    (0xAAC2, 0xAAC2), (0xAADB, 0xAADD), (0xAAE0, 0xAAEA), (0xAAF2, 0xAAF4),
    (0xAB01, 0xAB06), (0xAB09, 0xAB0E), (0xAB11, 0xAB16), (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E), (0xAB30, 0xAB5A), (0xAB5C, 0xAB69), (0xAB70, 0xABE2),
    (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB), (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9), (0xFB00, 0xFB06), (0xFB13, 0xFB17), (0xFB1D, 0xFB1D),
    (0xFB1F, 0xFB28), (0xFB2A, 0xFB36), (0xFB38, 0xFB3C), (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41), (0xFB43, 0xFB44), (0xFB46, 0xFBB1), (0xFBD3, 0xFD3D),
    (0xFD50, 0xFD8F), (0xFD92, 0xFDC7), (0xFDF0, 0xFDFB), (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC), (0xFF21, 0xFF3A), (0xFF41, 0xFF5A), (0xFF66, 0xFFBE),
    (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7), (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B), (0x1000D, 0x10026), (0x10028, 0x1003A), (0x1003C, 0x1003D),
    (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA), (0x10140, 0x10174),
    (0x10280, 0x1029C), (0x102A0, 0x102D0), (0x10300, 0x1031F), (0x1032D, 0x1034A),
    (0x10350, 0x10375), (0x10380, 0x1039D), (0x103A0, 0x103C3), (0x103C8, 0x103CF),
    (0x103D1, 0x103D5), (0x10400, 0x1049D), (0x104B0, 0x104D3), (0x104D8, 0x104FB),
    (0x10500, 0x10527), (0x10530, 0x10563), (0x10570, 0x1057A), (0x1057C, 0x1058A),
    (0x1058C, 0x10592), (0x10594, 0x10595), (0x10597, 0x105A1), (0x105A3, 0x105B1),
    (0x105B3, 0x105B9), (0x105BB, 0x105BC), (0x105C0, 0x105F3), (0x10600, 0x10736),
    (0x10740, 0x10755), (0x10760, 0x10767), (0x10780, 0x10785), (0x10787, 0x107B0),
    (0x107B2, 0x107BA), (0x10800, 0x10805), (0x10808, 0x10808), (0x1080A, 0x10835),
    (0x10837, 0x10838), (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10860, 0x10876),
    (0x10880, 0x1089E), (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x10900, 0x10915),
    (0x10920, 0x10939), (0x10980, 0x109B7), (0x109BE, 0x109BF), (0x10A00, 0x10A00),
    (0x10A10, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35), (0x10A60, 0x10A7C),
    (0x10A80, 0x10A9C), (0x10AC0, 0x10AC7), (0x10AC9, 0x10AE4), (0x10B00, 0x10B35),
    (0x10B40, 0x10B55), (0x10B60, 0x10B72), (0x10B80, 0x10B91), (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2), (0x10CC0, 0x10CF2), (0x10D00, 0x10D23), (0x10D4A, 0x10D65),
    (0x10D6F, 0x10D85), (0x10E80, 0x10EA9), (0x10EB0, 0x10EB1), (0x10EC2, 0x10EC4),
    (0x10F00, 0x10F1C), (0x10F27, 0x10F27), (0x10F30, 0x10F45), (0x10F70, 0x10F81),
    (0x10FB0, 0x10FC4), (0x10FE0, 0x10FF6), (0x11003, 0x11037), (0x11071, 0x11072),
    (0x11075, 0x11075), (0x11083, 0x110AF), (0x110D0, 0x110E8), (0x11103, 0x11126),
    (0x11144, 0x11144), (0x11147, 0x11147), (0x11150, 0x11172), (0x11176, 0x11176),
    (0x11183, 0x111B2), (0x111C1, 0x111C4), (0x111DA, 0x111DA), (0x111DC, 0x111DC),
    (0x11200, 0x11211), (0x11213, 0x1122B), (0x1123F, 0x11240), (0x11280, 0x11286),
    (0x11288, 0x11288), (0x1128A, 0x1128D), (0x1128F, 0x1129D), (0x1129F, 0x112A8),
    (0x112B0, 0x112DE), (0x11305, 0x1130C), (0x1130F, 0x11310), (0x11313, 0x11328),
    (0x1132A, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339), (0x1133D, 0x1133D),
    (0x11350, 0x11350), (0x1135D, 0x11361), (0x11380, 0x11389), (0x1138B, 0x1138B),
    (0x1138E, 0x1138E), (0x11390, 0x113B5), (0x113B7, 0x113B7), (0x113D1, 0x113D1),
    (0x113D3, 0x113D3), (0x11400, 0x11434), (0x11447, 0x1144A), (0x1145F, 0x11461),
    (0x11480, 0x114AF), (0x114C4, 0x114C5), (0x114C7, 0x114C7), (0x11580, 0x115AE),
    (0x115D8, 0x115DB), (0x11600, 0x1162F), (0x11644, 0x11644), (0x11680, 0x116AA),
    (0x116B8, 0x116B8), (0x11700, 0x1171A), (0x11740, 0x11746), (0x11800, 0x1182B),
    (0x118A0, 0x118DF), (0x118FF, 0x11906), (0x11909, 0x11909), (0x1190C, 0x11913),
    (0x11915, 0x11916), (0x11918, 0x1192F), (0x1193F, 0x1193F), (0x11941, 0x11941),
    (0x119A0, 0x119A7), (0x119AA, 0x119D0), (0x119E1, 0x119E1), (0x119E3, 0x119E3),
    (0x11A00, 0x11A00), (0x11A0B, 0x11A32), (0x11A3A, 0x11A3A), (0x11A50, 0x11A50),
    (0x11A5C, 0x11A89), (0x11A9D, 0x11A9D), (0x11AB0, 0x11AF8), (0x11BC0, 0x11BE0),
    (0x11C00, 0x11C08), (0x11C0A, 0x11C2E), (0x11C40, 0x11C40), (0x11C72, 0x11C8F),
    (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D30), (0x11D46, 0x11D46),
    (0x11D60, 0x11D65), (0x11D67, 0x11D68), (0x11D6A, 0x11D89), (0x11D98, 0x11D98),
    (0x11EE0, 0x11EF2), (0x11F02, 0x11F02), (0x11F04, 0x11F10), (0x11F12, 0x11F33),
    (0x11FB0, 0x11FB0), (0x12000, 0x12399), (0x12400, 0x1246E), (0x12480, 0x12543),
    (0x12F90, 0x12FF0), (0x13000, 0x1342F), (0x13441, 0x13446), (0x13460, 0x143FA),
    (0x14400, 0x14646), (0x16100, 0x1611D), (0x16800, 0x16A38), (0x16A40, 0x16A5E),
    (0x16A70, 0x16ABE), (0x16AD0, 0x16AED), (0x16B00, 0x16B2F), (0x16B40, 0x16B43),
    (0x16B63, 0x16B77), (0x16B7D, 0x16B8F), (0x16D40, 0x16D6C), (0x16E40, 0x16E7F),
    (0x16F00, 0x16F4A), (0x16F50, 0x16F50), (0x16F93, 0x16F9F), (0x16FE0, 0x16FE1),
    (0x16FE3, 0x16FE3), (0x17000, 0x187F7), (0x18800, 0x18CD5), (0x18CFF, 0x18D08),
    (0x1AFF0, 0x1AFF3), (0x1AFF5, 0x1AFFB), (0x1AFFD, 0x1AFFE), (0x1B000, 0x1B122),
    (0x1B132, 0x1B132), (0x1B150, 0x1B152), (0x1B155, 0x1B155), (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A), (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99), (0x1D400, 0x1D454), (0x1D456, 0x1D49C), (0x1D49E, 0x1D49F),
    (0x1D4A2, 0x1D4A2), (0x1D4A5, 0x1D4A6), (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9),
    (0x1D4BB, 0x1D4BB), (0x1D4BD, 0x1D4C3), (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A),
    (0x1D50D, 0x1D514), (0x1D516, 0x1D51C), (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E),
    (0x1D540, 0x1D544), (0x1D546, 0x1D546), (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5),
    (0x1D6A8, 0x1D6C0), (0x1D6C2, 0x1D6DA), (0x1D6DC, 0x1D6FA), (0x1D6FC, 0x1D714),
    (0x1D716, 0x1D734), (0x1D736, 0x1D74E), (0x1D750, 0x1D76E), (0x1D770, 0x1D788),
    (0x1D78A, 0x1D7A8), (0x1D7AA, 0x1D7C2), (0x1D7C4, 0x1D7CB), (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A), (0x1E030, 0x1E06D), (0x1E100, 0x1E12C), (0x1E137, 0x1E13D),
    (0x1E14E, 0x1E14E), (0x1E290, 0x1E2AD), (0x1E2C0, 0x1E2EB), (0x1E4D0, 0x1E4EB),
    (0x1E5D0, 0x1E5ED), (0x1E5F0, 0x1E5F0), (0x1E7E0, 0x1E7E6), (0x1E7E8, 0x1E7EB),
    (0x1E7ED, 0x1E7EE), (0x1E7F0, 0x1E7FE), (0x1E800, 0x1E8C4), (0x1E900, 0x1E943),
    (0x1E94B, 0x1E94B), (0x1EE00, 0x1EE03), (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22),
    (0x1EE24, 0x1EE24), (0x1EE27, 0x1EE27), (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37),
    (0x1EE39, 0x1EE39), (0x1EE3B, 0x1EE3B), (0x1EE42, 0x1EE42), (0x1EE47, 0x1EE47),
    (0x1EE49, 0x1EE49), (0x1EE4B, 0x1EE4B), (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54), (0x1EE57, 0x1EE57), (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B),
    (0x1EE5D, 0x1EE5D), (0x1EE5F, 0x1EE5F), (0x1EE61, 0x1EE62), (0x1EE64, 0x1EE64),
    (0x1EE67, 0x1EE6A), (0x1EE6C, 0x1EE72), (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C),
    (0x1EE7E, 0x1EE7E), (0x1EE80, 0x1EE89), (0x1EE8B, 0x1EE9B), (0x1EEA1, 0x1EEA3),
    (0x1EEA5, 0x1EEA9), (0x1EEAB, 0x1EEBB), (0x20000, 0x2A6DF), (0x2A700, 0x2B739),
    (0x2B740, 0x2B81D), (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0), (0x2EBF0, 0x2EE5D),
    (0x2F800, 0x2FA1D), (0x30000, 0x3134A), (0x31350, 0x323AF),
];

/// Non-ASCII identifier continue scalar values, inclusive ranges.
const ID_CONTINUE: &[(u32, u32)] = &[
    (0x00AA, 0x00AA), (0x00B5, 0x00B5), (0x00B7, 0x00B7), (0x00BA, 0x00BA),
    (0x00C0, 0x00D6), (0x00D8, 0x00F6), (0x00F8, 0x02C1), (0x02C6, 0x02D1),
    (0x02E0, 0x02E4), (0x02EC, 0x02EC), (0x02EE, 0x02EE), (0x0300, 0x0374),
    (0x0376, 0x0377), (0x037A, 0x037D), (0x037F, 0x037F), (0x0386, 0x038A),
    (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x03F5), (0x03F7, 0x0481),
    (0x0483, 0x0487), (0x048A, 0x052F), (0x0531, 0x0556), (0x0559, 0x0559),
    (0x0560, 0x0588), (0x0591, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2),
    (0x05C4, 0x05C5), (0x05C7, 0x05C7), (0x05D0, 0x05EA), (0x05EF, 0x05F2),
    (0x0610, 0x061A), (0x0620, 0x0669), (0x066E, 0x06D3), (0x06D5, 0x06DC),
    (0x06DF, 0x06E8), (0x06EA, 0x06FC), (0x06FF, 0x06FF), (0x0710, 0x074A),
    (0x074D, 0x07B1), (0x07C0, 0x07F5), (0x07FA, 0x07FA), (0x07FD, 0x07FD),
    (0x0800, 0x082D), (0x0840, 0x085B), (0x0860, 0x086A), (0x0870, 0x0887),
    (0x0889, 0x088E), (0x0897, 0x08E1), (0x08E3, 0x0963), (0x0966, 0x096F),
    (0x0971, 0x0983), (0x0985, 0x098C), (0x098F, 0x0990), (0x0993, 0x09A8),
    (0x09AA, 0x09B0), (0x09B2, 0x09B2), (0x09B6, 0x09B9), (0x09BC, 0x09C4),
    (0x09C7, 0x09C8), (0x09CB, 0x09CE), (0x09D7, 0x09D7), (0x09DC, 0x09DD),
    (0x09DF, 0x09E3), (0x09E6, 0x09F1), (0x09FC, 0x09FC), (0x09FE, 0x09FE),
    (0x0A01, 0x0A03), (0x0A05, 0x0A0A), (0x0A0F, 0x0A10), (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30), (0x0A32, 0x0A33), (0x0A35, 0x0A36), (0x0A38, 0x0A39),
    (0x0A3C, 0x0A3C), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51), (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E), (0x0A66, 0x0A75),
    (0x0A81, 0x0A83), (0x0A85, 0x0A8D), (0x0A8F, 0x0A91), (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0), (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABC, 0x0AC5),
    (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACD), (0x0AD0, 0x0AD0), (0x0AE0, 0x0AE3),
    (0x0AE6, 0x0AEF), (0x0AF9, 0x0AFF), (0x0B01, 0x0B03), (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10), (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33),
    (0x0B35, 0x0B39), (0x0B3C, 0x0B44), (0x0B47, 0x0B48), (0x0B4B, 0x0B4D),
    (0x0B55, 0x0B57), (0x0B5C, 0x0B5D), (0x0B5F, 0x0B63), (0x0B66, 0x0B6F),
    (0x0B71, 0x0B71), (0x0B82, 0x0B83), (0x0B85, 0x0B8A), (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95), (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4), (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9), (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCD), (0x0BD0, 0x0BD0), (0x0BD7, 0x0BD7),
    (0x0BE6, 0x0BEF), (0x0C00, 0x0C0C), (0x0C0E, 0x0C10), (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39), (0x0C3C, 0x0C44), (0x0C46, 0x0C48), (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56), (0x0C58, 0x0C5A), (0x0C5D, 0x0C5D), (0x0C60, 0x0C63),
    (0x0C66, 0x0C6F), (0x0C80, 0x0C83), (0x0C85, 0x0C8C), (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8), (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9), (0x0CBC, 0x0CC4),
    (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CDD, 0x0CDE),
    (0x0CE0, 0x0CE3), (0x0CE6, 0x0CEF), (0x0CF1, 0x0CF3), (0x0D00, 0x0D0C),
    (0x0D0E, 0x0D10), (0x0D12, 0x0D44), (0x0D46, 0x0D48), (0x0D4A, 0x0D4E),
    (0x0D54, 0x0D57), (0x0D5F, 0x0D63), (0x0D66, 0x0D6F), (0x0D7A, 0x0D7F),
    (0x0D81, 0x0D83), (0x0D85, 0x0D96), (0x0D9A, 0x0DB1), (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD), (0x0DC0, 0x0DC6), (0x0DCA, 0x0DCA), (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6), (0x0DD8, 0x0DDF), (0x0DE6, 0x0DEF), (0x0DF2, 0x0DF3),
    (0x0E01, 0x0E3A), (0x0E40, 0x0E4E), (0x0E50, 0x0E59), (0x0E81, 0x0E82),
    (0x0E84, 0x0E84), (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3), (0x0EA5, 0x0EA5),
    (0x0EA7, 0x0EBD), (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6), (0x0EC8, 0x0ECE),
    (0x0ED0, 0x0ED9), (0x0EDC, 0x0EDF), (0x0F00, 0x0F00), (0x0F18, 0x0F19),
    (0x0F20, 0x0F29), (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39),
    (0x0F3E, 0x0F47), (0x0F49, 0x0F6C), (0x0F71, 0x0F84), (0x0F86, 0x0F97),
    (0x0F99, 0x0FBC), (0x0FC6, 0x0FC6), (0x1000, 0x1049), (0x1050, 0x109D),
    (0x10A0, 0x10C5), (0x10C7, 0x10C7), (0x10CD, 0x10CD), (0x10D0, 0x10FA),
    (0x10FC, 0x1248), (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258),
    (0x125A, 0x125D), (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0),
    (0x12B2, 0x12B5), (0x12B8, 0x12BE), (0x12C0, 0x12C0), (0x12C2, 0x12C5),
    (0x12C8, 0x12D6), (0x12D8, 0x1310), (0x1312, 0x1315), (0x1318, 0x135A),
    (0x135D, 0x135F), (0x1369, 0x1371), (0x1380, 0x138F), (0x13A0, 0x13F5),
    (0x13F8, 0x13FD), (0x1401, 0x166C), (0x166F, 0x167F), (0x1681, 0x169A),
    (0x16A0, 0x16EA), (0x16EE, 0x16F8), (0x1700, 0x1715), (0x171F, 0x1734),
    (0x1740, 0x1753), (0x1760, 0x176C), (0x176E, 0x1770), (0x1772, 0x1773),
    (0x1780, 0x17D3), (0x17D7, 0x17D7), (0x17DC, 0x17DD), (0x17E0, 0x17E9),
    (0x180B, 0x180D), (0x180F, 0x1819), (0x1820, 0x1878), (0x1880, 0x18AA),
    (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1920, 0x192B), (0x1930, 0x193B),
    (0x1946, 0x196D), (0x1970, 0x1974), (0x1980, 0x19AB), (0x19B0, 0x19C9),
    (0x19D0, 0x19DA), (0x1A00, 0x1A1B), (0x1A20, 0x1A5E), (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A89), (0x1A90, 0x1A99), (0x1AA7, 0x1AA7), (0x1AB0, 0x1ABD),
    (0x1ABF, 0x1ACE), (0x1B00, 0x1B4C), (0x1B50, 0x1B59), (0x1B6B, 0x1B73),
    (0x1B80, 0x1BF3), (0x1C00, 0x1C37), (0x1C40, 0x1C49), (0x1C4D, 0x1C7D),
    (0x1C80, 0x1C8A), (0x1C90, 0x1CBA), (0x1CBD, 0x1CBF), (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CFA), (0x1D00, 0x1F15), (0x1F18, 0x1F1D), (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC), (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC),
    (0x200C, 0x200D), (0x203F, 0x2040), (0x2054, 0x2054), (0x2071, 0x2071),
    (0x207F, 0x207F), (0x2090, 0x209C), (0x20D0, 0x20DC), (0x20E1, 0x20E1),
    (0x20E5, 0x20F0), (0x2102, 0x2102), (0x2107, 0x2107), (0x210A, 0x2113),
    (0x2115, 0x2115), (0x2118, 0x211D), (0x2124, 0x2124), (0x2126, 0x2126),
    (0x2128, 0x2128), (0x212A, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149),
    (0x214E, 0x214E), (0x2160, 0x2188), (0x2C00, 0x2CE4), (0x2CEB, 0x2CF3),
    (0x2D00, 0x2D25), (0x2D27, 0x2D27), (0x2D2D, 0x2D2D), (0x2D30, 0x2D67),
    (0x2D6F, 0x2D6F), (0x2D7F, 0x2D96), (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE), (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE), (0x2DE0, 0x2DFF), (0x3005, 0x3007),
    (0x3021, 0x302F), (0x3031, 0x3035), (0x3038, 0x303C), (0x3041, 0x3096),
    (0x3099, 0x309F), (0x30A1, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E),
    (0x31A0, 0x31BF), (0x31F0, 0x31FF), (0x3400, 0x4DBF), (0x4E00, 0xA48C),
    (0xA4D0, 0xA4FD), (0xA500, 0xA60C), (0xA610, 0xA62B), (0xA640, 0xA66F),
    (0xA674, 0xA67D), (0xA67F, 0xA6F1), (0xA717, 0xA71F), (0xA722, 0xA788),
    (0xA78B, 0xA7CD), (0xA7D0, 0xA7D1), (0xA7D3, 0xA7D3), (0xA7D5, 0xA7DC),
    (0xA7F2, 0xA827), (0xA82C, 0xA82C), (0xA840, 0xA873), (0xA880, 0xA8C5),
    (0xA8D0, 0xA8D9), (0xA8E0, 0xA8F7), (0xA8FB, 0xA8FB), (0xA8FD, 0xA92D),
    (0xA930, 0xA953), (0xA960, 0xA97C), (0xA980, 0xA9C0), (0xA9CF, 0xA9D9),
    (0xA9E0, 0xA9FE), (0xAA00, 0xAA36), (0xAA40, 0xAA4D), (0xAA50, 0xAA59),
    (0xAA60, 0xAA76), (0xAA7A, 0xAAC2), (0xAADB, 0xAADD), (0xAAE0, 0xAAEF),
    (0xAAF2, 0xAAF6), (0xAB01, 0xAB06), (0xAB09, 0xAB0E), (0xAB11, 0xAB16),
    (0xAB20, 0xAB26), (0xAB28, 0xAB2E), (0xAB30, 0xAB5A), (0xAB5C, 0xAB69),
    (0xAB70, 0xABEA), (0xABEC, 0xABED), (0xABF0, 0xABF9), (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB), (0xF900, 0xFA6D), (0xFA70, 0xFAD9),
    (0xFB00, 0xFB06), (0xFB13, 0xFB17), (0xFB1D, 0xFB28), (0xFB2A, 0xFB36),
    (0xFB38, 0xFB3C), (0xFB3E, 0xFB3E), (0xFB40, 0xFB41), (0xFB43, 0xFB44),
    (0xFB46, 0xFBB1), (0xFBD3, 0xFD3D), (0xFD50, 0xFD8F), (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDFB), (0xFE00, 0xFE0F), (0xFE20, 0xFE2F), (0xFE33, 0xFE34),
    (0xFE4D, 0xFE4F), (0xFE70, 0xFE74), (0xFE76, 0xFEFC), (0xFF10, 0xFF19),
    (0xFF21, 0xFF3A), (0xFF3F, 0xFF3F), (0xFF41, 0xFF5A), (0xFF65, 0xFFBE),
    (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7), (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B), (0x1000D, 0x10026), (0x10028, 0x1003A), (0x1003C, 0x1003D),
    (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA), (0x10140, 0x10174),
    (0x101FD, 0x101FD), (0x10280, 0x1029C), (0x102A0, 0x102D0), (0x102E0, 0x102E0),
    (0x10300, 0x1031F), (0x1032D, 0x1034A), (0x10350, 0x1037A), (0x10380, 0x1039D),
    (0x103A0, 0x103C3), (0x103C8, 0x103CF), (0x103D1, 0x103D5), (0x10400, 0x1049D),
    (0x104A0, 0x104A9), (0x104B0, 0x104D3), (0x104D8, 0x104FB), (0x10500, 0x10527),
    (0x10530, 0x10563), (0x10570, 0x1057A), (0x1057C, 0x1058A), (0x1058C, 0x10592),
    (0x10594, 0x10595), (0x10597, 0x105A1), (0x105A3, 0x105B1), (0x105B3, 0x105B9),
    (0x105BB, 0x105BC), (0x105C0, 0x105F3), (0x10600, 0x10736), (0x10740, 0x10755),
    (0x10760, 0x10767), (0x10780, 0x10785), (0x10787, 0x107B0), (0x107B2, 0x107BA),
    (0x10800, 0x10805), (0x10808, 0x10808), (0x1080A, 0x10835), (0x10837, 0x10838),
    (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10860, 0x10876), (0x10880, 0x1089E),
    (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x10900, 0x10915), (0x10920, 0x10939),
    (0x10980, 0x109B7), (0x109BE, 0x109BF), (0x10A00, 0x10A03), (0x10A05, 0x10A06),
    (0x10A0C, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35), (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F), (0x10A60, 0x10A7C), (0x10A80, 0x10A9C), (0x10AC0, 0x10AC7),
    (0x10AC9, 0x10AE6), (0x10B00, 0x10B35), (0x10B40, 0x10B55), (0x10B60, 0x10B72),
    (0x10B80, 0x10B91), (0x10C00, 0x10C48), (0x10C80, 0x10CB2), (0x10CC0, 0x10CF2),
    (0x10D00, 0x10D27), (0x10D30, 0x10D39), (0x10D40, 0x10D65), (0x10D69, 0x10D6D),
    (0x10D6F, 0x10D85), (0x10E80, 0x10EA9), (0x10EAB, 0x10EAC), (0x10EB0, 0x10EB1),
    (0x10EC2, 0x10EC4), (0x10EFC, 0x10F1C), (0x10F27, 0x10F27), (0x10F30, 0x10F50),
    (0x10F70, 0x10F85), (0x10FB0, 0x10FC4), (0x10FE0, 0x10FF6), (0x11000, 0x11046),
    (0x11066, 0x11075), (0x1107F, 0x110BA), (0x110C2, 0x110C2), (0x110D0, 0x110E8),
    (0x110F0, 0x110F9), (0x11100, 0x11134), (0x11136, 0x1113F), (0x11144, 0x11147),
    (0x11150, 0x11173), (0x11176, 0x11176), (0x11180, 0x111C4), (0x111C9, 0x111CC),
    (0x111CE, 0x111DA), (0x111DC, 0x111DC), (0x11200, 0x11211), (0x11213, 0x11237),
    (0x1123E, 0x11241), (0x11280, 0x11286), (0x11288, 0x11288), (0x1128A, 0x1128D),
    (0x1128F, 0x1129D), (0x1129F, 0x112A8), (0x112B0, 0x112EA), (0x112F0, 0x112F9),
    (0x11300, 0x11303), (0x11305, 0x1130C), (0x1130F, 0x11310), (0x11313, 0x11328),
    (0x1132A, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339), (0x1133B, 0x11344),
    (0x11347, 0x11348), (0x1134B, 0x1134D), (0x11350, 0x11350), (0x11357, 0x11357),
    (0x1135D, 0x11363), (0x11366, 0x1136C), (0x11370, 0x11374), (0x11380, 0x11389),
    (0x1138B, 0x1138B), (0x1138E, 0x1138E), (0x11390, 0x113B5), (0x113B7, 0x113C0),
    (0x113C2, 0x113C2), (0x113C5, 0x113C5), (0x113C7, 0x113CA), (0x113CC, 0x113D3),
    (0x113E1, 0x113E2), (0x11400, 0x1144A), (0x11450, 0x11459), (0x1145E, 0x11461),
    (0x11480, 0x114C5), (0x114C7, 0x114C7), (0x114D0, 0x114D9), (0x11580, 0x115B5),
    (0x115B8, 0x115C0), (0x115D8, 0x115DD), (0x11600, 0x11640), (0x11644, 0x11644),
    (0x11650, 0x11659), (0x11680, 0x116B8), (0x116C0, 0x116C9), (0x116D0, 0x116E3),
    (0x11700, 0x1171A), (0x1171D, 0x1172B), (0x11730, 0x11739), (0x11740, 0x11746),
    (0x11800, 0x1183A), (0x118A0, 0x118E9), (0x118FF, 0x11906), (0x11909, 0x11909),
    (0x1190C, 0x11913), (0x11915, 0x11916), (0x11918, 0x11935), (0x11937, 0x11938),
    (0x1193B, 0x11943), (0x11950, 0x11959), (0x119A0, 0x119A7), (0x119AA, 0x119D7),
    (0x119DA, 0x119E1), (0x119E3, 0x119E4), (0x11A00, 0x11A3E), (0x11A47, 0x11A47),
    (0x11A50, 0x11A99), (0x11A9D, 0x11A9D), (0x11AB0, 0x11AF8), (0x11BC0, 0x11BE0),
    (0x11BF0, 0x11BF9), (0x11C00, 0x11C08), (0x11C0A, 0x11C36), (0x11C38, 0x11C40),
    (0x11C50, 0x11C59), (0x11C72, 0x11C8F), (0x11C92, 0x11CA7), (0x11CA9, 0x11CB6),
    (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D36), (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D), (0x11D3F, 0x11D47), (0x11D50, 0x11D59), (0x11D60, 0x11D65),
    (0x11D67, 0x11D68), (0x11D6A, 0x11D8E), (0x11D90, 0x11D91), (0x11D93, 0x11D98),
    (0x11DA0, 0x11DA9), (0x11EE0, 0x11EF6), (0x11F00, 0x11F10), (0x11F12, 0x11F3A),
    (0x11F3E, 0x11F42), (0x11F50, 0x11F5A), (0x11FB0, 0x11FB0), (0x12000, 0x12399),
    (0x12400, 0x1246E), (0x12480, 0x12543), (0x12F90, 0x12FF0), (0x13000, 0x1342F),
    (0x13440, 0x13455), (0x13460, 0x143FA), (0x14400, 0x14646), (0x16100, 0x16139),
    (0x16800, 0x16A38), (0x16A40, 0x16A5E), (0x16A60, 0x16A69), (0x16A70, 0x16ABE),
    (0x16AC0, 0x16AC9), (0x16AD0, 0x16AED), (0x16AF0, 0x16AF4), (0x16B00, 0x16B36),
    (0x16B40, 0x16B43), (0x16B50, 0x16B59), (0x16B63, 0x16B77), (0x16B7D, 0x16B8F),
    (0x16D40, 0x16D6C), (0x16D70, 0x16D79), (0x16E40, 0x16E7F), (0x16F00, 0x16F4A),
    (0x16F4F, 0x16F87), (0x16F8F, 0x16F9F), (0x16FE0, 0x16FE1), (0x16FE3, 0x16FE4),
    (0x16FF0, 0x16FF1), (0x17000, 0x187F7), (0x18800, 0x18CD5), (0x18CFF, 0x18D08),
    (0x1AFF0, 0x1AFF3), (0x1AFF5, 0x1AFFB), (0x1AFFD, 0x1AFFE), (0x1B000, 0x1B122),
    (0x1B132, 0x1B132), (0x1B150, 0x1B152), (0x1B155, 0x1B155), (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A), (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99), (0x1BC9D, 0x1BC9E), (0x1CCF0, 0x1CCF9), (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46), (0x1D165, 0x1D169), (0x1D16D, 0x1D172), (0x1D17B, 0x1D182),
    (0x1D185, 0x1D18B), (0x1D1AA, 0x1D1AD), (0x1D242, 0x1D244), (0x1D400, 0x1D454),
    (0x1D456, 0x1D49C), (0x1D49E, 0x1D49F), (0x1D4A2, 0x1D4A2), (0x1D4A5, 0x1D4A6),
    (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9), (0x1D4BB, 0x1D4BB), (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A), (0x1D50D, 0x1D514), (0x1D516, 0x1D51C),
    (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E), (0x1D540, 0x1D544), (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5), (0x1D6A8, 0x1D6C0), (0x1D6C2, 0x1D6DA),
    (0x1D6DC, 0x1D6FA), (0x1D6FC, 0x1D714), (0x1D716, 0x1D734), (0x1D736, 0x1D74E),
    (0x1D750, 0x1D76E), (0x1D770, 0x1D788), (0x1D78A, 0x1D7A8), (0x1D7AA, 0x1D7C2),
    (0x1D7C4, 0x1D7CB), (0x1D7CE, 0x1D7FF), (0x1DA00, 0x1DA36), (0x1DA3B, 0x1DA6C),
    (0x1DA75, 0x1DA75), (0x1DA84, 0x1DA84), (0x1DA9B, 0x1DA9F), (0x1DAA1, 0x1DAAF),
    (0x1DF00, 0x1DF1E), (0x1DF25, 0x1DF2A), (0x1E000, 0x1E006), (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021), (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E030, 0x1E06D),
    (0x1E08F, 0x1E08F), (0x1E100, 0x1E12C), (0x1E130, 0x1E13D), (0x1E140, 0x1E149),
    (0x1E14E, 0x1E14E), (0x1E290, 0x1E2AE), (0x1E2C0, 0x1E2F9), (0x1E4D0, 0x1E4F9),
    (0x1E5D0, 0x1E5FA), (0x1E7E0, 0x1E7E6), (0x1E7E8, 0x1E7EB), (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE), (0x1E800, 0x1E8C4), (0x1E8D0, 0x1E8D6), (0x1E900, 0x1E94B),
    (0x1E950, 0x1E959), (0x1EE00, 0x1EE03), (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22),
    (0x1EE24, 0x1EE24), (0x1EE27, 0x1EE27), (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37),
    (0x1EE39, 0x1EE39), (0x1EE3B, 0x1EE3B), (0x1EE42, 0x1EE42), (0x1EE47, 0x1EE47),
    (0x1EE49, 0x1EE49), (0x1EE4B, 0x1EE4B), (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54), (0x1EE57, 0x1EE57), (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B),
    (0x1EE5D, 0x1EE5D), (0x1EE5F, 0x1EE5F), (0x1EE61, 0x1EE62), (0x1EE64, 0x1EE64),
    (0x1EE67, 0x1EE6A), (0x1EE6C, 0x1EE72), (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C),
    (0x1EE7E, 0x1EE7E), (0x1EE80, 0x1EE89), (0x1EE8B, 0x1EE9B), (0x1EEA1, 0x1EEA3),
    (0x1EEA5, 0x1EEA9), (0x1EEAB, 0x1EEBB), (0x1FBF0, 0x1FBF9), (0x20000, 0x2A6DF),
    (0x2A700, 0x2B739), (0x2B740, 0x2B81D), (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0),
    (0x2EBF0, 0x2EE5D), (0x2F800, 0x2FA1D), (0x30000, 0x3134A), (0x31350, 0x323AF),
    (0xE0100, 0xE01EF),
];


fn ident_start_byte(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$'
}

fn ident_start(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic() || ch == '_' || ch == '$';
    }
    code_point_in(ch, ID_START)
}

fn ident_continue(ch: char) -> bool {
    if ident_start(ch) || ch.is_ascii_digit() {
        return true;
    }
    !ch.is_ascii() && code_point_in(ch, ID_CONTINUE)
}

fn ident_start_at(text: &str, index: usize) -> bool {
    text.get(index..).and_then(|rest| rest.chars().next()).is_some_and(ident_start)
}

fn opens_control_condition(text: &str, paren_at: usize) -> bool {
    let Prev::Word(start, end) = previous_token(text, paren_at) else {
        return false;
    };
    if follows_member_dot(text, start) {
        return false;
    }
    match text.get(start..end).unwrap_or("") {
        "if" | "while" | "for" | "with" => true,
        "await" => {
            let Prev::Word(for_start, for_end) = previous_token(text, start) else {
                return false;
            };
            text.get(for_start..for_end) == Some("for") && !follows_member_dot(text, for_start)
        }
        _ => false,
    }
}

fn ident_end(text: &str, start: usize) -> usize {
    let mut index = start;
    let mut chars = text.get(start..).unwrap_or("").chars();
    let Some(first) = chars.next() else {
        return start;
    };
    if !ident_start(first) {
        return start;
    }
    index += first.len_utf8();
    for ch in chars {
        if !ident_continue(ch) {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

fn line_terminator_len(text: &str, index: usize) -> usize {
    let bytes = text.as_bytes();
    match bytes.get(index).copied() {
        Some(b'\n') => 1,
        Some(b'\r') => {
            if index.checked_add(1).and_then(|next| bytes.get(next)) == Some(&b'\n') {
                2
            } else {
                1
            }
        }
        Some(0xE2) => match index.checked_add(3).and_then(|end| bytes.get(index..end)) {
            Some(&[0xE2, 0x80, 0xA8] | &[0xE2, 0x80, 0xA9]) => 3,
            _ => 0,
        },
        _ => 0,
    }
}

/// True when `ident` is a property name after `.` or `?.`.
/// Exactly three dots are spread or rest, so `...import` stays a keyword.
fn follows_member_dot(text: &str, start: usize) -> bool {
    let end = rskip_gap(text, start);
    let bytes = text.as_bytes();
    if end == 0 || bytes.get(end - 1) != Some(&b'.') {
        return false;
    }
    let mut dots = 1usize;
    let mut index = end - 1;
    while index > 0 && bytes[index - 1] == b'.' {
        dots += 1;
        index -= 1;
    }
    dots != 3
}

fn is_js_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\u{000B}' | '\u{000C}' | ' ' | '\u{00A0}' | '\u{FEFF}'
            | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

fn is_js_line_terminator(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn is_js_gap(ch: char) -> bool {
    is_js_whitespace(ch) || is_js_line_terminator(ch)
}

fn trim_js_gap_start(text: &str) -> &str {
    let mut index = 0;
    for ch in text.chars() {
        if is_js_gap(ch) {
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    &text[index..]
}

fn trim_js_gap_end(text: &str) -> &str {
    let mut end = text.len();
    for ch in text.chars().rev() {
        if is_js_gap(ch) {
            end -= ch.len_utf8();
        } else {
            break;
        }
    }
    &text[..end]
}

fn step_char(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    if let Some(rest) = text.get(index..) {
        if let Some(ch) = rest.chars().next() {
            return index + ch.len_utf8();
        }
    }
    index.saturating_add(1).min(text.len())
}

fn keep_char(out: &mut String, ch: char) {
    if out.len() <= SPECIFIER_LIMIT {
        out.push(ch);
    }
}

fn previous_line_start(text: &str, index: usize) -> usize {
    let bytes = text.as_bytes();
    let mut index = index.min(bytes.len());
    while index > 0 {
        index -= 1;
        match bytes[index] {
            b'\n' | b'\r' => return index + 1,
            0xA8 | 0xA9 if index >= 2 && bytes[index - 2] == 0xE2 && bytes[index - 1] == 0x80 => {
                return index + 1;
            }
            _ => {}
        }
    }
    0
}

fn for_each_physical_line(body: &str, mut visit: impl FnMut(&str)) {
    let mut start = 0;
    let mut index = 0;
    while index < body.len() {
        let len = line_terminator_len(body, index);
        if len > 0 {
            visit(&body[start..index]);
            index += len;
            start = index;
        } else {
            index += 1;
        }
    }
    visit(&body[start..]);
}

fn source_map_tail(body: &str) -> Option<&str> {
    let rest = if let Some(rest) = body.strip_prefix('#') {
        rest
    } else if let Some(rest) = body.strip_prefix('@') {
        rest
    } else {
        return None;
    };
    let rest = trim_js_gap_start(rest);
    let rest = rest.strip_prefix("sourceMappingURL")?;
    if let Some(ch) = rest.chars().next() {
        if ch != '=' && !is_js_gap(ch) {
            return None;
        }
    }
    Some(rest)
}

enum MapTarget {
    Absent,
    Rejected,
    Url(String),
}

/// `rest` starts at the character after `sourceMappingURL`.
/// The whole comment line must match `[@#] gap* sourceMappingURL = non-gap+ gap*`.
fn anchored_map_target(rest: &str) -> MapTarget {
    let Some(after) = rest.strip_prefix('=') else {
        if rest.is_empty() || rest.chars().all(is_js_gap) {
            return MapTarget::Absent;
        }
        return MapTarget::Rejected;
    };
    let trimmed = trim_js_gap_end(trim_js_gap_start(after));
    if trimmed.is_empty() {
        return MapTarget::Absent;
    }
    if trimmed.chars().any(is_js_gap) {
        return MapTarget::Rejected;
    }
    MapTarget::Url(trimmed.to_string())
}

fn classify_open_directive(body: &str) -> MapNote {
    if source_map_tail(body).is_none() {
        return MapNote::None;
    }
    match classify_directive(body) {
        MapNote::Unknown(MAP_MALFORMED) => MapNote::Unknown(MAP_MALFORMED),
        MapNote::None => MapNote::None,
        _ => MapNote::Unknown(MAP_OPEN),
    }
}

fn classify_directive(body: &str) -> MapNote {
    let Some(rest) = source_map_tail(body) else {
        return MapNote::None;
    };
    match anchored_map_target(rest) {
        MapTarget::Absent => MapNote::Unknown(MAP_DANGLING),
        MapTarget::Rejected => MapNote::Unknown(MAP_MALFORMED),
        MapTarget::Url(url) if url.starts_with("data:") => MapNote::Ref(url, MAP_INLINE),
        MapTarget::Url(url) => MapNote::Ref(url, MAP_UNRESOLVED),
    }
}

fn spec_class(specifier: &str) -> SpecClass {
    if specifier == "." || specifier == ".." || specifier.starts_with("./") || specifier.starts_with("../") {
        SpecClass::Relative
    } else if specifier.starts_with('/') {
        SpecClass::Absolute
    } else {
        SpecClass::Bare
    }
}

fn class_word(class: SpecClass) -> &'static str {
    match class {
        SpecClass::Bare => "bare",
        SpecClass::Relative => "relative",
        SpecClass::Absolute => "absolute",
    }
}

fn display_name(name: &str) -> String {
    let raw = if name.is_empty() { "." } else { name };
    let mut cleaned = String::new();
    for ch in raw.chars() {
        cleaned.push(match ch {
            '"' | '\n' | '\r' => '\'',
            other => other,
        });
    }
    shown(&cleaned)
}

fn render(out: &Observation) -> String {
    let mut text = String::new();
    let mut caps = out.caps.clone();
    push(&mut text, &mut caps, "JavaScript observation");
    push(&mut text, &mut caps, "Input: retained observation bytes. No execution, no network, no decompilation, no behaviour claim.");
    let scope = if out.complete {
        "Scope: complete retained bytes."
    } else {
        "Scope: retained prefix only; bytes outside this node remain unknown."
    };
    push(&mut text, &mut caps, scope);
    for cap in &out.caps {
        push(&mut text, &mut caps, &format!("Refusal: {cap}."));
    }
    if let Some(note) = out.script_note {
        push(&mut text, &mut caps, note);
    }
    match out.kind {
        Kind::Script => render_script(out, &mut text, &mut caps),
        Kind::Package => render_package(out, &mut text, &mut caps),
        Kind::Asar => render_asar(out, &mut text, &mut caps),
    }
    text
}

fn render_script(out: &Observation, text: &mut String, caps: &mut Vec<&'static str>) {
    if out.script_note.is_some() {
        push(text, caps, "Kind: not claimed.");
    } else if out.saw_module {
        push(text, caps, "Kind: javascript module");
        push(text, caps, "Modules: 1.");
        push(text, caps, &format!("module \"{}\" size {}.", display_name(&out.label), out.byte_len));
    } else {
        push(text, caps, &format!("Refusal: {NOT_MODULE}."));
        push(text, caps, "Known: retained bytes contain no import, export declaration, or require call.");
        push(text, caps, "Unknown: the bytes were not executed.");
    }
    if !out.unpacked.is_empty() {
        push(text, caps, &format!("Unpacked modules: {}.", out.unpacked.len()));
        for row in &out.unpacked {
            push(text, caps, &format!("unpacked \"{}\" runtime {} bytes {}.", display_name(&row.module_id), row.runtime, row.body_bytes));
        }
        if !out.complete {
            push(text, caps, "Unknown: the module split covers the retained bytes only; the bundle continues beyond them.");
        }
    }
    render_graph(out, text, caps);
    push(text, caps, "Native add-ons: unknown.");
    push(text, caps, &format!("Unknown: {SCRIPT_ADDON_UNKNOWN}."));
}

fn render_package(out: &Observation, text: &mut String, caps: &mut Vec<&'static str>) {
    push(text, caps, "Kind: package.json");
    push(text, caps, "Module graph and string census are not read for a package.json node.");
    if let Some(note) = out.package_withheld {
        push(text, caps, note);
        return;
    }
    for fact in &out.package {
        push(text, caps, &fact_line(fact));
    }
    if out.package.iter().any(|fact| fact.field == "shell-runtime" && matches!(fact.value, FactValue::Present(_))) {
        push(text, caps, "Payload: shell runtime manifest field is present.");
    }
    push(text, caps, "Native add-ons: unknown.");
    push(text, caps, "Unknown: package.json does not list native add-on bytes.");
}

fn render_asar(out: &Observation, text: &mut String, caps: &mut Vec<&'static str>) {
    if let Some(reason) = out.asar_refusal {
        push(text, caps, &format!("Refusal: {reason}. No listing returned."));
        push(text, caps, "Modules: unknown. Listing is partial: the container was refused, so module files were not counted.");
        push(text, caps, "Native add-ons: unknown.");
        push(text, caps, "Unknown: the container was refused, so members, imports, source maps, and native add-ons were not read.");
        return;
    }
    push(text, caps, "Kind: packaged script payload");
    push(text, caps, "Kind: asar container");
    push(text, caps, "Module bytes are read per member. They are not read as one concatenated script.");
    if let Some(header_end) = out.asar_header_end {
        let mut summary = format!(
            "ASAR header ends at byte {header_end}. Content offsets are relative to that byte. Entries: {}.",
            out.asar_entries.len()
        );
        if out.caps.contains(&ASAR_ENTRY_CAP) {
            summary.push_str(" Listing is partial: ");
            summary.push_str(ASAR_ENTRY_CAP);
            summary.push('.');
        }
        push(text, caps, &summary);
        for entry in &out.asar_entries {
            if let Some(target) = &entry.link {
                push(
                    text,
                    caps,
                    &format!("entry \"{}\" link \"{}\".", display_name(&entry.name), display_name(target)),
                );
                continue;
            }
            let offset_text = match entry.offset {
                Some(value) => value.to_string(),
                None => "absent".into(),
            };
            let container = match entry.offset {
                Some(offset) => match header_end.checked_add(offset) {
                    Some(value) => value.to_string(),
                    None => "unknown".into(),
                },
                None => "absent".into(),
            };
            push(
                text,
                caps,
                &format!(
                    "entry \"{}\" size {} unpacked {} content-offset {offset_text} container-offset {container}.",
                    display_name(&entry.name),
                    entry.size,
                    entry.unpacked
                ),
            );
        }
    }
    push(text, caps, &with_partial(format!("Modules: {}.", out.modules.len()), MODULE_FILE_CAP, &out.caps));
    for module in &out.modules {
        push(text, caps, &format!("module \"{}\" size {}.", display_name(&module.name), module.size));
    }
    if out.caps.contains(&MODULE_FILE_CAP) {
        push(text, caps, "Unknown: module files past the javascript module-file cap were not read.");
    }
    render_graph(out, text, caps);
    push(text, caps, &with_partial(format!("Native add-ons: {}.", out.addons.len()), ADDON_CAP, &out.caps));
    for addon in &out.addons {
        let offset_text = match addon.offset {
            Some(value) => value.to_string(),
            None => "absent".into(),
        };
        push(text, caps, &format!("addon \"{}\" size {} content-offset {offset_text}.", display_name(&addon.name), addon.size));
    }
    push(text, caps, "Known: .node names are taken from the container member list.");
    push(text, caps, &format!("Unknown: {ADDON_UNKNOWN}."));
    if out.caps.contains(&ADDON_CAP) {
        push(text, caps, "Unknown: native add-on names past the javascript native-addon cap were not listed.");
    }
}

fn render_graph(out: &Observation, text: &mut String, caps: &mut Vec<&'static str>) {
    push(text, caps, &with_partial(format!("Module graph: {} edges.", out.graph.len()), MODULE_EDGE_CAP, &out.caps));
    for edge in &out.graph {
        let target = match &edge.specifier {
            Some(value) => format!(" specifier \"{}\"", shown(value)),
            None => " local form, no external specifier".into(),
        };
        push(text, caps, &format!("{} at byte {}{target}.", edge.form, edge.offset));
    }
    push(text, caps, &with_partial(format!("Unknowns: {}.", out.unknowns.len()), MODULE_UNKNOWN_CAP, &out.caps));
    for unknown in &out.unknowns {
        push(text, caps, &unknown_line(unknown));
    }
    push(text, caps, &with_partial(format!("String census: {} sites.", out.census.len()), CENSUS_CAP, &out.caps));
    for site in &out.census {
        push(text, caps, &format!("{} at byte {} literal \"{}\".", site.kind, site.offset, shown(&site.value)));
    }
    push(
        text,
        caps,
        &with_partial(
            format!(
                "Source maps: {} references, {} unknowns. A dangling reference is an unknown, not an error. Which directive a runtime would select is not claimed. Map bytes are not decoded.",
                out.maps.len(),
                out.map_unknowns.len()
            ),
            SOURCE_MAP_CAP,
            &out.caps,
        ),
    );
    for map in &out.maps {
        push(text, caps, &format!("Reference at byte {} target \"{}\" resolution {}.", map.offset, shown(&map.target), map.resolution));
    }
    for unknown in &out.map_unknowns {
        push(text, caps, &unknown_line(unknown));
    }
    let classed = out.graph.iter().filter(|edge| edge.specifier.is_some()).count();
    push(text, caps, &format!("Specifier class: {classed}."));
    for edge in &out.graph {
        let Some(value) = &edge.specifier else { continue };
        let word = edge.class.map(class_word).unwrap_or("unknown");
        push(text, caps, &format!("{} at byte {} specifier \"{}\" {word}.", edge.form, edge.offset, shown(value)));
    }
}

fn unknown_line(unknown: &Unknown) -> String {
    match unknown.offset {
        Some(offset) => format!("Unknown at byte {offset}: {}.", unknown.reason),
        None => format!("Unknown: {}.", unknown.reason),
    }
}

fn with_partial(line: String, cap: &str, caps: &[&str]) -> String {
    if caps.contains(&cap) {
        format!("{line} Listing is partial: {cap}.")
    } else {
        line
    }
}

fn fact_line(fact: &Fact) -> String {
    match &fact.value {
        FactValue::Present(value) => format!("{}: present \"{}\"", fact.field, shown(value)),
        FactValue::Absent => format!("{}: absent", fact.field),
        FactValue::Null => format!("{}: null", fact.field),
        FactValue::Unknown(reason) => format!("{}: unknown ({reason})", fact.field),
    }
}

fn push(text: &mut String, caps: &mut Vec<&'static str>, row: &str) {
    if caps.contains(&REPORT_CAP) {
        return;
    }
    let reserve = REPORT_CAP.len() + 12;
    if text.len().saturating_add(row.len()).saturating_add(1).saturating_add(reserve) > REPORT_LIMIT {
        text.push_str(&format!("Refusal: {REPORT_CAP}.\n"));
        caps.push(REPORT_CAP);
        return;
    }
    text.push_str(row);
    text.push('\n');
}

fn shown(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        let part = if ch == '\\' {
            "\\\\".to_string()
        } else if ch == '"' {
            "\\\"".to_string()
        } else if ch.is_control()
            || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            format!("\\u{{{:x}}}", ch as u32)
        } else {
            ch.to_string()
        };
        if out.len() + part.len() > 256 {
            out.push('…');
            break;
        }
        out.push_str(&part);
    }
    out
}
