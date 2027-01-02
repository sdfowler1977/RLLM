//! Foundation keyed-archive projection. Classes are not instantiated.
//! Object identity stays the original object-table index.
#![allow(dead_code)]

use crate::plist::{self, flag, n_u64, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null, Num, Obj, Str};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

pub const TOOLS: &[&str] = &["inspect_keyed_archive"];
const MAX_OBJECTS: usize = 200_000;
const MAX_EDGES: usize = 200_000;
const MAX_VALUES: usize = 200_000;
/// The only archive version this reader projects. Any other value, or a missing
/// value, is not a successful archive.
const ARCHIVE_VERSION: i128 = 100_000;
const MAX_DEPTH: usize = 128;
/// One segment for the root name plus one segment at each nested value.
const MAX_PATH_STEPS: usize = MAX_DEPTH + 1;
const INPUT_LIMIT: usize = 64 * 1024 * 1024;
/// Retained decode of one archive. Shared binary objects are counted once per
/// expansion, so a repeated payload cannot grow toward the resident ceiling.
const MAX_EXPANDED_BYTES: u64 = 96 * 1024 * 1024;
/// Bytes of path text copied into the returned reference list.
const MAX_PATH_BYTES: u64 = 16 * 1024 * 1024;
const SAFE_OFFSET: i64 = 9_007_199_254_740_991;

static APP_BUNDLE: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_keyed_archive" => inspect(args),
        other => Err(format!("{other} is not provided by the keyed archive reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// Records the active application bundle for later relative reads.
/// `None` clears it. The working directory is never used as a bundle.
pub fn bind_app_bundle(root: Option<&str>) -> Result<(), String> {
    let mut slot = APP_BUNDLE.lock().unwrap_or_else(|poison| poison.into_inner());
    *slot = match root {
        None => None,
        Some(path) => Some(canonical_bundle(path)?),
    };
    Ok(())
}

pub fn inspect(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let path = match plist::opt_str(args, "path")? {
        Some(path) if !path.is_empty() => path,
        _ => {
            use crate::evidence_bundle::admission;
            return Err(admission::no_app());
        }
    };
    let supplied = plist::opt_str(args, "bundle")?;
    let root_name = plist::opt_str(args, "root")?;
    let offset = plist::opt_i64(args, "offset", 0, 0, SAFE_OFFSET)?;
    let limit = plist::opt_i64(args, "limit", 20_000, 1, 20_000)? as usize;
    let offset = usize::try_from(offset).map_err(|_| "offset does not fit this process".to_string())?;
    let (full, bytes) = open_archive(supplied, path)?;
    project(&bytes, &full, root_name, offset, limit)
}

fn bound_bundle() -> Option<PathBuf> {
    APP_BUNDLE.lock().unwrap_or_else(|poison| poison.into_inner()).clone()
}

/// A supplied or bound bundle still reads a relative member.
/// With neither, an absolute path is read from its enclosing application
/// bundle, or read directly when it is not inside one. A relative path still
/// requires a bundle. The working directory is never used as a bundle.
fn open_archive(supplied: Option<&str>, path: &str) -> Result<(String, Vec<u8>), String> {
    if let Some(bundle) = supplied {
        if !bundle.is_empty() {
            return read_member(&canonical_bundle(bundle)?, path);
        }
    }
    if let Some(root) = crate::desktop_app::active_bundle_resource_root() {
        return read_member(&root, path);
    }
    if let Some(root) = bound_bundle() {
        return read_member(&root, path);
    }
    if !input_is_absolute(path) {
        return Err("no app bundle session is open".into());
    }
    if let Some(bundle) = enclosing_app_bundle(path)? {
        match canonical_bundle(&bundle) {
            Ok(root) => {
                let relative = relative_member(Path::new(&bundle), path)?;
                return read_member(&root, &relative);
            }
            Err(error) if error == "active app bundle is not an application bundle" => {}
            Err(error) => return Err(error),
        }
    }
    read_loose_archive(path)
}

fn input_is_absolute(path: &str) -> bool {
    Path::new(path).is_absolute() || path.starts_with('/') || path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':')
}

fn canonical_bundle(path: &str) -> Result<PathBuf, String> {
    if path.contains('\0') {
        return Err("bundle contains a null".into());
    }
    let raw = Path::new(path);
    if !raw.exists() {
        return Err("active app bundle does not exist".into());
    }
    let root = std::fs::canonicalize(raw).map_err(|error| format!("active app bundle: {error}"))?;
    if !root.is_dir() {
        return Err("active app bundle is not a directory".into());
    }
    if !is_app_bundle(&root) {
        return Err("active app bundle is not an application bundle".into());
    }
    Ok(root)
}

fn is_app_bundle(root: &Path) -> bool {
    let name = root.file_name().and_then(|item| item.to_str()).unwrap_or("");
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".app") || lower.ends_with(".appex") || root.join("Info.plist").is_file()
}

fn ends_with_ignore(path: &str, suffix: &str) -> bool {
    path.get(path.len().saturating_sub(suffix.len())..).is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn is_bundle_dir_name(name: &str) -> bool {
    [".app", ".bundle", ".framework", ".appex", ".plugin"].iter().any(|suffix| ends_with_ignore(name, suffix) && name.len() > suffix.len())
}

/// Nearest enclosing application bundle of `path`.
/// A directory link that is not itself a bundle is not followed and does not
/// hide a bundle above it. A bundle link is returned so the opened handle is
/// confined to the directory that link names.
pub(crate) fn enclosing_app_bundle(path: &str) -> Result<Option<String>, String> {
    if path.contains('\0') {
        return Err("path contains a null".into());
    }
    let start = Path::new(path);
    let meta = std::fs::symlink_metadata(start).map_err(|error| format!("{path}: {error}"))?;
    let mut cursor = if meta.is_dir() && !meta.file_type().is_symlink() {
        start.to_path_buf()
    } else {
        match start.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => return Ok(None),
        }
    };
    for _ in 0..64 {
        plist::check_deadline()?;
        let cursor_meta = match std::fs::symlink_metadata(&cursor) {
            Ok(item) => item,
            Err(_) => return Ok(None),
        };
        let name = cursor.file_name().and_then(|item| item.to_str()).unwrap_or("");
        let named = is_bundle_dir_name(name);
        let linked_bundle = named && cursor_meta.file_type().is_symlink();
        let real_bundle = named && cursor_meta.is_dir() && is_app_bundle(&cursor);
        if linked_bundle || real_bundle {
            return Ok(Some(cursor.to_string_lossy().into_owned()));
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent.to_path_buf(),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn relative_member(bundle: &Path, path: &str) -> Result<String, String> {
    let bundle_text = normalize_fs_path(bundle).to_string_lossy().into_owned();
    let path_text = normalize_fs_path(Path::new(path)).to_string_lossy().into_owned();
    let fold = directory_folds_case(bundle);
    let bundle_parts = fs_components(&bundle_text);
    let path_parts = fs_components(&path_text);
    if bundle_parts.is_empty() || path_parts.len() <= bundle_parts.len() {
        return Err("path must stay inside the active app bundle".into());
    }
    if !bundle_parts.iter().zip(&path_parts).all(|(left, right)| component_eq(left, right, fold)) {
        return Err("path escapes the active app bundle".into());
    }
    Ok(path_parts[bundle_parts.len()..].join("/"))
}

fn read_loose_archive(path: &str) -> Result<(String, Vec<u8>), String> {
    if path.contains('\0') {
        return Err("path contains a null".into());
    }
    let candidate = Path::new(path);
    require_regular_before_open(candidate, path)?;
    let file = open_bundle_member(candidate, path)?;
    let full = opened_final_path(&file)?;
    let meta = file.metadata().map_err(|error| format!("{path}: {error}"))?;
    if !plist::is_regular_file(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > INPUT_LIMIT as u64 {
        return Err(format!("{path} exceeds the {INPUT_LIMIT}-byte input allowance"));
    }
    let bytes = read_limited(file, path)?;
    Ok((full.to_string_lossy().into_owned(), bytes))
}

/// Opens one bundle member and reads it from that handle.
/// A missing path, including a dangling link, is an error for this call.
/// The path is classified before it is opened. Only a regular file, or a link
/// to a regular file, is opened. A pipe open does not wait for a writer, and
/// the opened handle is classified again. The handle's resolved path is
/// checked before any byte is kept, so a link target that appears or changes
/// cannot be read from outside the bundle.
fn read_member(root: &Path, path: &str) -> Result<(String, Vec<u8>), String> {
    if path.contains('\0') {
        return Err("path contains a null".into());
    }
    let relative = Path::new(path);
    if relative.is_absolute() || path.starts_with('/') || path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':') {
        return Err("path must be relative to the active app bundle".into());
    }
    for component in relative.components() {
        plist::check_deadline()?;
        if !matches!(component, Component::Normal(_)) {
            return Err("path must stay inside the active app bundle".into());
        }
    }
    let candidate = root.join(relative);
    require_regular_before_open(&candidate, path)?;
    let file = open_bundle_member(&candidate, path)?;
    let full = opened_final_path(&file)?;
    if !path_is_inside(root, &full) {
        return Err("path escapes the active app bundle".into());
    }
    let meta = file.metadata().map_err(|error| format!("{path}: {error}"))?;
    if !plist::is_regular_file(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > INPUT_LIMIT as u64 {
        return Err(format!("{path} exceeds the {INPUT_LIMIT}-byte input allowance"));
    }
    let bytes = read_limited(file, path)?;
    Ok((full.to_string_lossy().into_owned(), bytes))
}

/// Classifies the path before open. Opening a pipe for reading can wait for a
/// writer, and the command deadline cannot interrupt that wait. `symlink_metadata`
/// sees the directory entry itself. `metadata` follows a link so a link to a
/// pipe is rejected and a link to a regular file is still opened.
fn require_regular_before_open(candidate: &Path, path: &str) -> Result<(), String> {
    plist::check_deadline()?;
    let linked = std::fs::symlink_metadata(candidate).map_err(|error| format!("{path}: {error}"))?;
    let followed = std::fs::metadata(candidate).map_err(|error| format!("{path}: {error}"))?;
    let link_or_file = linked.file_type().is_symlink() || plist::is_regular_file(&linked.file_type());
    if !link_or_file || !plist::is_regular_file(&followed.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    Ok(())
}

fn open_bundle_member(candidate: &Path, path: &str) -> Result<std::fs::File, String> {
    plist::check_deadline()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // 0x800 is the non-blocking open flag where that value is the system
        // constant. Other Unix targets use 0x4. Either flag makes a pipe open
        // return instead of waiting for a writer.
        const NONBLOCK: i32 = if cfg!(any(target_os = "linux", target_os = "android")) {
            0x800
        } else {
            0x4
        };
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(NONBLOCK)
            .open(candidate)
            .map_err(|error| format!("{path}: {error}"));
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(candidate).map_err(|error| format!("{path}: {error}"))
    }
}

pub(crate) fn path_is_inside(root: &Path, opened: &Path) -> bool {
    let root = normalize_fs_path(root);
    let opened = normalize_fs_path(opened);
    let root_text = root.to_string_lossy();
    let opened_text = opened.to_string_lossy();
    if root_text.is_empty() || opened_text.is_empty() {
        return false;
    }
    let root_parts = fs_components(&root_text);
    let opened_parts = fs_components(&opened_text);
    if root_parts.is_empty() || opened_parts.len() < root_parts.len() {
        return false;
    }
    let fold = directory_folds_case(&root);
    root_parts.iter().zip(&opened_parts).all(|(left, right)| component_eq(left, right, fold))
}

fn fs_components(text: &str) -> Vec<&str> {
    text.split(['\\', '/']).filter(|part| !part.is_empty()).collect()
}

fn component_eq(left: &str, right: &str, fold: bool) -> bool {
    if fold {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

/// Case folding is used only after the directory reports that it is not
/// case-sensitive. An unknown or case-sensitive directory keeps exact
/// component comparison, so a sibling that differs only by case stays outside.
#[cfg(windows)]
fn directory_folds_case(root: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_CASE_SENSITIVE_INFO: i32 = 23;
    const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 1;
    #[repr(C)]
    struct CaseFlags {
        flags: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(file: *mut std::ffi::c_void, class: i32, buffer: *mut std::ffi::c_void, size: u32) -> i32;
    }
    let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(root) else {
        return false;
    };
    let mut info = CaseFlags { flags: 0 };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as *mut std::ffi::c_void,
            FILE_CASE_SENSITIVE_INFO,
            &mut info as *mut CaseFlags as *mut std::ffi::c_void,
            std::mem::size_of::<CaseFlags>() as u32,
        )
    };
    ok != 0 && info.flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0
}

#[cfg(not(windows))]
fn directory_folds_case(root: &Path) -> bool {
    let _ = root;
    false
}

fn normalize_fs_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let rest = text.strip_prefix(r"\\?\").or_else(|| text.strip_prefix(r"\??\")).unwrap_or(text.as_ref());
    let mut text = if let Some(unc) = rest.strip_prefix(r"UNC\") {
        format!(r"\\{unc}")
    } else {
        rest.to_string()
    };
    while text.ends_with('/') || text.ends_with('\\') {
        text.pop();
    }
    PathBuf::from(text)
}

fn read_limited(mut file: std::fs::File, path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        plist::check_deadline()?;
        let read = file.read(&mut buf).map_err(|error| format!("{path}: {error}"))?;
        if read == 0 {
            break;
        }
        if bytes.len() > INPUT_LIMIT || read > INPUT_LIMIT - bytes.len() {
            return Err(format!("{path} exceeds the {INPUT_LIMIT}-byte input allowance"));
        }
        bytes.extend_from_slice(&buf[..read]);
    }
    Ok(bytes)
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFinalPathNameByHandleW(file: *mut std::ffi::c_void, buffer: *mut u16, length: u32, flags: u32) -> u32;
}

fn opened_final_path(file: &std::fs::File) -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let handle = file.as_raw_handle() as *mut std::ffi::c_void;
        let mut cap = 512usize;
        loop {
            plist::check_deadline()?;
            let mut buffer = vec![0u16; cap];
            let written = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), cap as u32, 0) };
            if written == 0 {
                return Err("opened member path could not be resolved".into());
            }
            let written = written as usize;
            if written < cap {
                let text = String::from_utf16(&buffer[..written]).map_err(|_| "opened member path is not unicode".to_string())?;
                if text.is_empty() {
                    return Err("opened member path could not be resolved".into());
                }
                return Ok(PathBuf::from(text));
            }
            if written > 32_768 || written == cap {
                return Err("opened member path could not be resolved".into());
            }
            cap = written;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let link = format!("/proc/self/fd/{}", file.as_raw_fd());
        let resolved = std::fs::read_link(&link).map_err(|error| format!("opened member path: {error}"))?;
        if !resolved.is_absolute() {
            return Err("opened member path is not absolute".into());
        }
        Ok(resolved)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = file;
        Err("opened member path could not be resolved".into())
    }
}

pub fn project(bytes: &[u8], path: &str, root_name: Option<&str>, offset: usize, limit: usize) -> Result<Json, String> {
    plist::check_deadline()?;
    guard_expansion(bytes)?;
    let parsed = plist::parse_plist_depth(bytes, MAX_DEPTH)?;
    let format = match parsed.format {
        "binary" => "binary-plist",
        "xml" => "xml-plist",
        other => return Err(format!("Selected property list is not an NSKeyedArchiver archive: its encoding {other} is not a keyed archive container")),
    };
    let mut archive = match parsed.value {
        Obj(map) => map,
        _ => return Err(kind_error("its root is not a dictionary")),
    };
    match archive.get("$archiver") {
        Some(Str(name)) if name == "NSKeyedArchiver" => {}
        Some(Str(name)) => return Err(kind_error(&format!("its $archiver is {name:?}"))),
        Some(_) => return Err(kind_error("its $archiver is not a string")),
        None => return Err(kind_error("it has no $archiver key")),
    }
    require_archive_version(archive.get("$version"))?;
    let mut table = match archive.remove("$objects") {
        Some(Arr(items)) => items,
        _ => return Err("Expected NSKeyedArchiver with an $objects array".into()),
    };
    if table.len() > MAX_OBJECTS {
        return Err(format!("Archive exceeds {MAX_OBJECTS} object-table entries"));
    }
    // An empty table has no slot zero. A populated table reserves that slot
    // for the null sentinel; any other value is not an archive projection.
    require_null_sentinel(&table)?;
    let top_value = archive.get("$top").cloned().unwrap_or(Null);
    let top = record(&top_value).ok_or_else(|| "Keyed archive has no $top dictionary".to_string())?;
    if let Some(name) = root_name {
        if !top.contains_key(name) {
            let expected = top.keys().cloned().collect::<Vec<_>>().join(", ");
            return Err(format!("Archive root does not exist: {name}. Select one of the archive's $top roots or omit root. Available: {expected}"));
        }
    }
    let nil_slot = table.first().is_some_and(is_null_sentinel);
    let end = offset.saturating_add(limit).min(table.len());
    let mut arena = PathArena { nodes: Vec::new() };
    let mut references = Vec::new();
    let mut visits = 0usize;
    let mut path_bytes = 0u64;
    let root_keys: Vec<String> = if let Some(name) = root_name {
        vec![name.to_string()]
    } else {
        let mut keys: Vec<_> = top.keys().cloned().collect();
        keys.sort();
        keys
    };
    for key in root_keys.iter().rev() {
        if let Some(value) = top.get(key) {
            let path_id = arena.push(u32::MAX, Segment::Key(key.clone()))?;
            scan(None, value, path_id, &mut arena, &mut references, &mut visits, &mut path_bytes, table.len(), nil_slot, offset, end)?;
        }
    }
    let mut rows = Vec::new();
    let mut class_names = Vec::new();
    let mut class_name_of = HashMap::new();
    for id in 0..table.len() {
        {
            let value = &table[id];
            scan(Some(id), value, u32::MAX, &mut arena, &mut references, &mut visits, &mut path_bytes, table.len(), nil_slot, offset, end)?;
        }
        if id < offset || id >= end {
            continue;
        }
        rows.push(describe(&table, id, nil_slot, &mut class_names, &mut class_name_of));
    }
    if references.len() > MAX_EDGES {
        return Err(format!("Archive exceeds {MAX_EDGES} reference edges"));
    }
    let mut page = Vec::with_capacity(rows.len());
    for row in rows {
        plist::check_deadline()?;
        let owned = std::mem::replace(&mut table[row.id], Null);
        page.push(obj(vec![
            ("id", n_u64(row.id as u64)),
            ("kind", s(row.kind)),
            ("class_id", row.class_id.map(|index| n_u64(index as u64)).unwrap_or(Null)),
            ("class_name", row.class_name.map(|index| n_u64(index as u64)).unwrap_or(Null)),
            ("status", s(row.status)),
            ("value", owned),
        ]));
    }
    let page_len = page.len();
    let ids: HashSet<usize> = page.iter().filter_map(|item| match item {
        Obj(map) => match map.get("id") {
            Some(Num(raw)) => raw.parse().ok(),
            _ => None,
        },
        _ => None,
    }).collect();
    let mut visible = Vec::new();
    for edge in &references {
        plist::check_deadline()?;
        let show = match edge.source {
            None => true,
            Some(id) => ids.contains(&id),
        };
        if show {
            visible.push(edge.render(&arena)?);
        }
    }
    let mut roots = Obj(top.clone().into());
    if let Some(name) = root_name {
        let mut only = std::collections::BTreeMap::new();
        if let Some(value) = top.get(name) {
            only.insert(name.to_string(), value.clone());
        }
        roots = Obj(only.into());
    }
    let mut limitations = vec![
        "Archive classes are never instantiated. Class names and serialized fields are observed; class-specific semantics are unknown.".to_string(),
        "Conditional references serialized as UID 0 cannot be distinguished from ordinary nil references. Missing fields remain absent in the raw serialized value.".to_string(),
        "Root selection selects the named $top entry; object pagination retains original indices and does not recursively expand references.".to_string(),
    ];
    limitations.extend(parsed.limitations);
    let digest = archive_digest(bytes)?;
    Ok(obj(vec![
        ("target_sha256", s(&digest)),
        ("archive_path", s(path)),
        ("archive_sha256", s(&digest)),
        ("archive_format", s(format)),
        ("roots", roots),
        ("objects", Arr(page)),
        ("class_names", Arr(class_names.into_iter().map(Str).collect())),
        ("references", Arr(visible)),
        ("total_objects", n_u64(table.len() as u64)),
        ("total_references", n_u64(references.len() as u64)),
        ("offset", n_u64(offset as u64)),
        ("next_offset", if end < table.len() { n_u64(end as u64) } else { Null }),
        ("truncated", flag(page_len != table.len())),
        ("limitations", strings(&limitations)),
    ]))
}

struct PageRow {
    id: usize,
    kind: &'static str,
    class_id: Option<usize>,
    class_name: Option<usize>,
    status: &'static str,
}

fn intern_class_name(names: &mut Vec<String>, by_class: &mut HashMap<usize, usize>, class_id: usize, name: &str) -> usize {
    if let Some(index) = by_class.get(&class_id).copied() {
        return index;
    }
    let index = names.len();
    names.push(name.to_string());
    by_class.insert(class_id, index);
    index
}

fn describe(table: &[Json], id: usize, nil_slot: bool, class_names: &mut Vec<String>, class_name_of: &mut HashMap<usize, usize>) -> PageRow {
    let value = &table[id];
    let fields = record(value);
    let class_uid = fields.as_ref().and_then(|map| map.get("$class")).and_then(uid_index);
    let class_id = class_uid.and_then(|index| usize::try_from(index).ok()).filter(|index| *index < table.len());
    let descriptor = class_id.and_then(|index| record(&table[index]));
    let class_name = match (class_id, descriptor) {
        (Some(index), Some(map)) => match map.get("$classname") {
            Some(Str(name)) => Some(intern_class_name(class_names, class_name_of, index, name)),
            _ => None,
        },
        _ => None,
    };
    let own_class = fields.as_ref().is_some_and(|map| matches!(map.get("$classname"), Some(Str(_))));
    let is_nil = id == 0 && nil_slot;
    let missing_sentinel = id == 0 && !nil_slot;
    let kind = if is_nil {
        "nil"
    } else if matches!(value, Arr(_)) {
        "array"
    } else if fields.is_none() {
        "scalar"
    } else if own_class {
        "class-descriptor"
    } else if fields.as_ref().unwrap().contains_key("$class") {
        "archived-object"
    } else {
        "dictionary"
    };
    let status = if is_nil {
        "nil"
    } else if missing_sentinel {
        "unresolved"
    } else if fields.as_ref().is_some_and(|map| map.contains_key("$class")) {
        if class_name.is_none() { "unresolved-class" } else { "unknown-class" }
    } else {
        "observed"
    };
    PageRow { id, kind, class_id, class_name, status }
}

fn kind_error(detail: &str) -> String {
    format!("Selected property list is not an NSKeyedArchiver archive: {detail}")
}

fn is_null_sentinel(value: &Json) -> bool {
    matches!(value, Str(text) if text == "$null")
}

/// Slot zero of a populated object table is only the null sentinel.
/// An empty table has no slot to check and remains an empty projection.
fn require_null_sentinel(table: &[Json]) -> Result<(), String> {
    match table.first() {
        None => Ok(()),
        Some(value) if is_null_sentinel(value) => Ok(()),
        Some(_) => Err("Keyed archive object zero must be the string $null".into()),
    }
}

fn reference_status(index: u128, table_len: usize, nil_slot: bool) -> &'static str {
    if index >= table_len as u128 {
        "unresolved"
    } else if index == 0 {
        if nil_slot { "nil" } else { "unresolved" }
    } else {
        "resolved"
    }
}

fn require_archive_version(value: Option<&Json>) -> Result<(), String> {
    match value {
        Some(item) => {
            if supported_archive_version(item)? {
                Ok(())
            } else {
                Err(kind_error("its $version is not supported"))
            }
        }
        None => Err(kind_error("it has no $version key")),
    }
}

/// A supported version is exactly 100000. The integer spelling and a real
/// spelling of that same number are accepted, including a wide integer that
/// carries only a type marker and that decimal. The preserved decimal text is
/// compared exactly: extra fraction digits that a binary floating-point parse
/// would round away still make the value different. A missing key, a string,
/// a boolean, a different number, or a non-integral real is not a projection.
fn supported_archive_version(value: &Json) -> Result<bool, String> {
    match value {
        Num(text) => version_text(text),
        Obj(map) => {
            if map.len() != 2 || map.get("$plist_type").and_then(|item| item.text().ok()) != Some("integer") {
                return Ok(false);
            }
            match map.get("decimal").and_then(|item| item.text().ok()) {
                Some(text) => version_text(text),
                None => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

fn version_text(text: &str) -> Result<bool, String> {
    plist::check_deadline()?;
    if let Some(value) = strict_integer(text)? {
        return Ok(value == ARCHIVE_VERSION);
    }
    exact_archive_decimal(text)
}

fn strict_integer(text: &str) -> Result<Option<i128>, String> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() {
        return Ok(None);
    }
    let mut seen = 0usize;
    for byte in digits.bytes() {
        seen += 1;
        if seen % 4096 == 0 {
            plist::check_deadline()?;
        }
        if !byte.is_ascii_digit() {
            return Ok(None);
        }
    }
    if digits.len() > 1 && digits.starts_with('0') || digits.len() > 39 {
        return Ok(None);
    }
    Ok(text.parse().ok())
}

/// True when `text` is a decimal spelling of exactly 100000.
/// 100000 has one nonzero digit, and that digit is 1 in the 10^5 place.
fn exact_archive_decimal(text: &str) -> Result<bool, String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    if bytes.first() == Some(&b'+') {
        index = 1;
    } else if bytes.first() == Some(&b'-') {
        return Ok(false);
    }
    let mut int_len: i64 = 0;
    let mut nonzero_at: Option<i64> = None;
    let mut nonzero_digit = 0u8;
    let mut nonzero_count = 0u32;
    let mut saw_digit = false;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        saw_digit = true;
        if bytes[index] != b'0' {
            nonzero_count = nonzero_count.saturating_add(1);
            if nonzero_count == 1 {
                nonzero_at = Some(int_len);
                nonzero_digit = bytes[index];
            }
        }
        int_len += 1;
        index += 1;
        if int_len % 4096 == 0 {
            plist::check_deadline()?;
        }
    }
    let mut frac_len: i64 = 0;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            saw_digit = true;
            if bytes[index] != b'0' {
                nonzero_count = nonzero_count.saturating_add(1);
                if nonzero_count == 1 {
                    nonzero_at = Some(-1 - frac_len);
                    nonzero_digit = bytes[index];
                }
            }
            frac_len += 1;
            index += 1;
            if frac_len % 4096 == 0 {
                plist::check_deadline()?;
            }
        }
    }
    if !saw_digit {
        return Ok(false);
    }
    let mut exp: i64 = 0;
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        let mut exp_neg = false;
        if index < bytes.len() && bytes[index] == b'+' {
            index += 1;
        } else if index < bytes.len() && bytes[index] == b'-' {
            exp_neg = true;
            index += 1;
        }
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return Ok(false);
        }
        let mut value: i64 = 0;
        let mut significant = 0i64;
        let mut exp_digits = 0i64;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            exp_digits += 1;
            let digit = i64::from(bytes[index] - b'0');
            if value != 0 || digit != 0 {
                significant += 1;
                if significant > 8 {
                    return Ok(false);
                }
                value = value.saturating_mul(10).saturating_add(digit);
            }
            index += 1;
            if exp_digits % 4096 == 0 {
                plist::check_deadline()?;
            }
        }
        exp = if exp_neg { -value } else { value };
    }
    if index != bytes.len() || nonzero_count != 1 || nonzero_digit != b'1' {
        return Ok(false);
    }
    let Some(place) = nonzero_at else {
        return Ok(false);
    };
    let power = if place >= 0 {
        match int_len.checked_sub(1).and_then(|base| base.checked_sub(place)).and_then(|base| base.checked_add(exp)) {
            Some(power) => power,
            None => return Ok(false),
        }
    } else {
        match exp.checked_add(place) {
            Some(power) => power,
            None => return Ok(false),
        }
    };
    Ok(power == 5)
}

fn record(value: &Json) -> Option<&std::collections::BTreeMap<String, Json>> {
    match value {
        Obj(map) if uid_index(value).is_none() => Some(map),
        _ => None,
    }
}

/// A reference is only a pure UID encoding. Extra fields are payload: a type
/// marker must not classify the dictionary as a scalar or hide those fields.
fn uid_index(value: &Json) -> Option<u128> {
    let Obj(map) = value else { return None };
    let number = if map.len() == 1 {
        map.get("CF$UID")?
    } else if map.len() == 2 && map.get("$plist_type").and_then(|item| item.text().ok()) == Some("uid") {
        match (map.get("UID"), map.get("CF$UID")) {
            (Some(number), None) | (None, Some(number)) => number,
            _ => return None,
        }
    } else {
        return None;
    };
    pure_uid_number(number)
}

fn pure_uid_number(value: &Json) -> Option<u128> {
    match value {
        Num(_) => plist::uid_integer(value),
        Obj(map)
            if map.len() == 2
                && map.get("$plist_type").and_then(|item| item.text().ok()) == Some("integer")
                && map.contains_key("decimal") =>
        {
            plist::uid_integer(value)
        }
        _ => None,
    }
}

fn guard_expansion(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > INPUT_LIMIT {
        return Err(format!("Property list exceeds the {INPUT_LIMIT}-byte input allowance"));
    }
    // The shared parser accepts both binary versions. They use one object
    // table, so a repeated payload must be charged before it is materialized.
    if is_shared_binary(bytes) {
        charge_binary(bytes)?;
    }
    Ok(())
}

fn is_shared_binary(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes.starts_with(b"bplist") && matches!(&bytes[6..8], b"00" | b"01")
}

struct BinaryTable {
    ref_size: usize,
    count: usize,
    top: usize,
    table: usize,
    offsets: Vec<usize>,
}

fn charge_binary(bytes: &[u8]) -> Result<(), String> {
    let Some(header) = binary_table(bytes)? else {
        // A recognized binary header with no measurable table is not a
        // completed budget check. Falling through would let the shared parser
        // materialize it.
        return Err("Binary property list object table is invalid".into());
    };
    let mut walk = BudgetWalk {
        bytes,
        offsets: header.offsets,
        ref_size: header.ref_size,
        limit: header.table,
        visiting: vec![false; header.count],
        visits: 0,
        total: 0,
    };
    walk.charge(header.top, 0)
}

fn binary_table(bytes: &[u8]) -> Result<Option<BinaryTable>, String> {
    if bytes.len() < 40 {
        return Ok(None);
    }
    let trailer = bytes.len() - 32;
    let offset_size = bytes[trailer + 6] as usize;
    let ref_size = bytes[trailer + 7] as usize;
    if !matches!(offset_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return Ok(None);
    }
    let count = match be_width(bytes, trailer + 8, 8) {
        Some(value) => value,
        None => return Ok(None),
    };
    let top = match be_width(bytes, trailer + 16, 8) {
        Some(value) => value,
        None => return Ok(None),
    };
    let table_wide = match be_width(bytes, trailer + 24, 8) {
        Some(value) => value,
        None => return Ok(None),
    };
    if count == 0 || count > MAX_OBJECTS as u128 || top >= count {
        return Ok(None);
    }
    let Ok(count) = usize::try_from(count) else {
        return Err("Binary property list object table is invalid".into());
    };
    let Ok(top) = usize::try_from(top) else {
        return Err("Binary property list object table is invalid".into());
    };
    let Ok(table) = usize::try_from(table_wide) else {
        return Err("Binary property list offset table is outside the body".into());
    };
    if table < 8 || table > trailer {
        return Ok(None);
    }
    let Some(table_bytes) = count.checked_mul(offset_size) else {
        return Err("Offset table overflow".into());
    };
    let Some(table_end) = table.checked_add(table_bytes) else {
        return Err("Offset table overflow".into());
    };
    if table_end > trailer {
        return Ok(None);
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        plist::check_deadline()?;
        let Some(at) = index.checked_mul(offset_size).and_then(|step| table.checked_add(step)) else {
            return Err("Offset table overflow".into());
        };
        let Some(offset) = be_width(bytes, at, offset_size) else {
            return Ok(None);
        };
        let Ok(offset) = usize::try_from(offset) else {
            return Err("Binary property list object offset is outside the object table".into());
        };
        if offset < 8 || offset >= table {
            return Ok(None);
        }
        offsets.push(offset);
    }
    Ok(Some(BinaryTable { ref_size, count, top, table, offsets }))
}

struct BudgetWalk<'a> {
    bytes: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    limit: usize,
    visiting: Vec<bool>,
    visits: usize,
    total: u64,
}

impl<'a> BudgetWalk<'a> {
    fn charge(&mut self, index: usize, depth: usize) -> Result<(), String> {
        plist::check_deadline()?;
        if depth > MAX_DEPTH {
            return Err(format!("Property list exceeds {MAX_DEPTH} nesting levels"));
        }
        self.visits += 1;
        if self.visits > MAX_OBJECTS {
            return Err(format!("Property list exceeds {MAX_OBJECTS} object expansions"));
        }
        self.add(64)?;
        if self.visiting[index] {
            return Err("Property list contains a cycle".into());
        }
        self.visiting[index] = true;
        let mut at = self.offsets[index];
        if at >= self.limit {
            return Err("Object extends past the object table".into());
        }
        let marker = *self.bytes.get(at).ok_or("Binary object is truncated")?;
        at += 1;
        let outcome = self.charge_marker(marker, &mut at, depth);
        self.visiting[index] = false;
        outcome
    }

    fn charge_marker(&mut self, marker: u8, at: &mut usize, depth: usize) -> Result<(), String> {
        match marker >> 4 {
            0x0 => match marker {
                0x00 | 0x08 | 0x09 => Ok(()),
                _ => Err(format!("Unsupported binary singleton {marker:#x}")),
            },
            0x1 => {
                let power = marker & 0x0f;
                if power > 4 {
                    return Err("Unsupported integer width".into());
                }
                self.skip(1usize << power, at)?;
                self.add(32)
            }
            0x2 => {
                let power = marker & 0x0f;
                if !matches!(power, 2 | 3) {
                    return Err("Unsupported real width".into());
                }
                self.skip(1usize << power, at)?;
                self.add(32)
            }
            0x3 => {
                if marker != 0x33 {
                    return Err("Unsupported date marker".into());
                }
                self.skip(8, at)?;
                self.add(48)
            }
            0x4 => {
                let count = self.object_count(marker, at)?;
                self.skip(count, at)?;
                self.add(base64_len(count)?)
            }
            0x5 | 0x7 => {
                let count = self.object_count(marker, at)?;
                self.skip(count, at)?;
                self.add(count as u64)
            }
            0x6 => {
                let count = self.object_count(marker, at)?;
                let bytes = count.checked_mul(2).ok_or("UTF-16 length overflow")?;
                self.skip(bytes, at)?;
                self.add((count as u64).saturating_mul(3))
            }
            0x8 => {
                let width = (marker & 0x0f) as usize + 1;
                self.skip(width, at)?;
                self.add(48)
            }
            0xA | 0xB | 0xC => {
                let count = self.object_count(marker, at)?;
                self.reserve(count, 1)?;
                let children = self.read_refs(at, count)?;
                for child in children {
                    self.charge(child, depth + 1)?;
                }
                Ok(())
            }
            0xD => {
                let count = self.object_count(marker, at)?;
                self.reserve(count, 2)?;
                let pairs = count.checked_mul(2).ok_or("Object reference table overflows")?;
                let slots = self.read_refs(at, pairs)?;
                for child in slots {
                    self.charge(child, depth + 1)?;
                }
                Ok(())
            }
            _ => Err(format!("Unsupported binary object marker {marker:#x}")),
        }
    }

    fn add(&mut self, extra: u64) -> Result<(), String> {
        self.total = self.total.saturating_add(extra);
        if self.total > MAX_EXPANDED_BYTES {
            Err(format!("Archive expansion exceeds the {MAX_EXPANDED_BYTES}-byte decode budget"))
        } else {
            Ok(())
        }
    }

    fn reserve(&self, count: usize, per_entry: usize) -> Result<(), String> {
        let expansions = count.checked_mul(per_entry).ok_or_else(|| format!("Property list exceeds {MAX_OBJECTS} object expansions"))?;
        if expansions > MAX_OBJECTS.saturating_sub(self.visits) {
            return Err(format!("Property list exceeds {MAX_OBJECTS} object expansions"));
        }
        Ok(())
    }

    fn object_count(&self, marker: u8, at: &mut usize) -> Result<usize, String> {
        let nibble = marker & 0x0f;
        if nibble != 0x0f {
            return Ok(nibble as usize);
        }
        if *at >= self.limit {
            return Err("Object extends past the object table".into());
        }
        let int_marker = *self.bytes.get(*at).ok_or("Missing inline length")?;
        *at += 1;
        if int_marker >> 4 != 0x1 {
            return Err("Inline length is not an integer".into());
        }
        let power = int_marker & 0x0f;
        if power > 3 {
            return Err("Inline length is wider than 8 bytes".into());
        }
        let raw = self.take(1usize << power, at)?;
        let value = be_bytes(raw);
        let Ok(count) = usize::try_from(value) else {
            return Err("Binary object length exceeds 16777216".into());
        };
        if count > 16_777_216 {
            return Err("Binary object length exceeds 16777216".into());
        }
        Ok(count)
    }

    fn read_refs(&self, at: &mut usize, count: usize) -> Result<Vec<usize>, String> {
        let mut refs = Vec::with_capacity(count);
        for _ in 0..count {
            plist::check_deadline()?;
            refs.push(self.read_ref(at)?);
        }
        Ok(refs)
    }

    fn read_ref(&self, at: &mut usize) -> Result<usize, String> {
        let raw = self.take(self.ref_size, at)?;
        let wide = be_bytes(raw);
        let value = usize::try_from(wide).map_err(|_| "Object reference is outside the object table".to_string())?;
        if value >= self.offsets.len() {
            return Err("Object reference is outside the object table".into());
        }
        Ok(value)
    }

    fn skip(&self, width: usize, at: &mut usize) -> Result<(), String> {
        self.take(width, at).map(|_| ())
    }

    fn take(&self, width: usize, at: &mut usize) -> Result<&[u8], String> {
        let end = at.checked_add(width).ok_or("Object extends past the object table")?;
        if end > self.limit {
            return Err("Object extends past the object table".into());
        }
        let raw = self.bytes.get(*at..end).ok_or("Object extends past the object table")?;
        *at = end;
        Ok(raw)
    }
}

fn base64_len(count: usize) -> Result<u64, String> {
    let count = u64::try_from(count).map_err(|_| "Binary object length exceeds 16777216".to_string())?;
    let groups = count.saturating_add(2) / 3;
    groups.checked_mul(4).ok_or_else(|| "Binary object length exceeds 16777216".to_string())
}

fn be_width(bytes: &[u8], offset: usize, width: usize) -> Option<u128> {
    let end = offset.checked_add(width)?;
    Some(be_bytes(bytes.get(offset..end)?))
}

fn be_bytes(raw: &[u8]) -> u128 {
    let mut value = 0u128;
    for byte in raw.iter().take(16) {
        value = value.saturating_mul(256).saturating_add(u128::from(*byte));
    }
    value
}

enum Segment {
    Key(String),
    Index(u64),
}

struct PathArena {
    nodes: Vec<(u32, Segment)>,
}

impl PathArena {
    fn push(&mut self, parent: u32, segment: Segment) -> Result<u32, String> {
        if self.nodes.len() >= MAX_VALUES {
            return Err(format!("Archive exceeds {MAX_VALUES} path steps"));
        }
        let id = self.nodes.len() as u32;
        self.nodes.push((parent, segment));
        Ok(id)
    }

    fn follow(&self, mut id: u32, mut step: impl FnMut(&Segment)) -> Result<(), String> {
        let mut taken = 0usize;
        while id != u32::MAX {
            if taken >= MAX_PATH_STEPS {
                return Err(format!("Archive reference path exceeds {MAX_PATH_STEPS} steps"));
            }
            taken += 1;
            let Some((parent, segment)) = self.nodes.get(id as usize) else {
                return Err("Archive reference path is disconnected".into());
            };
            step(segment);
            id = *parent;
        }
        Ok(())
    }

    fn rendered_len(&self, id: u32) -> Result<u64, String> {
        let mut total = 0u64;
        self.follow(id, |segment| {
            total = total.saturating_add(match segment {
                Segment::Key(key) => key.len() as u64,
                Segment::Index(index) => decimal_digits(*index),
            });
        })?;
        Ok(total)
    }

    fn materialize(&self, id: u32) -> Result<Vec<Json>, String> {
        let mut steps = Vec::new();
        self.follow(id, |segment| {
            steps.push(match segment {
                Segment::Key(key) => Str(key.clone()),
                Segment::Index(index) => n_u64(*index),
            });
        })?;
        steps.reverse();
        Ok(steps)
    }
}

fn decimal_digits(mut value: u64) -> u64 {
    let mut digits = 1u64;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn charge_rendered(total: &mut u64, arena: &PathArena, id: u32) -> Result<(), String> {
    *total = total.saturating_add(arena.rendered_len(id)?);
    if *total > MAX_PATH_BYTES {
        Err(format!("Archive reference paths exceed the {MAX_PATH_BYTES}-byte output budget"))
    } else {
        Ok(())
    }
}

struct Edge {
    source: Option<usize>,
    path: u32,
    target: u128,
    status: &'static str,
    raw: Json,
}

impl Edge {
    fn render(&self, arena: &PathArena) -> Result<Json, String> {
        let target = if self.target <= SAFE_OFFSET as u128 {
            n_u64(self.target as u64)
        } else {
            obj(vec![("$plist_type", s("integer")), ("decimal", s(&self.target.to_string()))])
        };
        let path = if self.path == u32::MAX { Vec::new() } else { arena.materialize(self.path)? };
        Ok(obj(vec![
            ("source", self.source.map(|id| n_u64(id as u64)).unwrap_or(Null)),
            ("path", Arr(path)),
            ("target", target),
            ("status", s(self.status)),
            ("raw", self.raw.clone()),
        ]))
    }
}

fn scan(
    source: Option<usize>,
    value: &Json,
    path: u32,
    arena: &mut PathArena,
    references: &mut Vec<Edge>,
    visits: &mut usize,
    path_bytes: &mut u64,
    table_len: usize,
    nil_slot: bool,
    page_start: usize,
    page_end: usize,
) -> Result<(), String> {
    walk(source, value, path, 0, arena, references, visits, path_bytes, table_len, nil_slot, page_start, page_end)
}

fn walk(
    source: Option<usize>,
    value: &Json,
    path: u32,
    depth: usize,
    arena: &mut PathArena,
    references: &mut Vec<Edge>,
    visits: &mut usize,
    path_bytes: &mut u64,
    table_len: usize,
    nil_slot: bool,
    page_start: usize,
    page_end: usize,
) -> Result<(), String> {
    plist::check_deadline()?;
    if depth > MAX_DEPTH {
        return Err("Archive value nesting exceeds 128".into());
    }
    *visits += 1;
    if *visits > MAX_VALUES {
        return Err(format!("Archive exceeds {MAX_VALUES} values per object"));
    }
    if let Some(index) = uid_index(value) {
        let status = reference_status(index, table_len, nil_slot);
        let show = source.is_none() || source.is_some_and(|id| id >= page_start && id < page_end);
        if show {
            charge_rendered(path_bytes, arena, path)?;
        }
        references.push(Edge {
            source,
            path,
            target: index,
            status,
            raw: if show { value.clone() } else { Null },
        });
        if references.len() > MAX_EDGES {
            return Err(format!("Archive exceeds {MAX_EDGES} reference edges"));
        }
        return Ok(());
    }
    match value {
        Arr(items) => {
            for (index, child) in items.iter().enumerate() {
                let next = arena.push(path, Segment::Index(index as u64))?;
                walk(source, child, next, depth + 1, arena, references, visits, path_bytes, table_len, nil_slot, page_start, page_end)?;
            }
        }
        Obj(map) => {
            for (key, child) in map {
                let next = arena.push(path, Segment::Key(key.clone()))?;
                walk(source, child, next, depth + 1, arena, references, visits, path_bytes, table_len, nil_slot, page_start, page_end)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Digest of the archive bytes. The same value is reported twice so callers
/// keep both fields. Each chunk observes the deadline, so a large body cannot
/// run the clock out and still return a projection.
fn archive_digest(bytes: &[u8]) -> Result<String, String> {
    let mut hasher = ArchiveDigest::new();
    for chunk in bytes.chunks(8 * 1024) {
        plist::check_deadline()?;
        hasher.update(chunk);
    }
    plist::check_deadline()?;
    Ok(plist::hex(&hasher.finish()))
}

struct ArchiveDigest {
    state: [u32; 8],
    length: u64,
    block: [u8; 64],
    used: usize,
}

impl ArchiveDigest {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            length: 0,
            block: [0; 64],
            used: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.saturating_add(data.len() as u64);
        if self.used > 0 {
            let need = 64 - self.used;
            let take = need.min(data.len());
            self.block[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                let block = self.block;
                self.compress(&block);
                self.used = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.length.saturating_mul(8);
        self.update(&[0x80]);
        if self.used > 56 {
            let fill = 64 - self.used;
            let zeros = [0u8; 64];
            self.update(&zeros[..fill]);
        }
        let fill = 56 - self.used;
        let zeros = [0u8; 64];
        self.update(&zeros[..fill]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            let bytes = word.to_be_bytes();
            out[index * 4..index * 4 + 4].copy_from_slice(&bytes);
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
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
        let mut words = [0u32; 64];
        for index in 0..16 {
            let mut raw = [0u8; 4];
            raw.copy_from_slice(&block[index * 4..index * 4 + 4]);
            words[index] = u32::from_be_bytes(raw);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
