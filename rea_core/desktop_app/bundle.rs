use crate::Json;
use crate::Json::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::{o, s, text_field};

#[derive(Clone)]
struct BundleResourceSession {
    canonical_root: PathBuf,
    info_plist: PathBuf,
    layout: String,
    executable_sha256: Json,
}

static RESOURCE_SESSIONS: OnceLock<Mutex<BTreeMap<usize, BundleResourceSession>>> = OnceLock::new();

fn current_session_key() -> usize {
    crate::session_db::with_current_session(|database| database as *const _ as usize).unwrap_or(0)
}

fn retain_resource_session(session: BundleResourceSession) {
    let sessions = RESOURCE_SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut sessions = sessions.lock().unwrap_or_else(|poison| poison.into_inner());
    let key = current_session_key();
    sessions.insert(key, session);
    if sessions.len() > 64 {
        if let Some(oldest) = sessions.keys().copied().find(|candidate| *candidate != key) { sessions.remove(&oldest); }
    }
}

fn cached_resource_session(canonical_root: &Path) -> Option<BundleResourceSession> {
    let sessions = RESOURCE_SESSIONS.get()?;
    let key = current_session_key();
    sessions.lock().unwrap_or_else(|poison| poison.into_inner()).get(&key)
        .filter(|session| session.canonical_root == canonical_root)
        .cloned()
}

fn active_resource_session() -> Option<BundleResourceSession> {
    let sessions = RESOURCE_SESSIONS.get()?;
    let key = current_session_key();
    sessions.lock().unwrap_or_else(|poison| poison.into_inner()).get(&key).cloned()
}

pub(super) fn active_resource_root() -> Option<PathBuf> {
    active_resource_session().map(|session| session.canonical_root)
}

pub(super) fn active_resource_info_plist() -> Option<PathBuf> {
    active_resource_session().map(|session| session.info_plist)
}

pub(super) fn resolve_active_resource_path(path: &str) -> Result<Option<PathBuf>, String> {
    let Some(session) = active_resource_session() else { return Ok(None) };
    resolve_resource_path(&session.canonical_root, path).map(Some)
}

pub(super) fn resolve_resource_path(root: &Path, selected: &str) -> Result<PathBuf, String> {
    if selected.is_empty() || selected.contains('\0') {
        return Err("bundle resource path must name a file or directory".into());
    }
    let supplied = Path::new(selected);
    let candidate = if supplied.is_absolute() {
        supplied.to_path_buf()
    } else {
        if !safe_relative(selected) {
            return Err("bundle resource path must stay within the active app bundle".into());
        }
        root.join(supplied)
    };
    let canonical_root = fs::canonicalize(root).map_err(|error| format!("Could not resolve active app bundle: {error}"))?;
    let canonical = fs::canonicalize(&candidate).map_err(|error| format!("{}: {error}", candidate.display()))?;
    if !canonical.starts_with(&canonical_root) {
        return Err("bundle resource path resolves outside the active app bundle".into());
    }
    Ok(canonical)
}

pub(super) fn open(args: &Json) -> Result<Json, String> {
    let selected = args.get("path")?.text()?;
    if selected.is_empty() || selected.contains('\0') { return Err("path must name a local application bundle".into()); }
    let selected_path = PathBuf::from(selected);
    let canonical = fs::canonicalize(&selected_path).map_err(|error| format!("Could not open bundle path: {error}"))?;
    let (bundle_root, discovered_info, discovered_layout) = locate_bundle(&canonical)?;
    let canonical_root = fs::canonicalize(&bundle_root).unwrap_or(bundle_root.clone());
    let (info_path, layout, executable_sha256) = if let Some(session) = cached_resource_session(&canonical_root) {
        (session.info_plist, session.layout, session.executable_sha256)
    } else {
        let plist_result = crate::plist::call("inspect_plist", &o(vec![("path", s(&discovered_info.to_string_lossy()))]))?;
        let bundle = plist_result.get("resource_root").cloned().unwrap_or(Null);
        let layout = if text_field(&bundle, "layout") == "flattened-framework" { "flattened-framework".to_owned() }
            else if discovered_layout == "versioned-framework" { "versioned-framework".to_owned() }
            else if discovered_layout == "contents" { "contents".to_owned() }
            else { "root".to_owned() };
        let executable_sha256 = if !matches!(bundle, Null) { bundle.get("executable_sha256").cloned().unwrap_or(Null) } else { Null };
        (discovered_info, layout, executable_sha256)
    };
    let info_path = fs::canonicalize(&info_path).map_err(|error| format!("Could not resolve Info.plist: {error}"))?;
    if !info_path.starts_with(&canonical_root) {
        return Err("Info.plist resolves outside the active app bundle".into());
    }
    close_active_executable_session()?;
    retain_resource_session(BundleResourceSession {
        canonical_root: canonical_root.clone(), info_plist: info_path.clone(),
        layout: layout.clone(), executable_sha256: executable_sha256.clone(),
    });
    Ok(o(vec![("result", o(vec![
        ("caller_path", s(&bundle_root.to_string_lossy())),
        ("canonical_path", s(&canonical_root.to_string_lossy())),
        ("info_plist_path", s(&info_path.to_string_lossy())),
        ("layout", s(&layout)),
        ("executable_sha256", executable_sha256),
    ]))]))
}

fn close_active_executable_session() -> Result<(), String> {
    if crate::session_db::active_document().is_none() { return Ok(()); }
    let result = crate::session_db::with_current_session(|database| {
        let mut database = database.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut progress = |_: u64, _: u64| {};
        database.call("close_binary", &o(Vec::new()), &|| false, &mut progress).map(|_| ())
    }).ok_or_else(|| "Could not access the active executable session".to_string())?;
    result
}

fn locate_bundle(selected: &Path) -> Result<(PathBuf, PathBuf, &'static str), String> {
    let mut current = if selected.is_dir() { selected.to_path_buf() } else { selected.parent().ok_or("Bundle path has no parent directory")?.to_path_buf() };
    let mut root = current.clone();
    let mut is_framework = false;
    loop {
        let name = current.file_name().and_then(|part| part.to_str()).unwrap_or("");
        let extension_name = name.to_ascii_lowercase();
        if extension_name.ends_with(".app") || extension_name.ends_with(".framework") || extension_name.ends_with(".bundle") || extension_name.ends_with(".appex") || extension_name.ends_with(".xpc") {
            root = current.clone();
            is_framework = extension_name.ends_with(".framework");
            break;
        }
        let Some(parent) = current.parent() else { break; };
        if parent == current { break; }
        current = parent.to_path_buf();
    }
    if let Some((path, layout)) = bundle_info_plist(&root, is_framework) {
        return Ok((root, path, layout));
    }
    if root.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.eq_ignore_ascii_case(".app") || name.to_ascii_lowercase().ends_with(".app")) {
        let wrapper = root.join("Wrapper");
        if let Ok(entries) = fs::read_dir(&wrapper) {
            let mut nested_apps = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str().is_some_and(|value| value.to_ascii_lowercase().ends_with(".app"))
                    && entry.file_type().is_ok_and(|kind| kind.is_dir())
                {
                    nested_apps.push(entry.path());
                }
            }
            if nested_apps.len() == 1 {
                let nested = nested_apps.pop().expect("one nested app");
                if let Some((path, layout)) = bundle_info_plist(&nested, false) {
                    return Ok((nested, path, layout));
                }
            }
        }
    }
    if selected.is_file() && selected.file_name().and_then(|part| part.to_str()).is_some_and(|name| name.eq_ignore_ascii_case("Info.plist")) {
        let parent = selected.parent().ok_or("Info.plist has no bundle directory")?;
        let parent_name = parent.file_name().and_then(|part| part.to_str()).unwrap_or("");
        let layout = if parent_name.eq_ignore_ascii_case("Contents") { "contents" } else if parent_name.eq_ignore_ascii_case("Resources") { "flattened-framework" } else { "root" };
        return Ok((parent.to_path_buf(), selected.to_path_buf(), layout));
    }
    Err(format!("No Info.plist was found in {}", root.display()))
}

fn bundle_info_plist(root: &Path, is_framework: bool) -> Option<(PathBuf, &'static str)> {
    let candidates = [
        (root.join("Contents/Info.plist"), "contents"),
        (root.join("Info.plist"), "root"),
        (root.join("Resources/Info.plist"), "flattened-framework"),
        (root.join("Versions/Current/Resources/Info.plist"), "versioned-framework"),
    ];
    candidates.into_iter().find(|(path, _)| path.is_file()).map(|(path, layout)| {
        let layout = if is_framework && layout == "root" { "flattened-framework" }
            else if layout == "versioned-framework" { "versioned-framework" }
            else { layout };
        (path, layout)
    })
}

fn safe_relative(path: &str) -> bool {
    let value = Path::new(path);
    !value.is_absolute() && value.components().all(|part| matches!(part, Component::Normal(_)))
}
