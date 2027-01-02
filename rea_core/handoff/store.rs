//! The bounded durable store the handoff contract writes under the data
//! root: one spec document per build request, the rendered skill and its
//! digest manifest beside it, a bounded index, and the bounded recorded-link
//! bookkeeping (R16).
//!
//! The store is product knowledge, never a gate: a write failure degrades
//! to an honest receipt on the returned document, and a store that holds
//! nothing answers every call with a truthful absence (R5, R8).
use crate::Json;
use crate::Json::Arr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// The store refuses a new spec past this many stored specs, naming the cap.
pub const MAX_SPECS: usize = 512;
/// The recorded-link bookkeeping refuses a new link past this many links.
pub const MAX_RECORDED: usize = 512;
/// One document is capped at this many bytes; the cap is named on refusal.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

static ROOT: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<PathBuf>> {
    ROOT.get_or_init(|| Mutex::new(None))
}

pub(crate) fn bind_root(root: &Path) {
    let mut guard = slot().lock().unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(root.to_path_buf());
}

/// The bound data root; falls back to the environment or the service's own
/// default so a store call outside a bound session still tells the truth.
fn root() -> PathBuf {
    let bound = {
        let guard = slot().lock().unwrap_or_else(|poison| poison.into_inner());
        guard.clone()
    };
    if let Some(path) = bound {
        return path;
    }
    std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"))
}

pub fn handoff_root() -> PathBuf {
    root().join("handoff")
}

pub fn specs_dir() -> PathBuf {
    handoff_root().join("specs")
}

pub fn skills_dir() -> PathBuf {
    handoff_root().join("skills")
}

fn index_path() -> PathBuf {
    handoff_root().join("index.json")
}

fn recorded_path() -> PathBuf {
    handoff_root().join("recorded.json")
}

fn spec_path(spec_id: &str) -> PathBuf {
    specs_dir().join(format!("{spec_id}.json"))
}

fn read_limited(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn write_bounded(path: &Path, text: &str) -> std::result::Result<(), String> {
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err(format!("the document exceeds the {} byte store cap", MAX_DOCUMENT_BYTES));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("{} could not be created: {error}", parent.display()))?;
    }
    std::fs::write(path, text).map_err(|error| format!("{} could not be written: {error}", path.display()))
}

fn parse_array(path: &Path) -> Vec<Json> {
    match read_limited(path).and_then(|text| crate::parse(&text).ok()) {
        Some(Arr(items)) => items,
        _ => Vec::new(),
    }
}

fn write_array(path: &Path, items: &[Json]) -> std::result::Result<(), String> {
    write_bounded(path, &Arr(items.to_vec()).string())
}

// ---------------------------------------------------------------------------
// Spec documents
// ---------------------------------------------------------------------------

/// The stored spec document for one id, when it exists.
pub fn spec_get(spec_id: &str) -> Option<String> {
    read_limited(&spec_path(spec_id))
}

/// Store one spec document and append its index row. The caps refuse the
/// write with a message naming the cap; nothing is evicted silently. The
/// document lands first: an index row never promises a file that failed to
/// write.
pub fn spec_put(spec_id: &str, document: &Json, row: &Json) -> std::result::Result<(), String> {
    let index = parse_array(&index_path());
    let existing = index.iter().any(|item| crate::get(item, "spec_id").text().map_or(false, |id| id == spec_id));
    if !existing && index.len() >= MAX_SPECS {
        return Err(format!("the spec store holds the maximum {MAX_SPECS} specs; release one before emitting another"));
    }
    write_bounded(&spec_path(spec_id), &document.string())?;
    let mut rows = index;
    if existing {
        // The content-addressed id already exists; refresh the row only.
        for item in rows.iter_mut() {
            if crate::get(item, "spec_id").text().map_or(false, |id| id == spec_id) {
                *item = row.clone();
            }
        }
    } else {
        rows.push(row.clone());
    }
    write_array(&index_path(), &rows)
}

/// The bounded index rows: one per stored spec, in insertion order.
pub fn index_rows() -> Vec<Json> {
    parse_array(&index_path())
}

// ---------------------------------------------------------------------------
// Rendered skills and manifests
// ---------------------------------------------------------------------------

pub fn skill_dir(skill_name: &str) -> PathBuf {
    skills_dir().join(skill_name)
}

pub fn skill_md_path(skill_name: &str) -> PathBuf {
    skill_dir(skill_name).join("SKILL.md")
}

pub fn manifest_path(skill_name: &str) -> PathBuf {
    skill_dir(skill_name).join("manifest.json")
}

/// Store the rendered skill bytes and its digest manifest.
pub fn skill_put(skill_name: &str, skill_md: &str, manifest: &Json) -> std::result::Result<(), String> {
    write_bounded(&skill_md_path(skill_name), skill_md)?;
    write_bounded(&manifest_path(skill_name), &manifest.string())
}

/// The manifest REA issued for one skill, when it exists.
pub fn manifest_get(skill_name: &str) -> Option<Json> {
    read_limited(&manifest_path(skill_name)).and_then(|text| crate::parse(&text).ok())
}

/// The rendered skill bytes REA issued for one skill, when they exist.
pub fn issued_skill_md(skill_name: &str) -> Option<String> {
    read_limited(&skill_md_path(skill_name))
}

// ---------------------------------------------------------------------------
// Recorded links
// ---------------------------------------------------------------------------

fn recorded_links() -> Vec<Json> {
    parse_array(&recorded_path())
}

/// The verified link for one skill, when one is recorded.
pub fn recorded_link(skill_name: &str) -> Option<Json> {
    recorded_links()
        .into_iter()
        .find(|link| crate::get(link, "skill_name").text().map_or(false, |name| name == skill_name))
}

/// Record one verified link. The cap refuses the write naming the cap; an
/// existing link for the same skill is replaced.
pub fn recorded_put(link: &Json) -> std::result::Result<(), String> {
    let skill_name = crate::get(link, "skill_name").text().unwrap_or("").to_owned();
    let mut links: Vec<Json> = recorded_links().into_iter().filter(|item| {
        crate::get(item, "skill_name").text().map_or(true, |name| name != skill_name)
    }).collect();
    if links.len() >= MAX_RECORDED {
        return Err(format!("the recorded-link bookkeeping holds the maximum {MAX_RECORDED} links"));
    }
    links.push(link.clone());
    write_array(&recorded_path(), &links)
}

/// Remove the link for one skill; returns whether a link was removed.
pub fn recorded_remove(skill_name: &str) -> bool {
    let links = recorded_links();
    let kept: Vec<Json> = links
        .iter()
        .filter(|item| crate::get(item, "skill_name").text().map_or(true, |name| name != skill_name))
        .cloned()
        .collect();
    if kept.len() == links.len() {
        return false;
    }
    write_array(&recorded_path(), &kept).is_ok()
}

/// Every recorded link (bounded), for the listing tool's state column.
pub fn recorded_all() -> Vec<Json> {
    recorded_links()
}

/// The object form of a stored link list, for callers that project it.
pub(crate) fn links_json(links: &[Json]) -> Json {
    Arr(links.to_vec())
}

/// One index row for the store: the bounded summary of a spec.
pub(crate) fn index_row(spec_id: &str, tool_name: &str, device_class: &str, route: &str, issued_at_utc: &str) -> Json {
    crate::obj(vec![
        ("spec_id", crate::s(spec_id)),
        ("tool", crate::s(tool_name)),
        ("device_class", crate::s(device_class)),
        ("route", crate::s(route)),
        ("issued_at_utc", crate::s(issued_at_utc)),
    ])
}