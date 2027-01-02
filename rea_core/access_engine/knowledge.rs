//! The bounded document store under the product data root.
//!
//! Every durable artifact of the access engine lives under one directory of
//! the product data root: documents are plain JSON, written atomically, and
//! read back with a byte ceiling. The store is an optimization: a missing,
//! unreadable, truncated, or over-cap document reads back as nothing, and the
//! engine proceeds as if the store were empty. A write that fails is reported
//! to the caller's result; it is never raised into the plan.

use crate::Json;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The product data root: REA_DATA_DIR when it is set, the default data
/// directory when it is not. This is the resolution every other durable
/// product artifact uses.
pub fn data_root() -> PathBuf {
    std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"))
}

/// The directory the access engine keeps its durable documents in.
fn access_dir() -> PathBuf {
    data_root().join("access")
}

/// The path of one named document under the access directory.
pub fn document_path(name: &str) -> PathBuf {
    access_dir().join(name)
}

/// Read one document, or None when it is absent, unreadable, over the byte
/// ceiling, or not valid JSON. A failure here is never an error for the
/// caller: the store is an optimization, so its absence reads as empty.
pub fn read_document(path: &Path, byte_cap: usize) -> Option<Json> {
    let text = std::fs::read_to_string(path).ok()?;
    if text.len() > byte_cap {
        return None;
    }
    crate::parse_within(&text, byte_cap).ok()
}

/// Write one document atomically: the bytes land in a sibling temporary file
/// first and are renamed over the target, so a reader never sees a half
/// written document. The write is refused when the document is over the byte
/// ceiling. Returns the number of bytes written.
pub fn write_document(path: &Path, document: &Json, byte_cap: usize) -> std::result::Result<usize, String> {
    let text = document.string();
    if text.len() > byte_cap {
        return Err(format!("the document exceeds the {byte_cap} byte ceiling"));
    }
    let directory = path.parent().ok_or("the document path has no directory")?;
    std::fs::create_dir_all(directory).map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    let temporary = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    std::fs::write(&temporary, text.as_bytes()).map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    std::fs::rename(&temporary, path).map_err(|error| format!("cannot rename into {}: {error}", path.display()))?;
    Ok(text.len())
}

/// The wall clock time in milliseconds since the unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis() as u64)
        .unwrap_or(0)
}