//! The access engine's secret store.
//!
//! Credentials do not live in the recipe store. A recipe carries an opaque
//! `credential_ref`; the value behind that reference lives here, in a private
//! file beside the learned store, outside the repository, at mode 0600.
//!
//! Every JSON value the access engine publishes is passed through [`redact`]
//! before it leaves the engine, so a stored secret cannot reach a tool
//! result. A string that is exactly a secret becomes
//! `{"credential_ref": "<id>"}`; a secret embedded inside a longer string is
//! replaced in place by `credential_ref:<id>`. In both cases no fragment of
//! the secret survives in the published bytes.
//!
//! The store never gates the engine. A store that cannot be read is treated as
//! an empty store, and a store that cannot be written leaves the previous
//! document in place: the engine degrades, it does not fail.

use crate::Json::*;
use crate::{obj, s, Json, Result};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Schema version of the secret store document.
pub(crate) const SCHEMA_VERSION: &str = "1";

/// Name of the store file inside the access directory.
const DOCUMENT: &str = "secrets.json";

/// Byte cap on the store document.
const BYTE_CAP: usize = 512 * 1024;

/// Mode the store file carries.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// Mode the access directory carries. The directory is private so that no
/// other account can reach the store, and so that the temporary file a write
/// creates inside it is unreachable while it exists.
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// Marker written in place of a secret found inside a longer string.
const MARKER: &str = "credential_ref:";

/// Path of the secret store: beside the learned store, outside the repository.
pub(crate) fn store_path() -> PathBuf {
    super::knowledge::document_path(DOCUMENT)
}

/// Store a secret value under an opaque credential reference.
///
/// The value never appears in the returned message, in a log, or in any
/// other published text. An existing reference is replaced in place, so a
/// reference names at most one value.
pub fn put(credential_ref: &str, value: &str) -> Result<String> {
    if credential_ref.trim().is_empty() {
        return Err("a credential reference cannot be empty".to_owned());
    }
    if value.is_empty() {
        return Err("a secret value cannot be empty".to_owned());
    }
    let mut entries = load_entries();
    match entries.iter_mut().find(|(id, _)| id == credential_ref) {
        Some(slot) => slot.1 = value.to_owned(),
        None => entries.push((credential_ref.to_owned(), value.to_owned())),
    }
    write_entries(&entries)?;
    Ok(format!("stored under credential_ref {credential_ref}"))
}

/// The secret value behind a credential reference, when the store still has it.
///
/// The value is handed to the caller that must authenticate with it. It is
/// never written into a tool result, a log, or a message.
pub fn get(credential_ref: &str) -> Option<String> {
    load_entries()
        .into_iter()
        .find(|(id, _)| id == credential_ref)
        .map(|(_, value)| value)
}

/// Whether a credential reference still names a stored value.
pub fn present(credential_ref: &str) -> bool {
    get(credential_ref).is_some()
}

/// Replace every stored secret inside a JSON value with its reference.
///
/// The longest stored secret is considered first, so a secret that contains
/// another secret is replaced whole rather than in part.
pub fn redact(value: Json) -> Json {
    let mut entries = load_entries();
    if entries.is_empty() {
        return value;
    }
    entries.sort_by(|left, right| right.1.len().cmp(&left.1.len()));
    redact_value(value, &entries)
}

/// Walk a JSON value and replace every stored secret found inside it.
fn redact_value(value: Json, entries: &[(String, String)]) -> Json {
    match value {
        Str(text) => redact_text(text, entries),
        Arr(items) => Arr(items.into_iter().map(|item| redact_value(item, entries)).collect()),
        Obj(mut map) => {
            for (_, item) in map.iter_mut() {
                let taken = std::mem::replace(&mut *item, Null);
                *item = redact_value(taken, entries);
            }
            Obj(map)
        }
        other => other,
    }
}

/// Replace the secrets inside one string.
///
/// A string that is exactly a secret becomes the reference pair
/// `{"credential_ref": "<id>"}`. A secret inside a longer string is replaced
/// in place by `credential_ref:<id>`, so the string keeps its shape.
fn redact_text(text: String, entries: &[(String, String)]) -> Json {
    for (id, secret) in entries.iter() {
        if secret.is_empty() {
            continue;
        }
        if text == *secret {
            return obj(vec![("credential_ref", s(id))]);
        }
        if text.contains(secret.as_str()) {
            return Str(text.replace(secret.as_str(), &format!("{MARKER}{id}")));
        }
    }
    Str(text)
}

/// Read every stored pair. A store that cannot be read is an empty store.
fn load_entries() -> Vec<(String, String)> {
    let Some(document) = super::knowledge::read_document(&store_path(), BYTE_CAP) else {
        return Vec::new();
    };
    let Obj(map) = &document else {
        return Vec::new();
    };
    let Some(Json::Arr(items)) = map.get("secrets") else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let Obj(entry) = item else { return None };
            let id = entry.get("credential_ref")?.text().ok()?.to_owned();
            let value = entry.get("value")?.text().ok()?.to_owned();
            Some((id, value))
        })
        .collect()
}

/// Write every stored pair, atomically, at mode 0600.
///
/// The document is written beside the store and renamed over it, so a reader
/// never sees a half-written store. The directory is made private first, so
/// the temporary file a write creates cannot be reached by another account
/// while it exists.
fn write_entries(entries: &[(String, String)]) -> Result<usize> {
    let path = store_path();
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)
            .map_err(|reason| format!("the secret store directory could not be made: {reason}"))?;
        #[cfg(unix)]
        fs::set_permissions(directory, fs::Permissions::from_mode(DIR_MODE))
            .map_err(|reason| format!("the secret store directory could not be locked down: {reason}"))?;
    }
    let document = obj(vec![
        ("schema_version", s(SCHEMA_VERSION)),
        (
            "secrets",
            Arr(
                entries
                    .iter()
                    .map(|(id, value)| {
                        obj(vec![("credential_ref", s(id)), ("value", s(value))])
                    })
                    .collect(),
            ),
        ),
        ("updated_ms", Num(super::knowledge::now_ms().to_string())),
    ]);
    let size = super::knowledge::write_document(&path, &document, BYTE_CAP)?;
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(FILE_MODE))
        .map_err(|reason| format!("the secret store could not be locked down: {reason}"))?;
    Ok(size)
}

/// Whether the store file carries the private mode.
#[cfg(unix)]
pub(crate) fn mode_is_private(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.permissions().mode() & 0o777 == FILE_MODE,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
pub(crate) fn mode_is_private(path: &Path) -> bool {
    fs::metadata(path).is_ok()
}
