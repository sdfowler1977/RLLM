//! One file for each always-on role and one directory for each on-demand role.
//! The caller workspace owns the bytes. A missing file is an empty role.
//! A path that leaves `surfaces` is refused and writes nothing.
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::host_fs::OpenOptionsExt;

const NOFOLLOW: i32 = 131072;
const CLOEXEC: i32 = 524288;
const BODY_MAX: usize = 32768;
const ABSENT: &[u8] = b"\0absent-role";
const EMPTY_FILE: &[u8] = b"\0empty-file";
const EMPTY_DIR: &[u8] = b"\0empty-dir";

fn real_dir(workspace: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(workspace).map_err(|error| error.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("workspace is not a real directory".into());
    }
    fs::canonicalize(workspace).map_err(|error| error.to_string())
}

fn safe_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
}

fn standing_file(role: &str) -> Option<&'static str> {
    match crate::rrsi::component_key(role).as_str() {
        "prompt" => Some("system-prompt.txt"),
        "guardrails" => Some("guardrails.txt"),
        "memory" => Some("memory.txt"),
        "tool guidance" => Some("tool-guidance.txt"),
        _ => None,
    }
}

fn demand_dir(role: &str) -> Option<&'static str> {
    match crate::rrsi::component_key(role).as_str() {
        "subagents" => Some("subagents"),
        "skills" => Some("skills"),
        "scripts" => Some("scripts"),
        "plugins" => Some("plugins"),
        _ => None,
    }
}

pub(crate) fn standing_index(role: &str) -> Option<usize> {
    match crate::rrsi::component_key(role).as_str() {
        "prompt" => Some(0),
        "guardrails" => Some(1),
        "memory" => Some(2),
        "tool guidance" => Some(3),
        _ => None,
    }
}

pub(crate) fn same_role(left: &str, right: &str) -> bool {
    crate::rrsi::component_key(left) == crate::rrsi::component_key(right)
}

/// Relative path under the workspace. Always-on roles ignore `name`.
pub(crate) fn role_relative(role: &str, name: &str) -> Result<String, String> {
    if let Some(file) = standing_file(role) {
        return Ok(format!("surfaces/{file}"));
    }
    let Some(dir) = demand_dir(role) else {
        return Err("unknown surface role".into());
    };
    if !safe_name(name) {
        return Err("role path escapes surfaces".into());
    }
    Ok(format!("surfaces/{dir}/{name}.txt"))
}

fn under_surfaces(workspace: &Path, relative: &str) -> Result<PathBuf, String> {
    if relative.contains('\0') || !relative.starts_with("surfaces/") {
        return Err("role path escapes surfaces".into());
    }
    let mut path = workspace.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') || part.contains('\\') {
            return Err("role path escapes surfaces".into());
        }
        path.push(part);
    }
    if path.components().any(|part| matches!(part, Component::ParentDir)) || !path.starts_with(workspace.join("surfaces")) {
        return Err("role path escapes surfaces".into());
    }
    Ok(path)
}

fn refuse_symlinks(workspace: &Path, path: &Path) -> Result<(), String> {
    let relative = path.strip_prefix(workspace).map_err(|_| "role path escapes surfaces".to_string())?;
    let mut cursor = workspace.to_path_buf();
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err("role path escapes surfaces".into());
        };
        cursor.push(name);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => return Err("role path is a symlink".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("role directory is not a real directory".into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|error| error.to_string())
        }
        Err(error) => Err(error.to_string()),
    }
}

fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err("role file is not a regular file".into())
        }
        Ok(meta) if meta.len() > BODY_MAX as u64 => Err("role file exceeds 32 KiB".into()),
        Ok(_) => {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW | CLOEXEC)
                .open(path)
                .map_err(|error| error.to_string())?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
            if bytes.len() > BODY_MAX || bytes.contains(&0) {
                return Err("role file exceeds 32 KiB".into());
            }
            Ok(Some(bytes))
        }
    }
}

fn load_text(path: &Path) -> String {
    match read_regular(path) {
        Ok(Some(bytes)) => String::from_utf8(bytes).unwrap_or_default(),
        _ => String::new(),
    }
}

fn write_regular(path: &Path, body: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err("role file is not a regular file".into());
        }
        Ok(_) => {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .custom_flags(NOFOLLOW | CLOEXEC)
                .open(path)
                .map_err(|error| error.to_string())?;
            file.write_all(body).map_err(|error| error.to_string())?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(NOFOLLOW | CLOEXEC)
                .open(path)
                .map_err(|error| error.to_string())?;
            file.write_all(body).map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

/// Write one role. Always-on roles ignore `name`. An escaping path writes nothing.
pub(crate) fn write_role(workspace: &Path, role: &str, name: &str, body: &str) -> Result<(), String> {
    if body.contains('\0') || body.len() > BODY_MAX {
        return Err("role body exceeds 32 KiB".into());
    }
    let relative = role_relative(role, name)?;
    let workspace = real_dir(workspace)?;
    let path = under_surfaces(&workspace, &relative)?;
    refuse_symlinks(&workspace, &path)?;
    ensure_dir(&workspace.join("surfaces"))?;
    if let Some(parent) = path.parent() {
        if parent != workspace.join("surfaces") {
            refuse_symlinks(&workspace, parent)?;
            ensure_dir(parent)?;
        }
    }
    write_regular(&path, body.as_bytes())
}

pub(crate) fn load_always_on(workspace: &Path) -> [String; 4] {
    let mut out = [String::new(), String::new(), String::new(), String::new()];
    let Ok(workspace) = real_dir(workspace) else {
        return out;
    };
    for (index, role) in crate::rrsi::editable().iter().take(4).enumerate() {
        let Ok(relative) = role_relative(role, "") else {
            continue;
        };
        let Ok(path) = under_surfaces(&workspace, &relative) else {
            continue;
        };
        out[index] = load_text(&path);
    }
    out
}

pub(crate) fn load_role(workspace: &Path, role: &str, name: &str) -> String {
    if demand_dir(role).is_none() || !safe_name(name) {
        return String::new();
    }
    let Ok(workspace) = real_dir(workspace) else {
        return String::new();
    };
    let Ok(relative) = role_relative(role, name) else {
        return String::new();
    };
    let Ok(path) = under_surfaces(&workspace, &relative) else {
        return String::new();
    };
    load_text(&path)
}

fn file_payload(path: &Path) -> Result<Vec<u8>, String> {
    match read_regular(path)? {
        None => Ok(ABSENT.to_vec()),
        Some(bytes) if bytes.is_empty() => Ok(EMPTY_FILE.to_vec()),
        Some(bytes) => Ok(bytes),
    }
}

fn dir_payload(dir: &Path) -> Result<Vec<u8>, String> {
    match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ABSENT.to_vec()),
        Err(error) => return Err(error.to_string()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err("role directory is not a real directory".into());
        }
        Ok(_) => {}
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("role directory contains an unexpected entry".into());
        }
        let name = entry.file_name();
        let name = name.to_str().ok_or("role file name is not UTF-8")?;
        let Some(stem) = name.strip_suffix(".txt") else {
            return Err("role directory contains an unexpected entry".into());
        };
        if !safe_name(stem) {
            return Err("role directory contains an unexpected entry".into());
        }
        names.push((stem.to_string(), path));
    }
    names.sort();
    if names.is_empty() {
        return Ok(EMPTY_DIR.to_vec());
    }
    let mut payload = Vec::new();
    for (stem, path) in names {
        let bytes = read_regular(&path)?.ok_or("role file disappeared")?;
        payload.extend(stem.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        payload.extend_from_slice(&bytes);
    }
    Ok(payload)
}

fn role_payload(workspace: &Path, role: &str) -> Result<Vec<u8>, String> {
    if standing_file(role).is_some() {
        let relative = role_relative(role, "")?;
        return file_payload(&under_surfaces(workspace, &relative)?);
    }
    let Some(dir) = demand_dir(role) else {
        return Err("unknown surface role".into());
    };
    dir_payload(&under_surfaces(workspace, &format!("surfaces/{dir}"))?)
}

/// Digest of the eight roles in `EDITABLE` order. Absent roles use a fixed marker.
/// The marker file is not part of this digest.
pub(crate) fn role_digest(workspace: &Path) -> Result<String, String> {
    let workspace = real_dir(workspace)?;
    let mut framed = Vec::new();
    for role in crate::rrsi::editable() {
        let payload = role_payload(&workspace, role)?;
        framed.extend_from_slice(role.as_bytes());
        framed.push(0);
        framed.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        framed.extend_from_slice(&payload);
    }
    Ok(crate::rrsi::digest(&framed))
}
