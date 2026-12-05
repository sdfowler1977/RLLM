//! Role files for one refinement attempt. A refused on-surface body is written
//! here so the next propose or compose can read it after the round JSON is cleared.
//! Accepted harness text stays on the existing apply path.
use super::*;
use crate::host_fs::OpenOptionsExt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const NOFOLLOW: i32 = 131072;
const CLOEXEC: i32 = 524288;
const PATH_MAX: usize = 1024;
const BODY_MAX: usize = 32 * 1024;

const SURFACE: &[(&str, &str)] = &[
    ("prompt", "prompt.txt"),
    ("guardrails", "guardrails.txt"),
    ("memory", "memory.txt"),
    ("tool guidance", "tool-guidance.txt"),
    ("subagents", "subagents.txt"),
    ("skills", "skills.txt"),
    ("scripts", "scripts.txt"),
    ("plugins", "plugins.txt"),
];

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn stem(role: &str) -> Option<&'static str> {
    SURFACE.iter().find(|(name, _)| *name == role).map(|(_, file)| *file)
}

fn real_dir(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("attempt surface directory must be a real directory".into())
        }
        Ok(_) => Ok(true),
    }
}

fn ensure_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.len() > 128 || name.contains(['\0', '/', '\\']) || name == "." || name == ".." {
        return Err("attempt surface path must be a single bounded directory name".into());
    }
    let path = parent.join(name);
    if path.parent() != Some(parent) {
        return Err("attempt surface path must stay inside its parent".into());
    }
    if !real_dir(&path)? {
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
        if !real_dir(&path)? {
            return Err("attempt surface directory must be a real directory".into());
        }
    }
    Ok(path)
}

fn role_path(dir: &Path, file: &str) -> Result<PathBuf> {
    let path = dir.join(file);
    if path.parent() != Some(dir) {
        return Err("attempt surface file must stay inside its run directory".into());
    }
    Ok(path)
}

fn writable_root(value: &str) -> Result<PathBuf> {
    if value.is_empty() || value.len() > PATH_MAX || value.contains('\0') {
        return Err("ledger root is empty or over the path cap".into());
    }
    let path = PathBuf::from(value);
    if !real_dir(&path)? {
        return Err("ledger root must be a real directory".into());
    }
    Ok(path)
}

fn write_body(path: &Path, body: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err("attempt surface file must be a regular file".into());
        }
        Ok(_) => {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .custom_flags(NOFOLLOW | CLOEXEC)
                .open(path)
                .map_err(|error| error.to_string())?;
            file.write_all(body).map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(NOFOLLOW | CLOEXEC)
                .open(path)
                .map_err(|error| error.to_string())?;
            file.write_all(body).map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn read_body(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => return Ok(None),
        Ok(meta) if meta.len() > BODY_MAX as u64 => return Ok(None),
        Ok(_) => {}
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
    if bytes.len() > BODY_MAX || bytes.contains(&0) {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Write the declared body for an on-surface role. An off-surface role returns
/// its name and writes nothing. A NUL body or a body over 32 KiB is not written.
pub(crate) fn write_attempt(run_digest: &str, ledger_root: &str, reply: &str) -> Result<Option<String>> {
    let (component, _, body) = crate::application::declared_edit(reply);
    let role = crate::rrsi::component_key(&component);
    let Some(file) = stem(&role) else {
        return Ok(Some(role));
    };
    if body.contains('\0') || body.len() > BODY_MAX {
        return Ok(None);
    }
    if !valid_digest(run_digest) {
        return Err("run digest is not 64 lowercase hex".into());
    }
    let root = writable_root(ledger_root)?;
    let surface = ensure_dir(&root, "attempt-surfaces")?;
    let dir = ensure_dir(&surface, run_digest)?;
    let path = role_path(&dir, file)?;
    write_body(&path, body.as_bytes())?;
    match read_body(&path)? {
        Some(landed) if landed == body.as_bytes() => Ok(None),
        _ => Err("attempt surface write did not land".into()),
    }
}

/// Role files that exist for this run digest, in surface order. A missing
/// directory adds nothing. This read does not use candidate text.
pub(crate) fn read_attempt(run_digest: &str, ledger_root: &str) -> Result<Vec<(String, Vec<u8>)>> {
    if !valid_digest(run_digest) || ledger_root.is_empty() || ledger_root.len() > PATH_MAX || ledger_root.contains('\0') {
        return Ok(Vec::new());
    }
    let root = PathBuf::from(ledger_root);
    if !matches!(real_dir(&root), Ok(true)) {
        return Ok(Vec::new());
    }
    let surface = root.join("attempt-surfaces");
    if !matches!(real_dir(&surface), Ok(true)) {
        return Ok(Vec::new());
    }
    let dir = surface.join(run_digest);
    if !matches!(real_dir(&dir), Ok(true)) {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for (_, name) in SURFACE {
        let path = role_path(&dir, name)?;
        if let Some(bytes) = read_body(&path)? {
            files.push(((*name).to_string(), bytes));
        }
    }
    Ok(files)
}
