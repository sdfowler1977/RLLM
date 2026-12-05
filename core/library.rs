//! Loaded file library for the next execution.
//! The sealed experience log stays the audit trail. This directory is the
//! view the next execution opens: a stream prefix is retained, later entries
//! are forgotten, and the index is rebuilt from the directories that remain.
//! Cue, lesson, and evidence are measured from this run. No model call writes them.
use super::*;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use crate::host_fs::OpenOptionsExt;

const NOFOLLOW: i32 = 131072;
const CLOEXEC: i32 = 524288;
const READ_MAX: u64 = 4 * 1024 * 1024;

pub(crate) struct LoadedFile {
    pub path: String,
    pub digest: String,
    pub bytes: Vec<u8>,
}

pub(crate) fn has_support(cue: &str, lesson: &str, evidence: &str) -> bool {
    !cue.is_empty() && !lesson.is_empty() && !evidence.is_empty()
}

pub(crate) fn store_supported(root: &str, task: &str, composition: &str, run: &Json) -> Result<()> {
    let Some((cue, lesson, evidence)) = support_fields(run) else {
        return Ok(());
    };
    if !has_support(&cue, &lesson, &evidence) {
        return Ok(());
    }
    let key = crate::rrsi::digest(task.as_bytes());
    if !is_key(&key) {
        return Err("library entry key is not a digest".into());
    }
    let dir = library_dir(root)?;
    let entry = ensure_entry(&dir, &key)?;
    write_exact(&entry.join("composition"), composition.as_bytes())?;
    let body = format!("cue\n{cue}\nlesson\n{lesson}\nevidence\n{evidence}");
    write_exact(&entry.join("lesson"), body.as_bytes())?;
    let mut order = read_order(&dir);
    if !order.iter().any(|item| item == &key) {
        order.push(key);
    }
    write_order(&dir, &order)?;
    rebuild_index(root)
}

pub(crate) fn retain(root: &str, keys: &[String]) -> Result<()> {
    let dir = library_dir(root)?;
    let keep = kept_keys(keys);
    for key in entry_keys(&dir) {
        if !keep.iter().any(|item| item == &key) {
            remove_tree(&dir.join(&key))?;
        }
    }
    let mut order = Vec::new();
    for key in keep {
        if real_dir(&dir.join(&key)) && !order.iter().any(|item| item == &key) {
            order.push(key);
        }
    }
    write_order(&dir, &order)?;
    rebuild_index(root)
}

pub(crate) fn forget(root: &str, keys: &[String]) -> Result<()> {
    let Some(dir) = library_dir_if_present(root)? else {
        return Ok(());
    };
    for key in keys {
        if !is_key(key) {
            continue;
        }
        let path = dir.join(key);
        if fs::symlink_metadata(&path).is_err() {
            continue;
        }
        remove_tree(&path)?;
    }
    rebuild_index(root)
}

pub(crate) fn rebuild_index(root: &str) -> Result<()> {
    let dir = library_dir(root)?;
    let mut order = read_order(&dir);
    order.retain(|key| real_dir(&dir.join(key)));
    let mut extras: Vec<String> = entry_keys(&dir)
        .into_iter()
        .filter(|key| !order.iter().any(|item| item == key))
        .collect();
    extras.sort();
    order.extend(extras);
    write_order(&dir, &order)?;
    write_index(&dir, &order)
}

pub(crate) fn load_for_next(root: &str, task: &str) -> Result<Vec<LoadedFile>> {
    if !root_ready(root) {
        return Ok(Vec::new());
    }
    let key = crate::rrsi::digest(task.as_bytes());
    let dir = library_dir(root)?;
    let order = read_order(&dir);
    let prefix = if let Some(index) = order.iter().position(|item| item == &key) {
        order[..index].to_vec()
    } else {
        // An unknown id is not an entry. Removing it changes nothing,
        // then the whole stored stream is the prefix.
        forget(root, &[key])?;
        read_order(&library_dir(root)?)
    };
    retain(root, &prefix)?;
    rebuild_index(root)?;
    let dir = library_dir(root)?;
    let index_path = dir.join("index.txt");
    if !real_file(&index_path) {
        return Ok(Vec::new());
    }
    let order = read_order(&dir);
    if !order.iter().any(|item| real_file(&dir.join(item).join("lesson"))) {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for key in &order {
        let entry = dir.join(key);
        for name in ["composition", "lesson"] {
            push_file(&mut files, &entry.join(name));
        }
    }
    push_file(&mut files, &index_path);
    Ok(files)
}

pub(crate) fn index_path(root: &str) -> String {
    Path::new(root).join("file-library").join("index.txt").to_string_lossy().into_owned()
}

pub(crate) fn files_json(files: &[LoadedFile]) -> Json {
    Arr(files.iter().map(|file| {
        let text = String::from_utf8_lossy(&file.bytes).into_owned();
        obj(vec![
            ("path", s(&file.path)),
            ("digest", s(&file.digest)),
            ("bytes", s(&text)),
        ])
    }).collect())
}

pub(crate) fn prompt_section(root: &str, files: &[LoadedFile]) -> String {
    let mut out = format!(
        "\nLOADED FILES\nIndex: {}\nOpen the files named by the index.\n",
        index_path(root)
    );
    for file in files {
        let text = String::from_utf8_lossy(&file.bytes);
        out.push_str(&format!("file {} digest {}\n", file.path, file.digest));
        out.push_str(&text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn support_fields(run: &Json) -> Option<(String, String, String)> {
    if let Some(fields) = edit_fields(run) {
        return Some(fields);
    }
    let cue = text_of(run, "deliverable");
    let lesson = text_of(run, "invariant");
    let evidence = text_of(run, "domain_scope");
    if cue.is_empty() || lesson.is_empty() || evidence.is_empty() {
        return None;
    }
    Some((cue, lesson, evidence))
}

fn edit_fields(run: &Json) -> Option<(String, String, String)> {
    let records = crate::rrsi::records_of(&text_of(run, "edit_ledger")).ok()?;
    let row = records.iter().rev().find(|row| {
        text_of(row, "verdict") == "accepted"
            && gain_of(row).is_some_and(|gain| gain > 0)
            && !text_of(row, "component").is_empty()
            && !text_of(row, "hypothesis").is_empty()
            && !text_of(row, "diff_digest").is_empty()
    })?;
    let before = num_text(row, "score_before");
    let after = num_text(row, "score_after");
    let gain = gain_of(row)?;
    if before.is_empty() || after.is_empty() {
        return None;
    }
    let cue = format!("{}\n{}", text_of(row, "component"), text_of(row, "hypothesis"));
    let lesson = format!("score_before {before}\nscore_after {after}");
    let evidence = format!("diff {}\ngain {gain}", text_of(row, "diff_digest"));
    if !has_support(&cue, &lesson, &evidence) {
        return None;
    }
    Some((cue, lesson, evidence))
}

fn gain_of(row: &Json) -> Option<i64> {
    let before = score_i64(row, "score_before")?;
    let after = score_i64(row, "score_after")?;
    after.checked_sub(before)
}

fn score_i64(row: &Json, key: &str) -> Option<i64> {
    match field(row, key) {
        Num(text) | Str(text) => text.parse().ok(),
        _ => None,
    }
}

fn num_text(row: &Json, key: &str) -> String {
    match field(row, key) {
        Num(text) | Str(text) => text.clone(),
        _ => String::new(),
    }
}

fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn text_of(value: &Json, key: &str) -> String {
    field(value, key).text().unwrap_or("").to_string()
}

fn is_key(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn kept_keys(keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        if is_key(key) && !out.iter().any(|item| item == key) {
            out.push(key.clone());
        }
    }
    out
}

fn root_ready(root: &str) -> bool {
    if root.is_empty() || root.len() > 1024 || root.contains('\0') {
        return false;
    }
    match fs::symlink_metadata(root) {
        Ok(meta) => meta.is_dir() && !meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

fn library_dir(root: &str) -> Result<PathBuf> {
    if !root_ready(root) {
        return Err("ledger root must be a real directory".into());
    }
    let dir = PathBuf::from(root).join("file-library");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("file library must be a real directory".into())
        }
        Ok(_) => Ok(dir),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|error| error.to_string())?;
            Ok(dir)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn library_dir_if_present(root: &str) -> Result<Option<PathBuf>> {
    if !root_ready(root) {
        return Ok(None);
    }
    let dir = PathBuf::from(root).join("file-library");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("file library must be a real directory".into())
        }
        Ok(_) => Ok(Some(dir)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn ensure_entry(dir: &Path, key: &str) -> Result<PathBuf> {
    let path = dir.join(key);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("library entry must be a real directory".into())
        }
        Ok(_) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&path).map_err(|error| error.to_string())?;
            Ok(path)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
}

fn real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
}

fn entry_keys(dir: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    let Ok(read) = fs::read_dir(dir) else {
        return keys;
    };
    for item in read.flatten() {
        let Some(name) = item.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if is_key(&name) && real_dir(&dir.join(&name)) {
            keys.push(name);
        }
    }
    keys
}

fn read_order(dir: &Path) -> Vec<String> {
    let path = dir.join("order.txt");
    let Some(bytes) = read_capped(&path) else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut order = Vec::new();
    for line in text.lines() {
        if is_key(line) && !order.iter().any(|item| item == line) {
            order.push(line.to_string());
        }
    }
    order
}

fn write_order(dir: &Path, order: &[String]) -> Result<()> {
    let mut body = String::new();
    for key in order {
        body.push_str(key);
        body.push('\n');
    }
    write_exact(&dir.join("order.txt"), body.as_bytes())
}

fn write_index(dir: &Path, order: &[String]) -> Result<()> {
    let mut body = String::from("Open the files named by this index.\n");
    for key in order {
        let entry = dir.join(key);
        body.push_str("entry ");
        body.push_str(key);
        body.push('\n');
        body.push_str("composition ");
        body.push_str(&entry.join("composition").to_string_lossy());
        body.push('\n');
        body.push_str("lesson ");
        body.push_str(&entry.join("lesson").to_string_lossy());
        body.push('\n');
    }
    write_exact(&dir.join("index.txt"), body.as_bytes())
}

fn push_file(files: &mut Vec<LoadedFile>, path: &Path) {
    let Some(bytes) = read_capped(path) else {
        return;
    };
    files.push(LoadedFile {
        path: path.to_string_lossy().into_owned(),
        digest: crate::rrsi::digest(&bytes),
        bytes,
    });
}

fn read_capped(path: &Path) -> Option<Vec<u8>> {
    if !real_file(path) {
        return None;
    }
    let mut file = OpenOptions::new().read(true).custom_flags(NOFOLLOW | CLOEXEC).open(path).ok()?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file).take(READ_MAX).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

fn write_exact(path: &Path, bytes: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs::remove_file(path).map_err(|error| error.to_string())?;
        }
        Ok(meta) if !meta.is_file() => return Err("library file must be a regular file".into()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|error| error.to_string())
}

fn remove_tree(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    if meta.file_type().is_symlink() {
        return fs::remove_file(path).or_else(|_| fs::remove_dir(path)).map_err(|error| error.to_string());
    }
    if meta.is_dir() {
        let entries = fs::read_dir(path).map_err(|error| error.to_string())?;
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            remove_tree(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|error| error.to_string())
    } else {
        fs::remove_file(path).map_err(|error| error.to_string())
    }
}
