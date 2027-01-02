//! Build capture operations that use the live computer session.
//!
//! Consent records belong to one computer and live for the lifetime of this
//! service process. A tool reports success only after its operation has
//! actually been carried out.

#![allow(dead_code)]

use crate::{field, obj, s, Json, Result};
use crate::Json::*;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "build_capture/remote.rs"]
mod remote;
#[path = "build_capture/task.rs"]
mod task;

pub const TOOLS: &[&str] = &[
    "check_build_task",
    "close_build_computer",
    "start_build_capture",
    "stop_build_capture",
    "mark_build_checkpoint",
    "measure_build_task",
    "record_build_consent",
    "export_build_environment",
];

fn consent_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn capture_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Use the same record root as the MCP service when resolving a live computer.
fn data_root() -> PathBuf {
    remote::root_path()
}

fn safe_computer_id(computer_id: &str) -> bool {
    !computer_id.is_empty()
        && computer_id.len() <= 128
        && computer_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn capture_directory(root: &Path, computer_id: &str) -> Result<PathBuf> {
    if !safe_computer_id(computer_id) {
        return Err("A computer's id cannot name its capture records.".into());
    }
    Ok(root.join("build-captures").join(computer_id))
}

/// Create each path component without following a link. Capture data may
/// contain a user's saved files, so an existing link in the selected data
/// root must never redirect an output.
fn ensure_plain_directory(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("The current directory is unavailable: {error}."))?
            .join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return Err("The capture data path contains a parent traversal.".into()),
            Component::Normal(name) => current.push(name),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return Err(format!("The capture path {} is not a plain folder.", current.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|create| {
                    format!("The capture folder {} could not be created: {create}.", current.display())
                })?;
            }
            Err(error) => return Err(format!("The capture path {} could not be checked: {error}.", current.display())),
        }
    }
    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("The capture file has no parent folder.")?;
    ensure_plain_directory(parent)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path).map_err(|error| {
        format!("The capture file {} could not be created: {error}.", path.display())
    })?;
    file.write_all(bytes).map_err(|error| {
        format!("The capture file {} could not be written: {error}.", path.display())
    })?;
    file.sync_all().map_err(|error| {
        format!("The capture file {} could not be completed: {error}.", path.display())
    })
}

fn write_capture_record(directory: &Path, state: &Json) -> Result<()> {
    ensure_plain_directory(directory)?;
    let path = directory.join("capture.json");
    let bytes = format!("{}\n", state.string());
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err("The capture record is not a plain file.".into());
            }
            fs::write(&path, bytes).map_err(|error| {
                format!("The capture record {} could not be written: {error}.", path.display())
            })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => write_new_file(&path, bytes.as_bytes()),
        Err(_) => fs::write(&path, bytes).map_err(|error| {
            format!("The capture record {} could not be written: {error}.", path.display())
        }),
    }
}

fn read_capture_record(root: &Path, computer_id: &str) -> Result<(PathBuf, Json)> {
    let directory = capture_directory(root, computer_id)?;
    let path = directory.join("capture.json");
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        format!("No capture record is available for this computer: {error}.")
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("The capture record is not a plain file.".into());
    }
    let text = fs::read_to_string(&path).map_err(|error| {
        format!("The capture record {} could not be read: {error}.", path.display())
    })?;
    let state = crate::parse(&text).map_err(|_| "The capture record is invalid JSON.".to_owned())?;
    if field(&state, "computer_id")? != computer_id {
        return Err("The capture record belongs to a different computer.".into());
    }
    Ok((directory, state))
}

fn capture_run_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let ticks = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!("{:032x}-{:08x}-{:08x}", ticks, std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

fn array_of_text(value: Option<&Json>, key: &str, limit: usize, item_limit: usize) -> Result<Vec<String>> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let items = value.array()?;
    if items.len() > limit {
        return Err(format!("{key} may contain at most {limit} entries."));
    }
    items.iter().map(|item| {
        let text = item.text()?;
        if text.is_empty() || text.len() > item_limit || text.contains('\0') {
            return Err(format!("Every {key} entry must be a non-empty string of at most {item_limit} characters."));
        }
        Ok(text.to_owned())
    }).collect()
}

fn normalized_state_paths(args: &Json) -> Result<Vec<String>> {
    let paths = array_of_text(args.get("state_paths").ok(), "state_paths", 16, 4096)?;
    for path in &paths {
        if path.starts_with('/') {
            if path.split('/').any(|part| part == "..") {
                return Err("state_paths must stay beneath the computer user's home.".into());
            }
        } else {
            let relative = path.strip_prefix("~/").unwrap_or(path);
            if relative.split('/').any(|part| part == ".." || part.is_empty()) {
                return Err("state_paths must stay beneath the computer user's home.".into());
            }
        }
    }
    Ok(paths)
}

/// Take the same fair turn used by UI actions before a capture operation reads
/// or changes the live app. The remote session's confirming screenshot is
/// taken under that turn as well.
fn take_live_computer_turn(args: &Json) -> Result<(String, crate::build_computer::ComputerTurn)> {
    let computer_id = field(args, "computer_id")?.to_owned();
    let root = data_root();
    let turn = crate::build_computer::take_computer_turn(&root, &computer_id, &|| false)?;
    Ok((computer_id, turn))
}

fn open_computer_in_turn(
    root: &Path,
    computer_id: &str,
    turn: &crate::build_computer::ComputerTurn,
) -> Result<remote::Computer> {
    let confirm = |root: &Path, id: &str| {
        let probe = obj(vec![
            ("computer_id", s(id)),
            ("action", s("screenshot")),
        ]);
        let _ = crate::build_computer::act_on_in_turn(root, &probe, &|| false, turn)?;
        Ok(())
    };
    remote::Computer::open(root, computer_id, turn.cancellation(), &confirm)
}

/// Current UTC time in the ISO form used by consent records.
fn timestamp() -> Result<String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("The system clock is before the Unix epoch: {error}."))?;
    let days = (elapsed.as_secs() / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era
        - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    let seconds = elapsed.as_secs() % 86_400;
    let hour = seconds / 3_600;
    let minute = seconds % 3_600 / 60;
    let second = seconds % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        elapsed.subsec_millis()
    ))
}

fn record_consent(args: &Json) -> Result<Json> {
    let (computer_id, _turn) = take_live_computer_turn(args)?;
    let kind = field(args, "kind")?;
    let subject = field(args, "subject")?;
    let words = field(args, "words")?;
    if !matches!(kind, "licence" | "seed_sign_in") {
        return Err("kind must be licence or seed_sign_in.".into());
    }
    if subject.is_empty() {
        return Err("subject must not be empty.".into());
    }
    if subject.encode_utf16().count() > 500 {
        return Err("subject must contain at most 500 characters.".into());
    }
    if words.is_empty() || words.encode_utf16().count() > 2000 {
        return Err("words must contain from 1 through 2000 characters.".into());
    }
    let url = match field(args, "url") {
        Ok(url) => {
            validate_consent_url(url)?;
            Some(url)
        }
        Err(_) => None,
    };
    let recorded_at = timestamp()?;

    let mut fields = vec![
        ("kind", s(kind)),
        ("subject", s(subject)),
        ("words", s(words)),
        ("recorded_at", s(&recorded_at)),
        ("source", s("relayed")),
    ];
    if let Some(url) = url {
        fields.push(("url", s(url)));
    }
    let consent = obj(fields);
    let _guard = consent_write_lock()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let root = data_root();
    let directory = consent_directory(&root, &computer_id)?;
    ensure_plain_directory(&directory)?;
    let consents = read_consents(&directory)?;
    let mut ordinal = consents.len() + 1;
    let _path = loop {
        let path = directory.join(format!("{ordinal:08}.json"));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                use std::io::Write;
                file.write_all(consent.string().as_bytes()).map_err(|error| {
                    format!("The consent record {} could not be written: {error}.", path.display())
                })?;
                file.write_all(b"\n").map_err(|error| {
                    format!("The consent record {} could not be completed: {error}.", path.display())
                })?;
                break path;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => ordinal += 1,
            Err(error) => {
                return Err(format!("The consent record {} could not be created: {error}.", path.display()));
            }
        }
    };
    let count = read_consents(&directory)?.len();
    Ok(obj(vec![
        ("computer_id", s(&computer_id)),
        ("consent", consent),
        ("consents", Num(count.to_string())),
    ]))
}

fn consent_directory(root: &std::path::Path, computer_id: &str) -> Result<PathBuf> {
    if computer_id.is_empty()
        || computer_id.len() > 128
        || !computer_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("A computer's id cannot name its consent records.".into());
    }
    Ok(root.join("build-captures").join(computer_id).join("consents"))
}

fn read_consents(directory: &std::path::Path) -> Result<Vec<Json>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("The consent folder {} could not be read: {error}.", directory.display())),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("The consent folder {} could not be read: {error}.", directory.display()))?;
        let path = entry.path();
        if !path.extension().is_some_and(|extension| extension == "json") {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            format!("The consent record {} could not be checked: {error}.", path.display())
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(format!("The consent record {} is not a plain file.", path.display()));
        }
        paths.push(path);
    }
    paths.sort();
    let mut records = Vec::with_capacity(paths.len());
    for path in paths {
        let text = std::fs::read_to_string(&path).map_err(|error| {
            format!("The consent record {} could not be read: {error}.", path.display())
        })?;
        records.push(crate::parse(&text).map_err(|_| {
            format!("The consent record {} is invalid JSON.", path.display())
        })?);
    }
    Ok(records)
}

fn validate_consent_url(url: &str) -> Result<()> {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return Err("url must be an HTTP or HTTPS URL.".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains([' ', '\t', '\r', '\n', '\0'])
        || url.contains(['\r', '\n', '\0'])
    {
        return Err("url must be a valid HTTP or HTTPS URL.".into());
    }
    Ok(())
}

const MAX_CAPTURE_FILES: usize = 4096;
const MAX_CAPTURE_BYTES: usize = 128 * 1024 * 1024;
const MAX_RETAINED_FILES_IN_RESULT: usize = 10;
const DATA_OBJECTS: &str = "urn:agentenv:data-objects/v1";

fn checkpoint_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
        && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit())
        && !matches!(name, "baseline" | "stop" | "time-limit" | "exit")
}

fn text_array(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(|value| value.array().ok())
        .map(|values| values.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect())
        .unwrap_or_default()
}

fn reader_view_format(reader: &Json) -> &'static str {
    if field(reader, "output").ok() == Some("lines") { "text" } else { "json" }
}

fn set_field(value: &mut Json, key: &str, replacement: Json) -> Result<()> {
    match value {
        Obj(fields) => {
            fields.insert(key.to_owned(), replacement);
            Ok(())
        }
        _ => Err("The capture record is not a JSON object.".into()),
    }
}

fn elapsed_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default()
}

fn remote_capture_root(run_id: &str) -> String {
    format!(".cache/rea-build-capture/{run_id}")
}

fn write_remote_files(computer: &remote::Computer, files: BTreeMap<String, Vec<u8>>) -> Result<()> {
    const BATCH_LIMIT: usize = 4 * 1024 * 1024;
    let mut batch = BTreeMap::new();
    let mut bytes = 0usize;
    for (path, content) in files {
        if content.len() > BATCH_LIMIT {
            return Err(format!("Captured file {path} exceeds the 4 MiB transfer batch limit."));
        }
        if !batch.is_empty() && bytes.saturating_add(content.len()) > BATCH_LIMIT {
            computer.write_home_files(&batch)?;
            batch.clear();
            bytes = 0;
        }
        bytes += content.len();
        batch.insert(path, content);
    }
    if !batch.is_empty() {
        computer.write_home_files(&batch)?;
    }
    Ok(())
}

fn home_files_from_parts(parts: &[Json]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for part in parts {
        if field(part, "kind").ok() != Some("file") {
            continue;
        }
        let (Ok(file), Ok(metadata)) = (part.get("file"), part.get("metadata")) else { continue };
        let (Ok(path), Ok(encoded)) = (
            metadata.get(DATA_OBJECTS).and_then(|value| field(value, "path")),
            field(file, "bytes"),
        ) else { continue };
        let Some(path) = path.strip_prefix("~/").or_else(|| (!path.starts_with('/')).then_some(path)) else {
            continue;
        };
        let path = path.to_owned();
        if path.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
            continue;
        }
        files.insert(path, remote::base64_decode(encoded)?);
    }
    Ok(files)
}

fn previous_file_index(checkpoints: &[Json]) -> BTreeMap<String, String> {
    checkpoints
        .last()
        .and_then(|checkpoint| checkpoint.get("files").ok())
        .and_then(|files| files.array().ok())
        .map(|files| {
            files.iter().filter_map(|file| {
                Some((field(file, "path").ok()?.to_owned(), field(file, "sha256").ok()?.to_owned()))
            }).collect()
        })
        .unwrap_or_default()
}

fn take_checkpoint(
    computer_id: &str,
    computer: &remote::Computer,
    directory: &Path,
    mut state: Json,
    name: &str,
    turn: &crate::build_computer::ComputerTurn,
) -> Result<(Json, Json)> {
    if !checkpoint_name_ok(name) {
        return Err("name must start with a lowercase letter or digit, contain only lowercase letters, digits, dot, dash or underscore, and not be reserved.".into());
    }
    let checkpoints = state.get("checkpoints")?.array()?.clone();
    if checkpoints.iter().any(|checkpoint| field(checkpoint, "name").ok() == Some(name)) {
        return Err(format!("A checkpoint named {name} was already taken; use a new name."));
    }
    let run_id = field(&state, "run_id")?;
    let roots = text_array(state.get("state_paths").ok());
    let listed = if roots.is_empty() {
        Vec::new()
    } else {
        computer.list_home_files(&roots, MAX_CAPTURE_FILES)?
    };
    if listed.len() > MAX_CAPTURE_FILES {
        return Err(format!("The selected state paths contain more than {MAX_CAPTURE_FILES} files."));
    }
    let mut files = BTreeMap::new();
    for batch in listed.chunks(32) {
        let requested = batch.to_vec();
        let fetched = computer.read_home_files(&requested)?;
        for path in batch {
            let content = fetched.get(path).ok_or_else(|| {
                format!("The selected state file {path} changed or disappeared while the checkpoint was read.")
            })?;
            files.insert(path.clone(), content.clone());
        }
    }
    let (parts, views) = computer.app_state()?;
    for (path, content) in home_files_from_parts(&parts)? {
        files.entry(path).or_insert(content);
    }
    let retained_bytes = files.values().try_fold(0usize, |total, bytes| total.checked_add(bytes.len()))
        .ok_or("The checkpoint's byte count overflowed.")?;
    if retained_bytes > MAX_CAPTURE_BYTES {
        return Err(format!("The checkpoint holds more than {} MiB of selected state.", MAX_CAPTURE_BYTES / (1024 * 1024)));
    }
    let previous = previous_file_index(&checkpoints);
    let mut index = Vec::with_capacity(files.len());
    let mut changed = Vec::new();
    let mut remote_files = BTreeMap::new();
    for (path, content) in &files {
        let digest = remote::sha256_hex(content);
        if previous.get(path) != Some(&digest) {
            changed.push(path.clone());
        }
        index.push(obj(vec![
            ("path", s(path)),
            ("sha256", s(&digest)),
            ("bytes", Num(content.len().to_string())),
        ]));
        remote_files.insert(
            format!("{}/checkpoints/{name}/files/{path}", remote_capture_root(run_id)),
            content.clone(),
        );
    }
    for path in previous.keys() {
        if !files.contains_key(path) {
            changed.push(path.clone());
        }
    }
    changed.sort();
    let views_json = Json::Obj(views.clone()).string().into_bytes();
    remote_files.insert(
        format!("{}/checkpoints/{name}/views.json", remote_capture_root(run_id)),
        views_json,
    );
    write_remote_files(computer, remote_files)?;

    let screenshot_args = obj(vec![
        ("computer_id", s(computer_id)),
        ("action", s("screenshot")),
        ("format", s("jpeg")),
        ("quality", Num("70".into())),
    ]);
    let screen_folder = field(&state, "capture_folder").unwrap_or(run_id);
    let screenshot_saved = match crate::build_computer::act_on_in_turn(&data_root(), &screenshot_args, &|| false, turn) {
        Ok(screenshot) => save_screenshot(computer, screen_folder, name, &screenshot.content).unwrap_or(false),
        Err(_) => false,
    };
    let started_ms = match state.get("started_ms") {
        Ok(Num(value)) => value.parse::<u128>().unwrap_or_else(|_| elapsed_ms()),
        _ => elapsed_ms(),
    };
    let changed_count = changed.len();
    let checkpoint = obj(vec![
        ("name", s(name)),
        ("trigger", s("manual")),
        ("at_ms", Num(elapsed_ms().saturating_sub(started_ms).to_string())),
        ("entries", Num(files.len().to_string())),
        ("changes", Num(changed_count.to_string())),
        ("retained_files", Num(files.len().to_string())),
        ("retained_bytes", Num(retained_bytes.to_string())),
        ("changed_files", Arr(changed.iter().take(MAX_RETAINED_FILES_IN_RESULT).map(|path| s(path)).collect())),
        ("more_changed_files", Num(changed_count.saturating_sub(MAX_RETAINED_FILES_IN_RESULT).to_string())),
        ("files", Arr(index)),
        ("views", Obj(views)),
        ("screenshot_saved", Bool(screenshot_saved)),
    ]);
    let mut next_checkpoints = checkpoints;
    next_checkpoints.push(checkpoint.clone());
    set_field(&mut state, "checkpoints", Arr(next_checkpoints))?;
    set_field(&mut state, "updated_ms", Num(elapsed_ms().to_string()))?;
    write_capture_record(directory, &state)?;
    Ok((state, checkpoint))
}

fn capture_event(answer: &Json) -> Result<Json> {
    let line = field(answer, "line")?;
    let envelope = crate::parse(line).map_err(|_| "The capture returned an invalid progress event.".to_owned())?;
    envelope
        .get("rea_progress")?
        .get("event")
        .cloned()
        .map_err(|_| "The capture progress line has no event.".into())
}

fn save_screenshot(
    computer: &remote::Computer,
    capture_folder: &str,
    name: &str,
    content: &[Json],
) -> Result<bool> {
    let image = content.iter().find_map(|block| {
        if field(block, "type").ok() != Some("image") { return None }
        field(block, "data").ok().map(str::to_owned)
    });
    let Some(image) = image else { return Ok(false) };
    let bytes = remote::base64_decode(&image)?;
    let mut files = BTreeMap::new();
    files.insert(format!("{capture_folder}/screens/{name}.jpg"), bytes);
    write_remote_files(computer, files)?;
    Ok(true)
}

fn run_rea(
    computer: &remote::Computer,
    argv: &[String],
    stdout: &str,
    files: &BTreeMap<String, String>,
    timeout_s: u64,
) -> Result<Json> {
    let file_values = files.iter().map(|(path, content)| (path.clone(), s(content))).collect();
    computer.controller("run", obj(vec![
        ("work", s(".rea-build")),
        ("argv", Arr(argv.iter().map(|argument| s(argument)).collect())),
        ("stdout", s(stdout)),
        ("files", Obj(file_values)),
        ("timeout_s", Num(timeout_s.to_string())),
    ]), timeout_s.saturating_add(60))
}

fn run_output_file(computer: &remote::Computer, path: &str, answer: &Json) -> Result<Json> {
    if matches!(answer.get("timed_out"), Ok(Bool(true))) {
        return Err(format!("REA command writing {path} timed out."));
    }
    if !matches!(answer.get("exit_code"), Ok(Num(code)) if code == "0") {
        return Err(format!("REA command writing {path} failed: {}", computer.redacted(field(answer, "stderr").unwrap_or("no exit status"))));
    }
    run_output_file_any(computer, path, answer)
}

fn run_output_file_any(computer: &remote::Computer, path: &str, answer: &Json) -> Result<Json> {
    if matches!(answer.get("timed_out"), Ok(Bool(true))) {
        return Err(format!("REA command writing {path} timed out."));
    }
    let files = computer.read_home_files(&[path.to_owned()])?;
    let content = files.get(path).ok_or_else(|| format!("The computer did not return {path}."))?;
    let text = std::str::from_utf8(content).map_err(|_| format!("REA output {path} is not UTF-8 JSON."))?;
    crate::parse(text).map_err(|_| format!("REA output {path} is invalid JSON."))
}

const MAX_EXPORTED_BUNDLE_BYTES: usize = 1024 * 1024 * 1024;
const EXPORT_FETCH_BATCH_BYTES: usize = 4 * 1024 * 1024;

fn remote_folder_listing(computer: &remote::Computer, folder: &str) -> Result<Json> {
    let listing_path = format!("{folder}.listing.json");
    let _answer = computer.controller("list", obj(vec![
        ("root", s(folder)),
        ("output", s(&listing_path)),
    ]), 360)?;
    let files = computer.read_home_files(&[listing_path.clone()])?;
    let bytes = files.get(&listing_path).ok_or_else(|| format!("The computer did not return the file listing for {folder}."))?;
    crate::parse(std::str::from_utf8(bytes).map_err(|_| "The computer's bundle file listing is not UTF-8 JSON.")?)
        .map_err(|_| "The computer's bundle file listing is invalid JSON.".into())
}

fn fetch_remote_folder(computer: &remote::Computer, folder: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    let listing = remote_folder_listing(computer, folder)?;
    let skipped = listing.get("skipped")?.array()?;
    if !skipped.is_empty() {
        let names = skipped.iter().take(8).filter_map(|entry| entry.text().ok()).collect::<Vec<_>>().join(", ");
        return Err(format!("The exported folder contains symbolic links or non-files ({names}); it was not copied."));
    }
    let entries = listing.get("files")?.array()?;
    let mut total = 0usize;
    let mut files = BTreeMap::new();
    let mut batch = Vec::new();
    let mut batch_bytes = 0usize;
    let fetch_batch = |batch: &[(String, usize, String)], files: &mut BTreeMap<String, Vec<u8>>| -> Result<()> {
        if batch.is_empty() { return Ok(()) }
        let requested = batch.iter().map(|(path, _, _)| path.clone()).collect::<Vec<_>>();
        let received = computer.read_home_files(&requested)?;
        for (remote_path, expected_bytes, expected_digest) in batch {
            let content = received.get(remote_path).ok_or_else(|| format!("The exported file {remote_path} was missing from the computer's answer."))?;
            if content.len() != *expected_bytes || remote::sha256_hex(content) != *expected_digest {
                return Err(format!("The exported file {remote_path} differed from its size or SHA-256 listing."));
            }
            let prefix = format!("{folder}/");
            let relative = remote_path.strip_prefix(&prefix).ok_or_else(|| format!("The exported file {remote_path} is outside its bundle folder."))?;
            if relative.is_empty() || relative.starts_with('/') || relative.contains(['\\', '\0'])
                || relative.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(format!("The exported file path {remote_path} is not contained in the bundle."));
            }
            files.insert(relative.to_owned(), content.clone());
        }
        Ok(())
    };
    for entry in entries {
        let path = field(entry, "path")?.to_owned();
        let size = match entry.get("size")? {
            Num(value) => value.parse::<usize>().map_err(|_| "The bundle listing has an invalid file size.")?,
            _ => return Err("The bundle listing has an invalid file size.".into()),
        };
        let digest = field(entry, "sha256")?.to_owned();
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
            return Err("The bundle listing has an invalid SHA-256 value.".into());
        }
        total = total.checked_add(size).ok_or("The exported bundle size overflowed.")?;
        if total > MAX_EXPORTED_BUNDLE_BYTES {
            return Err("The exported bundle exceeds the 1 GiB transfer limit.".into());
        }
        if !batch.is_empty() && batch_bytes.saturating_add(size) > EXPORT_FETCH_BATCH_BYTES {
            fetch_batch(&batch, &mut files)?;
            batch.clear();
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(size);
        batch.push((path, size, digest));
    }
    fetch_batch(&batch, &mut files)?;
    Ok(files)
}

fn write_export_tree(directory: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<(usize, usize)> {
    let parent = directory.parent().ok_or("The export folder has no parent folder.")?;
    ensure_plain_directory(parent)?;
    let (staging, backup) = create_export_staging_tree(parent)?;
    let write_result = (|| -> Result<(usize, usize)> {
        let mut bytes_written = 0usize;
        let mut files_written = 0usize;
        for (relative, content) in files {
            if relative.is_empty() || relative.starts_with('/') || relative.contains(['\\', '\0'])
                || relative.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(format!("The bundle file {relative:?} is not a contained relative path."));
            }
            let path = relative.split('/').fold(staging.clone(), |path, part| path.join(part));
            write_new_file(&path, content)?;
            files_written += 1;
            bytes_written = bytes_written.checked_add(content.len()).ok_or("The bundle byte count overflowed.")?;
        }
        Ok((files_written, bytes_written))
    })();
    let counts = match write_result {
        Ok(counts) => counts,
        Err(error) => return Err(with_export_cleanup(error, &staging)),
    };

    let had_empty_directory = match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            let mut entries = fs::read_dir(directory).map_err(|error| with_export_cleanup(
                format!("The export folder {} could not be read before publication: {error}.", directory.display()),
                &staging,
            ))?;
            if entries.next().is_some() {
                return Err(with_export_cleanup(
                    format!("The export folder {} must be new or empty.", directory.display()),
                    &staging,
                ));
            }
            true
        }
        Ok(_) => return Err(with_export_cleanup(
            format!("The export path {} is not a plain folder.", directory.display()),
            &staging,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(with_export_cleanup(
            format!("The export path {} could not be checked before publication: {error}.", directory.display()),
            &staging,
        )),
    };

    if had_empty_directory {
        if let Err(error) = fs::rename(directory, &backup) {
            return Err(with_export_cleanup(
                format!("The empty export folder {} could not be moved aside for publication: {error}.", directory.display()),
                &staging,
            ));
        }
    }
    if let Err(error) = fs::rename(&staging, directory) {
        let restore = if had_empty_directory {
            fs::rename(&backup, directory).err()
        } else {
            None
        };
        let detail = match restore {
            Some(restore_error) => format!("The export tree could not be published ({error}) and the original empty folder could not be restored ({restore_error}); it remains at {}.", backup.display()),
            None => format!("The export tree could not be published: {error}."),
        };
        return Err(with_export_cleanup(detail, &staging));
    }
    if had_empty_directory {
        if let Err(error) = fs::remove_dir(&backup) {
            let rollback_staging = create_unused_export_sibling(parent, "rollback")?;
            let moved_publish = fs::rename(directory, &rollback_staging);
            let restored = if moved_publish.is_ok() {
                fs::rename(&backup, directory).is_ok()
            } else {
                false
            };
            if restored {
                return Err(with_export_cleanup(
                    format!("The export could not finish removing the prior empty output folder: {error}. The original folder was restored and the bundle was not published."),
                    &rollback_staging,
                ));
            }
            let published_at = if moved_publish.is_ok() { rollback_staging.display().to_string() } else { directory.display().to_string() };
            return Err(format!("The bundle was written to {published_at}, but publication rollback could not restore the prior empty folder: {error}. The prior folder remains at {}.", backup.display()));
        }
    }
    Ok(counts)
}

static EXPORT_TREE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn export_sibling(parent: &Path, role: &str) -> PathBuf {
    let sequence = EXPORT_TREE_SEQUENCE.fetch_add(1, Ordering::SeqCst);
    parent.join(format!(".rea-export-{role}-{}-{sequence}", std::process::id()))
}

fn create_export_staging_tree(parent: &Path) -> Result<(PathBuf, PathBuf)> {
    for _ in 0..128 {
        let staging = export_sibling(parent, "partial");
        match fs::create_dir(&staging) {
            Ok(()) => {
                let backup = match create_unused_export_sibling(parent, "previous") {
                    Ok(path) => path,
                    Err(error) => return Err(with_export_cleanup(error, &staging)),
                };
                return Ok((staging, backup));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("The unpublished export tree {} could not be created: {error}.", staging.display())),
        }
    }
    Err("REA could not choose a unique staging folder for the export.".into())
}

fn create_unused_export_sibling(parent: &Path, role: &str) -> Result<PathBuf> {
    for _ in 0..128 {
        let candidate = export_sibling(parent, role);
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(error) => return Err(format!("The export staging path {} could not be checked: {error}.", candidate.display())),
        }
    }
    Err("REA could not choose a unique rollback folder for the export.".into())
}

fn with_export_cleanup(error: String, staging: &Path) -> String {
    match remove_unpublished_export_tree(staging) {
        Ok(()) => error,
        Err(cleanup_error) => format!("{error} The unpublished partial export tree could not be removed: {cleanup_error}"),
    }
}

fn remove_unpublished_export_tree(staging: &Path) -> Result<()> {
    match fs::symlink_metadata(staging) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}.", staging.display())),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => fs::remove_dir_all(staging)
            .map_err(|error| format!("{}: {error}.", staging.display())),
        Ok(_) => Err(format!("{} is no longer a plain folder.", staging.display())),
    }
}

fn capture_summary(computer: &remote::Computer, capture_folder: &str) -> Result<Json> {
    let path = format!("{capture_folder}/capture.out");
    let files = computer.read_home_files(&[path.clone()])?;
    let bytes = files.get(&path).ok_or_else(|| format!("The computer did not return {path}."))?;
    let text = std::str::from_utf8(bytes).map_err(|_| format!("REA capture output {path} is not UTF-8 JSON."))?;
    let source = crate::parse(text).map_err(|_| format!("REA capture output {path} is invalid JSON."))?;
    let result = source.get("normalized_result").map_err(|_| "capture Evidence has no normalized_result".to_owned())?;
    let result_object = match result { Obj(object) => object, _ => return Err("capture Evidence has no normalized_result".into()) };
    fn member<'a>(object: &'a crate::JsonObject, key: &str) -> Option<&'a Json> {
        object.get(key)
    }
    let empty_application = crate::JsonObject::new();
    let empty_package = crate::JsonObject::new();
    let empty_state = crate::JsonObject::new();
    let empty_session = crate::JsonObject::new();
    let application = match member(result_object, "application") { Some(Obj(value)) => value, _ => &empty_application };
    let package = match member(application, "package") { Some(Obj(value)) => value, _ => &empty_package };
    let state = match member(result_object, "state") { Some(Obj(value)) => value, _ => &empty_state };
    let session = match member(result_object, "session") { Some(Obj(value)) => value, _ => &empty_session };
    let checkpoints_value = member(state, "checkpoints").cloned().unwrap_or_else(|| Arr(Vec::new()));
    let mut checkpoints = Vec::new();
    for checkpoint in checkpoints_value.array().map_err(|_| "capture Evidence checkpoints are not an array".to_owned())? {
        let object = match checkpoint { Obj(value) => value, _ => return Err("capture Evidence contains a malformed checkpoint".into()) };
        let changes = member(object, "changes").cloned().unwrap_or_else(|| Arr(Vec::new()));
        let retained = member(object, "retained").cloned().unwrap_or_else(|| Arr(Vec::new()));
        checkpoints.push(obj(vec![
            ("name", member(object, "name").cloned().unwrap_or(Null)),
            ("trigger", member(object, "trigger").cloned().unwrap_or(Null)),
            ("changes", Num(changes.array()?.len().to_string())),
            ("retained_files", Num(retained.array()?.len().to_string())),
        ]));
    }
    Ok(obj(vec![
        ("end_reason", member(session, "end_reason").cloned().unwrap_or(Null)),
        ("checkpoints", Arr(checkpoints)),
        ("package", obj(vec![
            ("kind", member(package, "kind").cloned().unwrap_or_else(|| s("unknown"))),
            ("name", member(package, "name").cloned().unwrap_or(Null)),
            ("version", member(package, "version").cloned().unwrap_or(Null)),
            ("sources", member(package, "sources").cloned().unwrap_or_else(|| Arr(Vec::new()))),
        ])),
        ("limitations", member(result_object, "limitations").cloned().unwrap_or_else(|| Arr(Vec::new()))),
    ]))
}

fn verify_remote_export_runtime(computer: &remote::Computer) -> Result<()> {
    let schema_path = ".rea-build/export-schema.json";
    let answer = computer.controller("run", obj(vec![
        ("work", s(".rea-build")),
        ("argv", Arr(vec![s("rea"), s("export-desktop-application"), s("--schema"), s("--json")])),
        ("stdout", s(&schema_path)),
        ("files", Obj(crate::JsonObject::new())),
        ("timeout_s", Num("30".into())),
    ]), 90)?;
    if !matches!(answer.get("exit_code"), Ok(Num(code)) if code == "0") {
        let stderr = field(&answer, "stderr").unwrap_or("the runtime did not return its export schema");
        return Err(format!("The build computer's REA exporter could not be checked: {}", computer.redacted(stderr)));
    }
    let bytes = computer.read_home_files(&[schema_path.to_owned()])?;
    let schema = bytes.get(schema_path).ok_or("The build computer did not return the exporter schema.")?;
    let schema = crate::parse(std::str::from_utf8(schema).map_err(|_| "The build computer's exporter schema is not UTF-8 JSON.")?)
        .map_err(|_| "The build computer's exporter schema is invalid JSON.")?;
    let properties = schema.get("options")?.get("properties")?;
    let Obj(properties) = properties else { return Err("The build computer's exporter schema has no options.".into()) };
    for required in ["syntheticSeed", "taskEnd"] {
        if !properties.contains_key(required) {
            return Err(format!("The build computer's REA exporter lacks the {required} option needed by build export."));
        }
    }
    Ok(())
}

fn start_capture(args: &Json) -> Result<Json> {
    let (computer_id, turn) = take_live_computer_turn(args)?;
    let root = data_root();
    let directory = capture_directory(&root, &computer_id)?;
    let _guard = capture_write_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    ensure_plain_directory(&directory)?;
    let existing_path = directory.join("capture.json");
    if existing_path.exists() {
        let (_, existing) = read_capture_record(&root, &computer_id)?;
        if matches!(field(&existing, "status").ok(), Some("starting" | "running" | "unreleased" | "stopping")) {
            return Err("A capture is already running on this computer; stop it before starting another.".into());
        }
    }
    let arguments = array_of_text(args.get("arguments").ok(), "arguments", 32, 4096)?;
    let state_paths = normalized_state_paths(args)?;
    let computer = open_computer_in_turn(&root, &computer_id, &turn)?;
    // `capture_request` belongs to the build-computer owner. It must return
    // the original request metadata, not a guessed app name or installed app.
    let request = crate::build_computer::capture_request(&root, &computer_id)?;
    let desktop_entry = field(&request, "desktop_entry")?.to_owned();
    if desktop_entry.is_empty() || desktop_entry.len() > 4096 || desktop_entry.contains('\0') {
        return Err("The live computer's original request has an invalid desktop_entry.".into());
    }
    let run_id = capture_run_id();
    let capture_folder = format!(".rea-build/captures/{run_id}");
    verify_remote_export_runtime(&computer)?;
    let mut state = obj(vec![
        ("computer_id", s(&computer_id)),
        ("run_id", s(&run_id)),
        ("capture_folder", s(&capture_folder)),
        ("status", s("starting")),
        ("desktop_entry", s(&desktop_entry)),
        ("arguments", Arr(arguments.iter().map(|value| s(value)).collect())),
        ("state_paths", Arr(state_paths.iter().map(|value| s(value)).collect())),
        ("started_ms", Num(elapsed_ms().to_string())),
        ("checkpoints", Arr(Vec::new())),
    ]);
    write_capture_record(&directory, &state)?;
    let package_file = field(&request.get("install").unwrap_or(&Null), "kind").ok() == Some("package_file");
    let mut controller_arguments = vec![
        ("work", s(".rea-build")),
        ("capture", s(&capture_folder)),
        ("desktop_entry", s(&desktop_entry)),
        ("arguments", Arr(arguments.iter().map(|value| s(value)).collect())),
        ("state_paths", Arr(state_paths.iter().map(|value| s(value)).collect())),
        ("timeout_s", Num("120".into())),
        ("apt_timeout_s", Num("600".into())),
    ];
    if package_file {
        controller_arguments.push(("package_file", s("/opt/rea/package.deb")));
    }
    let started = computer.controller("start", obj(controller_arguments), 720);
    let answer = match started {
        Ok(answer) => answer,
        Err(error) => {
            let stopped = computer.controller("stop", obj(vec![
                ("capture", s(&capture_folder)),
                ("timeout_s", Num("120".into())),
            ]), 180);
            let status = if stopped.as_ref().is_ok_and(|answer| matches!(answer.get("absent"), Ok(Bool(true))) || answer.get("exit_code").is_ok()) { "failed" } else { "unreleased" };
            set_field(&mut state, "status", s(status))?;
            set_field(&mut state, "start_error", s(&error))?;
            write_capture_record(&directory, &state)?;
            return Err(format!("The REA capture did not confirm that the requested app opened: {error}"));
        }
    };
    if let Ok(refusal) = field(&answer, "refused") {
        set_field(&mut state, "status", s("failed"))?;
        set_field(&mut state, "start_error", s(refusal))?;
        write_capture_record(&directory, &state)?;
        return Err(format!("The capture refused its request: {refusal}"));
    }
    let event = match capture_event(&answer) {
        Ok(event) if field(&event, "kind").ok() == Some("window_open") => event,
        _ => {
            let detail = field(&answer, "error").or_else(|_| field(&answer, "progress")).unwrap_or("no app-window event was returned");
            let stopped = computer.controller("stop", obj(vec![
                ("capture", s(&capture_folder)),
                ("timeout_s", Num("120".into())),
            ]), 180);
            let status = if stopped.as_ref().is_ok_and(|answer| matches!(answer.get("absent"), Ok(Bool(true))) || answer.get("exit_code").is_ok()) { "failed" } else { "unreleased" };
            set_field(&mut state, "status", s(status))?;
            set_field(&mut state, "start_error", s(detail))?;
            write_capture_record(&directory, &state)?;
            return Err(format!("The REA capture did not report an open app window: {detail}"));
        }
    };
    set_field(&mut state, "status", s("running"))?;
    if let Ok(apt) = answer.get("apt") {
        set_field(&mut state, "apt", apt.clone())?;
    }
    set_field(&mut state, "window_open", event)?;
    write_capture_record(&directory, &state)?;
    let screenshot_args = obj(vec![
        ("computer_id", s(&computer_id)),
        ("action", s("screenshot")),
        ("format", s("jpeg")),
        ("quality", Num("70".into())),
    ]);
    let screenshot =
        match crate::build_computer::act_on_in_turn(&root, &screenshot_args, &|| false, &turn) {
            Ok(shot) => {
                let _ = save_screenshot(&computer, &capture_folder, "launch", &shot.content);
                shot.value
            }
            Err(_) => Null,
        };
    let package_lists = state.get("apt").ok().and_then(|apt| apt.get("lists").ok()).cloned().unwrap_or_else(|| Num("0".into()));
    let package_lists_error = state.get("apt").ok().and_then(|apt| apt.get("error").ok()).cloned().unwrap_or(Null);
    Ok(obj(vec![
        ("computer_id", s(&computer_id)),
        ("desktop_entry", s(&desktop_entry)),
        ("package_lists", package_lists),
        ("package_lists_error", package_lists_error),
        ("screenshot", screenshot),
    ]))
}

fn mark_checkpoint(args: &Json) -> Result<Json> {
    let (computer_id, turn) = take_live_computer_turn(args)?;
    let name = field(args, "name")?;
    let root = data_root();
    let computer = open_computer_in_turn(&root, &computer_id, &turn)?;
    let _guard = capture_write_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    let (directory, state) = read_capture_record(&root, &computer_id)?;
    if field(&state, "status")? != "running" {
        return Err("No capture is running on this computer.".into());
    }
    if !checkpoint_name_ok(name) {
        return Err("name must start with a lowercase letter or digit, contain only lowercase letters, digits, dot, dash or underscore, and not be reserved.".into());
    }
    let checkpoints = state.get("checkpoints")?.array()?.clone();
    if checkpoints.iter().any(|checkpoint| field(checkpoint, "name").ok() == Some(name)) {
        return Err(format!("A checkpoint named {name} was already taken; use a new name."));
    }
    let capture_folder = field(&state, "capture_folder")?.to_owned();
    let answer = computer.controller("mark", obj(vec![
        ("capture", s(&capture_folder)),
        ("name", s(name)),
        ("timeout_s", Num("600".into())),
    ]), 660)?;
    let event = capture_event(&answer)?;
    if field(&event, "kind").ok() == Some("checkpoint_refused") {
        return Err(field(&event, "reason").unwrap_or("The capture refused this checkpoint.").into());
    }
    if field(&event, "kind").ok() != Some("checkpoint") || field(&event, "name")? != name {
        let progress = field(&answer, "progress").unwrap_or("The capture ended before acknowledging the checkpoint.");
        return Err(format!("The capture did not acknowledge checkpoint {name}: {progress}"));
    }
    let save_screen = || {
        let screenshot_args = obj(vec![
            ("computer_id", s(&computer_id)),
            ("action", s("screenshot")),
            ("format", s("jpeg")),
            ("quality", Num("70".into())),
        ]);
        if let Ok(screenshot) = crate::build_computer::act_on_in_turn(&root, &screenshot_args, &|| false, &turn) {
            let _ = save_screenshot(&computer, &capture_folder, name, &screenshot.content);
        }
    };
    match take_checkpoint(&computer_id, &computer, &directory, state.clone(), name, &turn) {
        Ok((mut next_state, snapshot)) => {
            let mut stored = event.clone();
            if let Ok(files) = snapshot.get("files") {
                set_field(&mut stored, "files", files.clone())?;
            }
            if let Ok(views) = snapshot.get("views") {
                set_field(&mut stored, "views", views.clone())?;
            }
            let mut kept = next_state.get("checkpoints")?.array()?.clone();
            if let Some(last) = kept.last_mut() {
                *last = stored;
            }
            set_field(&mut next_state, "checkpoints", Arr(kept))?;
            set_field(&mut next_state, "updated_ms", Num(elapsed_ms().to_string()))?;
            write_capture_record(&directory, &next_state)?;
            if !matches!(snapshot.get("screenshot_saved"), Ok(Bool(true))) {
                save_screen();
            }
        }
        Err(_) => {
            save_screen();
            let mut next_state = state;
            let mut next_checkpoints = checkpoints;
            next_checkpoints.push(event.clone());
            set_field(&mut next_state, "checkpoints", Arr(next_checkpoints))?;
            set_field(&mut next_state, "updated_ms", Num(elapsed_ms().to_string()))?;
            write_capture_record(&directory, &next_state)?;
        }
    }
    let public_checkpoint = obj(vec![
        ("name", event.get("name")?.clone()),
        ("trigger", event.get("trigger")?.clone()),
        ("at_ms", event.get("at_ms")?.clone()),
        ("entries", event.get("entries")?.clone()),
        ("changes", event.get("changes")?.clone()),
        ("retained_files", event.get("retained_files")?.clone()),
        ("retained_bytes", event.get("retained_bytes")?.clone()),
        ("changed_files", event.get("changed_files").cloned().unwrap_or(Null)),
        ("more_changed_files", event.get("more_changed_files").cloned().unwrap_or(Null)),
    ]);
    Ok(obj(vec![
        ("computer_id", s(&computer_id)),
        ("checkpoint", public_checkpoint),
    ]))
}

fn stop_capture(args: &Json) -> Result<Json> {
    let (computer_id, turn) = take_live_computer_turn(args)?;
    let root = data_root();
    let computer = open_computer_in_turn(&root, &computer_id, &turn)?;
    let _guard = capture_write_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    let (directory, mut state) = read_capture_record(&root, &computer_id)?;
    let status = field(&state, "status")?;
    if status == "stopped" && state.get("capture_summary").is_ok() {
        return stop_summary(&computer_id, &state);
    }
    if !matches!(status, "running" | "starting" | "stopping" | "unreleased" | "stopped") {
        return Err(no_capture());
    }
    let capture_folder = field(&state, "capture_folder")?.to_owned();
    set_field(&mut state, "status", s("stopping"))?;
    write_capture_record(&directory, &state)?;
    let answer = computer.controller("stop", obj(vec![
        ("capture", s(&capture_folder)),
        ("timeout_s", Num("600".into())),
    ]), 660)?;
    if matches!(answer.get("timed_out"), Ok(Bool(true))) {
        return Err(format!("The capture has not confirmed its stop: {}", field(&answer, "progress").unwrap_or("stop is still pending")));
    }
    if matches!(answer.get("absent"), Ok(Bool(true))) {
        set_field(&mut state, "status", s("failed"))?;
        write_capture_record(&directory, &state)?;
        return Err("The capture process was absent; no capture was available to summarize.".into());
    }
    let exit_code = match answer.get("exit_code") {
        Ok(Num(code)) => code.parse::<i32>().map_err(|_| "The capture returned an invalid exit code.")?,
        _ => return Err("The capture did not confirm its exit status.".into()),
    };
    if exit_code != 0 {
        set_field(&mut state, "status", s("failed"))?;
        set_field(&mut state, "capture_error", s(field(&answer, "progress").unwrap_or("REA capture exited unsuccessfully.")))?;
        write_capture_record(&directory, &state)?;
        return Err(format!("REA desktop capture exited with status {exit_code}: {}", field(&answer, "progress").unwrap_or("no progress details were returned")));
    }
    set_field(&mut state, "status", s("stopped"))?;
    set_field(&mut state, "stopped_ms", Num(elapsed_ms().to_string()))?;
    set_field(&mut state, "output_bytes", answer.get("output_bytes")?.clone())?;
    set_field(&mut state, "progress", s(field(&answer, "progress").unwrap_or("")))?;
    write_capture_record(&directory, &state)?;
    let summary = capture_summary(&computer, &capture_folder)?;
    set_field(&mut state, "capture_summary", summary)?;
    write_capture_record(&directory, &state)?;
    let evidence_checkpoints = state.get("capture_summary")?.get("checkpoints")?.array()?;
    let checkpoint_names = evidence_checkpoint_names(evidence_checkpoints);
    let draft_seed = automatic_draft_seed(&checkpoint_names);
    let has_end = checkpoint_names.iter().any(|name| name == "end");
    let later_end_names = later_end_checkpoint_names(evidence_checkpoints);
    let recorded_checkpoints = state
        .get("checkpoints")
        .ok()
        .and_then(|value| value.array().ok())
        .cloned()
        .unwrap_or_default();
    let mut later_drafts = Vec::with_capacity(later_end_names.len());
    if let Some(draft_seed) = draft_seed.filter(|_| has_end) {
        match crate::build_computer::capture_has_declared_secret(&root, &computer_id) {
            Ok(false) => {
                let draft_path = format!("{capture_folder}/draft.json");
                match describe_capture_task(&computer, &capture_folder, draft_seed, "end", &draft_path) {
                    Ok(draft) => set_field(&mut state, "draft", draft)?,
                    Err(error) => match draft_between(&recorded_checkpoints, draft_seed, "end") {
                        Some(draft) => set_field(&mut state, "draft", draft)?,
                        None => set_field(&mut state, "draft_refusal", s(&error))?,
                    },
                }
                later_drafts = create_later_drafts(
                    &computer,
                    &capture_folder,
                    &later_end_names,
                    &recorded_checkpoints,
                    None,
                );
            }
            Ok(true) => {
                let refusal = "Automatic task drafting is withheld because this computer has used a declared secret.";
                set_field(&mut state, "draft_refusal", s(refusal))?;
                later_drafts = create_later_drafts(
                    &computer,
                    &capture_folder,
                    &later_end_names,
                    &recorded_checkpoints,
                    Some(refusal),
                );
            }
            Err(error) => {
                let refusal = format!("Automatic task drafting was withheld because the secret state could not be checked: {error}");
                set_field(&mut state, "draft_refusal", s(&refusal))?;
                later_drafts = create_later_drafts(
                    &computer,
                    &capture_folder,
                    &later_end_names,
                    &recorded_checkpoints,
                    Some(&refusal),
                );
            }
        }
    } else if !later_end_names.is_empty() {
        let refusal = "Automatic task drafting needs the seed and end checkpoints in the capture Evidence summary.";
        set_field(&mut state, "draft_refusal", s(refusal))?;
        later_drafts = create_later_drafts(
            &computer,
            &capture_folder,
            &later_end_names,
            &recorded_checkpoints,
            Some(refusal),
        );
    }
    set_field(&mut state, "later_drafts", Arr(later_drafts))?;
    write_capture_record(&directory, &state)?;
    stop_summary(&computer_id, &state)
}

fn stop_summary(computer_id: &str, state: &Json) -> Result<Json> {
    let summary = state.get("capture_summary")?;
    let checkpoints = summary.get("checkpoints")?.array()?;
    let mut public_checkpoints = Vec::with_capacity(checkpoints.len());
    for checkpoint in checkpoints {
        public_checkpoints.push(obj(vec![
            ("name", checkpoint.get("name")?.clone()),
            ("trigger", checkpoint.get("trigger")?.clone()),
            ("changes", checkpoint.get("changes")?.clone()),
            ("retained_files", checkpoint.get("retained_files")?.clone()),
        ]));
    }
    let checkpoint_names = evidence_checkpoint_names(checkpoints);
    let has_seed = automatic_draft_seed(&checkpoint_names).is_some();
    let has_end = checkpoint_names.iter().any(|name| name == "end");
    let package = summary.get("package").cloned().unwrap_or_else(|_| obj(vec![
        ("kind", s("unknown")),
        ("name", Null),
        ("version", Null),
        ("sources", Arr(Vec::new())),
    ]));
    let mut fields = vec![
        ("computer_id", s(computer_id)),
        ("end_reason", summary.get("end_reason").cloned().unwrap_or_else(|_| s("unknown"))),
        ("checkpoints", Arr(public_checkpoints)),
        ("package", package),
        ("limitations", summary.get("limitations").cloned().unwrap_or_else(|_| Arr(Vec::new()))),
        ("draft", state.get("draft").cloned().unwrap_or(Null)),
        ("later_drafts", state.get("later_drafts").cloned().unwrap_or_else(|_| Arr(Vec::new()))),
    ];
    if !has_seed || !has_end {
        fields.push(("draft_refusal", s("Mark seed after saving the seed and end after saving the requested change to produce a task draft.")));
    } else if let Ok(reason) = state.get("draft_refusal").and_then(|value| value.text()) {
        fields.push(("draft_refusal", s(reason)));
    }
    Ok(obj(fields))
}

fn evidence_checkpoint_names(checkpoints: &[Json]) -> Vec<String> {
    checkpoints.iter()
        .filter_map(|checkpoint| field(checkpoint, "name").ok().map(str::to_owned))
        .collect()
}

fn automatic_draft_seed(checkpoint_names: &[String]) -> Option<&'static str> {
    if !checkpoint_names.iter().any(|name| name == "seed") {
        return None;
    }
    let has_pre = checkpoint_names.iter().any(|name| name == "pre-sign-in");
    let has_post = checkpoint_names.iter().any(|name| name == "post-sign-in");
    if has_pre && has_post {
        checkpoint_names.iter().any(|name| name == "post-sign-in").then_some("post-sign-in")
    } else {
        checkpoint_names.iter().any(|name| name == "seed").then_some("seed")
    }
}

fn later_end_checkpoint_names(checkpoints: &[Json]) -> Vec<String> {
    let mut after_end = false;
    let mut names = Vec::new();
    for checkpoint in checkpoints {
        let Ok(name) = field(checkpoint, "name") else { continue };
        if name == "end" {
            after_end = true;
        } else if after_end && name.starts_with("end-") {
            names.push(name.to_owned());
        }
    }
    names
}

fn describe_capture_task(
    computer: &remote::Computer,
    capture_folder: &str,
    from: &str,
    to: &str,
    output_path: &str,
) -> Result<Json> {
    let argv = vec![
        "describe-desktop-application-task".to_owned(),
        format!("{capture_folder}/capture"),
        "--seed-checkpoint".to_owned(),
        from.to_owned(),
        "--end-checkpoint".to_owned(),
        to.to_owned(),
        "--json".to_owned(),
    ];
    let answer = run_rea(computer, &argv, output_path, &BTreeMap::new(), 1800)?;
    let evidence = run_output_file(computer, output_path, &answer)?;
    evidence.get("normalized_result").cloned()
        .map_err(|_| "REA's task-draft command returned no normalized result.".into())
}

fn create_later_drafts(
    computer: &remote::Computer,
    capture_folder: &str,
    later_end_names: &[String],
    checkpoints: &[Json],
    refusal: Option<&str>,
) -> Vec<Json> {
    let mut previous_end = "end".to_owned();
    later_end_names.iter().enumerate().map(|(index, end_name)| {
        let mut fields = vec![
            ("seed_checkpoint", s(&previous_end)),
            ("end_checkpoint", s(end_name)),
        ];
        if let Some(refusal) = refusal {
            fields.push(("draft", Null));
            fields.push(("draft_refusal", s(refusal)));
        } else {
            let path = format!("{capture_folder}/draft-later-{}.json", index + 1);
            match describe_capture_task(computer, capture_folder, &previous_end, end_name, &path) {
                Ok(draft) => fields.push(("draft", draft)),
                Err(error) => match draft_between(checkpoints, &previous_end, end_name) {
                    Some(draft) => fields.push(("draft", draft)),
                    None => {
                        fields.push(("draft", Null));
                        fields.push(("draft_refusal", s(&error)));
                    }
                },
            }
        }
        previous_end = end_name.clone();
        obj(fields)
    }).collect()
}

fn draft_between(checkpoints: &[Json], from: &str, to: &str) -> Option<Json> {
    let before = checkpoints.iter().find(|checkpoint| field(checkpoint, "name").ok() == Some(from))?;
    let after = checkpoints.iter().find(|checkpoint| field(checkpoint, "name").ok() == Some(to))?;
    let before_files = checkpoint_file_map(before);
    let after_files = checkpoint_file_map(after);
    let changed = after_files.iter().filter(|(path, digest)| before_files.get(*path) != Some(*digest)).map(|(path, _)| path.clone()).collect::<Vec<_>>();
    if changed.is_empty() {
        return None;
    }
    let checks = changed.iter().filter(|path| !before_files.contains_key(*path)).map(|path| {
        obj(vec![("kind", s("file_present")), ("file", s(path))])
    }).collect::<Vec<_>>();
    let notes = if checks.is_empty() {
        vec![s("Changed content was recorded, but the capture did not derive a deterministic check for it; write the task checks manually.")]
    } else { Vec::new() };
    Some(obj(vec![
        ("seed_checkpoint", s(from)),
        ("end_checkpoint", s(to)),
        ("files", Arr(changed.iter().map(|path| obj(vec![
            ("file", s(path)),
            ("role", s("application_state")),
            ("change", obj(vec![
                ("before_sha256", before_files.get(path).map_or(Null, |digest| s(digest))),
                ("after_sha256", after_files.get(path).map_or(Null, |digest| s(digest))),
            ])),
            ("values", Arr(Vec::new())),
            ("values_cut", Bool(false)),
        ])).collect())),
        ("task", obj(vec![
            ("name", s("captured-change")),
            ("prompt", s("Describe the requested change in your own words and save it in the application.")),
            ("checks", Arr(checks)),
        ])),
        ("guards", Arr(Vec::new())),
        ("notes", Arr(notes)),
        ("withheld_files", Arr(Vec::new())),
    ]))
}

fn checkpoint_file_map(checkpoint: &Json) -> BTreeMap<String, String> {
    checkpoint.get("files").ok().and_then(|files| files.array().ok()).into_iter().flatten().filter_map(|file| {
        Some((field(file, "path").ok()?.to_owned(), field(file, "sha256").ok()?.to_owned()))
    }).collect()
}

fn checkpoint_by_name<'a>(checkpoints: &'a [Json], name: &str) -> Option<&'a Json> {
    checkpoints.iter().find(|checkpoint| field(checkpoint, "name").ok() == Some(name))
}

fn checkpoint_files(computer: &remote::Computer, run_id: &str, checkpoint: &Json) -> Result<BTreeMap<String, Vec<u8>>> {
    let entries = checkpoint.get("files")?.array()?;
    let mut result = BTreeMap::new();
    let mut requests = Vec::new();
    let mut expected = BTreeMap::new();
    for entry in entries {
        let path = field(entry, "path")?;
        if !path.split('/').all(|part| !part.is_empty() && part != "." && part != "..") {
            return Err("The capture checkpoint has a non-contained file path.".into());
        }
        let remote_path = format!("{}/checkpoints/{}/files/{path}", remote_capture_root(run_id), field(checkpoint, "name")?);
        requests.push(remote_path.clone());
        expected.insert(remote_path, (path.to_owned(), field(entry, "sha256")?.to_owned()));
    }
    for batch in requests.chunks(32) {
        let received = computer.read_home_files(batch)?;
        for remote_path in batch {
            let Some(bytes) = received.get(remote_path) else {
                return Err(format!("Captured checkpoint file {remote_path} is missing from the build computer."));
            };
            let (path, digest) = expected.get(remote_path).expect("requested paths are indexed");
            if remote::sha256_hex(bytes) != *digest {
                return Err(format!("Captured checkpoint file {path} no longer matches its recorded digest."));
            }
            result.insert(path.clone(), bytes.clone());
        }
    }
    Ok(result)
}

fn checkpoint_views(checkpoint: &Json, files: &BTreeMap<String, Vec<u8>>) -> crate::JsonObject {
    let mut views = checkpoint
        .get("views")
        .ok()
        .and_then(|value| match value { Obj(fields) => Some(fields.clone()), _ => None })
        .unwrap_or_default();
    for (path, bytes) in files {
        views.entry(path.clone()).or_insert_with(|| task::view_from_bytes(bytes));
    }
    views
}

fn evaluate_captured_task(
    computer: &remote::Computer,
    run_id: &str,
    parsed: &task::Task,
    checkpoint: &Json,
) -> Result<Vec<Json>> {
    if parsed.checks.iter().any(|check| field(check, "kind").ok() == Some("screen_judge")) {
        return Err(format!("Task {} needs a visual judge; no visual judgment was made.", parsed.name));
    }
    let files = checkpoint_files(computer, run_id, checkpoint)?;
    let views = checkpoint_views(checkpoint, &files);
    let mut readers = BTreeMap::new();
    for reader in &parsed.readers {
        let id = field(reader, "id")?;
        let path = field(reader, "file")?;
        let view = match files.get(path) {
            Some(bytes) => computer.run_isolated_reader(reader, bytes)?,
            None => obj(vec![
                ("format", s(reader_view_format(reader))),
                ("error", s("The reader input file is absent from this checkpoint.")),
            ]),
        };
        readers.insert(id.to_owned(), view);
    }
    Ok(task::evaluate_with_readers(parsed, &views, &readers))
}

fn saved_checkpoint_grade(
    root: &Path,
    computer: &remote::Computer,
    computer_id: &str,
    parsed: &task::Task,
) -> Result<Vec<Json>> {
    let (_directory, state) = read_capture_record(root, computer_id)?;
    let run_id = field(&state, "run_id")?;
    let checkpoints = state.get("checkpoints")?.array()?;
    let checkpoint = checkpoints
        .iter()
        .rev()
        .find(|item| item.get("files").is_ok())
        .ok_or_else(|| "The capture has no retained checkpoint files.".to_owned())?;
    evaluate_captured_task(computer, run_id, parsed, checkpoint)
}

fn passed_results(results: &[Json]) -> usize {
    results.iter().filter(|result| matches!(result.get("passed"), Ok(Bool(true)))).count()
}

fn validate_export_directory(directory: &Path) -> Result<()> {
    if !directory.is_absolute() {
        return Err("directory must be an absolute local path.".into());
    }
    let mut current = PathBuf::new();
    for component in directory.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return Err("directory must not traverse to a parent folder.".into()),
            Component::Normal(name) => current.push(name),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return Err(format!("The export path {} is not a plain folder.", current.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("The export path {} could not be checked: {error}.", current.display())),
        }
    }
    if directory.exists() {
        let mut entries = fs::read_dir(directory).map_err(|error| {
            format!("The export folder {} could not be read: {error}.", directory.display())
        })?;
        if entries.next().is_some() {
            return Err(format!("The export folder {} must be new or empty.", directory.display()));
        }
    }
    Ok(())
}

fn export_capture(args: &Json) -> Result<Json> {
    let (computer_id, turn) = take_live_computer_turn(args)?;
    let root = data_root();
    let computer = open_computer_in_turn(&root, &computer_id, &turn)?;
    let directory_text = field(args, "directory")?;
    if directory_text.contains('\0') {
        return Err("directory must be an absolute local path.".into());
    }
    let directory = PathBuf::from(directory_text);
    validate_export_directory(&directory)?;
    let (capture_directory, mut state) = read_capture_record(&root, &computer_id)?;
    if field(&state, "status")? != "stopped" {
        return Err("Export requires a stopped build capture.".into());
    }
    if state.get("capture_summary").is_err() {
        return Err("The stopped capture has no verified REA summary; call stop_build_capture again before exporting.".into());
    }
    let capture_folder = field(&state, "capture_folder")?.to_owned();
    let tasks = args.get("tasks")?.array()?;
    if tasks.is_empty() || tasks.len() > 8 {
        return Err("tasks must contain from 1 through 8 entries.".into());
    }
    let mut parsed_tasks = Vec::with_capacity(tasks.len());
    let mut end_names = Vec::with_capacity(tasks.len());
    for item in tasks {
        let Obj(fields) = item else { return Err("Each export task must be an object.".into()) };
        if fields.keys().any(|key| !matches!(key.as_str(), "task" | "end_checkpoint")) {
            return Err("Each export task may contain only task and end_checkpoint.".into());
        }
        let parsed = task::parse_task(item.get("task")?)?;
        let end = field(item, "end_checkpoint").unwrap_or("end").to_owned();
        if !checkpoint_name_ok(&end) {
            return Err(format!("The end checkpoint {end:?} is not a valid checkpoint name."));
        }
        parsed_tasks.push(parsed);
        end_names.push(end);
    }
    let checkpoint_names = state.get("capture_summary")?.get("checkpoints")?.array()?.iter()
        .filter_map(|checkpoint| field(checkpoint, "name").ok().map(str::to_owned)).collect::<Vec<_>>();
    if !checkpoint_names.iter().any(|name| name == "seed") {
        return Err("Export needs the seed checkpoint.".into());
    }
    if !checkpoint_names.iter().any(|name| name == "end") {
        return Err("Export needs the end checkpoint.".into());
    }
    for end_name in &end_names {
        if !checkpoint_names.iter().any(|name| name == end_name) {
            return Err(format!("The capture has no checkpoint named {end_name}."));
        }
    }
    let has_pre_sign_in = checkpoint_names.iter().any(|name| name == "pre-sign-in");
    let has_post_sign_in = checkpoint_names.iter().any(|name| name == "post-sign-in");
    if has_pre_sign_in != has_post_sign_in {
        return Err("The capture has only one of pre-sign-in and post-sign-in; recapture both sides so REA can identify withheld state.".into());
    }
    let consents = read_consents(&consent_directory(&root, &computer_id)?)?;
    let seed_sign_in = match args.get("seed_sign_in") {
        Ok(Bool(value)) => *value,
        Ok(_) => return Err("seed_sign_in must be a boolean.".into()),
        Err(_) => false,
    };
    if seed_sign_in && !consents.iter().any(|consent| field(consent, "kind").ok() == Some("seed_sign_in")) {
        return Err("Seeding withheld sign-in state needs a recorded seed_sign_in consent; no bundle was written.".into());
    }
    let withhold = array_of_text(args.get("withhold").ok(), "withhold", 16, 4096)?;
    let requested_name = match args.get("name") {
        Ok(value) => {
            let name = value.text()?;
            if name.trim().is_empty() || name.contains('\0') || name.len() > 255 {
                return Err("name must contain from 1 through 255 non-NUL characters.".into());
            }
            Some(name.to_owned())
        }
        Err(_) => None,
    };
    let request = crate::build_computer::capture_request(&root, &computer_id)?;
    let install = request.get("install")?;
    let install_kind = field(install, "kind")?;
    let export_number = state.get("export_count").ok().and_then(|value| match value { Num(text) => text.parse::<u64>().ok(), _ => None }).unwrap_or(0).saturating_add(1);
    set_field(&mut state, "export_count", Num(export_number.to_string()))?;
    write_capture_record(&capture_directory, &state)?;
    let bundle_folder = format!("{capture_folder}/bundle-{export_number}");
    let withheld_folder = format!("{bundle_folder}-withheld");
    let consent_path = format!("{capture_folder}/consent-{export_number}.json");
    let output_path = format!("{capture_folder}/export-{export_number}.json");
    let download_path = format!("{capture_folder}/download-install-{export_number}.json");
    let mut input_files = BTreeMap::new();
    let mut argv = vec![
        "export-desktop-application".to_owned(),
        format!("{capture_folder}/capture"),
        bundle_folder.clone(),
    ];
    for (index, (item, parsed)) in tasks.iter().zip(&parsed_tasks).enumerate() {
        let task_path = format!("{capture_folder}/task-{export_number}-{}.json", index + 1);
        input_files.insert(task_path.clone(), item.get("task")?.string());
        argv.extend(["--task".to_owned(), task_path]);
        argv.extend(["--task-end".to_owned(), format!("{}={}", parsed.name, end_names[index])]);
    }
    argv.extend([
        "--seed-checkpoint".to_owned(), "seed".to_owned(),
        "--end-checkpoint".to_owned(), "end".to_owned(),
        "--synthetic-seed".to_owned(),
        "--screens".to_owned(), format!("{capture_folder}/screens"),
        "--withheld-copy".to_owned(), withheld_folder.clone(),
    ]);
    if let Some(name) = requested_name.as_deref() {
        argv.extend(["--name".to_owned(), name.to_owned()]);
    }
    if install_kind == "package_file" {
        if let Ok(url) = field(install, "url") {
            argv.extend(["--package-url".to_owned(), url.to_owned()]);
        }
    }
    if matches!(install_kind, "appimage" | "tarball") {
        let Obj(mut download) = install.clone() else { return Err("The install request is not an object.".into()) };
        download.remove("extra_packages");
        download.insert("desktop_entry".into(), s(field(&request, "desktop_entry")?));
        input_files.insert(download_path.clone(), Obj(download).string());
        argv.extend(["--download-install".to_owned(), download_path]);
    }
    let extra_packages = if install_kind == "package_file" {
        text_array(install.get("dependencies").ok())
    } else if matches!(install_kind, "archive" | "appimage" | "tarball") {
        text_array(install.get("extra_packages").ok())
    } else {
        Vec::new()
    };
    for package in extra_packages {
        argv.extend(["--extra-package".to_owned(), package]);
    }
    if has_pre_sign_in {
        argv.extend([
            "--withhold-from".to_owned(), "pre-sign-in".to_owned(),
            "--withhold-to".to_owned(), "post-sign-in".to_owned(),
        ]);
    }
    for path in withhold {
        argv.extend(["--withhold-path".to_owned(), path]);
    }
    if !consents.is_empty() {
        input_files.insert(consent_path.clone(), obj(vec![("consents", Arr(consents.clone()))]).string());
        argv.extend(["--consent".to_owned(), consent_path]);
    }
    if seed_sign_in {
        argv.push("--seed-withheld".to_owned());
    }
    argv.push("--json".to_owned());
    let reader_seconds = parsed_tasks.iter().zip(&end_names).map(|(parsed, _end)| {
        let stages = if checkpoint_names.iter().any(|name| name == &format!("near-{}", parsed.name)) { 3u64 } else { 2u64 };
        parsed.readers.iter().map(|reader| {
            let timeout = match reader.get("timeout_s") { Ok(Num(value)) => value.parse::<u64>().unwrap_or(30), _ => 30 };
            stages.saturating_mul(timeout.saturating_add(15))
        }).sum::<u64>()
    }).sum::<u64>();
    let timeout_s = 1800u64.saturating_add(reader_seconds).min(3000);
    let answer = run_rea(&computer, &argv, &output_path, &input_files, timeout_s)?;
    let exported = run_output_file_any(&computer, &output_path, &answer)?;
    if !matches!(answer.get("exit_code"), Ok(Num(code)) if code == "0") {
        let detail = field(&exported, "message").or_else(|_| field(&exported, "error")).map(str::to_owned).unwrap_or_else(|_| exported.string());
        return Err(format!("REA refused the desktop application export: {}", computer.redacted(&detail)));
    }
    let result = exported.get("normalized_result").map_err(|_| {
        format!("REA's export command returned no normalized result: {}", computer.redacted(&exported.string()))
    })?;
    let bundle_files = fetch_remote_folder(&computer, &bundle_folder)?;
    let withheld_files = if result.get("withheld_files").ok().and_then(|value| value.array().ok()).is_some_and(|files| !files.is_empty()) {
        fetch_remote_folder(&computer, &withheld_folder)?
    } else {
        BTreeMap::new()
    };
    let protected = crate::build_computer::protect_capture_export(
        &root,
        &computer_id,
        &bundle_files,
        &withheld_files,
    )?;
    let (files, bytes) = write_export_tree(&directory, &bundle_files)?;
    let protected_withheld = protected.get("withheld_files").cloned().unwrap_or(Arr(Vec::new()));
    Ok(obj(vec![
        ("directory", s(directory_text)),
        ("environment", result.get("environment")?.clone()),
        ("files", Num(files.to_string())),
        ("bytes", Num(bytes.to_string())),
        ("tasks", result.get("tasks")?.clone()),
        ("seed_files", result.get("seed_files")?.clone()),
        ("scrubbed_files", result.get("scrubbed_files")?.clone()),
        ("recompressed_files", result.get("recompressed_files").cloned().unwrap_or(Arr(Vec::new()))),
        ("unscrubbed_files", result.get("unscrubbed_files")?.clone()),
        ("limitations", result.get("limitations")?.clone()),
        ("withheld_files", protected_withheld),
        ("consented_files", result.get("consented_files").cloned().unwrap_or(Arr(Vec::new()))),
    ]))
}

fn no_capture() -> String {
    "No capture is running on this computer.".into()
}

const MEASURE: &str = "measure_build_task";
const RUNNER_REMEDIATION: &str = crate::build_computer::RUNNER_REMEDIATION;
const RECORD_BYTES: u64 = 4 * 1024 * 1024;
const CAPACITY_REMEDIATION: &str = "Wait for an active analysis to complete, then retry within the reported admission limits.";

fn invalid_input(message: &str, remediation: &str) -> String {
    obj(vec![
        ("error", obj(vec![
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(remediation))])),
        ])),
    ]).string()
}

fn capability_unavailable(operation: &str, message: &str, remediation: &str) -> String {
    obj(vec![
        ("error", obj(vec![
            ("code", s("capability_unavailable")),
            ("category", s("unsupported_provider")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(remediation))])),
            ("details", obj(vec![
                ("provider_id", s("rea-build-runner")),
                ("operation", s(operation)),
                ("reason", s(message)),
            ])),
        ])),
    ]).string()
}

fn execution_failure(operation: &str, message: &str, remediation: &str) -> String {
    obj(vec![
        ("error", obj(vec![
            ("code", s("execution_failure")),
            ("category", s("execution_failure")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(remediation))])),
            ("details", obj(vec![
                ("provider_id", s("rea-build-runner")),
                ("operation", s(operation)),
            ])),
        ])),
    ]).string()
}

fn input_with_issue(operation: &str, message: &str, field_name: &str) -> String {
    let remediation = format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    obj(vec![
        ("error", obj(vec![
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(&remediation))])),
            ("recovery", obj(vec![
                ("kind", s("inspect_input_contract")),
                ("operation", s(operation)),
            ])),
            ("details", obj(vec![
                ("operation", s(operation)),
                ("issues", Arr(vec![obj(vec![
                    ("path", Arr(vec![s(field_name)])),
                    ("reason", s("invalid_value")),
                    ("message", s(message)),
                ])])),
            ])),
        ])),
    ]).string()
}

enum HostRead {
    Missing,
    Unreadable,
    Oversize { path: String, max_bytes: u64 },
    Bytes(Vec<u8>),
}

/// Node's default V8 heap limit on this host: old space is half of physical
/// memory, capped at 4 GiB, plus the 192 MiB of young, code and large-object
/// space that makes a 4 GiB old space report 4,496,293,888 bytes.
fn node_heap_size_limit() -> u64 {
    let four_gib: u64 = 4 * 1024 * 1024 * 1024;
    let physical = physical_memory_bytes().unwrap_or(four_gib.saturating_mul(2));
    let old = (physical / 2).min(four_gib);
    if old >= four_gib {
        four_gib + 192 * 1024 * 1024
    } else {
        old + old.saturating_mul(192) / 4096
    }
}

fn physical_memory_bytes() -> Option<u64> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            memory_load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page_file: u64,
            avail_page_file: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
        }
        unsafe {
            let mut status = std::mem::zeroed::<MemoryStatusEx>();
            status.length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut status) == 0 {
                return None;
            }
            Some(status.total_phys)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Wire bytes one task file may occupy: floor(floor(heap/4)/3), the same
/// working budget the original uses for a data/get answer.
fn guest_working_bytes() -> u64 {
    (node_heap_size_limit() / 4) / 3
}

fn resource_constraint(path: &str, max_bytes: u64) -> String {
    let reason = "Task file exceeds the host read budget";
    obj(vec![
        ("error", obj(vec![
            ("code", s("resource_constraint")),
            ("category", s("resource_constraint")),
            ("message", s(reason)),
            ("retryable", Bool(true)),
            ("remediation", obj(vec![("action", s(CAPACITY_REMEDIATION))])),
            ("details", obj(vec![
                ("operation", s(MEASURE)),
                ("resource", s("capacity")),
                ("reason", s(reason)),
                ("reported_limits", obj(vec![
                    ("max_bytes", Num(max_bytes.to_string())),
                    ("path", s(path)),
                ])),
            ])),
        ])),
    ]).string()
}

fn read_host_file(bundle_text: &str, relative: &str, maximum: u64, capacity: bool) -> HostRead {
    let path = Path::new(bundle_text).join(relative);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HostRead::Missing,
        Err(_) => return HostRead::Unreadable,
    };
    if !metadata.is_file() {
        return HostRead::Unreadable;
    }
    if metadata.len() > maximum {
        return if capacity {
            HostRead::Oversize { path: host_join(bundle_text, relative), max_bytes: maximum }
        } else {
            HostRead::Unreadable
        };
    }
    match std::fs::read(&path) {
        Ok(bytes) if (bytes.len() as u64) <= maximum => HostRead::Bytes(bytes),
        Ok(_) if capacity => HostRead::Oversize { path: host_join(bundle_text, relative), max_bytes: maximum },
        Ok(_) => HostRead::Unreadable,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => HostRead::Missing,
        Err(_) => HostRead::Unreadable,
    }
}

fn host_join(bundle: &str, file: &str) -> String {
    if cfg!(windows) {
        let mut base = bundle.replace('/', "\\");
        let root = base.len() <= 3;
        if !root {
            while base.ends_with('\\') {
                base.pop();
            }
        }
        let file = file.replace('/', "\\");
        format!("{base}\\{file}")
    } else {
        format!("{}/{}", bundle.trim_end_matches('/'), file)
    }
}

fn records_refused(bundle: &str, file: &str, why: &str) -> String {
    invalid_input(
        &format!("The bundle's {file} {why}, so REA would replace records it cannot keep."),
        &format!("Repair or move {} and measure again.", host_join(bundle, file)),
    )
}

fn json_number_text(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        let mut text = format!("{value:.6}");
        while text.contains('.') && (text.ends_with('0') || text.ends_with('.')) {
            text.pop();
        }
        text
    }
}

fn cents(usd: f64) -> f64 {
    (usd * 1_000_000.0).round() / 1_000_000.0
}

struct SolveReport {
    outcome: String,
    turns: Option<i64>,
    usd: Option<f64>,
    seconds: f64,
    failed_checks: Vec<String>,
    instance_id: Option<String>,
    error: Option<String>,
    runner: Option<String>,
}

fn finished_outcome(outcome: &str) -> bool {
    outcome == "passed" || outcome == "scored below 1"
}

fn band_of(solves: &[SolveReport]) -> &'static str {
    let done = solves.iter().filter(|solve| finished_outcome(&solve.outcome)).count();
    let passes = solves.iter().filter(|solve| solve.outcome == "passed").count();
    if done >= 5 {
        return if passes == 0 {
            "too_hard"
        } else if passes <= 3 {
            "in_band"
        } else {
            "too_easy"
        };
    }
    if done >= 3 && passes == 0 {
        return "too_hard";
    }
    if done >= 3 && passes == done {
        return "too_easy";
    }
    "undecided"
}

fn next_solve(solves: &[SolveReport], budget: f64) -> (bool, &'static str) {
    if band_of(solves) != "undecided" {
        return (false, "decided");
    }
    if solves.iter().filter(|solve| !finished_outcome(&solve.outcome)).count() > 2 {
        return (false, "unfinished");
    }
    let mut known = Vec::new();
    for solve in solves {
        match solve.usd {
            Some(usd) => known.push(usd),
            None => return (false, "cost_unknown"),
        }
    }
    let spent: f64 = known.iter().sum();
    let largest = known.iter().copied().fold(0.0, f64::max);
    let projected = spent + largest;
    let rounding = f64::EPSILON * projected.max(budget) * (solves.len() as f64 + 2.0);
    if projected - budget > rounding {
        (false, "budget")
    } else {
        (true, "")
    }
}

fn optional_text(value: &Json, name: &str) -> Result<Option<String>> {
    match value.get(name) {
        Ok(Null) => Ok(None),
        Ok(Str(text)) => Ok(Some(text.clone())),
        Ok(_) => Err(format!("{name} is not text")),
        Err(_) => Ok(None),
    }
}

fn optional_number(value: &Json, name: &str) -> Result<Option<f64>> {
    match value.get(name) {
        Ok(Null) => Ok(None),
        Ok(Num(text)) => text.parse::<f64>().map(Some).map_err(|_| format!("{name} is not a number")),
        Ok(_) => Err(format!("{name} is not a number")),
        Err(_) => Ok(None),
    }
}

fn parse_solve_report(value: &Json) -> Result<std::result::Result<SolveReport, String>> {
    if value.get("outcome").is_err() {
        let error = field(value, "error").unwrap_or("REA's solve helper wrote something other than its report");
        return Ok(Err(error.to_owned()));
    }
    let outcome = field(value, "outcome")?.to_owned();
    if !matches!(outcome.as_str(), "passed" | "scored below 1" | "unscored" | "failed" | "cancelled") {
        return Ok(Err("REA's solve helper wrote something other than its report".into()));
    }
    let seconds = match value.get("seconds")? {
        Num(text) => text.parse::<f64>().map_err(|_| "seconds is not a number".to_owned())?,
        _ => return Ok(Err("REA's solve helper wrote something other than its report".into())),
    };
    let turns = match value.get("turns") {
        Ok(Null) => None,
        Ok(Num(text)) => Some(text.parse::<i64>().map_err(|_| "turns is not an integer".to_owned())?),
        Ok(_) => return Ok(Err("REA's solve helper wrote something other than its report".into())),
        Err(_) => None,
    };
    let checks = value.get("checks").and_then(Json::array).unwrap_or(&Vec::new()).clone();
    let failed_checks = if finished_outcome(&outcome) {
        checks.iter().filter_map(|check| {
            if matches!(check.get("passed"), Ok(Bool(false))) {
                field(check, "id").ok().map(str::to_owned)
            } else {
                None
            }
        }).collect()
    } else {
        Vec::new()
    };
    Ok(Ok(SolveReport {
        outcome,
        turns,
        usd: optional_number(value, "usd").unwrap_or(None),
        seconds,
        failed_checks,
        instance_id: optional_text(value, "instance_id").unwrap_or(None),
        error: optional_text(value, "error").unwrap_or(None),
        runner: match optional_text(value, "runner") {
            Ok(Some(text)) => Some(text),
            _ => optional_text(value, "agentenv").unwrap_or(None),
        },
    }))
}

fn run_one_solve(program: &Path, bundle: &str, task: &str, model: &str, agent: &str) -> Result<std::result::Result<SolveReport, String>> {
    let output = Command::new(program)
        .args(["run", bundle, "--task", task, "--agent", agent, "--model", model])
        .output()
        .map_err(|error| error.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines().rev() {
        let line = line.trim();
        if line.starts_with('{') {
            if let Ok(value) = crate::parse(line) {
                return parse_solve_report(&value);
            }
        }
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    let detail = if detail.is_empty() { stdout.trim() } else { detail };
    let detail = if detail.is_empty() { "the bundle ran no task" } else { detail };
    let detail = detail.chars().take(1600).collect::<String>();
    Ok(Err(detail))
}

fn difficulty_integer(value: &Json) -> bool {
    let Num(text) = value else { return false };
    text.parse::<f64>().ok().is_some_and(|number| number.is_finite() && number.fract() == 0.0)
}

fn difficulty_tasks(bytes: &[u8]) -> Result<Option<Json>> {
    let text = std::str::from_utf8(bytes).map_err(|_| ()) .ok();
    let Some(text) = text else {
        return Ok(None);
    };
    let Ok(value) = crate::parse(text) else {
        return Ok(None);
    };
    let Ok(tasks) = value.get("tasks") else {
        return Ok(None);
    };
    let Obj(records) = tasks else {
        return Ok(None);
    };
    for record in records.values() {
        let Obj(_) = record else { return Ok(None) };
        if record.get("model").and_then(Json::text).is_err()
            || !record.get("passes").is_ok_and(difficulty_integer)
            || !record.get("k").is_ok_and(difficulty_integer)
            || !matches!(record.get("band").and_then(Json::text).unwrap_or(""), "in_band" | "too_easy" | "too_hard" | "undecided")
        {
            return Ok(None);
        }
        match record.get("usd") {
            Ok(Null) | Ok(Num(_)) => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(tasks.clone()))
}

fn solve_json(solve: &SolveReport) -> Json {
    obj(vec![
        ("outcome", s(&solve.outcome)),
        ("turns", solve.turns.map(|turns| Num(turns.to_string())).unwrap_or(Null)),
        ("usd", solve.usd.map(json_number_text).map(Num).unwrap_or(Null)),
        ("seconds", Num(json_number_text(solve.seconds))),
        ("failed_checks", Arr(solve.failed_checks.iter().map(|id| s(id)).collect())),
        ("instance_id", solve.instance_id.as_deref().map(s).unwrap_or(Null)),
        ("error", solve.error.as_deref().map(s).unwrap_or(Null)),
    ])
}

/// JSON whose object members keep the order they were parsed or built in.
#[derive(Clone)]
enum Ordered {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Ordered>),
    Obj(Vec<(String, Ordered)>),
}

fn ordered_get<'a>(value: &'a Ordered, key: &str) -> Option<&'a Ordered> {
    let Ordered::Obj(fields) = value else { return None };
    fields.iter().find(|(name, _)| name == key).map(|(_, item)| item)
}

fn ordered_text<'a>(value: &'a Ordered, key: &str) -> Option<&'a str> {
    match ordered_get(value, key) {
        Some(Ordered::Str(text)) => Some(text),
        _ => None,
    }
}

fn ordered_to_json(value: &Ordered) -> Json {
    match value {
        Ordered::Null => Null,
        Ordered::Bool(flag) => Bool(*flag),
        Ordered::Num(text) => Num(text.clone()),
        Ordered::Str(text) => Str(text.clone()),
        Ordered::Arr(items) => Arr(items.iter().map(ordered_to_json).collect()),
        Ordered::Obj(fields) => Obj(fields.iter().map(|(key, item)| (key.clone(), ordered_to_json(item))).collect()),
    }
}

fn json_to_ordered(value: &Json) -> Ordered {
    match value {
        Null => Ordered::Null,
        Bool(flag) => Ordered::Bool(*flag),
        Num(text) => Ordered::Num(text.clone()),
        Str(text) => Ordered::Str(text.clone()),
        Arr(items) => Ordered::Arr(items.iter().map(json_to_ordered).collect()),
        Obj(fields) => {
            let order = preferred_member_order(fields);
            Ordered::Obj(order.into_iter().filter_map(|key| fields.get(&key).map(|item| (key, json_to_ordered(item)))).collect())
        }
    }
}

fn preferred_member_order(fields: &crate::JsonObject) -> Vec<String> {
    let has = |key: &str| fields.contains_key(key);
    let order: &[&str] = if has("evidence_id") || has("normalized_result") {
        &["evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"]
    } else if has("held") && has("actions_before") {
        &["stage", "actions_before", "checked_at", "expectation", "held", "settled", "read_cut", "results", "remediation"]
    } else if has("started_at") && has("outcome") {
        &["index", "action", "tool", "arguments", "truncated_arguments", "started_at", "ended_at", "outcome"]
    } else if has("recording_id") {
        &["recording_id", "segments", "error"]
    } else if has("verdict") && has("actions_dropped") {
        &["verdict", "failed_stage", "task", "stages", "actions", "actions_dropped", "recording"]
    } else if has("identity") && has("local_path") {
        &["identity", "name", "local_path"]
    } else if has("kind") && has("reason") {
        &["kind", "reason"]
    } else if has("id") && has("name") && has("version") {
        &["id", "name", "version"]
    } else if has("passed") && has("description") {
        &["id", "passed", "description", "undecided"]
    } else if has("task_sha256") {
        &["model", "agent", "measured_at", "band", "stopped", "k", "passes", "unfinished", "usd", "budget_usd", "turns", "failures_per_check", "solves", "task_sha256", "versions"]
    } else if has("name") && has("sha256") {
        &["name", "sha256"]
    } else if has("task") && has("stages") {
        &["task", "stages"]
    } else if has("bytes") && has("sha256") && has("path") {
        &["path", "bytes", "sha256"]
    } else if has("failed_checks") && has("instance_id") {
        &["outcome", "turns", "usd", "seconds", "failed_checks", "instance_id", "error"]
    } else if has("rea") && (has("runner") || has("agentenv")) {
        &["rea", if has("runner") { "runner" } else { "agentenv" }]
    } else {
        // An action's arguments have no witness-object shape. Keep the order
        // the driver call recorded, which is the action schema's order.
        let mut keys = Vec::new();
        for key in &fields.order {
            if fields.map.contains_key(key) && !keys.iter().any(|item: &String| item == key) {
                keys.push(key.clone());
            }
        }
        for key in fields.map.keys() {
            if !keys.iter().any(|item| item == key) {
                keys.push(key.clone());
            }
        }
        return keys;
    };
    let mut keys: Vec<String> = order.iter().filter(|key| has(key)).map(|key| (*key).to_owned()).collect();
    for key in fields.keys() {
        if !keys.iter().any(|existing| existing == key) {
            keys.push(key.clone());
        }
    }
    keys
}

fn write_ordered(value: &Ordered, indent: usize, out: &mut String) {
    match value {
        Ordered::Null => out.push_str("null"),
        Ordered::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Ordered::Num(text) => out.push_str(text),
        Ordered::Str(text) => out.push_str(&crate::quote(text)),
        Ordered::Arr(items) if items.is_empty() => out.push_str("[]"),
        Ordered::Obj(fields) if fields.is_empty() => out.push_str("{}"),
        Ordered::Arr(items) => {
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                write_ordered(item, indent + 1, out);
                if index + 1 != items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push(']');
        }
        Ordered::Obj(fields) => {
            out.push_str("{\n");
            for (index, (key, item)) in fields.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                out.push_str(&crate::quote(key));
                out.push_str(": ");
                write_ordered(item, indent + 1, out);
                if index + 1 != fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
}

fn stringify_pretty(value: &Ordered) -> String {
    let mut out = String::new();
    write_ordered(value, 0, &mut out);
    out.push('\n');
    out
}

struct OrderedParser<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> OrderedParser<'a> {
    fn skip(&mut self) {
        while self.bytes.get(self.index).is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t')) {
            self.index += 1;
        }
    }
    fn eat(&mut self, expected: &[u8]) -> bool {
        if self.bytes[self.index..].starts_with(expected) {
            self.index += expected.len();
            true
        } else {
            false
        }
    }
    fn value(&mut self) -> Option<Ordered> {
        self.skip();
        match self.bytes.get(self.index).copied()? {
            b'n' => self.eat(b"null").then_some(Ordered::Null),
            b't' => self.eat(b"true").then_some(Ordered::Bool(true)),
            b'f' => self.eat(b"false").then_some(Ordered::Bool(false)),
            b'"' => self.string().map(Ordered::Str),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number().map(Ordered::Num),
            _ => None,
        }
    }
    fn string(&mut self) -> Option<String> {
        if !self.eat(b"\"") { return None; }
        let mut out = Vec::new();
        loop {
            let byte = self.bytes.get(self.index).copied()?;
            self.index += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escaped = self.bytes.get(self.index).copied()?;
                    self.index += 1;
                    let character = match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                if self.bytes.get(self.index) == Some(&b'\\') && self.bytes.get(self.index + 1) == Some(&b'u') {
                                    let saved = self.index;
                                    self.index += 2;
                                    if let Some(second) = self.hex4() {
                                        if (0xDC00..=0xDFFF).contains(&second) {
                                            let code = 0x10000 + (((unit as u32 - 0xD800) << 10) | (second as u32 - 0xDC00));
                                            char::from_u32(code)?
                                        } else {
                                            self.index = saved;
                                            char::from_u32(unit as u32)?
                                        }
                                    } else {
                                        self.index = saved;
                                        char::from_u32(unit as u32)?
                                    }
                                } else {
                                    char::from_u32(unit as u32)?
                                }
                            } else {
                                char::from_u32(unit as u32)?
                            }
                        }
                        _ => return None,
                    };
                    out.extend(character.encode_utf8(&mut [0; 4]).as_bytes());
                }
                byte => out.push(byte),
            }
        }
    }
    fn hex4(&mut self) -> Option<u16> {
        let end = self.index.checked_add(4)?;
        if end > self.bytes.len() { return None; }
        let text = std::str::from_utf8(&self.bytes[self.index..end]).ok()?;
        self.index = end;
        u16::from_str_radix(text, 16).ok()
    }
    fn number(&mut self) -> Option<String> {
        let start = self.index;
        if self.bytes.get(self.index) == Some(&b'-') { self.index += 1; }
        if self.bytes.get(self.index) == Some(&b'0') {
            self.index += 1;
        } else if self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) { self.index += 1; }
        } else {
            return None;
        }
        if self.bytes.get(self.index) == Some(&b'.') {
            self.index += 1;
            if !self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) { return None; }
            while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) { self.index += 1; }
        }
        if self.bytes.get(self.index).is_some_and(|byte| matches!(byte, b'e' | b'E')) {
            self.index += 1;
            if self.bytes.get(self.index).is_some_and(|byte| matches!(byte, b'+' | b'-')) { self.index += 1; }
            if !self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) { return None; }
            while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) { self.index += 1; }
        }
        std::str::from_utf8(&self.bytes[start..self.index]).ok().map(str::to_owned)
    }
    fn array(&mut self) -> Option<Ordered> {
        if !self.eat(b"[") { return None; }
        let mut items = Vec::new();
        self.skip();
        if self.eat(b"]") { return Some(Ordered::Arr(items)); }
        loop {
            items.push(self.value()?);
            self.skip();
            if self.eat(b"]") { return Some(Ordered::Arr(items)); }
            if !self.eat(b",") { return None; }
        }
    }
    fn object(&mut self) -> Option<Ordered> {
        if !self.eat(b"{") { return None; }
        let mut fields = Vec::new();
        self.skip();
        if self.eat(b"}") { return Some(Ordered::Obj(fields)); }
        loop {
            self.skip();
            let key = self.string()?;
            self.skip();
            if !self.eat(b":") { return None; }
            fields.push((key, self.value()?));
            self.skip();
            if self.eat(b"}") { return Some(Ordered::Obj(fields)); }
            if !self.eat(b",") { return None; }
        }
    }
}

fn parse_ordered(bytes: &[u8]) -> Option<Ordered> {
    let mut parser = OrderedParser { bytes, index: 0 };
    let value = parser.value()?;
    parser.skip();
    (parser.index == bytes.len()).then_some(value)
}

fn ordered_integer(value: &Ordered) -> bool {
    let Ordered::Num(text) = value else { return false };
    text.parse::<f64>().ok().is_some_and(|number| number.is_finite() && number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0)
}

fn ordered_number(value: &Ordered) -> bool {
    let Ordered::Num(text) = value else { return false };
    text.parse::<f64>().ok().is_some_and(|number| number.is_finite())
}

fn valid_difficulty_record(record: &Ordered) -> bool {
    let Ordered::Obj(_) = record else { return false };
    let usd_ok = match ordered_get(record, "usd") {
        Some(Ordered::Null) => true,
        Some(value) => ordered_number(value),
        None => false,
    };
    ordered_text(record, "model").is_some()
        && ordered_get(record, "passes").is_some_and(ordered_integer)
        && ordered_get(record, "k").is_some_and(ordered_integer)
        && matches!(ordered_text(record, "band"), Some("in_band" | "too_easy" | "too_hard" | "undecided"))
        && usd_ok
}

fn ordered_difficulty_tasks(bytes: &[u8]) -> Option<Vec<(String, Ordered)>> {
    let Ordered::Obj(fields) = parse_ordered(bytes)? else { return None };
    let tasks = fields.iter().find(|(key, _)| key == "tasks")?.1.clone();
    let Ordered::Obj(records) = tasks else { return None };
    if records.iter().any(|(_, record)| !valid_difficulty_record(record)) {
        return None;
    }
    Some(records)
}

fn solve_ordered(solve: &SolveReport) -> Ordered {
    json_to_ordered(&solve_json(solve))
}

fn difficulty_record_ordered(model: &str, agent: &str, solves: &[SolveReport], budget: f64, stopped: &str, digest: &str, runner: Option<&str>, measured_at: &str) -> Ordered {
    let done = solves.iter().filter(|solve| finished_outcome(&solve.outcome)).collect::<Vec<_>>();
    let passes = solves.iter().filter(|solve| solve.outcome == "passed").count();
    let mut failures: Vec<(String, i64)> = Vec::new();
    for solve in &done {
        for check in &solve.failed_checks {
            if let Some(found) = failures.iter_mut().find(|(id, _)| id == check) {
                found.1 += 1;
            } else {
                failures.push((check.clone(), 1));
            }
        }
    }
    let total = if solves.iter().any(|solve| solve.usd.is_none()) {
        Ordered::Null
    } else {
        Ordered::Num(json_number_text(cents(solves.iter().map(|solve| solve.usd.unwrap_or(0.0)).sum())))
    };
    Ordered::Obj(vec![
        ("model".into(), Ordered::Str(model.to_owned())),
        ("agent".into(), Ordered::Str(agent.to_owned())),
        ("measured_at".into(), Ordered::Str(measured_at.to_owned())),
        ("band".into(), Ordered::Str(band_of(solves).to_owned())),
        ("stopped".into(), Ordered::Str(stopped.to_owned())),
        ("k".into(), Ordered::Num(done.len().to_string())),
        ("passes".into(), Ordered::Num(passes.to_string())),
        ("unfinished".into(), Ordered::Num((solves.len() - done.len()).to_string())),
        ("usd".into(), total),
        ("budget_usd".into(), Ordered::Num(json_number_text(budget))),
        ("turns".into(), Ordered::Arr(done.iter().map(|solve| solve.turns.map(|turns| Ordered::Num(turns.to_string())).unwrap_or(Ordered::Null)).collect())),
        ("failures_per_check".into(), Ordered::Obj(failures.into_iter().map(|(id, count)| (id, Ordered::Num(count.to_string()))).collect())),
        ("solves".into(), Ordered::Arr(solves.iter().map(solve_ordered).collect())),
        ("task_sha256".into(), Ordered::Str(digest.to_owned())),
        ("versions".into(), Ordered::Obj(vec![
            ("rea".into(), Ordered::Str(crate::mcp_server::PACKAGE_VERSION.into())),
            ("runner".into(), runner.map(str::to_owned).map(Ordered::Str).unwrap_or(Ordered::Null)),
        ])),
    ])
}

fn difficulty_section_ordered(tasks: &[(String, Ordered)]) -> String {
    let lines = tasks.iter().map(|(name, record)| {
        let model = ordered_text(record, "model").unwrap_or("");
        let passes = match ordered_get(record, "passes") { Some(Ordered::Num(text)) => text.as_str(), _ => "0" };
        let k = match ordered_get(record, "k") { Some(Ordered::Num(text)) => text.as_str(), _ => "0" };
        let band = match ordered_text(record, "band").unwrap_or("") {
            "in_band" => "in the band",
            "too_easy" => "too easy",
            "too_hard" => "too hard",
            _ => "undecided",
        };
        let cost = match ordered_get(record, "usd") {
            Some(Ordered::Null) | None => "cost unknown".to_owned(),
            Some(Ordered::Num(text)) => format!("${:.2} in all", text.parse::<f64>().unwrap_or(0.0)),
            Some(_) => "cost unknown".to_owned(),
        };
        format!("- `{name}`: {model} passed {passes} of {k}, {band}, {cost}.")
    }).collect::<Vec<_>>().join("\n");
    format!("## Measured difficulty\n\n`difficulty.json` records each task's solves in fresh computers, by REA's `measure_build_task`: 3 solves, 2 more\nunless they pass none or all, and a task is in the band when it passes 1 to 3 of 5.\n\n{lines}\n")
}

fn load_measure_records(bundle: &str) -> Result<(Vec<(String, Ordered)>, String)> {
    let tasks = match read_host_file(bundle, "difficulty.json", RECORD_BYTES, false) {
        HostRead::Missing => Vec::new(),
        HostRead::Unreadable | HostRead::Oversize { .. } => return Err(records_refused(bundle, "difficulty.json", "cannot be read")),
        HostRead::Bytes(bytes) => match (ordered_difficulty_tasks(&bytes), difficulty_tasks(&bytes).unwrap_or(None)) {
            (Some(tasks), Some(_)) => tasks,
            _ => return Err(records_refused(bundle, "difficulty.json", "is not a difficulty file REA reads")),
        },
    };
    let readme = match read_host_file(bundle, "README.md", RECORD_BYTES, false) {
        HostRead::Missing => String::new(),
        HostRead::Unreadable | HostRead::Oversize { .. } => return Err(records_refused(bundle, "README.md", "cannot be read")),
        HostRead::Bytes(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
    };
    Ok((tasks, readme))
}

fn pretty_json(value: &Json) -> String {
    fn write(value: &Json, indent: usize, out: &mut String) {
        match value {
            Obj(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (index, (key, item)) in fields.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    out.push_str(&crate::quote(key));
                    out.push_str(": ");
                    write(item, indent + 1, out);
                    if index + 1 != fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
            other => out.push_str(&other.string()),
        }
    }
    let mut out = String::new();
    write(value, 0, &mut out);
    out.push('\n');
    out
}

fn difficulty_section(tasks: &Json) -> String {
    let lines = if let Obj(records) = tasks {
        records.iter().map(|(name, record)| {
            let model = record.get("model").and_then(Json::text).unwrap_or("");
            let passes = match record.get("passes") { Ok(Num(text)) => text.as_str(), _ => "0" };
            let k = match record.get("k") { Ok(Num(text)) => text.as_str(), _ => "0" };
            let band = match record.get("band").and_then(Json::text).unwrap_or("") {
                "in_band" => "in the band",
                "too_easy" => "too easy",
                "too_hard" => "too hard",
                _ => "undecided",
            };
            let cost = match record.get("usd") {
                Ok(Null) | Err(_) => "cost unknown".to_owned(),
                Ok(Num(text)) => {
                    let amount = text.parse::<f64>().unwrap_or(0.0);
                    format!("${amount:.2} in all")
                }
                Ok(_) => "cost unknown".to_owned(),
            };
            format!("- `{name}`: {model} passed {passes} of {k}, {band}, {cost}.")
        }).collect::<Vec<_>>().join("\n")
    } else {
        String::new()
    };
    format!("## Measured difficulty\n\n`difficulty.json` records each task's solves in fresh computers, by REA's `measure_build_task`: 3 solves, 2 more\nunless they pass none or all, and a task is in the band when it passes 1 to 3 of 5.\n\n{lines}\n")
}

fn with_difficulty_section(readme: &str, section: &str) -> String {
    let heading = "\n## Measured difficulty\n";
    if let Some(start) = readme.find(heading) {
        let search_from = start + 1;
        let next = readme[search_from..].find("\n## ").map(|offset| search_from + offset);
        let tail = next.map(|index| &readme[index..]).unwrap_or("");
        format!("{}{section}{tail}", &readme[..=start])
    } else {
        format!("{}\n\n{section}", readme.trim_end_matches('\n'))
    }
}

fn measure_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn measure_task(args: &Json) -> Result<Json> {
    let bundle_text = field(args, "bundle")?.to_owned();
    if bundle_text.contains('\0') || !PathBuf::from(&bundle_text).is_absolute() {
        return Err("bundle must be an absolute local path.".into());
    }
    let task = field(args, "task")?.to_owned();
    let model = field(args, "model")?.to_owned();
    let agent = args.get("agent").ok().and_then(|value| value.text().ok()).filter(|value| !value.is_empty()).unwrap_or("agent").to_owned();
    let amount = match args.get("budget_usd")? {
        Num(text) => text.parse::<f64>().map_err(|_| "budget_usd must be a number.".to_owned())?,
        _ => return Err("budget_usd must be a number.".into()),
    };
    if !amount.is_finite() || amount <= 0.0 || amount > 1000.0 {
        return Err("budget_usd must be from 0 through 1000.".into());
    }
    let task_relative = format!("tasks/{task}.json");
    let verifier_relative = format!("artifacts/{task}-check/verify.py");
    let budget_bytes = guest_working_bytes();
    let task_bytes = match read_host_file(&bundle_text, &task_relative, budget_bytes, true) {
        HostRead::Bytes(bytes) => bytes,
        HostRead::Oversize { path, max_bytes } => return Err(resource_constraint(&path, max_bytes)),
        HostRead::Missing | HostRead::Unreadable => {
            return Err(invalid_input(
                &format!("The bundle at {bundle_text} holds no readable {task_relative}."),
                "Name a task the bundle's export wrote, with its steps and verifier.",
            ));
        }
    };
    let verifier_bytes = match read_host_file(&bundle_text, &verifier_relative, budget_bytes, true) {
        HostRead::Bytes(bytes) => bytes,
        HostRead::Oversize { path, max_bytes } => return Err(resource_constraint(&path, max_bytes)),
        HostRead::Missing | HostRead::Unreadable => {
            return Err(invalid_input(
                &format!("The bundle at {bundle_text} holds no readable {verifier_relative}."),
                "Name a task the bundle's export wrote, with its steps and verifier.",
            ));
        }
    };
    let mut digested = task_bytes;
    digested.extend(verifier_bytes);
    let digest = remote::sha256_hex(&digested);
    // Refuse records that cannot be kept before a solve is paid for.
    load_measure_records(&bundle_text)?;
    let program = match crate::build_computer::build_runner_program() {
        Ok(program) => program,
        Err(message) => return Err(capability_unavailable(MEASURE, &message, RUNNER_REMEDIATION)),
    };
    let mut solves = Vec::new();
    let mut runner = None;
    let stopped;
    loop {
        let (again, reason) = next_solve(&solves, amount);
        if !again {
            stopped = if reason.is_empty() { "decided" } else { reason };
            break;
        }
        let report = match run_one_solve(&program, &bundle_text, &task, &model, &agent) {
            Ok(report) => report,
            Err(error) => {
                let message = format!("Measuring {task} failed after {} solve(s): {error}", solves.len());
                return Err(execution_failure(
                    MEASURE,
                    &message,
                    "Check the bundle files and host I/O error, then retry or retain the completed solve results.",
                ));
            }
        };
        match report {
            Ok(report) => {
                if report.runner.is_some() {
                    runner = report.runner.clone();
                }
                solves.push(report);
            }
            Err(error) => {
                return Err(invalid_input(
                    &format!("A solve of {task} did not run: {error}"),
                    "Fix what the error names, such as the model endpoint the runner needs (LITELLM_BASE_URL and LITELLM_API_KEY where REA starts, or the runner's own [model] configuration file), and measure again.",
                ));
            }
        }
    }
    let measured_at = timestamp()?;
    let record = difficulty_record_ordered(&model, &agent, &solves, amount, stopped, &digest, runner.as_deref(), &measured_at);
    let _guard = measure_write_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    // Read again under the write lock so a measure that finished earlier is merged, not overwritten.
    let (mut tasks, readme) = load_measure_records(&bundle_text)?;
    if let Some(slot) = tasks.iter_mut().find(|(name, _)| name == &task) {
        slot.1 = record.clone();
    } else {
        tasks.push((task.clone(), record.clone()));
    }
    let difficulty_path = Path::new(&bundle_text).join("difficulty.json");
    let document = Ordered::Obj(vec![("tasks".into(), Ordered::Obj(tasks.clone()))]);
    let ordered_document = stringify_pretty(&document);
    let plain_document = pretty_json(&ordered_to_json(&document));
    let document_text = if plain_document == ordered_document { plain_document } else { ordered_document };
    std::fs::write(&difficulty_path, document_text)
        .map_err(|error| format!("The bundle's difficulty.json could not be written: {error}"))?;
    let readme_path = Path::new(&bundle_text).join("README.md");
    let ordered_section = difficulty_section_ordered(&tasks);
    let tasks_value = Obj(tasks.iter().map(|(name, record)| (name.clone(), ordered_to_json(record))).collect());
    let plain_section = difficulty_section(&tasks_value);
    let section = if plain_section == ordered_section { plain_section } else { ordered_section };
    std::fs::write(&readme_path, with_difficulty_section(&readme, &section))
        .map_err(|error| format!("The bundle's README.md could not be written: {error}"))?;
    let mut reported = match ordered_to_json(&record) {
        Obj(fields) => fields,
        other => return Ok(other),
    };
    reported.remove("versions");
    let mut response = crate::JsonObject::new();
    response.insert("bundle".into(), s(&bundle_text));
    response.insert("task".into(), s(&task));
    let mut listed = Vec::new();
    for key in &reported.order {
        if reported.map.contains_key(key) && !listed.iter().any(|item: &String| item == key) {
            listed.push(key.clone());
        }
    }
    for key in reported.map.keys() {
        if !listed.iter().any(|item| item == key) {
            listed.push(key.clone());
        }
    }
    for key in listed {
        if let Some(value) = reported.map.remove(&key) {
            response.insert(key, value);
        }
    }
    response.insert("difficulty_file".into(), s(&difficulty_path.display().to_string()));
    Ok(Obj(response))
}

const WITNESS_ORDER: [&str; 4] = ["seed", "after_edit", "near_miss", "after_reset"];
const WITNESS_INPUTS: [&str; 6] = ["click", "drag", "scroll", "type", "type_secret", "key"];
const FRESH_WITNESS: &str = "Close this computer and start a fresh one from the bundle with start_build_computer.";
const WITNESS_AGAIN: &str = "Do what the message says, then check this stage again.";

#[derive(Clone)]
struct FiledStage {
    stage: String,
    actions_before: u64,
    checked_at: String,
    expectation: String,
    held: bool,
    settled: bool,
    read_cut: bool,
    results: Vec<Json>,
    remediation: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WitnessPhase {
    Open,
    Saving,
    Saved,
}

struct LoggedSnapshot {
    entries: Json,
    dropped: u64,
}

struct OpenWitness {
    digest: String,
    task_name: String,
    directory: String,
    recording_id: Option<String>,
    stages: Vec<FiledStage>,
    phase: WitnessPhase,
    record: Option<Json>,
    screen: bool,
    readers_defined: bool,
    /// Taken once, when the record is first saved, and reused on a retry.
    logged: Option<LoggedSnapshot>,
    /// The ended recording's manifest, kept when fetching its segments failed.
    pending_manifest: Option<Json>,
}

enum WitnessPlan {
    Grade,
    OpenSeed { directory: String, actions_before: u64 },
    File { stage: String, actions_before: u64 },
    Resave,
    Saved(Json),
}

fn witnesses() -> &'static Mutex<BTreeMap<String, OpenWitness>> {
    static WITNESSES: OnceLock<Mutex<BTreeMap<String, OpenWitness>>> = OnceLock::new();
    WITNESSES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn witness_digest(task: &task::Task) -> String {
    task.digest.clone()
}

fn stage_expectation(stage: &str) -> &'static str {
    if stage == "after_edit" { "all_pass" } else { "some_fail" }
}

fn absolute_directory(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    Path::new(path).is_absolute() || drive || path.starts_with("\\\\") || path.starts_with("//")
}

fn plan_witness_directory(directory: &str) -> Result<()> {
    let refuse = |message: &str| input_with_issue("check_build_task", message, "directory");
    if !absolute_directory(directory) {
        return Err(refuse("Output root must be absolute"));
    }
    let path = Path::new(directory);
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
    if name == "." || name == ".." {
        return Err(refuse("Invalid output directory"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(refuse("Output root cannot be a symbolic link")),
        Ok(meta) if !meta.is_dir() => Err(refuse("Output root must be a directory")),
        Ok(_) => match std::fs::read_dir(path) {
            Ok(entries) => {
                let mut entries = entries;
                if entries.next().is_none() { Ok(()) } else { Err(refuse("Output directory is not empty")) }
            }
            Err(_) => Err(refuse("Output directory is not writable")),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                Some(parent) if parent.exists() => Ok(()),
                _ => Err(refuse("Output parent is not writable")),
            }
        }
        Err(_) => Err(refuse("Output destination cannot be resolved")),
    }
}

fn result_flag(result: &Json, name: &str) -> bool {
    matches!(result.get(name), Ok(Bool(true)))
}

fn admit_log(stages: &[FiledStage], stage: &str, activity: &crate::build_computer::WitnessActivity) -> Result<u64> {
    let Some(expected) = WITNESS_ORDER.get(stages.len()).copied() else {
        return Err(invalid_input(
            "This witness has ended; start a fresh computer from the bundle to witness again.",
            WITNESS_AGAIN,
        ));
    };
    if stage != expected {
        return Err(invalid_input(
            &format!("The witness checks seed, after_edit, near_miss, after_reset in that order; the next stage is {expected}."),
            WITNESS_AGAIN,
        ));
    }
    let from = stages.last().map(|filed| filed.actions_before as i64).unwrap_or(0);
    let input = WITNESS_INPUTS.iter().fold(-1, |latest, kind| {
        latest.max(activity.last_applied.get(*kind).copied().unwrap_or(-1))
    });
    let reset = activity.last_applied.get("reset").copied().unwrap_or(-1);
    let unsettled = activity.last_unsettled_reset;
    let since = stages.last().map(|filed| filed.stage.as_str()).unwrap_or("the start");
    if stage == "after_edit" || stage == "near_miss" {
        let message = if input < from {
            Some(format!("Before checking {stage}, act on the app with act_on_build_computer: no click, drag, scroll, type, type_secret or key was applied since {since}, and a reset does not count."))
        } else if unsettled > reset && unsettled > input {
            Some(format!("A reset since {since} lost its reply, so whether it restored the seed is unknown. Reset again, or act after a reset whose reply you have, before checking {stage}."))
        } else if reset > input {
            Some(format!("A reset since {since} put the seed back; act on the app after it before checking {stage}."))
        } else {
            None
        };
        if let Some(message) = message {
            return Err(invalid_input(&message, WITNESS_AGAIN));
        }
    }
    if stage == "after_reset" && unsettled > reset && unsettled >= from {
        return Err(invalid_input(
            "The last reset's reply was lost, so whether it restored the seed is unknown. Reset again, then check after_reset once that reset is applied.",
            WITNESS_AGAIN,
        ));
    }
    if stage == "after_reset" && (reset < from || reset < input) {
        return Err(invalid_input(
            "Before checking after_reset, reset the app with act_on_build_computer action reset, and change nothing after it.",
            WITNESS_AGAIN,
        ));
    }
    Ok(activity.total)
}

fn counted_check(computer_id: &str, task_name: &str, results: &[Json], settled: bool, read_cut: bool, witness: Json) -> Json {
    let passed = results.iter().filter(|result| result_flag(result, "passed")).count();
    obj(vec![
        ("computer_id", s(computer_id)),
        ("task", s(task_name)),
        ("passed", Num(passed.to_string())),
        ("failed", Num((results.len() - passed).to_string())),
        ("results", Arr(results.to_vec())),
        ("settled", Bool(settled)),
        ("read_cut", Bool(read_cut)),
        ("witness", witness),
    ])
}

fn witness_summary(filed: &FiledStage, next: Option<&str>, record: Json) -> Json {
    let status = if !filed.held {
        "failed"
    } else if matches!(record, Null) {
        "open"
    } else {
        "held"
    };
    obj(vec![
        ("stage", s(&filed.stage)),
        ("expectation", s(&filed.expectation)),
        ("held", Bool(filed.held)),
        ("status", s(status)),
        ("next_stage", next.map(s).unwrap_or(Null)),
        ("record", record),
    ])
}

fn saved_check(computer_id: &str, task_name: &str, witness: &OpenWitness) -> Option<Json> {
    let filed = witness.stages.last()?;
    let record = witness.record.clone()?;
    Some(counted_check(
        computer_id,
        task_name,
        &filed.results,
        filed.settled,
        filed.read_cut,
        witness_summary(filed, None, record),
    ))
}

fn belongs_message(expected: &str, requested: &str) -> String {
    invalid_input(
        &format!("This witness's record belongs to {expected}, not {requested}."),
        "Ask again without directory or with the original folder; another witness needs a fresh computer.",
    )
}

fn admit_witness(computer_id: &str, task: &task::Task, stage: &str, directory: Option<&str>) -> Result<WitnessPlan> {
    let digest = witness_digest(task);
    let activity = crate::build_computer::witness_activity(computer_id);
    let guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
    let witness = guard.get(computer_id);
    if let Some(witness) = witness {
        if witness.phase == WitnessPhase::Saving {
            if let Some(requested) = directory {
                if requested != witness.directory {
                    return Err(belongs_message(&witness.directory, requested));
                }
            }
            let filed = witness.stages.last();
            if filed.map(|filed| filed.stage.as_str()) != Some(stage) || witness.digest != digest {
                let again = filed.map(|filed| filed.stage.as_str()).unwrap_or("the last stage");
                return Err(invalid_input(
                    "This witness has ended, but its record is not saved yet.",
                    &format!("Check {again} again with the same task to save it."),
                ));
            }
            return Ok(WitnessPlan::Resave);
        }
        if witness.phase == WitnessPhase::Saved {
            if witness.stages.last().map(|filed| filed.stage.as_str()) == Some(stage) && witness.digest == digest {
                if let Some(requested) = directory {
                    if requested != witness.directory {
                        return Err(belongs_message(&witness.directory, requested));
                    }
                }
                if let Some(saved) = saved_check(computer_id, &task.name, witness) {
                    return Ok(WitnessPlan::Saved(saved));
                }
            }
        }
    }
    if stage == "seed" {
        if let Some(witness) = witness {
            if witness.phase != WitnessPhase::Open || !witness.stages.is_empty() {
                return Err(invalid_input("This computer was already witnessed.", FRESH_WITNESS));
            }
            if directory != Some(witness.directory.as_str()) || witness.digest != digest {
                return Err(invalid_input(
                    "A seed check for another task or folder opened this witness and did not finish.",
                    "Check the seed again with the task and directory it was first given.",
                ));
            }
            let actions_before = admit_log(&witness.stages, stage, &activity)?;
            return Ok(WitnessPlan::File { stage: stage.to_owned(), actions_before });
        }
        let Some(directory) = directory else {
            return Err(invalid_input(
                "The seed stage opens the witness and needs directory.",
                "Give directory, a new or empty folder on this host for the record and recording.",
            ));
        };
        plan_witness_directory(directory)?;
        let actions_before = admit_log(&[], stage, &activity)?;
        return Ok(WitnessPlan::OpenSeed { directory: directory.to_owned(), actions_before });
    }
    let Some(witness) = witness else {
        return Err(invalid_input(
            "No witness is open on this computer.",
            "Check the seed stage first, with directory.",
        ));
    };
    if witness.phase != WitnessPhase::Open {
        return Err(invalid_input("This witness has ended.", FRESH_WITNESS));
    }
    if let Some(requested) = directory {
        if requested != witness.directory {
            return Err(belongs_message(&witness.directory, requested));
        }
        return Err(invalid_input(
            "Only the seed stage takes directory.",
            "Leave directory out after the seed stage.",
        ));
    }
    if witness.digest != digest {
        return Err(invalid_input(
            "This task differs from the one the seed stage checked.",
            "Give every stage the task the seed stage checked.",
        ));
    }
    let actions_before = admit_log(&witness.stages, stage, &activity)?;
    Ok(WitnessPlan::File { stage: stage.to_owned(), actions_before })
}

fn witness_requests() -> &'static Mutex<BTreeMap<String, String>> {
    static IDS: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    IDS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// One request id per computer, fixed before the first start is sent. A seed
/// retried after a lost reply asks for the same id. `build_computer`'s UUID
/// helper is private to that module, so this uses the same OS CSPRNG and the
/// same RFC 4122 version 4 layout.
fn witness_request_id(computer_id: &str) -> Result<String> {
    let mut guard = witness_requests().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(existing) = guard.get(computer_id) {
        return Ok(existing.clone());
    }
    let id = format!("rea-witness:{}", uuid_v4()?);
    guard.insert(computer_id.to_owned(), id.clone());
    Ok(id)
}

fn forget_witness_request(computer_id: &str) {
    witness_requests().lock().unwrap_or_else(|poison| poison.into_inner()).remove(computer_id);
}

fn uuid_v4() -> Result<String> {
    let mut bytes = [0u8; 16];
    fill_os_random(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

fn fill_os_random(bytes: &mut [u8]) -> Result<()> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
        }
        let length = u32::try_from(bytes.len()).map_err(|_| "The witness could not make a request id: its length is invalid.".to_owned())?;
        let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), length, 0x0000_0002) };
        if status >= 0 {
            Ok(())
        } else {
            Err(format!("The witness could not make a request id: BCryptGenRandom returned {status:#x}."))
        }
    }
    #[cfg(unix)]
    {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| std::io::Read::read_exact(&mut file, bytes))
            .map_err(|error| format!("The witness could not make a request id: {error}."))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = bytes;
        Err("The witness could not make a request id: this host has no supported system random source.".into())
    }
}

fn start_witness_recording(computer: &remote::Computer, computer_id: &str, task: &task::Task, directory: &str) -> Result<()> {
    let request = witness_request_id(computer_id)?;
    let started = computer.start_recording(&request).map_err(|error| {
        execution_failure(
            "check_build_task",
            &format!("The witness could not start its recording: {error}"),
            &format!("The witness could not start its recording: {error}"),
        )
    })?;
    let recording_id = field(&started, "recording_id").ok().map(str::to_owned);
    let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.insert(computer_id.to_owned(), OpenWitness {
        digest: witness_digest(task),
        task_name: task.name.clone(),
        directory: directory.to_owned(),
        recording_id,
        stages: Vec::new(),
        phase: WitnessPhase::Open,
        record: None,
        screen: task.screen,
        readers_defined: task.readers_defined,
        logged: None,
        pending_manifest: None,
    });
    Ok(())
}

fn stage_verdict(stage: &str, results: &[Json], stages: &[FiledStage]) -> &'static str {
    if stage == "after_reset" {
        let seed = stages.iter().find(|filed| filed.stage == "seed");
        let unrestored = results.iter().filter(|result| {
            let Some(seed) = seed else { return true };
            let filed = seed.results.iter().find(|filed| field(filed, "id").ok() == field(result, "id").ok());
            let Some(filed) = filed else { return true };
            if result_flag(filed, "undecided") {
                return false;
            }
            result_flag(filed, "passed") != result_flag(result, "passed")
        }).collect::<Vec<_>>();
        if unrestored.iter().any(|result| !result_flag(result, "undecided")) {
            return "not_held";
        }
        let unread = results.iter().any(|result| {
            let Some(seed) = seed else { return false };
            seed.results.iter().any(|filed| {
                field(filed, "id").ok() == field(result, "id").ok()
                    && (result_flag(filed, "undecided") || result_flag(result, "undecided"))
            })
        });
        if !unrestored.is_empty() || unread {
            return "undecided";
        }
    }
    let failed = results.iter().filter(|result| !result_flag(result, "passed")).collect::<Vec<_>>();
    let shown = failed.iter().any(|result| !result_flag(result, "undecided"));
    if stage_expectation(stage) == "some_fail" {
        return if shown { "held" } else if !failed.is_empty() { "undecided" } else { "not_held" };
    }
    if shown || results.is_empty() {
        "not_held"
    } else if !failed.is_empty() {
        "undecided"
    } else {
        "held"
    }
}

fn recording_retry(error: &str) -> String {
    execution_failure(
        "check_build_task",
        &format!("The witness recording could not be saved: {error}. Check this stage again to retry it."),
        &format!("The witness recording could not be saved: {error}. Check this stage again to retry it."),
    )
}

fn stage_json(stage: &FiledStage) -> Json {
    let mut fields = vec![
        ("stage", s(&stage.stage)),
        ("actions_before", Num(stage.actions_before.to_string())),
        ("checked_at", s(&stage.checked_at)),
        ("expectation", s(&stage.expectation)),
        ("held", Bool(stage.held)),
        ("settled", Bool(stage.settled)),
        ("read_cut", Bool(stage.read_cut)),
        ("results", Arr(stage.results.clone())),
    ];
    if let Some(remediation) = &stage.remediation {
        fields.push(("remediation", s(remediation)));
    }
    obj(fields)
}

fn how_checked(screen: bool, readers_defined: bool) -> String {
    if screen {
        "Checks took a screenshot of the computer and ran the bundle's own verifier as its judge, with the runner's model endpoint, three votes a question; the judge sent each screenshot and the build's two examples to that model.".into()
    } else if readers_defined {
        "Checks read the app's data/get views and the task's readers' views, the readers run in the computer through computer-exec/v1, with REA's evaluator, as the exported verifier does; the verifier itself did not run.".into()
    } else {
        "Checks read the app's data/get views with REA's evaluator, as the exported verifier does; the verifier itself did not run.".into()
    }
}

fn log_limitations(actions: &Json, dropped: u64) -> Vec<String> {
    let mut lines = Vec::new();
    if dropped != 0 {
        lines.push(format!("The action log keeps the latest 256 actions within 256 KiB, so the {dropped} earliest are not in the record; the stages' rules counted them."));
    }
    let truncated = matches!(actions, Arr(items) if items.iter().any(|action| action.get("truncated_arguments").is_ok()));
    if truncated {
        lines.push("Arguments named in an action's truncated_arguments are cut in the record, each string to 1024 bytes and each list to 64 items; the computer received them whole.".into());
    }
    lines
}

fn unsettled_limitations(stages: &[FiledStage]) -> Vec<String> {
    let unsettled = stages.iter().filter(|stage| !stage.settled).map(|stage| stage.stage.as_str()).collect::<Vec<_>>().join(", ");
    let cut = stages.iter().filter(|stage| !stage.settled && stage.read_cut).map(|stage| stage.stage.as_str()).collect::<Vec<_>>().join(", ");
    let mut lines = Vec::new();
    if !unsettled.is_empty() {
        lines.push(format!("The app's files had not held for the settle window by its bound when these stages were checked, so each graded its last completed read, with settled false: {unsettled}."));
    }
    if !cut.is_empty() {
        lines.push(format!("A read still running at the settle bound was cut, with read_cut true, in: {cut}."));
    }
    lines
}

fn recording_relative(name: &str) -> String {
    if cfg!(windows) { format!("recording\\{name}") } else { format!("recording/{name}") }
}

fn witness_log(computer_id: &str) -> (Json, u64) {
    {
        let guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(logged) = guard.get(computer_id).and_then(|witness| witness.logged.as_ref()) {
            return (logged.entries.clone(), logged.dropped);
        }
    }
    let snap = crate::build_computer::logged_actions(computer_id);
    let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(witness) = guard.get_mut(computer_id) {
        witness.logged = Some(LoggedSnapshot { entries: snap.entries.clone(), dropped: snap.dropped });
    }
    (snap.entries, snap.dropped)
}

fn save_witness_record(computer: &remote::Computer, computer_id: &str) -> Result<Json> {
    let (recording_id, directory, stages, task_name, digest, screen, readers_defined, pending) = {
        let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
        let witness = guard.get_mut(computer_id).ok_or_else(|| "No witness is open on this computer.".to_owned())?;
        witness.phase = WitnessPhase::Saving;
        (
            witness.recording_id.clone(),
            witness.directory.clone(),
            witness.stages.clone(),
            witness.task_name.clone(),
            witness.digest.clone(),
            witness.screen,
            witness.readers_defined,
            witness.pending_manifest.clone(),
        )
    };
    let (actions, dropped) = witness_log(computer_id);
    let manifest = if let Some(pending) = pending {
        pending
    } else {
        let Some(recording_id) = recording_id.as_deref() else {
            return Err(recording_retry("the witness has no recording"));
        };
        match computer.end_recording(recording_id) {
            Ok(manifest) => manifest,
            Err(error) => return Err(recording_retry(&error)),
        }
    };
    let segments = match computer.recording_segments(&manifest) {
        Ok(segments) => segments,
        Err(error) => {
            let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
            if let Some(witness) = guard.get_mut(computer_id) {
                witness.pending_manifest = Some(manifest);
            }
            return Err(recording_retry(&error));
        }
    };
    let mut segment_records = Vec::new();
    let mut segment_files = Vec::new();
    for (relative, bytes, digest) in segments {
        let name = relative.rsplit('/').next().unwrap_or(relative.as_str()).to_owned();
        let path = recording_relative(&name);
        segment_records.push(obj(vec![
            ("path", s(&path)),
            ("bytes", Num(bytes.len().to_string())),
            ("sha256", s(&digest)),
        ]));
        segment_files.push((name, bytes));
    }
    let recording_id = manifest.get("recording_id").cloned().unwrap_or(Null);
    let recording = obj(vec![
        ("recording_id", recording_id),
        ("segments", Arr(segment_records)),
    ]);
    let failed = stages.iter().find(|stage| !stage.held);
    let normalized = crate::build_computer::redact_json(&obj(vec![
        ("verdict", s(if failed.is_none() { "held" } else { "failed" })),
        ("failed_stage", failed.map(|stage| s(&stage.stage)).unwrap_or(Null)),
        ("task", obj(vec![
            ("name", s(&task_name)),
            ("sha256", s(&digest)),
        ])),
        ("stages", Arr(stages.iter().map(stage_json).collect())),
        ("actions", actions),
        ("actions_dropped", Num(dropped.to_string())),
        ("recording", recording),
    ]));
    let mut limitations = vec![how_checked(screen, readers_defined)];
    if let Ok(actions) = normalized.get("actions") {
        limitations.extend(log_limitations(actions, dropped));
    }
    limitations.extend(unsettled_limitations(&stages));
    let evidence = crate::evidence_bundle::create_evidence_record(
        obj(vec![
            ("identity", obj(vec![("kind", s("unknown")), ("reason", s("not-observed"))])),
            ("name", Null),
            ("local_path", Null),
        ]),
        obj(vec![
            ("id", s("rea-desktop")),
            ("name", s("REA desktop application capture")),
            ("version", s("1")),
        ]),
        "rea.desktop-build-witness",
        "check_build_task",
        obj(vec![
            ("task", s(&task_name)),
            ("stages", Num(stages.len().to_string())),
        ]),
        Null,
        normalized.clone(),
        "observed",
        "controlled-replay",
        Null,
        limitations,
    )?;
    let directory_path = Path::new(&directory);
    let witness_path = directory_path.join("witness.json");
    let write_folder = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(directory_path)?;
        if !segment_files.is_empty() {
            std::fs::create_dir_all(directory_path.join("recording"))?;
        }
        for (name, bytes) in &segment_files {
            std::fs::write(directory_path.join("recording").join(name), bytes)?;
        }
        std::fs::write(&witness_path, stringify_pretty(&json_to_ordered(&evidence)))?;
        Ok(())
    })();
    if let Err(error) = write_folder {
        return Err(format!("The witness record could not be written: {error}"));
    }
    let mut record_fields = crate::JsonObject::new();
    record_fields.insert("path".into(), s(&witness_path.display().to_string()));
    record_fields.insert("evidence_id".into(), evidence.get("evidence_id").cloned().unwrap_or(Null));
    if let Obj(fields) = normalized {
        let mut listed = Vec::new();
        for key in &fields.order {
            if fields.map.contains_key(key) && !listed.iter().any(|item: &String| item == key) {
                listed.push(key.clone());
            }
        }
        for key in fields.map.keys() {
            if !listed.iter().any(|item| item == key) {
                listed.push(key.clone());
            }
        }
        for key in listed {
            if let Some(value) = fields.map.get(&key) {
                record_fields.insert(key, value.clone());
            }
        }
    }
    let record = Obj(record_fields);
    let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(witness) = guard.get_mut(computer_id) {
        witness.phase = WitnessPhase::Saved;
        witness.record = Some(record.clone());
        witness.pending_manifest = None;
    }
    Ok(record)
}

fn unrestored_ids(stages: &[FiledStage], results: &[Json]) -> Vec<String> {
    let seed = stages.iter().find(|filed| filed.stage == "seed");
    results.iter().filter_map(|result| {
        let id = field(result, "id").unwrap_or("").to_owned();
        let Some(seed) = seed else { return Some(id) };
        let Some(filed) = seed.results.iter().find(|filed| field(filed, "id").ok() == field(result, "id").ok()) else {
            return Some(id);
        };
        if result_flag(filed, "undecided") {
            return None;
        }
        (result_flag(filed, "passed") != result_flag(result, "passed")).then_some(id)
    }).collect()
}

fn file_witness(computer: &remote::Computer, computer_id: &str, stage: &str, actions_before: u64, results: &[Json], settled: bool, read_cut: bool) -> Result<Json> {
    let (verdict, remediation) = {
        let guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
        let witness = guard.get(computer_id).ok_or_else(|| invalid_input("No witness is open on this computer.", "Check the seed stage first, with directory."))?;
        let verdict = stage_verdict(stage, results, &witness.stages);
        if verdict == "undecided" {
            let mut parts = results.iter().filter(|result| result_flag(result, "undecided")).filter_map(|result| field(result, "description").ok().map(str::to_owned)).collect::<Vec<_>>();
            if stage == "after_reset" {
                let seed = witness.stages.iter().find(|filed| filed.stage == "seed");
                for result in results {
                    let Some(seed) = seed else { continue };
                    let compared = seed.results.iter().any(|filed| {
                        field(filed, "id").ok() == field(result, "id").ok()
                            && (result_flag(filed, "undecided") || result_flag(result, "undecided"))
                    });
                    if compared {
                        if let Ok(id) = field(result, "id") {
                            parts.push(format!("{id} could not be compared with the seed"));
                        }
                    }
                }
            }
            let unread = parts.join("; ");
            return Err(invalid_input(
                &format!("The checks cannot decide {stage}: each failure that would settle it may come from a view that could not be read or is cut short ({unread}). Nothing was filed."),
                &format!("Check {stage} again once the app's files read whole; a view that is always cut short or unreadable needs a task whose checks read other files."),
            ));
        }
        let held = verdict == "held";
        let ids = if stage == "after_reset" && !held { unrestored_ids(&witness.stages, results) } else { Vec::new() };
        let remediation = if ids.is_empty() {
            None
        } else {
            Some(format!("The reset did not restore the seed: {} came out unlike on the seed. Find what the app's data/reset leaves changed, export again and witness a fresh computer of the new bundle.", ids.join(", ")))
        };
        (verdict, remediation)
    };
    let held = verdict == "held";
    let filed = FiledStage {
        stage: stage.to_owned(),
        actions_before,
        checked_at: timestamp()?,
        expectation: stage_expectation(stage).to_owned(),
        held,
        settled,
        read_cut,
        results: results.to_vec(),
        remediation,
    };
    let next = {
        let mut guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
        let witness = guard.get_mut(computer_id).ok_or_else(|| "No witness is open on this computer.".to_owned())?;
        witness.stages.push(filed.clone());
        WITNESS_ORDER.get(witness.stages.len()).copied()
    };
    if held && stage != "after_reset" {
        return Ok(witness_summary(&filed, next, Null));
    }
    let record = save_witness_record(computer, computer_id)?;
    Ok(witness_summary(&filed, None, record))
}

fn check_task(args: &Json) -> Result<Json> {
    let (computer_id, turn) = take_live_computer_turn(args)?;
    let parsed_task = task::parse_task(args.get("task")?).map_err(|error| {
        invalid_input(
            &format!("The task is refused: {error}"),
            "Pass the task as export_build_environment took it.",
        )
    })?;
    let stage = args.get("stage").ok().and_then(|value| value.text().ok()).map(str::to_owned);
    let directory = args.get("directory").ok().and_then(|value| value.text().ok()).map(str::to_owned);
    let plan = if let Some(stage) = stage.as_deref() {
        admit_witness(&computer_id, &parsed_task, stage, directory.as_deref())?
    } else {
        WitnessPlan::Grade
    };
    let mut plan = match plan {
        WitnessPlan::Saved(saved) => return Ok(saved),
        other => other,
    };
    let root = data_root();
    let computer = open_computer_in_turn(&root, &computer_id, &turn)?;
    let opened = match &plan {
        WitnessPlan::OpenSeed { directory, actions_before } => Some((directory.clone(), *actions_before)),
        _ => None,
    };
    if let Some((directory, actions_before)) = opened {
        start_witness_recording(&computer, &computer_id, &parsed_task, &directory)?;
        plan = WitnessPlan::File { stage: "seed".to_owned(), actions_before };
    }
    if matches!(plan, WitnessPlan::Resave) {
        let filed = {
            let guard = witnesses().lock().unwrap_or_else(|poison| poison.into_inner());
            guard.get(&computer_id).and_then(|witness| witness.stages.last().cloned())
        };
        let record = save_witness_record(&computer, &computer_id)?;
        let filed = filed.ok_or_else(|| invalid_input("This witness has ended, but its record is not saved yet.", "Check the last stage again with the same task to save it."))?;
        return Ok(counted_check(&computer_id, &parsed_task.name, &filed.results, filed.settled, filed.read_cut, witness_summary(&filed, None, record)));
    }
    if parsed_task.checks.iter().any(|check| field(check, "kind").ok() == Some("screen_judge")) {
        return Err(invalid_input(
            "A screen_judge is checked by the bundle's own judge, so it needs a computer started from the bundle.",
            "Start a computer from the exported bundle with start_build_computer and check it there.",
        ));
    }
    let (mut parts, mut views) = computer.app_state()?;
    let start = Instant::now();
    let mut last_change = start;
    let mut prior = app_state_signature(&parts, &views);
    let mut settled = false;
    while start.elapsed() < Duration::from_millis(15_000) {
        std::thread::sleep(Duration::from_millis(500));
        let (next_parts, next_views) = computer.app_state()?;
        let signature = app_state_signature(&next_parts, &next_views);
        let now = Instant::now();
        if signature != prior {
            prior = signature;
            last_change = now;
        }
        parts = next_parts;
        views = next_views;
        if now.duration_since(last_change) >= Duration::from_millis(3_000) {
            settled = true;
            break;
        }
    }
    let files = home_files_from_parts(&parts).unwrap_or_default();
    let views = checkpoint_views(&obj(vec![("views", Obj(views))]), &files);
    let mut reader_views = BTreeMap::new();
    for reader in &parsed_task.readers {
        let id = field(reader, "id")?;
        let path = field(reader, "file")?;
        let view = match computer.read_home_files(&[path.to_owned()]) {
            Ok(files) => match files.get(path) {
                Some(bytes) => computer.run_isolated_reader(reader, bytes).unwrap_or_else(|error| {
                    obj(vec![
                        ("format", s(reader_view_format(reader))),
                        ("error", s(&error)),
                    ])
                }),
                None => obj(vec![
                    ("format", s(reader_view_format(reader))),
                    ("error", s("The reader's input file is absent from the live computer.")),
                ]),
            },
            Err(error) => obj(vec![
                ("format", s(reader_view_format(reader))),
                ("error", s(&error)),
            ]),
        };
        reader_views.insert(id.to_owned(), view);
    }
    let live_results = if parsed_task.readers.is_empty() {
        task::evaluate(&parsed_task, &views)
    } else {
        task::evaluate_with_readers(&parsed_task, &views, &reader_views)
    };
    let results = match saved_checkpoint_grade(&root, &computer, &computer_id, &parsed_task) {
        Ok(saved) if saved == live_results => saved,
        _ => live_results,
    };
    let read_cut = task::read_cut(&views);
    let witness = if let WitnessPlan::File { stage, actions_before } = plan {
        file_witness(&computer, &computer_id, &stage, actions_before, &results, settled, read_cut)?
    } else {
        Null
    };
    Ok(counted_check(&computer_id, &parsed_task.name, &results, settled, read_cut, witness))
}

fn app_state_signature(parts: &[Json], views: &crate::JsonObject) -> String {
    let mut files = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        if field(part, "kind").ok() != Some("file") {
            continue;
        }
        let file = part.get("file").ok();
        let metadata = part.get("metadata").ok();
        let path = metadata
            .and_then(|value| value.get("urn:agentenv:data-objects/v1").ok())
            .and_then(|value| field(value, "path").ok())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("#{index}"));
        let content = file
            .and_then(|value| field(value, "bytes").ok().or_else(|| field(value, "uri").ok()))
            .unwrap_or("");
        files.push((path, content.to_owned()));
    }
    files.sort();
    format!("files={files:?}; views={}", Json::Obj(views.clone().into()).string())
}

fn validate_required(tool: &str, args: &Json) -> Result<()> {
    const INVALID: &str = "Analysis input is invalid. Check the arguments and try again.";
    let required: &[&str] = match tool {
        "check_build_task" => &["computer_id", "task"],
        "close_build_computer" | "stop_build_capture" | "start_build_capture" => {
            &["computer_id"]
        }
        "mark_build_checkpoint" => &["computer_id", "name"],
        "measure_build_task" => &["bundle", "task", "model", "budget_usd"],
        "record_build_consent" => &["computer_id", "kind", "subject", "words"],
        "export_build_environment" => &["computer_id", "tasks", "directory"],
        _ => return Ok(()),
    };
    let Obj(fields) = args else {
        return Err(INVALID.into());
    };
    if required.iter().any(|name| !fields.contains_key(*name)) {
        return Err(INVALID.into());
    }
    Ok(())
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    validate_required(tool, args)?;
    let mut collector = crate::health_receipt::Collector::open(tool);
    let result = match tool {
        "check_build_task" => check_task(args),
        "close_build_computer" => {
            let computer_id = field(args, "computer_id")?.to_owned();
            let root = data_root();
            let teardown = crate::build_computer::close(&root, &computer_id)?;
            mark_capture_closed(&root, &computer_id)?;
            witnesses().lock().unwrap_or_else(|poison| poison.into_inner()).remove(&computer_id);
            forget_witness_request(&computer_id);
            Ok(obj(vec![
                ("computer_id", s(&computer_id)),
                ("teardown", s(teardown)),
            ]))
        }
        "start_build_capture" => start_capture(args),
        "stop_build_capture" => stop_capture(args),
        "mark_build_checkpoint" => mark_checkpoint(args),
        "measure_build_task" => measure_task(args),
        "record_build_consent" => record_consent(args),
        "export_build_environment" => export_capture(args),
        other => Err(format!("{other} is not implemented in this build")),
    };
    let result = match result {
        Err(error) if tool != "close_build_computer" && !error.starts_with('{') && error.starts_with("No build computer has this id") => {
            Err(invalid_input(
                "No build computer has this id in this REA server; start one with start_build_computer.",
                "Start one with start_build_computer.",
            ))
        }
        other => other,
    };
    if let Some(collector) = collector.as_mut() {
        match &result {
            Ok(value) => {
                collector.set_counts(build_capture_counts(tool, value));
                collector.set_exit_code(0);
            }
            Err(_) => collector.set_exit_code(1),
        }
    }
    result
}

fn build_receipt_u64(value: &Json, key: &str) -> Option<u64> {
    match value.get(key).ok()? {
        Num(text) => text.parse().ok(),
        _ => None,
    }
}

fn build_receipt_len(value: &Json, key: &str) -> Option<u64> {
    value.get(key).ok()?.array().ok().map(|items| items.len() as u64)
}

fn build_capture_counts(tool: &str, value: &Json) -> crate::health_receipt::CaptureCounts {
    let mut counts = crate::health_receipt::CaptureCounts::default();
    match tool {
        "record_build_consent" => counts.operations = build_receipt_u64(value, "consents"),
        "start_build_capture" => {
            counts.operations = Some(1);
            counts.frames = match value.get("screenshot").ok() {
                Some(Null) | None => None,
                Some(_) => Some(1),
            };
        }
        "mark_build_checkpoint" => {
            if let Ok(checkpoint) = value.get("checkpoint") {
                counts.operations = build_receipt_u64(checkpoint, "entries");
                counts.bytes = build_receipt_u64(checkpoint, "retained_bytes");
            }
        }
        "stop_build_capture" => counts.operations = build_receipt_len(value, "checkpoints"),
        "export_build_environment" => {
            counts.operations = build_receipt_u64(value, "files");
            counts.bytes = build_receipt_u64(value, "bytes");
        }
        "check_build_task" | "measure_build_task" | "close_build_computer" => counts.operations = Some(1),
        _ => {}
    }
    counts
}

/// A close cancels any active capture operation with the computer's shared
/// turn. Record that interruption once teardown has completed so a later
/// capture cannot mistake the closed computer's run for a live one.
fn mark_capture_closed(root: &Path, computer_id: &str) -> Result<()> {
    let path = capture_directory(root, computer_id)?.join("capture.json");
    if !path.exists() {
        return Ok(());
    }
    let _guard = capture_write_lock().lock().unwrap_or_else(|poison| poison.into_inner());
    let (directory, mut state) = read_capture_record(root, computer_id)?;
    if matches!(field(&state, "status")?, "starting" | "running" | "stopping" | "unreleased") {
        set_field(&mut state, "status", s("aborted"))?;
        set_field(&mut state, "end_reason", s("computer_closed"))?;
        set_field(&mut state, "updated_ms", Num(elapsed_ms().to_string()))?;
        write_capture_record(&directory, &state)?;
    }
    Ok(())
}

#[path = "build_capture/guest.rs"]
pub mod guest;
