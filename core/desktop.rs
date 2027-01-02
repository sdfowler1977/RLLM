//! Desktop host: the same application core, the window, the transport and the key.
//! Product logic stays in the core. This file owns the window and the platform work.
//! On Windows the image is a GUI program, so a double-click does not open a console.
//! `--stdio` and `--mcp` attach to a parent console when standard output is not
//! already open, which keeps a redirected pipe on the handles the parent passed.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
include!("lib.rs");
mod harness_mcp;
mod task_host;

use std::io::{Read, Seek, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

const EFFECT_HOPS: usize = 256;
// Counts the platform work the host really performed, so a verification leg
// cannot pass by never running.
static EXECUTED_TOOLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static CAPTURED_FRAMES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
// Ownership tokens the core names on an effect and expects back untouched.
const TICKETS: &[&str] = &[
    "drive_ticket",
    "child_ticket",
    "session",
    "ticket",
    "web_ticket",
    "capture_token",
    "stream_ticket",
    "tool_ticket",
    "tool_binding",
    "connection",
    "chat",
    "agent",
    "request",
    "tree",
    "editor",
    "editor_dialog",
    "phase",
    "content",
];

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").to_string()
}

fn number(value: &Json, key: &str) -> i64 {
    match get(value, key) {
        Num(raw) | Str(raw) => raw.parse().unwrap_or(0),
        _ => 0,
    }
}

fn boolean(value: &Json, key: &str) -> bool {
    match get(value, key) {
        Bool(flag) => *flag,
        Str(raw) => *raw == *"true",
        _ => false,
    }
}

fn put(target: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = target {
        fields.insert(key.into(), value);
    }
}

fn set_field(state: Json, key: &str, value: Json) -> Json {
    let mut state = state;
    if state == Null {
        state = Obj(BTreeMap::new());
    }
    put(&mut state, key, value);
    state
}

fn arguments() -> Vec<std::ffi::OsString> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        unsafe extern "system" {
            fn GetCommandLineW() -> *const u16;
            fn CommandLineToArgvW(cmd: *const u16, argc: *mut i32) -> *mut *mut u16;
            fn LocalFree(block: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        }
        unsafe {
            let mut count = 0i32;
            let argv = CommandLineToArgvW(GetCommandLineW(), &mut count);
            if argv.is_null() || count <= 0 {
                return Vec::new();
            }
            let mut args = Vec::new();
            for index in 1..count {
                let ptr = *argv.add(index as usize);
                if ptr.is_null() {
                    continue;
                }
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                    if len > 32768 {
                        break;
                    }
                }
                args.push(std::ffi::OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
            }
            LocalFree(argv as *mut std::ffi::c_void);
            return args;
        }
    }
    #[cfg(not(windows))]
    std::env::args_os().skip(1).collect()
}

fn has_flag(args: &[std::ffi::OsString], flag: &str) -> bool {
    args.iter().any(|value| value == flag)
}

fn option_path(args: &[std::ffi::OsString], flag: &str) -> Result<Option<PathBuf>> {
    let prefix = format!("{flag}=");
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == flag {
            let value = args.get(i + 1).ok_or_else(|| format!("{flag} needs a value"))?;
            if value.is_empty() || (value.to_string_lossy().starts_with('-') && value.len() > 1) {
                return Err(format!("{flag} needs a value"));
            }
            return Ok(Some(PathBuf::from(value)));
        }
        if let Some(text) = arg.to_str() {
            if let Some(rest) = text.strip_prefix(&prefix) {
                if rest.is_empty() {
                    return Err(format!("{flag} needs a value"));
                }
                return Ok(Some(PathBuf::from(rest)));
            }
        }
        i += 1;
    }
    Ok(None)
}

fn option_value(args: &[std::ffi::OsString], flag: &str) -> Result<Option<String>> {
    let mut i = 0usize;
    let mut found = None;
    while i < args.len() {
        if args[i] == flag {
            let Some(next) = args.get(i + 1) else {
                return Err(format!("{flag} needs a value"));
            };
            let value = next.to_str().ok_or_else(|| format!("{flag} value must be UTF-8"))?;
            if value.is_empty() {
                return Err(format!("{flag} needs a value"));
            }
            found = Some(value.to_string());
            i += 2;
            continue;
        }
        if let Some(utf8) = args[i].to_str() {
            if let Some((name, rest)) = utf8.split_once('=') {
                if name == flag {
                    if rest.is_empty() {
                        return Err(format!("{flag} needs a value"));
                    }
                    found = Some(rest.to_string());
                }
            }
        }
        i += 1;
    }
    Ok(found)
}

fn parse_budget_cli_args(args: &[std::ffi::OsString]) -> Result<(Option<usize>, Option<u64>, Option<u64>)> {
    let steps = match option_value(args, "--turn-step-budget")? {
        Some(raw) => Some(turn_budget::parse_step_budget(&raw)?),
        None => None,
    };
    let time_secs = match option_value(args, "--turn-time-budget")? {
        Some(raw) => Some(turn_budget::parse_time_budget_secs(&raw)?),
        None => None,
    };
    let stall_secs = match option_value(args, "--stream-stall-timeout")? {
        Some(raw) => Some(turn_budget::parse_stream_stall_secs(&raw)?),
        None => None,
    };
    Ok((steps, time_secs, stall_secs))
}

fn validate_cli_args(args: &[std::ffi::OsString]) -> Result<()> {
    const BOOL_FLAGS: &[&str] = &[
        "--mcp", "--stdio", "--check", "--linked", "--jsonl",
        "--tls-self-check", "--self-continue", "--scene-report",
        "--help", "-h",
    ];
    const VALUE_FLAGS: &[&str] = &[
        "--state", "--state-dir", "--key", "--root", "--write-icon",
        "--turn-step-budget", "--turn-time-budget", "--stream-stall-timeout",
    ];
    let mut i = 0usize;
    let mut saw_state = false;
    let mut saw_state_dir = false;
    while i < args.len() {
        let raw = args[i].to_string_lossy();
        if BOOL_FLAGS.contains(&raw.as_ref()) {
            i += 1;
            continue;
        }
        if VALUE_FLAGS.contains(&raw.as_ref()) {
            if raw == "--state" { if saw_state { return Err("--state specified more than once".into()); } saw_state = true; }
            if raw == "--state-dir" { if saw_state_dir { return Err("--state-dir specified more than once".into()); } saw_state_dir = true; }
            let Some(next) = args.get(i + 1) else {
                return Err(format!("{raw} needs a value"));
            };
            let next_str = next.to_string_lossy();
            if next.is_empty() || (next_str.starts_with('-') && next_str.len() > 1) {
                return Err(format!("{raw} needs a value"));
            }
            i += 2;
            continue;
        }
        if let Some(utf8) = args[i].to_str() {
            if let Some((flag, value)) = utf8.split_once('=') {
                if VALUE_FLAGS.contains(&flag) {
                    if value.is_empty() {
                        return Err(format!("{flag} needs a value"));
                    }
                    if flag == "--state" { if saw_state { return Err("--state specified more than once".into()); } saw_state = true; }
                    if flag == "--state-dir" { if saw_state_dir { return Err("--state-dir specified more than once".into()); } saw_state_dir = true; }
                    i += 1;
                    continue;
                }
            }
        } else if let Some((flag, _)) = raw.split_once('=') {
            if VALUE_FLAGS.contains(&flag) {
                return Err(format!("{flag}=<path> requires UTF-8; pass {flag} <path> as separate arguments"));
            }
        }
        return Err(format!("Unknown CLI option or unexpected argument: {raw}. Use --help for valid options."));
    }
    if saw_state && saw_state_dir {
        return Err("Cannot specify both --state and --state-dir".into());
    }
    let _ = parse_budget_cli_args(args)?;
    Ok(())
}

fn path_text(path: &Path) -> String {
    path.to_str().map(str::to_owned).unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn data_directory() -> PathBuf {
    if let Ok(base) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(base).join("rllm");
    }
    #[cfg(windows)]
    if let Ok(base) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(base).join("rllm");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local").join("share").join("rllm")
}

fn host_byte_budget() -> u64 {
    archive::project_budget().max(1024 * 1024)
}

/// Read at most `limit` bytes. A longer file is refused from its length before the
/// extra bytes are kept, and a short or lying length still stops at `limit`.
fn read_file_limited(file: &std::fs::File, limit: u64) -> std::io::Result<Vec<u8>> {
    if let Ok(meta) = file.metadata() {
        if meta.file_type().is_file() && meta.len() > limit {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds the memory budget"));
        }
    }
    let mut bytes = Vec::new();
    std::io::Read::take(file, limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds the memory budget"));
    }
    Ok(bytes)
}

/// A regular file, at most `limit` bytes. The type is taken from
/// `symlink_metadata` (and from `metadata` when the path is a link) before
/// anything is opened, so a pipe with no writer cannot stall a conversation
/// backup import. On Unix the open is non-blocking and the descriptor is
/// checked again, so a swap between the type check and the open is refused too.
fn read_path_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let linked = std::fs::symlink_metadata(path).map_err(|error| format!("The file could not be read: {error}"))?;
    let regular = if linked.file_type().is_symlink() {
        std::fs::metadata(path).map_err(|error| format!("The file could not be read: {error}"))?.is_file()
    } else {
        linked.is_file()
    };
    if !regular {
        return Err("The selected file is not a regular file".into());
    }
    let file = open_regular_for_read(path)?;
    let opened = file.metadata().map_err(|error| format!("The file could not be read: {error}"))?;
    if !opened.is_file() {
        return Err("The selected file is not a regular file".into());
    }
    read_file_limited(&file, limit).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            format!("The selected file exceeds {} MiB", (limit / (1024 * 1024)).max(1))
        } else {
            format!("The file could not be read: {error}")
        }
    })
}

fn open_regular_for_read(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use crate::host_fs::OpenOptionsExt;
        // Generic non-blocking bit. The host maps it before the open.
        options.custom_flags(0x800);
    }
    options.open(path).map_err(|error| format!("The file could not be read: {error}"))
}

enum PathKind {
    Missing,
    Regular,
    Other,
}

/// Type from `symlink_metadata` before any open. A pipe is not a regular file,
/// so the caller never opens it.
fn path_kind(path: &Path) -> std::io::Result<PathKind> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(PathKind::Missing),
        Err(error) => Err(error),
        Ok(meta) => {
            let regular = if meta.file_type().is_symlink() {
                std::fs::metadata(path).map(|target| target.is_file()).unwrap_or(false)
            } else {
                meta.is_file()
            };
            Ok(if regular { PathKind::Regular } else { PathKind::Other })
        }
    }
}

fn create_exclusive(path: &Path) -> std::io::Result<std::fs::File> {
    use crate::host_fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    #[cfg(unix)]
    {
        options.custom_flags(nonblocking_read_flags());
    }
    options.open(path)
}

/// Write `bytes` to a sibling temporary file and publish that file onto `path`
/// only after the write and sync succeed. An existing regular file stays in
/// place until the replacement is ready. A pipe is refused before it is opened.
fn publish_regular_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let dest = match path_kind(path).map_err(|error| format!("Saved state: {error}"))? {
        PathKind::Other => return Err("Saved state is not a regular file".into()),
        PathKind::Missing => path.to_path_buf(),
        PathKind::Regular => {
            let meta = std::fs::symlink_metadata(path).map_err(|error| format!("Saved state: {error}"))?;
            if meta.file_type().is_symlink() {
                std::fs::canonicalize(path).map_err(|error| format!("Saved state: {error}"))?
            } else {
                path.to_path_buf()
            }
        }
    };
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| format!("State directory: {error}"))?;
        }
    }
    let name = dest.file_name().ok_or_else(|| "Saved state path is empty".to_string())?;
    let parent = dest.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let temp = parent.join(format!(".{}.{}.{stamp}.new", name.to_string_lossy(), std::process::id()));
    let mut file = create_exclusive(&temp).map_err(|error| format!("Saved state: {error}"))?;
    let opened = file.metadata().map_err(|error| format!("Saved state: {error}"))?;
    if !opened.is_file() {
        drop(file);
        let _ = std::fs::remove_file(&temp);
        return Err("Saved state is not a regular file".into());
    }
    let wrote = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = wrote {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("Saved state: {error}"));
    }
    if let Err(error) = replace_published_file(&temp, &dest) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent).map_err(|error| format!("State directory: {error}"))?;
        dir.sync_all().map_err(|error| format!("State directory: {error}"))?;
    }
    Ok(())
}

fn replace_published_file(from: &Path, to: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
        }
        let source: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let dest: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe { MoveFileExW(source.as_ptr(), dest.as_ptr(), 0x1 | 0x8) } == 0 {
            return Err(format!("Saved state: {}", std::io::Error::last_os_error()));
        }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to).map_err(|error| format!("Saved state: {error}"))
    }
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    match path_kind(path).map_err(|error| format!("State key: {error}"))? {
        PathKind::Other => return Err("State key file is not a regular file".into()),
        PathKind::Regular => {
            let file = open_regular_for_read(path)?;
            let opened = file.metadata().map_err(|error| format!("State key: {error}"))?;
            if !opened.is_file() {
                return Err("State key file is not a regular file".into());
            }
            let bytes = read_file_limited(&file, 32).map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    "State key file must hold exactly 32 bytes".to_string()
                } else {
                    format!("State key: {error}")
                }
            })?;
            if bytes.len() != 32 {
                return Err("State key file must hold exactly 32 bytes".into());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        PathKind::Missing => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|error| format!("State directory: {error}"))?;
                }
            }
            let fresh = state_crypto::random_bytes(32)?;
            let mut file = create_exclusive(path).map_err(|error| format!("State key: {error}"))?;
            let opened = file.metadata().map_err(|error| format!("State key: {error}"))?;
            if !opened.is_file() {
                return Err("State key file is not a regular file".into());
            }
            file.write_all(&fresh).map_err(|error| format!("State key: {error}"))?;
            file.sync_all().map_err(|error| format!("State key: {error}"))?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&fresh);
            Ok(key)
        }
    }
}

struct Vault {
    path: PathBuf,
    key: [u8; 32],
}

struct VaultSeen {
    bytes: Option<Vec<u8>>,
    state: Json,
    disk: Json,
}

static VAULT_SEEN: std::sync::Mutex<Vec<(PathBuf, VaultSeen)>> = std::sync::Mutex::new(Vec::new());

fn vault_seen_key(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|dir| dir.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent).map(|real| real.join(name)).unwrap_or(absolute),
        _ => absolute,
    }
}

fn vault_remember(path: &Path, bytes: Option<Vec<u8>>, state: &Json, disk: &Json) {
    let key = vault_seen_key(path);
    if let Ok(mut seen) = VAULT_SEEN.lock() {
        seen.retain(|(known, _)| *known != key);
        seen.push((key, VaultSeen { bytes, state: state.clone(), disk: disk.clone() }));
    }
}

fn vault_recall(path: &Path) -> Option<(Option<Vec<u8>>, Json, Json)> {
    let key = vault_seen_key(path);
    let seen = VAULT_SEEN.lock().ok()?;
    seen.iter().find(|(known, _)| *known == key).map(|(_, entry)| (entry.bytes.clone(), entry.state.clone(), entry.disk.clone()))
}

fn vault_decode(sealed: &[u8], key: &[u8; 32]) -> Result<Json> {
    let plain = state_crypto::open(sealed, key).map_err(|error| format!("Saved state: {error}"))?;
    let text = String::from_utf8(plain).map_err(|_| "Saved state is not UTF-8".to_string())?;
    match parse(&text)? {
        Obj(fields) => Ok(Obj(fields)),
        _ => Err("Saved state is not an object".into()),
    }
}

fn vault_disk_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match path_kind(path).map_err(|error| format!("Saved state: {error}"))? {
        PathKind::Missing => Ok(None),
        PathKind::Other => Err("Saved state is not a regular file".into()),
        PathKind::Regular => std::fs::read(path).map(Some).map_err(|error| format!("Saved state: {error}")),
    }
}

struct VaultLock {
    file: std::fs::File,
}

impl VaultLock {
    fn acquire(path: &Path) -> Result<VaultLock> {
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|error| format!("State directory: {error}"))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(parent.join("state.lock"))
            .map_err(|error| format!("Saved state lock: {error}"))?;
        file.lock().map_err(|error| format!("Saved state lock: {error}"))?;
        Ok(VaultLock { file })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn b_missing_empty(b: Option<&Json>, o: Option<&Json>, t: Option<&Json>) -> bool {
    b.is_none() && matches!(o, Some(Arr(items)) if items.is_empty()) && matches!(t, Some(Arr(items)) if !items.is_empty())
}

fn merge_saved_state(base: &Json, ours: &Json, theirs: &Json) -> Json {
    if ours == base {
        return theirs.clone();
    }
    if theirs == base || ours == theirs {
        return ours.clone();
    }
    match (base, ours, theirs) {
        (Obj(base), Obj(ours), Obj(theirs)) => {
            let mut keys: Vec<String> = Vec::new();
            for (key, _) in base.0.iter().chain(ours.0.iter()).chain(theirs.0.iter()) {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
            let mut merged = Obj(JsonObject::new());
            for key in keys {
                match (base.get(&key), ours.get(&key), theirs.get(&key)) {
                    (Some(b), Some(o), Some(t)) => {
                        put(&mut merged, &key, merge_saved_state(b, o, t));
                    }
                    (_, o, t) => {
                        let fresh_empty = b_missing_empty(base.get(&key), o, t);
                        let chosen = if fresh_empty || o == base.get(&key) { t } else { o };
                        if let Some(value) = chosen {
                            put(&mut merged, &key, value.clone());
                        }
                    }
                }
            }
            merged
        }
        (_, Arr(ours), Arr(theirs)) if ours.iter().chain(theirs.iter()).all(|item| matches!(item, Obj(_)) && !merge_key(item).is_empty()) => {
            let base_items: &[Json] = match base {
                Arr(items) => items,
                _ => &[],
            };
            let find = |items: &[Json], name: &str| items.iter().find(|item| merge_key(item) == name).cloned();
            let mut names: Vec<String> = Vec::new();
            for item in theirs.iter().chain(ours.iter()) {
                let name = merge_key(item);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            let mut merged = Vec::new();
            for name in names {
                let b = find(base_items, &name);
                let o = find(ours, &name);
                let t = find(theirs, &name);
                let chosen = match (&b, &o, &t) {
                    (Some(b), Some(o), Some(t)) => Some(merge_saved_state(b, o, t)),
                    (Some(_), None, Some(t)) => {
                        if Some(t) == b.as_ref() {
                            None
                        } else {
                            Some(t.clone())
                        }
                    }
                    (Some(_), Some(o), None) => {
                        if Some(o) == b.as_ref() {
                            None
                        } else {
                            Some(o.clone())
                        }
                    }
                    (None, o, t) => o.clone().or_else(|| t.clone()),
                    (Some(_), None, None) => None,
                };
                if let Some(value) = chosen {
                    merged.push(value);
                }
            }
            Arr(merged)
        }
        (Arr(base), Arr(ours), Arr(theirs)) if ours.starts_with(base) && theirs.starts_with(base) => {
            let mut merged = ours.clone();
            merged.extend(theirs[base.len()..].iter().cloned());
            Arr(merged)
        }
        _ => ours.clone(),
    }
}

fn merge_key(item: &Json) -> String {
    let field = |key: &str| match get(item, key) {
        Str(raw) | Num(raw) if !raw.is_empty() => Some(raw.clone()),
        _ => None,
    };
    match (field("id"), field("name")) {
        (Some(id), _) => format!("id:{id}"),
        (None, Some(name)) => format!("name:{name}"),
        (None, None) => String::new(),
    }
}

impl Vault {
    /// A missing file is a fresh vault. A sealed file that fails authentication
    /// is refused rather than trusted: its bytes are kept beside the vault under
    /// a stamped name, the refusal is surfaced, and the start continues with a
    /// fresh vault. The tag check itself is never weakened, so truly altered
    /// bytes are refused the same way, and nothing is discarded silently.
    fn load(&self) -> Result<Option<Json>> {
        let _guard = VaultLock::acquire(&self.path)?;
        match path_kind(&self.path).map_err(|error| format!("Saved state: {error}"))? {
            PathKind::Missing => {
                vault_remember(&self.path, None, &Null, &Null);
                return Ok(None);
            }
            PathKind::Other => return Err("Saved state is not a regular file".into()),
            PathKind::Regular => {}
        }
        let file = open_regular_for_read(&self.path)?;
        let opened = file.metadata().map_err(|error| format!("Saved state: {error}"))?;
        if !opened.is_file() {
            return Err("Saved state is not a regular file".into());
        }
        let sealed = read_file_limited(&file, host_byte_budget()).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                "Saved state exceeds the memory budget".to_string()
            } else {
                format!("Saved state: {error}")
            }
        })?;
        let plain = match state_crypto::open(&sealed, &self.key) {
            Ok(plain) => plain,
            Err(error) => {
                let fresh = self.refuse_sealed_state(&error)?;
                vault_remember(&self.path, vault_disk_bytes(&self.path)?, &fresh, &fresh);
                return Ok(Some(fresh));
            }
        };
        let text = String::from_utf8(plain).map_err(|_| "Saved state is not UTF-8".to_string())?;
        // One parse. The saved vault is the largest synchronous read on the click path.
        match parse(&text)? {
            Obj(fields) => {
                let state = Obj(fields);
                vault_remember(&self.path, Some(sealed), &state, &state);
                Ok(Some(state))
            }
            _ => Err("Saved state is not an object".into()),
        }
    }

    /// Refuse a sealed file that failed authentication: its bytes are renamed
    /// beside the vault under a stamped name, so the evidence stays exact and
    /// the vault path stands empty for a fresh vault. The refusal is surfaced as
    /// a startup line and as a state notice; a refused seal is never trusted as
    /// state.
    fn refuse_sealed_state(&self, reason: &str) -> Result<Json> {
        let kept = self.set_refused_aside()?;
        let notice = format!(
            "{reason}. Its refused bytes are preserved beside the vault as {}; a fresh vault was started.",
            kept.display()
        );
        if EXPECTED_REFUSAL_CHECK.with(std::cell::Cell::get) {
            let _ = write_stdout_line(&format!("note expected refusal check: {reason}"));
        } else {
            write_stderr_line(&notice);
        }
        let mut state = obj(vec![]);
        put(&mut state, "notice", s(&notice));
        put(&mut state, "state_refused", s(&kept.to_string_lossy()));
        put(&mut state, "notice_error", Bool(true));
        Ok(state)
    }

    /// Rename the refused vault file to a stamped sibling of itself. Renaming
    /// keeps the evidence exact and leaves the vault path empty, so a start that
    /// saves nothing still begins from a fresh vault instead of refusing the
    /// same bytes again. A second refusal inside the same stamp carries a
    /// nanosecond timestamp suffix, so no refused copy is ever overwritten.
    fn set_refused_aside(&self) -> Result<PathBuf> {
        let stem = self
            .path
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "state".into());
        let name = format!("{stem}.refused.{}", application::stamp());
        let mut kept = self.path.with_file_name(&name);
        if kept.exists() {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.as_nanos())
                .unwrap_or(0);
            kept = self.path.with_file_name(format!("{name}.{nanos}"));
        }
        std::fs::rename(&self.path, &kept).map_err(|error| format!("Saved state: {error}"))?;
        Ok(kept)
    }

    fn save(&self, state: &Json) -> Result<()> {
        let _guard = VaultLock::acquire(&self.path)?;
        let disk = vault_disk_bytes(&self.path)?;
        let Some((seen_bytes, base, seen_disk)) = vault_recall(&self.path) else {
            let sealed = state_crypto::seal(state.string().as_bytes(), &self.key)?;
            publish_regular_file(&self.path, &sealed)?;
            vault_remember(&self.path, vault_disk_bytes(&self.path)?, state, state);
            return Ok(());
        };
        let foreign = if seen_bytes == disk {
            seen_disk
        } else {
            match &disk {
                Some(sealed) => match vault_decode(sealed, &self.key) {
                    Ok(theirs) => theirs,
                    Err(_) => {
                        let sealed = state_crypto::seal(state.string().as_bytes(), &self.key)?;
                        publish_regular_file(&self.path, &sealed)?;
                        vault_remember(&self.path, vault_disk_bytes(&self.path)?, state, state);
                        return Ok(());
                    }
                },
                None => Null,
            }
        };
        if seen_bytes == disk && foreign == base {
            if base == *state {
                return Ok(());
            }
            let sealed = state_crypto::seal(state.string().as_bytes(), &self.key)?;
            publish_regular_file(&self.path, &sealed)?;
            vault_remember(&self.path, vault_disk_bytes(&self.path)?, state, state);
            return Ok(());
        }
        if base == *state {
            vault_remember(&self.path, disk, &base, &foreign);
            return Ok(());
        }
        let empty = Obj(JsonObject::new());
        let merge_base = if base == Null && matches!(foreign, Obj(_)) { &empty } else { &base };
        let merged = merge_saved_state(merge_base, state, &foreign);
        if merged == foreign && disk.is_some() {
            vault_remember(&self.path, disk, state, &foreign);
            return Ok(());
        }
        let sealed = state_crypto::seal(merged.string().as_bytes(), &self.key)?;
        publish_regular_file(&self.path, &sealed)?;
        vault_remember(&self.path, vault_disk_bytes(&self.path)?, state, &merged);
        Ok(())
    }
}

/// The core owns the request body: it hands over the framing and, for a request
/// that carries a stored file, streams the bytes through an owned upload ticket.
fn request_wire(effect: &Json) -> Result<Vec<u8>> {
    if get(effect, "wire_base64") != &Null {
        let encoded = text(effect, "wire_base64");
        if encoded.len() as u64 > host_byte_budget().saturating_mul(2) {
            return Err("Request exceeds the memory budget".into());
        }
        return network::unbase64(&encoded);
    }
    let wire = text(effect, "wire");
    if wire.len() as u64 > host_byte_budget() {
        return Err("Request exceeds the memory budget".into());
    }
    Ok(wire.into_bytes())
}

const UPLOAD_STALL: &str = "the upload did not finish within two minutes";

struct WriteDeadline {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    phase: std::sync::Arc<std::sync::Mutex<ExchangeDeadline>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

enum ExchangeDeadline {
    Upload(Instant),
    Reading(Instant),
    Expired,
}

impl WriteDeadline {
    fn begin_response(&self) {
        let mut phase = self.phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(*phase, ExchangeDeadline::Upload(_)) {
            *phase = ExchangeDeadline::Reading(silence_deadline());
        }
    }

    fn begin_response_with(&self, deadline: Instant) {
        let mut phase = self.phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !matches!(*phase, ExchangeDeadline::Expired) {
            *phase = ExchangeDeadline::Reading(deadline);
        }
    }

    fn set_reading_deadline(&self, deadline: Instant) {
        let mut phase = self.phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let ExchangeDeadline::Reading(ref mut current) = *phase {
            *current = deadline;
        }
    }

    fn received_response_bytes(&self) {
        let mut phase = self.phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let ExchangeDeadline::Reading(ref mut deadline) = *phase {
            *deadline = silence_deadline();
        }
    }

    fn disarm(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.as_ref() {
            worker.thread().unpark();
        }
    }

    fn expired(&self) -> bool {
        matches!(*self.phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner()), ExchangeDeadline::Expired)
    }
}

impl Drop for WriteDeadline {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

/// Unblocks a socket write that would otherwise ignore the deadline. The socket
/// send timeout carries that deadline: closing a duplicate does not wake a send
/// already waiting in the operating system. The clone still shuts the connection
/// down when the deadline arrives, including a write hidden inside a transport record.
fn arm_write_deadline(stream: &TcpStream, deadline: std::time::Instant) -> WriteDeadline {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let wait = if remaining.is_zero() { std::time::Duration::from_millis(1) } else { remaining };
    let _ = stream.set_write_timeout(Some(wait));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&stop);
    let phase = std::sync::Arc::new(std::sync::Mutex::new(ExchangeDeadline::Upload(deadline)));
    let worker_phase = std::sync::Arc::clone(&phase);
    let worker = stream.try_clone().ok().map(|poke| {
        std::thread::spawn(move || {
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                let mut phase = worker_phase.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let expired = match *phase {
                    ExchangeDeadline::Upload(until) | ExchangeDeadline::Reading(until) => Instant::now() >= until,
                    ExchangeDeadline::Expired => true,
                };
                if expired || transport_cancelled() {
                    if expired { *phase = ExchangeDeadline::Expired; }
                    let _ = poke.shutdown(std::net::Shutdown::Both);
                    return;
                }
                drop(phase);
                std::thread::park_timeout(std::time::Duration::from_millis(20));
            }
        })
    });
    WriteDeadline { stop, phase, worker }
}

fn connect_within(host: &str, port: u16, deadline: std::time::Instant) -> Result<TcpStream> {
    use std::net::ToSocketAddrs;
    if std::time::Instant::now() >= deadline {
        return Err(UPLOAD_STALL.into());
    }
    let addresses = (host, port).to_socket_addrs().map_err(|error| format!("{host}:{port}: {error}"))?;
    let mut last = format!("{host}:{port}: no address");
    let mut attempted = false;
    for address in addresses {
        attempted = true;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(UPLOAD_STALL.into());
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = format!("{host}:{port}: {error}"),
        }
    }
    Err(if attempted { last } else { format!("{host}:{port}: no address") })
}

/// Writes every byte or stops at the deadline. A short socket write timeout lets
/// the loop notice a peer that accepts nothing, or only a trickle.
fn write_all_until(stream: &mut dyn Write, mut bytes: &[u8], deadline: std::time::Instant) -> Result<()> {
    while !bytes.is_empty() {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        if std::time::Instant::now() >= deadline {
            return Err(UPLOAD_STALL.into());
        }
        let started = std::time::Instant::now();
        match stream.write(bytes) {
            Ok(0) => return Err("peer closed early".into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {
                pause_if_poll_returned_early(started, Some(deadline));
            }
            Err(_) if std::time::Instant::now() >= deadline || CANCEL.load(std::sync::atomic::Ordering::Relaxed) => {
                if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(CANCELLED.into());
                }
                return Err(UPLOAD_STALL.into());
            }
            Err(_) => return Err("peer closed early".into()),
        }
    }
    Ok(())
}

fn write_request(sink: &mut impl Write, effect: &Json, deadline: std::time::Instant) -> Result<()> {
    write_all_until(sink, &request_wire(effect)?, deadline)?;
    let upload = text(effect, "media_upload");
    if upload.is_empty() {
        return Ok(());
    }
    let purpose = text(effect, "purpose");
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        if std::time::Instant::now() >= deadline {
            return Err(UPLOAD_STALL.into());
        }
        let answer = parse(
            &envelope(&obj(vec![
                ("op", s("media_upload_read")),
                ("ticket", s(&upload)),
                ("purpose", s(&purpose)),
            ])
            .string()),
        )?;
        if let Ok(error) = answer.get("error") {
            return Err(error.text().unwrap_or("the core refused the upload").to_string());
        }
        let value = answer.get("value")?;
        let chunk = network::unbase64(&text(value, "data"))?;
        write_all_until(sink, &chunk, deadline)?;
        if boolean(value, "done") {
            return Ok(());
        }
    }
}

use std::time::{Duration, Instant};

struct ExchangeFailure {
    message: String,
    retry: Option<RetryDelay>,
    attempts: u32,
    received_bytes: usize,
    sent: bool,
    server_failure: bool,
    partial_reasoning: Option<String>,
}

struct ResponseReader<'a> {
    stream: &'a mut dyn Read,
    received_bytes: usize,
    deadline: Option<&'a WriteDeadline>,
}

impl Read for ResponseReader<'_> {
    fn read(&mut self, chunk: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stream.read(chunk)?;
        self.received_bytes = self.received_bytes.saturating_add(read);
        if read > 0 {
            if let Some(deadline) = self.deadline { deadline.received_response_bytes(); }
        }
        Ok(read)
    }
}

#[derive(Clone, Copy)]
enum RetryDelay {
    Backoff,
    After(Duration),
    ServerFailure,
}

impl ExchangeFailure {
    fn permanent(message: impl Into<String>) -> Self {
        Self { message: message.into(), retry: None, attempts: 0, received_bytes: 0, sent: false, server_failure: false, partial_reasoning: None }
    }

    fn with_partial_reasoning(mut self, notes: Option<String>) -> Self {
        self.partial_reasoning = notes.filter(|text| !text.trim().is_empty());
        self
    }

    fn transient(message: impl Into<String>) -> Self {
        Self { message: message.into(), retry: Some(RetryDelay::Backoff), attempts: 0, received_bytes: 0, sent: false, server_failure: false, partial_reasoning: None }
    }

    fn provider_failure(message: impl Into<String>) -> Self {
        Self { message: message.into(), retry: Some(RetryDelay::ServerFailure), attempts: 0, received_bytes: 0, sent: false, server_failure: true, partial_reasoning: None }
    }

    fn upload(message: String) -> Self {
        let reason = message.split_once(": ").map_or(message.as_str(), |(reason, _)| reason);
        if matches!(reason, UPLOAD_STALL | "peer closed early") {
            return Self::transient(message);
        }
        Self::permanent(message)
    }

    fn transport(message: String) -> Self {
        if matches!(message.as_str(), CANCELLED | "Network effect has no usable destination") {
            return Self::permanent(message);
        }
        Self::transient(message)
    }

    fn handshake(message: String) -> Self {
        if ["handshake could not be sent", "handshake was interrupted", "closed the connection during the TLS handshake",
            "TLS peer closed during the handshake", "TLS handshake timed out", "TLS read:"]
            .iter().any(|detail| message.contains(detail))
        {
            return Self::transient(message);
        }
        Self::permanent(message)
    }

    fn response(message: String) -> Self {
        if network::provider_error_message(&message).is_some() {
            return Self::provider_failure(message);
        }
        let reason = message.split_once(": ").map_or(message.as_str(), |(reason, _)| reason);
        if matches!(reason, RESPONSE_SILENCE | "peer closed early" | "peer closed before finishing"
            | "Incomplete HTTP headers" | "Incomplete chunk header" | "Incomplete chunk trailers"
            | "Incomplete chunk data" | "Incomplete or oversized response body" | "HTTP response framing is incomplete"
            | "Connection ended before the model completed its reply"
            | "Connection ended before the Content candidate completed"
            | "Stream ended without a completed choice" | provider::EMPTY_REPLY)
        {
            return Self::transient(message);
        }
        Self::permanent(message)
    }
}

const PROVIDER_ATTEMPTS: u32 = 3;
const PROVIDER_STALL_ATTEMPTS: u32 = 2;
const PROVIDER_SERVER_ERROR_ATTEMPTS: u32 = 3;
const MAX_RETRY_AFTER_SECS: u64 = 120;

fn provider_stall_timeout(effect: &Json) -> Duration {
    let configured = number(effect, "stream_stall_ms");
    if configured > 0 {
        Duration::from_millis((configured as u64).max(1_000))
    } else {
        Duration::from_secs(turn_budget::DEFAULT_STREAM_STALL_SECS)
    }
}

fn provider_request_deadline(effect: &Json) -> Option<Instant> {
    let configured = number(effect, "provider_deadline_ms");
    if configured > 0 {
        Some(Instant::now() + Duration::from_millis((configured as u64).max(1_000)))
    } else {
        None
    }
}

fn provider_reasoning_budget(effect: &Json) -> Option<Duration> {
    let configured = number(effect, "reasoning_budget_ms");
    if configured > 0 {
        Some(Duration::from_millis((configured as u64).max(1_000)))
    } else {
        None
    }
}

fn effective_deadline(stall_deadline: Instant, request_deadline: Option<Instant>) -> Instant {
    match request_deadline {
        Some(limit) => stall_deadline.min(limit),
        None => stall_deadline,
    }
}

fn provider_heartbeat_interval(stall_timeout: Duration) -> Duration {
    Duration::from_millis((stall_timeout.as_millis() as u64 / 4).clamp(250, 2_000))
}

fn provider_stall_retry_delay(stall_timeout: Duration, request_deadline: Option<Instant>) -> Duration {
    let base = Duration::from_millis((stall_timeout.as_millis() as u64 / 4).clamp(100, 2_000));
    match request_deadline {
        Some(limit) => {
            let remaining = limit.saturating_duration_since(Instant::now());
            base.min(remaining / 4).max(Duration::from_millis(50))
        }
        None => base,
    }
}

fn format_duration_brief(duration: Duration) -> String {
    if duration < Duration::from_secs(1) {
        format!("{}ms", duration.as_millis())
    } else {
        format!("{}s", duration.as_secs().max(1))
    }
}

fn format_bytes_brief(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn provider_retry_delay(
    retry: Option<RetryDelay>,
    attempt: u32,
    progress_attempt: u32,
    server_failure_seen: bool,
    idle: bool,
) -> Option<Duration> {
    match retry {
        Some(RetryDelay::After(delay)) => Some(delay.min(Duration::from_secs(MAX_RETRY_AFTER_SECS))),
        Some(RetryDelay::ServerFailure) => Some(Duration::from_millis(if progress_attempt == 1 { 250 } else { 500 })),
        Some(RetryDelay::Backoff) if server_failure_seen => Some(Duration::from_millis(if progress_attempt == 1 { 250 } else { 500 })),
        Some(RetryDelay::Backoff) => Some(Duration::from_secs(if idle {
            match attempt {
                1 => 10,
                _ => 20,
            }
        } else {
            match attempt {
                1 => 5,
                2 => 15,
                _ => 30,
            }
        })),
        None => None,
    }
}

enum ExchangeProgress<'a> {
    Preview(&'a str, u128),
    TaskText(&'a str),
    PartialReasoning(String),
    Status(String),
    Retry { failed: u32, limit: u32, delay: Duration, idle: bool, stall_timeout: Duration },
}

fn exchange(
    effect: &Json, progress: &mut dyn FnMut(ExchangeProgress<'_>),
) -> std::result::Result<Vec<u8>, ExchangeFailure> {
    let provider = text(effect, "purpose") == "model";
    let stall_timeout = provider_stall_timeout(effect);
    let request_deadline = if provider { provider_request_deadline(effect) } else { None };
    let mut server_failure_seen = false;
    let mut server_attempts = 0;
    let mut stall_attempts = 0u32;
    let mut attempt = 0;
    let mut attempt_limit = PROVIDER_ATTEMPTS;
    loop {
        if attempt >= attempt_limit {
            unreachable!("provider attempts are bounded and nonzero")
        }
        attempt += 1;
        if transport_cancelled() {
            return Err(ExchangeFailure::permanent(CANCELLED));
        }
        if provider && request_deadline.is_some_and(|until| Instant::now() >= until) {
            progress(ExchangeProgress::Status(
                "Per-turn time budget reached while waiting for model; requesting final answer.".into(),
            ));
            let mut failure = ExchangeFailure::permanent(turn_budget::TURN_TIME_BUDGET_REACHED);
            failure.attempts = attempt;
            return Err(failure);
        }
        let outcome = exchange_once(effect, progress, provider, stall_timeout, request_deadline);
        if transport_cancelled() {
            return Err(ExchangeFailure::permanent(CANCELLED));
        }
        let mut failure = match outcome {
            Ok(response) => return Ok(response),
            Err(failure) => failure,
        };
        if !provider {
            return Err(failure);
        }
        if failure.message == turn_budget::TURN_TIME_BUDGET_REACHED {
            progress(ExchangeProgress::Status(
                "Per-turn time budget reached while waiting for model; requesting final answer.".into(),
            ));
            failure.attempts = attempt;
            return Err(failure);
        }
        if failure.message == turn_budget::TURN_REASONING_BUDGET_REACHED {
            progress(ExchangeProgress::Status(
                "Extended reasoning reached single-step budget without output; requesting concise final answer.".into(),
            ));
            failure.attempts = attempt;
            return Err(failure);
        }
        if boolean(effect, "orchestrated") && (failure.sent || (failure.received_bytes == 0 && failure.retry.is_some())) {
            failure.attempts = attempt;
            return Err(failure);
        }
        if failure.message == RESPONSE_SILENCE {
            stall_attempts += 1;
            let has_budget_for_retry = request_deadline
                .map_or(true, |until| until.saturating_duration_since(Instant::now()) >= Duration::from_millis(500));
            if stall_attempts < PROVIDER_STALL_ATTEMPTS && attempt < attempt_limit && has_budget_for_retry {
                let delay = provider_stall_retry_delay(stall_timeout, request_deadline);
                progress(ExchangeProgress::Retry {
                    failed: stall_attempts,
                    limit: PROVIDER_STALL_ATTEMPTS,
                    delay,
                    idle: true,
                    stall_timeout,
                });
                wait_for_provider(delay).map_err(ExchangeFailure::permanent)?;
                continue;
            }
            if !has_budget_for_retry && stall_attempts < PROVIDER_STALL_ATTEMPTS {
                progress(ExchangeProgress::Status(
                    "Per-turn time budget reached after stream stall; requesting final answer.".into(),
                ));
                failure.message = turn_budget::TURN_TIME_BUDGET_REACHED.into();
                failure.attempts = attempt;
                return Err(failure);
            }
            let msg = format!(
                "Model stream stalled after {} without model output (retried once; {} attempts failed).",
                format_duration_brief(stall_timeout),
                stall_attempts,
            );
            progress(ExchangeProgress::Status(msg.clone()));
            failure.message = msg;
            failure.attempts = attempt;
            return Err(failure);
        }
        if server_failure_seen {
            server_attempts += 1;
        } else if failure.server_failure {
            server_failure_seen = true;
            server_attempts = 1;
        }
        let progress_attempt = if server_failure_seen { server_attempts } else { attempt };
        let progress_limit = if server_failure_seen { PROVIDER_SERVER_ERROR_ATTEMPTS } else { PROVIDER_ATTEMPTS };
        if server_failure_seen {
            attempt_limit = attempt + (PROVIDER_SERVER_ERROR_ATTEMPTS - server_attempts);
        }
        let delay = match provider_retry_delay(
            failure.retry,
            attempt,
            progress_attempt,
            server_failure_seen,
            false,
        ) {
            Some(delay) => delay,
            None if attempt == 1 => return Err(failure),
            None if provider_calls::rejection(&failure.message).is_some()
                || failure.message == network::MODEL_RESPONSE_ALLOWANCE => {
                failure.attempts = attempt;
                return Err(failure);
            }
            None => {
                failure.message = format!("Provider request failed after {attempt} attempts: {}", failure.message);
                failure.attempts = attempt;
                return Err(failure);
            }
        };
        if attempt == attempt_limit {
            failure.message = format!("Provider request failed after {attempt} attempts: {}", failure.message);
            failure.attempts = attempt;
            return Err(failure);
        }
        if request_deadline.is_some_and(|until| Instant::now() + delay >= until) {
            progress(ExchangeProgress::Status(
                "Per-turn time budget reached before provider retry; requesting final answer.".into(),
            ));
            failure.message = turn_budget::TURN_TIME_BUDGET_REACHED.into();
            failure.attempts = attempt;
            return Err(failure);
        }
        progress(ExchangeProgress::Retry { failed: progress_attempt, limit: progress_limit, delay, idle: false, stall_timeout });
        wait_for_provider(delay).map_err(ExchangeFailure::permanent)?;
    }
}

fn wait_for_provider(delay: Duration) -> Result<()> {
    let started = Instant::now();
    loop {
        if transport_cancelled() {
            return Err(CANCELLED.into());
        }
        let remaining = delay.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn transport_cancelled() -> bool {
    CANCEL.load(std::sync::atomic::Ordering::Relaxed)
}

// System name resolution and socket connect can block. The caller can stop
// waiting for this attempt even if the operating system has not returned yet.
fn connect_provider(host: String, port: u16, deadline: Instant) -> Result<TcpStream> {
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _ = send.send(connect_within(&host, port, deadline));
    }).map_err(|error| format!("Could not start provider connection: {error}"))?;
    loop {
        if transport_cancelled() {
            return Err(CANCELLED.into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("Provider connection timed out".into());
        }
        match receive.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(connection) => return connection,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err("Provider connection did not finish".into()),
        }
    }
}

/// HTTP to the address the core named. The platform validates TLS identity
/// and the core validates the response framing and content.
fn exchange_once(
    effect: &Json,
    heard: &mut dyn FnMut(ExchangeProgress<'_>),
    provider: bool,
    stall_timeout: Duration,
    request_deadline: Option<Instant>,
) -> std::result::Result<Vec<u8>, ExchangeFailure> {
    let host = text(effect, "host");
    let port = number(effect, "port");
    if host.is_empty() || port == 0 || port > 65535 {
        return Err(ExchangeFailure::permanent("Network effect has no usable destination"));
    }
    let connect = host.replace('%', "");
    let display = if connect.contains(':') { format!("[{connect}]") } else { connect.clone() };
    let deadline = if text(effect, "purpose").starts_with("task_link:") {
        Instant::now() + Duration::from_millis(capture_remaining_ms(effect) as u64)
    } else if provider {
        effective_deadline(silence_deadline(), request_deadline)
    } else {
        silence_deadline()
    };
    let mut raw = if provider {
        connect_provider(display, port as u16, deadline)
    } else {
        connect_within(&display, port as u16, deadline)
    }.map_err(ExchangeFailure::transport)?;
    let guard = arm_write_deadline(&raw, deadline);
    let poll = Some(Duration::from_millis(200));
    if boolean(effect, "tls") {
        let named = effect.get("tls_host").and_then(Json::text).ok().filter(|s| !s.is_empty()).unwrap_or(&connect);
        let named = named.trim_start_matches('[').trim_end_matches(']');
        raw.set_read_timeout(Some(Duration::from_secs(30))).ok();
        #[cfg(windows)]
        let mut link = secure::Secure::open(raw, named).map_err(ExchangeFailure::handshake)?;
        #[cfg(not(windows))]
        let mut link = tls_client::Client::open(raw, named).map_err(ExchangeFailure::handshake)?;
        link.set_read_timeout(poll);
        return converse(&mut link, effect, heard, deadline, guard, provider, stall_timeout, request_deadline);
    }
    raw.set_read_timeout(poll).ok();
    raw.set_write_timeout(poll).ok();
    converse(&mut raw, effect, heard, deadline, guard, provider, stall_timeout, request_deadline)
}

fn converse<S: Read + Write>(
    stream: &mut S,
    effect: &Json,
    heard: &mut dyn FnMut(ExchangeProgress<'_>),
    deadline: Instant,
    guard: WriteDeadline,
    provider: bool,
    stall_timeout: Duration,
    request_deadline: Option<Instant>,
) -> std::result::Result<Vec<u8>, ExchangeFailure> {
    write_request(stream, effect, deadline).map_err(|error| {
        let mut failure=ExchangeFailure::upload(error);
        // A failed upload may have written a prefix; the host cannot safely replay it.
        failure.sent=true;
        failure
    })?;
    if Instant::now() >= deadline {
        if provider && request_deadline.is_some_and(|until| Instant::now() >= until) {
            return Err(ExchangeFailure::permanent(turn_budget::TURN_TIME_BUDGET_REACHED));
        }
        return Err(ExchangeFailure::transient(UPLOAD_STALL));
    }
    stream.flush().map_err(|error| ExchangeFailure::transient(format!("peer closed early: {error}")))?;
    let streaming = boolean(effect, "stream");
    // For provider requests, `read_provider_response` and `read_stream` own the
    // stall/turn-budget deadline so blank keepalive bytes cannot extend it.
    let mut reader = ResponseReader { stream, received_bytes: 0, deadline: (!provider && streaming).then_some(&guard) };
    let outcome = if provider {
        let initial_deadline = effective_deadline(Instant::now() + stall_timeout, request_deadline);
        guard.begin_response_with(initial_deadline);
        let response = read_provider_response(&mut reader, effect, heard, &guard, stall_timeout, request_deadline);
        guard.disarm();
        if response.is_err() && guard.expired() {
            let notes = response.as_ref().err().and_then(|f| f.partial_reasoning.clone());
            if response.as_ref().is_err_and(|f| {
                f.message == turn_budget::TURN_TIME_BUDGET_REACHED
                    || f.message == turn_budget::TURN_REASONING_BUDGET_REACHED
            }) {
                response
            } else if request_deadline.is_some_and(|until| Instant::now() >= until) {
                Err(ExchangeFailure::permanent(turn_budget::TURN_TIME_BUDGET_REACHED)
                    .with_partial_reasoning(notes))
            } else {
                Err(ExchangeFailure::transient(RESPONSE_SILENCE).with_partial_reasoning(notes))
            }
        } else {
            response
        }
    } else if streaming {
        guard.begin_response();
        let now = Instant::now();
        let response = read_stream(
            &mut reader,
            effect,
            heard,
            now,
            Duration::from_millis(SILENCE_MS as u64),
            deadline,
            Some(deadline),
            None,
        )
            .map_err(|failure| ExchangeFailure::permanent(failure.message));
        guard.disarm();
        if response.is_err() && guard.expired() { Err(ExchangeFailure::permanent(RESPONSE_SILENCE)) } else { response }
    } else {
        let budget_error = if text(effect, "purpose") == "web_tool" {
            "Web response exceeds the 2 MiB in-memory page buffer; use web_read with save_to (or run_shell_command) to download large files directly to disk"
        } else {
            "Response exceeds the current memory budget"
        };
        let response = collect_until(&mut reader, response_budget(effect), deadline, budget_error).map_err(ExchangeFailure::permanent);
        guard.disarm();
        response
    };
    outcome.map_err(|mut failure| {
        failure.received_bytes = reader.received_bytes;
        failure.sent = true;
        failure
    })
}

fn silence_deadline() -> Instant {
    Instant::now() + Duration::from_millis(SILENCE_MS as u64)
}

fn read_provider_response(
    stream: &mut dyn Read,
    effect: &Json,
    heard: &mut dyn FnMut(ExchangeProgress<'_>),
    guard: &WriteDeadline,
    stall_timeout: Duration,
    request_deadline: Option<Instant>,
) -> std::result::Result<Vec<u8>, ExchangeFailure> {
    let started = Instant::now();
    let heartbeat = provider_heartbeat_interval(stall_timeout);
    let mut stall_deadline = started + stall_timeout;
    let streaming = boolean(effect, "stream");
    let limit = response_budget(effect);
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut offset = 0;
    let mut interim = 0;
    let mut retry_failure = None;
    let status = loop {
        if let Some(end) = network::response_head_end(&response[offset..]).map_err(ExchangeFailure::permanent)? {
            let end = offset + end;
            let head = std::str::from_utf8(&response[offset..end])
                .map_err(|_| ExchangeFailure::permanent("Invalid response headers"))?;
            let mut lines = head.split("\r\n");
            let status = network::response_status(lines.next().unwrap_or_default()).map_err(ExchangeFailure::permanent)?;
            if status >= 200 {
                if status == 429 || status >= 500 {
                    let mut retry_after = None;
                    for line in lines {
                        let (name, value) = network::response_field(line).map_err(ExchangeFailure::permanent)?;
                        if name.eq_ignore_ascii_case("retry-after") {
                            retry_after = retry_after.max(provider_retry_after(value));
                        }
                    }
                    retry_failure = Some(ExchangeFailure {
                        message: format!("HTTP {status}"),
                        retry: Some(match retry_after {
                            Some(delay) => RetryDelay::After(delay),
                            None if status >= 500 => RetryDelay::ServerFailure,
                            None => RetryDelay::Backoff,
                        }),
                        attempts: 0,
                        received_bytes: 0,
                        sent: false,
                        server_failure: status >= 500,
                        partial_reasoning: None,
                    });
                }
                break status;
            }
            interim += 1;
            if interim > 4 || status == 101 {
                return Err(ExchangeFailure::permanent("Unsupported informational response"));
            }
            offset = end + 4;
            continue;
        }
        let read = wait_until_with_heartbeat(
            stream,
            &mut chunk,
            Some(stall_deadline),
            request_deadline,
            Some(heartbeat),
            &mut || {
                heard(ExchangeProgress::Status(format!(
                    "Waiting for model response… ({} elapsed)",
                    format_duration_brief(started.elapsed()),
                )));
            },
        ).map_err(ExchangeFailure::response)?;
        if read == 0 {
            return Err(ExchangeFailure::transient("Connection ended before the provider sent a complete response header"));
        }
        if !streaming && read > limit.saturating_sub(response.len()) {
            return Err(ExchangeFailure::permanent(network::MODEL_RESPONSE_ALLOWANCE));
        }
        response.extend_from_slice(&chunk[..read]);
    };
    if streaming && retry_failure.is_none() {
        let mut stream = std::io::Cursor::new(response).chain(stream);
        return read_stream(&mut stream, effect, heard, started, stall_timeout, stall_deadline, request_deadline, Some(guard));
    }

    let mut framing = network::ResponseFrame::default();
    for part in response.chunks(chunk.len()) {
        framing.feed(part).map_err(ExchangeFailure::response)?;
    }
    while !framing.done {
        let read = wait_until_with_heartbeat(
            stream,
            &mut chunk,
            Some(stall_deadline),
            request_deadline,
            Some(heartbeat),
            &mut || {
                heard(ExchangeProgress::Status(format!(
                    "Waiting for model response… ({} received, {} elapsed)",
                    format_bytes_brief(response.len()),
                    format_duration_brief(started.elapsed()),
                )));
            },
        ).map_err(ExchangeFailure::response)?;
        if read == 0 {
            framing.finish().map_err(ExchangeFailure::response)?;
            break;
        }
        stall_deadline = Instant::now() + stall_timeout;
        guard.set_reading_deadline(effective_deadline(stall_deadline, request_deadline));
        if read > limit.saturating_sub(response.len()) {
            return Err(ExchangeFailure::permanent(network::MODEL_RESPONSE_ALLOWANCE));
        }
        framing.feed(&chunk[..read]).map_err(ExchangeFailure::response)?;
        response.extend_from_slice(&chunk[..read]);
    }
    if network::redirect_location(&response).map_err(ExchangeFailure::response)?.is_some(){return Ok(response);}
    if let Some(mut failure)=retry_failure {
        failure.message=network::decoded_bytes(&response).err().unwrap_or_else(||format!("HTTP {status}"));
        return Err(failure);
    }
    let (_, body) = network::decoded_bytes(&response).map_err(ExchangeFailure::response)?;
    if let Some(message) = network::provider_error_body(&body) {
        return Err(ExchangeFailure::provider_failure(message));
    }
    if (200..300).contains(&status) && body.is_empty() {
        return Err(ExchangeFailure::transient(provider::EMPTY_REPLY));
    }
    Ok(response)
}

fn provider_retry_after(value: &str) -> Option<Duration> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    // HTTP dates use GMT. Also accept the two legacy HTTP date shapes.
    let fields: Vec<_> = value.split_ascii_whitespace().collect();
    let (day, month, year, time) = match fields.as_slice() {
        [weekday, day, month, year, time, "GMT"] if weekday.ends_with(',') => (*day, *month, year.parse::<i64>().ok()?, *time),
        [weekday, date, time, "GMT"] if weekday.ends_with(',') => {
            let mut date = date.split('-');
            let (day, month, year) = (date.next()?, date.next()?, date.next()?);
            if year.len() != 2 || date.next().is_some() { return None; }
            let year = year.parse::<i64>().ok()?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
            let current_year = (now / 86400 + 719468) * 400 / 146097;
            let proposed = current_year / 100 * 100 + year;
            (day, month, if proposed > current_year + 50 { proposed - 100 } else { proposed }, *time)
        }
        [_, month, day, time, year] => (*day, *month, year.parse::<i64>().ok()?, *time),
        _ => return None,
    };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter().position(|name| *name == month)? as i64 + 1;
    let day = day.parse::<i64>().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1601..=9999).contains(&year) || !(1..=month_days[month as usize - 1]).contains(&day) {
        return None;
    }
    let mut time = time.split(':').map(str::parse::<i64>);
    let (hour, minute, second) = (time.next()?.ok()?, time.next()?.ok()?, time.next()?.ok()?);
    if time.next().is_some() || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    let year = year - i64::from(month <= 2);
    let month = if month > 2 { month - 3 } else { month + 9 };
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day - 1 - 719468;
    let target = days * 86400 + hour * 3600 + minute * 60 + second;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
    Some(Duration::from_secs((target - now).max(0) as u64))
}


/// One deadline for the whole body. Bytes that arrive later do not move it.
fn collect_until(stream: &mut dyn Read, limit: usize, deadline: std::time::Instant, budget_error: &str) -> Result<Vec<u8>> {
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if response.len() > limit {
            return Err(budget_error.into());
        }
        let room = limit - response.len();
        if room == 0 {
            let mut extra = [0u8; 1];
            match wait_until(stream, &mut extra, Some(deadline))? {
                0 => break,
                _ => return Err(budget_error.into()),
            }
        }
        let take = room.min(chunk.len());
        match wait_until(stream, &mut chunk[..take], Some(deadline))? {
            0 => break,
            read => response.extend_from_slice(&chunk[..read]),
        }
    }
    Ok(response)
}

enum WebFileTransfer {
    RedirectHead(Vec<u8>),
    Saved {
        saved_path: String,
        bytes: u64,
        sha256: String,
        status: u16,
        content_type: String,
    },
}

fn resolve_web_save_path(workspace_root: &str, save_to: &str) -> Result<(PathBuf, PathBuf)> {
    if save_to.is_empty()
        || save_to.len() > 512
        || save_to.contains('\0')
        || save_to.chars().any(char::is_control)
    {
        return Err("Invalid web_read save_to destination".into());
    }
    let normalized = save_to.replace('\\', "/");
    if normalized.starts_with('/')
        || normalized.ends_with('/')
        || normalized.contains(':')
        || normalized.split('/').any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err("web_read save_to must be a relative path inside the workspace root".into());
    }
    let root_canon = std::fs::canonicalize(workspace_root)
        .map_err(|e| format!("Workspace root is unavailable for download: {e}"))?;
    let mut dest = root_canon.clone();
    for segment in normalized.split('/') {
        dest.push(segment);
    }
    let parent = dest.parent().ok_or("Invalid download destination parent")?;
    std::fs::create_dir_all(parent).map_err(|e| format!("Could not create download directory: {e}"))?;
    let parent_canon = std::fs::canonicalize(parent)
        .map_err(|e| format!("Could not verify download directory: {e}"))?;
    if !parent_canon.starts_with(&root_canon) {
        return Err("web_read save_to resolves outside the workspace root".into());
    }
    let file_name = dest.file_name().ok_or("Invalid download filename")?;
    Ok((parent_canon.clone(), parent_canon.join(file_name)))
}

fn read_chunked_to_file(
    stream: &mut dyn Read,
    pending: &mut Vec<u8>,
    file: &mut std::fs::File,
    wall_deadline: Instant,
) -> Result<u64> {
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    let read_more = |stream: &mut dyn Read, pending: &mut Vec<u8>, buf: &mut [u8]| -> Result<usize> {
        let idle = Instant::now() + Duration::from_secs(120);
        let step = idle.min(wall_deadline);
        let n = wait_until(stream, buf, Some(step))?;
        if n > 0 {
            pending.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    };
    loop {
        let line_end = loop {
            if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if pending.len() > 8192 {
                return Err("Chunked download header exceeded 8 KiB".into());
            }
            if read_more(stream, pending, &mut buf)? == 0 {
                return Err("Incomplete chunked download".into());
            }
        };
        let size_line = std::str::from_utf8(&pending[..line_end])
            .map_err(|_| "Invalid chunked download header")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| "Invalid chunked download size")?;
        pending.drain(..line_end + 2);
        if chunk_size == 0 {
            return Ok(total);
        }
        let mut remaining = chunk_size;
        while remaining > 0 {
            if !pending.is_empty() {
                let take = (pending.len() as u64).min(remaining) as usize;
                file.write_all(&pending[..take]).map_err(|e| e.to_string())?;
                pending.drain(..take);
                remaining -= take as u64;
                total += take as u64;
            } else {
                let want = (buf.len() as u64).min(remaining) as usize;
                let idle = Instant::now() + Duration::from_secs(120);
                let n = wait_until(stream, &mut buf[..want], Some(idle.min(wall_deadline)))?;
                if n == 0 {
                    return Err("Incomplete chunked download".into());
                }
                file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                remaining -= n as u64;
                total += n as u64;
            }
        }
        while pending.len() < 2 {
            if read_more(stream, pending, &mut buf)? == 0 {
                return Err("Incomplete chunked download delimiter".into());
            }
        }
        if &pending[..2] != b"\r\n" {
            return Err("Malformed chunked download delimiter".into());
        }
        pending.drain(..2);
    }
}

fn stream_http_to_file<S: Read + Write>(
    stream: &mut S,
    effect: &Json,
    save_to: &str,
    workspace_root: &str,
    wall_deadline: Instant,
    guard: WriteDeadline,
) -> std::result::Result<WebFileTransfer, ExchangeFailure> {
    write_request(stream, effect, wall_deadline).map_err(|error| {
        let mut failure = ExchangeFailure::upload(error);
        failure.sent = true;
        failure
    })?;
    if Instant::now() >= wall_deadline {
        return Err(ExchangeFailure::transient(UPLOAD_STALL));
    }
    stream
        .flush()
        .map_err(|error| ExchangeFailure::transient(format!("peer closed early: {error}")))?;
    guard.disarm();
    let mut head_buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut offset = 0usize;
    let mut interim = 0usize;
    let (status, content_length, chunked, content_type, body_start) = loop {
        if let Some(rel_end) = network::response_head_end(&head_buf[offset..])
            .map_err(ExchangeFailure::permanent)?
        {
            let end = offset + rel_end;
            let head = std::str::from_utf8(&head_buf[offset..end])
                .map_err(|_| ExchangeFailure::permanent("Invalid response headers"))?;
            let mut lines = head.split("\r\n");
            let status = network::response_status(lines.next().unwrap_or_default())
                .map_err(ExchangeFailure::permanent)?;
            if status >= 200 {
                let mut content_length: Option<u64> = None;
                let mut chunked = false;
                let mut content_type = String::new();
                for line in lines {
                    let (name, value) =
                        network::response_field(line).map_err(ExchangeFailure::permanent)?;
                    if name.eq_ignore_ascii_case("content-length") {
                        let parsed = value
                            .trim()
                            .parse::<u64>()
                            .map_err(|_| ExchangeFailure::permanent("Invalid Content-Length header"))?;
                        if content_length.is_some_and(|prev| prev != parsed) {
                            return Err(ExchangeFailure::permanent("Conflicting Content-Length headers"));
                        }
                        content_length = Some(parsed);
                    } else if name.eq_ignore_ascii_case("transfer-encoding") {
                        let lower = value.trim().to_ascii_lowercase();
                        if lower.split(',').any(|tok| tok.trim() == "chunked") {
                            chunked = true;
                        }
                    } else if name.eq_ignore_ascii_case("content-type") && content_type.is_empty() {
                        content_type = value.trim().to_owned();
                    }
                }
                break (status, content_length, chunked, content_type, end + 4);
            }
            interim += 1;
            if interim > 4 || status == 101 {
                return Err(ExchangeFailure::permanent("Unsupported informational response"));
            }
            offset = end + 4;
            continue;
        }
        let idle = Instant::now() + Duration::from_secs(120);
        let n = wait_until(stream, &mut chunk, Some(idle.min(wall_deadline)))
            .map_err(ExchangeFailure::permanent)?;
        if n == 0 {
            return Err(ExchangeFailure::permanent(
                "Connection ended before complete download headers arrived",
            ));
        }
        head_buf.extend_from_slice(&chunk[..n]);
        if head_buf.len() > 64 * 1024 {
            return Err(ExchangeFailure::permanent("Download response headers exceeded 64 KiB"));
        }
    };
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(WebFileTransfer::RedirectHead(
            head_buf[offset..body_start].to_vec(),
        ));
    }
    if !(200..300).contains(&status) {
        return Err(ExchangeFailure::permanent(format!(
            "Website returned HTTP {status}; no file was saved."
        )));
    }
    let (parent_canon, dest) =
        resolve_web_save_path(workspace_root, save_to).map_err(ExchangeFailure::permanent)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let part = parent_canon.join(format!(".rllm-web-dl-{}-{nanos}.part", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&part)
        .map_err(|e| ExchangeFailure::permanent(format!("Could not create download file: {e}")))?;
    let mut pending = head_buf.split_off(body_start);
    let write_outcome: Result<u64> = (|| {
        if chunked {
            read_chunked_to_file(stream, &mut pending, &mut file, wall_deadline)
        } else if let Some(expected) = content_length {
            let mut written = 0u64;
            if !pending.is_empty() {
                let take = (pending.len() as u64).min(expected) as usize;
                file.write_all(&pending[..take]).map_err(|e| e.to_string())?;
                written += take as u64;
            }
            let mut buf = [0u8; 65536];
            while written < expected {
                let want = (buf.len() as u64).min(expected - written) as usize;
                let idle = Instant::now() + Duration::from_secs(120);
                let n = wait_until(stream, &mut buf[..want], Some(idle.min(wall_deadline)))?;
                if n == 0 {
                    return Err(format!(
                        "Incomplete download ({written} of {expected} bytes received)"
                    ));
                }
                file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                written += n as u64;
            }
            Ok(written)
        } else {
            let mut written = 0u64;
            if !pending.is_empty() {
                file.write_all(&pending).map_err(|e| e.to_string())?;
                written += pending.len() as u64;
            }
            let mut buf = [0u8; 65536];
            loop {
                let idle = Instant::now() + Duration::from_secs(120);
                let n = wait_until(stream, &mut buf, Some(idle.min(wall_deadline)))?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                written += n as u64;
            }
            Ok(written)
        }
    })();
    let bytes = match write_outcome {
        Ok(bytes) => bytes,
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(&part);
            return Err(ExchangeFailure::permanent(error));
        }
    };
    if let Err(error) = file.sync_all() {
        drop(file);
        let _ = std::fs::remove_file(&part);
        return Err(ExchangeFailure::permanent(format!("Could not flush downloaded file: {error}")));
    }
    drop(file);
    if let Err(error) = std::fs::rename(&part, &dest) {
        let _ = std::fs::remove_file(&part);
        return Err(ExchangeFailure::permanent(format!("Could not finalize downloaded file: {error}")));
    }
    let sha256 = release_update::file_sha256(&dest).map_err(ExchangeFailure::permanent)?;
    Ok(WebFileTransfer::Saved {
        saved_path: save_to.to_owned(),
        bytes,
        sha256,
        status,
        content_type,
    })
}

fn download_web_to_workspace(
    effect: &Json,
    workspace_root: &str,
) -> std::result::Result<WebFileTransfer, ExchangeFailure> {
    if transport_cancelled() {
        return Err(ExchangeFailure::permanent(CANCELLED));
    }
    let save_to = text(effect, "save_to");
    let host = text(effect, "host");
    let port = number(effect, "port");
    if host.is_empty() || port == 0 || port > 65535 {
        return Err(ExchangeFailure::permanent("Network effect has no usable destination"));
    }
    let connect = host.replace('%', "");
    let display = if connect.contains(':') { format!("[{connect}]") } else { connect.clone() };
    let wall_deadline = Instant::now() + Duration::from_secs(600);
    let mut raw = connect_within(&display, port as u16, Instant::now() + Duration::from_secs(30))
        .map_err(ExchangeFailure::transport)?;
    let guard = arm_write_deadline(&raw, wall_deadline);
    let poll = Some(Duration::from_millis(200));
    if boolean(effect, "tls") {
        let named = effect
            .get("tls_host")
            .and_then(Json::text)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or(&connect);
        let named = named.trim_start_matches('[').trim_end_matches(']');
        raw.set_read_timeout(Some(Duration::from_secs(30))).ok();
        #[cfg(windows)]
        let mut link = secure::Secure::open(raw, named).map_err(ExchangeFailure::handshake)?;
        #[cfg(not(windows))]
        let mut link = tls_client::Client::open(raw, named).map_err(ExchangeFailure::handshake)?;
        link.set_read_timeout(poll);
        return stream_http_to_file(&mut link, effect, &save_to, workspace_root, wall_deadline, guard);
    }
    raw.set_read_timeout(poll).ok();
    raw.set_write_timeout(poll).ok();
    stream_http_to_file(&mut raw, effect, &save_to, workspace_root, wall_deadline, guard)
}

const RESPONSE_HARD_CAP: usize = 6 * 1024 * 1024;

fn storage_response(effect: &Json) -> bool {
    let purpose = text(effect, "purpose");
    purpose.starts_with("drive_") || matches!(purpose.as_str(), "listing" | "file" | "saved" | "saved_probe" | "saved_verify" | "drive_tool_list" | "drive_tool_read")
}

fn response_budget(effect: &Json) -> usize {
    if storage_response(effect) {
        return usize::MAX;
    }
    match number(effect, "limit") {
        value if value > 0 => (value as usize).min(RESPONSE_HARD_CAP),
        _ => 1024 * 1024,
    }
}

/// Set by the window when the user cancels; the transport stops at its next wait.
static CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Mirror into `execution::HOST_STOP` so runtime_loop (and other lib paths) see Cancel.
fn set_cancel_flag(stop: bool) {
    CANCEL.store(stop, std::sync::atomic::Ordering::Relaxed);
    execution::set_host_stop(stop);
}
const CANCELLED: &str = "Cancelled";
const SILENCE_MS: u128 = 120_000;
const RESPONSE_SILENCE: &str = "the response was silent for two minutes";

fn operation_stopped(started: std::time::Instant) -> Option<&'static str> {
    if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
        return Some(CANCELLED);
    }
    if started.elapsed().as_millis() >= SILENCE_MS {
        return Some("the operation did not finish within two minutes");
    }
    None
}

const EARLY_POLL_BACKOFF: Duration = Duration::from_millis(20);

fn early_poll_pause(elapsed: Duration, remaining: Duration) -> Duration {
    if elapsed >= EARLY_POLL_BACKOFF {
        return Duration::ZERO;
    }
    remaining.min(EARLY_POLL_BACKOFF)
}

/// Wait for the next read. The caller owns the current deadline.
fn pause_if_poll_returned_early(started: std::time::Instant, deadline: Option<std::time::Instant>) {
    // A socket timeout that returns at once must not become a busy poll.
    let remaining = deadline.map(|until| until.saturating_duration_since(std::time::Instant::now())).unwrap_or(EARLY_POLL_BACKOFF);
    let pause = early_poll_pause(started.elapsed(), remaining);
    if !pause.is_zero() {
        std::thread::sleep(pause);
    }
}

fn wait_until(stream: &mut dyn Read, chunk: &mut [u8], deadline: Option<std::time::Instant>) -> Result<usize> {
    wait_until_with_heartbeat(stream, chunk, deadline, None, None, &mut || {})
}

fn wait_until_with_heartbeat(
    stream: &mut dyn Read,
    chunk: &mut [u8],
    stall_deadline: Option<std::time::Instant>,
    request_deadline: Option<std::time::Instant>,
    heartbeat_interval: Option<Duration>,
    on_heartbeat: &mut dyn FnMut(),
) -> Result<usize> {
    let mut last_heartbeat = Instant::now();
    let effective = match (stall_deadline, request_deadline) {
        (Some(s), Some(r)) => Some(s.min(r)),
        (Some(s), None) => Some(s),
        (None, Some(r)) => Some(r),
        (None, None) => None,
    };
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let now = Instant::now();
        if request_deadline.is_some_and(|until| now >= until) {
            return Err(turn_budget::TURN_TIME_BUDGET_REACHED.into());
        }
        if stall_deadline.is_some_and(|until| now >= until) {
            return Err(RESPONSE_SILENCE.into());
        }
        if let Some(interval) = heartbeat_interval {
            if last_heartbeat.elapsed() >= interval {
                on_heartbeat();
                last_heartbeat = Instant::now();
            }
        }
        let started = Instant::now();
        match stream.read(chunk) {
            Ok(read) => return Ok(read),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {
                pause_if_poll_returned_early(started, effective);
            }
            Err(error) => {
                if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(CANCELLED.into());
                }
                let now = Instant::now();
                if request_deadline.is_some_and(|until| now >= until) {
                    return Err(turn_budget::TURN_TIME_BUDGET_REACHED.into());
                }
                if stall_deadline.is_some_and(|until| now >= until) {
                    return Err(RESPONSE_SILENCE.into());
                }
                return Err(format!("peer closed before finishing: {error}"));
            }
        }
    }
}

fn core_call(request: Json) -> Result<Json> {
    let answer = parse(&envelope(&request.string()))?;
    if let Ok(error) = answer.get("error") {
        return Err(error.text().unwrap_or("the core rejected the request").to_string());
    }
    Ok(answer.get("value")?.clone())
}

fn stream_response_budget(effect: &Json) -> usize {
    match number(effect, "limit") {
        value if value > 0 => (value as usize).min(2 * 1024 * 1024),
        _ => 1024 * 1024,
    }
}

fn push_bounded_utf8_tail(buf: &mut String, piece: &str, max_bytes: usize) {
    if piece.is_empty() || max_bytes == 0 {
        return;
    }
    if piece.len() >= max_bytes {
        let tail = turn_budget::utf8_tail_slice(piece, max_bytes);
        buf.clear();
        buf.push_str(tail);
        return;
    }
    buf.push_str(piece);
    if buf.len() > max_bytes {
        let mut cut = buf.len() - max_bytes;
        while cut < buf.len() && !buf.is_char_boundary(cut) {
            cut += 1;
        }
        buf.drain(..cut);
    }
}

/// Inspect cumulative `content` text for leading `<think>...</think>` blocks.
/// Returns `(has_visible_output, inline_reasoning_body)`.
fn leading_inline_think(raw: &str) -> (bool, &str) {
    const OPEN: &str = "<think>";
    const CLOSE: &str = "</think>";
    let mut cursor = 0usize;
    let mut last_body = "";
    loop {
        let rest = &raw[cursor..];
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            return (false, last_body);
        }
        let start = raw.len() - trimmed.len();
        if trimmed.starts_with(OPEN) {
            let body_start = start + OPEN.len();
            let mut depth = 1usize;
            let mut p = body_start;
            let b = raw.as_bytes();
            while p < b.len() {
                if b[p] == b'<' && raw[p..].starts_with(OPEN) {
                    depth += 1;
                    p += OPEN.len();
                } else if b[p] == b'<' && raw[p..].starts_with(CLOSE) {
                    depth -= 1;
                    if depth == 0 {
                        last_body = &raw[body_start..p];
                        p += CLOSE.len();
                        break;
                    }
                    p += CLOSE.len();
                } else {
                    p += 1;
                }
            }
            if depth != 0 {
                return (false, &raw[body_start..]);
            }
            cursor = p;
            continue;
        }
        if OPEN.starts_with(trimmed) {
            return (false, last_body);
        }
        return (true, "");
    }
}

fn captured_reasoning(reasoning_said: &str, said: &str) -> Option<String> {
    let trimmed = reasoning_said.trim();
    if !trimmed.is_empty() {
        return Some(
            turn_budget::utf8_tail_slice(trimmed, turn_budget::MAX_REASONING_NOTES_BYTES).to_string(),
        );
    }
    let (_, inline_body) = leading_inline_think(said);
    let inline_trimmed = inline_body.trim();
    if !inline_trimmed.is_empty() {
        return Some(
            turn_budget::utf8_tail_slice(inline_trimmed, turn_budget::MAX_REASONING_NOTES_BYTES)
                .to_string(),
        );
    }
    None
}

fn is_empty_reply_message(message: &str) -> bool {
    message == provider::EMPTY_REPLY
        || message
            .strip_prefix(provider::EMPTY_REPLY)
            .is_some_and(|rest| rest.starts_with(": "))
}

/// An incremental reply. The core owns the framing and the event format, as it
/// does on Android: the host hands it the bytes as they arrive and reports the
/// text decoded so far.
fn read_stream(
    stream: &mut dyn Read,
    effect: &Json,
    heard: &mut dyn FnMut(ExchangeProgress<'_>),
    started: Instant,
    stall_timeout: Duration,
    mut stall_deadline: Instant,
    request_deadline: Option<Instant>,
    guard: Option<&WriteDeadline>,
) -> std::result::Result<Vec<u8>, ExchangeFailure> {
    let provider = text(effect, "purpose") == "model";
    let protocol = if text(effect, "stream_protocol").is_empty() { "local".to_string() } else { text(effect, "stream_protocol") };
    let mut opening = obj(vec![("op", s("stream_open")), ("protocol", s(&protocol))]);
    if get(effect, "mcp_control") != &Null {
        put(&mut opening, "mcp_control", get(effect, "mcp_control").clone());
    }
    let id = core_call(opening).map_err(ExchangeFailure::response)?;
    let limit = (!provider).then(|| stream_response_budget(effect));
    let reasoning_budget = if provider { provider_reasoning_budget(effect) } else { None };
    let heartbeat = provider_heartbeat_interval(stall_timeout);
    let status_interval = heartbeat.min(Duration::from_secs(1));
    let non_provider_deadline = request_deadline.unwrap_or_else(silence_deadline);
    let outcome = (|| -> std::result::Result<Vec<u8>, ExchangeFailure> {
        let mut said = String::new();
        let mut reasoning_said = String::new();
        let mut published = 0usize;
        let mut published_reasoning = 0usize;
        let mut published_tool = 0usize;
        let mut last_reasoning_bytes = 0usize;
        let mut last_tool_bytes = 0usize;
        let mut reasoning_only_deadline: Option<Instant> = None;
        let mut previous = std::time::Instant::now();
        let mut last_status = std::time::Instant::now();
        let mut total = 0usize;
        let mut chunk = [0u8; 8192];
        let mut ended = false;
        loop {
            let effective_turn_deadline = match (request_deadline, reasoning_only_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let read = if provider {
                match wait_until_with_heartbeat(
                    stream,
                    &mut chunk,
                    Some(stall_deadline),
                    effective_turn_deadline,
                    Some(heartbeat),
                    &mut || {
                        let (has_visible, inline_think) = leading_inline_think(&said);
                        let shown_reasoning = last_reasoning_bytes.max(inline_think.len());
                        let note = if has_visible {
                            format!(
                                "Streaming model response… ({} received, {} elapsed)",
                                format_bytes_brief(said.len()),
                                format_duration_brief(started.elapsed()),
                            )
                        } else if shown_reasoning > 0 {
                            format!(
                                "Model reasoning… ({} streamed, {} elapsed)",
                                format_bytes_brief(shown_reasoning),
                                format_duration_brief(started.elapsed()),
                            )
                        } else if last_tool_bytes > 0 {
                            format!(
                                "Receiving tool proposal… ({} streamed, {} elapsed)",
                                format_bytes_brief(last_tool_bytes),
                                format_duration_brief(started.elapsed()),
                            )
                        } else {
                            format!(
                                "Waiting for model response… ({} elapsed)",
                                format_duration_brief(started.elapsed()),
                            )
                        };
                        heard(ExchangeProgress::Status(note));
                        last_status = Instant::now();
                    },
                ) {
                    Ok(n) => n,
                    Err(err)
                        if err == turn_budget::TURN_TIME_BUDGET_REACHED
                            && request_deadline.map_or(true, |until| Instant::now() < until)
                            && reasoning_only_deadline.is_some_and(|until| Instant::now() >= until) =>
                    {
                        return Err(
                            ExchangeFailure::permanent(turn_budget::TURN_REASONING_BUDGET_REACHED)
                                .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                        );
                    }
                    Err(err) if err == turn_budget::TURN_TIME_BUDGET_REACHED => {
                        return Err(
                            ExchangeFailure::permanent(err)
                                .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                        );
                    }
                    Err(err) => {
                        return Err(
                            ExchangeFailure::response(err)
                                .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                        );
                    }
                }
            } else {
                wait_until(stream, &mut chunk, Some(non_provider_deadline))
                    .map_err(ExchangeFailure::response)?
            };
            if read == 0 {
                if provider {
                    let now = Instant::now();
                    let (has_visible, _) = leading_inline_think(&said);
                    if request_deadline.is_some_and(|until| now >= until) {
                        return Err(
                            ExchangeFailure::permanent(turn_budget::TURN_TIME_BUDGET_REACHED)
                                .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                        );
                    }
                    if !has_visible
                        && last_tool_bytes == 0
                        && reasoning_only_deadline.is_some_and(|until| now >= until)
                    {
                        return Err(
                            ExchangeFailure::permanent(turn_budget::TURN_REASONING_BUDGET_REACHED)
                                .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                        );
                    }
                    if now >= stall_deadline {
                        return Err(ExchangeFailure::response(RESPONSE_SILENCE.into()));
                    }
                }
                ended = true;
                break;
            }
            if let Some(limit) = limit {
                total += read;
                if total > limit {
                    return Err(ExchangeFailure::permanent("Stream exceeds the current response memory budget"));
                }
            }
            let part = core_call(obj(vec![("op", s("stream_feed")), ("id", id.clone()), ("data", s(&network::b64(&chunk[..read])))]))
                .map_err(ExchangeFailure::response)?;
            let delta = get(&part, "delta").text().unwrap_or("");
            said.try_reserve(delta.len()).map_err(|_| ExchangeFailure::permanent("Insufficient memory to display the streamed reply"))?;
            said.push_str(delta);
            let reasoning_delta = get(&part, "reasoning_delta").text().unwrap_or("");
            if !reasoning_delta.is_empty() {
                push_bounded_utf8_tail(&mut reasoning_said, reasoning_delta, turn_budget::MAX_REASONING_NOTES_BYTES);
            }
            if get(&part, "error") != &Null {
                return Err(
                    ExchangeFailure::response(text(&part, "error"))
                        .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                );
            }
            let reasoning_bytes = number(&part, "reasoning_bytes").max(0) as usize;
            let tool_bytes = number(&part, "tool_bytes").max(0) as usize;
            let (has_visible, inline_think) = leading_inline_think(&said);
            let total_reasoning_bytes = reasoning_bytes.max(inline_think.len());
            last_reasoning_bytes = total_reasoning_bytes;
            last_tool_bytes = tool_bytes;
            if provider {
                if has_visible || tool_bytes > 0 {
                    reasoning_only_deadline = None;
                } else if total_reasoning_bytes > 0 && reasoning_only_deadline.is_none() {
                    reasoning_only_deadline = reasoning_budget.map(|dur| Instant::now() + dur);
                }
            }
            let next_turn_deadline = match (request_deadline, reasoning_only_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            // Comments and provider keepalive events carry bytes but no model
            // progress. Only text, reasoning, a tool fragment, completion, or
            // a control moves the idle stall deadline.
            let controls_pending = matches!(get(&part, "controls"), Arr(items) if !items.is_empty());
            let active_progress = boolean(&part, "active") || !delta.is_empty() || boolean(&part, "complete") || controls_pending;
            if provider && active_progress {
                stall_deadline = Instant::now() + stall_timeout;
                if let Some(g) = guard {
                    g.set_reading_deadline(effective_deadline(stall_deadline, next_turn_deadline));
                }
            }
            // A server request inside the stream is answered on its own connection.
            // The acknowledgment goes back to the core, and this stream stays open.
            let mut complete = boolean(&part, "complete");
            if let Arr(items) = get(&part, "controls") {
                if !items.is_empty() {
                    let ctrl_deadline = if provider {
                        effective_deadline(stall_deadline, next_turn_deadline)
                    } else {
                        non_provider_deadline
                    };
                    complete = acknowledge_controls(items, &id, ctrl_deadline)
                        .map_err(ExchangeFailure::response)?;
                }
            }
            if provider && total_reasoning_bytes > published_reasoning && !has_visible
                && (published_reasoning == 0 || last_status.elapsed() >= status_interval)
            {
                heard(ExchangeProgress::Status(format!(
                    "Model reasoning… ({} streamed, {} elapsed)",
                    format_bytes_brief(total_reasoning_bytes),
                    format_duration_brief(started.elapsed()),
                )));
                published_reasoning = total_reasoning_bytes;
                last_status = Instant::now();
            } else if provider && tool_bytes > published_tool && !has_visible
                && (published_tool == 0 || last_status.elapsed() >= status_interval)
            {
                heard(ExchangeProgress::Status(format!(
                    "Receiving tool proposal… ({} streamed, {} elapsed)",
                    format_bytes_brief(tool_bytes),
                    format_duration_brief(started.elapsed()),
                )));
                published_tool = tool_bytes;
                last_status = Instant::now();
            } else if provider && !active_progress && !complete && last_status.elapsed() >= heartbeat {
                heard(ExchangeProgress::Status(format!(
                    "Waiting for model response… ({} elapsed)",
                    format_duration_brief(started.elapsed()),
                )));
                last_status = Instant::now();
            }
            if said.len() != published && (published == 0 || previous.elapsed().as_millis() >= 120) {
                heard(ExchangeProgress::Preview(&said, started.elapsed().as_millis()));
                published = said.len();
                previous = std::time::Instant::now();
            }
            if complete {
                break;
            }
            if provider {
                let now = Instant::now();
                if request_deadline.is_some_and(|until| now >= until) {
                    return Err(
                        ExchangeFailure::permanent(turn_budget::TURN_TIME_BUDGET_REACHED)
                            .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                    );
                }
                if !has_visible && tool_bytes == 0 && reasoning_only_deadline.is_some_and(|until| now >= until) {
                    return Err(
                        ExchangeFailure::permanent(turn_budget::TURN_REASONING_BUDGET_REACHED)
                            .with_partial_reasoning(captured_reasoning(&reasoning_said, &said)),
                    );
                }
                if now >= stall_deadline {
                    return Err(ExchangeFailure::response(RESPONSE_SILENCE.into()));
                }
            }
        }
        if provider {
            let captured = captured_reasoning(&reasoning_said, &said);
            let result = match provider_stream_completion(&id, ended) {
                Ok(result) => result,
                Err(err) if captured.is_some() && is_empty_reply_message(&err) => {
                    return Err(ExchangeFailure::permanent(err).with_partial_reasoning(captured));
                }
                Err(err) => {
                    return Err(ExchangeFailure::response(err).with_partial_reasoning(captured));
                }
            };
            // Count the assembled response, since SSE event overhead is not model output.
            if boolean(effect, "desktop_task_text") && result.len() > response_budget(effect) {
                return Err(ExchangeFailure::permanent(network::MODEL_RESPONSE_ALLOWANCE));
            }
            if boolean(effect, "desktop_task_text") && !said.is_empty() {
                heard(ExchangeProgress::TaskText(&said));
            }
            let (has_visible, _) = leading_inline_think(&said);
            if !has_visible {
                if let Some(notes) = captured {
                    heard(ExchangeProgress::PartialReasoning(notes));
                }
            }
            return Ok(result);
        }
        let finished = core_call(obj(vec![("op", s("stream_finish")), ("id", id.clone()), ("eof", Bool(ended))]))
            .map_err(ExchangeFailure::response)?;
        network::unbase64(&text(&finished, "data")).map_err(ExchangeFailure::response)
    })();
    if outcome.is_err() {
        let _ = core_call(obj(vec![("op", s("stream_close")), ("id", id)]));
    }
    outcome
}

/// Send each server control request and return its acknowledgment to the core.
/// The stream that carried the request is left open.
fn acknowledge_controls(controls: &[Json], id: &Json, deadline: std::time::Instant) -> Result<bool> {
    let mut complete = false;
    for control in controls {
        let (data, eof) = control_exchange(control, id, deadline)?;
        let ack = core_call(obj(vec![
            ("op", s("stream_control_ack")),
            ("id", id.clone()),
            ("ticket", get(control, "ticket").clone()),
            ("owner", s(&text(control, "owner"))),
            ("data", s(&data)),
            ("eof", Bool(eof)),
        ]))?;
        complete = boolean(&ack, "complete");
    }
    Ok(complete)
}

/// One control request, bound by the same deadline as the stream that produced it.
fn control_exchange(command: &Json, stream_id: &Json, deadline: std::time::Instant) -> Result<(String, bool)> {
    let host = text(command, "host");
    let port = number(command, "port");
    if host.is_empty() || port <= 0 || port > 65535 {
        return Err("MCP control request has no usable destination".into());
    }
    if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(CANCELLED.into());
    }
    if std::time::Instant::now() >= deadline {
        return Err("the response did not finish within two minutes".into());
    }
    let connect = host.replace('%', "");
    let display = if connect.contains(':') { format!("[{connect}]") } else { connect.clone() };
    let mut raw = connect_within(display.as_str(), port as u16, deadline)?;
    let _deadline = arm_write_deadline(&raw, deadline);
    raw.set_read_timeout(Some(std::time::Duration::from_millis(200))).ok();
    raw.set_write_timeout(Some(std::time::Duration::from_millis(200))).ok();
    if boolean(command, "tls") {
        let named = if text(command, "tls_host").is_empty() { connect } else { text(command, "tls_host") };
        let named = named.trim_start_matches('[').trim_end_matches(']').to_string();
        #[cfg(windows)]
        {
            let mut link = secure::Secure::open(raw, &named)?;
            link.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            return control_roundtrip(&mut link, command, stream_id, deadline);
        }
        #[cfg(not(windows))]
        {
            let mut link = tls_client::Client::open(raw, &named)?;
            link.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            return control_roundtrip(&mut link, command, stream_id, deadline);
        }
    }
    control_roundtrip(&mut raw, command, stream_id, deadline)
}

fn control_roundtrip<S: Read + Write>(stream: &mut S, command: &Json, stream_id: &Json, deadline: std::time::Instant) -> Result<(String, bool)> {
    write_all_until(stream, &request_wire(command)?, deadline)?;
    if let Err(error) = stream.flush() {
        if std::time::Instant::now() >= deadline {
            return Err("the response did not finish within two minutes".into());
        }
        return Err(format!("peer closed early: {error}"));
    }
    let mut accepted = Vec::new();
    let mut eof = false;
    let mut buf = [0u8; 1024];
    loop {
        if accepted.len() > 16384 {
            return Err("MCP control acknowledgment exceeds 16 KiB".into());
        }
        let read = wait_until(stream, &mut buf, Some(deadline))?;
        if read == 0 {
            eof = true;
            break;
        }
        if accepted.len() + read > 16384 {
            return Err("MCP control acknowledgment exceeds 16 KiB".into());
        }
        accepted.extend_from_slice(&buf[..read]);
        let probe = core_call(obj(vec![
            ("op", s("stream_control_probe")),
            ("id", stream_id.clone()),
            ("ticket", get(command, "ticket").clone()),
            ("owner", s(&text(command, "owner"))),
            ("data", s(&network::b64(&accepted))),
        ]))?;
        if boolean(&probe, "ready") {
            break;
        }
    }
    Ok((network::b64(&accepted), eof))
}

/// Microphone bytes for the core's own utterance segmenter. The host starts the
/// recorder, hands over 20 ms frames, and returns the receipt the core minted
/// for the completed utterance; recognition stays a core decision.
struct Recorder {
    stream: Box<dyn Read>,
    header_checked: bool,
    pending: Vec<u8>,
}

impl Recorder {
    fn open() -> Result<Recorder> {
        if let Some(path) = std::env::var_os("RLLM_VOICE_SOURCE") {
            let file = std::fs::File::open(&path).map_err(|error| format!("Microphone source: {error}"))?;
            return Ok(Recorder { stream: Box::new(file), header_checked: false, pending: Vec::new() });
        }
        Ok(Recorder { stream: open_microphone()?, header_checked: false, pending: Vec::new() })
    }

    /// A recorder writing to a pipe may frame its output as WAVE; the core is fed
    /// raw little-endian samples only.
    fn fill(&mut self, want: usize, deadline: std::time::Instant) -> Result<Vec<u8>> {
        if !self.header_checked {
            self.header_checked = true;
            let mut head = [0u8; 4];
            if read_capture(&mut *self.stream, &mut head, deadline)? == 4 {
                if &head == b"RIFF" {
                    let mut ignored = [0u8; 40];
                    read_capture(&mut *self.stream, &mut ignored, deadline)?;
                } else {
                    self.pending.extend_from_slice(&head);
                }
            }
        }
        let mut bytes = std::mem::take(&mut self.pending);
        while bytes.len() < want {
            let mut chunk = [0u8; 512];
            let read = read_capture(&mut *self.stream, &mut chunk, deadline)?;
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..read]);
        }
        if bytes.len() > want {
            // The stream is read in larger blocks than the core's frame; the
            // remainder belongs to the next frame, not to the bit bucket.
            self.pending = bytes.split_off(want);
        }
        Ok(bytes)
    }
}

/// An empty capture queue is a wait, not the end of the recording. The deadline
/// does not restart when a later sample arrives.
fn read_capture(stream: &mut dyn Read, buffer: &mut [u8], deadline: std::time::Instant) -> Result<usize> {
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        if std::time::Instant::now() >= deadline {
            return Err("the microphone stopped producing samples before the deadline".into());
        }
        match stream.read(buffer) {
            Ok(read) => return Ok(read),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => return Err(format!("Microphone stream: {error}")),
        }
    }
}

struct ActiveRecording {
    ticket: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<Result<Vec<u8>>>>,
}

static ACTIVE_RECORDING: std::sync::Mutex<Option<ActiveRecording>> = std::sync::Mutex::new(None);

fn recording_slot() -> std::sync::MutexGuard<'static, Option<ActiveRecording>> {
    ACTIVE_RECORDING.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn discard_media_recording() {
    let previous = recording_slot().take();
    if let Some(active) = previous {
        active.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn wav_pcm(pcm: &[u8]) -> Result<Vec<u8>> {
    if pcm.len() < 2 || pcm.len() % 2 != 0 || pcm.len() > 2 * 1024 * 1024 - 44 {
        return Err("The recording is empty".into());
    }
    let data_len = pcm.len() as u32;
    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&16000u32.to_le_bytes());
    out.extend_from_slice(&32000u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm);
    Ok(out)
}

fn start_media_recording(effect: &Json) -> Result<()> {
    discard_media_recording();
    let ticket = text(effect, "media_ticket");
    if ticket.is_empty() {
        return Err("Media recording has no owner".into());
    }
    if let Some(source) = std::env::var_os("RLLM_VOICE_SOURCE") {
        match path_kind(Path::new(&source)).map_err(|error| format!("Microphone source: {error}"))? {
            PathKind::Regular => {}
            _ => return Err("Microphone source is not a regular file".into()),
        }
    }
    let limit = number(effect, "capture_limit");
    let limit = if limit <= 0 { 2 * 1024 * 1024 } else { (limit as usize).min(2 * 1024 * 1024) };
    let sample_limit = limit.saturating_sub(44).max(2);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&stop);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        match Recorder::open() {
            Ok(recorder) => {
                let _ = ready_tx.send(Ok(()));
                capture_from(recorder, &flag, sample_limit)
            }
            Err(error) => {
                let message = error.clone();
                let _ = ready_tx.send(Err(error));
                Err(message)
            }
        }
    });
    match ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => {
            *recording_slot() = Some(ActiveRecording { ticket, stop, worker: Some(worker) });
            Ok(())
        }
        Ok(Err(error)) => {
            let _ = worker.join();
            Err(error)
        }
        Err(_) => {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = worker.join();
            Err("The recording did not start".into())
        }
    }
}

fn capture_from(mut recorder: Recorder, stop: &std::sync::atomic::AtomicBool, limit: usize) -> Result<Vec<u8>> {
    let mut pcm = Vec::new();
    let overall = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while pcm.len() + 2 <= limit && std::time::Instant::now() < overall && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        let room = limit - pcm.len();
        let want = room.min(640);
        match recorder.fill(want, std::time::Instant::now() + std::time::Duration::from_millis(200)) {
            Ok(frame) if frame.is_empty() => break,
            Ok(frame) => {
                let take = frame.len().min(room);
                pcm.extend_from_slice(&frame[..take]);
            }
            Err(error) if error.contains("before the deadline") => {
                if stop.load(std::sync::atomic::Ordering::Relaxed) || std::time::Instant::now() >= overall {
                    break;
                }
            }
            Err(error) => return Err(error),
        }
    }
    if pcm.len() < 2 {
        return Err("The recording is empty".into());
    }
    pcm.truncate(pcm.len() - (pcm.len() % 2));
    Ok(pcm)
}

fn finish_media_recording(ticket: &str) -> Result<Option<Vec<u8>>> {
    let mut slot = recording_slot();
    let matches = slot.as_ref().is_some_and(|active| active.ticket == ticket);
    if !matches {
        return Ok(None);
    }
    let mut active = slot.take().unwrap();
    drop(slot);
    active.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let worker = active.worker.take().ok_or_else(|| "The recording did not finish".to_string())?;
    match worker.join() {
        Ok(Ok(pcm)) => Ok(Some(wav_pcm(&pcm)?)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err("The recording did not finish".into()),
    }
}

fn chosen_media_file() -> Result<Option<String>> {
    if let Some(value) = std::env::var_os("RLLM_MEDIA_FILE") {
        if value.is_empty() {
            return Ok(None);
        }
        let path = PathBuf::from(&value);
        return match path_kind(&path).map_err(|error| format!("The file could not be opened: {error}"))? {
            PathKind::Regular => Ok(Some(path_text(&path))),
            PathKind::Missing => Err(format!("The file could not be opened: {}", std::io::Error::from(std::io::ErrorKind::NotFound))),
            PathKind::Other => Err("The selected file is not a regular file".into()),
        };
    }
    choose_file("Choose input file", Files::Attachment)
}

fn cancel_media_input(ticket: &str) {
    let _ = core_call(obj(vec![("op", s("media_input_cancel")), ("media_ticket", s(ticket))]));
}

fn stage_media_file(ticket: &str, path: &str) -> Result<String> {
    let bytes = read_path_limited(Path::new(path), 64 * 1024 * 1024)?;
    if bytes.is_empty() {
        return Err("Selected input is empty".into());
    }
    let name = Path::new(path).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| "file.bin".into());
    let opened = core_call(obj(vec![
        ("op", s("media_input_open")),
        ("media_ticket", s(ticket)),
        ("name", s(&name)),
    ]))?;
    let stream = text(&opened, "ticket");
    let limit = number(&opened, "limit");
    if stream.is_empty() || limit <= 0 || bytes.len() > limit as usize {
        return Err("Input exceeds its storage bound".into());
    }
    for chunk in bytes.chunks(6144) {
        core_call(obj(vec![
            ("op", s("media_input_feed")),
            ("media_ticket", s(ticket)),
            ("ticket", s(&stream)),
            ("data", s(&network::b64(chunk))),
        ]))?;
    }
    let finished = core_call(obj(vec![
        ("op", s("media_input_finish")),
        ("media_ticket", s(ticket)),
        ("ticket", s(&stream)),
    ]))?;
    match finished {
        Str(receipt) if !receipt.is_empty() => Ok(receipt),
        _ => Err("Selected input did not finish".into()),
    }
}

fn media_failure(ticket: &str, error: String) -> (&'static str, Json) {
    cancel_media_input(ticket);
    ("media_input_failure", obj(vec![("media_ticket", s(ticket)), ("error", s(&error))]))
}

fn authorization_url(raw: &str) -> Result<String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 8192 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Authorization address is not usable".into());
    }
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else {
        return Err("Authorization address is not usable".into());
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err("Authorization address is not usable".into());
    }
    Ok(url.to_string())
}

fn open_authorization(url: &str) -> Result<()> {
    let url = authorization_url(url)?;
    if let Some(path) = std::env::var_os("RLLM_AUTHORIZATION_CAPTURE") {
        if !path.is_empty() {
            std::fs::write(&path, url.as_bytes()).map_err(|error| format!("Authorization could not be opened: {error}"))?;
            return Ok(());
        }
    }
    launch_authorization(&url)
}

fn launch_authorization(url: &str) -> Result<()> {
    #[cfg(windows)]
    {
        return windows_open_address(url);
    }
    #[cfg(target_os = "linux")]
    {
        return linux_open_address(url);
    }
    #[cfg(target_os = "macos")]
    {
        return macos_open_address(url);
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = url;
        Err("Authorization could not be opened on this host".into())
    }
}

#[cfg(windows)]
fn windows_open_address(url: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    let file: Vec<u16> = std::ffi::OsStr::new(url).encode_wide().chain(Some(0)).collect();
    let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(hwnd: isize, verb: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
    }
    let code = unsafe { ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), null(), null(), 1) };
    if code > 32 {
        Ok(())
    } else {
        Err(format!("Authorization could not be opened ({code})"))
    }
}

fn open_microphone() -> Result<Box<dyn Read>> {
    #[cfg(windows)]
    {
        return WaveInput::open().map(|reader| reader as Box<dyn Read>);
    }
    #[cfg(target_os = "linux")]
    {
        match KernelCapture::open() {
            Ok(reader) => return Ok(Box::new(reader)),
            Err(kernel) => match SessionCapture::open() {
                Ok(reader) => return Ok(Box::new(reader)),
                Err(session) => return Err(format!("{kernel}; {session}")),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        return QueueInput::open().map(|reader| reader as Box<dyn Read>);
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err("no microphone is available on this host".into())
}

#[cfg(windows)]
struct WaveInput {
    handle: usize,
    buffers: Vec<Vec<u8>>,
    headers: Vec<WaveHdr>,
    pending: std::sync::Mutex<std::collections::VecDeque<u8>>,
    event: isize,
}

#[cfg(windows)]
#[repr(C)]
struct WaveHdr {
    data: *mut u8,
    length: u32,
    recorded: u32,
    user: usize,
    flags: u32,
    loops: u32,
    next: *mut WaveHdr,
    reserved: usize,
}

#[cfg(windows)]
const _: () = assert!(std::mem::size_of::<WaveHdr>() == std::mem::size_of::<usize>() * 4 + 16);

#[cfg(windows)]
fn close_wave_event(event: isize) {
    if event == 0 {
        return;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CloseHandle(handle: isize) -> i32;
    }
    unsafe { CloseHandle(event); }
}

#[cfg(windows)]
fn reject_failed_wave_open(event: isize, status: u32) -> Result<()> {
    if status != 0 {
        close_wave_event(event);
        return Err(format!("the microphone could not be opened ({status})"));
    }
    Ok(())
}

#[cfg(windows)]
impl WaveInput {
    fn open() -> Result<Box<WaveInput>> {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveInGetNumDevs() -> u32;
            fn waveInOpen(handle: *mut usize, device: u32, format: *const WaveFormat, callback: isize, instance: usize, flags: u32) -> u32;
            fn waveInPrepareHeader(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
            fn waveInAddBuffer(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
            fn waveInStart(handle: usize) -> u32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateEventW(attrs: *mut std::ffi::c_void, manual: i32, initial: i32, name: *const u16) -> isize;
        }
        #[repr(C)]
        struct WaveFormat {
            format: u16,
            channels: u16,
            rate: u32,
            average: u32,
            align: u16,
            bits: u16,
            size: u16,
        }
        if unsafe { waveInGetNumDevs() } == 0 {
            return Err("no microphone is available on this host".into());
        }
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        if event == 0 {
            return Err("the microphone event could not be created".into());
        }
        let format = WaveFormat { format: 1, channels: 1, rate: 16000, average: 32000, align: 2, bits: 16, size: 0 };
        let mut handle = 0usize;
        let status = unsafe { waveInOpen(&mut handle, u32::MAX, &format, event, 0, 0x00050000) };
        reject_failed_wave_open(event, status)?;
        let mut input = Box::new(WaveInput {
            handle,
            buffers: (0..8).map(|_| vec![0u8; 640]).collect(),
            headers: (0..8).map(|_| WaveHdr {
                data: std::ptr::null_mut(),
                length: 640,
                recorded: 0,
                user: 0,
                flags: 0,
                loops: 0,
                next: std::ptr::null_mut(),
                reserved: 0,
            }).collect(),
            pending: std::sync::Mutex::new(std::collections::VecDeque::new()),
            event,
        });
        let pointers: Vec<(*mut u8, u32)> = input.buffers.iter_mut().map(|buffer| (buffer.as_mut_ptr(), buffer.len() as u32)).collect();
        for (index, (data, length)) in pointers.into_iter().enumerate() {
            input.headers[index].data = data;
            input.headers[index].length = length;
        }
        let status = unsafe {
            let mut failed = 0u32;
            for header in &mut input.headers {
                let header = header as *mut WaveHdr;
                let prepared = waveInPrepareHeader(input.handle, header, std::mem::size_of::<WaveHdr>() as u32);
                if prepared != 0 {
                    failed = prepared;
                    break;
                }
                let queued = waveInAddBuffer(input.handle, header, std::mem::size_of::<WaveHdr>() as u32);
                if queued != 0 {
                    failed = queued;
                    break;
                }
            }
            if failed == 0 { waveInStart(input.handle) } else { failed }
        };
        if status != 0 {
            return Err(format!("the microphone could not be started ({status})"));
        }
        Ok(input)
    }
}

#[cfg(windows)]
impl Read for WaveInput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
        }
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveInAddBuffer(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
        }
        loop {
            for header in &mut self.headers {
                if header.flags & 0x00000001 != 0 && header.recorded > 0 {
                    let count = header.recorded as usize;
                    if let Ok(mut pending) = self.pending.lock() {
                        pending.extend(header.data_slice(count));
                    }
                    header.recorded = 0;
                    header.flags &= !1;
                    unsafe { waveInAddBuffer(self.handle, header as *mut WaveHdr, std::mem::size_of::<WaveHdr>() as u32); }
                }
            }
            if let Ok(mut pending) = self.pending.lock() {
                if !pending.is_empty() {
                    let n = pending.len().min(buf.len());
                    for slot in &mut buf[..n] {
                        *slot = pending.pop_front().unwrap_or(0);
                    }
                    return Ok(n);
                }
            }
            match unsafe { WaitForSingleObject(self.event, 200) } {
                0x0000_0102 => return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "microphone waiting")),
                0xFFFFFFFF => return Err(std::io::Error::other("the microphone wait failed")),
                _ => {}
            }
        }
    }
}

#[cfg(windows)]
impl WaveHdr {
    fn data_slice(&self, count: usize) -> Vec<u8> {
        if self.data.is_null() || count == 0 {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(self.data, count.min(self.length as usize)).to_vec() }
    }
}

#[cfg(windows)]
impl Drop for WaveInput {
    fn drop(&mut self) {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveInReset(handle: usize) -> u32;
            fn waveInUnprepareHeader(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
            fn waveInClose(handle: usize) -> u32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(handle: isize) -> i32;
        }
        unsafe {
            waveInReset(self.handle);
            for header in &mut self.headers {
                waveInUnprepareHeader(self.handle, header as *mut WaveHdr, std::mem::size_of::<WaveHdr>() as u32);
            }
            waveInClose(self.handle);
            if self.event != 0 {
                CloseHandle(self.event);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct KernelCapture {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl KernelCapture {
    fn open() -> Result<KernelCapture> {
        for card in 0..8 {
            for device in 0..4 {
                let path = format!("/dev/snd/pcmC{card}D{device}c");
                if let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(&path) {
                    if let Ok(capture) = KernelCapture::configure(file) {
                        return Ok(capture);
                    }
                }
            }
        }
        Err("no kernel capture device accepted 16 kHz mono".into())
    }

    fn configure(file: std::fs::File) -> Result<KernelCapture> {
        use std::os::fd::AsRawFd;
        let mut hw = HwParams::request();
        ioctl_rw(file.as_raw_fd(), b'A', 0x10, &mut hw)?;
        ioctl_rw(file.as_raw_fd(), b'A', 0x11, &mut hw)?;
        let mut sw = SwParams::request();
        ioctl_rw(file.as_raw_fd(), b'A', 0x13, &mut sw)?;
        ioctl_none(file.as_raw_fd(), b'A', 0x40)?;
        ioctl_none(file.as_raw_fd(), b'A', 0x42)?;
        Ok(KernelCapture { file })
    }
}

#[cfg(target_os = "linux")]
impl Read for KernelCapture {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;
        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        unsafe extern "C" {
            fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
        }
        let mut wait = PollFd { fd: self.file.as_raw_fd(), events: 1, revents: 0 };
        let waited = unsafe { poll(&mut wait, 1, 200) };
        if waited == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "microphone waiting"));
        }
        if waited < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let frames = (buf.len() / 2).max(1);
        let mut transfer = Xfer { result: 0, data: buf.as_mut_ptr(), frames: frames as u64 };
        let request = ioc(1, b'A' as u32, 0x51, std::mem::size_of::<Xfer>() as u32);
        let rc = unsafe { ioctl(self.file.as_raw_fd(), request, &mut transfer) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let got = if transfer.result > 0 { transfer.result as usize } else { rc as usize };
        Ok(got.saturating_mul(2).min(buf.len()))
    }
}

#[cfg(target_os = "linux")]
impl Drop for KernelCapture {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        let _ = ioctl_none(self.file.as_raw_fd(), b'A', 0x43);
    }
}

#[cfg(target_os = "linux")]
fn ioctl_rw<T>(fd: i32, kind: u8, number: u32, value: &mut T) -> Result<()> {
    let request = ioc(3, kind as u32, number, std::mem::size_of::<T>() as u32);
    let rc = unsafe { ioctl(fd, request, value) };
    if rc < 0 {
        Err(format!("capture device setup failed ({})", std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn ioctl_none(fd: i32, kind: u8, number: u32) -> Result<()> {
    let request = ioc(0, kind as u32, number, 0);
    let rc = unsafe { ioctl(fd, request, std::ptr::null_mut::<u8>()) };
    if rc < 0 {
        Err(format!("capture device setup failed ({})", std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn ioc(dir: u32, kind: u32, number: u32, size: u32) -> u64 {
    ((dir as u64) << 30) | ((size as u64) << 16) | ((kind as u64) << 8) | number as u64
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
#[repr(C)]
struct Interval {
    min: u32,
    max: u32,
    flags: u32,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
#[repr(C)]
struct Mask {
    bits: [u32; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct HwParams {
    flags: u32,
    masks: [Mask; 3],
    reserved_masks: [Mask; 5],
    intervals: [Interval; 12],
    reserved_intervals: [Interval; 9],
    rmask: u32,
    cmask: u32,
    info: u32,
    msbits: u32,
    rate_num: u32,
    rate_den: u32,
    fifo_size: u64,
    reserved: [u8; 64],
}

#[cfg(target_os = "linux")]
impl HwParams {
    fn request() -> HwParams {
        let mut params = HwParams {
            flags: 0,
            masks: [Mask { bits: [0; 8] }; 3],
            reserved_masks: [Mask { bits: [0; 8] }; 5],
            intervals: [Interval { min: 0, max: u32::MAX, flags: 0 }; 12],
            reserved_intervals: [Interval { min: 0, max: u32::MAX, flags: 0 }; 9],
            rmask: 0,
            cmask: 0,
            info: 0,
            msbits: 0,
            rate_num: 0,
            rate_den: 0,
            fifo_size: 0,
            reserved: [0; 64],
        };
        params.masks[0].bits[0] = 1 << 3;
        params.masks[1].bits[0] = 1 << 2;
        params.masks[2].bits[0] = 1;
        let exact = |value: u32| Interval { min: value, max: value, flags: 4 };
        params.intervals[2] = exact(1);
        params.intervals[3] = exact(16000);
        params.intervals[5] = exact(320);
        params.intervals[7] = exact(4);
        params.rmask = 0x000f_ffff;
        params
    }

    /// Playback uses the session rate. Capture keeps the 16 kHz request above.
    fn playback(rate: u32) -> HwParams {
        let mut params = HwParams::request();
        let period = (rate / 50).max(1);
        let exact = |value: u32| Interval { min: value, max: value, flags: 4 };
        params.intervals[3] = exact(rate);
        params.intervals[5] = exact(period);
        params
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SwParams {
    tstamp_mode: i32,
    period_step: u32,
    sleep_min: u32,
    pad: u32,
    avail_min: u64,
    xfer_align: u64,
    start_threshold: u64,
    stop_threshold: u64,
    silence_threshold: u64,
    silence_size: u64,
    boundary: u64,
    proto: u32,
    tstamp_type: u32,
    reserved: [u8; 56],
}

#[cfg(target_os = "linux")]
impl SwParams {
    fn request() -> SwParams {
        SwParams {
            tstamp_mode: 0,
            period_step: 1,
            sleep_min: 0,
            pad: 0,
            avail_min: 320,
            xfer_align: 1,
            start_threshold: 1,
            stop_threshold: 1280,
            silence_threshold: 0,
            silence_size: 0,
            boundary: 0,
            proto: 2,
            tstamp_type: 0,
            reserved: [0; 56],
        }
    }
}

/// Kernel playback at the rate the speech session returned. Capture devices stay on the path above.
#[cfg(target_os = "linux")]
struct KernelPlayback {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl KernelPlayback {
    fn open(rate: u32) -> Result<KernelPlayback> {
        for card in 0..8 {
            for device in 0..4 {
                let path = format!("/dev/snd/pcmC{card}D{device}p");
                if let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(&path) {
                    if let Ok(playback) = KernelPlayback::configure(file, rate) {
                        return Ok(playback);
                    }
                }
            }
        }
        Err("no speaker is available on this host".into())
    }

    fn configure(file: std::fs::File, rate: u32) -> Result<KernelPlayback> {
        use std::os::fd::AsRawFd;
        let mut hw = HwParams::playback(rate);
        ioctl_rw(file.as_raw_fd(), b'A', 0x10, &mut hw)?;
        ioctl_rw(file.as_raw_fd(), b'A', 0x11, &mut hw)?;
        let period = (rate / 50).max(1) as u64;
        let mut sw = SwParams::request();
        sw.avail_min = period;
        sw.start_threshold = 1;
        sw.stop_threshold = 1 << 30;
        ioctl_rw(file.as_raw_fd(), b'A', 0x13, &mut sw)?;
        ioctl_none(file.as_raw_fd(), b'A', 0x40)?;
        ioctl_none(file.as_raw_fd(), b'A', 0x42)?;
        Ok(KernelPlayback { file })
    }

    fn write(&mut self, pcm: &[u8]) -> Result<()> {
        use std::os::fd::AsRawFd;
        let mut rest = pcm;
        while rest.len() >= 2 {
            let frames = (rest.len() / 2) as u64;
            let mut transfer = Xfer { result: 0, data: rest.as_ptr() as *mut u8, frames };
            let request = ioc(1, b'A' as u32, 0x50, std::mem::size_of::<Xfer>() as u32);
            let rc = unsafe { ioctl(self.file.as_raw_fd(), request, &mut transfer) };
            if rc < 0 {
                return Err(format!("speaker write failed ({})", std::io::Error::last_os_error()));
            }
            let got = if transfer.result > 0 { transfer.result as usize } else { rc as usize };
            if got == 0 {
                return Err("the speaker accepted no samples".into());
            }
            let bytes = got.saturating_mul(2).min(rest.len());
            rest = &rest[bytes..];
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for KernelPlayback {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        let _ = ioctl_none(self.file.as_raw_fd(), b'A', 0x43);
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Xfer {
    result: i64,
    data: *mut u8,
    frames: u64,
}

/// Session sound frames. The core object hello is method 1 and the core version is 4.
struct SoundFrame {
    id: u32,
    opcode: u32,
    seq: i32,
    body: Vec<u8>,
    mem: Vec<Vec<u8>>,
}

struct SessionNegotiator {
    seq: i32,
    next_id: u32,
    registry: u32,
    capture: u32,
    saw_format: bool,
    samples: Vec<u8>,
    held: Vec<Vec<u8>>,
}

const CORE_HELLO: u32 = 1;
const CORE_SYNC: u32 = 2;
const CORE_PONG: u32 = 3;
const CORE_GET_REGISTRY: u32 = 5;
const CORE_CREATE_OBJECT: u32 = 6;
const CLIENT_UPDATE_PROPERTIES: u32 = 2;
const CORE_EVENT_DONE: u32 = 1;
const CORE_EVENT_PING: u32 = 2;
const CORE_EVENT_ERROR: u32 = 3;
const NODE_EVENT_SET_PARAM: u32 = 1;
const NODE_EVENT_PORT_BUFFERS: u32 = 8;
const CORE_VERSION: u32 = 4;
const POD_OBJECT: u32 = 15;
const POD_CHOICE: u32 = 19;
const SESSION_RATE: u32 = 16000;
const REGISTRY_VERSION: u32 = 3;
const CLIENT_NODE_VERSION: u32 = 6;
const POD_BOOL: u32 = 2;
const POD_INT: u32 = 4;
const POD_STRING: u32 = 8;
const POD_BYTES: u32 = 9;
const POD_STRUCT: u32 = 14;

fn pod_align(buf: &mut Vec<u8>) {
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
}

fn pod_int(value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&POD_INT.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    pod_align(&mut out);
    out
}

fn pod_bool(value: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&POD_BOOL.to_le_bytes());
    out.extend_from_slice(&(u32::from(value)).to_le_bytes());
    pod_align(&mut out);
    out
}

fn pod_string(value: &str) -> Vec<u8> {
    let mut raw = value.as_bytes().to_vec();
    raw.push(0);
    let mut out = Vec::new();
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&POD_STRING.to_le_bytes());
    out.extend(raw);
    pod_align(&mut out);
    out
}

fn pod_struct(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for part in parts {
        body.extend(part);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&POD_STRUCT.to_le_bytes());
    out.extend(body);
    pod_align(&mut out);
    out
}

fn pod_pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut parts = Vec::with_capacity(pairs.len().saturating_mul(2).saturating_add(1));
    parts.push(pod_int(pairs.len() as u32));
    for (key, value) in pairs {
        parts.push(pod_string(key));
        parts.push(pod_string(value));
    }
    pod_struct(&parts)
}

/// Core hello is one struct holding the client version. The core version stays 4.
fn session_hello() -> SoundFrame {
    SoundFrame { id: 0, opcode: CORE_HELLO, seq: 0, body: pod_struct(&[pod_int(CORE_VERSION)]), mem: Vec::new() }
}

/// The client object is id 1. Its properties follow hello as their own message.
fn session_client_properties() -> SoundFrame {
    let pid = std::process::id().to_string();
    let props = pod_pairs(&[
        ("application.name", "RLLM"),
        ("application.process.id", &pid),
        ("media.category", "Capture"),
        ("audio.rate", "16000"),
        ("audio.channels", "1"),
        ("audio.format", "S16"),
    ]);
    SoundFrame { id: 1, opcode: CLIENT_UPDATE_PROPERTIES, seq: 0, body: pod_struct(&[props]), mem: Vec::new() }
}

/// Sync is what makes the service answer with Done. id and seq travel in one struct.
fn session_sync(id: u32, seq: i32) -> SoundFrame {
    SoundFrame { id: 0, opcode: CORE_SYNC, seq, body: pod_struct(&[pod_int(id), pod_int(seq as u32)]), mem: Vec::new() }
}

/// Hello, then client properties, then sync. Registry waits until Done.
fn session_start() -> Vec<SoundFrame> {
    vec![session_hello(), session_client_properties(), session_sync(0, 0)]
}

fn pod_header(body: &[u8], at: usize) -> Option<(usize, u32, usize)> {
    let header = at.checked_add(8)?;
    if header > body.len() {
        return None;
    }
    let size = u32::from_le_bytes(body[at..at + 4].try_into().ok()?) as usize;
    let kind = u32::from_le_bytes(body[at + 4..at + 8].try_into().ok()?);
    let end = header.checked_add(size)?;
    if end > body.len() {
        return None;
    }
    Some((size, kind, end))
}

fn pod_step(at: usize, size: usize) -> Option<usize> {
    let span = size.checked_add(8)?.checked_add(7)? & !7;
    if span == 0 {
        return None;
    }
    let next = at.checked_add(span)?;
    if next <= at { None } else { Some(next) }
}

fn session_strings(body: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut at = 0usize;
    let mut seen = 0usize;
    while at + 8 <= body.len() && seen < 4096 {
        seen += 1;
        let Some((size, kind, end)) = pod_header(body, at) else { break };
        if size > 1024 * 1024 {
            break;
        }
        if kind == POD_STRING && size > 0 && end > at + 8 {
            if let Ok(text) = std::str::from_utf8(&body[at + 8..end - 1]) {
                found.push(text.to_string());
            }
        }
        let Some(next) = pod_step(at, size) else { break };
        at = next;
    }
    found
}

fn push_object_values(body: &[u8], mut at: usize, end: usize, depth: usize, stack: &mut Vec<(usize, usize, usize)>) {
    let mut seen = 0usize;
    while at + 8 <= end && seen < 4096 {
        seen += 1;
        let value = at + 8;
        let Some((_, _, value_end)) = pod_header(body, value) else { return };
        if value_end > end {
            return;
        }
        stack.push((value, value_end, depth));
        let Some(next) = pod_step(value, value_end - value - 8) else { return };
        if next > end {
            return;
        }
        at = next;
    }
}

/// The capture rate lives in a nested object property, a choice, or a bare integer.
/// A size that does not fit, or a nest past the depth budget, is not a negotiated rate.
fn session_has_rate(body: &[u8]) -> bool {
    const MAX_DEPTH: usize = 8;
    const MAX_NODES: usize = 4096;
    let mut stack = vec![(0usize, body.len(), 0usize)];
    let mut nodes = 0usize;
    while let Some((start, end, depth)) = stack.pop() {
        if depth > MAX_DEPTH || start > end || end > body.len() {
            continue;
        }
        let mut at = start;
        while at + 8 <= end {
            nodes += 1;
            if nodes > MAX_NODES {
                return false;
            }
            let Some((size, kind, payload_end)) = pod_header(body, at) else { return false };
            if payload_end > end {
                return false;
            }
            if kind == POD_INT && size >= 4 {
                let value = u32::from_le_bytes(body[at + 8..at + 12].try_into().unwrap_or([0; 4]));
                if value == SESSION_RATE {
                    return true;
                }
            }
            if depth < MAX_DEPTH && kind == POD_STRUCT && size > 0 {
                stack.push((at + 8, payload_end, depth + 1));
            }
            if depth < MAX_DEPTH && kind == POD_CHOICE && size >= 8 && at + 16 < payload_end {
                stack.push((at + 16, payload_end, depth + 1));
            }
            if depth < MAX_DEPTH && kind == POD_OBJECT && size >= 8 && at + 16 <= payload_end {
                push_object_values(body, at + 16, payload_end, depth + 1, &mut stack);
            }
            let Some(next) = pod_step(at, size) else { return false };
            at = next;
        }
    }
    false
}

impl SessionNegotiator {
    fn new() -> SessionNegotiator {
        // Id 1 is the client object created with the socket. Later objects start at 2.
        SessionNegotiator { seq: 1, next_id: 2, registry: 0, capture: 0, saw_format: false, samples: Vec::new(), held: Vec::new() }
    }

    fn alloc(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn push(&mut self, frame: &SoundFrame) -> Result<Vec<SoundFrame>> {
        if frame.body.len() > 1024 * 1024 || frame.mem.iter().map(Vec::len).fold(0usize, usize::saturating_add) > 1024 * 1024 {
            return Err("session sound message exceeds the memory budget".into());
        }
        let mut out = Vec::new();
        if frame.id == 0 && frame.opcode == CORE_EVENT_ERROR {
            let detail = session_strings(&frame.body).into_iter().next().unwrap_or_else(|| "session sound service reported an error".into());
            return Err(detail);
        }
        if frame.id == 0 && frame.opcode == CORE_EVENT_PING {
            let body = pod_struct(&[pod_int(0), pod_int(frame.seq as u32)]);
            out.push(SoundFrame { id: 0, opcode: CORE_PONG, seq: frame.seq, body, mem: Vec::new() });
        }
        if frame.id == 0 && frame.opcode == CORE_EVENT_DONE && self.registry == 0 {
            self.registry = self.alloc();
            let body = pod_struct(&[pod_int(REGISTRY_VERSION), pod_int(self.registry)]);
            out.push(SoundFrame { id: 0, opcode: CORE_GET_REGISTRY, seq: self.seq, body, mem: Vec::new() });
            self.seq = self.seq.saturating_add(1);
            out.push(session_sync(0, self.seq));
            self.seq = self.seq.saturating_add(1);
        }
        if self.registry != 0 && frame.id == self.registry && frame.opcode == 0 && self.capture == 0 {
            let names = session_strings(&frame.body);
            if names.iter().any(|name| name == "Audio/Source" || name == "Audio/Duplex" || name == "Stream/Output/Audio") {
                self.capture = self.alloc();
                let props = pod_struct(&[
                    pod_int(5),
                    pod_string("media.type"),
                    pod_string("Audio"),
                    pod_string("media.category"),
                    pod_string("Capture"),
                    pod_string("audio.rate"),
                    pod_string("16000"),
                    pod_string("audio.channels"),
                    pod_string("1"),
                    pod_string("audio.format"),
                    pod_string("S16"),
                ]);
                let body = pod_struct(&[
                    pod_string("client-node"),
                    pod_string("PipeWire:Interface:ClientNode"),
                    pod_int(CLIENT_NODE_VERSION),
                    props,
                    pod_int(self.capture),
                ]);
                out.push(SoundFrame { id: 0, opcode: CORE_CREATE_OBJECT, seq: self.seq, body, mem: Vec::new() });
                self.seq = self.seq.saturating_add(1);
                out.push(SoundFrame { id: self.capture, opcode: 4, seq: self.seq, body: pod_bool(true), mem: Vec::new() });
                self.seq = self.seq.saturating_add(1);
            }
        }
        if self.capture != 0 && frame.id == self.capture && frame.opcode == NODE_EVENT_SET_PARAM && session_has_rate(&frame.body) {
            self.saw_format = true;
        }
        if frame.mem.iter().any(|block| block.len() >= 2 && block.len() % 2 == 0) {
            self.held.extend(frame.mem.iter().cloned());
        }
        if self.capture != 0 && self.saw_format && (frame.id == self.capture && frame.opcode == NODE_EVENT_PORT_BUFFERS || frame.opcode == 6 || !self.held.is_empty()) {
            for block in self.held.drain(..) {
                if block.len() >= 2 && block.len() % 2 == 0 && self.samples.len() < 65536 {
                    let room = 65536 - self.samples.len();
                    self.samples.extend(block.into_iter().take(room));
                }
            }
            let mut at = 0usize;
            while at + 8 <= frame.body.len() && self.samples.len() < 65536 {
                let Some((size, kind, end)) = pod_header(&frame.body, at) else { break };
                if size > 1024 * 1024 || end > frame.body.len() {
                    break;
                }
                if kind == POD_BYTES && size >= 2 && size % 2 == 0 {
                    let room = 65536 - self.samples.len();
                    self.samples.extend(frame.body[at + 8..end].iter().take(room).copied());
                }
                let Some(next) = pod_step(at, size) else { break };
                at = next;
            }
        }
        Ok(out)
    }

    fn ready(&self) -> bool {
        self.saw_format && self.samples.len() >= 2 && self.samples.len() % 2 == 0
    }
}

/// Session sound service capture. The socket speaks the native session protocol;
/// samples are returned only after a capture buffer is negotiated.
#[cfg(target_os = "linux")]
struct SessionCapture {
    stream: std::os::unix::net::UnixStream,
    pending: Vec<u8>,
    buffered: Vec<u8>,
    incoming: Vec<i32>,
    nego: SessionNegotiator,
}

#[cfg(target_os = "linux")]
impl SessionCapture {
    fn open() -> Result<SessionCapture> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", host_fs::effective_uid())));
        let socket = runtime.join("pipewire-0");
        let stream = std::os::unix::net::UnixStream::connect(&socket).map_err(|error| format!("session sound socket: {error}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        stream.set_read_timeout(Some(std::time::Duration::from_millis(800))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let mut capture = SessionCapture { stream, pending: Vec::new(), buffered: Vec::new(), incoming: Vec::new(), nego: SessionNegotiator::new() };
        for frame in session_start() {
            capture.send(frame.id, frame.opcode, frame.seq, &frame.body)?;
        }
        let mut messages = 0u32;
        while !capture.nego.ready() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() || messages > 64 {
                return Err("the session sound service did not offer a 16 kHz mono capture buffer".into());
            }
            capture.stream.set_read_timeout(Some(left.min(std::time::Duration::from_millis(800)))).ok();
            capture.stream.set_write_timeout(Some(left)).ok();
            let frame = match capture.read_frame() {
                Ok(frame) => frame,
                Err(error) if error.contains("timed out") => continue,
                Err(error) => return Err(error),
            };
            messages += 1;
            for reply in capture.nego.push(&frame)? {
                capture.send(reply.id, reply.opcode, reply.seq, &reply.body)?;
            }
        }
        capture.pending = std::mem::take(&mut capture.nego.samples);
        Ok(capture)
    }

    fn read_frame(&mut self) -> Result<SoundFrame> {
        use std::os::fd::AsRawFd;
        while self.buffered.len() < 20 {
            self.pull()?;
        }
        let size = u32::from_le_bytes(self.buffered[8..12].try_into().unwrap()) as usize;
        let fds = u32::from_le_bytes(self.buffered[16..20].try_into().unwrap()) as usize;
        if size > 1024 * 1024 || fds > 16 {
            return Err("session sound message exceeds the memory budget".into());
        }
        while self.buffered.len() < 20 + size {
            self.pull()?;
        }
        let id = u32::from_le_bytes(self.buffered[0..4].try_into().unwrap());
        let opcode = u32::from_le_bytes(self.buffered[4..8].try_into().unwrap());
        let seq = i32::from_le_bytes(self.buffered[12..16].try_into().unwrap());
        let body = self.buffered[20..20 + size].to_vec();
        self.buffered.drain(..20 + size);
        Ok(SoundFrame { id, opcode, seq, body, mem: self.take_mem() })
    }

    fn pull(&mut self) -> Result<()> {
        use std::os::fd::AsRawFd;
        #[repr(C)]
        struct IoVec {
            base: *mut u8,
            len: usize,
        }
        #[repr(C)]
        struct MsgHdr {
            name: *mut u8,
            namelen: u32,
            pad_name: u32,
            iov: *mut IoVec,
            iovlen: usize,
            control: *mut u8,
            controllen: usize,
            flags: i32,
            pad_flags: i32,
        }
        #[repr(C)]
        struct CMsg {
            len: usize,
            level: i32,
            kind: i32,
        }
        let mut bytes = [0u8; 8192];
        let mut control = [0u8; 256];
        let mut iov = IoVec { base: bytes.as_mut_ptr(), len: bytes.len() };
        let mut header = MsgHdr {
            name: std::ptr::null_mut(),
            namelen: 0,
            pad_name: 0,
            iov: &mut iov,
            iovlen: 1,
            control: control.as_mut_ptr(),
            controllen: control.len(),
            flags: 0,
            pad_flags: 0,
        };
        unsafe extern "C" {
            fn recvmsg(fd: i32, header: *mut MsgHdr, flags: i32) -> isize;
        }
        let got = unsafe { recvmsg(self.stream.as_raw_fd(), &mut header, 0) };
        if got < 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) {
                return Err("session sound socket timed out".into());
            }
            return Err(format!("session sound socket: {error}"));
        }
        if got == 0 {
            return Err("session sound socket closed".into());
        }
        self.buffered.extend_from_slice(&bytes[..got as usize]);
        let mut at = 0usize;
        let limit = header.controllen.min(control.len());
        while at.saturating_add(std::mem::size_of::<CMsg>()) <= limit {
            let len = usize::from_le_bytes(control[at..at + std::mem::size_of::<usize>()].try_into().unwrap_or([0; std::mem::size_of::<usize>()]));
            let Some(end) = at.checked_add(len) else { break };
            if len < std::mem::size_of::<CMsg>() || end > limit {
                break;
            }
            let kind_at = at.saturating_add(std::mem::size_of::<usize>()).saturating_add(4);
            if kind_at.saturating_add(4) > limit {
                break;
            }
            let kind = i32::from_le_bytes(control[kind_at..kind_at + 4].try_into().unwrap_or([0; 4]));
            if kind == 1 {
                let Some(mut cursor) = at.checked_add(std::mem::size_of::<CMsg>()) else { break };
                while cursor.saturating_add(4) <= end && self.incoming.len() < 16 {
                    let fd = i32::from_le_bytes(control[cursor..cursor + 4].try_into().unwrap_or([255; 4]));
                    cursor += 4;
                    if fd >= 0 {
                        self.incoming.push(fd);
                    }
                }
            }
            let align = std::mem::size_of::<usize>();
            let Some(step) = len.checked_add(align - 1).map(|value| value & !(align - 1)) else { break };
            if step == 0 {
                break;
            }
            let Some(next) = at.checked_add(step) else { break };
            if next <= at {
                break;
            }
            at = next;
        }
        Ok(())
    }

    fn take_mem(&mut self) -> Vec<Vec<u8>> {
        unsafe extern "C" {
            fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
            fn close(fd: i32) -> i32;
        }
        let mut mem = Vec::new();
        for fd in self.incoming.drain(..) {
            let mut bytes = [0u8; 4096];
            let got = unsafe { read(fd, bytes.as_mut_ptr(), bytes.len()) };
            unsafe { close(fd); }
            if got > 1 {
                mem.push(bytes[..got as usize].to_vec());
            }
        }
        mem
    }

    fn send(&mut self, id: u32, opcode: u32, seq: i32, body: &[u8]) -> Result<()> {
        if body.len() > 1024 * 1024 {
            return Err("session sound message exceeds the memory budget".into());
        }
        let mut header = [0u8; 20];
        header[0..4].copy_from_slice(&id.to_le_bytes());
        header[4..8].copy_from_slice(&opcode.to_le_bytes());
        header[8..12].copy_from_slice(&(body.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&seq.to_le_bytes());
        self.stream.write_all(&header).and_then(|_| self.stream.write_all(body)).map_err(|error| format!("session sound socket: {error}"))
    }
}

#[cfg(target_os = "linux")]
impl Read for SessionCapture {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            match self.read_frame() {
                Ok(frame) => {
                    if let Ok(replies) = self.nego.push(&frame) {
                        for reply in replies {
                            let _ = self.send(reply.id, reply.opcode, reply.seq, &reply.body);
                        }
                    }
                    self.pending.append(&mut self.nego.samples);
                }
                Err(error) if error.contains("timed out") => {
                    return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "microphone waiting"));
                }
                Err(error) => return Err(std::io::Error::other(error)),
            }
        }
        if self.pending.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "microphone waiting"));
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

/// Published capture-buffer record: capacity, then the sample pointer, then the
/// filled size, then the user pointer. The user pointer is not sample bytes.
#[cfg(target_os = "macos")]
#[repr(C)]
struct QueueBuffer {
    capacity: u32,
    audio_data: *mut u8,
    byte_size: u32,
    user_data: *mut std::ffi::c_void,
    packet_description_capacity: u32,
    packet_descriptions: *mut std::ffi::c_void,
    packet_description_count: u32,
}

#[cfg(target_os = "macos")]
const _: () = {
    if std::mem::size_of::<usize>() == 8 {
        assert!(std::mem::offset_of!(QueueBuffer, audio_data) == 8);
        assert!(std::mem::offset_of!(QueueBuffer, byte_size) == 16);
        assert!(std::mem::offset_of!(QueueBuffer, user_data) == 24);
    }
    if std::mem::size_of::<usize>() == 4 {
        assert!(std::mem::offset_of!(QueueBuffer, audio_data) == 4);
        assert!(std::mem::offset_of!(QueueBuffer, byte_size) == 8);
        assert!(std::mem::offset_of!(QueueBuffer, user_data) == 12);
    }
};

#[cfg(target_os = "macos")]
struct QueueShare {
    pending: std::sync::Mutex<std::collections::VecDeque<u8>>,
    ready: std::sync::Condvar,
}

#[cfg(target_os = "macos")]
struct QueueInput {
    queue: usize,
    pending: std::sync::Arc<QueueShare>,
}

#[cfg(target_os = "macos")]
impl QueueInput {
    fn open() -> Result<Box<QueueInput>> {
        #[repr(C)]
        struct AudioFormat {
            rate: f64,
            kind: u32,
            flags: u32,
            bytes_per_packet: u32,
            frames_per_packet: u32,
            bytes_per_frame: u32,
            channels: u32,
            bits: u32,
            reserved: u32,
        }
        type Callback = unsafe extern "C" fn(*mut std::ffi::c_void, usize, *mut QueueBuffer, *const std::ffi::c_void, u32, *const std::ffi::c_void);
        #[link(name = "AudioToolbox", kind = "framework")]
        unsafe extern "C" {
            fn AudioQueueNewInput(format: *const AudioFormat, callback: Callback, user: *mut std::ffi::c_void, runloop: *mut std::ffi::c_void, mode: *const i8, flags: u32, queue: *mut usize) -> i32;
            fn AudioQueueAllocateBuffer(queue: usize, size: u32, buffer: *mut *mut QueueBuffer) -> i32;
            fn AudioQueueEnqueueBuffer(queue: usize, buffer: *mut QueueBuffer, packets: u32, desc: *const std::ffi::c_void) -> i32;
            fn AudioQueueStart(queue: usize, time: *const std::ffi::c_void) -> i32;
        }
        unsafe extern "C" fn capture(user: *mut std::ffi::c_void, queue: usize, buffer: *mut QueueBuffer, _time: *const std::ffi::c_void, _packets: u32, _desc: *const std::ffi::c_void) {
            if !buffer.is_null() {
                let size = (*buffer).byte_size as usize;
                let capacity = (*buffer).capacity as usize;
                let samples = (*buffer).audio_data;
                if !user.is_null() && !samples.is_null() && size <= capacity {
                    let share = &*(user as *const QueueShare);
                    let bytes = std::slice::from_raw_parts(samples, size);
                    if let Ok(mut pending) = share.pending.lock() {
                        if pending.len() < 65536 {
                            let room = 65536 - pending.len();
                            pending.extend(bytes.iter().take(room).copied());
                        }
                        share.ready.notify_one();
                    }
                }
                AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null());
            }
        }
        let format = AudioFormat {
            rate: 16000.0,
            kind: u32::from_be_bytes(*b"lpcm"),
            flags: 4 | 8,
            bytes_per_packet: 2,
            frames_per_packet: 1,
            bytes_per_frame: 2,
            channels: 1,
            bits: 16,
            reserved: 0,
        };
        let pending = std::sync::Arc::new(QueueShare {
            pending: std::sync::Mutex::new(std::collections::VecDeque::new()),
            ready: std::sync::Condvar::new(),
        });
        let mut queue = 0usize;
        let status = unsafe { AudioQueueNewInput(&format, capture, std::sync::Arc::as_ptr(&pending) as *mut std::ffi::c_void, std::ptr::null_mut(), std::ptr::null(), 0, &mut queue) };
        if status != 0 || queue == 0 {
            return Err(format!("the system audio queue could not be opened ({status})"));
        }
        let mut buffers = Vec::new();
        for _ in 0..3 {
            let mut buffer = std::ptr::null_mut();
            let allocated = unsafe { AudioQueueAllocateBuffer(queue, 3200, &mut buffer) };
            if allocated != 0 || buffer.is_null() {
                return Err(format!("the system audio queue could not be opened ({allocated})"));
            }
            let queued = unsafe { AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null()) };
            if queued != 0 {
                return Err(format!("the system audio queue could not be opened ({queued})"));
            }
            buffers.push(buffer as usize);
        }
        let started = unsafe { AudioQueueStart(queue, std::ptr::null()) };
        if started != 0 {
            return Err(format!("the system audio queue could not be started ({started})"));
        }
        let _ = buffers;
        Ok(Box::new(QueueInput { queue, pending }))
    }
}

#[cfg(target_os = "macos")]
impl Drop for QueueInput {
    fn drop(&mut self) {
        #[link(name = "AudioToolbox", kind = "framework")]
        unsafe extern "C" {
            fn AudioQueueStop(queue: usize, immediate: u8) -> i32;
            fn AudioQueueDispose(queue: usize, immediate: u8) -> i32;
        }
        unsafe {
            AudioQueueStop(self.queue, 1);
            AudioQueueDispose(self.queue, 1);
        }
    }
}

#[cfg(target_os = "macos")]
impl Read for QueueInput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut pending = self.pending.pending.lock().map_err(|_| std::io::Error::other("microphone queue"))?;
        if pending.is_empty() {
            let (guard, _) = self.pending.ready.wait_timeout(pending, std::time::Duration::from_millis(200)).map_err(|_| std::io::Error::other("microphone queue"))?;
            pending = guard;
        }
        if pending.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "microphone waiting"));
        }
        let n = pending.len().min(buf.len());
        for slot in &mut buf[..n] {
            *slot = pending.pop_front().unwrap_or(0);
        }
        let _ = self.queue;
        Ok(n)
    }
}

/// System speaker for returned speech. The queue callback releases each buffer after it plays.
#[cfg(target_os = "macos")]
struct QueueOutput {
    queue: usize,
    started: bool,
}

#[cfg(target_os = "macos")]
impl QueueOutput {
    fn open(rate: u32) -> Result<Box<QueueOutput>> {
        #[repr(C)]
        struct AudioFormat {
            rate: f64,
            kind: u32,
            flags: u32,
            bytes_per_packet: u32,
            frames_per_packet: u32,
            bytes_per_frame: u32,
            channels: u32,
            bits: u32,
            reserved: u32,
        }
        type Callback = unsafe extern "C" fn(*mut std::ffi::c_void, usize, *mut QueueBuffer);
        #[link(name = "AudioToolbox", kind = "framework")]
        unsafe extern "C" {
            fn AudioQueueNewOutput(format: *const AudioFormat, callback: Callback, user: *mut std::ffi::c_void, runloop: *mut std::ffi::c_void, mode: *const i8, flags: u32, queue: *mut usize) -> i32;
        }
        unsafe extern "C" fn played(_user: *mut std::ffi::c_void, queue: usize, buffer: *mut QueueBuffer) {
            #[link(name = "AudioToolbox", kind = "framework")]
            unsafe extern "C" {
                fn AudioQueueFreeBuffer(queue: usize, buffer: *mut QueueBuffer) -> i32;
            }
            if !buffer.is_null() {
                AudioQueueFreeBuffer(queue, buffer);
            }
        }
        let format = AudioFormat {
            rate: rate as f64,
            kind: u32::from_be_bytes(*b"lpcm"),
            flags: 4 | 8,
            bytes_per_packet: 2,
            frames_per_packet: 1,
            bytes_per_frame: 2,
            channels: 1,
            bits: 16,
            reserved: 0,
        };
        let mut queue = 0usize;
        let status = unsafe { AudioQueueNewOutput(&format, played, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null(), 0, &mut queue) };
        if status != 0 || queue == 0 {
            return Err(format!("the system speaker could not be opened ({status})"));
        }
        Ok(Box::new(QueueOutput { queue, started: false }))
    }

    fn write(&mut self, pcm: &[u8]) -> Result<()> {
        #[link(name = "AudioToolbox", kind = "framework")]
        unsafe extern "C" {
            fn AudioQueueAllocateBuffer(queue: usize, size: u32, buffer: *mut *mut QueueBuffer) -> i32;
            fn AudioQueueEnqueueBuffer(queue: usize, buffer: *mut QueueBuffer, packets: u32, desc: *const std::ffi::c_void) -> i32;
            fn AudioQueueStart(queue: usize, time: *const std::ffi::c_void) -> i32;
            fn AudioQueueFreeBuffer(queue: usize, buffer: *mut QueueBuffer) -> i32;
        }
        if pcm.len() < 2 || pcm.len() % 2 != 0 {
            return Ok(());
        }
        let mut buffer = std::ptr::null_mut();
        let allocated = unsafe { AudioQueueAllocateBuffer(self.queue, pcm.len() as u32, &mut buffer) };
        if allocated != 0 || buffer.is_null() {
            return Err(format!("the system speaker could not be opened ({allocated})"));
        }
        unsafe {
            let dest = std::slice::from_raw_parts_mut((*buffer).audio_data, pcm.len());
            dest.copy_from_slice(pcm);
            (*buffer).byte_size = pcm.len() as u32;
            let queued = AudioQueueEnqueueBuffer(self.queue, buffer, 0, std::ptr::null());
            if queued != 0 {
                AudioQueueFreeBuffer(self.queue, buffer);
                return Err(format!("the system speaker could not be started ({queued})"));
            }
            if !self.started {
                let started = AudioQueueStart(self.queue, std::ptr::null());
                if started != 0 {
                    return Err(format!("the system speaker could not be started ({started})"));
                }
                self.started = true;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for QueueOutput {
    fn drop(&mut self) {
        #[link(name = "AudioToolbox", kind = "framework")]
        unsafe extern "C" {
            fn AudioQueueStop(queue: usize, immediate: u8) -> i32;
            fn AudioQueueDispose(queue: usize, immediate: u8) -> i32;
        }
        unsafe {
            AudioQueueStop(self.queue, 1);
            AudioQueueDispose(self.queue, 1);
        }
    }
}

/// System wave speaker. Buffers stay owned here so a write can queue without waiting for the previous one to finish.
#[cfg(windows)]
struct WaveOutput {
    handle: usize,
    buffers: Vec<Vec<u8>>,
    headers: Vec<WaveHdr>,
    busy: Vec<bool>,
}

#[cfg(windows)]
impl WaveOutput {
    fn open(rate: u32) -> Result<Box<WaveOutput>> {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveOutGetNumDevs() -> u32;
            fn waveOutOpen(handle: *mut usize, device: u32, format: *const WaveFormat, callback: usize, instance: usize, flags: u32) -> u32;
            fn waveOutPrepareHeader(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
        }
        #[repr(C)]
        struct WaveFormat {
            format: u16,
            channels: u16,
            rate: u32,
            average: u32,
            align: u16,
            bits: u16,
            size: u16,
        }
        if unsafe { waveOutGetNumDevs() } == 0 {
            return Err("no speaker is available on this host".into());
        }
        let format = WaveFormat {
            format: 1,
            channels: 1,
            rate,
            average: rate.saturating_mul(2),
            align: 2,
            bits: 16,
            size: 0,
        };
        let mut handle = 0usize;
        let status = unsafe { waveOutOpen(&mut handle, u32::MAX, &format, 0, 0, 0x00010000) };
        if status != 0 || handle == 0 {
            return Err(format!("the speaker could not be opened ({status})"));
        }
        let mut output = Box::new(WaveOutput {
            handle,
            buffers: (0..8).map(|_| vec![0u8; 131072]).collect(),
            headers: (0..8).map(|_| WaveHdr {
                data: std::ptr::null_mut(),
                length: 131072,
                recorded: 0,
                user: 0,
                flags: 0,
                loops: 0,
                next: std::ptr::null_mut(),
                reserved: 0,
            }).collect(),
            busy: vec![false; 8],
        });
        let pointers: Vec<*mut u8> = output.buffers.iter_mut().map(|buffer| buffer.as_mut_ptr()).collect();
        for (index, data) in pointers.into_iter().enumerate() {
            output.headers[index].data = data;
            output.headers[index].length = output.buffers[index].len() as u32;
        }
        let prepared = unsafe {
            let mut failed = 0u32;
            for header in &mut output.headers {
                let header = header as *mut WaveHdr;
                let status = waveOutPrepareHeader(output.handle, header, std::mem::size_of::<WaveHdr>() as u32);
                if status != 0 {
                    failed = status;
                    break;
                }
            }
            failed
        };
        if prepared != 0 {
            return Err(format!("the speaker could not be started ({prepared})"));
        }
        Ok(output)
    }

    fn write(&mut self, pcm: &[u8]) -> Result<()> {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveOutWrite(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
        }
        let mut offset = 0usize;
        while offset + 1 < pcm.len() {
            let mut slot = None;
            for _ in 0..5 {
                for index in 0..self.busy.len() {
                    if self.busy[index] {
                        let flags = self.headers[index].flags;
                        if flags & 0x00000001 != 0 && flags & 0x00000010 == 0 {
                            self.busy[index] = false;
                        }
                    }
                }
                slot = self.busy.iter().position(|busy| !*busy);
                if slot.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let Some(slot) = slot else {
                // Earlier speech is still queued. Keep the microphone moving.
                return Ok(());
            };
            let room = self.buffers[slot].len() & !1;
            let n = (pcm.len() - offset).min(room) & !1;
            if n < 2 {
                break;
            }
            self.buffers[slot][..n].copy_from_slice(&pcm[offset..offset + n]);
            self.headers[slot].length = n as u32;
            self.headers[slot].recorded = 0;
            let status = unsafe { waveOutWrite(self.handle, &mut self.headers[slot], std::mem::size_of::<WaveHdr>() as u32) };
            if status != 0 {
                return Err(format!("the speaker could not be started ({status})"));
            }
            self.busy[slot] = true;
            offset += n;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WaveOutput {
    fn drop(&mut self) {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn waveOutReset(handle: usize) -> u32;
            fn waveOutUnprepareHeader(handle: usize, header: *mut WaveHdr, size: u32) -> u32;
            fn waveOutClose(handle: usize) -> u32;
        }
        unsafe {
            waveOutReset(self.handle);
            for header in &mut self.headers {
                waveOutUnprepareHeader(self.handle, header as *mut WaveHdr, std::mem::size_of::<WaveHdr>() as u32);
            }
            waveOutClose(self.handle);
        }
    }
}

#[derive(Debug)]
enum CaptureDone {
    Utterance(String),
    SpeechStopped,
}

trait SpeechOut {
    fn play(&mut self, rate: u32, pcm: &[u8]) -> Result<()>;
}

struct LiveSpeaker {
    rate: u32,
    #[cfg(windows)]
    output: Option<Box<WaveOutput>>,
    #[cfg(target_os = "linux")]
    output: Option<KernelPlayback>,
    #[cfg(target_os = "macos")]
    output: Option<Box<QueueOutput>>,
}

impl LiveSpeaker {
    fn new() -> LiveSpeaker {
        LiveSpeaker {
            rate: 0,
            #[cfg(windows)]
            output: None,
            #[cfg(target_os = "linux")]
            output: None,
            #[cfg(target_os = "macos")]
            output: None,
        }
    }
}

impl SpeechOut for LiveSpeaker {
    fn play(&mut self, rate: u32, pcm: &[u8]) -> Result<()> {
        if pcm.len() < 2 {
            return Ok(());
        }
        if self.rate != rate {
            #[cfg(windows)]
            {
                self.output = None;
            }
            #[cfg(target_os = "linux")]
            {
                self.output = None;
            }
            #[cfg(target_os = "macos")]
            {
                self.output = None;
            }
            self.rate = rate;
        }
        #[cfg(windows)]
        {
            if self.output.is_none() {
                self.output = Some(WaveOutput::open(rate)?);
            }
            return self.output.as_mut().expect("speaker").write(pcm);
        }
        #[cfg(target_os = "linux")]
        {
            if self.output.is_none() {
                self.output = Some(KernelPlayback::open(rate)?);
            }
            return self.output.as_mut().expect("speaker").write(pcm);
        }
        #[cfg(target_os = "macos")]
        {
            if self.output.is_none() {
                self.output = Some(QueueOutput::open(rate)?);
            }
            return self.output.as_mut().expect("speaker").write(pcm);
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (rate, pcm);
            Err("no speaker is available on this host".into())
        }
    }
}

/// playback24 is the session rate. playback is the narrower copy and is used only when the wide buffer is absent.
fn take_playback(value: &Json) -> Option<(u32, Vec<u8>)> {
    let wide = text(value, "playback24");
    let narrow = text(value, "playback");
    let (encoded, rate) = if !wide.is_empty() {
        let rate = number(value, "speech_rate");
        (wide, if (8_000..=96_000).contains(&rate) { rate as u32 } else { 24_000 })
    } else if !narrow.is_empty() {
        let rate = number(value, "playback_rate");
        (narrow, if (8_000..=96_000).contains(&rate) { rate as u32 } else { 16_000 })
    } else {
        return None;
    };
    let pcm = network::unbase64(&encoded).ok()?;
    if pcm.len() < 2 || pcm.len() % 2 != 0 || pcm.len() > 256 * 1024 {
        return None;
    }
    Some((rate, pcm))
}

/// Utterance capture still ends on the lease or on ready. Speech keeps the microphone open and plays each returned buffer.
fn pull_microphone(frame: usize, deadline: std::time::Instant, speech: bool, recorder: &mut Recorder, feed: &mut dyn FnMut(&[u8]) -> Result<Json>, player: &mut dyn SpeechOut) -> Result<CaptureDone> {
    let mut speech = speech;
    let fed_before = CAPTURED_FRAMES.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        if !speech && std::time::Instant::now() >= deadline {
            return Err("the microphone lease expired before an utterance completed".into());
        }
        let read_deadline = if speech { std::time::Instant::now() + std::time::Duration::from_secs(2) } else { deadline };
        let bytes = recorder.fill(frame, read_deadline)?;
        if bytes.len() < 2 || bytes.len() % 2 != 0 {
            return Err(format!(
                "the microphone source ended after {} frames without an utterance",
                CAPTURED_FRAMES.load(std::sync::atomic::Ordering::Relaxed) - fed_before
            ));
        }
        CAPTURED_FRAMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let value = feed(&bytes)?;
        if speech || boolean(&value, "speech") {
            speech = true;
            if let Some((rate, pcm)) = take_playback(&value) {
                player.play(rate, &pcm)?;
            }
            if boolean(&value, "stopped") {
                return Ok(CaptureDone::SpeechStopped);
            }
            continue;
        }
        if boolean(&value, "ready") {
            return Ok(CaptureDone::Utterance(text(&value, "receipt")));
        }
    }
}

fn microphone(effect: &Json, state: &mut Json, root: &str) -> Result<CaptureDone> {
    let ticket = text(effect, "voice_audio_ticket");
    let session = text(effect, "voice_session");
    let frame = number(effect, "frame_bytes").clamp(2, 640) as usize;
    let lease = number(effect, "voice_lease_ms");
    let speech = boolean(effect, "speech");
    let opening = core_event(
        state,
        root,
        "voice_audio_start",
        &obj(vec![("voice_audio_ticket", s(&ticket)), ("voice_session", s(&session))]),
    )?;
    *state = opening.get("state")?.clone();
    let mut recorder = Recorder::open()?;
    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(if lease > 0 { lease as u64 } else { SILENCE_MS as u64 });
    let mut player = LiveSpeaker::new();
    pull_microphone(frame, deadline, speech, &mut recorder, &mut |bytes| {
        let answer = parse(&envelope(&obj(vec![
            ("op", s("voice_audio_feed")),
            ("voice_audio_ticket", s(&ticket)),
            ("voice_session", s(&session)),
            ("data", s(&network::b64(&bytes))),
        ])
        .string()))?;
        if let Ok(error) = answer.get("error") {
            return Err(error.text().unwrap_or("the core refused the microphone frame").to_string());
        }
        Ok(answer.get("value")?.clone())
    }, &mut player)
}

/// The core keeps operation ownership in state and names it on the effect, so the
/// callback replays the same tokens instead of claiming a fresh operation.
fn callback_inputs(effect: &Json, state: &Json) -> Json {
    let purpose = text(effect, "purpose");
    let mut inputs = obj(vec![("purpose", s(&purpose))]);
    for key in ["connection_index","model_list_default"] {
        if get(effect,key)!=&Null {put(&mut inputs,key,get(effect,key).clone());}
    }
    for key in TICKETS {
        if get(effect, key) != &Null {
            put(&mut inputs, key, get(effect, key).clone());
        }
    }
    if purpose == "model" && get(state, "model_expected") != &Null {
        put(&mut inputs, "model_ticket", get(state, "model_expected").clone());
    }
    let drive = get(state, "drive_expected");
    if drive != &Null && get(drive, "purpose").text().unwrap_or("") == purpose && get(&inputs, "drive_ticket") == &Null {
        put(&mut inputs, "drive_ticket", get(drive, "ticket").clone());
    }
    inputs
}

/// Desktop events already have typed inputs and use the same application entry
/// point as transport callers, without encoding history on every progress tick.
fn conversation_workspace_root(state: &Json, root: &str) -> String {
    if !host_fs::is_windows_system_directory(root) {
        return root.to_string();
    }
    for key in ["approval_root", "phone_uri"] {
        let candidate = text(state, key);
        if candidate.is_empty() || host_fs::is_windows_system_directory(&candidate) {
            continue;
        }
        if std::path::Path::new(&candidate).is_dir() {
            return candidate;
        }
    }
    root.to_string()
}

fn core_event(state: &Json, root: &str, action: &str, inputs: &Json) -> Result<Json> {
    let root = conversation_workspace_root(state, root);
    application::event(&obj(vec![
        ("state", state.clone()),
        ("action", s(action)),
        ("inputs", inputs.clone()),
        ("root", s(&root)),
    ]))
}

/// Stop the loopback gateway when the process leaves `run`, including the window and MCP paths.
struct GatewayOnExit;
impl Drop for GatewayOnExit {
    fn drop(&mut self) {
        gateway_stop();
        task_host::stop();
    }
}

struct GatewaySockets {
    next: std::sync::atomic::AtomicU64,
    open: std::sync::Mutex<Vec<(u64, TcpStream)>>,
}

struct GatewaySocketGuard {
    sockets: std::sync::Arc<GatewaySockets>,
    id: u64,
}

impl Drop for GatewaySocketGuard {
    fn drop(&mut self) {
        let mut open = match self.sockets.open.lock() {
            Ok(open) => open,
            Err(poisoned) => poisoned.into_inner(),
        };
        open.retain(|(id, _)| *id != self.id);
    }
}

impl GatewaySocketGuard {
    fn track(sockets: &std::sync::Arc<GatewaySockets>, stream: &TcpStream) -> Option<Self> {
        let copy = stream.try_clone().ok()?;
        let id = sockets.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut open = match sockets.open.lock() {
            Ok(open) => open,
            Err(poisoned) => poisoned.into_inner(),
        };
        open.push((id, copy));
        Some(Self { sockets: sockets.clone(), id })
    }
}

struct GatewaySlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl Drop for GatewaySlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

struct GatewayService {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    config: Json,
    listen: String,
    port: u16,
    sockets: std::sync::Arc<GatewaySockets>,
}

type ServiceSlot = std::sync::Mutex<Option<GatewayService>>;
static GATEWAY: ServiceSlot = std::sync::Mutex::new(None);

fn gateway_lock(slot: &'static ServiceSlot) -> std::sync::MutexGuard<'static, Option<GatewayService>> {
    match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn publish_gateway(state: &mut Json, reply: &mut Json, status: &str, replace_notice: bool) {
    put(state, "gateway_status", s(status));
    if !replace_notice {
        return;
    }
    let failed = status != "Stopped" && !status.starts_with("Listening on ");
    put(state, "notice", s(status));
    put(state, "notice_error", Bool(failed));
    if let Obj(fields) = reply {
        if let Some(ui) = fields.get_mut("ui") {
            put(ui, "status", s(status));
            if failed {
                put(ui, "visible_status", s(status));
            }
        }
    }
}

fn capture_remaining_ms(effect: &Json) -> i64 {
    let remaining = number(effect, "remaining_ms");
    if (1..=120_000).contains(&remaining) {
        return remaining;
    }
    let timeout = number(effect, "timeout_ms");
    if (1..=120_000).contains(&timeout) {
        return timeout;
    }
    120_000
}

fn write_gateway_http(stream: &mut TcpStream, value: &Json) -> Result<()> {
    let text = match value {
        Str(text) => text.as_str(),
        _ => field(value, "reply")?,
    };
    stream.set_write_timeout(Some(std::time::Duration::from_secs(15))).map_err(|error| error.to_string())?;
    stream.write_all(text.as_bytes()).map_err(|_| "HTTP peer disconnected".to_string())?;
    stream.flush().map_err(|_| "HTTP peer disconnected".to_string())?;
    Ok(())
}

fn gateway_failure_response(stream: &mut TcpStream, request: bool, message: &str) {
    let failure = gateway::failure(&obj(vec![
        ("request", Bool(request)),
        ("message", s(message)),
    ]));
    if let Ok(body) = failure {
        let _ = write_gateway_http(stream, &body);
    }
}

fn gateway_busy(stream: &mut TcpStream) {
    let body = obj(vec![("error", s("Local connections are busy"))]).string();
    let message = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.write_all(message.as_bytes());
}

/// Header and body reads keep a short socket timeout. A2A handling runs only
/// after those timeouts are cleared, because a blocking observation may take 35 seconds.
fn gateway_exchange(mut stream: TcpStream, config: &Json) {
    if let Err(error) = gateway_exchange_routed(&mut stream, config) {
        gateway_failure_response(&mut stream, error.0, error.1);
    }
}

fn gateway_exchange_routed(stream: &mut TcpStream, config: &Json) -> std::result::Result<(), (bool, &'static str)> {
    stream.set_nonblocking(false).map_err(|_| (true, "Invalid gateway request framing or format."))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(15))).map_err(|_| (true, "Invalid gateway request framing or format."))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut bytes = Vec::with_capacity(1024);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 16384 || std::time::Instant::now() >= deadline {
            return Err((true, "Invalid gateway request framing or format."));
        }
        let mut byte = [0];
        if stream.read_exact(&mut byte).is_err() || !byte[0].is_ascii() {
            return Err((true, "Invalid gateway request framing or format."));
        }
        bytes.push(byte[0]);
    }
    let header = String::from_utf8(bytes).map_err(|_| (true, "Invalid gateway request framing or format."))?;
    if application::task_link::address(&text(config,"listen")).is_ok() {
        return task_host::exchange(stream,config,&header).map_err(|_|(true,"Invalid linked task request"));
    }
    let admission = gateway::preflight(&obj(vec![("header", s(&header)), ("config", config.clone())]))
        .map_err(|_| (true, "Invalid gateway request framing or format."))?;
    if get(&admission, "reply") != &Null {
        write_gateway_http(stream, &admission).map_err(|_| (true, "Invalid gateway request framing or format."))?;
        return Ok(());
    }
    let size = match get(&admission, "size") {
        Num(size) => size.parse::<usize>().map_err(|_| (true, "Invalid gateway request framing or format."))?,
        _ => return Err((true, "Invalid gateway request framing or format.")),
    };
    let interim = text(&admission, "interim");
    if !interim.is_empty() {
        stream.set_write_timeout(Some(std::time::Duration::from_secs(15))).map_err(|_| (true, "Invalid gateway request framing or format."))?;
        stream.write_all(interim.as_bytes()).and_then(|_| stream.flush()).map_err(|_| (true, "Invalid gateway request framing or format."))?;
    }
    let mut body_bytes = vec![0; size];
    let mut offset = 0;
    while offset < size {
        if std::time::Instant::now() >= deadline {
            return Err((true, "Invalid gateway request framing or format."));
        }
        let read = stream.read(&mut body_bytes[offset..]).map_err(|_| (true, "Invalid gateway request framing or format."))?;
        if read == 0 {
            return Err((true, "Invalid gateway request framing or format."));
        }
        offset += read;
    }
    let body = String::from_utf8(body_bytes).map_err(|_| (true, "Invalid gateway request framing or format."))?;
    // Processing can outlast the header deadline. Leave the socket blocking with no read timeout.
    stream.set_read_timeout(None).ok();
    stream.set_write_timeout(None).ok();
    let routed = gateway::incoming(&obj(vec![("config", config.clone()), ("header", s(&header)), ("body", s(&body))]))
        .map_err(|_| (true, "Invalid gateway request framing or format."))?;
    if get(&routed, "reply") != &Null {
        write_gateway_http(stream, &routed).map_err(|_| (false, "Gateway upstream request failed. Check server configuration."))?;
        return Ok(());
    }
    if get(&routed, "upstream") == &Null {
        return Err((true, "Invalid gateway request framing or format."));
    }
    let mut upstream = get(&routed, "upstream").clone();
    if number(&upstream, "limit") == 0 {
        let limit = number(config, "limit");
        if limit > 0 {
            put(&mut upstream, "limit", Num(limit.to_string()));
        }
    }
    let response = match exchange(&upstream, &mut |_| {}) {
        Ok(response) => response,
        Err(_) => return Err((false, "Gateway upstream request failed. Check server configuration.")),
    };
    let outgoing = gateway::outgoing(&obj(vec![
        ("protocol", get(&routed, "protocol").clone()),
        ("model", get(&routed, "model").clone()),
        ("data", s(&network::b64(&response))),
    ])).map_err(|_| (false, "Gateway upstream request failed. Check server configuration."))?;
    write_gateway_http(stream, &outgoing).map_err(|_| (false, "Gateway upstream request failed. Check server configuration."))?;
    Ok(())
}

fn gateway_listen(
    listener: TcpListener,
    config: Json,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    sockets: std::sync::Arc<GatewaySockets>,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let linked=application::task_link::address(&text(&config,"listen")).ok();
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if let Some(ip)=linked {
                    let Ok(source)=application::task_link::address(&peer.ip().to_string()) else {continue;};
                    if source.is_private()!=ip.is_private(){continue;}
                }
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                if active.try_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |count| {
                    if count < 8 { Some(count + 1) } else { None }
                }).is_err() {
                    let mut stream = stream;
                    gateway_busy(&mut stream);
                    continue;
                }
                let slot = GatewaySlot(active.clone());
                let config = config.clone();
                let sockets = sockets.clone();
                let fallback = stream.try_clone().ok();
                if std::thread::Builder::new().name("gateway-http".into()).spawn(move || {
                    let _slot = slot;
                    let _tracked = GatewaySocketGuard::track(&sockets, &stream);
                    gateway_exchange(stream, &config);
                }).is_err() {
                    if let Some(mut stream) = fallback {
                        gateway_busy(&mut stream);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock || error.kind() == std::io::ErrorKind::Interrupted => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    if linked.is_none() { let _ = a2a::close(&config); }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while active.load(std::sync::atomic::Ordering::SeqCst) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn gateway_start(config: &Json) -> String {
    start_service(config,&GATEWAY)
}

fn start_service(config:&Json, slot:&'static ServiceSlot)->String {
    let listen = text(config, "listen");
    let port = number(config, "port");
    let ip = if std::ptr::eq(slot,&GATEWAY) {
        match listen.as_str() {
            "127.0.0.1"=>std::net::Ipv4Addr::LOCALHOST,
            "0.0.0.0"=>std::net::Ipv4Addr::UNSPECIFIED,
            _=>return "Listen on 127.0.0.1 or 0.0.0.0".into()
        }
    } else {
        match application::task_link::address(&listen) {
            Ok(ip)=>ip,
            Err(error)=>return error
        }
    };
    if !(1024..=65535).contains(&port) {
        return "Port must be between 1024 and 65535".into();
    }
    let mut guard = gateway_lock(slot);
    if let Some(service) = guard.as_ref() {
        if service.thread.as_ref().is_some_and(|thread| !thread.is_finished()) {
            return "Already listening; stop before changing configuration".into();
        }
    }
    if guard.is_some() {
        drop(guard);
        stop_service(slot);
        guard = gateway_lock(slot);
    }
    let address=std::net::SocketAddr::from((ip,port as u16));
    let listener = match TcpListener::bind(address) {
        Ok(listener) => listener,
        Err(error) => return format!("Gateway stopped: {error}"),
    };
    if let Err(error) = listener.set_nonblocking(true) {
        return format!("Gateway stopped: {error}");
    }
    let bound = match listener.local_addr() {
        Ok(address) => address.port(),
        Err(error) => return format!("Gateway stopped: {error}"),
    };
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sockets = std::sync::Arc::new(GatewaySockets {
        next: std::sync::atomic::AtomicU64::new(1),
        open: std::sync::Mutex::new(Vec::new()),
    });
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop_thread = stop.clone();
    let sockets_thread = sockets.clone();
    let config_thread = config.clone();
    let thread = match std::thread::Builder::new().name("gateway-listen".into()).spawn(move || {
        gateway_listen(listener, config_thread, stop_thread, sockets_thread, active);
    }) {
        Ok(thread) => thread,
        Err(error) => return format!("Gateway stopped: {error}"),
    };
    *guard = Some(GatewayService {
        stop,
        thread: Some(thread),
        config: config.clone(),
        listen: listen.clone(),
        port: bound,
        sockets,
    });
    format!("Listening on {listen}:{bound}")
}

fn gateway_stop() -> String {
    stop_service(&GATEWAY)
}

fn stop_service(slot:&'static ServiceSlot)->String {
    let mut guard = gateway_lock(slot);
    let Some(mut service) = guard.take() else {
        return "Stopped".into();
    };
    service.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    {
        let open = match service.sockets.open.lock() {
            Ok(open) => open,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (_, stream) in open.iter() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
    let wake = if service.listen == "0.0.0.0" { "127.0.0.1" } else { service.listen.as_str() };
    if std::ptr::eq(slot,&GATEWAY) {let _ = TcpStream::connect((wake, service.port));}
    let thread = service.thread.take();
    drop(guard);
    if let Some(thread) = thread {
        let _ = thread.join();
    }
    if std::ptr::eq(slot,&GATEWAY) {let _ = a2a::close(&service.config);}
    "Stopped".into()
}


static LOCAL_STEERS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());
static INFLIGHT_LOCAL_STEERS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn push_local_steer(chat_id: &str, text: &str) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut queue) = LOCAL_STEERS.lock() {
        queue.push((chat_id.to_string(), trimmed.to_string()));
    }
}

pub(crate) fn pending_local_steers(chat_id: &str) -> Vec<String> {
    LOCAL_STEERS
        .lock()
        .map(|queue| {
            queue
                .iter()
                .filter(|(id, _)| id.is_empty() || id == chat_id)
                .map(|(_, msg)| msg.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn take_local_steers(chat_id: &str) -> Vec<String> {
    let Ok(mut queue) = LOCAL_STEERS.lock() else { return Vec::new() };
    let mut taken = Vec::new();
    let mut kept = Vec::new();
    let mut inflight = Vec::new();
    for (id, msg) in queue.drain(..) {
        if id.is_empty() || id == chat_id {
            inflight.push((id, msg.clone()));
            taken.push(msg);
        } else {
            kept.push((id, msg));
        }
    }
    *queue = kept;
    if !inflight.is_empty() {
        if let Ok(mut saved) = INFLIGHT_LOCAL_STEERS.lock() {
            saved.extend(inflight);
        }
    }
    taken
}

pub(crate) fn commit_inflight_local_steers() {
    if let Ok(mut saved) = INFLIGHT_LOCAL_STEERS.lock() {
        saved.clear();
    }
}

pub(crate) fn restore_inflight_local_steers() {
    let restored = INFLIGHT_LOCAL_STEERS
        .lock()
        .map(|mut saved| std::mem::take(&mut *saved))
        .unwrap_or_default();
    if restored.is_empty() {
        return;
    }
    if let Ok(mut queue) = LOCAL_STEERS.lock() {
        let mut combined = restored;
        combined.append(&mut *queue);
        *queue = combined;
    }
}

pub(crate) fn clear_local_steers() {
    if let Ok(mut queue) = LOCAL_STEERS.lock() {
        queue.clear();
    }
    if let Ok(mut saved) = INFLIGHT_LOCAL_STEERS.lock() {
        saved.clear();
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
pub(crate) fn append_pending_local_steers(ui: &mut Json, chat_id: &str) {
    let pending = pending_local_steers(chat_id);
    if pending.is_empty() {
        return;
    }
    let mut messages = match get(ui, "messages") {
        Arr(values) => values.clone(),
        _ => Vec::new(),
    };
    for msg in pending {
        messages.push(obj(vec![
            ("role", s("user")),
            ("speaker", s("You · Queued steer")),
            ("content", s(&msg)),
            ("queued_steer", Bool(true)),
        ]));
    }
    put(ui, "messages", Arr(messages));
}

/// Ensures abnormal worker termination (including panics or early unwinds)
/// always delivers a terminal error and clears busy state on desktop hosts.
#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
pub(crate) struct WorkerExitGuard<F: FnOnce(String)> {
    completed: bool,
    on_abort: Option<F>,
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
impl<F: FnOnce(String)> WorkerExitGuard<F> {
    pub(crate) fn new(on_abort: F) -> Self {
        Self { completed: false, on_abort: Some(on_abort) }
    }

    pub(crate) fn mark_completed(&mut self) {
        self.completed = true;
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
impl<F: FnOnce(String)> Drop for WorkerExitGuard<F> {
    fn drop(&mut self) {
        if !self.completed {
            restore_inflight_local_steers();
            if let Some(on_abort) = self.on_abort.take() {
                on_abort("Background operation terminated unexpectedly.".into());
            }
        }
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
pub(crate) fn execute_worker_result<T>(
    work: impl FnOnce() -> Result<T> + std::panic::UnwindSafe,
) -> Result<T> {
    match std::panic::catch_unwind(work) {
        Ok(res) => res,
        Err(payload) => {
            restore_inflight_local_steers();
            let detail = if let Some(msg) = payload.downcast_ref::<&str>() {
                (*msg).to_string()
            } else if let Some(msg) = payload.downcast_ref::<String>() {
                msg.clone()
            } else {
                "unexpected panic".to_string()
            };
            Err(format!("Background operation failed unexpectedly: {detail}"))
        }
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
const BUSY_VIEW_KEYS: &[&str] = &[
    "page",
    "dialog",
    "workspace_stack",
    "update_status",
    "link_suggestion",
    "link_device_new",
    "branch_index",
    "branch_source",
    "monitor_window",
    "monitor_model",
    "monitor_request",
    "server_monitor_panel",
    "appearance_preview",
    "chat_target",
    "harness_section",
    "mcp_tool_offset",
];

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
const BUSY_LIVE_UI_KEYS: &[&str] = &[
    "messages",
    "visible_status",
    "status",
    "detail",
    "config_status",
    "compact_status",
    "local_rate",
    "telemetry",
    "busy",
    "pending",
    "service_artifacts",
    "voice_status",
    "capture_active",
    "auto_compact_active",
    "compacted_count",
];

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
fn is_busy_view_action(name: &str) -> bool {
    matches!(
        name,
        "chat" | "history" | "workspace" | "settings" | "config" | "agent_settings"
            | "link_home" | "link_share" | "link_codes" | "link_devices" | "link_add"
            | "back" | "close" | "navigation" | "status" | "configuration" | "diagnostics"
            | "server_monitor" | "chat_models" | "storage_settings" | "instruction_settings"
            | "connections" | "connection_choose" | "connection_current" | "connection_tools"
            | "connection_oauth" | "connection_builtin" | "services" | "observability"
            | "capabilities" | "web_browser" | "appearance" | "permissions"
            | "resources_edit" | "instructions" | "investigation_preferences"
            | "default_main_agent" | "agents" | "routing" | "skills" | "tools"
            | "mcp_client_menu" | "mcp_client_connections" | "service_connections"
            | "web_settings" | "approval_rules"
            | "workspace_projects" | "workspace_storage" | "workspace_setup"
            | "workspace_permissions" | "workspace_locations" | "phone_locations"
            | "network_locations" | "document_providers" | "workspace_programs"
            | "workspace_research" | "workspace_snapshots" | "workspace_files"
            | "phone_access" | "apps_view"
    ) || name.starts_with("branch:")
        || name.starts_with("monitor:")
        || name.starts_with("server_monitor_panel:")
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
fn sync_live_ui_fields(target: &mut Json, source: &Json) {
    for key in BUSY_LIVE_UI_KEYS {
        let value = get(source, key);
        if value != &Null || *key == "voice_status" {
            put(target, key, value.clone());
        }
    }
    let modal = get(target, "modal");
    if text(modal, "title") == "Operation status" {
        let live_status = text(target, "status");
        if !live_status.is_empty() {
            let mut next_modal = modal.clone();
            if let Arr(mut fields) = get(&next_modal, "fields").clone() {
                for field in &mut fields {
                    if text(field, "key") == "notice" {
                        put(field, "value", s(&live_status));
                    }
                }
                put(&mut next_modal, "fields", Arr(fields));
                put(target, "modal", next_modal);
            }
        }
    }
}

/// Tracks view-only sidebar and modal navigation while a worker thread owns a
/// busy turn, keeping background streaming updates alive without yanking the
/// user back to Chat.
#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
#[derive(Default)]
pub(crate) struct BusyNav {
    overlay: Vec<(&'static str, Json)>,
    worker_ui: Option<Json>,
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl")), test))]
impl BusyNav {
    pub(crate) fn reset(&mut self) {
        self.overlay.clear();
        self.worker_ui = None;
    }

    pub(crate) fn apply_action(
        &mut self,
        base_state: &Json,
        current_ui: &Json,
        root: &str,
        action: &str,
        mut inputs: Json,
    ) -> Result<Option<Json>> {
        let (name, extra) = match action.split_once('#') {
            Some((name, extra)) => (name, extra),
            None => (action, ""),
        };
        if !is_busy_view_action(name) && !application::is_busy_safe_navigation(name) {
            return Ok(None);
        }
        if inputs == Null {
            inputs = obj(vec![]);
        }
        for pair in extra.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                put(
                    &mut inputs,
                    key,
                    if value.parse::<i64>().is_ok() { Num(value.to_string()) } else { s(value) },
                );
            }
        }
        if matches!(name, "settings" | "config") {
            put(&mut inputs, "release_update_status", s(&desktop_update::status()));
        }
        if name == "link_share" {
            put(&mut inputs, "link_suggestion", s(&task_host::suggest()));
        }
        let mut trial = base_state.clone();
        for (key, value) in &self.overlay {
            put(&mut trial, key, value.clone());
        }
        put(&mut trial, "busy", Bool(true));
        let reply = core_event(&trial, root, name, &inputs)?;
        if get(&reply, "effect") != &Null {
            return Ok(None);
        }
        let next_state = get(&reply, "state");
        let mut next_ui = get(&reply, "ui").clone();
        let at_chat = text(next_state, "page") == "chat"
            && get(next_state, "dialog") == &Null
            && matches!(get(next_state, "workspace_stack"), Null | Arr(_))
            && match get(next_state, "workspace_stack") {
                Arr(stack) => stack.is_empty(),
                _ => true,
            };
        if at_chat {
            self.overlay.clear();
            if let Some(live) = self.worker_ui.clone() {
                if text(&live, "page") == "chat" && get(&live, "modal") == &Null {
                    next_ui = live;
                } else {
                    sync_live_ui_fields(&mut next_ui, &live);
                }
            }
            append_pending_local_steers(&mut next_ui, &text(base_state, "active"));
            return Ok(Some(next_ui));
        }
        self.overlay.clear();
        for &key in BUSY_VIEW_KEYS {
            self.overlay.push((key, get(next_state, key).clone()));
        }
        let live_source = self.worker_ui.as_ref().unwrap_or(current_ui);
        sync_live_ui_fields(&mut next_ui, live_source);
        Ok(Some(next_ui))
    }

    pub(crate) fn merge_shown(&mut self, worker_ui: Json, current_ui: &Json, chat_id: &str) -> Json {
        self.worker_ui = Some(worker_ui.clone());
        if self.overlay.is_empty() {
            let mut ui = worker_ui;
            append_pending_local_steers(&mut ui, chat_id);
            return ui;
        }
        let mut merged = current_ui.clone();
        sync_live_ui_fields(&mut merged, &worker_ui);
        merged
    }

    pub(crate) fn reconcile_finished(&mut self, finished_state: &mut Json, finished_ui: &mut Json) {
        let overlay = std::mem::take(&mut self.overlay);
        self.worker_ui = None;
        if overlay.is_empty() || get(finished_ui, "modal") != &Null || get(finished_state, "dialog") != &Null {
            return;
        }
        for (key, value) in overlay {
            put(finished_state, key, value);
        }
        *finished_ui = application::ui(finished_state);
    }
}

/// Drive one user action to rest, executing each effect the core returns.
fn advance(state: &mut Json, root: &str, action: &str, inputs: Json) -> Result<Json> {
    advance_shown(state, root, action, inputs, &mut |_| {})
}

/// The same, showing every surface the core renders on the way: the turn as it
/// is sent, and the reply as it arrives.
fn advance_shown(state: &mut Json, root: &str, action: &str, inputs: Json, shown: &mut dyn FnMut(&Json)) -> Result<Json> {
    commit_inflight_local_steers();
    let mut result=if action=="__linked" {
        task_host::session::run(state,root,inputs,shown)
    }else{
        advance_inner(state,root,action,inputs,shown)
    };
    while action != "cancel"
        && result.is_ok()
        && !boolean(state, "notice_error")
        && !boolean(state, "busy")
        && get(state, "task_run") == &Null
        && get(state, "pending") == &Null
        && !application::is_paused(state)
    {
        let mut saved_draft = text(state, "draft");
        let active_id = text(state, "active");
        let local_steers = take_local_steers(&active_id);
        if !local_steers.is_empty() {
            // A local steer was typed and submitted from the live composer, so any
            // draft still sitting in state predates the steer and must not resurrect.
            saved_draft.clear();
            for steer in local_steers {
                let _ = application::queue_steer(state, &steer);
            }
        }
        let next_msg = application::take_queued_steers_for_followup(state).ok().flatten();
        let Some(msg) = next_msg else {
            if !saved_draft.is_empty() { put(state, "draft", s(&saved_draft)); }
            break;
        };
        let saved_distinct = !saved_draft.trim().is_empty() && saved_draft.trim() != msg.trim();
        result = advance_inner(state, root, "send", obj(vec![("draft", s(&msg))]), shown);
        if result.is_ok() && boolean(state, "notice_error") && !boolean(state, "busy") {
            let mut combined = msg;
            if saved_distinct {
                combined.push('\n');
                combined.push_str(saved_draft.trim());
            }
            put(state, "draft", s(&combined));
            if let Ok(ui) = &mut result { *ui = application::ui(state); }
        } else if saved_distinct {
            put(state, "draft", s(&saved_draft));
            if let Ok(ui) = &mut result { put(ui, "draft", s(&saved_draft)); }
        }
    }
    if result.is_ok() && boolean(state, "notice_error") && !boolean(state, "busy") {
        let active_id = text(state, "active");
        let mut undelivered = take_local_steers(&active_id);
        if let Ok(Some(queued)) = application::take_queued_steers_for_followup(state) {
            if !queued.trim().is_empty() {
                undelivered.insert(0, queued);
            }
        }
        if !undelivered.is_empty() {
            let existing = text(state, "draft");
            let mut combined = undelivered.join("\n");
            if !existing.trim().is_empty() && existing.trim() != combined.trim() {
                combined.push('\n');
                combined.push_str(existing.trim());
            }
            put(state, "draft", s(&combined));
            if let Ok(ui) = &mut result {
                *ui = application::ui(state);
            }
        }
    }
    if get(state,"task_host")!=&Null{
        while result.is_ok(){
            task_host::session::collect(state);
            let msg=text(state,"linked_instructions");
            if msg.is_empty() || get(state,"pending")!=&Null || get(state,"task_run")!=&Null || boolean(state,"busy"){break;}
            put(state,"linked_instructions",Null);
            let draft=text(state,"draft");
            result=advance_inner(state,root,"send",obj(vec![("draft",s(&msg))]),shown);
            if !draft.is_empty(){
                put(state,"draft",s(&draft));
                if let Ok(ui)=&mut result{put(ui,"draft",s(&draft));}
            }
        }
        if let Ok(ui)=&result{task_host::session::publish(state,ui);}
    }
    if result.is_err() {
        restore_inflight_local_steers();
    }
    result
}

fn active_progress_marker(state: &Json) -> (i64, i64, usize, usize) {
    let active = text(state, "active");
    let messages = get(state, "chats")
        .array()
        .ok()
        .and_then(|chats| chats.iter().find(|c| text(c, "id") == active))
        .and_then(|c| c.get("messages").ok())
        .and_then(|m| m.array().ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let trail = get(get(state, "task_run"), "tool_trail")
        .array()
        .ok()
        .map(|m| m.len())
        .unwrap_or(0);
    (
        number(state, "steps"),
        number(state, "tool_progress_seq"),
        messages,
        trail,
    )
}

fn advance_inner(state: &mut Json, root:&str, action:&str, inputs:Json, shown:&mut dyn FnMut(&Json))->Result<Json>{
    let base_root = root;
    let mut action = action.to_string();
    let mut inputs = inputs;
    // stdio and other hosts without a native picker can name the file the
    // Attach action should read. The picker path is unchanged when a window is showing.
    let attach_path = if action == "phone_file" { text(&inputs, "path") } else { String::new() };
    if matches!(action.as_str(),"settings"|"config"){
        if inputs==Null{inputs=obj(vec![]);}
        if let Obj(fields)=&mut inputs{fields.insert("release_update_status".into(),s(&desktop_update::status()));}
    }
    if action=="link_share" {
        if inputs==Null {inputs=obj(vec![]);}
        put(&mut inputs,"link_suggestion",s(&task_host::suggest()));
    }
    let mut task=task_host::Task::default();
    let mut provider_bytes = None::<Vec<u8>>;
    const MAX_TOTAL_EFFECT_HOPS: usize = 4096;
    let mut no_progress_hops: usize = 0;
    let mut total_hops: usize = 0;
    let mut last_progress = active_progress_marker(state);
    while no_progress_hops < EFFECT_HOPS && total_hops < MAX_TOTAL_EFFECT_HOPS {
        no_progress_hops += 1;
        total_hops += 1;
        let workspace_root = conversation_workspace_root(state, base_root);
        let root = workspace_root.as_str();
        if action!="cancel" && !task.ready() {
            provider_bytes=None;
            action="cancel".into();
            inputs=obj(vec![]);
        }
        if action == "cancel" {
            clear_local_steers();
        } else if action != "failure" {
            let active_id = text(state, "active");
            for steer in take_local_steers(&active_id) {
                let _ = application::queue_steer(state, &steer);
            }
        }
        if get(state,"task_host")!=&Null {
            task_host::session::collect(state);
            if action=="cancel"{put(state,"linked_instructions",Null);}
        }
        let mut reply = if let Some(bytes) = provider_bytes.take() {
            application::provider_completion(state, root, std::mem::replace(&mut inputs, Null), &bytes)?
        } else if let Some(with_key) = state_key_inputs(&action, &inputs)? {
            core_event(state, root, &action, &with_key)?
        } else {
            core_event(state, root, &action, &inputs)?
        };
        let Obj(fields) = &mut reply else { return Err("Invalid application reply".into()); };
        *state = fields.remove("state").ok_or("Missing state")?;
        let current_progress = active_progress_marker(state);
        if current_progress != last_progress {
            last_progress = current_progress;
            no_progress_hops = 0;
        }
        let effect = fields.remove("effect").ok_or("Missing effect")?;
        if action=="toggle_auto_updates" {
            desktop_update::enabled(boolean(state,"auto_updates"));
        }
        if effect == Null {
            // Connection submenus and editable model choices come from the
            // shared core UI, exactly as on Android. Preserve their presentation
            // and field kinds for window::arrange rather than rebuilding menus.
            return fields.remove("ui").ok_or_else(|| "Missing ui".into());
        }
        if let Ok(ui_val) = reply.get("ui") {
            let notice = text(ui_val, "visible_status");
            if text(&effect, "kind") == "network"
                && text(&effect, "purpose") == "model"
                && (notice.contains("Retrying attempt ")
                    || notice.contains("Retrying the same schedule tier"))
            {
                let mut display = ui_val.clone();
                put(&mut display, "provider_retry", s(&notice));
                shown(&display);
            } else {
                shown(ui_val);
            }
        }
        if get(state,"task_host")!=&Null {task_host::session::publish(state,reply.get("ui")?);}
        if action!="cancel" && !task.step(state,&effect) {
            action="cancel".into();
            inputs=obj(vec![]);
            continue;
        }
        match text(&effect, "kind").as_str() {
            "commit_permit" => {
                return Ok(application::linked_ui(state));
            }
            "link_apply" => {
                task_host::apply(state);
                action="link_applied".into();
                inputs=obj(vec![]);
            }
            "rc_file_pick" if picker() => match choose_file("Choose file to upload to host", Files::Attachment) {
                Ok(Some(path)) => match std::fs::metadata(&path).map_err(|e| format!("Could not read file: {e}")) {
                    Ok(_) => {
                        let name = Path::new(&path)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "upload.bin".into());
                        action = "rc_pick_result".into();
                        inputs = obj(vec![
                            ("cmd", get(&effect, "cmd").clone()),
                            ("key", get(&effect, "key").clone()),
                            ("name", s(&name)),
                            ("path", s(&path)),
                        ]);
                    }
                    Err(error) => {
                        action = "failure".into();
                        inputs = obj(vec![("error", s(&error))]);
                    }
                },
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![("error", s(&error))]);
                }
            },
            "remote_download_ready" => {
                let name = text(&effect, "name");
                let bytes = network::unbase64(&text(&effect, "data_base64")).unwrap_or_default();
                if picker() {
                    if let Ok(Some(dest)) = save_file("Save file from remote host", &name) {
                        let _ = std::fs::write(&dest, &bytes);
                    }
                }
                return Ok(reply.get("ui")?.clone());
            }
            "remote_notify" => {
                return Ok(reply.get("ui")?.clone());
            }
            "network" => {
                if text(&effect, "purpose") == "web_tool" && !text(&effect, "save_to").is_empty() {
                    let started = std::time::Instant::now();
                    let target_root = conversation_workspace_root(state, root);
                    let (next, callback) = match download_web_to_workspace(&effect, &target_root) {
                        Ok(WebFileTransfer::RedirectHead(raw)) => {
                            let mut callback = callback_inputs(&effect, state);
                            put(&mut callback, "data", Str(network::b64(&raw)));
                            ("network_result", callback)
                        }
                        Ok(WebFileTransfer::Saved {
                            saved_path,
                            bytes,
                            sha256,
                            status,
                            content_type,
                        }) => {
                            let mut callback = callback_inputs(&effect, state);
                            put(&mut callback, "download_saved", Bool(true));
                            put(&mut callback, "saved_path", s(&saved_path));
                            put(&mut callback, "saved_bytes", Num(bytes.to_string()));
                            put(&mut callback, "saved_sha256", s(&sha256));
                            put(&mut callback, "http_status", Num(status.to_string()));
                            put(&mut callback, "content_type", s(&content_type));
                            ("network_result", callback)
                        }
                        Err(error) if error.message == CANCELLED => {
                            set_cancel_flag(false);
                            ("cancel", obj(vec![("elapsed_ms", Num(started.elapsed().as_millis().to_string()))]))
                        }
                        Err(error) => {
                            let mut callback = callback_inputs(&effect, state);
                            put(&mut callback, "error", Str(error.message));
                            put(&mut callback, "sent", Bool(error.sent));
                            ("failure", callback)
                        }
                    };
                    action = next.into();
                    inputs = callback;
                    continue;
                }
                let ticket = text(&effect, "model_ticket");
                let started = std::time::Instant::now();
                let mut task_text = None;
                let mut partial_reasoning = None;
                let outcome = exchange(&effect, &mut |update| {
                    if ticket.is_empty() {
                        return;
                    }
                    let mut progress = obj(vec![("model_ticket", s(&ticket))]);
                    match update {
                        ExchangeProgress::TaskText(said) => {
                            task_text = Some(s(said));
                            return;
                        }
                        ExchangeProgress::PartialReasoning(notes) => {
                            if !notes.is_empty() {
                                partial_reasoning = Some(Str(notes));
                            }
                            return;
                        }
                        ExchangeProgress::Preview(said, elapsed) => {
                            put(&mut progress, "stream_text", s(said));
                            put(&mut progress, "elapsed_ms", Num(elapsed.to_string()));
                        }
                        ExchangeProgress::Status(note) => {
                            put(&mut progress, "status_note", s(&note));
                        }
                        ExchangeProgress::Retry { failed, limit, delay, idle, stall_timeout } => {
                            task_text = None;
                            partial_reasoning = None;
                            let delay = if delay < Duration::from_secs(1) {
                                format!("{} ms", delay.as_millis())
                            } else {
                                format!("{} seconds", delay.as_secs())
                            };
                            let text_msg = if idle {
                                format!(
                                    "Model stream stalled after {} without model output (attempt {failed} of {limit}). Retrying once in {delay}.",
                                    format_duration_brief(stall_timeout),
                                )
                            } else {
                                format!("Provider attempt {failed} of {limit} failed. Retrying in {delay}.")
                            };
                            put(&mut progress, "retrying", s(&text_msg));
                        }
                    }
                    if let Ok(reply) = core_event(state, root, "model_progress", &progress) {
                        if let (Ok(next), Ok(ui)) = (reply.get("state"), reply.get("ui")) {
                            *state = next.clone();
                            task_host::session::publish_progress(state, ui);
                            if let Ok(retry) = progress.get("retrying") {
                                let mut display = ui.clone();
                                put(&mut display, "provider_retry", retry.clone());
                                shown(&display);
                            } else {
                                shown(ui);
                            }
                        }
                    }
                });
                let (next, callback) = match outcome {
                    Ok(response) => {
                        let mut callback = callback_inputs(&effect, state);
                        if let Some(task_text) = task_text { put(&mut callback, "desktop_task_text", task_text); }
                        if let Some(notes) = partial_reasoning { put(&mut callback, "partial_reasoning", notes); }
                        if text(&effect, "purpose") == "model" && boolean(&effect, "stream") {
                            provider_bytes = Some(response);
                        } else {
                            put(&mut callback, "data", Str(network::b64(&response)));
                        }
                        ("network_result", callback)
                    }
                    Err(error) if error.message == CANCELLED => {
                        set_cancel_flag(false);
                        ("cancel", obj(vec![("elapsed_ms", Num(started.elapsed().as_millis().to_string()))]))
                    }
                    Err(error) => {
                        let mut callback = callback_inputs(&effect, state);
                        put(&mut callback, "error", Str(error.message));
                        put(&mut callback, "sent", Bool(error.sent));
                        if let Some(notes) = error.partial_reasoning {
                            if !notes.is_empty() {
                                put(&mut callback, "partial_reasoning", Str(notes));
                            }
                        }
                        if error.received_bytes > 0 {
                            put(&mut callback, "received_bytes", Num(error.received_bytes.to_string()));
                        }
                        if let Some(RetryDelay::After(delay))=error.retry {put(&mut callback,"retry_after_seconds",Num(delay.as_secs().to_string()));}
                        if error.attempts > 0 {
                            put(&mut callback, "provider_attempts", Num(error.attempts.to_string()));
                        }
                        ("failure", callback)
                    }
                };
                action = next.into();
                inputs = callback;
            }
            "tool" => {
                let tool_name = text(&effect, "tool");
                let output = if tool_name == workspace_command::TOOL {
                    let mut request = effect.clone();
                    put(&mut request, "root", s(root));
                    EXECUTED_TOOLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let output = application::shell_tool(&request, transport_cancelled);
                    if transport_cancelled() {
                        set_cancel_flag(false);
                        action = "cancel".into();
                        inputs = Null;
                        continue;
                    }
                    output
                } else if matches!(tool_name.as_str(), "script_check" | "script_run") {
                    let mut request = effect.clone();
                    put(&mut request, "root", s(root));
                    EXECUTED_TOOLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let output = application::script_tool(&request, transport_cancelled);
                    if transport_cancelled() {
                        set_cancel_flag(false);
                        action = "cancel".into();
                        inputs = Null;
                        continue;
                    }
                    output
                } else if tool_name.starts_with("phone_") {
                    device_folder_tool(&effect, root).map(|listed| s(&listed))
                } else {
                    let mut request = effect.clone();
                    put(&mut request, "op", s("tool"));
                    put(&mut request, "root", s(root));
                    EXECUTED_TOOLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let answer = parse(&envelope(&request.string()))?;
                    match answer.get("error") {
                        Ok(error) => Err(error.text().unwrap_or("the tool failed").to_string()),
                        Err(_) => Ok(answer.get("value")?.clone()),
                    }
                };
                let mut callback = obj(vec![(
                    "purpose",
                    if get(&effect, "purpose") == &Null { s("local_tool") } else { get(&effect, "purpose").clone() },
                )]);
                for key in ["tool_ticket", "tool_binding", "editor", "editor_dialog"] {
                    if get(&effect, key) != &Null {
                        put(&mut callback, key, get(&effect, key).clone());
                    }
                }
                let expected = get(state, "operation_expected");
                if get(&effect, "tool_ticket") == &Null && expected != &Null {
                    put(&mut callback, "tool_ticket", get(expected, "ticket").clone());
                }
                match output {
                    Ok(value) => {
                        put(&mut callback, "output", value);
                        action = "tool_result".into();
                    }
                    Err(error) => {
                        put(&mut callback, "error", s(&error));
                        action = "failure".into();
                    }
                }
                inputs = callback;
            }
            "media_playback_stop" if boolean(&effect, "voice_only") => {
                // The speech speaker is closed when the microphone loop returns.
                return Ok(reply.get("ui")?.clone());
            }
            "voice_listen" => {
                // An utterance returns the receipt the core minted. Speech stays open,
                // plays each returned buffer, and ends only when that session stops.
                match microphone(&effect, state, root) {
                    Ok(CaptureDone::Utterance(receipt)) => {
                        action = "voice_audio_result".into();
                        inputs = obj(vec![
                            ("voice_audio_ticket", get(&effect, "voice_audio_ticket").clone()),
                            ("voice_session", get(&effect, "voice_session").clone()),
                            ("receipt", s(&receipt)),
                        ]);
                    }
                    Ok(CaptureDone::SpeechStopped) => {
                        action = "voice_session_stop".into();
                        inputs = obj(vec![]);
                    }
                    Err(error) if boolean(&effect, "speech") && error == CANCELLED => {
                        action = "voice_session_stop".into();
                        inputs = obj(vec![]);
                    }
                    Err(error) => {
                        action = "voice_audio_failure".into();
                        inputs = obj(vec![
                            ("voice_audio_ticket", get(&effect, "voice_audio_ticket").clone()),
                            ("voice_session", get(&effect, "voice_session").clone()),
                            ("error", s(&error)),
                        ]);
                    }
                }
            }
            "cancel" => {
                // The request was dropped the moment the person cancelled; all
                // that is left is to stop the core's own tool runner.
                discard_media_recording();
                let _ = core_call(obj(vec![("op", s("cancel_tool"))]));
                return Ok(reply.get("ui")?.clone());
            }
            "document" if !attach_path.is_empty() => {
                let (next, callback) = attachment_from_path(root, get(&effect, "document_ticket"), &attach_path);
                action = next.into();
                inputs = callback;
            }
            "document" if picker() => {
                let (next, callback) = attachment(root, get(&effect, "document_ticket"));
                action = next.into();
                inputs = callback;
            }
            "conversation_document" if picker() => match choose_file("Import conversation backup", Files::Backup).and_then(|chosen| chosen.map(|path| read_text(&path, u64::MAX)).transpose()) {
                Ok(Some(content)) => {
                    action = "conversation_review".into();
                    inputs = obj(vec![("content", s(&content))]);
                }
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![("error", s(&error))]);
                }
            },
            // One sealed connection document. The core opens it with the state
            // key, checks every profile it carries and merges what is missing.
            "connection_document" if picker() => match choose_file("Import connection configuration", Files::Backup).and_then(|chosen| chosen.map(|path| read_path_limited(Path::new(&path), host_byte_budget())).transpose()) {
                Ok(Some(bytes)) => {
                    action = "connection_import_result".into();
                    inputs = obj(vec![("document", s(&network::b64(&bytes)))]);
                }
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![("error", s(&error))]);
                }
            },
            // One project ZIP. archive_accept later emits archive_import with no bytes,
            // so the zip stays here until that effect, or until archive_clear.
            "document_zip" if picker() => {
                clear_import();
                match choose_zip() {
                    Ok(Some(path)) => match read_limited(&path, u64::MAX) {
                        Ok(bytes) => match archive::preview(&obj(vec![("archive", s(&network::b64(&bytes)))])) {
                            Ok(previewed) => {
                                keep_import(bytes);
                                action = "archive_review".into();
                                inputs = obj(vec![
                                    ("names", get(&previewed, "names").clone()),
                                    ("bytes", get(&previewed, "bytes").clone()),
                                ]);
                            }
                            Err(error) => {
                                action = "failure".into();
                                inputs = obj(vec![("error", s(&error))]);
                            }
                        },
                        Err(error) => {
                            action = "failure".into();
                            inputs = obj(vec![("error", s(&error))]);
                        }
                    },
                    Ok(None) => return Ok(reply.get("ui")?.clone()),
                    Err(error) => {
                        action = "failure".into();
                        inputs = obj(vec![("error", s(&error))]);
                    }
                }
            },
            "document_export" => {
                // The snapshot is sealed to disk first, so choosing where it
                // goes can be cancelled or retried without losing it.
                let ticket = get(&effect, "ticket").clone();
                let content = text(&effect, "content");
                match export_stage(&effect, content.as_bytes()) {
                    Ok(()) => {
                        action = "export_staged".into();
                        inputs = obj(vec![("ticket", ticket), ("bytes", Num(content.len().to_string()))]);
                    }
                    Err(error) => {
                        action = "export_stage_failed".into();
                        inputs = obj(vec![("ticket", ticket), ("error", s(&error))]);
                    }
                }
            }
            "export_picker" => {
                let ticket = get(&effect, "ticket").clone();
                if application::task_link::REMOTE_COMMAND.with(|flag| flag.get()) {
                    let staged = (|| -> Result<PathBuf> {
                        let (name, bytes) = export_load(&text(&effect, "ticket"))?;
                        let (store, _) = export_store()?;
                        let dir = store.parent().unwrap_or(store.as_path()).join("remote-exports");
                        std::fs::create_dir_all(&dir).map_err(|error| format!("Could not stage remote export: {error}"))?;
                        let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
                        let path = dir.join(if safe.is_empty() { "export.bin".to_string() } else { safe });
                        std::fs::write(&path, &bytes).map_err(|error| format!("Could not write remote export: {error}"))?;
                        Ok(path)
                    })();
                    match staged {
                        Ok(path) => {
                            let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                            let canon_str = canon.to_string_lossy().into_owned();
                            put(state, "remote_export_file", s(&canon_str));
                            put(state, "remote_export_delivery", s(&canon_str));
                            let owner = text(state, "remote_command_device");
                            let _ = std::fs::write(format!("{canon_str}.owner"), owner);
                            put(state, "notice", s(&format!("Export staged for remote download at {}", path.display())));
                            action = "export_done".into();
                            inputs = obj(vec![("ticket", ticket.clone())]);
                        }
                        Err(error) => {
                            action = "export_failed".into();
                            inputs = obj(vec![("ticket", ticket), ("error", s(&error))]);
                        }
                    }
                    continue;
                }
                let written = (|| -> Result<()> {
                    let (name, bytes) = export_load(&text(&effect, "ticket"))?;
                    let path = save_file("Save export", &name)?.ok_or_else(|| "Destination selection cancelled".to_string())?;
                    let reply = core_event(state, root, "export_started", &obj(vec![("ticket", ticket.clone())]))?;
                    *state = reply.get("state")?.clone();
                    shown(reply.get("ui")?);
                    let pending = get(state, "export_pending");
                    if text(pending, "phase") != "writing" || get(pending, "ticket") != &ticket {
                        return Err("The export changed before it was written; no bytes were written".into());
                    }
                    std::fs::write(&path, &bytes).map_err(|error| format!("The file could not be written: {error}"))?;
                    match read_path_limited(Path::new(&path), bytes.len() as u64) {
                        Ok(found) if found == bytes => {}
                        _ => return Err("Document readback differs from requested bytes".into()),
                    }
                    export_clear(&text(&effect, "ticket"))
                })();
                match written {
                    Ok(()) => {
                        action = "export_done".into();
                        inputs = obj(vec![("ticket", ticket)]);
                    }
                    Err(error) => {
                        action = "export_failed".into();
                        inputs = obj(vec![("ticket", ticket), ("error", s(&error))]);
                    }
                }
            }
            "export_discard" => {
                let ticket = get(&effect, "ticket").clone();
                match export_clear(&text(&effect, "ticket")) {
                    Ok(()) => {
                        action = "export_discarded".into();
                        inputs = obj(vec![("ticket", ticket)]);
                    }
                    Err(error) => {
                        action = "export_failed".into();
                        inputs = obj(vec![("ticket", ticket), ("error", s(&error))]);
                    }
                }
            }
            // A desktop export is written in one step, so nothing is in flight
            // to stop by the time a cancellation is asked for.
            "export_cancel" => return Ok(reply.get("ui")?.clone()),
            "wallpaper_picker" if picker() => match choose_file("Choose a wallpaper image", Files::Picture) {
                Ok(Some(path)) => {
                    action = "wallpaper_result".into();
                    inputs = obj(vec![("uri", s(&format!("file:///{}", path.replace('\\', "/"))))]);
                }
                // Nothing chosen: the settings dialog simply stays as it was.
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![("error", s(&error))]);
                }
            },
            "parallel" => {
                let requests = match effect.get("requests") {
                    Ok(Arr(items)) => items.clone(),
                    _ => Vec::new(),
                };
                if requests.is_empty() || requests.len() > 8 {
                    action = "parallel_result".into();
                    inputs = obj(vec![
                        ("purpose", s("parallel")),
                        ("consult", get(&effect, "consult").clone()),
                        ("results", Arr(vec![obj(vec![("ok", Bool(false)), ("error", s("Parallel request was empty or too large"))])])),
                    ]);
                } else {
                    let mut pending: Vec<(usize, Json)> = requests.into_iter().enumerate().collect();
                    let mut results = vec![Null; pending.len()];
                    let mut cancelled = false;
                    while !pending.is_empty() && !cancelled {
                        let mut wave = Vec::new();
                        let mut rest = Vec::new();
                        let mut used = std::collections::BTreeMap::<i64, i64>::new();
                        for (index, request) in pending.drain(..) {
                            let lane = number(&request, "lane");
                            let limit = number(&request, "lane_limit").max(1);
                            let count = used.entry(lane).or_insert(0);
                            if *count < limit {
                                *count += 1;
                                wave.push((index, request));
                            } else {
                                rest.push((index, request));
                            }
                        }
                        pending = rest;
                        if wave.is_empty() {
                            break;
                        }
                        let mut handles = Vec::new();
                        for (index, request) in wave {
                            handles.push((index, std::thread::spawn(move || {
                                exchange(&request, &mut |update| {
                                    if let ExchangeProgress::Retry { failed, limit, delay, idle, stall_timeout } = update {
                                        let wait = if delay < Duration::from_secs(1) {
                                            format!("{} ms", delay.as_millis())
                                        } else {
                                            format!("{} seconds", delay.as_secs())
                                        };
                                        if idle {
                                            eprintln!("[rllm parallel lane {index}] Model stream stalled after {} without model output (attempt {failed} of {limit}). Retrying once in {wait}.", format_duration_brief(stall_timeout));
                                        } else {
                                            eprintln!("[rllm parallel lane {index}] Provider attempt {failed} of {limit} failed. Retrying in {wait}.");
                                        }
                                    }
                                })
                            })));
                        }
                        for (index, handle) in handles {
                            match handle.join() {
                                Ok(Ok(bytes)) => {
                                    results[index] = obj(vec![("ok", Bool(true)), ("data", s(&network::b64(&bytes)))]);
                                }
                                Ok(Err(error)) => {
                                    let mut result=obj(vec![("ok", Bool(false)), ("error", s(&error.message)), ("sent",Bool(error.sent))]);if let Some(RetryDelay::After(delay))=error.retry{put(&mut result,"retry_after_seconds",Num(delay.as_secs().to_string()));}results[index]=result;
                                }
                                Err(_) => {
                                    results[index] = obj(vec![("ok", Bool(false)), ("error", s("The request did not finish")), ("sent",Bool(true))]);
                                }
                            }
                        }
                        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
                            set_cancel_flag(false);
                            cancelled = true;
                        }
                    }
                    if cancelled {
                        action = "cancel".into();
                        inputs = obj(vec![("elapsed_ms", Num("0".into()))]);
                    } else {
                        action = "parallel_result".into();
                        inputs = obj(vec![
                            ("purpose", s("parallel")),
                            ("consult", get(&effect, "consult").clone()),
                            ("results", Arr(results)),
                        ]);
                    }
                }
            }
            "device_elevation" => {
                action = "device_elevation_result".into();
                inputs = obj(vec![("notice", s(&request_administrator()))]);
            }
            // A Windows folder is a directory write. A content:// tree stays on the Android provider.
            "archive_drive" => match workspace_archive(&effect, root) {
                Ok(callback) => {
                    action = "archive_built".into();
                    inputs = callback;
                }
                Err(error) => {
                    action = "artifact_failed".into();
                    inputs = obj(vec![("ticket", get(&effect, "ticket").clone()), ("error", s(&error))]);
                }
            },
            "phone_revision" => match phone_revision(&effect) {
                Ok(callback) => {
                    action = "phone_revision_result".into();
                    inputs = callback;
                }
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![
                        ("purpose", s("phone_revision")),
                        ("ticket", get(&effect, "ticket").clone()),
                        ("phase", get(&effect, "phase").clone()),
                        ("error", s(&error)),
                    ]);
                }
            },
            "artifact_file" => match artifact_file_result(&effect, root) {
                Ok(callback) => {
                    action = "artifact_built".into();
                    inputs = callback;
                }
                Err(error) => {
                    action = "artifact_failed".into();
                    inputs = obj(vec![("ticket", get(&effect, "ticket").clone()), ("error", s(&error))]);
                }
            },
            "archive" => match project_export_archive(&effect, state, root, shown) {
                Ok((next, callback)) => {
                    action = next;
                    inputs = callback;
                }
                Err(error) => {
                    action = "export_stage_failed".into();
                    inputs = obj(vec![("ticket", get(&effect, "ticket").clone()), ("error", s(&error))]);
                }
            },
            "project_phone" => match windows_project_phone(&effect, root) {
                Some(Ok(callback)) => {
                    action = "project_phone_result".into();
                    inputs = callback;
                }
                Some(Err(error)) => {
                    action = "failure".into();
                    inputs = project_failure(&effect, &error);
                }
                None => {
                    action = "failure".into();
                    inputs = unavailable_effect(&effect);
                }
            },
            "project_clear" => {
                if windows_project_clear(state) {
                    action = "project_cleared".into();
                    inputs = obj(vec![("ticket", get(&effect, "ticket").clone()), ("purpose", get(&effect, "purpose").clone())]);
                } else {
                    action = "failure".into();
                    inputs = unavailable_effect(&effect);
                }
            }
            "document_tree" | "phone_access_request" => match choose_folder("Choose a folder") {
                Ok(Some(path)) => {
                    action = "folder_result".into();
                    inputs = obj(vec![("uri", s(&path))]);
                }
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    action = "failure".into();
                    inputs = obj(vec![("error", s(&error))]);
                }
            },
            // The core already stored the chosen work tree. Do not turn that into a failure.
            // Selecting a workspace also drops the gateway, matching the Android host.
            "workspace_selected" => {
                let status = gateway_stop();
                put(state, "gateway_status", s(&status));
                return Ok(reply.get("ui")?.clone());
            }
            "storage_policy" => return Ok(reply.get("ui")?.clone()),
            // Review cancel drops the zip the host was holding. The dialog is already closed.
            "archive_clear" => {
                clear_import();
                return Ok(reply.get("ui")?.clone());
            }
            // archive_accept emits kind archive_import and does not carry the zip.
            // Use the bytes kept from document_zip. If the effect already has them, use those.
            "archive_import" => {
                let carried = !text(&effect, "archive").is_empty();
                let archive = if carried {
                    clear_import();
                    Some(get(&effect, "archive").clone())
                } else {
                    take_import().map(|bytes| s(&network::b64(&bytes)))
                };
                match archive {
                    Some(archive) => {
                        let root_value = if text(&effect, "root").is_empty() { s(root) } else { get(&effect, "root").clone() };
                        match archive::import(&obj(vec![("root", root_value), ("archive", archive)])) {
                            Ok(report) => {
                                action = "archive_done".into();
                                inputs = obj(vec![
                                    ("files", get(&report, "files").clone()),
                                    ("directories", get(&report, "directories").clone()),
                                ]);
                            }
                            Err(error) => {
                                action = "failure".into();
                                inputs = obj(vec![("error", s(&error))]);
                            }
                        }
                    }
                    None => {
                        action = "failure".into();
                        inputs = obj(vec![("error", s("Selected project archive is no longer available; select it again"))]);
                    }
                }
            }
            // The core already placed the snapshot arguments on the effect.
            // Read the file only inside the existing snapshot function.
            "artifact_snapshot" => {
                let (next, callback) = local_operation_callback(&effect, state, application::artifact_snapshot(&effect));
                action = next;
                inputs = callback;
            }
            "media_pick" => {
                let ticket = text(&effect, "media_ticket");
                match chosen_media_file() {
                    Ok(Some(path)) => match stage_media_file(&ticket, &path) {
                        Ok(receipt) => {
                            action = "media_input_result".into();
                            inputs = obj(vec![("media_ticket", s(&ticket)), ("media_receipt", s(&receipt))]);
                        }
                        Err(error) => {
                            let (next, callback) = media_failure(&ticket, error);
                            action = next.into();
                            inputs = callback;
                        }
                    },
                    Ok(None) => {
                        cancel_media_input(&ticket);
                        action = "media_input_cancel".into();
                        inputs = obj(vec![("media_ticket", s(&ticket))]);
                    }
                    Err(error) => {
                        let (next, callback) = media_failure(&ticket, error);
                        action = next.into();
                        inputs = callback;
                    }
                }
            }
            "media_record" => match start_media_recording(&effect) {
                Ok(()) => return Ok(reply.get("ui")?.clone()),
                Err(error) => {
                    let (next, callback) = media_failure(&text(&effect, "media_ticket"), error);
                    action = next.into();
                    inputs = callback;
                }
            },
            "media_record_stop" => match finish_media_recording(&text(&effect, "media_ticket")) {
                Ok(None) => return Ok(reply.get("ui")?.clone()),
                Ok(Some(bytes)) => {
                    action = "media_input_result".into();
                    inputs = obj(vec![
                        ("media_ticket", get(&effect, "media_ticket").clone()),
                        ("name", s("recording.wav")),
                        ("data", s(&network::b64(&bytes))),
                    ]);
                }
                Err(error) => {
                    let (next, callback) = media_failure(&text(&effect, "media_ticket"), error);
                    action = next.into();
                    inputs = callback;
                }
            },
            "verification_browser" => match launch_authorization(&text(&effect,"url")) {
                Ok(())=>return Ok(reply.get("ui")?.clone()),
                Err(_)=>{action="verification_unavailable".into();inputs=obj(vec![]);}
            },
            "oauth_browser" => match open_authorization(&text(&effect, "url")) {
                Ok(()) => return Ok(reply.get("ui")?.clone()),
                Err(_) => {
                    action = "oauth_cancel".into();
                    inputs = obj(vec![]);
                }
            },
            // The listener stays up after this action returns so the next stdio
            // line can stop it. There is no core callback for start or stop.
            "gateway_start" => {
                let status = gateway_start(get(&effect, "config"));
                publish_gateway(state, &mut reply, &status, true);
                return Ok(reply.get("ui")?.clone());
            }
            "gateway_stop" => {
                let replace = text(state, "notice") == "Gateway stop requested";
                let status = gateway_stop();
                publish_gateway(state, &mut reply, &status, replace);
                return Ok(reply.get("ui")?.clone());
            }
            // Success must not cancel the job: cancel clears the process receipt
            // that the following tool_result adopts. The returned value is already
            // the report string, so it is the output text the receipt compares.
            "capture_document" => {
                let web_ticket = get(&effect, "web_ticket").clone();
                let capture_token = text(&effect, "capture_token");
                let remaining = capture_remaining_ms(&effect);
                match application::capture_document(&obj(vec![
                    ("root", s(root)),
                    ("ticket", s(&capture_token)),
                    ("remaining_ms", Num(remaining.to_string())),
                ])) {
                    Ok(output) => {
                        action = "tool_result".into();
                        inputs = obj(vec![
                            ("purpose", s("web_tool")),
                            ("web_ticket", web_ticket),
                            ("output", output),
                        ]);
                    }
                    Err(error) => {
                        let _ = application::capture_document_cancel(&obj(vec![("ticket", s(&capture_token))]));
                        action = "failure".into();
                        inputs = obj(vec![
                            ("purpose", s("web_tool")),
                            ("web_ticket", web_ticket),
                            ("error", s(&error)),
                        ]);
                    }
                }
            }
            other => {
                // The core scopes a refused platform service to that operation, so
                // a service with no Linux binding yet cannot strand the app.
                action = "failure".into();
                inputs = obj(vec![
                    ("purpose", get(&effect, "purpose").clone()),
                    ("error", s(&format!("{other} is not available on this host yet"))),
                ]);
            }
        }
    }
    Err("The core kept requesting platform work without settling".into())
}

/// Launch an elevated instance only in response to the explicit user action.
fn request_administrator() -> String {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null;

        match host_fs::elevated() {
            Ok(true) => return host_fs::process_access(),
            Ok(false) => {}
            Err(error) => return format!("Could not check the current process token: {error}"),
        }
        let path = match std::env::current_exe() {
            Ok(path) => path,
            Err(error) => return format!("Could not locate the executable: {error}"),
        };
        let directory = match std::env::current_dir() {
            Ok(path) => path,
            Err(error) => return format!("Could not locate the working directory: {error}"),
        };
        let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dir: Vec<u16> = directory.as_os_str().encode_wide().chain(Some(0)).collect();
        let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
        let mut params = Vec::new();
        for argument in std::env::args_os().skip(1) {
            if !params.is_empty() { params.push(u16::from(b' ')); }
            let slash = u16::from(b'\\');
            let quote = u16::from(b'"');
            params.push(quote);
            let mut backslashes = 0;
            for unit in argument.encode_wide() {
                if unit == slash {
                    backslashes += 1;
                    continue;
                }
                let repeat = if unit == quote { backslashes * 2 + 1 } else { backslashes };
                params.extend(std::iter::repeat_n(slash, repeat));
                params.push(unit);
                backslashes = 0;
            }
            params.extend(std::iter::repeat_n(slash, backslashes * 2));
            params.push(quote);
        }
        params.push(0);
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(hwnd: isize, verb: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
        }
        let arguments = if params.len() == 1 { null() } else { params.as_ptr() };
        let code = unsafe { ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), arguments, dir.as_ptr(), 1) };
        if code > 32 {
            "The system accepted the elevated launch. Check access in the new instance.".into()
        } else {
            format!("The elevated launch did not start (shell result {code}).")
        }
    }
    #[cfg(not(windows))]
    host_fs::process_access()
}

/// Whether this run can ask the person to choose a file.
fn picker() -> bool {
    #[cfg(windows)]
    return window::showing();
    #[cfg(target_os = "linux")]
    {
        #[cfg(not(target_env = "musl"))]
        if window::showing() {
            return true;
        }
        return std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() || std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok();
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    return std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok();
}

/// What a file dialog offers. The window has its own copy of this list.
#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
use window::Files;
#[cfg(not(any(windows, all(target_os = "linux", not(target_env = "musl")))))]
#[allow(dead_code)]
enum Files {
    Attachment,
    Picture,
    Backup,
}

/// Asks for one directory. `Ok(None)` means the person closed the dialog.
fn choose_folder(title: &str) -> Result<Option<String>> {
    #[cfg(windows)]
    return window::choose_folder(title);
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    if window::showing() {
        return window::choose_folder(title);
    }
    #[cfg(target_os = "macos")]
    if let Ok(choice) = macos_open_panel(title) {
        return Ok(choice);
    }
    #[cfg(not(windows))]
    browse_folder(title)
}

const FILE_PAGE_BYTES: u64 = 1024 * 1024;
const DIRECTORY_PAGE_ENTRIES: u64 = 1024;
const DIRECTORY_WALK_BUDGET: usize = 100_000;

fn file_number(args: &Json, key: &str, default: u64) -> Result<u64> {
    match get(args, key) {
        Null => Ok(default),
        Num(raw) | Str(raw) => raw.parse().map_err(|_| format!("Invalid nonnegative {key}")),
        _ => Err(format!("Invalid nonnegative {key}")),
    }
}

fn file_arg<'a>(args: &'a Json, key: &str) -> Result<&'a str> {
    match get(args, key) {
        Null => Ok(""),
        value => value.text().map_err(|_| format!("Invalid {key}")),
    }
}

fn file_quantity(value: u64) -> Json {
    Num(value.to_string())
}

fn path_display_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        let mut text = path.to_string_lossy().replace('/', "\\");
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            text = format!(r"\\{rest}");
        } else if let Some(rest) = text.strip_prefix(r"\\?\") {
            text = rest.to_string();
        }
        return text.trim_end_matches('\\').to_string();
    }
    #[cfg(not(windows))]
    path.to_string_lossy().trim_end_matches('/').to_string()
}

fn path_contained(root: &Path, child: &Path) -> bool {
    let root_raw = path_display_key(root);
    let child_raw = path_display_key(child);
    if cfg!(windows) {
        let root_key = root_raw.to_ascii_lowercase();
        let child_key = child_raw.to_ascii_lowercase();
        child_key == root_key || child_key.strip_prefix(&root_key).is_some_and(|rest| rest.starts_with('\\'))
    } else {
        child_raw == root_raw || child_raw.strip_prefix(&root_raw).is_some_and(|rest| rest.starts_with('/'))
    }
}

fn normalize_components(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn path_suffix(root: &Path, target: &Path) -> Result<PathBuf> {
    let root_raw = path_display_key(root);
    let target_raw = path_display_key(target);
    #[cfg(windows)]
    let (root_key, target_key, sep) = (root_raw.to_ascii_lowercase(), target_raw.to_ascii_lowercase(), '\\');
    #[cfg(not(windows))]
    let (root_key, target_key, sep) = (root_raw.clone(), target_raw.clone(), '/');
    if target_key == root_key {
        return Ok(PathBuf::new());
    }
    let prefix = format!("{root_key}{sep}");
    if !target_key.starts_with(&prefix) || root_raw.len() + 1 > target_raw.len() {
        return Err("The path is outside the selected folder".into());
    }
    Ok(PathBuf::from(&target_raw[root_raw.len() + 1..]))
}

/// Lexical containment, then every existing link. A link whose target leaves the
/// selected folder is refused. A missing tail may still be created inside it.
fn ensure_inside_selected(base: &Path, target: &Path) -> Result<()> {
    use std::path::Component;
    let root = std::fs::canonicalize(base).map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    if !root.is_dir() {
        return Err("Choose a folder".into());
    }
    let target = normalize_components(target);
    if !path_contained(&root, &target) {
        return Err("The path is outside the selected folder".into());
    }
    let suffix = path_suffix(&root, &target)?;
    let mut cursor = root.clone();
    for part in suffix.components() {
        match part {
            Component::Normal(_) => {}
            _ => return Err("The path is outside the selected folder".into()),
        }
        cursor.push(part);
        match host_fs::desktop_metadata(&cursor, false) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("Invalid native path: {error}")),
            Ok(meta) => {
                if metadata_is_link(&meta) {
                    let resolved = std::fs::canonicalize(&cursor).map_err(|error| format!("Invalid native path: {error}"))?;
                    if !path_contained(&root, &resolved) {
                        return Err("Refusing to follow a link out of the selected folder".into());
                    }
                    cursor = resolved;
                }
            }
        }
    }
    Ok(())
}

/// The selected folder supplies the base. Absolute and relative names both have
/// to stay inside that folder.
fn native_path(base: &Path, name: &str) -> Result<PathBuf> {
    use std::path::Component;
    if name.chars().any(char::is_control) || name.starts_with("content://") {
        return Err("Invalid native path".into());
    }
    #[cfg(windows)]
    let native = name.replace('/', "\\");
    #[cfg(not(windows))]
    let native = name;
    let path = Path::new(&native);
    #[cfg(windows)]
    {
        if (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
            && !host_fs::windows_folder_path(&native) {
            return Err("Use a fully qualified drive or UNC path".into());
        }
        for component in path.components() {
            if let Component::Normal(part) = component {
                let part = part.to_string_lossy();
                if part.contains([':', '*', '?', '"', '<', '>', '|']) {
                    return Err("Invalid Windows path component".into());
                }
                let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
                let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
                    || ["COM", "LPT"].iter().any(|prefix| stem.strip_prefix(prefix).is_some_and(|suffix| {
                        matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
                    }));
                if device {
                    return Err("A file path cannot name a Windows device".into());
                }
            }
        }
    }
    #[cfg(not(windows))]
    let _ = Component::RootDir;
    let target = if path.is_absolute() { path.to_path_buf() } else if name.is_empty() {
        base.to_path_buf()
    } else {
        base.join(path)
    };
    let target = if target.is_absolute() {
        target
    } else {
        std::path::absolute(&target).map_err(|error| format!("Invalid native path: {error}"))?
    };
    let target = normalize_components(&target);
    ensure_inside_selected(base, &target)?;
    host_fs::widen_desktop_path(&target).map_err(|error| format!("Invalid native path: {error}"))
}

fn file_result<T>(path: &Path, result: std::io::Result<T>) -> Result<T> {
    result.map_err(|error| format!("{}: {error}", path.display()))
}

enum LinkEnd {
    Follow,
    Stat,
    Refuse,
}

fn canonical_root(base: &Path) -> Result<PathBuf> {
    let root = std::fs::canonicalize(base).map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    if !root.is_dir() {
        return Err("Choose a folder".into());
    }
    Ok(root)
}

fn open_root_dir(root: &Path) -> Result<std::fs::File> {
    host_fs::desktop_options().read(true).open(root).map_err(|error| format!("The selected folder could not be opened: {error}"))
}

fn normal_parts(relative: &Path) -> Result<Vec<std::ffi::OsString>> {
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part.to_os_string()),
            std::path::Component::CurDir => {}
            _ => return Err("The path is outside the selected folder".into()),
        }
    }
    Ok(parts)
}

fn segment_bytes(part: &std::ffi::OsStr) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
            return Err("The path is outside the selected folder".into());
        }
        return Ok(bytes.to_vec());
    }
    #[cfg(windows)]
    {
        let text = part.to_str().ok_or("Invalid native path")?;
        if text.is_empty() || text.contains(['/', '\\', '\0']) {
            return Err("The path is outside the selected folder".into());
        }
        return Ok(text.as_bytes().to_vec());
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = part;
        Err("The path is outside the selected folder".into())
    }
}

fn is_eloop(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(40) | Some(62))
}

fn resolve_link(root: &Path, directory: &Path, target: &Path) -> Result<PathBuf> {
    let joined = if target.is_absolute() {
        normalize_components(target)
    } else {
        normalize_components(&directory.join(target))
    };
    if !path_contained(root, &joined) {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    Ok(joined)
}

#[cfg(unix)]
fn read_link_at(dir: &std::fs::File, name: &[u8]) -> Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_name = std::ffi::CString::new(name).map_err(|_| "Invalid native path".to_string())?;
    let mut buf = vec![0u8; 4096];
    unsafe extern "C" {
        fn readlinkat(fd: i32, path: *const std::ffi::c_char, buf: *mut u8, size: usize) -> isize;
    }
    let got = unsafe { readlinkat(dir.as_raw_fd(), c_name.as_ptr(), buf.as_mut_ptr(), buf.len() - 1) };
    if got < 0 {
        return Err(format!("Invalid native path: {}", std::io::Error::last_os_error()));
    }
    let n = got as usize;
    if n >= buf.len() - 1 {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n])))
}

#[cfg(windows)]
fn reparse_target(file: &std::fs::File) -> Result<PathBuf> {
    use std::os::windows::io::AsRawHandle;
    let mut buf = vec![0u8; 16 * 1024];
    unsafe extern "system" {
        fn DeviceIoControl(handle: *mut std::ffi::c_void, code: u32, input: *const std::ffi::c_void, input_size: u32, output: *mut std::ffi::c_void, output_size: u32, returned: *mut u32, overlapped: *mut std::ffi::c_void) -> i32;
    }
    let mut returned = 0u32;
    let ok = unsafe { DeviceIoControl(file.as_raw_handle(), 0x0009_00A8, std::ptr::null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut returned, std::ptr::null_mut()) };
    if ok == 0 || returned < 16 {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    let n = (returned as usize).min(buf.len());
    let tag = u32::from_le_bytes(buf[0..4].try_into().unwrap_or([0; 4]));
    let (start, offset, length) = if tag == 0xA000_000C && n >= 20 {
        (20usize, u16::from_le_bytes(buf[12..14].try_into().unwrap_or([0; 2])) as usize, u16::from_le_bytes(buf[14..16].try_into().unwrap_or([0; 2])) as usize)
    } else if tag == 0xA000_0003 && n >= 16 {
        (16usize, u16::from_le_bytes(buf[8..10].try_into().unwrap_or([0; 2])) as usize, u16::from_le_bytes(buf[10..12].try_into().unwrap_or([0; 2])) as usize)
    } else {
        return Err("Refusing to follow a link out of the selected folder".into());
    };
    let Some(at) = start.checked_add(offset) else { return Err("Refusing to follow a link out of the selected folder".into()) };
    let Some(end) = at.checked_add(length) else { return Err("Refusing to follow a link out of the selected folder".into()) };
    if end > n || length % 2 != 0 {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    let units: Vec<u16> = buf[at..end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let text = String::from_utf16_lossy(&units);
    let text = text.strip_prefix(r"\??\").or_else(|| text.strip_prefix(r"\\?\")).unwrap_or(&text);
    if text.is_empty() {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    Ok(PathBuf::from(text))
}

fn link_target(dir: &std::fs::File, name: &[u8], opened: &std::fs::File) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        let _ = opened;
        return read_link_at(dir, name);
    }
    #[cfg(windows)]
    {
        let _ = (dir, name);
        return reparse_target(opened);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, name, opened);
        Err("Refusing to follow a link out of the selected folder".into())
    }
}

enum Walked {
    Opened(std::fs::File),
    Follow(PathBuf),
}

fn walk_once(root: &Path, relative: &Path, flags: i32, end: &LinkEnd) -> Result<Walked> {
    let parts = normal_parts(relative)?;
    let mut dir = open_root_dir(root)?;
    if parts.is_empty() {
        return Ok(Walked::Opened(dir));
    }
    let mut at = root.to_path_buf();
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let name = segment_bytes(part)?;
        let part_flags = if last { flags | 0x20000 } else { 0x10000 | 0x20000 };
        let follow_final = matches!(end, LinkEnd::Follow) && (flags & 0x40) == 0;
        match host_fs::open_at(&dir, &name, part_flags) {
            Ok(file) => {
                let meta = file.metadata().map_err(|error| format!("Invalid native path: {error}"))?;
                if metadata_is_link(&meta) {
                    if last && matches!(end, LinkEnd::Stat) {
                        return Ok(Walked::Opened(file));
                    }
                    if last && !follow_final {
                        return Err("Refusing to follow a link out of the selected folder".into());
                    }
                    let target = link_target(&dir, &name, &file)?;
                    drop(file);
                    let resolved = resolve_link(root, &at, &target)?;
                    let mut rest = path_suffix(root, &resolved)?;
                    for extra in parts.iter().skip(index + 1) {
                        rest.push(extra);
                    }
                    return Ok(Walked::Follow(rest));
                }
                if last {
                    return Ok(Walked::Opened(file));
                }
                at.push(part);
                dir = file;
            }
            Err(error) if is_eloop(&error) => {
                if last && matches!(end, LinkEnd::Stat) {
                    return Err("symbolic link".into());
                }
                if last && !follow_final {
                    return Err("Refusing to follow a link out of the selected folder".into());
                }
                #[cfg(unix)]
                let target = read_link_at(&dir, &name)?;
                #[cfg(not(unix))]
                let target = PathBuf::new();
                #[cfg(not(unix))]
                let _ = (&dir, &name, target);
                #[cfg(not(unix))]
                return Err("Refusing to follow a link out of the selected folder".into());
                #[cfg(unix)]
                {
                    let resolved = resolve_link(root, &at, &target)?;
                    let mut rest = path_suffix(root, &resolved)?;
                    for extra in parts.iter().skip(index + 1) {
                        rest.push(extra);
                    }
                    return Ok(Walked::Follow(rest));
                }
            }
            Err(error) => return Err(format!("Invalid native path: {error}")),
        }
    }
    Ok(Walked::Opened(dir))
}

/// Open `target` from a handle on the selected folder. Each component is opened
/// from the parent handle and a swapped link cannot redirect the open by name.
fn confined_open(base: &Path, target: &Path, flags: i32, end: LinkEnd) -> Result<std::fs::File> {
    let root = canonical_root(base)?;
    let target = normalize_components(target);
    if !path_contained(&root, &target) {
        return Err("The path is outside the selected folder".into());
    }
    let mut relative = path_suffix(&root, &target)?;
    for hop in 0..40 {
        let _ = hop;
        match walk_once(&root, &relative, flags, &end)? {
            Walked::Opened(file) => return Ok(file),
            Walked::Follow(next) => relative = next,
        }
    }
    Err("Refusing to follow a link out of the selected folder".into())
}

fn confined_parent(base: &Path, target: &Path) -> Result<(std::fs::File, Vec<u8>)> {
    let root = canonical_root(base)?;
    let target = normalize_components(target);
    if !path_contained(&root, &target) {
        return Err("The path is outside the selected folder".into());
    }
    let relative = path_suffix(&root, &target)?;
    let parts = normal_parts(&relative)?;
    let Some(name) = parts.last() else { return Err("A filesystem root cannot be moved".into()) };
    let name = segment_bytes(name)?;
    if parts.len() == 1 {
        return Ok((open_root_dir(&root)?, name));
    }
    let mut parent = root.clone();
    for part in &parts[..parts.len() - 1] {
        parent.push(part);
    }
    let dir = confined_open(base, &parent, 0x10000, LinkEnd::Follow)?;
    Ok((dir, name))
}

/// Generic non-blocking bit. The host maps it before the open.
/// Regular files ignore it, so a pipe in the selected folder cannot stall the open.
fn nonblocking_read_flags() -> i32 {
    #[cfg(unix)]
    {
        0x800
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn regular_file(base: &Path, path: &Path, write: bool) -> Result<std::fs::File> {
    // Write-only open of a pipe waits for a reader. The nonblocking bit returns
    // that open at once; a regular file ignores it. The type check is next.
    let flags = if write { 1 | nonblocking_read_flags() } else { nonblocking_read_flags() };
    let file = confined_open(base, path, flags, LinkEnd::Follow)?;
    let meta = file.metadata().map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata_is_link(&meta) || !meta.is_file() {
        return Err(format!("Select a regular file at {}", path.display()));
    }
    Ok(file)
}

fn create_regular_file(base: &Path, path: &Path) -> Result<std::fs::File> {
    let file = confined_open(base, path, 1 | 0x40 | 0x80, LinkEnd::Refuse)?;
    let meta = file.metadata().map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata_is_link(&meta) || !meta.is_file() {
        return Err(format!("Select a regular file at {}", path.display()));
    }
    Ok(file)
}

struct ConfinedEntry {
    path: PathBuf,
    directory: bool,
    file: bool,
}

fn confined_entries(base: &Path, dir_path: &Path) -> Result<Box<dyn Iterator<Item = Result<ConfinedEntry>>>> {
    let dir = confined_open(base, dir_path, 0x10000, LinkEnd::Follow)?;
    read_bound_directory(&dir, dir_path)
}

#[cfg(unix)]
fn read_bound_directory(dir: &std::fs::File, logical: &Path) -> Result<Box<dyn Iterator<Item = Result<ConfinedEntry>>>> {
    use std::os::fd::AsRawFd;
    let link = if cfg!(any(target_os = "linux", target_os = "android")) {
        format!("/proc/self/fd/{}", dir.as_raw_fd())
    } else {
        format!("/dev/fd/{}", dir.as_raw_fd())
    };
    let listed = std::fs::read_dir(&link).map_err(|error| format!("{}: {error}", logical.display()))?;
    let logical = logical.to_path_buf();
    Ok(Box::new(listed.map(move |entry| {
        let entry = entry.map_err(|error| format!("{}: {error}", logical.display()))?;
        let kind = entry.file_type().map_err(|error| format!("{}: {error}", logical.display()))?;
        Ok(ConfinedEntry {
            path: logical.join(entry.file_name()),
            directory: kind.is_dir() && !kind.is_symlink(),
            file: kind.is_file() && !kind.is_symlink(),
        })
    })))
}

#[cfg(windows)]
fn read_bound_directory(dir: &std::fs::File, logical: &Path) -> Result<Box<dyn Iterator<Item = Result<ConfinedEntry>>>> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct IoStatus { status: usize, information: usize }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryDirectoryFile(handle: *mut std::ffi::c_void, event: *mut std::ffi::c_void, apc: *mut std::ffi::c_void, ctx: *mut std::ffi::c_void, io: *mut IoStatus, info: *mut u8, length: u32, class: i32, single: u8, name: *mut std::ffi::c_void, restart: u8) -> i32;
    }
    let mut entries = Vec::new();
    let mut aligned = vec![0u64; 8 * 1024];
    let buffer = unsafe { std::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), aligned.len() * 8) };
    let mut restart = 1u8;
    loop {
        let mut io = IoStatus { status: 0, information: 0 };
        let status = unsafe {
            NtQueryDirectoryFile(dir.as_raw_handle(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut io, buffer.as_mut_ptr(), buffer.len() as u32, 1, 0, std::ptr::null_mut(), restart)
        };
        restart = 0;
        if status == 0x8000_0006u32 as i32 {
            break;
        }
        if status < 0 {
            return Err(format!("{}: directory listing failed ({status:#x})", logical.display()));
        }
        let mut offset = 0usize;
        loop {
            if offset.saturating_add(64) > buffer.len() {
                break;
            }
            let next = u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap_or([0; 4]));
            let attrs = u32::from_le_bytes(buffer[offset + 56..offset + 60].try_into().unwrap_or([0; 4]));
            let name_len = u32::from_le_bytes(buffer[offset + 60..offset + 64].try_into().unwrap_or([0; 4])) as usize;
            let Some(name_at) = offset.checked_add(64) else { break };
            let Some(name_end) = name_at.checked_add(name_len) else { break };
            if name_end > buffer.len() || name_len % 2 != 0 {
                break;
            }
            let units: Vec<u16> = buffer[name_at..name_end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let name = String::from_utf16_lossy(&units);
            if name != "." && name != ".." {
                let reparse = attrs & 0x400 != 0;
                entries.push(ConfinedEntry {
                    path: logical.join(&name),
                    directory: attrs & 0x10 != 0 && !reparse,
                    file: attrs & 0x10 == 0 && !reparse,
                });
            }
            if next == 0 {
                break;
            }
            let Some(next_at) = offset.checked_add(next as usize) else { break };
            if next_at <= offset || next_at > buffer.len() {
                break;
            }
            offset = next_at;
        }
    }
    Ok(Box::new(entries.into_iter().map(Ok)))
}

#[cfg(not(any(unix, windows)))]
fn read_bound_directory(dir: &std::fs::File, logical: &Path) -> Result<Box<dyn Iterator<Item = Result<ConfinedEntry>>>> {
    let _ = (dir, logical);
    Err("directory listing is unavailable on this host".into())
}

fn mkdir_inside(base: &Path, target: &Path, parents: bool) -> Result<()> {
    let root = canonical_root(base)?;
    let target = normalize_components(target);
    if !path_contained(&root, &target) {
        return Err("The path is outside the selected folder".into());
    }
    let relative = path_suffix(&root, &target)?;
    mkdir_relative(&root, &relative, parents, 0)
}

fn mkdir_relative(root: &Path, relative: &Path, parents: bool, hops: u32) -> Result<()> {
    if hops > 40 {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    let parts = normal_parts(relative)?;
    if parts.is_empty() {
        return Ok(());
    }
    let mut dir = open_root_dir(root)?;
    let mut at = root.to_path_buf();
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let name = segment_bytes(part)?;
        match host_fs::open_at(&dir, &name, 0x10000 | 0x20000) {
            Ok(child) => {
                let meta = child.metadata().map_err(|error| format!("Directory could not be created: {error}"))?;
                if metadata_is_link(&meta) {
                    let target = link_target(&dir, &name, &child)?;
                    let resolved = resolve_link(root, &at, &target)?;
                    let mut rest = path_suffix(root, &resolved)?;
                    for extra in parts.iter().skip(index + 1) {
                        rest.push(extra);
                    }
                    return mkdir_relative(root, &rest, parents, hops + 1);
                }
                if last && !parents {
                    return Err(format!("Directory could not be created: {}", std::io::Error::from_raw_os_error(17)));
                }
                at.push(part);
                dir = child;
            }
            Err(error) if is_eloop(&error) => {
                #[cfg(unix)]
                {
                    let target = read_link_at(&dir, &name)?;
                    let resolved = resolve_link(root, &at, &target)?;
                    let mut rest = path_suffix(root, &resolved)?;
                    for extra in parts.iter().skip(index + 1) {
                        rest.push(extra);
                    }
                    return mkdir_relative(root, &rest, parents, hops + 1);
                }
                #[cfg(not(unix))]
                {
                    let _ = &name;
                    return Err("Refusing to follow a link out of the selected folder".into());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && (parents || last) => {
                let created = host_fs::open_at(&dir, &name, 0x40 | 0x80 | 0x10000 | 0x20000).map_err(|error| format!("Directory could not be created: {error}"))?;
                at.push(part);
                dir = created;
            }
            Err(error) => return Err(format!("Directory could not be created: {error}")),
        }
    }
    let _ = dir;
    Ok(())
}

fn rename_leaf(src_dir: &std::fs::File, src: &[u8], dst_dir: &std::fs::File, dst: &[u8]) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        let src_c = std::ffi::CString::new(src).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path segment"))?;
        let dst_c = std::ffi::CString::new(dst).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path segment"))?;
        #[cfg(target_os = "linux")]
        let status = {
            unsafe extern "C" {
                fn renameat2(oldfd: i32, old: *const std::ffi::c_char, newfd: i32, new: *const std::ffi::c_char, flags: u32) -> i32;
            }
            unsafe { renameat2(src_dir.as_raw_fd(), src_c.as_ptr(), dst_dir.as_raw_fd(), dst_c.as_ptr(), 1) }
        };
        // API 26 Bionic has no renameat2 symbol. The seal helper issues the
        // syscall (flag 1) and stores the kernel errno for last_os_error.
        #[cfg(target_os = "android")]
        let status = unsafe {
            application::project_store::spool_seal::sys::rename_noreplace(
                src_dir.as_raw_fd(),
                src_c.as_ptr(),
                dst_dir.as_raw_fd(),
                dst_c.as_ptr(),
            )
        };
        #[cfg(target_os = "macos")]
        let status = {
            unsafe extern "C" {
                fn renameatx_np(oldfd: i32, old: *const std::ffi::c_char, newfd: i32, new: *const std::ffi::c_char, flags: u32) -> i32;
            }
            unsafe { renameatx_np(src_dir.as_raw_fd(), src_c.as_ptr(), dst_dir.as_raw_fd(), dst_c.as_ptr(), 4) }
        };
        return if status == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let source = open_delete_child(src_dir, src)?;
        let name = std::str::from_utf8(dst).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path segment"))?;
        let units: Vec<u16> = name.encode_utf16().collect();
        let ptr = std::mem::size_of::<usize>();
        let name_at = ptr + ptr + 4;
        let mut buf = vec![0u8; name_at + units.len() * 2];
        let root = dst_dir.as_raw_handle() as usize;
        buf[ptr..ptr + ptr].copy_from_slice(&root.to_ne_bytes());
        buf[ptr + ptr..ptr + ptr + 4].copy_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let at = name_at + index * 2;
            buf[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        #[repr(C)]
        struct IoStatus { status: usize, information: usize }
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSetInformationFile(file: *mut std::ffi::c_void, io: *mut IoStatus, info: *const std::ffi::c_void, length: u32, class: i32) -> i32;
            fn RtlNtStatusToDosError(status: i32) -> u32;
        }
        let mut io = IoStatus { status: 0, information: 0 };
        let status = unsafe { NtSetInformationFile(source.as_raw_handle(), &mut io, buf.as_ptr().cast(), buf.len() as u32, 10) };
        return if status >= 0 {
            Ok(())
        } else {
            let code = unsafe { RtlNtStatusToDosError(status) };
            Err(if code == 0 { std::io::Error::other("directory-relative move failed") } else { std::io::Error::from_raw_os_error(code as i32) })
        };
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (src_dir, src, dst_dir, dst);
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "A native no-replace move is unavailable on this host"))
    }
}

#[cfg(windows)]
fn open_delete_child(parent: &std::fs::File, name: &[u8]) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    let text = std::str::from_utf8(name).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path segment"))?;
    let mut units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty() || units.len() > 255 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path segment"));
    }
    units.push(0);
    #[repr(C)]
    struct UnicodeString { length: u16, maximum_length: u16, buffer: *mut u16 }
    #[repr(C)]
    struct ObjectAttributes { length: u32, root_directory: *mut std::ffi::c_void, object_name: *mut UnicodeString, attributes: u32, security_descriptor: *mut std::ffi::c_void, security_quality_of_service: *mut std::ffi::c_void }
    #[repr(C)]
    struct IoStatusBlock { status: usize, information: usize }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(handle: *mut *mut std::ffi::c_void, access: u32, object: *const ObjectAttributes, io: *mut IoStatusBlock, allocation: *const i64, attributes: u32, share: u32, disposition: u32, options: u32, ea: *mut std::ffi::c_void, ea_length: u32) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CloseHandle(handle: isize) -> i32;
    }
    let mut unicode = UnicodeString { length: ((units.len() - 1) * 2) as u16, maximum_length: (units.len() * 2) as u16, buffer: units.as_mut_ptr() };
    let object = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &mut unicode,
        attributes: 0x40,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut io_status = IoStatusBlock { status: 0, information: 0 };
    let mut handle = std::ptr::null_mut();
    let status = unsafe {
        NtCreateFile(&mut handle, 0x0001_0000 | 0x0000_0080 | 0x0010_0000, &object, &mut io_status, std::ptr::null(), 0x80, 0x1 | 0x2 | 0x4, 1, 0x0000_0020 | 0x0020_0000, std::ptr::null_mut(), 0)
    };
    if status < 0 || handle.is_null() {
        if !handle.is_null() {
            unsafe { CloseHandle(handle as isize); }
        }
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(if code == 0 { std::io::Error::other("directory-relative open failed") } else { std::io::Error::from_raw_os_error(code as i32) });
    }
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

fn move_inside(base: &Path, source: &Path, destination: &Path) -> Result<()> {
    let (src_dir, src_name) = confined_parent(base, source)?;
    let (dst_dir, dst_name) = confined_parent(base, destination)?;
    rename_leaf(&src_dir, &src_name, &dst_dir, &dst_name).map_err(|error| {
        format!("Could not move {} to {}: {error}", source.display(), destination.display())
    })
}

fn list_native(base: &Path, path: &Path, args: &Json) -> Result<String> {
    let offset = file_number(args, "offset", 0)?;
    let limit = file_number(args, "limit", 256)?.clamp(1, DIRECTORY_PAGE_ENTRIES) as usize;
    let started = std::time::Instant::now();
    let mut entries = confined_entries(base, path)?;
    for _ in 0..offset {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        match entries.next() {
            Some(entry) => { entry?; }
            None => break,
        }
    }
    let mut names = Vec::new();
    for entry in entries.by_ref().take(limit) {
        let entry = entry?;
        let name = entry.path.file_name().unwrap_or_default();
        names.push(format!("{}{}", name.to_string_lossy(), if entry.directory { "/" } else { "" }));
    }
    let next = if entries.next().transpose()?.is_some() {
        Some(offset.checked_add(names.len() as u64).ok_or("directory offset exceeds the supported range")?)
    } else {
        None
    };
    if get(args, "offset") == &Null && get(args, "limit") == &Null {
        let mut listing = names.join("\n");
        if let Some(next) = next {
            listing.push_str(&format!("\nContinue with offset {next}."));
        }
        return Ok(listing);
    }
    Ok(obj(vec![
        ("entries", Arr(names.iter().map(|name| s(name)).collect())),
        ("next_offset", next.map(file_quantity).unwrap_or(Null)),
    ]).string())
}

fn read_native(base: &Path, path: &Path, args: &Json, editor: bool) -> Result<String> {
    use std::io::{Seek, SeekFrom};
    let offset = file_number(args, "offset", 0)?;
    let length = file_number(args, "length", FILE_PAGE_BYTES)?.clamp(1, FILE_PAGE_BYTES);
    let encoding = file_arg(args, "encoding")?;
    if !matches!(encoding, "" | "auto" | "base64" | "utf8") {
        return Err("Choose auto, utf8 or base64 encoding".into());
    }
    let started = std::time::Instant::now();
    let mut file = regular_file(base, path, false)?;
    file_result(path, file.seek(SeekFrom::Start(offset)))?;
    let mut bytes = Vec::new();
    file_result(path, file.take(length + 1).read_to_end(&mut bytes))?;
    let more = bytes.len() as u64 > length;
    bytes.truncate(length as usize);
    fn as_text(bytes: &[u8]) -> Option<&str> {
        std::str::from_utf8(bytes).ok().filter(|value| !value.contains('\0'))
    }
    if editor {
        if more {
            return Err("The text editor requires the entire file and can hold up to 1 MiB. Read the file in ranges instead.".into());
        }
        return as_text(&bytes).map(str::to_owned).ok_or_else(|| "The text editor requires UTF-8 contents".into());
    }
    if encoding != "base64" && more {
        // Leave an incomplete trailing code point for the next byte range.
        if let Err(error) = std::str::from_utf8(&bytes) {
            if error.error_len().is_none() && error.valid_up_to() != 0 {
                bytes.truncate(error.valid_up_to());
            }
        }
    }
    let value = as_text(&bytes).filter(|_| encoding != "base64");
    if encoding == "utf8" && value.is_none() {
        return Err("This range is not UTF-8 text. Retry in base64 or start at a UTF-8 character boundary.".into());
    }
    if !more && offset == 0 && get(args, "offset") == &Null && get(args, "length") == &Null && encoding.is_empty() {
        if let Some(value) = value { return Ok(value.into()); }
    }
    if let Some(reason) = operation_stopped(started) {
        return Err(reason.into());
    }
    let next = if more { file_quantity(offset.checked_add(bytes.len() as u64).ok_or("File range exceeds the supported offset")?) } else { Null };
    Ok(obj(vec![
        ("offset", file_quantity(offset)),
        ("bytes", file_quantity(bytes.len() as u64)),
        ("next_offset", next),
        ("encoding", s(if value.is_some() { "utf8" } else { "base64" })),
        ("data", s(&value.map(str::to_owned).unwrap_or_else(|| network::b64(&bytes)))),
    ]).string())
}

fn write_native(base: &Path, path: &Path, args: &Json, create: bool) -> Result<String> {
    use std::io::{Seek, SeekFrom};
    let bytes = match (get(args, "data"), get(args, "content")) {
        (Null, content) => {
            if content == &Null && !create { return Err("Enter file contents".into()); }
            let text = file_arg(args, "content")?;
            if text.len() as u64 > host_byte_budget() {
                return Err("File contents exceed the memory budget".into());
            }
            text.as_bytes().to_vec()
        }
        (data, Null) => {
            let encoded = data.text()?;
            if encoded.len() as u64 > host_byte_budget().saturating_mul(2) {
                return Err("File contents exceed the memory budget".into());
            }
            let bytes = network::unbase64(encoded)?;
            if bytes.len() as u64 > host_byte_budget() {
                return Err("File contents exceed the memory budget".into());
            }
            bytes
        }
        _ => return Err("Provide either UTF-8 content or base64 data".into()),
    };
    let offset = file_number(args, "offset", 0)?;
    let end = offset.checked_add(bytes.len() as u64).ok_or("File range exceeds the supported offset")?;
    let ranged = get(args, "offset") != &Null;
    let mut file = if create {
        create_regular_file(base, path)?
    } else {
        match regular_file(base, path, true) {
            Ok(file) => file,
            Err(error) if error.contains("os error 2") || error.contains("os error 3") => {
                match create_regular_file(base, path) {
                    Ok(file) => file,
                    Err(_) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    };
    file_result(path, file.seek(SeekFrom::Start(offset)))?;
    file_result(path, file.write_all(&bytes))?;
    if !ranged {
        file_result(path, file.set_len(end))?;
    }
    file_result(path, file.sync_all())?;
    Ok(format!("Wrote {} bytes at offset {offset} in {}", bytes.len(), path.display()))
}

fn native_stat(base: &Path, path: &Path) -> Result<String> {
    let file = match confined_open(base, path, nonblocking_read_flags(), LinkEnd::Stat) {
        Ok(file) => file,
        Err(error) if error.contains("symbolic link") => {
            return Ok(obj(vec![
                ("path", s(&path.to_string_lossy())),
                ("kind", s("link")),
                ("bytes", file_quantity(0)),
                ("readonly", Bool(false)),
                ("modified_unix_seconds", Null),
            ]).string());
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata().map_err(|error| format!("{}: {error}", path.display()))?;
    let kind = if metadata_is_link(&metadata) { "link" } else if metadata.is_dir() {
        "directory"
    } else if metadata.is_file() {
        "file"
    } else {
        // The descriptor is already open. Refuse a pipe or other non-regular
        // node here, before any read, so the operation cannot stall on it.
        #[cfg(unix)]
        {
            return Err(format!("Select a regular file at {}", path.display()));
        }
        #[cfg(not(unix))]
        {
            "special"
        }
    };
    let modified = metadata.modified().ok().map(|time| {
        let seconds = match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(value) => i128::from(value.as_secs()),
            Err(error) => -i128::from(error.duration().as_secs()) - i128::from(error.duration().subsec_nanos() != 0),
        };
        Num(seconds.to_string())
    });
    Ok(obj(vec![
        ("path", s(&path.to_string_lossy())),
        ("kind", s(kind)),
        ("bytes", file_quantity(metadata.len())),
        ("readonly", Bool(metadata.permissions().readonly())),
        ("modified_unix_seconds", modified.unwrap_or(Null)),
    ]).string())
}

fn copy_native(base: &Path, source: &Path, destination: &Path) -> Result<()> {
    enum Work {
        Entry(PathBuf, PathBuf),
        Directory(Box<dyn Iterator<Item = Result<ConfinedEntry>>>, PathBuf),
    }
    if same_or_inside(destination, source) {
        return Err("A directory cannot be copied into itself".into());
    }
    let started = std::time::Instant::now();
    let mut pending = vec![Work::Entry(source.to_path_buf(), destination.to_path_buf())];
    while let Some(item) = pending.pop() {
        if let Some(reason) = operation_stopped(started) {
            return Err(reason.into());
        }
        if pending.len() > 100_000 {
            return Err("Copy exceeds the directory budget".into());
        }
        match item {
            Work::Entry(from, to) => {
                let opened = confined_open(base, &from, 0, LinkEnd::Stat);
                let link_error = opened.as_ref().err().map(|error| error.contains("symbolic link")).unwrap_or(false);
                if link_error {
                    copy_link(base, &from, &to)?;
                    continue;
                }
                let file = opened?;
                let metadata = file.metadata().map_err(|error| format!("Copy {} to {} failed: {error}", from.display(), to.display()))?;
                if metadata_is_link(&metadata) {
                    drop(file);
                    copy_link(base, &from, &to)?;
                } else if metadata.is_dir() {
                    drop(file);
                    let entries = confined_entries(base, &from)?;
                    mkdir_inside(base, &to, false)?;
                    pending.push(Work::Directory(entries, to));
                } else if metadata.is_file() {
                    drop(file);
                    let mut input = regular_file(base, &from, false)?;
                    let mut output = create_regular_file(base, &to)?;
                    let mut buf = [0u8; 65536];
                    loop {
                        if let Some(reason) = operation_stopped(started) {
                            return Err(reason.into());
                        }
                        let count = input.read(&mut buf).map_err(|error| format!("Copy {} to {} failed: {error}", from.display(), to.display()))?;
                        if count == 0 {
                            break;
                        }
                        output.write_all(&buf[..count]).map_err(|error| format!("Copy {} to {} failed: {error}", from.display(), to.display()))?;
                    }
                    output.sync_all().map_err(|error| format!("Copy {} to {} failed: {error}", from.display(), to.display()))?;
                } else {
                    return Err(format!("Cannot copy special filesystem entry {}", from.display()));
                }
            }
            Work::Directory(mut entries, to) => {
                if let Some(entry) = entries.next() {
                    let entry = entry?;
                    let name = entry.path.file_name().ok_or("The directory returned an unnamed entry")?;
                    let child = to.join(name);
                    pending.push(Work::Directory(entries, to));
                    pending.push(Work::Entry(entry.path, child));
                }
            }
        }
    }
    Ok(())
}

fn copy_link(base: &Path, from: &Path, to: &Path) -> Result<()> {
    #[cfg(unix)]
    let link = {
        let (src_dir, src_name) = confined_parent(base, from)?;
        read_link_at(&src_dir, &src_name)?
    };
    #[cfg(windows)]
    let link = {
        let opened = confined_open(base, from, 0, LinkEnd::Stat)?;
        reparse_target(&opened)?
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (base, from);
        return Err(format!("Cannot copy special filesystem entry {}", to.display()));
    }
    let (dst_dir, dst_name) = confined_parent(base, to)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        let target = std::ffi::CString::new(link.as_os_str().as_bytes()).map_err(|_| "Invalid native path".to_string())?;
        let name = std::ffi::CString::new(dst_name).map_err(|_| "Invalid native path".to_string())?;
        unsafe extern "C" {
            fn symlinkat(target: *const std::ffi::c_char, dirfd: i32, name: *const std::ffi::c_char) -> i32;
        }
        let status = unsafe { symlinkat(target.as_ptr(), dst_dir.as_raw_fd(), name.as_ptr()) };
        if status != 0 {
            return Err(format!("Copy {} to {} failed: {}", from.display(), to.display(), std::io::Error::last_os_error()));
        }
        return Ok(());
    }
    #[cfg(windows)]
    {
        let _ = (dst_dir, dst_name);
        let link_result = std::os::windows::fs::symlink_file(&link, to).or_else(|_| std::os::windows::fs::symlink_dir(&link, to));
        return link_result.map_err(|error| format!("Copy {} to {} failed: {error}", from.display(), to.display()));
    }
}

fn same_or_inside(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let path = windows_path_key(path);
        let root = windows_path_key(root);
        path == root || path.strip_prefix(&root).is_some_and(|suffix| suffix.starts_with('\\'))
    }
    #[cfg(not(windows))]
    path.starts_with(root)
}

fn move_to_review(base: &Path, path: &Path, workspace: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or("A filesystem root cannot be moved")?;
    let (src_dir, src_name) = confined_parent(base, path)?;
    let root = canonical_root(workspace)?;
    let review = root.join("review");
    if same_or_inside(path, &review) || same_or_inside(&review, path) {
        return Err("The source overlaps the workspace review directory".into());
    }
    match std::fs::create_dir(&review) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return file_result(&review, Err(error)),
    }
    let metadata = file_result(&review, host_fs::desktop_metadata(&review, false))?;
    if metadata.is_symlink() || !metadata.is_dir() || !same_or_inside(&file_result(&review, review.canonicalize())?, &root) {
        return Err("The workspace review location must be a regular directory inside the workspace".into());
    }
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos();
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let slot_name = format!("{stamp}-{}-{serial}", std::process::id());
    let review_dir = open_root_dir(&review)?;
    let slot = host_fs::open_at(&review_dir, slot_name.as_bytes(), 0x40 | 0x80 | 0x10000 | 0x20000).map_err(|error| format!("review directory: {error}"))?;
    let dest_name = segment_bytes(name)?;
    rename_leaf(&src_dir, &src_name, &slot, &dest_name).map_err(|error| {
        format!("Could not move {} to review at {}: {error}", path.display(), review.join(&slot_name).display())
    })?;
    Ok(review.join(slot_name).join(name))
}

fn file_contains(base: &Path, path: &Path, query: &[u8], prefix: &[usize]) -> Result<bool> {
    let mut file = regular_file(base, path, false)?;
    let mut buffer = [0u8; 65536];
    let mut matched = 0;
    let started = std::time::Instant::now();
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let count = file_result(path, file.read(&mut buffer))?;
        if count == 0 { return Ok(false); }
        for &byte in &buffer[..count] {
            while matched > 0 && query[matched] != byte {
                matched = prefix[matched - 1];
            }
            if query[matched] == byte {
                matched += 1;
                if matched == query.len() { return Ok(true); }
            }
        }
    }
}

fn search_native(base: &Path, root: &Path, args: &Json) -> Result<String> {
    let query = file_arg(args, "query")?;
    if query.is_empty() {
        return Err("Enter a search query".into());
    }
    let mode = file_arg(args, "mode")?;
    if !matches!(mode, "" | "name" | "content" | "both") {
        return Err("Choose name, content or both for search mode".into());
    }
    let needle = query.as_bytes();
    let mut prefix = Vec::new();
    if matches!(mode, "content" | "both") {
        prefix.resize(needle.len(), 0);
        for i in 1..needle.len() {
            let mut length = prefix[i - 1];
            while length != 0 && needle[length] != needle[i] {
                length = prefix[length - 1];
            }
            prefix[i] = length + usize::from(needle[length] == needle[i]);
        }
    }
    let offset = file_number(args, "offset", 0)?;
    let limit = file_number(args, "limit", 256)?.clamp(1, DIRECTORY_PAGE_ENTRIES) as usize;
    let started = std::time::Instant::now();
    let mut directories: Vec<Box<dyn Iterator<Item = Result<ConfinedEntry>>>> = vec![confined_entries(base, root)?];
    let mut errors = Vec::new();
    let mut error_count = 0u64;
    let mut failed = |error: String| {
        error_count += 1;
        if errors.len() < 16 { errors.push(s(&error)); }
    };
    let mut results = Vec::new();
    let mut skipped = 0;
    let mut next = Null;
    loop {
        if CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let stepped = {
            let Some(directory) = directories.last_mut() else { break };
            match directory.next() {
                Some(Ok(entry)) => Some(entry),
                Some(Err(error)) => {
                    failed(error);
                    continue;
                }
                None => None,
            }
        };
        let Some(entry) = stepped else {
            directories.pop();
            continue;
        };
        if entry.directory {
            match confined_entries(base, &entry.path) {
                Ok(directory) => directories.push(directory),
                Err(error) => failed(error),
            }
        }
        let mut found = mode != "content" && entry.path.file_name().unwrap_or_default().to_string_lossy().contains(query);
        if !found && entry.file && !prefix.is_empty() {
            match file_contains(base, &entry.path, needle, &prefix) {
                Ok(matches) => found = matches,
                Err(error) => failed(error),
            }
        }
        if found {
            if skipped < offset {
                skipped += 1;
            } else if results.len() < limit {
                results.push(s(&entry.path.to_string_lossy()));
            } else {
                next = file_quantity(offset + results.len() as u64);
                break;
            }
        }
    }
    let mut fields = vec![
        ("matches", Arr(results)),
        ("next_offset", next),
        ("error_count", file_quantity(error_count)),
        ("errors", Arr(errors)),
    ];
    if error_count > 0 {
        fields.push(("coverage", s("partial")));
        fields.push(("reason", s("some directories or files could not be read")));
    }
    Ok(obj(fields).string())
}

fn device_folder_tool(effect: &Json, root: &str) -> Result<String> {
    let tool = text(effect, "tool");
    if tool == "phone_process_access" {
        return Ok(host_fs::process_access());
    }
    if tool == "phone_enable_backup" {
        #[cfg(windows)]
        return host_fs::backup_privileges().map(str::to_owned);
        #[cfg(not(windows))]
        return Err(host_fs::process_access());
    }
    let args = get(effect, "args");
    let tree = text(effect, "tree");
    let name = file_arg(args, "path")?;
    if name.is_empty() && !matches!(tool.as_str(), "phone_list" | "phone_search" | "phone_stat") {
        return Err("Enter a file or directory path".into());
    }
    let base = Path::new(if tree.is_empty() { root } else { &tree });
    let path = native_path(base, name)?;
    match tool.as_str() {
        "phone_list" => list_native(base, &path, args),
        "phone_stat" => native_stat(base, &path),
        "phone_read" => read_native(base, &path, args, boolean(effect, "editor")),
        "phone_write" | "phone_update" => write_native(base, &path, args, false),
        "phone_create" | "phone_create_file" => write_native(base, &path, args, true),
        "phone_mkdir" | "phone_create_folder" => {
            let parents = boolean(args, "parents");
            mkdir_inside(base, &path, parents)?;
            Ok(format!("Directory ready at {}", path.display()))
        }
        "phone_rename" | "phone_move" | "phone_copy" => {
            let name = file_arg(args, "destination")?;
            if name.is_empty() { return Err("Enter a destination path".into()); }
            let destination = native_path(base, name)?;
            if tool == "phone_copy" {
                copy_native(base, &path, &destination)?;
                Ok(format!("Copied {} to {}", path.display(), destination.display()))
            } else {
                move_inside(base, &path, &destination)?;
                Ok(format!("Moved {} to {}", path.display(), destination.display()))
            }
        }
        "phone_search" => search_native(base, &path, args),
        "phone_delete" => move_to_review(base, &path, Path::new(root)).map(|reviewed| reviewed.display().to_string()),
        _ => Err(format!("Unknown file tool {tool}")),
    }
}

const PROJECT_FILE_LIMIT: u64 = 5 * 1024 * 1024;

/// Same callback a local tool already returns: the core value is `output`
/// with action `tool_result`, and an error is `failure`.
fn local_operation_callback(effect: &Json, state: &Json, output: Result<Json>) -> (String, Json) {
    let mut callback = obj(vec![(
        "purpose",
        if get(effect, "purpose") == &Null { s("local_tool") } else { get(effect, "purpose").clone() },
    )]);
    for key in ["tool_ticket", "tool_binding", "editor", "editor_dialog"] {
        if get(effect, key) != &Null {
            put(&mut callback, key, get(effect, key).clone());
        }
    }
    let expected = get(state, "operation_expected");
    if get(effect, "tool_ticket") == &Null && expected != &Null {
        put(&mut callback, "tool_ticket", get(expected, "ticket").clone());
    }
    match output {
        Ok(value) => {
            put(&mut callback, "output", value);
            ("tool_result".into(), callback)
        }
        Err(error) => {
            put(&mut callback, "error", s(&error));
            ("failure".into(), callback)
        }
    }
}

fn unavailable_effect(effect: &Json) -> Json {
    obj(vec![
        ("purpose", get(effect, "purpose").clone()),
        ("error", s(&format!("{} is not available on this host yet", text(effect, "kind")))),
    ])
}

fn project_failure(effect: &Json, error: &str) -> Json {
    let mut inputs = obj(vec![("purpose", get(effect, "purpose").clone()), ("error", s(error))]);
    if get(effect, "ticket") != &Null {
        put(&mut inputs, "ticket", get(effect, "ticket").clone());
    }
    inputs
}

fn phone_result(effect: &Json, bytes: Option<Vec<u8>>) -> Json {
    obj(vec![
        ("purpose", get(effect, "purpose").clone()),
        ("found", Bool(bytes.is_some())),
        (
            "data",
            match &bytes {
                Some(bytes) => s(&network::b64(bytes)),
                None => Null,
            },
        ),
    ])
}

fn workspace_archive(effect: &Json, root: &str) -> Result<Json> {
    let (bytes, _, _) = archive::archive(Path::new(root))?;
    Ok(obj(vec![("ticket", get(effect, "ticket").clone()), ("archive", s(&network::b64(&bytes)))]))
}

fn artifact_file_result(effect: &Json, root: &str) -> Result<Json> {
    let mut request = effect.clone();
    put(&mut request, "root", s(root));
    let snapshot = application::artifact_snapshot(&request)?;
    Ok(obj(vec![
        ("ticket", get(effect, "ticket").clone()),
        ("archive", get(&snapshot, "archive").clone()),
    ]))
}

fn project_export_archive(effect: &Json, state: &mut Json, root: &str, shown: &mut dyn FnMut(&Json)) -> Result<(String, Json)> {
    let built = archive::build(&obj(vec![("root", s(root))]))?;
    let bytes = network::unbase64(&text(&built, "archive"))?;
    export_stage(effect, &bytes)?;
    let ready = core_event(state, root, "archive_ready", &obj(vec![
        ("ticket", get(effect, "ticket").clone()),
        ("files", get(&built, "files").clone()),
        ("directories", get(&built, "directories").clone()),
        ("bytes", get(&built, "bytes").clone()),
    ]))?;
    *state = ready.get("state")?.clone();
    shown(ready.get("ui")?);
    Ok((
        "export_staged".into(),
        obj(vec![("ticket", get(effect, "ticket").clone()), ("bytes", Num(bytes.len().to_string()))]),
    ))
}

fn native_project_folder(tree: &str) -> bool {
    host_fs::folder_permission(cfg!(windows), tree, false).is_ok()
}

fn directory_open_flag() -> i32 {
    #[cfg(target_os = "macos")]
    { 0x100000 }
    #[cfg(not(target_os = "macos"))]
    { 0x10000 }
}

fn windows_project_phone(effect: &Json, root: &str) -> Option<Result<Json>> {
    let tree = text(effect, "tree");
    if !native_project_folder(&tree) {
        return None;
    }
    let name = text(effect, "target");
    let name = if name.is_empty() { text(effect, "name") } else { name };
    Some(match text(effect, "phase").as_str() {
        "probe" | "verify" => read_project_file(&tree, &name).map(|bytes| phone_result(effect, bytes)),
        "write" => write_project_archive(&tree, &name, &text(effect, "archive"), root).map(|bytes| phone_result(effect, Some(bytes))),
        _ => Err("Invalid pending transfer phase".into()),
    })
}

fn windows_project_clear(state: &Json) -> bool {
    let transfer = get(state, "project_transfer");
    boolean(transfer, "phone") && native_project_folder(&text(transfer, "tree"))
}

fn single_project_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") || name.contains('\0') {
        return Err("Project file name must be a single file inside the selected folder".into());
    }
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(std::path::Component::Normal(part)), None) if part == std::ffi::OsStr::new(name) => Ok(()),
        _ => Err("Project file name must be a single file inside the selected folder".into()),
    }
}

fn project_directory(tree: &str) -> Result<(PathBuf, std::fs::File)> {
    use host_fs::OpenOptionsExt;
    let base = Path::new(tree).canonicalize().map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    if !base.is_dir() {
        return Err("Choose a folder".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(directory_open_flag())
        .open(&base)
        .map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    Ok((base, file))
}

fn read_project_file(tree: &str, name: &str) -> Result<Option<Vec<u8>>> {
    single_project_name(name)?;
    let (base, dir) = project_directory(tree)?;
    let path = base.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err("Refusing to follow a symlink out of the selected folder".into()),
        Ok(meta) if !meta.is_file() => return Err("Select a project file, not a folder".into()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("The project file could not be opened: {error}")),
    }
    let mut file = match host_fs::open_at(&dir, name.as_bytes(), 0x20000 | nonblocking_read_flags()) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("The project file could not be opened: {error}")),
    };
    let opened = file.metadata().map_err(|error| format!("The project file could not be opened: {error}"))?;
    if opened.file_type().is_symlink() {
        return Err("Refusing to follow a symlink out of the selected folder".into());
    }
    if !opened.is_file() {
        return Err("Select a regular project file".into());
    }
    confirm_inside(&dir, &file, name)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| format!("The project file could not be read: {error}"))?;
    Ok(Some(bytes))
}

fn file_index(file: &std::fs::File) -> Option<(u64, u64, u64)> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct Info {
            attributes: u32,
            creation_low: u32,
            creation_high: u32,
            access_low: u32,
            access_high: u32,
            write_low: u32,
            write_high: u32,
            volume: u32,
            size_high: u32,
            size_low: u32,
            links: u32,
            index_high: u32,
            index_low: u32,
        }
        unsafe extern "system" {
            fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut Info) -> i32;
        }
        let mut info = std::mem::MaybeUninit::<Info>::zeroed();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        return Some((info.volume as u64, info.index_high as u64, info.index_low as u64));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().ok()?;
        return Some((meta.dev(), meta.ino(), 0));
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = file;
        None
    }
}

/// Keep the bytes of the handle we wrote. A later name at the same path is left alone.
fn delete_same_file(path: &Path, original: &std::fs::File) -> bool {
    let Some(original_id) = file_index(original) else { return false };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        let Ok(opened) = std::fs::OpenOptions::new().access_mode(0x0001_0000).open(path) else { return false };
        if file_index(&opened) != Some(original_id) {
            return false;
        }
        #[repr(C)]
        struct Disposition {
            delete: u8,
        }
        unsafe extern "system" {
            fn SetFileInformationByHandle(file: *mut std::ffi::c_void, class: i32, info: *const std::ffi::c_void, size: u32) -> i32;
        }
        let info = Disposition { delete: 1 };
        return unsafe { SetFileInformationByHandle(opened.as_raw_handle(), 4, &info as *const Disposition as *const std::ffi::c_void, 1) } != 0;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Some(name) = path.file_name() else { return false };
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
            return false;
        }
        let Some(parent) = path.parent() else { return false };
        if parent.as_os_str().is_empty() {
            return false;
        }
        let Ok(dir) = std::fs::File::open(parent) else { return false };
        // The name is opened on the directory handle, then checked again
        // immediately before the name is removed.
        let Ok(opened) = host_fs::open_at(&dir, bytes, 0x20000) else { return false };
        if file_index(&opened) != Some(original_id) {
            return false;
        }
        drop(opened);
        let Ok(c_name) = std::ffi::CString::new(bytes) else { return false };
        return unlink_opened_name(&dir, &c_name, original_id);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, original_id);
        false
    }
}

/// Remove `name` only when it still names the file we confirmed.
#[cfg(unix)]
fn unlink_opened_name(dir: &std::fs::File, name: &std::ffi::CStr, expected: (u64, u64, u64)) -> bool {
    use std::os::fd::AsRawFd;
    let Some(found) = fstatat_identity(dir.as_raw_fd(), name) else { return false };
    if found != (expected.0, expected.1) {
        return false;
    }
    unsafe extern "C" {
        fn unlinkat(dirfd: i32, path: *const std::ffi::c_char, flags: i32) -> i32;
    }
    unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) == 0 }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn fstatat_identity(dirfd: i32, name: &std::ffi::CStr) -> Option<(u64, u64)> {
    let mut buf = [0u8; 256];
    unsafe extern "C" {
        fn fstatat(dirfd: i32, path: *const std::ffi::c_char, stat: *mut u8, flags: i32) -> i32;
    }
    if unsafe { fstatat(dirfd, name.as_ptr(), buf.as_mut_ptr(), 0x100) } != 0 {
        return None;
    }
    let dev = u64::from_ne_bytes(buf.get(0..8)?.try_into().ok()?);
    let ino = u64::from_ne_bytes(buf.get(8..16)?.try_into().ok()?);
    Some((dev, ino))
}

#[cfg(target_os = "macos")]
fn fstatat_identity(dirfd: i32, name: &std::ffi::CStr) -> Option<(u64, u64)> {
    let mut buf = [0u8; 256];
    unsafe extern "C" {
        fn fstatat(dirfd: i32, path: *const std::ffi::c_char, stat: *mut u8, flags: i32) -> i32;
    }
    if unsafe { fstatat(dirfd, name.as_ptr(), buf.as_mut_ptr(), 0x0020) } != 0 {
        return None;
    }
    let dev = u32::from_ne_bytes(buf.get(0..4)?.try_into().ok()?) as u64;
    let ino = u64::from_ne_bytes(buf.get(8..16)?.try_into().ok()?);
    Some((dev, ino))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos"))))]
fn fstatat_identity(_dirfd: i32, _name: &std::ffi::CStr) -> Option<(u64, u64)> {
    None
}

fn keep_failed_project_output(file: &mut std::fs::File, path: &Path, root: &str) -> Result<PathBuf> {
    let review = Path::new(root).join("review");
    match std::fs::create_dir(&review) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(format!("review directory: {error}")),
    }
    let meta = std::fs::symlink_metadata(&review).map_err(|error| format!("review directory: {error}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("The workspace review location must be a regular directory".into());
    }
    let name = path.file_name().ok_or("Project file name must be a single file inside the selected folder")?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos();
    let slot = review.join(format!("partial-{stamp}-{}", std::process::id()));
    std::fs::create_dir(&slot).map_err(|error| format!("review directory: {error}"))?;
    let destination = slot.join(name);
    file.seek(std::io::SeekFrom::Start(0)).map_err(|error| format!("Partial project output: {error}"))?;
    let mut output = std::fs::OpenOptions::new().write(true).create_new(true).open(&destination).map_err(|error| format!("Partial project output: {error}"))?;
    let mut buf = [0u8; 65536];
    let mut copied = 0u64;
    let budget = host_byte_budget();
    loop {
        let count = file.read(&mut buf).map_err(|error| format!("Partial project output: {error}"))?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
        if copied > budget {
            return Err("Partial project output exceeds the memory budget".into());
        }
        output.write_all(&buf[..count]).map_err(|error| format!("Partial project output: {error}"))?;
    }
    output.sync_all().map_err(|error| format!("Partial project output: {error}"))?;
    let _ = delete_same_file(path, file);
    Ok(destination)
}

fn write_project_archive(tree: &str, name: &str, encoded: &str, root: &str) -> Result<Vec<u8>> {
    let bytes = network::unbase64(encoded)?;
    single_project_name(name)?;
    let (base, dir) = project_directory(tree)?;
    let path = base.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to follow a symlink out of the selected folder".into());
        }
    }
    let mut file = match host_fs::open_at(&dir, name.as_bytes(), 1 | 0x40 | 0x80 | 0x20000) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Err("The existing file was left unchanged".into()),
        Err(error) => return Err(format!("The project file could not be created: {error}")),
    };
    let created = (|| -> Result<()> {
        if file.metadata().map_err(|error| format!("The project file could not be opened: {error}"))?.file_type().is_symlink() {
            return Err("Refusing to follow a symlink out of the selected folder".into());
        }
        confirm_inside(&dir, &file, name)?;
        file.write_all(&bytes).map_err(|error| format!("The project file could not be written: {error}"))?;
        file.flush().map_err(|error| format!("The project file could not be written: {error}"))?;
        Ok(())
    })();
    if let Err(error) = created {
        let kept = keep_failed_project_output(&mut file, &path, root);
        drop(file);
        return Err(match kept {
            Ok(kept) => format!("{error} Partial output was kept at {}", kept.display()),
            Err(keep) => format!("{error} ({keep})"),
        });
    }
    drop(file);
    match read_project_file(tree, name)? {
        Some(found) if found == bytes => Ok(bytes),
        Some(_) => Err("Project readback differs from the bytes written".into()),
        None => Err("Project file was not found after writing".into()),
    }
}

fn confirm_inside(dir: &std::fs::File, file: &std::fs::File, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let dir_path = host_fs::handle_path(dir).map_err(|error| format!("The selected folder could not be opened: {error}"))?;
        let file_path = host_fs::handle_path(file).map_err(|error| format!("The project file could not be opened: {error}"))?;
        if !windows_child_path(&dir_path, &file_path, name) {
            return Err("Refusing to follow a symlink out of the selected folder".into());
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (dir, file, name);
    }
    Ok(())
}

#[cfg(windows)]
fn windows_child_path(dir_path: &Path, file_path: &Path, name: &str) -> bool {
    if windows_path_key(file_path) == windows_path_key(&dir_path.join(name)) {
        return true;
    }
    match (file_path.parent(), file_path.file_name()) {
        (Some(parent), Some(file_name)) => windows_path_key(parent) == windows_path_key(dir_path) && file_name.eq_ignore_ascii_case(std::ffi::OsStr::new(name)),
        _ => false,
    }
}

#[cfg(windows)]
fn windows_path_key(path: &Path) -> String {
    let mut text = path.to_string_lossy().replace('/', "\\");
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        text = format!(r"\\{rest}");
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_string();
    }
    text.trim_end_matches('\\').to_ascii_lowercase()
}

/// The zip selected for review, held until archive_import or archive_clear.
static PENDING_IMPORT: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

fn import_hold() -> std::sync::MutexGuard<'static, Option<Vec<u8>>> {
    PENDING_IMPORT.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn keep_import(bytes: Vec<u8>) {
    *import_hold() = Some(bytes);
}

fn take_import() -> Option<Vec<u8>> {
    import_hold().take()
}

fn clear_import() {
    *import_hold() = None;
}

/// One file, at most `limit` bytes. A larger file is refused before it is kept.
fn read_limited(path: &str, limit: u64) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|error| format!("The file could not be opened: {error}"))?;
    if !meta.is_file() {
        return Err("Select a file, not a folder".into());
    }
    if meta.len() > limit {
        return Err(format!("The selected file exceeds {} MiB", limit / (1024 * 1024)));
    }
    // The type above can change before this open. Open without blocking and
    // check the descriptor itself before reading.
    let file = open_regular_for_read(Path::new(path))?;
    let opened = file.metadata().map_err(|error| format!("The file could not be read: {error}"))?;
    if !opened.is_file() {
        return Err("Select a file, not a folder".into());
    }
    if opened.len() > limit {
        return Err(format!("The selected file exceeds {} MiB", limit / (1024 * 1024)));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(|error| format!("The file could not be read: {error}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("The selected file exceeds {} MiB", limit / (1024 * 1024)));
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
enum PortalAnswer {
    Chosen(String),
    Cancelled,
    Absent,
}

/// The session file chooser when it answers, otherwise one typed path.
#[cfg(not(windows))]
fn choose_or_prompt(title: &str, saving: bool, suggested: &str, ask_portal: bool, scripted: Option<&str>) -> Result<Option<String>> {
    #[cfg(target_os = "linux")]
    if ask_portal {
        match portal_file(title, saving, suggested)? {
            PortalAnswer::Chosen(path) => return interpret_file_line(&path, saving),
            PortalAnswer::Cancelled => return Ok(None),
            PortalAnswer::Absent => {}
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (ask_portal, title, suggested);
    if let Some(line) = scripted {
        return interpret_file_line(line, saving);
    }
    prompt_path(title, saving, suggested)
}

#[cfg(not(windows))]
fn interpret_file_line(line: &str, saving: bool) -> Result<Option<String>> {
    let choice = line.trim();
    if choice.is_empty() {
        return Ok(None);
    }
    if choice.contains('\0') {
        return Err("The selected path is empty".into());
    }
    let path = Path::new(choice);
    if saving {
        // A directory is refused before anything is written. An existing FIFO,
        // socket, or other non-regular file is refused the same way: the
        // message names the path, nothing is written, and the caller continues.
        // A regular file and a path that does not exist yet are unchanged.
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.is_dir() {
                return Err("Choose a file path".into());
            }
            if !meta.is_file() {
                return Err(format!("{choice} is not a regular file"));
            }
        }
        return Ok(Some(choice.to_string()));
    }
    let meta = std::fs::metadata(path).map_err(|error| format!("The file could not be opened: {error}"))?;
    if !meta.is_file() {
        return Err("Select a file, not a folder".into());
    }
    Ok(Some(choice.to_string()))
}

/// Bytes typed at the terminal, kept up to the same 4096-byte cap as before.
/// Valid UTF-8 is decoded losslessly. A sequence that is not UTF-8 is turned
/// into text the way this platform turns path bytes into text.
#[cfg(not(windows))]
fn read_typed_line(source: &mut impl std::io::Read) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match source.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if byte[0] != b'\r' => {
                if bytes.len() < 4096 {
                    bytes.push(byte[0]);
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(decode_typed_bytes(bytes))
}

#[cfg(not(windows))]
fn decode_typed_bytes(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let bytes = error.into_bytes();
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                std::ffi::OsStr::from_bytes(&bytes).to_string_lossy().into_owned()
            }
            #[cfg(not(unix))]
            {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        }
    }
}

#[cfg(not(windows))]
fn prompt_path(title: &str, saving: bool, suggested: &str) -> Result<Option<String>> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| "Choosing a file needs a terminal".to_string())?;
    if saving {
        writeln!(tty, "{title}\nEnter a destination path, or nothing to cancel. Suggested name: {suggested}").map_err(|error| format!("Choosing a file: {error}"))?;
    } else {
        writeln!(tty, "{title}\nEnter a file path, or nothing to cancel.").map_err(|error| format!("Choosing a file: {error}"))?;
    }
    let line = read_typed_line(&mut tty).map_err(|error| format!("Choosing a file: {error}"))?;
    interpret_file_line(&line, saving)
}

#[cfg(target_os = "linux")]
fn portal_file(title: &str, saving: bool, suggested: &str) -> Result<PortalAnswer> {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return Ok(PortalAnswer::Absent);
    }
    match portal_request(title, saving, suggested) {
        Ok(answer) => Ok(answer),
        Err(error) if error == "file chooser failed" => Err(error),
        Err(error) if error == "file chooser closed" => Ok(PortalAnswer::Cancelled),
        Err(_) => Ok(PortalAnswer::Absent),
    }
}

#[cfg(target_os = "linux")]
fn portal_request(title: &str, saving: bool, suggested: &str) -> Result<PortalAnswer> {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| "session bus did not answer".to_string())?;
    let mut stream = connect_session(&address)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2))).ok();
    bus_handshake(&mut stream)?;
    let hello = bus_call(&mut stream, 1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &[])?;
    let unique = bus_body_string(&hello)?;
    let token = format!("rllm{}", PORTAL_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sender = unique.trim_start_matches(':').replace('.', "_");
    if sender.is_empty() || !sender.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("session bus did not answer".into());
    }
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let rule = format!("type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{path}'");
    let rule_body = bus_string_body(&rule);
    bus_call(&mut stream, 2, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", &rule_body)?;
    let member = if saving { "SaveFile" } else { "OpenFile" };
    let body = chooser_body(title, saving, suggested, &token);
    let request = bus_encode_call(3, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.FileChooser", member, "ssa{sv}", &body);
    stream.write_all(&request).map_err(|_| "session bus did not answer".to_string())?;
    let mut returned = false;
    let mut signal = None;
    for _ in 0..32 {
        let incoming = bus_read_message(&mut stream, !returned)?;
        let kind = incoming.get(1).copied().unwrap_or(0);
        let reply = bus_header(&incoming, 5).ok();
        if !returned && reply.as_deref() == Some("3") {
            if kind == 3 {
                return Err("session bus did not answer".into());
            }
            if kind == 2 {
                returned = true;
                stream.set_read_timeout(Some(std::time::Duration::from_secs(120))).ok();
                if signal.is_some() {
                    break;
                }
                continue;
            }
        }
        if kind == 4 && bus_header(&incoming, 3).ok().as_deref() == Some("Response") {
            signal = Some(incoming);
            if returned {
                break;
            }
        }
    }
    let signal = signal.ok_or_else(|| "file chooser closed".to_string())?;
    let (code, uris) = portal_uris(bus_message_body(&signal)?)?;
    match code {
        0 => {
            let uri = uris.into_iter().next().ok_or_else(|| "file chooser failed".to_string())?;
            Ok(PortalAnswer::Chosen(file_uri_path(&uri)?))
        }
        1 => Ok(PortalAnswer::Cancelled),
        _ => Err("file chooser failed".into()),
    }
}

#[cfg(target_os = "linux")]
static PORTAL_TOKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(target_os = "linux")]
fn linux_open_address(url: &str) -> Result<()> {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| "Authorization could not be opened".to_string())?;
    let mut stream = connect_session(&address)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2))).ok();
    bus_handshake(&mut stream)?;
    let hello = bus_call(&mut stream, 1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &[])?;
    let unique = bus_body_string(&hello)?;
    let token = format!("rllm{}", PORTAL_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sender = unique.trim_start_matches(':').replace('.', "_");
    if sender.is_empty() || !sender.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("Authorization could not be opened".into());
    }
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let rule = format!("type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{path}'");
    bus_call(&mut stream, 2, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", &bus_string_body(&rule))?;
    let mut body = Vec::new();
    bus_put_string(&mut body, "");
    bus_put_string(&mut body, url);
    bus_put_array(&mut body, 8, |buf| {
        bus_dict_string(buf, "handle_token", &token);
    });
    let request = bus_encode_call(3, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.OpenURI", "OpenURI", "ssa{sv}", &body);
    stream.write_all(&request).map_err(|_| "Authorization could not be opened".to_string())?;
    let mut returned = false;
    let mut signal = None;
    for _ in 0..32 {
        let incoming = bus_read_message(&mut stream, !returned)?;
        let kind = incoming.get(1).copied().unwrap_or(0);
        let reply = bus_header(&incoming, 5).ok();
        if !returned && reply.as_deref() == Some("3") {
            if kind == 3 {
                return Err("Authorization could not be opened".into());
            }
            if kind == 2 {
                returned = true;
                stream.set_read_timeout(Some(std::time::Duration::from_secs(60))).ok();
                if signal.is_some() {
                    break;
                }
                continue;
            }
        }
        if kind == 4 && bus_header(&incoming, 3).ok().as_deref() == Some("Response") {
            signal = Some(incoming);
            if returned {
                break;
            }
        }
    }
    let signal = signal.ok_or_else(|| "Authorization could not be opened".to_string())?;
    let body = bus_message_body(&signal)?;
    let mut bus = Bus { bytes: body, index: 0 };
    match bus.u32()? {
        0 => Ok(()),
        _ => Err("Authorization could not be opened".into()),
    }
}

#[cfg(target_os = "linux")]
fn connect_session(address: &str) -> Result<std::os::unix::net::UnixStream> {
    for part in address.split(';') {
        if let Some(stream) = connect_bus(part.trim()) {
            return Ok(stream);
        }
    }
    Err("session bus did not answer".into())
}

#[cfg(target_os = "linux")]
fn connect_bus(part: &str) -> Option<std::os::unix::net::UnixStream> {
    let spec = part.split(',').next().unwrap_or(part);
    let (abstract_name, raw) = if let Some(path) = spec.strip_prefix("unix:path=") {
        (false, path)
    } else if let Some(name) = spec.strip_prefix("unix:abstract=") {
        (true, name)
    } else {
        return None;
    };
    let name = bus_percent_decode(raw)?;
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 107 {
        return None;
    }
    #[repr(C)]
    struct UnixAddr {
        family: u16,
        path: [u8; 108],
    }
    let mut addr = UnixAddr { family: 1, path: [0; 108] };
    let len = if abstract_name {
        addr.path[1..1 + bytes.len()].copy_from_slice(bytes);
        (2 + 1 + bytes.len()) as u32
    } else {
        addr.path[..bytes.len()].copy_from_slice(bytes);
        (2 + bytes.len() + 1) as u32
    };
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn connect(fd: i32, addr: *const UnixAddr, len: u32) -> i32;
        fn close(fd: i32) -> i32;
    }
    let fd = unsafe { socket(1, 1, 0) };
    if fd < 0 {
        return None;
    }
    if unsafe { connect(fd, &addr, len) } != 0 {
        unsafe { close(fd) };
        return None;
    }
    use std::os::fd::FromRawFd;
    Some(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn bus_percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(target_os = "linux")]
fn bus_handshake(stream: &mut std::os::unix::net::UnixStream) -> Result<()> {
    let uid = unsafe {
        extern "C" {
            fn getuid() -> u32;
        }
        getuid()
    };
    let hex: String = format!("{uid}").bytes().map(|byte| format!("{byte:02x}")).collect();
    let hello = format!("\0AUTH EXTERNAL {hex}\r\n");
    stream.write_all(hello.as_bytes()).map_err(|_| "session bus did not answer".to_string())?;
    let line = bus_sasl_line(stream)?;
    if !line.starts_with("OK ") {
        return Err("session bus did not answer".into());
    }
    stream.write_all(b"BEGIN\r\n").map_err(|_| "session bus did not answer".to_string())?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn bus_sasl_line(stream: &mut impl Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if line.len() > 512 {
            return Err("session bus did not answer".into());
        }
        match stream.read(&mut byte) {
            Ok(0) => return Err("session bus did not answer".into()),
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if byte[0] != b'\r' => line.push(byte[0]),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("session bus did not answer".into()),
        }
    }
    String::from_utf8(line).map_err(|_| "session bus did not answer".to_string())
}

#[cfg(target_os = "linux")]
fn bus_call(stream: &mut std::os::unix::net::UnixStream, serial: u32, dest: &str, path: &str, iface: &str, member: &str, signature: &str, body: &[u8]) -> Result<Vec<u8>> {
    let msg = bus_encode_call(serial, dest, path, iface, member, signature, body);
    stream.write_all(&msg).map_err(|_| "session bus did not answer".to_string())?;
    for _ in 0..8 {
        let incoming = bus_read_message(stream, true)?;
        let kind = incoming.first().map(|_| incoming[1]).unwrap_or(0);
        let reply = bus_header(&incoming, 5).ok();
        if reply.as_deref() == Some(&serial.to_string()) && (kind == 2 || kind == 3) {
            if kind == 3 {
                return Err("session bus did not answer".into());
            }
            return Ok(incoming);
        }
    }
    Err("session bus did not answer".into())
}

#[cfg(target_os = "linux")]
fn bus_read_message(stream: &mut impl Read, setup: bool) -> Result<Vec<u8>> {
    let fail = if setup { "session bus did not answer" } else { "file chooser closed" };
    let mut fixed = [0u8; 12];
    bus_read_exact(stream, &mut fixed, fail)?;
    if fixed[0] != b'l' || fixed[3] != 1 {
        return Err(fail.into());
    }
    let body_len = u32::from_le_bytes(fixed[4..8].try_into().unwrap()) as usize;
    let mut len_buf = [0u8; 4];
    bus_read_exact(stream, &mut len_buf, fail)?;
    let fields_len = u32::from_le_bytes(len_buf) as usize;
    if fields_len > 65536 || body_len > 1024 * 1024 {
        return Err(fail.into());
    }
    let mut msg = Vec::with_capacity(16 + fields_len + body_len + 8);
    msg.extend_from_slice(&fixed);
    msg.extend_from_slice(&len_buf);
    let mut fields = vec![0u8; fields_len];
    bus_read_exact(stream, &mut fields, fail)?;
    msg.extend_from_slice(&fields);
    while msg.len() % 8 != 0 {
        let mut pad = [0u8; 1];
        bus_read_exact(stream, &mut pad, fail)?;
        msg.push(pad[0]);
    }
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        bus_read_exact(stream, &mut body, fail)?;
    }
    msg.extend_from_slice(&body);
    Ok(msg)
}

#[cfg(target_os = "linux")]
fn bus_read_exact(stream: &mut impl Read, buf: &mut [u8], fail: &str) -> Result<()> {
    let mut at = 0;
    while at < buf.len() {
        match stream.read(&mut buf[at..]) {
            Ok(0) => return Err(fail.into()),
            Ok(n) => at += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(fail.into()),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn bus_encode_call(serial: u32, dest: &str, path: &str, iface: &str, member: &str, signature: &str, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&[b'l', 1, 0, 1]);
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    bus_put_array(&mut msg, 8, |buf| {
        bus_header_field(buf, 1, "o", |out| bus_put_string(out, path));
        bus_header_field(buf, 6, "s", |out| bus_put_string(out, dest));
        bus_header_field(buf, 2, "s", |out| bus_put_string(out, iface));
        bus_header_field(buf, 3, "s", |out| bus_put_string(out, member));
        if !signature.is_empty() {
            bus_header_field(buf, 8, "g", |out| bus_put_signature(out, signature));
        }
    });
    bus_pad(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

#[cfg(target_os = "linux")]
fn chooser_body(title: &str, saving: bool, suggested: &str, token: &str) -> Vec<u8> {
    let mut body = Vec::new();
    bus_put_string(&mut body, "");
    bus_put_string(&mut body, title);
    bus_put_array(&mut body, 8, |buf| {
        bus_dict_string(buf, "handle_token", token);
        bus_dict_bool(buf, "multiple", false);
        if saving && !suggested.is_empty() {
            bus_dict_string(buf, "current_name", suggested);
        }
    });
    body
}

#[cfg(target_os = "linux")]
fn bus_string_body(value: &str) -> Vec<u8> {
    let mut body = Vec::new();
    bus_put_string(&mut body, value);
    body
}

#[cfg(target_os = "linux")]
fn bus_pad(buf: &mut Vec<u8>, align: usize) {
    let extra = (align - (buf.len() % align)) % align;
    buf.extend(std::iter::repeat(0).take(extra));
}

#[cfg(target_os = "linux")]
fn bus_put_u32(buf: &mut Vec<u8>, value: u32) {
    bus_pad(buf, 4);
    buf.extend_from_slice(&value.to_le_bytes());
}

#[cfg(target_os = "linux")]
fn bus_put_string(buf: &mut Vec<u8>, value: &str) {
    bus_put_u32(buf, value.len() as u32);
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
}

#[cfg(target_os = "linux")]
fn bus_put_signature(buf: &mut Vec<u8>, value: &str) {
    buf.push(value.len() as u8);
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
}

#[cfg(target_os = "linux")]
fn bus_put_array(buf: &mut Vec<u8>, element_align: usize, fill: impl FnOnce(&mut Vec<u8>)) {
    bus_pad(buf, 4);
    let len_at = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes());
    bus_pad(buf, element_align);
    let start = buf.len();
    fill(buf);
    let len = (buf.len() - start) as u32;
    buf[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
}

#[cfg(target_os = "linux")]
fn bus_header_field(buf: &mut Vec<u8>, code: u8, signature: &str, write_value: impl FnOnce(&mut Vec<u8>)) {
    bus_pad(buf, 8);
    buf.push(code);
    bus_put_signature(buf, signature);
    write_value(buf);
}

#[cfg(target_os = "linux")]
fn bus_dict_string(buf: &mut Vec<u8>, key: &str, value: &str) {
    bus_pad(buf, 8);
    bus_put_string(buf, key);
    bus_put_signature(buf, "s");
    bus_put_string(buf, value);
}

#[cfg(target_os = "linux")]
fn bus_dict_bool(buf: &mut Vec<u8>, key: &str, value: bool) {
    bus_pad(buf, 8);
    bus_put_string(buf, key);
    bus_put_signature(buf, "b");
    bus_put_u32(buf, u32::from(value));
}

#[cfg(target_os = "linux")]
struct Bus<'a> {
    bytes: &'a [u8],
    index: usize,
}

#[cfg(target_os = "linux")]
impl<'a> Bus<'a> {
    fn align(&mut self, n: usize) -> Result<()> {
        let pad = (n - (self.index % n)) % n;
        self.index = self.index.checked_add(pad).ok_or("session bus did not answer")?;
        if self.index > self.bytes.len() {
            return Err("session bus did not answer".into());
        }
        Ok(())
    }
    fn byte(&mut self) -> Result<u8> {
        let value = *self.bytes.get(self.index).ok_or("session bus did not answer")?;
        self.index += 1;
        Ok(value)
    }
    fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        let raw = self.bytes.get(self.index..self.index + 4).ok_or("session bus did not answer")?;
        self.index += 4;
        Ok(u32::from_le_bytes(raw.try_into().unwrap()))
    }
    fn text(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        if n > 1024 * 1024 {
            return Err("session bus did not answer".into());
        }
        let raw = self.bytes.get(self.index..self.index + n).ok_or("session bus did not answer")?;
        self.index += n;
        if self.byte()? != 0 {
            return Err("session bus did not answer".into());
        }
        String::from_utf8(raw.to_vec()).map_err(|_| "session bus did not answer".into())
    }
    fn signature(&mut self) -> Result<String> {
        let n = self.byte()? as usize;
        if n > 255 {
            return Err("session bus did not answer".into());
        }
        let raw = self.bytes.get(self.index..self.index + n).ok_or("session bus did not answer")?;
        self.index += n;
        if self.byte()? != 0 {
            return Err("session bus did not answer".into());
        }
        String::from_utf8(raw.to_vec()).map_err(|_| "session bus did not answer".into())
    }
}

#[cfg(target_os = "linux")]
fn bus_header(msg: &[u8], code: u8) -> Result<String> {
    if msg.len() < 16 {
        return Err("session bus did not answer".into());
    }
    let fields_len = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
    let mut bus = Bus { bytes: msg, index: 16 };
    let end = 16 + fields_len;
    let mut found = None;
    while bus.index < end {
        bus.align(8)?;
        if bus.index >= end {
            break;
        }
        let field = bus.byte()?;
        let sig = bus.signature()?;
        let value = match sig.as_str() {
            "s" | "o" => bus.text()?,
            "g" => bus.signature()?,
            "u" => bus.u32()?.to_string(),
            _ => return Err("session bus did not answer".into()),
        };
        if field == code {
            found = Some(value);
        }
    }
    found.ok_or_else(|| "session bus did not answer".into())
}

#[cfg(target_os = "linux")]
fn bus_message_body(msg: &[u8]) -> Result<&[u8]> {
    if msg.len() < 16 {
        return Err("session bus did not answer".into());
    }
    let fields_len = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
    let body_len = u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize;
    let header = (16 + fields_len + 7) & !7;
    msg.get(header..header + body_len).ok_or_else(|| "session bus did not answer".into())
}

#[cfg(target_os = "linux")]
fn bus_body_string(msg: &[u8]) -> Result<String> {
    let mut bus = Bus { bytes: bus_message_body(msg)?, index: 0 };
    bus.text()
}

#[cfg(target_os = "linux")]
fn portal_uris(body: &[u8]) -> Result<(u32, Vec<String>)> {
    let mut bus = Bus { bytes: body, index: 0 };
    let code = bus.u32()?;
    let count = bus.u32()? as usize;
    bus.align(8)?;
    let end = bus.index.checked_add(count).ok_or("session bus did not answer")?;
    if end > body.len() {
        return Err("session bus did not answer".into());
    }
    let mut uris = Vec::new();
    while bus.index < end {
        bus.align(8)?;
        if bus.index >= end {
            break;
        }
        let key = bus.text()?;
        let sig = bus.signature()?;
        if key == "uris" && sig == "as" {
            uris = bus_string_array(&mut bus)?;
        } else {
            bus_skip(&mut bus, &sig)?;
        }
    }
    Ok((code, uris))
}

#[cfg(target_os = "linux")]
fn bus_string_array(bus: &mut Bus<'_>) -> Result<Vec<String>> {
    let count = bus.u32()? as usize;
    bus.align(4)?;
    let end = bus.index.checked_add(count).ok_or("session bus did not answer")?;
    if end > bus.bytes.len() {
        return Err("session bus did not answer".into());
    }
    let mut out = Vec::new();
    while bus.index < end {
        out.push(bus.text()?);
    }
    if bus.index != end {
        return Err("session bus did not answer".into());
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn bus_skip(bus: &mut Bus<'_>, sig: &str) -> Result<()> {
    match sig {
        "y" => { bus.byte()?; }
        "b" | "u" | "i" => { bus.u32()?; }
        "s" | "o" => { bus.text()?; }
        "g" => { bus.signature()?; }
        "as" => { bus_string_array(bus)?; }
        _ => return Err("session bus did not answer".into()),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn file_uri_path(uri: &str) -> Result<String> {
    let rest = uri.strip_prefix("file://").ok_or("The selected file is not a local path")?;
    let path = if let Some(path) = rest.strip_prefix("localhost") {
        path
    } else if rest.starts_with('/') {
        rest
    } else {
        return Err("The selected file is not a local path".into());
    };
    let bytes = path.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| "The selected file path is not UTF-8")?;
            let value = u8::from_str_radix(hex, 16).map_err(|_| "The selected file path is not UTF-8")?;
            out.push(value);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8(out).map_err(|_| "The selected file path is not UTF-8".to_string())?;
    if text.is_empty() {
        return Err("The selected file path is empty".into());
    }
    Ok(text)
}

/// Asks for one file. `Ok(None)` means the person closed the dialog.
fn choose_file(title: &str, files: Files) -> Result<Option<String>> {
    #[cfg(windows)]
    return window::choose(title, files);
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    if window::showing() {
        return window::choose(title, files);
    }
    #[cfg(not(windows))]
    {
        let _ = files;
        choose_or_prompt(title, false, "", true, None)
    }
}

/// One project ZIP through the existing open dialog. `Ok(None)` means it was closed.
fn choose_zip() -> Result<Option<String>> {
    choose_file("Select a project ZIP", Files::Attachment)
}

/// Asks where to save a file. `Ok(None)` means the person closed the dialog.
fn save_file(title: &str, name: &str) -> Result<Option<String>> {
    #[cfg(windows)]
    return window::save(title, name);
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    if window::showing() {
        return window::save(title, name);
    }
    #[cfg(not(windows))]
    choose_or_prompt(title, true, name, true, None)
}

/// A chosen text file, refused when it is too large or not UTF-8 text.
fn read_text(path: &str, limit: u64) -> Result<String> {
    let bytes = read_path_limited(Path::new(path), limit)?;
    match String::from_utf8(bytes) {
        Ok(content) if !content.contains('\0') => Ok(content),
        _ => Err("The selected file is not UTF-8 text".into()),
    }
}

/// Where a prepared export waits, sealed with the state key, until the person
/// chooses its destination: the file and the key that seals it.
static EXPORT_STORE: std::sync::OnceLock<(PathBuf, [u8; 32])> = std::sync::OnceLock::new();

fn export_store() -> Result<&'static (PathBuf, [u8; 32])> {
    EXPORT_STORE.get().ok_or_else(|| "The export store is not open".to_string())
}

/// The connection transfer seals and opens its document with the state key.
/// The key is added here, in the platform that holds it; it never enters the
/// state and never leaves this process.
fn state_key_inputs(action: &str, inputs: &Json) -> Result<Option<Json>> {
    if action != "connections_export" && action != "connection_import_result" {
        return Ok(None);
    }
    let (_, key) = export_store()?;
    // A request without an inputs object carries none, so the key needs an
    // object of its own to travel in.
    let mut inputs = match inputs {
        Obj(_) => inputs.clone(),
        _ => obj(vec![]),
    };
    put(&mut inputs, "connection_key", s(&network::b64(key)));
    Ok(Some(inputs))
}

fn export_stage(effect: &Json, bytes: &[u8]) -> Result<()> {
    let (path, key) = export_store()?;
    let record = obj(vec![
        ("ticket", get(effect, "ticket").clone()),
        ("name", get(effect, "name").clone()),
        ("mime", get(effect, "mime").clone()),
        ("data", s(&network::b64(bytes))),
    ]);
    let sealed = state_crypto::seal(record.string().as_bytes(), key)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("Export snapshot: {error}"))?;
    }
    std::fs::write(path, sealed).map_err(|error| format!("Export snapshot: {error}"))
}

/// The staged export for a ticket: its suggested file name and its bytes.
fn export_load(ticket: &str) -> Result<(String, Vec<u8>)> {
    let (path, key) = export_store()?;
    let file = std::fs::File::open(path).map_err(|_| "Saved snapshot is unavailable or changed".to_string())?;
    let sealed = read_file_limited(&file, host_byte_budget()).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            "Saved snapshot exceeds the memory budget".to_string()
        } else {
            "Saved snapshot is unavailable or changed".to_string()
        }
    })?;
    let plain = String::from_utf8(state_crypto::open(&sealed, key)?).map_err(|_| "Saved snapshot is not UTF-8".to_string())?;
    let record = parse(&plain)?;
    if ticket.is_empty() || text(&record, "ticket") != ticket {
        return Err("Saved snapshot is unavailable or changed".into());
    }
    Ok((text(&record, "name"), network::unbase64(&text(&record, "data"))?))
}

/// Removes the staged export. Another ticket's snapshot is left alone.
fn export_clear(ticket: &str) -> Result<()> {
    let (path, _) = export_store()?;
    match export_load(ticket) {
        Ok(_) => std::fs::remove_file(path).map_err(|error| format!("Export snapshot: {error}")),
        Err(_) if !path.exists() => Ok(()),
        Err(error) => Err(error),
    }
}
/// Prepare the selected file for the same conversation callback used on Android.
fn attachment(root: &str, ticket: &Json) -> (&'static str, Json) {
    let failed = |error: String| ("document_failure", obj(vec![("document_ticket", ticket.clone()), ("error", s(&error))]));
    let path = match choose_file("Attach image or file", Files::Attachment) {
        Ok(Some(path)) => path,
        Ok(None) => return ("document_cancel", obj(vec![("document_ticket", ticket.clone())])),
        Err(error) => return failed(error),
    };
    attachment_from_path(root, ticket, &path)
}

fn attachment_from_path(root: &str, ticket: &Json, path: &str) -> (&'static str, Json) {
    let failed = |error: String| ("document_failure", obj(vec![("document_ticket", ticket.clone()), ("error", s(&error))]));
    let size = match std::fs::metadata(&path) {
        Ok(found) if found.is_file() => found.len(),
        Ok(_) => return failed("Select a file, not a folder".into()),
        Err(error) => return failed(format!("The file could not be opened: {error}")),
    };
    let bytes = match std::fs::read(&path).map_err(|error| format!("The file could not be read: {error}")) {
        Ok(bytes) => bytes,
        Err(error) => return failed(error),
    };
    let mut name: String = Path::new(&path).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default().chars().filter(|letter| !letter.is_control()).take(128).collect();
    if name.is_empty() {
        name = "Selected file".into();
    }
    let png = bytes.starts_with(&[137, 80, 78, 71]);
    let jpeg = bytes.starts_with(&[255, 216]);
    if png || jpeg {
        return (
            "image_result",
            obj(vec![
                ("document_ticket", ticket.clone()),
                ("name", s(&name)),
                ("mime", s(if png { "image/png" } else { "image/jpeg" })),
                ("bytes", Num(bytes.len().to_string())),
                ("data", s(&network::b64(&bytes))),
            ]),
        );
    }
    let content = match file_attachment::inline(&bytes) {
        Some(text) => text.to_owned(),
        None => {
            let extension = Path::new(&name).extension().and_then(|s| s.to_str())
                .filter(|s| s.len() <= 12 && s.bytes().all(|b| b.is_ascii_alphanumeric())).unwrap_or("bin");
            let suffix = match state_crypto::random_bytes(12) {
                Ok(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                Err(error) => return failed(error),
            };
            let stored = format!("rllm-attachment-{suffix}.{extension}");
            let destination = Path::new(root).join(&stored);
            let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(&destination) {
                Ok(file) => file,
                Err(error) => return failed(format!("Could not stage attachment: {error}")),
            };
            if let Err(error) = std::io::Write::write_all(&mut file, &bytes).and_then(|_| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(destination);
                return failed(format!("Could not save the complete attachment: {error}"));
            }
            file_attachment::preview(&name, &stored, &bytes, "")
        }
    };
    ("document_result", obj(vec![("document_ticket", ticket.clone()), ("content", s(&content))]))
}

fn prove(root: &str, tool: &str, args: Json) -> Result<String> {
    device_folder_tool(&obj(vec![("tool", s(tool)), ("args", args)]), root).map_err(|error| format!("{tool}: {error}"))
}

// pins the storage directory with the ordinary file lock, which works on the
// other hosts. A directory lock is held on a named semaphore instead. A lock
// on a regular file stays on the system call.
#[cfg(windows)]
static ORIGINAL_LOCK_FILE: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(windows)]
static ORIGINAL_UNLOCK_FILE: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(windows)]
static ORIGINAL_CLOSE_HANDLE: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(windows)]
static DIRECTORY_LOCKS: std::sync::Mutex<std::collections::BTreeMap<isize, isize>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
#[cfg(windows)]
static DIRECTORY_LOCK_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(windows)]


fn directory_lock_name(handle: *mut std::ffi::c_void) -> Option<String> {
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(handle: *mut std::ffi::c_void, class: i32, info: *mut std::ffi::c_void, size: u32) -> i32;
    }
    #[repr(C)]
    struct Tag { attributes: u32, reparse: u32 }
    let mut tag = Tag { attributes: 0, reparse: 0 };
    if unsafe { GetFileInformationByHandleEx(handle, 9, (&mut tag as *mut Tag).cast(), 8) } == 0 || tag.attributes & 0x10 == 0 {
        return None;
    }
    #[repr(C)]
    struct FileId { volume: u64, file: [u8; 16] }
    let mut id = FileId { volume: 0, file: [0; 16] };
    if unsafe { GetFileInformationByHandleEx(handle, 18, (&mut id as *mut FileId).cast(), 24) } == 0 {
        return None;
    }
    let hex: String = id.file.iter().map(|byte| format!("{byte:02x}")).collect();
    Some(format!("Local\\rllm-{:016x}-{hex}", id.volume))
}

#[cfg(windows)]
fn release_directory_lock(file: *mut std::ffi::c_void) -> bool {
    use std::sync::atomic::Ordering;
    let semaphore = DIRECTORY_LOCKS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&(file as isize));
    let Some(semaphore) = semaphore else { return false; };
    DIRECTORY_LOCK_COUNT.fetch_sub(1, Ordering::Release);
    unsafe extern "system" {
        fn ReleaseSemaphore(handle: isize, release: i32, previous: *mut i32) -> i32;
    }
    unsafe { ReleaseSemaphore(semaphore, 1, std::ptr::null_mut()); }
    let original = ORIGINAL_CLOSE_HANDLE.load(Ordering::Relaxed);
    if !original.is_null() {
        let original: unsafe extern "system" fn(isize) -> i32 = unsafe { std::mem::transmute(original) };
        unsafe { original(semaphore); }
    }
    true
}

#[cfg(windows)]
unsafe extern "system" fn hooked_lock_file(file: *mut std::ffi::c_void, flags: u32, reserved: u32, low: u32, high: u32, overlapped: *mut u8) -> i32 {
    use std::sync::atomic::Ordering;
    type LockFn = unsafe extern "system" fn(*mut std::ffi::c_void, u32, u32, u32, u32, *mut u8) -> i32;
    unsafe extern "system" {
        fn CreateSemaphoreW(security: *mut std::ffi::c_void, initial: i32, maximum: i32, name: *const u16) -> isize;
        fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
        fn ReleaseSemaphore(handle: isize, release: i32, previous: *mut i32) -> i32;
        fn SetLastError(code: u32);
    }
    let original = ORIGINAL_LOCK_FILE.load(Ordering::Relaxed);
    let call_original = | | -> i32 {
        if original.is_null() {
            unsafe { SetLastError(1); }
            return 0;
        }
        let original: LockFn = unsafe { std::mem::transmute(original) };
        unsafe { original(file, flags, reserved, low, high, overlapped) }
    };
    if low != u32::MAX || high != u32::MAX {
        return call_original();
    }
    let Some(name) = directory_lock_name(file) else { return call_original(); };
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let semaphore = unsafe { CreateSemaphoreW(std::ptr::null_mut(), 1, 1, wide.as_ptr()) };
    if semaphore == 0 {
        return call_original();
    }
    let wait = if flags & 1 == 0 { u32::MAX } else { 0 };
    let status = unsafe { WaitForSingleObject(semaphore, wait) };
    if status != 0 {
        let original = ORIGINAL_CLOSE_HANDLE.load(Ordering::Relaxed);
        if !original.is_null() {
            let original: unsafe extern "system" fn(isize) -> i32 = unsafe { std::mem::transmute(original) };
            unsafe { original(semaphore); }
        }
        unsafe { SetLastError(33); }
        return 0;
    }
    let mut held = DIRECTORY_LOCKS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if held.contains_key(&(file as isize)) {
        drop(held);
        unsafe { ReleaseSemaphore(semaphore, 1, std::ptr::null_mut()); }
        let original = ORIGINAL_CLOSE_HANDLE.load(Ordering::Relaxed);
        if !original.is_null() {
            let original: unsafe extern "system" fn(isize) -> i32 = unsafe { std::mem::transmute(original) };
            unsafe { original(semaphore); }
        }
        unsafe { SetLastError(33); }
        return 0;
    }
    held.insert(file as isize, semaphore);
    DIRECTORY_LOCK_COUNT.fetch_add(1, Ordering::Release);
    1
}

#[cfg(windows)]
unsafe extern "system" fn hooked_unlock_file(file: *mut std::ffi::c_void, reserved: u32, low: u32, high: u32, overlapped: *mut u8) -> i32 {
    use std::sync::atomic::Ordering;
    type UnlockFn = unsafe extern "system" fn(*mut std::ffi::c_void, u32, u32, u32, *mut u8) -> i32;
    if release_directory_lock(file) {
        return 1;
    }
    let original = ORIGINAL_UNLOCK_FILE.load(Ordering::Relaxed);
    if original.is_null() {
        return 0;
    }
    let original: UnlockFn = unsafe { std::mem::transmute(original) };
    unsafe { original(file, reserved, low, high, overlapped) }
}

#[cfg(windows)]
unsafe extern "system" fn hooked_close_handle(handle: isize) -> i32 {
    use std::sync::atomic::Ordering;
    type CloseFn = unsafe extern "system" fn(isize) -> i32;
    if DIRECTORY_LOCK_COUNT.load(Ordering::Acquire) != 0 {
        release_directory_lock(handle as *mut std::ffi::c_void);
    }
    let original = ORIGINAL_CLOSE_HANDLE.load(Ordering::Relaxed);
    if original.is_null() {
        return 0;
    }
    let original: CloseFn = unsafe { std::mem::transmute(original) };
    unsafe { original(handle) }
}

#[cfg(windows)]
fn import_name(base: *mut u8, image: usize, entry: usize) -> Option<Vec<u8>> {
    if entry & (1 << (usize::BITS - 1)) != 0 {
        return None;
    }
    let mut cursor = (entry as u32).checked_add(2)? as usize;
    if cursor >= image {
        return None;
    }
    let mut bytes = Vec::new();
    while cursor < image && bytes.len() < 80 {
        let unit = unsafe { *base.add(cursor) };
        if unit == 0 {
            break;
        }
        bytes.push(unit);
        cursor += 1;
    }
    Some(bytes)
}

#[cfg(windows)]
unsafe extern "C" fn install_directory_lock() {
    use std::sync::atomic::Ordering;
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn VirtualProtect(address: *mut std::ffi::c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
    }
    unsafe {
        let base = GetModuleHandleW(std::ptr::null()) as *mut u8;
        if base.is_null() {
            return;
        }
        let lfanew = std::ptr::read_unaligned(base.add(0x3c).cast::<i32>());
        if lfanew <= 0 || lfanew > 1_048_576 {
            return;
        }
        let nt = base.add(lfanew as usize);
        let magic = std::ptr::read_unaligned(nt.add(24).cast::<u16>());
        // PE32 and PE32+ place the import directory at different offsets.
        let import_offset = match (magic, std::mem::size_of::<usize>()) {
            (0x10b, 4) => 104,
            (0x20b, 8) => 120,
            _ => return,
        };
        let thunk_size = std::mem::size_of::<usize>();
        let image = std::ptr::read_unaligned(nt.add(80).cast::<u32>()) as usize;
        if image < 256 || image > 64 * 1024 * 1024 {
            return;
        }
        let import_rva = std::ptr::read_unaligned(nt.add(24 + import_offset).cast::<u32>()) as usize;
        if import_rva == 0 || import_rva >= image {
            return;
        }
        let mut desc_at = import_rva;
        for _ in 0..256 {
            if desc_at.saturating_add(20) > image {
                break;
            }
            let desc = base.add(desc_at);
            let original = std::ptr::read_unaligned(desc.cast::<u32>());
            let name_rva = std::ptr::read_unaligned(desc.add(12).cast::<u32>());
            let thunk_rva = std::ptr::read_unaligned(desc.add(16).cast::<u32>());
            if original == 0 && name_rva == 0 && thunk_rva == 0 {
                break;
            }
            let mut name_at = if original == 0 { thunk_rva as usize } else { original as usize };
            let mut slot_at = thunk_rva as usize;
            for _ in 0..4096 {
                if name_at == 0 || slot_at == 0 || name_at.saturating_add(thunk_size) > image || slot_at.saturating_add(thunk_size) > image {
                    break;
                }
                let entry = std::ptr::read_unaligned(base.add(name_at).cast::<usize>());
                if entry == 0 {
                    break;
                }
                if let Some(bytes) = import_name(base, image, entry) {
                    let chosen = if bytes == b"LockFileEx" {
                        Some((&ORIGINAL_LOCK_FILE, hooked_lock_file as *const () as usize))
                    } else if bytes == b"UnlockFileEx" {
                        Some((&ORIGINAL_UNLOCK_FILE, hooked_unlock_file as *const () as usize))
                    } else if bytes == b"CloseHandle" {
                        Some((&ORIGINAL_CLOSE_HANDLE, hooked_close_handle as *const () as usize))
                    } else {
                        None
                    };
                    if let Some((store, replacement)) = chosen {
                        let slot = base.add(slot_at).cast::<usize>();
                        let current = *slot;
                        if current != 0 && current != replacement {
                            if store.load(Ordering::Relaxed).is_null() {
                                store.store(current as *mut std::ffi::c_void, Ordering::Relaxed);
                            }
                            let mut old = 0u32;
                            if VirtualProtect(slot.cast(), std::mem::size_of::<usize>(), 0x04, &mut old) != 0 {
                                *slot = replacement;
                                VirtualProtect(slot.cast(), std::mem::size_of::<usize>(), old, &mut old);
                            }
                        }
                    }
                }
                name_at += thunk_size;
                slot_at += thunk_size;
            }
            let Some(next) = desc_at.checked_add(20) else { break; };
            if next >= image {
                break;
            }
            desc_at = next;
        }
    }
}

#[cfg(windows)]
#[used]
#[link_section = ".CRT$XCU"]
static INSTALL_DIRECTORY_LOCK: unsafe extern "C" fn() = install_directory_lock;

fn is_pipe_closed(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::BrokenPipe
        || matches!(error.raw_os_error(), Some(232 | 109))
}

fn is_gui_mode(args: &[std::ffi::OsString]) -> bool {
    !has_flag(args, "--mcp")
        && !has_flag(args, "--stdio")
        && !has_flag(args, "--check")
        && !has_flag(args, "--linked")
        && !has_flag(args, "--scene-report")
        && !has_flag(args, "--write-icon")
        && !has_flag(args, "--jsonl")
        && !has_flag(args, "--tls-self-check")
        && !has_flag(args, "--self-continue")
}

fn write_stdout_line(line: &str) -> Result<bool> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    match handle
        .write_all(line.as_bytes())
        .and_then(|_| handle.write_all(b"\n"))
        .and_then(|_| handle.flush())
    {
        Ok(()) => Ok(true),
        Err(error) if is_pipe_closed(&error) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn write_stderr_line(line: &str) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(line.as_bytes());
    let _ = handle.write_all(b"\n");
    let _ = handle.flush();
}

fn jsonl_session() -> Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut writer = std::io::BufWriter::new(stdout.lock());
    while let Some(line) = next_line_bounded(&mut reader, 8 * 1024 * 1024)? {
        if line.trim().is_empty() {
            continue;
        }
        let output = match parse(&line) {
            Ok(value) if field(&value, "op").unwrap_or("") == "self_chain" => match self_build::chain(&value, &|| false) {
                Ok(text) => obj(vec![("value", s(&text))]),
                Err(error) => obj(vec![("error", s(&error))]),
            },
            Ok(_) => match parse(&envelope(&line)) {
                Ok(value) => value,
                Err(error) => obj(vec![("error", s(&error))]),
            },
            Err(error) => obj(vec![("error", s(&error))]),
        };
        if let Err(error) = writer
            .write_all(output.string().as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
        {
            if is_pipe_closed(&error) {
                break;
            }
            return Err(error.to_string());
        }
    }
    Ok(())
}

fn main() {
    let args = arguments();
    #[cfg(windows)]
    if !is_gui_mode(&args) {
        attach_parent_console();
    }
    if let Err(error) = validate_cli_args(&args) {
        #[cfg(windows)]
        attach_parent_console();
        write_stderr_line(&error);
        std::process::exit(1);
    }
    if has_flag(&args, "--help") || has_flag(&args, "-h") {
        #[cfg(windows)]
        attach_parent_console();
        let _ = write_stdout_line(
            "RLLM-Desktop\n\n\
Usage: RLLM-Desktop [options]\n\n\
Options:\n\
  --mcp                        Serve the harness over MCP on standard input and output\n\
  --stdio                      Drive the runtime one JSON action per line on standard input\n\
  --check                      Run the self-test against a scratch vault\n\
  --linked                     Wait for shared tasks (requires link_start)\n\
  --state <path>               Saved state file (default: state.bin in the data directory)\n\
  --state-dir <dir>            State directory containing state.bin and key\n\
  --key <path>                 State key file (default: key in the data directory)\n\
  --root <path>                Workspace root (default: the current directory)\n\
  --turn-step-budget <n>       Per-turn tool-step budget (0 = unlimited, default 24)\n\
  --turn-time-budget <secs>    Per-turn time budget in seconds (0 = unlimited, default 180)\n\
  --stream-stall-timeout <sec> Model stream stall timeout in seconds (default 90)\n\
  --help, -h                   Show this help and exit",
        );
        return;
    }
    if let Ok((step_budget, time_budget, stall_timeout)) = parse_budget_cli_args(&args) {
        turn_budget::set_cli_overrides(step_budget, time_budget, stall_timeout);
    }
    if has_flag(&args, "--self-continue") {
        let _ = write_stdout_line(&self_build::continuation_report());
        return;
    }
    if has_flag(&args, "--jsonl") {
        if let Err(error) = jsonl_session() {
            write_stderr_line(&error);
            std::process::exit(1);
        }
        return;
    }
    if has_flag(&args, "--tls-self-check") {
        match tls_client::Client::primitive_self_check() {
            Ok(()) => {
                let _ = write_stdout_line("tls primitives ok");
                std::process::exit(0);
            }
            Err(error) => {
                write_stderr_line(&error);
                std::process::exit(1);
            }
        }
    }
    if let Err(error) = run(&args) {
        #[cfg(windows)]
        if is_gui_mode(&args) {
            report(&error);
            std::process::exit(1);
        }
        write_stderr_line(&error);
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn report(error: &str) {
    use std::os::windows::ffi::OsStrExt;
    let directory = data_directory();
    let _ = std::fs::create_dir_all(&directory);
    let _ = std::fs::write(directory.join("startup-error.txt"), error);
    let text: Vec<u16> = std::ffi::OsStr::new(error).encode_wide().chain(std::iter::once(0)).collect();
    let title: Vec<u16> = std::ffi::OsStr::new("RLLM").encode_wide().chain(std::iter::once(0)).collect();
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(hwnd: isize, text: *const u16, title: *const u16, kind: u32) -> i32;
    }
    unsafe { MessageBoxW(0, text.as_ptr(), title.as_ptr(), 0x10); }
}

fn next_line_bounded(reader: &mut impl std::io::BufRead, limit: usize) -> Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if is_pipe_closed(&error) => {
                if line.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Err(error) => return Err(format!("Input: {error}")),
        };
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.unwrap_or(available.len());
        if count > limit - line.len() {
            return Err("JSON request exceeds the memory budget".into());
        }
        let len = line.len() + count;
        if len > line.capacity() {
            let capacity = line.capacity().saturating_mul(2).max(len).min(limit);
            line.try_reserve_exact(capacity - line.len())
                .map_err(|_| "Insufficient memory to read the JSON request")?;
        }
        line.extend_from_slice(&available[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map(Some).map_err(|_| "Input is not UTF-8".to_string())
}

fn clean_stdio_line(line: &str) -> &str {
    line.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace()).trim()
}

fn parse_stdio_request(line: &str) -> Result<Json> {
    // The reader has already admitted this line against the host memory budget.
    let cleaned = clean_stdio_line(line);
    if cleaned.is_empty() {
        return Err("Invalid stdio JSON request (Empty input)".into());
    }
    let mut preview: String = cleaned.chars().take(120).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if cleaned.chars().count() > 120 {
        preview.push_str("...");
    }
    let mut parser = Parser { b: cleaned.as_bytes(), i: 0 };
    let request = parser.value(0).map_err(|error| format!("Invalid stdio JSON request ({error}): {preview}"))?;
    parser.ws();
    if parser.i != cleaned.len() {
        return Err(format!("Invalid stdio JSON request (Trailing JSON data): {preview}"));
    }
    Ok(request)
}

thread_local! {
    static EXPECTED_REFUSAL_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn with_expected_refusal<T>(run: impl FnOnce() -> T) -> T {
    EXPECTED_REFUSAL_CHECK.with(|flag| {
        let prior = flag.replace(true);
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                EXPECTED_REFUSAL_CHECK.with(|flag| flag.set(self.0));
            }
        }
        let _reset = Reset(prior);
        run()
    })
}

fn run(args: &[std::ffi::OsString]) -> Result<()> {
    let _gateway_on_exit = GatewayOnExit;
    let (cli_steps, cli_time, cli_stall) = parse_budget_cli_args(args)?;
    turn_budget::set_cli_overrides(cli_steps, cli_time, cli_stall);
    #[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
    if has_flag(args, "--scene-report") {
        return window::write_scene_report();
    }
    #[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
    if let Some(path) = option_path(args, "--write-icon")? {
        return std::fs::write(&path, window::icon_file()?).map_err(|error| format!("{}: {error}", path.display()));
    }
    let explicit_root = option_path(args, "--root")?;
    let state_dir = option_path(args, "--state-dir")?;
    if has_flag(args, "--check") {
        // Isolate every self-test artifact (vault, key, workspace, and voice capture)
        // inside a scratch directory so neither cwd nor --root is ever mutated.
        let base = match &state_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)
                    .map_err(|error| format!("State directory {}: {error}", dir.display()))?;
                dir.clone()
            }
            None => std::env::temp_dir(),
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let scratch = base.join(format!("rllm-check-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&scratch).map_err(|error| format!("Self-test folder: {error}"))?;
        struct ScratchCleanup(PathBuf);
        impl Drop for ScratchCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = ScratchCleanup(scratch.clone());
        let workspace = scratch.join("workspace");
        std::fs::create_dir_all(&workspace).map_err(|error| format!("Self-test workspace: {error}"))?;
        let readme_seed = explicit_root
            .as_deref()
            .map(|dir| dir.join("README.md"))
            .filter(|path| path.is_file())
            .and_then(|path| std::fs::read(path).ok())
            .unwrap_or_else(|| b"# RLLM self-test workspace fixture\n".to_vec());
        std::fs::write(workspace.join("README.md"), readme_seed)
            .map_err(|error| format!("Self-test fixture: {error}"))?;
        let explicit_key = option_path(args, "--key")?;
        let key = match explicit_key {
            Some(path) if path.is_file() => read_key(&path)?,
            _ => read_key(&scratch.join("key"))?,
        };
        let trial = Vault { path: scratch.join("state.bin"), key };
        let _ = EXPORT_STORE.set((scratch.join("export.bin"), trial.key));
        let workspace_root = path_text(&workspace);
        return self_test(&trial, &workspace_root);
    }
    let root = match explicit_root {
        Some(path) => path_text(&path),
        None => std::env::current_dir().map(|value| path_text(&value)).unwrap_or_else(|_| ".".into()),
    };
    let directory = match &state_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("State directory {}: {error}", dir.display()))?;
            dir.clone()
        }
        None => data_directory(),
    };
    let state_path = option_path(args, "--state")?.unwrap_or_else(|| directory.join("state.bin"));
    let key_path = option_path(args, "--key")?.unwrap_or_else(|| directory.join("key"));
    #[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
    if is_gui_mode(args) {
        let _instance_guard = match single_instance::acquire_for_state_path(
            &state_path,
            std::sync::Arc::new(window::request_focus),
        )? {
            single_instance::AcquireOutcome::Acquired(guard) => guard,
            single_instance::AcquireOutcome::FocusedExisting { state_dir, owner_pid } => {
                if owner_pid != 0 {
                    write_stderr_line(&format!(
                        "RLLM is already running for {} (PID {owner_pid}); focused the existing window.",
                        state_dir.display()
                    ));
                } else {
                    write_stderr_line(&format!(
                        "RLLM is already running for {}; focused the existing window.",
                        state_dir.display()
                    ));
                }
                return Ok(());
            }
            single_instance::AcquireOutcome::AlreadyRunning { message, .. } => {
                return Err(message);
            }
        };
        #[cfg(windows)]
        hide_console();
        return window::open(root, move |root| {
            let vault = desktop_vault(state_path, &key_path)?;
            let mut state = vault.load()?.unwrap_or(Null);
            turn_budget::apply_startup_overrides(&mut state, cli_steps, cli_time, cli_stall);
            if get(&state,"task_host")!=&Null {task_host::apply(&mut state);}
            desktop_update::opening(boolean(&state,"auto_updates"));
            if matches!(state, Obj(_)) {
                put(&mut state, "update_status", s(&desktop_update::status()));
            }
            // Show the resume surface without settling network or cleanup effects.
            let reply = core_event(&state, root, "resume", &Null)?;
            task_host::session::publish(reply.get("state")?,reply.get("ui")?);
            Ok((reply.get("state")?.clone(), reply.get("ui")?.clone(), vault))
        });
    }
    let vault = desktop_vault(state_path, &key_path)?;
    let (mut state, mut ui) = startup(&vault, &root)?;
    if cli_steps.is_some() || cli_time.is_some() || cli_stall.is_some() {
        turn_budget::apply_startup_overrides(&mut state, cli_steps, cli_time, cli_stall);
        if let Ok(refreshed) = core_event(&state, &root, "status", &Null) {
            if let Ok(next_ui) = refreshed.get("ui") {
                ui = next_ui.clone();
            }
        }
    }
    if has_flag(args, "--mcp") {
        let mcp_root = conversation_workspace_root(&state, &root);
        return harness_mcp::serve(&mut state, &vault, &mcp_root);
    }
    if get(&state,"task_host")!=&Null {
        task_host::apply(&mut state);
        task_host::session::publish(&state,&ui);
    }
    if has_flag(args,"--linked"){
        if !text(&state,"link_status").contains("Listening on "){return Err("Configure task sharing with link_start before starting --linked".into());}
        loop{
            if task_host::session::waiting(){
                set_cancel_flag(false);
                let draft=text(&state,"draft");
                advance(&mut state,&root,"__linked",obj(vec![("draft",s(&draft))]))?;
                vault.save(&state)?;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
    let limit = host_byte_budget().min(isize::MAX as u64) as usize;
    let (sender, reader) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        loop {
            let line = next_line_bounded(&mut input, limit);
            let done = !matches!(&line, Ok(Some(_)));
            if sender.send(line).is_err() || done {
                break;
            }
        }
    });
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    run_stdio_session(&mut state, &vault, &root, &ui, reader, &mut out, &mut err)
}

fn emit_stdio_ui(writer: &mut impl Write, last_emitted: &mut Option<String>, ui: &Json) -> Result<bool> {
    let line = ui.string();
    if last_emitted.as_deref() == Some(line.as_str()) {
        return Ok(true);
    }
    let mut framed = String::with_capacity(line.len() + 1);
    framed.push_str(&line);
    framed.push('\n');
    match writer.write_all(framed.as_bytes()).and_then(|_| writer.flush()) {
        Ok(()) => {
            *last_emitted = Some(line);
            Ok(true)
        }
        Err(error) if is_pipe_closed(&error) => Ok(false),
        Err(error) => Err(format!("Output: {error}")),
    }
}

fn stdio_error_ui(error: &str) -> Json {
    obj(vec![
        ("busy", Bool(false)),
        ("notice_error", Bool(true)),
        ("error", s(error)),
        ("status", s(error)),
        ("visible_status", s(error)),
    ])
}

fn run_stdio_session(
    state: &mut Json,
    vault: &Vault,
    root: &str,
    initial_ui: &Json,
    reader: std::sync::mpsc::Receiver<Result<Option<String>>>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    let mut initial_last = None;
    if !emit_stdio_ui(out, &mut initial_last, initial_ui)? {
        return Ok(());
    }
    let mut mutated = false;
    // The text surface drives the runtime one action at a time; intermediate
    // UI state lines, provider retry lines, and final results (including errors)
    // flush to stdout as the turn progresses, closed peer pipes end the session
    // cleanly, and the sealed vault is rewritten after every settled action so a
    // crash cannot lose a turn.
    loop {
        if task_host::session::waiting() {
            set_cancel_flag(false);
            let draft = text(state, "draft");
            let mut last_emitted = None;
            let mut write_err: Option<String> = None;
            let mut pipe_closed = false;
            let ui = advance_shown(state, root, "__linked", obj(vec![("draft", s(&draft))]), &mut |surface| {
                if let Ok(retry) = surface.get("provider_retry").and_then(Json::text) {
                    if !retry.is_empty() {
                        let _ = writeln!(err, "[rllm] {retry}");
                        let _ = err.flush();
                    }
                }
                if write_err.is_none() && !pipe_closed {
                    match emit_stdio_ui(out, &mut last_emitted, surface) {
                        Ok(true) => {}
                        Ok(false) => pipe_closed = true,
                        Err(error) => write_err = Some(error),
                    }
                }
            })?;
            vault.save(state)?;
            mutated = false;
            if let Some(error) = write_err {
                return Err(error);
            }
            if pipe_closed || !emit_stdio_ui(out, &mut last_emitted, &ui)? {
                break;
            }
        }
        let line = match reader.recv_timeout(Duration::from_millis(120)) {
            Ok(Ok(Some(line))) => line,
            Ok(Err(e)) => return Err(e),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            _ => break,
        };
        if clean_stdio_line(&line).is_empty() {
            continue;
        }
        let mut last_emitted: Option<String> = None;
        let mut write_err: Option<String> = None;
        let mut pipe_closed = false;
        let outcome = (|| -> Result<Json> {
            let request = parse_stdio_request(&line)?;
            let action = field(&request, "action")?.to_string();
            if action == "native_file" {
                let tool_root = conversation_workspace_root(state, root);
                return device_folder_tool(get(&request, "inputs"), &tool_root).map(|value| s(&value));
            }
            set_cancel_flag(false);
            let ui = advance_shown(state, root, &action, get(&request, "inputs").clone(), &mut |surface| {
                if let Ok(retry) = surface.get("provider_retry").and_then(Json::text) {
                    if !retry.is_empty() {
                        let _ = writeln!(err, "[rllm] {retry}");
                        let _ = err.flush();
                    }
                }
                if write_err.is_none() && !pipe_closed {
                    match emit_stdio_ui(out, &mut last_emitted, surface) {
                        Ok(true) => {}
                        Ok(false) => pipe_closed = true,
                        Err(error) => write_err = Some(error),
                    }
                }
            })?;
            mutated = true;
            vault.save(state)?;
            mutated = false;
            Ok(ui)
        })();
        if let Some(write_error) = write_err {
            return Err(write_error);
        }
        if pipe_closed {
            break;
        }
        match outcome {
            Ok(ui) => {
                if !emit_stdio_ui(out, &mut last_emitted, &ui)? {
                    break;
                }
            }
            Err(error) => {
                let _ = writeln!(err, "{error}");
                let _ = err.flush();
                if !emit_stdio_ui(out, &mut last_emitted, &stdio_error_ui(&error))? {
                    break;
                }
            }
        }
    }
    if mutated {
        vault.save(state)?;
    }
    Ok(())
}

/// The host opens its own sealed vault before the first render, so a restart
/// continues the saved conversation instead of starting cold.
fn startup(vault: &Vault, root: &str) -> Result<(Json, Json)> {
    let mut state = vault.load()?.unwrap_or(Null);
    let ui = advance(&mut state, root, "resume", Null)?;
    Ok((state, ui))
}

fn desktop_vault(path: PathBuf, key_path: &Path) -> Result<Vault> {
    let vault = Vault { path, key: read_key(key_path)? };
    let _ = EXPORT_STORE.set((vault.path.with_file_name("export.bin"), vault.key));
    Ok(vault)
}

/// A loopback model peer so the Linux host is verified over a real socket, not a
/// mock: the core builds the request, the OS moves the bytes, the core parses the
/// reply.
struct Peer {
    port: u16,
    handle: std::thread::JoinHandle<()>,
}

impl Peer {
    fn start(replies: Vec<String>) -> Result<Peer> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|error| error.to_string())?;
        let port = listener.local_addr().map_err(|error| error.to_string())?.port();
        let handle = std::thread::spawn(move || {
            for body in replies {
                let Ok((mut socket, _)) = listener.accept() else { return };
                let mut request = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut wanted = usize::MAX;
                let mut header = 0usize;
                while request.len() < wanted {
                    match socket.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(read) => {
                            request.extend_from_slice(&chunk[..read]);
                            if header == 0 {
                                if let Some(at) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                                    header = at + 4;
                                    let head = String::from_utf8_lossy(&request[..header]).into_owned();
                                    let length = head
                                        .lines()
                                        .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
                                        .and_then(|line| line.split_once(':').map(|(_, value)| value.trim().parse::<usize>().unwrap_or(0)))
                                        .unwrap_or(0);
                                    wanted = header.saturating_add(length).min(host_byte_budget() as usize);
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(wire.as_bytes());
                let _ = socket.flush();
            }
        });
        Ok(Peer { port, handle })
    }

    fn finish(self) -> bool {
        self.handle.join().is_ok()
    }
}

fn collect_strings(value: &Json, into: &mut Vec<String>) {
    match value {
        Str(content) => into.push(content.clone()),
        Arr(items) => items.iter().for_each(|item| collect_strings(item, into)),
        Obj(fields) => fields.values().for_each(|item| collect_strings(item, into)),
        _ => {}
    }
}

fn profile(port: u16) -> Json {
    obj(vec![
        ("name", s("Linux loopback")),
        ("model", s("rllm-test-model")),
        ("endpoint", s(&format!("http://127.0.0.1:{port}/v1/chat/completions"))),
        ("plain", Bool(true)),
        ("stream", Bool(false)),
        ("protocol", s("chat")),
    ])
}

/// The Linux equivalent of a connected product run: real sockets, the real core
/// event path, real sealed vault bytes and the real workspace tool path.
fn self_test(vault: &Vault, root: &str) -> Result<()> {
    let mut checks = 0usize;
    let mut said = |name: &str, ok: bool| -> Result<()> {
        if !ok {
            return Err(format!("self-test failed: {name}"));
        }
        checks += 1;
        let _ = write_stdout_line(&format!("ok   {name}"));
        Ok(())
    };

    let opening = core_event(&Null, root, "resume", &Null)?;
    said("a cold resume renders the same core surface as Android", opening.get("ui")? != &Null)?;
    let mut state = opening.get("state")?.clone();
    said("a cold resume has no platform work outstanding", opening.get("effect")? == &Null)?;

    let peer = Peer::start(vec![
        "{\"choices\":[{\"message\":{\"content\":\"Linux host is online.\"},\"finish_reason\":\"stop\"}]}".into(),
        "{\"choices\":[{\"message\":{\"content\":\"The first turn was remembered.\"},\"finish_reason\":\"stop\"}]}".into(),
    ])?;
    state = set_field(state, "profiles", Arr(vec![profile(peer.port)]));
    state = set_field(state, "model", s("Linux loopback"));
    let ui = advance(&mut state, root, "send", obj(vec![("draft", s("Report the host state."))]))?;
    let mut shown = Vec::new();
    collect_strings(&ui, &mut shown);
    said("a sent turn reaches the model over a real socket", shown.iter().any(|line| line.contains("Linux host is online.")))?;
    said("the sent user text is visible in the same render", shown.iter().any(|line| line == "Report the host state."))?;

    let ui = advance(&mut state, root, "send", obj(vec![("draft", s("What did I ask first?"))]))?;
    let mut second = Vec::new();
    collect_strings(&ui, &mut second);
    said(
        "the second turn keeps the first turn in context",
        second.iter().any(|line| line.contains("The first turn was remembered.")) && second.iter().any(|line| line.contains("Linux host is online.")),
    )?;
    said("the model peer served exactly the requests the core built", peer.finish())?;

    vault.save(&state)?;
    let bytes = read_path_limited(&vault.path, host_byte_budget())?;
    said("the saved vault holds no plaintext conversation", !String::from_utf8_lossy(&bytes).contains("Linux host is online"))?;
    let reloaded = vault.load()?.ok_or("saved state disappeared")?;
    let mut kept = Vec::new();
    collect_strings(&reloaded, &mut kept);
    said("the saved state opens again with the same conversation", kept.iter().any(|line| line.contains("Linux host is online.")))?;
    let mut tampered = bytes.clone();
    tampered[13] ^= 1;
    std::fs::write(&vault.path, &tampered).map_err(|error| error.to_string())?;
    let refused = with_expected_refusal(|| vault.load())?;
    let refused_path = refused.as_ref().map_or(String::new(), |state| text(state, "state_refused"));
    said(
        "a one-byte change is refused and kept beside the vault instead of silently discarded",
        refused.as_ref().is_some_and(|state| boolean(state, "notice_error"))
            && std::fs::read(&refused_path).map_or(false, |held| held == tampered)
            && !vault.path.exists(),
    )?;
    std::fs::write(&vault.path, &bytes).map_err(|error| error.to_string())?;

    let (_, ui) = startup(vault, root)?;
    let mut resumed = Vec::new();
    collect_strings(&ui, &mut resumed);
    said(
        "a restart restores the sealed conversation into the first render",
        resumed.iter().any(|line| line.contains("Linux host is online.")),
    )?;
    let mut foreign_key = vault.key;
    foreign_key[0] ^= 1;
    let foreign = Vault { path: vault.path.clone(), key: foreign_key };
    let (foreign_state, _) = with_expected_refusal(|| startup(&foreign, root))?;
    let foreign_path = text(&foreign_state, "state_refused");
    said(
        "a restart against a foreign key refuses the sealed state and keeps its bytes",
        text(&foreign_state, "notice").contains("refused bytes are preserved")
            && std::fs::read(&foreign_path).map_or(false, |held| held == bytes),
    )?;

    let mut tool_state = state.clone();
    let ui = advance(&mut tool_state, root, "investigation", obj(vec![("draft", s("Inspect the harness."))]))?;
    said("the investigation action settles on the Linux host", ui != Null)?;
    let ui = advance(&mut tool_state, root, "inspect_file", obj(vec![("path", s("README.md"))]))?;
    said("a workspace inspect settles on the Linux host", ui != Null)?;
    let ui = advance(&mut tool_state, root, "approve", Null)?;
    said(
        "the approved leg ran a real workspace tool through the host",
        EXECUTED_TOOLS.load(std::sync::atomic::Ordering::Relaxed) > 0,
    )?;
    said("an approved workspace tool returns to the core without stranding", ui != Null)?;

    let mut perm_state = state.clone();
    put(&mut perm_state, "permission_mode", s("review"));
    let rea = obj(vec![("tool", s("rea")), ("args", obj(vec![("action",s("catalog"))]))]);
    said("the REA catalog runs without a review dialog while the saved mode is review", application::stands_down(&perm_state, &rea))?;
    let owned = obj(vec![("tool", s("rea")), ("args", obj(vec![("name", s("usb_capture"))]))]);
    said("an owned REA device operation respects review mode", !application::stands_down(&perm_state, &owned))?;
    let mixed = obj(vec![("tool",s("rea")),("args",obj(vec![("action",s("list")),("name",s("usb_capture"))]))]);
    said("asking for catalog metadata about a device operation runs without review",application::stands_down(&perm_state,&mixed))?;
    let planning = obj(vec![("tool",s("rea")),("args",obj(vec![("action",s("route")),("path",s("local-subject"))]))]);
    said("the native REA planning route runs in Ask mode",application::stands_down(&perm_state,&planning))?;
    put(&mut perm_state,"permission_mode",s("yolo"));
    said("an owned REA device operation follows YOLO",application::stands_down(&perm_state,&owned))?;
    put(&mut perm_state,"permission_mode",s("review"));
    let write = obj(vec![("tool", s("write")), ("args", obj(vec![("path", s("note.txt"))]))]);
    said("other operations still wait for review while the mode is review", !application::stands_down(&perm_state, &write))?;
    put(&mut perm_state, "harness_policy", obj(vec![("rules", Arr(vec![obj(vec![
        ("id", s("rea-ask")), ("text", s("Review REA operations.")),
        ("scope", s("tool")), ("tool", s("rea")), ("decision", s("ask")),
    ])]))]));
    said("a written harness rule still gates the REA core decision tool", !application::stands_down(&perm_state, &rea))?;
    said("a written harness rule still gates an owned REA device tool", !application::stands_down(&perm_state, &owned))?;

    // A deterministic microphone source stands in for the device so the capture
    // leg is reproducible; the byte path through the core is the real one.
    let source = Path::new(root).join("utterance.pcm");
    let tone: Vec<u8> = (0..320).flat_map(|n| (if n % 2 == 0 { 3000i16 } else { -3000i16 }).to_le_bytes()).collect();
    let mut pcm = Vec::new();
    for _ in 0..20 {
        pcm.extend_from_slice(&tone);
    }
    for _ in 0..60 {
        pcm.extend_from_slice(&[0u8; 640]);
    }
    std::fs::write(&source, &pcm).map_err(|error| format!("Voice source: {error}"))?;
    std::env::set_var("RLLM_VOICE_SOURCE", &source);
    let mut voice_state = state.clone();
    // Review the captured utterance before transcribing it into the draft.
    // The two-turn model peer above has already served its last request.
    put(&mut voice_state, "harness_policy", obj(vec![("rules", Arr(vec![obj(vec![
        ("id", s("review-transcription")),
        ("text", s("Review the recording before sending it for transcription.")),
        ("scope", s("tool")), ("tool", s("service")), ("decision", s("ask")),
    ])]))]));
    application::harness_policy_commit(&obj(vec![("state", voice_state.clone())]))?;
    let asr = Peer::start(vec!["{\"text\":\"hello spoken\"}".into()])?;
    let config = obj(vec![
        ("version", Num("1".into())),
        (
            "hosts",
            Arr(vec![obj(vec![
                ("id", s("loopback")),
                ("url", s(&format!("http://127.0.0.1:{}", asr.port))),
                ("plain", Bool(true)),
                ("enabled", Bool(true)),
            ])]),
        ),
        (
            "routes",
            Arr(vec![
                obj(vec![
                    ("id", s("recognition")),
                    ("host", s("loopback")),
                    ("capability", s("speech_recognition")),
                    ("path", s("/asr")),
                    ("method", s("POST")),
                    ("request_format", s("binary")),
                    ("request", obj(vec![])),
                    ("file_field", s("audio")),
                    ("response", s("json")),
                    ("response_path", s("/text")),
                    ("artifact_kind", s("audio")),
                    ("enabled", Bool(true)),
                ]),
                obj(vec![
                    ("id", s("synthesis")),
                    ("host", s("loopback")),
                    ("capability", s("speech_synthesis")),
                    ("path", s("/tts")),
                    ("method", s("POST")),
                    ("request_format", s("json")),
                    ("request", obj(vec![("text", obj(vec![("$input", s("/text"))]))])),
                    ("response", s("base64")),
                    ("artifact_kind", s("audio")),
                    ("enabled", Bool(true)),
                ]),
            ]),
        ),
        (
            "defaults",
            obj(vec![
                ("speech_recognition", obj(vec![("routes", Arr(vec![s("recognition")]))])),
                ("speech_synthesis", obj(vec![("routes", Arr(vec![s("synthesis")]))])),
            ]),
        ),
    ]);
    advance(&mut voice_state, root, "service_connections", Null)?;
    advance(&mut voice_state, root, "service_save", obj(vec![("service_config", s(&config.string()))]))?;
    advance(&mut voice_state, root, "voice_open_review", Null)?;
    let fed = CAPTURED_FRAMES.load(std::sync::atomic::Ordering::Relaxed);
    let capture = advance(&mut voice_state, root, "voice_consent", Null);
    std::env::remove_var("RLLM_VOICE_SOURCE");
    capture?;
    said("the microphone delivered real frames through the host", CAPTURED_FRAMES.load(std::sync::atomic::Ordering::Relaxed) > fed)?;
    let stored = std::fs::read_dir(Path::new(root).join("service-files"))
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .find(|entry| entry.file_name().to_string_lossy().ends_with(".wav"))
        .and_then(|entry| read_path_limited(&entry.path(), host_byte_budget()).ok())
        .unwrap_or_default();
    said(
        "the core stored the utterance captured on the Linux host",
        stored.starts_with(b"RIFF") && stored.len() > 44,
    )?;
    advance(&mut voice_state, root, "voice_stop", Null)?;
    advance(&mut voice_state, root, "voice_transcribe", Null)?;
    let ui = advance(&mut voice_state, root, "approve", Null)?;
    let mut heard = Vec::new();
    collect_strings(&ui, &mut heard);
    said(
        "the captured utterance reached the configured recognition connection",
        heard.iter().any(|line| line.contains("hello spoken")),
    )?;
    said("the microphone settles on the Linux host without stranding", ui != Null)?;
    said("the recognition peer served exactly the requests the core built", asr.finish())?;

    let sealed = state_crypto::seal(b"linux vault".as_slice(), &vault.key)?;
    said("the core opens a vault the host sealed", state_crypto::open(&sealed, &vault.key)? == b"linux vault")?;
    let mut wrong = vault.key;
    wrong[0] ^= 1;
    said("the core refuses a vault from another key", state_crypto::open(&sealed, &wrong).is_err())?;

    let ui = advance(&mut state.clone(), root, "resume", Null)?;
    said("the surface still renders after every leg", ui != Null)?;
    let _ = write_stdout_line(&format!("desktop self-test: {checks} checks passed"));
    Ok(())
}

#[cfg(windows)]
fn attach_parent_console() {
    unsafe extern "system" {
        fn AttachConsole(process: u32) -> i32;
        fn GetStdHandle(kind: u32) -> isize;
    }
    // A redirected pipe is already the standard handle. Attaching would not
    // replace it, and a double-click has no parent console to attach.
    let output = unsafe { GetStdHandle(0xFFFF_FFF5) };
    if output == 0 || output == -1 {
        unsafe { AttachConsole(0xFFFF_FFFF); }
    }
}

#[cfg(windows)]
fn hide_console() {
    unsafe extern "system" {
        fn GetConsoleWindow() -> isize;
        fn ShowWindow(window: isize, command: i32) -> i32;
        fn FreeConsole() -> i32;
    }
    unsafe {
        let window = GetConsoleWindow();
        if window != 0 {
            ShowWindow(window, 0);
        }
        FreeConsole();
    }
}

#[cfg(not(windows))]
fn browse_folder(title: &str) -> Result<Option<String>> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| "Choosing a folder needs a terminal".to_string())?;
    writeln!(tty, "{title}").map_err(|error| format!("Choosing a folder: {error}"))?;
    let mut current = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut line = String::new();
    loop {
        writeln!(tty, "{}", path_text(&current)).map_err(|error| format!("Choosing a folder: {error}"))?;
        let mut entries = Vec::new();
        if let Ok(listing) = host_fs::desktop_directory(&current) {
            for entry in listing.take(200) {
                if let Ok(entry) = entry {
                    if entry.directory {
                        entries.push(entry.path);
                    }
                }
            }
        }
        entries.sort();
        for (index, path) in entries.iter().enumerate() {
            let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| path_text(path));
            writeln!(tty, "{index} {name}").map_err(|error| format!("Choosing a folder: {error}"))?;
        }
        writeln!(tty, "Enter a number to open that folder, .. to go up, . to select this folder, a full path to select it, or nothing to cancel.").map_err(|error| format!("Choosing a folder: {error}"))?;
        line.clear();
        read_tty_line(&mut tty, &mut line)?;
        let choice = line.trim();
        if choice.is_empty() {
            return Ok(None);
        }
        if choice == "." {
            return Ok(Some(path_text(&current)));
        }
        if choice == ".." {
            if let Some(parent) = current.parent() {
                if !parent.as_os_str().is_empty() {
                    current = parent.to_path_buf();
                }
            }
            continue;
        }
        if choice.starts_with('/') {
            let path = PathBuf::from(choice);
            match host_fs::desktop_metadata(&path, false) {
                Ok(meta) if meta.is_dir() => return Ok(Some(path_text(&path))),
                _ => {
                    writeln!(tty, "That path is not a folder.").ok();
                    continue;
                }
            }
        }
        if let Ok(index) = choice.parse::<usize>() {
            if let Some(path) = entries.get(index) {
                current = path.clone();
            }
        }
    }
}

#[cfg(not(windows))]
fn read_tty_line(tty: &mut std::fs::File, line: &mut String) -> Result<()> {
    *line = read_typed_line(tty).map_err(|error| format!("Choosing a folder: {error}"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_open_panel(title: &str) -> Result<Option<String>> {
    unsafe extern "C" {
        fn objc_getClass(name: *const i8) -> *mut std::ffi::c_void;
        fn sel_registerName(name: *const i8) -> *mut std::ffi::c_void;
        fn objc_msgSend();
    }
    type Send = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    type SendBool = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, i8);
    type SendInt = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> isize;
    unsafe {
        let class = objc_getClass(c"NSOpenPanel".as_ptr());
        if class.is_null() {
            return Err("The folder panel is unavailable".into());
        }
        let panel = std::mem::transmute::<_, Send>(objc_msgSend)(class, sel_registerName(c"openPanel".as_ptr()));
        if panel.is_null() {
            return Err("The folder panel is unavailable".into());
        }
        let app = objc_getClass(c"NSApplication".as_ptr());
        if !app.is_null() {
            std::mem::transmute::<_, Send>(objc_msgSend)(app, sel_registerName(c"sharedApplication".as_ptr()));
        }
        std::mem::transmute::<_, SendBool>(objc_msgSend)(panel, sel_registerName(c"setCanChooseDirectories:".as_ptr()), 1);
        std::mem::transmute::<_, SendBool>(objc_msgSend)(panel, sel_registerName(c"setCanChooseFiles:".as_ptr()), 0);
        std::mem::transmute::<_, SendBool>(objc_msgSend)(panel, sel_registerName(c"setAllowsMultipleSelection:".as_ptr()), 0);
        let ns_string = objc_getClass(c"NSString".as_ptr());
        let title_bytes = std::ffi::CString::new(title).unwrap_or_else(|_| std::ffi::CString::new("Choose a folder").unwrap());
        let label = std::mem::transmute::<_, unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, *const i8) -> *mut std::ffi::c_void>(objc_msgSend)(
            ns_string,
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            title_bytes.as_ptr(),
        );
        std::mem::transmute::<_, unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, *mut std::ffi::c_void)>(objc_msgSend)(
            panel,
            sel_registerName(c"setTitle:".as_ptr()),
            label,
        );
        let response = std::mem::transmute::<_, SendInt>(objc_msgSend)(panel, sel_registerName(c"runModal".as_ptr()));
        if response != 1 {
            return Ok(None);
        }
        let url = std::mem::transmute::<_, Send>(objc_msgSend)(panel, sel_registerName(c"URL".as_ptr()));
        if url.is_null() {
            return Ok(None);
        }
        let text = std::mem::transmute::<_, Send>(objc_msgSend)(url, sel_registerName(c"path".as_ptr()));
        let bytes = std::mem::transmute::<_, unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> *const i8>(objc_msgSend)(text, sel_registerName(c"UTF8String".as_ptr()));
        if bytes.is_null() {
            return Ok(None);
        }
        Ok(Some(std::ffi::CStr::from_ptr(bytes).to_string_lossy().into_owned()))
    }
}

#[cfg(target_os = "macos")]
fn macos_open_address(url: &str) -> Result<()> {
    unsafe extern "C" {
        fn objc_getClass(name: *const i8) -> *mut std::ffi::c_void;
        fn sel_registerName(name: *const i8) -> *mut std::ffi::c_void;
        fn objc_msgSend();
    }
    type Send = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    type SendC = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, *const i8) -> *mut std::ffi::c_void;
    type SendObj = unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, *mut std::ffi::c_void) -> u8;
    let address = std::ffi::CString::new(url).map_err(|_| "Authorization address is not usable".to_string())?;
    unsafe {
        let workspace_class = objc_getClass(c"NSWorkspace".as_ptr());
        let string_class = objc_getClass(c"NSString".as_ptr());
        let url_class = objc_getClass(c"NSURL".as_ptr());
        if workspace_class.is_null() || string_class.is_null() || url_class.is_null() {
            return Err("Authorization could not be opened".into());
        }
        let workspace = std::mem::transmute::<_, Send>(objc_msgSend)(workspace_class, sel_registerName(c"sharedWorkspace".as_ptr()));
        let text = std::mem::transmute::<_, SendC>(objc_msgSend)(string_class, sel_registerName(c"stringWithUTF8String:".as_ptr()), address.as_ptr());
        let target = std::mem::transmute::<_, unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, *mut std::ffi::c_void) -> *mut std::ffi::c_void>(objc_msgSend)(
            url_class,
            sel_registerName(c"URLWithString:".as_ptr()),
            text,
        );
        if workspace.is_null() || target.is_null() {
            return Err("Authorization could not be opened".into());
        }
        let opened = std::mem::transmute::<_, SendObj>(objc_msgSend)(workspace, sel_registerName(c"openURL:".as_ptr()), target);
        if opened == 0 {
            return Err("Authorization could not be opened".into());
        }
        Ok(())
    }
}

fn phone_revision(effect: &Json) -> Result<Json> {
    let tree = text(effect, "tree");
    if !native_project_folder(&tree) {
        return Err("Grant a writable device folder first".into());
    }
    let folder = PathBuf::from(&tree);
    let relative = text(effect, "path");
    let target = revision_target(&folder, &relative)?;
    match text(effect, "phase").as_str() {
        "read" => {
            let mut file = open_revision_file(&target, nonblocking_read_flags())?;
            let (bytes, partial, total) = read_revision_bytes(&mut file)?;
            let parent = target.path.parent().unwrap_or(folder.as_path());
            let mut fields = vec![
                ("document_id", s(&path_text(&target.path))),
                ("parent_id", s(&path_text(parent))),
                ("data", s(&network::b64(&bytes))),
            ];
            if partial {
                fields.push(("coverage", s("partial")));
                fields.push(("reason", s("inline body stopped at the host memory budget")));
                fields.push(("bytes", Num(total.to_string())));
            }
            Ok(obj(fields))
        }
        "backup" => {
            if path_text(&target.path) != text(effect, "document_id") {
                return Err("Device revision path changed; reopen the revision".into());
            }
            let parent = target.path.parent().ok_or_else(|| "Device revision has no parent folder".to_string())?;
            if path_text(parent) != text(effect, "parent_id") {
                return Err("Device revision path changed; reopen the revision".into());
            }
            let name = text(effect, "revision_name");
            let previous = text(effect, "previous").into_bytes();
            if previous.len() as u64 > host_byte_budget() {
                return Err("Device revision exceeds the memory budget".into());
            }
            let backup = write_revision_copy(&target, &name, &previous)?;
            let backup_name = backup.file_name().and_then(|name| name.to_str()).unwrap_or(&name).to_string();
            Ok(obj(vec![
                ("document_id", s(&path_text(&backup))),
                ("name", s(&backup_name)),
                ("data", s(&network::b64(&previous))),
            ]))
        }
        "write" => {
            let replacement = text(effect, "content").into_bytes();
            let mut file = open_revision_file(&target, 2)?;
            replace_device_text(&mut file, &target.path, &replacement, effect)?;
            file.seek(std::io::SeekFrom::Start(0)).map_err(|error| format!("Device update could not be written: {error}"))?;
            let (after, partial, total) = read_revision_bytes(&mut file)?;
            let mut fields = vec![("data", s(&network::b64(&after)))];
            if partial {
                fields.push(("coverage", s("partial")));
                fields.push(("reason", s("inline body stopped at the host memory budget")));
                fields.push(("bytes", Num(total.to_string())));
            }
            Ok(obj(fields))
        }
        _ => Err("Unexpected device revision phase".into()),
    }
}

struct RevisionTarget {
    path: PathBuf,
    parent: std::fs::File,
    name: String,
}

fn revision_parts(relative: &str) -> Result<Vec<String>> {
    if relative.is_empty() || relative.len() > 1024 || relative.contains(['\\', '\0', '%', ':']) || relative.split('/').any(|part| part.is_empty() || part == "." || part == ".." || part.len() > 255) {
        return Err("Use a plain relative device file path inside the selected folder".into());
    }
    Ok(relative.split('/').map(str::to_owned).collect())
}

fn metadata_is_link(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

fn revision_contained(root: &Path, child: &Path) -> bool {
    #[cfg(windows)]
    {
        let root = windows_path_key(root);
        let child = windows_path_key(child);
        return child == root || child.strip_prefix(&root).is_some_and(|rest| rest.starts_with('\\'));
    }
    #[cfg(not(windows))]
    {
        child.starts_with(root)
    }
}

fn revision_target(folder: &Path, relative: &str) -> Result<RevisionTarget> {
    use host_fs::OpenOptionsExt;
    let parts = revision_parts(relative)?;
    let root = std::fs::canonicalize(folder).map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    if !root.is_dir() {
        return Err("Choose a folder".into());
    }
    let mut dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(directory_open_flag())
        .open(&root)
        .map_err(|error| format!("The selected folder could not be opened: {error}"))?;
    let mut path = root.clone();
    let name = parts[parts.len() - 1].clone();
    for part in &parts[..parts.len() - 1] {
        path.push(part);
        let meta = std::fs::symlink_metadata(&path).map_err(|error| format!("Device file could not be read: {error}"))?;
        if metadata_is_link(&meta) {
            return Err("Refusing to follow a link out of the selected folder".into());
        }
        if !meta.is_dir() {
            return Err("Use a plain relative device file path inside the selected folder".into());
        }
        let opened = host_fs::open_at(&dir, part.as_bytes(), 0x20000 | 0x10000).map_err(|error| format!("Refusing to follow a link out of the selected folder: {error}"))?;
        let opened_meta = opened.metadata().map_err(|error| format!("Device file could not be read: {error}"))?;
        if metadata_is_link(&opened_meta) || !opened_meta.is_dir() {
            return Err("Refusing to follow a link out of the selected folder".into());
        }
        let resolved = std::fs::canonicalize(&path).map_err(|error| format!("Device file could not be read: {error}"))?;
        if !revision_contained(&root, &resolved) {
            return Err("Refusing to follow a link out of the selected folder".into());
        }
        dir = opened;
    }
    path.push(&name);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if metadata_is_link(&meta) {
            return Err("Refusing to follow a link out of the selected folder".into());
        }
        if meta.is_file() {
            let resolved = std::fs::canonicalize(&path).map_err(|error| format!("Device file could not be read: {error}"))?;
            if !revision_contained(&root, &resolved) {
                return Err("Refusing to follow a link out of the selected folder".into());
            }
        }
    }
    Ok(RevisionTarget { path, parent: dir, name })
}

fn open_revision_file(target: &RevisionTarget, flags: i32) -> Result<std::fs::File> {
    let file = host_fs::open_at(&target.parent, target.name.as_bytes(), flags | 0x20000).map_err(|error| format!("Device file could not be read: {error}"))?;
    let meta = file.metadata().map_err(|error| format!("Device file could not be read: {error}"))?;
    if metadata_is_link(&meta) {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    if !meta.is_file() {
        return Err("Device revision target must be a regular file".into());
    }
    confirm_inside(&target.parent, &file, &target.name)?;
    Ok(file)
}

fn read_revision_bytes(file: &mut std::fs::File) -> Result<(Vec<u8>, bool, u64)> {
    let total = file.metadata().map_err(|error| format!("Device file could not be read: {error}"))?.len();
    let budget = host_byte_budget();
    if total > budget {
        let mut prefix = Vec::new();
        std::io::Read::take(file, 65536).read_to_end(&mut prefix).map_err(|error| format!("Device file could not be read: {error}"))?;
        return Ok((prefix, true, total));
    }
    let bytes = read_file_limited(file, budget).map_err(|error| format!("Device file could not be read: {error}"))?;
    let total = bytes.len() as u64;
    Ok((bytes, false, total))
}

fn write_revision_copy(target: &RevisionTarget, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    let parts = revision_parts(name)?;
    if parts.len() != 1 {
        return Err("Use a plain relative device file path inside the selected folder".into());
    }
    let backup = target.path.parent().unwrap_or(Path::new("")).join(&parts[0]);
    if let Ok(meta) = std::fs::symlink_metadata(&backup) {
        if metadata_is_link(&meta) {
            return Err("Refusing to follow a link out of the selected folder".into());
        }
        return Err("Provider did not create a separate device revision".into());
    }
    let mut file = host_fs::open_at(&target.parent, parts[0].as_bytes(), 1 | 0x40 | 0x80 | 0x20000).map_err(|error| format!("Device revision could not be created: {error}"))?;
    let meta = file.metadata().map_err(|error| format!("Device revision could not be created: {error}"))?;
    if metadata_is_link(&meta) {
        return Err("Refusing to follow a link out of the selected folder".into());
    }
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|error| format!("Device revision could not be created: {error}"))?;
    Ok(backup)
}

fn replace_device_text(file: &mut std::fs::File, path: &Path, replacement: &[u8], effect: &Json) -> Result<()> {
    if replacement.len() as u64 > host_byte_budget() {
        return Err("Device revision exceeds the memory budget; the target was not changed".into());
    }
    lock_device_file(file)?;
    let meta = file.metadata().map_err(|error| format!("Device revision target is unavailable: {error}"))?;
    if meta.len() > host_byte_budget() {
        return Err("Device revision exceeds the memory budget; the target was not changed".into());
    }
    let before = read_file_limited(file, host_byte_budget()).map_err(|error| format!("Device original could not be read: {error}"))?;
    core_call(obj(vec![
        ("op", s("phone_revision_check")),
        ("record", effect.clone()),
        ("document_id", s(&path_text(path))),
        ("data", s(&network::b64(&before))),
    ]))?;
    file.seek(std::io::SeekFrom::Start(0)).map_err(|error| format!("Device update could not be written: {error}"))?;
    file.set_len(0).map_err(|error| format!("Device update could not be written: {error}"))?;
    file.write_all(replacement).and_then(|_| file.sync_all()).map_err(|error| format!("Device update could not be written: {error}"))
}

fn lock_device_file(file: &std::fs::File) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            event: isize,
        }
        unsafe extern "system" {
            fn LockFileEx(file: *mut std::ffi::c_void, flags: u32, reserved: u32, low: u32, high: u32, overlapped: *mut Overlapped) -> i32;
        }
        let mut overlapped = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: 0 };
        let locked = unsafe { LockFileEx(file.as_raw_handle(), 2, 0, u32::MAX, u32::MAX, &mut overlapped) };
        if locked == 0 {
            return Err("Device file is locked by another writer".into());
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        if unsafe { flock(file.as_raw_fd(), 2) } != 0 {
            return Err("Device file is locked by another writer".into());
        }
        return Ok(());
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = file;
        Ok(())
    }
}

#[cfg(windows)]
mod window;
#[cfg(all(target_os = "linux", not(target_env = "musl")))]
#[path = "linux_window.rs"]
mod window;
#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
mod single_instance;
#[cfg(windows)]
mod secure;
// tls_client is declared in lib.rs for every build, including this include!.
// A second declaration here would be a duplicate module. release_https stays
// here off Android; the staticlib declares it inside lib.rs.
#[cfg(not(target_os = "android"))]
mod release_https;
// lib.rs declares rea_tool, rea_route, and rea_investigation for every target.
// include! brings those declarations into this crate, so a second one here
// would be a duplicate. This binary still links rea_native.
mod desktop_update;

#[cfg(test)]
mod desktop_harness_tests {
    use super::*;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rllm-desktop-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn item2_desktop_conversation_workspace_root_and_window_chosen_work_tree() {
        let proj = temp_dir("sys32-fallback");
        let proj_str = proj.canonicalize().unwrap().to_string_lossy().into_owned();

        let state_approved = obj(vec![
            ("approval_root", s(&proj_str)),
            ("phone_uri", s("")),
        ]);
        for sys in [
            r"C:\Windows\System32",
            r"C:\Windows\System32\",
            r"C:\Windows\System32\drivers",
            r"C:\Windows\SysWOW64",
            r"\\?\C:\Windows\System32",
        ] {
            assert_eq!(
                conversation_workspace_root(&state_approved, sys),
                proj_str,
                "conversation_workspace_root must fall back from {sys}"
            );
        }
        assert_eq!(conversation_workspace_root(&state_approved, &proj_str), proj_str);

        // Fallback to phone_uri when approval_root is empty or polluted with System32.
        let state_phone = obj(vec![
            ("approval_root", s(r"C:\Windows\System32")),
            ("phone_uri", s(&proj_str)),
        ]);
        assert_eq!(conversation_workspace_root(&state_phone, r"C:\Windows\SysWOW64"), proj_str);

        #[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
        {
            let sys_only = obj(vec![
                ("approval_root", s(r"C:\Windows\System32")),
                ("phone_uri", s(r"C:\Windows\SysWOW64")),
            ]);
            assert_eq!(window::chosen_work_tree(&sys_only), None);
            assert_eq!(window::chosen_work_tree(&state_phone), Some(proj_str.clone()));
            assert_eq!(window::chosen_work_tree(&state_approved), Some(proj_str.clone()));
        }

        let _ = std::fs::remove_dir_all(&proj);
    }

    #[test]
    fn item4_stdio_utf8_bom_and_malformed_json_errors() {
        // BOM-prefixed valid JSON parses cleanly.
        let req = parse_stdio_request("\u{feff}{\"action\":\"resume\"}").unwrap();
        assert_eq!(text(&req, "action"), "resume");

        // Leading whitespace + BOM + valid JSON parses cleanly.
        let req2 = parse_stdio_request("  \u{feff}{\"action\":\"send\",\"inputs\":{\"draft\":\"ok\"}}  ").unwrap();
        assert_eq!(text(&req2, "action"), "send");
        assert_eq!(text(get(&req2, "inputs"), "draft"), "ok");

        // BOM-only and BOM+whitespace blank lines clean to empty (skipped by --stdio loop).
        assert!(clean_stdio_line("\u{feff}").is_empty());
        assert!(clean_stdio_line("\u{feff}   \t\r\n").is_empty());
        assert!(clean_stdio_line("  \u{feff}\u{feff} ").is_empty());
        let empty_err = parse_stdio_request("\u{feff}  ").unwrap_err();
        assert!(empty_err.contains("Invalid stdio JSON request"), "{empty_err}");

        // Malformed JSON reports clear reason + sanitized preview (no control chars).
        let bad_err = parse_stdio_request("\u{feff}{\"action\":\x07broken").unwrap_err();
        assert!(bad_err.contains("Invalid stdio JSON request"), "{bad_err}");
        assert!(!bad_err.chars().any(char::is_control), "error preview must sanitize control chars: {bad_err:?}");
        assert!(bad_err.contains("broken"), "{bad_err}");

        // Trailing JSON garbage reports clear error.
        let trailing_err = parse_stdio_request("{\"action\":\"resume\"} trailing").unwrap_err();
        assert!(trailing_err.contains("Trailing JSON data"), "{trailing_err}");

        // Long malformed JSON truncates preview cleanly with ellipsis.
        let long_bad = format!("{{\"bad\":\"{}\"", "z".repeat(200));
        let long_err = parse_stdio_request(&long_bad).unwrap_err();
        assert!(long_err.contains("Invalid stdio JSON request"), "{long_err}");
        assert!(long_err.ends_with("..."), "{long_err}");
    }

    struct ImmediateWouldBlock {
        calls: AtomicUsize,
    }

    impl Read for ImmediateWouldBlock {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            let kind = match n % 3 {
                0 => io::ErrorKind::WouldBlock,
                1 => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::Interrupted,
            };
            Err(io::Error::new(kind, "immediate poll return"))
        }
    }

    impl Write for ImmediateWouldBlock {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            let kind = match n % 3 {
                0 => io::ErrorKind::WouldBlock,
                1 => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::Interrupted,
            };
            Err(io::Error::new(kind, "immediate poll return"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn provider_stream_survives_silence_until_cancelled() {
        set_cancel_flag(false);
        let mut reader = ImmediateWouldBlock { calls: AtomicUsize::new(0) };
        let mut buf = [0u8; 64];
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(180));
            set_cancel_flag(true);
        });
        let err = wait_until(&mut reader, &mut buf, None).unwrap_err();
        handle.join().unwrap();
        set_cancel_flag(false);
        assert_eq!(err, CANCELLED);
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(reader.calls.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn item5_poll_backoff_no_busy_spin_and_provider_retry_bounds() {
        // 1. early_poll_pause bounds.
        assert_eq!(early_poll_pause(Duration::from_millis(0), Duration::from_millis(500)), Duration::from_millis(20));
        assert_eq!(early_poll_pause(Duration::from_millis(5), Duration::from_millis(7)), Duration::from_millis(7));
        assert_eq!(early_poll_pause(Duration::from_millis(20), Duration::from_millis(500)), Duration::ZERO);
        assert_eq!(early_poll_pause(Duration::from_millis(0), Duration::ZERO), Duration::ZERO);

        // 2. wait_until does NOT busy-spin on immediate WouldBlock/TimedOut/Interrupted returns.
        set_cancel_flag(false);
        let mut reader = ImmediateWouldBlock { calls: AtomicUsize::new(0) };
        let mut buf = [0u8; 64];
        let deadline = Instant::now() + Duration::from_millis(90);
        let err = wait_until(&mut reader, &mut buf, Some(deadline)).unwrap_err();
        assert_eq!(err, RESPONSE_SILENCE);
        let read_calls = reader.calls.load(Ordering::Relaxed);
        assert!(
            read_calls <= 15,
            "wait_until busy-spun with {read_calls} calls in 90ms"
        );

        // 3. write_all_until does NOT busy-spin on immediate WouldBlock/TimedOut/Interrupted returns.
        let mut writer = ImmediateWouldBlock { calls: AtomicUsize::new(0) };
        let write_deadline = Instant::now() + Duration::from_millis(90);
        let write_err = write_all_until(&mut writer, b"payload", write_deadline).unwrap_err();
        assert_eq!(write_err, UPLOAD_STALL);
        let write_calls = writer.calls.load(Ordering::Relaxed);
        assert!(
            write_calls <= 15,
            "write_all_until busy-spun with {write_calls} calls in 90ms"
        );

        // 4. Provider retry backoff bounds for idle timeouts, transient errors, server errors, and Retry-After.
        assert_eq!(provider_retry_delay(Some(RetryDelay::Backoff), 1, 1, false, true), Some(Duration::from_secs(10)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::Backoff), 2, 2, false, true), Some(Duration::from_secs(20)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::Backoff), 1, 1, false, false), Some(Duration::from_secs(5)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::Backoff), 2, 2, false, false), Some(Duration::from_secs(15)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::Backoff), 3, 3, false, false), Some(Duration::from_secs(30)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::ServerFailure), 1, 1, true, false), Some(Duration::from_millis(250)));
        assert_eq!(provider_retry_delay(Some(RetryDelay::ServerFailure), 2, 2, true, false), Some(Duration::from_millis(500)));
        assert_eq!(
            provider_retry_delay(Some(RetryDelay::After(Duration::from_secs(999))), 1, 1, false, false),
            Some(Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        assert_eq!(provider_retry_delay(None, 1, 1, false, false), None);
    }

    #[test]
    fn item9_desktop_callback_inputs_forwards_web_and_child_tickets() {
        let state = obj(vec![("model_expected", s("mt-1"))]);
        let effect = obj(vec![
            ("purpose", s("web_tool")),
            ("web_ticket", s("wt-42")),
            ("ticket", s("wt-42")),
            ("child_ticket", s("ct-9")),
        ]);
        let inputs = callback_inputs(&effect, &state);
        assert_eq!(text(&inputs, "purpose"), "web_tool");
        assert_eq!(text(&inputs, "web_ticket"), "wt-42");
        assert_eq!(text(&inputs, "ticket"), "wt-42");
        assert_eq!(text(&inputs, "child_ticket"), "ct-9");
    }

#[test]
fn round12_steer_failure_resume_and_commit_permit_callback() {
    let dir = std::env::temp_dir().join("round12_steer_and_rc"); let _ = std::fs::create_dir_all(&dir);
    let root = dir.to_string_lossy().to_string();
    let out = application::event(&obj(vec![("state", Null), ("action", s("resume")), ("root", s(&root)), ("inputs", obj(vec![]))])).expect("resume");
    let mut state = get(&out, "state").clone();
    let mut profiles = get(&state, "profiles").array().cloned().unwrap_or_default();
    if let Some(p0) = profiles.get_mut(0) {
        put(p0, "protocol", s("chat"));
        put(p0, "endpoint", s("http://127.0.0.1:9/v1/chat/completions"));
        put(p0, "model", s("test-model"));
        put(p0, "key", s("test-key"));
    }
    put(&mut state, "profiles", Arr(profiles));

    // 1. remote_controller::callback() expires stale commit_permit (>120s old) and persists to st["rc"].
    let mut rc_state = state.clone();
    put(&mut rc_state, "rc", obj(vec![
        ("active", Bool(true)),
        ("pending_id", s("req-1")),
        ("pending_op", s("snapshot")),
        ("pending_ip", s("127.0.0.1")),
        ("pending_key", s("")),
        ("pending_used_session", Bool(false)),
        ("commit_permit", s("permit-old")),
        ("commit_permit_at", Num("1000".into())),
        ("note", s("Connected\nCommit permit: permit-old")),
    ]));
    let cb_out = application::event(&obj(vec![
        ("state", rc_state),
        ("action", s("failure")),
        ("root", s(&root)),
        ("inputs", obj(vec![("purpose", s("rc:req-1")), ("error", s("timeout"))])),
    ])).expect("rc callback failure");
    let cb_st = get(&cb_out, "state");
    assert_eq!(text(get(cb_st, "rc"), "commit_permit"), "", "expired commit_permit must be cleared in callback");
    assert!(!text(get(cb_st, "rc"), "note").contains("Commit permit:"), "expired permit note must be cleared in callback");

    // 2. Queued steer must NOT fire on failure, nor after resume + passive viewport event.
    let started = application::event(&obj(vec![
        ("state", state.clone()),
        ("action", s("send")),
        ("root", s(&root)),
        ("inputs", obj(vec![("draft", s("hello"))])),
    ])).expect("start send turn");
    let busy_st = get(&started, "state").clone();
    let ticket = text(get(&started, "effect"), "ticket");
    let queued = application::event(&obj(vec![
        ("state", busy_st),
        ("action", s("send")),
        ("root", s(&root)),
        ("inputs", obj(vec![("draft", s("steer after fail"))])),
    ])).expect("queue steer while busy");
    let q_st = get(&queued, "state").clone();

    let failed = application::event(&obj(vec![
        ("state", q_st.clone()),
        ("action", s("failure")),
        ("root", s(&root)),
        ("inputs", obj(vec![("purpose", s("model")), ("ticket", s(&ticket)), ("error", s("upstream 500"))])),
    ])).expect("failure event");
    assert_eq!(get(&failed, "effect"), &Null, "failure must not auto-launch queued steer");
    assert!(boolean(get(&failed, "state"), "notice_error"), "failure must keep notice_error=true");
    assert_eq!(text(get(&failed, "state"), "draft"), "steer after fail", "failure must restore queued steer to draft");

    let resumed = application::event(&obj(vec![
        ("state", q_st),
        ("action", s("resume")),
        ("root", s(&root)),
        ("inputs", obj(vec![])),
    ])).expect("resume event");
    let passive = application::event(&obj(vec![
        ("state", get(&resumed, "state").clone()),
        ("action", s("viewport")),
        ("root", s(&root)),
        ("inputs", obj(vec![])),
    ])).expect("passive viewport after resume");
    assert_eq!(get(&passive, "effect"), &Null, "passive viewport after resume must not replay queued steer");

    // 3. Multi-hop Err preserves steers taken on earlier hops via INFLIGHT_LOCAL_STEERS.
    clear_local_steers();
    push_local_steer("c1", "first hop steer");
    let taken = take_local_steers("c1");
    assert_eq!(taken, vec!["first hop steer".to_string()]);
    assert!(pending_local_steers("c1").is_empty());
    restore_inflight_local_steers();
    assert_eq!(pending_local_steers("c1"), vec!["first hop steer".to_string()]);
    commit_inflight_local_steers();
    clear_local_steers();
}

#[test]
fn e2e_desktop_loopback_retries_stale_draft_and_over_256_hops() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    enum WireReply {
        DropEarly,
        Status(u16, &'static str),
        Json(String),
        JsonThenSteer { content: String, chat_id: String, steer: String },
    }

    fn spawn_raw_peer(steps: Vec<WireReply>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for step in steps {
                let Ok((mut socket, _)) = listener.accept() else { break };
                let mut req = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut wanted = usize::MAX;
                let mut header = 0usize;
                while req.len() < wanted {
                    match socket.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&chunk[..n]);
                            if header == 0 {
                                if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header = at + 4;
                                    let head = String::from_utf8_lossy(&req[..header]).into_owned();
                                    let len = head
                                        .lines()
                                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().parse::<usize>().unwrap_or(0)))
                                        .unwrap_or(0);
                                    wanted = header.saturating_add(len);
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                seen.push(String::from_utf8_lossy(&req).into_owned());
                match step {
                    WireReply::DropEarly => {
                        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{\"partial\":");
                        let _ = socket.flush();
                    }
                    WireReply::Status(code, body) => {
                        let wire = format!(
                            "HTTP/1.1 {code} Err\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(wire.as_bytes());
                        let _ = socket.flush();
                    }
                    WireReply::Json(content) => {
                        let body = obj(vec![("choices", Arr(vec![obj(vec![
                            ("index", Num("0".into())),
                            ("message", obj(vec![("role", s("assistant")), ("content", s(&content))])),
                            ("finish_reason", s("stop")),
                        ])]))]).string();
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(wire.as_bytes());
                        let _ = socket.flush();
                    }
                    WireReply::JsonThenSteer { content, chat_id, steer } => {
                        push_local_steer(&chat_id, &steer);
                        let body = obj(vec![("choices", Arr(vec![obj(vec![
                            ("index", Num("0".into())),
                            ("message", obj(vec![("role", s("assistant")), ("content", s(&content))])),
                            ("finish_reason", s("stop")),
                        ])]))]).string();
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(wire.as_bytes());
                        let _ = socket.flush();
                    }
                }
            }
            seen
        });
        (port, handle)
    }

    fn make_state(root: &str, port: u16, perm_mode: &str) -> Json {
        let opened = core_event(&Null, root, "resume", &Null).expect("resume");
        let mut state = get(&opened, "state").clone();
        put(&mut state, "profiles", Arr(vec![profile(port)]));
        put(&mut state, "permission_mode", s(perm_mode));
        put(&mut state, "approval_root", s(root));
        let mut agents = get(&state, "agents").array().cloned().unwrap_or_default();
        if let Some(a) = agents.first_mut() {
            put(a, "tools", s("list,read,write,run_shell_command"));
        }
        put(&mut state, "agents", Arr(agents));
        state
    }

    // Sub-test A: real TCP peer drops early -> HTTP 503 -> HTTP 200 EMPTY_REPLY -> XML write with PowerShell backticks -> TASK_COMPLETE.
    let dir_a = std::env::temp_dir().join(format!("rllm-e2e-retry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_a);
    std::fs::create_dir_all(&dir_a).unwrap();
    let root_a = dir_a.to_string_lossy().to_string();
    let ps_script = "$joined = $lines -join \"`n\"\n$old = \"    'f10'   = @(0x79, 0x44, `$false)\"\n";
    let xml_write = format!(
        "<tool_call>\n<function=write>\n<parameter=path>patch.ps1</parameter>\n<parameter=content>\n{ps_script}\n</parameter>\n</function>\n</tool_call>"
    );
    let (port_a, handle_a) = spawn_raw_peer(vec![
        WireReply::DropEarly,
        WireReply::Status(503, "overloaded"),
        WireReply::Json(String::new()),
        WireReply::Json(xml_write),
        WireReply::Json("Wrote patch.ps1 cleanly.\nTASK_COMPLETE".into()),
    ]);
    let mut state_a = make_state(&root_a, port_a, "yolo");
    let ui_a = advance_shown(
        &mut state_a,
        &root_a,
        "send",
        obj(vec![("draft", s("Write patch.ps1 and verify. Do not stop until done."))]),
        &mut |_| {},
    ).expect("advance_shown must recover across peer drop, 503, and EMPTY_REPLY");
    assert!(!boolean(&state_a, "notice_error"), "unexpected error: {}", text(&state_a, "notice"));
    assert_eq!(text(&ui_a, "draft"), "");
    assert_eq!(std::fs::read_to_string(dir_a.join("patch.ps1")).unwrap(), ps_script);
    assert_eq!(handle_a.join().unwrap().len(), 5, "all 5 loopback HTTP exchanges must occur");
    let _ = std::fs::remove_dir_all(&dir_a);

    // Sub-test B: stale state["draft"] captured during approve must NEVER resurrect or concatenate when a live local steer arrives!
    let dir_b = std::env::temp_dir().join(format!("rllm-e2e-steer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_b);
    std::fs::create_dir_all(&dir_b).unwrap();
    let root_b = dir_b.to_string_lossy().to_string();
    let mut state_b = make_state(&root_b, 9, "ask");
    let active_b = text(&state_b, "active");
    let (port_b, handle_b) = spawn_raw_peer(vec![
        WireReply::Json(r#"{"tool":"write","args":{"path":"step.txt","content":"ok"}}"#.into()),
        WireReply::JsonThenSteer {
            content: "First answer done.\nTASK_COMPLETE".into(),
            chat_id: active_b.clone(),
            steer: "Fresh live steer".into(),
        },
        WireReply::Json("Steer answer done.\nTASK_COMPLETE".into()),
    ]);
    put(&mut state_b, "profiles", Arr(vec![profile(port_b)]));
    clear_local_steers();
    let _ui_wait = advance_shown(
        &mut state_b,
        &root_b,
        "send",
        obj(vec![("draft", s("Write step.txt"))]),
        &mut |_| {},
    ).expect("send stops at approval");
    assert_eq!(text(&state_b, "dialog"), "approval");
    // Simulate stale composer text carried into approve, while live local steer arrives during the in-flight model call.
    let ui_b = advance_shown(
        &mut state_b,
        &root_b,
        "approve",
        obj(vec![("draft", s("stale old composer draft"))]),
        &mut |_| {},
    ).expect("advance_shown approve + local steer");
    let seen_b = handle_b.join().unwrap();
    assert_eq!(seen_b.len(), 3, "write proposal + post-write reply + steered turn must all execute");
    assert!(seen_b[2].contains("Fresh live steer"), "steered turn must carry the live steer");
    assert!(!seen_b[2].contains("stale old composer draft"), "stale draft must not be sent with steer");
    assert_eq!(text(&state_b, "draft"), "", "stale draft must not resurrect into state['draft']");
    assert_eq!(text(&ui_b, "draft"), "", "stale draft must not resurrect into ui['draft']");
    clear_local_steers();
    let _ = std::fs::remove_dir_all(&dir_b);

    // Sub-test C: productive multi-step run with 135 real file writes (>270 hops, past old EFFECT_HOPS=256 cap).
    let dir_c = std::env::temp_dir().join(format!("rllm-e2e-hops-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_c);
    std::fs::create_dir_all(&dir_c).unwrap();
    let root_c = dir_c.to_string_lossy().to_string();
    let mut replies_c = Vec::with_capacity(136);
    for idx in 1..=135usize {
        replies_c.push(WireReply::Json(
            obj(vec![
                ("tool", s("write")),
                ("args", obj(vec![("path", s(&format!("f{idx}.txt"))), ("content", s(&format!("ok-{idx}")))])),
            ]).string()
        ));
    }
    replies_c.push(WireReply::Json("All 135 files written.\nTASK_COMPLETE".into()));
    let (port_c, handle_c) = spawn_raw_peer(replies_c);
    let mut state_c = make_state(&root_c, port_c, "yolo");
    let mut res_c = match get(&state_c, "resources") {
        Obj(_) => get(&state_c, "resources").clone(),
        _ => obj(vec![]),
    };
    put(&mut res_c, "turn_step_budget", s("200"));
    state_c = set_field(state_c, "resources", res_c);
    let _ui_c = advance_shown(
        &mut state_c,
        &root_c,
        "send",
        obj(vec![("draft", s("Write 135 files without stopping"))]),
        &mut |_| {},
    ).expect("productive 135-tool (>270 hop) run must complete without hitting artificial EFFECT_HOPS cap");
    assert!(!boolean(&state_c, "notice_error"), "unexpected error: {}", text(&state_c, "notice"));
    assert_eq!(std::fs::read_to_string(dir_c.join("f135.txt")).unwrap(), "ok-135");
    assert_eq!(handle_c.join().unwrap().len(), 136);
    let _ = std::fs::remove_dir_all(&dir_c);
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
struct TestRuler;

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
impl window::arrange::Ruler for TestRuler {
    fn height(&mut self, font: usize, value: &str, width: i32) -> i32 {
        let line = self.line(font);
        let chars_per_line = (width / 8).max(1) as usize;
        let lines = value
            .lines()
            .map(|l| (l.chars().count().max(1) + chars_per_line - 1) / chars_per_line)
            .sum::<usize>()
            .max(1);
        lines as i32 * line
    }

    fn width(&mut self, _font: usize, value: &str) -> i32 {
        value.chars().count() as i32 * 8
    }

    fn line(&self, font: usize) -> i32 {
        window::arrange::FACES.get(font).map(|(size, _)| *size + 4).unwrap_or(18)
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
fn scene_hit_at(scene: &window::arrange::Scene, x: i32, y: i32) -> Option<String> {
    scene.hits.iter().rev().find_map(|hit| {
        let inside = x >= hit.area[0] && y >= hit.area[1] && x < hit.area[0] + hit.area[2] && y < hit.area[1] + hit.area[3];
        let shown = hit.clip.map_or(true, |clip| x >= clip[0] && y >= clip[1] && x < clip[2] && y < clip[3]);
        (inside && shown && !hit.action.is_empty()).then(|| hit.action.clone())
    })
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
#[test]
fn desktop_sidebar_buttons_hit_test_and_dispatch_idle_and_busy() {
    let dir = std::env::temp_dir().join(format!("rllm-sidebar-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let root = dir.to_string_lossy().to_string();

    let mut state = Null;
    let initial_ui = advance(&mut state, &root, "resume", Null).expect("resume");

    let compose_ui = |ui: &Json, working: bool| {
        let mut ruler = TestRuler;
        let view = window::arrange::View {
            ui,
            profile_form: false,
            width: 1280,
            height: 800,
            dpi: 96,
            scroll: 0,
            stick: true,
            modal_scroll: 0,
            page_at: 0,
            draft_lines: 1,
            working,
            menu: false,
            note: "",
        };
        window::arrange::compose(&view, &mut ruler)
    };

    let expected_tabs = ["chat", "history", "workspace", "link_home", "config", "agent_settings"];
    let scene_idle = compose_ui(&initial_ui, false);
    for tab in expected_tabs {
        let hit = scene_idle
            .hits
            .iter()
            .find(|h| h.action == tab)
            .unwrap_or_else(|| panic!("sidebar tab {tab} missing from idle scene hits"));
        let cx = hit.area[0] + hit.area[2] / 2;
        let cy = hit.area[1] + hit.area[3] / 2;
        assert_eq!(
            scene_hit_at(&scene_idle, cx, cy).as_deref(),
            Some(tab),
            "clicking center of sidebar tab {tab} when idle must resolve to {tab}"
        );
    }

    // Idle dispatch: every sidebar button responds cleanly.
    let ui_history = advance(&mut state, &root, "history", obj(vec![])).expect("idle history");
    assert_eq!(text(&ui_history, "page"), "history");
    assert_eq!(get(&ui_history, "modal"), &Null);

    let ui_workspace = advance(&mut state, &root, "workspace", obj(vec![])).expect("idle workspace");
    assert_eq!(text(&ui_workspace, "page"), "workspace");
    assert_eq!(get(&ui_workspace, "modal"), &Null);

    let ui_remote = advance(&mut state, &root, "link_home", obj(vec![])).expect("idle link_home");
    assert_ne!(get(&ui_remote, "modal"), &Null, "idle Remote must open a modal");
    let remote_title = text(get(&ui_remote, "modal"), "title");
    assert!(!remote_title.is_empty(), "Remote modal must have a title");

    let _ = advance(&mut state, &root, "close", obj(vec![])).expect("idle close remote");

    let ui_config = advance(&mut state, &root, "config", obj(vec![])).expect("idle config");
    assert_eq!(text(get(&ui_config, "modal"), "title"), "App settings");

    let _ = advance(&mut state, &root, "close", obj(vec![])).expect("idle close config");

    let ui_agent = advance(&mut state, &root, "agent_settings", obj(vec![])).expect("idle agent_settings");
    assert_eq!(text(get(&ui_agent, "modal"), "title"), "Agent settings");

    let ui_chat = advance(&mut state, &root, "chat", obj(vec![])).expect("idle chat");
    assert_eq!(text(&ui_chat, "page"), "chat");
    assert_eq!(get(&ui_chat, "modal"), &Null);

    // Busy dispatch: simulate an active model/task turn where app.busy == true.
    let mut busy_state = state.clone();
    put(&mut busy_state, "busy", Bool(true));
    put(&mut busy_state, "agent_running", Bool(true));
    put(&mut busy_state, "task_run", obj(vec![("goal", s("multi-step task"))]));
    put(&mut busy_state, "notice", s("Receiving reply…"));
    let busy_ui = application::ui(&busy_state);

    let scene_busy = compose_ui(&busy_ui, true);
    for tab in expected_tabs {
        let hit = scene_busy
            .hits
            .iter()
            .find(|h| h.action == tab)
            .unwrap_or_else(|| panic!("sidebar tab {tab} missing from busy scene hits"));
        let cx = hit.area[0] + hit.area[2] / 2;
        let cy = hit.area[1] + hit.area[3] / 2;
        assert_eq!(
            scene_hit_at(&scene_busy, cx, cy).as_deref(),
            Some(tab),
            "clicking center of sidebar tab {tab} when busy must resolve to {tab}"
        );
    }

    let mut nav = BusyNav::default();
    let mut current_ui = busy_ui;

    // History while busy
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "history", obj(vec![]))
        .expect("busy history")
        .expect("busy history must produce UI");
    assert_eq!(text(&current_ui, "page"), "history");
    assert_eq!(get(&current_ui, "modal"), &Null);

    // Workspace while busy + read-only section card clickable in scene
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "workspace", obj(vec![]))
        .expect("busy workspace")
        .expect("busy workspace must produce UI");
    assert_eq!(text(&current_ui, "page"), "workspace");
    let ws_scene = compose_ui(&current_ui, true);
    assert!(
        ws_scene.hits.iter().any(|h| h.action == "workspace_projects"),
        "Workspace read-only sections must remain clickable while busy"
    );

    // Remote (link_home) -> Share this desktop (link_share) -> Close while busy
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "link_home", obj(vec![]))
        .expect("busy link_home")
        .expect("busy link_home must produce UI");
    assert_eq!(text(get(&current_ui, "modal"), "title"), remote_title);
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "link_share", obj(vec![]))
        .expect("busy link_share")
        .expect("busy link_share must produce UI");
    assert_eq!(text(get(&current_ui, "modal"), "title"), "Share this desktop");
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "close", obj(vec![]))
        .expect("busy close remote")
        .expect("busy close remote must produce UI");
    assert_eq!(get(&current_ui, "modal"), &Null);

    // App settings (config) -> LLM connections -> Close while busy
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "config", obj(vec![]))
        .expect("busy config")
        .expect("busy config must produce UI");
    assert_eq!(text(get(&current_ui, "modal"), "title"), "App settings");
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "connections", obj(vec![]))
        .expect("busy connections")
        .expect("busy connections must produce UI");
    assert_ne!(get(&current_ui, "modal"), &Null);
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "close", obj(vec![]))
        .expect("busy close connections")
        .expect("busy close connections must produce UI");
    assert_eq!(get(&current_ui, "modal"), &Null);

    // Agent settings -> Agent profiles -> Close while busy
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "agent_settings", obj(vec![]))
        .expect("busy agent_settings")
        .expect("busy agent_settings must produce UI");
    assert_eq!(text(get(&current_ui, "modal"), "title"), "Agent settings");
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "agents", obj(vec![]))
        .expect("busy agents")
        .expect("busy agents must produce UI");
    assert_ne!(get(&current_ui, "modal"), &Null);

    // Mutating actions must NOT bypass busy protection.
    assert!(
        nav.apply_action(&busy_state, &current_ui, &root, "toggle_auto_updates", obj(vec![]))
            .expect("busy mutating check")
            .is_none(),
        "mutating actions must not run locally via BusyNav"
    );
    assert!(
        nav.apply_action(&busy_state, &current_ui, &root, "new", obj(vec![]))
            .expect("busy new chat check")
            .is_none(),
        "new chat must not run locally via BusyNav"
    );

    // Chat button returns cleanly to chat.
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "chat", obj(vec![]))
        .expect("busy chat")
        .expect("busy chat must produce UI");
    assert_eq!(text(&current_ui, "page"), "chat");
    assert_eq!(get(&current_ui, "modal"), &Null);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
#[test]
fn desktop_sidebar_busy_nav_survives_streaming_and_reconciles_finish() {
    let dir = std::env::temp_dir().join(format!("rllm-sidebar-stream-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let root = dir.to_string_lossy().to_string();

    let mut base_state = Null;
    let _ = advance(&mut base_state, &root, "resume", Null).expect("resume");
    let chat_id = text(&base_state, "active");

    let mut busy_state = base_state.clone();
    put(&mut busy_state, "busy", Bool(true));
    put(&mut busy_state, "notice", s("Thinking…"));
    let mut current_ui = application::ui(&busy_state);

    let mut nav = BusyNav::default();

    // User opens App settings while Queen is streaming.
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "config", obj(vec![]))
        .expect("busy config")
        .expect("config UI");
    assert_eq!(text(get(&current_ui, "modal"), "title"), "App settings");

    // Worker publishes a streaming update on Chat.
    let mut worker_state = busy_state.clone();
    put(&mut worker_state, "stream_text", s("Working through step 3..."));
    put(&mut worker_state, "notice", s("Receiving reply…"));
    let worker_ui = application::ui(&worker_state);

    current_ui = nav.merge_shown(worker_ui, &current_ui, &chat_id);
    assert_eq!(
        text(get(&current_ui, "modal"), "title"),
        "App settings",
        "streaming WM_SHOWN update must NOT close App settings modal"
    );
    assert_eq!(text(&current_ui, "visible_status"), "Receiving reply…");

    // Queue a local steer, then click Chat: must show live streamed reply + queued steer.
    clear_local_steers();
    push_local_steer(&chat_id, "keep going");
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "chat", obj(vec![]))
        .expect("busy return to chat")
        .expect("chat UI");
    assert_eq!(text(&current_ui, "page"), "chat");
    assert_eq!(get(&current_ui, "modal"), &Null);
    let msgs = match get(&current_ui, "messages") {
        Arr(list) => list.clone(),
        _ => Vec::new(),
    };
    assert!(
        msgs.iter().any(|m| text(m, "content").contains("Working through step 3...")),
        "returning to Chat must show the latest streamed assistant text"
    );
    assert!(
        msgs.iter().any(|m| text(m, "content") == "keep going" && boolean(m, "queued_steer")),
        "returning to Chat must preserve queued local steers"
    );
    clear_local_steers();

    // User switches to History while busy, and the worker finishes normally.
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "history", obj(vec![]))
        .expect("busy history")
        .expect("history UI");
    assert_eq!(text(&current_ui, "page"), "history");

    let mut finished_state = base_state.clone();
    put(&mut finished_state, "busy", Bool(false));
    put(&mut finished_state, "notice", s("Ready"));
    let mut chats = match get(&finished_state, "chats") {
        Arr(list) => list.clone(),
        _ => Vec::new(),
    };
    if let Some(chat) = chats.first_mut() {
        put(chat, "messages", Arr(vec![obj(vec![("role", s("assistant")), ("content", s("All done."))])]));
    }
    put(&mut finished_state, "chats", Arr(chats));
    let mut finished_ui = application::ui(&finished_state);

    nav.reconcile_finished(&mut finished_state, &mut finished_ui);
    assert_eq!(text(&finished_ui, "page"), "history", "finishing normally must keep user on History");
    assert!(!boolean(&finished_ui, "busy"), "finished UI must no longer be busy");
    assert!(
        text(&finished_state, "chats").is_empty() && finished_state.string().contains("All done."),
        "worker reply must be preserved in finished_state"
    );

    // If the worker finishes with an approval modal, reconcile_finished must surface it.
    let _ = nav
        .apply_action(&busy_state, &current_ui, &root, "workspace", obj(vec![]))
        .expect("busy workspace")
        .expect("workspace UI");
    let mut approval_state = base_state.clone();
    put(&mut approval_state, "dialog", s("status"));
    let mut approval_ui = application::ui(&approval_state);
    assert_eq!(text(get(&approval_ui, "modal"), "title"), "Operation status");
    nav.reconcile_finished(&mut approval_state, &mut approval_ui);
    assert_eq!(
        text(get(&approval_ui, "modal"), "title"),
        "Operation status",
        "worker modal must take precedence on finish"
    );

    // If worker_ui was emitted on a non-chat page (e.g. a workspace operation),
    // clicking Chat must still navigate to Chat and not snap back to workspace.
    let mut non_chat_worker_state = busy_state.clone();
    put(&mut non_chat_worker_state, "page", s("workspace"));
    put(&mut non_chat_worker_state, "notice", s("Syncing workspace…"));
    let non_chat_worker_ui = application::ui(&non_chat_worker_state);
    current_ui = nav.merge_shown(non_chat_worker_ui, &current_ui, &chat_id);
    current_ui = nav
        .apply_action(&busy_state, &current_ui, &root, "chat", obj(vec![]))
        .expect("busy chat from non-chat worker")
        .expect("chat UI");
    assert_eq!(text(&current_ui, "page"), "chat", "Chat click must not be overridden by non-chat worker_ui");
    assert_eq!(get(&current_ui, "modal"), &Null);
    assert_eq!(text(&current_ui, "visible_status"), "Syncing workspace…");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defect1_desktop_busy_session_sidebar_nav_shown_updates_and_worker_panic_guard() {
    let dir = temp_dir("defect1-busy-session");
    let root = dir.to_string_lossy().to_string();
    let out = application::event(&obj(vec![
        ("state", Null),
        ("action", s("resume")),
        ("root", s(&root)),
        ("inputs", obj(vec![])),
    ]))
    .expect("resume");
    let app_state = get(&out, "state").clone();
    let active_id = text(&app_state, "active");

    clear_local_steers();
    push_local_steer(&active_id, "queued steer survives busy sidebar nav");

    let mut busy_session = BusyNav::default();
    busy_session.reset();

    // Simulate a live streaming UI snapshot from the background worker.
    let mut live_shown = application::ui(&app_state);
    put(&mut live_shown, "busy", Bool(true));
    put(&mut live_shown, "visible_status", s("Receiving reply…"));
    put(
        &mut live_shown,
        "messages",
        Arr(vec![
            obj(vec![("role", s("user")), ("speaker", s("You")), ("content", s("Run build"))]),
            obj(vec![
                ("role", s("assistant")),
                ("speaker", s("Assistant · Responding")),
                ("content", s("Compiling crate now...")),
                ("streaming", Bool(true)),
            ]),
        ]),
    );
    let mut current_ui = application::ui(&app_state);
    let adopted = busy_session.merge_shown(live_shown.clone(), &current_ui, &active_id);
    assert_eq!(text(&adopted, "page"), "chat");
    assert!(
        get(&adopted, "messages")
            .array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .any(|m| text(m, "content") == "queued steer survives busy sidebar nav" && boolean(m, "queued_steer")),
        "queued steer must remain attached on live chat SHOWN"
    );

    // 1. Clicking History while busy opens History immediately without losing the busy turn or steer.
    let hist_ui = busy_session.apply_action(&app_state, &current_ui, &root, "history", obj(vec![]))
        .expect("history busy nav")
        .expect("history must produce UI");
    assert_eq!(text(&hist_ui, "page"), "history");
    assert_eq!(get(&hist_ui, "modal"), &Null);
    assert!(boolean(&hist_ui, "busy"));
    current_ui = hist_ui;

    // 2. While user is on History, a new SHOWN streaming token MUST NOT yank them back to Chat.
    let mut live_shown_2 = live_shown.clone();
    put(&mut live_shown_2, "visible_status", s("Still streaming…"));
    put(
        &mut live_shown_2,
        "messages",
        Arr(vec![
            obj(vec![("role", s("user")), ("speaker", s("You")), ("content", s("Run build"))]),
            obj(vec![
                ("role", s("assistant")),
                ("speaker", s("Assistant · Responding")),
                ("content", s("Compiling crate now... done linking.")),
                ("streaming", Bool(true)),
            ]),
        ]),
    );
    current_ui = busy_session.merge_shown(live_shown_2.clone(), &current_ui, &active_id);
    assert_eq!(text(&current_ui, "page"), "history");
    assert_eq!(text(&current_ui, "visible_status"), "Still streaming…");

    // 3. Clicking Workspace, Remote (link_home), App settings (config), Agent settings, and submenus while busy.
    let ws_ui = busy_session.apply_action(&app_state, &current_ui, &root, "workspace", obj(vec![]))
        .expect("workspace busy nav")
        .expect("workspace UI");
    current_ui = ws_ui.clone();
    assert_eq!(text(&ws_ui, "page"), "workspace");
    assert_eq!(get(&ws_ui, "modal"), &Null);

    let ws_sub = busy_session.apply_action(&app_state, &current_ui, &root, "workspace_projects", obj(vec![]))
        .expect("workspace_projects busy nav")
        .expect("workspace_projects UI");
    current_ui = ws_sub.clone();
    assert_eq!(text(get(&ws_sub, "modal"), "title"), "Projects");

    let remote_ui = busy_session.apply_action(&app_state, &current_ui, &root, "link_home", obj(vec![]))
        .expect("link_home busy nav")
        .expect("link_home UI");
    current_ui = remote_ui.clone();
    assert_eq!(text(get(&remote_ui, "modal"), "title"), "Linked tasks");

    let cfg_ui = busy_session.apply_action(&app_state, &current_ui, &root, "config", obj(vec![]))
        .expect("config busy nav")
        .expect("config UI");
    current_ui = cfg_ui.clone();
    assert_eq!(text(get(&cfg_ui, "modal"), "title"), "App settings");

    let agent_ui = busy_session.apply_action(&app_state, &current_ui, &root, "agent_settings", obj(vec![]))
        .expect("agent_settings busy nav")
        .expect("agent_settings UI");
    current_ui = agent_ui.clone();
    assert_eq!(text(get(&agent_ui, "modal"), "title"), "Agent settings");

    // 4. Returning to Chat via sidebar restores latest live streamed messages + queued steer.
    let chat_ui = busy_session.apply_action(&app_state, &current_ui, &root, "chat", obj(vec![]))
        .expect("chat busy nav")
        .expect("chat UI");
    current_ui = chat_ui.clone();
    assert_eq!(text(&chat_ui, "page"), "chat");
    assert_eq!(get(&chat_ui, "modal"), &Null);
    let chat_msgs = get(&chat_ui, "messages").array().cloned().unwrap_or_default();
    assert!(
        chat_msgs.iter().any(|m| text(m, "content").contains("done linking.")),
        "returning to chat must show latest worker SHOWN stream"
    );
    assert!(
        chat_msgs
            .iter()
            .any(|m| text(m, "content") == "queued steer survives busy sidebar nav" && boolean(m, "queued_steer")),
        "queued steer must survive sidebar round-trip"
    );

    // 5. Navigating to App settings before worker completion preserves modal on normal finish,
    //    but yields to an approval modal if worker requires tool approval.
    let _ = busy_session.apply_action(&app_state, &current_ui, &root, "config", obj(vec![]))
        .expect("reopen config")
        .expect("config UI");
    let mut finished_state = app_state.clone();
    let mut finished_ui = application::ui(&finished_state);
    busy_session.reconcile_finished(&mut finished_state, &mut finished_ui);
    assert_eq!(text(get(&finished_ui, "modal"), "title"), "App settings");

    busy_session.reset();
    let _ = busy_session.apply_action(&app_state, &current_ui, &root, "history", obj(vec![]))
        .expect("open history")
        .expect("history UI");
    let mut approval_state = app_state.clone();
    put(&mut approval_state, "dialog", s("approval"));
    put(
        &mut approval_state,
        "pending",
        obj(vec![("tool", s("write")), ("args", obj(vec![("path", s("a.txt"))]))]),
    );
    let mut approval_ui = application::ui(&approval_state);
    busy_session.reconcile_finished(&mut approval_state, &mut approval_ui);
    assert_eq!(text(&approval_state, "dialog"), "approval", "worker approval modal must take priority");

    // 6. Worker panic and abnormal unwind recovery guarantee busy clears and inflight steers restore.
    clear_local_steers();
    push_local_steer("chat-panic", "steer before panic");
    let _ = take_local_steers("chat-panic");
    assert!(pending_local_steers("chat-panic").is_empty());

    let panic_err = execute_worker_result::<()>(std::panic::AssertUnwindSafe(|| {
        panic!("simulated worker crash");
    }))
    .unwrap_err();
    assert!(panic_err.contains("simulated worker crash"), "{panic_err}");
    assert_eq!(
        pending_local_steers("chat-panic"),
        vec!["steer before panic".to_string()],
        "worker panic must restore inflight local steers"
    );

    // 7. WorkerExitGuard triggers abort callback and clears worker_active on early drop/unwind.
    let worker_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let abort_seen = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    {
        let active_flag = worker_active.clone();
        let abort_slot = abort_seen.clone();
        let handle = std::thread::spawn(move || {
            let _guard = WorkerExitGuard::new(move |msg| {
                *abort_slot.lock().unwrap() = Some(msg);
                active_flag.store(false, Ordering::Release);
            });
            panic!("abnormal thread unwind");
        });
        assert!(handle.join().is_err());
    }
    assert!(!worker_active.load(Ordering::Acquire), "WorkerExitGuard must clear active flag on unwind");
    assert!(
        abort_seen.lock().unwrap().as_deref().unwrap_or("").contains("terminated unexpectedly"),
        "WorkerExitGuard must emit terminal error on unwind"
    );

    clear_local_steers();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defect2_desktop_sealed_vault_startup_sanitizes_real_history_without_mutating_state() {
    let dir = std::env::temp_dir().join(format!(
        "rllm_defect2_sealed_vault_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let root = path_text(&dir);
    let vault = Vault { path: dir.join("state.bin"), key: [0x5Au8; 32] };

    // Initialize a real desktop state, populate stored conversation history with the exact
    // audited shapes, and seal it to disk in state.bin.
    let mut state = match startup(&vault, &root) {
        Ok((st, _)) => st,
        Err(err) => panic!("initial desktop startup failed: {err}"),
    };
    let closed_fence_xml = concat!(
        "Let me check the game directory first.\n",
        "```json\n",
        "[]\n",
        "```<tool_call>\n",
        "<function=run_shell_command>\n",
        "<parameter=command>\n",
        "powershell -NoProfile -Command \"Get-ChildItem\"\n",
        "</parameter>\n",
        "</function>\n",
        "</tool_call>"
    );
    let unclosed_fence_xml = concat!(
        "Inspecting shader loader next.\n",
        "```json\n",
        "[]<tool_call>\n",
        "<function=run_shell_command>\n",
        "<parameter=command>\n",
        "dir gta5-black-knight-greatsword\\src\n",
        "</parameter>\n",
        "</function>\n",
        "</tool_call>"
    );
    let exact_args = "{\"args\":}";
    let malformed_fn_xml = concat!(
        "<tool_call>\n",
        "<function={\"args\":{\"path\":\"gta5-black-knight-greatsword/src/shv.rs\"},\"tool\":\"read\"}\n",
        "</parameter>\n",
        "</function>\n",
        "</tool_call>"
    );
    let literal_bad_summary = "Tool call: {\"args\":{\"path\":\"gta5-black-knight-greatsword/src/shv.rs\"},\"tool\":\"read\"}\n</parameter";

    let raw_messages = vec![
        obj(vec![("role", s("user")), ("content", s("Inspect shv.rs"))]),
        obj(vec![("role", s("assistant")), ("content", s(closed_fence_xml))]),
        obj(vec![("role", s("assistant")), ("content", s(unclosed_fence_xml))]),
        obj(vec![("role", s("assistant")), ("content", s(exact_args))]),
        obj(vec![("role", s("assistant")), ("content", s(malformed_fn_xml))]),
        obj(vec![("role", s("assistant")), ("content", s(literal_bad_summary))]),
    ];

    let active = text(&state, "active");
    let mut chats = get(&state, "chats").array().cloned().unwrap_or_default();
    let target = chats
        .iter_mut()
        .find(|c| text(c, "id") == active)
        .expect("active conversation must exist");
    put(target, "messages", Arr(raw_messages.clone()));
    put(&mut state, "chats", Arr(chats));
    vault.save(&state).expect("seal state.bin");
    let sealed_bytes_before = std::fs::read(&vault.path).expect("read sealed state.bin");

    // Reopen through the exact desktop --stdio cold-resume startup path.
    let (restored_state, ui) = startup(&vault, &root).expect("cold resume from sealed state.bin");
    let rendered = parse(&ui.string()).expect("stdio UI JSON must serialize cleanly");
    let ui_msgs = get(&rendered, "messages").array().cloned().unwrap_or_default();
    assert_eq!(ui_msgs.len(), raw_messages.len());

    assert_eq!(text(&ui_msgs[1], "content"), "Let me check the game directory first.");
    assert_eq!(text(&ui_msgs[2], "content"), "Inspecting shader loader next.");
    assert_eq!(text(&ui_msgs[3], "content"), "Tool call");
    assert_eq!(text(&ui_msgs[4], "content"), "Tool call: read (gta5-black-knight-greatsword/src/shv.rs)");
    assert_eq!(text(&ui_msgs[5], "content"), "Tool call: read (gta5-black-knight-greatsword/src/shv.rs)");

    for idx in 1..ui_msgs.len() {
        let content = text(&ui_msgs[idx], "content");
        for forbidden in [
            "<tool_call>",
            "</tool_call>",
            "<function=",
            "<parameter=",
            "</parameter",
            "{\"args\":",
            "```json",
            "[]",
        ] {
            assert!(
                !content.contains(forbidden),
                "desktop startup ui_msgs[{idx}] leaked `{forbidden}` in: {content:?}"
            );
        }
    }

    // Sealed state.bin on disk and stored conversation messages must remain untouched.
    assert_eq!(
        std::fs::read(&vault.path).expect("re-read state.bin"),
        sealed_bytes_before,
        "rendering UI must not rewrite or mutate sealed state.bin"
    );
    let restored_chats = get(&restored_state, "chats").array().cloned().unwrap_or_default();
    let restored_chat = restored_chats
        .iter()
        .find(|c| text(c, "id") == active)
        .expect("restored active chat");
    let restored_msgs = get(restored_chat, "messages").array().cloned().unwrap_or_default();
    for (idx, original) in raw_messages.iter().enumerate() {
        assert_eq!(
            text(&restored_msgs[idx], "content"),
            text(original, "content"),
            "stored message {idx} must stay intact in state"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e9_updater_stale_status_timeout_unified_tag_and_resumable_partial() {
    use std::io::{BufRead, BufReader};

    assert_eq!(desktop_update::format_utc_stamp(0), "1970-01-01__00-00-00Z");
    assert_eq!(desktop_update::format_utc_stamp(1_709_164_800), "2024-02-29__00-00-00Z");
    assert_eq!(desktop_update::format_utc_stamp(1_798_876_696), "2027-01-02__07-58-16Z");

    // 1. Stale "Checking for updates…" left by older build (missing checking.json), dead PID, or expired deadline.
    let stale_dir = temp_dir("e9-stale");
    std::fs::write(stale_dir.join("status"), "Checking for updates…").unwrap();
    let recovered = desktop_update::reconcile_stale_status_in(&stale_dir, false, 1_800_000_000);
    assert!(
        !recovered.contains("Checking for updates"),
        "missing checking.json must clear stale status: {recovered:?}"
    );
    assert!(recovered.contains("did not finish"), "{recovered:?}");
    assert_eq!(std::fs::read_to_string(stale_dir.join("status")).unwrap(), recovered);

    // Active in-process check must NOT be overwritten.
    std::fs::write(stale_dir.join("status"), "Checking for updates…").unwrap();
    assert_eq!(
        desktop_update::reconcile_stale_status_in(&stale_dir, true, 1_800_000_000),
        "Checking for updates…"
    );

    // Expired checking.json deadline must report timeout error.
    std::fs::write(
        stale_dir.join("checking.json"),
        r#"{"pid":999999,"started":100,"deadline":200}"#,
    )
    .unwrap();
    let timed_out = desktop_update::reconcile_stale_status_in(&stale_dir, false, 300);
    assert!(timed_out.contains("timed out"), "{timed_out:?}");
    assert!(!stale_dir.join("checking.json").exists());

    // 2. Download timeout on stalled socket must fail promptly and never leave "Checking for updates…".
    let hang_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hang_addr = hang_listener.local_addr().unwrap().to_string();
    let hang_server = std::thread::spawn(move || {
        if let Ok((_sock, _)) = hang_listener.accept() {
            std::thread::sleep(Duration::from_millis(900));
        }
    });
    let timeout_dir = temp_dir("e9-timeout");
    let payload = b"RLLM_UPDATE_PAYLOAD_FOR_RESUME_TEST_0123456789abcdef".repeat(256);
    let payload_file = timeout_dir.join("fixture.bin");
    std::fs::write(&payload_file, &payload).unwrap();
    let digest = release_update::file_sha256(&payload_file).unwrap();
    let _ = std::fs::remove_file(&payload_file);
    let asset_name = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "RLLM-Setup-x64.exe",
        ("windows", "aarch64") => "RLLM-Setup.exe",
        ("linux", "aarch64") => "RLLM-Desktop-linux-aarch64",
        _ => "RLLM-Desktop-linux-x86_64",
    };
    let old_tag = match std::env::consts::OS {
        "windows" => "RLLM__Windows-Desktop__2026-12-20__00-42-30Z",
        _ => "RLLM__Linux-Desktop__2026-12-20__00-42-30Z",
    };
    let unified_tag = "RLLM__2027-01-02__07-58-16Z";
    let feed = format!(
        r#"[
            {{"draft":false,"prerelease":false,"tag_name":"{old_tag}","assets":[{{"name":"{asset_name}","size":12,"digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}]}},
            {{"draft":false,"prerelease":false,"tag_name":"{unified_tag}","assets":[{{"name":"{asset_name}","size":{},"digest":"sha256:{digest}"}}]}}
        ]"#,
        payload.len()
    );
    let identity = desktop_update::BuildIdentity {
        floor: "2027-01-01__13-23-48Z".into(),
        installed_digest: None,
        source_build: false,
    };
    let status_after_timeout = desktop_update::run_check_in(
        &timeout_dir,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &identity,
        None,
        |_url, _limit, out| out.write_all(feed.as_bytes()).map_err(|e| e.to_string()),
        |_url, size, partial| {
            release_https::download_plain_http_resumable_for_test(
                &hang_addr,
                "/asset",
                size,
                partial,
                Duration::from_millis(250),
            )
        },
    );
    let _ = hang_server.join();
    assert!(
        status_after_timeout.to_ascii_lowercase().contains("timed out"),
        "stalled download must surface clear timeout error: {status_after_timeout:?}"
    );
    assert_eq!(
        std::fs::read_to_string(timeout_dir.join("status")).unwrap(),
        status_after_timeout
    );
    assert!(!timeout_dir.join("checking.json").exists());

    // 3. Unified tag selection beats legacy tag, dead legacy .part is cleaned up,
    //    and digest partial resumes via HTTP Range 206 to verified ready.json.
    let resume_dir = temp_dir("e9-resume");
    let legacy_part = resume_dir.join("download.999999.12345.0.part");
    std::fs::write(&legacy_part, b"stale-partial-bytes-from-dead-run").unwrap();
    let split = payload.len() / 2;
    let digest_part = resume_dir.join(format!("download.{digest}.part"));
    std::fs::write(&digest_part, &payload[..split]).unwrap();

    let range_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let range_addr = range_listener.local_addr().unwrap().to_string();
    let payload_for_server = payload.clone();
    let saw_range = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_range_srv = std::sync::Arc::clone(&saw_range);
    let range_server = std::thread::spawn(move || {
        let (mut sock, _) = range_listener.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        let mut range_start = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some(rest) = line.strip_prefix("Range: bytes=") {
                if let Some(start) = rest.trim().strip_suffix('-') {
                    if let Ok(v) = start.parse::<usize>() {
                        range_start = v;
                        saw_range_srv.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        let body = &payload_for_server[range_start..];
        let end = payload_for_server.len() - 1;
        let total = payload_for_server.len();
        let resp_head = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {range_start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        sock.write_all(resp_head.as_bytes()).unwrap();
        sock.write_all(body).unwrap();
        sock.flush().unwrap();
    });

    let resume_status = desktop_update::run_check_in(
        &resume_dir,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &identity,
        None,
        |_url, _limit, out| out.write_all(feed.as_bytes()).map_err(|e| e.to_string()),
        |_url, size, partial| {
            release_https::download_plain_http_resumable_for_test(
                &range_addr,
                "/asset",
                size,
                partial,
                Duration::from_secs(5),
            )
        },
    );
    range_server.join().unwrap();
    assert_eq!(resume_status, "Update ready for next opening");
    assert!(saw_range.load(Ordering::SeqCst), "download must send HTTP Range header to resume partial");
    assert!(!legacy_part.exists(), "stale legacy partial must be cleaned up");
    assert!(!digest_part.exists(), "completed partial must be renamed into verified payload");
    let cache = release_update::Cache {
        directory: &resume_dir,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        floor: &identity.floor,
        version: 0,
    };
    let (staged_file, staged_asset) = cache.ready().unwrap().expect("verified update must be ready");
    assert_eq!(staged_asset.tag, unified_tag, "unified tag must beat older legacy tag");
    assert_eq!(std::fs::read(&staged_file).unwrap(), payload);

    let _ = std::fs::remove_dir_all(&stale_dir);
    let _ = std::fs::remove_dir_all(&timeout_dir);
    let _ = std::fs::remove_dir_all(&resume_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn e9_linux_apply_binary_verifies_startup_and_updates_version() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("e9-linux-apply");
    let current = dir.join("RLLM-Desktop");
    let version = dir.join("version");
    std::fs::write(&current, "#!/bin/sh\necho old-build\n").unwrap();
    std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&version, "github-main-303f4b5\n").unwrap();

    // A broken staged binary that fails --tls-self-check must be refused without touching current.
    let bad_staged = dir.join("bad-staged");
    std::fs::write(&bad_staged, "#!/bin/sh\necho broken >&2\nexit 1\n").unwrap();
    let asset = release_update::Release {
        tag: "RLLM__2027-01-02__07-58-16Z".into(),
        name: "RLLM-Desktop-linux-x86_64".into(),
        digest: "a".repeat(64),
        size: 32,
    };
    let err = desktop_update::apply_linux_binary(&current, &bad_staged, &asset).unwrap_err();
    assert!(err.contains("startup self-check"), "{err}");
    assert!(std::fs::read_to_string(&current).unwrap().contains("old-build"));
    assert_eq!(std::fs::read_to_string(&version).unwrap(), "github-main-303f4b5\n");

    // A valid staged binary passing --tls-self-check replaces current atomically and stamps version.
    let good_staged = dir.join("good-staged");
    std::fs::write(
        &good_staged,
        "#!/bin/sh\nif [ \"$1\" = \"--tls-self-check\" ]; then echo 'tls primitives ok'; exit 0; fi\necho new-build\n",
    )
    .unwrap();
    desktop_update::apply_linux_binary(&current, &good_staged, &asset).unwrap();
    let probe = std::process::Command::new(&current).output().unwrap();
    assert!(probe.status.success());
    assert_eq!(String::from_utf8_lossy(&probe.stdout).trim(), "new-build");
    assert_eq!(
        std::fs::read_to_string(&version).unwrap(),
        format!("{} {}\n", asset.tag, asset.digest)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dev_build_mtime_floor_stages_newer_official_release_and_never_downgrades() {
    let dir = temp_dir("dev-build-update");
    let exe = dir.join("RLLM-Desktop");
    std::fs::write(&exe, b"local-source-build-binary").unwrap();
    // Simulate mini-mcp's local source-built version stamp (non-official github-main-*).
    std::fs::write(dir.join("version"), "github-main-303f4b5\n").unwrap();

    let identity = desktop_update::resolve_build_identity(
        Some(&exe),
        None,
        std::env::consts::OS,
    )
    .expect("unstamped source build must resolve a valid mtime floor");
    assert!(identity.source_build, "local build must be classified as source_build");
    assert!(
        release_update::valid_utc_stamp(&identity.floor),
        "floor must be a valid UTC stamp: {}",
        identity.floor
    );

    let asset_name = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "RLLM-Setup-x64.exe",
        ("windows", "aarch64") => "RLLM-Setup.exe",
        ("linux", "aarch64") => "RLLM-Desktop-linux-aarch64",
        _ => "RLLM-Desktop-linux-x86_64",
    };

    // 1. Older official release must NOT downgrade the fresher local source build.
    let old_feed = format!(
        r#"[{{"draft":false,"prerelease":false,"tag_name":"RLLM__2026-01-01__00-00-00Z","assets":[{{"name":"{asset_name}","size":16,"digest":"sha256:{}"}}]}}]"#,
        "b".repeat(64)
    );
    let cache_old = temp_dir("dev-build-old");
    let status_old = desktop_update::run_check_in(
        &cache_old,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &identity,
        None,
        |_url, _limit, out| out.write_all(old_feed.as_bytes()).map_err(|e| e.to_string()),
        |_url, _size, _partial| Err("should not download older release".into()),
    );
    assert!(
        status_old.starts_with("Up to date (local build "),
        "must not refuse with old dev-build error and must not downgrade: {status_old:?}"
    );
    assert!(!status_old.contains("This development build has no release timestamp"));

    // 2. Newer official release MUST stage cleanly for the unstamped source build.
    let new_payload = b"newer-official-release-bytes";
    let payload_file = dir.join("official.bin");
    std::fs::write(&payload_file, new_payload).unwrap();
    let new_digest = release_update::file_sha256(&payload_file).unwrap();
    let future_feed = format!(
        r#"[{{"draft":false,"prerelease":false,"tag_name":"RLLM__2099-01-01__00-00-00Z","assets":[{{"name":"{asset_name}","size":{},"digest":"sha256:{new_digest}"}}]}}]"#,
        new_payload.len()
    );
    let cache_new = temp_dir("dev-build-new");
    let status_new = desktop_update::run_check_in(
        &cache_new,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &identity,
        None,
        |_url, _limit, out| out.write_all(future_feed.as_bytes()).map_err(|e| e.to_string()),
        |_url, _size, partial| std::fs::write(partial, new_payload).map_err(|e| e.to_string()),
    );
    assert_eq!(status_new, "Update ready for next opening");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_old);
    let _ = std::fs::remove_dir_all(&cache_new);
}

#[test]
fn e8_pipe_closed_os_error_232_and_headless_gui_mode() {
    // 1. Verify Windows ERROR_NO_DATA (232), ERROR_BROKEN_PIPE (109), and BrokenPipe classification.
    assert!(is_pipe_closed(&io::Error::from_raw_os_error(232)));
    assert!(is_pipe_closed(&io::Error::from_raw_os_error(109)));
    assert!(is_pipe_closed(&io::Error::new(
        io::ErrorKind::BrokenPipe,
        "The pipe is being closed. (os error 232)"
    )));
    assert!(!is_pipe_closed(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "access denied"
    )));

    // 2. Verify headless invocations are NEVER classified as GUI mode (no startup-error.txt / MessageBoxW).
    let os = |items: &[&str]| -> Vec<std::ffi::OsString> {
        items.iter().map(std::ffi::OsString::from).collect()
    };
    assert!(is_gui_mode(&os(&["RLLM-Desktop"])));
    for flag in [
        "--mcp",
        "--stdio",
        "--check",
        "--linked",
        "--jsonl",
        "--scene-report",
        "--write-icon",
        "--tls-self-check",
        "--self-continue",
    ] {
        assert!(
            !is_gui_mode(&os(&["RLLM-Desktop", flag])),
            "{flag} must not be treated as GUI mode"
        );
    }

    // 3. Drive harness_mcp::serve_io against a stdout pipe failing with Windows os error 232.
    struct Pipe232Writer;
    impl Write for Pipe232Writer {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(232))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(232))
        }
    }
    let dir = temp_dir("e8-mcp-pipe-232");
    let vault = Vault {
        path: dir.join("state.bin"),
        key: read_key(&dir.join("key")).unwrap(),
    };
    let root = path_text(&dir);
    let (mut state, _) = startup(&vault, &root).unwrap();
    let req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n";
    let res = harness_mcp::serve_io(
        &mut state,
        &vault,
        &root,
        move || io::Cursor::new(req.as_bytes().to_vec()),
        Pipe232Writer,
    );
    assert!(
        res.is_ok(),
        "MCP server must treat closed stdout pipe (os error 232) as clean EOF, got: {res:?}"
    );

    // 4. next_line_bounded must treat closed stdin pipe (os error 232) as clean EOF.
    struct Pipe232Reader;
    impl Read for Pipe232Reader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(232))
        }
    }
    let mut buffered = io::BufReader::new(Pipe232Reader);
    assert_eq!(next_line_bounded(&mut buffered, 4096).unwrap(), None);

    // 5. run_stdio_session must also treat closed stdout pipe (os error 232) as clean EOF.
    let (_tx, rx) = std::sync::mpsc::sync_channel::<Result<Option<String>>>(1);
    let mut err_buf = Vec::new();
    let stdio_res = run_stdio_session(
        &mut state,
        &vault,
        &root,
        &obj(vec![("page", s("chat"))]),
        rx,
        &mut Pipe232Writer,
        &mut err_buf,
    );
    assert!(
        stdio_res.is_ok(),
        "stdio session must treat closed stdout pipe (os error 232) as clean EOF, got: {stdio_res:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn issue20_desktop_install_large_download_success_failure_cancel_and_prep_only() {
    use std::io::{BufRead, BufReader};

    let dir = temp_dir("issue20-install");
    let root = path_text(&dir);

    // 1. Starter desktop build profiles must advertise script_run.
    let mut init_state = core_event(&Null, &root, "resume", &Null)
        .unwrap()
        .get("state")
        .unwrap()
        .clone();
    let agents = get(&init_state, "agents").array().cloned().unwrap_or_default();
    let builder = agents
        .iter()
        .find(|a| text(a, "starter_id") == "general-worker")
        .expect("general-worker starter profile must exist");
    assert!(
        text(builder, "tools")
            .split(',')
            .any(|t| t.trim() == "script_run"),
        "desktop builder profile must advertise script_run: {}",
        text(builder, "tools")
    );

    // 2. Serve a >2 MiB benign installer payload over real loopback HTTP, save it with
    //    web_read(save_to), then write and execute a small runner script via script_run
    //    (matching the real Issue #20 desktop install sequence).
    let payload_rel = "downloads/benign-installer.bin";
    #[cfg(windows)]
    let (installer_rel, installer_script, fail_rel, fail_script, slow_rel, slow_script) = (
        "downloads/run-installer.cmd",
        "@echo off\r\nif not exist downloads\\benign-installer.bin exit /b 2\r\nif not exist installed mkdir installed\r\necho BENIGN_INSTALL_OK>installed\\ok.txt\r\necho BENIGN_INSTALL_OK\r\nexit /b 0\r\n",
        "downloads/fail-installer.cmd",
        "@echo off\r\necho missing prerequisite 1>&2\r\nexit /b 42\r\n",
        "downloads/slow-installer.cmd",
        "@echo off\r\nping -n 10 127.0.0.1 >nul\r\necho SHOULD_NOT_EXIST>installed\\cancelled.txt\r\nexit /b 0\r\n",
    );
    #[cfg(not(windows))]
    let (installer_rel, installer_script, fail_rel, fail_script, slow_rel, slow_script) = (
        "downloads/run-installer.sh",
        "#!/bin/sh\ntest -s downloads/benign-installer.bin || exit 2\nmkdir -p installed\necho BENIGN_INSTALL_OK > installed/ok.txt\necho BENIGN_INSTALL_OK\nexit 0\n",
        "downloads/fail-installer.sh",
        "#!/bin/sh\necho 'missing prerequisite' >&2\nexit 42\n",
        "downloads/slow-installer.sh",
        "#!/bin/sh\nsleep 10\nmkdir -p installed\necho SHOULD_NOT_EXIST > installed/cancelled.txt\nexit 0\n",
    );
    let big_installer = vec![0x5Au8; 2_250_000];

    let file_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let file_port = file_listener.local_addr().unwrap().port();
    let file_url = format!("http://127.0.0.1:{file_port}/installer.bin");
    let big_for_server = big_installer.clone();
    let file_server = std::thread::spawn(move || {
        // Serve two requests: (a) plain web_read exceeding 2 MiB buffer, (b) web_read with save_to streaming to disk.
        for _ in 0..2 {
            let Ok((mut sock, _)) = file_listener.accept() else { break };
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                big_for_server.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(&big_for_server);
            let _ = sock.flush();
        }
    });

    // Local model peer driving the full desktop install sequence:
    // Turn 1: plain web_read -> fails >2 MiB buffer -> core returns download_handoff with save_to
    // Turn 2: web_read with save_to -> desktop streams >2 MiB payload to disk and returns SHA-256 receipt
    // Turn 3: write runner script -> saves downloads/run-installer.{sh,cmd}
    // Turn 4: script_run on runner script -> desktop executes it -> exit 0 + installed/ok.txt
    // Turn 5: final verified answer
    let model_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let model_port = model_listener.local_addr().unwrap().port();
    let write_call = obj(vec![
        ("tool", s("write")),
        (
            "args",
            obj(vec![
                ("path", s(installer_rel)),
                ("content", s(installer_script)),
            ]),
        ),
    ])
    .string();
    let write_reply = obj(vec![(
        "choices",
        Arr(vec![obj(vec![
            ("message", obj(vec![("content", s(&write_call))])),
            ("finish_reason", s("stop")),
        ])]),
    )])
    .string();
    let replies = vec![
        format!("{{\"choices\":[{{\"message\":{{\"content\":\"{{\\\"tool\\\":\\\"web_read\\\",\\\"args\\\":{{\\\"url\\\":\\\"{file_url}\\\"}}}}\"}},\"finish_reason\":\"stop\"}}]}}"),
        format!("{{\"choices\":[{{\"message\":{{\"content\":\"{{\\\"tool\\\":\\\"web_read\\\",\\\"args\\\":{{\\\"url\\\":\\\"{file_url}\\\",\\\"save_to\\\":\\\"{payload_rel}\\\"}}}}\"}},\"finish_reason\":\"stop\"}}]}}"),
        write_reply,
        format!("{{\"choices\":[{{\"message\":{{\"content\":\"{{\\\"tool\\\":\\\"script_run\\\",\\\"args\\\":{{\\\"path\\\":\\\"{installer_rel}\\\"}}}}\"}},\"finish_reason\":\"stop\"}}]}}"),
        "{\"choices\":[{\"message\":{\"content\":\"Installed and verified.\"},\"finish_reason\":\"stop\"}]}".to_string(),
    ];
    let seen_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_requests_srv = std::sync::Arc::clone(&seen_requests);
    let model_server = std::thread::spawn(move || {
        for reply in replies {
            let (mut sock, _) = model_listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 || line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            seen_requests_srv
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.flush().unwrap();
        }
    });

    put(&mut init_state, "profiles", Arr(vec![profile(model_port)]));
    put(&mut init_state, "model", s("Linux loopback"));
    put(&mut init_state, "permission_mode", s("yolo"));
    // Select general-worker profile so web_read, write, and script_run are all enabled.
    let builder_idx = agents
        .iter()
        .position(|a| text(a, "starter_id") == "general-worker")
        .unwrap();
    put(&mut init_state, "default_agent", Num(builder_idx.to_string()));
    let mut chats = get(&init_state, "chats").array().cloned().unwrap_or_default();
    if let Some(first) = chats.first_mut() {
        put(first, "agent_profile", Num(builder_idx.to_string()));
    }
    put(&mut init_state, "chats", Arr(chats));
    put(&mut init_state, "approval_root", s(&root));

    let ui = advance(
        &mut init_state,
        &root,
        "send",
        obj(vec![("draft", s("Download and run the benign installer, then verify it."))]),
    )
    .expect("desktop install workflow must complete end to end");
    model_server.join().unwrap();
    file_server.join().unwrap();

    let reqs = seen_requests.lock().unwrap();
    assert_eq!(reqs.len(), 5, "expected 5 model turns");
    assert!(
        reqs[1].contains("download_handoff") && reqs[1].contains("save_to"),
        "web_read >2 MiB failure must include download_handoff guidance: {}",
        reqs[1]
    );
    assert!(
        reqs[2].contains("Saved download to workspace path:") && reqs[2].contains("SHA-256:"),
        "web_read(save_to) must deliver compact disk-download receipt: {}",
        reqs[2]
    );
    assert!(
        reqs[4].contains("Execution: exit 0") && reqs[4].contains("BENIGN_INSTALL_OK"),
        "script_run must deliver real installer exit 0 and stdout: {}",
        reqs[4]
    );
    assert_eq!(
        std::fs::read(dir.join(payload_rel)).unwrap().len(),
        big_installer.len()
    );
    assert!(
        std::fs::read_to_string(dir.join("installed").join("ok.txt"))
            .unwrap()
            .contains("BENIGN_INSTALL_OK")
    );
    let mut shown = Vec::new();
    collect_strings(&ui, &mut shown);
    assert!(shown.iter().any(|line| line.contains("Installed and verified.")));

    // 3. Installer non-zero failure must surface exact exit code and stderr.
    std::fs::write(dir.join(fail_rel), fail_script).unwrap();
    let fail_out = execution::run_desktop_script(
        &dir,
        &dir.join(fail_rel),
        fail_script,
        false,
        &|| false,
    )
    .expect("failing script must return its exit code and stderr");
    assert!(fail_out.contains("Execution: exit 42"), "{fail_out}");
    assert!(fail_out.contains("missing prerequisite"), "{fail_out}");

    // 4. Cancellation during script execution must surface explicit cancellation (not timeout)
    //    and prevent the installer from finishing.
    std::fs::write(dir.join(slow_rel), slow_script).unwrap();
    set_cancel_flag(false);
    let cancel_trigger = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(180));
        set_cancel_flag(true);
    });
    let cancel_err = execution::run_desktop_script(
        &dir,
        &dir.join(slow_rel),
        slow_script,
        false,
        &transport_cancelled,
    )
    .unwrap_err();
    cancel_trigger.join().unwrap();
    set_cancel_flag(false);
    assert!(
        cancel_err.to_ascii_lowercase().contains("cancelled") && !cancel_err.contains("time limit"),
        "cancellation must be distinct from timeout: {cancel_err:?}"
    );
    assert!(
        !dir.join("installed").join("cancelled.txt").exists(),
        "cancelled installer must not complete its installation"
    );

    // 5. Preparation-only host response to script_run must continue cleanly WITHOUT re-offering script_run.
    let send_step = core_event(
        &init_state,
        &root,
        "send",
        &obj(vec![("draft", s("Run the installer script again."))]),
    )
    .expect("send step for prep-only test");
    let send_state = send_step.get("state").unwrap().clone();
    let send_eff = send_step.get("effect").unwrap().clone();
    let script_call_body = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"choices\":[{{\"message\":{{\"content\":\"{{\\\"tool\\\":\\\"script_run\\\",\\\"args\\\":{{\\\"path\\\":\\\"{installer_rel}\\\"}}}}\"}},\"finish_reason\":\"stop\"}}]}}"
    );
    let mut net_cb = callback_inputs(&send_eff, &send_state);
    put(&mut net_cb, "data", Str(network::b64(script_call_body.as_bytes())));
    let tool_step = core_event(&send_state, &root, "network_result", &net_cb)
        .expect("model script_run proposal must produce a bound tool effect");
    let prep_state = tool_step.get("state").unwrap().clone();
    let tool_eff = tool_step.get("effect").unwrap().clone();
    assert_eq!(text(&tool_eff, "kind"), "tool");
    assert_eq!(text(&tool_eff, "tool"), "script_run");

    let mut prep_cb = obj(vec![
        ("purpose", s("local_tool")),
        ("tool_ticket", get(&tool_eff, "tool_ticket").clone()),
        ("tool_binding", get(&tool_eff, "tool_binding").clone()),
        (
            "output",
            obj(vec![("source", s(installer_script)), ("check", Bool(false))]),
        ),
    ]);
    if get(&prep_cb, "tool_ticket") == &Null {
        put(
            &mut prep_cb,
            "tool_ticket",
            get(get(&prep_state, "operation_expected"), "ticket").clone(),
        );
    }
    let prep_reply = core_event(&prep_state, &root, "tool_result", &prep_cb)
        .expect("preparation-only response must continue via failure followup");
    let prep_next = prep_reply.get("state").unwrap();
    let prep_effect = prep_reply.get("effect").unwrap();
    assert_eq!(text(prep_effect, "kind"), "network");
    assert_eq!(text(prep_effect, "purpose"), "model");
    let prep_chats = get(prep_next, "chats").array().unwrap();
    let active_id = text(prep_next, "active");
    let active_chat = prep_chats.iter().find(|c| text(c, "id") == active_id).unwrap();
    let last_msg = get(active_chat, "messages")
        .array()
        .unwrap()
        .last()
        .unwrap();
    let content = text(last_msg, "content");
    let payload_json = content
        .strip_prefix("Tool result data:\n")
        .expect("followup must append Tool result data");
    let parsed = parse(payload_json).unwrap();
    assert_eq!(get(&parsed, "completed_result"), &Bool(false));
    assert_eq!(
        text(&parsed, "diagnostic"),
        "This host returned prepared script source without executing it."
    );
    let avail: Vec<String> = get(get(&parsed, "allowed_fix"), "available_operations")
        .array()
        .unwrap()
        .iter()
        .filter_map(|v| v.text().ok().map(str::to_owned))
        .collect();
    assert!(
        !avail.iter().any(|op| op == "script_run" || op == "script_check"),
        "preparation-only followup must NEVER re-offer script_run/script_check: {avail:?}"
    );
    assert!(
        avail.iter().any(|op| op == workspace_command::TOOL),
        "desktop preparation-only followup must offer run_shell_command: {avail:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn headless_stdio_retries_emit_retry_and_error_lines_to_stdout() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!(
        "rllm-stdio-retries-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let root = path_text(&dir);
    let vault = Vault { path: dir.join("state.bin"), key: [0x5Au8; 32] };

    // Real loopback peer that returns HTTP 503 on all 3 provider attempts.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback peer");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept retry attempt");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"error":{"message":"backend unavailable"}}"#;
            let reply = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
        }
    });

    // Seed a saved vault with a local connection pointing at the failing loopback peer.
    let state = obj(vec![
        ("version", Num("1".into())),
        ("connection_revision", Num("1".into())),
        ("page", s("chat")),
        ("theme", s("dark")),
        ("capability_mode", s("assisted")),
        ("permission_mode", s("yolo")),
        ("selected", Num("0".into())),
        ("profiles", Arr(vec![obj(vec![
            ("name", s("MedGemma NPU")),
            ("protocol", s("chat")),
            ("model", s("medgemma-npu")),
            ("endpoint", s(&format!("http://127.0.0.1:{port}/v1/chat/completions"))),
            ("key", s("")),
            ("tool_format", s("json")),
            ("agent_role", s("both")),
            ("streams", Num("1".into())),
            ("plain", Bool(true)),
        ])])),
        ("chats", Arr(vec![])),
    ]);
    vault.save(&state).unwrap();
    let (mut state, initial_ui) = startup(&vault, &root).unwrap();

    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(Ok(Some(r#"{"action":"new","inputs":{}}"#.to_string()))).unwrap();
    tx.send(Ok(Some(
        r#"{"action":"send","inputs":{"draft":"Reply with ONLY the word OK."}}"#.to_string(),
    )))
    .unwrap();
    tx.send(Ok(Some("{not valid json".to_string()))).unwrap();
    tx.send(Ok(None)).unwrap();
    drop(tx);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    run_stdio_session(&mut state, &vault, &root, &initial_ui, rx, &mut stdout_buf, &mut stderr_buf)
        .expect("stdio session must finish cleanly");
    server.join().expect("loopback retry server thread");

    let stdout_text = String::from_utf8(stdout_buf).expect("stdout must be UTF-8");
    let lines: Vec<Json> = stdout_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| parse(line).unwrap_or_else(|e| panic!("invalid JSON on stdout ({e}): {line}")))
        .collect();

    assert!(
        lines.iter().any(|item| text(item, "provider_retry").contains("Provider attempt 1 of 3 failed")),
        "stdout must receive provider retry attempt 1 line; got {} lines: {:?}",
        lines.len(),
        lines.iter().map(|l| (text(l, "provider_retry"), text(l, "visible_status"), boolean(l, "busy"))).collect::<Vec<_>>()
    );
    assert!(
        lines.iter().any(|item| text(item, "provider_retry").contains("Provider attempt 2 of 3 failed")),
        "stdout must receive provider retry attempt 2 line; got {} lines",
        lines.len()
    );
    let final_send = lines
        .iter()
        .find(|item| {
            !boolean(item, "busy")
                && text(item, "visible_status").contains("Provider request failed after 3 attempts")
        })
        .unwrap_or_else(|| panic!("stdout must receive final error result after 3 attempts; got: {stdout_text}"));
    assert!(
        boolean(final_send, "notice_error") && text(final_send, "error").contains("Provider request failed after 3 attempts"),
        "final stdio error result must carry notice_error=true and error text; got: {}",
        final_send.string()
    );
    let final_msgs = get(final_send, "messages").array().cloned().unwrap_or_default();
    assert!(
        final_msgs.iter().any(|m| boolean(m, "error") && text(m, "content").contains("Provider request failed after 3 attempts")),
        "final stdio error result must also include the conversation error bubble; got: {final_msgs:?}"
    );

    // Invalid JSON request must also emit a JSON error line to stdout instead of going silent.
    let parse_err = lines.last().expect("trailing error line");
    assert!(
        !text(parse_err, "error").is_empty(),
        "command errors must emit an error JSON line to stdout instead of going silent; last line: {}",
        parse_err.string()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdio_send_streams_progress_and_breaks_repeated_tool_loops() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    enum StreamFraming {
        Chunked,
        UnframedKeepAlive,
    }

    #[derive(Clone)]
    struct StreamTurn {
        deltas: Vec<String>,
        framing: StreamFraming,
        chunk_delay_ms: u64,
    }

    struct MockStreamingProvider {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockStreamingProvider {
        fn start<F>(responder: F) -> Self
        where
            F: Fn(usize, &str) -> StreamTurn + Send + 'static,
        {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback streaming provider");
            listener.set_nonblocking(true).expect("nonblocking listener");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let req_log = Arc::clone(&requests);
            let stop_flag = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                let mut turn_idx = 0usize;
                let mut keep_alive_sockets = Vec::new();
                while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let _ = socket.set_nonblocking(false);
                    let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let mut wanted = usize::MAX;
                    let mut header_end = 0usize;
                    while req.len() < wanted {
                        match socket.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if header_end == 0 {
                                    if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                        header_end = at + 4;
                                        let head = String::from_utf8_lossy(&req[..header_end]).into_owned();
                                        let content_len = head
                                            .lines()
                                            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                            .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().parse::<usize>().unwrap_or(0)))
                                            .unwrap_or(0);
                                        wanted = header_end.saturating_add(content_len);
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let req_body = String::from_utf8_lossy(req.get(header_end..).unwrap_or(&[])).into_owned();
                    req_log.lock().unwrap().push(req_body.clone());
                    let turn = responder(turn_idx, &req_body);
                    turn_idx += 1;

                    let mut events = Vec::new();
                    for (i, part) in turn.deltas.iter().enumerate() {
                        let is_last = i + 1 == turn.deltas.len();
                        let mut delta = obj(vec![("content", s(part))]);
                        if i == 0 {
                            put(&mut delta, "role", s("assistant"));
                        }
                        let choice = obj(vec![
                            ("index", Num("0".into())),
                            ("delta", delta),
                            ("finish_reason", if is_last { s("stop") } else { Null }),
                        ]);
                        let payload = obj(vec![("choices", Arr(vec![choice]))]).string();
                        events.push(format!("data: {payload}\n\n"));
                    }
                    events.push("data: [DONE]\n\n".to_string());

                    match turn.framing {
                        StreamFraming::Chunked => {
                            let _ = socket.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            );
                            let _ = socket.flush();
                            for event in &events {
                                let frame = format!("{:x}\r\n{event}\r\n", event.len());
                                let _ = socket.write_all(frame.as_bytes());
                                let _ = socket.flush();
                                if turn.chunk_delay_ms > 0 {
                                    std::thread::sleep(Duration::from_millis(turn.chunk_delay_ms));
                                }
                            }
                            let _ = socket.write_all(b"0\r\n\r\n");
                            let _ = socket.flush();
                        }
                        StreamFraming::UnframedKeepAlive => {
                            let _ = socket.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
                            );
                            let _ = socket.flush();
                            for event in &events {
                                let _ = socket.write_all(event.as_bytes());
                                let _ = socket.flush();
                                if turn.chunk_delay_ms > 0 {
                                    std::thread::sleep(Duration::from_millis(turn.chunk_delay_ms));
                                }
                            }
                            // Intentionally hold the TCP connection open until provider drop
                            // to verify unframed streams complete on [DONE] without hanging.
                            keep_alive_sockets.push(socket);
                        }
                    }
                }
                drop(keep_alive_sockets);
            });
            Self { port, requests, stop, handle: Some(handle) }
        }

        fn recorded_requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockStreamingProvider {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct CapturingLines {
        partial: Vec<u8>,
        lines: Vec<(Instant, Json)>,
    }

    impl CapturingLines {
        fn new() -> Self {
            Self { partial: Vec::new(), lines: Vec::new() }
        }
    }

    impl Write for CapturingLines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.partial.extend_from_slice(buf);
            while let Some(pos) = self.partial.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = self.partial.drain(..=pos).collect();
                let text_line = std::str::from_utf8(&raw[..raw.len() - 1])
                    .expect("stdio stdout line must be UTF-8");
                let parsed = parse(text_line)
                    .unwrap_or_else(|e| panic!("stdio stdout line must be valid JSON ({e}): {text_line}"));
                self.lines.push((Instant::now(), parsed));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let make_temp_env = |label: &str| {
        let dir = std::env::temp_dir().join(format!(
            "rllm_stdio_reg_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = Vault { path: dir.join("state.bin"), key: [0x3Cu8; 32] };
        (dir, vault)
    };

    let drive_stdio = |vault: &Vault, root: &str, port: u16, permission: &str, actions: Vec<Json>| -> (Vec<Json>, String, Duration) {
        let (mut state, initial_ui) = startup(vault, root).expect("stdio startup");
        let mut p = profile(port);
        put(&mut p, "stream", Bool(true));
        put(&mut p, "tool_format", s("json"));
        state = set_field(state, "profiles", Arr(vec![p]));
        state = set_field(state, "model", s("Loopback stream"));
        state = set_field(state, "permission_mode", s(permission));
        vault.save(&state).expect("seed vault");

        let (tx, rx) = std::sync::mpsc::sync_channel(actions.len() + 2);
        for action in actions {
            tx.send(Ok(Some(action.string()))).unwrap();
        }
        tx.send(Ok(None)).unwrap();
        drop(tx);

        let mut out = CapturingLines::new();
        let mut err = Vec::new();
        let started = Instant::now();
        run_stdio_session(&mut state, vault, root, &initial_ui, rx, &mut out, &mut err)
            .expect("run_stdio_session");
        let elapsed = started.elapsed();
        let stderr = String::from_utf8(err).expect("stderr utf-8");
        (out.lines.into_iter().map(|(_, j)| j).collect(), stderr, elapsed)
    };

    // --- Plain "Reply with ONLY the word OK." over chunked streaming SSE ---
    {
        let (dir, vault) = make_temp_env("plain-chunked");
        let root = path_text(&dir);
        let provider = MockStreamingProvider::start(|_, _| StreamTurn {
            deltas: vec!["O".into(), "K".into()],
            framing: StreamFraming::Chunked,
            chunk_delay_ms: 40,
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "review",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Reply with ONLY the word OK."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on plain reply: {stderr}");
        assert!(elapsed < Duration::from_secs(5), "plain OK send took too long: {elapsed:?}");
        // Line 0 = initial startup UI, Line 1 = after `new`, Lines 2.. = `send` progress + final.
        assert!(lines.len() >= 4, "expected initial + new + busy/streaming + final lines, got {}", lines.len());
        let send_lines = &lines[2..];
        assert!(
            send_lines.iter().any(|u| boolean(u, "busy")),
            "must emit intermediate busy state line(s) while turn runs"
        );
        assert!(
            send_lines.iter().any(|u| {
                boolean(u, "busy")
                    && (text(u, "status").contains("Receiving reply")
                        || get(u, "messages")
                            .array()
                            .ok()
                            .is_some_and(|ms| ms.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains('O'))))
            }),
            "must emit intermediate streaming progress line while model streams"
        );
        let final_ui = send_lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "final line must have busy=false");
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content") == "OK"),
            "final UI must contain assistant reply OK; got: {:?}",
            final_msgs
        );
        assert_eq!(provider.recorded_requests().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Plain "Reply with ONLY the word OK." over unframed keep-alive SSE ---
    {
        let (dir, vault) = make_temp_env("plain-unframed");
        let root = path_text(&dir);
        let provider = MockStreamingProvider::start(|_, _| StreamTurn {
            deltas: vec!["OK".into()],
            framing: StreamFraming::UnframedKeepAlive,
            chunk_delay_ms: 10,
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "review",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Reply with ONLY the word OK."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on unframed SSE: {stderr}");
        assert!(elapsed < Duration::from_secs(5), "unframed SSE send hung or took too long: {elapsed:?}");
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content") == "OK"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Repeated identical (tool, args) loop over 10 KiB workspace file ---
    {
        let (dir, vault) = make_temp_env("repeat-same-call");
        let root = path_text(&dir);
        let chunk = format!(
            "CHUNK_MARKER_ALPHA\n{}CHUNK_MARKER_TAIL_END\n",
            "diff payload line repeated for test\n".repeat(300)
        );
        assert!(chunk.len() > 8 * 1024);
        std::fs::write(dir.join("diff_chunk.txt"), &chunk).unwrap();

        let provider = MockStreamingProvider::start(|_, _| StreamTurn {
            deltas: vec![r#"{"tool":"read","args":{"path":"diff_chunk.txt"}}"#.into()],
            framing: StreamFraming::Chunked,
            chunk_delay_ms: 5,
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "yolo",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect diff_chunk.txt and summarize it."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on repeated-call loop: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "repeated-tool loop took too long: {elapsed:?}");
        let reqs = provider.recorded_requests();
        assert!(
            reqs.len() <= 5,
            "agent loop must break out of repeated identical tool calls instead of looping forever; saw {} model requests",
            reqs.len()
        );
        assert!(
            reqs[1].contains("CHUNK_MARKER_ALPHA") && reqs[1].contains("CHUNK_MARKER_TAIL_END"),
            "live-turn 10 KiB read output must be delivered in full to the model instead of truncated to 1200 bytes"
        );
        assert!(
            reqs.iter().any(|r| r.contains("[Loop guard]")),
            "loop guard directive must be injected once repeat threshold is reached"
        );
        let mut saw_forced_directive = false;
        for req_body in &reqs {
            let parsed_req = parse(req_body).expect("recorded provider request must be JSON");
            let msgs = get(&parsed_req, "messages").array().expect("messages array");
            for (idx, msg) in msgs.iter().enumerate() {
                if text(msg, "content").contains("[Loop guard] Stopped repeated tool call") {
                    saw_forced_directive = true;
                    assert!(
                        idx > 0 && text(&msgs[idx - 1], "role") == "assistant",
                        "forced loop-guard directive must be preceded by the rejected assistant proposal to preserve role alternation: {req_body}"
                    );
                }
            }
        }
        assert!(saw_forced_directive, "expected forced loop-guard directive request after warned repeat");
        let send_lines = &lines[2..];
        assert!(
            send_lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Running approved workspace operation")),
            "must emit intermediate tool-execution state line(s) while busy"
        );
        let final_ui = send_lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "final line must settle with busy=false");
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Stopped repeated tool loop")),
            "repeated-tool loop must settle cleanly with a final assistant summary"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Repeated identical output hash across distinct paths advances to the next chunk ---
    {
        let (dir, vault) = make_temp_env("repeat-same-output-advance");
        let root = path_text(&dir);
        let identical = format!("IDENTICAL_DIFF_SEGMENT\n{}", "repeated identical chunk bytes\n".repeat(320));
        std::fs::write(dir.join("part_a.txt"), &identical).unwrap();
        std::fs::write(dir.join("part_b.txt"), &identical).unwrap();
        std::fs::write(dir.join("part_c.txt"), &identical).unwrap();
        std::fs::write(dir.join("part_next.txt"), "NEXT_DISTINCT_CHUNK_VALUE").unwrap();

        let provider = MockStreamingProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"part_a.txt"}}"#,
                1 => r#"{"tool":"read","args":{"path":"part_b.txt"}}"#,
                2 => r#"{"tool":"read","args":{"path":"part_c.txt"}}"#,
                3 => {
                    assert!(
                        body.contains("[Loop guard]"),
                        "3 identical output hashes across different paths must trigger loop guard before the next turn"
                    );
                    r#"{"tool":"read","args":{"path":"part_next.txt"}}"#
                }
                _ => "Moved past duplicate chunks and read NEXT_DISTINCT_CHUNK_VALUE.\nTASK_COMPLETE",
            };
            StreamTurn {
                deltas: vec![reply.into()],
                framing: StreamFraming::Chunked,
                chunk_delay_ms: 5,
            }
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "yolo",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read all diff parts and summarize."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on identical-output advance: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("NEXT_DISTINCT_CHUNK_VALUE")),
            "agent must move on to the next chunk and complete after output-hash loop guard"
        );
        assert_eq!(provider.recorded_requests().len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Repeated identical output hash answers directly with what it already has ---
    {
        let (dir, vault) = make_temp_env("repeat-same-output-answer");
        let root = path_text(&dir);
        let identical = format!("GATHERED_EVIDENCE_FACT\n{}", "repeated identical chunk bytes\n".repeat(320));
        std::fs::write(dir.join("copy_one.txt"), &identical).unwrap();
        std::fs::write(dir.join("copy_two.txt"), &identical).unwrap();
        std::fs::write(dir.join("copy_three.txt"), &identical).unwrap();

        let provider = MockStreamingProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"copy_one.txt"}}"#,
                1 => r#"{"tool":"read","args":{"path":"copy_two.txt"}}"#,
                2 => r#"{"tool":"read","args":{"path":"copy_three.txt"}}"#,
                _ => {
                    assert!(
                        body.contains("[Loop guard]"),
                        "loop guard must prompt the model to answer with what it already has"
                    );
                    "Summary using already gathered evidence: GATHERED_EVIDENCE_FACT."
                }
            };
            StreamTurn {
                deltas: vec![reply.into()],
                framing: StreamFraming::Chunked,
                chunk_delay_ms: 5,
            }
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "yolo",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect copies and summarize."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on direct breakout answer: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("GATHERED_EVIDENCE_FACT")),
            "plain prose answer after loop-guard warning must settle immediately without demanding TASK_COMPLETE"
        );
        assert_eq!(provider.recorded_requests().len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Interleaved repeat loop (A, A, A, decoy, A, decoy, A...) escalates and breaks out ---
    {
        let (dir, vault) = make_temp_env("repeat-interleaved");
        let root = path_text(&dir);
        std::fs::write(dir.join("stuck_chunk.txt"), "REPEATED_STUCK_CHUNK_BODY\n").unwrap();
        for name in ["decoy_one.txt", "decoy_two.txt", "decoy_three.txt", "decoy_four.txt"] {
            std::fs::write(dir.join(name), format!("unique content for {name}\n")).unwrap();
        }
        let provider = MockStreamingProvider::start(|turn, _| {
            let reply = match turn {
                0 | 1 | 2 => r#"{"tool":"read","args":{"path":"stuck_chunk.txt"}}"#,
                3 => r#"{"tool":"read","args":{"path":"decoy_one.txt"}}"#,
                4 => r#"{"tool":"read","args":{"path":"stuck_chunk.txt"}}"#,
                5 => r#"{"tool":"read","args":{"path":"decoy_two.txt"}}"#,
                _ => r#"{"tool":"read","args":{"path":"stuck_chunk.txt"}}"#,
            };
            StreamTurn {
                deltas: vec![reply.into()],
                framing: StreamFraming::Chunked,
                chunk_delay_ms: 5,
            }
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "yolo",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect stuck_chunk.txt and summarize."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on interleaved loop: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let reqs = provider.recorded_requests();
        assert!(
            reqs.len() <= 7,
            "interleaved repeat loop must break out instead of re-warning forever; saw {} requests",
            reqs.len()
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Stopped repeated tool loop")),
            "interleaved repeat loop must settle cleanly"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Repeated rejected proposal_failure breaks out instead of looping forever ---
    {
        let (dir, vault) = make_temp_env("repeat-proposal-failure");
        let root = path_text(&dir);
        let provider = MockStreamingProvider::start(|_, _| StreamTurn {
            deltas: vec![r#"{"tool":"read","args":{"path":"../outside.txt"}}"#.into()],
            framing: StreamFraming::Chunked,
            chunk_delay_ms: 5,
        });
        let (lines, stderr, elapsed) = drive_stdio(
            &vault,
            &root,
            provider.port,
            "yolo",
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read ../outside.txt and summarize."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr on repeated rejected proposal: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let reqs = provider.recorded_requests();
        assert!(
            reqs.len() <= 5,
            "repeated rejected tool proposals must break out instead of looping forever; saw {} requests",
            reqs.len()
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let final_msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            final_msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Stopped repeated tool loop")),
            "repeated rejected tool proposals must settle cleanly"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Closed stdout pipe exits cleanly (E8) and non-pipe stdout write errors return Err;
    //     both terminate promptly while stdin stays open and persist the settled vault state ---
    for (label, kind, expect_err) in [
        ("closed-stdout-pipe", std::io::ErrorKind::BrokenPipe, false),
        ("broken-stdout-write", std::io::ErrorKind::WriteZero, true),
    ] {
        struct FailAfterLines {
            allowed: usize,
            seen: usize,
            kind: std::io::ErrorKind,
        }
        impl Write for FailAfterLines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.seen >= self.allowed {
                    return Err(std::io::Error::new(self.kind, "simulated stdout failure"));
                }
                self.seen += buf.iter().filter(|&&b| b == b'\n').count();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.seen > self.allowed {
                    return Err(std::io::Error::new(self.kind, "simulated stdout failure"));
                }
                Ok(())
            }
        }

        let (dir, vault) = make_temp_env(label);
        let root = path_text(&dir);
        let provider = MockStreamingProvider::start(|_, _| StreamTurn {
            deltas: vec!["O".into(), "K".into()],
            framing: StreamFraming::Chunked,
            chunk_delay_ms: 20,
        });
        let (mut state, initial_ui) = startup(&vault, &root).expect("stdio startup");
        let mut p = profile(provider.port);
        put(&mut p, "stream", Bool(true));
        put(&mut p, "tool_format", s("json"));
        state = set_field(state, "profiles", Arr(vec![p]));
        state = set_field(state, "model", s("Loopback stream"));
        state = set_field(state, "permission_mode", s("review"));
        vault.save(&state).expect("seed vault");

        // Keep sender alive so stdin remains open; stdout failure/close must still terminate run_stdio_session.
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        tx.send(Ok(Some(obj(vec![("action", s("new")), ("inputs", obj(vec![]))]).string()))).unwrap();
        tx.send(Ok(Some(obj(vec![
            ("action", s("send")),
            ("inputs", obj(vec![("draft", s("Reply with ONLY the word OK."))])),
        ]).string()))).unwrap();

        // Allow initial UI + `new` + first busy line, then fail stdout mid-stream.
        let mut out = FailAfterLines { allowed: 3, seen: 0, kind };
        let mut err = Vec::new();
        let started = Instant::now();
        let res = run_stdio_session(&mut state, &vault, &root, &initial_ui, rx, &mut out, &mut err);
        let elapsed = started.elapsed();
        drop(tx);

        assert!(elapsed < Duration::from_secs(5), "{label}: stdout failure hung: {elapsed:?}");
        if expect_err {
            let err_msg = res.expect_err("non-pipe stdout write failure must return Err from run_stdio_session");
            assert!(err_msg.contains("Output:"), "expected Output error, got: {err_msg}");
        } else {
            res.expect("closed peer stdout pipe (BrokenPipe) must exit run_stdio_session cleanly");
        }
        assert!(err.is_empty(), "{label}: unexpected stderr output: {}", String::from_utf8_lossy(&err));
        let persisted = vault.load().expect("reload vault").expect("vault should be saved");
        let chats = get(&persisted, "chats").array().expect("saved chats");
        assert!(
            chats.iter().any(|c| get(c, "messages").array().ok().is_some_and(|ms| ms.iter().any(|m| text(m, "role") == "assistant" && text(m, "content") == "OK"))),
            "{label}: settled reply must be persisted to the vault even when stdout fails mid-stream"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn stdio_reread_budget_and_stall_regression() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    enum MockTurn {
        Stream {
            reasoning_deltas: Vec<String>,
            deltas: Vec<String>,
            chunk_delay_ms: u64,
        },
        StallAfterHeaders {
            keepalive_interval_ms: Option<u64>,
            hold_ms: u64,
        },
        StallBeforeHeaders {
            hold_ms: u64,
        },
        HttpStatus {
            code: u16,
            body: String,
        },
    }

    struct ConcurrentMockProvider {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        accept_handle: Option<std::thread::JoinHandle<()>>,
        worker_handles: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    }

    impl ConcurrentMockProvider {
        fn start<F>(responder: F) -> Self
        where
            F: Fn(usize, &str) -> MockTurn + Send + Sync + 'static,
        {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback mock provider");
            listener.set_nonblocking(true).expect("nonblocking listener");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let worker_handles = Arc::new(Mutex::new(Vec::new()));
            let req_log = Arc::clone(&requests);
            let stop_flag = Arc::clone(&stop);
            let workers = Arc::clone(&worker_handles);
            let responder = Arc::new(responder);
            let next_turn = Arc::new(AtomicUsize::new(0));

            let accept_handle = std::thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let turn_idx = next_turn.fetch_add(1, Ordering::SeqCst);
                    let req_log = Arc::clone(&req_log);
                    let stop_conn = Arc::clone(&stop_flag);
                    let responder = Arc::clone(&responder);
                    let worker = std::thread::spawn(move || {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut req = Vec::new();
                        let mut buf = [0u8; 8192];
                        let mut wanted = usize::MAX;
                        let mut header_end = 0usize;
                        while req.len() < wanted {
                            match socket.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    req.extend_from_slice(&buf[..n]);
                                    if header_end == 0 {
                                        if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                            header_end = at + 4;
                                            let head = String::from_utf8_lossy(&req[..header_end]).into_owned();
                                            let content_len = head
                                                .lines()
                                                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().parse::<usize>().unwrap_or(0)))
                                                .unwrap_or(0);
                                            wanted = header_end.saturating_add(content_len);
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let req_body = String::from_utf8_lossy(req.get(header_end..).unwrap_or(&[])).into_owned();
                        req_log.lock().unwrap().push(req_body.clone());
                        let turn = responder(turn_idx, &req_body);

                        match turn {
                            MockTurn::Stream { reasoning_deltas, deltas, chunk_delay_ms } => {
                                let _ = socket.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                );
                                let _ = socket.flush();
                                let mut sent_role = false;
                                let mut send_chunk = |event: &str| -> bool {
                                    let frame = format!("{:x}\r\n{event}\r\n", event.len());
                                    if socket.write_all(frame.as_bytes()).is_err() || socket.flush().is_err() {
                                        return false;
                                    }
                                    if chunk_delay_ms > 0 {
                                        let until = Instant::now() + Duration::from_millis(chunk_delay_ms);
                                        while Instant::now() < until && !stop_conn.load(Ordering::Relaxed) {
                                            std::thread::sleep(Duration::from_millis(10));
                                        }
                                    }
                                    !stop_conn.load(Ordering::Relaxed)
                                };
                                for part in &reasoning_deltas {
                                    let mut delta = obj(vec![("reasoning_content", s(part))]);
                                    if !sent_role {
                                        put(&mut delta, "role", s("assistant"));
                                        sent_role = true;
                                    }
                                    let choice = obj(vec![
                                        ("index", Num("0".into())),
                                        ("delta", delta),
                                        ("finish_reason", Null),
                                    ]);
                                    let payload = obj(vec![("choices", Arr(vec![choice]))]).string();
                                    if !send_chunk(&format!("data: {payload}\n\n")) {
                                        return;
                                    }
                                }
                                for (i, part) in deltas.iter().enumerate() {
                                    let is_last = i + 1 == deltas.len();
                                    let mut delta = obj(vec![("content", s(part))]);
                                    if !sent_role {
                                        put(&mut delta, "role", s("assistant"));
                                        sent_role = true;
                                    }
                                    let choice = obj(vec![
                                        ("index", Num("0".into())),
                                        ("delta", delta),
                                        ("finish_reason", if is_last { s("stop") } else { Null }),
                                    ]);
                                    let payload = obj(vec![("choices", Arr(vec![choice]))]).string();
                                    if !send_chunk(&format!("data: {payload}\n\n")) {
                                        return;
                                    }
                                }
                                let _ = send_chunk("data: [DONE]\n\n");
                                let _ = socket.write_all(b"0\r\n\r\n");
                                let _ = socket.flush();
                            }
                            MockTurn::StallAfterHeaders { keepalive_interval_ms, hold_ms } => {
                                let _ = socket.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                );
                                let _ = socket.flush();
                                let until = Instant::now() + Duration::from_millis(hold_ms);
                                let mut last_ping = Instant::now();
                                while Instant::now() < until && !stop_conn.load(Ordering::Relaxed) {
                                    if let Some(interval) = keepalive_interval_ms {
                                        if last_ping.elapsed() >= Duration::from_millis(interval) {
                                            let note = ": keep-alive\n\n";
                                            let frame = format!("{:x}\r\n{note}\r\n", note.len());
                                            if socket.write_all(frame.as_bytes()).is_err() || socket.flush().is_err() {
                                                break;
                                            }
                                            last_ping = Instant::now();
                                        }
                                    }
                                    std::thread::sleep(Duration::from_millis(25));
                                }
                            }
                            MockTurn::StallBeforeHeaders { hold_ms } => {
                                let until = Instant::now() + Duration::from_millis(hold_ms);
                                while Instant::now() < until && !stop_conn.load(Ordering::Relaxed) {
                                    std::thread::sleep(Duration::from_millis(25));
                                }
                            }
                            MockTurn::HttpStatus { code, body } => {
                                let head = format!(
                                    "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = socket.write_all(head.as_bytes());
                                let _ = socket.write_all(body.as_bytes());
                                let _ = socket.flush();
                            }
                        }
                    });
                    workers.lock().unwrap().push(worker);
                }
            });
            Self {
                port,
                requests,
                stop,
                accept_handle: Some(accept_handle),
                worker_handles,
            }
        }

        fn recorded_requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for ConcurrentMockProvider {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.accept_handle.take() {
                let _ = handle.join();
            }
            let handles: Vec<_> = self.worker_handles.lock().unwrap().drain(..).collect();
            for handle in handles {
                let _ = handle.join();
            }
        }
    }

    struct CapturingJsonLines {
        partial: Vec<u8>,
        lines: Vec<Json>,
    }

    impl CapturingJsonLines {
        fn new() -> Self {
            Self { partial: Vec::new(), lines: Vec::new() }
        }
    }

    impl Write for CapturingJsonLines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.partial.extend_from_slice(buf);
            while let Some(pos) = self.partial.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = self.partial.drain(..=pos).collect();
                let line_str = std::str::from_utf8(&raw[..raw.len() - 1])
                    .expect("stdio line must be valid UTF-8");
                let parsed = parse(line_str)
                    .unwrap_or_else(|e| panic!("stdio line must be valid JSON ({e}): {line_str}"));
                self.lines.push(parsed);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    let make_env = |label: &str| {
        let dir = std::env::temp_dir().join(format!(
            "rllm_stdio_follow_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = Vault { path: dir.join("state.bin"), key: [0x5Au8; 32] };
        (dir, vault)
    };

    let drive = |vault: &Vault, root: &str, port: u16, actions: Vec<Json>| -> (Vec<Json>, String, Duration) {
        let (mut state, initial_ui) = startup(vault, root).expect("stdio startup");
        let mut p = profile(port);
        put(&mut p, "stream", Bool(true));
        put(&mut p, "tool_format", s("json"));
        state = set_field(state, "profiles", Arr(vec![p]));
        state = set_field(state, "model", s("Loopback stream"));
        state = set_field(state, "permission_mode", s("yolo"));
        vault.save(&state).expect("seed vault");

        let (tx, rx) = std::sync::mpsc::sync_channel(actions.len() + 2);
        for action in actions {
            tx.send(Ok(Some(action.string()))).unwrap();
        }
        tx.send(Ok(None)).unwrap();
        drop(tx);

        let mut out = CapturingJsonLines::new();
        let mut err = Vec::new();
        let started = Instant::now();
        run_stdio_session(&mut state, vault, root, &initial_ui, rx, &mut out, &mut err)
            .expect("run_stdio_session");
        let elapsed = started.elapsed();
        let stderr = String::from_utf8(err).expect("stderr utf-8");
        (out.lines, stderr, elapsed)
    };

    // --- 1. 28 KB diff chunked read + scratch reread + overlapping range reread loop produces final verdict ---
    {
        let (dir, vault) = make_env("overlapping-rereads");
        let root = path_text(&dir);
        let first_half = format!(
            "diff --git a/src/combat.rs b/src/combat.rs\nFIRST_HALF_MARKER\n{}\ndiff --git a/src/moveset.rs b/src/moveset.rs\n",
            "+let combat_check = true; // audit hunk line\n".repeat(310)
        );
        let second_half = format!(
            "diff --git a/src/render.rs b/src/render.rs\nSECOND_HALF_MARKER\n{}\ndiff --git a/src/audio.rs b/src/audio.rs\nEND_OF_PATCH_MARKER\n",
            "+let render_check = true; // audit hunk line\n".repeat(320)
        );
        let patch = format!("{first_half}{second_half}");
        assert!(patch.len() >= 27_000, "test patch should be ~28 KB, got {}", patch.len());
        std::fs::write(dir.join("mod_patch.diff"), &patch).unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"mod_patch.diff","offset":14000,"limit":15000}}"#,
                1 => r#"{"tool":"read","args":{"path":"mod_patch.diff","offset":0,"limit":14000}}"#,
                2 => {
                    assert!(
                        body.contains("FIRST_HALF_MARKER") && body.contains("SECOND_HALF_MARKER"),
                        "both halves of 28 KB patch must remain visible in the current user turn"
                    );
                    r#"{"tool":"read","args":{"path":".rllm-task-scratch/tool-output-1.txt"}}"#
                }
                3 => {
                    assert!(
                        body.contains("Already read"),
                        "rereading spilled scratch copy must return Already read note"
                    );
                    r#"{"tool":"read","args":{"path":"./mod_patch.diff","offset":2000,"limit":5000}}"#
                }
                4 => {
                    assert!(
                        body.contains("Already read") && body.contains("[Loop guard]"),
                        "overlapping sub-range reread must return Already read and Loop guard warning"
                    );
                    r#"{"tool":"read","args":{"path":"mod_patch.diff","offset":7000,"limit":5000}}"#
                }
                _ => {
                    assert!(
                        body.contains("[Loop guard] Stopped repeated tool call"),
                        "third reread attempt must trigger forced final-answer step"
                    );
                    "Audit verdict: combat.rs PASS, moveset.rs PASS, render.rs PASS, audio.rs PASS. Overall: PASS."
                }
            };
            MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![reply.into()],
                chunk_delay_ms: 5,
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read mod_patch.diff in two chunks and write the verdict."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "overlapping reread test took too long: {elapsed:?}");
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "final line must settle with busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Overall: PASS")),
            "final answer verdict must be emitted after reread refusal and loop guard"
        );
        assert_eq!(provider.recorded_requests().len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 2. Partial overlap returns unread remainder, write invalidates range, new turn resets tracking ---
    {
        let (dir, vault) = make_env("partial-and-reset");
        let root = path_text(&dir);
        let part_one = format!("HEAD_SPAN_ALPHA\n{}", "a".repeat(9984));
        let part_two = format!("TAIL_SPAN_OMEGA\n{}", "b".repeat(9984));
        std::fs::write(dir.join("notes.txt"), format!("{part_one}{part_two}")).unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"notes.txt","offset":0,"limit":10000}}"#,
                1 => r#"{"tool":"read","args":{"path":"notes.txt","offset":5000,"limit":15000}}"#,
                2 => {
                    assert!(
                        body.contains("[Already read]") && body.contains("TAIL_SPAN_OMEGA"),
                        "partial overlap must note skipped bytes and return unread remainder: {body}"
                    );
                    r#"{"tool":"write","args":{"path":"notes.txt","content":"FRESH_EDITED_CONTENT"}}"#
                }
                3 => r#"{"tool":"read","args":{"path":"notes.txt"}}"#,
                4 => {
                    assert!(
                        body.contains("FRESH_EDITED_CONTENT"),
                        "reread after file write must be allowed and return fresh content"
                    );
                    "First turn complete with FRESH_EDITED_CONTENT.\nTASK_COMPLETE"
                }
                5 => r#"{"tool":"read","args":{"path":"notes.txt"}}"#,
                _ => {
                    assert!(
                        body.contains("FRESH_EDITED_CONTENT") && !body.contains("Already read:"),
                        "new user turn must reset read tracking and allow a clean reread"
                    );
                    "Second turn reread succeeded."
                }
            };
            MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![reply.into()],
                chunk_delay_ms: 5,
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read, update, and re-verify notes.txt."))])),
                ]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read notes.txt again in a new turn."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Second turn reread succeeded")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 3. Step budget exhaustion forces final answer (configured via resources_save) ---
    {
        let (dir, vault) = make_env("step-budget-force");
        let root = path_text(&dir);
        std::fs::write(dir.join("alpha.txt"), "ALPHA_FACT").unwrap();
        std::fs::write(dir.join("beta.txt"), "BETA_FACT").unwrap();
        std::fs::write(dir.join("gamma.txt"), "GAMMA_UNREACHED").unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"alpha.txt"}}"#,
                1 => r#"{"tool":"read","args":{"path":"beta.txt"}}"#,
                2 => {
                    assert!(
                        body.contains("[Turn budget]") && body.contains("2/2"),
                        "step 2 of 2 must inject Turn budget exhaustion notice"
                    );
                    "Final answer at step budget: ALPHA_FACT and BETA_FACT."
                }
                _ => "Unexpected extra turn",
            };
            MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![reply.into()],
                chunk_delay_ms: 5,
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![("turn_step_budget", s("2"))])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect alpha.txt, beta.txt, and gamma.txt."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("ALPHA_FACT and BETA_FACT")),
            "step budget exhaustion must force final answer"
        );
        let reqs = provider.recorded_requests();
        assert_eq!(reqs.len(), 3);
        assert!(!reqs.iter().any(|r| r.contains("GAMMA_UNREACHED")), "gamma.txt must not execute past step budget");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 4. Forced final-answer failure emits clear final error line and ends turn cleanly ---
    {
        let (dir, vault) = make_env("forced-answer-fail");
        let root = path_text(&dir);
        std::fs::write(dir.join("alpha.txt"), "CAPTURED_SNIPPET").unwrap();

        let provider = ConcurrentMockProvider::start(|turn, _| {
            if turn == 0 {
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec![r#"{"tool":"read","args":{"path":"alpha.txt"}}"#.into()],
                    chunk_delay_ms: 5,
                }
            } else {
                MockTurn::HttpStatus {
                    code: 400,
                    body: r#"{"error":{"message":"forced turn rejected by upstream"}}"#.into(),
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![("turn_step_budget", s("1"))])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect alpha.txt."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "failed forced final answer must settle busy=false");
        assert!(
            text(final_ui, "status").contains("Forced final answer failed")
                && text(final_ui, "visible_status").contains("Forced final answer failed"),
            "final line must report clear error status; got status={:?} visible_status={:?}",
            text(final_ui, "status"),
            text(final_ui, "visible_status")
        );
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("Forced final answer failed")),
            "failed forced final answer must emit a clear final assistant message"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 5. Per-turn time budget exhaustion triggers forced final-answer step ---
    {
        let (dir, vault) = make_env("time-budget-force");
        let root = path_text(&dir);
        std::fs::write(dir.join("alpha.txt"), "TIMED_FACT").unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            match turn {
                0 => MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec![r#"{"tool":"read","args":{"path":"alpha.txt"}}"#.into()],
                    chunk_delay_ms: 5,
                },
                1 => MockTurn::StallAfterHeaders {
                    keepalive_interval_ms: None,
                    hold_ms: 5_000,
                },
                _ => {
                    assert!(
                        body.contains("[Turn budget]") && body.contains("time budget"),
                        "time-budget exhaustion must force a final-answer step: {body}"
                    );
                    MockTurn::Stream {
                        reasoning_deltas: Vec::new(),
                        deltas: vec!["Final answer after time budget: TIMED_FACT.".into()],
                        chunk_delay_ms: 5,
                    }
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("turn_time_budget_seconds", s("1")),
                        ("stream_stall_seconds", s("10")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Inspect alpha.txt within time budget."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(6), "time-budget forced answer took too long: {elapsed:?}");
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(
            msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("TIMED_FACT")),
            "time budget exhaustion must finish with forced final answer"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 6. Stream stall retries ONCE and recovers when retry succeeds ---
    {
        let (dir, vault) = make_env("stall-retry-recover");
        let root = path_text(&dir);
        let provider = ConcurrentMockProvider::start(|turn, _| {
            if turn == 0 {
                MockTurn::StallAfterHeaders {
                    keepalive_interval_ms: None,
                    hold_ms: 5_000,
                }
            } else {
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec!["RECOVERED_AFTER_RETRY".into()],
                    chunk_delay_ms: 5,
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("stream_stall_seconds", s("1")),
                        ("turn_time_budget_seconds", s("20")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Say RECOVERED_AFTER_RETRY."))])),
                ]),
            ],
        );
        assert!(
            stderr.contains("Model stream stalled") && stderr.contains("Retrying once"),
            "expected retry diagnostic on stderr, got: {stderr:?}"
        );
        assert!(elapsed < Duration::from_secs(6), "stall retry recovery took too long: {elapsed:?}");
        assert_eq!(provider.recorded_requests().len(), 2, "must perform initial attempt plus one retry");
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Waiting for model response")),
            "must emit visible waiting progress while stalled before timeout"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Retrying once")),
            "must emit visible retry status line after first stream stall"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content") == "RECOVERED_AFTER_RETRY"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 7. Stream stall (including blank SSE keepalives) retries ONCE then surfaces clear error ---
    {
        let (dir, vault) = make_env("stall-retry-error");
        let root = path_text(&dir);
        let provider = ConcurrentMockProvider::start(|turn, _| {
            if turn == 0 {
                // Blank SSE keep-alive comments must NOT reset the stall timer.
                MockTurn::StallAfterHeaders {
                    keepalive_interval_ms: Some(150),
                    hold_ms: 5_000,
                }
            } else {
                MockTurn::StallBeforeHeaders { hold_ms: 5_000 }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("stream_stall_seconds", s("1")),
                        ("turn_time_budget_seconds", s("20")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Hello"))])),
                ]),
            ],
        );
        assert!(
            stderr.contains("Model stream stalled") && stderr.contains("Retrying once"),
            "expected retry diagnostic on stderr, got: {stderr:?}"
        );
        assert!(elapsed < Duration::from_secs(8), "double stall took too long: {elapsed:?}");
        assert_eq!(
            provider.recorded_requests().len(),
            2,
            "stalled stream must retry exactly once (2 total attempts)"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Retrying once")),
            "must emit visible retry line between attempt 1 and attempt 2"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "final line after double stall must settle busy=false");
        assert!(
            text(final_ui, "status").contains("Model stream stalled")
                && text(final_ui, "status").contains("retried once"),
            "final line must surface a clear stall error after retry fails; got: {:?}",
            text(final_ui, "status")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 8. Active long reasoning stream emits visible progress and does NOT falsely stall ---
    {
        let (dir, vault) = make_env("active-reasoning");
        let root = path_text(&dir);
        let provider = ConcurrentMockProvider::start(|_, _| MockTurn::Stream {
            reasoning_deltas: vec!["analyzing patch hunk; ".repeat(20); 7],
            deltas: vec!["REASONED_VERDICT".into()],
            chunk_delay_ms: 250,
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("stream_stall_seconds", s("1")),
                        ("turn_time_budget_seconds", s("20")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Reason carefully then answer."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed >= Duration::from_millis(1400) && elapsed < Duration::from_secs(8));
        assert_eq!(
            provider.recorded_requests().len(),
            1,
            "active reasoning stream longer than stall timeout must NOT falsely stall or retry"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Model reasoning")),
            "must emit visible Model reasoning progress lines to --stdio while reasoning streams"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content") == "REASONED_VERDICT"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 9. CLI budget flags parse, validate, and populate GUI Resources modal ---
    {
        let valid_args: Vec<std::ffi::OsString> = vec![
            "--stdio".into(),
            "--turn-step-budget".into(),
            "12".into(),
            "--turn-time-budget=180".into(),
            "--stream-stall-timeout".into(),
            "45".into(),
        ];
        validate_cli_args(&valid_args).expect("valid budget CLI flags must pass validation");
        let parsed = parse_budget_cli_args(&valid_args).expect("parse budget CLI args");
        assert_eq!(parsed, (Some(12), Some(180), Some(45)));

        let invalid_stall: Vec<std::ffi::OsString> = vec!["--stream-stall-timeout".into(), "0".into()];
        assert!(validate_cli_args(&invalid_stall).is_err(), "zero stall timeout must be rejected");

        let (dir, _vault) = make_env("cli-budget-gui");
        let root = path_text(&dir);
        let mut st = Null;
        let _ = advance(&mut st, &root, "resume", Null).expect("resume");
        turn_budget::apply_startup_overrides(&mut st, parsed.0, parsed.1, parsed.2);
        let ui = advance(&mut st, &root, "resources_edit", Null).expect("open resources modal");
        let fields = get(get(&ui, "modal"), "fields").array().expect("modal fields");
        let field_val = |k: &str| {
            fields
                .iter()
                .find(|f| text(f, "key") == k)
                .map(|f| text(f, "value"))
                .unwrap_or_default()
        };
        assert_eq!(field_val("turn_step_budget"), "12");
        assert_eq!(field_val("turn_time_budget_seconds"), "180");
        assert_eq!(field_val("stream_stall_seconds"), "45");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 10. Multi-page >64 KiB spilled scratch file paging across 3+ chunks succeeds without self-lockout ---
    {
        let (dir, vault) = make_env("large-scratch-paging");
        let root = path_text(&dir);
        let mut huge = String::with_capacity(155_000);
        huge.push_str(&"a".repeat(66_000));
        huge.push_str("PAGE_TWO_MARKER_UNIQUE\n");
        huge.push_str(&"b".repeat(30_000));
        huge.push_str("PAGE_THREE_MARKER_UNIQUE\n");
        huge.push_str(&"c".repeat(30_000));
        huge.push_str("PAGE_FOUR_TAIL_MARKER\n");
        huge.push_str(&"d".repeat(25_000));
        assert!(huge.len() > 145_000);
        std::fs::write(dir.join("huge_patch.diff"), &huge).unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"huge_patch.diff"}}"#,
                1 => {
                    assert!(
                        body.contains(".rllm-task-scratch/tool-output-1.txt"),
                        "initial >64 KiB read must spill to scratch file"
                    );
                    r#"{"tool":"read","args":{"path":".rllm-task-scratch/tool-output-1.txt","offset":65536,"limit":30000}}"#
                }
                2 => {
                    assert!(
                        body.contains("PAGE_TWO_MARKER_UNIQUE"),
                        "page 2 of spilled scratch file must be delivered cleanly"
                    );
                    r#"{"tool":"read","args":{"path":".rllm-task-scratch/tool-output-1.txt","offset":95536,"limit":30000}}"#
                }
                3 => {
                    assert!(
                        body.contains("PAGE_THREE_MARKER_UNIQUE") && !body.contains("Already read:"),
                        "page 3 of spilled scratch file must NOT be blocked by self-referential scratch origin"
                    );
                    r#"{"tool":"read","args":{"path":".rllm-task-scratch/tool-output-1.txt","offset":125536,"limit":30000}}"#
                }
                4 => {
                    assert!(
                        body.contains("PAGE_FOUR_TAIL_MARKER") && !body.contains("Already read:"),
                        "page 4 of spilled scratch file must be delivered cleanly"
                    );
                    // Now attempt to reread page 2 and verify genuine rereads are still refused.
                    r#"{"tool":"read","args":{"path":".rllm-task-scratch/tool-output-1.txt","offset":65536,"limit":30000}}"#
                }
                _ => {
                    assert!(
                        body.contains("Already read:"),
                        "rereading an already-read page of the scratch file must still be refused"
                    );
                    "Paged all chunks of huge_patch.diff including PAGE_FOUR_TAIL_MARKER.\nTASK_COMPLETE"
                }
            };
            MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![reply.into()],
                chunk_delay_ms: 5,
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Page through huge_patch.diff to the end."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("PAGE_FOUR_TAIL_MARKER")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 11. Full 64 KiB paged read never marks truncated boundary bytes as already read ---
    {
        let (dir, vault) = make_env("boundary-64k-read");
        let root = path_text(&dir);
        let marker = "BOUNDARY_MARKER_32_BYTES_EXACT!!";
        assert_eq!(marker.len(), 32);
        let mut exact = vec![b'x'; 140_000];
        exact[131_040..131_072].copy_from_slice(marker.as_bytes());
        std::fs::write(dir.join("exact.txt"), &exact).unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| {
            let reply = match turn {
                0 => r#"{"tool":"read","args":{"path":"exact.txt","offset":65536,"limit":65536}}"#,
                1 => r#"{"tool":"read","args":{"path":"exact.txt","offset":131040,"limit":100}}"#,
                _ => {
                    assert!(
                        body.contains("BOUNDARY_MARKER_32_BYTES_EXACT!!"),
                        "truncated boundary bytes must remain readable instead of being marked already read"
                    );
                    "Recovered boundary marker BOUNDARY_MARKER_32_BYTES_EXACT!!.\nTASK_COMPLETE"
                }
            };
            MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![reply.into()],
                chunk_delay_ms: 5,
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Read exact.txt around byte 131040."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        assert!(msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("BOUNDARY_MARKER_32_BYTES_EXACT!!")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 12. Streamed final answer with inline backticks + multi-byte UTF-8 in pieces ---
    {
        let (dir, vault) = make_env("utf8-backtick-stream");
        let root = path_text(&dir);
        let padding = "Audit note: checked `src/moveset.rs` — bounds ok → verified ‘alpha’ and “beta”.\n".repeat(38);
        let expected_final = format!(
            "{padding}Final summary: `src/moveset.rs` — PASS → `src/combat.rs — PASS (日本語チェック) ✅\nDouble span ``guard—path`` and trailing `— ok.\nVERDICT_UTF8_DIRECT_OK"
        );
        assert!(expected_final.len() > 2900, "test payload must span past byte 2832");
        let pieces: Vec<String> = expected_final
            .chars()
            .collect::<Vec<_>>()
            .chunks(37)
            .map(|c| c.iter().collect::<String>())
            .collect();
        let pieces_for_mock = pieces.clone();
        let provider = ConcurrentMockProvider::start(move |_, _| MockTurn::Stream {
            reasoning_deltas: Vec::new(),
            deltas: pieces_for_mock.clone(),
            chunk_delay_ms: 4,
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Provide the formatted UTF-8 audit summary."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "direct UTF-8 stream took too long: {elapsed:?}");
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && get(u, "messages").array().ok().is_some_and(|ms| ms.iter().any(|m| boolean(m, "streaming") && text(m, "content").contains("Audit note:")))),
            "must stream intermediate busy preview lines while receiving UTF-8 backtick pieces"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "direct UTF-8 backtick stream must settle busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected final assistant message");
        assert_eq!(
            text(assistant, "content"),
            expected_final,
            "complete multi-byte UTF-8 inline-backtick final answer must be preserved intact"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 13. Forced final answer after time budget with inline backticks + multi-byte UTF-8 in pieces ---
    {
        let (dir, vault) = make_env("utf8-backtick-forced-time");
        let root = path_text(&dir);
        std::fs::write(dir.join("patch.diff"), "diff --git a/src/lib.rs b/src/lib.rs\n+pub fn ok() {}\n").unwrap();
        let padding = "Checked `src/lib.rs` — PASS → ‘clean’ and “bounded”.\n".repeat(52);
        let expected_forced = format!(
            "{padding}Forced verdict: `src/lib.rs` — PASS; unclosed `— 日本語テスト → ✅\nFORCED_UTF8_VERDICT_COMPLETE"
        );
        assert!(expected_forced.len() > 2900, "forced payload must span past byte 2832");
        let pieces: Vec<String> = expected_forced
            .chars()
            .collect::<Vec<_>>()
            .chunks(41)
            .map(|c| c.iter().collect::<String>())
            .collect();
        let pieces_for_mock = pieces.clone();

        let provider = ConcurrentMockProvider::start(move |turn, body| {
            if turn == 0 {
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec![r#"{"tool":"read","args":{"path":"patch.diff","offset":0,"limit":4096}}"#.into()],
                    chunk_delay_ms: 5,
                }
            } else if turn == 1 {
                // Hold past the 1s turn time budget while sending reasoning deltas so
                // TURN_TIME_BUDGET_REACHED triggers the forced final-answer step.
                MockTurn::Stream {
                    reasoning_deltas: vec!["reviewing hunk… ".repeat(8); 25],
                    deltas: Vec::new(),
                    chunk_delay_ms: 120,
                }
            } else {
                assert!(
                    body.contains("[Turn budget]") && body.contains("Keep internal reasoning minimal"),
                    "forced final-answer request must instruct concise finalization after time budget"
                );
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: pieces_for_mock.clone(),
                    chunk_delay_ms: 4,
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("turn_time_budget_seconds", s("1")),
                        ("stream_stall_seconds", s("10")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Audit patch.diff and return a verdict."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "forced UTF-8 audit took too long: {elapsed:?}");
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "forced UTF-8 final answer must settle busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected forced final assistant message");
        assert_eq!(
            text(assistant, "content"),
            expected_forced,
            "forced final answer after time budget must preserve full multi-byte UTF-8 inline-backtick text"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 14. Continuous reasoning-only stream after reading diff triggers early concise finalization ---
    {
        let (dir, vault) = make_env("early-reasoning-finalize");
        let root = path_text(&dir);
        std::fs::write(dir.join("audit.diff"), "diff --git a/src/audit.rs b/src/audit.rs\n+pub fn verify() -> bool { true }\n").unwrap();
        let expected_verdict = "Verdict: `src/audit.rs` — PASS → concise review complete.\nOVERALL_EARLY_VERDICT_PASS";
        let pieces: Vec<String> = expected_verdict
            .chars()
            .collect::<Vec<_>>()
            .chunks(19)
            .map(|c| c.iter().collect::<String>())
            .collect();
        let pieces_for_mock = pieces.clone();

        let provider = ConcurrentMockProvider::start(move |turn, body| {
            if turn == 0 {
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec![r#"{"tool":"read","args":{"path":"audit.diff","offset":0,"limit":4096}}"#.into()],
                    chunk_delay_ms: 5,
                }
            } else if turn == 1 {
                assert!(
                    body.contains("Efficiency (") || body.contains("Turn budget pacing ("),
                    "post-tool request must carry turn-budget efficiency pacing guidance"
                );
                // Stream continuous reasoning-only chunks for 10s (longer than the 9s
                // turn budget) with zero visible text and zero tool calls. The single-step
                // reasoning reserve (~9s/3 = 3s) must cut it off early and trigger concise finalization.
                MockTurn::Stream {
                    reasoning_deltas: vec!["deeply re-checking every line… ".repeat(12); 80],
                    deltas: Vec::new(),
                    chunk_delay_ms: 150,
                }
            } else {
                assert!(
                    body.contains("single-step reasoning budget") && body.contains("Keep internal reasoning minimal"),
                    "forced finalization after reasoning-only spiral must cite the single-step reasoning budget"
                );
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: pieces_for_mock.clone(),
                    chunk_delay_ms: 5,
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("turn_time_budget_seconds", s("9")),
                        ("stream_stall_seconds", s("8")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Audit audit.diff and return PASS or FAIL."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(
            elapsed < Duration::from_secs(7),
            "continuous reasoning spiral must finalize well before the 9s turn budget; elapsed={elapsed:?}"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Model reasoning")),
            "must emit visible Model reasoning progress lines while reasoning streams"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Reasoning budget reached without output")),
            "must emit visible reasoning-budget transition status line to --stdio"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "early reasoning finalization must settle busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected early concise final assistant message");
        assert_eq!(text(assistant, "content"), expected_verdict);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 15. Forced final answer sends wire thinking suppression, carries captured reasoning notes,
    //         and falls back cleanly on provider HTTP 400 parameter rejection ---
    {
        let (dir, vault) = make_env("forced-wire-suppression-fallback");
        let root = path_text(&dir);
        let mut big_diff = String::from("diff --git a/src/one.rs b/src/one.rs\n+pub fn one() {}\n");
        for i in 0..480 {
            big_diff.push_str(&format!("+const DIFF_ROW_{i}: usize = {i}; // checked patch line padding\n"));
        }
        assert!(big_diff.len() >= 28_244, "test diff should mirror a ~28 KB audit patch (len={})", big_diff.len());
        std::fs::write(dir.join("audit_large.diff"), &big_diff).unwrap();

        let expected_verdict =
            "Audit Verdict:\n- `src/one.rs` — PASS\n- `src/two.rs` — PASS\n- `src/three.rs` — PASS\n- `src/four.rs` — PASS\nOVERALL: PASS → WIRE_FALLBACK_VERDICT_OK";
        let pieces: Vec<String> = expected_verdict
            .chars()
            .collect::<Vec<_>>()
            .chunks(29)
            .map(|c| c.iter().collect::<String>())
            .collect();
        let pieces_for_mock = pieces.clone();

        let provider = ConcurrentMockProvider::start(move |turn, body| match turn {
            0 => MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![r#"{"tool":"read","args":{"path":"audit_large.diff","offset":0,"limit":32768}}"#.into()],
                chunk_delay_ms: 5,
            },
            1 => MockTurn::Stream {
                reasoning_deltas: vec![
                    "Analyzing src/one.rs and src/two.rs: CAPTURED_PRIOR_ANALYSIS_MARKER — PASS. ".into();
                    60
                ],
                deltas: Vec::new(),
                chunk_delay_ms: 120,
            },
            2 => {
                assert!(
                    body.contains("\"chat_template_kwargs\":{\"enable_thinking\":false}")
                        && body.contains("\"reasoning_effort\":\"none\""),
                    "forced tier 0 must send both chat_template_kwargs.enable_thinking=false and reasoning_effort=none: {body}"
                );
                assert!(
                    body.contains("CAPTURED_PRIOR_ANALYSIS_MARKER"),
                    "forced final-answer request must include captured prior reasoning notes"
                );
                MockTurn::HttpStatus {
                    code: 400,
                    body: r#"{"error":{"message":"Extra inputs are not permitted: chat_template_kwargs"}}"#.into(),
                }
            }
            3 => {
                assert!(
                    !body.contains("chat_template_kwargs") && body.contains("\"reasoning_effort\":\"none\""),
                    "after chat_template_kwargs rejection, fallback must keep reasoning_effort=none without chat_template_kwargs"
                );
                assert!(body.contains("CAPTURED_PRIOR_ANALYSIS_MARKER"));
                MockTurn::HttpStatus {
                    code: 400,
                    body: r#"{"error":{"message":"Invalid value 'none' for reasoning_effort"}}"#.into(),
                }
            }
            _ => {
                assert!(
                    !body.contains("chat_template_kwargs") && body.contains("\"reasoning_effort\":\"low\""),
                    "after reasoning_effort=none rejection, fallback must downgrade to reasoning_effort=low"
                );
                assert!(body.contains("CAPTURED_PRIOR_ANALYSIS_MARKER"));
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: pieces_for_mock.clone(),
                    chunk_delay_ms: 5,
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("turn_time_budget_seconds", s("6")),
                        ("stream_stall_seconds", s("8")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Audit audit_large.diff and give PASS or FAIL for each file plus overall verdict."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "wire fallback audit took too long: {elapsed:?}");
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "forced fallback audit must settle busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected final assistant verdict");
        assert_eq!(text(assistant, "content"), expected_verdict);
        assert!(
            !msgs.iter().any(|m| text(m, "role") == "assistant" && text(m, "content").contains("CAPTURED_PRIOR_ANALYSIS_MARKER")),
            "internal reasoning notes must never leak into visible saved assistant messages"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 16. Forced final-answer step cannot spend its whole reserve on reasoning-only output;
    //         it cuts off early and finishes with a real PASS/FAIL verdict via compact direct synthesis ---
    {
        let (dir, vault) = make_env("forced-reasoning-spiral-rescue");
        let root = path_text(&dir);
        let mut big_diff = String::from("diff --git a/src/moveset.rs b/src/moveset.rs\n+pub fn swing() {}\n");
        for i in 0..480 {
            big_diff.push_str(&format!("+const RAW_DIFF_BULK_LINE_{i}: u32 = {i}; // audit diff payload\n"));
        }
        assert!(big_diff.len() >= 28_244, "test diff must be at least 28,244 bytes (len={})", big_diff.len());
        std::fs::write(dir.join("audit_patch.diff"), &big_diff).unwrap();

        let expected_verdict =
            "File Verdicts:\n- `src/moveset.rs` — PASS\n- `src/combat.rs` — PASS\n- `src/hud.rs` — PASS\n- `src/state.rs` — PASS\nOverall Verdict: PASS — COMPACT_RESCUE_VERDICT_OK";
        let pieces: Vec<String> = expected_verdict
            .chars()
            .collect::<Vec<_>>()
            .chunks(31)
            .map(|c| c.iter().collect::<String>())
            .collect();
        let pieces_for_mock = pieces.clone();

        let turn_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let turn_times_mock = Arc::clone(&turn_times);

        let provider = ConcurrentMockProvider::start(move |turn, body| {
            turn_times_mock.lock().unwrap().push(Instant::now());
            match turn {
                0 => MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec![r#"{"tool":"read","args":{"path":"audit_patch.diff","offset":0,"limit":32768}}"#.into()],
                    chunk_delay_ms: 5,
                },
                1 => {
                    // Stage 0: continuous reasoning-only past the ~2.6s single-step reasoning budget.
                    MockTurn::Stream {
                        reasoning_deltas: vec!["TURN_ONE_NOTES_MARKER: moveset and combat checks pass. ".into(); 80],
                        deltas: Vec::new(),
                        chunk_delay_ms: 120,
                    }
                }
                2 => {
                    // Stage 1 (forced final answer): simulate a server that ignores enable_thinking=false
                    // and keeps streaming reasoning-only for 12s (longer than the entire 8s forced reserve!).
                    // The forced reasoning sub-budget (~2s) must cut it off well before 8s.
                    assert!(
                        body.contains("\"enable_thinking\":false") && body.contains("TURN_ONE_NOTES_MARKER"),
                        "forced stage 1 must suppress thinking on wire and pass turn-one reasoning notes"
                    );
                    MockTurn::Stream {
                        reasoning_deltas: vec!["FORCED_STAGE_NOTES_MARKER: hud and state checks pass. ".into(); 100],
                        deltas: Vec::new(),
                        chunk_delay_ms: 120,
                    }
                }
                _ => {
                    // Stage 2 (compact direct synthesis rescue): carries accumulated notes from BOTH
                    // prior cutoffs without re-injecting the 28 KB raw diff.
                    assert!(
                        body.contains("[Turn budget — final direct output required]"),
                        "stage 2 rescue must use the compact direct synthesis prompt"
                    );
                    assert!(
                        body.contains("TURN_ONE_NOTES_MARKER") && body.contains("FORCED_STAGE_NOTES_MARKER"),
                        "stage 2 rescue must carry accumulated reasoning notes from both cutoffs"
                    );
                    assert!(
                        !body.contains("RAW_DIFF_BULK_LINE_100"),
                        "stage 2 compact synthesis must omit the raw 28 KB diff payload so the model finalizes directly"
                    );
                    MockTurn::Stream {
                        reasoning_deltas: Vec::new(),
                        deltas: pieces_for_mock.clone(),
                        chunk_delay_ms: 5,
                    }
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![
                        ("turn_time_budget_seconds", s("8")),
                        ("stream_stall_seconds", s("8")),
                    ])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Audit audit_patch.diff and return PASS or FAIL for each file and overall verdict."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        let times = turn_times.lock().unwrap().clone();
        assert_eq!(times.len(), 4, "expected 4 provider turns (read, reasoning, forced, rescue); got {}", times.len());
        let forced_step_duration = times[3].saturating_duration_since(times[2]);
        assert!(
            forced_step_duration < Duration::from_secs(5),
            "forced step must cut off reasoning-only early (at ~2s) instead of spending its whole 8s reserve; forced_step_duration={forced_step_duration:?}, total={elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "end-to-end 28 KB forced rescue should complete promptly; elapsed={elapsed:?}"
        );
        assert!(
            lines.iter().any(|u| boolean(u, "busy") && text(u, "status").contains("Forced final answer spent its reasoning reserve")),
            "must emit visible --stdio progress when transitioning to compact direct synthesis rescue"
        );
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"), "compact synthesis rescue must settle busy=false");
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected real PASS/FAIL verdict from compact synthesis rescue");
        let content = text(assistant, "content");
        assert_eq!(content, expected_verdict);
        assert!(!content.contains("Forced final answer failed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- 17. Forced final answer that emits only hidden <think>...</think> text recovers via rescue ---
    {
        let (dir, vault) = make_env("forced-inline-think-only-rescue");
        let root = path_text(&dir);
        std::fs::write(dir.join("small.diff"), "diff --git a/src/lib.rs b/src/lib.rs\n+pub fn ok() {}\n").unwrap();

        let provider = ConcurrentMockProvider::start(|turn, body| match turn {
            0 => MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                deltas: vec![r#"{"tool":"read","args":{"path":"small.diff","offset":0,"limit":4096}}"#.into()],
                chunk_delay_ms: 5,
            },
            1 => MockTurn::Stream {
                reasoning_deltas: Vec::new(),
                // Forced final answer (step budget = 1) returns only a hidden <think> block with zero visible text.
                deltas: vec!["<think>INLINE_THINK_FINDING: src/lib.rs is clean and PASS.</think>".into()],
                chunk_delay_ms: 5,
            },
            _ => {
                assert!(
                    body.contains("INLINE_THINK_FINDING") && body.contains("[Turn budget — final direct output required]"),
                    "hidden <think>-only forced reply must carry its notes into compact rescue: {body}"
                );
                MockTurn::Stream {
                    reasoning_deltas: Vec::new(),
                    deltas: vec!["Verdict: `src/lib.rs` — PASS (INLINE_THINK_RESCUE_OK).".into()],
                    chunk_delay_ms: 5,
                }
            }
        });

        let (lines, stderr, elapsed) = drive(
            &vault,
            &root,
            provider.port,
            vec![
                obj(vec![
                    ("action", s("resources_save")),
                    ("inputs", obj(vec![("turn_step_budget", s("1"))])),
                ]),
                obj(vec![("action", s("new")), ("inputs", obj(vec![]))]),
                obj(vec![
                    ("action", s("send")),
                    ("inputs", obj(vec![("draft", s("Audit small.diff and return PASS or FAIL."))])),
                ]),
            ],
        );
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert!(elapsed < Duration::from_secs(10));
        let final_ui = lines.last().unwrap();
        assert!(!boolean(final_ui, "busy"));
        let msgs = get(final_ui, "messages").array().unwrap();
        let assistant = msgs
            .iter()
            .rev()
            .find(|m| text(m, "role") == "assistant")
            .expect("expected recovered visible verdict");
        assert!(text(assistant, "content").contains("INLINE_THINK_RESCUE_OK"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(any(windows, all(target_os = "linux", not(target_env = "musl"))))]
#[test]
fn gui_single_instance_guard_and_separate_stdio_state_dir() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let base = std::env::temp_dir().join(format!(
        "rllm_single_inst_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let primary_dir = base.join("primary_state");
    let separate_stdio_dir = base.join("stdio_state");
    let refuse_dir = base.join("refuse_state");
    std::fs::create_dir_all(&primary_dir).unwrap();
    std::fs::create_dir_all(&separate_stdio_dir).unwrap();
    std::fs::create_dir_all(&refuse_dir).unwrap();

    // 1. Windows and Unix path equivalence key normalization.
    assert_eq!(
        single_instance::normalize_identity_key(r"\\?\C:\Users\Shawn\AppData\Local\rllm\", true),
        "c:/users/shawn/appdata/local/rllm"
    );
    assert_eq!(
        single_instance::normalize_identity_key("c:/users/shawn/appdata/local/rllm", true),
        "c:/users/shawn/appdata/local/rllm"
    );
    assert_eq!(
        single_instance::normalize_identity_key(r"C:\Users\Shawn\AppData\Local\rllm", true),
        "c:/users/shawn/appdata/local/rllm"
    );
    assert_eq!(
        single_instance::normalize_identity_key("/tmp/rllm_state/", false),
        "/tmp/rllm_state"
    );

    // 2. First GUI instance acquires exclusive ownership on primary_dir.
    let focus_hits = Arc::new(AtomicUsize::new(0));
    let focus_hits_cb = Arc::clone(&focus_hits);
    let primary_state = primary_dir.join("state.bin");
    let guard_one = match single_instance::acquire_for_state_path(
        &primary_state,
        Arc::new(move || {
            focus_hits_cb.fetch_add(1, Ordering::SeqCst);
        }),
    ).expect("first GUI acquire") {
        single_instance::AcquireOutcome::Acquired(guard) => guard,
        _ => panic!("first GUI instance must acquire exclusive guard"),
    };
    let canonical_primary = std::fs::canonicalize(&primary_dir).unwrap();
    assert_eq!(guard_one.state_dir(), canonical_primary.as_path());

    // 3. Second GUI instance on the same state dir hands off focus and never acquires.
    let second = single_instance::acquire_for_state_path(&primary_state, Arc::new(|| {}))
        .expect("second GUI acquire");
    assert!(
        matches!(second, single_instance::AcquireOutcome::FocusedExisting { owner_pid, .. } if owner_pid == std::process::id()),
        "second GUI on the same state dir must focus the running instance"
    );
    assert_eq!(focus_hits.load(Ordering::SeqCst), 1);

    // 4. Equivalent paths (trailing slash, ./, .., symlink, --state vs --state-dir)
    //    all hit the SAME guard and fire focus via the real GUI startup `run()`.
    let dot_alias = primary_dir.join(".").join("state.bin");
    let parent_alias = base.join("primary_state").join("..").join("primary_state");
    assert!(matches!(
        single_instance::acquire_for_state_path(&dot_alias, Arc::new(|| {})).expect("dot alias"),
        single_instance::AcquireOutcome::FocusedExisting { .. }
    ));
    assert_eq!(focus_hits.load(Ordering::SeqCst), 2);

    // Exercise the real `run()` GUI branch with --state-dir and --state equivalent paths.
    let run_same_dir: Vec<std::ffi::OsString> = vec![
        "--state-dir".into(),
        parent_alias.as_os_str().to_os_string(),
    ];
    run(&run_same_dir).expect("second GUI launch via run(--state-dir) must focus existing and return Ok");
    assert_eq!(focus_hits.load(Ordering::SeqCst), 3);

    let run_same_file: Vec<std::ffi::OsString> = vec![
        "--state".into(),
        primary_state.as_os_str().to_os_string(),
    ];
    run(&run_same_file).expect("second GUI launch via run(--state) must focus existing and return Ok");
    assert_eq!(focus_hits.load(Ordering::SeqCst), 4);
    assert!(!primary_state.exists(), "second GUI hand-off must never create or mutate state.bin");

    #[cfg(unix)]
    {
        let symlink_dir = base.join("symlink_to_primary");
        std::os::unix::fs::symlink(&primary_dir, &symlink_dir).expect("create symlink alias");
        let run_symlink: Vec<std::ffi::OsString> = vec![
            "--state-dir".into(),
            symlink_dir.as_os_str().to_os_string(),
        ];
        run(&run_symlink).expect("second GUI launch via symlinked state dir must focus existing");
        assert_eq!(focus_hits.load(Ordering::SeqCst), 5);
    }

    // 5. While GUI guard is actively held on primary_dir, a --stdio session on a
    //    SEPARATE --state-dir is allowed and completes normally without touching primary_dir.
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback provider");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_srv.load(Ordering::Relaxed) {
                let (mut sock, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf);
                let payload = obj(vec![("choices", Arr(vec![obj(vec![
                    ("index", Num("0".into())),
                    ("delta", obj(vec![("role", s("assistant")), ("content", s("OK"))])),
                    ("finish_reason", s("stop")),
                ])]))]).string();
                let sse = format!("data: {payload}\n\ndata: [DONE]\n\n");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    sse.len()
                );
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(sse.as_bytes());
                let _ = sock.flush();
                break;
            }
        });

        let stdio_vault = Vault { path: separate_stdio_dir.join("state.bin"), key: [0x6Bu8; 32] };
        let stdio_root = path_text(&separate_stdio_dir);
        let (mut stdio_state, stdio_ui) = startup(&stdio_vault, &stdio_root).expect("separate stdio startup");
        let mut p = profile(port);
        put(&mut p, "stream", Bool(true));
        stdio_state = set_field(stdio_state, "profiles", Arr(vec![p]));
        stdio_state = set_field(stdio_state, "model", s("Loopback stream"));
        stdio_vault.save(&stdio_state).expect("save separate stdio vault");

        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        tx.send(Ok(Some(obj(vec![("action", s("new")), ("inputs", obj(vec![]))]).string()))).unwrap();
        tx.send(Ok(Some(obj(vec![
            ("action", s("send")),
            ("inputs", obj(vec![("draft", s("Reply with ONLY the word OK."))])),
        ]).string()))).unwrap();
        tx.send(Ok(None)).unwrap();
        drop(tx);

        let mut out_bytes = Vec::new();
        let mut err_bytes = Vec::new();
        run_stdio_session(&mut stdio_state, &stdio_vault, &stdio_root, &stdio_ui, rx, &mut out_bytes, &mut err_bytes)
            .expect("concurrent --stdio on separate state dir must succeed while GUI holds primary guard");
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let out_text = String::from_utf8(out_bytes).unwrap();
        assert!(err_bytes.is_empty(), "unexpected stderr on separate --stdio: {}", String::from_utf8_lossy(&err_bytes));
        assert!(out_text.contains("\"OK\""), "separate --stdio session must complete with OK reply");
        assert!(separate_stdio_dir.join("state.bin").exists());
        assert!(!primary_state.exists(), "separate --stdio run must not touch primary GUI state.bin");
    }

    // 6. After first GUI exits cleanly (guard dropped), a later GUI launch acquires the lock.
    drop(guard_one);
    let guard_after_exit = single_instance::acquire_for_state_path(&primary_state, Arc::new(|| {}))
        .expect("re-acquire after normal exit");
    assert!(
        matches!(guard_after_exit, single_instance::AcquireOutcome::Acquired(_)),
        "later GUI launch must succeed after first GUI exits"
    );
    drop(guard_after_exit);

    // 7. When another process holds the OS lock without a reachable focus listener,
    //    real GUI startup refuses with a clear error; after a hard crash (SIGKILL),
    //    the OS releases the lock and a subsequent launch acquires cleanly.
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;

        let refuse_lock = refuse_dir.join(".rllm-gui.lock");
        std::fs::write(&refuse_lock, "").unwrap();
        let c_lock = CString::new(refuse_lock.as_os_str().as_bytes()).expect("valid lock path");
        let payload: &'static [u8] = br#"{"pid":424242,"focus_port":0,"token":""}"#;

        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30");
        unsafe {
            cmd.pre_exec(move || {
                unsafe extern "C" {
                    fn open(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
                    fn flock(fd: i32, operation: i32) -> i32;
                    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
                }
                // O_RDWR = 2 (no O_CLOEXEC so the FD stays locked across exec), LOCK_EX = 2.
                let fd = open(c_lock.as_ptr(), 2);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if flock(fd, 2) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let written = write(fd, payload.as_ptr().cast::<std::ffi::c_void>(), payload.len());
                if written < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn pure-Rust flock holder child");

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if std::fs::read_to_string(&refuse_lock)
                .map(|body| body.contains("424242"))
                .unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        let run_refuse: Vec<std::ffi::OsString> = vec![
            "--state-dir".into(),
            refuse_dir.as_os_str().to_os_string(),
        ];
        match single_instance::acquire_for_state_path(&refuse_dir.join("state.bin"), Arc::new(|| {}))
            .expect("probe locked refuse_dir")
        {
            single_instance::AcquireOutcome::AlreadyRunning { message } => {
                assert!(
                    message.contains("RLLM is already running") && message.contains("424242") && message.contains("--state-dir"),
                    "refusal message must clearly explain why launch was refused: {message}"
                );
            }
            single_instance::AcquireOutcome::Acquired(_) => {
                panic!("active OS lock holder must prevent a second GUI from starting");
            }
            single_instance::AcquireOutcome::FocusedExisting { .. } => {
                panic!("unreachable focus listener must refuse instead of claiming focus");
            }
        }
        let run_err = run(&run_refuse).expect_err("real GUI run() must refuse locked state dir without listener");
        assert!(
            run_err.contains("RLLM is already running") && run_err.contains("424242"),
            "real GUI run() refusal error must be clear: {run_err}"
        );

        // Simulate hard crash via SIGKILL and confirm OS kernel releases the lock immediately.
        child.kill().expect("SIGKILL flock holder child");
        let _ = child.wait();
        let post_crash = single_instance::acquire_for_state_path(&refuse_dir.join("state.bin"), Arc::new(|| {}))
            .expect("acquire after hard crash");
        assert!(
            matches!(post_crash, single_instance::AcquireOutcome::Acquired(_)),
            "GUI launch must succeed immediately after prior owner crashes (SIGKILL)"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn check_mode_leaves_empty_cwd_untouched_honors_state_dir_and_cleans_stderr() {
    let empty_cwd = temp_dir("check-empty-cwd");
    let state_dir = temp_dir("check-state-dir");
    let original_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&empty_cwd).unwrap();
    let args = vec![
        std::ffi::OsString::from("RLLM-Desktop"),
        std::ffi::OsString::from("--check"),
        std::ffi::OsString::from("--state-dir"),
        state_dir.as_os_str().to_os_string(),
    ];
    let outcome = run(&args);
    std::env::set_current_dir(&original_cwd).unwrap();
    outcome.expect("--check must pass 31/31 in an empty working directory");

    let cwd_entries: Vec<_> = std::fs::read_dir(&empty_cwd)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        cwd_entries.is_empty(),
        "--check must leave an empty working directory untouched, found: {cwd_entries:?}"
    );
    let sd_entries: Vec<_> = std::fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        sd_entries.is_empty(),
        "--check must clean up its scratch directory inside --state-dir, found: {sd_entries:?}"
    );

    let _ = std::fs::remove_dir_all(&empty_cwd);
    let _ = std::fs::remove_dir_all(&state_dir);
}

}
