//! Optional peer sync of learned playbooks and saved local-device registries.
//!
//! Sync is never required for normal operation. A peer serves only on a loopback,
//! private LAN, or Tailscale address, and only to a caller that presents the shared
//! token. The bundle body is sealed with that token through `state_crypto::seal`
//! before it is written to the socket or to an export file, so a plain HTTP hop
//! does not carry device local keys in cleartext.
use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::{get, text};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PATH: &str = "/rllm/peer-sync/v1";
const DEFAULT_PORT: u16 = 38472;
const TOKEN_FILE: &str = "peer_sync_token";
const STATE_FILE: &str = "peer_sync_state.json";
const MAX_BUNDLE: usize = 8 * 1024 * 1024;

/// Registry files that sync. Anything else in the learned directory, including
/// the token file and ADB pairing material, stays on the device.
const ALLOWED_FILES: &[&str] = &[
    "playbooks.json",
    "tuya_devices.json",
    "samsung_tv_devices.json",
    "samsung_tv_pairing.json",
];

#[derive(Clone)]
struct LearnedInputs {
    override_dir: Option<PathBuf>,
    rllm_data_dir: Option<PathBuf>,
    files_dir: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    xdg: Option<PathBuf>,
    home: Option<PathBuf>,
    android: bool,
}

fn env_path(key: &str) -> Option<PathBuf> {
    let value = std::env::var(key).ok()?;
    if value.is_empty() || value.contains('\0') || value.len() > 32768 {
        return None;
    }
    Some(PathBuf::from(value))
}

fn files_slot() -> &'static Mutex<Option<PathBuf>> {
    static FILES: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    FILES.get_or_init(|| Mutex::new(None))
}

/// Shared with `data_root` so Android resolution sees the same files directory the
/// launcher recorded through `note_files_dir`.
pub(crate) fn files_dir_slot_for_data_root() -> &'static Mutex<Option<PathBuf>> {
    files_slot()
}

fn process_files_dir() -> Option<PathBuf> {
    if !cfg!(target_os = "android") {
        return None;
    }
    if let Ok(guard) = files_slot().lock() {
        if let Some(path) = guard.clone() {
            return Some(path);
        }
    }
    env_path("RLLM_FILES_DIR")
}

fn from_env() -> LearnedInputs {
    LearnedInputs {
        override_dir: env_path("RLLM_LEARNED_DIR"),
        rllm_data_dir: env_path("RLLM_DATA_DIR"),
        files_dir: process_files_dir(),
        local_app_data: env_path("LOCALAPPDATA"),
        xdg: env_path("XDG_DATA_HOME"),
        home: env_path("HOME"),
        android: cfg!(target_os = "android"),
    }
}

/// Absolute learned override only. Relative values (including "./learned") are refused
/// so a mis-set `RLLM_LEARNED_DIR` cannot reintroduce a CWD-relative store.
fn absolute_learned_override(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("RLLM_LEARNED_DIR must be an absolute path".into());
    }
    let raw = path.to_string_lossy();
    if raw == "/tmp" || raw.starts_with("/tmp/") {
        return Err("RLLM_LEARNED_DIR must not be under /tmp".into());
    }
    Ok(path.to_path_buf())
}

fn absolute_data_root(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let raw = path.to_string_lossy();
    if raw == "."
        || raw == ".."
        || raw.starts_with("./")
        || raw.starts_with(".\\")
        || raw == "/tmp"
        || raw.starts_with("/tmp/")
    {
        return None;
    }
    Some(path.to_path_buf())
}

fn resolve_learned_dir(inputs: &LearnedInputs) -> Result<PathBuf> {
    // Highest priority: explicit absolute RLLM_LEARNED_DIR.
    if let Some(dir) = &inputs.override_dir {
        return absolute_learned_override(dir);
    }
    // Unified root: when RLLM_DATA_DIR is an absolute path, learned lives under it.
    // Relative RLLM_DATA_DIR is ignored (same rule as data_root) so existing locations stay.
    if let Some(root) = inputs.rllm_data_dir.as_ref().and_then(|p| absolute_data_root(p)) {
        return Ok(root.join("learned"));
    }
    if inputs.android {
        let files = inputs.files_dir.as_ref().ok_or("Android learned directory is not configured")?;
        return Ok(files.join("rllm").join("learned"));
    }
    if let Some(base) = &inputs.local_app_data {
        return Ok(base.join("rllm").join("learned"));
    }
    if let Some(base) = &inputs.xdg {
        return Ok(base.join("rllm").join("learned"));
    }
    if let Some(home) = &inputs.home {
        return Ok(home.join(".local").join("share").join("rllm").join("learned"));
    }
    // Never fall back to "./learned". Use the shared absolute data root instead.
    super::data_root::subdir("learned")
}

/// The directory that holds playbooks and saved local-device registries.
pub fn learned_dir() -> Result<PathBuf> {
    resolve_learned_dir(&from_env())
}

fn validate_files_dir(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.len() > 1024 || raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err("Android files directory is not usable".into());
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("Android files directory is not usable".into());
    }
    Ok(path)
}

/// Record the Android app files directory. The same path a second time is fine.
/// A different path is refused so a later caller cannot redirect the learned store.
pub fn note_files_dir(v: &Json) -> Result<Json> {
    let path = validate_files_dir(text(v, "files_dir"))?;
    let mut guard = files_slot().lock().unwrap_or_else(|poison| poison.into_inner());
    match &*guard {
        Some(current) if current == &path => {}
        Some(_) => return Err("Android files directory is already set".into()),
        None => *guard = Some(path),
    }
    Ok(obj(vec![("files_dir_set", Bool(true))]))
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn put(doc: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = doc {
        fields.insert(key.into(), value);
    }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    super::data_root::write_atomic(path, bytes).map_err(|e| format!("Could not write {}: {e}", path.display()))
}

fn atomic_write_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    if mode.is_some() {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
            format!("Could not write {}: target needs a parent directory", path.display())
        })?;
        std::fs::create_dir_all(parent).map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("registry");
        static TEMPS: AtomicU64 = AtomicU64::new(0);
        let tmp = parent.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            TEMPS.fetch_add(1, Ordering::Relaxed)
        ));
        let write_result = (|| -> Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            if let Some(mode) = mode {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(mode);
            }
            let mut file = options.open(&tmp).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
            file.write_all(bytes).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
            file.sync_all().map_err(|e| format!("Could not write {}: {e}", path.display()))?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Could not replace {}: {error}", path.display()));
        }
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        return Ok(());
    }
    #[cfg(not(unix))]
    let _ = mode;
    atomic_write(path, bytes)
}

fn allowed_name(name: &str) -> bool {
    ALLOWED_FILES.contains(&name)
}

fn updated_of(entry: &Json) -> Option<u64> {
    match get(entry, "updated") {
        Num(value) | Str(value) => value.parse().ok(),
        _ => None,
    }
}

/// Newer timestamp wins. Missing or equal timestamps keep identical entries and
/// otherwise pick one canonical JSON form so both peers converge.
fn prefer_remote(local: &Json, remote: &Json) -> bool {
    if local.string() == remote.string() {
        return false;
    }
    match (updated_of(local), updated_of(remote)) {
        (Some(local_time), Some(remote_time)) if remote_time > local_time => true,
        (Some(local_time), Some(remote_time)) if remote_time < local_time => false,
        _ => remote.string() > local.string(),
    }
}

fn entry_key(entry: &Json, by_name: bool) -> Option<String> {
    let name = text(entry, "name").trim().to_string();
    if by_name {
        return if name.is_empty() { None } else { Some(name) };
    }
    let id = text(entry, "device_id").trim();
    if !id.is_empty() {
        return Some(id.to_string());
    }
    if !name.is_empty() { Some(name) } else { None }
}

fn keys_for(name: &str) -> &'static [&'static str] {
    if name == "playbooks.json" {
        &["playbooks"]
    } else {
        &["devices", "pairings", "entries"]
    }
}

fn entry_list(doc: &Json, keys: &[&str]) -> Option<Vec<Json>> {
    match doc {
        Arr(items) => Some(items.clone()),
        Obj(_) => {
            for key in keys {
                if let Arr(items) = get(doc, key) {
                    return Some(items.clone());
                }
            }
            if keys != ["playbooks"] && (!text(doc, "device_id").is_empty() || !text(doc, "name").is_empty()) {
                return Some(vec![doc.clone()]);
            }
            None
        }
        _ => None,
    }
}

fn array_key(doc: &Json, keys: &[&str]) -> Option<String> {
    let Obj(_) = doc else { return None };
    keys.iter().find(|key| matches!(get(doc, key), Arr(_))).map(|key| (*key).to_string())
}

fn merge_entries(local: Vec<Json>, remote: Vec<Json>, by_name: bool) -> Vec<Json> {
    let mut keyed: Vec<(String, Json)> = Vec::new();
    let mut unkeyed: Vec<Json> = Vec::new();
    let mut place = |entry: Json, remote_side: bool| {
        match entry_key(&entry, by_name) {
            Some(key) => {
                if let Some((_, current)) = keyed.iter_mut().find(|(name, _)| name == &key) {
                    if remote_side && prefer_remote(current, &entry) {
                        *current = entry;
                    }
                } else {
                    keyed.push((key, entry));
                }
            }
            None => {
                if !unkeyed.iter().any(|have| have.string() == entry.string()) {
                    unkeyed.push(entry);
                }
            }
        }
    };
    for entry in local {
        place(entry, false);
    }
    for entry in remote {
        place(entry, true);
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    unkeyed.sort_by(|a, b| a.string().cmp(&b.string()));
    let mut out: Vec<Json> = keyed.into_iter().map(|(_, entry)| entry).collect();
    out.extend(unkeyed);
    out
}

fn rebuild(name: &str, local: Option<&Json>, remote: &Json, merged: Vec<Json>) -> Json {
    let keys = keys_for(name);
    let key = local.and_then(|doc| array_key(doc, keys))
        .or_else(|| array_key(remote, keys))
        .unwrap_or_else(|| keys[0].to_string());
    let bare = matches!(local, Some(Arr(_))) || (local.is_none() && matches!(remote, Arr(_)));
    if bare {
        return Arr(merged);
    }
    let mut doc = match local {
        Some(Obj(_)) => local.unwrap().clone(),
        _ => match remote {
            Obj(_) => remote.clone(),
            _ => obj(vec![]),
        },
    };
    put(&mut doc, &key, Arr(merged));
    if let Obj(fields) = remote {
        if let Obj(dest) = &mut doc {
            for (field, value) in fields.iter() {
                if !dest.contains_key(field) {
                    dest.insert(field.clone(), value.clone());
                }
            }
        }
    }
    doc
}

fn merge_document(name: &str, local: Option<Json>, remote: &Json) -> Result<Json> {
    let keys = keys_for(name);
    let remote_entries = entry_list(remote, keys).ok_or_else(|| format!("{name} has no entry list"))?;
    let local_entries = local.as_ref().and_then(|doc| entry_list(doc, keys)).unwrap_or_default();
    if local.as_ref().is_some_and(|doc| entry_list(doc, keys).is_none()) {
        return Err(format!("{name} on this device has no entry list"));
    }
    let merged = merge_entries(local_entries, remote_entries, name == "playbooks.json");
    Ok(rebuild(name, local.as_ref(), remote, merged))
}

fn read_json_file(path: &Path) -> Result<Option<Json>> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if bytes.len() > MAX_BUNDLE {
        return Err(format!("{} is too large to sync", path.display()));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{} is not utf-8", path.display()))?;
    Ok(Some(parse(text).map_err(|e| format!("{} could not be read: {e}", path.display()))?))
}

fn bundle_documents(dir: &Path, external_registry: bool) -> Result<Vec<(String, Json)>> {
    let mut files = Vec::new();
    for name in ALLOWED_FILES {
        let path = dir.join(name);
        if let Some(document) = read_json_file(&path)? {
            files.push(((*name).to_string(), document));
        }
    }
    if external_registry && !files.iter().any(|(name, _)| name == "tuya_devices.json") {
        if let Some(path) = super::tuya_local::saved_devices_paths().into_iter().find(|path| path.is_file()) {
            if let Some(document) = read_json_file(&path)? {
                files.push(("tuya_devices.json".to_string(), document));
            }
        }
    }
    Ok(files)
}

fn bundle_json(files: &[(String, Json)]) -> Json {
    let rows = files.iter().map(|(name, document)| {
        obj(vec![("name", s(name)), ("document", document.clone())])
    }).collect();
    obj(vec![("version", Num("1".into())), ("files", Arr(rows))])
}

fn bundle_files(bundle: &Json) -> Result<Vec<(String, Json)>> {
    match get(bundle, "version") {
        Num(value) | Str(value) if value == "1" => {}
        _ => return Err("Peer sync bundle version is not supported".into()),
    }
    let Arr(rows) = get(bundle, "files") else {
        return Err("Peer sync bundle has no file list".into());
    };
    if rows.len() > ALLOWED_FILES.len() {
        return Err("Peer sync bundle has too many files".into());
    }
    let mut files = Vec::new();
    for row in rows {
        let name = text(row, "name").to_string();
        if !allowed_name(&name) || files.iter().any(|(have, _)| have == &name) {
            return Err("Peer sync bundle names a file that is not synced".into());
        }
        if get(row, "document") == &Null {
            return Err("Peer sync bundle is missing a file document".into());
        }
        files.push((name, get(row, "document").clone()));
    }
    Ok(files)
}

#[derive(Debug)]
struct MergeReport {
    changed: bool,
    files: Vec<String>,
}

fn apply_bundle(dir: &Path, bundle: &Json) -> Result<MergeReport> {
    let remote = bundle_files(bundle)?;
    let mut planned = Vec::new();
    for (name, document) in &remote {
        let path = dir.join(name);
        let local = read_json_file(&path)?;
        let merged = merge_document(name, local, document)?;
        let text = merged.string();
        let current = if path.is_file() {
            std::fs::read(&path).map_err(|e| format!("Could not read {}: {e}", path.display()))?
        } else {
            Vec::new()
        };
        let changed = current != text.as_bytes();
        planned.push((name.clone(), path, text, changed));
    }
    let changed = planned.iter().any(|(_, _, _, changed)| *changed);
    if changed {
        for (name, path, text, file_changed) in &planned {
            if *file_changed {
                atomic_write(path, text.as_bytes())?;
                if name == "tuya_devices.json" {
                    mirror_tuya(dir, text.as_bytes())?;
                }
            }
        }
        write_last_sync(dir, now_secs())?;
    }
    Ok(MergeReport {
        changed,
        files: planned.into_iter().map(|(name, _, _, _)| name).collect(),
    })
}

fn mirror_tuya(dir: &Path, bytes: &[u8]) -> Result<()> {
    // Only a merge into this process's learned directory may update another
    // inventory the Tuya reader already has. A pull aimed at any other directory
    // stays there.
    if learned_dir().ok().as_deref() != Some(dir) {
        return Ok(());
    }
    let primary = dir.join("tuya_devices.json");
    for path in super::tuya_local::saved_devices_paths() {
        if path != primary && path.is_file() {
            atomic_write(&path, bytes)?;
            break;
        }
    }
    Ok(())
}

fn decode_token(token: &str) -> Result<[u8; 32]> {
    let token = token.trim();
    if token.is_empty() || token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Peer sync token is not usable".into());
    }
    super::application::task_link::key(token).map_err(|_| "Peer sync token is not usable".to_string())
}

fn token_path(dir: &Path) -> PathBuf {
    dir.join(TOKEN_FILE)
}

fn read_token(dir: &Path) -> Result<Option<[u8; 32]>> {
    let path = token_path(dir);
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path).map_err(|_| "Peer sync token could not be read".to_string())?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| "Peer sync token is not usable")?;
    Ok(Some(key))
}

fn write_token(dir: &Path, key: &[u8; 32]) -> Result<()> {
    atomic_write_mode(&token_path(dir), key, Some(0o600))
}

fn require_token(dir: &Path) -> Result<[u8; 32]> {
    read_token(dir)?.ok_or_else(|| "Set a peer sync token before sharing".to_string())
}

fn seal_bundle(dir: &Path, external_registry: bool) -> Result<Vec<u8>> {
    let key = require_token(dir)?;
    let bundle = bundle_json(&bundle_documents(dir, external_registry)?);
    let plain = bundle.string();
    if plain.len() > MAX_BUNDLE {
        return Err("Peer sync bundle is too large".into());
    }
    super::state_crypto::seal(plain.as_bytes(), &key).map_err(|_| "Peer sync bundle could not be sealed".to_string())
}

fn open_bundle(bytes: &[u8], key: &[u8; 32]) -> Result<Json> {
    if bytes.len() > MAX_BUNDLE + 64 {
        return Err("Peer sync bundle is too large".into());
    }
    let plain = super::state_crypto::open(bytes, key).map_err(|_| "Peer sync bundle could not be opened".to_string())?;
    if plain.len() > MAX_BUNDLE {
        return Err("Peer sync bundle is too large".into());
    }
    let text = std::str::from_utf8(&plain).map_err(|_| "Peer sync bundle could not be opened".to_string())?;
    parse(text).map_err(|_| "Peer sync bundle could not be opened".to_string())
}

fn acceptable_address(value: &str) -> Result<Ipv4Addr> {
    let ip = value.trim().parse::<Ipv4Addr>().map_err(|_| "Enter a Tailscale, private LAN, or loopback IPv4 address")?;
    if ip.is_loopback() {
        return Ok(ip);
    }
    super::application::task_link::address(value.trim())
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_headers(stream: &mut TcpStream, limit: usize) -> Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() > limit {
            return Err("Peer sync request was not readable".into());
        }
        let n = stream.read(&mut tmp).map_err(|_| "Peer sync request was not readable")?;
        if n == 0 {
            return Err("Peer sync request was not readable".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end(&buf).is_some() {
            break;
        }
    }
    let end = header_end(&buf).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).map(|s| s.to_string()).map_err(|_| "Peer sync request was not readable".to_string())
}

fn authorization<'a>(headers: &'a str) -> Option<&'a str> {
    let mut found = None;
    for line in headers.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("authorization") {
            if found.is_some() {
                return None;
            }
            found = Some(value.trim());
        }
    }
    found
}

fn bearer_matches(stored: &[u8; 32], header: &str) -> bool {
    let value = header.trim();
    let token = value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("bearer ")).unwrap_or("").trim();
    let decoded = decode_token(token).unwrap_or([0u8; 32]);
    let mut difference = 0u8;
    for (left, right) in stored.iter().zip(decoded.iter()) {
        difference |= left ^ right;
    }
    difference == 0 && decode_token(token).is_ok()
}

fn write_response(stream: &mut TcpStream, status: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_client(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(headers) = read_headers(&mut stream, 8192) else {
        write_response(&mut stream, "400 Bad Request", b"");
        return;
    };
    let Some(request) = headers.split("\r\n").next() else {
        write_response(&mut stream, "400 Bad Request", b"");
        return;
    };
    let mut parts = request.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !matches!(method, "GET" | "POST") {
        write_response(&mut stream, "405 Method Not Allowed", b"");
        return;
    }
    if target != PATH {
        write_response(&mut stream, "404 Not Found", b"");
        return;
    }
    let Some(stored) = read_token(dir).ok().flatten() else {
        write_response(&mut stream, "401 Unauthorized", b"");
        return;
    };
    let allowed = authorization(&headers).is_some_and(|header| bearer_matches(&stored, header));
    if !allowed {
        write_response(&mut stream, "401 Unauthorized", b"");
        return;
    }
    match seal_bundle(dir, false) {
        Ok(body) => write_response(&mut stream, "200 OK", &body),
        Err(_) => write_response(&mut stream, "500 Internal Server Error", b""),
    }
}

pub struct Listener {
    stop: std::sync::Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    address: String,
    port: u16,
}

impl Listener {
    fn finish(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.finish();
    }
}

pub fn listen(dir: &Path, address: &str, port: u16) -> Result<Listener> {
    let ip = acceptable_address(address)?;
    let _ = require_token(dir)?;
    let listener = TcpListener::bind(SocketAddr::from((ip, port))).map_err(|_| "Peer sync could not listen on that address")?;
    listener.set_nonblocking(true).map_err(|_| "Peer sync could not listen on that address")?;
    let bound = listener.local_addr().map_err(|_| "Peer sync could not listen on that address")?;
    let port = bound.port();
    let dir = dir.to_path_buf();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::Builder::new()
        .name("rllm-peer-sync".into())
        .spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        handle_client(stream, &dir);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        if flag.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|_| "Peer sync could not start")?;
    Ok(Listener {
        stop,
        thread: Some(thread),
        address: ip.to_string(),
        port,
    })
}

fn read_response(stream: &mut TcpStream) -> Result<(u16, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let split = loop {
        if buf.len() > MAX_BUNDLE + 65536 {
            return Err("Peer sync response is too large".into());
        }
        let n = stream.read(&mut tmp).map_err(|_| "Peer sync response was not readable")?;
        if n == 0 {
            return Err("Peer sync response ended early".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_end(&buf) {
            break pos;
        }
    };
    let header = std::str::from_utf8(&buf[..split]).map_err(|_| "Peer sync response was not readable")?;
    let status = header
        .split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("Peer sync response was not readable")?;
    let mut length = None;
    for line in header.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| "Peer sync response was not readable")?);
        }
    }
    let length = length.ok_or("Peer sync response was not readable")?;
    if length > MAX_BUNDLE + 64 {
        return Err("Peer sync response is too large".into());
    }
    let mut body = buf[split + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut tmp).map_err(|_| "Peer sync response ended early")?;
        if n == 0 {
            return Err("Peer sync response ended early".into());
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(length);
    Ok((status, body))
}

fn exchange(ip: Ipv4Addr, port: u16, token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    if let Some(token) = token {
        decode_token(token)?;
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(5))
        .map_err(|_| "Peer sync could not connect")?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|_| "Peer sync could not connect")?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_| "Peer sync could not connect")?;
    let mut request = format!("GET {PATH} HTTP/1.1\r\nHost: {ip}:{port}\r\nAccept: application/octet-stream\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str("Authorization: Bearer ");
        request.push_str(token.trim());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|_| "Peer sync could not connect")?;
    read_response(&mut stream)
}

fn parse_peer_url(url: &str) -> Result<(Ipv4Addr, u16)> {
    let rest = url.trim().strip_prefix("http://").ok_or("Peer sync URL must use http on a private address")?;
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err("Peer sync URL is not usable".into());
    }
    let (hostport, path) = rest.split_once('/').ok_or("Peer sync URL is not usable")?;
    if format!("/{path}") != PATH {
        return Err("Peer sync URL is not the sync endpoint".into());
    }
    let (host, port) = hostport.rsplit_once(':').ok_or("Peer sync URL needs a port")?;
    let ip = acceptable_address(host)?;
    let port: u16 = port.parse().map_err(|_| "Peer sync URL port is not usable")?;
    if port == 0 {
        return Err("Peer sync URL port is not usable".into());
    }
    Ok((ip, port))
}

fn pull_bytes(dir: &Path, bytes: &[u8], token: &str) -> Result<MergeReport> {
    let key = decode_token(token)?;
    let bundle = open_bundle(bytes, &key)?;
    apply_bundle(dir, &bundle)
}

pub fn pull_url(dir: &Path, url: &str, token: &str) -> Result<MergeReport> {
    let (ip, port) = parse_peer_url(url)?;
    let (status, body) = exchange(ip, port, Some(token))?;
    if status == 401 {
        return Err("Peer sync refused the request".into());
    }
    if status != 200 {
        return Err("Peer sync request was refused".into());
    }
    pull_bytes(dir, &body, token)
}

pub fn pull_file(dir: &Path, file: &Path, token: &str) -> Result<MergeReport> {
    let bytes = std::fs::read(file).map_err(|_| "Peer sync file could not be read")?;
    if bytes.len() > MAX_BUNDLE + 64 {
        return Err("Peer sync bundle is too large".into());
    }
    pull_bytes(dir, &bytes, token)
}

pub fn export_file(dir: &Path, file: &Path) -> Result<u64> {
    if file.parent().is_some_and(|parent| parent == dir) || file.starts_with(dir) {
        return Err("Export the bundle outside the learned directory".into());
    }
    let sealed = seal_bundle(dir, true)?;
    atomic_write(file, &sealed)?;
    Ok(sealed.len() as u64)
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE)
}

fn write_last_sync(dir: &Path, when: u64) -> Result<()> {
    let body = obj(vec![("last_sync", Num(when.to_string()))]).string();
    atomic_write(&state_path(dir), body.as_bytes())
}

fn last_sync(dir: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(state_path(dir)).ok()?;
    let json = parse(&raw).ok()?;
    updated_of_field(&json, "last_sync")
}

fn updated_of_field(doc: &Json, key: &str) -> Option<u64> {
    match get(doc, key) {
        Num(value) | Str(value) => value.parse().ok(),
        _ => None,
    }
}

fn count_entries(document: &Json, name: &str) -> usize {
    entry_list(document, keys_for(name)).map(|entries| {
        entries.iter().filter(|entry| entry_key(entry, name == "playbooks.json").is_some()).count()
    }).unwrap_or(0)
}

fn status_report(dir: &Path, serving: bool, address: Option<&str>, port: Option<u16>) -> Result<Json> {
    let mut files = Vec::new();
    for name in ALLOWED_FILES {
        let path = dir.join(name);
        let (present, count) = if let Some(document) = read_json_file(&path)? {
            (true, count_entries(&document, name))
        } else {
            (false, 0)
        };
        files.push((*name, obj(vec![("present", Bool(present)), ("count", Num(count.to_string()))])));
    }
    let last = match last_sync(dir) {
        Some(value) => Num(value.to_string()),
        None => Null,
    };
    Ok(obj(vec![
        ("learned_dir", s(&dir.display().to_string())),
        ("token_set", Bool(read_token(dir)?.is_some())),
        ("serving", Bool(serving)),
        ("address", address.map(s).unwrap_or(Null)),
        ("port", port.map(|p| Num(p.to_string())).unwrap_or(Null)),
        ("last_sync", last),
        ("transport", s("sealed-http")),
        ("files", obj(files)),
    ]))
}

fn global_slot() -> &'static Mutex<Option<Listener>> {
    static SERVER: OnceLock<Mutex<Option<Listener>>> = OnceLock::new();
    SERVER.get_or_init(|| Mutex::new(None))
}

fn serving_now() -> Option<(String, u16)> {
    let guard = global_slot().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.as_ref().and_then(|listener| {
        let alive = listener.thread.as_ref().map(|thread| !thread.is_finished()).unwrap_or(false);
        alive.then(|| (listener.address.clone(), listener.port))
    })
}

fn port_arg(args: &Json, default: u16) -> Result<u16> {
    match get(args, "port") {
        Null => Ok(default),
        Num(value) | Str(value) => {
            let parsed: u64 = value.parse().map_err(|_| "Peer sync port is not usable")?;
            if parsed > u64::from(u16::MAX) {
                return Err("Peer sync port is not usable".into());
            }
            Ok(parsed as u16)
        }
        _ => Err("Peer sync port is not usable".into()),
    }
}

fn report_merge(report: MergeReport, dir: &Path) -> Result<Json> {
    let last = match last_sync(dir) {
        Some(value) => Num(value.to_string()),
        None => Null,
    };
    Ok(obj(vec![
        ("pulled", Bool(true)),
        ("changed", Bool(report.changed)),
        ("files", Arr(report.files.into_iter().map(|name| s(&name)).collect())),
        ("last_sync", last),
    ]))
}

pub fn tool(name: &str, args: &Json) -> Result<Json> {
    match name {
        "peer_sync_status" => {
            let dir = learned_dir()?;
            let current = serving_now();
            let address = current.as_ref().map(|(value, _)| value.clone());
            let port = current.as_ref().map(|(_, value)| *value);
            status_report(&dir, current.is_some(), address.as_deref(), port)
        }
        "peer_sync_token" => {
            let dir = learned_dir()?;
            match text(args, "action") {
                "create" => write_token(&dir, &random_token()?)?,
                "set" => write_token(&dir, &decode_token(text(args, "token"))?)?,
                _ => return Err("Peer sync token action must be create or set".into()),
            }
            Ok(obj(vec![("token_set", Bool(true))]))
        }
        "peer_sync_serve" => {
            let dir = learned_dir()?;
            let address = text(args, "address").trim().to_string();
            if address.is_empty() {
                return Err("Enter the private IPv4 address to serve on".into());
            }
            let port = port_arg(args, DEFAULT_PORT)?;
            let mut guard = global_slot().lock().unwrap_or_else(|poison| poison.into_inner());
            if guard.as_ref().is_some_and(|listener| listener.thread.as_ref().map(|thread| !thread.is_finished()).unwrap_or(false)) {
                return Err("Peer sync is already serving".into());
            }
            let listener = listen(&dir, &address, port)?;
            let report = obj(vec![
                ("serving", Bool(true)),
                ("address", s(&listener.address)),
                ("port", Num(listener.port.to_string())),
                ("path", s(PATH)),
                ("transport", s("sealed-http")),
            ]);
            *guard = Some(listener);
            Ok(report)
        }
        "peer_sync_export" => {
            let dir = learned_dir()?;
            let path = PathBuf::from(text(args, "path"));
            if text(args, "path").trim().is_empty() {
                return Err("Enter a path for the sealed bundle".into());
            }
            let bytes = export_file(&dir, &path)?;
            Ok(obj(vec![
                ("exported", Bool(true)),
                ("path", s(&path.display().to_string())),
                ("bytes", Num(bytes.to_string())),
                ("sealed", Bool(true)),
            ]))
        }
        "peer_sync_stop" => {
            let running = {
                let mut guard = global_slot().lock().unwrap_or_else(|poison| poison.into_inner());
                guard.take()
            };
            if let Some(mut listener) = running {
                listener.finish();
            }
            Ok(obj(vec![("serving", Bool(false))]))
        }
        "peer_sync_pull" => {
            let dir = learned_dir()?;
            let token = text(args, "token");
            if token.is_empty() {
                return Err("Peer sync needs the shared token".into());
            }
            let url = text(args, "url");
            let file = text(args, "file");
            let report = if !url.is_empty() && file.is_empty() {
                pull_url(&dir, url, token)?
            } else if url.is_empty() && !file.is_empty() {
                pull_file(&dir, Path::new(file), token)?
            } else {
                return Err("Peer sync pull needs a peer URL or a sealed file".into());
            };
            report_merge(report, &dir)
        }
        _ => Err(format!("Unknown peer sync tool {name}")),
    }
}

fn random_token() -> Result<[u8; 32]> {
    let bytes = super::state_crypto::random_bytes(32)?;
    bytes.try_into().map_err(|_| "Peer sync token is not usable".to_string())
}

pub fn tool_schema(name: &str) -> Option<Json> {
    let string_prop = |description: &str| obj(vec![("type", s("string")), ("description", s(description))]);
    let schema = |properties: Vec<(&str, Json)>, required: &[&str]| {
        obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(false)),
            ("properties", obj(properties)),
            ("required", Arr(required.iter().map(|key| s(key)).collect())),
        ])
    };
    Some(match name {
        "peer_sync_status" => schema(vec![], &[]),
        "peer_sync_token" => schema(vec![
            ("action", string_prop("create stores a new token. set stores the token argument you already hold. The result reports only token_set.")),
            ("token", string_prop("Base64 of the 32-byte shared token. Required for action set. Never echoed back.")),
        ], &["action"]),
        "peer_sync_serve" => schema(vec![
            ("address", string_prop("Loopback, private LAN, or Tailscale IPv4 address to bind. Public addresses are refused.")),
            ("port", obj(vec![("type", s("integer")), ("description", s("TCP port. Omit for 38472. 0 chooses a free port."))])),
        ], &["address"]),
        "peer_sync_export" => schema(vec![
            ("path", string_prop("File that receives the sealed bundle. It is written outside the learned directory and is not plaintext.")),
        ], &["path"]),
        "peer_sync_stop" => schema(vec![], &[]),
        "peer_sync_pull" => schema(vec![
            ("url", string_prop("http://private-ipv4:port/rllm/peer-sync/v1 of a peer. Refuses public addresses.")),
            ("file", string_prop("Path of a sealed bundle from peer_sync_export. Use this or url.")),
            ("token", string_prop("Base64 of the 32-byte shared token. A missing or wrong token is refused and changes nothing.")),
        ], &["token"]),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rllm-peer-sync-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn playbook(name: &str, description: &str, updated: Option<u64>) -> Json {
        let mut entry = obj(vec![("name", s(name)), ("description", s(description))]);
        if let Some(updated) = updated {
            put(&mut entry, "updated", Num(updated.to_string()));
        }
        entry
    }

    fn device(id: &str, name: &str, key: &str, updated: Option<u64>) -> Json {
        let mut entry = obj(vec![
            ("device_id", s(id)),
            ("name", s(name)),
            ("local_key", s(key)),
            ("ip", s("198.51.100.10")),
            ("version", s("3.3")),
        ]);
        if let Some(updated) = updated {
            put(&mut entry, "updated", Num(updated.to_string()));
        }
        entry
    }

    fn playbook_doc(entries: Vec<Json>) -> Json {
        obj(vec![("playbooks", Arr(entries))])
    }

    fn device_doc(source: &str, note: &str, entries: Vec<Json>) -> Json {
        obj(vec![
            ("source", s(source)),
            ("note", s(note)),
            ("extra", s("kept")),
            ("devices", Arr(entries)),
        ])
    }

    fn bundle_of(files: Vec<(&str, Json)>) -> Json {
        bundle_json(&files.into_iter().map(|(name, document)| (name.to_string(), document)).collect::<Vec<_>>())
    }

    fn names(doc: &Json) -> Vec<String> {
        entry_list(doc, &["playbooks"]).unwrap().iter().map(|entry| text(entry, "name").to_string()).collect()
    }

    fn device_key(doc: &Json, id: &str) -> String {
        entry_list(doc, &["devices"]).unwrap().iter().find(|entry| text(entry, "device_id") == id).map(|entry| text(entry, "local_key").to_string()).unwrap_or_default()
    }

    #[test]
    fn newer_remote_wins_and_older_remote_does_not_clobber() {
        let dir = scratch("merge");
        let local = device_doc("local-source", "local-note", vec![
            device("test-device-1", "Lamp", "0123456789abcdef", Some(20)),
            device("test-device-2", "Plug", "fedcba9876543210", Some(5)),
        ]);
        atomic_write(&dir.join("tuya_devices.json"), local.string().as_bytes()).unwrap();
        let remote = bundle_of(vec![("tuya_devices.json", device_doc("remote-source", "remote-note", vec![
            device("test-device-1", "Lamp", "aaaaaaaaaaaaaaaa", Some(10)),
            device("test-device-2", "Plug", "bbbbbbbbbbbbbbbb", Some(30)),
        ]))]);
        let report = apply_bundle(&dir, &remote).unwrap();
        assert!(report.changed);
        let merged = read_json_file(&dir.join("tuya_devices.json")).unwrap().unwrap();
        assert_eq!(device_key(&merged, "test-device-1"), "0123456789abcdef");
        assert_eq!(device_key(&merged, "test-device-2"), "bbbbbbbbbbbbbbbb");
        assert_eq!(text(&merged, "source"), "local-source");
        assert_eq!(text(&merged, "note"), "local-note");
        assert_eq!(text(&merged, "extra"), "kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_or_equal_timestamps_tie_break_and_repeat_is_idempotent() {
        let local_entry = playbook("tuya_local", "local text", None);
        let remote_entry = playbook("tuya_local", "remote text", None);
        let winner_is_remote = prefer_remote(&local_entry, &remote_entry);
        let winner_from_other_side = !prefer_remote(&remote_entry, &local_entry);
        assert_eq!(winner_is_remote, winner_from_other_side);

        let dir = scratch("idem");
        let local = playbook_doc(vec![playbook("tuya_local", "local text", Some(4)), playbook("samsung_tv", "kept", None)]);
        atomic_write(&dir.join("playbooks.json"), local.string().as_bytes()).unwrap();
        let remote = bundle_of(vec![("playbooks.json", playbook_doc(vec![
            playbook("tuya_local", "remote text", Some(4)),
            playbook("samsung_tv", "kept", None),
        ]))]);
        apply_bundle(&dir, &remote).unwrap();
        let once = std::fs::read(dir.join("playbooks.json")).unwrap();
        let second = apply_bundle(&dir, &remote).unwrap();
        assert!(!second.changed);
        assert_eq!(std::fs::read(dir.join("playbooks.json")).unwrap(), once);
        let merged = read_json_file(&dir.join("playbooks.json")).unwrap().unwrap();
        let chosen = entry_list(&merged, &["playbooks"]).unwrap().into_iter().find(|entry| text(entry, "name") == "tuya_local").unwrap();
        let expected = if winner_is_remote { "remote text" } else { "local text" };
        assert_eq!(text(&chosen, "description"), expected);
        assert!(names(&merged).contains(&"samsung_tv".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_entries_and_unknown_fields_stay_put() {
        let dir = scratch("same");
        let local = device_doc("shelf", "do-not-drop", vec![device("test-device-1", "Lamp", "0123456789abcdef", None)]);
        let bytes = local.string();
        atomic_write(&dir.join("tuya_devices.json"), bytes.as_bytes()).unwrap();
        let remote = bundle_of(vec![("tuya_devices.json", local.clone())]);
        let report = apply_bundle(&dir, &remote).unwrap();
        assert!(!report.changed);
        assert_eq!(std::fs::read(dir.join("tuya_devices.json")).unwrap(), bytes.as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_top_level_fields_are_kept_when_a_new_device_arrives() {
        let dir = scratch("fields");
        let local = device_doc("shelf", "do-not-drop", vec![device("test-device-1", "Lamp", "0123456789abcdef", Some(1))]);
        atomic_write(&dir.join("tuya_devices.json"), local.string().as_bytes()).unwrap();
        let mut remote_doc = device_doc("other", "other-note", vec![device("test-device-9", "Other", "abcdef0123456789", Some(2))]);
        put(&mut remote_doc, "origin", s("peer"));
        let report = apply_bundle(&dir, &bundle_of(vec![("tuya_devices.json", remote_doc)])).unwrap();
        assert!(report.changed);
        let merged = read_json_file(&dir.join("tuya_devices.json")).unwrap().unwrap();
        assert_eq!(text(&merged, "source"), "shelf");
        assert_eq!(text(&merged, "note"), "do-not-drop");
        assert_eq!(text(&merged, "extra"), "kept");
        assert_eq!(text(&merged, "origin"), "peer");
        assert_eq!(device_key(&merged, "test-device-1"), "0123456789abcdef");
        assert_eq!(device_key(&merged, "test-device-9"), "abcdef0123456789");
        let again = std::fs::read(dir.join("tuya_devices.json")).unwrap();
        assert!(!apply_bundle(&dir, &bundle_of(vec![("tuya_devices.json", read_json_file(&dir.join("tuya_devices.json")).unwrap().unwrap())])).unwrap().changed);
        assert_eq!(std::fs::read(dir.join("tuya_devices.json")).unwrap(), again);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_replaces_the_target_and_leaves_no_temp() {
        let dir = scratch("atomic");
        let path = dir.join("playbooks.json");
        atomic_write(&path, b"{\"playbooks\":[]}").unwrap();
        atomic_write(&path, b"{\"playbooks\":[{\"name\":\"tuya_local\"}]}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"playbooks\":[{\"name\":\"tuya_local\"}]}");
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).filter(|name| name.contains(".tmp")).collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_create_and_set_are_stored_and_not_echoed() {
        let dir = scratch("token");
        let created = random_token().unwrap();
        write_token(&dir, &created).unwrap();
        let stored = std::fs::read(token_path(&dir)).unwrap();
        assert_eq!(stored, created);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(token_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let encoded = super::super::network::b64(&created);
        let report = status_report(&dir, false, None, None).unwrap().string();
        assert!(!report.contains(&encoded));
        assert!(!report.contains("local_key"));
        assert!(read_token(&dir).unwrap().is_some());
        let replacement = [9u8; 32];
        write_token(&dir, &replacement).unwrap();
        assert_eq!(read_token(&dir).unwrap().unwrap(), replacement);
        assert!(decode_token("not-a-token").is_err());
        let listed = bundle_documents(&dir, false).unwrap();
        assert!(listed.iter().all(|(name, _)| name != TOKEN_FILE));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_allowlist_skips_unlisted_files() {
        let dir = scratch("allow");
        atomic_write(&dir.join("playbooks.json"), playbook_doc(vec![playbook("tuya_local", "Synthetic", None)]).string().as_bytes()).unwrap();
        atomic_write(&dir.join("notes.txt"), b"not synced").unwrap();
        std::fs::create_dir_all(dir.join("peers")).unwrap();
        std::fs::write(dir.join("peers").join("pin"), b"123456").unwrap();
        write_token(&dir, &[4u8; 32]).unwrap();
        let files = bundle_documents(&dir, false).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "playbooks.json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_addresses_are_refused_and_private_ones_are_accepted() {
        assert!(acceptable_address("8.8.8.8").is_err());
        assert!(acceptable_address("1.2.3.4").is_err());
        assert!(acceptable_address("0.0.0.0").is_err());
        assert!(acceptable_address("100.128.0.1").is_err());
        assert!(acceptable_address("255.255.255.255").is_err());
        assert_eq!(acceptable_address("127.0.0.1").unwrap(), Ipv4Addr::new(127, 0, 0, 1));
        assert!(acceptable_address("192.168.1.20").is_ok());
        assert!(acceptable_address("10.1.2.3").is_ok());
        assert!(acceptable_address("100.64.0.1").is_ok());
        assert!(acceptable_address("100.127.255.1").is_ok());
        assert!(parse_peer_url("http://8.8.8.8:9/rllm/peer-sync/v1").is_err());
        assert!(parse_peer_url("https://127.0.0.1:9/rllm/peer-sync/v1").is_err());
        assert!(parse_peer_url("http://127.0.0.1:9/rllm/peer-sync/v1?token=secret").is_err());
    }

    #[test]
    fn android_learned_dir_uses_the_files_directory() {
        let files = PathBuf::from(r"C:\app\files");
        let android = LearnedInputs {
            override_dir: None,
            rllm_data_dir: None,
            files_dir: Some(files.clone()),
            local_app_data: Some(PathBuf::from(r"C:\Users\app\AppData\Local")),
            xdg: None,
            home: None,
            android: true,
        };
        let dir = resolve_learned_dir(&android).unwrap();
        assert_eq!(dir, files.join("rllm").join("learned"));
        assert_ne!(dir, PathBuf::from(".").join("learned"));
        let missing = LearnedInputs { files_dir: None, ..android.clone() };
        assert!(resolve_learned_dir(&missing).is_err());
        // RLLM_DATA_DIR absolute moves learned under the unified root even on Android.
        let unified = LearnedInputs {
            rllm_data_dir: Some(PathBuf::from("/data/user/0/com.local.client/files")),
            ..android.clone()
        };
        assert_eq!(
            resolve_learned_dir(&unified).unwrap(),
            PathBuf::from("/data/user/0/com.local.client/files").join("learned")
        );
        let desktop = LearnedInputs {
            override_dir: None,
            rllm_data_dir: None,
            files_dir: None,
            local_app_data: Some(PathBuf::from(r"C:\Users\app\AppData\Local")),
            xdg: Some(PathBuf::from(r"D:\xdg")),
            home: Some(PathBuf::from(r"C:\Users\app")),
            android: false,
        };
        assert_eq!(
            resolve_learned_dir(&desktop).unwrap(),
            PathBuf::from(r"C:\Users\app\AppData\Local").join("rllm").join("learned")
        );
        // Relative RLLM_LEARNED_DIR must not become a CWD store.
        let relative_override = LearnedInputs {
            override_dir: Some(PathBuf::from("./learned")),
            rllm_data_dir: Some(PathBuf::from("/var/rllm")),
            files_dir: None,
            local_app_data: None,
            xdg: None,
            home: Some(PathBuf::from("/home/someone")),
            android: false,
        };
        assert!(resolve_learned_dir(&relative_override).is_err());
        // Absolute RLLM_DATA_DIR without override → <data_root>/learned.
        let data_dir_only = LearnedInputs {
            override_dir: None,
            rllm_data_dir: Some(PathBuf::from("/var/rllm")),
            files_dir: None,
            local_app_data: Some(PathBuf::from(r"C:\Users\app\AppData\Local")),
            xdg: Some(PathBuf::from("/var/xdg")),
            home: Some(PathBuf::from("/home/someone")),
            android: false,
        };
        assert_eq!(
            resolve_learned_dir(&data_dir_only).unwrap(),
            PathBuf::from("/var/rllm").join("learned")
        );
    }

    #[test]
    fn old_playbook_file_without_updated_still_merges() {
        let dir = scratch("old");
        let raw = r#"{"playbooks":[{"name":"tuya_local","description":"Already installed"}]}"#;
        std::fs::write(dir.join("playbooks.json"), raw).unwrap();
        let loaded = super::super::learned_tools::load_playbooks(&dir.join("playbooks.json"));
        assert_eq!(loaded, vec![("tuya_local".to_string(), "Already installed".to_string())]);
        let remote = bundle_of(vec![("playbooks.json", playbook_doc(vec![playbook("samsung_tv", "TV", Some(1))]))]);
        apply_bundle(&dir, &remote).unwrap();
        let names = super::super::learned_tools::load_playbooks(&dir.join("playbooks.json"));
        assert!(names.iter().any(|(name, description)| name == "tuya_local" && description == "Already installed"));
        assert!(names.iter().any(|(name, _)| name == "samsung_tv"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_two_peers_roundtrip_and_bad_tokens_change_nothing() {
        let token = [7u8; 32];
        let token_b64 = super::super::network::b64(&token);
        let wrong = super::super::network::b64(&[8u8; 32]);
        let peer_a = scratch("peer-a");
        let peer_b = scratch("peer-b");
        let playbooks = playbook_doc(vec![playbook("tuya_local", "Synthetic playbook for sync tests.", None)]);
        let devices = device_doc("synthetic", "sync test", vec![device("test-device-1", "Test Lamp", "0123456789abcdef", Some(3))]);
        atomic_write(&peer_a.join("playbooks.json"), playbooks.string().as_bytes()).unwrap();
        atomic_write(&peer_a.join("tuya_devices.json"), devices.string().as_bytes()).unwrap();
        write_token(&peer_a, &token).unwrap();
        let local_playbooks = playbook_doc(vec![playbook("samsung_tv", "Local TV playbook", Some(9))]);
        atomic_write(&peer_b.join("playbooks.json"), local_playbooks.string().as_bytes()).unwrap();
        let before = std::fs::read(peer_b.join("playbooks.json")).unwrap();

        let listener = listen(&peer_a, "127.0.0.1", 0).unwrap();
        let url = format!("http://127.0.0.1:{}{PATH}", listener.port());

        let (status, body) = exchange(Ipv4Addr::LOCALHOST, listener.port(), None).unwrap();
        assert_eq!(status, 401);
        assert!(body.is_empty());
        assert_eq!(std::fs::read(peer_b.join("playbooks.json")).unwrap(), before);
        assert!(!peer_b.join("tuya_devices.json").exists());

        let (status, body) = exchange(Ipv4Addr::LOCALHOST, listener.port(), Some(&wrong)).unwrap();
        assert_eq!(status, 401);
        assert!(body.is_empty());
        assert!(!body.windows(16).any(|window| window == b"0123456789abcdef"));
        assert_eq!(std::fs::read(peer_b.join("playbooks.json")).unwrap(), before);

        let missing = pull_url(&peer_b, &url, &wrong);
        assert!(missing.is_err());
        assert!(!missing.unwrap_err().contains(&token_b64));
        assert_eq!(std::fs::read(peer_b.join("playbooks.json")).unwrap(), before);
        assert!(!peer_b.join("tuya_devices.json").exists());

        let (status, body) = exchange(Ipv4Addr::LOCALHOST, listener.port(), Some(&token_b64)).unwrap();
        assert_eq!(status, 200);
        assert!(!body.windows(16).any(|window| window == b"0123456789abcdef"));
        assert!(!body.windows(token.len()).any(|window| window == token));

        let first = pull_url(&peer_b, &url, &token_b64).unwrap();
        assert!(first.changed);
        let merged_playbooks = read_json_file(&peer_b.join("playbooks.json")).unwrap().unwrap();
        let merged_devices = read_json_file(&peer_b.join("tuya_devices.json")).unwrap().unwrap();
        assert!(names(&merged_playbooks).contains(&"tuya_local".to_string()));
        assert!(names(&merged_playbooks).contains(&"samsung_tv".to_string()));
        assert_eq!(device_key(&merged_devices, "test-device-1"), "0123456789abcdef");
        assert_eq!(text(&merged_devices, "source"), "synthetic");
        let snapshot = (
            std::fs::read(peer_b.join("playbooks.json")).unwrap(),
            std::fs::read(peer_b.join("tuya_devices.json")).unwrap(),
        );
        let second = pull_url(&peer_b, &url, &token_b64).unwrap();
        assert!(!second.changed);
        assert_eq!(std::fs::read(peer_b.join("playbooks.json")).unwrap(), snapshot.0);
        assert_eq!(std::fs::read(peer_b.join("tuya_devices.json")).unwrap(), snapshot.1);
        drop(listener);
        let _ = std::fs::remove_dir_all(&peer_a);
        let _ = std::fs::remove_dir_all(&peer_b);
    }

    #[test]
    fn catalog_and_tool_gate_include_peer_sync() {
        for name in ["peer_sync_status", "peer_sync_token", "peer_sync_serve", "peer_sync_export", "peer_sync_stop", "peer_sync_pull"] {
            assert!(super::super::rea_owned::TOOLS.iter().any(|(tool, description)| *tool == name && !description.is_empty()));
            let schema = tool_schema(name).unwrap();
            assert_eq!(get(&schema, "type"), &Str("object".into()));
            let definition = super::super::rea_owned::definitions().into_iter().find(|tool| text(tool, "name") == name).unwrap();
            assert!(!text(&definition, "description").is_empty());
            assert!(get(&definition, "inputSchema") != &Null);
        }
    }
}
