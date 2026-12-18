//! Optional peer sync of learned playbooks, saved local-device registries,
//! device-tool blueprints/source, and custom skill_library entries.
//!
//! Sync is never required for normal operation. A peer serves only on a loopback,
//! private LAN, or Tailscale address, and only to a caller that presents the shared
//! token. The bundle body is sealed with that token through `state_crypto::seal`
//! before it is written to the socket or to an export file, so a plain HTTP hop
//! does not carry device local keys in cleartext.
//!
//! Transport (G6/G7):
//! - `https://` peers are supported (IPv4 or Tailscale `*.ts.net` names). The
//!   pull path uses the in-process pure-Rust TLS client (`crate::tls_client`)
//!   with normal certificate verification (no trust-all).
//! - Plain `http://` with a bearer token is allowed only to loopback
//!   (`127.0.0.0/8`). Remote / private / Tailscale peers require `https://`.
//! - Serving: plain HTTP may bind only on loopback. When
//!   `RLLM_PEER_SYNC_TLS_CERT` and `RLLM_PEER_SYNC_TLS_KEY` are both set to a
//!   usable PEM certificate chain and EC P-256 private key, `listen()` terminates
//!   TLS 1.2 in-process (loopback or private/Tailscale) and reports transport
//!   `sealed-https`. When those env vars are unset, plain HTTP stays loopback-only
//!   (use Tailscale HTTPS termination to that loopback port for remote exposure).
//!   Setting only one env var, or unreadable/invalid PEM, is a hard error.
//!
//! Hard boundary: sealed-slot ciphertext, `slot-seal.key`, peer sync tokens,
//! provider API keys, and raw unredacted captures are never read, exported, or
//! activated from a peer bundle. Receiving nodes re-run RLLM-G2 install checks
//! before activating a synced device tool.
use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::{get, text};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PATH: &str = "/rllm/peer-sync/v1";
const DEFAULT_PORT: u16 = 38472;
const TOKEN_FILE: &str = "peer_sync_token";
const STATE_FILE: &str = "peer_sync_state.json";
const MAX_BUNDLE: usize = 8 * 1024 * 1024;
const MAX_DEVICE_TOOLS: usize = 64;
const MAX_SYNC_SKILLS: usize = 64;
/// PEM certificate path for optional HTTPS serving (e.g. `tailscale cert` output).
const TLS_CERT_ENV: &str = "RLLM_PEER_SYNC_TLS_CERT";
/// PEM private-key path paired with [`TLS_CERT_ENV`].
const TLS_KEY_ENV: &str = "RLLM_PEER_SYNC_TLS_KEY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerScheme {
    Http,
    Https,
}

impl PeerScheme {
    fn as_str(self) -> &'static str {
        match self {
            PeerScheme::Http => "http",
            PeerScheme::Https => "https",
        }
    }
}

struct PeerTarget {
    scheme: PeerScheme,
    /// Host for TLS SNI / Host header (IP literal or DNS name).
    host: String,
    ip: Ipv4Addr,
    port: u16,
}

/// Registry files that sync. Anything else in the learned directory, including
/// the token file and ADB pairing material, stays on the device.
const ALLOWED_FILES: &[&str] = &[
    "playbooks.json",
    "tuya_devices.json",
    "samsung_tv_devices.json",
    "samsung_tv_pairing.json",
];

/// Path and filename fragments that must never appear in a sync entry name,
/// tool id, skill name, or synced file path. Matched case-insensitively as
/// substrings. Content is checked separately: real sealed-slot secrets and
/// references to these secret paths, not words like "authorization" or "bearer".
const SECRET_NAME_DENY: &[&str] = &[
    "slot-seal.key",
    "sealed-slots",
    "slots.json",
    "peer_sync_token",
];

/// Path/filename references that must never appear inside synced content.
const SECRET_CONTENT_PATH_DENY: &[&str] = &[
    "slot-seal.key",
    "sealed-slots/",
    "sealed-slots\\",
    "peer_sync_token",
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

/// Map a peer sync directory (usually the learned dir) to the data root that
/// holds `device-tools/`, `skill-library/`, and `sealed-slots/`.
///
/// Convention: `<data_root>/learned` for the registry files and token. A bare
/// directory that already contains `device-tools` or `skill-library` is treated
/// as the data root itself. The default learned directory resolves through
/// `data_root::data_root`. Tests point each peer at its own tree by
/// using that `<data_root>/learned` layout.
fn sync_data_root(dir: &Path) -> PathBuf {
    if dir.file_name().and_then(|name| name.to_str()) == Some("learned") {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    if dir.join("device-tools").is_dir() || dir.join("skill-library").is_dir() {
        return dir.to_path_buf();
    }
    if let Ok(default_learned) = learned_dir() {
        if default_learned == dir {
            if let Ok(root) = crate::data_root::data_root() {
                return root;
            }
        }
    }
    dir.to_path_buf()
}

fn denied_secret_name(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    SECRET_NAME_DENY.iter().any(|needle| lower.contains(needle))
}

fn content_references_secret_path(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    SECRET_CONTENT_PATH_DENY.iter().any(|needle| lower.contains(needle))
}

fn contains_private_key_block(payload: &str) -> bool {
    let upper = payload.to_ascii_uppercase();
    upper.contains("BEGIN PRIVATE KEY")
        || upper.contains("BEGIN RSA PRIVATE KEY")
        || upper.contains("BEGIN EC PRIVATE KEY")
        || upper.contains("BEGIN OPENSSH PRIVATE KEY")
}

fn refuse_secret_text(data_root: &Path, label: &str, payload: &str) -> Result<()> {
    if denied_secret_name(label) {
        return Err(format!("Peer sync refuses secret path {label}"));
    }
    if content_references_secret_path(payload) {
        return Err(format!("Peer sync refuses secret path reference in {label}"));
    }
    if contains_private_key_block(payload) {
        return Err(format!("Peer sync refuses private key material in {label}"));
    }
    if crate::application::sealed_slot::contains_any_secret_for_root(data_root, payload) {
        return Err(format!("Peer sync refuses sealed-slot secret material in {label}"));
    }
    Ok(())
}

fn refuse_traversal(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('\0')
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || Path::new(name).is_absolute()
    {
        return Err("Peer sync entry name is not usable".into());
    }
    if denied_secret_name(name) {
        return Err(format!("Peer sync refuses secret path {name}"));
    }
    Ok(())
}

/// Refuse export when a synced tree accidentally contains a denylisted filename.
/// Never opens `sealed-slots/`.
fn refuse_denied_files_in_tree(root: &Path, label: &str) -> Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("Could not read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Could not read {}: {e}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("sealed-slots") {
                continue;
            }
            if denied_secret_name(&name) {
                return Err(format!(
                    "Peer sync refuses secret file {} under {label}",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or(&name)
                ));
            }
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn read_limited_text(path: &Path, limit: usize) -> Result<Option<String>> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{} is too large to sync", path.display()));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not utf-8", path.display()))?;
    Ok(Some(text))
}

fn device_tools_root(data_root: &Path) -> PathBuf {
    data_root.join("device-tools")
}

fn load_device_registry(data_root: &Path) -> Json {
    let path = device_tools_root(data_root).join("registry.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return obj(vec![("tools", Arr(vec![]))]);
    };
    match parse(&raw) {
        Ok(value @ Obj(_)) => value,
        _ => obj(vec![("tools", Arr(vec![]))]),
    }
}

fn registry_tool_rows(doc: &Json) -> Vec<Json> {
    match get(doc, "tools") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    }
}

fn tool_enabled(row: &Json) -> bool {
    !(get(row, "enabled") == &Bool(false) || text(row, "enabled") == "false")
}

fn active_tool_binary(data_root: &Path, tool_id: &str, active: &str) -> PathBuf {
    let name = if cfg!(windows) { "tool.exe" } else { "tool" };
    device_tools_root(data_root).join(tool_id).join(active).join(name)
}

fn collect_device_tools(data_root: &Path, budget: &mut usize) -> Result<Vec<Json>> {
    // Never open sealed-slots, slot-seal.key, or the peer sync token from here.
    let registry = load_device_registry(data_root);
    refuse_secret_text(data_root, "device-tools/registry.json", &registry.string())?;
    let mut out = Vec::new();
    for row in registry_tool_rows(&registry) {
        if out.len() >= MAX_DEVICE_TOOLS {
            return Err("Peer sync device tool list is too large".into());
        }
        if !tool_enabled(&row) {
            continue;
        }
        let tool_id = text(&row, "tool_id").to_string();
        if tool_id.starts_with('.') {
            continue;
        }
        refuse_traversal(&tool_id)?;
        crate::device_tools::accept_tool_id(&tool_id)?;
        let root = device_tools_root(data_root).join(&tool_id);
        if !root.is_dir() {
            continue;
        }
        refuse_denied_files_in_tree(&root, &format!("device-tools/{tool_id}"))?;
        let blueprint = read_limited_text(&root.join("blueprint.json"), MAX_BUNDLE)?
            .ok_or_else(|| format!("device tool {tool_id} is missing blueprint.json"))?;
        let usage = read_limited_text(&root.join("usage_recipe.md"), MAX_BUNDLE)?
            .ok_or_else(|| format!("device tool {tool_id} is missing usage_recipe.md"))?;
        let tool_rs = read_limited_text(&root.join("tool.rs"), MAX_BUNDLE)?.unwrap_or_default();
        refuse_secret_text(data_root, &format!("device-tools/{tool_id}/blueprint.json"), &blueprint)?;
        refuse_secret_text(data_root, &format!("device-tools/{tool_id}/usage_recipe.md"), &usage)?;
        if !tool_rs.is_empty() {
            refuse_secret_text(data_root, &format!("device-tools/{tool_id}/tool.rs"), &tool_rs)?;
        }
        let sha = text(&row, "sha256").to_string();
        let target_triple = text(&row, "target_triple").to_string();
        if sha.is_empty() || target_triple.is_empty() {
            return Err(format!("device tool {tool_id} registry row is incomplete"));
        }
        refuse_secret_text(data_root, &format!("device-tools/{tool_id}/registry"), &row.string())?;

        let active = {
            let value = text(&row, "active");
            if value == "candidate" || value == "lkg" {
                value
            } else if active_tool_binary(data_root, &tool_id, "lkg").is_file() {
                "lkg".into()
            } else {
                "candidate".into()
            }
        };
        let mut entry = obj(vec![
            ("tool_id", s(&tool_id)),
            ("blueprint", s(&blueprint)),
            ("usage_recipe", s(&usage)),
            ("tool_rs", s(&tool_rs)),
            ("sha256", s(&sha)),
            ("target_triple", s(&target_triple)),
            ("active", s(&active)),
        ]);
        // Export manifest required_secret_slots / commands at top level so the
        // peer install path does not depend on them living only inside blueprint.
        let manifest_path = device_tools_root(data_root)
            .join(&tool_id)
            .join(&active)
            .join("manifest.json");
        if let Ok(Some(manifest_text)) = read_limited_text(&manifest_path, MAX_BUNDLE) {
            if let Ok(manifest) = parse(&manifest_text) {
                if get(&manifest, "required_secret_slots") != &Null {
                    put(
                        &mut entry,
                        "required_secret_slots",
                        get(&manifest, "required_secret_slots").clone(),
                    );
                }
                if get(&manifest, "commands") != &Null {
                    put(&mut entry, "commands", get(&manifest, "commands").clone());
                }
            }
        }
        // Export BOTH tool.rs (when present) and the active prebuilt binary so
        // Android peers without rustc can install. Oversized binaries are never
        // truncated: keep source-only when it fits, else error.
        let binary_path = active_tool_binary(data_root, &tool_id, &active);
        if binary_path.is_file() {
            let bytes = std::fs::read(&binary_path)
                .map_err(|e| format!("Could not read {}: {e}", binary_path.display()))?;
            let encoded = crate::network::b64(&bytes);
            let binary_sha = crate::self_build::sha256(&bytes);
            let mut with_binary = entry.clone();
            put(&mut with_binary, "binary_b64", s(&encoded));
            put(&mut with_binary, "binary_sha256", s(&binary_sha));
            put(&mut with_binary, "binary_target_triple", s(&target_triple));
            if with_binary.string().len() <= *budget {
                entry = with_binary;
            } else if tool_rs.is_empty() {
                return Err(format!(
                    "device tool {tool_id} binary is too large to sync and tool.rs is absent"
                ));
            }
            // else: keep source-only entry that already fits the budget check below
        }
        let entry_len = entry.string().len();
        if entry_len > *budget {
            return Err(format!("device tool {tool_id} is too large to sync"));
        }
        *budget -= entry_len;
        out.push(entry);
    }
    Ok(out)
}

fn collect_skills(data_root: &Path, budget: &mut usize) -> Result<(Vec<Json>, Vec<Json>)> {
    refuse_denied_files_in_tree(&data_root.join("skill-library"), "skill-library")?;
    let (skills, revisions) = crate::application::skill_library::load_persisted_skills(data_root)?;
    if skills.len() > MAX_SYNC_SKILLS {
        return Err("Peer sync skill list is too large".into());
    }
    for skill in &skills {
        let name = text(skill, "name");
        refuse_traversal(&name)?;
        refuse_secret_text(data_root, &format!("skill:{name}"), &skill.string())?;
    }
    for revision in &revisions {
        let name = text(revision, "name");
        if !name.is_empty() {
            refuse_traversal(&name)?;
        }
        refuse_secret_text(data_root, "skill_revision", &revision.string())?;
    }
    let encoded = obj(vec![
        ("skills", Arr(skills.clone())),
        ("skill_revisions", Arr(revisions.clone())),
    ])
    .string()
    .len();
    if encoded > *budget {
        return Err("Peer sync skills are too large to sync".into());
    }
    *budget -= encoded;
    Ok((skills, revisions))
}

fn build_bundle(dir: &Path, external_registry: bool) -> Result<Json> {
    let files = bundle_documents(dir, external_registry)?;
    let data_root = sync_data_root(dir);
    for (name, document) in &files {
        refuse_secret_text(&data_root, name, &document.string())?;
    }
    let mut budget = MAX_BUNDLE.saturating_sub(bundle_json(&files).string().len().saturating_add(256));
    let device_tools = collect_device_tools(&data_root, &mut budget)?;
    let (skills, skill_revisions) = collect_skills(&data_root, &mut budget)?;
    Ok(obj(vec![
        ("version", Num("1".into())),
        (
            "files",
            Arr(files
                .iter()
                .map(|(name, document)| obj(vec![("name", s(name)), ("document", document.clone())]))
                .collect()),
        ),
        ("device_tools", Arr(device_tools)),
        ("skills", Arr(skills)),
        ("skill_revisions", Arr(skill_revisions)),
    ]))
}

fn parse_device_tools(bundle: &Json) -> Result<Vec<Json>> {
    match get(bundle, "device_tools") {
        Null => Ok(Vec::new()),
        Arr(rows) => {
            if rows.len() > MAX_DEVICE_TOOLS {
                return Err("Peer sync bundle has too many device tools".into());
            }
            Ok(rows.clone())
        }
        _ => Err("Peer sync bundle device_tools must be an array".into()),
    }
}

fn parse_skills(bundle: &Json) -> Result<(Vec<Json>, Vec<Json>)> {
    let skills = match get(bundle, "skills") {
        Null => Vec::new(),
        Arr(rows) => {
            if rows.len() > MAX_SYNC_SKILLS {
                return Err("Peer sync bundle has too many skills".into());
            }
            rows.clone()
        }
        _ => return Err("Peer sync bundle skills must be an array".into()),
    };
    let revisions = match get(bundle, "skill_revisions") {
        Null => Vec::new(),
        Arr(rows) => rows.clone(),
        _ => return Err("Peer sync bundle skill_revisions must be an array".into()),
    };
    Ok((skills, revisions))
}

fn device_tool_already_synced(data_root: &Path, entry: &Json) -> Result<bool> {
    let tool_id = text(entry, "tool_id");
    let want_sha = text(entry, "sha256").trim().to_ascii_lowercase();
    if want_sha.is_empty() {
        return Ok(false);
    }
    let registry = load_device_registry(data_root);
    let Some(row) = registry_tool_rows(&registry)
        .into_iter()
        .find(|row| text(row, "tool_id") == tool_id)
    else {
        return Ok(false);
    };
    let have_sha = text(&row, "sha256").trim().to_ascii_lowercase();
    if have_sha != want_sha {
        return Ok(false);
    }
    // Same source: on-disk tool.rs must match the synced entry (both empty for
    // prebuilt-only tools).
    let want_rs = text(entry, "tool_rs");
    let local_rs = read_limited_text(
        &device_tools_root(data_root).join(tool_id).join("tool.rs"),
        MAX_BUNDLE,
    )?
    .unwrap_or_default();
    Ok(local_rs == want_rs)
}

fn install_synced_device_tool(data_root: &Path, entry: &Json) -> Result<()> {
    let tool_id = text(entry, "tool_id").to_string();
    refuse_traversal(&tool_id)?;
    crate::device_tools::accept_tool_id(&tool_id)?;
    let blueprint = text(entry, "blueprint").to_string();
    let usage = text(entry, "usage_recipe").to_string();
    let tool_rs = text(entry, "tool_rs").to_string();
    let sha = text(entry, "sha256").to_string();
    let target_triple = text(entry, "target_triple").to_string();
    let binary_b64 = text(entry, "binary_b64").to_string();
    let binary_sha = text(entry, "binary_sha256").to_string();
    if blueprint.is_empty() || usage.is_empty() || sha.is_empty() || target_triple.is_empty() {
        return Err(format!("device tool {tool_id} sync entry is incomplete"));
    }
    refuse_secret_text(data_root, &format!("device-tools/{tool_id}/blueprint.json"), &blueprint)?;
    refuse_secret_text(data_root, &format!("device-tools/{tool_id}/usage_recipe.md"), &usage)?;
    if !tool_rs.is_empty() {
        refuse_secret_text(data_root, &format!("device-tools/{tool_id}/tool.rs"), &tool_rs)?;
    }
    if denied_secret_name(&binary_b64) {
        return Err(format!("device tool {tool_id} binary payload is refused"));
    }
    if !binary_b64.is_empty() && !binary_sha.is_empty() {
        let bytes = crate::network::unbase64(&binary_b64)
            .map_err(|_| format!("device tool {tool_id} binary_b64 is not valid base64"))?;
        let got = crate::self_build::sha256(&bytes);
        let expect = binary_sha.trim().to_ascii_lowercase();
        if expect.len() != 64 || !expect.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("device tool {tool_id} binary_sha256 is not a 64-character hex digest"));
        }
        if got != expect {
            return Err(format!(
                "device tool {tool_id} binary_sha256 mismatch: expected {expect}, got {got}"
            ));
        }
    }
    let verified_prebuilt = !binary_b64.is_empty() && !binary_sha.is_empty();
    // When rustc is unavailable, prefer the verified prebuilt even if tool_rs is
    // present (Android peers). Keep normal compile path when rustc works.
    let prefer_prebuilt = verified_prebuilt && !tool_rs.is_empty() && !rustc_runnable();
    let install_triple = {
        let binary_triple = text(entry, "binary_target_triple").to_string();
        if prefer_prebuilt && !binary_triple.is_empty() {
            binary_triple
        } else {
            target_triple.clone()
        }
    };
    let mut args = obj(vec![
        ("action", s("install")),
        ("tool_id", s(&tool_id)),
        ("blueprint", s(&blueprint)),
        ("usage_recipe", s(&usage)),
        ("target_triple", s(&install_triple)),
        ("data_root", s(&data_root.to_string_lossy())),
    ]);
    if !tool_rs.is_empty() {
        // sha256 always attests tool_rs when source is present. When a verified
        // prebuilt is also present (foreign target or rustc unavailable), pass
        // it through so device_tools::install_for_root SHA-256-checks the bytes.
        put(&mut args, "sha256", s(&sha));
        put(&mut args, "tool_rs", s(&tool_rs));
        if verified_prebuilt {
            put(&mut args, "prebuilt_b64", s(&binary_b64));
            put(&mut args, "binary_sha256", s(&binary_sha));
        }
    } else if verified_prebuilt {
        put(&mut args, "sha256", s(&binary_sha));
        put(&mut args, "prebuilt_b64", s(&binary_b64));
    } else {
        return Err(format!("device tool {tool_id} sync entry has no source or binary"));
    }
    if get(entry, "required_secret_slots") != &Null {
        put(
            &mut args,
            "required_secret_slots",
            get(entry, "required_secret_slots").clone(),
        );
    }
    if get(entry, "commands") != &Null {
        put(&mut args, "commands", get(entry, "commands").clone());
    }
    crate::device_tools::install_for_root(data_root, &args).map(|_| ())?;
    Ok(())
}

fn rustc_runnable() -> bool {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn apply_device_tools(data_root: &Path, bundle: &Json) -> Result<Vec<String>> {
    let tools = parse_device_tools(bundle)?;
    let mut applied = Vec::new();
    for entry in tools {
        let tool_id = text(&entry, "tool_id").to_string();
        if device_tool_already_synced(data_root, &entry).map_err(|error| {
            format!("Refused device tool {tool_id}: {error}")
        })? {
            continue;
        }
        install_synced_device_tool(data_root, &entry).map_err(|error| {
            format!("Refused device tool {tool_id}: {error}")
        })?;
        applied.push(format!("device-tools/{tool_id}"));
    }
    Ok(applied)
}

fn apply_skills(data_root: &Path, bundle: &Json) -> Result<Vec<String>> {
    let (skills, revisions) = parse_skills(bundle)?;
    if skills.is_empty() && revisions.is_empty() {
        return Ok(Vec::new());
    }
    for skill in &skills {
        let name = text(skill, "name");
        refuse_traversal(&name)?;
        refuse_secret_text(data_root, &format!("skill:{name}"), &skill.string())?;
    }
    for revision in &revisions {
        refuse_secret_text(data_root, "skill_revision", &revision.string())?;
    }
    let changed = crate::application::skill_library::merge_persisted_skills(data_root, &skills, &revisions)?;
    if changed {
        Ok(vec!["skills".into()])
    } else {
        Ok(Vec::new())
    }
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
    // Old version-1 peers send only `files`. Missing device_tools/skills arrays
    // are treated as empty so those bundles still import.
    let remote = bundle_files(bundle)?;
    let mut planned = Vec::new();
    for (name, document) in &remote {
        refuse_traversal(name)?;
        refuse_secret_text(&sync_data_root(dir), name, &document.string())?;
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
    let data_root = sync_data_root(dir);
    let mut files: Vec<String> = planned.iter().map(|(name, _, _, _)| name.clone()).collect();
    let mut changed = planned.iter().any(|(_, _, _, changed)| *changed);
    if planned.iter().any(|(_, _, _, changed)| *changed) {
        for (name, path, text, file_changed) in &planned {
            if *file_changed {
                atomic_write(path, text.as_bytes())?;
                if name == "tuya_devices.json" {
                    mirror_tuya(dir, text.as_bytes())?;
                }
            }
        }
    }
    let tool_files = apply_device_tools(&data_root, bundle)?;
    if !tool_files.is_empty() {
        changed = true;
        files.extend(tool_files);
    }
    let skill_files = apply_skills(&data_root, bundle)?;
    if !skill_files.is_empty() {
        changed = true;
        files.extend(skill_files);
    }
    if changed {
        write_last_sync(dir, now_secs())?;
    }
    Ok(MergeReport { changed, files })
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
    let bundle = build_bundle(dir, external_registry)?;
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

fn is_tailscale_dns_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    if host.len() < 8 || host.len() > 253 || !host.ends_with(".ts.net") {
        return false;
    }
    host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.contains("..")
        && !host.starts_with('.')
        && !host.starts_with('-')
}

fn resolve_peer_host(host: &str) -> Result<(String, Ipv4Addr)> {
    let host = host.trim();
    if host.is_empty() || host.contains('/') || host.contains('\\') || host.contains('@') {
        return Err("Peer sync URL host is not usable".into());
    }
    if let Ok(ip) = acceptable_address(host) {
        return Ok((host.to_string(), ip));
    }
    if !is_tailscale_dns_host(host) {
        return Err("Peer sync URL must use a loopback, private LAN, Tailscale IPv4, or *.ts.net name".into());
    }
    let addrs = (host, 0u16)
        .to_socket_addrs()
        .map_err(|_| "Peer sync URL host could not be resolved")?;
    let mut chosen = None;
    for addr in addrs {
        let SocketAddr::V4(v4) = addr else {
            return Err("Peer sync URL resolved to a non-IPv4 address".into());
        };
        let ip = *v4.ip();
        acceptable_address(&ip.to_string()).map_err(|_| {
            "Peer sync URL resolved to a public address; only loopback, private LAN, or Tailscale CGNAT is allowed"
        })?;
        if chosen.is_none() {
            chosen = Some(ip);
        }
    }
    let ip = chosen.ok_or("Peer sync URL host could not be resolved")?;
    Ok((host.to_string(), ip))
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_headers<R: Read>(stream: &mut R, limit: usize) -> Result<String> {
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

fn write_response<W: Write>(stream: &mut W, status: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_client_io<S: Read + Write>(mut stream: S, dir: &Path, plain_non_loopback: bool) {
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
    // G6: never serve bearer-authenticated requests in cleartext off loopback.
    if plain_non_loopback {
        write_response(&mut stream, "403 Forbidden", b"");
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

fn handle_client(mut stream: TcpStream, dir: &Path, plain_non_loopback: bool) {
    // Bundles can include prebuilt binaries; allow enough time under load.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    handle_client_io(&mut stream, dir, plain_non_loopback);
}

fn tls_env_paths() -> Result<Option<(PathBuf, PathBuf)>> {
    let cert = std::env::var(TLS_CERT_ENV).ok().filter(|v| !v.is_empty());
    let key = std::env::var(TLS_KEY_ENV).ok().filter(|v| !v.is_empty());
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(format!(
            "Peer sync {TLS_CERT_ENV} is set but {TLS_KEY_ENV} is missing"
        )),
        (None, Some(_)) => Err(format!(
            "Peer sync {TLS_KEY_ENV} is set but {TLS_CERT_ENV} is missing"
        )),
        (Some(cert), Some(key)) => Ok(Some((PathBuf::from(cert), PathBuf::from(key)))),
    }
}

pub struct Listener {
    stop: std::sync::Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    address: String,
    port: u16,
    /// `sealed-http` (loopback plain) or `sealed-http-behind-tls-terminator`
    /// when non-loopback would need external HTTPS termination.
    transport: String,
    exposure: String,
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
    let tls_paths = tls_env_paths()?;
    let tls_identity = if let Some((cert, key)) = &tls_paths {
        if !cert.is_file() {
            return Err(format!(
                "Peer sync TLS certificate from {TLS_CERT_ENV} was not readable"
            ));
        }
        if !key.is_file() {
            return Err(format!(
                "Peer sync TLS private key from {TLS_KEY_ENV} was not readable"
            ));
        }
        Some(
            crate::tls_client::load_server_identity_files(cert, key).map_err(|error| {
                format!(
                    "Peer sync TLS material from {TLS_CERT_ENV}/{TLS_KEY_ENV} is invalid: {error}"
                )
            })?,
        )
    } else {
        None
    };
    // G6: refuse cleartext bearer serving on non-loopback. With valid PEM TLS
    // material, terminate TLS 1.2 in-process on loopback or private/Tailscale.
    if !ip.is_loopback() && tls_identity.is_none() {
        return Err(
            "Peer sync refuses plain HTTP on a non-loopback address (bearer must not cross the network in cleartext). Bind 127.0.0.1 and expose via HTTPS termination (e.g. tailscale serve), or set RLLM_PEER_SYNC_TLS_CERT and RLLM_PEER_SYNC_TLS_KEY for in-process TLS"
                .into(),
        );
    }
    let listener = TcpListener::bind(SocketAddr::from((ip, port))).map_err(|_| "Peer sync could not listen on that address")?;
    listener.set_nonblocking(true).map_err(|_| "Peer sync could not listen on that address")?;
    let bound = listener.local_addr().map_err(|_| "Peer sync could not listen on that address")?;
    let port = bound.port();
    let dir = dir.to_path_buf();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let identity = tls_identity.clone();
    let thread = std::thread::Builder::new()
        .name("rllm-peer-sync".into())
        .spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(ref identity) = identity {
                            match crate::tls_client::accept_server(stream, identity) {
                                Ok(mut conn) => {
                                    conn.set_read_timeout(Some(Duration::from_secs(30)));
                                    handle_client_io(&mut conn, &dir, false);
                                }
                                Err(_) => {}
                            }
                        } else {
                            handle_client(stream, &dir, false);
                        }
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
    let (transport, exposure) = if tls_identity.is_some() {
        (
            "sealed-https".into(),
            "In-process TLS 1.2 (sealed-https) using RLLM_PEER_SYNC_TLS_CERT / RLLM_PEER_SYNC_TLS_KEY".into(),
        )
    } else {
        (
            "sealed-http".into(),
            "Plain HTTP on loopback only; remote peers must use https:// (or Tailscale HTTPS termination to this listener)".into(),
        )
    };
    Ok(Listener {
        stop,
        thread: Some(thread),
        address: ip.to_string(),
        port,
        transport,
        exposure,
    })
}

fn read_response<R: Read>(stream: &mut R) -> Result<(u16, Vec<u8>)> {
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

fn build_get_request(host: &str, port: u16, token: Option<&str>) -> String {
    let mut request = format!(
        "GET {PATH} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/octet-stream\r\nConnection: close\r\n"
    );
    if let Some(token) = token {
        request.push_str("Authorization: Bearer ");
        request.push_str(token.trim());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request
}

fn exchange(ip: Ipv4Addr, port: u16, token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    exchange_plain(ip, port, &ip.to_string(), token)
}

fn exchange_plain(ip: Ipv4Addr, port: u16, host: &str, token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    if let Some(token) = token {
        decode_token(token)?;
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(10))
        .map_err(|_| "Peer sync could not connect")?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|_| "Peer sync could not connect")?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).map_err(|_| "Peer sync could not connect")?;
    let request = build_get_request(host, port, token);
    stream.write_all(request.as_bytes()).map_err(|_| "Peer sync could not connect")?;
    read_response(&mut stream)
}

fn exchange_tls(ip: Ipv4Addr, port: u16, host: &str, token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    if let Some(token) = token {
        decode_token(token)?;
    }
    let stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(10))
        .map_err(|_| "Peer sync could not connect")?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|_| "Peer sync could not connect")?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).map_err(|_| "Peer sync could not connect")?;
    // When the peer-sync TLS cert env is set, trust that PEM as the anchor so
    // self-issued / private-LAN listen()+pull round-trips work. Otherwise use
    // the system trust store (public HTTPS / Tailscale certs).
    let mut tls = if let Ok(path) = std::env::var(TLS_CERT_ENV) {
        if path.is_empty() {
            crate::tls_client::Client::open(stream, host)
        } else {
            let pem = std::fs::read(&path).map_err(|_| {
                format!("Peer sync TLS certificate from {TLS_CERT_ENV} was not readable")
            })?;
            crate::tls_client::Client::open_with_anchor(stream, host, &pem)
        }
    } else {
        crate::tls_client::Client::open(stream, host)
    }
    .map_err(|error| format!("Peer sync TLS handshake failed: {error}"))?;
    let request = build_get_request(host, port, token);
    tls.write_all(request.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|_| "Peer sync could not connect")?;
    read_response(&mut tls)
}

/// Lab HTTPS exchange: capture the self-issued leaf (no system trust) then GET.
/// Production `exchange_tls` uses `Client::open` with normal certificate verification.
#[cfg(test)]
fn exchange_tls_lab(ip: Ipv4Addr, port: u16, host: &str, token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    if let Some(token) = token {
        decode_token(token)?;
    }
    let stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(5))
        .map_err(|_| "Peer sync could not connect")?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|_| "Peer sync could not connect")?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_| "Peer sync could not connect")?;
    let captured = crate::tls_client::Client::open_capture_leaf(stream, host)
        .map_err(|error| format!("Peer sync TLS handshake failed: {error}"))?;
    let mut tls = captured.client;
    let request = build_get_request(host, port, token);
    tls.write_all(request.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|_| "Peer sync could not connect")?;
    read_response(&mut tls)
}

fn parse_peer_url(url: &str) -> Result<PeerTarget> {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (PeerScheme::Https, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (PeerScheme::Http, rest)
    } else {
        return Err("Peer sync URL must use http:// or https://".into());
    };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err("Peer sync URL is not usable".into());
    }
    let (hostport, path) = rest.split_once('/').ok_or("Peer sync URL is not usable")?;
    if format!("/{path}") != PATH {
        return Err("Peer sync URL is not the sync endpoint".into());
    }
    let (host, port) = hostport.rsplit_once(':').ok_or("Peer sync URL needs a port")?;
    // https:// may use *.ts.net DNS; http:// keeps IPv4-only (and resolve policy).
    let (host_name, ip) = if scheme == PeerScheme::Https {
        resolve_peer_host(host)?
    } else if is_tailscale_dns_host(host) {
        return Err("Peer sync plain http:// URL must use an IPv4 address; use https:// for *.ts.net names".into());
    } else {
        let ip = acceptable_address(host)?;
        (host.to_string(), ip)
    };
    let port: u16 = port.parse().map_err(|_| "Peer sync URL port is not usable")?;
    if port == 0 {
        return Err("Peer sync URL port is not usable".into());
    }
    Ok(PeerTarget {
        scheme,
        host: host_name,
        ip,
        port,
    })
}

/// G6: refuse sending a bearer over plain http:// to non-loopback.
fn enforce_bearer_transport(target: &PeerTarget, has_token: bool) -> Result<()> {
    if !has_token {
        return Ok(());
    }
    if target.scheme == PeerScheme::Http && !target.ip.is_loopback() {
        return Err(
            "Peer sync refuses sending a bearer token over plain http:// to a non-loopback host; use https://"
                .into(),
        );
    }
    Ok(())
}

fn pull_bytes(dir: &Path, bytes: &[u8], token: &str) -> Result<MergeReport> {
    let key = decode_token(token)?;
    let bundle = open_bundle(bytes, &key)?;
    apply_bundle(dir, &bundle)
}

pub fn pull_url(dir: &Path, url: &str, token: &str) -> Result<MergeReport> {
    let target = parse_peer_url(url)?;
    enforce_bearer_transport(&target, !token.is_empty())?;
    let (status, body) = match target.scheme {
        PeerScheme::Http => exchange_plain(target.ip, target.port, &target.host, Some(token))?,
        PeerScheme::Https => exchange_tls(target.ip, target.port, &target.host, Some(token))?,
    };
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

fn status_report(
    dir: &Path,
    serving: bool,
    address: Option<&str>,
    port: Option<u16>,
    transport: &str,
    exposure: &str,
) -> Result<Json> {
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
        ("transport", s(transport)),
        ("exposure", s(exposure)),
        ("files", obj(files)),
    ]))
}

fn global_slot() -> &'static Mutex<Option<Listener>> {
    static SERVER: OnceLock<Mutex<Option<Listener>>> = OnceLock::new();
    SERVER.get_or_init(|| Mutex::new(None))
}

struct ServingInfo {
    address: String,
    port: u16,
    transport: String,
    exposure: String,
}

fn serving_now() -> Option<ServingInfo> {
    let guard = global_slot().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.as_ref().and_then(|listener| {
        let alive = listener.thread.as_ref().map(|thread| !thread.is_finished()).unwrap_or(false);
        alive.then(|| ServingInfo {
            address: listener.address.clone(),
            port: listener.port,
            transport: listener.transport.clone(),
            exposure: listener.exposure.clone(),
        })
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
            let address = current.as_ref().map(|info| info.address.clone());
            let port = current.as_ref().map(|info| info.port);
            let transport = current
                .as_ref()
                .map(|info| info.transport.as_str())
                .unwrap_or("sealed-http");
            let exposure = current.as_ref().map(|info| info.exposure.as_str()).unwrap_or(
                "Not serving. Remote peers require https://; loopback may use plain http://",
            );
            status_report(
                &dir,
                current.is_some(),
                address.as_deref(),
                port,
                transport,
                exposure,
            )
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
                ("transport", s(&listener.transport)),
                ("exposure", s(&listener.exposure)),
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
            ("address", string_prop("IPv4 to bind. Plain HTTP is loopback-only. Set both RLLM_PEER_SYNC_TLS_CERT and RLLM_PEER_SYNC_TLS_KEY (PEM EC P-256) for in-process TLS 1.2 on loopback or private/Tailscale addresses (transport sealed-https). When unset, use Tailscale HTTPS termination to a loopback plain listener.")),
            ("port", obj(vec![("type", s("integer")), ("description", s("TCP port. Omit for 38472. 0 chooses a free port."))])),
        ], &["address"]),
        "peer_sync_export" => schema(vec![
            ("path", string_prop("File that receives the sealed bundle. It is written outside the learned directory and is not plaintext.")),
        ], &["path"]),
        "peer_sync_stop" => schema(vec![], &[]),
        "peer_sync_pull" => schema(vec![
            ("url", string_prop("http://127.0.0.1:port/rllm/peer-sync/v1 (loopback only) or https://host:port/rllm/peer-sync/v1 for private/Tailscale peers. Bearer over plain http:// to non-loopback is refused.")),
            ("file", string_prop("Path of a sealed bundle from peer_sync_export. Use this or url.")),
            ("token", string_prop("Base64 of the 32-byte shared token. A missing or wrong token is refused and changes nothing.")),
        ], &["token"]),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialize TLS env mutations across peer_sync listen tests so plain-HTTP
    /// listeners are not accidentally upgraded mid-test by a sibling HTTPS case.
    static TLS_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct TlsEnvGuard {
        prev_cert: Option<String>,
        prev_key: Option<String>,
    }

    impl TlsEnvGuard {
        fn clear() -> Self {
            let prev_cert = std::env::var(TLS_CERT_ENV).ok();
            let prev_key = std::env::var(TLS_KEY_ENV).ok();
            // SAFETY: tests serialize TLS env mutation through TLS_ENV_LOCK.
            unsafe {
                std::env::remove_var(TLS_CERT_ENV);
                std::env::remove_var(TLS_KEY_ENV);
            }
            Self { prev_cert, prev_key }
        }

        fn set(cert: &Path, key: &Path) -> Self {
            let prev_cert = std::env::var(TLS_CERT_ENV).ok();
            let prev_key = std::env::var(TLS_KEY_ENV).ok();
            unsafe {
                std::env::set_var(TLS_CERT_ENV, cert);
                std::env::set_var(TLS_KEY_ENV, key);
            }
            Self { prev_cert, prev_key }
        }

        fn set_partial_cert_only(cert: &Path) -> Self {
            let prev_cert = std::env::var(TLS_CERT_ENV).ok();
            let prev_key = std::env::var(TLS_KEY_ENV).ok();
            unsafe {
                std::env::set_var(TLS_CERT_ENV, cert);
                std::env::remove_var(TLS_KEY_ENV);
            }
            Self { prev_cert, prev_key }
        }
    }

    impl Drop for TlsEnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev_cert {
                    Some(value) => std::env::set_var(TLS_CERT_ENV, value),
                    None => std::env::remove_var(TLS_CERT_ENV),
                }
                match &self.prev_key {
                    Some(value) => std::env::set_var(TLS_KEY_ENV, value),
                    None => std::env::remove_var(TLS_KEY_ENV),
                }
            }
        }
    }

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
        let report = status_report(&dir, false, None, None, "sealed-http", "idle").unwrap().string();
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
        let https_loopback = parse_peer_url("https://127.0.0.1:9/rllm/peer-sync/v1").expect("https loopback");
        assert_eq!(https_loopback.scheme, PeerScheme::Https);
        assert_eq!(https_loopback.ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(https_loopback.port, 9);
        assert!(parse_peer_url("http://127.0.0.1:9/rllm/peer-sync/v1?token=secret").is_err());
        // G6: plain http:// with bearer to non-loopback is refused; loopback ok.
        let private_http = parse_peer_url("http://192.168.1.20:9/rllm/peer-sync/v1").expect("private http parse");
        assert!(enforce_bearer_transport(&private_http, true).is_err());
        let loopback_http = parse_peer_url("http://127.0.0.1:9/rllm/peer-sync/v1").expect("loopback http");
        assert!(enforce_bearer_transport(&loopback_http, true).is_ok());
        let https_private = parse_peer_url("https://192.168.1.20:9/rllm/peer-sync/v1").expect("https private");
        assert!(enforce_bearer_transport(&https_private, true).is_ok());
        // *.ts.net names are accepted for https:// (resolution may fail offline).
        let ts = parse_peer_url("https://node.tailnet.ts.net:443/rllm/peer-sync/v1");
        match ts {
            Ok(target) => {
                assert_eq!(target.scheme, PeerScheme::Https);
                assert!(target.host.ends_with(".ts.net"));
            }
            Err(error) => {
                assert!(
                    error.contains("resolved") || error.contains("public") || error.contains("usable"),
                    "unexpected ts.net error: {error}"
                );
            }
        }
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
        let _lock = TLS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _env = TlsEnvGuard::clear();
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

    struct ScratchGuard {
        path: PathBuf,
    }

    impl ScratchGuard {
        fn new(label: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let mut root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            for _ in 0..10 {
                if root.join("core").join("lib.rs").is_file() && root.join("desktop.sh").is_file() {
                    break;
                }
                if !root.pop() {
                    break;
                }
            }
            let path = root.join("output").join("checks").join(format!(
                "g7_peer_sync_{label}_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ScratchGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn host_triple() -> String {
        let out = std::process::Command::new("rustc").arg("-vV").output().expect("rustc -vV");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("host: ").map(str::trim).map(str::to_string))
            .expect("rustc host triple")
    }

    fn g7_sample_tool_rs(slot: &str, revision: &str) -> String {
        let env_name = format!("RLLM_SECRET_{}", slot.replace('-', "_").to_ascii_uppercase());
        let describe = format!(
            r#"{{"name":"g7_sync_tool","description":"g7 peer sync demo","inputSchema":{{"type":"object"}},"required_secret_slots":["{slot}"],"protocol_class":"demo","blueprint_id":"g7-blueprint","revision":"{revision}"}}"#
        );
        format!(
            r##"use std::io::{{self, Read}};
fn main() {{
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {{
        Some("--describe") => {{
            println!("{{}}", r#"{describe}"#);
        }}
        Some("--run") => {{
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            let secret = std::env::var("{env_name}").unwrap_or_default();
            if secret.is_empty() {{
                println!("{{}}", r#"{{"ok":true,"got_secret":false}}"#);
            }} else {{
                println!("{{}}", r#"{{"ok":true,"got_secret":true}}"#);
            }}
        }}
        _ => std::process::exit(2),
    }}
}}
"##
        )
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn walk_files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.push(path);
                }
            }
        }
        out
    }

    fn assert_no_secret_bytes(label: &str, haystack: &[u8], secret: &str, key_bytes: &[u8], slots_cipher: &[u8]) {
        let secret_bytes = secret.as_bytes();
        assert!(
            !haystack.windows(secret_bytes.len()).any(|window| window == secret_bytes),
            "{label} contains plaintext secret"
        );
        let hex = encode_hex(secret_bytes);
        assert!(
            !haystack.windows(hex.len()).any(|window| window == hex.as_bytes()),
            "{label} contains hex secret"
        );
        let b64 = super::super::network::b64(secret_bytes);
        assert!(
            !haystack.windows(b64.len()).any(|window| window == b64.as_bytes()),
            "{label} contains base64 secret"
        );
        if !key_bytes.is_empty() {
            assert!(
                !haystack.windows(key_bytes.len()).any(|window| window == key_bytes),
                "{label} contains slot-seal.key bytes"
            );
            let key_b64 = super::super::network::b64(key_bytes);
            assert!(
                !haystack.windows(key_b64.len()).any(|window| window == key_b64.as_bytes()),
                "{label} contains base64 slot-seal.key"
            );
        }
        if !slots_cipher.is_empty() {
            assert!(
                !haystack.windows(slots_cipher.len()).any(|window| window == slots_cipher),
                "{label} contains sealed slots.json ciphertext"
            );
        }
    }

    fn real_data_root_markers() -> (PathBuf, Vec<String>) {
        let root = crate::data_root::data_root()
            .unwrap_or_else(|_| crate::application::sealed_slot::default_data_root());
        let names = std::fs::read_dir(&root)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (root, names)
    }

    #[test]
    fn peer_sync_transfers_blueprint_and_never_exports_sealed_slots() {
        let _lock = TLS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _env = TlsEnvGuard::clear();
        let (real_root, before_names) = real_data_root_markers();
        let guard = ScratchGuard::new("g7");
        let peer_a = guard.path().join("peer_a");
        let peer_b = guard.path().join("peer_b");
        let learned_a = peer_a.join("learned");
        let learned_b = peer_b.join("learned");
        std::fs::create_dir_all(&learned_a).unwrap();
        std::fs::create_dir_all(&learned_b).unwrap();

        let secret = "G7/PeerSync+Secret~42";
        let slot = "g7_device_token";
        crate::application::sealed_slot::set_slot(&peer_a, slot, secret).unwrap();
        let key_bytes = std::fs::read(peer_a.join("sealed-slots").join("slot-seal.key")).unwrap();
        let slots_json = std::fs::read(peer_a.join("sealed-slots").join("slots.json")).unwrap();
        let slots_cipher = {
            let doc = parse(std::str::from_utf8(&slots_json).unwrap()).unwrap();
            let Arr(rows) = get(&doc, "slots") else { panic!("slots") };
            let sealed = text(&rows[0], "sealed");
            crate::network::unbase64(&sealed).expect("slots ciphertext")
        };

        let tool_rs = g7_sample_tool_rs(slot, "g7-rev-a");
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let host = host_triple();
        crate::device_tools::install_for_root(
            &peer_a,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("g7_sync_tool")),
                (
                    "blueprint",
                    obj(vec![("id", s("g7-blueprint")), ("class", s("demo"))]),
                ),
                ("usage_recipe", s("# G7 sync usage\nInvoke with empty args.\n")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&peer_a.to_string_lossy())),
            ]),
        )
        .expect("peer A install");

        // Production path: skill_library save mirrors into the peer data root.
        let mut state_a = obj(vec![("data_root", s(&peer_a.to_string_lossy()))]);
        let save = parse(
            r#"{"action":"save","name":"G7 sync skill","when":"When verifying peer sync of custom skills","instructions":"Confirm the skill arrived without sealed slots.","evidence":"Installed on peer A before sync."}"#,
        )
        .unwrap();
        assert!(
            crate::application::skill_library::execute(&mut state_a, &save)
                .unwrap()
                .contains("\"saved\":true")
        );
        assert!(peer_a.join("skill-library").join("skills.json").is_file());

        // Pairing-style document that legitimately mentions authorization must sync.
        let pairing = obj(vec![
            (
                "pairings",
                Arr(vec![obj(vec![
                    ("name", s("living-room-tv")),
                    ("device_id", s("tv-g7-1")),
                    (
                        "notes",
                        s("Samsung TV pairing uses a local authorization handshake; no sealed slots."),
                    ),
                    ("updated", Num("1".into())),
                ])]),
            ),
        ]);
        atomic_write(
            &learned_a.join("samsung_tv_pairing.json"),
            pairing.string().as_bytes(),
        )
        .unwrap();

        let token = [0x41u8; 32];
        let token_b64 = super::super::network::b64(&token);
        write_token(&learned_a, &token).unwrap();
        write_token(&learned_b, &token).unwrap();

        let export_path = guard.path().join("bundle.sealed");
        let exported_len = export_file(&learned_a, &export_path).expect("export_file");
        assert!(exported_len > 0);
        let export_bytes = std::fs::read(&export_path).unwrap();
        assert_no_secret_bytes("export file", &export_bytes, secret, &key_bytes, &slots_cipher);

        let opened = open_bundle(&export_bytes, &token).expect("open exported bundle");
        let plain = opened.string();
        assert_no_secret_bytes("plaintext manifest", plain.as_bytes(), secret, &key_bytes, &slots_cipher);
        assert!(!plain.contains("slot-seal.key"));
        assert!(!plain.contains("sealed-slots"));
        assert!(plain.to_ascii_lowercase().contains("authorization"));
        assert!(get(&opened, "device_tools") != &Null);
        assert!(get(&opened, "skills") != &Null);
        let Arr(skills) = get(&opened, "skills") else { panic!("skills array") };
        assert!(skills.iter().any(|row| text(row, "name") == "G7 sync skill"));

        let listener = listen(&learned_a, "127.0.0.1", 0).unwrap();
        let url = format!("http://127.0.0.1:{}{PATH}", listener.port());
        let (status, wire) = exchange(Ipv4Addr::LOCALHOST, listener.port(), Some(&token_b64))
            .expect("exchange");
        assert_eq!(status, 200);
        assert_no_secret_bytes("wire payload", &wire, secret, &key_bytes, &slots_cipher);

        let report = pull_url(&learned_b, &url, &token_b64).expect("pull_url");
        assert!(report.changed);
        assert!(report.files.iter().any(|name| name.starts_with("device-tools/")));
        assert!(report.files.iter().any(|name| name == "skills"));
        assert!(report.files.iter().any(|name| name == "samsung_tv_pairing.json"));

        let tool_root = peer_b.join("device-tools").join("g7_sync_tool");
        assert!(tool_root.join("blueprint.json").is_file());
        assert!(tool_root.join("tool.rs").is_file());
        let bin_name = if cfg!(windows) { "tool.exe" } else { "tool" };
        let active_bin = if tool_root.join("lkg").join(bin_name).is_file() {
            tool_root.join("lkg").join(bin_name)
        } else {
            tool_root.join("candidate").join(bin_name)
        };
        assert!(active_bin.is_file(), "receiver active binary missing");
        let describe = std::process::Command::new(&active_bin)
            .arg("--describe")
            .output()
            .expect("describe on peer B");
        assert!(describe.status.success());
        let describe_json = parse(std::str::from_utf8(&describe.stdout).unwrap().trim()).unwrap();
        assert_eq!(text(&describe_json, "blueprint_id"), "g7-blueprint");

        let registry = read_json_file(&peer_b.join("device-tools").join("registry.json"))
            .unwrap()
            .expect("registry on B");
        let Arr(rows) = get(&registry, "tools") else { panic!("tools") };
        let row = rows.iter().find(|row| text(row, "tool_id") == "g7_sync_tool").unwrap();
        assert_ne!(get(row, "enabled"), &Bool(false));
        let active_after_first = text(row, "active").to_string();
        assert!(!active_after_first.is_empty());

        // Synced skill is visible through the real skill_library search/load path.
        let mut state_b = obj(vec![("data_root", s(&peer_b.to_string_lossy()))]);
        let search = parse(r#"{"action":"search","query":"peer sync custom skills"}"#).unwrap();
        let search_out = crate::application::skill_library::execute(&mut state_b, &search).unwrap();
        assert!(search_out.contains("G7 sync skill"));
        let load = parse(r#"{"action":"load","name":"G7 sync skill"}"#).unwrap();
        let loaded = crate::application::skill_library::execute(&mut state_b, &load).unwrap();
        assert!(loaded.contains("without sealed slots"));

        // A later local save on B must merge into the store, not replace it and
        // drop the pulled skill.
        let save_b = parse(
            r#"{"action":"save","name":"Peer B local skill","when":"When saving on the receiving peer after sync","instructions":"A distinct skill created on peer B after pull.","evidence":"Saved through skill_library after sync."}"#,
        )
        .unwrap();
        assert!(
            crate::application::skill_library::execute(&mut state_b, &save_b)
                .unwrap()
                .contains("\"saved\":true")
        );
        let (store_skills, _) =
            crate::application::skill_library::load_persisted_skills(&peer_b).expect("peer B store");
        assert!(
            store_skills
                .iter()
                .any(|row| text(row, "name") == "G7 sync skill"),
            "pulled skill must remain in peer B store after a local save"
        );
        assert!(
            store_skills
                .iter()
                .any(|row| text(row, "name") == "Peer B local skill"),
            "new local skill must be present in peer B store"
        );
        let search_after_local = parse(r#"{"action":"search","query":"peer sync custom skills"}"#).unwrap();
        let search_kept =
            crate::application::skill_library::execute(&mut state_b, &search_after_local).unwrap();
        assert!(
            search_kept.contains("G7 sync skill"),
            "pulled skill must still appear in skill_library search on B"
        );

        let pairing_b = read_json_file(&learned_b.join("samsung_tv_pairing.json"))
            .unwrap()
            .expect("pairing on B");
        assert!(pairing_b.string().to_ascii_lowercase().contains("authorization"));

        assert!(!peer_b.join("sealed-slots").join("slots.json").is_file());
        assert!(!peer_b.join("sealed-slots").join("slot-seal.key").is_file());
        for path in walk_files(&peer_b) {
            let bytes = std::fs::read(&path).unwrap_or_default();
            assert_no_secret_bytes(&format!("peer B {}", path.display()), &bytes, secret, &key_bytes, &slots_cipher);
        }

        // Identical second pull must not re-activate or report changed.
        let second = pull_url(&learned_b, &url, &token_b64).expect("second pull_url");
        assert!(!second.changed, "identical second pull must report changed=false");
        let registry_again = read_json_file(&peer_b.join("device-tools").join("registry.json"))
            .unwrap()
            .expect("registry on B after second pull");
        let Arr(rows_again) = get(&registry_again, "tools") else { panic!("tools") };
        let row_again = rows_again
            .iter()
            .find(|row| text(row, "tool_id") == "g7_sync_tool")
            .unwrap();
        assert_eq!(text(row_again, "active"), active_after_first);

        // Negative: a tampered entry named like slot-seal.key is refused.
        let mut evil = opened.clone();
        if let Obj(fields) = &mut evil {
            fields.insert(
                "device_tools".into(),
                Arr(vec![obj(vec![
                    ("tool_id", s("slot-seal.key")),
                    ("blueprint", s("{}")),
                    ("usage_recipe", s("x")),
                    ("tool_rs", s("fn main(){}")),
                    ("sha256", s(&"0".repeat(64))),
                    ("target_triple", s(&host)),
                ])]),
            );
        }
        let evil_plain = evil.string();
        let evil_sealed = super::super::state_crypto::seal(evil_plain.as_bytes(), &token).unwrap();
        let evil_path = guard.path().join("evil.sealed");
        atomic_write(&evil_path, &evil_sealed).unwrap();
        let refused = pull_file(&learned_b, &evil_path, &token_b64);
        assert!(refused.is_err(), "slot-seal.key tool_id must be refused");

        // Negative: export refuses when a blueprint embeds an active sealed secret.
        let poisoned_root = peer_a.join("device-tools").join("g7_sync_tool");
        let original_blueprint = std::fs::read_to_string(poisoned_root.join("blueprint.json")).unwrap();
        atomic_write(
            &poisoned_root.join("blueprint.json"),
            format!("{{\"id\":\"g7-blueprint\",\"leak\":\"{secret}\"}}").as_bytes(),
        )
        .unwrap();
        let poison_export = export_file(&learned_a, &guard.path().join("poison.sealed"));
        assert!(poison_export.is_err(), "export must refuse secret-bearing blueprint");
        atomic_write(&poisoned_root.join("blueprint.json"), original_blueprint.as_bytes()).unwrap();

        // Negative: accidental denylist filename under a synced tool dir refuses export.
        atomic_write(&poisoned_root.join("slot-seal.key"), b"not-a-real-key").unwrap();
        let deny_export = export_file(&learned_a, &guard.path().join("deny.sealed"));
        assert!(deny_export.is_err(), "export must refuse denylisted filename in tool dir");
        let _ = std::fs::remove_file(poisoned_root.join("slot-seal.key"));

        drop(listener);
        let (_, after_names) = real_data_root_markers();
        let created: Vec<_> = after_names
            .iter()
            .filter(|name| !before_names.iter().any(|have| have == *name))
            .cloned()
            .collect();
        assert!(
            created
                .iter()
                .all(|name| name.starts_with('.') || name.ends_with(".tmp")),
            "unit tests must not create durable entries under the real data root; new names: {created:?}"
        );
        let _ = real_root;
        // ScratchGuard cleans the tree on drop.
        let _ = export_path;
    }

    #[test]
    fn https_loopback_round_trip_with_test_tls_server() {
        // Production listen() is plain-HTTP loopback only. This test proves the
        // HTTPS pull path (TLS client + bearer + merge) against tls_client's
        // lab server (self-issued P-256 leaf) via open_capture_leaf.
        let guard = ScratchGuard::new("g7-https");
        let peer_a = guard.path().join("peer_a");
        let peer_b = guard.path().join("peer_b");
        let learned_a = peer_a.join("learned");
        let learned_b = peer_b.join("learned");
        std::fs::create_dir_all(&learned_a).unwrap();
        std::fs::create_dir_all(&learned_b).unwrap();
        atomic_write(
            &learned_a.join("playbooks.json"),
            playbook_doc(vec![playbook("https_sync", "TLS peer", Some(3))]).string().as_bytes(),
        )
        .unwrap();
        let token = [0x71u8; 32];
        let token_b64 = super::super::network::b64(&token);
        write_token(&learned_a, &token).unwrap();
        write_token(&learned_b, &token).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = learned_a.clone();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let join = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        match crate::tls_client::tests::accept_server(stream, "127.0.0.1") {
                            Ok(mut conn) => {
                                conn.set_read_timeout(Some(Duration::from_secs(5)));
                                handle_client_io(&mut conn, &dir, false);
                            }
                            Err(_) => {}
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        std::thread::sleep(Duration::from_millis(50));
        let (status, body) =
            exchange_tls_lab(Ipv4Addr::LOCALHOST, port, "127.0.0.1", Some(&token_b64))
                .expect("https exchange");
        assert_eq!(status, 200);
        let report = pull_bytes(&learned_b, &body, &token_b64).expect("merge via https body");
        assert!(report.changed);
        assert!(learned_b.join("playbooks.json").is_file());

        let wrong = super::super::network::b64(&[0x22u8; 32]);
        let refused = exchange_tls_lab(Ipv4Addr::LOCALHOST, port, "127.0.0.1", Some(&wrong))
            .expect("https wrong token still returns HTTP status");
        assert_eq!(refused.0, 401);

        stop.store(true, Ordering::Relaxed);
        let _ = join.join();
    }

    #[test]
    fn device_tool_bundle_exports_source_and_prebuilt_binary() {
        let guard = ScratchGuard::new("g7-bin");
        let root = guard.path().join("data");
        let learned = root.join("learned");
        std::fs::create_dir_all(&learned).unwrap();
        // Sealed-slot material must never appear in the bundle.
        std::fs::create_dir_all(root.join("sealed-slots")).unwrap();
        std::fs::write(root.join("sealed-slots").join("slot-seal.key"), b"marker-key").unwrap();
        std::fs::write(root.join("sealed-slots").join("slots.json"), b"{\"slots\":[]}").unwrap();

        let tool_rs = g7_sample_tool_rs("g7_bin_slot", "g7-bin-rev");
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let host = host_triple();
        crate::device_tools::install_for_root(
            &root,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("g7_bin_tool")),
                (
                    "blueprint",
                    obj(vec![("id", s("g7-bin-blueprint")), ("class", s("demo"))]),
                ),
                ("usage_recipe", s("# bin\n")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&root.to_string_lossy())),
            ]),
        )
        .expect("install with source+binary");

        write_token(&learned, &[0x55u8; 32]).unwrap();
        let mut budget = MAX_BUNDLE;
        let tools = collect_device_tools(&root, &mut budget).expect("collect");
        let entry = tools
            .iter()
            .find(|row| text(row, "tool_id") == "g7_bin_tool")
            .expect("tool entry");
        assert!(!text(entry, "tool_rs").is_empty(), "source must export");
        let binary_b64 = text(entry, "binary_b64");
        assert!(!binary_b64.is_empty(), "prebuilt must export alongside source");
        let binary_sha = text(entry, "binary_sha256");
        let bytes = crate::network::unbase64(&binary_b64).expect("b64");
        assert_eq!(crate::self_build::sha256(&bytes), binary_sha);
        assert_eq!(text(entry, "binary_target_triple"), host);
        let encoded = entry.string();
        assert!(!encoded.contains("slot-seal.key"));
        assert!(!encoded.contains("sealed-slots"));
        assert!(!encoded.contains("marker-key"));
        // Manifest slots must also export at the bundle entry top level.
        let slots = match get(entry, "required_secret_slots") {
            Arr(rows) => rows.clone(),
            other => panic!("expected top-level required_secret_slots, got {other:?}"),
        };
        assert!(
            slots.iter().any(|row| row.string().contains("g7_bin_slot")),
            "top-level required_secret_slots missing g7_bin_slot: {slots:?}"
        );
    }

    #[test]
    fn install_synced_device_tool_forwards_top_level_secret_slots() {
        let host = host_triple();
        assert!(
            host != "aarch64-linux-android",
            "test assumes host is not aarch64-linux-android"
        );
        let guard = ScratchGuard::new("sync-slots");
        let root = guard.path().join("data");
        std::fs::create_dir_all(&root).unwrap();
        let foreign = "aarch64-linux-android";
        let tool_rs = g7_sample_tool_rs("sync_slot_a", "sync-slot-rev");
        let sha_rs = crate::self_build::sha256(tool_rs.as_bytes());
        let prebuilt = minimal_elf64_em(183);
        let sha_bin = crate::self_build::sha256(&prebuilt);
        let prebuilt_b64 = crate::network::b64(&prebuilt);
        install_synced_device_tool(
            &root,
            &obj(vec![
                ("tool_id", s("sync_slots_tool")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha_rs)),
                ("target_triple", s(foreign)),
                ("binary_b64", s(&prebuilt_b64)),
                ("binary_sha256", s(&sha_bin)),
                ("binary_target_triple", s(foreign)),
                (
                    "required_secret_slots",
                    Arr(vec![s("sync_slot_a"), s("sync_slot_b")]),
                ),
                (
                    "commands",
                    Arr(vec![obj(vec![("name", s("ping")), ("args", Arr(vec![]))])]),
                ),
            ]),
        )
        .expect("top-level slots must install");
        let manifest = parse(
            &std::fs::read_to_string(
                root.join("device-tools")
                    .join("sync_slots_tool")
                    .join("lkg")
                    .join("manifest.json"),
            )
            .expect("manifest"),
        )
        .expect("manifest json");
        let slots = match get(&manifest, "required_secret_slots") {
            Arr(rows) => rows
                .iter()
                .map(|row| row.string().trim_matches('"').to_string())
                .collect::<Vec<_>>(),
            _ => panic!("manifest missing required_secret_slots"),
        };
        assert!(slots.iter().any(|s| s == "sync_slot_a"), "{slots:?}");
        assert!(slots.iter().any(|s| s == "sync_slot_b"), "{slots:?}");
    }

    #[test]
    fn listen_refuses_non_loopback_plain_http() {
        let _lock = TLS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _env = TlsEnvGuard::clear();
        let dir = scratch("serve-g6");
        write_token(&dir, &[1u8; 32]).unwrap();
        let err = match listen(&dir, "192.168.1.20", 0) {
            Ok(_) => panic!("non-loopback plain must be refused"),
            Err(error) => error,
        };
        assert!(
            err.to_ascii_lowercase().contains("loopback")
                || err.to_ascii_lowercase().contains("cleartext")
                || err.to_ascii_lowercase().contains("https"),
            "{err}"
        );
        let ok = listen(&dir, "127.0.0.1", 0).expect("loopback plain");
        assert_eq!(ok.address, "127.0.0.1");
        assert_eq!(ok.transport, "sealed-http");
        drop(ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_p256_server_pem(dir: &Path) -> (PathBuf, PathBuf) {
        let cert = dir.join("peer_sync.crt");
        let key = dir.join("peer_sync.key");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args([
                "-days",
                "2",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ])
            .status()
            .expect("openssl must be available for TLS listen tests");
        assert!(status.success(), "openssl failed to mint P-256 PEM pair");
        assert!(cert.is_file() && key.is_file());
        (cert, key)
    }

    #[test]
    fn listen_https_round_trip_with_pem_env() {
        let _lock = TLS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let guard = ScratchGuard::new("https-pem");
        let peer_a = guard.path().join("peer_a");
        let peer_b = guard.path().join("peer_b");
        let learned_a = peer_a.join("learned");
        let learned_b = peer_b.join("learned");
        std::fs::create_dir_all(&learned_a).unwrap();
        std::fs::create_dir_all(&learned_b).unwrap();
        std::fs::write(
            learned_a.join("playbooks.json"),
            br#"{"playbooks":[{"name":"https_pem","description":"tls"}]}"#,
        )
        .unwrap();
        let token = [0x77u8; 32];
        let token_b64 = super::super::network::b64(&token);
        write_token(&learned_a, &token).unwrap();
        write_token(&learned_b, &token).unwrap();

        let (cert, key) = write_p256_server_pem(guard.path());
        let _env = TlsEnvGuard::set(&cert, &key);

        let listener = listen(&learned_a, "127.0.0.1", 0).expect("https listen");
        assert_eq!(listener.transport, "sealed-https");
        assert!(listener.exposure.contains("TLS"));
        let port = listener.port();
        let url = format!("https://127.0.0.1:{port}{PATH}");
        std::thread::sleep(Duration::from_millis(40));
        let report = pull_url(&learned_b, &url, &token_b64).expect("https pull via listen()");
        assert!(report.changed);
        assert!(learned_b.join("playbooks.json").is_file());
        drop(listener);
    }

    #[test]
    fn listen_tls_env_partial_or_invalid_is_hard_error() {
        let _lock = TLS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let guard = ScratchGuard::new("tls-env-err");
        let dir = guard.path().join("learned");
        std::fs::create_dir_all(&dir).unwrap();
        write_token(&dir, &[2u8; 32]).unwrap();
        let (cert, _key) = write_p256_server_pem(guard.path());

        {
            let _env = TlsEnvGuard::set_partial_cert_only(&cert);
            let err = match listen(&dir, "127.0.0.1", 0) {
                Ok(_) => panic!("partial env must fail"),
                Err(error) => error,
            };
            assert!(
                err.contains(TLS_KEY_ENV) || err.to_ascii_lowercase().contains("missing"),
                "{err}"
            );
        }

        let bogus_key = guard.path().join("bogus.key");
        std::fs::write(&bogus_key, b"not-a-key").unwrap();
        {
            let _env = TlsEnvGuard::set(&cert, &bogus_key);
            let err = match listen(&dir, "127.0.0.1", 0) {
                Ok(_) => panic!("invalid key must fail"),
                Err(error) => error,
            };
            assert!(
                err.to_ascii_lowercase().contains("invalid")
                    || err.to_ascii_lowercase().contains("tls")
                    || err.to_ascii_lowercase().contains("pem"),
                "{err}"
            );
        }

        // Confirm the env vars are not silently ignored: valid pair enables sealed-https.
        let (cert_ok, key_ok) = write_p256_server_pem(guard.path());
        let _env = TlsEnvGuard::set(&cert_ok, &key_ok);
        let ok = listen(&dir, "127.0.0.1", 0).expect("valid PEM listen");
        assert_eq!(ok.transport, "sealed-https");
        drop(ok);
    }

    fn minimal_elf64_em(e_machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        let em = e_machine.to_le_bytes();
        bytes[18] = em[0];
        bytes[19] = em[1];
        bytes
    }

    #[test]
    fn install_synced_passes_and_enforces_binary_sha256() {
        let host = host_triple();
        assert!(
            host != "aarch64-linux-android",
            "test assumes host is not aarch64-linux-android"
        );
        let guard = ScratchGuard::new("bin-sha-pass");
        let root = guard.path().join("data");
        std::fs::create_dir_all(&root).unwrap();
        let tool_rs = g7_sample_tool_rs("g7_bin_sha_slot", "g7-bin-sha-rev");
        let sha_rs = crate::self_build::sha256(tool_rs.as_bytes());
        let foreign = "aarch64-linux-android";
        let prebuilt = minimal_elf64_em(183);
        let sha_bin = crate::self_build::sha256(&prebuilt);
        let prebuilt_b64 = crate::network::b64(&prebuilt);

        let mismatched = install_synced_device_tool(
            &root,
            &obj(vec![
                ("tool_id", s("sync_bin_bad")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha_rs)),
                ("target_triple", s(foreign)),
                ("binary_b64", s(&prebuilt_b64)),
                ("binary_sha256", s(&sha_rs)),
                ("binary_target_triple", s(foreign)),
            ]),
        );
        assert!(mismatched.is_err(), "mismatched binary_sha256 must refuse");
        let err = mismatched.unwrap_err();
        assert!(
            err.contains("binary_sha256") || err.contains("sha256"),
            "{err}"
        );

        install_synced_device_tool(
            &root,
            &obj(vec![
                ("tool_id", s("sync_bin_ok")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha_rs)),
                ("target_triple", s(foreign)),
                ("binary_b64", s(&prebuilt_b64)),
                ("binary_sha256", s(&sha_bin)),
                ("binary_target_triple", s(foreign)),
            ]),
        )
        .expect("matching tool_rs + binary_sha256 must install via install_for_root");
        let manifest = parse(
            &std::fs::read_to_string(
                root.join("device-tools")
                    .join("sync_bin_ok")
                    .join("lkg")
                    .join("manifest.json"),
            )
            .expect("manifest"),
        )
        .expect("manifest json");
        assert_eq!(text(&manifest, "sha256"), sha_rs);
        assert_eq!(text(&manifest, "binary_sha256"), sha_bin);
        assert!(root.join("device-tools").join("sync_bin_ok").join("tool.rs").is_file());
    }
}
