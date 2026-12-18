//! Write-only named secret. The result names the slot and whether it is set.
//! Sealed bytes stay in application state. The key stays in the workspace.
//! There is no action that returns the secret.

use super::*;

#[path = "sealed_slot_model.rs"]
mod model;

pub(super) const TOOL: &str = "sealed_slot";
pub(super) const REFERENCE: &str = "sealed_slot(action,...) stores a named secret as sealed bytes. action put takes name and secret, seals the secret, and returns only the name and set. action status takes name. action list returns each name and whether it is set. The secret and the sealed bytes are never returned. There is no reveal action. The call does not dial and does not open a dialog.";

const KEY: &str = "sealed_slot";
const KEY_FILE: &str = "slot-seal.key";

fn load(st: &Json) -> Vec<model::Slot> {
    array(get(st, KEY), "slots")
        .iter()
        .filter_map(|row| {
            let name = text(row, "name");
            let sealed = text(row, "sealed");
            if model::accept_name(&name).is_err() || sealed.is_empty() {
                return None;
            }
            Some(model::Slot { name, sealed })
        })
        .take(model::MAX_SLOTS)
        .collect()
}

fn save(st: &mut Json, slots: &[model::Slot]) {
    let rows = slots
        .iter()
        .map(|slot| obj(vec![("name", s(&slot.name)), ("sealed", s(&slot.sealed))]))
        .collect();
    put(st, KEY, obj(vec![("slots", Arr(rows))]));
}

fn public_json(slot: &model::Slot) -> Json {
    let view = model::project(slot);
    obj(vec![("name", s(&view.name)), ("set", Bool(view.set))])
}

fn sealing_key(root: &std::path::Path) -> Result<[u8; 32]> {
    let root_meta = std::fs::symlink_metadata(root).map_err(|_| "workspace path is not available".to_string())?;
    // Reject a linked or non-directory workspace before the key file is opened.
    model::key_step(root_meta.is_dir(), root_meta.file_type().is_symlink(), false, false, false, None)?;
    let key_path = root.join(KEY_FILE);
    let key_meta = match std::fs::symlink_metadata(&key_path) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("slot key is not available".into()),
    };
    let existing = if key_meta.as_ref().is_some_and(|meta| meta.is_file() && !meta.file_type().is_symlink()) {
        Some(std::fs::read(&key_path).map_err(|_| "slot key is not readable".to_string())?)
    } else {
        None
    };
    match model::key_step(
        root_meta.is_dir(),
        root_meta.file_type().is_symlink(),
        key_meta.is_some(),
        key_meta.as_ref().is_some_and(|meta| meta.file_type().is_symlink()),
        key_meta.as_ref().is_some_and(|meta| meta.is_file()),
        existing.as_ref().map(|bytes| bytes.len()),
    )? {
        model::KeyStep::Read => {
            let bytes = existing.ok_or_else(|| "slot key is not readable".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        model::KeyStep::Create => {
            let random = crate::state_crypto::random_bytes(32)?;
            if random.len() != 32 {
                return Err("slot key could not be created".into());
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&key_path)
                .map_err(|_| "slot key could not be created".to_string())?;
            std::io::Write::write_all(&mut file, &random).map_err(|_| "slot key could not be created".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&random);
            Ok(key)
        }
    }
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action"],
        "status" => &["action", "name"],
        "put" => &["action", "name", "secret"],
        _ => return Err("Choose list, status, or put for the sealed slot".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Sealed slot arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected sealed slot arguments".into());
    }
    if matches!(action.as_str(), "status" | "put") {
        model::accept_name(&text(args, "name"))?;
    }
    if action == "put" {
        model::accept_secret(&text(args, "secret"))?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "status")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let mut slots = load(st);
    let document = match action.as_str() {
        "list" => {
            let rows = slots.iter().map(public_json).collect();
            obj(vec![("action", s("list")), ("slots", Arr(rows)), ("prompt", Bool(false))])
        }
        "status" => {
            let name = text(args, "name");
            match slots.iter().find(|slot| slot.name == name) {
                Some(slot) => obj(vec![("action", s("status")), ("slot", public_json(slot)), ("prompt", Bool(false))]),
                None => obj(vec![
                    ("action", s("status")),
                    ("slot", obj(vec![("name", s(&name)), ("set", Bool(false))])),
                    ("prompt", Bool(false)),
                ]),
            }
        }
        "put" => {
            let name = text(args, "name");
            let replacing = slots.iter().any(|slot| slot.name == name);
            if !replacing && slots.len() >= model::MAX_SLOTS {
                return Err("sealed slots are full".into());
            }
            let root = text(st, "approval_root");
            if root.is_empty() {
                return Err("open a project workspace before sealing a slot".into());
            }
            let key = sealing_key(std::path::Path::new(&root))?;
            let sealed = crate::state_crypto::seal(text(args, "secret").as_bytes(), &key)?;
            let encoded = crate::network::b64(&sealed);
            model::store(&mut slots, &name, &encoded)?;
            save(st, &slots);
            let stored = slots.iter().find(|slot| slot.name == name).ok_or_else(|| "sealed slot was not stored".to_string())?;
            obj(vec![("action", s("put")), ("slot", public_json(stored)), ("prompt", Bool(false))])
        }
        _ => return Err("Choose list, status, or put for the sealed slot".into()),
    };
    Ok(document.string())
}

/// Resolve the RLLM data root: `RLLM_DATA_DIR` when set, otherwise the platform
/// application-data directory. Never CWD and never a system scratch directory.
pub(crate) fn resolve_data_root() -> Result<std::path::PathBuf> {
    if let Ok(raw) = std::env::var("RLLM_DATA_DIR") {
        if !raw.is_empty() && !raw.contains('\0') && raw.len() <= 32768 {
            let path = std::path::PathBuf::from(raw);
            if path.as_os_str().is_empty() {
                return Err("RLLM_DATA_DIR is empty".into());
            }
            return Ok(path);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(base) = std::env::var("LOCALAPPDATA") {
            if !base.is_empty() && !base.contains('\0') {
                return Ok(std::path::PathBuf::from(base).join("rllm"));
            }
        }
    }
    if let Ok(base) = std::env::var("XDG_DATA_HOME") {
        if !base.is_empty() && !base.contains('\0') {
            return Ok(std::path::PathBuf::from(base).join("rllm"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && !home.contains('\0') {
            return Ok(std::path::PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("rllm"));
        }
    }
    Err("RLLM data directory is not configured".into())
}

/// Public data-root helper: `RLLM_DATA_DIR` or the platform application-data
/// directory. Never CWD and never a system scratch directory.
pub fn default_data_root() -> std::path::PathBuf {
    if let Ok(path) = resolve_data_root() {
        return path;
    }
    // Absolute last-resort roots only. Never CWD (`.`) and never `/tmp`.
    #[cfg(windows)]
    {
        return std::path::PathBuf::from(r"C:\ProgramData\rllm");
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/var/lib/rllm")
    }
}

fn slots_dir(data_root: &std::path::Path) -> std::path::PathBuf {
    data_root.join("sealed-slots")
}

fn slots_registry(data_root: &std::path::Path) -> std::path::PathBuf {
    slots_dir(data_root).join("slots.json")
}

fn slot_key_path(data_root: &std::path::Path) -> std::path::PathBuf {
    slots_dir(data_root).join(KEY_FILE)
}

fn ensure_slots_dir(data_root: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(slots_dir(data_root)).map_err(|e| format!("sealed slot store is not available: {e}"))
}

fn data_root_key(data_root: &std::path::Path) -> Result<[u8; 32]> {
    ensure_slots_dir(data_root)?;
    let root_meta = std::fs::symlink_metadata(data_root)
        .map_err(|_| "data root is not available".to_string())?;
    model::key_step(root_meta.is_dir(), root_meta.file_type().is_symlink(), false, false, false, None)?;
    let key_path = slot_key_path(data_root);
    let key_meta = match std::fs::symlink_metadata(&key_path) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("slot key is not available".into()),
    };
    let existing = if key_meta.as_ref().is_some_and(|meta| meta.is_file() && !meta.file_type().is_symlink()) {
        Some(std::fs::read(&key_path).map_err(|_| "slot key is not readable".to_string())?)
    } else {
        None
    };
    match model::key_step(
        root_meta.is_dir(),
        root_meta.file_type().is_symlink(),
        key_meta.is_some(),
        key_meta.as_ref().is_some_and(|meta| meta.file_type().is_symlink()),
        key_meta.as_ref().is_some_and(|meta| meta.is_file()),
        existing.as_ref().map(|bytes| bytes.len()),
    )? {
        model::KeyStep::Read => {
            let bytes = existing.ok_or_else(|| "slot key is not readable".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        model::KeyStep::Create => {
            let random = crate::state_crypto::random_bytes(32)?;
            if random.len() != 32 {
                return Err("slot key could not be created".into());
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&key_path)
                .map_err(|_| "slot key could not be created".to_string())?;
            std::io::Write::write_all(&mut file, &random).map_err(|_| "slot key could not be created".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&random);
            Ok(key)
        }
    }
}

fn load_disk_slots(data_root: &std::path::Path) -> Result<Vec<model::Slot>> {
    let path = slots_registry(data_root);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Ok(Vec::new());
    };
    let doc = parse(&raw).unwrap_or(Null);
    Ok(array(&doc, "slots")
        .iter()
        .filter_map(|row| {
            let name = text(row, "name");
            let sealed = text(row, "sealed");
            if model::accept_name(&name).is_err() || sealed.is_empty() {
                return None;
            }
            Some(model::Slot { name, sealed })
        })
        .take(model::MAX_SLOTS)
        .collect())
}

fn save_disk_slots(data_root: &std::path::Path, slots: &[model::Slot]) -> Result<()> {
    ensure_slots_dir(data_root)?;
    let rows = slots
        .iter()
        .map(|slot| obj(vec![("name", s(&slot.name)), ("sealed", s(&slot.sealed))]))
        .collect();
    let doc = obj(vec![("slots", Arr(rows))]);
    crate::peer_sync::atomic_write(&slots_registry(data_root), doc.string().as_bytes())
}

/// Validate a slot name for callers outside this module.
pub(crate) fn accept_slot_name(name: &str) -> Result<()> {
    model::accept_name(name)
}

/// Store a named secret under the data-root sealed-slot store.
/// Seals and saves atomically via same-dir temp -> sync_all -> rename.
pub fn set_slot(data_root: &std::path::Path, name: &str, secret: &str) -> std::result::Result<(), String> {
    model::accept_name(name)?;
    model::accept_secret(secret)?;
    let key = data_root_key(data_root)?;
    let sealed = crate::state_crypto::seal(secret.as_bytes(), &key)?;
    let encoded = crate::network::b64(&sealed);
    let mut slots = load_disk_slots(data_root)?;
    let replacing = slots.iter().any(|slot| slot.name == name);
    if !replacing && slots.len() >= model::MAX_SLOTS {
        return Err("sealed slots are full".into());
    }
    model::store(&mut slots, name, &encoded)?;
    save_disk_slots(data_root, &slots)
}

/// Unseal a named slot in memory for native runtime injection only.
/// Never expose this as a model-facing reveal action.
pub fn get_slot(data_root: &std::path::Path, name: &str) -> std::result::Result<Option<String>, String> {
    model::accept_name(name)?;
    let slots = load_disk_slots(data_root)?;
    let Some(slot) = slots.iter().find(|slot| slot.name == name) else {
        return Ok(None);
    };
    let key = data_root_key(data_root)?;
    let sealed = crate::network::unbase64(&slot.sealed).map_err(|_| "sealed slot is not readable".to_string())?;
    let plain = crate::state_crypto::open(&sealed, &key)?;
    String::from_utf8(plain).map(Some).map_err(|_| "sealed slot is not valid text".into())
}

/// Names only; never values.
pub fn list_slot_names(data_root: &std::path::Path) -> std::result::Result<Vec<String>, String> {
    Ok(load_disk_slots(data_root)?.into_iter().map(|slot| slot.name).collect())
}

/// Delete a named slot. Returns whether a slot was removed.
pub fn delete_slot(data_root: &std::path::Path, name: &str) -> std::result::Result<bool, String> {
    model::accept_name(name)?;
    let mut slots = load_disk_slots(data_root)?;
    let before = slots.len();
    slots.retain(|slot| slot.name != name);
    if slots.len() == before {
        return Ok(false);
    }
    save_disk_slots(data_root, &slots)?;
    Ok(true)
}

fn load_active_slot_pairs(data_root: &std::path::Path) -> Vec<(String, String)> {
    let Ok(names) = list_slot_names(data_root) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for name in names {
        if let Ok(Some(secret)) = get_slot(data_root, &name) {
            pairs.push((name, secret));
        }
    }
    pairs
}

fn encode_hex(bytes: &[u8], upper: bool) -> String {
    bytes
        .iter()
        .map(|byte| {
            if upper {
                format!("{byte:02X}")
            } else {
                format!("{byte:02x}")
            }
        })
        .collect()
}

fn encode_b64_alphabet(bytes: &[u8], url_safe: bool, pad: bool) -> String {
    let table = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | (chunk.get(2).copied().unwrap_or(0) as u32);
        for i in 0..4 {
            if i > chunk.len() {
                if pad {
                    out.push('=');
                }
            } else {
                out.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
    }
    out
}

fn encode_percent(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn encode_form(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(byte as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn secret_forms(secret: &str) -> Vec<String> {
    let bytes = secret.as_bytes();
    let mut forms = vec![
        secret.to_string(),
        encode_hex(bytes, false),
        encode_hex(bytes, true),
        encode_b64_alphabet(bytes, false, true),
        encode_b64_alphabet(bytes, false, false),
        encode_b64_alphabet(bytes, true, true),
        encode_b64_alphabet(bytes, true, false),
        encode_percent(bytes),
        encode_form(bytes),
    ];
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
    forms.dedup();
    forms.retain(|form| !form.is_empty());
    forms
}

fn placeholder(name: &str) -> String {
    format!("{{{{SLOT:{name}}}}}")
}

/// Deterministically strip every listed secret value (plaintext, lower/upper hex,
/// standard and URL-safe base64 with and without padding, and percent/URL-encoded
/// forms), replacing each occurrence with `{{SLOT:<name>}}`.
pub fn scrub_secrets_with_slots(input: &str, slots: &[(String, String)]) -> String {
    let mut ordered: Vec<&(String, String)> = slots.iter().collect();
    ordered.sort_by_key(|(name, secret)| (std::cmp::Reverse(secret.len()), name.as_str()));
    let mut out = input.to_string();
    for (name, secret) in ordered {
        if secret.is_empty() {
            continue;
        }
        let marker = placeholder(name);
        for form in secret_forms(secret) {
            out = out.replace(&form, &marker);
        }
    }
    out
}

/// Scrub using every active slot under [`default_data_root`].
pub fn scrub_secrets(input: &str) -> String {
    scrub_secrets_for_root(&default_data_root(), input)
}

/// Scrub using every active slot under `data_root`.
pub fn scrub_secrets_for_root(data_root: &std::path::Path, input: &str) -> String {
    scrub_secrets_with_slots(input, &load_active_slot_pairs(data_root))
}

/// True when any encoding form of any listed secret remains in `input`.
pub fn contains_any_secret_with_slots(input: &str, slots: &[(String, String)]) -> bool {
    for (_, secret) in slots {
        if secret.is_empty() {
            continue;
        }
        for form in secret_forms(secret) {
            if input.contains(&form) {
                return true;
            }
        }
    }
    false
}

/// True when any active slot under [`default_data_root`] remains in `input`.
pub fn contains_any_secret(input: &str) -> bool {
    contains_any_secret_for_root(&default_data_root(), input)
}

/// True when any active slot under `data_root` remains in `input`.
pub fn contains_any_secret_for_root(data_root: &std::path::Path, input: &str) -> bool {
    contains_any_secret_with_slots(input, &load_active_slot_pairs(data_root))
}

/// Confirm scrubbed text retains zero secret byte sequences for the given slots.
pub(crate) fn verify_scrubbed(input: &str, slots: &[(String, String)]) -> Result<()> {
    if contains_any_secret_with_slots(input, slots) {
        Err("scrubbed output still contains a secret encoding".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod data_root_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn scratch() -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let mut root = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        for _ in 0..8 {
            if root.join("core").join("lib.rs").is_file() {
                break;
            }
            if !root.pop() {
                break;
            }
        }
        let path = root.join("output").join("checks").join(format!(
            "sealed_slot_test_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn set_get_list_delete_round_trip() {
        let root = scratch();
        set_slot(&root, "device-token", "Secret/Value+42").unwrap();
        assert_eq!(list_slot_names(&root).unwrap(), vec!["device-token".to_string()]);
        assert_eq!(get_slot(&root, "device-token").unwrap().as_deref(), Some("Secret/Value+42"));
        assert!(delete_slot(&root, "device-token").unwrap());
        assert!(!delete_slot(&root, "device-token").unwrap());
        assert!(get_slot(&root, "device-token").unwrap().is_none());
        assert!(list_slot_names(&root).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scrub_secrets_strips_plaintext_hex_base64_and_url_forms() {
        let root = scratch();
        let secret = "Secret/Value+42";
        set_slot(&root, "device-token", secret).unwrap();
        let slots = vec![("device-token".to_string(), secret.to_string())];
        let bytes = secret.as_bytes();
        let messy = format!(
            "plain={secret} hex_lo={} hex_hi={} b64={} b64np={} ub64={} ub64np={} pct={} form={}",
            encode_hex(bytes, false),
            encode_hex(bytes, true),
            encode_b64_alphabet(bytes, false, true),
            encode_b64_alphabet(bytes, false, false),
            encode_b64_alphabet(bytes, true, true),
            encode_b64_alphabet(bytes, true, false),
            encode_percent(bytes),
            encode_form(bytes),
        );
        assert!(contains_any_secret_with_slots(&messy, &slots));
        let scrubbed = scrub_secrets_with_slots(&messy, &slots);
        assert!(!contains_any_secret_with_slots(&scrubbed, &slots));
        verify_scrubbed(&scrubbed, &slots).unwrap();
        assert!(scrubbed.contains("{{SLOT:device-token}}"));
        assert!(!scrubbed.contains(secret));
        let from_root = scrub_secrets_for_root(&root, &messy);
        assert!(!contains_any_secret_for_root(&root, &from_root));
        assert!(from_root.contains("{{SLOT:device-token}}"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_data_root_never_cwd_or_tmp() {
        let root = default_data_root();
        let display = root.display().to_string();
        assert!(!display.is_empty());
        assert_ne!(root, std::path::PathBuf::from("."));
        assert_ne!(root, std::path::PathBuf::from("/tmp"));
        assert!(!display.starts_with("/tmp/"));
        assert!(!display.starts_with("/tmp\\"));
    }
}
