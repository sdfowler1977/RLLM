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
