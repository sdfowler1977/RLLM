//! Runtime playbook / learned-tool registry with on-disk persistence.
//!
//! Vendor-specific control is not a built-in REA surface. When reverse engineering
//! figures out a protocol, the harness installs a playbook here and later runs reuse it.
use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::{text, get};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn store_path() -> Result<PathBuf> {
    // Same directory peer sync reads, so an install and a pull share one registry.
    // On Android that directory is the app files directory once the activity records it.
    let mut dir = super::peer_sync::learned_dir()?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Could not persist playbooks: {e}"))?;
    dir.push("playbooks.json");
    Ok(dir)
}

fn rows_of(json: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let rows = match get(json, "playbooks") { Arr(values) => values.clone(), _ => Vec::new() };
    for row in rows {
        let name = text(&row, "name");
        let description = text(&row, "description");
        if !name.is_empty() { out.push((name.to_string(), description.to_string())); }
    }
    out
}

/// Name and description pairs from a playbook file. Extra fields, including an
/// absent `updated` timestamp, are ignored so an older file still loads.
pub(crate) fn load_playbooks(path: &Path) -> Vec<(String, String)> {
    let Ok(raw) = std::fs::read_to_string(path) else { return Vec::new(); };
    let Ok(json) = parse(&raw) else { return Vec::new(); };
    rows_of(&json)
}

fn load() -> Vec<(String, String)> {
    store_path().map(|path| load_playbooks(&path)).unwrap_or_default()
}

fn now_stamp() -> Json {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    Num(secs.to_string())
}

fn load_document(path: &Path) -> Json {
    let Ok(raw) = std::fs::read_to_string(path) else { return obj(vec![("playbooks", Arr(vec![]))]); };
    match parse(&raw) {
        Ok(value @ Obj(_)) => value,
        _ => obj(vec![("playbooks", Arr(vec![]))]),
    }
}

/// Replace the playbook list and keep every other field already on the file.
fn save_document(path: &Path, doc: &Json) -> Result<()> {
    super::peer_sync::atomic_write(path, doc.string().as_bytes())
        .map_err(|e| format!("Could not persist playbooks: {e}"))
}

/// Install a previously figured-out playbook by name.
pub fn install(name: &str, description: &str) -> Result<Json> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        return Err("Playbook name is not usable".into());
    }
    if !matches!(name, "tuya_local" | "samsung_tv" | "lg_tv") {
        return Err(format!(
            "No bundled playbook named {name} is available to install; use device_tool action=install for REA GAP-8 artifact bundles"
        ));
    }
    let description = if description.trim().is_empty() {
        match name {
            "tuya_local" => "Local Tuya LAN protocol playbook (discover/status/control).".to_string(),
            "samsung_tv" => "Samsung Smart TV LAN playbook (info/app/pair/key/upnp/wake).".to_string(),
            "lg_tv" => "LG webOS TV LAN playbook (wake/pair/button/volume/power/app/info).".to_string(),
            _ => "Installed playbook.".to_string(),
        }
    } else {
        description.trim().chars().take(512).collect()
    };
    let path = store_path()?;
    let mut doc = load_document(&path);
    let stamp = now_stamp();
    let mut rows = match get(&doc, "playbooks") { Arr(values) => values.clone(), _ => Vec::new() };
    let mut found = false;
    for row in &mut rows {
        if text(row, "name") == name {
            if let Obj(fields) = row {
                fields.insert("description".into(), s(&description));
                fields.insert("updated".into(), stamp.clone());
            }
            found = true;
            break;
        }
    }
    if !found {
        rows.push(obj(vec![("name", s(name)), ("description", s(&description)), ("updated", stamp)]));
    }
    if let Obj(fields) = &mut doc {
        fields.insert("playbooks".into(), Arr(rows));
    }
    save_document(&path, &doc)?;
    Ok(obj(vec![("installed", Bool(true)), ("name", s(name)), ("description", s(&description)), ("store", s(&path.display().to_string()))]))
}

pub fn list() -> Json {
    Arr(load().into_iter().map(|(n,d)| obj(vec![("name", s(&n)), ("description", s(&d))])).collect())
}

pub fn installed(name: &str) -> bool {
    load().iter().any(|(n, _)| n == name)
}

pub fn run(name: &str, a: &Json) -> Option<Result<Json>> {
    match name {
        "tuya_discover" | "tuya_status" | "tuya_control" => {
            if !installed("tuya_local") {
                return Some(Err("Playbook tuya_local is not installed; discover the protocol, then install_playbook name=tuya_local before control".into()));
            }
            Some(super::tuya_local::run(name, a))
        }
        "samsung_tv_info" | "samsung_tv_app" | "samsung_tv_pair" | "samsung_tv_key" | "samsung_tv_upnp" | "samsung_tv_wake" => {
            if !installed("samsung_tv") {
                return Some(Err("Playbook samsung_tv is not installed; discover the protocol, then install_playbook name=samsung_tv before control".into()));
            }
            Some(super::samsung_tv::run(name, a))
        }
        "lg_tv_wake" | "lg_tv_pair" | "lg_tv_button" | "lg_tv_volume" | "lg_tv_power" | "lg_tv_app" | "lg_tv_info" => {
            if !installed("lg_tv") {
                return Some(Err("Playbook lg_tv is not installed; discover the protocol, then install_playbook name=lg_tv before control".into()));
            }
            Some(super::lg_tv::run(name, a))
        }
        _ => None,
    }
}

/// Tool definitions the model can see before a playbook is installed. run() still requires install.
pub fn catalog() -> Vec<Json> {
    let mut tools = super::tuya_local::definitions();
    tools.extend(super::samsung_tv::definitions());
    tools.extend(super::lg_tv::definitions());
    tools
}

pub fn input_schema(name: &str) -> Result<Json> {
    match name {
        "tuya_discover" | "tuya_status" | "tuya_control" => {
            if !installed("tuya_local") { return Err("Playbook tuya_local is not installed".into()); }
            super::tuya_local::input_schema(name)
        }
        "samsung_tv_info" | "samsung_tv_app" | "samsung_tv_pair" | "samsung_tv_key" | "samsung_tv_upnp" | "samsung_tv_wake" => {
            if !installed("samsung_tv") { return Err("Playbook samsung_tv is not installed".into()); }
            super::samsung_tv::input_schema(name)
        }
        "lg_tv_wake" | "lg_tv_pair" | "lg_tv_button" | "lg_tv_volume" | "lg_tv_power" | "lg_tv_app" | "lg_tv_info" => {
            if !installed("lg_tv") { return Err("Playbook lg_tv is not installed".into()); }
            super::lg_tv::input_schema(name)
        }
        _ => Err(format!("Unknown learned tool {name}")),
    }
}
