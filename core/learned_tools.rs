//! Runtime playbook / learned-tool registry with on-disk persistence.
//!
//! Vendor-specific control is not a built-in REA surface. When reverse engineering
//! figures out a protocol, the harness installs a playbook here and later runs reuse it.
use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::{text, get};
use std::path::PathBuf;

fn store_path() -> PathBuf {
    // Prefer the product data directory so installs survive process restarts.
    let mut dir = if let Ok(base) = std::env::var("LOCALAPPDATA") {
        if !base.is_empty() { PathBuf::from(base).join("rllm").join("learned") } else { PathBuf::from(".").join("learned") }
    } else {
        PathBuf::from(".").join("learned")
    };
    let _ = std::fs::create_dir_all(&dir);
    dir.push("playbooks.json");
    dir
}

fn load() -> Vec<(String, String)> {
    let path = store_path();
    let Ok(raw) = std::fs::read_to_string(&path) else { return Vec::new(); };
    let Ok(json) = parse(&raw) else { return Vec::new(); };
    let mut out = Vec::new();
    let rows = match get(&json, "playbooks") { Arr(values) => values.clone(), _ => Vec::new() };
    for row in rows {
        let name = text(&row, "name");
        let description = text(&row, "description");
        if !name.is_empty() { out.push((name.to_string(), description.to_string())); }
    }
    out
}

fn save(rows: &[(String, String)]) -> Result<()> {
    let path = store_path();
    if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
    let playbooks = Arr(rows.iter().map(|(n,d)| obj(vec![("name", s(n)), ("description", s(d))])).collect());
    let body = obj(vec![("playbooks", playbooks)]).string();
    std::fs::write(&path, body).map_err(|e| format!("Could not persist playbooks: {e}"))?;
    Ok(())
}

/// Install a previously figured-out playbook by name.
pub fn install(name: &str, description: &str) -> Result<Json> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        return Err("Playbook name is not usable".into());
    }
    if !matches!(name, "tuya_local" | "samsung_tv") {
        return Err(format!("No bundled playbook named {name} is available to install"));
    }
    let description = if description.trim().is_empty() {
        match name {
            "tuya_local" => "Local Tuya LAN protocol playbook (discover/status/control).".to_string(),
            "samsung_tv" => "Samsung Smart TV LAN playbook (info/app/pair/key/upnp).".to_string(),
            _ => "Installed playbook.".to_string(),
        }
    } else {
        description.trim().chars().take(512).collect()
    };
    let mut rows = load();
    if let Some((_, d)) = rows.iter_mut().find(|(n, _)| n == name) {
        *d = description.clone();
    } else {
        rows.push((name.to_string(), description.clone()));
    }
    save(&rows)?;
    Ok(obj(vec![("installed", Bool(true)), ("name", s(name)), ("description", s(&description)), ("store", s(&store_path().display().to_string()))]))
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
        "samsung_tv_info" | "samsung_tv_app" | "samsung_tv_pair" | "samsung_tv_key" | "samsung_tv_upnp" => {
            if !installed("samsung_tv") {
                return Some(Err("Playbook samsung_tv is not installed; discover the protocol, then install_playbook name=samsung_tv before control".into()));
            }
            Some(super::samsung_tv::run(name, a))
        }
        _ => None,
    }
}

pub fn input_schema(name: &str) -> Result<Json> {
    match name {
        "tuya_discover" | "tuya_status" | "tuya_control" => {
            if !installed("tuya_local") { return Err("Playbook tuya_local is not installed".into()); }
            super::tuya_local::input_schema(name)
        }
        "samsung_tv_info" | "samsung_tv_app" | "samsung_tv_pair" | "samsung_tv_key" | "samsung_tv_upnp" => {
            if !installed("samsung_tv") { return Err("Playbook samsung_tv is not installed".into()); }
            super::samsung_tv::input_schema(name)
        }
        _ => Err(format!("Unknown learned tool {name}")),
    }
}
