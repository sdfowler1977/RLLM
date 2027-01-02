//! The release diagnostics commands.
//!
//! Two commands live here: the provider preference store, which reads and
//! writes the saved preferences under the user's configuration directory, and
//! the registration doctor, which reads the registrations a project and a
//! client configuration hold.
//!
//! Both commands are reached through the ordinary command table, so they take
//! the same flags, the same output formats and the same help as every other
//! command.

use super::Command;
use crate::application::provider_preferences;
use crate::application::registrations;
use crate::Json;
use std::path::PathBuf;

/// The operation the provider preference command carries.
pub const PREFERENCES_OPERATION: &str = "provider_preferences";
/// The operation the registration doctor carries.
pub const REGISTRATIONS_OPERATION: &str = "doctor_registrations";

/// Run one command this module owns.
///
/// The result is absent for a command another module owns, so the caller
/// falls through to the next handler.
pub fn run(command: &Command, arguments: &Json) -> Option<Result<Json, String>> {
    match command.operation {
        PREFERENCES_OPERATION => Some(preferences(arguments)),
        REGISTRATIONS_OPERATION => Some(registration_doctor(arguments)),
        _ => None,
    }
}

/// Read and write the provider preferences.
fn preferences(arguments: &Json) -> Result<Json, String> {
    let mut actions = Vec::new();
    for entry in string_list(arguments, "set")? {
        let Some((name, value)) = entry.split_once('=') else {
            return Err(format!(
                "A preference is set as NAME=VALUE, and {entry} is not."
            ));
        };
        actions.push(provider_preferences::set(name.trim(), value.trim())?);
    }
    for entry in string_list(arguments, "unset")? {
        actions.push(provider_preferences::unset(entry.trim())?);
    }
    if let Some(name) = arguments.get("get").ok().and_then(|value| value.text().ok()) {
        let resolved = provider_preferences::resolve(name.trim())?;
        return Ok(crate::obj(vec![
            ("setting", Json::Str(resolved.name.to_string())),
            (
                "value",
                resolved.value.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            ("source", Json::Str(resolved.source.to_string())),
            ("provider", Json::Str(resolved.provider.to_string())),
        ]));
    }
    if !actions.is_empty() {
        return Ok(crate::obj(vec![
            ("status", Json::Str("complete".into())),
            ("actions", Json::Arr(actions)),
            ("summary", provider_preferences::summary()),
        ]));
    }
    Ok(provider_preferences::summary())
}

/// Report the registrations the scanned roots hold.
fn registration_doctor(arguments: &Json) -> Result<Json, String> {
    let mut roots: Vec<PathBuf> = string_list(arguments, "root")?
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if roots.is_empty() {
        roots.push(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    }
    for extra in string_list(arguments, "config_root")? {
        roots.push(PathBuf::from(extra));
    }
    let depth = arguments
        .get("depth")
        .ok()
        .and_then(|value| match value {
            Json::Num(text) => text.parse::<usize>().ok(),
            _ => None,
        })
        .unwrap_or(registrations::MAX_DEPTH)
        .clamp(1, registrations::MAX_DEPTH);
    Ok(registrations::report(&roots, depth))
}

/// The strings one argument carries.
fn string_list(arguments: &Json, key: &str) -> Result<Vec<String>, String> {
    let Some(value) = arguments.get(key).ok() else {
        return Ok(Vec::new());
    };
    let Json::Arr(items) = value else {
        return Ok(Vec::new());
    };
    let mut values = Vec::new();
    for item in items {
        let text = item
            .text()
            .map_err(|_| format!("A {key} value must be text."))?;
        values.push(text.to_string());
    }
    Ok(values)
}
