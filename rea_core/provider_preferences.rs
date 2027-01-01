//! Provider preferences shared by the CLI and the MCP server.
//!
//! A preference is one provider path the analyst set once. The process
//! environment wins over the saved file and an automatic detection is the last
//! resort, so `resolve` reports one value for a name from either source.
//!
//! The saved file lives under the user's configuration directory and holds a
//! flat object of preference names to values. Nothing outside that file and
//! the environment is written.
//!
//! Only the `provider-preferences` command reads the saved file. A provider
//! reads the process environment, so the saved file reaches a provider through
//! `apply_to_environment`, which merges the saved values into the environment
//! without overwriting one that is already there. Nothing calls it yet: the
//! merge belongs in the process start-up of `core/service.rs`, which this lane
//! does not own, and until it runs there the MCP server sees only the
//! environment.

use crate::Json;
use crate::JsonObject;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The directory the saved preferences live in.
pub const CONFIG_DIRECTORY_NAME: &str = "rea";
/// The file the saved preferences live in.
pub const CONFIG_FILE_NAME: &str = "rea.json";

/// One preference the analyst can set.
pub struct Preference {
    /// The name the analyst sets and the environment variable that overrides it.
    pub name: &'static str,
    /// The provider the preference belongs to.
    pub provider: &'static str,
    /// What the value points at.
    pub kind: &'static str,
    /// Whether the value has to be an absolute path.
    pub absolute_required: bool,
    /// The executable that locates the value when nothing is set, with the
    /// number of leading path elements to keep.
    ///
    /// A setting that names a directory is located through an executable that
    /// directory holds and then walked back to the directory, so any of the
    /// listed names locates it.
    pub detector: Option<(&'static [&'static str], usize)>,
}

/// The preferences the analyst can set.
pub const PREFERENCES: &[Preference] = &[
    Preference {
        name: "GHIDRA_INSTALL_DIR",
        provider: "ghidra",
        kind: "path",
        absolute_required: false,
        detector: Some((&["analyzeHeadless"], 2)),
    },
    Preference {
        name: "JAVA_HOME",
        provider: "java",
        kind: "path",
        absolute_required: false,
        detector: Some((&["java"], 2)),
    },
    Preference {
        name: "REA_IDA_MCP_CONFIG",
        provider: "ida",
        kind: "path",
        absolute_required: false,
        detector: None,
    },
    Preference {
        name: "REA_ILSPY_CMD_PATH",
        provider: "ilspy",
        kind: "path",
        absolute_required: false,
        detector: Some((&["ilspycmd"], 0)),
    },
    Preference {
        name: "REA_JADX_MCP_JAR",
        provider: "jadx",
        kind: "path",
        absolute_required: true,
        detector: None,
    },
    Preference {
        name: "REA_GHIDRA_NATIVEAOT_JAR",
        provider: "ghidra",
        kind: "path",
        absolute_required: false,
        detector: None,
    },
    Preference {
        name: "REA_WABT_BIN_DIRECTORY",
        provider: "wabt",
        kind: "path",
        absolute_required: true,
        detector: Some((&["wasm-validate", "wasm-objdump", "wasm2wat"], 1)),
    },
    Preference {
        name: "HOPPER_LAUNCHER_PATH",
        provider: "hopper",
        kind: "path",
        absolute_required: false,
        detector: None,
    },
];

/// Where the saved preferences live.
pub fn config_path() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => home_directory()?.join(".config"),
    };
    Some(base.join(CONFIG_DIRECTORY_NAME).join(CONFIG_FILE_NAME))
}

/// The preference with this name.
pub fn preference(name: &str) -> Option<&'static Preference> {
    PREFERENCES.iter().find(|item| item.name == name)
}

/// The value of one preference and where it came from.
pub struct Resolved {
    pub name: &'static str,
    pub provider: &'static str,
    pub value: Option<String>,
    pub source: &'static str,
}

/// Resolve every preference, the environment first and the saved file next.
pub fn resolve_all() -> Vec<Resolved> {
    let saved = load_saved().unwrap_or_default();
    PREFERENCES
        .iter()
        .map(|preference| {
            if let Some(value) = non_empty_env(preference.name) {
                return Resolved {
                    name: preference.name,
                    provider: preference.provider,
                    value: Some(value),
                    source: "env",
                };
            }
            if let Some(value) = saved.get(preference.name) {
                return Resolved {
                    name: preference.name,
                    provider: preference.provider,
                    value: Some(value.clone()),
                    source: "config",
                };
            }
            let detected = preference.detector.and_then(detect);
            let source = if detected.is_some() { "auto-detect" } else { "unset" };
            Resolved {
                name: preference.name,
                provider: preference.provider,
                value: detected,
                source,
            }
        })
        .collect()
}

/// The value of one preference and where it came from.
pub fn resolve(name: &str) -> Result<Resolved, String> {
    let preference = preference(name).ok_or_else(|| {
        format!(
            "{name} is not a known preference. Known preferences: {}.",
            PREFERENCES
                .iter()
                .map(|item| item.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    resolve_all()
        .into_iter()
        .find(|item| item.name == preference.name)
        .ok_or_else(|| format!("{name} is not a known preference."))
}

/// Put the saved preferences into the process environment.
///
/// A saved preference is a default, so a value the environment already holds
/// is left alone and only the names the saved file adds are set. The result is
/// how many names were added. This is the step that carries a saved
/// preference to a provider, because a provider reads the environment and not
/// the saved file.
pub fn apply_to_environment() -> usize {
    let saved = load_saved().unwrap_or_default();
    let mut applied = 0;
    for preference in PREFERENCES {
        if non_empty_env(preference.name).is_some() {
            continue;
        }
        if let Some(value) = saved.get(preference.name) {
            std::env::set_var(preference.name, value);
            applied += 1;
        }
    }
    applied
}

/// Save one preference value.
pub fn set(name: &str, value: &str) -> Result<Json, String> {
    let preference = preference(name).ok_or_else(|| {
        format!(
            "{name} is not a known preference. Known preferences: {}.",
            PREFERENCES
                .iter()
                .map(|item| item.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    if value.trim().is_empty() {
        return Err(format!("{name} needs a non-empty value."));
    }
    if preference.absolute_required && !Path::new(value).is_absolute() {
        return Err(format!(
            "{name} needs an absolute path, because the provider reads it from a working directory it chooses."
        ));
    }
    let path = config_path().ok_or_else(|| {
        "The configuration directory could not be located, so no preference was saved.".to_string()
    })?;
    let mut saved = load_saved().unwrap_or_default();
    saved.insert(name.to_string(), value.to_string());
    write_saved(&path, &saved)?;
    Ok(crate::obj(vec![
        ("path", Json::Str(path.to_string_lossy().into_owned())),
        ("saved", Json::Str(name.to_string())),
        ("value", Json::Str(value.to_string())),
        (
            "source",
            Json::Str(if non_empty_env(name).is_some() { "env" } else { "config" }.to_string()),
        ),
    ]))
}

/// Remove one saved preference value.
pub fn unset(name: &str) -> Result<Json, String> {
    if preference(name).is_none() {
        return Err(format!("{name} is not a known preference."));
    }
    let path = config_path().ok_or_else(|| {
        "The configuration directory could not be located, so no preference was removed.".to_string()
    })?;
    let mut saved = load_saved().unwrap_or_default();
    let removed = saved.remove(name).is_some();
    write_saved(&path, &saved)?;
    Ok(crate::obj(vec![
        ("path", Json::Str(path.to_string_lossy().into_owned())),
        ("removed", Json::Bool(removed)),
        ("saved", Json::Str(name.to_string())),
    ]))
}

/// Every preference with its value and source.
pub fn summary() -> Json {
    let resolved = resolve_all();
    let mut settings = JsonObject::new();
    for item in &resolved {
        settings.insert(
            item.name.to_string(),
            crate::obj(vec![
                ("value", item.value.clone().map(Json::Str).unwrap_or(Json::Null)),
                ("source", Json::Str(item.source.to_string())),
                ("provider", Json::Str(item.provider.to_string())),
                (
                    "kind",
                    Json::Str(preference(item.name).map_or("unknown", |item| item.kind).to_string()),
                ),
            ]),
        );
    }
    crate::obj(vec![
        (
            "path",
            config_path()
                .map(|path| Json::Str(path.to_string_lossy().into_owned()))
                .unwrap_or(Json::Null),
        ),
        ("settings", Json::Obj(settings)),
    ])
}

/// The saved preferences, read from the configuration file.
fn load_saved() -> Result<BTreeMap<String, String>, String> {
    let Some(path) = config_path() else {
        return Ok(BTreeMap::new());
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => {
            return Err(format!(
                "The saved preferences at {} could not be read ({error}).",
                path.to_string_lossy()
            ))
        }
    };
    let value = crate::parse(&text).map_err(|error| {
        format!(
            "The saved preferences at {} are not valid JSON ({error}).",
            path.to_string_lossy()
        )
    })?;
    let Json::Obj(fields) = value else {
        return Err(format!(
            "The saved preferences at {} are not a JSON object.",
            path.to_string_lossy()
        ));
    };
    let mut saved = BTreeMap::new();
    for (key, item) in fields.iter() {
        let Json::Str(text) = item else {
            return Err(format!(
                "The saved preference {key} is not a string. Every saved preference holds one string."
            ));
        };
        saved.insert(key.clone(), text.clone());
    }
    Ok(saved)
}

/// Write the saved preferences, keeping the previous file as a backup.
fn write_saved(path: &Path, saved: &BTreeMap<String, String>) -> Result<(), String> {
    let directory = path.parent().ok_or_else(|| {
        "The configuration directory could not be located, so no preference was saved.".to_string()
    })?;
    fs::create_dir_all(directory).map_err(|error| {
        format!(
            "The configuration directory {} could not be created ({error}).",
            directory.to_string_lossy()
        )
    })?;
    let mut fields = JsonObject::new();
    for (key, value) in saved {
        fields.insert(key.clone(), Json::Str(value.clone()));
    }
    let text = Json::Obj(fields).string();
    if path.exists() {
        let _ = fs::copy(path, path.with_extension("backup"));
    }
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, text.as_bytes()).map_err(|error| {
        format!(
            "The saved preferences at {} could not be written ({error}).",
            path.to_string_lossy()
        )
    })?;
    fs::rename(&temporary, path).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        format!(
            "The saved preferences at {} could not be stored ({error}).",
            path.to_string_lossy()
        )
    })
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// Locate a value from an executable on the search path.
///
/// A setting that names a directory is located through an executable the
/// directory holds and then walked back to that directory, so the reported
/// value names a directory rather than the executable that was found.
fn detect(detector: (&[&str], usize)) -> Option<String> {
    let (executables, keep) = detector;
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let Some(found) = executables
            .iter()
            .map(|executable| directory.join(executable))
            .find(|candidate| candidate.is_file())
        else {
            continue;
        };
        let mut resolved = Some(found);
        for _ in 0..keep {
            resolved = resolved.and_then(|path| path.parent().map(PathBuf::from));
        }
        if let Some(resolved) = resolved {
            return Some(resolved.to_string_lossy().into_owned());
        }
    }
    None
}

/// The user's home directory.
pub fn home_directory() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Safety proofs for the preference store.
///
/// A saved preference has to become an environment value without displacing
/// one the environment already holds, because a provider reads the
/// environment and the environment is what the analyst set for this run.
#[cfg(test)]
mod preference_proof {
    use super::{apply_to_environment, resolve, set, PREFERENCES};
    use std::sync::{Mutex, MutexGuard};

    /// The environment is process wide, so these proofs hold one lock.
    fn serial() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// A configuration directory holding the saved preferences, held for as
    /// long as the proof runs because the environment is process wide.
    struct Fixture {
        directory: std::path::PathBuf,
        previous_config_home: Option<String>,
        _serial: MutexGuard<'static, ()>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let held = serial();
            let directory = crate::root_hygiene::test_fixture_root(&format!("rea-preferences-{name}"));
            let previous = std::env::var("XDG_CONFIG_HOME").ok();
            std::env::set_var("XDG_CONFIG_HOME", &directory);
            Self {
                directory,
                previous_config_home: previous,
                _serial: held,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            match &self.previous_config_home {
                Some(previous) => std::env::set_var("XDG_CONFIG_HOME", previous),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
            std::fs::remove_dir_all(&self.directory).ok();
        }
    }

    #[test]
    fn a_saved_preference_becomes_an_environment_value() {
        let fixture = Fixture::new("merge");
        std::env::remove_var("REA_IDA_MCP_CONFIG");
        set("REA_IDA_MCP_CONFIG", "/opt/ida/config.json").expect("the preference was saved");
        assert_eq!(
            resolve("REA_IDA_MCP_CONFIG")
                .expect("the preference resolves")
                .source,
            "config",
            "the saved file has to be the source before the merge"
        );
        assert_eq!(
            apply_to_environment(),
            1,
            "the saved file has to add exactly the one name it holds"
        );
        assert_eq!(
            std::env::var("REA_IDA_MCP_CONFIG").expect("the merge set the value"),
            "/opt/ida/config.json",
            "a saved preference has to reach the environment a provider reads"
        );
        assert_eq!(
            resolve("REA_IDA_MCP_CONFIG")
                .expect("the preference resolves")
                .source,
            "env",
            "after the merge the environment carries the value"
        );
        std::env::remove_var("REA_IDA_MCP_CONFIG");
        drop(fixture);
    }

    #[test]
    fn an_environment_value_is_never_overwritten_by_the_saved_file() {
        let fixture = Fixture::new("keep-env");
        std::env::set_var("REA_JADX_MCP_JAR", "/from/env/jadx.jar");
        set("REA_JADX_MCP_JAR", "/from/config/jadx.jar").expect("the preference was saved");
        assert_eq!(
            apply_to_environment(),
            0,
            "a name the environment already holds is not added again"
        );
        assert_eq!(
            std::env::var("REA_JADX_MCP_JAR").expect("the environment holds a value"),
            "/from/env/jadx.jar",
            "the environment has to win over the saved file"
        );
        assert_eq!(
            resolve("REA_JADX_MCP_JAR")
                .expect("the preference resolves")
                .source,
            "env",
            "the environment has to stay the source"
        );
        std::env::remove_var("REA_JADX_MCP_JAR");
        drop(fixture);
    }

    #[test]
    fn every_preference_name_is_a_valid_environment_name() {
        for preference in PREFERENCES {
            assert!(
                !preference.name.is_empty()
                    && preference
                        .name
                        .chars()
                        .all(|character| character.is_ascii_uppercase()
                            || character.is_ascii_digit()
                            || character == '_')
                    && !preference.name.chars().next().is_some_and(|first| first.is_ascii_digit()),
                "{} is not a valid environment variable name",
                preference.name
            );
        }
    }
}
