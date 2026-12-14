//! Tool child environment. Secret-shaped names are removed from the child
//! that runs a tool. The parent process keeps its own variables.

use super::*;

#[path = "shell_env_model.rs"]
mod model;

pub(super) const TOOL: &str = "shell_env";
pub(super) const REFERENCE: &str = "shell_env(action) reports which environment names are removed from a tool child. action status returns the name patterns. action filter takes names, an array of variable names and never values, and returns kept and removed. Secret-shaped names are removed when a tool child starts. Ordinary names stay. This tool does not open a review dialog.";

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "status" => &["action"],
        "filter" => &["action", "names"],
        _ => return Err("Choose status or filter for the child environment".into()),
    })
}

fn names_of(args: &Json) -> Result<Vec<String>> {
    let items = get(args, "names").array().map_err(|_| "names must be an array".to_string())?;
    if items.is_empty() || items.len() > 64 {
        return Err("names must hold 1 to 64 entries".into());
    }
    let mut out = Vec::new();
    for item in items {
        let name = item.text().map_err(|_| "each name must be text".to_string())?;
        if !model::name_ok(name) {
            return Err("each name must be 1 to 128 letters, digits, or underscores".into());
        }
        out.push(name.to_string());
    }
    Ok(out)
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Child environment arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected child environment arguments".into());
    }
    if action == "filter" {
        names_of(args)?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "status" | "filter")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let document = if action == "status" {
        obj(vec![
            ("action", s("status")),
            ("patterns", Arr(model::PATTERNS.iter().map(|item| s(item)).collect())),
            ("values_included", Bool(false)),
        ])
    } else {
        let names = names_of(args)?;
        let pairs: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "")).collect();
        let kept_pairs = model::child_env(&pairs);
        let kept: Vec<Json> = kept_pairs.iter().map(|(name, _)| s(name)).collect();
        let removed: Vec<Json> = names.iter().filter(|name| model::secret_name(name)).map(|name| s(name)).collect();
        obj(vec![
            ("action", s("filter")),
            ("kept", Arr(kept)),
            ("removed", Arr(removed)),
        ])
    };
    Ok(document.string())
}

/// Drop secret-shaped names from a child process. The parent environment
/// is left as it is. Values are not copied into this function's result.
pub(crate) fn strip_child(command: &mut std::process::Command) {
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if model::secret_name(&name) {
            command.env_remove(&key);
        }
    }
}
