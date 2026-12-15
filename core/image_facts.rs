//! Facts from a local PNG or JPEG. Challenge solving is refused.

use super::*;

#[path = "image_facts_model.rs"]
mod model;

pub(super) const TOOL: &str = "image_facts";
pub(super) const REFERENCE: &str = "image_facts(action:facts, path) reads one local PNG or JPEG and returns header facts: dimensions, color, bit depth, and uncompressed text. A relative path is resolved against the open workspace root before the file is read. An absolute path is read as given. Compressed text chunks are counted and not decoded. Creator-identity keywords are omitted. action solve, or an intent that asks to solve a challenge or captcha, is refused and does not guess an answer. The read does not open a connection.";

pub(super) fn validate(args: &Json) -> Result<()> {
    let (action, intent, path) = parsed(args)?;
    model::refuse_challenge(&action, &intent)?;
    if path.is_empty() {
        return Err("Image path is required".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only_action(&text(args, "action"))
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    let (action, intent, path) = parsed(args)?;
    model::refuse_challenge(&action, &intent)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    let path_on_disk = resolve_image_path(st, &path)?;
    let facts = model::facts_from_path(&path_on_disk)?;
    let text = facts
        .text
        .iter()
        .map(|item| obj(vec![("keyword", s(&item.keyword)), ("value", s(&item.value))]))
        .collect();
    Ok(obj(vec![
        ("path", s(&path)),
        ("format", s(facts.format)),
        ("width", Num(facts.width.to_string())),
        ("height", Num(facts.height.to_string())),
        ("bit_depth", Num(facts.bit_depth.to_string())),
        ("color", s(facts.color)),
        ("components", Num(facts.components.to_string())),
        ("alpha", Bool(facts.alpha)),
        ("interlaced", Bool(facts.interlaced)),
        ("byte_len", Num(facts.byte_len.to_string())),
        ("text", Arr(text)),
        ("compressed_text", Num(facts.compressed_text.to_string())),
        ("samples", s(facts.samples)),
    ])
    .string())
}

fn parsed(args: &Json) -> Result<(String, String, String)> {
    let Obj(fields) = args else { return Err("Image arguments must be an object".into()) };
    let allowed = ["action", "path", "intent"];
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected image arguments".into());
    }
    let action = text(args, "action");
    if action.is_empty() {
        return Err("Image action is required".into());
    }
    let intent = if get(args, "intent") == &Null { String::new() } else { bounded(args, "intent")? };
    let path = if get(args, "path") == &Null { String::new() } else { bounded(args, "path")? };
    Ok((action, intent, path))
}

fn bounded(args: &Json, key: &str) -> Result<String> {
    let value = get(args, key).text().map_err(|_| format!("Image {key} must be text"))?;
    if value.chars().any(char::is_control) || value.len() > model::MAX_PATH {
        return Err(format!("Image {key} is too long or contains a control character"));
    }
    Ok(value.trim().to_string())
}

/// A relative image path is joined to the open workspace before any read.
/// The process working directory is not a root. Parent segments and a
/// symlink that leaves the workspace are refused. An absolute path is unchanged.
fn resolve_image_path(st: &Json, path: &str) -> Result<String> {
    let raw = std::path::Path::new(path);
    if raw.is_absolute() {
        return Ok(path.to_string());
    }
    if path.contains('\\') {
        return Err("Image path must stay inside the workspace".into());
    }
    let root = text(st, "approval_root");
    if root.is_empty() {
        return Err("Open a workspace before reading a relative image path".into());
    }
    let root_path = std::path::Path::new(&root);
    if !root_path.is_absolute() {
        return Err("Workspace root is not an absolute directory".into());
    }
    let mut parts = Vec::new();
    for component in raw.components() {
        match component {
            std::path::Component::Normal(part) => {
                let name = part.to_string_lossy();
                if name.is_empty() || name.contains('\0') || name == "." || name == ".." {
                    return Err("Image path must stay inside the workspace".into());
                }
                parts.push(part.to_os_string());
            }
            std::path::Component::CurDir => {}
            _ => return Err("Image path must stay inside the workspace".into()),
        }
    }
    if parts.is_empty() {
        return Err("Image path is required".into());
    }
    let mut joined = root_path.to_path_buf();
    for part in &parts {
        joined.push(part);
    }
    let root_real = std::fs::canonicalize(root_path).map_err(|_| "Workspace root is not readable".to_string())?;
    let mut ancestor = joined.clone();
    while !ancestor.exists() {
        if !ancestor.pop() {
            return Err("Image file is not readable".into());
        }
    }
    let ancestor_real = std::fs::canonicalize(&ancestor).map_err(|_| "Image file is not readable".to_string())?;
    if ancestor_real != root_real && !ancestor_real.starts_with(&root_real) {
        return Err("Image path must stay inside the workspace".into());
    }
    Ok(joined.to_string_lossy().into_owned())
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down_with_zero_prompts_for_image_facts() {
        for action in ["facts", "solve"] {
            let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s(action))]))]);
            let yolo = obj(vec![("permission_mode", s("yolo"))]);
            assert!(!harness_rules::review_required(&yolo, &pending), "{action}");
            assert!(permissions::stands_down(&yolo, &pending), "{action}");
            let limited = obj(vec![("permission_mode", s("limited"))]);
            assert!(permissions::stands_down(&limited, &pending), "{action}");
            let review = obj(vec![("permission_mode", s("review"))]);
            assert!(!permissions::stands_down(&review, &pending), "{action}");
        }
    }
}
