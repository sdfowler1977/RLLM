//! Per-source intake marker. The marker moves only after a usable page.
//! This tool does not dial, and it does not store a feed secret.

use super::*;

#[path = "feed_mark_model.rs"]
mod model;

pub(super) const TOOL: &str = "feed_mark";
pub(super) const REFERENCE: &str = "feed_mark(action,...) stores one marker per named intake source. action set takes name, marker, status ok|partial|failed, and error when status is failed. ok and partial replace the marker. failed keeps the previous marker and records the error. action get takes name. action list returns every source. The call does not dial and does not open a dialog.";

const KEY: &str = "feed_mark";

fn load(st: &Json) -> Vec<model::Source> {
    array(get(st, KEY), "sources")
        .iter()
        .filter_map(|row| {
            let name = text(row, "name");
            if name.is_empty() {
                return None;
            }
            Some(model::Source {
                name,
                marker: text(row, "marker"),
                status: text(row, "status"),
                error: text(row, "error"),
            })
        })
        .take(model::MAX_SOURCES)
        .collect()
}

fn save(st: &mut Json, sources: &[model::Source]) {
    let rows = sources
        .iter()
        .map(|source| {
            obj(vec![
                ("name", s(&source.name)),
                ("marker", s(&source.marker)),
                ("status", s(&source.status)),
                ("error", s(&source.error)),
            ])
        })
        .collect();
    put(st, KEY, obj(vec![("sources", Arr(rows))]));
}

fn source_json(source: &model::Source) -> Json {
    obj(vec![
        ("name", s(&source.name)),
        ("marker", s(&source.marker)),
        ("status", s(&source.status)),
        ("error", s(&source.error)),
        ("advanced", Bool(source.status != "failed")),
    ])
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action"],
        "get" => &["action", "name"],
        "set" => &["action", "name", "marker", "status", "error"],
        _ => return Err("Choose list, get, or set for the feed mark".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Feed mark arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected feed mark arguments".into());
    }
    if matches!(action.as_str(), "get" | "set") {
        model::accept_name(&text(args, "name"))?;
    }
    if action == "set" {
        model::apply(None, &text(args, "name"), &text(args, "marker"), &text(args, "status"), &text(args, "error"))?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "get")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let mut sources = load(st);
    let document = match action.as_str() {
        "list" => {
            let rows = sources.iter().map(source_json).collect();
            obj(vec![("action", s("list")), ("sources", Arr(rows)), ("prompt", Bool(false))])
        }
        "get" => {
            let name = text(args, "name").trim().to_string();
            match sources.iter().find(|source| source.name == name) {
                Some(source) => obj(vec![("action", s("get")), ("source", source_json(source)), ("prompt", Bool(false))]),
                None => obj(vec![("action", s("get")), ("found", Bool(false)), ("name", s(&name)), ("prompt", Bool(false))]),
            }
        }
        "set" => {
            let name = text(args, "name").trim().to_string();
            let previous = sources.iter().find(|source| source.name == name).cloned();
            let source = model::apply(previous.as_ref(), &name, &text(args, "marker"), &text(args, "status"), &text(args, "error"))?;
            if let Some(slot) = sources.iter_mut().find(|item| item.name == name) {
                *slot = source.clone();
            } else {
                if sources.len() >= model::MAX_SOURCES {
                    return Err("feed marks are full".into());
                }
                sources.push(source.clone());
            }
            save(st, &sources);
            obj(vec![("action", s("set")), ("source", source_json(&source)), ("prompt", Bool(false))])
        }
        _ => return Err("Choose list, get, or set for the feed mark".into()),
    };
    Ok(document.string())
}
