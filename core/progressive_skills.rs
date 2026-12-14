//! On-demand skill files in a fixed category registry.
//!
//! The model owns the registry, the path bound, and the resident text.
//! This wrapper reads one regular file after that check and stores the text
//! on the session. It does not add a review dialog.

use super::*;

#[path = "progressive_skills_model.rs"]
mod model;

pub(super) const TOOL: &str = "progressive_skills";
pub(super) const REFERENCE: &str = "progressive_skills(action,...) loads owner skill files on demand from a fixed set of 40 categories. The categories start empty. The owner fills markdown files in a directory they name. action categories lists each category id and summary. action load takes root, category and name, reads one markdown file inside that category, and keeps its text until unload. action unload takes category and name and drops that text. action list_loaded returns only the skills kept in this session. action note returns the context note, which names only the loaded skills. A name is one markdown file name. Parent segments, extra slashes, links and files outside the size bound are refused. No skill text is shipped with the program.";

const KEY: &str = "progressive_skills";
const LIMIT_BYTES: usize = model::MAX_RESIDENT_BYTES + 65_536;

pub(super) fn read_only(args: &Json) -> bool {
    model::action_reads_only(&text(args, "action"))
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Skill arguments must be an object".into()) };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "categories" | "list_loaded" | "note" => &["action"],
        "load" => {
            model::relative_path(&text(args, "category"), &text(args, "name"))?;
            root_ok(&text(args, "root"))?;
            &["action", "root", "category", "name"]
        }
        "unload" => {
            model::relative_path(&text(args, "category"), &text(args, "name"))?;
            &["action", "category", "name"]
        }
        _ => return Err("Choose categories, load, unload, list_loaded or note".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected skill arguments".into());
    }
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn prompt_note(st: &Json) -> String {
    match load_shelf(st) {
        Ok(shelf) => shelf.context_note(),
        Err(_) => String::new(),
    }
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    match text(args, "action").as_str() {
        "categories" => Ok(categories_json().string()),
        "list_loaded" => {
            let shelf = load_shelf(st)?;
            Ok(loaded_json(&shelf).string())
        }
        "note" => Ok(load_shelf(st)?.context_note()),
        "load" => {
            let category = text(args, "category");
            let name = text(args, "name");
            let bytes = read_file(&text(args, "root"), &category, &name)?;
            let mut shelf = load_shelf(st)?;
            shelf.load(&category, &name, &bytes)?;
            let kept = shelf.list_loaded().iter().find(|skill| skill.category == category && skill.name == name).cloned();
            store(st, &shelf)?;
            let Some(skill) = kept else { return Err("The skill did not load".into()) };
            Ok(skill_json(&skill).string())
        }
        "unload" => {
            let mut shelf = load_shelf(st)?;
            shelf.unload(&text(args, "category"), &text(args, "name"))?;
            store(st, &shelf)?;
            Ok(loaded_json(&shelf).string())
        }
        _ => Err("Choose categories, load, unload, list_loaded or note".into()),
    }
}

fn root_ok(root: &str) -> Result<()> {
    if root.is_empty() || root.len() > model::MAX_ROOT || root.contains('\0') || root.contains('\\') {
        return Err(format!("Skill root must contain 1–{} bytes", model::MAX_ROOT));
    }
    if std::path::Path::new(root).components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return Err("Skill root must not contain a parent segment".into());
    }
    Ok(())
}

fn read_file(root: &str, category: &str, name: &str) -> Result<Vec<u8>> {
    root_ok(root)?;
    let relative = model::relative_path(category, name)?;
    let root_canon = std::fs::canonicalize(root).map_err(|_| "Skill root is not a directory".to_string())?;
    if !root_canon.is_dir() {
        return Err("Skill root is not a directory".into());
    }
    let mut walk = root_canon;
    for part in relative.split('/') {
        walk.push(part);
        let meta = std::fs::symlink_metadata(&walk).map_err(|_| "Skill file is not in that category".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("Skill path must not use a link".into());
        }
    }
    let meta = std::fs::symlink_metadata(&walk).map_err(|_| "Skill file is not in that category".to_string())?;
    if !meta.file_type().is_file() {
        return Err("Skill file must be a regular file".into());
    }
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len == 0 || len > model::MAX_FILE_BYTES {
        return Err(format!("Skill file must be 1–{} bytes of text", model::MAX_FILE_BYTES));
    }
    let bytes = std::fs::read(&walk).map_err(|_| "Skill file could not be read".to_string())?;
    if bytes.is_empty() || bytes.len() > model::MAX_FILE_BYTES {
        return Err(format!("Skill file must be 1–{} bytes of text", model::MAX_FILE_BYTES));
    }
    Ok(bytes)
}

fn categories_json() -> Json {
    let rows = model::CATEGORIES
        .iter()
        .map(|item| obj(vec![("id", s(item.id)), ("summary", s(item.summary))]))
        .collect();
    obj(vec![("categories", Arr(rows)), ("count", Num(model::CATEGORIES.len().to_string()))])
}

fn skill_json(skill: &model::Skill) -> Json {
    obj(vec![
        ("category", s(&skill.category)),
        ("name", s(&skill.name)),
        ("bytes", Num(skill.text.len().to_string())),
        ("text", s(&skill.text)),
    ])
}

fn loaded_json(shelf: &model::Shelf) -> Json {
    let rows = shelf.list_loaded().iter().map(skill_json).collect();
    obj(vec![
        ("loaded", Arr(rows)),
        ("count", Num(shelf.list_loaded().len().to_string())),
        ("note", s(&shelf.context_note())),
    ])
}

fn shelf_json(shelf: &model::Shelf) -> Json {
    let rows = shelf
        .list_loaded()
        .iter()
        .map(|skill| obj(vec![("category", s(&skill.category)), ("name", s(&skill.name)), ("text", s(&skill.text))]))
        .collect();
    obj(vec![("loaded", Arr(rows))])
}

fn load_shelf(st: &Json) -> Result<model::Shelf> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(model::Shelf::new());
    }
    let Obj(fields) = document else { return Err("The skill record is not readable".into()) };
    if fields.keys().any(|key| key != "loaded") {
        return Err("The skill record is not readable".into());
    }
    let Arr(rows) = get(document, "loaded") else { return Err("The skill record is not readable".into()) };
    let mut shelf = model::Shelf::new();
    for row in rows {
        let Obj(row_fields) = row else { return Err("The skill record is not readable".into()) };
        if row_fields.keys().any(|key| !matches!(key.as_str(), "category" | "name" | "text")) {
            return Err("The skill record is not readable".into());
        }
        let body = text(row, "text");
        shelf
            .load(&text(row, "category"), &text(row, "name"), body.as_bytes())
            .map_err(|_| "The skill record is not readable".to_string())?;
    }
    Ok(shelf)
}

fn store(st: &mut Json, shelf: &model::Shelf) -> Result<()> {
    let document = shelf_json(shelf);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("Loaded skills would pass the {LIMIT_BYTES} byte record bound"));
    }
    put(st, KEY, document);
    Ok(())
}

#[cfg(test)]
#[test]
fn yolo_stands_down() {
    let proposal = obj(vec![
        ("tool", s(TOOL)),
        ("args", obj(vec![
            ("action", s("load")),
            ("category", s("scope-record")),
            ("name", s("owner-scope.md")),
            ("root", s("/home/owner/skills")),
        ])),
    ]);
    assert!(!read_only(get(&proposal, "args")));
    let yolo = obj(vec![("permission_mode", s("yolo"))]);
    assert!(!harness_rules::review_required(&yolo, &proposal));
    assert!(permissions::stands_down(&yolo, &proposal));
    assert_eq!(get(&yolo, "pending"), &Null);
    let review = obj(vec![("permission_mode", s("review"))]);
    assert!(!harness_rules::review_required(&review, &proposal));
    assert!(!permissions::stands_down(&review, &proposal));
    let limited = obj(vec![("permission_mode", s("limited"))]);
    assert!(!permissions::stands_down(&limited, &proposal));
}
