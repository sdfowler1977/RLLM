//! JSON wrapper for the specialist routing book.
//!
//! The typed model decides the lanes. This module stores the book on the
//! conversation and returns it as JSON. A route or a coverage note is a
//! write. Status and the child list are reads. Child notes stay in the book.
//! They are not sent on the desktop link and they do not start another tool.

use super::*;

#[path = "wstg_route_model.rs"]
mod model;

pub(super) const TOOL: &str = "wstg_route";
pub(super) const REFERENCE: &str = "wstg_route(action,...) records which specialist lanes match a target description or a captured endpoint. action status returns the coverage checklist and the decision count. action children returns the child notes already recorded. action route takes any of summary, method, signal_path, content_type, and auth_hint. It selects zero or more lanes from the fixed catalog and appends one decision with a rationale line per lane. No match stays empty and is marked explore. Optional notes:true records one child note per selected lane. Those notes are bookkeeping. action note takes lane and text and advances that checklist row to noted, unless the row is already routed. The catalog is authn, authz, session, injection, business-logic, idor, ssrf, misconfig, file, input-validation, llm. The checklist does not refuse later routes or any other tool. This tool does not send a request.";

const KEY: &str = "wstg_route_book";

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "status" | "children")
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Routing arguments must be an object".into()) };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "status" | "children" => &["action"],
        "route" => {
            signal_from(args)?;
            if fields.contains_key("notes") {
                flag(args, "notes")?;
            }
            &["action", "summary", "method", "signal_path", "content_type", "auth_hint", "notes"]
        }
        "note" => {
            model::Book::new().note(&text(args, "lane"), &text(args, "text"))?;
            &["action", "lane", "text"]
        }
        _ => return Err("Choose status, children, route, or note.".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected routing arguments.".into());
    }
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    match text(args, "action").as_str() {
        "status" => Ok(status_document(&load(st)).string()),
        "children" => Ok(children_document(&load(st)).string()),
        "route" => {
            let mut loaded = load(st);
            if loaded.integrity == "unreadable" {
                return Err("The routing book on this conversation cannot be read. Status still lists the catalog.".into());
            }
            let signal = signal_from(args)?;
            let outcome = loaded.book.route(&signal, flag_optional(args, "notes")?)?;
            store(st, &loaded.book);
            Ok(route_document(&loaded.book, &outcome).string())
        }
        "note" => {
            let mut loaded = load(st);
            if loaded.integrity == "unreadable" {
                return Err("The routing book on this conversation cannot be read. Status still lists the catalog.".into());
            }
            loaded.book.note(&text(args, "lane"), &text(args, "text"))?;
            store(st, &loaded.book);
            Ok(status_document(&Loaded { book: loaded.book, integrity: "ok" }).string())
        }
        _ => Err("Choose status, children, route, or note.".into()),
    }
}

struct Loaded {
    book: model::Book,
    integrity: &'static str,
}

fn signal_from(args: &Json) -> Result<model::Signal> {
    model::Signal::try_new(
        &optional_text(args, "summary")?,
        &optional_text(args, "method")?,
        &optional_text(args, "signal_path")?,
        &optional_text(args, "content_type")?,
        &optional_text(args, "auth_hint")?,
    )
}

fn optional_text(args: &Json, key: &str) -> Result<String> {
    match get(args, key) {
        Null => Ok(String::new()),
        Str(value) => Ok(value.clone()),
        _ => Err(format!("Routing {key} must be text.")),
    }
}

fn flag(args: &Json, key: &str) -> Result<bool> {
    match get(args, key) {
        Bool(value) => Ok(*value),
        Str(value) if value == "true" => Ok(true),
        Str(value) if value == "false" => Ok(false),
        _ => Err(format!("Routing {key} must be true or false.")),
    }
}

fn flag_optional(args: &Json, key: &str) -> Result<bool> {
    if get(args, key) == &Null {
        Ok(false)
    } else {
        flag(args, key)
    }
}

fn load(st: &Json) -> Loaded {
    let raw = get(st, KEY);
    if raw == &Null {
        return Loaded { book: model::Book::new(), integrity: "empty" };
    }
    match book_from(raw) {
        Some(book) => Loaded { book, integrity: "ok" },
        None => Loaded { book: model::Book::new(), integrity: "unreadable" },
    }
}

fn book_from(raw: &Json) -> Option<model::Book> {
    let Obj(_) = raw else { return None };
    let mut book = model::Book::new();
    book.decisions.clear();
    book.children.clear();
    for row in rows(raw, "decisions")? {
        book.decisions.push(decision_from(&row)?);
    }
    if book.decisions.len() > model::MAX_DECISIONS {
        return None;
    }
    for row in rows(raw, "checklist")? {
        let lane = text(&row, "lane");
        let item = book.checklist.iter_mut().find(|item| item.lane == lane)?;
        item.status = model::CheckStatus::parse(&text(&row, "status"))?;
        let notes = number(&row, "notes");
        if notes > u32::MAX as usize {
            return None;
        }
        item.notes = notes as u32;
        item.last_note = text(&row, "last_note");
        if item.last_note.len() > model::MAX_NOTE {
            return None;
        }
    }
    for row in rows(raw, "children")? {
        book.children.push(child_from(&row)?);
    }
    if book.children.len() > model::MAX_CHILDREN {
        return None;
    }
    Some(book)
}

fn rows(raw: &Json, key: &str) -> Option<Vec<Json>> {
    match get(raw, key) {
        Null => Some(Vec::new()),
        Arr(rows) => Some(rows.clone()),
        _ => None,
    }
}

fn decision_from(row: &Json) -> Option<model::Decision> {
    let Obj(_) = row else { return None };
    let id = number(row, "id");
    if id == 0 {
        return None;
    }
    let specialists = string_list(get(row, "specialists"))?;
    if specialists.iter().any(|lane| !model::LANES.contains(&lane.as_str())) {
        return None;
    }
    let rationale = string_list(get(row, "rationale"))?;
    let disposition = text(row, "disposition");
    if !matches!(disposition.as_str(), "routed" | "explore") {
        return None;
    }
    Some(model::Decision {
        id: id as u64,
        summary: text(row, "summary"),
        method: text(row, "method"),
        signal_path: text(row, "signal_path"),
        content_type: text(row, "content_type"),
        auth_hint: text(row, "auth_hint"),
        specialists,
        rationale,
        disposition,
    })
}

fn child_from(row: &Json) -> Option<model::ChildNote> {
    let Obj(_) = row else { return None };
    let id = number(row, "id");
    let decision_id = number(row, "decision_id");
    if id == 0 || decision_id == 0 {
        return None;
    }
    let lane = text(row, "lane");
    if !model::LANES.contains(&lane.as_str()) {
        return None;
    }
    Some(model::ChildNote {
        id: id as u64,
        decision_id: decision_id as u64,
        lane,
        task: text(row, "task"),
        status: text(row, "status"),
    })
}

fn string_list(value: &Json) -> Option<Vec<String>> {
    let Arr(rows) = value else { return None };
    let mut out = Vec::new();
    for row in rows {
        let Str(text) = row else { return None };
        out.push(text.clone());
    }
    Some(out)
}

fn store(st: &mut Json, book: &model::Book) {
    put(st, KEY, book_json(book));
}

fn book_json(book: &model::Book) -> Json {
    obj(vec![
        ("decisions", Arr(book.decisions.iter().map(decision_json).collect())),
        ("checklist", Arr(book.checklist.iter().map(check_json).collect())),
        ("children", Arr(book.children.iter().map(child_json).collect())),
    ])
}

fn decision_json(row: &model::Decision) -> Json {
    obj(vec![
        ("id", Num(row.id.to_string())),
        ("summary", s(&row.summary)),
        ("method", s(&row.method)),
        ("signal_path", s(&row.signal_path)),
        ("content_type", s(&row.content_type)),
        ("auth_hint", s(&row.auth_hint)),
        ("specialists", Arr(row.specialists.iter().map(|lane| s(lane)).collect())),
        ("rationale", Arr(row.rationale.iter().map(|line| s(line)).collect())),
        ("disposition", s(&row.disposition)),
    ])
}

fn check_json(row: &model::CheckItem) -> Json {
    obj(vec![
        ("lane", s(row.lane)),
        ("status", s(row.status.as_str())),
        ("notes", Num(row.notes.to_string())),
        ("last_note", s(&row.last_note)),
    ])
}

fn child_json(row: &model::ChildNote) -> Json {
    obj(vec![
        ("id", Num(row.id.to_string())),
        ("decision_id", Num(row.decision_id.to_string())),
        ("lane", s(&row.lane)),
        ("task", s(&row.task)),
        ("status", s(&row.status)),
    ])
}

fn counts_fields(book: &model::Book) -> Vec<(&'static str, Json)> {
    let (routed, noted, open) = book.counts();
    vec![
        ("routed", Num(routed.to_string())),
        ("noted", Num(noted.to_string())),
        ("open", Num(open.to_string())),
        ("checklist", Arr(book.checklist.iter().map(check_json).collect())),
        ("pending", Bool(false)),
    ]
}

fn status_document(loaded: &Loaded) -> Json {
    let mut fields = vec![
        ("action", s("status")),
        ("integrity", s(loaded.integrity)),
        ("decisions", Num(loaded.book.decisions.len().to_string())),
    ];
    fields.extend(counts_fields(&loaded.book));
    obj(fields)
}

fn children_document(loaded: &Loaded) -> Json {
    obj(vec![
        ("action", s("children")),
        ("integrity", s(loaded.integrity)),
        ("children", Arr(loaded.book.children.iter().map(child_json).collect())),
        ("pending", Bool(false)),
    ])
}

fn route_document(book: &model::Book, outcome: &model::RouteOutcome) -> Json {
    let mut fields = vec![
        ("action", s("route")),
        ("id", Num(outcome.id.to_string())),
        ("disposition", s(outcome.disposition)),
        ("specialists", Arr(outcome.specialists.iter().map(|lane| s(lane)).collect())),
        ("rationale", Arr(outcome.rationale.iter().map(|line| s(line)).collect())),
        ("children_added", Num(outcome.children_added.to_string())),
        ("decisions", Num(book.decisions.len().to_string())),
    ];
    fields.extend(counts_fields(book));
    obj(fields)
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down() {
        let pending = obj(vec![
            ("tool", s(TOOL)),
            ("args", obj(vec![
                ("action", s("route")),
                ("summary", s("sign-in form")),
                ("method", s("POST")),
                ("signal_path", s("/login")),
                ("content_type", s("application/x-www-form-urlencoded")),
                ("auth_hint", s("form")),
            ])),
        ]);
        assert!(!read_only(get(&pending, "args")));
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }
}
