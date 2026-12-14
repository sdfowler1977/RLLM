//! Per-server breaker stored on the session. One open server is skipped.
//! Other servers stay callable. The tool itself only reads the record.

use super::*;

#[path = "mcp_limit_model.rs"]
mod model;

pub(super) const TOOL: &str = "mcp_limit";
pub(super) const REFERENCE: &str = "mcp_limit(action, optional server) reports one server's breaker. action status returns phase closed, open, or half_open, the consecutive failure count, and the cooldown. After the failure threshold that server is skipped until the cooldown ends, then one call is allowed. Success closes the breaker. Other servers are unchanged. This tool does not open a review dialog.";

const KEY: &str = "mcp_limit";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn u64_field(value: &Json, key: &str) -> u64 {
    match get(value, key) {
        Num(text) | Str(text) => text.parse().unwrap_or(0),
        _ => 0,
    }
}

fn load(st: &Json) -> model::Book {
    let mut book = model::Book::new();
    let stored = get(st, KEY);
    if stored == &Null {
        return book;
    }
    let rows = array(stored, "servers");
    for row in rows {
        let id = text(&row, "id");
        if !model::valid_id(&id) {
            continue;
        }
        if book.rows.len() >= model::MAX_SERVERS {
            break;
        }
        book.rows.push(model::Row {
            id,
            failures: u64_field(&row, "failures").min(u64::from(u32::MAX)) as u32,
            phase: model::Phase::parse(&text(&row, "phase")),
            until_ms: u64_field(&row, "until_ms"),
            probe_ms: u64_field(&row, "probe_ms"),
        });
    }
    book
}

fn save(st: &mut Json, book: &model::Book) {
    let rows = book.rows.iter().map(|row| {
        obj(vec![
            ("id", s(&row.id)),
            ("failures", Num(row.failures.to_string())),
            ("phase", s(row.phase.as_str())),
            ("until_ms", Num(row.until_ms.to_string())),
            ("probe_ms", Num(row.probe_ms.to_string())),
        ])
    }).collect();
    put(st, KEY, obj(vec![
        ("threshold", Num(book.threshold.to_string())),
        ("cooldown_ms", Num(book.cooldown_ms.to_string())),
        ("servers", Arr(rows)),
    ]));
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "status" => &["action", "server"],
        _ => return Err("Choose status for the server limit".into()),
    })
}

fn server_of(args: &Json) -> Result<Option<String>> {
    if get(args, "server") == &Null {
        return Ok(None);
    }
    let id = get(args, "server").text().map_err(|_| "server must be text".to_string())?;
    if !model::valid_id(id) {
        return Err("server must be 1 to 64 letters, digits, hyphens, or underscores".into());
    }
    Ok(Some(id.to_string()))
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Server limit arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected server limit arguments".into());
    }
    server_of(args)?;
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "status"
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn row_json(book: &model::Book, id: &str) -> Json {
    let row = book.rows.iter().find(|row| row.id == id);
    obj(vec![
        ("server", s(id)),
        ("phase", s(row.map(|row| row.phase.as_str()).unwrap_or("closed"))),
        ("failures", Num(row.map(|row| row.failures).unwrap_or(0).to_string())),
        ("until_ms", Num(row.map(|row| row.until_ms).unwrap_or(0).to_string())),
        ("threshold", Num(book.threshold.to_string())),
        ("cooldown_ms", Num(book.cooldown_ms.to_string())),
    ])
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let book = load(st);
    let document = match server_of(args)? {
        Some(id) => row_json(&book, &id),
        None => {
            let open = book.rows.iter().filter(|row| row.phase != model::Phase::Closed).count();
            obj(vec![
                ("action", s("status")),
                ("threshold", Num(book.threshold.to_string())),
                ("cooldown_ms", Num(book.cooldown_ms.to_string())),
                ("tracked", Num(book.rows.len().to_string())),
                ("not_closed", Num(open.to_string())),
            ])
        }
    };
    Ok(document.string())
}

pub(super) fn before_call(st: &mut Json, server: &str) -> Result<()> {
    if !model::valid_id(server) {
        return Ok(());
    }
    let mut book = load(st);
    match model::admit(&mut book, server, now_ms()) {
        model::Admit::Call => {
            save(st, &book);
            Ok(())
        }
        model::Admit::Skip { retry_after_ms } => {
            save(st, &book);
            Err(model::skip_error(server, retry_after_ms))
        }
    }
}

pub(super) fn note(st: &mut Json, server: &str, ok: bool) {
    if !model::valid_id(server) {
        return;
    }
    let mut book = load(st);
    if ok {
        model::succeed(&mut book, server);
    } else {
        model::fail(&mut book, server, now_ms());
    }
    save(st, &book);
}
