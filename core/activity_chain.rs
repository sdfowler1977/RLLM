//! Hash-chained notes of settled calls. Verification reports a changed row.
//! The note does not refuse the call that was just settled, and it does not ask.

use super::*;

#[path = "activity_chain_model.rs"]
mod model;

pub(super) const TOOL: &str = "activity_chain";
pub(super) const REFERENCE: &str = "activity_chain(action,...) keeps one hash-chained note of settled calls. action append takes kind tool|model|export|note, name, optional bytes, detail, and clock. Secret-shaped values in detail are replaced before they are stored. action list and action verify read the chain. verify names the first row whose digest or link does not match. action export takes format jsonl or csv and appends an export row before returning the text. A full chain refuses only another append. The call does not open a dialog and does not stop other work.";

const KEY: &str = "activity_chain";

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0)
}

fn number_field(value: &Json, key: &str) -> Result<u64> {
    let raw = get(value, key);
    let text = match raw {
        Num(text) | Str(text) => text.as_str(),
        Null => return Ok(0),
        _ => return Err(format!("{key} must be an integer")),
    };
    if text.is_empty() {
        return Ok(0);
    }
    if text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{key} must be an integer"));
    }
    text.parse().map_err(|_| format!("{key} must be an integer"))
}

fn load(st: &Json) -> Result<Vec<model::Event>> {
    let mut chain = Vec::new();
    for row in array(get(st, KEY), "events") {
        let id = number_field(row, "id")?;
        if id == 0 {
            return Err("stored note is not readable".into());
        }
        chain.push(model::Event {
            id,
            kind: text(row, "kind"),
            name: text(row, "name"),
            bytes: number_field(row, "bytes")?,
            detail: text(row, "detail"),
            clock: number_field(row, "clock")?,
            prior: text(row, "prior"),
            digest: text(row, "digest"),
        });
    }
    Ok(chain)
}

fn save(st: &mut Json, chain: &[model::Event]) {
    let rows = chain
        .iter()
        .map(|event| {
            obj(vec![
                ("id", Num(event.id.to_string())),
                ("kind", s(&event.kind)),
                ("name", s(&event.name)),
                ("bytes", Num(event.bytes.to_string())),
                ("detail", s(&event.detail)),
                ("clock", Num(event.clock.to_string())),
                ("prior", s(&event.prior)),
                ("digest", s(&event.digest)),
            ])
        })
        .collect();
    put(st, KEY, obj(vec![("events", Arr(rows))]));
}

fn event_json(event: &model::Event) -> Json {
    obj(vec![
        ("id", Num(event.id.to_string())),
        ("kind", s(&event.kind)),
        ("name", s(&event.name)),
        ("bytes", Num(event.bytes.to_string())),
        ("detail", s(&event.detail)),
        ("clock", Num(event.clock.to_string())),
        ("prior", s(&event.prior)),
        ("digest", s(&event.digest)),
    ])
}

pub(super) fn note_settled(st: &mut Json, tool: &str, byte_count: u64) {
    if model::accept_name(tool).is_err() {
        return;
    }
    let Ok(mut chain) = load(st) else { return };
    if model::append(&mut chain, "tool", tool, byte_count, "", now_unix()).is_ok() {
        save(st, &chain);
    }
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" | "verify" => &["action"],
        "append" => &["action", "kind", "name", "bytes", "detail", "clock"],
        "export" => &["action", "format"],
        _ => return Err("Choose list, append, verify, or export for the activity chain".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Activity chain arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected activity chain arguments".into());
    }
    if action == "append" {
        model::accept_kind(&text(args, "kind"))?;
        model::accept_name(&text(args, "name"))?;
        number_field(args, "bytes")?;
        number_field(args, "clock")?;
        if text(args, "detail").len() > 8 * 1024 {
            return Err("detail must be at most 8192 bytes".into());
        }
    }
    if action == "export" {
        let format = text(args, "format");
        if !matches!(format.as_str(), "jsonl" | "csv") {
            return Err("export format must be jsonl or csv".into());
        }
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "verify")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let mut chain = load(st)?;
    let document = match action.as_str() {
        "list" => {
            let rows = chain.iter().map(event_json).collect();
            obj(vec![
                ("action", s("list")),
                ("events", Arr(rows)),
                ("count", Num(chain.len().to_string())),
                ("prompt", Bool(false)),
            ])
        }
        "verify" => match model::verify(&chain) {
            Ok(()) => obj(vec![
                ("action", s("verify")),
                ("ok", Bool(true)),
                ("count", Num(chain.len().to_string())),
                ("prompt", Bool(false)),
            ]),
            Err(reason) => obj(vec![
                ("action", s("verify")),
                ("ok", Bool(false)),
                ("reason", s(&reason)),
                ("prompt", Bool(false)),
            ]),
        },
        "append" => {
            let clock = if get(args, "clock") == &Null { now_unix() } else { number_field(args, "clock")? };
            let event = model::append(
                &mut chain,
                &text(args, "kind"),
                &text(args, "name"),
                number_field(args, "bytes")?,
                &text(args, "detail"),
                clock,
            )?;
            save(st, &chain);
            obj(vec![
                ("action", s("append")),
                ("event", event_json(&event)),
                ("prompt", Bool(false)),
            ])
        }
        "export" => {
            let format = text(args, "format");
            let event = model::append(&mut chain, "export", &format, 0, &format, now_unix())?;
            save(st, &chain);
            let body = if format == "csv" { model::export_csv(&chain) } else { model::export_jsonl(&chain) };
            obj(vec![
                ("action", s("export")),
                ("format", s(&format)),
                ("id", Num(event.id.to_string())),
                ("count", Num(chain.len().to_string())),
                ("body", s(&body)),
                ("prompt", Bool(false)),
            ])
        }
        _ => return Err("Choose list, append, verify, or export for the activity chain".into()),
    };
    Ok(document.string())
}
