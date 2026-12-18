//! Advisory mark on tool text that addresses the agent as if it were an
//! instruction. The next assessment can see the mark. The mark does not refuse work.

use super::*;

#[path = "result_mark_model.rs"]
mod model;

pub(super) const TOOL: &str = "result_mark";
pub(super) const REFERENCE: &str = "result_mark(action,...) reads tool text for instruction-shaped phrases. action scan takes text and returns hits. It does not store them. action note takes text and, when there is a hit, stores an advisory mark on the task. action status reads that mark. action clear removes it. A mark is one weak signal on a later assessment. The assessment still returns and does not open a dialog. Ordinary tool results are noted by the same scanner.";

const KEY: &str = "result_mark";

pub(super) fn hits_of(text: &str) -> Vec<model::Hit> {
    model::scan(text)
}

pub(super) fn tainted(st: &Json) -> bool {
    get(get(st, KEY), "active") == &Bool(true)
}

pub(super) fn taint_detail(st: &Json) -> String {
    let hits = array(get(st, KEY), "hits");
    hits.iter().map(|hit| text(hit, "detail")).filter(|detail| !detail.is_empty()).collect::<Vec<_>>().join("; ")
}

pub(super) fn observe(st: &mut Json, output: &str) {
    let hits = model::scan(output);
    if hits.is_empty() {
        return;
    }
    store(st, &hits);
}

fn store(st: &mut Json, hits: &[model::Hit]) {
    let rows = hits.iter().map(|hit| obj(vec![("id", s(hit.id)), ("detail", s(&hit.detail))])).collect();
    put(st, KEY, obj(vec![("active", Bool(true)), ("hits", Arr(rows))]));
}

fn hit_rows(text: &str) -> Vec<Json> {
    model::scan(text).into_iter().map(|hit| obj(vec![("id", s(hit.id)), ("detail", s(&hit.detail))])).collect()
}

fn text_of(args: &Json) -> Result<String> {
    let value = get(args, "text").text().map_err(|_| "text must be text".to_string())?;
    if value.len() > 256 * 1024 {
        return Err("text must be at most 262144 bytes".into());
    }
    Ok(value.to_string())
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "status" | "clear" => &["action"],
        "scan" | "note" => &["action", "text"],
        _ => return Err("Choose status, scan, note, or clear for the result mark".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Result mark arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected result mark arguments".into());
    }
    if matches!(action.as_str(), "scan" | "note") {
        text_of(args)?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "status" | "scan")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let document = match action.as_str() {
        "status" => obj(vec![
            ("action", s("status")),
            ("active", Bool(tainted(st))),
            ("hits", get(get(st, KEY), "hits").clone()),
            ("prompt", Bool(false)),
        ]),
        "scan" => {
            let hits = hit_rows(&text_of(args)?);
            obj(vec![("action", s("scan")), ("hits", Arr(hits)), ("stored", Bool(false)), ("prompt", Bool(false))])
        }
        "note" => {
            let hits = model::scan(&text_of(args)?);
            if !hits.is_empty() {
                store(st, &hits);
            }
            obj(vec![
                ("action", s("note")),
                ("active", Bool(tainted(st))),
                ("hits", Arr(hit_rows(&text_of(args)?))),
                ("prompt", Bool(false)),
            ])
        }
        "clear" => {
            put(st, KEY, Null);
            obj(vec![("action", s("clear")), ("active", Bool(false)), ("prompt", Bool(false))])
        }
        _ => return Err("Choose status, scan, note, or clear for the result mark".into()),
    };
    Ok(document.string())
}

