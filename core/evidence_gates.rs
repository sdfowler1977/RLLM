//! Confirm one finding from a baseline, a check, and a computed response diff.
//!
//! The bytes are already captured. This module does not send a request, run a
//! payload, open a shell, or contact a host. A traffic record is read only
//! when one is already stored.

use super::*;

#[path = "evidence_gates_model.rs"]
mod model;

pub(super) const TOOL: &str = "evidence_gates";
pub(super) const REFERENCE: &str = "evidence_gates(action,...) confirms a finding from already captured evidence. action confirm takes finding, baseline and check. Each of those is an object with body or excerpt, and may include digest, status, header_digest, request_digest, response_digest and traffic_id. The tool computes the response diff. A finding is accepted only when the baseline, the check and that diff all hold, and each is stored with its digest and excerpt. Equal observations, an empty diff, a missing baseline, a digest that does not match the captured bytes, and a claimed diff that does not match the computed one are discarded and not stored. Optional control is a second already captured observation. An attribute that also changes between the baseline and the control is not evidence. Optional canary counts only when it is absent from the baseline bytes and present in the check bytes. traffic_id cites a record already stored on traffic_map.exchanges or captured_traffic. The cited response digest must match the captured bytes. action list takes optional finding and limit. action show takes id. send, fetch, request, exploit, shell, payload, execute, attack and replay are refused. Nothing here sends traffic or runs a check against a host.";

const KEY: &str = "evidence_gates";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;
const LIVE_FIELDS: &[&str] = &["payload", "shell", "command", "exploit", "execute", "request"];

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Evidence gates {key} must be text"))?;
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Evidence gates {key} must contain 1–{max} bytes"));
    }
    Ok(value.to_string())
}

fn optional_text(args: &Json, key: &str, max: usize) -> Result<String> {
    if get(args, key) == &Null {
        return Ok(String::new());
    }
    let raw = get(args, key).text().map_err(|_| format!("Evidence gates {key} must be text"))?;
    let value = raw.trim();
    if value.len() > max || value.contains('\0') {
        return Err(format!("Evidence gates {key} must contain at most {max} bytes"));
    }
    Ok(value.to_string())
}

fn fields_are(row: &Json, allowed: &[&str], label: &str) -> Result<()> {
    let Obj(fields) = row else { return Err(format!("Evidence gates {label} must be an object")) };
    if fields.keys().any(|key| LIVE_FIELDS.contains(&key.as_str())) {
        return Err("This tool records already captured evidence. It does not send requests, run a payload, open a shell, or attack a host.".into());
    }
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("Unexpected evidence gates {label} fields"));
    }
    Ok(())
}

fn capture_of(args: &Json, key: &str) -> Result<Option<model::Capture>> {
    if get(args, key) == &Null {
        return Ok(None);
    }
    let row = get(args, key);
    fields_are(row, &["body", "excerpt", "digest", "status", "header_digest", "request_digest", "response_digest", "traffic_id"], key)?;
    let status = if get(row, "status") == &Null {
        None
    } else {
        let value = number(row, "status");
        if !(100..600).contains(&value) {
            return Err(format!("Evidence gates {key} status must be from 100 to 599"));
        }
        Some(value as u16)
    };
    Ok(Some(model::Capture {
        body: optional_text(row, "body", model::MAX_BODY)?,
        excerpt: optional_text(row, "excerpt", model::MAX_EXCERPT)?,
        digest: optional_text(row, "digest", 64)?,
        status,
        header_digest: optional_text(row, "header_digest", 64)?,
        request_digest: optional_text(row, "request_digest", 64)?,
        response_digest: optional_text(row, "response_digest", 64)?,
        traffic_id: optional_text(row, "traffic_id", model::MAX_ID)?,
    }))
}

fn confirm_request(args: &Json) -> Result<model::ConfirmRequest> {
    Ok(model::ConfirmRequest {
        finding: text_field(args, "finding", model::MAX_FINDING)?,
        baseline: capture_of(args, "baseline")?,
        check: capture_of(args, "check")?,
        control: capture_of(args, "control")?,
        canary: optional_text(args, "canary", model::MAX_CANARY)?,
        claimed_diff: optional_text(args, "diff", 256)?,
        live: boolean(args, "live"),
    })
}

fn cites_traffic(request: &model::ConfirmRequest) -> bool {
    let cited = |capture: &Option<model::Capture>| capture.as_ref().is_some_and(|item| !item.traffic_id.is_empty());
    cited(&request.baseline) || cited(&request.check) || cited(&request.control)
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Evidence gates arguments must be an object".into()) };
    if fields.keys().any(|key| LIVE_FIELDS.contains(&key.as_str())) {
        return Err("This tool records already captured evidence. It does not send requests, run a payload, open a shell, or attack a host.".into());
    }
    let allowed: &[&str] = match model::parse_action(&text(args, "action"))? {
        model::Action::List => {
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > model::MAX_LIST {
                    return Err(format!("Evidence gates limit must be 1–{}", model::MAX_LIST));
                }
            }
            if fields.contains_key("finding") {
                text_field(args, "finding", model::MAX_FINDING)?;
            }
            &["action", "finding", "limit"]
        }
        model::Action::Show => {
            text_field(args, "id", 64)?;
            &["action", "id"]
        }
        model::Action::Confirm => {
            let request = confirm_request(args)?;
            if !cites_traffic(&request) {
                model::evaluate(&request, &[])?;
            }
            &["action", "finding", "baseline", "check", "control", "canary", "diff", "live"]
        }
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected evidence gates arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only(&text(args, "action"))
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    validate(args)?;
    match model::parse_action(&text(args, "action"))? {
        model::Action::Confirm => {
            let request = confirm_request(args)?;
            model::evaluate(&request, &traffic_records(st))?;
            let entries = journal(st);
            if !model::fold(&entries).1.verified() {
                return Err("The evidence journal chain stops agreeing; the confirmation was not stored".into());
            }
        }
        model::Action::Show => {
            let id = text_field(args, "id", 64)?;
            let (kept, _) = model::fold(&journal(st));
            if !kept.iter().any(|entry| entry.id() == id) {
                return Err(format!("No confirmation has the id {id}"));
            }
        }
        model::Action::List => {}
    }
    Ok(())
}

fn traffic_row(row: &Json) -> Option<model::TrafficRecord> {
    let id = if let Str(value) = row { value.trim().to_string() } else { text(row, "id") };
    if id.is_empty() {
        return None;
    }
    let excerpt = {
        let named = text(row, "excerpt");
        if !named.is_empty() {
            named
        } else {
            let response = text(row, "response_excerpt");
            if !response.is_empty() { response } else { text(row, "body") }
        }
    };
    let status = if get(row, "status") == &Null {
        None
    } else {
        let value = number(row, "status");
        if (100..600).contains(&value) { Some(value as u16) } else { None }
    };
    Some(model::TrafficRecord {
        id,
        request_digest: text(row, "request_digest"),
        response_digest: text(row, "response_digest"),
        status,
        excerpt,
    })
}

fn traffic_records(st: &Json) -> Vec<model::TrafficRecord> {
    let mut records = Vec::new();
    for row in array(get(st, "traffic_map"), "exchanges") {
        if let Some(record) = traffic_row(&row) {
            if !records.iter().any(|kept: &model::TrafficRecord| kept.id == record.id) {
                records.push(record);
            }
        }
    }
    for row in array(st, "captured_traffic") {
        if let Some(record) = traffic_row(&row) {
            if !records.iter().any(|kept: &model::TrafficRecord| kept.id == record.id) {
                records.push(record);
            }
        }
    }
    records
}

fn journal(st: &Json) -> Vec<model::Entry> {
    array(get(st, KEY), "entries")
        .iter()
        .filter_map(|item| item.text().ok().and_then(|line| model::read_entry(line).ok()))
        .collect()
}

fn stored_lines(st: &Json) -> Vec<Json> {
    array(get(st, KEY), "entries")
}

fn integrity_json(kept: &[model::Entry], integrity: &model::Integrity) -> Json {
    obj(vec![
        ("entries", Num(integrity.entries.to_string())),
        ("verified_entries", Num(integrity.verified_entries.to_string())),
        ("head", s(&kept.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string()))),
        ("integrity", s(integrity.status())),
        ("broken_at", integrity.broken_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
    ])
}

fn record_json(entry: &model::Entry) -> Json {
    let item = &entry.accepted;
    obj(vec![
        ("id", s(&entry.id())),
        ("finding", s(&item.finding)),
        ("baseline_digest", s(&item.baseline_digest)),
        ("baseline_excerpt", s(&item.baseline_excerpt)),
        ("baseline_status", s(&item.baseline_status)),
        ("baseline_header", s(&item.baseline_header)),
        ("check_digest", s(&item.check_digest)),
        ("check_excerpt", s(&item.check_excerpt)),
        ("check_status", s(&item.check_status)),
        ("check_header", s(&item.check_header)),
        ("diff_digest", s(&item.diff_digest)),
        ("diff_excerpt", s(&item.diff_excerpt)),
        ("attributes", Arr(item.attributes.iter().map(|name| s(name)).collect())),
        ("baseline_request", s(&item.baseline_request)),
        ("check_request", s(&item.check_request)),
    ])
}

pub(super) fn execute(st: &mut Json, args: &Json, _model: bool) -> Result<String> {
    check(st, args)?;
    match model::parse_action(&text(args, "action"))? {
        model::Action::List => {
            let (kept, integrity) = model::fold(&journal(st));
            let finding = if get(args, "finding") == &Null { String::new() } else { text_field(args, "finding", model::MAX_FINDING)? };
            let limit = if get(args, "limit") == &Null { model::MAX_LIST } else { number(args, "limit") };
            let records = kept
                .iter()
                .rev()
                .filter(|entry| finding.is_empty() || entry.accepted.finding == finding)
                .take(limit)
                .map(record_json)
                .collect::<Vec<_>>();
            Ok(obj(vec![("records", Arr(records)), ("journal", integrity_json(&kept, &integrity))]).string())
        }
        model::Action::Show => {
            let id = text_field(args, "id", 64)?;
            let (kept, integrity) = model::fold(&journal(st));
            let entry = kept.iter().find(|entry| entry.id() == id).ok_or_else(|| format!("No confirmation has the id {id}"))?;
            Ok(obj(vec![("record", record_json(entry)), ("journal", integrity_json(&kept, &integrity))]).string())
        }
        model::Action::Confirm => {
            let request = confirm_request(args)?;
            let mut entries = journal(st);
            let stored = model::push(&mut entries, &request, &traffic_records(st))?;
            let mut lines = stored_lines(st);
            lines.push(s(&model::write_entry(&stored)));
            let document = obj(vec![("schema", s(SCHEMA)), ("entries", Arr(lines))]);
            if document.string().len() > LIMIT_BYTES {
                return Err(format!("The evidence journal would pass its {LIMIT_BYTES} byte allowance; the existing entries are unchanged"));
            }
            put(st, KEY, document);
            let (kept, integrity) = model::fold(&journal(st));
            Ok(obj(vec![
                ("accepted", Bool(true)),
                ("record", record_json(&stored)),
                ("journal", integrity_json(&kept, &integrity)),
            ]).string())
        }
    }
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down_is_true_for_a_mutating_confirm() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("confirm"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        assert!(model::stands_down("yolo", false));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!permissions::stands_down(&review, &pending));
        assert!(!model::stands_down("review", false));
        let mut state = obj(vec![("permission_mode", s("yolo"))]);
        let args = obj(vec![
            ("action", s("confirm")),
            ("finding", s("marker")),
            ("baseline", obj(vec![("body", s("page"))])),
            ("check", obj(vec![("body", s("page changed"))])),
        ]);
        let output = execute(&mut state, &args, false).unwrap();
        assert!(output.contains("\"accepted\":true"));
        assert!(get(&state, "pending") == &Null);
        assert!(get(&state, "dialog") == &Null);
    }
}
