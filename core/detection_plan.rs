//! Authorized detection plan and the rates of imported observations.
//! Importing rows does not contact a network. An unapproved plan refuses
//! only that import.

use super::*;

#[path = "detection_plan_model.rs"]
mod model;

pub(super) const TOOL: &str = "detection_plan";
pub(super) const REFERENCE: &str = "detection_plan(action,...) stores an authorized detection plan and computes rates from imported observations. action create takes name, owner_label, window_start, window_end, scope, and stop_text. action approve takes id. action stop takes id and reason. action import takes id and rows of case_id, detected, false_positive, latency_ms, and evidence. Import requires an approved plan that has not been stopped. A bad row names its index and stores nothing. action import_text takes id, format csv, jsonl, or syslog, and document. A bad line names its number and stores nothing. action rates takes id and returns counts plus thousandths of cases. A plan with no rows reports no rate. The call does not dial and does not add a dialog.";

const KEY: &str = "detection_plan";

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0)
}

fn unix_field(value: &Json, key: &str) -> Result<u64> {
    let raw = get(value, key);
    let text = match raw {
        Num(text) | Str(text) => text.as_str(),
        _ => return Err(format!("{key} must be an integer")),
    };
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{key} must be an integer"));
    }
    text.parse().map_err(|_| format!("{key} must be an integer"))
}

fn flag(value: &Json, key: &str) -> Result<bool> {
    match get(value, key) {
        Bool(flag) => Ok(*flag),
        _ => Err(format!("{key} must be true or false")),
    }
}

fn load(st: &Json) -> (u64, Vec<model::Plan>) {
    let stored = get(st, KEY);
    let next = match get(stored, "next") {
        Num(text) | Str(text) => text.parse::<u64>().unwrap_or(1).max(1),
        _ => 1,
    };
    let mut plans = Vec::new();
    for row in array(stored, "plans") {
        if plans.len() >= model::MAX_PLANS {
            break;
        }
        let mut plan = model::Plan {
            id: text(&row, "id"),
            name: text(&row, "name"),
            owner_label: text(&row, "owner_label"),
            window_start: unix_field(&row, "window_start").unwrap_or(0),
            window_end: unix_field(&row, "window_end").unwrap_or(0),
            scope: text(&row, "scope"),
            stop_text: text(&row, "stop_text"),
            approved: get(&row, "approved") == &Bool(true),
            stopped: if text(&row, "stopped").is_empty() { None } else { Some(text(&row, "stopped")) },
            rows: Vec::new(),
        };
        if plan.id.is_empty() {
            continue;
        }
        for item in array(&row, "rows") {
            if plan.rows.len() >= model::MAX_ROWS {
                break;
            }
            plan.rows.push(model::Observation {
                case_id: text(&item, "case_id"),
                detected: get(&item, "detected") == &Bool(true),
                false_positive: get(&item, "false_positive") == &Bool(true),
                latency_ms: unix_field(&item, "latency_ms").unwrap_or(0),
                evidence: get(&item, "evidence") == &Bool(true),
            });
        }
        plans.push(plan);
    }
    (next, plans)
}

fn save(st: &mut Json, next: u64, plans: &[model::Plan]) {
    let rows = plans.iter().map(plan_json).collect();
    put(st, KEY, obj(vec![("next", Num(next.to_string())), ("plans", Arr(rows))]));
}

fn observation_json(row: &model::Observation) -> Json {
    obj(vec![
        ("case_id", s(&row.case_id)),
        ("detected", Bool(row.detected)),
        ("false_positive", Bool(row.false_positive)),
        ("latency_ms", Num(row.latency_ms.to_string())),
        ("evidence", Bool(row.evidence)),
    ])
}

fn plan_json(plan: &model::Plan) -> Json {
    obj(vec![
        ("id", s(&plan.id)),
        ("name", s(&plan.name)),
        ("owner_label", s(&plan.owner_label)),
        ("window_start", Num(plan.window_start.to_string())),
        ("window_end", Num(plan.window_end.to_string())),
        ("scope", s(&plan.scope)),
        ("stop_text", s(&plan.stop_text)),
        ("approved", Bool(plan.approved)),
        ("stopped", plan.stopped.as_ref().map(|reason| s(reason)).unwrap_or(Null)),
        ("rows", Arr(plan.rows.iter().map(observation_json).collect())),
    ])
}

fn optional_rate(value: Option<u64>) -> Json {
    value.map(|value| Num(value.to_string())).unwrap_or(Null)
}

fn rates_json(rates: &model::Rates) -> Json {
    obj(vec![
        ("cases", Num(rates.cases.to_string())),
        ("detected", Num(rates.detected.to_string())),
        ("missed", Num(rates.missed.to_string())),
        ("false_positives", Num(rates.false_positives.to_string())),
        ("evidence_rows", Num(rates.evidence_rows.to_string())),
        ("latency_rows", Num(rates.latency_rows.to_string())),
        ("latency_sum_ms", Num(rates.latency_sum_ms.to_string())),
        ("detection_thousandths", optional_rate(rates.detection_thousandths)),
        ("false_positive_thousandths", optional_rate(rates.false_positive_thousandths)),
        ("evidence_thousandths", optional_rate(rates.evidence_thousandths)),
        ("mean_latency_ms", optional_rate(rates.mean_latency_ms)),
    ])
}

fn rows_of(args: &Json) -> Result<Vec<model::Observation>> {
    let items = get(args, "rows").array().cloned().map_err(|_| "rows must be an array".to_string())?;
    if items.len() > model::MAX_ROWS {
        return Err(format!("rows must contain at most {} observations", model::MAX_ROWS));
    }
    let mut rows: Vec<model::Observation> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let case_id = text(item, "case_id");
        let row_error = |reason: String| format!("row {index}: {reason}");
        model::accept_case(&case_id).map_err(row_error)?;
        let detected = flag(item, "detected").map_err(|reason| format!("row {index}: {reason}"))?;
        let false_positive = flag(item, "false_positive").map_err(|reason| format!("row {index}: {reason}"))?;
        let latency_ms = unix_field(item, "latency_ms").map_err(|reason| format!("row {index}: {reason}"))?;
        let evidence = flag(item, "evidence").map_err(|reason| format!("row {index}: {reason}"))?;
        if let Some(existing) = rows.iter_mut().find(|row| row.case_id == case_id) {
            *existing = model::Observation { case_id, detected, false_positive, latency_ms, evidence };
        } else {
            rows.push(model::Observation { case_id, detected, false_positive, latency_ms, evidence });
        }
    }
    Ok(rows)
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action"],
        "create" => &["action", "name", "owner_label", "window_start", "window_end", "scope", "stop_text"],
        "approve" | "rates" => &["action", "id"],
        "stop" => &["action", "id", "reason"],
        "import" => &["action", "id", "rows"],
        "import_text" => &["action", "id", "format", "document"],
        _ => return Err("Choose list, create, approve, stop, import, import_text, or rates for the detection plan".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Detection plan arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected detection plan arguments".into());
    }
    if action == "create" {
        model::accept_label(&text(args, "name"), model::MAX_NAME, "name")?;
        model::accept_label(&text(args, "owner_label"), model::MAX_NAME, "owner_label")?;
        model::accept_label(&text(args, "scope"), model::MAX_TEXT, "scope")?;
        model::accept_label(&text(args, "stop_text"), model::MAX_TEXT, "stop_text")?;
        model::accept_window(unix_field(args, "window_start")?, unix_field(args, "window_end")?)?;
    }
    if matches!(action.as_str(), "approve" | "stop" | "import" | "import_text" | "rates") && text(args, "id").is_empty() {
        return Err("id must name a plan".into());
    }
    if action == "stop" {
        model::accept_label(&text(args, "reason"), model::MAX_TEXT, "reason")?;
    }
    if action == "import" {
        rows_of(args)?;
    }
    if action == "import_text" {
        model::parse_rows(&text(args, "format"), &text(args, "document"))?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "rates")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn find_mut<'a>(plans: &'a mut [model::Plan], id: &str) -> Result<&'a mut model::Plan> {
    plans.iter_mut().find(|plan| plan.id == id).ok_or_else(|| "plan was not found".to_string())
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let (mut next, mut plans) = load(st);
    let document = match action.as_str() {
        "list" => {
            let rows = plans.iter().map(|plan| obj(vec![
                ("id", s(&plan.id)),
                ("name", s(&plan.name)),
                ("approved", Bool(plan.approved)),
                ("stopped", Bool(plan.stopped.is_some())),
                ("rows", Num(plan.rows.len().to_string())),
            ])).collect();
            obj(vec![("action", s("list")), ("plans", Arr(rows)), ("prompt", Bool(false))])
        }
        "create" => {
            if plans.len() >= model::MAX_PLANS {
                return Err("detection plans are full".into());
            }
            let plan = model::Plan {
                id: format!("plan-{next}"),
                name: text(args, "name"),
                owner_label: text(args, "owner_label"),
                window_start: unix_field(args, "window_start")?,
                window_end: unix_field(args, "window_end")?,
                scope: text(args, "scope"),
                stop_text: text(args, "stop_text"),
                approved: false,
                stopped: None,
                rows: Vec::new(),
            };
            next = next.saturating_add(1);
            let id = plan.id.clone();
            plans.push(plan);
            save(st, next, &plans);
            obj(vec![("action", s("create")), ("id", s(&id)), ("approved", Bool(false)), ("prompt", Bool(false))])
        }
        "approve" => {
            let plan = find_mut(&mut plans, &text(args, "id"))?;
            if !plan.complete() {
                return Err("plan is missing a window, scope, or stop condition".into());
            }
            plan.approved = true;
            let id = plan.id.clone();
            save(st, next, &plans);
            obj(vec![("action", s("approve")), ("id", s(&id)), ("approved", Bool(true)), ("prompt", Bool(false))])
        }
        "stop" => {
            let plan = find_mut(&mut plans, &text(args, "id"))?;
            plan.stopped = Some(text(args, "reason"));
            let id = plan.id.clone();
            save(st, next, &plans);
            obj(vec![("action", s("stop")), ("id", s(&id)), ("stopped", Bool(true)), ("prompt", Bool(false))])
        }
        "import" => {
            let rows = rows_of(args)?;
            let plan = find_mut(&mut plans, &text(args, "id"))?;
            if !plan.approved {
                return Err("plan is not approved".into());
            }
            if plan.stopped.is_some() {
                return Err("plan is stopped".into());
            }
            plan.rows = rows;
            let count = plan.rows.len();
            save(st, next, &plans);
            obj(vec![("action", s("import")), ("id", s(&text(args, "id"))), ("rows", Num(count.to_string())), ("prompt", Bool(false))])
        }
        "import_text" => {
            let rows = model::parse_rows(&text(args, "format"), &text(args, "document"))?;
            let plan = find_mut(&mut plans, &text(args, "id"))?;
            if !plan.approved {
                return Err("plan is not approved".into());
            }
            if plan.stopped.is_some() {
                return Err("plan is stopped".into());
            }
            plan.rows = rows;
            let count = plan.rows.len();
            save(st, next, &plans);
            obj(vec![("action", s("import_text")), ("id", s(&text(args, "id"))), ("rows", Num(count.to_string())), ("prompt", Bool(false))])
        }
        "rates" => {
            let plan = find_mut(&mut plans, &text(args, "id"))?;
            let rates = plan.rates();
            obj(vec![
                ("action", s("rates")),
                ("id", s(&plan.id)),
                ("rates", rates_json(&rates)),
                ("prompt", Bool(false)),
            ])
        }
        _ => return Err("Choose list, create, approve, stop, import, import_text, or rates for the detection plan".into()),
    };
    let _ = now_unix();
    Ok(document.string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created() -> (Json, String) {
        let mut state = obj(vec![("root", s("/home/owner/project"))]);
        let made = parse(&execute(&mut state, &obj(vec![
            ("action", s("create")),
            ("name", s("west window")),
            ("owner_label", s("owner")),
            ("window_start", Num("1700000000".into())),
            ("window_end", Num("1700086400".into())),
            ("scope", s("198.51.100.0/24")),
            ("stop_text", s("stop when the window ends")),
        ]), false).unwrap()).unwrap();
        (state, text(&made, "id"))
    }

    fn row(case_id: &str, detected: bool, false_positive: bool, latency_ms: u64, evidence: bool) -> Json {
        obj(vec![
            ("case_id", s(case_id)),
            ("detected", Bool(detected)),
            ("false_positive", Bool(false_positive)),
            ("latency_ms", Num(latency_ms.to_string())),
            ("evidence", Bool(evidence)),
        ])
    }

    #[test]
    fn parity_detection_plan_rates_keep_denominators() {
        let (mut state, id) = created();
        let early = execute(&mut state, &obj(vec![
            ("action", s("import")),
            ("id", s(&id)),
            ("rows", Arr(vec![row("case-1", true, false, 10, true)])),
        ]), false);
        assert!(early.unwrap_err().contains("not approved"));
        execute(&mut state, &obj(vec![("action", s("approve")), ("id", s(&id))]), false).unwrap();
        execute(&mut state, &obj(vec![
            ("action", s("import")),
            ("id", s(&id)),
            ("rows", Arr(vec![
                row("case-1", true, false, 10, true),
                row("case-2", true, true, 20, true),
                row("case-3", false, false, 30, false),
            ])),
        ]), false).unwrap();
        let report = parse(&execute(&mut state, &obj(vec![("action", s("rates")), ("id", s(&id))]), false).unwrap()).unwrap();
        let rates = get(&report, "rates");
        let shown = |key: &str| match get(rates, key) {
            Num(value) | Str(value) => value.clone(),
            other => other.string(),
        };
        assert_eq!(shown("cases"), "3");
        assert_eq!(shown("detected"), "2");
        assert_eq!(shown("missed"), "1");
        assert_eq!(shown("false_positives"), "1");
        assert_eq!(shown("evidence_rows"), "2");
        assert_eq!(shown("detection_thousandths"), "666");
        assert_eq!(shown("false_positive_thousandths"), "333");
        assert_eq!(shown("evidence_thousandths"), "666");
        assert_eq!(shown("mean_latency_ms"), "20");
        let bad = execute(&mut state, &obj(vec![
            ("action", s("import")),
            ("id", s(&id)),
            ("rows", Arr(vec![obj(vec![("case_id", s("case-9")), ("detected", s("yes"))])])),
        ]), false);
        assert!(bad.unwrap_err().contains("row 0"));
        let again = parse(&execute(&mut state, &obj(vec![("action", s("rates")), ("id", s(&id))]), false).unwrap()).unwrap();
        assert_eq!(get(get(&again, "rates"), "cases"), &Num("3".into()));
        execute(&mut state, &obj(vec![("action", s("stop")), ("id", s(&id)), ("reason", s("window closed"))]), false).unwrap();
        let stopped = execute(&mut state, &obj(vec![
            ("action", s("import")),
            ("id", s(&id)),
            ("rows", Arr(vec![row("case-4", true, false, 1, true)])),
        ]), false);
        assert!(stopped.unwrap_err().contains("stopped"));
    }
}
