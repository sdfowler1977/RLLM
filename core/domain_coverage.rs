//! Coverage of in-scope assets from facts and findings already recorded.

use super::*;

#[path = "domain_coverage_model.rs"]
mod model;

pub(super) const TOOL: &str = "domain_coverage";
pub(super) const REFERENCE: &str = "domain_coverage(action:report) reads the declared project scope and the campaign facts and findings already stored. It lists which in-scope assets are touched and which are untouched. An asset is touched only when a recorded fact or finding names a problem area that applies to that asset. A negative result still counts. Nine areas are always listed: auth, authz, injection, xss, ssrf, file, logic, exposure, and service. Optional notes:[{asset?,text}] add recorded text the caller already holds. Optional asset refuses a host outside the project scope with an error. The report does not open a connection.";

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only_action(&text(args, "action"))
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    let focus = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    if project_scope::load(st)?.is_none() {
        return Err("No project scope is declared".into());
    }
    if let Some(asset) = &focus.asset {
        project_scope::require_if_set(st, asset)?;
    }
    for note in &focus.notes {
        if !note.asset.is_empty() {
            project_scope::require_if_set(st, &note.asset)?;
        }
    }
    let mut assets = Vec::new();
    for (label, kind) in project_scope::declared_assets(st)? {
        assets.push(model::AssetRef { label, kind });
    }
    let mut notes = focus.notes;
    for (_id, text) in campaign::recorded_facts(st) {
        notes.push(model::Note { asset: String::new(), text });
    }
    for text in findings::recorded_bodies(st) {
        notes.push(model::Note { asset: String::new(), text });
    }
    if let Some(asset) = &focus.asset {
        assets.retain(|item| item.label.eq_ignore_ascii_case(asset));
        if assets.is_empty() {
            assets.push(model::AssetRef { label: asset.clone(), kind: kind_guess(asset) });
        }
    }
    let report = model::report(&assets, &notes);
    Ok(report_json(&report).string())
}

struct Focus {
    asset: Option<String>,
    notes: Vec<model::Note>,
}

fn parsed(args: &Json) -> Result<Focus> {
    let Obj(fields) = args else { return Err("Coverage arguments must be an object".into()) };
    let action = text(args, "action");
    if action != "report" {
        return Err("Choose report for coverage".into());
    }
    if fields.keys().any(|key| !matches!(key.as_str(), "action" | "asset" | "notes")) {
        return Err("Unexpected coverage arguments".into());
    }
    let asset = if get(args, "asset") == &Null {
        None
    } else {
        let value = get(args, "asset").text().map_err(|_| "Coverage asset must be text")?;
        let value = value.trim();
        if value.is_empty() || value.len() > 256 {
            return Err("Coverage asset must be 1–256 characters".into());
        }
        Some(value.to_string())
    };
    let mut notes = Vec::new();
    if get(args, "notes") != &Null {
        for row in get(args, "notes").array().map_err(|_| "Coverage notes must be an array")? {
            let Obj(fields) = &row else { return Err("Each coverage note must be an object".into()) };
            if fields.keys().any(|key| !matches!(key.as_str(), "asset" | "text")) {
                return Err("Unexpected coverage note fields".into());
            }
            let text = get(&row, "text").text().map_err(|_| "Coverage note text must be text")?;
            if text.trim().is_empty() {
                return Err("Coverage note text must not be empty".into());
            }
            let asset = if get(&row, "asset") == &Null { String::new() } else { text_trim(&row, "asset")? };
            notes.push(model::Note { asset, text: text.trim().to_string() });
        }
    }
    Ok(Focus { asset, notes })
}

fn kind_guess(asset: &str) -> String {
    let lower = asset.trim().to_ascii_lowercase();
    if lower.contains("://") && lower.contains('/') {
        "endpoint".into()
    } else if lower.contains('.') && lower.parse::<std::net::Ipv4Addr>().is_err() {
        "http".into()
    } else {
        "host".into()
    }
}

fn text_trim(row: &Json, key: &str) -> Result<String> {
    let value = get(row, key).text().map_err(|_| "Coverage note asset must be text")?;
    Ok(value.trim().to_string())
}

fn report_json(report: &model::Report) -> Json {
    let assets = report
        .assets
        .iter()
        .map(|row| {
            obj(vec![
                ("asset", s(&row.asset)),
                ("kind", s(&row.kind)),
                ("tested", Arr(row.tested.iter().map(|item| s(item)).collect())),
                ("missing", Arr(row.missing.iter().map(|item| s(item)).collect())),
                ("touched", Bool(row.touched)),
            ])
        })
        .collect();
    let domains = report
        .domains
        .iter()
        .map(|row| {
            obj(vec![
                ("key", s(&row.key)),
                ("applicable", Num(row.applicable.to_string())),
                ("tested", Num(row.tested.to_string())),
            ])
        })
        .collect();
    obj(vec![
        ("touched", Arr(report.touched.iter().map(|item| s(item)).collect())),
        ("untouched", Arr(report.untouched.iter().map(|item| s(item)).collect())),
        ("assets", Arr(assets)),
        ("domains", Arr(domains)),
        ("notes_used", Num(report.notes_used.to_string())),
        ("truncated", Bool(report.truncated)),
    ])
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down_with_zero_prompts_for_domain_coverage() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("report"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!permissions::stands_down(&review, &pending));
    }
}
