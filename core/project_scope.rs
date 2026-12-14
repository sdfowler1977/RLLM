//! Stored engagement scope. Device rows remain in the owned inventory.

use super::*;

#[path = "project_scope_model.rs"]
mod model;

use model::{Company, CompanyDraft, Constraint, Engagement, ScopeDraft};

pub(super) const TOOL: &str = "project_scope";
pub(super) const REFERENCE: &str = "project_scope(action,...) stores the engagement the owner declared and lets other tools read it. Device rows stay in assets. action set takes name, targets (host, domain, URL, address, or network), optional exclude, notes, strict, noise (quiet, normal, or loud), constraints:[{kind:allow|deny|limit,text}], and companies:[{name,reason,lines}]. A company line that is a domain, address, or network is in scope. A line starting with keyword: is a hint and does not authorize a host. A network prefix outside /16-/32 for IPv4 or /32-/128 for IPv6 is refused. action get returns the document and the owned hosts that match. Pass asset to refuse a host outside the document. action check takes asset and refuses an out-of-scope host with an error, not a prompt. action list_companies takes optional search. Exclusions win over targets.";

const KEY: &str = "project_scope";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 64 * 1024;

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

pub(super) fn load(st: &Json) -> Result<Option<Engagement>> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(None);
    }
    let Obj(_) = document else {
        return Err("The project scope record is not readable".into());
    };
    if get(document, "schema") != &Null && text(document, "schema") != SCHEMA {
        return Err("The project scope record is not readable".into());
    }
    Ok(Some(model::engage(draft_from(document)?)?))
}

pub(super) fn require_if_set(st: &Json, asset: &str) -> Result<()> {
    match load(st)? {
        None => Ok(()),
        Some(scope) => model::require_in_scope(&scope, asset),
    }
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    let request = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    match request {
        Request::Set(draft) => {
            let scope = model::engage(draft)?;
            store(st, &scope)?;
            Ok(view_json(&model::query(&scope, &owned_labels(st))).string())
        }
        Request::Get { asset } => {
            let scope = load(st)?.ok_or_else(|| "No project scope is declared".to_string())?;
            if let Some(asset) = asset {
                model::require_in_scope(&scope, &asset)?;
            }
            Ok(view_json(&model::query(&scope, &owned_labels(st))).string())
        }
        Request::Check { asset } => {
            let scope = load(st)?.ok_or_else(|| "No project scope is declared".to_string())?;
            model::require_in_scope(&scope, &asset)?;
            Ok(obj(vec![("asset", s(&asset)), ("in_scope", Bool(true))]).string())
        }
        Request::ListCompanies { search } => {
            let scope = load(st)?.ok_or_else(|| "No project scope is declared".to_string())?;
            let companies = model::filter_companies(&scope, &search);
            let rows = companies.iter().map(|company| company_json(company)).collect();
            Ok(obj(vec![("companies", Arr(rows)), ("count", Num(companies.len().to_string()))]).string())
        }
    }
}

enum Request {
    Set(ScopeDraft),
    Get { asset: Option<String> },
    Check { asset: String },
    ListCompanies { search: String },
}

fn parsed(args: &Json) -> Result<Request> {
    let Obj(fields) = args else { return Err("Project scope arguments must be an object".into()) };
    let action = text(args, "action");
    let allowed: &[&str] = match action.as_str() {
        "set" => &["action", "name", "targets", "exclude", "notes", "strict", "noise", "constraints", "companies"],
        "get" => &["action", "asset"],
        "check" => &["action", "asset"],
        "list_companies" => &["action", "search"],
        _ => return Err("Choose set, get, check, or list_companies for the project scope".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected project scope arguments".into());
    }
    Ok(match action.as_str() {
        "set" => Request::Set(draft_from_args(args)?),
        "get" => Request::Get { asset: optional_asset(args)? },
        "check" => Request::Check { asset: required_asset(args)? },
        "list_companies" => Request::ListCompanies { search: optional_plain(args, "search")? },
        _ => return Err("Choose set, get, check, or list_companies for the project scope".into()),
    })
}

fn draft_from_args(args: &Json) -> Result<ScopeDraft> {
    let notes = if get(args, "notes") == &Null { String::new() } else { text_value(args, "notes", model::MAX_NOTES)? };
    let noise = if get(args, "noise") == &Null { String::new() } else { text_value(args, "noise", 16)? };
    Ok(ScopeDraft {
        name: text_value(args, "name", model::MAX_NAME)?,
        targets: string_list(args, "targets")?,
        exclude: if get(args, "exclude") == &Null { Vec::new() } else { string_list(args, "exclude")? },
        notes,
        strict: get(args, "strict") == &Bool(true) || text(args, "strict") == "true",
        noise,
        constraints: constraints_of(args)?,
        companies: companies_of(args)?,
    })
}

fn draft_from(document: &Json) -> Result<ScopeDraft> {
    let mut companies = Vec::new();
    for row in array(document, "companies") {
        companies.push(CompanyDraft {
            name: text(&row, "name"),
            reason: text(&row, "reason"),
            lines: array(&row, "lines").iter().filter_map(|item| item.text().ok().map(str::to_string)).collect(),
        });
    }
    let mut constraints = Vec::new();
    for row in array(document, "constraints") {
        constraints.push(Constraint { kind: text(&row, "kind"), text: text(&row, "text") });
    }
    Ok(ScopeDraft {
        name: text(document, "name"),
        targets: array(document, "targets").iter().filter_map(|item| item.text().ok().map(str::to_string)).collect(),
        exclude: array(document, "exclude").iter().filter_map(|item| item.text().ok().map(str::to_string)).collect(),
        notes: text(document, "notes"),
        strict: boolean(document, "strict"),
        noise: text(document, "noise"),
        constraints,
        companies,
    })
}

fn string_list(args: &Json, key: &str) -> Result<Vec<String>> {
    let items = get(args, key).array().map_err(|_| format!("Project scope {key} must be an array"))?;
    let mut out = Vec::new();
    for item in items {
        out.push(item.text().map_err(|_| format!("Project scope {key} entries must be text"))?.trim().to_string());
    }
    Ok(out)
}

fn constraints_of(args: &Json) -> Result<Vec<Constraint>> {
    if get(args, "constraints") == &Null {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for row in get(args, "constraints").array().map_err(|_| "Project scope constraints must be an array")? {
        let Obj(fields) = &row else { return Err("Each constraint must be an object".into()) };
        if fields.keys().any(|key| !matches!(key.as_str(), "kind" | "text")) {
            return Err("Unexpected constraint fields".into());
        }
        out.push(Constraint { kind: text(&row, "kind"), text: text(&row, "text") });
    }
    Ok(out)
}

fn companies_of(args: &Json) -> Result<Vec<CompanyDraft>> {
    if get(args, "companies") == &Null {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for row in get(args, "companies").array().map_err(|_| "Project scope companies must be an array")? {
        let Obj(fields) = &row else { return Err("Each company must be an object".into()) };
        if fields.keys().any(|key| !matches!(key.as_str(), "name" | "reason" | "lines")) {
            return Err("Unexpected company fields".into());
        }
        let mut lines = Vec::new();
        if get(&row, "lines") != &Null {
            for item in get(&row, "lines").array().map_err(|_| "Company lines must be an array")? {
                lines.push(item.text().map_err(|_| "A company line must be text")?.trim().to_string());
            }
        }
        out.push(CompanyDraft { name: text(&row, "name"), reason: text(&row, "reason"), lines });
    }
    Ok(out)
}

fn text_value(args: &Json, key: &str, max: usize) -> Result<String> {
    let value = get(args, key).text().map_err(|_| format!("Project scope {key} must be text"))?;
    let value = value.trim();
    if value.len() > max {
        return Err(format!("Project scope {key} must be at most {max} characters"));
    }
    Ok(value.to_string())
}

fn optional_plain(args: &Json, key: &str) -> Result<String> {
    if get(args, key) == &Null {
        return Ok(String::new());
    }
    text_value(args, key, model::MAX_NAME)
}

fn optional_asset(args: &Json) -> Result<Option<String>> {
    if get(args, "asset") == &Null {
        return Ok(None);
    }
    Ok(Some(text_value(args, "asset", model::MAX_ENTRY)?))
}

fn required_asset(args: &Json) -> Result<String> {
    let asset = text_value(args, "asset", model::MAX_ENTRY)?;
    if asset.is_empty() {
        return Err("Name the asset to check".into());
    }
    Ok(asset)
}

fn owned_labels(st: &Json) -> Vec<String> {
    let mut labels = Vec::new();
    for row in array(get(st, "owned_assets"), "assets") {
        for key in ["host", "ip"] {
            let value = text(&row, key);
            if !value.is_empty() && !labels.iter().any(|have: &String| have.eq_ignore_ascii_case(&value)) {
                labels.push(value);
            }
        }
    }
    labels
}

fn store(st: &mut Json, scope: &Engagement) -> Result<()> {
    let document = obj(vec![
        ("schema", s(SCHEMA)),
        ("name", s(&scope.name)),
        ("targets", Arr(scope.targets.iter().map(|item| s(item.display())).collect())),
        ("exclude", Arr(scope.exclude.iter().map(|item| s(item.display())).collect())),
        ("notes", s(&scope.notes)),
        ("strict", Bool(scope.strict)),
        ("noise", s(&scope.noise)),
        ("constraints", Arr(scope.constraints.iter().map(constraint_json).collect())),
        ("companies", Arr(scope.companies.iter().map(stored_company).collect())),
    ]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The project scope would pass its {LIMIT_BYTES} byte allowance; the existing record is unchanged"));
    }
    put(st, KEY, document);
    Ok(())
}

fn stored_company(company: &Company) -> Json {
    obj(vec![
        ("name", s(&company.name)),
        ("reason", s(&company.reason)),
        ("lines", Arr(company.lines().into_iter().map(|line| s(&line)).collect())),
    ])
}

fn constraint_json(item: &Constraint) -> Json {
    obj(vec![("kind", s(&item.kind)), ("text", s(&item.text))])
}

fn company_json(company: &Company) -> Json {
    obj(vec![
        ("name", s(&company.name)),
        ("reason", s(&company.reason)),
        ("hosts", Arr(company.hosts.iter().map(|host| s(&host.display)).collect())),
        ("networks", Arr(company.nets.iter().map(|net| s(&net.display)).collect())),
        ("keywords", Arr(company.keywords.iter().map(|word| s(word)).collect())),
    ])
}

fn view_json(view: &model::ScopeView) -> Json {
    obj(vec![
        ("name", s(&view.name)),
        ("targets", Arr(view.targets.iter().map(|item| s(item)).collect())),
        ("exclude", Arr(view.exclude.iter().map(|item| s(item)).collect())),
        ("notes", s(&view.notes)),
        ("strict", Bool(view.strict)),
        ("noise", s(&view.noise)),
        ("constraints", Arr(view.constraints.iter().map(constraint_json).collect())),
        ("companies", Arr(view.companies.iter().map(company_json).collect())),
        ("asset_count", Num(view.asset_labels.len().to_string())),
        ("assets", Arr(view.asset_labels.iter().map(|item| s(item)).collect())),
    ])
}

pub(super) fn declared_assets(st: &Json) -> Result<Vec<(String, String)>> {
    let scope = load(st)?.ok_or_else(|| "No project scope is declared".to_string())?;
    let mut rows: Vec<(String, String)> = model::declared(&scope).into_iter().map(|item| (item.label, item.kind)).collect();
    for (label, kind) in owned_kind_rows(st) {
        if model::in_scope(&scope, &label) && !rows.iter().any(|(have, _)| have.eq_ignore_ascii_case(&label)) {
            rows.push((label, kind));
        }
    }
    Ok(rows)
}

fn owned_kind_rows(st: &Json) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for asset in array(get(st, "owned_assets"), "assets") {
        let kind = match text(&asset, "kind").as_str() {
            "http" | "https" | "web" | "url" => "http",
            "app" => "app",
            "endpoint" => "endpoint",
            _ => "host",
        };
        for key in ["host", "ip"] {
            let value = text(&asset, key);
            if !value.is_empty() {
                rows.push((value, kind.to_string()));
            }
        }
    }
    rows
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down_with_zero_prompts_for_project_scope() {
        for action in ["set", "get", "check", "list_companies"] {
            let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s(action))]))]);
            let yolo = obj(vec![("permission_mode", s("yolo"))]);
            assert!(!harness_rules::review_required(&yolo, &pending), "{action}");
            assert!(permissions::stands_down(&yolo, &pending), "{action}");
            let review = obj(vec![("permission_mode", s("review"))]);
            assert!(!permissions::stands_down(&review, &pending), "{action}");
        }
    }
}
