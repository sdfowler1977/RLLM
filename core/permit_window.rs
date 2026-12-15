//! Time-boxed allow. A grant matches until its instant, then it stops.
//! A deny still wins. Nothing here opens a dialog.

use super::*;

#[path = "permit_window_model.rs"]
mod model;

pub(super) const TOOL: &str = "permit_window";
pub(super) const REFERENCE: &str = "permit_window(action,...) stores an allow that expires. action grant takes tool and until (unix seconds) and an optional target. tool * requires a target. action list reads grants and marks each active or expired. action revoke takes id. action match takes tool, optional target, and optional now. A grant with until at or before now does not match. A deny rule still denies. An allow rule that carries until stops matching after that instant. The call uses the same permission mode as other tools and does not add a dialog.";

const KEY: &str = "permit_window";

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0)
}

fn unix_field(value: &Json, key: &str) -> Result<u64> {
    let raw = get(value, key);
    let text = match raw {
        Num(text) | Str(text) => text.as_str(),
        _ => return Err(format!("{key} must be a unix second")),
    };
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{key} must be a unix second"));
    }
    text.parse().map_err(|_| format!("{key} must be a unix second"))
}

fn optional_now(args: &Json) -> Result<u64> {
    if get(args, "now") == &Null {
        return Ok(now_unix());
    }
    unix_field(args, "now")
}

fn load(st: &Json) -> (u64, Vec<model::Grant>) {
    let stored = get(st, KEY);
    let mut next = match get(stored, "next") {
        Num(text) | Str(text) => text.parse().unwrap_or(1),
        _ => 1,
    };
    if next == 0 {
        next = 1;
    }
    let mut grants = Vec::new();
    for row in array(stored, "grants") {
        let id = text(&row, "id");
        let tool = text(&row, "tool");
        let target = text(&row, "target");
        let until = unix_field(&row, "until").unwrap_or(0);
        if id.is_empty() || tool.is_empty() {
            continue;
        }
        if grants.len() >= model::MAX_GRANTS {
            break;
        }
        grants.push(model::Grant { id, tool, target, until });
    }
    (next, grants)
}

fn save(st: &mut Json, next: u64, grants: &[model::Grant]) {
    let rows = grants.iter().map(|grant| {
        obj(vec![
            ("id", s(&grant.id)),
            ("tool", s(&grant.tool)),
            ("target", s(&grant.target)),
            ("until", Num(grant.until.to_string())),
        ])
    }).collect();
    put(st, KEY, obj(vec![("next", Num(next.to_string())), ("grants", Arr(rows))]));
}

fn fields_of(args: &Json) -> Vec<String> {
    ["path", "other", "url", "host", "endpoint", "target", "command", "file", "name"]
        .into_iter()
        .map(|key| text(args, key))
        .filter(|value| !value.is_empty())
        .collect()
}

fn field_refs(fields: &[String]) -> Vec<&str> {
    fields.iter().map(String::as_str).collect()
}

pub(super) fn allow_still_live(rule: &Json) -> bool {
    if get(rule, "until") == &Null {
        return true;
    }
    match unix_field(rule, "until") {
        Ok(until) => until > now_unix(),
        Err(_) => true,
    }
}

pub(super) fn live_grant(st: &Json, tool: &str, args: &Json) -> Option<Json> {
    let (_next, grants) = load(st);
    let fields = fields_of(args);
    let refs = field_refs(&fields);
    let grant = model::covering(&grants, tool, &refs, now_unix())?;
    Some(obj(vec![
        ("id", s(&grant.id)),
        ("text", s("time-boxed allow")),
        ("scope", s("tool")),
        ("tool", s(&grant.tool)),
        ("target", s(&grant.target)),
        ("decision", s("allow")),
        ("until", Num(grant.until.to_string())),
    ]))
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action"],
        "grant" => &["action", "tool", "target", "until"],
        "revoke" => &["action", "id"],
        "match" => &["action", "tool", "target", "now", "path", "url", "host", "endpoint", "command", "file", "name", "other"],
        _ => return Err("Choose list, grant, revoke, or match for the permit window".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Permit window arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected permit window arguments".into());
    }
    match action.as_str() {
        "grant" => {
            let tool = text(args, "tool");
            if tool != "*" && !model::bounded_name(&tool, model::MAX_TOOL) {
                return Err("tool must be a name or *".into());
            }
            let target = if get(args, "target") == &Null { String::new() } else { text(args, "target") };
            if !model::bounded_target(&target) {
                return Err("target must be at most 256 characters without control characters".into());
            }
            if tool == "*" && target.is_empty() {
                return Err("a grant for every tool needs a target".into());
            }
            unix_field(args, "until")?;
        }
        "revoke" => {
            let id = text(args, "id");
            if !model::bounded_name(&id, model::MAX_TOOL) {
                return Err("id must name a grant".into());
            }
        }
        "match" => {
            let tool = text(args, "tool");
            if !model::bounded_name(&tool, model::MAX_TOOL) {
                return Err("tool must be a name".into());
            }
            if get(args, "now") != &Null {
                unix_field(args, "now")?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "match")
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    validate(args)?;
    let _ = st;
    Ok(())
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let (mut next, mut grants) = load(st);
    let document = match action.as_str() {
        "list" => {
            let now = now_unix();
            let rows = grants.iter().map(|grant| {
                obj(vec![
                    ("id", s(&grant.id)),
                    ("tool", s(&grant.tool)),
                    ("target", s(&grant.target)),
                    ("until", Num(grant.until.to_string())),
                    ("active", Bool(grant.live(now))),
                ])
            }).collect();
            obj(vec![("action", s("list")), ("now", Num(now.to_string())), ("grants", Arr(rows)), ("prompt", Bool(false))])
        }
        "grant" => {
            if grants.len() >= model::MAX_GRANTS {
                return Err("permit window is full".into());
            }
            let tool = text(args, "tool");
            let target = if get(args, "target") == &Null { String::new() } else { text(args, "target") };
            let until = unix_field(args, "until")?;
            let id = format!("grant-{next}");
            next = next.saturating_add(1);
            grants.push(model::Grant { id: id.clone(), tool, target, until });
            save(st, next, &grants);
            obj(vec![("action", s("grant")), ("id", s(&id)), ("until", Num(until.to_string())), ("prompt", Bool(false))])
        }
        "revoke" => {
            let id = text(args, "id");
            let before = grants.len();
            grants.retain(|grant| grant.id != id);
            if grants.len() == before {
                return Err("grant was not found".into());
            }
            save(st, next, &grants);
            obj(vec![("action", s("revoke")), ("id", s(&id)), ("prompt", Bool(false))])
        }
        "match" => {
            let now = optional_now(args)?;
            let fields = fields_of(args);
            let refs = field_refs(&fields);
            let grant = model::covering(&grants, &text(args, "tool"), &refs, now);
            obj(vec![
                ("action", s("match")),
                ("covered", Bool(grant.is_some())),
                ("id", grant.map(|grant| s(&grant.id)).unwrap_or(Null)),
                ("until", grant.map(|grant| Num(grant.until.to_string())).unwrap_or(Null)),
                ("now", Num(now.to_string())),
                ("prompt", Bool(false)),
            ])
        }
        _ => return Err("Choose list, grant, revoke, or match for the permit window".into()),
    };
    Ok(document.string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_proposal(path: &str) -> Json {
        obj(vec![("tool", s("read")), ("args", obj(vec![("path", s(path))]))])
    }

    #[test]
    fn parity_permit_window_expires_and_a_deny_still_wins() {
        let mut state = obj(vec![("root", s("/home/owner/project"))]);
        let expired = execute(&mut state, &obj(vec![("action", s("grant")), ("tool", s("read")), ("until", Num("1".into()))]), false).unwrap();
        let expired = parse(&expired).unwrap();
        let missed = execute(&mut state, &obj(vec![
            ("action", s("match")),
            ("tool", s("read")),
            ("path", s("/home/owner/project/a.rs")),
            ("now", Num("100".into())),
        ]), false).unwrap();
        let missed = parse(&missed).unwrap();
        assert_eq!(get(&missed, "covered"), &Bool(false));
        assert!(!harness_rules::standing(&state, &read_proposal("/home/owner/project/a.rs")));

        execute(&mut state, &obj(vec![("action", s("revoke")), ("id", s(&text(&expired, "id")))]), false).unwrap();
        execute(&mut state, &obj(vec![
            ("action", s("grant")),
            ("tool", s("read")),
            ("target", s("/home/owner/project/")),
            ("until", Num("4000000000".into())),
        ]), false).unwrap();
        let hit = parse(&execute(&mut state, &obj(vec![
            ("action", s("match")),
            ("tool", s("read")),
            ("path", s("/home/owner/project/a.rs")),
            ("now", Num("100".into())),
        ]), false).unwrap()).unwrap();
        assert_eq!(get(&hit, "covered"), &Bool(true));
        assert_eq!(harness_rules::decision(&state, "read", get(&read_proposal("/home/owner/project/a.rs"), "args")).0, "allow");
        assert!(harness_rules::standing(&state, &read_proposal("/home/owner/project/a.rs")));
        assert!(!harness_rules::standing(&state, &read_proposal("/etc/hosts")));

        let deny = obj(vec![
            ("id", s("deny-read")),
            ("text", s("no outside reads")),
            ("scope", s("tool")),
            ("tool", s("read")),
            ("decision", s("deny")),
            ("enabled", Bool(true)),
        ]);
        put(&mut state, "harness_policy", obj(vec![("decisions", Arr(vec![deny]))]));
        assert_eq!(harness_rules::decision(&state, "read", get(&read_proposal("/home/owner/project/a.rs"), "args")).0, "deny");
        assert!(!harness_rules::standing(&state, &read_proposal("/home/owner/project/a.rs")));
    }

    #[test]
    fn parity_permit_window_allow_rule_stops_at_its_instant() {
        let rule = |until: &str| {
            obj(vec![
                ("id", s("temp-allow")),
                ("text", s("temporary read")),
                ("scope", s("tool")),
                ("tool", s("read")),
                ("decision", s("allow")),
                ("until", Num(until.into())),
                ("enabled", Bool(true)),
            ])
        };
        let past = obj(vec![("harness_policy", obj(vec![("decisions", Arr(vec![rule("1")]))]))]);
        assert_ne!(harness_rules::decision(&past, "read", &obj(vec![("path", s("/home/owner/project/a.rs"))])).0, "allow");
        let future = obj(vec![("harness_policy", obj(vec![("decisions", Arr(vec![rule("4000000000")]))]))]);
        assert_eq!(harness_rules::decision(&future, "read", &obj(vec![("path", s("/home/owner/project/a.rs"))])).0, "allow");
        assert!(harness_rules::standing(&future, &read_proposal("/home/owner/project/a.rs")));
    }
}
