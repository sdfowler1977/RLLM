//! Session map of recorded HTTP exchange digests.
//!
//! Listing, search, and export do not change the record. Ingest, label, link,
//! and import do. Nothing here opens a socket or accepts unsolicited traffic.

use super::*;

#[path = "traffic_map_model.rs"]
mod model;

pub(super) const TOOL: &str = "traffic_map";
pub(super) const REFERENCE: &str = "traffic_map(action,...) keeps a session map of HTTP exchanges the owner already recorded. It does not open a socket, accept a proxy connection, or crawl. action ingest takes method, url, status, request_digest and response_digest. Each digest is 64 hex characters of bytes the owner already measured. Optional role and credential are short labels the owner assigns, not secrets, and values outside that alphabet are refused. Optional finding stores a findings evidence id on that exchange. The same method, url, status and digests update the existing row instead of adding a second one. action label takes id and a role, a credential, or both. action link takes id and finding. action list returns the endpoint inventory and accepts optional host, path and limit. action search and action query take host, path, or both. action export returns the session map as JSON. action import takes document, that JSON, and replaces the map when it parses. A bad digest, label, or document returns an error and leaves the stored map unchanged.";

const KEY: &str = "traffic_map";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;

fn required_text(args: &Json, key: &str) -> Result<String> {
    let value = get(args, key).text().map_err(|_| format!("Session map {key} must be text"))?;
    Ok(value.trim().to_string())
}

fn optional_text(args: &Json, key: &str) -> String {
    if get(args, key) == &Null {
        String::new()
    } else {
        text(args, key).trim().to_string()
    }
}

fn status_of(args: &Json) -> Result<u16> {
    let raw = match get(args, "status") {
        Num(value) | Str(value) => value.clone(),
        _ => return Err("Status must be a whole number".into()),
    };
    let status = raw.parse::<u16>().map_err(|_| "Status must be a whole number")?;
    if !(100..600).contains(&status) {
        return Err("Status must be from 100 to 599".into());
    }
    Ok(status)
}

fn draft_of(args: &Json) -> Result<model::Draft> {
    Ok(model::Draft {
        method: required_text(args, "method")?,
        url: required_text(args, "url")?,
        status: status_of(args)?,
        request_digest: required_text(args, "request_digest")?,
        response_digest: required_text(args, "response_digest")?,
        role: optional_text(args, "role"),
        credential: optional_text(args, "credential"),
        finding_id: optional_text(args, "finding"),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Session map arguments must be an object".into()); };
    if model::live_capture_refused(&text(args, "action")) {
        return Err("Live capture, crawl, proxy and replay are refused".into());
    }
    let allowed: &[&str] = match text(args, "action").as_str() {
        "ingest" => {
            model::check_draft(&draft_of(args)?)?;
            &["action", "method", "url", "status", "request_digest", "response_digest", "role", "credential", "finding"]
        }
        "label" => {
            let id = required_text(args, "id")?;
            if id.is_empty() {
                return Err("Exchange id is empty".into());
            }
            model::label(&mut populated(&id), &id, &optional_text(args, "role"), &optional_text(args, "credential"))?;
            &["action", "id", "role", "credential"]
        }
        "link" => {
            let id = required_text(args, "id")?;
            if id.is_empty() {
                return Err("Exchange id is empty".into());
            }
            model::link_finding(&mut populated(&id), &id, &required_text(args, "finding")?)?;
            &["action", "id", "finding"]
        }
        "list" => {
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > model::MAX_LIST {
                    return Err(format!("Session map limit must be 1–{}", model::MAX_LIST));
                }
            }
            check_filter(args)?;
            &["action", "host", "path", "limit"]
        }
        "search" | "query" => {
            if optional_text(args, "host").is_empty() && optional_text(args, "path").is_empty() {
                return Err("Search needs a host or a path".into());
            }
            check_filter(args)?;
            &["action", "host", "path"]
        }
        "export" => &["action"],
        "import" => {
            let document = required_text(args, "document")?;
            if document.is_empty() {
                return Err("Import document is empty".into());
            }
            model::import_json(&document)?;
            &["action", "document"]
        }
        _ => return Err("Choose ingest, label, link, list, search, query, export or import for the session map".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected session map arguments".into());
    }
    Ok(())
}

fn populated(id: &str) -> model::Map {
    let mut map = model::Map::default();
    map.exchanges.push(model::Exchange {
        id: id.to_string(),
        method: "GET".into(),
        url: "https://app.example/".into(),
        host: "app.example".into(),
        path: "/".into(),
        status: 200,
        request_digest: "0".repeat(64),
        response_digest: "0".repeat(64),
        roles: Vec::new(),
        credentials: Vec::new(),
        finding_ids: Vec::new(),
    });
    map
}

fn check_filter(args: &Json) -> Result<()> {
    if get(args, "host") != &Null || get(args, "path") != &Null {
        model::search(&model::Map::default(), &optional_text(args, "host"), &optional_text(args, "path")).map(|_| ())?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "search" | "query" | "export")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn load(st: &Json) -> Result<model::Map> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(model::Map::default());
    }
    let Obj(_) = document else {
        return Err("The session map record is not readable".into());
    };
    if get(document, "schema") != &Null && text(document, "schema") != SCHEMA {
        return Err("The session map record is not readable".into());
    }
    let body = text(document, "document");
    if body.is_empty() {
        return Ok(model::Map::default());
    }
    model::import_json(&body).map_err(|_| "The session map record is not readable".to_string())
}

fn store(st: &mut Json, map: &model::Map) -> Result<()> {
    let body = model::export_json(map);
    if body.len() > LIMIT_BYTES {
        return Err(format!("The session map would pass its {LIMIT_BYTES} byte allowance; the existing record is unchanged"));
    }
    put(st, KEY, obj(vec![("schema", s(SCHEMA)), ("document", s(&body))]));
    Ok(())
}

fn exchange_json(row: &model::Exchange) -> Json {
    obj(vec![
        ("id", s(&row.id)),
        ("method", s(&row.method)),
        ("url", s(&row.url)),
        ("host", s(&row.host)),
        ("path", s(&row.path)),
        ("status", Num(row.status.to_string())),
        ("request_digest", s(&row.request_digest)),
        ("response_digest", s(&row.response_digest)),
        ("roles", Arr(row.roles.iter().map(|item| s(item)).collect())),
        ("credentials", Arr(row.credentials.iter().map(|item| s(item)).collect())),
        ("finding_ids", Arr(row.finding_ids.iter().map(|item| s(item)).collect())),
    ])
}

fn endpoint_json(row: &model::Endpoint) -> Json {
    obj(vec![
        ("method", s(&row.method)),
        ("host", s(&row.host)),
        ("path", s(&row.path)),
        ("exchange_ids", Arr(row.exchange_ids.iter().map(|item| s(item)).collect())),
        ("roles", Arr(row.roles.iter().map(|item| s(item)).collect())),
        ("credentials", Arr(row.credentials.iter().map(|item| s(item)).collect())),
    ])
}

fn list_json(map: &model::Map, rows: &[model::Endpoint]) -> Json {
    obj(vec![
        ("endpoints", Arr(rows.iter().map(endpoint_json).collect())),
        ("count", Num(rows.len().to_string())),
        ("exchanges", Num(map.exchanges.len().to_string())),
    ])
}

fn filter_endpoints(map: &model::Map, host: &str, path: &str) -> Result<Vec<model::Endpoint>> {
    if host.is_empty() && path.is_empty() {
        return Ok(map.endpoints.clone());
    }
    let matched = model::search(map, host, path)?;
    let mut rows = Vec::new();
    for endpoint in &map.endpoints {
        if matched.iter().any(|row| row.method == endpoint.method && row.host == endpoint.host && row.path == endpoint.path) && !rows.iter().any(|row: &model::Endpoint| row.method == endpoint.method && row.host == endpoint.host && row.path == endpoint.path) {
            rows.push(endpoint.clone());
        }
    }
    Ok(rows)
}

pub(super) fn execute(st: &mut Json, args: &Json, origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, origin)?;
    let action = text(args, "action");
    match action.as_str() {
        "list" => {
            let map = load(st)?;
            let mut rows = filter_endpoints(&map, &optional_text(args, "host"), &optional_text(args, "path"))?;
            let limit = if get(args, "limit") == &Null { 50 } else { number(args, "limit").min(model::MAX_LIST) };
            rows.truncate(limit);
            Ok(list_json(&map, &rows).string())
        }
        "search" | "query" => {
            let map = load(st)?;
            let rows = model::search(&map, &optional_text(args, "host"), &optional_text(args, "path"))?;
            let document = obj(vec![
                ("exchanges", Arr(rows.iter().map(exchange_json).collect())),
                ("count", Num(rows.len().to_string())),
            ]);
            Ok(document.string())
        }
        "export" => {
            let map = load(st)?;
            Ok(model::export_json(&map))
        }
        "ingest" => {
            let mut map = load(st)?;
            let outcome = model::ingest(&mut map, draft_of(args)?)?;
            store(st, &map)?;
            let row = map.exchanges.iter().find(|item| item.id == outcome.id).cloned();
            let document = obj(vec![
                ("added", Bool(outcome.added)),
                ("id", s(&outcome.id)),
                ("exchanges", Num(outcome.exchanges.to_string())),
                ("exchange", row.as_ref().map(exchange_json).unwrap_or(Null)),
            ]);
            Ok(document.string())
        }
        "label" => {
            let mut map = load(st)?;
            let id = required_text(args, "id")?;
            model::label(&mut map, &id, &optional_text(args, "role"), &optional_text(args, "credential"))?;
            store(st, &map)?;
            let row = map.exchanges.iter().find(|item| item.id == id).cloned();
            Ok(obj(vec![("id", s(&id)), ("exchange", row.as_ref().map(exchange_json).unwrap_or(Null))]).string())
        }
        "link" => {
            let mut map = load(st)?;
            let id = required_text(args, "id")?;
            model::link_finding(&mut map, &id, &required_text(args, "finding")?)?;
            store(st, &map)?;
            let row = map.exchanges.iter().find(|item| item.id == id).cloned();
            Ok(obj(vec![("id", s(&id)), ("exchange", row.as_ref().map(exchange_json).unwrap_or(Null))]).string())
        }
        "import" => {
            let map = model::import_json(&required_text(args, "document")?)?;
            store(st, &map)?;
            Ok(model::export_json(&map))
        }
        _ => Err("Choose ingest, label, link, list, search, query, export or import for the session map".into()),
    }
}

#[cfg(test)]
mod wiring_tests {
    use super::*;

    fn digest(seed: &str) -> String {
        let mut out = String::new();
        for byte in seed.bytes().cycle().take(32) {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    fn ingest_args() -> Json {
        obj(vec![
            ("action", s("ingest")),
            ("method", s("GET")),
            ("url", s("https://app.example/items")),
            ("status", Num("200".into())),
            ("request_digest", s(&digest("req"))),
            ("response_digest", s(&digest("resp"))),
            ("role", s("admin")),
        ])
    }

    #[test]
    fn yolo_stands_down() {
        let args = ingest_args();
        let proposal = obj(vec![("tool", s(TOOL)), ("args", args.clone())]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &proposal));
        assert!(permissions::stands_down(&yolo, &proposal));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &proposal));
        assert!(!permissions::stands_down(&review, &proposal));
        let mut state = yolo;
        let output = execute(&mut state, &args, false).unwrap();
        assert!(get(&state, "pending") == &Null);
        assert!(output.contains("admin"));
        assert!(!output.contains("pending"));
    }
}
