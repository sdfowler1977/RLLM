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
        "surface_params" => {
            let input = required_text(args, "input")?;
            if input.len() > 64 * 1024 {
                return Err("Parameter input is limited to 65536 bytes".into());
            }
            &["action", "input"]
        }
        "compare_identity" => {
            for key in ["left", "right"] {
                let value = required_text(args, key)?;
                if value.len() > 2 * 1024 * 1024 {
                    return Err("Each compared body is limited to 2 MiB of hex".into());
                }
            }
            &["action", "left", "right", "left_encoding", "right_encoding"]
        }        "import" => {
            let document = required_text(args, "document")?;
            if document.is_empty() {
                return Err("Import document is empty".into());
            }
            model::import_json(&document)?;
            &["action", "document"]
        }
        _ => return Err("Choose ingest, label, link, list, search, query, export, import, surface_params or compare_identity for the session map".into()),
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

/// Parameter names carried by a recorded request target, query, or form body.
/// A URL or path uses the part after `?`. Each `&`-separated or `;`-separated
/// pair contributes the text before its first `=`, or the whole pair when it
/// has no `=`. A pair whose name is empty, or holds a character that cannot be
/// part of a name (whitespace, quotes, brackets, control bytes), is skipped,
/// and the other valid names are kept. A cut-off final pair still yields its
/// name when the name itself is complete. Percent escapes are kept as written.
fn surface_params(input: &str) -> Vec<String> {
    let mut body = input.trim();
    if let Some((_, query)) = body.split_once('?') {
        body = query;
    }
    if let Some((query, _)) = body.split_once('#') {
        body = query;
    }
    let mut names: Vec<String> = Vec::new();
    for pair in body.split(['&', ';']) {
        let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair).trim();
        if name.is_empty() || name.len() > 256 {
            continue;
        }
        let valid = name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'%' | b'[' | b']' | b':' | b'+')
        });
        if !valid {
            continue;
        }
        if !names.iter().any(|have| have == name) {
            names.push(name.to_string());
        }
    }
    names
}

struct DecodedBody {
    bytes: Vec<u8>,
    coding: &'static str,
}

fn hex_bytes(value: &str) -> Result<Vec<u8>> {
    let value = value.trim();
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("A compared body must be an even-length hex string".into());
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const IDENTITY_LIMIT: usize = 8 * 1024 * 1024;

fn inflate_raw(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut work = 128 * 1024 * 1024usize;
    png_inflate::decode_raw_bounded(bytes, IDENTITY_LIMIT, &mut work)
        .map(|(out, _)| out)
        .map_err(|e| format!("Raw deflate body did not decode: {e}"))
}

fn zlib_header(bytes: &[u8]) -> bool {
    bytes.len() >= 2
        && bytes[0] & 0x0f == 8
        && ((bytes[0] as usize) << 8 | bytes[1] as usize) % 31 == 0
        && bytes[1] & 0x20 == 0
}

/// Decode one recorded body for an identity comparison. The encoding may be
/// named (`identity`, `gzip`, `deflate`, `raw-deflate`); otherwise it is read
/// from the bytes. HTTP `deflate` is a zlib stream, but some servers send a
/// headerless raw deflate stream, so `deflate` tries zlib first and then raw.
fn decode_body(hex: &str, encoding: &str) -> Result<DecodedBody> {
    let bytes = hex_bytes(hex)?;
    let encoding = encoding.trim().to_ascii_lowercase();
    match encoding.as_str() {
        "identity" => Ok(DecodedBody { bytes, coding: "identity" }),
        "gzip" | "x-gzip" => http_content_coding::decode(&bytes, true, IDENTITY_LIMIT)
            .map(|bytes| DecodedBody { bytes, coding: "gzip" }),
        "raw-deflate" => inflate_raw(&bytes).map(|bytes| DecodedBody { bytes, coding: "raw-deflate" }),
        "deflate" => {
            if zlib_header(&bytes) {
                if let Ok(out) = inflate_raw(&bytes[2..]) {
                    return Ok(DecodedBody { bytes: out, coding: "deflate" });
                }
            }
            inflate_raw(&bytes).map(|bytes| DecodedBody { bytes, coding: "raw-deflate" })
        }
        "" => {
            if bytes.starts_with(&[0x1f, 0x8b]) {
                return http_content_coding::decode(&bytes, true, IDENTITY_LIMIT)
                    .map(|bytes| DecodedBody { bytes, coding: "gzip" });
            }
            if zlib_header(&bytes) {
                if let Ok(out) = inflate_raw(&bytes[2..]) {
                    return Ok(DecodedBody { bytes: out, coding: "deflate" });
                }
            }
            if let Ok(out) = inflate_raw(&bytes) {
                return Ok(DecodedBody { bytes: out, coding: "raw-deflate" });
            }
            Ok(DecodedBody { bytes, coding: "identity" })
        }
        other => Err(format!("Unknown body encoding {other}; use identity, gzip, deflate or raw-deflate")),
    }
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
        "surface_params" => {
            let names = surface_params(&required_text(args, "input")?);
            Ok(obj(vec![
                ("parameters", Arr(names.iter().map(|name| s(name)).collect())),
                ("count", Num(names.len().to_string())),
            ])
            .string())
        }
        "compare_identity" => {
            let left = decode_body(&required_text(args, "left")?, &optional_text(args, "left_encoding"))?;
            let right = decode_body(&required_text(args, "right")?, &optional_text(args, "right_encoding"))?;
            Ok(obj(vec![
                ("identical", Bool(left.bytes == right.bytes)),
                ("left_coding", s(left.coding)),
                ("right_coding", s(right.coding)),
                ("left_bytes", Num(left.bytes.len().to_string())),
                ("right_bytes", Num(right.bytes.len().to_string())),
            ])
            .string())
        }        "import" => {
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
