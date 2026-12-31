//! Session map of recorded HTTP exchange digests and passive WAF assessments.
//!
//! Listing, search, classify_waf, and export do not change the record. Ingest,
//! label, link, delete/remove, and import do. Nothing here opens a socket or
//! accepts unsolicited traffic.

use super::*;

#[path = "traffic_map_model.rs"]
pub(crate) mod model;

pub(crate) const TOOL: &str = "traffic_map";
pub(crate) const REFERENCE: &str = "traffic_map(action,...) keeps a session map of HTTP exchanges the owner already recorded and passively classifies WAF interceptions (policy waf-passive-v1). It does not open a socket, accept a proxy connection, or crawl. action ingest takes method, url, status, request_digest and response_digest, plus optional role, credential, finding, and optional capture-time response_headers, response_cookies, response_body (<=64 KiB scanned) or validated waf assessment; raw header values and response text are never stored. action classify_waf passively classifies recorded response status, response_headers, response_cookies and response_body without mutating the map. action label takes id and role/credential. action link takes id and finding. action delete (or remove) takes id or host and cascades deletion of stored WAF assessments. action list returns the endpoint inventory (including WAF assessments) and accepts optional host, path, waf_vendor and limit. action search and action query return matching exchanges (including WAF assessments) for host, path and/or waf_vendor. action export returns the session map JSON. action import takes document and replaces the map when valid. A bad digest, label, waf assessment, or document returns an error and leaves the stored map unchanged.";

const KEY: &str = "traffic_map";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;
const GUI_PAGE: usize = 12;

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

fn waf_for_ingest(args: &Json, status: u16) -> Result<Option<crate::waf_classifier::WafAssessment>> {
    let has_material = get(args, "response_headers") != &Null
        || get(args, "response_cookies") != &Null
        || get(args, "response_body") != &Null;
    let explicit = match get(args, "waf") {
        Null => None,
        value => Some(crate::waf_classifier::from_json(value, Some(status))?),
    };
    if has_material {
        let headers = crate::waf_classifier::parse_headers_arg(args.get("response_headers").ok())?;
        let cookies = crate::waf_classifier::parse_cookies_arg(args.get("response_cookies").ok())?;
        let body = crate::waf_classifier::parse_body_arg(args.get("response_body").ok())?;
        let computed = crate::waf_classifier::classify(status, &headers, &cookies, body.as_bytes());
        if let Some(ref stated) = explicit {
            if computed.as_ref() != Some(stated) {
                return Err("Supplied waf assessment does not match passive classification of the recorded response".into());
            }
        }
        return Ok(computed);
    }
    Ok(explicit)
}

fn draft_of(args: &Json) -> Result<model::Draft> {
    let status = status_of(args)?;
    let waf = waf_for_ingest(args, status)?;
    Ok(model::Draft {
        method: required_text(args, "method")?,
        url: required_text(args, "url")?,
        status,
        request_digest: required_text(args, "request_digest")?,
        response_digest: required_text(args, "response_digest")?,
        role: optional_text(args, "role"),
        credential: optional_text(args, "credential"),
        finding_id: optional_text(args, "finding"),
        waf,
    })
}

pub(crate) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Session map arguments must be an object".into()); };
    if model::live_capture_refused(&text(args, "action")) {
        return Err("Live capture, crawl, proxy and replay are refused".into());
    }
    let allowed: &[&str] = match text(args, "action").as_str() {
        "ingest" => {
            model::check_draft(&draft_of(args)?)?;
            &[
                "action",
                "method",
                "url",
                "status",
                "request_digest",
                "response_digest",
                "role",
                "credential",
                "finding",
                "response_headers",
                "response_cookies",
                "response_body",
                "waf",
            ]
        }
        "classify_waf" => {
            crate::waf_classifier::classify_from_json_args(args)?;
            &["action", "status", "response_headers", "response_cookies", "response_body"]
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
        "delete" | "remove" => {
            let id = optional_text(args, "id");
            let host = optional_text(args, "host");
            if id.is_empty() == host.is_empty() {
                return Err("Delete needs either id or host".into());
            }
            if !host.is_empty() {
                model::search(&model::Map::default(), &host, "").map(|_| ())?;
            }
            &["action", "id", "host"]
        }
        "list" => {
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > model::MAX_LIST {
                    return Err(format!("Session map limit must be 1–{}", model::MAX_LIST));
                }
            }
            check_filter(args)?;
            &["action", "host", "path", "waf_vendor", "limit"]
        }
        "search" | "query" => {
            if optional_text(args, "host").is_empty()
                && optional_text(args, "path").is_empty()
                && optional_text(args, "waf_vendor").is_empty()
            {
                return Err("Search needs a host, a path, or a waf_vendor".into());
            }
            check_filter(args)?;
            &["action", "host", "path", "waf_vendor"]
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
        }
        "import" => {
            let document = required_text(args, "document")?;
            if document.is_empty() {
                return Err("Import document is empty".into());
            }
            model::import_json(&document)?;
            &["action", "document"]
        }
        _ => return Err("Choose ingest, classify_waf, label, link, delete, remove, list, search, query, export, import, surface_params or compare_identity for the session map".into()),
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
        waf: None,
    });
    map
}

fn check_filter(args: &Json) -> Result<()> {
    let host = optional_text(args, "host");
    let path = optional_text(args, "path");
    let waf_vendor = optional_text(args, "waf_vendor");
    if !host.is_empty() || !path.is_empty() || !waf_vendor.is_empty() {
        model::search_filtered(&model::Map::default(), &host, &path, &waf_vendor).map(|_| ())?;
    }
    Ok(())
}

pub(crate) fn read_only(args: &Json) -> bool {
    matches!(
        text(args, "action").as_str(),
        "list" | "search" | "query" | "export" | "classify_waf" | "surface_params" | "compare_identity"
    )
}

pub(crate) fn check(_st: &Json, args: &Json) -> Result<()> {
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
    let mut fields = vec![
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
    ];
    if let Some(ref waf) = row.waf {
        fields.push(("waf", crate::waf_classifier::to_json(waf)));
    }
    obj(fields)
}

fn endpoint_json(row: &model::Endpoint) -> Json {
    let mut fields = vec![
        ("method", s(&row.method)),
        ("host", s(&row.host)),
        ("path", s(&row.path)),
        ("exchange_ids", Arr(row.exchange_ids.iter().map(|item| s(item)).collect())),
        ("roles", Arr(row.roles.iter().map(|item| s(item)).collect())),
        ("credentials", Arr(row.credentials.iter().map(|item| s(item)).collect())),
    ];
    if !row.waf.is_empty() {
        fields.push(("waf", Arr(row.waf.iter().map(crate::waf_classifier::to_json).collect())));
    }
    obj(fields)
}

fn list_json(map: &model::Map, rows: &[model::Endpoint]) -> Json {
    let waf_exchanges = map.exchanges.iter().filter(|row| row.waf.is_some()).count();
    obj(vec![
        ("endpoints", Arr(rows.iter().map(endpoint_json).collect())),
        ("count", Num(rows.len().to_string())),
        ("exchanges", Num(map.exchanges.len().to_string())),
        ("waf_exchanges", Num(waf_exchanges.to_string())),
    ])
}

fn filter_endpoints(map: &model::Map, host: &str, path: &str, waf_vendor: &str) -> Result<Vec<model::Endpoint>> {
    if host.is_empty() && path.is_empty() && waf_vendor.is_empty() {
        return Ok(map.endpoints.clone());
    }
    let matched = model::search_filtered(map, host, path, waf_vendor)?;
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
pub(crate) fn execute(st: &mut Json, args: &Json, origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, origin)?;
    let action = text(args, "action");
    match action.as_str() {
        "classify_waf" => {
            let waf = crate::waf_classifier::classify_from_json_args(args)?;
            Ok(obj(vec![
                ("classified", Bool(waf.is_some())),
                ("waf", waf.as_ref().map(crate::waf_classifier::to_json).unwrap_or(Null)),
                ("policy_version", s(crate::waf_classifier::POLICY_VERSION)),
            ])
            .string())
        }
        "list" => {
            let map = load(st)?;
            let mut rows = filter_endpoints(
                &map,
                &optional_text(args, "host"),
                &optional_text(args, "path"),
                &optional_text(args, "waf_vendor"),
            )?;
            let limit = if get(args, "limit") == &Null { 50 } else { number(args, "limit").min(model::MAX_LIST) };
            rows.truncate(limit);
            Ok(list_json(&map, &rows).string())
        }
        "search" | "query" => {
            let map = load(st)?;
            let rows = model::search_filtered(
                &map,
                &optional_text(args, "host"),
                &optional_text(args, "path"),
                &optional_text(args, "waf_vendor"),
            )?;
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
        "delete" | "remove" => {
            let mut map = load(st)?;
            let id = optional_text(args, "id");
            let host = optional_text(args, "host");
            let outcome = if !id.is_empty() {
                model::remove_exchange(&mut map, &id)?
            } else {
                model::remove_host(&mut map, &host)?
            };
            store(st, &map)?;
            Ok(obj(vec![
                ("removed", Num(outcome.removed.to_string())),
                ("removed_ids", Arr(outcome.removed_ids.iter().map(|item| s(item)).collect())),
                ("removed_waf", Num(outcome.removed_waf.to_string())),
                ("exchanges", Num(outcome.exchanges.to_string())),
            ])
            .string())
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
        }
        "import" => {
            let map = model::import_json(&required_text(args, "document")?)?;
            store(st, &map)?;
            Ok(model::export_json(&map))
        }
        _ => Err("Choose ingest, classify_waf, label, link, delete, remove, list, search, query, export, import, surface_params or compare_identity for the session map".into()),
    }
}

/// JSON-lines / C-ABI standalone operation handler for `op: "traffic_map"`.
pub(crate) fn operation(v: &Json) -> Result<Json> {
    let Obj(fields) = v else {
        return Err("traffic_map request must be an object".into());
    };
    if fields.keys().any(|key| !["op", "state", "args"].contains(&key.as_str())) {
        return Err("Unexpected traffic_map operation field".into());
    }
    let mut st = match get(v, "state") {
        Null => obj(vec![]),
        other @ Obj(_) => other.clone(),
        _ => return Err("traffic_map state must be an object".into()),
    };
    let args = v.get("args")?;
    let output = execute(&mut st, args, false)?;
    Ok(obj(vec![
        ("output", parse(&output)?),
        ("state", st),
    ]))
}

pub(super) fn handles(action: &str) -> bool {
    matches!(
        action,
        "traffic_map_view"
            | "traffic_map_search"
            | "traffic_map_next"
            | "traffic_map_previous"
            | "traffic_map_delete"
            | "traffic_map_delete_confirm"
    ) || action.starts_with("traffic_map_exchange:")
        || action.starts_with("traffic_map_delete_host:")
}

fn filtered_gui_exchanges(st: &Json, map: &model::Map) -> Result<Vec<model::Exchange>> {
    let edit = get(st, "edit");
    let host = text(edit, "host").trim().to_string();
    let path = text(edit, "path").trim().to_string();
    let waf_vendor = text(edit, "waf_vendor").trim().to_string();
    if host.is_empty() && path.is_empty() && waf_vendor.is_empty() {
        return Ok(map.exchanges.clone());
    }
    model::search_filtered(map, &host, &path, &waf_vendor)
}

pub(super) fn event(st: &mut Json, action: &str) -> Result<()> {
    if interaction::locked(st) {
        return Err("Finish or cancel the current operation before browsing the traffic map".into());
    }
    if let Some(id) = action.strip_prefix("traffic_map_exchange:") {
        let map = load(st)?;
        if !map.exchanges.iter().any(|row| row.id == id) {
            return Err("Selected traffic exchange no longer exists".into());
        }
        put(st, "traffic_map_selected_id", s(id));
        put(st, "dialog", s("traffic_map_exchange"));
        return Ok(());
    }
    if let Some(host) = action.strip_prefix("traffic_map_delete_host:") {
        let map = load(st)?;
        let normalized = model::search(&map, host, "")?;
        if normalized.is_empty() {
            return Err("No exchanges exist for that host".into());
        }
        put(st, "traffic_map_delete_kind", s("host"));
        put(st, "traffic_map_delete_target", s(host));
        put(st, "dialog", s("traffic_map_delete"));
        return Ok(());
    }
    if action == "traffic_map_delete" {
        if text(st, "dialog") != "traffic_map_exchange" {
            return Err("Open an exchange before confirming deletion".into());
        }
        let id = text(st, "traffic_map_selected_id");
        let map = load(st)?;
        if !map.exchanges.iter().any(|row| row.id == id) {
            return Err("Selected traffic exchange no longer exists".into());
        }
        put(st, "traffic_map_delete_kind", s("exchange"));
        put(st, "traffic_map_delete_target", s(&id));
        put(st, "dialog", s("traffic_map_delete"));
        return Ok(());
    }
    if action == "traffic_map_delete_confirm" {
        if text(st, "dialog") != "traffic_map_delete" {
            return Err("Open the deletion review before confirming".into());
        }
        let kind = text(st, "traffic_map_delete_kind");
        let target = text(st, "traffic_map_delete_target");
        let mut map = load(st)?;
        let outcome = if kind == "host" {
            model::remove_host(&mut map, &target)?
        } else {
            model::remove_exchange(&mut map, &target)?
        };
        store(st, &map)?;
        put(st, "traffic_map_selected_id", Null);
        put(st, "traffic_map_delete_kind", Null);
        put(st, "traffic_map_delete_target", Null);
        put(st, "traffic_map_offset", Num("0".into()));
        if kind == "host" {
            put(st, "edit", obj(vec![]));
        }
        put(
            st,
            "notice",
            s(&format!(
                "Deleted {} traffic exchange(s) and {} passive WAF assessment(s).",
                outcome.removed, outcome.removed_waf
            )),
        );
        put(st, "dialog", s("traffic_map"));
        return Ok(());
    }
    if action == "traffic_map_view" {
        put(st, "edit", obj(vec![]));
        put(st, "traffic_map_offset", Num("0".into()));
    } else if action == "traffic_map_search" {
        let map = load(st)?;
        filtered_gui_exchanges(st, &map)?;
        put(st, "traffic_map_offset", Num("0".into()));
    } else if action == "traffic_map_next" {
        let offset = number(st, "traffic_map_offset");
        put(st, "traffic_map_offset", Num(offset.saturating_add(GUI_PAGE).min(model::MAX_EXCHANGES).to_string()));
    } else if action == "traffic_map_previous" {
        let offset = number(st, "traffic_map_offset");
        put(st, "traffic_map_offset", Num(offset.saturating_sub(GUI_PAGE).to_string()));
    }
    put(st, "dialog", s("traffic_map"));
    Ok(())
}

pub(super) fn dialog(st: &Json) -> Json {
    let dialog = text(st, "dialog");
    if dialog == "traffic_map_delete" {
        let kind = text(st, "traffic_map_delete_kind");
        let target = text(st, "traffic_map_delete_target");
        let title = if kind == "host" {
            "Delete host traffic and WAF data?"
        } else {
            "Delete traffic exchange?"
        };
        return modal(
            title,
            vec![
                field_ui("target", if kind == "host" { "Host" } else { "Exchange ID" }, &target, "readonly"),
                field_ui(
                    "effect",
                    "Effect",
                    "Permanently removes the selected recorded exchange(s) from the session map along with any stored passive WAF assessment(s).",
                    "readonly",
                ),
            ],
            vec![
                button("Confirm delete", "traffic_map_delete_confirm"),
                button("Keep", "traffic_map_view"),
            ],
        );
    }
    if dialog == "traffic_map_exchange" {
        let id = text(st, "traffic_map_selected_id");
        return match load(st) {
            Ok(map) => match map.exchanges.iter().find(|row| row.id == id) {
                Some(row) => {
                    let waf_text = match &row.waf {
                        Some(waf) => crate::waf_classifier::format_detail(waf),
                        None => format!("No passive WAF signature detected (policy {}).", crate::waf_classifier::POLICY_VERSION),
                    };
                    let labels = format!(
                        "Roles: {}\nCredentials: {}\nFindings: {}",
                        if row.roles.is_empty() { "none".into() } else { row.roles.join(", ") },
                        if row.credentials.is_empty() { "none".into() } else { row.credentials.join(", ") },
                        if row.finding_ids.is_empty() { "none".into() } else { row.finding_ids.join(", ") },
                    );
                    modal(
                        "Recorded exchange",
                        vec![
                            field_ui("request", "Exchange", &format!("{} {} {}", row.method, row.status, row.url), "readonly"),
                            field_ui("id", "Exchange ID", &row.id, "readonly"),
                            field_ui("waf", "Passive WAF assessment", &waf_text, "readonly"),
                            field_ui(
                                "digests",
                                "Recorded digests",
                                &format!("Request SHA-256: {}\nResponse SHA-256: {}", row.request_digest, row.response_digest),
                                "readonly",
                            ),
                            field_ui("labels", "Session labels", &labels, "readonly"),
                        ],
                        vec![
                            button("Delete exchange", "traffic_map_delete"),
                            button("Back to traffic map", "traffic_map_view"),
                        ],
                    )
                }
                None => modal(
                    "Recorded exchange",
                    vec![field_ui("status", "Unavailable", "Selected exchange is no longer in the traffic map.", "readonly")],
                    vec![button("Back to traffic map", "traffic_map_view")],
                ),
            },
            Err(error) => modal(
                "Recorded exchange",
                vec![field_ui("status", "Unavailable", &error, "readonly")],
                vec![button("Back to traffic map", "traffic_map_view")],
            ),
        };
    }
    let edit = get(st, "edit");
    let host_filter = text(edit, "host");
    let path_filter = text(edit, "path");
    let waf_filter = text(edit, "waf_vendor");
    let mut buttons = vec![
        button("Filter exchanges", "traffic_map_search"),
        button("Show all", "traffic_map_view"),
    ];
    let summary = match load(st) {
        Ok(map) => {
            let total_waf = map.exchanges.iter().filter(|row| row.waf.is_some()).count();
            match filtered_gui_exchanges(st, &map) {
                Ok(matches) => {
                    let offset = number(st, "traffic_map_offset");
                    for row in matches.iter().skip(offset).take(GUI_PAGE) {
                        let label = match &row.waf {
                            Some(waf) => format!(
                                "{} {} {}{} · {}",
                                row.method,
                                row.status,
                                row.host,
                                row.path,
                                crate::waf_classifier::badge(waf)
                            ),
                            None => format!("{} {} {}{}", row.method, row.status, row.host, row.path),
                        };
                        buttons.push(button(&label, &format!("traffic_map_exchange:{}", row.id)));
                    }
                    if offset > 0 {
                        buttons.push(button("Previous exchanges", "traffic_map_previous"));
                    }
                    if offset.saturating_add(GUI_PAGE) < matches.len() {
                        buttons.push(button("Next exchanges", "traffic_map_next"));
                    }
                    let trimmed_host = host_filter.trim();
                    if !trimmed_host.is_empty() && !matches.is_empty() {
                        buttons.push(button(
                            &format!("Delete host {trimmed_host} exchanges"),
                            &format!("traffic_map_delete_host:{trimmed_host}"),
                        ));
                    }
                    format!(
                        "{} matching of {} exchanges · {} endpoints · {} passive WAF detections (policy {}). Passive only; no sockets opened.",
                        matches.len(),
                        map.exchanges.len(),
                        map.endpoints.len(),
                        total_waf,
                        crate::waf_classifier::POLICY_VERSION,
                    )
                }
                Err(error) => error,
            }
        }
        Err(error) => error,
    };
    modal(
        "Traffic map",
        vec![
            field_ui("host", "Filter host", &host_filter, "text"),
            field_ui("path", "Filter path", &path_filter, "text"),
            field_ui("waf_vendor", "Filter WAF vendor (any, cloudflare, aws-waf, akamai, imperva, modsecurity-crs, safeline, alibaba-cloud-waf)", &waf_filter, "text"),
            field_ui("status", "Recorded session traffic", &summary, "readonly"),
        ],
        buttons,
    )
}


#[cfg(test)]
mod traffic_map_waf_tests {
    use super::*;

    fn digest(ch: char) -> String {
        std::iter::repeat(ch).take(64).collect()
    }

    #[test]
    fn capture_time_ingest_list_search_export_import_hygiene_and_delete_cascade() {
        let mut st = obj(vec![]);

        // 1. Ingest Cloudflare 403 block with dynamic secrets in headers and body
        let cf_res = parse(
            &execute(
                &mut st,
                &obj(vec![
                    ("action", s("ingest")),
                    ("method", s("GET")),
                    ("url", s("https://blocked.example/admin")),
                    ("status", Num("403".into())),
                    ("request_digest", s(&digest('a'))),
                    ("response_digest", s(&digest('b'))),
                    (
                        "response_headers",
                        obj(vec![
                            ("Server", s("cloudflare SECRET_TM_SRV")),
                            ("cf-ray", s("1234-SECRET_TM_RAY")),
                            ("cf-mitigated", s("block; id=SECRET_TM_MIT")),
                        ]),
                    ),
                    (
                        "response_body",
                        s("<title>Attention Required! | Cloudflare</title>SECRET_TM_BODY"),
                    ),
                ]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        let cf_id = text(&cf_res, "id");
        let cf_waf = get(get(&cf_res, "exchange"), "waf");
        assert_eq!(text(cf_waf, "vendor"), "cloudflare");
        assert_eq!(text(cf_waf, "interception_type"), "block");
        assert_eq!(text(cf_waf, "policy_version"), "waf-passive-v1");

        // 2. Ingest SafeLine (UTF-8 vendor_name "SafeLine / 雷池") on another host
        let sl_res = parse(
            &execute(
                &mut st,
                &obj(vec![
                    ("action", s("ingest")),
                    ("method", s("POST")),
                    ("url", s("https://cn.example/login")),
                    ("status", Num("403".into())),
                    ("request_digest", s(&digest('c'))),
                    ("response_digest", s(&digest('d'))),
                    (
                        "response_headers",
                        Arr(vec![
                            obj(vec![("name", s("x-safeline-waf")), ("value", s("SECRET_SL_HDR"))]),
                            obj(vec![("name", s("Set-Cookie")), ("value", s("sl-session=SECRET_SL_CK"))]),
                        ]),
                    ),
                    ("response_body", s("SafeLine WAF 雷池拦截 SECRET_SL_BODY")),
                ]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        let sl_id = text(&sl_res, "id");
        assert_eq!(text(get(get(&sl_res, "exchange"), "waf"), "vendor"), "safeline");
        assert_eq!(text(get(get(&sl_res, "exchange"), "waf"), "vendor_name"), "SafeLine / 雷池");

        // 3. Ingest generic app 403 behind CDN (MUST NOT classify)
        let app403_res = parse(
            &execute(
                &mut st,
                &obj(vec![
                    ("action", s("ingest")),
                    ("method", s("GET")),
                    ("url", s("https://blocked.example/profile")),
                    ("status", Num("403".into())),
                    ("request_digest", s(&digest('e'))),
                    ("response_digest", s(&digest('f'))),
                    (
                        "response_headers",
                        obj(vec![("Server", s("cloudflare")), ("cf-ray", s("9999-IAD"))]),
                    ),
                    ("response_body", s("{\"error\":\"forbidden\"}")),
                ]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(get(get(&app403_res, "exchange"), "waf"), &Null);

        // 4. Evidence hygiene check across stored state, list, search, query, export
        let exported = execute(&mut st, &obj(vec![("action", s("export"))]), false).unwrap();
        let listed = execute(&mut st, &obj(vec![("action", s("list"))]), false).unwrap();
        let searched = execute(
            &mut st,
            &obj(vec![("action", s("search")), ("waf_vendor", s("any"))]),
            false,
        )
        .unwrap();
        let queried = execute(
            &mut st,
            &obj(vec![("action", s("query")), ("waf_vendor", s("cloudflare"))]),
            false,
        )
        .unwrap();
        let state_dump = st.string();
        for blob in [&state_dump, &exported, &listed, &searched, &queried] {
            for secret in [
                "SECRET_TM_SRV",
                "SECRET_TM_RAY",
                "SECRET_TM_MIT",
                "SECRET_TM_BODY",
                "SECRET_SL_HDR",
                "SECRET_SL_CK",
                "SECRET_SL_BODY",
            ] {
                assert!(!blob.contains(secret), "secret {secret} leaked into stored/exposed output");
            }
        }

        // Verify list exposes WAF on endpoints and waf_exchanges count
        let listed_json = parse(&listed).unwrap();
        assert_eq!(number(&listed_json, "waf_exchanges"), 2);
        let endpoints = array(&listed_json, "endpoints");
        assert!(endpoints.iter().any(|ep| text(ep, "host") == "blocked.example" && !array(ep, "waf").is_empty()));
        assert!(endpoints.iter().any(|ep| text(ep, "host") == "cn.example" && !array(ep, "waf").is_empty()));

        // Verify search/query expose WAF
        let searched_json = parse(&searched).unwrap();
        assert_eq!(number(&searched_json, "count"), 2);
        let queried_json = parse(&queried).unwrap();
        assert_eq!(number(&queried_json, "count"), 1);
        assert_eq!(text(&array(&queried_json, "exchanges")[0], "id"), cf_id);

        // 5. Export -> import round-trip (including UTF-8 vendor_name "SafeLine / 雷池")
        let mut st_imported = obj(vec![]);
        let reexported = execute(
            &mut st_imported,
            &obj(vec![("action", s("import")), ("document", s(&exported))]),
            false,
        )
        .unwrap();
        assert_eq!(reexported, exported);

        // 6. Backward compatibility: import legacy schema-1 document without waf fields
        let legacy_doc = format!(
            "{{\"schema\":\"1\",\"exchanges\":[{{\"id\":\"{}\",\"method\":\"GET\",\"url\":\"https://legacy.example/\",\"host\":\"legacy.example\",\"path\":\"/\",\"status\":200,\"request_digest\":\"{}\",\"response_digest\":\"{}\",\"roles\":[],\"credentials\":[],\"finding_ids\":[]}}],\"endpoints\":[{{\"method\":\"GET\",\"host\":\"legacy.example\",\"path\":\"/\",\"exchange_ids\":[\"{}\"],\"roles\":[],\"credentials\":[]}}]}}",
            model::ingest(
                &mut model::Map::default(),
                model::Draft {
                    method: "GET".into(),
                    url: "https://legacy.example/".into(),
                    status: 200,
                    request_digest: digest('1'),
                    response_digest: digest('2'),
                    role: String::new(),
                    credential: String::new(),
                    finding_id: String::new(),
                    waf: None,
                },
            )
            .unwrap()
            .id,
            digest('1'),
            digest('2'),
            model::ingest(
                &mut model::Map::default(),
                model::Draft {
                    method: "GET".into(),
                    url: "https://legacy.example/".into(),
                    status: 200,
                    request_digest: digest('1'),
                    response_digest: digest('2'),
                    role: String::new(),
                    credential: String::new(),
                    finding_id: String::new(),
                    waf: None,
                },
            )
            .unwrap()
            .id,
        );
        let mut st_legacy = obj(vec![]);
        execute(
            &mut st_legacy,
            &obj(vec![("action", s("import")), ("document", s(&legacy_doc))]),
            false,
        )
        .expect("legacy schema-1 document imports cleanly");

        // 7. Delete-cascade by exchange id removes exchange AND its WAF assessment everywhere
        let del_one = parse(
            &execute(
                &mut st,
                &obj(vec![("action", s("delete")), ("id", s(&cf_id))]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(number(&del_one, "removed"), 1);
        assert_eq!(number(&del_one, "removed_waf"), 1);
        let after_del_one_export = execute(&mut st, &obj(vec![("action", s("export"))]), false).unwrap();
        assert!(!after_del_one_export.contains("cloudflare"));
        assert!(!after_del_one_export.contains(&cf_id));
        let after_del_one_list = parse(&execute(&mut st, &obj(vec![("action", s("list"))]), false).unwrap()).unwrap();
        assert_eq!(number(&after_del_one_list, "waf_exchanges"), 1);
        let after_del_one_query = parse(
            &execute(
                &mut st,
                &obj(vec![("action", s("query")), ("waf_vendor", s("cloudflare"))]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(number(&after_del_one_query, "count"), 0);

        // 8. Delete-cascade by host removes remaining WAF exchange completely
        let del_host = parse(
            &execute(
                &mut st,
                &obj(vec![("action", s("remove")), ("host", s("cn.example"))]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(number(&del_host, "removed"), 1);
        assert_eq!(number(&del_host, "removed_waf"), 1);
        let after_del_host_export = execute(&mut st, &obj(vec![("action", s("export"))]), false).unwrap();
        assert!(!after_del_host_export.contains("safeline"));
        assert!(!after_del_host_export.contains(&sl_id));
        assert!(!st.string().contains("waf-passive-v1"));

        // 9. Read-only classify_waf action does not mutate state
        let before = st.string();
        let classified = parse(
            &execute(
                &mut st,
                &obj(vec![
                    ("action", s("classify_waf")),
                    ("status", Num("403".into())),
                    ("response_headers", obj(vec![("x-amzn-waf-action", s("block"))])),
                ]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(boolean(&classified, "classified"));
        assert_eq!(text(get(&classified, "waf"), "vendor"), "aws-waf");
        assert_eq!(st.string(), before);
    }
}
