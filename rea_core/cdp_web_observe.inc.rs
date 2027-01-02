// Live Chrome DevTools Protocol observation for the browser tools.
// Included at the bottom of cdp_client.rs so it can use that module's private helpers.

const HOST_UNOBSERVED: &str = "Browser host platform and architecture were not observed.";
const ATTACH_UNKNOWN: &str = "CDP discovery could not establish debugger attachment state for one or more targets.";
const TARGET_ATTACH_UNKNOWN: &str = "CDP discovery could not establish the target's debugger attachment state.";
const HAR_RECORD_LIMIT: &str = "HAR text without an encoding declaration is producer-decoded Unicode. Unsupported declared body encodings remain opaque; original body bytes remain unknown unless content explicitly uses valid base64. Declared sizes are preserved independently of retained bytes. mitmproxy 12.2.3 SaveHar may report null optional postData.text; that null is retained and omitted only from the upstream validation copy.";

struct BrowserFacts {
    product: String,
    protocol_version: String,
    revision: String,
    user_agent: String,
    js_version: String,
}

struct ListedPage {
    target_id: String,
    kind: String,
    title: String,
    url: String,
    origin: String,
    attached: Option<bool>,
    websocket: String,
}

struct Ledger {
    policy: BTreeSet<String>,
    attach: BTreeSet<String>,
    truncated: BTreeSet<String>,
    unavailable: BTreeSet<String>,
    excluded: Vec<(String, String, Option<i64>)>,
    dropped: [i64; 7],
}

impl Ledger {
    fn new() -> Self {
        Self {
            policy: BTreeSet::new(),
            attach: BTreeSet::new(),
            truncated: BTreeSet::new(),
            unavailable: BTreeSet::new(),
            excluded: Vec::new(),
            dropped: [0; 7],
        }
    }

    fn exclude(&mut self, section: &str, reason: &str, count: Option<i64>) {
        if reason == "not_approved" {
            self.policy.insert(section.to_string());
        }
        self.excluded.push((section.to_string(), reason.to_string(), count));
    }

    fn unavailable(&mut self, section: &str) {
        self.unavailable.insert(section.to_string());
    }

    fn attach_limited(&mut self, section: &str) {
        self.attach.insert(section.to_string());
    }

    fn snapshot(&self) -> Json {
        let truncated = self.truncated.len() > 0 || self.dropped.iter().any(|count| *count > 0);
        let policy = !self.policy.is_empty();
        let attach = !self.attach.is_empty() || !self.unavailable.is_empty();
        let status = if truncated {
            "truncated"
        } else if policy {
            "policy_filtered"
        } else if attach {
            "attach_limited"
        } else {
            "complete_within_window"
        };
        let mut conditions = Vec::new();
        if attach {
            conditions.push(js_str("attach_limited"));
        }
        if policy {
            conditions.push(js_str("policy_filtered"));
        }
        if truncated {
            conditions.push(js_str("truncated"));
        }
        if conditions.is_empty() {
            conditions.push(js_str("complete_within_window"));
        }
        let mut excluded = self.excluded.clone();
        excluded.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        let names = ["scripts", "network_requests", "console_events", "websocket_connections", "websocket_frames", "webmcp_tools", "timeline_events"];
        let mut dropped = Vec::new();
        let mut total = 0i64;
        for (index, name) in names.iter().enumerate() {
            dropped.push((name.to_string(), js_i64(self.dropped[index])));
            total += self.dropped[index];
        }
        dropped.push(("total".into(), js_i64(total)));
        js_obj(vec![
            ("status", js_str(status)),
            ("conditions", js_arr(conditions)),
            ("policy_filtered_sections", js_arr(self.policy.iter().map(|item| js_str(item)).collect())),
            ("attach_limited_sections", js_arr(self.attach.iter().map(|item| js_str(item)).collect())),
            ("truncated_sections", js_arr(self.truncated.iter().map(|item| js_str(item)).collect())),
            ("unavailable_sections", js_arr(self.unavailable.iter().map(|item| js_str(item)).collect())),
            ("excluded", js_arr(excluded.into_iter().map(|(section, reason, count)| js_obj(vec![
                ("section", js_str(&section)),
                ("reason", js_str(&reason)),
                ("count", count.map(js_i64).unwrap_or(Null)),
            ])).collect())),
            ("dropped_events", Obj(dropped.into_iter().collect())),
        ])
    }
}

fn utc_stamp(millis: u128) -> String {
    let secs = (millis / 1000) as i64;
    let ms = (millis % 1000) as u32;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let hour = tod / 3600;
    let minute = (tod % 3600) / 60;
    let second = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

fn utc_now() -> String {
    let millis = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|value| value.as_millis()).unwrap_or(0);
    utc_stamp(millis)
}

fn json_quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn digest_json(value: &Json) -> String {
    canonical_digest(value)
}

fn digest_text(text: &str) -> String {
    sha256_hex(json_quote(text).as_bytes())
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn number_text(value: &Json) -> Option<String> {
    match value {
        Num(text) => Some(text.clone()),
        _ => None,
    }
}

fn optional_number(value: Option<&Json>) -> Json {
    value.and_then(number_text).map(|text| Num(text)).unwrap_or(Null)
}

fn json_f64(value: f64) -> Json {
    if value == 0.0 {
        return Num("0".into());
    }
    let text = format!("{value}");
    Num(text)
}

fn recorded_endpoint(endpoint: &str) -> std::result::Result<String, String> {
    let loc = parse_endpoint(endpoint, false)?;
    if endpoint.trim().starts_with("ws://") {
        return Ok(format!("ws://{}:{}/devtools/browser/[REDACTED]", loc.host_text, loc.port));
    }
    let path = endpoint.trim().split_once("://").and_then(|(_, rest)| rest.find('/').map(|index| &rest[index..])).unwrap_or("/");
    if path != "/" && !path.is_empty() {
        return Err("CDP endpoint must be an explicit-port HTTP URL on 127.0.0.1 or ::1".into());
    }
    Ok(format!("http://{}:{}", if loc.host_text.contains(':') { format!("[{}]", loc.host_text) } else { loc.host_text.clone() }, loc.port))
}

fn sorted_origins(values: &[String]) -> Vec<String> {
    let mut out = values.to_vec();
    out.sort();
    out.dedup();
    out
}

fn browser_json(browser: &BrowserFacts) -> Json {
    js_obj(vec![
        ("product", js_str(&browser.product)),
        ("protocol_version", js_str(&browser.protocol_version)),
        ("revision", js_str(&browser.revision)),
        ("user_agent", js_str(&browser.user_agent)),
        ("js_version", js_str(&browser.js_version)),
    ])
}

fn predicate_for(operation: &str) -> String {
    match operation {
        "list_browser_targets" => "rea.browser-target-list",
        "inspect_web_page" => "rea.web-page-inspection",
        "analyze_web_bundle" => "rea.web-bundle-analysis",
        "observe_web_session" => "rea.web-observation-session",
        "discover_webmcp_tools" => "rea.webmcp-discovery",
        "compare_web_captures" => "rea.web-capture-diff",
        "capture_web_screenshot" => "rea.web-screenshot",
        "compare_web_screenshots" => "rea.web-screenshot-diff",
        "inspect_web_event_listeners" => "rea.inspect-web-event-listeners",
        "observe_web_execution" => "rea.observe-web-execution",
        "inspect_web_network_capture" => "rea.analysis",
        _ => "rea.analysis",
    }.to_string()
}

fn browser_evidence(operation: &str, parameters: Json, result: Json, confidence: &str, authority: &str, environment: Json, limitations: Vec<String>, subject_identity: Json) -> Json {
    let provider = js_obj(vec![
        ("id", js_str("rea-cdp-browser")),
        ("name", js_str("REA Chrome DevTools Protocol observation provider")),
        ("version", js_str("2")),
    ]);
    let subject = js_obj(vec![
        ("identity", subject_identity.clone()),
        ("name", Null),
        ("local_path", Null),
    ]);
    let limits = js_arr(limitations.iter().map(|item| js_str(item)).collect());
    let locations = js_arr(Vec::new());
    let links = js_arr(Vec::new());
    let semantic = js_obj(vec![
        ("subject", subject_identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", js_str(&predicate_for(operation))),
        ("operation", js_str(operation)),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js_str(confidence)),
        ("authority", js_str(authority)),
        ("environment", environment.clone()),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", locations.clone()),
        ("evidence_links", links.clone()),
    ]);
    let body = js_obj(vec![
        ("evidence_id", js_str(&format!("ev_{}", digest_json(&semantic)))),
        ("evidence_format", js_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", js_str(&predicate_for(operation))),
        ("operation", js_str(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", js_str(confidence)),
        ("authority", js_str(authority)),
        ("environment", environment),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", links),
    ]);
    remember_evidence(&body);
    body
}

fn url_subject(url: &str) -> Json {
    let clean = strip_userinfo(url);
    match origin_of(&clean) {
        Some(origin) => js_obj(vec![("kind", js_str("url")), ("url", js_str(&clean)), ("origin", js_str(&origin))]),
        None => js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("not-observed"))]),
    }
}

fn unknown_subject() -> Json {
    js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("not-observed"))])
}

fn browser_environment(browser: &BrowserFacts) -> Json {
    js_obj(vec![
        ("id", js_str(&format!("{}@{}", browser.product, browser.revision))),
        ("platform", js_str("unknown")),
        ("architecture", js_str("unknown")),
        ("isolation", js_str("none")),
    ])
}

fn with_host_limits(limits: Vec<String>) -> Vec<String> {
    let mut out = limits;
    out.push(HOST_UNOBSERVED.to_string());
    out
}

fn observed_strings(value: &Json, key: &str) -> std::result::Result<Vec<String>, String> {
    let items = value.get(key).and_then(|item| item.array()).map_err(|_| format!("CDP {key} was not an array"))?;
    let mut out = Vec::new();
    for item in items {
        out.push(item.text().unwrap_or("").to_string());
    }
    Ok(out)
}

fn version_from_json(value: &Json) -> std::result::Result<BrowserFacts, String> {
    let text = |key: &str| value.get(key).and_then(|item| item.text()).map(|item| item.to_string()).map_err(|_| format!("browser version is missing {key}"));
    Ok(BrowserFacts {
        product: text("Browser")?,
        protocol_version: text("Protocol-Version")?,
        revision: text("WebKit-Version")?,
        user_agent: text("User-Agent")?,
        js_version: text("V8-Version")?,
    })
}

fn discovery_documents(endpoint: &str, timeout_ms: u64) -> std::result::Result<(BrowserFacts, Vec<ListedPage>, Vec<String>), String> {
    let loc = parse_endpoint(endpoint, false)?;
    let version_body = http_get(&loc, "/json/version", timeout_ms)?;
    let version_text = String::from_utf8(version_body).map_err(|_| "browser version was not UTF-8".to_string())?;
    let version_json = parse_json(&version_text).map_err(|error| format!("browser version JSON: {error}"))?;
    let browser = version_from_json(&version_json)?;
    let list_body = http_get(&loc, "/json/list", timeout_ms)?;
    let list_text = String::from_utf8(list_body).map_err(|_| "target list was not UTF-8".to_string())?;
    let list_json = parse_json(&list_text).map_err(|error| format!("target list JSON: {error}"))?;
    let Arr(rows) = list_json else { return Err("CDP /json/list must return an array of target rows.".into()) };
    let mut pages = Vec::new();
    let mut limitations = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let Ok(map) = as_map(row) else { continue };
        let Some(id) = map.get("id").and_then(text_of).filter(|item| !item.is_empty()) else {
            limitations.push(format!("CDP /json/list row {index} was excluded because its target identity is malformed."));
            continue;
        };
        let kind = map.get("type").and_then(text_of).unwrap_or("").to_string();
        if kind.is_empty() {
            limitations.push(format!("CDP /json/list row {index} was excluded because its target identity is malformed."));
            continue;
        }
        let url = map.get("url").and_then(text_of).unwrap_or("").to_string();
        let title = match map.get("title") {
            Some(Str(text)) => text.clone(),
            Some(_) => {
                limitations.push(format!("CDP /json/list row {index} target {id} reported malformed title metadata; title is unavailable."));
                String::new()
            }
            None => String::new(),
        };
        let attached = match map.get("attached") {
            Some(Bool(value)) => Some(*value),
            Some(Null) | None => None,
            Some(_) => {
                limitations.push(format!("CDP /json/list row {index} target {id} reported malformed attached metadata; attachment state is unknown."));
                None
            }
        };
        let websocket = map.get("webSocketDebuggerUrl").and_then(text_of).unwrap_or("").to_string();
        let clean = strip_userinfo(&url);
        let origin = origin_of(&clean).unwrap_or_default();
        let title = if title.contains("://") { strip_userinfo(&title) } else { title };
        pages.push(ListedPage { target_id: id.to_string(), kind, title, url: clean, origin, attached, websocket });
    }
    Ok((browser, pages, limitations))
}

fn select_pages(pages: &[ListedPage], allowed: &[String]) -> (Vec<ListedPage>, Json, usize, bool) {
    let mut kept = Vec::new();
    let mut disallowed = 0i64;
    let mut unsupported = 0i64;
    let mut non_page = 0i64;
    let mut unconnectable = 0usize;
    let mut attach_unknown = false;
    for page in pages {
        if page.kind != "page" {
            non_page += 1;
            continue;
        }
        if page.origin.is_empty() {
            unsupported += 1;
            continue;
        }
        if !allowed.is_empty() && enforce_origin("list_browser_targets", &page.url, allowed).is_err() {
            disallowed += 1;
            continue;
        }
        if !page.websocket.starts_with("ws://") {
            unconnectable += 1;
            continue;
        }
        if page.attached.is_none() {
            attach_unknown = true;
        }
        kept.push(page.clone());
    }
    kept.sort_by(|left, right| left.target_id.cmp(&right.target_id));
    let excluded = js_obj(vec![
        ("disallowed_origin", js_i64(disallowed)),
        ("unsupported_url", js_i64(unsupported)),
        ("non_page", js_i64(non_page)),
    ]);
    (kept, excluded, unconnectable, attach_unknown)
}

impl Clone for ListedPage {
    fn clone(&self) -> Self {
        Self {
            target_id: self.target_id.clone(),
            kind: self.kind.clone(),
            title: self.title.clone(),
            url: self.url.clone(),
            origin: self.origin.clone(),
            attached: self.attached,
            websocket: self.websocket.clone(),
        }
    }
}

fn page_json(page: &ListedPage) -> Json {
    js_obj(vec![
        ("target_id", js_str(&page.target_id)),
        ("type", js_str(&page.kind)),
        ("title", js_str(&page.title)),
        ("url", js_str(&page.url)),
        ("origin", js_str(&page.origin)),
        ("attached", page.attached.map(js_bool).unwrap_or(Null)),
    ])
}

fn flag_present(map: &BTreeMap<String, Json>, key: &str, default: bool) -> std::result::Result<bool, String> {
    opt_bool(map, key, default)
}

fn live_list_browser_targets(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint"], &["allowed_origins", "discovery_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let timeout = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let (browser, pages, mut limitations) = discovery_documents(endpoint, timeout)?;
    let (kept, excluded, unconnectable, attach_unknown) = select_pages(&pages, &allowed);
    limitations.push(if allowed.is_empty() {
        "All page targets with supported HTTP(S) URLs and a validated CDP transport are listed.".into()
    } else {
        "Only page targets with a validated CDP transport whose current URL matches an explicitly requested exact origin are listed.".into()
    });
    if unconnectable > 0 {
        limitations.push(format!("{unconnectable} otherwise allowed page target(s) lacked a validated direct CDP WebSocket and were excluded."));
    }
    if attach_unknown {
        limitations.push(ATTACH_UNKNOWN.into());
    }
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("targets", js_arr(kept.iter().map(page_json).collect())),
        ("excluded", excluded),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    let mut parameters = vec![
        ("cdp_endpoint".to_string(), js_str(&recorded)),
        ("allowed_origins".to_string(), js_arr(allowed.iter().map(|item| js_str(item)).collect())),
    ];
    if map.contains_key("discovery_timeout_ms") {
        parameters.push(("discovery_timeout_ms".into(), js_i64(timeout as i64)));
    }
    let evidence_limits = with_host_limits(limitations);
    Ok(browser_evidence("list_browser_targets", Obj(parameters.into_iter().collect()), result, "observed", "external-service", browser_environment(&browser), evidence_limits, unknown_subject()))
}

fn find_page<'a>(pages: &'a [ListedPage], target_id: &str) -> std::result::Result<&'a ListedPage, String> {
    let matches: Vec<_> = pages.iter().filter(|page| page.target_id == target_id).collect();
    if matches.len() > 1 {
        return Err(format!("Target ID {target_id} is ambiguous in endpoint discovery"));
    }
    matches.into_iter().next().ok_or_else(|| format!("target {target_id} is not present"))
}

fn open_page<'a>(endpoint: &str, target_id: &str, allowed: &[String], timeout_ms: u64) -> std::result::Result<(BrowserFacts, ListedPage, Vec<String>, Vec<String>), String> {
    let (browser, pages, limitations) = discovery_documents(endpoint, timeout_ms)?;
    let page = find_page(&pages, target_id)?.clone();
    if page.kind != "page" {
        return Err(format!("target {target_id} is not a page"));
    }
    if page.origin.is_empty() {
        return Err("target URL is not an HTTP(S) document".into());
    }
    if enforce_origin("open_page", &page.url, allowed).is_err() {
        return Err("target origin is outside allowed_origins".into());
    }
    if !page.websocket.starts_with("ws://") {
        return Err("target has no validated CDP WebSocket".into());
    }
    let scope = if allowed.is_empty() { vec![page.origin.clone()] } else { allowed.to_vec() };
    Ok((browser, page, scope, limitations))
}

fn scope_fields(map: &BTreeMap<String, Json>, recorded: &str, scope: &[String], target_id: Option<&str>) -> Json {
    let mut fields = vec![
        ("cdp_endpoint".to_string(), js_str(recorded)),
        ("allowed_origins".to_string(), js_arr(scope.iter().map(|item| js_str(item)).collect())),
    ];
    if let Some(value) = map.get("discovery_timeout_ms") {
        fields.push(("discovery_timeout_ms".into(), value.clone()));
    }
    if let Some(value) = map.get("command_timeout_ms") {
        fields.push(("command_timeout_ms".into(), value.clone()));
    }
    if let Some(target_id) = target_id {
        fields.push(("target_id".into(), js_str(target_id)));
    }
    Obj(fields.into_iter().collect())
}

fn cdp_string_at(strings: &[String], value: &Json) -> String {
    match json_i64(value) {
        Some(index) if index >= 0 => strings.get(index as usize).cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn array_at<'a>(value: &'a Json, key: &str) -> Vec<&'a Json> {
    value.get(key).and_then(|item| item.array()).map(|items| items.iter().collect()).unwrap_or_default()
}

fn project_snapshot(snapshot: &Json, allowed: &[String], ledger: &mut Ledger) -> (Json, Vec<Json>, Vec<Json>) {
    let strings: Vec<String> = snapshot.get("strings").and_then(|item| item.array()).map(|items| items.iter().map(|item| item.text().unwrap_or("").to_string()).collect()).unwrap_or_default();
    let documents = snapshot.get("documents").and_then(|item| item.array()).cloned().unwrap_or_default();
    let mut nodes = Vec::new();
    let mut urls = Vec::new();
    let mut excluded_urls = 0i64;
    for document in documents {
        let document_url = cdp_string_at(&strings, document.get("documentURL").unwrap_or(&Null));
        let origin = origin_of(&document_url);
        if origin.as_ref().map(|item| allowed.iter().any(|allowed| allowed == item)).unwrap_or(false) == false {
            ledger.exclude("dom", if origin.is_none() { "unsupported_url" } else { "disallowed_origin" }, Some(1));
            ledger.exclude("metadata", if origin.is_none() { "unsupported_url" } else { "disallowed_origin" }, Some(1));
            continue;
        }
        let node_tree = document.get("nodes").cloned().unwrap_or(Null);
        let types = array_at(&node_tree, "nodeType");
        let names = array_at(&node_tree, "nodeName");
        let values = array_at(&node_tree, "nodeValue");
        let parents = array_at(&node_tree, "parentIndex");
        let attributes = array_at(&node_tree, "attributes");
        let count = types.len().min(names.len()).min(parents.len());
        let base = nodes.len();
        for index in 0..count {
            let node_type = json_i64(types[index]).unwrap_or(0);
            let node_name = cdp_string_at(&strings, names[index]);
            let node_value = values.get(index).map(|item| cdp_string_at(&strings, item)).unwrap_or_default();
            let parent = json_i64(parents[index]).unwrap_or(-1);
            let mut attribute_names = Vec::new();
            let mut pairs = Vec::new();
            if let Some(Arr(entries)) = attributes.get(index).copied() {
                let mut cursor = 0;
                while cursor + 1 < entries.len() {
                    let name = cdp_string_at(&strings, &entries[cursor]);
                    let value = cdp_string_at(&strings, &entries[cursor + 1]);
                    if !attribute_names.contains(&name) {
                        attribute_names.push(name.clone());
                    }
                    pairs.push((name, value));
                    cursor += 2;
                }
            }
            let node_index = base + index;
            nodes.push(js_obj(vec![
                ("index", js_num(node_index as u64)),
                ("parent_index", js_i64(if parent < 0 { -1 } else { base as i64 + parent })),
                ("node_type", js_i64(node_type)),
                ("node_name", js_str(&node_name)),
                ("node_value_length", js_num(utf16_len(&node_value) as u64)),
                ("attribute_names", js_arr(attribute_names.iter().map(|item| js_str(item)).collect())),
            ]));
            if node_type == 1 {
                for (name, value) in pairs {
                    let attribute = match name.to_ascii_lowercase().as_str() {
                        "href" | "src" | "action" | "formaction" | "poster" => name.to_ascii_lowercase(),
                        _ => continue,
                    };
                    let destination = origin_of(&value);
                    let scope = if destination.is_none() {
                        "unsupported"
                    } else if allowed.iter().any(|item| Some(item) == destination.as_ref()) {
                        "approved"
                    } else {
                        "outside_policy"
                    };
                    if scope != "approved" {
                        excluded_urls += 1;
                        ledger.exclude("metadata", if scope == "outside_policy" { "disallowed_origin" } else { "unsupported_url" }, Some(1));
                    }
                    urls.push(js_obj(vec![
                        ("node_index", js_num(node_index as u64)),
                        ("attribute", js_str(&attribute)),
                        ("url", if value.is_empty() { Null } else { js_str(&strip_userinfo(&value)) }),
                        ("destination_scope", js_str(scope)),
                    ]));
                }
            }
        }
    }
    let _ = excluded_urls;
    let dom = js_obj(vec![
        ("total_nodes", js_num(nodes.len() as u64)),
        ("node_value_length_unit", js_str("utf16-code-units")),
        ("nodes", js_arr(nodes)),
    ]);
    (dom, urls, Vec::new())
}

fn ax_value(node: &Json, key: &str) -> Option<String> {
    node.get(key).ok().and_then(|item| item.get("value").ok()).and_then(|item| item.text().ok()).map(|item| item.to_string())
}

fn project_accessibility(tree: &Json, include_text: bool, ledger: &mut Ledger) -> Json {
    let nodes_in = tree.get("nodes").and_then(|item| item.array()).cloned().unwrap_or_default();
    let mut nodes = Vec::new();
    let mut excluded_fields = 0i64;
    let mut retained = 0i64;
    for node in nodes_in {
        let Some(node_id) = node.get("nodeId").and_then(|item| item.text()).ok().map(|item| item.to_string()) else { continue };
        if node_id.is_empty() || !matches!(node.get("ignored"), Ok(Bool(_))) {
            ledger.exclude("accessibility", "invalid_protocol_value", Some(1));
            continue;
        }
        let capture = |raw: Option<String>, excluded: &mut i64, bytes: &mut i64| -> Json {
            let Some(raw) = raw else { return Null };
            if !include_text {
                *excluded += 1;
                return Null;
            }
            *bytes += raw.len() as i64;
            js_str(&raw)
        };
        let name = capture(ax_value(&node, "name"), &mut excluded_fields, &mut retained);
        let description = capture(ax_value(&node, "description"), &mut excluded_fields, &mut retained);
        let mut states = Vec::new();
        if let Ok(Arr(properties)) = node.get("properties") {
            for property in properties {
                let Some(name) = property.get("name").and_then(|item| item.text()).ok() else { continue };
                if !matches!(name, "atomic" | "autocomplete" | "busy" | "checked" | "disabled" | "editable" | "expanded" | "focusable" | "focused" | "hasPopup" | "hidden" | "invalid" | "level" | "live" | "modal" | "multiline" | "multiselectable" | "orientation" | "pressed" | "readonly" | "required" | "selected" | "valuemax" | "valuemin") {
                    continue;
                }
                let value = property.get("value").ok().and_then(|item| item.get("value").ok());
                let rendered = match value {
                    Some(Bool(flag)) => js_bool(*flag),
                    Some(Num(text)) => Num(text.clone()),
                    Some(Str(text)) => js_str(text),
                    _ => continue,
                };
                states.push(js_obj(vec![("name", js_str(name)), ("value", rendered)]));
            }
        }
        nodes.push(js_obj(vec![
            ("node_id", js_str(&node_id)),
            ("parent_id", node.get("parentId").and_then(|item| item.text()).ok().map(js_str).unwrap_or(Null)),
            ("role", ax_value(&node, "role").map(|item| js_str(&item)).unwrap_or(Null)),
            ("name", name),
            ("description", description),
            ("ignored", node.get("ignored").cloned().unwrap_or(Bool(false))),
            ("states", js_arr(states)),
        ]));
    }
    if !include_text {
        ledger.exclude("accessibility", "not_approved", Some(excluded_fields));
    }
    js_obj(vec![
        ("total_nodes", js_num(nodes.len() as u64)),
        ("text_capture", js_obj(vec![
            ("status", js_str(if include_text { "included" } else { "not_approved" })),
            ("retained_bytes", js_i64(retained)),
            ("excluded_fields", js_i64(excluded_fields)),
        ])),
        ("nodes", js_arr(nodes)),
    ])
}

struct ScriptDraft {
    url: String,
    origin: Option<String>,
    hash: Option<String>,
    length: Option<i64>,
    is_module: Option<bool>,
    language: Option<String>,
    source_map: Option<String>,
    frame_id: Option<String>,
    source_text: Option<String>,
}

fn script_inventory(drafts: Vec<ScriptDraft>, resources: &[Json], include_sources: bool) -> Json {
    let mut keyed = Vec::new();
    for draft in drafts {
        let facts = js_obj(vec![
            ("url", js_str(&draft.url)),
            ("cdp_hash", draft.hash.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("length", draft.length.map(js_i64).unwrap_or(Null)),
            ("is_module", draft.is_module.map(js_bool).unwrap_or(Null)),
            ("language", draft.language.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("source_map_url", draft.source_map.clone().map(|item| js_str(&item)).unwrap_or(Null)),
        ]);
        let source_digest = draft.source_text.as_ref().map(|text| sha256_hex(text.as_bytes())).unwrap_or_else(|| {
            if include_sources { "source text was not returned".to_string() } else { "source capture was not selected".to_string() }
        });
        let frame = draft.frame_id.clone().unwrap_or_default();
        keyed.push((format!("scr_{}", digest_json(&facts)), source_digest, frame, draft, facts));
    }
    keyed.sort_by(|left, right| left.0.chars().cmp(right.0.chars()).then_with(|| left.1.chars().cmp(right.1.chars())).then_with(|| left.2.chars().cmp(right.2.chars())));
    let mut totals = BTreeMap::new();
    for (base, _, _, _, _) in &keyed {
        *totals.entry(base.clone()).or_insert(0usize) += 1;
    }
    let mut seen = BTreeMap::new();
    let mut items = Vec::new();
    for (base, _, _, draft, _) in keyed {
        let occurrence = seen.entry(base.clone()).or_insert(0usize);
        *occurrence += 1;
        let script_key = if totals.get(&base).copied().unwrap_or(1) == 1 { base } else { format!("{base}_{occurrence}") };
        let source = if let Some(text) = draft.source_text {
            js_obj(vec![
                ("included", Bool(true)),
                ("artifact", js_obj(vec![
                    ("sha256", js_str(&sha256_hex(text.as_bytes()))),
                    ("bytes", js_num(text.len() as u64)),
                    ("media_type", js_str("text/javascript")),
                    ("charset", js_str("utf-8")),
                    ("text", js_str(&text)),
                ])),
            ])
        } else {
            js_obj(vec![
                ("included", Bool(false)),
                ("reason", js_str(if include_sources { "source text was not returned" } else { "source capture was not selected" })),
            ])
        };
        let reconciliation = resources.iter().find(|resource| resource.get("url").and_then(|item| item.text()).ok() == Some(draft.url.as_str())).and_then(|resource| resource.get("resource_key").and_then(|item| item.text()).ok()).map(|key| js_obj(vec![("status", js_str("exact")), ("resource_key", js_str(key))])).unwrap_or_else(|| js_obj(vec![("status", js_str("unmatched")), ("reason", js_str("no_exact_sanitized_url"))]));
        items.push(js_obj(vec![
            ("script_key", js_str(&script_key)),
            ("frame_id", draft.frame_id.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("url", js_str(&draft.url)),
            ("origin", draft.origin.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("cdp_hash", draft.hash.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("length", draft.length.map(js_i64).unwrap_or(Null)),
            ("is_module", draft.is_module.map(js_bool).unwrap_or(Null)),
            ("language", draft.language.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("source_map_url", draft.source_map.clone().map(|item| js_str(&item)).unwrap_or(Null)),
            ("resource_reconciliation", reconciliation),
            ("source", source),
        ]));
    }
    js_obj(vec![("total", js_num(items.len() as u64)), ("items", js_arr(items))])
}

fn resource_from_tree(tree: &Json, allowed: &[String]) -> Vec<Json> {
    fn walk(node: &Json, allowed: &[String], out: &mut Vec<Json>) {
        if let Ok(Arr(resources)) = node.get("resources") {
            for resource in resources {
                let url = resource.get("url").and_then(|item| item.text()).unwrap_or("");
                let clean = strip_userinfo(url);
                let Some(origin) = origin_of(&clean) else { continue };
                if !allowed.iter().any(|item| item == &origin) {
                    continue;
                }
                let kind = resource.get("type").and_then(|item| item.text()).unwrap_or("");
                let mime = resource.get("mimeType").and_then(|item| item.text()).unwrap_or("");
                if kind.is_empty() || mime.is_empty() {
                    continue;
                }
                let size = resource.get("contentSize").ok().and_then(number_text);
                let public = js_obj(vec![
                    ("url", js_str(&clean)),
                    ("origin", js_str(&origin)),
                    ("type", js_str(kind)),
                    ("mime_type", js_str(mime)),
                    ("content_size", size.clone().map(Num).unwrap_or(Null)),
                ]);
                out.push(js_obj(vec![
                    ("resource_key", js_str(&format!("res_{}", digest_json(&public)))),
                    ("url", js_str(&clean)),
                    ("origin", js_str(&origin)),
                    ("type", js_str(kind)),
                    ("mime_type", js_str(mime)),
                    ("content_size", size.map(Num).unwrap_or(Null)),
                ]));
            }
        }
        if let Ok(Arr(children)) = node.get("childFrames") {
            for child in children {
                walk(child, allowed, out);
            }
        }
    }
    let mut out = Vec::new();
    if let Ok(root) = tree.get("frameTree") {
        walk(root, allowed, &mut out);
    }
    out.sort_by(|left, right| left.get("resource_key").and_then(|item| item.text()).unwrap_or("").cmp(right.get("resource_key").and_then(|item| item.text()).unwrap_or("")));
    out.dedup_by(|left, right| left.get("resource_key").and_then(|item| item.text()).ok() == right.get("resource_key").and_then(|item| item.text()).ok());
    out
}

fn frames_from_tree(tree: &Json) -> Vec<Json> {
    fn walk(node: &Json, parent: Option<&str>, out: &mut Vec<Json>) {
        let Some(frame) = node.get("frame").ok() else { return };
        let id = frame.get("id").and_then(|item| item.text()).unwrap_or("");
        let url = strip_userinfo(frame.get("url").and_then(|item| item.text()).unwrap_or(""));
        out.push(js_obj(vec![
            ("frame_id", js_str(id)),
            ("parent_frame_id", parent.map(js_str).unwrap_or(Null)),
            ("url", js_str(&url)),
            ("origin", origin_of(&url).map(|item| js_str(&item)).unwrap_or(Null)),
        ]));
        if let Ok(Arr(children)) = node.get("childFrames") {
            for child in children {
                walk(child, Some(id), out);
            }
        }
    }
    let mut out = Vec::new();
    if let Ok(root) = tree.get("frameTree") {
        walk(root, None, &mut out);
    }
    out
}

fn network_from_events(events: &[Json], allowed: &[String]) -> (Vec<Json>, Vec<Json>, Vec<Json>) {
    let mut requests: BTreeMap<String, Json> = BTreeMap::new();
    let mut order = Vec::new();
    let mut sockets: BTreeMap<String, Json> = BTreeMap::new();
    let mut console = Vec::new();
    for event in events {
        let method = event.get("method").and_then(|item| item.text()).unwrap_or("");
        let params = event.get("params").cloned().unwrap_or(Null);
        if method == "Network.requestWillBeSent" {
            let id = params.get("requestId").and_then(|item| item.text()).unwrap_or("").to_string();
            if id.is_empty() {
                continue;
            }
            let request = params.get("request").cloned().unwrap_or(Null);
            let url = strip_userinfo(request.get("url").and_then(|item| item.text()).unwrap_or(""));
            let origin = origin_of(&url);
            if origin.as_ref().map(|item| !allowed.iter().any(|allowed| allowed == item)).unwrap_or(true) {
                continue;
            }
            let initiator = params.get("initiator").cloned().unwrap_or(Null);
            let record = js_obj(vec![
                ("request_id", js_str(&id)),
                ("url", js_str(&url)),
                ("origin", origin.map(|item| js_str(&item)).unwrap_or(Null)),
                ("method", js_str(request.get("method").and_then(|item| item.text()).unwrap_or("GET"))),
                ("resource_type", params.get("type").and_then(|item| item.text()).ok().map(js_str).unwrap_or(Null)),
                ("status", Null),
                ("mime_type", Null),
                ("encoded_data_length", Null),
                ("redirects", js_arr(Vec::new())),
                ("initiator", js_obj(vec![
                    ("type", js_str(initiator.get("type").and_then(|item| item.text()).unwrap_or("other"))),
                    ("url", initiator.get("url").and_then(|item| item.text()).ok().map(js_str).unwrap_or(Null)),
                    ("line", optional_number(initiator.get("lineNumber").ok())),
                    ("column", optional_number(initiator.get("columnNumber").ok())),
                ])),
                ("body_shapes", js_obj(vec![("status", js_str("not_approved")), ("request", Null), ("response", Null)])),
            ]);
            if !requests.contains_key(&id) {
                order.push(id.clone());
            }
            requests.insert(id, record);
        } else if method == "Network.responseReceived" {
            let id = params.get("requestId").and_then(|item| item.text()).unwrap_or("");
            if let Some(record) = requests.get_mut(id) {
                if let Obj(fields) = record {
                    if let Ok(response) = params.get("response") {
                        if let Some(status) = response.get("status").ok().and_then(number_text) {
                            fields.insert("status".into(), Num(status));
                        }
                        if let Some(mime) = response.get("mimeType").and_then(|item| item.text()).ok() {
                            fields.insert("mime_type".into(), js_str(mime));
                        }
                    }
                    if let Some(kind) = params.get("type").and_then(|item| item.text()).ok() {
                        fields.insert("resource_type".into(), js_str(kind));
                    }
                }
            }
        } else if method == "Network.loadingFinished" {
            let id = params.get("requestId").and_then(|item| item.text()).unwrap_or("");
            if let Some(record) = requests.get_mut(id) {
                if let (Obj(fields), Some(length)) = (record, params.get("encodedDataLength").ok().and_then(number_text)) {
                    fields.insert("encoded_data_length".into(), Num(length));
                }
            }
        } else if method == "Network.webSocketCreated" {
            let id = params.get("requestId").and_then(|item| item.text()).unwrap_or("").to_string();
            let url = strip_userinfo(params.get("url").and_then(|item| item.text()).unwrap_or(""));
            if !id.is_empty() {
                sockets.insert(id.clone(), js_obj(vec![("request_id", js_str(&id)), ("url", js_str(&url)), ("events", js_arr(Vec::new()))]));
            }
        } else if method == "Runtime.consoleAPICalled" || method == "Runtime.exceptionThrown" {
            let kind = if method == "Runtime.exceptionThrown" { "exception" } else { params.get("type").and_then(|item| item.text()).unwrap_or("log") };
            let args = params.get("args").and_then(|item| item.array()).map(|items| items.iter().filter_map(|item| item.get("type").and_then(|value| value.text()).ok().map(js_str)).collect()).unwrap_or_default();
            console.push(js_obj(vec![
                ("type", js_str(kind)),
                ("timestamp", optional_number(params.get("timestamp").ok())),
                ("argument_types", if params.get("args").is_ok() { js_arr(args) } else { Null }),
                ("url", Null),
                ("line", Null),
                ("column", Null),
                ("text_capture", js_obj(vec![
                    ("status", js_str("not_approved")),
                    ("values", js_arr(Vec::new())),
                    ("retained_bytes", js_num(0)),
                ])),
            ]));
        }
    }
    let requests = order.into_iter().filter_map(|id| requests.remove(&id)).collect();
    let sockets = sockets.into_values().collect();
    (requests, sockets, console)
}

fn empty_policies() -> Json {
    js_obj(vec![
        ("coop", Null),
        ("coep", Null),
        ("corp", Null),
        ("referrer_policy", Null),
        ("x_content_type_options", Null),
        ("permissions_policy_features", js_arr(Vec::new())),
    ])
}

fn header_text(headers: &Json, name: &str) -> Option<String> {
    match headers {
        Obj(map) => map.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).and_then(|(_, value)| value.text().ok().map(|text| text.to_string())),
        Arr(items) => items.iter().find_map(|item| {
            let key = item.get("name").and_then(|value| value.text()).ok()?;
            if !key.eq_ignore_ascii_case(name) {
                return None;
            }
            item.get("value").and_then(|value| value.text()).ok().map(|text| text.to_string())
        }),
        _ => None,
    }
}

fn assign_policy(fields: &mut crate::JsonObject, key: &str, value: Option<String>) {
    if fields.get(key).is_some_and(|item| !matches!(item, Null)) {
        return;
    }
    let Some(text) = value else { return };
    let trimmed = text.trim();
    if !trimmed.is_empty() {
        fields.insert(key.to_string(), js_str(trimmed));
    }
}

fn security_policies(events: &[Json]) -> Json {
    let mut policies = empty_policies();
    let Obj(fields) = &mut policies else { return policies };
    for event in events {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Network.responseReceived") {
            continue;
        }
        let Ok(headers) = event.get("params").and_then(|item| item.get("response")).and_then(|item| item.get("headers")) else { continue };
        assign_policy(fields, "coop", header_text(headers, "cross-origin-opener-policy"));
        assign_policy(fields, "coep", header_text(headers, "cross-origin-embedder-policy"));
        assign_policy(fields, "corp", header_text(headers, "cross-origin-resource-policy"));
        assign_policy(fields, "referrer_policy", header_text(headers, "referrer-policy"));
        assign_policy(fields, "x_content_type_options", header_text(headers, "x-content-type-options"));
        let features_empty = fields.get("permissions_policy_features").and_then(|item| item.array().ok()).map(|items| items.is_empty()).unwrap_or(false);
        if features_empty {
            if let Some(text) = header_text(headers, "permissions-policy") {
                let features: Vec<Json> = text.split(',').map(|item| item.trim()).filter(|item| !item.is_empty()).map(js_str).collect();
                if !features.is_empty() {
                    fields.insert("permissions_policy_features".into(), js_arr(features));
                }
            }
        }
    }
    policies
}

fn storage_section(link: &mut DebugLink, origin: &str, page_url: &str, keys: bool, fingerprints: bool, timeout_ms: u64, ledger: &mut Ledger) -> Json {
    let _ = page_url;
    let quota = link.request("Storage.getUsageAndQuota", &js_obj(vec![("origin", js_str(origin))]), timeout_ms).ok();
    let usage = quota.as_ref().and_then(|item| item.get("usage").ok().and_then(number_text));
    let quota_bytes = quota.as_ref().and_then(|item| item.get("quota").ok().and_then(number_text));
    let mut local_keys = Vec::new();
    let mut session_keys = Vec::new();
    let mut content_fingerprints = Vec::new();
    let mut fingerprints_complete = false;
    if keys {
        let expression = if fingerprints {
            "(function(){function rows(store){try{return Object.keys(store).map(function(key){return [key, String(store.getItem(key))];});}catch(e){return null;}}return JSON.stringify({local:rows(localStorage),session:rows(sessionStorage)});})()"
        } else {
            "(function(){function names(store){try{return Object.keys(store);}catch(e){return null;}}return JSON.stringify({local:names(localStorage),session:names(sessionStorage)});})()"
        };
        let text = link.request("Runtime.evaluate", &js_obj(vec![("expression", js_str(expression)), ("returnByValue", Bool(true))]), timeout_ms).ok()
            .and_then(|item| item.get("result").ok().and_then(|item| item.get("value").ok()).cloned())
            .and_then(|item| item.text().ok().map(|text| text.to_string()));
        if let Some(text) = text {
            if let Ok(value) = parse_json(&text) {
                let take_names = |side: Option<&Json>, names: &mut Vec<Json>| {
                    let Some(Arr(items)) = side else { return false };
                    for item in items {
                        if let Some(name) = item.text().ok() {
                            names.push(js_str(name));
                        }
                    }
                    true
                };
                if fingerprints {
                    let take_rows = |side: Option<&Json>, names: &mut Vec<Json>, prints: &mut Vec<Json>, store: &str| {
                        let Some(Arr(items)) = side else { return false };
                        for item in items {
                            let Ok(pair) = item.array() else { return false };
                            let Some(name) = pair.first().and_then(|item| item.text().ok()) else { return false };
                            let value = pair.get(1).and_then(|item| item.text().ok()).unwrap_or("");
                            names.push(js_str(name));
                            prints.push(js_obj(vec![
                                ("store", js_str(store)),
                                ("key", js_str(name)),
                                ("sha256", js_str(&sha256_hex(value.as_bytes()))),
                            ]));
                        }
                        true
                    };
                    let local_ok = take_rows(value.get("local").ok(), &mut local_keys, &mut content_fingerprints, "local");
                    let session_ok = take_rows(value.get("session").ok(), &mut session_keys, &mut content_fingerprints, "session");
                    fingerprints_complete = local_ok && session_ok;
                } else {
                    let _ = take_names(value.get("local").ok(), &mut local_keys);
                    let _ = take_names(value.get("session").ok(), &mut session_keys);
                }
            }
        }
    }
    let mut indexed_db_names = Vec::new();
    let mut cache_names = Vec::new();
    if keys {
        let databases = link.request("IndexedDB.requestDatabaseNames", &js_obj(vec![("securityOrigin", js_str(origin))]), timeout_ms);
        let caches = link.request("CacheStorage.requestCacheNames", &js_obj(vec![("securityOrigin", js_str(origin))]), timeout_ms);
        match databases {
            Ok(value) => {
                if let Ok(Arr(items)) = value.get("databaseNames") {
                    for item in items {
                        if let Some(name) = item.text().ok() {
                            indexed_db_names.push(js_str(name));
                        }
                    }
                }
            }
            Err(_) => ledger.unavailable("storage_keys"),
        }
        match caches {
            Ok(value) => {
                if let Ok(Arr(items)) = value.get("caches") {
                    for item in items {
                        if let Some(name) = item.get("cacheName").and_then(|entry| entry.text()).ok() {
                            if !name.is_empty() {
                                cache_names.push(js_str(name));
                            }
                        }
                    }
                }
            }
            Err(_) => ledger.unavailable("storage_keys"),
        }
    }
    js_obj(vec![
        ("origin", js_str(origin)),
        ("usage_bytes", usage.map(Num).unwrap_or(Null)),
        ("quota_bytes", quota_bytes.map(Num).unwrap_or(Null)),
        ("local_storage_keys", js_arr(local_keys)),
        ("session_storage_keys", js_arr(session_keys)),
        ("indexed_db_names", js_arr(indexed_db_names)),
        ("cache_names", js_arr(cache_names)),
        ("content_fingerprints", js_arr(content_fingerprints)),
        ("fingerprint_algorithm", js_str("sha256")),
        ("fingerprints_complete", Bool(fingerprints_complete)),
        ("values_redacted", Bool(true)),
        ("_keys_selected", Bool(keys)),
    ])
}

fn live_inspect_web_page(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id"], &[
        "allowed_origins", "discovery_timeout_ms", "command_timeout_ms", "observation_ms",
        "include_accessibility_text", "include_console_text", "include_json_body_shapes",
        "include_websocket_shapes", "include_storage_keys", "include_storage_fingerprints", "include_script_sources",
    ])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let discovery = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let observation = opt_i64(map, "observation_ms", 500, 0, MAX_OBSERVATION_MS)? as u64;
    let include_text = flag_present(map, "include_accessibility_text", false)?;
    let include_console = flag_present(map, "include_console_text", false)?;
    let include_json = flag_present(map, "include_json_body_shapes", false)?;
    let include_sockets = flag_present(map, "include_websocket_shapes", false)?;
    let include_keys = flag_present(map, "include_storage_keys", false)?;
    let include_prints = flag_present(map, "include_storage_fingerprints", false)?;
    if include_prints && !include_keys {
        return Err("include_storage_fingerprints requires include_storage_keys".into());
    }
    let include_sources = flag_present(map, "include_script_sources", false)?;
    let (browser, page, scope, discovery_limits) = open_page(endpoint, target_id, &allowed, discovery)?;
    let started = utc_now();
    let mut link = connect_debug(&page.websocket, command_ms)?;
    link.request("Page.enable", &js_obj(vec![]), command_ms)?;
    let frame_tree = link.request("Page.getFrameTree", &js_obj(vec![]), command_ms).unwrap_or(Null);
    link.request("Runtime.enable", &js_obj(vec![]), command_ms)?;
    link.request("Debugger.enable", &js_obj(vec![]), command_ms)?;
    link.request("Network.enable", &js_obj(vec![]), command_ms)?;
    link.collect_for(observation)?;
    let events = link.events().to_vec();
    let snapshot = link.request("DOMSnapshot.captureSnapshot", &js_obj(vec![
        ("computedStyles", js_arr(Vec::new())),
        ("includePaintOrder", Bool(false)),
        ("includeDOMRects", Bool(false)),
    ]), command_ms)?;
    let mut ledger = Ledger::new();
    let (dom, dom_urls, _hints) = project_snapshot(&snapshot, &scope, &mut ledger);
    let frames = frames_from_tree(&frame_tree);
    let ax = if let Some(frame_id) = frames.first().and_then(|frame| frame.get("frame_id").ok()).and_then(|item| item.text().ok()) {
        match link.request("Accessibility.getFullAXTree", &js_obj(vec![("frameId", js_str(frame_id))]), command_ms) {
            Ok(tree) => project_accessibility(&tree, include_text, &mut ledger),
            Err(_) => {
                ledger.unavailable("accessibility");
                js_obj(vec![
                    ("total_nodes", js_num(0)),
                    ("text_capture", js_obj(vec![("status", js_str("unavailable")), ("retained_bytes", js_num(0)), ("excluded_fields", js_num(0))])),
                    ("nodes", js_arr(Vec::new())),
                ])
            }
        }
    } else {
        project_accessibility(&Null, include_text, &mut ledger)
    };
    let resource_tree = link.request("Page.getResourceTree", &js_obj(vec![]), command_ms).unwrap_or(Null);
    let resources = resource_from_tree(&resource_tree, &scope);
    let mut drafts = Vec::new();
    for event in &events {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Debugger.scriptParsed") {
            continue;
        }
        let params = event.get("params").cloned().unwrap_or(Null);
        let url = strip_userinfo(params.get("url").and_then(|item| item.text()).unwrap_or(""));
        if url.is_empty() {
            continue;
        }
        let origin = origin_of(&url);
        if origin.as_ref().map(|item| !scope.iter().any(|allowed| allowed == item)).unwrap_or(true) {
            continue;
        }
        let script_id = params.get("scriptId").and_then(|item| item.text()).unwrap_or("").to_string();
        let source_text = if include_sources && !script_id.is_empty() {
            link.request("Debugger.getScriptSource", &js_obj(vec![("scriptId", js_str(&script_id))]), command_ms).ok().and_then(|item| item.get("scriptSource").and_then(|value| value.text()).ok().map(|text| text.to_string()))
        } else {
            None
        };
        drafts.push(ScriptDraft {
            url,
            origin,
            hash: params.get("hash").and_then(|item| item.text()).ok().map(|item| item.to_string()),
            length: params.get("length").ok().and_then(json_i64),
            is_module: match params.get("isModule") { Ok(Bool(value)) => Some(*value), _ => None },
            language: params.get("scriptLanguage").and_then(|item| item.text()).ok().map(|item| item.to_string()).or_else(|| Some("JavaScript".into())),
            source_map: params.get("sourceMapURL").and_then(|item| item.text()).ok().map(|item| item.to_string()),
            frame_id: frames.first().and_then(|frame| frame.get("frame_id").ok()).and_then(|item| item.text().ok()).map(|item| item.to_string()),
            source_text,
        });
    }
    if !include_sources {
        ledger.exclude("script_sources", "not_approved", Some(drafts.len() as i64));
    }
    let scripts = script_inventory(drafts, &resources, include_sources);
    let (mut requests, mut sockets, console) = network_from_events(&events, &scope);
    if !include_console {
        ledger.exclude("console_text", "not_approved", None);
    }
    if !include_json {
        ledger.exclude("json_body_shapes", "not_approved", None);
    }
    if !include_sockets {
        ledger.exclude("websocket_shapes", "not_approved", None);
    }
    if !include_keys {
        ledger.exclude("storage_keys", "not_approved", None);
    }
    let mut storage = storage_section(&mut link, &page.origin, &page.url, include_keys, include_prints, command_ms, &mut ledger);
    if let Obj(fields) = &mut storage {
        fields.remove("_keys_selected");
    }
    let mut shape_notes = Vec::new();
    if include_json || include_sockets {
        for event in &events {
            let method = event.get("method").and_then(|item| item.text()).unwrap_or("");
            if method != "Network.responseReceived" && method != "Network.webSocketFrameReceived" {
                continue;
            }
            let params = event.get("params").ok().cloned().unwrap_or(Null);
            let shaped = network_record(method, &params, include_json, include_sockets, &mut link, command_ms, &mut shape_notes);
            let request_id = shaped.get("request_id").and_then(|item| item.text()).unwrap_or("").to_string();
            if request_id.is_empty() {
                continue;
            }
            if method == "Network.responseReceived" {
                let shape = shaped.get("json_shape").ok().cloned().unwrap_or(Null);
                if !matches!(shape, Null) {
                    if let Some(record) = requests.iter_mut().find(|item| item.get("request_id").and_then(|value| value.text()).ok() == Some(request_id.as_str())) {
                        if let Obj(fields) = record {
                            fields.insert("body_shapes".into(), js_obj(vec![
                                ("status", js_str("captured")),
                                ("request", Null),
                                ("response", shape),
                            ]));
                        }
                    }
                }
            } else if let Some(socket) = sockets.iter_mut().find(|item| item.get("request_id").and_then(|value| value.text()).ok() == Some(request_id.as_str())) {
                let shape = shaped.get("websocket_shape").ok().cloned().unwrap_or(Null);
                if let Obj(fields) = socket {
                    fields.insert("websocket_shape".into(), shape);
                }
            }
        }
    }
    let mut response_rows = Vec::new();
    for event in &events {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Network.responseReceived") {
            continue;
        }
        let params = event.get("params").ok().cloned().unwrap_or(Null);
        let url = params.get("response").ok().and_then(|item| item.get("url").ok()).and_then(text_of)
            .or_else(|| params.get("url").ok().and_then(text_of))
            .unwrap_or("");
        let status = params.get("response").ok().and_then(|item| item.get("status").ok()).cloned().unwrap_or(Null);
        response_rows.push(js_obj(vec![
            ("kind", js_str("Network.responseReceived")),
            ("url", js_str(&strip_userinfo(url))),
            ("status", status),
        ]));
    }
    let responses = resource_list(&response_rows);
    let workers = match link.request("Target.getTargets", &js_obj(vec![]), command_ms) {
        Ok(value) => worker_list(&value),
        Err(error) => {
            shape_notes.push(error);
            js_arr(Vec::new())
        }
    };
    let policies = security_policies(&events);
    link.close_link();
    let ended = utc_now();
    let mut limitations = discovery_limits;
    limitations.extend(shape_notes);
    limitations.extend([
        "Observation starts when REA attaches; prior network and console activity is unavailable.".into(),
        "Worker targets are a final inventory snapshot, not worker-session observation. Their attached flag describes any debugging client; this page-session collector does not observe worker network, console, or script events, and short-lived workers may be absent from the snapshot.".into(),
        "Raw network headers, bodies, cookies, storage values, console objects, and WebSocket payloads are never retained; explicitly requested primitive console text is retained verbatim, while payload captures retain value-free shapes.".into(),
        "Source maps are reported only as declarative URLs and are not fetched.".into(),
        "URL-less scripts and console events without an allowed source URL are excluded because their origin cannot be proven.".into(),
    ]);
    if page.attached.is_none() {
        limitations.push(TARGET_ATTACH_UNKNOWN.into());
    }
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", page_json(&page)),
        ("capture_window", js_obj(vec![
            ("started_at", js_str(&started)),
            ("ended_at", js_str(&ended)),
            ("observation_ms", js_num(observation)),
        ])),
        ("completeness", ledger.snapshot()),
        ("frames", js_arr(frames)),
        ("dom", dom),
        ("accessibility", ax),
        ("scripts", scripts),
        ("resources", js_arr(resources)),
        ("network", js_obj(vec![
            ("requests", js_arr(requests)),
            ("websocket_connections", js_arr(sockets)),
            ("coverage_started_at", js_str(&started)),
            ("prior_activity_available", Bool(false)),
            ("security_policies", policies),
        ])),
        ("console", js_obj(vec![
            ("events", js_arr(console)),
            ("coverage_started_at", js_str(&started)),
            ("prior_activity_available", Bool(false)),
        ])),
        ("workers", workers),
        ("metadata", js_obj(vec![
            ("responses", responses),
            ("dom_urls", js_arr(dom_urls)),
            ("agent_hints", js_arr(Vec::new())),
            ("excluded_dom_urls", js_num(0)),
            ("headers_allowlisted", Bool(true)),
        ])),
        ("storage", storage),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    let mut parameters = scope_fields(map, &recorded, &scope, Some(target_id));
    if let Obj(fields) = &mut parameters {
        fields.insert("observation_ms".into(), js_num(observation));
        fields.insert("include_accessibility_text".into(), Bool(include_text));
        fields.insert("include_console_text".into(), Bool(include_console));
        fields.insert("include_json_body_shapes".into(), Bool(include_json));
        fields.insert("include_websocket_shapes".into(), Bool(include_sockets));
        fields.insert("include_storage_keys".into(), Bool(include_keys));
        fields.insert("include_storage_fingerprints".into(), Bool(include_prints));
        fields.insert("include_script_sources".into(), Bool(include_sources));
    }
    Ok(browser_evidence("inspect_web_page", parameters, result, "observed", "external-service", browser_environment(&browser), with_host_limits(limitations), url_subject(&page.url)))
}

fn live_capture_web_screenshot(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id"], &["allowed_origins", "discovery_timeout_ms", "command_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let discovery = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let (browser, page, scope, _) = open_page(endpoint, target_id, &allowed, discovery)?;
    let mut link = connect_debug(&page.websocket, command_ms)?;
    link.request("Page.enable", &js_obj(vec![]), command_ms)?;
    let shot = link.request("Page.captureScreenshot", &js_obj(vec![("format", js_str("png")), ("captureBeyondViewport", Bool(false))]), command_ms)?;
    let encoded = shot.get("data").and_then(|item| item.text()).map_err(|_| "screenshot response did not contain data".to_string())?;
    let artifact = png_artifact_from_encoded(encoded)?;
    let image = decode_png_artifact(&artifact)?;
    link.close_link();
    let ledger = Ledger::new();
    let limitations = vec![
        "The screenshot contains the visible viewport, including on-screen content.".to_string(),
        "REA does not scroll, evaluate JavaScript, or capture beyond the current viewport.".to_string(),
    ];
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", js_obj(vec![
            ("target_id", js_str(&page.target_id)),
            ("url", js_str(&page.url)),
            ("origin", js_str(&page.origin)),
        ])),
        ("captured_at", js_str(&utc_now())),
        ("viewport", js_obj(vec![("width", js_num(image.width as u64)), ("height", js_num(image.height as u64))])),
        ("artifact", artifact),
        ("completeness", ledger.snapshot()),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    Ok(browser_evidence("capture_web_screenshot", scope_fields(map, &recorded, &scope, Some(target_id)), result, "observed", "external-service", browser_environment(&browser), with_host_limits(limitations), url_subject(&page.url)))
}

fn screenshot_limitations() -> Vec<String> {
    vec![
        "Pixel comparison does not perform OCR, semantic layout analysis, or perceptual color correction.".into(),
        "Only non-interlaced 8-bit RGB and RGBA PNG screenshots are accepted.".into(),
        "PNG tRNS transparency is accepted only as a six-byte RGB color key; tRNS on RGBA or with another length is rejected.".into(),
    ]
}

fn live_compare_web_screenshots(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["before", "after"], &["channel_threshold"])?;
    let threshold = opt_i64(map, "channel_threshold", 0, 0, 255)?;
    let before_artifact = map.get("before").ok_or("Missing before")?.clone();
    let after_artifact = map.get("after").ok_or("Missing after")?.clone();
    let before = decode_png_artifact(&before_artifact)?;
    let after = decode_png_artifact(&after_artifact)?;
    let limits = screenshot_limitations();
    let context = vec![
        ("before".to_string(), js_obj(vec![("width", js_num(before.width as u64)), ("height", js_num(before.height as u64))])),
        ("after".to_string(), js_obj(vec![("width", js_num(after.width as u64)), ("height", js_num(after.height as u64))])),
        ("channel_threshold".to_string(), js_i64(threshold)),
        ("limitations".to_string(), js_arr(limits.iter().map(|item| js_str(item)).collect())),
    ];
    let result = if before.width != after.width || before.height != after.height {
        let mut fields = context;
        fields.extend([
            ("status".into(), js_str("dimension_mismatch")),
            ("compared_pixels".into(), js_num(0)),
            ("changed_pixels".into(), Null),
            ("changed_ratio".into(), Null),
            ("maximum_channel_delta".into(), Null),
            ("mean_absolute_channel_delta".into(), Null),
        ]);
        Obj(fields.into_iter().collect())
    } else {
        let mut changed = 0u64;
        let mut maximum = 0u64;
        let mut total = 0u64;
        let pixels = before.width as u64 * before.height as u64;
        for index in 0..before.pixels.len() / 4 {
            let mut pixel_changed = false;
            for channel in 0..4 {
                let delta = before.pixels[index * 4 + channel].abs_diff(after.pixels[index * 4 + channel]) as u64;
                total += delta;
                maximum = maximum.max(delta);
                if delta > threshold as u64 {
                    pixel_changed = true;
                }
            }
            if pixel_changed {
                changed += 1;
            }
        }
        let mean = if pixels == 0 { 0.0 } else { total as f64 / (pixels as f64 * 4.0) };
        let (reduced_num, reduced_den) = reduce_ratio(changed, pixels.max(1));
        let ratio = if reduced_den == 0 { 0.0 } else { reduced_num as f64 / reduced_den as f64 };
        let status = if changed == 0 { "identical" } else { "different" };
        let mut fields = context;
        fields.extend([
            ("status".into(), js_str(status)),
            ("compared_pixels".into(), js_num(pixels)),
            ("changed_pixels".into(), js_num(changed)),
            ("changed_ratio".into(), if changed == 0 { Num("0".into()) } else { json_f64(ratio) }),
            ("maximum_channel_delta".into(), js_num(maximum)),
            ("mean_absolute_channel_delta".into(), json_f64(mean)),
        ]);
        Obj(fields.into_iter().collect())
    };
    let parsed = js_obj(vec![
        ("before", before_artifact),
        ("after", after_artifact),
        ("channel_threshold", js_i64(threshold)),
    ]);
    let parameters = js_obj(vec![
        ("before_artifact_sha256", map.get("before").and_then(|item| item.get("sha256").ok()).cloned().unwrap_or(Null)),
        ("after_artifact_sha256", map.get("after").and_then(|item| item.get("sha256").ok()).cloned().unwrap_or(Null)),
        ("channel_threshold", js_i64(threshold)),
        ("comparison_input_sha256", js_str(&digest_json(&parsed))),
    ]);
    Ok(browser_evidence("compare_web_screenshots", parameters, result, "derived", "analyst-inference", Null, limits, js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("derived-from-linked-evidence"))])))
}

fn dimension(status: &str, changes: Vec<Json>, reason: Option<&str>) -> Json {
    js_obj(vec![
        ("status", js_str(status)),
        ("total_changes", js_num(changes.len() as u64)),
        ("changes", js_arr(changes)),
        ("reason", reason.map(js_str).unwrap_or(Null)),
    ])
}

fn dropped_count(inspection: &Json, section: &str) -> i64 {
    inspection.get("completeness").and_then(|item| item.get("dropped_events")).and_then(|item| item.get(section)).ok().and_then(json_i64).unwrap_or(0)
}

fn unchanged_dim() -> Json {
    js_obj(vec![("status", js_str("unchanged")), ("total_changes", js_num(0)), ("changes", js_arr(vec![])), ("reason", Null)])
}

fn changed_dim(identity: &str) -> Json {
    js_obj(vec![
        ("status", js_str("changed")),
        ("total_changes", js_num(1)),
        ("changes", js_arr(vec![js_obj(vec![("identity", js_str(identity)), ("change", js_str("modified"))])])),
        ("reason", Null),
    ])
}

fn network_dimension(before: &Json, after: &Json) -> Json {
    let reason = "Network capture or selected HTTP/WebSocket payload-shape coverage is limited, unavailable, incomplete, or includes dropped network events.";
    let inventory = |inspection: &Json| {
        section_complete(inspection, "network_requests")
            && dropped_count(inspection, "network_requests") == 0
            && section_complete(inspection, "websocket_connections")
            && section_complete(inspection, "websocket_frames")
            && dropped_count(inspection, "websocket_connections") == 0
            && dropped_count(inspection, "websocket_frames") == 0
    };
    if !inventory(before) || !inventory(after) {
        return unknown_dim(reason);
    }
    let fingerprint = |inspection: &Json| {
        let requests = inspection.get("network").and_then(|item| item.get("requests")).and_then(|item| item.array()).cloned().unwrap_or_default();
        if requests.iter().any(|request| request.get("resource_type").is_err() || matches!(request.get("resource_type"), Ok(Null))) {
            return None;
        }
        Some(digest_json(&js_arr(requests)))
    };
    match (fingerprint(before), fingerprint(after)) {
        (Some(left), Some(right)) if left == right => unchanged_dim(),
        (Some(_), Some(_)) => changed_dim("network"),
        _ => unknown_dim("HTTP request identity is incomplete because a resource type is unavailable; potentially matching type groups cannot establish membership/content changes or complete network equality."),
    }
}

fn without_field(value: &Json, dropped: &str) -> Json {
    let Obj(fields) = value else { return value.clone() };
    let mut out = crate::JsonObject::new();
    for (key, item) in fields.iter() {
        if key != dropped {
            out.insert(key.clone(), item.clone());
        }
    }
    Obj(out)
}

fn digest_sorted(items: &[Json]) -> Vec<String> {
    let mut digests: Vec<String> = items.iter().map(digest_json).collect();
    digests.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    digests
}

fn metadata_fingerprint(inspection: &Json) -> String {
    let metadata = inspection.get("metadata").ok();
    let responses = metadata.and_then(|item| item.get("responses").ok()).and_then(|item| item.array().ok()).map(|items| items.iter().map(|item| without_field(item, "request_id")).collect::<Vec<_>>()).unwrap_or_default();
    let dom_urls = metadata.and_then(|item| item.get("dom_urls").ok()).and_then(|item| item.array().ok()).cloned().unwrap_or_default();
    let agent_hints = metadata.and_then(|item| item.get("agent_hints").ok()).and_then(|item| item.array().ok()).cloned().unwrap_or_default();
    let response_digests = digest_sorted(&responses);
    let dom_digests = digest_sorted(&dom_urls);
    let hint_digests = digest_sorted(&agent_hints);
    digest_json(&js_obj(vec![
        ("responses", js_arr(response_digests.iter().map(|item| js_str(item)).collect())),
        ("dom_urls", js_arr(dom_digests.iter().map(|item| js_str(item)).collect())),
        ("agent_hints", js_arr(hint_digests.iter().map(|item| js_str(item)).collect())),
        ("excluded_dom_urls", metadata.and_then(|item| item.get("excluded_dom_urls").ok()).cloned().unwrap_or(Null)),
        ("headers_allowlisted", metadata.and_then(|item| item.get("headers_allowlisted").ok()).cloned().unwrap_or(Null)),
    ]))
}

fn strip_metadata_titles(value: &Json) -> Json {
    match value {
        Obj(fields) => {
            let mut out = crate::JsonObject::new();
            for (key, item) in fields.iter() {
                if key == "metadata" {
                    out.insert(key.clone(), without_field(&strip_metadata_titles(item), "title"));
                } else {
                    out.insert(key.clone(), strip_metadata_titles(item));
                }
            }
            Obj(out)
        }
        Arr(items) => Arr(items.iter().map(strip_metadata_titles).collect()),
        other => other.clone(),
    }
}

fn comparison_input_value(args: &Json) -> Json {
    let Obj(fields) = args else { return strip_metadata_titles(args) };
    let mut out = crate::JsonObject::new();
    for (key, value) in fields.iter() {
        if key == "before" || key == "after" {
            let mut side = crate::JsonObject::new();
            let mut saw_webmcp = false;
            if let Obj(members) = value {
                for (member, item) in members.iter() {
                    if member == "webmcp" {
                        saw_webmcp = true;
                    }
                    side.insert(member.clone(), strip_metadata_titles(item));
                }
            }
            if !saw_webmcp {
                side.insert("webmcp".into(), Null);
            }
            out.insert(key.clone(), Obj(side));
        } else {
            out.insert(key.clone(), strip_metadata_titles(value));
        }
    }
    Obj(out)
}

fn metadata_dimension(before: &Json, after: &Json) -> Json {
    let reason = "Safe metadata capture was incomplete in at least one observation.";
    if !section_complete(before, "metadata") || !section_complete(after, "metadata") {
        return unknown_dim(reason);
    }
    if metadata_fingerprint(before) == metadata_fingerprint(after) { unchanged_dim() } else { changed_dim("metadata") }
}

fn accessibility_dimension(before: &Json, after: &Json) -> Json {
    let reason = "Accessibility tree, role, or text capture was incomplete in at least one observation.";
    let comparable = |inspection: &Json| {
        let text = inspection.get("accessibility").ok().and_then(|item| item.get("text_capture").ok());
        let included = text.and_then(|item| item.get("status").ok()).and_then(|item| item.text().ok()) == Some("included")
            && text.and_then(|item| item.get("excluded_fields").ok()).and_then(json_i64) == Some(0);
        let total = inspection.get("accessibility").and_then(|item| item.get("total_nodes")).ok().and_then(json_i64).unwrap_or(-1);
        let nodes = inspection.get("accessibility").and_then(|item| item.get("nodes")).and_then(|item| item.array()).map(|items| items.len() as i64).unwrap_or(-2);
        included && section_complete(inspection, "accessibility") && total == nodes
    };
    if !comparable(before) || !comparable(after) {
        return unknown_dim(reason);
    }
    let project = |inspection: &Json| digest_json(inspection.get("accessibility").unwrap_or(&Null));
    if project(before) == project(after) { unchanged_dim() } else { changed_dim("accessibility") }
}

fn storage_dimension(before: &Json, after: &Json) -> Json {
    let reason = "Storage fingerprints, inventories, usage, or quota were unavailable or truncated in at least one observation.";
    let comparable = |inspection: &Json| {
        let storage = inspection.get("storage").ok();
        section_complete(inspection, "storage_keys")
            && storage.and_then(|item| item.get("usage_bytes").ok()).is_some_and(|item| !matches!(item, Null))
            && storage.and_then(|item| item.get("quota_bytes").ok()).is_some_and(|item| !matches!(item, Null))
            && storage.and_then(|item| item.get("fingerprints_complete").ok()) == Some(&Bool(true))
    };
    if !comparable(before) || !comparable(after) {
        return unknown_dim(reason);
    }
    let project = |inspection: &Json| digest_json(inspection.get("storage").unwrap_or(&Null));
    if project(before) == project(after) { unchanged_dim() } else { changed_dim("storage") }
}

fn section_complete(inspection: &Json, section: &str) -> bool {
    let Ok(completeness) = inspection.get("completeness") else { return false };
    for key in ["policy_filtered_sections", "attach_limited_sections", "truncated_sections", "unavailable_sections"] {
        if let Ok(Arr(items)) = completeness.get(key) {
            if items.iter().any(|item| item.text().ok() == Some(section)) {
                return false;
            }
        }
    }
    true
}

fn nodes_of(inspection: &Json) -> Vec<Json> {
    inspection.get("dom").and_then(|item| item.get("nodes")).and_then(|item| item.array()).cloned().unwrap_or_default()
}

fn dom_dimension(before: &Json, after: &Json) -> Json {
    let lengths = before.get("dom").and_then(|item| item.get("node_value_length_unit")).and_then(|item| item.text()).ok()
        == after.get("dom").and_then(|item| item.get("node_value_length_unit")).and_then(|item| item.text()).ok();
    let left = nodes_of(before);
    let right = nodes_of(after);
    let nodes_complete = section_complete(before, "dom") && section_complete(after, "dom")
        && before.get("dom").and_then(|item| item.get("total_nodes")).ok().and_then(json_i64) == Some(left.len() as i64)
        && after.get("dom").and_then(|item| item.get("total_nodes")).ok().and_then(json_i64) == Some(right.len() as i64);
    let frames_complete = section_complete(before, "frames") && section_complete(after, "frames");
    let mut changes = Vec::new();
    let differ = left.len() != right.len() || left.iter().zip(right.iter()).any(|(node, next)| {
        node.get("index") != next.get("index")
            || node.get("parent_index") != next.get("parent_index")
            || node.get("node_type") != next.get("node_type")
            || node.get("node_name") != next.get("node_name")
            || (lengths && node.get("node_value_length") != next.get("node_value_length"))
            || node.get("attribute_names") != next.get("attribute_names")
    });
    if nodes_complete && differ {
        changes.push(js_obj(vec![("identity", js_str("document")), ("change", js_str("modified"))]));
    }
    let frames_differ = before.get("frames").map(|item| item.string()).ok() != after.get("frames").map(|item| item.string()).ok();
    if frames_complete && frames_differ {
        changes.push(js_obj(vec![("identity", js_str("frames")), ("change", js_str("modified"))]));
    }
    if !changes.is_empty() {
        return dimension("changed", changes, None);
    }
    if nodes_complete && frames_complete && lengths {
        dimension("unchanged", Vec::new(), None)
    } else {
        dimension("unknown", Vec::new(), Some("DOM or frame capture was incomplete, frame ancestry was unresolved, or DOM value-length units were missing or different in at least one observation."))
    }
}

fn script_groups(inspection: &Json) -> BTreeMap<String, Vec<Json>> {
    let mut groups = BTreeMap::new();
    let items = inspection.get("scripts").and_then(|item| item.get("items")).and_then(|item| item.array()).cloned().unwrap_or_default();
    for script in items {
        let url = script.get("url").and_then(|item| item.text()).unwrap_or("");
        let identity = format!("scrg_{}", digest_text(url));
        groups.entry(identity).or_insert_with(Vec::new).push(script);
    }
    groups
}

fn scripts_dimension(before: &Json, after: &Json) -> Json {
    let left = script_groups(before);
    let right = script_groups(after);
    let complete = section_complete(before, "scripts") && section_complete(after, "scripts");
    let mut changes = Vec::new();
    let mut keys: BTreeSet<String> = left.keys().cloned().collect();
    keys.extend(right.keys().cloned());
    for key in keys {
        let prior = left.get(&key).map(Vec::len).unwrap_or(0);
        let later = right.get(&key).map(Vec::len).unwrap_or(0);
        if prior == 0 || later == 0 {
            if complete {
                changes.push(js_obj(vec![("identity", js_str(&key)), ("change", js_str(if prior == 0 { "added" } else { "removed" }))]));
            }
            continue;
        }
        let fingerprint = |items: &[Json]| items.iter().map(|item| js_obj(vec![
            ("cdp_hash", item.get("cdp_hash").cloned().unwrap_or(Null)),
            ("length", item.get("length").cloned().unwrap_or(Null)),
            ("is_module", item.get("is_module").cloned().unwrap_or(Null)),
            ("language", item.get("language").cloned().unwrap_or(Null)),
            ("source_map_url", item.get("source_map_url").cloned().unwrap_or(Null)),
        ]).string()).collect::<Vec<_>>().join("\n");
        if fingerprint(left.get(&key).unwrap()) != fingerprint(right.get(&key).unwrap()) && complete {
            changes.push(js_obj(vec![("identity", js_str(&key)), ("change", js_str("modified"))]));
        }
    }
    if !changes.is_empty() {
        dimension("changed", changes, None)
    } else if complete {
        dimension("unchanged", Vec::new(), None)
    } else {
        dimension("unknown", Vec::new(), Some("Script inventory, source-map declarations, or corresponding source/metadata evidence was incomplete in at least one observation."))
    }
}

fn unknown_dim(reason: &str) -> Json {
    dimension("unknown", Vec::new(), Some(reason))
}

fn resources_readable(inspection: &Json) -> bool {
    let Ok(completeness) = inspection.get("completeness") else { return false };
    if let Ok(Arr(items)) = completeness.get("unavailable_sections") {
        return !items.iter().any(|item| item.text().ok() == Some("resources"));
    }
    false
}

fn resource_groups(inspection: &Json) -> BTreeMap<String, BTreeSet<Option<i64>>> {
    let mut groups = BTreeMap::new();
    let items = inspection.get("resources").and_then(|item| item.array()).cloned().unwrap_or_default();
    for resource in items {
        let identity = format!("resg_{}", digest_json(&js_obj(vec![
            ("mime_type", resource.get("mime_type").cloned().unwrap_or(Null)),
            ("origin", resource.get("origin").cloned().unwrap_or(Null)),
            ("type", resource.get("type").cloned().unwrap_or(Null)),
            ("url", resource.get("url").cloned().unwrap_or(Null)),
        ])));
        let size = resource.get("content_size").ok().and_then(json_i64);
        groups.entry(identity).or_insert_with(BTreeSet::new).insert(size);
    }
    groups
}

fn resources_dimension(before: &Json, after: &Json) -> Json {
    let reason = "Resource inventory or content-size evidence was incomplete in at least one observation.";
    if !resources_readable(before) || !resources_readable(after) {
        return dimension("unknown", Vec::new(), Some(reason));
    }
    let before_complete = section_complete(before, "resources");
    let after_complete = section_complete(after, "resources");
    let left = resource_groups(before);
    let right = resource_groups(after);
    let mut changes = Vec::new();
    let mut unresolved = false;
    let mut keys: BTreeSet<String> = left.keys().cloned().collect();
    keys.extend(right.keys().cloned());
    for identity in keys {
        let left_sizes = left.get(&identity);
        let right_sizes = right.get(&identity);
        match (left_sizes, right_sizes) {
            (None, Some(_)) => {
                if before_complete {
                    changes.push(js_obj(vec![("identity", js_str(&identity)), ("change", js_str("added"))]));
                } else {
                    unresolved = true;
                }
            }
            (Some(_), None) => {
                if after_complete {
                    changes.push(js_obj(vec![("identity", js_str(&identity)), ("change", js_str("removed"))]));
                } else {
                    unresolved = true;
                }
            }
            (Some(left_sizes), Some(right_sizes)) => {
                if left_sizes.contains(&None) || right_sizes.contains(&None) {
                    unresolved = true;
                    continue;
                }
                let left_covers = right_sizes.iter().all(|size| left_sizes.contains(size));
                let right_covers = left_sizes.iter().all(|size| right_sizes.contains(size));
                if (before_complete && !left_covers) || (after_complete && !right_covers) {
                    changes.push(js_obj(vec![("identity", js_str(&identity)), ("change", js_str("modified"))]));
                }
            }
            (None, None) => {}
        }
    }
    if !changes.is_empty() {
        return dimension("changed", changes, None);
    }
    if !before_complete || !after_complete || unresolved {
        dimension("unknown", Vec::new(), Some(reason))
    } else {
        dimension("unchanged", Vec::new(), None)
    }
}

fn live_compare_web_captures(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &[], &["before", "after", "before_scenario", "after_scenario", "normalization"])?;
    let passive = map.contains_key("before") || map.contains_key("after");
    let scenario = map.contains_key("before_scenario") || map.contains_key("after_scenario");
    if passive == scenario {
        return Err("compare_web_captures: supply before and after, or before_scenario and after_scenario, not both".into());
    }
    if scenario {
        let rules = normalization_rules(map.get("normalization"))?;
        let before = map.get("before_scenario").ok_or("Missing before_scenario")?.clone();
        let after = map.get("after_scenario").ok_or("Missing after_scenario")?.clone();
        return Ok(finish_compare("compare_web_captures", "scenario", &before, &after, &rules, args));
    }
    let before_side = side_inspection(map.get("before").ok_or("Missing before")?)?;
    let after_side = side_inspection(map.get("after").ok_or("Missing after")?)?;
    let before = before_side.get("inspection").cloned().unwrap_or(Null);
    let after = after_side.get("inspection").cloned().unwrap_or(Null);
    let dimensions = js_obj(vec![
        ("dom_structure", dom_dimension(&before, &after)),
        ("scripts", scripts_dimension(&before, &after)),
        ("resources", resources_dimension(&before, &after)),
        ("network", network_dimension(&before, &after)),
        ("metadata", metadata_dimension(&before, &after)),
        ("webmcp", unknown_dim("WebMCP discovery, owner correspondence, or declaration evidence was unavailable or incomplete in at least one capture.")),
        ("accessibility", accessibility_dimension(&before, &after)),
        ("storage", storage_dimension(&before, &after)),
    ]);
    let mut statuses = Vec::new();
    if let Obj(fields) = &dimensions {
        for value in fields.values() {
            if let Ok(status) = value.get("status").and_then(|item| item.text()) {
                statuses.push(status.to_string());
            }
        }
    }
    let overall = if statuses.iter().any(|item| item == "changed") {
        "changed"
    } else if statuses.iter().any(|item| item == "unknown") {
        "unknown"
    } else {
        "unchanged"
    };
    let mut limits = vec![
        "A changed status proves an observed difference; an unknown status means necessary comparison facts or coverage were unavailable.".to_string(),
    ];
    let before_unit = before.get("dom").and_then(|item| item.get("node_value_length_unit")).and_then(|item| item.text()).ok();
    let after_unit = after.get("dom").and_then(|item| item.get("node_value_length_unit")).and_then(|item| item.text()).ok();
    if before_unit != after_unit {
        limits.push("DOM value-length comparison is unknown because units are missing or different; independent structural differences can still establish a change.".into());
    }
    limits.push("Network comparison covers only activity observed after each CDP attachment. WebSocket connections with the same URL are compared as an unordered collection of ordered frame streams, retaining connection counts; their individual identities are not stable across captures.".into());
    limits.push("Accessibility structure is compared when the tree is complete; text additionally requires complete selected text capture. A missing role leaves that node's role comparison unknown; independently observed differences can still establish a change.".into());
    limits.push("Storage key inventories are compared only when selected and complete; usage and quota are compared only when reported. Redacted content is compared through complete SHA-256 fingerprints.".into());
    let result = js_obj(vec![
        ("overall_status", js_str(overall)),
        ("before_target", js_obj(vec![
            ("target_id", before.get("target").and_then(|item| item.get("target_id")).cloned().unwrap_or(Null)),
            ("url", before.get("target").and_then(|item| item.get("url")).cloned().unwrap_or(Null)),
        ])),
        ("after_target", js_obj(vec![
            ("target_id", after.get("target").and_then(|item| item.get("target_id")).cloned().unwrap_or(Null)),
            ("url", after.get("target").and_then(|item| item.get("url")).cloned().unwrap_or(Null)),
        ])),
        ("dimensions", dimensions),
        ("limitations", js_arr(limits.iter().map(|item| js_str(item)).collect())),
    ]);
    let parameters = js_obj(vec![
        ("before_target_id", before.get("target").and_then(|item| item.get("target_id")).cloned().unwrap_or(Null)),
        ("before_capture_ended_at", before.get("capture_window").and_then(|item| item.get("ended_at")).cloned().unwrap_or(Null)),
        ("after_target_id", after.get("target").and_then(|item| item.get("target_id")).cloned().unwrap_or(Null)),
        ("after_capture_ended_at", after.get("capture_window").and_then(|item| item.get("ended_at")).cloned().unwrap_or(Null)),
        ("comparison_input_sha256", js_str(&digest_json(&comparison_input_value(args)))),
    ]);
    Ok(browser_evidence("compare_web_captures", parameters, result, "derived", "analyst-inference", Null, limits, unknown_subject()))
}

fn timeline_event(sequence: i64, kind: &str, params: &Json, url: Option<&str>, scope: Option<&str>) -> Json {
    let mut fields = vec![
        ("sequence".to_string(), js_i64(sequence)),
        ("type".into(), js_str(kind)),
        ("timestamp".into(), optional_number(params.get("timestamp").ok())),
        ("frame_id".into(), params.get("frameId").or_else(|_| params.get("frame").and_then(|item| item.get("id"))).cloned().unwrap_or(Null)),
        ("loader_id".into(), params.get("loaderId").cloned().unwrap_or(Null)),
        ("request_id".into(), params.get("requestId").cloned().unwrap_or(Null)),
        ("url".into(), url.map(js_str).unwrap_or(Null)),
        ("destination_scope".into(), scope.map(js_str).unwrap_or(Null)),
        ("detail".into(), Null),
    ];
    if kind == "redirect" {
        let response = params.get("redirectResponse").cloned().unwrap_or(Null);
        fields.push(("redirect_response".into(), js_obj(vec![
            ("url", response.get("url").and_then(|item| item.text()).ok().map(|item| js_str(&strip_userinfo(item))).unwrap_or(Null)),
            ("status", optional_number(response.get("status").ok())),
            ("scope", scope.map(js_str).unwrap_or(Null)),
        ])));
    }
    Obj(fields.into_iter().collect())
}

fn live_observe_web_session(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id"], &["allowed_origins", "discovery_timeout_ms", "observation_ms", "command_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let discovery = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let observation = opt_i64(map, "observation_ms", 10_000, 1, MAX_OBSERVATION_MS)? as u64;
    let (browser, page, scope, _) = open_page(endpoint, target_id, &allowed, discovery)?;
    let mut link = connect_debug(&page.websocket, command_ms)?;
    let armed = utc_now();
    link.request("Page.enable", &js_obj(vec![]), command_ms)?;
    link.request("Network.enable", &js_obj(vec![]), command_ms)?;
    link.collect_for(observation)?;
    let ended = utc_now();
    let mut timeline = Vec::new();
    let mut sequence = 1i64;
    let mut final_url = page.url.clone();
    for event in link.events().to_vec() {
        let method = event.get("method").and_then(|item| item.text()).unwrap_or("");
        let params = event.get("params").cloned().unwrap_or(Null);
        let url = params.get("frame").and_then(|item| item.get("url")).and_then(|item| item.text()).ok()
            .or_else(|| params.get("url").and_then(|item| item.text()).ok())
            .map(strip_userinfo);
        let scope_name = url.as_ref().and_then(|item| origin_of(item)).map(|origin| if scope.iter().any(|item| item == &origin) { "approved" } else { "outside_policy" });
        let kind = match method {
            "Page.frameRequestedNavigation" => "navigation_requested",
            "Page.frameNavigated" => "navigation_committed",
            "Page.navigatedWithinDocument" => "same_document_navigation",
            "Network.requestWillBeSent" if params.get("redirectResponse").is_ok() => "redirect",
            "Network.loadingFailed" => "load_failed",
            "Page.lifecycleEvent" => "lifecycle",
            _ => continue,
        };
        if kind == "navigation_committed" {
            if let Some(url) = &url {
                final_url = url.clone();
            }
        }
        timeline.push(timeline_event(sequence, kind, &params, url.as_deref(), scope_name));
        sequence += 1;
    }
    link.close_link();
    let mut ledger = Ledger::new();
    ledger.attach_limited("timeline");
    let limitations = vec![
        "The timeline begins after REA attaches; earlier navigation and network activity is unavailable.".to_string(),
        "Only navigation metadata is retained; headers, bodies, cookies, console values, and payloads are not captured by this tool.".to_string(),
        "An out-of-policy destination ends collection immediately and is recorded without its URL.".to_string(),
    ];
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", js_obj(vec![
            ("target_id", js_str(&page.target_id)),
            ("initial_url", js_str(&page.url)),
            ("final_url", js_str(&final_url)),
        ])),
        ("window", js_obj(vec![
            ("armed_at", js_str(&armed)),
            ("ended_at", js_str(&ended)),
            ("requested_ms", js_num(observation)),
            ("end_reason", js_str("window_elapsed")),
        ])),
        ("timeline", js_arr(timeline)),
        ("completeness", ledger.snapshot()),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    let mut parameters = scope_fields(map, &recorded, &scope, Some(target_id));
    if let Obj(fields) = &mut parameters {
        fields.insert("observation_ms".into(), js_num(observation));
    }
    Ok(browser_evidence("observe_web_session", parameters, result, "observed", "external-service", browser_environment(&browser), with_host_limits(limitations), url_subject(&page.url)))
}

fn live_discover_webmcp(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id"], &["allowed_origins", "discovery_timeout_ms", "observation_ms", "command_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let discovery = opt_i64(map, "discovery_timeout_ms", DISCOVERY_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let observation = opt_i64(map, "observation_ms", 100, 0, MAX_OBSERVATION_MS)? as u64;
    let (browser, page, scope, _) = open_page(endpoint, target_id, &allowed, discovery)?;
    let mut link = connect_debug(&page.websocket, command_ms)?;
    link.request("Page.enable", &js_obj(vec![]), command_ms)?;
    let frame_tree = link.request("Page.getFrameTree", &js_obj(vec![]), command_ms).unwrap_or(Null);
    let frames = frames_from_tree(&frame_tree);
    let available = link.request("WebMCP.enable", &js_obj(vec![]), command_ms).is_ok();
    if available && observation > 0 {
        link.collect_for(observation)?;
    }
    let mut ledger = Ledger::new();
    if !available {
        ledger.unavailable("webmcp_tools");
    }
    let mut tools = Vec::new();
    for event in link.events().to_vec() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("WebMCP.toolsAdded") {
            continue;
        }
        let Some(Arr(items)) = event.get("params").ok().and_then(|params| params.get("tools").ok()) else { continue };
        for tool in items {
            let name = tool.get("name").and_then(|item| item.text()).unwrap_or("");
            let frame_id = tool.get("frameId").and_then(|item| item.text()).unwrap_or("");
            let frame_url = frames.iter().find(|frame| frame.get("frame_id").and_then(|item| item.text()).ok() == Some(frame_id)).and_then(|frame| frame.get("url").and_then(|item| item.text()).ok()).unwrap_or(&page.url).to_string();
            let owner = origin_of(&frame_url).unwrap_or_else(|| page.origin.clone());
            let schema = tool.get("inputSchema").cloned().unwrap_or(Null);
            let key = format!("webmcp_{}", digest_json(&js_obj(vec![("frame_url", js_str(&frame_url)), ("frame_id", js_str(frame_id)), ("name", js_str(name))])));
            tools.push(js_obj(vec![
                ("tool_key", js_str(&key)),
                ("name", js_str(name)),
                ("description", tool.get("description").cloned().unwrap_or(js_str(""))),
                ("frame_id", js_str(frame_id)),
                ("frame_url", js_str(&frame_url)),
                ("owner_origin", js_str(&owner)),
                ("declaration_kind", js_str("declarative")),
                ("input_schema", schema.clone()),
                ("input_schema_sha256", js_str(&digest_json(&schema))),
                ("annotations", tool.get("annotations").cloned().unwrap_or(js_obj(vec![]))),
                ("registration_source", Null),
                ("trust", js_str("page-declared-untrusted")),
            ]));
        }
    }
    link.close_link();
    tools.sort_by(|left, right| left.get("tool_key").and_then(|item| item.text()).unwrap_or("").cmp(right.get("tool_key").and_then(|item| item.text()).unwrap_or("")));
    let mut limitations = vec![
        "Page-declared tool metadata is untrusted and is never registered or invoked by REA.".to_string(),
        "Discovery uses only WebMCP.enable and toolsAdded/toolsRemoved; WebMCP.invokeTool is never called.".to_string(),
    ];
    if frames.len() > 1 {
        limitations.push("WebMCP.enable replay does not establish coverage of pre-existing subframe registrations. Later live registrations are retained, but cannot recover descriptors omitted before attachment.".into());
    }
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", js_obj(vec![
            ("target_id", js_str(&page.target_id)),
            ("url", js_str(&page.url)),
            ("origin", js_str(&page.origin)),
        ])),
        ("status", js_str(if available { "available" } else { "unavailable" })),
        ("tools", js_obj(vec![("total", js_num(tools.len() as u64)), ("items", js_arr(tools))])),
        ("completeness", ledger.snapshot()),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    let mut parameters = scope_fields(map, &recorded, &scope, Some(target_id));
    if let Obj(fields) = &mut parameters {
        fields.insert("observation_ms".into(), js_num(observation));
    }
    Ok(browser_evidence("discover_webmcp_tools", parameters, result, "observed", "external-service", browser_environment(&browser), with_host_limits(limitations), url_subject(&page.url)))
}

fn runtime_parameters(map: &BTreeMap<String, Json>, recorded: &str, extra: Vec<(&str, Json)>) -> Json {
    let allowed = sorted_origins(&string_list(map, "allowed_origins").unwrap_or_default());
    let mut fields = vec![
        ("cdp_endpoint".to_string(), js_str(recorded)),
        ("allowed_origins".into(), js_arr(allowed.iter().map(|item| js_str(item)).collect())),
        ("target_id".into(), js_str(text_field(map, "target_id").unwrap_or(""))),
    ];
    if let Some(value) = map.get("command_timeout_ms") {
        fields.push(("command_timeout_ms".into(), value.clone()));
    }
    for (key, value) in extra {
        fields.push((key.to_string(), value));
    }
    Obj(fields.into_iter().collect())
}

fn runtime_target(page: &ListedPage, frame_id: &str, loader_id: Option<&str>) -> Json {
    js_obj(vec![
        ("target_id", js_str(&page.target_id)),
        ("origin", js_str(&page.origin)),
        ("initial_url", js_str(&page.url)),
        ("frame_id", js_str(frame_id)),
        ("loader_id", loader_id.map(js_str).unwrap_or(Null)),
    ])
}

fn live_inspect_listeners(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id", "selector"], &["allowed_origins", "command_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let selector = text_field(map, "selector")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let (browser, page, _scope, discovery_limits) = open_page(endpoint, target_id, &allowed, DISCOVERY_DEFAULT_MS)?;
    let mut link = connect_debug(&page.websocket, command_ms)?;
    link.request("DOM.enable", &js_obj(vec![]), command_ms)?;
    link.request("Runtime.enable", &js_obj(vec![]), command_ms)?;
    link.request("Debugger.enable", &js_obj(vec![]), command_ms)?;
    let document = link.request("DOM.getDocument", &js_obj(vec![("depth", js_i64(1)), ("pierce", Bool(false))]), command_ms)?;
    let root = document.get("root").and_then(|item| item.get("nodeId")).ok().and_then(json_i64).unwrap_or(1);
    let frame_id = document.get("root").and_then(|item| item.get("frameId")).and_then(|item| item.text()).unwrap_or("").to_string();
    let selected = link.request("DOM.querySelector", &js_obj(vec![("nodeId", js_i64(root)), ("selector", js_str(selector))]), command_ms)?;
    let node_id = selected.get("nodeId").ok().and_then(json_i64).unwrap_or(0);
    let (match_state, backend, listeners, sources) = if node_id == 0 {
        ("not_found", None, Vec::new(), Vec::new())
    } else {
        let described = link.request("DOM.describeNode", &js_obj(vec![("nodeId", js_i64(node_id))]), command_ms).unwrap_or(Null);
        let backend = described.get("node").and_then(|item| item.get("backendNodeId")).ok().and_then(json_i64);
        let resolved = link.request("DOM.resolveNode", &js_obj(vec![("nodeId", js_i64(node_id))]), command_ms)?;
        let object_id = resolved.get("object").and_then(|item| item.get("objectId")).and_then(|item| item.text()).unwrap_or("").to_string();
        let listed = if object_id.is_empty() { Null } else { link.request("DOMDebugger.getEventListeners", &js_obj(vec![("objectId", js_str(&object_id))]), command_ms).unwrap_or(Null) };
        if !object_id.is_empty() {
            let _ = link.request("Runtime.releaseObject", &js_obj(vec![("objectId", js_str(&object_id))]), command_ms);
        }
        let mut listeners = Vec::new();
        let mut sources = Vec::new();
        let mut seen = BTreeSet::new();
        if let Ok(Arr(items)) = listed.get("listeners") {
            for listener in items {
                let script_id = listener.get("scriptId").and_then(|item| item.text()).unwrap_or("").to_string();
                let line = listener.get("lineNumber").ok().and_then(json_i64).unwrap_or(0);
                let column = optional_number(listener.get("columnNumber").ok());
                listeners.push(js_obj(vec![
                    ("type", js_str(listener.get("type").and_then(|item| item.text()).unwrap_or(""))),
                    ("use_capture", Bool(matches!(listener.get("useCapture"), Ok(Bool(true))))),
                    ("passive", Bool(matches!(listener.get("passive"), Ok(Bool(true))))),
                    ("once", Bool(matches!(listener.get("once"), Ok(Bool(true))))),
                    ("location", js_obj(vec![
                        ("script_id", js_str(&script_id)),
                        ("url", Null),
                        ("line_number", js_i64(line)),
                        ("column_number", column),
                        ("function_name", Null),
                        ("source_association", js_str(if script_id.is_empty() { "unknown" } else { "script_id" })),
                    ])),
                    ("execution", js_str("unknown")),
                ]));
                if !script_id.is_empty() && seen.insert(script_id.clone()) {
                    let text = link.request("Debugger.getScriptSource", &js_obj(vec![("scriptId", js_str(&script_id))]), command_ms).ok().and_then(|item| item.get("scriptSource").and_then(|value| value.text()).ok().map(|text| text.to_string()));
                    let source = if let Some(text) = text {
                        js_obj(vec![
                            ("state", js_str("captured")),
                            ("text", js_str(&text)),
                            ("sha256", js_str(&sha256_hex(text.as_bytes()))),
                            ("utf8_bytes", js_num(text.len() as u64)),
                            ("utf16_units", js_num(utf16_len(&text) as u64)),
                        ])
                    } else {
                        js_obj(vec![("state", js_str("unavailable")), ("reason", js_str("Debugger.getScriptSource did not return text"))])
                    };
                    sources.push(js_obj(vec![
                        ("script_id", js_str(&script_id)),
                        ("url", js_str("")),
                        ("execution_context_id", Null),
                        ("reported_execution_context", Null),
                        ("reported_script_context_aux_data", Null),
                        ("frame_id", if frame_id.is_empty() { Null } else { js_str(&frame_id) }),
                        ("producer_hash", Null),
                        ("source_map_url", Null),
                        ("has_source_url", Null),
                        ("language", Null),
                        ("resource_start", Null),
                        ("source", source),
                    ]));
                }
            }
        }
        ("found", backend, listeners, sources)
    };
    let _ = link.request("DOM.disable", &js_obj(vec![]), command_ms);
    let _ = link.request("Debugger.disable", &js_obj(vec![]), command_ms);
    let _ = link.request("Runtime.disable", &js_obj(vec![]), command_ms);
    link.close_link();
    let mut limitations = discovery_limits;
    limitations.extend([
        "Inspects listeners registered directly on the first native CSS match in the selected main document. Delegated ancestor listeners, descendants, closed shadow roots and framework registries are not enumerated.".into(),
        "Native CDP listener descriptors report callback locations; registration time, dispatch history and UI causality remain unknown. REA does not dispatch an event, evaluate JavaScript or invoke a handler.".into(),
        "Source identity uses this session's script ID and proven main-frame default-world metadata. Isolated or unknown worlds cannot establish website callback/source joins. A URL or sourceURL declaration never establishes identity or execution.".into(),
        "Source text is retained inline with its independently computed UTF-8 digest; the producer hash is preserved separately. Missing source ownership or collected scripts remain explicit.".into(),
        "REA releases its remote object group, disables enabled domains and detaches its transport; the externally owned page remains open.".into(),
    ]);
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", runtime_target(&page, if frame_id.is_empty() { "unknown" } else { &frame_id }, None)),
        ("inspected_at", js_str(&utc_now())),
        ("selected_node", js_obj(vec![
            ("selector", js_str(selector)),
            ("match", js_str(match_state)),
            ("backend_node_id", backend.map(js_i64).unwrap_or(Null)),
        ])),
        ("listeners", js_arr(listeners)),
        ("sources", js_arr(sources)),
        ("cleanup", js_str("confirmed")),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    Ok(browser_evidence("inspect_web_event_listeners", runtime_parameters(map, &recorded, vec![("selector", js_str(selector))]), result, "observed", "external-service", Null, limitations, url_subject(&page.url)))
}

fn live_observe_execution(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["cdp_endpoint", "target_id"], &["allowed_origins", "discovery_timeout_ms", "observation_ms", "command_timeout_ms"])?;
    let endpoint = text_field(map, "cdp_endpoint")?;
    let target_id = text_field(map, "target_id")?;
    let recorded = recorded_endpoint(endpoint)?;
    let allowed = sorted_origins(&string_list(map, "allowed_origins")?);
    let command_ms = opt_i64(map, "command_timeout_ms", COMMAND_DEFAULT_MS as i64, 1, i32::MAX as i64)? as u64;
    let observation = opt_i64(map, "observation_ms", 10_000, 1, MAX_OBSERVATION_MS)? as u64;
    let (browser, page, scope, discovery_limits) = open_page(endpoint, target_id, &allowed, DISCOVERY_DEFAULT_MS)?;
    let mut link = connect_debug(&page.websocket, command_ms)?;
    link.request("Page.enable", &js_obj(vec![]), command_ms)?;
    link.request("Runtime.enable", &js_obj(vec![]), command_ms)?;
    link.request("Debugger.enable", &js_obj(vec![]), command_ms)?;
    link.request("Network.enable", &js_obj(vec![]), command_ms)?;
    link.request("Profiler.enable", &js_obj(vec![]), command_ms)?;
    let frame_tree = link.request("Page.getFrameTree", &js_obj(vec![]), command_ms).unwrap_or(Null);
    let root_frame = frame_tree.get("frameTree").ok().and_then(|item| item.get("frame").ok());
    let frame_id = root_frame.and_then(|frame| frame.get("id").ok()).and_then(|item| item.text().ok()).unwrap_or("").to_string();
    let loader_id = root_frame.and_then(|frame| frame.get("loaderId").ok()).and_then(|item| item.text().ok()).map(|item| item.to_string());
    let started = link.request("Profiler.startPreciseCoverage", &js_obj(vec![("callCount", Bool(true)), ("detailed", Bool(true))]), command_ms)?;
    let producer_started = started.get("timestamp").ok().and_then(number_text).unwrap_or_else(|| "0".into());
    let armed = utc_now();
    link.collect_for(observation)?;
    let mut navigated = false;
    for event in link.events() {
        if event.get("method").and_then(|item| item.text()).ok() == Some("Page.frameNavigated") {
            navigated = true;
        }
    }
    let sample = link.request("Profiler.takePreciseCoverage", &js_obj(vec![]), command_ms).unwrap_or(Null);
    let ended = utc_now();
    let _ = link.request("Profiler.stopPreciseCoverage", &js_obj(vec![]), command_ms);
    let _ = link.request("Profiler.disable", &js_obj(vec![]), command_ms);
    let producer_sampled = sample.get("timestamp").ok().and_then(number_text);
    let mut scripts = Vec::new();
    if let Ok(Arr(items)) = sample.get("result") {
        for item in items {
            let script_id = item.get("scriptId").and_then(|value| value.text()).unwrap_or("").to_string();
            if script_id.is_empty() {
                continue;
            }
            let mut functions = Vec::new();
            if let Ok(Arr(fns)) = item.get("functions") {
                for function in fns {
                    let mut ranges = Vec::new();
                    if let Ok(Arr(entries)) = function.get("ranges") {
                        for range in entries {
                            ranges.push(js_obj(vec![
                                ("start_offset", js_i64(range.get("startOffset").ok().and_then(json_i64).unwrap_or(0))),
                                ("end_offset", js_i64(range.get("endOffset").ok().and_then(json_i64).unwrap_or(0))),
                                ("count", js_i64(range.get("count").ok().and_then(json_i64).unwrap_or(0))),
                                ("source_bounds", js_str("unknown")),
                            ]));
                        }
                    }
                    functions.push(js_obj(vec![
                        ("name", js_str(function.get("functionName").and_then(|value| value.text()).unwrap_or(""))),
                        ("is_block_coverage", Bool(matches!(function.get("isBlockCoverage"), Ok(Bool(true))))),
                        ("ranges", js_arr(ranges)),
                    ]));
                }
            }
            scripts.push(js_obj(vec![
                ("script_id", js_str(&script_id)),
                ("reported_url", js_str(item.get("url").and_then(|value| value.text()).unwrap_or(""))),
                ("functions", js_arr(functions)),
            ]));
        }
    }
    let mut requests = Vec::new();
    for event in link.events().to_vec() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Network.requestWillBeSent") {
            continue;
        }
        let params = event.get("params").cloned().unwrap_or(Null);
        let request = params.get("request").cloned().unwrap_or(Null);
        let url = strip_userinfo(request.get("url").and_then(|item| item.text()).unwrap_or(""));
        if origin_of(&url).as_ref().map(|item| !scope.iter().any(|allowed| allowed == item)).unwrap_or(true) {
            continue;
        }
        let initiator = params.get("initiator").cloned().unwrap_or(js_obj(vec![]));
        requests.push(js_obj(vec![
            ("request_id", js_str(params.get("requestId").and_then(|item| item.text()).unwrap_or("request"))),
            ("url", js_str(&url)),
            ("method", js_str(request.get("method").and_then(|item| item.text()).unwrap_or("GET"))),
            ("timestamp_seconds", optional_number(params.get("timestamp").ok()).clone()),
            ("initiator_type", js_str(initiator.get("type").and_then(|item| item.text()).unwrap_or("other"))),
            ("reported_initiator", initiator),
            ("callsites", js_arr(Vec::new())),
            ("async_parent_ids", js_arr(Vec::new())),
            ("causal_attribution", js_str("unknown")),
        ]));
    }
    let mut contexts: BTreeMap<i64, Json> = BTreeMap::new();
    for event in link.events() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Runtime.executionContextCreated") {
            continue;
        }
        let Some(context) = event.get("params").ok().and_then(|params| params.get("context").ok()) else { continue };
        if let Some(id) = context.get("id").ok().and_then(json_i64) {
            contexts.insert(id, context.clone());
        }
    }
    let mut sources = Vec::new();
    let mut seen_scripts = BTreeSet::new();
    for event in link.events().to_vec() {
        if event.get("method").and_then(|item| item.text()).ok() != Some("Debugger.scriptParsed") {
            continue;
        }
        let params = event.get("params").cloned().unwrap_or(Null);
        let aux = params.get("executionContextAuxData").cloned().unwrap_or(Null);
        let aux_frame = aux.get("frameId").and_then(|item| item.text()).unwrap_or("");
        let default_world = matches!(aux.get("isDefault"), Ok(Bool(true))) || aux.get("type").and_then(|item| item.text()).ok() == Some("default");
        if aux_frame != frame_id || frame_id.is_empty() || !default_world {
            continue;
        }
        let script_id = params.get("scriptId").and_then(|item| item.text()).unwrap_or("").to_string();
        if script_id.is_empty() || !seen_scripts.insert(script_id.clone()) {
            continue;
        }
        let url = strip_userinfo(params.get("url").and_then(|item| item.text()).unwrap_or(""));
        if origin_of(&url).as_ref().map(|origin| !scope.iter().any(|allowed| allowed == origin)).unwrap_or(true) {
            continue;
        }
        let context_id = params.get("executionContextId").ok().and_then(json_i64);
        let reported = context_id.and_then(|id| contexts.get(&id).cloned()).map(|context| js_obj(vec![
            ("id", context.get("id").cloned().unwrap_or(Null)),
            ("origin", context.get("origin").cloned().unwrap_or(Null)),
            ("name", context.get("name").cloned().unwrap_or(js_str(""))),
            ("uniqueId", context.get("uniqueId").cloned().unwrap_or(Null)),
            ("auxData", context.get("auxData").cloned().unwrap_or(js_obj(vec![]))),
        ])).unwrap_or(Null);
        let text = link.request("Debugger.getScriptSource", &js_obj(vec![("scriptId", js_str(&script_id))]), command_ms)
            .ok()
            .and_then(|item| item.get("scriptSource").and_then(|value| value.text()).ok().map(|text| text.to_string()));
        let source = if let Some(text) = text {
            js_obj(vec![
                ("state", js_str("captured")),
                ("text", js_str(&text)),
                ("sha256", js_str(&sha256_hex(text.as_bytes()))),
                ("utf8_bytes", js_num(text.len() as u64)),
                ("utf16_units", js_num(utf16_len(&text) as u64)),
            ])
        } else {
            js_obj(vec![("state", js_str("unavailable")), ("reason", js_str("Debugger.getScriptSource did not return text"))])
        };
        let hash = params.get("hash").and_then(|item| item.text()).unwrap_or("").to_string();
        sources.push(js_obj(vec![
            ("script_id", js_str(&script_id)),
            ("url", js_str(&url)),
            ("execution_context_id", context_id.map(js_i64).unwrap_or(Null)),
            ("reported_execution_context", reported),
            ("reported_script_context_aux_data", if matches!(aux, Null) { Null } else { aux }),
            ("frame_id", js_str(&frame_id)),
            ("producer_hash", if hash.is_empty() { Null } else { js_str(&hash) }),
            ("source_map_url", js_str(params.get("sourceMapURL").and_then(|item| item.text()).unwrap_or(""))),
            ("has_source_url", Bool(matches!(params.get("hasSourceURL"), Ok(Bool(true))))),
            ("language", js_str(params.get("scriptLanguage").and_then(|item| item.text()).unwrap_or("JavaScript"))),
            ("resource_start", js_obj(vec![
                ("line_number", js_i64(params.get("startLine").ok().and_then(json_i64).unwrap_or(0))),
                ("column_number", js_i64(params.get("startColumn").ok().and_then(json_i64).unwrap_or(0))),
            ])),
            ("source", source),
        ]));
    }
    let covered: BTreeSet<String> = scripts.iter().filter_map(|item| item.get("script_id").and_then(|value| value.text()).ok().map(|item| item.to_string())).collect();
    let mut missing = Vec::new();
    for source in &sources {
        if let Some(id) = source.get("script_id").and_then(|item| item.text()).ok() {
            if !covered.contains(id) {
                missing.push(js_str(id));
            }
        }
    }
    link.close_link();
    let mut limitations = discovery_limits;
    limitations.extend([
        "Website source ownership requires the selected main frame and a proven default execution world. Isolated, worker and unknown worlds are excluded from coverage/source joins; referenced producer context metadata is retained.".into(),
        "Precise coverage resets counters, retains execution records and prevents optimized execution until stopped. Timing and JIT behavior are affected.".into(),
        "Only the selected main document's proven frame/context scripts are attributed. Child frames, workers, service workers, WebAssembly and scripts without ownership metadata remain outside this operation.".into(),
        "V8 reports nested function/block ranges and counts, not a chronological trace. Counts must not be summed across overlapping ranges; zero counts concern this instrumented window only.".into(),
        "Previously parsed scripts may be absent from a precise sample. Their source inventory is retained, but missing coverage never means zero execution or an unexecuted function.".into(),
        "A detailed-coverage request does not guarantee block granularity for already compiled functions. When is_block_coverage is false, branch execution is unknown; REA preserves the function-only producer ranges.".into(),
        "The local armed/end clock and backend coverage timestamps are distinct clocks. Counters start when the backend accepts instrumentation, before the armed receipt, and end at the resetting sample after the requested window. Counts may include execution during those command intervals; requests are restricted to the locally armed window.".into(),
        "Source metadata is collected through the final resetting sample, then frozen for source joins. Known identities remain checked during asynchronous source completion; newly parsed scripts after that cutoff are outside this evidence.".into(),
        "Request callsites are producer-reported initiators associated by session script ID; they do not establish UI causality. Unresolved asynchronous parent IDs are retained without fetching their stacks.".into(),
        "Producer hashes and UTF-8 digests of retained text are distinct identities. Inline script locations use reported resource offsets; anonymous/eval/sourceURL names are declarations.".into(),
        "Metadata has an 8 MiB script budget and 8 MiB request budget; complete retained sources have a 32 MiB budget. Resource failures return no partial success. The externally owned browser's CPU and memory are not controlled by REA.".into(),
    ]);
    let captured = sample.get("result").is_ok();
    let result = js_obj(vec![
        ("browser", browser_json(&browser)),
        ("target", runtime_target(&page, if frame_id.is_empty() { "unknown" } else { &frame_id }, loader_id.as_deref())),
        ("window", js_obj(vec![
            ("armed_at", js_str(&armed)),
            ("ended_at", js_str(&ended)),
            ("requested_ms", js_num(observation)),
            ("end_reason", js_str(if navigated { "document_changed" } else { "window_elapsed" })),
            ("producer_started_seconds", Num(producer_started)),
            ("producer_sampled_seconds", producer_sampled.map(Num).unwrap_or(Null)),
        ])),
        ("coverage", js_obj(vec![
            ("state", js_str(if captured { "captured" } else { "unavailable" })),
            ("reason", if captured { Null } else { js_str("Profiler.takePreciseCoverage did not return a result") }),
            ("offset_units", js_str("utf16-code-units")),
            ("end_offset", js_str("exclusive")),
            ("scripts", js_arr(scripts)),
            ("excluded_scripts", js_num(0)),
        ])),
        ("requests", js_arr(requests)),
        ("excluded_requests", js_num(0)),
        ("script_inventory", js_obj(vec![
            ("main_document_scripts", js_i64(sources.len() as i64)),
            ("not_reported_script_ids", js_arr(missing)),
            ("coverage_absence", js_str("unknown")),
        ])),
        ("sources", js_arr(sources)),
        ("instrumentation", js_obj(vec![
            ("resets_execution_counters", Bool(true)),
            ("disables_optimized_execution", Bool(true)),
            ("takes_one_resetting_sample", Bool(captured)),
            ("executes_selected_code", Bool(false)),
            ("cleanup", js_str("confirmed")),
            ("page_ownership", js_str("external")),
        ])),
        ("limitations", js_arr(limitations.iter().map(|item| js_str(item)).collect())),
    ]);
    Ok(browser_evidence(
        "observe_web_execution",
        runtime_parameters(map, &recorded, vec![("observation_ms", js_num(observation))]),
        result,
        "observed",
        "external-service",
        Null,
        limitations,
        url_subject(&page.url),
    ))
}

fn har_numbers(value: &Json, path: &str, out: &mut Vec<Json>) {
    match value {
        Num(text) => out.push(js_obj(vec![
            ("pointer", js_str(path)),
            ("producer_type", js_str("json-number")),
            ("literal", js_str(text)),
        ])),
        Obj(map) => {
            for (key, child) in map {
                let escaped = key.replace('~', "~0").replace('/', "~1");
                har_numbers(child, &format!("{path}/{escaped}"), out);
            }
        }
        Arr(items) => {
            for (index, child) in items.iter().enumerate() {
                har_numbers(child, &format!("{path}/{index}"), out);
            }
        }
        _ => {}
    }
}

fn pointer_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn scan_json_numbers(text: &str, max_depth: usize) -> std::result::Result<Vec<(String, String)>, String> {
    struct Scan<'a> { bytes: &'a [u8], index: usize, max_depth: usize }
    impl<'a> Scan<'a> {
        fn skip(&mut self) {
            while matches!(self.bytes.get(self.index), Some(b' ' | b'\n' | b'\r' | b'\t')) { self.index += 1; }
        }
        fn eat(&mut self, byte: u8) -> bool {
            self.skip();
            if self.bytes.get(self.index) == Some(&byte) { self.index += 1; true } else { false }
        }
        fn string(&mut self) -> std::result::Result<String, String> {
            self.skip();
            if self.bytes.get(self.index) != Some(&b'"') { return Err("HAR number scan expected a string".into()); }
            self.index += 1;
            let mut out = String::new();
            while let Some(byte) = self.bytes.get(self.index).copied() {
                self.index += 1;
                match byte {
                    b'"' => return Ok(out),
                    b'\\' => {
                        let next = self.bytes.get(self.index).copied().ok_or("HAR number scan ended in a string")?;
                        self.index += 1;
                        match next {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{0008}'),
                            b'f' => out.push('\u{000c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                if self.index + 4 > self.bytes.len() { return Err("HAR number scan has a short escape".into()); }
                                let hex = std::str::from_utf8(&self.bytes[self.index..self.index + 4]).map_err(|_| "HAR number scan has a bad escape".to_string())?;
                                let code = u32::from_str_radix(hex, 16).map_err(|_| "HAR number scan has a bad escape".to_string())?;
                                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                                self.index += 4;
                            }
                            _ => return Err("HAR number scan has a bad escape".into()),
                        }
                    }
                    byte => out.push(byte as char),
                }
            }
            Err("HAR number scan ended in a string".into())
        }
        fn number(&mut self) -> std::result::Result<String, String> {
            let start = self.index;
            if self.bytes.get(self.index) == Some(&b'-') { self.index += 1; }
            match self.bytes.get(self.index) {
                Some(b'0') => self.index += 1,
                Some(b'1'..=b'9') => while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; },
                _ => return Err("HAR number scan found an invalid number".into()),
            }
            if self.bytes.get(self.index) == Some(&b'.') {
                self.index += 1;
                let mark = self.index;
                while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; }
                if self.index == mark { return Err("HAR number scan found an invalid number".into()); }
            }
            if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
                self.index += 1;
                if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) { self.index += 1; }
                let mark = self.index;
                while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; }
                if self.index == mark { return Err("HAR number scan found an invalid number".into()); }
            }
            let literal = std::str::from_utf8(&self.bytes[start..self.index]).unwrap_or("").to_string();
            Ok(literal)
        }
        fn value(&mut self, pointer: &str, depth: usize, out: &mut Vec<(String, String)>) -> std::result::Result<(), String> {
            if depth > self.max_depth { return Err(format!("HAR exceeds max_nesting_depth ({} levels).", self.max_depth)); }
            self.skip();
            match self.bytes.get(self.index).copied() {
                Some(b'"') => { self.string()?; Ok(()) }
                Some(b'{') => {
                    self.index += 1;
                    if self.eat(b'}') { return Ok(()); }
                    loop {
                        let key = self.string()?;
                        if !self.eat(b':') { return Err("HAR number scan expected a colon".into()); }
                        let child = format!("{pointer}/{}", pointer_token(&key));
                        self.value(&child, depth + 1, out)?;
                        if self.eat(b'}') { break; }
                        if !self.eat(b',') { return Err("HAR number scan expected a comma".into()); }
                    }
                    Ok(())
                }
                Some(b'[') => {
                    self.index += 1;
                    if self.eat(b']') { return Ok(()); }
                    let mut index = 0usize;
                    loop {
                        let child = format!("{pointer}/{index}");
                        self.value(&child, depth + 1, out)?;
                        index += 1;
                        if self.eat(b']') { break; }
                        if !self.eat(b',') { return Err("HAR number scan expected a comma".into()); }
                    }
                    Ok(())
                }
                Some(b't') => self.literal(b"true"),
                Some(b'f') => self.literal(b"false"),
                Some(b'n') => self.literal(b"null"),
                Some(b'-' | b'0'..=b'9') => {
                    let literal = self.number()?;
                    out.push((pointer.to_string(), literal));
                    Ok(())
                }
                _ => Err("HAR number scan found a non-JSON value".into()),
            }
        }
        fn literal(&mut self, text: &[u8]) -> std::result::Result<(), String> {
            if self.bytes.get(self.index..self.index + text.len()) == Some(text) {
                self.index += text.len();
                Ok(())
            } else {
                Err("HAR number scan found a non-JSON value".into())
            }
        }
    }
    let mut scan = Scan { bytes: text.as_bytes(), index: 0, max_depth };
    let mut out = Vec::new();
    scan.value("", 0, &mut out)?;
    scan.skip();
    if scan.index != scan.bytes.len() { return Err("HAR number scan found trailing data".into()); }
    Ok(out)
}

fn literal_items(items: &[(String, String)]) -> Json {
    js_arr(items.iter().map(|(pointer, literal)| js_obj(vec![
        ("pointer", js_str(pointer)),
        ("producer_type", js_str("json-number")),
        ("literal", js_str(literal)),
    ])).collect())
}

fn har_credential_header(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "authorization" | "proxy-authorization" | "cookie" | "set-cookie")
}

fn text_contains_sensitive(text: &str, sensitive: &[String]) -> bool {
    sensitive.iter().any(|item| !item.is_empty() && text.contains(item))
}

fn declared_literals(values: &[String]) -> Vec<String> {
    let mut literals = Vec::new();
    for value in values {
        if !value.is_empty() && !literals.iter().any(|item: &String| item == value) {
            literals.push(value.clone());
        }
    }
    literals.sort_by_key(|item| std::cmp::Reverse(item.len()));
    literals
}

fn find_from(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() {
        return None;
    }
    let mut start = from;
    while start < haystack.len() && !haystack.is_char_boundary(start) {
        start += 1;
    }
    haystack[start..].find(needle).map(|offset| start + offset)
}

/// Replace declared literals the way explicitSensitiveValues.redactExplicitText does.
fn redact_explicit_text(value: &str, sensitive: &[String]) -> String {
    let literals = declared_literals(sensitive);
    if literals.is_empty() {
        return value.to_string();
    }
    let replacement = ["[REDACTED]", "\u{2026}", ""]
        .into_iter()
        .find(|candidate| literals.iter().all(|literal| !candidate.contains(literal.as_str())))
        .unwrap_or("");
    let mut next: Vec<Option<usize>> = literals.iter().map(|literal| value.find(literal.as_str())).collect();
    let mut spans = Vec::new();
    let mut pending: Option<(usize, usize)> = None;
    loop {
        let mut selected: Option<usize> = None;
        for index in 0..literals.len() {
            if let Some(at) = next[index] {
                let earlier = selected.is_none_or(|current| at < next[current].unwrap_or(usize::MAX));
                if earlier {
                    selected = Some(index);
                }
            }
        }
        let Some(selected) = selected else { break };
        let start = next[selected].unwrap_or(0);
        let end = start + literals[selected].len();
        let step = value[start..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
        next[selected] = find_from(value, &literals[selected], start + step);
        match pending {
            Some((pending_start, pending_end)) if start < pending_end => {
                pending = Some((pending_start, pending_end.max(end)));
            }
            Some(span) => {
                spans.push(span);
                pending = Some((start, end));
            }
            None => pending = Some((start, end)),
        }
    }
    if let Some(span) = pending {
        spans.push(span);
    }
    let mut result = String::new();
    let mut cursor = 0;
    for (start, end) in spans {
        result.push_str(&value[cursor..start]);
        result.push_str(replacement);
        cursor = end;
    }
    result.push_str(&value[cursor..]);
    if literals.iter().any(|literal| result.contains(literal.as_str())) {
        String::new()
    } else {
        result
    }
}

fn redact_json_limitations(record: &mut Json, sensitive: &[String]) {
    if sensitive.is_empty() {
        return;
    }
    if let Obj(fields) = record {
        if let Some(Arr(items)) = fields.get_mut("limitations") {
            for item in items.iter_mut() {
                if let Str(text) = item {
                    *text = redact_explicit_text(text, sensitive);
                }
            }
        }
    }
}

fn sensitive_byte_hit(bytes: &[u8], sensitive: &[String]) -> bool {
    sensitive.iter().any(|literal| !literal.is_empty() && literal.len() <= bytes.len() && bytes.windows(literal.len()).any(|window| window == literal.as_bytes()))
}

fn har_base64_hidden(stored: &str, decoded: &[u8], sensitive: &[String]) -> bool {
    if sensitive.is_empty() {
        return false;
    }
    let canonical = base64_encode(decoded);
    let digest = sha256_hex(decoded);
    let length = decoded.len().to_string();
    text_contains_sensitive(stored, sensitive)
        || text_contains_sensitive(&canonical, sensitive)
        || text_contains_sensitive(&digest, sensitive)
        || text_contains_sensitive(&length, sensitive)
        || sensitive_byte_hit(decoded, sensitive)
}

fn redact_decoded_record(entry: &Json, sensitive: &[String]) -> std::result::Result<(Json, Vec<Json>, Vec<Json>), String> {
    let mut redactions = Vec::new();
    let mut binary_fields = Vec::new();
    let mut changed = false;
    let mut reported = entry.clone();
    if let Obj(fields) = &mut reported {
        if let Some(Obj(request)) = fields.get_mut("request") {
            if let Some(Str(url)) = request.get_mut("url") {
                if url.contains("://") && url.split("://").nth(1).is_some_and(|rest| rest.split(['/', '?', '#']).next().is_some_and(|host| host.contains('@'))) {
                    *url = strip_userinfo(url);
                    changed = true;
                    redactions.push(js_obj(vec![("pointer", js_str("/request/url")), ("reason", js_str("transport-credential"))]));
                }
                if text_contains_sensitive(url, sensitive) {
                    for item in sensitive {
                        *url = url.replace(item, "[redacted]");
                    }
                    changed = true;
                    redactions.push(js_obj(vec![("pointer", js_str("/request/url")), ("reason", js_str("explicit-sensitive-value"))]));
                }
            }
            if let Some(Arr(headers)) = request.get_mut("headers") {
                for header in headers.iter_mut() {
                    let name = header.get("name").and_then(|item| item.text()).unwrap_or("").to_string();
                    if har_credential_header(&name) {
                        if let Obj(map) = header {
                            map.insert("value".into(), js_str(""));
                        }
                        changed = true;
                        redactions.push(js_obj(vec![("pointer", js_str("/request/headers")), ("reason", js_str("credential-header"))]));
                    } else if let Obj(map) = header {
                        if let Some(Str(value)) = map.get("value").cloned() {
                            if text_contains_sensitive(&value, sensitive) || text_contains_sensitive(&name, sensitive) {
                                map.insert("value".into(), js_str("[redacted]"));
                                changed = true;
                                redactions.push(js_obj(vec![("pointer", js_str("/request/headers")), ("reason", js_str("explicit-sensitive-value"))]));
                            }
                        }
                    }
                }
            }
        }
        if let Some(Obj(response)) = fields.get_mut("response") {
            let encoding = response.get("content").and_then(|item| item.get("encoding").ok()).and_then(|item| item.text().ok()).unwrap_or("").to_string();
            if encoding == "base64" {
                if let Some(Obj(content)) = response.get_mut("content") {
                    if let Some(Str(text)) = content.get("text").cloned() {
                        let decoded = base64_decode(&text).map_err(|_| {
                            "HAR content declares base64 but its text is not valid canonical base64 (ASCII whitespace is allowed).".to_string()
                        })?;
                        let hidden = har_base64_hidden(&text, &decoded, sensitive);
                        binary_fields.push(js_obj(vec![
                            ("pointer", js_str("/response/content/text")),
                            ("representation", js_str("har-base64-content")),
                            ("state", js_str(if hidden { "redacted" } else { "retained" })),
                            ("content_base64", if hidden { Null } else { js_str(&text) }),
                            ("bytes", if hidden { Null } else { js_num(decoded.len() as u64) }),
                            ("sha256", if hidden { Null } else { js_str(&sha256_hex(&decoded)) }),
                        ]));
                        if hidden {
                            content.insert("text".into(), Null);
                            redactions.push(js_obj(vec![("pointer", js_str("/response/content/text")), ("reason", js_str("explicit-sensitive-value"))]));
                        }
                        changed = true;
                    }
                }
            }
        }
    }
    if changed { Ok((reported, redactions, binary_fields)) } else { Ok((entry.clone(), Vec::new(), Vec::new())) }
}

fn project_decoded_capture(id: &str, name: &str, version: &str, records: &[Json], sensitive: &[String]) -> std::result::Result<Json, String> {
    let mut projected = Vec::new();
    for (ordinal, record) in records.iter().enumerate() {
        let (reported, redactions, binary_fields) = redact_decoded_record(record, sensitive)?;
        projected.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("location", js_obj(vec![("kind", js_str("ordinal")), ("pointer", js_str(&format!("/{ordinal}")))])),
            ("reported", reported),
            ("binary_fields", js_arr(binary_fields)),
            ("numeric_literals", js_arr(Vec::new())),
            ("redactions", js_arr(redactions)),
            ("limitations", js_arr(vec![js_str("Decoded from the local capture. Recorded URLs are never fetched.")])),
        ]));
    }
    Ok(js_obj(vec![
        ("decoder", js_obj(vec![
            ("id", js_str(id)),
            ("name", js_str(name)),
            ("version", js_str(version)),
        ])),
        ("container", js_obj(vec![
            ("reported", Null),
            ("numeric_literals", js_arr(Vec::new())),
            ("redactions", js_arr(Vec::new())),
            ("records_pointer", js_str("/")),
        ])),
        ("total_records", js_num(projected.len() as u64)),
        ("records", js_arr(projected)),
    ]))
}

fn apply_protobuf_with_input_limit(records: &mut [Json], schema: &Json, capture: &[u8], max_input_bytes: u64, budget: &CaptureBudget) -> std::result::Result<(), String> {
    ensure_budget(budget)?;
    let map = as_map(schema)?;
    let framing = opt_text(map, "framing")?.unwrap_or("auto");
    let pointers = string_list(map, "body_pointers")?;
    let descriptor = map.get("schema").ok_or("protobuf.schema is required when protobuf is set")?;
    let descriptor_map = as_map(descriptor)?;
    let descriptor_path = text_field(descriptor_map, "descriptor_set_path")?;
    let message_type = text_field(descriptor_map, "message_type")?;
    let descriptor_bytes = read_limited(descriptor_path, max_input_bytes).map_err(|error| format!("protobuf: {error}"))?;
    let depth_limit = budget.max_depth.min(MAX_DESCRIPTOR_DEPTH);
    let fields = descriptor_fields(&descriptor_bytes, message_type, depth_limit)?;
    if pointers.is_empty() {
        for (ordinal, record) in records.iter_mut().enumerate() {
            ensure_budget(budget)?;
            let decoded = if let Some(bytes) = har_base64_body(capture, ordinal, budget.max_depth) {
                let mime = har_response_mime(capture, ordinal, budget.max_depth);
                vec![protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, "/response/content/text", mime.as_deref())?]
            } else if let Some(body) = record.get("body").and_then(|item| item.text()).ok().map(|text| text.to_string()) {
                let bytes = protobuf_text_bytes(framing, &body);
                let mut decoded = protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, "", None)?;
                attach_text_messages(&mut decoded, framing, &body, &fields);
                vec![decoded]
            } else {
                continue;
            };
            if let Obj(object) = record {
                object.insert("protobuf".into(), js_arr(decoded));
            }
        }
        return Ok(());
    }
    let text = std::str::from_utf8(capture).map_err(|_| "protobuf body_pointers need a JSON capture".to_string())?;
    let root = parse_json_depth(text, budget.max_depth).map_err(|error| format!("protobuf: {error}"))?;
    for pointer in &pointers {
        ensure_budget(budget)?;
        let node = resolve_json_pointer(&root, pointer)?;
        let body = node.text().map_err(|_| format!("protobuf body pointer {pointer} is not text"))?;
        let ordinal = pointer_ordinal(pointer).ok_or_else(|| format!("protobuf body pointer {pointer} does not identify a record"))?;
        let decoded = if let Some(bytes) = har_base64_body(capture, ordinal, budget.max_depth) {
            let mime = har_response_mime(capture, ordinal, budget.max_depth);
            protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, pointer, mime.as_deref())?
        } else {
            let bytes = protobuf_text_bytes(framing, body);
            let mut decoded = protobuf_decoding_object(framing, &bytes, &fields, descriptor_path, message_type, &descriptor_bytes, pointer, None)?;
            attach_text_messages(&mut decoded, framing, body, &fields);
            decoded
        };
        let record = records.iter_mut().find(|record| record.get("ordinal").ok().and_then(json_i64) == Some(ordinal as i64))
            .ok_or_else(|| format!("protobuf body pointer {pointer} does not match a decoded record"))?;
        if let Obj(object) = record {
            object.insert("protobuf".into(), js_arr(vec![decoded]));
        }
    }
    Ok(())
}

fn apply_protobuf_to_capture(payload: &mut Json, schema: &Json, capture: &[u8], max_input_bytes: u64, budget: &CaptureBudget) -> std::result::Result<(), String> {
    let Obj(root) = payload else { return Ok(()) };
    let Some(Arr(records)) = root.get_mut("records") else { return Ok(()) };
    let mut flat = Vec::new();
    for record in records.iter() {
        let body = record.get("reported").ok().and_then(|item| item.get("body").ok()).and_then(|item| item.text().ok())
            .or_else(|| record.get("reported").ok().and_then(|item| item.get("response").ok()).and_then(|item| item.get("content").ok()).and_then(|item| item.get("text").ok()).and_then(|item| item.text().ok()))
            .unwrap_or("")
            .to_string();
        let ordinal = record.get("ordinal").ok().and_then(json_i64).unwrap_or(0);
        flat.push(js_obj(vec![("ordinal", js_i64(ordinal)), ("body", if body.is_empty() { Null } else { js_str(&body) })]));
    }
    apply_protobuf_with_input_limit(&mut flat, schema, capture, max_input_bytes, budget)?;
    for (record, decoded) in records.iter_mut().zip(flat.iter()) {
        if let Some(protobuf) = decoded.get("protobuf").ok() {
            if let Obj(fields) = record {
                fields.insert("protobuf".into(), protobuf.clone());
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
enum Ordered {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Ordered>),
    Obj(Vec<(String, Ordered)>),
}

struct HarProjection {
    reported: Json,
    redactions: Vec<Json>,
    binary_fields: Vec<Json>,
    dropped: Vec<String>,
}

fn har_redaction(pointer: &str, reason: &str, scope: Option<&str>) -> Json {
    let mut fields = vec![
        ("pointer", js_str(pointer)),
        ("reason", js_str(reason)),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", js_str(scope)));
    }
    js_obj(fields)
}

fn pointer_dropped(pointer: &str, dropped: &[String]) -> bool {
    dropped.iter().any(|prefix| pointer == prefix || pointer.starts_with(&format!("{prefix}/")))
}

fn har_format_refusal(pointer: &str, message: &str, path: &str, digest: &str, bytes: u64) -> String {
    let remediation = "Read the declared input schema or CLI usage for inspect_web_network_capture; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
    js_obj(vec![
        ("error", js_obj(vec![
            ("code", js_str("invalid_request")),
            ("category", js_str("invalid_input")),
            ("message", js_str("Analysis input is invalid. Check the arguments and try again.")),
            ("retryable", Bool(false)),
            ("remediation", js_obj(vec![("action", js_str(remediation))])),
            ("recovery", js_obj(vec![
                ("kind", js_str("inspect_input_contract")),
                ("operation", js_str("inspect_web_network_capture")),
            ])),
            ("details", js_obj(vec![
                ("operation", js_str("inspect_web_network_capture")),
                ("issues", js_arr(vec![js_obj(vec![
                    ("path", js_arr(vec![js_str("capture_path"), js_str(pointer)])),
                    ("reason", js_str("invalid_format")),
                    ("message", js_str(message)),
                ])])),
                ("partial_observation", js_obj(vec![
                    ("kind", js_str("file-snapshot-hash")),
                    ("path", js_str(path)),
                    ("sha256", js_str(digest)),
                    ("bytes", js_num(bytes)),
                ])),
            ])),
        ])),
    ]).string()
}

fn har_required_miss(map: &BTreeMap<String, Json>, pointer: &str, required: &[&str]) -> Option<(String, String)> {
    for key in required {
        if !map.contains_key(*key) {
            return Some((pointer.to_string(), format!("HAR schema validation failed: required (must have required property '{key}').")));
        }
    }
    None
}

fn har_schema_kind(value: &Json, pointer: &str, kind: &str) -> Option<(String, String)> {
    let Obj(map) = value else { return None };
    let required: &[&str] = match kind {
        "har" => &["log"],
        "log" => &["version", "creator", "entries"],
        "creator" | "browser" => &["name", "version"],
        "page" => &["startedDateTime", "id", "title", "pageTimings"],
        "entry" => &["startedDateTime", "time", "request", "response", "cache", "timings"],
        "request" => &["method", "url", "httpVersion", "cookies", "headers", "queryString", "headersSize", "bodySize"],
        "response" => &["status", "statusText", "httpVersion", "cookies", "headers", "content", "redirectURL", "headersSize", "bodySize"],
        "content" => &["size", "mimeType"],
        "cookie" | "header" | "query" => &["name", "value"],
        "postData" => &["mimeType"],
        "timings" => &["send", "wait", "receive"],
        "before" => &["lastAccess", "eTag", "hitCount"],
        _ => &[],
    };
    if let Some(found) = har_required_miss(map, pointer, required) {
        return Some(found);
    }
    let children: &[(&str, &str, bool)] = match kind {
        "har" => &[("log", "log", false)],
        "log" => &[("creator", "creator", false), ("browser", "browser", false), ("pages", "page", true), ("entries", "entry", true)],
        "page" => &[("pageTimings", "pageTimings", false)],
        "entry" => &[("request", "request", false), ("response", "response", false), ("cache", "cache", false), ("timings", "timings", false)],
        "request" => &[("cookies", "cookie", true), ("headers", "header", true), ("queryString", "query", true), ("postData", "postData", false)],
        "response" => &[("cookies", "cookie", true), ("headers", "header", true), ("content", "content", false)],
        "cache" => &[("beforeRequest", "before", false), ("afterRequest", "before", false)],
        _ => &[],
    };
    for (key, child_kind, array) in children {
        let Some(child) = map.get(*key) else { continue };
        if matches!(child, Null) {
            continue;
        }
        let child_pointer = if pointer.is_empty() { format!("/{key}") } else { format!("{pointer}/{key}") };
        if *array {
            let Arr(items) = child else { continue };
            for (index, item) in items.iter().enumerate() {
                if let Some(found) = har_schema_kind(item, &format!("{child_pointer}/{index}"), child_kind) {
                    return Some(found);
                }
            }
        } else if let Some(found) = har_schema_kind(child, &child_pointer, child_kind) {
            return Some(found);
        }
    }
    None
}

fn parse_ordered_json(text: &str, max_depth: usize) -> std::result::Result<Ordered, String> {
    struct Cursor<'a> { bytes: &'a [u8], index: usize, max_depth: usize }
    impl<'a> Cursor<'a> {
        fn skip(&mut self) {
            while matches!(self.bytes.get(self.index), Some(b' ' | b'\n' | b'\r' | b'\t')) { self.index += 1; }
        }
        fn eat(&mut self, byte: u8) -> bool {
            self.skip();
            if self.bytes.get(self.index) == Some(&byte) { self.index += 1; true } else { false }
        }
        fn hex(&mut self) -> std::result::Result<u32, String> {
            if self.index + 4 > self.bytes.len() { return Err("Short unicode escape".into()); }
            let text = std::str::from_utf8(&self.bytes[self.index..self.index + 4]).map_err(|_| "Invalid unicode".to_string())?;
            self.index += 4;
            u32::from_str_radix(text, 16).map_err(|_| "Invalid unicode escape".to_string())
        }
        fn string(&mut self) -> std::result::Result<String, String> {
            if !self.eat(b'"') { return Err("Expected quoted text".into()); }
            let mut out = Vec::new();
            loop {
                let byte = *self.bytes.get(self.index).ok_or("Unterminated text")?;
                self.index += 1;
                match byte {
                    b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".to_string()),
                    b'\\' => {
                        let escaped = *self.bytes.get(self.index).ok_or("Missing escape")?;
                        self.index += 1;
                        match escaped {
                            b'"' | b'\\' | b'/' => out.push(escaped),
                            b'b' => out.push(8),
                            b'f' => out.push(12),
                            b'n' => out.push(10),
                            b'r' => out.push(13),
                            b't' => out.push(9),
                            b'u' => {
                                let mut scalar = self.hex()?;
                                if (0xD800..=0xDBFF).contains(&scalar) {
                                    if self.bytes.get(self.index..self.index + 2) != Some(b"\\u") { return Err("Missing surrogate".into()); }
                                    self.index += 2;
                                    let low = self.hex()?;
                                    if !(0xDC00..=0xDFFF).contains(&low) { return Err("Invalid surrogate".into()); }
                                    scalar = 0x10000 + ((scalar - 0xD800) << 10) + (low - 0xDC00);
                                }
                                let ch = char::from_u32(scalar).ok_or("Invalid unicode scalar")?;
                                let mut buf = [0u8; 4];
                                out.extend(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            _ => return Err("Invalid escape".into()),
                        }
                    }
                    0..=31 => return Err("Unescaped control character".into()),
                    _ => out.push(byte),
                }
            }
        }
        fn value(&mut self, depth: usize) -> std::result::Result<Ordered, String> {
            if depth > self.max_depth { return Err("JSON nesting limit exceeded".into()); }
            self.skip();
            match self.bytes.get(self.index).copied() {
                Some(b'"') => Ok(Ordered::Str(self.string()?)),
                Some(b'{') => {
                    self.index += 1;
                    let mut fields = Vec::new();
                    if self.eat(b'}') { return Ok(Ordered::Obj(fields)); }
                    loop {
                        let key = self.string()?;
                        if !self.eat(b':') { return Err("Missing colon".into()); }
                        let child = self.value(depth + 1)?;
                        if fields.iter().any(|(name, _)| name == &key) { return Err("Duplicate JSON field".into()); }
                        fields.push((key, child));
                        if self.eat(b'}') { break; }
                        if !self.eat(b',') { return Err("Missing comma".into()); }
                    }
                    Ok(Ordered::Obj(fields))
                }
                Some(b'[') => {
                    self.index += 1;
                    let mut items = Vec::new();
                    if self.eat(b']') { return Ok(Ordered::Arr(items)); }
                    loop {
                        items.push(self.value(depth + 1)?);
                        if self.eat(b']') { break; }
                        if !self.eat(b',') { return Err("Missing comma".into()); }
                    }
                    Ok(Ordered::Arr(items))
                }
                Some(b't') => self.literal(b"true", Ordered::Bool(true)),
                Some(b'f') => self.literal(b"false", Ordered::Bool(false)),
                Some(b'n') => self.literal(b"null", Ordered::Null),
                Some(b'-' | b'0'..=b'9') => {
                    let start = self.index;
                    if self.bytes[self.index] == b'-' { self.index += 1; }
                    match self.bytes.get(self.index) {
                        Some(b'0') => self.index += 1,
                        Some(b'1'..=b'9') => while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; },
                        _ => return Err("Invalid number".into()),
                    }
                    if self.bytes.get(self.index) == Some(&b'.') {
                        self.index += 1;
                        let mark = self.index;
                        while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; }
                        if self.index == mark { return Err("Missing fraction".into()); }
                    }
                    if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
                        self.index += 1;
                        if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) { self.index += 1; }
                        let mark = self.index;
                        while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) { self.index += 1; }
                        if self.index == mark { return Err("Missing exponent".into()); }
                    }
                    let digits = std::str::from_utf8(&self.bytes[start..self.index]).map_err(|_| "Invalid number".to_string())?;
                    Ok(Ordered::Num(digits.to_string()))
                }
                _ => Err("Invalid JSON value".into()),
            }
        }
        fn literal(&mut self, text: &[u8], value: Ordered) -> std::result::Result<Ordered, String> {
            if self.bytes.get(self.index..self.index + text.len()) == Some(text) {
                self.index += text.len();
                Ok(value)
            } else {
                Err("Invalid literal".into())
            }
        }
    }
    let mut cursor = Cursor { bytes: text.as_bytes(), index: 0, max_depth: max_depth.max(1) };
    let value = cursor.value(0)?;
    cursor.skip();
    if cursor.index != cursor.bytes.len() { return Err("Trailing JSON data".into()); }
    Ok(value)
}

fn ordered_field<'a>(value: &'a Ordered, key: &str) -> Option<&'a Ordered> {
    let Ordered::Obj(fields) = value else { return None };
    fields.iter().find(|(name, _)| name == key).map(|(_, child)| child)
}

fn ordered_log_entries(value: &Ordered) -> std::result::Result<Vec<&Ordered>, String> {
    let log = ordered_field(value, "log").ok_or("HAR must contain log.entries.")?;
    let entries = ordered_field(log, "entries").ok_or("HAR must contain log.entries.")?;
    let Ordered::Arr(items) = entries else { return Err("HAR must contain log.entries.".into()); };
    Ok(items.iter().collect())
}

fn null_ordered_entries(value: &mut Ordered) {
    let Ordered::Obj(root) = value else { return };
    for (key, child) in root.iter_mut() {
        if key == "log" {
            if let Ordered::Obj(fields) = child {
                for (name, entry) in fields.iter_mut() {
                    if name == "entries" { *entry = Ordered::Null; }
                }
            }
        }
    }
}

fn indexed_value_pointer(pointer: &str, section: &str, collection: &str) -> bool {
    let prefix = format!("/{section}/{collection}/");
    let Some(rest) = pointer.strip_prefix(&prefix) else { return false };
    let Some((index, tail)) = rest.split_once('/') else { return false };
    !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()) && tail == "value"
}

fn ordered_name(parent: Option<&Ordered>) -> Option<&str> {
    parent.and_then(|value| ordered_field(value, "name")).and_then(|value| match value { Ordered::Str(text) => Some(text.as_str()), _ => None })
}

fn har_credential_pointer(pointer: &str, parent: Option<&Ordered>) -> bool {
    if indexed_value_pointer(pointer, "request", "cookies") || indexed_value_pointer(pointer, "response", "cookies") {
        return true;
    }
    if indexed_value_pointer(pointer, "request", "headers") || indexed_value_pointer(pointer, "response", "headers") {
        return ordered_name(parent).is_some_and(har_credential_header);
    }
    false
}

fn har_transport_pointer(pointer: &str, parent: Option<&Ordered>) -> bool {
    if pointer == "/request/url" || pointer == "/response/redirectURL" {
        return true;
    }
    if indexed_value_pointer(pointer, "request", "headers") || indexed_value_pointer(pointer, "response", "headers") {
        return ordered_name(parent).is_some_and(|name| matches!(name.to_ascii_lowercase().as_str(), "referer" | "origin" | "location"));
    }
    false
}

struct HarState<'a> {
    sensitive: &'a [String],
    redactions: Vec<Json>,
    binary_fields: Vec<Json>,
    dropped: Vec<String>,
    scope_entry: bool,
    max_depth: usize,
}

fn consume_har_text(state: &mut HarState, value: &str, pointer: &str, transport: bool) -> Option<String> {
    let mut result = value.to_string();
    if transport {
        let stripped = strip_userinfo(value);
        if stripped != value {
            result = stripped;
            state.redactions.push(har_redaction(pointer, "transport-credential", None));
        }
    }
    if text_contains_sensitive(value, state.sensitive) || text_contains_sensitive(&result, state.sensitive) {
        state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", None));
        return None;
    }
    Some(result)
}

fn canonical_har_base64(text: &str) -> std::result::Result<Vec<u8>, String> {
    let compact: String = text.chars().filter(|ch| !matches!(ch, ' ' | '\t' | '\n' | '\r')).collect();
    let decoded = base64_decode(&compact)?;
    if base64_encode(&decoded) != compact {
        return Err("noncanonical".into());
    }
    Ok(decoded)
}

fn project_ordered_at(value: &Ordered, pointer: &str, depth: usize, parent: Option<&Ordered>, state: &mut HarState) -> std::result::Result<Json, String> {
    if depth > state.max_depth {
        return Err(format!("HAR exceeds max_nesting_depth ({} levels).", state.max_depth));
    }
    if state.scope_entry && parent.is_some() && har_credential_pointer(pointer, parent) {
        state.redactions.push(har_redaction(pointer, "transport-credential", None));
        return Ok(Null);
    }
    match value {
        Ordered::Null => Ok(Null),
        Ordered::Bool(item) => Ok(Bool(*item)),
        Ordered::Num(literal) => {
            let kept = consume_har_text(state, literal, pointer, false);
            if kept.is_none() {
                state.dropped.push(pointer.to_string());
                return Ok(Null);
            }
            Ok(Num(literal.clone()))
        }
        Ordered::Str(text) => {
            if state.scope_entry && pointer == "/response/content/text" && ordered_field(parent.unwrap_or(&Ordered::Null), "encoding").and_then(|item| match item { Ordered::Str(value) => Some(value.as_str()), _ => None }) == Some("base64") {
                let decoded = canonical_har_base64(text).map_err(|_| "HAR content declares base64 but its text is not valid canonical base64 (ASCII whitespace is allowed).".to_string())?;
                let hidden = har_base64_hidden(text, &decoded, state.sensitive);
                let canonical = base64_encode(&decoded);
                let digest = sha256_hex(&decoded);
                state.binary_fields.push(js_obj(vec![
                    ("pointer", js_str(pointer)),
                    ("representation", js_str("har-base64-content")),
                    ("state", js_str(if hidden { "redacted" } else { "retained" })),
                    ("content_base64", if hidden { Null } else { js_str(&canonical) }),
                    ("bytes", if hidden { Null } else { js_num(decoded.len() as u64) }),
                    ("sha256", if hidden { Null } else { js_str(&digest) }),
                ]));
                if hidden {
                    state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", None));
                    return Ok(Null);
                }
            }
            match consume_har_text(state, text, pointer, state.scope_entry && har_transport_pointer(pointer, parent)) {
                Some(result) => Ok(js_str(&result)),
                None => Ok(Null),
            }
        }
        Ordered::Arr(items) => {
            let mut out = Vec::new();
            for (index, child) in items.iter().enumerate() {
                out.push(project_ordered_at(child, &format!("{pointer}/{index}"), depth + 1, None, state)?);
            }
            Ok(js_arr(out))
        }
        Ordered::Obj(fields) => {
            let mut out = Vec::new();
            for (key, child) in fields {
                let child_pointer = format!("{pointer}/{}", pointer_token(key));
                if text_contains_sensitive(key, state.sensitive) {
                    let before_redactions = state.redactions.len();
                    let before_binary = state.binary_fields.len();
                    let before_dropped = state.dropped.len();
                    let _ = project_ordered_at(child, &child_pointer, depth + 1, Some(value), state)?;
                    state.redactions.truncate(before_redactions);
                    state.binary_fields.truncate(before_binary);
                    state.dropped.truncate(before_dropped);
                    state.dropped.push(child_pointer);
                    state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", Some("property-name")));
                    continue;
                }
                out.push((key.clone(), project_ordered_at(child, &child_pointer, depth + 1, Some(value), state)?));
            }
            Ok(Obj(out.into_iter().collect()))
        }
    }
}

fn project_ordered(value: &Ordered, sensitive: &[String], scope_entry: bool, max_depth: usize) -> std::result::Result<HarProjection, String> {
    let mut state = HarState { sensitive, redactions: Vec::new(), binary_fields: Vec::new(), dropped: Vec::new(), scope_entry, max_depth };
    let reported = project_ordered_at(value, "", 0, None, &mut state)?;
    Ok(HarProjection { reported, redactions: state.redactions, binary_fields: state.binary_fields, dropped: state.dropped })
}

fn project_har_capture(bytes: &[u8], budget: &CaptureBudget, sensitive: &[String], path: &str) -> std::result::Result<Json, String> {
    ensure_budget(budget)?;
    let text = std::str::from_utf8(bytes).map_err(|_| "HAR capture is not UTF-8".to_string())?;
    let value = parse_json_depth(text, budget.max_depth).map_err(|error| format!("decode: {error}"))?;
    let _entries = value.get("log").and_then(|item| item.get("entries")).and_then(|item| item.array()).map_err(|_| "HAR must contain log.entries.".to_string())?;
    let version = value.get("log").and_then(|item| item.get("version")).and_then(|item| item.text()).unwrap_or("");
    if version != "1.2" {
        return Err("Only the pinned HAR 1.2 schema profile is supported.".into());
    }
    if let Some((pointer, message)) = har_schema_kind(&value, "", "har") {
        return Err(har_format_refusal(&pointer, &message, path, &sha256_hex(bytes), bytes.len() as u64));
    }
    let ordered = parse_ordered_json(text, budget.max_depth).map_err(|error| format!("decode: {error}"))?;
    let numbers = scan_json_numbers(text, budget.max_depth)?;
    let mut walked_numbers = Vec::new();
    har_numbers(&value, "", &mut walked_numbers);
    let scanned_pointers: BTreeSet<String> = numbers.iter().map(|(pointer, _)| pointer.clone()).collect();
    let walked_pointers: BTreeSet<String> = walked_numbers.iter().filter_map(|item| item.get("pointer").and_then(|value| value.text()).ok().map(|text| text.to_string())).collect();
    let number_disagreement = scanned_pointers != walked_pointers;
    let records_excluded = ["log", "entries"].iter().any(|key| text_contains_sensitive(key, sensitive));
    let mut container_source = ordered.clone();
    null_ordered_entries(&mut container_source);
    let container_projected = project_ordered(&container_source, sensitive, false, budget.max_depth)?;
    let container_numbers: Vec<_> = numbers.iter().filter(|(pointer, _)| !pointer.starts_with("/log/entries/") && !pointer_dropped(pointer, &container_projected.dropped)).cloned().collect();
    let entry_values = ordered_log_entries(&ordered)?;
    let mut records = Vec::new();
    for (ordinal, entry) in entry_values.iter().enumerate() {
        ensure_budget(budget)?;
        let prefix = format!("/log/entries/{ordinal}");
        let projected = project_ordered(entry, sensitive, true, budget.max_depth)?;
        let entry_numbers: Vec<_> = numbers.iter().filter_map(|(pointer, literal)| {
            pointer.strip_prefix(&prefix).map(|rest| (rest.to_string(), literal.clone()))
        }).filter(|(pointer, _)| !pointer_dropped(pointer, &projected.dropped)).collect();
        let (reported, redactions, binary_fields, location, limitations) = if records_excluded {
            (Null, vec![har_redaction("", "explicit-sensitive-value", None)], Vec::new(), js_obj(vec![("kind", js_str("unknown")), ("reason", js_str("explicit-sensitive-value"))]), vec![js_str(HAR_RECORD_LIMIT), js_str("This record's payload and sidecars are excluded because its structural ancestor property was explicitly marked sensitive.")])
        } else {
            (projected.reported, projected.redactions, projected.binary_fields, js_obj(vec![("kind", js_str("json-pointer")), ("pointer", js_str(&prefix))]), vec![js_str(HAR_RECORD_LIMIT)])
        };
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("location", location),
            ("reported", reported),
            ("binary_fields", js_arr(binary_fields)),
            ("numeric_literals", literal_items(&entry_numbers)),
            ("redactions", js_arr(redactions)),
            ("limitations", js_arr(limitations)),
        ]));
    }
    let records_pointer = if records_excluded { Null } else { js_str("/log/entries") };
    let mut projected = vec![
        ("decoder", js_obj(vec![
            ("id", js_str("har-schema/lossless-json")),
            ("name", js_str("REA HAR capture adapter")),
            ("version", js_str("har-schema@2.0.0;har-schema-corrections@1;jsonc-parser@3.3.1;lossless-json@4.3.1")),
        ])),
        ("container", js_obj(vec![
            ("reported", container_projected.reported),
            ("numeric_literals", literal_items(&container_numbers)),
            ("redactions", js_arr(container_projected.redactions)),
            ("records_pointer", records_pointer),
        ])),
        ("total_records", js_num(records.len() as u64)),
        ("records", js_arr(records)),
    ];
    if number_disagreement {
        projected.push(("numeric_literal_disagreement", js_obj(vec![
            ("scanned", js_num(scanned_pointers.len() as u64)),
            ("walked", js_num(walked_pointers.len() as u64)),
        ])));
    }
    Ok(js_obj(projected))
}

const SAZ_BROKEN: &str = "SAZ archive or session data is malformed or fails ZIP integrity validation.";
const SAZ_DUP: &str = "SAZ contains duplicate archive member names.";
const SAZ_ENCRYPTED: &str = "Encrypted SAZ archives are unsupported; export an unencrypted copy from Fiddler Everywhere.";
const SAZ_LINK: &str = "SAZ archive links are unsupported.";
const SAZ_SIZE: &str = "SAZ member size is invalid.";
const SAZ_RAW: &str = "SAZ contains an unrecognized raw session member.";
const SAZ_NONE: &str = "Archive contains no SAZ session members.";
const SAZ_HTTP_SEP: &str = "SAZ HTTP message has no header/body separator.";
const SAZ_HTTP_START: &str = "SAZ HTTP start line is malformed.";
const SAZ_HTTP_HEADER: &str = "SAZ HTTP header is malformed.";
const SAZ_HTTP_CONT: &str = "SAZ HTTP header continuation has no field.";
const SAZ_HTTP_NAME: &str = "SAZ HTTP header name is malformed.";
const SAZ_EXCEEDS: &str = "SAZ member exceeds its declared size.";
const SAZ_MISMATCH: &str = "SAZ member does not match its declared size.";
const SAZ_XML: &str = "SAZ metadata is not well-formed XML.";
const SAZ_DTD: &str = "SAZ metadata DTDs are unsupported.";
const SAZ_SESSION_XML: &str = "SAZ metadata must have a Session document element.";
const SAZ_XML_TEXT: &str = "SAZ metadata must use UTF-8 or BOM-marked UTF-16.";

fn saz_broken() -> String {
    SAZ_BROKEN.to_string()
}

fn saz_u16(bytes: &[u8], at: usize) -> std::result::Result<u16, String> {
    if at.checked_add(2).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err(saz_broken());
    }
    Ok(u16::from_le_bytes([bytes[at], bytes[at + 1]]))
}

fn saz_u32(bytes: &[u8], at: usize) -> std::result::Result<u32, String> {
    if at.checked_add(4).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err(saz_broken());
    }
    Ok(u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]))
}

fn saz_u64(bytes: &[u8], at: usize) -> std::result::Result<u64, String> {
    if at.checked_add(8).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err(saz_broken());
    }
    Ok(u64::from_le_bytes([
        bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3],
        bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7],
    ]))
}

fn saz_logical_path(source: &str) -> String {
    let mut rest = source;
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    rest.to_string()
}

fn saz_cp437(byte: u8) -> char {
    const HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{00A0}";
    if byte < 0x80 {
        char::from(byte)
    } else {
        HIGH.chars().nth((byte - 0x80) as usize).unwrap_or('\u{FFFD}')
    }
}

fn saz_hex(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn saz_zip_name(raw: &[u8], utf8: bool) -> std::result::Result<String, String> {
    if utf8 || raw.iter().all(|byte| *byte < 0x80) {
        String::from_utf8(raw.to_vec()).map_err(|_| saz_broken())
    } else {
        Ok(raw.iter().copied().map(saz_cp437).collect())
    }
}

fn saz_name_limitations(raw: &[u8], utf8: bool) -> Vec<String> {
    if utf8 || raw.iter().all(|byte| *byte < 0x80) {
        Vec::new()
    } else {
        vec![format!("ZIP name uses CP437 fallback; source encoding unverified; raw hex: {}.", saz_hex(raw))]
    }
}

struct SazZipEntry {
    source_path: String,
    logical_path: String,
    directory: bool,
    symlink: bool,
    encrypted: bool,
    uncompressed: u64,
    compressed: u64,
    method: u16,
    crc: u32,
    local_offset: u64,
    limitations: Vec<String>,
}

fn saz_find_eocd(bytes: &[u8]) -> std::result::Result<Vec<usize>, String> {
    if bytes.len() < 22 {
        return Err(saz_broken());
    }
    // zip.js's default reader admits up to 65,535 bytes after the EOCD.
    // Include that tail as well as the maximum EOCD comment when searching.
    let start = bytes.len().saturating_sub(22 + 65535 + 65535);
    let mut index = bytes.len() - 22;
    let mut candidates = Vec::new();
    loop {
        if bytes[index..index + 4] == [0x50, 0x4B, 0x05, 0x06] {
            let comment = u16::from_le_bytes([bytes[index + 20], bytes[index + 21]]) as usize;
            if let Some(record_end) = index.checked_add(22 + comment) {
                if record_end <= bytes.len() && bytes.len() - record_end <= 65535 {
                    candidates.push(index);
                }
            }
        }
        if index == start {
            break;
        }
        index -= 1;
    }
    if candidates.is_empty() { Err(saz_broken()) } else { Ok(candidates) }
}

fn saz_zip64_entry_sizes(
    extra: &[u8],
    uncompressed: u64,
    compressed: u64,
    local_offset: u64,
    disk_start: u32,
) -> std::result::Result<(u64, u64, u64, u32), String> {
    let needs_uncompressed = uncompressed == u32::MAX as u64;
    let needs_compressed = compressed == u32::MAX as u64;
    let needs_offset = local_offset == u32::MAX as u64;
    let needs_disk = disk_start == u16::MAX as u32;
    if !(needs_uncompressed || needs_compressed || needs_offset || needs_disk) {
        return Ok((uncompressed, compressed, local_offset, disk_start));
    }
    let mut zip64 = None;
    let mut at = 0usize;
    while at < extra.len() {
        if at.checked_add(4).map(|end| end > extra.len()).unwrap_or(true) {
            return Err(saz_broken());
        }
        let id = saz_u16(extra, at)?;
        let size = saz_u16(extra, at + 2)? as usize;
        let data_at = at + 4;
        let end = data_at.checked_add(size).ok_or_else(saz_broken)?;
        if end > extra.len() {
            return Err(saz_broken());
        }
        if id == 0x0001 {
            zip64 = Some(&extra[data_at..end]);
        }
        at = end;
    }
    let data = zip64.ok_or_else(saz_broken)?;
    let mut cursor = 0usize;
    let uncompressed = if needs_uncompressed {
        let value = saz_u64(data, cursor)?;
        cursor = cursor.checked_add(8).ok_or_else(saz_broken)?;
        value
    } else { uncompressed };
    let compressed = if needs_compressed {
        let value = saz_u64(data, cursor)?;
        cursor = cursor.checked_add(8).ok_or_else(saz_broken)?;
        value
    } else { compressed };
    let local_offset = if needs_offset {
        let value = saz_u64(data, cursor)?;
        cursor = cursor.checked_add(8).ok_or_else(saz_broken)?;
        value
    } else { local_offset };
    let disk_start = if needs_disk {
        saz_u32(data, cursor)?
    } else { disk_start };
    Ok((uncompressed, compressed, local_offset, disk_start))
}

fn saz_disk_base(disk_offsets: &[u64], disk: u32) -> std::result::Result<u64, String> {
    disk_offsets.get(disk as usize).copied().ok_or_else(saz_broken)
}

fn saz_disk_position(disk_offsets: &[u64], disk: u32, offset: u64) -> std::result::Result<u64, String> {
    saz_disk_base(disk_offsets, disk)?.checked_add(offset).ok_or_else(saz_broken)
}

fn saz_read_central_with_disks(bytes: &[u8], disk_offsets: &[u64]) -> std::result::Result<Vec<SazZipEntry>, String> {
    if disk_offsets.is_empty() || disk_offsets[0] != 0 {
        return Err(saz_broken());
    }
    let candidates = saz_find_eocd(bytes)?;
    let mut last_error = saz_broken();
    for eocd in candidates {
        match saz_read_central_at(bytes, eocd, disk_offsets) {
            Ok(entries) => return Ok(entries),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn saz_find_zip64_before_locator(bytes: &[u8], locator_at: usize) -> Option<usize> {
    let mut at = locator_at.checked_sub(56)?;
    loop {
        if bytes.get(at..at.saturating_add(4)) == Some(&[0x50, 0x4B, 0x06, 0x06]) {
            if let Some(size) = bytes.get(at + 4..at + 12).and_then(|raw| raw.try_into().ok()).map(u64::from_le_bytes) {
                if size >= 44 {
                    if let Some(length) = size.checked_add(12).and_then(|value| usize::try_from(value).ok()) {
                        if at.checked_add(length) == Some(locator_at) {
                            return Some(at);
                        }
                    }
                }
            }
        }
        if at == 0 { break; }
        at -= 1;
    }
    None
}

fn saz_validate_zip64_sector(bytes: &[u8], record_at: usize, record_end: usize) -> std::result::Result<(), String> {
    let mut at = record_at.checked_add(56).ok_or_else(saz_broken)?;
    if at > record_end { return Err(saz_broken()); }
    while at < record_end {
        if at.checked_add(6).map(|end| end > record_end).unwrap_or(true) {
            return Err(saz_broken());
        }
        let size = saz_u32(bytes, at + 2)? as usize;
        at = at.checked_add(6).and_then(|value| value.checked_add(size)).ok_or_else(saz_broken)?;
        if at > record_end { return Err(saz_broken()); }
    }
    Ok(())
}

fn saz_read_central_at(bytes: &[u8], eocd: usize, disk_offsets: &[u64]) -> std::result::Result<Vec<SazZipEntry>, String> {
    let mut disk = saz_u16(bytes, eocd + 4)? as u32;
    let mut cd_disk = saz_u16(bytes, eocd + 6)? as u32;
    let mut count = saz_u16(bytes, eocd + 10)? as u64;
    let mut cd_size = saz_u32(bytes, eocd + 12)? as u64;
    let mut cd_offset = saz_u32(bytes, eocd + 16)? as u64;
    let needs_zip64 = disk == u16::MAX as u32
        || cd_disk == u16::MAX as u32
        || count == u16::MAX as u64
        || cd_size == u32::MAX as u64
        || cd_offset == u32::MAX as u64;
    let mut archive_prefix = 0u64;
    let mut central_boundary = eocd as u64;
    let mut cd_position = if cd_disk == u16::MAX as u32 { 0 } else { saz_disk_position(disk_offsets, cd_disk, cd_offset)? };
    if needs_zip64 {
        let locator_at = eocd.checked_sub(20).ok_or_else(saz_broken)?;
        if bytes.get(locator_at..locator_at + 4) != Some(&[0x50, 0x4B, 0x06, 0x07]) {
            return Err(saz_broken());
        }
        let locator_disk = saz_u32(bytes, locator_at + 4)?;
        let record_offset = saz_u64(bytes, locator_at + 8)?;
        let disk_count = saz_u32(bytes, locator_at + 16)?;
        if disk_count as usize != disk_offsets.len() || locator_disk as usize >= disk_offsets.len() {
            return Err(saz_broken());
        }
        let stated_record = saz_disk_position(disk_offsets, locator_disk, record_offset)?;
        let mut record_at = usize::try_from(stated_record).map_err(|_| saz_broken())?;
        if bytes.get(record_at..record_at.saturating_add(4)) != Some(&[0x50, 0x4B, 0x06, 0x06]) {
            record_at = saz_find_zip64_before_locator(bytes, locator_at).ok_or_else(saz_broken)?;
        }
        if bytes.get(record_at..record_at.saturating_add(4)) != Some(&[0x50, 0x4B, 0x06, 0x06]) {
            return Err(saz_broken());
        }
        let record_size = saz_u64(bytes, record_at + 4)?;
        let record_len = usize::try_from(record_size.checked_add(12).ok_or_else(saz_broken)?)
            .map_err(|_| saz_broken())?;
        let record_end = record_at.checked_add(record_len).ok_or_else(saz_broken)?;
        if record_size < 44 || record_end > locator_at {
            return Err(saz_broken());
        }
        saz_validate_zip64_sector(bytes, record_at, record_end)?;
        let record_disk = saz_u32(bytes, record_at + 16)?;
        if record_disk != locator_disk || record_disk as usize >= disk_offsets.len() {
            return Err(saz_broken());
        }
        disk = if disk == u16::MAX as u32 { saz_u32(bytes, record_at + 16)? } else { disk };
        cd_disk = if cd_disk == u16::MAX as u32 { saz_u32(bytes, record_at + 20)? } else { cd_disk };
        count = if count == u16::MAX as u64 { saz_u64(bytes, record_at + 32)? } else { count };
        cd_size = if cd_size == u32::MAX as u64 { saz_u64(bytes, record_at + 40)? } else { cd_size };
        cd_offset = if cd_offset == u32::MAX as u64 { saz_u64(bytes, record_at + 48)? } else { cd_offset };
        let stated_record_position = saz_disk_position(disk_offsets, locator_disk, record_offset)?;
        archive_prefix = (record_at as u64).checked_sub(stated_record_position).ok_or_else(saz_broken)?;
        central_boundary = record_at as u64;
        cd_position = saz_disk_position(disk_offsets, cd_disk, cd_offset)?;
    }
    if disk as usize + 1 != disk_offsets.len() || cd_disk as usize >= disk_offsets.len() || cd_disk > disk {
        return Err(saz_broken());
    }
    if archive_prefix == 0 && count > 0 {
        let expected_cd = central_boundary.checked_sub(cd_size).ok_or_else(saz_broken)?;
        let stated_cd = cd_position;
        if expected_cd > stated_cd
            && usize::try_from(expected_cd).ok().and_then(|at| bytes.get(at..at.saturating_add(4))) == Some(&[0x50, 0x4B, 0x01, 0x02])
        {
            archive_prefix = expected_cd - stated_cd;
        }
    }
    let cd_at_u64 = cd_position.checked_add(archive_prefix).ok_or_else(saz_broken)?;
    let cd_at = usize::try_from(cd_at_u64).map_err(|_| saz_broken())?;
    let cd_end = cd_at.checked_add(usize::try_from(cd_size).map_err(|_| saz_broken())?).ok_or_else(saz_broken)?;
    if cd_end > bytes.len() || cd_end as u64 > central_boundary {
        return Err(saz_broken());
    }
    let mut pos = cd_at;
    let mut entries = Vec::new();
    let count = usize::try_from(count).map_err(|_| saz_broken())?;
    let cd_size_usize = usize::try_from(cd_size).map_err(|_| saz_broken())?;
    if count > cd_size_usize / 46 {
        return Err(saz_broken());
    }
    for _ in 0..count {
        if pos + 46 > cd_end || bytes[pos..pos + 4] != [0x50, 0x4B, 0x01, 0x02] {
            return Err(saz_broken());
        }
        let made_by = saz_u16(bytes, pos + 4)?;
        let flags = saz_u16(bytes, pos + 8)?;
        let method = saz_u16(bytes, pos + 10)?;
        let crc = saz_u32(bytes, pos + 16)?;
        let mut compressed = saz_u32(bytes, pos + 20)? as u64;
        let mut uncompressed = saz_u32(bytes, pos + 24)? as u64;
        let name_len = saz_u16(bytes, pos + 28)? as usize;
        let extra_len = saz_u16(bytes, pos + 30)? as usize;
        let comment_len = saz_u16(bytes, pos + 32)? as usize;
        let external = saz_u32(bytes, pos + 38)?;
        let mut local_offset = saz_u32(bytes, pos + 42)? as u64;
        let name_at = pos + 46;
        let extra_at = name_at.checked_add(name_len).ok_or_else(saz_broken)?;
        let comment_at = extra_at.checked_add(extra_len).ok_or_else(saz_broken)?;
        let next = comment_at.checked_add(comment_len).ok_or_else(saz_broken)?;
        if next > cd_end {
            return Err(saz_broken());
        }
        let disk_start = saz_u16(bytes, pos + 34)? as u32;
        let (resolved_uncompressed, resolved_compressed, resolved_offset, disk_start) =
            saz_zip64_entry_sizes(&bytes[extra_at..comment_at], uncompressed, compressed, local_offset, disk_start)?;
        uncompressed = resolved_uncompressed;
        compressed = resolved_compressed;
        local_offset = resolved_offset;
        if disk_start as usize >= disk_offsets.len() {
            return Err(saz_broken());
        }
        local_offset = saz_disk_position(disk_offsets, disk_start, local_offset)?
            .checked_add(archive_prefix).ok_or_else(saz_broken)?;
        let raw_name = &bytes[name_at..extra_at];
        let utf8 = flags & 0x0800 != 0;
        let source_path = saz_zip_name(raw_name, utf8)?;
        let logical_path = saz_logical_path(&source_path);
        let host = made_by >> 8;
        let unix_mode = (external >> 16) & 0o170000;
        let symlink = host == 3 && unix_mode == 0o120000;
        let directory = source_path.ends_with('/') || external & 0x10 != 0;
        let encrypted = flags & 1 != 0;
        let mut limitations = Vec::new();
        if logical_path != source_path {
            limitations.push(format!("ZIP member name {} has a leading current-directory prefix omitted from its logical path.", super::quote(&source_path)));
        }
        limitations.extend(saz_name_limitations(raw_name, utf8));
        entries.push(SazZipEntry {
            source_path,
            logical_path,
            directory,
            symlink,
            encrypted,
            uncompressed,
            compressed,
            method,
            crc,
            local_offset,
            limitations,
        });
        pos = next;
    }
    Ok(entries)
}

fn saz_read_member(bytes: &[u8], entry: &SazZipEntry, budget: &CaptureBudget) -> std::result::Result<Vec<u8>, String> {
    ensure_budget(budget)?;
    let offset = usize::try_from(entry.local_offset).map_err(|_| saz_broken())?;
    if offset.checked_add(30).map(|end| end > bytes.len()).unwrap_or(true) || bytes[offset..offset + 4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err(saz_broken());
    }
    let name_len = saz_u16(bytes, offset + 26)? as usize;
    let extra_len = saz_u16(bytes, offset + 28)? as usize;
    let data_at = offset.checked_add(30).and_then(|value| value.checked_add(name_len)).and_then(|value| value.checked_add(extra_len)).ok_or_else(saz_broken)?;
    let compressed = usize::try_from(entry.compressed).map_err(|_| saz_broken())?;
    let declared = usize::try_from(entry.uncompressed).map_err(|_| saz_broken())?;
    let data_end = data_at.checked_add(compressed).ok_or_else(saz_broken)?;
    if data_end > bytes.len() {
        return Err(saz_broken());
    }
    let data = &bytes[data_at..data_end];
    let plain = match entry.method {
        0 => {
            if data.len() > declared {
                return Err(SAZ_EXCEEDS.into());
            }
            data.to_vec()
        }
        8 => {
            let limit = declared.min(MAX_INFLATE);
            match inflate_capped(data, Some(budget.deadline), limit) {
                Ok(plain) => plain,
                Err(error) if error == "deflate output exceeds 64 MiB" && declared < MAX_INFLATE => return Err(SAZ_EXCEEDS.into()),
                Err(_) => return Err(saz_broken()),
            }
        }
        9 => {
            let limit = declared.min(MAX_INFLATE);
            match saz_inflate64_capped(data, Some(budget.deadline), limit) {
                Ok(plain) => plain,
                Err(error) if error == "deflate output exceeds 64 MiB" && declared < MAX_INFLATE => return Err(SAZ_EXCEEDS.into()),
                Err(_) => return Err(saz_broken()),
            }
        }
        _ => return Err(saz_broken()),
    };
    if plain.len() > declared {
        return Err(SAZ_EXCEEDS.into());
    }
    if plain.len() != declared {
        return Err(SAZ_MISMATCH.into());
    }
    if crc32(&plain) != entry.crc {
        return Err(saz_broken());
    }
    Ok(plain)
}

fn saz_inflate64_capped(data: &[u8], deadline: Option<Instant>, limit: usize) -> std::result::Result<Vec<u8>, String> {
    let mut reader = BitReader { data, index: 0, buf: 0, bits: 0 };
    let mut out = Vec::new();
    loop {
        ensure_inflate(deadline)?;
        let last = reader.take(1)?;
        match reader.take(2)? {
            0 => {
                let alignment = reader.bits % 8;
                if alignment != 0 {
                    reader.buf >>= alignment;
                    reader.bits -= alignment;
                }
                let length = reader.take(16)? as usize;
                let complement = reader.take(16)? as usize;
                if length != (!complement & 0xFFFF) {
                    return Err("deflate stored length mismatch".into());
                }
                for _ in 0..length {
                    push_inflated(&mut out, reader.take(8)? as u8, deadline, limit)?;
                }
            }
            1 => saz_inflate64_codes(&mut reader, &fixed_literal(), &fixed_distance(), &mut out, deadline, limit)?,
            2 => {
                let (literal, distance) = dynamic_tables(&mut reader)?;
                saz_inflate64_codes(&mut reader, &literal, &distance, &mut out, deadline, limit)?;
            }
            _ => return Err("deflate block type is invalid".into()),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn saz_inflate64_codes(
    reader: &mut BitReader,
    literal: &Huff,
    distance: &Huff,
    out: &mut Vec<u8>,
    deadline: Option<Instant>,
    limit: usize,
) -> std::result::Result<(), String> {
    const LENGTH_BASE: [u16; 28] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227,
    ];
    const LENGTH_EXTRA: [i32; 28] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
    ];
    loop {
        let symbol = decode_symbol(reader, literal)?;
        if symbol < 256 {
            push_inflated(out, symbol as u8, deadline, limit)?;
            continue;
        }
        if symbol == 256 {
            return Ok(());
        }
        let length = match symbol {
            257..=284 => {
                let index = (symbol - 257) as usize;
                LENGTH_BASE[index] as usize + reader.take(LENGTH_EXTRA[index])? as usize
            }
            285 => 3usize + reader.take(16)? as usize,
            _ => return Err("deflate length symbol is invalid".into()),
        };
        let distance_symbol = decode_symbol(reader, distance)? as usize;
        if distance_symbol >= 32 {
            return Err("deflate64 distance symbol is invalid".into());
        }
        let extra = if distance_symbol < 4 { 0 } else { (distance_symbol / 2 - 1) as i32 };
        let base = if distance_symbol < 4 {
            distance_symbol + 1
        } else {
            (1usize << (extra as usize + 1)) + 1
                + if distance_symbol & 1 == 1 { 1usize << extra as usize } else { 0 }
        };
        let backward = base + reader.take(extra)? as usize;
        if backward == 0 || backward > 65_536 || backward > out.len() {
            return Err("deflate64 distance points outside the output".into());
        }
        for _ in 0..length {
            let byte = out[out.len() - backward];
            push_inflated(out, byte, deadline, limit)?;
        }
    }
}

fn saz_js_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000c}' | '\u{000b}' | '\u{00a0}' | '\u{1680}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
        || ('\u{2000}'..='\u{200a}').contains(&ch)
}

fn saz_http_version(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("HTTP/") else { return false };
    let bytes = rest.as_bytes();
    let mut index = 0usize;
    if index >= bytes.len() || !bytes[index].is_ascii_digit() {
        return false;
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == bytes.len() {
        return true;
    }
    if bytes[index] != b'.' {
        return false;
    }
    index += 1;
    let mark = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    index > mark && index == bytes.len()
}

fn saz_take_token(line: &str, index: &mut usize) -> Option<String> {
    let rest = line.get(*index..)?;
    let mut end = 0usize;
    for ch in rest.chars() {
        if saz_js_space(ch) {
            break;
        }
        end += ch.len_utf8();
    }
    if end == 0 {
        return None;
    }
    let token = rest[..end].to_string();
    *index += end;
    Some(token)
}

fn saz_take_spaces(line: &str, index: &mut usize) -> bool {
    let bytes = line.as_bytes();
    if *index >= bytes.len() || bytes[*index] != b' ' {
        return false;
    }
    while *index < bytes.len() && bytes[*index] == b' ' {
        *index += 1;
    }
    true
}

fn saz_request_line(line: &str) -> std::result::Result<(String, String, String), String> {
    let mut index = 0usize;
    let method = saz_take_token(line, &mut index).ok_or_else(|| SAZ_HTTP_START.to_string())?;
    if !saz_take_spaces(line, &mut index) {
        return Err(SAZ_HTTP_START.into());
    }
    let url = saz_take_token(line, &mut index).ok_or_else(|| SAZ_HTTP_START.to_string())?;
    if !saz_take_spaces(line, &mut index) {
        return Err(SAZ_HTTP_START.into());
    }
    let version = line.get(index..).ok_or_else(|| SAZ_HTTP_START.to_string())?;
    if !saz_http_version(version) {
        return Err(SAZ_HTTP_START.into());
    }
    Ok((method, url, version.to_string()))
}

fn saz_response_line(line: &str) -> std::result::Result<(String, String, String), String> {
    if !line.starts_with("HTTP/") {
        return Err(SAZ_HTTP_START.into());
    }
    let bytes = line.as_bytes();
    let mut index = 5usize;
    if index >= bytes.len() || !bytes[index].is_ascii_digit() {
        return Err(SAZ_HTTP_START.into());
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return Err(SAZ_HTTP_START.into());
        }
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    let version = line[..index].to_string();
    if !saz_http_version(&version) || !saz_take_spaces(line, &mut index) || index + 3 > bytes.len() {
        return Err(SAZ_HTTP_START.into());
    }
    if !bytes[index..index + 3].iter().all(|byte| byte.is_ascii_digit()) {
        return Err(SAZ_HTTP_START.into());
    }
    let status = line[index..index + 3].to_string();
    index += 3;
    let reason = if index == bytes.len() {
        String::new()
    } else if bytes[index] == b' ' {
        line[index + 1..].to_string()
    } else {
        return Err(SAZ_HTTP_START.into());
    };
    Ok((version, status, reason))
}

fn saz_split(text: &str, separator: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(separator) {
        out.push(rest[..at].to_string());
        rest = &rest[at + separator.len()..];
    }
    out.push(rest.to_string());
    out
}

fn saz_latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn saz_header_delimiter(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let colon = bytes.iter().position(|byte| *byte == b':')?;
    if colon == 0 {
        bytes[1..].iter().position(|byte| *byte == b':').map(|at| at + 1).filter(|at| *at >= 1)
    } else {
        Some(colon)
    }
}

struct SazHttpMessage {
    method: String,
    url: String,
    version: String,
    status: String,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn saz_decode_http(bytes: &[u8], request: bool) -> std::result::Result<SazHttpMessage, String> {
    let crlf = bytes.windows(4).position(|window| window == b"\r\n\r\n");
    let bound = crlf.unwrap_or(bytes.len());
    let lf = bytes[..bound].windows(2).position(|window| window == b"\n\n");
    let (boundary, width, crlf_headers) = if let Some(crlf_at) = crlf {
        if lf.is_none_or(|at| crlf_at < at) {
            (crlf_at, 4usize, true)
        } else {
            (lf.unwrap_or(0), 2usize, false)
        }
    } else if let Some(lf_at) = lf {
        (lf_at, 2usize, false)
    } else {
        return Err(SAZ_HTTP_SEP.into());
    };
    let header_text = saz_latin1(&bytes[..boundary]);
    let lines = saz_split(&header_text, if crlf_headers { "\r\n" } else { "\n" });
    let mut line_iter = lines.into_iter();
    let first = line_iter.next().unwrap_or_default();
    let (method, url, version, status, reason) = if request {
        let (method, url, version) = saz_request_line(&first)?;
        (method, url, version, String::new(), String::new())
    } else {
        let (version, status, reason) = saz_response_line(&first)?;
        (String::new(), String::new(), version, status, reason)
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in line_iter {
        if line.starts_with(' ') || line.starts_with('\t') {
            let previous = headers.last_mut().ok_or_else(|| SAZ_HTTP_CONT.to_string())?;
            previous.1.push_str(if crlf_headers { "\r\n" } else { "\n" });
            previous.1.push_str(&line);
            continue;
        }
        let delimiter = saz_header_delimiter(&line).ok_or_else(|| SAZ_HTTP_HEADER.to_string())?;
        if delimiter < 1 {
            return Err(SAZ_HTTP_HEADER.into());
        }
        let name = &line[..delimiter];
        if !saz_header_name(name) {
            return Err(SAZ_HTTP_NAME.into());
        }
        headers.push((name.to_string(), line[delimiter + 1..].to_string()));
    }
    Ok(SazHttpMessage { method, url, version, status, reason, headers, body: bytes[boundary + width..].to_vec() })
}

#[derive(Clone)]
struct XmlNode {
    name: String,
    node_type: u64,
    value: Option<String>,
    attributes: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

struct XmlParse<'a> {
    text: &'a str,
    index: usize,
    max_depth: usize,
}

fn saz_xml_entities(raw: &str) -> std::result::Result<String, String> {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { return Err(SAZ_XML.into()); };
        let token = &rest[1..end];
        let decoded = if let Some(number) = token.strip_prefix("#x").or_else(|| token.strip_prefix("#X")) {
            let code = u32::from_str_radix(number, 16).map_err(|_| SAZ_XML.to_string())?;
            char::from_u32(code).ok_or_else(|| SAZ_XML.to_string())?.to_string()
        } else if let Some(number) = token.strip_prefix('#') {
            let code = number.parse::<u32>().map_err(|_| SAZ_XML.to_string())?;
            char::from_u32(code).ok_or_else(|| SAZ_XML.to_string())?.to_string()
        } else {
            match token {
                "amp" => "&".to_string(),
                "lt" => "<".to_string(),
                "gt" => ">".to_string(),
                "quot" => "\"".to_string(),
                "apos" => "'".to_string(),
                _ => return Err(SAZ_XML.into()),
            }
        };
        out.push_str(&decoded);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn saz_xml_name_start(ch: char) -> bool {
    let value = ch as u32;
    matches!(value,
        0x3A | 0x41..=0x5A | 0x5F | 0x61..=0x7A | 0xC0..=0xD6 | 0xD8..=0xF6 |
        0xF8..=0x2FF | 0x370..=0x37D | 0x37F..=0x1FFF | 0x200C..=0x200D |
        0x2070..=0x218F | 0x2C00..=0x2FEF | 0x3001..=0xD7FF | 0xF900..=0xFDCF |
        0xFDF0..=0xFFFD | 0x10000..=0xEFFFF)
}

fn saz_xml_name_char(ch: char) -> bool {
    let value = ch as u32;
    saz_xml_name_start(ch) || matches!(value, 0x2D | 0x2E | 0x30..=0x39 | 0xB7 | 0x0300..=0x036F | 0x203F..=0x2040)
}

fn saz_xml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

impl<'a> XmlParse<'a> {
    fn rest(&self) -> &str {
        self.text.get(self.index..).unwrap_or("")
    }
    fn starts(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }
    fn bump(&mut self, count: usize) {
        self.index += count;
    }
    fn skip_space(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if matches!(ch, ' ' | '\t' | '\n' | '\r') {
                self.index += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    fn parse_name(&mut self) -> std::result::Result<String, String> {
        let mut chars = self.rest().chars();
        let Some(first) = chars.next() else { return Err(SAZ_XML.into()); };
        if !saz_xml_name_start(first) {
            return Err(SAZ_XML.into());
        }
        let mut name = String::new();
        name.push(first);
        self.index += first.len_utf8();
        while let Some(ch) = self.rest().chars().next() {
            if saz_xml_name_char(ch) {
                name.push(ch);
                self.index += ch.len_utf8();
            } else {
                break;
            }
        }
        Ok(name)
    }
    fn parse_quoted(&mut self) -> std::result::Result<String, String> {
        let quote = self.rest().chars().next().ok_or_else(|| SAZ_XML.to_string())?;
        if quote != '"' && quote != '\'' {
            return Err(SAZ_XML.into());
        }
        self.bump(quote.len_utf8());
        let rest = self.rest();
        let Some(end) = rest.find(quote) else { return Err(SAZ_XML.into()); };
        let raw = rest[..end].to_string();
        self.bump(end + quote.len_utf8());
        saz_xml_entities(&raw)
    }
    fn parse_text(&mut self) -> std::result::Result<XmlNode, String> {
        let rest = self.rest();
        let end = rest.find('<').unwrap_or(rest.len());
        let raw = rest[..end].to_string();
        self.bump(end);
        Ok(XmlNode { name: "#text".into(), node_type: 3, value: Some(saz_xml_entities(&raw)?), attributes: Vec::new(), children: Vec::new() })
    }
    fn parse_comment(&mut self) -> std::result::Result<XmlNode, String> {
        if !self.starts("<!--") { return Err(SAZ_XML.into()); }
        let Some(end) = self.rest()[4..].find("-->") else { return Err(SAZ_XML.into()); };
        let value = self.rest()[4..4 + end].to_string();
        if value.contains("--") { return Err(SAZ_XML.into()); }
        self.bump(4 + end + 3);
        Ok(XmlNode { name: "#comment".into(), node_type: 8, value: Some(value), attributes: Vec::new(), children: Vec::new() })
    }
    fn parse_processing_instruction(&mut self) -> std::result::Result<XmlNode, String> {
        if !self.starts("<?") { return Err(SAZ_XML.into()); }
        self.bump(2);
        let target = self.parse_name()?;
        if self.starts("?>") {
            self.bump(2);
            return Ok(XmlNode { name: target, node_type: 7, value: Some(String::new()), attributes: Vec::new(), children: Vec::new() });
        }
        let Some(first) = self.rest().chars().next() else { return Err(SAZ_XML.into()); };
        if !saz_xml_space(first) { return Err(SAZ_XML.into()); }
        let Some(end) = self.rest().find("?>") else { return Err(SAZ_XML.into()); };
        let value = self.rest()[..end].trim_start_matches([' ', '\t', '\n', '\r']).to_string();
        self.bump(end + 2);
        Ok(XmlNode { name: target, node_type: 7, value: Some(value), attributes: Vec::new(), children: Vec::new() })
    }
    fn parse_element(&mut self, depth: usize) -> std::result::Result<XmlNode, String> {
        if depth > self.max_depth {
            return Err(format!("SAZ metadata exceeds max_nesting_depth ({} levels).", self.max_depth));
        }
        if self.rest().to_ascii_lowercase().starts_with("<!doctype") {
            return Err(SAZ_DTD.into());
        }
        if !self.starts("<") {
            return Err(SAZ_XML.into());
        }
        self.bump(1);
        let name = self.parse_name()?;
        let mut attributes = Vec::new();
        let children = loop {
            self.skip_space();
            if self.starts("/>") {
                self.bump(2);
                break Vec::new();
            }
            if self.starts(">") {
                self.bump(1);
                let mut children = Vec::new();
                loop {
                    if self.starts("</") {
                        self.bump(2);
                        let end_name = self.parse_name()?;
                        self.skip_space();
                        if end_name != name || !self.starts(">") {
                            return Err(SAZ_XML.into());
                        }
                        self.bump(1);
                        break;
                    }
                    if self.starts("<![CDATA[") {
                        self.bump(9);
                        let Some(end) = self.rest().find("]]>") else { return Err(SAZ_XML.into()); };
                        let value = self.rest()[..end].to_string();
                        self.bump(end + 3);
                        children.push(XmlNode { name: "#cdata-section".into(), node_type: 4, value: Some(value), attributes: Vec::new(), children: Vec::new() });
                    } else if self.starts("<!--") {
                        children.push(self.parse_comment()?);
                    } else if self.starts("<?") {
                        children.push(self.parse_processing_instruction()?);
                    } else if self.starts("<") {
                        children.push(self.parse_element(depth + 1)?);
                    } else if self.rest().is_empty() {
                        return Err(SAZ_XML.into());
                    } else {
                        children.push(self.parse_text()?);
                    }
                }
                break children;
            }
            let attribute = self.parse_name()?;
            self.skip_space();
            if !self.starts("=") {
                return Err(SAZ_XML.into());
            }
            self.bump(1);
            self.skip_space();
            attributes.push((attribute, self.parse_quoted()?));
        };
        Ok(XmlNode { name, node_type: 1, value: None, attributes, children })
    }
    fn skip_misc(&mut self) -> std::result::Result<Vec<XmlNode>, String> {
        let mut nodes = Vec::new();
        loop {
            self.skip_space();
            if self.rest().to_ascii_lowercase().starts_with("<!doctype") {
                return Err(SAZ_DTD.into());
            }
            if self.starts("<?") {
                nodes.push(self.parse_processing_instruction()?);
                continue;
            }
            if self.starts("<!--") {
                nodes.push(self.parse_comment()?);
                continue;
            }
            break;
        }
        Ok(nodes)
    }
}

fn saz_xml_declared_encoding(text: &str) -> Option<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !text.starts_with("<?xml") || !text.as_bytes().get(5).is_some_and(u8::is_ascii_whitespace) {
        return None;
    }
    let end = text.find("?>")?;
    let declaration = &text[..end];
    let mut search_from = 5usize;
    while let Some(relative) = declaration.get(search_from..)?.find("encoding") {
        let start = search_from + relative;
        let before_ok = start == 0 || !declaration.as_bytes()[start - 1].is_ascii_alphanumeric();
        let after = start + "encoding".len();
        let after_ok = after == declaration.len() || !declaration.as_bytes()[after].is_ascii_alphanumeric();
        search_from = after;
        if !before_ok || !after_ok {
            continue;
        }
        let bytes = declaration.as_bytes();
        let mut at = after;
        while at < bytes.len() && bytes[at].is_ascii_whitespace() { at += 1; }
        if bytes.get(at) != Some(&b'=') { continue; }
        at += 1;
        while at < bytes.len() && bytes[at].is_ascii_whitespace() { at += 1; }
        let quote = *bytes.get(at)?;
        if quote != b'\'' && quote != b'"' { continue; }
        at += 1;
        let value_start = at;
        while at < bytes.len() && bytes[at] != quote { at += 1; }
        if at == bytes.len() { return None; }
        return Some(declaration.get(value_start..at)?.to_string());
    }
    None
}

fn saz_decode_metadata(bytes: &[u8], max_depth: usize) -> std::result::Result<XmlNode, String> {
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Err("SAZ metadata declares unsupported XML encoding UTF-32.".into());
    }
    let (text, encoding) = if bytes.starts_with(&[0xFE, 0xFF]) {
        if (bytes.len() - 2) % 2 != 0 { return Err(SAZ_XML_TEXT.into()); }
        let units: Vec<u16> = bytes[2..].chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
        (String::from_utf16(&units).map_err(|_| SAZ_XML_TEXT.to_string())?, "utf-16be")
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        if (bytes.len() - 2) % 2 != 0 { return Err(SAZ_XML_TEXT.into()); }
        let units: Vec<u16> = bytes[2..].chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        (String::from_utf16(&units).map_err(|_| SAZ_XML_TEXT.to_string())?, "utf-16le")
    } else {
        (std::str::from_utf8(bytes).map_err(|_| SAZ_XML_TEXT.to_string())?.to_string(), "utf-8")
    };
    let declared = saz_xml_declared_encoding(&text);
    if let Some(declared) = declared.as_deref() {
        let normalized = declared.to_ascii_lowercase();
        if !matches!(normalized.as_str(), "utf-8" | "utf-16" | "utf-16le" | "utf-16be") {
            return Err(format!("SAZ metadata declares unsupported XML encoding {declared}."));
        }
        if normalized != encoding && !(encoding != "utf-8" && normalized == "utf-16") {
            return Err("SAZ metadata encoding declaration disagrees with its bytes.".into());
        }
    }
    let normalized_text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut parser = XmlParse { text: normalized_text, index: 0, max_depth };
    let mut children = parser.skip_misc()?;
    let root = parser.parse_element(1)?;
    children.push(root.clone());
    children.extend(parser.skip_misc()?);
    if parser.index != parser.text.len() || root.name != "Session" {
        if root.name != "Session" && parser.index == parser.text.len() {
            return Err(SAZ_SESSION_XML.into());
        }
        return Err(if root.name != "Session" { SAZ_SESSION_XML } else { SAZ_XML }.into());
    }
    Ok(XmlNode {
        name: "#document".into(),
        node_type: 9,
        value: None,
        attributes: Vec::new(),
        children,
    })
}

enum SazValue {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Bytes(Vec<u8>),
    Arr(Vec<SazValue>),
    Obj(Vec<(String, SazValue)>),
}

fn saz_field<'a>(value: &'a SazValue, key: &str) -> Option<&'a SazValue> {
    let SazValue::Obj(fields) = value else { return None };
    fields.iter().find(|(name, _)| name == key).map(|(_, child)| child)
}

fn saz_indexed_value(pointer: &str, head: &str) -> bool {
    let Some(rest) = pointer.strip_prefix(head) else { return false };
    let Some((index, tail)) = rest.split_once('/') else { return false };
    tail == "value" && !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
}

fn saz_is_credential(pointer: &str, parent: &SazValue) -> bool {
    if saz_indexed_value(pointer, "/request/headers/") || saz_indexed_value(pointer, "/response/headers/") {
        if let Some(SazValue::Str(name)) = saz_field(parent, "name") {
            return har_credential_header(name);
        }
    }
    saz_indexed_value(pointer, "/request/cookies/") || saz_indexed_value(pointer, "/response/cookies/")
}

fn saz_is_transport(pointer: &str, parent: Option<&SazValue>) -> bool {
    if pointer == "/request/url" || pointer == "/response/redirectURL" {
        return true;
    }
    if !(saz_indexed_value(pointer, "/request/headers/") || saz_indexed_value(pointer, "/response/headers/")) {
        return false;
    }
    let Some(parent) = parent else { return false };
    let Some(SazValue::Str(name)) = saz_field(parent, "name") else { return false };
    matches!(name.to_ascii_lowercase().as_str(), "referer" | "origin" | "location")
}

fn saz_latin1_bytes(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in value.chars() {
        let code = ch as u32;
        if code <= 0xFFFF {
            out.push((code & 0xFF) as u8);
        } else {
            let shifted = code - 0x10000;
            out.push(((0xD800 + (shifted >> 10)) & 0xFF) as u8);
            out.push(((0xDC00 + (shifted & 0x3FF)) & 0xFF) as u8);
        }
    }
    out
}

fn saz_bytes_contain(bytes: &[u8], literal: &str) -> bool {
    let needle = literal.as_bytes();
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

struct SazProject<'a> {
    sensitive: &'a [String],
    redactions: Vec<Json>,
    binary_fields: Vec<Json>,
    max_depth: usize,
}

fn saz_consume_text(state: &mut SazProject, value: &str, pointer: &str, transport: bool) -> Option<String> {
    let mut result = value.to_string();
    if transport {
        let stripped = strip_userinfo(value);
        if stripped != value {
            result = stripped;
            state.redactions.push(har_redaction(pointer, "transport-credential", None));
        }
    }
    if text_contains_sensitive(value, state.sensitive) || text_contains_sensitive(&result, state.sensitive) {
        state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", None));
        return None;
    }
    Some(result)
}

fn saz_binary_hidden(bytes: &[u8], sensitive: &[String]) -> bool {
    if sensitive.iter().any(|literal| saz_bytes_contain(bytes, literal)) {
        return true;
    }
    let encoded = base64_encode(bytes);
    let digest = sha256_hex(bytes);
    let length = bytes.len().to_string();
    sensitive.iter().any(|literal| !literal.is_empty() && (encoded.contains(literal) || digest.contains(literal) || length.contains(literal)))
}

fn project_saz_at(value: &SazValue, pointer: &str, depth: usize, parent: Option<&SazValue>, state: &mut SazProject) -> std::result::Result<Json, String> {
    if depth > state.max_depth {
        return Err(format!("SAZ projection exceeds max_nesting_depth ({} levels).", state.max_depth));
    }
    if parent.is_some_and(|parent| saz_is_credential(pointer, parent)) {
        state.redactions.push(har_redaction(pointer, "transport-credential", None));
        return Ok(Null);
    }
    match value {
        SazValue::Null => Ok(Null),
        SazValue::Bool(flag) => Ok(Bool(*flag)),
        SazValue::Num(number) => {
            if saz_consume_text(state, &number.to_string(), pointer, false).is_none() {
                Ok(Null)
            } else {
                Ok(js_num(*number))
            }
        }
        SazValue::Bytes(bytes) => {
            let hidden = saz_binary_hidden(bytes, state.sensitive);
            state.binary_fields.push(js_obj(vec![
                ("pointer", js_str(pointer)),
                ("representation", js_str("producer-bytes")),
                ("state", js_str(if hidden { "redacted" } else { "retained" })),
                ("content_base64", if hidden { Null } else { js_str(&base64_encode(bytes)) }),
                ("bytes", if hidden { Null } else { js_num(bytes.len() as u64) }),
                ("sha256", if hidden { Null } else { js_str(&sha256_hex(bytes)) }),
            ]));
            if hidden {
                state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", None));
                return Ok(Null);
            }
            Ok(match std::str::from_utf8(bytes) {
                Ok(text) => js_str(text),
                Err(_) => Null,
            })
        }
        SazValue::Str(text) => {
            let http_field = (pointer.starts_with("/request/") || pointer.starts_with("/response/")) && !pointer.ends_with("/member");
            if http_field && state.sensitive.iter().any(|literal| saz_bytes_contain(&saz_latin1_bytes(text), literal)) {
                state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", None));
                return Ok(Null);
            }
            match saz_consume_text(state, text, pointer, saz_is_transport(pointer, parent)) {
                Some(result) => Ok(js_str(&result)),
                None => Ok(Null),
            }
        }
        SazValue::Arr(items) => {
            let mut out = Vec::new();
            for (index, child) in items.iter().enumerate() {
                out.push(project_saz_at(child, &format!("{pointer}/{index}"), depth + 1, None, state)?);
            }
            Ok(js_arr(out))
        }
        SazValue::Obj(fields) => {
            let mut out = Vec::new();
            for (key, child) in fields {
                let child_pointer = format!("{pointer}/{}", pointer_token(key));
                if text_contains_sensitive(key, state.sensitive) {
                    let before_redactions = state.redactions.len();
                    let before_binary = state.binary_fields.len();
                    let _ = project_saz_at(child, &child_pointer, depth + 1, Some(value), state)?;
                    state.redactions.truncate(before_redactions);
                    state.binary_fields.truncate(before_binary);
                    state.redactions.push(har_redaction(pointer, "explicit-sensitive-value", Some("property-name")));
                    continue;
                }
                out.push((key.clone(), project_saz_at(child, &child_pointer, depth + 1, Some(value), state)?));
            }
            Ok(Obj(out.into_iter().collect()))
        }
    }
}

fn project_saz_tree(value: &SazValue, sensitive: &[String], max_depth: usize) -> std::result::Result<(Json, Vec<Json>, Vec<Json>), String> {
    let mut state = SazProject { sensitive, redactions: Vec::new(), binary_fields: Vec::new(), max_depth };
    let reported = project_saz_at(value, "", 0, None, &mut state)?;
    Ok((reported, state.redactions, state.binary_fields))
}

fn xml_saz(node: &XmlNode) -> SazValue {
    SazValue::Obj(vec![
        ("name".into(), SazValue::Str(node.name.clone())),
        ("type".into(), SazValue::Num(node.node_type)),
        ("value".into(), match &node.value { Some(text) => SazValue::Str(text.clone()), None => SazValue::Null }),
        ("attributes".into(), SazValue::Arr(node.attributes.iter().map(|(name, value)| SazValue::Obj(vec![
            ("name".into(), SazValue::Str(name.clone())),
            ("value".into(), SazValue::Str(value.clone())),
        ])).collect())),
        ("children".into(), SazValue::Arr(node.children.iter().map(xml_saz).collect())),
    ])
}

fn saz_http_value(path: &str, message: SazHttpMessage, request: bool) -> SazValue {
    let headers = SazValue::Arr(message.headers.into_iter().map(|(name, value)| SazValue::Obj(vec![
        ("name".into(), SazValue::Str(name)),
        ("value".into(), SazValue::Str(value)),
    ])).collect());
    let mut fields = vec![("member".into(), SazValue::Str(path.to_string()))];
    if request {
        fields.push(("method".into(), SazValue::Str(message.method)));
        fields.push(("url".into(), SazValue::Str(message.url)));
        fields.push(("http_version".into(), SazValue::Str(message.version)));
    } else {
        fields.push(("http_version".into(), SazValue::Str(message.version)));
        fields.push(("status".into(), SazValue::Str(message.status)));
        fields.push(("reason".into(), SazValue::Str(message.reason)));
    }
    fields.push(("headers".into(), headers));
    fields.push(("body".into(), SazValue::Bytes(message.body)));
    SazValue::Obj(fields)
}

fn saz_session_kind(suffix: &str) -> Option<&'static str> {
    match suffix {
        "c.txt" => Some("request"),
        "s.txt" => Some("response"),
        "m.xml" => Some("metadata"),
        "w.txt" => Some("websocket"),
        "g.txt" => Some("grpc"),
        _ => None,
    }
}

fn project_saz_capture(bytes: &[u8], disk_offsets: &[u64], max_input: u64, budget: &CaptureBudget, sensitive: &[String]) -> std::result::Result<Json, String> {
    ensure_budget(budget)?;
    let entries = saz_read_central_with_disks(bytes, disk_offsets)?;
    let mut seen = Vec::new();
    let mut inventory = Vec::new();
    let mut declared: u64 = 0;
    struct Piece { index: usize, source_path: String, kind: &'static str }
    let mut groups: Vec<(String, Vec<Piece>)> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if seen.iter().any(|path: &String| path == &entry.logical_path) {
            return Err(SAZ_DUP.into());
        }
        seen.push(entry.logical_path.clone());
        if entry.encrypted {
            return Err(SAZ_ENCRYPTED.into());
        }
        if entry.symlink {
            return Err(SAZ_LINK.into());
        }
        if !entry.directory {
            if entry.uncompressed > i64::MAX as u64 {
                return Err(SAZ_SIZE.into());
            }
            declared = declared.saturating_add(entry.uncompressed);
            if declared > max_input {
                return Err(format!("SAZ expanded members exceed max_input_bytes ({max_input} bytes); raise that per-call allowance and retry."));
            }
        }
        let mut item = vec![
            ("path".to_string(), SazValue::Str(entry.source_path.clone())),
        ];
        if entry.logical_path != entry.source_path {
            item.push(("logical_path".to_string(), SazValue::Str(entry.logical_path.clone())));
        }
        item.push(("kind".to_string(), SazValue::Str(if entry.directory { "directory".into() } else { "file".into() })));
        item.push(("bytes".to_string(), if entry.directory { SazValue::Null } else { SazValue::Num(entry.uncompressed) }));
        if !entry.limitations.is_empty() {
            item.push(("limitations".to_string(), SazValue::Arr(entry.limitations.iter().map(|line| SazValue::Str(line.clone())).collect())));
        }
        let root_directory = entry.directory && (entry.logical_path.is_empty() || entry.logical_path == ".");
        if !root_directory {
            inventory.push(SazValue::Obj(item));
        }
        if entry.directory {
            continue;
        }
        if let Some(rest) = entry.logical_path.strip_prefix("raw/") {
            if let Some((session_id, suffix)) = rest.split_once('_') {
                if !session_id.is_empty() && session_id.bytes().all(|byte| byte.is_ascii_digit()) {
                    if let Some(kind) = saz_session_kind(suffix) {
                        if let Some(group) = groups.iter_mut().find(|(id, _)| id == session_id) {
                            group.1.push(Piece { index, source_path: entry.source_path.clone(), kind });
                        } else {
                            groups.push((session_id.to_string(), vec![Piece { index, source_path: entry.source_path.clone(), kind }]));
                        }
                        continue;
                    }
                }
            }
            return Err(SAZ_RAW.into());
        }
    }
    if groups.is_empty() {
        return Err(SAZ_NONE.into());
    }
    let mut records = Vec::new();
    for (ordinal, (_session_id, pieces)) in groups.iter().enumerate() {
        ensure_budget(budget)?;
        let mut source_fields = vec![
            ("session_id".into(), SazValue::Str(_session_id.clone())),
            ("request".into(), SazValue::Null),
            ("response".into(), SazValue::Null),
            ("metadata".into(), SazValue::Null),
            ("websocket".into(), SazValue::Null),
            ("grpc".into(), SazValue::Null),
        ];
        let mut limitations = Vec::new();
        let mut members = Vec::new();
        for piece in pieces {
            let entry = &entries[piece.index];
            limitations.extend(entry.limitations.iter().cloned());
            members.push(js_str(&piece.source_path));
            let payload = saz_read_member(bytes, entry, budget)?;
            if piece.kind == "request" || piece.kind == "response" {
                if payload.is_empty() {
                    limitations.push(format!("The stored {} member is empty (zero bytes); the {} is reported as null.", piece.kind, piece.kind));
                    continue;
                }
                let message = saz_decode_http(&payload, piece.kind == "request")?;
                let value = saz_http_value(&piece.source_path, message, piece.kind == "request");
                if let Some(slot) = source_fields.iter_mut().find(|(key, _)| key == piece.kind) {
                    slot.1 = value;
                }
            } else if piece.kind == "metadata" {
                let document = saz_decode_metadata(&payload, budget.max_depth)?;
                if let Some(slot) = source_fields.iter_mut().find(|(key, _)| key == "metadata") {
                    slot.1 = SazValue::Obj(vec![
                        ("member".into(), SazValue::Str(piece.source_path.clone())),
                        ("document".into(), xml_saz(&document)),
                    ]);
                }
            } else if let Some(slot) = source_fields.iter_mut().find(|(key, _)| key == piece.kind) {
                slot.1 = SazValue::Obj(vec![
                    ("member".into(), SazValue::Str(piece.source_path.clone())),
                    ("messages".into(), SazValue::Bytes(payload)),
                ]);
            }
        }
        let source = SazValue::Obj(source_fields);
        let (reported, redactions, binary_fields) = project_saz_tree(&source, sensitive, budget.max_depth)?;
        records.push(js_obj(vec![
            ("ordinal", js_num(ordinal as u64)),
            ("location", js_obj(vec![
                ("kind", js_str("archive-members")),
                ("members", js_arr(members)),
            ])),
            ("reported", reported),
            ("binary_fields", js_arr(binary_fields)),
            ("numeric_literals", js_arr(Vec::new())),
            ("redactions", js_arr(redactions)),
            ("limitations", js_arr(limitations.into_iter().map(|line| js_str(&line)).collect())),
        ]));
    }
    let container_source = SazValue::Obj(vec![("members".into(), SazValue::Arr(inventory))]);
    let (container_reported, container_redactions, _) = project_saz_tree(&container_source, sensitive, budget.max_depth)?;
    Ok(js_obj(vec![
        ("decoder", js_obj(vec![
            ("id", js_str("fiddler-saz")),
            ("name", js_str("REA Fiddler SAZ capture adapter")),
            ("version", js_str("1;zip.js@2.15.0;xmldom@0.9.12")),
        ])),
        ("container", js_obj(vec![
            ("reported", container_reported),
            ("numeric_literals", js_arr(Vec::new())),
            ("redactions", js_arr(container_redactions)),
            ("records_pointer", Null),
        ])),
        ("total_records", js_num(records.len() as u64)),
        ("records", js_arr(records)),
    ]))
}

fn capture_memory_sentence() -> String {
    "HAR/SAZ/qlog use a 192 MiB Node old-generation heap (source default). The effective REA_CAPTURE_DECODER_OLD_GENERATION_MIB value is 192 MiB (source default; default 192 MiB, floor 8 MiB, maximum 16384 MiB). On Node.js the decoder passes --max-old-space-size=192 and removes inherited NODE_OPTIONS, so additional host memory and NODE_OPTIONS do not raise this heap. The 8 MiB semi-space stays fixed. On Bun the V8 flags are ignored. Windows limits the decoder's committed memory to this value plus a 512 MiB reserve. Other Bun hosts enforce no decoder heap limit. Set REA_CAPTURE_DECODER_OLD_GENERATION_MIB in the environment that starts the next REA invocation. It must be a decimal integer from 8 to 16384.".into()
}

fn file_identity(digest: &str) -> Json {
    js_obj(vec![
        ("kind", js_str("file")),
        ("sha256", js_str(digest)),
        ("format", js_str("file")),
        ("architecture", Null),
        ("selection", Null),
    ])
}

fn capture_evidence(operation: &str, provider: Json, parameters: Json, result: Json, limitations: Vec<String>, identity: Json, name: &str, path: &str) -> Json {
    let subject = js_obj(vec![
        ("identity", identity.clone()),
        ("name", js_str(name)),
        ("local_path", js_str(path)),
    ]);
    let limits = js_arr(limitations.iter().map(|item| js_str(item)).collect());
    let locations = js_arr(vec![js_obj(vec![("kind", js_str("artifact-path")), ("path", js_str(path))])]);
    let links = js_arr(Vec::new());
    let semantic = js_obj(vec![
        ("subject", identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.analysis")),
        ("operation", js_str(operation)),
        ("parameters", parameters.clone()),
        ("raw_result", Null),
        ("normalized_result", result.clone()),
        ("confidence", js_str("observed")),
        ("authority", js_str("historical-reference")),
        ("environment", Null),
        ("limitations", limits.clone()),
        ("relationship_coverage", Null),
        ("locations", locations.clone()),
        ("evidence_links", links.clone()),
    ]);
    let body = js_obj(vec![
        ("evidence_id", js_str(&format!("ev_{}", digest_json(&semantic)))),
        ("evidence_format", js_num(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", js_str("rea.analysis")),
        ("operation", js_str(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", js_str("observed")),
        ("authority", js_str("historical-reference")),
        ("environment", Null),
        ("limitations", limits),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", links),
        ("caller_input_path", js_str(path)),
    ]);
    remember_evidence(&body);
    body
}

fn protobuf_parameter(value: &Json) -> std::result::Result<Json, String> {
    let map = as_map(value)?;
    let framing = opt_text(map, "framing")?.unwrap_or("auto");
    if !matches!(framing, "auto" | "raw" | "grpc" | "grpc-web" | "grpc-web-text") {
        return Err("protobuf.framing is outside the allowed set".into());
    }
    let mut fields = vec![("framing", js_str(framing))];
    if map.contains_key("body_pointers") {
        let pointers = string_list(map, "body_pointers")?;
        fields.push(("body_pointers", js_arr(pointers.iter().map(|item| js_str(item)).collect())));
    }
    if let Some(schema) = map.get("schema") {
        let schema_map = as_map(schema)?;
        fields.push(("schema", js_obj(vec![
            ("descriptor_set_path", js_str(text_field(schema_map, "descriptor_set_path")?)),
            ("message_type", js_str(text_field(schema_map, "message_type")?)),
        ])));
    }
    Ok(js_obj(fields))
}

struct MimeDecision {
    ok: bool,
    framing: Option<String>,
    declared_framing: Option<String>,
    key: Option<String>,
    issue: Option<String>,
}

#[derive(Clone)]
struct BodyMeta {
    content_type: Option<String>,
    mime_ok: bool,
    mime_issue: Option<String>,
    automatic: Option<String>,
    declared_framing: Option<String>,
    content_type_known: bool,
    http_identity_known: bool,
    http_coding_known: bool,
}

#[derive(Clone)]
struct PreparedBody {
    pointer: String,
    bytes: Vec<u8>,
    declared_len: i64,
    sha: String,
    state: String,
    meta: BodyMeta,
}

fn mime_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'-')
}

fn protobuf_essence_framing(essence: &str) -> Option<&'static str> {
    match essence {
        "application/grpc" | "application/grpc+proto" => Some("grpc"),
        "application/grpc-web" | "application/grpc-web+proto" => Some("grpc-web"),
        "application/grpc-web-text" | "application/grpc-web-text+proto" => Some("grpc-web-text"),
        "application/x-protobuf" | "application/protobuf" | "application/vnd.google.protobuf" => Some("raw"),
        _ => None,
    }
}

fn mime_invalid(framing: Option<String>, reason: &str) -> MimeDecision {
    MimeDecision {
        ok: false,
        framing: None,
        declared_framing: framing,
        key: None,
        issue: Some(format!("Selected body has an invalid MIME declaration ({reason}); automatic protobuf applicability is unknown.")),
    }
}

fn quoted_mime_byte(byte: u8) -> bool {
    byte == b'\t' || byte == b' ' || byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte) || byte >= 0x80
}

fn quoted_pair_byte(byte: u8) -> bool {
    byte == b'\t' || byte == b' ' || (0x21..=0x7e).contains(&byte) || byte >= 0x80
}

fn parse_mime_parameter(bytes: &[u8], start: usize) -> Option<(String, String, usize)> {
    let mut index = start;
    let name_at = index;
    while index < bytes.len() && mime_token(bytes[index]) {
        index += 1;
    }
    if index == name_at || index >= bytes.len() || bytes[index] != b'=' {
        return None;
    }
    let name = String::from_utf8_lossy(&bytes[name_at..index]).into_owned();
    index += 1;
    if index >= bytes.len() {
        return None;
    }
    if bytes[index] == b'"' {
        index += 1;
        let mut value = String::new();
        loop {
            if index >= bytes.len() {
                return None;
            }
            let byte = bytes[index];
            if byte == b'"' {
                index += 1;
                break;
            }
            if byte == b'\\' {
                index += 1;
                if index >= bytes.len() || !quoted_pair_byte(bytes[index]) {
                    return None;
                }
                value.push(bytes[index] as char);
                index += 1;
                continue;
            }
            if !quoted_mime_byte(byte) {
                return None;
            }
            value.push(byte as char);
            index += 1;
        }
        return Some((name, value, index));
    }
    let value_at = index;
    while index < bytes.len() && mime_token(bytes[index]) {
        index += 1;
    }
    if index == value_at {
        return None;
    }
    Some((name, String::from_utf8_lossy(&bytes[value_at..index]).into_owned(), index))
}

fn protobuf_media_type(value: Option<&str>) -> MimeDecision {
    let Some(value) = value else {
        return MimeDecision { ok: true, framing: None, declared_framing: None, key: None, issue: None };
    };
    let bytes = value.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'\t') {
        at += 1;
    }
    let type_at = at;
    while at < bytes.len() && mime_token(bytes[at]) {
        at += 1;
    }
    if at == type_at || at >= bytes.len() || bytes[at] != b'/' {
        return mime_invalid(None, "malformed media type");
    }
    let type_end = at;
    at += 1;
    let sub_at = at;
    while at < bytes.len() && mime_token(bytes[at]) {
        at += 1;
    }
    if at == sub_at {
        return mime_invalid(None, "malformed media type");
    }
    let essence = format!(
        "{}/{}",
        value[type_at..type_end].to_ascii_lowercase(),
        value[sub_at..at].to_ascii_lowercase()
    );
    let framing = protobuf_essence_framing(&essence).map(|item| item.to_string());
    let mut encoding = None;
    let mut charset = None;
    let mut version = None;
    while at < bytes.len() {
        while at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'\t') {
            at += 1;
        }
        if at == bytes.len() {
            break;
        }
        if bytes[at] != b';' {
            return mime_invalid(framing.clone(), "malformed media-type parameters");
        }
        at += 1;
        while at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'\t') {
            at += 1;
        }
        if at == bytes.len() || bytes[at] == b';' {
            continue;
        }
        let Some((name, decoded, next)) = parse_mime_parameter(bytes, at) else {
            return mime_invalid(framing.clone(), "malformed media-type parameters");
        };
        at = next;
        let name = name.to_ascii_lowercase();
        if !matches!(name.as_str(), "encoding" | "charset" | "version") {
            continue;
        }
        let slot = match name.as_str() {
            "encoding" => &mut encoding,
            "charset" => &mut charset,
            _ => &mut version,
        };
        if slot.as_ref().is_some_and(|previous| previous != &decoded) {
            return mime_invalid(framing.clone(), &format!("conflicting {name} parameters"));
        }
        *slot = Some(decoded);
    }
    if framing.as_deref() == Some("raw")
        && ((encoding.as_ref().is_some_and(|item| item != "binary")) || charset.is_some() || version.is_some())
    {
        return MimeDecision {
            ok: false,
            framing: None,
            declared_framing: framing,
            key: None,
            issue: Some("Selected binary Protobuf MIME profile has an illegal encoding, charset or reserved version parameter; retained bytes were not automatically interpreted. Select explicit framing to interpret the bytes independently of that declaration.".into()),
        };
    }
    let enc = if framing.as_deref() == Some("raw") {
        encoding.as_deref().map(json_quote).unwrap_or_else(|| "\"binary\"".into())
    } else {
        encoding.as_deref().map(json_quote).unwrap_or_else(|| "null".into())
    };
    let key = format!(
        "[{},{},{},{}]",
        json_quote(&essence),
        enc,
        charset.as_deref().map(json_quote).unwrap_or_else(|| "null".into()),
        version.as_deref().map(json_quote).unwrap_or_else(|| "null".into())
    );
    MimeDecision { ok: true, framing: framing.clone(), declared_framing: framing, key: Some(key), issue: None }
}

fn identity_coding(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && (bytes[start] == b' ' || bytes[start] == b'\t') {
        start += 1;
    }
    while end > start && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        end -= 1;
    }
    bytes[start..end].eq_ignore_ascii_case(b"identity")
}

struct HeaderRollup {
    values: BTreeMap<String, Option<String>>,
    names_known: bool,
    profile: MimeDecision,
    declared_framing: Option<String>,
}

fn rollup_headers(headers: &[(String, String)]) -> HeaderRollup {
    let mut values: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut profile = protobuf_media_type(None);
    let mut declared_framing = None;
    for (name, value) in headers {
        let key = name.to_ascii_lowercase();
        let known = Some(value.clone());
        if key == "content-type" {
            let next = protobuf_media_type(Some(value));
            let next_declared = if next.ok { next.framing.clone() } else { next.declared_framing.clone() };
            let first = !values.contains_key(&key);
            let previous = values.get(&key).cloned().unwrap_or(None);
            let agrees = previous.is_some() && profile.ok && next.ok && profile.key == next.key;
            declared_framing = if first || declared_framing == next_declared { next_declared } else { None };
            if first {
                values.insert(key, known);
                profile = next;
            } else if !agrees {
                values.insert(key, None);
                profile = protobuf_media_type(None);
            }
            continue;
        }
        let first = !values.contains_key(&key);
        let previous = values.get(&key).cloned().unwrap_or(None);
        if first {
            values.insert(key, known);
        } else if !(previous.is_some() && previous == known) {
            values.insert(key, None);
        }
    }
    HeaderRollup { values, names_known: true, profile, declared_framing }
}

fn header_known(rollup: &HeaderRollup, name: &str) -> bool {
    !rollup.values.contains_key(name) || rollup.values.get(name).and_then(|item| item.as_ref()).is_some()
}

fn meta_from_rollup(rollup: &HeaderRollup) -> BodyMeta {
    let content_type = rollup.values.get("content-type").and_then(|item| item.clone());
    let present = rollup.values.contains_key("content-type");
    BodyMeta {
        automatic: if rollup.profile.ok { rollup.profile.framing.clone() } else { None },
        mime_ok: rollup.profile.ok,
        mime_issue: rollup.profile.issue.clone(),
        declared_framing: rollup.declared_framing.clone(),
        content_type_known: content_type.is_some() || (rollup.names_known && !present),
        http_coding_known: rollup.names_known && header_known(rollup, "content-encoding") && header_known(rollup, "transfer-encoding"),
        http_identity_known: rollup.names_known
            && ["content-encoding", "transfer-encoding"].into_iter().all(|name| {
                !rollup.values.contains_key(name) || identity_coding(rollup.values.get(name).and_then(|item| item.as_deref()).unwrap_or(""))
            }),
        content_type,
    }
}

fn har_header_pairs(message: &Json) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let Some(headers) = message.get("headers").ok().and_then(|item| item.array().ok()) else { return pairs };
    for item in headers {
        let Ok(name) = item.get("name").and_then(|entry| entry.text()) else { continue };
        let Ok(value) = item.get("value").and_then(|entry| entry.text()) else { continue };
        pairs.push((name.to_string(), value.to_string()));
    }
    pairs
}

fn har_body_meta(reported: &Json, pointer: &str) -> Option<BodyMeta> {
    let (side, field) = if pointer == "/request/postData/text" {
        ("request", "postData")
    } else if pointer == "/response/content/text" {
        ("response", "content")
    } else {
        return None;
    };
    let message = reported.get(side).ok()?;
    let content = message.get(field).ok()?;
    let content_type = match content.get("mimeType").ok() {
        Some(Str(text)) => Some(text.clone()),
        _ => None,
    };
    let profile = protobuf_media_type(content_type.as_deref());
    let header_declared = rollup_headers(&har_header_pairs(message)).declared_framing;
    let declared = if content_type.is_none() {
        header_declared
    } else if profile.ok {
        profile.framing.clone()
    } else {
        profile.declared_framing.clone()
    };
    Some(BodyMeta {
        automatic: if profile.ok { profile.framing.clone() } else { None },
        mime_ok: profile.ok,
        mime_issue: profile.issue.clone(),
        declared_framing: declared,
        content_type_known: content_type.is_some(),
        http_identity_known: true,
        http_coding_known: true,
        content_type,
    })
}

fn credential_header_name(bytes: &[u8]) -> bool {
    const NAMES: &[&[u8]] = &[b"authorization", b"proxy-authorization", b"cookie", b"set-cookie"];
    NAMES.iter().any(|name| {
        bytes.len() == name.len()
            && bytes.iter().zip(name.iter()).all(|(byte, expected)| {
                let lower = if byte.is_ascii_uppercase() { byte.to_ascii_lowercase() } else { *byte };
                lower == *expected
            })
    })
}

fn read_grpc_frame(data: &[u8], at: usize, framing: &str) -> Option<(u8, usize, usize)> {
    if data.len().saturating_sub(at) < 5 {
        return None;
    }
    let flags = data[at];
    if (framing == "grpc" && flags != 0 && flags != 1) || (flags & !0x81) != 0 {
        return None;
    }
    let length = u32::from_be_bytes([data[at + 1], data[at + 2], data[at + 3], data[at + 4]]) as usize;
    if length > data.len() - at - 5 {
        return None;
    }
    let payload = at + 5;
    Some((flags, payload, payload + length))
}

fn protobuf_body_exclusion(data: &[u8], framing: &str, sensitive: &[String]) -> (bool, Option<&'static str>) {
    if sensitive_byte_hit(data, sensitive) {
        return (true, Some("explicit-sensitive-value"));
    }
    if framing == "raw" || framing == "grpc" {
        return (true, None);
    }
    let mut at = 0usize;
    let mut credentials_checked = true;
    while at < data.len() {
        let Some((flags, payload, end)) = read_grpc_frame(data, at, framing) else {
            credentials_checked = false;
            break;
        };
        if flags == 129 {
            credentials_checked = false;
        }
        if flags == 128 {
            let mut start = payload;
            let mut index = payload;
            while index <= end {
                if index != end && data[index] != 10 {
                    index += 1;
                    continue;
                }
                let mut colon = start;
                while colon < index && data[colon] != b':' {
                    colon += 1;
                }
                if colon < index && credential_header_name(&data[start..colon]) {
                    return (true, Some("transport-credential"));
                }
                start = index + 1;
                index += 1;
            }
        }
        at = end;
    }
    (credentials_checked, None)
}

fn grpc_web_trailer_error(bytes: &[u8]) -> Option<String> {
    let mut start = 0usize;
    while start <= bytes.len() {
        let mut end = start;
        let mut separator = false;
        while end + 1 < bytes.len() {
            if bytes[end] == 13 && bytes[end + 1] == 10 {
                separator = true;
                break;
            }
            end += 1;
        }
        let line_end = if separator { end } else { bytes.len() };
        if line_end == start {
            if !separator {
                break;
            }
            if end + 2 < bytes.len() {
                return Some("gRPC-web trailer block has bytes after a blank line".into());
            }
            break;
        }
        let mut colon = start;
        while colon < line_end && bytes[colon] != b':' {
            colon += 1;
        }
        if colon == start || colon == line_end {
            return Some("gRPC-web trailer header names must be lower-case HTTP field names".into());
        }
        if bytes[start..colon].iter().any(|byte| !trailer_name_byte(*byte)) {
            return Some("gRPC-web trailer header names must be lower-case HTTP field names".into());
        }
        let mut value_at = colon + 1;
        while value_at < line_end && (bytes[value_at] == 9 || bytes[value_at] == 32) {
            value_at += 1;
        }
        if bytes[value_at..line_end].iter().any(|byte| *byte <= 8 || (10..=31).contains(byte) || *byte == 127) {
            return Some("gRPC-web trailer field value contains a forbidden control character".into());
        }
        if !separator {
            break;
        }
        start = end + 2;
    }
    None
}

fn trailer_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn unescape_pointer(token: &str) -> String {
    let bytes = token.as_bytes();
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'~' && index + 1 < bytes.len() && (bytes[index + 1] == b'0' || bytes[index + 1] == b'1') {
            out.push(if bytes[index + 1] == b'1' { '/' } else { '~' });
            index += 2;
        } else {
            out.push(bytes[index] as char);
            index += 1;
        }
    }
    out
}

fn null_json_pointer(value: &mut Json, pointer: &str) {
    let parts: Vec<String> = pointer.split('/').skip(1).map(unescape_pointer).collect();
    null_pointer_parts(value, &parts);
}

fn null_pointer_parts(value: &mut Json, parts: &[String]) {
    if parts.is_empty() {
        return;
    }
    if parts.len() == 1 {
        match value {
            Obj(map) => {
                if map.contains_key(&parts[0]) {
                    map.insert(parts[0].clone(), Null);
                }
            }
            Arr(items) => {
                if let Ok(index) = parts[0].parse::<usize>() {
                    if let Some(slot) = items.get_mut(index) {
                        *slot = Null;
                    }
                }
            }
            _ => {}
        }
        return;
    }
    let child = match value {
        Obj(map) => map.get_mut(&parts[0]),
        Arr(items) => parts[0].parse::<usize>().ok().and_then(|index| items.get_mut(index)),
        _ => None,
    };
    if let Some(child) = child {
        null_pointer_parts(child, &parts[1..]);
    }
}

fn push_record_limitation(record: &mut Json, sentence: &str) {
    if let Obj(fields) = record {
        if let Some(Arr(items)) = fields.get_mut("limitations") {
            items.push(js_str(sentence));
            return;
        }
        fields.insert("limitations".into(), js_arr(vec![js_str(sentence)]));
    }
}

fn redact_record_body(record: &mut Json, pointer: &str, reason: &str) {
    if let Obj(fields) = record {
        if let Some(Arr(bins)) = fields.get_mut("binary_fields") {
            for field in bins.iter_mut() {
                if field.get("pointer").and_then(|item| item.text()).ok() == Some(pointer) {
                    if let Obj(map) = field {
                        map.insert("state".into(), js_str("redacted"));
                        map.insert("content_base64".into(), Null);
                        map.insert("bytes".into(), Null);
                        map.insert("sha256".into(), Null);
                    }
                }
            }
        }
        if let Some(reported) = fields.get_mut("reported") {
            null_json_pointer(reported, pointer);
        }
        let redaction = js_obj(vec![("pointer", js_str(pointer)), ("reason", js_str(reason))]);
        if let Some(Arr(items)) = fields.get_mut("redactions") {
            items.push(redaction);
        } else {
            fields.insert("redactions".into(), js_arr(vec![redaction]));
        }
    }
}

fn repair_grpc_web_trailers(decoding: &mut Json, body: &[u8]) {
    let framing = decoding.get("framing").and_then(|item| item.text()).unwrap_or("").to_string();
    if framing != "grpc-web" && framing != "grpc-web-text" {
        return;
    }
    let mut failed = false;
    if let Obj(map) = decoding {
        if let Some(Arr(frames)) = map.get_mut("frames") {
            for frame in frames.iter_mut() {
                let kind = frame.get("kind").and_then(|item| item.text()).unwrap_or("");
                let status = frame.get("status").and_then(|item| item.text()).unwrap_or("");
                let compressed = matches!(frame.get("compressed").ok(), Some(Bool(true)));
                if kind != "trailer" || compressed || status != "complete" {
                    continue;
                }
                let offset = frame.get("payload_offset").ok().and_then(json_i64).unwrap_or(0).max(0) as usize;
                let length = frame.get("bytes").ok().and_then(json_i64).unwrap_or(0).max(0) as usize;
                let Some(payload) = body.get(offset..offset.saturating_add(length)) else { continue };
                if let Some(reason) = grpc_web_trailer_error(payload) {
                    if let Obj(frame_map) = frame {
                        frame_map.insert("status".into(), js_str("partial"));
                        frame_map.insert("error".into(), js_obj(vec![
                            ("offset", js_num(offset as u64)),
                            ("reason", js_str(&reason)),
                        ]));
                        frame_map.insert("trailers".into(), js_arr(Vec::new()));
                    }
                    failed = true;
                }
            }
        }
        if failed {
            map.insert("status".into(), js_str("partial"));
        }
    }
}

struct BodyDecision {
    incomplete: bool,
    publish: bool,
    limitations: Vec<String>,
    redact: Option<&'static str>,
    framing: Option<String>,
}

fn admit_one_body(meta: &BodyMeta, body: &PreparedBody, options_framing: &str, sensitive: &[String], descriptor_sha: &str) -> std::result::Result<BodyDecision, String> {
    let automatic = options_framing == "auto";
    if body.state != "retained" {
        return Ok(BodyDecision { incomplete: true, publish: false, limitations: Vec::new(), redact: None, framing: None });
    }
    let mut limitations = Vec::new();
    let mut incomplete = false;
    if !meta.mime_ok {
        if automatic {
            incomplete = true;
        }
        if let Some(issue) = &meta.mime_issue {
            limitations.push(issue.clone());
        }
    }
    if automatic && !meta.content_type_known && body.declared_len > 0 {
        incomplete = true;
        limitations.push("Selected body's MIME metadata is excluded, conflicting or unavailable, so automatic protobuf framing applicability is unknown; its retained bytes were not interpreted. Select explicit framing to decode them.".into());
    }
    let framing = if automatic {
        meta.automatic.clone().or_else(|| meta.declared_framing.clone())
    } else {
        Some(options_framing.to_string())
    };
    let Some(framing) = framing else {
        return Ok(BodyDecision { incomplete, publish: false, limitations, redact: None, framing: None });
    };
    if body.bytes.len() as i64 != body.declared_len || sha256_hex(&body.bytes) != body.sha {
        return Err("Retained protobuf bytes contradict their source descriptor".into());
    }
    let (checked, excluded) = protobuf_body_exclusion(&body.bytes, &framing, sensitive);
    let (declared_checked, declared_excluded) = if excluded.is_none() {
        match meta.declared_framing.as_deref() {
            Some(declared) if declared != framing => protobuf_body_exclusion(&body.bytes, declared, sensitive),
            _ => (true, None),
        }
    } else {
        (true, None)
    };
    if let Some(reason) = excluded.or(declared_excluded) {
        incomplete = true;
        return Ok(BodyDecision { incomplete, publish: false, limitations, redact: Some(reason), framing: Some(framing) });
    }
    if !meta.http_coding_known && (!checked || !declared_checked) {
        return Err("Credential inspection could not complete while HTTP coding metadata was unavailable; unchecked capture bodies were withheld.".into());
    }
    if !meta.http_identity_known {
        incomplete = true;
        limitations.push("Selected protobuf body's HTTP content/transfer coding is encoded or unknown, so identity is not established; its exact stored bytes remain opaque.".into());
        return Ok(BodyDecision { incomplete, publish: false, limitations, redact: None, framing: Some(framing) });
    }
    if automatic && (!meta.mime_ok || !meta.content_type_known) {
        return Ok(BodyDecision { incomplete, publish: false, limitations, redact: None, framing: Some(framing) });
    }
    if sensitive.iter().any(|literal| {
        !literal.is_empty() && (body.pointer.contains(literal.as_str()) || body.sha.contains(literal.as_str()) || (!descriptor_sha.is_empty() && descriptor_sha.contains(literal.as_str())))
    }) {
        incomplete = true;
        return Ok(BodyDecision { incomplete, publish: false, limitations, redact: None, framing: Some(framing) });
    }
    Ok(BodyDecision { incomplete, publish: true, limitations, redact: None, framing: Some(framing) })
}

fn split_saz_http(bytes: &[u8], request: bool) -> Option<(Vec<(String, String)>, Vec<u8>)> {
    let crlf = bytes.windows(4).position(|window| window == b"\r\n\r\n");
    let prefix = crlf.unwrap_or(bytes.len());
    let lf = bytes[..prefix].windows(2).position(|window| window == b"\n\n");
    let (boundary, width, crlf_headers) = if let Some(crlf_at) = crlf {
        if lf.is_none_or(|at| crlf_at < at) {
            (crlf_at, 4usize, true)
        } else {
            (lf.unwrap_or(0), 2usize, false)
        }
    } else if let Some(lf_at) = lf {
        (lf_at, 2usize, false)
    } else {
        return None;
    };
    let header_text = String::from_utf8_lossy(&bytes[..boundary]);
    let mut lines = header_text.split(if crlf_headers { "\r\n" } else { "\n" });
    let start = lines.next().unwrap_or("");
    let start_ok = if request {
        let mut parts = start.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");
        !method.is_empty() && !target.is_empty() && version.starts_with("HTTP/")
    } else {
        let mut parts = start.split_whitespace();
        let version = parts.next().unwrap_or("");
        let status = parts.next().unwrap_or("");
        version.starts_with("HTTP/") && status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit())
    };
    if !start_ok {
        return None;
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            let previous = headers.last_mut()?;
            previous.1.push_str(if crlf_headers { "\r\n" } else { "\n" });
            previous.1.push_str(line);
            continue;
        }
        let colon = line.find(':')?;
        let delimiter = if colon == 0 { line[1..].find(':').map(|at| at + 1).unwrap_or(0) } else { colon };
        if delimiter < 1 {
            return None;
        }
        let name = &line[..delimiter];
        if !saz_header_name(name) {
            return None;
        }
        headers.push((name.to_string(), line[delimiter + 1..].to_string()));
    }
    Some((headers, bytes[boundary + width..].to_vec()))
}

fn saz_header_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let token = if bytes[0] == b':' { &bytes[1..] } else { bytes };
    !token.is_empty() && token.iter().all(|byte| mime_token(*byte))
}

fn saz_prepared_bodies(capture: &[u8], disk_offsets: &[u64], budget: &CaptureBudget) -> std::result::Result<BTreeMap<i64, Vec<PreparedBody>>, String> {
    let entries = saz_read_central_with_disks(capture, disk_offsets)?;
    let mut pairs: BTreeMap<String, (Option<Vec<u8>>, Option<Vec<u8>>)> = BTreeMap::new();
    for entry in &entries {
        if entry.directory { continue; }
        let lower = entry.source_path.replace('\\', "/");
        let Some(stem) = lower.strip_prefix("raw/") else { continue };
        if let Some(id) = stem.strip_suffix("_c.txt") {
            pairs.entry(id.to_string()).or_default().0 = Some(saz_read_member(capture, entry, budget)?);
        } else if let Some(id) = stem.strip_suffix("_s.txt") {
            pairs.entry(id.to_string()).or_default().1 = Some(saz_read_member(capture, entry, budget)?);
        }
    }
    let mut out = BTreeMap::new();
    for (ordinal, (_id, (request, response))) in pairs.into_iter().enumerate() {
        let mut bodies = Vec::new();
        if let Some(bytes) = request {
            if let Some((headers, body)) = split_saz_http(&bytes, true) {
                let rollup = rollup_headers(&headers);
                bodies.push(PreparedBody {
                    pointer: "/request/body".into(),
                    declared_len: body.len() as i64,
                    sha: sha256_hex(&body),
                    state: "retained".into(),
                    meta: meta_from_rollup(&rollup),
                    bytes: body,
                });
            }
        }
        if let Some(bytes) = response {
            if let Some((headers, body)) = split_saz_http(&bytes, false) {
                let rollup = rollup_headers(&headers);
                bodies.push(PreparedBody {
                    pointer: "/response/body".into(),
                    declared_len: body.len() as i64,
                    sha: sha256_hex(&body),
                    state: "retained".into(),
                    meta: meta_from_rollup(&rollup),
                    bytes: body,
                });
            }
        }
        out.insert(ordinal as i64, bodies);
    }
    Ok(out)
}

fn har_prepared_bodies(record: &Json) -> std::result::Result<Vec<PreparedBody>, String> {
    let mut bodies = Vec::new();
    let Some(fields) = record.get("binary_fields").ok().and_then(|item| item.array().ok()) else { return Ok(bodies) };
    let reported = record.get("reported").unwrap_or(&Null);
    for field in fields {
        let pointer = field.get("pointer").and_then(|item| item.text()).unwrap_or("").to_string();
        let Some(meta) = har_body_meta(reported, &pointer) else { continue };
        let state = field.get("state").and_then(|item| item.text()).unwrap_or("").to_string();
        let sha = field.get("sha256").and_then(|item| item.text()).unwrap_or("").to_string();
        let declared_len = field.get("bytes").ok().and_then(json_i64).unwrap_or(0);
        let bytes = if state == "retained" {
            let text = field.get("content_base64").and_then(|item| item.text()).unwrap_or("");
            base64_decode(text).map_err(|_| "Retained protobuf bytes contradict their source descriptor".to_string())?
        } else {
            Vec::new()
        };
        bodies.push(PreparedBody { pointer, bytes, declared_len, sha, state, meta });
    }
    Ok(bodies)
}

fn decode_admitted_body(body: &PreparedBody, framing: &str, protobuf: &Json, max_input_bytes: u64, budget: &CaptureBudget) -> std::result::Result<Json, String> {
    let map = as_map(protobuf)?;
    let descriptor = map.get("schema").ok_or("protobuf.schema is required when protobuf is set")?;
    let descriptor_map = as_map(descriptor)?;
    let descriptor_path = text_field(descriptor_map, "descriptor_set_path")?;
    let message_type = text_field(descriptor_map, "message_type")?;
    let descriptor_bytes = read_limited(descriptor_path, max_input_bytes).map_err(|error| format!("protobuf: {error}"))?;
    let fields = descriptor_fields(&descriptor_bytes, message_type, budget.max_depth.min(MAX_DESCRIPTOR_DEPTH))?;
    protobuf_decoding_object(framing, &body.bytes, &fields, descriptor_path, message_type, &descriptor_bytes, &body.pointer, body.meta.content_type.as_deref())
}

fn finish_protobuf_admission(payload: &mut Json, protobuf: &Json, format: &str, sensitive: &[String], capture: &[u8], disk_offsets: &[u64], max_input_bytes: u64, budget: &CaptureBudget) -> std::result::Result<bool, String> {
    let map = as_map(protobuf).ok();
    let options_framing = map.and_then(|item| opt_text(item, "framing").ok().flatten()).unwrap_or("auto").to_string();
    let pointers = map.map(|item| string_list(item, "body_pointers").unwrap_or_default()).unwrap_or_default();
    let descriptor_sha = map.and_then(|item| item.get("schema")).and_then(|schema| as_map(schema).ok()).and_then(|schema| text_field(schema, "descriptor_set_path").ok()).and_then(|path| read_limited(path, max_input_bytes).ok()).map(|bytes| sha256_hex(&bytes)).unwrap_or_default();
    let saz_bodies = if format == "saz" { Some(saz_prepared_bodies(capture, disk_offsets, budget)?) } else { None };
    let records = match payload {
        Obj(fields) => match fields.get_mut("records") {
            Some(Arr(items)) => items,
            _ => return Ok(false),
        },
        _ => return Ok(false),
    };
    let mut incomplete = false;
    for record in records.iter_mut() {
        let ordinal = record.get("ordinal").ok().and_then(json_i64).unwrap_or(0);
        let prepared = if format == "har" {
            har_prepared_bodies(record)?
        } else if format == "saz" {
            saz_bodies.as_ref().and_then(|items| items.get(&ordinal)).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut publish = Vec::new();
        for body in &prepared {
            if !pointers.is_empty() && !pointers.iter().any(|pointer| pointer == &body.pointer) {
                continue;
            }
            let decision = admit_one_body(&body.meta, body, &options_framing, sensitive, &descriptor_sha)?;
            if decision.incomplete {
                incomplete = true;
            }
            for sentence in &decision.limitations {
                push_record_limitation(record, sentence);
            }
            if let Some(reason) = decision.redact {
                redact_record_body(record, &body.pointer, reason);
            }
            if decision.publish {
                if let Some(framing) = decision.framing.clone() {
                    publish.push((body.pointer.clone(), body.bytes.clone(), framing));
                }
            }
        }
        if format == "saz" {
            if publish.is_empty() {
                if let Obj(fields) = record {
                    fields.remove("protobuf");
                }
            } else {
                let mut decoded = Vec::new();
                for (pointer, bytes, framing) in &publish {
                    let source = prepared.iter().find(|body| body.pointer == *pointer && body.bytes == *bytes);
                    if let Some(source) = source {
                        let mut object = decode_admitted_body(source, framing, protobuf, max_input_bytes, budget)?;
                        repair_grpc_web_trailers(&mut object, &source.bytes);
                        decoded.push(object);
                    }
                }
                if let Obj(fields) = record {
                    if decoded.is_empty() {
                        fields.remove("protobuf");
                    } else {
                        fields.insert("protobuf".into(), js_arr(decoded));
                    }
                }
            }
        } else if format == "har" && publish.is_empty() {
            if let Obj(fields) = record {
                fields.remove("protobuf");
            }
        } else if format == "har" {
            if let Obj(fields) = record {
                let bodies = publish.iter().map(|(pointer, bytes, _)| (pointer.clone(), bytes.clone())).collect::<Vec<_>>();
                if let Some(Arr(decodings)) = fields.get_mut("protobuf") {
                    for decoding in decodings.iter_mut() {
                        let pointer = decoding.get("pointer").and_then(|item| item.text()).unwrap_or("").to_string();
                        if let Some((_, bytes)) = bodies.iter().find(|(item, _)| item == &pointer) {
                            repair_grpc_web_trailers(decoding, bytes);
                        }
                    }
                }
            }
        }
    }
    Ok(incomplete)
}

fn protobuf_coverage_value(payload: &Json, selected_count: usize, admission_incomplete: bool) -> Json {
    let records = payload.get("records").and_then(|item| item.array()).ok();
    let inspected = records.map(|items| items.len()).unwrap_or(0);
    let mut incomplete = admission_incomplete || inspected != selected_count;
    if let Some(records) = records {
        for record in records {
            let Some(decodings) = record.get("protobuf").ok().and_then(|item| item.array().ok()) else { continue };
            for decoding in decodings {
                if decoding.get("status").and_then(|item| item.text()).unwrap_or("") != "complete" {
                    incomplete = true;
                }
                let Some(fields) = decoding.get("fields").ok().and_then(|item| item.array().ok()) else { continue };
                for field in fields {
                    if let Some(status) = field.get("schema_status").ok().and_then(|item| item.text().ok()) {
                        if status != "decoded" {
                            incomplete = true;
                        }
                    }
                }
            }
        }
    }
    let status = if !incomplete && inspected == selected_count { "complete" } else { "partial" };
    js_obj(vec![
        ("status", js_str(status)),
        ("selected_records", js_num(selected_count as u64)),
        ("inspected_records", js_num(inspected as u64)),
    ])
}

fn protobuf_capture_limitations() -> [String; 2] {
    [
        "Wire numbers and ranges are observations. Length-delimited string, nested-message and packed readings are candidates without a supplied schema. Raw decoding does not infer field names, signedness or business meaning; nested candidate bytes remain accessible through their ranges.".into(),
        "Schema values are interpretations of the caller-supplied descriptor, not proof that the sender used that schema. Map semantics, extensions, required-field validation and unknown schema fields are not reconstructed.".into(),
    ]
}

fn protobuf_ordinals_required() -> String {
    let remediation = "Read the declared input schema or CLI usage for inspect_web_network_capture; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
    js_obj(vec![
        ("error", js_obj(vec![
            ("code", js_str("invalid_request")),
            ("category", js_str("invalid_input")),
            ("message", js_str("Analysis input is invalid. Check the arguments and try again.")),
            ("retryable", Bool(false)),
            ("remediation", js_obj(vec![("action", js_str(remediation))])),
            ("recovery", js_obj(vec![
                ("kind", js_str("inspect_input_contract")),
                ("operation", js_str("inspect_web_network_capture")),
            ])),
            ("details", js_obj(vec![
                ("operation", js_str("inspect_web_network_capture")),
                ("issues", js_arr(vec![js_obj(vec![
                    ("path", js_arr(vec![js_str("record_ordinals")])),
                    ("reason", js_str("invalid_format")),
                    ("message", js_str("Protobuf options require explicit producer record ordinals.")),
                ])])),
            ])),
        ])),
    ]).string()
}

fn saz_read_volume_set(path_text: &str, max_input: u64) -> std::result::Result<(Vec<u8>, Vec<u64>), String> {
    let path = std::path::Path::new(path_text);
    let metadata = fs::metadata(path).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
    if metadata.len() > max_input {
        return Err("inspect_web_network_capture: capture exceeds max_input_bytes".into());
    }

    let mut numbered = Vec::<(u32, std::path::PathBuf)>::new();
    let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("");
    if extension.eq_ignore_ascii_case("zip") || extension.eq_ignore_ascii_case("saz") {
        let stem = path.file_stem().and_then(|value| value.to_str()).unwrap_or("");
        let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
        let entries = fs::read_dir(parent).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
        for item in entries {
            let item = item.map_err(|error| format!("inspect_web_network_capture: {error}"))?;
            if !item.file_type().map_err(|error| format!("inspect_web_network_capture: {error}"))?.is_file() {
                continue;
            }
            let candidate = item.path();
            let same_stem = candidate.file_stem().and_then(|value| value.to_str()).is_some_and(|value| value.eq_ignore_ascii_case(stem));
            let disk = candidate.extension().and_then(|value| value.to_str()).and_then(|value| {
                let lower = value.to_ascii_lowercase();
                lower.strip_prefix('z').and_then(|number| number.parse::<u32>().ok())
            });
            if same_stem {
                if let Some(disk) = disk.filter(|disk| *disk > 0) {
                    numbered.push((disk, candidate));
                }
            }
        }
    }
    numbered.sort_by_key(|(disk, _)| *disk);
    for pair in numbered.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(saz_broken());
        }
    }
    if !numbered.is_empty() && numbered.iter().enumerate().any(|(index, (disk, _))| *disk as usize != index + 1) {
        return Err(saz_broken());
    }

    let mut paths: Vec<std::path::PathBuf> = numbered.into_iter().map(|(_, part)| part).collect();
    paths.push(path.to_path_buf());
    let mut bytes = Vec::new();
    let mut disk_offsets = Vec::with_capacity(paths.len());
    for volume in paths {
        let volume_meta = fs::metadata(&volume).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
        let total = (bytes.len() as u64).checked_add(volume_meta.len()).ok_or_else(saz_broken)?;
        if total > max_input {
            return Err("inspect_web_network_capture: capture exceeds max_input_bytes".into());
        }
        if !bytes.is_empty() && volume_meta.len() == 0 {
            return Err(saz_broken());
        }
        disk_offsets.push(bytes.len() as u64);
        let volume_bytes = fs::read(&volume).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
        if volume_bytes.len() as u64 != volume_meta.len() {
            return Err("inspect_web_network_capture: capture changed while being read".into());
        }
        bytes.extend_from_slice(&volume_bytes);
    }
    Ok((bytes, disk_offsets))
}

fn live_inspect_web_network_capture(args: &Json) -> std::result::Result<Json, String> {
    let map = as_map(args)?;
    require_keys(map, &["capture_path", "format"], &["record_ordinals", "max_input_bytes", "max_reply_bytes", "max_nesting_depth", "sensitive_values", "capture_timeout_ms", "detail", "protobuf"])?;
    let path_text = text_field(map, "capture_path")?;
    let format = text_field(map, "format")?;
    if !matches!(format, "har" | "mitmproxy" | "saz" | "qlog") {
        return Err("format is outside the allowed set".into());
    }
    let detail = opt_text(map, "detail")?.unwrap_or("complete");
    if !matches!(detail, "complete" | "summary") {
        return Err("detail must be complete or summary".into());
    }
    let max_input = opt_i64(map, "max_input_bytes", MAX_CAPTURE_INPUT, 1, 9_007_199_254_740_991)?;
    let requested_reply = opt_i64(map, "max_reply_bytes", MAX_CAPTURE_REPLY, 1, 9_007_199_254_740_991)?;
    let max_reply = requested_reply as usize;
    let max_depth = opt_i64(map, "max_nesting_depth", 64, 1, 996)? as usize;
    let capture_timeout = opt_i64(map, "capture_timeout_ms", 30_000, 1, i32::MAX as i64)? as u64;
    let budget = CaptureBudget { deadline: Instant::now() + Duration::from_millis(capture_timeout.max(1)), max_depth };
    let ordinals = match map.get("record_ordinals") {
        None => None,
        Some(Arr(items)) if !items.is_empty() => {
            let mut values = Vec::new();
            for item in items {
                let Some(value) = json_i64(item) else { return Err("record_ordinals entries must be integers".into()); };
                if value < 0 { return Err("record_ordinals entries must be >= 0".into()); }
                if values.contains(&value) { return Err("Each requested producer ordinal must occur once.".into()); }
                values.push(value);
            }
            Some(values)
        }
        Some(_) => return Err("record_ordinals must be a non-empty array".into()),
    };
    if map.get("protobuf").is_some_and(|value| !matches!(value, Null)) && ordinals.is_none() {
        return Err(protobuf_ordinals_required());
    }
    ensure_budget(&budget)?;
    let (bytes, disk_offsets) = if format == "saz" {
        saz_read_volume_set(path_text, max_input as u64)?
    } else {
        let metadata = fs::metadata(path_text).map_err(|error| format!("inspect_web_network_capture: {error}"))?;
        if metadata.len() > max_input as u64 {
            return Err("inspect_web_network_capture: capture exceeds max_input_bytes".into());
        }
        (read_limited(path_text, max_input as u64)?, vec![0])
    };
    let digest = sha256_hex(&bytes);
    let sensitive = string_list(map, "sensitive_values")?;
    let mut payload = match format {
        "har" => project_har_capture(&bytes, &budget, &sensitive, path_text)?,
        "qlog" => project_decoded_capture("qlog-0.3/lossless-json", "REA qlog 0.3 capture adapter", "qlog@0.3", &decode_qlog(&bytes, &budget)?, &sensitive)?,
        "saz" => project_saz_capture(&bytes, &disk_offsets, max_input as u64, &budget, &sensitive)?,
        "mitmproxy" => project_decoded_capture("mitmproxy/tnetstring-or-json", "REA mitmproxy flow capture adapter", "mitmproxy-flow@1", &decode_flow_document(&bytes, &budget)?, &sensitive)?,
        _ => return Err("format is outside the allowed set".into()),
    };
    if format != "saz" {
        if let Some(schema) = map.get("protobuf").filter(|value| !matches!(value, Null)) {
            apply_protobuf_to_capture(&mut payload, schema, &bytes, max_input as u64, &budget)?;
        }
    }
    let record_count = payload.get("records").and_then(|item| item.array()).map(|items| items.len()).unwrap_or(0);
    let selected = ordinals.clone().unwrap_or_else(|| (0..record_count as i64).collect());
    if let Obj(fields) = &mut payload {
        if let Some(Arr(records)) = fields.get_mut("records") {
            let mut chosen = Vec::new();
            for ordinal in &selected {
                let Some(record) = records.iter().find(|record| record.get("ordinal").ok().and_then(json_i64) == Some(*ordinal)) else {
                    return Err(format!("Producer ordinal {ordinal} is outside the retained capture ({record_count} records)."));
                };
                chosen.push(record.clone());
            }
            *records = chosen;
        }
    }
    let mut limitations = vec![
        "This is retained producer evidence, without live browser transaction IDs, scenario provenance, execution attribution or deployment authenticity. Recorded URLs are never fetched.".to_string(),
        "Every record is decoded before selection; no partial success is returned on malformed input or a resource limit.".into(),
        "Known authentication headers/cookies and explicitly marked literal values are excluded. Unknown extension names do not establish sensitivity.".into(),
        format!("Complete evidence is bounded by a {max_input}-byte input budget, a {max_reply}-byte reply budget, and a {max_depth}-level nesting cap. Set max_input_bytes, max_reply_bytes or max_nesting_depth explicitly for the next call to change those budgets without restarting REA. capture_timeout_ms is {capture_timeout} ms (omitted means 30000). {} Mitmproxy decoding uses a 768 MiB Linux address-space limit.", capture_memory_sentence()),
    ];
    if format == "saz" {
        let mut prefixed = vec![
            "SAZ ordinals follow first session-member occurrence in ZIP directory order, not chronology or numeric session ID.".to_string(),
            "HTTP fields use byte-preserving Latin-1 text; start-line separators and header delimiters are not projected. Bodies retain stored bytes without transfer/content decoding. Absent and zero-byte HTTP members are null, distinct from empty bodies.".to_string(),
            "XML preserves node order and attribute/text values, not its original byte serialization. WebSocket and gRPC members retain opaque message-file bytes, not decoded protocol events.".to_string(),
            "Non-session archive members are inventoried but their content is not decoded.".to_string(),
        ];
        prefixed.append(&mut limitations);
        limitations = prefixed;
    }
    if ordinals.is_some() {
        limitations.extend(protobuf_capture_limitations());
    }
    let admission_incomplete = if ordinals.is_some() {
        if let Some(protobuf) = map.get("protobuf").filter(|value| !matches!(value, Null)) {
            finish_protobuf_admission(&mut payload, protobuf, format, &sensitive, &bytes, &disk_offsets, max_input as u64, &budget)?
        } else {
            false
        }
    } else {
        false
    };
    if let Some(ordinals) = ordinals.as_ref() {
        let coverage = protobuf_coverage_value(&payload, ordinals.len(), admission_incomplete);
        if let Obj(fields) = &mut payload {
            fields.insert("protobuf_coverage".into(), coverage);
        }
    }
    if !sensitive.is_empty() {
        for item in &mut limitations {
            *item = redact_explicit_text(item, &sensitive);
        }
        if let Obj(fields) = &mut payload {
            if let Some(Arr(records)) = fields.get_mut("records") {
                for record in records.iter_mut() {
                    redact_json_limitations(record, &sensitive);
                }
            }
        }
    }
    let file_name = std::path::Path::new(path_text).file_name().and_then(|item| item.to_str()).unwrap_or("artifact").to_string();
    let mut result_fields = Vec::new();
    if let Obj(fields) = payload {
        result_fields.extend(fields);
    }
    result_fields.push(("artifact".into(), js_obj(vec![
        ("path", js_str(path_text)),
        ("sha256", js_str(&digest)),
        ("bytes", js_num(bytes.len() as u64)),
    ])));
    result_fields.push(("runtime_attribution".into(), js_str("unknown")));
    result_fields.push(("limitations".into(), js_arr(limitations.iter().map(|item| js_str(item)).collect())));
    result_fields.push(("format".into(), js_str(format)));
    let result = Obj(result_fields.into_iter().collect());
    let decoder = result.get("decoder").cloned().unwrap_or(Null);
    let mut parameters = vec![
        ("capture_path".into(), js_str(path_text)),
        ("format".into(), js_str(format)),
        ("record_ordinals".into(), js_arr(selected.iter().map(|item| js_i64(*item)).collect())),
    ];
    if let Some(protobuf) = map.get("protobuf").filter(|value| !matches!(value, Null)) {
        parameters.push(("protobuf".into(), protobuf_parameter(protobuf)?));
    }
    parameters.push(("sensitive_value_count".into(), js_num(sensitive.len() as u64)));
    if map.contains_key("max_input_bytes") { parameters.push(("max_input_bytes".into(), js_i64(max_input))); }
    if map.contains_key("max_reply_bytes") { parameters.push(("max_reply_bytes".into(), js_i64(requested_reply))); }
    if map.contains_key("max_nesting_depth") { parameters.push(("max_nesting_depth".into(), js_i64(max_depth as i64))); }
    if map.contains_key("capture_timeout_ms") { parameters.push(("capture_timeout_ms".into(), js_i64(capture_timeout as i64))); }
    let _ = sensitive;
    let evidence = capture_evidence("inspect_web_network_capture", decoder, Obj(parameters.into_iter().collect()), result, limitations, file_identity(&digest), &file_name, path_text);
    if evidence.string().len() > max_reply {
        return Err("inspect_web_network_capture: reply exceeds max_reply_bytes".into());
    }
    if detail == "summary" {
        let count = evidence.get("normalized_result").and_then(|item| item.get("records")).and_then(|item| item.array()).map(|items| items.len()).unwrap_or(0);
        return Ok(js_obj(vec![
            ("operation", js_str("inspect_web_network_capture")),
            ("normalized_result", js_obj(vec![
                ("parent_evidence_id", evidence.get("evidence_id").cloned().unwrap_or(Null)),
                ("detail", js_str("summary")),
                ("record_count", js_num(count as u64)),
                ("capture_path", js_str(path_text)),
            ])),
            ("evidence_id", evidence.get("evidence_id").cloned().unwrap_or(Null)),
            ("limitations", evidence.get("limitations").cloned().unwrap_or(js_arr(vec![]))),
        ]));
    }
    Ok(evidence)
}

fn start_external_browser(executable: &str, headless: bool) -> std::result::Result<OwnedSession, String> {
    if !std::path::Path::new(executable).is_absolute() {
        return Err("executable_path must be absolute".into());
    }
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|error| format!("browser port bind failed: {error}"))?;
    let port = listener.local_addr().map_err(|error| format!("browser port failed: {error}"))?.port();
    drop(listener);
    let profile = crate::root_hygiene::runtime_scratch_root().join(format!("rea-cdp-{port}"));
    fs::create_dir_all(&profile).map_err(|error| format!("browser profile: {error}"))?;
    let launched = (|| {
        let mut command = std::process::Command::new(executable);
        command.arg(format!("--remote-debugging-port={port}")).arg(format!("--user-data-dir={}", profile.display())).arg("--no-first-run").arg("--no-default-browser-check").arg("--disable-extensions").arg("about:blank");
        if headless {
            command.arg("--headless=new");
        }
        command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        let mut child = command.spawn().map_err(|error| format!("browser launch failed: {error}"))?;
        let endpoint = format!("http://127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ready = false;
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return Err("browser exited before the debugging port opened".into());
            }
            if discovery_documents(&endpoint, 500).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            let _ = kill_owned_child(&mut child);
            return Err("browser debugging port did not open".into());
        }
        let (_browser, pages, _limits) = match discovery_documents(&endpoint, 2_000) {
            Ok(found) => found,
            Err(error) => {
                let _ = kill_owned_child(&mut child);
                return Err(error);
            }
        };
        let page = match pages.into_iter().find(|page| page.kind == "page" && page.websocket.starts_with("ws://")) {
            Some(page) => page,
            None => {
                let _ = kill_owned_child(&mut child);
                return Err("launched browser did not expose a page target".into());
            }
        };
        Ok(OwnedSession {
            port,
            endpoint,
            target_id: page.target_id,
            limitations: vec!["The scenario browser was launched headless from the supplied executable and is terminated when the capture returns.".into()],
            shutdown_flag: std::sync::Arc::new(AtomicBool::new(false)),
            thread: None,
            child: Some(child),
            profile: Some(profile.clone()),
        })
    })();
    if launched.is_err() {
        let _ = remove_owned_profile(&profile);
    }
    launched
}
