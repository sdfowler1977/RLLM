use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct ObservedRecord { ordinal: usize, path: String }
#[derive(Clone)]
struct ObservedGroup { segments: Vec<Json>, records: Vec<ObservedRecord> }
type RouteKey = (String, String, String, String);

const PROJECTION_BUDGET: u64 = 100_663_296;
const MEMBER_BYTES: u64 = 256;
const CONTAINER_BYTES: u64 = 512;

fn utf16_units(text: &str) -> u64 {
    text.encode_utf16().count() as u64
}

fn projection_text_bytes(units: u64) -> u64 {
    32 + units * 14
}

fn charge_projection(used: &mut u64, amount: u64) -> bool {
    match PROJECTION_BUDGET.checked_sub(*used) {
        Some(remaining) if amount <= remaining => {
            *used += amount;
            true
        }
        _ => false,
    }
}

/// The original API-surface view charges every inline Evidence value before authenticating it.
/// Strings use JavaScript UTF-16 length. A charge past 100663296 bytes is the fixed projection ceiling.
fn projection_fits(value: &Json, used: &mut u64) -> bool {
    let container = matches!(value, Arr(_) | Obj(_));
    let text = match value {
        Str(text) => projection_text_bytes(utf16_units(text)),
        _ => 0,
    };
    if !charge_projection(used, MEMBER_BYTES + text + if container { CONTAINER_BYTES } else { 0 }) {
        return false;
    }
    match value {
        Arr(items) => items.iter().all(|item| projection_fits(item, used)),
        Obj(fields) => fields.iter().all(|(key, item)| {
            charge_projection(used, projection_text_bytes(utf16_units(key))) && projection_fits(item, used)
        }),
        _ => true,
    }
}

fn projection_budget_error(field: &str) -> Json {
    let reason = "API-surface retained state and temporary work exceed the projection representation budget.";
    let action = "The analysis-view projection allowance is a fixed allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Select another complete input within the allowance when that preserves the needed observation. Repeating the unchanged request fails the same way. The allowance is 100663296 bytes; this release has no runtime override.";
    obj(vec![
        ("code", s("resource_constraint")),
        ("category", s("resource_constraint")),
        ("message", s(reason)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(action))])),
        ("details", obj(vec![
            ("operation", s("compare_static_and_observed_endpoints")),
            ("resource", s("memory")),
            ("reason", s(reason)),
            ("reported_limits", obj(vec![("output_bytes", Num(PROJECTION_BUDGET.to_string()))])),
            ("refusal", obj(vec![
                ("kind", s("fixed_ceiling")),
                ("operation", s("compare_static_and_observed_endpoints")),
                ("allowance", s("The analysis-view projection allowance")),
                ("allowance_kind", s("parser")),
                ("limit", Num(PROJECTION_BUDGET.to_string())),
                ("unit", s("bytes")),
            ])),
            ("diagnostics", obj(vec![("input_path", Arr(vec![s(field)]))])),
        ])),
    ])
}

pub fn call(args: &Json) -> Result<Json> {
    let mut projection_used = 0u64;
    for field in ["application", "capture"] {
        if let Ok(value) = args.get(field) {
            if ev::has(value, "evidence_format") && !projection_fits(value, &mut projection_used) {
                return Ok(projection_budget_error(field));
            }
        }
    }
    let app = ev::resolve(args.get("application")?)?;
    let capture = ev::resolve(args.get("capture")?)?;
    if app.operation != "analyze_javascript_application" || app.predicate != "rea.javascript-application-analysis" {
        return Err("Use analyze_javascript_application Evidence for application".into());
    }
    if capture.operation != "capture_har" && capture.predicate != "rea.har-capture" && !ev::has(&capture.result, "records") {
        return Err("capture must contain HAR capture Evidence".into());
    }
    if ev::array(&capture.result, "sensitive_declarations").is_some_and(|values| !values.is_empty()) {
        return Err("Sensitive-declaration parents are outside endpoint comparison scope".into());
    }

    let graph = ev::get(&app.result, "graph");
    let origin = ev::text(args, "origin");
    let records = ev::array(&capture.result, "records").unwrap_or(&[]);
    let total_records = ev::u64_value(ev::get(&capture.result, "total_records")).unwrap_or(records.len() as u64);
    let excluded_records = ev::u64_value(ev::get(&capture.result, "excluded_records")).unwrap_or(0);
    let complete = total_records == records.len() as u64 && excluded_records == 0;
    let mut observed: BTreeMap<RouteKey, ObservedGroup> = BTreeMap::new();
    let mut origins = BTreeSet::new();
    for (ordinal, record) in records.iter().enumerate() {
        let request = ev::get(ev::get(record, "reported"), "request");
        let method = ev::text(record, "method")
            .or_else(|| ev::text(ev::get(record, "request"), "method"))
            .or_else(|| ev::text(request, "method"))
            .unwrap_or("")
            .to_ascii_uppercase();
        let url = ev::text(record, "url")
            .or_else(|| ev::text(ev::get(record, "request"), "url"))
            .or_else(|| ev::text(request, "url"))
            .unwrap_or("");
        if let Some((route_origin, path)) = http_target(url) {
            origins.insert(route_origin.clone());
            let (template, rules, segments) = route_template(&path);
            let group = observed.entry((method, route_origin, template, rules)).or_insert_with(|| ObservedGroup { segments, records: Vec::new() });
            group.records.push(ObservedRecord { ordinal, path });
        }
    }

    let mut static_endpoints = Vec::new();
    let mut matched_groups = BTreeSet::new();
    let mut ambiguous_routes = BTreeSet::new();
    let mut matches = Vec::new();
    for node in ev::array(graph, "nodes").unwrap_or(&[]).iter().filter(|node| ev::text(node, "kind") == Some("endpoint")) {
        for observation in ev::array(node, "observations").unwrap_or(&[]) {
            let properties = ev::get(observation, "properties");
            if ev::text(properties, "endpoint_kind") != Some("network") { continue; }
            let id = identity("static_endpoint", Arr(vec![s(&app.id), ev::get(node, "node_id").clone(), ev::get(observation, "observation_id").clone()]));
            let value = ev::text(properties, "value").unwrap_or("");
            let candidate = ev::text(properties, "interpretation") == Some("candidate");
            let observed_static = ev::text(ev::get(observation, "evidence"), "state") == Some("observed");
            let partial = ev::text(properties, "resolution") == Some("partial");
            let mut reason = if candidate { Some("candidate-endpoint") } else if !observed_static { Some("unconfirmed-static-observation") } else if partial { Some("partial-target") } else { None };
            let (mut endpoint_method, method_basis) = if reason.is_none() { method_for(ev::text(properties, "mechanism").unwrap_or("")) } else { (None, "unknown") };
            let mut target_origin: Option<String> = None;
            let mut origin_basis = "unknown";
            let mut path: Option<String> = None;
            if reason.is_none() {
                if value.starts_with('/') && !value.starts_with("//") {
                    if let Some(declared_origin) = origin {
                        let clean_path = value.split(['?', '#']).next().unwrap_or(value);
                        target_origin = Some(declared_origin.to_owned());
                        origin_basis = "caller-origin";
                        path = Some(clean_path.to_owned());
                    } else {
                        reason = Some("origin-required");
                        path = Some(value.split(['?', '#']).next().unwrap_or(value).to_owned());
                    }
                } else if let Some((parsed_origin, parsed_path)) = http_target(value) {
                    target_origin = Some(parsed_origin);
                    origin_basis = "literal-url";
                    path = Some(parsed_path);
                } else {
                    reason = Some(if value.contains("://") { "unparseable-target" } else if value.contains(':') { "non-http-target" } else { "unresolved-target" });
                }
            }

            let mut status = "unknown";
            let mut match_value = None;
            if reason.is_none() {
                if let (Some(target_origin_value), Some(target_path)) = (target_origin.as_ref(), path.as_ref()) {
                    let (template, rules, _) = route_template(target_path);
                    let route_matches = observed.iter().filter(|((_, observed_origin, observed_template, observed_rules), _)| observed_origin == target_origin_value && observed_template == &template && observed_rules == &rules).collect::<Vec<_>>();
                    let selected = if endpoint_method.is_none() && route_matches.len() > 1 {
                        reason = Some("ambiguous-method");
                        for (key, _) in &route_matches { ambiguous_routes.insert((*key).clone()); }
                        None
                    } else if let Some(method) = &endpoint_method {
                        observed.get(&(method.clone(), target_origin_value.clone(), template.clone(), rules.clone())).map(|group| ((method.clone(), target_origin_value.clone(), template.clone(), rules.clone()), group))
                    } else {
                        route_matches.first().map(|(key, group)| ((*key).clone(), *group))
                    };
                    if let Some((key, group)) = selected {
                        status = "matched";
                        reason = None;
                        matched_groups.insert(key.clone());
                        let exact_ordinal = group.records.iter().find(|record| record.path == *target_path).map(|record| record.ordinal);
                        let basis = if exact_ordinal.is_some() { "exact" } else { "template-compatible" };
                        let group_id = group_id(&capture.id, &key, &group.segments);
                        let match_id = identity("endpoint_match", Arr(vec![s(&id), s(&group_id), s(basis)]));
                        match_value = Some(obj(vec![
                            ("match_id", s(&match_id)), ("endpoint_id", s(&id)), ("group_id", s(&group_id)),
                            ("basis", s(basis)), ("supporting_record_ordinal", Num(exact_ordinal.unwrap_or(group.records[0].ordinal).to_string())),
                        ]));
                    } else if reason.is_none() && !complete {
                        reason = Some("capture-incomplete");
                    } else if reason.is_none() && !origins.contains(target_origin_value) {
                        reason = Some("origin-not-exercised");
                    } else if reason.is_none() {
                        status = "not-observed-in-capture";
                        reason = Some("no-observed-match");
                    }
                }
            }
            static_endpoints.push(obj(vec![
                ("endpoint_id", s(&id)), ("node_id", ev::get(node, "node_id").clone()), ("observation_id", ev::get(observation, "observation_id").clone()),
                ("method", endpoint_method.take().map(|value| s(&value)).unwrap_or(Null)), ("method_basis", s(method_basis)),
                ("origin", target_origin.as_deref().map(s).unwrap_or(Null)), ("origin_basis", s(origin_basis)),
                ("path", path.as_deref().map(s).unwrap_or(Null)), ("reason", reason.map(s).unwrap_or(Null)), ("status", s(status)),
            ]));
            if let Some(value) = match_value { matches.push(value); }
        }
    }

    let mut observed_groups = Vec::new();
    for (key, group) in &observed {
        let id = group_id(&capture.id, key, &group.segments);
        let ambiguous = ambiguous_routes.iter().any(|route| route.1 == key.1 && route.2 == key.2 && route.3 == key.3);
        let (status, reason) = if matched_groups.contains(key) { ("matched", Null) } else if ambiguous { ("unknown", s("ambiguous-static-method")) } else { ("observed-without-static-match", Null) };
        observed_groups.push(obj(vec![
            ("group_id", s(&id)), ("method", s(&key.0)), ("origin", s(&key.1)), ("path_template", s(&key.2)),
            ("templated_segments", Arr(group.segments.clone())),
            ("record_ordinals", Arr(group.records.iter().map(|record| Num(record.ordinal.to_string())).collect())),
            ("status", s(status)), ("reason", reason),
        ]));
    }
    static_endpoints.sort_by_key(|value| ev::text(value, "endpoint_id").unwrap_or("").to_owned());
    observed_groups.sort_by_key(|value| ev::text(value, "group_id").unwrap_or("").to_owned());
    matches.sort_by_key(|value| ev::text(value, "match_id").unwrap_or("").to_owned());
    let mut matched = 0usize; let mut not_observed = 0usize; let mut unknown = 0usize; let mut without = 0usize; let mut observed_unknown = 0usize;
    for endpoint in &static_endpoints { match ev::text(endpoint, "status").unwrap_or("") { "matched" => matched += 1, "not-observed-in-capture" => not_observed += 1, _ => unknown += 1 } }
    for group in &observed_groups { match ev::text(group, "status").unwrap_or("") { "observed-without-static-match" => without += 1, "unknown" => observed_unknown += 1, _ => {} } }

    let coverage = obj(vec![
        ("application", application_coverage(graph, &app.value)),
        ("capture_limitation_count", Num(unique_limitations(&[ev::array(&capture.value, "limitations"), ev::array(&capture.result, "limitations")]).to_string())),
        ("observed_records_examined", Num(records.len().to_string())), ("observed_records_total", Num(total_records.to_string())), ("observed_records_excluded", Num(excluded_records.to_string())),
    ]);
    let static_endpoint_count = static_endpoints.len();
    let observed_group_count = observed_groups.len();
    let match_count = matches.len();
    let mut limitations = vec![
        "Not-observed-in-capture refers only to this capture; it does not establish unused, hidden, inaccessible or absent server behavior.".to_owned(),
        "Observed-without-static-match means no confirmed correspondence in the supplied static observations; incomplete static discovery can miss code references.".to_owned(),
        "Source-specific limitation details remain on the two source Evidence records; source_coverage reports their counts without copying unrelated capture or graph text.".to_owned(),
        "Template-compatible pairs are inferred format matches, not handler identity or runtime execution proof. Unknown static methods are never filled from observed methods.".to_owned(),
    ];
    if origin.is_some() { limitations.push("The origin for root-relative static targets is a caller assertion, not an observed application base URL.".to_owned()); }
    limitations = ev::unique_strings(limitations);
    let params = obj(vec![("application_evidence_id", s(&app.id)), ("capture_evidence_id", s(&capture.id)), ("origin", origin.map(s).unwrap_or(Null))]);
    let comparison_id = format!("endpoint_comparison_{}", ev::digest_json(&params));
    let mut evidence_links = vec![s(&app.id), s(&capture.id)]; evidence_links.sort_by_key(|value| value.text().unwrap_or("").to_owned());
    let result = obj(vec![
        ("application", obj(vec![("evidence_id", s(&app.id)), ("graph_id", ev::get(graph, "graph_id").clone())])),
        ("capture", obj(vec![("evidence_id", s(&capture.id)), ("artifact", obj(vec![("path", ev::get(ev::get(&capture.result, "artifact"), "path").clone()), ("sha256", ev::get(ev::get(&capture.result, "artifact"), "sha256").clone())]))])),
        ("declared_origin", origin.map(s).unwrap_or(Null)), ("static_endpoints", Arr(static_endpoints)), ("observed_groups", Arr(observed_groups)), ("matches", Arr(matches)),
        ("summary", obj(vec![("static_network_endpoint_observations", Num(static_endpoint_count.to_string())), ("matched", Num(matched.to_string())), ("not_observed_in_capture", Num(not_observed.to_string())), ("unknown", Num(unknown.to_string())), ("observed_groups", Num(observed_group_count.to_string())), ("observed_without_static_match", Num(without.to_string())), ("observed_unknown", Num(observed_unknown.to_string())), ("matches", Num(match_count.to_string()))])),
        ("source_coverage", coverage), ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
        ("comparison_id", s(&comparison_id)), ("evidence_links", Arr(evidence_links.clone())),
    ]);
    let evidence = ev::make_evidence("rea.static-observed-endpoint-comparison", "compare_static_and_observed_endpoints", "rea-javascript-application-workflows", "REA JavaScript application workflows", "1", params, result.clone(), limitations, evidence_links.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect());
    Ok(seal_inferred(evidence))
}

fn seal_inferred(evidence: Json) -> Json {
    let mut fields = match evidence { Obj(fields) => fields, other => return other };
    fields.insert("confidence".into(), s("inferred"));
    let evidence = Obj(fields);
    let semantic = obj(vec![
        ("subject", ev::get(ev::get(&evidence, "subject"), "identity").clone()),
        ("provider", ev::get(&evidence, "provider").clone()),
        ("analysis_profile", ev::get(&evidence, "analysis_profile").clone()),
        ("predicate_type", ev::get(&evidence, "predicate_type").clone()),
        ("operation", ev::get(&evidence, "operation").clone()),
        ("parameters", ev::get(&evidence, "parameters").clone()),
        ("raw_result", ev::get(&evidence, "raw_result").clone()),
        ("normalized_result", ev::get(&evidence, "normalized_result").clone()),
        ("confidence", s("inferred")),
        ("authority", ev::get(&evidence, "authority").clone()),
        ("environment", ev::get(&evidence, "environment").clone()),
        ("limitations", ev::get(&evidence, "limitations").clone()),
        ("relationship_coverage", ev::get(&evidence, "relationship_coverage").clone()),
        ("locations", ev::get(&evidence, "locations").clone()),
        ("evidence_links", ev::get(&evidence, "evidence_links").clone()),
    ]);
    let id = format!("ev_{}", ev::digest_json(&semantic));
    let mut fields = match evidence { Obj(fields) => fields, other => return other };
    fields.insert("evidence_id".into(), s(&id));
    Obj(fields)
}

fn application_coverage(graph: &Json, evidence: &Json) -> Json {
    let coverage = ev::get(graph, "coverage");
    obj(vec![
        ("status", ev::get(coverage, "status").clone()), ("truncated", ev::get(coverage, "truncated").clone()),
        ("omitted_count", ev::get(coverage, "omitted_count").clone()),
        ("limit_count", Num(ev::array(coverage, "limits").unwrap_or(&[]).len().to_string())),
        ("limitation_count", Num(unique_limitations(&[ev::array(evidence, "limitations"), ev::array(graph, "limitations")]).to_string())),
    ])
}
fn unique_limitations(groups: &[Option<&[Json]>]) -> usize { let mut values = BTreeSet::new(); for group in groups.iter().flatten() { for value in *group { if let Ok(text) = value.text() { values.insert(text.to_owned()); } } } values.len() }
fn method_for(mechanism: &str) -> (Option<String>, &'static str) {
    if mechanism.ends_with("EventSource") { return (Some("GET".into()), "api-definition"); }
    if mechanism.ends_with("sendBeacon") { return (Some("POST".into()), "api-definition"); }
    let method = mechanism.rsplit(['.', ':']).next().unwrap_or("").to_ascii_lowercase();
    if matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete" | "head" | "options") { (Some(method.to_ascii_uppercase()), "callee-spelling") } else { (None, "unknown") }
}
fn identity(prefix: &str, facts: Json) -> String { format!("{prefix}_{}", ev::digest_json(&facts)) }
fn group_id(capture_id: &str, key: &RouteKey, segments: &[Json]) -> String { identity("observed_endpoint", Arr(vec![s(capture_id), s(&key.0), s(&key.1), s(&key.2), Arr(segments.to_vec())])) }
fn http_target(value: &str) -> Option<(String, String)> {
    let lower = value.to_ascii_lowercase();
    let scheme_len = if lower.starts_with("https://") { 8 } else if lower.starts_with("http://") { 7 } else { return None };
    let rest = &value[scheme_len..]; let end = rest.find(['/','?','#']).unwrap_or(rest.len()); let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|byte| byte.is_ascii_whitespace()) { return None; }
    let origin = format!("{}://{}", &lower[..scheme_len-3], authority.to_ascii_lowercase());
    let path = if end == rest.len() || rest.as_bytes()[end] != b'/' { "/".to_owned() } else { rest[end..].split(['?','#']).next().unwrap_or("/").to_owned() };
    Some((origin, path))
}
fn route_template(path: &str) -> (String, String, Vec<Json>) {
    let leading = path.starts_with('/'); let source = if leading { &path[1..] } else { path };
    let mut template = if leading { "/".to_owned() } else { String::new() }; let mut rules = String::new(); let mut segments = Vec::new();
    for (index, value) in source.split('/').enumerate() {
        if index > 0 { template.push('/'); }
        if let Some(rule) = segment_rule(value) {
            template.push('{'); template.push_str(rule); template.push('}'); rules.push_str(&format!("{index}:{rule};"));
            segments.push(obj(vec![("segment_index", Num(index.to_string())), ("rule", s(rule)), ("value", s(value))]));
        } else { template.push_str(value); }
    }
    (template, rules, segments)
}
fn segment_rule(value: &str) -> Option<&'static str> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) { return Some("numeric"); }
    if value.len() == 36 && value.as_bytes().iter().enumerate().all(|(index, byte)| if [8,13,18,23].contains(&index) { *byte == b'-' } else { byte.is_ascii_hexdigit() }) { return Some("uuid"); }
    if value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) { return Some("hex"); }
    if value.len() == 10 && value.as_bytes()[4] == b'-' && value.as_bytes()[7] == b'-' && value[..4].bytes().all(|byte| byte.is_ascii_digit()) && value[5..7].bytes().all(|byte| byte.is_ascii_digit()) && value[8..].bytes().all(|byte| byte.is_ascii_digit()) {
        let year = value[..4].parse::<u32>().ok()?; let month = value[5..7].parse::<u32>().ok()?; let day = value[8..].parse::<u32>().ok()?;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0); let days = match month { 1|3|5|7|8|10|12=>31, 4|6|9|11=>30, 2 if leap=>29, 2=>28, _=>return None };
        if (1..=days).contains(&day) { return Some("iso-date"); }
    }
    None
}
