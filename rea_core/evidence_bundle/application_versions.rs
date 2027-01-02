//! Authenticated JavaScript application graph version comparison.
use super::*;
use crate::{get, obj, s, Json, Result};
use std::collections::{BTreeMap, BTreeSet};

const PROVIDER_ID: &str = "rea-javascript-application-workflows";
const PROVIDER_NAME: &str = "REA JavaScript application workflows";

struct AppSource {
    evidence: Json,
    graph: Json,
    root_sha256: String,
}

#[derive(Clone)]
struct Pair {
    left: Json,
    right: Json,
    basis: &'static str,
    confidence: &'static str,
}

pub(super) fn compare(args: &Json) -> Result<Json> {
    let bundle = super::super::current_bundle()?;
    let left_record = resolve_evidence(get(args, "left"), &bundle.records)?;
    let right_record = resolve_evidence(get(args, "right"), &bundle.records)?;
    let left = parse_application_source(left_record)?;
    let right = parse_application_source(right_record)?;
    let left_id = text(&left.evidence, "evidence_id").ok_or("Left application Evidence has no ID")?.to_owned();
    let right_id = text(&right.evidence, "evidence_id").ok_or("Right application Evidence has no ID")?.to_owned();
    if left_id == right_id {
        return Err("Application version Evidence must be distinct".into());
    }

    let left_native = native_sources(get(args, "left_native_observations"), &bundle.records)?;
    let right_native = native_sources(get(args, "right_native_observations"), &bundle.records)?;
    let mut sources = vec![left.evidence.clone(), right.evidence.clone()];
    sources.extend(left_native.iter().cloned());
    sources.extend(right_native.iter().cloned());

    let matches = match_nodes(&left.graph, &right.graph);
    let items = classify_items(&matches, &left, &right, &left_native, &right_native);
    let coverage = comparison_coverage(&left.graph, &right.graph);
    let change_graph = build_change_graph(&left.graph, &right.graph, &items, &left_id, &right_id)?;
    let summary = obj(vec![
        ("unchanged", count_status(&items, "unchanged")),
        ("added", count_status(&items, "added")),
        ("removed", count_status(&items, "removed")),
        ("changed", count_status(&items, "changed")),
        ("unknown", count_status(&items, "unknown")),
    ]);
    let matching = obj(vec![
        ("exact_node_identity", count_basis(&items, "exact-node-identity")),
        ("exact_content_digest", count_basis(&items, "exact-content-digest")),
        ("exact_module_source_digest", count_basis(&items, "exact-module-source-digest")),
        ("source_map_identity", count_basis(&items, "source-map-identity")),
        ("structural_fingerprint", count_basis(&items, "structural-fingerprint")),
        ("semantic_key", count_basis(&items, "semantic-key")),
        ("ambiguous", Num(items.iter().filter(|item| text(get(item, "match"), "status") == Some("ambiguous")).count().to_string())),
        ("unmatched", Num(items.iter().filter(|item| text(get(item, "match"), "status") == Some("unmatched")).count().to_string())),
    ]);
    let limitations = comparison_limitations(&left.graph, &right.graph);
    let mut result = obj(vec![
        ("left", obj(vec![("evidence_id", s(&left_id)), ("graph_id", get(&left.graph, "graph_id").clone()), ("root_artifact_sha256", s(&left.root_sha256))])),
        ("right", obj(vec![("evidence_id", s(&right_id)), ("graph_id", get(&right.graph, "graph_id").clone()), ("root_artifact_sha256", s(&right.root_sha256))])),
        ("summary", summary), ("matching", matching),
        ("items", Arr(items.clone())), ("graph", change_graph), ("coverage", coverage),
        ("evidence_links", string_array(unique_sorted(items.iter().flat_map(|item| text_values(item, "evidence_links"))))),
        ("limitations", string_array(limitations)),
    ]);
    let comparison_id = format!("javc_{}", super::super::digest_json(&result)?);
    if let Obj(fields) = &mut result { fields.insert("comparison_id".into(), s(&comparison_id)); }

    let left_native_ids = ids(&left_native);
    let right_native_ids = ids(&right_native);
    let parameters = obj(vec![
        ("left_evidence_id", s(&left_id)), ("right_evidence_id", s(&right_id)),
        ("left_native_evidence_ids", string_array(left_native_ids)),
        ("right_native_evidence_ids", string_array(right_native_ids)),
    ]);
    let provider = obj(vec![
        ("id", s(PROVIDER_ID)), ("name", s(PROVIDER_NAME)), ("version", s("1")),
    ]);
    let evidence_links = text_values(&result, "evidence_links");
    let mut evidence = obj(vec![
        ("evidence_id", s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format", Num("2".into())),
        ("subject", obj(vec![("identity", obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))])), ("name", Null), ("local_path", Null)])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.application-version-comparison")),
        ("operation", s("compare_application_versions")),
        ("parameters", parameters), ("raw_result", Null), ("normalized_result", result.clone()),
        ("confidence", s("inferred")), ("authority", s("analyst-inference")), ("environment", Null),
        ("limitations", get(&result, "limitations").clone()), ("relationship_coverage", Null),
        ("locations", Arr(Vec::new())), ("evidence_links", string_array(evidence_links)),
    ]);
    let evidence_id = super::super::evidence_id(&evidence);
    if let Obj(fields) = &mut evidence { fields.insert("evidence_id".into(), s(&evidence_id)); }
    super::super::validate_record(&evidence)?;
    sources.push(evidence.clone());
    super::super::retain_session_evidence(sources, Vec::new())?;
    Ok(evidence)
}

fn resolve_evidence(input: &Json, records: &[Json]) -> Result<Json> {
    if text(input, "kind") == Some("retained-evidence") {
        let id = text(input, "evidence_id").ok_or("Retained Evidence reference requires evidence_id")?;
        return records.iter().find(|record| text(record, "evidence_id") == Some(id)).cloned()
            .ok_or_else(|| format!("Evidence reference not found in the selected session: {id}"));
    }
    super::super::validate_record(input)?;
    let expected = super::super::evidence_id(input);
    if text(input, "evidence_id") != Some(expected.as_str()) {
        return Err("Evidence semantic identifier does not match its record".into());
    }
    Ok(input.clone())
}

fn parse_application_source(evidence: Json) -> Result<AppSource> {
    let op = text(&evidence, "operation").ok_or("Application graph Evidence has no operation")?;
    let (predicate, provider, provider_name, authority, confidence) = match op {
        "analyze_javascript_application" => ("rea.javascript-application-analysis", "rea-javascript-application", "REA JavaScript application analyzer", "shipped-artifact", "derived"),
        "reconcile_javascript_runtime" => ("rea.javascript-runtime-reconciliation", "rea-javascript-runtime-reconciliation", "REA JavaScript runtime reconciliation", "analyst-inference", "inferred"),
        "project_managed_application_graph" => ("rea.managed-application-graph", "rea-dotnet-workflows", "REA managed-code workflows", "analyst-inference", "inferred"),
        _ => return Err("Expected authenticated JavaScript analysis, runtime reconciliation, or managed application graph Evidence".into()),
    };
    if text(&evidence, "predicate_type") != Some(predicate) || text(get(&evidence, "provider"), "id") != Some(provider)
        || text(get(&evidence, "provider"), "name") != Some(provider_name)
        || text(get(&evidence, "provider"), "version") != Some("1")
        || text(&evidence, "authority") != Some(authority) || text(&evidence, "confidence") != Some(confidence)
    { return Err("Application graph Evidence identity or authority disagrees".into()); }
    let normalized = get(&evidence, "normalized_result");
    let source_graph = get(normalized, "graph");
    let graph = if super::super::graph_parsing::application_graph_valid(source_graph) {
        source_graph.clone()
    } else if op == "analyze_javascript_application" {
        normalize_legacy_application_graph(source_graph)?
    } else {
        return Err("Application graph Evidence contains an invalid graph".into());
    };
    if !super::super::graph_parsing::application_graph_valid(&graph) {
        return Err("Application graph Evidence contains an invalid graph".into());
    }
    let root_sha256 = if let Some(value) = text(normalized, "root_artifact_sha256") {
        value.to_owned()
    } else if op == "reconcile_javascript_runtime" {
        array(normalized, "static_layers").unwrap_or(&[]).iter()
            .find(|layer| text(layer, "role") == Some("application"))
            .and_then(|layer| text(layer, "root_artifact_sha256"))
            .ok_or("Runtime reconciliation Evidence has no application root digest")?.to_owned()
    } else { return Err("Application graph Evidence has no root artifact digest".into()); };
    if !is_digest(&root_sha256) { return Err("Application graph root artifact digest is invalid".into()); }
    if op == "analyze_javascript_application" {
        let subject = get(&evidence, "subject");
        let identity = get(subject, "identity");
        let result_format = text(normalized, "format");
        let input_path = text(normalized, "input_path");
        if text(identity, "kind") != Some("file")
            || text(identity, "sha256") != Some(root_sha256.as_str())
            || result_format.is_none()
            || text(identity, "format") != result_format
            || input_path.is_none()
            || text(subject, "local_path") != input_path
        {
            return Err("JavaScript application Evidence subject must match the analyzed artifact identity and input path".into());
        }
    }
    if matches!(op, "reconcile_javascript_runtime" | "project_managed_application_graph") {
        let envelope_links = array(&evidence, "evidence_links").unwrap_or(&[]);
        if let Some(unmatched_link) = array(normalized, "evidence_links").unwrap_or(&[]).iter()
            .find(|link| !envelope_links.iter().any(|envelope_link| envelope_link == *link))
        {
            let link = match unmatched_link { Str(value) => value.clone(), _ => unmatched_link.string() };
            let label = if op == "reconcile_javascript_runtime" { "Runtime reconciliation result" } else { "Managed application graph result" };
            return Err(format!("{label} references Evidence {link} outside its envelope."));
        }
    }
    Ok(AppSource { evidence, graph, root_sha256 })
}

// This checkout's in-process JavaScript analyzer predates the canonical graph
// commitments used by REA's application workflows. Verify its legacy IDs and
// graph digest before upgrading only those commitments for version matching.
fn normalize_legacy_application_graph(value: &Json) -> Result<Json> {
    if text(value, "schema") != Some("JavaScriptApplicationGraph") {
        return Err("Application graph Evidence contains an invalid graph".into());
    }
    let nodes = array(value, "nodes").ok_or("Application graph Evidence contains an invalid graph")?;
    let edges = array(value, "edges").ok_or("Application graph Evidence contains an invalid graph")?;
    let roots = array(value, "root_node_ids").ok_or("Application graph Evidence contains an invalid graph")?;
    if nodes.is_empty() || roots.len() != 1 { return Err("Application graph Evidence contains an invalid graph".into()); }

    let root_id = roots[0].text().unwrap_or("");
    if root_id.is_empty() { return Err("Application graph Evidence contains an invalid graph".into()); }
    let legacy_ids = nodes.iter().map(|node| text(node, "node_id").unwrap_or("").to_owned()).collect::<Vec<_>>();
    if legacy_ids.iter().any(String::is_empty) { return Err("Application graph Evidence contains an invalid graph".into()); }
    let old_graph_material = format!("{}\n{}", root_id, legacy_ids.join("\n"));
    if text(value, "graph_id") != Some(legacy_prefixed("jag", old_graph_material.as_bytes())?.as_str()) {
        return Err("Application graph Evidence contains an invalid graph".into());
    }

    let mut remapped = BTreeMap::<String, String>::new();
    let mut upgraded_nodes = Vec::with_capacity(nodes.len());
    for node in nodes {
        let old_id = text(node, "node_id").ok_or("Application graph Evidence contains an invalid graph")?.to_owned();
        let kind = text(node, "kind").ok_or("Application graph Evidence contains an invalid graph")?;
        let identity = get(node, "identity");
        let legacy_material = match text(identity, "strategy") {
            Some("content-digest") if kind == "artifact" => format!("artifact\n{}", text(identity, "sha256").ok_or("Application graph Evidence contains an invalid graph")?),
            Some("canonical-path") => format!("path\n{}\n{}", text(identity, "path").ok_or("Application graph Evidence contains an invalid graph")?, text(identity, "artifact_sha256").ok_or("Application graph Evidence contains an invalid graph")?),
            _ => return Err("Application graph Evidence contains an invalid graph".into()),
        };
        if old_id != legacy_prefixed("jag_node", legacy_material.as_bytes())? {
            return Err("Application graph Evidence contains an invalid graph".into());
        }
        let new_id = super::super::digest_json(&obj(vec![("kind", get(node, "kind").clone()), ("identity", identity.clone())]))?;
        let new_id = format!("jag_node_{new_id}");
        if remapped.insert(old_id.clone(), new_id.clone()).is_some() { return Err("Application graph Evidence contains an invalid graph".into()); }

        let mut upgraded = match node { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
        upgraded.insert("node_id".into(), s(&new_id));
        let observations = array(node, "observations").ok_or("Application graph Evidence contains an invalid graph")?;
        let mut upgraded_observations = Vec::with_capacity(observations.len());
        for observation in observations {
            let old_observation_id = text(observation, "observation_id").ok_or("Application graph Evidence contains an invalid graph")?;
            let operation = text(get(get(observation, "evidence"), "extractor"), "operation")
                .ok_or("Application graph Evidence contains an invalid graph")?;
            if old_observation_id != legacy_prefixed("jag_observation", format!("{old_id}\n{operation}").as_bytes())? {
                return Err("Application graph Evidence contains an invalid graph".into());
            }
            let mut upgraded_observation = match observation { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
            upgraded_observation.remove("observation_id");
            upgraded_observation.insert("node_id".into(), s(&new_id));
            let observation_id = format!("jag_observation_{}", super::super::digest_json(&Obj(upgraded_observation.clone()))?);
            upgraded_observation.remove("node_id");
            upgraded_observation.insert("observation_id".into(), s(&observation_id));
            upgraded_observations.push(Obj(upgraded_observation));
        }
        upgraded_observations.sort_by_key(|observation| text(observation, "observation_id").unwrap_or("").to_owned());
        upgraded.insert("observations".into(), Arr(upgraded_observations));
        upgraded_nodes.push(Obj(upgraded));
    }

    let upgraded_roots = roots.iter().map(|root| {
        let old = root.text().map_err(|_| "Application graph Evidence contains an invalid graph")?;
        remapped.get(old).map(|id| s(id)).ok_or("Application graph Evidence contains an invalid graph")
    }).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut upgraded_edges = Vec::with_capacity(edges.len());
    for edge in edges {
        let old_source = text(edge, "source_node_id").ok_or("Application graph Evidence contains an invalid graph")?;
        let old_target = text(edge, "target_node_id").ok_or("Application graph Evidence contains an invalid graph")?;
        let relation = text(edge, "relation").ok_or("Application graph Evidence contains an invalid graph")?;
        let specifier = text(get(edge, "properties"), "specifier").ok_or("Application graph Evidence contains an invalid graph")?;
        let old_id = text(edge, "edge_id").ok_or("Application graph Evidence contains an invalid graph")?;
        if old_id != legacy_prefixed("jag_edge", format!("{old_source}\n{old_target}\n{relation}\n{specifier}").as_bytes())? {
            return Err("Application graph Evidence contains an invalid graph".into());
        }
        let source = remapped.get(old_source).ok_or("Application graph Evidence contains an invalid graph")?;
        let target = remapped.get(old_target).ok_or("Application graph Evidence contains an invalid graph")?;
        let mut upgraded = match edge { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
        upgraded.insert("source_node_id".into(), s(source));
        upgraded.insert("target_node_id".into(), s(target));
        upgraded.remove("edge_id");
        let edge_id = format!("jag_edge_{}", super::super::digest_json(&Obj(upgraded.clone()))?);
        upgraded.insert("edge_id".into(), s(&edge_id));
        upgraded_edges.push(Obj(upgraded));
    }
    upgraded_nodes.sort_by_key(|node| text(node, "node_id").unwrap_or("").to_owned());
    upgraded_edges.sort_by_key(|edge| text(edge, "edge_id").unwrap_or("").to_owned());
    let mut graph = match value { Obj(fields) => fields.clone(), _ => return Err("Application graph Evidence contains an invalid graph".into()) };
    let mut upgraded_roots = upgraded_roots;
    upgraded_roots.sort_by_key(|root| root.text().unwrap_or("").to_owned());
    graph.insert("root_node_ids".into(), Arr(upgraded_roots));
    graph.insert("nodes".into(), Arr(upgraded_nodes));
    graph.insert("edges".into(), Arr(upgraded_edges));
    graph.remove("graph_id");
    let graph_id = format!("jag_{}", super::super::digest_json(&Obj(graph.clone()))?);
    graph.insert("graph_id".into(), s(&graph_id));
    Ok(Obj(graph))
}

fn legacy_prefixed(prefix: &str, material: &[u8]) -> Result<String> {
    Ok(format!("{prefix}_{}", super::super::digest_bytes(material)))
}

fn native_sources(input: &Json, retained: &[Json]) -> Result<Vec<Json>> {
    let items = match input { Arr(items) => items, Null => return Ok(Vec::new()), _ => return Err("Native observations must be an array".into()) };
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for item in items {
        let record = resolve_evidence(item, retained)?;
        let id = text(&record, "evidence_id").ok_or("Native observation Evidence has no ID")?;
        if !seen.insert(id.to_owned()) { return Err("Native observations must be unique on each side".into()); }
        if !matches!(get(get(&record, "subject"), "identity"), Obj(_)) || text(get(get(&record, "subject"), "identity"), "kind") != Some("file") {
            return Err("Native handoff Evidence requires an artifact subject".into());
        }
        result.push(record);
    }
    Ok(result)
}

fn match_nodes(left: &Json, right: &Json) -> MatchResult {
    let mut l: BTreeMap<String, Json> = array(left, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node.clone()))).collect();
    let mut r: BTreeMap<String, Json> = array(right, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node.clone()))).collect();
    let tiers: [(&str, fn(&Json) -> Option<String>, &'static str, &'static str); 6] = [
        ("exact-content-digest", content_key, "exact-content-digest", "exact"),
        ("exact-module-source-digest", module_source_key, "exact-module-source-digest", "exact"),
        ("exact-node-identity", node_key, "exact-node-identity", "exact"),
        ("source-map-identity", source_map_key, "source-map-identity", "high"),
        ("structural-fingerprint", fingerprint_key, "structural-fingerprint", "medium"),
        ("semantic-key", semantic_key, "semantic-key", "medium"),
    ];
    let mut pairs = Vec::new();
    let mut ambiguous = Vec::<(Vec<String>, Vec<String>)>::new();
    for (_, key_for, basis, confidence) in tiers {
        let left_keys = keyed_nodes(l.values(), key_for);
        let right_keys = keyed_nodes(r.values(), key_for);
        for (key, left_ids) in left_keys {
            let Some(right_ids) = right_keys.get(&key) else { continue };
            if left_ids.len() == 1 && right_ids.len() == 1 {
                let left_id = &left_ids[0];
                let right_id = &right_ids[0];
                let Some(left_node) = l.remove(left_id) else { continue };
                let Some(right_node) = r.remove(right_id) else { l.insert(left_id.clone(), left_node); continue };
                pairs.push(Pair { left: left_node, right: right_node, basis, confidence });
            } else {
                ambiguous.push((left_ids, right_ids.clone()));
            }
        }
    }
    let mut candidates_left = BTreeMap::<String, BTreeSet<String>>::new();
    let mut candidates_right = BTreeMap::<String, BTreeSet<String>>::new();
    for (left_ids, right_ids) in ambiguous {
        let left_ids = left_ids.into_iter().filter(|id| l.contains_key(id)).collect::<Vec<_>>();
        let right_ids = right_ids.into_iter().filter(|id| r.contains_key(id)).collect::<Vec<_>>();
        if left_ids.is_empty() || right_ids.is_empty() { continue; }
        for left_id in &left_ids { candidates_left.entry(left_id.clone()).or_default().extend(right_ids.iter().cloned()); }
        for right_id in &right_ids { candidates_right.entry(right_id.clone()).or_default().extend(left_ids.iter().cloned()); }
    }
    MatchResult { pairs, unmatched_left: l, unmatched_right: r, candidates_left, candidates_right }
}

struct MatchResult {
    pairs: Vec<Pair>,
    unmatched_left: BTreeMap<String, Json>,
    unmatched_right: BTreeMap<String, Json>,
    candidates_left: BTreeMap<String, BTreeSet<String>>,
    candidates_right: BTreeMap<String, BTreeSet<String>>,
}

fn keyed_nodes<'a>(nodes: impl Iterator<Item = &'a Json>, key_for: fn(&Json) -> Option<String>) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::<String, Vec<String>>::new();
    for node in nodes { if let (Some(key), Some(id)) = (key_for(node), text(node, "node_id")) { out.entry(key).or_default().push(id.to_owned()); } }
    out
}

fn content_key(node: &Json) -> Option<String> {
    if text(get(node, "identity"), "strategy") == Some("content-digest") {
        Some(format!("content\0{}\0{}", text(node, "kind")?, text(get(node, "identity"), "sha256")?))
    } else { None }
}
fn module_source_key(node: &Json) -> Option<String> {
    if text(node, "kind") != Some("javascript-module") { return None; }
    let identity = get(node, "identity");
    if text(identity, "strategy") == Some("artifact-local-key") && text(identity, "namespace") == Some("module-export") {
        return unique_string_property(node, "exported_name").map(|name| format!("module-export\0{}\0{name}", text(identity, "artifact_sha256").unwrap_or("")));
    }
    unique_string_property(node, "source_sha256").map(|sha| format!("module-source\0{}\0{sha}", text(node, "kind").unwrap_or("")))
}
fn node_key(node: &Json) -> Option<String> { Some(format!("node\0{}\0{}", text(node, "kind")?, text(node, "node_id")?)) }
fn source_map_key(node: &Json) -> Option<String> {
    let identity = get(node, "identity");
    if text(node, "kind") == Some("source-module") && text(identity, "strategy") == Some("source-map-original") {
        Some(format!("source-map\0{}", super::super::canonical_json(&Arr(vec![get(identity, "source_root").clone(), get(identity, "original_source").clone()]))))
    } else { None }
}
fn fingerprint_key(node: &Json) -> Option<String> {
    if text(node, "kind") != Some("javascript-module") { return None; }
    let digest = unique_string_property(node, "structural_fingerprint_sha256")?;
    let algorithm = unique_string_property(node, "structural_fingerprint_algorithm")?;
    Some(format!("structural\0{}\0{algorithm}\0{digest}", text(node, "kind")?))
}
fn semantic_key(node: &Json) -> Option<String> {
    let kind = text(node, "kind")?;
    if ["javascript-module", "javascript-chunk", "runtime-script-instance", "unknown"].contains(&kind) { return None; }
    let identity = get(node, "identity");
    let properties = first_properties(node);
    let label = first_label(node);
    let value = match kind {
        "ipc-channel" => {
            if matches!(text(properties, "resolution"), Some("dynamic" | "invalid-literal")) { None }
            else { exact_string(get(properties, "channel")).or(label) }
        }
        "url-scheme" => {
            if matches!(text(properties, "resolution"), Some("dynamic" | "invalid-literal")) { None }
            else { exact_string(get(properties, "scheme")).or(label) }
        }
        "storage" => join_pair(text(properties, "storage_kind"), text(properties, "name").or(text(properties, "mechanism"))),
        "context-bridge-api" => label.or_else(|| exact_string(get(properties, "api_key"))).or(text(properties, "api_name").map(str::to_owned)),
        "package" => text(properties, "name").map(str::to_owned),
        "electron-main" | "electron-preload" | "electron-renderer" | "electron-utility" => join_pair(text(properties, "declared_path"), text(properties, "resolved_path")),
        "endpoint" => endpoint_correspondence(node).0,
        "native-export" => native_export_key(node),
        _ if text(identity, "strategy") == Some("canonical-path") => text(identity, "path").map(str::to_owned),
        _ => text(properties, "path").map(str::to_owned),
    }?;
    Some(format!("semantic\0{kind}\0{value}"))
}
fn join_pair(a: Option<&str>, b: Option<&str>) -> Option<String> { Some(format!("{}\0{}", a.filter(|s| !s.is_empty())?, b.filter(|s| !s.is_empty())?)) }
fn endpoint_correspondence(node: &Json) -> (Option<String>, bool, Option<String>) {
    let observations = array(node, "observations").unwrap_or(&[]);
    let mut kinds = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut exact = !observations.is_empty();
    let mut key_unavailable = observations.is_empty();
    let mut kind_unavailable = observations.is_empty();
    for observation in observations {
        let properties = get(observation, "properties");
        let evidence = get(observation, "evidence");
        let kind = text(properties, "endpoint_kind").filter(|value| !value.is_empty());
        let value = text(properties, "value");
        let interpretation = text(properties, "interpretation").unwrap_or("literal");
        let resolution = text(properties, "resolution").unwrap_or("complete");
        let Some(kind) = kind else { kind_unavailable = true; key_unavailable = true; exact = false; continue; };
        kinds.insert(kind.to_owned());
        if matches!(text(evidence, "state"), Some("unknown" | "unavailable")) {
            exact = false; key_unavailable = true; continue;
        }
        if !matches!(interpretation, "literal" | "candidate") || !matches!(resolution, "complete" | "partial") || value.is_none() {
            exact = false; key_unavailable = true; continue;
        }
        if resolution == "complete" && interpretation == "literal" {
            keys.insert(super::super::canonical_json(&Arr(vec![s(kind), s("exact"), s(value.unwrap_or(""))])));
            continue;
        }
        exact = false;
        let location = get(evidence, "location");
        let site = if matches!(get(location, "available"), Bool(true)) && text(get(location, "value"), "kind") == Some("source-range") {
            Some(super::super::canonical_json(get(location, "value")))
        } else { None };
        let Some(site) = site else { key_unavailable = true; continue; };
        keys.insert(super::super::canonical_json(&Arr(vec![s(kind), s("source-site"), s(interpretation), s(resolution), s(value.unwrap_or("")), s(&site)])));
    }
    let endpoint_kind = if kind_unavailable || kinds.len() != 1 { None } else { kinds.into_iter().next() };
    let target_is_exact = exact && keys.len() == 1;
    let key = if key_unavailable || keys.len() != 1 { None } else { keys.into_iter().next() };
    (key, target_is_exact, endpoint_kind)
}

fn native_export_key(node: &Json) -> Option<String> {
    let observations = array(node, "observations")?;
    if observations.is_empty() { return None; }
    let mut keys = BTreeSet::new();
    for observation in observations {
        let properties = get(observation, "properties");
        let specifier = text(properties, "specifier").filter(|value| !value.is_empty())?;
        let members = |field: &str| -> Option<Json> {
            let Some(value) = array(properties, field) else { return Some(s("unknown")); };
            let mut strings = value.iter().map(|item| item.text().ok().map(str::to_owned)).collect::<Option<Vec<_>>>()?;
            strings.sort();
            Some(Arr(strings.into_iter().map(|value| s(&value)).collect()))
        };
        let flag = |field: &str| match get(properties, field) { Bool(value) => Some(Bool(*value)), Null => Some(Null), _ => None };
        let identity = Arr(vec![s(specifier), members("requested_members")?, members("members")?, flag("namespace_access")?, flag("dynamic_member_access")?]);
        keys.insert(super::super::canonical_json(&identity));
    }
    (keys.len() == 1).then(|| keys.into_iter().next()).flatten()
}

fn first_properties(node: &Json) -> &Json { array(node, "observations").and_then(|items| items.first()).map(|observation| get(observation, "properties")).unwrap_or(&Null) }
fn first_label(node: &Json) -> Option<String> { array(node, "observations")?.iter().find_map(|item| text(item, "label").map(str::to_owned)) }
fn unique_string_property(node: &Json, key: &str) -> Option<String> {
    let values = array(node, "observations")?.iter().filter_map(|observation| text(get(observation, "properties"), key).map(str::to_owned)).collect::<BTreeSet<_>>();
    (values.len() == 1).then(|| values.into_iter().next()).flatten()
}
fn exact_string(value: &Json) -> Option<String> { value.text().ok().map(str::to_owned) }

fn classify_items(matches: &MatchResult, left: &AppSource, right: &AppSource, left_native: &[Json], right_native: &[Json]) -> Vec<Json> {
    let left_id = text(&left.evidence, "evidence_id").unwrap_or("");
    let right_id = text(&right.evidence, "evidence_id").unwrap_or("");
    let mut pair_right = BTreeMap::<String, String>::new();
    let mut pair_left = BTreeMap::<String, String>::new();
    for pair in &matches.pairs {
        let lid = text(&pair.left, "node_id").unwrap_or("").to_owned();
        let rid = text(&pair.right, "node_id").unwrap_or("").to_owned();
        pair_right.insert(lid.clone(), rid.clone());
        pair_left.insert(rid, lid);
    }
    let complete = graph_complete(&left.graph) && graph_complete(&right.graph);
    let left_unresolved_endpoints = unresolved_endpoint_kinds(&left.graph);
    let right_unresolved_endpoints = unresolved_endpoint_kinds(&right.graph);
    let mut items = Vec::new();
    for pair in &matches.pairs {
        let left_node_id = text(&pair.left, "node_id").unwrap_or("");
        let right_node_id = text(&pair.right, "node_id").unwrap_or("");
        let (dimensions, relationship_unresolved, relationship_coverage_limited) = matched_dimensions(&pair.left, &pair.right, &left.graph, &right.graph, &pair_right, &pair_left);
        let uncertain = own_presence_uncertain(&pair.left) || own_presence_uncertain(&pair.right);
        let source_incomplete = source_analysis_uncertain(&pair.left) || source_analysis_uncertain(&pair.right);
        let endpoint_uncertain = unresolved_endpoint_target(&pair.left) || unresolved_endpoint_target(&pair.right);
        let observed_change = !uncertain && dimensions.iter().any(|dimension| ["content", "properties"].contains(&dimension.as_str()));
        let complete_change = !uncertain && !source_incomplete && complete && dimensions.iter().any(|dimension| dimension != "location");
        let status = if uncertain { "unknown" }
            else if observed_change || complete_change { "changed" }
            else if complete && !relationship_unresolved && !relationship_coverage_limited && !endpoint_uncertain && !source_incomplete { "unchanged" }
            else { "unknown" };
        let mut final_dimensions = if uncertain { Vec::new() } else { dimensions };
        if status == "unknown" && (!complete || source_incomplete) { final_dimensions.push("coverage".into()); }
        let mut limitations = ordered_unique(own_comparison_limitations(&pair.left).into_iter().chain(own_comparison_limitations(&pair.right)));
        match pair.basis {
            "structural-fingerprint" => limitations.push("Structural fingerprint equality is rename-resistant inference; it is not byte identity or proof of semantic equivalence.".into()),
            "source-map-identity" => limitations.push("Source-map original names identify a candidate source lineage; changed or unavailable source content remains explicit.".into()),
            "semantic-key" => limitations.push("Semantic-key pairing is a deterministic inference and is never promoted to exact identity.".into()),
            _ => {}
        }
        if source_incomplete { limitations.push("Source file analysis was not complete on both sides; retained file identity does not establish equality of unexamined facts.".into()); }
        if status == "unknown" && !complete { limitations.push("Incomplete graph coverage prevents a complete node-level conclusion.".into()); }
        if relationship_unresolved { limitations.push("Relationship target identity remains unresolved; equal node kinds do not establish cross-version alignment.".into()); }
        if relationship_coverage_limited { limitations.push("Incomplete source coverage leaves some candidate relationships unconfirmed.".into()); }
        let mut links = vec![left_id.to_owned(), right_id.to_owned()];
        links.extend(native_links(&pair.left, left_native));
        links.extend(native_links(&pair.right, right_native));
        items.push(item_with_id(obj(vec![
            ("status", s(status)), ("node_kind", get(&pair.left, "kind").clone()),
            ("left_node_id", s(left_node_id)), ("right_node_id", s(right_node_id)),
            ("match", obj(vec![("status", s("matched")), ("basis", s(pair.basis)), ("confidence", s(pair.confidence)), ("candidate_left_node_ids", Arr(Vec::new())), ("candidate_right_node_ids", Arr(Vec::new()))])),
            ("dimensions", string_array(final_dimensions)), ("evidence_links", string_array(unique_sorted(links))),
            ("limitations", string_array(limitations)),
        ])));
    }
    for (node_id, node) in &matches.unmatched_left {
        let candidates = matches.candidates_left.get(node_id).map(|set| set.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let item = classify_unmatched(node, Some(node_id), None, &candidates, &right.graph, &left_unresolved_endpoints,
            left_id, right_id, left_native, right_native);
        items.push(item);
    }
    for (node_id, node) in &matches.unmatched_right {
        let candidates = matches.candidates_right.get(node_id).map(|set| set.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let item = classify_unmatched(node, None, Some(node_id), &candidates, &left.graph, &right_unresolved_endpoints,
            left_id, right_id, right_native, left_native);
        items.push(item);
    }
    items.sort_by_key(|item| text(item, "item_id").unwrap_or("").to_owned());
    items
}

fn classify_unmatched(node: &Json, left_node_id: Option<&str>, right_node_id: Option<&str>, candidates: &[String],
    opposite_graph: &Json, opposite_unresolved_endpoints: &BTreeSet<Option<String>>,
    left_id: &str, right_id: &str, own_native: &[Json], opposite_native: &[Json]) -> Json {
    let ambiguous = !candidates.is_empty();
    let uncertain = own_presence_uncertain(node);
    let endpoint_uncertain = unresolved_endpoint_target(node);
    let endpoint_gap = opposite_endpoint_uncertain(node, opposite_unresolved_endpoints);
    let absence = !ambiguous && !uncertain && !endpoint_uncertain && !endpoint_gap && absence_claimable(get(opposite_graph, "coverage"));
    let status = if ambiguous || uncertain || endpoint_uncertain || endpoint_gap { "unknown" }
        else if absence { if left_node_id.is_some() { "removed" } else { "added" } }
        else { "unknown" };
    let mut limitations = own_comparison_limitations(node);
    if ambiguous { limitations.push("Multiple nodes share the same permitted match key; no cross-version pair was selected.".into()); }
    else if endpoint_gap { limitations.push("An unresolved endpoint of the same kind on the opposite side prevents proving this endpoint target absent.".into()); }
    else if !absence && !uncertain && !endpoint_uncertain { limitations.push("The opposite graph is incomplete, so an unmatched node cannot be classified as added or removed.".into()); }
    let dimensions = if status != "unknown" || ambiguous || uncertain || endpoint_uncertain || endpoint_gap {
        vec!["availability".into()]
    } else { vec!["availability".into(), "coverage".into()] };
    let mut links = vec![left_id.to_owned(), right_id.to_owned()];
    links.extend(native_links(node, if left_node_id.is_some() { own_native } else { opposite_native }));
    let candidate_left = if left_node_id.is_none() { candidates.to_vec() } else { Vec::new() };
    let candidate_right = if right_node_id.is_none() { candidates.to_vec() } else { Vec::new() };
    item_with_id(obj(vec![
        ("status", s(status)), ("node_kind", get(node, "kind").clone()),
        ("left_node_id", left_node_id.map(s).unwrap_or(Null)), ("right_node_id", right_node_id.map(s).unwrap_or(Null)),
        ("match", obj(vec![("status", s(if ambiguous { "ambiguous" } else { "unmatched" })), ("basis", s("none")), ("confidence", s("unknown")), ("candidate_left_node_ids", string_array(candidate_left)), ("candidate_right_node_ids", string_array(candidate_right))])),
        ("dimensions", string_array(dimensions)), ("evidence_links", string_array(unique_sorted(links))),
        ("limitations", string_array(limitations)),
    ]))
}

fn item_with_id(mut semantic: Json) -> Json {
    let id = super::super::digest_json(&semantic).unwrap_or_default();
    if let Obj(fields) = &mut semantic { fields.insert("item_id".into(), s(&format!("javc_item_{id}"))); }
    semantic
}

fn matched_dimensions(left_node: &Json, right_node: &Json, left_graph: &Json, right_graph: &Json,
    left_to_right: &BTreeMap<String, String>, right_to_left: &BTreeMap<String, String>) -> (Vec<String>, bool, bool) {
    let mut dimensions = Vec::new();
    if let (Some(left), Some(right)) = (content_identity(left_node), content_identity(right_node)) {
        if left != right { dimensions.push("content".into()); }
    }
    if node_locations(left_node) != node_locations(right_node) { dimensions.push("location".into()); }
    let source_incomplete = source_analysis_uncertain(left_node) || source_analysis_uncertain(right_node);
    if super::super::canonical_json(&Arr(node_properties(left_node, source_incomplete))) != super::super::canonical_json(&Arr(node_properties(right_node, source_incomplete))) {
        dimensions.push("properties".into());
    }
    let left_facts = relationship_facts(left_node, left_graph, left_to_right, true);
    let right_facts = relationship_facts(right_node, right_graph, right_to_left, false);
    let different = unexplained_relationship_difference(&left_facts.0, &right_facts.0, &left_facts.2, &right_facts.2)
        || unexplained_relationship_difference(&left_facts.1, &right_facts.1, &left_facts.3, &right_facts.3);
    if different { dimensions.push("relationships".into()); }
    (dimensions, left_facts.4 || right_facts.4, left_facts.5 || right_facts.5)
}

// matched, unpaired-shape, possible-matched, possible-unpaired-shape, unresolved, coverage-limited
fn relationship_facts(node: &Json, graph: &Json, mapping: &BTreeMap<String, String>, left_side: bool) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>, bool, bool) {
    let id = text(node, "node_id").unwrap_or("");
    let mut matched = Vec::new();
    let mut unpaired = Vec::new();
    let mut possible_matched = Vec::new();
    let mut possible_unpaired = Vec::new();
    let mut unresolved = false;
    let mut coverage_limited = false;
    for edge in array(graph, "edges").unwrap_or(&[]) {
        let source = text(edge, "source_node_id").unwrap_or("");
        let target = text(edge, "target_node_id").unwrap_or("");
        let (direction, neighbor) = if source == id { ("out", target) } else if target == id { ("in", source) } else { continue };
        let neighbor_kind = array(graph, "nodes").unwrap_or(&[]).iter().find(|item| text(item, "node_id") == Some(neighbor)).and_then(|item| text(item, "kind")).unwrap_or("unknown");
        let candidate = text(get(edge, "properties"), "pairing_basis") == Some("observed-literal-channel-incomplete-coverage");
        coverage_limited |= candidate;
        let paired = mapping.get(neighbor);
        if let Some(paired) = paired {
            let pair = if left_side { format!("pair:{neighbor}:{paired}") } else { format!("pair:{paired}:{neighbor}") };
            let fact = format!("{direction}\0{}\0{pair}", text(edge, "relation").unwrap_or(""));
            if candidate { possible_matched.push(fact); } else { matched.push(fact); }
        } else {
            unresolved = true;
            let fact = format!("{direction}\0{}\0{neighbor_kind}", text(edge, "relation").unwrap_or(""));
            if candidate { possible_unpaired.push(fact); } else { unpaired.push(fact); }
        }
    }
    (matched, unpaired, possible_matched, possible_unpaired, unresolved, coverage_limited)
}

fn unexplained_relationship_difference(left: &[String], right: &[String], left_possible: &[String], right_possible: &[String]) -> bool {
    let counts = |values: &[String]| {
        let mut output = BTreeMap::<String, usize>::new();
        for value in values { *output.entry(value.clone()).or_default() += 1; }
        output
    };
    let left_counts = counts(left);
    let right_counts = counts(right);
    let left_candidate_counts = counts(left_possible);
    let right_candidate_counts = counts(right_possible);
    let keys: BTreeSet<String> = left_counts.keys().chain(right_counts.keys()).cloned().collect();
    for key in keys {
        let difference = left_counts.get(&key).copied().unwrap_or(0) as i64 - right_counts.get(&key).copied().unwrap_or(0) as i64;
        if difference > right_candidate_counts.get(&key).copied().unwrap_or(0) as i64
            || -difference > left_candidate_counts.get(&key).copied().unwrap_or(0) as i64 { return true; }
    }
    false
}

fn content_identity(node: &Json) -> Option<String> {
    let identity = get(node, "identity");
    if text(identity, "strategy") == Some("content-digest") {
        return text(identity, "sha256").map(|value| format!("content:{value}"));
    }
    if text(node, "kind") == Some("javascript-module") { return unique_string_property(node, "source_sha256"); }
    if text(node, "kind") == Some("source-module") && text(identity, "strategy") == Some("source-map-original") {
        return text(identity, "source_sha256").map(str::to_owned);
    }
    None
}

fn node_properties(node: &Json, source_incomplete: bool) -> Vec<Json> {
    let mut values = array(node, "observations").unwrap_or(&[]).iter().map(|observation| {
        let mut properties = get(observation, "properties").clone();
        if source_incomplete && is_source_file(properties_kind(&properties)) {
            if let Obj(fields) = &mut properties {
                for key in ["text_status", "parse_status", "analysis_coverage", "vendor_markers", "json_parse_status", "package_parse_status", "json_top_level_keys", "omitted_json_top_level_keys"] { fields.remove(key); }
                if let Some(occurrence) = fields.get("file_occurrence").cloned() {
                    if let (Some(path), Some(sha)) = (text(&occurrence, "path"), text(&occurrence, "sha256")) {
                        fields.insert("file_occurrence".into(), obj(vec![("path", s(path)), ("sha256", s(sha))]));
                    }
                }
            }
        }
        obj(vec![("label", get(observation, "label").clone()), ("properties", properties), ("source_map_reference", get(observation, "source_map_reference").clone())])
    }).collect::<Vec<_>>();
    values.sort_by_key(super::super::canonical_json);
    values
}

fn properties_kind(properties: &Json) -> &str { text(properties, "file_kind").unwrap_or("") }
fn is_source_file(kind: &str) -> bool { ["javascript", "html", "json", "package-json", "source-map"].contains(&kind) }
fn node_locations(node: &Json) -> Vec<String> {
    let mut values = array(node, "observations").unwrap_or(&[]).iter().map(|observation| {
        let location = get(get(observation, "evidence"), "location");
        if matches!(get(location, "available"), Bool(true)) { super::super::canonical_json(get(location, "value")) }
        else { super::super::canonical_json(location) }
    }).collect::<Vec<_>>();
    values.sort();
    values
}
fn own_presence_uncertain(node: &Json) -> bool {
    array(node, "observations").unwrap_or(&[]).iter().all(|obs| matches!(text(get(obs, "evidence"), "state"), Some("unknown" | "unavailable")))
}
fn source_analysis_uncertain(node: &Json) -> bool {
    array(node, "observations").unwrap_or(&[]).iter().any(|observation| {
        let properties = get(observation, "properties");
        let kind = properties_kind(properties);
        if !is_source_file(kind) { return false; }
        matches!(text(properties, "text_status"), Some("outside-analysis-scope" | "invalid-utf8"))
            || (kind == "json" && get(properties, "json_parse_status") != &Null && text(properties, "json_parse_status") != Some("included"))
            || (kind == "package-json" && text(properties, "package_parse_status") != Some("included"))
            || (kind == "javascript" && (get(properties, "parse_status") == &Null && properties_has(properties, "parse_status")
                || matches!(text(properties, "parse_status"), Some("failed" | "skipped" | "partial"))))
    })
}
fn properties_has(value: &Json, key: &str) -> bool { matches!(value, Obj(fields) if fields.contains_key(key)) }
fn unresolved_endpoint_target(node: &Json) -> bool { text(node, "kind") == Some("endpoint") && !endpoint_correspondence(node).1 }
fn unresolved_endpoint_kinds(graph: &Json) -> BTreeSet<Option<String>> {
    array(graph, "nodes").unwrap_or(&[]).iter().filter(|node| text(node, "kind") == Some("endpoint"))
        .filter_map(|node| (!endpoint_correspondence(node).1).then(|| endpoint_correspondence(node).2)).collect()
}
fn opposite_endpoint_uncertain(node: &Json, kinds: &BTreeSet<Option<String>>) -> bool {
    if text(node, "kind") != Some("endpoint") || kinds.is_empty() { return false; }
    let kind = endpoint_correspondence(node).2;
    kind.is_none() || kinds.contains(&None) || kinds.contains(&kind)
}
fn own_comparison_limitations(node: &Json) -> Vec<String> {
    let endpoint_uncertain = unresolved_endpoint_target(node);
    let mut limitations = BTreeSet::new();
    if endpoint_uncertain { limitations.insert("Endpoint target identity remains unresolved; any matched source site aligns retained syntax, not an established runtime destination.".to_owned()); }
    for observation in array(node, "observations").unwrap_or(&[]) {
        if endpoint_uncertain || matches!(text(get(observation, "evidence"), "state"), Some("unknown" | "unavailable")) {
            limitations.extend(text_values(get(observation, "evidence"), "limitations"));
        }
    }
    limitations.into_iter().collect()
}
fn native_links(node: &Json, sources: &[Json]) -> Vec<String> {
    let Some(identity) = content_identity(node) else { return Vec::new() };
    let digest = identity.strip_prefix("content:").unwrap_or(&identity);
    sources.iter().filter(|source| text(get(get(source, "subject"), "identity"), "sha256") == Some(digest))
        .filter_map(|source| text(source, "evidence_id").map(str::to_owned)).collect()
}

fn absence_claimable(coverage: &Json) -> bool {
    text(coverage, "status") == Some("complete") && !matches!(get(coverage, "truncated"), Bool(true))
        && (get(coverage, "omitted_count") == &Null || u64_value(get(coverage, "omitted_count")) == Some(0))
}

fn comparison_coverage(left: &Json, right: &Json) -> Json {
    let lc = get(left, "coverage");
    let rc = get(right, "coverage");
    let ls = text(lc, "status").unwrap_or("unknown");
    let rs = text(rc, "status").unwrap_or("unknown");
    let status = if ls == "complete" && rs == "complete" { "complete-within-inputs" }
        else if ["unknown", "unavailable"].contains(&ls) || ["unknown", "unavailable"].contains(&rs) { "unknown" }
        else if matches!(get(lc, "truncated"), Bool(true)) || matches!(get(rc, "truncated"), Bool(true)) { "truncated" }
        else { "partial" };
    obj(vec![
        ("left_graph_status", s(ls)), ("right_graph_status", s(rs)),
        ("left_graph_omitted_count", get(lc, "omitted_count").clone()),
        ("right_graph_omitted_count", get(rc, "omitted_count").clone()),
        ("status", s(status)),
    ])
}

fn comparison_limitations(left: &Json, right: &Json) -> Vec<String> {
    let mut out = vec![
        "Application comparison never uses bundler module ordinals as persistent identity and performs no fuzzy pairing.".into(),
        "Exact digest equality proves byte identity only; source-map, structural-fingerprint, and semantic-key matches retain inferred confidence.".into(),
        "Minified names and chunk locations are not assumed stable across versions.".into(),
        "The comparison reads retained graphs and Evidence only; it does not execute either application.".into(),
        "Native Evidence is linked only by exact subject digest; provider snapshot reuse remains target/provider/profile exact.".into(),
    ];
    if text(get(left, "coverage"), "status") != Some("complete") || text(get(right, "coverage"), "status") != Some("complete") {
        out.push("At least one source graph is incomplete; unmatched entities on the opposite side remain unknown rather than added or removed.".into());
    }
    unique_sorted(out)
}

fn graph_complete(graph: &Json) -> bool { absence_claimable(get(graph, "coverage")) }

fn required_change_nodes(left: &Json, right: &Json, items: &[Json]) -> BTreeSet<String> {
    let mut required = BTreeSet::new();
    for id in text_values(left, "root_node_ids").into_iter().chain(text_values(right, "root_node_ids")) {
        if !id.is_empty() { required.insert(id); }
    }
    for item in items {
        for key in ["left_node_id", "right_node_id"] {
            if let Some(id) = text(item, key) {
                if !id.is_empty() { required.insert(id.to_owned()); }
            }
        }
    }
    required
}

fn build_change_graph(left: &Json, right: &Json, items: &[Json], left_evidence_id: &str, right_evidence_id: &str) -> Result<Json> {
    let required = required_change_nodes(left, right, items);
    let mut nodes_by_id = BTreeMap::<String, Json>::new();
    for node in array(left, "nodes").unwrap_or(&[]).iter().chain(array(right, "nodes").unwrap_or(&[])) {
        let id = text(node, "node_id").ok_or("Application graph node has no ID")?.to_owned();
        if !required.contains(&id) { continue; }
        if let Some(existing) = nodes_by_id.get_mut(&id) {
            if get(existing, "kind") != get(node, "kind") || get(existing, "identity") != get(node, "identity") {
                return Err("Colliding application node IDs disagree".into());
            }
            let mut observations = BTreeMap::<String, Json>::new();
            for observation in array(existing, "observations").unwrap_or(&[]).iter().chain(array(node, "observations").unwrap_or(&[])) {
                observations.insert(text(observation, "observation_id").unwrap_or("").to_owned(), observation.clone());
            }
            if let Obj(fields) = existing { fields.insert("observations".into(), Arr(observations.into_values().collect())); }
        } else { nodes_by_id.insert(id, node.clone()); }
    }
    let retained: BTreeSet<String> = nodes_by_id.keys().cloned().collect();
    let mut edges_by_id = BTreeMap::<String, Json>::new();
    for edge in array(left, "edges").unwrap_or(&[]).iter().chain(array(right, "edges").unwrap_or(&[])) {
        if retained.contains(text(edge, "source_node_id").unwrap_or("")) && retained.contains(text(edge, "target_node_id").unwrap_or("")) {
            edges_by_id.insert(text(edge, "edge_id").unwrap_or("").to_owned(), edge.clone());
        }
    }
    let left_by_id = array(left, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node))).collect::<BTreeMap<_, _>>();
    let right_by_id = array(right, "nodes").unwrap_or(&[]).iter().filter_map(|node| Some((text(node, "node_id")?.to_owned(), node))).collect::<BTreeMap<_, _>>();
    let change_coverage = change_graph_coverage(left, right);
    for item in items {
        if text(get(item, "match"), "status") != Some("matched") || text(item, "status") == Some("unchanged") { continue; }
        if text(item, "status") == Some("unknown") && !text_values(item, "dimensions").iter().any(|dimension| !["location", "coverage"].contains(&dimension.as_str())) { continue; }
        let left_id = text(item, "left_node_id").unwrap_or("");
        let right_id = text(item, "right_node_id").unwrap_or("");
        if left_id.is_empty() || right_id.is_empty() || left_id == right_id || !retained.contains(left_id) || !retained.contains(right_id) { continue; }
        let source_evidence = right_by_id.get(right_id).and_then(|node| first_observation_evidence(node))
            .or_else(|| left_by_id.get(left_id).and_then(|node| first_observation_evidence(node)));
        let (artifact, location) = source_evidence.map(|evidence| (get(evidence, "artifact").clone(), get(evidence, "location").clone()))
            .unwrap_or_else(|| (unavailable("unresolved", "Compared node has no artifact-backed observation."), unavailable("unresolved", "Compared node has no actionable source location.")));
        let mut edge_limits = vec!["Cross-version pairing is inferred from the stated match basis; changed_from does not prove runtime reachability.".to_owned()];
        edge_limits.extend(text_values(item, "limitations"));
        let edge_evidence = obj(vec![
            ("authority", s("cross-version-comparison")), ("state", s("inferred")),
            ("confidence", if text(get(item, "match"), "confidence") == Some("medium") { s("medium") } else { s("high") }),
            ("artifact", artifact), ("location", location),
            ("extractor", obj(vec![("name", s("rea-application-version-comparison")), ("version", s("1")), ("operation", s("compare_application_versions")), ("executable_sha256", Null)])),
            ("coverage", change_coverage.clone()),
            ("limitations", string_array(unique_sorted(edge_limits))),
            ("evidence_ids", string_array(unique_sorted([left_evidence_id.to_owned(), right_evidence_id.to_owned()]))),
        ]);
        let mut semantic = obj(vec![
            ("source_node_id", s(right_id)), ("target_node_id", s(left_id)), ("relation", s("changed_from")),
            ("properties", obj(vec![("comparison_item_id", get(item, "item_id").clone()), ("status", get(item, "status").clone()), ("match_basis", get(get(item, "match"), "basis").clone()), ("match_confidence", get(get(item, "match"), "confidence").clone()), ("dimensions", get(item, "dimensions").clone())])),
            ("evidence", edge_evidence), ("identifier_strategy", obj(vec![("strategy", s("semantic-content-sha256")), ("stability", s("relationship-exact"))])),
        ]);
        let edge_id = format!("jag_edge_{}", super::super::digest_json(&semantic)?);
        if let Obj(fields) = &mut semantic { fields.insert("edge_id".into(), s(&edge_id)); }
        edges_by_id.insert(edge_id, semantic);
    }
    let roots = unique_sorted(text_values(left, "root_node_ids").into_iter().chain(text_values(right, "root_node_ids")).filter(|id| retained.contains(id)));
    let roots = if roots.is_empty() { nodes_by_id.keys().next().cloned().into_iter().collect() } else { roots };
    let mut limitations = Vec::new();
    limitations.extend(text_values(left, "limitations").into_iter().map(|value| format!("Left: {value}")));
    limitations.extend(text_values(right, "limitations").into_iter().map(|value| format!("Right: {value}")));
    limitations.push("changed_from edges are cross-version inferences and never promote structural or semantic matches to exact identity.".into());
    limitations.push("The change graph contains compared entities and their retained relationships; it is not an executable application.".into());
    let mut graph = obj(vec![
        ("schema", s("JavaScriptApplicationGraph")), ("root_node_ids", string_array(roots)),
        ("nodes", Arr(nodes_by_id.into_values().collect())), ("edges", Arr(edges_by_id.into_values().collect())),
        ("coverage", change_coverage), ("limitations", string_array(unique_sorted(limitations))),
    ]);
    let graph_id = format!("jag_{}", super::super::digest_json(&graph)?);
    if let Obj(fields) = &mut graph { fields.insert("graph_id".into(), s(&graph_id)); }
    if !super::super::graph_parsing::application_graph_valid(&graph) { return Err("Generated application comparison graph failed validation".into()); }
    Ok(graph)
}

fn first_observation_evidence(node: &Json) -> Option<&Json> { array(node, "observations")?.first().map(|obs| get(obs, "evidence")) }
fn unavailable(reason: &str, detail: &str) -> Json { obj(vec![("available", Bool(false)), ("reason", s(reason)), ("detail", s(detail))]) }

fn coverage_knowledge(status: &str) -> &str { if status == "unavailable" { "unknown" } else { status } }

fn join_coverage_status(left: &str, right: &str) -> &'static str {
    if left == "unknown" || right == "unknown" { "unknown" }
    else if left == "partial" || right == "partial" { "partial" }
    else { "complete" }
}

fn change_graph_coverage(left: &Json, right: &Json) -> Json {
    let lc = get(left, "coverage"); let rc = get(right, "coverage");
    let joined = join_coverage_status(
        coverage_knowledge(text(lc, "status").unwrap_or("unknown")),
        coverage_knowledge(text(rc, "status").unwrap_or("unknown")),
    );
    let limits = unique_limits(array(lc, "limits").unwrap_or(&[]).iter().chain(array(rc, "limits").unwrap_or(&[])).cloned());
    let (truncated, omitted_count) = if joined == "complete" { (Bool(false), Num("0".into())) }
        else if joined == "unknown" { (Bool(false), Null) }
        else {
            let truncated = matches!(get(lc, "truncated"), Bool(true)) || matches!(get(rc, "truncated"), Bool(true));
            let omitted = match (get(lc, "omitted_count"), get(rc, "omitted_count")) {
                (Null, _) | (_, Null) => Null,
                _ => match (u64_value(get(lc, "omitted_count")), u64_value(get(rc, "omitted_count"))) {
                    (Some(a), Some(b)) => Num(a.saturating_add(b).to_string()),
                    _ => Null,
                },
            };
            (Bool(truncated), omitted)
        };
    obj(vec![("status", s(joined)), ("truncated", truncated), ("omitted_count", omitted_count), ("limits", limits)])
}

fn unique_limits(items: impl Iterator<Item = Json>) -> Json {
    let mut by_key = BTreeMap::<String, Json>::new();
    for item in items { by_key.insert(format!("{}\0{}\0{}", text(&item, "name").unwrap_or(""), get(&item, "value").string(), text(&item, "unit").unwrap_or("")), item); }
    let mut rows = by_key.into_values().collect::<Vec<_>>();
    rows.sort_by_key(|item| text(item, "name").unwrap_or("").to_owned());
    Arr(rows)
}

fn ids(records: &[Json]) -> Vec<String> { records.iter().filter_map(|record| text(record, "evidence_id").map(str::to_owned)).collect() }
fn count_status(items: &[Json], status: &str) -> Json { Num(items.iter().filter(|item| text(item, "status") == Some(status)).count().to_string()) }
fn count_basis(items: &[Json], basis: &str) -> Json { Num(items.iter().filter(|item| text(get(item, "match"), "basis") == Some(basis)).count().to_string()) }
fn is_digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) }
fn string_array(values: impl IntoIterator<Item = String>) -> Json { Arr(values.into_iter().map(|value| s(&value)).collect()) }
fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> { get(value, key).text().ok() }
fn text_values(value: &Json, key: &str) -> Vec<String> { array(value, key).unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect() }
fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> { get(value, key).array().ok().map(Vec::as_slice) }
fn u64_value(value: &Json) -> Option<u64> { match value { Num(raw) => raw.parse().ok(), _ => None } }
fn unique_sorted(values: impl IntoIterator<Item = String>) -> Vec<String> { values.into_iter().collect::<BTreeSet<_>>().into_iter().collect() }
fn ordered_unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut kept = Vec::new();
    for value in values {
        if seen.insert(value.clone()) { kept.push(value); }
    }
    kept
}


