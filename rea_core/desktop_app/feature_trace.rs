use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{
    authenticate_evidence, digest_json,
    evidence_envelope_with_metadata, get, get_array, n, o, s, text_field,
};

#[path = "unicode_normalization.rs"]
mod unicode_normalization;

#[derive(Clone)]
struct Candidate {
    basis: String,
    field: String,
    selection_path: String,
    value: String,
}

pub(super) fn trace_application_feature(args: &Json) -> Result<Json, String> {
    let supplied = args.get("application")?;
    let evidence = application_evidence(supplied)?;
    let normalized = get(&evidence, "normalized_result");
    let graph_value = get(normalized, "graph");
    let graph = if matches!(graph_value, Null) { normalized } else { graph_value };
    let nodes = get_array(graph, "nodes").ok_or_else(|| super::error_envelope(
        "invalid_input", "input", "Application Evidence does not contain a retained JavaScript graph", None,
    ).string())?;
    let edges = get_array(graph, "edges").cloned().unwrap_or_default();
    let seed_input = args.get("seed")?;
    let seed_kind = text_field(seed_input, "kind");
    let seed_value = text_field(seed_input, "value");
    let match_mode = text_field(seed_input, "match");
    let match_mode = if match_mode.is_empty() {
        if seed_kind == "string" { "contains" } else { "exact" }
    } else { match_mode.as_str() };
    let case_sensitive = matches!(get(seed_input, "case_sensitive"), Bool(true));
    let direction = text_field(args, "direction");
    let direction = if direction.is_empty() { "both" } else { direction.as_str() };
    if !matches!(direction, "outgoing" | "incoming" | "both") {
        return Err("direction must be outgoing, incoming or both".into());
    }
    if !matches!(seed_kind.as_str(), "node-id" | "route" | "string" | "channel" | "module" | "native-export" | "api") {
        return Err("seed.kind must be node-id, route, string, channel, module, native-export or api".into());
    }
    if !matches!(match_mode, "exact" | "contains") {
        return Err("seed.match must be exact or contains".into());
    }
    if seed_value.is_empty() && match_mode != "exact" {
        return Err("An empty seed value requires exact matching".into());
    }

    let mut matched = Vec::<(Json, Candidate)>::new();
    for node in nodes {
        if let Some(candidate) = matching_candidate(node, &seed_kind, &seed_value, match_mode, case_sensitive, seed_input) {
            matched.push((node.clone(), candidate));
        }
    }
    matched.sort_by_key(|(node, candidate)| (
        text_field(node, "node_id"), candidate.basis.clone(), candidate.field.clone(),
    ));
    let starts = matched.iter().map(|(node, _)| node.clone()).collect::<Vec<_>>();
    let seed_matches = matched.iter().map(|(node, candidate)| o(vec![
        ("node_id", get(node, "node_id").clone()), ("kind", get(node, "kind").clone()),
        ("basis", s(&candidate.basis)), ("field", s(&candidate.field)),
    ])).collect::<Vec<_>>();

    let (traced_nodes, traced_edges, predecessors) = traverse(nodes, &edges, &starts, direction);
    let source_evidence_id = text_field(&evidence, "evidence_id");
    let source_graph_id = {
        let id = text_field(graph, "graph_id");
        if id.is_empty() { format!("jag_{}", digest_json(graph)?) } else { id }
    };
    let source_status = normalized_coverage_status(get(get(graph, "coverage"), "status"));
    let trace_seed = normalized_seed(seed_input, &seed_kind, &seed_value, match_mode, case_sensitive);
    let semantic_graph = semantic_graph_value(normalized);
    let semantic_discovery = if starts.is_empty() {
        semantic_discovery(semantic_graph, &seed_kind, &seed_value, match_mode, case_sensitive, args)?
    } else { None };

    let native_evidence = get_array(args, "native_observations").cloned().unwrap_or_default();
    for record in &native_evidence { authenticate_evidence(record)?; }
    let native_handoffs = native_handoffs(nodes, &edges, &traced_nodes, &native_evidence);
    let mut evidence_links = vec![source_evidence_id.clone()];
    for handoff in &native_handoffs {
        if let Some(ids) = get_array(handoff, "evidence_ids") {
            evidence_links.extend(ids.iter().map(|value| value.text().unwrap_or("").to_owned()));
        }
    }
    evidence_links.sort(); evidence_links.dedup();

    let paths = terminal_paths(&traced_nodes, &traced_edges, &predecessors, &starts)?;
    let facts = fact_summary(&traced_nodes, &traced_edges);
    let trace_status = if starts.is_empty() { "no-match" } else if source_status == "complete" { "complete-within-source" } else { "partial" };
    let graph_out = if starts.is_empty() { Null } else {
        let coverage = if source_status == "complete" {
            o(vec![("status", s("complete")), ("truncated", Bool(false)), ("omitted_count", n(0)), ("limits", Arr(Vec::new()))])
        } else { get(graph, "coverage").clone() };
        let mut limitations = get_array(graph, "limitations").cloned().unwrap_or_default();
        limitations.push(s("Trace edges retain their source authority; graph connectivity does not prove runtime execution or reachability."));
        sort_unique_json_strings(&mut limitations);
        let mut content = o(vec![
            ("schema", get(graph, "schema").clone()),
            ("root_node_ids", sorted_ids(starts.iter().map(|node| text_field(node, "node_id")))),
            ("nodes", Arr(traced_nodes.clone())), ("edges", Arr(traced_edges.clone())),
            ("coverage", coverage), ("limitations", Arr(limitations)),
        ]);
        let id = format!("jag_{}", digest_json(&content)?);
        if let Obj(fields) = &mut content { fields.insert("graph_id".into(), s(&id)); }
        content
    };

    let mut limitations = Vec::<String>::new();
    if starts.is_empty() {
        limitations.push("No application graph entity matched the literal seed; this is not evidence that the feature is absent.".into());
        if semantic_discovery.is_some() {
            limitations.push("Semantic discovery matches retained node labels and direct string call arguments; matches are starting points, not application-graph feature traces. Use trace_javascript_semantics with a returned trace_seed and the same application Evidence.".into());
        }
    } else {
        limitations.extend([
            "A trace reports graph relationships, not proof that code executed or that a feature is reachable in every state.".to_string(),
            "Static, native, passive-runtime, inferred, and unknown facts retain their original authority in the returned graph.".to_string(),
            "Native handoffs never open a binary or invoke a provider automatically; snapshot reuse remains provider/profile/target exact.".to_string(),
        ]);
    }
    if source_status != "complete" {
        limitations.push("The source application graph is incomplete; unmatched seeds and frontiers remain unknown.".into());
    }
    limitations.sort(); limitations.dedup();

    let mut semantic = vec![
        ("source_evidence_id", s(&source_evidence_id)), ("source_graph_id", s(&source_graph_id)),
        ("seed", trace_seed.clone()), ("direction", s(direction)), ("seed_matches", Arr(seed_matches)),
    ];
    if let Some(discovery) = semantic_discovery { semantic.push(("semantic_discovery", discovery)); }
    semantic.extend([
        ("graph", graph_out), ("paths", Arr(paths.clone())), ("native_handoffs", Arr(native_handoffs.clone())),
        ("summary", o(vec![
            ("matched_seeds", n(starts.len() as u64)), ("traced_nodes", n(traced_nodes.len() as u64)),
            ("traced_edges", n(traced_edges.len() as u64)), ("terminal_paths", n(paths.len() as u64)),
            ("native_handoffs", n(native_handoffs.len() as u64)), ("observed_facts", n(facts.0)),
            ("inferred_facts", n(facts.1)), ("unknown_facts", n(facts.2)), ("unavailable_facts", n(facts.3)),
        ])),
        ("coverage", o(vec![
            ("status", s(trace_status)), ("source_graph_status", s(source_status)),
            ("total_seed_matches", n(starts.len() as u64)),
        ])),
        ("evidence_links", Arr(evidence_links.iter().map(|id| s(id)).collect())),
        ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let semantic_value = o(semantic.clone());
    semantic.push(("trace_id", s(&format!("jatr_{}", digest_json(&semantic_value)?))));
    let normalized_result = o(semantic);
    let subject = get(&evidence, "subject").clone();
    let mut native_ids = native_evidence.iter().map(|record| text_field(record, "evidence_id")).collect::<Vec<_>>();
    native_ids.sort(); native_ids.dedup();
    let mut parameters = o(vec![
        ("application_evidence_id", s(&source_evidence_id)),
        ("native_evidence_ids", Arr(native_ids.iter().map(|id| s(id)).collect())),
        ("seed", trace_seed), ("direction", s(direction)),
    ]);
    if let Obj(page) = get(args, "semantic_page") {
        if let Obj(fields) = &mut parameters { fields.insert("semantic_page".into(), Obj(page.clone())); }
    }
    evidence_envelope_with_metadata(
        "trace_application_feature", parameters, subject, normalized_result, "inferred", "analyst-inference",
        limitations, Vec::new(), evidence_links.iter().map(|id| s(id)).collect(), Null,
        "rea-javascript-application-workflows", "REA JavaScript application workflows", "rea.application-feature-trace",
    )
}

fn application_evidence(supplied: &Json) -> Result<Json, String> {
    if !text_field(supplied, "evidence_id").is_empty() {
        authenticate_evidence(supplied)?;
        return Ok(supplied.clone());
    }

    let invalid = |message: &str| super::error_envelope("invalid_input", "input", message, None).string();
    let graph = supplied.get("graph").map_err(|_| invalid("Application input must be a JavaScript analysis graph or authenticated Evidence"))?;
    if text_field(graph, "schema") != "JavaScriptApplicationGraph" {
        return Err(invalid("Application input must contain a JavaScriptApplicationGraph"));
    }
    let graph_id = text_field(graph, "graph_id");
    let roots = get_array(graph, "root_node_ids").ok_or_else(|| invalid("Application graph must declare one root node"))?;
    if roots.len() != 1 {
        return Err(invalid("Application graph must declare exactly one root node"));
    }
    let root_id = roots[0].text().map_err(|_| invalid("Application graph root node id must be text"))?;
    let nodes = get_array(graph, "nodes").ok_or_else(|| invalid("Application graph must include nodes"))?;
    let node_ids = nodes.iter().map(|node| {
        node.get("node_id").and_then(Json::text).map(str::to_owned)
            .map_err(|_| invalid("Every application graph node must include a text node_id"))
    }).collect::<Result<Vec<_>, _>>()?;
    if !node_ids.iter().any(|id| id.as_str() == root_id) {
        return Err(invalid("Application graph root node is not present in its node inventory"));
    }
    if get_array(graph, "edges").is_none() {
        return Err(invalid("Application graph must include an edges array"));
    }
    let mut graph_content = graph.clone();
    if let Obj(fields) = &mut graph_content { fields.remove("graph_id"); }
    let expected_graph_id = format!("jag_{}", digest_json(&graph_content)?);
    if graph_id != expected_graph_id {
        return Err(invalid("Application graph identifier does not match its root and node identities"));
    }

    let root_sha = text_field(supplied, "root_artifact_sha256");
    if root_sha.len() != 64 || !root_sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("Application analysis must include a SHA-256 root artifact identity"));
    }
    if digest_json(graph)? != text_field(supplied, "inventory_graph_sha256") {
        return Err(invalid("Application graph content does not match its declared graph digest"));
    }
    let semantic = get(supplied, "semantic_graph");
    if text_field(semantic, "root_artifact_sha256") != root_sha
        || text_field(semantic, "application_graph_id") != graph_id
    {
        return Err(invalid("Semantic application graph identity does not match the application graph"));
    }
    let input_path = text_field(supplied, "input_path");
    if input_path.is_empty() {
        return Err(invalid("Application analysis must retain its input path"));
    }

    let path = std::path::Path::new(&input_path);
    let name = path.file_name().and_then(|part| part.to_str()).filter(|part| !part.is_empty()).unwrap_or("application");
    let format = text_field(supplied, "format");
    let subject = o(vec![
        ("kind", s("application")),
        ("name", s(name)),
        ("local_path", s(&input_path)),
        ("identity", o(vec![
            ("kind", s("file")), ("sha256", s(&root_sha)), ("format", s(&format)),
        ])),
    ]);
    let parameters = o(vec![
        ("input_path", s(&input_path)), ("root_artifact_sha256", s(&root_sha)),
        ("application_graph_id", s(&graph_id)),
    ]);
    let mut limitations = get_array(supplied, "limitations").cloned().unwrap_or_default();
    limitations.push(s("The raw JavaScript analysis graph was integrity-checked and wrapped locally because its public result did not include an Evidence envelope."));
    evidence_envelope_with_metadata(
        "analyze_javascript_application", parameters, subject, supplied.clone(), "observed", "shipped-artifact",
        limitations.iter().map(|value| value.text().unwrap_or("").to_owned()).collect(),
        vec![o(vec![("kind", s("artifact-path")), ("path", s(&input_path))])],
        Vec::new(), Null, "desktop-javascript-analysis", "JavaScript application analyzer", "rea.javascript-application-analysis",
    )
}

fn matching_candidate(node: &Json, kind: &str, query: &str, mode: &str, case_sensitive: bool, seed: &Json) -> Option<Candidate> {
    let node_id = text_field(node, "node_id");
    if kind == "node-id" {
        return (node_id == query).then_some(Candidate { basis: "node-id".into(), field: "node_id".into(), selection_path: "node_id".into(), value: node_id });
    }
    if !kind_matches(node, kind) { return None; }
    if kind == "api" {
        if let Some(entry_path) = get_array(seed, "entry_path") {
            let required = entry_path.iter().map(|part| part.text().unwrap_or("").to_owned()).collect::<Vec<_>>();
            let has_path = get_array(node, "observations").is_some_and(|rows| rows.iter().any(|observation| {
                let props = get(observation, "properties");
                match get(props, "entry_path") {
                    Arr(items) => items.len() == required.len() && items.iter().zip(&required).all(|(actual, expected)| actual.text().ok() == Some(expected.as_str())),
                    _ => false,
                }
            }));
            if !has_path { return None; }
        }
    }
    let candidates = candidate_fields(node, kind);
    candidates.into_iter().find(|candidate| matches_text(&candidate.value, query, case_sensitive, mode == "contains"))
}

fn kind_matches(node: &Json, kind: &str) -> bool {
    let node_kind = text_field(node, "kind");
    match kind {
        "string" => true,
        "route" => node_kind == "endpoint" && get_array(node, "observations").is_some_and(|rows| rows.iter().any(|row| text_field(get(row, "properties"), "endpoint_kind") == "route")),
        "api" => node_kind == "context-bridge-api" || (node_kind == "javascript-expression" && get_array(node, "observations").is_some_and(|rows| rows.iter().any(|row| text_field(get(row, "properties"), "step_kind") == "exposure"))),
        "channel" => node_kind == "ipc-channel",
        "module" => matches!(node_kind.as_str(), "javascript-asset" | "javascript-module" | "source-module")
            && !get_array(node, "observations").is_some_and(|rows| rows.iter().any(|row| text_field(get(row, "properties"), "semantic_role") == "export-binding")),
        "native-export" => node_kind == "native-export",
        _ => false,
    }
}

fn candidate_fields(node: &Json, seed_kind: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    if seed_kind == "route" {
        if let Some(observations) = get_array(node, "observations") {
            for (index, observation) in observations.iter().enumerate() {
                let prefix = format!("observations[{index}].properties");
                for key in ["value", "path"] {
                    add_candidate(&mut out, "property", &format!("{prefix}.{key}"), get(get(observation, "properties"), key));
                }
            }
        }
        return out;
    }
    let identity = get(node, "identity");
    match text_field(identity, "strategy").as_str() {
        "content-digest" => add_candidate(&mut out, "identity", "identity", get(identity, "sha256")),
        "source-map-original" => {
            add_candidate(&mut out, "identity", "identity.original_source", get(identity, "original_source"));
            add_candidate(&mut out, "identity", "identity.source_root", get(identity, "source_root"));
        }
        "canonical-path" => add_candidate(&mut out, "identity", "identity.path", get(identity, "path")),
        "artifact-local-key" => add_candidate(&mut out, "identity", "identity.key", get(identity, "key")),
        "runtime-instance" => add_candidate(&mut out, "identity", "identity.runtime_key", get(identity, "runtime_key")),
        _ => {}
    }
    if let Some(observations) = get_array(node, "observations") {
        for (index, observation) in observations.iter().enumerate() {
            let prefix = format!("observations[{index}].properties");
            let label = get(observation, "label");
            if let Str(value) = label { let field = format!("observations[{index}].label"); out.push(Candidate { basis: "label".into(), selection_path: field.clone(), field, value: value.clone() }); }
            let resolution = get(get(observation, "source_map_reference"), "resolution");
            if text_field(resolution, "kind") != "unresolved" {
                add_candidate(&mut out, "property", &format!("observations[{index}].source_map_reference.resolution.path"), get(resolution, "path"));
            }
            if seed_kind == "route" {
                for key in ["value", "path"] { add_candidate(&mut out, "property", &format!("{prefix}.{key}"), get(get(observation, "properties"), key)); }
            } else {
                collect_property_candidates(get(observation, "properties"), &prefix, &prefix, &mut out);
            }
        }
    }
    if seed_kind != "string" {
        out.retain(|candidate| {
            let names: &[&str] = match seed_kind {
                "route" => &[".label", ".value", ".path"],
                "api" => &[".label", ".api_name", ".api_key", ".key", ".methods", ".members"],
                "channel" => &[".label", ".channel", ".key"],
                "module" => &[".label", ".module_key", ".path", ".source", ".original_source", ".source_root", ".exports"],
                "native-export" => &[".label", ".key", ".requested_members", ".members"],
                _ => &[],
            };
            names.iter().any(|name| {
                let selection_name = matches!(*name, ".members" | ".methods" | ".exports" | ".requested_members");
                let field = if selection_name { candidate.selection_path.as_str() } else { candidate.field.as_str() };
                field == "identity" || field.ends_with(name)
            })
        });
    }
    out
}

fn add_candidate(out: &mut Vec<Candidate>, basis: &str, field: &str, value: &Json) {
    if let Str(value) = value { out.push(Candidate { basis: basis.into(), field: field.into(), selection_path: field.into(), value: value.clone() }); }
}

fn collect_property_candidates(value: &Json, path: &str, selection_path: &str, output: &mut Vec<Candidate>) {
    match value {
        Str(value) => output.push(Candidate { basis: "property".into(), field: path.into(), selection_path: selection_path.into(), value: value.clone() }),
        Arr(items) => for (index, item) in items.iter().enumerate() { collect_property_candidates(item, &format!("{path}[{index}]"), selection_path, output); },
        Obj(fields) => for (key, child) in fields { let nested = format!("{selection_path}.{key}"); collect_property_candidates(child, &format!("{path}.{key}"), &nested, output); },
        _ => {}
    }
    let _ = selection_path;
}

fn matches_text(value: &str, query: &str, case_sensitive: bool, contains: bool) -> bool {
    let (value, query) = if case_sensitive {
        (unicode_normalization::nfc(value), unicode_normalization::nfc(query))
    } else {
        (unicode_normalization::nfkc(value).to_lowercase(), unicode_normalization::nfkc(query).to_lowercase())
    };
    if contains { value.contains(&query) } else { value == query }
}

fn traverse(nodes: &[Json], edges: &[Json], starts: &[Json], direction: &str) -> (Vec<Json>, Vec<Json>, BTreeMap<String, (String, String)>) {
    let node_ids = nodes.iter().map(|node| text_field(node, "node_id")).collect::<BTreeSet<_>>();
    let mut adjacency = BTreeMap::<String, Vec<(Json, String, bool)>>::new();
    for edge in edges {
        let source = text_field(edge, "source_node_id");
        let target = text_field(edge, "target_node_id");
        if direction != "incoming" { adjacency.entry(source.clone()).or_default().push((edge.clone(), target.clone(), false)); }
        if direction != "outgoing" { adjacency.entry(target.clone()).or_default().push((edge.clone(), source.clone(), direction == "both" && text_field(edge, "relation") == "contains")); }
    }
    for entries in adjacency.values_mut() { entries.sort_by_key(|(edge, next, _)| (text_field(edge, "edge_id"), next.clone())); }
    let mut visited = BTreeSet::new();
    let mut ascended_only = BTreeSet::new();
    let mut retained_edges = BTreeMap::<String, Json>::new();
    let mut predecessors = BTreeMap::<String, (String, String)>::new();
    let mut queue = VecDeque::new();
    for node in starts {
        let id = text_field(node, "node_id");
        if visited.insert(id.clone()) { queue.push_back(id); }
    }
    while let Some(current) = queue.pop_front() {
        let confined = ascended_only.contains(&current);
        for (edge, next, ascends) in adjacency.get(&current).into_iter().flatten() {
            if confined && !ascends { continue; }
            let edge_id = text_field(edge, "edge_id");
            retained_edges.entry(edge_id.clone()).or_insert_with(|| edge.clone());
            if !node_ids.contains(next) { continue; }
            let next_confined = confined || *ascends;
            if visited.contains(next) && (next_confined || !ascended_only.contains(next)) { continue; }
            if visited.insert(next.clone()) { predecessors.insert(next.clone(), (current.clone(), edge_id)); }
            if next_confined { ascended_only.insert(next.clone()); } else { ascended_only.remove(next); }
            queue.push_back(next.clone());
        }
    }
    let traced_nodes = nodes.iter().filter(|node| visited.contains(&text_field(node, "node_id"))).cloned().collect::<Vec<_>>();
    let traced_edges = retained_edges.into_values().collect::<Vec<_>>();
    (traced_nodes, traced_edges, predecessors)
}

fn terminal_paths(nodes: &[Json], edges: &[Json], predecessors: &BTreeMap<String, (String, String)>, seeds: &[Json]) -> Result<Vec<Json>, String> {
    let seed_ids = seeds.iter().map(|node| text_field(node, "node_id")).collect::<BTreeSet<_>>();
    let edge_ids = edges.iter().map(|edge| (text_field(edge, "edge_id"), edge.clone())).collect::<BTreeMap<_, _>>();
    let mut out = Vec::new();
    for node in nodes {
        let node_id = text_field(node, "node_id");
        if !is_terminal(node) || (seed_ids.contains(&node_id) && nodes.len() != 1) { continue; }
        let mut node_ids = vec![node_id.clone()];
        let mut path_edge_ids = Vec::new();
        let mut current = node_id.clone();
        while let Some((previous, edge_id)) = predecessors.get(&current) {
            node_ids.push(previous.clone()); path_edge_ids.push(edge_id.clone()); current = previous.clone();
        }
        node_ids.reverse(); path_edge_ids.reverse();
        if path_edge_ids.iter().any(|id| !edge_ids.contains_key(id)) { continue; }
        let path_edges = path_edge_ids.iter().filter_map(|id| edge_ids.get(id)).collect::<Vec<_>>();
        let mut authorities = path_edges.iter().map(|edge| text_field(get(edge, "evidence"), "authority")).filter(|value| !value.is_empty()).collect::<Vec<_>>();
        authorities.sort(); authorities.dedup();
        let contains_inference = path_edges.iter().any(|edge| text_field(get(edge, "evidence"), "state") == "inferred");
        let mut semantic = o(vec![
            ("start_node_id", s(node_ids.first().map(String::as_str).unwrap_or(&node_id))),
            ("end_node_id", s(&node_id)), ("end_kind", get(node, "kind").clone()),
            ("node_ids", Arr(node_ids.iter().map(|id| s(id)).collect())),
            ("edge_ids", Arr(path_edge_ids.iter().map(|id| s(id)).collect())),
            ("authorities", Arr(authorities.iter().map(|authority| s(authority)).collect())),
            ("contains_inference", Bool(contains_inference)),
        ]);
        let path_id = format!("jatp_{}", digest_json(&semantic)?);
        if let Obj(fields) = &mut semantic { fields.insert("path_id".into(), s(&path_id)); }
        out.push(semantic);
    }
    out.sort_by_key(|path| text_field(path, "path_id"));
    Ok(out)
}

fn is_terminal(node: &Json) -> bool {
    matches!(text_field(node, "kind").as_str(), "endpoint" | "storage" | "url-scheme" | "native-addon" | "native-export" | "unknown")
        || (text_field(node, "kind") == "javascript-expression" && get_array(node, "observations").is_some_and(|rows| rows.iter().any(|row| text_field(get(row, "properties"), "step_kind") == "terminal")))
}

fn fact_summary(nodes: &[Json], edges: &[Json]) -> (u64, u64, u64, u64) {
    let mut counts = [0u64; 4];
    for evidence in nodes.iter().flat_map(|node| get_array(node, "observations").into_iter().flatten().map(|observation| get(observation, "evidence")))
        .chain(edges.iter().map(|edge| get(edge, "evidence"))) {
        let index = match text_field(evidence, "state").as_str() { "observed" => 0, "inferred" => 1, "unknown" => 2, "unavailable" => 3, _ => continue };
        counts[index] = counts[index].saturating_add(1);
    }
    (counts[0], counts[1], counts[2], counts[3])
}

fn native_handoffs(nodes: &[Json], edges: &[Json], traced: &[Json], native_evidence: &[Json]) -> Vec<Json> {
    let node_by_id = nodes.iter().map(|node| (text_field(node, "node_id"), node)).collect::<BTreeMap<_, _>>();
    let mut out = Vec::new();
    for addon in traced.iter().filter(|node| text_field(node, "kind") == "native-addon" && text_field(get(node, "identity"), "strategy") == "content-digest") {
        let digest = text_field(get(addon, "identity"), "sha256");
        if digest.is_empty() { continue; }
        let linked = native_evidence.iter().filter(|record| text_field(get(get(record, "subject"), "identity"), "sha256") == digest).collect::<Vec<_>>();
        let mut export_ids = BTreeSet::new();
        for edge in edges {
            let source = text_field(edge, "source_node_id"); let target = text_field(edge, "target_node_id");
            let relation = text_field(edge, "relation");
            let related = if source == text_field(addon, "node_id") && matches!(relation.as_str(), "contains" | "exposes") { Some(target) }
                else if target == text_field(addon, "node_id") && matches!(relation.as_str(), "imports" | "loads") { Some(source) } else { None };
            if let Some(id) = related { if node_by_id.get(&id).is_some_and(|node| text_field(node, "kind") == "native-export") { export_ids.insert(id); } }
        }
        let mut requested = BTreeSet::new();
        for id in &export_ids {
            if let Some(node) = node_by_id.get(id) {
                for observation in get_array(node, "observations").into_iter().flatten() {
                    for key in ["requested_members", "members"] {
                        if let Some(values) = get_array(get(observation, "properties"), key) {
                            for value in values { if let Ok(text) = value.text() { requested.insert(text.to_owned()); } }
                        }
                    }
                }
            }
        }
        let mut providers = BTreeMap::<String, Json>::new();
        let mut evidence_ids = Vec::new();
        for record in &linked {
            let provider = get(record, "provider").clone();
            let key = format!("{}\0{}\0{}", text_field(&provider, "id"), text_field(&provider, "name"), text_field(&provider, "version"));
            providers.entry(key).or_insert(provider);
            evidence_ids.push(text_field(record, "evidence_id"));
        }
        evidence_ids.sort(); evidence_ids.dedup();
        let path = get_addon_path(addon);
        out.push(o(vec![
            ("native_node_id", get(addon, "node_id").clone()), ("artifact_sha256", s(&digest)),
            ("artifact_path", if path.is_empty() { Null } else { s(&path) }),
            ("export_node_ids", Arr(export_ids.iter().map(|id| s(id)).collect())),
            ("requested_exports", Arr(requested.iter().map(|value| s(value)).collect())),
            ("status", s(if linked.is_empty() { "requires-provider-analysis" } else { "evidence-linked" })),
            ("providers", Arr(providers.into_values().collect())), ("evidence_ids", Arr(evidence_ids.iter().map(|id| s(id)).collect())),
            ("recommended_tools", Arr(["open_binary", "binary_overview", "search_procedures", "analyze_function", "xrefs"].iter().map(|name| s(name)).collect())),
        ]));
    }
    out.sort_by_key(|handoff| text_field(handoff, "native_node_id"));
    out
}

fn get_addon_path(addon: &Json) -> String {
    for observation in get_array(addon, "observations").into_iter().flatten() {
        let evidence = get(observation, "evidence");
        if matches!(get(get(evidence, "location"), "available"), Bool(true))
            && text_field(get(get(evidence, "location"), "value"), "kind") == "artifact-path" {
            return text_field(get(get(evidence, "location"), "value"), "path");
        }
    }
    String::new()
}

fn semantic_graph_value(normalized: &Json) -> &Json {
    let value = get(normalized, "semantic_graph");
    if matches!(value, Null) { get(get(normalized, "result"), "semantic_graph") } else { value }
}

fn semantic_discovery(graph: &Json, seed_kind: &str, query: &str, mode: &str, case_sensitive: bool, args: &Json) -> Result<Option<Json>, String> {
    if seed_kind != "string" || matches!(graph, Null) { return Ok(None); }
    let Some(nodes) = get_array(graph, "nodes") else { return Ok(None); };
    let offset = integer_arg(args, "semantic_page", "offset", 0)?;
    let limit = integer_arg(args, "semantic_page", "limit", 64)?.max(1);
    let mut total = 0usize;
    let mut matches = Vec::new();
    for node in nodes {
        let mut values = Vec::new();
        if let Str(label) = get(node, "label") { values.push(label.clone()); }
        if text_field(node, "kind") == "call-site" {
            if let Some(arguments) = get_array(get(node, "properties"), "arguments") {
                for argument in arguments {
                    if matches!(get(argument, "value"), Str(_)) { values.push(text_field(argument, "value")); }
                }
            }
        }
        if !values.iter().any(|value| matches_text(value, query, case_sensitive, mode == "contains")) { continue; }
        if total >= offset && matches.len() < limit {
            let id = text_field(node, "node_id");
            matches.push(o(vec![
                ("node_id", get(node, "node_id").clone()), ("kind", get(node, "kind").clone()),
                ("trace_seed", o(vec![("kind", s("semantic-node")), ("node_id", s(&id))])),
            ]));
        }
        total += 1;
    }
    let next_offset = if offset.saturating_add(matches.len()) < total { n((offset + matches.len()) as u64) } else { Null };
    let status = normalized_coverage_status(get(get(graph, "coverage"), "status"));
    Ok(Some(o(vec![
        ("source_graph_id", get(graph, "graph_id").clone()), ("source_coverage", s(status)),
        ("total", n(total as u64)), ("offset", n(offset as u64)), ("limit", n(limit as u64)),
        ("next_offset", next_offset), ("matches", Arr(matches)),
    ])))
}

fn normalized_seed(seed: &Json, kind: &str, value: &str, mode: &str, case_sensitive: bool) -> Json {
    let mut fields = vec![("kind", s(kind)), ("value", s(value)), ("match", s(mode)), ("case_sensitive", Bool(case_sensitive))];
    if let Ok(entry_path) = seed.get("entry_path") { fields.push(("entry_path", entry_path.clone())); }
    o(fields)
}

fn normalized_coverage_status(value: &Json) -> &'static str {
    match value.text().unwrap_or("") { "complete" => "complete", "partial" => "partial", "unavailable" => "unavailable", _ => "unknown" }
}

fn integer_arg(args: &Json, object_key: &str, key: &str, default: usize) -> Result<usize, String> {
    match args.get(object_key).and_then(|value| value.get(key)) {
        Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<usize>().map_err(|_| format!("{object_key}.{key} must be a nonnegative integer")),
        Ok(_) => Err(format!("{object_key}.{key} must be an integer")),
        Err(_) => Ok(default),
    }
}

fn sorted_ids(values: impl Iterator<Item = String>) -> Json {
    let mut values = values.collect::<Vec<_>>(); values.sort(); values.dedup(); Arr(values.iter().map(|value| s(value)).collect())
}

fn sort_unique_json_strings(values: &mut Vec<Json>) {
    values.sort_by_key(|value| value.text().unwrap_or("").to_owned());
    values.dedup_by(|left, right| left == right);
}
