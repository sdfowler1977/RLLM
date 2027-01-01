use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{evidence_envelope, get, get_array, n, o, s, text_field};

struct Target {
    path: String,
    sha256: String,
    format: String,
    subject: Json,
}

fn active_target() -> Result<Target, String> {
    let active = crate::session_db::active_document().ok_or_else(|| super::no_active_app().unwrap_err())?;
    let active_path = active.path.to_string_lossy().into_owned();
    crate::image_load::bind_open_image(&active_path)?;
    let evidence = crate::image_load::call("inspect_native_load_image", &o(Vec::new()))?;
    let subject = evidence.get("subject").cloned().map_err(|_| "The active image provider returned no subject identity".to_string())?;
    let identity = get(&subject, "identity");
    let format = text_field(identity, "format");
    let path = text_field(&evidence, "caller_input_path");
    if path.is_empty() { return Err("The active image provider did not retain the target path".into()); }
    let sha256 = text_field(identity, "sha256");
    if sha256.len() != 64 { return Err("The active image provider did not retain the target digest".into()); }
    Ok(Target { path, sha256, format, subject })
}

fn require_macho(target: &Target) -> Result<(), String> {
    if matches!(target.format.as_str(), "mach-o" | "mach-o-universal") { return Ok(()); }
    let message = format!("This operation requires an active Mach-O target; the active image is {}", target.format);
    Err(super::error_envelope("invalid_input", "input", &message, None).string())
}

pub(super) fn trace_feature(args: &Json) -> Result<Json, String> {
    let target = active_target()?;
    let query = args.get("query")?.text()?;
    if query.is_empty() { return Err("query must contain at least one character".into()); }
    let case_sensitive = match args.get("case_sensitive") { Ok(Bool(value)) => *value, Ok(_) => return Err("case_sensitive must be a boolean".into()), Err(_) => false };
    let document = s(&target.path);
    let search_args = o(vec![("pattern", s(query)), ("mode", s("literal")), ("case_sensitive", Bool(case_sensitive)), ("document", document.clone())]);
    let procedure_result = crate::procedures::call("search_procedures", &search_args)?;
    let string_result = crate::strings_index::call("search_strings", &search_args)?;
    let mut matches = Vec::new();
    for row in get_array(&procedure_result, "matches").cloned().unwrap_or_default() {
        let address = text_field(&row, "address");
        if address.is_empty() { continue; }
        let name = text_field(&row, "value");
        let mut fields = vec![
            ("address", s(&address)), ("value", s(&name)), ("type", s("procedure")),
            ("procedure", get(&row, "procedure").clone()),
        ];
        if get(&row, "classification") != &Null { fields.push(("classification", get(&row, "classification").clone())); }
        if get(&row, "symbol") != &Null { fields.push(("symbol", get(&row, "symbol").clone())); }
        if get(&row, "matched_aliases") != &Null { fields.push(("matched_aliases", get(&row, "matched_aliases").clone())); }
        matches.push(o(fields));
    }
    for row in get_array(&string_result, "normalized_result").cloned().unwrap_or_default() {
        let address = text_field(&row, "address");
        if address.is_empty() { continue; }
        let mut fields = vec![
            ("address", s(&address)), ("value", get(&row, "value").clone()), ("type", s("string")),
            ("string", get(&row, "string").clone()),
        ];
        for field in ["section", "classification"] {
            if get(&row, field) != &Null { fields.push((field, get(&row, field).clone())); }
        }
        matches.push(o(fields));
    }
    let (references, truncated) = xrefs_for_matches(&matches, &target.path)?;
    matches.sort_by_key(|item| text_field(item, "address"));
    matches.dedup_by_key(|item| (text_field(item, "address"), text_field(item, "value"), text_field(item, "type")));
    let residual = vec![
        "References are queried for every typed string and procedure match address; references to string interiors and undecoded or indirect references remain unknown.".to_string(),
        "The in-process xref decoder examines statically decoded code references and does not establish runtime reachability or exhaustive data-reference coverage.".to_string(),
    ];
    let normalized = o(vec![
        ("query", s(query)), ("search_mode", s("literal")), ("matches", Arr(matches)),
        ("references", Arr(references)), ("truncated", Bool(truncated)),
        ("residual_unknowns", Arr(residual.iter().map(|value| s(value)).collect())),
    ]);
    let parameters = args.clone();
    evidence_envelope("trace_feature", parameters, target.subject, normalized, "observed", "shipped-artifact", residual, Vec::new(), Vec::new(), Null)
}

fn xrefs_for_matches(matches: &[Json], path: &str) -> Result<(Vec<Json>, bool), String> {
    let addresses = matches.iter().map(|item| text_field(item, "address")).filter(|value| !value.is_empty()).collect::<BTreeSet<_>>();
    if addresses.is_empty() { return Ok((Vec::new(), false)); }
    let command = addresses.iter().map(|address| format!("axtj {address}")).collect::<Vec<_>>().join(";");
    let response = crate::analysis_session::call("execute_rizin_command", &o(vec![
        ("path", s(path)), ("command", s(&command)), ("max_output_bytes", n(44_000_000)),
    ]))?;
    let stdout = text_field(get(&response, "raw_result"), "stdout");
    let output_truncated = matches!(get(get(&response, "normalized_result"), "output_truncated"), Bool(true));
    let lines = stdout.lines().collect::<Vec<_>>();
    let truncated = output_truncated || lines.len() != addresses.len();
    let mut address_rows = BTreeMap::<String, Vec<Json>>::new();
    for (index, address) in addresses.iter().enumerate() {
        let Some(line) = lines.get(index) else { continue; };
        let decoded = crate::cdp_client::parse_json(line.trim())?;
        address_rows.insert(address.to_string(), match decoded { Arr(rows) => rows, _ => Vec::new() });
    }
    let mut owners = BTreeMap::<String, Json>::new();
    let mut references = Vec::new();
    for address in &addresses {
        for row in address_rows.remove(address).unwrap_or_default() {
            let source = text_field(&row, "from");
            if source.is_empty() { continue; }
            if !owners.contains_key(&source) {
                let owner = crate::procedures::call("resolve_containing_procedure", &o(vec![
                    ("address", s(&source)), ("document", s(path)),
                ]))?;
                let procedure = if matches!(get(&owner, "found"), Bool(true)) { get(&owner, "procedure").clone() } else { Null };
                owners.insert(source.clone(), procedure);
            }
            references.push(o(vec![
                ("source_address", s(&source)), ("target_address", s(address)),
                ("containing_procedure", owners.get(&source).cloned().unwrap_or(Null)),
            ]));
        }
    }
    references.sort_by_key(|item| (text_field(item, "target_address"), text_field(item, "source_address")));
    references.dedup_by_key(|item| (text_field(item, "target_address"), text_field(item, "source_address")));
    Ok((references, truncated))
}

pub(super) fn trace_ui_action(args: &Json) -> Result<Json, String> {
    let target = active_target()?;
    require_macho(&target)?;
    let action = args.get("action")?.text()?;
    if action.is_empty() { return Err("action must contain at least one character".into()); }
    let max_nodes = number(args, "max_nodes", 2000)?.min(2000) as usize;
    let max_depth = number(args, "max_depth", 32)?.min(32) as usize;
    let max_edges = number(args, "max_edges", 4000)?.min(20_000) as usize;
    let document = s(&target.path);
    let mut limitations = vec![
        "Interface Builder action and connection records are included when present in the inspected artifact; runtime reachability remains unknown.".to_string(),
        "Static native references are limited to decoded procedure control flow and do not establish dynamic dispatch.".to_string(),
    ];
    let interface = crate::nib::call("decode_interface_builder", &o(vec![
        ("path", document.clone()), ("max_documents", n(64)),
        ("max_objects", n(max_nodes.max(1) as u64)), ("max_connections", n(max_edges.max(1) as u64)),
        ("detail", s("complete")),
    ]));
    let interface_graph = match interface {
        Ok(value) => get(&value, "graph").clone(),
        Err(error) => { limitations.push(format!("Interface Builder archives could not be decoded: {error}")); Null }
    };
    let dispatch = crate::objc_meta::call("inspect_native_dispatch_metadata", &o(vec![
        ("path", document.clone()), ("max_records", n(20_000)),
    ]));
    let dispatch_result = match dispatch {
        Ok(value) => value,
        Err(error) => { limitations.push(format!("Native dispatch metadata could not be read: {error}")); Null }
    };
    let dispatch_metadata = get(&dispatch_result, "result");
    let dispatch_bound = text_field(&dispatch_result, "target_sha256") == target.sha256;
    if !dispatch_bound && dispatch_result != Null {
        limitations.push("Native dispatch metadata did not identify the active executable digest; no UI-to-method join was made.".into());
    }
    let mut graph_nodes = get_array(&interface_graph, "nodes").cloned().unwrap_or_default();
    let mut graph_edges = get_array(&interface_graph, "edges").cloned().unwrap_or_default();
    let mut dispatch_unresolved = 0usize;
    let implementations = if dispatch_bound { get_array(dispatch_metadata, "objc_dispatch_implementations").cloned().unwrap_or_default() } else { Vec::new() };
    join_ui_dispatch(&mut graph_nodes, &mut graph_edges, implementations, max_nodes, max_edges, &mut dispatch_unresolved);
    let candidates = graph_nodes.iter().filter(|node| text_field(node, "kind") == "action" && (
        text_field(node, "id") == action || text_field(node, "name") == action || text_field(get(node, "attributes"), "selector") == action
    )).cloned().collect::<Vec<_>>();
    let mut start_id = if candidates.len() == 1 { text_field(&candidates[0], "id") } else { String::new() };
    if start_id.is_empty() && candidates.is_empty() {
        let procedure_result = crate::procedures::call("search_procedures", &o(vec![
            ("pattern", s(action)), ("mode", s("literal")), ("case_sensitive", Bool(true)), ("document", document.clone()),
        ]))?;
        let matches = get_array(&procedure_result, "matches").cloned().unwrap_or_default();
        let procedure_seed = matches.into_iter().find(|row| text_field(&row, "value") == action || get_array(&row, "matched_aliases").is_some_and(|aliases| aliases.iter().any(|alias| alias.text().ok() == Some(action))));
        if let Some(seed) = &procedure_seed {
            let address = text_field(seed, "address");
            start_id = format!("native:function:{address}");
            if !graph_nodes.iter().any(|node| text_field(node, "id") == start_id) {
                graph_nodes.push(o(vec![
                    ("id", s(&start_id)), ("kind", s("function")), ("name", s(action)),
                    ("location", o(vec![("address", s(&address)), ("file_offset", Null)])),
                    ("attributes", o(vec![("resolved_by", s("native-procedure-search"))])), ("evidence", Arr(Vec::new())),
                ]));
            }
        }
    }
    if candidates.len() > 1 {
        graph_nodes = candidates.clone();
    }
    let mut trace_nodes = Vec::new();
    let mut trace_edges = Vec::new();
    let mut unresolved = Vec::new();
    let mut reached_depth = 0usize;
    let mut truncated = matches!(get(&interface_graph, "truncated"), Bool(true));
    let mut reason = Null;
    let mut visited = BTreeSet::new();
    let mut depths = BTreeMap::<String, usize>::new();
    if !start_id.is_empty() {
        let mut queue = VecDeque::from([start_id.clone()]);
        depths.insert(start_id.clone(), 0);
        while let Some(current) = queue.pop_front() {
            if !visited.insert(current.clone()) { continue; }
            let depth = depths.get(&current).copied().unwrap_or(0);
            reached_depth = reached_depth.max(depth);
            if let Some(node) = graph_nodes.iter().find(|node| text_field(node, "id") == current) {
                trace_nodes.push(node.clone());
            }
            for edge in graph_edges.iter().filter(|edge| text_field(edge, "from") == current) {
                if trace_edges.len() + unresolved.len() >= max_edges { truncated = true; reason = s("max_edges_reached"); break; }
                let to = get(edge, "to");
                let to_id = to.text().unwrap_or("").to_owned();
                if text_field(edge, "resolution") == "unresolved" || to_id.is_empty() {
                    unresolved.push(edge.clone());
                    continue;
                }
                if depth >= max_depth && !visited.contains(&to_id) { truncated = true; reason = s("max_depth_reached"); continue; }
                if !visited.contains(&to_id) && visited.len() >= max_nodes { truncated = true; reason = s("max_nodes_reached"); break; }
                trace_edges.push(edge.clone());
                if !visited.contains(&to_id) { depths.insert(to_id.clone(), depth + 1); queue.push_back(to_id); }
            }
            if graph_nodes.iter().any(|node| text_field(node, "kind") == "function" && text_field(node, "id") == current) && depth < max_depth {
                let address = graph_nodes.iter().find(|node| text_field(node, "id") == current)
                    .map(|node| text_field(get(node, "location"), "address")).unwrap_or_default();
                if !address.is_empty() {
                    match crate::procedures::call("procedure_callees", &o(vec![("procedure", s(&address)), ("document", document.clone())])) {
                        Ok(callees) => {
                            let callee_rows = match &callees { Arr(rows) => rows.clone(), _ => get_array(&callees, "callees").cloned().unwrap_or_default() };
                            for callee in callee_rows {
                            let address = callee.text().unwrap_or("").to_owned();
                            if address.is_empty() { continue; }
                            let id = format!("native:function:{address}");
                            if graph_nodes.iter().all(|node| text_field(node, "id") != id) {
                                if graph_nodes.len() >= max_nodes { truncated = true; reason = s("max_nodes_reached"); break; }
                                let name = format!("sub_{}", address.trim_start_matches("0x"));
                                graph_nodes.push(o(vec![
                                    ("id", s(&id)), ("kind", s("function")), ("name", s(&name)),
                                    ("location", o(vec![("address", s(&address)), ("file_offset", Null)])),
                                    ("attributes", o(vec![("resolved_by", s("decoded-call-reference"))])), ("evidence", Arr(Vec::new())),
                                ]));
                            }
                            if trace_edges.len() + unresolved.len() >= max_edges { truncated = true; reason = s("max_edges_reached"); break; }
                            let from = current.clone();
                            let edge_id = format!("call:{from}:{address}");
                            let edge = o(vec![
                                ("id", s(&edge_id)), ("from", s(&from)), ("to", s(&id)), ("relation", s("direct_call")),
                                ("resolution", s("resolved")), ("evidence", Arr(Vec::new())),
                                ("limitations", Arr(vec![s("A static call edge does not establish runtime reachability.")])),
                            ]);
                            graph_edges.push(edge.clone());
                            trace_edges.push(edge);
                            if !visited.contains(&id) { depths.insert(id.clone(), depth + 1); queue.push_back(id); }
                            }
                        },
                        Err(error) => {
                            unresolved.push(o(vec![
                                ("id", s(&format!("unknown-callees:{current}"))), ("from", s(&current)), ("to", Null),
                                ("relation", s("provider_call")), ("resolution", s("unresolved")), ("reason", s(&error)),
                                ("evidence", Arr(Vec::new())), ("limitations", Arr(vec![s("The native provider could not complete callee enumeration.")])),
                            ]));
                        }
                    }
                }
            }
        }
    } else if candidates.len() > 1 {
        reason = s("action_selector_matches_multiple_ui_connections");
        trace_nodes = candidates;
    } else {
        reason = s("ui_action_or_native_function_not_found");
    }
    let mut coverage = get_array(&interface_graph, "coverage").cloned().unwrap_or_default();
    coverage.push(o(vec![
        ("facet", s("ui_to_objc_dispatch")),
        ("status", s(if dispatch_result == Null { "unknown" } else if dispatch_unresolved == 0 { "complete" } else { "partial" })),
        ("reason", if dispatch_result == Null { s("Native dispatch metadata was unavailable") } else if dispatch_unresolved == 0 { Null } else { s("some_action_implementations_not_resolved") }),
        ("examined", n(graph_edges.iter().filter(|edge| text_field(edge, "relation") == "objc_dispatch").count() as u64)),
        ("omitted", if dispatch_unresolved == 0 { n(0) } else { n(dispatch_unresolved as u64) }),
    ]));
    coverage.push(o(vec![
        ("facet", s("static_native_calls")), ("status", s("partial")),
        ("reason", s("direct and indirect call decoding is incomplete and does not cover runtime dispatch")),
        ("examined", n(trace_nodes.iter().filter(|node| text_field(node, "kind") == "function").count() as u64)),
        ("omitted", Null),
    ]));
    coverage.push(o(vec![
        ("facet", s("cross_function_value_flow")), ("status", s("unsupported")),
        ("reason", s("call edges do not recover argument, return, or shared-memory value relationships")),
        ("examined", n(0)), ("omitted", n(0)),
    ]));
    let normalized = o(vec![
        ("target_sha256", s(&target.sha256)),
        ("provider", o(vec![("id", s("desktop-analysis")), ("version", Null), ("tool_version", s("1"))])),
        ("start", if start_id.is_empty() { s(action) } else { s(&start_id) }), ("direction", s("forward")), ("nodes", Arr(trace_nodes)),
        ("edges", Arr(trace_edges)), ("unresolved", Arr(unresolved)), ("reached_depth", n(reached_depth as u64)),
        ("truncated", Bool(truncated)), ("reason", reason),
        ("coverage", Arr(coverage)), ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let location = o(vec![("kind", s("artifact-path")), ("path", s(&target.path))]);
    evidence_envelope("trace_native_ui_action", args.clone(), target.subject, normalized, "derived", "shipped-artifact", limitations, vec![location], Vec::new(), Null)
}

fn join_ui_dispatch(nodes: &mut Vec<Json>, edges: &mut Vec<Json>, implementations: Vec<Json>, max_nodes: usize, max_edges: usize, unresolved: &mut usize) {
    let object_ids = nodes.iter().filter_map(|node| {
        let index = text_field(get(node, "attributes"), "interface_builder_object_id");
        (!index.is_empty()).then_some((index, text_field(node, "id")))
    }).collect::<BTreeMap<_, _>>();
    let mut node_ids = nodes.iter().map(|node| text_field(node, "id")).collect::<BTreeSet<_>>();
    let mut edge_ids = edges.iter().map(|edge| text_field(edge, "id")).collect::<BTreeSet<_>>();
    for connector in nodes.iter().filter(|node| {
        let class = text_field(get(node, "attributes"), "class_name");
        (class.starts_with("UIRuntime") && class.ends_with("Connection"))
            || (class.starts_with("NS") && class.ends_with("Connector"))
    }).cloned().collect::<Vec<_>>() {
        let attributes = get(&connector, "attributes");
        let class = text_field(attributes, "class_name");
        let (source_key, destination_key, selector_key) = if class.starts_with("UIRuntime") {
            ("UISource", "UIDestination", "UILabel")
        } else { ("NSSource", "NSDestination", "NSLabel") };
        let source_index = interface_object_reference(get(attributes, source_key));
        let target_index = interface_object_reference(get(attributes, destination_key));
        let selector = interface_text_value(get(attributes, selector_key));
        if selector.is_empty() || source_index.is_empty() {
            *unresolved += 1;
            continue;
        }
        let Some(source_id) = object_ids.get(&source_index).cloned() else { *unresolved += 1; continue; };
        let action_id = format!("native:ui-action:{}", text_field(&connector, "id"));
        if !node_ids.contains(&action_id) {
            if nodes.len() >= max_nodes { *unresolved += 1; continue; }
            let target_id = object_ids.get(&target_index).cloned().unwrap_or_default();
            let target_node = nodes.iter().find(|node| text_field(node, "id") == target_id);
            let target_class = target_node.map(|node| text_field(get(node, "attributes"), "class_name")).unwrap_or_default();
            nodes.push(o(vec![
                ("id", s(&action_id)), ("kind", s("action")), ("name", s(&selector)),
                ("location", Null),
                ("attributes", o(vec![
                    ("selector", s(&selector)), ("connection_id", get(&connector, "id").clone()),
                    ("interface_builder_object_id", get(attributes, "interface_builder_object_id").clone()),
                    ("target_object_id", if target_id.is_empty() { Null } else { s(&target_id) }),
                    ("target_class_name", if target_class.is_empty() { Null } else { s(&target_class) }),
                ])),
                ("evidence", get(&connector, "evidence").clone()),
            ]));
            node_ids.insert(action_id.clone());
        }
        let edge_id = format!("ui-action:{}", text_field(&connector, "id"));
        if edge_ids.insert(edge_id.clone()) {
            if edges.len() >= max_edges { *unresolved += 1; continue; }
            edges.push(o(vec![
                ("id", s(&edge_id)), ("from", s(&source_id)), ("to", s(&action_id)),
                ("relation", s("target_action")), ("resolution", s("observed")),
                ("evidence", get(&connector, "evidence").clone()),
                ("limitations", Arr(vec![s("The Interface Builder connection is serialized in the artifact; runtime action delivery is not observed.")])) ,
            ]));
        }
    }
    let actions = nodes.iter().filter(|node| text_field(node, "kind") == "action").cloned().collect::<Vec<_>>();
    for action in actions {
        let selector = text_field(get(&action, "attributes"), "selector");
        if selector.is_empty() { continue; }
        let target_class = text_field(get(&action, "attributes"), "target_class_name");
        let candidates = implementations.iter().filter(|candidate| text_field(candidate, "method_type") == "instance"
            && text_field(candidate, "selector") == selector
            && (target_class.is_empty() || text_field(candidate, "class_name") == target_class)).collect::<Vec<_>>();
        let implementation = if candidates.len() == 1 { candidates[0] } else { &Null };
        let address = text_field(implementation, "implementation_address");
        let edge_id = format!("dispatch:{}:{}", text_field(&action, "id"), selector);
        if !edge_ids.insert(edge_id.clone()) { continue; }
        if edges.len() >= max_edges { *unresolved += 1; continue; }
        if address.is_empty() {
            *unresolved += 1;
            edges.push(o(vec![
                ("id", s(&edge_id)), ("from", get(&action, "id").clone()), ("to", Null),
                ("relation", s("objc_dispatch")), ("resolution", s("unresolved")),
                ("reason", s(if candidates.len() > 1 { "selector_has_multiple_candidate_implementations" } else { "implementation_not_resolved_from_binary_metadata_or_provider_symbols" })),
                ("evidence", get(&action, "evidence").clone()),
                ("limitations", Arr(vec![s("A missing or ambiguous symbol match does not prove the runtime implementation is absent.")])) ,
            ]));
            continue;
        }
        let function_id = format!("native:function:{address}");
        if !node_ids.contains(&function_id) {
            if nodes.len() >= max_nodes { *unresolved += 1; continue; }
            nodes.push(o(vec![
                ("id", s(&function_id)), ("kind", s("function")),
                ("name", s(&format!("{} {}", text_field(implementation, "class_name"), selector))),
                ("location", o(vec![("address", s(&address)), ("file_offset", Null)])),
                ("attributes", o(vec![
                    ("class_name", get(implementation, "class_name").clone()),
                    ("selector", s(&selector)), ("method_type", s("instance")),
                ])),
                ("evidence", get(implementation, "evidence").clone()),
            ]));
            node_ids.insert(function_id.clone());
        }
        let exact_target = !target_class.is_empty() && text_field(implementation, "class_name") == target_class;
        let decoded = text_field(get(implementation, "decode"), "status") == "decoded";
        edges.push(o(vec![
            ("id", s(&edge_id)), ("from", get(&action, "id").clone()), ("to", s(&function_id)),
            ("relation", s("objc_dispatch")),
            ("resolution", s(if exact_target && decoded { "resolved" } else { "inferred" })),
            ("evidence", get(implementation, "evidence").clone()),
            ("limitations", Arr(vec![s("A symbolized Objective-C method match does not establish runtime dispatch.")])) ,
        ]));
    }
}

fn interface_object_reference(value: &Json) -> String {
    match value {
        Obj(fields) => fields.get("$nib_object_ref").or_else(|| fields.get("CF$UID")).or_else(|| fields.get("UID"))
            .and_then(|value| match value { Str(text) | Num(text) => Some(text.clone()), _ => None }).unwrap_or_default(),
        Num(text) | Str(text) => text.clone(),
        _ => String::new(),
    }
}

fn interface_text_value(value: &Json) -> String {
    match value {
        Str(text) => text.clone(),
        Obj(fields) => fields.get("NS.string").and_then(|value| value.text().ok()).unwrap_or("").to_owned(),
        _ => String::new(),
    }
}

fn number(args: &Json, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) { Ok(Num(raw)) | Ok(Str(raw)) => raw.parse().map_err(|_| format!("{key} must be a nonnegative integer")), Ok(_) => Err(format!("{key} must be an integer")), Err(_) => Ok(default) }
}
