//! Native call and evidence-composition tools.
#![allow(dead_code)]

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const TOOLS: &[&str] = &[
    "analyze_function",
    "get_call_graph",
    "build_call_path",
    "trace_call_path",
    "resolve_native_call_targets",
    "match_native_functions",
    "compare_functions",
    "annotate_native_function",
    "inspect_native_api",
    "inspect_native_data_type",
    "define_native_data_types",
    "inspect_native_initializers",
    "trace_native_values",
];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "build_call_path" => build_call_path(args),
        "inspect_native_initializers" => match initializers::call(args) {
            Err(error) if error.contains("Selected file is not an ELF or Mach-O image") => {
                use crate::evidence_bundle::admission;
                let path = admission::arg_text(args, "path").unwrap_or("");
                Err(admission::analysis_input(
                    "inspect_native_initializers",
                    vec![admission::issue(
                        admission::text_path(&["path"]),
                        "invalid_format",
                        Some(&error),
                        None,
                        None,
                    )],
                    admission::file_snapshot(path),
                ))
            }
            other => other,
        },
        "define_native_data_types"
        | "get_call_graph"
        | "analyze_function"
        | "trace_call_path"
        | "resolve_native_call_targets"
        | "annotate_native_function"
        | "inspect_native_api"
        | "inspect_native_data_type"
        | "trace_native_values" => analysis::call(tool, args),
        "match_native_functions" | "compare_functions" => evidence_ops::call(tool, args),
        _ => Err(format!("Unknown tool: {tool}")),
    }
}

#[derive(Clone)]
struct FunctionSnapshot {
    evidence_id: String,
    address: String,
    name: String,
    dossier: Json,
    target_identity: Json,
    provider: Json,
    coordinate_context: Option<Json>,
    limitations: Vec<String>,
    unresolved_call_caveats: Vec<String>,
    coverage: Option<Json>,
    callees: Vec<String>,
}

fn build_call_path(args: &Json) -> Result<Json, String> {
    use crate::evidence_bundle::admission;
    let start_address = args.get("start").ok().and_then(|start| start.get("address").ok()).and_then(|address| address.text().ok());
    let goal_address = args.get("goal").ok().and_then(|goal| goal.get("address").ok()).and_then(|address| address.text().ok());
    let mut issues = Vec::new();
    if start_address.is_none() {
        issues.push(admission::issue(
            admission::text_path(&["start", "address"]),
            "missing_argument",
            None,
            Some(admission::key("string")),
            None,
        ));
    }
    if goal_address.is_none() {
        issues.push(admission::issue(
            admission::text_path(&["goal", "address"]),
            "missing_argument",
            None,
            Some(admission::key("string")),
            None,
        ));
    }
    if !issues.is_empty() {
        return Err(admission::analysis_input("build_call_path", issues, None));
    }
    let functions = args.get("functions")?.array()?;
    if functions.is_empty() {
        return Err("build_call_path requires at least one function Evidence record".into());
    }
    let start = canonical_address(start_address.ok_or("Missing start.address")?)?;
    let goal = canonical_address(goal_address.ok_or("Missing goal.address")?)?;

    let mut snapshots = BTreeMap::<String, FunctionSnapshot>::new();
    for (index, evidence) in functions.iter().enumerate() {
        let record = if evidence.get("kind").ok().and_then(|value| value.text().ok()) == Some("retained-evidence") {
            let id = required_text(evidence, "evidence_id")?;
            if !is_prefixed_digest(id, "ev_") {
                return Err(format!("Invalid retained Evidence identifier at functions[{index}]"));
            }
            analysis::retained_evidence(id).map_err(|error| format!("Cannot resolve functions[{index}] Evidence: {error}"))?
        } else {
            evidence.clone()
        };
        let snapshot = parse_function_snapshot(&record).map_err(|error| {
            format!("Invalid function Evidence at functions[{index}]: {error}")
        })?;
        if snapshots.contains_key(&snapshot.address) {
            return Err(format!("Duplicate function Evidence for {}", snapshot.address));
        }
        snapshots.insert(snapshot.address.clone(), snapshot);
    }

    let first = snapshots.values().next().ok_or("No function Evidence was supplied")?;
    for snapshot in snapshots.values() {
        if canonical_json(&snapshot.target_identity)? != canonical_json(&first.target_identity)? {
            return Err("Call-path Evidence mixes artifact subjects".into());
        }
        if canonical_json(&snapshot.provider)? != canonical_json(&first.provider)? {
            return Err("Call-path Evidence mixes providers".into());
        }
        if snapshot.coordinate_context.is_some() || first.coordinate_context.is_some() {
            if snapshot.coordinate_context.is_none()
                || first.coordinate_context.is_none()
                || canonical_json(snapshot.coordinate_context.as_ref().unwrap())?
                    != canonical_json(first.coordinate_context.as_ref().unwrap())?
            {
                return Err("Call-path Evidence has incompatible or unestablished function coordinate contexts".into());
            }
        }
    }
    if !snapshots.contains_key(&start) {
        return Err(format!("No analyze_function Evidence was supplied for start {start}"));
    }

    let mut successors = BTreeMap::<String, BTreeSet<String>>::new();
    let mut predecessors = BTreeMap::<String, BTreeSet<String>>::new();
    for snapshot in snapshots.values() {
        successors.entry(snapshot.address.clone()).or_default();
        predecessors.entry(snapshot.address.clone()).or_default();
        for callee in &snapshot.callees {
            successors
                .entry(snapshot.address.clone())
                .or_default()
                .insert(callee.clone());
            predecessors
                .entry(callee.clone())
                .or_default()
                .insert(snapshot.address.clone());
            successors.entry(callee.clone()).or_default();
        }
    }

    let (reached, explored_edges, depth_reached, exhaustive, discovery, mut limitations) =
        inspect_supplied_graph(&start, &goal, &snapshots, &successors)?;
    let distances = distances_to_goal(&goal, &predecessors);
    let mut address_paths = if distances.contains_key(&start) {
        enumerate_shortest_paths(&start, &goal, &successors, &distances)
    } else {
        Vec::new()
    };
    let paths: Vec<Json> = address_paths
        .drain(..)
        .map(|path| cite_path(&path, &snapshots))
        .collect::<Result<_, _>>()?;
    let found = !paths.is_empty();
    let observed_status = if found {
        "found"
    } else if exhaustive {
        "not_found"
    } else {
        "unknown"
    };
    if !found && exhaustive && discovery != "complete" {
        limitations.sort();
        limitations.dedup();
    }
    limitations.sort();
    limitations.dedup();
    let all_evidence = sorted_unique(snapshots.values().map(|item| item.evidence_id.clone()));
    let mut result = BTreeMap::new();
    result.insert("start".into(), Str(start.clone()));
    result.insert("goal".into(), Str(goal.clone()));
    result.insert(
        "explored".into(),
        object(vec![
            ("nodes", number(reached.len())),
            ("edges", number(explored_edges)),
            ("depth_reached", number(depth_reached)),
        ]),
    );
    result.insert("evidence_links".into(), strings(all_evidence));
    result.insert("limitations".into(), strings(limitations));
    result.insert(
        "search_scope".into(),
        object(vec![
            ("exhaustive", Bool(exhaustive)),
            ("graph", Str("supplied_evidence".into())),
            ("discovery", Str(discovery.clone())),
            ("observed_status", Str(observed_status.into())),
        ]),
    );
    if found {
        let shortest_hops = match paths[0].get("hops")? {
            Num(text) => text
                .parse::<usize>()
                .map_err(|_| "A generated call path has an invalid hop count")?,
            _ => return Err("A generated call path has no hop count".into()),
        };
        result.insert("status".into(), Str("found".into()));
        result.insert("shortest_hops".into(), number(shortest_hops));
        result.insert("paths".into(), Arr(paths));
    } else {
        result.insert(
            "status".into(),
            Str(if exhaustive && discovery == "complete" {
                "not_found"
            } else {
                "unknown"
            }
            .into()),
        );
        result.insert("shortest_hops".into(), Null);
        result.insert("paths".into(), Arr(Vec::new()));
    }
    let payload = Obj(result.into());
    let parameters = object(vec![("start", Str(start)), ("goal", Str(goal))]);
    call_path_evidence(&parameters, payload)
}

fn call_path_evidence(parameters: &Json, payload: Json) -> Result<Json, String> {
    let identity = object(vec![
        ("kind", Str("unknown".into())),
        ("reason", Str("derived-from-linked-evidence".into())),
    ]);
    let subject = object(vec![("identity", identity.clone()), ("name", Null), ("local_path", Null)]);
    let provider = object(vec![
        ("id", Str("rea-call-path".into())),
        ("name", Str("REA call path reconstruction".into())),
        ("version", Str("1".into())),
    ]);
    let profile = object(vec![
        ("provider", provider.clone()),
        ("parameters", object(vec![("workflow_revision", number(2))])),
        ("digest", Str("1140ca8659ec0322789a48ab65e94f68bcafcf30715d7ceaef76618b8ec4d2f1".into())),
    ]);
    let limitations = payload.get("limitations")?.clone();
    let evidence_links = payload.get("evidence_links")?.clone();
    let locations = Arr(Vec::new());
    let semantic = object(vec![
        ("subject", identity), ("provider", provider.clone()), ("analysis_profile", profile.clone()),
        ("predicate_type", Str("rea.call-path".into())), ("operation", Str("build_call_path".into())),
        ("parameters", parameters.clone()), ("raw_result", Null), ("normalized_result", payload.clone()),
        ("confidence", Str("derived".into())), ("authority", Str("analyst-inference".into())),
        ("environment", Null), ("limitations", limitations.clone()), ("relationship_coverage", Null),
        ("locations", locations.clone()), ("evidence_links", evidence_links.clone()),
    ]);
    let evidence_id = format!("ev_{}", sha256_hex(canonical_json(&semantic)?.as_bytes()));
    Ok(object(vec![
        ("evidence_id", Str(evidence_id)), ("evidence_format", Num("2".into())), ("subject", subject),
        ("provider", provider), ("analysis_profile", profile), ("predicate_type", Str("rea.call-path".into())),
        ("operation", Str("build_call_path".into())), ("parameters", parameters.clone()), ("raw_result", Null),
        ("normalized_result", payload), ("confidence", Str("derived".into())), ("authority", Str("analyst-inference".into())),
        ("environment", Null), ("limitations", limitations), ("relationship_coverage", Null),
        ("locations", locations), ("evidence_links", evidence_links),
    ]))
}

fn parse_function_snapshot(input: &Json) -> Result<FunctionSnapshot, String> {
    let evidence_id = required_text(input, "evidence_id")?.to_owned();
    if !is_prefixed_digest(&evidence_id, "ev_") {
        return Err("evidence_id is not a canonical Evidence identifier".into());
    }
    if !matches!(input.get("evidence_format"), Ok(Num(value)) if value == "2") {
        return Err("Evidence record format is not supported".into());
    }
    let subject = input.get("subject")?;
    let target_identity = subject.get("identity")?.clone();
    if required_text(&target_identity, "kind")? != "file" {
        return Err("Function analysis requires artifact-bound Evidence".into());
    }
    let provider = input.get("provider")?.clone();
    if required_text(input, "operation")? != "analyze_function"
        || required_text(input, "predicate_type")? != "rea.analysis"
    {
        return Err("Function analysis requires analyze_function Evidence with the rea.analysis predicate".into());
    }
    let profile = input.get("analysis_profile")?;
    validate_profile(profile)?;
    validate_evidence_identity(input, &target_identity)?;

    let dossier = input.get("normalized_result")?.clone();
    validate_dossier(&dossier)?;
    let procedure = dossier.get("procedure")?;
    let address = canonical_address(required_text(procedure, "address")?)?;
    let name = required_text(procedure, "name")?.to_owned();
    let callees = dossier
        .get("callees")?
        .array()?
        .iter()
        .map(|callee| canonical_address(required_text(callee, "address")?))
        .collect::<Result<Vec<_>, _>>()?;
    let evidence_limitations = text_array(input.get("limitations")?, "limitations")?;
    let dossier_limitations = text_array(dossier.get("limitations")?, "normalized_result.limitations")?;
    let limitations = sorted_unique(evidence_limitations.into_iter().chain(dossier_limitations));
    let unresolved_call_caveats = match dossier.get("unresolved_calls") {
        Ok(items) => items
            .array()?
            .iter()
            .map(|item| {
                Ok(format!(
                    "Unresolved call at {}: {}",
                    required_text(item, "address")?,
                    required_text(item, "reason")?
                ))
            })
            .collect::<Result<Vec<_>, String>>()?,
        Err(_) => Vec::new(),
    };
    let coverage = match input.get("relationship_coverage")? {
        Null => None,
        value @ Obj(_) => Some(value.clone()),
        _ => return Err("relationship_coverage is malformed".into()),
    };
    let coordinate_context = match profile {
        Obj(_) => profile
            .get("parameters")
            .ok()
            .and_then(|value| value.get("function_coordinate_context").ok())
            .cloned(),
        _ => None,
    };
    Ok(FunctionSnapshot {
        evidence_id,
        address,
        name,
        dossier,
        target_identity,
        provider,
        coordinate_context,
        limitations,
        unresolved_call_caveats,
        coverage,
        callees,
    })
}

fn validate_profile(profile: &Json) -> Result<(), String> {
    let Obj(_) = profile else {
        if matches!(profile, Null) {
            return Ok(());
        }
        return Err("analysis_profile is malformed".into());
    };
    let provider = profile.get("provider")?;
    required_text(provider, "id")?;
    required_text(provider, "name")?;
    if !matches!(provider.get("version"), Ok(Str(_))) {
        return Err("analysis_profile provider version is malformed".into());
    }
    let parameters = profile.get("parameters")?;
    if !matches!(parameters, Obj(_)) {
        return Err("analysis_profile parameters are malformed".into());
    }
    let digest = required_text(profile, "digest")?;
    if !is_digest(digest) {
        return Err("analysis_profile digest is malformed".into());
    }
    let unsigned = object(vec![
        ("provider", provider.clone()),
        ("parameters", parameters.clone()),
    ]);
    if sha256_hex(canonical_json(&unsigned)?.as_bytes()) != digest {
        return Err("analysis_profile digest does not match its parameters".into());
    }
    Ok(())
}

fn validate_evidence_identity(input: &Json, target_identity: &Json) -> Result<(), String> {
    for field in [
        "subject",
        "provider",
        "analysis_profile",
        "predicate_type",
        "operation",
        "parameters",
        "raw_result",
        "normalized_result",
        "confidence",
        "authority",
        "environment",
        "limitations",
        "relationship_coverage",
        "locations",
        "evidence_links",
    ] {
        input.get(field).map_err(|_| format!("Evidence is missing {field}"))?;
    }
    if !matches!(input.get("parameters"), Ok(Obj(_)))
        || !matches!(input.get("limitations"), Ok(Arr(_)))
        || !matches!(input.get("locations"), Ok(Arr(_)))
        || !matches!(input.get("evidence_links"), Ok(Arr(_)))
    {
        return Err("Evidence fields are malformed".into());
    }
    if !is_digest(required_text(target_identity, "sha256")?) {
        return Err("Evidence file subject has an invalid artifact digest".into());
    }
    required_text(target_identity, "format")?;
    required_text(input.get("provider")?, "id")?;
    required_text(input.get("provider")?, "name")?;
    if !matches!(input.get("provider")?.get("version"), Ok(Null | Str(_))) {
        return Err("Evidence provider identity is malformed".into());
    }
    if !matches!(input.get("confidence")?, Str(value) if ["observed", "derived", "inferred"].contains(&value.as_str()))
        || !matches!(input.get("authority")?, Str(value) if ["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"].contains(&value.as_str()))
    {
        return Err("Evidence confidence or authority is malformed".into());
    }
    for link in input.get("evidence_links")?.array()? {
        if !matches!(link, Str(value) if is_prefixed_digest(value, "ev_")) {
            return Err("Evidence contains a malformed evidence link".into());
        }
    }
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".into(), target_identity.clone());
    for field in [
        "provider",
        "analysis_profile",
        "predicate_type",
        "operation",
        "parameters",
        "raw_result",
        "normalized_result",
        "confidence",
        "authority",
        "environment",
        "limitations",
        "relationship_coverage",
        "locations",
        "evidence_links",
    ] {
        semantic.insert(field.into(), input.get(field)?.clone());
    }
    let expected = format!("ev_{}", sha256_hex(canonical_json(&Obj(semantic.into()))?.as_bytes()));
    if required_text(input, "evidence_id")? != expected {
        return Err("Evidence semantic identifier does not match its record".into());
    }
    Ok(())
}

fn validate_dossier(dossier: &Json) -> Result<(), String> {
    let procedure = dossier.get("procedure")?;
    required_text(procedure, "address")?;
    required_text(procedure, "name")?;
    if !matches!(procedure.get("signature"), Ok(Null | Str(_)))
        || !matches!(procedure.get("locals"), Ok(Arr(_)))
    {
        return Err("Function dossier procedure metadata is malformed".into());
    }
    for field in [
        "pseudocode",
        "assembly",
        "comments",
        "callers",
        "callees",
        "incoming_references",
        "outgoing_references",
        "referenced_strings",
        "referenced_names",
        "basic_blocks",
        "limitations",
    ] {
        dossier.get(field).map_err(|_| format!("Function dossier is missing {field}"))?;
    }
    for field in [
        "assembly",
        "comments",
        "callers",
        "callees",
        "incoming_references",
        "outgoing_references",
        "referenced_strings",
        "referenced_names",
        "basic_blocks",
        "limitations",
    ] {
        if !matches!(dossier.get(field), Ok(Arr(_))) {
            return Err(format!("Function dossier field {field} is malformed"));
        }
    }
    if !matches!(dossier.get("pseudocode"), Ok(Str(_)))
        || !matches!(dossier.get("native_api"), Ok(Null | Obj(_)))
        || !matches!(dossier.get("native_value_flow"), Ok(Null | Obj(_)))
    {
        return Err("Function dossier text or native analysis facets are malformed".into());
    }
    Ok(())
}

fn inspect_supplied_graph(
    start: &str,
    goal: &str,
    snapshots: &BTreeMap<String, FunctionSnapshot>,
    successors: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(BTreeMap<String, usize>, usize, usize, bool, String, Vec<String>), String> {
    let mut reached = BTreeMap::from([(start.to_owned(), 0usize)]);
    let mut queue = VecDeque::from([start.to_owned()]);
    let mut limitations = Vec::new();
    let mut incomplete = false;
    let mut discovery = "complete".to_owned();
    let mut explored_edges = 0usize;
    let mut depth_reached = 0usize;
    while let Some(address) = queue.pop_front() {
        let depth = *reached.get(&address).unwrap_or(&0);
        depth_reached = depth_reached.max(depth);
        let snapshot = snapshots.get(&address);
        if let Some(snapshot) = snapshot {
            limitations.extend(snapshot.limitations.iter().cloned());
            limitations.extend(snapshot.unresolved_call_caveats.iter().cloned());
            if let Some(coverage) = &snapshot.coverage {
                limitations.extend(relationship_coverage_limitations(coverage)?);
                if let Ok(Obj(diagnostics)) = coverage.get("diagnostics") {
                    limitations.extend(text_values(diagnostics.values(), "coverage.diagnostics")?);
                }
            } else {
                limitations.push("Provider did not report relationship coverage.".into());
            }
            if address == goal {
                continue;
            }
            if let Some(coverage) = &snapshot.coverage {
                if let Some(direction) = coverage
                    .get("discovery")
                    .ok()
                    .and_then(|value| value.get("callees").ok())
                {
                    let status = required_text(direction, "status")?;
                    if status != "complete" {
                        if let Ok(reason) = direction.get("reason").and_then(Json::text) {
                            limitations.push(format!("Call discovery for {address} is {status}: {reason}"));
                        }
                    }
                }
                let next = coverage
                    .get("discovery")
                    .ok()
                    .and_then(|value| value.get("callees").ok())
                    .and_then(|value| value.get("status").ok())
                    .and_then(|value| value.text().ok())
                    .unwrap_or("unknown");
                discovery = combine_discovery(&discovery, next);
            } else {
                discovery = combine_discovery(&discovery, "unknown");
            }
            if !snapshot.unresolved_call_caveats.is_empty() {
                incomplete = true;
            }
            if let Ok(availability) = snapshot
                .dossier
                .get("facet_availability")
                .and_then(|value| value.get("callees"))
            {
                if matches!(availability.get("available"), Ok(Bool(false))) {
                    limitations.push(required_text(availability, "reason")?.to_owned());
                    incomplete = true;
                }
            }
            match &snapshot.coverage {
                None => incomplete |= !snapshot.limitations.is_empty(),
                Some(coverage) => {
                    let status = required_text(coverage, "status")?;
                    if status != "complete" && !caller_only_incomplete(coverage)? {
                        incomplete = true;
                    }
                }
            }
        } else if address == goal {
            continue;
        } else {
            discovery = combine_discovery(&discovery, "unknown");
            limitations.push(format!("No analyze_function Evidence covers reachable function {address}"));
            incomplete = true;
            continue;
        }
        let neighbors = successors.get(&address).cloned().unwrap_or_default();
        explored_edges += neighbors.len();
        for neighbor in neighbors {
            if !reached.contains_key(&neighbor) {
                reached.insert(neighbor.clone(), depth + 1);
                queue.push_back(neighbor);
            }
        }
    }
    Ok((reached, explored_edges, depth_reached, !incomplete, discovery, limitations))
}

fn relationship_coverage_limitations(coverage: &Json) -> Result<Vec<String>, String> {
    match required_text(coverage, "status")? {
        "complete" => Ok(Vec::new()),
        "partial" => text_array(coverage.get("limitations")?, "coverage.limitations"),
        "unknown" => Ok(vec![required_text(coverage, "reason")?.to_owned()]),
        _ => Err("relationship coverage has an unsupported status".into()),
    }
}

fn caller_only_incomplete(coverage: &Json) -> Result<bool, String> {
    if required_text(coverage, "status")? == "complete" {
        return Ok(false);
    }
    if let Ok(Arr(directions)) = coverage.get("limited_directions") {
        return Ok(!directions.iter().any(|value| value.text().ok() == Some("callees")));
    }
    let reason = coverage
        .get("reason")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or("");
    Ok(required_text(coverage, "status")? == "unknown"
        && reason.starts_with("Callers: ")
        && !reason.contains("Callees: "))
}

fn combine_discovery(current: &str, next: &str) -> String {
    if current == "partial" || next == "partial" {
        "partial".into()
    } else if current == "unknown" || next == "unknown" {
        "unknown".into()
    } else {
        "complete".into()
    }
}

fn distances_to_goal(
    goal: &str,
    predecessors: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, usize> {
    let mut distances = BTreeMap::from([(goal.to_owned(), 0usize)]);
    let mut queue = VecDeque::from([goal.to_owned()]);
    while let Some(node) = queue.pop_front() {
        let next_depth = distances[&node] + 1;
        if let Some(neighbors) = predecessors.get(&node) {
            for neighbor in neighbors {
                if !distances.contains_key(neighbor) {
                    distances.insert(neighbor.clone(), next_depth);
                    queue.push_back(neighbor.clone());
                }
            }
        }
    }
    distances
}

fn enumerate_shortest_paths(
    start: &str,
    goal: &str,
    successors: &BTreeMap<String, BTreeSet<String>>,
    distances: &BTreeMap<String, usize>,
) -> Vec<Vec<String>> {
    let mut output = Vec::new();
    let mut path = vec![start.to_owned()];
    let neighbors = |node: &str| -> Vec<String> {
        let Some(distance) = distances.get(node) else { return Vec::new() };
        successors
            .get(node)
            .into_iter()
            .flatten()
            .filter(|neighbor| {
                distance
                    .checked_sub(1)
                    .is_some_and(|previous| distances.get(*neighbor) == Some(&previous))
            })
            .cloned()
            .collect()
    };
    let mut frames: Vec<(Vec<String>, usize)> = vec![(neighbors(start), 0)];
    loop {
        if path.last().map(String::as_str) == Some(goal) {
            output.push(path.clone());
            if frames.pop().is_none() || path.pop().is_none() {
                break;
            }
            continue;
        }
        let Some((candidates, index)) = frames.last_mut() else { break };
        if *index >= candidates.len() {
            frames.pop();
            path.pop();
            continue;
        }
        let next = candidates[*index].clone();
        *index += 1;
        path.push(next.clone());
        frames.push((neighbors(&next), 0));
    }
    output
}

fn cite_path(path: &[String], snapshots: &BTreeMap<String, FunctionSnapshot>) -> Result<Json, String> {
    let mut edges = Vec::new();
    for pair in path.windows(2) {
        let source = &pair[0];
        let target = &pair[1];
        let snapshot = snapshots
            .get(source)
            .ok_or_else(|| format!("No Evidence supports call edge {source} to {target}"))?;
        edges.push(object(vec![
            ("source", Str(source.clone())),
            ("target", Str(target.clone())),
            ("evidence_links", strings(vec![snapshot.evidence_id.clone()])),
        ]));
    }
    let mut nodes = Vec::new();
    for (index, address) in path.iter().enumerate() {
        let snapshot = snapshots.get(address).or_else(|| {
            index.checked_sub(1).and_then(|previous| snapshots.get(&path[previous]))
        });
        let evidence = snapshot.ok_or_else(|| format!("No Evidence supports call-path node {address}"))?;
        nodes.push(object(vec![
            ("address", Str(address.clone())),
            (
                "name",
                snapshots
                    .get(address)
                    .map(|found| Str(found.name.clone()))
                    .unwrap_or(Null),
            ),
            ("evidence_links", strings(vec![evidence.evidence_id.clone()])),
        ]));
    }
    let mut links = Vec::new();
    for item in edges
        .iter()
        .chain(nodes.iter())
        .flat_map(|item| item.get("evidence_links").and_then(Json::array).into_iter().flatten())
    {
        if let Str(id) = item {
            if !links.contains(id) {
                links.push(id.clone());
            }
        }
    }
    Ok(object(vec![
        ("hops", number(path.len().saturating_sub(1))),
        ("nodes", Arr(nodes)),
        ("edges", Arr(edges)),
        ("evidence_links", strings(links)),
    ]))
}

fn canonical_address(value: &str) -> Result<String, String> {
    let (space, coordinate) = match value.rfind(':') {
        Some(index) => (&value[..index], &value[index + 1..]),
        None => ("", value),
    };
    let coordinate = coordinate
        .strip_prefix("0x")
        .or_else(|| coordinate.strip_prefix("0X"))
        .ok_or_else(|| format!("Invalid native address {value:?}"))?;
    if coordinate.is_empty() || !coordinate.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("Invalid native address {value:?}"));
    }
    let mut normalized_space = String::new();
    if !space.is_empty() {
        let bytes = space.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'%' {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return Err(format!("Invalid native address {value:?}"));
                }
                normalized_space.push('%');
                normalized_space.push((bytes[index + 1] as char).to_ascii_uppercase());
                normalized_space.push((bytes[index + 2] as char).to_ascii_uppercase());
                index += 3;
            } else if byte.is_ascii_alphanumeric() || b"._~-".contains(&byte) {
                normalized_space.push(byte as char);
                index += 1;
            } else {
                return Err(format!("Invalid native address {value:?}"));
            }
        }
        normalized_space.push(':');
    }
    let stripped = coordinate.trim_start_matches('0');
    let digits = if stripped.is_empty() { "0" } else { stripped };
    Ok(format!("{normalized_space}0x{}", digits.to_ascii_lowercase()))
}

fn required_text<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value.get(key)?.text()
}

fn text_array(value: &Json, field: &str) -> Result<Vec<String>, String> {
    value
        .array()?
        .iter()
        .map(|item| {
            item.text()
                .map(str::to_owned)
                .map_err(|_| format!("{field} must contain only text"))
        })
        .collect()
}

fn text_values<'a>(values: impl Iterator<Item = &'a Json>, field: &str) -> Result<Vec<String>, String> {
    values
        .map(|item| {
            item.text()
                .map(str::to_owned)
                .map_err(|_| format!("{field} must contain only text"))
        })
        .collect()
}

fn sorted_unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut items = BTreeSet::new();
    items.extend(values);
    items.into_iter().collect()
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_prefixed_digest(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(is_digest)
}

fn canonical_json(value: &Json) -> Result<String, String> {
    match value {
        Null => Ok("null".into()),
        Bool(value) => Ok(if *value { "true" } else { "false" }.into()),
        Num(value) => canonical_number(value),
        Str(value) => Ok(json_quote(value)),
        Arr(values) => {
            let mut parts = Vec::with_capacity(values.len());
            for value in values {
                parts.push(canonical_json(value)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        Obj(values) => {
            let mut keys: Vec<&String> = values.keys().collect();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            let mut parts = Vec::with_capacity(keys.len());
            for key in keys {
                parts.push(format!("{}:{}", json_quote(key), canonical_json(&values[key])?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn canonical_number(raw: &str) -> Result<String, String> {
    let value = raw
        .parse::<f64>()
        .map_err(|_| format!("Invalid JSON number {raw}"))?;
    if !value.is_finite() {
        return Err("Evidence contains a non-finite number".into());
    }
    if value == 0.0 {
        return Ok("0".into());
    }
    // The one owner of the canonical number form. This module mints and
    // verifies Evidence identifiers, so its number form has to be the same
    // form the shared verifier uses.
    Ok(crate::evidence_bundle::canonical_number(raw))
}

fn json_quote(value: &str) -> String {
    let mut output = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            value if value < '\u{0020}' => output.push_str(&format!("\\u{:04x}", value as u32)),
            value => output.push(value),
        }
    }
    output.push('"');
    output
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for block in data.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let x = words[index - 15];
            let y = words[index - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let upper_e = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(upper_e)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let upper_a = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = upper_a.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    state.iter().map(|value| format!("{value:08x}")).collect()
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn number(value: usize) -> Json {
    Num(value.to_string())
}

fn strings(values: Vec<String>) -> Json {
    Arr(values.into_iter().map(Str).collect())
}

#[path = "calls/analysis.rs"]
mod analysis;
#[path = "calls/evidence_ops.rs"]
mod evidence_ops;
// The initializer inventory is reachable crate-wide so the procedure
// analysis can read the initializer tables of the image it ranks.
#[path = "calls/initializers.rs"]
pub(crate) mod initializers;
#[path = "calls/similarity.rs"]
mod similarity;
#[path = "calls/type_layout.rs"]
mod type_layout;
