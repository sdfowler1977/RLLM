use super::*;

const APP_KINDS: &[&str] = &[
    "package", "installer", "artifact", "asar-entry", "electron-main", "electron-preload",
    "electron-renderer", "electron-utility", "javascript-asset", "javascript-chunk",
    "javascript-module", "javascript-expression", "source-map", "source-module", "browser-window",
    "frame", "target", "context-bridge-api", "ipc-channel", "ipc-handler", "url-scheme",
    "worker", "service-worker", "endpoint", "storage", "native-addon", "native-export",
    "managed-assembly", "managed-module", "managed-type", "managed-method", "managed-field",
    "managed-pinvoke-import", "managed-native-implementation", "runtime-script-instance", "unknown",
];
const APP_RELATIONS: &[&str] = &["contains", "loads", "imports", "maps_to", "exposes", "sends", "invokes", "handles", "calls", "accesses", "persists_to", "observed_as", "changed_from"];
const SEMANTIC_KINDS: &[&str] = &[
    "module", "function", "parameter", "binding", "expression", "literal", "property-slot", "call-site",
    "return-site", "closure-capture", "promise", "task", "event", "listener", "timer", "child-process",
    "stdio", "signal", "config-source", "request", "response", "boundary", "resource", "unknown-frontier",
];
const SEMANTIC_RELATIONS: &[&str] = &[
    "acquires", "aggregates", "aliases", "argument-to-parameter", "awaits", "calls", "cancels-timer",
    "captures", "chains", "coerces", "connects-stdio", "consumed-by", "constructs-request",
    "creates-promise", "defaults", "defines", "destructures", "detaches-task", "dispatches-candidate",
    "forwards-signal", "influences", "listens-error", "listens-exit", "owns", "overrides", "parses",
    "reads", "reads-argv", "reads-config", "reads-environment", "reads-property", "registers-listener",
    "releases", "removes-listener", "returns-task", "returns-to-call", "schedules-timer", "spawns",
    "spreads", "supplies-argv", "supplies-env", "supplies-request-field", "validates", "writes",
    "writes-property",
];
const SEMANTIC_FAMILIES: &[&str] = &[
    "boundary", "call-flow", "child-process", "closure", "configuration", "data-flow", "event",
    "object-flow", "promise-ownership", "request", "resource-lifecycle", "timer",
];
const APP_AUTHORITIES: &[&str] = &[
    "artifact-bytes", "ast-static-analysis", "static-relationship-inference", "passive-cdp-runtime",
    "cross-layer-reconciliation", "cross-version-comparison", "controlled-replay", "native-analysis-provider",
    "managed-static-analysis", "historical-reference", "user-assertion", "unknown",
];

pub(super) fn application_graph_valid(value: &Json) -> bool {
    let top = ["schema", "root_node_ids", "nodes", "edges", "coverage", "limitations", "graph_id"];
    if !keys_are(value, &top) || text(value, "schema") != Some("JavaScriptApplicationGraph")
        || !text(value, "graph_id").is_some_and(|id| is_prefixed_digest(id, "jag"))
        || !coverage_valid(get(value, "coverage")) || !string_array(get(value, "limitations"), true)
    { return false; }
    let Some(roots) = array(value, "root_node_ids") else { return false; };
    let Some(nodes) = array(value, "nodes") else { return false; };
    let Some(edges) = array(value, "edges") else { return false; };
    if roots.is_empty() || nodes.is_empty() || !sorted_unique_json_texts(roots) || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[])) || !sorted_unique(nodes.iter().filter_map(|n| text(n, "node_id").map(str::to_owned)).collect::<Vec<_>>().as_slice()) { return false; }
    let mut node_ids = BTreeSet::new();
    let mut node_kinds = BTreeMap::new();
    for node in nodes {
        if !application_node_valid(node) { return false; }
        node_ids.insert(text(node, "node_id").unwrap_or("").to_owned());
        node_kinds.insert(text(node,"node_id").unwrap_or("").to_owned(),text(node,"kind").unwrap_or("").to_owned());
    }
    if roots.iter().any(|root| root.text().ok().is_none_or(|id| !node_ids.contains(id))) { return false; }
    if text(get(value,"coverage"),"status")!=Some("complete")&&array(value,"limitations").is_some_and(|items|items.is_empty()){return false;}
    let mut edge_ids = Vec::new();
    for edge in edges {
        if !application_edge_valid(edge, &node_ids, &node_kinds) { return false; }
        edge_ids.push(text(edge, "edge_id").unwrap_or("").to_owned());
    }
    if !sorted_unique(&edge_ids) { return false; }
    let mut semantic = match value { Obj(fields) => fields.clone(), _ => return false };
    semantic.remove("graph_id");
    digest_json(&Obj(semantic)).is_ok_and(|digest| text(value, "graph_id") == Some(format!("jag_{digest}").as_str()))
}

fn application_node_valid(value: &Json) -> bool {
    if !keys_are(value, &["node_id", "kind", "identity", "observations"])
        || !text(value, "kind").is_some_and(|kind| APP_KINDS.contains(&kind))
        || !application_identity_valid(get(value, "identity"))
        || !text(value, "node_id").is_some_and(|id| is_prefixed_digest(id, "jag_node"))
    { return false; }
    let id_material = obj(vec![("kind", get(value, "kind").clone()), ("identity", get(value, "identity").clone())]);
    if !commitment_matches(value, "node_id", "jag_node", &id_material) { return false; }
    let Some(observations) = array(value, "observations") else { return false; };
    if observations.is_empty() { return false; }
    let mut observation_ids = Vec::new();
    let mut identity_supported = false;
    for observation in observations {
        if !keys_are(observation, &["observation_id", "identifier_strategy", "label", "source_map_reference", "properties", "evidence"])
            || !text(observation, "observation_id").is_some_and(|id| is_prefixed_digest(id, "jag_observation"))
            || !keys_are(get(observation, "identifier_strategy"), &["strategy", "stability"])
            || text(get(observation, "identifier_strategy"), "strategy") != Some("semantic-content-sha256")
            || text(get(observation, "identifier_strategy"), "stability") != Some("observation-exact")
            || !nullable_nonempty(get(observation, "label")) || !properties_valid(get(observation, "properties"))
            || !source_map_reference_valid(get(observation, "source_map_reference"))
            || !application_evidence_valid(get(observation, "evidence"), true)
        { return false; }
        let mut material = match observation { Obj(fields) => fields.clone(), _ => return false };
        material.remove("observation_id");
        material.insert("node_id".into(), get(value, "node_id").clone());
        let Some(id) = digest_json(&Obj(material)).ok().map(|hash| format!("jag_observation_{hash}")) else { return false; };
        if text(observation, "observation_id") != Some(id.as_str()) { return false; }
        identity_supported |= application_observation_matches(get(value,"identity"), observation);
        observation_ids.push(text(observation, "observation_id").unwrap_or("").to_owned());
    }
    sorted_unique(&observation_ids) && identity_supported
}

fn application_edge_valid(value: &Json, node_ids: &BTreeSet<String>, node_kinds: &BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["edge_id", "source_node_id", "target_node_id", "relation", "properties", "evidence", "identifier_strategy"])
        || !text(value, "edge_id").is_some_and(|id| is_prefixed_digest(id, "jag_edge"))
        || !text(value, "source_node_id").is_some_and(|id| node_ids.contains(id))
        || !text(value, "target_node_id").is_some_and(|id| node_ids.contains(id))
        || text(value, "source_node_id") == text(value, "target_node_id")
        || !text(value, "relation").is_some_and(|relation| APP_RELATIONS.contains(&relation))
        || !properties_valid(get(value, "properties")) || !application_evidence_valid(get(value, "evidence"), true)
        || !keys_are(get(value, "identifier_strategy"), &["strategy", "stability"])
        || text(get(value, "identifier_strategy"), "strategy") != Some("semantic-content-sha256")
        || text(get(value, "identifier_strategy"), "stability") != Some("relationship-exact")
    { return false; }
    if text(value,"relation")==Some("changed_from") && text(value,"source_node_id").and_then(|id|node_kinds.get(id))!=text(value,"target_node_id").and_then(|id|node_kinds.get(id)){return false;}
    commitment_matches_without(value, "edge_id", "jag_edge")
}

fn application_identity_valid(value: &Json) -> bool {
    let Some(strategy) = text(value, "strategy") else { return false; };
    match strategy {
        "content-digest" => keys_are(value, &["strategy", "stability", "sha256"]) && text(value, "stability") == Some("global-exact") && digest_field(value, "sha256"),
        "source-map-original" => keys_are(value, &["strategy", "stability", "source_map_sha256", "original_source", "source_root", "source_sha256"]) && text(value, "stability") == Some("source-map-exact") && digest_field(value, "source_map_sha256") && matches!(get(value, "original_source"), Str(_)) && nullable_text(get(value, "source_root")) && nullable_digest(get(value, "source_sha256")),
        "canonical-path" => keys_are(value, &["strategy", "stability", "artifact_sha256", "path"]) && text(value, "stability") == Some("artifact-version") && digest_field(value, "artifact_sha256") && safe_relative(text(value, "path")),
        "structural-fingerprint" => keys_are(value, &["strategy", "stability", "algorithm", "fingerprint_sha256", "basis"]) && text(value, "stability") == Some("cross-version-inference") && has_text(value, "algorithm") && digest_field(value, "fingerprint_sha256") && enum_array(value, "basis", &["syntax-tree", "control-flow", "imports", "exports", "literals", "api-usage"], false) && sorted_unique_json_texts(array(value,"basis").unwrap_or(&[])),
        "artifact-local-key" => keys_are(value, &["strategy", "stability", "artifact_sha256", "namespace", "key"]) && text(value, "stability") == Some("artifact-version") && digest_field(value, "artifact_sha256") && has_text(value, "namespace") && matches!(get(value, "key"), Str(_)),
        "runtime-instance" => keys_are(value, &["strategy", "stability", "capture_evidence_id", "capture_sha256", "runtime_key"]) && text(value, "stability") == Some("capture-only") && prefixed_field(value, "capture_evidence_id", "ev") && digest_field(value, "capture_sha256") && has_text(value, "runtime_key"),
        "observation-fingerprint" => keys_are(value, &["strategy", "stability", "observation_sha256", "scope"]) && text(value, "stability") == Some("observation-only") && digest_field(value, "observation_sha256") && has_text(value, "scope"),
        _ => false,
    }
}

fn application_observation_matches(identity: &Json, observation: &Json) -> bool {
    let evidence=get(observation,"evidence");let artifact=get(evidence,"artifact");let location=get(evidence,"location");
    let available= get(artifact,"available")==&Bool(true);let location_available=get(location,"available")==&Bool(true);let loc=get(location,"value");
    let sha=text(artifact,"sha256");let state=text(evidence,"state");
    match text(identity,"strategy"){
        Some("content-digest")=>state==Some("observed")&&available&&sha==text(identity,"sha256"),
        Some("source-map-original")=>{
            let reference=get(observation,"source_map_reference");let properties=get(observation,"properties");
            let source_digest=text(identity,"source_sha256");let has_source_digest=get(identity,"source_sha256")!=&Null;
            let digests=[get(properties,"content_sha256"),get(properties,"source_sha256")];
            let digest_matches=digests.iter().all(|value|*value==&Null||value.text().ok().is_none_or(|digest|Some(digest)==source_digest))&&(!has_source_digest||digests.iter().any(|value|value.text().ok()==source_digest));
            digest_matches&&((get(properties,"content_available")!=&Bool(true))||has_source_digest)&&((get(properties,"content_available")!=&Bool(false))||!has_source_digest)
                &&reference!=&Null&&state==Some("observed")&&available&&sha==text(identity,"source_map_sha256")
                &&text(reference,"source_name")==text(identity,"original_source")&&get(reference,"source_root")==get(identity,"source_root")
                &&location_available&&text(loc,"kind")==Some("artifact-path")&&text(reference,"map_path")==text(loc,"path")
        },
        Some("canonical-path")=>available&&sha==text(identity,"artifact_sha256")&&location_available&&text(loc,"kind")==Some("artifact-path")&&text(loc,"path")==text(identity,"path"),
        Some("artifact-local-key")=>available&&sha==text(identity,"artifact_sha256"),
        Some("runtime-instance")=>{
            let ids=array(evidence,"evidence_ids").unwrap_or(&[]);
            ["passive-cdp-runtime","controlled-replay"].contains(&text(evidence,"authority").unwrap_or(""))&&location_available&&text(loc,"kind")==Some("runtime")
                &&ids.iter().any(|item|item.text().ok()==text(identity,"capture_evidence_id"))&&text(loc,"capture_sha256")==text(identity,"capture_sha256")
                &&[text(loc,"target_key"),text(loc,"frame_key"),text(loc,"script_key")].contains(&text(identity,"runtime_key"))
        },
        Some("structural-fingerprint")=>state==Some("inferred"),
        Some("observation-fingerprint")=>state==Some("observed"),
        _=>false,
    }
}

fn application_evidence_valid(value: &Json, include_location: bool) -> bool {
    let fields = if include_location { &["authority", "state", "confidence", "artifact", "location", "extractor", "coverage", "limitations", "evidence_ids"][..] } else { &["authority", "state", "confidence", "artifact", "extractor", "coverage", "limitations", "evidence_ids"][..] };
    if !keys_are(value, fields) || !text(value, "authority").is_some_and(|item| APP_AUTHORITIES.contains(&item))
        || !enum_text(value, "state", &["observed", "inferred", "unknown", "unavailable"])
        || !enum_text(value, "confidence", &["exact", "high", "medium", "low", "unknown"])
        || !artifact_valid(get(value, "artifact")) || !keys_are(get(value, "extractor"), &["name", "version", "operation", "executable_sha256"])
        || !has_text(get(value, "extractor"), "name") || !has_text(get(value, "extractor"), "version") || !has_text(get(value, "extractor"), "operation")
        || !nullable_digest(get(get(value, "extractor"), "executable_sha256"))
        || !coverage_valid(get(value, "coverage")) || !string_array(get(value, "limitations"), true)
        || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_json_texts(array(value,"evidence_ids").unwrap_or(&[]))
        || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[]))
        || !prefixed_array(value, "evidence_ids", "ev", true)
        || (include_location && !location_valid(get(value, "location")))
    { return false; }
    let state = text(value, "state").unwrap_or("");
    let confidence = text(value, "confidence").unwrap_or("");
    let authority = text(value, "authority").unwrap_or("");
    let limitations = array(value, "limitations").unwrap_or(&[]);
    if (matches!(authority, "static-relationship-inference" | "cross-layer-reconciliation" | "cross-version-comparison") && state != "inferred")
        || (authority == "unknown" && !matches!(state, "unknown" | "unavailable"))
        || (matches!(state, "unknown" | "unavailable") && (confidence != "unknown" || limitations.is_empty()))
        || (state == "observed" && confidence == "unknown")
        || (state == "inferred" && !matches!(confidence, "high" | "medium" | "low"))
        || (confidence == "exact" && state != "observed")
        || (state == "inferred" && limitations.is_empty())
        || (text(get(value, "coverage"), "status") != Some("complete") && limitations.is_empty())
    { return false; }
    let artifact_backed = ["artifact-bytes", "ast-static-analysis", "controlled-replay", "native-analysis-provider", "managed-static-analysis"].contains(&authority);
    if artifact_backed && state != "unavailable" && matches!(get(get(value, "artifact"), "available"), Bool(false)) { return false; }
    if include_location && state=="observed" && get(get(value,"location"),"available")==&Bool(false) { return false; }
    if include_location && get(get(value,"location"),"available")==&Bool(true) && text(get(get(value,"location"),"value"),"kind")==Some("runtime") && ["artifact-bytes","ast-static-analysis","static-relationship-inference","native-analysis-provider","managed-static-analysis"].contains(&authority){return false;}
    true
}

fn artifact_valid(value: &Json) -> bool {
    match get(value, "available") {
        Bool(true) => {
            if !keys_are(value, &["available", "artifact_id", "sha256"]) || !digest_field(value, "sha256") { return false; }
            let expected = format!("art_{}", text(value, "sha256").unwrap_or(""));
            text(value, "artifact_id") == Some(expected.as_str())
        }
        Bool(false) => keys_are(value, &["available", "reason", "detail"]) && enum_text(value, "reason", &["not-applicable", "not-observed", "truncated", "provider-unavailable", "unresolved", "unknown"]) && has_text(value, "detail"),
        _ => false,
    }
}

fn location_valid(value: &Json) -> bool {
    match get(value, "available") {
        Bool(false) => keys_are(value, &["available", "reason", "detail"]) && enum_text(value, "reason", &["not-applicable", "not-observed", "truncated", "provider-unavailable", "unresolved", "unknown"]) && has_text(value, "detail"),
        Bool(true) => {
            if !keys_are(value, &["available", "value"]) { return false; }
            let loc = get(value, "value");
            match text(loc, "kind") {
                Some("artifact-path") => keys_are(loc, &["kind", "path"]) && safe_relative(text(loc, "path")),
                Some("source-range") => keys_are(loc, &["kind", "source", "start", "end"]) && has_text(loc, "source") && point_valid(get(loc, "start")) && point_valid(get(loc, "end")) && point_before_equal(get(loc, "start"), get(loc, "end")),
                Some("file-offset-range") => keys_are(loc, &["kind", "start", "end"]) && integer(get(loc, "start")) && integer(get(loc, "end")) && number(get(loc, "end")) >= number(get(loc, "start")),
                Some("url") => keys_are(loc, &["kind", "url"]) && has_text(loc, "url"),
                Some("runtime") => keys_are(loc, &["kind", "capture_sha256", "target_key", "frame_key", "script_key"]) && digest_field(loc, "capture_sha256") && has_text(loc, "target_key") && nullable_nonempty(get(loc, "frame_key")) && nullable_nonempty(get(loc, "script_key")),
                Some("native-address") => keys_are(loc, &["kind", "address", "symbol"]) && has_text(loc, "address") && nullable_nonempty(get(loc, "symbol")),
                Some("package-export") => keys_are(loc, &["kind", "package_name", "export_path"]) && has_text(loc, "package_name") && has_text(loc, "export_path"),
                _ => false,
            }
        }
        _ => false,
    }
}

fn source_map_reference_valid(value: &Json) -> bool {
    if value == &Null { return true; }
    if !keys_are(value, &["source_name", "source_root", "map_path", "resolution"]) || !matches!(get(value, "source_name"), Str(_)) || !nullable_text(get(value, "source_root")) || !has_text(value, "map_path") { return false; }
    let resolution = get(value, "resolution");
    match text(resolution, "kind") {
        Some("artifact-relative" | "suffix") => keys_are(resolution, &["kind", "path"]) && has_text(resolution, "path"),
        Some("unresolved") => keys_are(resolution, &["kind", "reason"]) && has_text(resolution, "reason"),
        _ => false,
    }
}

pub(super) fn semantic_graph_valid(value: &Json) -> bool {
    if !keys_are(value, &["schema", "root_artifact_sha256", "application_graph_id", "root_node_ids", "evidence_contexts", "nodes", "relations", "fingerprints", "unknowns", "coverage", "limitations", "graph_id"])
        || text(value, "schema") != Some("JavaScriptSemanticRelationGraph") || !digest_field(value, "root_artifact_sha256")
        || !prefixed_field(value, "application_graph_id", "jag") || !prefixed_field(value, "graph_id", "jsrg")
        || !string_array(get(value, "limitations"), true) || !semantic_coverage_valid(get(value, "coverage"))
    { return false; }
    let Some(roots) = array(value, "root_node_ids") else { return false; };
    let Some(contexts) = array(value, "evidence_contexts") else { return false; };
    let Some(nodes) = array(value, "nodes") else { return false; };
    let Some(relations) = array(value, "relations") else { return false; };
    let Some(fingerprints) = array(value, "fingerprints") else { return false; };
    let Some(unknowns) = array(value, "unknowns") else { return false; };
    if roots.is_empty() || nodes.is_empty() || !sorted_unique_json_texts(roots) || !sorted_unique_text_array(get(value,"limitations")) || !sorted_unique_canonical(array(get(value,"coverage"),"limits").unwrap_or(&[])) { return false; }
    let mut context_ids = BTreeSet::new();
    let mut context_states = BTreeMap::new();
    let mut ordered_context_ids=Vec::new();
    for context in contexts {
        if !semantic_context_valid(context) { return false; }
        let id=text(context,"context_id").unwrap_or("").to_owned();context_ids.insert(id.clone());context_states.insert(id.clone(),text(context,"state").unwrap_or("").to_owned());ordered_context_ids.push(id);
    }
    if !sorted_unique(&ordered_context_ids){return false;}
    let mut node_ids = BTreeSet::new();
    let mut node_kinds = BTreeMap::new();
    let mut ordered_node_ids=Vec::new();
    for node in nodes {
        if !semantic_node_valid(node, &context_ids) { return false; }
        let id=text(node,"node_id").unwrap_or("").to_owned();node_ids.insert(id.clone());node_kinds.insert(id.clone(),text(node,"kind").unwrap_or("").to_owned());ordered_node_ids.push(id);
    }
    if !sorted_unique(&ordered_node_ids){return false;}
    if roots.iter().any(|root| root.text().ok().is_none_or(|id| !node_ids.contains(id))) { return false; }
    let relation_ids=relations.iter().filter_map(|item|text(item,"relation_id").map(str::to_owned)).collect::<Vec<_>>();
    let unknown_ids=unknowns.iter().filter_map(|item|text(item,"unknown_id").map(str::to_owned)).collect::<Vec<_>>();
    let fingerprint_ids=fingerprints.iter().filter_map(|item|text(item,"fingerprint_id").map(str::to_owned)).collect::<Vec<_>>();
    if !sorted_unique(&relation_ids)||!sorted_unique(&unknown_ids)||!sorted_unique(&fingerprint_ids){return false;}
    if !semantic_coverage_content_valid(get(value,"coverage"),relations,unknowns,&node_ids)||(text(get(value,"coverage"),"status")!=Some("complete")&&array(value,"limitations").is_some_and(|items|items.is_empty())){return false;}
    for relation in relations {
        if !semantic_relation_valid(relation, &context_ids, &node_ids,&context_states) { return false; }
    }
    for unknown in unknowns {
        if !semantic_unknown_valid(unknown, &context_ids, &node_ids,&context_states) { return false; }
    }
    for fingerprint in fingerprints {
        if !semantic_fingerprint_valid(fingerprint, &context_ids, &node_ids,&node_kinds) { return false; }
    }
    let mut semantic = match value { Obj(fields) => fields.clone(), _ => return false };
    semantic.remove("graph_id");
    digest_json(&Obj(semantic)).is_ok_and(|digest| text(value, "graph_id") == Some(format!("jsrg_{digest}").as_str()))
}

fn semantic_context_valid(value: &Json) -> bool {
    if !keys_are(value, &["context_id", "authority", "state", "confidence", "artifact", "extractor", "coverage", "limitations", "evidence_ids"])
        || !prefixed_field(value, "context_id", "jsrg_evidence") { return false; }
    let mut evidence = match value { Obj(fields) => fields.clone(), _ => return false };
    evidence.remove("context_id");
    if !application_evidence_valid(&Obj(evidence), false) { return false; }
    commitment_matches_without(value, "context_id", "jsrg_evidence")
}

fn semantic_reference_valid(value: &Json, context_ids: &BTreeSet<String>) -> bool {
    keys_are(value, &["context_id", "location"]) && text(value, "context_id").is_some_and(|id| context_ids.contains(id)) && location_valid(get(value, "location"))
}

fn semantic_node_valid(value: &Json, context_ids: &BTreeSet<String>) -> bool {
    if !keys_are(value, &["node_id", "kind", "identity", "function_node_id", "application_node_ids", "label", "properties", "evidence"])
        || !prefixed_field(value, "node_id", "jsrg_node") || !text(value, "kind").is_some_and(|kind| SEMANTIC_KINDS.contains(&kind))
        || !keys_are(get(value, "identity"), &["artifact_sha256", "module_path", "source_range", "role_key"])
        || !digest_field(get(value, "identity"), "artifact_sha256") || !safe_relative(text(get(value, "identity"), "module_path"))
        || !source_range_valid_or_null(get(value, "identity"), "source_range") || !has_text(get(value, "identity"), "role_key")
        || !nullable_prefixed(get(value, "function_node_id"), "jsrg_node") || !prefixed_array(value, "application_node_ids", "jag_node", true) || !sorted_unique_json_texts(array(value,"application_node_ids").unwrap_or(&[]))
        || !nullable_nonempty(get(value, "label")) || !properties_valid(get(value, "properties"))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let material = obj(vec![("kind", get(value, "kind").clone()), ("identity", get(value, "identity").clone())]);
    commitment_matches(value, "node_id", "jsrg_node", &material)
}

fn semantic_relation_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,context_states:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["relation_id", "source_node_id", "target_node_id", "relation", "resolution", "properties", "evidence"])
        || !prefixed_field(value, "relation_id", "jsrg_relation") || !text(value, "source_node_id").is_some_and(|id| node_ids.contains(id))
        || !text(value, "target_node_id").is_some_and(|id| node_ids.contains(id)) || text(value,"source_node_id")==text(value,"target_node_id") || !text(value, "relation").is_some_and(|kind| SEMANTIC_RELATIONS.contains(&kind))
        || !enum_text(value, "resolution", &["resolved", "candidate"]) || !properties_valid(get(value, "properties"))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    if text(value,"resolution")==Some("candidate")&&context_states.get(text(get(value,"evidence"),"context_id").unwrap_or("")).is_some_and(|state|state=="observed"){return false;}
    commitment_matches_without(value, "relation_id", "jsrg_relation")
}

fn semantic_unknown_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,context_states:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["unknown_id", "node_id", "family", "relation_kinds", "reason", "detail", "candidate_node_ids", "evidence"])
        || !prefixed_field(value, "unknown_id", "jsrg_unknown") || !nullable_id_in_set(get(value, "node_id"), node_ids)
        || !text(value, "family").is_some_and(|family| SEMANTIC_FAMILIES.contains(&family))
        || !enum_array(value, "relation_kinds", SEMANTIC_RELATIONS, false) || !sorted_unique_json_texts(array(value,"relation_kinds").unwrap_or(&[]))
        || !enum_text(value, "reason", &["ambiguous-target", "bound-reached", "dynamic-call", "dynamic-property", "dynamic-scope", "eval-or-generated-code", "incomplete-module", "missing-source", "resource-limit", "unknown-value", "unsupported-syntax"])
        || !has_text(value, "detail") || !prefixed_array(value, "candidate_node_ids", "jsrg_node", true) || !sorted_unique_json_texts(array(value,"candidate_node_ids").unwrap_or(&[]))
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let family=text(value,"family").unwrap_or("");
    if array(value,"relation_kinds").unwrap_or(&[]).iter().any(|item|item.text().ok().and_then(semantic_relation_family)!=Some(family))||array(value,"candidate_node_ids").unwrap_or(&[]).iter().any(|id|id.text().ok().is_none_or(|id|!node_ids.contains(id)))||!context_states.get(text(get(value,"evidence"),"context_id").unwrap_or("")).is_some_and(|state|state=="unknown"||state=="unavailable"){return false;}
    commitment_matches_without(value, "unknown_id", "jsrg_unknown")
}

fn semantic_fingerprint_valid(value: &Json, context_ids: &BTreeSet<String>, node_ids: &BTreeSet<String>,node_kinds:&BTreeMap<String,String>) -> bool {
    if !keys_are(value, &["fingerprint_id", "fingerprint_sha256", "function_node_id", "algorithm", "status", "components", "limitations", "evidence"])
        || !prefixed_field(value, "fingerprint_id", "jsrg_fingerprint") || !digest_field(value, "fingerprint_sha256")
        || !text(value, "function_node_id").is_some_and(|id| node_ids.contains(id)&&node_kinds.get(id).is_some_and(|kind|kind=="function")) || text(value, "algorithm") != Some("rea.javascript-semantic-function")
        || !enum_text(value, "status", &["complete", "partial", "unavailable"]) || !string_array(get(value, "limitations"), true)
        || !semantic_reference_valid(get(value, "evidence"), context_ids)
    { return false; }
    let c = get(value, "components");
    if !keys_are(c, &["parameter_arity", "normalized_ast_sha256", "control_flow_sha256", "relation_shape_sha256", "literal_set_sha256", "effects"])
        || !integer(get(c, "parameter_arity")) || !digest_field(c, "normalized_ast_sha256") || !digest_field(c, "control_flow_sha256")
        || !digest_field(c, "relation_shape_sha256") || !digest_field(c, "literal_set_sha256")
        || !enum_array(c, "effects", &["async", "child-process", "event", "network", "promise", "resource", "timer"], false)
    { return false; }
    if digest_json(c).ok().as_deref() != text(value, "fingerprint_sha256") { return false; }
    let expected_material = obj(vec![("function_node_id", get(value, "function_node_id").clone()), ("algorithm", get(value, "algorithm").clone()), ("fingerprint_sha256", get(value, "fingerprint_sha256").clone())]);
    commitment_matches(value, "fingerprint_id", "jsrg_fingerprint", &expected_material)
}

fn semantic_coverage_content_valid(coverage:&Json,relations:&[Json],unknowns:&[Json],node_ids:&BTreeSet<String>)->bool{
    let families=array(coverage,"families").unwrap_or(&[]);let omitted=array(coverage,"omitted_unknown_occurrences").unwrap_or(&[]);
    if relations.iter().any(|relation|text(relation,"relation").and_then(semantic_relation_family).is_none()){return false;}
    if unknowns.iter().any(|unknown|array(unknown,"candidate_node_ids").unwrap_or(&[]).iter().any(|id|id.text().ok().is_none_or(|id|!node_ids.contains(id)))){return false;}
    let unknown_families=unknowns.iter().filter_map(|item|text(item,"family")).collect::<BTreeSet<_>>();
    for row in families{
        let family=text(row,"family").unwrap_or("");let expected=count_relation_family(relations,family);
        if u64_value(get(row,"retained_relations"))!=Some(expected){return false;}
        let ids=array(row,"unknown_ids").unwrap_or(&[]);
        if ids.iter().any(|id|!unknowns.iter().any(|unknown|text(unknown,"unknown_id")==id.text().ok()&&text(unknown,"family")==Some(family))){return false;}
        if text(row,"status")==Some("complete")&&(get(row,"omitted_relations")!=&Num("0".into())||!ids.is_empty()||unknown_families.contains(family)||omitted.iter().any(|item|text(item,"family")==Some(family))){return false;}
    }
    if get(coverage,"status")==&Str("complete".into()){
        if get(coverage,"truncated")!=&Bool(false)||get(coverage,"omitted_nodes")!=&Num("0".into())||get(coverage,"omitted_relations")!=&Num("0".into())||families.iter().any(|row|text(row,"status")!=Some("complete")){return false;}
    }
    if get(coverage,"truncated")==&Bool(true){
        if text(coverage,"status")!=Some("partial")||array(coverage,"limits").is_none_or(|items|items.is_empty())||(get(coverage,"omitted_nodes")==&Num("0".into())&&get(coverage,"omitted_relations")==&Num("0".into())&&omitted.is_empty()){return false;}
    }
    if !omitted.is_empty()&&(get(coverage,"truncated")!=&Bool(true)||text(coverage,"status")!=Some("partial")){return false;}
    true
}
fn count_relation_family(relations:&[Json],family:&str)->u64{relations.iter().filter(|item|text(item,"relation").and_then(semantic_relation_family)==Some(family)).count() as u64}
fn semantic_relation_family(relation:&str)->Option<&'static str>{Some(match relation{
    "acquires"|"releases"=>"resource-lifecycle",
    "aggregates"|"awaits"|"chains"|"creates-promise"|"detaches-task"|"owns"|"returns-task"=>"promise-ownership",
    "aliases"|"defines"|"influences"|"reads"|"writes"=>"data-flow",
    "argument-to-parameter"|"calls"|"returns-to-call"=>"call-flow",
    "cancels-timer"|"schedules-timer"=>"timer",
    "captures"=>"closure",
    "coerces"|"parses"|"validates"=>"boundary",
    "connects-stdio"|"forwards-signal"|"listens-error"|"listens-exit"|"spawns"|"supplies-argv"|"supplies-env"=>"child-process",
    "consumed-by"|"constructs-request"|"supplies-request-field"=>"request",
    "defaults"|"overrides"|"reads-argv"|"reads-config"|"reads-environment"=>"configuration",
    "destructures"|"reads-property"|"spreads"|"writes-property"=>"object-flow",
    "dispatches-candidate"|"registers-listener"|"removes-listener"=>"event",
    _=>return None,
})}

fn semantic_coverage_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["status", "truncated", "omitted_nodes", "omitted_relations", "limits", "families"], &["omitted_unknown_occurrences", "controls"])
        || !enum_text(value, "status", &["complete", "partial", "unknown", "unavailable"]) || !matches!(get(value, "truncated"), Bool(_))
        || !nullable_nonnegative_integer(get(value, "omitted_nodes")) || !nullable_nonnegative_integer(get(value, "omitted_relations"))
    { return false; }
    if has(value, "controls") && (!array(value, "controls").is_some_and(|items| !items.is_empty() && items.iter().all(|item| matches!(item, Obj(_))))) { return false; }
    if has(value, "omitted_unknown_occurrences") {
        let Some(items) = array(value, "omitted_unknown_occurrences") else { return false; };
        if items.is_empty() || items.iter().any(|item| !keys_are(item, &["family", "reason", "occurrences"]) || !text(item, "family").is_some_and(|f| SEMANTIC_FAMILIES.contains(&f)) || !enum_text(item,"reason",&["ambiguous-target","bound-reached","dynamic-call","dynamic-property","dynamic-scope","eval-or-generated-code","incomplete-module","missing-source","resource-limit","unknown-value","unsupported-syntax"]) || !integer_positive(get(item, "occurrences"))) { return false; }
        if !sorted_unique(items.iter().filter_map(|item|Some(format!("{}:{}",text(item,"family")?,text(item,"reason")?))).collect::<Vec<_>>().as_slice()){return false;}
    }
    let Some(limits) = array(value, "limits") else { return false; };
    if !limits.iter().all(|limit| keys_are(limit, &["name", "value", "unit"]) && has_text(limit, "name") && integer(get(limit, "value") ) && enum_text(limit, "unit", &["items", "bytes", "milliseconds", "depth", "other"])) { return false; }
    let Some(families) = array(value, "families") else { return false; };
    families.len() == 12 && families.iter().enumerate().all(|(index,family)| keys_are(family, &["family", "status", "retained_relations", "omitted_relations", "unknown_ids"]) && text(family, "family")==Some(SEMANTIC_FAMILIES[index]) && enum_text(family, "status", &["complete", "partial", "unknown", "unsupported"]) && nonnegative_integer(get(family, "retained_relations")) && nullable_nonnegative_integer(get(family, "omitted_relations")) && prefixed_array(family, "unknown_ids", "jsrg_unknown", true) && sorted_unique_json_texts(array(family,"unknown_ids").unwrap_or(&[])))
        && (text(value,"status")!=Some("complete")||(get(value,"truncated")==&Bool(false)&&get(value,"omitted_nodes")==&Num("0".into())&&get(value,"omitted_relations")==&Num("0".into())&&families.iter().all(|family|text(family,"status")==Some("complete"))))
        && (!matches!(get(value,"truncated"),Bool(true))||(text(value,"status")==Some("partial")&&!limits.is_empty()))
}

pub(super) fn process_capture_valid(value: &Json) -> bool {
    const FIELDS: &[&str] = &["manifest", "normalization", "frames", "rendered_frames", "interaction_events", "exit", "settlement", "process_samples", "filesystem_checkpoints", "event_journal", "files_before", "files_after", "filesystem_effects", "truncated", "truncation_details", "limitations", "residual_unknowns", "cleanup"];
    if !keys_are(value, FIELDS) || !process_manifest_valid(get(value, "manifest")) || !process_normalization_valid(get(value, "normalization"))
        || !string_array(get(value, "limitations"), true) || !matches!(get(value, "truncated"), Bool(_))
        || !array(value, "frames").is_some_and(|items| items.iter().all(frame_valid))
        || !array(value, "rendered_frames").is_some_and(|items| items.iter().all(rendered_frame_valid))
        || !array(value, "interaction_events").is_some_and(|items| items.iter().all(interaction_event_valid))
        || !process_exit_valid(get(value, "exit")) || !process_settlement_valid(get(value, "settlement"))
        || !array(value, "process_samples").is_some_and(|items| items.iter().all(process_sample_valid))
        || !array(value, "filesystem_checkpoints").is_some_and(|items| items.iter().all(|item| keys_are(item, &["name", "at_ms", "files", "effects", "truncated"]) && enum_text(item, "name", &["before", "after_settlement"]) && nonnegative_integer(get(item, "at_ms")) && array(item, "files").is_some_and(|files| files.iter().all(file_state_valid)) && array(item, "effects").is_some_and(|effects| effects.iter().all(file_effect_valid)) && matches!(get(item, "truncated"), Bool(_))))
        || !array(value, "event_journal").is_some_and(|items| items.iter().all(|item| keys_are(item, &["capture_order", "collection", "index"]) && nonnegative_integer(get(item, "capture_order")) && enum_text(item, "collection", &["frames", "rendered_frames", "interaction_events", "lifecycle", "process_samples", "filesystem_checkpoints"]) && nonnegative_integer(get(item, "index"))))
        || !array(value, "files_before").is_some_and(|items| items.iter().all(file_state_valid)) || !array(value, "files_after").is_some_and(|items| items.iter().all(file_state_valid)) || !array(value, "filesystem_effects").is_some_and(|items| items.iter().all(file_effect_valid))
        || !process_truncation_valid(get(value, "truncation_details"))
        || !array(value, "residual_unknowns").is_some_and(|items| items.iter().all(|item| keys_are(item, &["scope", "reason"]) && enum_text(item, "scope", &["terminal", "interaction", "exit", "process", "filesystem", "cleanup", "network", "environment"]) && matches!(get(item, "reason"), Str(_))))
        || !process_cleanup_valid(get(value, "cleanup"))
    { return false; }
    let manifest = get(value, "manifest");
    let identity = get(manifest, "executable_identity");
    let root = get(manifest, "root_process");
    digest_json(get(manifest, "scenario")).ok().as_deref() == text(manifest, "full_scenario_sha256")
        && digest_json(get(manifest, "comparison_contract")).ok().as_deref() == text(manifest, "comparison_contract_sha256")
        && digest_json(get(value, "normalization")).ok().as_deref() == text(manifest, "normalization_sha256")
        && text(get(manifest, "scenario"), "executable_sha256") == text(manifest, "selected_executable_sha256")
        && (text(manifest, "executable_sha256").is_none() || text(manifest, "selected_executable_sha256").is_none() || text(manifest, "executable_sha256") == text(manifest, "selected_executable_sha256"))
        && (text(identity, "state") == Some("path_metadata_unchanged") && text(manifest, "executable_sha256") == text(manifest, "selected_executable_sha256") && get(identity, "reason") == &Null || text(identity, "state") == Some("unknown") && get(manifest, "executable_sha256") == &Null && get(identity, "reason") != &Null)
        && ((text(root, "state") == Some("withheld-by-caller")) == (get(get(value, "normalization"), "pids") == &Bool(true)))
        && process_ordering_valid(value)
        && process_lifecycle_valid(value)
        && event_journal_valid(value)
        && capture_truncation_consistent(value)
}

fn process_manifest_valid(value: &Json) -> bool {
    keys_are(value, &["rea_version", "provider_version", "platform", "architecture", "pty_backend", "started_at", "completed_at", "scenario", "comparison_contract", "full_scenario_sha256", "comparison_contract_sha256", "selected_executable_sha256", "executable_sha256", "executable_identity", "root_process", "normalization_sha256"])
        && ["rea_version", "provider_version", "platform", "architecture", "pty_backend", "started_at", "completed_at"].iter().all(|key| has_text(value, key))
        && matches!(get(value, "scenario"), Obj(_)) && matches!(get(value, "comparison_contract"), Obj(_))
        && digest_field(value, "full_scenario_sha256") && digest_field(value, "comparison_contract_sha256")
        && nullable_digest(get(value, "selected_executable_sha256")) && nullable_digest(get(value, "executable_sha256"))
        && digest_field(value, "normalization_sha256")
        && keys_are(get(value, "executable_identity"), &["state", "reason"])
        && enum_text(get(value, "executable_identity"), "state", &["path_metadata_unchanged", "unknown"])
        && nullable_text(get(get(value, "executable_identity"), "reason"))
        && process_root_valid(get(value, "root_process"))
        && text(value, "started_at").is_some_and(utc_datetime) && text(value, "completed_at").is_some_and(utc_datetime)
}
fn process_normalization_valid(value: &Json) -> bool {
    keys_are(value, &["paths", "pids", "ports", "time_bucket_ms", "patterns"])
        && ["paths", "pids", "ports"].iter().all(|field| matches!(get(value, field), Bool(_)))
        && integer_positive(get(value, "time_bucket_ms"))
        && array(value, "patterns").is_some_and(|items| items.iter().all(|item| keys_are(item, &["pattern", "replacement"]) && matches!(get(item, "pattern"), Str(_)) && matches!(get(item, "replacement"), Str(_))))
}
fn process_truncation_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["raw_terminal", "rendered_terminal", "filesystem_before", "filesystem_after", "process"], &["normalized_terminal"])
        || !byte_retention_valid(get(value, "raw_terminal"), &["redacted_bytes"])
        || !byte_retention_valid(get(value, "rendered_terminal"), &["unknown_size_frames", "normalization_over_budget_frames"])
        || !filesystem_coverage_valid(get(value, "filesystem_before")) || !filesystem_coverage_valid(get(value, "filesystem_after"))
    { return false; }
    if has(value, "normalized_terminal") {
        let item = get(value, "normalized_terminal");
        if !keys_are(item, &["budget_bytes", "retained_bytes", "omitted_frames"]) || !nonnegative_integer(get(item, "budget_bytes")) || !nonnegative_integer(get(item, "retained_bytes")) || !nonnegative_integer(get(item, "omitted_frames")) { return false; }
    }
    let process = get(value, "process");
    keys_are(process, &["sample_limit", "sampling_partial", "retained_samples", "sample_limit_reached", "sampling_failures", "first_sampling_failure", "coverage"])
        && nonnegative_integer(get(process, "sample_limit")) && matches!(get(process, "sampling_partial"), Bool(_))
        && nonnegative_integer(get(process, "retained_samples")) && matches!(get(process, "sample_limit_reached"), Bool(_))
        && nonnegative_integer(get(process, "sampling_failures")) && nullable_text(get(process, "first_sampling_failure"))
        && text(process, "coverage") == Some("sampled")
}
fn byte_retention_valid(value: &Json, optional: &[&str]) -> bool {
    keys_are_with_optional(value, &["budget_bytes", "observed_bytes", "retained_bytes", "observed_frames", "retained_frames"], optional)
        && ["budget_bytes", "observed_bytes", "retained_bytes", "observed_frames", "retained_frames"].iter().all(|field| nonnegative_integer(get(value, field)))
        && optional.iter().all(|field| !has(value, field) || nonnegative_integer(get(value, field)))
}
fn filesystem_coverage_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["files_limit", "depth_limit", "enumeration_truncated", "enumeration_reasons", "enumeration_omissions", "hash_budget_bytes", "hashed_bytes", "hash_omissions"], &["unobserved_subtrees"])
        || !nonnegative_integer(get(value, "files_limit")) || !nonnegative_integer(get(value, "depth_limit")) || !matches!(get(value, "enumeration_truncated"), Bool(_))
        || !enum_array(value, "enumeration_reasons", &["files_limit", "depth_limit", "unrepresentable_name", "identity_changed", "directory_unavailable", "entry_unavailable", "symlink_not_followed"], true)
        || !array(value, "enumeration_omissions").is_some_and(|items| items.iter().all(|item| enumeration_omission_valid(item)))
        || !nonnegative_integer(get(value, "hash_budget_bytes")) || !nonnegative_integer(get(value, "hashed_bytes"))
        || !array(value, "hash_omissions").is_some_and(|items| items.iter().all(|item| keys_are(item, &["path", "size_bytes", "remaining_budget_bytes", "reason", "system_code"]) && matches!(get(item, "path"), Str(_)) && nonnegative_integer(get(item, "size_bytes")) && nonnegative_integer(get(item, "remaining_budget_bytes")) && enum_text(item, "reason", &["file_bytes_budget", "file_changed_or_short_read", "file_unavailable"]) && nullable_text(get(item, "system_code"))))
    { return false; }
    !has(value, "unobserved_subtrees") || array(value, "unobserved_subtrees").is_some_and(|items| items.iter().all(|item| keys_are(item, &["path", "reason"]) && matches!(get(item, "path"), Str(_)) && enum_text(item, "reason", &["symlink_not_followed", "observer_owned"])))
}
fn enumeration_omission_valid(value: &Json) -> bool {
    let base = has(value, "path") && matches!(get(value, "path"), Str(_));
    if text(value, "reason") == Some("unrepresentable_name") {
        keys_are(value, &["path", "reason", "system_code", "raw_name_hex"]) && get(value, "system_code") == &Null && text(value, "raw_name_hex").is_some_and(|hex| !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    } else {
        keys_are(value, &["path", "reason", "system_code"]) && base && enum_text(value, "reason", &["identity_changed", "directory_unavailable", "entry_unavailable", "symlink_not_followed"]) && nullable_text(get(value, "system_code"))
    }
}
fn process_ordering_valid(value: &Json) -> bool {
    let sequential = |field: &str| array(value, field).is_some_and(|items| items.iter().enumerate().all(|(index, item)| u64_value(get(item, "sequence")) == Some(index as u64)));
    let ordered_times = |field: &str, key: &str| array(value, field).is_some_and(|items| items.windows(2).all(|pair| u64_value(get(&pair[0], key)) <= u64_value(get(&pair[1], key))));
    sequential("frames") && sequential("rendered_frames") && sequential("interaction_events")
        && ordered_times("frames", "at_ms") && ordered_times("rendered_frames", "at_ms") && ordered_times("process_samples", "at_ms")
        && ordered_times("interaction_events", "dispatched_at_ms")
}
fn process_lifecycle_valid(value: &Json) -> bool {
    let checkpoints = array(value, "filesystem_checkpoints").unwrap_or(&[]);
    if checkpoints.len() != 2 || text(&checkpoints[0], "name") != Some("before") || text(&checkpoints[1], "name") != Some("after_settlement") { return false; }
    if u64_value(get(&checkpoints[0], "at_ms")).zip(u64_value(get(&checkpoints[1], "at_ms"))).is_none_or(|(before, after)| after < before) { return false; }
    if get(&checkpoints[0], "files") != get(value, "files_before") || !array(&checkpoints[0], "effects").is_some_and(|effects| effects.is_empty())
        || get(&checkpoints[1], "files") != get(value, "files_after") || get(&checkpoints[1], "effects") != get(value, "filesystem_effects")
        || (checkpoints.iter().any(|item| get(item, "truncated") == &Bool(true)) && get(value, "truncated") != &Bool(true))
        || (text(get(value, "exit"), "reason") != Some("exited") && get(get(value, "exit"), "code") != &Null)
    { return false; }
    true
}
fn event_journal_valid(value: &Json) -> bool {
    let journal = array(value, "event_journal").unwrap_or(&[]);
    if journal.is_empty() { return true; }
    let sizes = [("frames", array(value, "frames").map_or(0, <[Json]>::len)), ("rendered_frames", array(value, "rendered_frames").map_or(0, <[Json]>::len)), ("interaction_events", array(value, "interaction_events").map_or(0, <[Json]>::len)), ("lifecycle", 2usize), ("process_samples", array(value, "process_samples").map_or(0, <[Json]>::len)), ("filesystem_checkpoints", array(value, "filesystem_checkpoints").map_or(0, <[Json]>::len))];
    let mut references = BTreeSet::new();
    for (position, item) in journal.iter().enumerate() {
        if u64_value(get(item, "capture_order")) != Some(position as u64) { return false; }
        let collection = text(item, "collection").unwrap_or(""); let index = u64_value(get(item, "index")).unwrap_or(u64::MAX);
        if !sizes.iter().any(|(name, size)| *name == collection && index < *size as u64) || !references.insert(format!("{collection}:{index}")) { return false; }
    }
    journal.len() == sizes.iter().map(|(_, size)| *size).sum::<usize>()
}
fn capture_truncation_consistent(value: &Json) -> bool {
    let details = get(value, "truncation_details"); let raw = get(details, "raw_terminal"); let rendered = get(details, "rendered_terminal");
    let process = get(details, "process");
    if u64_value(get(raw, "retained_frames")) != Some(array(value, "frames").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(rendered, "retained_frames")) != Some(array(value, "rendered_frames").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(process, "retained_samples")) != Some(array(value, "process_samples").map_or(0, <[Json]>::len) as u64)
        || u64_value(get(process, "retained_samples")).is_some_and(|count| count > u64_value(get(process, "sample_limit")).unwrap_or(0))
        || (get(process, "sampling_partial") == &Bool(true)) != (get(process, "sample_limit_reached") == &Bool(true) || u64_value(get(process, "sampling_failures")).unwrap_or(0) > 0)
        || (u64_value(get(process, "sampling_failures")).unwrap_or(0) == 0) != (get(process, "first_sampling_failure") == &Null)
    { return false; }
    let omitted = |item: &Json| u64_value(get(item, "observed_frames")).unwrap_or(0) > u64_value(get(item, "retained_frames")).unwrap_or(0);
    let filesystem_truncated = |item: &Json| get(item, "enumeration_truncated") == &Bool(true) || array(item, "enumeration_omissions").is_some_and(|items| !items.is_empty()) || array(item, "hash_omissions").is_some_and(|items| !items.is_empty());
    let expected = omitted(raw) || omitted(rendered) || u64_value(get(rendered, "unknown_size_frames")).unwrap_or(0) > 0
        || u64_value(get(get(details, "normalized_terminal"), "omitted_frames")).unwrap_or(0) > 0
        || filesystem_truncated(get(details, "filesystem_before")) || filesystem_truncated(get(details, "filesystem_after"))
        || get(process, "sampling_partial") == &Bool(true);
    get(value, "truncated") == &Bool(expected)
}

fn process_exit_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["code", "signal", "reason"], &["finalization"])
        && nullable_integer(get(value, "code")) && nullable_integer(get(value, "signal")) && enum_text(value, "reason", &["exited", "timeout", "idle_timeout"])
        && (!has(value, "finalization") || process_finalization_valid(get(value, "finalization")))
}
fn process_finalization_valid(value: &Json) -> bool {
    keys_are(value, &["requested_ms", "elapsed_ms", "exit_code", "signals"]) && integer_positive(get(value, "requested_ms")) && nullable_nonnegative_integer(get(value, "elapsed_ms")) && nullable_nonnegative_integer(get(value, "exit_code"))
        && array(value, "signals").is_some_and(|items| !items.is_empty() && items.iter().all(|item| keys_are_with_optional(item, &["signal", "sent_at_ms", "delivery"], &["reason"]) && enum_text(item, "signal", &["SIGTERM", "SIGKILL"]) && nonnegative_integer(get(item, "sent_at_ms")) && enum_text(item, "delivery", &["signaled", "gone", "identity-changed", "unverified"]) && (!has(item, "reason") || (has_text(item, "reason") && text(item, "delivery") == Some("unverified")))))
}
fn process_settlement_valid(value: &Json) -> bool {
    match text(value, "state") {
        Some("quiesced") => keys_are(value, &["state", "elapsed_ms", "cleanup_outcome"]) && nonnegative_integer(get(value, "elapsed_ms")) && enum_text(value, "cleanup_outcome", &["not_required", "cleaned", "failed"]),
        Some("alive_at_deadline" | "unverifiable") => keys_are(value, &["state", "elapsed_ms", "cleanup_outcome"]) && nonnegative_integer(get(value, "elapsed_ms")) && enum_text(value, "cleanup_outcome", &["cleaned", "failed"]),
        _ => false,
    }
}
fn process_sample_valid(value: &Json) -> bool {
    keys_are(value, &["at_ms", "pid", "parent_pid", "command", "process_group_id", "session_id"]) && nonnegative_integer(get(value, "at_ms")) && integer_positive(get(value, "pid")) && nonnegative_integer(get(value, "parent_pid")) && matches!(get(value, "command"), Str(_)) && nullable_positive_integer(get(value, "process_group_id")) && nullable_nonnegative_integer(get(value, "session_id"))
}
fn process_root_valid(value: &Json) -> bool {
    match text(value, "state") {
        Some("observed") => keys_are(value, &["state", "pid", "start_time"]) && integer_positive(get(value, "pid")) && has_text(value, "start_time"),
        Some("withheld-by-caller") => keys_are(value, &["state"]),
        Some("unknown") => keys_are(value, &["state", "reason"]) && has_text(value, "reason"),
        _ => false,
    }
}
fn interaction_event_valid(value: &Json) -> bool {
    if !keys_are_with_optional(value, &["sequence", "scheduled_at_ms", "dispatched_at_ms", "type", "data", "outcome"], &["sensitive", "input_bytes"])
        || !nonnegative_integer(get(value, "sequence")) || !nonnegative_integer(get(value, "scheduled_at_ms")) || !nonnegative_integer(get(value, "dispatched_at_ms"))
        || !enum_text(value, "type", &["input", "resize", "signal"]) || !matches!(get(value, "data"), Str(_)) || !enum_text(value, "outcome", &["dispatched", "target_exited", "failed"])
    { return false; }
    if has(value, "sensitive") != has(value, "input_bytes") { return false; }
    !has(value, "sensitive") || (get(value, "sensitive") == &Bool(true) && text(value, "type") == Some("input") && get(value, "data") == &s("") && nonnegative_integer(get(value, "input_bytes")))
}
fn file_state_valid(value: &Json) -> bool {
    let base = has_text(value, "path") && nonnegative_integer(get(value, "mode")) && nonnegative_integer(get(value, "size"));
    match text(value, "type") {
        Some("file") => base && nullable_digest(get(value, "sha256")) && get(value, "symlink_target") == &Null,
        Some("symlink") => base && get(value, "sha256") == &Null && nullable_text(get(value, "symlink_target")) && text(value, "symlink_target_hex").is_some_and(|hex| !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
        Some("directory" | "other") => base && get(value, "sha256") == &Null && get(value, "symlink_target") == &Null,
        _ => false,
    }
}
fn file_effect_valid(value: &Json) -> bool {
    let common = has_text(value, "path");
    match text(value, "status") {
        Some("created") => common && get(value, "before") == &Null && file_state_valid(get(value, "after")),
        Some("deleted") => common && file_state_valid(get(value, "before")) && get(value, "after") == &Null,
        Some("modified" | "unchanged") => common && file_state_valid(get(value, "before")) && file_state_valid(get(value, "after")),
        Some("unknown") => common && nullable_file_state(get(value, "before")) && nullable_file_state(get(value, "after")) && has_text(value, "reason"),
        _ => false,
    }
}
fn nullable_file_state(value: &Json) -> bool { value == &Null || file_state_valid(value) }
fn utc_datetime(value: &str) -> bool { value.len() >= 20 && value.ends_with('Z') && value.as_bytes().get(4) == Some(&b'-') && value.as_bytes().get(7) == Some(&b'-') && value.as_bytes().get(10) == Some(&b'T') }
fn frame_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["sequence", "at_ms", "data"], &["raw_data"]) && nonnegative_integer(get(value, "sequence")) && nonnegative_integer(get(value, "at_ms")) && matches!(get(value, "data"), Str(_)) && (!has(value, "raw_data") || matches!(get(value, "raw_data"), Str(_)))
}
fn rendered_frame_valid(value: &Json) -> bool {
    keys_are(value, &["sequence", "at_ms", "columns", "rows", "cursor_x", "cursor_y", "active_buffer", "lines", "serialized_state"]) && nonnegative_integer(get(value, "sequence")) && nonnegative_integer(get(value, "at_ms")) && integer_positive(get(value, "columns")) && integer_positive(get(value, "rows")) && nonnegative_integer(get(value, "cursor_x")) && nonnegative_integer(get(value, "cursor_y")) && enum_text(value, "active_buffer", &["normal", "alternate"]) && string_array(get(value, "lines"), true) && matches!(get(value, "serialized_state"), Str(_))
}
fn process_cleanup_valid(value: &Json) -> bool {
    keys_are_with_optional(value, &["owned_process_group", "temporary_root"], &["unverified_processes"]) && text(value, "owned_process_group") == Some("verified") && text(value, "temporary_root") == Some("removed") && (!has(value, "unverified_processes") || array(value, "unverified_processes").is_some_and(|items| items.iter().all(|item| keys_are(item, &["pid", "reason"]) && integer_positive(get(item, "pid")) && matches!(get(item, "reason"), Str(_)))))
}

fn coverage_valid(value: &Json) -> bool {
    let status = text(value, "status").unwrap_or("");
    if !enum_text(value, "status", &["complete", "partial", "unknown", "unavailable"]) || !matches!(get(value, "truncated"), Bool(_)) || !nullable_nonnegative_integer(get(value, "omitted_count")) || !array(value, "limits").is_some_and(|items| items.iter().all(|item| keys_are(item, &["name", "value", "unit"]) && has_text(item, "name") && nonnegative_integer(get(item, "value")) && enum_text(item, "unit", &["items", "bytes", "milliseconds", "depth", "characters", "instructions", "other"]))) { return false; }
    match (status, get(value, "truncated"), get(value, "omitted_count")) {
        ("complete", Bool(false), Num(n)) if n == "0" => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        ("partial", Bool(false), _) => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        ("partial", Bool(true), Null) => !array(value, "limits").unwrap_or(&[]).is_empty(),
        ("partial", Bool(true), n) => integer_positive(n) && !array(value, "limits").unwrap_or(&[]).is_empty(),
        ("unknown" | "unavailable", Bool(false), Null) => keys_are(value, &["status", "truncated", "omitted_count", "limits"]),
        _ => false,
    }
}

fn commitment_matches(value: &Json, field: &str, prefix: &str, material: &Json) -> bool {
    digest_json(material).is_ok_and(|digest| text(value, field) == Some(format!("{prefix}_{digest}").as_str()))
}
fn commitment_matches_without(value: &Json, field: &str, prefix: &str) -> bool {
    let mut material = match value { Obj(fields) => fields.clone(), _ => return false };
    material.remove(field);
    commitment_matches(value, field, prefix, &Obj(material))
}
fn digest_field(value: &Json, field: &str) -> bool { text(value, field).is_some_and(is_digest) }
fn prefixed_field(value: &Json, field: &str, prefix: &str) -> bool { text(value, field).is_some_and(|item| is_prefixed_digest(item, prefix)) }
fn nullable_digest(value: &Json) -> bool { value == &Null || value.text().ok().is_some_and(is_digest) }
fn nullable_prefixed(value: &Json, prefix: &str) -> bool { value == &Null || value.text().ok().is_some_and(|id| is_prefixed_digest(id, prefix)) }
fn nullable_id_in_set(value: &Json, ids: &BTreeSet<String>) -> bool { value == &Null || value.text().ok().is_some_and(|id| ids.contains(id)) }
fn prefixed_array(value: &Json, field: &str, prefix: &str, allow_empty: bool) -> bool { array(value, field).is_some_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().ok().is_some_and(|id| is_prefixed_digest(id, prefix)))) }
fn enum_array(value: &Json, field: &str, accepted: &[&str], allow_empty: bool) -> bool { array(value, field).is_some_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().ok().is_some_and(|text| accepted.contains(&text)))) }
fn string_array(value: &Json, allow_empty: bool) -> bool { value.array().is_ok_and(|items| (allow_empty || !items.is_empty()) && items.iter().all(|item| item.text().is_ok_and(|text| !text.is_empty()))) }
fn sorted_unique(values: &[String]) -> bool { values.windows(2).all(|pair| pair[0] < pair[1]) }
fn sorted_unique_json_texts(values: &[Json]) -> bool { let Some(strings)=values.iter().map(|value|value.text().ok().map(str::to_owned)).collect::<Option<Vec<_>>>() else{return false;};sorted_unique(&strings) }
fn sorted_unique_text_array(value:&Json)->bool{value.array().is_ok_and(|items|sorted_unique_json_texts(items))}
fn sorted_unique_canonical(values:&[Json])->bool{values.windows(2).all(|pair|super::canonical_json(&pair[0])<super::canonical_json(&pair[1]))}
fn properties_valid(value: &Json) -> bool { matches!(value, Obj(fields) if fields.keys().all(|key| !key.is_empty())) }
fn has_text(value: &Json, field: &str) -> bool { text(value, field).is_some_and(|item| !item.is_empty()) }
fn nullable_text(value: &Json) -> bool { value == &Null || matches!(value, Str(_)) }
fn nullable_nonempty(value: &Json) -> bool { value == &Null || value.text().ok().is_some_and(|item| !item.is_empty()) }
fn enum_text(value: &Json, field: &str, accepted: &[&str]) -> bool { text(value, field).is_some_and(|item| accepted.contains(&item)) }
fn safe_relative(value: Option<&str>) -> bool { value.is_some_and(|path| !path.is_empty() && !path.starts_with('/') && path.split('/').all(|part| !matches!(part, "" | "." | ".."))) }
fn integer(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<i64>().is_ok()) }
fn nonnegative_integer(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<u64>().is_ok()) }
fn integer_positive(value: &Json) -> bool { matches!(value, Num(raw) if raw.parse::<u64>().is_ok_and(|number| number > 0)) }
fn nullable_integer(value: &Json) -> bool { value == &Null || integer(value) }
fn nullable_nonnegative_integer(value: &Json) -> bool { value == &Null || nonnegative_integer(value) }
fn nullable_positive_integer(value: &Json) -> bool { value == &Null || integer_positive(value) }
fn number(value: &Json) -> u64 { u64_value(value).unwrap_or(0) }
fn point_valid(value: &Json) -> bool { keys_are(value, &["line", "column"]) && integer_positive(get(value, "line")) && nonnegative_integer(get(value, "column")) }
fn point_before_equal(left: &Json, right: &Json) -> bool { number(get(right, "line")) > number(get(left, "line")) || (number(get(right, "line")) == number(get(left, "line")) && number(get(right, "column")) >= number(get(left, "column"))) }
fn source_range_valid_or_null(value: &Json, field: &str) -> bool { let range = get(value, field); range == &Null || (keys_are(range, &["start", "end"]) && point_valid(get(range, "start")) && point_valid(get(range, "end")) && point_before_equal(get(range, "start"), get(range, "end"))) }
