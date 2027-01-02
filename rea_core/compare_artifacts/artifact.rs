use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Inventory {
    pub(crate) manifest: Json,
    pub(crate) nodes: BTreeMap<String, Json>,
    occurrences: Vec<Json>,
    by_path: BTreeMap<String, Vec<Json>>,
    edges: Vec<Json>,
    pub(crate) coverage: Json,
    pub(crate) limitations: Vec<String>,
    pub(crate) integrity_contradictions: Vec<Json>,
    evidence: Vec<ev::Record>,
    pub(crate) complete: bool,
}

pub fn call(args: &Json) -> Result<Json> {
    let left_record = ev::resolve(args.get("left")?)?;
    let right_record = ev::resolve(args.get("right")?)?;
    let left = inventory(&left_record, "left")?;
    let right = inventory(&right_record, "right")?;
    let result = compare(&left, &right);
    // Citations name the selected owners only. Nested inventory pages stay inside
    // those owners and are not a second source, matching ArtifactComparisonEvidence.
    let parameters = obj(vec![
        ("left_evidence_ids", Arr(vec![s(&left_record.id)])),
        ("right_evidence_ids", Arr(vec![s(&right_record.id)])),
    ]);
    let links = vec![left_record.id.clone(), right_record.id.clone()];
    let limitations = ev::get(&result, "limitations").array()?.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect::<Vec<_>>();
    let evidence = ev::make_evidence("rea.artifact-comparison", "compare_artifacts", "rea-artifact-comparison", "REA artifact comparison", "1", parameters, result.clone(), limitations, links);
    let status = ev::text(&result, "status").unwrap_or("unknown");
    let mut source_ids = Vec::new();
    for id in [left_record.id.clone(), right_record.id.clone()] {
        if !source_ids.contains(&id) { source_ids.push(id); }
    }
    let contradicting = ev::array(&result, "integrity_mismatch_evidence_ids").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect::<Vec<_>>();
    let contradictions = if !contradicting.is_empty() { contradicting } else if status == "changed" && left_record.id != right_record.id { vec![right_record.id.clone()] } else { Vec::new() };
    let unknown = (status != "unchanged").then(|| {
        let supporting = source_ids.iter().filter(|id| !contradictions.contains(id)).cloned().collect();
        let question = format!("Artifact comparison is {status} (comparison {})", ev::text(&evidence, "evidence_id").unwrap_or(""));
        ev::unknown_question(question, "artifact-comparison", supporting, contradictions, if matches!(status, "unknown" | "truncated") { "high" } else { "medium" }, "inspect_artifact", "Inspect both artifacts and compare their complete graphs.")
    });
    let sources = left.evidence.iter().chain(right.evidence.iter()).map(|record| record.value.clone()).collect();
    ev::execution_output(evidence, sources, unknown)
}

pub(crate) fn inventory(record: &ev::Record, side: &str) -> Result<Inventory> {
    if !matches!(record.operation.as_str(), "inventory_artifact" | "inspect_artifact") {
        return Err(format!("{side} Evidence must contain an inventory_artifact or inspect_artifact result"));
    }
    let mut pages = Vec::<(Json, ev::Record)>::new();
    if record.operation == "inspect_artifact" {
        let substeps = ev::array(&record.result, "substeps").ok_or_else(|| format!("{side} artifact inspection has no inventory substeps"))?;
        for step in substeps {
            let nested = step.get("evidence").map_err(|_| format!("{side} artifact inspection substep has no Evidence"))?;
            let nested_record = ev::authenticate(nested)?;
            if nested_record.operation != "inventory_artifact" { continue; }
            pages.push((nested_record.result.clone(), nested_record));
        }
        if pages.is_empty() { return Err(format!("{side} artifact inspection contains no inventory_artifact Evidence")); }
    } else {
        pages.push((record.result.clone(), record.clone()));
    }
    let source_records = vec![record.clone()];
    let first = &pages[0].0;
    let integrity_contradictions = ev::array(first, "integrity_contradictions").unwrap_or(&[]).to_vec();
    let manifest = first.get("manifest")?.clone();
    validate_inventory(&record.value, first, side)?;
    let root_id = ev::text(&manifest, "root_artifact_id").ok_or("Artifact manifest root_artifact_id is missing")?;
    let root_sha = ev::text(&manifest, "root_sha256").ok_or("Artifact manifest root_sha256 is missing")?;
    let root_format = ev::text(&manifest, "root_format").ok_or("Artifact manifest root_format is missing")?;
    let subject_identity = ev::get(ev::get(&record.value, "subject"), "identity");
    if ev::text(subject_identity, "kind") != Some("file") || ev::text(subject_identity, "sha256") != Some(root_sha) || ev::text(subject_identity, "format") != Some(root_format) {
        return Err(format!("{side} artifact Evidence subject does not match its inventory root"));
    }
    if root_id != format!("art_{}", ev::digest_json(&obj(vec![("sha256", s(root_sha))]))) { return Err("Artifact root identity does not match its manifest digest".into()); }
    let mut nodes = BTreeMap::new();
    let mut occurrences = Vec::new();
    let mut edges = Vec::new();
    let mut limitations = Vec::new();
    let coverage = ev::get(first, "coverage").clone();
    for (page, _) in &pages {
        if ev::get(page, "manifest") != &manifest || ev::get(page, "coverage") != &coverage {
            return Err(format!("{side} artifact inventory pages disagree on manifest or coverage"));
        }
        for node in ev::array(page, "nodes").ok_or("Artifact inventory nodes must be an array")? {
            let id = ev::text(node, "artifact_id").ok_or("Artifact node has no artifact_id")?.to_owned();
            if nodes.insert(id.clone(), node.clone()).is_some() { return Err(format!("{side} artifact inventory repeats node {id}")); }
        }
        occurrences.extend(ev::array(page, "occurrences").ok_or("Artifact inventory occurrences must be an array")?.iter().cloned());
        edges.extend(ev::array(page, "edges").ok_or("Artifact inventory edges must be an array")?.iter().cloned());
        limitations.extend(ev::array(page, "limitations").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)));
    }
    let mut by_path = BTreeMap::<String, Vec<Json>>::new();
    for occurrence in &occurrences {
        let path = ev::text(occurrence, "logical_path").ok_or("Artifact occurrence has no logical_path")?.to_owned();
        by_path.entry(path).or_default().push(occurrence.clone());
    }
    let manifest_occurrences = ev::u64_value(ev::get(&manifest, "occurrence_count")).unwrap_or(0) as usize;
    let manifest_nodes = ev::u64_value(ev::get(&manifest, "node_count")).unwrap_or(0) as usize;
    let manifest_edges = ev::u64_value(ev::get(&manifest, "edge_count")).unwrap_or(0) as usize;
    // orderedInventory sets complete from the member counts alone. Coverage status
    // still decides whether a path is fully covered, and a non-complete status
    // stays unknown rather than truncated.
    let complete = occurrences.len() == manifest_occurrences && nodes.len() == manifest_nodes && edges.len() == manifest_edges;
    Ok(Inventory { manifest, nodes, occurrences, by_path, edges, coverage, limitations: ev::unique_strings(limitations), integrity_contradictions, evidence: source_records, complete })
}

fn validate_inventory(evidence: &Json, value: &Json, side: &str) -> Result<()> {
    for key in ["manifest", "nodes", "occurrences", "edges", "integrity_contradictions", "coverage", "limitations"] {
        if !ev::has(value, key) { return Err(format!("{side} artifact inventory is missing {key}")); }
    }
    let manifest = value.get("manifest")?;
    let nodes = value.get("nodes")?.array()?;
    let occurrences = value.get("occurrences")?.array()?;
    let edges = value.get("edges")?.array()?;
    let contradictions = value.get("integrity_contradictions")?.array()?;
    if ev::u64_value(ev::get(manifest, "node_count")) != Some(nodes.len() as u64) || ev::u64_value(ev::get(manifest, "occurrence_count")) != Some(occurrences.len() as u64) || ev::u64_value(ev::get(manifest, "edge_count")) != Some(edges.len() as u64) {
        return Err(format!("{side} artifact inventory counts do not match its manifest"));
    }
    let graph = obj(vec![("nodes", Arr(nodes.clone())), ("occurrences", Arr(occurrences.clone())), ("edges", Arr(edges.clone())), ("integrity_contradictions", Arr(contradictions.clone()))]);
    if ev::text(manifest, "graph_sha256") != Some(ev::digest_json(&graph).as_str()) { return Err(format!("{side} artifact graph digest does not match its graph")); }
    let root = ev::text(manifest, "root_artifact_id").unwrap_or("");
    let graph_sha = ev::text(manifest, "graph_sha256").unwrap_or("");
    let expected_manifest = format!("agm_{}", ev::digest_json(&obj(vec![("root_artifact_id", s(root)), ("graph_sha256", s(graph_sha))])));
    if ev::text(manifest, "manifest_id") != Some(expected_manifest.as_str()) { return Err(format!("{side} artifact manifest ID does not match its commitment")); }
    if !ev::array(value, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) { return Err(format!("{side} artifact inventory limitations must be strings")); }
    let mut node_ids = BTreeSet::new();
    for node in nodes {
        let id = ev::text(node, "artifact_id").ok_or("Artifact node has no identity")?;
        if !node_ids.insert(id.to_owned()) { return Err(format!("{side} artifact inventory repeats node {id}")); }
        let mut identity = vec![("sha256", ev::get(node, "sha256").clone())];
        if ev::text(node, "content_state") == Some("virtual") { identity.push(("content_state", s("virtual"))); }
        if id != format!("art_{}", ev::digest_json(&obj(identity))) { return Err(format!("{side} artifact node identity does not match its content digest")); }
    }
    let mut occurrence_ids = BTreeSet::new();
    for occurrence in occurrences {
        let id = ev::text(occurrence, "occurrence_id").ok_or("Artifact occurrence has no identity")?;
        if !occurrence_ids.insert(id.to_owned()) { return Err(format!("{side} artifact inventory repeats occurrence {id}")); }
        if let Some(artifact_id) = ev::text(occurrence, "artifact_id") { if !node_ids.contains(artifact_id) { return Err(format!("{side} artifact occurrence references missing node {artifact_id}")); } }
        let logical_path = ev::text(occurrence, "logical_path").unwrap_or("");
        let mut identity = if logical_path == "." { vec![("root", ev::get(manifest, "root_artifact_id").clone())] } else { vec![("root_artifact_id", ev::get(manifest, "root_artifact_id").clone()), ("logical_path", s(logical_path)), ("entry_kind", ev::get(occurrence, "entry_kind").clone())] };
        if ev::has(occurrence, "duplicate_ordinal") { identity.push(("duplicate_ordinal", ev::get(occurrence, "duplicate_ordinal").clone())); }
        if id != format!("occ_{}", ev::digest_json(&obj(identity))) { return Err(format!("{side} artifact occurrence identity does not match its location")); }
    }
    let identity = ev::get(ev::get(evidence, "subject"), "identity");
    if ev::text(identity, "sha256") != ev::text(manifest, "root_sha256") { return Err(format!("{side} artifact subject does not match root digest")); }
    Ok(())
}

fn compare(left: &Inventory, right: &Inventory) -> Json {
    let scope_left = ev::text(&left.coverage, "scope").unwrap_or("");
    let scope_right = ev::text(&right.coverage, "scope").unwrap_or("");
    let same_scope = scope_left == scope_right;
    let root_coverage = same_scope && left.complete && right.complete && scope_left == "root" && ev::text(&left.coverage, "status") == Some("complete") && ev::text(&right.coverage, "status") == Some("complete");
    let entry_coverage = same_scope && left.complete && right.complete && scope_left == "container-entries" && ev::text(&left.coverage, "status") == Some("complete") && ev::text(&right.coverage, "status") == Some("complete");
    let fully_covered = (root_coverage && ev::u64_value(ev::get(&left.manifest, "occurrence_count")) == Some(1) && ev::u64_value(ev::get(&right.manifest, "occurrence_count")) == Some(1)) || entry_coverage;
    let links: Vec<String> = left.evidence.iter().chain(right.evidence.iter()).map(|record| record.id.clone()).collect();
    let mut paths = BTreeSet::new(); paths.extend(left.by_path.keys().cloned()); paths.extend(right.by_path.keys().cloned());
    let left_relations = relations_by_path(left);
    let right_relations = relations_by_path(right);
    let mut changes = Vec::new();
    let mut ambiguous = false;
    for path in paths {
        let l = left.by_path.get(&path).map(Vec::as_slice).unwrap_or(&[]);
        let r = right.by_path.get(&path).map(Vec::as_slice).unwrap_or(&[]);
        if l.len() > 1 || r.len() > 1 {
            ambiguous = true;
            let bad = l.iter().chain(r).any(|occ| ev::text(occ, "hash_status") == Some("mismatched"));
            changes.push(change(if bad { "contradiction" } else { "unknown" }, &path, if bad { vec!["availability", "integrity"] } else { vec!["availability"] }, None, None, &links));
            continue;
        }
        let lo = l.first(); let ro = r.first();
        if lo.is_none() || ro.is_none() {
            let covered = if path == "." { root_coverage } else { entry_coverage };
            let class = if covered { if lo.is_none() { "added" } else { "removed" } } else { "unknown" };
            let dimension = if covered { "content" } else { "availability" };
            changes.push(change(class, &path, vec![dimension], lo, ro, &links));
            continue;
        }
        let lo = lo.unwrap(); let ro = ro.unwrap();
        if ev::text(lo, "hash_status") == Some("mismatched") || ev::text(ro, "hash_status") == Some("mismatched") {
            changes.push(change("contradiction", &path, vec!["integrity"], Some(lo), Some(ro), &links));
            continue;
        }
        let lnode = ev::text(lo, "artifact_id").and_then(|id| left.nodes.get(id));
        let rnode = ev::text(ro, "artifact_id").and_then(|id| right.nodes.get(id));
        let mut dims = Vec::new();
        let mut unknown = false;
        let mut metadata_changed = false;
        if ev::text(lo, "artifact_kind") != ev::text(ro, "artifact_kind") {
            if ev::text(lo, "artifact_kind") == Some("unknown") || ev::text(ro, "artifact_kind") == Some("unknown") { unknown = true; } else { dims.push("kind"); }
        }
        if ev::text(lo, "artifact_format") != ev::text(ro, "artifact_format") {
            if ev::text(lo, "artifact_format").is_none() || ev::text(ro, "artifact_format").is_none() || ev::text(lo, "artifact_format").is_some_and(|v| v == "unknown") || ev::text(ro, "artifact_format").is_some_and(|v| v == "unknown") { unknown = true; } else { dims.push("format"); }
        }
        if ev::get(lo, "executable") != ev::get(ro, "executable") { dims.push("executable"); }
        if ev::get(lo, "entry_kind") != ev::get(ro, "entry_kind") { metadata_changed = true; }
        if ev::get(lo, "encrypted") != ev::get(ro, "encrypted") { metadata_changed = true; }
        for key in ["format_metadata", "unpacked", "declared_integrity"] {
            if ev::get(lo, key) != ev::get(ro, key) { metadata_changed = true; }
        }
        let relation_state = match (left_relations.get(&path), right_relations.get(&path)) {
            (Some(a), Some(b)) if a == b => "unchanged",
            (Some(_), Some(_)) => "changed",
            (None, None) if left.complete && right.complete => "unchanged",
            (None, Some(_)) | (Some(_), None) if left.complete && right.complete => "changed",
            _ => "unknown",
        };
        if relation_state == "changed" { dims.push("relations"); }
        if ev::text(lo, "hash_status") != Some("verified") || ev::text(ro, "hash_status") != Some("verified") || lnode.is_none() || rnode.is_none() { unknown = true; }
        if let (Some(lnode), Some(rnode)) = (lnode, rnode) {
            if ev::text(lnode, "sha256") != ev::text(rnode, "sha256") { dims.push("content"); }
            if ev::u64_value(ev::get(lnode, "size")) != ev::u64_value(ev::get(rnode, "size")) { dims.push("size"); }
            for key in ["format", "media_type", "architecture", "content_state"] {
                if ev::get(lnode, key) != ev::get(rnode, key) {
                    if ev::get(lnode, key) == &Null || ev::get(rnode, key) == &Null || ev::text(lnode, key) == Some("unknown") || ev::text(rnode, key) == Some("unknown") { unknown = true; }
                    else if key != "format" || !dims.contains(&"format") { metadata_changed = true; }
                }
            }
        }
        if metadata_changed { dims.push("metadata"); }
        if relation_state == "unknown" { unknown = true; }
        if unknown { dims.push("availability"); }
        dims.sort_by_key(|dimension| ["content", "kind", "format", "size", "executable", "relations", "metadata", "availability", "integrity"].iter().position(|candidate| candidate == dimension).unwrap_or(99));
        dims.dedup();
        if dims.is_empty() { continue; }
        let class = if unknown && dims.iter().all(|dimension| *dimension == "availability") { "unknown" } else if unknown { "changed" } else { "changed" };
        changes.push(change(class, &path, dims, Some(lo), Some(ro), &links));
    }
    if ev::text(&left.manifest, "root_sha256") != ev::text(&right.manifest, "root_sha256") && !changes.iter().any(|row| ev::text(row, "logical_path") == Some(".") && ev::array(row, "dimensions").unwrap_or(&[]).iter().any(|item| item.text().ok() == Some("content"))) {
        let l = left.by_path.get(".").and_then(|rows| rows.first()); let r = right.by_path.get(".").and_then(|rows| rows.first());
        changes.push(change("changed", ".", vec!["content"], l, r, &links));
    }
    changes.sort_by(|a, b| ev::text(a, "logical_path").unwrap_or("").cmp(ev::text(b, "logical_path").unwrap_or("")));
    let counts = ["unchanged", "added", "removed", "changed", "unknown", "contradiction"].iter().map(|name| (*name, changes.iter().filter(|row| ev::text(row, "classification") == Some(name)).count())).collect::<BTreeMap<_, _>>();
    let unchanged = if fully_covered { left.occurrences.iter().filter(|occ| !changes.iter().any(|row| ev::text(row, "logical_path") == ev::text(occ, "logical_path") && ev::text(row, "classification") != Some("added"))).count() } else { 0 };
    let known_delta = counts["added"] + counts["removed"] + counts["changed"] + counts["contradiction"];
    let unknown_count = if fully_covered { counts["unknown"] } else { counts["unknown"].max(ev::u64_value(ev::get(&left.manifest, "occurrence_count")).unwrap_or(0).max(ev::u64_value(ev::get(&right.manifest, "occurrence_count")).unwrap_or(0)) as usize - known_delta) };
    let left_complete = left.complete; let right_complete = right.complete;
    let status = if !left_complete || !right_complete { "truncated" } else if counts["contradiction"] > 0 { "contradiction" } else if !fully_covered || counts["unknown"] > 0 { "unknown" } else if changes.is_empty() { "unchanged" } else { "changed" };
    let mut limitations = Vec::new();
    limitations.extend(left.limitations.iter().map(|item| format!("Left: {item}")));
    limitations.extend(right.limitations.iter().map(|item| format!("Right: {item}")));
    if !left_complete { limitations.push("Left artifact inventory is incomplete.".into()); }
    if !right_complete { limitations.push("Right artifact inventory is incomplete.".into()); }
    if !same_scope { limitations.push("Artifact inventory scopes differ.".into()); }
    if same_scope && scope_left == "root" && (left.occurrences.len() > 1 || right.occurrences.len() > 1) { limitations.push("Container entry coverage is unavailable for child paths.".into()); }
    if ev::text(&left.coverage, "status") != Some("complete") { limitations.push("Left artifact inventory traversal coverage is unknown.".into()); }
    if ev::text(&right.coverage, "status") != Some("complete") { limitations.push("Right artifact inventory traversal coverage is unknown.".into()); }
    if ambiguous { limitations.push("Duplicate logical paths cannot be paired across inventories; comparisons for those paths are unknown.".into()); }
    let left_mismatch = left.occurrences.iter().any(|occ| ev::text(occ, "hash_status") == Some("mismatched"));
    let right_mismatch = right.occurrences.iter().any(|occ| ev::text(occ, "hash_status") == Some("mismatched"));
    let mismatched = if left_mismatch && right_mismatch {
        let mut combined = left.evidence.clone();
        combined.extend(right.evidence.iter().cloned());
        ev::ids_unique(&combined)
    } else if left_mismatch {
        ev::ids_unique(&left.evidence)
    } else if right_mismatch {
        ev::ids_unique(&right.evidence)
    } else {
        Vec::new()
    };
    obj(vec![
        ("status", s(status)), ("left_manifest_id", ev::get(&left.manifest, "manifest_id").clone()), ("right_manifest_id", ev::get(&right.manifest, "manifest_id").clone()),
        ("summary", obj(vec![("unchanged", Num(unchanged.to_string())), ("added", Num(counts["added"].to_string())), ("removed", Num(counts["removed"].to_string())), ("changed", Num(counts["changed"].to_string())), ("unknown", Num(unknown_count.to_string())), ("contradiction", Num(counts["contradiction"].to_string()))])),
        ("changes", Arr(changes)),
        ("integrity_mismatch_evidence_ids", Arr(mismatched.into_iter().map(|id| s(&id)).collect())),
        ("limitations", Arr(ev::unique_strings(limitations).into_iter().map(|item| s(&item)).collect())),
    ])
}

fn change(classification: &str, path: &str, dimensions: Vec<&str>, left: Option<&Json>, right: Option<&Json>, links: &[String]) -> Json {
    obj(vec![
        ("classification", s(classification)), ("logical_path", s(path)), ("dimensions", Arr(dimensions.into_iter().map(s).collect())),
        ("left_occurrence_id", left.map(|value| ev::get(value, "occurrence_id").clone()).unwrap_or(Null)),
        ("right_occurrence_id", right.map(|value| ev::get(value, "occurrence_id").clone()).unwrap_or(Null)),
        ("left_artifact_id", left.map(|value| ev::get(value, "artifact_id").clone()).unwrap_or(Null)),
        ("right_artifact_id", right.map(|value| ev::get(value, "artifact_id").clone()).unwrap_or(Null)),
        ("evidence_links", Arr(links.iter().map(|id| s(id)).collect())),
    ])
}

fn relations_by_path(inventory: &Inventory) -> BTreeMap<String, Vec<Json>> {
    if inventory.edges.len() != ev::u64_value(ev::get(&inventory.manifest, "edge_count")).unwrap_or(0) as usize { return BTreeMap::new(); }
    let occurrences = inventory.occurrences.iter().filter_map(|item| Some((ev::text(item, "occurrence_id")?, item))).collect::<BTreeMap<_, _>>();
    let mut output = BTreeMap::<String, Vec<Json>>::new();
    for edge in &inventory.edges {
        let Some(occurrence) = ev::text(edge, "occurrence_id").and_then(|id| occurrences.get(id)) else { continue };
        let Some(artifact) = ev::text(occurrence, "artifact_id") else { continue };
        let path = ev::text(occurrence, "logical_path").unwrap_or("").to_owned();
        let parent = ev::text(occurrence, "parent_occurrence_id").and_then(|id| occurrences.get(id));
        let projection = obj(vec![
            ("parent_logical_path", parent.map(|value| ev::get(value, "logical_path").clone()).unwrap_or(Null)),
            ("mapped_artifact_id", if ev::text(edge, "relation") == Some("maps-source") { ev::get(edge, "parent_artifact_id").clone() } else { Null }),
            ("child_artifact_id", s(artifact)), ("relation", ev::get(edge, "relation").clone()), ("logical_path", s(&path)), ("producer", ev::get(edge, "producer").clone()),
        ]);
        output.entry(path).or_default().push(projection);
    }
    for values in output.values_mut() { values.sort_by_key(ev::canonical_json); }
    output
}
