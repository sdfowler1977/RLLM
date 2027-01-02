use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};

const COMPARISON_STATUSES: &[&str] = &[
    "unchanged", "added", "removed", "changed", "truncated", "unknown", "contradiction",
];
const FUNCTION_DIMENSIONS: &[&str] = &[
    "identity", "pseudocode", "assembly", "comments", "calls", "references", "strings_names", "cfg", "similarity",
];
// A comparison written before the similarity dimension existed keeps its eight
// dimensions and stays valid, so both dimension sets are accepted.
const FUNCTION_DIMENSION_SETS: &[&[&str]] = &[
    &["identity", "pseudocode", "assembly", "comments", "calls", "references", "strings_names", "cfg"],
    FUNCTION_DIMENSIONS,
];

pub fn call(args: &Json) -> Result<Json> {
    let inputs = args.get("comparisons")?.array()?;
    if inputs.is_empty() { return Err("comparisons must contain at least one comparison Evidence item".into()); }
    let mut records = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, input) in inputs.iter().enumerate() {
        let record = ev::resolve(input).map_err(|error| format!("comparisons[{index}]: {error}"))?;
        if !matches!(record.operation.as_str(), "compare_process_captures" | "compare_artifacts" | "compare_functions") {
            return Err(format!("Changed-behavior analysis requires process, artifact, or function comparison Evidence at comparisons[{index}]"));
        }
        validate_comparison_identity(&record).map_err(|error| format!("comparisons[{index}]: {error}"))?;
        let links = ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array")
            .iter().map(|link| link.text().expect("authenticated Evidence links are text").to_owned()).collect::<BTreeSet<_>>();
        let source_ids = comparison_source_evidence_ids(&record.value)?;
        if source_ids.iter().any(|id| !links.contains(id)) { return Err("Comparison Evidence must cite both selected source observations".into()); }
        validate_comparison_result(&record)?;
        if !ids.insert(record.id.clone()) { return Err("Changed-behavior analysis rejects duplicate comparison Evidence".into()); }
        records.push(record);
    }
    let closure_links = validate_evidence_closure(&records)?;
    let mut findings = Vec::new();
    let (mut observed, mut candidates, mut contradictions, mut unresolved) = (0usize, 0usize, 0usize, 0usize);
    let mut runtime = Vec::new();
    let mut all_links = BTreeSet::new();
    let mut limitations = BTreeSet::new();
    for record in &records {
        let evidence_links = ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array")
            .iter().map(|value| value.text().expect("authenticated Evidence links are text").to_owned())
            .chain([record.id.clone()]).collect::<Vec<_>>();
        all_links.extend(evidence_links.iter().cloned());
        for item in ev::array(&record.value, "limitations").expect("authenticated Evidence limitations are an array") {
            limitations.insert(item.text().expect("authenticated Evidence limitation is text").to_owned());
        }
        let mut emit = |scope: &str, dimension: String, status: &str, classification: &str, links: Vec<String>, limits: Vec<String>| {
            match classification {
                "observed_change" => observed += 1,
                "derived_relationship" => candidates += 1,
                "contradiction" => contradictions += 1,
                _ => unresolved += 1,
            }
            findings.push(obj(vec![
                ("scope", s(scope)), ("dimension", s(&dimension)), ("classification", s(classification)),
                ("status", s(status)), ("source_comparison_id", s(&record.id)),
                ("evidence_links", Arr(ev::unique_strings(std::iter::once(record.id.clone()).chain(links)).into_iter().map(|id| s(&id)).collect())),
                ("limitations", Arr(ev::unique_strings(limits).into_iter().map(|value| s(&value)).collect())),
            ]));
        };
        match record.operation.as_str() {
            "compare_process_captures" => {
                let status = ev::text(&record.result, "status").expect("validated process result status");
                let unproven = status == "unchanged" && ev::text(ev::get(&record.result, "first_divergence"), "status") == Some("unknown");
                runtime.push(if unproven { "unknown".to_owned() } else { status.to_owned() });
                for (dimension, scope) in [("terminal", "runtime"), ("interaction", "runtime"), ("exit", "runtime"), ("filesystem", "resource"), ("process", "runtime")] {
                    let value = ev::text(&record.result, dimension).expect("validated process dimension status");
                    if value != "unchanged" {
                        let class = if is_change(value) { "observed_change" } else if value == "contradiction" { "contradiction" } else { "unresolved_branch" };
                        emit(scope, dimension.into(), value, class, evidence_links.clone(), string_values(ev::array(&record.result, "limitations").expect("validated process limitations")));
                    }
                }
                if unproven {
                    let divergence = ev::get(&record.result, "first_divergence");
                    let reason = ev::text(divergence, "reason").expect("validated unknown divergence reason");
                    let mut limits = string_values(ev::array(&record.result, "limitations").expect("validated process limitations"));
                    limits.push(reason.to_owned());
                    emit("runtime", "first_divergence".into(), "unknown", "unresolved_branch", evidence_links.clone(), limits);
                }
            }
            "compare_artifacts" => {
                let result = &record.result;
                let mut has_unresolved_change = false;
                for change in ev::array(result, "changes").expect("validated artifact changes") {
                    let status = ev::text(change, "classification").expect("validated artifact classification");
                    let class = if status == "contradiction" { "contradiction" } else if status == "unknown" { "unresolved_branch" } else { "derived_relationship" };
                    has_unresolved_change |= class == "unresolved_branch";
                    emit("static_candidate", format!("artifact:{}", ev::text(change, "logical_path").expect("validated artifact path")), status, class,
                        string_values(ev::array(change, "evidence_links").expect("validated change links")),
                        string_values(ev::array(result, "limitations").expect("validated artifact limitations")));
                }
                let status = ev::text(result, "status").expect("validated artifact status");
                if matches!(status, "unknown" | "truncated") && !has_unresolved_change {
                    emit("static_candidate", "artifact:coverage".into(), status, "unresolved_branch", evidence_links.clone(),
                        string_values(ev::array(result, "limitations").expect("validated artifact limitations")));
                }
            }
            _ => {
                for dimension in ev::array(&record.result, "dimensions").expect("validated function dimensions") {
                    let name = ev::text(dimension, "dimension").expect("validated function dimension name");
                    let status = ev::text(dimension, "status").expect("validated function dimension status");
                    let mut add = |finding_status: &str| {
                        let class = if finding_status == "unknown" { "unresolved_branch" } else { ev::text(dimension, "conclusion_kind").expect("validated function conclusion") };
                        let mut dimension_limits = string_values(ev::array(dimension, "limitations").expect("validated function limitations"));
                        if finding_status == "unknown" && name == "calls" && !ev::has(dimension, "discovery_status") {
                            dimension_limits.push("Static call discovery coverage was not recorded in the comparison.".into());
                        }
                        emit("static_candidate", name.to_owned(), finding_status, class,
                            string_values(ev::array(dimension, "evidence_links").expect("validated function links")), dimension_limits);
                    };
                    if status != "unchanged" { add(status); }
                    if name == "calls" && status != "unknown" && ev::text(dimension, "discovery_status") != Some("complete") { add("unknown"); }
                }
            }
        }
    }
    findings.sort_by(|left, right| (ev::text(left, "scope"), ev::text(left, "dimension"), ev::text(left, "source_comparison_id"))
        .cmp(&(ev::text(right, "scope"), ev::text(right, "dimension"), ev::text(right, "source_comparison_id"))));
    let behavior_status = if runtime.is_empty() { "unknown" }
        else if runtime.iter().any(|value| value == "truncated") { "truncated" }
        else if runtime.iter().any(|value| matches!(value.as_str(), "unknown" | "contradiction")) { "unknown" }
        else if runtime.iter().any(|value| is_change(value)) { "observed_changed" }
        else { "observed_unchanged" };
    if records.iter().all(|record| record.operation != "compare_process_captures") { limitations.insert("No process comparison Evidence was supplied.".into()); }
    if records.iter().any(|record| record.operation != "compare_process_captures") { limitations.insert("Static differences are behavior candidates, not runtime observations.".into()); }
    let result = obj(vec![
        ("behavior_status", s(behavior_status)),
        ("summary", obj(vec![("observed_changes", Num(observed.to_string())), ("static_candidates", Num(candidates.to_string())), ("contradictions", Num(contradictions.to_string())), ("unresolved", Num(unresolved.to_string()))])),
        ("findings", obj(vec![("items", Arr(findings))])),
        ("evidence_links", Arr(all_links.into_iter().map(|id| s(&id)).collect())),
        ("limitations", Arr(limitations.into_iter().map(|value| s(&value)).collect())),
    ]);
    let source_values = records.iter().map(|record| record.value.clone()).collect::<Vec<_>>();
    let evidence = ev::make_evidence("rea.changed-behavior", "find_changed_behavior", "rea-changed-behavior", "REA changed behavior investigation", "1",
        obj(vec![("comparison_evidence_ids", Arr(records.iter().map(|record| s(&record.id)).collect()))]), result.clone(),
        string_values(ev::array(&result, "limitations").expect("constructed limitations")), closure_links);
    let unresolved = matches!(behavior_status, "unknown" | "truncated");
    let unknown = unresolved.then(|| workflow_unknown_input(&evidence));
    let mut retained = source_values;
    retained.push(evidence.clone());
    crate::evidence_bundle::retain_session_evidence(retained, Vec::new())?;
    // The unknown input is the record_unknown question shape, not an unknown revision.
    // The unknowns registry cannot see this evidence bundle, so a failed record stays off the tool result.
    if let Some(question) = unknown.as_ref() {
        let _recorded = crate::unknowns::call("record_unknown", question);
    }
    Ok(evidence)
}

fn validate_comparison_identity(record: &ev::Record) -> Result<()> {
    let (predicate, provider_id, provider_name, provider_version) = match record.operation.as_str() {
        "compare_process_captures" => ("rea.process-comparison", "rea-process", None, "3"),
        "compare_artifacts" => ("rea.artifact-comparison", "rea-artifact-comparison", Some("REA artifact comparison"), "1"),
        "compare_functions" => ("rea.function-comparison", "rea-function-comparison", Some("REA function comparison"), "1"),
        _ => return Err("Unsupported comparison operation".into()),
    };
    let provider = ev::get(&record.value, "provider");
    let provider_ok = ev::text(provider, "id") == Some(provider_id)
        && ev::text(provider, "version") == Some(provider_version)
        && if let Some(name) = provider_name { ev::text(provider, "name") == Some(name) }
            else { matches!(ev::text(provider, "name"), Some("REA process capture" | "REA deterministic process harness")) };
    let expected_subject = obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))]);
    if record.predicate != predicate || !provider_ok || ev::text(&record.value, "confidence") != Some("derived")
        || ev::text(&record.value, "authority") != Some("analyst-inference")
        || ev::get(ev::get(&record.value, "subject"), "identity") != &expected_subject {
        return Err("Comparison Evidence operation, predicate, provider, confidence, authority, or subject identity disagree".into());
    }
    Ok(())
}

fn validate_comparison_result(record: &ev::Record) -> Result<()> {
    match record.operation.as_str() {
        "compare_process_captures" => validate_process_result(&record.result),
        "compare_artifacts" => validate_artifact_result(record),
        "compare_functions" => validate_function_result(record),
        _ => Err("Unsupported comparison operation".into()),
    }
}

fn validate_process_result(result: &Json) -> Result<()> {
    if !matches!(result, Obj(_)) || !enum_field(result, "status", COMPARISON_STATUSES) { return Err("Process comparison result does not match its schema".into()); }
    for key in ["terminal", "interaction", "exit", "filesystem", "process"] {
        if !enum_field(result, key, COMPARISON_STATUSES) { return Err("Process comparison result does not match its schema".into()); }
    }
    let divergence = ev::get(result, "first_divergence");
    match ev::text(divergence, "status") {
        Some("none") => {}
        Some("unknown") if is_string_field(divergence, "reason") => {}
        Some("found") => {
            if !matches!(ev::text(divergence, "dimension"), Some("terminal" | "interaction" | "exit" | "filesystem" | "process"))
                || !nonnegative_integer_field(divergence, "index")
                || !nullable_nonnegative_integer_field(divergence, "left_at_ms")
                || !nullable_nonnegative_integer_field(divergence, "right_at_ms")
                || !ev::has(divergence, "left") || !ev::has(divergence, "right")
                || (ev::has(divergence, "fields") && !string_array_field(divergence, "fields", 0, Some(8), true)) {
                return Err("Process comparison first divergence does not match its schema".into());
            }
        }
        _ => return Err("Process comparison first divergence does not match its schema".into()),
    }
    if !string_array_field(result, "limitations", 0, None, false) { return Err("Process comparison limitations do not match their schema".into()); }
    if ev::has(result, "trace") && !validate_process_trace(ev::get(result, "trace")) { return Err("Process trace comparison does not match its schema".into()); }
    let dimensions = ["terminal", "interaction", "exit", "filesystem", "process"].map(|key| ev::text(result, key).expect("validated status"));
    let expected = if dimensions.contains(&"truncated") { "truncated" }
        else if dimensions.contains(&"contradiction") { "contradiction" }
        else if dimensions.iter().any(|status| is_change(status)) { "changed" }
        else if dimensions.contains(&"unknown") { "unknown" }
        else { "unchanged" };
    if ev::text(result, "status") != Some(expected) { return Err("Process comparison status contradicts its dimensions".into()); }
    Ok(())
}

fn validate_process_trace(value: &Json) -> bool {
    if !ev::keys_are(value, &["verdict", "left", "right", "diagnostic"]) || !enum_field(value, "verdict", &["equivalent", "different", "nonconforming", "unknown"]) { return false; }
    if !validate_process_trace_side(ev::get(value, "left")) || !validate_process_trace_side(ev::get(value, "right")) { return false; }
    match ev::get(value, "diagnostic") {
        Null => true,
        diagnostic if ev::keys_are(diagnostic, &["kind", "side", "message", "event_ids", "locations"])
            && enum_field(diagnostic, "kind", &["journal", "predicate", "cardinality", "edge", "prefix", "suffix", "trace"])
            && enum_field(diagnostic, "side", &["left", "right"])
            && is_string_field(diagnostic, "message")
            && identifier_array_field(diagnostic, "event_ids")
            && location_array_field(diagnostic, "locations") => true,
        _ => false,
    }
}

fn validate_process_trace_side(value: &Json) -> bool {
    let common = ["status", "satisfied_constraints", "raw_trace", "matched_variant"];
    if !ev::keys_are(value, &common) || !string_array_field(value, "satisfied_constraints", 0, None, false) { return false; }
    let Some(events) = ev::array(value, "raw_trace") else { return false; };
    if !events.iter().all(|event| ev::keys_are(event, &["event_id", "location"]) && identifier(ev::text(event, "event_id").unwrap_or("")) && validate_location(ev::get(event, "location"))) { return false; }
    match ev::text(value, "status") {
        Some("pass") => matches!(ev::get(value, "matched_variant"), Null) || ev::text(value, "matched_variant").is_some_and(identifier),
        Some("fail" | "unknown") => ev::get(value, "matched_variant") == &Null,
        _ => false,
    }
}

fn validate_location(value: &Json) -> bool {
    ev::keys_are(value, &["collection", "index", "capture_order"])
        && enum_field(value, "collection", &["frames", "rendered_frames", "interaction_events", "lifecycle", "process_samples", "filesystem_checkpoints"])
        && nonnegative_integer_field(value, "index") && nonnegative_integer_field(value, "capture_order")
}

fn validate_artifact_result(record: &ev::Record) -> Result<()> {
    let result = &record.result;
    if !matches!(result, Obj(_)) || !enum_field(result, "status", COMPARISON_STATUSES)
        || !prefixed_digest_field(result, "left_manifest_id", "agm") || !prefixed_digest_field(result, "right_manifest_id", "agm")
        || !string_array_field(result, "limitations", 0, None, false) {
        return Err("Artifact comparison result does not match its schema".into());
    }
    let summary = ev::get(result, "summary");
    for key in ["unchanged", "added", "removed", "changed", "unknown"] {
        if !nonnegative_integer_field(summary, key) { return Err("Artifact comparison summary does not match its schema".into()); }
    }
    if ev::has(summary, "contradiction") && !nonnegative_integer_field(summary, "contradiction") { return Err("Artifact comparison summary does not match its schema".into()); }
    let contradiction = if ev::has(summary, "contradiction") { integer_value(ev::get(summary, "contradiction")).unwrap_or(0) } else { 0 };
    let changes = ev::array(result, "changes").ok_or("Artifact comparison changes do not match their schema")?;
    for change in changes {
        if !enum_field(change, "classification", &["added", "removed", "changed", "unknown", "contradiction"])
            || !nonempty_string_field(change, "logical_path")
            || !enum_array_field(change, "dimensions", &["content", "kind", "format", "size", "executable", "relations", "metadata", "availability", "integrity"], 1)
            || !nullable_prefixed_digest_field(change, "left_occurrence_id", "occ")
            || !nullable_prefixed_digest_field(change, "right_occurrence_id", "occ")
            || !nullable_prefixed_digest_field(change, "left_artifact_id", "art")
            || !nullable_prefixed_digest_field(change, "right_artifact_id", "art")
            || !id_array_field(change, "evidence_links", 2) {
            return Err("Artifact comparison change does not match its schema".into());
        }
    }
    if ev::has(result, "integrity_mismatch_evidence_ids") && !id_array_field(result, "integrity_mismatch_evidence_ids", 0) {
        return Err("Artifact comparison integrity mismatch IDs do not match their schema".into());
    }
    let status = ev::text(result, "status").unwrap_or("");
    if status == "unchanged" && (!changes.is_empty()
        || ["added", "removed", "changed", "unknown"].iter().any(|key| integer_value(ev::get(summary, key)).unwrap_or(0) != 0)
        || contradiction != 0
        || ev::array(result, "integrity_mismatch_evidence_ids").is_some_and(|ids| !ids.is_empty())) {
        return Err("An unchanged artifact comparison cannot retain changes, non-zero change counts, or integrity mismatches".into());
    }
    let top_links = ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array").iter()
        .map(|link| link.text().expect("authenticated Evidence link is text")).collect::<BTreeSet<_>>();
    let mut nested = changes.iter().flat_map(|change| ev::array(change, "evidence_links").expect("validated change links").iter())
        .chain(ev::array(result, "integrity_mismatch_evidence_ids").into_iter().flatten());
    if nested.any(|link| !top_links.contains(link.text().expect("validated nested Evidence link"))) {
        return Err("Comparison finding cites Evidence outside its top-level closure".into());
    }
    Ok(())
}

fn validate_function_result(record: &ev::Record) -> Result<()> {
    let result = &record.result;
    if !matches!(result, Obj(_)) || !enum_field(result, "status", &["unchanged", "changed", "unknown"])
        || !function_match_valid(ev::get(result, "function_match"))
        || !digest_field(result, "left_subject_sha256") || !digest_field(result, "right_subject_sha256")
        || !string_array_field(result, "limitations", 0, None, false) {
        return Err("Function comparison result does not match its schema".into());
    }
    let summary = ev::get(result, "summary");
    for key in ["unchanged", "changed", "unknown"] {
        if !nonnegative_integer_field(summary, key) { return Err("Function comparison summary does not match its schema".into()); }
    }
    let dimensions = ev::array(result, "dimensions").ok_or("Function comparison dimensions do not match their schema")?;
    let allowed = FUNCTION_DIMENSION_SETS.iter().find(|set| set.len() == dimensions.len())
        .ok_or("Function comparison dimensions do not match their schema")?;
    let mut by_name = BTreeMap::new();
    let mut counts = BTreeMap::from([("unchanged", 0u64), ("changed", 0), ("unknown", 0)]);
    let mut all_dimension_links = Vec::new();
    for dimension in dimensions {
        validate_function_dimension(dimension)?;
        let name = ev::text(dimension, "dimension").expect("validated function dimension");
        if by_name.insert(name, dimension).is_some() { return Err("Function comparison dimensions must occur exactly once".into()); }
        *counts.get_mut(ev::text(dimension, "status").expect("validated function status")).expect("known status") += 1;
        all_dimension_links.extend(ev::array(dimension, "evidence_links").expect("validated function links").iter());
    }
    if allowed.iter().any(|name| !by_name.contains_key(name)) { return Err("Function comparison dimensions must occur exactly once".into()); }
    for status in ["unchanged", "changed", "unknown"] {
        if integer_value(ev::get(summary, status)) != counts.get(status).copied() { return Err("Function comparison summary must count its dimensions".into()); }
    }
    let changes = ev::array(result, "changes").ok_or("Function comparison changes do not match their schema")?;
    let mut changed_names = BTreeSet::new();
    for change in changes {
        validate_function_dimension(change)?;
        let name = ev::text(change, "dimension").expect("validated change dimension");
        let Some(dimension) = by_name.get(name) else { return Err("Function comparison changes must cite dimensions exactly as recorded".into()); };
        if !changed_names.insert(name) || ev::text(change, "status") == Some("unchanged") || !same_function_dimension(change, dimension) {
            return Err("Function comparison changes must cite each changed or unknown dimension exactly as recorded".into());
        }
    }
    if dimensions.iter().any(|dimension| ev::text(dimension, "status") != Some("unchanged")
        && !changed_names.contains(ev::text(dimension, "dimension").expect("validated function dimension"))) {
        return Err("Function comparison changes must include every changed or unknown dimension".into());
    }
    let match_status = ev::text(ev::get(result, "function_match"), "status").expect("validated function match");
    let dimension_statuses = dimensions.iter()
        .map(|dimension| ev::text(dimension, "status").unwrap_or("unknown"))
        .collect::<Vec<_>>();
    let expected_status = crate::comparison_status::function_comparison_status(match_status, &dimension_statuses);
    if ev::text(result, "status") != Some(expected_status) { return Err("Function comparison status contradicts its dimensions or function match".into()); }
    let top_links = ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array").iter()
        .map(|link| link.text().expect("authenticated Evidence link is text")).collect::<BTreeSet<_>>();
    if all_dimension_links.into_iter().any(|link| !top_links.contains(link.text().expect("validated function link"))) {
        return Err("Comparison finding cites Evidence outside its top-level closure".into());
    }
    if ev::text(ev::get(result, "function_match"), "method") == Some("same-evidence") {
        let (left, right) = comparison_source_evidence_sides(&ev::get(&record.value, "parameters"))?;
        let source_id = left.first();
        let same_source = left.len() == 1 && right.len() == 1 && source_id == right.first()
            && source_id.is_some_and(|id| top_links.contains(id.as_str()));
        let impossible_change = ev::text(result, "left_subject_sha256") != ev::text(result, "right_subject_sha256")
            || dimensions.iter().any(|dimension| {
                let status = ev::text(dimension, "status").unwrap_or("");
                status == "changed" || (status == "unchanged" && ev::get(dimension, "left_digest") != ev::get(dimension, "right_digest"))
            });
        if !same_source || impossible_change || dimensions.iter().any(|dimension| {
            ev::array(dimension, "evidence_links").expect("validated function links").iter()
                .any(|link| Some(link.text().expect("validated link")) != source_id.map(String::as_str))
        }) {
            return Err("Same-Evidence function comparison must cite the same source on both sides".into());
        }
    }
    Ok(())
}

fn function_match_valid(value: &Json) -> bool {
    let status = ev::text(value, "status");
    let method = ev::text(value, "method");
    match (status, method) {
        (Some("matched"), Some("symbol" | "same-evidence")) => is_string_field(value, "left_name") && is_string_field(value, "right_name"),
        (Some("matched"), Some("same-entry")) => is_string_field(value, "left_name") && is_string_field(value, "right_name") && native_address(ev::text(value, "entry_address").unwrap_or("")),
        (Some("mismatched" | "ambiguous"), Some("explicit")) => is_string_field(value, "left_name") && is_string_field(value, "right_name"),
        _ => false,
    }
}

fn validate_function_dimension(value: &Json) -> Result<()> {
    if !matches!(ev::text(value, "dimension"), Some(name) if FUNCTION_DIMENSIONS.contains(&name))
        || !nullable_nonnegative_integer_field(value, "left_count") || !nullable_nonnegative_integer_field(value, "right_count")
        || !id_array_field(value, "evidence_links", 2) || !string_array_field(value, "limitations", 0, None, false)
        || (ev::has(value, "discovery_status") && !enum_field(value, "discovery_status", &["complete", "partial", "unknown"])) {
        return Err("Function comparison dimension does not match its schema".into());
    }
    match ev::text(value, "status") {
        Some("unchanged") => {
            if !digest_field(value, "left_digest") || !digest_field(value, "right_digest")
                || !nullable_text_delta(value, "text_delta") || ev::text(value, "conclusion_kind") != Some("derived_relationship") {
                return Err("Function comparison unchanged dimension does not match its schema".into());
            }
        }
        Some("changed") => {
            if !digest_field(value, "left_digest") || !digest_field(value, "right_digest")
                || !nullable_text_delta(value, "text_delta")
                || !matches!(ev::text(value, "conclusion_kind"), Some("derived_relationship" | "contradiction")) {
                return Err("Function comparison changed dimension does not match its schema".into());
            }
        }
        Some("unknown") => {
            if !ev::has(value, "left_digest") || !ev::has(value, "right_digest") || !ev::has(value, "text_delta")
                || ev::get(value, "left_digest") != &Null || ev::get(value, "right_digest") != &Null || ev::get(value, "text_delta") != &Null
                || ev::text(value, "conclusion_kind") != Some("unresolved_branch") {
                return Err("Function comparison unknown dimension does not match its schema".into());
            }
        }
        _ => return Err("Function comparison dimension status is invalid".into()),
    }
    Ok(())
}

fn nullable_text_delta(value: &Json, key: &str) -> bool {
    if !ev::has(value, key) { return false; }
    match ev::get(value, key) {
        Null => true,
        delta => ["added_lines", "removed_lines", "hunks"].iter().all(|field| nonnegative_integer_field(delta, field)),
    }
}

fn same_function_dimension(left: &Json, right: &Json) -> bool {
    let keys = ["dimension", "status", "left_digest", "right_digest", "left_count", "right_count", "text_delta", "conclusion_kind", "evidence_links", "limitations", "discovery_status"];
    let project = |value: &Json| {
        Obj(keys.iter().filter_map(|key| {
            if !ev::has(value, key) { return None; }
            let member = if *key == "text_delta" && matches!(ev::get(value, key), Obj(_)) {
                let delta = ev::get(value, key);
                obj(vec![("added_lines", ev::get(delta, "added_lines").clone()), ("removed_lines", ev::get(delta, "removed_lines").clone()), ("hunks", ev::get(delta, "hunks").clone())])
            } else { ev::get(value, key).clone() };
            Some(((*key).to_owned(), member))
        }).collect())
    };
    ev::canonical_json(&project(left)) == ev::canonical_json(&project(right))
}

fn comparison_source_evidence_ids(record: &Json) -> Result<Vec<String>> {
    let (left, right) = comparison_source_evidence_sides(&ev::get(record, "parameters"))?;
    Ok(left.into_iter().chain(right).collect::<BTreeSet<_>>().into_iter().collect())
}

fn comparison_source_evidence_sides(parameters: &Json) -> Result<(Vec<String>, Vec<String>)> {
    let left_single = ev::has(parameters, "left_evidence_id");
    let right_single = ev::has(parameters, "right_evidence_id");
    let left_multiple = ev::has(parameters, "left_evidence_ids");
    let right_multiple = ev::has(parameters, "right_evidence_ids");
    if left_single != right_single || left_multiple != right_multiple { return Err("Comparison Evidence source representation omitted one side".into()); }
    Ok((source_side(parameters, "left_evidence_id", "left_evidence_ids")?, source_side(parameters, "right_evidence_id", "right_evidence_ids")?))
}

fn source_side(parameters: &Json, single_key: &str, multiple_key: &str) -> Result<Vec<String>> {
    let single = if ev::has(parameters, single_key) {
        let id = ev::text(parameters, single_key).ok_or_else(|| format!("Comparison Evidence {single_key} is invalid"))?;
        if !super::evidence_id(id) { return Err(format!("Comparison Evidence {single_key} is invalid")); }
        Some(id.to_owned())
    } else { None };
    let multiple = if ev::has(parameters, multiple_key) {
        let values = ev::array(parameters, multiple_key).ok_or_else(|| format!("Comparison Evidence {multiple_key} is invalid"))?;
        if values.is_empty() { return Err(format!("Comparison Evidence {multiple_key} is empty")); }
        let mut ids = Vec::with_capacity(values.len());
        for value in values {
            let id = value.text()?;
            if !super::evidence_id(id) { return Err(format!("Comparison Evidence {multiple_key} contains an invalid ID")); }
            ids.push(id.to_owned());
        }
        Some(ids)
    } else { None };
    if let (Some(single), Some(multiple)) = (&single, &multiple) {
        if multiple.len() != 1 || multiple[0] != *single { return Err("Comparison Evidence source representations disagree".into()); }
    }
    let selected = single.map(|id| vec![id]).or(multiple).ok_or("Comparison Evidence omitted its source parameters")?;
    if selected.iter().collect::<BTreeSet<_>>().len() != selected.len() { return Err("Comparison Evidence repeats a source within one side".into()); }
    Ok(selected)
}

fn validate_evidence_closure(records: &[ev::Record]) -> Result<Vec<String>> {
    let supplied = records.iter().map(|record| (record.id.clone(), record.clone())).collect::<BTreeMap<_, _>>();
    let mut pending = records.iter().flat_map(|record| std::iter::once(record.id.clone())
        .chain(ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array").iter()
            .map(|link| link.text().expect("authenticated Evidence link is text").to_owned()))).collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id.clone()) { continue; }
        let record = if let Some(record) = supplied.get(&id) { record.clone() }
        else {
            // The retained-Evidence reference is built by the bundle's own
            // admission surface, the same constructor every retained reference
            // in this product carries.
            let reference = crate::evidence_bundle::admission::retained(&id);
            ev::resolve(&reference).map_err(|_| format!("Evidence {id} is missing from the required retained Evidence closure in the current investigation. Import its originating bundle or re-create the required observations before retrying."))?
        };
        pending.extend(ev::array(&record.value, "evidence_links").expect("authenticated Evidence links are an array").iter()
            .map(|link| link.text().expect("authenticated Evidence link is text").to_owned()));
    }
    Ok(visited.into_iter().collect())
}

fn workflow_unknown_input(evidence: &Json) -> Json {
    let id = ev::text(evidence, "evidence_id").expect("constructed behavior Evidence has an ID");
    obj(vec![
        ("question", s(format!("Did both versions behave the same under a complete controlled replay? (Evidence {id})"))),
        ("severity", s("high")), ("domain", s("changed-behavior")),
        ("supporting_evidence_ids", Arr(vec![s(id)])), ("contradicting_evidence_ids", Arr(Vec::new())),
        ("required_authority", s("controlled-replay")), ("required_confidence", s("observed")), ("required_environment", Null),
        ("recommended_probes", Arr(vec![obj(vec![("operation", s("capture_process_scenario")), ("rationale", s("Capture both versions under the same bounded scenario and environment."))])])),
        ("relationships", Arr(Vec::new())),
    ])
}

fn string_values(values: &[Json]) -> Vec<String> { values.iter().map(|value| value.text().expect("validated string array").to_owned()).collect() }
fn is_change(status: &str) -> bool { matches!(status, "added" | "removed" | "changed") }
fn is_string_field(value: &Json, key: &str) -> bool { ev::has(value, key) && ev::get(value, key).text().is_ok() }
fn nonempty_string_field(value: &Json, key: &str) -> bool { ev::text(value, key).is_some_and(|text| !text.is_empty()) }
fn enum_field(value: &Json, key: &str, allowed: &[&str]) -> bool { ev::text(value, key).is_some_and(|text| allowed.contains(&text)) }
fn string_array_field(value: &Json, key: &str, min: usize, max: Option<usize>, nonempty: bool) -> bool {
    ev::array(value, key).is_some_and(|values| values.len() >= min && max.is_none_or(|limit| values.len() <= limit)
        && values.iter().all(|item| item.text().is_ok_and(|text| !nonempty || !text.is_empty())))
}
fn enum_array_field(value: &Json, key: &str, allowed: &[&str], min: usize) -> bool {
    ev::array(value, key).is_some_and(|values| values.len() >= min && values.iter().all(|item| item.text().is_ok_and(|text| allowed.contains(&text))))
}
fn integer_value(value: &Json) -> Option<u64> {
    let Num(raw) = value else { return None; };
    if let Ok(integer) = raw.parse::<u64>() { return Some(integer); }
    let number = raw.parse::<f64>().ok()?;
    (number.is_finite() && number >= 0.0 && number.fract() == 0.0 && number <= u64::MAX as f64).then_some(number as u64)
}
fn nonnegative_integer_field(value: &Json, key: &str) -> bool { ev::has(value, key) && integer_value(ev::get(value, key)).is_some() }
fn nullable_nonnegative_integer_field(value: &Json, key: &str) -> bool { ev::has(value, key) && (ev::get(value, key) == &Null || integer_value(ev::get(value, key)).is_some()) }
fn digest_text(value: &str) -> bool { ev::is_digest(value) }
fn digest_field(value: &Json, key: &str) -> bool { ev::text(value, key).is_some_and(digest_text) }
fn prefixed_digest_text(value: &str, prefix: &str) -> bool { value.len() == prefix.len() + 65 && value.starts_with(&format!("{prefix}_")) && ev::is_digest(&value[prefix.len() + 1..]) }
fn prefixed_digest_field(value: &Json, key: &str, prefix: &str) -> bool { ev::text(value, key).is_some_and(|text| prefixed_digest_text(text, prefix)) }
fn nullable_prefixed_digest_field(value: &Json, key: &str, prefix: &str) -> bool { ev::has(value, key) && (ev::get(value, key) == &Null || prefixed_digest_field(value, key, prefix)) }
fn id_array_field(value: &Json, key: &str, min: usize) -> bool { ev::array(value, key).is_some_and(|values| values.len() >= min && values.iter().all(|item| item.text().is_ok_and(super::evidence_id))) }
fn identifier(value: &str) -> bool { !value.is_empty() && value.as_bytes()[0].is_ascii_alphabetic() && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')) }
fn identifier_array_field(value: &Json, key: &str) -> bool { ev::array(value, key).is_some_and(|values| values.iter().all(|item| item.text().is_ok_and(identifier))) }
fn location_array_field(value: &Json, key: &str) -> bool { ev::array(value, key).is_some_and(|values| values.iter().all(validate_location)) }
fn native_address(value: &str) -> bool {
    let (space, address) = value.rsplit_once(':').map_or((None, value), |(space, address)| (Some(space), address));
    if let Some(space) = space {
        if space.is_empty() { return false; }
        let bytes = space.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-') { index += 1; }
            else if byte == b'%' && index + 2 < bytes.len() && bytes[index + 1..=index + 2].iter().all(u8::is_ascii_hexdigit)
                && bytes[index + 1..=index + 2].iter().all(|value| !value.is_ascii_lowercase()) { index += 3; }
            else { return false; }
        }
    }
    let Some(hex) = address.strip_prefix("0x") else { return false; };
    !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && (hex == "0" || !hex.starts_with('0'))
}
