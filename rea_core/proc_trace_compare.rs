//! compare_process_captures: one comparison Evidence record from two captures.
//!
//! Semantic projections drop capture-local timing. The first-divergence
//! `left` and `right` values stay the observed records, including settlement
//! elapsed time. A trace is omitted unless the caller supplied trace_spec.
#![allow(dead_code)]

use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};
use crate::JsonObject;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const DIMENSIONS: [&str; 5] = ["terminal", "interaction", "exit", "filesystem", "process"];
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const REMEDIATION: &str = "Read the declared input schema or CLI usage for compare_process_captures; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
const INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
const INTEGRITY_MESSAGE: &str = "Evidence is invalid or has changed. Recreate or re-import it, then try again.";
const SOURCES: [&str; 6] = ["terminal_raw", "terminal_rendered", "interaction", "lifecycle", "process", "filesystem"];
const TIMING_FIELDS: [&str; 4] = ["at_ms", "dispatched_at_ms", "elapsed_ms", "sent_at_ms"];

pub fn call(args: &Json) -> Result<Json, String> {
    let left = resolve(get(args, "left"))?;
    let right = resolve(get(args, "right"))?;
    let left_capture = read_capture(&left, "left")?;
    let right_capture = read_capture(&right, "right")?;
    ensure_comparable(&left_capture, &right_capture, args)?;
    let trace_spec = match args.get("trace_spec") {
        Ok(value) => Some(value),
        Err(_) => None,
    };
    let trace_eval = match trace_spec {
        Some(spec) => Some(evaluate_trace(&left_capture, &right_capture, spec)?),
        None => None,
    };
    let report = compare_report(&left_capture, &right_capture, trace_spec, trace_eval.as_ref());
    let mut parameters = vec![
        ("left_evidence_id", s(&left.id)),
        ("right_evidence_id", s(&right.id)),
        ("left_normalization", left_capture.normalization.clone()),
        ("right_normalization", right_capture.normalization.clone()),
    ];
    if let Ok(age) = args.get("max_capture_age_ms") {
        parameters.push(("max_capture_age_ms", age.clone()));
    }
    if let Some(spec) = trace_spec {
        parameters.push(("trace_spec", spec.clone()));
    }
    let limitations = strings(get(&report, "limitations"));
    let mut locations = locations_of(&left.value);
    locations.extend(locations_of(&right.value));
    let evidence = make_evidence(obj(parameters), report.clone(), &limitations, locations, vec![left.id.clone(), right.id.clone()])?;
    let status = text(&report, "status").unwrap_or("unknown");
    if status != "unchanged" {
        let differing = DIMENSIONS.iter().copied().filter(|dimension| text(&report, dimension).is_some_and(|status| status != "unchanged")).collect::<Vec<_>>().join(", ");
        let contradictory = status == "changed" && left.id != right.id;
        let comparison_id = text(&evidence, "evidence_id").unwrap_or("");
        let lead = if contradictory { "Process captures disagree".to_owned() } else { format!("Process comparison is {status}") };
        let question = format!("{lead} across: {differing} (comparison {comparison_id})");
        let supporting = if contradictory {
            vec![left.id.clone()]
        } else {
            unique_strings([left.id.clone(), right.id.clone()])
        };
        let contradicting = if contradictory { vec![right.id.clone()] } else { Vec::new() };
        retain_sources(&[&left.value, &right.value])?;
        crate::unknowns::call("record_unknown", &unknown_question(&question, &supporting, &contradicting))?;
    } else {
        retain_sources(&[&left.value, &right.value])?;
    }
    Ok(evidence)
}

struct Record {
    value: Json,
    id: String,
}

struct Capture {
    value: Json,
    manifest: Json,
    normalization: Json,
    truncated: bool,
    unknowns: Vec<Json>,
}

fn read_capture(record: &Record, side: &str) -> Result<Capture, String> {
    let operation = text(&record.value, "operation").unwrap_or("");
    let predicate = text(&record.value, "predicate_type").unwrap_or("");
    if operation != "capture_process_scenario" || predicate != "rea.process-capture" {
        let message = format!("Expected process capture Evidence (operation capture_process_scenario, predicate rea.process-capture); the {side} Evidence has operation {operation} and predicate {predicate}.");
        let expected = obj([("operation", s("capture_process_scenario")), ("predicate_type", s("rea.process-capture"))]);
        let observed = obj([("operation", s(operation)), ("predicate_type", s(predicate))]);
        return Err(input_error(vec![issue(&[side], "invalid_value", &message, Some(expected), Some(observed))]));
    }
    let provider = get(&record.value, "provider");
    let provider_id = text(provider, "id").unwrap_or("");
    let provider_version = text(provider, "version").unwrap_or("null");
    let provider_name = text(provider, "name").unwrap_or("");
    if provider_id != "rea-process" || provider_version != "3" || !matches!(provider_name, "REA process capture" | "REA deterministic process harness") {
        let message = format!("The {side} Evidence provider {provider_id} v{provider_version} ({provider_name}) is not the current or supported legacy rea-process v3 process capture provider.");
        return Err(input_error(vec![issue(&[side, "provider"], "invalid_value", &message, None, None)]));
    }
    let capture = get(&record.value, "normalized_result");
    for key in ["manifest", "normalization", "frames", "rendered_frames", "interaction_events", "exit", "settlement", "process_samples", "filesystem_checkpoints", "filesystem_effects", "truncated", "truncation_details", "limitations", "residual_unknowns", "event_journal"] {
        if !has(capture, key) {
            return Err(integrity_error(&format!("{side} process capture failed validation"), side, Some(vec!["normalized_result"])));
        }
    }
    if !matches!(get(capture, "truncated"), Bool(_)) || !matches!(get(capture, "manifest"), Obj(_)) || !matches!(get(capture, "normalization"), Obj(_)) {
        return Err(integrity_error(&format!("{side} process capture failed validation"), side, Some(vec!["normalized_result"])));
    }
    if array(capture, "limitations").is_none() || array(capture, "residual_unknowns").is_none() || !has(get(capture, "manifest"), "comparison_contract") || !has(get(capture, "manifest"), "comparison_contract_sha256") {
        return Err(integrity_error(&format!("{side} process capture failed validation"), side, Some(vec!["normalized_result"])));
    }
    Ok(Capture {
        value: capture.clone(),
        manifest: get(capture, "manifest").clone(),
        normalization: get(capture, "normalization").clone(),
        truncated: matches!(get(capture, "truncated"), Bool(true)),
        unknowns: array(capture, "residual_unknowns").unwrap_or(&[]).to_vec(),
    })
}

fn ensure_comparable(left: &Capture, right: &Capture, args: &Json) -> Result<(), String> {
    let left_hash = text(&left.manifest, "comparison_contract_sha256").unwrap_or("");
    let right_hash = text(&right.manifest, "comparison_contract_sha256").unwrap_or("");
    if left_hash != right_hash {
        let left_contract = get(&left.manifest, "comparison_contract");
        let right_contract = get(&right.manifest, "comparison_contract");
        let fields = differing_contract_fields(left_contract, right_contract);
        let listed = if fields.is_empty() { String::new() } else { format!("; these scenario fields differ: {}", fields.join(", ")) };
        let message = format!("Process captures have incompatible comparison contracts{listed}. Capture both scenarios with the same values for these fields, then compare them.");
        let expected = Arr(fields.iter().map(|field| s(field)).collect());
        return Err(input_error(vec![issue(&["right"], "invalid_value", &message, Some(expected), None)]));
    }
    if let Ok(max_age) = args.get("max_capture_age_ms") {
        let max_age = integer_value(max_age).ok_or_else(|| input_error(vec![issue(&["max_capture_age_ms"], "invalid_type", "max_capture_age_ms must be an integer", None, None)]))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?.as_millis() as i128;
        let mut stale = Vec::new();
        for (side, capture) in [("left", left), ("right", right)] {
            let Some(completed) = text(&capture.manifest, "completed_at") else { continue };
            let Some(completed_ms) = parse_iso_ms(completed) else { continue };
            let age = now - completed_ms;
            if age > max_age as i128 {
                stale.push(format!("{side} completed at {completed} ({} ms ago)", age.max(0)));
            }
        }
        if !stale.is_empty() {
            let message = format!("Process capture exceeds max_capture_age_ms {max_age}: {}. Recapture the stale scenario or raise max_capture_age_ms.", stale.join("; "));
            return Err(input_error(vec![issue(&["max_capture_age_ms"], "out_of_range", &message, None, None)]));
        }
    }
    Ok(())
}

fn compare_report(left: &Capture, right: &Capture, trace_spec: Option<&Json>, trace_eval: Option<&TraceEvaluation>) -> Json {
    let same_normalization = same_json(&left.normalization, &right.normalization);
    let exact = compare_dimensions(left, right, same_normalization);
    let dimensions = match (trace_spec, trace_eval) {
        (Some(spec), Some(evaluation)) => apply_trace_verdict(&exact, spec, evaluation, left, right),
        _ => exact,
    };
    let trace = trace_eval.map(|evaluation| evaluation.result.clone());
    let timed = explicitly_timed_sources(trace_spec);
    let timed_dimensions = dimensions_for_sources(timed.keys().cloned());
    let ignored_interaction = timed.get("interaction").cloned();
    let mut candidates = Vec::new();
    for dimension in DIMENSIONS {
        if dimensions.get(dimension).copied() == Some("unknown") {
            candidates.push(None);
            continue;
        }
        let observed_left = observed_dimension(left, dimension);
        let observed_right = observed_dimension(right, dimension);
        let timed_candidate = if dimensions.get(dimension).copied() == Some("changed") && timed_dimensions.contains(dimension) {
            if dimension == "terminal" {
                first_terminal_divergence(left, right, Some(&timed))
            } else {
                first_collection_divergence(dimension, &timed_observations(left, dimension, &observed_left, &timed), &timed_observations(right, dimension, &observed_right, &timed), &observed_left, &observed_right)
            }
        } else {
            None
        };
        if dimension == "interaction" && timed_candidate.is_some() && trace.as_ref().and_then(|value| text(value, "verdict")) == Some("different") && ignored_interaction.as_ref().is_some_and(|fields| !fields.is_empty()) {
            candidates.push(timed_candidate);
            continue;
        }
        let semantic_candidate = if dimension == "terminal" {
            first_terminal_divergence(left, right, None)
        } else {
            first_collection_divergence(dimension, &semantic_dimension(left, dimension), &semantic_dimension(right, dimension), &observed_left, &observed_right)
        };
        let chosen = choose_first_divergence([semantic_candidate, timed_candidate]);
        candidates.push(if text(&chosen, "status") == Some("found") { Some(chosen) } else { None });
    }
    let verdict = trace.as_ref().and_then(|value| text(value, "verdict"));
    let observed_first = choose_first_divergence(candidates.into_iter().enumerate().map(|(index, candidate)| {
        let dimension = DIMENSIONS[index];
        match candidate {
            Some(_) if verdict == Some("equivalent") && dimensions.get(dimension).copied() == Some("unchanged") => None,
            other => other,
        }
    }));
    let overall = derive_status(DIMENSIONS.map(|dimension| dimensions.get(dimension).copied().unwrap_or("unknown")));
    let first = if left.truncated || right.truncated {
        unknown_divergence("Incomplete observations prevent locating the first divergence; unaffected dimensions retain their comparisons.")
    } else if unknown_filesystem(left) || unknown_filesystem(right) {
        unknown_divergence("Unresolved filesystem effects prevent locating the first divergence, even when another change is observed.")
    } else if verdict == Some("equivalent") && overall == "unchanged" {
        obj([("status", s("none"))])
    } else if text(&observed_first, "status") == Some("found") {
        observed_first
    } else if matches!(verdict, Some("different" | "unknown")) {
        unknown_divergence("The declared trace differs or has insufficient journal evidence; per-source observations cannot locate its first cross-source divergence.")
    } else if !same_normalization || !left.unknowns.is_empty() || !right.unknowns.is_empty() {
        unknown_divergence("Residual unknowns prevent proving that no divergence occurred.")
    } else {
        observed_first
    };
    let mut limitations = Vec::new();
    for capture in [left, right] {
        limitations.extend(strings(get(&capture.value, "limitations")));
        limitations.extend(capture.unknowns.iter().filter_map(|item| text(item, "reason").map(str::to_owned)));
    }
    if !same_normalization {
        limitations.push("Capture normalization rules differ.".into());
    }
    let mut fields = vec![("status", s(overall))];
    for dimension in DIMENSIONS {
        fields.push((dimension, s(dimensions.get(dimension).copied().unwrap_or("unknown"))));
    }
    fields.push(("first_divergence", first));
    if let Some(trace) = trace {
        fields.push(("trace", trace));
    }
    fields.push(("limitations", Arr(limitations.into_iter().map(|item| s(&item)).collect())));
    obj(fields)
}

fn compare_dimensions(left: &Capture, right: &Capture, same_normalization: bool) -> BTreeMap<&'static str, &'static str> {
    let classify = |dimension: &'static str, source: &'static str| -> &'static str {
        if !same_normalization || has_unknown(left, dimension) || has_unknown(right, dimension) || (dimension == "filesystem" && (unknown_filesystem(left) || unknown_filesystem(right)) && !known_filesystem_difference(left, right)) || source_truncated(left, source) || source_truncated(right, source) {
            "unknown"
        } else {
            classify_collection(&semantic_dimension(left, dimension), &semantic_dimension(right, dimension))
        }
    };
    let mut dimensions = BTreeMap::new();
    dimensions.insert("terminal", classify("terminal", "terminal_rendered"));
    dimensions.insert("interaction", classify("interaction", "interaction"));
    dimensions.insert("exit", if has_unknown(left, "exit") || has_unknown(right, "exit") {
        "unknown"
    } else if same_json(&Arr(semantic_dimension(left, "exit")), &Arr(semantic_dimension(right, "exit"))) {
        "unchanged"
    } else {
        "changed"
    });
    dimensions.insert("filesystem", classify("filesystem", "filesystem"));
    dimensions.insert("process", classify("process", "process"));
    dimensions
}

fn derive_status(dimensions: [&str; 5]) -> &'static str {
    if dimensions.contains(&"truncated") {
        "truncated"
    } else if dimensions.contains(&"contradiction") {
        "contradiction"
    } else if dimensions.iter().any(|status| matches!(*status, "changed" | "added" | "removed")) {
        "changed"
    } else if dimensions.contains(&"unknown") {
        "unknown"
    } else {
        "unchanged"
    }
}

fn classify_collection(left: &[Json], right: &[Json]) -> &'static str {
    if same_json(&Arr(left.to_vec()), &Arr(right.to_vec())) {
        "unchanged"
    } else if left.is_empty() {
        "added"
    } else if right.is_empty() {
        "removed"
    } else {
        "changed"
    }
}

fn observed_dimension(capture: &Capture, dimension: &str) -> Vec<Json> {
    match dimension {
        "terminal" => {
            let mut rows = array(&capture.value, "frames").unwrap_or(&[]).iter().map(raw_terminal_observation).collect::<Vec<_>>();
            rows.extend(array(&capture.value, "rendered_frames").unwrap_or(&[]).iter().map(|frame| prepend_key("kind", s("rendered"), frame)));
            rows
        }
        "interaction" => array(&capture.value, "interaction_events").unwrap_or(&[]).to_vec(),
        "exit" => vec![exit_observation(capture, &[])],
        "filesystem" => array(&capture.value, "filesystem_checkpoints").unwrap_or(&[]).to_vec(),
        "process" => array(&capture.value, "process_samples").unwrap_or(&[]).to_vec(),
        _ => Vec::new(),
    }
}

fn semantic_dimension(capture: &Capture, dimension: &str) -> Vec<Json> {
    match dimension {
        "terminal" => {
            let mut rows = array(&capture.value, "frames").unwrap_or(&[]).iter().map(|frame| obj([("kind", s("raw")), ("sequence", get(frame, "sequence").clone()), ("data", get(frame, "data").clone())])).collect::<Vec<_>>();
            rows.extend(array(&capture.value, "rendered_frames").unwrap_or(&[]).iter().map(|frame| prepend_key("kind", s("rendered"), &omit_keys(frame, &["at_ms"]))));
            rows
        }
        "interaction" => array(&capture.value, "interaction_events").unwrap_or(&[]).iter().map(|event| omit_keys(event, &["dispatched_at_ms"])).collect(),
        "exit" => vec![semantic_exit(capture)],
        "filesystem" => array(&capture.value, "filesystem_checkpoints").unwrap_or(&[]).iter().map(|item| omit_keys(item, &["at_ms"])).collect(),
        "process" => array(&capture.value, "process_samples").unwrap_or(&[]).iter().map(|item| omit_keys(item, &["at_ms"])).collect(),
        _ => Vec::new(),
    }
}

fn raw_terminal_observation(frame: &Json) -> Json {
    obj([("kind", s("raw")), ("sequence", get(frame, "sequence").clone()), ("at_ms", get(frame, "at_ms").clone()), ("data", get(frame, "data").clone())])
}

fn exit_observation(capture: &Capture, ignored: &[String]) -> Json {
    let settlement = omit_named(get(&capture.value, "settlement"), ignored);
    let mut exit = omit_named(get(&capture.value, "exit"), ignored);
    if let Obj(fields) = &mut exit {
        fields.insert("settlement".into(), settlement);
    }
    omit_named(&exit, ignored)
}

fn semantic_exit(capture: &Capture) -> Json {
    let exit_value = get(&capture.value, "exit");
    let had_finalization = has(exit_value, "finalization") && get(exit_value, "finalization") != &Null;
    let mut exit = omit_keys(exit_value, &["finalization"]);
    if had_finalization {
        if let Obj(fields) = &mut exit {
            fields.insert("finalization".into(), finalization_projection(get(exit_value, "finalization")));
        }
    }
    if let Obj(fields) = &mut exit {
        fields.insert("settlement".into(), omit_keys(get(&capture.value, "settlement"), &["elapsed_ms"]));
    }
    exit
}

fn finalization_projection(finalization: &Json) -> Json {
    let signals = array(finalization, "signals").unwrap_or(&[]).iter().map(|signal| omit_keys(signal, &["sent_at_ms"])).collect();
    obj([("requested_ms", get(finalization, "requested_ms").clone()), ("exit_code", get(finalization, "exit_code").clone()), ("signals", Arr(signals))])
}

fn first_collection_divergence(dimension: &str, left_semantic: &[Json], right_semantic: &[Json], left_observed: &[Json], right_observed: &[Json]) -> Option<Json> {
    let length = left_semantic.len().max(right_semantic.len());
    for index in 0..length {
        let left_compare = left_semantic.get(index).cloned().unwrap_or(Null);
        let right_compare = right_semantic.get(index).cloned().unwrap_or(Null);
        if same_json(&left_compare, &right_compare) {
            continue;
        }
        let left_value = left_observed.get(index).cloned().unwrap_or(Null);
        let right_value = right_observed.get(index).cloned().unwrap_or(Null);
        return Some(found_divergence(dimension, index, &left_value, &right_value, &left_compare, &right_compare));
    }
    None
}

fn first_terminal_divergence(left: &Capture, right: &Capture, timed: Option<&BTreeMap<String, Vec<String>>>) -> Option<Json> {
    let left_raw = array(&left.value, "frames").unwrap_or(&[]).iter().map(raw_terminal_observation).collect::<Vec<_>>();
    let right_raw = array(&right.value, "frames").unwrap_or(&[]).iter().map(raw_terminal_observation).collect::<Vec<_>>();
    let left_rendered = array(&left.value, "rendered_frames").unwrap_or(&[]).iter().map(|frame| prepend_key("kind", s("rendered"), frame)).collect::<Vec<_>>();
    let right_rendered = array(&right.value, "rendered_frames").unwrap_or(&[]).iter().map(|frame| prepend_key("kind", s("rendered"), frame)).collect::<Vec<_>>();
    let semantic_raw = |capture: &Capture| array(&capture.value, "frames").unwrap_or(&[]).iter().map(|frame| obj([("kind", s("raw")), ("sequence", get(frame, "sequence").clone()), ("data", get(frame, "data").clone())])).collect::<Vec<_>>();
    let semantic_rendered = |capture: &Capture| array(&capture.value, "rendered_frames").unwrap_or(&[]).iter().map(|frame| prepend_key("kind", s("rendered"), &omit_keys(frame, &["at_ms"]))).collect::<Vec<_>>();
    let raw_timed = timed.is_some_and(|sources| sources.contains_key("terminal_raw"));
    let rendered_timed = timed.is_some_and(|sources| sources.contains_key("terminal_rendered"));
    let left_semantic_raw = semantic_raw(left);
    let right_semantic_raw = semantic_raw(right);
    let left_semantic_rendered = semantic_rendered(left);
    let right_semantic_rendered = semantic_rendered(right);
    let raw = first_collection_divergence("terminal", if raw_timed { &left_raw } else { &left_semantic_raw }, if raw_timed { &right_raw } else { &right_semantic_raw }, &left_raw, &right_raw);
    let rendered = first_collection_divergence("terminal", if rendered_timed { &left_rendered } else { &left_semantic_rendered }, if rendered_timed { &right_rendered } else { &right_semantic_rendered }, &left_rendered, &right_rendered);
    let chosen = choose_first_divergence([raw, rendered]);
    (text(&chosen, "status") == Some("found")).then_some(chosen)
}

fn found_divergence(dimension: &str, index: usize, left: &Json, right: &Json, left_semantic: &Json, right_semantic: &Json) -> Json {
    let fields = differing_fields(left_semantic, right_semantic);
    obj([
        ("status", s("found")),
        ("dimension", s(dimension)),
        ("index", Num(index.to_string())),
        ("left_at_ms", event_time(dimension, left)),
        ("right_at_ms", event_time(dimension, right)),
        ("fields", Arr(fields.into_iter().map(|field| s(&field)).collect())),
        ("left", left.clone()),
        ("right", right.clone()),
    ])
}

fn choose_first_divergence(candidates: impl IntoIterator<Item = Option<Json>>) -> Json {
    let mut found = candidates.into_iter().flatten().filter(|candidate| text(candidate, "status") == Some("found")).collect::<Vec<_>>();
    found.sort_by(|left, right| divergence_rank(left).cmp(&divergence_rank(right)));
    found.into_iter().next().unwrap_or_else(|| obj([("status", s("none"))]))
}

fn divergence_rank(value: &Json) -> u64 {
    time_rank(get(value, "left_at_ms")).min(time_rank(get(value, "right_at_ms")))
}

fn time_rank(value: &Json) -> u64 {
    match event_number(value) {
        Some(time) => time,
        None => MAX_SAFE,
    }
}

fn event_time(dimension: &str, value: &Json) -> Json {
    if !matches!(value, Obj(_)) {
        return Null;
    }
    let key = if dimension == "interaction" { "dispatched_at_ms" } else { "at_ms" };
    match event_number(get(value, key)) {
        Some(time) => Num(time.to_string()),
        None => Null,
    }
}

fn event_number(value: &Json) -> Option<u64> {
    let Num(raw) = value else { return None };
    let parsed = raw.parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 || parsed > MAX_SAFE as f64 || parsed.fract() != 0.0 {
        return None;
    }
    Some(parsed as u64)
}

fn unknown_divergence(reason: &str) -> Json {
    obj([("status", s("unknown")), ("reason", s(reason))])
}

fn differing_fields(left: &Json, right: &Json) -> Vec<String> {
    fn walk(left: &Json, right: &Json, path: &str, out: &mut Vec<String>) {
        if out.len() >= 8 || same_json(left, right) {
            return;
        }
        let left_keys = container_keys(left);
        let right_keys = container_keys(right);
        if left_keys.is_none() || right_keys.is_none() || matches!(left, Arr(_)) != matches!(right, Arr(_)) {
            out.push(if path.is_empty() { "$".into() } else { path.to_owned() });
            return;
        }
        let mut keys = left_keys.unwrap_or_default();
        for key in right_keys.unwrap_or_default() {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        keys.sort_by(|left, right| utf16_cmp(left, right));
        let array = matches!(left, Arr(_));
        for key in keys {
            let child = if array {
                format!("{path}[{key}]")
            } else if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            walk(index_value(left, &key), index_value(right, &key), &child, out);
        }
    }
    let mut out = Vec::new();
    walk(left, right, "", &mut out);
    out.sort_by(|left, right| utf16_cmp(left, right));
    out
}

fn container_keys(value: &Json) -> Option<Vec<String>> {
    match value {
        Arr(items) => Some((0..items.len()).map(|index| index.to_string()).collect()),
        Obj(fields) => Some(ordered_keys(fields)),
        _ => None,
    }
}

fn index_value<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Arr(items) => key.parse::<usize>().ok().and_then(|index| items.get(index)).unwrap_or(&Null),
        Obj(_) => get(value, key),
        _ => &Null,
    }
}

fn has_unknown(capture: &Capture, scope: &str) -> bool {
    capture.unknowns.iter().any(|item| text(item, "scope") == Some(scope))
}

fn unknown_filesystem(capture: &Capture) -> bool {
    array(&capture.value, "filesystem_effects").unwrap_or(&[]).iter().any(|item| text(item, "status") == Some("unknown"))
        || array(&capture.value, "filesystem_checkpoints").unwrap_or(&[]).iter().any(|checkpoint| array(checkpoint, "effects").unwrap_or(&[]).iter().any(|item| text(item, "status") == Some("unknown")))
}

fn known_filesystem_difference(left: &Capture, right: &Capture) -> bool {
    checkpoint_side_differs(left, right) || checkpoint_absence_differs(right, left)
}

fn checkpoint_side_differs(left: &Capture, right: &Capture) -> bool {
    array(&left.value, "filesystem_checkpoints").unwrap_or(&[]).iter().any(|checkpoint| {
        let Some(name) = text(checkpoint, "name") else { return false };
        let Some(peer) = array(&right.value, "filesystem_checkpoints").unwrap_or(&[]).iter().find(|item| text(item, "name") == Some(name)) else { return false };
        let files = file_index(peer);
        array(checkpoint, "files").unwrap_or(&[]).iter().any(|file| {
            let Some(path) = text(file, "path") else { return false };
            match files.get(path) {
                None => checkpoint_proves_absence(&right.value, peer, path, &files),
                Some(other) => file_contents_differ(file, other),
            }
        })
    })
}

fn checkpoint_absence_differs(left: &Capture, right: &Capture) -> bool {
    array(&right.value, "filesystem_checkpoints").unwrap_or(&[]).iter().any(|checkpoint| {
        let Some(name) = text(checkpoint, "name") else { return false };
        let Some(peer) = array(&left.value, "filesystem_checkpoints").unwrap_or(&[]).iter().find(|item| text(item, "name") == Some(name)) else { return false };
        let files = file_index(peer);
        array(checkpoint, "files").unwrap_or(&[]).iter().any(|file| {
            let Some(path) = text(file, "path") else { return false };
            !files.contains_key(path) && checkpoint_proves_absence(&left.value, peer, path, &files)
        })
    })
}

fn file_contents_differ(file: &Json, other: &Json) -> bool {
    if get(file, "type") != get(other, "type") || get(file, "mode") != get(other, "mode") || get(file, "size") != get(other, "size") {
        return true;
    }
    if text(file, "type") == Some("file") && text(other, "type") == Some("file") {
        return get(file, "sha256") != &Null && get(other, "sha256") != &Null && get(file, "sha256") != get(other, "sha256");
    }
    text(file, "type") == Some("symlink") && text(other, "type") == Some("symlink") && get(file, "symlink_target_hex") != get(other, "symlink_target_hex")
}

fn file_index(checkpoint: &Json) -> BTreeMap<String, Json> {
    let mut files = BTreeMap::new();
    for file in array(checkpoint, "files").unwrap_or(&[]) {
        if let Some(path) = text(file, "path") {
            files.insert(path.to_owned(), file.clone());
        }
    }
    files
}

fn checkpoint_proves_absence(capture: &Json, checkpoint: &Json, path: &str, files: &BTreeMap<String, Json>) -> bool {
    let Some(colon) = path.find(':') else { return false };
    if colon < 1 {
        return false;
    }
    let root = format!("{}:.", &path[..colon]);
    let coverage_name = match text(checkpoint, "name").unwrap_or("") {
        "before" => "filesystem_before",
        "after_settlement" => "filesystem_after",
        _ => return false,
    };
    let coverage = get(get(capture, "truncation_details"), coverage_name);
    if coverage == &Null || matches!(get(coverage, "enumeration_truncated"), Bool(true)) || array(coverage, "unobserved_subtrees").is_none() {
        return false;
    }
    if files.get(&root).and_then(|file| text(file, "type")) != Some("directory") {
        return false;
    }
    let blocked = array(coverage, "unobserved_subtrees").unwrap_or(&[]).iter().any(|item| {
        let subtree = text(item, "path").unwrap_or("");
        let reason = text(item, "reason").unwrap_or("");
        if subtree == root {
            path != root
        } else {
            path.starts_with(&format!("{subtree}/")) || path.starts_with(&format!("{subtree}\\")) || (reason == "observer_owned" && path == subtree)
        }
    });
    !blocked
}

fn source_truncated(capture: &Capture, source: &str) -> bool {
    let details = get(&capture.value, "truncation_details");
    let omitted = |name: &str| integer_value(get(get(details, name), "observed_frames")).unwrap_or(0) > integer_value(get(get(details, name), "retained_frames")).unwrap_or(0);
    let filesystem = |name: &str| {
        let coverage = get(details, name);
        matches!(get(coverage, "enumeration_truncated"), Bool(true)) || array(coverage, "enumeration_omissions").is_some_and(|items| !items.is_empty()) || array(coverage, "hash_omissions").is_some_and(|items| !items.is_empty())
    };
    match source {
        "terminal_raw" => omitted("raw_terminal"),
        "terminal_rendered" => omitted("raw_terminal") || omitted("rendered_terminal"),
        "filesystem" => filesystem("filesystem_before") || filesystem("filesystem_after"),
        "process" => matches!(get(get(details, "process"), "sampling_partial"), Bool(true)),
        _ => false,
    }
}

fn explicitly_timed_sources(spec: Option<&Json>) -> BTreeMap<String, Vec<String>> {
    let mut timed = BTreeMap::new();
    let Some(spec) = spec else { return timed };
    for event in array(spec, "events").unwrap_or(&[]) {
        let Some(source) = text(event, "source") else { continue };
        let ignored = string_list(get(event, "ignore_fields"));
        let exact = omit_named(get(event, "exact"), &ignored);
        if includes_timing(&exact) {
            timed.insert(source.to_owned(), ignored);
        }
    }
    timed
}

fn includes_timing(value: &Json) -> bool {
    match value {
        Arr(items) => items.iter().any(includes_timing),
        Obj(fields) => ordered_keys(fields).iter().any(|key| TIMING_FIELDS.contains(&key.as_str()) || includes_timing(get(value, key))),
        _ => false,
    }
}

fn timed_observations(capture: &Capture, dimension: &str, observed: &[Json], timed: &BTreeMap<String, Vec<String>>) -> Vec<Json> {
    if dimension == "exit" {
        return vec![exit_observation(capture, timed.get("lifecycle").map(Vec::as_slice).unwrap_or(&[]))];
    }
    if dimension != "interaction" {
        return observed.to_vec();
    }
    match timed.get("interaction") {
        Some(ignored) => observed.iter().map(|value| omit_named(value, ignored)).collect(),
        None => observed.to_vec(),
    }
}

fn dimensions_for_sources(sources: impl IntoIterator<Item = String>) -> BTreeSet<&'static str> {
    let mut dimensions = BTreeSet::new();
    for source in sources {
        if source.starts_with("terminal_") {
            dimensions.insert("terminal");
        } else if source == "interaction" {
            dimensions.insert("interaction");
        } else if source == "lifecycle" {
            dimensions.insert("exit");
        } else if source == "filesystem" {
            dimensions.insert("filesystem");
        } else if source == "process" {
            dimensions.insert("process");
        }
    }
    dimensions
}

fn apply_trace_verdict(exact: &BTreeMap<&'static str, &'static str>, spec: &Json, evaluation: &TraceEvaluation, left: &Capture, right: &Capture) -> BTreeMap<&'static str, &'static str> {
    let outcomes_differ = outcomes_differ(get(&evaluation.result, "left"), get(&evaluation.result, "right"));
    let verdict = text(&evaluation.result, "verdict").unwrap_or("unknown");
    let trace_status = if verdict == "unknown" {
        "unknown"
    } else if verdict == "equivalent" || !outcomes_differ {
        "unchanged"
    } else {
        "changed"
    };
    let sources = array(spec, "events").unwrap_or(&[]).iter().filter_map(|event| text(event, "source").map(str::to_owned)).collect::<Vec<_>>();
    let covered = dimensions_for_sources(sources.iter().cloned());
    let mut diagnostic_sources = Vec::new();
    for diagnostic in &evaluation.diagnostics {
        for event in array(spec, "events").unwrap_or(&[]) {
            let Some(id) = text(event, "id") else { continue };
            if strings(get(diagnostic, "event_ids")).iter().any(|item| item == id) {
                if let Some(source) = text(event, "source") {
                    diagnostic_sources.push(source.to_owned());
                }
            }
        }
        for location in array(diagnostic, "locations").unwrap_or(&[]) {
            if let Some(source) = text(location, "collection").and_then(location_source) {
                diagnostic_sources.push(source.to_owned());
            }
        }
    }
    let attributed = if diagnostic_sources.is_empty() { covered.clone() } else { dimensions_for_sources(diagnostic_sources) };
    let mut dimensions = BTreeMap::new();
    for dimension in DIMENSIONS {
        let exact_status = exact.get(dimension).copied().unwrap_or("unknown");
        let status = if !covered.contains(dimension) {
            exact_status
        } else if verdict == "nonconforming" {
            exact_status
        } else if verdict == "different" {
            if outcomes_differ && attributed.contains(dimension) { "changed" } else { exact_status }
        } else if dimension == "filesystem" && (unknown_filesystem(left) || unknown_filesystem(right)) {
            exact_status
        } else if verdict == "unknown" && matches!(exact_status, "changed" | "added" | "removed") {
            exact_status
        } else if trace_covers(dimension, &sources, left, right) {
            trace_status
        } else {
            exact_status
        };
        dimensions.insert(dimension, status);
    }
    dimensions
}

fn location_source(collection: &str) -> Option<&'static str> {
    match collection {
        "frames" => Some("terminal_raw"),
        "rendered_frames" => Some("terminal_rendered"),
        "interaction_events" => Some("interaction"),
        "lifecycle" => Some("lifecycle"),
        "process_samples" => Some("process"),
        "filesystem_checkpoints" => Some("filesystem"),
        _ => None,
    }
}

fn trace_covers(dimension: &str, sources: &[String], left: &Capture, right: &Capture) -> bool {
    let any = |left_name: &str, right_name: &str| !array(&left.value, left_name).unwrap_or(&[]).is_empty() || !array(&right.value, right_name).unwrap_or(&[]).is_empty();
    let has = |source: &str| sources.iter().any(|item| item == source);
    match dimension {
        "terminal" => (!any("frames", "frames") && !source_truncated(left, "terminal_raw") && !source_truncated(right, "terminal_raw") || has("terminal_raw")) && (!any("rendered_frames", "rendered_frames") && !source_truncated(left, "terminal_rendered") && !source_truncated(right, "terminal_rendered") || has("terminal_rendered")),
        "interaction" => has("interaction"),
        "exit" => has("lifecycle"),
        "filesystem" => has("filesystem"),
        "process" => has("process"),
        _ => false,
    }
}

struct TraceEvaluation {
    result: Json,
    diagnostics: Vec<Json>,
}

fn evaluate_trace(left: &Capture, right: &Capture, spec: &Json) -> Result<TraceEvaluation, String> {
    admit_trace_spec(spec)?;
    let left_side = evaluate_trace_side(left, spec);
    let right_side = evaluate_trace_side(right, spec);
    let diagnostic = match (&left_side.diagnostic, &right_side.diagnostic) {
        (Some(value), _) => with_side(value, "left"),
        (None, Some(value)) => with_side(value, "right"),
        (None, None) => Null,
    };
    let outcomes = outcomes_differ(&left_side.result, &right_side.result);
    let left_status = text(&left_side.result, "status").unwrap_or("unknown");
    let right_status = text(&right_side.result, "status").unwrap_or("unknown");
    let verdict = if left_status == "unknown" || right_status == "unknown" {
        "unknown"
    } else if left_status == "pass" && right_status == "pass" {
        "equivalent"
    } else if outcomes {
        "different"
    } else {
        "nonconforming"
    };
    let mut diagnostics = Vec::new();
    if let Some(value) = left_side.diagnostic { diagnostics.push(value); }
    if let Some(value) = right_side.diagnostic { diagnostics.push(value); }
    Ok(TraceEvaluation {
        result: obj([("verdict", s(verdict)), ("left", left_side.result), ("right", right_side.result), ("diagnostic", diagnostic)]),
        diagnostics,
    })
}

struct SideEvaluation {
    result: Json,
    diagnostic: Option<Json>,
}

fn evaluate_trace_side(capture: &Capture, spec: &Json) -> SideEvaluation {
    let events = array(spec, "events").unwrap_or(&[]);
    let sources = events.iter().filter_map(|event| text(event, "source")).collect::<Vec<_>>();
    let scopes = dimensions_for_sources(sources.iter().map(|source| (*source).to_owned()));
    let incomplete = sources.iter().any(|source| source_truncated(capture, source)) || capture.unknowns.iter().any(|unknown| text(unknown, "scope").is_some_and(|scope| scopes.contains(scope)));
    if array(&capture.value, "event_journal").is_none_or(|items| items.is_empty()) {
        return SideEvaluation {
            result: side_result("unknown", Null, Vec::new(), Vec::new()),
            diagnostic: Some(diagnostic("journal", "Capture has no cross-source event journal.", Vec::new(), Vec::new())),
        };
    }
    let matched = match_records(capture, spec);
    if incomplete {
        let raw = match &matched {
            Ok(success) => success.raw.clone(),
            Err(failure) => array(&failure.result, "raw_trace").unwrap_or(&[]).to_vec(),
        };
        return SideEvaluation { result: side_result("unknown", Null, Vec::new(), raw), diagnostic: None };
    }
    match matched {
        Ok(success) => evaluate_matched(success, spec),
        Err(failure) => SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) },
    }
}

struct MatchedTrace {
    raw: Vec<Json>,
    locations: BTreeMap<String, Vec<Json>>,
}

struct TraceFailure {
    result: Json,
    diagnostic: Json,
}

fn match_records(capture: &Capture, spec: &Json) -> Result<MatchedTrace, TraceFailure> {
    let mut ignored_by_source: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut events_by_key: Vec<(String, Json)> = Vec::new();
    for event in array(spec, "events").unwrap_or(&[]) {
        let Some(source) = text(event, "source") else { continue };
        let ignored = string_list(get(event, "ignore_fields"));
        ignored_by_source.insert(source.to_owned(), ignored.clone());
        let key = format!("{source}\0{}", canonical(&omit_named(get(event, "exact"), &ignored)));
        events_by_key.retain(|(existing, _)| existing != &key);
        events_by_key.push((key, event.clone()));
    }
    let source_set = ignored_by_source.keys().cloned().collect::<BTreeSet<_>>();
    let mut raw = Vec::new();
    let mut locations: BTreeMap<String, Vec<Json>> = BTreeMap::new();
    for location in array(&capture.value, "event_journal").unwrap_or(&[]) {
        let Some((source, payload)) = project_location(&capture.value, location) else { continue };
        if !source_set.contains(source) {
            continue;
        }
        let ignored = ignored_by_source.get(source).cloned().unwrap_or_default();
        let key = format!("{source}\0{}", canonical(&omit_named(&payload, &ignored)));
        let Some((_, event)) = events_by_key.iter().find(|(existing, _)| existing == &key) else {
            return Err(trace_failure("predicate", "Observed event does not match any declared exact predicate.", Vec::new(), vec![location_value(location)], &raw));
        };
        let id = text(event, "id").unwrap_or("").to_owned();
        let located = location_value(location);
        raw.push(obj([("event_id", s(&id)), ("location", located.clone())]));
        locations.entry(id).or_default().push(located);
    }
    Ok(MatchedTrace { raw, locations })
}

fn evaluate_matched(trace: MatchedTrace, spec: &Json) -> SideEvaluation {
    if let Some(failure) = cardinality_failure(&trace, spec) {
        return SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) };
    }
    let language = get(spec, "language");
    if text(language, "kind") == Some("partial_order") {
        return evaluate_partial_order(trace, language);
    }
    let ids = trace.raw.iter().filter_map(|item| text(item, "event_id").map(str::to_owned)).collect::<Vec<_>>();
    let evaluation = evaluate_finite_trace(&ids, language);
    if evaluation.variant.is_none() {
        let locations = evaluation.location_indexes.iter().filter_map(|index| trace.raw.get(*index).map(|item| get(item, "location").clone())).collect();
        let failure = trace_failure("trace", "Observed events do not match any finite trace variant.", evaluation.event_ids, locations, &trace.raw);
        return SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) };
    }
    let variant = evaluation.variant.unwrap_or_default();
    SideEvaluation {
        result: side_result("pass", s(&variant), vec![s(&format!("variant:{variant}"))], trace.raw),
        diagnostic: None,
    }
}

fn cardinality_failure(trace: &MatchedTrace, spec: &Json) -> Option<TraceFailure> {
    for event in array(spec, "events").unwrap_or(&[]) {
        let id = text(event, "id").unwrap_or("");
        let (minimum, maximum) = cardinality(get(event, "cardinality"));
        let locations = trace.locations.get(id).cloned().unwrap_or_default();
        if locations.len() < minimum || locations.len() > maximum {
            return Some(trace_failure("cardinality", &format!("{id} observed {} times; expected {minimum}..{maximum}.", locations.len()), vec![id.to_owned()], locations, &trace.raw));
        }
    }
    None
}

fn evaluate_partial_order(trace: MatchedTrace, language: &Json) -> SideEvaluation {
    let mut failures = Vec::new();
    let mut satisfied = Vec::new();
    for edge in array(language, "happens_before").unwrap_or(&[]) {
        let before = text(edge, "before").unwrap_or("");
        let after = text(edge, "after").unwrap_or("");
        let before_locations = trace.locations.get(before).cloned().unwrap_or_default();
        let after_locations = trace.locations.get(after).cloned().unwrap_or_default();
        let last_before = before_locations.last().cloned();
        let first_after = after_locations.first().cloned();
        if last_before.is_none() && first_after.is_some() {
            failures.push((format!("{before} is required when {after} occurs."), vec![before.to_owned(), after.to_owned()], vec![first_after.unwrap()]));
        } else if last_before.as_ref().zip(first_after.as_ref()).is_some_and(|(before_location, after_location)| order_key(before_location) >= order_key(after_location)) {
            failures.push((format!("{before} must happen before {after}."), vec![before.to_owned(), after.to_owned()], vec![last_before.unwrap(), first_after.unwrap()]));
        } else {
            satisfied.push(s(&format!("happens_before:{before}:{after}")));
        }
    }
    for edge in array(language, "not_before").unwrap_or(&[]) {
        let event = text(edge, "event").unwrap_or("");
        let anchor = text(edge, "anchor").unwrap_or("");
        let events = trace.locations.get(event).cloned().unwrap_or_default();
        let anchors = trace.locations.get(anchor).cloned().unwrap_or_default();
        let first_event = events.first().cloned();
        let first_anchor = anchors.first().cloned();
        if first_event.is_some() && first_anchor.is_none() {
            failures.push((format!("{anchor} is required when {event} occurs."), vec![event.to_owned(), anchor.to_owned()], vec![first_event.unwrap()]));
        } else if first_event.as_ref().zip(first_anchor.as_ref()).is_some_and(|(event_location, anchor_location)| order_key(event_location) < order_key(anchor_location)) {
            failures.push((format!("{event} must not occur before {anchor}."), vec![event.to_owned(), anchor.to_owned()], vec![first_event.unwrap()]));
        } else {
            satisfied.push(s(&format!("not_before:{event}:{anchor}")));
        }
    }
    if !failures.is_empty() {
        let message = failures.iter().map(|(message, _, _)| message.as_str()).collect::<Vec<_>>().join(" ");
        let event_ids = unique_strings(failures.iter().flat_map(|(_, ids, _)| ids.clone()));
        let locations = unique_locations(failures.into_iter().flat_map(|(_, _, locations)| locations));
        let failure = trace_failure("edge", &message, event_ids, locations, &trace.raw);
        return SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) };
    }
    if let Some(failure) = boundary_failure(&trace, language, "prefix") {
        return SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) };
    }
    if let Some(failure) = boundary_failure(&trace, language, "suffix") {
        return SideEvaluation { result: failure.result, diagnostic: Some(failure.diagnostic) };
    }
    for group in array(language, "unordered_groups").unwrap_or(&[]) {
        satisfied.push(s(&format!("unordered:{}", strings(get(group, "events")).join(":"))));
    }
    let prefix = strings(get(language, "prefix"));
    let suffix = strings(get(language, "suffix"));
    if !prefix.is_empty() {
        satisfied.push(s(&format!("prefix:{}", prefix.join(":"))));
    }
    if !suffix.is_empty() {
        satisfied.push(s(&format!("suffix:{}", suffix.join(":"))));
    }
    SideEvaluation { result: side_result("pass", Null, satisfied, trace.raw), diagnostic: None }
}

fn boundary_failure(trace: &MatchedTrace, language: &Json, kind: &str) -> Option<TraceFailure> {
    let expected = strings(get(language, kind));
    let ids = trace.raw.iter().filter_map(|item| text(item, "event_id").map(str::to_owned)).collect::<Vec<_>>();
    let actual = if kind == "prefix" {
        ids.iter().take(expected.len()).cloned().collect::<Vec<_>>()
    } else if expected.is_empty() {
        Vec::new()
    } else {
        ids.iter().skip(ids.len().saturating_sub(expected.len())).cloned().collect()
    };
    if canonical(&Arr(actual.iter().map(|id| s(id)).collect())) == canonical(&Arr(expected.iter().map(|id| s(id)).collect())) {
        return None;
    }
    let locations = if kind == "prefix" {
        trace.raw.iter().take(expected.len()).map(|item| get(item, "location").clone()).collect()
    } else {
        trace.raw.iter().skip(trace.raw.len().saturating_sub(expected.len())).map(|item| get(item, "location").clone()).collect()
    };
    Some(trace_failure(kind, &format!("Observed trace does not satisfy the declared {kind}."), expected, locations, &trace.raw))
}

struct FiniteEvaluation {
    variant: Option<String>,
    event_ids: Vec<String>,
    location_indexes: Vec<usize>,
}

fn evaluate_finite_trace(ids: &[String], language: &Json) -> FiniteEvaluation {
    let mut best_prefix = None;
    let mut event_ids = Vec::new();
    let mut location_indexes = Vec::new();
    let mut record = |offset: usize, missing: Vec<String>, unexpected: Vec<(String, usize)>| {
        if best_prefix.is_none_or(|current| offset > current) {
            best_prefix = Some(offset);
            event_ids.clear();
            location_indexes.clear();
        }
        if best_prefix != Some(offset) {
            return;
        }
        for id in missing {
            if !event_ids.contains(&id) {
                event_ids.push(id);
            }
        }
        for (id, index) in unexpected {
            if !event_ids.contains(&id) {
                event_ids.push(id);
            }
            if !location_indexes.contains(&index) {
                location_indexes.push(index);
            }
        }
    };
    for variant in array(language, "variants").unwrap_or(&[]) {
        let tokens = array(variant, "trace").unwrap_or(&[]);
        let mut offset = 0usize;
        let mut mismatched = false;
        for token in tokens {
            let expected = token_ids(token);
            let actual = ids.get(offset..offset.saturating_add(expected.len())).unwrap_or(&[]);
            let mut remaining: Vec<(String, usize)> = Vec::new();
            for id in &expected {
                if let Some((_, count)) = remaining.iter_mut().find(|(name, _)| name == id) {
                    *count += 1;
                } else {
                    remaining.push((id.clone(), 1));
                }
            }
            let mut unexpected = Vec::new();
            for (index, id) in actual.iter().enumerate() {
                match remaining.iter_mut().find(|(name, count)| name == id && *count > 0) {
                    Some((_, count)) => *count -= 1,
                    None => unexpected.push((id.clone(), offset + index)),
                }
            }
            let missing = remaining.into_iter().flat_map(|(id, count)| std::iter::repeat_n(id, count)).collect::<Vec<_>>();
            if !missing.is_empty() || !unexpected.is_empty() || actual.len() < expected.len() {
                let omitted = finite_omissions(ids, tokens);
                record(offset, omitted.clone().unwrap_or(missing), if omitted.is_some() { Vec::new() } else { unexpected });
                mismatched = true;
                break;
            }
            offset += expected.len();
        }
        if mismatched {
            continue;
        }
        if offset == ids.len() {
            return FiniteEvaluation { variant: text(variant, "id").map(str::to_owned), event_ids: Vec::new(), location_indexes: Vec::new() };
        }
        if let Some(id) = ids.get(offset) {
            record(offset, Vec::new(), vec![(id.clone(), offset)]);
        }
    }
    FiniteEvaluation { variant: None, event_ids, location_indexes }
}

fn finite_omissions(ids: &[String], tokens: &[Json]) -> Option<Vec<String>> {
    let mut observed = 0usize;
    let mut missing = Vec::new();
    for token in tokens {
        let mut remaining: Vec<(String, usize)> = Vec::new();
        for id in token_ids(token) {
            if let Some((_, count)) = remaining.iter_mut().find(|(name, _)| name == &id) {
                *count += 1;
            } else {
                remaining.push((id, 1));
            }
        }
        while observed < ids.len() {
            let id = &ids[observed];
            let Some((_, count)) = remaining.iter_mut().find(|(name, count)| name == id && *count > 0) else { break };
            *count -= 1;
            observed += 1;
        }
        for (id, count) in remaining {
            for _ in 0..count {
                missing.push(id.clone());
            }
        }
    }
    (observed == ids.len() && !missing.is_empty()).then_some(missing)
}

fn token_ids(token: &Json) -> Vec<String> {
    if let Some(id) = token.text().ok() {
        vec![id.to_owned()]
    } else {
        strings(get(token, "unordered"))
    }
}

fn project_location(capture: &Json, location: &Json) -> Option<(&'static str, Json)> {
    let collection = text(location, "collection")?;
    let index = integer_value(get(location, "index"))? as usize;
    match collection {
        "frames" => array(capture, "frames")?.get(index).map(|frame| ("terminal_raw", raw_terminal_observation(frame))),
        "rendered_frames" => array(capture, "rendered_frames")?.get(index).cloned().map(|frame| ("terminal_rendered", frame)),
        "interaction_events" => array(capture, "interaction_events")?.get(index).cloned().map(|event| ("interaction", event)),
        "lifecycle" if index == 0 => Some(("lifecycle", prepend_key("event", s("exit"), get(capture, "exit")))),
        "lifecycle" if index == 1 => Some(("lifecycle", prepend_key("event", s("settlement"), get(capture, "settlement")))),
        "process_samples" => array(capture, "process_samples")?.get(index).cloned().map(|sample| ("process", sample)),
        "filesystem_checkpoints" => array(capture, "filesystem_checkpoints")?.get(index).cloned().map(|checkpoint| ("filesystem", checkpoint)),
        _ => None,
    }
}

fn admit_trace_spec(spec: &Json) -> Result<(), String> {
    if !matches!(spec, Obj(_)) {
        return Err(input_error(vec![issue(&["trace_spec"], "invalid_type", "trace_spec must be an object", None, None)]));
    }
    let events = array(spec, "events").ok_or_else(|| input_error(vec![issue(&["trace_spec", "events"], "invalid_type", "trace_spec.events must be an array", None, None)]))?;
    if events.is_empty() {
        return Err(input_error(vec![issue(&["trace_spec", "events"], "too_small", "trace_spec.events must contain at least one item", None, None)]));
    }
    let mut ids = BTreeSet::new();
    for (index, event) in events.iter().enumerate() {
        let id = text(event, "id").unwrap_or("");
        if !identifier_ok(id) || !ids.insert(id.to_owned()) {
            return Err(input_error(vec![issue(&["trace_spec", "events", &index.to_string(), "id"], "invalid_value", "event ids must be unique identifiers", None, None)]));
        }
        if !SOURCES.contains(&text(event, "source").unwrap_or("")) {
            return Err(input_error(vec![issue(&["trace_spec", "events", &index.to_string(), "source"], "invalid_value", "event source is not a process observation source", None, None)]));
        }
    }
    let language = get(spec, "language");
    match text(language, "kind") {
        Some("partial_order" | "finite_traces") => Ok(()),
        _ => Err(input_error(vec![issue(&["trace_spec", "language", "kind"], "invalid_value", "trace_spec.language.kind must be partial_order or finite_traces", None, None)])),
    }
}

fn outcomes_differ(left: &Json, right: &Json) -> bool {
    text(left, "status") != text(right, "status")
        || array(left, "raw_trace").map(|items| items.len()) != array(right, "raw_trace").map(|items| items.len())
        || array(left, "raw_trace").unwrap_or(&[]).iter().zip(array(right, "raw_trace").unwrap_or(&[])).any(|(left, right)| text(left, "event_id") != text(right, "event_id"))
}

fn side_result(status: &str, matched: Json, satisfied: Vec<Json>, raw: Vec<Json>) -> Json {
    obj([("satisfied_constraints", Arr(satisfied)), ("raw_trace", Arr(raw)), ("status", s(status)), ("matched_variant", matched)])
}

fn diagnostic(kind: &str, message: &str, event_ids: Vec<String>, locations: Vec<Json>) -> Json {
    obj([("kind", s(kind)), ("message", s(message)), ("event_ids", Arr(event_ids.into_iter().map(|id| s(&id)).collect())), ("locations", Arr(locations))])
}

fn with_side(diagnostic: &Json, side: &str) -> Json {
    obj([
        ("kind", get(diagnostic, "kind").clone()),
        ("side", s(side)),
        ("message", get(diagnostic, "message").clone()),
        ("event_ids", get(diagnostic, "event_ids").clone()),
        ("locations", get(diagnostic, "locations").clone()),
    ])
}

fn trace_failure(kind: &str, message: &str, event_ids: Vec<String>, locations: Vec<Json>, raw: &[Json]) -> TraceFailure {
    TraceFailure {
        result: side_result("fail", Null, Vec::new(), raw.to_vec()),
        diagnostic: diagnostic(kind, message, event_ids, locations),
    }
}

fn cardinality(value: &Json) -> (usize, usize) {
    match text(value, "kind").unwrap_or("required") {
        "optional" => (0, 1),
        "exact" => {
            let count = integer_value(get(value, "count")).unwrap_or(0) as usize;
            (count, count)
        }
        "range" => (integer_value(get(value, "min")).unwrap_or(0) as usize, integer_value(get(value, "max")).unwrap_or(0) as usize),
        _ => (1, 1),
    }
}

fn order_key(location: &Json) -> u64 {
    integer_value(get(location, "capture_order")).unwrap_or(0)
}

fn location_value(value: &Json) -> Json {
    obj([("collection", get(value, "collection").clone()), ("index", get(value, "index").clone()), ("capture_order", get(value, "capture_order").clone())])
}

fn make_evidence(parameters: Json, result: Json, limitations: &[String], locations: Vec<Json>, links: Vec<String>) -> Result<Json, String> {
    let identity = obj([("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))]);
    let subject = obj([("identity", identity.clone()), ("name", Null), ("local_path", Null)]);
    let provider = obj([("id", s("rea-process")), ("name", s("REA process capture")), ("version", s("3"))]);
    let link_json = Arr(links.iter().map(|id| s(id)).collect());
    let limitation_json = Arr(limitations.iter().map(|item| s(item)).collect());
    let location_json = Arr(locations);
    let semantic = obj([
        ("subject", identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.process-comparison")),
        ("operation", s("compare_process_captures")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", s("derived")),
        ("authority", s("analyst-inference")),
        ("environment", Null),
        ("limitations", limitation_json.clone()),
        ("relationship_coverage", Null),
        ("locations", location_json.clone()),
        ("evidence_links", link_json.clone()),
    ]);
    let digest = crate::evidence_bundle::digest_json(&semantic)?;
    Ok(obj([
        ("evidence_id", s(&format!("ev_{digest}"))),
        ("evidence_format", Num("2".into())),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.process-comparison")),
        ("operation", s("compare_process_captures")),
        ("parameters", get(&semantic, "parameters").clone()),
        ("raw_result", Null),
        ("normalized_result", get(&semantic, "normalized_result").clone()),
        ("confidence", s("derived")),
        ("authority", s("analyst-inference")),
        ("environment", Null),
        ("limitations", limitation_json),
        ("relationship_coverage", Null),
        ("locations", location_json),
        ("evidence_links", link_json),
    ]))
}

fn unknown_question(question: &str, supporting: &[String], contradicting: &[String]) -> Json {
    obj([
        ("question", s(question)),
        ("severity", s("high")),
        ("domain", s("process-comparison")),
        ("supporting_evidence_ids", Arr(supporting.iter().map(|id| s(id)).collect())),
        ("contradicting_evidence_ids", Arr(contradicting.iter().map(|id| s(id)).collect())),
        ("required_authority", s("controlled-replay")),
        ("required_confidence", s("observed")),
        ("required_environment", Null),
        ("recommended_probes", Arr(vec![obj([("operation", s("capture_process_scenario")), ("rationale", s("Repeat both scenarios under the same controlled environment."))])])),
        ("relationships", Arr(Vec::new())),
    ])
}

fn retain_sources(records: &[&Json]) -> Result<(), String> {
    let mut retained = Vec::new();
    for record in records {
        let id = text(record, "evidence_id").unwrap_or("");
        if retained.iter().any(|existing: &Json| text(existing, "evidence_id") == Some(id)) {
            continue;
        }
        retained.push((*record).clone());
    }
    crate::evidence_bundle::retain_session_evidence(retained, Vec::new()).map(|_| ())
}

fn resolve(value: &Json) -> Result<Record, String> {
    if has(value, "evidence_format") {
        return authenticate(value);
    }
    match text(value, "kind") {
        Some("retained-evidence") => {
            reject_unknown_keys(value, &["kind", "evidence_id"], "Unrecognized key in retained Evidence reference")?;
            let id = value.get("evidence_id").map_err(|_| input_error(vec![issue(&["evidence_id"], "invalid_type", "Evidence ID is invalid", None, None)]))?.text().map_err(|_| input_error(vec![issue(&["evidence_id"], "invalid_type", "Evidence ID is invalid", None, None)]))?;
            if !evidence_id_ok(id) {
                return Err(input_error(vec![issue(&["evidence_id"], "invalid_value", "Evidence ID is invalid", None, None)]));
            }
            let records = session_records()?;
            let Some(record) = records.into_iter().find(|record| text(record, "evidence_id") == Some(id)) else {
                return Err(reference_error(id));
            };
            authenticate(&record)
        }
        Some("evidence-file") => {
            reject_unknown_keys(value, &["kind", "path", "evidence_id"], "Unrecognized key in Evidence file reference")?;
            let path = value.get("path").and_then(Json::text).map_err(|_| input_error(vec![issue(&["path"], "invalid_type", "Evidence file path must be an absolute local path", None, None)]))?;
            if path.is_empty() || path.contains('\0') || !Path::new(path).is_absolute() {
                return Err(input_error(vec![issue(&["path"], "invalid_value", "Evidence file path must be an absolute local path", None, None)]));
            }
            let requested = match value.get("evidence_id") {
                Err(_) => None,
                Ok(item) => {
                    let id = item.text().map_err(|_| input_error(vec![issue(&["evidence_id"], "invalid_type", "Evidence ID is invalid", None, None)]))?;
                    if !evidence_id_ok(id) {
                        return Err(input_error(vec![issue(&["evidence_id"], "invalid_value", "Evidence ID is invalid", None, None)]));
                    }
                    Some(id.to_owned())
                }
            };
            let records = read_evidence_file(path)?;
            let selected = match &requested {
                Some(id) => records.into_iter().find(|record| text(record, "evidence_id") == Some(id)),
                None if records.len() == 1 => records.into_iter().next(),
                None => return Err(input_error(vec![issue(&["path"], "invalid_value", "Evidence file contains multiple records; select evidence_id", None, None)])),
            };
            let Some(record) = selected else {
                let message = requested.map(|id| format!("Evidence {id} is not in the selected file")).unwrap_or_else(|| "Evidence file contains no records".into());
                return Err(input_error(vec![issue(&["path"], "invalid_value", &message, None, None)]));
            };
            authenticate(&record)
        }
        Some(other) => Err(input_error(vec![issue(&["kind"], "invalid_value", &format!("Unsupported Evidence reference kind {other}"), None, None)])),
        None => Err(input_error(vec![issue(&[], "invalid_type", "Expected complete Evidence or an Evidence reference", None, None)])),
    }
}

fn authenticate(value: &Json) -> Result<Record, String> {
    let required = ["evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"];
    if !matches!(value, Obj(_)) || required.iter().any(|key| !has(value, key)) {
        return Err(integrity_error("Evidence record does not match the record schema", "evidence", None));
    }
    if let Obj(fields) = value {
        if ordered_keys(fields).iter().any(|key| !required.contains(&key.as_str()) && !matches!(key.as_str(), "caller_input_path" | "caller_input_paths")) {
            return Err(integrity_error("Evidence record does not match the record schema", "evidence", None));
        }
    }
    if integer_value(get(value, "evidence_format")) != Some(2) {
        return Err(integrity_error("Evidence format is unsupported", "evidence", None));
    }
    let Some(id) = text(value, "evidence_id") else { return Err(integrity_error("Evidence ID is invalid", "evidence", None)) };
    if !evidence_id_ok(id) {
        return Err(integrity_error("Evidence ID is invalid", "evidence", None));
    }
    let subject = get(value, "subject");
    if !matches!(subject, Obj(_)) || !matches!(get(subject, "identity"), Obj(_)) {
        return Err(integrity_error("Evidence subject does not match its schema", "evidence", None));
    }
    let provider = get(value, "provider");
    if !keys_are(provider, &["id", "name", "version"]) || text(provider, "id").is_none_or(str::is_empty) || text(provider, "name").is_none_or(str::is_empty) || !(text(provider, "version").is_some() || get(provider, "version") == &Null) {
        return Err(integrity_error("Evidence provider does not match its schema", "evidence", None));
    }
    if text(value, "predicate_type").is_none_or(str::is_empty) || text(value, "operation").is_none_or(str::is_empty) || !matches!(get(value, "parameters"), Obj(_)) {
        return Err(integrity_error("Evidence record does not match the record schema", "evidence", None));
    }
    if !matches!(get(value, "confidence"), Str(item) if matches!(item.as_str(), "observed" | "derived" | "inferred")) || !matches!(get(value, "authority"), Str(item) if matches!(item.as_str(), "shipped-artifact" | "controlled-replay" | "historical-reference" | "external-service" | "analyst-inference")) {
        return Err(integrity_error("Evidence record does not match the record schema", "evidence", None));
    }
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".into(), get(subject, "identity").clone());
    for key in ["provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"] {
        semantic.insert((*key).into(), get(value, key).clone());
    }
    let digest = crate::evidence_bundle::digest_json(&Obj(semantic.into()))?;
    if format!("ev_{digest}") != id {
        return Err(integrity_error(&format!("Evidence semantic identifier does not match its record: {id}"), "evidence", None));
    }
    Ok(Record { value: value.clone(), id: id.to_owned() })
}

fn session_records() -> Result<Vec<Json>, String> {
    let value = crate::evidence_bundle::call("get_evidence_bundle", &Obj(JsonObject::new()))?;
    Ok(array(get(&value, "result"), "records").unwrap_or(&[]).to_vec())
}

fn read_evidence_file(path: &str) -> Result<Vec<Json>, String> {
    let candidate = Path::new(path);
    let metadata = fs::symlink_metadata(candidate).map_err(|error| integrity_error(&format!("{path}: {error}"), "evidence", None))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(integrity_error(&format!("Selected Evidence source is not a regular file: {path}"), "evidence", None));
    }
    let source = fs::read_to_string(candidate).map_err(|error| integrity_error(&format!("{path}: {error}"), "evidence", None))?;
    let parsed = crate::parse(&source).map_err(|error| integrity_error(&format!("Evidence source is not valid JSON: {error}"), "evidence", None))?;
    if has(&parsed, "evidence_id") {
        return Ok(vec![parsed]);
    }
    let records = array(&parsed, "records").ok_or_else(|| integrity_error("Expected an Evidence bundle with a records array", "evidence", None))?.to_vec();
    for record in &records {
        authenticate(record)?;
    }
    Ok(records)
}

fn input_error(issues: Vec<Json>) -> String {
    obj([
        ("error", obj([
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(INPUT_MESSAGE)),
            ("retryable", Bool(false)),
            ("remediation", obj([("action", s(REMEDIATION))])),
            ("recovery", obj([("kind", s("inspect_input_contract")), ("operation", s("compare_process_captures"))])),
            ("details", obj([("operation", s("compare_process_captures")), ("issues", Arr(issues))])),
        ])),
    ]).string()
}

fn integrity_error(reason: &str, side: &str, issue_path: Option<Vec<&str>>) -> String {
    let mut details = vec![("reason", s(reason)), ("side", s(side))];
    if let Some(path) = issue_path {
        details.push(("issue_path", Arr(path.into_iter().map(s).collect())));
    }
    obj([
        ("error", obj([
            ("code", s("evidence_integrity_mismatch")),
            ("category", s("integrity_mismatch")),
            ("message", s(INTEGRITY_MESSAGE)),
            ("retryable", Bool(false)),
            ("remediation", obj([("action", s(INTEGRITY_MESSAGE))])),
            ("details", obj(details)),
        ])),
    ]).string()
}

fn reference_error(id: &str) -> String {
    let message = format!("Evidence {id} is not available from the selected source. Supply complete inline Evidence, re-run its producer, or select/import its bundle before using this reference.");
    obj([
        ("error", obj([
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", obj([("action", s("Use an exact Evidence reference available from the selected source, supply the complete inline Evidence, re-run its producer, or select/import its Evidence bundle. reset_investigation clears retained records; close_binary preserves them."))])),
            ("details", obj([
                ("evidence_id", s(id)),
                ("reason", s("missing")),
                ("expected", Null),
                ("actual", Null),
            ])),
        ])),
    ]).string()
}

fn issue(path: &[&str], reason: &str, message: &str, expected: Option<Json>, observed: Option<Json>) -> Json {
    let mut fields = vec![("path", Arr(path.iter().copied().map(s).collect())), ("reason", s(reason)), ("message", s(message))];
    if let Some(expected) = expected {
        fields.push(("expected", expected));
    }
    if let Some(observed) = observed {
        fields.push(("observed", observed));
    }
    obj(fields)
}

fn differing_contract_fields(left: &Json, right: &Json) -> Vec<String> {
    let mut keys = container_keys(left).unwrap_or_default();
    for key in container_keys(right).unwrap_or_default() {
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.retain(|key| !has(left, key) || !has(right, key) || !same_json(get(left, key), get(right, key)));
    keys.sort_by(|left, right| utf16_cmp(left, right));
    keys
}

fn parse_iso_ms(value: &str) -> Option<i128> {
    let (date, time) = value.split_once('T')?;
    let mut dates = date.split('-');
    let year = dates.next()?.parse::<i64>().ok()?;
    let month = dates.next()?.parse::<i64>().ok()?;
    let day = dates.next()?.parse::<i64>().ok()?;
    let time = time.strip_suffix('Z').or_else(|| time.split_once('+').map(|parts| parts.0)).unwrap_or(time);
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut clock = clock.split(':');
    let hour = clock.next()?.parse::<i64>().ok()?;
    let minute = clock.next()?.parse::<i64>().ok()?;
    let second = clock.next()?.parse::<i64>().ok()?;
    let millis = if fraction.is_empty() { 0 } else { format!("{fraction:0<3}").get(..3)?.parse::<i64>().ok()? };
    let mut year_shift = year;
    if month <= 2 {
        year_shift -= 1;
    }
    let era = if year_shift >= 0 { year_shift } else { year_shift - 399 } / 400;
    let year_of_era = year_shift - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    Some(((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000 + millis) as i128)
}

fn reject_unknown_keys(value: &Json, allowed: &[&str], message: &str) -> Result<(), String> {
    if let Obj(fields) = value {
        if ordered_keys(fields).iter().any(|key| !allowed.contains(&key.as_str())) {
            return Err(input_error(vec![issue(&[], "invalid_value", message, None, None)]));
        }
    }
    Ok(())
}

fn omit_keys(value: &Json, keys: &[&str]) -> Json {
    let Obj(fields) = value else { return value.clone() };
    let mut out = JsonObject::new();
    for key in ordered_keys(fields) {
        if keys.contains(&key.as_str()) {
            continue;
        }
        if let Some(item) = fields.get(&key) {
            out.insert(key, item.clone());
        }
    }
    Obj(out)
}

fn omit_named(value: &Json, keys: &[String]) -> Json {
    if keys.is_empty() || !matches!(value, Obj(_)) {
        return value.clone();
    }
    let names = keys.iter().map(String::as_str).collect::<Vec<_>>();
    omit_keys(value, &names)
}

fn prepend_key(key: &str, field: Json, value: &Json) -> Json {
    let mut out = JsonObject::new();
    out.insert(key.to_owned(), field);
    if let Obj(fields) = value {
        for existing in ordered_keys(fields) {
            if existing == key {
                continue;
            }
            if let Some(item) = fields.get(&existing) {
                out.insert(existing, item.clone());
            }
        }
    }
    Obj(out)
}

fn ordered_keys(fields: &JsonObject) -> Vec<String> {
    let mut keys = Vec::new();
    for key in &fields.order {
        if fields.map.contains_key(key) && !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    for key in fields.map.keys() {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    keys
}

fn locations_of(record: &Json) -> Vec<Json> {
    array(record, "locations").unwrap_or(&[]).to_vec()
}

fn strings(value: &Json) -> Vec<String> {
    array(value, "").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

fn unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

fn unique_locations(values: impl IntoIterator<Item = Json>) -> Vec<Json> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for value in values {
        let key = format!("{}:{}", text(&value, "collection").unwrap_or(""), text(&value, "index").unwrap_or(""));
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(value);
    }
    out
}

fn identifier_ok(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => chars.all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')),
        _ => false,
    }
}

fn evidence_id_ok(value: &str) -> bool {
    value.starts_with("ev_") && value.len() == 67 && value[3..].bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn keys_are(value: &Json, expected: &[&str]) -> bool {
    matches!(value, Obj(fields) if fields.len() == expected.len() && expected.iter().all(|key| fields.contains_key(*key)))
}

fn integer_value(value: &Json) -> Option<u64> {
    match value {
        Num(raw) if !raw.contains('.') && !raw.contains('e') && !raw.contains('E') && !raw.starts_with('-') => raw.parse().ok(),
        _ => None,
    }
}

fn utf16_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn same_json(left: &Json, right: &Json) -> bool {
    canonical(left) == canonical(right)
}

fn canonical(value: &Json) -> String {
    crate::evidence_bundle::canonical_json(value)
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    get(value, key).text().ok()
}

fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    if key.is_empty() {
        return value.array().ok().map(Vec::as_slice);
    }
    get(value, key).array().ok().map(Vec::as_slice)
}

fn s(value: &str) -> Json {
    Str(value.to_owned())
}

fn obj<I, K>(fields: I) -> Json
where
    I: IntoIterator<Item = (K, Json)>,
    K: Into<String>,
{
    Obj(fields.into_iter().map(|(key, value)| (key.into(), value)).collect())
}
