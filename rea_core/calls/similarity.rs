//! Semantic similarity between two function dossiers.
//!
//! Four signal families are scored independently on a [0,1] scale: the shape
//! of the control-flow graph, the histogram of normalized opcode classes, the
//! set of referenced literals, and the call neighbourhood. Each family that
//! was not observed leaves the aggregate undefined for that family and lowers
//! the reported coverage instead of counting as agreement, so a pair of
//! functions that share nothing but their shape never scores as equivalent on
//! the strength of the families that were never read.
//!
//! The aggregate is a weighted mean over the observed families and the
//! coverage is the share of the total weight those families carry. The
//! threshold is fixed and reported with the score, so a reader can see the
//! number that produced the verdict rather than a bare label.

use crate::Json;
use crate::Json::*;
use std::collections::BTreeMap;
use super::{number, object, strings};

/// The weight every signal family carries in the aggregate score. The weights
/// sum to one, so the aggregate is a weighted mean over the observed families.
const FAMILY_WEIGHTS: &[(&str, f64)] = &[
    ("cfg_shape", 0.25),
    ("opcode_histogram", 0.35),
    ("literal_set", 0.20),
    ("call_neighbourhood", 0.20),
];

/// Two functions whose aggregate score reaches this threshold are reported as
/// equivalent under the families that were observed.
const EQUIVALENCE_THRESHOLD: f64 = 0.75;

/// The standing caveat that travels with every similarity score.
pub(super) const MODEL_LIMITATION: &str = "The similarity score is a weighted agreement over the signal families that were observed; it is not a proof of behavioral equivalence, and a family that was not observed lowers the reported confidence instead of counting as agreement.";

struct CfgShape {
    blocks: u64,
    edges: u64,
    degrees: BTreeMap<u64, u64>,
    size_buckets: BTreeMap<u64, u64>,
}

struct Side {
    cfg: Option<CfgShape>,
    opcodes: Option<BTreeMap<String, u64>>,
    literals: Option<BTreeMap<String, u64>>,
    callees: Option<BTreeMap<String, u64>>,
    callers: Option<BTreeMap<String, u64>>,
    observations: usize,
}

struct Family {
    name: &'static str,
    weight: f64,
    score: Option<f64>,
    detail: String,
}

/// The similarity dimension of a function comparison.
///
/// The dimension carries the aggregate score, the coverage that produced it,
/// the confidence that follows from the coverage, and the per-family scores
/// the aggregate was built from.
pub(super) fn similarity_dimension(
    left: &super::FunctionSnapshot,
    right: &super::FunctionSnapshot,
    links: &[String],
) -> Result<Json, String> {
    let left_side = describe(&left.dossier);
    let right_side = describe(&right.dossier);
    let families = [
        family("cfg_shape", 0.25, cfg_family(&left_side, &right_side)),
        family("opcode_histogram", 0.35, opcode_family(&left_side, &right_side)),
        family("literal_set", 0.20, literal_family(&left_side, &right_side)),
        family("call_neighbourhood", 0.20, call_family(&left_side, &right_side)),
    ];
    let total_weight = families.iter().map(|item| item.weight).sum::<f64>();
    let observed_weight = families.iter().filter(|item| item.score.is_some()).map(|item| item.weight).sum::<f64>();
    let coverage = if total_weight > 0.0 { observed_weight / total_weight } else { 0.0 };
    let score = if observed_weight > 0.0 {
        families.iter().filter_map(|item| item.score.map(|value| item.weight * value)).sum::<f64>() / observed_weight
    } else {
        0.0
    };
    let observed = families.iter().filter(|item| item.score.is_some()).count();
    let (status, conclusion, verdict) = if observed == 0 {
        ("unknown", "unresolved_branch", "unresolved")
    } else if score >= EQUIVALENCE_THRESHOLD {
        ("unchanged", "derived_relationship", "equivalent")
    } else {
        ("changed", "derived_relationship", "different")
    };
    let confidence = if observed == 0 {
        "none"
    } else if coverage >= 0.999 {
        "high"
    } else if coverage >= 0.60 {
        "medium"
    } else {
        "low"
    };
    let mut limitations = vec![MODEL_LIMITATION.to_owned()];
    if observed < families.len() {
        let missing = families.iter().filter(|item| item.score.is_none()).map(|item| item.name).collect::<Vec<_>>().join(", ");
        limitations.push(format!(
            "Only {observed} of the {} signal families were observed; the unobserved families were {} and the score covers the rest of the model weight.",
            families.len(),
            missing
        ));
    }
    for (side, snapshot) in [("Left", left), ("Right", right)] {
        let discovery = super::evidence_ops::call_discovery_status(snapshot.coverage.as_ref());
        if discovery != "complete" {
            limitations.push(format!(
                "{side}: static direct-call discovery is {discovery}, so the call neighbourhood of this side is read from an incomplete caller set."
            ));
        }
    }
    limitations.sort();
    limitations.dedup();
    let left_digest = super::sha256_hex(super::canonical_json(&descriptor_json(&left_side))?.as_bytes());
    let right_digest = super::sha256_hex(super::canonical_json(&descriptor_json(&right_side))?.as_bytes());
    let (left_digest, right_digest) = if status == "unknown" {
        (Null, Null)
    } else {
        (Str(left_digest), Str(right_digest))
    };
    let rows = families.iter().map(|item| {
        object(vec![
            ("family", Str(item.name.into())),
            ("weight", score_value(item.weight)),
            ("score", item.score.map(score_value).unwrap_or(Null)),
            ("status", Str(if item.score.is_some() { "observed" } else { "not-observed" }.into())),
            ("detail", Str(item.detail.clone())),
        ])
    }).collect::<Vec<_>>();
    let similarity = object(vec![
        ("score", score_value(score)),
        ("confidence", Str(confidence.into())),
        ("confidence_score", score_value(coverage)),
        ("coverage", score_value(coverage)),
        ("threshold", score_value(EQUIVALENCE_THRESHOLD)),
        ("verdict", Str(verdict.into())),
        ("families", Arr(rows)),
    ]);
    Ok(object(vec![
        ("dimension", Str("similarity".into())),
        ("status", Str(status.into())),
        ("left_count", number(left_side.observations)),
        ("right_count", number(right_side.observations)),
        ("left_digest", left_digest),
        ("right_digest", right_digest),
        ("text_delta", Null),
        ("conclusion_kind", Str(conclusion.into())),
        ("evidence_links", strings(links.to_vec())),
        ("limitations", strings(limitations)),
        ("similarity", similarity),
    ]))
}

fn family(name: &'static str, weight: f64, outcome: Option<(f64, String)>) -> Family {
    match outcome {
        Some((score, detail)) => Family { name, weight, score: Some(score), detail },
        None => Family { name, weight, score: None, detail: format!("The {name} family was not observed on both sides.") },
    }
}

fn describe(dossier: &Json) -> Side {
    let cfg = cfg_shape(dossier);
    let opcodes = opcode_histogram(dossier);
    let literals = literal_set(dossier);
    let calls = call_neighbourhood(dossier);
    let callees = calls.as_ref().map(|pair| pair.1.clone());
    let callers = calls.as_ref().map(|pair| pair.0.clone());
    let observations = cfg.as_ref().map(|shape| shape.blocks as usize).unwrap_or(0)
        + opcodes.as_ref().map(|counts| counts.values().sum::<u64>() as usize).unwrap_or(0)
        + literals.as_ref().map(|counts| counts.values().sum::<u64>() as usize).unwrap_or(0)
        + callees.as_ref().map(|counts| counts.values().sum::<u64>() as usize).unwrap_or(0)
        + callers.as_ref().map(|counts| counts.values().sum::<u64>() as usize).unwrap_or(0);
    Side { cfg, opcodes, literals, callees, callers, observations }
}

/// A facet the dossier declares as unavailable, or an empty facet the dossier
/// declares no coverage for, is not observed.
fn facet_unavailable(dossier: &Json, key: &str, count: usize) -> bool {
    if let Ok(declared) = dossier.get("facet_availability").and_then(|value| value.get(key)) {
        return matches!(declared.get("available"), Ok(Bool(false)));
    }
    count == 0
}

fn cfg_shape(dossier: &Json) -> Option<CfgShape> {
    let rows = dossier.get("basic_blocks").ok()?.array().ok()?;
    if facet_unavailable(dossier, "cfg", rows.len()) { return None; }
    let topology = super::evidence_ops::cfg_topology(rows)?.array().ok()?.to_vec();
    let mut degrees = BTreeMap::<u64, u64>::new();
    let mut size_buckets = BTreeMap::<u64, u64>::new();
    let mut edges = 0u64;
    for block in &topology {
        let successors = block.get("successors").ok()?.array().ok()?.len() as u64;
        edges += successors;
        *degrees.entry(successors).or_insert(0) += 1;
        let size = block.get("size").ok()?.text().ok()?.parse::<u64>().ok()?;
        *size_buckets.entry(size_bucket(size)).or_insert(0) += 1;
    }
    Some(CfgShape { blocks: topology.len() as u64, edges, degrees, size_buckets })
}

fn opcode_histogram(dossier: &Json) -> Option<BTreeMap<String, u64>> {
    let text = dossier.get("pseudocode").ok()?.text().ok()?;
    let lines = text.lines().filter(|line| !line.trim().is_empty()).count();
    if facet_unavailable(dossier, "pseudocode", lines) { return None; }
    let mut counts = BTreeMap::<String, u64>::new();
    for line in text.lines() {
        let Some(opcode) = opcode_class(line) else { continue };
        *counts.entry(opcode).or_insert(0) += 1;
    }
    if counts.is_empty() { return None; }
    Some(counts)
}

/// The opcode class of one lifted instruction line. The lift drops the
/// operand values, so the class does not change when only a constant moved.
fn opcode_class(line: &str) -> Option<String> {
    let (_, rest) = line.split_once(": ")?;
    let end = rest.find('(')?;
    let opcode = rest[..end].trim();
    if opcode.is_empty() { return None; }
    Some(opcode.to_owned())
}

fn literal_set(dossier: &Json) -> Option<BTreeMap<String, u64>> {
    let strings = dossier.get("referenced_strings").ok()?.array().ok()?;
    let names = dossier.get("referenced_names").ok()?.array().ok()?;
    if facet_unavailable(dossier, "strings_names", strings.len() + names.len()) { return None; }
    let mut counts = BTreeMap::<String, u64>::new();
    for row in strings.iter().chain(names.iter()) {
        let Some(value) = row.get("value").ok().and_then(|value| value.text().ok()) else { continue };
        *counts.entry(value.to_owned()).or_insert(0) += 1;
    }
    Some(counts)
}

fn call_neighbourhood(dossier: &Json) -> Option<(BTreeMap<String, u64>, BTreeMap<String, u64>)> {
    let callers = dossier.get("callers").ok()?.array().ok()?;
    let callees = dossier.get("callees").ok()?.array().ok()?;
    if facet_unavailable(dossier, "calls", callers.len() + callees.len()) { return None; }
    Some((endpoint_names(callers), endpoint_names(callees)))
}

fn endpoint_names(rows: &[Json]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::<String, u64>::new();
    for row in rows {
        let name = row.get("name").ok().and_then(|value| value.text().ok())
            .or_else(|| row.get("address").ok().and_then(|value| value.text().ok()));
        let Some(name) = name else { continue };
        *counts.entry(name.to_owned()).or_insert(0) += 1;
    }
    counts
}

fn cfg_family(left: &Side, right: &Side) -> Option<(f64, String)> {
    let (Some(a), Some(b)) = (&left.cfg, &right.cfg) else { return None };
    let left_complexity = a.edges.saturating_sub(a.blocks).saturating_add(2);
    let right_complexity = b.edges.saturating_sub(b.blocks).saturating_add(2);
    let parts = [
        count_similarity(a.blocks, b.blocks),
        count_similarity(a.edges, b.edges),
        count_similarity(left_complexity, right_complexity),
        histogram_similarity(&a.degrees, &b.degrees),
        histogram_similarity(&a.size_buckets, &b.size_buckets),
    ];
    let score = parts.iter().sum::<f64>() / parts.len() as f64;
    Some((score, format!(
        "{} blocks and {} edges against {} blocks and {} edges, with {} branch targets against {}",
        a.blocks, a.edges, b.blocks, b.edges, a.degrees.len(), b.degrees.len()
    )))
}

fn opcode_family(left: &Side, right: &Side) -> Option<(f64, String)> {
    let (Some(a), Some(b)) = (&left.opcodes, &right.opcodes) else { return None };
    let score = multiset_similarity(a, b);
    Some((score, format!(
        "{} normalized opcode classes over {} instructions against {} classes over {} instructions",
        a.len(),
        a.values().sum::<u64>(),
        b.len(),
        b.values().sum::<u64>()
    )))
}

fn literal_family(left: &Side, right: &Side) -> Option<(f64, String)> {
    let (Some(a), Some(b)) = (&left.literals, &right.literals) else { return None };
    let score = multiset_similarity(a, b);
    Some((score, format!(
        "{} distinct referenced literals against {}",
        a.len(),
        b.len()
    )))
}

fn call_family(left: &Side, right: &Side) -> Option<(f64, String)> {
    let (Some(a_callees), Some(b_callees)) = (&left.callees, &right.callees) else { return None };
    let (Some(a_callers), Some(b_callers)) = (&left.callers, &right.callers) else { return None };
    let callee_score = multiset_similarity(a_callees, b_callees);
    let caller_score = multiset_similarity(a_callers, b_callers);
    let score = (callee_score + caller_score) / 2.0;
    Some((score, format!(
        "{} callees and {} callers against {} callees and {} callers",
        a_callees.len(),
        a_callers.len(),
        b_callees.len(),
        b_callers.len()
    )))
}

/// The overlap of two multisets, counted over the larger total.
fn multiset_similarity(left: &BTreeMap<String, u64>, right: &BTreeMap<String, u64>) -> f64 {
    let left_total = left.values().sum::<u64>();
    let right_total = right.values().sum::<u64>();
    if left_total == 0 && right_total == 0 { return 1.0; }
    if left_total == 0 || right_total == 0 { return 0.0; }
    let mut intersection = 0u64;
    for (key, count) in left {
        if let Some(other) = right.get(key) { intersection += (*count).min(*other); }
    }
    intersection as f64 / left_total.max(right_total) as f64
}

fn count_similarity(left: u64, right: u64) -> f64 {
    let largest = left.max(right);
    if largest == 0 { return 1.0; }
    left.min(right) as f64 / largest as f64
}

/// The agreement of two histograms over the same keys.
fn histogram_similarity(left: &BTreeMap<u64, u64>, right: &BTreeMap<u64, u64>) -> f64 {
    let left_total = left.values().sum::<u64>();
    let right_total = right.values().sum::<u64>();
    let total = left_total + right_total;
    if total == 0 { return 1.0; }
    let mut distance = 0u64;
    for (key, count) in left {
        distance += count.saturating_sub(right.get(key).copied().unwrap_or(0));
    }
    for (key, count) in right {
        distance += count.saturating_sub(left.get(key).copied().unwrap_or(0));
    }
    (1.0 - distance as f64 / total as f64).max(0.0)
}

/// The size of a block falls into a power-of-two bucket, so a body that grew
/// by a few bytes keeps its place in the shape.
fn size_bucket(size: u64) -> u64 {
    match size {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        16..=31 => 5,
        32..=63 => 6,
        64..=127 => 7,
        128..=255 => 8,
        256..=511 => 9,
        512..=1023 => 10,
        _ => 11,
    }
}

fn descriptor_json(side: &Side) -> Json {
    object(vec![
        ("cfg", side.cfg.as_ref().map(|shape| object(vec![
            ("blocks", number(shape.blocks as usize)),
            ("edges", number(shape.edges as usize)),
            ("degrees", histogram_json(&shape.degrees)),
            ("size_buckets", histogram_json(&shape.size_buckets)),
        ])).unwrap_or(Null)),
        ("opcode_histogram", counts_json(&side.opcodes)),
        ("literal_set", counts_json(&side.literals)),
        ("callees", counts_json(&side.callees)),
        ("callers", counts_json(&side.callers)),
    ])
}

fn counts_json(values: &Option<BTreeMap<String, u64>>) -> Json {
    let Some(values) = values else { return Null };
    Obj(values.iter().map(|(key, count)| (key.clone(), number(*count as usize))).collect())
}

fn histogram_json(values: &BTreeMap<u64, u64>) -> Json {
    Obj(values.iter().map(|(key, count)| (key.to_string(), number(*count as usize))).collect())
}

/// A score is reported with six decimals so the same observation always
/// produces the same text.
fn score_value(value: f64) -> Json {
    let rounded = (value * 1_000_000.0).round() / 1_000_000.0;
    let text = format!("{rounded:.6}");
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    Num(if trimmed.is_empty() { "0".to_owned() } else { trimmed.to_owned() })
}
