//! Capability lattice and trail density for one exploration object.
//!
//! The catalog is a compiled-in listing. It has no prerequisite, substitute,
//! or shared-evidence field. The relations below are read off the listing
//! with a fixed rule, and off the journal rows the object already stores.
//!
//! Shared evidence. Two catalog tools share an anchor when both descriptions
//! contain the same evidence phrase (`retained-evidence`, `evidence record`,
//! `evidence-json`, `evidence-file`, `inline evidence`, `probe evidence`) or
//! the same `inspect_analysis_view kind <slug>` token. An anchor with one
//! tool is dropped. Two tools also share evidence when the folded evidence
//! list of one node names both.
//!
//! Prerequisite and substitute. The description is split on every character
//! that is not a letter, a digit, or an underscore. The verbs `use`, `call`,
//! `require`, `requires`, and `or` count only when the next word is another
//! tool name. `or`, and `use`/`call`/`require` followed by `for`, record a
//! substitute. The other verb hits record a prerequisite.
//!
//! Trails. The journal does not store a tool-sequence column. Each chain-valid
//! campaign goal, intent, and constraint, and each chain-valid node note and
//! evidence link, is read in order. Tool names in one field, in the order
//! they appear, are one sequence when at least two names are present. The
//! count of that sequence is its density. A node's score is the sum of the
//! densities of the sequences in its current note and evidence. `explore_brief`
//! keeps the task-store dispatch and attaches this order beside it.

use super::journal::{self};
use super::object::{self, ObjectView};
use crate::plist::{self, flag, n_u64, obj, s, strings};
use crate::Json::{self, Arr};
use crate::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const EVIDENCE_PHRASES: [&str; 6] = [
    "retained-evidence",
    "evidence record",
    "evidence-json",
    "evidence-file",
    "inline evidence",
    "probe evidence",
];

const KIND_MARKER: &str = "inspect_analysis_view kind ";

/// Listed rows on one brief. The count fields keep the full measured size
/// when a list is cut.
const ROW_CAP: usize = 256;
const TOOL_CAP: usize = 64;
const TRAIL_CAP: usize = 64;

struct Anchor {
    anchor: String,
    tools: Vec<String>,
}

struct CatalogLattice {
    tool_count: usize,
    names: BTreeSet<String>,
    shared: Vec<Anchor>,
    prerequisites: Vec<(String, String)>,
    substitutes: Vec<(String, String)>,
    plan_target_present: bool,
    plan_class_present: bool,
    plan_target_required: Vec<String>,
    plan_class_required: Vec<String>,
}

struct Observation {
    sequences: BTreeMap<String, u64>,
    pairs: BTreeMap<(String, String), u64>,
    sequence_total: u64,
    pair_total: u64,
}

fn catalog() -> Result<&'static CatalogLattice> {
    static CELL: OnceLock<std::result::Result<CatalogLattice, String>> = OnceLock::new();
    match CELL.get_or_init(load_catalog) {
        Ok(value) => Ok(value),
        Err(error) => Err(error.clone()),
    }
}

fn load_catalog() -> std::result::Result<CatalogLattice, String> {
    let root = crate::parse(include_str!("../mcp_catalog.json"))?;
    let tools = root
        .get("tools")
        .map_err(|_| "the catalog carries no tools list".to_owned())?
        .array()
        .map_err(|_| "the catalog tools list is not an array".to_owned())?;
    let mut names = BTreeSet::new();
    for tool in tools {
        if let Ok(name) = tool.get("name").and_then(|value| value.text()) {
            if !name.is_empty() {
                names.insert(name.to_owned());
            }
        }
    }
    let mut shared_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut prerequisites = BTreeSet::new();
    let mut substitutes = BTreeSet::new();
    let mut plan_target_present = false;
    let mut plan_class_present = false;
    let mut plan_target_required = Vec::new();
    let mut plan_class_required = Vec::new();
    for tool in tools {
        let name = match tool.get("name").and_then(|value| value.text()) {
            Ok(name) if !name.is_empty() => name.to_owned(),
            _ => continue,
        };
        let description = tool
            .get("description")
            .and_then(|value| value.text())
            .unwrap_or("");
        collect_phrases(description, &name, &mut shared_sets);
        collect_kinds(description, &name, &mut shared_sets);
        classify(description, &name, &names, &mut prerequisites, &mut substitutes);
        if name == "plan_target_access" {
            plan_target_present = true;
            plan_target_required = required_props(tool);
        } else if name == "plan_class_access" {
            plan_class_present = true;
            plan_class_required = required_props(tool);
        }
    }
    let mut shared = Vec::new();
    for (anchor, tools) in shared_sets {
        if tools.len() < 2 {
            continue;
        }
        shared.push(Anchor {
            anchor,
            tools: tools.into_iter().collect(),
        });
    }
    shared.sort_by(|left, right| left.anchor.cmp(&right.anchor));
    Ok(CatalogLattice {
        tool_count: names.len(),
        names,
        shared,
        prerequisites: prerequisites.into_iter().collect(),
        substitutes: substitutes.into_iter().collect(),
        plan_target_present,
        plan_class_present,
        plan_target_required,
        plan_class_required,
    })
}

fn required_props(tool: &Json) -> Vec<String> {
    let Ok(schema) = tool.get("inputSchema") else {
        return Vec::new();
    };
    let Ok(required) = schema.get("required") else {
        return Vec::new();
    };
    let Ok(items) = required.array() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for item in items {
        if let Ok(text) = item.text() {
            names.push(text.to_owned());
        }
    }
    names
}

fn collect_phrases(description: &str, tool: &str, anchors: &mut BTreeMap<String, BTreeSet<String>>) {
    let lower = description.to_ascii_lowercase();
    for phrase in EVIDENCE_PHRASES {
        if lower.contains(phrase) {
            anchors.entry(phrase.to_owned()).or_default().insert(tool.to_owned());
        }
    }
}

fn collect_kinds(description: &str, tool: &str, anchors: &mut BTreeMap<String, BTreeSet<String>>) {
    let lower = description.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(found) = lower[start..].find(KIND_MARKER) {
        let slug_at = start + found + KIND_MARKER.len();
        let slug: String = lower[slug_at..]
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
            .collect();
        if slug.is_empty() {
            start = slug_at.saturating_add(1);
            if start >= lower.len() {
                break;
            }
            continue;
        }
        if slug.chars().next().is_some_and(|ch| ch.is_ascii_alphanumeric()) {
            anchors
                .entry(format!("kind:{slug}"))
                .or_default()
                .insert(tool.to_owned());
        }
        start = slug_at + slug.len();
        if start > lower.len() {
            break;
        }
    }
}

fn classify(
    description: &str,
    tool_name: &str,
    names: &BTreeSet<String>,
    prerequisites: &mut BTreeSet<(String, String)>,
    substitutes: &mut BTreeSet<(String, String)>,
) {
    let tokens = words(description);
    let mut index = 0usize;
    while index < tokens.len() {
        let verb = tokens[index].as_str();
        if matches!(verb, "use" | "call" | "require" | "requires" | "or") {
            if let Some(next) = tokens.get(index + 1) {
                if names.contains(next) && next != tool_name {
                    let after = tokens.get(index + 2).map(String::as_str).unwrap_or("");
                    if verb == "or" || after == "for" {
                        substitutes.insert((tool_name.to_owned(), next.clone()));
                    } else {
                        prerequisites.insert((tool_name.to_owned(), next.clone()));
                    }
                    index += 2;
                    continue;
                }
            }
        }
        index += 1;
    }
}

fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn tool_tokens(text: &str, names: &BTreeSet<String>) -> Vec<String> {
    words(text)
        .into_iter()
        .filter(|word| names.contains(word))
        .collect()
}

fn text_items(body: &Json, key: &str) -> Result<Vec<String>> {
    match body.get(key) {
        Ok(Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                out.push(item.text()?.to_owned());
            }
            Ok(out)
        }
        Ok(crate::Json::Null) | Err(_) => Ok(Vec::new()),
        Ok(_) => Err(format!("the {key} field must be a list")),
    }
}

fn chain_texts(object_id: &str) -> Result<Vec<String>> {
    let path = journal::journal_path(object_id)?;
    let scan = journal::scan_journal(&path)?;
    let mut expected_prev = journal::chain_seed("exploration-object", object_id);
    let mut texts = Vec::new();
    for row in &scan.rows {
        plist::check_deadline()?;
        let stored = journal::field_text(row, "digest")?;
        let recomputed = journal::row_content_digest(row)?;
        let prev = journal::field_text(row, "prev")?;
        if stored != recomputed || prev != expected_prev {
            break;
        }
        expected_prev = stored;
        let op = journal::field_text(row, "op")?;
        let body = row.get("body").map_err(|_| "a journal row carries no body".to_owned())?;
        match op.as_str() {
            "campaign" => {
                if let Some(goal) = object::optional_text(body, "goal")? {
                    texts.push(goal);
                }
                if let Some(intent) = object::optional_text(body, "intent")? {
                    texts.push(intent);
                }
                texts.extend(text_items(body, "constraints")?);
            }
            "node" => {
                if let Some(note) = object::optional_text(body, "note")? {
                    texts.push(note);
                }
                texts.extend(text_items(body, "evidence")?);
            }
            _ => {}
        }
    }
    Ok(texts)
}

fn observe(texts: &[String], names: &BTreeSet<String>) -> Observation {
    let mut observation = Observation {
        sequences: BTreeMap::new(),
        pairs: BTreeMap::new(),
        sequence_total: 0,
        pair_total: 0,
    };
    for text in texts {
        let tokens = tool_tokens(text, names);
        if tokens.len() >= 2 {
            let key = tokens.join(" ");
            *observation.sequences.entry(key).or_insert(0) += 1;
            observation.sequence_total = observation.sequence_total.saturating_add(1);
            for pair in tokens.windows(2) {
                let edge = (pair[0].clone(), pair[1].clone());
                *observation.pairs.entry(edge).or_insert(0) += 1;
                observation.pair_total = observation.pair_total.saturating_add(1);
            }
        }
    }
    observation
}

fn journal_shares(view: &ObjectView, names: &BTreeSet<String>) -> Vec<Anchor> {
    let mut rows = Vec::new();
    for (node_id, node) in &view.nodes {
        let mut tools = BTreeSet::new();
        for link in &node.evidence {
            for token in tool_tokens(link, names) {
                tools.insert(token);
            }
        }
        if tools.len() >= 2 {
            rows.push(Anchor {
                anchor: format!("journal:{node_id}"),
                tools: tools.into_iter().collect(),
            });
        }
    }
    rows.sort_by(|left, right| left.anchor.cmp(&right.anchor));
    rows
}

fn node_fields(node: &object::Node) -> Vec<String> {
    let mut fields = Vec::new();
    if let Some(note) = &node.note {
        fields.push(note.clone());
    }
    fields.extend(node.evidence.iter().cloned());
    fields
}

fn node_score(node: &object::Node, names: &BTreeSet<String>, sequences: &BTreeMap<String, u64>) -> u64 {
    let mut score = 0u64;
    for text in node_fields(node) {
        let tokens = tool_tokens(&text, names);
        if tokens.len() >= 2 {
            let key = tokens.join(" ");
            score = score.saturating_add(*sequences.get(&key).unwrap_or(&0));
        }
    }
    score
}

fn density_ppm(score: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    let value = (score as u128).saturating_mul(1_000_000) / (total as u128);
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn shared_row(anchor: &str, source: &str, tools: &[String]) -> Json {
    let truncated = tools.len() > TOOL_CAP;
    let listed: Vec<String> = tools.iter().take(TOOL_CAP).cloned().collect();
    obj(vec![
        ("anchor", s(anchor)),
        ("source", s(source)),
        ("tool_count", n_u64(tools.len() as u64)),
        ("tools", strings(&listed)),
        ("truncated", flag(truncated)),
    ])
}

fn relation_rows(pairs: &[(String, String)], requirement: bool) -> Vec<Json> {
    pairs
        .iter()
        .map(|(tool, other)| {
            if requirement {
                obj(vec![
                    ("tool", s(tool)),
                    ("requires", s(other)),
                    ("source", s("catalog")),
                ])
            } else {
                obj(vec![
                    ("tool", s(tool)),
                    ("alternative", s(other)),
                    ("source", s("catalog")),
                ])
            }
        })
        .collect()
}

fn cap_rows(rows: Vec<Json>) -> (Json, bool) {
    let truncated = rows.len() > ROW_CAP;
    Arr(rows.into_iter().take(ROW_CAP).collect())
        .pipe_truncated(truncated)
}

trait TruncatedJson {
    fn pipe_truncated(self, truncated: bool) -> (Json, bool);
}

impl TruncatedJson for Json {
    fn pipe_truncated(self, truncated: bool) -> (Json, bool) {
        (self, truncated)
    }
}

fn touching<'a>(pairs: &'a [(String, String)], tool: &str) -> Vec<&'a (String, String)> {
    pairs
        .iter()
        .filter(|(left, right)| left == tool || right == tool)
        .collect()
}

fn plan_section(
    tool: &str,
    present: bool,
    required: &[String],
    prerequisites: &[(String, String)],
    substitutes: &[(String, String)],
    shared: &[Anchor],
) -> Json {
    let pre: Vec<(String, String)> = touching(prerequisites, tool)
        .into_iter()
        .cloned()
        .collect();
    let alt: Vec<(String, String)> = touching(substitutes, tool).into_iter().cloned().collect();
    let mut anchors = Vec::new();
    for row in shared {
        if row.tools.iter().any(|name| name == tool) {
            anchors.push(row.anchor.clone());
        }
    }
    let (pre_rows, _) = cap_rows(relation_rows(&pre, true));
    let (alt_rows, _) = cap_rows(relation_rows(&alt, false));
    obj(vec![
        ("tool", s(tool)),
        ("in_catalog", flag(present)),
        ("required", strings(required)),
        ("prerequisites", pre_rows),
        ("substitutes", alt_rows),
        ("shared_evidence", strings(&anchors)),
    ])
}

fn lattice_document(catalog: &CatalogLattice, journal_shared: &[Anchor]) -> Json {
    let mut shared_rows = Vec::new();
    for row in &catalog.shared {
        shared_rows.push(shared_row(&row.anchor, "catalog", &row.tools));
    }
    for row in journal_shared {
        shared_rows.push(shared_row(&row.anchor, "journal", &row.tools));
    }
    let shared_count = shared_rows.len();
    let (shared_json, shared_truncated) = cap_rows(shared_rows);
    let pre_count = catalog.prerequisites.len();
    let (pre_json, pre_truncated) = cap_rows(relation_rows(&catalog.prerequisites, true));
    let alt_count = catalog.substitutes.len();
    let (alt_json, alt_truncated) = cap_rows(relation_rows(&catalog.substitutes, false));
    let mut combined = catalog.shared.clone_anchors();
    combined.extend(journal_shared.iter().map(|row| Anchor {
        anchor: row.anchor.clone(),
        tools: row.tools.clone(),
    }));
    obj(vec![
        ("derived", flag(true)),
        ("tool_count", n_u64(catalog.tool_count as u64)),
        ("shared_evidence_count", n_u64(shared_count as u64)),
        ("shared_evidence_truncated", flag(shared_truncated)),
        ("shared_evidence", shared_json),
        ("prerequisite_count", n_u64(pre_count as u64)),
        ("prerequisites_truncated", flag(pre_truncated)),
        ("prerequisites", pre_json),
        ("substitute_count", n_u64(alt_count as u64)),
        ("substitutes_truncated", flag(alt_truncated)),
        ("substitutes", alt_json),
        (
            "plan_target_access",
            plan_section(
                "plan_target_access",
                catalog.plan_target_present,
                &catalog.plan_target_required,
                &catalog.prerequisites,
                &catalog.substitutes,
                &combined,
            ),
        ),
        (
            "plan_class_access",
            plan_section(
                "plan_class_access",
                catalog.plan_class_present,
                &catalog.plan_class_required,
                &catalog.prerequisites,
                &catalog.substitutes,
                &combined,
            ),
        ),
    ])
}

trait CloneAnchors {
    fn clone_anchors(&self) -> Vec<Anchor>;
}

impl CloneAnchors for Vec<Anchor> {
    fn clone_anchors(&self) -> Vec<Anchor> {
        self.iter()
            .map(|row| Anchor {
                anchor: row.anchor.clone(),
                tools: row.tools.clone(),
            })
            .collect()
    }
}

fn sequence_rows(observation: &Observation) -> Vec<Json> {
    let mut rows: Vec<(String, u64)> = observation
        .sequences
        .iter()
        .map(|(key, count)| (key.clone(), *count))
        .collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    rows.into_iter()
        .take(TRAIL_CAP)
        .map(|(key, count)| {
            let tools: Vec<String> = key.split(' ').map(str::to_owned).collect();
            obj(vec![
                ("tools", strings(&tools)),
                ("count", n_u64(count)),
            ])
        })
        .collect()
}

fn pair_rows(observation: &Observation) -> Vec<Json> {
    let mut rows: Vec<((String, String), u64)> = observation
        .pairs
        .iter()
        .map(|(edge, count)| (edge.clone(), *count))
        .collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    rows.into_iter()
        .take(TRAIL_CAP)
        .map(|((from, to), count)| {
            obj(vec![
                ("from", s(&from)),
                ("to", s(&to)),
                ("count", n_u64(count)),
            ])
        })
        .collect()
}

fn trails_document(view: &ObjectView, names: &BTreeSet<String>, observation: &Observation) -> Json {
    let mut ranked: Vec<(String, u64)> = view
        .nodes
        .iter()
        .map(|(node_id, node)| (node_id.clone(), node_score(node, names, &observation.sequences)))
        .collect();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let total = observation.sequence_total;
    let ranked_rows: Vec<Json> = ranked
        .into_iter()
        .map(|(node_id, score)| {
            obj(vec![
                ("node_id", s(&node_id)),
                ("score", n_u64(score)),
                ("density_ppm", n_u64(density_ppm(score, total))),
            ])
        })
        .collect();
    obj(vec![
        ("derived", flag(true)),
        ("sequence_total", n_u64(observation.sequence_total)),
        ("pair_total", n_u64(observation.pair_total)),
        ("ranked_nodes", Arr(ranked_rows)),
        ("top_sequences", Arr(sequence_rows(observation))),
        ("top_pairs", Arr(pair_rows(observation))),
    ])
}

fn insert(document: &mut Json, key: &str, value: Json) {
    if let crate::Json::Obj(fields) = document {
        fields.insert(key.to_owned(), value);
    }
}

/// Attach the catalog lattice and the journal trail order to a brief the
/// task store already rendered. The task document is left as the dispatcher
/// stored it. This function only adds `lattice` and `trails`.
pub(super) fn rank_dispatched_brief(args: &Json, mut document: Json) -> Result<Json> {
    let object_id = match object::required_str(args, "object_id") {
        Ok(value) => value,
        Err(_) => return Ok(document),
    };
    let catalog = catalog()?;
    let view = object::load(&object_id)?;
    let texts = chain_texts(&object_id)?;
    let observation = observe(&texts, &catalog.names);
    let journal_shared = journal_shares(&view, &catalog.names);
    insert(
        &mut document,
        "lattice",
        lattice_document(catalog, &journal_shared),
    );
    insert(
        &mut document,
        "trails",
        trails_document(&view, &catalog.names, &observation),
    );
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::super::journal;
    use super::rank_dispatched_brief;
    use crate::Json;
    use crate::plist::{obj, s};

    /// Switches the process-wide REA_DATA_DIR and holds the shared env lock
    /// for the caller's whole test: a concurrent test with its own data root
    /// would otherwise repoint this test's exploration mid-run. The returned
    /// guard must be bound for the test body's lifetime.
    fn root_dir() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let path = crate::root_hygiene::test_fixture_root("exploration-lattice");
        std::env::set_var("REA_DATA_DIR", path);
        guard
    }

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn as_num(value: &Json) -> u64 {
        match value {
            Json::Num(raw) => raw.parse::<u64>().expect("a whole number"),
            other => panic!("expected a number, found {other:?}"),
        }
    }

    fn rows<'a>(document: &'a Json, key: &str) -> &'a Vec<Json> {
        document.get(key).unwrap().array().unwrap()
    }

    fn text_at(row: &Json, key: &str) -> String {
        row.get(key).unwrap().text().unwrap().to_owned()
    }

    fn list_has(row: &Json, key: &str, want: &str) -> bool {
        row.get(key)
            .and_then(|value| value.array())
            .map(|items| items.iter().any(|item| item.text().ok() == Some(want)))
            .unwrap_or(false)
    }

    fn anchor<'a>(lattice: &'a Json, name: &str) -> &'a Json {
        rows(lattice, "shared_evidence")
            .iter()
            .find(|row| text_at(row, "anchor") == name)
            .unwrap_or_else(|| panic!("missing anchor {name}"))
    }

    fn relation_has(lattice: &Json, list: &str, tool: &str, other_key: &str, other: &str) -> bool {
        rows(lattice, list).iter().any(|row| {
            text_at(row, "tool") == tool
                && text_at(row, other_key) == other
                && text_at(row, "source") == "catalog"
        })
    }

    #[test]
    fn lattice_is_derived_from_the_catalog_and_the_journal() {
        let _env = root_dir();
        let object_id = "lattice-catalog";
        journal::set_campaign(
            object_id,
            "map the device surface",
            "persist what is found",
            "open",
            &[],
        )
        .unwrap();
        journal::put_node(
            object_id,
            "node-a",
            "task",
            "active",
            "partial",
            &owned(&["open_binary", "annotate_native_function"]),
            Some("the evidence list names two catalog tools"),
        )
        .unwrap();
        let args = obj(vec![("object_id", s(object_id))]);
        let document = rank_dispatched_brief(&args, obj(vec![("marker", s("kept"))])).unwrap();
        assert_eq!(document.get("marker").unwrap().text().unwrap(), "kept");
        let lattice = document.get("lattice").unwrap();
        assert_eq!(as_num(lattice.get("tool_count").unwrap()), 455);
        assert!(relation_has(
            lattice,
            "prerequisites",
            "annotate_native_function",
            "requires",
            "procedure_address"
        ));
        assert!(relation_has(
            lattice,
            "substitutes",
            "procedure_pseudo_code",
            "alternative",
            "procedure_assembly"
        ));
        let shared = anchor(lattice, "retained-evidence");
        assert_eq!(text_at(shared, "source"), "catalog");
        assert!(as_num(shared.get("tool_count").unwrap()) >= 2);
        assert!(list_has(shared, "tools", "compare_artifacts"));
        assert!(list_has(shared, "tools", "build_call_path"));
        let journal_row = anchor(lattice, "journal:node-a");
        assert_eq!(text_at(journal_row, "source"), "journal");
        assert_eq!(as_num(journal_row.get("tool_count").unwrap()), 2);
        assert!(list_has(journal_row, "tools", "open_binary"));
        assert!(list_has(journal_row, "tools", "annotate_native_function"));
        let target = lattice.get("plan_target_access").unwrap();
        assert_eq!(target.get("in_catalog").unwrap(), &Json::Bool(true));
        let target_required = target.get("required").unwrap().array().unwrap();
        assert_eq!(target_required.len(), 1);
        assert_eq!(target_required[0].text().unwrap(), "target");
        let class = lattice.get("plan_class_access").unwrap();
        assert_eq!(class.get("in_catalog").unwrap(), &Json::Bool(true));
        let class_required = class.get("required").unwrap().array().unwrap();
        assert_eq!(
            class_required
                .iter()
                .map(|item| item.text().unwrap())
                .collect::<Vec<_>>(),
            vec!["target", "class"]
        );
    }

    fn plant_sequences(object_id: &str) {
        let frequent = "open_binary annotate_native_function";
        journal::set_campaign(
            object_id,
            frequent,
            "record the walk",
            "open",
            &owned(&[frequent, frequent, frequent]),
        )
        .unwrap();
        journal::put_node(
            object_id,
            "brief-frequent",
            "task",
            "active",
            "partial",
            &[],
            Some(frequent),
        )
        .unwrap();
        journal::put_node(
            object_id,
            "brief-rare",
            "task",
            "active",
            "partial",
            &[],
            Some("open_binary procedure_address"),
        )
        .unwrap();
    }

    fn assert_rank(document: &Json) {
        let trails = document.get("trails").unwrap();
        assert_eq!(as_num(trails.get("sequence_total").unwrap()), 6);
        assert_eq!(as_num(trails.get("pair_total").unwrap()), 6);
        let ranked = rows(trails, "ranked_nodes");
        assert_eq!(ranked.len(), 2);
        assert_eq!(text_at(&ranked[0], "node_id"), "brief-frequent");
        assert_eq!(as_num(ranked[0].get("score").unwrap()), 5);
        assert_eq!(as_num(ranked[0].get("density_ppm").unwrap()), 833_333);
        assert_eq!(text_at(&ranked[1], "node_id"), "brief-rare");
        assert_eq!(as_num(ranked[1].get("score").unwrap()), 1);
        assert_eq!(as_num(ranked[1].get("density_ppm").unwrap()), 166_666);
        let sequences = rows(trails, "top_sequences");
        assert!(sequences.iter().any(|row| {
            as_num(row.get("count").unwrap()) == 5
                && list_has(row, "tools", "open_binary")
                && list_has(row, "tools", "annotate_native_function")
        }));
    }

    #[test]
    fn trails_rank_explore_briefs_from_recorded_sequences() {
        let _env = root_dir();
        let object_id = "lattice-rank";
        plant_sequences(object_id);
        let args = obj(vec![("object_id", s(object_id))]);
        let document = rank_dispatched_brief(&args, obj(vec![("marker", s("kept"))])).unwrap();
        assert_rank(&document);
    }

    #[test]
    fn explore_brief_production_entry_invokes_the_lattice() {
        let _env = root_dir();
        let object_id = "lattice-wire";
        plant_sequences(object_id);
        let out = super::super::call(
            "explore_brief",
            &obj(vec![
                ("object_id", s(object_id)),
                ("node_id", s("brief-rare")),
            ]),
        )
        .unwrap();
        let task_id = out.get("task_id").unwrap().text().unwrap();
        assert_eq!(task_id.len(), 64);
        assert!(task_id.chars().all(|character| character.is_ascii_hexdigit()));
        assert_eq!(out.get("found").unwrap(), &Json::Bool(true));
        assert_eq!(
            out.get("brief")
                .unwrap()
                .get("task")
                .unwrap()
                .get("node_id")
                .unwrap()
                .text()
                .unwrap(),
            "brief-rare"
        );
        assert_eq!(as_num(out.get("lattice").unwrap().get("tool_count").unwrap()), 455);
        assert!(relation_has(
            out.get("lattice").unwrap(),
            "prerequisites",
            "annotate_native_function",
            "requires",
            "procedure_address"
        ));
        assert_rank(&out);
    }

    /// The harness root stays in the project's own test-fixtures tree, never
    /// the system temp directory the earlier fixture form resolved to.
    #[test]
    fn root_dir_is_inside_the_project_test_fixtures_not_the_system_temp_directory() {
        let _env = root_dir();
        let path = std::path::PathBuf::from(
            std::env::var_os("REA_DATA_DIR").expect("root_dir sets REA_DATA_DIR for the body"),
        );
        assert_eq!(
            path.parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str()),
            Some("test-fixtures"),
            "the lattice harness root lives under the project test-fixtures folder: {}",
            path.display()
        );
        let cwd = std::env::current_dir().expect("the test process has a working directory");
        let project = crate::root_hygiene::find_project_root(&cwd)
            .expect("the test suite runs inside the project work tree");
        let expected = crate::root_hygiene::designated_scratch(&project).join("test-fixtures");
        assert!(
            path.starts_with(&expected),
            "the lattice harness root is under {}: {}",
            expected.display(),
            path.display()
        );
    }
}
