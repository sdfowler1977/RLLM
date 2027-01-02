//! The program-graph lane: a queryable program graph over a source tree,
//! built for LLM codebase context. Nine tools share one model: every call
//! rebuilds the graph deterministically from the tree (no incremental
//! cache), resolves what it can by name within the tree, and keeps every
//! unresolved relation visible with its reason instead of dropping it.
//! Rust trees use the structural tokenizer frontend; every other supported
//! language uses the lexical frontend. Each tool result is an Evidence
//! record; build_program_graph retains the full graph serialization.
#[path = "program_graph/model.rs"]
mod model;
#[path = "program_graph/ingest.rs"]
mod ingest;
#[path = "program_graph/rust_source.rs"]
mod rust_source;
#[path = "program_graph/lexical_source.rs"]
mod lexical_source;
#[path = "program_graph/queries.rs"]
mod queries;

use crate::evidence_bundle::admission;
use crate::Json;
use crate::Json::{Arr, Bool, Num, Null, Str};
use model::{Builder, EdgeKind, GraphEdge, GraphNode, NodeKind, ProgramGraph};
use rust_source::Pending;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

pub const TOOLS: &[&str] = &[
    "build_program_graph",
    "graph_schema",
    "graph_overview",
    "graph_node",
    "graph_neighbors",
    "graph_subgraph",
    "graph_search",
    "graph_context",
    "graph_call_path",
];

pub fn call(tool: &str, args: &Json) -> crate::Result<Json> {
    match tool {
        "build_program_graph" => build_program_graph(args),
        "graph_schema" => graph_schema(args),
        "graph_overview" => graph_overview(args),
        "graph_node" => graph_node(args),
        "graph_neighbors" => graph_neighbors(args),
        "graph_subgraph" => graph_subgraph(args),
        "graph_search" => graph_search(args),
        "graph_context" => graph_context(args),
        "graph_call_path" => graph_call_path(args),
        other => Err(format!("Unknown program-graph tool {other}")),
    }
}

// ---------------------------------------------------------------------------
// Bounded limits (R16). Every traversal and every returned list is capped.
// ---------------------------------------------------------------------------

const NEIGHBOR_LIMIT_DEFAULT: u64 = 200;
const NEIGHBOR_LIMIT_CAP: u64 = 1000;
const EDGE_ROW_CAP: u64 = 200;
const SUBGRAPH_DEPTH_CAP: u64 = 5;
const SUBGRAPH_NODES_DEFAULT: u64 = 500;
const SUBGRAPH_NODES_CAP: u64 = 5000;
const SEARCH_LIMIT_DEFAULT: u64 = 50;
const SEARCH_LIMIT_CAP: u64 = 500;
const OVERVIEW_FILE_ROW_CAP: usize = 2000;
const OVERVIEW_ENTRY_CANDIDATE_CAP: usize = 50;
const SOURCE_EXCERPT_LIMIT: usize = 8192;
const CALL_PATH_HOPS_DEFAULT: u64 = 12;
const CALL_PATH_HOPS_CAP: u64 = 64;
const CALL_PATH_VISITED_CAP: usize = 20000;
const CONTEXT_LIST_CAP: usize = 200;
const SAMPLE_DEFINITION_CAP: usize = 10;
const SKIPPED_SAMPLE_CAP: usize = 20;
const AMBIGUITY_REPORT_CAP: usize = 8;

// ---------------------------------------------------------------------------
// Small Json helpers.
// ---------------------------------------------------------------------------

fn number(value: u64) -> Json {
    Num(value.to_string())
}

fn strings(values: Vec<String>) -> Json {
    Arr(values.iter().map(|value| crate::s(value)).collect())
}

fn detail_json(detail: &BTreeMap<String, String>) -> Json {
    crate::obj(detail.iter().map(|(key, value)| (key.as_str(), crate::s(value))).collect())
}

fn counts_json(counts: &BTreeMap<&str, u64>) -> Json {
    crate::obj(counts.iter().map(|(key, value)| (*key, number(*value))).collect())
}

// ---------------------------------------------------------------------------
// Argument reading.
// ---------------------------------------------------------------------------

fn root_arg(operation: &str, args: &Json) -> crate::Result<String> {
    match admission::arg_text(args, "root") {
        Some(text) => Ok(text.to_owned()),
        None => Err(admission::analysis_input(
            operation,
            vec![admission::issue(
                admission::text_path(&["root"]),
                "missing_argument",
                Some("root must be a non-empty string naming the source directory to graph."),
                None,
                None,
            )],
            None,
        )),
    }
}

fn root_issue(operation: &str, error: &str) -> String {
    admission::analysis_input(
        operation,
        vec![admission::issue(
            admission::text_path(&["root"]),
            "invalid_value",
            Some(error),
            None,
            None,
        )],
        None,
    )
}

fn optional_u64(args: &Json, key: &str) -> Option<u64> {
    args.get(key).ok().and_then(|value| match value {
        Num(text) => text.parse::<u64>().ok(),
        _ => None,
    })
}

fn optional_text(args: &Json, key: &str) -> Option<String> {
    admission::arg_text(args, key).map(str::to_owned)
}

fn optional_kind_filter(args: &Json, key: &str) -> Option<Vec<NodeKind>> {
    let values = args.get(key).ok().and_then(|value| value.array().ok())?;
    let mut kinds = Vec::new();
    for value in values {
        if let Ok(text) = value.text() {
            if let Some(kind) = NodeKind::from_label(text) {
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
    }
    Some(kinds)
}

fn optional_edge_kind_filter(args: &Json, key: &str) -> Option<Vec<EdgeKind>> {
    let values = args.get(key).ok().and_then(|value| value.array().ok())?;
    let mut kinds = Vec::new();
    for value in values {
        if let Ok(text) = value.text() {
            if let Some(kind) = EdgeKind::from_label(text) {
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
    }
    Some(kinds)
}

fn target_id_arg(operation: &str, args: &Json, key: &str) -> crate::Result<u64> {
    match args.get(key) {
        Ok(Num(text)) => text
            .parse::<u64>()
            .map_err(|_| target_issue(operation, key, "invalid_value", "Expected an integer node id.")),
        Ok(Str(text)) => {
            let trimmed = text.trim().trim_start_matches('#');
            trimmed.parse::<u64>().map_err(|_| {
                target_issue(operation, key, "invalid_value", "Expected a node id as an integer or '#<id>' text.")
            })
        }
        Ok(_) => Err(target_issue(
            operation,
            key,
            "invalid_value",
            "Expected a node id as an integer or '#<id>' text.",
        )),
        Err(_) => Err(target_issue(operation, key, "missing_argument", "Expected a node id.")),
    }
}

fn target_text(operation: &str, args: &Json, key: &str) -> crate::Result<String> {
    match args.get(key) {
        Ok(value) => match value {
            Str(text) if !text.trim().is_empty() => Ok(text.trim().to_owned()),
            Num(text) => Ok(text.clone()),
            _ => Err(target_issue(
                operation,
                key,
                "invalid_value",
                "Target must be a node id (integer or '#<id>') or a definition name string.",
            )),
        },
        Err(_) => Err(target_issue(operation, key, "missing_argument", "Expected a target.")),
    }
}

fn target_issue(operation: &str, key: &str, reason: &str, message: &str) -> String {
    admission::analysis_input(
        operation,
        vec![admission::issue(admission::text_path(&[key]), reason, Some(message), None, None)],
        None,
    )
}

enum ResolveTargetError {
    NotFound,
    Ambiguous(Vec<u32>),
}

/// Resolve a target written as "#<id>", a bare integer id, or a definition
/// name. Ids are public 1-based ids; the returned value is the internal
/// 0-based node index.
fn resolve_target(graph: &ProgramGraph, text: &str) -> Result<u32, ResolveTargetError> {
    let trimmed = text.trim();
    let id_text = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if let Ok(id) = id_text.parse::<u64>() {
        return match graph.node_by_id(id) {
            Some(node) => Ok(node.id),
            None => Err(ResolveTargetError::NotFound),
        };
    }
    match graph.by_name.get(trimmed) {
        Some(list) if !list.is_empty() => {
            if list.len() == 1 {
                Ok(list[0])
            } else {
                Err(ResolveTargetError::Ambiguous(list.clone()))
            }
        }
        _ => Err(ResolveTargetError::NotFound),
    }
}

fn resolve_target_arg(graph: &ProgramGraph, text: &str, operation: &str, key: &str) -> crate::Result<u32> {
    match resolve_target(graph, text) {
        Ok(index) => Ok(index),
        Err(ResolveTargetError::NotFound) => Err(target_issue(
            operation,
            key,
            "invalid_value",
            &format!(
                "No node matches {text}; use graph_search or graph_overview to discover ids and names."
            ),
        )),
        Err(ResolveTargetError::Ambiguous(list)) => {
            let shown: Vec<String> = list
                .iter()
                .take(AMBIGUITY_REPORT_CAP)
                .map(|id| {
                    let node = &graph.nodes[*id as usize];
                    format!("{}:{}:{}", id + 1, node.kind.label(), node.name)
                })
                .collect();
            Err(target_issue(
                operation,
                key,
                "ambiguous_target",
                &format!("{text} matches {} definitions: {}", list.len(), shown.join(", ")),
            ))
        }
    }
}

fn require_node(graph: &ProgramGraph, id: u64, operation: &str, key: &str) -> crate::Result<u32> {
    match graph.node_by_id(id) {
        Some(node) => Ok(node.id),
        None => Err(target_issue(
            operation,
            key,
            "invalid_value",
            &format!("No node with id {id}; ids come from graph_search, graph_overview or build_program_graph."),
        )),
    }
}

// ---------------------------------------------------------------------------
// Serialization helpers. Public node ids are 1-based; internal indices are
// 0-based. File references are 1-based indexes into the files list.
// ---------------------------------------------------------------------------

fn node_json(graph: &ProgramGraph, node: &GraphNode) -> Json {
    let file = match node.file {
        Some(index) => {
            let path = graph.files.get(index as usize).map(|file| file.path.clone()).unwrap_or_default();
            crate::obj(vec![
                ("index", number(index as u64 + 1)),
                ("path", crate::s(&path)),
            ])
        }
        None => Null,
    };
    crate::obj(vec![
        ("id", number(node.id as u64 + 1)),
        ("kind", crate::s(node.kind.label())),
        ("name", crate::s(&node.name)),
        ("file", file),
        ("start_line", number(node.start_line as u64)),
        ("end_line", number(node.end_line as u64)),
        ("start_byte", number(node.start_byte)),
        ("end_byte", number(node.end_byte)),
        ("signature", crate::s(&node.signature)),
        ("detail", detail_json(&node.detail)),
    ])
}

fn node_ref(graph: &ProgramGraph, index: u32) -> Json {
    match graph.node(index) {
        Some(node) => crate::obj(vec![
            ("id", number(node.id as u64 + 1)),
            ("kind", crate::s(node.kind.label())),
            ("name", crate::s(&node.name)),
            ("file", node.file.map(|index| number(index as u64 + 1)).unwrap_or(Null)),
            ("start_line", number(node.start_line as u64)),
        ]),
        None => Null,
    }
}

fn edge_json(edge: &GraphEdge) -> Json {
    crate::obj(vec![
        ("from", number(edge.from as u64 + 1)),
        ("to", number(edge.to as u64 + 1)),
        ("kind", crate::s(edge.kind.label())),
        ("detail", detail_json(&edge.detail)),
    ])
}

fn files_json(graph: &ProgramGraph) -> Json {
    Arr(
        graph
            .files
            .iter()
            .enumerate()
            .map(|(index, file)| {
                crate::obj(vec![
                    ("index", number(index as u64 + 1)),
                    ("path", crate::s(&file.path)),
                    ("language", crate::s(&file.language)),
                    ("bytes", number(file.bytes)),
                    ("sha256", crate::s(&file.sha256)),
                ])
            })
            .collect(),
    )
}

fn skipped_json(graph: &ProgramGraph) -> Json {
    Arr(
        graph
            .skipped
            .iter()
            .map(|entry| crate::obj(vec![("path", crate::s(&entry.path)), ("reason", crate::s(&entry.reason))]))
            .collect(),
    )
}

fn coverage_json(examined: u64, total: u64, exhausted: bool) -> Json {
    crate::obj(vec![
        ("status", crate::s(if exhausted { "complete" } else { "partial" })),
        ("examined", number(examined)),
        ("total", number(total)),
        ("exhausted", Bool(exhausted)),
    ])
}

fn char_boundary(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// A bounded source excerpt for one node: the node's byte span when it is
/// valid, otherwise the node's line window. Excerpts longer than the cap
/// keep a head and a tail with a truncation marker.
fn source_excerpt(graph: &ProgramGraph, node: &GraphNode) -> Json {
    let empty = crate::obj(vec![("available", Bool(false)), ("truncated", Bool(false)), ("text", crate::s(""))]);
    let Some(file) = node.file else { return empty };
    let Some(text) = graph.file_text(file) else { return empty };
    let bytes = text.as_bytes();
    let (start, end) = if node.end_byte > node.start_byte
        && (node.start_byte as usize) <= bytes.len()
        && (node.end_byte as usize) <= bytes.len()
    {
        let start = char_boundary(text, node.start_byte as usize);
        let end = char_boundary(text, node.end_byte as usize);
        (start, end.max(start))
    } else {
        let starts = rust_source::line_starts(text);
        let start = starts.get(node.start_line.saturating_sub(1) as usize).copied().unwrap_or(0) as usize;
        let end = match starts.get(node.end_line as usize) {
            Some(offset) => *offset as usize,
            None => text.len(),
        };
        (char_boundary(text, start), end.max(start).min(text.len()))
    };
    // Anchor the excerpt at the start of the node's first source line: a
    // node can begin mid-line (e.g. `fn` after `pub(crate) `), and the
    // excerpt must read exactly as the file does at start_line. The
    // line-window branch is already line-anchored, so this is a no-op
    // there.
    let start = text[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
    let slice = &text[start..end];
    let (excerpt, truncated) = if slice.len() <= SOURCE_EXCERPT_LIMIT {
        (slice.to_owned(), false)
    } else {
        let head = char_boundary(slice, SOURCE_EXCERPT_LIMIT / 2);
        let tail = char_boundary(slice, slice.len() - SOURCE_EXCERPT_LIMIT / 4);
        let tail = tail.max(head);
        (format!("{}\n...[excerpt truncated]...\n{}", &slice[..head], &slice[tail..]), true)
    };
    crate::obj(vec![
        ("available", Bool(true)),
        ("truncated", Bool(truncated)),
        ("text", crate::s(&excerpt)),
    ])
}

fn edge_row_json(graph: &ProgramGraph, row: &queries::EdgeRow) -> Json {
    let edge = &graph.edges[row.edge_index as usize];
    crate::obj(vec![
        ("edge_index", number(row.edge_index as u64)),
        ("direction", crate::s(if row.outgoing { "outgoing" } else { "incoming" })),
        ("edge_kind", crate::s(edge.kind.label())),
        ("other", node_ref(graph, row.other)),
        ("detail", detail_json(&edge.detail)),
    ])
}

fn query_raw(graph: &ProgramGraph) -> Json {
    crate::obj(vec![
        ("root", crate::s(&graph.root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("files", number(graph.files.len() as u64)),
        ("nodes", number(graph.nodes.len() as u64)),
        ("edges", number(graph.edges.len() as u64)),
        ("skipped", number(graph.skipped.len() as u64)),
    ])
}

// ---------------------------------------------------------------------------
// Evidence retention (in-tree convention: a process-wide bounded store).
// ---------------------------------------------------------------------------

fn retained_store() -> &'static Mutex<BTreeMap<String, Json>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, Json>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn retain_evidence(id: &str, record: &Json) {
    let mut store = retained_store().lock().unwrap_or_else(|poison| poison.into_inner());
    store.insert(id.to_owned(), record.clone());
    while store.len() > 256 {
        if let Some(first) = store.keys().next().cloned() {
            store.remove(&first);
        } else {
            break;
        }
    }
}

/// Build and retain the Evidence record for one operation. `payload` is the
/// normalized result handed back to the caller; `retained_normalized`,
/// when present, replaces it in the retained complete record (used by
/// build_program_graph, which retains the full graph serialization).
fn evidence(
    operation: &str,
    args: &Json,
    root: &str,
    root_digest: &str,
    payload: Json,
    raw: Json,
    mut limitations: Vec<String>,
    coverage: Json,
    retained_normalized: Option<Json>,
) -> crate::Result<Json> {
    limitations.sort();
    limitations.dedup();
    let subject = crate::obj(vec![
        ("kind", crate::s("source-tree")),
        ("path", crate::s(root)),
        ("root_digest", crate::s(root_digest)),
    ]);
    let provider = crate::obj(vec![
        ("id", crate::s("program-graph")),
        ("name", crate::s("program-graph")),
        ("version", Null),
    ]);
    let locations = Arr(vec![crate::obj(vec![
        ("kind", crate::s("source-root")),
        ("path", crate::s(root)),
    ])]);
    let semantic = crate::obj(vec![
        ("subject", subject.clone()),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", crate::s("rea.analysis")),
        ("operation", crate::s(operation)),
        ("parameters", args.clone()),
        ("raw_result", raw.clone()),
        ("normalized_result", payload.clone()),
        ("confidence", crate::s("derived")),
        ("authority", crate::s("shipped-artifact")),
        ("environment", Null),
        ("limitations", strings(limitations.clone())),
        ("relationship_coverage", coverage.clone()),
        ("locations", locations.clone()),
        ("evidence_links", Arr(Vec::new())),
    ]);
    let evidence_id = format!("ev_{}", crate::evidence_bundle::digest_json(&semantic)?);
    let complete_record = crate::obj(vec![
        ("evidence_id", crate::s(&evidence_id)),
        ("evidence_format", Num("2".into())),
        ("subject", subject.clone()),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", crate::s("rea.analysis")),
        ("operation", crate::s(operation)),
        ("parameters", args.clone()),
        ("caller_input_path", crate::s(root)),
        ("raw_result", raw),
        ("normalized_result", retained_normalized.unwrap_or_else(|| payload.clone())),
        ("confidence", crate::s("derived")),
        ("authority", crate::s("shipped-artifact")),
        ("environment", Null),
        ("limitations", strings(limitations.clone())),
        ("relationship_coverage", coverage.clone()),
        ("locations", locations.clone()),
        ("evidence_links", Arr(Vec::new())),
    ]);
    retain_evidence(&evidence_id, &complete_record);
    Ok(complete_record)
}

fn base_limitations(built: &Built) -> Vec<String> {
    let mut limitations = vec![
        "The graph is rebuilt from the source tree on every call; there is no incremental cache.".to_owned(),
        "Non-Rust languages use a lexical frontend: definitions, call sites and imports are observed by source shape, not by full type checking.".to_owned(),
        "Rust call resolution is name-based within the ingested tree; cross-crate or macro-generated targets outside the tree stay unresolved.".to_owned(),
    ];
    if built.truncated {
        limitations.push("The file budget was exhausted; the tree was only partially ingested.".to_owned());
    }
    if !built.graph.skipped.is_empty() {
        limitations.push(format!(
            "{} tree entries were skipped; every skip is recorded with a reason in the raw result.",
            built.graph.skipped.len()
        ));
    }
    limitations
}

// ---------------------------------------------------------------------------
// Graph construction.
// ---------------------------------------------------------------------------

struct Built {
    graph: ProgramGraph,
    resolution: ResolutionStats,
    truncated: bool,
}

fn load(operation: &str, args: &Json) -> crate::Result<Built> {
    let root = root_arg(operation, args)?;
    build_graph(operation, &root, optional_u64(args, "max_files"), optional_u64(args, "max_file_bytes"))
}

fn build_graph(
    operation: &str,
    root: &str,
    max_files: Option<u64>,
    max_file_bytes: Option<u64>,
) -> crate::Result<Built> {
    let path = Path::new(root);
    let max_files = max_files.unwrap_or(ingest::DEFAULT_MAX_FILES).min(ingest::MAX_FILES_CEILING);
    let max_file_bytes = max_file_bytes
        .unwrap_or(ingest::DEFAULT_MAX_FILE_BYTES)
        .min(ingest::MAX_FILE_BYTES_CEILING);
    let ingested = ingest::ingest(path, max_files, max_file_bytes).map_err(|error| root_issue(operation, &error))?;
    let mut builder = Builder::new();
    let mut pending: Vec<Pending> = Vec::new();
    for (relative, language, bytes) in &ingested.files {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let sha = ingest::sha256_hex(bytes);
        let file_index = builder.files.len() as u32;
        let file_node = builder.add_file(relative.clone(), language.clone(), bytes.len() as u64, sha, text.clone());
        if language == "rust" {
            let mut extractor = rust_source::Extractor::new(&text, file_index, file_node);
            extractor.extract(&mut builder, &mut pending);
        } else {
            lexical_source::extract(&text, file_index, file_node, language, &mut builder, &mut pending);
        }
    }
    for (path, reason) in &ingested.skipped {
        builder.skip(path.clone(), reason.clone());
    }
    let resolution = resolve(&mut builder, pending);
    let graph = builder.finish(root.to_owned(), ingested.root_digest);
    Ok(Built { graph, resolution, truncated: ingested.truncated })
}

#[derive(Default)]
struct ResolutionStats {
    callsites_resolved: u64,
    callsites_ambiguous: u64,
    callsites_unresolved: u64,
    typerefs_resolved: u64,
    typerefs_ambiguous: u64,
    typerefs_unresolved: u64,
    imports_resolved: u64,
    imports_ambiguous: u64,
    imports_unresolved: u64,
    modules_resolved: u64,
    modules_unresolved: u64,
    impl_members_wired: u64,
    impl_members_unresolved: u64,
    implements_wired: u64,
    implements_unresolved: u64,
    supers_wired: u64,
    supers_unresolved: u64,
}

fn resolution_json(stats: &ResolutionStats) -> Json {
    crate::obj(vec![
        (
            "callsites",
            crate::obj(vec![
                ("resolved", number(stats.callsites_resolved)),
                ("ambiguous", number(stats.callsites_ambiguous)),
                ("unresolved", number(stats.callsites_unresolved)),
            ]),
        ),
        (
            "typerefs",
            crate::obj(vec![
                ("resolved", number(stats.typerefs_resolved)),
                ("ambiguous", number(stats.typerefs_ambiguous)),
                ("unresolved", number(stats.typerefs_unresolved)),
            ]),
        ),
        (
            "imports",
            crate::obj(vec![
                ("resolved", number(stats.imports_resolved)),
                ("ambiguous", number(stats.imports_ambiguous)),
                ("unresolved", number(stats.imports_unresolved)),
            ]),
        ),
        (
            "modules",
            crate::obj(vec![
                ("resolved", number(stats.modules_resolved)),
                ("unresolved", number(stats.modules_unresolved)),
            ]),
        ),
        (
            "impl_members",
            crate::obj(vec![
                ("wired", number(stats.impl_members_wired)),
                ("unresolved", number(stats.impl_members_unresolved)),
            ]),
        ),
        (
            "implements",
            crate::obj(vec![
                ("wired", number(stats.implements_wired)),
                ("unresolved", number(stats.implements_unresolved)),
            ]),
        ),
        (
            "trait_supers",
            crate::obj(vec![
                ("wired", number(stats.supers_wired)),
                ("unresolved", number(stats.supers_unresolved)),
            ]),
        ),
    ])
}

/// The resolution pass: once every file has been parsed and the full
/// definition name index exists, every pending relation is resolved by
/// name, wired with an edge when unique, and annotated with an explicit
/// state (resolved / ambiguous / unresolved) plus candidates or reason.
fn resolve(builder: &mut Builder, pending: Vec<Pending>) -> ResolutionStats {
    let mut stats = ResolutionStats::default();
    let mut by_name: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut by_owner: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
    for node in &builder.nodes {
        if !node.kind.is_definition() {
            continue;
        }
        by_name.entry(node.name.clone()).or_default().push(node.id);
        if let Some(owner) = node.detail.get("owner_type") {
            by_owner.entry((owner.clone(), node.name.clone())).or_default().push(node.id);
        }
    }
    let mut stems: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut paths: BTreeMap<String, u32> = BTreeMap::new();
    for (index, file) in builder.files.iter().enumerate() {
        let name = file.path.rsplit('/').next().unwrap_or(&file.path);
        let stem = name.split('.').next().unwrap_or(name);
        stems.entry(stem.to_owned()).or_default().push(index as u32);
        paths.insert(file.path.clone(), index as u32);
    }
    let mut file_node_of: Vec<u32> = vec![u32::MAX; builder.files.len()];
    for node in &builder.nodes {
        if node.kind == NodeKind::File {
            if let Some(index) = node.file {
                if (index as usize) < file_node_of.len() {
                    file_node_of[index as usize] = node.id;
                }
            }
        }
    }
    let mut contains_pairs: BTreeSet<(u32, u32)> = BTreeSet::new();
    for edge in &builder.edges {
        if edge.kind == EdgeKind::Contains {
            contains_pairs.insert((edge.from, edge.to));
        }
    }
    for item in pending {
        match item {
            Pending::CallSite { node, callee, macro_call } => {
                resolve_callsite(builder, &mut stats, &by_name, &by_owner, node, &callee, macro_call);
            }
            Pending::TypeRef { node, last_segment } => {
                resolve_typeref(builder, &mut stats, &by_name, node, &last_segment);
            }
            Pending::Import { node, last_segment, glob } => {
                resolve_import(builder, &mut stats, &stems, &file_node_of, node, &last_segment, glob);
            }
            Pending::Mod { node, name, current_file } => {
                resolve_mod(builder, &mut stats, &paths, &file_node_of, node, &name, current_file);
            }
            Pending::ImplMember { node, owner_type } => {
                resolve_impl_member(builder, &mut stats, &by_name, &mut contains_pairs, node, &owner_type);
            }
            Pending::ImplTrait { target, trait_name, lexical } => {
                resolve_impl_trait(builder, &mut stats, &by_name, &target, &trait_name, lexical);
            }
            Pending::TraitSuper { sub, super_name } => {
                resolve_trait_super(builder, &mut stats, &by_name, sub, &super_name);
            }
        }
    }
    stats
}

fn resolve_callsite(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    by_name: &BTreeMap<String, Vec<u32>>,
    by_owner: &BTreeMap<(String, String), Vec<u32>>,
    node: u32,
    callee: &str,
    macro_call: bool,
) {
    let granularity = builder
        .nodes
        .get(node as usize)
        .and_then(|node| node.detail.get("granularity"))
        .cloned()
        .unwrap_or_else(|| "structural".into());
    let segments: Vec<&str> = callee.split([':', '.']).filter(|segment| !segment.is_empty()).collect();
    let leaf = segments.last().copied().unwrap_or(callee);
    let head = segments.first().copied().unwrap_or("");
    let qualified = segments.len() > 1;
    let accepts = |kind: NodeKind| {
        if macro_call {
            kind == NodeKind::Macro
        } else {
            matches!(kind, NodeKind::Function | NodeKind::Method | NodeKind::Macro | NodeKind::Const | NodeKind::Type)
        }
    };
    let mut candidates: Vec<u32> = Vec::new();
    if let Some(list) = by_name.get(leaf) {
        for id in list {
            if (*id as usize) < builder.nodes.len()
                && builder.nodes[*id as usize].kind.is_definition()
                && accepts(builder.nodes[*id as usize].kind)
            {
                candidates.push(*id);
            }
        }
    }
    let mut chosen: Option<u32> = None;
    let mut state = "unresolved";
    if candidates.len() == 1 {
        chosen = Some(candidates[0]);
        state = "resolved";
    } else if candidates.len() > 1 {
        let preferred: Vec<u32> = candidates
            .iter()
            .copied()
            .filter(|id| matches!(builder.nodes[*id as usize].kind, NodeKind::Function | NodeKind::Method | NodeKind::Macro))
            .collect();
        if preferred.len() == 1 {
            chosen = Some(preferred[0]);
            state = "resolved";
        } else {
            state = "ambiguous";
        }
    }
    if chosen.is_none() && qualified && head.chars().next().is_some_and(|character| character.is_uppercase()) {
        let mut owners: Vec<u32> = Vec::new();
        if let Some(list) = by_owner.get(&(head.to_owned(), leaf.to_owned())) {
            for id in list {
                if (*id as usize) < builder.nodes.len() && accepts(builder.nodes[*id as usize].kind) {
                    owners.push(*id);
                }
            }
        }
        if owners.len() == 1 {
            chosen = Some(owners[0]);
            state = "resolved";
        } else if owners.len() > 1 {
            state = "ambiguous";
            candidates.extend(owners);
            candidates.sort_unstable();
            candidates.dedup();
        }
    }
    // Candidate labels are formatted while the builder is still shared; the
    // node itself takes a mutable borrow below.
    let shown: Vec<String> = if state == "ambiguous" {
        candidates
            .iter()
            .take(6)
            .map(|id| {
                let other = &builder.nodes[*id as usize];
                format!("{}:{}:{}", other.id + 1, other.kind.label(), other.name)
            })
            .collect()
    } else {
        Vec::new()
    };
    let Some(entry) = builder.nodes.get_mut(node as usize) else { return };
    entry.detail.insert("resolution".into(), state.to_owned());
    match state {
        "resolved" => {
            let target = chosen.expect("a resolved callsite carries a target");
            let mut detail = BTreeMap::new();
            detail.insert("resolution".into(), "resolved".into());
            detail.insert("confidence".into(), granularity);
            builder.add_edge(node, target, EdgeKind::Calls, detail);
            stats.callsites_resolved += 1;
        }
        "ambiguous" => {
            entry.detail.insert("candidates".into(), shown.join(","));
            stats.callsites_ambiguous += 1;
        }
        _ => {
            entry.detail.insert(
                "reason".into(),
                if macro_call { "no-macro-definition-in-tree" } else { "no-callable-definition-in-tree" }.into(),
            );
            stats.callsites_unresolved += 1;
        }
    }
}

fn resolve_typeref(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    by_name: &BTreeMap<String, Vec<u32>>,
    node: u32,
    last_segment: &str,
) {
    let granularity = builder
        .nodes
        .get(node as usize)
        .and_then(|node| node.detail.get("granularity"))
        .cloned()
        .unwrap_or_else(|| "structural".into());
    let mut candidates: Vec<u32> = Vec::new();
    if let Some(list) = by_name.get(last_segment) {
        for id in list {
            if (*id as usize) < builder.nodes.len() && builder.nodes[*id as usize].kind == NodeKind::Type {
                candidates.push(*id);
            }
        }
    }
    // Candidate labels are formatted while the builder is still shared; the
    // node itself takes a mutable borrow below.
    let shown: Vec<String> = if candidates.len() > 1 {
        candidates
            .iter()
            .take(6)
            .map(|id| {
                let other = &builder.nodes[*id as usize];
                format!("{}:{}", other.id + 1, other.name)
            })
            .collect()
    } else {
        Vec::new()
    };
    let Some(entry) = builder.nodes.get_mut(node as usize) else { return };
    if candidates.len() == 1 {
        entry.detail.insert("resolution".into(), "resolved".into());
        let target = candidates[0];
        let mut detail = BTreeMap::new();
        detail.insert("resolution".into(), "resolved".into());
        detail.insert("confidence".into(), granularity);
        builder.add_edge(node, target, EdgeKind::References, detail);
        stats.typerefs_resolved += 1;
    } else if candidates.len() > 1 {
        entry.detail.insert("resolution".into(), "ambiguous".into());
        entry.detail.insert("candidates".into(), shown.join(","));
        stats.typerefs_ambiguous += 1;
    } else {
        entry.detail.insert("resolution".into(), "unresolved".into());
        entry.detail.insert("reason".into(), "no-type-definition-in-tree".into());
        stats.typerefs_unresolved += 1;
    }
}

fn resolve_import(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    stems: &BTreeMap<String, Vec<u32>>,
    file_node_of: &[u32],
    node: u32,
    last_segment: &str,
    glob: bool,
) {
    let granularity = builder
        .nodes
        .get(node as usize)
        .and_then(|node| node.detail.get("granularity"))
        .cloned()
        .unwrap_or_else(|| "structural".into());
    let mut targets: Vec<u32> = Vec::new();
    if let Some(list) = stems.get(last_segment) {
        for index in list {
            let file_node = file_node_of.get(*index as usize).copied().unwrap_or(u32::MAX);
            if file_node != u32::MAX && !targets.contains(&file_node) {
                targets.push(file_node);
            }
        }
    }
    let Some(entry) = builder.nodes.get_mut(node as usize) else { return };
    if targets.len() == 1 {
        entry.detail.insert("resolution".into(), "resolved".into());
        let mut detail = BTreeMap::new();
        detail.insert("resolution".into(), "resolved".into());
        detail.insert("confidence".into(), granularity);
        if glob {
            detail.insert("glob".into(), "true".into());
        }
        builder.add_edge(node, targets[0], EdgeKind::Imports, detail);
        stats.imports_resolved += 1;
    } else if targets.len() > 1 {
        entry.detail.insert("resolution".into(), "ambiguous".into());
        let shown: Vec<String> = targets.iter().take(6).map(|id| (id + 1).to_string()).collect();
        entry.detail.insert("candidates".into(), shown.join(","));
        stats.imports_ambiguous += 1;
    } else {
        entry.detail.insert("resolution".into(), "unresolved".into());
        entry.detail.insert("reason".into(), "no-file-matches-import-stem".into());
        stats.imports_unresolved += 1;
    }
}

fn resolve_mod(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    paths: &BTreeMap<String, u32>,
    file_node_of: &[u32],
    node: u32,
    name: &str,
    current_file: u32,
) {
    let current = builder
        .files
        .get(current_file as usize)
        .map(|file| file.path.clone())
        .unwrap_or_default();
    let dir = current.rsplit_once('/').map(|(dir, _)| dir.to_owned()).unwrap_or_default();
    let candidates = [
        if dir.is_empty() { format!("{name}.rs") } else { format!("{dir}/{name}.rs") },
        if dir.is_empty() { format!("{name}/mod.rs") } else { format!("{dir}/{name}/mod.rs") },
    ];
    let mut found: Vec<u32> = Vec::new();
    for candidate in &candidates {
        if let Some(index) = paths.get(candidate) {
            let file_node = file_node_of.get(*index as usize).copied().unwrap_or(u32::MAX);
            if file_node != u32::MAX && !found.contains(&file_node) {
                found.push(file_node);
            }
        }
    }
    let Some(entry) = builder.nodes.get_mut(node as usize) else { return };
    if found.len() == 1 {
        entry.detail.insert("resolution".into(), "resolved".into());
        let mut detail = BTreeMap::new();
        detail.insert("resolution".into(), "resolved".into());
        builder.add_edge(node, found[0], EdgeKind::References, detail);
        stats.modules_resolved += 1;
    } else {
        entry.detail.insert("resolution".into(), "unresolved".into());
        entry.detail.insert("reason".into(), "module-file-not-found".into());
        stats.modules_unresolved += 1;
    }
}

fn resolve_impl_member(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    by_name: &BTreeMap<String, Vec<u32>>,
    contains_pairs: &mut BTreeSet<(u32, u32)>,
    node: u32,
    owner_type: &str,
) {
    let mut owners: Vec<u32> = Vec::new();
    if let Some(list) = by_name.get(owner_type) {
        for id in list {
            if (*id as usize) < builder.nodes.len() && builder.nodes[*id as usize].kind == NodeKind::Type {
                owners.push(*id);
            }
        }
    }
    if owners.len() == 1 {
        if !contains_pairs.contains(&(owners[0], node)) {
            let mut detail = BTreeMap::new();
            detail.insert("impl_member".into(), "true".into());
            builder.add_edge(owners[0], node, EdgeKind::Contains, detail);
            contains_pairs.insert((owners[0], node));
        }
        stats.impl_members_wired += 1;
    } else if let Some(entry) = builder.nodes.get_mut(node as usize) {
        entry.detail.insert(
            "impl_owner_resolution".into(),
            if owners.is_empty() { "unresolved" } else { "ambiguous" }.into(),
        );
        stats.impl_members_unresolved += 1;
    }
}

fn resolve_impl_trait(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    by_name: &BTreeMap<String, Vec<u32>>,
    target: &str,
    trait_name: &str,
    lexical: bool,
) {
    let unique_type = |name: &str| -> Option<u32> {
        let list = by_name.get(name)?;
        let types: Vec<u32> = list
            .iter()
            .copied()
            .filter(|id| (*id as usize) < builder.nodes.len() && builder.nodes[*id as usize].kind == NodeKind::Type)
            .collect();
        if types.len() == 1 {
            Some(types[0])
        } else {
            None
        }
    };
    let target_node = unique_type(target);
    let trait_node = unique_type(trait_name);
    if let (Some(target_node), Some(trait_node)) = (target_node, trait_node) {
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), if lexical { "lexical" } else { "structural" }.into());
        builder.add_edge(target_node, trait_node, EdgeKind::Implements, detail);
        stats.implements_wired += 1;
    } else {
        stats.implements_unresolved += 1;
    }
}

fn resolve_trait_super(
    builder: &mut Builder,
    stats: &mut ResolutionStats,
    by_name: &BTreeMap<String, Vec<u32>>,
    sub: u32,
    super_name: &str,
) {
    let mut candidates: Vec<u32> = Vec::new();
    if let Some(list) = by_name.get(super_name) {
        for id in list {
            if (*id as usize) < builder.nodes.len() && builder.nodes[*id as usize].kind == NodeKind::Type {
                candidates.push(*id);
            }
        }
    }
    if candidates.len() == 1 {
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), "structural".into());
        builder.add_edge(sub, candidates[0], EdgeKind::Implements, detail);
        stats.supers_wired += 1;
    } else {
        stats.supers_unresolved += 1;
    }
}

// ---------------------------------------------------------------------------
// Tool handlers.
// ---------------------------------------------------------------------------

fn build_program_graph(args: &Json) -> crate::Result<Json> {
    let operation = "build_program_graph";
    let root = root_arg(operation, args)?;
    let max_files = optional_u64(args, "max_files").unwrap_or(ingest::DEFAULT_MAX_FILES).min(ingest::MAX_FILES_CEILING);
    let max_file_bytes = optional_u64(args, "max_file_bytes")
        .unwrap_or(ingest::DEFAULT_MAX_FILE_BYTES)
        .min(ingest::MAX_FILE_BYTES_CEILING);
    let built = build_graph(operation, &root, Some(max_files), Some(max_file_bytes))?;
    let graph = &built.graph;
    let mut node_kind_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for kind in NodeKind::all() {
        node_kind_counts.insert(kind.label(), 0);
    }
    for node in &graph.nodes {
        *node_kind_counts.entry(node.kind.label()).or_default() += 1;
    }
    let mut edge_kind_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for kind in EdgeKind::all() {
        edge_kind_counts.insert(kind.label(), 0);
    }
    for edge in &graph.edges {
        *edge_kind_counts.entry(edge.kind.label()).or_default() += 1;
    }
    let mut language_counts: BTreeMap<String, u64> = BTreeMap::new();
    for file in &graph.files {
        *language_counts.entry(file.language.clone()).or_default() += 1;
    }
    let sample_definitions: Vec<Json> = graph
        .nodes
        .iter()
        .filter(|node| node.kind.is_definition())
        .take(SAMPLE_DEFINITION_CAP)
        .map(|node| node_ref(graph, node.id))
        .collect();
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let raw = crate::obj(vec![
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("files", files_json(graph)),
        ("skipped", skipped_json(graph)),
    ]);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("truncated", Bool(built.truncated)),
        (
            "limits",
            crate::obj(vec![
                ("max_files", number(max_files)),
                ("max_file_bytes", number(max_file_bytes)),
            ]),
        ),
        ("files", number(graph.files.len() as u64)),
        ("nodes", number(graph.nodes.len() as u64)),
        ("edges", number(graph.edges.len() as u64)),
        ("skipped", number(graph.skipped.len() as u64)),
        ("node_kinds", counts_json(&node_kind_counts)),
        ("edge_kinds", counts_json(&edge_kind_counts)),
        (
            "languages",
            crate::obj(language_counts.iter().map(|(key, value)| (key.as_str(), number(*value))).collect()),
        ),
        (
            "skipped_sample",
            Arr(
                graph
                    .skipped
                    .iter()
                    .take(SKIPPED_SAMPLE_CAP)
                    .map(|entry| crate::obj(vec![("path", crate::s(&entry.path)), ("reason", crate::s(&entry.reason))]))
                    .collect(),
            ),
        ),
        ("resolution", resolution_json(&built.resolution)),
        ("sample_definitions", Arr(sample_definitions)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    // The retained complete record carries the full graph serialization.
    let full_graph = crate::obj(vec![
        ("root", crate::s(&graph.root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("files", files_json(graph)),
        ("nodes", Arr(graph.nodes.iter().map(|node| node_json(graph, node)).collect())),
        ("edges", Arr(graph.edges.iter().map(edge_json).collect())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, raw, limitations, coverage, Some(full_graph))
}

fn kind_property_keys(kind: NodeKind) -> Vec<&'static str> {
    match kind {
        NodeKind::File => vec!["path", "language", "bytes", "sha256"],
        NodeKind::Module => vec!["visibility", "inline", "resolution", "reason"],
        NodeKind::Function | NodeKind::Method => vec![
            "visibility", "modifiers", "owner_type", "granularity", "confidence", "span", "prototype",
            "interface_member", "resolution", "candidates", "reason", "impl_owner_resolution",
        ],
        NodeKind::Type => vec!["type_kind", "visibility", "granularity", "confidence", "span"],
        NodeKind::Field => vec!["field", "variant", "visibility", "owner_type", "granularity"],
        NodeKind::Const => vec!["visibility", "owner_type", "granularity", "impl_owner_resolution"],
        NodeKind::Macro => vec!["style", "granularity"],
        NodeKind::Attribute => vec!["text", "scope"],
        NodeKind::CallSite => vec!["call_kind", "resolution", "granularity", "candidates", "reason"],
        NodeKind::Import => vec!["granularity", "glob", "resolution", "candidates", "reason"],
        NodeKind::TypeRef => vec!["path", "resolution", "granularity", "candidates", "reason"],
    }
}

fn graph_schema(args: &Json) -> crate::Result<Json> {
    let operation = "graph_schema";
    let root = root_arg(operation, args)?;
    // Bind the evidence to the tree without parsing it: ingest only.
    let path = Path::new(&root);
    let max_files = optional_u64(args, "max_files").unwrap_or(ingest::DEFAULT_MAX_FILES).min(ingest::MAX_FILES_CEILING);
    let max_file_bytes = optional_u64(args, "max_file_bytes")
        .unwrap_or(ingest::DEFAULT_MAX_FILE_BYTES)
        .min(ingest::MAX_FILE_BYTES_CEILING);
    let ingested = ingest::ingest(path, max_files, max_file_bytes).map_err(|error| root_issue(operation, &error))?;
    let mut language_counts: BTreeMap<String, u64> = BTreeMap::new();
    for (_, language, _) in &ingested.files {
        *language_counts.entry(language.clone()).or_default() += 1;
    }
    let limitations = vec![
        "The schema is static; node ids are stable only for the same tree and the same build limits.".to_owned(),
        "Each tool call rebuilds the graph from the source tree; there is no incremental cache.".to_owned(),
    ];
    let coverage = coverage_json(ingested.files.len() as u64, ingested.files.len() as u64, !ingested.truncated);
    let raw = crate::obj(vec![
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&ingested.root_digest)),
        ("files", number(ingested.files.len() as u64)),
    ]);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&ingested.root_digest)),
        ("files", number(ingested.files.len() as u64)),
        (
            "id_scheme",
            crate::s(
                "1-based dense integers assigned in sorted-path source order; node ids are stable only for the same tree and the same build limits.",
            ),
        ),
        (
            "node_kinds",
            Arr(
                NodeKind::all()
                    .iter()
                    .map(|kind| {
                        crate::obj(vec![
                            ("kind", crate::s(kind.label())),
                            ("definition", Bool(kind.is_definition())),
                            (
                                "property_keys",
                                Arr(kind_property_keys(*kind).iter().map(|key| crate::s(key)).collect()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "edge_kinds",
            Arr(EdgeKind::all().iter().map(|kind| crate::s(kind.label())).collect()),
        ),
        (
            "languages",
            crate::obj(language_counts.iter().map(|(key, value)| (key.as_str(), number(*value))).collect()),
        ),
        (
            "supported_languages",
            Arr(ingest::supported_languages().iter().map(|name| crate::s(name)).collect()),
        ),
        (
            "skip_directories",
            Arr(ingest::skip_directory_names().iter().map(|name| crate::s(name)).collect()),
        ),
        (
            "limits",
            crate::obj(vec![
                ("max_files", number(max_files)),
                ("max_files_ceiling", number(ingest::MAX_FILES_CEILING)),
                ("max_file_bytes", number(max_file_bytes)),
                ("max_file_bytes_ceiling", number(ingest::MAX_FILE_BYTES_CEILING)),
                ("neighbor_limit_cap", number(NEIGHBOR_LIMIT_CAP)),
                ("subgraph_depth_cap", number(SUBGRAPH_DEPTH_CAP)),
                ("subgraph_nodes_cap", number(SUBGRAPH_NODES_CAP)),
                ("search_limit_cap", number(SEARCH_LIMIT_CAP)),
                ("overview_file_row_cap", number(OVERVIEW_FILE_ROW_CAP as u64)),
                ("source_excerpt_cap", number(SOURCE_EXCERPT_LIMIT as u64)),
                ("call_path_hops_cap", number(CALL_PATH_HOPS_CAP)),
                ("call_path_visited_cap", number(CALL_PATH_VISITED_CAP as u64)),
                ("evidence_store_cap", number(256)),
            ]),
        ),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &ingested.root_digest, payload, raw, limitations, coverage, None)
}

fn graph_overview(args: &Json) -> crate::Result<Json> {
    let operation = "graph_overview";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let mut symbol_counts: BTreeMap<u32, BTreeMap<&'static str, u64>> = BTreeMap::new();
    for node in &graph.nodes {
        if let Some(file) = node.file {
            *symbol_counts.entry(file).or_default().entry(node.kind.label()).or_default() += 1;
        }
    }
    let mut edge_counts: BTreeMap<u32, u64> = BTreeMap::new();
    for edge in &graph.edges {
        if let Some(file) = graph.nodes.get(edge.from as usize).and_then(|node| node.file) {
            *edge_counts.entry(file).or_default() += 1;
        }
    }
    let mut rows: Vec<Json> = Vec::new();
    let mut rows_truncated = false;
    for (index, file) in graph.files.iter().enumerate() {
        if rows.len() >= OVERVIEW_FILE_ROW_CAP {
            rows_truncated = true;
            break;
        }
        let symbols = match symbol_counts.get(&(index as u32)) {
            Some(counts) => counts_json(counts),
            None => crate::obj(Vec::new()),
        };
        rows.push(crate::obj(vec![
            ("index", number(index as u64 + 1)),
            ("path", crate::s(&file.path)),
            ("language", crate::s(&file.language)),
            ("bytes", number(file.bytes)),
            ("symbols", symbols),
            ("outgoing_edges", number(edge_counts.get(&(index as u32)).copied().unwrap_or(0))),
        ]));
    }
    let mut candidates: Vec<Json> = Vec::new();
    for node in &graph.nodes {
        if !matches!(node.kind, NodeKind::Function | NodeKind::Method) {
            continue;
        }
        let entry_like = matches!(node.name.as_str(), "main" | "run" | "start" | "entry" | "lib_main")
            || node.name.starts_with("test");
        if entry_like && candidates.len() < OVERVIEW_ENTRY_CANDIDATE_CAP {
            candidates.push(node_ref(graph, node.id));
        }
    }
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated && !rows_truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        (
            "totals",
            crate::obj(vec![
                ("files", number(graph.files.len() as u64)),
                ("nodes", number(graph.nodes.len() as u64)),
                ("edges", number(graph.edges.len() as u64)),
                ("skipped", number(graph.skipped.len() as u64)),
            ]),
        ),
        ("file_rows", Arr(rows)),
        ("file_rows_truncated", Bool(rows_truncated)),
        ("entry_candidates", Arr(candidates)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_node(args: &Json) -> crate::Result<Json> {
    let operation = "graph_node";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let id = target_id_arg(operation, args, "id")?;
    let index = require_node(graph, id, operation, "id")?;
    let node = &graph.nodes[index as usize];
    let rows = queries::edge_rows(graph, index, queries::Direction::Both, &[], EDGE_ROW_CAP as usize * 2);
    let incoming: Vec<Json> = rows.iter().filter(|row| !row.outgoing).map(|row| edge_row_json(graph, row)).collect();
    let outgoing: Vec<Json> = rows.iter().filter(|row| row.outgoing).map(|row| edge_row_json(graph, row)).collect();
    let excerpt = source_excerpt(graph, node);
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("node", node_json(graph, node)),
        ("source_excerpt", excerpt),
        ("incoming_edges", Arr(incoming)),
        ("outgoing_edges", Arr(outgoing)),
        ("edge_row_cap", number(EDGE_ROW_CAP)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_neighbors(args: &Json) -> crate::Result<Json> {
    let operation = "graph_neighbors";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let id = target_id_arg(operation, args, "id")?;
    let index = require_node(graph, id, operation, "id")?;
    let direction = match optional_text(args, "direction").as_deref() {
        Some("outgoing") => queries::Direction::Outgoing,
        Some("incoming") => queries::Direction::Incoming,
        _ => queries::Direction::Both,
    };
    let kinds = optional_edge_kind_filter(args, "edge_kinds").unwrap_or_default();
    let limit = optional_u64(args, "limit").unwrap_or(NEIGHBOR_LIMIT_DEFAULT).min(NEIGHBOR_LIMIT_CAP) as usize;
    let rows = queries::edge_rows(graph, index, direction, &kinds, limit);
    let total = graph
        .edges_of(index, true)
        .chain(graph.edges_of(index, false))
        .filter(|edge| kinds.is_empty() || kinds.contains(&edge.kind))
        .count();
    let truncated = total > rows.len();
    let node = graph.node(index);
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("center", node.map(|_| node_ref(graph, index)).unwrap_or(Null)),
        ("direction", crate::s(match direction {
            queries::Direction::Outgoing => "outgoing",
            queries::Direction::Incoming => "incoming",
            queries::Direction::Both => "both",
        })),
        ("edge_kinds", Arr(kinds.iter().map(|kind| crate::s(kind.label())).collect())),
        ("rows", Arr(rows.iter().map(|row| edge_row_json(graph, row)).collect())),
        ("total", number(total as u64)),
        ("truncated", Bool(truncated)),
        ("limit", number(limit as u64)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_subgraph(args: &Json) -> crate::Result<Json> {
    let operation = "graph_subgraph";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let id = target_id_arg(operation, args, "id")?;
    let index = require_node(graph, id, operation, "id")?;
    let depth = optional_u64(args, "depth").unwrap_or(1).clamp(1, SUBGRAPH_DEPTH_CAP) as u32;
    let max_nodes = optional_u64(args, "max_nodes").unwrap_or(SUBGRAPH_NODES_DEFAULT).min(SUBGRAPH_NODES_CAP) as usize;
    let (nodes, edges, capped) = queries::neighborhood(graph, index, depth, max_nodes);
    let truncated = capped || nodes.len() >= max_nodes;
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("center", node_ref(graph, index)),
        ("depth", number(depth as u64)),
        ("max_nodes", number(max_nodes as u64)),
        ("node_count", number(nodes.len() as u64)),
        ("edge_count", number(edges.len() as u64)),
        ("truncated", Bool(truncated)),
        ("nodes", Arr(nodes.iter().map(|index| node_json(graph, &graph.nodes[*index as usize])).collect())),
        ("edges", Arr(edges.iter().map(|index| edge_json(&graph.edges[*index as usize])).collect())),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_search(args: &Json) -> crate::Result<Json> {
    let operation = "graph_search";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let query = match admission::arg_text(args, "query") {
        Some(text) => text.to_owned(),
        None => return Err(admission::analysis_input(
            operation,
            vec![admission::issue(
                admission::text_path(&["query"]),
                "missing_argument",
                Some("query must be a non-empty name fragment."),
                None,
                None,
            )],
            None,
        )),
    };
    let kinds = optional_kind_filter(args, "kinds").unwrap_or_default();
    let limit = optional_u64(args, "limit").unwrap_or(SEARCH_LIMIT_DEFAULT).min(SEARCH_LIMIT_CAP) as usize;
    let (hits, total) = queries::search_definitions(graph, &query, &kinds, limit);
    let truncated = total > hits.len();
    let rows: Vec<Json> = hits
        .iter()
        .map(|hit| {
            let node = &graph.nodes[hit.node as usize];
            crate::obj(vec![
                ("id", number(node.id as u64 + 1)),
                ("kind", crate::s(node.kind.label())),
                ("name", crate::s(&node.name)),
                ("file", node.file.map(|index| number(index as u64 + 1)).unwrap_or(Null)),
                ("start_line", number(node.start_line as u64)),
                ("signature", crate::s(&node.signature)),
                ("rank", number(hit.rank as u64)),
            ])
        })
        .collect();
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("query", crate::s(&query)),
        ("kinds", Arr(kinds.iter().map(|kind| crate::s(kind.label())).collect())),
        ("hits", Arr(rows)),
        ("total_matches", number(total as u64)),
        ("truncated", Bool(truncated)),
        ("limit", number(limit as u64)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_context(args: &Json) -> crate::Result<Json> {
    let operation = "graph_context";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let text = target_text(operation, args, "target")?;
    let index = resolve_target_arg(graph, &text, operation, "target")?;
    let node = &graph.nodes[index as usize];
    let context = queries::symbol_context(graph, index, CONTEXT_LIST_CAP);
    let excerpt = source_excerpt(graph, node);
    let attributes: Vec<Json> = context
        .attributes
        .iter()
        .map(|other| {
            let node = &graph.nodes[*other as usize];
            let text = node.detail.get("text").cloned().unwrap_or_else(|| node.signature.clone());
            crate::obj(vec![("id", number(node.id as u64 + 1)), ("text", crate::s(&text))])
        })
        .collect();
    let callers: Vec<Json> = context.callers.iter().map(|other| node_ref(graph, *other)).collect();
    let callees: Vec<Json> = context.callees.iter().map(|other| node_ref(graph, *other)).collect();
    let unresolved_calls: Vec<Json> = context
        .unresolved_calls
        .iter()
        .map(|other| {
            let node = &graph.nodes[*other as usize];
            let state = node.detail.get("resolution").cloned().unwrap_or_else(|| "unresolved".into());
            crate::obj(vec![
                ("id", number(node.id as u64 + 1)),
                ("text", crate::s(&node.name)),
                ("state", crate::s(&state)),
            ])
        })
        .collect();
    let type_references: Vec<Json> = context
        .type_references
        .iter()
        .map(|(other, state)| {
            let node = &graph.nodes[*other as usize];
            let path = node.detail.get("path").cloned().unwrap_or_default();
            crate::obj(vec![
                ("id", number(node.id as u64 + 1)),
                ("name", crate::s(&node.name)),
                ("path", crate::s(&path)),
                ("resolution", crate::s(state)),
            ])
        })
        .collect();
    let file_imports: Vec<Json> = context
        .file_imports
        .iter()
        .map(|other| {
            let node = &graph.nodes[*other as usize];
            let state = node.detail.get("resolution").cloned().unwrap_or_else(|| "unresolved".into());
            crate::obj(vec![
                ("id", number(node.id as u64 + 1)),
                ("text", crate::s(&node.name)),
                ("resolution", crate::s(&state)),
            ])
        })
        .collect();
    let siblings: Vec<Json> = context.siblings.iter().map(|other| node_ref(graph, *other)).collect();
    let unresolved_typerefs = context.type_references.iter().filter(|(_, state)| state != "resolved").count();
    let unresolved_imports = context
        .file_imports
        .iter()
        .filter(|other| {
            graph
                .nodes
                .get(**other as usize)
                .and_then(|node| node.detail.get("resolution"))
                .map(|state| state != "resolved")
                .unwrap_or(true)
        })
        .count();
    let coverage_note = format!(
        "{} unresolved call site(s), {} unresolved or ambiguous type reference(s) and {} unresolved import(s) remain inside this context; every unresolved relation is recorded with its reason instead of being dropped.",
        context.unresolved_calls.len(),
        unresolved_typerefs,
        unresolved_imports
    );
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("target", crate::s(&text)),
        ("node", node_json(graph, node)),
        ("source_excerpt", excerpt),
        ("attributes", Arr(attributes)),
        ("callers", Arr(callers)),
        ("callees", Arr(callees)),
        ("unresolved_calls", Arr(unresolved_calls)),
        ("type_references", Arr(type_references)),
        ("file_imports", Arr(file_imports)),
        ("siblings", Arr(siblings)),
        ("list_cap", number(CONTEXT_LIST_CAP as u64)),
        ("coverage_note", crate::s(&coverage_note)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}

fn graph_call_path(args: &Json) -> crate::Result<Json> {
    let operation = "graph_call_path";
    let built = load(operation, args)?;
    let graph = &built.graph;
    let root = graph.root.clone();
    let from_text = target_text(operation, args, "from")?;
    let to_text = target_text(operation, args, "to")?;
    let from = resolve_target_arg(graph, &from_text, operation, "from")?;
    let to = resolve_target_arg(graph, &to_text, operation, "to")?;
    let max_hops = optional_u64(args, "max_hops").unwrap_or(CALL_PATH_HOPS_DEFAULT).min(CALL_PATH_HOPS_CAP) as u32;
    let result = queries::call_path(graph, from, to, max_hops, CALL_PATH_VISITED_CAP);
    let path: Vec<Json> = result
        .hops
        .iter()
        .enumerate()
        .map(|(position, hop)| {
            crate::obj(vec![
                ("hop", number((position + 1) as u64)),
                ("from", node_ref(graph, hop.from)),
                (
                    "via",
                    crate::obj(vec![
                        ("id", number(graph.nodes[hop.via as usize].id as u64 + 1)),
                        ("text", crate::s(&graph.nodes[hop.via as usize].name)),
                    ]),
                ),
                ("to", node_ref(graph, hop.to)),
            ])
        })
        .collect();
    let frontier: Vec<Json> = result
        .frontier
        .iter()
        .map(|entry| {
            crate::obj(vec![
                (
                    "callsite",
                    crate::obj(vec![
                        ("id", number(graph.nodes[entry.callsite as usize].id as u64 + 1)),
                        ("text", crate::s(&graph.nodes[entry.callsite as usize].name)),
                    ]),
                ),
                ("owner", node_ref(graph, entry.owner)),
                ("state", crate::s(&entry.state)),
            ])
        })
        .collect();
    let note = if result.found {
        "Path found over resolved call edges within the hop bound."
    } else if result.visited_cap_hit {
        "The visited-node cap was reached before any path was found; widen max_hops or search a narrower target."
    } else if frontier.is_empty() {
        "No path within the hop bound; every callsite in the visited set resolved, so the relation does not connect these two symbols in this tree."
    } else {
        "No path within the hop bound; the frontier lists the unresolved callsites at the search boundary."
    };
    let limitations = base_limitations(&built);
    let coverage = coverage_json(graph.files.len() as u64, graph.files.len() as u64, !built.truncated);
    let payload = crate::obj(vec![
        ("tool", crate::s(operation)),
        ("root", crate::s(&root)),
        ("root_digest", crate::s(&graph.root_digest)),
        ("from", node_ref(graph, from)),
        ("from_text", crate::s(&from_text)),
        ("to", node_ref(graph, to)),
        ("to_text", crate::s(&to_text)),
        ("max_hops", number(max_hops as u64)),
        ("found", Bool(result.found)),
        ("path", if path.is_empty() { Null } else { Arr(path) }),
        ("visited", number(result.visited as u64)),
        ("visited_cap_hit", Bool(result.visited_cap_hit)),
        ("frontier", Arr(frontier)),
        ("note", crate::s(note)),
        ("coverage", coverage.clone()),
        ("limitations", strings(limitations.clone())),
    ]);
    evidence(operation, args, &root, &graph.root_digest, payload, query_raw(graph), limitations, coverage, None)
}