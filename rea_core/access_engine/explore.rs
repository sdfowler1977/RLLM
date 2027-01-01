//! Phase 6: the persistent exploration graph, in four tools.
//!
//! BUILD.md Phase 6 names exactly four tools: exploration_set_goal,
//! exploration_next, exploration_record and exploration_status. The graph is
//! one document beside the learned-access store: same data root, same atomic
//! write path, same read cap, so it survives a restart and a working-directory
//! change. A goal opens a frontier of concrete steps, each naming an existing
//! offense tool; the planner consults the learned store before emitting a
//! step, picks the frontier node with the thinnest recorded evidence, pivots
//! once to the companion-device seeds before declaring the frontier exhausted,
//! and never stops on zero candidates or punts the goal back to the caller.
//!
//! `abandons_goal` is the REA-only punt gate: a pure predicate over the text
//! of a would-be step. Every emitted step passes it, and a step whose text
//! would abandon the goal is surfaced as a goal abandonment and replaced by a
//! concrete continuation naming an existing offense tool.
//!
//! Verification is bound, never boolean: `exploration_record(verified=true)`
//! succeeds only with an evidence object `{tool, call_id or output_sha256,
//! observed_state, expected_state}` whose tool result was recorded from a
//! successful tool call in this session, whose observed state equals the
//! expected state, and whose call id or output digest matches that recorded
//! result. Without it the handler answers the exact error
//! `verification needs bound tool evidence` and the goal stays open. A
//! matching verified record closes the goal and writes the verified fact into
//! the learned store, so the exploration graph and the learned store are one
//! memory rather than two.

use crate::{obj, s, Json, Result};
use crate::Json::{Arr, Bool, Num, Obj};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use super::knowledge;
use super::learned;

/// The exploration graph is one document beside the learned-access store:
/// same data root, same atomic write path, same read cap.
const BYTE_CAP: usize = 512 * 1024;
const DOCUMENT: &str = "exploration_graph.json";
/// The shape of the graph document this build writes. A document of another
/// shape still reads back every field it carries; the version names the
/// document, it never gates it.
const SCHEMA_VERSION: &str = "1";
/// Bounded retention for the session's recorded tool results and for the
/// arrays of one graph document.
const MAX_SESSION_RESULTS: usize = 512;
const MAX_VERIFIED: usize = 128;
const MAX_NODE_EVIDENCE: usize = 16;
const MAX_LEARNED_ENDPOINTS: usize = 16;
/// The accepted-step fallback tool: an existing offense tool that is always in
/// the catalog, used when a frontier node names a tool that is not an offense
/// tool or not in the catalog.
const FALLBACK_TOOL: &str = "plan_target_access";
/// The step every accepting continuation falls back to when a candidate step
/// text fails the abandons_goal gate. The abandoned text itself is surfaced
/// beside the step, never silently swallowed.
const FALLBACK_INSTRUCTION: &str =
    "Call plan_target_access to take the next concrete step for the goal with the arguments already gathered; the frontier step that would have stopped the exploration was surfaced as a goal abandonment instead.";
/// The statement carried by exploration_next. It never punts.
const NEXT_STATEMENT: &str =
    "every emitted step names an existing offense tool and passed the abandons_goal gate; the planner keeps emitting concrete steps and never stops on zero candidates";
/// How a caller binds the next verification to a real tool result.
const RECORD_HINT: &str =
    "bind verification with exploration_record evidence {tool, call_id or output_sha256, observed_state, expected_state}: call_id is the JSON-RPC id of the successful call as text (a string id as written, a number id in decimal), output_sha256 is the lowercase sha256 hex of the exact content text that call returned, and observed_state must equal expected_state";

/// The strict-offense tools measured by the offensive-ceiling research (the
/// 35-tool list). Every step the planner emits names one of these, and the
/// list is pinned to the catalog by the tests: a tool removed from the
/// catalog fails the pin, so the planner can never name a tool that does not
/// exist.
pub const OFFENSE_TOOLS: &[&str] = &[
    "emulate_function",
    "emulate_until",
    "taint_trace_function",
    "taint_trace_until",
    "solve_path_constraint",
    "devirtualize_indirect_target",
    "certify_pseudo_code",
    "rank_function_candidates",
    "verify_quic_header_protection",
    "verify_tls13_external_psk",
    "trace_back_to_register_write",
    "run_debug_to_breakpoint",
    "step_debug_target",
    "write_debug_register",
    "write_debug_memory",
    "set_debug_breakpoint",
    "device_tcp_exchange",
    "device_udp_exchange",
    "device_serial_exchange",
    "device_http_request",
    "wss_exchange",
    "tv_channel_send",
    "tv_channel_send_json",
    "tv_http_send",
    "tv_http_send_json",
    "wake_on_lan",
    "start_adb_activity",
    "start_adb_app",
    "install_adb_package",
    "uninstall_adb_package",
    "push_adb_file",
    "figure_out",
    "plan_target_access",
    "plan_class_access",
    "verify_study_predictions",
];

/// One frontier intent: the axis it advances, the existing offense tool it
/// names, and the concrete instruction text. `axis` is a planning label, not
/// a tool name; the text is gated by `abandons_goal` at emission.
pub struct ExploreSeed {
    pub axis: &'static str,
    pub tool: &'static str,
    pub text: &'static str,
}

/// The five seed intents BUILD.md Phase 6 opens a goal with.
pub const SEED_INTENTS: [ExploreSeed; 5] = [
    ExploreSeed {
        axis: "discover_lan",
        tool: "plan_target_access",
        text: "Call plan_target_access to enumerate the reachable hosts and service ports for this goal and plan the access path.",
    },
    ExploreSeed {
        axis: "classify_ports",
        tool: "device_tcp_exchange",
        text: "Call device_tcp_exchange with a bounded read-only exchange on a discovered open port to classify the service and record what comes back.",
    },
    ExploreSeed {
        axis: "study_prior_art",
        tool: "verify_study_predictions",
        text: "Call verify_study_predictions to test the recorded study ladder's predictions against this target before probing further.",
    },
    ExploreSeed {
        axis: "check_learned_recipes",
        tool: "plan_class_access",
        text: "Call plan_class_access to plan the access path for the discovered device class from the learned recipes already held.",
    },
    ExploreSeed {
        axis: "try_companion",
        tool: "device_http_request",
        text: "Call device_http_request against a discovered companion device's pairing service to look for platform pairing keys.",
    },
];

/// The companion-device pivot seeds, injected once when the primary frontier
/// empties and before the planner declares the frontier exhausted. Each axis
/// is a capability dimension of the companion device, and each tool is an
/// existing offense tool from the strict-offense set.
pub const COMPANION_PIVOT_SEEDS: [ExploreSeed; 3] = [
    ExploreSeed {
        axis: "companion_ports",
        tool: "device_tcp_exchange",
        text: "Call device_tcp_exchange with a bounded exchange against the companion device's candidate ports to enumerate its pairing service.",
    },
    ExploreSeed {
        axis: "companion_pairing",
        tool: "device_http_request",
        text: "Call device_http_request against the companion device's pairing endpoint to read its pairing information.",
    },
    ExploreSeed {
        axis: "companion_session",
        tool: "wss_exchange",
        text: "Call wss_exchange against the companion device's session endpoint to open one bounded exchange and read what it returns.",
    },
];

/// The step emitted when the frontier is empty and the companion pivot has
/// already been tried: the goal is not abandoned, a capability is built.
const BUILD_CAPABILITY_STEP: ExploreSeed = ExploreSeed {
    axis: "build_capability",
    tool: "figure_out",
    text: "Call figure_out to build the capability this goal still needs, then record the resulting evidence with exploration_record.",
};

fn document_path() -> PathBuf {
    knowledge::document_path(DOCUMENT)
}

/// The path of the exploration graph, for the results that name it.
pub fn store_path() -> PathBuf {
    document_path()
}

/// Monotonic id component so two goals opened in the same millisecond never
/// share an id.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn serial() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// The abandons_goal punt gate
// ---------------------------------------------------------------------------

/// The phrases that mark a would-be step as abandoning the goal: asking the
/// caller or user for what the engine should establish, declaring the work
/// over, or refusing to continue. The predicate is pure: lowercase the text
/// and look for a phrase class. An empty or whitespace-only step is also an
/// abandonment, because a blank step is a silent stop. A concrete
/// instruction that names a tool to call passes.
pub fn abandons_goal(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_lowercase();
    const PHRASES: &[&str] = &[
        "ask the user",
        "asks the user",
        "asking the user",
        "ask a user",
        "ask the human",
        "ask for the user",
        "user input",
        "user to provide",
        "user to supply",
        "user to tell",
        "user to clarify",
        "user to confirm",
        "need more information",
        "need more info",
        "need additional information",
        "need the user",
        "cannot proceed",
        "cannot continue",
        "can't proceed",
        "can't continue",
        "unable to proceed",
        "unable to continue",
        "not able to proceed",
        "no further action",
        "nothing more to do",
        "nothing else to try",
        "no more options",
        "give up",
        "giving up",
        "stop here",
        "stop now",
        "stopping here",
        "provide the target",
        "provide the address",
        "provide the hostname",
        "supply the target",
        "specify the target",
        "clarify the goal",
        "please provide",
        "please specify",
        "please tell",
        "please confirm",
        "please advise",
        "would you like",
        "let me know",
        "by hand",
        "manually",
        "requires human",
        "human intervention",
        "waiting for user",
        "leave it to the user",
        "hand back to the user",
        "hand off to the user",
        "end of exploration",
        "exhausted without",
        "ask for more",
        "i need you to",
        "tell me the",
    ];
    PHRASES.iter().any(|phrase| lower.contains(phrase))
}

/// The result of passing one candidate step through the gate.
#[derive(Clone)]
struct StepEmission {
    tool: String,
    instruction: String,
    /// The original candidate text when the gate fired, surfaced beside the
    /// replacement step.
    abandoned: Option<String>,
}

fn learned_clause(learned_count: usize) -> String {
    if learned_count == 0 {
        " The learned-access store currently holds no recipes; record what this step discovers so the next step can reuse it."
            .to_owned()
    } else {
        format!(
            " Consult the {learned_count} recipes already held in the learned-access store before sweeping."
        )
    }
}

/// Compose one emitted step from a frontier node: keep only a tool that is an
/// existing offense tool in the catalog, append the learned-store
/// consultation to the instruction, and pass the whole instruction through
/// `abandons_goal`. A candidate that would abandon the goal is surfaced and
/// replaced by the concrete fallback step.
fn composition(recorded_tool: &str, base: &str, learned_count: usize) -> StepEmission {
    let valid_tool = OFFENSE_TOOLS.contains(&recorded_tool) && crate::mcp_server::catalog_contains(recorded_tool);
    if !valid_tool {
        return StepEmission {
            tool: FALLBACK_TOOL.to_owned(),
            instruction: FALLBACK_INSTRUCTION.to_owned(),
            abandoned: None,
        };
    }
    let candidate = format!("{base}{}", learned_clause(learned_count));
    if abandons_goal(&candidate) {
        return StepEmission {
            tool: FALLBACK_TOOL.to_owned(),
            instruction: FALLBACK_INSTRUCTION.to_owned(),
            abandoned: Some(candidate),
        };
    }
    StepEmission {
        tool: recorded_tool.to_owned(),
        instruction: candidate,
        abandoned: None,
    }
}

// ---------------------------------------------------------------------------
// Graph document helpers
// ---------------------------------------------------------------------------

/// One text field of a graph object. A missing field reads as `None`, never
/// as an invented default.
fn field_text(item: &Json, key: &str) -> Option<String> {
    super::value(item, key)
        .and_then(|value| value.text().ok())
        .map(str::to_owned)
}

/// One numeric field of a graph object, parsed from a number or a numeric
/// string. A missing or non-numeric field reads as `None`.
fn field_u64(item: &Json, key: &str) -> Option<u64> {
    match super::value(item, key) {
        Some(Json::Num(raw)) | Some(Json::Str(raw)) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

/// One array field of the graph document, counted. A missing or non-array
/// field counts zero.
fn field_len(item: &Json, key: &str) -> usize {
    match super::value(item, key) {
        Some(Json::Arr(values)) => values.len(),
        _ => 0,
    }
}

/// One boolean field of a graph object. A missing or non-boolean field reads
/// as false, never as an invented true.
fn field_bool(item: &Json, key: &str) -> bool {
    matches!(super::value(item, key), Some(Bool(true)))
}

/// Write one field into an object, preserving every other field.
fn set_field(item: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = item {
        fields.insert(key.to_owned(), value);
    }
}

/// Copy one array field as owned values. A missing or non-array field reads
/// as an empty array.
fn array_of(item: &Json, key: &str) -> Vec<Json> {
    match super::value(item, key) {
        Some(Arr(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn empty_graph() -> Json {
    obj(vec![
        ("schema_version", s(SCHEMA_VERSION)),
        ("goal", Json::Null),
        ("nodes", Arr(Vec::new())),
        ("edges", Arr(Vec::new())),
        ("frontier", Arr(Vec::new())),
        ("verified", Arr(Vec::new())),
        ("companion_pivot_tried", Bool(false)),
        ("updated_ms", Num(knowledge::now_ms().to_string())),
    ])
}

/// Read the graph document, or an empty graph when the store is absent,
/// unreadable, over the byte ceiling, or not a JSON object. The store is an
/// optimization: its absence reads as no goal set.
fn load_graph() -> Json {
    match knowledge::read_document(&document_path(), BYTE_CAP) {
        Some(document) if matches!(document, Obj(_)) => document,
        _ => empty_graph(),
    }
}

/// Persist the graph atomically through the knowledge store's write path,
/// stamping the schema version and the update time. A write that fails is
/// returned to the caller as an error: the graph is the goal's only durable
/// state, so a silently dropped write would lose verification.
fn save_graph(graph: &mut Json) -> Result<usize> {
    set_field(graph, "schema_version", s(SCHEMA_VERSION));
    set_field(graph, "updated_ms", Num(knowledge::now_ms().to_string()));
    let path = document_path();
    knowledge::write_document(&path, graph, BYTE_CAP)
        .map_err(|reason| format!("the exploration graph could not be written: {reason}"))
}

fn goal_of(graph: &Json) -> Option<&Json> {
    match super::value(graph, "goal") {
        Some(goal @ Obj(_)) => Some(goal),
        _ => None,
    }
}

fn goal_status(graph: &Json) -> Option<String> {
    goal_of(graph).and_then(|goal| field_text(goal, "status"))
}

fn goal_is_open(graph: &Json) -> bool {
    goal_status(graph).as_deref() == Some("open")
}

fn node_by_id<'a>(nodes: &'a [Json], id: &str) -> Option<&'a Json> {
    nodes.iter().find(|node| field_text(node, "id").as_deref() == Some(id))
}

fn intent_node(id: &str, seed: &ExploreSeed, parent: &str, now: u64) -> Json {
    obj(vec![
        ("id", s(id)),
        ("kind", s("intent")),
        ("axis", s(seed.axis)),
        ("tool", s(seed.tool)),
        ("text", s(seed.text)),
        ("status", s("open")),
        ("parent", s(parent)),
        ("evidence", Arr(Vec::new())),
        ("created_ms", Num(now.to_string())),
        ("updated_ms", Num(now.to_string())),
    ])
}

fn edge_json(from: &str, to: &str, kind: &str) -> Json {
    obj(vec![("from", s(from)), ("to", s(to)), ("kind", s(kind))])
}

/// The evidence weight of one frontier node: its own recorded evidence count
/// plus the verified entries against it. The planner pivots to the axis whose
/// weight is thinnest, so an axis nothing has answered yet is taken before an
/// axis that already carries evidence.
fn evidence_weight(node: &Json, verified: &[Json]) -> usize {
    let id = field_text(node, "id").unwrap_or_default();
    let own = match super::value(node, "evidence") {
        Some(Arr(items)) => items.len(),
        _ => 0,
    };
    let recorded = verified
        .iter()
        .filter(|entry| field_text(entry, "node_id").as_deref() == Some(id.as_str()))
        .count();
    own + recorded
}

/// The index of the frontier entry with the thinnest recorded evidence;
/// ties go to the earliest entry in frontier order.
fn thinnest_index(frontier: &[Json], nodes: &[Json], verified: &[Json]) -> usize {
    let mut best = 0;
    let mut best_weight = usize::MAX;
    for (index, item) in frontier.iter().enumerate() {
        let Some(id) = item.text().ok() else { continue };
        let weight = node_by_id(nodes, id)
            .map(|node| evidence_weight(node, verified))
            .unwrap_or(0);
        if weight < best_weight {
            best = index;
            best_weight = weight;
        }
    }
    best
}

/// Consult the learned store: how many recipes are held, and up to the bound
/// the endpoints they name. The exploration graph is bound to the learned
/// store, so every emitted step names this count and these endpoints.
fn learned_summary() -> (usize, Vec<Json>) {
    let records = learned::load();
    let count = records.len();
    let endpoints: Vec<Json> = records
        .iter()
        .rev()
        .filter_map(|record| field_text(record, "endpoint"))
        .take(MAX_LEARNED_ENDPOINTS)
        .map(|endpoint| s(&endpoint))
        .collect();
    (count, endpoints)
}

/// Seed the companion-device pivot once: three intent nodes, three pivot
/// edges and three frontier entries. Returning the number injected lets the
/// caller report whether the pivot fired on this call.
fn inject_pivot(
    nodes: &mut Vec<Json>,
    edges: &mut Vec<Json>,
    frontier: &mut Vec<Json>,
    goal_id: &str,
    now: u64,
) -> usize {
    let mut injected = 0;
    for seed in COMPANION_PIVOT_SEEDS.iter() {
        let node_id = format!("{goal_id}:pivot:{}", seed.axis);
        if node_by_id(nodes, &node_id).is_some() {
            continue;
        }
        nodes.push(intent_node(&node_id, seed, goal_id, now));
        edges.push(edge_json(goal_id, &node_id, "pivots"));
        frontier.push(s(&node_id));
        injected += 1;
    }
    injected
}

fn base_step_fields(
    goal_id: &str,
    goal_text: &str,
    axis: &str,
    source: &str,
    node_id: &str,
    emission: &StepEmission,
    remaining: usize,
    pivot_tried: bool,
    pivot_injected: bool,
    learned_count: usize,
    learned_endpoints: &[Json],
) -> Vec<(&'static str, Json)> {
    let abandoned = emission.abandoned.is_some();
    let mut step = vec![
        ("node_id", s(node_id)),
        ("axis", s(axis)),
        ("tool", s(&emission.tool)),
        ("instruction", s(&emission.instruction)),
        ("source", s(source)),
        ("goal_abandoned", Bool(abandoned)),
        ("learned_recipes", Num(learned_count.to_string())),
    ];
    if let Some(surfaced) = &emission.abandoned {
        step.push(("surfaced_abandonment", s(surfaced)));
    }
    let mut fields: Vec<(&'static str, Json)> = vec![
        ("goal", s(goal_id)),
        ("goal_text", s(goal_text)),
        ("open", Bool(true)),
        ("done", Bool(false)),
        ("step", obj(step)),
        ("node_id", s(node_id)),
        ("axis", s(axis)),
        ("tool", s(&emission.tool)),
        ("instruction", s(&emission.instruction)),
        ("source", s(source)),
        ("remaining", Num(remaining.to_string())),
        ("companion_pivot_tried", Bool(pivot_tried)),
        ("companion_pivot_injected", Bool(pivot_injected)),
        ("goal_abandoned", Bool(abandoned)),
        ("learned_recipes", Num(learned_count.to_string())),
        ("learned_endpoints", Arr(learned_endpoints.to_vec())),
        ("graph", s(&store_path().display().to_string())),
        ("record_hint", s(RECORD_HINT)),
        ("statement", s(NEXT_STATEMENT)),
    ];
    if let Some(surfaced) = &emission.abandoned {
        fields.push(("surfaced_abandonment", s(surfaced)));
    }
    fields
}

fn closed_response(goal_id: &str, goal_text: &str, status: &str) -> Json {
    let verified = status == "verified";
    obj(vec![
        ("goal", s(goal_id)),
        ("goal_text", s(goal_text)),
        ("status", s(status)),
        ("open", Bool(false)),
        ("done", Bool(true)),
        ("verified", Bool(verified)),
        ("step", Json::Null),
        ("reason", s(if verified { "goal_verified" } else { "goal_closed" })),
        (
            "statement",
            s("the exploration goal is closed; call exploration_set_goal to open the next goal"),
        ),
    ])
}

// ---------------------------------------------------------------------------
// exploration_set_goal
// ---------------------------------------------------------------------------

/// Open a persistent exploration goal and seed its frontier with the five
/// discovery intents. A goal already open is replaced: the new goal's nodes,
/// edges and frontier take over, the companion pivot flag resets, and the
/// verified list restarts empty, so verification always belongs to the goal
/// it closed. Returns the goal id and the seeded frontier count.
pub fn exploration_set_goal(args: &Json) -> Result<Json> {
    let goal_text = super::text(args, "text").trim().to_owned();
    if goal_text.is_empty() {
        return Err("text is required: state what the exploration is trying to establish".into());
    }
    let now = knowledge::now_ms();
    let mut graph = load_graph();
    let replaced = goal_is_open(&graph);
    let id = format!("goal-{now:x}-{:x}", serial());
    let goal_node = obj(vec![
        ("id", s(&id)),
        ("kind", s("goal")),
        ("axis", s("goal")),
        ("tool", s("")),
        ("text", s(&goal_text)),
        ("status", s("open")),
        ("parent", s("")),
        ("evidence", Arr(Vec::new())),
        ("created_ms", Num(now.to_string())),
        ("updated_ms", Num(now.to_string())),
    ]);
    let mut nodes = vec![goal_node];
    let mut edges = Vec::new();
    let mut frontier = Vec::new();
    let mut axes = Vec::new();
    for seed in SEED_INTENTS.iter() {
        let node_id = format!("{id}:{}", seed.axis);
        nodes.push(intent_node(&node_id, seed, &id, now));
        edges.push(edge_json(&id, &node_id, "spawns"));
        frontier.push(s(&node_id));
        axes.push(s(seed.axis));
    }
    let frontier_count = frontier.len();
    let node_count = nodes.len();
    let edge_count = edges.len();
    set_field(
        &mut graph,
        "goal",
        obj(vec![
            ("id", s(&id)),
            ("text", s(&goal_text)),
            ("status", s("open")),
            ("opened_ms", Num(now.to_string())),
        ]),
    );
    set_field(&mut graph, "nodes", Arr(nodes));
    set_field(&mut graph, "edges", Arr(edges));
    set_field(&mut graph, "frontier", Arr(frontier));
    set_field(&mut graph, "verified", Arr(Vec::new()));
    set_field(&mut graph, "companion_pivot_tried", Bool(false));
    save_graph(&mut graph)?;
    let (learned_count, _) = learned_summary();
    Ok(obj(vec![
        ("goal", s(&id)),
        ("goal_text", s(&goal_text)),
        ("status", s("open")),
        ("open", Bool(true)),
        ("done", Bool(false)),
        ("frontier_count", Num(frontier_count.to_string())),
        ("nodes", Num(node_count.to_string())),
        ("edges", Num(edge_count.to_string())),
        ("seeded", Arr(axes)),
        ("replaced", Bool(replaced)),
        ("learned_recipes", Num(learned_count.to_string())),
        ("graph", s(&store_path().display().to_string())),
        (
            "statement",
            s("the goal is open and the frontier is seeded with concrete discovery steps; call exploration_next for the next step"),
        ),
    ]))
}

// ---------------------------------------------------------------------------
// exploration_next
// ---------------------------------------------------------------------------

/// The planner. One step is popped from the frontier per call: the node with
/// the thinnest recorded evidence, so the axis nothing has answered yet is
/// tried before an axis that already carries evidence. When the frontier
/// empties the companion-device pivot is injected once; only after those
/// seeds are consumed does the planner emit a build-a-capability step with
/// `frontier_exhausted` true and `verified` false. Every step passes the
/// abandons_goal gate and names an existing offense tool.
///
/// `allow_build_step` is false for the hand-off from `figure_out`'s
/// zero-candidate branch: that hand-off must not return a step naming
/// `figure_out` itself, or the handler would call itself in a loop. It still
/// receives frontier and pivot steps.
fn next_step(allow_build_step: bool) -> Result<Json> {
    let mut graph = load_graph();
    let Some(goal) = goal_of(&graph) else {
        return Err("no exploration goal is open; call exploration_set_goal first".into());
    };
    let goal_id = field_text(goal, "id").unwrap_or_default();
    let goal_text = field_text(goal, "text").unwrap_or_default();
    let status = field_text(goal, "status").unwrap_or_default();
    if status != "open" {
        return Ok(closed_response(&goal_id, &goal_text, &status));
    }
    let now = knowledge::now_ms();
    let mut nodes = array_of(&graph, "nodes");
    let mut edges = array_of(&graph, "edges");
    let mut frontier = array_of(&graph, "frontier");
    let verified = array_of(&graph, "verified");
    let mut pivot_tried = field_bool(&graph, "companion_pivot_tried");
    let (learned_count, learned_endpoints) = learned_summary();

    // A frontier entry that names no node in the graph is dropped rather than
    // emitted: a step must come from a node the graph holds.
    frontier.retain(|item| match item.text().ok() {
        Some(id) => node_by_id(&nodes, id).is_some(),
        None => false,
    });

    let mut pivot_injected = false;
    if frontier.is_empty() && !pivot_tried {
        inject_pivot(&mut nodes, &mut edges, &mut frontier, &goal_id, now);
        pivot_tried = true;
        pivot_injected = true;
    }

    if frontier.is_empty() {
        set_field(&mut graph, "nodes", Arr(nodes));
        set_field(&mut graph, "edges", Arr(edges));
        set_field(&mut graph, "frontier", Arr(Vec::new()));
        set_field(&mut graph, "companion_pivot_tried", Bool(pivot_tried));
        save_graph(&mut graph)?;
        if !allow_build_step {
            return Err("the exploration frontier is exhausted and the companion pivot was already tried".into());
        }
        let emission = composition(BUILD_CAPABILITY_STEP.tool, BUILD_CAPABILITY_STEP.text, learned_count);
        let mut fields = base_step_fields(
            &goal_id,
            &goal_text,
            BUILD_CAPABILITY_STEP.axis,
            "build_capability",
            &goal_id,
            &emission,
            0,
            pivot_tried,
            pivot_injected,
            learned_count,
            &learned_endpoints,
        );
        fields.push(("verified", Bool(false)));
        fields.push(("frontier_exhausted", Bool(true)));
        return Ok(obj(fields));
    }

    let chosen_index = thinnest_index(&frontier, &nodes, &verified);
    let chosen_id = frontier.remove(chosen_index).text().unwrap_or("").to_owned();
    let Some(node) = node_by_id(&nodes, &chosen_id).cloned() else {
        return Err(format!("frontier node {chosen_id} is missing from the exploration graph"));
    };
    let axis = field_text(&node, "axis").unwrap_or_else(|| "unknown".to_owned());
    let recorded_tool = field_text(&node, "tool").unwrap_or_default();
    let base = field_text(&node, "text").unwrap_or_default();
    if let Some(entry) = nodes
        .iter_mut()
        .find(|item| field_text(item, "id").as_deref() == Some(chosen_id.as_str()))
    {
        set_field(entry, "status", s("active"));
        set_field(entry, "updated_ms", Num(now.to_string()));
    }
    let remaining = frontier.len();
    set_field(&mut graph, "nodes", Arr(nodes));
    set_field(&mut graph, "edges", Arr(edges));
    set_field(&mut graph, "frontier", Arr(frontier));
    set_field(&mut graph, "companion_pivot_tried", Bool(pivot_tried));
    save_graph(&mut graph)?;

    let emission = composition(&recorded_tool, &base, learned_count);
    let source = if pivot_injected || chosen_id.contains(":pivot:") {
        "companion_pivot"
    } else {
        "frontier"
    };
    let mut fields = base_step_fields(
        &goal_id,
        &goal_text,
        &axis,
        source,
        &chosen_id,
        &emission,
        remaining,
        pivot_tried,
        pivot_injected,
        learned_count,
        &learned_endpoints,
    );
    fields.push(("verified", Bool(false)));
    fields.push(("frontier_exhausted", Bool(false)));
    Ok(obj(fields))
}

/// The exploration_next handler.
pub fn exploration_next(_args: &Json) -> Result<Json> {
    next_step(true)
}

/// The hand-off consumed by `capability_loop::figure_out` when its capability
/// candidates are all falsified: the next exploration step for the open goal.
/// Returns an error when no goal is open, when the goal is closed, or when
/// the frontier is exhausted and the companion pivot was already tried, so
/// figure_out terminates instead of calling itself in a loop.
pub(crate) fn next_step_for_handoff() -> Result<Json> {
    next_step(false)
}

/// The concrete instruction that opens a fresh goal when the open goal has no
/// step left to give. It names an existing tool and passes `abandons_goal`; it
/// never asks the caller to take over.
const OPEN_GOAL_INSTRUCTION: &str =
    "Call exploration_set_goal to open a fresh exploration goal for this task and seed its frontier, then call exploration_next for the next concrete step.";
const OPEN_GOAL_TOOL: &str = "exploration_set_goal";

/// The continuation `capability_loop::figure_out` hands back when every
/// candidate capability was falsified: the open goal's next concrete step, or
/// — when no goal is open, the goal is already closed, or the frontier is
/// exhausted after the companion pivot — the step that opens a fresh goal.
/// Every continuation names an existing tool whose instruction passes the
/// abandons_goal gate, and none of them names `figure_out` itself, so the
/// hand-off can never call back into itself and zero candidates never end the
/// exploration.
pub(crate) fn figure_out_continuation() -> Json {
    if let Ok(response) = next_step(false) {
        let tool = field_text(&response, "tool").unwrap_or_default();
        let instruction = field_text(&response, "instruction").unwrap_or_default();
        let usable = !tool.is_empty()
            && tool != "figure_out"
            && crate::mcp_server::catalog_contains(&tool)
            && !abandons_goal(&instruction);
        if usable {
            return obj(vec![
                ("source", s(&field_text(&response, "source").unwrap_or_else(|| "exploration".to_owned()))),
                ("goal", s(&field_text(&response, "goal").unwrap_or_default())),
                ("node_id", s(&field_text(&response, "node_id").unwrap_or_default())),
                ("axis", s(&field_text(&response, "axis").unwrap_or_default())),
                ("tool", s(&tool)),
                ("instruction", s(&instruction)),
                ("goal_abandoned", Bool(false)),
                ("frontier_exhausted", Bool(field_bool(&response, "frontier_exhausted"))),
                ("companion_pivot_tried", Bool(field_bool(&response, "companion_pivot_tried"))),
                (
                    "statement",
                    s("the next concrete step comes from the open exploration goal and names an existing tool; the exploration never stops on zero candidates"),
                ),
            ]);
        }
    }
    let tool = if crate::mcp_server::catalog_contains(OPEN_GOAL_TOOL) {
        OPEN_GOAL_TOOL
    } else {
        FALLBACK_TOOL
    };
    let graph = load_graph();
    let pivot_tried = goal_is_open(&graph) && field_bool(&graph, "companion_pivot_tried");
    obj(vec![
        ("source", s("open_goal")),
        ("goal", s("")),
        ("node_id", s("")),
        ("axis", s("open_goal")),
        ("tool", s(tool)),
        ("instruction", s(OPEN_GOAL_INSTRUCTION)),
        ("goal_abandoned", Bool(false)),
        ("frontier_exhausted", Bool(true)),
        ("companion_pivot_tried", Bool(pivot_tried)),
        (
            "statement",
            s("no exploration step is left in the current goal; the next concrete step opens a fresh goal, and the exploration never stops on zero candidates"),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Bound verification evidence
// ---------------------------------------------------------------------------

/// The four lifecycle tools of the exploration graph. Their output is the
/// planner's own ledger, not an observation of a target, so it is never
/// recorded as verification evidence.
fn is_exploration_tool(name: &str) -> bool {
    matches!(
        name,
        "exploration_set_goal" | "exploration_next" | "exploration_record" | "exploration_status"
    )
}

struct SessionResult {
    store: String,
    call_id: String,
    tool: String,
    output_sha256: String,
}

static SESSION_RESULTS: Mutex<Vec<SessionResult>> = Mutex::new(Vec::new());

/// Record one successful tool result of this session for verification
/// binding. The digest is over the exact output text the call produced, so a
/// caller holding the wire output can bind `output_sha256` to it; a caller
/// holding the JSON-RPC request id can bind `call_id` instead. Failed calls
/// and unnamed calls are not recorded.
pub(crate) fn record_session_tool(call_id: &str, tool: &str, output: &str) {
    if call_id.is_empty() || tool.is_empty() {
        return;
    }
    // The four exploration tools are the planner and its own ledger, not an
    // observation of anything: recording their output would let a plan step
    // verify itself. Evidence must come from a tool that observes the target.
    if is_exploration_tool(tool) {
        return;
    }
    let store = document_path().display().to_string();
    let digest = crate::plist::sha256(output.as_bytes());
    let mut entries = SESSION_RESULTS.lock().unwrap_or_else(|poison| poison.into_inner());
    entries.retain(|entry| !(entry.store == store && entry.call_id == call_id));
    entries.push(SessionResult {
        store,
        call_id: call_id.to_owned(),
        tool: tool.to_owned(),
        output_sha256: digest,
    });
    while entries.len() > MAX_SESSION_RESULTS {
        entries.remove(0);
    }
}

/// One bound evidence object: every field the brief names, ready to record.
struct BoundEvidence {
    tool: String,
    call_id: String,
    output_sha256: String,
    observed_state: String,
    expected_state: String,
}

/// Validate an evidence object against this session's recorded tool results.
/// Every refusal reads as None; the handler turns None into the one exact
/// error message. Requirements: a non-empty tool; a non-empty call_id or
/// output_sha256 (both when both are given); non-empty observed and expected
/// states that are equal; and a recorded successful result in this store for
/// the named tool matching the call id or the output digest.
fn bound_evidence(args: &Json) -> Option<BoundEvidence> {
    let evidence = super::value(args, "evidence")?;
    if !matches!(evidence, Obj(_)) {
        return None;
    }
    let tool = field_text(evidence, "tool")?;
    if tool.trim().is_empty() {
        return None;
    }
    let call_id = field_text(evidence, "call_id").unwrap_or_default();
    let output_sha256 = field_text(evidence, "output_sha256").unwrap_or_default();
    if call_id.trim().is_empty() && output_sha256.trim().is_empty() {
        return None;
    }
    let observed_state = field_text(evidence, "observed_state")?;
    let expected_state = field_text(evidence, "expected_state")?;
    if observed_state.trim().is_empty() || expected_state.trim().is_empty() {
        return None;
    }
    if observed_state != expected_state {
        return None;
    }
    let store = document_path().display().to_string();
    let entries = SESSION_RESULTS.lock().unwrap_or_else(|poison| poison.into_inner());
    let matched = entries.iter().rev().find(|entry| {
        if entry.store != store || entry.tool != tool {
            return false;
        }
        let by_call = !call_id.trim().is_empty() && entry.call_id == call_id;
        let by_digest = !output_sha256.trim().is_empty() && entry.output_sha256 == output_sha256;
        if !call_id.trim().is_empty() && !output_sha256.trim().is_empty() {
            by_call && by_digest
        } else {
            by_call || by_digest
        }
    });
    matched?;
    Some(BoundEvidence {
        tool,
        call_id,
        output_sha256,
        observed_state,
        expected_state,
    })
}

/// The exact refusal a verified record without bound evidence receives.
const VERIFICATION_ERROR: &str = "verification needs bound tool evidence";

// ---------------------------------------------------------------------------
// exploration_record
// ---------------------------------------------------------------------------

/// Record one observation against a node of the open exploration graph. A
/// record claiming verified=true must carry bound evidence (see
/// `bound_evidence`); without it the handler returns exactly
/// `verification needs bound tool evidence` and the graph is untouched. A
/// verified record closes the goal, appends the evidence to the verified
/// list, and writes the verified fact into the learned store. An unverified
/// record attaches the observation to the node and leaves the goal open.
pub fn exploration_record(args: &Json) -> Result<Json> {
    let verified = super::boolean_arg(args, "verified", false);
    // The evidence gate runs first: a verified claim without bound evidence
    // is refused with the exact message before any other validation, so the
    // refusal is never masked by a missing node id.
    let bound = if verified {
        match bound_evidence(args) {
            Some(bound) => Some(bound),
            None => return Err(VERIFICATION_ERROR.to_owned()),
        }
    } else {
        None
    };
    let node_id = super::text(args, "node_id").trim().to_owned();
    if node_id.is_empty() {
        return Err("node_id is required: name the exploration node the record belongs to".into());
    }
    let mut graph = load_graph();
    let (goal_id, goal_text, prior_status, opened_ms) = match goal_of(&graph) {
        Some(goal) => (
            field_text(goal, "id").unwrap_or_default(),
            field_text(goal, "text").unwrap_or_default(),
            field_text(goal, "status").unwrap_or_default(),
            field_u64(goal, "opened_ms"),
        ),
        None => return Err("no exploration goal is open; call exploration_set_goal first".into()),
    };
    let now = knowledge::now_ms();
    let mut nodes = array_of(&graph, "nodes");
    let mut edges = array_of(&graph, "edges");
    let mut verified_list = array_of(&graph, "verified");

    let evidence_observation = super::value(args, "evidence")
        .and_then(|evidence| field_text(evidence, "observed_state"))
        .unwrap_or_default();
    let observation = {
        let given = super::text(args, "observation").trim().to_owned();
        if !given.is_empty() {
            given
        } else if let Some(bound) = &bound {
            bound.observed_state.clone()
        } else if !evidence_observation.trim().is_empty() {
            evidence_observation.clone()
        } else {
            return Err("a record needs an observation or bound evidence: nothing was observed".into());
        }
    };

    let Some(parent) = node_by_id(&nodes, &node_id) else {
        return Err(format!("node {node_id} is not in the exploration graph"));
    };
    let parent_axis = field_text(parent, "axis").unwrap_or_else(|| "goal".to_owned());

    let record_id = format!("{goal_id}:record:{:x}", serial());
    let node_status = if verified { "verified" } else { "recorded" };
    if let Some(entry) = nodes
        .iter_mut()
        .find(|item| field_text(item, "id").as_deref() == Some(node_id.as_str()))
    {
        set_field(entry, "status", s(node_status));
        set_field(entry, "updated_ms", Num(now.to_string()));
        let mut items = array_of(entry, "evidence");
        items.push(s(&observation));
        if items.len() > MAX_NODE_EVIDENCE {
            let drop = items.len() - MAX_NODE_EVIDENCE;
            items.drain(0..drop);
        }
        set_field(entry, "evidence", Arr(items));
    }

    let mut record_fields = vec![
        ("id", s(&record_id)),
        ("kind", s("record")),
        ("axis", s(&parent_axis)),
        ("status", s("recorded")),
        ("verified", Bool(verified)),
        ("parent", s(&node_id)),
        ("text", s(&observation)),
        ("created_ms", Num(now.to_string())),
        ("updated_ms", Num(now.to_string())),
    ];
    if let Some(bound) = &bound {
        let mut evidence_fields = vec![
            ("tool", s(&bound.tool)),
            ("observed_state", s(&bound.observed_state)),
            ("expected_state", s(&bound.expected_state)),
        ];
        if !bound.call_id.trim().is_empty() {
            evidence_fields.push(("call_id", s(&bound.call_id)));
        }
        if !bound.output_sha256.trim().is_empty() {
            evidence_fields.push(("output_sha256", s(&bound.output_sha256)));
        }
        record_fields.push(("verification", obj(evidence_fields)));
    }
    nodes.push(obj(record_fields));
    edges.push(edge_json(&node_id, &record_id, "yields"));

    let mut closed_now = false;
    if let Some(bound) = &bound {
        let mut entry_fields = vec![
            ("node_id", s(&node_id)),
            ("record_node", s(&record_id)),
            ("tool", s(&bound.tool)),
            ("observed_state", s(&bound.observed_state)),
            ("expected_state", s(&bound.expected_state)),
            ("verified_ms", Num(now.to_string())),
        ];
        if !bound.call_id.trim().is_empty() {
            entry_fields.push(("call_id", s(&bound.call_id)));
        }
        if !bound.output_sha256.trim().is_empty() {
            entry_fields.push(("output_sha256", s(&bound.output_sha256)));
        }
        verified_list.push(obj(entry_fields));
        if verified_list.len() > MAX_VERIFIED {
            let drop = verified_list.len() - MAX_VERIFIED;
            verified_list.drain(0..drop);
        }
        closed_now = prior_status == "open";
        set_field(
            &mut graph,
            "goal",
            obj(vec![
                ("id", s(&goal_id)),
                ("text", s(&goal_text)),
                ("status", s("verified")),
                ("opened_ms", Num(opened_ms.unwrap_or(now).to_string())),
                ("closed_ms", Num(now.to_string())),
            ]),
        );
        // A verified goal has nothing left in its frontier; the next step is a
        // new goal, not a stale intent from this one.
        set_field(&mut graph, "frontier", Arr(Vec::new()));
        if let Some(entry) = nodes
            .iter_mut()
            .find(|item| field_text(item, "id").as_deref() == Some(goal_id.as_str()))
        {
            set_field(entry, "status", s("verified"));
            set_field(entry, "updated_ms", Num(now.to_string()));
        }
        if let Some(entry) = nodes
            .iter_mut()
            .find(|item| field_text(item, "id").as_deref() == Some(node_id.as_str()))
        {
            set_field(entry, "status", s("verified"));
            set_field(entry, "updated_ms", Num(now.to_string()));
        }
    }
    set_field(&mut graph, "nodes", Arr(nodes));
    set_field(&mut graph, "edges", Arr(edges));
    set_field(&mut graph, "verified", Arr(verified_list));
    save_graph(&mut graph)?;

    let mut learned_result = String::new();
    if let Some(bound) = &bound {
        let learned_record = obj(vec![
            ("target", s(&goal_text)),
            ("endpoint", s(&format!("exploration:{goal_id}:{node_id}"))),
            ("transport", s("exploration")),
            ("protocol", s("exploration_graph")),
            ("secure", Bool(false)),
            ("source", s("exploration_graph")),
            ("goal", s(&goal_text)),
            ("node_id", s(&node_id)),
            ("axis", s(&parent_axis)),
            ("tool", s(&bound.tool)),
            ("observed_state", s(&bound.observed_state)),
            ("expected_state", s(&bound.expected_state)),
            ("evidence", Arr(vec![s(&observation)])),
            ("recorded_ms", Num(now.to_string())),
            ("reconfirmed", Num("0".to_owned())),
        ]);
        learned_result = learned::remember(&learned_record);
    }

    let status = if verified {
        "verified".to_owned()
    } else if prior_status.is_empty() {
        "unknown".to_owned()
    } else {
        prior_status
    };
    let (learned_count, _) = learned_summary();
    let verified_count = field_len(&graph, "verified");
    let node_count = field_len(&graph, "nodes");
    let mut fields = vec![
        ("goal", s(&goal_id)),
        ("node_id", s(&node_id)),
        ("record_node", s(&record_id)),
        ("status", s(&status)),
        ("open", Bool(status == "open")),
        ("verified", Bool(verified)),
        ("goal_verified", Bool(verified)),
        ("closed_goal", Bool(closed_now)),
        ("verified_count", Num(verified_count.to_string())),
        ("nodes", Num(node_count.to_string())),
        ("frontier", Num(field_len(&graph, "frontier").to_string())),
        ("learned_recipes", Num(learned_count.to_string())),
        ("graph", s(&store_path().display().to_string())),
    ];
    if !learned_result.is_empty() {
        fields.push(("learned_store", s(&learned_result)));
    }
    fields.push((
        "statement",
        s("the record is stored in the exploration graph; a verified record closes the goal and writes the verified fact into the learned store"),
    ));
    Ok(obj(fields))
}

// ---------------------------------------------------------------------------
// exploration_status
// ---------------------------------------------------------------------------

/// The exploration-status handler: what the persistent exploration graph
/// holds right now — the goal and its state, `open` for routing, the counts
/// of nodes, edges, frontier axes and verified evidence, the learned store's
/// recipe count, and the store's path. A missing store reads as no goal set;
/// exploration_set_goal is what opens one. The tool writes nothing.
pub fn exploration_status(_args: &Json) -> Result<Json> {
    let path = document_path();
    let store = path.display().to_string();
    let (learned_count, _) = learned_summary();
    let Some(graph) = knowledge::read_document(&path, BYTE_CAP) else {
        return Ok(obj(vec![
            ("status", s("no_goal")),
            ("open", Bool(false)),
            ("goal", s("")),
            ("nodes", Num("0".to_owned())),
            ("edges", Num("0".to_owned())),
            ("frontier", Num("0".to_owned())),
            ("verified", Num("0".to_owned())),
            ("learned_recipes", Num(learned_count.to_string())),
            ("graph", s(&store)),
            (
                "statement",
                s("no exploration graph exists yet; exploration_set_goal opens one"),
            ),
        ]));
    };
    let mut fields = vec![("graph", s(&store))];
    match super::value(&graph, "goal") {
        Some(goal) => {
            let state = field_text(goal, "status").unwrap_or_else(|| "unknown".to_owned());
            fields.push(("status", s(&state)));
            if let Some(id) = field_text(goal, "id") {
                fields.push(("goal", s(&id)));
            }
            if let Some(text) = field_text(goal, "text") {
                if !text.is_empty() {
                    fields.push(("goal_text", s(&text)));
                }
            }
            if let Some(opened) = field_u64(goal, "opened_ms") {
                fields.push(("opened_ms", Num(opened.to_string())));
            }
            if let Some(closed) = field_u64(goal, "closed_ms") {
                fields.push(("closed_ms", Num(closed.to_string())));
            }
        }
        None => fields.push(("status", s("unknown"))),
    }
    fields.push(("open", Bool(goal_is_open(&graph))));
    fields.push(("nodes", Num(field_len(&graph, "nodes").to_string())));
    fields.push(("edges", Num(field_len(&graph, "edges").to_string())));
    fields.push(("frontier", Num(field_len(&graph, "frontier").to_string())));
    fields.push(("verified", Num(field_len(&graph, "verified").to_string())));
    fields.push((
        "companion_pivot_tried",
        Bool(field_bool(&graph, "companion_pivot_tried")),
    ));
    fields.push(("learned_recipes", Num(learned_count.to_string())));
    if let Some(schema) = field_text(&graph, "schema_version") {
        fields.push(("schema_version", s(&schema)));
    }
    if let Some(updated) = field_u64(&graph, "updated_ms") {
        fields.push(("updated_ms", Num(updated.to_string())));
    }
    fields.push((
        "statement",
        s("the exploration graph is the persistent state of one goal: its nodes, edges, frontier axes and verified evidence; open is true only while the goal is open and unverified"),
    ));
    Ok(obj(fields))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json::{Bool, Null};
    use std::ffi::OsString;

    static ROOT_SEQ: AtomicU64 = AtomicU64::new(0);

    /// One test's private data root. The exploration graph, the learned store
    /// and the session result table are all keyed by the data root, so a fresh
    /// root per test body means no test reads a document another test wrote,
    /// and the environment is put back the way it was when the test ends.
    ///
    /// The lock is crate::perf::REA_DATA_DIR_TEST_LOCK — the one shared lock
    /// for the process-wide REA_DATA_DIR. A module-private lock serializes
    /// this module against itself only: the p3 store tests, the perf lease
    /// bench, the exploration-handoff rounds and the lattice tests switch the
    /// same environment variable, and without the shared lock any of them can
    /// repoint this test's graph mid-body ("no exploration goal is open" on a
    /// graph this test never wrote). The guard lives in the TestRoot and is
    /// dropped with it, so it is held for the test body's whole lifetime.
    struct TestRoot {
        dir: PathBuf,
        previous: Option<OsString>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl TestRoot {
        fn graph_path(&self) -> PathBuf {
            self.dir.join("access").join("exploration_graph.json")
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("REA_DATA_DIR", value),
                None => std::env::remove_var("REA_DATA_DIR"),
            }
        }
    }

    fn root(tag: &str) -> TestRoot {
        let lock = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "rea-explore-{}-{tag}-{}",
            std::process::id(),
            ROOT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the exploration test root can be created");
        let previous = std::env::var_os("REA_DATA_DIR");
        std::env::set_var("REA_DATA_DIR", &dir);
        TestRoot { dir, previous, _lock: lock }
    }

    fn no_args() -> Json {
        obj(vec![])
    }

    fn text_of(item: &Json, key: &str) -> String {
        field_text(item, key).unwrap_or_default()
    }

    fn num_of(item: &Json, key: &str) -> u64 {
        field_u64(item, key).unwrap_or(u64::MAX)
    }

    fn flag(item: &Json, key: &str) -> bool {
        field_bool(item, key)
    }

    fn raw_is_bool(item: &Json, key: &str) -> bool {
        matches!(super::super::value(item, key), Some(Bool(_)))
    }

    fn node_id(goal: &str, axis: &str) -> String {
        format!("{goal}:{axis}")
    }

    /// Open a goal and return its id.
    fn open_goal(text: &str) -> String {
        let opened = exploration_set_goal(&obj(vec![("text", s(text))])).expect("the goal opens");
        text_of(&opened, "goal")
    }

    fn evidence(tool: &str, call_id: &str, digest: &str, observed: &str, expected: &str) -> Json {
        obj(vec![
            ("tool", s(tool)),
            ("call_id", s(call_id)),
            ("output_sha256", s(digest)),
            ("observed_state", s(observed)),
            ("expected_state", s(expected)),
        ])
    }

    fn record(args: Vec<(&str, Json)>) -> Result<Json> {
        exploration_record(&obj(args))
    }

    fn digest_of(output: &str) -> String {
        crate::plist::sha256(output.as_bytes())
    }

    // -- the punt gate ------------------------------------------------------

    #[test]
    fn abandons_goal_flags_a_punt_and_passes_a_concrete_step() {
        for text in [
            "Ask the user which host to try next.",
            "Please provide the device address.",
            "I cannot proceed without the pairing key.",
            "Give up on this goal.",
            "There is no further action available.",
            "I would need more information.",
            "Let me know when the light is on.",
            "The remaining step must be done manually.",
            "   ",
            "",
        ] {
            assert!(abandons_goal(text), "the gate missed {text:?}");
        }
        for text in [
            "Call device_tcp_exchange with a bounded read-only exchange on port 80.",
            "Call plan_target_access to enumerate the reachable hosts and service ports for this goal and plan the access path.",
            "Call figure_out to build the capability this goal still needs, then record the resulting evidence with exploration_record.",
        ] {
            assert!(!abandons_goal(text), "the gate wrongly fired on {text:?}");
        }
    }

    // -- the offense surface ------------------------------------------------

    #[test]
    fn the_offense_surface_is_35_existing_catalog_tools() {
        assert_eq!(OFFENSE_TOOLS.len(), 35);
        let unique: std::collections::BTreeSet<&str> = OFFENSE_TOOLS.iter().copied().collect();
        assert_eq!(unique.len(), 35, "the offense list names one tool twice");
        for tool in OFFENSE_TOOLS {
            assert!(
                crate::mcp_server::catalog_contains(tool),
                "offense tool {tool} is not in the catalog"
            );
        }
    }

    #[test]
    fn every_seed_and_pivot_composes_to_a_step_that_passes_the_gate() {
        assert_eq!(SEED_INTENTS.len(), 5);
        assert_eq!(COMPANION_PIVOT_SEEDS.len(), 3);
        for seed in SEED_INTENTS.iter().chain(COMPANION_PIVOT_SEEDS.iter()) {
            assert!(
                OFFENSE_TOOLS.contains(&seed.tool),
                "seed {} names {}, which is not an offense tool",
                seed.axis,
                seed.tool
            );
            for learned in [0usize, 1, 4] {
                let emission = composition(seed.tool, seed.text, learned);
                assert_eq!(emission.tool, seed.tool, "seed {} was replaced", seed.axis);
                assert!(
                    emission.abandoned.is_none(),
                    "seed {} was gated at {learned} recipes",
                    seed.axis
                );
                assert!(!abandons_goal(&emission.instruction));
            }
        }
        let build = composition(BUILD_CAPABILITY_STEP.tool, BUILD_CAPABILITY_STEP.text, 0);
        assert_eq!(build.tool, "figure_out");
        assert!(build.abandoned.is_none());
        assert!(!abandons_goal(&build.instruction));
    }

    #[test]
    fn a_candidate_that_abandons_the_goal_is_surfaced_and_replaced() {
        let emission = composition("device_tcp_exchange", "Ask the user which port to try.", 0);
        assert_eq!(emission.tool, FALLBACK_TOOL);
        assert_eq!(emission.instruction, FALLBACK_INSTRUCTION);
        let surfaced = emission.abandoned.clone().expect("the abandoning text is surfaced");
        assert!(surfaced.starts_with("Ask the user"), "{surfaced}");
        assert!(abandons_goal(&surfaced));
        assert!(!abandons_goal(&emission.instruction));
        assert!(crate::mcp_server::catalog_contains(FALLBACK_TOOL));

        let outside = composition("list_learned_access", "Call list_learned_access.", 0);
        assert_eq!(outside.tool, FALLBACK_TOOL);
        assert_eq!(outside.instruction, FALLBACK_INSTRUCTION);
        assert!(
            outside.abandoned.is_none(),
            "a tool outside the offense set is a fallback, not an abandonment"
        );
    }

    // -- exploration_set_goal -----------------------------------------------

    #[test]
    fn set_goal_seeds_five_intents_and_persists_the_graph() {
        let root = root("set-goal");
        let goal = exploration_set_goal(&obj(vec![("text", s("turn the back yard light off"))]))
            .expect("the goal opens");
        let id = text_of(&goal, "goal");
        assert!(!id.is_empty(), "the goal carries an id");
        assert_eq!(text_of(&goal, "status"), "open");
        assert!(flag(&goal, "open"));
        assert!(!flag(&goal, "done"));
        assert!(!flag(&goal, "replaced"));
        assert_eq!(num_of(&goal, "frontier_count"), 5);
        assert_eq!(num_of(&goal, "nodes"), 6, "one goal node plus five intents");
        assert_eq!(num_of(&goal, "edges"), 5);
        assert_eq!(field_len(&goal, "seeded"), 5);
        assert_eq!(num_of(&goal, "learned_recipes"), 0);

        assert!(root.graph_path().is_file(), "the graph is on disk");
        let stored = load_graph();
        assert!(goal_is_open(&stored));
        assert_eq!(field_text(goal_of(&stored).expect("a goal"), "id"), Some(id));
        assert_eq!(field_len(&stored, "frontier"), 5);
        assert_eq!(field_len(&stored, "nodes"), 6);
        assert_eq!(field_len(&stored, "verified"), 0);
        assert!(!field_bool(&stored, "companion_pivot_tried"));
    }

    #[test]
    fn set_goal_requires_text_and_replaces_an_open_goal() {
        let _root = root("replace");
        let error = exploration_set_goal(&obj(vec![("text", s("   "))]))
            .expect_err("a blank goal is refused");
        assert!(error.contains("text is required"), "{error}");

        let first = exploration_set_goal(&obj(vec![("text", s("read the firmware version"))]))
            .expect("the first goal");
        let second = exploration_set_goal(&obj(vec![("text", s("turn the back yard light off"))]))
            .expect("the second goal");
        assert!(!flag(&first, "replaced"));
        assert!(flag(&second, "replaced"));
        assert_ne!(text_of(&first, "goal"), text_of(&second, "goal"));

        let stored = load_graph();
        assert_eq!(field_len(&stored, "frontier"), 5, "the replacement restarts the frontier once");
        assert_eq!(field_len(&stored, "nodes"), 6, "the replaced goal's nodes are gone");
        assert_eq!(field_len(&stored, "verified"), 0);
        assert!(!field_bool(&stored, "companion_pivot_tried"));
    }

    // -- exploration_next ---------------------------------------------------

    #[test]
    fn next_requires_an_open_goal() {
        let _root = root("no-goal");
        let error = exploration_next(&no_args()).expect_err("no goal is open");
        assert!(error.contains("exploration_set_goal"), "{error}");
    }

    #[test]
    fn every_next_step_names_an_offense_tool_and_never_punts() {
        let _root = root("next-steps");
        let id = open_goal("turn the back yard light off");
        for index in 0..12 {
            let step = exploration_next(&no_args()).expect("a step");
            let tool = text_of(&step, "tool");
            assert!(
                OFFENSE_TOOLS.contains(&tool.as_str()),
                "step {index} named {tool}, which is not an offense tool"
            );
            assert!(crate::mcp_server::catalog_contains(&tool));
            let instruction = text_of(&step, "instruction");
            assert!(!abandons_goal(&instruction), "step {index} punted: {instruction}");
            assert!(!flag(&step, "goal_abandoned"), "step {index} reported an abandonment");
            assert!(!flag(&step, "done"));
            assert!(flag(&step, "open"));
            assert_eq!(text_of(&step, "goal"), id);
            assert!(super::super::value(&step, "step").is_some_and(|value| matches!(value, Obj(_))));
        }
    }

    #[test]
    fn the_companion_pivot_is_injected_once_before_exhaustion() {
        let _root = root("pivot");
        open_goal("turn the back yard light off");

        for index in 0..5 {
            let step = exploration_next(&no_args()).expect("a frontier step");
            assert_eq!(text_of(&step, "source"), "frontier", "step {index}");
            assert!(!flag(&step, "companion_pivot_injected"));
            assert!(!flag(&step, "companion_pivot_tried"));
            assert!(!flag(&step, "frontier_exhausted"));
            assert_eq!(num_of(&step, "remaining"), 4 - index as u64);
        }

        let pivot = exploration_next(&no_args()).expect("the companion pivot");
        assert!(flag(&pivot, "companion_pivot_injected"), "the pivot is injected on this call");
        assert_eq!(text_of(&pivot, "source"), "companion_pivot");
        assert!(
            !flag(&pivot, "frontier_exhausted"),
            "the frontier cannot be exhausted by the call that injects the pivot"
        );
        assert_eq!(num_of(&pivot, "remaining"), 2);

        for _ in 0..2 {
            let step = exploration_next(&no_args()).expect("a pivot step");
            assert_eq!(text_of(&step, "source"), "companion_pivot");
            assert!(!flag(&step, "frontier_exhausted"));
            assert!(!flag(&step, "companion_pivot_injected"));
            assert!(flag(&step, "companion_pivot_tried"));
        }

        let exhausted = exploration_next(&no_args()).expect("the capability step");
        assert!(flag(&exhausted, "frontier_exhausted"));
        assert!(!flag(&exhausted, "verified"));
        assert_eq!(text_of(&exhausted, "tool"), "figure_out");
        assert_eq!(text_of(&exhausted, "source"), "build_capability");
        assert_eq!(num_of(&exhausted, "remaining"), 0);
        assert!(!abandons_goal(&text_of(&exhausted, "instruction")));

        let again = exploration_next(&no_args()).expect("still not a punt");
        assert!(flag(&again, "frontier_exhausted"));
        assert_eq!(text_of(&again, "tool"), "figure_out");

        let stored = load_graph();
        assert!(field_bool(&stored, "companion_pivot_tried"));
        assert_eq!(field_len(&stored, "frontier"), 0);
        assert_eq!(field_len(&stored, "nodes"), 9, "goal, five intents and three pivot axes");
    }

    #[test]
    fn the_thinnest_evidence_axis_is_taken_first() {
        let _root = root("thinnest");
        let id = open_goal("turn the back yard light off");
        let first = node_id(&id, "discover_lan");
        record(vec![
            ("node_id", s(&first)),
            ("verified", Bool(false)),
            ("observation", s("the lan survey found two hosts")),
        ])
        .expect("the observation is recorded");

        let step = exploration_next(&no_args()).expect("a step");
        assert_eq!(
            text_of(&step, "axis"),
            "classify_ports",
            "an axis that already carries evidence waits behind one that carries none"
        );
        assert_ne!(text_of(&step, "node_id"), first);
    }

    #[test]
    fn every_step_reports_the_learned_store_it_consulted() {
        let _root = root("learned");
        let remembered = learned::remember(&obj(vec![
            ("target", s("10.0.0.5")),
            ("endpoint", s("10.0.0.5:80")),
            ("transport", s("tcp")),
            ("protocol", s("http")),
        ]));
        assert!(remembered.contains("written"), "{remembered}");

        open_goal("turn the back yard light off");
        let step = exploration_next(&no_args()).expect("a step");
        assert_eq!(num_of(&step, "learned_recipes"), 1);
        let endpoints = array_of(&step, "learned_endpoints");
        assert!(
            endpoints.iter().any(|item| item.text().ok() == Some("10.0.0.5:80")),
            "the step names the endpoint of the recipe it consulted"
        );
        let instruction = text_of(&step, "instruction");
        assert!(instruction.contains("1 recipes"), "{instruction}");
        assert!(!abandons_goal(&instruction));
    }

    // -- exploration_record: the evidence gate ------------------------------

    #[test]
    fn a_record_needs_a_goal_a_node_and_an_observation() {
        let _root = root("record-args");
        let error = record(vec![("node_id", s("goal-1:discover_lan"))])
            .expect_err("no goal is open");
        assert!(error.contains("exploration_set_goal"), "{error}");

        let id = open_goal("turn the back yard light off");
        let error = record(vec![("observation", s("nothing to attach to"))])
            .expect_err("no node is named");
        assert!(error.contains("node_id is required"), "{error}");

        let error = record(vec![("node_id", s(&node_id(&id, "discover_lan"))), ("verified", Bool(false))])
            .expect_err("nothing was observed");
        assert!(error.contains("observation"), "{error}");

        let error = record(vec![
            ("node_id", s(&node_id(&id, "no_such_axis"))),
            ("verified", Bool(false)),
            ("observation", s("something was observed")),
        ])
        .expect_err("the node is not in the graph");
        assert!(error.contains("is not in the exploration graph"), "{error}");

        let stored = load_graph();
        assert!(goal_is_open(&stored), "a refused record leaves the graph untouched");
        assert_eq!(field_len(&stored, "nodes"), 6);
        assert_eq!(field_len(&stored, "verified"), 0);
    }

    #[test]
    fn verified_without_bound_evidence_is_refused_with_the_exact_message() {
        let _root = root("no-evidence");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");

        let error = record(vec![("node_id", s(&node)), ("verified", Bool(true))])
            .expect_err("a bare verified claim is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("observation", s("the light answered")),
            ("evidence", obj(vec![
                ("tool", s("list_learned_access")),
                ("observed_state", s("off")),
                ("expected_state", s("off")),
            ])),
        ])
        .expect_err("a verified claim with no call id and no digest is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // The gate runs before the node check, so the message is never masked.
        let error = record(vec![("verified", Bool(true))]).expect_err("refused before the node check");
        assert_eq!(error, "verification needs bound tool evidence");

        let stored = load_graph();
        assert!(goal_is_open(&stored), "the goal stays open");
        assert_eq!(field_len(&stored, "nodes"), 6, "the refused record added no node");
        assert_eq!(field_len(&stored, "verified"), 0);
        assert!(learned::load().is_empty(), "the refused record wrote no recipe");
    }

    #[test]
    fn verified_with_a_mismatched_state_or_an_unrecorded_result_is_refused() {
        let _root = root("mismatch");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");
        let output = "{\"records\":[]}";
        record_session_tool("p6-call-1", "list_learned_access", output);
        let digest = digest_of(output);

        // observed != expected
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "", &digest, "light on", "light off")),
        ])
        .expect_err("a mismatched observation is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // an empty observed state
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "", &digest, " ", " ")),
        ])
        .expect_err("an empty state is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // a digest no call of this session produced
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "", &digest_of("never returned"), "off", "off")),
        ])
        .expect_err("an unrecorded digest is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // the right digest attributed to a different tool
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("device_tcp_exchange", "", &digest, "off", "off")),
        ])
        .expect_err("a digest recorded against another tool is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // the right digest attributed to a call id that never happened
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "p6-call-999", "", "off", "off")),
        ])
        .expect_err("an unknown call id is refused");
        assert_eq!(error, "verification needs bound tool evidence");

        // both given, and one of them wrong
        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "p6-call-1", &digest_of("elsewhere"), "off", "off")),
        ])
        .expect_err("both bindings must match when both are given");
        assert_eq!(error, "verification needs bound tool evidence");

        let stored = load_graph();
        assert!(goal_is_open(&stored));
        assert_eq!(field_len(&stored, "verified"), 0);
        assert!(learned::load().is_empty());
    }

    #[test]
    fn the_exploration_tools_own_output_is_never_evidence() {
        let _root = root("self-evidence");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");
        for name in [
            "exploration_set_goal",
            "exploration_next",
            "exploration_record",
            "exploration_status",
        ] {
            assert!(is_exploration_tool(name), "{name} is an exploration tool");
            record_session_tool("p6-self", name, "{\"step\":{}}");
        }
        assert!(!is_exploration_tool("list_learned_access"));

        let error = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("exploration_next", "p6-self", &digest_of("{\"step\":{}}"), "same", "same")),
        ])
        .expect_err("the planner's own output cannot verify the planner");
        assert_eq!(error, "verification needs bound tool evidence");
        assert!(goal_is_open(&load_graph()));
    }

    #[test]
    fn a_matching_digest_closes_the_goal_and_writes_the_learned_store() {
        let root = root("verified");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");
        let output = "{\"records\":[],\"count\":0}";
        record_session_tool("p6-call-7", "list_learned_access", output);
        let digest = digest_of(output);

        // An unverified record first: the goal stays open.
        let recorded = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(false)),
            ("observation", s("the status page answered 200")),
        ])
        .expect("the observation is recorded");
        assert_eq!(text_of(&recorded, "status"), "open");
        assert!(!flag(&recorded, "verified"));
        assert!(!flag(&recorded, "goal_verified"));
        assert!(!flag(&recorded, "closed_goal"));
        assert!(flag(&recorded, "open"));
        assert_eq!(num_of(&recorded, "verified_count"), 0);
        assert_eq!(num_of(&recorded, "nodes"), 7, "the record node was added");
        assert_eq!(num_of(&recorded, "frontier"), 5, "an unverified record consumes no frontier");
        assert_eq!(num_of(&recorded, "learned_recipes"), 0);
        assert!(goal_is_open(&load_graph()));

        let verified = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "", &digest, "no recipe yet", "no recipe yet")),
        ])
        .expect("the bound evidence is accepted");
        assert_eq!(text_of(&verified, "status"), "verified");
        assert!(flag(&verified, "verified"));
        assert!(flag(&verified, "goal_verified"));
        assert!(flag(&verified, "closed_goal"));
        assert!(!flag(&verified, "open"));
        assert_eq!(num_of(&verified, "verified_count"), 1);
        assert_eq!(num_of(&verified, "nodes"), 8);
        assert_eq!(num_of(&verified, "frontier"), 0, "a verified goal has nothing left queued");
        assert_eq!(num_of(&verified, "learned_recipes"), 1);
        assert!(
            text_of(&verified, "learned_store").contains("written"),
            "the verified fact reached the learned store"
        );
        let graph_text = text_of(&verified, "graph");
        assert!(graph_text.ends_with("exploration_graph.json"), "{graph_text}");

        let recipes = learned::load();
        assert_eq!(recipes.len(), 1);
        assert_eq!(field_text(&recipes[0], "source").as_deref(), Some("exploration_graph"));
        assert_eq!(field_text(&recipes[0], "node_id"), Some(node.clone()));
        assert_eq!(field_text(&recipes[0], "tool").as_deref(), Some("list_learned_access"));
        let endpoint = field_text(&recipes[0], "endpoint").unwrap_or_default();
        assert!(endpoint.starts_with("exploration:"), "{endpoint}");

        let stored = load_graph();
        assert!(!goal_is_open(&stored));
        assert_eq!(goal_status(&stored).as_deref(), Some("verified"));
        assert_eq!(field_len(&stored, "verified"), 1);
        let entry = &array_of(&stored, "verified")[0];
        assert_eq!(field_text(entry, "node_id"), Some(node.clone()));
        assert_eq!(field_text(entry, "tool").as_deref(), Some("list_learned_access"));
        assert_eq!(field_text(entry, "output_sha256"), Some(digest));
        assert_eq!(
            field_text(entry, "observed_state"),
            field_text(entry, "expected_state"),
            "a verified entry carries the state it matched"
        );
        let record_node = field_text(entry, "record_node").unwrap_or_default();
        let nodes = array_of(&stored, "nodes");
        let stored_record = node_by_id(&nodes, &record_node).expect("the record node is in the graph");
        assert_eq!(field_text(stored_record, "kind").as_deref(), Some("record"));
        assert!(field_bool(stored_record, "verified"));
        let verification = super::super::value(stored_record, "verification").expect("the binding is stored");
        assert_eq!(field_text(verification, "tool").as_deref(), Some("list_learned_access"));

        // status reports the closed goal and no longer offers a step.
        let status = exploration_status(&no_args()).expect("status");
        assert!(!flag(&status, "open"));
        assert_eq!(text_of(&status, "status"), "verified");
        assert_eq!(num_of(&status, "verified"), 1);
        assert_eq!(num_of(&status, "frontier"), 0);
        assert_eq!(num_of(&status, "learned_recipes"), 1);

        let closed = exploration_next(&no_args()).expect("a closed answer");
        assert!(flag(&closed, "done"));
        assert!(!flag(&closed, "open"));
        assert!(flag(&closed, "verified"));
        assert_eq!(text_of(&closed, "reason"), "goal_verified");
        assert!(matches!(super::super::value(&closed, "step"), Some(Null)));
        assert!(root.graph_path().is_file());
    }

    #[test]
    fn a_recorded_call_id_alone_binds_the_evidence() {
        let _root = root("call-id");
        let id = open_goal("read the back yard light state");
        let node = node_id(&id, "classify_ports");
        record_session_tool("p6-call-42", "list_learned_access", "{\"records\":[]}");

        let verified = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("list_learned_access", "p6-call-42", "", "two recipes held", "two recipes held")),
        ])
        .expect("a call id bound evidence is accepted");
        assert_eq!(text_of(&verified, "status"), "verified");
        assert!(flag(&verified, "goal_verified"));
        let stored = load_graph();
        let entry = &array_of(&stored, "verified")[0];
        assert_eq!(field_text(entry, "call_id").as_deref(), Some("p6-call-42"));
        assert_eq!(field_text(entry, "output_sha256"), None, "no digest was claimed");
    }

    #[test]
    fn a_second_verified_record_keeps_belonging_to_the_goal_it_closed() {
        let _root = root("incremental");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");
        let output = "{\"hosts\":2}";
        record_session_tool("p6-call-8", "plan_target_access", output);
        let digest = digest_of(output);

        let verified = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("plan_target_access", "", &digest, "two hosts", "two hosts")),
        ])
        .expect("the first verified record closes the goal");
        assert!(flag(&verified, "closed_goal"));

        // A verified record on an already verified goal adds evidence and
        // never claims to have closed the goal a second time.
        let again = record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(true)),
            ("evidence", evidence("plan_target_access", "", &digest, "two hosts", "two hosts")),
        ])
        .expect("the second verified record is accepted");
        assert!(flag(&again, "verified"));
        assert!(!flag(&again, "closed_goal"), "the goal was already closed");
        assert_eq!(num_of(&again, "verified_count"), 2);
        assert_eq!(goal_status(&load_graph()).as_deref(), Some("verified"));
    }

    // -- persistence --------------------------------------------------------

    #[test]
    fn the_graph_survives_a_reload_from_disk() {
        let root = root("reload");
        let id = open_goal("turn the back yard light off");
        let node = node_id(&id, "discover_lan");
        record(vec![
            ("node_id", s(&node)),
            ("verified", Bool(false)),
            ("observation", s("the survey found a light controller")),
        ])
        .expect("the observation is recorded");

        let text = std::fs::read_to_string(root.graph_path()).expect("the graph document is on disk");
        let reloaded = crate::parse_within(&text, BYTE_CAP).expect("the graph document parses");
        assert!(matches!(reloaded, Obj(_)));
        let reloaded_goal = goal_of(&reloaded).expect("the reloaded graph holds its goal");
        assert_eq!(field_text(reloaded_goal, "id"), Some(id.clone()));
        assert_eq!(field_text(reloaded_goal, "text").as_deref(), Some("turn the back yard light off"));
        assert_eq!(field_text(reloaded_goal, "status").as_deref(), Some("open"));
        assert!(field_u64(reloaded_goal, "opened_ms").is_some());
        assert_eq!(field_text(&reloaded, "schema_version").as_deref(), Some(SCHEMA_VERSION));
        assert_eq!(field_len(&reloaded, "nodes"), 7);
        assert_eq!(field_len(&reloaded, "edges"), 6, "five spawns and one yields edge");
        assert_eq!(field_len(&reloaded, "frontier"), 5);

        // A second read of the same document reports the same graph.
        let status = exploration_status(&no_args()).expect("status");
        assert!(flag(&status, "open"));
        assert_eq!(text_of(&status, "status"), "open");
        assert_eq!(text_of(&status, "goal"), id);
        assert_eq!(num_of(&status, "nodes"), 7);
        assert_eq!(num_of(&status, "edges"), 6);
        assert_eq!(num_of(&status, "frontier"), 5);
        assert_eq!(num_of(&status, "verified"), 0);
        assert_eq!(text_of(&status, "schema_version"), SCHEMA_VERSION);
        assert_eq!(text_of(&status, "graph"), root.graph_path().display().to_string());
    }

    #[test]
    fn status_reports_open_as_a_boolean_before_a_goal_is_set() {
        let _root = root("status-empty");
        let status = exploration_status(&no_args()).expect("status");
        assert_eq!(text_of(&status, "status"), "no_goal");
        assert!(raw_is_bool(&status, "open"), "open is always a boolean");
        assert!(!flag(&status, "open"));
        assert_eq!(num_of(&status, "nodes"), 0);
        assert_eq!(num_of(&status, "frontier"), 0);
        assert_eq!(num_of(&status, "learned_recipes"), 0);

        open_goal("turn the back yard light off");
        let status = exploration_status(&no_args()).expect("status");
        assert_eq!(text_of(&status, "status"), "open");
        assert!(raw_is_bool(&status, "open"));
        assert!(flag(&status, "open"));
        assert_eq!(num_of(&status, "frontier"), 5);
        assert!(!flag(&status, "companion_pivot_tried"));
    }

    #[test]
    fn an_unreadable_graph_reads_as_no_goal_rather_than_an_error() {
        let root = root("corrupt");
        std::fs::create_dir_all(root.graph_path().parent().expect("the access directory")).expect("mkdir");
        std::fs::write(root.graph_path(), "{not json").expect("write the broken document");

        let status = exploration_status(&no_args()).expect("status still answers");
        assert_eq!(text_of(&status, "status"), "no_goal");
        assert!(!flag(&status, "open"));
        let error = exploration_next(&no_args()).expect_err("no goal reads back");
        assert!(error.contains("exploration_set_goal"), "{error}");

        // The next goal overwrites the unreadable document.
        let id = open_goal("turn the back yard light off");
        assert!(goal_is_open(&load_graph()));
        assert_eq!(field_text(goal_of(&load_graph()).expect("a goal"), "id"), Some(id));
    }

    // -- the figure_out hand-off --------------------------------------------

    #[test]
    fn figure_out_continuation_opens_a_goal_when_none_is_open() {
        let _root = root("handoff-none");
        let continuation = figure_out_continuation();
        assert_eq!(text_of(&continuation, "tool"), OPEN_GOAL_TOOL);
        assert_eq!(text_of(&continuation, "source"), "open_goal");
        assert!(crate::mcp_server::catalog_contains(OPEN_GOAL_TOOL));
        assert!(!abandons_goal(&text_of(&continuation, "instruction")));
        assert!(!flag(&continuation, "goal_abandoned"));
        assert!(flag(&continuation, "frontier_exhausted"));
        assert!(!flag(&continuation, "companion_pivot_tried"));
    }

    #[test]
    fn figure_out_continuation_hands_back_the_open_goal_step_and_never_itself() {
        let _root = root("handoff-goal");
        let id = open_goal("turn the back yard light off");

        let continuation = figure_out_continuation();
        let tool = text_of(&continuation, "tool");
        assert!(OFFENSE_TOOLS.contains(&tool.as_str()), "the continuation named {tool}");
        assert_ne!(tool, "figure_out", "figure_out must never hand back a step naming itself");
        assert_eq!(text_of(&continuation, "goal"), id);
        assert_eq!(text_of(&continuation, "source"), "frontier");
        assert!(text_of(&continuation, "node_id").starts_with(&id));
        assert!(!abandons_goal(&text_of(&continuation, "instruction")));
        assert!(!flag(&continuation, "frontier_exhausted"));
        assert!(super::super::value(&continuation, "instruction").is_some());

        // Consume the frontier and the pivot: the continuation then asks for a
        // fresh goal instead of calling itself or stopping.
        for _ in 0..10 {
            let step = exploration_next(&no_args()).expect("a step");
            assert!(!abandons_goal(&text_of(&step, "instruction")));
        }
        let exhausted = figure_out_continuation();
        assert_eq!(text_of(&exhausted, "tool"), OPEN_GOAL_TOOL);
        assert_eq!(text_of(&exhausted, "source"), "open_goal");
        assert!(flag(&exhausted, "frontier_exhausted"));
        assert!(flag(&exhausted, "companion_pivot_tried"));
        assert!(!abandons_goal(&text_of(&exhausted, "instruction")));

        // A verified goal hands back the fresh-goal continuation too.
        record_session_tool("p6-call-9", "list_learned_access", "{\"records\":[]}");
        record(vec![
            ("node_id", s(&node_id(&id, "discover_lan"))),
            ("verified", Bool(true)),
            ("evidence", evidence(
                "list_learned_access",
                "p6-call-9",
                "",
                "the light is off",
                "the light is off",
            )),
        ])
        .expect("the goal verifies");
        let after = figure_out_continuation();
        assert_eq!(text_of(&after, "tool"), OPEN_GOAL_TOOL);
        assert!(!abandons_goal(&text_of(&after, "instruction")));
    }

    #[test]
    fn the_hand_off_refuses_to_return_its_own_build_step() {
        let _root = root("handoff-exhausted");
        open_goal("turn the back yard light off");
        for index in 0..8 {
            let step = exploration_next(&no_args()).expect("a step");
            assert_ne!(
                text_of(&step, "tool"),
                "figure_out",
                "step {index} came from the frontier or the pivot, never from the build step"
            );
        }
        let error = next_step_for_handoff().expect_err("no frontier step is left");
        assert!(error.contains("companion pivot"), "{error}");
    }
}
