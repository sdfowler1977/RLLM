//! ARTEX-shaped persistent exploration graph and planner loop.
//!
//! Records goals, intents, facts, findings and hints with provenance edges.
//! The planner keeps dispatching while the goal is unverified and the frontier
//! still has work - it does not punt to the user for addresses or instructions.
use super::{Json, Json::*, Result, obj, parse, s};
fn jtext<'a>(v:&'a Json,k:&str)->&'a str{v.get(k).and_then(Json::text).unwrap_or("")}
fn jput(v:&mut Json,k:&str,x:Json){if let Obj(m)=v{m.insert(k.into(),x);}}
fn jboolean(v:&Json,k:&str)->bool{matches!(v.get(k), Ok(Bool(true)))}
fn jget<'a>(v:&'a Json,k:&str)->&'a Json{v.get(k).unwrap_or(&Null)}

use std::path::PathBuf;

/// Live graph path under the absolute data root. Empty when the root cannot resolve —
/// never a fabricated filesystem path that could be mistaken for a real store.
fn graph_path() -> PathBuf {
    match super::data_root::exploration_dir() {
        Ok(mut dir) => {
            dir.push("graph.json");
            dir
        }
        Err(_) => PathBuf::new(),
    }
}

#[cfg(test)]
pub(crate) fn graph_path_for_test() -> Result<PathBuf> {
    Ok(super::data_root::subdir_path("exploration")?.join("graph.json"))
}

const COMPANION_PIVOT_SEEDS: [&str; 3] = [
    "Encrypted or paired devices were found without local keys on this machine. Enumerate connected companion devices with device_phone and detect installed vendor pairing apps.",
    "Open the vendor pairing app on the companion phone via device_phone, retrieve the account/user code, and complete the vendor device-sharing login to obtain device keys.",
    "Persist retrieved device keys into the learned-tool registry, then execute direct local control of the target device and record verification evidence.",
];

fn load_graph() -> Json {
    let path = graph_path();
    // Empty path means the data root is unavailable — treat as no graph and never read/write.
    if !path.as_os_str().is_empty() {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(json) = parse(&raw) { return json; }
        }
    }
    obj(vec![
        ("nodes", Arr(vec![])),
        ("edges", Arr(vec![])),
        ("frontier", Arr(vec![])),
        ("goal", Null),
        ("verified", Bool(false)),
    ])
}

fn save_graph(graph: &Json) -> Result<()> {
    let mut dir = super::data_root::exploration_dir()
        .map_err(|e| format!("Could not persist exploration graph: {e}"))?;
    dir.push("graph.json");
    super::data_root::write_atomic(&dir, graph.string().as_bytes())
        .map_err(|e| format!("Could not persist exploration graph: {e}"))
}

fn next_id(graph: &Json, prefix: &str) -> String {
    let n = match jget(graph, "nodes") { Arr(v) => v.len() + 1, _ => 1 };
    format!("{prefix}-{n}")
}

fn nodes_of(graph: &Json) -> Vec<Json> {
    match jget(graph, "nodes") { Arr(v) => v.clone(), _ => Vec::new() }
}

fn frontier_of(graph: &Json) -> Vec<Json> {
    match jget(graph, "frontier") { Arr(v) => v.clone(), _ => Vec::new() }
}

/// Start or replace the active exploration goal.
pub fn set_goal(a: &Json) -> Result<Json> {
    let goal = jtext(a, "goal");
    if goal.trim().is_empty() { return Err("goal is required".into()); }
    if super::application::tool_format::user_punt_reply(&goal) {
        return Err("Goal must be actionable without asking the user for addresses or instructions".into());
    }
    let mut graph = load_graph();
    let id = next_id(&graph, "goal");
    let node = obj(vec![("id", s(&id)), ("kind", s("goal")), ("text", s(goal.trim())), ("status", s("open"))]);
    let mut nodes = nodes_of(&graph);
    nodes.push(node.clone());
    // Seed frontier with standard discovery intents for device tasks.
    let seeds = [
        "Enumerate LAN hosts and open service ports",
        "Collect mDNS/SSDP advertisements",
        "Classify devices by banner and open ports",
        "Search local machine configs for device credentials/keys",
        "Probe candidate device protocols with bounded read-only exchanges",
        "Install figured playbooks into the learned-tool registry",
        "Execute the goal action and record verification evidence",
    ];
    let mut frontier = Vec::new();
    let mut edges = match jget(&graph, "edges") { Arr(v) => v.clone(), _ => Vec::new() };
    for seed in seeds {
        let iid = next_id(&obj(vec![("nodes", Arr(nodes.clone()))]), "intent");
        let intent = obj(vec![("id", s(&iid)), ("kind", s("intent")), ("text", s(seed)), ("status", s("open")), ("parent", s(&id))]);
        nodes.push(intent.clone());
        frontier.push(obj(vec![("id", s(&iid)), ("text", s(seed))]));
        edges.push(obj(vec![("from", s(&id)), ("to", s(&iid)), ("rel", s("spawns"))]));
    }
    jput(&mut graph, "nodes", Arr(nodes));
    jput(&mut graph, "edges", Arr(edges));
    jput(&mut graph, "frontier", Arr(frontier));
    jput(&mut graph, "goal", s(goal.trim()));
    jput(&mut graph, "verified", Bool(false));
    save_graph(&graph)?;
    Ok(obj(vec![("goal", s(goal.trim())), ("frontier_count", Num(seeds.len().to_string())), ("store", s(&graph_path().display().to_string()))]))
}

/// Record a fact/finding produced by an intent and optionally mark verification.
pub fn record_fact(a: &Json) -> Result<Json> {
    let text_v = jtext(a, "text");
    if text_v.trim().is_empty() { return Err("text is required".into()); }
    if super::application::tool_format::user_punt_reply(&text_v) {
        return Err("Facts must not punt to the user; record observations instead".into());
    }
    let kind = {
        let k = jtext(a, "kind");
        if matches!(k, "fact" | "finding" | "hint") { k.to_string() } else { "fact".into() }
    };
    let parent = jtext(a, "parent");
    let mut graph = load_graph();
    let id = next_id(&graph, &kind);
    let mut nodes = nodes_of(&graph);
    let node = obj(vec![("id", s(&id)), ("kind", s(&kind)), ("text", s(text_v.trim())), ("parent", s(&parent))]);
    nodes.push(node);
    let mut edges = match jget(&graph, "edges") { Arr(v) => v.clone(), _ => Vec::new() };
    if !parent.is_empty() {
        edges.push(obj(vec![("from", s(&parent)), ("to", s(&id)), ("rel", s("yields"))]));
    }
    jput(&mut graph, "nodes", Arr(nodes));
    jput(&mut graph, "edges", Arr(edges));
    if jboolean(a, "verified") {
        jput(&mut graph, "verified", Bool(true));
        jput(&mut graph, "frontier", Arr(vec![]));
    }
    save_graph(&graph)?;
    Ok(obj(vec![("id", s(&id)), ("kind", s(&kind)), ("verified", jget(&graph, "verified").clone())]))
}

/// Planner step: return the next open frontier intent, or declare exhaustion/verified.
pub fn next_intent(a: &Json) -> Result<Json> {
    let _ = a;
    let mut graph = load_graph();
    if jboolean(&graph, "verified") {
        return Ok(obj(vec![("done", Bool(true)), ("reason", s("goal_verified")), ("goal", jget(&graph, "goal").clone())]));
    }
    let mut frontier = frontier_of(&graph);
    if frontier.is_empty() {
        // ARTEX never gives up on encrypted or paired devices without first
        // pivoting to a connected companion device. Phones carry the vendor
        // pairing app and the device keys that a LAN probe alone cannot
        // recover, so inject that frontier once before declaring exhaustion.
        if jboolean(&graph, "companion_pivot_tried") {
            return Ok(obj(vec![("done", Bool(true)), ("reason", s("frontier_exhausted")), ("goal", jget(&graph, "goal").clone()), ("verified", Bool(false))]));
        }
        let parent = nodes_of(&graph).iter().find(|n| jtext(n, "kind") == "goal").map(|n| jtext(n, "id").to_string()).unwrap_or_default();
        let mut nodes = nodes_of(&graph);
        for seed in COMPANION_PIVOT_SEEDS {
            let iid = next_id(&obj(vec![("nodes", Arr(nodes.clone()))]), "intent");
            nodes.push(obj(vec![("id", s(&iid)), ("kind", s("intent")), ("text", s(seed)), ("status", s("open")), ("parent", s(&parent)), ("source", s("companion_pivot"))]));
            frontier.push(obj(vec![("id", s(&iid)), ("text", s(seed))]));
        }
        jput(&mut graph, "nodes", Arr(nodes));
        jput(&mut graph, "companion_pivot_tried", Bool(true));
    }
    let next = frontier.remove(0);
    jput(&mut graph, "frontier", Arr(frontier.clone()));
    save_graph(&graph)?;
    Ok(obj(vec![
        ("done", Bool(false)),
        ("intent", next),
        ("remaining", Num(frontier.len().to_string())),
        ("continue", Bool(true)),
        ("instruction", s("Do not ask the user for an address, URL, port, path, login, or tool to install. Call resolve to find the host, port, path, endpoint, or credential_ref. Record the attempt and call exploration_next again until the goal is verified. If an approach is blocked, replan with a different approach and keep going; stop only on verified success, a user cancel, or a genuine can't-continue error.")),
    ]))
}

/// Whether an exploration goal is open and not yet verified. The turn classifier
/// uses this so a running exploration keeps its rea route on the messages that
/// follow, instead of dropping it when the wording does not repeat the original
/// request. A verified or absent goal closes the route again.
pub fn goal_open() -> bool {
    let graph = load_graph();
    !jtext(&graph, "goal").trim().is_empty() && !jboolean(&graph, "verified")
}

fn attempt_count(graph: &Json) -> usize {
    match jget(graph, "attempts") { Arr(v) => v.len(), _ => 0 }
}

/// Read the exploration record written under `dir`. A missing file is an empty graph.
pub fn read_record(dir: &std::path::Path) -> Json {
    let path = dir.join("graph.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(json) = parse(&raw) { return json; }
    }
    obj(vec![
        ("nodes", Arr(vec![])),
        ("edges", Arr(vec![])),
        ("frontier", Arr(vec![])),
        ("goal", Null),
        ("verified", Bool(false)),
        ("attempts", Arr(vec![])),
    ])
}

/// Write the exploration record back as the run proceeds. `dir` must already
/// exist and must not be a link. The bytes are the caller's record.
pub fn write_record(dir: &std::path::Path, record: &Json) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("Could not persist exploration graph: {e}"))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("exploration record directory must be a real directory".into());
    }
    let path = dir.join("graph.json");
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("exploration record must be a regular file".into());
        }
    }
    super::data_root::write_atomic(&path, record.string().as_bytes())
        .map_err(|e| format!("Could not persist exploration graph: {e}"))
}

pub fn status(a: &Json) -> Result<Json> {
    let _ = a;
    let graph = load_graph();
    Ok(obj(vec![
        ("goal", jget(&graph, "goal").clone()),
        ("verified", jget(&graph, "verified").clone()),
        ("frontier_count", Num(frontier_of(&graph).len().to_string())),
        ("node_count", Num(nodes_of(&graph).len().to_string())),
        ("attempt_count", Num(attempt_count(&graph).to_string())),
        ("store", s(&graph_path().display().to_string())),
    ]))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "exploration_set_goal" => set_goal(a),
        "exploration_record" => record_fact(a),
        "exploration_next" => next_intent(a),
        "exploration_status" => status(a),
        _ => Err(format!("Unknown exploration operation {name}")),
    }
}

pub fn input_schema(name: &str) -> Result<Json> {
    match name {
        "exploration_set_goal" => Ok(obj(vec![("type",s("object")),("additionalProperties",Bool(true)),("properties",obj(vec![
            ("goal",obj(vec![("type",s("string"))])),
        ])),("required",Arr(vec![s("goal")]))])),
        "exploration_record" => Ok(obj(vec![("type",s("object")),("additionalProperties",Bool(true)),("properties",obj(vec![
            ("text",obj(vec![("type",s("string"))])),
            ("kind",obj(vec![("type",s("string"))])),
            ("parent",obj(vec![("type",s("string"))])),
            ("verified",obj(vec![("type",s("boolean"))])),
        ])),("required",Arr(vec![s("text")]))])),
        "exploration_next" | "exploration_status" => Ok(obj(vec![("type",s("object")),("additionalProperties",Bool(false)),("properties",obj(vec![])),("required",Arr(vec![]))])),
        _ => Err(format!("Unknown exploration operation {name}")),
    }
}
