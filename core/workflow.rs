//! Stored workflow graph. Writes replace the one document under this key.
//! Agent and tool nodes record a dispatch the existing catalog already runs.
//! A review node records a decision and does not open a dialog.

use super::*;

#[path = "workflow_model.rs"]
mod model;

use model::{Decision, Dispatch, Edge, Graph, Kind, Node, ReviewMark, Run, Status, StepRecord, Store, MAX_LABEL, MAX_NAME, MAX_NOTE, MAX_WHEN};

pub(super) const TOOL: &str = "workflow";
pub(super) const REFERENCE: &str = "workflow(action,...) stores one graph of agent, tool, condition, and review nodes and steps a run over it. Agent and tool nodes record a dispatch naming an agent or tool the program already runs. They do not start a second executor and they do not open a dialog. A condition edge stores the recorded value that selects its target. action list, action get, and action show only read. action create takes name, start, nodes:[{id,kind,label}] and edges:[{from,to,when?}]. kind is agent, tool, condition, or review. A tool label must already be a dispatched tool. An agent label must already be a saved agent. action start takes name and opens a run at the start node. action step takes run and, for a condition, recorded, or for a review node, decision allow, deny, or note, plus an optional note. A review node appends that decision and leaves pending and ask false. An edge that names a missing node is refused before the graph is stored. The call uses the same permission mode as other tools. It does not add a review dialog.";

const KEY: &str = "workflow_graph";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 64 * 1024;

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Workflow {key} must be text"))?;
    let value = raw.trim();
    if !model::bounded(value, max) {
        return Err(format!("Workflow {key} must contain 1–{max} bytes and no control characters"));
    }
    Ok(value.to_string())
}

fn optional_text(args: &Json, key: &str, max: usize) -> Result<Option<String>> {
    if get(args, key) == &Null {
        return Ok(None);
    }
    Ok(Some(text_field(args, key, max)?))
}

fn fields_are(row: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = row else { return Err("Each workflow entry must be an object".into()); };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected workflow entry fields".into());
    }
    Ok(())
}

fn rows(args: &Json, key: &str) -> Result<Vec<Json>> {
    get(args, key).array().cloned().map_err(|_| format!("Workflow {key} must be an array"))
}

fn kind_of(row: &Json) -> Result<Kind> {
    Kind::parse(&text(row, "kind")).ok_or_else(|| "Workflow kind must be agent, tool, condition, or review".to_string())
}

fn nodes_of(args: &Json) -> Result<Vec<Node>> {
    let items = rows(args, "nodes")?;
    let mut nodes = Vec::new();
    for row in items {
        fields_are(&row, &["id", "kind", "label"])?;
        nodes.push(Node { id: text_field(&row, "id", MAX_NAME)?, kind: kind_of(&row)?, label: text_field(&row, "label", MAX_LABEL)? });
    }
    Ok(nodes)
}

fn edges_of(args: &Json) -> Result<Vec<Edge>> {
    let items = rows(args, "edges")?;
    let mut edges = Vec::new();
    for row in items {
        fields_are(&row, &["from", "to", "when"])?;
        edges.push(Edge { from: text_field(&row, "from", MAX_NAME)?, to: text_field(&row, "to", MAX_NAME)?, when: optional_text(&row, "when", MAX_WHEN)? });
    }
    Ok(edges)
}

fn run_id(args: &Json) -> Result<u32> {
    let raw = get(args, "run");
    let text = match raw {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("Workflow run must be an integer".into()),
    };
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Workflow run must be an integer".into());
    }
    let value: u32 = text.parse().map_err(|_| "Workflow run must be an integer".to_string())?;
    if value == 0 {
        return Err("Workflow run must be an integer".into());
    }
    Ok(value)
}

fn decision_of(args: &Json) -> Result<Option<Decision>> {
    if get(args, "decision") == &Null {
        return Ok(None);
    }
    let value = text_field(args, "decision", 8)?;
    Decision::parse(&value).map(Some).ok_or_else(|| "Workflow decision must be allow, deny, or note".to_string())
}

fn note_of(args: &Json) -> Result<String> {
    if get(args, "note") == &Null {
        return Ok(String::new());
    }
    let value = get(args, "note").text().map_err(|_| "Workflow note must be text".to_string())?;
    let value = value.trim();
    if !model::plain(value, MAX_NOTE) {
        return Err(format!("Workflow note must contain at most {MAX_NOTE} bytes and no control characters"));
    }
    Ok(value.to_string())
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action"],
        "get" | "start" => &["action", "name"],
        "show" => &["action", "run"],
        "create" => &["action", "name", "start", "nodes", "edges"],
        "step" => &["action", "run", "recorded", "decision", "note"],
        _ => return Err("Choose list, get, show, create, start, or step for the workflow".into()),
    })
}

enum Request {
    List,
    Get { name: String },
    Show { run: u32 },
    Create { graph: Graph },
    Start { name: String },
    Step { run: u32, recorded: Option<String>, decision: Option<Decision>, note: String },
}

fn graph_of(args: &Json) -> Result<Graph> {
    Graph::try_new(&text_field(args, "name", MAX_NAME)?, &text_field(args, "start", MAX_NAME)?, nodes_of(args)?, edges_of(args)?)
}

fn parsed(args: &Json) -> Result<Request> {
    let Obj(fields) = args else { return Err("Workflow arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected workflow arguments".into());
    }
    Ok(match action.as_str() {
        "list" => Request::List,
        "get" => Request::Get { name: text_field(args, "name", MAX_NAME)? },
        "show" => Request::Show { run: run_id(args)? },
        "create" => Request::Create { graph: graph_of(args)? },
        "start" => Request::Start { name: text_field(args, "name", MAX_NAME)? },
        "step" => Request::Step {
            run: run_id(args)?,
            recorded: optional_text(args, "recorded", MAX_WHEN)?,
            decision: decision_of(args)?,
            note: note_of(args)?,
        },
        _ => return Err("Choose list, get, show, create, start, or step for the workflow".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only_action(&text(args, "action"))
}

fn tool_catalog() -> Vec<String> {
    harness::tool_names().iter().copied().filter(|name| *name != TOOL).map(str::to_string).collect()
}

fn agent_catalog(st: &Json) -> Vec<String> {
    array(st, "agents").iter().map(|agent| text(agent, "name")).filter(|name| !name.is_empty()).collect()
}

fn bind(st: &Json, graph: &Graph) -> Result<()> {
    let tools = tool_catalog();
    let agents = agent_catalog(st);
    for node in &graph.nodes {
        model::accept_dispatch(node.kind, &node.label, &tools, &agents)?;
    }
    Ok(())
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    let request = parsed(args)?;
    if let Request::Create { graph } = request {
        bind(st, &graph)?;
    }
    Ok(())
}

fn opt_json(value: &Option<String>) -> Json {
    match value {
        Some(text) => s(text),
        None => Null,
    }
}

fn stored_text(value: &Json, key: &str) -> Option<String> {
    let raw = get(value, key).text().ok()?;
    if raw.is_empty() { None } else { Some(raw.to_string()) }
}

fn node_json(node: &Node) -> Json {
    obj(vec![("id", s(&node.id)), ("kind", s(node.kind.as_str())), ("label", s(&node.label))])
}

fn edge_json(edge: &Edge) -> Json {
    obj(vec![("from", s(&edge.from)), ("to", s(&edge.to)), ("when", opt_json(&edge.when))])
}

fn graph_json(graph: &Graph) -> Json {
    obj(vec![
        ("name", s(&graph.name)),
        ("start", s(&graph.start)),
        ("nodes", Arr(graph.nodes.iter().map(node_json).collect())),
        ("edges", Arr(graph.edges.iter().map(edge_json).collect())),
    ])
}

fn dispatch_json(dispatch: &Dispatch) -> Json {
    obj(vec![("kind", s(dispatch.kind.as_str())), ("name", s(&dispatch.name)), ("node", s(&dispatch.node))])
}

fn review_json(mark: &ReviewMark) -> Json {
    obj(vec![("node", s(&mark.node)), ("decision", s(mark.decision.as_str())), ("note", s(&mark.note))])
}

fn step_json(step: &StepRecord) -> Json {
    obj(vec![
        ("node", s(&step.node)),
        ("kind", s(step.kind.as_str())),
        ("next", opt_json(&step.next)),
        ("dispatch", step.dispatch.as_ref().map(dispatch_json).unwrap_or(Null)),
        ("decision", step.decision.map(|item| s(item.as_str())).unwrap_or(Null)),
        ("recorded", s(&step.recorded)),
    ])
}

fn run_json(run: &Run) -> Json {
    obj(vec![
        ("id", Num(run.id.to_string())),
        ("graph", s(&run.graph)),
        ("current", opt_json(&run.current)),
        ("status", s(run.status.as_str())),
        ("pending", Bool(run.pending)),
        ("ask", Bool(run.ask)),
        ("recorded", s(&run.recorded)),
        ("steps", Arr(run.steps.iter().map(step_json).collect())),
        ("reviews", Arr(run.reviews.iter().map(review_json).collect())),
        ("dispatches", Arr(run.dispatches.iter().map(dispatch_json).collect())),
    ])
}

fn node_text(value: &Json) -> Option<Node> {
    let id = stored_text(value, "id")?;
    let kind = Kind::parse(&get(value, "kind").text().unwrap_or(""))?;
    let label = stored_text(value, "label")?;
    Some(Node { id, kind, label })
}

fn edge_text(value: &Json) -> Option<Edge> {
    Some(Edge { from: stored_text(value, "from")?, to: stored_text(value, "to")?, when: stored_text(value, "when") })
}

fn graph_text(value: &Json) -> Result<Graph> {
    let nodes = get(value, "nodes").array().map_err(|_| "Stored workflow nodes are not an array".to_string())?.iter().map(node_text).collect::<Option<Vec<_>>>().ok_or_else(|| "Stored workflow node is not readable".to_string())?;
    let edges = get(value, "edges").array().map_err(|_| "Stored workflow edges are not an array".to_string())?.iter().map(edge_text).collect::<Option<Vec<_>>>().ok_or_else(|| "Stored workflow edge is not readable".to_string())?;
    let name = get(value, "name").text().unwrap_or("");
    let start = get(value, "start").text().unwrap_or("");
    Graph::try_new(name, start, nodes, edges)
}

fn decision_text(value: &Json) -> Option<Decision> {
    Decision::parse(get(value, "decision").text().unwrap_or(""))
}

fn dispatch_text(value: &Json) -> Option<Dispatch> {
    Some(Dispatch {
        kind: Kind::parse(get(value, "kind").text().unwrap_or(""))?,
        name: stored_text(value, "name")?,
        node: stored_text(value, "node")?,
    })
}

fn dispatch_field(value: &Json) -> Option<Option<Dispatch>> {
    if value == &Null {
        Some(None)
    } else {
        Some(Some(dispatch_text(value)?))
    }
}

fn step_text(value: &Json) -> Option<StepRecord> {
    Some(StepRecord {
        node: stored_text(value, "node")?,
        kind: Kind::parse(get(value, "kind").text().unwrap_or(""))?,
        next: stored_text(value, "next"),
        dispatch: dispatch_field(get(value, "dispatch"))?,
        decision: if get(value, "decision") == &Null { None } else { Some(decision_text(value)?) },
        recorded: get(value, "recorded").text().unwrap_or("").to_string(),
    })
}

fn review_text(value: &Json) -> Option<ReviewMark> {
    Some(ReviewMark { node: stored_text(value, "node")?, decision: decision_text(value)?, note: get(value, "note").text().unwrap_or("").to_string() })
}

fn flag(value: &Json, key: &str) -> Result<bool> {
    match get(value, key) {
        Null => Ok(false),
        Bool(false) => Ok(false),
        Bool(true) => Err("A stored workflow run is marked pending or ask, and this tool does not open a review dialog".into()),
        _ => Err("A stored workflow flag is not readable".into()),
    }
}

fn run_text(value: &Json) -> Result<Run> {
    let pending = flag(value, "pending")?;
    let ask = flag(value, "ask")?;
    let id = number(value, "id");
    if id == 0 || id > u32::MAX as usize {
        return Err("Stored workflow run id is not readable".into());
    }
    let status = match get(value, "status").text().unwrap_or("") {
        "running" => Status::Running,
        "finished" => Status::Finished,
        _ => return Err("Stored workflow run status is not readable".into()),
    };
    let steps = get(value, "steps").array().map_err(|_| "Stored workflow steps are not an array".to_string())?.iter().map(step_text).collect::<Option<Vec<_>>>().ok_or_else(|| "Stored workflow step is not readable".to_string())?;
    let reviews = get(value, "reviews").array().map_err(|_| "Stored workflow reviews are not an array".to_string())?.iter().map(review_text).collect::<Option<Vec<_>>>().ok_or_else(|| "Stored workflow review is not readable".to_string())?;
    let dispatches = get(value, "dispatches").array().map_err(|_| "Stored workflow dispatches are not an array".to_string())?.iter().map(dispatch_text).collect::<Option<Vec<_>>>().ok_or_else(|| "Stored workflow dispatch is not readable".to_string())?;
    let current = stored_text(value, "current");
    Ok(Run {
        id: id as u32,
        graph: stored_text(value, "graph").ok_or_else(|| "Stored workflow run has no graph".to_string())?,
        current,
        status,
        pending,
        ask,
        recorded: get(value, "recorded").text().unwrap_or("").to_string(),
        steps,
        reviews,
        dispatches,
    })
}

fn load(st: &Json) -> Result<Store> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(Store::default());
    }
    if get(document, "schema").text().unwrap_or("") != SCHEMA {
        return Err("Stored workflow schema is not readable".into());
    }
    let mut store = Store::default();
    for row in get(document, "graphs").array().map_err(|_| "Stored workflow graphs are not an array".to_string())? {
        store.insert(graph_text(row)?)?;
    }
    for row in get(document, "runs").array().map_err(|_| "Stored workflow runs are not an array".to_string())? {
        let run = run_text(row)?;
        if store.graphs.iter().all(|graph| graph.name != run.graph) {
            return Err(format!("Stored workflow run {} names a graph that is not stored", run.id));
        }
        store.runs.push(run);
    }
    Ok(store)
}

fn save(st: &mut Json, store: &Store) -> Result<()> {
    let document = obj(vec![
        ("schema", s(SCHEMA)),
        ("graphs", Arr(store.graphs.iter().map(graph_json).collect())),
        ("runs", Arr(store.runs.iter().map(run_json).collect())),
    ]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The workflow store would pass its {LIMIT_BYTES} byte allowance; the existing graph is unchanged"));
    }
    put(st, KEY, document);
    Ok(())
}

enum Focus {
    None,
    Graph(String),
    Run(u32),
}

fn view(store: &Store, focus: Focus) -> Json {
    let run = match focus {
        Focus::Run(id) => store.runs.iter().find(|item| item.id == id),
        _ => None,
    };
    let mut fields = vec![
        ("graphs", Num(store.graphs.len().to_string())),
        ("runs", Num(store.runs.len().to_string())),
        ("pending", Bool(run.map(|item| item.pending).unwrap_or(false))),
        ("ask", Bool(run.map(|item| item.ask).unwrap_or(false))),
        ("names", Arr(store.graphs.iter().map(|graph| s(&graph.name)).collect())),
    ];
    match focus {
        Focus::Graph(name) => {
            if let Some(graph) = store.graphs.iter().find(|graph| graph.name == name) {
                fields.push(("graph", graph_json(graph)));
            }
        }
        Focus::Run(id) => {
            if let Some(run) = store.runs.iter().find(|item| item.id == id) {
                fields.push(("run", run_json(run)));
                if let Some(dispatch) = run.dispatches.last() {
                    fields.push(("dispatch", dispatch_json(dispatch)));
                }
            }
        }
        Focus::None => {}
    }
    obj(fields)
}

fn apply(st: &Json, store: &mut Store, request: Request) -> Result<Focus> {
    Ok(match request {
        Request::List => Focus::None,
        Request::Get { name } => {
            if store.graphs.iter().all(|graph| graph.name != name) {
                return Err(format!("No workflow graph is named {name}"));
            }
            Focus::Graph(name)
        }
        Request::Show { run } => {
            if store.runs.iter().all(|item| item.id != run) {
                return Err(format!("No workflow run has the id {run}"));
            }
            Focus::Run(run)
        }
        Request::Create { graph } => {
            bind(st, &graph)?;
            let name = graph.name.clone();
            store.insert(graph)?;
            Focus::Graph(name)
        }
        Request::Start { name } => {
            let run = store.start(&name)?;
            Focus::Run(run.id)
        }
        Request::Step { run, recorded, decision, note } => {
            let before = store.clone();
            let stepped = store.step(run, recorded, decision, &note)?;
            if let Some(dispatch) = stepped.dispatches.last() {
                if stepped.steps.last().and_then(|item| item.dispatch.as_ref()).is_some() {
                    let tools = tool_catalog();
                    let agents = agent_catalog(st);
                    if let Err(error) = model::accept_dispatch(dispatch.kind, &dispatch.name, &tools, &agents) {
                        *store = before;
                        return Err(error);
                    }
                }
            }
            Focus::Run(stepped.id)
        }
    })
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    let request = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let mut store = load(st)?;
    let focus = apply(st, &mut store, request)?;
    save(st, &store)?;
    Ok(view(&store, focus).string())
}

/// Client tests call the real permission decision. The twin supplies the same
/// branch for a tool that does not add a review-required path.
#[cfg(test)]
fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let args = match action {
        "list" | "get" | "show" => obj(vec![("action", s(action))]),
        "start" => obj(vec![("action", s("start")), ("name", s("sample"))]),
        "step" => obj(vec![("action", s("step")), ("run", Num("1".into())), ("decision", s("allow"))]),
        _ => obj(vec![("action", s("create")), ("name", s("sample")), ("start", s("planner"))]),
    };
    let state = obj(vec![("permission_mode", s(permission_mode))]);
    let proposal = obj(vec![("tool", s(TOOL)), ("args", args)]);
    super::stands_down(&state, &proposal)
}
