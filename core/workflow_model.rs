//! Stored workflow graph. The runner steps agent, tool, condition, and review
//! nodes. An agent or tool node records a dispatch for a name the caller
//! already knows how to run. A review node appends a decision. It does not
//! set pending or ask, and it does not open a dialog.
//!
//! The assessment journal is a different object. Its nodes are attack-surface
//! and explore records. This store does not reuse them.

pub const MAX_NODES: usize = 32;
pub const MAX_EDGES: usize = 64;
pub const MAX_NAME: usize = 64;
pub const MAX_LABEL: usize = 128;
pub const MAX_WHEN: usize = 64;
pub const MAX_NOTE: usize = 256;
pub const MAX_GRAPHS: usize = 8;
pub const MAX_RUNS: usize = 8;
pub const MAX_STEPS: usize = 32;

pub fn plain(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}

pub fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && plain(value, max)
}

pub fn ident(value: &str, max: usize) -> bool {
    let bytes = value.as_bytes();
    (1..=max).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// List, get, and show only read. Create, start, and step write the store.
pub fn read_only_action(action: &str) -> bool {
    matches!(action, "list" | "get" | "show")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Agent,
    Tool,
    Condition,
    Review,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Tool => "tool",
            Self::Condition => "condition",
            Self::Review => "review",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "agent" => Some(Self::Agent),
            "tool" => Some(Self::Tool),
            "condition" => Some(Self::Condition),
            "review" => Some(Self::Review),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Note,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Note => "note",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "note" => Some(Self::Note),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Running,
    Finished,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Finished => "finished",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub kind: Kind,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub when: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Graph {
    pub name: String,
    pub start: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

impl Graph {
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.id == id)
    }

    pub fn try_new(name: &str, start: &str, nodes: Vec<Node>, edges: Vec<Edge>) -> Result<Self, String> {
        if !ident(name, MAX_NAME) {
            return Err(format!("Workflow name must be 1–{MAX_NAME} lowercase letters, digits, or underscores"));
        }
        if !ident(start, MAX_NAME) {
            return Err("Workflow start must name a node".into());
        }
        if nodes.is_empty() || nodes.len() > MAX_NODES {
            return Err(format!("A workflow graph holds 1–{MAX_NODES} nodes"));
        }
        if edges.len() > MAX_EDGES {
            return Err(format!("A workflow graph holds at most {MAX_EDGES} edges"));
        }
        let mut seen = Vec::new();
        for node in &nodes {
            if !ident(&node.id, MAX_NAME) {
                return Err(format!("Workflow node ids must be 1–{MAX_NAME} lowercase letters, digits, or underscores"));
            }
            if seen.contains(&node.id.as_str()) {
                return Err(format!("Workflow node {} is already in the graph", node.id));
            }
            seen.push(node.id.as_str());
            if !bounded(&node.label, MAX_LABEL) {
                return Err(format!("Workflow node {} needs a label of 1–{MAX_LABEL} bytes and no control characters", node.id));
            }
        }
        let graph = Graph { name: name.to_string(), start: start.to_string(), nodes, edges };
        if graph.node(&graph.start).is_none() {
            return Err(format!("Workflow start {} is not a node in the graph", graph.start));
        }
        for edge in &graph.edges {
            if graph.node(&edge.from).is_none() {
                return Err(format!("Workflow edge names {}, and that node is not in the graph", edge.from));
            }
            if graph.node(&edge.to).is_none() {
                return Err(format!("Workflow edge names {}, and that node is not in the graph", edge.to));
            }
        }
        for node in &graph.nodes {
            let outgoing: Vec<&Edge> = graph.edges.iter().filter(|edge| edge.from == node.id).collect();
            match node.kind {
                Kind::Condition => {
                    if outgoing.is_empty() {
                        return Err(format!("Condition node {} needs an edge for each recorded value", node.id));
                    }
                    let mut whens = Vec::new();
                    for edge in outgoing {
                        let when = edge.when.as_deref().ok_or_else(|| {
                            format!("Condition edge from {} needs the recorded value that selects it", node.id)
                        })?;
                        if !bounded(when, MAX_WHEN) {
                            return Err(format!(
                                "Condition edge from {} needs a recorded value of 1–{MAX_WHEN} bytes and no control characters",
                                node.id
                            ));
                        }
                        if whens.contains(&when) {
                            return Err(format!("Two edges from {} record {when}", node.id));
                        }
                        whens.push(when);
                    }
                }
                Kind::Agent | Kind::Tool | Kind::Review => {
                    if outgoing.len() > 1 {
                        return Err(format!("Node {} has more than one outgoing edge", node.id));
                    }
                    if outgoing.iter().any(|edge| edge.when.is_some()) {
                        return Err(format!("Only a condition edge from {} records a when value", node.id));
                    }
                }
            }
        }
        Ok(graph)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dispatch {
    pub kind: Kind,
    pub name: String,
    pub node: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewMark {
    pub node: String,
    pub decision: Decision,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepRecord {
    pub node: String,
    pub kind: Kind,
    pub next: Option<String>,
    pub dispatch: Option<Dispatch>,
    pub decision: Option<Decision>,
    pub recorded: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub id: u32,
    pub graph: String,
    pub current: Option<String>,
    pub status: Status,
    pub pending: bool,
    pub ask: bool,
    pub recorded: String,
    pub steps: Vec<StepRecord>,
    pub reviews: Vec<ReviewMark>,
    pub dispatches: Vec<Dispatch>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    pub graphs: Vec<Graph>,
    pub runs: Vec<Run>,
}

impl Store {
    pub fn insert(&mut self, graph: Graph) -> Result<(), String> {
        if self.graphs.len() >= MAX_GRAPHS {
            return Err(format!("The workflow store holds its maximum of {MAX_GRAPHS} graphs"));
        }
        if self.graphs.iter().any(|kept| kept.name == graph.name) {
            return Err(format!("Workflow {} is already stored", graph.name));
        }
        self.graphs.push(graph);
        Ok(())
    }

    pub fn start(&mut self, name: &str) -> Result<Run, String> {
        if self.graphs.iter().all(|graph| graph.name != name) {
            return Err(format!("No workflow graph is named {name}"));
        }
        if self.runs.len() >= MAX_RUNS {
            return Err(format!("The workflow store holds its maximum of {MAX_RUNS} runs"));
        }
        let graph = self.graphs.iter().find(|graph| graph.name == name).unwrap();
        let id = self.runs.iter().map(|run| run.id).max().unwrap_or(0).saturating_add(1);
        let run = Run {
            id,
            graph: graph.name.clone(),
            current: Some(graph.start.clone()),
            status: Status::Running,
            pending: false,
            ask: false,
            recorded: String::new(),
            steps: Vec::new(),
            reviews: Vec::new(),
            dispatches: Vec::new(),
        };
        self.runs.push(run.clone());
        Ok(run)
    }

    pub fn step(&mut self, id: u32, recorded: Option<String>, decision: Option<Decision>, note: &str) -> Result<Run, String> {
        if !note.is_empty() && !plain(note, MAX_NOTE) {
            return Err(format!("Workflow note must contain at most {MAX_NOTE} bytes and no control characters"));
        }
        if let Some(value) = &recorded {
            if !bounded(value, MAX_WHEN) {
                return Err(format!("Workflow recorded must contain 1–{MAX_WHEN} bytes and no control characters"));
            }
        }
        let index = self.runs.iter().position(|run| run.id == id).ok_or_else(|| format!("No workflow run has the id {id}"))?;
        if self.runs[index].pending || self.runs[index].ask {
            return Err("A workflow run does not wait on a review dialog".into());
        }
        let current = self.runs[index].clone();
        let graph = self
            .graphs
            .iter()
            .find(|graph| graph.name == current.graph)
            .cloned()
            .ok_or_else(|| format!("Workflow run {id} names a graph that is not stored"))?;
        let next = advance(&graph, &current, recorded, decision, note)?;
        self.runs[index] = next.clone();
        Ok(next)
    }
}

pub fn route(graph: &Graph, node: &str, recorded: &str) -> Result<String, String> {
    let found = graph.node(node).ok_or_else(|| format!("No workflow node has the id {node}"))?;
    if found.kind != Kind::Condition {
        return Err(format!("Workflow node {node} is not a condition"));
    }
    let hits: Vec<&Edge> = graph.edges.iter().filter(|edge| edge.from == node && edge.when.as_deref() == Some(recorded)).collect();
    match hits.as_slice() {
        [one] => Ok(one.to.clone()),
        [] => Err(format!("No edge from {node} records {recorded}")),
        _ => Err(format!("More than one edge from {node} records {recorded}")),
    }
}

/// A tool label must be one the caller already dispatches. An agent label
/// must be one the caller already saved. Condition and review labels are
/// names on the graph, not a second catalog.
pub fn accept_dispatch(kind: Kind, label: &str, tools: &[String], agents: &[String]) -> Result<(), String> {
    match kind {
        Kind::Tool => {
            if tools.iter().any(|name| name == label) {
                Ok(())
            } else {
                Err(format!("Workflow tool node names {label}, and that tool is not dispatched"))
            }
        }
        Kind::Agent => {
            if agents.iter().any(|name| name == label) {
                Ok(())
            } else {
                Err(format!("Workflow agent node names {label}, and that agent is not saved"))
            }
        }
        Kind::Condition | Kind::Review => Ok(()),
    }
}

fn sole_successor(graph: &Graph, id: &str) -> Result<Option<String>, String> {
    let outgoing: Vec<&Edge> = graph.edges.iter().filter(|edge| edge.from == id).collect();
    match outgoing.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.to.clone())),
        _ => Err(format!("Node {id} has more than one outgoing edge")),
    }
}

fn advance(graph: &Graph, run: &Run, recorded: Option<String>, decision: Option<Decision>, note: &str) -> Result<Run, String> {
    if run.status != Status::Running {
        return Err("This workflow run has already finished".into());
    }
    if run.steps.len() >= MAX_STEPS {
        return Err(format!("This workflow run reached its {MAX_STEPS} step limit"));
    }
    let node_id = run.current.clone().ok_or_else(|| "This workflow run has no current node".to_string())?;
    let node = graph.node(&node_id).ok_or_else(|| format!("Workflow run is on {node_id}, and that node is not in the graph"))?.clone();
    match node.kind {
        Kind::Condition => {
            if decision.is_some() {
                return Err("A condition routes from the recorded value".into());
            }
            let value = recorded.ok_or_else(|| "A condition needs the recorded value that selects the next node".to_string())?;
            let next = route(graph, &node.id, &value)?;
            let mut out = run.clone();
            out.steps.push(StepRecord {
                node: node.id,
                kind: Kind::Condition,
                next: Some(next.clone()),
                dispatch: None,
                decision: None,
                recorded: value.clone(),
            });
            out.current = Some(next);
            out.recorded = value;
            out.pending = false;
            out.ask = false;
            out.status = Status::Running;
            Ok(out)
        }
        Kind::Review => {
            if recorded.is_some() {
                return Err("A review node records a decision".into());
            }
            let decision = decision.ok_or_else(|| "A review node records a decision".to_string())?;
            let next = sole_successor(graph, &node.id)?;
            let mut out = run.clone();
            out.reviews.push(ReviewMark { node: node.id.clone(), decision, note: note.to_string() });
            out.steps.push(StepRecord {
                node: node.id,
                kind: Kind::Review,
                next: next.clone(),
                dispatch: None,
                decision: Some(decision),
                recorded: decision.as_str().to_string(),
            });
            out.recorded = decision.as_str().to_string();
            out.current = next;
            out.pending = false;
            out.ask = false;
            out.status = if out.current.is_none() { Status::Finished } else { Status::Running };
            Ok(out)
        }
        Kind::Agent | Kind::Tool => {
            if decision.is_some() {
                return Err("An agent or tool node records a dispatch".into());
            }
            let next = sole_successor(graph, &node.id)?;
            let dispatch = Dispatch { kind: node.kind, name: node.label.clone(), node: node.id.clone() };
            let recorded_text = recorded.clone().unwrap_or_default();
            let mut out = run.clone();
            out.dispatches.push(dispatch.clone());
            out.steps.push(StepRecord {
                node: node.id,
                kind: node.kind,
                next: next.clone(),
                dispatch: Some(dispatch),
                decision: None,
                recorded: recorded_text.clone(),
            });
            if recorded.is_some() {
                out.recorded = recorded_text;
            }
            out.current = next;
            out.pending = false;
            out.ask = false;
            out.status = if out.current.is_none() { Status::Finished } else { Status::Running };
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, kind: Kind, label: &str) -> Node {
        Node { id: id.into(), kind, label: label.into() }
    }

    fn edge(from: &str, to: &str, when: Option<&str>) -> Edge {
        Edge { from: from.into(), to: to.into(), when: when.map(str::to_string) }
    }

    #[test]
    fn create_a_graph_with_agent_tool_and_condition_nodes() {
        let graph = Graph::try_new(
            "sample",
            "planner",
            vec![
                node("planner", Kind::Agent, "General"),
                node("reader", Kind::Tool, "read"),
                node("gate", Kind::Condition, "gate"),
            ],
            vec![
                edge("planner", "gate", None),
                edge("gate", "reader", Some("keep")),
                edge("gate", "planner", Some("again")),
            ],
        )
        .unwrap();
        assert!(graph.nodes.iter().any(|item| item.kind == Kind::Agent && item.label == "General"));
        assert!(graph.nodes.iter().any(|item| item.kind == Kind::Tool && item.label == "read"));
        assert!(graph.nodes.iter().any(|item| item.kind == Kind::Condition));
        assert_eq!(graph.start, "planner");
        assert_eq!(graph.edges.len(), 3);
        let mut store = Store::default();
        store.insert(graph).unwrap();
        assert_eq!(store.graphs.len(), 1);
        assert!(store.insert(store.graphs[0].clone()).is_err());
    }

    #[test]
    fn a_condition_routes_to_the_recorded_next_node() {
        let graph = Graph::try_new(
            "route",
            "gate",
            vec![
                node("gate", Kind::Condition, "gate"),
                node("reader", Kind::Tool, "read"),
                node("stop", Kind::Review, "stop"),
            ],
            vec![edge("gate", "reader", Some("keep")), edge("gate", "stop", Some("drop"))],
        )
        .unwrap();
        assert_eq!(route(&graph, "gate", "keep").unwrap(), "reader");
        assert_eq!(route(&graph, "gate", "drop").unwrap(), "stop");
        assert!(route(&graph, "gate", "other").is_err());
        let mut store = Store::default();
        store.insert(graph).unwrap();
        let run = store.start("route").unwrap();
        assert_eq!(run.current.as_deref(), Some("gate"));
        assert!(!run.pending);
        assert!(!run.ask);
        let id = run.id;
        let before = store.runs[0].clone();
        assert!(store.step(id, Some("other".into()), None, "").is_err());
        assert_eq!(store.runs[0], before);
        let run = store.step(id, Some("keep".into()), None, "").unwrap();
        assert_eq!(run.current.as_deref(), Some("reader"));
        assert_eq!(run.recorded, "keep");
        assert_eq!(run.status, Status::Running);
        let run = store.step(id, None, None, "").unwrap();
        assert_eq!(run.status, Status::Finished);
        assert_eq!(run.dispatches.last().map(|item| item.kind), Some(Kind::Tool));
        assert_eq!(run.dispatches.last().map(|item| item.name.as_str()), Some("read"));
        assert!(run.current.is_none());
    }

    #[test]
    fn a_review_label_node_records_a_decision_and_does_not_set_pending_or_ask() {
        let graph = Graph::try_new(
            "mark",
            "mark",
            vec![node("mark", Kind::Review, "owner_note"), node("reader", Kind::Tool, "read")],
            vec![edge("mark", "reader", None)],
        )
        .unwrap();
        let mut store = Store::default();
        store.insert(graph).unwrap();
        let run = store.start("mark").unwrap();
        let run = store.step(run.id, None, Some(Decision::Allow), "kept").unwrap();
        assert_eq!(run.reviews.len(), 1);
        assert_eq!(run.reviews[0].node, "mark");
        assert_eq!(run.reviews[0].decision, Decision::Allow);
        assert_eq!(run.reviews[0].note, "kept");
        assert!(!run.pending);
        assert!(!run.ask);
        assert_eq!(run.status.as_str(), "running");
        assert_ne!(run.status.as_str(), "pending");
        assert_ne!(run.status.as_str(), "ask");
        assert_eq!(run.current.as_deref(), Some("reader"));
        assert_eq!(run.recorded, "allow");
        assert!(store.step(run.id, None, None, "").unwrap().dispatches.last().is_some());
    }

    #[test]
    fn an_invalid_edge_is_refused_with_err() {
        let missing_to = Graph::try_new(
            "bad",
            "gate",
            vec![node("gate", Kind::Condition, "gate")],
            vec![edge("gate", "missing", Some("keep"))],
        );
        let err = missing_to.expect_err("an edge to a missing node is refused");
        assert!(err.contains("missing"), "{err}");
        assert!(!err.to_lowercase().contains("pending"), "{err}");
        assert!(!err.contains("ask"), "{err}");
        let missing_from = Graph::try_new(
            "bad",
            "gate",
            vec![node("gate", Kind::Condition, "gate"), node("reader", Kind::Tool, "read")],
            vec![edge("other", "reader", Some("keep"))],
        );
        let err = missing_from.expect_err("an edge from a missing node is refused");
        assert!(err.contains("other"), "{err}");
        let bare = Graph::try_new(
            "bad",
            "gate",
            vec![node("gate", Kind::Condition, "gate"), node("reader", Kind::Tool, "read")],
            vec![edge("gate", "reader", None)],
        );
        assert!(bare.is_err());
        assert!(Store::default().graphs.is_empty());
    }

    /// The parent supplies the permission decision. Inside the product that
    /// function is permissions::stands_down. This tool never creates a pending
    /// review. A mutating create or step stands down under YOLO.
    #[test]
    fn yolo_stands_down_for_a_mutating_workflow_call() {
        assert!(!read_only_action("create"));
        assert!(!read_only_action("start"));
        assert!(!read_only_action("step"));
        assert!(read_only_action("list"));
        assert!(read_only_action("get"));
        assert!(read_only_action("show"));
        assert!(super::super::yolo_probe("yolo", "create"));
        assert!(super::super::yolo_probe("yolo", "step"));
        assert!(super::super::yolo_probe("yolo", "start"));
        assert!(super::super::yolo_probe("yolo", "list"));
        assert!(!super::super::yolo_probe("limited", "create"));
        assert!(!super::super::yolo_probe("limited", "step"));
        assert!(super::super::yolo_probe("limited", "list"));
        assert!(!super::super::yolo_probe("review", "create"));
        assert!(!super::super::yolo_probe("review", "step"));
        assert!(!super::super::yolo_probe("review", "list"));
        let graph = Graph::try_new(
            "sample",
            "planner",
            vec![node("planner", Kind::Agent, "General"), node("mark", Kind::Review, "owner_note")],
            vec![edge("planner", "mark", None)],
        )
        .unwrap();
        let mut store = Store::default();
        store.insert(graph).unwrap();
        let run = store.start("sample").unwrap();
        assert!(!run.pending);
        assert!(!run.ask);
        let run = store.step(run.id, Some("done".into()), None, "").unwrap();
        assert_eq!(run.dispatches.len(), 1);
        assert!(!run.pending);
        assert!(!run.ask);
        let run = store.step(run.id, None, Some(Decision::Deny), "").unwrap();
        assert_eq!(run.reviews[0].decision, Decision::Deny);
        assert!(!run.pending);
        assert!(!run.ask);
        assert_eq!(run.status, Status::Finished);
    }
}
