//! Program-graph model: typed nodes and typed edges over program sources.
//!
//! A graph holds nodes (functions, methods, constructors, parameters, locals,
//! constants, calls, call sites, fields, types, interfaces, annotations,
//! resources, statements, blocks, modules and lambdas) and edges
//! (contains, calls, flows_to, reads, writes, declares, annotates,
//! resource_to_code, resolves_to, extends, implements and references).
//!
//! Node ids are deterministic. They depend only on the graph id and on the
//! order in which a frontend creates nodes, so the same input always yields
//! the same ids and the same JSON. Several graphs may live in one process:
//! the registry keeps them apart by graph id and never mixes their nodes.
//!
//! Memory is bounded. The caps below are the documented limits. A build that
//! reaches one of them does not drop data silently: it counts the omission and
//! the serialized graph reports `truncated`, `dropped_nodes` and
//! `dropped_edges` together with the caps that were hit.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::JsonObject;
use std::collections::BTreeSet;
use std::sync::Mutex;

/// Serialization schema version of every program-graph value.
pub const SCHEMA: &str = "1";

/// Maximum nodes retained in one graph.
pub const MAX_NODES: usize = 4096;
/// Maximum edges retained in one graph.
pub const MAX_EDGES: usize = 16384;
/// Maximum serialized size of one graph.
pub const MAX_GRAPH_BYTES: usize = 4 * 1024 * 1024;
/// Maximum rows one query returns.
pub const MAX_QUERY_ROWS: usize = 1000;
/// Maximum match bindings one query explores before it stops.
pub const MAX_MATCHES: usize = 20000;
/// Maximum hops one variable-length path may take.
pub const MAX_VARIABLE_LENGTH: usize = 8;
/// Maximum nodes one slice may report.
pub const MAX_SLICE_NODES: usize = 4096;
/// Maximum bytes read from one class file.
pub const MAX_CLASS_BYTES: usize = 8 * 1024 * 1024;
/// Maximum bytes read from one source file.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes of bytecode analysed per method.
pub const MAX_CODE_BYTES: usize = 256 * 1024;
/// Maximum characters kept from one constant or identifier.
pub const MAX_STRING_LENGTH: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeKind {
    Function,
    Method,
    Constructor,
    Parameter,
    Local,
    Constant,
    Call,
    CallSite,
    Field,
    Type,
    Interface,
    Annotation,
    Resource,
    Statement,
    Block,
    Module,
    Lambda,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeKind::Function => "Function",
            NodeKind::Method => "Method",
            NodeKind::Constructor => "Constructor",
            NodeKind::Parameter => "Parameter",
            NodeKind::Local => "Local",
            NodeKind::Constant => "Constant",
            NodeKind::Call => "Call",
            NodeKind::CallSite => "CallSite",
            NodeKind::Field => "Field",
            NodeKind::Type => "Type",
            NodeKind::Interface => "Interface",
            NodeKind::Annotation => "Annotation",
            NodeKind::Resource => "Resource",
            NodeKind::Statement => "Statement",
            NodeKind::Block => "Block",
            NodeKind::Module => "Module",
            NodeKind::Lambda => "Lambda",
        }
    }

    pub fn parse(text: &str) -> Option<NodeKind> {
        Some(match text {
            "Function" => NodeKind::Function,
            "Method" => NodeKind::Method,
            "Constructor" => NodeKind::Constructor,
            "Parameter" => NodeKind::Parameter,
            "Local" => NodeKind::Local,
            "Constant" => NodeKind::Constant,
            "Call" => NodeKind::Call,
            "CallSite" => NodeKind::CallSite,
            "Field" => NodeKind::Field,
            "Type" => NodeKind::Type,
            "Interface" => NodeKind::Interface,
            "Annotation" => NodeKind::Annotation,
            "Resource" => NodeKind::Resource,
            "Statement" => NodeKind::Statement,
            "Block" => NodeKind::Block,
            "Module" => NodeKind::Module,
            "Lambda" => NodeKind::Lambda,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    Contains,
    Calls,
    FlowsTo,
    Reads,
    Writes,
    Declares,
    Annotates,
    ResourceToCode,
    ResolvesTo,
    Extends,
    Implements,
    References,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EdgeKind::Contains => "contains",
            EdgeKind::Calls => "calls",
            EdgeKind::FlowsTo => "flows_to",
            EdgeKind::Reads => "reads",
            EdgeKind::Writes => "writes",
            EdgeKind::Declares => "declares",
            EdgeKind::Annotates => "annotates",
            EdgeKind::ResourceToCode => "resource_to_code",
            EdgeKind::ResolvesTo => "resolves_to",
            EdgeKind::Extends => "extends",
            EdgeKind::Implements => "implements",
            EdgeKind::References => "references",
        }
    }

    pub fn parse(text: &str) -> Option<EdgeKind> {
        Some(match text {
            "contains" => EdgeKind::Contains,
            "calls" => EdgeKind::Calls,
            "flows_to" => EdgeKind::FlowsTo,
            "reads" => EdgeKind::Reads,
            "writes" => EdgeKind::Writes,
            "declares" => EdgeKind::Declares,
            "annotates" => EdgeKind::Annotates,
            "resource_to_code" => EdgeKind::ResourceToCode,
            "resolves_to" => EdgeKind::ResolvesTo,
            "extends" => EdgeKind::Extends,
            "implements" => EdgeKind::Implements,
            "references" => EdgeKind::References,
            _ => return None,
        })
    }
}

/// Comparison used by property filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

impl Op {
    pub fn as_str(&self) -> &'static str {
        match self {
            Op::Eq => "=",
            Op::Ne => "!=",
            Op::Lt => "<",
            Op::Gt => ">",
            Op::Le => "<=",
            Op::Ge => ">=",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub props: Vec<(String, Json)>,
}

impl Node {
    pub fn prop(&self, key: &str) -> Option<&Json> {
        self.props.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    pub fn prop_text(&self, key: &str) -> String {
        match self.prop(key) {
            Some(value) => value.string(),
            None => String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub props: Vec<(String, Json)>,
}

impl Edge {
    pub fn prop(&self, key: &str) -> Option<&Json> {
        self.props.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Graph {
    pub id: String,
    pub language: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub dropped_nodes: usize,
    pub dropped_edges: usize,
    pub notes: Vec<String>,
}

impl Graph {
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.id == id)
    }

    pub fn index_of(&self, id: &str) -> Option<usize> {
        self.nodes.iter().position(|node| node.id == id)
    }

    pub fn out_edges(&self, id: &str) -> Vec<&Edge> {
        self.edges.iter().filter(|edge| edge.from == id).collect()
    }

    pub fn in_edges(&self, id: &str) -> Vec<&Edge> {
        self.edges.iter().filter(|edge| edge.to == id).collect()
    }

    pub fn truncated(&self) -> bool {
        self.dropped_nodes > 0 || self.dropped_edges > 0
    }

    pub fn caps(&self) -> Json {
        obj(vec![
            ("max_nodes", n(MAX_NODES)),
            ("max_edges", n(MAX_EDGES)),
            ("max_graph_bytes", n(MAX_GRAPH_BYTES)),
            ("max_query_rows", n(MAX_QUERY_ROWS)),
            ("max_matches", n(MAX_MATCHES)),
            ("max_variable_length", n(MAX_VARIABLE_LENGTH)),
            ("max_slice_nodes", n(MAX_SLICE_NODES)),
            ("max_class_bytes", n(MAX_CLASS_BYTES)),
            ("max_source_bytes", n(MAX_SOURCE_BYTES)),
            ("max_code_bytes", n(MAX_CODE_BYTES)),
        ])
    }

    /// Serialize the graph. The value round-trips through `from_json`.
    pub fn to_json(&self) -> Json {
        let nodes: Vec<Json> = self
            .nodes
            .iter()
            .map(|node| {
                obj(vec![
                    ("id", s(&node.id)),
                    ("kind", s(node.kind.as_str())),
                    ("label", s(&node.label)),
                    ("properties", Obj(JsonObject::from_iter(node.props.clone()))),
                ])
            })
            .collect();
        let edges: Vec<Json> = self
            .edges
            .iter()
            .map(|edge| {
                obj(vec![
                    ("from", s(&edge.from)),
                    ("to", s(&edge.to)),
                    ("kind", s(edge.kind.as_str())),
                    ("properties", Obj(JsonObject::from_iter(edge.props.clone()))),
                ])
            })
            .collect();
        obj(vec![
            ("schema", s(SCHEMA)),
            ("kind", s("program_graph")),
            ("graph_id", s(&self.id)),
            ("language", s(&self.language)),
            ("node_count", n(self.nodes.len())),
            ("edge_count", n(self.edges.len())),
            ("truncated", Bool(self.truncated())),
            ("dropped_nodes", n(self.dropped_nodes)),
            ("dropped_edges", n(self.dropped_edges)),
            ("caps", self.caps()),
            ("nodes", Arr(nodes)),
            ("edges", Arr(edges)),
        ])
    }

    /// Read a graph back from the serialized form.
    pub fn from_json(value: &Json) -> Result<Graph> {
        if text(value, "kind") != "program_graph" {
            return Err("Value is not a program graph".into());
        }
        let mut graph = Graph {
            id: text(value, "graph_id").to_string(),
            language: text(value, "language").to_string(),
            dropped_nodes: num(value, "dropped_nodes") as usize,
            dropped_edges: num(value, "dropped_edges") as usize,
            ..Default::default()
        };
        for node in arr(get(value, "nodes")) {
            let kind = NodeKind::parse(text(node, "kind"))
                .ok_or_else(|| format!("Unknown node kind {}", text(node, "kind")))?;
            graph.nodes.push(Node {
                id: text(node, "id").to_string(),
                kind,
                label: text(node, "label").to_string(),
                props: props_of(get(node, "properties")),
            });
        }
        for edge in arr(get(value, "edges")) {
            let kind = EdgeKind::parse(text(edge, "kind"))
                .ok_or_else(|| format!("Unknown edge kind {}", text(edge, "kind")))?;
            graph.edges.push(Edge {
                from: text(edge, "from").to_string(),
                to: text(edge, "to").to_string(),
                kind,
                props: props_of(get(edge, "properties")),
            });
        }
        Ok(graph)
    }
}

/// Read a JSON object into ordered property pairs.
pub fn props_of(value: &Json) -> Vec<(String, Json)> {
    match value {
        Obj(fields) => fields.0.clone(),
        _ => Vec::new(),
    }
}

/// Build a JSON object from ordered property pairs.
pub fn props_json(props: &[(String, Json)]) -> Json {
    Obj(JsonObject::from_iter(props.to_vec()))
}

/// Compare a stored property with a literal under one operator.
pub fn compare(left: &Json, right: &Json, op: Op) -> bool {
    match op {
        Op::Eq => left == right,
        Op::Ne => left != right,
        _ => {
            let Some(a) = number_of(left) else {
                return false;
            };
            let Some(b) = number_of(right) else {
                return false;
            };
            match op {
                Op::Lt => a < b,
                Op::Gt => a > b,
                Op::Le => a <= b,
                Op::Ge => a >= b,
                _ => false,
            }
        }
    }
}

/// Numeric view of a JSON value, when it has one.
pub fn number_of(value: &Json) -> Option<f64> {
    match value {
        Num(text) => text.parse::<f64>().ok(),
        Str(text) => text.parse::<f64>().ok(),
        Bool(flag) => Some(if *flag { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Compare two property values for ordering.
pub fn order_key(value: &Json) -> (u8, String, f64) {
    if let Some(number) = number_of(value) {
        return (0, String::new(), number);
    }
    match value {
        Str(text) => (1, text.clone(), 0.0),
        Bool(flag) => (2, String::new(), if *flag { 1.0 } else { 0.0 }),
        Null => (3, String::new(), 0.0),
        _ => (4, value.string(), 0.0),
    }
}

/// Creates nodes and edges under the documented caps.
pub struct Builder {
    graph: Graph,
    sequence: usize,
    seen: BTreeSet<(String, String, EdgeKind)>,
}

impl Builder {
    pub fn new(id: &str, language: &str) -> Builder {
        Builder {
            graph: Graph {
                id: id.to_string(),
                language: language.to_string(),
                ..Default::default()
            },
            sequence: 0,
            seen: BTreeSet::new(),
        }
    }

    /// Deterministic id of the next node of one kind.
    pub fn next_id(&self, kind: NodeKind) -> String {
        format!("{}:{}:{}", self.graph.id, kind.as_str(), self.sequence)
    }

    /// Add a node. `None` means the node cap was reached and the node was
    /// counted as dropped rather than discarded in silence.
    pub fn node(&mut self, kind: NodeKind, label: &str, props: Vec<(&str, Json)>) -> Option<String> {
        if self.graph.nodes.len() >= MAX_NODES {
            self.graph.dropped_nodes += 1;
            return None;
        }
        let id = self.next_id(kind);
        self.sequence += 1;
        let owned: Vec<(String, Json)> = props
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect();
        self.graph.nodes.push(Node {
            id: id.clone(),
            kind,
            label: label.to_string(),
            props: owned,
        });
        Some(id)
    }

    /// Add an edge. Repeated edges of the same kind between the same pair are
    /// kept once, so a node cannot be justified twice by one relation.
    pub fn edge(&mut self, from: &str, to: &str, kind: EdgeKind, props: Vec<(&str, Json)>) -> bool {
        if self.graph.edges.len() >= MAX_EDGES {
            self.graph.dropped_edges += 1;
            return false;
        }
        let key = (from.to_string(), to.to_string(), kind);
        if !self.seen.insert(key) {
            return false;
        }
        let owned: Vec<(String, Json)> = props
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect();
        self.graph.edges.push(Edge {
            from: from.to_string(),
            to: to.to_string(),
            kind,
            props: owned,
        });
        true
    }

    pub fn note(&mut self, note: &str) {
        if self.graph.notes.len() < 64 {
            self.graph.notes.push(note.to_string());
        }
    }

    pub fn id(&self) -> &str {
        &self.graph.id
    }

    /// The nodes created so far.
    pub fn graph_nodes(&self) -> &[Node] {
        &self.graph.nodes
    }

    /// The edges created so far.
    pub fn graph_edges(&self) -> &[Edge] {
        &self.graph.edges
    }

    /// One node by id.
    pub fn graph_node(&self, id: &str) -> Option<&Node> {
        self.graph.node(id)
    }

    pub fn finish(self) -> Graph {
        self.graph
    }
}

/// Graphs held in this process, keyed by graph id.
static REGISTRY: Mutex<Vec<Graph>> = Mutex::new(Vec::new());

/// Keep a graph for later queries and slices in the same process.
pub fn store(graph: Graph) {
    let mut guard = match REGISTRY.lock() {
        Ok(lock) => lock,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.retain(|held| held.id != graph.id);
    guard.push(graph);
}

/// Read a stored graph by id.
pub fn stored(id: &str) -> Option<Graph> {
    let guard = match REGISTRY.lock() {
        Ok(lock) => lock,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.iter().find(|held| held.id == id).cloned()
}

/// Ids of every graph held in this process.
pub fn stored_ids() -> Vec<String> {
    let guard = match REGISTRY.lock() {
        Ok(lock) => lock,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.iter().map(|held| held.id.clone()).collect()
}

/// The graph a query or slice names, either inline or from the registry.
pub fn graph_for(args: &Json) -> Result<Graph> {
    if get(args, "graph") != &Null {
        return Graph::from_json(get(args, "graph"));
    }
    let id = text(args, "graph_id");
    if id.is_empty() {
        return Err("No graph selected. Pass graph_id for a stored graph or graph for an inline graph".into());
    }
    stored(id).ok_or_else(|| format!("No stored graph named {id}"))
}

/// Tool names and descriptions.
pub const TOOLS: &[(&str, &str)] = &[
    ("program_graph_build", "Build a typed program graph from a JVM .class file or a JavaScript source file. Emits functions, methods, parameters, locals, constants, call sites, calls, fields, types, interfaces, annotations, resources, statements and blocks, with containment, call, dataflow, read, write, declaration, annotation, resource and resolution edges. Reports the caps it reached instead of dropping data silently."),
    ("program_graph_query", "Run a pattern query over a program graph: node and edge patterns with labelled variables, property equality and inequality filters, variable-length paths, projections, aggregation counts, ordering, limit and offset. A malformed query is rejected with the reason."),
    ("program_graph_slice", "Compute a backward slice from a sink node over dataflow edges and report every node in the slice together with the edge that justifies its inclusion."),
];

fn properties_schema() -> Json {
    obj(vec![
            ("path", obj(vec![("type", s("string")), ("description", s("Path of the .class file or .js source file"))])),
            ("text", obj(vec![("type", s("string")), ("description", s("Inline JavaScript source text; an alternative to path"))])),
            ("class_hex", obj(vec![("type", s("string")), ("description", s("Hex-encoded .class bytes; an alternative to path"))])),
            ("language", obj(vec![("type", s("string")), ("description", s("java or javascript; read from the path or the file magic when omitted"))])),
            ("graph_id", obj(vec![("type", s("string")), ("description", s("Stable graph identifier; derived from the source when omitted"))])),
            ("store", obj(vec![("type", s("boolean")), ("description", s("Keep the graph in this process so later calls can name it"))])),
            ("format", obj(vec![("type", s("string")), ("description", s("full returns every node and edge; summary returns counts and caps only"))])),
            ("query", obj(vec![("type", s("string")), ("description", s("Pattern query text"))])),
            ("graph", obj(vec![("type", s("object")), ("description", s("Inline program graph; an alternative to graph_id"))])),
            ("sink", obj(vec![("type", s("string")), ("description", s("Node id the slice starts from"))])),
            ("edge_kinds", obj(vec![("type", s("array")), ("items", obj(vec![("type", s("string"))])), ("description", s("Edge kinds the slice walks backwards; defaults to flows_to and writes"))])),
            ("max_depth", obj(vec![("type", s("integer")), ("description", s("Maximum slice depth"))])),
    ])
}

/// One input schema per tool.
pub fn input_schema(name: &str) -> Result<Json> {
    match name {
        "program_graph_build" => Ok(obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", properties_schema()),
            ("required", Arr(vec![])),
            ("anyOf", Arr(vec![
                obj(vec![("required", Arr(vec![s("path")]))]),
                obj(vec![("required", Arr(vec![s("text")]))]),
                obj(vec![("required", Arr(vec![s("class_hex")]))]),
            ])),
        ])),
        "program_graph_query" => Ok(obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", properties_schema()),
            ("required", Arr(vec![s("query")])),
        ])),
        "program_graph_slice" => Ok(obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", properties_schema()),
            ("required", Arr(vec![s("sink")])),
        ])),
        _ => Err(format!("Unknown program graph operation {name}")),
    }
}

/// Tool definitions in the shape the tool registry expects.
pub fn definitions() -> Vec<Json> {
    TOOLS
        .iter()
        .map(|(name, description)| {
            obj(vec![
                ("name", s(name)),
                ("description", s(description)),
                (
                    "inputSchema",
                    input_schema(name).unwrap_or_else(|_| obj(vec![("type", s("object"))])),
                ),
            ])
        })
        .collect()
}

/// Build a graph from a class file or a source file.
fn build(args: &Json) -> Result<Json> {
    let path = text(args, "path");
    let inline = text(args, "text");
    let hex_bytes = text(args, "class_hex");
    if path.is_empty() && inline.is_empty() && hex_bytes.is_empty() {
        return Err("A program graph needs a source. Pass path, text or class_hex".into());
    }
    let (name, bytes, source_text) = if !hex_bytes.is_empty() {
        let bytes = unhex(hex_bytes)?;
        ("inline.class".to_string(), bytes, String::new())
    } else if !path.is_empty() {
        let bytes = read(path)?;
        (path.to_string(), bytes, String::new())
    } else {
        (String::from("inline.js"), Vec::new(), inline.to_string())
    };
    if bytes.len() > MAX_CLASS_BYTES && source_text.is_empty() {
        return Err(format!("Class file exceeds the {MAX_CLASS_BYTES} byte cap"));
    }
    if source_text.len() > MAX_SOURCE_BYTES {
        return Err(format!("Source text exceeds the {MAX_SOURCE_BYTES} byte cap"));
    }
    let language = detect_language(args, &name, &bytes, &source_text)?;
    let graph = match language.as_str() {
        "java" => super::program_graph_java::build(&bytes, &name, args)?,
        "javascript" => {
            let text = if source_text.is_empty() {
                String::from_utf8_lossy(&bytes).into_owned()
            } else {
                source_text.clone()
            };
            super::program_graph_js::build(&text, &name, args)?
        }
        other => return Err(format!("Unsupported program graph language {other}")),
    };
    let keep = !matches!(get(args, "store"), Bool(false));
    if keep {
        store(graph.clone());
    }
    let summary = obj(vec![
        ("schema", s(SCHEMA)),
        ("kind", s("program_graph_summary")),
        ("graph_id", s(&graph.id)),
        ("language", s(&graph.language)),
        ("node_count", n(graph.nodes.len())),
        ("edge_count", n(graph.edges.len())),
        ("truncated", Bool(graph.truncated())),
        ("dropped_nodes", n(graph.dropped_nodes)),
        ("dropped_edges", n(graph.dropped_edges)),
        ("caps", graph.caps()),
        ("stored", Bool(keep)),
    ]);
    if text(args, "format") == "summary" {
        return Ok(summary);
    }
    let mut value = graph.to_json();
    if let Obj(fields) = &mut value {
        fields.insert("stored".to_string(), Bool(keep));
    }
    Ok(value)
}

/// Decide which frontend reads the input.
fn detect_language(args: &Json, name: &str, bytes: &[u8], source_text: &str) -> Result<String> {
    let asked = text(args, "language").to_ascii_lowercase();
    match asked.as_str() {
        "java" | "class" | "jvm" => return Ok("java".into()),
        "javascript" | "js" | "ecmascript" => return Ok("javascript".into()),
        "" => {}
        other => return Err(format!("Unsupported program graph language {other}")),
    }
    if bytes.len() >= 4 && bytes[0] == 0xCA && bytes[1] == 0xFE && bytes[2] == 0xBA && bytes[3] == 0xBE {
        return Ok("java".into());
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".class") {
        return Ok("java".into());
    }
    if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
        return Ok("javascript".into());
    }
    if source_text.is_empty() {
        return Err("Could not read the program graph language from the path or the file magic".into());
    }
    Ok("javascript".into())
}

/// Tool entry point.
pub fn run(name: &str, args: &Json) -> Result<Json> {
    match name {
        "program_graph_build" => build(args),
        "program_graph_query" => super::program_graph_query::run(args),
        "program_graph_slice" => super::program_graph_slice::run(args),
        _ => Err("Unknown program graph operation".into()),
    }
}
