//! The unified program-graph model: nodes, typed edges, adjacency indexes,
//! and the builder that assigns deterministic ids.
//!
//! Node ids are 1-based dense integers assigned in sorted-path, source
//! order, so the same tree always produces the same graph. Every node
//! carries its file, a source span, bounded signature text, and a detail
//! map. Every edge carries a kind and a detail map. Resolution states are
//! explicit: an edge that could not be resolved stays visible with its
//! reason instead of disappearing.
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeKind {
    File,
    Module,
    Function,
    Method,
    Type,
    Field,
    Const,
    Macro,
    Attribute,
    CallSite,
    Import,
    TypeRef,
}

impl NodeKind {
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::File => "file",
            NodeKind::Module => "module",
            NodeKind::Function => "function",
            NodeKind::Method => "method",
            NodeKind::Type => "type",
            NodeKind::Field => "field",
            NodeKind::Const => "const",
            NodeKind::Macro => "macro",
            NodeKind::Attribute => "attribute",
            NodeKind::CallSite => "callsite",
            NodeKind::Import => "import",
            NodeKind::TypeRef => "typeref",
        }
    }

    pub fn from_label(label: &str) -> Option<NodeKind> {
        Some(match label {
            "file" => NodeKind::File,
            "module" => NodeKind::Module,
            "function" => NodeKind::Function,
            "method" => NodeKind::Method,
            "type" => NodeKind::Type,
            "field" => NodeKind::Field,
            "const" => NodeKind::Const,
            "macro" => NodeKind::Macro,
            "attribute" => NodeKind::Attribute,
            "callsite" => NodeKind::CallSite,
            "import" => NodeKind::Import,
            "typeref" => NodeKind::TypeRef,
            _ => return None,
        })
    }

    /// Definition kinds are the nodes a search or a call target can name.
    pub fn is_definition(self) -> bool {
        matches!(
            self,
            NodeKind::Module | NodeKind::Function | NodeKind::Method | NodeKind::Type | NodeKind::Field | NodeKind::Const | NodeKind::Macro
        )
    }

    pub fn all() -> [NodeKind; 12] {
        [
            NodeKind::File,
            NodeKind::Module,
            NodeKind::Function,
            NodeKind::Method,
            NodeKind::Type,
            NodeKind::Field,
            NodeKind::Const,
            NodeKind::Macro,
            NodeKind::Attribute,
            NodeKind::CallSite,
            NodeKind::Import,
            NodeKind::TypeRef,
        ]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EdgeKind {
    Contains,
    Calls,
    Imports,
    References,
    Implements,
    Annotates,
}

impl EdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            EdgeKind::Contains => "contains",
            EdgeKind::Calls => "calls",
            EdgeKind::Imports => "imports",
            EdgeKind::References => "references",
            EdgeKind::Implements => "implements",
            EdgeKind::Annotates => "annotates",
        }
    }

    pub fn from_label(label: &str) -> Option<EdgeKind> {
        Some(match label {
            "contains" => EdgeKind::Contains,
            "calls" => EdgeKind::Calls,
            "imports" => EdgeKind::Imports,
            "references" => EdgeKind::References,
            "implements" => EdgeKind::Implements,
            "annotates" => EdgeKind::Annotates,
            _ => return None,
        })
    }

    pub fn all() -> [EdgeKind; 6] {
        [
            EdgeKind::Contains,
            EdgeKind::Calls,
            EdgeKind::Imports,
            EdgeKind::References,
            EdgeKind::Implements,
            EdgeKind::Annotates,
        ]
    }
}

pub struct GraphNode {
    pub id: u32,
    pub kind: NodeKind,
    pub name: String,
    /// Index into ProgramGraph::files; None for tree-level nodes.
    pub file: Option<u32>,
    pub start_line: u32,
    pub end_line: u32,
    pub start_byte: u64,
    pub end_byte: u64,
    pub signature: String,
    pub detail: BTreeMap<String, String>,
}

pub struct GraphEdge {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
    pub detail: BTreeMap<String, String>,
}

pub struct SourceFile {
    pub path: String,
    pub language: String,
    pub bytes: u64,
    pub sha256: String,
}

pub struct Skipped {
    pub path: String,
    pub reason: String,
}

pub struct ProgramGraph {
    pub root: String,
    pub root_digest: String,
    pub files: Vec<SourceFile>,
    /// File source text parallel to `files`, kept for source excerpts.
    pub texts: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// Node index -> outgoing edge indices.
    pub out: Vec<Vec<u32>>,
    /// Node index -> incoming edge indices.
    pub inn: Vec<Vec<u32>>,
    /// Definition name -> node indices (sorted).
    pub by_name: BTreeMap<String, Vec<u32>>,
    /// (owner type name, member name) -> node indices for methods/fields/consts.
    pub by_owner: BTreeMap<(String, String), Vec<u32>>,
}

impl ProgramGraph {
    pub fn node(&self, id: u32) -> Option<&GraphNode> {
        self.nodes.get(id as usize)
    }

    pub fn node_by_id(&self, id: u64) -> Option<&GraphNode> {
        if id == 0 || id > u64::from(u32::MAX) {
            return None;
        }
        self.nodes.get((id - 1) as usize)
    }

    pub fn edges_of(&self, index: u32, outgoing: bool) -> impl Iterator<Item = &GraphEdge> {
        let list = if outgoing { &self.out } else { &self.inn };
        list.get(index as usize)
            .into_iter()
            .flatten()
            .filter_map(move |edge| self.edges.get(*edge as usize))
    }

    pub fn file_text(&self, index: u32) -> Option<&str> {
        self.texts.get(index as usize).map(String::as_str)
    }

    /// Symbol-level call successors: for node X, every resolved call target
    /// reachable through an X-owned callsite (X contains callsite, callsite
    /// calls target).
    pub fn call_successors(&self, index: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for edge in self.edges_of(index, true) {
            if edge.kind != EdgeKind::Contains {
                continue;
            }
            let Some(callsite) = self.nodes.get(edge.to as usize) else { continue };
            if callsite.kind != NodeKind::CallSite {
                continue;
            }
            let state = callsite.detail.get("resolution").map(String::as_str).unwrap_or("unresolved");
            if state != "resolved" {
                continue;
            }
            for call in self.edges_of(edge.to, true) {
                if call.kind == EdgeKind::Calls {
                    out.push(call.to);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Symbols that resolve a resolved call to node `index`.
    pub fn call_owners(&self, index: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for edge in self.edges_of(index, false) {
            if edge.kind != EdgeKind::Calls {
                continue;
            }
            let Some(callsite) = self.nodes.get(edge.from as usize) else { continue };
            if callsite.kind != NodeKind::CallSite {
                continue;
            }
            for owner in self.edges_of(edge.from, false) {
                if owner.kind == EdgeKind::Contains {
                    out.push(owner.from);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// The builder appends nodes and edges during extraction and finishes the
/// graph with deterministic adjacency indexes and name maps.
pub struct Builder {
    pub files: Vec<SourceFile>,
    pub texts: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl Builder {
    pub fn new() -> Builder {
        Builder { files: Vec::new(), texts: Vec::new(), skipped: Vec::new(), nodes: Vec::new(), edges: Vec::new() }
    }

    pub fn add_file(&mut self, path: String, language: String, bytes: u64, sha: String, text: String) -> u32 {
        let index = self.files.len() as u32;
        let end_line = text.lines().count().max(1) as u32;
        let end_byte = text.len() as u64;
        self.files.push(SourceFile { path: path.clone(), language, bytes, sha256: sha });
        self.texts.push(text);
        self.add_node(
            NodeKind::File,
            &path,
            Some(index),
            1,
            end_line,
            0,
            end_byte,
            "",
            BTreeMap::new(),
        )
    }

    pub fn skip(&mut self, path: String, reason: String) {
        self.skipped.push(Skipped { path, reason });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_node(
        &mut self,
        kind: NodeKind,
        name: &str,
        file: Option<u32>,
        start_line: u32,
        end_line: u32,
        start_byte: u64,
        end_byte: u64,
        signature: &str,
        detail: BTreeMap<String, String>,
    ) -> u32 {
        let id = self.nodes.len() as u32;
        self.nodes.push(GraphNode {
            id,
            kind,
            name: name.to_owned(),
            file,
            start_line,
            end_line,
            start_byte,
            end_byte,
            signature: signature.to_owned(),
            detail,
        });
        id
    }

    pub fn add_edge(&mut self, from: u32, to: u32, kind: EdgeKind, detail: BTreeMap<String, String>) {
        self.edges.push(GraphEdge { from, to, kind, detail });
    }

    pub fn finish(self, root: String, root_digest: String) -> ProgramGraph {
        let count = self.nodes.len();
        let mut out = vec![Vec::new(); count];
        let mut inn = vec![Vec::new(); count];
        for (index, edge) in self.edges.iter().enumerate() {
            if (edge.from as usize) < count {
                out[edge.from as usize].push(index as u32);
            }
            if (edge.to as usize) < count {
                inn[edge.to as usize].push(index as u32);
            }
        }
        for list in out.iter_mut().chain(inn.iter_mut()) {
            list.sort_unstable();
        }
        let mut by_name: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut by_owner: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
        for node in &self.nodes {
            if node.kind.is_definition() {
                by_name.entry(node.name.clone()).or_default().push(node.id);
                if let Some(owner) = node.detail.get("owner_type") {
                    by_owner.entry((owner.clone(), node.name.clone())).or_default().push(node.id);
                }
            }
        }
        for list in by_name.values_mut().chain(by_owner.values_mut()) {
            list.sort_unstable();
            list.dedup();
        }
        ProgramGraph {
            root,
            root_digest,
            files: self.files,
            texts: self.texts,
            skipped: self.skipped,
            nodes: self.nodes,
            edges: self.edges,
            out,
            inn,
            by_name,
            by_owner,
        }
    }
}