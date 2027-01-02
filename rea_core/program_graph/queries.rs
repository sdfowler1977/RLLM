//! Query helpers over a built program graph: bounded neighborhood BFS,
//! resolved call-path search with an unresolved frontier, ranked
//! definition search, bounded edge rows, and symbol context packing.
//!
//! Every function takes and returns 0-based internal node indices (the
//! same numbering the builder assigns); the lane layer converts to the
//! public 1-based ids at its boundary. Every traversal is bounded: depth
//! and node caps stop expansion, and every returned list is capped before
//! it leaves this module.
use super::model::{EdgeKind, NodeKind, ProgramGraph};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Bounded neighborhood BFS in both edge directions. Returns the visited
/// node indices (center first, discovery order), every graph edge whose
/// both endpoints are inside the visited set, and whether the node cap cut
/// the search short.
pub fn neighborhood(
    graph: &ProgramGraph,
    center: u32,
    depth: u32,
    max_nodes: usize,
) -> (Vec<u32>, Vec<u32>, bool) {
    let count = graph.nodes.len();
    let mut seen = vec![false; count];
    let mut nodes = vec![center];
    if (center as usize) < count {
        seen[center as usize] = true;
    }
    let mut frontier = vec![center];
    let mut capped = false;
    for _ in 0..depth {
        if nodes.len() >= max_nodes {
            capped = true;
            break;
        }
        let mut next: Vec<u32> = Vec::new();
        for current in &frontier {
            if nodes.len() >= max_nodes {
                capped = true;
                break;
            }
            let current = *current as usize;
            for (outgoing, list) in [(true, &graph.out[current]), (false, &graph.inn[current])] {
                for edge_index in list {
                    let edge = &graph.edges[*edge_index as usize];
                    let other = if outgoing { edge.to } else { edge.from };
                    if (other as usize) >= seen.len() || seen[other as usize] {
                        continue;
                    }
                    if nodes.len() >= max_nodes {
                        capped = true;
                        break;
                    }
                    seen[other as usize] = true;
                    nodes.push(other);
                    next.push(other);
                }
                if nodes.len() >= max_nodes {
                    break;
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    let in_set: BTreeSet<u32> = nodes.iter().copied().collect();
    let edges: Vec<u32> = (0..graph.edges.len())
        .filter(|index| {
            let edge = &graph.edges[*index];
            in_set.contains(&edge.from) && in_set.contains(&edge.to)
        })
        .map(|index| index as u32)
        .collect();
    (nodes, edges, capped)
}

/// One hop of a call path: a caller, the callsite it resolved through, and
/// the callee reached.
pub struct PathHop {
    pub from: u32,
    pub via: u32,
    pub to: u32,
}

/// A call site at the search boundary that did not resolve, reported so
/// the caller can see where the resolved relation runs out.
pub struct FrontierEntry {
    pub callsite: u32,
    pub owner: u32,
    pub state: String,
}

pub struct CallPathResult {
    pub found: bool,
    pub hops: Vec<PathHop>,
    pub frontier: Vec<FrontierEntry>,
    pub visited: usize,
    pub visited_cap_hit: bool,
}

const FRONTIER_LIMIT: usize = 24;

/// Breadth-first search over the symbol-level call relation: node X
/// reaches node Y when X owns a callsite whose resolved calls edge lands
/// on Y. Returns the first path found within `max_hops` expansions, or an
/// unresolved frontier listing the callsites of visited nodes that did
/// not resolve.
pub fn call_path(
    graph: &ProgramGraph,
    from: u32,
    to: u32,
    max_hops: u32,
    max_visited: usize,
) -> CallPathResult {
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut parent: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    visited.insert(from);
    queue.push_back(from);
    let mut expansions = 0u32;
    let mut found = from == to;
    let mut visited_cap_hit = false;
    while let Some(current) = queue.pop_front() {
        if current == to {
            found = true;
            break;
        }
        if expansions >= max_hops {
            break;
        }
        if visited.len() >= max_visited {
            visited_cap_hit = true;
            break;
        }
        expansions += 1;
        for edge in graph.edges_of(current, true) {
            if edge.kind != EdgeKind::Contains {
                continue;
            }
            let Some(callsite) = graph.node(edge.to) else { continue };
            if callsite.kind != NodeKind::CallSite {
                continue;
            }
            for call in graph.edges_of(edge.to, true) {
                if call.kind != EdgeKind::Calls {
                    continue;
                }
                let target = call.to;
                if visited.contains(&target) {
                    continue;
                }
                visited.insert(target);
                parent.insert(target, (current, edge.to));
                queue.push_back(target);
            }
        }
    }
    let mut hops: Vec<PathHop> = Vec::new();
    if found && from != to {
        let mut node = to;
        let mut guard = 0usize;
        while node != from && guard <= max_hops as usize + 1 {
            match parent.get(&node) {
                Some((pred, via)) => {
                    hops.push(PathHop { from: *pred, via: *via, to: node });
                    node = *pred;
                }
                None => break,
            }
            guard += 1;
        }
        hops.reverse();
    }
    let mut frontier: Vec<FrontierEntry> = Vec::new();
    if !found {
        let mut seen_callsites: BTreeSet<u32> = BTreeSet::new();
        for node in visited.iter() {
            for edge in graph.edges_of(*node, true) {
                if edge.kind != EdgeKind::Contains {
                    continue;
                }
                let Some(callsite) = graph.node(edge.to) else { continue };
                if callsite.kind != NodeKind::CallSite {
                    continue;
                }
                if !seen_callsites.insert(edge.to) {
                    continue;
                }
                let state = callsite
                    .detail
                    .get("resolution")
                    .map(String::as_str)
                    .unwrap_or("unresolved")
                    .to_owned();
                if state == "resolved" {
                    continue;
                }
                frontier.push(FrontierEntry {
                    callsite: edge.to,
                    owner: *node,
                    state,
                });
            }
        }
        frontier.truncate(FRONTIER_LIMIT);
    }
    CallPathResult { found, hops, frontier, visited: visited.len(), visited_cap_hit }
}

/// A ranked definition-search hit. rank 0 is an exact name match, rank 1 a
/// case-insensitive exact or prefix match, rank 2 a case-insensitive
/// substring match.
pub struct SearchHit {
    pub node: u32,
    pub rank: u8,
}

/// Ranked definition search over every definition node. `kinds` empty
/// means every definition kind. Deterministic: ties break by node index.
/// Returns the bounded hit list and the total number of matches before the
/// cap was applied.
pub fn search_definitions(
    graph: &ProgramGraph,
    fragment: &str,
    kinds: &[NodeKind],
    limit: usize,
) -> (Vec<SearchHit>, usize) {
    let lower = fragment.to_lowercase();
    let mut hits: Vec<SearchHit> = Vec::new();
    for node in graph.nodes.iter() {
        if !node.kind.is_definition() {
            continue;
        }
        if !kinds.is_empty() && !kinds.contains(&node.kind) {
            continue;
        }
        let name = node.name.to_lowercase();
        let rank = if node.name == fragment {
            0u8
        } else if name == lower || name.starts_with(&lower) {
            1
        } else if name.contains(&lower) {
            2
        } else {
            continue;
        };
        hits.push(SearchHit { node: node.id, rank });
    }
    let total = hits.len();
    hits.sort_by_key(|hit| (hit.rank, hit.node));
    hits.truncate(limit);
    (hits, total)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outgoing,
    Incoming,
    Both,
}

pub struct EdgeRow {
    pub edge_index: u32,
    /// true when the row node is the edge's `from` (an outgoing row).
    pub outgoing: bool,
    pub other: u32,
}

/// Bounded incident-edge rows for one node, filtered by edge kinds when
/// the filter is non-empty.
pub fn edge_rows(
    graph: &ProgramGraph,
    node: u32,
    direction: Direction,
    kinds: &[EdgeKind],
    limit: usize,
) -> Vec<EdgeRow> {
    let mut rows: Vec<EdgeRow> = Vec::new();
    let current = node as usize;
    if direction != Direction::Incoming && current < graph.out.len() {
        for edge_index in &graph.out[current] {
            let edge = &graph.edges[*edge_index as usize];
            if !kinds.is_empty() && !kinds.contains(&edge.kind) {
                continue;
            }
            rows.push(EdgeRow { edge_index: *edge_index, outgoing: true, other: edge.to });
            if rows.len() >= limit {
                return rows;
            }
        }
    }
    if direction != Direction::Outgoing && current < graph.inn.len() {
        for edge_index in &graph.inn[current] {
            let edge = &graph.edges[*edge_index as usize];
            if !kinds.is_empty() && !kinds.contains(&edge.kind) {
                continue;
            }
            rows.push(EdgeRow { edge_index: *edge_index, outgoing: false, other: edge.from });
            if rows.len() >= limit {
                return rows;
            }
        }
    }
    rows
}

/// The bounded context packet for one symbol: callers, resolved callees,
/// unresolved callsite ids, outgoing type references with their resolution
/// states, file imports, same-file siblings, and annotation attributes.
pub struct SymbolContext {
    pub callers: Vec<u32>,
    pub callees: Vec<u32>,
    pub unresolved_calls: Vec<u32>,
    pub type_references: Vec<(u32, String)>,
    pub file_imports: Vec<u32>,
    pub siblings: Vec<u32>,
    pub attributes: Vec<u32>,
}

pub fn symbol_context(graph: &ProgramGraph, node: u32, list_cap: usize) -> SymbolContext {
    let target = graph.node(node);
    let file = target.and_then(|node| node.file);
    let mut callers = graph.call_owners(node);
    let mut callees: Vec<u32> = Vec::new();
    let mut unresolved_calls: Vec<u32> = Vec::new();
    let mut type_references: Vec<(u32, String)> = Vec::new();
    let mut attributes: Vec<u32> = Vec::new();
    for edge in graph.edges_of(node, true) {
        let other = match graph.node(edge.to) {
            Some(other) => other,
            None => continue,
        };
        match edge.kind {
            EdgeKind::Calls => callees.push(edge.to),
            EdgeKind::Contains if other.kind == NodeKind::CallSite => {
                let state = other
                    .detail
                    .get("resolution")
                    .map(String::as_str)
                    .unwrap_or("unresolved");
                if state != "resolved" {
                    unresolved_calls.push(edge.to);
                }
            }
            EdgeKind::Contains if other.kind == NodeKind::TypeRef => {
                let state = other
                    .detail
                    .get("resolution")
                    .map(String::as_str)
                    .unwrap_or("unresolved")
                    .to_owned();
                type_references.push((edge.to, state));
            }
            EdgeKind::Annotates => attributes.push(edge.to),
            _ => {}
        }
    }
    callees.extend(graph.call_successors(node));
    callees.sort_unstable();
    callees.dedup();
    let mut file_imports: Vec<u32> = Vec::new();
    let mut siblings: Vec<u32> = Vec::new();
    if let Some(file) = file {
        for other in graph.nodes.iter() {
            if other.file != Some(file) || other.id == node {
                continue;
            }
            if other.kind == NodeKind::Import {
                file_imports.push(other.id);
            } else if other.kind.is_definition() {
                siblings.push(other.id);
            }
        }
    }
    attributes.sort_unstable();
    attributes.dedup();
    let cap = list_cap.max(1);
    callers.truncate(cap);
    callees.truncate(cap);
    unresolved_calls.truncate(cap);
    type_references.truncate(cap);
    file_imports.truncate(cap);
    siblings.truncate(cap);
    SymbolContext {
        callers,
        callees,
        unresolved_calls,
        type_references,
        file_imports,
        siblings,
        attributes,
    }
}