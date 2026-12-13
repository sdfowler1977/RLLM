//! Backward slicing over the dataflow edges of a program graph.
//!
//! A slice starts at a sink node and walks the incoming dataflow edges
//! backwards. Every node in the slice carries the edge that justifies its
//! inclusion, so a reader can check why a value reached the sink.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::program_graph::*;

/// Edge kinds a slice follows when the caller does not choose.
pub const DEFAULT_EDGE_KINDS: &[&str] = &["flows_to", "writes"];

/// Default slice depth.
pub const DEFAULT_MAX_DEPTH: usize = 64;

fn edge_kinds_of(args: &Json) -> Result<Vec<EdgeKind>> {
    let requested = arr(get(args, "edge_kinds"));
    if requested.is_empty() {
        return Ok(DEFAULT_EDGE_KINDS
            .iter()
            .filter_map(|name| EdgeKind::parse(name))
            .collect());
    }
    let mut kinds = Vec::new();
    for item in requested {
        let name = item.text().unwrap_or("");
        let kind = EdgeKind::parse(name).ok_or_else(|| format!("Unknown edge kind {name}"))?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    Ok(kinds)
}

/// Compute the backward slice of one sink.
pub fn slice(graph: &Graph, sink: &str, kinds: &[EdgeKind], max_depth: usize) -> Json {
    let mut reached: Vec<(String, usize, Option<Edge>)> = Vec::new();
    let mut truncated = false;
    let Some(node) = graph.node(sink) else {
        return obj(vec![
            ("schema", s(SCHEMA)),
            ("kind", s("program_graph_slice")),
            ("graph_id", s(&graph.id)),
            ("sink", s(sink)),
            ("size", n(0u64)),
            ("truncated", Bool(false)),
            ("nodes", Arr(vec![])),
            ("notes", Arr(vec![s("The sink node is not present in this graph")])),
        ]);
    };
    reached.push((node.id.clone(), 0usize, None));
    let mut frontier: Vec<(String, usize)> = vec![(node.id.clone(), 0usize)];
    while let Some((current, depth)) = frontier.pop() {
        if depth >= max_depth {
            truncated = true;
            continue;
        }
        for edge in graph.in_edges(&current) {
            if !kinds.contains(&edge.kind) {
                continue;
            }
            if reached.iter().any(|(id, _, _)| *id == edge.from) {
                continue;
            }
            if reached.len() >= MAX_SLICE_NODES {
                truncated = true;
                break;
            }
            reached.push((edge.from.clone(), depth + 1, Some(edge.clone())));
            frontier.push((edge.from.clone(), depth + 1));
        }
        if reached.len() >= MAX_SLICE_NODES {
            truncated = true;
            break;
        }
    }
    reached.sort_by(|left, right| {
        left.1
            .cmp(&right.1)
            .then_with(|| left.0.cmp(&right.0))
    });
    let rows: Vec<Json> = reached
        .iter()
        .map(|(id, depth, via)| {
            let found = graph.node(id);
            let mut fields = vec![
                ("id", s(id)),
                ("kind", s(found.map(|n| n.kind.as_str()).unwrap_or("Unknown"))),
                ("label", s(found.map(|n| n.label.as_str()).unwrap_or(""))),
                ("depth", n(*depth)),
            ];
            match via {
                Some(edge) => fields.push((
                    "via",
                    obj(vec![
                        ("edge_kind", s(edge.kind.as_str())),
                        ("from", s(&edge.from)),
                        ("to", s(&edge.to)),
                        ("justification", s(&justification(edge))),
                    ]),
                )),
                None => fields.push(("via", Null)),
            }
            obj(fields)
        })
        .collect();
    obj(vec![
        ("schema", s(SCHEMA)),
        ("kind", s("program_graph_slice")),
        ("graph_id", s(&graph.id)),
        ("sink", s(sink)),
        ("sink_kind", s(node.kind.as_str())),
        ("edge_kinds", Arr(kinds.iter().map(|kind| s(kind.as_str())).collect())),
        ("max_depth", n(max_depth)),
        ("size", n(rows.len())),
        ("truncated", Bool(truncated)),
        ("nodes", Arr(rows)),
        (
            "notes",
            Arr(vec![s(
                "A slice reports the dataflow that reaches the sink. Values loaded from outside the graph stay unresolved.",
            )]),
        ),
    ])
}

fn justification(edge: &Edge) -> String {
    match edge.kind {
        EdgeKind::FlowsTo => format!(
            "the value of {} flows into {}",
            short(&edge.from),
            short(&edge.to)
        ),
        EdgeKind::Writes => format!(
            "{} writes {}",
            short(&edge.from),
            short(&edge.to)
        ),
        other => format!("{} {}", other.as_str(), short(&edge.to)),
    }
}

fn short(id: &str) -> String {
    match id.rsplit(':').next() {
        Some(tail) => tail.to_string(),
        None => id.to_string(),
    }
}

/// Tool entry point.
pub fn run(args: &Json) -> Result<Json> {
    let graph = graph_for(args)?;
    let sink = text(args, "sink");
    if sink.is_empty() {
        return Err("A slice needs a sink node id".into());
    }
    // A sink that is not in the graph has no slice; an empty result would read as
    // "nothing reaches this node" when the honest answer is that the node is absent.
    if graph.node(&sink).is_none() {
        return Err(format!("The graph {} has no node named {sink}", graph.id));
    }
    let kinds = edge_kinds_of(args)?;
    let max_depth = match num(args, "max_depth") {
        0 => DEFAULT_MAX_DEPTH,
        depth => depth as usize,
    };
    Ok(slice(&graph, &sink, &kinds, max_depth))
}
