//! Fold cold explore nodes in the assessment journal, and restore one.
//!
//! The journal is the one `deep_assess` already keeps. A fold appends a digest
//! entry. Expand returns one member's full label and receipt notes, then marks
//! that node hot. This module does not open a pending review or an ask.

use super::deep_assess;
use super::*;

#[path = "cold_digest_model.rs"]
mod model;

pub(super) const TOOL: &str = "cold_digest";
pub(super) const REFERENCE: &str = "cold_digest(action,...) folds cold explore nodes already stored in the assessment journal and restores one on demand. It does not open a second journal. action fold selects cold explore nodes that are not already folded, writes one digest entry into the assessment journal, and returns a compact body plus the member ids. At least two cold nodes are required. When the compaction connection has an output cap smaller than the journal body limit, the body is limited to that many bytes and the result sets advisory when the body was shortened. A larger cap stays inside the journal body limit. No output cap keeps that journal limit. A missing or unreadable cap does not refuse the fold. action expand takes node and returns that node's full label and receipt notes, then marks the node hot again so the journal view shows the full label. action list reads the digests and does not write. The call does not create a pending review or an ask dialog.";

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "list"
}

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    let request = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let document = match request {
        Request::List => list_document(&deep_assess::folded(st).0),
        Request::Fold => fold(st)?,
        Request::Expand { node } => expand(st, &node)?,
    };
    Ok(document.string())
}

enum Request {
    List,
    Fold,
    Expand { node: String },
}

fn parsed(args: &Json) -> Result<Request> {
    let Obj(fields) = args else {
        return Err("Digest arguments must be an object".into());
    };
    let action = text(args, "action");
    let allowed: &[&str] = match action.as_str() {
        "list" | "fold" => &["action"],
        "expand" => &["action", "node"],
        _ => return Err("Choose fold, expand, or list for the digest".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected digest arguments".into());
    }
    Ok(match action.as_str() {
        "list" => Request::List,
        "fold" => Request::Fold,
        "expand" => Request::Expand { node: node_of(args)? },
        _ => return Err("Choose fold, expand, or list for the digest".into()),
    })
}

fn node_of(args: &Json) -> Result<String> {
    let raw = get(args, "node").text().map_err(|_| "Digest node must be text".to_string())?;
    let node = raw.trim();
    if node.is_empty() || node.len() > 64 || node.chars().any(char::is_control) {
        return Err("Digest node must contain 1–64 bytes and no control characters".into());
    }
    Ok(node.to_string())
}

fn views(assessment: &deep_assess::Assessment) -> Vec<model::NodeView> {
    assessment
        .nodes
        .iter()
        .map(|node| model::NodeView {
            id: node.id.clone(),
            label: node.label.clone(),
            kind: node.kind.as_str().to_string(),
            cold: node.store == deep_assess::Store::Cold,
            covered: assessment.hidden(&node.id),
        })
        .collect()
}

/// Output cap of the compaction connection, in bytes equal to its output token
/// count. Missing, zero, or unreadable settings return None so the fold keeps
/// the built-in body limit.
fn output_cap(st: &Json) -> Option<usize> {
    let route = text(get(st, "routing"), "compaction");
    let index = if route.is_empty() || route == "primary" {
        super::harness::chat_connection(st)?
    } else {
        route.parse::<usize>().ok()?
    };
    let profiles = array(st, "profiles");
    let profile = profiles.get(index)?;
    let raw = text(profile, "output_tokens");
    if raw.is_empty() {
        return None;
    }
    match raw.parse::<usize>() {
        Ok(cap) if cap > 0 => Some(cap),
        _ => None,
    }
}

fn fold(st: &mut Json) -> Result<Json> {
    let requested = output_cap(st).unwrap_or(model::BODY_MAX);
    // The journal refuses a digest body past its own limit. A larger output
    // cap cannot widen that store. A smaller cap tightens the summary.
    let cap = requested.min(model::BODY_MAX);
    let (plan, advisory) = model::plan_for_cap(&views(&deep_assess::folded(st).0), cap)?;
    deep_assess::commit(
        st,
        deep_assess::Request::FoldDigest {
            body: plan.body.clone(),
            members: plan.members.clone(),
        },
    )?;
    let (view, _) = deep_assess::folded(st);
    let digest = view.digests.last().ok_or_else(|| "The digest entry was not stored".to_string())?;
    let members = digest.members.iter().map(|id| s(id)).collect();
    Ok(obj(vec![
        ("id", s(&digest.id)),
        ("body", s(&digest.body)),
        ("members", Arr(members)),
        ("member_count", Num(digest.members.len().to_string())),
        ("summary_cap", Num(cap.to_string())),
        ("advisory", Bool(advisory)),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
    ]))
}

fn expand(st: &mut Json, id: &str) -> Result<Json> {
    let (view, _) = deep_assess::folded(st);
    let node = view.node(id).ok_or_else(|| format!("No assessment node has the id {id}"))?;
    let notes = view
        .receipts
        .iter()
        .filter(|receipt| receipt.node.as_deref() == Some(id))
        .map(|receipt| receipt.note.clone())
        .collect::<Vec<_>>();
    let label = node.label.clone();
    let content = model::full_content(&label, &notes);
    let in_digest = view.digests.iter().any(|digest| digest.members.iter().any(|member| member == id));
    if !in_digest {
        return Err(format!("Node {id} is not in a digest"));
    }
    if node.store == deep_assess::Store::Cold && !view.restored.iter().any(|item| item == id) {
        deep_assess::commit(st, deep_assess::Request::RestoreNode { node: id.to_string() })?;
    }
    Ok(obj(vec![
        ("node", s(id)),
        ("label", s(&label)),
        ("content", s(&content)),
        ("restored", Bool(true)),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
    ]))
}

fn list_document(assessment: &deep_assess::Assessment) -> Json {
    let digests = assessment
        .digests
        .iter()
        .map(|digest| {
            obj(vec![
                ("id", s(&digest.id)),
                ("body", s(&digest.body)),
                ("member_count", Num(digest.members.len().to_string())),
            ])
        })
        .collect();
    obj(vec![
        ("digests", Arr(digests)),
        ("folded", Num(assessment.nodes.iter().filter(|node| assessment.hidden(&node.id)).count().to_string())),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
    ])
}



