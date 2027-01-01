//! The GAP-4 A6 hint family (GAPS §7.2 GAP-4 A6), over the ONE existing
//! exploration journal store (§7.4 — no second store). A hint is the
//! operator's correction bound to the work it concerns: `hint_add` binds
//! it to an exploration node's guidance context, `task_hint_add` binds it
//! to a task's planning scope. Both ride the campaign journal as new
//! append-only rows — the same store, the same hash chain, the same typed
//! fold — because a hint is campaign-bound state: it belongs to the
//! object's journal and dies with the campaign, exactly like the goals,
//! intent and planning-wait rows of A5.
//!
//! The ARTEX anchors this family ports (re-pinned against the live
//! clone, v0.7.2 1418228f): `add_hint` (agent/tools.go:2545, the
//! registration text at :2546 — "Attach a strategic hint to the
//! exploration graph; the planner reads it the next time it generates
//! intents") and `add_task_hint` (server/orchestration.go:438, the
//! registration text at :439 — "Inject a strategic hint into the given
//! task (that task's planner will read it when generating intents next
//! round)"). ARTEX batches hints and wakes its planner; REA's form is one
//! hint per call, referential to a node the object carries, and the
//! planner's read is the existing exploration read surface: a node hint
//! is discoverable on the next `explore_node` of the node (its `hints`
//! field), a task hint on the next `explore_brief` of the task (its
//! `task_hints` field). The correction persists, is hashed, and is
//! verifiable later — the owner outcome "teach the agent while it works".
//!
//! The hint/skill boundary (stated and justified on the lane card): a
//! hint binds to an exploration object's node or task and is campaign
//! state, so it rides the campaign journal (§7.4 — one store for
//! everything campaign-bound). A skill is a reusable document keyed by
//! its own name that outlives every campaign, so it rides the file store
//! of skill_store.rs instead. No third store for either family.

use super::journal;
use super::object::{hint_json, load, required_str, string_list};
use crate::Json;
use crate::plist::{self, obj, s};
use crate::Result;

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// hint_add (GAPS §7.2 GAP-4 A6; ARTEX add_hint): attach an operator
/// hint to one exploration node of one exploration object. The hint is
/// referential and semantic: the node must be a node of the object, so a
/// correction is always bound to work the object carries. The hint is
/// journal-appended and hashed — the appended row's digest is the hint's
/// identity, hints accumulate (the fold keeps every row, in journal
/// order), and the origin names who gave the correction (the ARTEX
/// anchor stores the calling agent as the origin; an absent origin reads
/// as null, never as a fabricated one). The readback leg is the existing
/// exploration read surface: the next `explore_node` of the node carries
/// the hint in its `hints` field. The report carries the hint read back
/// from the chain beside the chain state.
pub(super) fn hint_add(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let node_id = required_str(args, "node_id")?;
    let text = required_str(args, "text")?;
    let origin = match plist::opt_str(args, "origin")? {
        Some(value) if !value.is_empty() => Some(value.to_owned()),
        _ => None,
    };
    let evidence = string_list(args, "evidence")?;
    // The hint is referential: it binds to a node the object carries. An
    // object with no journal carries no nodes, so the refusal names that
    // too — a hint never opens an object by itself.
    let view = load(&object_id)?;
    let Some(node) = view.nodes.get(&node_id) else {
        return Err(format!(
            "the hint node {node_id:?} is not a node of object {object_id:?}; a hint binds to a node the object carries"
        ));
    };
    let node_kind = node.kind.clone();
    let digest = journal::put_hint(&object_id, &node_id, &text, origin.as_deref(), &evidence)?;
    // The readback: the hint this call appended, re-derived from the
    // chain after the write. Hints accumulate, so the last row for the
    // anchor is the one just appended; its absence from the fold is an
    // error, never a success-shaped null.
    let after = load(&object_id)?;
    let Some(hint) = after.hints.iter().rev().find(|hint| hint.anchor == node_id).cloned() else {
        return Err(format!(
            "the hint appended to {node_id:?} did not fold back from the journal of {object_id:?}; the write landed but the chain cannot present it"
        ));
    };
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("node_id", s(&node_id)),
        ("node_kind", s(&node_kind)),
        ("hint", hint_json(&hint)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// task_hint_add (GAPS §7.2 GAP-4 A6; ARTEX add_task_hint): inject a
/// strategic hint into one task's planning scope. The hint is referential
/// and semantic: the anchor must be a TASK node of the object, so a task
/// hint is never bound to an objective, branch, step or observation node
/// — the task's next planning read is where the correction lands. Like
/// every hint it is journal-appended and hashed, it accumulates, and its
/// identity is the appended row's digest. The readback leg is the
/// existing exploration read surface: the next `explore_brief` of the
/// task carries the hint in its `task_hints` field. The report carries
/// the task hint read back from the chain beside the chain state.
pub(super) fn task_hint_add(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let task_id = required_str(args, "task_id")?;
    let text = required_str(args, "text")?;
    let origin = match plist::opt_str(args, "origin")? {
        Some(value) if !value.is_empty() => Some(value.to_owned()),
        _ => None,
    };
    let evidence = string_list(args, "evidence")?;
    let view = load(&object_id)?;
    match view.nodes.get(&task_id) {
        Some(node) if node.kind == "task" => {}
        Some(node) => {
            return Err(format!(
                "the task-hint anchor {task_id:?} is a {:?} node of object {object_id:?}; a task hint binds to a task node, so the task's next planning read (explore_brief) carries it",
                node.kind
            ))
        }
        None => {
            return Err(format!(
                "the task-hint anchor {task_id:?} is not a node of object {object_id:?}; a task hint binds to a task the object carries"
            ))
        }
    }
    let digest = journal::put_task_hint(&object_id, &task_id, &text, origin.as_deref(), &evidence)?;
    // The readback: the task hint this call appended, re-derived from the
    // chain after the write; its absence from the fold is an error.
    let after = load(&object_id)?;
    let Some(hint) = after.task_hints.iter().rev().find(|hint| hint.anchor == task_id).cloned()
    else {
        return Err(format!(
            "the task hint appended to {task_id:?} did not fold back from the journal of {object_id:?}; the write landed but the chain cannot present it"
        ));
    };
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("task_id", s(&task_id)),
        ("task_hint", hint_json(&hint)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}