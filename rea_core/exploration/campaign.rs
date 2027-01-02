//! The GAP-4 A5 campaign-state family (GAPS §7.3), over the ONE existing
//! exploration journal store (§7.4 — no second store). The intent row
//! declares the campaign's direction and anchors it to node ids; the
//! goals row carries the goal list with its acceptance criteria and
//! states; the planning-wait row is the orchestrator's published wait.
//! Every row is append-only: the fold's last row wins, the journal keeps
//! the history, and every tool reports the chain state beside the model
//! it presents.
//!
//! The family is the campaign-planning surface of ARTEX add_intent /
//! get_intent_context / set_goals / list_goals / report_planning_wait
//! (the citations are re-pinned on the lane card). The three credential
//! tools of A5 are CLOSED-BY-DESIGN for REA (GAPS §3): the product never
//! reads, enumerates or persists secrets, so list_llm_profiles,
//! list_task_credentials and save_task_credential bind to no wire tool.

use super::journal::{self, GoalRow};
use super::object::{
    campaign_view, edge_json, load, next_offset, page_params, required_str, string_list, Goal,
    ObjectView,
};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Str};
use crate::plist::{self, n_i64, n_u64, obj, s, strings};
use crate::Result;

// ---------------------------------------------------------------------------
// The row builders.
// ---------------------------------------------------------------------------

/// The folded intent as it reads from the chain, null when the object
/// carries no intent row.
fn intent_json(view: &ObjectView) -> Json {
    match &view.intent {
        Some(intent) => obj(vec![
            ("goal", s(&intent.goal)),
            ("class", s(&intent.class)),
            ("anchors", strings(&intent.anchors)),
            ("seq", n_u64(intent.seq)),
        ]),
        None => Null,
    }
}

/// One goal row with its position in the folded list.
fn goal_row_json(position: usize, goal: &Goal) -> Json {
    obj(vec![
        ("position", n_u64(position as u64)),
        ("text", s(&goal.text)),
        ("acceptance", strings(&goal.acceptance)),
        ("state", s(&goal.state)),
        ("evidence", strings(&goal.evidence)),
    ])
}

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// intent_set (GAPS §7.3 A5; ARTEX add_intent): declare the campaign
/// intent — the goal it is for, the class from the bounded vocabulary,
/// and the anchor node ids it is anchored to. The anchors are
/// referential: an anchor the object does not carry is refused. The
/// campaign header follows the intent: the declared goal becomes the
/// header goal when no header exists yet, and the header intent always
/// names the declared direction. The last intent row wins.
pub(super) fn intent_set(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let goal = required_str(args, "goal")?;
    let class = required_str(args, "class")?;
    journal::vocabulary("intent class", &journal::INTENT_CLASSES, &class)?;
    let anchors = string_list(args, "anchors")?;
    let view = load(&object_id)?;
    for anchor in &anchors {
        if !view.nodes.contains_key(anchor) {
            return Err(format!(
                "the intent anchor {anchor:?} is not a node of object {object_id:?}"
            ));
        }
    }
    let intent_digest = journal::put_intent(&object_id, &goal, &class, &anchors)?;
    // The campaign header follows the intent: a preserved header keeps
    // its goal, state and constraints; a new header opens with the
    // declared goal.
    let (header_goal, state, constraints) = match &view.campaign {
        Some(campaign) => (campaign.goal.clone(), campaign.state.clone(), campaign.constraints.clone()),
        None => (goal.clone(), "open".to_owned(), Vec::new()),
    };
    let campaign_digest =
        journal::set_campaign(&object_id, &header_goal, &goal, &state, &constraints)?;
    let after = load(&object_id)?;
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("intent", intent_json(&after)),
        ("campaign", campaign_view(&after.campaign)),
        ("intent_digest", s(&intent_digest)),
        ("campaign_digest", s(&campaign_digest)),
        ("chain", after.chain_view()),
    ]))
}

/// intent_context (GAPS §7.3 A5; ARTEX get_intent_context): the intent
/// context of one exploration object — the folded intent, its anchor
/// nodes with their kind, state, coverage, note and the edges that
/// arrive at and depart from each, and the campaign header. The declared
/// anchor count is reported beside the folded anchors, so an anchor that
/// does not fold is visible as a gap, never hidden. An object with no
/// intent reads as intent null, never as an error.
pub(super) fn intent_context(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let view = load(&object_id)?;
    let mut anchors_declared = 0usize;
    let anchors: Vec<Json> = match &view.intent {
        Some(intent) => {
            anchors_declared = intent.anchors.len();
            let mut folded = Vec::new();
            for node_id in &intent.anchors {
                plist::check_deadline()?;
                let Some(node) = view.nodes.get(node_id) else {
                    continue;
                };
                let edges_in: Vec<Json> =
                    view.edges.iter().filter(|edge| edge.to == *node_id).map(edge_json).collect();
                let edges_out: Vec<Json> =
                    view.edges.iter().filter(|edge| edge.from == *node_id).map(edge_json).collect();
                folded.push(obj(vec![
                    ("node_id", s(node_id)),
                    ("kind", s(&node.kind)),
                    ("state", s(&node.state)),
                    ("coverage", s(&node.coverage)),
                    ("note", match &node.note {
                        Some(note) => s(note),
                        None => Null,
                    }),
                    ("edges_in", Arr(edges_in)),
                    ("edges_out", Arr(edges_out)),
                ]));
            }
            folded
        }
        None => Vec::new(),
    };
    let intent_view = match &view.intent {
        Some(intent) => obj(vec![
            ("goal", s(&intent.goal)),
            ("class", s(&intent.class)),
            ("seq", n_u64(intent.seq)),
            ("anchors_declared", n_u64(anchors_declared as u64)),
            ("anchors", Arr(anchors)),
        ]),
        None => Null,
    };
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(view.present)),
        ("intent", intent_view),
        ("campaign", campaign_view(&view.campaign)),
        ("chain", view.chain_view()),
    ]))
}

/// goal_set (GAPS §7.3 A5; ARTEX set_goals): replace the goal list of
/// one exploration object. Each goal carries its text, the acceptance
/// criteria that carry the verification bar, its state (a goal is open
/// until the fold records it done) and its evidence links. The whole
/// list is ONE row: the last goals row wins, the journal keeps the prior
/// lists, and the report is the folded list read back from the chain.
pub(super) fn goal_set(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let items = match args.get("goals") {
        Ok(Arr(items)) => items,
        Ok(_) => return Err("the goals argument must be a list".to_owned()),
        Err(_) => {
            return Err(
                "the goals argument is required; the call carries no goals".to_owned()
            )
        }
    };
    let mut rows = Vec::new();
    for item in items {
        let text = required_str(item, "text")?;
        let acceptance = string_list(item, "acceptance")?;
        let state = match item.get("state") {
            Ok(Str(value)) => value.clone(),
            Ok(Null) | Err(_) => "open".to_owned(),
            Ok(_) => return Err("the state field of a goal must be text".to_owned()),
        };
        let evidence = string_list(item, "evidence")?;
        rows.push(GoalRow {
            text,
            acceptance,
            state,
            evidence,
        });
        plist::check_deadline()?;
    }
    let digest = journal::put_goals(&object_id, &rows)?;
    let after = load(&object_id)?;
    let goal_rows: Vec<Json> = after
        .goals
        .iter()
        .enumerate()
        .map(|(position, goal)| goal_row_json(position, goal))
        .collect();
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("goals", Arr(goal_rows)),
        ("count", n_u64(after.goals.len() as u64)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// goal_list (GAPS §7.3 A5; ARTEX list_goals): the goal list of one
/// exploration object — each goal with its position, text, acceptance
/// criteria, state and evidence links — ordered by position and paged,
/// narrowed by the state filter (a vocabulary term, refused outside it).
/// An absent object reads as absent, never as an error.
pub(super) fn goal_list(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let state_filter = match plist::opt_str(args, "state")? {
        None => None,
        Some(value) => {
            journal::vocabulary("goal state", &journal::GOAL_STATES, value)?;
            Some(value.to_owned())
        }
    };
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    let matched: Vec<(usize, &Goal)> = view
        .goals
        .iter()
        .enumerate()
        .filter(|(_, goal)| state_filter.as_deref().map_or(true, |term| goal.state == term))
        .collect();
    let total = matched.len();
    let rows: Vec<Json> = matched
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(position, goal)| goal_row_json(*position, goal))
        .collect();
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(view.present)),
        ("total", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("goals", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

/// planning_wait_publish (GAPS §7.3 A5; ARTEX report_planning_wait):
/// publish the orchestrator's planning wait — the prerequisite node ids
/// it waits on, the reason, and the optional revisit condition. The
/// prerequisites are referential and semantic: each must be a node of
/// the object in live work (open, active, paused or blocked); a done or
/// dropped prerequisite is not a wait, and prose without a node is not a
/// wait either. The last published row wins: the orchestrator
/// republishes as its prerequisites move, and the journal keeps the
/// history.
pub(super) fn planning_wait_publish(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let prerequisites = string_list(args, "prerequisites")?;
    if prerequisites.is_empty() {
        return Err("a planning wait must cite at least one prerequisite node".to_owned());
    }
    let reason = required_str(args, "reason")?;
    let revisit_condition = match plist::opt_str(args, "revisit_condition")? {
        Some(value) if !value.is_empty() => Some(value.to_owned()),
        _ => None,
    };
    let view = load(&object_id)?;
    for prerequisite in &prerequisites {
        match view.nodes.get(prerequisite) {
            Some(node) if matches!(node.state.as_str(), "paused" | "blocked" | "open" | "active") => {}
            Some(node) => {
                return Err(format!(
                    "the planning-wait prerequisite {prerequisite:?} is in state {:?}; a wait cites a prerequisite that is still live work (open, active, paused or blocked), never a done or dropped one",
                    node.state
                ))
            }
            None => {
                return Err(format!(
                    "the planning-wait prerequisite {prerequisite:?} is not a node of object {object_id:?}"
                ))
            }
        }
    }
    let digest = journal::put_planning_wait(&object_id, &prerequisites, &reason, revisit_condition.as_deref())?;
    let after = load(&object_id)?;
    let prerequisite_states: Vec<Json> = prerequisites
        .iter()
        .map(|node_id| match after.nodes.get(node_id) {
            Some(node) => obj(vec![
                ("node_id", s(node_id)),
                ("kind", s(&node.kind)),
                ("state", s(&node.state)),
            ]),
            None => obj(vec![("node_id", s(node_id)), ("kind", Null), ("state", Null)]),
        })
        .collect();
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("published", match &after.planning_wait {
            Some(wait) => obj(vec![
                ("prerequisites", strings(&wait.prerequisites)),
                ("reason", s(&wait.reason)),
                ("revisit_condition", match &wait.revisit_condition {
                    Some(condition) => s(condition),
                    None => Null,
                }),
                ("at_ms", n_i64(wait.at_ms)),
            ]),
            None => Null,
        }),
        ("prerequisite_states", Arr(prerequisite_states)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}