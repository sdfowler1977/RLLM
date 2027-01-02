//! The exploration/campaign object: the A1 exploration-graph root, the A8
//! lease pair, the GAP-4 A2 device/asset inventory family, the GAP-4 A5
//! campaign-state family, the GAP-4 A3 network-control family (the
//! egress policy, the bounded shell sessions, the propose-then-apply MCP
//! and tool-spec registrations and the scope binds) and the GAP-4 A6
//! hint/skill write family, over one append-only SHA-256 hash-chained
//! journal (plus the declared skill file store the A6 skill family writes
//! through).
//!
//! The object is a NEW product object, not the source program graph: a
//! directed graph of NODES (id, kind, state, coverage, evidence links, and
//! the note that carries a blocking condition or an ingested finding
//! payload — ADJUDICATION Ruling 2 binds findings to nodes) and EDGES
//! (from, to, relation in {spawns, derived_from, yields}), plus the
//! campaign header (goal, intent, state, constraints). The program-graph
//! tools (core/program_graph.rs) answer "what calls what" about symbols in
//! an artifact; the explore_* tools answer "what has been explored, what
//! is uncovered, what is blocked" about work. The §7.5 false-friend clause
//! binds: `graph_overview` belongs to the program graph, and the explore_*
//! prefix exists so this family never collides with it again.
//!
//! ONE store carries all of it (§7.4): the append-only hash-chained journal
//! of core/exploration/journal.rs, with the typed read model of
//! core/exploration/object.rs on top. The shape is the sweep store's —
//! whole JSON lines, a SHA-256 digest per row recomputable from the stored
//! bytes, named caps, fail-open reads, atomic writes, no background worker.
//! The lease journal is the same store keyed by target alone, so a lease
//! needs no campaign object (GAPS §6: A8 lands early as a standalone).
//!
//! The write API (journal.rs: set_campaign, put_node, add_edge,
//! append_lease_row, put_scope, put_asset, put_goals, put_intent,
//! put_planning_wait, put_egress, append_egress_decision,
//! put_shell_session, put_mcp_server, put_tool_spec, put_scope_bind,
//! put_hint, put_task_hint) is the only writer; the tools read through
//! the typed model. The obligation families — assets, scopes, goals,
//! intent, planning waits, findings, egress, shell sessions,
//! registrations, scope binds, hints — bind to the object through the
//! same rows (GAPS §7.4: one store for everything campaign-bound). The
//! GAP-4 A6 skill family is the one exception with a declared reason: a
//! skill is a reusable document keyed by its own name that outlives
//! every campaign, so it rides the bounded file store of skill_store.rs
//! — the journal's own append/chain shape under the data root's "skills"
//! directory — and the propose-then-apply handlers of skills.rs write
//! through it in the form GAPS §7.2 binds.

#![allow(dead_code)]

#[path = "exploration/journal.rs"]
mod journal;
#[path = "exploration/object.rs"]
mod object;
#[path = "exploration/lease.rs"]
mod lease;
#[path = "exploration/tasks.rs"]
mod tasks;
#[path = "exploration/lattice.rs"]
mod lattice;
#[path = "exploration/inventory.rs"]
mod inventory;
#[path = "exploration/campaign.rs"]
mod campaign;
#[path = "exploration/network.rs"]
mod network;
#[path = "exploration/skill_store.rs"]
mod skill_store;
#[path = "exploration/hints.rs"]
mod hints;
#[path = "exploration/skills.rs"]
mod skills;
#[path = "exploration/scan_ingest.rs"]
mod scan_ingest;
#[cfg(test)]
#[path = "exploration/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "exploration/gap4_tests.rs"]
mod gap4_tests;
#[cfg(test)]
#[path = "exploration/gap4a3_tests.rs"]
mod gap4a3_tests;
#[cfg(test)]
#[path = "exploration/scan_ingest_tests.rs"]
mod scan_ingest_tests;

use crate::Json;
use crate::Result;

/// The tools this lane provides: the seven explore_* tools of GAP-A1, the
/// lease_status/lease_wait pair of GAP-A8, the six device/asset inventory
/// tools of GAP-4 A2, the five campaign-state tools of GAP-4 A5 and the
/// six network-control tools of GAP-4 A3 and the four GAP-4 A6 tools —
/// the hint_add/task_hint_add pair over the journal and the
/// skill_create/skill_update pair over the skill store — and the GAP-4
/// A4 findings-ingestion tool ingest_scan_report, which binds candidate
/// findings to the same journal's nodes. The list grows
/// one tool per obligation; the lane is registered once and the list is
/// its whole surface.
pub const TOOLS: &[&str] = &[
    "explore_overview",
    "explore_nodes",
    "explore_node",
    "explore_edges",
    "explore_frontier",
    "explore_continuations",
    "explore_brief",
    "lease_status",
    "lease_wait",
    "scope_add_company",
    "scope_list_companies",
    "scope_add_asset",
    "scope_delete_assets_by_host",
    "scope_list_untested_assets",
    "ingest_bbot_report",
    "ingest_scan_report",
    "intent_set",
    "intent_context",
    "goal_set",
    "goal_list",
    "planning_wait_publish",
    "task_egress",
    "task_shell_open",
    "mcp_register",
    "mcp_update",
    "custom_tool_update",
    "task_bind_scope",
    "hint_add",
    "task_hint_add",
    "skill_create",
    "skill_update",
];

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "explore_overview" => object::overview(args),
        "explore_nodes" => object::nodes(args),
        "explore_node" => object::node_detail(args),
        "explore_edges" => object::edges(args),
        "explore_frontier" => object::frontier(args),
        "explore_continuations" => object::continuations(args),
        "explore_brief" => {
            let document = tasks::dispatch_brief(args)?;
            lattice::rank_dispatched_brief(args, document)
        }
        "lease_status" => lease::status(args),
        "lease_wait" => lease::wait(args),
        "scope_add_company" => inventory::add_company(args),
        "scope_list_companies" => inventory::list_companies(args),
        "scope_add_asset" => inventory::add_asset(args),
        "scope_delete_assets_by_host" => inventory::delete_assets_by_host(args),
        "scope_list_untested_assets" => inventory::list_untested_assets(args),
        "ingest_bbot_report" => inventory::ingest_bbot_report(args),
        "ingest_scan_report" => scan_ingest::ingest_scan_report(args),
        "intent_set" => campaign::intent_set(args),
        "intent_context" => campaign::intent_context(args),
        "goal_set" => campaign::goal_set(args),
        "goal_list" => campaign::goal_list(args),
        "planning_wait_publish" => campaign::planning_wait_publish(args),
        "task_egress" => network::task_egress(args),
        "task_shell_open" => network::task_shell_open(args),
        "mcp_register" => network::mcp_register(args),
        "mcp_update" => network::mcp_update(args),
        "custom_tool_update" => network::custom_tool_update(args),
        "task_bind_scope" => network::task_bind_scope(args),
        "hint_add" => hints::hint_add(args),
        "task_hint_add" => hints::task_hint_add(args),
        "skill_create" => skills::skill_create(args),
        "skill_update" => skills::skill_update(args),
        other => Err(format!("{other} is not provided by the exploration lane")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);