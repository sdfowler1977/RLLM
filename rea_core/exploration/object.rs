//! The typed read model over the exploration journals, and the tools that
//! read it.
//!
//! The model is the §7.4 recommendation's second half: an append-only
//! hash-chained journal (D3, in `journal.rs`) with a typed read model on
//! top (D4, here). The fold is the whole of it — the last campaign row
//! wins the header, node rows upsert by node id, edge rows deduplicate on
//! the (from, to, relation) triple, and every row's digest and prev link
//! is re-derived from the stored bytes, so a chain that was rewritten by
//! hand, truncated or spliced reports the break instead of hiding it. The
//! first break stops the fold: rows past it cannot be linked to the chain
//! and are not presented as if they could.
//!
//! The object this reads is the campaign/exploration object, not the
//! source program graph: the explore_* tools answer "what has been
//! explored, what is uncovered, what is blocked" about work units; the
//! program-graph tools (core/program_graph.rs) answer "what calls what"
//! about symbols. The §7.5 false-friend clause binds: `graph_overview`
//! belongs to the program graph, and the explore_* prefix exists so this
//! family never collides with it again.

use super::journal::{self, Scan};
use crate::Json;
use crate::Json::{Arr, Bool, Num, Null, Obj, Str};
use crate::plist::{self, n_i64, n_u64, obj, s, strings};
use crate::Result;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// The typed model.
// ---------------------------------------------------------------------------

/// One node of the exploration object. The note field carries a blocking
/// condition (for a paused branch) and an ingested finding payload (Ruling
/// 2: findings bind to nodes; there is no separate findings entity).
#[derive(Clone)]
pub(super) struct Node {
    pub kind: String,
    pub state: String,
    pub coverage: String,
    pub evidence: Vec<String>,
    pub note: Option<String>,
    pub seq: u64,
}

/// One edge of the exploration object.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Edge {
    pub from: String,
    pub to: String,
    pub relation: String,
}

/// The campaign header: the last campaign row, folded.
#[derive(Clone)]
pub(super) struct Campaign {
    pub goal: String,
    pub intent: String,
    pub state: String,
    pub constraints: Vec<String>,
    pub at_ms: i64,
}

/// One scope row (GAP-4 A2): a company, the entries bound to it and the
/// reason the scope is attributed. The last row for a scope id wins.
#[derive(Clone)]
pub(super) struct Scope {
    pub company: String,
    pub entries: Vec<String>,
    pub reason: String,
    pub seq: u64,
}

/// The ingest provenance of an asset row: the source digest, the parser
/// that produced it and the time it arrived.
#[derive(Clone)]
pub(super) struct Provenance {
    pub digest: String,
    pub parser: String,
    pub at_ms: i64,
}

/// One asset row (GAP-4 A2): the host, the scope it is bound to, its
/// attributes, the evidence links that mark it tested, the retired flag
/// and the ingest provenance. The last row for a host wins.
#[derive(Clone)]
pub(super) struct Asset {
    pub host: String,
    pub scope_id: Option<String>,
    pub attributes: Vec<String>,
    pub evidence: Vec<String>,
    pub retired: bool,
    pub source: Option<Provenance>,
    pub seq: u64,
}

/// One goal of the goals row (GAP-4 A5).
#[derive(Clone)]
pub(super) struct Goal {
    pub text: String,
    pub acceptance: Vec<String>,
    pub state: String,
    pub evidence: Vec<String>,
}

/// The intent row (GAP-4 A5): the declared goal, the class and the
/// anchor node ids. The last intent row wins.
#[derive(Clone)]
pub(super) struct Intent {
    pub goal: String,
    pub class: String,
    pub anchors: Vec<String>,
    pub seq: u64,
}

/// The planning-wait row (GAP-4 A5): the prerequisites, the reason and
/// the optional revisit condition. The last row wins.
#[derive(Clone)]
pub(super) struct PlanningWait {
    pub prerequisites: Vec<String>,
    pub reason: String,
    pub revisit_condition: Option<String>,
    pub at_ms: i64,
}

/// One hop of the egress proxy chain (GAP-4 A3): the class and the
/// endpoint. The vocabulary is the bounded one of journal.rs.
#[derive(Clone)]
pub(super) struct ProxyHop {
    pub class: String,
    pub endpoint: String,
}

/// The egress policy row (GAP-4 A3): the allowlist, the proxy chain and
/// the attribution reason. One policy per object; the last egress row
/// wins.
#[derive(Clone)]
pub(super) struct EgressPolicy {
    pub allowlist: Vec<String>,
    pub proxy_chain: Vec<ProxyHop>,
    pub reason: String,
    pub seq: u64,
}

/// One recorded egress decision (GAP-4 A3): the target, the outcome and
/// the reason, with the time the row was appended.
#[derive(Clone)]
pub(super) struct EgressDecision {
    pub target: String,
    pub outcome: String,
    pub reason: String,
    pub at_ms: i64,
}

/// One shell session row (GAP-4 A3, GAPS §7.1): the handle, the command,
/// the three budgets, the state, the bounded transcript, the bytes
/// consumed, the evidence links of a close and the exit record. The last
/// row for a session id wins.
#[derive(Clone)]
pub(super) struct ShellSession {
    pub session_id: String,
    pub command: String,
    pub arguments: Vec<String>,
    pub byte_budget: i64,
    pub wall_clock_ms: i64,
    pub transcript_bytes: i64,
    pub opened_at_ms: i64,
    pub state: String,
    pub transcript: String,
    pub bytes_read: i64,
    pub evidence: Vec<String>,
    pub exit_state: Option<String>,
    pub exit_code: Option<i64>,
    pub seq: u64,
}

/// One registered MCP server row (GAP-4 A3, GAPS §7.2). The last row for
/// a server id wins; the fold keeps the applied and the proposed rows
/// apart so a pending proposal never hides the applied configuration.
#[derive(Clone)]
pub(super) struct McpServer {
    pub server_id: String,
    pub transport: String,
    pub command: Option<String>,
    pub arguments: Vec<String>,
    pub url: Option<String>,
    pub environment: Vec<String>,
    pub enabled: bool,
    pub proposal_token: String,
    pub state: String,
    pub seq: u64,
}

/// One registered tool-spec row (GAP-4 A3, GAPS §7.2): the persisted
/// spec document. The last row for a tool id wins; the fold keeps the
/// applied and the proposed rows apart.
#[derive(Clone)]
pub(super) struct ToolSpec {
    pub tool_id: String,
    pub spec: Json,
    pub proposal_token: String,
    pub state: String,
    pub seq: u64,
}

/// One scope-bind row (GAP-4 A3): the target kind, the target set, the
/// attribution reason and the plan evidence links. The last row for a
/// bind id wins.
#[derive(Clone)]
pub(super) struct ScopeBind {
    pub bind_id: String,
    pub kind: String,
    pub targets: Vec<String>,
    pub reason: String,
    pub plan_evidence: Vec<String>,
    pub seq: u64,
}

/// One hint row (GAP-4 A6): the operator correction bound to the anchor
/// it names — a node's guidance context for a hint, a task's planning
/// scope for a task hint. Hints accumulate: the fold keeps every row in
/// journal order, so a correction is never lost to a later one.
#[derive(Clone)]
pub(super) struct Hint {
    /// The anchor the hint binds to: the node id for a hint, the task id
    /// for a task hint.
    pub anchor: String,
    pub text: String,
    pub origin: Option<String>,
    pub evidence: Vec<String>,
    pub seq: u64,
}

/// One object's typed view: the folded model plus the honest chain state.
/// `present` is false when the object has no journal yet — an absent
/// object reads as absent, never as an error.
pub(super) struct ObjectView {
    pub object_id: String,
    pub present: bool,
    pub campaign: Option<Campaign>,
    pub nodes: BTreeMap<String, Node>,
    pub edges: Vec<Edge>,
    /// The folded scope rows (GAP-4 A2), keyed by scope id.
    pub scopes: BTreeMap<String, Scope>,
    /// The folded asset rows (GAP-4 A2), keyed by host.
    pub assets: BTreeMap<String, Asset>,
    /// The folded goals (GAP-4 A5): the last goals row's list, in order.
    pub goals: Vec<Goal>,
    /// The folded intent (GAP-4 A5): the last intent row, when there is one.
    pub intent: Option<Intent>,
    /// The folded planning wait (GAP-4 A5): the last planning-wait row.
    pub planning_wait: Option<PlanningWait>,
    /// The folded egress policy (GAP-4 A3): the last egress row, when
    /// there is one.
    pub egress: Option<EgressPolicy>,
    /// The folded egress decisions (GAP-4 A3), in journal order.
    pub egress_decisions: Vec<EgressDecision>,
    /// The folded shell sessions (GAP-4 A3), keyed by session id.
    pub shell_sessions: BTreeMap<String, ShellSession>,
    /// The folded applied MCP server rows (GAP-4 A3), keyed by server id.
    pub mcp_servers: BTreeMap<String, McpServer>,
    /// The folded proposed MCP server rows (GAP-4 A3), keyed by server
    /// id. An applied row clears the pending proposal of its server.
    pub mcp_servers_pending: BTreeMap<String, McpServer>,
    /// The folded applied tool-spec rows (GAP-4 A3), keyed by tool id.
    pub tool_specs: BTreeMap<String, ToolSpec>,
    /// The folded proposed tool-spec rows (GAP-4 A3), keyed by tool id.
    /// An applied row clears the pending proposal of its tool.
    pub tool_specs_pending: BTreeMap<String, ToolSpec>,
    /// The folded scope binds (GAP-4 A3), keyed by bind id.
    pub scope_binds: BTreeMap<String, ScopeBind>,
    /// The folded hint rows (GAP-4 A6): every hint, in journal order.
    pub hints: Vec<Hint>,
    /// The folded task-hint rows (GAP-4 A6): every task hint, in journal
    /// order.
    pub task_hints: Vec<Hint>,
    pub head: Option<String>,
    pub row_count: usize,
    pub corrupt_line: Option<usize>,
    pub torn_tail: bool,
    /// The sequence of the first row whose digest, prev link or shape
    /// could not be re-derived from the stored bytes. Rows past it are
    /// not folded: the chain cannot be typed beyond the break.
    pub chain_broken_at: Option<u64>,
}

impl ObjectView {
    /// The chain-state block every tool reports, so no tool can present a
    /// folded model without naming the condition of the chain it came from.
    pub(super) fn chain_view(&self) -> Json {
        obj(vec![
            ("rows", n_u64(self.row_count as u64)),
            ("head", match &self.head {
                Some(digest) => s(digest),
                None => Null,
            }),
            ("corrupt_line", match self.corrupt_line {
                Some(position) => n_u64(position as u64),
                None => Null,
            }),
            ("torn_tail", Bool(self.torn_tail)),
            ("chain_broken_at", match self.chain_broken_at {
                Some(seq) => n_u64(seq),
                None => Null,
            }),
        ])
    }

    /// The nodes whose coverage is none and whose state is still live
    /// work: the uncovered frontier (GAPS §2 — "the set of exploration
    /// cells with no coverage yet"). Ordered by node id, so the report is
    /// deterministic; done and dropped nodes leave the frontier even when
    /// their coverage reads none.
    fn frontier_nodes(&self) -> Vec<(&String, &Node)> {
        self.nodes
            .iter()
            .filter(|(_, node)| {
                node.coverage == "none"
                    && matches!(node.state.as_str(), "open" | "active" | "paused" | "blocked")
            })
            .collect()
    }

    /// The paused branches awaiting a continuation, with their blocking
    /// condition (the node note) and the nodes whose spawns edge points at
    /// them. Ordered by node id.
    fn continuation_nodes(&self) -> Vec<(&String, &Node)> {
        self.nodes
            .iter()
            .filter(|(_, node)| node.state == "paused")
            .collect()
    }

    /// The nodes whose spawns edge arrives at one node id.
    fn spawned_by(&self, node_id: &str) -> Vec<&str> {
        let mut from: Vec<&str> = self
            .edges
            .iter()
            .filter(|edge| edge.relation == "spawns" && edge.to == node_id)
            .map(|edge| edge.from.as_str())
            .collect();
        from.sort_unstable();
        from.dedup();
        from
    }
}

fn text_field(value: &Json, key: &str) -> Result<String> {
    journal::field_text(value, key)
}

pub(super) fn optional_text(value: &Json, key: &str) -> Result<Option<String>> {
    match value.get(key) {
        Ok(Str(text)) => Ok(Some(text.clone())),
        Ok(Null) | Err(_) => Ok(None),
        Ok(_) => Err(format!("the {key} field must be text or null")),
    }
}

fn bool_field(value: &Json, key: &str) -> Result<bool> {
    match value.get(key)? {
        Bool(flag) => Ok(*flag),
        _ => Err(format!("the {key} field must be a boolean")),
    }
}

fn text_list(value: &Json, key: &str) -> Result<Vec<String>> {
    match value.get(key) {
        Ok(Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                out.push(item.text()?.to_owned());
            }
            Ok(out)
        }
        Ok(Null) => Ok(Vec::new()),
        Ok(_) => Err(format!("the {key} field must be a list")),
        Err(_) => Ok(Vec::new()),
    }
}

/// Read one whole-number field. REA's Json::Num carries the numeric TEXT,
/// so the field is read as a number, never as text.
pub(super) fn number_field(value: &Json, key: &str) -> Result<i64> {
    let raw = match value.get(key)? {
        Num(raw) => raw.clone(),
        _ => return Err(format!("the {key} field must be a whole number")),
    };
    raw.parse::<i64>().map_err(|_| format!("the {key} field must be a whole number"))
}

fn op_of(row: &Json) -> Result<&'static str> {
    match text_field(row, "op")?.as_str() {
        "campaign" => Ok("campaign"),
        "node" => Ok("node"),
        "edge" => Ok("edge"),
        "lease" => Ok("lease"),
        "scope" => Ok("scope"),
        "asset" => Ok("asset"),
        "goals" => Ok("goals"),
        "intent" => Ok("intent"),
        "planning_wait" => Ok("planning_wait"),
        "egress" => Ok("egress"),
        "egress_decision" => Ok("egress_decision"),
        "shell_session" => Ok("shell_session"),
        "mcp_server" => Ok("mcp_server"),
        "tool_spec" => Ok("tool_spec"),
        "scope_bind" => Ok("scope_bind"),
        "hint" => Ok("hint"),
        "task_hint" => Ok("task_hint"),
        other => Err(format!("the journal row carries an unknown op {other:?}")),
    }
}

/// Read one optional string-list field of an ARGUMENT object: an absent
/// or null key reads as the empty list, a list of text reads as itself,
/// anything else is refused. (The journal-body counterpart is text_list.)
pub(super) fn string_list(value: &Json, key: &str) -> Result<Vec<String>> {
    match value.get(key) {
        Ok(Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                out.push(item.text()?.to_owned());
            }
            Ok(out)
        }
        Ok(Null) | Err(_) => Ok(Vec::new()),
        Ok(_) => Err(format!("the {key} argument must be a list of text")),
    }
}

/// Truncate one note to a byte bound on a character boundary, marking the
/// cut with an ellipsis so a reader can see the payload was bounded.
pub(super) fn truncate_text(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let budget = max.saturating_sub(3);
    let mut out = String::new();
    for character in value.chars() {
        if out.len() + character.len_utf8() > budget {
            break;
        }
        out.push(character);
    }
    out.push_str("...");
    out
}

/// Fold one object's journal into the typed view. The fold re-derives
/// every digest and prev link from the stored bytes; the first row that
/// cannot be re-derived breaks the chain and stops the fold. A missing
/// journal reads as an absent object; a corrupt line is reported, never
/// hidden; rows past a break are not presented as if they could be linked.
pub(super) fn load(object_id: &str) -> Result<ObjectView> {
    journal::validate_key("exploration object id", object_id)?;
    let path = journal::journal_path(object_id)?;
    let scan: Scan = journal::scan_journal(&path)?;
    let seed = journal::chain_seed("exploration-object", object_id);
    let mut view = ObjectView {
        object_id: object_id.to_owned(),
        present: path.is_file(),
        campaign: None,
        nodes: BTreeMap::new(),
        edges: Vec::new(),
        scopes: BTreeMap::new(),
        assets: BTreeMap::new(),
        goals: Vec::new(),
        intent: None,
        planning_wait: None,
        egress: None,
        egress_decisions: Vec::new(),
        shell_sessions: BTreeMap::new(),
        mcp_servers: BTreeMap::new(),
        mcp_servers_pending: BTreeMap::new(),
        tool_specs: BTreeMap::new(),
        tool_specs_pending: BTreeMap::new(),
        scope_binds: BTreeMap::new(),
        hints: Vec::new(),
        task_hints: Vec::new(),
        head: None,
        row_count: 0,
        corrupt_line: scan.corrupt_line,
        torn_tail: scan.torn_tail,
        chain_broken_at: None,
    };
    let mut expected_prev = seed;
    let mut edge_triples: BTreeSet<Edge> = BTreeSet::new();
    for row in &scan.rows {
        let seq = number_field(row, "seq")? as u64;
        // The digest must recompute from the stored bytes, and the prev
        // link must reach the row before it (the seed for the first).
        let stored_digest = text_field(row, "digest")?;
        let recomputed = journal::row_content_digest(row)?;
        if stored_digest != recomputed || text_field(row, "prev")? != expected_prev {
            view.chain_broken_at = Some(seq);
            break;
        }
        expected_prev = stored_digest.clone();
        view.head = Some(stored_digest);
        view.row_count += 1;
        plist::check_deadline()?;
        let at_ms = number_field(row, "at_ms")?;
        let body = row.get("body").map_err(|_| "a journal row carries no body".to_owned())?;
        match op_of(row)? {
            "campaign" => {
                let goal = text_field(body, "goal")?;
                let intent = text_field(body, "intent")?;
                let state = text_field(body, "state")?;
                journal::vocabulary("campaign state", &journal::CAMPAIGN_STATES, &state)?;
                let constraints = text_list(body, "constraints")?;
                view.campaign = Some(Campaign { goal, intent, state, constraints, at_ms });
            }
            "node" => {
                let node_id = text_field(body, "node_id")?;
                let kind = text_field(body, "kind")?;
                let state = text_field(body, "state")?;
                let coverage = text_field(body, "coverage")?;
                journal::vocabulary("node kind", &journal::NODE_KINDS, &kind)?;
                journal::vocabulary("node state", &journal::NODE_STATES, &state)?;
                journal::vocabulary("node coverage", &journal::COVERAGES, &coverage)?;
                let evidence = text_list(body, "evidence")?;
                let note = optional_text(body, "note")?;
                // The last row for a node id wins: an upsert, not an
                // append of a second node.
                view.nodes.insert(
                    node_id,
                    Node { kind, state, coverage, evidence, note, seq },
                );
            }
            "edge" => {
                let from = text_field(body, "from")?;
                let to = text_field(body, "to")?;
                let relation = text_field(body, "relation")?;
                journal::vocabulary("edge relation", &journal::RELATIONS, &relation)?;
                edge_triples.insert(Edge { from, to, relation });
            }
            // The GAP-4 A2 scope row (GAPS §7.3): a company and its
            // entries. The last row for a scope id wins.
            "scope" => {
                let scope_id = text_field(body, "scope_id")?;
                let company = text_field(body, "company")?;
                let entries = text_list(body, "entries")?;
                let reason = text_field(body, "reason")?;
                view.scopes.insert(
                    scope_id,
                    Scope { company, entries, reason, seq },
                );
            }
            // The GAP-4 A2 asset row (GAPS §7.3): the host, its scope
            // binding, attributes, evidence links, the retired flag and
            // the ingest provenance. The last row for a host wins.
            "asset" => {
                let host = text_field(body, "host")?;
                let scope_id = optional_text(body, "scope_id")?;
                let attributes = text_list(body, "attributes")?;
                let evidence = text_list(body, "evidence")?;
                let retired = bool_field(body, "retired")?;
                let source = match body.get("source") {
                    Ok(source_json @ Obj(_)) => Some(Provenance {
                        digest: text_field(source_json, "digest")?,
                        parser: text_field(source_json, "parser")?,
                        at_ms: number_field(source_json, "at_ms")?,
                    }),
                    Ok(Null) | Err(_) => None,
                    Ok(_) => {
                        return Err(
                            "the source field of an asset row must be an object or null".to_owned()
                        )
                    }
                };
                view.assets.insert(
                    host.clone(),
                    Asset {
                        host,
                        scope_id,
                        attributes,
                        evidence,
                        retired,
                        source,
                        seq,
                    },
                );
            }
            // The GAP-4 A5 goals row (GAPS §7.3): the whole goal list in
            // one row. The last goals row wins: its list replaces the
            // prior list, in order.
            "goals" => {
                let goals = match body.get("goals") {
                    Ok(Arr(items)) => {
                        let mut goals = Vec::new();
                        for item in items {
                            let text = text_field(item, "text")?;
                            let acceptance = text_list(item, "acceptance")?;
                            let state = text_field(item, "state")?;
                            journal::vocabulary("goal state", &journal::GOAL_STATES, &state)?;
                            let evidence = text_list(item, "evidence")?;
                            goals.push(Goal { text, acceptance, state, evidence });
                        }
                        goals
                    }
                    Ok(Null) | Err(_) => Vec::new(),
                    Ok(_) => {
                        return Err("the goals field of a goals row must be a list".to_owned())
                    }
                };
                view.goals = goals;
            }
            // The GAP-4 A5 intent row (GAPS §7.3): the declared goal,
            // the class and the anchor node ids. The last row wins.
            "intent" => {
                let goal = text_field(body, "goal")?;
                let class = text_field(body, "class")?;
                journal::vocabulary("intent class", &journal::INTENT_CLASSES, &class)?;
                let anchors = text_list(body, "anchors")?;
                view.intent = Some(Intent { goal, class, anchors, seq });
            }
            // The GAP-4 A5 planning-wait row (GAPS §7.3): the
            // prerequisites, the reason and the optional revisit
            // condition. The last row wins.
            "planning_wait" => {
                let prerequisites = text_list(body, "prerequisites")?;
                let reason = text_field(body, "reason")?;
                let revisit_condition = optional_text(body, "revisit_condition")?;
                view.planning_wait = Some(PlanningWait {
                    prerequisites,
                    reason,
                    revisit_condition,
                    at_ms,
                });
            }
            // The GAP-4 A3 egress policy row (GAPS §7.4): the allowlist,
            // the proxy chain and the attribution reason. One policy per
            // object: the last egress row wins.
            "egress" => {
                let allowlist = text_list(body, "allowlist")?;
                let proxy_chain = match body.get("proxy_chain") {
                    Ok(Arr(items)) => {
                        let mut chain = Vec::new();
                        for item in items {
                            let class = text_field(item, "class")?;
                            journal::vocabulary(
                                "egress proxy class",
                                &journal::EGRESS_PROXY_CLASSES,
                                &class,
                            )?;
                            let endpoint = text_field(item, "endpoint")?;
                            chain.push(ProxyHop { class, endpoint });
                        }
                        chain
                    }
                    Ok(Null) | Err(_) => Vec::new(),
                    Ok(_) => {
                        return Err(
                            "the proxy_chain field of an egress row must be a list".to_owned()
                        )
                    }
                };
                let reason = text_field(body, "reason")?;
                view.egress = Some(EgressPolicy { allowlist, proxy_chain, reason, seq });
            }
            // The GAP-4 A3 egress decision row (GAPS §7.4): the target,
            // the outcome and the reason, with the time the row was
            // appended. Decisions accumulate; the report pages them.
            "egress_decision" => {
                let target = text_field(body, "target")?;
                let outcome = text_field(body, "outcome")?;
                journal::vocabulary(
                    "egress decision outcome",
                    &journal::EGRESS_DECISION_OUTCOMES,
                    &outcome,
                )?;
                let reason = text_field(body, "reason")?;
                view.egress_decisions.push(EgressDecision { target, outcome, reason, at_ms });
            }
            // The GAP-4 A3 shell session row (GAPS §7.1): the handle,
            // the command, the three budgets, the state, the bounded
            // transcript, the bytes consumed, the evidence links of a
            // close and the exit record. The last row for a session id
            // wins.
            "shell_session" => {
                let session_id = text_field(body, "session_id")?;
                let command = text_field(body, "command")?;
                let arguments = text_list(body, "arguments")?;
                let byte_budget = number_field(body, "byte_budget")?;
                let wall_clock_ms = number_field(body, "wall_clock_ms")?;
                let transcript_bytes = number_field(body, "transcript_bytes")?;
                let opened_at_ms = number_field(body, "opened_at_ms")?;
                let state = text_field(body, "state")?;
                journal::vocabulary("shell session state", &journal::SHELL_SESSION_STATES, &state)?;
                let transcript = text_field(body, "transcript")?;
                let bytes_read = number_field(body, "bytes_read")?;
                let evidence = text_list(body, "evidence")?;
                let (exit_state, exit_code) = match body.get("exit") {
                    Ok(exit_json @ Obj(_)) => (
                        optional_text(exit_json, "state")?,
                        match exit_json.get("code") {
                            Ok(Num(raw)) => Some(
                                raw
                                    .parse::<i64>()
                                    .map_err(|_| "the shell session exit code must be a whole number".to_owned())?,
                            ),
                            _ => None,
                        },
                    ),
                    Ok(Null) | Err(_) => (None, None),
                    Ok(_) => {
                        return Err(
                            "the exit field of a shell session row must be an object or null"
                                .to_owned()
                        )
                    }
                };
                view.shell_sessions.insert(
                    session_id.clone(),
                    ShellSession {
                        session_id,
                        command,
                        arguments,
                        byte_budget,
                        wall_clock_ms,
                        transcript_bytes,
                        opened_at_ms,
                        state,
                        transcript,
                        bytes_read,
                        evidence,
                        exit_state,
                        exit_code,
                        seq,
                    },
                );
            }
            // The GAP-4 A3 MCP server row (GAPS §7.2): the server id,
            // the transport, the endpoint fields, the environment, the
            // enabled flag, the proposal token and the registration
            // state. The fold keeps the applied and the proposed rows
            // apart: an applied row clears the pending proposal of its
            // server, so a pending proposal never hides the applied
            // configuration.
            "mcp_server" => {
                let server_id = text_field(body, "server_id")?;
                let transport = text_field(body, "transport")?;
                journal::vocabulary("mcp transport", &journal::MCP_TRANSPORTS, &transport)?;
                let command = optional_text(body, "command")?;
                let arguments = text_list(body, "arguments")?;
                let url = optional_text(body, "url")?;
                let environment = text_list(body, "environment")?;
                let enabled = bool_field(body, "enabled")?;
                let proposal_token = text_field(body, "proposal_token")?;
                let state = text_field(body, "state")?;
                journal::vocabulary("registration state", &journal::REGISTRATION_STATES, &state)?;
                let is_applied = state == "applied";
                let server = McpServer {
                    server_id: server_id.clone(),
                    transport,
                    command,
                    arguments,
                    url,
                    environment,
                    enabled,
                    proposal_token,
                    state,
                    seq,
                };
                if is_applied {
                    view.mcp_servers.insert(server_id.clone(), server);
                    view.mcp_servers_pending.remove(&server_id);
                } else {
                    view.mcp_servers_pending.insert(server_id, server);
                }
            }
            // The GAP-4 A3 tool-spec row (GAPS §7.2): the persisted spec
            // document keyed by the tool id. The same applied/pending
            // split as the server rows: an applied row clears the pending
            // proposal of its tool.
            "tool_spec" => {
                let tool_id = text_field(body, "tool_id")?;
                let spec = match body.get("spec") {
                    Ok(spec) => spec.clone(),
                    Err(_) => return Err("a tool_spec row carries no spec field".to_owned()),
                };
                let proposal_token = text_field(body, "proposal_token")?;
                let state = text_field(body, "state")?;
                journal::vocabulary("registration state", &journal::REGISTRATION_STATES, &state)?;
                let is_applied = state == "applied";
                let tool = ToolSpec {
                    tool_id: tool_id.clone(),
                    spec,
                    proposal_token,
                    state,
                    seq,
                };
                if is_applied {
                    view.tool_specs.insert(tool_id.clone(), tool);
                    view.tool_specs_pending.remove(&tool_id);
                } else {
                    view.tool_specs_pending.insert(tool_id, tool);
                }
            }
            // The GAP-4 A3 scope-bind row (GAPS §7.4): the target kind,
            // the target set, the attribution reason and the plan
            // evidence links. The last row for a bind id wins.
            "scope_bind" => {
                let bind_id = text_field(body, "bind_id")?;
                let kind = text_field(body, "kind")?;
                journal::vocabulary("scope bind kind", &journal::SCOPE_BIND_KINDS, &kind)?;
                let targets = text_list(body, "targets")?;
                let reason = text_field(body, "reason")?;
                let plan_evidence = text_list(body, "plan_evidence")?;
                view.scope_binds.insert(
                    bind_id.clone(),
                    ScopeBind { bind_id, kind, targets, reason, plan_evidence, seq },
                );
            }
            // The GAP-4 A6 hint rows (GAPS §7.2): the operator corrections
            // bound to a node's guidance context and to a task's planning
            // scope. Hints accumulate: every row is kept, in journal order.
            "hint" => {
                let anchor = text_field(body, "node_id")?;
                let text = text_field(body, "text")?;
                let origin = optional_text(body, "origin")?;
                let evidence = text_list(body, "evidence")?;
                view.hints.push(Hint { anchor, text, origin, evidence, seq });
            }
            "task_hint" => {
                let anchor = text_field(body, "task_id")?;
                let text = text_field(body, "text")?;
                let origin = optional_text(body, "origin")?;
                let evidence = text_list(body, "evidence")?;
                view.task_hints.push(Hint { anchor, text, origin, evidence, seq });
            }
            // A lease row inside an object journal is not part of the
            // typed object; the lease journal owns leases. The row is
            // chain-valid and counted, and the fold steps past it. The
            // wildcard is the only remaining op: op_of refuses anything
            // outside the known ops before the fold reaches here.
            _ => {}
        }
    }
    view.edges = edge_triples.into_iter().collect();
    Ok(view)
}

// ---------------------------------------------------------------------------
// The argument helpers every tool shares.
// ---------------------------------------------------------------------------

pub(super) fn required_str(args: &Json, key: &str) -> Result<String> {
    match plist::opt_str(args, key)? {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        _ => Err(format!("{key} is required; the call carries no {key}")),
    }
}

/// The offset and limit of one paged read, bounded by the named caps.
pub(super) fn page_params(args: &Json) -> Result<(i64, i64)> {
    let offset = plist::opt_i64(args, "offset", 0, 0, i64::MAX)?;
    let limit = plist::opt_i64(args, "limit", journal::DEFAULT_PAGE_ROWS, 1, journal::MAX_PAGE_ROWS)?;
    Ok((offset, limit))
}

fn vocabulary_filter(args: &Json, key: &str, allowed: &[&str]) -> Result<Option<String>> {
    match plist::opt_str(args, key)? {
        None => Ok(None),
        Some(value) => {
            journal::vocabulary(key, allowed, value)?;
            Ok(Some(value.to_owned()))
        }
    }
}

pub(super) fn next_offset(offset: i64, limit: i64, total: usize) -> Option<i64> {
    let next = offset + limit;
    if (next as usize) < total {
        Some(next)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// The preview width of the frontier summary inside the overview report:
/// a named bound, so the summary is bounded like every other list.
const FRONTIER_PREVIEW_ROWS: usize = 8;

fn kind_of(node: &Node) -> &str {
    &node.kind
}

fn state_of(node: &Node) -> &str {
    &node.state
}

fn coverage_of(node: &Node) -> &str {
    &node.coverage
}

fn node_row(node_id: &str, node: &Node) -> Json {
    obj(vec![
        ("node_id", s(node_id)),
        ("kind", s(&node.kind)),
        ("state", s(&node.state)),
        ("coverage", s(&node.coverage)),
    ])
}

/// One census dimension: every vocabulary term is counted, zero included,
/// so the report's shape is stable and the absence of a term is reported
/// as a zero, never as a missing key.
fn census(
    nodes: &BTreeMap<String, Node>,
    field: fn(&Node) -> &str,
    vocabulary: &[&str],
) -> Json {
    obj(
        vocabulary
            .iter()
            .map(|term| {
                let count = nodes.values().filter(|node| field(node) == *term).count();
                (*term, n_u64(count as u64))
            })
            .collect::<Vec<(&str, Json)>>(),
    )
}

fn census_edges(edges: &[Edge]) -> Json {
    obj(
        journal::RELATIONS
            .iter()
            .map(|relation| {
                let count = edges.iter().filter(|edge| edge.relation == *relation).count();
                (*relation, n_u64(count as u64))
            })
            .collect::<Vec<(&str, Json)>>(),
    )
}

pub(super) fn campaign_view(campaign: &Option<Campaign>) -> Json {
    match campaign {
        Some(campaign) => obj(vec![
            ("goal", s(&campaign.goal)),
            ("intent", s(&campaign.intent)),
            ("state", s(&campaign.state)),
            ("constraints", strings(&campaign.constraints)),
            ("at_ms", n_i64(campaign.at_ms)),
        ]),
        None => Null,
    }
}

/// explore_overview (GAPS §6 item 25; ARTEX graph_overview, the false
/// friend this family exists to avoid): the counts + frontier summary of
/// one exploration/campaign object. The census is the typed read model's —
/// every vocabulary term counted, zero included — the frontier summary
/// names the uncovered cells, and the chain view names the condition of
/// the journal the object reads from. An absent object reads as absent,
/// never as an error.
pub(super) fn overview(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let view = load(&object_id)?;
    let frontier = view.frontier_nodes();
    let preview: Vec<Json> = frontier
        .iter()
        .take(FRONTIER_PREVIEW_ROWS)
        .map(|(node_id, node)| node_row(node_id, node))
        .collect();
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("campaign", campaign_view(&view.campaign)),
        ("counts", obj(vec![
            ("nodes", n_u64(view.nodes.len() as u64)),
            ("nodes_by_kind", census(&view.nodes, kind_of, &journal::NODE_KINDS)),
            ("nodes_by_state", census(&view.nodes, state_of, &journal::NODE_STATES)),
            ("nodes_by_coverage", census(&view.nodes, coverage_of, &journal::COVERAGES)),
            ("edges", n_u64(view.edges.len() as u64)),
            ("edges_by_relation", census_edges(&view.edges)),
        ])),
        ("frontier", obj(vec![
            ("uncovered", n_u64(frontier.len() as u64)),
            ("first", Arr(preview)),
        ])),
        ("continuations", obj(vec![("paused", n_u64(view.continuation_nodes().len() as u64))])),
        // The GAP-4 A2/A5 inventory census: every dimension counted,
        // zero included, like the node census above.
        ("inventory", obj(vec![
            ("scopes", n_u64(view.scopes.len() as u64)),
            (
                "assets",
                n_u64(view.assets.values().filter(|asset| !asset.retired).count() as u64),
            ),
            (
                "assets_retired",
                n_u64(view.assets.values().filter(|asset| asset.retired).count() as u64),
            ),
            (
                "untested_assets",
                n_u64(
                    view.assets
                        .values()
                        .filter(|asset| !asset.retired && asset.evidence.is_empty())
                        .count() as u64,
                ),
            ),
            ("goals", n_u64(view.goals.len() as u64)),
            ("intent_declared", Bool(view.intent.is_some())),
            // The GAP-4 A6 hint census: every dimension counted, zero
            // included, like every other census dimension here.
            ("hints", n_u64(view.hints.len() as u64)),
            ("task_hints", n_u64(view.task_hints.len() as u64)),
        ])),
        ("planning_wait", match &view.planning_wait {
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
        ("chain", view.chain_view()),
    ]))
}

/// explore_nodes (GAPS §6 item 26; ARTEX get_task_graph): the paged node
/// list of one exploration object — every row carries the node id, kind,
/// state and coverage, ordered by node id — narrowed by the kind, state
/// and coverage filters (each a vocabulary term, refused outside it). The
/// page is bounded by the journal's named caps; the next offset points at
/// the following page or reads null when the list ends. An absent object
/// reads as absent, never as an error.
pub(super) fn nodes(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let kind_filter = vocabulary_filter(args, "kind", &journal::NODE_KINDS)?;
    let state_filter = vocabulary_filter(args, "state", &journal::NODE_STATES)?;
    let coverage_filter = vocabulary_filter(args, "coverage", &journal::COVERAGES)?;
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    let matched: Vec<Json> = view
        .nodes
        .iter()
        .filter(|(_, node)| {
            kind_filter.as_deref().map_or(true, |term| node.kind == term)
                && state_filter.as_deref().map_or(true, |term| node.state == term)
                && coverage_filter.as_deref().map_or(true, |term| node.coverage == term)
        })
        .map(|(node_id, node)| node_row(node_id, node))
        .collect();
    let total = matched.len();
    let page: Vec<Json> = matched.into_iter().skip(offset as usize).take(limit as usize).collect();
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("total", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("nodes", Arr(page)),
        ("chain", view.chain_view()),
    ]))
}

/// One edge in the object model's own vocabulary.
pub(super) fn edge_json(edge: &Edge) -> Json {
    obj(vec![
        ("from", s(&edge.from)),
        ("to", s(&edge.to)),
        ("relation", s(&edge.relation)),
    ])
}

/// One hint row as it reads from the chain (GAP-4 A6): the correction
/// text, the origin that gave it (null when the call named none), the
/// evidence links and the journal sequence that fixes its position.
pub(super) fn hint_json(hint: &Hint) -> Json {
    obj(vec![
        ("anchor", s(&hint.anchor)),
        ("text", s(&hint.text)),
        ("origin", match &hint.origin {
            Some(origin) => s(origin),
            None => Null,
        }),
        ("evidence", strings(&hint.evidence)),
        ("seq", n_u64(hint.seq)),
    ])
}

/// The hint rows of one object folded to one anchor, in journal order
/// (GAP-4 A6): the readback leg that makes a correction discoverable on
/// the next read of the anchor it binds to.
pub(super) fn hints_for(hints: &[Hint], anchor: &str) -> Vec<Json> {
    hints
        .iter()
        .filter(|hint| hint.anchor == anchor)
        .map(hint_json)
        .collect()
}

/// explore_node (GAPS §6 item 27; ARTEX node_detail AND
/// get_task_node_detail — one function covering both surfaces, ADJUDICATION
/// Ruling 4): one node of one exploration object — its kind, state,
/// coverage, evidence links, and the note that carries a blocking
/// condition or an ingested finding payload (Ruling 2 binds findings to
/// nodes; there is no separate findings entity) — plus the edges that
/// arrive at and depart from it, in the object model's from/to/relation
/// vocabulary. A node the object does not carry reads as not found, never
/// as an error; an object with no journal reads as absent.
pub(super) fn node_detail(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let node_id = required_str(args, "node_id")?;
    let view = load(&object_id)?;
    let node_view = match view.nodes.get(&node_id) {
        Some(node) => obj(vec![
            ("node_id", s(&node_id)),
            ("kind", s(&node.kind)),
            ("state", s(&node.state)),
            ("coverage", s(&node.coverage)),
            ("evidence", strings(&node.evidence)),
            ("note", match &node.note {
                Some(note) => s(note),
                None => Null,
            }),
            ("seq", n_u64(node.seq)),
        ]),
        None => Null,
    };
    let edges_in: Vec<Json> = view.edges.iter().filter(|edge| edge.to == node_id).map(edge_json).collect();
    let edges_out: Vec<Json> = view.edges.iter().filter(|edge| edge.from == node_id).map(edge_json).collect();
    // The GAP-4 A6 readback leg: the operator hints bound to this node,
    // read back from the chain, so a correction is discoverable on the
    // next read of the node's guidance context.
    let hints: Vec<Json> = hints_for(&view.hints, &node_id);
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("found", Bool(view.nodes.contains_key(&node_id))),
        ("node", node_view),
        ("edges_in", Arr(edges_in)),
        ("edges_out", Arr(edges_out)),
        ("hints", Arr(hints)),
        ("chain", view.chain_view()),
    ]))
}

/// explore_edges (GAPS §6 item 28 — the ONE row of the family with no
/// direct ARTEX equivalent, split out of node detail so explore_node stays
/// a thin object): the paged edge list of one exploration object, ordered
/// by (from, to, relation) and narrowed by the relation filter (a
/// vocabulary term, refused outside it). An absent object reads as absent,
/// never as an error.
pub(super) fn edges(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let relation_filter = vocabulary_filter(args, "relation", &journal::RELATIONS)?;
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    let matched: Vec<Json> = view
        .edges
        .iter()
        .filter(|edge| relation_filter.as_deref().map_or(true, |term| edge.relation == term))
        .map(edge_json)
        .collect();
    let total = matched.len();
    let page: Vec<Json> = matched.into_iter().skip(offset as usize).take(limit as usize).collect();
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("total", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("edges", Arr(page)),
        ("chain", view.chain_view()),
    ]))
}

/// explore_frontier (GAPS §6 item 29; ARTEX artex_get_task_frontier): the
/// uncovered-frontier report — the nodes whose coverage is none and whose
/// state is still live work (open, active, paused or blocked), ordered by
/// node id and bounded to one page. Done and dropped nodes leave the
/// frontier even when their coverage reads none; the report never refuses
/// (an uncovered cell is what it is FOR), and an absent object reads as
/// absent.
pub(super) fn frontier(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    let frontier = view.frontier_nodes();
    let total = frontier.len();
    let rows: Vec<Json> = frontier
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(node_id, node)| node_row(node_id, node))
        .collect();
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("uncovered", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("rows", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

/// explore_continuations (GAPS §6 item 30; ARTEX
/// list_planning_continuations): the branches of one exploration object
/// that are paused awaiting continuation — each row carries the node's
/// kind, state and coverage, the blocking condition from its note (a
/// paused branch without one reads as none), and the nodes whose spawns
/// edge points at it, so a caller sees who is waiting on it — ordered by
/// node id and bounded to one page. An absent object reads as absent,
/// never as an error.
pub(super) fn continuations(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    let paused = view.continuation_nodes();
    let total = paused.len();
    let rows: Vec<Json> = paused
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(node_id, node)| {
            let parents: Vec<String> = view.spawned_by(node_id).into_iter().map(str::to_owned).collect();
            obj(vec![
                ("node_id", s(node_id)),
                ("kind", s(&node.kind)),
                ("state", s(&node.state)),
                ("coverage", s(&node.coverage)),
                ("note", match &node.note {
                    Some(note) => s(note),
                    None => Null,
                }),
                ("spawned_by", strings(&parents)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("paused", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("rows", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

/// explore_brief (GAPS §6 item 31; ARTEX task_brief): the per-task brief
/// renderer — the campaign goal, intent, state and constraints, the task's
/// own state, coverage, evidence and note, and the known state around it
/// (the uncovered frontier, the paused continuations, and the edges the
/// task carries). This is a RENDERER over the live object: every call
/// folds the journal again, so the brief never goes stale the way a
/// one-shot emit would. A task the object does not carry reads as not
/// found; an object with no journal reads as absent.
pub(super) fn brief(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let node_id = required_str(args, "node_id")?;
    let view = load(&object_id)?;
    let brief = view.nodes.get(&node_id).map(|node| {
        // The GAP-4 A6 readback leg: the strategic hints injected into
        // this task's planning scope, read back from the chain, so a
        // correction is discoverable on the task's next planning read.
        let task_hints: Vec<Json> = hints_for(&view.task_hints, &node_id);
        obj(vec![
            ("campaign", campaign_view(&view.campaign)),
            ("task", obj(vec![
                ("node_id", s(&node_id)),
                ("kind", s(&node.kind)),
                ("state", s(&node.state)),
                ("coverage", s(&node.coverage)),
                ("evidence", strings(&node.evidence)),
                ("note", match &node.note {
                    Some(note) => s(note),
                    None => Null,
                }),
                ("seq", n_u64(node.seq)),
            ])),
            ("task_hints", Arr(task_hints)),
            ("known_state", obj(vec![
                ("uncovered_frontier", n_u64(view.frontier_nodes().len() as u64)),
                ("paused_continuations", n_u64(view.continuation_nodes().len() as u64)),
                (
                    "edges",
                    Arr(view.edges.iter().filter(|edge| edge.from == node_id).map(edge_json).collect()),
                ),
            ])),
        ])
    });
    Ok(obj(vec![
        ("object", s(&view.object_id)),
        ("present", Bool(view.present)),
        ("found", Bool(view.nodes.contains_key(&node_id))),
        ("brief", brief.unwrap_or(Null)),
        ("chain", view.chain_view()),
    ]))
}