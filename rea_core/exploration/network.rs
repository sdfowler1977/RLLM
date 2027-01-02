//! The GAP-4 A3 lane: the network-control hooks and target binding, over
//! the ONE exploration journal store (§7.4 — no second store). The
//! egress policy and its decisions, the bounded shell sessions (§7.1),
//! the propose-then-apply MCP and tool-spec registrations (§7.2) and the
//! scope binds ride the same per-object journal as the A2/A5 rows: one
//! store, one hash chain, one fold. Every write validates at the journal
//! boundary and returns the appended row's digest; every read folds the
//! chain and reports the chain state beside it.
//!
//! The family is the safe form of ARTEX artex_get_task_egress, shell_open,
//! create_mcp, update_mcp, update_custom_tool and add_task_scope (the
//! citations are re-pinned on the lane card). REA's shape: a registration
//! is a recorded configuration, never a live-registry mutation — REA's wire
//! surface is fixed at build time — and a shell session is a deadline with
//! three budgets, not an unbounded exec.

use super::journal;
use super::journal::{ProxyHop, ShellSessionRow};
use super::object::{
    load, next_offset, page_params, required_str, string_list, truncate_text, EgressPolicy,
    McpServer, ScopeBind, ShellSession, ToolSpec,
};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Obj};
use crate::plist::{self, n_i64, n_u64, obj, s, strings};
use crate::Result;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// The live session registry (GAPS §7.1).
//
// A session is a deadline, not an unbounded exec. The child runs under
// three budgets — the byte budget stops the reader stream (backpressure:
// the child's writes block on the full pipe), the wall-clock deadline is
// enforced at every observation (the lease-term precedent: a term lapses
// without a worker — the next call kills the child and reports expired),
// and the transcript bound caps the record. The registry follows the
// instrumentation.rs sessions() precedent: a process-wide directory of
// Arc<Mutex<...>> handles, locked only to look a session up, never held
// across a wait.
// ---------------------------------------------------------------------------

/// The merged output stream of one session: the bytes the reader threads
/// have claimed from the child's pipes, against the shared byte budget.
struct StreamSink {
    buffer: Vec<u8>,
    claimed: usize,
    budget: usize,
    budget_hit: bool,
}

/// One live shell session. The child, its stdin, the merged stream sink,
/// the reader acks, the budgets and the current state. The state is the
/// vocabulary of journal.rs: open, exhausted, expired, closed.
struct LiveSession {
    pid: u32,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    sink: Arc<Mutex<StreamSink>>,
    done: mpsc::Receiver<()>,
    opened_at_ms: i64,
    byte_budget: i64,
    wall_clock_ms: i64,
    transcript_bytes: i64,
    delivered: usize,
    state: String,
    exit_record: Option<(String, Option<i64>)>,
}

fn sessions() -> &'static Mutex<BTreeMap<String, Arc<Mutex<LiveSession>>>> {
    static SESSIONS: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<LiveSession>>>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The session the caller named, with the registry lock released — the
/// instrumentation.rs session_handle precedent.
fn session_handle(session_id: &str) -> Option<Arc<Mutex<LiveSession>>> {
    let registry = sessions().lock().unwrap_or_else(|poison| poison.into_inner());
    registry.get(session_id).cloned()
}

/// The fresh session id: the proc_trace fresh_id shape (nanoseconds as
/// hex) under the session prefix.
fn fresh_session_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or(0);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&nanos.to_le_bytes()[..8]);
    let mut hex = String::with_capacity(16);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("shell-{hex}")
}

/// One reader thread: read the child's stream and claim the bytes against
/// the shared byte budget. When the budget is reached the reader stops
/// here; the child's next write blocks on the full pipe (backpressure).
/// The reader acks on the done channel when its stream ends, so a close
/// can join it with a bounded wait.
fn spawn_reader(stream: impl Read + Send + 'static, sink: Arc<Mutex<StreamSink>>, ack: mpsc::Sender<()>) {
    std::thread::spawn(move || {
        let mut stream = stream;
        let mut chunk = [0u8; 4096];
        loop {
            let read = match stream.read(&mut chunk) {
                Ok(read) => read,
                Err(_) => break,
            };
            if read == 0 {
                break;
            }
            let mut sink = sink.lock().unwrap_or_else(|poison| poison.into_inner());
            let room = sink.budget.saturating_sub(sink.claimed);
            let take = read.min(room);
            sink.buffer.extend_from_slice(&chunk[..take]);
            sink.claimed += take;
            if take < read {
                // The byte budget is reached. The unread tail of this
                // chunk is over the budget and is not claimed.
                sink.budget_hit = true;
                break;
            }
        }
        let _ = ack.send(());
    });
}

/// The exit record of one terminated child: the wait status decoded
/// honestly — `exited` when the child carries an exit code, `killed` when
/// a signal stopped it.
fn exit_state_of(status: &std::process::ExitStatus) -> String {
    match status.code() {
        Some(_) => "exited".to_owned(),
        None => "killed".to_owned(),
    }
}

/// Kill the live child (if it is still running) and reap it, returning the
/// exit record. A child that already terminated at this point is reaped
/// with its own status, never relabelled as a kill.
fn kill(live: &mut LiveSession) -> (String, Option<i64>) {
    let Some(mut child) = live.child.take() else {
        return ("killed".to_owned(), None);
    };
    if let Ok(Some(status)) = child.try_wait() {
        live.stdin = None;
        return (exit_state_of(&status), status.code().map(|code| code as i64));
    }
    let _ = child.kill();
    match child.wait() {
        Ok(status) => (exit_state_of(&status), status.code().map(|code| code as i64)),
        Err(_) => ("killed".to_owned(), None),
    }
}

/// Reap the child when it has terminated on its own, returning the exit
/// record. A running child reads as no record, never as an error.
fn reap(live: &mut LiveSession) -> Option<(String, Option<i64>)> {
    let child = live.child.as_mut()?;
    match child.try_wait() {
        Ok(Some(status)) => {
            live.child = None;
            live.stdin = None;
            Some((exit_state_of(&status), status.code().map(|code| code as i64)))
        }
        Ok(None) => None,
        Err(_) => {
            live.child = None;
            live.stdin = None;
            Some(("killed".to_owned(), None))
        }
    }
}

/// One observation of a live session: enforce the wall-clock deadline
/// (kill + expired), the byte budget (exhausted) and reap a child that
/// terminated on its own. The first exit record is kept; later
/// observations never relabel it.
fn observe(live: &mut LiveSession) {
    if live.state == "closed" {
        return;
    }
    if live.exit_record.is_none() {
        let now = journal::now_ms();
        if now > live.opened_at_ms.saturating_add(live.wall_clock_ms) {
            live.exit_record = Some(kill(live));
            live.state = "expired".to_owned();
        }
    }
    if live.state == "open" {
        let budget_hit = live
            .sink
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .budget_hit;
        if budget_hit {
            live.state = "exhausted".to_owned();
        }
    }
    if live.exit_record.is_none() {
        if let Some(record) = reap(live) {
            live.exit_record = Some(record);
        }
    }
}

/// The bounded settle of one observation: poll for a short window until
/// the merged stream stops growing (the build_computer precedent: a
/// bounded poll, never an unbounded park). The window is named and small;
/// a session that never grows settles at the quiet threshold.
fn settle(live: &LiveSession) {
    let sink = live.sink.lock().unwrap_or_else(|poison| poison.into_inner());
    let mut last_len = sink.buffer.len();
    drop(sink);
    let mut quiet = 0u32;
    let mut waited = 0u64;
    while waited < journal::SHELL_SETTLE_MS {
        std::thread::sleep(Duration::from_millis(25));
        waited += 25;
        let len = live
            .sink
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .buffer
            .len();
        if len == last_len {
            quiet += 1;
            if quiet >= 2 {
                break;
            }
        } else {
            quiet = 0;
            last_len = len;
        }
    }
}

// ---------------------------------------------------------------------------
// The argument helpers the lane shares.
// ---------------------------------------------------------------------------

/// Read one optional boolean argument: absent or null reads as the
/// default, a boolean reads as itself, anything else is refused.
fn opt_bool_default(args: &Json, key: &str, default: bool) -> Result<bool> {
    match args.get(key) {
        Ok(Bool(value)) => Ok(*value),
        Ok(Null) | Err(_) => Ok(default),
        Ok(_) => Err(format!("the {key} argument must be a boolean")),
    }
}

/// Whether one argument key carries a value at all (absent or null reads
/// as absent). The egress tool distinguishes "report only" from "write".
fn argument_present(args: &Json, key: &str) -> bool {
    !matches!(args.get(key), Ok(Null) | Err(_))
}

/// The content-addressed proposal token (GAPS §7.2): the product's
/// canonical digest over the proposal envelope. The token addresses the
/// proposed bytes; an apply reads the payload back from the journal and
/// never restates it.
fn proposal_token(object_id: &str, operation: &str, id: &str, payload: &Json) -> String {
    let envelope = obj(vec![
        ("object_id", s(object_id)),
        ("operation", s(operation)),
        ("id", s(id)),
        ("payload", payload.clone()),
    ]);
    crate::evidence_bundle::canonical_digest(&envelope)
}

// ---------------------------------------------------------------------------
// The row reporters.
// ---------------------------------------------------------------------------

fn egress_policy_json(policy: &EgressPolicy) -> Json {
    obj(vec![
        ("allowlist", strings(&policy.allowlist)),
        (
            "proxy_chain",
            Arr(
                policy
                    .proxy_chain
                    .iter()
                    .map(|hop| {
                        obj(vec![("class", s(&hop.class)), ("endpoint", s(&hop.endpoint))])
                    })
                    .collect(),
            ),
        ),
        ("reason", s(&policy.reason)),
    ])
}

fn egress_decision_json(decision: &super::object::EgressDecision) -> Json {
    obj(vec![
        ("target", s(&decision.target)),
        ("outcome", s(&decision.outcome)),
        ("reason", s(&decision.reason)),
        ("at_ms", n_i64(decision.at_ms)),
    ])
}

fn shell_session_json(session: &ShellSession) -> Json {
    obj(vec![
        ("session_id", s(&session.session_id)),
        ("command", s(&session.command)),
        ("arguments", strings(&session.arguments)),
        ("byte_budget", n_i64(session.byte_budget)),
        ("wall_clock_ms", n_i64(session.wall_clock_ms)),
        ("transcript_bytes", n_i64(session.transcript_bytes)),
        ("opened_at_ms", n_i64(session.opened_at_ms)),
        ("state", s(&session.state)),
        ("transcript", s(&session.transcript)),
        ("bytes_read", n_i64(session.bytes_read)),
        ("evidence", strings(&session.evidence)),
        (
            "exit",
            match &session.exit_state {
                Some(state) => obj(vec![
                    ("state", s(state)),
                    (
                        "code",
                        match session.exit_code {
                            Some(code) => n_i64(code),
                            None => Null,
                        },
                    ),
                ]),
                None => Null,
            },
        ),
    ])
}

fn mcp_server_json(server: &McpServer) -> Json {
    obj(vec![
        ("server_id", s(&server.server_id)),
        ("transport", s(&server.transport)),
        (
            "command",
            match &server.command {
                Some(command) => s(command),
                None => Null,
            },
        ),
        ("arguments", strings(&server.arguments)),
        (
            "url",
            match &server.url {
                Some(url) => s(url),
                None => Null,
            },
        ),
        ("environment", strings(&server.environment)),
        ("enabled", Bool(server.enabled)),
        ("proposal_token", s(&server.proposal_token)),
        ("state", s(&server.state)),
    ])
}

fn tool_spec_json(tool: &ToolSpec) -> Json {
    obj(vec![
        ("tool_id", s(&tool.tool_id)),
        ("spec", tool.spec.clone()),
        ("proposal_token", s(&tool.proposal_token)),
        ("state", s(&tool.state)),
    ])
}

fn scope_bind_json(bind: &ScopeBind) -> Json {
    obj(vec![
        ("bind_id", s(&bind.bind_id)),
        ("kind", s(&bind.kind)),
        ("targets", strings(&bind.targets)),
        ("reason", s(&bind.reason)),
        ("plan_evidence", strings(&bind.plan_evidence)),
    ])
}

// ---------------------------------------------------------------------------
// task_egress (GAPS §6 item 12; ARTEX artex_get_task_egress,
// cmd/artex-mcp-server/main.go:231/:359 re-pinned at ff32d3df).
// ---------------------------------------------------------------------------

/// The proxy chain argument: a list of (class, endpoint) objects. The
/// class is the bounded vocabulary (all_proxy, socks5 — the ARTEX
/// ALL_PROXY + SOCKS5 proxy chain classes re-derived for REA).
fn read_proxy_chain(args: &Json) -> Result<Vec<ProxyHop>> {
    let items = match args.get("proxy_chain") {
        Ok(Arr(items)) => items.clone(),
        Ok(Null) | Err(_) => return Ok(Vec::new()),
        Ok(_) => return Err("the proxy_chain argument must be a list".to_owned()),
    };
    let mut chain = Vec::new();
    for item in &items {
        let class = journal::field_text(item, "class")?;
        journal::vocabulary("egress proxy class", &journal::EGRESS_PROXY_CLASSES, &class)?;
        let endpoint = journal::field_text(item, "endpoint")?;
        chain.push(ProxyHop { class, endpoint });
    }
    Ok(chain)
}

/// task_egress: report the campaign egress policy — the allowlist, the
/// proxy chain and the recorded decisions — and, when the call carries a
/// policy or a decision payload, upsert the policy or append the decision
/// first. REA has no egress concept upstream of this: the row shape is
/// defined here (lane card), one policy row per object (last row wins)
/// plus append-only decision rows. Absent object reads as absent policy,
/// never as an error.
pub(super) fn task_egress(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    // The digest of the last appended row: the policy row or the decision
    // row, never a restatement of the write.
    let mut last_digest: Option<String> = None;
    let wants_policy =
        argument_present(args, "allowlist") || argument_present(args, "proxy_chain") || argument_present(args, "reason");
    if wants_policy {
        let reason = required_str(args, "reason")?;
        let allowlist = string_list(args, "allowlist")?;
        let proxy_chain = read_proxy_chain(args)?;
        last_digest = Some(journal::put_egress(&object_id, &allowlist, &proxy_chain, &reason)?);
    }
    let wants_decision = argument_present(args, "decision_target")
        || argument_present(args, "decision_outcome")
        || argument_present(args, "decision_reason");
    if wants_decision {
        let target = required_str(args, "decision_target")?;
        let outcome = required_str(args, "decision_outcome")?;
        let reason = required_str(args, "decision_reason")?;
        journal::vocabulary("egress decision outcome", &journal::EGRESS_DECISION_OUTCOMES, &outcome)?;
        last_digest = Some(journal::append_egress_decision(&object_id, &target, &outcome, &reason)?);
    }
    let after = load(&object_id)?;
    let (offset, limit) = page_params(args)?;
    let total = after.egress_decisions.len();
    let decisions: Vec<Json> = after
        .egress_decisions
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(egress_decision_json)
        .collect();
    Ok(obj(vec![
        ("object", s(&object_id)),
        (
            "policy",
            match &after.egress {
                Some(policy) => egress_policy_json(policy),
                None => Null,
            },
        ),
        ("decisions", Arr(decisions)),
        ("decision_total", n_u64(total as u64)),
        (
            "next_offset",
            match next_offset(offset, limit, total) {
                Some(next) => n_i64(next),
                None => Null,
            },
        ),
        (
            "digest",
            match &last_digest {
                Some(digest) => s(digest),
                None => Null,
            },
        ),
        ("chain", after.chain_view()),
    ]))
}

// ---------------------------------------------------------------------------
// task_shell_open (GAPS §7.1; ARTEX shell_open,
// agent/sandbox_shell.go:391 re-pinned at ff32d3df).
// ---------------------------------------------------------------------------

/// The bounded transcript of one live session: the merged stream, lossy
/// decoded and capped by the session's own transcript bound (the
/// truncate_text precedent marks the cut with an ellipsis).
fn live_transcript(live: &LiveSession) -> String {
    let sink = live.sink.lock().unwrap_or_else(|poison| poison.into_inner());
    let text = String::from_utf8_lossy(&sink.buffer).into_owned();
    truncate_text(&text, live.transcript_bytes as usize)
}

/// Persist one observation of a live session: the state, the bounded
/// transcript and the bytes read come from the live observation; the
/// command, arguments, budgets, open time and the existing evidence links
/// come from the folded row (last-row-wins upsert, journal history kept).
fn persist_session(
    object_id: &str,
    session_id: &str,
    live: &LiveSession,
) -> Result<()> {
    let view = load(object_id)?;
    let Some(session) = view.shell_sessions.get(session_id) else {
        return Err(format!(
            "the shell session {session_id:?} carries no journal row"
        ));
    };
    let bytes_read = live
        .sink
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .claimed as i64;
    let row = ShellSessionRow {
        session_id: session_id.to_owned(),
        command: session.command.clone(),
        arguments: session.arguments.clone(),
        byte_budget: session.byte_budget,
        wall_clock_ms: session.wall_clock_ms,
        transcript_bytes: session.transcript_bytes,
        opened_at_ms: session.opened_at_ms,
        state: live.state.clone(),
        transcript: live_transcript(live),
        bytes_read,
        evidence: session.evidence.clone(),
        exit_state: live.exit_record.as_ref().map(|(state, _)| state.clone()),
        exit_code: live.exit_record.as_ref().and_then(|(_, code)| *code),
    };
    journal::put_shell_session(object_id, &row)?;
    Ok(())
}

/// Open one bounded shell session: start the child under its three
/// budgets, spawn the reader threads, append the open row and register the
/// handle. The report is the folded row read back from the chain.
fn open_session(object_id: &str, args: &Json) -> Result<Json> {
    let command = required_str(args, "command")?;
    let arguments = string_list(args, "arguments")?;
    let byte_budget = plist::opt_i64(
        args,
        "byte_budget",
        journal::DEFAULT_SHELL_BYTE_BUDGET,
        1,
        journal::MAX_SHELL_BYTE_BUDGET,
    )?;
    let wall_clock_ms = plist::opt_i64(
        args,
        "wall_clock_ms",
        journal::DEFAULT_SHELL_WALL_CLOCK_MS,
        1,
        journal::MAX_SHELL_WALL_CLOCK_MS,
    )?;
    let transcript_bytes = plist::opt_i64(
        args,
        "transcript_bytes",
        journal::DEFAULT_SHELL_TRANSCRIPT_BYTES,
        1,
        journal::MAX_SHELL_TRANSCRIPT_BYTES,
    )?;
    let mut child = Command::new(&command)
        .args(&arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("the shell command {command:?} could not be started: {error}"))?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or("the shell child carried no stdout pipe")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("the shell child carried no stderr pipe")?;
    let stdin = child
        .stdin
        .take()
        .ok_or("the shell child carried no stdin pipe")?;
    let session_id = fresh_session_id();
    let sink = Arc::new(Mutex::new(StreamSink {
        buffer: Vec::new(),
        claimed: 0,
        budget: byte_budget as usize,
        budget_hit: false,
    }));
    let (ack, done) = mpsc::channel();
    spawn_reader(stdout, Arc::clone(&sink), ack.clone());
    spawn_reader(stderr, Arc::clone(&sink), ack.clone());
    drop(ack);
    let opened_at_ms = journal::now_ms();
    let row = ShellSessionRow {
        session_id: session_id.clone(),
        command: command.to_owned(),
        arguments: arguments.clone(),
        byte_budget,
        wall_clock_ms,
        transcript_bytes,
        opened_at_ms,
        state: "open".to_owned(),
        transcript: String::new(),
        bytes_read: 0,
        evidence: Vec::new(),
        exit_state: None,
        exit_code: None,
    };
    let digest = match journal::put_shell_session(object_id, &row) {
        Ok(digest) => digest,
        Err(error) => {
            // The journal refused the open: the child is killed, never
            // orphaned behind a refused row.
            let mut live = LiveSession {
                pid,
                child: Some(child),
                stdin: Some(stdin),
                sink,
                done,
                opened_at_ms,
                byte_budget,
                wall_clock_ms,
                transcript_bytes,
                delivered: 0,
                state: "open".to_owned(),
                exit_record: None,
            };
            let _ = kill(&mut live);
            return Err(error);
        }
    };
    sessions()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(
            session_id.clone(),
            Arc::new(Mutex::new(LiveSession {
                pid,
                child: Some(child),
                stdin: Some(stdin),
                sink,
                done,
                opened_at_ms,
                byte_budget,
                wall_clock_ms,
                transcript_bytes,
                delivered: 0,
                state: "open".to_owned(),
                exit_record: None,
            })),
        );
    let after = load(object_id)?;
    let session = after
        .shell_sessions
        .get(&session_id)
        .cloned()
        .expect("the appended shell session row must fold");
    Ok(obj(vec![
        ("object", s(object_id)),
        ("opened", Bool(true)),
        ("session", shell_session_json(&session)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// One interaction (or a bare status observation) of a live session:
/// settle the bounded window, write the input when one is given, enforce
/// the budgets, persist the observation and report the output delta since
/// the last report.
fn interact_session(object_id: &str, session_id: &str, args: &Json) -> Result<Json> {
    let input = plist::opt_str(args, "input")?;
    let Some(live_arc) = session_handle(session_id) else {
        return Err(format!(
            "the shell session {session_id:?} is not live; a closed session carries its evidence in the journal"
        ));
    };
    let mut live = live_arc.lock().unwrap_or_else(|poison| poison.into_inner());
    settle(&live);
    if let Some(input) = input {
        if let Some(stdin) = live.stdin.as_mut() {
            let _ = stdin.write_all(input.as_bytes());
            let _ = stdin.flush();
        }
        settle(&live);
    }
    observe(&mut live);
    persist_session(object_id, session_id, &mut live)?;
    let (delta_len, output, output_truncated) = {
        let sink = live.sink.lock().unwrap_or_else(|poison| poison.into_inner());
        let delta: Vec<u8> = if live.delivered < sink.buffer.len() {
            sink.buffer[live.delivered..].to_vec()
        } else {
            Vec::new()
        };
        let text = String::from_utf8_lossy(&delta).into_owned();
        let output_truncated = text.len() > live.transcript_bytes as usize;
        (delta.len(), truncate_text(&text, live.transcript_bytes as usize), output_truncated)
    };
    live.delivered += delta_len;
    let after = load(object_id)?;
    let session = after
        .shell_sessions
        .get(session_id)
        .cloned()
        .expect("the persisted shell session row must fold");
    Ok(obj(vec![
        ("object", s(object_id)),
        ("session", shell_session_json(&session)),
        ("output", s(&output)),
        ("output_truncated", Bool(output_truncated)),
        ("bytes_read", n_i64(session.bytes_read)),
        ("chain", after.chain_view()),
    ]))
}

/// The evidence environment of a shell session: the product's own process
/// environment (the proc_trace process_environment shape).
fn shell_environment() -> Json {
    let platform = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "win32"
    } else {
        "unknown"
    };
    let architecture = std::env::consts::ARCH;
    obj(vec![
        ("id", s(&format!("{platform}-{architecture}"))),
        ("platform", s(platform)),
        ("architecture", s(architecture)),
        ("isolation", s("process")),
    ])
}

/// Close one live session: enforce the budgets, kill the child, join the
/// reader threads with a bounded wait, create and retain the Evidence
/// record of the close, append the closed row carrying the evidence link
/// and drop the handle. The evidence link lands in the session row — the
/// record is immutable and content-addressed; the journal keeps the chain.
fn close_session(object_id: &str, session_id: &str) -> Result<Json> {
    let Some(live_arc) = session_handle(session_id) else {
        return Err(format!(
            "the shell session {session_id:?} is not live; a closed session carries its evidence in the journal"
        ));
    };
    let mut live = live_arc.lock().unwrap_or_else(|poison| poison.into_inner());
    observe(&mut live);
    if live.exit_record.is_none() {
        live.exit_record = Some(kill(&mut live));
    }
    // Join the reader threads with a bounded wait: they ack when their
    // stream ends. A reader that does not join is reported, never hidden.
    let mut acks = 0usize;
    let mut waited = 0u64;
    while acks < 2 && waited < journal::SHELL_READER_JOIN_MS {
        match live.done.recv_timeout(Duration::from_millis(50)) {
            Ok(()) => acks += 1,
            Err(mpsc::RecvTimeoutError::Timeout) => waited += 50,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let readers_joined = acks == 2;
    let state_before_close = live.state.clone();
    let bytes_read = live
        .sink
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .claimed as i64;
    let transcript = live_transcript(&live);
    let exit_record = live.exit_record.clone();
    live.state = "closed".to_owned();
    // The folded row before the close append: the command, the arguments
    // and the evidence links the closed row carries forward.
    let before = load(object_id)?;
    let Some(session) = before.shell_sessions.get(session_id) else {
        return Err(format!(
            "the shell session {session_id:?} carries no journal row"
        ));
    };
    let command = session.command.clone();
    let arguments = session.arguments.clone();
    let mut evidence = session.evidence.clone();
    let record = crate::evidence_bundle::create_evidence_record(
        obj(vec![
            (
                "identity",
                obj(vec![
                    ("kind", s("process")),
                    ("pid", n_u64(live.pid as u64)),
                    ("start_time", s(&session.opened_at_ms.to_string())),
                    ("executable_sha256", Null),
                ]),
            ),
            ("name", Null),
            ("local_path", Null),
        ]),
        obj(vec![
            ("id", s("rea-shell-session")),
            ("name", s("REA bounded shell session")),
            ("version", s("1")),
        ]),
        "rea.shell-session",
        "task_shell_open",
        obj(vec![
            ("object_id", s(object_id)),
            ("session_id", s(session_id)),
            ("command", s(&command)),
            ("argument_count", n_u64(arguments.len() as u64)),
            ("byte_budget", n_i64(session.byte_budget)),
            ("wall_clock_ms", n_i64(session.wall_clock_ms)),
            ("transcript_bytes", n_i64(session.transcript_bytes)),
            ("opened_at_ms", n_i64(session.opened_at_ms)),
        ]),
        obj(vec![
            ("session_id", s(session_id)),
            ("state", s(&state_before_close)),
            ("bytes_read", n_i64(bytes_read)),
            ("transcript", s(&transcript)),
            (
                "exit",
                match &exit_record {
                    Some((state, code)) => obj(vec![
                        ("state", s(state)),
                        (
                            "code",
                            match code {
                                Some(code) => n_i64(*code),
                                None => Null,
                            },
                        ),
                    ]),
                    None => Null,
                },
            ),
        ]),
        obj(vec![
            ("session_id", s(session_id)),
            ("command", s(&command)),
            (
                "exit_state",
                match &exit_record {
                    Some((state, _)) => s(state),
                    None => Null,
                },
            ),
            (
                "exit_code",
                match &exit_record {
                    Some((_, Some(code))) => n_i64(*code),
                    _ => Null,
                },
            ),
            ("bytes_read", n_i64(bytes_read)),
            ("readers_joined", Bool(readers_joined)),
        ]),
        "observed",
        "controlled-replay",
        shell_environment(),
        vec![
            "The transcript is bounded by the session's transcript byte bound; output past the bound is not represented.".into(),
            "The byte budget stops the reader stream; output the child wrote past the budget is not claimed.".into(),
            "The exit record is reconstructed from the child's wait status; the signal that stopped a killed child is not decoded.".into(),
        ],
    )?;
    let evidence_id = record
        .get("evidence_id")
        .map_err(|_| "the shell session Evidence record has no ID".to_owned())?
        .text()
        .map_err(|_| "the shell session Evidence record has no ID".to_owned())?
        .to_owned();
    crate::evidence_bundle::retain_session_evidence(vec![record], Vec::new())?;
    evidence.push(evidence_id.clone());
    let row = ShellSessionRow {
        session_id: session_id.to_owned(),
        command: command.clone(),
        arguments,
        byte_budget: session.byte_budget,
        wall_clock_ms: session.wall_clock_ms,
        transcript_bytes: session.transcript_bytes,
        opened_at_ms: session.opened_at_ms,
        state: "closed".to_owned(),
        transcript,
        bytes_read,
        evidence,
        exit_state: exit_record.as_ref().map(|(state, _)| state.clone()),
        exit_code: exit_record.as_ref().and_then(|(_, code)| *code),
    };
    let digest = journal::put_shell_session(object_id, &row)?;
    sessions()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .remove(session_id);
    let after = load(object_id)?;
    let closed = after
        .shell_sessions
        .get(session_id)
        .cloned()
        .expect("the appended closed shell session row must fold");
    Ok(obj(vec![
        ("object", s(object_id)),
        ("operation", s("close")),
        ("session", shell_session_json(&closed)),
        ("evidence_id", s(&evidence_id)),
        ("readers_joined", Bool(readers_joined)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// task_shell_open: the bounded persistent shell of GAPS §7.1 — one tool
/// carrying the whole session lifecycle by its arguments. Without a
/// session_id it OPENS a session (command, arguments, the three budgets);
/// with a session_id and close it CLOSES the session (evidence on close);
/// with a session_id and input it INTERACTS (write stdin, settle, report
/// the delta); with a session_id alone it reports the session status. The
/// handle addresses the session; the journal carries every state.
pub(super) fn task_shell_open(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let session_id = match plist::opt_str(args, "session_id")? {
        Some(session_id) => session_id.to_owned(),
        None => return open_session(&object_id, args),
    };
    if opt_bool_default(args, "close", false)? {
        close_session(&object_id, &session_id)
    } else {
        interact_session(&object_id, &session_id, args)
    }
}

// ---------------------------------------------------------------------------
// mcp_register / mcp_update / custom_tool_update (GAPS §7.2; ARTEX
// create_mcp server/platform_tools.go:364, update_mcp :385,
// update_custom_tool :240 — re-pinned at ff32d3df).
// ---------------------------------------------------------------------------

/// Which registration family an apply resolves.
enum RegistrationKind {
    Server,
    ToolSpec,
}

/// Apply one proposal by its token (GAPS §7.2): the token addresses the
/// proposed bytes; the payload is read back from the folded pending row
/// (never restated by the caller) and re-appended as the applied row. The
/// fold keeps the applied and the proposed rows apart, so the applied row
/// clears the pending proposal of its key.
fn apply_registration(object_id: &str, token: &str, kind: RegistrationKind) -> Result<Json> {
    journal::validate_text("proposal token", token)?;
    let view = load(object_id)?;
    match kind {
        RegistrationKind::Server => {
            let Some(server) = view
                .mcp_servers_pending
                .values()
                .find(|server| server.proposal_token == token)
                .cloned()
            else {
                return Err(format!(
                    "no pending mcp server proposal carries the token {token:?}"
                ));
            };
            let digest = journal::put_mcp_server(
                object_id,
                &server.server_id,
                &server.transport,
                server.command.as_deref(),
                &server.arguments,
                server.url.as_deref(),
                &server.environment,
                server.enabled,
                &server.proposal_token,
                "applied",
            )?;
            let after = load(object_id)?;
            let applied = after
                .mcp_servers
                .get(&server.server_id)
                .cloned()
                .expect("the applied server row must fold");
            Ok(obj(vec![
                ("object", s(object_id)),
                ("operation", s("apply")),
                ("proposal_token", s(token)),
                ("server", mcp_server_json(&applied)),
                ("digest", s(&digest)),
                ("chain", after.chain_view()),
            ]))
        }
        RegistrationKind::ToolSpec => {
            let Some(tool) = view
                .tool_specs_pending
                .values()
                .find(|tool| tool.proposal_token == token)
                .cloned()
            else {
                return Err(format!(
                    "no pending tool spec proposal carries the token {token:?}"
                ));
            };
            let digest =
                journal::put_tool_spec(object_id, &tool.tool_id, &tool.spec, &tool.proposal_token, "applied")?;
            let after = load(object_id)?;
            let applied = after
                .tool_specs
                .get(&tool.tool_id)
                .cloned()
                .expect("the applied tool spec row must fold");
            Ok(obj(vec![
                ("object", s(object_id)),
                ("operation", s("apply")),
                ("proposal_token", s(token)),
                ("tool_spec", tool_spec_json(&applied)),
                ("digest", s(&digest)),
                ("chain", after.chain_view()),
            ]))
        }
    }
}

/// The server configuration payload of a propose call: the transport, the
/// endpoint fields, the environment and the enabled flag. Validated at the
/// journal boundary by put_mcp_server (the transport decides which
/// endpoint fields are legal).
fn read_server_payload(args: &Json) -> Result<(String, Option<String>, Vec<String>, Option<String>, Vec<String>, bool)> {
    let transport = required_str(args, "transport")?;
    journal::vocabulary("mcp transport", &journal::MCP_TRANSPORTS, &transport)?;
    let command = plist::opt_str(args, "command")?.map(str::to_owned);
    let arguments = string_list(args, "arguments")?;
    let url = plist::opt_str(args, "url")?.map(str::to_owned);
    let environment = string_list(args, "environment")?;
    let enabled = opt_bool_default(args, "enabled", true)?;
    Ok((transport, command, arguments, url, environment, enabled))
}

/// The propose report of one server proposal.
fn server_proposal_report(
    object_id: &str,
    server_id: &str,
    token: &str,
    digest: &str,
) -> Result<Json> {
    let after = load(object_id)?;
    let server = after
        .mcp_servers_pending
        .get(server_id)
        .cloned()
        .expect("the proposed server row must fold");
    Ok(obj(vec![
        ("object", s(object_id)),
        ("operation", s("propose")),
        ("proposal_token", s(token)),
        ("server", mcp_server_json(&server)),
        ("digest", s(digest)),
        ("chain", after.chain_view()),
        (
            "hint",
            s("the proposal is recorded, not live: call the same tool again with the proposal_token to apply it (GAPS §7.2)"),
        ),
    ]))
}

/// mcp_register: propose a NEW MCP server registration (GAPS §7.2). The
/// proposal is a journal row (state=proposed) addressed by a
/// content-addressed token; the apply re-appends the proposed payload as
/// the applied row. REA's wire surface is fixed at build time, so a
/// registered server is a recorded configuration, never a live-registry
/// mutation. An id that already carries an applied registration is
/// refused — mcp_update changes an applied registration.
pub(super) fn mcp_register(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    if let Some(token) = plist::opt_str(args, "proposal_token")? {
        return apply_registration(&object_id, token, RegistrationKind::Server);
    }
    let server_id = required_str(args, "server_id")?;
    let before = load(&object_id)?;
    if before.mcp_servers.contains_key(&server_id) {
        return Err(format!(
            "the mcp server {server_id:?} already carries an applied registration; use mcp_update to change an applied registration"
        ));
    }
    let (transport, command, arguments, url, environment, enabled) = read_server_payload(args)?;
    let payload = obj(vec![
        ("transport", s(&transport)),
        (
            "command",
            match &command {
                Some(command) => s(command),
                None => Null,
            },
        ),
        ("arguments", strings(&arguments)),
        (
            "url",
            match &url {
                Some(url) => s(url),
                None => Null,
            },
        ),
        ("environment", strings(&environment)),
        ("enabled", Bool(enabled)),
    ]);
    let token = proposal_token(&object_id, "mcp_server", &server_id, &payload);
    let digest = journal::put_mcp_server(
        &object_id,
        &server_id,
        &transport,
        command.as_deref(),
        &arguments,
        url.as_deref(),
        &environment,
        enabled,
        &token,
        "proposed",
    )?;
    server_proposal_report(&object_id, &server_id, &token, &digest)
}

/// mcp_update: propose a change to an APPLIED MCP server registration
/// (GAPS §7.2). The same propose-then-apply shape as mcp_register: the
/// new configuration is a journal row (state=proposed) addressed by a
/// token, and the apply re-appends it as the applied row. An id that
/// carries no applied registration is refused — mcp_register proposes one.
pub(super) fn mcp_update(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    if let Some(token) = plist::opt_str(args, "proposal_token")? {
        return apply_registration(&object_id, token, RegistrationKind::Server);
    }
    let server_id = required_str(args, "server_id")?;
    let before = load(&object_id)?;
    if !before.mcp_servers.contains_key(&server_id) {
        return Err(format!(
            "the mcp server {server_id:?} carries no applied registration; use mcp_register to propose one"
        ));
    }
    let (transport, command, arguments, url, environment, enabled) = read_server_payload(args)?;
    let payload = obj(vec![
        ("transport", s(&transport)),
        (
            "command",
            match &command {
                Some(command) => s(command),
                None => Null,
            },
        ),
        ("arguments", strings(&arguments)),
        (
            "url",
            match &url {
                Some(url) => s(url),
                None => Null,
            },
        ),
        ("environment", strings(&environment)),
        ("enabled", Bool(enabled)),
    ]);
    let token = proposal_token(&object_id, "mcp_server", &server_id, &payload);
    let digest = journal::put_mcp_server(
        &object_id,
        &server_id,
        &transport,
        command.as_deref(),
        &arguments,
        url.as_deref(),
        &environment,
        enabled,
        &token,
        "proposed",
    )?;
    server_proposal_report(&object_id, &server_id, &token, &digest)
}

/// custom_tool_update: propose a change to a persisted custom tool SPEC
/// document (GAPS §7.2; ARTEX update_custom_tool updates the persisted
/// spec, not a live tool — REA keeps that shape). The spec is a JSON
/// object recorded as a journal row (state=proposed) addressed by a
/// token; the apply re-appends it as the applied row. A tool id that names
/// a shipped catalog tool is refused: REA's built-in specs are emitted by
/// the product, never rewritten by a custom spec.
pub(super) fn custom_tool_update(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    if let Some(token) = plist::opt_str(args, "proposal_token")? {
        return apply_registration(&object_id, token, RegistrationKind::ToolSpec);
    }
    let tool_id = required_str(args, "tool_id")?;
    if crate::mcp_server::catalog_contains(&tool_id) {
        return Err(format!(
            "the tool {tool_id:?} is a shipped catalog tool; its spec is emitted by the product, not rewritten by a custom spec"
        ));
    }
    let spec = match args.get("spec") {
        Ok(spec) => spec.clone(),
        Err(_) => return Err("a custom tool update carries no spec document".to_owned()),
    };
    if !matches!(spec, Obj(_)) {
        return Err("the spec document must be a JSON object".to_owned());
    }
    let token = proposal_token(&object_id, "tool_spec", &tool_id, &spec);
    let digest = journal::put_tool_spec(&object_id, &tool_id, &spec, &token, "proposed")?;
    let after = load(&object_id)?;
    let tool = after
        .tool_specs_pending
        .get(&tool_id)
        .cloned()
        .expect("the proposed tool spec row must fold");
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("operation", s("propose")),
        ("proposal_token", s(&token)),
        ("tool_spec", tool_spec_json(&tool)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
        (
            "hint",
            s("the proposal is recorded, not live: call the same tool again with the proposal_token to apply it (GAPS §7.2)"),
        ),
    ]))
}

// ---------------------------------------------------------------------------
// task_bind_scope (GAPS §6 item 13; ARTEX add_task_scope,
// agent/tools_insert.go:517 re-pinned at ff32d3df).
// ---------------------------------------------------------------------------

/// task_bind_scope: persist a target set / device class onto the campaign
/// object (GAPS §7.4). The bind row carries the target kind (the bounded
/// vocabulary, one device class added for REA), the target set, the
/// attribution reason and the optional plan evidence links that compose
/// with the plan tools — plan_class_access PRODUCES a plan, this PERSISTS
/// the scope (the §7.5 false-friend clause binds: nothing overloads the
/// program graph). The default bind id is content-addressed over the kind
/// and the target set, so re-adding the same scope merges rather than
/// forks; an explicit bind_id upserts by itself.
pub(super) fn task_bind_scope(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let kind = required_str(args, "kind")?;
    journal::vocabulary("scope bind kind", &journal::SCOPE_BIND_KINDS, &kind)?;
    let targets = string_list(args, "targets")?;
    if targets.is_empty() {
        return Err(
            "the scope bind carries no targets; a bind with an empty target set binds nothing"
                .to_owned(),
        );
    }
    let reason = required_str(args, "reason")?;
    let plan_evidence = string_list(args, "plan_evidence")?;
    let bind_id = match plist::opt_str(args, "bind_id")? {
        Some(bind_id) => bind_id.to_owned(),
        None => {
            let mut canonical = kind.to_owned();
            canonical.push('|');
            for target in &targets {
                canonical.push_str(target);
                canonical.push('|');
            }
            let digest = plist::sha256(canonical.as_bytes());
            format!("{kind}-{}", &digest[..16])
        }
    };
    let before = load(&object_id)?;
    let existing = before.scope_binds.contains_key(&bind_id);
    let digest = journal::put_scope_bind(&object_id, &bind_id, &kind, &targets, &reason, &plan_evidence)?;
    let after = load(&object_id)?;
    let bind = after
        .scope_binds
        .get(&bind_id)
        .cloned()
        .expect("the appended scope bind row must fold");
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("bind", scope_bind_json(&bind)),
        ("created", Bool(!existing)),
        ("merged", Bool(existing)),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}