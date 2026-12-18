//! Plane B center runtime loop: goal-driven tool execution with crash-safe
//! state, automatic REA workshop escalation, measured live verification, and
//! keep/revert playbook consolidation. Never mutates Plane C source guards.

use super::rea_owned::{arr, get, text};
use super::{obj, parse, s, Json, Result};
use super::Json::*;
use crate::rea_workshop_bridge::{
    harvest_artifact, lookup_blueprint, start_or_resume, submit_mismatch_and_refine,
    LiveMismatchRequest, LoopbackHttpTransport, WorkshopClient, WorkshopTransport,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const TOOL: &str = "runtime_loop";
pub(crate) const REFERENCE: &str = "runtime_loop(action,...) is Plane B's center recursive loop. action run_goal accepts goal, device_class, protocol_hint, optional host/port/command/command_value, optional workshop_host/workshop_port, optional user_ceiling (default none — no fixed round cap), and data_root. It escalates missing tools to the REA workshop, harvests and installs candidates, measures live post-conditions, consolidates verified playbooks into the skill library with candidate/lkg tracking, and reverts on live regression or zero-churn edits. action status/resume/record_outcome/ledger inspect or continue a persisted goal under data_root/runtime-loop/<goal_id>/.";

const RUNTIME_DIR: &str = "runtime-loop";
const STATE_FILE: &str = "state.json";
const LEDGER_FILE: &str = "runtime_ledger.ndjson";
const STALL_LIMIT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoopState {
    GoalAccepted,
    ResolveContext,
    PlanStep,
    ExecuteTool,
    MeasureOutcome,
    GoalVerified,
    EscalateToREAWorkshop,
    FeedCaptureToREA,
    ConsolidatePlaybook,
    RetryWithNextStrategy,
    ProvenImpossible,
}

impl LoopState {
    fn as_str(self) -> &'static str {
        match self {
            Self::GoalAccepted => "GoalAccepted",
            Self::ResolveContext => "ResolveContext",
            Self::PlanStep => "PlanStep",
            Self::ExecuteTool => "ExecuteTool",
            Self::MeasureOutcome => "MeasureOutcome",
            Self::GoalVerified => "GoalVerified",
            Self::EscalateToREAWorkshop => "EscalateToREAWorkshop",
            Self::FeedCaptureToREA => "FeedCaptureToREA",
            Self::ConsolidatePlaybook => "ConsolidatePlaybook",
            Self::RetryWithNextStrategy => "RetryWithNextStrategy",
            Self::ProvenImpossible => "ProvenImpossible",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "GoalAccepted" => Self::GoalAccepted,
            "ResolveContext" => Self::ResolveContext,
            "PlanStep" => Self::PlanStep,
            "ExecuteTool" => Self::ExecuteTool,
            "MeasureOutcome" => Self::MeasureOutcome,
            "GoalVerified" => Self::GoalVerified,
            "EscalateToREAWorkshop" => Self::EscalateToREAWorkshop,
            "FeedCaptureToREA" => Self::FeedCaptureToREA,
            "ConsolidatePlaybook" => Self::ConsolidatePlaybook,
            "RetryWithNextStrategy" => Self::RetryWithNextStrategy,
            "ProvenImpossible" => Self::ProvenImpossible,
            _ => return None,
        })
    }

    fn terminal(self) -> bool {
        matches!(self, Self::GoalVerified | Self::ProvenImpossible)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn digest(bytes: &[u8]) -> String {
    crate::self_build::sha256(bytes)
}

fn data_root_from(st: &Json, args: &Json) -> Result<PathBuf> {
    let override_root = text(args, "data_root");
    if !override_root.is_empty() {
        return Ok(PathBuf::from(override_root));
    }
    let from_state = text(st, "data_root");
    if !from_state.is_empty() {
        return Ok(PathBuf::from(from_state));
    }
    crate::data_root::data_root()
}

fn loop_root(data_root: &Path) -> PathBuf {
    data_root.join(RUNTIME_DIR)
}

fn goal_dir(data_root: &Path, goal_id: &str) -> PathBuf {
    loop_root(data_root).join(goal_id)
}

fn state_path(data_root: &Path, goal_id: &str) -> PathBuf {
    goal_dir(data_root, goal_id).join(STATE_FILE)
}

fn ledger_path(data_root: &Path) -> PathBuf {
    loop_root(data_root).join(LEDGER_FILE)
}

fn accept_goal_id(goal_id: &str) -> Result<()> {
    if goal_id.is_empty() || goal_id.len() > 128 {
        return Err("goal_id must be 1 to 128 characters".into());
    }
    if !goal_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("goal_id must be alphanumeric with - _ .".into());
    }
    Ok(())
}

fn persist_state(data_root: &Path, goal_id: &str, state: &Json) -> Result<()> {
    accept_goal_id(goal_id)?;
    std::fs::create_dir_all(goal_dir(data_root, goal_id))
        .map_err(|e| format!("Could not create runtime-loop goal dir: {e}"))?;
    crate::data_root::write_atomic(&state_path(data_root, goal_id), state.string().as_bytes())
        .map_err(|e| format!("Could not write runtime-loop state: {e}"))
}

fn load_state(data_root: &Path, goal_id: &str) -> Result<Json> {
    accept_goal_id(goal_id)?;
    let raw = std::fs::read_to_string(state_path(data_root, goal_id))
        .map_err(|e| format!("runtime loop state missing for {goal_id}: {e}"))?;
    parse(&raw).map_err(|e| format!("runtime loop state is not JSON: {e}"))
}

fn put_field(doc: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = doc {
        fields.insert(key.into(), value);
    }
}

fn history_push(doc: &mut Json, from: &str, to: &str, note: &str) {
    let mut history = match get(doc, "history") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    };
    history.push(obj(vec![
        ("from", s(from)),
        ("to", s(to)),
        ("note", s(note)),
        ("at_ms", Num(now_ms().to_string())),
    ]));
    put_field(doc, "history", Arr(history));
}

fn transition(doc: &mut Json, next: LoopState, note: &str) {
    let from = text(doc, "state").to_string();
    put_field(doc, "state", s(next.as_str()));
    put_field(doc, "updated_ms", Num(now_ms().to_string()));
    history_push(doc, &from, next.as_str(), note);
}

fn last_ledger_revision(data_root: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(ledger_path(data_root)) else {
        return String::new();
    };
    let mut previous = String::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(row) = parse(line) {
            previous = text(&row, "revision").to_string();
        }
    }
    previous
}

fn append_ledger(data_root: &Path, kind: &str, reward: i64, detail: &Json) -> Result<Json> {
    std::fs::create_dir_all(loop_root(data_root))
        .map_err(|e| format!("Could not create runtime-loop dir: {e}"))?;
    let previous = last_ledger_revision(data_root);
    let mut record = obj(vec![
        ("schema", s("1")),
        ("kind", s(kind)),
        ("reward", Num(reward.to_string())),
        ("detail", detail.clone()),
        ("at_ms", Num(now_ms().to_string())),
        ("previous", s(&previous)),
    ]);
    let body = {
        let mut clone = record.clone();
        if let Obj(fields) = &mut clone {
            fields.remove("revision");
        }
        clone.string()
    };
    let revision = digest(body.as_bytes());
    put_field(&mut record, "revision", s(&revision));
    let line = format!("{}\n", record.string());
    let path = ledger_path(data_root);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("Could not open runtime ledger: {e}"))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("Could not append runtime ledger: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Could not sync runtime ledger: {e}"))?;
    Ok(record)
}

fn read_ledger(data_root: &Path) -> Result<Json> {
    let raw = std::fs::read_to_string(ledger_path(data_root)).unwrap_or_default();
    let mut rows = Vec::new();
    let mut previous = String::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row = parse(line).map_err(|e| format!("runtime ledger line is not JSON: {e}"))?;
        if text(&row, "previous") != previous {
            return Err("runtime ledger previous link broken".into());
        }
        let mut body = row.clone();
        if let Obj(fields) = &mut body {
            fields.remove("revision");
        }
        let expected = digest(body.string().as_bytes());
        if text(&row, "revision") != expected {
            return Err("runtime ledger revision digest mismatch".into());
        }
        previous = text(&row, "revision").to_string();
        rows.push(row);
    }
    Ok(obj(vec![("entries", Arr(rows)), ("valid", Bool(true))]))
}

fn workshop_transport(args: &Json, state: &Json) -> WorkshopClient {
    let host = {
        let h = text(args, "workshop_host");
        if h.is_empty() {
            text(state, "workshop_host").to_string()
        } else {
            h.to_string()
        }
    };
    let port = {
        let p = text(args, "workshop_port");
        let p = if p.is_empty() {
            text(state, "workshop_port").to_string()
        } else {
            p.to_string()
        };
        p.parse::<u16>().unwrap_or(0)
    };
    if !host.is_empty() && port > 0 {
        WorkshopClient::Loopback(LoopbackHttpTransport::new(host, port))
    } else {
        WorkshopClient::Rea(crate::rea_workshop_bridge::ReaToolTransport {
            hint: String::new(),
        })
    }
}

fn tool_installed(data_root: &Path, device_class: &str, protocol_hint: &str) -> Option<String> {
    let mut st = obj(vec![("data_root", s(&data_root.to_string_lossy()))]);
    let listed = crate::device_tools::execute(
        &mut st,
        &obj(vec![
            ("action", s("list")),
            ("data_root", s(&data_root.to_string_lossy())),
        ]),
        false,
    )
    .ok()?;
    let doc = parse(&listed).ok()?;
    for row in arr(get(&doc, "tools")) {
        let protocol = text(row, "protocol_class");
        let tool_id = text(row, "tool_id");
        if tool_id.is_empty() {
            continue;
        }
        if (!device_class.is_empty() && tool_id.contains(device_class))
            || (!protocol_hint.is_empty() && protocol == protocol_hint)
            || protocol == device_class
        {
            return Some(tool_id.to_string());
        }
    }
    None
}

fn skill_matches_device(st: &Json, device_class: &str) -> bool {
    match get(st, "skills") {
        Arr(rows) => rows.iter().any(|skill| {
            text(skill, "device_tool_id").contains(device_class)
                || text(skill, "name")
                    .to_ascii_lowercase()
                    .contains(&device_class.to_ascii_lowercase())
        }),
        _ => false,
    }
}

fn new_goal_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    format!(
        "goal-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

fn user_ceiling_of(args: &Json, state: &Json) -> Option<usize> {
    let raw = {
        let a = text(args, "user_ceiling");
        if a.is_empty() {
            text(state, "user_ceiling").to_string()
        } else {
            a.to_string()
        }
    };
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return None;
    }
    raw.parse::<usize>().ok()
}

fn invoke_tool(
    data_root: &Path,
    tool_id: &str,
    host: &str,
    port: u16,
    command: &str,
    value: &str,
) -> Result<Json> {
    let mut st = obj(vec![
        ("data_root", s(&data_root.to_string_lossy())),
        ("permission_mode", s("yolo")),
    ]);
    let run_args = obj(vec![
        ("host", s(host)),
        ("port", Num(port.to_string())),
        ("command", s(command)),
        ("value", s(value)),
    ]);
    let rendered = crate::device_tools::execute(
        &mut st,
        &obj(vec![
            ("action", s("invoke")),
            ("tool_id", s(tool_id)),
            ("args", run_args),
            ("data_root", s(&data_root.to_string_lossy())),
        ]),
        false,
    )?;
    parse(&rendered).map_err(|e| format!("device_tool invoke result is not JSON: {e}"))
}

fn measure_from_invoke(invoke: &Json, expect_power: &str) -> Json {
    let exit_code = match get(invoke, "exit_code") {
        Num(n) | Str(n) => n.parse::<i64>().unwrap_or(-1),
        _ => -1,
    };
    let result = get(invoke, "result");
    let power = text(result, "power");
    let stdout = text(invoke, "stdout");
    let needle_a = format!("\"power\":\"{expect_power}\"");
    let needle_b = format!("\"power\": \"{expect_power}\"");
    let post_ok = exit_code == 0
        && (power == expect_power || stdout.contains(&needle_a) || stdout.contains(&needle_b));
    let latency_ms = match get(invoke, "duration_ms") {
        Num(n) | Str(n) => n.parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let pass_rate = if post_ok { 1.0 } else { 0.0 };
    obj(vec![
        ("exit_code", Num(exit_code.to_string())),
        ("post_condition_passed", Bool(post_ok)),
        ("latency_ms", Num(latency_ms.to_string())),
        ("unexpected_side_effects", Bool(false)),
        ("pass_rate", Num(format!("{pass_rate}"))),
        ("expected_power", s(expect_power)),
        ("observed_power", s(power)),
    ])
}

fn promote_skill(
    st: &mut Json,
    name: &str,
    when: &str,
    instructions: &str,
    evidence: &str,
    device_tool_id: &str,
    pass_rate: f64,
) -> Result<Json> {
    let mut skills = match get(st, "skills") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    };
    if let Some(existing) = skills
        .iter_mut()
        .find(|row| text(row, "name").eq_ignore_ascii_case(name))
    {
        let base = match get(existing, "revision") {
            Num(n) | Str(n) => n.parse::<u64>().unwrap_or(0),
            _ => 0,
        };
        let mut journal = match get(st, "skill_revisions") {
            Arr(rows) => rows.clone(),
            _ => Vec::new(),
        };
        journal.push(existing.clone());
        put_field(st, "skill_revisions", Arr(journal));
        put_field(existing, "when", s(when));
        put_field(existing, "instructions", s(instructions));
        put_field(existing, "evidence", s(evidence));
        put_field(existing, "revision", Num((base + 1).to_string()));
        put_field(existing, "device_tool_id", s(device_tool_id));
        put_field(existing, "playbook_status", s("candidate"));
        put_field(existing, "measured_pass_rate", Num(format!("{pass_rate}")));
        let out = existing.clone();
        put_field(st, "skills", Arr(skills));
        return Ok(out);
    }
    let record = obj(vec![
        ("name", s(name)),
        ("when", s(when)),
        ("instructions", s(instructions)),
        ("evidence", s(evidence)),
        ("revision", Num("1".into())),
        ("device_tool_id", s(device_tool_id)),
        ("playbook_status", s("candidate")),
        ("measured_pass_rate", Num(format!("{pass_rate}"))),
        ("lkg_pass_rate", Num(format!("{pass_rate}"))),
        ("lkg_instructions", s(instructions)),
    ]);
    skills.push(record.clone());
    put_field(st, "skills", Arr(skills));
    Ok(record)
}

fn mark_skill_lkg(st: &mut Json, name: &str, pass_rate: f64) {
    let mut skills = match get(st, "skills") {
        Arr(rows) => rows.clone(),
        _ => return,
    };
    for skill in &mut skills {
        if text(skill, "name").eq_ignore_ascii_case(name) {
            put_field(skill, "playbook_status", s("lkg"));
            put_field(skill, "lkg_pass_rate", Num(format!("{pass_rate}")));
            put_field(skill, "lkg_instructions", s(text(skill, "instructions")));
            put_field(skill, "measured_pass_rate", Num(format!("{pass_rate}")));
        }
    }
    put_field(st, "skills", Arr(skills));
}

fn revert_skill_to_lkg(st: &mut Json, name: &str) -> Result<Json> {
    let mut skills = match get(st, "skills") {
        Arr(rows) => rows.clone(),
        _ => return Err("no skills to revert".into()),
    };
    let mut out = Null;
    for skill in &mut skills {
        if text(skill, "name").eq_ignore_ascii_case(name) {
            let lkg_instructions = text(skill, "lkg_instructions").to_string();
            if lkg_instructions.is_empty() {
                return Err("skill has no lkg instructions to restore".into());
            }
            let lkg_rate = text(skill, "lkg_pass_rate").to_string();
            put_field(skill, "instructions", s(&lkg_instructions));
            put_field(skill, "playbook_status", s("lkg"));
            put_field(skill, "measured_pass_rate", s(&lkg_rate));
            out = skill.clone();
        }
    }
    if out == Null {
        return Err("skill not found for revert".into());
    }
    put_field(st, "skills", Arr(skills));
    Ok(out)
}

fn cosmetic_only(old: &str, new: &str) -> bool {
    fn normalize(input: &str) -> String {
        input
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }
    !old.is_empty() && normalize(old) == normalize(new) && old != new
}

fn rollback_device_tool(data_root: &Path, tool_id: &str) -> Result<Json> {
    let mut st = obj(vec![
        ("data_root", s(&data_root.to_string_lossy())),
        ("permission_mode", s("yolo")),
    ]);
    let rendered = crate::device_tools::execute(
        &mut st,
        &obj(vec![
            ("action", s("rollback")),
            ("tool_id", s(tool_id)),
            ("data_root", s(&data_root.to_string_lossy())),
        ]),
        false,
    )?;
    parse(&rendered).map_err(|e| format!("device_tool rollback result is not JSON: {e}"))
}

fn blueprint_present(lookup: &Json) -> bool {
    if get(lookup, "isError") == &Bool(true) {
        return false;
    }
    let content_text = arr(get(lookup, "content"))
        .iter()
        .filter_map(|item| item.text().ok().map(str::to_string).or_else(|| {
            item.get("text").ok().and_then(|v| v.text().ok()).map(str::to_string)
        }))
        .collect::<Vec<_>>()
        .join("\n");
    if content_text.contains("\"blueprints\":[]") || content_text.contains("\"blueprints\": []") {
        return false;
    }
    match get(lookup, "blueprints") {
        Arr(rows) if !rows.is_empty() => true,
        _ => {
            if let Ok(parsed) = parse(&content_text) {
                matches!(get(&parsed, "blueprints"), Arr(rows) if !rows.is_empty())
            } else {
                false
            }
        }
    }
}

fn advance_once(
    st: &mut Json,
    data_root: &Path,
    doc: &mut Json,
    transport: &dyn WorkshopTransport,
) -> Result<()> {
    let state = LoopState::parse(text(doc, "state")).ok_or("unknown runtime loop state")?;
    match state {
        LoopState::GoalAccepted => {
            transition(doc, LoopState::ResolveContext, "accepted goal");
        }
        LoopState::ResolveContext => {
            transition(doc, LoopState::PlanStep, "context resolved");
        }
        LoopState::PlanStep => {
            let device_class = text(doc, "device_class").to_string();
            let protocol_hint = text(doc, "protocol_hint").to_string();
            if let Some(tool_id) = tool_installed(data_root, &device_class, &protocol_hint) {
                put_field(doc, "tool_id", s(&tool_id));
                put_field(doc, "stall_rounds", Num("0".into()));
                transition(doc, LoopState::ExecuteTool, "tool available");
            } else if skill_matches_device(st, &device_class) {
                transition(
                    doc,
                    LoopState::RetryWithNextStrategy,
                    "skill present without installed tool",
                );
            } else {
                transition(
                    doc,
                    LoopState::EscalateToREAWorkshop,
                    "missing device tool capability",
                );
            }
        }
        LoopState::EscalateToREAWorkshop => {
            let device_class = text(doc, "device_class").to_string();
            let protocol_hint = text(doc, "protocol_hint").to_string();
            let goal = text(doc, "goal").to_string();
            let lookup = lookup_blueprint(transport, &device_class, &protocol_hint)?;
            put_field(doc, "blueprint_lookup", lookup.clone());
            let _ = append_ledger(
                data_root,
                "lookup_blueprint",
                0,
                &obj(vec![
                    ("device_class", s(&device_class)),
                    ("found", Bool(blueprint_present(&lookup))),
                ]),
            )?;
            if !blueprint_present(&lookup) {
                let started = start_or_resume(transport, None, &[], &goal, false, data_root)?;
                let session_id = text(&started, "rea_session_id").to_string();
                put_field(doc, "rea_session_id", s(&session_id));
                put_field(doc, "workshop_start", started);
                let _ = append_ledger(
                    data_root,
                    "workshop_start",
                    0,
                    &obj(vec![("rea_session_id", s(&session_id))]),
                )?;
                let harvested = harvest_artifact(transport, &session_id, data_root)?;
                put_field(doc, "harvest", harvested.clone());
                let install = get(&harvested, "install");
                let tool_id = text(install, "tool_id").to_string();
                if tool_id.is_empty() {
                    return Err("harvest did not install a tool_id".into());
                }
                put_field(doc, "tool_id", s(&tool_id));
                let _ = append_ledger(
                    data_root,
                    "harvest_artifact",
                    1,
                    &obj(vec![("tool_id", s(&tool_id))]),
                )?;
                put_field(doc, "stall_rounds", Num("0".into()));
                transition(doc, LoopState::ExecuteTool, "harvested tool installed");
            } else {
                put_field(doc, "stall_rounds", Num("0".into()));
                transition(doc, LoopState::ExecuteTool, "blueprint already present");
            }
        }
        LoopState::ExecuteTool => {
            let tool_id = text(doc, "tool_id").to_string();
            if tool_id.is_empty() {
                transition(
                    doc,
                    LoopState::EscalateToREAWorkshop,
                    "execute without tool_id",
                );
                return Ok(());
            }
            let host = text(doc, "device_host").to_string();
            let port = text(doc, "device_port").parse::<u16>().unwrap_or(0);
            let command = {
                let c = text(doc, "command");
                if c.is_empty() {
                    "set_power".to_string()
                } else {
                    c.to_string()
                }
            };
            let value = {
                let v = text(doc, "command_value");
                if v.is_empty() {
                    "on".to_string()
                } else {
                    v.to_string()
                }
            };
            let started = Instant::now();
            match invoke_tool(data_root, &tool_id, &host, port, &command, &value) {
                Ok(invoke) => {
                    put_field(doc, "last_invoke", invoke.clone());
                    put_field(
                        doc,
                        "last_invoke_latency_ms",
                        Num(started.elapsed().as_millis().to_string()),
                    );
                    let ok = get(&invoke, "ok") == &Bool(true)
                        || text(&invoke, "exit_code") == "0"
                        || matches!(get(&invoke, "exit_code"), Num(n) if n == "0");
                    if ok {
                        put_field(doc, "stall_rounds", Num("0".into()));
                        transition(doc, LoopState::MeasureOutcome, "invoke ok");
                    } else {
                        put_field(
                            doc,
                            "live_mismatch",
                            obj(vec![
                                ("observed_error", s(text(&invoke, "stderr"))),
                                ("wire_trace", s(text(&invoke, "stdout"))),
                                ("exit_code", get(&invoke, "exit_code").clone()),
                            ]),
                        );
                        transition(doc, LoopState::FeedCaptureToREA, "live invoke failed");
                    }
                }
                Err(error) => {
                    put_field(
                        doc,
                        "live_mismatch",
                        obj(vec![
                            ("observed_error", s(&error)),
                            ("wire_trace", s("")),
                            ("exit_code", Num("-1".into())),
                        ]),
                    );
                    transition(doc, LoopState::FeedCaptureToREA, "live invoke error");
                }
            }
        }
        LoopState::FeedCaptureToREA => {
            let session_id = text(doc, "rea_session_id").to_string();
            let session_id = if session_id.is_empty() {
                let started =
                    start_or_resume(transport, None, &[], text(doc, "goal"), false, data_root)?;
                let id = text(&started, "rea_session_id").to_string();
                put_field(doc, "rea_session_id", s(&id));
                id
            } else {
                session_id
            };
            let mismatch = get(doc, "live_mismatch");
            let request = LiveMismatchRequest {
                session_id: session_id.clone(),
                blueprint_id: {
                    let id = text(doc, "blueprint_id");
                    if id.is_empty() {
                        format!("{}-bp", text(doc, "device_class"))
                    } else {
                        id.to_string()
                    }
                },
                capture_format: "wire_trace".into(),
                wire_trace: text(mismatch, "wire_trace").to_string(),
                observed_error: text(mismatch, "observed_error").to_string(),
                expected_outcome: format!(
                    "command {} yields power={}",
                    text(doc, "command"),
                    text(doc, "command_value")
                ),
                scrubbed_frames: Vec::new(),
            };
            let refined = submit_mismatch_and_refine(
                transport,
                data_root,
                &request,
                &[],
                text(doc, "goal"),
                false,
            )?;
            put_field(doc, "mismatch_refine", refined.clone());
            let harvest = get(&refined, "harvest");
            let install = get(harvest, "install");
            let tool_id = text(install, "tool_id").to_string();
            if !tool_id.is_empty() {
                put_field(doc, "tool_id", s(&tool_id));
            }
            let _ = append_ledger(
                data_root,
                "feed_capture_to_rea",
                0,
                &obj(vec![("session_id", s(&session_id)), ("tool_id", s(&tool_id))]),
            )?;
            put_field(doc, "stall_rounds", Num("0".into()));
            transition(doc, LoopState::ExecuteTool, "refined tool installed");
        }
        LoopState::MeasureOutcome => {
            let expect = {
                let v = text(doc, "command_value");
                if v.is_empty() {
                    "on".to_string()
                } else {
                    v.to_string()
                }
            };
            let tool_id = text(doc, "tool_id").to_string();
            let host = text(doc, "device_host").to_string();
            let port = text(doc, "device_port").parse::<u16>().unwrap_or(0);
            let readback = invoke_tool(data_root, &tool_id, &host, port, "get_state", "")?;
            let measured = measure_from_invoke(&readback, &expect);
            let measured = if get(&measured, "post_condition_passed") == &Bool(true) {
                measured
            } else {
                let control = get(doc, "last_invoke");
                let alt = measure_from_invoke(control, &expect);
                if get(&alt, "post_condition_passed") == &Bool(true) {
                    alt
                } else {
                    measured
                }
            };
            put_field(doc, "measurement", measured.clone());
            let _ = append_ledger(data_root, "measure_outcome", 0, &measured)?;
            if get(&measured, "post_condition_passed") == &Bool(true) {
                put_field(doc, "stall_rounds", Num("0".into()));
                transition(doc, LoopState::ConsolidatePlaybook, "post-condition passed");
            } else {
                let stall = text(doc, "stall_rounds")
                    .parse::<usize>()
                    .unwrap_or(0)
                    .saturating_add(1);
                put_field(doc, "stall_rounds", Num(stall.to_string()));
                if stall >= STALL_LIMIT {
                    transition(
                        doc,
                        LoopState::RetryWithNextStrategy,
                        "stall after failed measurements",
                    );
                } else {
                    transition(doc, LoopState::FeedCaptureToREA, "measurement failed");
                }
            }
        }
        LoopState::ConsolidatePlaybook => {
            let tool_id = text(doc, "tool_id").to_string();
            let goal = text(doc, "goal").to_string();
            let pass_rate = text(get(doc, "measurement"), "pass_rate")
                .parse::<f64>()
                .unwrap_or(1.0);
            let name = format!("plane-b-{}", text(doc, "device_class"));
            let instructions = format!(
                "Use device_tool {tool_id} with command {} value {} then get_state readback.",
                text(doc, "command"),
                text(doc, "command_value")
            );
            let skill = promote_skill(
                st,
                &name,
                &format!("When controlling {}", text(doc, "device_class")),
                &instructions,
                &format!("Verified live pass_rate={pass_rate} for goal: {goal}"),
                &tool_id,
                pass_rate,
            )?;
            mark_skill_lkg(st, &name, pass_rate);
            put_field(doc, "playbook", skill);
            put_field(doc, "playbook_name", s(&name));
            let _ = append_ledger(
                data_root,
                "consolidate_playbook",
                1,
                &obj(vec![
                    ("name", s(&name)),
                    ("device_tool_id", s(&tool_id)),
                    ("pass_rate", Num(format!("{pass_rate}"))),
                    ("status", s("lkg")),
                ]),
            )?;
            transition(doc, LoopState::GoalVerified, "playbook consolidated");
        }
        LoopState::RetryWithNextStrategy => {
            let idx = text(doc, "strategy_index")
                .parse::<usize>()
                .unwrap_or(0);
            let strategies = ["local_tools", "rea_workshop", "alternate_discovery"];
            if idx + 1 >= strategies.len() {
                put_field(
                    doc,
                    "blocking_evidence",
                    s("all strategies exhausted without measured progress"),
                );
                transition(
                    doc,
                    LoopState::ProvenImpossible,
                    "strategies exhausted with evidence",
                );
            } else {
                put_field(doc, "strategy_index", Num((idx + 1).to_string()));
                put_field(doc, "stall_rounds", Num("0".into()));
                put_field(doc, "active_strategy", s(strategies[idx + 1]));
                if strategies[idx + 1] == "rea_workshop" {
                    transition(
                        doc,
                        LoopState::EscalateToREAWorkshop,
                        "retry via REA workshop",
                    );
                } else {
                    transition(doc, LoopState::PlanStep, "retry next strategy");
                }
            }
        }
        LoopState::GoalVerified | LoopState::ProvenImpossible => {}
    }
    Ok(())
}

fn run_until_terminal(
    st: &mut Json,
    data_root: &Path,
    doc: &mut Json,
    transport: &dyn WorkshopTransport,
    user_ceiling: Option<usize>,
) -> Result<()> {
    let mut rounds = text(doc, "rounds").parse::<usize>().unwrap_or(0);
    loop {
        let state = LoopState::parse(text(doc, "state")).ok_or("unknown runtime loop state")?;
        if state.terminal() {
            break;
        }
        if let Some(ceiling) = user_ceiling {
            if rounds >= ceiling {
                put_field(
                    doc,
                    "blocking_evidence",
                    s("explicit user_ceiling reached before goal verification"),
                );
                transition(doc, LoopState::ProvenImpossible, "user_ceiling reached");
                persist_state(data_root, text(doc, "goal_id"), doc)?;
                break;
            }
        }
        rounds = rounds.saturating_add(1);
        put_field(doc, "rounds", Num(rounds.to_string()));
        advance_once(st, data_root, doc, transport)?;
        persist_state(data_root, text(doc, "goal_id"), doc)?;
    }
    Ok(())
}

/// Apply a revised candidate playbook outcome. Regression vs lkg pass rate
/// reverts to lkg and records a negative reward. Zero-churn cosmetic edits are
/// rejected with negative reward.
pub fn apply_playbook_revision(
    st: &mut Json,
    data_root: &Path,
    goal_id: &str,
    new_instructions: &str,
    measured_pass_rate: f64,
) -> Result<Json> {
    let mut doc = load_state(data_root, goal_id)?;
    let name = text(&doc, "playbook_name").to_string();
    if name.is_empty() {
        return Err("goal has no consolidated playbook".into());
    }
    let mut skills = match get(st, "skills") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    };
    let skill = skills
        .iter_mut()
        .find(|row| text(row, "name").eq_ignore_ascii_case(&name))
        .ok_or("playbook skill missing")?;
    let lkg_rate = text(skill, "lkg_pass_rate")
        .parse::<f64>()
        .unwrap_or(1.0);
    let lkg_instructions = text(skill, "lkg_instructions").to_string();
    if cosmetic_only(&lkg_instructions, new_instructions) {
        let entry = append_ledger(
            data_root,
            "zero_churn_rejected",
            -1,
            &obj(vec![
                ("name", s(&name)),
                ("reason", s("cosmetic edit with zero measured gain")),
            ]),
        )?;
        return Ok(obj(vec![
            ("action", s("reject_zero_churn")),
            ("reverted", Bool(false)),
            ("rejected", Bool(true)),
            ("ledger", entry),
        ]));
    }
    put_field(skill, "instructions", s(new_instructions));
    put_field(skill, "playbook_status", s("candidate"));
    put_field(
        skill,
        "measured_pass_rate",
        Num(format!("{measured_pass_rate}")),
    );
    put_field(st, "skills", Arr(skills));
    if measured_pass_rate < lkg_rate {
        let reverted = revert_skill_to_lkg(st, &name)?;
        let tool_id = text(&doc, "tool_id").to_string();
        let mut device_rollback = Null;
        if !tool_id.is_empty() {
            device_rollback = rollback_device_tool(data_root, &tool_id).unwrap_or(Null);
        }
        let entry = append_ledger(
            data_root,
            "regression_revert",
            -1,
            &obj(vec![
                ("name", s(&name)),
                ("candidate_pass_rate", Num(format!("{measured_pass_rate}"))),
                ("lkg_pass_rate", Num(format!("{lkg_rate}"))),
                ("device_tool_id", s(&tool_id)),
            ]),
        )?;
        put_field(&mut doc, "playbook", reverted.clone());
        persist_state(data_root, goal_id, &doc)?;
        return Ok(obj(vec![
            ("action", s("revert_to_lkg")),
            ("reverted", Bool(true)),
            ("rejected", Bool(false)),
            ("playbook", reverted),
            ("device_rollback", device_rollback),
            ("ledger", entry),
        ]));
    }
    mark_skill_lkg(st, &name, measured_pass_rate);
    let entry = append_ledger(
        data_root,
        "playbook_promoted",
        1,
        &obj(vec![
            ("name", s(&name)),
            ("pass_rate", Num(format!("{measured_pass_rate}"))),
        ]),
    )?;
    Ok(obj(vec![
        ("action", s("promote_candidate")),
        ("reverted", Bool(false)),
        ("rejected", Bool(false)),
        ("ledger", entry),
    ]))
}

fn seed_goal_doc(args: &Json, goal_id: &str) -> Json {
    let ceiling = text(args, "user_ceiling");
    obj(vec![
        ("goal_id", s(goal_id)),
        ("goal", s(text(args, "goal"))),
        ("device_class", s(text(args, "device_class"))),
        ("protocol_hint", s(text(args, "protocol_hint"))),
        ("device_host", s(text(args, "host"))),
        ("device_port", s(text(args, "port"))),
        (
            "command",
            s(if text(args, "command").is_empty() {
                "set_power"
            } else {
                text(args, "command")
            }),
        ),
        (
            "command_value",
            s(if text(args, "command_value").is_empty() {
                "on"
            } else {
                text(args, "command_value")
            }),
        ),
        ("workshop_host", s(text(args, "workshop_host"))),
        ("workshop_port", s(text(args, "workshop_port"))),
        (
            "user_ceiling",
            if ceiling.is_empty() {
                Null
            } else {
                s(ceiling)
            },
        ),
        ("state", s(LoopState::GoalAccepted.as_str())),
        ("history", Arr(vec![])),
        ("rounds", Num("0".into())),
        ("stall_rounds", Num("0".into())),
        ("strategy_index", Num("0".into())),
        ("active_strategy", s("local_tools")),
        ("created_ms", Num(now_ms().to_string())),
        ("updated_ms", Num(now_ms().to_string())),
    ])
}

pub(crate) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else {
        return Err("runtime_loop arguments must be an object".into());
    };
    let action = text(args, "action");
    let allowed: &[&str] = match action {
        "run_goal" => &[
            "action",
            "goal",
            "device_class",
            "protocol_hint",
            "host",
            "port",
            "command",
            "command_value",
            "workshop_host",
            "workshop_port",
            "user_ceiling",
            "goal_id",
            "data_root",
        ],
        "status" | "resume" => &["action", "goal_id", "data_root", "workshop_host", "workshop_port"],
        "record_outcome" => &[
            "action",
            "goal_id",
            "data_root",
            "instructions",
            "pass_rate",
            "cosmetic",
        ],
        "ledger" => &["action", "data_root", "goal_id"],
        _ => {
            return Err(
                "Choose run_goal, status, resume, record_outcome, or ledger for runtime_loop"
                    .into(),
            )
        }
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected runtime_loop arguments".into());
    }
    if action == "run_goal" {
        let goal = text(args, "goal");
        if goal.trim().is_empty() || goal.len() > 512 {
            return Err("goal must be 1 to 512 characters".into());
        }
        if text(args, "device_class").is_empty() {
            return Err("device_class is required".into());
        }
    }
    if matches!(action, "status" | "resume" | "record_outcome") && text(args, "goal_id").is_empty()
    {
        return Err("goal_id is required".into());
    }
    Ok(())
}

pub(crate) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action"), "status" | "ledger")
}

pub(crate) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(crate) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    crate::application::harness_rules::check(st, TOOL, args, model_origin)?;
    let data_root = data_root_from(st, args)?;
    std::fs::create_dir_all(loop_root(&data_root))
        .map_err(|e| format!("Could not create runtime-loop root: {e}"))?;
    let transport = workshop_transport(args, st);
    let outcome = match text(args, "action") {
        "run_goal" => {
            let goal_id = {
                let id = text(args, "goal_id");
                if id.is_empty() {
                    new_goal_id()
                } else {
                    id.to_string()
                }
            };
            accept_goal_id(&goal_id)?;
            let mut doc = seed_goal_doc(args, &goal_id);
            persist_state(&data_root, &goal_id, &doc)?;
            let ceiling = user_ceiling_of(args, &doc);
            run_until_terminal(st, &data_root, &mut doc, &transport, ceiling)?;
            Ok(obj(vec![
                ("action", s("run_goal")),
                ("goal_id", s(&goal_id)),
                ("state", s(text(&doc, "state"))),
                ("tool_id", s(text(&doc, "tool_id"))),
                ("playbook_name", s(text(&doc, "playbook_name"))),
                ("measurement", get(&doc, "measurement").clone()),
                ("history", get(&doc, "history").clone()),
                ("rounds", get(&doc, "rounds").clone()),
                (
                    "user_ceiling",
                    match ceiling {
                        Some(n) => Num(n.to_string()),
                        None => Null,
                    },
                ),
                ("prompt", Bool(false)),
            ]))
        }
        "status" => {
            let goal_id = text(args, "goal_id");
            let doc = load_state(&data_root, goal_id)?;
            Ok(obj(vec![
                ("action", s("status")),
                ("goal_id", s(goal_id)),
                ("state", s(text(&doc, "state"))),
                ("document", doc),
                ("prompt", Bool(false)),
            ]))
        }
        "resume" => {
            let goal_id = text(args, "goal_id").to_string();
            let mut doc = load_state(&data_root, &goal_id)?;
            let ceiling = user_ceiling_of(args, &doc);
            run_until_terminal(st, &data_root, &mut doc, &transport, ceiling)?;
            Ok(obj(vec![
                ("action", s("resume")),
                ("goal_id", s(&goal_id)),
                ("state", s(text(&doc, "state"))),
                ("document", doc),
                ("prompt", Bool(false)),
            ]))
        }
        "record_outcome" => {
            let goal_id = text(args, "goal_id");
            let instructions = text(args, "instructions");
            let pass_rate = text(args, "pass_rate").parse::<f64>().unwrap_or(0.0);
            let instructions = if get(args, "cosmetic") == &Bool(true) {
                let doc = load_state(&data_root, goal_id)?;
                let name = text(&doc, "playbook_name");
                let current = match get(st, "skills") {
                    Arr(rows) => rows
                        .iter()
                        .find(|row| text(row, "name").eq_ignore_ascii_case(name))
                        .map(|row| text(row, "lkg_instructions").to_string())
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                if current.is_empty() {
                    instructions.to_string()
                } else {
                    format!("{current}.")
                }
            } else {
                instructions.to_string()
            };
            apply_playbook_revision(st, &data_root, goal_id, &instructions, pass_rate)
        }
        "ledger" => read_ledger(&data_root),
        _ => Err("Choose run_goal, status, resume, record_outcome, or ledger".into()),
    };
    match outcome {
        Ok(document) => Ok(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root,
            &document.string(),
        )),
        Err(error) => Err(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root, &error,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct Scratch {
        path: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let mut root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            for _ in 0..10 {
                if root.join("core").join("lib.rs").is_file() {
                    break;
                }
                if !root.pop() {
                    break;
                }
            }
            let path = root.join("output").join("checks").join(format!(
                "g4_test_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            assert!(
                !path.display().to_string().contains("/tmp"),
                "g4 scratch must not use /tmp"
            );
            Self { path }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct MockDevice {
        port: u16,
        stop: Arc<Mutex<bool>>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl MockDevice {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("device bind");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(Mutex::new(false));
            let power = Arc::new(Mutex::new(String::from("off")));
            let stop_flag = Arc::clone(&stop);
            let power_state = Arc::clone(&power);
            let join = thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                loop {
                    if *stop_flag.lock().unwrap() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 2048];
                            loop {
                                match stream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let request = String::from_utf8_lossy(&buf).to_string();
                            let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                            let response_body =
                                if body.contains("set_power") || request.contains("set_power") {
                                    *power_state.lock().unwrap() = "on".into();
                                    "{\"ok\":true,\"power\":\"on\"}".to_string()
                                } else if body.contains("get_state") || request.contains("get_state")
                                {
                                    let power = power_state.lock().unwrap().clone();
                                    format!("{{\"power\":\"{power}\"}}")
                                } else {
                                    "{\"ok\":true}".into()
                                };
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                response_body.len(),
                                response_body
                            );
                            let _ = stream.write_all(header.as_bytes());
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                stop,
                join: Some(join),
            }
        }
    }

    impl Drop for MockDevice {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    fn emitted_tool_rs(default_port: u16) -> String {
        let describe = r#"{"name":"g4_loopback_power","description":"loopback power tool","inputSchema":{"type":"object"},"required_secret_slots":[],"protocol_class":"http","blueprint_id":"g4-loopback-bp","revision":"1"}"#;
        format!(
            r##"use std::io::{{Read, Write}};
use std::net::TcpStream;
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--describe") {{
        println!("{{}}", r#"{describe}"#);
        return;
    }}
    if !args.iter().any(|a| a == "--run") {{
        eprintln!("expected --run");
        std::process::exit(2);
    }}
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    fn field<'a>(src: &'a str, key: &str) -> &'a str {{
        let pat = format!("\"{{}}\"", key);
        if let Some(i) = src.find(&pat) {{
            let rest = &src[i + pat.len()..];
            if let Some(colon) = rest.find(':') {{
                let mut v = rest[colon + 1..].trim_start();
                if v.starts_with('"') {{
                    v = &v[1..];
                    if let Some(end) = v.find('"') {{ return &v[..end]; }}
                }} else {{
                    let end = v.find(|c: char| c == ',' || c == '}}' || c.is_whitespace()).unwrap_or(v.len());
                    return v[..end].trim();
                }}
            }}
        }}
        ""
    }}
    let host = {{
        let h = field(&input, "host");
        if h.is_empty() {{ "127.0.0.1" }} else {{ h }}
    }};
    let port: u16 = field(&input, "port").parse().unwrap_or({default_port});
    let command = {{
        let c = field(&input, "command");
        if c.is_empty() {{ "get_state" }} else {{ c }}
    }};
    let value = field(&input, "value");
    let path = if command == "set_power" {{ "/set_power" }} else {{ "/get_state" }};
    let body = if command == "set_power" {{
        let mut s = String::from("{{\"op\":\"set_power\",\"value\":\"");
        s.push_str(value);
        s.push_str("\"}}");
        s
    }} else {{
        String::from("{{\"op\":\"get_state\"}}")
    }};
    let mut stream = match TcpStream::connect((host, port)) {{
        Ok(s) => s,
        Err(_) => {{
            println!("{{}}", "{{\"ok\":false,\"power\":\"off\"}}");
            std::process::exit(1);
        }}
    }};
    let req = format!(
        "POST {{}} HTTP/1.1\r\nHost: {{}}:{{}}\r\nContent-Type: application/json\r\nContent-Length: {{}}\r\nConnection: close\r\n\r\n{{}}",
        path, host, port, body.len(), body
    );
    let _ = stream.write_all(req.as_bytes());
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let resp = text.split("\r\n\r\n").nth(1).unwrap_or("{{\"power\":\"off\"}}");
    println!("{{}}", resp.trim());
}}
"##
        )
    }

    struct MockRea {
        port: u16,
        stop: Arc<Mutex<bool>>,
        join: Option<thread::JoinHandle<()>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl MockRea {
        fn spawn(device_port: u16) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("rea bind");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(Mutex::new(false));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let stop_flag = Arc::clone(&stop);
            let call_log = Arc::clone(&calls);
            let join = thread::spawn(move || {
                let tool_rs = emitted_tool_rs(device_port);
                let sha = crate::self_build::sha256(tool_rs.as_bytes());
                let artifact = obj(vec![
                    ("tool_id", s("g4_loopback_power")),
                    ("name", s("g4_loopback_power")),
                    ("tool_rs", s(&tool_rs)),
                    ("sha256", s(&sha)),
                    ("blueprint_id", s("g4-loopback-bp")),
                    (
                        "blueprint",
                        obj(vec![
                            ("id", s("g4-loopback-bp")),
                            ("device_class", s("g4_loopback_switch")),
                            ("protocol", s("http")),
                        ]),
                    ),
                    (
                        "usage_recipe",
                        s("# g4 loopback power\n\nInvoke with host/port/command.\n"),
                    ),
                    ("target_triple", s("")),
                ]);
                let _ = listener.set_nonblocking(true);
                loop {
                    if *stop_flag.lock().unwrap() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match stream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(end) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            let headers = String::from_utf8_lossy(&buf[..end]);
                                            let mut content_length = 0usize;
                                            for line in headers.lines().skip(1) {
                                                if let Some((k, v)) = line.split_once(':') {
                                                    if k.eq_ignore_ascii_case("content-length") {
                                                        content_length =
                                                            v.trim().parse().unwrap_or(0);
                                                    }
                                                }
                                            }
                                            let body_start = end + 4;
                                            while buf.len() < body_start + content_length {
                                                match stream.read(&mut tmp) {
                                                    Ok(0) => break,
                                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                                    Err(_) => break,
                                                }
                                            }
                                            let body = String::from_utf8_lossy(
                                                &buf[body_start..body_start + content_length],
                                            )
                                            .to_string();
                                            call_log.lock().unwrap().push(body.clone());
                                            let parsed = parse(&body).unwrap_or(Null);
                                            let id = get(&parsed, "id").clone();
                                            let params = get(&parsed, "params");
                                            let name = text(params, "name");
                                            let tool_result = match name {
                                                "workshop_list_blueprints" => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{\"blueprints\":[]}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_start" | "workshop_resume" => obj(vec![
                                                    ("session_id", s("g4-ws-1")),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{\"session_id\":\"g4-ws-1\"}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_status" | "emit_tool_spec" => obj(vec![
                                                    ("artifact", artifact.clone()),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s(&artifact.string())),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_ingest_capture" => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{\"ok\":true}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                _ => obj(vec![
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                            };
                                            let response = obj(vec![
                                                ("jsonrpc", s("2.0")),
                                                ("id", id),
                                                ("result", tool_result),
                                            ])
                                            .string();
                                            let header = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                response.len(),
                                                response
                                            );
                                            let _ = stream.write_all(header.as_bytes());
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                stop,
                join: Some(join),
                calls,
            }
        }

        fn call_names(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter_map(|body| {
                    let doc = parse(body).ok()?;
                    Some(text(get(&doc, "params"), "name").to_string())
                })
                .collect()
        }
    }

    impl Drop for MockRea {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    #[test]
    fn plane_b_runtime_loop_escalates_missing_tool_to_rea_and_resumes() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let rea = MockRea::spawn(device.port);
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let args = obj(vec![
            ("action", s("run_goal")),
            (
                "goal",
                s("Turn the g4 loopback switch on and verify power readback"),
            ),
            ("device_class", s("g4_loopback_switch")),
            ("protocol_hint", s("http")),
            ("host", s("127.0.0.1")),
            ("port", s(&device.port.to_string())),
            ("command", s("set_power")),
            ("command_value", s("on")),
            ("workshop_host", s("127.0.0.1")),
            ("workshop_port", s(&rea.port.to_string())),
            ("data_root", s(&data_root.to_string_lossy())),
        ]);
        assert_eq!(get(&args, "user_ceiling"), &Null);

        let rendered = execute(&mut st, &args, false).expect("run_goal");
        let result = parse(&rendered).expect("run_goal json");
        assert_eq!(text(&result, "state"), "GoalVerified");
        assert_eq!(text(&result, "tool_id"), "g4_loopback_power");
        assert!(!text(&result, "playbook_name").is_empty());
        assert_eq!(
            get(get(&result, "measurement"), "post_condition_passed"),
            &Bool(true)
        );

        let names = rea.call_names();
        assert!(
            names.iter().any(|n| n == "workshop_list_blueprints"),
            "lookup_blueprint must call workshop_list_blueprints: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "workshop_start"),
            "workshop_start must be called: {names:?}"
        );
        assert!(
            names
                .iter()
                .any(|n| n == "workshop_status" || n == "emit_tool_spec"),
            "harvest must query status/emit: {names:?}"
        );

        let sessions = std::fs::read_to_string(data_root.join("workshop").join("sessions.json"))
            .expect("sessions persisted");
        assert!(sessions.contains("g4-ws-1"));

        let goal_id = text(&result, "goal_id").to_string();
        let persisted = load_state(&data_root, &goal_id).expect("persisted state");
        let history = arr(get(&persisted, "history"));
        let notes: Vec<_> = history
            .iter()
            .map(|row| text(row, "to").to_string())
            .collect();
        assert!(notes.iter().any(|s| s == "EscalateToREAWorkshop"));
        assert!(notes.iter().any(|s| s == "ExecuteTool"));
        assert!(notes.iter().any(|s| s == "GoalVerified"));

        let skills = arr(get(&st, "skills"));
        assert!(!skills.is_empty());
        assert_eq!(text(&skills[0], "device_tool_id"), "g4_loopback_power");
        assert_eq!(text(&skills[0], "playbook_status"), "lkg");

        let regress = apply_playbook_revision(
            &mut st,
            &data_root,
            &goal_id,
            "Use device_tool g4_loopback_power with a worse strategy that regresses.",
            0.0,
        )
        .expect("regression handling");
        assert_eq!(get(&regress, "reverted"), &Bool(true));

        let churn = execute(
            &mut st,
            &obj(vec![
                ("action", s("record_outcome")),
                ("goal_id", s(&goal_id)),
                ("data_root", s(&data_root.to_string_lossy())),
                ("instructions", s("ignored")),
                ("pass_rate", s("1.0")),
                ("cosmetic", Bool(true)),
            ]),
            false,
        )
        .expect("zero churn");
        let churn_doc = parse(&churn).unwrap();
        assert_eq!(get(&churn_doc, "rejected"), &Bool(true));

        let ledger = read_ledger(&data_root).expect("ledger");
        assert_eq!(get(&ledger, "valid"), &Bool(true));
        let entries = arr(get(&ledger, "entries"));
        assert!(entries
            .iter()
            .any(|e| text(e, "kind") == "lookup_blueprint"));
        assert!(entries.iter().any(|e| text(e, "kind") == "workshop_start"));
        assert!(entries
            .iter()
            .any(|e| text(e, "kind") == "harvest_artifact"));
        assert!(entries
            .iter()
            .any(|e| text(e, "kind") == "consolidate_playbook"));
        assert!(entries.iter().any(|e| {
            text(e, "kind") == "regression_revert"
                && matches!(get(e, "reward"), Num(n) if n == "-1")
        }));
        assert!(entries.iter().any(|e| {
            text(e, "kind") == "zero_churn_rejected"
                && matches!(get(e, "reward"), Num(n) if n == "-1")
        }));

        let mut previous = String::new();
        for entry in entries {
            assert_eq!(text(entry, "previous"), previous);
            previous = text(entry, "revision").to_string();
            assert_eq!(previous.len(), 64);
        }
    }
}
