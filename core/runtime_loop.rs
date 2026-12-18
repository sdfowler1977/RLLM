use super::rea_owned::{arr, get, num, text};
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
pub(crate) const REFERENCE: &str = "runtime_loop(action,...) is Plane B's center recursive loop. action run_goal accepts goal, device_class, protocol_hint, optional host/port/command/command_value, optional workshop_host/workshop_port, and data_root. It escalates missing tools to the REA workshop, harvests and installs candidates, measures live post-conditions, consolidates verified playbooks into the skill library with candidate/lkg tracking, and reverts on live regression or zero-churn edits. action status/resume/record_outcome/ledger inspect or continue a persisted goal under data_root/runtime-loop/<goal_id>/.";

const RUNTIME_DIR: &str = "runtime-loop";
const STATE_FILE: &str = "state.json";
const LEDGER_FILE: &str = "runtime_ledger.ndjson";
const CANDIDATE_PROMOTE_PASSES: usize = 2;
const WORKSHOP_POLL_INITIAL_MS: u64 = 5;
const WORKSHOP_POLL_MAX_MS: u64 = 50;
const WORKSHOP_WAIT_STOP_PREFIX: &str = "workshop_wait_stopped:";
const WORKSHOP_REPLAN_PREFIX: &str = "workshop_replan:";
const WORKSHOP_UNKNOWN_STATUS_PREFIX: &str = "workshop_unknown_status:";
const WORKSHOP_SLEEP_SLICE_MS: u64 = 15;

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
    Cancelled,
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
            Self::Cancelled => "Cancelled",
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
            "ProvenImpossible" => Self::RetryWithNextStrategy,
            "Cancelled" => Self::Cancelled,
            _ => return None,
        })
    }

    fn terminal(self) -> bool {
        matches!(self, Self::GoalVerified)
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

fn recover_runtime_ledger(data_root: &Path) -> Result<()> {
    let path = ledger_path(data_root);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!("Could not read runtime ledger for recovery: {error}").into())
        }
    };
    if bytes.is_empty() {
        return Ok(());
    }
    let text_body = String::from_utf8_lossy(&bytes);
    let mut valid: Vec<String> = Vec::new();
    let mut truncated_tail = false;
    let chunks: Vec<&str> = text_body.split_inclusive('\n').collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let is_last = index + 1 == chunks.len();
        let has_newline = chunk.ends_with('\n');
        let trimmed = chunk.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        if is_last && !has_newline {
            truncated_tail = true;
            break;
        }
        match parse(trimmed) {
            Ok(_) => valid.push(format!("{trimmed}\n")),
            Err(_) if is_last => {
                truncated_tail = true;
                break;
            }
            Err(error) => {
                return Err(format!(
                    "runtime ledger line {}: not JSON: {error}",
                    index + 1
                )
                .into())
            }
        }
    }
    let nonempty = chunks
        .iter()
        .filter(|c| !c.trim_end_matches(&['\r', '\n'][..]).is_empty())
        .count();
    if truncated_tail || valid.len() < nonempty {
        let rebuilt = valid.concat();
        crate::data_root::write_atomic(&path, rebuilt.as_bytes())
            .map_err(|e| format!("Could not rewrite recovered runtime ledger: {e}"))?;
    }
    Ok(())
}

fn last_ledger_revision(data_root: &Path) -> String {
    let _ = recover_runtime_ledger(data_root);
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
    recover_runtime_ledger(data_root)?;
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
    recover_runtime_ledger(data_root)?;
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

fn related_state_key(key: &str) -> bool {
    matches!(
        key,
        "power" | "state" | "value" | "ok" | "status" | "command" | "ts" | "at_ms"
    )
}

fn state_object_from_invoke(invoke: &Json) -> Json {
    let result = get(invoke, "result");
    if matches!(result, Obj(_)) {
        return result.clone();
    }
    let stdout = text(invoke, "stdout");
    if let Ok(parsed) = parse(stdout) {
        if matches!(parsed, Obj(_)) {
            return parsed;
        }
    }
    Null
}

fn unexpected_side_effects(pre_state: &Json, post_state: &Json) -> bool {
    let pre_fields = match pre_state {
        Obj(fields) => fields,
        _ => return false,
    };
    let post_fields = match post_state {
        Obj(fields) => fields,
        _ => return false,
    };
    let mut keys: Vec<&str> = pre_fields.keys().map(|k| k.as_str()).collect();
    for key in post_fields.keys() {
        if !keys.iter().any(|k| *k == key.as_str()) {
            keys.push(key.as_str());
        }
    }
    for key in keys {
        if related_state_key(key) {
            continue;
        }
        let before = pre_fields.get(key).unwrap_or(&Null);
        let after = post_fields.get(key).unwrap_or(&Null);
        if before.string() != after.string() {
            return true;
        }
    }
    false
}

fn measure_from_invoke(invoke: &Json, expect_power: &str, pre_state: Option<&Json>) -> Json {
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
    let post_state = state_object_from_invoke(invoke);
    let side_effects = match pre_state {
        Some(pre) if pre != &Null => unexpected_side_effects(pre, &post_state),
        _ => false,
    };
    let pass_rate = if post_ok { 1.0 } else { 0.0 };
    obj(vec![
        ("exit_code", Num(exit_code.to_string())),
        ("post_condition_passed", Bool(post_ok)),
        ("latency_ms", Num(latency_ms.to_string())),
        ("unexpected_side_effects", Bool(side_effects)),
        ("pass_rate", Num(format!("{pass_rate}"))),
        ("expected_power", s(expect_power)),
        ("observed_power", s(power)),
    ])
}

fn failed_measurement(expect_power: &str, error: &str) -> Json {
    obj(vec![
        ("exit_code", Num("-1".into())),
        ("post_condition_passed", Bool(false)),
        ("latency_ms", Num("0".into())),
        ("unexpected_side_effects", Bool(false)),
        ("pass_rate", Num("0".into())),
        ("expected_power", s(expect_power)),
        ("observed_power", s("")),
        ("error", s(error)),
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
            put_field(skill, "has_prior_lkg", Bool(true));
            put_field(skill, "lkg_pass_rate", Num(format!("{pass_rate}")));
            put_field(skill, "lkg_instructions", s(text(skill, "instructions")));
            put_field(skill, "measured_pass_rate", Num(format!("{pass_rate}")));
        }
    }
    put_field(st, "skills", Arr(skills));
}

fn skill_by_name_mut<'a>(st: &'a mut Json, name: &str) -> Option<&'a mut Json> {
    let skills = match st {
        Obj(fields) => fields.get_mut("skills")?,
        _ => return None,
    };
    let Arr(rows) = skills else {
        return None;
    };
    rows.iter_mut()
        .find(|row| text(row, "name").eq_ignore_ascii_case(name))
}

fn playbook_name_for(doc: &Json) -> String {
    let named = text(doc, "playbook_name");
    if !named.is_empty() {
        return named.to_string();
    }
    format!("plane-b-{}", text(doc, "device_class"))
}

fn has_prior_lkg(skill: &Json) -> bool {
    get(skill, "has_prior_lkg") == &Bool(true)
        || (!text(skill, "lkg_instructions").is_empty()
            && text(skill, "lkg_instructions") != text(skill, "instructions"))
}

fn auto_track_playbook_outcome(
    st: &mut Json,
    data_root: &Path,
    doc: &mut Json,
    passed: bool,
) -> Result<()> {
    let name = playbook_name_for(doc);
    let mut skills = match get(st, "skills") {
        Arr(rows) => rows.clone(),
        _ => return Ok(()),
    };
    let Some(skill) = skills
        .iter_mut()
        .find(|row| text(row, "name").eq_ignore_ascii_case(&name))
    else {
        return Ok(());
    };
    let status = text(skill, "playbook_status").to_string();
    if status != "candidate" && status != "lkg" {
        return Ok(());
    }
    if passed {
        let passes = field_usize(skill, "live_pass_count").saturating_add(1);
        put_field(skill, "live_pass_count", Num(passes.to_string()));
        put_field(skill, "measured_pass_rate", Num("1".into()));
        put_field(st, "skills", Arr(skills));
        if status == "candidate" && passes >= CANDIDATE_PROMOTE_PASSES {
            mark_skill_lkg(st, &name, 1.0);
            let _ = append_ledger(
                data_root,
                "playbook_promoted",
                1,
                &obj(vec![
                    ("name", s(&name)),
                    ("pass_rate", Num("1".into())),
                    ("live_pass_count", Num(passes.to_string())),
                    ("automatic", Bool(true)),
                ]),
            )?;
            if let Some(updated) = skill_by_name_mut(st, &name) {
                put_field(doc, "playbook", updated.clone());
            }
            put_field(doc, "playbook_status", s("lkg"));
        }
        return Ok(());
    }
    if status == "candidate" && has_prior_lkg(skill) {
        put_field(st, "skills", Arr(skills));
        let reverted = revert_skill_to_lkg(st, &name)?;
        let tool_id = text(doc, "tool_id").to_string();
        if !tool_id.is_empty() {
            let _ = rollback_device_tool(data_root, &tool_id);
        }
        let _ = append_ledger(
            data_root,
            "regression_revert",
            -1,
            &obj(vec![
                ("name", s(&name)),
                ("candidate_pass_rate", Num("0".into())),
                ("automatic", Bool(true)),
                ("device_tool_id", s(&tool_id)),
            ]),
        )?;
        put_field(doc, "playbook", reverted);
        put_field(doc, "playbook_status", s("lkg"));
        return Ok(());
    }
    put_field(st, "skills", Arr(skills));
    Ok(())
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

fn lookup_content_text(lookup: &Json) -> String {
    arr(get(lookup, "content"))
        .iter()
        .filter_map(|item| {
            item.text().ok().map(str::to_string).or_else(|| {
                item.get("text")
                    .ok()
                    .and_then(|v| v.text().ok())
                    .map(str::to_string)
            })
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn blueprints_from_lookup(lookup: &Json) -> Vec<Json> {
    match get(lookup, "blueprints") {
        Arr(rows) if !rows.is_empty() => return rows.clone(),
        _ => {}
    }
    let content_text = lookup_content_text(lookup);
    if let Ok(parsed) = parse(&content_text) {
        if let Arr(rows) = get(&parsed, "blueprints") {
            return rows.clone();
        }
    }
    Vec::new()
}

fn workshop_status_label(status: &Json) -> String {
    let direct = text(status, "status");
    if !direct.is_empty() {
        return direct.to_ascii_lowercase();
    }
    let nested = get(status, "result");
    let nested_status = text(nested, "status");
    if !nested_status.is_empty() {
        return nested_status.to_ascii_lowercase();
    }
    let content = lookup_content_text(status);
    if let Ok(parsed) = parse(&content) {
        let parsed_status = text(&parsed, "status");
        if !parsed_status.is_empty() {
            return parsed_status.to_ascii_lowercase();
        }
    }
    String::new()
}

fn workshop_status_terminal(status: &Json) -> bool {
    matches!(
        workshop_status_label(status).as_str(),
        "completed"
            | "complete"
            | "done"
            | "ready"
            | "succeeded"
            | "success"
            | "failed"
            | "error"
            | "cancelled"
            | "canceled"
            | "proven_impossible"
    )
}

fn workshop_status_failed(status: &Json) -> bool {
    matches!(
        workshop_status_label(status).as_str(),
        "failed" | "error" | "cancelled" | "canceled" | "proven_impossible"
    )
}

fn workshop_has_harvestable_artifact(status: &Json) -> bool {
    let artifact = get(status, "artifact");
    !text(artifact, "sha256").is_empty()
        || !text(artifact, "tool_rs").is_empty()
        || !text(artifact, "prebuilt_b64").is_empty()
}

fn workshop_status_in_progress(status: &Json) -> bool {
    matches!(
        workshop_status_label(status).as_str(),
        "in_progress" | "running" | "pending" | "active" | "started" | "working"
    )
}

fn is_workshop_wait_stop(err: &str) -> bool {
    err.starts_with(WORKSHOP_WAIT_STOP_PREFIX)
}

fn is_workshop_replan(err: &str) -> bool {
    err.starts_with(WORKSHOP_REPLAN_PREFIX)
}

fn is_workshop_unknown_status(err: &str) -> bool {
    err.starts_with(WORKSHOP_UNKNOWN_STATUS_PREFIX)
}

fn is_timeout_error(err: &str) -> bool {
    err.to_ascii_lowercase().contains("timed out")
}

fn is_transport_hard_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("network unreachable")
        || lower.contains("i/o error")
        || lower.contains("os error")
}

fn workshop_stop_requested() -> bool {
    crate::execution::stop_requested()
}

fn ensure_cancelled_state(doc: &mut Json, data_root: &Path, reason: &str) -> Result<()> {
    if LoopState::parse(text(doc, "state")) != Some(LoopState::Cancelled) {
        let session_id = text(doc, "rea_session_id").to_string();
        record_workshop_wait_stop(
            doc,
            data_root,
            &session_id,
            reason,
            "",
            0,
            Instant::now(),
        )?;
    }
    Ok(())
}

fn record_workshop_wait_stop(
    doc: &mut Json,
    data_root: &Path,
    session_id: &str,
    reason: &str,
    last_status_label: &str,
    poll_count: usize,
    started: Instant,
) -> Result<()> {
    let elapsed_ms = started.elapsed().as_millis();
    let current = LoopState::parse(text(doc, "state")).unwrap_or(LoopState::PlanStep);
    if current != LoopState::Cancelled {
        put_field(doc, "pre_cancel_state", s(current.as_str()));
    }
    let evidence = obj(vec![
        ("reason", s(reason)),
        ("last_workshop_status", s(last_status_label)),
        ("poll_count", Num(poll_count.to_string())),
        ("elapsed_ms", Num(elapsed_ms.to_string())),
        ("session_id", s(session_id)),
    ]);
    put_field(doc, "workshop_wait_stop", evidence.clone());
    put_field(
        doc,
        "blocking_evidence",
        s(&format!(
            "{reason}; last_status={last_status_label}; polls={poll_count}; elapsed_ms={elapsed_ms}; session_id={session_id}"
        )),
    );
    transition(
        doc,
        LoopState::Cancelled,
        &format!("workshop wait stopped: {reason}"),
    );
    persist_state(data_root, text(doc, "goal_id"), doc)?;
    Ok(())
}

fn interruptible_backoff(delay: Duration, check: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    let slice = Duration::from_millis(WORKSHOP_SLEEP_SLICE_MS);
    let mut remaining = delay;
    while !remaining.is_zero() {
        check()?;
        let step = if remaining > slice { slice } else { remaining };
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
    check()
}

fn wait_for_workshop_ready(
    transport: &dyn WorkshopTransport,
    session_id: &str,
    doc: &mut Json,
    data_root: &Path,
) -> Result<Json> {
    let mut delay = Duration::from_millis(WORKSHOP_POLL_INITIAL_MS);
    let started = Instant::now();
    let mut poll_count = 0usize;
    let mut last_status_label = String::new();
    let mut check_stop = |polls: usize, label: &str| -> Result<()> {
        if workshop_stop_requested() {
            record_workshop_wait_stop(
                doc,
                data_root,
                session_id,
                "user cancel/steer",
                label,
                polls,
                started,
            )?;
            return Err(format!(
                "{WORKSHOP_WAIT_STOP_PREFIX}user cancel/steer session={session_id}"
            )
            .into());
        }
        Ok(())
    };
    loop {
        check_stop(poll_count, &last_status_label)?;
        let status = match transport.call_tool(
            "workshop_status",
            &obj(vec![("session_id", s(session_id))]),
        ) {
            Ok(status) => status,
            Err(err) if is_workshop_wait_stop(&err.to_string()) => {
                record_workshop_wait_stop(
                    doc,
                    data_root,
                    session_id,
                    &err.to_string(),
                    &last_status_label,
                    poll_count,
                    started,
                )?;
                return Err(err);
            }
            Err(err) if is_timeout_error(&err.to_string()) => {
                check_stop(poll_count, &last_status_label)?;
                interruptible_backoff(delay, &mut || check_stop(poll_count, &last_status_label))?;
                let next = (delay.as_millis() as u64)
                    .saturating_mul(2)
                    .max(WORKSHOP_POLL_INITIAL_MS);
                delay = Duration::from_millis(next.min(WORKSHOP_POLL_MAX_MS));
                continue;
            }
            Err(err) => return Err(err),
        };
        poll_count = poll_count.saturating_add(1);
        last_status_label = workshop_status_label(&status);
        if workshop_status_in_progress(&status) {
            check_stop(poll_count, &last_status_label)?;
            interruptible_backoff(delay, &mut || check_stop(poll_count, &last_status_label))?;
            let next = (delay.as_millis() as u64)
                .saturating_mul(2)
                .max(WORKSHOP_POLL_INITIAL_MS);
            delay = Duration::from_millis(next.min(WORKSHOP_POLL_MAX_MS));
            continue;
        }
        if workshop_status_terminal(&status) {
            if workshop_status_failed(&status) {
                let label = workshop_status_label(&status);
                put_field(
                    doc,
                    "last_workshop_failure",
                    obj(vec![
                        ("session_id", s(session_id)),
                        ("status", s(&label)),
                        ("poll_count", Num(poll_count.to_string())),
                    ]),
                );
                put_field(doc, "rea_session_id", s(""));
                return Err(format!(
                    "{WORKSHOP_REPLAN_PREFIX}workshop session {session_id} ended with status {label}"
                )
                .into());
            }
            return Ok(status);
        }
        if workshop_has_harvestable_artifact(&status) {
            return Ok(status);
        }
        let label = if last_status_label.is_empty() {
            "(empty)".to_string()
        } else {
            last_status_label.clone()
        };
        put_field(
            doc,
            "last_workshop_error",
            obj(vec![
                ("session_id", s(session_id)),
                ("status", s(&label)),
                ("poll_count", Num(poll_count.to_string())),
            ]),
        );
        return Err(format!(
            "{WORKSHOP_UNKNOWN_STATUS_PREFIX}workshop session {session_id} returned unknown status {label} without harvestable artifact"
        )
        .into());
    }
}

fn goal_session_opt(doc: &Json) -> Option<String> {
    let id = text(doc, "rea_session_id");
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn field_usize(doc: &Json, key: &str) -> usize {
    num(doc, key) as usize
}

fn enriched_workshop_goal(doc: &Json) -> String {
    let mut goal = text(doc, "goal").to_string();
    let reason = text(doc, "replan_reason");
    if !reason.is_empty() {
        goal.push_str("; replan_reason=");
        goal.push_str(reason);
    }
    let mismatch = get(doc, "live_mismatch");
    if mismatch != &Null {
        let observed = text(mismatch, "observed_error");
        if !observed.is_empty() {
            goal.push_str("; live_mismatch=");
            goal.push_str(observed);
        }
    }
    goal
}

fn clear_stale_workshop_fields(doc: &mut Json) {
    put_field(doc, "rea_session_id", s(""));
    put_field(doc, "blueprint_id", s(""));
    put_field(doc, "tool_id", s(""));
}

fn ensure_tool_id_from_blueprint(
    transport: &dyn WorkshopTransport,
    data_root: &Path,
    doc: &mut Json,
    lookup: &Json,
    goal: &str,
) -> Result<String> {
    let existing = text(doc, "tool_id").to_string();
    if !existing.is_empty() {
        return Ok(existing);
    }
    let device_class = text(doc, "device_class").to_string();
    let protocol_hint = text(doc, "protocol_hint").to_string();
    if let Some(tool_id) = tool_installed(data_root, &device_class, &protocol_hint) {
        return Ok(tool_id);
    }
    for blueprint in blueprints_from_lookup(lookup) {
        let blueprint_id = {
            let id = text(&blueprint, "blueprint_id");
            if id.is_empty() {
                text(&blueprint, "id").to_string()
            } else {
                id.to_string()
            }
        };
        if !blueprint_id.is_empty() {
            put_field(doc, "blueprint_id", s(&blueprint_id));
        }
        let session_from_bp = {
            let id = text(&blueprint, "session_id");
            if id.is_empty() {
                text(&blueprint, "rea_session_id").to_string()
            } else {
                id.to_string()
            }
        };
        if !session_from_bp.is_empty() {
            put_field(doc, "rea_session_id", s(&session_from_bp));
            wait_for_workshop_ready(transport, &session_from_bp, doc, data_root)?;
            let harvested = harvest_artifact(transport, &session_from_bp, data_root)?;
            put_field(doc, "harvest", harvested.clone());
            let tool_id = text(get(&harvested, "install"), "tool_id").to_string();
            if !tool_id.is_empty() {
                return Ok(tool_id);
            }
        }
        let artifact = get(&blueprint, "artifact");
        if artifact != &Null
            && (!text(artifact, "tool_rs").is_empty() || !text(artifact, "prebuilt_b64").is_empty())
        {
            let session_id = if session_from_bp.is_empty() {
                goal_session_opt(doc).unwrap_or_else(|| format!("{blueprint_id}-session"))
            } else {
                session_from_bp.clone()
            };
            put_field(doc, "rea_session_id", s(&session_id));
            match harvest_artifact(transport, &session_id, data_root) {
                Ok(harvested) => {
                    put_field(doc, "harvest", harvested.clone());
                    let tool_id = text(get(&harvested, "install"), "tool_id").to_string();
                    if !tool_id.is_empty() {
                        return Ok(tool_id);
                    }
                }
                Err(err) if is_workshop_wait_stop(&err.to_string()) => return Err(err),
                Err(_) => {}
            }
        }
    }
    let persisted = goal_session_opt(doc);
    let workshop_goal = enriched_workshop_goal(doc);
    let goal_text = if workshop_goal.is_empty() {
        goal.to_string()
    } else {
        workshop_goal
    };
    let started = start_or_resume(
        transport,
        persisted.as_deref(),
        &[],
        &goal_text,
        false,
        data_root,
    )?;
    let session_id = text(&started, "rea_session_id").to_string();
    put_field(doc, "rea_session_id", s(&session_id));
    put_field(doc, "workshop_start", started);
    wait_for_workshop_ready(transport, &session_id, doc, data_root)?;
    let harvested = harvest_artifact(transport, &session_id, data_root)?;
    put_field(doc, "harvest", harvested.clone());
    let tool_id = text(get(&harvested, "install"), "tool_id").to_string();
    if tool_id.is_empty() {
        return Err("blueprint harvest did not install a tool_id".into());
    }
    Ok(tool_id)
}

fn harvest_with_resume(
    transport: &dyn WorkshopTransport,
    data_root: &Path,
    doc: &mut Json,
    goal: &str,
) -> Result<String> {
    let persisted = goal_session_opt(doc);
    let workshop_goal = enriched_workshop_goal(doc);
    let goal_text = if workshop_goal.is_empty() {
        goal.to_string()
    } else {
        workshop_goal
    };
    let started = start_or_resume(
        transport,
        persisted.as_deref(),
        &[],
        &goal_text,
        false,
        data_root,
    )?;
    let session_id = text(&started, "rea_session_id").to_string();
    put_field(doc, "rea_session_id", s(&session_id));
    put_field(doc, "workshop_start", started);
    let _ = append_ledger(
        data_root,
        "workshop_start",
        0,
        &obj(vec![("rea_session_id", s(&session_id))]),
    )?;
    wait_for_workshop_ready(transport, &session_id, doc, data_root)?;
    let harvested = harvest_artifact(transport, &session_id, data_root)?;
    put_field(doc, "harvest", harvested.clone());
    let tool_id = text(get(&harvested, "install"), "tool_id").to_string();
    if tool_id.is_empty() {
        return Err("harvest did not install a tool_id".into());
    }
    let _ = append_ledger(
        data_root,
        "harvest_artifact",
        1,
        &obj(vec![("tool_id", s(&tool_id))]),
    )?;
    Ok(tool_id)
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
            let active_strategy = text(doc, "active_strategy").to_string();
            let protocol_hint = if active_strategy == "alternate_discovery" {
                String::new()
            } else {
                text(doc, "protocol_hint").to_string()
            };
            let goal = text(doc, "goal").to_string();
            let prior_tool = text(doc, "tool_id").to_string();
            let lookup = match lookup_blueprint(transport, &device_class, &protocol_hint) {
                Ok(lookup) => lookup,
                Err(err) if is_workshop_wait_stop(&err.to_string()) => {
                    ensure_cancelled_state(doc, data_root, &err.to_string())?;
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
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
            let install_result = if blueprint_present(&lookup) {
                ensure_tool_id_from_blueprint(transport, data_root, doc, &lookup, &goal)
            } else {
                harvest_with_resume(transport, data_root, doc, &goal)
            };
            match install_result {
                Ok(tool_id) if !tool_id.is_empty() && tool_id != prior_tool => {
                    put_field(doc, "tool_id", s(&tool_id));
                    put_field(doc, "stall_rounds", Num("0".into()));
                    let note = if blueprint_present(&lookup) {
                        "blueprint harvested and tool installed"
                    } else {
                        "harvested tool installed"
                    };
                    transition(doc, LoopState::ExecuteTool, note);
                }
                Ok(tool_id) => {
                    if !tool_id.is_empty() {
                        put_field(doc, "tool_id", s(&tool_id));
                    }
                    put_field(
                        doc,
                        "replan_reason",
                        s(if tool_id.is_empty() {
                            "escalation produced empty tool_id"
                        } else {
                            "escalation returned same prior_tool"
                        }),
                    );
                    transition(
                        doc,
                        LoopState::RetryWithNextStrategy,
                        "replan after escalation without new tool",
                    );
                }
                Err(error) if is_workshop_wait_stop(&error.to_string()) => {
                    ensure_cancelled_state(doc, data_root, &error.to_string())?;
                    return Ok(());
                }
                Err(error)
                    if is_workshop_replan(&error.to_string())
                        || is_workshop_unknown_status(&error.to_string()) =>
                {
                    put_field(doc, "rea_session_id", s(""));
                    put_field(doc, "replan_reason", s(&error.to_string()));
                    transition(
                        doc,
                        LoopState::RetryWithNextStrategy,
                        "replan after workshop failure",
                    );
                }
                Err(error) if is_transport_hard_error(&error.to_string()) => {
                    return Err(error);
                }
                Err(error) => {
                    put_field(doc, "replan_reason", s(&error.to_string()));
                    transition(
                        doc,
                        LoopState::RetryWithNextStrategy,
                        "replan after escalation soft failure",
                    );
                }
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
            if let Ok(pre_invoke) = invoke_tool(data_root, &tool_id, &host, port, "get_state", "") {
                put_field(doc, "pre_state", state_object_from_invoke(&pre_invoke));
            }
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
                let persisted = goal_session_opt(doc);
                let started = match start_or_resume(
                    transport,
                    persisted.as_deref(),
                    &[],
                    text(doc, "goal"),
                    false,
                    data_root,
                ) {
                    Ok(started) => started,
                    Err(err) if is_workshop_wait_stop(&err.to_string()) => {
                        ensure_cancelled_state(doc, data_root, &err.to_string())?;
                        return Ok(());
                    }
                    Err(err) => return Err(err),
                };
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
            let refined = match submit_mismatch_and_refine(
                transport,
                data_root,
                &request,
                &[],
                text(doc, "goal"),
                false,
            ) {
                Ok(refined) => refined,
                Err(err) if is_workshop_wait_stop(&err.to_string()) => {
                    ensure_cancelled_state(doc, data_root, &err.to_string())?;
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
            put_field(doc, "mismatch_refine", refined.clone());
            let harvest = get(&refined, "harvest");
            let install = get(harvest, "install");
            let prior_tool = text(doc, "tool_id").to_string();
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
            let effective = text(doc, "tool_id").to_string();
            if effective.is_empty() || effective == prior_tool {
                put_field(
                    doc,
                    "replan_reason",
                    s("refine did not produce a new tool_id"),
                );
                transition(
                    doc,
                    LoopState::RetryWithNextStrategy,
                    "replan after refine without new tool",
                );
                return Ok(());
            }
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
            let pre_state = get(doc, "pre_state").clone();
            let measured = match invoke_tool(data_root, &tool_id, &host, port, "get_state", "") {
                Ok(readback) => measure_from_invoke(
                    &readback,
                    &expect,
                    if pre_state == Null {
                        None
                    } else {
                        Some(&pre_state)
                    },
                ),
                Err(error) => failed_measurement(&expect, &error),
            };
            put_field(doc, "measurement", measured.clone());
            let _ = append_ledger(data_root, "measure_outcome", 0, &measured)?;
            let passed = get(&measured, "post_condition_passed") == &Bool(true);
            auto_track_playbook_outcome(st, data_root, doc, passed)?;
            if passed {
                put_field(doc, "stall_rounds", Num("0".into()));
                transition(doc, LoopState::ConsolidatePlaybook, "post-condition passed");
            } else {
                transition(doc, LoopState::FeedCaptureToREA, "measurement failed");
            }
        }
        LoopState::ConsolidatePlaybook => {
            let tool_id = text(doc, "tool_id").to_string();
            let goal = text(doc, "goal").to_string();
            let pass_rate = match get(get(doc, "measurement"), "pass_rate") {
                Num(n) | Str(n) => n.parse::<f64>().unwrap_or(1.0),
                _ => 1.0,
            };
            let name = format!("plane-b-{}", text(doc, "device_class"));
            let instructions = format!(
                "Use device_tool {tool_id} with command {} value {} then get_state readback.",
                text(doc, "command"),
                text(doc, "command_value")
            );
            let existing_status = match get(st, "skills") {
                Arr(rows) => rows
                    .iter()
                    .find(|row| text(row, "name").eq_ignore_ascii_case(&name))
                    .map(|row| text(row, "playbook_status").to_string())
                    .unwrap_or_default(),
                _ => String::new(),
            };
            if existing_status == "lkg" {
                put_field(doc, "playbook_name", s(&name));
                if let Some(skill) = match get(st, "skills") {
                    Arr(rows) => rows
                        .iter()
                        .find(|row| text(row, "name").eq_ignore_ascii_case(&name))
                        .cloned(),
                    _ => None,
                } {
                    put_field(doc, "playbook", skill);
                }
                put_field(doc, "playbook_status", s("lkg"));
                transition(doc, LoopState::GoalVerified, "existing lkg playbook retained");
                return Ok(());
            }
            let skill = promote_skill(
                st,
                &name,
                &format!("When controlling {}", text(doc, "device_class")),
                &instructions,
                &format!("Verified live pass_rate={pass_rate} for goal: {goal}"),
                &tool_id,
                pass_rate,
            )?;
            let passes = field_usize(&skill, "live_pass_count").max(1);
            if let Some(updated) = skill_by_name_mut(st, &name) {
                put_field(updated, "live_pass_count", Num(passes.to_string()));
                put_field(updated, "playbook_status", s("candidate"));
            }
            let skill = skill_by_name_mut(st, &name)
                .map(|row| row.clone())
                .unwrap_or(skill);
            put_field(doc, "playbook", skill);
            put_field(doc, "playbook_name", s(&name));
            put_field(doc, "playbook_status", s("candidate"));
            let _ = append_ledger(
                data_root,
                "consolidate_playbook",
                1,
                &obj(vec![
                    ("name", s(&name)),
                    ("device_tool_id", s(&tool_id)),
                    ("pass_rate", Num(format!("{pass_rate}"))),
                    ("status", s("candidate")),
                    ("live_pass_count", Num(passes.to_string())),
                ]),
            )?;
            if passes >= CANDIDATE_PROMOTE_PASSES {
                mark_skill_lkg(st, &name, pass_rate);
                put_field(doc, "playbook_status", s("lkg"));
                let _ = append_ledger(
                    data_root,
                    "playbook_promoted",
                    1,
                    &obj(vec![
                        ("name", s(&name)),
                        ("pass_rate", Num(format!("{pass_rate}"))),
                        ("live_pass_count", Num(passes.to_string())),
                        ("automatic", Bool(true)),
                    ]),
                )?;
            }
            transition(doc, LoopState::GoalVerified, "playbook consolidated");
        }
        LoopState::RetryWithNextStrategy => {
            let idx = field_usize(doc, "strategy_index");
            let strategies = [
                "local_tools",
                "rea_workshop",
                "alternate_discovery",
                "fresh_workshop_session",
            ];
            let next_idx = (idx + 1) % strategies.len();
            let replan_count = field_usize(doc, "replan_count").saturating_add(1);
            put_field(doc, "replan_count", Num(replan_count.to_string()));
            if next_idx <= idx {
                let cycle = field_usize(doc, "replan_cycle").saturating_add(1);
                put_field(doc, "replan_cycle", Num(cycle.to_string()));
            }
            put_field(doc, "strategy_index", Num(next_idx.to_string()));
            put_field(doc, "stall_rounds", Num("0".into()));
            let strategy = strategies[next_idx];
            put_field(doc, "active_strategy", s(strategy));
            match strategy {
                "local_tools" => {
                    transition(doc, LoopState::PlanStep, "retry via local_tools");
                }
                "rea_workshop" => {
                    transition(
                        doc,
                        LoopState::EscalateToREAWorkshop,
                        "retry via REA workshop",
                    );
                }
                "alternate_discovery" => {
                    put_field(doc, "blueprint_id", s(""));
                    put_field(doc, "tool_id", s(""));
                    put_field(doc, "discovery_scope", s("broadened_protocol_hint"));
                    let device_class = text(doc, "device_class").to_string();
                    if let Some(tool_id) = tool_installed(data_root, &device_class, "") {
                        put_field(doc, "tool_id", s(&tool_id));
                        transition(
                            doc,
                            LoopState::ExecuteTool,
                            "alternate discovery found installed tool",
                        );
                    } else {
                        transition(
                            doc,
                            LoopState::EscalateToREAWorkshop,
                            "alternate discovery via broadened workshop lookup",
                        );
                    }
                }
                "fresh_workshop_session" => {
                    clear_stale_workshop_fields(doc);
                    put_field(doc, "discovery_scope", s("fresh_workshop_session"));
                    transition(
                        doc,
                        LoopState::EscalateToREAWorkshop,
                        "fresh workshop session after replan",
                    );
                }
                _ => {
                    transition(doc, LoopState::PlanStep, "retry next strategy");
                }
            }
        }
        LoopState::GoalVerified | LoopState::Cancelled => {}
    }
    Ok(())
}

fn run_until_terminal(
    st: &mut Json,
    data_root: &Path,
    doc: &mut Json,
    transport: &dyn WorkshopTransport,
) -> Result<()> {
    let mut rounds = text(doc, "rounds").parse::<usize>().unwrap_or(0);
    loop {
        let state = LoopState::parse(text(doc, "state")).ok_or("unknown runtime loop state")?;
        if state.terminal() || state == LoopState::Cancelled {
            break;
        }
        if workshop_stop_requested() {
            put_field(doc, "pre_cancel_state", s(state.as_str()));
            transition(doc, LoopState::Cancelled, "user cancelled");
            persist_state(data_root, text(doc, "goal_id"), doc)?;
            break;
        }
        rounds = rounds.saturating_add(1);
        put_field(doc, "rounds", Num(rounds.to_string()));
        match advance_once(st, data_root, doc, transport) {
            Ok(()) => {}
            Err(err) if is_workshop_wait_stop(&err.to_string()) => {
                ensure_cancelled_state(doc, data_root, &err.to_string())?;
                break;
            }
            Err(err) => return Err(err),
        }
        persist_state(data_root, text(doc, "goal_id"), doc)?;
    }
    Ok(())
}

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
        ("state", s(LoopState::GoalAccepted.as_str())),
        ("history", Arr(vec![])),
        ("rounds", Num("0".into())),
        ("stall_rounds", Num("0".into())),
        ("strategy_index", Num("0".into())),
        ("replan_count", Num("0".into())),
        ("replan_cycle", Num("0".into())),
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
            run_until_terminal(st, &data_root, &mut doc, &transport)?;
            Ok(obj(vec![
                ("action", s("run_goal")),
                ("goal_id", s(&goal_id)),
                ("state", s(text(&doc, "state"))),
                ("tool_id", s(text(&doc, "tool_id"))),
                ("playbook_name", s(text(&doc, "playbook_name"))),
                ("measurement", get(&doc, "measurement").clone()),
                ("history", get(&doc, "history").clone()),
                ("rounds", get(&doc, "rounds").clone()),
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
            let raw_state = text(&doc, "state").to_string();
            let current = LoopState::parse(&raw_state).unwrap_or(LoopState::PlanStep);
            if raw_state == "ProvenImpossible" {
                put_field(&mut doc, "blocking_evidence", s(""));
                transition(
                    &mut doc,
                    LoopState::RetryWithNextStrategy,
                    "resumed legacy ProvenImpossible state",
                );
                persist_state(&data_root, &goal_id, &doc)?;
            } else if current == LoopState::Cancelled {
                put_field(&mut doc, "workshop_wait_stop", Null);
                put_field(&mut doc, "blocking_evidence", s(""));
                let resume_raw = text(&doc, "pre_cancel_state");
                let resume_state = LoopState::parse(resume_raw).unwrap_or(LoopState::PlanStep);
                let resume_state = if resume_state.terminal() || resume_state == LoopState::Cancelled
                {
                    LoopState::PlanStep
                } else {
                    resume_state
                };
                transition(
                    &mut doc,
                    resume_state,
                    "resumed after user cancel",
                );
                persist_state(&data_root, &goal_id, &doc)?;
            }
            run_until_terminal(st, &data_root, &mut doc, &transport)?;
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

