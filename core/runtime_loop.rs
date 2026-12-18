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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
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
            let path = root.join("bloat").join("checks").join(format!(
                "g4_test_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            let shown = path.display().to_string();
            assert!(
                !shown.contains("/tmp"),
                "g4 scratch must not use /tmp"
            );
            assert!(
                shown.contains("/bloat/"),
                "g4 scratch must live under bloat/"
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
                                                    ("status", s("completed")),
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
        assert_eq!(text(&skills[0], "playbook_status"), "candidate");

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

    struct MockReaBlueprint {
        port: u16,
        stop: Arc<Mutex<bool>>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl MockReaBlueprint {
        fn spawn(device_port: u16) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("rea bp bind");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(Mutex::new(false));
            let stop_flag = Arc::clone(&stop);
            let join = thread::spawn(move || {
                let tool_rs = emitted_tool_rs(device_port);
                let sha = crate::self_build::sha256(tool_rs.as_bytes());
                let artifact = obj(vec![
                    ("tool_id", s("g4_loopback_power")),
                    ("name", s("g4_loopback_power")),
                    ("tool_rs", s(&tool_rs)),
                    ("sha256", s(&sha)),
                    ("blueprint_id", s("g4-existing-bp")),
                    (
                        "blueprint",
                        obj(vec![
                            ("id", s("g4-existing-bp")),
                            ("device_class", s("g4_loopback_switch")),
                            ("protocol", s("http")),
                        ]),
                    ),
                    (
                        "usage_recipe",
                        s("# g4 existing blueprint\n\nInvoke with host/port/command.\n"),
                    ),
                    ("target_triple", s("")),
                ]);
                let blueprints = obj(vec![
                    (
                        "blueprints",
                        Arr(vec![obj(vec![
                            ("id", s("g4-existing-bp")),
                            ("blueprint_id", s("g4-existing-bp")),
                            ("session_id", s("g4-ws-existing")),
                            ("device_class", s("g4_loopback_switch")),
                        ])]),
                    ),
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
                                            let parsed = parse(&body).unwrap_or(Null);
                                            let id = get(&parsed, "id").clone();
                                            let name = text(get(&parsed, "params"), "name");
                                            let tool_result = match name {
                                                "workshop_list_blueprints" => obj(vec![
                                                    ("blueprints", get(&blueprints, "blueprints").clone()),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s(&blueprints.string())),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_start" | "workshop_resume" => obj(vec![
                                                    ("session_id", s("g4-ws-existing")),
                                                    ("status", s("completed")),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            (
                                                                "text",
                                                                s("{\"session_id\":\"g4-ws-existing\",\"status\":\"completed\"}"),
                                                            ),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_status" | "emit_tool_spec" => obj(vec![
                                                    ("status", s("completed")),
                                                    ("session_id", s("g4-ws-existing")),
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
            }
        }
    }

    impl Drop for MockReaBlueprint {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    struct MockReaStall {
        port: u16,
        stop: Arc<Mutex<bool>>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl MockReaStall {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("rea stall bind");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(Mutex::new(false));
            let stop_flag = Arc::clone(&stop);
            let join = thread::spawn(move || {
                let blueprints = obj(vec![(
                    "blueprints",
                    Arr(vec![obj(vec![
                        ("id", s("g4-stall-bp")),
                        ("blueprint_id", s("g4-stall-bp")),
                        ("device_class", s("g4_stall_device")),
                    ])]),
                )]);
                let _ = listener.set_nonblocking(true);
                loop {
                    if *stop_flag.lock().unwrap() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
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
                                            let parsed = parse(&body).unwrap_or(Null);
                                            let id = get(&parsed, "id").clone();
                                            let name = text(get(&parsed, "params"), "name");
                                            let tool_result = match name {
                                                "workshop_list_blueprints" => obj(vec![
                                                    (
                                                        "blueprints",
                                                        get(&blueprints, "blueprints").clone(),
                                                    ),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s(&blueprints.string())),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_start" | "workshop_resume" => obj(vec![
                                                    ("session_id", s("g4-ws-stall")),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            ("text", s("{\"session_id\":\"g4-ws-stall\"}")),
                                                        ])]),
                                                    ),
                                                    ("isError", Bool(false)),
                                                ]),
                                                "workshop_status" | "emit_tool_spec" => obj(vec![
                                                    ("status", s("completed")),
                                                    (
                                                        "content",
                                                        Arr(vec![obj(vec![
                                                            ("type", s("text")),
                                                            (
                                                                "text",
                                                                s("{\"status\":\"completed\",\"artifact\":{}}"),
                                                            ),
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
            }
        }
    }

    impl Drop for MockReaStall {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    struct MockReaPoll {
        port: u16,
        stop: Arc<Mutex<bool>>,
        join: Option<thread::JoinHandle<()>>,
        resume_ids: Arc<Mutex<Vec<String>>>,
        status_polls: Arc<Mutex<usize>>,
    }

    impl MockReaPoll {
        fn spawn(device_port: u16) -> Self {
            Self::spawn_ready_after(device_port, 3)
        }

        fn spawn_ready_after(device_port: u16, ready_after: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("rea poll bind");
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(Mutex::new(false));
            let resume_ids = Arc::new(Mutex::new(Vec::new()));
            let status_polls = Arc::new(Mutex::new(0usize));
            let stop_flag = Arc::clone(&stop);
            let resume_log = Arc::clone(&resume_ids);
            let poll_count = Arc::clone(&status_polls);
            let join = thread::spawn(move || {
                let tool_rs = emitted_tool_rs(device_port);
                let sha = crate::self_build::sha256(tool_rs.as_bytes());
                let artifact = obj(vec![
                    ("tool_id", s("g4_loopback_power")),
                    ("name", s("g4_loopback_power")),
                    ("tool_rs", s(&tool_rs)),
                    ("sha256", s(&sha)),
                    ("blueprint_id", s("g4-poll-bp")),
                    (
                        "blueprint",
                        obj(vec![
                            ("id", s("g4-poll-bp")),
                            ("device_class", s("g4_loopback_switch")),
                            ("protocol", s("http")),
                        ]),
                    ),
                    (
                        "usage_recipe",
                        s("# g4 poll session\n\nInvoke with host/port/command.\n"),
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
                                            let parsed = parse(&body).unwrap_or(Null);
                                            let id = get(&parsed, "id").clone();
                                            let params = get(&parsed, "params");
                                            let name = text(params, "name");
                                            let args = get(params, "arguments");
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
                                                "workshop_start" | "workshop_resume" => {
                                                    let sid = text(args, "session_id").to_string();
                                                    if name == "workshop_resume" {
                                                        resume_log.lock().unwrap().push(sid.clone());
                                                    }
                                                    let session = if sid.is_empty() {
                                                        "g4-ws-persisted".to_string()
                                                    } else {
                                                        sid
                                                    };
                                                    obj(vec![
                                                        ("session_id", s(&session)),
                                                        (
                                                            "content",
                                                            Arr(vec![obj(vec![
                                                                ("type", s("text")),
                                                                (
                                                                    "text",
                                                                    s(&format!(
                                                                        "{{\"session_id\":\"{session}\"}}"
                                                                    )),
                                                                ),
                                                            ])]),
                                                        ),
                                                        ("isError", Bool(false)),
                                                    ])
                                                }
                                                "workshop_status" => {
                                                    let n = {
                                                        let mut c = poll_count.lock().unwrap();
                                                        *c = c.saturating_add(1);
                                                        *c
                                                    };
                                                    if n < ready_after {
                                                        obj(vec![
                                                            ("status", s("in_progress")),
                                                            ("session_id", s("g4-ws-persisted")),
                                                            (
                                                                "content",
                                                                Arr(vec![obj(vec![
                                                                    ("type", s("text")),
                                                                    (
                                                                        "text",
                                                                        s("{\"status\":\"in_progress\"}"),
                                                                    ),
                                                                ])]),
                                                            ),
                                                            ("isError", Bool(false)),
                                                        ])
                                                    } else {
                                                        obj(vec![
                                                            ("status", s("completed")),
                                                            ("session_id", s("g4-ws-persisted")),
                                                            ("artifact", artifact.clone()),
                                                            (
                                                                "content",
                                                                Arr(vec![obj(vec![
                                                                    ("type", s("text")),
                                                                    ("text", s(&artifact.string())),
                                                                ])]),
                                                            ),
                                                            ("isError", Bool(false)),
                                                        ])
                                                    }
                                                }
                                                "emit_tool_spec" => obj(vec![
                                                    ("status", s("completed")),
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
                resume_ids,
                status_polls,
            }
        }
    }

    impl Drop for MockReaPoll {
        fn drop(&mut self) {
            *self.stop.lock().unwrap() = true;
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    #[test]
    fn existing_blueprint_without_tool_id_is_harvested_before_execute() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let rea = MockReaBlueprint::spawn(device.port);
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let rendered = execute(
            &mut st,
            &obj(vec![
                ("action", s("run_goal")),
                ("goal", s("Use existing blueprint for g4 loopback switch")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s(&device.port.to_string())),
                ("command", s("set_power")),
                ("command_value", s("on")),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
                ("data_root", s(&data_root.to_string_lossy())),
            ]),
            false,
        )
        .expect("run_goal with existing blueprint");
        let result = parse(&rendered).unwrap();
        assert_eq!(text(&result, "state"), "GoalVerified");
        assert_eq!(text(&result, "tool_id"), "g4_loopback_power");
        assert!(!text(&result, "tool_id").is_empty());
    }

    #[test]
    fn empty_tool_id_replans_across_strategies_then_cancels() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let rea = MockReaStall::spawn();
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("Should replan without a tool_id then cancel")),
                ("device_class", s("g4_stall_device")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s("9")),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            "goal-empty-tool-replan",
        );
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-empty-tool-replan", &doc).unwrap();
        let transport = workshop_transport(
            &obj(vec![
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            &st,
        );
        let stop = Arc::new(AtomicBool::new(false));
        crate::execution::install_test_stop_flag(Arc::clone(&stop));
        let stopper = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(80));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let started = Instant::now();
        run_until_terminal(&mut st, &data_root, &mut doc, &transport).unwrap();
        let _ = stopper.join();
        crate::execution::clear_test_stop_flag();
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "empty tool_id replan path must not hang"
        );
        assert_eq!(text(&doc, "state"), "Cancelled");
        assert!(text(&doc, "tool_id").is_empty());
        assert!(
            field_usize(&doc, "replan_count") > 0 || field_usize(&doc, "strategy_index") > 0,
            "must replan across strategies before cancel"
        );
    }

    #[test]
    fn get_state_failure_does_not_fall_back_to_last_invoke() {
        let measured = failed_measurement("on", "get_state failed");
        assert_eq!(get(&measured, "post_condition_passed"), &Bool(false));
        let last_invoke = obj(vec![
            ("exit_code", Num("0".into())),
            ("result", obj(vec![("power", s("on"))])),
            ("stdout", s("{\"power\":\"on\"}")),
        ]);
        assert_ne!(
            get(&measure_from_invoke(&last_invoke, "on", None), "post_condition_passed"),
            get(&measured, "post_condition_passed")
        );
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut doc = obj(vec![
            ("goal_id", s("goal-measure-fail")),
            ("goal", s("measure")),
            ("device_class", s("missing")),
            ("protocol_hint", s("http")),
            ("device_host", s("127.0.0.1")),
            ("device_port", s("1")),
            ("command", s("set_power")),
            ("command_value", s("on")),
            ("tool_id", s("definitely-missing-tool")),
            ("state", s(LoopState::MeasureOutcome.as_str())),
            ("stall_rounds", Num("0".into())),
            ("history", Arr(vec![])),
            (
                "last_invoke",
                obj(vec![
                    ("exit_code", Num("0".into())),
                    ("result", obj(vec![("power", s("on"))])),
                    ("stdout", s("{\"power\":\"on\"}")),
                ]),
            ),
            ("pre_state", obj(vec![("power", s("off"))])),
        ]);
        persist_state(&data_root, "goal-measure-fail", &doc).unwrap();
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("skills", Arr(vec![])),
        ]);
        let transport = LoopbackHttpTransport::new("127.0.0.1", 1);
        advance_once(&mut st, &data_root, &mut doc, &transport).unwrap();
        assert_eq!(
            get(get(&doc, "measurement"), "post_condition_passed"),
            &Bool(false)
        );
        assert_ne!(text(&doc, "state"), "ConsolidatePlaybook");
        assert_ne!(text(&doc, "state"), "GoalVerified");
    }

    #[test]
    fn unrelated_state_key_mutation_sets_unexpected_side_effects() {
        let pre = obj(vec![
            ("power", s("off")),
            ("brightness", s("10")),
            ("ok", Bool(true)),
        ]);
        let post = obj(vec![
            ("power", s("on")),
            ("brightness", s("99")),
            ("ok", Bool(true)),
        ]);
        assert!(unexpected_side_effects(&pre, &post));
        let post_related_only = obj(vec![
            ("power", s("on")),
            ("brightness", s("10")),
            ("ok", Bool(true)),
        ]);
        assert!(!unexpected_side_effects(&pre, &post_related_only));
        let invoke = obj(vec![
            ("exit_code", Num("0".into())),
            ("result", post),
            ("stdout", s("{\"power\":\"on\",\"brightness\":\"99\"}")),
        ]);
        let measured = measure_from_invoke(&invoke, "on", Some(&pre));
        assert_eq!(get(&measured, "post_condition_passed"), &Bool(true));
        assert_eq!(get(&measured, "unexpected_side_effects"), &Bool(true));
    }

    #[test]
    fn candidate_playbook_auto_promotes_after_confirmed_live_passes() {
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
            ("goal", s("First live verification for candidate playbook")),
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
        let first = parse(&execute(&mut st, &args, false).unwrap()).unwrap();
        assert_eq!(text(&first, "state"), "GoalVerified");
        let skills = arr(get(&st, "skills"));
        assert_eq!(text(&skills[0], "playbook_status"), "candidate");
        assert_eq!(field_usize(&skills[0], "live_pass_count"), 1);

        let second = parse(&execute(&mut st, &args, false).unwrap()).unwrap();
        assert_eq!(text(&second, "state"), "GoalVerified");
        let skills = arr(get(&st, "skills"));
        assert_eq!(text(&skills[0], "playbook_status"), "lkg");
        let passes = field_usize(&skills[0], "live_pass_count");
        assert!(passes >= CANDIDATE_PROMOTE_PASSES);
        let ledger = read_ledger(&data_root).unwrap();
        assert!(arr(get(&ledger, "entries")).iter().any(|e| {
            text(e, "kind") == "playbook_promoted"
                && get(get(e, "detail"), "automatic") == &Bool(true)
        }));
    }

    #[test]
    fn candidate_playbook_auto_reverts_to_prior_lkg_on_live_failure() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("skills", Arr(vec![obj(vec![
                ("name", s("plane-b-g4_revert")),
                ("when", s("When controlling g4_revert")),
                ("instructions", s("candidate instructions that regress")),
                ("lkg_instructions", s("stable lkg instructions")),
                ("playbook_status", s("candidate")),
                ("has_prior_lkg", Bool(true)),
                ("lkg_pass_rate", Num("1".into())),
                ("measured_pass_rate", Num("0.5".into())),
                ("live_pass_count", Num("1".into())),
                ("device_tool_id", s("missing")),
                ("revision", Num("2".into())),
                ("evidence", s("prior")),
            ])])),
        ]);
        let mut doc = obj(vec![
            ("goal_id", s("goal-auto-revert")),
            ("goal", s("revert")),
            ("device_class", s("g4_revert")),
            ("playbook_name", s("plane-b-g4_revert")),
            ("tool_id", s("")),
            ("state", s(LoopState::MeasureOutcome.as_str())),
            ("command_value", s("on")),
            ("device_host", s("127.0.0.1")),
            ("device_port", s("1")),
            ("stall_rounds", Num("0".into())),
            ("history", Arr(vec![])),
            ("pre_state", obj(vec![("power", s("off"))])),
        ]);
        persist_state(&data_root, "goal-auto-revert", &doc).unwrap();
        let transport = LoopbackHttpTransport::new("127.0.0.1", 1);
        advance_once(&mut st, &data_root, &mut doc, &transport).unwrap();
        let skills = arr(get(&st, "skills"));
        assert_eq!(text(&skills[0], "playbook_status"), "lkg");
        assert_eq!(text(&skills[0], "instructions"), "stable lkg instructions");
        let ledger = read_ledger(&data_root).unwrap();
        assert!(arr(get(&ledger, "entries")).iter().any(|e| {
            text(e, "kind") == "regression_revert"
                && get(get(e, "detail"), "automatic") == &Bool(true)
        }));
    }

    #[test]
    fn runtime_ledger_recovers_torn_tail_before_append() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(loop_root(&data_root)).unwrap();
        let first = append_ledger(
            &data_root,
            "seed",
            1,
            &obj(vec![("n", Num("1".into()))]),
        )
        .unwrap();
        let path = ledger_path(&data_root);
        let mut raw = std::fs::read(&path).unwrap();
        assert!(raw.ends_with(b"\n"));
        raw.extend_from_slice(br#"{"schema":"1","kind":"torn","partial":"#);
        assert!(!raw.ends_with(b"\n"));
        std::fs::write(&path, &raw).unwrap();
        let second = append_ledger(
            &data_root,
            "after_recovery",
            1,
            &obj(vec![("n", Num("2".into()))]),
        )
        .unwrap();
        let ledger = read_ledger(&data_root).unwrap();
        let entries = arr(get(&ledger, "entries"));
        assert_eq!(entries.len(), 2);
        assert_eq!(text(&entries[0], "revision"), text(&first, "revision"));
        assert_eq!(text(&entries[1], "revision"), text(&second, "revision"));
        assert_eq!(text(&entries[1], "kind"), "after_recovery");
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(!file.contains("partial"));
        assert!(file.ends_with('\n'));
        for line in file.lines() {
            if line.trim().is_empty() {
                continue;
            }
            parse(line).expect("every ledger line must parse");
        }
    }

    #[test]
    fn crash_resume_passes_persisted_session_and_polls_until_completed() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let rea = MockReaPoll::spawn(device.port);
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("Resume persisted REA workshop session")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s(&device.port.to_string())),
                ("command", s("set_power")),
                ("command_value", s("on")),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            "goal-crash-resume",
        );
        put_field(&mut doc, "rea_session_id", s("g4-ws-persisted"));
        put_field(&mut doc, "state", s(LoopState::EscalateToREAWorkshop.as_str()));
        persist_state(&data_root, "goal-crash-resume", &doc).unwrap();
        let transport = workshop_transport(
            &obj(vec![
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            &st,
        );
        run_until_terminal(&mut st, &data_root, &mut doc, &transport).unwrap();
        assert_eq!(text(&doc, "state"), "GoalVerified");
        assert_eq!(text(&doc, "tool_id"), "g4_loopback_power");
        let resumes = rea.resume_ids.lock().unwrap().clone();
        assert!(
            resumes.iter().any(|id| id == "g4-ws-persisted"),
            "start_or_resume must receive the goal's persisted rea_session_id: {resumes:?}"
        );
        let polls = *rea.status_polls.lock().unwrap();
        assert!(
            polls >= 3,
            "must poll workshop_status across in_progress before harvest, got {polls}"
        );
    }

    struct DelayedReadyTransport {
        polls: Arc<Mutex<usize>>,
        ready_after: usize,
        artifact: Json,
    }

    impl WorkshopTransport for DelayedReadyTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_status" => {
                    let n = {
                        let mut c = self.polls.lock().unwrap();
                        *c = c.saturating_add(1);
                        *c
                    };
                    if n < self.ready_after {
                        Ok(obj(vec![
                            ("status", s("in_progress")),
                            ("session_id", s("delayed-ready")),
                        ]))
                    } else {
                        Ok(obj(vec![
                            ("status", s("completed")),
                            ("session_id", s("delayed-ready")),
                            ("artifact", self.artifact.clone()),
                        ]))
                    }
                }
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    struct ForeverInProgressTransport {
        polls: Arc<Mutex<usize>>,
    }

    impl WorkshopTransport for ForeverInProgressTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_status" => {
                    let mut c = self.polls.lock().unwrap();
                    *c = c.saturating_add(1);
                    Ok(obj(vec![
                        ("status", s("in_progress")),
                        ("session_id", s("forever-progress")),
                    ]))
                }
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    struct ForeverUnknownTransport {
        polls: Arc<Mutex<usize>>,
    }

    impl WorkshopTransport for ForeverUnknownTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_list_blueprints" => Ok(obj(vec![("blueprints", Arr(vec![]))])),
                "workshop_start" | "workshop_resume" => Ok(obj(vec![
                    ("session_id", s("forever-unknown")),
                    ("rea_session_id", s("forever-unknown")),
                ])),
                "workshop_status" => {
                    let mut c = self.polls.lock().unwrap();
                    *c = c.saturating_add(1);
                    Ok(obj(vec![
                        ("status", s("")),
                        ("session_id", s("forever-unknown")),
                    ]))
                }
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    #[test]
    fn wait_for_workshop_ready_survives_more_than_200_in_progress_polls() {
        let tool_rs = "fn main() {}";
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let artifact = obj(vec![
            ("tool_id", s("delayed_ready_tool")),
            ("tool_rs", s(tool_rs)),
            ("sha256", s(&sha)),
            ("usage_recipe", s("# delayed\n")),
        ]);
        let polls = Arc::new(Mutex::new(0usize));
        let transport = DelayedReadyTransport {
            polls: Arc::clone(&polls),
            ready_after: 210,
            artifact,
        };
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("long poll until ready")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
            ]),
            "goal-long-wait",
        );
        persist_state(&data_root, "goal-long-wait", &doc).unwrap();
        let status = wait_for_workshop_ready(&transport, "delayed-ready", &mut doc, &data_root)
            .expect("must complete after >200 in_progress polls without a fixed round cap");
        assert_eq!(workshop_status_label(&status), "completed");
        assert!(workshop_has_harvestable_artifact(&status));
        let seen = *polls.lock().unwrap();
        assert!(
            seen >= 210,
            "expected at least 210 workshop_status polls, got {seen}"
        );
    }

    #[test]
    fn wait_for_workshop_ready_stops_on_cancel_from_other_thread() {
        let polls = Arc::new(Mutex::new(0usize));
        let transport = ForeverInProgressTransport {
            polls: Arc::clone(&polls),
        };
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("cancel mid poll")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
            ]),
            "goal-cancel-wait",
        );
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-cancel-wait", &doc).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        crate::execution::install_test_stop_flag(Arc::clone(&stop));
        let stopper = {
            let stop = Arc::clone(&stop);
            let polls = Arc::clone(&polls);
            thread::spawn(move || {
                loop {
                    if *polls.lock().unwrap() >= 3 {
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let started = Instant::now();
        let err = wait_for_workshop_ready(&transport, "forever-progress", &mut doc, &data_root)
            .expect_err("cancel must stop an endless in_progress poll");
        let _ = stopper.join();
        crate::execution::clear_test_stop_flag();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancel must stop promptly"
        );
        assert!(
            is_workshop_wait_stop(&err.to_string()),
            "expected workshop_wait_stopped error, got {err}"
        );
        assert_eq!(text(&doc, "state"), "Cancelled");
        assert_eq!(text(get(&doc, "workshop_wait_stop"), "reason"), "user cancel/steer");
        assert_eq!(text(&doc, "pre_cancel_state"), "EscalateToREAWorkshop");
        assert!(!text(&doc, "blocking_evidence").is_empty());
        assert!(field_usize(get(&doc, "workshop_wait_stop"), "poll_count") >= 3);
    }

    struct ForeverInProgressEscalateTransport {
        polls: Arc<Mutex<usize>>,
    }

    impl WorkshopTransport for ForeverInProgressEscalateTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_list_blueprints" => Ok(obj(vec![(
                    "blueprints",
                    Arr(vec![obj(vec![
                        ("blueprint_id", s("bp-forever")),
                        ("session_id", s("forever-progress")),
                    ])]),
                )])),
                "workshop_status" => {
                    let mut c = self.polls.lock().unwrap();
                    *c = c.saturating_add(1);
                    Ok(obj(vec![
                        ("status", s("in_progress")),
                        ("session_id", s("forever-progress")),
                    ]))
                }
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    #[test]
    fn run_goal_in_progress_ends_on_cancel() {
        let polls = Arc::new(Mutex::new(0usize));
        let transport = ForeverInProgressEscalateTransport {
            polls: Arc::clone(&polls),
        };
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("run_goal cancel in_progress workshop")),
                ("device_class", s("g4_unknown_device")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s("9")),
            ]),
            "goal-run-cancel",
        );
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-run-cancel", &doc).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        crate::execution::install_test_stop_flag(Arc::clone(&stop));
        let stopper = {
            let stop = Arc::clone(&stop);
            let polls = Arc::clone(&polls);
            thread::spawn(move || {
                loop {
                    if *polls.lock().unwrap() >= 2 {
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let started = Instant::now();
        run_until_terminal(&mut st, &data_root, &mut doc, &transport)
            .expect("cancel stop must end the run without hard error");
        let _ = stopper.join();
        crate::execution::clear_test_stop_flag();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "run_goal-level cancel must stop promptly"
        );
        assert_eq!(text(&doc, "state"), "Cancelled");
        assert_eq!(
            text(get(&doc, "workshop_wait_stop"), "reason"),
            "user cancel/steer"
        );
        assert!(
            text(&doc, "active_strategy") == "local_tools"
                || get(&doc, "workshop_wait_stop") != &Null
        );
    }

    #[test]
    fn run_goal_harvests_after_more_than_200_workshop_polls() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let rea = MockReaPoll::spawn_ready_after(device.port, 210);
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("Harvest after long in_progress workshop")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s(&device.port.to_string())),
                ("command", s("set_power")),
                ("command_value", s("on")),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            "goal-long-poll",
        );
        put_field(&mut doc, "rea_session_id", s("g4-ws-persisted"));
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-long-poll", &doc).unwrap();
        let transport = workshop_transport(
            &obj(vec![
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            &st,
        );
        run_until_terminal(&mut st, &data_root, &mut doc, &transport).unwrap();
        assert_eq!(text(&doc, "state"), "GoalVerified");
        assert_eq!(text(&doc, "tool_id"), "g4_loopback_power");
        let polls = *rea.status_polls.lock().unwrap();
        assert!(
            polls >= 210,
            "must poll past the old 200-round cap before harvest, got {polls}"
        );
    }

    struct FailThenSucceedTransport {
        failures_remaining: Arc<Mutex<usize>>,
        artifact: Json,
        starts: Arc<Mutex<usize>>,
    }

    impl WorkshopTransport for FailThenSucceedTransport {
        fn call_tool(&self, name: &str, _arguments: &Json) -> Result<Json> {
            match name {
                "workshop_list_blueprints" => Ok(obj(vec![("blueprints", Arr(vec![]))])),
                "workshop_start" | "workshop_resume" => {
                    let n = {
                        let mut c = self.starts.lock().unwrap();
                        *c = c.saturating_add(1);
                        *c
                    };
                    Ok(obj(vec![
                        ("session_id", s(&format!("fail-then-ok-{n}"))),
                        ("rea_session_id", s(&format!("fail-then-ok-{n}"))),
                    ]))
                }
                "workshop_status" | "emit_tool_spec" => {
                    let mut remaining = self.failures_remaining.lock().unwrap();
                    if *remaining > 0 {
                        *remaining = remaining.saturating_sub(1);
                        Ok(obj(vec![
                            ("status", s("proven_impossible")),
                            ("session_id", s("fail-then-ok")),
                        ]))
                    } else {
                        Ok(obj(vec![
                            ("status", s("completed")),
                            ("session_id", s("fail-then-ok")),
                            ("artifact", self.artifact.clone()),
                        ]))
                    }
                }
                other => Err(format!("unexpected tool {other}").into()),
            }
        }
    }

    #[test]
    fn workshop_block_status_replans_instead_of_proven_impossible() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let tool_rs = emitted_tool_rs(device.port);
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let artifact = obj(vec![
            ("tool_id", s("g4_loopback_power")),
            ("name", s("g4_loopback_power")),
            ("tool_rs", s(&tool_rs)),
            ("sha256", s(&sha)),
            ("blueprint_id", s("g4-replan-bp")),
            (
                "blueprint",
                obj(vec![
                    ("id", s("g4-replan-bp")),
                    ("device_class", s("g4_loopback_switch")),
                    ("protocol", s("http")),
                ]),
            ),
            ("usage_recipe", s("# replan after block\n")),
            ("target_triple", s("")),
        ]);
        let transport = FailThenSucceedTransport {
            failures_remaining: Arc::new(Mutex::new(1usize)),
            artifact,
            starts: Arc::new(Mutex::new(0usize)),
        };
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("replan after workshop block")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s(&device.port.to_string())),
                ("command", s("set_power")),
                ("command_value", s("on")),
            ]),
            "goal-block-replan",
        );
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-block-replan", &doc).unwrap();
        run_until_terminal(&mut st, &data_root, &mut doc, &transport).unwrap();
        assert_eq!(text(&doc, "state"), "GoalVerified");
        assert!(field_usize(&doc, "replan_count") > 0);
        assert!(
            text(&doc, "active_strategy") == "rea_workshop"
                || text(&doc, "active_strategy") == "alternate_discovery"
                || text(&doc, "active_strategy") == "fresh_workshop_session"
                || text(&doc, "active_strategy") == "local_tools",
            "workshop block must advance strategy after replan"
        );
    }

    #[test]
    fn unknown_workshop_status_triggers_replan() {
        let polls = Arc::new(Mutex::new(0usize));
        let transport = ForeverUnknownTransport {
            polls: Arc::clone(&polls),
        };
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("unknown status must replan")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
            ]),
            "goal-unknown-status",
        );
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-unknown-status", &doc).unwrap();
        advance_once(&mut st, &data_root, &mut doc, &transport)
            .expect("unknown status must replan instead of returning Err");
        assert_eq!(text(&doc, "state"), "RetryWithNextStrategy");
        assert!(
            is_workshop_unknown_status(text(&doc, "replan_reason")),
            "{}",
            text(&doc, "replan_reason")
        );
        assert_eq!(*polls.lock().unwrap(), 1);
        assert_ne!(get(&doc, "last_workshop_error"), &Null);
    }

    #[test]
    fn cancel_is_resumable_to_goal_verified() {
        let scratch = Scratch::new();
        let data_root = scratch.path.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let device = MockDevice::spawn();
        let rea = MockReaPoll::spawn_ready_after(device.port, 8);
        let mut st = obj(vec![
            ("data_root", s(&data_root.to_string_lossy())),
            ("permission_mode", s("yolo")),
            ("skills", Arr(vec![])),
        ]);
        let mut doc = seed_goal_doc(
            &obj(vec![
                ("goal", s("cancel then resume to verified")),
                ("device_class", s("g4_loopback_switch")),
                ("protocol_hint", s("http")),
                ("host", s("127.0.0.1")),
                ("port", s(&device.port.to_string())),
                ("command", s("set_power")),
                ("command_value", s("on")),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            "goal-cancel-resume",
        );
        put_field(&mut doc, "rea_session_id", s("g4-ws-persisted"));
        put_field(
            &mut doc,
            "state",
            s(LoopState::EscalateToREAWorkshop.as_str()),
        );
        persist_state(&data_root, "goal-cancel-resume", &doc).unwrap();
        let transport = workshop_transport(
            &obj(vec![
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            &st,
        );
        let stop = Arc::new(AtomicBool::new(false));
        crate::execution::install_test_stop_flag(Arc::clone(&stop));
        let stopper = {
            let stop = Arc::clone(&stop);
            let polls = Arc::clone(&rea.status_polls);
            thread::spawn(move || {
                loop {
                    if *polls.lock().unwrap() >= 2 {
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        run_until_terminal(&mut st, &data_root, &mut doc, &transport).unwrap();
        let _ = stopper.join();
        crate::execution::clear_test_stop_flag();
        assert_eq!(text(&doc, "state"), "Cancelled");
        assert_eq!(text(&doc, "pre_cancel_state"), "EscalateToREAWorkshop");
        let resumed = execute(
            &mut st,
            &obj(vec![
                ("action", s("resume")),
                ("goal_id", s("goal-cancel-resume")),
                ("data_root", s(&data_root.to_string_lossy())),
                ("workshop_host", s("127.0.0.1")),
                ("workshop_port", s(&rea.port.to_string())),
            ]),
            false,
        )
        .expect("resume after cancel");
        let result = parse(&resumed).unwrap();
        assert_eq!(text(&result, "state"), "GoalVerified");
    }
}
