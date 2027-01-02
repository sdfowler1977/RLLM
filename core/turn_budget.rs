//! Configurable per-turn tool-step budget, per-turn time budget, and model
//! stream stall timeout shared across the core runtime, desktop GUI, CLI, and
//! `--stdio` / `--jsonl` surfaces.

use crate::{obj, s, Bool, Json, Num, Null, Obj, Result, Str};
use std::sync::atomic::{AtomicU64, Ordering};

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").to_string()
}

fn boolean(value: &Json, key: &str) -> bool {
    match get(value, key) {
        Bool(flag) => *flag,
        Str(raw) => raw == "true",
        _ => false,
    }
}

fn put(target: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = target {
        fields.insert(key.into(), value);
    }
}

pub(crate) const DEFAULT_STEP_BUDGET: usize = 24;
pub(crate) const MAX_STEP_BUDGET: usize = 10_000;
pub(crate) const DEFAULT_TIME_BUDGET_SECS: u64 = 180;
pub(crate) const MAX_TIME_BUDGET_SECS: u64 = 86_400;
pub(crate) const DEFAULT_STREAM_STALL_SECS: u64 = 90;
pub(crate) const MAX_STREAM_STALL_SECS: u64 = 3_600;

pub(crate) const TURN_TIME_BUDGET_REACHED: &str =
    "Per-turn time budget reached while waiting for model response";
pub(crate) const TURN_REASONING_BUDGET_REACHED: &str =
    "Extended internal reasoning reached the single-step reasoning budget without producing an answer or tool call";

const STATE_KEY: &str = "turn_budget";
const UNSET: u64 = u64::MAX;

static CLI_STEP_BUDGET: AtomicU64 = AtomicU64::new(UNSET);
static CLI_TIME_BUDGET_SECS: AtomicU64 = AtomicU64::new(UNSET);
static CLI_STREAM_STALL_SECS: AtomicU64 = AtomicU64::new(UNSET);

pub(crate) fn set_cli_overrides(
    step_budget: Option<usize>,
    time_budget_secs: Option<u64>,
    stream_stall_secs: Option<u64>,
) {
    if let Some(steps) = step_budget {
        CLI_STEP_BUDGET.store(steps as u64, Ordering::Relaxed);
    }
    if let Some(secs) = time_budget_secs {
        CLI_TIME_BUDGET_SECS.store(secs, Ordering::Relaxed);
    }
    if let Some(secs) = stream_stall_secs {
        CLI_STREAM_STALL_SECS.store(secs, Ordering::Relaxed);
    }
}

pub(crate) fn parse_step_budget(raw: &str) -> Result<usize> {
    let parsed = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("Per-turn tool-step budget must be an integer from 0 to {MAX_STEP_BUDGET}"))?;
    if parsed > MAX_STEP_BUDGET {
        return Err(format!("Per-turn tool-step budget must be from 0 to {MAX_STEP_BUDGET}"));
    }
    Ok(parsed)
}

pub(crate) fn parse_time_budget_secs(raw: &str) -> Result<u64> {
    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("Per-turn time budget must be an integer from 0 to {MAX_TIME_BUDGET_SECS} seconds"))?;
    if parsed > MAX_TIME_BUDGET_SECS {
        return Err(format!("Per-turn time budget must be from 0 to {MAX_TIME_BUDGET_SECS} seconds"));
    }
    Ok(parsed)
}

pub(crate) fn parse_stream_stall_secs(raw: &str) -> Result<u64> {
    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("Model stream stall timeout must be an integer from 1 to {MAX_STREAM_STALL_SECS} seconds"))?;
    if !(1..=MAX_STREAM_STALL_SECS).contains(&parsed) {
        return Err(format!("Model stream stall timeout must be from 1 to {MAX_STREAM_STALL_SECS} seconds"));
    }
    Ok(parsed)
}

fn read_u64_field(object: &Json, key: &str) -> Option<u64> {
    match get(object, key) {
        Num(raw) | Str(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

pub(crate) fn configured_step_budget(st: &Json) -> usize {
    if let Some(value) = read_u64_field(get(st, "resources"), "turn_step_budget") {
        return (value as usize).min(MAX_STEP_BUDGET);
    }
    let cli = CLI_STEP_BUDGET.load(Ordering::Relaxed);
    if cli != UNSET {
        return (cli as usize).min(MAX_STEP_BUDGET);
    }
    DEFAULT_STEP_BUDGET
}

pub(crate) fn configured_time_budget_secs(st: &Json) -> u64 {
    if let Some(value) = read_u64_field(get(st, "resources"), "turn_time_budget_seconds") {
        return value.min(MAX_TIME_BUDGET_SECS);
    }
    let cli = CLI_TIME_BUDGET_SECS.load(Ordering::Relaxed);
    if cli != UNSET {
        return cli.min(MAX_TIME_BUDGET_SECS);
    }
    DEFAULT_TIME_BUDGET_SECS
}

pub(crate) fn configured_stream_stall_secs(st: &Json) -> u64 {
    if let Some(value) = read_u64_field(get(st, "resources"), "stream_stall_seconds") {
        return value.clamp(1, MAX_STREAM_STALL_SECS);
    }
    let cli = CLI_STREAM_STALL_SECS.load(Ordering::Relaxed);
    if cli != UNSET {
        return cli.clamp(1, MAX_STREAM_STALL_SECS);
    }
    DEFAULT_STREAM_STALL_SECS
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn reset_turn(st: &mut Json) {
    put(st, STATE_KEY, Null);
}

pub(crate) const MAX_REASONING_NOTES_BYTES: usize = 16_384;

pub(crate) fn utf8_tail_slice(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    &input[start..]
}

pub(crate) fn start_turn(st: &mut Json, send_inputs: Option<&Json>) {
    let step_limit = send_inputs
        .and_then(|inputs| read_u64_field(inputs, "turn_step_budget"))
        .map(|v| (v as usize).min(MAX_STEP_BUDGET))
        .unwrap_or_else(|| configured_step_budget(st));
    let time_secs = send_inputs
        .and_then(|inputs| read_u64_field(inputs, "turn_time_budget_seconds"))
        .map(|v| v.min(MAX_TIME_BUDGET_SECS))
        .unwrap_or_else(|| configured_time_budget_secs(st));
    let stall_secs = send_inputs
        .and_then(|inputs| read_u64_field(inputs, "stream_stall_seconds"))
        .map(|v| v.clamp(1, MAX_STREAM_STALL_SECS))
        .unwrap_or_else(|| configured_stream_stall_secs(st));
    put(
        st,
        STATE_KEY,
        obj(vec![
            ("started_ms", Num(now_ms().to_string())),
            ("steps", Num("0".into())),
            ("step_limit", Num(step_limit.to_string())),
            ("time_limit_ms", Num(time_secs.saturating_mul(1000).to_string())),
            ("stall_timeout_ms", Num(stall_secs.saturating_mul(1000).to_string())),
            ("forced", Bool(false)),
            ("reason", s("")),
            ("forced_rescues", Num("0".into())),
            ("forced_wire_tier", Num("0".into())),
            ("compact_synthesis", Bool(false)),
            ("reasoning_notes", s("")),
        ]),
    );
}

fn ensure_active(st: &mut Json) {
    if !matches!(get(st, STATE_KEY), Obj(_)) {
        start_turn(st, None);
    }
}

pub(crate) fn is_forced(st: &Json) -> bool {
    boolean(get(st, STATE_KEY), "forced")
}

pub(crate) fn forced_reason(st: &Json) -> String {
    text(get(st, STATE_KEY), "reason")
}

pub(crate) fn mark_forced(st: &mut Json, reason: &str) {
    ensure_active(st);
    let mut budget = get(st, STATE_KEY).clone();
    put(&mut budget, "forced", Bool(true));
    if !reason.is_empty() {
        put(&mut budget, "reason", s(reason));
    }
    put(st, STATE_KEY, budget);
}

/// Append captured partial reasoning notes for the current turn, keeping the
/// bounded UTF-8 tail (where conclusions appear) without mutating chat history.
pub(crate) fn append_reasoning_notes(st: &mut Json, notes: &str) {
    let trimmed = notes.trim();
    if trimmed.is_empty() {
        return;
    }
    ensure_active(st);
    let mut budget = get(st, STATE_KEY).clone();
    let existing = text(&budget, "reasoning_notes");
    let combined = if existing.is_empty() {
        trimmed.to_string()
    } else {
        format!("{existing}\n---\n{trimmed}")
    };
    let bounded = utf8_tail_slice(&combined, MAX_REASONING_NOTES_BYTES).to_string();
    put(&mut budget, "reasoning_notes", s(&bounded));
    put(st, STATE_KEY, budget);
}

pub(crate) fn reasoning_notes(st: &Json) -> String {
    text(get(st, STATE_KEY), "reasoning_notes")
}

pub(crate) fn forced_wire_tier(st: &Json) -> usize {
    read_u64_field(get(st, STATE_KEY), "forced_wire_tier").unwrap_or(0) as usize
}

pub(crate) fn compact_synthesis(st: &Json) -> bool {
    boolean(get(st, STATE_KEY), "compact_synthesis")
}

/// Consume the single bounded compact-synthesis rescue pass when a forced
/// final-answer attempt still spent its reasoning reserve without visible output.
pub(crate) fn take_forced_rescue(st: &mut Json) -> bool {
    ensure_active(st);
    let mut budget = get(st, STATE_KEY).clone();
    let rescues = read_u64_field(&budget, "forced_rescues").unwrap_or(0);
    if rescues >= 1 {
        return false;
    }
    put(&mut budget, "forced_rescues", Num((rescues + 1).to_string()));
    put(&mut budget, "compact_synthesis", Bool(true));
    put(st, STATE_KEY, budget);
    true
}

/// Decide whether a provider HTTP 400/422 error rejected an injected
/// thinking-suppression wire field on a forced final-answer step, and if so
/// advance to the next compatible wire tier for an immediate retry.
pub(crate) fn advance_forced_wire_tier(
    st: &mut Json,
    protocol: &str,
    responses: bool,
    error: &str,
) -> Option<usize> {
    let status = crate::network::http_error_status(error).or_else(|| {
        if error.contains("HTTP 400") {
            Some(400)
        } else if error.contains("HTTP 422") {
            Some(422)
        } else {
            None
        }
    });
    if !matches!(status, Some(400 | 422)) {
        return None;
    }
    let lower = error.to_ascii_lowercase();
    let mentions_chat_template =
        lower.contains("chat_template_kwargs") || lower.contains("enable_thinking");
    let mentions_reasoning_effort = lower.contains("reasoning_effort");
    let parameter_rejected = mentions_chat_template
        || mentions_reasoning_effort
        || [
            "thinkingconfig",
            "thinkingbudget",
            "thinkinglevel",
            "thinking",
            "think",
            "reasoning",
            "extra inputs",
            "extra_forbidden",
            "additional properties",
            "unrecognized",
            "unknown field",
            "unknown parameter",
            "unsupported parameter",
            "unsupported value",
            "invalid value",
            "not permitted",
            "unexpected keyword",
            "must be one of",
            "enum",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    if !parameter_rejected {
        return None;
    }
    ensure_active(st);
    let mut budget = get(st, STATE_KEY).clone();
    let current = read_u64_field(&budget, "forced_wire_tier").unwrap_or(0) as usize;
    let next = match (protocol, responses) {
        ("chat", false) => match current {
            0 if mentions_chat_template && !mentions_reasoning_effort => Some(2),
            0 => Some(1),
            1 => Some(2),
            2 => Some(3),
            3 => Some(4),
            _ => None,
        },
        ("responses", _) | ("chat", true) => match current {
            0 => Some(1),
            1 => Some(2),
            _ => None,
        },
        ("local", _) | ("content", _) => match current {
            0 => Some(1),
            1 => Some(2),
            _ => None,
        },
        ("messages", _) | ("aicore", _) => match current {
            0 => Some(1),
            _ => None,
        },
        _ => None,
    }?;
    put(&mut budget, "forced_wire_tier", Num(next.to_string()));
    put(st, STATE_KEY, budget);
    Some(next)
}

/// Check whether either the per-turn tool-step budget or per-turn time budget
/// has already been exhausted (without advancing the step counter).
pub(crate) fn exhausted_reason(st: &Json) -> Option<String> {
    let budget = get(st, STATE_KEY);
    if !matches!(budget, Obj(_)) {
        return None;
    }
    let steps = read_u64_field(budget, "steps").unwrap_or(0);
    let step_limit = read_u64_field(budget, "step_limit").unwrap_or(0);
    if step_limit > 0 && steps >= step_limit {
        return Some(format!("Per-turn tool-step budget reached ({steps}/{step_limit} steps)."));
    }
    let time_limit_ms = read_u64_field(budget, "time_limit_ms").unwrap_or(0);
    if time_limit_ms > 0 {
        let started_ms = read_u64_field(budget, "started_ms").unwrap_or_else(now_ms);
        let elapsed_ms = now_ms().saturating_sub(started_ms);
        if elapsed_ms >= time_limit_ms {
            return Some(format!(
                "Per-turn time budget reached ({}s / {}s).",
                elapsed_ms / 1000,
                (time_limit_ms / 1000).max(1),
            ));
        }
    }
    None
}

/// Advance the per-turn tool-step counter and report if either the tool-step
/// budget or time budget is now exhausted.
pub(crate) fn record_step(st: &mut Json) -> Option<String> {
    ensure_active(st);
    let mut budget = get(st, STATE_KEY).clone();
    let steps = read_u64_field(&budget, "steps").unwrap_or(0).saturating_add(1);
    put(&mut budget, "steps", Num(steps.to_string()));
    let already_forced = boolean(&budget, "forced");
    put(st, STATE_KEY, budget);
    if already_forced {
        return None;
    }
    exhausted_reason(st)
}

/// Concise-finalization and turn-budget pacing guidance injected into the system
/// prompt on active tool turns when a finite budget is configured.
pub(crate) fn prompt_pacing_note(st: &Json) -> Option<String> {
    let budget = get(st, STATE_KEY);
    if !matches!(budget, Obj(_)) || boolean(budget, "forced") {
        return None;
    }
    let steps = read_u64_field(budget, "steps").unwrap_or(0);
    let step_limit = read_u64_field(budget, "step_limit").unwrap_or(0);
    let time_limit_ms = read_u64_field(budget, "time_limit_ms").unwrap_or(0);
    if step_limit == 0 && time_limit_ms == 0 {
        return None;
    }
    if steps == 0 {
        return Some(
            "Work efficiently within the turn budget: gather only the evidence needed, avoid rereading already-covered file ranges, keep internal reasoning brief, and write your concise final verdict as soon as you have enough information.".to_string(),
        );
    }
    let mut parts = Vec::new();
    if step_limit > 0 {
        let rem_steps = step_limit.saturating_sub(steps);
        parts.push(format!("{rem_steps} of {step_limit} tool steps"));
    }
    let mut half_elapsed = step_limit > 0 && steps.saturating_mul(2) >= step_limit;
    if time_limit_ms > 0 {
        let started_ms = read_u64_field(budget, "started_ms").unwrap_or_else(now_ms);
        let elapsed_ms = now_ms().saturating_sub(started_ms);
        let rem_ms = time_limit_ms.saturating_sub(elapsed_ms);
        if rem_ms.saturating_mul(2) <= time_limit_ms {
            half_elapsed = true;
        }
        parts.push(format!(
            "{}s of {}s remaining",
            rem_ms.saturating_add(999) / 1000,
            (time_limit_ms / 1000).max(1),
        ));
    }
    let budget_summary = parts.join(", ");
    if half_elapsed {
        Some(format!(
            "Turn budget pacing ({budget_summary}): you have already gathered tool evidence and passed half the budget. Keep internal reasoning very brief and emit your concise final verdict directly now unless one essential unread piece is still missing."
        ))
    } else {
        Some(format!(
            "Efficiency ({budget_summary}): once you have read the requested files or diff, keep internal reasoning brief and write your concise final answer directly without rereading covered ranges or exhaustively re-checking settled details."
        ))
    }
}

/// Compute `(stream_stall_ms, provider_deadline_ms, reasoning_budget_ms)` for
/// the next model HTTP request so the transport stall timeout, overall turn
/// deadline, and single-step reasoning-only reserve stay consistent with the
/// active configurable per-turn time budget.
/// `provider_deadline_ms == 0` and `reasoning_budget_ms == 0` mean unlimited.
pub(crate) fn provider_deadlines(st: &Json, forcing_answer: bool) -> (u64, u64, u64) {
    let budget = get(st, STATE_KEY);
    let stall_ms = read_u64_field(budget, "stall_timeout_ms")
        .unwrap_or_else(|| configured_stream_stall_secs(st).saturating_mul(1000))
        .max(1_000);
    let time_limit_ms = read_u64_field(budget, "time_limit_ms")
        .unwrap_or_else(|| configured_time_budget_secs(st).saturating_mul(1000));
    if time_limit_ms == 0 {
        return (stall_ms, 0, 0);
    }
    let started_ms = read_u64_field(budget, "started_ms").unwrap_or_else(now_ms);
    let elapsed_ms = now_ms().saturating_sub(started_ms);
    let remaining_ms = time_limit_ms.saturating_sub(elapsed_ms);
    if !forcing_answer {
        let deadline_ms = remaining_ms.max(1_000);
        let steps = read_u64_field(budget, "steps").unwrap_or(0);
        // Bound a single continuous reasoning-only burst (zero visible text and
        // zero tool-call output) proportionally to the configured turn time
        // budget so a read-only audit cannot spend the entire turn ruminating
        // without output. Scaling turn_time_budget_seconds scales this budget;
        // setting turn_time_budget_seconds=0 disables it completely.
        let divisor = if steps > 0 { 3 } else { 2 };
        let reasoning_ms = (time_limit_ms / divisor)
            .max(2_000.min(time_limit_ms))
            .min(deadline_ms);
        return (stall_ms, deadline_ms, reasoning_ms);
    }
    // Give the forced final-answer step a bounded window so the model can emit
    // its concise plain-text verdict even if the tool-turn time budget just hit 0,
    // while strictly capping reasoning-only output (zero visible answer bytes)
    // so a forced step can never spend its whole reserve on reasoning-only output.
    let rescues = read_u64_field(budget, "forced_rescues").unwrap_or(0);
    let max_reserve = if rescues == 0 { 120_000 } else { 90_000 };
    let reserve_cap = time_limit_ms.max(3_000).min(max_reserve);
    let reserve_ms = if time_limit_ms >= 60_000 {
        stall_ms.max(reserve_cap).min(max_reserve)
    } else {
        stall_ms.min(reserve_cap).max(2_000)
    };
    let deadline_ms = remaining_ms.max(reserve_ms);
    let reasoning_cap = if rescues == 0 { 30_000 } else { 20_000 };
    let reasoning_ms = (deadline_ms / 4)
        .max(1_000)
        .min(reasoning_cap)
        .min((deadline_ms / 2).max(1_000));
    (stall_ms, deadline_ms, reasoning_ms)
}

/// Apply CLI-provided budget overrides directly onto `state["resources"]` at startup
/// so they are active immediately and visible in App settings -> Resources.
pub(crate) fn apply_startup_overrides(
    st: &mut Json,
    step_budget: Option<usize>,
    time_budget_secs: Option<u64>,
    stream_stall_secs: Option<u64>,
) {
    if step_budget.is_none() && time_budget_secs.is_none() && stream_stall_secs.is_none() {
        return;
    }
    let mut resources = match get(st, "resources") {
        Obj(_) => get(st, "resources").clone(),
        _ => obj(vec![]),
    };
    if let Some(steps) = step_budget {
        put(&mut resources, "turn_step_budget", s(&steps.to_string()));
    }
    if let Some(secs) = time_budget_secs {
        put(&mut resources, "turn_time_budget_seconds", s(&secs.to_string()));
    }
    if let Some(secs) = stream_stall_secs {
        put(&mut resources, "stream_stall_seconds", s(&secs.to_string()));
    }
    put(st, "resources", resources);
}

/// Apply any CLI overrides stored via `set_cli_overrides` onto `state["resources"]`.
pub(crate) fn apply_cli_overrides(st: &mut Json) {
    let step = match CLI_STEP_BUDGET.load(Ordering::Relaxed) {
        UNSET => None,
        v => Some((v as usize).min(MAX_STEP_BUDGET)),
    };
    let time = match CLI_TIME_BUDGET_SECS.load(Ordering::Relaxed) {
        UNSET => None,
        v => Some(v.min(MAX_TIME_BUDGET_SECS)),
    };
    let stall = match CLI_STREAM_STALL_SECS.load(Ordering::Relaxed) {
        UNSET => None,
        v => Some(v.clamp(1, MAX_STREAM_STALL_SECS)),
    };
    apply_startup_overrides(st, step, time, stall);
}
