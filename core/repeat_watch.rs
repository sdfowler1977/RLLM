//! Repeat and failure detection over tool calls with turn-scoped loop breakout.
//!
//! Each finished tool call is recorded with its signature (the tool name, or
//! inner tool name for MCP calls, plus canonical JSON arguments) and the
//! SHA-256 hash of its raw pre-spill output. When the same call signature or
//! the same non-empty output hash repeats REPEAT_LIMIT times in a row (or
//! cycles repeatedly within the recent window), or the same call fails
//! FAILURE_LIMIT times in a row:
//! 1. One advisory row is appended to `repeat_advisories` and published as
//!    `repeat_advisory`, and `repeat_breakout` enters `warn` so the agent is
//!    told to advance to the next distinct chunk/step or answer with what it
//!    already has.
//! 2. If the model advances to a distinct call with a distinct output, the
//!    breakout warning clears automatically.
//! 3. If the model repeats the warned call or output again, `repeat_breakout`
//!    escalates to `force_answer`, pausing tools for one final plain-text
//!    answer turn (and settling deterministically if the model still refuses).

use super::*;

const HISTORY_KEY: &str = "repeat_history";
const LOG_KEY: &str = "repeat_advisories";
const LAST_KEY: &str = "repeat_advisory";
const BREAKOUT_KEY: &str = "repeat_breakout";
const WARNED_KEY: &str = "repeat_warned_keys";
const HISTORY_CAP: usize = 24;
const WARNED_CAP: usize = 32;
const LOG_CAP: usize = 64;
const WINDOW_SIZE: usize = 10;
pub(super) const REPEAT_LIMIT: usize = 3;
const WINDOW_REPEAT_LIMIT: usize = 4;
const FAILURE_LIMIT: usize = 3;
const PREVIEW_BYTES: usize = 1200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RepeatDecision {
    Continue,
    Warn { reason: String },
    Breakout { reason: String },
}

fn inner_name(tool: &str, args: &Json) -> String {
    if tool == "mcp" {
        let name = text(args, "name");
        if !name.is_empty() {
            return format!("mcp:{name}");
        }
        let name = text(args, "tool");
        if !name.is_empty() {
            return format!("mcp:{name}");
        }
    }
    tool.to_string()
}

fn signature(tool: &str, args: &Json) -> String {
    let params = if tool == "mcp" && get(args, "arguments") != &Null {
        get(args, "arguments").clone()
    } else {
        args.clone()
    };
    format!("{}|{}", inner_name(tool, args), params.string())
}

fn record_advisory(st: &mut Json, kind: &str, tool_name: &str, streak: usize, reason: &str) {
    let row = obj(vec![
        ("kind", s(kind)),
        ("tool", s(tool_name)),
        ("streak", Num(streak.to_string())),
        ("advisory", Bool(true)),
        ("reason", s(reason)),
    ]);
    let mut log = array(st, LOG_KEY);
    log.push(row.clone());
    while log.len() > LOG_CAP {
        log.remove(0);
    }
    put(st, LOG_KEY, Arr(log));
    put(st, LAST_KEY, row);
}

fn record_warned_key(st: &mut Json, key: &str) {
    if key.is_empty() {
        return;
    }
    let mut keys = array(st, WARNED_KEY);
    if keys.iter().any(|entry| entry.text().ok() == Some(key)) {
        return;
    }
    keys.push(s(key));
    while keys.len() > WARNED_CAP {
        keys.remove(0);
    }
    put(st, WARNED_KEY, Arr(keys));
}

fn preview_excerpt(output: &str) -> String {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    text_prefix(trimmed, PREVIEW_BYTES).to_string()
}

/// Clear per-turn repeat history and breakout state when starting a new turn,
/// switching conversations, cancelling, or resuming.
pub(super) fn reset_turn(st: &mut Json) {
    put(st, HISTORY_KEY, Null);
    put(st, BREAKOUT_KEY, Null);
    put(st, WARNED_KEY, Null);
}

/// Clear only the active breakout state (e.g. after a final answer settles).
pub(super) fn clear_breakout(st: &mut Json) {
    put(st, BREAKOUT_KEY, Null);
}

pub(super) fn warned(st: &Json) -> bool {
    text(get(st, BREAKOUT_KEY), "stage") == "warn"
}

pub(super) fn forcing_answer(st: &Json) -> bool {
    text(get(st, BREAKOUT_KEY), "stage") == "force_answer"
}

pub(super) fn breakout_reason(st: &Json) -> String {
    text(get(st, BREAKOUT_KEY), "reason")
}

pub(super) fn breakout_preview(st: &Json) -> String {
    text(get(st, BREAKOUT_KEY), "last_output")
}

fn hash_trackable_output(tool: &str, output: &str, failed: bool) -> bool {
    if failed || output.trim().is_empty() {
        return false;
    }
    // Distinct-argument mutating file/folder operations legitimately return
    // short generic confirmations (for example "wrote file" or "New network
    // folder created successfully."). Identical (tool, args) repeats on those
    // tools are still caught by call-signature tracking.
    let short_mutation_ack = output.len() < 128
        && matches!(tool, "write" | "phone_update" | "drive_create" | "drive_update" | "drive_folder");
    !short_mutation_ack
}

/// Check whether a newly proposed tool call repeats the exact `(tool, args)`
/// signature that already triggered an active breakout warning.
pub(super) fn proposal_repeats_warned(st: &Json, tool: &str, args: &Json) -> Option<String> {
    if !warned(st) || tool.is_empty() {
        return None;
    }
    let breakout = get(st, BREAKOUT_KEY);
    let warned_sig = text(breakout, "signature");
    if !warned_sig.is_empty() && warned_sig == signature(tool, args) {
        let reason = text(breakout, "reason");
        return Some(if reason.is_empty() {
            format!("Repeated tool call {} with the same arguments after loop warning.", inner_name(tool, args))
        } else {
            reason
        });
    }
    None
}

/// Escalate an active breakout into `force_answer` so the next model turn runs
/// with tools paused and must answer with gathered context.
pub(super) fn escalate_force_answer(st: &mut Json, reason: &str) {
    let mut breakout = match get(st, BREAKOUT_KEY) {
        Obj(_) => get(st, BREAKOUT_KEY).clone(),
        _ => obj(vec![]),
    };
    put(&mut breakout, "stage", s("force_answer"));
    if !reason.is_empty() {
        put(&mut breakout, "reason", s(reason));
    }
    put(st, BREAKOUT_KEY, breakout);
}

/// Record one finished tool call using its raw pre-spill output.
/// Returns `Warn` when a repeat streak first reaches the breakout threshold,
/// `Breakout` if the model repeats again after being warned, or `Continue`.
pub(super) fn observe(st: &mut Json, tool: &str, args: &Json, output: &str, failed: bool) -> RepeatDecision {
    if tool.is_empty() {
        return RepeatDecision::Continue;
    }
    let name = inner_name(tool, args);
    let sig = signature(tool, args);
    let response = harness_rules::sha256(output.as_bytes());
    let track_output = hash_trackable_output(tool, output, failed);
    let mut history = array(st, HISTORY_KEY);

    let mut sig_streak = 1usize;
    for row in history.iter().rev() {
        if text(row, "signature") == sig && matches!(get(row, "failed"), Bool(true)) == failed {
            sig_streak += 1;
        } else {
            break;
        }
    }

    let mut resp_streak = if track_output { 1usize } else { 0usize };
    if track_output {
        for row in history.iter().rev() {
            if boolean(row, "hash_trackable") && text(row, "response") == response {
                resp_streak += 1;
            } else {
                break;
            }
        }
    }

    let window_start = history.len().saturating_sub(WINDOW_SIZE - 1);
    let window_sig_count = 1 + history[window_start..]
        .iter()
        .filter(|row| text(row, "signature") == sig && matches!(get(row, "failed"), Bool(true)) == failed)
        .count();
    let window_resp_count = if track_output {
        1 + history[window_start..]
            .iter()
            .filter(|row| boolean(row, "hash_trackable") && text(row, "response") == response)
            .count()
    } else {
        0
    };

    history.push(obj(vec![
        ("tool", s(&name)),
        ("signature", s(&sig)),
        ("response", s(&response)),
        ("hash_trackable", Bool(track_output)),
        ("failed", Bool(failed)),
    ]));
    while history.len() > HISTORY_CAP {
        history.remove(0);
    }
    put(st, HISTORY_KEY, Arr(history));

    let call_limit = if tool == "read_overlap" { 2 } else { REPEAT_LIMIT };
    let window_call_limit = if tool == "read_overlap" { 3 } else { WINDOW_REPEAT_LIMIT };
    let same_failure = failed && (sig_streak >= FAILURE_LIMIT || window_sig_count >= WINDOW_REPEAT_LIMIT);
    let same_call = !failed && (sig_streak >= call_limit || window_sig_count >= window_call_limit);
    let same_output = track_output && (resp_streak >= REPEAT_LIMIT || window_resp_count >= WINDOW_REPEAT_LIMIT);

    let prev = get(st, BREAKOUT_KEY).clone();
    let prev_stage = text(&prev, "stage");
    let matches_prev = prev_stage == "warn"
        && ((!text(&prev, "signature").is_empty() && text(&prev, "signature") == sig)
            || (track_output && !text(&prev, "response").is_empty() && text(&prev, "response") == response));

    if !same_failure && !same_call && !same_output && !matches_prev {
        if prev_stage == "warn" {
            // The model moved on to a distinct tool call and distinct output.
            put(st, BREAKOUT_KEY, Null);
        }
        return RepeatDecision::Continue;
    }

    let (kind, streak, reason) = if same_failure {
        let count = sig_streak.max(window_sig_count);
        (
            "failure_streak",
            count,
            format!("{count} calls to {name} failed with the same arguments."),
        )
    } else if same_call && same_output {
        let count = sig_streak.max(resp_streak).max(window_sig_count).max(window_resp_count);
        (
            "repeat_streak",
            count,
            format!("{count} calls to {name} repeated the same arguments and produced identical output."),
        )
    } else if same_call {
        let count = sig_streak.max(window_sig_count);
        (
            "repeat_call_streak",
            count,
            format!("{count} calls to {name} repeated the same arguments."),
        )
    } else {
        let count = resp_streak.max(window_resp_count).max(REPEAT_LIMIT);
        (
            "repeat_output_streak",
            count,
            format!("{count} calls to {name} produced identical output (SHA-256 {}).", &response[..12.min(response.len())]),
        )
    };

    let preview = preview_excerpt(output);
    let sig_key = format!("sig:{sig}");
    let resp_key = format!("resp:{response}");
    let warned_keys = array(st, WARNED_KEY);
    let previously_warned = ((same_failure || same_call)
        && warned_keys.iter().any(|entry| entry.text().ok() == Some(sig_key.as_str())))
        || (same_output && warned_keys.iter().any(|entry| entry.text().ok() == Some(resp_key.as_str())));
    let already_warned = prev_stage == "warn" || prev_stage == "force_answer";
    let escalate = already_warned
        || previously_warned
        || (same_failure && (sig_streak > FAILURE_LIMIT || window_sig_count > WINDOW_REPEAT_LIMIT))
        || (same_call && (sig_streak > REPEAT_LIMIT || window_sig_count > WINDOW_REPEAT_LIMIT))
        || (same_output && (resp_streak > REPEAT_LIMIT || window_resp_count > WINDOW_REPEAT_LIMIT));

    if same_failure || same_call {
        record_warned_key(st, &sig_key);
    }
    if same_output {
        record_warned_key(st, &resp_key);
    }

    if escalate {
        record_advisory(st, kind, &name, streak, &reason);
        put(
            st,
            BREAKOUT_KEY,
            obj(vec![
                ("stage", s("force_answer")),
                ("tool", s(&name)),
                ("signature", s(&sig)),
                ("response", s(&response)),
                ("reason", s(&reason)),
                ("last_output", s(&preview)),
            ]),
        );
        return RepeatDecision::Breakout { reason };
    }

    record_advisory(st, kind, &name, streak, &reason);
    put(
        st,
        BREAKOUT_KEY,
        obj(vec![
            ("stage", s("warn")),
            ("tool", s(&name)),
            ("signature", s(&sig)),
            ("response", s(&response)),
            ("reason", s(&reason)),
            ("last_output", s(&preview)),
        ]),
    );
    RepeatDecision::Warn { reason }
}
