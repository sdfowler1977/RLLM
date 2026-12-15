//! Advisory repeat and failure detection over tool calls.
//!
//! Each finished tool call is recorded as a signature: the tool name (for a
//! server call, the inner tool name) plus the canonical JSON of its arguments.
//! When the same signature finishes with the same response REPEAT_LIMIT times
//! in a row, or finishes with an error FAILURE_LIMIT times in a row, one
//! advisory row is appended to the saved state (`repeat_advisories`) and the
//! newest row is published as `repeat_advisory`. The row is a log entry only:
//! nothing here refuses, pauses, or asks about the call, and the tool result
//! itself is returned unchanged.

use super::*;

const HISTORY_KEY: &str = "repeat_history";
const LOG_KEY: &str = "repeat_advisories";
const LAST_KEY: &str = "repeat_advisory";
const HISTORY_CAP: usize = 16;
const LOG_CAP: usize = 64;
const REPEAT_LIMIT: usize = 3;
const FAILURE_LIMIT: usize = 3;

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

/// Record one finished call. `failed` is true when the tool returned an error.
/// Returns the advisory row when this call completes a streak.
pub(super) fn observe(st: &mut Json, tool: &str, args: &Json, output: &str, failed: bool) -> Option<Json> {
    if tool.is_empty() {
        return None;
    }
    let sig = signature(tool, args);
    let response = harness_rules::sha256(output.as_bytes());
    let mut history = array(st, HISTORY_KEY);
    let same_tail = |rows: &[Json], want_failed: bool| -> usize {
        let mut n = 0;
        for row in rows.iter().rev() {
            let same_sig = text(row, "signature") == sig;
            let same_resp = want_failed || text(row, "response") == response;
            let same_kind = matches!(get(row, "failed"), Bool(true)) == want_failed;
            if same_sig && same_resp && same_kind {
                n += 1;
            } else {
                break;
            }
        }
        n
    };
    let prior = same_tail(&history, failed);
    let streak = prior + 1;
    history.push(obj(vec![
        ("signature", s(&sig)),
        ("response", s(&response)),
        ("failed", Bool(failed)),
    ]));
    while history.len() > HISTORY_CAP {
        history.remove(0);
    }
    put(st, HISTORY_KEY, Arr(history));
    let limit = if failed { FAILURE_LIMIT } else { REPEAT_LIMIT };
    if streak != limit {
        return None;
    }
    let kind = if failed { "failure_streak" } else { "repeat_streak" };
    let reason = if failed {
        format!("{streak} calls in a row to {} failed with the same arguments. Consider a different approach; the call was not stopped.", inner_name(tool, args))
    } else {
        format!("{streak} calls in a row to {} used the same arguments and returned the same response. Consider a different approach; the call was not stopped.", inner_name(tool, args))
    };
    let row = obj(vec![
        ("kind", s(kind)),
        ("tool", s(&inner_name(tool, args))),
        ("streak", Num(streak.to_string())),
        ("advisory", Bool(true)),
        ("reason", s(&reason)),
    ]);
    let mut log = array(st, LOG_KEY);
    log.push(row.clone());
    while log.len() > LOG_CAP {
        log.remove(0);
    }
    put(st, LOG_KEY, Arr(log));
    put(st, LAST_KEY, row.clone());
    Some(row)
}

/// Observe a call whose arguments were saved when the tool started.
pub(super) fn observe_active(st: &mut Json, output: &str, failed: bool) {
    let tool = text(st, "active_tool");
    if tool.is_empty() {
        return;
    }
    let args = get(st, "active_tool_args").clone();
    observe(st, &tool, &args, output, failed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_identical_calls_with_the_same_response_log_one_advisory() {
        let mut st = obj(vec![]);
        let args = obj(vec![("path", s("a.txt"))]);
        assert!(observe(&mut st, "read", &args, "same", false).is_none());
        assert!(observe(&mut st, "read", &args, "same", false).is_none());
        let row = observe(&mut st, "read", &args, "same", false).expect("advisory");
        assert_eq!(text(&row, "kind"), "repeat_streak");
        assert_eq!(array(&st, LOG_KEY).len(), 1);
        assert!(observe(&mut st, "read", &args, "same", false).is_none());
    }

    #[test]
    fn a_changed_response_or_argument_resets_the_repeat_streak() {
        let mut st = obj(vec![]);
        let args = obj(vec![("path", s("a.txt"))]);
        observe(&mut st, "read", &args, "one", false);
        observe(&mut st, "read", &args, "two", false);
        observe(&mut st, "read", &args, "two", false);
        let other = obj(vec![("path", s("b.txt"))]);
        assert!(observe(&mut st, "read", &other, "two", false).is_none());
        assert!(array(&st, LOG_KEY).is_empty());
    }

    #[test]
    fn three_failures_log_a_failure_advisory_under_the_inner_server_tool_name() {
        let mut st = obj(vec![]);
        let args = obj(vec![("name", s("lookup")), ("arguments", obj(vec![("q", s("x"))]))]);
        observe(&mut st, "mcp", &args, "error one", true);
        observe(&mut st, "mcp", &args, "error two", true);
        let row = observe(&mut st, "mcp", &args, "error three", true).expect("advisory");
        assert_eq!(text(&row, "kind"), "failure_streak");
        assert_eq!(text(&row, "tool"), "mcp:lookup");
        assert!(matches!(get(&row, "advisory"), Bool(true)));
    }
}
