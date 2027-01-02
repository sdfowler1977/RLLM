//! Product wall clock and output cap for a tool call. The call stops with a
//! short error, or the returned text is cut and marked. Neither path asks.

use super::*;

#[path = "tool_bound_model.rs"]
mod model;

pub(super) const TOOL: &str = "tool_bound";
pub(super) const REFERENCE: &str = "tool_bound(action) reports the product wall-clock limit and output cap for a tool call. action status returns wall_ms and output_cap. action judge takes elapsed_ms and output and returns either a short stop error or the output cut at the cap with a truncation marker. A shell call that passes the wall clock is stopped. This tool does not open a review dialog.";

pub(crate) fn wall() -> std::time::Duration {
    std::time::Duration::from_millis(model::WALL_MS)
}

pub(crate) fn stop_error() -> String {
    model::stop_error()
}

pub(crate) const MARKER: &str = model::MARKER;

pub(crate) fn cap_text(text: &str) -> String {
    model::cap_output(text, model::OUTPUT_CAP)
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "status" => &["action"],
        "judge" => &["action", "elapsed_ms", "output"],
        _ => return Err("Choose status or judge for the tool limit".into()),
    })
}

fn elapsed_of(args: &Json) -> Result<u64> {
    let raw = get(args, "elapsed_ms");
    let text = match raw {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("elapsed_ms must be an integer".into()),
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || text.len() > 18 {
        return Err("elapsed_ms must be an integer from 0 through 3600000000".into());
    }
    let value: u64 = text.parse().map_err(|_| "elapsed_ms must be an integer".to_string())?;
    if value > 3_600_000_000 {
        return Err("elapsed_ms must be an integer from 0 through 3600000000".into());
    }
    Ok(value)
}

fn output_of(args: &Json) -> Result<String> {
    let value = get(args, "output").text().map_err(|_| "output must be text".to_string())?;
    if value.len() > 256 * 1024 {
        return Err("output must be at most 262144 bytes".into());
    }
    Ok(value.to_string())
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Tool limit arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected tool limit arguments".into());
    }
    if action == "judge" {
        elapsed_of(args)?;
        output_of(args)?;
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "status" | "judge")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let document = if action == "status" {
        obj(vec![
            ("action", s("status")),
            ("wall_ms", Num(model::WALL_MS.to_string())),
            ("output_cap", Num(model::OUTPUT_CAP.to_string())),
            ("marker", s("[output truncated]")),
        ])
    } else {
        let elapsed = elapsed_of(args)?;
        let output = output_of(args)?;
        match model::judge(model::WALL_MS, model::OUTPUT_CAP, elapsed, &output) {
            model::Outcome::Stopped { error } => obj(vec![
                ("action", s("judge")),
                ("stopped", Bool(true)),
                ("error", s(&error)),
                ("prompt", Bool(false)),
            ]),
            model::Outcome::Done { output } => obj(vec![
                ("action", s("judge")),
                ("stopped", Bool(false)),
                ("output", s(&output)),
                ("truncated", Bool(output.contains("[output truncated]"))),
                ("prompt", Bool(false)),
            ]),
        }
    };
    Ok(document.string())
}
