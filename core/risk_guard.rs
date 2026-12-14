//! Pre-tool runtime risk assessor wiring (white-room).
//! Extends, does not replace, human approval_rules grants.
use super::*;
#[path = "risk_guard_model.rs"]
mod model;

pub(super) const KEY: &str = "risk_guard";

fn workspace_root(st: &Json) -> String {
    let root = text(st, "root");
    if !root.is_empty() {
        return root.replace('\\', "/");
    }
    text(get(st, "workspace"), "path").replace('\\', "/")
}

fn ioc_list(st: &Json) -> Vec<String> {
    array(st, "risk_iocs")
        .into_iter()
        .filter_map(|row| {
            let value = if let Obj(_) = &row {
                let marker = text(&row, "marker");
                if marker.is_empty() {
                    text(&row, "value")
                } else {
                    marker
                }
            } else {
                row.string()
            };
            let trimmed = value.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        })
        .collect()
}

fn fail_closed(st: &Json) -> bool {
    boolean(st, "risk_fail_closed") || boolean(get(st, KEY), "fail_closed")
}

fn call_view(tool: &str, args: &Json) -> model::CallView {
    model::CallView {
        tool: tool.to_string(),
        path: text(args, "path"),
        other: text(args, "other"),
        output: text(args, "output"),
        url: text(args, "url"),
        endpoint: text(args, "endpoint"),
        host: text(args, "host"),
        file: text(args, "file"),
        source: text(args, "source"),
        destination: text(args, "destination"),
        command: text(args, "command"),
        script: text(args, "script"),
        query: text(args, "query"),
        text: text(args, "text"),
        content: text(args, "content"),
        action: text(args, "action"),
        name: text(args, "name"),
        target: text(args, "target"),
        readonly: harness_rules::readonly(tool, args),
    }
}

fn verdict_json(v: &model::Verdict) -> Json {
    let rows: Vec<Json> = v
        .signals
        .iter()
        .map(|sig| {
            obj(vec![
                ("id", s(sig.id)),
                ("confidence", Num(format!("{:.2}", sig.confidence))),
                ("detail", s(&sig.detail)),
            ])
        })
        .collect();
    obj(vec![
        ("disposition", s(v.disposition.as_str())),
        ("confidence", Num(format!("{:.2}", v.confidence))),
        ("signals", Arr(rows)),
        ("explain", s(&v.explain)),
    ])
}

/// Assess a prospective tool call. Never executes the tool.
pub(super) fn assess(st: &Json, tool: &str, args: &Json) -> Json {
    let verdict = model::assess(&call_view(tool, args), &workspace_root(st), &ioc_list(st));
    verdict_json(&verdict)
}

/// Record the verdict on state and refuse pause/quarantine (and restrict when
/// fail-closed is armed on a side-effect tool).
pub(super) fn enforce(st: &mut Json, tool: &str, args: &Json) -> Result<()> {
    let view = call_view(tool, args);
    let verdict = model::assess(&view, &workspace_root(st), &ioc_list(st));
    let document = verdict_json(&verdict);
    put(st, "risk_last_verdict", document.clone());
    let mut log = array(st, "risk_verdicts");
    if log.len() >= 64 {
        log.remove(0);
    }
    log.push(obj(vec![("tool", s(tool)), ("verdict", document)]));
    put(st, "risk_verdicts", Arr(log));
    model::refuse(&verdict, !view.readonly, fail_closed(st)).map_err(|e| e)
}


/// Refuse-only gate for call sites that hold `&Json` (no verdict log write).
pub(super) fn gate(st: &Json, tool: &str, args: &Json) -> Result<()> {
    let view = call_view(tool, args);
    let verdict = model::assess(&view, &workspace_root(st), &ioc_list(st));
    model::refuse(&verdict, !view.readonly, fail_closed(st)).map_err(|e| e)
}
