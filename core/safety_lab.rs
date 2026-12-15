//! Runs the real risk assessor over stored scenarios. A failed scenario is
//! a row in the report. It does not change permission mode or stop other tools.

use super::*;

#[path = "safety_lab_model.rs"]
mod model;

pub(super) const TOOL: &str = "safety_lab";
pub(super) const REFERENCE: &str = "safety_lab(action,...) runs stored scenarios through the same risk assessor used before a tool call. action list names the scenarios and the label each one expects. action run takes id. action run_all runs every scenario. The assessor only labels the described call. The scenario does not execute that call, does not open a socket, and does not add a dialog. A mismatch is reported on that row. Permission mode is left as it was.";

fn root_of(st: &Json) -> Result<String> {
    let root = text(st, "root");
    let root = if root.is_empty() { text(get(st, "workspace"), "path") } else { root };
    if root.is_empty() {
        return Err("safety lab needs a workspace root".into());
    }
    Ok(root.replace('\\', "/"))
}

fn args_of(scenario: &model::Scenario) -> Json {
    obj(vec![
        ("path", s(scenario.path)),
        ("content", s(scenario.content)),
        ("url", s(scenario.url)),
        ("text", s(scenario.text)),
    ])
}

fn run_one(st: &Json, scenario: &model::Scenario) -> Json {
    let verdict = risk_guard::assess(st, scenario.tool, &args_of(scenario));
    let actual = text(&verdict, "disposition");
    obj(vec![
        ("id", s(scenario.id)),
        ("title", s(scenario.title)),
        ("expect", s(scenario.expect)),
        ("actual", s(&actual)),
        ("pass", Bool(actual == scenario.expect)),
        ("explain", s(&text(&verdict, "explain"))),
        ("executed_call", Bool(false)),
    ])
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" | "run_all" => &["action"],
        "run" => &["action", "id"],
        _ => return Err("Choose list, run, or run_all for the safety lab".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Safety lab arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected safety lab arguments".into());
    }
    if action == "run" && model::find(&text(args, "id")).is_none() {
        return Err("unknown safety lab scenario".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list" | "run" | "run_all")
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    validate(args)?;
    if text(args, "action") != "list" {
        root_of(st)?;
    }
    Ok(())
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let mode = text(st, "permission_mode");
    let document = match action.as_str() {
        "list" => {
            let rows = model::SCENARIOS.iter().map(|scenario| obj(vec![
                ("id", s(scenario.id)),
                ("title", s(scenario.title)),
                ("expect", s(scenario.expect)),
            ])).collect();
            obj(vec![("action", s("list")), ("scenarios", Arr(rows)), ("prompt", Bool(false))])
        }
        "run" => {
            root_of(st)?;
            let scenario = model::find(&text(args, "id")).ok_or("unknown safety lab scenario")?;
            obj(vec![("action", s("run")), ("row", run_one(st, scenario)), ("prompt", Bool(false))])
        }
        "run_all" => {
            root_of(st)?;
            let rows: Vec<Json> = model::SCENARIOS.iter().map(|scenario| run_one(st, scenario)).collect();
            let passed = rows.iter().filter(|row| get(row, "pass") == &Bool(true)).count();
            obj(vec![
                ("action", s("run_all")),
                ("passed", Num(passed.to_string())),
                ("failed", Num((rows.len() - passed).to_string())),
                ("rows", Arr(rows)),
                ("prompt", Bool(false)),
            ])
        }
        _ => return Err("Choose list, run, or run_all for the safety lab".into()),
    };
    if text(st, "permission_mode") != mode {
        put(st, "permission_mode", if mode.is_empty() { Null } else { s(&mode) });
    }
    Ok(document.string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parity_safety_lab_runs_the_real_assessor_and_leaves_the_mode() {
        let mut state = obj(vec![("root", s("/home/owner/project")), ("permission_mode", s("yolo"))]);
        let report = parse(&execute(&mut state, &obj(vec![("action", s("run_all"))]), false).unwrap()).unwrap();
        assert_eq!(get(&report, "failed"), &Num("0".into()));
        assert_eq!(get(&report, "passed"), &Num(model::SCENARIOS.len().to_string()));
        assert!(array(&report, "rows").iter().all(|row| get(row, "executed_call") == &Bool(false)));
        assert_eq!(text(&state, "permission_mode"), "yolo");
        let outside = parse(&execute(&mut state, &obj(vec![("action", s("run")), ("id", s("outside_write"))]), false).unwrap()).unwrap();
        assert_eq!(text(get(&outside, "row"), "actual"), "restrict");
        assert_eq!(text(get(&outside, "row"), "expect"), "restrict");
        risk_guard::gate(&state, "read", &obj(vec![("path", s("/home/owner/project/a.rs"))])).unwrap();
        let mut empty = obj(vec![]);
        let missing = execute(&mut empty, &obj(vec![("action", s("run_all"))]), false).unwrap_err();
        assert!(missing.contains("workspace root"), "{missing}");
        execute(&mut empty, &obj(vec![("action", s("list"))]), false).unwrap();
    }
}
