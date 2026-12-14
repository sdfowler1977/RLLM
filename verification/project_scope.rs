//! Verification twin for the stored engagement scope.
//!
//! The real wrapper is core/project_scope.rs. This file is the parent that
//! wrapper expects: the session value, the Json helpers, and the neighbor calls.
#![allow(dead_code)]

include!("assess_json.rs");

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

#[path = "../core/permissions.rs"]
mod permissions;

#[path = "../core/project_scope.rs"]
mod project_scope;

#[path = "../core/project_scope_model.rs"]
mod project_scope_model;

mod harness_rules {
    use super::*;

    pub(super) fn check(st: &Json, tool: &str, args: &Json, _model_origin: bool) -> Result<()> {
        permissions::check(st, tool)?;
        risk_guard::gate(st, tool, args)?;
        Ok(())
    }

    pub(super) fn readonly(tool: &str, args: &Json) -> bool {
        if tool == project_scope::TOOL {
            return project_scope::read_only(args);
        }
        false
    }

    pub(super) fn review_required(_st: &Json, _call: &Json) -> bool {
        false
    }
}

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let read = matches!(action, "get" | "check" | "list_companies");
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

fn proposal(action: &str) -> Json {
    obj(vec![("tool", s(project_scope::TOOL)), ("args", obj(vec![("action", s(action))]))])
}

fn scope_args() -> Json {
    obj(vec![
        ("action", s("set")),
        ("name", s("Desk")),
        ("targets", Arr(vec![s("app.example")])),
    ])
}

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "set"));
    assert!(yolo_probe("yolo", "get"));
    assert!(yolo_probe("limited", "get"));
    assert!(!yolo_probe("limited", "set"));
    assert!(!yolo_probe("review", "get"));
    assert!(project_scope_model::stands_down("yolo", "set"));
    assert!(!project_scope_model::prompts("yolo", "check"));
}

#[test]
fn execute_stores_the_scope_and_refuses_an_outside_asset() {
    let rejected = project_scope::validate(&s("no")).unwrap_err();
    assert_eq!(rejected, "Project scope arguments must be an object");
    let mut st = obj(vec![("permission_mode", s("yolo"))]);
    let stored = project_scope::execute(&mut st, &scope_args(), false).unwrap();
    quiet(&st);
    assert!(stored.contains("Desk"));
    assert!(stored.contains("app.example"));
    let read = project_scope::execute(&mut st, &obj(vec![("action", s("get"))]), false).unwrap();
    quiet(&st);
    assert!(read.contains("Desk"));
    assert!(read.contains("app.example"));
    let outside = project_scope::execute(
        &mut st,
        &obj(vec![("action", s("check")), ("asset", s("other.test"))]),
        false,
    )
    .unwrap_err();
    assert!(outside.contains("outside the declared project scope"));
    assert!(!outside.to_ascii_lowercase().contains("prompt"));
    quiet(&st);
    let get_outside = project_scope::execute(
        &mut st,
        &obj(vec![("action", s("get")), ("asset", s("other.test"))]),
        false,
    )
    .unwrap_err();
    assert!(get_outside.contains("outside the declared project scope"));
    quiet(&st);
    let inside = project_scope::execute(
        &mut st,
        &obj(vec![("action", s("check")), ("asset", s("app.example"))]),
        false,
    )
    .unwrap();
    assert!(inside.contains("\"in_scope\":true"));
    project_scope::require_if_set(&st, "app.example").expect("an in-scope asset passes");
    let refused = project_scope::require_if_set(&st, "other.test").unwrap_err();
    assert!(refused.contains("outside the declared project scope"));
    quiet(&st);
    risk_guard::gate(&st, project_scope::TOOL, &scope_args()).expect("the guard does not block");
    quiet(&st);
}

#[test]
fn yolo_stands_down_through_the_real_permission_check() {
    let yolo = obj(vec![("permission_mode", s("yolo"))]);
    let limited = obj(vec![("permission_mode", s("limited"))]);
    let review = obj(vec![("permission_mode", s("review"))]);
    for action in ["set", "get", "check", "list_companies"] {
        let call = proposal(action);
        assert!(!harness_rules::review_required(&yolo, &call), "{action}");
        assert!(permissions::stands_down(&yolo, &call), "{action}");
        assert!(!permissions::stands_down(&review, &call), "{action}");
        quiet(&yolo);
    }
    assert!(permissions::stands_down(&limited, &proposal("get")));
    assert!(!permissions::stands_down(&limited, &proposal("set")));
    assert!(risk_guard::ordinary_tool_stands_down("yolo"));
    assert!(!risk_guard::ordinary_tool_stands_down("review"));
}

fn main() {}
