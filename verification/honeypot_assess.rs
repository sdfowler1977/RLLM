//! Verification twin for the local deception score.
//!
//! The real wrapper is core/honeypot_assess.rs. This file is the parent that
//! wrapper expects. Scope checks go through the real project_scope wrapper.
#![allow(dead_code)]

include!("assess_json.rs");

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

#[path = "../core/permissions.rs"]
mod permissions;

#[path = "../core/project_scope.rs"]
mod project_scope;

#[path = "../core/honeypot_assess.rs"]
mod honeypot_assess;

#[path = "../core/honeypot_assess_model.rs"]
mod honeypot_assess_model;

mod harness_rules {
    use super::*;

    pub(super) fn check(st: &Json, tool: &str, args: &Json, _model_origin: bool) -> Result<()> {
        permissions::check(st, tool)?;
        risk_guard::gate(st, tool, args)?;
        Ok(())
    }

    pub(super) fn readonly(tool: &str, args: &Json) -> bool {
        if tool == honeypot_assess::TOOL {
            return honeypot_assess::read_only(args);
        }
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
    let read = action == "assess";
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

fn proposal(action: &str) -> Json {
    obj(vec![("tool", s(honeypot_assess::TOOL)), ("args", obj(vec![("action", s(action))]))])
}

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "assess"));
    assert!(yolo_probe("limited", "assess"));
    assert!(!yolo_probe("review", "assess"));
    assert!(honeypot_assess_model::stands_down("yolo", "assess"));
    assert!(!honeypot_assess_model::prompts("yolo", "assess"));
    let scored = honeypot_assess_model::assess(&honeypot_assess_model::Traits::default());
    assert!(!scored.used_network);
    assert!(!scored.blocks);
    assert!(!scored.prompts);
}

#[test]
fn execute_scores_recorded_traits_without_a_network_call() {
    let rejected = honeypot_assess::validate(&Num("1".into())).unwrap_err();
    assert_eq!(rejected, "Honeypot arguments must be an object");
    let mut st = obj(vec![("permission_mode", s("yolo"))]);
    project_scope::execute(
        &mut st,
        &obj(vec![
            ("action", s("set")),
            ("name", s("Desk")),
            ("targets", Arr(vec![s("app.example")])),
        ]),
        false,
    )
    .unwrap();
    let scored = honeypot_assess::execute(
        &mut st,
        &obj(vec![
            ("action", s("assess")),
            ("target", s("app.example")),
            ("service", s("ssh")),
            ("banner", s("SSH-2.0-fixture-decoy")),
            ("technologies", Arr(vec![s("fixture-decoy")])),
            ("paths", Arr(vec![s("/.env")])),
        ]),
        false,
    )
    .unwrap();
    quiet(&st);
    let doc = parse(&scored).unwrap();
    assert_eq!(get(&doc, "used_network"), &Bool(false));
    assert_eq!(get(&doc, "blocks"), &Bool(false));
    assert_eq!(get(&doc, "prompts"), &Bool(false));
    assert_eq!(text(&doc, "level"), "high");
    let quiet_score = honeypot_assess::execute(
        &mut st,
        &obj(vec![
            ("action", s("assess")),
            ("target", s("app.example")),
            ("service", s("ssh")),
            ("banner", s("SSH-2.0-stock-service")),
        ]),
        false,
    )
    .unwrap();
    let quiet_doc = parse(&quiet_score).unwrap();
    assert_eq!(get(&quiet_doc, "likelihood"), &Num("0".into()));
    assert_eq!(get(&quiet_doc, "blocks"), &Bool(false));
    assert_eq!(get(&quiet_doc, "prompts"), &Bool(false));
    assert_eq!(get(&quiet_doc, "used_network"), &Bool(false));
    quiet(&st);
    let outside = honeypot_assess::execute(
        &mut st,
        &obj(vec![("action", s("assess")), ("target", s("other.test"))]),
        false,
    )
    .unwrap_err();
    assert!(outside.contains("outside the declared project scope"));
    assert!(!outside.to_ascii_lowercase().contains("prompt"));
    quiet(&st);
    risk_guard::gate(&st, honeypot_assess::TOOL, &obj(vec![("action", s("assess"))])).expect("the guard does not block");
    quiet(&st);
}

#[test]
fn yolo_stands_down_through_the_real_permission_check() {
    let call = proposal("assess");
    let yolo = obj(vec![("permission_mode", s("yolo"))]);
    let limited = obj(vec![("permission_mode", s("limited"))]);
    let review = obj(vec![("permission_mode", s("review"))]);
    assert!(!harness_rules::review_required(&yolo, &call));
    assert!(permissions::stands_down(&yolo, &call));
    assert!(permissions::stands_down(&limited, &call));
    assert!(!permissions::stands_down(&review, &call));
    quiet(&yolo);
    assert!(risk_guard::ordinary_tool_stands_down("yolo"));
    assert!(!risk_guard::ordinary_tool_stands_down("review"));
}

fn main() {}
