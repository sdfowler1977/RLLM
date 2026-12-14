//! Verification twin for coverage of recorded facts and findings.
//!
//! The real wrapper is core/domain_coverage.rs. Scope, campaign facts, and
//! finding bodies are the real modules that wrapper calls.
#![allow(dead_code)]

include!("assess_json.rs");

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

#[path = "../core/permissions.rs"]
mod permissions;

#[path = "../core/project_scope.rs"]
mod project_scope;

#[path = "../core/campaign.rs"]
mod campaign;

#[path = "../core/findings.rs"]
mod findings;

#[path = "../core/domain_coverage.rs"]
mod domain_coverage;

#[path = "../core/domain_coverage_model.rs"]
mod domain_coverage_model;

mod harness_rules {
    use super::*;

    pub(super) fn check(st: &Json, tool: &str, args: &Json, _model_origin: bool) -> Result<()> {
        permissions::check(st, tool)?;
        risk_guard::gate(st, tool, args)?;
        Ok(())
    }

    pub(super) fn readonly(tool: &str, args: &Json) -> bool {
        if tool == domain_coverage::TOOL {
            return domain_coverage::read_only(args);
        }
        if tool == project_scope::TOOL {
            return project_scope::read_only(args);
        }
        if tool == campaign::TOOL {
            return campaign::read_only(args);
        }
        if tool == findings::TOOL {
            return findings::read_only(args);
        }
        false
    }

    pub(super) fn review_required(_st: &Json, _call: &Json) -> bool {
        false
    }

    pub(super) fn sha256(bytes: &[u8]) -> String {
        super::sha256(bytes)
    }
}

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let read = action == "report";
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

fn proposal(action: &str) -> Json {
    obj(vec![("tool", s(domain_coverage::TOOL)), ("args", obj(vec![("action", s(action))]))])
}

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "report"));
    assert!(yolo_probe("limited", "report"));
    assert!(!yolo_probe("review", "report"));
    assert!(domain_coverage_model::stands_down("yolo", "report"));
    assert!(!domain_coverage_model::prompts("yolo", "report"));
    assert_eq!(domain_coverage_model::domain_keys().len(), 9);
}

#[test]
fn execute_reports_touched_and_untouched_from_recorded_facts_and_findings() {
    let rejected = domain_coverage::validate(&Arr(vec![])).unwrap_err();
    assert_eq!(rejected, "Coverage arguments must be an object");
    let mut bare = obj(vec![("permission_mode", s("yolo"))]);
    let missing = domain_coverage::execute(&mut bare, &obj(vec![("action", s("report"))]), false).unwrap_err();
    assert_eq!(missing, "No project scope is declared");
    quiet(&bare);
    let mut st = obj(vec![("permission_mode", s("yolo"))]);
    project_scope::execute(
        &mut st,
        &obj(vec![
            ("action", s("set")),
            ("name", s("Desk")),
            ("targets", Arr(vec![s("app.example"), s("10.1.2.3"), s("idle.example")])),
        ]),
        false,
    )
    .unwrap();
    campaign::execute(
        &mut st,
        &obj(vec![
            ("action", s("add_intents")),
            ("name", s("Desk")),
            ("intents", Arr(vec![obj(vec![("summary", s("Map the entry points"))])])),
        ]),
        false,
    )
    .unwrap();
    campaign::execute(
        &mut st,
        &obj(vec![
            ("action", s("record_facts")),
            ("facts", Arr(vec![obj(vec![("text", s("app.example xss negative result, no script reflection"))])])),
        ]),
        false,
    )
    .unwrap();
    findings::execute(
        &mut st,
        &obj(vec![
            ("action", s("report_finding")),
            ("title", s("10.1.2.3")),
            ("summary", s("banner shows no cve")),
        ]),
        false,
    )
    .unwrap();
    let report = domain_coverage::execute(&mut st, &obj(vec![("action", s("report"))]), false).unwrap();
    quiet(&st);
    let doc = parse(&report).unwrap();
    let touched = array(&doc, "touched");
    let untouched = array(&doc, "untouched");
    assert!(touched.iter().any(|item| item.text().unwrap() == "app.example"));
    assert!(touched.iter().any(|item| item.text().unwrap() == "10.1.2.3"));
    assert!(untouched.iter().any(|item| item.text().unwrap() == "idle.example"));
    assert!(!touched.iter().any(|item| item.text().unwrap() == "idle.example"));
    let outside = domain_coverage::execute(
        &mut st,
        &obj(vec![("action", s("report")), ("asset", s("other.test"))]),
        false,
    )
    .unwrap_err();
    assert!(outside.contains("outside the declared project scope"));
    assert!(!outside.to_ascii_lowercase().contains("prompt"));
    quiet(&st);
    risk_guard::gate(&st, domain_coverage::TOOL, &obj(vec![("action", s("report"))])).expect("the guard does not block");
    quiet(&st);
}

#[test]
fn yolo_stands_down_through_the_real_permission_check() {
    let call = proposal("report");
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
