//! Verification twin for the coverage model.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let read = action == "report";
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

#[path = "../core/domain_coverage_model.rs"]
mod domain_coverage_model;

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "report"));
    assert!(yolo_probe("limited", "report"));
    assert!(!yolo_probe("review", "report"));
    assert!(domain_coverage_model::stands_down("yolo", "report"));
    assert!(!domain_coverage_model::prompts("yolo", "report"));
    assert_eq!(domain_coverage_model::domain_keys().len(), 9);
}

fn main() {}
