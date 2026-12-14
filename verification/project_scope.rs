//! Verification twin for the engagement scope model.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let read = matches!(action, "get" | "check" | "list_companies");
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

#[path = "../core/project_scope_model.rs"]
mod project_scope_model;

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

fn main() {}
