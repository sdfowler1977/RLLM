//! Verification twin for the stored workflow graph.
//!
//! The permission probe matches the product decision for a tool that adds no
//! review-required path: YOLO stands down for every call, including a mutation.
//! Limited stands down only for the read. Any other mode does not.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let readonly = matches!(action, "list" | "get" | "show");
    match permission_mode {
        "yolo" => true,
        "limited" => readonly,
        _ => false,
    }
}

#[path = "../core/workflow_model.rs"]
mod workflow_model;

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "create"));
    assert!(yolo_probe("yolo", "step"));
    assert!(yolo_probe("yolo", "start"));
    assert!(yolo_probe("yolo", "list"));
    assert!(yolo_probe("limited", "list"));
    assert!(yolo_probe("limited", "get"));
    assert!(yolo_probe("limited", "show"));
    assert!(!yolo_probe("limited", "create"));
    assert!(!yolo_probe("limited", "step"));
    assert!(!yolo_probe("review", "list"));
    assert!(!yolo_probe("review", "create"));
    assert!(!yolo_probe("review", "step"));
}

fn main() {}
