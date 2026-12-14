//! Verification twin for local image facts.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, _action: &str) -> bool {
    match permission_mode {
        "yolo" | "limited" => true,
        _ => false,
    }
}

#[path = "../core/image_facts_model.rs"]
mod image_facts_model;

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "facts"));
    assert!(yolo_probe("yolo", "solve"));
    assert!(yolo_probe("limited", "facts"));
    assert!(!yolo_probe("review", "facts"));
    assert!(image_facts_model::stands_down("yolo", "facts"));
    assert!(!image_facts_model::prompts("yolo", "solve"));
    assert!(image_facts_model::refuse_challenge("solve", "").is_err());
}

fn main() {}
