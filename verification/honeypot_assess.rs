//! Verification twin for the local deception score.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let read = action == "assess";
    match permission_mode {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

#[path = "../core/honeypot_assess_model.rs"]
mod honeypot_assess_model;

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

fn main() {}
