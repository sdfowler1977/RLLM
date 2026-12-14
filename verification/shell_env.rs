//! Twin for the child environment filter.
//!
//! The permission probe matches a tool that adds no review-required path.
//! YOLO stands down for every call. Limited stands down for the read.
#![allow(dead_code)]

#[path = "../core/shell_env_model.rs"]
mod shell_env_model;

#[test]
fn yolo_stands_down() {
    assert!(shell_env_model::stands_down("yolo", false));
    assert!(shell_env_model::stands_down("yolo", true));
    assert_eq!(shell_env_model::prompt_count("yolo"), 0);
    assert!(shell_env_model::stands_down("limited", true));
    assert!(!shell_env_model::stands_down("limited", false));
    assert!(!shell_env_model::stands_down("review", true));
}

fn main() {}
