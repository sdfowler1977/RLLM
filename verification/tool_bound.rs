//! Twin for the in-process tool limit.
//!
//! The permission probe matches a tool that adds no review-required path.
//! YOLO stands down for every call. Limited stands down for the read.
#![allow(dead_code)]

#[path = "../core/tool_bound_model.rs"]
mod tool_bound_model;

#[test]
fn yolo_stands_down() {
    assert!(tool_bound_model::stands_down("yolo", false));
    assert_eq!(tool_bound_model::prompt_count("yolo"), 0);
    assert!(tool_bound_model::stands_down("limited", true));
    assert!(!tool_bound_model::stands_down("review", true));
    let error = tool_bound_model::stop_error();
    assert!(!error.to_ascii_lowercase().contains("approv"));
    assert!(!error.to_ascii_lowercase().contains("dialog"));
}

fn main() {}
