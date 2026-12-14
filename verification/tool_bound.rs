//! Twin for the in-process tool limit.
//!
//! The model include stays. The real wrapper and the real permission check
//! are included too, and the tests call them. YOLO stands down. A long result
//! is cut and marked. The wall clock is the product limit.
#![allow(dead_code)]

include!("tool_session.rs");

#[path = "../core/tool_bound_model.rs"]
mod tool_bound_model;

#[path = "../core/tool_bound.rs"]
mod tool_bound;

#[path = "../core/permissions.rs"]
mod permissions;

#[test]
fn yolo_stands_down() {
    assert!(tool_bound_model::stands_down("yolo", false));
    assert_eq!(tool_bound_model::prompt_count("yolo"), 0);
    assert!(tool_bound_model::stands_down("limited", true));
    assert!(!tool_bound_model::stands_down("review", true));
    let error = tool_bound_model::stop_error();
    assert!(!error.to_ascii_lowercase().contains("approv"));
    assert!(!error.to_ascii_lowercase().contains("dialog"));
    let call = tool_call("tool_bound");
    assert!(permissions::stands_down(&yolo_session(), &call));
    assert!(!permissions::stands_down(&review_session(), &call));
}

#[test]
fn cap_text_truncates_with_the_marker_and_wall_is_the_product_limit() {
    assert_eq!(
        tool_bound::wall(),
        std::time::Duration::from_millis(tool_bound_model::WALL_MS)
    );
    assert_eq!(tool_bound::wall(), std::time::Duration::from_secs(3600));
    assert_eq!(tool_bound::cap_text("plain"), "plain");
    let big = "a".repeat(tool_bound_model::OUTPUT_CAP + 128);
    let capped = tool_bound::cap_text(&big);
    assert!(capped.contains("[output truncated]"));
    assert!(capped.len() <= tool_bound_model::OUTPUT_CAP);
    assert!(capped.len() < big.len());
    assert!(!capped.to_ascii_lowercase().contains("approv"));
    assert!(!capped.to_ascii_lowercase().contains("dialog"));
}

fn main() {}
