//! Twin for the per-server breaker.
//!
//! The permission probe matches a tool that adds no review-required path.
//! YOLO stands down for every call. Limited stands down for the read.
#![allow(dead_code)]

#[path = "../core/mcp_limit_model.rs"]
mod mcp_limit_model;

#[test]
fn yolo_stands_down() {
    assert!(mcp_limit_model::stands_down("yolo", false));
    assert_eq!(mcp_limit_model::prompt_count("yolo"), 0);
    assert!(mcp_limit_model::stands_down("limited", true));
    assert!(!mcp_limit_model::stands_down("review", true));
    let error = mcp_limit_model::skip_error("server-a", 1000);
    assert!(!error.to_ascii_lowercase().contains("approv"));
    assert!(!error.to_ascii_lowercase().contains("dialog"));
}

fn main() {}
