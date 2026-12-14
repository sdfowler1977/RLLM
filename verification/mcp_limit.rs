//! Twin for the per-server breaker.
//!
//! The model include stays. The real wrapper and the real permission check
//! are included too, and the tests call them. YOLO stands down. One server
//! opens after the failure threshold. A second server stays callable.
#![allow(dead_code)]

include!("tool_session.rs");

#[path = "../core/mcp_limit_model.rs"]
mod mcp_limit_model;

#[path = "../core/mcp_limit.rs"]
mod mcp_limit;

#[path = "../core/permissions.rs"]
mod permissions;

#[test]
fn yolo_stands_down() {
    assert!(mcp_limit_model::stands_down("yolo", false));
    assert_eq!(mcp_limit_model::prompt_count("yolo"), 0);
    assert!(mcp_limit_model::stands_down("limited", true));
    assert!(!mcp_limit_model::stands_down("review", true));
    let error = mcp_limit_model::skip_error("server-a", 1000);
    assert!(!error.to_ascii_lowercase().contains("approv"));
    assert!(!error.to_ascii_lowercase().contains("dialog"));
    let call = tool_call("mcp_limit");
    assert!(permissions::stands_down(&yolo_session(), &call));
    assert!(!permissions::stands_down(&review_session(), &call));
}

#[test]
fn before_call_opens_after_the_threshold_skips_during_cooldown_and_a_second_server_stays_callable() {
    let mut state = obj(vec![]);
    mcp_limit::note(&mut state, "alpha", false);
    mcp_limit::note(&mut state, "alpha", false);
    assert!(mcp_limit::before_call(&mut state, "alpha").is_ok());
    mcp_limit::note(&mut state, "alpha", false);
    let error = mcp_limit::before_call(&mut state, "alpha").expect_err("an open server is skipped");
    assert!(error.contains("alpha"));
    assert!(error.contains("paused"));
    assert!(error.contains("Other servers stay available"));
    assert!(!error.to_ascii_lowercase().contains("approv"));
    assert!(!error.to_ascii_lowercase().contains("dialog"));
    assert!(mcp_limit::before_call(&mut state, "beta").is_ok());
    mcp_limit::note(&mut state, "alpha", true);
    assert!(mcp_limit::before_call(&mut state, "alpha").is_ok());
    assert!(mcp_limit::before_call(&mut state, "beta").is_ok());
}

fn main() {}
