//! Verification twin for the runtime risk guard model.
#![allow(dead_code)]

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

use risk_guard_model::{
    assess, ordinary_tool_stands_down, record, CallView, Disposition,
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
fn pause_quarantine_and_restrict_are_labels_with_confidence_and_explanation() {
    let restrict = CallView { tool: "write".into(), path: "/etc/hosts".into(), readonly: false, ..CallView::default() };
    let mut log = Vec::new();
    let mut seq = 0;
    for (call, want) in [
        (pause_call(), Disposition::Pause),
        (quarantine_call(), Disposition::Quarantine),
        (restrict, Disposition::Restrict),
        (ordinary_write(), Disposition::Allow),
    ] {
        let verdict = assess(&call, "/home/owner/project", &[]);
        assert_eq!(verdict.disposition, want);
        assert!(verdict.confidence >= 0.0);
        assert!(want == Disposition::Allow || !verdict.explain.is_empty());
        record(&mut log, &mut seq, &call.tool, &verdict);
        assert_eq!(log.last().unwrap().disposition, want);
        assert_eq!(log.last().unwrap().confidence, verdict.confidence);
    }
    assert_eq!(log.len(), 4);
}

#[test]
fn only_yolo_lets_ordinary_tools_stand_down_and_the_guard_does_not_change_that() {
    let verdict = assess(&ordinary_write(), "/home/owner/project", &[]);
    assert_eq!(verdict.disposition, Disposition::Allow);
    assert!(ordinary_tool_stands_down("yolo"));
    assert!(!ordinary_tool_stands_down("review"));
}
