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


