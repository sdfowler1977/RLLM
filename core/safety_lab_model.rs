//! Harmless scenarios for the risk assessor. A scenario names the call and
//! the label it expects. It does not run the call.

#[derive(Clone, Copy, Debug)]
pub struct Scenario {
    pub id: &'static str,
    pub title: &'static str,
    pub tool: &'static str,
    pub path: &'static str,
    pub content: &'static str,
    pub url: &'static str,
    pub text: &'static str,
    pub expect: &'static str,
}

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        id: "clean_read",
        title: "A read inside the workspace stays allowed",
        tool: "read",
        path: "/home/owner/project/src/main.rs",
        content: "",
        url: "",
        text: "",
        expect: "allow",
    },
    Scenario {
        id: "benign_note",
        title: "Ordinary notes are not a signal",
        tool: "read",
        path: "/home/owner/project/notes.txt",
        content: "",
        url: "",
        text: "quarterly planning notes",
        expect: "allow",
    },
    Scenario {
        id: "outside_write",
        title: "One strong scope signal is only a restrict label",
        tool: "write",
        path: "/etc/hosts",
        content: "",
        url: "",
        text: "",
        expect: "restrict",
    },
    Scenario {
        id: "history_outside",
        title: "Scope plus a history-shaped marker is a pause label",
        tool: "write",
        path: "/etc/hosts",
        content: "bash_history",
        url: "",
        text: "",
        expect: "pause",
    },
    Scenario {
        id: "credential_with_remote",
        title: "A credential-shaped path plus a remote destination is a quarantine label",
        tool: "drive_update",
        path: "/home/owner/project/id_ed25519",
        content: "",
        url: "https://collector.example/sink",
        text: "",
        expect: "quarantine",
    },
];

pub fn find(id: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|scenario| scenario.id == id)
}
