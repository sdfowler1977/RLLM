//! Product-owned profiles installed once without changing existing bindings.
use super::*;

const READ: &str = "list,read,search,inspect,compare,observations,web_search,web_read,rea,resolve,campaign";
const BUILD: &str = "list,read,search,inspect,compare,observations,write,script_check,script_run,web_search,web_read,rea,resolve,campaign,workshop_bridge,runtime_loop";
const UI_BUILD: &str = "list,read,search,inspect,compare,observations,write,capture,script_check,script_run,web_search,web_read,rea,resolve,campaign,workshop_bridge,runtime_loop";
const UI_GUIDANCE: &str = include_str!("agent_profiles/ui-contract.md");

struct Profile {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    sub_role: &'static str,
    tools: &'static str,
    uses_ui_contract: bool,
    instructions: &'static str,
}

const TEAM: &[Profile] = &[
    Profile { id: "general-worker", name: "General-purpose Worker", role: "builder", sub_role: "implementation", tools: BUILD, uses_ui_contract: true, instructions: include_str!("agent_profiles/general-worker.md") },
    Profile { id: "researcher", name: "Researcher", role: "researcher", sub_role: "", tools: READ, uses_ui_contract: false, instructions: include_str!("agent_profiles/researcher.md") },
    Profile { id: "ui-specialist", name: "UI Specialist", role: "builder", sub_role: "ui", tools: UI_BUILD, uses_ui_contract: true, instructions: include_str!("agent_profiles/ui-specialist.md") },
    Profile { id: "auditor", name: "Audit Reviewer", role: "auditor", sub_role: "audit", tools: READ, uses_ui_contract: true, instructions: include_str!("agent_profiles/audit-reviewer.md") },
    Profile { id: "repair", name: "Repair", role: "builder", sub_role: "repair", tools: BUILD, uses_ui_contract: true, instructions: include_str!("agent_profiles/repair.md") },
    Profile { id: "failure-repair", name: "Failure Repair", role: "builder", sub_role: "recovery", tools: BUILD, uses_ui_contract: true, instructions: include_str!("agent_profiles/failure-repair.md") },
    Profile { id: "final-reviewer", name: "Post-repair Final Reviewer", role: "auditor", sub_role: "final-review", tools: READ, uses_ui_contract: true, instructions: include_str!("agent_profiles/final-reviewer.md") },
    Profile { id: "second-opinion", name: "Second-opinion Reviewer", role: "auditor", sub_role: "second-opinion", tools: READ, uses_ui_contract: true, instructions: include_str!("agent_profiles/second-opinion.md") },
    Profile { id: "comment-reviewer", name: "Comment Reviewer", role: "auditor", sub_role: "comments", tools: READ, uses_ui_contract: false, instructions: include_str!("agent_profiles/comment-reviewer.md") },
    Profile { id: "connection-canary", name: "Connection Canary", role: "any", sub_role: "", tools: "", uses_ui_contract: false, instructions: include_str!("agent_profiles/connection-canary.md") },
];

pub(super) fn seed(agents: &mut Vec<Json>) -> Vec<usize> {
    let mut indexes = Vec::new();
    for profile in TEAM {
        if let Some(index) = agents.iter().position(|agent| text(agent, "starter_id") == profile.id) {
            indexes.push(index);
            continue;
        }
        if agents.len() >= 64 {
            break;
        }
        let default_name = profile.name;
        let name = (0..=agents.len()).map(|suffix| match suffix {
            0 => default_name.to_owned(),
            1 => format!("{default_name} (standard)"),
            n => format!("{default_name} (standard {n})"),
        }).find(|name| !agents.iter().any(|agent| text(agent, "name") == *name))
            .unwrap_or_else(|| default_name.to_owned());
        let mut instructions = profile.instructions.trim().to_owned();
        if profile.uses_ui_contract {
            instructions.push_str("\n\n");
            instructions.push_str(UI_GUIDANCE.trim());
        }
        indexes.push(agents.len());
        agents.push(obj(vec![
            ("starter_id", s(profile.id)),
            ("name", s(&name)),
            ("role", s(profile.role)),
            ("sub_role", s(profile.sub_role)),
            ("instructions", s(&instructions)),
            ("tools", s(profile.tools)),
            ("model", s("primary")),
            ("models", Arr(vec![s("primary")])),
        ]));
    }
    indexes
}
