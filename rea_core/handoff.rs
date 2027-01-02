//! The agent-handoff contract: REA emits the spec that tells the agent which
//! tool to build in Rust, renders it as an Agent Skill with a digest
//! manifest, and reads the recorded skill back (census B4, roadmap B4).
//!
//! The contract has two ends. Outbound, `emit_build_spec` validates a build
//! request against the naming rules that travel with the spec, decides the
//! route (declare an existing operation, or build in Rust), stores the spec
//! document in the bounded product store, and returns the document together
//! with the rendered Agent Skill and its digest manifest. Inbound,
//! `verify_recorded_skill` reads the skill the agent recorded in the harness
//! store, validates its frontmatter, compares it against the manifest REA
//! issued, records the device-class link when it verifies, and discards the
//! link and reports re-derivation when the record is missing, stale, or
//! fails. Delivery is pull-only: every artifact reaches the agent through a
//! tools/call response; nothing is pushed and no daemon is claimed.
//!
//! A missing, stale, or failed record is never a gate: the class is
//! re-derived on the next plan (R5, R8).
#[path = "handoff/readback.rs"]
mod readback;
#[path = "handoff/skill.rs"]
mod skill;
#[path = "handoff/spec.rs"]
mod spec;
#[path = "handoff/store.rs"]
mod store;

use crate::{Json, Result};

pub const TOOLS: &[&str] = &[
    "emit_build_spec",
    "list_build_specs",
    "read_build_spec",
    "verify_recorded_skill",
];

/// Bind the data root the handoff store writes under. Called once per
/// session from the MCP server's shared state, beside the capability
/// loop's own binding.
pub(crate) fn bind_root(root: &std::path::Path) {
    store::bind_root(root);
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "emit_build_spec" => spec::emit(args),
        "list_build_specs" => spec::list(args),
        "read_build_spec" => spec::read(args),
        "verify_recorded_skill" => readback::verify(args),
        other => Err(format!("{other} is not provided by the agent handoff")),
    }
}

crate::register_lane!(TOOLS, call);