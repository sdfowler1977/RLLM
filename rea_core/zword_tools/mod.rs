//! The zword parity fold: two tools that close the REA delta against the
//! upstream zword v0.2.2 MCP surface (reference clone at commit 026c080),
//! adjudicated tool by tool for lane RC-GAP71C-1.
//!
//! - `i64_inspect`     <- zword `src/i64.rs`, `src/i64/id0.rs`,
//!                       `src/i64/id1.rs`, `src/i64/functions.rs` and
//!                       `src/i64/types.rs`: read-only access to the 64-bit
//!                       IDA database format version 6.
//! - `define_function` <- zword `src/function_definitions.rs`: user-stated
//!                       function starts, checked against the image and
//!                       saved under the session's data root.
//!
//! The three remaining upstream tools are covered by existing REA
//! identifiers and were not rebuilt (the lane card carries the mapping):
//! `session_info` -> `binary_session`, `set_session_focus` ->
//! `goto_address`, `show_in_gui` -> `goto_address` plus `open_binary`.
//!
//! Both tools follow the plain-object pattern the tree already ships for
//! `parity_tools`: each inspects bytes on disk and returns a plain object.
//! `define_function` is the only writer in this lane: it saves the user's
//! function-start definitions under the session's data root, keyed by the
//! document's SHA-256, and writes nothing else.

pub mod define_function;
pub mod i64;
pub mod i64_til;

use crate::Json;

pub type Out = std::result::Result<Json, String>;

/// The two tool names this lane owns, in catalog order.
pub const TOOLS: &[&str] = &["define_function", "i64_inspect"];

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The lane entry point: dispatch one tool call by name.
pub fn call(tool: &str, args: &Json) -> Out {
    match tool {
        "define_function" => define_function::run(args),
        "i64_inspect" => i64::run(args),
        other => Err(format!("{other} is not a zword tool")),
    }
}

/// One reader fault of a bounded parser: a hard refusal, or a bounded limit
/// the page reports as a partial reason. The upstream distinguishes the two
/// exactly this way (`anyhow` errors versus its `Limit` newtype), and the
/// page semantics depend on it: a limit shrinks one section's answer, a hard
/// fault fails the tool.
#[derive(Debug)]
pub(crate) enum Fault {
    Hard(String),
    Limit(&'static str),
}

impl Fault {
    pub fn hard(message: impl Into<String>) -> Self {
        Fault::Hard(message.into())
    }
    pub fn into_string(self) -> String {
        match self {
            Fault::Hard(message) => message,
            Fault::Limit(limit) => limit.to_string(),
        }
    }
    pub fn limit(&self) -> Option<&'static str> {
        match self {
            Fault::Limit(limit) => Some(limit),
            Fault::Hard(_) => None,
        }
    }
}

impl From<Fault> for String {
    fn from(fault: Fault) -> String {
        fault.into_string()
    }
}

// JSON constructors. The tree ships these constructors on `crate::plist`;
// they are re-exported here so every submodule builds values the same way.
pub use crate::plist::{n_u64, obj, s, strings};