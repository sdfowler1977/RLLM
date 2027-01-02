//! Persistent, in-process debugger sessions exposed through the GDB-compatible tool contract.
#![allow(dead_code)]

use crate::Json;

pub const TOOLS: &[&str] = &[
    "start_gdb_session",
    "gdb_console",
    "gdb_session_status",
    "close_gdb_session",
];

// The engine is crate-visible so the instrumentation engine can build its
// native trap layer on this debugger's own process-control primitives rather
// than declaring a second set of them.
#[path = "debug_session/engine.rs"]
pub(crate) mod engine;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    engine::call(tool, args)
}

#[cfg(windows)]
pub(crate) fn observe_calls(args: &Json) -> Result<Json, String> {
    engine::observe_calls(args)
}

crate::register_lane!(TOOLS, call);
