//! Native procedure discovery and inspection over the opened artifact bytes.
#![allow(dead_code)]

use crate::{Json, Result};

pub const ANALYSIS_VIEW_TOOLS: &[&str] = &["inspect_analysis_view"];

pub const TOOLS: &[&str] = &[
    "procedure_assembly",
    "procedure_callees",
    "procedure_callers",
    "procedure_info",
    "procedure_pseudo_code",
    "certify_pseudo_code",
    "procedure_references",
    "xrefs",
    "inspect_analysis_view",
    "search_procedures",
    "resolve_containing_procedure",
    "read_function_instructions",
    "inspect_address_context",
    "find_xrefs_to_name",
    "search_bytes",
    "rank_function_candidates",
    "inspect_binary_layout",
    "inspect_analysis_settings",
    "update_analysis_settings",
];

#[path = "procedures/analysis.rs"]
mod analysis;
#[path = "procedures/analysis_view.rs"]
mod analysis_view;
#[path = "procedures/layout.rs"]
mod layout;
#[path = "procedures/settings.rs"]
mod settings;

pub(crate) fn analysis_limit(name: &str) -> Result<(u64, &'static str)> {
    let resolved = settings::limit_resolution(name)?;
    Ok((resolved.value, resolved.source))
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    if tool == "inspect_analysis_view" {
        return analysis_view::call(tool, args);
    }
    match tool {
        "inspect_analysis_settings" => settings::inspect(args),
        "update_analysis_settings" => settings::update(args),
        "inspect_binary_layout" => layout::inspect(args),
        "procedure_assembly"
        | "procedure_callees"
        | "procedure_callers"
        | "procedure_info"
        | "procedure_pseudo_code"
        | "certify_pseudo_code"
        | "procedure_references"
        | "search_procedures"
        | "resolve_containing_procedure"
        | "read_function_instructions"
        | "inspect_address_context"
        | "find_xrefs_to_name"
        | "xrefs"
        | "search_bytes"
        | "rank_function_candidates" => analysis::call(tool, args),
        _ => Err(format!("{tool} is not implemented by native procedure analysis")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);
