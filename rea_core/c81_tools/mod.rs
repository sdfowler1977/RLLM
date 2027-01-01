//! The eight unlanded tools of the REA 7.0.0→7.1.0 npm-delta: the
//! C8-1 remainder that closes GAP-7.1(a). This set is distinct from the
//! GAP-9 fold (which closed the floor delta) and follows the same
//! grouped-module shape: one lane entry point, plain-object inspection,
//! no evidence records.
//!
//! Each submodule ports one upstream TypeScript contract:
//! - search_instructions      <- src/domain/native/nativeInstructionSearch.ts
//! - hardware_instructions     <- src/domain/firmware/hardwareInstructionChannels.ts
//!                              and hardwareInstructionClassifiers.ts
//! - managed_features          <- src/domain/managed/managedFeatureInventory.ts
//! - protobuf_descriptors      <- src/domain/managed/protobufDescriptors.ts
//! - firmware_candidates       <- src/domain/firmware/firmwareArchitectureCandidates.ts
//! - firmware_mmio             <- src/domain/firmware/firmwareMmio.ts
//! - windows_process           <- src/domain/native/windowsProcessSampling.ts
//! - evtx_archive              <- src/domain/evtxArchive/*

pub mod cil_scan;
pub mod elf;
pub mod evtx_archive;
pub mod firmware_candidates;
pub mod firmware_mmio;
pub mod hardware_instructions;
pub mod managed_features;
pub mod protobuf_descriptors;
pub mod search_instructions;
pub mod windows_process;

use crate::Json;

pub type Out = std::result::Result<Json, String>;

/// The eight tool names this lane owns, in catalog order.
pub const TOOLS: &[&str] = &[
    "search_instructions",
    "inspect_procedure_hardware_instructions",
    "inventory_managed_features",
    "recover_protobuf_descriptors",
    "inspect_firmware_architecture_candidates",
    "inspect_firmware_mmio",
    "sample_windows_process",
    "inspect_evtx_archive",
];

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The lane entry point: dispatch one tool call by name.
pub fn call(tool: &str, args: &Json) -> Out {
    match tool {
        "search_instructions" => search_instructions::run(args),
        "inspect_procedure_hardware_instructions" => hardware_instructions::run(args),
        "inventory_managed_features" => managed_features::run(args),
        "recover_protobuf_descriptors" => protobuf_descriptors::run(args),
        "inspect_firmware_architecture_candidates" => firmware_candidates::run(args),
        "inspect_firmware_mmio" => firmware_mmio::run(args),
        "sample_windows_process" => windows_process::run(args),
        "inspect_evtx_archive" => evtx_archive::run(args),
        other => Err(format!("{other} is not a C8-1 tool")),
    }
}

// JSON constructors and argument readers reused from the tree.
pub use crate::parity_tools::{opt_bool, opt_i64, opt_text, require_i64, require_text};
pub use crate::plist::{flag, n_i64, n_u64, obj, s, strings};

/// Name the shape of one JSON value for an error message.
pub fn kind_of(json: &Json) -> &'static str {
    match json {
        Json::Str(_) => "text",
        Json::Num(_) => "number",
        Json::Bool(_) => "boolean",
        Json::Arr(_) => "array",
        Json::Obj(_) => "object",
        Json::Null => "null",
    }
}

/// Format one address the way the upstream address schemas print it.
pub fn hex_addr(value: u64) -> String {
    format!("0x{value:x}")
}

/// Parse an address argument: `0x` hexadecimal (any case) or plain decimal.
/// The upstream native address schemas admit both readings of a bare text.
pub fn parse_address(text: &str) -> crate::Result<u64> {
    let trimmed = text.trim();
    if let Some(hex_part) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if hex_part.is_empty() {
            return Err(format!("{text} is not an address"));
        }
        return u64::from_str_radix(hex_part, 16).map_err(|_| format!("{text} is not an address"));
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| format!("{text} is not an address"))
}

/// Null JSON shorthand.
pub fn null() -> Json {
    Json::Null
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c81_tools_advertised_in_catalog_and_dispatched_through_production_mcp_exchange() {
        let _exchange_gate = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _data_gate = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = crate::root_hygiene::test_fixture_root("c81-mcp-wire");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).expect("create data dir");
        std::env::set_var("REA_DATA_DIR", &data);
        let prev_profile = std::env::var("REA_MCP_TOOL_CATALOG_PROFILE").ok();
        std::env::set_var("REA_MCP_TOOL_CATALOG_PROFILE", "full");

        // 1. tools/list advertises all 434 tools including the 8 C8-1 tools
        let list_reply = crate::mcp_server::exchange(
            &dir,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        );
        match prev_profile {
            Some(v) => std::env::set_var("REA_MCP_TOOL_CATALOG_PROFILE", v),
            None => std::env::remove_var("REA_MCP_TOOL_CATALOG_PROFILE"),
        }
        let list_json = crate::parse(&list_reply).expect("parse tools/list");
        let tools = list_json
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Json::array)
            .expect("tools array");
        let catalog_json = crate::parse(include_str!("../mcp_catalog.json")).expect("embedded catalog parses");
        let expected_count = catalog_json
            .get("tools")
            .and_then(Json::array)
            .map(|a| a.len())
            .expect("catalog tools array");
        assert_eq!(tools.len(), expected_count);
        for expected in TOOLS {
            assert!(
                tools
                    .iter()
                    .any(|t| t.get("name").and_then(Json::text).ok() == Some(*expected)),
                "missing {expected} in tools/list"
            );
        }

        // 2. Drive a real tools/call through mcp_server::exchange (sample_windows_process)
        let call_reply = crate::mcp_server::exchange(
            &dir,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sample_windows_process","arguments":{"pid":4242}}}"#,
        );
        let call_json = crate::parse(&call_reply).expect("parse tools/call");
        let result = call_json.get("result").expect("result present");
        assert_ne!(result.get("isError").ok(), Some(&Json::Bool(true)));
        let sc = result.get("structuredContent").expect("structuredContent");
        assert!(sc.get("limitations").is_ok());
    }
}