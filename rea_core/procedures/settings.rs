use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy)]
struct Definition {
    name: &'static str,
    default: Option<u64>,
    minimum: u64,
    maximum: u64,
    unit: &'static str,
    provider: &'static str,
    environment: Option<&'static str>,
    parameter: Option<&'static str>,
    applies_at: &'static str,
    operations: &'static str,
}

macro_rules! d {
    ($name:literal, $default:expr, $minimum:expr, $maximum:expr, $unit:literal, $provider:literal, $environment:expr, $parameter:expr, $applies_at:literal, $operations:literal) => {
        Definition { name: $name, default: $default, minimum: $minimum, maximum: $maximum, unit: $unit, provider: $provider, environment: $environment, parameter: $parameter, applies_at: $applies_at, operations: $operations }
    };
}

const DEFINITIONS: &[Definition] = &[
    d!("ghidra.decompile_max_payload_mib", None, 1, 2047, "MiB", "ghidra", Some("REA_GHIDRA_DECOMPILE_MAX_PAYLOAD_MIB"), None, "next_operation", "procedure_pseudo_code,analyze_function,inspect_native_api,decompile_all,trace_native_values"),
    d!("asar.max_listing_bytes", Some(67_108_864), 1, 9_007_199_254_740_991, "bytes", "rea-artifact-graph", Some("REA_ASAR_MAX_LISTING_BYTES"), None, "next_operation", "open_binary,inspect_artifact,inventory_artifact,extract_artifact,analyze_javascript_application,inspect_electron_page,observe_javascript_runtime"),
    d!("ghidra.value_flow_max_operations", Some(3_000), 1, 2_147_483_647, "count", "ghidra", Some("REA_GHIDRA_VALUE_FLOW_MAX_OPERATIONS"), None, "next_operation", "analyze_function,inspect_native_api,trace_native_values"),
    d!("ghidra.value_flow_max_inputs_per_operation", Some(64), 1, 2_147_483_647, "count", "ghidra", Some("REA_GHIDRA_VALUE_FLOW_MAX_INPUTS_PER_OPERATION"), None, "next_operation", "analyze_function,inspect_native_api,trace_native_values"),
    d!("ghidra.value_flow_max_edges", Some(12_000), 1, 2_147_483_647, "count", "ghidra", Some("REA_GHIDRA_VALUE_FLOW_MAX_EDGES"), None, "next_operation", "analyze_function,inspect_native_api,trace_native_values"),
    d!("asar.max_header_bytes", Some(16_777_216), 1, 268_435_456, "bytes", "rea-artifact-graph", Some("REA_ASAR_MAX_HEADER_BYTES"), None, "next_operation", "open_binary,inspect_artifact,inventory_artifact,extract_artifact,analyze_javascript_application,inspect_electron_page,observe_javascript_runtime"),
    d!("ghidra.startup_timeout_ms", Some(330_000), 1, 2_147_483_647, "ms", "ghidra", Some("REA_GHIDRA_STARTUP_TIMEOUT_MS"), None, "next_startup", "open_binary,binary_overview,list_documents,list_procedures,search_procedures,list_strings,search_strings,procedure_pseudo_code,procedure_assembly,analyze_function,decompile_all,trace_native_values"),
    d!("hopper.startup_timeout_ms", Some(120_000), 1, 2_147_483_647, "ms", "hopper", Some("REA_HOPPER_STARTUP_TIMEOUT_MS"), None, "next_startup", "open_binary,binary_overview,list_documents,list_procedures,search_procedures,list_strings,search_strings,procedure_pseudo_code,procedure_assembly,analyze_function,decompile_all,trace_native_values"),
    d!("ghidra.decompile_timeout_seconds", None, 1, 2_147_483, "seconds", "ghidra", Some("REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS"), None, "next_operation", "procedure_pseudo_code,analyze_function,inspect_native_api,decompile_all,trace_native_values"),
    d!("jadx.operation_timeout_ms", Some(120_000), 1, 2_147_483_647, "ms", "jadx", Some("REA_JADX_OPERATION_TIMEOUT_MS"), None, "next_operation", "inspect_android_package,search_android_classes,inspect_android_class,inspect_android_method,trace_android_references"),
    d!("regex.matching_deadline_ms", Some(5_000), 1, 2_147_483_647, "ms", "regex", Some("REA_REGEX_MATCHING_DEADLINE_MS"), None, "next_operation", "search_strings,search_procedures"),
    d!("regex.worker_heap_request_mib", Some(128), 7, 16_384, "MiB", "regex", Some("REA_REGEX_WORKER_HEAP_REQUEST_MIB"), None, "next_worker", "search_strings,search_procedures"),
    d!("capture.decoder_old_generation_mib", Some(192), 8, 16_384, "MiB", "capture", Some("REA_CAPTURE_DECODER_OLD_GENERATION_MIB"), None, "next_worker", "inspect_web_network_capture"),
    d!("capture.packet_json_expansion_bytes", Some(137_438_953_472), 1_048_576, 137_438_953_472, "bytes", "capture", Some("REA_CAPTURE_PACKET_JSON_EXPANSION_BYTES"), None, "next_operation", "inspect_packet_capture"),
    d!("javascript.analysis_timeout_ms", Some(300_000), 1, 2_147_483_647, "ms", "rea-javascript-application", None, Some("analysis_timeout_ms"), "next_operation", "analyze_javascript_application"),
    d!("javascript.max_heap_mb", Some(1_024), 128, 16_384, "MiB", "rea-javascript-application", None, Some("max_heap_mb"), "next_worker", "analyze_javascript_application"),
    d!("javascript.member_mutation_alias_states", Some(524_288), 1, 8_388_608, "count", "rea-javascript-application", Some("REA_JAVASCRIPT_MEMBER_MUTATION_ALIAS_STATES"), None, "next_operation", "analyze_javascript_application,analyze_web_bundle"),
    d!("wasm.command_timeout_ms", Some(30_000), 1, 2_147_483_647, "ms", "wabt-artifact", None, Some("command_timeout_ms"), "next_operation", "inspect_wasm_artifact"),
    d!("native.matching_representation_bytes", Some(100_663_296), 1, 1_073_741_824, "bytes", "rea-function-comparison", Some("REA_NATIVE_MATCHING_REPRESENTATION_BYTES"), None, "next_operation", "match_native_functions"),
    d!("bridge.max_request_bytes", Some(16_777_216), 7_464, 536_870_887, "bytes", "hopper", Some("REA_BRIDGE_MAX_REQUEST_BYTES"), None, "next_operation", "open_binary,address_name,comment,current_address,current_procedure,current_document,goto_address,inline_comment,list_bookmarks,list_documents,list_names,list_procedures,list_segments,list_strings,next_address,prev_address,procedure_address,procedure_assembly,procedure_callees,procedure_callers,procedure_info,read_function_instructions,read_bytes,address_to_file_offset,procedure_references,procedure_pseudo_code,resolve_containing_procedure,search_procedures,search_strings,set_address_name,set_addresses_names,set_bookmark,set_comment,set_inline_comment,unset_bookmark,xrefs,analyze_function,binary_overview,inspect_native_load_image,search_bytes,annotate_native_function,inspect_native_data_type,inspect_native_instruction,resolve_native_call_targets,list_cutter_sessions,cutter_command"),
    d!("bridge.max_reply_bytes", Some(268_435_456), 1_048_576, 536_870_888, "bytes", "hopper", Some("REA_BRIDGE_MAX_REPLY_BYTES"), None, "next_operation", "open_binary,address_name,comment,current_address,current_procedure,current_document,goto_address,inline_comment,list_bookmarks,list_documents,list_names,list_procedures,list_segments,list_strings,next_address,prev_address,procedure_address,procedure_assembly,procedure_callees,procedure_callers,procedure_info,read_function_instructions,read_bytes,address_to_file_offset,procedure_references,procedure_pseudo_code,resolve_containing_procedure,search_procedures,search_strings,set_address_name,set_addresses_names,set_bookmark,set_comment,set_inline_comment,unset_bookmark,xrefs,analyze_function,binary_overview,inspect_native_load_image,search_bytes,annotate_native_function,inspect_native_data_type,inspect_native_instruction,resolve_native_call_targets"),
    d!("debugger.command_deadline_ms", Some(120_000), 1, 2_147_483_647, "ms", "gdb", Some("REA_DEBUGGER_COMMAND_DEADLINE_MS"), None, "next_operation", "start_gdb_session,gdb_console,close_gdb_session,start_rizin_debug_session,rizin_debug_command,close_rizin_debug_session"),
    d!("debugger.max_command_output_bytes", Some(16_777_216), 1, 89_303_718, "bytes", "gdb", Some("REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES"), None, "next_operation", "gdb_console,rizin_debug_command"),
    d!("hopper.caller_scan_budget_ms", Some(2_000), 1, 2_147_483_647, "ms", "hopper", Some("REA_HOPPER_CALLER_SCAN_BUDGET_MS"), None, "next_operation", "procedure_callers,analyze_function,procedure_references"),
    d!("jeb.mcp_timeout_ms", Some(60_000), 1, 2_147_483_647, "ms", "jeb", Some("REA_JEB_MCP_TIMEOUT_MS"), None, "next_operation", "inspect_jeb_client,open_jeb_project,list_jeb_units,decompile_jeb_item"),
    d!("kuna.project_timeout_ms", Some(1_800_000), 1, 2_147_483_647, "ms", "kuna", Some("REA_KUNA_PROJECT_TIMEOUT_MS"), None, "next_operation", "list_strings,search_strings,list_procedures,search_procedures,xrefs,procedure_callers,procedure_callees,procedure_pseudo_code,procedure_assembly,analyze_function"),
    d!("kuna.function_timeout_ms", Some(120_000), 1, 2_147_483_647, "ms", "kuna", Some("REA_KUNA_TIMEOUT_MS"), None, "next_operation", "procedure_pseudo_code,procedure_assembly,analyze_function,list_procedures"),
    d!("pwntools.max_input_bytes", Some(33_554_432), 1, 1_073_741_824, "bytes", "pwntools", Some("REA_PWNTOOLS_MAX_INPUT_BYTES"), Some("producer_limits.input_bytes"), "next_operation", "inspect_binary_layout,inspect_recorded_crash"),
    d!("windows.change_time_drift_ms", Some(2_000), 1, 60_000, "ms", "rea-artifact-graph", Some("REA_WINDOWS_CHANGE_TIME_DRIFT_MS"), None, "next_operation", "open_binary,export_web_scripts,capture_process_scenario,compare_process_captures,inspect_analysis_view,compare_bundles,import_evidence_bundle,inspect_android_package,search_android_classes,inspect_android_class,inspect_android_method,trace_android_references,inventory_artifact,inspect_artifact,extract_artifact,inspect_binary_layout,inspect_recorded_crash"),
    d!("windows.change_time_settle_poll_ms", Some(25), 1, 1_000, "ms", "rea-artifact-graph", Some("REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS"), None, "next_operation", "open_binary,export_web_scripts,capture_process_scenario,compare_process_captures,inspect_analysis_view,compare_bundles,import_evidence_bundle,inspect_android_package,search_android_classes,inspect_android_class,inspect_android_method,trace_android_references,inventory_artifact,inspect_artifact,extract_artifact,inspect_binary_layout,inspect_recorded_crash"),
    d!("windows.change_time_settle_max_polls", Some(40), 1, 1_000, "count", "rea-artifact-graph", Some("REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS"), None, "next_operation", "open_binary,export_web_scripts,capture_process_scenario,compare_process_captures,inspect_analysis_view,compare_bundles,import_evidence_bundle,inspect_android_package,search_android_classes,inspect_android_class,inspect_android_method,trace_android_references,inventory_artifact,inspect_artifact,extract_artifact,inspect_binary_layout,inspect_recorded_crash"),
    d!("zstd.max_frames", Some(4_096), 1, 65_536, "count", "rea-artifact-graph", Some("REA_ZSTD_MAX_FRAMES"), None, "next_operation", "inspect_artifact,extract_artifact,inspect_gpu_code_objects,inspect_dwarf_units,inspect_elf_notes,inspect_binary_hardening,inspect_elf_unwind_ranges,inspect_native_exports,inspect_native_initializers,inspect_kernel_module,inspect_elf_debug_link,inspect_go_binary,inspect_rust_binary,inspect_il2cpp_metadata,inspect_android_jni_bindings"),
    d!("yara.command_timeout_ms", Some(60_000), 1, 2_147_483_647, "ms", "rea-artifact-graph", Some("REA_YARA_COMMAND_TIMEOUT_MS"), Some("command_timeout_ms"), "next_operation", "inspect_yara_matches"),
    d!("yara.max_output_bytes", Some(67_108_864), 4_096, 1_073_741_824, "bytes", "rea-artifact-graph", Some("REA_YARA_MAX_OUTPUT_BYTES"), Some("max_output_bytes"), "next_operation", "inspect_yara_matches"),
    d!("yara.max_matches", Some(256), 1, 100_000, "count", "rea-artifact-graph", Some("REA_YARA_MAX_MATCHES"), Some("max_matches"), "next_operation", "inspect_yara_matches"),
];

struct ConfigError {
    message: String,
    remediation: String,
    setting: String,
    constraint: String,
}

struct Launch {
    ok: bool,
    value: Option<u64>,
    source: &'static str,
    error: Option<ConfigError>,
}

struct State {
    revision: u64,
    launches: BTreeMap<&'static str, Launch>,
    overrides: BTreeMap<&'static str, Option<u64>>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State {
        revision: 0,
        launches: DEFINITIONS.iter().map(|definition| (definition.name, launch_of(definition))).collect(),
        overrides: BTreeMap::new(),
    }))
}

fn related_providers(name: &str) -> &'static [&'static str] {
    match name {
        "asar.max_listing_bytes" | "asar.max_header_bytes" => &["rea-javascript-application", "rea-cdp-electron", "rea-v8-inspector"],
        "regex.matching_deadline_ms" | "regex.worker_heap_request_mib" => &["ida", "hopper", "kuna"],
        "javascript.member_mutation_alias_states" => &["web-bundle-static-analysis"],
        "bridge.max_request_bytes" => &["ghidra", "cutter"],
        "bridge.max_reply_bytes" => &["ghidra"],
        "debugger.command_deadline_ms" | "debugger.max_command_output_bytes" => &["rizin"],
        "windows.change_time_drift_ms" | "windows.change_time_settle_poll_ms" | "windows.change_time_settle_max_polls" => &["jadx"],
        "zstd.max_frames" => &[
            "gpu-code-objects", "rea-dwarf-units", "rea-elf-notes", "rea-binary-hardening", "rea-elf-unwind-ranges",
            "rea-native-exports", "rea-native-initializers", "rea-kernel-module", "rea-elf-debug-link", "go-build-info",
            "rust-auditable", "il2cpp-metadata", "jadx",
        ],
        _ => &[],
    }
}

fn positive_decimal(raw: &str, minimum: u64, maximum: u64) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.first().is_none_or(|byte| !byte.is_ascii_digit() || *byte == b'0') || bytes.iter().any(|byte| !byte.is_ascii_digit()) {
        return None;
    }
    let value = raw.parse::<u64>().ok()?;
    (minimum..=maximum).contains(&value).then_some(value)
}

fn launch_of(definition: &Definition) -> Launch {
    let Some(key) = definition.environment else {
        return Launch { ok: true, value: definition.default, source: "default", error: None };
    };
    let Ok(raw) = std::env::var(key) else {
        return Launch { ok: true, value: definition.default, source: "default", error: None };
    };
    if let Some(value) = positive_decimal(&raw, definition.minimum, definition.maximum) {
        return Launch { ok: true, value: Some(value), source: "setting", error: None };
    }
    Launch { ok: false, value: None, source: "invalid", error: Some(configuration_error(definition)) }
}

fn configuration_error(definition: &Definition) -> ConfigError {
    let setting = definition.environment.unwrap_or(definition.name);
    if definition.name == "native.matching_representation_bytes" {
        let constraint = "REA_NATIVE_MATCHING_REPRESENTATION_BYTES must be a positive decimal integer of at most 1073741824 bytes (1 GiB); the default is 100663296 bytes (96 MiB).";
        return ConfigError {
            message: format!("REA configuration is invalid: {constraint}"),
            remediation: "On a running MCP session, call update_analysis_settings with {\"changes\":[{\"setting\":\"native.matching_representation_bytes\",\"action\":\"set\",\"value\":100663296}]}, then retry matching. This repairs the current session for the next operation. For CLI or future REA processes, correct REA_NATIVE_MATCHING_REPRESENTATION_BYTES in the launch environment.".into(),
            setting: setting.into(),
            constraint: constraint.into(),
        };
    }
    let constraint = format!("Expected an integer from {} to {} {}", definition.minimum, definition.maximum, definition.unit);
    ConfigError {
        message: format!("REA configuration is invalid: {setting}: {constraint}."),
        remediation: format!("Correct {setting} in the environment that starts REA (your shell or the MCP client's registration), then rerun."),
        setting: setting.into(),
        constraint,
    }
}

pub fn current_value(name: &str) -> Option<u64> {
    let state = state().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(value) = state.overrides.get(name) {
        return *value;
    }
    state.launches.get(name).filter(|launch| launch.ok).and_then(|launch| launch.value)
}

pub(crate) struct LimitResolution {
    pub value: u64,
    pub source: &'static str,
}

/// Call-argument precedence is applied by the caller. Runtime override wins over the launch environment, which wins over the default. An invalid launch value is refused when it would otherwise be used.
pub(crate) fn limit_resolution(name: &str) -> Result<LimitResolution, String> {
    let state = state().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(slot) = state.overrides.get(name) {
        return match slot {
            Some(value) => Ok(LimitResolution { value: *value, source: "runtime" }),
            None => Err(format!("{name} is cleared for this session")),
        };
    }
    let launch = state.launches.get(name).ok_or_else(|| format!("Unknown analysis setting {name}"))?;
    if !launch.ok {
        if let Some(error) = &launch.error {
            return Err(object_value(vec![("error", configuration_error_json(error))]).string());
        }
        return Err(format!("{name} is not a usable analysis setting"));
    }
    let value = launch.value.ok_or_else(|| format!("{name} has no value"))?;
    let source = if launch.source == "setting" { "setting" } else { "default" };
    Ok(LimitResolution { value, source })
}

pub fn inspect(args: &Json) -> Result<Json, String> {
    let fields = object(args)?;
    reject_unknown(fields, &["settings", "operation", "provider"])?;
    let requested = match fields.get("settings") {
        Some(Arr(items)) => {
            if items.len() > 32 { return Err("settings has more than 32 items".into()); }
            let mut names = Vec::with_capacity(items.len());
            for value in items { names.push(value.text()?); }
            Some(names)
        }
        Some(_) => return Err("Expected array".into()),
        None => None,
    };
    let operation = optional_text(fields.get("operation"))?;
    let provider = optional_text(fields.get("provider"))?;
    if let Some(names) = requested.as_ref() {
        for name in names { definition(name)?; }
    }
    let state = state().lock().unwrap_or_else(|poison| poison.into_inner());
    let rows = DEFINITIONS.iter().filter(|definition| {
        requested.as_ref().is_none_or(|names| names.contains(&definition.name))
            && operation.is_none_or(|value| definition.operations.split(',').any(|name| name == value))
            && provider.is_none_or(|value| definition.provider == value || related_providers(definition.name).contains(&value))
    }).map(|definition| {
        let launch = state.launches.get(definition.name).expect("analysis setting launch");
        setting_row(definition, launch, state.overrides.get(definition.name).copied())
    }).collect();
    Ok(object_value(vec![
        ("revision", Num(state.revision.to_string())),
        ("scope", Str("rea-runtime".into())),
        ("active_values", object_value(vec![("status", Str("not_observed".into()))])),
        ("settings", Arr(rows)),
        ("constraints", constraints()),
    ]))
}

pub fn update(args: &Json) -> Result<Json, String> {
    let fields = object(args)?;
    reject_unknown(fields, &["changes", "expected_revision"])?;
    let changes = fields.get("changes").ok_or("Missing changes")?.array()?;
    if changes.is_empty() || changes.len() > 32 { return Err("changes must contain between 1 and 32 items".into()); }
    let expected = match fields.get("expected_revision") {
        Some(Num(value)) => Some(value.parse::<u64>().map_err(|_| "Expected integer")?),
        Some(_) => return Err("Expected integer".into()),
        None => None,
    };
    let mut prepared = Vec::with_capacity(changes.len());
    for change in changes {
        let change = object(change)?;
        let name = change.get("setting").ok_or("Missing setting")?.text()?;
        let definition = definition(name)?;
        let action = change.get("action").ok_or("Missing action")?.text()?;
        let value = match action {
            "reset" => None,
            "set" => Some(set_value(definition, change.get("value").ok_or("Missing value")?)?),
            _ => return Err("Unsupported setting action".into()),
        };
        reject_unknown(change, if action == "set" { &["setting", "action", "value"] } else { &["setting", "action"] })?;
        prepared.push((definition, action, value));
    }
    let mut state = state().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(revision) = expected {
        if revision != state.revision {
            return Err(format!("Settings revision conflict: expected {revision}, current {}. Inspect settings before retrying.", state.revision));
        }
    }
    let mut seen = BTreeSet::new();
    if prepared.iter().any(|(definition, _, _)| !seen.insert(definition.name)) {
        return Err("Each setting may occur only once in an atomic update.".into());
    }
    let previous: Vec<(&Definition, Option<Option<u64>>)> = prepared.iter().map(|(definition, _, _)| {
        (*definition, described_value(&state, definition))
    }).collect();
    let mut next = state.overrides.clone();
    for (definition, action, value) in &prepared {
        if *action == "reset" {
            next.remove(definition.name);
        } else if let Some(value) = value {
            next.insert(definition.name, *value);
        }
    }
    let changed = next != state.overrides;
    if changed {
        state.revision = state.revision.checked_add(1).ok_or("Settings revision overflow")?;
        state.overrides = next;
    }
    let mut changed_rows = Vec::with_capacity(previous.len());
    let mut updated = BTreeSet::new();
    for (definition, old_value) in previous {
        updated.insert(definition.name);
        let new_value = described_value(&state, definition);
        let mut fields = vec![("setting", Str(definition.name.into()))];
        if let Some(value) = old_value {
            fields.push(("old_value", optional_number(value)));
        }
        if let Some(value) = new_value {
            fields.push(("new_value", optional_number(value)));
        }
        changed_rows.push(object_value(fields));
    }
    let settings = DEFINITIONS.iter().filter(|definition| updated.contains(definition.name)).map(|definition| {
        let launch = state.launches.get(definition.name).expect("analysis setting launch");
        setting_row(definition, launch, state.overrides.get(definition.name).copied())
    }).collect();
    Ok(object_value(vec![
        ("revision", Num(state.revision.to_string())),
        ("scope", Str("rea-runtime".into())),
        ("active_values", object_value(vec![("status", Str("not_observed".into()))])),
        ("settings", Arr(settings)),
        ("changed", Bool(changed)),
        ("changes", Arr(changed_rows)),
        ("active_work_changed", Bool(false)),
        ("pending_restart", Bool(false)),
    ]))
}

fn described_value(state: &State, definition: &Definition) -> Option<Option<u64>> {
    if let Some(value) = state.overrides.get(definition.name) {
        return Some(*value);
    }
    let launch = state.launches.get(definition.name)?;
    launch.ok.then_some(launch.value)
}

fn set_value(definition: &Definition, value: &Json) -> Result<Option<u64>, String> {
    match value {
        Null if definition.default.is_none() => Ok(None),
        Num(text) => {
            let number = text.parse::<u64>().map_err(|_| "Expected integer".to_string())?;
            if !(definition.minimum..=definition.maximum).contains(&number) {
                return Err(format!("{} must be between {} and {}", definition.name, definition.minimum, definition.maximum));
            }
            Ok(Some(number))
        }
        _ => Err("Expected integer".into()),
    }
}

fn setting_row(definition: &Definition, launch: &Launch, override_value: Option<Option<u64>>) -> Json {
    let mut fields = vec![("setting", Str(definition.name.into()))];
    let value = if let Some(value) = override_value { Some(value) } else if launch.ok { Some(launch.value) } else { None };
    if let Some(value) = value {
        fields.push(("value", optional_number(value)));
    }
    if launch.ok {
        fields.push(("launch_value", optional_number(launch.value)));
    } else if let Some(error) = &launch.error {
        fields.push(("configuration_error", configuration_error_json(error)));
    }
    fields.push(("default_value", optional_number(definition.default)));
    let source = if override_value.is_some() { "runtime" } else if launch.ok { launch.source } else { "invalid" };
    fields.extend([
        ("source", Str(source.into())),
        ("unit", Str(definition.unit.into())),
        ("minimum", Num(definition.minimum.to_string())),
        ("maximum", Num(definition.maximum.to_string())),
        ("applies_at", Str(definition.applies_at.into())),
        ("update_mode", Str("runtime".into())),
    ]);
    if override_value.is_some() || launch.ok {
        fields.push(("pending_restart", Bool(false)));
    }
    fields.push(("provider", Str(definition.provider.into())));
    fields.push(("operations", Arr(definition.operations.split(',').map(|name| Str(name.into())).collect())));
    if let Some(environment) = definition.environment { fields.push(("environment", Str(environment.into()))); }
    if let Some(parameter) = definition.parameter { fields.push(("parameter", Str(parameter.into()))); }
    fields.push(("agent_editable", Bool(true)));
    object_value(fields)
}

fn configuration_error_json(error: &ConfigError) -> Json {
    object_value(vec![
        ("code", Str("configuration_invalid".into())),
        ("category", Str("invalid_input".into())),
        ("message", Str(error.message.clone())),
        ("retryable", Bool(false)),
        ("remediation", object_value(vec![("action", Str(error.remediation.clone()))])),
        ("details", object_value(vec![("settings", Arr(vec![object_value(vec![
            ("setting", Str(error.setting.clone())),
            ("constraint", Str(error.constraint.clone())),
        ])]))])),
    ])
}

fn constraints() -> Json {
    Arr(vec![
        constraint("mcp.message_limit_bytes", "product", Some(8_388_608), "bytes", "known", "A single MCP JSON-RPC message is limited by the server."),
        constraint("mcp.client_deadline", "external", None, "ms", "unknown", "The MCP host owns its tool-call deadline."),
        constraint("mcp.client_receive_buffer", "external", None, "bytes", "unknown", "The MCP client owns its receive buffer."),
        constraint("json.maximum_depth", "fixed", Some(64), "levels", "known", "The service JSON parser enforces its fixed nesting limit."),
    ])
}

fn constraint(control: &str, authority: &str, value: Option<u64>, unit: &str, observation: &str, recovery: &str) -> Json {
    object_value(vec![
        ("control", Str(control.into())),
        ("authority", Str(authority.into())),
        ("value", optional_number(value)),
        ("unit", Str(unit.into())),
        ("observation", Str(observation.into())),
        ("recovery", Str(recovery.into())),
    ])
}

fn optional_number(value: Option<u64>) -> Json {
    value.map(|value| Num(value.to_string())).unwrap_or(Null)
}

fn definition(name: &str) -> Result<&'static Definition, String> {
    DEFINITIONS.iter().find(|definition| definition.name == name).ok_or_else(|| format!("Unknown analysis setting {name}"))
}

fn object(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value { Obj(fields) => Ok(fields), _ => Err("Expected object".into()) }
}

fn reject_unknown(fields: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<(), String> {
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        Err(format!("Unexpected argument {key}"))
    } else { Ok(()) }
}

fn optional_text(value: Option<&Json>) -> Result<Option<&str>, String> {
    value.map(Json::text).transpose()
}

fn object_value(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.into(), value)).collect())
}
