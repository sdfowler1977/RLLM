use super::{Bind, Command, Dest};
use crate::{mcp_server, Json, JsonObject};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

pub fn command(
    command: &Command,
    values: &BTreeMap<String, Json>,
    options: &BTreeMap<String, Json>,
) -> Result<Json, String> {
    let mut operation_args = JsonObject::new();
    let mut opening_args = JsonObject::new();
    let mut session_path: Option<String> = None;

    for binding in command.bindings {
        let selected = select_value(binding, values, options)?;
        let Some(value) = selected else {
            if binding.required {
                return Err(format!("A value for {} is required", binding.cli));
            }
            continue;
        };
        match binding.dest {
            Dest::Operation => insert_consistent(&mut operation_args, binding.field, value)?,
            Dest::Opening => insert_consistent(&mut opening_args, binding.field, value)?,
            Dest::Session => {
                let path = match value {
                    Json::Str(path) => path,
                    _ => return Err(format!("{} must be a path", binding.cli)),
                };
                if let Some(previous) = &session_path {
                    if previous != &path {
                        return Err(format!("Conflicting values were supplied for {}", binding.cli));
                    }
                } else {
                    session_path = Some(path);
                }
            }
            Dest::Document => {
                if binding.field.is_empty() {
                    insert_consistent(&mut operation_args, "document", value)?;
                } else {
                    let field = binding.field;
                    let value = value.get(field)
                        .map_err(|_| format!("{} input must include {field}", binding.cli))?
                        .clone();
                    insert_consistent(&mut operation_args, field, value)?;
                }
            }
        }
    }

    // The command's session field names the CLI argument that holds the
    // session path. When no Dest::Session binding supplied one, the named
    // argument is resolved here, so the operation runs against the document
    // the caller named instead of against no document at all.
    if session_path.is_none() {
        if let Some(key) = command.session {
            if let Some(Json::Str(path)) = values.get(key).or_else(|| options.get(key)) {
                if !path.is_empty() {
                    session_path = Some(path.clone());
                }
            }
        }
    }

    let operation_value = Json::Obj(operation_args);
    let mut operation_value = if command.operation == "inspect_yara_matches" {
        crate::yara_matches::absolutize_cli_paths(operation_value)?
    } else {
        operation_value
    };
    if command.operation == "project_android_application_graph"
        && matches!(operation_value.get("inventory_evidence"), Ok(Json::Arr(items)) if items.is_empty())
    {
        return Err(graph_inventory_minimum_error());
    }
    if let Some(result) = super::builtin::run_operation(command, &operation_value) {
        return result;
    }
    if let Some(result) = super::release_diagnostics::run(command, &operation_value) {
        return result;
    }

    // The workshop command is one CLI command over the six workshop lane
    // tools: the subcommand selects the tool. The selector itself is
    // stripped here so the tool's additionalProperties:false schema sees
    // only the fields its own handler reads.
    let tool_name = if command.operation == "workshop" {
        let subcommand = operation_value
            .get("subcommand")
            .ok()
            .and_then(|value| value.text().ok())
            .unwrap_or("")
            .to_owned();
        let tool_name = match subcommand.as_str() {
            "start" => "workshop_start",
            "resume" => "workshop_resume",
            "status" => "workshop_status",
            "ingest-capture" => "workshop_ingest_capture",
            "stop" => "workshop_stop",
            "blueprints" => "workshop_list_blueprints",
            other => {
                return Err(format!(
                    "Unknown workshop subcommand: {other}. Use start, resume, status, ingest-capture, stop or blueprints."
                ))
            }
        };
        if let Json::Obj(fields) = &mut operation_value {
            fields.remove("subcommand");
        }
        tool_name
    } else {
        command.operation
    };

    let root = std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"));

    let projection_args = operation_value.clone();
    let result = if let Some(path) = session_path {
        opening_args.insert("path".into(), Json::Str(path));
        let open_args = Json::Obj(opening_args);
        call_tool(&root, "open_binary", open_args.clone())?;

        let result = call_tool(&root, tool_name, operation_value);
        let mut close_args = JsonObject::new();
        if let Ok(snapshot) = open_args.get("snapshot_path") {
            close_args.insert("snapshot_path".into(), snapshot.clone());
        }
        let cleanup = call_tool(&root, "close_binary", Json::Obj(close_args));
        match (result, cleanup) {
            (Ok(value), Ok(_)) => Ok(value),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
        }
    } else {
        call_tool(&root, tool_name, operation_value)
    };
    result.and_then(|value| super::results::project(command, &projection_args, value))
}

fn select_value(
    binding: &Bind,
    values: &BTreeMap<String, Json>,
    options: &BTreeMap<String, Json>,
) -> Result<Option<Json>, String> {
    if let Some(selector) = binding.selector {
        let positional = values.get(binding.cli);
        let selected = options.get(selector);
        if let (Some(left), Some(right)) = (positional, selected) {
            if left != right {
                return Err(format!("Conflicting values were supplied for {} and --{}", binding.cli, kebab(selector)));
            }
        }
        let primary = selected.or(positional);
        let alternative = binding.alternative.and_then(|name| options.get(name));
        if primary.is_some() && alternative.is_some() {
            return Err(format!("Supply either --{} or --{}, not both", kebab(selector), kebab(binding.alternative.unwrap_or(""))));
        }
        if let Some(value) = alternative {
            let text = value_text(value)?;
            return Ok(Some(Json::Str(format!("{}{}", binding.alt_prefix, text))));
        }
        if let Some(value) = primary {
            return Ok(Some(value.clone()));
        }
        return Ok(None);
    }

    Ok(values.get(binding.cli).or_else(|| options.get(binding.cli)).cloned())
}

fn insert_consistent(object: &mut JsonObject, field: &str, value: Json) -> Result<(), String> {
    if let Some(previous) = object.get(field) {
        if previous != &value {
            return Err(format!("Conflicting values were supplied for {field}"));
        }
        return Ok(());
    }
    object.insert(field.to_owned(), value);
    Ok(())
}

fn graph_inventory_minimum_error() -> String {
    object(vec![
        ("error", Json::Str("Application workflow failed".into())),
        ("code", Json::Str("invalid_request".into())),
        ("category", Json::Str("invalid_input".into())),
        ("message", Json::Str("Analysis input is invalid. Check the arguments and try again.".into())),
        ("retryable", Json::Bool(false)),
        ("remediation", object(vec![
            ("action", Json::Str("Read the declared input schema or CLI usage for project_android_application_graph; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.".into())),
        ])),
        ("recovery", object(vec![
            ("kind", Json::Str("inspect_input_contract".into())),
            ("operation", Json::Str("project_android_application_graph".into())),
        ])),
        ("details", object(vec![
            ("operation", Json::Str("project_android_application_graph".into())),
            ("issues", Json::Arr(vec![object(vec![
                ("path", Json::Arr(vec![Json::Str("inventory_evidence".into())])),
                ("reason", Json::Str("out_of_range".into())),
                ("minimum", Json::Num("1".into())),
            ])])),
        ])),
    ]).string()
}

fn call_tool(root: &std::path::Path, name: &str, arguments: Json) -> Result<Json, String> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let request = object(vec![
        ("jsonrpc", Json::Str("2.0".into())),
        ("id", Json::Num(id.to_string())),
        ("method", Json::Str("tools/call".into())),
        ("params", object(vec![
            ("name", Json::Str(name.into())),
            ("arguments", arguments),
        ])),
    ]);
    let response_text = mcp_server::exchange(root, &request.string());
    let response = crate::parse(&response_text).map_err(|error| format!("Invalid in-process REA response: {error}"))?;
    if let Ok(error) = response.get("error") {
        let message = error.get("message").ok().and_then(|value| value.text().ok()).unwrap_or("REA tool call failed");
        return Err(message.to_owned());
    }
    let result = response.get("result").map_err(|_| "REA tool call returned no result".to_owned())?;
    if matches!(result.get("isError"), Ok(Json::Bool(true))) {
        return Err(tool_error_text(result));
    }
    if let Ok(value) = result.get("structuredContent") {
        return Ok(value.clone());
    }
    if let Ok(content) = result.get("content").and_then(Json::array) {
        if let Some(text) = content.first().and_then(|block| block.get("text").ok()).and_then(|value| value.text().ok()) {
            if let Ok(value) = crate::parse(text) {
                return Ok(value);
            }
            return Ok(Json::Str(text.to_owned()));
        }
    }
    Ok(result.clone())
}

fn tool_error_text(result: &Json) -> String {
    if let Ok(content) = result.get("content").and_then(Json::array) {
        if let Some(text) = content.first().and_then(|block| block.get("text").ok()).and_then(|value| value.text().ok()) {
            if let Ok(parsed) = crate::parse(text) {
                if let Ok(message) = parsed.get("message").and_then(Json::text) {
                    return message.to_owned();
                }
            }
            return text.to_owned();
        }
    }
    "REA tool call failed".into()
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields {
        object.insert(key.to_owned(), value);
    }
    Json::Obj(object)
}

fn value_text(value: &Json) -> Result<String, String> {
    match value {
        Json::Str(text) => Ok(text.clone()),
        _ => Err("An analysis selector must be text".into()),
    }
}

fn kebab(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if character.is_ascii_uppercase() {
            out.push('-');
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}
