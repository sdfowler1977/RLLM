//! Deterministic comparisons over authenticated, caller-supplied Evidence.
#![allow(dead_code)]

use crate::{Json, Result};
use crate::Json::*;
use std::collections::BTreeMap;

#[path = "compare_artifacts/evidence.rs"]
pub(crate) mod evidence;
#[path = "compare_artifacts/artifact.rs"]
pub(crate) mod artifact;
#[path = "compare_artifacts/bundle.rs"]
mod bundle;
#[path = "compare_artifacts/process.rs"]
mod process;
#[path = "compare_artifacts/source.rs"]
mod source;
#[path = "compare_artifacts/endpoints.rs"]
mod endpoints;
#[path = "compare_artifacts/wasm.rs"]
mod wasm;
#[path = "compare_artifacts/javascript.rs"]
mod javascript;
#[path = "compare_artifacts/behavior.rs"]
mod behavior;

pub const TOOLS: &[&str] = &[
    "compare_artifacts",
    "compare_bundles",
    "compare_process_captures",
    "compare_source_to_bundle",
    "compare_static_and_observed_endpoints",
    "find_changed_behavior",
    "compare_wasm_interfaces",
    "compare_javascript_export_shapes",
];

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "compare_artifacts" => {
            strict_object(args, &["left", "right"], &[])?;
            if path_subject(args, "left") || path_subject(args, "right") {
                return crate::application::release_identity::compare_paths(args);
            }
            if artifact_kinds_incomplete(args) {
                let expected = Arr(vec![s("evidence-file")]);
                return Err(crate::evidence_bundle::admission::analysis_input(
                    "compare_artifacts",
                    vec![
                        crate::evidence_bundle::admission::issue(
                            crate::evidence_bundle::admission::text_path(&["left", "kind"]),
                            "invalid_value",
                            None,
                            Some(expected.clone()),
                            None,
                        ),
                        crate::evidence_bundle::admission::issue(
                            crate::evidence_bundle::admission::text_path(&["right", "kind"]),
                            "invalid_value",
                            None,
                            Some(expected),
                            None,
                        ),
                    ],
                    None,
                ));
            }
            artifact::call(args)
        }
        "compare_bundles" => {
            for key in ["left_bundle_path", "right_bundle_path"] {
                if let Some(path) = optional_text(args, key)? {
                    let is_regular = std::fs::metadata(path).map(|meta| meta.is_file()).unwrap_or(false);
                    if !is_regular {
                        let message = "Evidence path does not point to a regular file. Choose a file and try again.";
                        return Err(crate::evidence_bundle::admission::envelope(
                            "invalid_request",
                            "invalid_input",
                            message,
                            false,
                            message,
                            None,
                            Some(obj(vec![
                                ("operation", s("read")),
                                ("reason", s("not-file")),
                                ("path", s(path)),
                            ])),
                        ));
                    }
                }
            }
            bundle::call(args)
        }
        "compare_process_captures" => {
            strict_object(args, &["left", "right"], &["trace_spec", "max_capture_age_ms"])?;
            let _ = optional_object(args, "trace_spec")?;
            let _ = optional_integer(args, "max_capture_age_ms", 0, 9_007_199_254_740_991)?;
            process::call(args)
        }
        "compare_source_to_bundle" => {
            strict_object(args, &["reference", "application"], &["view"])?;
            let reference = object_field(args, "reference")?;
            object_field(args, "application")?;
            let _ = optional_object(args, "view")?;
            if source_reference_incomplete(reference) {
                return Err(crate::evidence_bundle::admission::schema_rejected(
                    "compare_source_to_bundle",
                    "The arguments for MCP tool compare_source_to_bundle do not match its advertised input schema. reference: Invalid input",
                    source_reference_issues(),
                ));
            }
            source::call(args)
        }
        "compare_static_and_observed_endpoints" => {
            strict_object(args, &["application", "capture"], &["origin", "view", "detail"])?;
            object_field(args, "application")?;
            object_field(args, "capture")?;
            let _ = optional_text(args, "origin")?;
            let _ = optional_object(args, "view")?;
            let detail = optional_text(args, "detail")?;
            if detail.is_some_and(|value| !matches!(value, "summary" | "complete")) {
                return Err("detail must be summary or complete".into());
            }
            endpoints::call(args)
        }
        "find_changed_behavior" => {
            strict_object(args, &["comparisons"], &[])?;
            behavior::call(args)
        }
        "compare_wasm_interfaces" => {
            strict_object(args, &["left", "right", "scope"], &["max_interface_bytes"])?;
            let scope = required_text(args, "scope")?;
            if !matches!(scope, "imports" | "exports" | "both") {
                return Err("scope must be imports, exports, or both".into());
            }
            let left = object_field(args, "left")?;
            if !matches!(left, Obj(fields) if fields.contains_key("evidence_id")) {
                return Err(crate::evidence_bundle::admission::analysis_input(
                    "compare_wasm_interfaces",
                    vec![crate::evidence_bundle::admission::issue(
                        crate::evidence_bundle::admission::text_path(&["left"]),
                        "invalid_value",
                        Some(COMPARE_WASM_LEFT_ISSUE),
                        None,
                        None,
                    )],
                    None,
                ));
            }
            let requested_limit = optional_integer(args, "max_interface_bytes", 1, 536_870_888)?;
            wasm::call(args, requested_limit)
        }
        "compare_javascript_export_shapes" => {
            strict_object(
                args,
                &["left_module_path", "left_export_name", "right_module_path", "right_export_name", "left", "right"],
                &[],
            )?;
            for key in ["left_module_path", "left_export_name", "right_module_path", "right_export_name"] {
                required_text(args, key)?;
            }
            javascript::call(args)
        }
        other => Err(format!("{other} is not implemented in this build")),
    }
}

fn path_subject(args: &Json, side: &str) -> bool {
    args.get(side)
        .ok()
        .and_then(|value| value.get("kind").ok())
        .and_then(|value| value.text().ok())
        .map(|kind| kind == "path")
        .unwrap_or(false)
}

fn artifact_kinds_incomplete(args: &Json) -> bool {
    for side in ["left", "right"] {
        let Ok(side_value) = args.get(side) else {
            return true;
        };
        match side_value.get("kind").ok().and_then(|value| value.text().ok()) {
            Some("evidence-file" | "retained-evidence") => {}
            _ if side_value.get("evidence_id").and_then(Json::text).is_ok() => {}
            _ => return true,
        }
    }
    false
}

fn source_reference_incomplete(reference: &Json) -> bool {
    let Obj(fields) = reference else {
        return true;
    };
    for key in [
        "schema",
        "authority",
        "root_alias",
        "root_sha256",
        "inventory_state",
        "entries",
        "relationships",
        "parse_failures",
        "exclusions",
        "languages",
        "manifests",
        "vcs",
        "provenance",
        "limitations",
        "kind",
        "path",
    ] {
        if !fields.contains_key(key) {
            return true;
        }
    }
    false
}

fn source_reference_issues() -> Vec<Json> {
    use crate::evidence_bundle::admission::{issue, text_path};
    vec![
        issue(text_path(&["reference", "schema"]), "invalid_value", None, Some(Arr(vec![s("HistoricalSourceGraph")])), None),
        issue(text_path(&["reference", "authority"]), "invalid_value", None, Some(Arr(vec![s("historical-reference")])), None),
        issue(text_path(&["reference", "root_alias"]), "invalid_value", None, Some(Arr(vec![s("$REFERENCE_ROOT")])), None),
        issue(text_path(&["reference", "root_sha256"]), "missing_argument", None, Some(s("string")), None),
        issue(
            text_path(&["reference", "inventory_state"]),
            "invalid_value",
            None,
            Some(Arr(vec![s("complete"), s("partial"), s("unknown")])),
            None,
        ),
        issue(text_path(&["reference", "entries"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "relationships"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "parse_failures"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "exclusions"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "languages"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "manifests"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "vcs"]), "missing_argument", None, Some(s("object")), None),
        issue(text_path(&["reference", "provenance"]), "missing_argument", None, Some(s("object")), None),
        issue(text_path(&["reference", "limitations"]), "missing_argument", None, Some(s("array")), None),
        issue(text_path(&["reference", "kind"]), "invalid_value", None, Some(Arr(vec![s("file")])), None),
        issue(text_path(&["reference", "path"]), "missing_argument", None, Some(s("string")), None),
    ]
}

fn strict_object<'a>(args: &'a Json, required: &[&str], optional: &[&str]) -> Result<&'a BTreeMap<String, Json>> {
    let fields = object_value(args)?;
    for key in required {
        if !fields.contains_key(*key) {
            return Err(format!("Missing {key}"));
        }
    }
    for key in fields.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(format!("Unrecognized key: {key:?}"));
        }
    }
    Ok(fields)
}

fn s(value: impl AsRef<str>) -> Json { Str(value.as_ref().to_owned()) }
fn obj(fields: Vec<(&str, Json)>) -> Json { Obj(fields.into_iter().map(|(key,value)|(key.to_owned(),value)).collect()) }

fn object_value(value: &Json) -> Result<&BTreeMap<String, Json>> {
    match value {
        Obj(fields) => Ok(fields),
        _ => Err("Expected object".into()),
    }
}

fn object_field<'a>(value: &'a Json, key: &str) -> Result<&'a Json> {
    let item = value.get(key)?;
    object_value(item)?;
    Ok(item)
}

fn required_text<'a>(value: &'a Json, key: &str) -> Result<&'a str> {
    value.get(key)?.text()
}

fn optional_text<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>> {
    match value {
        Obj(fields) => match fields.get(key) {
            None => Ok(None),
            Some(Str(text)) => Ok(Some(text)),
            Some(_) => Err(format!("{key} must be text")),
        },
        _ => Err("Expected object".into()),
    }
}

fn optional_object<'a>(value: &'a Json, key: &str) -> Result<Option<&'a Json>> {
    match value {
        Obj(fields) => match fields.get(key) {
            None => Ok(None),
            Some(item) => {
                object_value(item)?;
                Ok(Some(item))
            }
        },
        _ => Err("Expected object".into()),
    }
}

fn optional_integer(value: &Json, key: &str, min: u64, max: u64) -> Result<Option<u64>> {
    let Some(raw) = (match value {
        Obj(fields) => fields.get(key),
        _ => return Err("Expected object".into()),
    }) else {
        return Ok(None);
    };
    let number = match raw {
        Num(raw) => raw
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite() && number.fract() == 0.0)
            .ok_or_else(|| format!("{key} must be an integer"))?,
        _ => return Err(format!("{key} must be an integer")),
    };
    if number < min as f64 || number > max as f64 {
        return Err(format!("{key} must be between {min} and {max}"));
    }
    Ok(Some(number as u64))
}

fn evidence_id(value: &str) -> bool {
    value.len() == 67
        && value.starts_with("ev_")
        && value.as_bytes()[3..].iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

crate::register_lane!(TOOLS, call);

const COMPARE_WASM_LEFT_ISSUE: &str = "[\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"evidence_id\"\n    ],\n    \"message\": \"Invalid input: expected string, received undefined\"\n  },\n  {\n    \"code\": \"invalid_value\",\n    \"values\": [\n      2\n    ],\n    \"path\": [\n      \"evidence_format\"\n    ],\n    \"message\": \"evidence_format must be 2. Recreate observations with the current REA release; re-exporting an earlier bundle does not update its format or identities.\"\n  },\n  {\n    \"code\": \"invalid_union\",\n    \"errors\": [\n      [\n        {\n          \"expected\": \"object\",\n          \"code\": \"invalid_type\",\n          \"path\": [],\n          \"message\": \"Invalid input: expected object, received undefined\"\n        }\n      ],\n      [\n        {\n          \"expected\": \"object\",\n          \"code\": \"invalid_type\",\n          \"path\": [],\n          \"message\": \"Invalid input: expected object, received undefined\"\n        }\n      ]\n    ],\n    \"path\": [\n      \"subject\"\n    ],\n    \"message\": \"Invalid input\"\n  },\n  {\n    \"expected\": \"object\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"provider\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  },\n  {\n    \"expected\": \"object\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"analysis_profile\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  },\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"predicate_type\"\n    ],\n    \"message\": \"Invalid input: expected string, received undefined\"\n  },\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"operation\"\n    ],\n    \"message\": \"Invalid input: expected string, received undefined\"\n  },\n  {\n    \"code\": \"invalid_type\",\n    \"expected\": \"nonoptional\",\n    \"path\": [\n      \"parameters\"\n    ],\n    \"message\": \"Invalid input: expected nonoptional, received undefined\"\n  },\n  {\n    \"code\": \"invalid_type\",\n    \"expected\": \"nonoptional\",\n    \"path\": [\n      \"raw_result\"\n    ],\n    \"message\": \"Invalid input: expected nonoptional, received undefined\"\n  },\n  {\n    \"code\": \"invalid_type\",\n    \"expected\": \"nonoptional\",\n    \"path\": [\n      \"normalized_result\"\n    ],\n    \"message\": \"Invalid input: expected nonoptional, received undefined\"\n  },\n  {\n    \"code\": \"invalid_value\",\n    \"values\": [\n      \"observed\",\n      \"derived\",\n      \"inferred\"\n    ],\n    \"path\": [\n      \"confidence\"\n    ],\n    \"message\": \"Invalid option: expected one of \\\"observed\\\"|\\\"derived\\\"|\\\"inferred\\\"\"\n  },\n  {\n    \"code\": \"invalid_value\",\n    \"values\": [\n      \"shipped-artifact\",\n      \"controlled-replay\",\n      \"historical-reference\",\n      \"external-service\",\n      \"analyst-inference\"\n    ],\n    \"path\": [\n      \"authority\"\n    ],\n    \"message\": \"Invalid option: expected one of \\\"shipped-artifact\\\"|\\\"controlled-replay\\\"|\\\"historical-reference\\\"|\\\"external-service\\\"|\\\"analyst-inference\\\"\"\n  },\n  {\n    \"expected\": \"object\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"environment\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  },\n  {\n    \"expected\": \"array\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"limitations\"\n    ],\n    \"message\": \"Invalid input: expected array, received undefined\"\n  },\n  {\n    \"code\": \"invalid_type\",\n    \"expected\": \"object\",\n    \"path\": [\n      \"relationship_coverage\"\n    ],\n    \"message\": \"Invalid input: expected object, received undefined\"\n  },\n  {\n    \"expected\": \"array\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"locations\"\n    ],\n    \"message\": \"Invalid input: expected array, received undefined\"\n  },\n  {\n    \"expected\": \"array\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"evidence_links\"\n    ],\n    \"message\": \"Invalid input: expected array, received undefined\"\n  },\n  {\n    \"code\": \"unrecognized_keys\",\n    \"keys\": [\n      \"path\"\n    ],\n    \"path\": [],\n    \"message\": \"Unrecognized key: \\\"path\\\"\"\n  }\n]";
