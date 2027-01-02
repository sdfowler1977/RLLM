//! Pinned JSON Schema dialect for REA's embedded schemas.
//! Absent `$schema` means `https://json-schema.org/draft/2020-12/schema` (SEP-1613).
//! An explicit `$schema` must be that same URI.
//! The checker accepts only the keywords measured on REA's own schemas and
//! applies the 2020-12 meta-schema rule for each of those keywords.

use crate::{parse, Json, Result};
use crate::Json::{Arr, Bool, Num, Obj, Str};

const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
const SIMPLE_TYPES: &[&str] = &["array", "boolean", "integer", "null", "number", "object", "string"];

struct DialectViolation {
    path: String,
    keyword: String,
    detail: String,
}

fn push(out: &mut Vec<DialectViolation>, path: &str, keyword: &str, detail: &str) {
    out.push(DialectViolation {
        path: path.to_owned(),
        keyword: keyword.to_owned(),
        detail: detail.to_owned(),
    });
}

fn render(violations: &[DialectViolation]) -> String {
    let mut text = String::new();
    for (index, violation) in violations.iter().enumerate() {
        if index > 0 {
            text.push_str("; ");
        }
        text.push_str(&violation.path);
        text.push_str(": ");
        text.push_str(&violation.keyword);
        text.push_str(": ");
        text.push_str(&violation.detail);
    }
    text
}

/// Production entry. Catalog load calls this before a tools/list or tools/call
/// answer is built, so a dialect violation fails the server rather than a test.
pub fn enforce_loaded_catalog(catalog: &Json) -> Result<()> {
    let mut violations = Vec::new();
    collect_catalog(catalog, &mut violations);
    let runner = parse(include_str!("runner_contract_schema.json"))?;
    collect_runner(&runner, &mut violations);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(render(&violations))
    }
}

/// One schema document, boolean or object, against the pinned subset.
pub fn require_schema(schema: &Json) -> Result<()> {
    let mut violations = Vec::new();
    check_schema(schema, "schema", &mut violations);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(render(&violations))
    }
}

fn collect_catalog(root: &Json, out: &mut Vec<DialectViolation>) {
    let tools = match root.get("tools").and_then(Json::array) {
        Ok(tools) => tools,
        Err(_) => {
            push(out, "tools", "tools", "catalog tools must be an array");
            return;
        }
    };
    for (index, tool) in tools.iter().enumerate() {
        let name = tool.get("name").ok().and_then(|value| value.text().ok());
        let label = name.unwrap_or("").to_owned();
        let path = if label.is_empty() {
            format!("tools[{index}]")
        } else {
            format!("tools/{label}")
        };
        match tool.get("inputSchema") {
            Ok(schema) => check_schema(schema, &format!("{path}/inputSchema"), out),
            Err(_) => push(out, &path, "inputSchema", "inputSchema is required"),
        }
        if let Ok(schema) = tool.get("outputSchema") {
            check_schema(schema, &format!("{path}/outputSchema"), out);
        }
    }
}

fn collect_runner(root: &Json, out: &mut Vec<DialectViolation>) {
    for path in ["handshake/shape", "result_report/schema", "conformance_report/schema"] {
        match dig(root, path) {
            Some(schema) => check_schema(schema, path, out),
            None => push(out, path, "schema", "runner contract schema is missing"),
        }
    }
}

fn dig<'a>(root: &'a Json, path: &str) -> Option<&'a Json> {
    let mut current = root;
    for part in path.split('/') {
        current = current.get(part).ok()?;
    }
    Some(current)
}

fn check_schema(schema: &Json, path: &str, out: &mut Vec<DialectViolation>) {
    match schema {
        Bool(_) => {}
        Obj(fields) => {
            for (key, value) in fields.iter() {
                check_keyword(key, value, path, out);
            }
        }
        _ => push(out, path, "schema", "a schema must be a boolean or an object"),
    }
}

fn check_keyword(key: &str, value: &Json, path: &str, out: &mut Vec<DialectViolation>) {
    match key {
        "$schema" => match value.text() {
            Ok(text) if text == DIALECT => {}
            Ok(_) => push(out, path, key, "dialect must be https://json-schema.org/draft/2020-12/schema"),
            Err(_) => push(out, path, key, "$schema must be a string"),
        },
        "type" => check_type(value, path, out),
        "enum" => {
            if value.array().is_err() {
                push(out, path, key, "enum must be an array");
            }
        }
        "multipleOf" => match number_sign(value) {
            Some(1) => {}
            Some(_) => push(out, path, key, "multipleOf must be a number greater than 0"),
            None => push(out, path, key, "multipleOf must be a number greater than 0"),
        },
        "maximum" | "minimum" => {
            if number_parts(value).is_none() {
                push(out, path, key, "must be a number");
            }
        }
        "maxLength" | "minLength" | "maxItems" | "minItems" => {
            if !is_non_negative_integer(value) {
                push(out, path, key, "must be an integer greater than or equal to 0");
            }
        }
        "pattern" | "description" => {
            if value.text().is_err() {
                push(out, path, key, "must be a string");
            }
        }
        "required" => check_required(value, path, out),
        "properties" => match value {
            Obj(map) => {
                for (name, child) in map.iter() {
                    check_schema(child, &format!("{path}/properties/{name}"), out);
                }
            }
            _ => push(out, path, key, "properties must be an object"),
        },
        "additionalProperties" | "items" => {
            if matches!(value, Bool(_) | Obj(_)) {
                check_schema(value, &format!("{path}/{key}"), out);
            } else {
                push(out, path, key, "must be a schema (boolean or object), not an array");
            }
        }
        "anyOf" => match value {
            Arr(items) if !items.is_empty() => {
                for (index, child) in items.iter().enumerate() {
                    check_schema(child, &format!("{path}/anyOf/{index}"), out);
                }
            }
            Arr(_) => push(out, path, key, "anyOf must contain at least one schema"),
            _ => push(out, path, key, "anyOf must be an array of schemas"),
        },
        "default" => {}
        _ => push(out, path, key, "keyword is outside the pinned JSON Schema 2020-12 subset"),
    }
}

fn check_type(value: &Json, path: &str, out: &mut Vec<DialectViolation>) {
    match value {
        Str(name) if SIMPLE_TYPES.contains(&name.as_str()) => {}
        Str(_) => push(out, path, "type", "type must be array, boolean, integer, null, number, object, or string"),
        Arr(items) if items.is_empty() => push(out, path, "type", "type array must contain at least one simple type"),
        Arr(items) => {
            let mut seen = Vec::new();
            for item in items {
                let Str(name) = item else {
                    push(out, path, "type", "type array entries must be strings");
                    continue;
                };
                if !SIMPLE_TYPES.contains(&name.as_str()) {
                    push(out, path, "type", "type array entries must be simple types");
                }
                if seen.iter().any(|prior: &String| prior == name) {
                    push(out, path, "type", "type array entries must be unique");
                }
                seen.push(name.clone());
            }
        }
        _ => push(out, path, "type", "type must be a string or an array of strings"),
    }
}

fn check_required(value: &Json, path: &str, out: &mut Vec<DialectViolation>) {
    let Ok(items) = value.array() else {
        push(out, path, "required", "required must be an array of unique strings");
        return;
    };
    let mut seen = Vec::new();
    for item in items {
        let Str(name) = item else {
            push(out, path, "required", "required entries must be strings");
            continue;
        };
        if seen.iter().any(|prior: &String| prior == name) {
            push(out, path, "required", "required entries must be unique");
        }
        seen.push(name.clone());
    }
}

fn number_parts(value: &Json) -> Option<(bool, String, i64)> {
    let Num(text) = value else { return None };
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut index = 0;
    let neg = if bytes[0] == b'-' {
        index = 1;
        true
    } else {
        false
    };
    if index >= bytes.len() {
        return None;
    }
    let int_start = index;
    if bytes[index] == b'0' {
        index += 1;
    } else if bytes[index].is_ascii_digit() {
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    } else {
        return None;
    }
    let int_end = index;
    let mut frac_start = index;
    let mut frac_end = index;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        frac_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        frac_end = index;
        if frac_end == frac_start {
            return None;
        }
    }
    let mut exponent: i64 = 0;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        let mut exponent_neg = false;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            exponent_neg = bytes[index] == b'-';
            index += 1;
        }
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return None;
        }
        let exponent_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        let parsed: i64 = text[exponent_start..index].parse().ok()?;
        exponent = if exponent_neg { -parsed } else { parsed };
    }
    if index != bytes.len() {
        return None;
    }
    let mut digits = String::new();
    digits.push_str(&text[int_start..int_end]);
    digits.push_str(&text[frac_start..frac_end]);
    let frac_len = i64::try_from(frac_end - frac_start).ok()?;
    let exponent = exponent.checked_sub(frac_len)?;
    let trimmed = digits.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0".to_owned() } else { trimmed.to_owned() };
    let neg = neg && digits != "0";
    Some((neg, digits, exponent))
}

fn number_sign(value: &Json) -> Option<i8> {
    let (neg, digits, _) = number_parts(value)?;
    if digits == "0" {
        Some(0)
    } else if neg {
        Some(-1)
    } else {
        Some(1)
    }
}

fn is_non_negative_integer(value: &Json) -> bool {
    let Some((neg, digits, exponent)) = number_parts(value) else {
        return false;
    };
    if neg {
        return false;
    }
    if digits == "0" || exponent >= 0 {
        return true;
    }
    let zeros = usize::try_from(-exponent).unwrap_or(usize::MAX);
    zeros <= digits.len() && digits.as_bytes()[digits.len() - zeros..].iter().all(|byte| *byte == b'0')
}

#[cfg(test)]
mod tests {
    use super::{enforce_loaded_catalog, require_schema};
    use crate::parse;

    #[test]
    fn catalog_and_runner_schemas_have_zero_2020_12_dialect_violations() {
        let catalog = parse(include_str!("mcp_catalog.json")).expect("catalog parses");
        let tools = catalog.get("tools").and_then(crate::Json::array).expect("tools");
        assert_eq!(tools.len(), 456, "census counted 456 catalog tools");
        let mut input_schemas = 0;
        let mut output_schemas = 0;
        for tool in tools {
            let input = tool.get("inputSchema").expect("inputSchema");
            require_schema(input).unwrap_or_else(|error| panic!("{error}"));
            input_schemas += 1;
            if let Ok(output) = tool.get("outputSchema") {
                require_schema(output).unwrap_or_else(|error| panic!("{error}"));
                output_schemas += 1;
            }
        }
        assert_eq!(input_schemas, 456);
        assert_eq!(output_schemas, 12, "census counted 12 output schemas");
        let runner = parse(include_str!("runner_contract_schema.json")).expect("runner contract parses");
        let mut runner_schemas = 0;
        for (parent, child) in [
            ("handshake", "shape"),
            ("result_report", "schema"),
            ("conformance_report", "schema"),
        ] {
            let schema = runner.get(parent).and_then(|value| value.get(child)).expect(parent);
            require_schema(schema).unwrap_or_else(|error| panic!("{parent}/{child}: {error}"));
            runner_schemas += 1;
        }
        assert_eq!(runner_schemas, 3);
        enforce_loaded_catalog(&catalog).unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn draft07_tuple_items_schema_is_rejected() {
        let valid = parse(r#"{"type":"array","items":{"type":"string","minLength":1},"minItems":1,"maxItems":4}"#)
            .expect("valid schema parses");
        require_schema(&valid).expect("object items is a 2020-12 schema");
        let tuple = parse(r#"{"type":"array","items":[{"type":"string"}]}"#).expect("tuple schema parses");
        let error = require_schema(&tuple).expect_err("draft-07 tuple items is not a 2020-12 schema");
        assert!(error.contains("items"), "{error}");
        assert!(error.contains("must be a schema"), "{error}");
    }

    /// D3 per-tool required-field schemas: the catalog declares, per tool, the
    /// arguments its own handler refuses when absent. The eight tools pinned
    /// below are the audited set — every other handler either defaults the
    /// argument, selects a session target, or accepts an empty argument list.
    #[test]
    fn audited_tools_declare_their_required_arguments() {
        let catalog = parse(include_str!("mcp_catalog.json")).expect("catalog parses");
        let tools = catalog.get("tools").and_then(crate::Json::array).expect("tools");
        assert_eq!(tools.len(), 456, "census counted 456 catalog tools");
        let audited: [(&str, &[&str]); 8] = [
            ("read_jvm_method_instructions", &["path"]),
            ("decompile_jvm_method", &["path"]),
            ("read_jvm_decompilation", &["evidence_id"]),
            ("inspect_keyed_archive", &["path"]),
            ("inspect_managed_artifact", &["path"]),
            ("inspect_managed_members", &["path"]),
            ("inspect_managed_native_boundaries", &["path"]),
            (
                "project_managed_application_graph",
                &["managed_artifact", "managed_members", "managed_native_boundaries"],
            ),
        ];
        let mut pinned = 0;
        for tool in tools {
            let name = tool
                .get("name")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let Some(expected) = audited.iter().find(|(tool_name, _)| *tool_name == name) else {
                continue;
            };
            pinned += 1;
            let schema = tool.get("inputSchema").expect("inputSchema");
            let required = schema
                .get("required")
                .and_then(crate::Json::array)
                .unwrap_or_else(|_| panic!("{name}: the audited tool declares a required array"));
            let declared: Vec<&str> = required
                .iter()
                .map(|item| item.text().unwrap_or_else(|_| panic!("{name}: required entry is a string")))
                .collect();
            assert_eq!(
                declared,
                expected.1.to_vec(),
                "{name}: catalog required does not match the handler audit"
            );
        }
        assert_eq!(pinned, 8, "every audited tool was found in the catalog");
    }

    /// Every required entry across the whole catalog names a declared property,
    /// so the server's missing_argument check can never reject an argument the
    /// tool's own schema does not describe.
    #[test]
    fn every_required_entry_names_a_declared_property() {
        let catalog = parse(include_str!("mcp_catalog.json")).expect("catalog parses");
        let tools = catalog.get("tools").and_then(crate::Json::array).expect("tools");
        let mut declared = 0;
        for tool in tools {
            let name = tool
                .get("name")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let schema = tool.get("inputSchema").expect("inputSchema");
            let Ok(required) = schema.get("required").and_then(crate::Json::array) else {
                continue;
            };
            declared += 1;
            let properties = schema
                .get("properties")
                .unwrap_or_else(|_| panic!("{name}: a required-carrying schema declares properties"));
            for item in required {
                let field = item
                    .text()
                    .unwrap_or_else(|_| panic!("{name}: required entry is a string"));
                assert!(
                    properties.get(field).is_ok(),
                    "{name}: required entry {field} names no declared property"
                );
            }
        }
        assert_eq!(declared, 381, "census counted the tools that declare required arguments");
    }
}
