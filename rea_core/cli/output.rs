use super::Command;
use crate::{Json, JsonObject};
use std::time::Duration;

pub fn envelope(command: &str, result: Json, duration: Duration) -> Json {
    object(vec![
        ("ok", Json::Bool(true)),
        ("result", result),
        ("meta", object(vec![
            ("command", Json::Str(command.into())),
            ("duration", Json::Str(format!("{}ms", duration.as_millis()))),
        ])),
    ])
}

pub fn failed(command: &str, result: &Json) -> bool {
    match command {
        "doctor" => matches!(result.get("healthy"), Ok(Json::Bool(false))),
        "setup" | "uninstall" | "update" | "import-reference-source" => {
            matches!(result.get("status"), Ok(Json::Str(status)) if status == "failed")
                || result.get("error").is_ok()
        }
        _ => false,
    }
}

pub fn manifest(command: &Command, full: bool) -> String {
    let args = command.args.iter().map(|arg| {
        object(vec![
            ("name", Json::Str(arg.key.into())),
            ("required", Json::Bool(arg.required)),
            ("type", Json::Str(kind_name(arg.kind).into())),
        ])
    }).collect();
    let options = command.options.iter().map(|option| {
        let mut fields = vec![
            ("name", Json::Str(option.flag.into())),
            ("type", Json::Str(kind_name(option.kind).into())),
        ];
        if let Some(default) = option.default_json {
            if let Ok(value) = crate::parse(default) {
                fields.push(("default", value));
            }
        }
        if !option.values.is_empty() {
            fields.push(("values", Json::Arr(option.values.iter().map(|value| Json::Str((*value).into())).collect())));
        }
        object(fields)
    }).collect();
    let mut fields = vec![
        ("name", Json::Str(command.name.into())),
        ("description", Json::Str(command.description.into())),
        ("args", Json::Arr(args)),
        ("options", Json::Arr(options)),
    ];
    if full {
        fields.push(("schema", Json::Str(command.schema.into())));
    }
    pretty(&object(fields))
}

pub fn render(value: &Json, format: &str, columns: Option<&[String]>, terminal: bool) -> String {
    match format {
        "json" => if terminal { pretty(value) } else { value.string() },
        "jsonl" => value.string(),
        "yaml" => yaml(value, 0),
        "md" => markdown(value),
        "csv" => delimited(value, columns, ','),
        "tsv" => delimited(value, columns, '\t'),
        _ => toon(value),
    }
}

pub fn render_jsonl(value: &Json, command: &str, filter: Option<&str>) -> Result<String, Json> {
    if let Json::Arr(records) = value {
        return Ok(records.iter().map(Json::string).collect::<Vec<_>>().join("\n"));
    }
    let mut collections = Vec::new();
    collect_record_collections(value, &mut collections);
    if collections.len() == 1 {
        return Ok(collections[0].iter().map(Json::string).collect::<Vec<_>>().join("\n"));
    }
    let observed_shape = if let Some(path) = filter {
        selected_path(value, path).map(|value| json_shape(&value)).unwrap_or("absent")
    } else {
        json_shape(value)
    };
    let observation = if let Some(path) = filter {
        let shape = observed_shape;
        format!("The --filter-output selection {path} is not a JSON Lines record collection: {path} is {}.", article_shape(shape))
    } else {
        format!("The command result is not a JSON Lines record collection: the result is {}.", article_shape(json_shape(value)))
    };
    let message = format!("{observation} JSON Lines needs a top-level array, or exactly one rows, items, records, or occurrences array directly in the result, under page, or under normalized_result.");
    let observed_path = if filter.is_some() { filter.unwrap_or("").split('.').map(|part| Json::Str(part.to_owned())).collect() } else { Vec::new() };
    let issue_path = if filter.is_some() { vec![Json::Str("filter-output".into())] } else { vec![Json::Str("format".into())] };
    let result = object(vec![
        ("code", Json::Str("invalid_request".into())),
        ("category", Json::Str("invalid_input".into())),
        ("message", Json::Str(message.clone())),
        ("retryable", Json::Bool(false)),
        ("remediation", object(vec![("action", Json::Str("Use --format json for the complete document, or select one record collection with --filter-output.".into()))])),
        ("recovery", object(vec![("kind", Json::Str("inspect_input_contract".into())), ("operation", Json::Str(command.into()))])),
        ("details", object(vec![
            ("operation", Json::Str(command.into())),
            ("issues", Json::Arr(vec![object(vec![
                ("path", Json::Arr(issue_path)),
                ("reason", Json::Str("invalid_value".into())),
                ("message", Json::Str(observation)),
                ("observed", Json::Arr(vec![object(vec![
                    ("path", Json::Arr(observed_path)),
                    ("shape", Json::Str(observed_shape.into())),
                ])])),
            ])])),
        ])),
    ]);
    Err(object(vec![
        ("$rea", Json::Str("jsonl/v1".into())),
        ("type", Json::Str("error".into())),
        ("ok", Json::Bool(false)),
        ("result", result),
    ]))
}

pub fn render_delimited(
    value: &Json,
    format: &str,
    filter: Option<&str>,
    columns: Option<&[String]>,
    command: &str,
    duration: Duration,
) -> Result<String, Json> {
    let error = |message: &str| object(vec![
        ("ok", Json::Bool(false)),
        ("error", object(vec![
            ("code", Json::Str("UNSUPPORTED_OUTPUT_COMBINATION".into())),
            ("message", Json::Str(message.into())),
        ])),
    ]);
    let Some(filter) = filter else {
        return Err(error("CSV/TSV output requires --filter-output <row-array-path> and --columns <column,...>; nested Evidence is not flattened."));
    };
    let Some(columns) = columns.filter(|columns| !columns.is_empty()) else {
        return Err(error("CSV/TSV output requires at least one explicitly selected field."));
    };
    let selected = match selected_path(value, filter) {
        Ok(Json::Arr(items)) => items,
        _ => return Err(error("The selected output path does not contain a row array.")),
    };
    if !selected.iter().all(|item| matches!(item, Json::Obj(_))) {
        return Err(error("CSV/TSV output requires every selected row to be a plain object."));
    }
    for item in &selected {
        if let Json::Obj(row) = item {
            for column in columns {
                if row.get(column).is_some_and(|value| !scalar(value)) {
                    return Err(error("CSV/TSV cells must be scalar values; nested objects and arrays are not flattened."));
                }
            }
        }
    }
    let delimiter = if format == "csv" { ',' } else { '\t' };
    let line_ending = if format == "csv" { "\r\n" } else { "\n" };
    let mut lines = Vec::new();
    let mut metadata = JsonObject::new();
    metadata.insert("version".into(), Json::Num("1".into()));
    metadata.insert("format".into(), Json::Str(format.into()));
    metadata.insert("command".into(), Json::Str(command.into()));
    metadata.insert("duration".into(), Json::Str(format!("{}ms", duration.as_millis())));
    metadata.insert("selected_path".into(), Json::Arr(filter.split('.').map(|part| Json::Str(part.into())).collect()));
    metadata.insert("coverage".into(), nested_value(value, &filter.split('.').map(str::to_owned).collect::<Vec<_>>(), "coverage").unwrap_or(Json::Null));
    metadata.insert("source_coverage".into(), Json::Null);
    metadata.insert("source_complete".into(), Json::Null);
    metadata.insert("view".into(), Json::Null);
    metadata.insert("limitations".into(), nested_value(value, &filter.split('.').map(str::to_owned).collect::<Vec<_>>(), "limitations").unwrap_or(Json::Null));
    metadata.insert("unknowns".into(), Json::Null);
    metadata.insert("provenance".into(), object(Vec::new()));
    metadata.insert("pagination".into(), object(Vec::new()));
    lines.push(format!("# rea-delimited-v1 {}", Json::Obj(metadata).string()));
    lines.push(columns.iter().map(|column| csv_cell(column, delimiter)).collect::<Vec<_>>().join(&delimiter.to_string()));
    for item in &selected {
        let row = match item { Json::Obj(row) => row, _ => unreachable!() };
        lines.push(columns.iter().map(|column| {
            let cell = row.get(column).map(scalar_text).unwrap_or_default();
            csv_cell(&cell, delimiter)
        }).collect::<Vec<_>>().join(&delimiter.to_string()));
    }
    let mut rendered = lines.join(line_ending);
    if format == "csv" { rendered.push('\r'); }
    Ok(rendered)
}

pub fn filter(value: &Json, spec: &str) -> Result<Json, String> {
    let mut selected = Vec::new();
    for path in spec.split(',').map(str::trim).filter(|item| !item.is_empty()) {
        let parts = parse_path(path)?;
        let mut cursor = value.clone();
        for part in &parts {
            cursor = match part {
                PathPart::Key(key) => cursor.get(key).cloned().map_err(|_| format!("Output path not found: {path}"))?,
                PathPart::Index(index) => cursor.array().ok().and_then(|items| items.get(*index)).cloned().ok_or_else(|| format!("Output path not found: {path}"))?,
                PathPart::Indices(indices) => {
                    let items = cursor.array().map_err(|_| format!("Output path not found: {path}"))?;
                    Json::Arr(indices.iter().map(|index| items.get(*index).cloned().ok_or_else(|| format!("Output path not found: {path}"))).collect::<Result<Vec<_>, _>>()?)
                }
            };
        }
        selected.push((parts, cursor));
    }
    if selected.is_empty() {
        return Ok(value.clone());
    }
    let mut result = Json::Obj(JsonObject::new());
    for (path, item) in selected {
        result = merge(result, wrap_path(&path, item));
    }
    Ok(result)
}

pub fn count_text(text: &str) -> usize {
    text.split_whitespace().count()
}

pub fn window_text(text: &str, offset: usize, limit: Option<usize>) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>();
    let start = offset.min(words.len());
    let end = limit.map_or(words.len(), |length| start.saturating_add(length).min(words.len()));
    words[start..end].join(" ")
}

enum PathPart {
    Key(String),
    Index(usize),
    Indices(Vec<usize>),
}

fn parse_path(path: &str) -> Result<Vec<PathPart>, String> {
    let mut parts = Vec::new();
    let mut key = String::new();
    let mut chars = path.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '.' => {
                if !key.is_empty() {
                    parts.push(PathPart::Key(std::mem::take(&mut key)));
                }
            }
            '[' => {
                if !key.is_empty() {
                    parts.push(PathPart::Key(std::mem::take(&mut key)));
                }
                let mut raw = String::new();
                while let Some(next) = chars.next() {
                    if next == ']' { break; }
                    raw.push(next);
                }
                let indices = raw.split(',').map(|item| item.parse::<usize>().map_err(|_| format!("Invalid output filter path: {path}"))).collect::<Result<Vec<_>, _>>()?;
                if indices.len() == 1 { parts.push(PathPart::Index(indices[0])); }
                else { parts.push(PathPart::Indices(indices)); }
            }
            _ => key.push(character),
        }
    }
    if !key.is_empty() { parts.push(PathPart::Key(key)); }
    if parts.is_empty() { return Err(format!("Invalid output filter path: {path}")); }
    Ok(parts)
}

fn selected_path(value: &Json, path: &str) -> Result<Json, String> {
    let mut cursor = value.clone();
    for part in parse_path(path)? {
        cursor = match part {
            PathPart::Key(key) => cursor.get(&key).cloned().map_err(|_| format!("Output path not found: {path}"))?,
            PathPart::Index(index) => cursor.array().ok().and_then(|items| items.get(index)).cloned().ok_or_else(|| format!("Output path not found: {path}"))?,
            PathPart::Indices(indices) => {
                let items = cursor.array().map_err(|_| format!("Output path not found: {path}"))?;
                Json::Arr(indices.iter().map(|index| items.get(*index).cloned().ok_or_else(|| format!("Output path not found: {path}"))).collect::<Result<Vec<_>, _>>()?)
            }
        };
    }
    Ok(cursor)
}

fn collect_record_collections(value: &Json, out: &mut Vec<Vec<Json>>) {
    fn collect(object: &JsonObject, out: &mut Vec<Vec<Json>>) {
        for key in ["rows", "items", "records", "occurrences"] {
            if let Some(Json::Arr(items)) = object.get(key) { out.push(items.clone()); }
        }
    }
    let Json::Obj(root) = value else { return; };
    collect(root, out);
    if let Some(Json::Obj(page)) = root.get("page") { collect(page, out); }
    if let Some(Json::Obj(normalized)) = root.get("normalized_result") {
        collect(normalized, out);
        if let Some(Json::Obj(page)) = normalized.get("page") { collect(page, out); }
    }
}

fn json_shape(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "boolean",
        Json::Num(_) => "number",
        Json::Str(_) => "string",
        Json::Arr(_) => "array",
        Json::Obj(_) => "object",
    }
}

fn article_shape(shape: &str) -> &'static str {
    match shape {
        "object" => "an object",
        "array" => "an array",
        "string" => "a string",
        "number" => "a number",
        "boolean" => "a boolean",
        _ => "null",
    }
}

fn nested_value(value: &Json, path: &[String], key: &str) -> Option<Json> {
    let mut cursor = value;
    let mut selected = None;
    if let Json::Obj(object) = cursor { selected = object.get(key).cloned(); }
    for part in path {
        cursor = match cursor.get(part) { Ok(value) => value, Err(_) => break };
        if let Json::Obj(object) = cursor {
            if let Some(value) = object.get(key) { selected = Some(value.clone()); }
        }
    }
    selected
}

fn scalar_text(value: &Json) -> String {
    match value {
        Json::Null => String::new(),
        Json::Bool(value) => value.to_string(),
        Json::Num(value) | Json::Str(value) => value.clone(),
        Json::Arr(_) | Json::Obj(_) => value.string(),
    }
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields { object.insert(key.to_owned(), value); }
    Json::Obj(object)
}

fn wrap_path(parts: &[PathPart], value: Json) -> Json {
    if parts.is_empty() { return value; }
    match &parts[0] {
        PathPart::Key(key) => object(vec![(key, wrap_path(&parts[1..], value))]),
        PathPart::Index(index) => {
            let mut items = vec![Json::Null; index.saturating_add(1)];
            items[*index] = wrap_path(&parts[1..], value);
            Json::Arr(items)
        }
        PathPart::Indices(indices) => {
            let selected = match value {
                Json::Arr(items) => items,
                other => vec![other],
            };
            let mut items = selected.into_iter();
            let _ = indices;
            Json::Arr(items.by_ref().map(|item| wrap_path(&parts[1..], item)).collect())
        }
    }
}

fn merge(left: Json, right: Json) -> Json {
    match (left, right) {
        (Json::Obj(mut left), Json::Obj(right)) => {
            for (key, right_value) in right.into_iter() {
                let merged = match left.remove(&key) {
                    Some(left_value) => merge(left_value, right_value),
                    None => right_value,
                };
                left.insert(key, merged);
            }
            Json::Obj(left)
        }
        (_, right) => right,
    }
}

fn kind_name(kind: super::Kind) -> &'static str {
    match kind {
        super::Kind::Boolean => "boolean",
        super::Kind::Enum => "enum",
        super::Kind::Json => "json",
        super::Kind::Number | super::Kind::NumberArray => "number",
        super::Kind::String | super::Kind::StringArray => "string",
    }
}

fn pretty(value: &Json) -> String {
    let compact = value.string();
    let mut output = String::with_capacity(compact.len() + compact.len() / 4);
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for character in compact.chars() {
        if quoted {
            output.push(character);
            if escaped { escaped = false; }
            else if character == '\\' { escaped = true; }
            else if character == '"' { quoted = false; }
            continue;
        }
        match character {
            '"' => { quoted = true; output.push(character); }
            '{' | '[' => {
                output.push(character);
                depth += 1;
                output.push('\n');
                output.push_str(&"  ".repeat(depth));
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if output.ends_with("  ") || output.ends_with('\n') {
                    while output.ends_with(' ') { output.pop(); }
                    if !output.ends_with('\n') { output.push('\n'); }
                    output.push_str(&"  ".repeat(depth));
                }
                output.push(character);
            }
            ',' => {
                output.push(character);
                output.push('\n');
                output.push_str(&"  ".repeat(depth));
            }
            ':' => output.push_str(": "),
            _ => output.push(character),
        }
    }
    output
}

fn yaml(value: &Json, indent: usize) -> String {
    let pad = " ".repeat(indent);
    match value {
        Json::Obj(object) if object.is_empty() => "{}".into(),
        Json::Obj(object) => {
            let mut lines = Vec::new();
            for (key, item) in object.iter_insertion_order() {
                let rendered_key = yaml_key(key);
                match item {
                    Json::Obj(object) if object.is_empty() => lines.push(format!("{pad}{rendered_key}: {{}}")),
                    Json::Arr(items) if items.is_empty() => lines.push(format!("{pad}{rendered_key}: []")),
                    Json::Obj(_) | Json::Arr(_) => lines.push(format!("{pad}{rendered_key}:\n{}", yaml(item, indent + 2))),
                    _ => lines.push(format!("{pad}{rendered_key}: {}", yaml_scalar_at(item, pad.len() + rendered_key.len() + 2, indent + 2))),
                }
            }
            lines.join("\n")
        }
        Json::Arr(items) if items.is_empty() => "[]".into(),
        Json::Arr(items) => items.iter().map(|item| match item {
            Json::Obj(object) => yaml_array_object(object, indent),
            Json::Arr(_) => format!("{pad}-\n{}", yaml(item, indent + 2)),
            _ => format!("{pad}- {}", yaml_scalar_at(item, indent + 2, indent + 2)),
        }).collect::<Vec<_>>().join("\n"),
        _ => yaml_scalar(value),
    }
}

fn yaml_array_object(object: &JsonObject, indent: usize) -> String {
    if object.is_empty() { return format!("{}- {{}}", " ".repeat(indent)); }
    let mut lines = Vec::new();
    let pad = " ".repeat(indent);
    let continuation = " ".repeat(indent + 2);
    for (index, (key, value)) in object.iter_insertion_order().enumerate() {
        let rendered_key = yaml_key(key);
        let prefix = if index == 0 { format!("{pad}- ") } else { continuation.clone() };
        if matches!(value, Json::Obj(_) | Json::Arr(_)) {
            lines.push(format!("{prefix}{rendered_key}:"));
            lines.push(yaml(value, indent + 4));
        } else {
            lines.push(format!("{prefix}{rendered_key}: {}", yaml_scalar_at(value, prefix.len() + rendered_key.len() + 2, indent + 4)));
        }
    }
    lines.join("\n")
}

fn yaml_key(key: &str) -> String {
    if key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-') { key.to_owned() }
    else { Json::Str(key.to_owned()).string() }
}

fn yaml_scalar(value: &Json) -> String {
    yaml_scalar_at(value, 0, 2)
}

fn yaml_scalar_at(value: &Json, prefix_width: usize, continuation_indent: usize) -> String {
    match value {
        Json::Str(text) => {
            if plain_yaml_string(text) { wrap_yaml_plain(text, prefix_width, continuation_indent) } else { Json::Str(text.clone()).string() }
        }
        _ => value.string(),
    }
}

fn wrap_yaml_plain(value: &str, prefix_width: usize, continuation_indent: usize) -> String {
    if value.len() + prefix_width <= 80 || value.split_whitespace().collect::<Vec<_>>().join(" ") != value {
        return value.to_owned();
    }
    let mut result = String::new();
    let mut column = prefix_width;
    for (index, word) in value.split(' ').enumerate() {
        let needed = word.len() + usize::from(index > 0);
        if index > 0 && column + needed > 80 {
            result.push('\n');
            result.push_str(&" ".repeat(continuation_indent));
            column = continuation_indent;
        } else if index > 0 {
            result.push(' ');
            column += 1;
        }
        result.push_str(word);
        column += word.len();
    }
    result
}

fn plain_yaml_string(value: &str) -> bool {
    if value.is_empty() || value.trim() != value || value.chars().any(|character| matches!(character, '\n' | '\r' | '\t')) {
        return false;
    }
    if value.chars().next().is_some_and(|character| matches!(character, '-' | '?' | ':' | ',' | '[' | ']' | '{' | '}' | '#' | '&' | '*' | '!' | '|' | '>' | '\'' | '"' | '%' | '@' | '`')) {
        return false;
    }
    if value.contains(": ") || value.contains(" #") || matches!(value, "~" | "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE") {
        return false;
    }
    value.parse::<f64>().is_err()
}

fn markdown(value: &Json) -> String {
    format_markdown(value, &[])
}

fn format_markdown(value: &Json, path: &[String]) -> String {
    match value {
        Json::Null if path.is_empty() => String::new(),
        Json::Null | Json::Bool(_) | Json::Num(_) | Json::Str(_) => {
            let text = markdown_cell(value);
            if path.is_empty() { markdown_text(&text, false) }
            else { format!("{}{}", markdown_heading(path), markdown_text(&text, false)) }
        }
        Json::Arr(items) => {
            if object_array(items) {
                let table = markdown_object_table(items);
                if path.is_empty() { table } else { format!("{}{}", markdown_heading(path), table) }
            } else {
                let text = Json::Arr(items.clone()).string();
                if path.is_empty() { markdown_text(&text, false) }
                else { format!("{}{}", markdown_heading(path), markdown_text(&text, false)) }
            }
        }
        Json::Obj(object) => {
            let entries = object.iter_insertion_order().collect::<Vec<_>>();
            if path.is_empty() && entries.iter().all(|(_, value)| scalar(value)) {
                return markdown_key_value_table(object);
            }
            let needs_headings = !path.is_empty() || entries.len() > 1 || entries.iter().any(|(_, value)| !scalar(value));
            if !needs_headings { return markdown_key_value_table(object); }
            entries.into_iter().map(|(key, child)| {
                let mut child_path = path.to_vec();
                child_path.push(key.clone());
                let heading = markdown_heading(&child_path);
                match child {
                    Json::Null | Json::Bool(_) | Json::Num(_) | Json::Str(_) => format!("{heading}{}", markdown_text(&markdown_cell(child), false)),
                    Json::Arr(items) if object_array(items) => format!("{heading}{}", markdown_object_table(items)),
                    Json::Obj(nested) if nested.iter().all(|(_, value)| scalar(value)) => format!("{heading}{}", markdown_key_value_table(nested)),
                    Json::Obj(_) => format_markdown(child, &child_path),
                    _ => format!("{heading}{}", markdown_text(&markdown_cell(child), false)),
                }
            }).collect::<Vec<_>>().join("\n\n")
        }
    }
}

fn markdown_heading(path: &[String]) -> String {
    format!("## {}\n\n", markdown_text(&path.join("."), false))
}

fn scalar(value: &Json) -> bool {
    matches!(value, Json::Null | Json::Bool(_) | Json::Num(_) | Json::Str(_))
}

fn object_array(items: &[Json]) -> bool {
    !items.is_empty() && items.iter().all(|item| matches!(item, Json::Obj(_)))
}

fn markdown_cell(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(value) => value.to_string(),
        Json::Num(value) | Json::Str(value) => value.clone(),
        Json::Arr(_) | Json::Obj(_) => value.string(),
    }
}

fn markdown_text(value: &str, table_cell: bool) -> String {
    let mut output = String::new();
    let characters = value.chars().collect::<Vec<_>>();
    let mut index = 0usize;
    while index < characters.len() {
        let character = characters[index];
        if character == '_' {
            let start = index;
            while index < characters.len() && characters[index] == '_' { index += 1; }
            let embedded = start > 0
                && index < characters.len()
                && characters[start - 1].is_alphanumeric()
                && characters[index].is_alphanumeric();
            if embedded {
                output.extend(std::iter::repeat('_').take(index - start));
            } else {
                for _ in start..index { output.push_str("\\_"); }
            }
            continue;
        }
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            ':' => output.push_str("&#58;"),
            '|' => output.push_str("\\|"),
            '\n' | '\r' if table_cell => output.push_str("<br>"),
            '\n' | '\r' => output.push_str("<br>"),
            '\\' | '`' | '*' | '[' | ']' | '~' | '{' | '}' | '#' => {
                output.push('\\');
                output.push(character);
            }
            character if character.is_control() => output.push_str(&format!("\\u{:04x}", character as u32)),
            _ => output.push(character),
        }
        index += 1;
    }
    output
}

fn markdown_key_value_table(object: &JsonObject) -> String {
    let rows = object.iter_insertion_order().map(|(key, value)| vec![key.clone(), markdown_cell(value)]).collect::<Vec<_>>();
    markdown_table(vec!["Key".into(), "Value".into()], rows)
}

fn markdown_object_table(items: &[Json]) -> String {
    let mut headers = Vec::new();
    for item in items {
        if let Json::Obj(object) = item {
            for (key, _) in object.iter_insertion_order() {
                if !headers.contains(key) { headers.push(key.clone()); }
            }
        }
    }
    let rows = items.iter().map(|item| {
        let object = match item { Json::Obj(object) => object, _ => unreachable!() };
        headers.iter().map(|key| object.get(key).map(markdown_cell).unwrap_or_default()).collect::<Vec<_>>()
    }).collect::<Vec<_>>();
    markdown_table(headers, rows)
}

fn markdown_table(headers: Vec<String>, rows: Vec<Vec<String>>) -> String {
    if headers.is_empty() { return String::new(); }
    let headers = headers.iter().map(|value| markdown_text(value, true)).collect::<Vec<_>>();
    let rows = rows.iter().map(|row| row.iter().map(|value| markdown_text(value, true)).collect::<Vec<_>>()).collect::<Vec<_>>();
    let mut widths = headers.iter().map(|value| value.chars().count()).collect::<Vec<_>>();
    for row in &rows {
        for (index, value) in row.iter().enumerate() {
            widths[index] = widths[index].max(value.chars().count());
        }
    }
    let pad = |value: &str, index: usize| format!("{value}{}", " ".repeat(widths[index].saturating_sub(value.chars().count())));
    let mut lines = vec![format!("| {} |", headers.iter().enumerate().map(|(index, value)| pad(value, index)).collect::<Vec<_>>().join(" | "))];
    lines.push(format!("|{}|", widths.iter().map(|width| "-".repeat(width + 2)).collect::<Vec<_>>().join("|")));
    for row in rows {
        lines.push(format!("| {} |", headers.iter().enumerate().map(|(index, _)| pad(row.get(index).map(String::as_str).unwrap_or(""), index)).collect::<Vec<_>>().join(" | ")));
    }
    lines.join("\n")
}

fn toon(value: &Json) -> String {
    let mut lines = Vec::new();
    toon_value(value, None, 0, &mut lines);
    lines.join("\n")
}

fn toon_value(value: &Json, key: Option<&str>, depth: usize, lines: &mut Vec<String>) {
    let pad = "  ".repeat(depth);
    match value {
        Json::Obj(object) if object.is_empty() => lines.push(format!("{pad}{}{{}}", key.map(|key| format!("{key}: ")).unwrap_or_default())),
        Json::Obj(object) => {
            if let Some(key) = key { lines.push(format!("{pad}{key}:")); }
            let child_depth = depth + usize::from(key.is_some());
            for (child_key, child) in object.iter_insertion_order() {
                toon_value(child, Some(child_key), child_depth, lines);
            }
        }
        Json::Arr(items) if items.is_empty() => {
            let name = key.map(|name| format!("{name}: ")).unwrap_or_default();
            lines.push(format!("{pad}{name}[]"));
        }
        Json::Arr(items) if flat_object_array(items) => {
            let headers = array_object_headers(items);
            let name = key.map(|name| format!("{name}[{}]{{{}}}", items.len(), headers.join(","))).unwrap_or_else(|| format!("[{}]{{{}}}", items.len(), headers.join(",")));
            lines.push(format!("{pad}{name}:"));
            for item in items {
                let row = match item { Json::Obj(row) => row, _ => unreachable!() };
                let cells = headers.iter().map(|field| row.get(field).map(toon_scalar).unwrap_or_default()).collect::<Vec<_>>();
                lines.push(format!("{}{}", "  ".repeat(depth + 1), cells.join(",")));
            }
        }
        Json::Arr(items) if items.iter().all(scalar) => {
            let name = key.map(|name| format!("{name}[{}]", items.len())).unwrap_or_else(|| format!("[{}]", items.len()));
            let values = items.iter().map(toon_scalar).collect::<Vec<_>>().join(",");
            lines.push(format!("{pad}{name}: {values}"));
        }
        Json::Arr(items) => {
            let header = key.map(|name| format!("{name}[{}]", items.len())).unwrap_or_else(|| format!("[{}]", items.len()));
            lines.push(format!("{pad}{header}:"));
            let item_depth = depth + 1;
            for item in items {
                match item {
                    Json::Obj(object) => toon_object_item(object, item_depth, lines),
                    _ => toon_value(item, None, item_depth, lines),
                }
            }
        }
        _ => {
            let text = toon_scalar(value);
            if let Some(key) = key { lines.push(format!("{pad}{key}: {text}")); }
            else { lines.push(format!("{pad}{text}")); }
        }
    }
}

fn flat_object_array(items: &[Json]) -> bool {
    if !object_array(items) { return false; }
    let first = match &items[0] { Json::Obj(object) => object.iter_insertion_order().map(|(key, _)| key.as_str()).collect::<Vec<_>>(), _ => return false };
    items.iter().all(|item| match item {
        Json::Obj(object) => object.iter_insertion_order().map(|(key, value)| (key.as_str(), scalar(value))).collect::<Vec<_>>() == first.iter().map(|key| (*key, true)).collect::<Vec<_>>(),
        _ => false,
    })
}

fn array_object_headers(items: &[Json]) -> Vec<String> {
    let mut headers = Vec::new();
    for item in items {
        if let Json::Obj(object) = item {
            for (key, _) in object.iter_insertion_order() {
                if !headers.contains(key) { headers.push(key.clone()); }
            }
        }
    }
    headers
}

fn toon_object_item(object: &JsonObject, depth: usize, lines: &mut Vec<String>) {
    for (index, (key, value)) in object.iter_insertion_order().enumerate() {
        let pad = "  ".repeat(depth);
        let prefix = if index == 0 { "- " } else { "  " };
        let field_depth = depth + usize::from(index > 0);
        match value {
            Json::Obj(nested) if !nested.is_empty() => {
                lines.push(format!("{pad}{prefix}{key}:"));
                toon_value(value, None, field_depth + 1, lines);
            }
            Json::Arr(items) if flat_object_array(items) => {
                let headers = array_object_headers(items);
                lines.push(format!("{pad}{prefix}{key}[{}]{{{}}}:", items.len(), headers.join(",")));
                for item in items {
                    let row = match item { Json::Obj(row) => row, _ => unreachable!() };
                    let cells = headers.iter().map(|field| row.get(field).map(toon_scalar).unwrap_or_default()).collect::<Vec<_>>();
                    lines.push(format!("{}{}", "  ".repeat(field_depth + 1), cells.join(",")));
                }
            }
            Json::Arr(items) if items.iter().all(scalar) => {
                lines.push(format!("{pad}{prefix}{key}[{}]: {}", items.len(), items.iter().map(toon_scalar).collect::<Vec<_>>().join(",")));
            }
            Json::Arr(items) => {
                lines.push(format!("{pad}{prefix}{key}[{}]:", items.len()));
                for item in items {
                    match item {
                        Json::Obj(nested) => toon_object_item(nested, field_depth + 1, lines),
                        _ => toon_value(item, None, field_depth + 1, lines),
                    }
                }
            }
            _ => lines.push(format!("{pad}{prefix}{key}: {}", toon_scalar(value))),
        }
    }
}

fn toon_scalar(value: &Json) -> String {
    match value {
        Json::Str(text) => {
            if text.is_empty() || text.trim() != text || text.chars().any(|character| matches!(character, '\n' | '\r' | ':' | ',' | '"')) || matches!(text.as_str(), "true" | "false" | "null" | "True" | "False" | "Null" | "TRUE" | "FALSE" | "NULL") || text.parse::<f64>().is_ok() {
                Json::Str(text.clone()).string()
            } else { text.clone() }
        }
        _ => value.string(),
    }
}

fn delimited(value: &Json, selected: Option<&[String]>, delimiter: char) -> String {
    let rows = match value {
        Json::Arr(items) => items.iter().collect::<Vec<_>>(),
        Json::Obj(_) => vec![value],
        _ => return csv_cell(&value.string(), delimiter),
    };
    if rows.is_empty() { return String::new(); }
    let columns = selected.map(|items| items.to_vec()).unwrap_or_else(|| match rows[0] {
        Json::Obj(object) => object.iter_insertion_order().map(|(key, _)| key.to_owned()).collect(),
        _ => vec!["value".into()],
    });
    let mut lines = vec![columns.iter().map(|column| csv_cell(column, delimiter)).collect::<Vec<_>>().join(&delimiter.to_string())];
    for row in rows {
        let cells = columns.iter().map(|column| {
            let cell = match row {
                Json::Obj(object) => object.get(column).map(yaml_scalar).unwrap_or_default(),
                _ if column == "value" => yaml_scalar(row),
                _ => String::new(),
            };
            csv_cell(&cell, delimiter)
        }).collect::<Vec<_>>();
        lines.push(cells.join(&delimiter.to_string()));
    }
    lines.join("\n")
}

fn csv_cell(value: &str, delimiter: char) -> String {
    if value.contains(delimiter) || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else { value.to_owned() }
}
