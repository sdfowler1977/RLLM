//! Native task validation and evaluation over application-supplied state views.

use crate::{field, obj, s, Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct Task {
    pub name: String,
    pub prompt: String,
    pub checks: Vec<Json>,
    pub readers: Vec<Json>,
    /// sha256 of JSON.stringify(parsed task), in the schema's key order.
    pub digest: String,
    /// The task object included a readers member, even when that list is empty.
    pub readers_defined: bool,
    /// Every check is a screen_judge.
    pub screen: bool,
}

/// Check members in the order the task schema parses them. An omitted id is
/// assigned after the spread, so it is last rather than first.
fn check_member_order(kind: &str) -> &'static [&'static str] {
    match kind {
        "file_present" | "file_absent" => &["id", "kind", "file"],
        "lines_present" | "lines_absent" => &["id", "kind", "file", "lines", "reader"],
        "line_count" => &["id", "kind", "file", "exact", "contains", "equals", "at_least", "at_most", "reader"],
        "value_equals" => &["id", "kind", "file", "pointer", "value", "tolerance", "reader"],
        "value_absent" => &["id", "kind", "file", "pointer", "reader"],
        "text_equals" | "text_contains" => &["id", "kind", "file", "pointer", "value", "normalize_whitespace", "text_attribute"],
        "row_present" | "row_absent" => &["id", "kind", "file", "table", "where"],
        "row_count" => &["id", "kind", "file", "table", "where", "equals", "at_least", "at_most"],
        "member_count" => &["id", "kind", "file", "pointer", "matching", "equals", "at_least", "at_most", "reader"],
        "screen_judge" => &["id", "kind", "question"],
        _ => &[],
    }
}

fn canonical_member(check: &Json, key: &str) -> Option<String> {
    let value = check.get(key).ok()?;
    if key == "question" {
        let Ok(text) = value.text() else { return Some(value.string()) };
        return Some(crate::quote(text.trim()));
    }
    // JSON.stringify emits its own number spelling. A lexeme such as 1.0 is 1.
    Some(spelled_numbers(value).string())
}

/// The same JSON value with every number rewritten in JSON.stringify spelling.
/// Object key order is the order `Json::string` already emits.
fn spelled_numbers(value: &Json) -> Json {
    match value {
        Num(text) => Num(crate::build_computer::json_number(text)),
        Arr(items) => Arr(items.iter().map(spelled_numbers).collect()),
        Obj(fields) => {
            let mut kept = crate::JsonObject::new();
            let mut listed = Vec::new();
            for key in &fields.order {
                if fields.map.contains_key(key) && !listed.iter().any(|item: &String| item == key) {
                    listed.push(key.clone());
                }
            }
            for key in fields.map.keys() {
                if !listed.iter().any(|item| item == key) {
                    listed.push(key.clone());
                }
            }
            for key in listed {
                if let Some(item) = fields.map.get(&key) {
                    kept.insert(key, spelled_numbers(item));
                }
            }
            Obj(kept)
        }
        other => other.clone(),
    }
}

fn canonical_object(value: &Json, order: &[&str], id_last: bool) -> String {
    let mut keys: Vec<&str> = order.iter().copied().filter(|key| value.get(key).is_ok() && !(id_last && *key == "id")).collect();
    if id_last && value.get("id").is_ok() {
        keys.push("id");
    }
    let mut out = String::from("{");
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&crate::quote(key));
        out.push(':');
        out.push_str(&canonical_member(value, key).unwrap_or_else(|| "null".into()));
    }
    out.push('}');
    out
}

fn canonical_reader(reader: &Json) -> String {
    canonical_object(reader, &["id", "file", "argv", "stdin", "output", "timeout_s", "display"], false)
}

/// JSON.stringify of the parsed task: schema order, omitted check ids last,
/// and readers only when the task defined them.
fn canonical_task(name: &str, prompt: &str, checks: &[Json], readers: &[Json], readers_defined: bool, id_last: &[bool]) -> String {
    let mut out = String::from("{");
    out.push_str(&format!("{}:{}", crate::quote("name"), crate::quote(name)));
    out.push_str(&format!(",{}:{}", crate::quote("prompt"), crate::quote(prompt)));
    out.push_str(&format!(",{}:[", crate::quote("checks")));
    for (index, check) in checks.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let kind = field(check, "kind").unwrap_or("");
        let omitted = id_last.get(index).copied().unwrap_or(false);
        out.push_str(&canonical_object(check, check_member_order(kind), omitted));
    }
    out.push(']');
    if readers_defined {
        out.push_str(&format!(",{}:[", crate::quote("readers")));
        for (index, reader) in readers.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&canonical_reader(reader));
        }
        out.push(']');
    }
    out.push('}');
    out
}

#[derive(Clone, Debug)]
struct View {
    format: Option<String>,
    value: Option<Json>,
    error: Option<String>,
}

#[derive(Clone, Debug)]
enum PointerResult {
    Value(Json),
    Missing(Option<String>),
    Invalid(String),
}

pub fn parse_task(value: &Json) -> Result<Task> {
    strict_fields(value, &["name", "prompt", "checks", "readers"], "task")?;
    let name = field(value, "name")?.to_owned();
    if !portable_name(&name) || name == "smoke" {
        return Err("task name must be a portable bundle name other than smoke.".into());
    }
    let prompt = field(value, "prompt")?.trim().to_owned();
    if prompt.is_empty() {
        return Err("task prompt must not be empty.".into());
    }
    let input_checks = value.get("checks")?.array()?;
    if input_checks.is_empty() || input_checks.len() > 32 {
        return Err("task checks must contain from 1 through 32 items.".into());
    }
    let readers = match value.get("readers") {
        Ok(value) => value.array()?.clone(),
        Err(_) => Vec::new(),
    };
    if readers.is_empty() && value.get("readers").is_ok() || readers.len() > 8 {
        return Err("task readers must contain from 1 through 8 items.".into());
    }

    let mut reader_ids = Vec::with_capacity(readers.len());
    for reader in &readers {
        strict_fields(reader, &["id", "file", "argv", "stdin", "output", "timeout_s", "display"], "task reader")?;
        let id = field(reader, "id")?;
        if id.is_empty()
            || id.len() > 64
            || id
                .split('-')
                .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()))
            || !id.as_bytes()[0].is_ascii_lowercase() && !id.as_bytes()[0].is_ascii_digit()
        {
            return Err(format!("task reader id {id:?} must be lowercase letters, digits and hyphens."));
        }
        if reader_ids.iter().any(|existing| existing == id) {
            return Err(format!("two task readers have the id {id:?}."));
        }
        let file = field(reader, "file")?;
        if !home_path(file) {
            return Err(format!("task reader {id:?} must name a home-relative file path."));
        }
        let argv = reader.get("argv")?.array()?;
        if argv.is_empty() || argv.len() > 64 || argv.iter().any(|part| part.text().map_or(true, |text| text.is_empty() || text.contains('\0'))) {
            return Err(format!("task reader {id:?} argv must contain from 1 through 64 non-empty strings."));
        }
        let stdin = match reader.get("stdin") {
            Ok(value) => value.text()?,
            Err(_) => "",
        };
        if stdin.len() > 64 * 1024 || stdin.contains('\0') {
            return Err(format!("task reader {id:?} stdin exceeds 64 KiB or contains NUL."));
        }
        if !argv.iter().filter_map(|part| part.text().ok()).any(|part| part.contains("{file}")) && !stdin.contains("{file}") {
            return Err(format!("task reader {id:?} must name its private file copy with {{file}} in argv or stdin."));
        }
        match field(reader, "output")? {
            "json" | "lines" => {}
            _ => return Err(format!("task reader {id:?} output must be json or lines.")),
        }
        if let Ok(timeout) = reader.get("timeout_s") {
            match timeout {
                Num(value) if value.parse::<u64>().is_ok_and(|seconds| (1..=300).contains(&seconds)) => {}
                _ => return Err(format!("task reader {id:?} timeout_s must be from 1 through 300.")),
            }
        }
        if let Ok(display) = reader.get("display") {
            if !matches!(display, Bool(_)) {
                return Err(format!("task reader {id:?} display must be a boolean."));
            }
        }
        reader_ids.push(id.to_owned());
    }
    let mut ids = BTreeSet::new();
    let mut checks = Vec::with_capacity(input_checks.len());
    let mut id_omitted = Vec::with_capacity(input_checks.len());
    let mut uses_readers = BTreeSet::new();
    let mut has_screen = false;
    let mut has_state = false;
    for (index, input) in input_checks.iter().enumerate() {
        let kind = field(input, "kind")?;
        let allowed = match kind {
            "screen_judge" => &["id", "kind", "question"][..],
            "file_present" | "file_absent" => &["id", "kind", "file"][..],
            "lines_present" | "lines_absent" => &["id", "kind", "file", "lines", "reader"][..],
            "line_count" => &["id", "kind", "file", "exact", "contains", "equals", "at_least", "at_most", "reader"][..],
            "value_equals" => &["id", "kind", "file", "pointer", "value", "tolerance", "reader"][..],
            "value_absent" => &["id", "kind", "file", "pointer", "reader"][..],
            "text_equals" => &["id", "kind", "file", "pointer", "value", "normalize_whitespace", "text_attribute"][..],
            "text_contains" => &["id", "kind", "file", "pointer", "value", "normalize_whitespace", "text_attribute"][..],
            "row_present" | "row_absent" => &["id", "kind", "file", "table", "where"][..],
            "row_count" => &["id", "kind", "file", "table", "where", "equals", "at_least", "at_most"][..],
            "member_count" => &["id", "kind", "file", "pointer", "matching", "equals", "at_least", "at_most", "reader"][..],
            _ => return Err(format!("task check has unsupported kind {kind:?}.")),
        };
        strict_fields(input, allowed, "task check")?;
        let id_was_omitted = input.get("id").is_err();
        let id = match field(input, "id") {
            Ok(value) => value.to_owned(),
            Err(_) => format!("check-{}", index + 1),
        };
        if id.is_empty() || id.chars().count() > 64 || !ids.insert(id.clone()) {
            return Err(format!("task check id {id:?} is empty, too long, or repeated."));
        }
        let mut check = input.clone();
        if let Obj(fields) = &mut check {
            fields.insert("id".into(), s(&id));
        }
        if kind == "screen_judge" {
            has_screen = true;
            let question = field(input, "question")?.trim();
            if question.is_empty() || question.chars().count() > 2000 {
                return Err(format!("task check {id:?} needs a screen question."));
            }
        } else {
            has_state = true;
            let file = field(input, "file")?;
            if !home_path(file) {
                return Err(format!("task check {id:?} must name a home-relative file path."));
            }
            if let Ok(reader_value) = input.get("reader") {
                let reader = reader_value.text()?;
                if reader.is_empty() {
                    return Err(format!("task check {id:?} has an empty reader id."));
                }
            }
            if let Ok(reader) = field(input, "reader") {
                if !reader_ids.iter().any(|candidate| candidate == reader) {
                    return Err(format!("task check {id:?} names no reader {reader:?}."));
                }
                let definition = readers.iter().find(|candidate| field(candidate, "id").ok() == Some(reader)).unwrap();
                if field(definition, "file")? != file {
                    return Err(format!("task check {id:?} reads reader {reader:?}, whose file is {}.", field(definition, "file")?));
                }
                let output = field(definition, "output")?;
                let compatible = match output {
                    "json" => matches!(kind, "value_equals" | "value_absent" | "member_count"),
                    "lines" => matches!(kind, "lines_present" | "lines_absent" | "line_count"),
                    _ => false,
                };
                if !compatible {
                    return Err(format!("task check {id:?} cannot use the {output} output of reader {reader:?}."));
                }
                uses_readers.insert(reader.to_owned());
            }
            validate_check_fields(&check, kind, &id)?;
        }
        checks.push(check);
        id_omitted.push(id_was_omitted);
    }
    if has_screen && has_state {
        return Err("a task with screen_judge checks cannot mix them with file-state checks.".into());
    }
    if has_screen && !readers.is_empty() {
        return Err("a task with screen_judge checks cannot take readers.".into());
    }
    if let Some(reader) = reader_ids.iter().find(|reader| !uses_readers.contains(*reader)) {
        return Err(format!("task reader {reader:?} is not named by a check."));
    }
    let readers_defined = value.get("readers").is_ok();
    let document = canonical_task(&name, &prompt, &checks, &readers, readers_defined, &id_omitted);
    Ok(Task {
        name,
        prompt,
        checks,
        readers,
        digest: super::remote::sha256_hex(document.as_bytes()),
        readers_defined,
        screen: has_screen,
    })
}

pub fn evaluate(task: &Task, raw_views: &BTreeMap<String, Json>) -> Vec<Json> {
    evaluate_with_readers(task, raw_views, &BTreeMap::new())
}

/// Build the same compact view shape used by saved-state checks for one
/// retained file. Structured JSON and UTF-8 text are interpreted locally;
/// binary formats remain explicitly unreadable here.
pub fn view_from_bytes(bytes: &[u8]) -> Json {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return obj(vec![("format", s("binary")), ("view", Null)]);
    };
    if let Ok(value) = crate::parse(text) {
        return obj(vec![("format", s("json")), ("view", value)]);
    }
    let mut lines = text
        .split('\n')
        .map(|line| s(line.strip_suffix('\r').unwrap_or(line)))
        .collect::<Vec<_>>();
    if lines.last().is_some_and(|line| matches!(line, Str(value) if value.is_empty())) {
        lines.pop();
    }
    obj(vec![
        ("format", s("text")),
        ("view", obj(vec![("lines", Arr(lines)), ("truncated", Bool(false))])),
    ])
}

pub fn evaluate_with_readers(
    task: &Task,
    raw_views: &BTreeMap<String, Json>,
    raw_reader_views: &BTreeMap<String, Json>,
) -> Vec<Json> {
    let views = raw_views
        .iter()
        .map(|(path, entry)| (path.clone(), decode_view(entry)))
        .collect::<BTreeMap<_, _>>();
    let reader_views = raw_reader_views
        .iter()
        .map(|(id, entry)| (id.clone(), decode_view(entry)))
        .collect::<BTreeMap<_, _>>();
    task.checks
        .iter()
        .map(|check| {
            let id = field(check, "id").unwrap_or("check");
            let verdict = if field(check, "kind").ok() == Some("screen_judge") {
                Err("screen_judge needs a configured visual judge; no judgment was made.".to_owned())
            } else if let Ok(reader) = field(check, "reader") {
                reader_views
                    .get(reader)
                    .map(|entry| check_verdict(check, Some(entry)))
                    .ok_or_else(|| format!("task reader {reader} has no completed view"))
            } else {
                let file = field(check, "file").unwrap_or("");
                let entry = views.get(file);
                Ok(check_verdict(check, entry))
            };
            match verdict {
                Err(error) => obj(vec![
                    ("id", s(id)),
                    ("passed", Bool(false)),
                    ("description", s(&error)),
                    ("undecided", Bool(true)),
                ]),
                Ok((passed, description, undecided)) => {
                    let mut fields = vec![
                        ("id", s(id)),
                        ("passed", Bool(passed)),
                        ("description", s(&description)),
                    ];
                    if undecided {
                        fields.push(("undecided", Bool(true)));
                    }
                    obj(fields)
                }
            }
        })
        .collect()
}

/// Whether any supplied view was cut off or could not be read.
pub fn read_cut(raw_views: &BTreeMap<String, Json>) -> bool {
    raw_views.values().any(|entry| {
        let view = decode_view(entry);
        view.error.is_some() || is_truncated(&view)
    })
}

pub fn portable_name(name: &str) -> bool {
    let shape = !name.is_empty()
        && name.len() <= 63
        && name
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()));
    let reserved = matches!(name, "con" | "prn" | "aux" | "nul" | "com1" | "com2" | "com3" | "com4" | "com5" | "com6" | "com7" | "com8" | "com9" | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6" | "lpt7" | "lpt8" | "lpt9");
    shape
        && !reserved
        && !name.bytes().all(|byte| byte.is_ascii_digit())
        && !name.strip_prefix("0x").is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn home_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains('\0')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn strict_fields(value: &Json, allowed: &[&str], subject: &str) -> Result<()> {
    let Obj(fields) = value else {
        return Err(format!("{subject} must be an object."));
    };
    if let Some(name) = fields.keys().find(|name| !allowed.contains(&name.as_str())) {
        return Err(format!("{subject} has unsupported field {name:?}."));
    }
    Ok(())
}

fn validate_check_fields(check: &Json, kind: &str, id: &str) -> Result<()> {
    match kind {
        "file_present" | "file_absent" => {}
        "lines_present" | "lines_absent" => {
            let lines = check.get("lines")?.array()?;
            if lines.is_empty() || lines.len() > 100 || lines.iter().any(|line| line.text().map_or(true, |line| line.contains('\n'))) {
                return Err(format!("task check {id:?} needs from 1 through 100 lines without line breaks."));
            }
            let values = lines.iter().map(Json::text).collect::<Result<BTreeSet<_>>>()?;
            if values.len() != lines.len() {
                return Err(format!("task check {id:?} lists a line twice."));
            }
        }
        "line_count" => {
            let exact_given = check.get("exact").is_ok();
            let contains_given = check.get("contains").is_ok();
            if exact_given == contains_given {
                return Err(format!("task check {id:?} needs exactly one of exact or contains."));
            }
            if let Ok(exact) = check.get("exact") {
                if exact.text().is_err() || exact.text()?.contains('\n') {
                    return Err(format!("task check {id:?} has an invalid exact line."));
                }
            }
            if let Ok(contains) = check.get("contains") {
                if contains.text().is_err() || contains.text()?.contains('\n') {
                    return Err(format!("task check {id:?} has an invalid line substring."));
                }
            }
            validate_count(check, id)?;
        }
        "value_equals" | "value_absent" | "text_equals" | "text_contains" | "member_count" => {
            let pointer = field(check, "pointer")?;
            if matches!(locate(Some(&Null), pointer), PointerResult::Invalid(_)) {
                return Err(format!("task check {id:?} has an invalid pointer."));
            }
            if kind == "value_equals" && check.get("value").is_err() {
                return Err(format!("task check {id:?} needs a value."));
            }
            if kind == "text_equals" || kind == "text_contains" {
                if kind == "text_contains" && field(check, "value")?.is_empty() {
                    return Err(format!("task check {id:?} needs non-empty text."));
                }
            }
            if let Ok(normalize) = check.get("normalize_whitespace") {
                if !matches!(normalize, Bool(_)) {
                    return Err(format!("task check {id:?} normalize_whitespace must be a boolean."));
                }
            }
            if let Ok(attribute) = check.get("text_attribute") {
                if attribute.text().map_or(true, str::is_empty) {
                    return Err(format!("task check {id:?} text_attribute must be non-empty text."));
                }
            }
            if kind == "member_count" {
                validate_count(check, id)?;
                if let Ok(matching) = field(check, "matching") {
                    if matching.is_empty() || !selector_spelling(matching) {
                        return Err(format!("task check {id:?} has an invalid member selector."));
                    }
                }
            }
        }
        "row_present" | "row_absent" | "row_count" => {
            if field(check, "table")?.is_empty() {
                return Err(format!("task check {id:?} needs a non-empty table name."));
            }
            if kind == "row_count" {
                validate_count(check, id)?;
            }
            if let Ok(where_value) = check.get("where") {
                if !matches!(where_value, Obj(fields) if !fields.is_empty()) {
                    return Err(format!("task check {id:?} where must be a non-empty object."));
                }
            } else if kind != "row_count" {
                return Err(format!("task check {id:?} needs a where object."));
            }
        }
        _ => return Err(format!("task check {id:?} has unsupported kind {kind:?}.")),
    }
    if kind == "value_equals" {
        if let Ok(tolerance) = check.get("tolerance") {
            if number(tolerance).is_none_or(|value| value < 0.0) {
                return Err(format!("task check {id:?} has an invalid tolerance."));
            }
            if !matches!(check.get("value"), Ok(Num(_))) {
                return Err(format!("task check {id:?} uses tolerance with a non-numeric value."));
            }
        }
    }
    Ok(())
}

fn validate_count(check: &Json, id: &str) -> Result<()> {
    let operators = ["equals", "at_least", "at_most"]
        .into_iter()
        .filter(|name| check.get(name).is_ok())
        .collect::<Vec<_>>();
    if operators.len() != 1 {
        return Err(format!("task check {id:?} needs exactly one count comparison."));
    }
    match check.get(operators[0])? {
        Num(value) if value.parse::<u64>().is_ok() => Ok(()),
        _ => Err(format!("task check {id:?} has an invalid count.")),
    }
}

fn decode_view(entry: &Json) -> View {
    View {
        format: match entry.get("format") {
            Ok(Str(value)) => Some(value.clone()),
            _ => None,
        },
        value: match entry.get("view") {
            Ok(Null) | Err(_) => None,
            Ok(value) => Some(value.clone()),
        },
        error: field(entry, "error").ok().map(str::to_owned),
    }
}

type Verdict = (bool, String, bool);

fn check_verdict(check: &Json, entry: Option<&View>) -> Verdict {
    let kind = field(check, "kind").unwrap_or("");
    let file = field(check, "file").unwrap_or("");
    match kind {
        "file_present" => return (!entry.is_none(), if entry.is_none() { format!("{file} does not exist") } else { format!("{file} exists") }, false),
        "file_absent" => return (entry.is_none(), if entry.is_none() { format!("{file} does not exist") } else { format!("{file} exists") }, false),
        _ => {}
    }
    let Some(entry) = entry else {
        return match kind {
            "lines_present" => {
                let lines = string_list(check, "lines");
                let missing = lines.first().cloned().unwrap_or_default();
                (false, format!("{file} has no line {}", shown_text(&missing)), false)
            }
            "lines_absent" => (true, format!("{file} has none of the requested lines"), false),
            "line_count" => compare_count(check, 0, format!("line(s) of {file}")),
            "value_absent" => (true, format!("{file} at {} has no value", field(check, "pointer").unwrap_or("")), false),
            "value_equals" | "text_equals" | "text_contains" | "member_count" => (false, format!("{file} has no value at {}", field(check, "pointer").unwrap_or("")), false),
            "row_present" => (false, format!("{file} table {} has no matching row", field(check, "table").unwrap_or("")), false),
            "row_absent" => (true, format!("{file} table {} has no matching row", field(check, "table").unwrap_or("")), false),
            "row_count" => compare_count(check, 0, format!("row(s) of {}", field(check, "table").unwrap_or(""))),
            _ => (false, format!("{file} has no readable view"), false),
        };
    };
    if let Some(error) = entry.error.as_ref() {
        return (false, format!("{file} has no view: {error}"), true);
    }
    if entry.format.as_deref().is_none_or(|format| format == "binary") {
        return (false, format!("{file} is binary and has no view"), false);
    }
    let truncated = is_truncated(entry);
    match kind {
        "lines_present" | "lines_absent" | "line_count" => {
            if entry.format.as_deref() != Some("text") {
                return (false, format!("{file} is read as {}, not text", entry.format.as_deref().unwrap_or("unknown")), false);
            }
            let lines = entry
                .value
                .as_ref()
                .and_then(|value| value.get("lines").ok())
                .and_then(|value| value.array().ok())
                .map(|items| items.iter().filter_map(|item| item.text().ok()).collect::<Vec<_>>())
                .unwrap_or_default();
            if kind == "lines_present" {
                let requested = string_list(check, "lines");
                if let Some(missing) = requested.iter().find(|line| !lines.contains(&line.as_str())) {
                    return (false, format!("{file} has no line {}", shown_text(missing)), truncated);
                }
                return (true, format!("{file} has the requested line(s)"), false);
            }
            if truncated {
                return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true);
            }
            if kind == "lines_absent" {
                let requested = string_list(check, "lines");
                if let Some(found) = requested.iter().find(|line| lines.contains(&line.as_str())) {
                    return (false, format!("{file} still has the line {}", shown_text(found)), false);
                }
                return (true, format!("{file} has none of the requested lines"), false);
            }
            let exact = field(check, "exact").ok();
            let contains = field(check, "contains").ok();
            let count = lines
                .iter()
                .filter(|line| contains.map_or_else(|| Some(**line) == exact, |part| line.contains(part)))
                .count();
            compare_count(check, count, format!("line(s) of {file}"))
        }
        "value_equals" | "value_absent" => {
            let pointer = field(check, "pointer").unwrap_or("");
            let found = locate(entry.value.as_ref(), pointer);
            let at = format!("{file} at {pointer}");
            let (value, cut) = match found {
                PointerResult::Invalid(problem) => return (false, format!("{at}: {problem}"), false),
                PointerResult::Missing(reason) => {
                    let message = reason.map_or_else(|| format!("{at} has no value"), |reason| format!("{at}: {reason}"));
                    return (kind == "value_absent" && !truncated, message, truncated);
                }
                PointerResult::Value(value) => (value, truncated),
            };
            if kind == "value_absent" {
                if cut { return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true); }
                return (false, format!("{at} is {}", shown(&value)), false);
            }
            let expected = match check.get("value") {
                Ok(value) => value,
                Err(_) => return (false, format!("{at} has no expected value"), false),
            };
            if matches!(expected, Obj(_) | Arr(_)) && cut {
                return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true);
            }
            if let Ok(tolerance) = check.get("tolerance") {
                if let (Some(expected), Some(tolerance), Some(actual)) = (number(expected), number(tolerance), number(&value)) {
                    let pass = (actual - expected).abs() <= tolerance;
                    return (pass, format!("{at} is {}, {}within {} of {}", shown(&value), if pass { "" } else { "not " }, shown(check.get("tolerance").unwrap_or(&Null)), shown(check.get("value").unwrap_or(&Null))), false);
                }
                return (false, format!("{at} is {}, not a number", shown(&value)), false);
            }
            (equal(&value, expected), if equal(&value, expected) { format!("{at} is {}", shown(expected)) } else { format!("{at} is {}, not {}", shown(&value), shown(expected)) }, false)
        }
        "text_equals" | "text_contains" => text_check(check, entry),
        "row_present" | "row_absent" | "row_count" => row_check(check, entry, false),
        "member_count" => member_check(check, entry, truncated),
        _ => (false, format!("{file} has an unsupported check kind"), false),
    }
}

fn is_truncated(entry: &View) -> bool {
    let Some(view) = entry.value.as_ref() else { return false };
    match entry.format.as_deref() {
        Some("text") | Some("xml") => bool_field(view, "truncated"),
        Some("sqlite") => {
            bool_field(view, "tables_truncated")
                || view
                    .get("tables")
                    .ok()
                    .and_then(|tables| match tables { Obj(fields) => Some(fields.values().collect::<Vec<_>>()), _ => None })
                    .is_some_and(|tables| tables.iter().any(|table| bool_field(table, "truncated") || field(table, "error").is_ok()))
        }
        _ => false,
    }
}

fn row_check(check: &Json, entry: &View, truncated: bool) -> Verdict {
    let file = field(check, "file").unwrap_or("");
    if entry.format.as_deref() != Some("sqlite") {
        return (false, format!("{file} is read as {}, not sqlite", entry.format.as_deref().unwrap_or("unknown")), false);
    }
    let view = entry.value.as_ref().unwrap_or(&Null);
    let tables_truncated = bool_field(view, "tables_truncated");
    let tables = view.get("tables").ok();
    let table_name = field(check, "table").unwrap_or("");
    let table = tables.and_then(|value| value.get(table_name).ok());
    if table.is_none() && tables_truncated {
        return (false, format!("the view of {file} is truncated, so table {table_name} may be missing"), true);
    }
    let table = table.unwrap_or(&Null);
    if let Ok(error) = field(table, "error") {
        return (false, format!("{file} table {table_name} could not be read: {error}"), true);
    }
    let columns = table
        .get("columns")
        .ok()
        .and_then(|value| value.array().ok())
        .map(|items| items.iter().filter_map(|item| item.text().ok()).collect::<Vec<_>>())
        .unwrap_or_default();
    let rows = table
        .get("rows")
        .ok()
        .and_then(|value| value.array().ok())
        .map(|items| items.iter().collect::<Vec<_>>())
        .unwrap_or_default();
    let where_fields = match check.get("where") {
        Ok(Obj(fields)) => fields,
        _ => &BTreeMap::new(),
    };
    let count = rows
        .iter()
        .filter(|row| {
            let values = match row.array() { Ok(values) => values, Err(_) => return false };
            where_fields.iter().all(|(name, expected)| {
                columns
                    .iter()
                    .position(|column| column == name)
                    .and_then(|index| values.get(index))
                    .is_some_and(|found| equal(found, expected))
            })
        })
        .count();
    let table_cut = bool_field(table, "truncated") || truncated;
    let where_text = check.get("where").map(Json::string).unwrap_or_else(|_| "{}".into());
    match field(check, "kind").unwrap_or("") {
        "row_present" => {
            let pass = count > 0;
            (pass, format!("{file} table {table_name} {} a row with {where_text}", if pass { "has" } else { "has no" }), !pass && table_cut)
        }
        "row_absent" => {
            if table_cut { return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true); }
            let pass = count == 0;
            (pass, format!("{file} table {table_name} {} a row with {where_text}", if pass { "has no" } else { "has" }), false)
        }
        _ => compare_count(check, count, format!("row(s) of {file} table {table_name}")),
    }
}

fn member_check(check: &Json, entry: &View, truncated: bool) -> Verdict {
    let file = field(check, "file").unwrap_or("");
    let pointer = field(check, "pointer").unwrap_or("");
    match locate(entry.value.as_ref(), pointer) {
        PointerResult::Invalid(problem) => (false, format!("{file} at {pointer}: {problem}"), false),
        PointerResult::Missing(_) => (false, format!("{file} at {pointer} has no value"), truncated),
        PointerResult::Value(value) => {
            let Arr(items) = value else { return (false, format!("{file} at {pointer} is {}, not an array", shown(&value)), false) };
            if truncated { return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true); }
            let matching = field(check, "matching").ok();
            let count = items.iter().filter(|item| matching.is_none_or(|selector| selector_matches(item, selector))).count();
            compare_count(check, count, format!("member(s) of {file} at {pointer}"))
        }
    }
}

fn text_check(check: &Json, entry: &View) -> Verdict {
    let file = field(check, "file").unwrap_or("");
    let pointer = field(check, "pointer").unwrap_or("");
    if entry.format.as_deref() != Some("xml") && entry.format.as_deref() != Some("zip") {
        return (false, format!("{file} is read as {}, not xml", entry.format.as_deref().unwrap_or("unknown")), false);
    }
    let located = locate(entry.value.as_ref(), pointer);
    let found = match located {
        PointerResult::Value(value) => value,
        PointerResult::Invalid(problem) => return (false, format!("{file} at {pointer}: {problem}"), false),
        PointerResult::Missing(_) => return (false, format!("{file} at {pointer} has no value"), is_truncated(entry)),
    };
    let attribute = field(check, "text_attribute").ok();
    let text = if let Some(attribute) = attribute {
        xml_element_text(&found, Some(attribute))
    } else if let Str(value) = &found {
        is_text_at(entry.value.as_ref(), pointer).then(|| value.clone())
    } else {
        xml_element_text(&found, None)
    };
    let Some(mut text) = text else {
        return (false, format!("{file} at {pointer} is not an XML element or text node"), false);
    };
    if is_truncated(entry) && !matches!(found, Str(_)) {
        return (false, format!("the view of {file} is truncated, so what it leaves out is unknown"), true);
    }
    let mut expected = field(check, "value").unwrap_or("").to_owned();
    if bool_field(check, "normalize_whitespace") {
        text = collapse_whitespace(&text);
        expected = collapse_whitespace(&expected);
    }
    let pass = if field(check, "kind").ok() == Some("text_equals") {
        text == expected
    } else {
        text.contains(&expected)
    };
    let how = if bool_field(check, "normalize_whitespace") { " with whitespace collapsed" } else { "" };
    let description = if field(check, "kind").ok() == Some("text_equals") {
        format!("{file} at {pointer} has the text {}{how}{}", shown_text(&expected), if pass { "" } else { " (different)" })
    } else if pass {
        format!("{file} at {pointer} has text containing {}{how}", shown_text(&expected))
    } else {
        format!("{file} at {pointer} has text without {}{how}", shown_text(&expected))
    };
    (pass, description, false)
}

fn xml_element_text(value: &Json, attribute: Option<&str>) -> Option<String> {
    let mut result = String::new();
    let mut stack = vec![value];
    let mut is_element = false;
    while let Some(node) = stack.pop() {
        match node {
            Str(text) if attribute.is_none() => result.push_str(text),
            Str(_) => {}
            Obj(fields) if fields.contains_key("name") && fields.contains_key("attributes") && fields.contains_key("children") => {
                is_element = true;
                if let Some(attribute) = attribute {
                    if let Ok(attributes) = node.get("attributes") {
                        if let Ok(text) = field(attributes, attribute) { result.push_str(text); }
                    }
                }
                if let Ok(Arr(children)) = node.get("children") {
                    stack.extend(children.iter().rev());
                }
            }
            _ => {}
        }
    }
    if is_element || matches!(value, Str(_)) { Some(result) } else { None }
}

fn is_text_at(root: Option<&Json>, pointer: &str) -> bool {
    let Some(root) = root else { return false };
    let Some((owner_pointer, field)) = pointer.rsplit_once('/') else { return false };
    if field != "children" && field != "attributes" {
        return false;
    }
    matches!(locate(Some(root), owner_pointer), PointerResult::Value(Obj(fields)) if fields.contains_key("name") && fields.contains_key("attributes") && fields.contains_key("children"))
}

fn selector_matches(member: &Json, selector: &str) -> bool {
    if !selector.starts_with('[') || !selector.ends_with(']') { return false; }
    let inner = &selector[1..selector.len() - 1];
    if inner.is_empty() { return false; }
    let mut conditions = Vec::new();
    let mut rest = inner;
    while !rest.is_empty() {
        let end = rest.find("][").unwrap_or(rest.len());
        let part = &rest[..end];
        let Some((key, expected)) = part.split_once('=') else { return false };
        if key.is_empty() { return false; }
        conditions.push((key, expected));
        if end == rest.len() { break; }
        rest = &rest[end + 2..];
    }
    conditions.iter().all(|(key, expected)| {
        if let Some(attribute) = key.strip_prefix('@') {
            member.get("attributes").ok().and_then(|value| field(value, attribute).ok()) == Some(*expected)
        } else if let Some(path) = key.strip_prefix('>') {
            path.split('/').try_fold(member, |current, part| current.get(part).ok()).and_then(|value| value.text().ok()) == Some(*expected)
        } else {
            field(member, key).ok() == Some(*expected)
        }
    })
}

fn selector_spelling(selector: &str) -> bool {
    if !selector.starts_with('[') || !selector.ends_with(']') {
        return false;
    }
    let inner = &selector[1..selector.len() - 1];
    if inner.is_empty() {
        return false;
    }
    inner.split("][").all(|condition| {
        let Some((key, _)) = condition.split_once('=') else { return false };
        if key.is_empty() {
            return false;
        }
        let path = key.strip_prefix('>').unwrap_or(key);
        !path.is_empty() && (key.starts_with('>') && path.split('/').count() <= 3 && path.split('/').all(|step| !step.is_empty()) || !key.starts_with('>'))
    })
}

fn locate(root: Option<&Json>, pointer: &str) -> PointerResult {
    let Some(root) = root else { return PointerResult::Missing(None) };
    if pointer.is_empty() { return PointerResult::Value(root.clone()) }
    if !pointer.starts_with('/') { return PointerResult::Invalid("pointer must be empty or begin with '/'".into()) }
    let mut current = root;
    for encoded in pointer[1..].split('/') {
        let mut token = String::with_capacity(encoded.len());
        let mut chars = encoded.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => token.push('~'),
                    Some('1') => token.push('/'),
                    _ => return PointerResult::Invalid("pointer has an invalid escape".into()),
                }
            } else { token.push(ch); }
        }
        match current {
            Obj(fields) => match fields.get(&token) {
                Some(value) => current = value,
                None => return PointerResult::Missing(None),
            },
            Arr(items) => {
                if token.starts_with('[') && token.ends_with(']') {
                    let hits = items.iter().filter(|item| selector_matches(item, &token)).collect::<Vec<_>>();
                    if hits.len() == 1 { current = hits[0]; }
                    else if hits.is_empty() { return PointerResult::Missing(Some(format!("{token} matches no member"))); }
                    else { return PointerResult::Invalid(format!("{token} matches {} members, not one", hits.len())); }
                } else if token == "0" || (!token.starts_with('0') && token.bytes().all(|byte| byte.is_ascii_digit())) {
                    match token.parse::<usize>().ok().and_then(|index| items.get(index)) {
                        Some(value) => current = value,
                        None => return PointerResult::Missing(None),
                    }
                } else {
                    return PointerResult::Invalid(format!("{token} is not an array index or selector"));
                }
            }
            _ => return PointerResult::Missing(None),
        }
    }
    PointerResult::Value(current.clone())
}

fn compare_count(check: &Json, n: usize, what: String) -> Verdict {
    let (operator, expected) = ["equals", "at_least", "at_most"]
        .into_iter()
        .find_map(|name| check.get(name).ok().and_then(|value| number(value).map(|number| (name, number))))
        .unwrap_or(("equals", f64::NAN));
    let n = n as f64;
    let pass = match operator { "equals" => n == expected, "at_least" => n >= expected, _ => n <= expected };
    (pass, format!("{} {what}, expected {} {}", n as usize, operator.replace('_', " "), expected as usize), false)
}

fn string_list(value: &Json, key: &str) -> Vec<String> {
    value
        .get(key)
        .ok()
        .and_then(|value| value.array().ok())
        .map(|items| items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect())
        .unwrap_or_default()
}

fn number(value: &Json) -> Option<f64> {
    match value {
        Num(text) => text.parse::<f64>().ok().filter(|value| value.is_finite()),
        _ => None,
    }
}

fn equal(left: &Json, right: &Json) -> bool {
    match (left, right) {
        (Null, Null) => true,
        (Bool(a), Bool(b)) => a == b,
        (Num(a), Num(b)) => decimal_key(a).zip(decimal_key(b)).map_or(a == b, |(a, b)| a == b),
        (Str(a), Str(b)) => a == b,
        (Arr(a), Arr(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equal(x, y)),
        (Obj(a), Obj(b)) => a.len() == b.len() && a.iter().all(|(key, value)| b.get(key).is_some_and(|other| equal(value, other))),
        _ => false,
    }
}

/// A finite JSON decimal in an exact coefficient/scale form.
fn decimal_key(value: &str) -> Option<(bool, String, i64)> {
    let (negative, value) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value.strip_prefix('+').unwrap_or(value)),
    };
    let (mantissa, exponent) = match value.find(['e', 'E']) {
        Some(index) => (&value[..index], value[index + 1..].parse::<i64>().ok()?),
        None => (value, 0),
    };
    let mut digits = String::with_capacity(mantissa.len());
    let mut fractional = false;
    let mut places = 0i64;
    for byte in mantissa.bytes() {
        match byte {
            b'.' if !fractional => fractional = true,
            b'0'..=b'9' => {
                digits.push(byte as char);
                if fractional {
                    places = places.checked_add(1)?;
                }
            }
            _ => return None,
        }
    }
    let first = digits.find(|byte: char| byte != '0').unwrap_or(digits.len());
    if first == digits.len() {
        return Some((false, "0".into(), 0));
    }
    digits.drain(..first);
    let mut scale = places.checked_sub(exponent)?;
    while digits.ends_with('0') {
        digits.pop();
        scale = scale.checked_sub(1)?;
    }
    Some((negative, digits, scale))
}

fn bool_field(value: &Json, key: &str) -> bool {
    matches!(value.get(key), Ok(Bool(true)))
}

fn shown(value: &Json) -> String {
    let text = value.string();
    let mut chars = text.chars();
    let first = chars.by_ref().take(240).collect::<String>();
    if chars.next().is_some() { format!("{first}…") } else { first }
}

fn shown_text(value: &str) -> String {
    shown(&s(value))
}

fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}
