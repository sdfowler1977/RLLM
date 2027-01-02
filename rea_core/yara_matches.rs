//! In-process YARA rule scan for one file, one open document, or caller-supplied bytes.
//! Rule files with include directives are refused before the scan. A construct this
//! scanner does not evaluate is named on the result; the rest of the scan still runs.
#![allow(dead_code)]

use crate::procedures::analysis_limit;
use crate::plist;
use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const TOOLS: &[&str] = &["inspect_yara_matches"];
const MAX_RULE_FILES: usize = 64;
const DEFAULT_MAX_FILE_BYTES: u64 = 2_147_483_648;
const MAX_MAX_FILE_BYTES: u64 = 68_719_476_736;
const SAFE_INT: i128 = 9_007_199_254_740_991;
const DISPLAY_CAP: usize = 64;
const MAX_RETAINED_DIRECTIVES: usize = 32;
const MAX_RETAINED_PATH_BYTES: usize = 1024;

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_yara_matches" => inspect(args),
        other => Err(format!("{other} is not provided by the rule matcher")),
    }
}

/// CLI paths are resolved from the working directory. MCP callers already pass absolute paths.
pub fn absolutize_cli_paths(value: Json) -> Result<Json, String> {
    let Obj(mut fields) = value else { return Ok(value); };
    for key in ["path", "document"] {
        if let Some(Str(path)) = fields.get(key).cloned() {
            fields.insert(key.to_string(), Str(absolutize_one(&path)));
        }
    }
    if let Some(Arr(items)) = fields.get("rule_paths").cloned() {
        let mut next = Vec::with_capacity(items.len());
        for item in items {
            if let Str(path) = item {
                next.push(Str(absolutize_one(&path)));
            } else {
                next.push(item);
            }
        }
        fields.insert("rule_paths".into(), Arr(next));
    }
    Ok(Obj(fields))
}

fn absolutize_one(path: &str) -> String {
    if drive_or_unc(path) {
        return path.to_string();
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let trimmed = path.trim_start_matches(['/', '\\']);
    cwd.join(trimmed).to_string_lossy().into_owned()
}

fn inspect(args: &Json) -> Result<Json, String> {
    let started = Instant::now();
    let command_timeout_ms = limit_arg(args, "command_timeout_ms", "yara.command_timeout_ms")?;
    let max_output_bytes = limit_arg(args, "max_output_bytes", "yara.max_output_bytes")?;
    let max_matches = limit_arg(args, "max_matches", "yara.max_matches")?;
    let max_file_bytes = file_byte_limit(args)?;
    let budget = Budget {
        deadline: started + std::time::Duration::from_millis(command_timeout_ms.value),
        timeout_json: timeout_error(command_timeout_ms.value),
    };
    budget.check()?;
    let fast_scan = match args.get("fast_scan") {
        Err(_) => false,
        Ok(Bool(value)) => *value,
        Ok(_) => return Err(invalid("fast_scan", "fast_scan must be a boolean.")),
    };
    let target = load_target(args, max_file_bytes, &budget)?;
    let sources = load_rules(args, max_file_bytes, &budget)?;
    if sources.is_empty() {
        return Err(invalid("rule_paths", "Provide rule_paths or rules. At least one rule source is required."));
    }
    let include_error = include_refusal(&sources);
    if let Some(error) = include_error {
        return Err(error);
    }
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut rules = Vec::new();
    let mut jobs = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        budget.check()?;
        match compile_source(index as i64, source, &mut jobs, &mut warnings) {
            Ok(mut parsed) => rules.append(&mut parsed),
            Err(mut found) => errors.append(&mut found),
        }
    }
    if let Some(error) = duplicate_rules(&rules) {
        errors.push(error);
    }
    if let Some(error) = reference_errors(&rules) {
        errors.push(error);
    }
    if !errors.is_empty() {
        return Err(compile_failure(&errors));
    }
    let hits = search_jobs(&target.bytes, &jobs, fast_scan, &budget)?;
    let entry = file_entrypoint(&target.bytes);
    let report = build_report(&target, &sources, &rules, &jobs, &hits, fast_scan, entry, &warnings, &max_matches, &max_output_bytes, command_timeout_ms, max_file_bytes, &budget)?;
    Ok(report)
}

struct Limit {
    value: u64,
    source: &'static str,
}

fn limit_arg(args: &Json, parameter: &str, setting: &str) -> Result<Limit, String> {
    if let Some(value) = optional_u64(args, parameter)? {
        return Ok(Limit { value, source: "request" });
    }
    let (value, source) = analysis_limit(setting)?;
    Ok(Limit { value, source })
}

fn file_byte_limit(args: &Json) -> Result<u64, String> {
    match optional_u64(args, "max_file_bytes")? {
        Some(value) => Ok(value),
        None => Ok(DEFAULT_MAX_FILE_BYTES),
    }
}

fn optional_u64(args: &Json, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        Err(_) => Ok(None),
        Ok(Num(text)) => parse_u64_token(text).map(Some).map_err(|_| invalid(key, &format!("{key} must be an integer."))),
        Ok(_) => Err(invalid(key, &format!("{key} must be an integer."))),
    }
}

fn parse_u64_token(text: &str) -> Result<u64, ()> {
    if text.is_empty() || text.starts_with('-') || text.starts_with('+') || text.contains('.') || text.contains('e') || text.contains('E') {
        return Err(());
    }
    text.parse::<u64>().map_err(|_| ())
}

struct Budget {
    deadline: Instant,
    timeout_json: String,
}

impl Budget {
    fn check(&self) -> Result<(), String> {
        if Instant::now() >= self.deadline {
            Err(self.timeout_json.clone())
        } else {
            Ok(())
        }
    }
}

struct Loaded {
    path: String,
    bytes: Vec<u8>,
    sha256: String,
}

fn load_target(args: &Json, max_file_bytes: u64, budget: &Budget) -> Result<Loaded, String> {
    if let Some(encoded) = optional_text(args, "bytes")? {
        budget.check()?;
        let bytes = decode_base64(encoded).map_err(|error| invalid("bytes", &error))?;
        if bytes.len() as u64 > max_file_bytes {
            return Err(file_too_large("(bytes)", bytes.len() as u64, max_file_bytes));
        }
        let sha256 = plist::sha256(&bytes);
        return Ok(Loaded { path: "(bytes)".into(), bytes, sha256 });
    }
    let path = if let Some(path) = optional_text(args, "path")? {
        path.to_string()
    } else if let Some(path) = optional_text(args, "document")? {
        path.to_string()
    } else {
        return Err(invalid("path", "Provide path, document, or bytes."));
    };
    read_file_stable(&path, "path", "file", max_file_bytes, budget)
}

fn load_rules(args: &Json, max_file_bytes: u64, budget: &Budget) -> Result<Vec<Loaded>, String> {
    let mut sources = Vec::new();
    if let Ok(Arr(items)) = args.get("rule_paths") {
        if items.len() > MAX_RULE_FILES {
            return Err(invalid("rule_paths", "At most 64 rule files are accepted."));
        }
        for (index, item) in items.iter().enumerate() {
            let path = item.text().map_err(|_| invalid("rule_paths", "Each rule path must be a string."))?;
            let field = format!("rule_paths[{index}]");
            sources.push(read_file_stable(path, &field, "rule file", max_file_bytes, budget)?);
        }
    }
    if let Ok(Arr(items)) = args.get("rules") {
        if sources.len() + items.len() > MAX_RULE_FILES {
            return Err(invalid("rules", "At most 64 rule sources are accepted."));
        }
        for (index, item) in items.iter().enumerate() {
            let text = item.text().map_err(|_| invalid("rules", "Each inline rule must be a string."))?;
            let bytes = text.as_bytes().to_vec();
            if bytes.len() as u64 > max_file_bytes {
                return Err(file_too_large("(inline rule)", bytes.len() as u64, max_file_bytes));
            }
            let sha256 = plist::sha256(&bytes);
            sources.push(Loaded { path: format!("(inline rules {index})"), bytes, sha256 });
        }
    }
    if args.get("rule_paths").is_err() && args.get("rules").is_err() {
        return Ok(Vec::new());
    }
    Ok(sources)
}

fn optional_text<'a>(args: &'a Json, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        Err(_) => Ok(None),
        Ok(Str(text)) => Ok(Some(text)),
        Ok(_) => Err(invalid(key, &format!("{key} must be a string."))),
    }
}

fn read_file_stable(path: &str, field: &str, role: &str, max_file_bytes: u64, budget: &Budget) -> Result<Loaded, String> {
    if let Some(message) = path_refusal(path) {
        return Err(invalid(field, &message));
    }
    budget.check()?;
    let metadata = std::fs::metadata(path).map_err(|error| unreadable(field, path, role, &error.to_string()))?;
    if !metadata.is_file() {
        return Err(unreadable(field, path, role, "the path is not a file"));
    }
    if metadata.len() > max_file_bytes {
        return Err(file_too_large(path, metadata.len(), max_file_bytes));
    }
    let bytes = std::fs::read(path).map_err(|error| unreadable(field, path, role, &error.to_string()))?;
    budget.check()?;
    if bytes.len() as u64 > max_file_bytes {
        return Err(file_too_large(path, bytes.len() as u64, max_file_bytes));
    }
    let sha256 = plist::sha256(&bytes);
    let again = std::fs::read(path).map_err(|error| unreadable(field, path, role, &error.to_string()))?;
    if again != bytes {
        return Err(changed(path));
    }
    Ok(Loaded { path: path.to_string(), bytes, sha256 })
}

fn drive_or_unc(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/') {
        return true;
    }
    bytes.len() >= 3 && ((bytes[0] == b'\\' && bytes[1] == b'\\') || (bytes[0] == b'/' && bytes[1] == b'/'))
}

fn path_refusal(path: &str) -> Option<String> {
    if path.contains('\n') || path.contains('\r') {
        return Some("The path contains a line break, which yara's line-oriented output cannot represent.".into());
    }
    if path.contains('\0') {
        return Some("The path contains a null.".into());
    }
    if !cfg!(windows) {
        return if Path::new(path).is_absolute() { None } else { Some("The path must be absolute.".into()) };
    }
    if drive_or_unc(path) {
        None
    } else {
        Some("On Windows, paths must be drive-qualified (for example C:\\...) or UNC paths so they do not depend on the working drive.".into())
    }
}

fn invalid(field: &str, message: &str) -> String {
    error_object("invalid_request", "invalid_input", message, false, "Correct the named field and retry.", vec![
        ("field", s(field)),
        ("issues", Arr(vec![obj(vec![("path", Arr(vec![s(field)])), ("reason", s("invalid_value")), ("message", s(message))])])),
    ])
}

fn unreadable(field: &str, path: &str, role: &str, detail: &str) -> String {
    let message = format!("The {role} could not be read: {path}: {detail}");
    if field.starts_with("rule_paths") {
        let index = field.trim_start_matches("rule_paths[").trim_end_matches(']').parse::<i64>().unwrap_or(-1);
        return compile_failure(&[CompileError {
            kind: "unreadable_file",
            source: Some(path.to_string()),
            line: None,
            rule: None,
            message: format!("could not open file: {detail}"),
            index,
        }]);
    }
    error_object("invalid_request", "invalid_input", &message, false, "Select a file that exists and is readable, then retry.", vec![
        ("path", s(path)),
        ("field", s(field)),
    ])
}

fn file_too_large(path: &str, observed: u64, maximum: u64) -> String {
    let message = format!("The file exceeds max_file_bytes ({maximum} bytes).");
    error_object("resource_exhausted", "resource", &message, false, "Raise max_file_bytes or scan a smaller file, then retry.", vec![
        ("path", s(path)),
        ("observed_bytes", n_u64(observed)),
        ("max_file_bytes", n_u64(maximum)),
    ])
}

fn changed(path: &str) -> String {
    error_object("artifact_changed", "invalid_input", "The file changed while it was being read.", true, "Retry after the file is stable.", vec![("path", s(path))])
}

fn timeout_error(ms: u64) -> String {
    error_object("provider_timeout", "resource", &format!("The scan exceeded command_timeout_ms ({ms} ms)."), true, "Raise command_timeout_ms or narrow the rules, then retry.", vec![
        ("command_timeout_ms", n_u64(ms)),
    ])
}

fn error_object(code: &str, category: &str, message: &str, retryable: bool, remediation: &str, extra: Vec<(&str, Json)>) -> String {
    let mut details = vec![("operation", s("inspect_yara_matches"))];
    details.extend(extra);
    obj(vec![
        ("error", obj(vec![
            ("code", s(code)),
            ("category", s(category)),
            ("message", s(message)),
            ("retryable", Bool(retryable)),
            ("remediation", obj(vec![("action", s(remediation))])),
            ("details", obj(details)),
        ])),
    ]).string()
}

fn s(value: &str) -> Json { Str(value.to_string()) }
fn n_u64(value: u64) -> Json { Num(value.to_string()) }
fn n_i(value: i128) -> Json {
    if (-SAFE_INT..=SAFE_INT).contains(&value) { Num(value.to_string()) } else { Str(value.to_string()) }
}
fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

struct Directive {
    line: u32,
    column: u32,
    path: Option<String>,
}

fn scan_includes(bytes: &[u8]) -> (Vec<Directive>, usize) {
    let mut state = IncludeState::Initial;
    let mut line = 1u32;
    let mut column = 0u32;
    let mut word = [0u8; 8];
    let mut word_len = 0usize;
    let mut word_line = 0u32;
    let mut word_column = 0u32;
    let mut pending: Option<(u32, u32)> = None;
    let mut path_bytes: Vec<u8> = Vec::new();
    let mut path_overflow = false;
    let mut listed = Vec::new();
    let mut total = 0usize;
    let record = |total: &mut usize, listed: &mut Vec<Directive>, pending: &mut Option<(u32, u32)>, path_bytes: &mut Vec<u8>, path_overflow: &mut bool, path: Option<String>| {
        *total += 1;
        if let Some((line, column)) = pending.take() {
            if listed.len() < MAX_RETAINED_DIRECTIVES {
                listed.push(Directive { line, column, path });
            }
        }
        path_bytes.clear();
        *path_overflow = false;
    };
    let include_word = |word: &[u8], word_len: usize| word_len == 7 && &word[..7] == b"include";
    for &byte in bytes {
        column += 1;
        match state {
            IncludeState::Initial => state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column),
            IncludeState::Identifier => {
                if is_ident(byte) {
                    if word_len < 8 { word[word_len] = byte; }
                    word_len += 1;
                } else if (byte == b' ' || byte == b'\t') && include_word(&word, word_len) {
                    pending = Some((word_line, word_column));
                    state = IncludeState::IncludeSpace;
                } else {
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::Prefixed => {
                if !is_ident(byte) {
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::ZeroRadix => {
                if byte == b'x' || byte == b'o' {
                    state = if byte == b'x' { IncludeState::HexDigits } else { IncludeState::OctDigits };
                    word_len = 0;
                    word[0] = byte;
                    word_line = line;
                    word_column = column;
                } else {
                    state = IncludeState::Digits;
                    // Reprocess this byte as a digit continuation.
                    if byte.is_ascii_digit() {
                        // stay in digits
                    } else if byte == b'M' || byte == b'K' {
                        state = IncludeState::Unit;
                        word[0] = byte;
                        word_line = line;
                        word_column = column;
                    } else if byte == b'.' {
                        state = IncludeState::FractionStart;
                    } else {
                        state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                    }
                }
            }
            IncludeState::HexDigits | IncludeState::OctDigits => {
                let ok = if matches!(state, IncludeState::HexDigits) { byte.is_ascii_hexdigit() } else { (b'0'..=b'7').contains(&byte) };
                if ok {
                    word_len += 1;
                } else if word_len == 0 {
                    word_len = 1;
                    word_line = line;
                    word_column = column.saturating_sub(1);
                    state = IncludeState::Identifier;
                    if is_ident(byte) {
                        if word_len < 8 { word[word_len] = byte; }
                        word_len += 1;
                    }
                } else {
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::Digits => {
                if byte.is_ascii_digit() {
                } else if byte == b'M' || byte == b'K' {
                    state = IncludeState::Unit;
                    word[0] = byte;
                    word_line = line;
                    word_column = column;
                } else if byte == b'.' {
                    state = IncludeState::FractionStart;
                } else {
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::Unit => {
                if byte == b'B' {
                    state = IncludeState::Initial;
                } else {
                    word_len = 1;
                    word_line = line;
                    word_column = column.saturating_sub(1);
                    state = IncludeState::Identifier;
                    if is_ident(byte) {
                        if word_len < 8 { word[word_len] = byte; }
                        word_len += 1;
                    }
                }
            }
            IncludeState::FractionStart => {
                state = if byte.is_ascii_digit() { IncludeState::Fraction } else { initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column) };
            }
            IncludeState::Fraction => {
                if !byte.is_ascii_digit() {
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::Slash => {
                state = if byte == b'/' { IncludeState::LineComment } else if byte == b'*' { IncludeState::Block } else { IncludeState::Regex };
                if matches!(state, IncludeState::Regex) {
                    if byte == b'\\' { state = IncludeState::RegexEscape; }
                    else if byte == b'/' { state = IncludeState::RegexI; }
                    else if byte == b'\n' { state = IncludeState::Initial; }
                }
            }
            IncludeState::LineComment => if byte == b'\n' { state = IncludeState::Initial; }
            IncludeState::Block => if byte == b'*' { state = IncludeState::BlockStar; }
            IncludeState::BlockStar => {
                state = if byte == b'/' { IncludeState::Initial } else if byte == b'*' { IncludeState::BlockStar } else { IncludeState::Block };
            }
            IncludeState::String => {
                state = if byte == b'\\' { IncludeState::StringEscape } else if byte == b'"' || byte == b'\n' { IncludeState::Initial } else { IncludeState::String };
            }
            IncludeState::StringEscape => state = IncludeState::String,
            IncludeState::Regex => {
                state = if byte == b'\\' { IncludeState::RegexEscape } else if byte == b'/' { IncludeState::RegexI } else if byte == b'\n' { IncludeState::Initial } else { IncludeState::Regex };
            }
            IncludeState::RegexEscape => state = if byte == b'\n' { IncludeState::Initial } else { IncludeState::Regex },
            IncludeState::RegexI => {
                if byte == b'i' { state = IncludeState::RegexS; }
                else if byte == b's' { state = IncludeState::Initial; }
                else { state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column); }
            }
            IncludeState::RegexS => {
                if byte == b's' { state = IncludeState::Initial; }
                else { state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column); }
            }
            IncludeState::IncludeSpace => {
                if byte == b' ' || byte == b'\t' {
                } else if byte == b'"' {
                    state = IncludeState::IncludePath;
                    path_bytes.clear();
                    path_overflow = false;
                } else {
                    pending = None;
                    state = initial_state(byte, &mut word, &mut word_len, &mut word_line, &mut word_column, line, column);
                }
            }
            IncludeState::IncludePath => {
                if byte == b'"' {
                    let path = if path_overflow { None } else { String::from_utf8(path_bytes.clone()).ok() };
                    record(&mut total, &mut listed, &mut pending, &mut path_bytes, &mut path_overflow, path);
                    state = IncludeState::Initial;
                } else if path_bytes.len() < MAX_RETAINED_PATH_BYTES {
                    path_bytes.push(byte);
                } else {
                    path_overflow = true;
                }
            }
        }
        if byte == b'\n' {
            line += 1;
            column = 0;
        }
    }
    if matches!(state, IncludeState::IncludePath) {
        record(&mut total, &mut listed, &mut pending, &mut path_bytes, &mut path_overflow, None);
    }
    (listed, total)
}

fn initial_state(byte: u8, word: &mut [u8; 8], word_len: &mut usize, word_line: &mut u32, word_column: &mut u32, line: u32, column: u32) -> IncludeState {
    if is_letter(byte) || byte == b'_' {
        word[0] = byte;
        *word_len = 1;
        *word_line = line;
        *word_column = column;
        IncludeState::Identifier
    } else if matches!(byte, b'$' | b'#' | b'@' | b'!') {
        IncludeState::Prefixed
    } else if byte == b'0' {
        IncludeState::ZeroRadix
    } else if byte.is_ascii_digit() {
        IncludeState::Digits
    } else if byte == b'/' {
        IncludeState::Slash
    } else if byte == b'"' {
        IncludeState::String
    } else {
        IncludeState::Initial
    }
}

#[derive(Clone, Copy)]
enum IncludeState { Initial, Identifier, Prefixed, Digits, ZeroRadix, HexDigits, OctDigits, Unit, FractionStart, Fraction, Slash, LineComment, Block, BlockStar, String, StringEscape, Regex, RegexEscape, RegexI, RegexS, IncludeSpace, IncludePath }

fn is_letter(byte: u8) -> bool { byte.is_ascii_alphabetic() }
fn is_ident(byte: u8) -> bool { byte.is_ascii_alphanumeric() || byte == b'_' }

fn include_refusal(sources: &[Loaded]) -> Option<String> {
    let mut found = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let (listed, total) = scan_includes(&source.bytes);
        if total > 0 {
            found.push((index, source.path.clone(), listed, total));
        }
    }
    if found.is_empty() {
        return None;
    }
    let mut issues = Vec::new();
    let mut diagnostics = Vec::new();
    for (index, path, listed, total) in &found {
        for directive in listed {
            let shown = match &directive.path {
                Some(text) => format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")),
                None => "directive".into(),
            };
            let message = format!("{path}({}:{}): include {shown}; included files are not hashed into this Evidence.", directive.line, directive.column);
            issues.push(obj(vec![
                ("path", Arr(vec![s("rule_paths"), Num(index.to_string())])),
                ("reason", s("invalid_value")),
                ("message", s(&message)),
            ]));
        }
        let unlisted = total.saturating_sub(listed.len());
        if unlisted > 0 {
            issues.push(obj(vec![
                ("path", Arr(vec![s("rule_paths"), Num(index.to_string())])),
                ("reason", s("invalid_value")),
                ("message", s(&format!("{path}: {unlisted} more include directives are not listed."))),
            ]));
        }
        diagnostics.push(obj(vec![
            ("rule_path_index", Num(index.to_string())),
            ("total", Num(total.to_string())),
            ("listed", Arr(listed.iter().map(|directive| obj(vec![
                ("line", Num(directive.line.to_string())),
                ("column", Num(directive.column.to_string())),
                ("path", directive.path.as_deref().map(s).unwrap_or(Null)),
            ])).collect())),
        ]));
    }
    let joined = issues.iter().filter_map(|issue| issue.get("message").ok().and_then(|value| value.text().ok())).collect::<Vec<_>>().join("; ");
    let message = format!("The selected rules contain include directives, which this tool refuses: {joined}");
    Some(error_object(
        "invalid_request",
        "invalid_input",
        &message,
        false,
        "Remove each include directive and pass the included file as another rule_paths entry, or inline its rules into the selected file, so every rule that is compiled is hashed. Then retry.",
        vec![
            ("issues", Arr(issues)),
            ("diagnostics", obj(vec![("include_directives", Arr(diagnostics))])),
        ],
    ))
}

include!("yara_matches_scan.inc.rs");
