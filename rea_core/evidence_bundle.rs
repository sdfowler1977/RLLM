//! Evidence bundles are portable, canonical JSON records. This lane keeps
//! bundle authentication and selection local to the service process.
#![allow(dead_code)]

use crate::{obj, parse, s, Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "evidence_bundle/reconstruction.rs"]
mod reconstruction;
pub(crate) use reconstruction::reconstruction_lane;
#[path = "evidence_bundle/graph_parsing.rs"]
mod graph_parsing;
#[path = "evidence_bundle/exposure.rs"]
mod exposure;

pub const TOOLS: &[&str] = &[
    "export_evidence_bundle",
    "get_evidence_bundle",
    "import_evidence_bundle",
    "build_reconstruction_obligation_ledger",
    "evaluate_reconstruction_coverage",
    "correlate_static_and_runtime",
    "audit_release_exposure",
];

#[derive(Clone, Default)]
struct Bundle {
    records: Vec<Json>,
    unknowns: Vec<Json>,
}

struct LedgerInput<'a> {
    evidence_bundle: &'a Json,
    reviewed_obligations: &'a [Json],
    manifest: &'a Json,
}

struct CoverageInput<'a> {
    coverage: &'a Json,
    boundary_id: &'a str,
}

struct CorrelationInput<'a> {
    static_comparisons: &'a [Json],
    runtime_comparisons: &'a [Json],
    mappings: &'a [Json],
}

struct ExposureInput<'a> {
    path: &'a str,
    max_file_bytes: u64,
}

struct EvidenceOutputShape {
    evidence_id: String,
    evidence_format: u64,
    subject: Json,
    provider: Json,
    analysis_profile: Json,
    predicate_type: String,
    operation: String,
    parameters: Json,
    raw_result: Json,
    normalized_result: Json,
    confidence: String,
    authority: String,
    environment: Json,
    limitations: Vec<String>,
    relationship_coverage: Json,
    locations: Vec<Json>,
    evidence_links: Vec<String>,
}

struct CoverageOutputShape {
    boundary_id: String,
    status: String,
    summary: Json,
    reasons: Vec<Json>,
    recommended_probes: Vec<Json>,
    evidence_ids: Vec<String>,
}

struct CorrelationOutputShape {
    status: String,
    summary: Json,
    correlations: Json,
    evidence_links: Vec<String>,
    limitations: Vec<String>,
}

struct ObligationLedgerOutputShape {
    schema: String,
    ledger_id: String,
    closure_digest: String,
    status: String,
    coverage: Json,
    summary: Json,
    reports: Json,
    ownership_graph: Vec<Json>,
    dependency_graph: Vec<Json>,
    obligations: Vec<Json>,
    evidence_links: Vec<String>,
    limitations: Vec<String>,
}

struct ReleaseReportOutputShape {
    target: Json,
    checks: Vec<Json>,
    summary: Json,
    coverage: Json,
    limitations: Vec<String>,
}

fn retained() -> &'static Mutex<Bundle> {
    static VALUE: OnceLock<Mutex<Bundle>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(Bundle::default()))
}

/// Atomically clear the portable records and residual unknown revisions kept
/// by this lane. Session reset and unknowns reset can share this operation so
/// counts describe the same locked snapshot that was cleared.
pub(crate) fn clear_retained_bundle_records_and_unknown_revisions() -> (usize, usize) {
    let mut bundle = retained().lock().unwrap_or_else(|poison| poison.into_inner());
    let records = bundle.records.len();
    let unknown_revisions = bundle.unknowns.len();
    bundle.records.clear();
    bundle.unknowns.clear();
    drop(bundle);
    let session_counts = crate::session_db::with_current_session(|db| {
        db.lock().unwrap_or_else(|poison| poison.into_inner()).clear_evidence_bundle()
    }).unwrap_or_default();
    (records.saturating_add(session_counts.0), unknown_revisions.saturating_add(session_counts.1))
}


pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "export_evidence_bundle" => {
            if let Some(issues) = path_request_issues(args, true) {
                return Err(admission::analysis_input("export_evidence_bundle", issues, None));
            }
            export_bundle(args)
        }
        "get_evidence_bundle" => get_bundle(args),
        "import_evidence_bundle" => {
            if let Some(issues) = path_request_issues(args, false) {
                return Err(admission::analysis_input("import_evidence_bundle", issues, None));
            }
            import_bundle(args)
        }
        "build_reconstruction_obligation_ledger" => {
            if let Some(issues) = ledger_request_issues(args) {
                return Err(admission::analysis_input(
                    "build_reconstruction_obligation_ledger",
                    issues,
                    None,
                ));
            }
            let normalized = normalized_args(args, tool);
            if let Some(error) = missing_review_evidence(&normalized) {
                return Err(error);
            }
            reconstruction::build_ledger(&normalized)
        }
        "evaluate_reconstruction_coverage" => {
            if let Some(issues) = coverage_request_issues(args) {
                return Err(admission::analysis_input(
                    "evaluate_reconstruction_coverage",
                    issues,
                    None,
                ));
            }
            reconstruction::evaluate_coverage(&normalized_args(args, tool))
        }
        "correlate_static_and_runtime" => {
            if let Some(issues) = correlate_request_issues(args) {
                return Err(admission::analysis_input(
                    "correlate_static_and_runtime",
                    issues,
                    None,
                ));
            }
            reconstruction::correlate(&normalized_args(args, tool))
        }
        "audit_release_exposure" => exposure::audit_release_exposure(args),
        _ => Err(format!("{tool} is not implemented in this build")),
    }
}

const STABLE_ANY: &str = r"Invalid string: must match pattern /^[A-Za-z][A-Za-z0-9._:\x2f\x2d]*$/u";
const STABLE_200: &str = r"Invalid string: must match pattern /^[A-Za-z][A-Za-z0-9._:\x2f\x2d]{0,199}$/u";
const DIGEST_RE: &str = r"Invalid string: must match pattern /^[a-f0-9]{64}$/u";
const EV_RE: &str = "Expected a ev_ prefixed lowercase sha256 digest";
const JAG_RE: &str = r"Invalid string: must match pattern /^jag_node_[a-f0-9]{64}$/u";
const JSRG_RE: &str = r"Invalid string: must match pattern /^jsrg_node_[a-f0-9]{64}$/u";
const OFFSET_RE: &str = "Use an ISO-8601 date-time with an explicit UTC offset";
const NUL_RE: &str = "Local filesystem paths cannot contain NUL";
const ABS_RE: &str = "must be an absolute local filesystem path";
const UTF8_MESSAGE: &str = "JSON input is not valid UTF-8";
const JSON_SYNTAX: &str = "JSON input is not valid JSON. Check syntax in the selected file.";
const BOM_MESSAGE: &str = "JSON input begins with a UTF-8 byte-order mark (EF BB BF), which strict JSON input does not accept. Save the file as UTF-8 without a byte-order mark.";
const MAX_SAFE: f64 = 9007199254740991.0;

const LAYERS: &[&str] = &[
    "cli", "protocol", "electron", "persistence", "process", "runtime", "packaging", "native-abi", "application", "other",
];
const ORIGINAL: &[&str] = &["static", "runtime", "process", "external"];
const PROOF: &[&str] = &[
    "unit", "integration", "protocol", "renderer", "packaged-process", "native-abi", "live-observation", "external",
];
const CASES: &[&str] = &["positive", "negative", "malformed", "cancellation", "teardown"];
const DISPOSITION: &[&str] = &["active", "blocked", "out-of-scope"];
const NONDET: &[&str] = &["total-order", "partial-order", "finite-traces"];
const VERIFIER_STATUS: &[&str] = &["pass", "fail", "unknown", "unsupported", "skipped"];
const COVERAGE_AUTHORITY: &[&str] = &["observed", "derived", "inferred", "historical", "external"];
const CLAIM_AUTHORITY: &[&str] = &["shipped-artifact", "controlled-replay", "live-observation", "external"];
const PATH_STATE: &[&str] = &["present", "missing", "unknown"];
const PACKAGE_STATE: &[&str] = &["distributed", "missing", "unknown"];
const ROUTE: &[&str] = &["none", "detected", "unknown"];
const OWNER_DISPOSITION: &[&str] = &["implemented", "external", "non-goal"];
const EXTERNAL_DISPOSITION: &[&str] = &["external", "non-goal"];
const RESULT_STATUS: &[&str] = &["pass", "fail", "unknown", "unsupported", "truncated", "skipped"];
const CONTRADICTION_STATUS: &[&str] = &["active", "resolved"];
const PROOF_KIND: &[&str] = &["build", "clean-install", "package-contents", "runtime-routing", "authority-independence"];
const FUNCTION_DIM: &[&str] = &[
    "identity", "pseudocode", "assembly", "comments", "calls", "references", "strings_names", "cfg", "similarity",
];
const RUNTIME_DIM: &[&str] = &["terminal", "interaction", "exit", "filesystem", "process"];
const ALIGNMENT: &[&str] = &["left_to_left", "left_to_right"];
const PATTERN: &[&str] = &["cochanged", "static_only", "runtime_only", "both_unchanged"];
const SELECTOR_KIND: &[&str] = &["artifact", "function"];

fn finish(issues: Vec<Json>) -> Option<Vec<Json>> {
    if issues.is_empty() { None } else { Some(issues) }
}

fn push_issue(
    issues: &mut Vec<Json>,
    path: Vec<Json>,
    reason: &str,
    message: Option<&str>,
    expected: Option<Json>,
    minimum: Option<String>,
    maximum: Option<String>,
) {
    let mut fields = vec![("path", Arr(path)), ("reason", s(reason))];
    if let Some(message) = message {
        fields.push(("message", s(message)));
    }
    if let Some(expected) = expected {
        fields.push(("expected", expected));
    }
    if let Some(minimum) = minimum {
        fields.push(("minimum", Num(minimum)));
    }
    if let Some(maximum) = maximum {
        fields.push(("maximum", Num(maximum)));
    }
    issues.push(obj(fields));
}

fn enum_json(options: &[&str]) -> Json {
    Arr(options.iter().copied().map(s).collect())
}

fn key_path(path: &[Json], key: &str) -> Vec<Json> {
    let mut next = path.to_vec();
    next.push(s(key));
    next
}

fn idx_path(path: &[Json], index: usize) -> Vec<Json> {
    let mut next = path.to_vec();
    next.push(Num(index.to_string()));
    next
}

fn ensure_object(issues: &mut Vec<Json>, path: &[Json], value: &Json) -> bool {
    if matches!(value, Obj(_)) {
        return true;
    }
    push_issue(issues, path.to_vec(), "invalid_type", None, Some(s("object")), None, None);
    false
}

fn reject_unknown(issues: &mut Vec<Json>, path: &[Json], value: &Json, allowed: &[&str]) {
    for key in insertion_keys(value) {
        if !allowed.iter().any(|name| *name == key) {
            push_issue(issues, key_path(path, &key), "unknown_argument", None, None, None, None);
        }
    }
}

fn required_unknown(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    if !has(parent, key) {
        push_issue(issues, key_path(path, key), "missing_argument", None, Some(s("nonoptional")), None, None);
    }
}

fn string_field<'a>(issues: &mut Vec<Json>, path: &[Json], parent: &'a Json, key: &str) -> Option<&'a str> {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("string")), None, None);
        return None;
    }
    match get(parent, key).text() {
        Ok(text) => Some(text),
        Err(_) => {
            push_issue(issues, field, "invalid_type", None, Some(s("string")), None, None);
            None
        }
    }
}

fn regex_field(issues: &mut Vec<Json>, path: &[Json], _parent: &Json, key: &str, ok: bool, message: &str) {
    if ok {
        return;
    }
    push_issue(issues, key_path(path, key), "invalid_format", Some(message), Some(s("regex")), None, None);
}

fn stable_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, limited: bool) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    let message = if limited { STABLE_200 } else { STABLE_ANY };
    let tail = if limited { Some(199) } else { None };
    regex_field(issues, path, parent, key, stable_text(text, tail), message);
}

fn digest_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    regex_field(issues, path, parent, key, is_digest(text), DIGEST_RE);
}

fn ev_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    regex_field(issues, path, parent, key, is_prefixed_digest(text, "ev"), EV_RE);
}

fn trimmed_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    if js_trim(text).is_empty() {
        push_issue(issues, key_path(path, key), "out_of_range", None, None, Some("1".into()), None);
    }
}

fn min_string_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    if text.is_empty() {
        push_issue(issues, key_path(path, key), "out_of_range", None, None, Some("1".into()), None);
    }
}

fn enum_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, options: &[&str]) {
    let ok = has(parent, key) && get(parent, key).text().ok().is_some_and(|text| options.contains(&text));
    if !ok {
        push_issue(issues, key_path(path, key), "invalid_value", None, Some(enum_json(options)), None, None);
    }
}

fn is_bool(value: &Json) -> bool {
    matches!(value, Bool(_))
}

fn bool_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("boolean")), None, None);
    } else if !is_bool(get(parent, key)) {
        push_issue(issues, field, "invalid_type", None, Some(s("boolean")), None, None);
    }
}

fn false_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    if get(parent, key) != &Bool(false) {
        push_issue(issues, key_path(path, key), "invalid_value", None, Some(Arr(vec![Bool(false)])), None, None);
    }
}

fn int_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, minimum: Option<i64>, maximum: Option<i64>) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("number")), None, None);
        return;
    }
    let Num(raw) = get(parent, key) else {
        push_issue(issues, field, "invalid_type", None, Some(s("number")), None, None);
        return;
    };
    let Some(value) = raw.parse::<f64>().ok() else {
        push_issue(issues, field, "invalid_type", None, Some(s("number")), None, None);
        return;
    };
    if !value.is_finite() || value.fract() != 0.0 {
        push_issue(issues, field, "invalid_type", None, Some(s("int")), None, None);
        return;
    }
    if value > MAX_SAFE {
        push_issue(issues, field, "out_of_range", None, None, None, Some("9007199254740991".into()));
        return;
    }
    if value < -MAX_SAFE {
        push_issue(issues, field, "out_of_range", None, None, Some("-9007199254740991".into()), None);
        return;
    }
    let number = value as i64;
    if let Some(minimum) = minimum {
        if number < minimum {
            push_issue(issues, field.clone(), "out_of_range", None, None, Some(minimum.to_string()), None);
        }
    }
    if let Some(maximum) = maximum {
        if number > maximum {
            push_issue(issues, field, "out_of_range", None, None, None, Some(maximum.to_string()));
        }
    }
}

fn nullable_pattern(
    issues: &mut Vec<Json>,
    path: &[Json],
    parent: &Json,
    key: &str,
    ok: impl Fn(&str) -> bool,
    message: &str,
) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("string")), None, None);
        return;
    }
    match get(parent, key) {
        Null => {}
        Str(text) if ok(text) => {}
        Str(_) => push_issue(issues, field, "invalid_format", Some(message), Some(s("regex")), None, None),
        _ => push_issue(issues, field, "invalid_type", None, Some(s("string")), None, None),
    }
}

fn nullable_text(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("string")), None, None);
        return;
    }
    match get(parent, key) {
        Null => {}
        Str(text) if !js_trim(text).is_empty() => {}
        Str(_) => push_issue(issues, field, "out_of_range", None, None, Some("1".into()), None),
        _ => push_issue(issues, field, "invalid_type", None, Some(s("string")), None, None),
    }
}

fn object_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, validate: fn(&mut Vec<Json>, &[Json], &Json)) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("object")), None, None);
        return;
    }
    let value = get(parent, key);
    if !ensure_object(issues, &field, value) {
        return;
    }
    validate(issues, &field, value);
}

fn nullable_object(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, validate: fn(&mut Vec<Json>, &[Json], &Json)) {
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("object")), None, None);
        return;
    }
    let value = get(parent, key);
    if value == &Null {
        return;
    }
    if !ensure_object(issues, &field, value) {
        return;
    }
    validate(issues, &field, value);
}

fn with_array<F>(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str, minimum: Option<usize>, mut each: F)
where
    F: FnMut(&mut Vec<Json>, &[Json], &Json),
{
    let field = key_path(path, key);
    if !has(parent, key) {
        push_issue(issues, field, "missing_argument", None, Some(s("array")), None, None);
        return;
    }
    let Arr(items) = get(parent, key) else {
        push_issue(issues, field, "invalid_type", None, Some(s("array")), None, None);
        return;
    };
    for (index, item) in items.iter().enumerate() {
        let item_path = idx_path(&field, index);
        each(issues, &item_path, item);
    }
    if let Some(minimum) = minimum {
        if items.len() < minimum {
            push_issue(issues, field, "out_of_range", None, None, Some(minimum.to_string()), None);
        }
    }
}

fn stable_text(text: &str, max_tail: Option<usize>) -> bool {
    let mut bytes = text.bytes();
    let Some(first) = bytes.next() else { return false };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    let mut tail = 0usize;
    for byte in bytes {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')) {
            return false;
        }
        tail += 1;
        if max_tail.is_some_and(|max| tail > max) {
            return false;
        }
    }
    true
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(|character: char| {
        matches!(
            character,
            '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | ' ' | '\u{00A0}' | '\u{FEFF}'
                | '\u{1680}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
        ) || ('\u{2000}'..='\u{200A}').contains(&character)
    })
}

fn two_digit(text: &str, minimum: u8, maximum: u8) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return false;
    }
    let value = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    value >= minimum && value <= maximum
}

fn leap_year_token(year: &[u8; 4]) -> bool {
    let digit = |byte: u8| byte.is_ascii_digit();
    let even = |byte: u8| matches!(byte, b'2' | b'4' | b'6' | b'8');
    let odd = |byte: u8| matches!(byte, b'1' | b'3' | b'5' | b'7' | b'9');
    let zfe = |byte: u8| matches!(byte, b'0' | b'4' | b'8');
    let two_six = |byte: u8| matches!(byte, b'2' | b'6');
    (digit(year[0]) && digit(year[1]) && even(year[2]) && zfe(year[3]))
        || (digit(year[0]) && digit(year[1]) && odd(year[2]) && two_six(year[3]))
        || (digit(year[0]) && digit(year[1]) && year[2] == b'0' && matches!(year[3], b'4' | b'8'))
        || (matches!(year[0], b'0' | b'2' | b'4' | b'6' | b'8') && zfe(year[1]) && year[2] == b'0' && year[3] == b'0')
        || (odd(year[0]) && two_six(year[1]) && year[2] == b'0' && year[3] == b'0')
}

fn calendar_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' || !bytes[..4].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let month = &text[5..7];
    let day = &text[8..10];
    if month == "02" && day == "29" {
        let year = [bytes[0], bytes[1], bytes[2], bytes[3]];
        return leap_year_token(&year);
    }
    match month {
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => two_digit(day, 1, 31),
        "04" | "06" | "09" | "11" => two_digit(day, 1, 30),
        "02" => two_digit(day, 1, 28),
        _ => false,
    }
}

fn clock_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.len() < 5 || !two_digit(&text[..2], 0, 23) || bytes[2] != b':' || !two_digit(&text[3..5], 0, 59) {
        return None;
    }
    let mut index = 5;
    if bytes.get(index) == Some(&b':') {
        if bytes.len() < index + 3 || !two_digit(&text[index + 1..index + 3], 0, 59) {
            return None;
        }
        index += 3;
        if bytes.get(index) == Some(&b'.') {
            let start = index + 1;
            let mut end = start;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            if end == start {
                return None;
            }
            index = end;
        }
    }
    Some(index)
}

fn offset_datetime(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 16 || !calendar_date(&text[..10]) || bytes[10] != b'T' {
        return false;
    }
    let rest = &text[11..];
    let Some(clock) = clock_len(rest) else { return false };
    let zone = &rest[clock..];
    if zone == "Z" {
        return true;
    }
    let zone_bytes = zone.as_bytes();
    zone_bytes.len() == 6
        && matches!(zone_bytes[0], b'+' | b'-')
        && two_digit(&zone[..3][1..], 0, 23)
        && zone_bytes[3] == b':'
        && two_digit(&zone[4..6], 0, 59)
}

fn offset_field(issues: &mut Vec<Json>, path: &[Json], parent: &Json, key: &str) {
    let Some(text) = string_field(issues, path, parent, key) else { return };
    regex_field(issues, path, parent, key, offset_datetime(text), OFFSET_RE);
}

fn json_string_at(text: &str, start: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    let mut out = String::new();
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Some((out, index + 1)),
            b'\\' => {
                index += 1;
                let escape = *bytes.get(index)?;
                index += 1;
                match escape {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(bytes.get(index..index + 4)?).ok()?;
                        let mut code = u32::from_str_radix(hex, 16).ok()?;
                        index += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if bytes.get(index..index + 2) != Some(br"\u") {
                                return None;
                            }
                            index += 2;
                            let low_hex = std::str::from_utf8(bytes.get(index..index + 4)?).ok()?;
                            let low = u32::from_str_radix(low_hex, 16).ok()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            index += 4;
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        }
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            _ => {
                let character = text[index..].chars().next()?;
                out.push(character);
                index += character.len_utf8();
            }
        }
    }
    None
}

fn skip_json_value(text: &str, mut index: usize) -> usize {
    let bytes = text.as_bytes();
    if index >= bytes.len() {
        return index;
    }
    match bytes[index] {
        b'"' => json_string_at(text, index).map(|(_, next)| next).unwrap_or(text.len()),
        b'{' | b'[' => {
            let open = bytes[index];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'"' => index = json_string_at(text, index).map(|(_, next)| next).unwrap_or(text.len()),
                    byte if byte == open => {
                        depth += 1;
                        index += 1;
                    }
                    byte if byte == close => {
                        depth -= 1;
                        index += 1;
                        if depth == 0 {
                            return index;
                        }
                    }
                    _ => index += 1,
                }
            }
            index
        }
        _ => {
            while index < bytes.len() && !matches!(bytes[index], b',' | b'}' | b']') {
                index += 1;
            }
            index
        }
    }
}

fn insertion_keys(value: &Json) -> Vec<String> {
    let text = value.string();
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Vec::new();
    }
    let mut index = 1usize;
    let mut keys = Vec::new();
    if bytes.get(index) == Some(&b'}') {
        return keys;
    }
    while index < bytes.len() {
        if bytes[index] != b'"' {
            break;
        }
        let Some((key, next)) = json_string_at(&text, index) else { break };
        keys.push(key);
        index = next;
        if bytes.get(index) != Some(&b':') {
            break;
        }
        index += 1;
        index = skip_json_value(&text, index);
        if bytes.get(index) == Some(&b',') {
            index += 1;
            continue;
        }
        break;
    }
    keys
}

fn absolute_path_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes.first().copied() {
        Some(b'/' | b'\\') => true,
        Some(letter) if letter.is_ascii_alphabetic() => {
            bytes.get(1) == Some(&b':') && matches!(bytes.get(2), Some(b'/' | b'\\'))
        }
        _ => false,
    }
}

fn absolute_path_field(issues: &mut Vec<Json>, parent: &Json, key: &str) {
    let Some(text) = string_field(issues, &[], parent, key) else { return };
    if text.contains('\0') {
        push_issue(issues, key_path(&[], key), "invalid_format", Some(NUL_RE), Some(s("regex")), None, None);
    }
    if text.is_empty() {
        push_issue(issues, key_path(&[], key), "out_of_range", None, None, Some("1".into()), None);
    }
    if !absolute_path_pattern(text) {
        push_issue(issues, key_path(&[], key), "invalid_format", Some(ABS_RE), Some(s("regex")), None, None);
    }
}

fn path_request_issues(args: &Json, export: bool) -> Option<Vec<Json>> {
    let mut issues = Vec::new();
    if !ensure_object(&mut issues, &[], args) {
        return Some(issues);
    }
    absolute_path_field(&mut issues, args, "path");
    if export && has(args, "overwrite") && !is_bool(get(args, "overwrite")) {
        push_issue(&mut issues, key_path(&[], "overwrite"), "invalid_type", None, Some(s("boolean")), None, None);
    }
    let allowed: &[&str] = if export { &["path", "overwrite"] } else { &["path"] };
    reject_unknown(&mut issues, &[], args, allowed);
    finish(issues)
}

fn ledger_request_issues(args: &Json) -> Option<Vec<Json>> {
    let mut issues = Vec::new();
    if !ensure_object(&mut issues, &[], args) {
        return Some(issues);
    }
    required_unknown(&mut issues, &[], args, "evidence_bundle");
    with_array(&mut issues, &[], args, "reviewed_obligations", None, reviewed_obligation);
    object_field(&mut issues, &[], args, "manifest", manifest_object);
    reject_unknown(&mut issues, &[], args, &["evidence_bundle", "reviewed_obligations", "manifest"]);
    finish(issues)
}

fn reviewed_obligation(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "obligation_id", false);
    int_field(issues, path, value, "obligation_version", Some(1), None);
    trimmed_field(issues, path, value, "title");
    enum_field(issues, path, value, "application_layer", LAYERS);
    trimmed_field(issues, path, value, "family");
    object_field(issues, path, value, "target", obligation_target);
    bool_field(issues, path, value, "required");
    with_array(issues, path, value, "required_case_kinds", Some(1), |issues, path, item| enum_value(issues, path, item, CASES));
    enum_field(issues, path, value, "required_original_authority", ORIGINAL);
    enum_field(issues, path, value, "required_fixture_authority", PROOF);
    enum_field(issues, path, value, "required_verifier_authority", PROOF);
    bool_field(issues, path, value, "requires_parser_type");
    with_array(issues, path, value, "dependency_obligation_ids", None, |issues, path, item| stable_value(issues, path, item, false));
    with_array(issues, path, value, "residual_unknown_ids", None, |issues, path, item| stable_value(issues, path, item, false));
    with_array(issues, path, value, "unavailable_authority", None, trimmed_value);
    with_array(issues, path, value, "required_next_evidence", None, trimmed_value);
    enum_field(issues, path, value, "disposition", DISPOSITION);
    with_array(issues, path, value, "review_evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &[
        "obligation_id", "obligation_version", "title", "application_layer", "family", "target", "required",
        "required_case_kinds", "required_original_authority", "required_fixture_authority", "required_verifier_authority",
        "requires_parser_type", "dependency_obligation_ids", "residual_unknown_ids", "unavailable_authority",
        "required_next_evidence", "disposition", "review_evidence_ids",
    ]);
}

fn obligation_target(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    nullable_pattern(issues, path, value, "artifact_sha256", is_digest, DIGEST_RE);
    nullable_pattern(issues, path, value, "application_node_id", |text| is_prefixed_digest(text, "jag_node"), JAG_RE);
    nullable_pattern(issues, path, value, "semantic_node_id", |text| is_prefixed_digest(text, "jsrg_node"), JSRG_RE);
    trimmed_field(issues, path, value, "location");
    reject_unknown(issues, path, value, &["artifact_sha256", "application_node_id", "semantic_node_id", "location"]);
}

fn manifest_object(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    with_array(issues, path, value, "bindings", None, manifest_binding);
    with_array(issues, path, value, "contradictions", None, contradiction_row);
    reject_unknown(issues, path, value, &["bindings", "contradictions"]);
}

fn manifest_binding(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "obligation_id", false);
    object_field(issues, path, value, "owner", owner_binding);
    nullable_object(issues, path, value, "parser_type", parser_binding);
    with_array(issues, path, value, "original_cases", None, observed_case);
    with_array(issues, path, value, "fixtures", None, fixture_binding);
    nullable_object(issues, path, value, "verifier", verifier_binding);
    reject_unknown(issues, path, value, &["obligation_id", "owner", "parser_type", "original_cases", "fixtures", "verifier"]);
}

fn owner_binding(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    trimmed_field(issues, path, value, "module_path");
    trimmed_field(issues, path, value, "symbol");
    digest_field(issues, path, value, "owner_sha256");
    reject_unknown(issues, path, value, &["module_path", "symbol", "owner_sha256"]);
}

fn parser_binding(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    trimmed_field(issues, path, value, "parser");
    trimmed_field(issues, path, value, "schema");
    trimmed_field(issues, path, value, "domain_type");
    reject_unknown(issues, path, value, &["parser", "schema", "domain_type"]);
}

fn observed_case(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    enum_field(issues, path, value, "kind", CASES);
    ev_field(issues, path, value, "evidence_id");
    trimmed_field(issues, path, value, "location");
    reject_unknown(issues, path, value, &["kind", "evidence_id", "location"]);
}

fn fixture_binding(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "fixture_id", false);
    enum_field(issues, path, value, "case_kind", CASES);
    enum_field(issues, path, value, "authority", PROOF);
    with_array(issues, path, value, "evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &["fixture_id", "case_kind", "authority", "evidence_ids"]);
}

fn verifier_binding(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    stable_field(issues, path, value, "verifier_id", false);
    stable_field(issues, path, value, "claim_id", false);
    trimmed_field(issues, path, value, "command");
    enum_field(issues, path, value, "authority", PROOF);
    enum_field(issues, path, value, "status", VERIFIER_STATUS);
    ev_field(issues, path, value, "result_evidence_id");
    with_array(issues, path, value, "enumerated_obligation_ids", Some(1), |issues, path, item| stable_value(issues, path, item, false));
    object_field(issues, path, value, "nondeterminism", nondeterminism);
    reject_unknown(issues, path, value, &[
        "verifier_id", "claim_id", "command", "authority", "status", "result_evidence_id", "enumerated_obligation_ids", "nondeterminism",
    ]);
}

fn nondeterminism(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    enum_field(issues, path, value, "mode", NONDET);
    trimmed_field(issues, path, value, "specification");
    reject_unknown(issues, path, value, &["mode", "specification"]);
}

fn contradiction_row(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "obligation_id", false);
    with_array(issues, path, value, "evidence_ids", Some(2), ev_value);
    reject_unknown(issues, path, value, &["obligation_id", "evidence_ids"]);
}

fn enum_value(issues: &mut Vec<Json>, path: &[Json], value: &Json, options: &[&str]) {
    if value.text().ok().is_none_or(|text| !options.contains(&text)) {
        push_issue(issues, path.to_vec(), "invalid_value", None, Some(enum_json(options)), None, None);
    }
}

fn stable_value(issues: &mut Vec<Json>, path: &[Json], value: &Json, limited: bool) {
    let message = if limited { STABLE_200 } else { STABLE_ANY };
    let tail = if limited { Some(199) } else { None };
    match value {
        Str(text) if stable_text(text, tail) => {}
        Str(_) => push_issue(issues, path.to_vec(), "invalid_format", Some(message), Some(s("regex")), None, None),
        _ => push_issue(issues, path.to_vec(), "invalid_type", None, Some(s("string")), None, None),
    }
}

fn trimmed_value(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    match value {
        Str(text) if !js_trim(text).is_empty() => {}
        Str(_) => push_issue(issues, path.to_vec(), "out_of_range", None, None, Some("1".into()), None),
        _ => push_issue(issues, path.to_vec(), "invalid_type", None, Some(s("string")), None, None),
    }
}

fn ev_value(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    match value {
        Str(text) if is_prefixed_digest(text, "ev") => {}
        Str(_) => push_issue(issues, path.to_vec(), "invalid_format", Some(EV_RE), Some(s("regex")), None, None),
        _ => push_issue(issues, path.to_vec(), "invalid_type", None, Some(s("string")), None, None),
    }
}

fn digest_value(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    match value {
        Str(text) if is_digest(text) => {}
        Str(_) => push_issue(issues, path.to_vec(), "invalid_format", Some(DIGEST_RE), Some(s("regex")), None, None),
        _ => push_issue(issues, path.to_vec(), "invalid_type", None, Some(s("string")), None, None),
    }
}

fn coverage_request_issues(args: &Json) -> Option<Vec<Json>> {
    let mut issues = Vec::new();
    if !ensure_object(&mut issues, &[], args) {
        return Some(issues);
    }
    required_unknown(&mut issues, &[], args, "coverage");
    stable_field(&mut issues, &[], args, "boundary_id", true);
    reject_unknown(&mut issues, &[], args, &["coverage", "boundary_id"]);
    if !issues.is_empty() {
        return Some(issues);
    }
    let mut inner = Vec::new();
    coverage_document(&mut inner, &[s("coverage")], get(args, "coverage"));
    finish(inner)
}

fn coverage_document(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    required_unknown(issues, path, value, "evidence_bundle");
    with_array(issues, path, value, "artifacts", None, coverage_artifact);
    with_array(issues, path, value, "surfaces", None, coverage_surface);
    with_array(issues, path, value, "owners", None, coverage_owner);
    with_array(issues, path, value, "claims", None, coverage_claim);
    with_array(issues, path, value, "verifier_contracts", None, verifier_contract);
    with_array(issues, path, value, "verifier_results", None, verifier_result);
    with_array(issues, path, value, "residual_unknown_ids", None, |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "contradictions", None, coverage_contradiction);
    with_array(issues, path, value, "package_proofs", None, package_proof);
    with_array(issues, path, value, "boundaries", None, coverage_boundary);
    reject_unknown(issues, path, value, &[
        "evidence_bundle", "artifacts", "surfaces", "owners", "claims", "verifier_contracts", "verifier_results",
        "residual_unknown_ids", "contradictions", "package_proofs", "boundaries",
    ]);
}

fn coverage_artifact(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "artifact_id", true);
    digest_field(issues, path, value, "artifact_sha256");
    trimmed_field(issues, path, value, "version");
    digest_field(issues, path, value, "environment_sha256");
    with_array(issues, path, value, "evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &["artifact_id", "artifact_sha256", "version", "environment_sha256", "evidence_ids"]);
}

fn coverage_surface(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "surface_id", true);
    trimmed_field(issues, path, value, "family");
    stable_field(issues, path, value, "artifact_id", true);
    nullable_text(issues, path, value, "occurrence_id");
    trimmed_field(issues, path, value, "location");
    enum_field(issues, path, value, "authority", COVERAGE_AUTHORITY);
    with_array(issues, path, value, "dependency_surface_ids", None, |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &[
        "surface_id", "family", "artifact_id", "occurrence_id", "location", "authority", "dependency_surface_ids", "evidence_ids",
    ]);
}

fn coverage_owner(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "surface_id", true);
    object_field(issues, path, value, "ownership", ownership_union);
    reject_unknown(issues, path, value, &["surface_id", "ownership"]);
}

fn ownership_union(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !has(value, "disposition") {
        push_issue(issues, key_path(path, "disposition"), "missing_argument", None, Some(enum_json(OWNER_DISPOSITION)), None, None);
        return;
    }
    match get(value, "disposition").text().ok() {
        Some("implemented") => {
            trimmed_field(issues, path, value, "owner_path");
            nullable_text(issues, path, value, "owner_export");
            digest_field(issues, path, value, "owner_sha256");
            enum_field(issues, path, value, "path_state", PATH_STATE);
            enum_field(issues, path, value, "package_state", PACKAGE_STATE);
            enum_field(issues, path, value, "authority_route", ROUTE);
            reject_unknown(issues, path, value, &[
                "disposition", "owner_path", "owner_export", "owner_sha256", "path_state", "package_state", "authority_route",
            ]);
        }
        Some("external" | "non-goal") => {
            trimmed_field(issues, path, value, "rationale");
            reject_unknown(issues, path, value, &["disposition", "rationale"]);
        }
        _ => push_issue(issues, key_path(path, "disposition"), "invalid_value", None, Some(enum_json(OWNER_DISPOSITION)), None, None),
    }
}

fn coverage_claim(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "claim_id", true);
    trimmed_field(issues, path, value, "title");
    trimmed_field(issues, path, value, "kind");
    with_array(issues, path, value, "surface_ids", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "required_dimensions", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    enum_field(issues, path, value, "required_authority", CLAIM_AUTHORITY);
    reject_unknown(issues, path, value, &["claim_id", "title", "kind", "surface_ids", "required_dimensions", "required_authority"]);
}

fn verifier_contract(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "verifier_id", true);
    with_array(issues, path, value, "claim_ids", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "dimensions", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    enum_field(issues, path, value, "authority", CLAIM_AUTHORITY);
    int_field(issues, path, value, "max_age_ms", Some(1), None);
    int_field(issues, path, value, "minimum_repeats", Some(1), None);
    digest_field(issues, path, value, "normalization_sha256");
    false_field(issues, path, value, "normalization_removes_dimensions");
    digest_field(issues, path, value, "contract_sha256");
    reject_unknown(issues, path, value, &[
        "verifier_id", "claim_ids", "dimensions", "authority", "max_age_ms", "minimum_repeats",
        "normalization_sha256", "normalization_removes_dimensions", "contract_sha256",
    ]);
}

fn verifier_result(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "verifier_id", true);
    digest_field(issues, path, value, "contract_sha256");
    offset_field(issues, path, value, "observed_at");
    enum_field(issues, path, value, "status", RESULT_STATUS);
    with_array(issues, path, value, "covered_claim_ids", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "covered_dimensions", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "artifact_sha256s", Some(1), digest_value);
    with_array(issues, path, value, "owner_sha256s", None, digest_value);
    digest_field(issues, path, value, "normalization_sha256");
    int_field(issues, path, value, "repeats", Some(1), None);
    with_array(issues, path, value, "evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &[
        "verifier_id", "contract_sha256", "observed_at", "status", "covered_claim_ids", "covered_dimensions",
        "artifact_sha256s", "owner_sha256s", "normalization_sha256", "repeats", "evidence_ids",
    ]);
}

fn coverage_contradiction(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "contradiction_id", true);
    enum_field(issues, path, value, "status", CONTRADICTION_STATUS);
    with_array(issues, path, value, "surface_ids", None, |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "claim_ids", None, |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "evidence_ids", Some(2), ev_value);
    reject_unknown(issues, path, value, &["contradiction_id", "status", "surface_ids", "claim_ids", "evidence_ids"]);
}

fn package_proof(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "proof_id", true);
    enum_field(issues, path, value, "kind", PROOF_KIND);
    enum_field(issues, path, value, "status", VERIFIER_STATUS);
    with_array(issues, path, value, "artifact_sha256s", Some(1), digest_value);
    with_array(issues, path, value, "evidence_ids", Some(1), ev_value);
    reject_unknown(issues, path, value, &["proof_id", "kind", "status", "artifact_sha256s", "evidence_ids"]);
}

fn coverage_boundary(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    stable_field(issues, path, value, "boundary_id", true);
    trimmed_field(issues, path, value, "title");
    with_array(issues, path, value, "required_surface_ids", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "required_claim_ids", Some(1), |issues, path, item| stable_value(issues, path, item, true));
    with_array(issues, path, value, "required_package_proof_kinds", Some(1), |issues, path, item| enum_value(issues, path, item, PROOF_KIND));
    with_array(issues, path, value, "allowed_dispositions", None, |issues, path, item| enum_value(issues, path, item, EXTERNAL_DISPOSITION));
    with_array(issues, path, value, "allowed_unknown_ids", None, |issues, path, item| stable_value(issues, path, item, true));
    reject_unknown(issues, path, value, &[
        "boundary_id", "title", "required_surface_ids", "required_claim_ids", "required_package_proof_kinds",
        "allowed_dispositions", "allowed_unknown_ids",
    ]);
}

fn correlate_request_issues(args: &Json) -> Option<Vec<Json>> {
    let mut issues = Vec::new();
    if !ensure_object(&mut issues, &[], args) {
        return Some(issues);
    }
    with_array(&mut issues, &[], args, "static_comparisons", Some(1), |_, _, _| {});
    with_array(&mut issues, &[], args, "runtime_comparisons", Some(1), |_, _, _| {});
    with_array(&mut issues, &[], args, "mappings", Some(1), correlation_mapping);
    reject_unknown(&mut issues, &[], args, &["static_comparisons", "runtime_comparisons", "mappings"]);
    finish(issues)
}

fn correlation_mapping(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !ensure_object(issues, path, value) {
        return;
    }
    object_field(issues, path, value, "static", static_side);
    object_field(issues, path, value, "runtime", runtime_side);
    enum_field(issues, path, value, "side_alignment", ALIGNMENT);
    object_field(issues, path, value, "hypothesis", hypothesis);
    reject_unknown(issues, path, value, &["static", "runtime", "side_alignment", "hypothesis"]);
}

fn static_side(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    ev_field(issues, path, value, "comparison_evidence_id");
    object_field(issues, path, value, "selector", static_selector);
    reject_unknown(issues, path, value, &["comparison_evidence_id", "selector"]);
}

fn runtime_side(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    ev_field(issues, path, value, "comparison_evidence_id");
    enum_field(issues, path, value, "dimension", RUNTIME_DIM);
    reject_unknown(issues, path, value, &["comparison_evidence_id", "dimension"]);
}

fn hypothesis(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    trimmed_field(issues, path, value, "statement");
    enum_field(issues, path, value, "expected_pattern", PATTERN);
    reject_unknown(issues, path, value, &["statement", "expected_pattern"]);
}

fn static_selector(issues: &mut Vec<Json>, path: &[Json], value: &Json) {
    if !has(value, "kind") {
        push_issue(issues, key_path(path, "kind"), "missing_argument", None, Some(enum_json(SELECTOR_KIND)), None, None);
        return;
    }
    match get(value, "kind").text().ok() {
        Some("artifact") => {
            min_string_field(issues, path, value, "logical_path");
            reject_unknown(issues, path, value, &["kind", "logical_path"]);
        }
        Some("function") => {
            enum_field(issues, path, value, "dimension", FUNCTION_DIM);
            reject_unknown(issues, path, value, &["kind", "dimension"]);
        }
        _ => push_issue(issues, key_path(path, "kind"), "invalid_value", None, Some(enum_json(SELECTOR_KIND)), None, None),
    }
}

fn canonical_safe_integer(raw: &str) -> Option<String> {
    let value = raw.parse::<f64>().ok()?;
    if !value.is_finite() || value.fract() != 0.0 || value.abs() > MAX_SAFE {
        return None;
    }
    Some(format!("{}", value as i64))
}

fn rewrite_nums(value: &mut Json) {
    match value {
        Num(raw) => {
            if let Some(next) = canonical_safe_integer(raw) {
                *raw = next;
            }
        }
        Arr(items) => {
            for item in items.iter_mut() {
                rewrite_nums(item);
            }
        }
        Obj(fields) => {
            let keys: Vec<String> = fields.keys().cloned().collect();
            for key in keys {
                let Some(mut child) = fields.get(&key).cloned() else { continue };
                rewrite_nums(&mut child);
                fields.insert(key, child);
            }
        }
        _ => {}
    }
}

fn trim_string_field(value: &mut Json, key: &str) {
    if let Obj(fields) = value {
        if let Some(Str(text)) = fields.get_mut(key) {
            *text = js_trim(text).to_owned();
        }
    }
}

fn trim_string_array(value: &mut Json, key: &str) {
    if let Obj(fields) = value {
        if let Some(Arr(items)) = fields.get_mut(key) {
            for item in items {
                if let Str(text) = item {
                    *text = js_trim(text).to_owned();
                }
            }
        }
    }
}

fn with_object_mut(value: &mut Json, key: &str, visit: impl FnOnce(&mut Json)) {
    if let Obj(fields) = value {
        if let Some(child) = fields.get_mut(key) {
            visit(child);
        }
    }
}

fn with_object_array_mut(value: &mut Json, key: &str, mut visit: impl FnMut(&mut Json)) {
    if let Obj(fields) = value {
        if let Some(Arr(items)) = fields.get_mut(key) {
            for item in items {
                visit(item);
            }
        }
    }
}

fn trim_reviewed_obligation(value: &mut Json) {
    trim_string_field(value, "title");
    trim_string_field(value, "family");
    trim_string_array(value, "unavailable_authority");
    trim_string_array(value, "required_next_evidence");
    with_object_mut(value, "target", |target| trim_string_field(target, "location"));
}

fn trim_manifest_binding(value: &mut Json) {
    with_object_mut(value, "owner", |owner| {
        trim_string_field(owner, "module_path");
        trim_string_field(owner, "symbol");
    });
    with_object_mut(value, "parser_type", |parser| {
        trim_string_field(parser, "parser");
        trim_string_field(parser, "schema");
        trim_string_field(parser, "domain_type");
    });
    with_object_array_mut(value, "original_cases", |case| trim_string_field(case, "location"));
    with_object_mut(value, "verifier", |verifier| {
        trim_string_field(verifier, "command");
        with_object_mut(verifier, "nondeterminism", |mode| trim_string_field(mode, "specification"));
    });
}

fn trim_manifest(value: &mut Json) {
    with_object_array_mut(value, "bindings", trim_manifest_binding);
}

fn trim_coverage(value: &mut Json) {
    with_object_array_mut(value, "artifacts", |artifact| trim_string_field(artifact, "version"));
    with_object_array_mut(value, "surfaces", |surface| {
        trim_string_field(surface, "family");
        trim_string_field(surface, "occurrence_id");
        trim_string_field(surface, "location");
    });
    with_object_array_mut(value, "owners", |owner| {
        with_object_mut(owner, "ownership", |ownership| {
            trim_string_field(ownership, "owner_path");
            trim_string_field(ownership, "owner_export");
            trim_string_field(ownership, "rationale");
        });
    });
    with_object_array_mut(value, "claims", |claim| {
        trim_string_field(claim, "title");
        trim_string_field(claim, "kind");
    });
    with_object_array_mut(value, "boundaries", |boundary| trim_string_field(boundary, "title"));
}

fn rewrite_trimmed_args(value: &mut Json, tool: &str) {
    match tool {
        "build_reconstruction_obligation_ledger" => {
            with_object_array_mut(value, "reviewed_obligations", trim_reviewed_obligation);
            with_object_mut(value, "manifest", trim_manifest);
        }
        "evaluate_reconstruction_coverage" => with_object_mut(value, "coverage", trim_coverage),
        "correlate_static_and_runtime" => {
            with_object_array_mut(value, "mappings", |mapping| {
                with_object_mut(mapping, "hypothesis", |hypothesis| trim_string_field(hypothesis, "statement"));
            });
        }
        _ => {}
    }
}

fn normalized_args(args: &Json, tool: &str) -> Json {
    let mut cloned = match parse(&args.string()) {
        Ok(value) => value,
        Err(_) => return args.clone(),
    };
    rewrite_nums(&mut cloned);
    rewrite_trimmed_args(&mut cloned, tool);
    cloned
}

fn missing_review_evidence(args: &Json) -> Option<String> {
    let bundle = authenticate_bundle(get(args, "evidence_bundle")).ok()?;
    let mut ids = BTreeSet::new();
    for record in &bundle.records {
        if let Some(id) = text(record, "evidence_id") {
            ids.insert(id.to_owned());
        }
    }
    let obligations = array(args, "reviewed_obligations").unwrap_or(&[]);
    for (index, obligation) in obligations.iter().enumerate() {
        let refs = array(obligation, "review_evidence_ids").unwrap_or(&[]);
        for (reference_index, id) in refs.iter().enumerate() {
            let Some(id) = id.text().ok() else { continue };
            if ids.contains(id) {
                continue;
            }
            let message = format!("Reviewed obligation Evidence is missing: {id}");
            let issue_path = vec![
                s("reviewed_obligations"),
                Num(index.to_string()),
                s("review_evidence_ids"),
                Num(reference_index.to_string()),
            ];
            return Some(admission::invalid_input(
                "build_reconstruction_obligation_ledger",
                &message,
                vec![admission::issue(issue_path, "invalid_value", Some(&message), None, None)],
                None,
            ));
        }
    }
    None
}

fn reported_path(path: &str) -> String {
    match std::path::absolute(Path::new(path)) {
        Ok(value) => {
            let text = value.to_string_lossy().into_owned();
            text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
        }
        Err(_) => path.to_owned(),
    }
}

fn io_reason(error: &std::io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(206) => "path-limit",
        Some(112) | Some(39) | Some(28) | Some(122) | Some(27) => "storage-limit",
        _ if error.kind() == std::io::ErrorKind::NotFound => "missing",
        _ => "io",
    }
}

fn file_message(operation: &str, reason: &str) -> &'static str {
    match reason {
        "missing" if operation == "read" => "Evidence file does not exist at the selected path. Check the path and try again.",
        "missing" => "Evidence output directory does not exist. Choose an existing directory and try again.",
        "not-file" => "Evidence path does not point to a regular file. Choose a file and try again.",
        "exists" => "Evidence file already exists. Choose another path or allow overwrite.",
        "invalid-json" => "Evidence file is not valid JSON. Repair or recreate the file and try again.",
        "symlink-traversal" => "The selected path cannot be resolved because its symbolic-link chain loops or exceeds the host traversal limit. Repair the chain or select another path.",
        "path-limit" => "Filesystem path-length constraints prevented reading or atomic publication at the selected path. Choose a shorter local path.",
        "storage-limit" => "A host filesystem resource limit prevented Evidence publication. Check the file-size allowance, filesystem space and quota before retrying.",
        _ => "Evidence file could not be accessed. Check file permissions and try again.",
    }
}

fn file_refusal(operation: &str, reason: &str, path: &str, user_message: Option<&str>, content: Option<Vec<Json>>) -> String {
    let (code, category) = match reason {
        "invalid-json" => ("evidence_integrity_mismatch", "execution_failure"),
        "io" => ("execution_failure", "execution_failure"),
        "path-limit" | "storage-limit" => ("resource_constraint", "resource_constraint"),
        _ => ("invalid_request", "invalid_input"),
    };
    let message = user_message.unwrap_or_else(|| file_message(operation, reason));
    let mut details = vec![
        ("operation", s(operation)),
        ("reason", s(reason)),
        ("path", s(path)),
    ];
    if reason == "path-limit" {
        details.push(("boundary", s("filesystem-path")));
    }
    if let Some(content) = content {
        details.push(("content_issues", Arr(content)));
    }
    admission::envelope(code, category, message, false, message, None, Some(obj(details)))
}

fn classify_io(operation: &str, path: &str, error: &std::io::Error) -> String {
    file_refusal(operation, io_reason(error), path, None, None)
}

fn json_content(message: &str) -> Json {
    admission::issue(Vec::new(), "invalid_format", Some(message), Some(s("JSON")), None)
}

fn json_refusal(path: &str, content_message: &str, user_message: Option<&str>) -> String {
    file_refusal("read", "invalid-json", path, user_message, Some(vec![json_content(content_message)]))
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    get(value, key).text().ok()
}

fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    get(value, key).array().ok().map(Vec::as_slice)
}

fn u64_value(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => {
            let number = raw.parse::<f64>().ok()?;
            if !number.is_finite() || number < 0.0 || number.fract() != 0.0 || number > MAX_SAFE {
                return None;
            }
            Some(number as u64)
        }
        _ => None,
    }
}

fn copy_num(value: usize) -> Json {
    Num(value.to_string())
}

fn wrapped_result(value: Json) -> Json {
    obj(vec![("result", value)])
}

fn empty_bundle() -> Json {
    make_bundle(Vec::new(), Vec::new())
}

fn bundle_value(bundle: &Bundle) -> Json {
    make_bundle(bundle.records.clone(), bundle.unknowns.clone())
}

fn current_bundle() -> Result<Bundle> {
    // Unknown registry reads call back into this bundle to merge imported entries.
    // Keep the evidence read acyclic; imported Unknown revisions remain portable here.
    let mut bundle = retained().lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    if let Some(session) = crate::session_db::with_current_session(|db| {
        db.lock().unwrap_or_else(|poison| poison.into_inner()).export_evidence_bundle()
    }) {
        let incoming = Bundle {
            records: array(&session, "records").unwrap_or(&[]).to_vec(),
            unknowns: array(&session, "unknowns").unwrap_or(&[]).to_vec(),
        };
        merge_bundle(&mut bundle, incoming);
    }
    Ok(bundle)
}

/// Retained Evidence records for the MCP Resources capability (resources/list).
pub(crate) fn retained_resource_records() -> Vec<Json> {
    current_bundle().map(|bundle| bundle.records).unwrap_or_default()
}

/// One retained Evidence record by its evidence_id, for resources/read.
pub(crate) fn retained_record(id: &str) -> Option<Json> {
    current_bundle().ok()?.records.into_iter().find(|record| text(record, "evidence_id") == Some(id))
}

fn export_bundle(args: &Json) -> Result<Json> {
    let path = text(args, "path").ok_or("Missing path")?;
    if path.is_empty() || path.contains('\0') {
        return Err("Invalid path".into());
    }
    let overwrite = matches!(get(args, "overwrite"), Bool(true));
    let bundle = current_bundle()?;
    let value = bundle_value(&bundle);
    let bytes = canonical_json(&value).into_bytes();
    let (written_path, written_bytes) = write_atomic(Path::new(path), &bytes, overwrite)?;
    Ok(wrapped_result(obj(vec![
        ("path", Str(written_path)),
        ("bytes", Num(written_bytes.to_string())),
        ("records", copy_num(bundle.records.len())),
        ("unknowns", copy_num(bundle.unknowns.len())),
    ])))
}

fn single_record_id<'a>(value: &'a Json) -> Option<&'a str> {
    validate_record(value).ok()?;
    let id = text(value, "evidence_id")?;
    (evidence_id(value) == id).then_some(id)
}

fn bundle_import_validation_refusal(path: &str, value: &Json, cause: &str) -> String {
    if let Some(id) = single_record_id(value) {
        let message = format!("Expected an Evidence bundle with records and manifest arrays, but this JSON is one Evidence record ({id}). Export a session bundle with the MCP export_evidence_bundle tool and supply that file.");
        return admission::envelope(
            "invalid_request",
            "invalid_input",
            &message,
            false,
            &message,
            None,
            Some(obj(vec![
                ("operation", s("read")),
                ("reason", s("wrong-kind")),
                ("path", s(path)),
                ("detected_kind", s("evidence-record")),
            ])),
        );
    }
    let message = if cause.contains("Recreate or re-export the bundle, then try again.") {
        cause.to_owned()
    } else if cause.starts_with("Evidence bundle validation failed:") {
        format!("{cause}. Recreate or re-export the bundle, then try again.")
    } else {
        format!("Evidence bundle validation failed: {cause}. Recreate or re-export the bundle, then try again.")
    };
    admission::envelope(
        "evidence_integrity_mismatch",
        "integrity_mismatch",
        &message,
        false,
        &message,
        None,
        Some(obj(vec![("reason", s("Evidence bundle validation failed"))])),
    )
}

fn import_bundle(args: &Json) -> Result<Json> {
    let path = text(args, "path").ok_or("Missing path")?;
    let reported = reported_path(path);
    match fs::symlink_metadata(&reported) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(file_refusal("read", "not-file", &reported, None, None));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(file_refusal("read", "missing", &reported, None, None));
        }
        Err(error) => return Err(classify_io("read", &reported, &error)),
    }
    let bytes = match fs::read(&reported) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(file_refusal("read", "missing", &reported, None, None));
        }
        Err(error) => return Err(classify_io("read", &reported, &error)),
    };
    let source = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return Err(json_refusal(&reported, UTF8_MESSAGE, Some(UTF8_MESSAGE))),
    };
    if source.starts_with('\u{FEFF}') {
        return Err(json_refusal(&reported, BOM_MESSAGE, Some(BOM_MESSAGE)));
    }
    let value = match parse(&source) {
        Ok(value) => value,
        Err(_) => return Err(json_refusal(&reported, JSON_SYNTAX, None)),
    };
    let input = match authenticate_bundle(&value) {
        Ok(input) => input,
        Err(error) => return Err(bundle_import_validation_refusal(&reported, &value, &error)),
    };
    let imported = input.records.len();
    let unknowns_added = input.unknowns.len();
    let merge = crate::session_db::with_current_session(|db| {
        db.lock().unwrap_or_else(|poison| poison.into_inner())
            .merge_evidence_bundle(input.records.clone(), input.unknowns.clone())
    });
    let total = if let Some(merge) = merge {
        merge?;
        current_bundle()?.records.len()
    } else {
        let mut store = retained().lock().unwrap_or_else(|poison| poison.into_inner());
        merge_bundle(&mut store, input);
        store.records.len()
    };
    Ok(wrapped_result(obj(vec![
        ("imported", copy_num(imported)),
        ("unknowns_added", copy_num(unknowns_added)),
        ("total", copy_num(total)),
    ])))
}

/// Authenticate and retain Evidence produced by a workflow in its bound session.
/// The process-wide store remains a fallback for calls outside public MCP dispatch.
pub(crate) fn retain_session_evidence(records: Vec<Json>, unknowns: Vec<Json>) -> Result<(usize, usize)> {
    let authenticated = authenticate_bundle(&make_bundle(records, unknowns))?;
    let merge = crate::session_db::with_current_session(|db| {
        db.lock().unwrap_or_else(|poison| poison.into_inner())
            .merge_evidence_bundle(authenticated.records.clone(), authenticated.unknowns.clone())
    });
    if let Some(merge) = merge {
        merge
    } else {
        let counts = (authenticated.records.len(), authenticated.unknowns.len());
        let mut store = retained().lock().unwrap_or_else(|poison| poison.into_inner());
        merge_bundle(&mut store, authenticated);
        Ok(counts)
    }
}

/// Create one format-2 Evidence record from already normalized producer facts.
pub(crate) fn create_evidence_record(
    subject: Json,
    provider: Json,
    predicate_type: &str,
    operation: &str,
    parameters: Json,
    raw_result: Json,
    normalized_result: Json,
    confidence: &str,
    authority: &str,
    environment: Json,
    limitations: Vec<String>,
) -> Result<Json> {
    create_evidence_record_with_links(
        subject, provider, predicate_type, operation, parameters, raw_result,
        normalized_result, confidence, authority, environment, limitations, Vec::new(),
    )
}

pub(crate) fn create_evidence_record_with_links(
    subject: Json,
    provider: Json,
    predicate_type: &str,
    operation: &str,
    parameters: Json,
    raw_result: Json,
    normalized_result: Json,
    confidence: &str,
    authority: &str,
    environment: Json,
    limitations: Vec<String>,
    evidence_links: Vec<String>,
) -> Result<Json> {
    // Every retained Evidence record is assembled through its declared output
    // shape, so each record the session retains carries the shape the bundle
    // advertises for it. The digest is computed over sorted semantic fields,
    // so the shape-driven assembly is byte-identical to a literal record.
    // Sealing is the canonical publication step: the identifier is derived
    // from the record, published first, and the remaining fields follow in
    // canonical (sorted-key) order, so every producer and verifier reads the
    // published record and its identifier in one order.
    let mut shape = EvidenceOutputShape {
        evidence_id: String::new(),
        evidence_format: 2,
        subject,
        provider,
        analysis_profile: Null,
        predicate_type: predicate_type.to_owned(),
        operation: operation.to_owned(),
        parameters,
        raw_result,
        normalized_result,
        confidence: confidence.to_owned(),
        authority: authority.to_owned(),
        environment,
        limitations,
        relationship_coverage: Null,
        locations: Vec::new(),
        evidence_links,
    };
    let mut record = obj(vec![
        ("evidence_format", Num(shape.evidence_format.to_string())),
        ("subject", shape.subject),
        ("provider", shape.provider),
        ("analysis_profile", shape.analysis_profile),
        ("predicate_type", s(&shape.predicate_type)),
        ("operation", s(&shape.operation)),
        ("parameters", shape.parameters),
        ("raw_result", shape.raw_result),
        ("normalized_result", shape.normalized_result),
        ("confidence", s(&shape.confidence)),
        ("authority", s(&shape.authority)),
        ("environment", shape.environment),
        ("limitations", Arr(shape.limitations.iter().map(|item| s(item)).collect())),
        ("relationship_coverage", shape.relationship_coverage),
        ("locations", Arr(shape.locations)),
        ("evidence_links", Arr(shape.evidence_links.iter().map(|id| s(id)).collect())),
    ]);
    let id = evidence_id(&record);
    shape.evidence_id = id;
    if let Obj(fields) = &mut record { fields.insert("evidence_id".into(), s(&shape.evidence_id)); }
    let record = seal_evidence_record(record);
    validate_record(&record)?;
    Ok(record)
}

/// Build authenticated mutation Evidence and revision-one Unknown records for
/// process-capture residuals using the same IDs and digests as the registry.
pub(crate) fn process_residual_unknown_records(evidence: &Json) -> Result<(Vec<Json>, Vec<Json>)> {
    let capture = get(evidence, "normalized_result");
    let Some(residuals) = array(capture, "residual_unknowns") else { return Ok((Vec::new(), Vec::new())); };
    let evidence_id = text(evidence, "evidence_id").ok_or("Process capture Evidence has no ID")?;
    let subject = get(evidence, "subject").clone();
    let environment = get(evidence, "environment").clone();
    let registry_provider = obj(vec![
        ("id", s("rea-unknown-registry")),
        ("name", s("REA residual unknown registry")),
        ("version", s("1")),
    ]);
    let existing_unknown_ids = current_bundle()?.unknowns.iter()
        .filter_map(|unknown| text(unknown, "unknown_id").map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let mut mutation_records = Vec::new();
    let mut unknown_records = BTreeMap::<String, Json>::new();
    for residual in residuals {
        let scope = text(residual, "scope").ok_or("Process capture residual scope is invalid")?;
        let reason = text(residual, "reason").ok_or("Process capture residual reason is invalid")?;
        let question = format!("Was {scope} behavior fully observed during capture?");
        let domain = format!("process-{scope}");
        let immutable = obj(vec![
            ("domain", s(&domain)),
            ("question", s(&normalize_question(&question))),
            ("scope_digest", Null),
        ]);
        let unknown_id = format!("unk_{}", digest_json(&immutable)?);
        if existing_unknown_ids.contains(&unknown_id) || unknown_records.contains_key(&unknown_id) {
            let _ = reason;
            continue;
        }
        let required_environment = if environment == Null { Null } else { environment.clone() };
        let probe = obj(vec![
            ("operation", s("capture_process_scenario")),
            ("rationale", s("Repeat with a scenario that observes the missing behavior.")),
        ]);
        let input = obj(vec![
            ("question", s(&question)),
            ("severity", s("medium")),
            ("domain", s(&domain)),
            ("supporting_evidence_ids", Arr(vec![s(evidence_id)])),
            ("contradicting_evidence_ids", Arr(Vec::new())),
            ("required_authority", s("controlled-replay")),
            ("required_confidence", s("observed")),
            ("required_environment", required_environment.clone()),
            ("recommended_probes", Arr(vec![probe])),
            ("relationships", Arr(Vec::new())),
        ]);
        let mutation = create_evidence_record_with_links(
            subject.clone(), registry_provider.clone(),
            "rea.residual-unknown-mutation", "record_unknown", input.clone(), Null,
            obj(vec![
                ("action", s("record")),
                ("question", s(&question)),
                ("required_authority", s("controlled-replay")),
                ("required_confidence", s("observed")),
            ]),
            "derived", "analyst-inference", Null,
            vec!["Registry mutation evidence records analyst intent, not proof of the answer.".into()],
            vec![evidence_id.to_owned()],
        )?;
        let mutation_id = text(&mutation, "evidence_id").unwrap_or("").to_owned();

        let mut unknown = obj(vec![
            ("unknown_id", s(&unknown_id)),
            ("revision", Num("1".into())),
            ("previous_revision_digest", Null),
            ("scope_digest", Null),
            ("question", s(&question)),
            ("status", s("open")),
            ("severity", s("medium")),
            ("domain", s(&domain)),
            ("supporting_evidence_ids", Arr(vec![s(evidence_id)])),
            ("contradicting_evidence_ids", Arr(Vec::new())),
            ("required_authority", s("controlled-replay")),
            ("required_confidence", s("observed")),
            ("required_environment", required_environment),
            ("recommended_probes", get(&input, "recommended_probes").clone()),
            ("relationships", Arr(Vec::new())),
            ("resolution", Null),
            ("mutation_evidence_ids", Arr(vec![s(&mutation_id)])),
        ]);
        let digest = digest_json(&unknown)?;
        if let Obj(fields) = &mut unknown { fields.insert("revision_digest".into(), s(&digest)); }
        unknown_records.insert(unknown_id, unknown);
        mutation_records.push(mutation);
        let _ = reason;
    }
    Ok((mutation_records, unknown_records.into_values().collect()))
}

fn merge_bundle(existing: &mut Bundle, incoming: Bundle) {
    let mut by_id: BTreeMap<String, Json> = existing.records.drain(..).filter_map(|record| {
        let id = text(&record, "evidence_id")?.to_owned();
        Some((id, record))
    }).collect();
    for record in incoming.records {
        if let Some(id) = text(&record, "evidence_id").map(str::to_owned) {
            by_id.entry(id).or_insert(record);
        }
    }
    existing.records = by_id.into_values().collect();
    let mut revisions: BTreeMap<(String, u64), Json> = existing.unknowns.drain(..).filter_map(|unknown| {
        let id = text(&unknown, "unknown_id")?.to_owned();
        let revision = u64_value(get(&unknown, "revision"))?;
        Some(((id, revision), unknown))
    }).collect();
    for unknown in incoming.unknowns {
        if let (Some(id), Some(revision)) = (text(&unknown, "unknown_id").map(str::to_owned), u64_value(get(&unknown, "revision"))) {
            revisions.entry((id, revision)).or_insert(unknown);
        }
    }
    existing.unknowns = revisions.into_values().collect();
}

fn get_bundle(args: &Json) -> Result<Json> {
    let detail = text(args, "detail").unwrap_or("complete");
    let filters = get(args, "filters");
    let has_filters = has(args, "filters");
    if detail == "complete" && has_filters {
        return Err("Record filters require detail: summary, records or links; complete returns the canonical bundle.".into());
    }
    for (field, accepted) in [
        ("offset", &["records", "links"][..]),
        ("limit", &["records", "links"][..]),
        ("traversal", &["links"][..]),
        ("link_status", &["links"][..]),
    ] {
        if has(args, field) && !accepted.contains(&detail) {
            let expected = accepted.iter().map(|item| format!("detail: {item}")).collect::<Vec<_>>().join(" or ");
            return Err(format!("{field} requires {expected}."));
        }
    }
    let bundle = current_bundle()?;
    let value = match detail {
        // A session that retains nothing answers with the canonical empty
        // bundle; the named constructor is the single producer of that value.
        "complete" => return Ok(wrapped_result(if bundle.records.is_empty() && bundle.unknowns.is_empty() {
            empty_bundle()
        } else {
            bundle_value(&bundle)
        })),
        "summary" => summarize(&bundle, filters),
        "records" => select_records(&bundle, filters, args),
        "links" => inspect_links(&bundle, filters, args),
        other => return Err(format!("Unsupported detail: {other}")),
    };
    Ok(value)
}

fn selected_filters(filters: &Json) -> Json {
    match filters {
        Obj(fields) => Obj(fields.iter().filter_map(|(key, value)| match value {
            Str(_) => Some((key.clone(), value.clone())),
            _ => None,
        }).collect()),
        _ => Obj(crate::JsonObject::new()),
    }
}

fn matches_filters(record: &Json, filters: &Json) -> bool {
    for key in ["evidence_id", "operation"] {
        if let Some(wanted) = text(filters, key) {
            if text(record, key) != Some(wanted) { return false; }
        }
    }
    if let Some(wanted) = text(filters, "target_sha256") {
        if text(get(get(record, "subject"), "identity"), "sha256") != Some(wanted) { return false; }
    }
    if let Some(wanted) = text(filters, "analysis_profile_digest") {
        if text(get(record, "analysis_profile"), "digest") != Some(wanted) { return false; }
    }
    if let Some(wanted) = text(filters, "procedure_address") {
        let dossier = native_dossier(record);
        if get(&dossier, "available") != &Bool(true) || text(&dossier, "procedure_address") != Some(wanted) { return false; }
    }
    true
}

fn matching_records<'a>(bundle: &'a Bundle, filters: &Json) -> Vec<&'a Json> {
    bundle.records.iter().filter(|record| matches_filters(record, filters)).collect()
}

fn unique_links(records: &[&Json]) -> Vec<String> {
    let mut links = BTreeSet::new();
    for record in records {
        if let Some(items) = array(record, "evidence_links") {
            for item in items {
                if let Ok(id) = item.text() { links.insert(id.to_owned()); }
            }
        }
    }
    links.into_iter().collect()
}

fn native_dossier(record: &Json) -> Json {
    if text(record, "operation") != Some("analyze_function") {
        return obj(vec![("available", Bool(false)), ("reason", s("different-operation"))]);
    }
    let result = get(record, "normalized_result");
    let procedure = get(result, "procedure");
    let Some(address) = text(procedure, "address") else {
        return obj(vec![("available", Bool(false)), ("reason", s("not-recorded-or-incompatible"))]);
    };
    let name = match get(procedure, "name") {
        Null => Null,
        Str(name) => s(name),
        _ => return obj(vec![("available", Bool(false)), ("reason", s("not-recorded-or-incompatible"))]),
    };
    let flow_value = get(result, "native_value_flow");
    let flow = match flow_value {
        Null => obj(vec![("status", s("not-recorded"))]),
        Obj(value) if matches!(value.get("available"), Some(Bool(true))) && matches!(value.get("truncated"), Some(Bool(_))) && ["omitted_operations_lower_bound", "known_omitted_inputs", "known_omitted_edges"].iter().all(|key| value.get(*key).is_some_and(|item| u64_value(item).is_some())) => obj(vec![
            ("status", s("observed")),
            ("truncated", value.get("truncated").cloned().unwrap_or(Null)),
            ("omitted_operations_lower_bound", value.get("omitted_operations_lower_bound").cloned().unwrap_or(Null)),
            ("known_omitted_inputs", value.get("known_omitted_inputs").cloned().unwrap_or(Null)),
            ("known_omitted_edges", value.get("known_omitted_edges").cloned().unwrap_or(Null)),
        ]),
        Obj(value) if matches!(value.get("available"), Some(Bool(false))) && value.get("reason").and_then(|item| item.text().ok()).is_some_and(|reason| !reason.is_empty()) => obj(vec![
            ("status", s("unavailable")),
            ("reason", value.get("reason").cloned().unwrap_or_else(|| s("Unavailable"))),
        ]),
        _ => obj(vec![
            ("status", s("unknown")),
            ("reason", s("Value-flow metadata has an incompatible representation.")),
        ]),
    };
    obj(vec![
        ("available", Bool(true)),
        ("procedure_address", s(address)),
        ("procedure_name", name),
        ("value_flow", flow),
    ])
}

fn summarize(bundle: &Bundle, filters: &Json) -> Json {
    let matching = matching_records(bundle, filters);
    let retained_ids: BTreeSet<&str> = bundle.records.iter().filter_map(|record| text(record, "evidence_id")).collect();
    let mut direct = 0usize;
    let mut missing = 0usize;
    let mut rows = Vec::new();
    for record in &matching {
        let links = unique_links(&[*record]);
        direct += links.len();
        missing += links.iter().filter(|id| !retained_ids.contains(id.as_str())).count();
        let native = native_dossier(record);
        rows.push(obj(vec![
            ("evidence_id", get(record, "evidence_id").clone()),
            ("subject", get(record, "subject").clone()),
            ("provider", get(record, "provider").clone()),
            ("operation", get(record, "operation").clone()),
            ("confidence", get(record, "confidence").clone()),
            ("authority", get(record, "authority").clone()),
            ("analysis_profile_digest", get(get(record, "analysis_profile"), "digest").clone()),
            ("retention", s("complete-record")),
            ("limitation_count", copy_num(array(record, "limitations").map_or(0, |items| items.len()))),
            ("native_dossier", native),
        ]));
    }
    wrapped_result(obj(vec![
        ("kind", s("evidence-bundle-summary")),
        ("filters", selected_filters(filters)),
        ("total_retained_records", copy_num(bundle.records.len())),
        ("matching_records", copy_num(matching.len())),
        ("unknown_revisions", copy_num(bundle.unknowns.len())),
        ("direct_links", copy_num(direct)),
        ("missing_direct_links", copy_num(missing)),
        ("records", Arr(rows)),
    ]))
}

fn select_records(bundle: &Bundle, filters: &Json, args: &Json) -> Json {
    let matching = matching_records(bundle, filters);
    let offset = u64_value(get(args, "offset")).unwrap_or(0) as usize;
    let limit = u64_value(get(args, "limit")).unwrap_or(8) as usize;
    let end = offset.saturating_add(limit).min(matching.len());
    let records = if offset < matching.len() { &matching[offset..end] } else { &[] };
    let retained_ids: BTreeSet<&str> = bundle.records.iter().filter_map(|record| text(record, "evidence_id")).collect();
    let missing = unique_links(records).into_iter().filter(|id| !retained_ids.contains(id.as_str())).map(|id| s(&id)).collect();
    let next = (end < matching.len()).then_some(copy_num(end)).unwrap_or(Null);
    wrapped_result(obj(vec![
        ("kind", s("evidence-record-selection")),
        ("filters", selected_filters(filters)),
        ("total_retained_records", copy_num(bundle.records.len())),
        ("matching_records", copy_num(matching.len())),
        ("offset", copy_num(offset)),
        ("limit", copy_num(limit)),
        ("next_offset", next),
        ("records", Arr(records.iter().map(|record| (*record).clone()).collect())),
        ("missing_evidence_links", Arr(missing)),
        ("limitations", Arr(vec![
            s("Selected records are retained historical observations; they do not establish current live provider or database state."),
            s("A record selection is not an Evidence bundle: it omits manifests and residual unknowns and cannot be imported. Use export_evidence_bundle for a portable bundle."),
        ])),
    ]))
}

fn inspect_links(bundle: &Bundle, filters: &Json, args: &Json) -> Json {
    let traversal = text(args, "traversal").unwrap_or("direct");
    let status = text(args, "link_status").unwrap_or("missing");
    let offset = u64_value(get(args, "offset")).unwrap_or(0) as usize;
    let limit = u64_value(get(args, "limit")).unwrap_or(64) as usize;
    let matching = matching_records(bundle, filters);
    let retained: BTreeMap<&str, &Json> = bundle.records.iter().filter_map(|record| Some((text(record, "evidence_id")?, record))).collect();
    let mut examined = BTreeSet::new();
    let mut pending: Vec<&Json> = matching.clone();
    while let Some(record) = pending.pop() {
        let Some(id) = text(record, "evidence_id") else { continue };
        if !examined.insert(id.to_owned()) { continue; }
        if traversal == "retained-closure" {
            for link in array(record, "evidence_links").unwrap_or(&[]) {
                if let Ok(id) = link.text() {
                    if let Some(linked) = retained.get(id) {
                        if !examined.contains(id) { pending.push(*linked); }
                    }
                }
            }
        }
    }
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut retained_count = 0usize;
    let mut missing_count = 0usize;
    let mut matching_links = 0usize;
    for record in &bundle.records {
        let Some(id) = text(record, "evidence_id") else { continue };
        if !examined.contains(id) { continue; }
        let links = unique_links(&[record]);
        for link in links {
            let retained_link = retained.contains_key(link.as_str());
            total += 1;
            if retained_link { retained_count += 1; } else { missing_count += 1; }
            let row_status = if retained_link { "retained" } else { "missing" };
            if status != "all" && status != row_status { continue; }
            if matching_links >= offset && rows.len() < limit {
                rows.push(obj(vec![
                    ("evidence_id", s(id)),
                    ("linked_evidence_id", s(&link)),
                    ("status", s(row_status)),
                ]));
            }
            matching_links += 1;
        }
    }
    let next = (offset.saturating_add(rows.len()) < matching_links).then_some(copy_num(offset.saturating_add(rows.len()))).unwrap_or(Null);
    let closure = if traversal == "direct" || matching.is_empty() { Null } else if missing_count == 0 { s("complete") } else { s("incomplete") };
    wrapped_result(obj(vec![
        ("kind", s("evidence-link-inspection")),
        ("filters", selected_filters(filters)),
        ("traversal", s(traversal)),
        ("link_status", s(status)),
        ("total_retained_records", copy_num(bundle.records.len())),
        ("matching_records", copy_num(matching.len())),
        ("examined_records", copy_num(examined.len())),
        ("links", obj(vec![
            ("total", copy_num(total)),
            ("retained", copy_num(retained_count)),
            ("missing", copy_num(missing_count)),
        ])),
        ("retained_closure", closure),
        ("offset", copy_num(offset)),
        ("limit", copy_num(limit)),
        ("matching_links", copy_num(matching_links)),
        ("next_offset", next),
        ("rows", Arr(rows)),
        ("limitations", Arr(vec![s("Link status is membership in this session or bundle: missing means absent here, not nonexistent, and neither status describes analysis coverage or a record's meaning.")])),
    ]))
}

fn make_bundle(records: Vec<Json>, unknowns: Vec<Json>) -> Json {
    let mut sorted_records = records;
    sorted_records.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    let mut artifacts = Vec::new();
    let mut providers = Vec::new();
    let mut environments = Vec::new();
    let mut scenarios = Vec::new();
    let mut captures = Vec::new();
    for record in &sorted_records {
        let subject = get(record, "subject");
        let identity = get(subject, "identity");
        if text(identity, "kind") == Some("file") {
            artifacts.push(obj(vec![
                ("digest", obj(vec![("sha256", get(identity, "sha256").clone())])),
                ("format", get(identity, "format").clone()),
                ("architecture", get(identity, "architecture").clone()),
            ]));
        }
        providers.push(get(record, "provider").clone());
        if get(record, "environment") != &Null { environments.push(get(record, "environment").clone()); }
        if text(record, "authority") == Some("controlled-replay") {
            scenarios.push(obj(vec![
                ("evidence_id", get(record, "evidence_id").clone()),
                ("operation", get(record, "operation").clone()),
                ("authority", get(record, "authority").clone()),
            ]));
        }
        if text(record, "predicate_type") == Some("rea.process-capture") {
            captures.push(obj(vec![
                ("evidence_id", get(record, "evidence_id").clone()),
                ("predicate_type", get(record, "predicate_type").clone()),
            ]));
        }
    }
    let artifacts = unique_sorted(artifacts);
    let providers = unique_sorted(providers);
    let environments = unique_sorted(environments);
    scenarios.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    captures.sort_by(|left, right| text(left, "evidence_id").unwrap_or("").cmp(text(right, "evidence_id").unwrap_or("")));
    let mut sorted_unknowns = unknowns;
    sorted_unknowns.sort_by(|left, right| {
        text(left, "unknown_id").unwrap_or("").cmp(text(right, "unknown_id").unwrap_or(""))
            .then_with(|| u64_value(get(left, "revision")).cmp(&u64_value(get(right, "revision"))))
    });
    obj(vec![
        ("evidence_format", Num("2".into())),
        ("artifacts", Arr(artifacts)),
        ("providers", Arr(providers)),
        ("environments", Arr(environments)),
        ("scenarios", Arr(scenarios)),
        ("captures", Arr(captures)),
        ("unknowns", Arr(sorted_unknowns)),
        ("records", Arr(sorted_records)),
    ])
}

fn unique_sorted(values: Vec<Json>) -> Vec<Json> {
    let mut values = values.into_iter().map(|value| (canonical_json(&value), value)).collect::<Vec<_>>();
    values.sort_by(|left, right| left.0.cmp(&right.0));
    values.dedup_by(|left, right| left.0 == right.0);
    values.into_iter().map(|(_, value)| value).collect()
}

fn authenticate_bundle(value: &Json) -> Result<Bundle> {
    let mut normalized = value.clone();
    with_object_array_mut(&mut normalized, "unknowns", |unknown| {
        trim_string_field(unknown, "question");
        trim_string_field(unknown, "domain");
        with_object_array_mut(unknown, "recommended_probes", |probe| trim_string_field(probe, "rationale"));
        with_object_mut(unknown, "resolution", |resolution| trim_string_field(resolution, "rationale"));
    });
    let value = &normalized;
    if !matches!(value, Obj(_)) { return Err("Evidence bundle validation failed: Expected object".into()); }
    if !keys_are(value, &["evidence_format", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"]) {
        if has(value, "evidence_id") && has(value, "normalized_result") {
            return Err("Expected an Evidence bundle with records and manifest arrays, but this JSON is one Evidence record. Export a session bundle with the MCP export_evidence_bundle tool and supply that file.".into());
        }
        return Err("Evidence bundle validation failed: bundle sections do not match the bundle schema".into());
    }
    if u64_value(get(value, "evidence_format")) != Some(2) {
        return Err("Evidence bundle format is unsupported. Recreate or re-export the bundle, then try again.".into());
    }
    let records = array(value, "records").ok_or("Evidence bundle validation failed: records must be an array")?;
    let unknowns = array(value, "unknowns").ok_or("Evidence bundle validation failed: unknowns must be an array")?;
    for section in ["artifacts", "providers", "environments", "scenarios", "captures"] {
        if array(value, section).is_none() { return Err(format!("Evidence bundle validation failed: {section} must be an array")); }
    }
    let mut ids = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        validate_record(record).map_err(|message| format!("Evidence bundle validation failed at records[{index}]: {message}"))?;
        let id = text(record, "evidence_id").unwrap_or("");
        if !ids.insert(id.to_owned()) { return Err("Evidence bundle contains duplicate record IDs".into()); }
        let expected = evidence_id(record);
        if id != expected { return Err(format!("Evidence semantic identifier does not match its record: {id}")); }
    }
    for (index, unknown) in unknowns.iter().enumerate() {
        validate_unknown(unknown).map_err(|message| format!("Evidence bundle validation failed at unknowns[{index}]: {message}"))?;
    }
    validate_unknown_graph(unknowns, records)?;
    let canonical = make_bundle(records.to_vec(), unknowns.to_vec());
    if canonical_json(&canonical) != canonical_json(value) {
        let changed = ["evidence_format", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"]
            .into_iter()
            .filter(|section| canonical_json(get(&canonical, section)) != canonical_json(get(value, section)))
            .collect::<Vec<_>>();
        return Err(format!("Evidence bundle sections are not canonical: {}", changed.join(", ")));
    }
    Ok(Bundle { records: records.to_vec(), unknowns: unknowns.to_vec() })
}

fn validate_record(record: &Json) -> std::result::Result<(), String> {
    let required = ["evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"];
    if !matches!(record, Obj(_)) || !keys_are_with_optional(record, &required, &["caller_input_path", "caller_input_paths"]) { return Err("Evidence record does not match the record schema".into()); }
    if u64_value(get(record, "evidence_format")) != Some(2) { return Err("Evidence format is unsupported".into()); }
    let id = text(record, "evidence_id").unwrap_or("");
    if !is_prefixed_digest(id, "ev") { return Err("Evidence ID is invalid".into()); }
    let subject = get(record, "subject");
    if !validate_subject(subject) { return Err("Evidence subject does not match its schema".into()); }
    let provider = get(record, "provider");
    if !keys_are(provider, &["id", "name", "version"]) || !nonempty(text(provider, "id")) || !nonempty(text(provider, "name")) || !(text(provider, "version").is_some() || get(provider, "version") == &Null) { return Err("Evidence provider does not match its schema".into()); }
    let profile = get(record, "analysis_profile");
    if profile != &Null {
        if !keys_are(profile, &["provider", "parameters", "digest"]) || !validate_provider(get(profile, "provider")) || !matches!(get(profile, "parameters"), Obj(_)) || !is_digest(text(profile, "digest").unwrap_or("")) { return Err("Analysis profile does not match its schema".into()); }
        if get(profile, "provider") != provider { return Err("Analysis profile provider does not match Evidence provider".into()); }
    }
    for key in ["predicate_type", "operation"] { if !nonempty(text(record, key)) { return Err(format!("{key} must be nonempty")); } }
    if !matches!(get(record, "parameters"), Obj(_)) { return Err("Evidence parameters must be an object".into()); }
    if !matches!(get(record, "confidence"), Str(value) if ["observed", "derived", "inferred"].contains(&value.as_str())) { return Err("Evidence confidence is invalid".into()); }
    if !matches!(get(record, "authority"), Str(value) if ["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"].contains(&value.as_str())) { return Err("Evidence authority is invalid".into()); }
    let environment = get(record, "environment");
    if environment != &Null && !keys_are(environment, &["id", "platform", "architecture", "isolation"]) { return Err("Evidence environment does not match its schema".into()); }
    if environment != &Null && (!nonempty(text(environment, "id")) || !nonempty(text(environment, "platform")) || !nonempty(text(environment, "architecture")) || !matches!(text(environment, "isolation"), Some("none" | "process" | "container" | "virtual-machine"))) { return Err("Evidence environment does not match its schema".into()); }
    if !array(record, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) { return Err("Evidence limitations must be strings".into()); }
    if !validate_relationship_coverage(get(record, "relationship_coverage")) { return Err("Evidence relationship coverage does not match its schema".into()); }
    if !array(record, "locations").is_some_and(|items| items.iter().all(validate_location)) { return Err("Evidence locations do not match their schema".into()); }
    if !array(record, "evidence_links").is_some_and(|items| items.iter().all(|item| item.text().is_ok_and(|id| is_prefixed_digest(id, "ev")))) { return Err("Evidence links do not match their schema".into()); }
    for key in ["caller_input_path"] { if has(record, key) && !get(record, key).text().is_ok_and(|value| !value.contains('\0')) { return Err(format!("{key} must be a NUL-free string")); } }
    if has(record, "caller_input_paths") && !matches!(get(record, "caller_input_paths"), Obj(fields) if fields.iter().all(|(key, value)| !key.contains('\0') && match value { Str(text) => !text.contains('\0'), Arr(items) => items.iter().all(|item| item.text().is_ok_and(|text| !text.contains('\0'))), _ => false })) { return Err("caller_input_paths does not match its schema".into()); }
    Ok(())
}

fn validate_provider(value: &Json) -> bool {
    keys_are(value, &["id", "name", "version"]) && nonempty(text(value, "id")) && nonempty(text(value, "name")) && nonempty(text(value, "version"))
}

fn validate_subject(subject: &Json) -> bool {
    if !keys_are(subject, &["identity", "name", "local_path"]) { return false; }
    let identity = get(subject, "identity");
    match text(identity, "kind") {
        Some("file") => {
            if !nonempty(text(subject, "name")) || !get(subject, "local_path").text().is_ok_and(|value| !value.contains('\0')) { return false; }
            let format = text(identity, "format").unwrap_or("");
            let architecture = get(identity, "architecture");
            keys_are(identity, &["kind", "sha256", "selection", "format", "architecture"]) &&
                is_digest(text(identity, "sha256").unwrap_or("")) && is_subject_format(format) &&
                valid_architecture(architecture, format) && validate_selection(get(identity, "selection"), format)
        }
        Some("url") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "url", "origin"]) && nonempty(text(identity, "url")) && (get(identity, "origin") == &Null || get(identity, "origin").text().is_ok()),
        Some("process") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "pid", "start_time", "executable_sha256"]) && u64_value(get(identity, "pid")).is_some_and(|pid| pid > 0) && nonempty(text(identity, "start_time")) && (get(identity, "executable_sha256") == &Null || is_digest(text(identity, "executable_sha256").unwrap_or(""))),
        Some("session") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "session_kind", "id", "target"]) && matches!(text(identity, "session_kind"), Some("rizin" | "gdb")) && nonempty(text(identity, "id")) && matches!(text(get(identity, "target"), "kind"), Some("file" | "unknown")),
        Some("unknown") => get(subject, "name") == &Null && get(subject, "local_path") == &Null && keys_are(identity, &["kind", "reason"]) && matches!(text(identity, "reason"), Some("derived-from-linked-evidence" | "not-observed" | "unsupported-subject" | "withheld-by-caller")),
        _ => false,
    }
}

fn validate_selection(selection: &Json, format: &str) -> bool {
    if selection == &Null { return true; }
    match text(selection, "kind") {
        Some("entry-point") => (format == "raw-binary" || format == "gamecube-dol") && keys_are(selection, &["kind", "entry_point"]) && text(selection, "entry_point").is_some_and(|value| value.strip_prefix("0x").is_some_and(|digits| !digits.is_empty() && digits.len() <= 16 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))),
        Some("esp-flash") => format == "esp-flash-image" && keys_are(selection, &["kind", "flash_offset", "partition_table_offset"]) && ["flash_offset", "partition_table_offset"].iter().all(|key| get(selection, key) == &Null || u64_value(get(selection, key)).is_some_and(|value| value <= u32::MAX as u64)),
        Some("universal-slice") => format == "mach-o-universal" && keys_are(selection, &["kind", "offset", "size", "cpu_type", "cpu_subtype"]) && u64_value(get(selection, "offset")).is_some() && u64_value(get(selection, "size")).is_some_and(|size| size > 0) && ["cpu_type", "cpu_subtype"].iter().all(|key| get(selection, key) == &Null || u64_value(get(selection, key)).is_some_and(|value| value <= u32::MAX as u64)),
        _ => false,
    }
}

fn valid_architecture(value: &Json, format: &str) -> bool {
    if value == &Null { return true; }
    let Some(architecture) = value.text().ok() else { return false };
    if format == "gamecube-dol" { return architecture == "powerpc"; }
    if format == "raw-binary" { return matches!(architecture, "6502" | "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "m68k" | "hexagon" | "xtensa"); }
    matches!(architecture, "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "hexagon" | "xtensa")
}

fn validate_relationship_coverage(value: &Json) -> bool {
    if value == &Null { return true; }
    match text(value, "status") {
        Some("complete") => keys_are_with_optional(value, &["status"], &["diagnostics", "discovery"]),
        Some("partial") => keys_are_with_optional(value, &["status", "limitations"], &["limited_directions", "diagnostics", "discovery"]) && array(value, "limitations").is_some_and(|items| !items.is_empty()),
        Some("unknown") => keys_are_with_optional(value, &["status", "reason"], &["limited_directions", "diagnostics", "discovery"]) && nonempty(text(value, "reason")),
        _ => false,
    }
}

fn validate_location(value: &Json) -> bool {
    match text(value, "kind") {
        Some("address") => keys_are(value, &["kind", "address"]) && nonempty(text(value, "address")),
        Some("address-range") => keys_are(value, &["kind", "start", "end"]) && nonempty(text(value, "start")) && nonempty(text(value, "end")),
        Some("artifact-path") => keys_are(value, &["kind", "path"]) && nonempty(text(value, "path")),
        Some("file-offset") => keys_are(value, &["kind", "offset"]) && u64_value(get(value, "offset")).is_some(),
        Some("file-offset-range") => keys_are(value, &["kind", "start", "end"]) && u64_value(get(value, "start")).is_some() && u64_value(get(value, "end")).is_some(),
        _ => false,
    }
}

fn validate_unknown(value: &Json) -> std::result::Result<(), String> {
    let required = ["unknown_id", "revision", "previous_revision_digest", "revision_digest", "scope_digest", "question", "status", "severity", "domain", "supporting_evidence_ids", "contradicting_evidence_ids", "required_authority", "required_confidence", "required_environment", "recommended_probes", "relationships", "resolution", "mutation_evidence_ids"];
    if !matches!(value, Obj(_)) || !keys_are_with_optional(value, &required, &["comparison_conclusion_scope"]) { return Err("Residual unknown revision does not match its schema".into()); }
    let id = text(value, "unknown_id").unwrap_or("");
    let revision = u64_value(get(value, "revision")).ok_or("Residual unknown revision number is invalid")?;
    let previous = get(value, "previous_revision_digest");
    let digest = text(value, "revision_digest").unwrap_or("");
    let scope = get(value, "scope_digest");
    if revision == 0 || !is_prefixed_digest(id, "unk") || !is_digest(digest) ||
        (previous != &Null && !is_digest(previous.text().unwrap_or(""))) ||
        (scope != &Null && !is_digest(scope.text().unwrap_or(""))) ||
        ((revision == 1) != (previous == &Null)) || !nonempty(text(value, "question")) ||
        !nonempty(text(value, "domain")) ||
        !matches!(text(value, "status"), Some("open" | "investigating" | "blocked" | "contradicted" | "resolved")) ||
        !matches!(text(value, "severity"), Some("low" | "medium" | "high" | "critical")) ||
        !matches!(text(value, "required_confidence"), Some("observed" | "derived" | "inferred")) { return Err("Residual unknown identity or revision facts are invalid".into()); }
    let authority = get(value, "required_authority");
    if authority != &Null && !matches!(authority.text().ok(), Some("shipped-artifact" | "controlled-replay" | "historical-reference" | "external-service" | "analyst-inference")) { return Err("Residual unknown authority is invalid".into()); }
    for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
        let ids = array(value, field).ok_or("Residual unknown evidence references must be arrays")?;
        if field == "mutation_evidence_ids" && ids.is_empty() { return Err("Residual unknown mutation evidence is required".into()); }
        let mut unique = BTreeSet::new();
        for item in ids {
            let evidence_id = item.text().map_err(|_| "Residual unknown Evidence ID is invalid")?;
            if !is_prefixed_digest(evidence_id, "ev") || !unique.insert(evidence_id) { return Err("Residual unknown Evidence ID is invalid or duplicated".into()); }
        }
    }
    if text(value, "status") == Some("contradicted") && array(value, "contradicting_evidence_ids").is_some_and(|ids| ids.is_empty()) { return Err("Contradicted status requires contradicting Evidence".into()); }
    let support: BTreeSet<&str> = array(value, "supporting_evidence_ids").unwrap_or(&[]).iter().filter_map(|item| item.text().ok()).collect();
    let oppose: BTreeSet<&str> = array(value, "contradicting_evidence_ids").unwrap_or(&[]).iter().filter_map(|item| item.text().ok()).collect();
    if support.iter().any(|id| oppose.contains(id)) { return Err("Evidence cannot simultaneously support and contradict".into()); }
    let probes = array(value, "recommended_probes").ok_or("Residual unknown probes must be an array")?;
    if !probes.iter().all(|probe| keys_are(probe, &["operation", "rationale"]) && nonempty(text(probe, "operation")) && nonempty(text(probe, "rationale"))) { return Err("Residual unknown probes are invalid".into()); }
    let relationships = array(value, "relationships").ok_or("Residual unknown relationships must be an array")?;
    let mut relationship_set = BTreeSet::new();
    if !relationships.iter().all(|relationship| {
        let kind = text(relationship, "type").unwrap_or("");
        let related = text(relationship, "unknown_id").unwrap_or("");
        keys_are(relationship, &["type", "unknown_id"]) && matches!(kind, "depends-on" | "related-to" | "contradicts") && is_prefixed_digest(related, "unk") && related != id && relationship_set.insert((kind.to_owned(), related.to_owned()))
    }) { return Err("Residual unknown relationships are invalid".into()); }
    let resolution = get(value, "resolution");
    if (text(value, "status") == Some("resolved")) != (resolution != &Null) { return Err("Residual unknown resolution does not match status".into()); }
    if resolution != &Null {
        let disposition = text(resolution, "disposition").unwrap_or("");
        let ids = array(resolution, "evidence_ids").ok_or("Residual unknown resolution Evidence is invalid")?;
        let resolution_keys = ["disposition", "rationale", "evidence_ids"];
        if !keys_are(resolution, &resolution_keys) || !nonempty(text(resolution, "rationale")) || !matches!(disposition, "verified" | "withdrawn" | "out-of-scope") || (disposition == "verified" && ids.is_empty()) || !ids.iter().all(|item| item.text().is_ok_and(|id| is_prefixed_digest(id, "ev"))) { return Err("Residual unknown resolution is invalid".into()); }
        if disposition == "verified" && ids.iter().filter_map(|item| item.text().ok()).any(|evidence_id| !support.contains(evidence_id)) { return Err("Verified resolution Evidence must support the unknown".into()); }
    }
    let required_environment = get(value, "required_environment");
    if required_environment != &Null && (!keys_are(required_environment, &["id", "platform", "architecture", "isolation"]) || ["id", "platform", "architecture", "isolation"].iter().any(|key| get(required_environment, key) != &Null && get(required_environment, key).text().is_err())) { return Err("Residual unknown environment requirement is invalid".into()); }
    let semantic = Obj(match value {
        Obj(fields) => fields.iter().filter(|(key, _)| key.as_str() != "revision_digest").map(|(key, value)| (key.clone(), value.clone())).collect(),
        _ => BTreeMap::new().into(),
    });
    if digest_json(&semantic)? != digest { return Err("Residual unknown revision digest does not match".into()); }
    let mut immutable = BTreeMap::new();
    immutable.insert("domain".into(), s(text(value, "domain").unwrap_or("").trim()));
    immutable.insert("question".into(), s(&normalize_question(text(value, "question").unwrap_or(""))));
    immutable.insert("scope_digest".into(), scope.clone());
    if has(value, "comparison_conclusion_scope") { immutable.insert("comparison_conclusion_scope".into(), get(value, "comparison_conclusion_scope").clone()); }
    if format!("unk_{}", digest_json(&Obj(immutable.into()))?) != id { return Err("Residual unknown ID does not match its immutable identity".into()); }
    Ok(())
}

fn validate_unknown_graph(unknowns: &[Json], records: &[Json]) -> Result<()> {
    let mut histories: BTreeMap<String, Vec<&Json>> = BTreeMap::new();
    let evidence_by_id: BTreeMap<&str, &Json> = records.iter().filter_map(|record| Some((text(record, "evidence_id")?, record))).collect();
    for unknown in unknowns {
        for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
            for id in array(unknown, field).unwrap_or(&[]) {
                let id = id.text().map_err(|_| "Residual unknown evidence reference is invalid")?;
                if !evidence_by_id.contains_key(id) { return Err(format!("Residual unknown references missing Evidence {id}")); }
            }
        }
        if let Json::Obj(resolution) = get(unknown, "resolution") {
            if let Some(ids) = resolution.get("evidence_ids").and_then(|value| value.array().ok()) {
                for id in ids {
                    let id = id.text().map_err(|_| "Residual unknown resolution Evidence is invalid")?;
                    let Some(evidence) = evidence_by_id.get(id).copied() else { return Err(format!("Residual unknown resolution references missing Evidence {id}")); };
                    if text(&Json::Obj(resolution.clone()), "disposition") == Some("verified") && !evidence_qualifies_unknown(unknown, evidence) { return Err(format!("Verified resolution Evidence {id} does not qualify")); }
                }
            }
        }
        let unknown_id = text(unknown, "unknown_id").unwrap_or("").to_owned();
        histories.entry(unknown_id.clone()).or_default().push(unknown);
    }
    let mut current = BTreeMap::new();
    for (id, revisions) in &histories {
        let mut ordered = revisions.clone();
        ordered.sort_by_key(|unknown| u64_value(get(unknown, "revision")).unwrap_or(0));
        for (index, unknown) in ordered.iter().enumerate() {
            if u64_value(get(unknown, "revision")) != Some(index as u64 + 1) {
                return Err(format!("Residual unknown revision history has a gap: {id}"));
            }
            if index > 0 && get(unknown, "previous_revision_digest") != get(ordered[index - 1], "revision_digest") {
                return Err(format!("Residual unknown revision chain is invalid: {id}"));
            }
        }
        if let Some(head) = ordered.last() { current.insert(id.clone(), *head); }
    }
    for unknown in unknowns {
        for relationship in array(unknown, "relationships").unwrap_or(&[]) {
            let target = text(relationship, "unknown_id").unwrap_or("");
            if !histories.contains_key(target) { return Err(format!("Residual unknown references missing question {target}")); }
        }
    }
    let mut colors: BTreeMap<String, u8> = BTreeMap::new();
    for root in current.keys() {
        if colors.get(root).copied() == Some(2) { continue; }
        let mut stack = vec![(root.clone(), false)];
        while let Some((node, exiting)) = stack.pop() {
            if exiting { colors.insert(node, 2); continue; }
            match colors.get(&node).copied().unwrap_or(0) {
                1 => return Err(format!("Residual unknown dependency cycle: {node}")),
                2 => continue,
                _ => {}
            }
            colors.insert(node.clone(), 1);
            stack.push((node.clone(), true));
            if let Some(head) = current.get(&node) {
                for relationship in array(head, "relationships").unwrap_or(&[]) {
                    if text(relationship, "type") != Some("depends-on") { continue; }
                    let dependency = text(relationship, "unknown_id").unwrap_or("").to_owned();
                    if colors.get(&dependency).copied() == Some(1) { return Err(format!("Residual unknown dependency cycle: {dependency}")); }
                    if colors.get(&dependency).copied() != Some(2) { stack.push((dependency, false)); }
                }
            }
        }
    }
    Ok(())
}

fn evidence_qualifies_unknown(unknown: &Json, evidence: &Json) -> bool {
    if array(unknown, "contradicting_evidence_ids").is_some_and(|items| !items.is_empty()) { return false; }
    let required_authority = get(unknown, "required_authority");
    if required_authority != &Null && required_authority != get(evidence, "authority") { return false; }
    let rank = |value: Option<&str>| match value { Some("inferred") => 1, Some("derived") => 2, Some("observed") => 3, _ => 0 };
    if rank(text(evidence, "confidence")) < rank(text(unknown, "required_confidence")) { return false; }
    let required = get(unknown, "required_environment");
    if required == &Null { return true; }
    let actual = get(evidence, "environment");
    if actual == &Null { return false; }
    ["id", "platform", "architecture", "isolation"].iter().all(|key| get(required, key) == &Null || get(required, key) == get(actual, key))
}

/// The canonical identity of one Evidence record: the digest of the record's
/// semantic fields in canonical (sorted-key) form.
///
/// A producer and a verifier of the same Evidence record must derive that
/// record's identifier the same way, or the verifier refuses a record the
/// producer minted. This function is that derivation for the records this
/// module mints and for the records it verifies, and it is the derivation
/// every producer of an Evidence record uses. An identifier published for
/// an object that is not an Evidence record (for example an inline analysis
/// payload referenced as a `source_evidence_id`) is a link to that object
/// rather than an Evidence record identity, and is derived by its own
/// producer.
///
/// The derivation cannot fail: it is the digest of the record's own canonical
/// form, and the product's SHA-256 computes that digest without a failure
/// path. A producer therefore cannot mint an identifier this function
/// declines to derive, and cannot derive one by a different route.
pub(crate) fn evidence_id(record: &Json) -> String {
    format!("ev_{}", digest_bytes(canonical_json(&semantic_fields(record)).as_bytes()))
}

/// Seal one Evidence record with its canonical identifier.
///
/// The identifier is the digest of the record's own semantic fields, so the
/// producer that publishes a record and every verifier that reads it back
/// derive the identifier the same way. Sealing is the only way a producer
/// publishes an `ev_` identifier: the field list and the serialization live
/// here, so a producer cannot mint an identifier by serializing those fields
/// itself and disagree with the verifier that authenticates the record.
///
/// The sealed record publishes its identifier first, and then its remaining
/// fields in canonical (sorted-key) order. The published record therefore
/// carries the same key order the canonical derivation reads, for every
/// producer, so a reader of a sealed record and a reader of its identifier
/// see one order.
pub(crate) fn seal_evidence_record(record: Json) -> Json {
    let id = evidence_id(&record);
    let Obj(fields) = &record else { return record };
    let mut rest: BTreeMap<String, Json> = BTreeMap::new();
    for (key, value) in fields.ordered_pairs() {
        if key != "evidence_id" { rest.insert(key.to_owned(), value.clone()); }
    }
    let mut sealed = crate::JsonObject::new();
    sealed.insert("evidence_id".into(), s(&id));
    for (key, value) in rest { sealed.insert(key, value); }
    Obj(sealed)
}

/// The semantic fields of one Evidence record: the fifteen fields the
/// canonical identity is derived from, with the subject's identity in the
/// subject's place.
fn semantic_fields(record: &Json) -> Json {
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".to_owned(), get(get(record, "subject"), "identity").clone());
    for key in ["provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"] {
        semantic.insert(key.to_owned(), get(record, key).clone());
    }
    Obj(semantic.into())
}

/// The digest of one canonical JSON value.
///
/// The digest cannot fail: the product's SHA-256 computes it without a
/// failure path. The Result is retained so the callers that propagate it keep
/// their shape and no caller has to invent a failure that cannot happen.
pub(crate) fn digest_json(value: &Json) -> Result<String> { Ok(canonical_digest(value)) }

/// The SHA-256 of one byte string, in the product's canonical lowercase hex.
///
/// This is the only digest this module uses, so the bytes behind an Evidence
/// identity and the bytes behind any other digest taken here are the same.
fn digest_bytes(value: &[u8]) -> String { crate::plist::sha256(value) }

/// The canonical digest of one JSON value.
///
/// This is the product's one canonical digest: the SHA-256 of the RFC 8785
/// canonical form of the value. Every producer of an Evidence identifier and
/// every verifier of one derives the identifier here, so a producer cannot
/// mint an identifier that the verifier of the same record refuses, and a
/// verifier cannot re-derive the identifier by another serialization.
pub(crate) fn canonical_digest(value: &Json) -> String { digest_bytes(canonical_json(value).as_bytes()) }

fn normalize_question(value: &str) -> String { value.split_whitespace().collect::<Vec<_>>().join(" ") }

/// The one owner of the registered subject-format set.
///
/// Every subject-format validator in the product reads this set, so a
/// producer's subject format is registered once and cannot drift between
/// validators. The packet-capture forms "pcap" and "pcapng" belong to the
/// set: the dissect producers (core/dissect.rs) publish the capture file
/// type as the subject format, and a capture file is a legitimate
/// analysis subject - a pcap is not a raw-binary.
pub(crate) fn is_subject_format(value: &str) -> bool {
    matches!(value, "hopper" | "analysis-database" | "mach-o" | "elf" | "pe" | "dos-mz" | "dos-com" | "zip" | "ipa" | "apk" | "msix" | "appx" | "hap" | "hsp" | "app-pack" | "asar" | "ines" | "godot-pck" | "unityfs" | "wxapkg" | "uimage" | "android-boot-image" | "android-ota-payload" | "dmg" | "pkg" | "plist" | "javascript" | "uefi" | "source-map" | "directory" | "file" | "unknown" | "mach-o-universal" | "javascript-bundle" | "entitlements" | "pyinstaller" | "node-sea" | "dotnet-bundle" | "bun-standalone" | "deno-standalone" | "intel-hex" | "srec" | "esp-image" | "uf2" | "dfuse" | "esp-flash-image" | "fit" | "ntfs-mft" | "raw-binary" | "gamecube-dol" | "rsrc-container" | "pcap" | "pcapng")
}

fn keys_are(value: &Json, required: &[&str]) -> bool {
    matches!(value, Obj(fields) if fields.len() == required.len() && required.iter().all(|key| fields.contains_key(*key)))
}

fn keys_are_with_optional(value: &Json, required: &[&str], optional: &[&str]) -> bool {
    matches!(value, Obj(fields) if required.iter().all(|key| fields.contains_key(*key)) && fields.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())))
}

fn nonempty(value: Option<&str>) -> bool { value.is_some_and(|value| !value.is_empty()) }
fn is_digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) }
fn is_prefixed_digest(value: &str, prefix: &str) -> bool { value.starts_with(&format!("{prefix}_")) && is_digest(value.get(prefix.len() + 1..).unwrap_or("")) }

pub(crate) fn canonical_json(value: &Json) -> String {
    match value {
        Null => "null".into(),
        Bool(value) => if *value { "true" } else { "false" }.into(),
        Num(raw) => canonical_number(raw),
        Str(value) => quote_jcs(value),
        Arr(items) => format!("[{}]", items.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Obj(fields) => {
            let mut keys = fields.keys().collect::<Vec<_>>();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            format!("{{{}}}", keys.into_iter().map(|key| format!("{}:{}", quote_jcs(key), canonical_json(&fields[key]))).collect::<Vec<_>>().join(","))
        }
    }
}

fn quote_jcs(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('\"');
    out
}

/// The canonical decimal text of one JSON number, in the form RFC 8785
/// section 3.2.2.3 requires: the ECMAScript `Number::toString` form.
///
/// The shortest digit string that reads back as the same number is chosen,
/// and where two digit strings of that length are exactly equally close to
/// the number, the even one is chosen (the ECMAScript rule). Rust's own
/// shortest formatter breaks that tie away from zero, so the tie is decided
/// here against the number's exact value rather than taken from the
/// formatter.
///
/// This is the single owner of that form for the whole evidence digest
/// path: every other canonicalization in the product delegates to it, so a
/// producer and a verifier of one Evidence record cannot disagree about how
/// a number in that record is written.
pub(crate) fn canonical_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else { return raw.to_owned() };
    if !value.is_finite() { return raw.to_owned(); }
    if value == 0.0 { return "0".into(); }
    let negative = value < 0.0;
    let magnitude = value.abs();
    let scientific = format!("{magnitude:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((scientific.as_str(), "0"));
    let mut digits: String = mantissa.chars().filter(|character| character.is_ascii_digit()).collect();
    let exponent: i32 = exponent.parse().unwrap_or(0);
    if let Some(even) = even_candidate(magnitude, &digits, exponent) { digits = even; }
    // The position of the decimal point in front of the digit string.
    let position = exponent + 1;
    let body = if (-5..=21).contains(&position) {
        if position <= 0 {
            format!("0.{}{}", "0".repeat((-position) as usize), digits)
        } else if position as usize >= digits.len() {
            format!("{}{}", digits, "0".repeat(position as usize - digits.len()))
        } else {
            format!("{}.{}", &digits[..position as usize], &digits[position as usize..])
        }
    } else {
        let fraction = if digits.len() > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        format!("{}{}e{}{}", &digits[..1], fraction, if exponent >= 0 { "+" } else { "" }, exponent)
    };
    format!("{}{}", if negative { "-" } else { "" }, body)
}

/// The even candidate of an exact half: the digit string the ECMAScript rule
/// picks when the number sits exactly half way between two digit strings of
/// the same length.
///
/// The candidate and its neighbour are separated by one unit in the last
/// digit, so their midpoint is a half unit. The number reaches that midpoint
/// exactly only when its own exact value is that midpoint, which is decided
/// here by comparing the number's odd significand against the midpoint with
/// exact integer arithmetic.
fn even_candidate(value: f64, digits: &str, exponent: i32) -> Option<String> {
    let candidate: i64 = digits.parse().ok()?;
    let (significand, binary_exponent) = exact_binary_parts(value);
    // The candidate's decimal scale: the number is digits * 10^scale.
    let scale = exponent + 1 - digits.len() as i32;
    if scale != binary_exponent + 1 { return None; }
    let length = digits.len() as u32;
    let lower = 10i64.pow(length - 1);
    let upper = 10i64.pow(length);
    for (midpoint, neighbour) in [(2 * candidate + 1, candidate + 1), (2 * candidate - 1, candidate - 1)] {
        if neighbour < lower || neighbour >= upper { continue; }
        if !is_exact_half(significand, scale, midpoint) { continue; }
        // The even candidate is the neighbour when the candidate itself is odd.
        let chosen = if candidate % 2 == 0 { candidate } else { neighbour };
        return Some(chosen.to_string());
    }
    None
}

/// Whether the number with this odd significand is exactly the midpoint
/// whose numerator is the given odd number and whose decimal scale is the
/// given power of ten.
fn is_exact_half(significand: u64, scale: i32, midpoint: i64) -> bool {
    let midpoint = midpoint as u128;
    if scale >= 0 {
        match five_pow(scale as u32) {
            Some(power) => significand as u128 == midpoint * power,
            None => false,
        }
    } else {
        match five_pow((-scale) as u32) {
            Some(power) => significand as u128 * power == midpoint,
            None => false,
        }
    }
}

/// 5^exponent, or None when the power is beyond every scale a half can need.
fn five_pow(exponent: u32) -> Option<u128> {
    if exponent > 27 { return None; }
    let mut power: u128 = 1;
    for _ in 0..exponent { power *= 5; }
    Some(power)
}

/// The exact value of a finite double as an odd significand and a power of
/// two: the number is exactly `significand * 2^exponent`.
fn exact_binary_parts(value: f64) -> (u64, i32) {
    let bits = value.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & 0x000f_ffff_ffff_ffff;
    let (mut significand, mut exponent) = if biased == 0 {
        (fraction, -1022 - 52)
    } else {
        (fraction | (1u64 << 52), biased - 1023 - 52)
    };
    let trailing = significand.trailing_zeros();
    significand >>= trailing;
    exponent += trailing as i32;
    (significand, exponent)
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(String, u64)> {
    let requested = reported_path(&path.to_string_lossy());
    let requested_path = PathBuf::from(&requested);
    let parent = requested_path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    match fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(file_refusal("write", "missing", &requested, None, None)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(file_refusal("write", "missing", &requested, None, None));
        }
        Err(error) => return Err(classify_io("write", &requested, &error)),
    }
    let parent = fs::canonicalize(parent).map_err(|error| classify_io("write", &requested, &error))?;
    let Some(name) = requested_path.file_name() else {
        return Err(file_refusal("write", "not-file", &requested, None, None));
    };
    let target = parent.join(name);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(file_refusal("write", "not-file", &requested, None, None));
            }
            if !overwrite {
                return Err(file_refusal("write", "exists", &requested, None, None));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(classify_io("write", &requested, &error)),
    }
    let name = name.to_string_lossy();
    let mut staged = None;
    for _ in 0..32 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{name}.evidence-{}-{sequence}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(classify_io("write", &requested, &error));
                }
                staged = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(classify_io("write", &requested, &error)),
        }
    }
    let staged = staged.ok_or_else(|| file_refusal("write", "io", &requested, None, None))?;
    let published = if overwrite {
        replace_atomic(&staged, &target).map_err(|error| classify_io("write", &requested, &error))
    } else {
        fs::hard_link(&staged, &target).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                file_refusal("write", "exists", &requested, None, None)
            } else {
                classify_io("write", &requested, &error)
            }
        })
    };
    if let Err(error) = published {
        let _ = fs::remove_file(&staged);
        return Err(error);
    }
    // Overwrite publication renames the staged path into place. Only the
    // no-overwrite hard-link path leaves the staged name behind.
    if !overwrite {
        if let Err(error) = fs::remove_file(&staged) {
            return Err(classify_io("write", &requested, &error));
        }
    }
    if let Ok(directory) = File::open(&parent) { let _ = directory.sync_all(); }
    Ok((requested, bytes.len() as u64))
}

#[cfg(unix)]
fn replace_atomic(staged: &Path, target: &Path) -> std::io::Result<()> {
    fs::rename(staged, target)
}

#[cfg(windows)]
fn replace_atomic(staged: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    unsafe extern "system" { fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32; }
    let existing = staged.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let new = target.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let result = unsafe { MoveFileExW(existing.as_ptr(), new.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if result == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(not(any(unix, windows)))]
fn replace_atomic(staged: &Path, target: &Path) -> std::io::Result<()> {
    fs::rename(staged, target)
}

/// MCP error bodies the original projects for the same input.
/// `structured_tool_error` passes a JSON object with an `error` key through.
/// Top-level field order is rewritten by `error_text`. Nested detail order
/// follows `DETAIL_ORDERS` in mcp_server.rs.
pub(crate) mod admission {
    use super::*;

    pub const NO_APP: &str = "No document is open. Pass 'document' or 'path', or call open_binary with a local path.";
    pub const INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
    pub const TARGET_REMEDIATION: &str = "Select a target supported by this operation or choose an operation supporting the reported target format.";

    pub fn no_app_with_message(message: &str) -> String {
        envelope(
            "target_unavailable",
            "unavailable",
            message,
            false,
            message,
            None,
            None,
        )
    }

    pub fn no_app() -> String {
        no_app_with_message(NO_APP)
    }

    pub fn input_remediation(operation: &str) -> String {
        format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.")
    }

    pub fn unreachable_message(operation: &str) -> String {
        format!("{operation} could not reach the selected loopback debugging endpoint. Verify that the target process is running with debugging enabled and that the endpoint's port matches it, then retry.")
    }

    pub fn file_snapshot(path: &str) -> Option<Json> {
        let bytes = std::fs::read(path).ok()?;
        let digest = crate::plist::sha256(&bytes);
        Some(obj(vec![
            ("kind", s("file-snapshot-hash")),
            ("path", s(path)),
            ("sha256", s(&digest)),
            ("bytes", Num(bytes.len().to_string())),
        ]))
    }

    pub fn retained(evidence_id: &str) -> Json {
        obj(vec![
            ("kind", s("retained-evidence")),
            ("evidence_id", s(evidence_id)),
        ])
    }

    pub fn key(name: &str) -> Json { s(name) }

    pub fn idx(index: usize) -> Json { Num(index.to_string()) }

    pub fn issue(path: Vec<Json>, reason: &str, message: Option<&str>, expected: Option<Json>, minimum: Option<u64>) -> Json {
        let mut fields = vec![
            ("path", Arr(path)),
            ("reason", s(reason)),
        ];
        if let Some(message) = message {
            fields.push(("message", s(message)));
        }
        if let Some(expected) = expected {
            fields.push(("expected", expected));
        }
        if let Some(minimum) = minimum {
            fields.push(("minimum", Num(minimum.to_string())));
        }
        obj(fields)
    }

    pub fn text_path(parts: &[&str]) -> Vec<Json> {
        parts.iter().copied().map(s).collect()
    }

    pub fn envelope(
        code: &str,
        category: &str,
        message: &str,
        retryable: bool,
        remediation: &str,
        recovery: Option<Json>,
        details: Option<Json>,
    ) -> String {
        let mut error = vec![
            ("code", s(code)),
            ("category", s(category)),
            ("message", s(message)),
            ("retryable", Bool(retryable)),
            ("remediation", obj(vec![("action", s(remediation))])),
        ];
        if let Some(recovery) = recovery {
            error.push(("recovery", recovery));
        }
        if let Some(details) = details {
            error.push(("details", details));
        }
        obj(vec![("error", obj(error))]).string()
    }

    pub fn unsupported_target(operation: &str, path: &str, reason: &str, partial: Option<Json>) -> String {
        let message = format!("Unsupported target for {operation} at {path}: {reason}");
        let mut details = vec![
            ("operation", s(operation)),
            ("path", s(path)),
            ("reason", s(reason)),
        ];
        if let Some(partial) = partial {
            details.push(("partial_observation", partial));
        }
        envelope("unsupported_target", "unsupported_target", &message, false, TARGET_REMEDIATION, None, Some(obj(details)))
    }

    pub fn invalid_input(operation: &str, message: &str, issues: Vec<Json>, partial: Option<Json>) -> String {
        let mut details = vec![
            ("operation", s(operation)),
            ("issues", Arr(issues)),
        ];
        if let Some(partial) = partial {
            details.push(("partial_observation", partial));
        }
        let recovery = obj(vec![
            ("kind", s("inspect_input_contract")),
            ("operation", s(operation)),
        ]);
        envelope(
            "invalid_request",
            "invalid_input",
            message,
            false,
            &input_remediation(operation),
            Some(recovery),
            Some(obj(details)),
        )
    }

    pub fn analysis_input(operation: &str, issues: Vec<Json>, partial: Option<Json>) -> String {
        invalid_input(operation, INPUT_MESSAGE, issues, partial)
    }

    pub fn capability(operation: &str, provider_id: &str, message: &str, reason: &str, diagnostics: Option<Json>) -> String {
        let mut details = vec![
            ("provider_id", s(provider_id)),
            ("operation", s(operation)),
            ("reason", s(reason)),
        ];
        if let Some(diagnostics) = diagnostics {
            details.push(("diagnostics", diagnostics));
        }
        envelope("capability_unavailable", "unsupported_provider", message, false, message, None, Some(obj(details)))
    }

    pub fn provider_down(operation: &str) -> String {
        let message = unreachable_message(operation);
        let details = obj(vec![
            ("operation", s(operation)),
            ("reason", s("endpoint_unreachable")),
        ]);
        envelope("provider_unavailable", "unavailable", &message, true, &message, None, Some(details))
    }

    pub fn schema_rejected(operation: &str, message: &str, issues: Vec<Json>) -> String {
        invalid_input(operation, message, issues, None)
    }

    pub fn arg_text<'a>(args: &'a Json, key: &str) -> Option<&'a str> {
        args.get(key).ok().and_then(|value| value.text().ok()).filter(|text| !text.is_empty())
    }

    pub fn missing_path(args: &Json) -> bool {
        arg_text(args, "path").is_none()
    }
}

#[cfg(test)]
mod admission_no_app_tests {
    use super::admission::{no_app, no_app_with_message, NO_APP};
    use crate::parse;
    use crate::Json::*;

    #[test]
    fn no_app_constant_has_no_user_punt() {
        assert_eq!(
            NO_APP,
            "No document is open. Pass 'document' or 'path', or call open_binary with a local path."
        );
        assert!(!NO_APP.to_ascii_lowercase().contains("ask the user"));
    }

    #[test]
    fn no_app_returns_target_unavailable_envelope() {
        assert_target_unavailable(&no_app(), NO_APP);
    }

    #[test]
    fn no_app_with_message_returns_target_unavailable_envelope() {
        let message = "No document is open. Call open_binary with a local path.";
        assert_target_unavailable(&no_app_with_message(message), message);
    }

    fn assert_target_unavailable(raw: &str, expected_message: &str) {
        let value = parse(raw).expect("admission error must be valid JSON");
        let error = value.get("error").expect("error object");
        assert_eq!(error.get("code").ok().and_then(|v| v.text().ok()), Some("target_unavailable"));
        assert_eq!(error.get("category").ok().and_then(|v| v.text().ok()), Some("unavailable"));
        assert!(matches!(error.get("retryable"), Ok(Bool(false))));
        let message = error.get("message").ok().and_then(|v| v.text().ok()).expect("message");
        assert_eq!(message, expected_message);
        assert!(!message.to_ascii_lowercase().contains("ask the user"));
        let action = error
            .get("remediation")
            .ok()
            .and_then(|remediation| remediation.get("action").ok())
            .and_then(|v| v.text().ok())
            .expect("remediation.action");
        assert_eq!(action, expected_message);
        assert!(!action.to_ascii_lowercase().contains("ask the user"));
    }
}

