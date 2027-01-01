//! Itanium, Windows, and Swift symbol demangling.
//!
//! Research notes, implemented from the published encodings:
//! the Itanium C++ ABI, Windows C++ decorated names, and the Swift
//! name-mangling ABI. Decoding runs in this process.
#![allow(dead_code)]

use std::cell::Cell;
use std::collections::BTreeMap;

use crate::Json;

pub const TOOLS: &[&str] = &["demangle_swift", "demangle_itanium", "demangle_msvc"];

const TIMEOUT_MAX: u64 = 2_147_483_647;
pub const MAX_BATCH_ROWS: usize = 1024;
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "demangle_swift" => demangle_swift(args),
        "demangle_itanium" => demangle_itanium_symbols(args),
        "demangle_msvc" => demangle_msvc_symbols(args),
        other => Err(format!("Unknown tool {other}")),
    }
}

pub fn expect_object<'a>(args: &'a Json) -> Result<&'a BTreeMap<String, Json>, String> {
    match args {
        Json::Obj(map) => Ok(map),
        _ => Err("Expected object".into()),
    }
}

pub fn allow_keys(map: &BTreeMap<String, Json>, keys: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        if !keys.iter().any(|allowed| allowed == key) {
            return Err(format!("Unexpected field {key}"));
        }
    }
    Ok(())
}

pub fn opt_str<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text)),
        Some(_) => Err(format!("{key} must be text")),
    }
}

pub fn req_str<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    opt_str(map, key)?.ok_or_else(|| format!("Missing {key}"))
}

pub fn opt_bool(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<bool>, String> {
    match map.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

pub fn opt_u64(
    map: &BTreeMap<String, Json>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, String> {
    let Some(value) = map.get(key) else {
        return Ok(None);
    };
    let Json::Num(raw) = value else {
        return Err(format!("{key} must be an integer"));
    };
    let parsed = match parse_integral_u64(raw) {
        IntegralParse::Value(number) => number,
        IntegralParse::NotInteger | IntegralParse::OutOfRange => {
            return Err(format!("{key} must be an integer from {min} to {max}"));
        }
    };
    if parsed < min || parsed > max {
        return Err(format!("{key} must be an integer from {min} to {max}"));
    }
    Ok(Some(parsed))
}

enum IntegralParse {
    Value(u64),
    NotInteger,
    OutOfRange,
}

fn parse_integral_u64(raw: &str) -> IntegralParse {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 4096 {
        return IntegralParse::NotInteger;
    }
    let mut index = 0usize;
    let neg = if bytes[0] == b'-' {
        index = 1;
        true
    } else {
        false
    };
    if index >= bytes.len() {
        return IntegralParse::NotInteger;
    }
    let int_start = index;
    if bytes[index] == b'0' {
        index += 1;
    } else if (b'1'..=b'9').contains(&bytes[index]) {
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    } else {
        return IntegralParse::NotInteger;
    }
    let int_end = index;
    let (frac_start, frac_end) = if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return IntegralParse::NotInteger;
        }
        (start, index)
    } else {
        (index, index)
    };
    let mut exp_neg = false;
    let mut exp_digits = 0i32;
    let mut exp_value = 0i32;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            exp_neg = bytes[index] == b'-';
            index += 1;
        }
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return IntegralParse::NotInteger;
        }
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            exp_digits += 1;
            let digit = i32::from(bytes[index] - b'0');
            index += 1;
            if exp_digits <= 9 {
                exp_value = exp_value.saturating_mul(10).saturating_add(digit);
            }
        }
    }
    if index != bytes.len() {
        return IntegralParse::NotInteger;
    }
    let zero = bytes[int_start..int_end]
        .iter()
        .chain(bytes[frac_start..frac_end].iter())
        .all(|byte| *byte == b'0');
    if zero {
        return IntegralParse::Value(0);
    }
    if exp_digits > 9 {
        return if exp_neg {
            IntegralParse::NotInteger
        } else {
            IntegralParse::OutOfRange
        };
    }
    let exp = if exp_neg { -exp_value } else { exp_value };
    let int_len = int_end - int_start;
    let frac_len = frac_end - frac_start;
    let total = int_len + frac_len;
    let scale = i64::from(exp) - frac_len as i64;
    let digit_at = |pos: usize| -> u8 {
        if pos < int_len {
            bytes[int_start + pos] - b'0'
        } else {
            bytes[frac_start + (pos - int_len)] - b'0'
        }
    };
    if neg {
        return IntegralParse::OutOfRange;
    }
    let (keep, trailing) = if scale >= 0 {
        if scale > 40 {
            return IntegralParse::OutOfRange;
        }
        (total, scale as usize)
    } else {
        let drop_count = (-scale) as usize;
        if drop_count > total {
            return IntegralParse::NotInteger;
        }
        let keep = total - drop_count;
        if (keep..total).any(|pos| digit_at(pos) != 0) {
            return IntegralParse::NotInteger;
        }
        (keep, 0usize)
    };
    let mut value = 0u128;
    let mut significant = false;
    for pos in 0..keep {
        let digit = u128::from(digit_at(pos));
        if digit != 0 {
            significant = true;
        }
        if !significant {
            continue;
        }
        value = match value.checked_mul(10).and_then(|scaled| scaled.checked_add(digit)) {
            Some(next) => next,
            None => return IntegralParse::OutOfRange,
        };
    }
    for _ in 0..trailing {
        value = match value.checked_mul(10) {
            Some(next) => next,
            None => return IntegralParse::OutOfRange,
        };
    }
    if value > u128::from(u64::MAX) {
        IntegralParse::OutOfRange
    } else {
        IntegralParse::Value(value as u64)
    }
}

pub fn req_array<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a Vec<Json>, String> {
    match map.get(key) {
        Some(Json::Arr(items)) => Ok(items),
        Some(_) => Err(format!("{key} must be an array")),
        None => Err(format!("Missing {key}")),
    }
}

pub fn opt_array<'a>(
    map: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<Option<&'a Vec<Json>>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Json::Arr(items)) => Ok(Some(items)),
        Some(_) => Err(format!("{key} must be an array")),
    }
}

#[derive(Clone, Debug)]
pub struct NamedAddress {
    pub address: String,
    pub name: String,
    pub objc_class_label: Option<String>,
}

pub fn named_rows(value: &Json) -> Result<Vec<NamedAddress>, String> {
    let Json::Arr(items) = value else {
        return Err("names must be an array".into());
    };
    let mut rows = Vec::with_capacity(items.len().min(MAX_BATCH_ROWS));
    for item in items {
        let Json::Obj(map) = item else {
            return Err("Each name row must be an object".into());
        };
        allow_keys(map, &["address", "name", "objc_class_label"])?;
        let address = req_str(map, "address")?;
        let name = req_str(map, "name")?;
        if address.is_empty() || name.is_empty() {
            return Err("Name rows require a non-empty address and name".into());
        }
        let objc_class_label = match opt_str(map, "objc_class_label")? {
            Some(label) if !label.is_empty() => Some(label.to_string()),
            _ => None,
        };
        rows.push(NamedAddress {
            address: address.to_string(),
            name: name.to_string(),
            objc_class_label,
        });
    }
    Ok(rows)
}

fn demangle_swift(args: &Json) -> Result<Json, String> {
    symbol_batch(args, "Swift", swift_record)
}

fn demangle_itanium_symbols(args: &Json) -> Result<Json, String> {
    symbol_batch(args, "Itanium", itanium_record)
}

fn demangle_msvc_symbols(args: &Json) -> Result<Json, String> {
    symbol_batch(args, "decorated", msvc_record)
}

fn symbol_batch(
    args: &Json,
    family: &str,
    decode: fn(&str, std::time::Instant, Option<u64>) -> Json,
) -> Result<Json, String> {
    let map = expect_object(args)?;
    allow_keys(map, &["symbols", "native_command_timeout_ms"])?;
    let timeout = opt_u64(map, "native_command_timeout_ms", 1, TIMEOUT_MAX)?;
    let started = std::time::Instant::now();
    let symbols = req_array(map, "symbols")?;
    let mut rows = Vec::new();
    let mut invalid_count = 0usize;
    let mut demangled_count = 0usize;
    let mut partial_count = 0usize;
    let mut emitted_bytes = 0usize;
    let mut stop = BatchStop::None;
    for symbol in symbols {
        let Json::Str(text) = symbol else {
            return Err(format!("Each {family} symbol must be text"));
        };
        if text.is_empty() {
            return Err(format!("Each {family} symbol must be non-empty"));
        }
        if text.as_bytes().contains(&b'\n') {
            return Err(format!("Each {family} symbol must be one line"));
        }
        let over_budget = rows.len() >= MAX_BATCH_ROWS || emitted_bytes >= MAX_BATCH_BYTES;
        let timed = deadline_reached(timeout, started)
            || matches!(stop, BatchStop::Time | BatchStop::Both);
        let capped = over_budget || matches!(stop, BatchStop::Budget | BatchStop::Both);
        if timed || capped {
            stop = match (timed, capped) {
                (true, true) => BatchStop::Both,
                (true, false) => BatchStop::Time,
                (false, true) => BatchStop::Budget,
                (false, false) => stop,
            };
            continue;
        }
        if text.as_bytes().contains(&0) {
            invalid_count += 1;
            rows.push(obj(vec![
                ("input", s(text)),
                ("output", s(text)),
                ("status", s("invalid")),
            ]));
            emitted_bytes = emitted_bytes.saturating_add(stored_bytes(text, text));
            if rows.len() >= MAX_BATCH_ROWS || emitted_bytes >= MAX_BATCH_BYTES {
                stop = merge_stop(stop, BatchStop::Budget);
            }
            continue;
        }
        let row = decode(text, started, timeout);
        match record_status(&row) {
            "invalid" => invalid_count += 1,
            "demangled" => demangled_count += 1,
            "partial" => {
                partial_count += 1;
                if row_reason(&row).contains("time limit") {
                    stop = merge_stop(stop, BatchStop::Time);
                }
            }
            _ => {}
        }
        emitted_bytes = emitted_bytes.saturating_add(stored_bytes(text, row_output(&row)));
        rows.push(row);
        if rows.len() >= MAX_BATCH_ROWS || emitted_bytes >= MAX_BATCH_BYTES {
            stop = merge_stop(stop, BatchStop::Budget);
        }
    }
    let limitation = limitation_text(
        rows.len(),
        demangled_count,
        invalid_count,
        partial_count,
        stop,
    );
    Ok(obj(vec![
        ("symbols", Json::Arr(rows)),
        ("provenance", Json::Arr(Vec::new())),
        ("limitations", Json::Arr(vec![s(&limitation)])),
    ]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchStop {
    None,
    Time,
    Budget,
    Both,
}

fn merge_stop(current: BatchStop, next: BatchStop) -> BatchStop {
    match (current, next) {
        (BatchStop::None, other) | (other, BatchStop::None) => other,
        (BatchStop::Time, BatchStop::Time) => BatchStop::Time,
        (BatchStop::Budget, BatchStop::Budget) => BatchStop::Budget,
        _ => BatchStop::Both,
    }
}

fn stored_bytes(input: &str, output: &str) -> usize {
    input.len().saturating_add(output.len()).saturating_add(96)
}

fn row_output(row: &Json) -> &str {
    match row {
        Json::Obj(map) => match map.get("output") {
            Some(Json::Str(text)) => text.as_str(),
            _ => "",
        },
        _ => "",
    }
}

fn deadline_reached(timeout: Option<u64>, started: std::time::Instant) -> bool {
    let Some(limit) = timeout else {
        return false;
    };
    started.elapsed() >= std::time::Duration::from_millis(limit)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeHalt {
    None,
    Time,
    Work,
}

#[derive(Clone, Copy)]
struct DecodeBudget {
    armed: bool,
    started: std::time::Instant,
    timeout_ms: Option<u64>,
    steps: u32,
    halt: DecodeHalt,
}

const MAX_DECODE_STEPS: u32 = 16_384;
const MAX_TYPE_SUFFIXES: usize = 1024;
const MAX_TYPE_TEXT: usize = 256 * 1024;
const MAX_PUNY_OUTPUT: usize = 1024;

thread_local! {
    static BUDGET: Cell<DecodeBudget> = Cell::new(DecodeBudget {
        armed: false,
        started: std::time::Instant::now(),
        timeout_ms: None,
        steps: 0,
        halt: DecodeHalt::None,
    });
}

struct BudgetGuard {
    previous: DecodeBudget,
}

impl BudgetGuard {
    fn arm(started: std::time::Instant, timeout: Option<u64>) -> Self {
        let previous = BUDGET.with(|cell| {
            cell.replace(DecodeBudget {
                armed: true,
                started,
                timeout_ms: timeout,
                steps: 0,
                halt: DecodeHalt::None,
            })
        });
        BudgetGuard { previous }
    }

    fn halt(&self) -> DecodeHalt {
        current_halt()
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        let previous = self.previous;
        BUDGET.with(|cell| cell.set(previous));
    }
}

fn budget_armed() -> bool {
    BUDGET.with(|cell| cell.get().armed)
}

fn current_halt() -> DecodeHalt {
    BUDGET.with(|cell| cell.get().halt)
}

fn mark_halt(halt: DecodeHalt) {
    BUDGET.with(|cell| {
        let mut budget = cell.get();
        if budget.armed && budget.halt == DecodeHalt::None {
            budget.halt = halt;
            cell.set(budget);
        }
    });
}

fn note_deadline() -> Option<()> {
    BUDGET.with(|cell| {
        let budget = cell.get();
        if !budget.armed {
            return Some(());
        }
        if budget.halt != DecodeHalt::None {
            return None;
        }
        if deadline_reached(budget.timeout_ms, budget.started) {
            let mut budget = budget;
            budget.halt = DecodeHalt::Time;
            cell.set(budget);
            return None;
        }
        Some(())
    })
}

fn charge(steps: u32) -> Option<()> {
    note_deadline()?;
    BUDGET.with(|cell| {
        let mut budget = cell.get();
        if !budget.armed {
            return Some(());
        }
        if budget.halt != DecodeHalt::None {
            return None;
        }
        budget.steps = budget.steps.saturating_add(steps);
        if budget.steps > MAX_DECODE_STEPS {
            budget.halt = DecodeHalt::Work;
            cell.set(budget);
            return None;
        }
        cell.set(budget);
        Some(())
    })
}

fn peek(bytes: &[u8], index: usize, offset: usize) -> Option<u8> {
    bytes.get(index.checked_add(offset)?).copied()
}

fn limitation_text(
    rows: usize,
    demangled: usize,
    invalid_count: usize,
    partial_count: usize,
    stop: BatchStop,
) -> String {
    if stop == BatchStop::Both {
        return "Decoding stopped because the time limit and the output budget were reached. Symbols decoded before the stop stay decoded. Remaining symbols are partial and were not emitted. No external demangler command was executed, so command provenance is empty.".to_string();
    }
    if stop == BatchStop::Time {
        return "Decoding stopped because the time limit was reached. Symbols decoded before the limit stay decoded. Remaining symbols are partial and were not decoded. No external demangler command was executed, so command provenance is empty.".to_string();
    }
    if stop == BatchStop::Budget {
        return "Decoding stopped because the output budget was reached. Symbols emitted before the budget stay recorded. Remaining symbols are partial and were not emitted. No external demangler command was executed, so command provenance is empty.".to_string();
    }
    let text = if partial_count > 0 && demangled == 0 && invalid_count == 0 {
        "Decoding stopped because the work limit was reached. Those symbols are partial and were not fully decoded. No external demangler command was executed, so command provenance is empty."
    } else if partial_count > 0 && demangled == 0 {
        "Invalid symbols were not decoded. Other symbols stopped because the work limit was reached and are partial. No external demangler command was executed, so command provenance is empty."
    } else if partial_count > 0 {
        "Symbols that could be decoded within the work limit were decoded in-process. Symbols that reached the work limit are partial and were not fully decoded. No external demangler command was executed, so command provenance is empty."
    } else if rows == 0 {
        "No symbols were supplied. No external demangler command was executed, so command provenance is empty."
    } else if demangled == 0 && invalid_count == 0 {
        "No symbols were decoded. Inputs that are not mangled names were left unchanged. No external demangler command was executed, so command provenance is empty."
    } else if invalid_count == 0 && demangled == rows {
        "Symbols were decoded in-process. No external demangler command was executed, so command provenance is empty."
    } else if invalid_count == rows {
        "Invalid symbols were not decoded. No external demangler command was executed, so command provenance is empty."
    } else if demangled == 0 {
        "Invalid symbols were not decoded. Other symbols were left unchanged. No external demangler command was executed, so command provenance is empty."
    } else if invalid_count == 0 {
        "Symbols that could be decoded were decoded in-process. Other symbols were left unchanged. No external demangler command was executed, so command provenance is empty."
    } else {
        "Invalid symbols were not decoded. Symbols that could be decoded were decoded in-process. No external demangler command was executed, so command provenance is empty."
    };
    text.to_string()
}

fn record_status(row: &Json) -> &str {
    match row {
        Json::Obj(map) => match map.get("status") {
            Some(Json::Str(text)) => text.as_str(),
            _ => "",
        },
        _ => "",
    }
}

fn row_reason(row: &Json) -> &str {
    match row {
        Json::Obj(map) => match map.get("reason") {
            Some(Json::Str(text)) => text.as_str(),
            _ => "",
        },
        _ => "",
    }
}

fn swift_record(input: &str, started: std::time::Instant, timeout: Option<u64>) -> Json {
    if input == "_" {
        return obj(vec![
            ("input", s(input)),
            ("output", s("")),
            ("status", s("invalid")),
        ]);
    }
    let linked = linkage_name(input);
    let guard = BudgetGuard::arm(started, timeout);
    let decoded = demangle_swift_text(linked);
    let halt = guard.halt();
    drop(guard);
    if halt != DecodeHalt::None {
        let reason = match halt {
            DecodeHalt::Time => "time limit reached while decoding this symbol",
            DecodeHalt::Work => "work limit reached while decoding this symbol",
            DecodeHalt::None => "time limit reached while decoding this symbol",
        };
        return obj(vec![
            ("input", s(input)),
            ("output", s(input)),
            ("status", s("partial")),
            ("reason", s(reason)),
        ]);
    }
    let fallback = undecoded_spelling(input);
    let (output, status) = match decoded {
        Some(text) if text != input && text != fallback => (text, "demangled"),
        _ => {
            let status = if is_swift_mangled_name(linked) {
                "invalid"
            } else {
                "unchanged"
            };
            let output = if status == "unchanged" {
                input.to_string()
            } else {
                fallback
            };
            (output, status)
        }
    };
    obj(vec![
        ("input", s(input)),
        ("output", s(&output)),
        ("status", s(status)),
    ])
}

fn itanium_record(input: &str, started: std::time::Instant, timeout: Option<u64>) -> Json {
    coded_record(input, started, timeout, "_Z", demangle_itanium)
}

fn msvc_record(input: &str, started: std::time::Instant, timeout: Option<u64>) -> Json {
    coded_record(input, started, timeout, "?", demangle_msvc)
}

fn coded_record(
    input: &str,
    started: std::time::Instant,
    timeout: Option<u64>,
    prefix: &str,
    decode: fn(&str) -> Option<String>,
) -> Json {
    let guard = BudgetGuard::arm(started, timeout);
    let decoded = decode(input);
    let halt = guard.halt();
    drop(guard);
    if halt != DecodeHalt::None {
        let reason = match halt {
            DecodeHalt::Time => "time limit reached while decoding this symbol",
            DecodeHalt::Work => "work limit reached while decoding this symbol",
            DecodeHalt::None => "time limit reached while decoding this symbol",
        };
        return obj(vec![
            ("input", s(input)),
            ("output", s(input)),
            ("status", s("partial")),
            ("reason", s(reason)),
        ]);
    }
    let (output, status) = match decoded {
        Some(text) if text != input => (text, "demangled"),
        _ if input.starts_with(prefix) => (input.to_string(), "invalid"),
        _ => (input.to_string(), "unchanged"),
    };
    obj(vec![
        ("input", s(input)),
        ("output", s(&output)),
        ("status", s(status)),
    ])
}

fn linkage_name(input: &str) -> &str {
    // One outer underscore. A following underscore belongs to the mangled prefix.
    if let Some(rest) = input.strip_prefix('_') {
        if rest.starts_with('_') {
            return rest;
        }
    }
    input
}

fn undecoded_spelling(input: &str) -> String {
    linkage_name(input).to_string()
}

pub fn is_swift_mangled_name(name: &str) -> bool {
    if name == "async_Main" || name.starts_with("async_MainT") {
        return true;
    }
    const PREFIXES: &[&str] = &["_T0", "$S", "_$S", "$s", "_$s", "@__swiftmacro_", "$e", "_$e"];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

fn demangle_async_main(name: &str) -> Option<String> {
    let rest = name.strip_prefix("async_Main")?;
    if rest.is_empty() {
        return Some("async main".to_string());
    }
    if let Some(index) = async_main_index(rest, "TY") {
        return Some(format!("async main suspend continuation #{index}"));
    }
    if let Some(index) = async_main_index(rest, "TQ") {
        return Some(format!("async main await continuation #{index}"));
    }
    if rest == "Tu" {
        return Some("async function pointer for async main".to_string());
    }
    None
}

fn async_main_index(rest: &str, prefix: &str) -> Option<u32> {
    let rest = rest.strip_prefix(prefix)?;
    let digits = rest.strip_suffix('_')?;
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.as_bytes()[0] == b'0' {
        return None;
    }
    digits.parse().ok()
}

/// Demangle one Swift symbol to compact declaration text.
pub fn demangle_swift_text(name: &str) -> Option<String> {
    if budget_armed() {
        let value = demangle_swift_text_limited(name);
        if current_halt() != DecodeHalt::None {
            None
        } else {
            value
        }
    } else {
        let guard = BudgetGuard::arm(std::time::Instant::now(), None);
        let value = demangle_swift_text_limited(name);
        let halted = guard.halt() != DecodeHalt::None;
        drop(guard);
        if halted { None } else { value }
    }
}

fn demangle_swift_text_limited(name: &str) -> Option<String> {
    charge(1)?;
    let name = linkage_name(name);
    if let Some(text) = demangle_async_main(name) {
        return Some(text);
    }
    let bytes = name.as_bytes();
    // The historical `_T0` prefix shares its first byte with a stripped
    // leading underscore, so it has to be recognized before that strip.
    // `@__swiftmacro_` names the same global, including a filename buffer.
    let body = if let Some(rest) = bytes.strip_prefix(b"@__swiftmacro_") {
        rest
    } else if bytes.starts_with(b"_T0")
        || bytes.starts_with(b"_$s")
        || bytes.starts_with(b"_$S")
        || bytes.starts_with(b"_$e")
    {
        &bytes[3..]
    } else if bytes.starts_with(b"$s") || bytes.starts_with(b"$S") || bytes.starts_with(b"$e") {
        &bytes[2..]
    } else if bytes.first() == Some(&b'_')
        && bytes.get(1..).is_some_and(|rest| {
            rest.starts_with(b"$s") || rest.starts_with(b"$S") || rest.starts_with(b"$e")
        })
    {
        &bytes[3..]
    } else {
        return None;
    };
    if let Some(text) = demangle_swift_body(body) {
        return Some(text);
    }
    demangle_swift_body(body.strip_suffix(b".swift")?)
}

fn demangle_swift_body(body: &[u8]) -> Option<String> {
    if current_halt() != DecodeHalt::None {
        return None;
    }
    let mut cursor = 0usize;
    if let Some(text) = demangle_entity(body, &mut cursor) {
        if cursor == body.len() && current_halt() == DecodeHalt::None {
            return Some(text);
        }
    }
    if current_halt() != DecodeHalt::None {
        return None;
    }
    if let Some(text) = demangle_known_protocol(body) {
        if current_halt() == DecodeHalt::None {
            return Some(text);
        }
    }
    if current_halt() != DecodeHalt::None {
        return None;
    }
    if let Some(text) = demangle_type_global(body) {
        if current_halt() == DecodeHalt::None {
            return Some(text);
        }
    }
    if current_halt() != DecodeHalt::None {
        return None;
    }
    cursor = 0;
    let text = parse_type(body, &mut cursor)?;
    if cursor == body.len() && current_halt() == DecodeHalt::None {
        Some(text)
    } else {
        None
    }
}

fn demangle_known_protocol(bytes: &[u8]) -> Option<String> {
    // A protocol descriptor is `protocol 'Mp'`. A known protocol is a standard
    // substitution, which always begins with `S`. Reading the following byte
    // without that marker accepts a shifted encoding.
    if bytes.first() != Some(&b'S') {
        return None;
    }
    let mut index = 0usize;
    let name = parse_known_type(bytes, &mut index)?;
    if bytes.get(index..)? != b"Mp" {
        return None;
    }
    index = index.checked_add(2)?;
    if index == bytes.len() && current_halt() == DecodeHalt::None {
        Some(format!("protocol descriptor for {name}"))
    } else {
        None
    }
}

fn demangle_type_global(bytes: &[u8]) -> Option<String> {
    let mut index = 0usize;
    let ty = parse_type(bytes, &mut index)?;
    if current_halt() != DecodeHalt::None {
        return None;
    }
    if bytes.get(index) != Some(&b'N') {
        return None;
    }
    index = index.checked_add(1)?;
    if index == bytes.len() {
        Some(format!("type metadata for {ty}"))
    } else {
        None
    }
}

fn demangle_entity(bytes: &[u8], index: &mut usize) -> Option<String> {
    if bytes.get(*index..).is_some_and(|rest| rest.starts_with(b"Say") || rest.starts_with(b"SDy"))
    {
        return None;
    }
    let module = parse_module(bytes, index)?;
    let first = parse_ident(bytes, index)?;
    if matches!(bytes.get(*index), Some(b'C' | b'V' | b'O' | b'P')) {
        let kind = bytes[*index];
        *index = index.checked_add(1)?;
        let path = format!("{module}.{first}");
        if *index == bytes.len() {
            return Some(path);
        }
        // P is the nominal protocol type. Mp is a separate protocol-descriptor
        // operator on a context and decl-name, so P must not precede Mp.
        if kind == b'P' {
            return None;
        }
        let func = parse_ident(bytes, index)?;
        if let Some(text) = render_function(bytes, index, &path, &func) {
            return Some(text);
        }
        return render_variable(bytes, index, &path, &func);
    }
    if bytes.get(*index..).is_some_and(|rest| rest == b"Mp") {
        *index = index.checked_add(2)?;
        return Some(format!("protocol descriptor for {module}.{first}"));
    }
    if let Some(text) = render_function(bytes, index, &module, &first) {
        return Some(text);
    }
    render_variable(bytes, index, &module, &first)
}

fn render_variable(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let start = *index;
    let parsed = variable_body(bytes, index, path, name);
    if parsed.is_none() {
        *index = start;
    }
    parsed
}

fn variable_body(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    note_deadline()?;
    let ty = parse_type(bytes, index)?;
    if current_halt() != DecodeHalt::None || peek(bytes, *index, 0) != Some(b'v') {
        return None;
    }
    *index = index.checked_add(1)?;
    let accessor = take_accessor(bytes, index)?;
    let prefix = entity_tail(bytes, index)?;
    let mut text = String::new();
    text.push_str(prefix);
    text.push_str(path);
    text.push('.');
    text.push_str(name);
    text.push_str(accessor);
    text.push_str(" : ");
    text.push_str(&ty);
    if text.len() > MAX_TYPE_TEXT {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    Some(text)
}

fn take_accessor(bytes: &[u8], index: &mut usize) -> Option<&'static str> {
    let kind = peek(bytes, *index, 0)?;
    let (width, spelling) = match kind {
        b'p' => (1usize, ""),
        b's' => (1, ".setter"),
        b'g' => (1, ".getter"),
        b'G' => (1, ".globalGetter"),
        b'w' => (1, ".willSet"),
        b'W' => (1, ".didSet"),
        b'r' => (1, "._read"),
        b'M' => (1, "._modify"),
        b'm' => (1, ".materializeForSet"),
        b'x' => (1, ".modify"),
        b'y' => (1, ".yieldingBorrow"),
        b'b' => (1, ".borrow"),
        b'z' => (1, ".yieldingModify"),
        b'a' | b'l' => {
            let addr = peek(bytes, *index, 1)?;
            let spelling = match (kind, addr) {
                (b'a', b'u') => ".unsafeMutableAddressor",
                (b'a', b'O') => ".owningMutableAddressor",
                (b'a', b'o') => ".nativeOwningMutableAddressor",
                (b'a', b'p') => ".pinningMutableAddressor",
                (b'l', b'u') => ".unsafeAddressor",
                (b'l', b'O') => ".owningAddressor",
                (b'l', b'o') => ".nativeOwningAddressor",
                (b'l', b'p') => ".pinningAddressor",
                _ => return None,
            };
            (2, spelling)
        }
        _ => return None,
    };
    *index = index.checked_add(width)?;
    Some(spelling)
}

fn entity_tail(bytes: &[u8], index: &mut usize) -> Option<&'static str> {
    let mut is_static = false;
    if peek(bytes, *index, 0) == Some(b'Z') {
        *index = index.checked_add(1)?;
        is_static = true;
    }
    let mut curry = false;
    if peek(bytes, *index, 0) == Some(b'T') && peek(bytes, *index, 1) == Some(b'c') {
        *index = index.checked_add(2)?;
        curry = true;
    }
    if *index != bytes.len() {
        return None;
    }
    Some(match (is_static, curry) {
        (false, false) => "",
        (true, false) => "static ",
        (false, true) => "curry thunk of ",
        (true, true) => "static curry thunk of ",
    })
}

fn render_function(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let start = *index;
    if let Some(text) = signature(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    None
}

fn signature(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let start = *index;
    if let Some(text) = void_void(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = multi_unlabeled(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = unlabeled_param(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = repeated_pair(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = result_and_params(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = typed_result(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    if let Some(text) = multi_labeled(bytes, index, path, name) {
        return Some(text);
    }
    *index = start;
    labeled_param(bytes, index, path, name)
}

fn void_void(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*index..)?.starts_with(b"yy") {
        *index += 2;
        let (is_async, throws) = parse_tail(bytes, index)?;
        Some(render(path, name, &[], "()", is_async, throws))
    } else {
        None
    }
}

fn multi_unlabeled(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*index..)?.starts_with(b"yy") {
        *index += 2;
    } else {
        return None;
    }
    let mut params = Vec::new();
    while let Some(ty) = parse_type_optional(bytes, index) {
        note_deadline()?;
        params.push(inout_type(bytes, index, ty));
        if params.len() > 16 {
            return None;
        }
    }
    if params.len() < 2 {
        return None;
    }
    let (is_async, throws) = parse_tail(bytes, index)?;
    Some(render(path, name, &params, "()", is_async, throws))
}

fn unlabeled_param(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*index..)?.starts_with(b"yy") {
        *index += 2;
        let ty = parse_type(bytes, index)?;
        let param = inout_type(bytes, index, ty);
        let (is_async, throws) = parse_tail(bytes, index)?;
        Some(render(path, name, &[param], "()", is_async, throws))
    } else {
        None
    }
}

fn repeated_pair(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    if peek(bytes, *index, 0) != Some(b'y') || peek(bytes, *index, 1) != Some(b'S') {
        return None;
    }
    *index += 2;
    let count = parse_natural(bytes, index)?;
    if !(2..=16).contains(&count) {
        return None;
    }
    let kind = *bytes.get(*index)?;
    *index += 1;
    let ty = if kind == b'c' {
        let second = *bytes.get(*index)?;
        *index += 1;
        known_type_2(second)?.to_string()
    } else {
        known_type(kind)?.to_string()
    };
    let (is_async, throws) = parse_tail(bytes, index)?;
    let params = vec![ty.clone(); count - 1];
    Some(render(path, name, &params, &ty, is_async, throws))
}

fn result_and_params(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let result = parse_type(bytes, index)?;
    if bytes.get(*index) != Some(&b'y') {
        return None;
    }
    *index += 1;
    let mut params = Vec::new();
    while let Some(ty) = parse_type_optional(bytes, index) {
        note_deadline()?;
        params.push(inout_type(bytes, index, ty));
        if params.len() > 16 {
            return None;
        }
    }
    if params.is_empty() {
        return None;
    }
    let (is_async, throws) = parse_tail(bytes, index)?;
    Some(render(path, name, &params, &result, is_async, throws))
}

fn typed_result(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let ty = parse_type(bytes, index)?;
    if bytes.get(*index) != Some(&b'y') {
        return None;
    }
    *index += 1;
    let (is_async, throws) = parse_tail(bytes, index)?;
    Some(render(path, name, &[], &ty, is_async, throws))
}

fn multi_labeled(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let mut labels = Vec::new();
    while let Some(label) = parse_ident_optional(bytes, index) {
        note_deadline()?;
        labels.push(label);
        if labels.len() > 16 {
            return None;
        }
    }
    if labels.len() < 2 || bytes.get(*index) != Some(&b'y') {
        return None;
    }
    *index += 1;
    let mut params = Vec::new();
    for label in &labels {
        let ty = parse_type(bytes, index)?;
        params.push(format!("{label}: {}", inout_type(bytes, index, ty)));
    }
    let (is_async, throws) = parse_tail(bytes, index)?;
    Some(render(path, name, &params, "()", is_async, throws))
}

fn labeled_param(bytes: &[u8], index: &mut usize, path: &str, name: &str) -> Option<String> {
    let label = parse_ident(bytes, index)?;
    if bytes.get(*index) != Some(&b'y') {
        return None;
    }
    *index += 1;
    let ty = parse_type(bytes, index)?;
    let param = format!("{label}: {}", inout_type(bytes, index, ty));
    let (is_async, throws) = parse_tail(bytes, index)?;
    Some(render(path, name, &[param], "()", is_async, throws))
}

fn inout_type(bytes: &[u8], index: &mut usize, ty: String) -> String {
    if bytes.get(*index) == Some(&b'z') {
        *index += 1;
        format!("inout {ty}")
    } else {
        ty
    }
}

fn render(path: &str, name: &str, params: &[String], result: &str, is_async: bool, throws: bool) -> String {
    let mut text = format!("{path}.{name}({})", params.join(", "));
    if is_async {
        text.push_str(" async");
    }
    if throws {
        text.push_str(" throws");
    }
    text.push_str(" -> ");
    text.push_str(result);
    text
}

fn parse_tail(bytes: &[u8], index: &mut usize) -> Option<(bool, bool)> {
    let start = *index;
    let mut is_async = false;
    let mut throws = false;
    if peek(bytes, *index, 0) == Some(b'Y') && peek(bytes, *index, 1) == Some(b'a') {
        is_async = true;
        *index = index.checked_add(2)?;
    }
    if bytes.get(*index) == Some(&b'K') {
        throws = true;
        *index = index.checked_add(1)?;
    }
    if bytes.get(*index) != Some(&b'F') || index.checked_add(1) != Some(bytes.len()) {
        *index = start;
        return None;
    }
    *index = index.checked_add(1)?;
    Some((is_async, throws))
}

fn parse_type_optional(bytes: &[u8], index: &mut usize) -> Option<String> {
    let start = *index;
    match parse_type(bytes, index) {
        Some(text) => Some(text),
        None => {
            *index = start;
            None
        }
    }
}

fn parse_ident_optional(bytes: &[u8], index: &mut usize) -> Option<String> {
    let start = *index;
    match parse_ident(bytes, index) {
        Some(text) => Some(text),
        None => {
            *index = start;
            None
        }
    }
}

const MAX_PARSE_DEPTH: u32 = 64;

thread_local! {
    static PARSE_DEPTH: Cell<u32> = Cell::new(0);
}

struct DepthGuard;

impl DepthGuard {
    fn enter() -> Option<Self> {
        PARSE_DEPTH.with(|depth| {
            let current = depth.get();
            if current >= MAX_PARSE_DEPTH {
                None
            } else {
                depth.set(current + 1);
                Some(DepthGuard)
            }
        })
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        PARSE_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn type_boundary(bytes: &[u8], index: usize) -> bool {
    match bytes.get(index) {
        None => true,
        Some(
            b'F' | b'G' | b'S' | b'X' | b'z' | b'y' | b'_' | b't' | b'K' | b'Y' | b'c' | b'p' | b'm',
        ) => true,
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum TypeSuffix {
    Optional,
    Metatype,
    ExistentialMetatype,
    Unowned,
    Unmanaged,
    Weak,
    DynamicSelf,
    ThinMetatype,
    ThickMetatype,
    ObjcMetatype,
}

impl TypeSuffix {
    fn prefix(self) -> &'static str {
        match self {
            TypeSuffix::Optional => "Swift.Optional<",
            TypeSuffix::Unowned => "@unowned ",
            TypeSuffix::Unmanaged => "@unowned(unsafe) ",
            TypeSuffix::Weak => "@weak ",
            _ => "",
        }
    }

    fn postfix(self) -> &'static str {
        match self {
            TypeSuffix::Optional => ">",
            TypeSuffix::Metatype | TypeSuffix::ExistentialMetatype => ".Type",
            TypeSuffix::DynamicSelf => ".DynamicSelf",
            TypeSuffix::ThinMetatype => ".Type(thin)",
            TypeSuffix::ThickMetatype => ".Type(thick)",
            TypeSuffix::ObjcMetatype => ".Type(objc)",
            _ => "",
        }
    }

    fn width(self) -> usize {
        match self {
            TypeSuffix::ThinMetatype | TypeSuffix::ThickMetatype | TypeSuffix::ObjcMetatype => 3,
            TypeSuffix::Metatype => 1,
            _ => 2,
        }
    }
}

fn boundary_at(bytes: &[u8], index: usize, offset: usize) -> bool {
    match index.checked_add(offset) {
        Some(pos) => type_boundary(bytes, pos),
        None => false,
    }
}

fn parse_type(bytes: &[u8], index: &mut usize) -> Option<String> {
    parse_type_inner(bytes, index, true)
}

fn parse_type_atom(bytes: &[u8], index: &mut usize) -> Option<String> {
    parse_type_inner(bytes, index, false)
}

fn parse_type_inner(bytes: &[u8], index: &mut usize, allow_function: bool) -> Option<String> {
    let _guard = DepthGuard::enter()?;
    charge(1)?;
    if allow_function && bytes.get(*index) == Some(&b'y') {
        let saved = *index;
        *index += 1;
        if let Some(function) = try_function_tail(bytes, index, "()") {
            return apply_type_suffixes(bytes, index, function);
        }
        *index = saved;
    }
    let base = parse_base_type(bytes, index)?;
    let text = apply_type_suffixes(bytes, index, base)?;
    if allow_function {
        if let Some(function) = try_function_tail(bytes, index, &text) {
            return apply_type_suffixes(bytes, index, function);
        }
    }
    Some(text)
}

fn apply_type_suffixes(bytes: &[u8], index: &mut usize, mut base: String) -> Option<String> {
    let mut suffixes: Vec<TypeSuffix> = Vec::new();
    loop {
        charge(1)?;
        if peek(bytes, *index, 0) == Some(b'S') && peek(bytes, *index, 1) == Some(b'g') {
            if suffixes.len() >= MAX_TYPE_SUFFIXES {
                mark_halt(DecodeHalt::Work);
                return None;
            }
            *index = index.checked_add(2)?;
            suffixes.push(TypeSuffix::Optional);
            continue;
        }
        if peek(bytes, *index, 0) == Some(b'm') && boundary_at(bytes, *index, 1) {
            if suffixes.len() >= MAX_TYPE_SUFFIXES {
                mark_halt(DecodeHalt::Work);
                return None;
            }
            *index = index.checked_add(1)?;
            suffixes.push(TypeSuffix::Metatype);
            continue;
        }
        if peek(bytes, *index, 0) == Some(b'X') {
            let mark = *index;
            if let Some(suffix) = match_attribute_suffix(bytes, index) {
                if suffixes.len() >= MAX_TYPE_SUFFIXES {
                    *index = mark;
                    mark_halt(DecodeHalt::Work);
                    return None;
                }
                suffixes.push(suffix);
                continue;
            }
            *index = mark;
        }
        if peek(bytes, *index, 0) == Some(b'_') {
            let mark = *index;
            let current = render_type(base.clone(), &suffixes)?;
            if let Some(tuple) = parse_tuple_tail(bytes, index, &current) {
                base = tuple;
                suffixes.clear();
                continue;
            }
            *index = mark;
        }
        break;
    }
    render_type(base, &suffixes)
}

fn try_function_tail(bytes: &[u8], index: &mut usize, result: &str) -> Option<String> {
    let saved = *index;
    let parsed = parse_function_after_result(bytes, index, result);
    if parsed.is_none() {
        *index = saved;
    }
    parsed
}

fn parse_function_after_result(bytes: &[u8], index: &mut usize, result: &str) -> Option<String> {
    charge(1)?;
    if result.len() > MAX_TYPE_TEXT {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    let params = if bytes.get(*index) == Some(&b'y')
        && function_closer_at(bytes, (*index).checked_add(1)?)
    {
        *index += 1;
        Vec::new()
    } else if function_closer_at(bytes, *index) {
        Vec::new()
    } else if *index >= bytes.len() {
        return None;
    } else {
        vec![read_function_param(bytes, index)?]
    };
    let (is_async, throws) = consume_function_attrs(bytes, index)?;
    if bytes.get(*index) != Some(&b'c') {
        return None;
    }
    *index = index.checked_add(1)?;
    Some(render_fn_type(&params, result, is_async, throws))
}

fn read_function_param(bytes: &[u8], index: &mut usize) -> Option<String> {
    if current_halt() != DecodeHalt::None {
        return None;
    }
    let mark = *index;
    if let Some(ty) = parse_type(bytes, index) {
        let param = conv_param(bytes, index, ty);
        if function_closer_at(bytes, *index) {
            return Some(param);
        }
    }
    if current_halt() != DecodeHalt::None {
        return None;
    }
    *index = mark;
    let ty = parse_type_atom(bytes, index)?;
    let param = conv_param(bytes, index, ty);
    if function_closer_at(bytes, *index) {
        Some(param)
    } else {
        None
    }
}

fn conv_param(bytes: &[u8], index: &mut usize, ty: String) -> String {
    let ty = inout_type(bytes, index, ty);
    if bytes.get(*index) == Some(&b'h') && function_closer_at(bytes, index.saturating_add(1)) {
        *index += 1;
        format!("shared {ty}")
    } else {
        ty
    }
}

fn function_closer_at(bytes: &[u8], index: usize) -> bool {
    closer_end(bytes, index).is_some()
}

fn closer_end(bytes: &[u8], index: usize) -> Option<usize> {
    let mut cursor = index;
    if bytes.get(cursor) == Some(&b'Y') && bytes.get(cursor.checked_add(1)?) == Some(&b'a') {
        cursor = cursor.checked_add(2)?;
    }
    if bytes.get(cursor) == Some(&b'K') {
        cursor = cursor.checked_add(1)?;
    }
    if bytes.get(cursor) == Some(&b'c') {
        cursor.checked_add(1)
    } else {
        None
    }
}

fn consume_function_attrs(bytes: &[u8], index: &mut usize) -> Option<(bool, bool)> {
    let mut is_async = false;
    let mut throws = false;
    if bytes.get(*index) == Some(&b'Y') && bytes.get((*index).checked_add(1)?) == Some(&b'a') {
        is_async = true;
        *index = index.checked_add(2)?;
    }
    if bytes.get(*index) == Some(&b'K') {
        throws = true;
        *index = index.checked_add(1)?;
    }
    Some((is_async, throws))
}

fn render_fn_type(params: &[String], result: &str, is_async: bool, throws: bool) -> String {
    let mut text = format!("({})", params.join(", "));
    if is_async {
        text.push_str(" async");
    }
    if throws {
        text.push_str(" throws");
    }
    text.push_str(" -> ");
    text.push_str(result);
    text
}

fn match_attribute_suffix(bytes: &[u8], index: &mut usize) -> Option<TypeSuffix> {
    let suffix = match peek(bytes, *index, 1)? {
        b'o' if boundary_at(bytes, *index, 2) => TypeSuffix::Unowned,
        b'u' if boundary_at(bytes, *index, 2) => TypeSuffix::Unmanaged,
        b'w' if boundary_at(bytes, *index, 2) => TypeSuffix::Weak,
        b'D' if boundary_at(bytes, *index, 2) => TypeSuffix::DynamicSelf,
        b'p' if boundary_at(bytes, *index, 2) => TypeSuffix::ExistentialMetatype,
        b'M' => match peek(bytes, *index, 2)? {
            b't' if boundary_at(bytes, *index, 3) => TypeSuffix::ThinMetatype,
            b'T' if boundary_at(bytes, *index, 3) => TypeSuffix::ThickMetatype,
            b'o' if boundary_at(bytes, *index, 3) => TypeSuffix::ObjcMetatype,
            _ => return None,
        },
        _ => return None,
    };
    *index = index.checked_add(suffix.width())?;
    Some(suffix)
}

fn render_type(base: String, suffixes: &[TypeSuffix]) -> Option<String> {
    if base.len() > MAX_TYPE_TEXT {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    if suffixes.is_empty() {
        return Some(base);
    }
    let mut prefix_len = 0usize;
    let mut postfix_len = 0usize;
    for suffix in suffixes {
        prefix_len = match prefix_len.checked_add(suffix.prefix().len()) {
            Some(value) => value,
            None => {
                mark_halt(DecodeHalt::Work);
                return None;
            }
        };
        postfix_len = match postfix_len.checked_add(suffix.postfix().len()) {
            Some(value) => value,
            None => {
                mark_halt(DecodeHalt::Work);
                return None;
            }
        };
    }
    let Some(total) = prefix_len
        .checked_add(base.len())
        .and_then(|value| value.checked_add(postfix_len))
    else {
        mark_halt(DecodeHalt::Work);
        return None;
    };
    if total > MAX_TYPE_TEXT {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    let mut out = String::with_capacity(total);
    for suffix in suffixes.iter().rev() {
        out.push_str(suffix.prefix());
    }
    out.push_str(&base);
    for suffix in suffixes {
        out.push_str(suffix.postfix());
    }
    Some(out)
}

fn parse_tuple_tail(bytes: &[u8], index: &mut usize, first: &str) -> Option<String> {
    let mut parts = vec![first.to_string()];
    while bytes.get(*index) == Some(&b'_') {
        note_deadline()?;
        *index += 1;
        parts.push(parse_type(bytes, index)?);
        if parts.len() > 16 {
            return None;
        }
    }
    let after = match index.checked_add(1) {
        Some(pos) => pos,
        None => return None,
    };
    if parts.len() < 2 || bytes.get(*index) != Some(&b't') || !type_boundary(bytes, after) {
        return None;
    }
    *index = after;
    Some(format!("({})", parts.join(", ")))
}

fn parse_base_type(bytes: &[u8], index: &mut usize) -> Option<String> {
    if let Some(builtin) = parse_builtin(bytes, index) {
        return Some(builtin);
    }
    if peek(bytes, *index, 0) == Some(b'x') {
        let after = index.checked_add(1)?;
        if type_boundary(bytes, after) {
            *index = after;
            return Some("generic parameter 0".into());
        }
    }
    if bytes.get(*index) == Some(&b'q') {
        if let Some(parameter) = parse_dependent_generic(bytes, index) {
            return Some(parameter);
        }
    }
    if bytes.get(*index) == Some(&b'S') {
        if peek(bytes, *index, 1).is_some_and(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if peek(bytes, *index, 1) == Some(b'o') {
            *index = index.checked_add(2)?;
            let name = parse_ident(bytes, index)?;
            if !matches!(bytes.get(*index), Some(b'C' | b'V' | b'O')) {
                return None;
            }
            *index += 1;
            return bind_if_generic(bytes, index, format!("__C.{name}"));
        }
        if peek(bytes, *index, 1) == Some(b'C') && peek(bytes, *index, 2).is_some_and(|byte| byte.is_ascii_digit()) {
            *index = index.checked_add(2)?;
            let name = parse_ident(bytes, index)?;
            if !matches!(bytes.get(*index), Some(b'C' | b'V' | b'O' | b'P')) {
                return None;
            }
            *index += 1;
            return bind_if_generic(bytes, index, format!("Clang.{name}"));
        }
        if let Some(text) = parse_known_type(bytes, index) {
            return Some(text);
        }
    }
    if peek(bytes, *index, 0) == Some(b's') && peek(bytes, *index, 1).is_some_and(|byte| byte.is_ascii_digit()) {
        *index = index.checked_add(1)?;
        let name = parse_ident(bytes, index)?;
        if !matches!(bytes.get(*index), Some(b'C' | b'V' | b'O' | b'P')) {
            return None;
        }
        *index += 1;
        return bind_if_generic(bytes, index, format!("Swift.{name}"));
    }
    let module = parse_module(bytes, index)?;
    let name = parse_ident(bytes, index)?;
    if !matches!(bytes.get(*index), Some(b'C' | b'V' | b'O' | b'P')) {
        return None;
    }
    *index += 1;
    bind_if_generic(bytes, index, format!("{module}.{name}"))
}

fn parse_dependent_generic(bytes: &[u8], index: &mut usize) -> Option<String> {
    if bytes.get(*index) != Some(&b'q') {
        return None;
    }
    let plus1 = index.checked_add(1)?;
    let plus2 = index.checked_add(2)?;
    if bytes.get(plus1) == Some(&b'z') && type_boundary(bytes, plus2) {
        *index = plus2;
        return Some("generic parameter 0".into());
    }
    if bytes.get(plus1) == Some(&b'd') {
        return None;
    }
    let saved = *index;
    *index += 1;
    if bytes.get(*index) == Some(&b'_') {
        *index += 1;
        return Some("generic parameter 0".into());
    }
    if let Some(number) = parse_natural(bytes, index) {
        if bytes.get(*index) == Some(&b'_') {
            *index += 1;
            let ordinal = number.checked_add(1)?;
            return Some(format!("generic parameter {ordinal}"));
        }
    }
    *index = saved;
    None
}

fn parse_builtin(bytes: &[u8], index: &mut usize) -> Option<String> {
    if bytes.get(*index) != Some(&b'B') {
        return None;
    }
    let kind = *bytes.get(index.checked_add(1)?)?;
    let simple = match kind {
        b'b' => "Builtin.BridgeObject",
        b'B' => "Builtin.UnsafeValueBuffer",
        b'c' => "Builtin.RawUnsafeContinuation",
        b'D' => "Builtin.DefaultActorStorage",
        b'e' => "Builtin.Executor",
        b'd' => "Builtin.NonDefaultDistributedActorStorage",
        b'I' => "Builtin.IntLiteral",
        b'j' => "Builtin.Job",
        b'P' => "Builtin.PackIndex",
        b'O' => "Builtin.UnknownObject",
        b'o' => "Builtin.NativeObject",
        b'p' => "Builtin.RawPointer",
        b't' => "Builtin.SILToken",
        b'w' => "Builtin.Word",
        b'A' => "Builtin.ImplicitActor",
        _ => "",
    };
    if !simple.is_empty() {
        *index += 2;
        return Some(simple.to_string());
    }
    if kind == b'i' || kind == b'f' {
        *index += 2;
        let bits = parse_natural(bytes, index)?;
        if bytes.get(*index) != Some(&b'_') {
            return None;
        }
        *index += 1;
        let family = if kind == b'i' { "Int" } else { "Float" };
        return Some(format!("Builtin.{family}{bits}"));
    }
    None
}

fn parse_known_type(bytes: &[u8], index: &mut usize) -> Option<String> {
    if bytes.get(*index) != Some(&b'S') {
        return None;
    }
    let kind_at = index.checked_add(1)?;
    let kind = *bytes.get(kind_at)?;
    if kind == b'c' {
        let second_at = kind_at.checked_add(1)?;
        let second = *bytes.get(second_at)?;
        let name = known_type_2(second)?.to_string();
        *index = second_at.checked_add(1)?;
        return bind_if_generic(bytes, index, name);
    }
    let name = known_type(kind)?.to_string();
    *index = kind_at.checked_add(1)?;
    bind_if_generic(bytes, index, name)
}

fn bind_if_generic(bytes: &[u8], index: &mut usize, owner: String) -> Option<String> {
    if bytes.get(*index) != Some(&b'y') {
        return Some(owner);
    }
    let saved = *index;
    match bound_generic(bytes, index, &owner) {
        Some(text) => Some(text),
        None => {
            *index = saved;
            Some(owner)
        }
    }
}

fn bound_generic(bytes: &[u8], index: &mut usize, owner: &str) -> Option<String> {
    let saved = *index;
    let parsed = bound_generic_args(bytes, index, owner);
    if parsed.is_none() {
        *index = saved;
    }
    parsed
}

fn bound_generic_args(bytes: &[u8], index: &mut usize, owner: &str) -> Option<String> {
    if bytes.get(*index) != Some(&b'y') {
        return None;
    }
    *index += 1;
    let mut args = Vec::new();
    while bytes.get(*index) != Some(&b'G') {
        note_deadline()?;
        let before = *index;
        if bytes.get(*index) == Some(&b'_') {
            *index += 1;
        }
        args.push(parse_type(bytes, index)?);
        if *index <= before || args.len() > 16 {
            return None;
        }
    }
    if args.is_empty() {
        return None;
    }
    *index += 1;
    Some(format!("{owner}<{}>", args.join(", ")))
}

fn parse_module(bytes: &[u8], index: &mut usize) -> Option<String> {
    if peek(bytes, *index, 0) == Some(b'S') && peek(bytes, *index, 1) == Some(b'o') {
        *index = index.checked_add(2)?;
        return Some("__C".to_string());
    }
    parse_ident(bytes, index)
}

fn parse_ident(bytes: &[u8], index: &mut usize) -> Option<String> {
    let start = *index;
    let puny = if peek(bytes, *index, 0) == Some(b'0') && peek(bytes, *index, 1) == Some(b'0') {
        *index += 2;
        true
    } else {
        false
    };
    let Some(len) = parse_natural(bytes, index) else {
        *index = start;
        return None;
    };
    if puny && bytes.get(*index) == Some(&b'_') {
        *index += 1;
    }
    let Some(end) = (*index).checked_add(len) else {
        *index = start;
        return None;
    };
    if len == 0 || end > bytes.len() {
        *index = start;
        return None;
    }
    let raw = &bytes[*index..end];
    let text = if puny {
        match decode_punycode(raw) {
            Some(text) => text,
            None => {
                *index = start;
                return None;
            }
        }
    } else {
        match accept_plain_ident(raw) {
            Some(text) => text,
            None => {
                *index = start;
                return None;
            }
        }
    };
    *index = end;
    Some(text)
}

fn accept_plain_ident(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || !ident_start(raw[0]) {
        return None;
    }
    if raw.len() > MAX_NAME_UNITS {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    for (offset, byte) in raw.iter().copied().enumerate().skip(1) {
        if offset % 64 == 0 {
            charge(1)?;
        }
        if !ident_cont(byte) {
            return None;
        }
    }
    let text = std::str::from_utf8(raw).ok()?;
    if text.is_empty() { None } else { Some(text.to_string()) }
}

fn decode_punycode(raw: &[u8]) -> Option<String> {
    let (basic, encoded) = puny_sections(raw)?;
    let mut output: Vec<u32> = Vec::with_capacity(basic.len());
    for (offset, byte) in basic.iter().copied().enumerate() {
        if offset % 64 == 0 {
            charge(1)?;
        }
        output.push(u32::from(byte));
    }
    let mut pos = 0usize;
    let mut n: u32 = 128;
    let mut index: u32 = 0;
    let mut bias: u32 = 72;
    while pos < encoded.len() {
        note_deadline()?;
        let old = index;
        let mut weight: u32 = 1;
        let mut k: u32 = 36;
        loop {
            note_deadline()?;
            if pos >= encoded.len() {
                return None;
            }
            let digit = puny_digit(encoded[pos])?;
            pos += 1;
            index = index.checked_add(digit.checked_mul(weight)?)?;
            let threshold = if k <= bias {
                1
            } else if k >= bias.saturating_add(26) {
                26
            } else {
                k - bias
            };
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36 - threshold)?;
            k = k.checked_add(36)?;
        }
        let points = (output.len() as u32).checked_add(1)?;
        bias = puny_adapt(index - old, points, old == 0)?;
        n = n.checked_add(index / points)?;
        index %= points;
        if n > 0x10FFFF || (0xD800..=0xDFFF).contains(&n) {
            return None;
        }
        output.insert(index as usize, n);
        index = index.checked_add(1)?;
        if output.len() > MAX_PUNY_OUTPUT {
            mark_halt(DecodeHalt::Work);
            return None;
        }
    }
    let mut decoded = String::new();
    for (offset, scalar) in output.iter().copied().enumerate() {
        if offset % 64 == 0 {
            charge(1)?;
        }
        decoded.push(char::from_u32(scalar)?);
    }
    if decoded.is_empty() { None } else { Some(decoded) }
}

fn puny_sections(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut steps = 0usize;
    let mut cursor = raw.len();
    while cursor > 0 {
        if steps % 64 == 0 {
            charge(1)?;
        }
        steps = steps.checked_add(1)?;
        if steps > MAX_NAME_UNITS {
            mark_halt(DecodeHalt::Work);
            return None;
        }
        cursor -= 1;
        if raw[cursor] == b'_' {
            let next = cursor.checked_add(1)?;
            return accept_puny_basic(&raw[..cursor], &raw[next..]);
        }
    }
    accept_puny_basic(raw, &[])
}

fn accept_puny_basic<'a>(basic: &'a [u8], encoded: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    if basic.len() > MAX_PUNY_OUTPUT {
        mark_halt(DecodeHalt::Work);
        return None;
    }
    if basic.iter().any(|byte| !byte.is_ascii()) {
        return None;
    }
    Some((basic, encoded))
}

fn puny_digit(byte: u8) -> Option<u32> {
    match byte {
        b'a'..=b'z' => Some((byte - b'a') as u32),
        b'A'..=b'J' => Some((byte - b'A') as u32 + 26),
        _ => None,
    }
}

fn puny_adapt(mut delta: u32, points: u32, first: bool) -> Option<u32> {
    delta = if first { delta / 700 } else { delta / 2 };
    delta = delta.checked_add(delta / points)?;
    let mut k = 0u32;
    while delta > ((36 - 1) * 26) / 2 {
        note_deadline()?;
        delta /= 36 - 1;
        k = k.checked_add(36)?;
    }
    Some(k + ((36 - 1 + 1) * delta) / (delta + 38))
}

fn parse_natural(bytes: &[u8], index: &mut usize) -> Option<usize> {
    let start = *index;
    let first = bytes.get(*index).copied()?;
    if !first.is_ascii_digit() || first == b'0' {
        return None;
    }
    let mut number: usize = 0;
    let mut digits = 0usize;
    while let Some(byte) = bytes.get(*index).copied().filter(|byte| byte.is_ascii_digit()) {
        digits += 1;
        if digits > 9 {
            *index = start;
            return None;
        }
        number = match number
            .checked_mul(10)
            .and_then(|value| value.checked_add((byte - b'0') as usize))
        {
            Some(value) => value,
            None => {
                *index = start;
                return None;
            }
        };
        *index += 1;
    }
    Some(number)
}

fn known_type(kind: u8) -> Option<&'static str> {
    match kind {
        b'A' => Some("Swift.AutoreleasingUnsafeMutablePointer"),
        b'a' => Some("Swift.Array"),
        b'B' => Some("Swift.BinaryFloatingPoint"),
        b'b' => Some("Swift.Bool"),
        b'D' => Some("Swift.Dictionary"),
        b'd' => Some("Swift.Double"),
        b'E' => Some("Swift.Encodable"),
        b'e' => Some("Swift.Decodable"),
        b'F' => Some("Swift.FloatingPoint"),
        b'f' => Some("Swift.Float"),
        b'G' => Some("Swift.RandomNumberGenerator"),
        b'H' => Some("Swift.Hashable"),
        b'h' => Some("Swift.Set"),
        b'I' => Some("Swift.DefaultIndices"),
        b'i' => Some("Swift.Int"),
        b'J' => Some("Swift.Character"),
        b'j' => Some("Swift.Numeric"),
        b'K' => Some("Swift.BidirectionalCollection"),
        b'k' => Some("Swift.RandomAccessCollection"),
        b'L' => Some("Swift.Comparable"),
        b'l' => Some("Swift.Collection"),
        b'M' => Some("Swift.MutableCollection"),
        b'm' => Some("Swift.RangeReplaceableCollection"),
        b'N' => Some("Swift.ClosedRange"),
        b'n' => Some("Swift.Range"),
        b'O' => Some("Swift.ObjectIdentifier"),
        b'P' => Some("Swift.UnsafePointer"),
        b'p' => Some("Swift.UnsafeMutablePointer"),
        b'Q' => Some("Swift.Equatable"),
        b'q' => Some("Swift.Optional"),
        b'R' => Some("Swift.UnsafeBufferPointer"),
        b'r' => Some("Swift.UnsafeMutableBufferPointer"),
        b'S' => Some("Swift.String"),
        b's' => Some("Swift.Substring"),
        b'T' => Some("Swift.Sequence"),
        b't' => Some("Swift.IteratorProtocol"),
        b'U' => Some("Swift.UnsignedInteger"),
        b'u' => Some("Swift.UInt"),
        b'V' => Some("Swift.UnsafeRawPointer"),
        b'v' => Some("Swift.UnsafeMutableRawPointer"),
        b'W' => Some("Swift.UnsafeRawBufferPointer"),
        b'w' => Some("Swift.UnsafeMutableRawBufferPointer"),
        b'X' => Some("Swift.RangeExpression"),
        b'x' => Some("Swift.Strideable"),
        b'Y' => Some("Swift.RawRepresentable"),
        b'y' => Some("Swift.StringProtocol"),
        b'Z' => Some("Swift.SignedInteger"),
        b'z' => Some("Swift.BinaryInteger"),
        _ => None,
    }
}

fn known_type_2(kind: u8) -> Option<&'static str> {
    match kind {
        b'A' => Some("Swift.Actor"),
        b'C' => Some("Swift.CheckedContinuation"),
        b'c' => Some("Swift.UnsafeContinuation"),
        b'E' => Some("Swift.CancellationError"),
        b'e' => Some("Swift.UnownedSerialExecutor"),
        b'F' => Some("Swift.Executor"),
        b'f' => Some("Swift.SerialExecutor"),
        b'G' => Some("Swift.TaskGroup"),
        b'g' => Some("Swift.ThrowingTaskGroup"),
        b'I' => Some("Swift.AsyncIteratorProtocol"),
        b'i' => Some("Swift.AsyncSequence"),
        b'J' => Some("Swift.UnownedJob"),
        b'M' => Some("Swift.MainActor"),
        b'P' => Some("Swift.TaskPriority"),
        b'S' => Some("Swift.AsyncStream"),
        b's' => Some("Swift.AsyncThrowingStream"),
        b'T' => Some("Swift.Task"),
        b't' => Some("Swift.UnsafeCurrentTask"),
        _ => None,
    }
}

fn ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn ident_cont(byte: u8) -> bool {
    byte == b'_' || byte == b'$' || byte.is_ascii_alphanumeric()
}

fn seq_digit(byte: u8) -> Option<usize> {
    match byte {
        b'0'..=b'9' => Some((byte - b'0') as usize),
        b'A'..=b'Z' => Some((byte - b'A') as usize + 10),
        _ => None,
    }
}

fn standard_substitution(byte: Option<u8>) -> Option<&'static str> {
    Some(match byte? {
        b't' => "std",
        b'a' => "std::allocator",
        b'b' => "std::basic_string",
        b's' => "std::basic_string<char, std::char_traits<char>, std::allocator<char>>",
        b'i' => "std::basic_istream<char, std::char_traits<char>>",
        b'o' => "std::basic_ostream<char, std::char_traits<char>>",
        b'd' => "std::basic_iostream<char, std::char_traits<char>>",
        _ => return None,
    })
}

fn operator_spelling(code: &[u8; 2]) -> Option<&'static str> {
    Some(match code {
        b"nw" => "operator new",
        b"na" => "operator new[]",
        b"dl" => "operator delete",
        b"da" => "operator delete[]",
        b"ps" => "operator+",
        b"ng" => "operator-",
        b"ad" => "operator&",
        b"de" => "operator*",
        b"co" => "operator~",
        b"pl" => "operator+",
        b"mi" => "operator-",
        b"ml" => "operator*",
        b"dv" => "operator/",
        b"rm" => "operator%",
        b"an" => "operator&",
        b"or" => "operator|",
        b"eo" => "operator^",
        b"aS" => "operator=",
        b"pL" => "operator+=",
        b"mI" => "operator-=",
        b"mL" => "operator*=",
        b"dV" => "operator/=",
        b"rM" => "operator%=",
        b"aN" => "operator&=",
        b"oR" => "operator|=",
        b"eO" => "operator^=",
        b"ls" => "operator<<",
        b"rs" => "operator>>",
        b"lS" => "operator<<=",
        b"rS" => "operator>>=",
        b"ss" => "operator<=>",
        b"eq" => "operator==",
        b"ne" => "operator!=",
        b"lt" => "operator<",
        b"gt" => "operator>",
        b"le" => "operator<=",
        b"ge" => "operator>=",
        b"nt" => "operator!",
        b"aa" => "operator&&",
        b"oo" => "operator||",
        b"pp" => "operator++",
        b"mm" => "operator--",
        b"cm" => "operator,",
        b"pm" => "operator->*",
        b"pt" => "operator->",
        b"cl" => "operator()",
        b"ix" => "operator[]",
        b"qu" => "operator?",
        b"aw" => "operator co_await",
        _ => return None,
    })
}

/// Demangle one Itanium C++ ABI symbol. `None` means the text was not decoded.
pub fn demangle_itanium(symbol: &str) -> Option<String> {
    let symbol = linkage_name(symbol);
    let bytes = symbol.strip_prefix("_Z")?.as_bytes();
    let mut parser = Itanium { bytes, index: 0, subs: Vec::new(), comps: Vec::new(), depth: 0, units: 0 };
    if bytes.first() == Some(&b'T')
        || bytes.starts_with(b"GV")
        || bytes.starts_with(b"GR")
        || bytes.starts_with(b"GTt")
    {
        if let Some(text) = parser.special_name() {
            return Some(text);
        }
        if current_halt() != DecodeHalt::None {
            return None;
        }
        parser.reset();
    }
    parser.encoding()
}

const MAX_NESTED_COMPONENTS: usize = 512;
const MAX_NAME_UNITS: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct NameQualifiers {
    constant: bool,
    volatile: bool,
    restrict: bool,
    reference: NameRef,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NameRef {
    None,
    LValue,
    RValue,
}

impl NameQualifiers {
    fn bare() -> Self {
        Self {
            constant: false,
            volatile: false,
            restrict: false,
            reference: NameRef::None,
        }
    }

    fn append(self, text: &mut String) {
        if self.constant {
            text.push_str(" const");
        }
        if self.volatile {
            text.push_str(" volatile");
        }
        if self.restrict {
            text.push_str(" restrict");
        }
        match self.reference {
            NameRef::LValue => text.push_str(" &"),
            NameRef::RValue => text.push_str(" &&"),
            NameRef::None => {}
        }
    }
}

enum ItaniumSub {
    Text(String),
    Range(u32, u32),
}

struct Itanium<'a> {
    bytes: &'a [u8],
    index: usize,
    subs: Vec<ItaniumSub>,
    comps: Vec<String>,
    depth: u32,
    units: usize,
}

impl<'a> Itanium<'a> {
    fn reset(&mut self) {
        self.index = 0;
        self.subs.clear();
        self.comps.clear();
        self.depth = 0;
        self.units = 0;
    }

    fn special_name(&mut self) -> Option<String> {
        note_deadline()?;
        if self.bytes.starts_with(b"GTt") {
            return self.transaction_clone();
        }
        if self.bytes.starts_with(b"GR") {
            return self.reference_temporary();
        }
        if self.bytes.starts_with(b"GV") {
            self.index = 2;
            let body = self.encoding()?;
            self.charge(body.len())?;
            return Some(format!("guard variable for {body}"));
        }
        if self.bytes.first() == Some(&b'T') {
            if let Some(text) = self.table_special() {
                return Some(text);
            }
            if current_halt() != DecodeHalt::None {
                return None;
            }
            self.reset();
            return self.thunk();
        }
        None
    }

    fn table_special(&mut self) -> Option<String> {
        let kind = peek(self.bytes, 0, 1)?;
        let label = match (self.bytes.first().copied(), kind) {
            (Some(b'T'), b'V') => "vtable for",
            (Some(b'T'), b'T') => "VTT for",
            (Some(b'T'), b'I') => "typeinfo for",
            (Some(b'T'), b'S') => "typeinfo name for",
            _ => return None,
        };
        self.index = 2;
        let ty = self.ty()?;
        if self.index != self.bytes.len() || current_halt() != DecodeHalt::None {
            return None;
        }
        self.charge(ty.len())?;
        Some(format!("{label} {ty}"))
    }

    fn transaction_clone(&mut self) -> Option<String> {
        self.index = 3;
        let body = self.encoding()?;
        if self.index != self.bytes.len() || current_halt() != DecodeHalt::None {
            return None;
        }
        self.charge(body.len())?;
        Some(format!("transaction clone for {body}"))
    }

    fn reference_temporary(&mut self) -> Option<String> {
        self.index = 2;
        let (name, quals) = self.encoding_name()?;
        let seq = if self.eat(b'_') {
            None
        } else {
            let number = self.seq_number()?;
            if !self.eat(b'_') {
                return None;
            }
            Some(number)
        };
        if self.index != self.bytes.len() || current_halt() != DecodeHalt::None {
            return None;
        }
        let mut text = match seq {
            None => format!("reference temporary for {name}"),
            Some(number) => format!("reference temporary #{number} for {name}"),
        };
        quals.append(&mut text);
        self.charge(text.len())?;
        Some(text)
    }

    fn seq_number(&mut self) -> Option<usize> {
        let mut number: usize = 0;
        let mut digits = 0usize;
        while let Some(value) = self.bytes.get(self.index).copied().and_then(seq_digit) {
            note_deadline()?;
            if digits >= 12 {
                return None;
            }
            number = number.checked_mul(36)?.checked_add(value)?;
            self.index += 1;
            digits += 1;
        }
        if digits == 0 { None } else { Some(number) }
    }

    fn thunk(&mut self) -> Option<String> {
        note_deadline()?;
        if self.bytes.first() != Some(&b'T') {
            return None;
        }
        let covariant = peek(self.bytes, 0, 1) == Some(b'c');
        self.index = if covariant { 2 } else { 1 };
        let virtual_offset = peek(self.bytes, self.index, 0) == Some(b'v');
        self.call_offset()?;
        if covariant {
            self.call_offset()?;
        }
        let body = self.encoding()?;
        let label = if covariant {
            "covariant thunk to"
        } else if virtual_offset {
            "virtual thunk to"
        } else {
            "non-virtual thunk to"
        };
        self.charge(body.len())?;
        Some(format!("{label} {body}"))
    }

    fn call_offset(&mut self) -> Option<()> {
        note_deadline()?;
        let kind = peek(self.bytes, self.index, 0)?;
        if kind != b'h' && kind != b'v' {
            return None;
        }
        self.index = self.index.checked_add(1)?;
        self.offset_number()?;
        if kind == b'v' {
            if !self.eat(b'_') {
                return None;
            }
            self.offset_number()?;
        }
        if self.eat(b'_') { Some(()) } else { None }
    }

    fn offset_number(&mut self) -> Option<()> {
        let _negative = self.eat(b'n');
        let mut digits = 0usize;
        while peek(self.bytes, self.index, 0).is_some_and(|byte| byte.is_ascii_digit()) {
            note_deadline()?;
            digits = digits.checked_add(1)?;
            if digits > 9 {
                return None;
            }
            self.index = self.index.checked_add(1)?;
        }
        if digits == 0 { None } else { Some(()) }
    }

    fn encoding(&mut self) -> Option<String> {
        let (name, quals) = self.encoding_name()?;
        if self.index >= self.bytes.len() {
            let mut text = name;
            quals.append(&mut text);
            return Some(text);
        }
        let params = self.params()?;
        if self.index != self.bytes.len() || current_halt() != DecodeHalt::None {
            return None;
        }
        let mut text = format!("{name}{params}");
        quals.append(&mut text);
        Some(text)
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn charge(&mut self, amount: usize) -> Option<()> {
        self.units = self.units.checked_add(amount)?;
        if self.units > MAX_NAME_UNITS { None } else { Some(()) }
    }

    fn materialize(&mut self, start: usize, end: usize) -> Option<String> {
        if start >= end || end > self.comps.len() {
            return None;
        }
        let count = end - start;
        let mut out = String::new();
        for offset in 0..count {
            note_deadline()?;
            if offset > 0 {
                self.charge(2)?;
                out.push_str("::");
            }
            let part_len = self.comps[start + offset].len();
            self.charge(part_len)?;
            out.push_str(&self.comps[start + offset]);
        }
        Some(out)
    }

    fn local_name(&mut self) -> Option<String> {
        note_deadline()?;
        if self.depth >= MAX_PARSE_DEPTH {
            return None;
        }
        if !self.eat(b'Z') {
            return None;
        }
        self.depth += 1;
        let encoding = self.function_encoding();
        self.depth -= 1;
        let encoding = encoding?;
        if !self.eat(b'E') {
            return None;
        }
        let text = if self.at_string_literal() {
            self.index += 1;
            self.optional_discriminator()?;
            format!("{encoding}::string literal")
        } else {
            let entity = self.local_entity()?;
            self.optional_discriminator()?;
            format!("{encoding}::{entity}")
        };
        self.charge(text.len())?;
        Some(text)
    }

    fn at_string_literal(&self) -> bool {
        if self.bytes.get(self.index) != Some(&b's') {
            return false;
        }
        match self.index.checked_add(1).and_then(|pos| self.bytes.get(pos)).copied() {
            None | Some(b'_') => true,
            _ => false,
        }
    }

    fn function_encoding(&mut self) -> Option<String> {
        let (name, quals) = self.encoding_name()?;
        let mut text = name;
        if self.bytes.get(self.index) != Some(&b'E') {
            let params = self.params_until(b'E')?;
            text.push_str(&params);
        }
        quals.append(&mut text);
        self.charge(text.len())?;
        Some(text)
    }

    fn params_until(&mut self, stop: u8) -> Option<String> {
        note_deadline()?;
        let next = self.index.checked_add(1)?;
        if self.bytes.get(self.index) == Some(&b'v') && self.bytes.get(next) == Some(&stop) {
            self.index = next;
            return Some("()".into());
        }
        let mut params = Vec::new();
        while self.bytes.get(self.index) != Some(&stop) {
            note_deadline()?;
            if self.index >= self.bytes.len() {
                return None;
            }
            let before = self.index;
            params.push(self.ty()?);
            if self.index <= before || params.len() > MAX_NESTED_COMPONENTS {
                return None;
            }
        }
        if params.is_empty() {
            return None;
        }
        Some(format!("({})", params.join(", ")))
    }

    fn local_entity(&mut self) -> Option<String> {
        let start = self.index;
        let (mut name, quals) = self.encoding_name()?;
        if quals.constant || self.index <= start {
            return None;
        }
        quals.append(&mut name);
        Some(name)
    }

    fn optional_discriminator(&mut self) -> Option<()> {
        if self.bytes.get(self.index) != Some(&b'_') {
            return Some(());
        }
        let rest = self.bytes.get(self.index..)?;
        if rest.len() >= 3 && rest[1] == b'_' {
            let mut cursor = 2usize;
            if !rest.get(cursor).is_some_and(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let mut width = 0usize;
            while rest.get(cursor).is_some_and(|byte| byte.is_ascii_digit()) {
                note_deadline()?;
                width += 1;
                if width > 9 {
                    return None;
                }
                cursor += 1;
            }
            if rest.get(cursor) != Some(&b'_') {
                return None;
            }
            let advance = cursor.checked_add(1)?;
            self.index = self.index.checked_add(advance)?;
            return Some(());
        }
        let single = rest.len() >= 2
            && rest[1].is_ascii_digit()
            && (rest.len() == 2 || !rest[2].is_ascii_digit());
        if single {
            self.index = self.index.checked_add(2)?;
            return Some(());
        }
        None
    }

    fn encoding_name(&mut self) -> Option<(String, NameQualifiers)> {
        if self.bytes.get(self.index) == Some(&b'Z') {
            let text = self.local_name()?;
            return Some((text, NameQualifiers::bare()));
        }
        if self.eat(b'N') {
            let quals = self.nested_name_qualifiers();
            let start = self.comps.len();
            let mut count = 0usize;
            while !self.eat(b'E') {
                note_deadline()?;
                if count >= MAX_NESTED_COMPONENTS || self.comps.len() >= MAX_NESTED_COMPONENTS {
                    return None;
                }
                let before = self.index;
                let piece = self.nested_component(start)?;
                if self.index <= before {
                    return None;
                }
                self.charge(piece.len())?;
                self.comps.push(piece);
                count += 1;
                self.subs.push(ItaniumSub::Range(start as u32, self.comps.len() as u32));
            }
            if count == 0 {
                return None;
            }
            let name = self.materialize(start, self.comps.len())?;
            Some((name, quals))
        } else {
            let name = self.unqualified()?;
            self.charge(name.len())?;
            self.subs.push(ItaniumSub::Text(name.clone()));
            Some((name, NameQualifiers::bare()))
        }
    }

    fn nested_name_qualifiers(&mut self) -> NameQualifiers {
        let mut quals = NameQualifiers::bare();
        if self.eat(b'r') {
            quals.restrict = true;
        }
        if self.eat(b'V') {
            quals.volatile = true;
        }
        if self.eat(b'K') {
            quals.constant = true;
        }
        if self.eat(b'R') {
            quals.reference = NameRef::LValue;
        } else if self.eat(b'O') {
            quals.reference = NameRef::RValue;
        }
        quals
    }

    fn nested_component(&mut self, start: usize) -> Option<String> {
        if self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            let name = self.source_name()?;
            if self.eat(b'I') {
                let args = self.template_args()?;
                return Some(format!("{name}<{args}>"));
            }
            return Some(name);
        }
        if self.eat(b'C') {
            let kind = *self.bytes.get(self.index)?;
            if !matches!(kind, b'1' | b'2' | b'3') {
                return None;
            }
            self.index += 1;
            return self.comps[start..].last().cloned();
        }
        if self.eat(b'D') {
            let kind = *self.bytes.get(self.index)?;
            if !matches!(kind, b'0' | b'1' | b'2') {
                return None;
            }
            self.index += 1;
            let class_name = self.comps[start..].last()?;
            return Some(format!("~{class_name}"));
        }
        if self.bytes.get(self.index) == Some(&b'S') {
            let name = self.substitution()?;
            if self.eat(b'I') {
                let args = self.template_args()?;
                return Some(format!("{name}<{args}>"));
            }
            return Some(name);
        }
        let name = self.operator_name()?;
        if self.eat(b'I') {
            let args = self.template_args()?;
            return Some(format!("{name}<{args}>"));
        }
        Some(name)
    }

    fn unqualified(&mut self) -> Option<String> {
        self.unqualified_limited(0)
    }

    fn unqualified_limited(&mut self, depth: u32) -> Option<String> {
        if depth > MAX_PARSE_DEPTH {
            return None;
        }
        if self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            let name = self.source_name()?;
            if self.eat(b'I') {
                let args = self.template_args()?;
                return Some(format!("{name}<{args}>"));
            }
            return Some(name);
        }
        // `St` plus one unqualified name is `std::name` and does not need `N...E`.
        if peek(self.bytes, self.index, 0) == Some(b'S') && peek(self.bytes, self.index, 1) == Some(b't') {
            let saved = self.index;
            self.index += 2;
            if self.unqualified_follows() {
                let name = self.unqualified_limited(depth + 1)?;
                return Some(format!("std::{name}"));
            }
            self.index = saved;
        }
        if self.bytes.get(self.index) == Some(&b'S') {
            let name = self.substitution()?;
            if self.eat(b'I') {
                let args = self.template_args()?;
                return Some(format!("{name}<{args}>"));
            }
            return Some(name);
        }
        let name = self.operator_name()?;
        if self.eat(b'I') {
            let args = self.template_args()?;
            return Some(format!("{name}<{args}>"));
        }
        Some(name)
    }

    fn unqualified_follows(&self) -> bool {
        let Some(rest) = self.bytes.get(self.index..) else {
            return false;
        };
        if rest.first().is_some_and(|byte| byte.is_ascii_digit()) {
            return true;
        }
        if rest.len() >= 2 {
            let code = [rest[0], rest[1]];
            if &code == b"cv" || &code == b"li" || operator_spelling(&code).is_some() {
                return true;
            }
        }
        rest.first() == Some(&b'v') && rest.get(1).is_some_and(|byte| byte.is_ascii_digit())
    }

    fn operator_name(&mut self) -> Option<String> {
        let saved = self.index;
        if let Some(rest) = self.bytes.get(self.index..).filter(|rest| rest.len() >= 2) {
            let code = [rest[0], rest[1]];
            if &code == b"cv" {
                self.index += 2;
                let ty = self.ty()?;
                return Some(format!("operator {ty}"));
            }
            if &code == b"li" {
                self.index += 2;
                let name = self.source_name()?;
                return Some(format!("operator\"\" {name}"));
            }
            if let Some(spelling) = operator_spelling(&code) {
                self.index += 2;
                return Some(spelling.to_string());
            }
        }
        if peek(self.bytes, self.index, 0) == Some(b'v') && peek(self.bytes, self.index, 1).is_some_and(|byte| byte.is_ascii_digit()) {
            self.index += 2;
            let name = match self.source_name() {
                Some(name) => name,
                None => {
                    self.index = saved;
                    return None;
                }
            };
            return Some(format!("operator {name}"));
        }
        self.index = saved;
        None
    }

    fn template_args(&mut self) -> Option<String> {
        let mut args = Vec::new();
        while !self.eat(b'E') {
            note_deadline()?;
            let before = self.index;
            args.push(self.ty()?);
            if self.index <= before || args.len() > 16 {
                return None;
            }
        }
        if args.is_empty() {
            return None;
        }
        Some(args.join(", "))
    }

    fn substitution(&mut self) -> Option<String> {
        if !self.eat(b'S') {
            return None;
        }
        if self.eat(b'_') {
            return self.sub_at(0);
        }
        if let Some(text) = standard_substitution(self.bytes.get(self.index).copied()) {
            self.index += 1;
            self.charge(text.len())?;
            return Some(text.to_string());
        }
        let mut number: usize = 0;
        let mut digits = 0usize;
        let mut leading_zero = false;
        loop {
            note_deadline()?;
            let Some(value) = self.bytes.get(self.index).copied().and_then(seq_digit) else {
                break;
            };
            if digits == 0 && value == 0 {
                leading_zero = true;
            } else if leading_zero {
                return None;
            }
            if digits >= 12 {
                return None;
            }
            number = number.checked_mul(36)?.checked_add(value)?;
            self.index += 1;
            digits += 1;
        }
        if digits == 0 || !self.eat(b'_') {
            return None;
        }
        let slot = number.checked_add(1)?;
        self.sub_at(slot)
    }

    fn sub_at(&mut self, slot: usize) -> Option<String> {
        let picked = match self.subs.get(slot)? {
            ItaniumSub::Text(text) => ItaniumSub::Text(text.clone()),
            ItaniumSub::Range(start, end) => ItaniumSub::Range(*start, *end),
        };
        match picked {
            ItaniumSub::Text(text) => {
                self.charge(text.len())?;
                Some(text)
            }
            ItaniumSub::Range(start, end) => self.materialize(start as usize, end as usize),
        }
    }

    fn source_name(&mut self) -> Option<String> {
        let mut length: usize = 0;
        if !self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            return None;
        }
        while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            note_deadline()?;
            length = length
                .checked_mul(10)?
                .checked_add((self.bytes[self.index] - b'0') as usize)?;
            self.index += 1;
            if length > MAX_NAME_UNITS {
                return None;
            }
        }
        if length == 0 {
            return None;
        }
        let end = self.index.checked_add(length)?;
        if end > self.bytes.len() {
            return None;
        }
        let mut cursor = self.index;
        while cursor < end {
            note_deadline()?;
            cursor = cursor.saturating_add(256).min(end);
        }
        let text = std::str::from_utf8(&self.bytes[self.index..end]).ok()?.to_string();
        self.index = end;
        Some(text)
    }

    fn params(&mut self) -> Option<String> {
        if self.index >= self.bytes.len() {
            return None;
        }
        if self.eat(b'v') && self.index == self.bytes.len() {
            return Some("()".into());
        }
        let mut params = Vec::new();
        while self.index < self.bytes.len() {
            note_deadline()?;
            let before = self.index;
            params.push(self.ty()?);
            if self.index <= before || params.len() > MAX_NESTED_COMPONENTS {
                return None;
            }
        }
        Some(format!("({})", params.join(", ")))
    }

    fn ty(&mut self) -> Option<String> {
        note_deadline()?;
        if self.depth >= MAX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        let parsed = self.ty_at_depth();
        self.depth -= 1;
        parsed
    }

    fn ty_at_depth(&mut self) -> Option<String> {
        if self.eat(b'P') {
            let inner = self.ty()?;
            return Some(format!("{inner}*"));
        }
        if self.eat(b'R') {
            let inner = self.ty()?;
            return Some(format!("{inner}&"));
        }
        if self.eat(b'O') {
            let inner = self.ty()?;
            return Some(format!("{inner}&&"));
        }
        if self.eat(b'K') {
            let inner = self.ty()?;
            return Some(format!("{inner} const"));
        }
        if self.eat(b'V') {
            let inner = self.ty()?;
            return Some(format!("{inner} volatile"));
        }
        if self.bytes.get(self.index) == Some(&b'N') {
            let (mut name, quals) = self.encoding_name()?;
            quals.append(&mut name);
            return Some(name);
        }
        let builtin = match self.bytes.get(self.index).copied() {
            Some(b'v') => "void",
            Some(b'b') => "bool",
            Some(b'c') => "char",
            Some(b'a') => "signed char",
            Some(b'h') => "unsigned char",
            Some(b's') => "short",
            Some(b't') => "unsigned short",
            Some(b'i') => "int",
            Some(b'j') => "unsigned int",
            Some(b'l') => "long",
            Some(b'm') => "unsigned long",
            Some(b'x') => "long long",
            Some(b'y') => "unsigned long long",
            Some(b'f') => "float",
            Some(b'd') => "double",
            Some(b'e') => "long double",
            Some(b'w') => "wchar_t",
            _ => "",
        };
        if !builtin.is_empty() {
            self.index += 1;
            return Some(builtin.to_string());
        }
        if self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) || self.bytes.get(self.index) == Some(&b'S')
        {
            return self.unqualified();
        }
        None
    }
}

/// Demangle one Windows decorated C++ name. `None` means it was not decoded.
pub fn demangle_msvc(symbol: &str) -> Option<String> {
    let bytes = symbol.strip_prefix('?')?.as_bytes();
    let mut index = 0usize;
    let mut parts = Vec::new();
    loop {
        if parts.len() >= MAX_NESTED_COMPONENTS {
            return None;
        }
        let start = index;
        while index < bytes.len() && bytes[index] != b'@' {
            if index.saturating_sub(start) >= MAX_NAME_UNITS {
                return None;
            }
            note_deadline()?;
            index = index.checked_add(1)?;
        }
        if index == start || index >= bytes.len() {
            return None;
        }
        if index - start > MAX_NAME_UNITS {
            return None;
        }
        let piece = std::str::from_utf8(&bytes[start..index]).ok()?.to_string();
        parts.push(piece);
        index += 1;
        if bytes.get(index) == Some(&b'@') {
            index += 1;
            break;
        }
    }
    if parts.is_empty() {
        return None;
    }
    let function = parts[0].clone();
    let mut scopes = parts[1..].to_vec();
    scopes.reverse();
    let qualified = if scopes.is_empty() {
        function.clone()
    } else {
        format!("{}::{function}", scopes.join("::"))
    };
    let saved = index;
    if let Some(text) = msvc_function(bytes, &mut index, &qualified) {
        return Some(text);
    }
    index = saved;
    msvc_variable(bytes, &mut index, &qualified)
}

fn msvc_function(bytes: &[u8], index: &mut usize, qualified: &str) -> Option<String> {
    let (access, convention, ptr64, this_cv, unaligned) = msvc_convention(bytes, index)?;
    let ret = msvc_type(bytes, index, 0)?;
    let mut params = Vec::new();
    if peek(bytes, *index, 0) == Some(b'X') && peek(bytes, *index, 1) == Some(b'Z') {
        *index += 2;
        params.push("void".to_string());
    } else {
        while bytes.get(*index) != Some(&b'Z') {
            note_deadline()?;
            if bytes.get(*index) == Some(&b'@') {
                *index += 1;
                continue;
            }
            let before = *index;
            params.push(msvc_type(bytes, index, 0)?);
            if *index <= before || params.len() > 32 {
                return None;
            }
        }
        if bytes.get(*index) != Some(&b'Z') {
            return None;
        }
        *index += 1;
    }
    if *index != bytes.len() || params.is_empty() {
        return None;
    }
    let mut text = String::new();
    if let Some(access) = access {
        text.push_str(access);
        text.push(' ');
    }
    text.push_str(&ret);
    text.push(' ');
    text.push_str(convention);
    text.push(' ');
    text.push_str(qualified);
    text.push('(');
    text.push_str(&params.join(", "));
    text.push(')');
    text.push_str(this_cv);
    if unaligned {
        text.push_str(" __unaligned");
    }
    if ptr64 {
        text.push_str(" __ptr64");
    }
    Some(text)
}

fn msvc_variable(bytes: &[u8], index: &mut usize, qualified: &str) -> Option<String> {
    let storage = *bytes.get(*index)?;
    let prefix = match storage {
        b'0' => "private: static ",
        b'1' => "protected: static ",
        b'2' => "public: static ",
        b'3' | b'4' | b'5' => "",
        _ => return None,
    };
    *index += 1;
    let ty = msvc_type(bytes, index, 0)?;
    let cv = match bytes.get(*index).copied() {
        Some(b'A') => "",
        Some(b'B') => " const",
        Some(b'C') => " volatile",
        Some(b'D') => " const volatile",
        _ => return None,
    };
    *index += 1;
    if *index != bytes.len() {
        return None;
    }
    Some(format!("{prefix}{ty}{cv} {qualified}"))
}

fn msvc_convention(
    bytes: &[u8],
    index: &mut usize,
) -> Option<(Option<&'static str>, &'static str, bool, &'static str, bool)> {
    let class = *bytes.get(*index)?;
    let (access, skip_this) = match class {
        b'A' | b'B' => (Some("private:"), false),
        b'C' | b'D' => (Some("private: static"), true),
        b'E' | b'F' => (Some("private: virtual"), false),
        b'I' | b'J' => (Some("protected:"), false),
        b'K' | b'L' => (Some("protected: static"), true),
        b'M' | b'N' => (Some("protected: virtual"), false),
        b'Q' | b'R' => (Some("public:"), false),
        b'S' | b'T' => (Some("public: static"), true),
        b'U' | b'V' => (Some("public: virtual"), false),
        b'Y' | b'Z' => (None, true),
        _ => return None,
    };
    *index = index.checked_add(1)?;
    let mut ptr64 = false;
    let mut unaligned = false;
    let this_cv = if skip_this {
        ""
    } else {
        if bytes.get(*index) == Some(&b'E') {
            ptr64 = true;
            *index += 1;
        }
        if bytes.get(*index) == Some(&b'I') {
            *index += 1;
        }
        if bytes.get(*index) == Some(&b'F') {
            unaligned = true;
            *index += 1;
        }
        if bytes.get(*index) == Some(&b'G') || bytes.get(*index) == Some(&b'H') {
            *index += 1;
        }
        match bytes.get(*index).copied() {
            Some(b'A') => "",
            Some(b'B') => " const",
            Some(b'C') => " volatile",
            Some(b'D') => " const volatile",
            _ => return None,
        }
    };
    if !skip_this {
        *index = index.checked_add(1)?;
    }
    let convention = match bytes.get(*index).copied() {
        Some(b'A' | b'B') => "__cdecl",
        Some(b'C' | b'D') => "__pascal",
        Some(b'E' | b'F') => "__thiscall",
        Some(b'G' | b'H') => "__stdcall",
        Some(b'I' | b'J') => "__fastcall",
        Some(b'M' | b'N') => "__clrcall",
        Some(b'Q') => "__vectorcall",
        _ => return None,
    };
    *index = index.checked_add(1)?;
    Some((access, convention, ptr64, this_cv, unaligned))
}

fn msvc_type(bytes: &[u8], index: &mut usize, depth: u32) -> Option<String> {
    note_deadline()?;
    if depth >= MAX_PARSE_DEPTH {
        return None;
    }
    if bytes.get(*index..).is_some_and(|rest| rest.starts_with(b"$$Q")) {
        *index += 3;
        return msvc_pointer(bytes, index, depth, "", "&&");
    }
    if bytes.get(*index..).is_some_and(|rest| rest.starts_with(b"$$R")) {
        *index += 3;
        return msvc_pointer(bytes, index, depth, "volatile", "&&");
    }
    match bytes.get(*index).copied() {
        Some(b'P') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "", "*");
        }
        Some(b'Q') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "const", "*");
        }
        Some(b'R') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "volatile", "*");
        }
        Some(b'S') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "const volatile", "*");
        }
        Some(b'A') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "", "&");
        }
        Some(b'B') => {
            *index += 1;
            return msvc_pointer(bytes, index, depth, "volatile", "&");
        }
        _ => {}
    }
    if bytes.get(*index) == Some(&b'_') {
        if peek(bytes, *index, 1) == Some(b'O') {
            *index += 2;
            let cv = msvc_pointee_cv(bytes, index)?;
            let inner = msvc_type(bytes, index, depth + 1)?;
            return Some(format!("{inner}{cv} []"));
        }
        *index += 1;
        let kind = *bytes.get(*index)?;
        *index += 1;
        return Some(
            match kind {
                b'D' => "__int8",
                b'E' => "unsigned __int8",
                b'F' => "__int16",
                b'G' => "unsigned __int16",
                b'H' => "__int32",
                b'I' => "unsigned __int32",
                b'J' => "__int64",
                b'K' => "unsigned __int64",
                b'L' => "__int128",
                b'M' => "unsigned __int128",
                b'N' => "bool",
                b'Q' => "char8_t",
                b'S' => "char16_t",
                b'U' => "char32_t",
                b'W' => "wchar_t",
                _ => return None,
            }
            .to_string(),
        );
    }
    let kind = *bytes.get(*index)?;
    *index += 1;
    Some(
        match kind {
            b'X' => "void",
            b'D' => "char",
            b'C' => "signed char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            _ => return None,
        }
        .to_string(),
    )
}

fn msvc_pointer(bytes: &[u8], index: &mut usize, depth: u32, pointer_cv: &str, sigil: &str) -> Option<String> {
    let mut ptr64 = false;
    let mut unaligned = false;
    for _ in 0..4 {
        match bytes.get(*index).copied() {
            Some(b'E') => {
                ptr64 = true;
                *index += 1;
            }
            Some(b'F') => {
                unaligned = true;
                *index += 1;
            }
            _ => break,
        }
    }
    let pointee_cv = msvc_pointee_cv(bytes, index)?;
    let inner = msvc_type(bytes, index, depth + 1)?;
    let mut text = format!("{inner}{pointee_cv} {sigil}");
    if !pointer_cv.is_empty() {
        text.push(' ');
        text.push_str(pointer_cv);
    }
    if unaligned {
        text.push_str(" __unaligned");
    }
    if ptr64 {
        text.push_str(" __ptr64");
    }
    Some(text)
}

fn msvc_pointee_cv(bytes: &[u8], index: &mut usize) -> Option<&'static str> {
    let cv = match bytes.get(*index).copied() {
        Some(b'A') => "",
        Some(b'B') => " const",
        Some(b'C') => " volatile",
        Some(b'D') => " const volatile",
        _ => return None,
    };
    *index += 1;
    Some(cv)
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn s(value: &str) -> Json {
    Json::Str(value.to_string())
}
