//! Local readers for artifact-format observations.
#![allow(dead_code)]

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[path = "artifact_formats/inventory.rs"]
mod inventory;
#[path = "artifact_formats/compression.rs"]
pub(crate) mod compression;
#[path = "artifact_formats/pyinstaller.rs"]
mod pyinstaller;
#[path = "artifact_formats/unity.rs"]
mod unity;
#[path = "artifact_formats/ntfs.rs"]
mod ntfs;
#[path = "artifact_formats/deno.rs"]
mod deno;
#[path = "artifact_formats/evm.rs"]
mod evm;
#[path = "artifact_formats/go.rs"]
mod go;
#[path = "artifact_formats/rsrc_container.rs"]
mod rsrc_container;

pub const TOOLS: &[&str] = &[
    "extract_artifact",
    "inspect_artifact",
    "inspect_go_binary",
    "identify_flutter_build",
    "inspect_evm_interface",
    "inspect_labview_artifact",
];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "extract_artifact" => extract_artifact(args),
        "inspect_artifact" => inspect_artifact(args),
        "inspect_go_binary" => go::inspect(args),
        "identify_flutter_build" => identify_flutter_build(args),
        "inspect_evm_interface" => inspect_evm_interface(args),
        "inspect_labview_artifact" => rsrc_container::inspect(args),
        _ => Err(format!("Unknown artifact-format tool {tool}")),
    }
}

/// Resolve complete Evidence retained by artifact-format readers that expose
/// summary receipts. The view lane uses this adapter so it does not need to
/// know which private reader owns a particular record.
pub(crate) fn retained_evidence_by_id(id: &str) -> Result<Json, String> {
    go::retained_evidence_by_id(id)
        .or_else(|_| evm::retained_evidence_by_id(id))
        .or_else(|_| rsrc_container::retained_evidence_by_id(id))
}

pub(crate) fn retained_labview_evidence(id: &str) -> Option<Json> {
    rsrc_container::retained_labview_evidence(id)
}

pub(crate) fn gzip_bounded(encoded: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    compression::gzip_decode_bounded(encoded, limit)
}

pub(crate) fn xz_bounded(encoded: &[u8], limit: usize, dict_max: u64) -> Result<Vec<u8>, String> {
    compression::decode_xz_allowance(encoded, limit, dict_max)
}

pub(crate) fn zstd_bounded(encoded: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    compression::decode_zstd_bounded(encoded, limit)
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn text(value: &str) -> Json {
    Str(value.to_string())
}

fn integer(value: usize) -> Json {
    Num(value.to_string())
}

fn strings(values: impl IntoIterator<Item = String>) -> Json {
    Arr(values.into_iter().map(Json::Str).collect())
}

fn structured_error(code: &str, category: &str, message: &str, retryable: bool, details: Option<Json>) -> String {
    structured_error_with_action(code, category, message, message, retryable, details)
}

fn structured_error_with_action(
    code: &str,
    category: &str,
    message: &str,
    remediation: &str,
    retryable: bool,
    details: Option<Json>,
) -> String {
    let mut error = vec![
        ("code", text(code)),
        ("category", text(category)),
        ("message", text(message)),
        ("retryable", Bool(retryable)),
        ("remediation", object(vec![("action", text(remediation))])),
    ];
    if let Some(details) = details { error.push(("details", details)); }
    object(vec![("error", object(error))]).string()
}

fn optional_text(value: Option<&str>) -> Json {
    value.map(text).unwrap_or(Null)
}

fn field_text<'a>(args: &'a Json, key: &str) -> Result<&'a str, String> {
    args.get(key)?.text()
}

fn optional_number(args: &Json, key: &str, default: usize) -> Result<usize, String> {
    match args.get(key) {
        Err(_) => Ok(default),
        Ok(Num(value)) => value.parse::<usize>().map_err(|_| format!("{key} must be a positive integer")),
        Ok(_) => Err(format!("{key} must be a positive integer")),
    }
}

fn optional_string<'a>(args: &'a Json, key: &str) -> Option<&'a str> {
    args.get(key).ok().and_then(|value| value.text().ok())
}

fn parameter_copy(args: &Json, omit: &[&str]) -> Json {
    match args {
        Obj(fields) => Obj(fields.iter().filter(|(key, _)| !omit.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone())).collect()),
        _ => Obj(crate::JsonObject::new()),
    }
}

fn read_regular_file(path: &str, maximum: usize) -> Result<Vec<u8>, String> {
    if path.contains('\0') {
        return Err("path must not contain NUL".into());
    }
    let candidate = Path::new(path);
    let meta = fs::symlink_metadata(candidate).map_err(|error| format!("{path}: {error}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("Selected file is not a regular file: {path}"));
    }
    if meta.len() > maximum as u64 {
        return Err(format!("Selected file exceeds the {maximum}-byte input allowance"));
    }
    let bytes = fs::read(candidate).map_err(|error| format!("{path}: {error}"))?;
    if bytes.len() > maximum {
        return Err(format!("Selected file exceeds the {maximum}-byte input allowance"));
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    crate::plist::hex(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    crate::plist::sha256(bytes)
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(bytes.len().saturating_add(2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0] as usize;
        let b = chunk.get(1).copied().unwrap_or(0) as usize;
        let c = chunk.get(2).copied().unwrap_or(0) as usize;
        result.push(TABLE[a >> 2] as char);
        result.push(TABLE[((a & 3) << 4) | (b >> 4)] as char);
        result.push(if chunk.len() > 1 { TABLE[((b & 15) << 2) | (c >> 6)] as char } else { '=' });
        result.push(if chunk.len() > 2 { TABLE[c & 63] as char } else { '=' });
    }
    result
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Result<u8, String> {
        Ok(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("base64 text is not canonical".into()),
        })
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("base64 text is not canonical".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let (first, second, third, fourth) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        if third == b'=' && fourth != b'=' {
            return Err("base64 text is not canonical".into());
        }
        let a = value(first)?;
        let b = value(second)?;
        if third == b'=' {
            if b & 0x0f != 0 { return Err("base64 text is not canonical".into()); }
            out.push((a << 2) | (b >> 4));
            continue;
        }
        let c = value(third)?;
        out.push((a << 2) | (b >> 4));
        if fourth == b'=' {
            if c & 0x03 != 0 { return Err("base64 text is not canonical".into()); }
            out.push((b << 4) | (c >> 2));
            continue;
        }
        let d = value(fourth)?;
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    Ok(out)
}

fn evidence(
    path: &str,
    format: &str,
    architecture: Option<&str>,
    digest: &str,
    provider_id: &str,
    provider_name: &str,
    provider_version: Json,
    operation: &str,
    parameters: Json,
    normalized_result: Json,
    limitations: Vec<String>,
    locations: Vec<Json>,
) -> Json {
    evidence_with_confidence(
        path, format, architecture, digest, provider_id, provider_name, provider_version,
        operation, parameters, normalized_result, limitations, locations, "observed",
    )
}

fn evidence_with_confidence(
    path: &str,
    format: &str,
    architecture: Option<&str>,
    digest: &str,
    provider_id: &str,
    provider_name: &str,
    provider_version: Json,
    operation: &str,
    parameters: Json,
    normalized_result: Json,
    limitations: Vec<String>,
    locations: Vec<Json>,
    confidence: &str,
) -> Json {
    let identity = object(vec![
        ("kind", text("file")),
        ("sha256", text(digest)),
        ("selection", Null),
        ("format", text(format)),
        ("architecture", optional_text(architecture)),
    ]);
    let provider = object(vec![
        ("id", text(provider_id)),
        ("name", text(provider_name)),
        ("version", provider_version.clone()),
    ]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(object(vec![
        ("evidence_format", Num("2".into())),
        ("subject", object(vec![
            ("identity", identity),
            ("name", text(Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact"))),
            ("local_path", text(path)),
        ])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", text("rea.analysis")),
        ("operation", text(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized_result),
        ("confidence", text(confidence)),
        ("authority", text("shipped-artifact")),
        ("environment", Null),
        ("limitations", strings(limitations.into_iter())),
        ("relationship_coverage", Null),
        ("locations", Arr(locations)),
        ("evidence_links", Arr(Vec::new())),
    ]))
}

/// JavaScript `JSON.stringify` of a finite number. `JSON.parse` stores an IEEE
/// value and serialization emits that value's decimal form, so the lexemes
/// `1e2` and `100` are one number and one text.
pub(super) fn canonical_json_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else { return raw.to_owned() };
    if !value.is_finite() { return raw.to_owned(); }
    if value == 0.0 { return "0".into(); }
    let raw_short = value.to_string();
    let (mantissa, exponent) = match raw_short.find(['e', 'E']) {
        Some(index) => {
            let Ok(exponent) = raw_short[index + 1..].parse::<i32>() else { return raw.to_owned() };
            (&raw_short[..index], exponent)
        }
        None => (raw_short.as_str(), 0),
    };
    let negative = mantissa.starts_with('-');
    let unsigned = mantissa.strip_prefix('-').unwrap_or(mantissa);
    let decimal = unsigned.find('.').unwrap_or(unsigned.len());
    let mut digits: String = unsigned.chars().filter(|character| *character != '.').collect();
    let mut decimal_position = decimal as i32 + exponent;
    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    digits.drain(..leading);
    decimal_position -= leading as i32;
    if digits.is_empty() { return "0".into(); }
    while digits.ends_with('0') && digits.len() > 1 { digits.pop(); }
    let sign = if negative { "-" } else { "" };
    if (-5..=21).contains(&decimal_position) {
        let body = if decimal_position <= 0 {
            format!("0.{}{}", "0".repeat((-decimal_position) as usize), digits)
        } else if decimal_position as usize >= digits.len() {
            format!("{}{}", digits, "0".repeat(decimal_position as usize - digits.len()))
        } else {
            let split = decimal_position as usize;
            format!("{}.{}", &digits[..split], &digits[split..])
        };
        format!("{sign}{body}")
    } else {
        let exponent = decimal_position - 1;
        let fraction = if digits.len() > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        let exponent_text = if exponent >= 0 { format!("+{exponent}") } else { exponent.to_string() };
        format!("{sign}{}{fraction}e{exponent_text}", &digits[..1])
    }
}

/// Copy `value` with every JSON number re-emitted the way the original
/// serializes it. Object key order is the caller's insertion order.
pub(super) fn with_canonical_numbers(value: &Json) -> Json {
    match value {
        Num(raw) => Num(canonical_json_number(raw)),
        Arr(items) => Arr(items.iter().map(with_canonical_numbers).collect()),
        Obj(fields) => {
            let mut copy = crate::JsonObject::new();
            let mut seen = BTreeSet::new();
            for key in fields.order.clone() {
                if !seen.insert(key.clone()) { continue; }
                let Some(child) = fields.get(&key).cloned() else { continue; };
                copy.insert(key, with_canonical_numbers(&child));
            }
            let rest: Vec<(String, Json)> = fields.iter()
                .filter(|(key, _)| !seen.contains(*key))
                .map(|(key, child)| (key.clone(), child.clone()))
                .collect();
            for (key, child) in rest {
                copy.insert(key, with_canonical_numbers(&child));
            }
            Obj(copy)
        }
        Null => Null,
        Bool(flag) => Bool(*flag),
        Str(text) => Str(text.clone()),
    }
}

/// RFC 8785 object-key order. Evidence ids hash this form, while the published
/// record keeps the schema's insertion order.
pub(super) fn canonical_string(value: &Json) -> String {
    enum Frame<'a> {
        Value(&'a Json),
        Mark(&'static str),
        Key(String),
    }
    let mut out = String::new();
    let mut stack = vec![Frame::Value(value)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Mark(text) => out.push_str(text),
            Frame::Key(key) => {
                out.push_str(&Str(key).string());
                out.push(':');
            }
            Frame::Value(current) => match current {
                Null => out.push_str("null"),
                Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
                Num(text) => out.push_str(&canonical_json_number(text)),
                Str(_) => out.push_str(&current.string()),
                Arr(items) => {
                    out.push('[');
                    stack.push(Frame::Mark("]"));
                    for index in (0..items.len()).rev() {
                        stack.push(Frame::Value(&items[index]));
                        if index > 0 {
                            stack.push(Frame::Mark(","));
                        }
                    }
                }
                Obj(fields) => {
                    out.push('{');
                    stack.push(Frame::Mark("}"));
                    let mut keys: Vec<&str> = fields.iter().map(|(key, _)| key.as_str()).collect();
                    keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
                    for index in (0..keys.len()).rev() {
                        let key = keys[index];
                        let item = match fields.get(key) {
                            Some(item) => item,
                            None => continue,
                        };
                        stack.push(Frame::Value(item));
                        stack.push(Frame::Key(key.to_string()));
                        if index > 0 {
                            stack.push(Frame::Mark(","));
                        }
                    }
                }
            },
        }
    }
    out
}

fn inspect_go_binary(args: &Json) -> Result<Json, String> {
    let path = field_text(args, "path")?;
    let detail = optional_string(args, "detail").unwrap_or("complete");
    let string_literals_requested = matches!(args.get("include_string_literals"), Ok(Bool(true)));
    let maximum = optional_number(args, "max_input_bytes", 256 * 1024 * 1024)?;
    let _report_maximum = optional_number(args, "max_report_bytes", 8 * 1024 * 1024)?;
    let _build_info_maximum = optional_number(args, "max_build_info_bytes", 1024 * 1024)?;
    let _search_maximum = optional_number(args, "max_header_search_bytes", 256 * 1024 * 1024)?;
    let bytes = read_regular_file(path, maximum)?;
    let layout = image_layout(&bytes)?;
    if let Some(requested) = optional_string(args, "architecture") {
        if requested != layout.architecture {
            return Err(format!("Requested architecture {requested} does not match observed architecture {}.", layout.architecture));
        }
    }
    let go_info = find_inline_go_build_info(&bytes);
    let mut limitations = vec![
        "Embedded build metadata is observed file content, not proof of compiler identity, dependency authenticity or runtime behavior.".to_string(),
        if string_literals_requested {
            "Only Go build information and inferred static (ptr, len) string-header candidates are inspected; function names, source mappings, type metadata and decompiled code are not recovered.".to_string()
        } else {
            "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered.".to_string()
        },
        format!("The partial reader enforced max_input_bytes={maximum}; max_header_search_bytes, max_build_info_bytes and max_report_bytes were not applied by this lane."),
    ];
    if detail == "summary" {
        limitations.push("Summary paging is unavailable in this lane; complete Evidence is returned inline.".into());
    }
    if string_literals_requested {
        limitations.push("Static string-literal recovery was requested but is not implemented; string literals are omitted.".into());
    }
    let build_info = match go_info {
        Some(info) => Some(info),
        None => {
            if find_go_header(&bytes).is_some() {
                limitations.push("A pointer-form build-information header was observed, but its referenced strings were not mapped.".into());
            } else {
                limitations.push("No recognized inline Go build-information record was found; absence does not establish that the image is not Go.".into());
            }
            None
        }
    };
    let mut fields = vec![
        ("artifact", object(vec![
            ("path", text(path)),
            ("file_name", text(Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact"))),
            ("sha256", text(&sha256(&bytes))),
            ("bytes", integer(bytes.len())),
        ])),
        ("format", text(layout.format)),
        ("architecture", text(layout.architecture)),
        ("bits", integer(layout.bits)),
        ("byte_order", text(layout.byte_order)),
        ("build_info", build_info.unwrap_or(Null)),
        ("limitations", strings(limitations.iter().cloned())),
    ];
    let normalized = object(std::mem::take(&mut fields));
    let mut locations = vec![object(vec![("kind", text("artifact-path")), ("path", text(path))])];
    if let Obj(result) = &normalized {
        if let Some(Obj(info)) = result.get("build_info") {
            if let Some(Num(start)) = info.get("header_offset") {
                if let Ok(offset) = start.parse::<usize>() {
                    locations.push(object(vec![
                        ("kind", text("file-offset-range")),
                        ("start", integer(offset)),
                        ("end", integer(offset.saturating_add(32))),
                    ]));
                }
            }
        }
    }
    Ok(evidence(
        path, layout.format, Some(layout.architecture), &sha256(&bytes),
        "go-build-info", "Local Go build-information reader", text("1"),
        "inspect_go_binary", parameter_copy(args, &["detail"]), normalized,
        limitations, locations,
    ))
}

struct ImageLayout {
    format: &'static str,
    architecture: &'static str,
    bits: usize,
    byte_order: &'static str,
}

fn image_layout(bytes: &[u8]) -> Result<ImageLayout, String> {
    if bytes.starts_with(b"\x7fELF") {
        let class = *bytes.get(4).ok_or("Truncated ELF header")?;
        let data = *bytes.get(5).ok_or("Truncated ELF header")?;
        if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) || bytes.len() < if class == 1 { 52 } else { 64 } {
            return Err("Malformed ELF header".into());
        }
        let little = data == 1;
        let machine = read_u16(bytes, 18, little).ok_or("Truncated ELF machine field")?;
        return Ok(ImageLayout {
            format: "elf",
            architecture: match machine { 3 => "x86", 62 => "x86_64", 40 => "arm", 183 => "arm64", _ => "unknown" },
            bits: if class == 1 { 32 } else { 64 },
            byte_order: if little { "little" } else { "big" },
        });
    }
    if bytes.starts_with(b"MZ") {
        let at = read_u32(bytes, 0x3c, true).ok_or("Truncated PE header offset")? as usize;
        let signature = bytes.get(at..at.checked_add(4).ok_or("PE offset overflow")?).ok_or("Truncated PE signature")?;
        if signature != b"PE\0\0" {
            return Err("Malformed PE header".into());
        }
        let machine = read_u16(bytes, at + 4, true).ok_or("Truncated PE machine field")?;
        let optional = at.checked_add(24).ok_or("PE offset overflow")?;
        let magic = read_u16(bytes, optional, true).ok_or("Truncated PE optional header")?;
        return Ok(ImageLayout {
            format: "pe",
            architecture: match machine { 0x014c => "x86", 0x8664 => "x86_64", 0x01c0 | 0x01c4 => "arm", 0xaa64 => "arm64", _ => "unknown" },
            bits: match magic { 0x10b => 32, 0x20b => 64, _ => return Err("Unsupported PE optional-header format".into()) },
            byte_order: "little",
        });
    }
    let magic = bytes.get(..4).ok_or("Truncated executable header")?;
    let (little, bits) = match magic {
        [0xce, 0xfa, 0xed, 0xfe] => (true, 32),
        [0xfe, 0xed, 0xfa, 0xce] => (false, 32),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, 64),
        [0xfe, 0xed, 0xfa, 0xcf] => (false, 64),
        [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca] | [0xca, 0xfe, 0xba, 0xbf] | [0xbf, 0xba, 0xfe, 0xca] => {
            return Err("Universal Mach-O files require an explicit slice reader, which is not implemented in this lane.".into());
        }
        _ => return Err("Input is not a supported ELF, PE, or thin Mach-O image".into()),
    };
    let cpu = read_u32(bytes, 4, little).ok_or("Truncated Mach-O CPU field")?;
    let arch = match cpu { 7 => "x86", 0x0100_0007 => "x86_64", 12 => "arm", 0x0100_000c => "arm64", _ => "unknown" };
    Ok(ImageLayout { format: "macho", architecture: arch, bits, byte_order: if little { "little" } else { "big" } })
}

fn read_u16(bytes: &[u8], at: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn read_u64(bytes: &[u8], at: usize, little: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(if little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}

const GO_BUILD_MAGIC: &[u8; 14] = b"\xff Go buildinf:";

fn find_go_header(bytes: &[u8]) -> Option<usize> {
    bytes.windows(GO_BUILD_MAGIC.len()).position(|window| window == GO_BUILD_MAGIC)
}

fn find_inline_go_build_info(bytes: &[u8]) -> Option<Json> {
    let header = find_go_header(bytes)?;
    let ptr_size = *bytes.get(header + 14)?;
    let flags = *bytes.get(header + 15)?;
    if !matches!(ptr_size, 4 | 8) || flags & 2 == 0 {
        return None;
    }
    let strings_at = header.checked_add(32)?;
    let (version, version_start, version_end) = read_go_string(bytes, strings_at)?;
    let (module, module_start, module_end) = read_go_string(bytes, version_end)?;
    let version_text = std::str::from_utf8(&version).ok().map(str::to_string);
    let module_text = std::str::from_utf8(&module).ok().map(str::to_string);
    let module_data = parse_go_module(module_text.as_deref(), &module);
    Some(object(vec![
        ("header_offset", integer(header)),
        ("encoding", text("inline")),
        ("go_version", optional_text(version_text.as_deref())),
        ("go_version_bytes_base64", text(&base64(&version))),
        ("module_text", optional_text(module_text.as_deref())),
        ("module_bytes_base64", text(&base64(&module))),
        ("version_location", object(vec![("offset", integer(version_start)), ("bytes", integer(version.len()))])),
        ("module_location", object(vec![("offset", integer(module_start)), ("bytes", integer(module_end.saturating_sub(module_start))) ])),
        ("module", module_data),
    ]))
}

fn read_go_string(bytes: &[u8], at: usize) -> Option<(Vec<u8>, usize, usize)> {
    let (length, start) = read_uvarint(bytes, at)?;
    let size = usize::try_from(length).ok()?;
    let end = start.checked_add(size)?;
    Some((bytes.get(start..end)?.to_vec(), start, end))
}

fn read_uvarint(bytes: &[u8], mut at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for index in 0..10 {
        let shift = index * 7;
        let byte = *bytes.get(at)?;
        at += 1;
        if shift == 63 && byte > 1 { return None; }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 { return Some((value, at)); }
    }
    None
}

fn parse_go_module(module_text: Option<&str>, raw: &[u8]) -> Json {
    let mut path = None;
    let mut main: Option<(String, String, Option<String>, Option<(String, String, Option<String>)>)> = None;
    let mut dependencies: Vec<(String, String, Option<String>, Option<(String, String, Option<String>)>)> = Vec::new();
    let mut settings = Vec::new();
    let mut unparsed = Vec::new();
    let mut complete = module_text.is_some();
    let Some(content) = module_text else {
        return object(vec![
            ("path", Null), ("main", Null), ("dependencies", Arr(Vec::new())), ("settings", Arr(Vec::new())),
            ("unparsed_lines", Arr(Vec::new())), ("unparsed_line_bytes_base64", Arr(vec![text(&base64(raw))])), ("complete", Bool(false)),
        ]);
    };
    for line in content.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.first().copied().unwrap_or("") {
            "path" if fields.len() >= 2 => path = Some(fields[1].to_string()),
            "mod" | "dep" if fields.len() >= 3 => {
                let sum = fields.get(3).filter(|value| !value.is_empty()).map(|value| value.to_string());
                let record = (fields[1].to_string(), fields[2].to_string(), sum, None);
                if fields[0] == "mod" { main = Some(record); } else { dependencies.push(record); }
            }
            "=>" if fields.len() >= 3 => {
                let replacement = (fields[1].to_string(), fields[2].to_string(), fields.get(3).filter(|v| !v.is_empty()).map(|v| v.to_string()));
                if let Some(previous) = dependencies.last_mut() { previous.3 = Some(replacement); }
                else if let Some(previous) = main.as_mut() { previous.3 = Some(replacement); }
                else { unparsed.push(line.to_string()); complete = false; }
            }
            "build" if fields.len() >= 2 => {
                let setting = fields[1];
                if let Some((key, value)) = setting.split_once('=') {
                    settings.push(object(vec![("key", text(key)), ("value", text(value))]));
                } else { unparsed.push(line.to_string()); complete = false; }
            }
            "" if line.is_empty() => {}
            _ => { unparsed.push(line.to_string()); complete = false; }
        }
    }
    let module = |record: &(String, String, Option<String>, Option<(String, String, Option<String>)>)| {
        object(vec![
            ("path", text(&record.0)), ("version", text(&record.1)), ("sum", optional_text(record.2.as_deref())),
            ("replacement", record.3.as_ref().map(|replacement| object(vec![
                ("path", text(&replacement.0)), ("version", text(&replacement.1)), ("sum", optional_text(replacement.2.as_deref())),
            ])).unwrap_or(Null)),
        ])
    };
    object(vec![
        ("path", optional_text(path.as_deref())),
        ("main", main.as_ref().map(module).unwrap_or(Null)),
        ("dependencies", Arr(dependencies.iter().map(module).collect())),
        ("settings", Arr(settings)),
        ("unparsed_lines", strings(unparsed)),
        ("unparsed_line_bytes_base64", Arr(Vec::new())),
        ("complete", Bool(complete)),
    ])
}

fn inspect_artifact(args: &Json) -> Result<Json, String> {
    inventory::inspect(args)
}

fn extract_artifact(args: &Json) -> Result<Json, String> {
    inventory::extract(args)
}

fn write_zip_members(root: &Path, members: &[crate::ipa::Member]) -> Result<Vec<Json>, String> {
    let canonical_root = fs::canonicalize(root).map_err(|error| error.to_string())?;
    let mut records = Vec::with_capacity(members.len());
    for member in members {
        let relative = safe_member_path(&member.path)?;
        let destination = root.join(&relative);
        let parent = destination.parent().ok_or("Archive member has no parent directory")?;
        fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        let canonical_parent = fs::canonicalize(parent).map_err(|error| error.to_string())?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(format!("Archive member escapes output_root: {}", member.path));
        }
        let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)
            .map_err(|error| format!("{}: {error}", destination.display()))?;
        output.write_all(&member.bytes).map_err(|error| format!("{}: {error}", destination.display()))?;
        output.flush().map_err(|error| format!("{}: {error}", destination.display()))?;
        records.push(object(vec![
            ("logical_path", text(&member.path)),
            ("output_path", text(&destination.to_string_lossy())),
            ("bytes", integer(member.bytes.len())),
            ("sha256", text(&sha256(&member.bytes))),
        ]));
    }
    Ok(records)
}

fn safe_member_path(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains('\\') || name.contains('\0') {
        return Err(format!("Unsafe archive member path: {name}"));
    }
    let path = Path::new(name);
    if path.is_absolute() || path.components().any(|component| !matches!(component, Component::Normal(_))) {
        return Err(format!("Unsafe archive member path: {name}"));
    }
    if name.split('/').any(|segment| segment.is_empty() || segment == "." || segment == ".." || segment.contains(':')) {
        return Err(format!("Unsafe archive member path: {name}"));
    }
    Ok(path.to_path_buf())
}

fn identify_flutter_build(args: &Json) -> Result<Json, String> {
    let path = field_text(args, "path")?;
    let bytes = read_regular_file(path, 2 * 1024 * 1024 * 1024usize)?;
    if !flutter_zip_package(&bytes) {
        use crate::evidence_bundle::admission;
        return Err(admission::analysis_input(
            "identify_flutter_build",
            vec![admission::issue(
                admission::text_path(&["path"]),
                "invalid_format",
                Some(&format!(
                    "The APK could not be read as a package: {path}: ZIP archive is malformed: End of central directory not found"
                )),
                None,
                None,
            )],
            None,
        ));
    }
    let members = crate::ipa::read_zip(&bytes)?;
    let mut by_abi: BTreeMap<String, (Option<&crate::ipa::Member>, Option<&crate::ipa::Member>)> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for member in &members {
        let mut parts = member.path.split('/');
        if parts.next() != Some("lib") { continue; }
        let Some(abi) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        if parts.next().is_some() { continue; }
        if file == "libapp.so" {
            if !seen.insert(member.path.as_str()) { return Err(format!("APK contains duplicate library path {}", member.path)); }
            by_abi.entry(abi.to_string()).or_default().0 = Some(member);
        } else if file == "libflutter.so" {
            if !seen.insert(member.path.as_str()) { return Err(format!("APK contains duplicate library path {}", member.path)); }
            by_abi.entry(abi.to_string()).or_default().1 = Some(member);
        }
    }
    let mut abis = Vec::new();
    let mut detected = false;
    let mut partial = false;
    for (abi, (app, engine)) in by_abi {
        detected |= app.is_some();
        let (app_bytes, app_sha, app_elf, snapshot_sources, snapshot_hashes, snapshot_capped) = if let Some(member) = app {
            let (sources, hashes, capped) = dart_snapshot_hashes(&member.bytes);
            (Some(member.bytes.len()), Some(sha256(&member.bytes)), Some(elf_header_valid(&member.bytes)), sources, hashes, capped)
        } else { (None, None, None, 0, Vec::new(), false) };
        let (engine_bytes, engine_sha, ids, dart_version, toolchain, version_capped, toolchain_capped) = if let Some(member) = engine {
            let ids = elf_build_ids(&member.bytes);
            let (version, lines, version_capped, toolchain_capped) = labeled_dart_strings(&member.bytes);
            (Some(member.bytes.len()), Some(sha256(&member.bytes)), ids, version, lines, version_capped, toolchain_capped)
        } else { (None, None, Vec::new(), None, Vec::new(), false, false) };
        let build_id = if ids.len() == 1 { Some(ids[0].as_str()) } else { None };
        partial |= (app.is_some() && (snapshot_hashes.len() != 1 || snapshot_sources != 2 || app_elf != Some(true) || snapshot_capped))
            || version_capped || toolchain_capped
            || app.is_some() != engine.is_some()
            || ids.len() > 1;
        abis.push(object(vec![
            ("abi", text(&abi)),
            ("libapp", object(vec![
                ("present", Bool(app.is_some())),
                ("bytes", app_bytes.map(integer).unwrap_or(Null)),
                ("sha256", app_sha.as_deref().map(text).unwrap_or(Null)),
                ("elf_header_valid", app_elf.map(Bool).unwrap_or(Null)),
                ("snapshot_hash_sources", integer(snapshot_sources)),
                ("snapshot_hash_candidates", strings(snapshot_hashes.iter().cloned())),
                ("snapshot_hash", if snapshot_hashes.len() == 1 { text(&snapshot_hashes[0]) } else { Null }),
            ])),
            ("libflutter", object(vec![
                ("present", Bool(engine.is_some())),
                ("bytes", engine_bytes.map(integer).unwrap_or(Null)),
                ("sha256", engine_sha.as_deref().map(text).unwrap_or(Null)),
                ("build_id", build_id.map(text).unwrap_or(Null)),
                ("build_id_candidates", strings(ids)),
                ("dart_version", optional_text(dart_version.as_deref())),
                ("toolchain_lines", strings(toolchain)),
                ("dart_version_capped", Bool(version_capped)),
                ("toolchain_capped", Bool(toolchain_capped)),
            ])),
        ]));
    }
    let mut limitations = vec![
        "The APK is read through an owned read-only snapshot; concurrent changes to the original cannot mix into this observation".to_string(),
        "The snapshot hash identifies a Dart SDK build only against an external mapping dataset; REA performs no lookup".to_string(),
        "Unlabeled Dart version values are identified by their printable-string shape, not a symbol or other source identity; a matching unrelated string may be reported and a null value means no supported pattern was found".to_string(),
        "Engine build IDs come only from ELF-declared PT_NOTE/SHT_NOTE records; conflicting or incompletely examined notes preserve candidates and report partial coverage".to_string(),
        "The snapshot hash sits 20 bytes after each snapshot magic in the AOT payload; findings are observations of that layout".to_string(),
        "ELF header validity checks the supported header layout and declared table extents; identification does not resolve symbols or validate table contents".to_string(),
    ];
    if !detected {
        limitations.push("No lib/*/libapp.so was found; the target does not carry a Flutter AOT payload".into());
    }
    if partial { limitations.push("One or more ABI records have conflicting or incomplete library, snapshot, build-ID, or label evidence.".into()); }
    let target_sha = sha256(&bytes);
    let normalized = object(vec![
        ("target", object(vec![("path", text(path)), ("bytes", integer(bytes.len())), ("sha256", text(&target_sha))])),
        ("flutter_detected", Bool(detected)),
        ("abis", Arr(abis)),
        ("coverage", text(if partial { "partial" } else { "complete" })),
    ]);
    let locations = vec![object(vec![("kind", text("artifact-path")), ("path", text(path))])];
    Ok(evidence(
        path, "apk", None, &target_sha, "flutter", "Flutter build identification", Null,
        "identify_flutter_build", parameter_copy(args, &[]), normalized, limitations, locations,
    ))
}

fn flutter_zip_package(bytes: &[u8]) -> bool {
    if bytes.len() < 22 || !(bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")) {
        return false;
    }
    let start = bytes.len().saturating_sub(22 + 65_535);
    let mut at = bytes.len() - 22;
    loop {
        if bytes[at..].starts_with(b"PK\x05\x06") {
            let comment = u16::from_le_bytes([bytes[at + 20], bytes[at + 21]]) as usize;
            if at.checked_add(22).and_then(|end| end.checked_add(comment)) == Some(bytes.len()) {
                return true;
            }
        }
        if at == start {
            return false;
        }
        at -= 1;
    }
}

fn dart_snapshot_hashes(bytes: &[u8]) -> (usize, Vec<String>, bool) {
    let magic = [0xf5, 0xf5, 0xdc, 0xdc];
    let mut sources = 0usize;
    let mut hashes = Vec::new();
    let mut capped = false;
    if bytes.len() < 56 { return (0, hashes, false); }
    for start in 0..=bytes.len() - 56 {
        if bytes[start..start + 4] != magic { continue; }
        let raw = &bytes[start + 20..start + 52];
        if !raw.iter().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) { continue; }
        sources = sources.saturating_add(1);
        let value: String = raw.iter().map(|byte| *byte as char).collect();
        if !hashes.iter().any(|candidate| candidate == &value) {
            if hashes.len() >= 64 { capped = true; }
            else { hashes.push(value); }
        }
    }
    (sources, hashes, capped)
}

fn elf_header_valid(bytes: &[u8]) -> bool {
    if bytes.len() < 52 || !bytes.starts_with(b"\x7fELF") { return false; }
    let class = bytes[4];
    let data = bytes[5];
    if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) { return false; }
    let wide = class == 2;
    let header_size = if wide { 64 } else { 52 };
    if bytes.len() < header_size { return false; }
    let little = data == 1;
    let (phoff, phentsize, phnum, shoff, shentsize, shnum) = if wide {
        (read_u64(bytes, 32, little), read_u16(bytes, 54, little).map(usize::from), read_u16(bytes, 56, little).map(usize::from),
            read_u64(bytes, 40, little), read_u16(bytes, 58, little).map(usize::from), read_u16(bytes, 60, little).map(usize::from))
    } else {
        (read_u32(bytes, 28, little).map(u64::from), read_u16(bytes, 42, little).map(usize::from), read_u16(bytes, 44, little).map(usize::from),
            read_u32(bytes, 32, little).map(u64::from), read_u16(bytes, 46, little).map(usize::from), read_u16(bytes, 48, little).map(usize::from))
    };
    let (Some(phoff), Some(phentsize), Some(phnum), Some(shoff), Some(shentsize), Some(shnum)) =
        (phoff, phentsize, phnum, shoff, shentsize, shnum) else { return false };
    let ph_min = if wide { 56 } else { 32 };
    let sh_min = if wide { 64 } else { 40 };
    if phnum > 0 && (phentsize < ph_min || checked_table_end(phoff, phentsize, phnum).map(|end| end <= bytes.len()) != Some(true)) { return false; }
    if shnum > 0 && (shentsize < sh_min || checked_table_end(shoff, shentsize, shnum).map(|end| end <= bytes.len()) != Some(true)) { return false; }
    true
}

fn checked_table_end(offset: u64, entry_size: usize, count: usize) -> Option<usize> {
    let start = usize::try_from(offset).ok()?;
    start.checked_add(entry_size.checked_mul(count)?)
}

fn elf_build_ids(bytes: &[u8]) -> Vec<String> {
    if !elf_header_valid(bytes) { return Vec::new(); }
    let class = bytes[4];
    let little = bytes[5] == 1;
    let (phoff, entsize, count) = if class == 1 {
        (read_u32(bytes, 28, little).map(u64::from), read_u16(bytes, 42, little).map(usize::from), read_u16(bytes, 44, little).map(usize::from))
    } else {
        (read_u64(bytes, 32, little), read_u16(bytes, 54, little).map(usize::from), read_u16(bytes, 56, little).map(usize::from))
    };
    let (Some(phoff), Some(entsize), Some(count)) = (phoff, entsize, count) else { return Vec::new() };
    if count > 4096 || entsize < if class == 1 { 32 } else { 56 } { return Vec::new(); }
    let mut ids = BTreeSet::new();
    for index in 0..count {
        let Some(at) = usize::try_from(phoff).ok().and_then(|base| base.checked_add(index.checked_mul(entsize)?)) else { break };
        if read_u32(bytes, at, little) != Some(4) { continue; }
        let (offset, size) = if class == 1 {
            (read_u32(bytes, at + 4, little).map(u64::from), read_u32(bytes, at + 16, little).map(u64::from))
        } else {
            (read_u64(bytes, at + 8, little), read_u64(bytes, at + 32, little))
        };
        let (Some(offset), Some(size)) = (offset, size) else { continue };
        let (Ok(mut pos), Ok(end)) = (usize::try_from(offset), usize::try_from(offset.saturating_add(size))) else { continue };
        if end > bytes.len() || size > 1024 * 1024 { continue; }
        while pos.checked_add(12).is_some_and(|after| after <= end) {
            let Some(name_size) = read_u32(bytes, pos, little).map(|value| value as usize) else { break };
            let Some(desc_size) = read_u32(bytes, pos + 4, little).map(|value| value as usize) else { break };
            let Some(kind) = read_u32(bytes, pos + 8, little) else { break };
            let name_at = pos + 12;
            let desc_at = name_at.saturating_add((name_size + 3) & !3);
            let next = desc_at.saturating_add((desc_size + 3) & !3);
            if next > end || next <= pos { break; }
            if name_size == 4 && kind == 3 && bytes.get(name_at..name_at + 4) == Some(b"GNU\0") && (1..=64).contains(&desc_size) {
                if let Some(desc) = bytes.get(desc_at..desc_at + desc_size) { ids.insert(hex(desc)); }
            }
            pos = next;
        }
    }
    let (section_offset, section_entry_size, section_count) = if class == 1 {
        (read_u32(bytes, 32, little).map(u64::from), read_u16(bytes, 46, little).map(usize::from), read_u16(bytes, 48, little).map(usize::from))
    } else {
        (read_u64(bytes, 40, little), read_u16(bytes, 58, little).map(usize::from), read_u16(bytes, 60, little).map(usize::from))
    };
    if let (Some(section_offset), Some(section_entry_size), Some(section_count)) = (section_offset, section_entry_size, section_count) {
        let minimum = if class == 1 { 40 } else { 64 };
        if section_count <= 65536 && section_entry_size >= minimum {
            for index in 0..section_count {
                let Some(at) = usize::try_from(section_offset).ok().and_then(|base| base.checked_add(index.checked_mul(section_entry_size)?)) else { break };
                if read_u32(bytes, at + 4, little) != Some(7) { continue; }
                let (offset, size) = if class == 1 {
                    (read_u32(bytes, at + 16, little).map(u64::from), read_u32(bytes, at + 20, little).map(u64::from))
                } else {
                    (read_u64(bytes, at + 24, little), read_u64(bytes, at + 32, little))
                };
                let (Some(offset), Some(size)) = (offset, size) else { continue };
                let (Ok(mut pos), Ok(end)) = (usize::try_from(offset), usize::try_from(offset.saturating_add(size))) else { continue };
                if end > bytes.len() || size > 1024 * 1024 { continue; }
                while pos.checked_add(12).is_some_and(|after| after <= end) {
                    let Some(name_size) = read_u32(bytes, pos, little).map(|value| value as usize) else { break };
                    let Some(desc_size) = read_u32(bytes, pos + 4, little).map(|value| value as usize) else { break };
                    let Some(kind) = read_u32(bytes, pos + 8, little) else { break };
                    let name_at = pos + 12;
                    let desc_at = name_at.saturating_add(name_size.saturating_add(3) & !3);
                    let next = desc_at.saturating_add(desc_size.saturating_add(3) & !3);
                    if next > end || next <= pos { break; }
                    if name_size == 4 && kind == 3 && bytes.get(name_at..name_at.saturating_add(4)) == Some(b"GNU\0") && (1..=64).contains(&desc_size) {
                        if let Some(desc) = bytes.get(desc_at..desc_at.saturating_add(desc_size)) { ids.insert(hex(desc)); }
                    }
                    pos = next;
                }
            }
        }
    }
    ids.into_iter().collect()
}

fn labeled_dart_strings(bytes: &[u8]) -> (Option<String>, Vec<String>, bool, bool) {
    let mut version = None;
    let mut lines = BTreeSet::new();
    let mut version_capped = false;
    let mut toolchain_capped = false;
    for run in bytes.split(|byte| *byte == 0) {
        if run.len() < 5 || !run.iter().all(|byte| (0x20..=0x7e).contains(byte)) { continue; }
        let Ok(value) = std::str::from_utf8(run) else { continue };
        let candidate = if value.starts_with("Dart VM version:") && value.len() <= "Dart VM version:".len() + 200 {
            Some(value.to_string())
        } else if dart_runtime_version(value) { Some(value.to_string()) }
        else { None };
        if let Some(found) = candidate {
            if version.is_none() { version = Some(found); }
            else if version.as_deref() != Some(found.as_str()) { version_capped = true; }
        } else if value.starts_with("Dart VM version:") {
            version_capped = true;
        }
        if value.starts_with("Android (") || value.starts_with("based on LLVM ") {
            if valid_toolchain_line(value) {
                if lines.len() < 4 { lines.insert(value.to_string()); }
                else if !lines.contains(value) { toolchain_capped = true; }
            } else { toolchain_capped = true; }
        }
    }
    (version, lines.into_iter().collect(), version_capped, toolchain_capped)
}

fn dart_runtime_version(value: &str) -> bool {
    let Some((version, rest)) = value.split_once(' ') else { return false };
    let (core, channel) = if let Some((left, right)) = version.split_once('-') { (left, right) }
        else if let Some((left, right)) = version.split_once('+') { (left, right) }
        else { (version, "") };
    let mut parts = core.split('.');
    if !(parts.next().is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none()) { return false; }
    if !channel.is_empty() && !channel.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')) { return false; }
    let (track, after_track) = if let Some(tail) = rest.strip_prefix("(stable) ") { ("stable", tail) }
        else if let Some(tail) = rest.strip_prefix("(beta) ") { ("beta", tail) }
        else if let Some(tail) = rest.strip_prefix("(dev) ") { ("dev", tail) }
        else if let Some(tail) = rest.strip_prefix("(main) ") { ("main", tail) }
        else { return false };
    let _ = track;
    if !after_track.starts_with('(') { return false; }
    let Some(close) = after_track.find(')') else { return false };
    let timestamp = &after_track[1..close];
    if timestamp.is_empty() || timestamp.len() > 80 || timestamp.bytes().any(|byte| byte == 0 || byte == b'\n') { return false; }
    let suffix = &after_track[close + 1..];
    suffix.is_empty() || (suffix.starts_with(" on \"") && suffix.ends_with('"') && suffix.len() > 6)
}

fn valid_toolchain_line(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("Android (") {
        if let Some(close) = rest.find(") clang version ") {
            let target = &rest[..close];
            let version = &rest[close + ") clang version ".len()..];
            return target.len() <= 80 && !version.is_empty() && version.len() <= 500;
        }
        return false;
    }
    if let Some(rest) = value.strip_prefix("based on LLVM ") {
        return rest.starts_with(|ch: char| ch.is_ascii_digit()) && rest.len() <= 80;
    }
    false
}

fn inspect_evm_interface(args: &Json) -> Result<Json, String> {
    evm::inspect(args)
}

#[cfg(test)]
mod rsrc_container_names {
    use super::{inventory, rsrc_container};
    use crate::Json;
    use std::path::{Path, PathBuf};

    fn bytes_of(codes: &[u8]) -> Vec<u8> {
        codes.to_vec()
    }

    fn text_of(codes: &[u8]) -> String {
        String::from_utf8(bytes_of(codes)).expect("utf8")
    }

    /// Old file name, assembled so this test source does not contain it.
    fn old_file_name() -> Vec<u8> {
        bytes_of(&[b'l', b'a', b'b', b'v', b'i', b'e', b'w', b'.', b'r', b's'])
    }

    /// Old subject-format token.
    fn old_subject_format() -> Vec<u8> {
        bytes_of(&[b'l', b'a', b'b', b'v', b'i', b'e', b'w', b'-', b'r', b's', b'r', b'c'])
    }

    /// Old provider id.
    fn old_provider_id() -> Vec<u8> {
        let mut bytes = bytes_of(&[b'r', b'e', b'a', b'-']);
        bytes.extend(old_subject_format());
        bytes
    }

    fn sample_container() -> Vec<u8> {
        let mut bytes = vec![0u8; 210];
        bytes[0..6].copy_from_slice(b"RSRC\r\n");
        bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
        bytes[8..12].copy_from_slice(b"TEST");
        bytes[12..16].copy_from_slice(b"RSRC");
        bytes[16..20].copy_from_slice(&32u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&160u32.to_be_bytes());
        bytes[24..28].copy_from_slice(&192u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&18u32.to_be_bytes());
        bytes[76..80].copy_from_slice(&52u32.to_be_bytes());
        bytes[80..84].copy_from_slice(&160u32.to_be_bytes());
        bytes[84..88].copy_from_slice(&2u32.to_be_bytes());
        bytes[88..92].copy_from_slice(b"vers");
        bytes[96..100].copy_from_slice(&40u32.to_be_bytes());
        bytes[100..104].copy_from_slice(b"BDHb");
        bytes[108..112].copy_from_slice(&60u32.to_be_bytes());
        bytes[112..116].copy_from_slice(b"FPHb");
        bytes[120..124].copy_from_slice(&80u32.to_be_bytes());
        write_section(&mut bytes, 124, 0);
        write_section(&mut bytes, 144, 8);
        write_section(&mut bytes, 164, 13);
        bytes[192..196].copy_from_slice(&4u32.to_be_bytes());
        bytes[196] = 0x14;
        bytes[197] = 0x20;
        bytes[200..204].copy_from_slice(&1u32.to_be_bytes());
        bytes[204] = b'X';
        bytes[205..209].copy_from_slice(&1u32.to_be_bytes());
        bytes[209] = b'Y';
        bytes
    }

    fn write_section(bytes: &mut [u8], at: usize, section_offset: u32) {
        bytes[at..at + 4].copy_from_slice(&0i32.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&u32::MAX.to_be_bytes());
        bytes[at + 12..at + 16].copy_from_slice(&section_offset.to_be_bytes());
    }

    struct TempFile(PathBuf);

    impl Drop for TempFile {
        fn drop(&mut self) {
            // The sample sits alone in a per-call fixture directory, so the
            // directory goes with the file.
            if let Some(directory) = self.0.parent() {
                let _ = std::fs::remove_dir_all(directory);
            }
        }
    }

    fn write_sample() -> TempFile {
        let path = crate::root_hygiene::test_fixture_root("rsrc-container").join("sample.bin");
        std::fs::write(&path, sample_container()).expect("write sample");
        TempFile(path)
    }

    fn call_args(path: &Path, detail: Option<&str>) -> Json {
        let mut fields = crate::JsonObject::new();
        fields.insert("path".into(), Json::Str(path.to_string_lossy().into_owned()));
        if let Some(detail) = detail {
            fields.insert("detail".into(), Json::Str(detail.into()));
        }
        Json::Obj(fields)
    }

    fn at<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
        let mut cursor = value;
        for key in path {
            cursor = cursor.get(key).unwrap_or_else(|error| panic!("missing {key}: {error}; {}", value.string()));
        }
        cursor
    }

    fn text_at(value: &Json, path: &[&str]) -> String {
        at(value, path).text().unwrap_or_else(|error| panic!("{error}")).to_owned()
    }

    fn num_at(value: &Json, path: &[&str]) -> String {
        match at(value, path) {
            Json::Num(raw) => raw.clone(),
            other => panic!("expected number at {path:?}, got {}", other.string()),
        }
    }

    fn assert_analysis(record: &Json) {
        assert_eq!(text_at(record, &["operation"]), "inspect_labview_artifact");
        assert_eq!(text_at(record, &["subject", "identity", "format"]), rsrc_container::SUBJECT_FORMAT);
        assert_eq!(text_at(record, &["provider", "id"]), rsrc_container::PROVIDER_ID);
        assert_eq!(text_at(record, &["provider", "name"]), "REA RSRC container parser");
        assert!(crate::evidence_bundle::is_subject_format(rsrc_container::SUBJECT_FORMAT));
        let report = at(record, &["normalized_result"]);
        assert_eq!(text_at(report, &["labview_version"]), "14.2");
        assert_eq!(text_at(report, &["version_coverage"]), "observed");
        assert_eq!(text_at(report, &["block_diagram"]), "present");
        assert_eq!(text_at(report, &["front_panel"]), "present");
        assert_eq!(text_at(report, &["container", "kind"]), "rsrc");
        assert_eq!(text_at(report, &["container", "file_type"]), "TEST");
        assert_eq!(text_at(report, &["container", "creator"]), "RSRC");
        assert_eq!(num_at(report, &["container", "format_version"]), "1");
        assert_eq!(num_at(report, &["container", "file_offset"]), "0");
        assert_eq!(num_at(report, &["container", "embedded_containers"]), "1");
        assert_eq!(num_at(report, &["container", "info_offset"]), "32");
        assert_eq!(num_at(report, &["container", "info_bytes"]), "160");
        assert_eq!(num_at(report, &["container", "data_offset"]), "192");
        assert_eq!(num_at(report, &["container", "data_bytes"]), "18");
        let blocks = at(report, &["blocks"]).array().expect("blocks");
        assert_eq!(blocks.len(), 3);
        assert_eq!(text_at(&blocks[0], &["identifier"]), "vers");
        assert_eq!(text_at(&blocks[1], &["identifier"]), "BDHb");
        assert_eq!(text_at(&blocks[2], &["identifier"]), "FPHb");
        let stored = ["4", "1", "1"];
        for (block, expect) in blocks.iter().zip(stored) {
            let sections = at(block, &["sections"]).array().expect("sections");
            assert_eq!(sections.len(), 1);
            assert_eq!(text_at(&sections[0], &["coding"]), "none");
            assert_eq!(num_at(&sections[0], &["stored_bytes"]), expect);
            assert_eq!(num_at(&sections[0], &["index"]), "0");
            assert!(matches!(at(&sections[0], &["name"]), &Json::Null));
            assert!(matches!(at(&sections[0], &["decoded_bytes"]), &Json::Null));
        }
    }

    fn assert_round_trip(record: &Json) {
        let encoded = record.string();
        let parsed = crate::parse_within(&encoded, encoded.len()).expect("round trip parse");
        assert_eq!(&parsed, record);
        let published = text_at(record, &["evidence_id"]);
        assert_eq!(crate::evidence_bundle::evidence_id(record), published);
        assert_eq!(crate::evidence_bundle::evidence_id(&parsed), published);
        assert_eq!(text_at(&parsed, &["subject", "identity", "format"]), rsrc_container::SUBJECT_FORMAT);
        assert_eq!(text_at(&parsed, &["provider", "id"]), rsrc_container::PROVIDER_ID);
        assert_eq!(text_at(&parsed, &["provider", "name"]), "REA RSRC container parser");
        assert!(crate::evidence_bundle::is_subject_format(&text_at(&parsed, &["subject", "identity", "format"])));
        let old_format = old_subject_format();
        let old_provider = old_provider_id();
        assert!(!encoded.as_bytes().windows(old_format.len()).any(|window| window == old_format));
        assert!(!encoded.as_bytes().windows(old_provider.len()).any(|window| window == old_provider));
    }

    #[test]
    fn rsrc_container_analysis_matches_under_new_names() {
        let file = write_sample();
        let first = rsrc_container::inspect(&call_args(&file.0, Some("complete"))).expect("complete inspect");
        let second = rsrc_container::inspect(&call_args(&file.0, Some("complete"))).expect("repeat inspect");
        assert_analysis(&first);
        assert_eq!(at(&first, &["normalized_result"]), at(&second, &["normalized_result"]));
        assert_eq!(text_at(&first, &["evidence_id"]), text_at(&second, &["evidence_id"]));
        let summary = rsrc_container::inspect(&call_args(&file.0, Some("summary"))).expect("summary inspect");
        assert_eq!(text_at(&summary, &["operation"]), "inspect_labview_artifact");
        assert_eq!(text_at(&summary, &["subject", "identity", "format"]), rsrc_container::SUBJECT_FORMAT);
        assert_eq!(text_at(&summary, &["provider", "id"]), rsrc_container::PROVIDER_ID);
        let facts = at(&summary, &["normalized_result", "summary"]);
        assert_eq!(text_at(facts, &["labview_version"]), "14.2");
        assert_eq!(num_at(facts, &["block_count"]), "3");
        assert_eq!(num_at(facts, &["section_count"]), "3");
        assert_eq!(text_at(facts, &["block_diagram"]), "present");
        assert_eq!(text_at(facts, &["front_panel"]), "present");
        assert_eq!(text_at(facts, &["container", "kind"]), "rsrc");
        let listed = inventory::inspect(&call_args(&file.0, None)).expect("artifact inventory");
        assert_eq!(text_at(&listed, &["subject", "identity", "format"]), rsrc_container::SUBJECT_FORMAT);
        assert_eq!(text_at(&listed, &["normalized_result", "subject", "root_format"]), rsrc_container::SUBJECT_FORMAT);
        let probes = at(&listed, &["normalized_result", "next_probes"]).array().expect("probes");
        assert_eq!(probes.len(), 1);
        assert_eq!(text_at(&probes[0], &["operation"]), "inspect_labview_artifact");
    }

    #[test]
    fn rsrc_container_old_file_names_and_serialized_identifiers_absent() {
        let old_file = old_file_name();
        let old_format = old_subject_format();
        let old_provider = old_provider_id();
        assert!(!crate::evidence_bundle::is_subject_format(&text_of(&old_format)));
        assert!(!Path::new("core/artifact_formats").join(text_of(&old_file)).exists());
        assert!(!Path::new("core/cli").join(text_of(&old_file)).exists());
        assert!(Path::new("core/artifact_formats/rsrc_container.rs").is_file());
        assert!(Path::new("core/cli/rsrc_container.rs").is_file());
        let mut pending = vec![PathBuf::from("core"), PathBuf::from("docs")];
        let mut files = vec![PathBuf::from("PARITY.txt")];
        while let Some(dir) = pending.pop() {
            let entries = std::fs::read_dir(&dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()));
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let ext = path.extension().and_then(|value| value.to_str()).unwrap_or("");
                    if matches!(ext, "rs" | "json" | "md" | "txt") {
                        files.push(path);
                    }
                }
            }
        }
        assert!(files.len() > 10, "product source walk found too little");
        for path in files {
            let bytes = std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            for (label, needle) in [("file", &old_file), ("format", &old_format), ("provider", &old_provider)] {
                if bytes.windows(needle.len()).any(|window| window == needle) {
                    panic!("{} still contains the old {label} token", path.display());
                }
            }
        }
    }

    #[test]
    fn rsrc_container_identifiers_serialize_and_round_trip() {
        let file = write_sample();
        let complete = rsrc_container::inspect(&call_args(&file.0, Some("complete"))).expect("complete");
        let summary = rsrc_container::inspect(&call_args(&file.0, Some("summary"))).expect("summary");
        assert_round_trip(&complete);
        assert_round_trip(&summary);
        assert_eq!(text_at(&complete, &["subject", "identity", "format"]), text_at(&summary, &["subject", "identity", "format"]));
        assert_eq!(text_at(&complete, &["provider", "id"]), text_at(&summary, &["provider", "id"]));
        assert_eq!(text_at(&complete, &["provider", "name"]), text_at(&summary, &["provider", "name"]));
        assert_ne!(text_at(&complete, &["evidence_id"]), text_at(&summary, &["evidence_id"]));
    }
}

